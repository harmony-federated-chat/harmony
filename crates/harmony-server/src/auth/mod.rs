// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The witnessed OIDC login (core §6.1), HSATs and session records (§6.4),
//! sensitive actions (§6.6) and the new-session hook (§6.11).
//!
//! The home server is the authorization server toward public clients and a
//! confidential client toward the `IdP`. A public client starts a login at
//! `GET /.p2/core/v1/auth/authorize`, the server sends the browser to the `IdP`,
//! handles the `IdP` callback itself, commits a pending session record and hands
//! the client its own authorization code, which the client redeems with its
//! PKCE verifier at `POST /.p2/core/v1/auth/token` for an HSAT. The client
//! never sees an `IdP` token.
//!
//! Seams for other features:
//! - [`ActorLookup`]: maps an `IdP` identity to an actor (SCIM, core §6.2.1);
//!   set with [`AuthRuntime::set_actor_lookup`].
//! - [`HsatAuthenticator`]: the gateway's `SessionAuthenticator` for HSATs;
//!   `AppState::new` already installs it.
//! - [`AuthSession`] and [`SensitiveAction`]: extractors for routes that need
//!   an HSAT, or an HSAT plus a fresh ID token.
//! - [`repo::sessions::SessionRepo::consume_initial_allowance`]: the ID-Cert
//!   issuance route calls it, and then [`announce_new_session`].

mod extract;
pub mod idtoken;
mod issuance;
pub mod oidc;
pub mod redirect;

use std::{
    fmt::{self, Write as _},
    sync::{Arc, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use harmony_core::{fid::Fid, gateway::CertPem, session_id::SessionId};
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio::sync::OnceCell;

pub(crate) use extract::bearer as extract_bearer;
pub(crate) use extract::sensitive_session;
pub use extract::{AuthSession, SensitiveAction, SensitiveRejection};
pub use issuance::SessionIssuance;
pub use oidc::{IdpSettings, OidcClient};

use crate::{
    AppState,
    error::{ApiError, ErrorCode},
    gateway::{AuthError, BoxFuture, SessionAuthenticator, SessionKey},
    idp::pocket_id::{self, OidcEndpoints},
    repo::{
        ActorRepo,
        sessions::{RevokedSession, SessionRepo},
    },
};

/// Lifetime of a started login, between authorize and callback.
pub const LOGIN_TTL_SECS: i64 = 600;
/// Lifetime of an authorization code handed to a client.
pub const CODE_TTL_SECS: i64 = 60;
/// Lifetime of a sensitive action challenge nonce.
pub const CHALLENGE_TTL_SECS: i64 = 300;
/// Prefix that makes an HSAT recognisable in logs and secret scanners.
pub const HSAT_PREFIX: &str = "hsat_";

/// Maps an `IdP` identity to an actor (core §6.2.1). The SCIM-provisioned actor
/// table implements it.
pub trait ActorLookup: Send + Sync + 'static {
    /// The FID of the actor with this SCIM `externalId`; `None` if there is no
    /// such actor, or it is deactivated.
    fn find_by_external_id<'a>(
        &'a self,
        external_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<Fid>, ApiError>>;

    /// Whether the actor exists and may sign in. Checked on every use of a
    /// session token, so deactivating or deleting an actor at the `IdP` (SCIM)
    /// ends its sessions even if the `IdP`'s own logout never arrives.
    fn is_active<'a>(&'a self, fid: &'a Fid) -> BoxFuture<'a, Result<bool, ApiError>>;

    /// Whether an actor with this `externalId` exists at all, active or not. A login of a
    /// known but inactive identity is denied at once; only unknown identities wait for an
    /// `IdP` sync. The default knows nobody.
    fn knows_external_id<'a>(
        &'a self,
        _external_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, ApiError>> {
        Box::pin(async { Ok(false) })
    }
}

/// The SCIM-provisioned actors (core §6.2.1): an actor is found by the
/// `externalId` its `IdP` identity maps to, and only while it is active.
#[derive(Clone, Debug)]
pub struct ScimActorLookup {
    pool: PgPool,
    domain: String,
}

impl ScimActorLookup {
    /// Creates the lookup for a server with the given FID domain.
    #[must_use]
    pub const fn new(pool: PgPool, domain: String) -> Self {
        Self { pool, domain }
    }
}

impl ActorLookup for ScimActorLookup {
    fn find_by_external_id<'a>(
        &'a self,
        external_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<Fid>, ApiError>> {
        Box::pin(async move {
            let actor = ActorRepo::new(self.pool.clone())
                .find_by_external_id(external_id)
                .await?;
            Ok(actor
                .filter(|actor| actor.active)
                .and_then(|actor| format!("{}@{}", actor.localpart, self.domain).parse().ok()))
        })
    }

    fn knows_external_id<'a>(
        &'a self,
        external_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, ApiError>> {
        Box::pin(async move {
            Ok(ActorRepo::new(self.pool.clone())
                .external_id_exists(external_id)
                .await?)
        })
    }

    fn is_active<'a>(&'a self, fid: &'a Fid) -> BoxFuture<'a, Result<bool, ApiError>> {
        Box::pin(async move {
            if !fid.host().eq_ignore_ascii_case(&self.domain) {
                return Ok(false);
            }
            let actor = ActorRepo::new(self.pool.clone())
                .find_by_localpart(fid.local_name())
                .await?;
            Ok(actor.is_some_and(|actor| actor.active))
        })
    }
}

/// Asks the `IdP` to provision its users now, for a login whose identity has no
/// actor yet (the bundled Pocket ID pushes SCIM only on its own schedule).
pub trait IdpSync: Send + Sync + 'static {
    /// Requests a sync. Implementations pace themselves, so calling this often
    /// is cheap; failures are theirs to log.
    fn trigger(&self) -> BoxFuture<'_, ()>;
    /// How often to look for the actor again while waiting.
    fn poll_every(&self) -> Duration;
    /// How long to wait for the actor in total.
    fn wait(&self) -> Duration;
}

impl IdpSync for pocket_id::PocketSync {
    fn trigger(&self) -> BoxFuture<'_, ()> {
        Box::pin(Self::trigger(self))
    }

    fn poll_every(&self) -> Duration {
        self.policy().poll_every
    }

    fn wait(&self) -> Duration {
        self.policy().wait
    }
}

/// Looks for the actor of an identity that was not found, asking the `IdP` to
/// sync and polling for a bounded time. `None` means the identity stays
/// unknown, and the login is denied.
pub(crate) async fn find_after_sync(
    lookup: &dyn ActorLookup,
    sync: &dyn IdpSync,
    external_id: &str,
) -> Result<Option<Fid>, ApiError> {
    // A deactivated or deleted actor is known: syncing cannot change that, so no waiting.
    if lookup.knows_external_id(external_id).await? {
        return Ok(None);
    }
    let deadline = Instant::now() + sync.wait();
    loop {
        sync.trigger().await;
        if let Some(fid) = lookup.find_by_external_id(external_id).await? {
            return Ok(Some(fid));
        }
        if Instant::now() + sync.poll_every() >= deadline {
            return Ok(None);
        }
        tokio::time::sleep(sync.poll_every()).await;
    }
}

/// Runtime pieces of the login that are not plain configuration: the lazily
/// discovered `IdP` client and the actor lookup.
#[derive(Default)]
pub struct AuthRuntime {
    idp: OnceCell<Arc<OidcClient>>,
    actors: RwLock<Option<Arc<dyn ActorLookup>>>,
    idp_sync: RwLock<Option<Arc<dyn IdpSync>>>,
}

impl fmt::Debug for AuthRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthRuntime").finish_non_exhaustive()
    }
}

impl AuthRuntime {
    /// Installs the actor lookup, replacing the previous one. `AppState::new`
    /// installs [`ScimActorLookup`]; tests may substitute a fake.
    pub fn set_actor_lookup(&self, lookup: Arc<dyn ActorLookup>) {
        *self
            .actors
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(lookup);
    }

    /// Installs the on-demand sync that logins of unknown identities trigger.
    /// `AppState::new` installs it for the bundled Pocket ID.
    pub fn set_idp_sync(&self, sync: Arc<dyn IdpSync>) {
        *self
            .idp_sync
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(sync);
    }

    /// Finds the actor of an identity the lookup did not know: syncs the `IdP`
    /// and waits briefly for it. Without a sync, the identity is unknown.
    pub(crate) async fn find_after_sync(
        &self,
        lookup: &dyn ActorLookup,
        external_id: &str,
    ) -> Result<Option<Fid>, ApiError> {
        let sync = self
            .idp_sync
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        match sync {
            Some(sync) => find_after_sync(lookup, &*sync, external_id).await,
            None => Ok(None),
        }
    }

    /// Fixes the `IdP` settings instead of discovering them (tests, and
    /// deployments that configure the `IdP` elsewhere). Returns `false` if the
    /// client exists already.
    pub fn set_idp(&self, settings: IdpSettings) -> bool {
        self.idp.set(Arc::new(OidcClient::new(settings))).is_ok()
    }

    /// Fails with 401 unless the actor behind a session may still sign in.
    pub(crate) async fn ensure_active(&self, actor_fid: &str) -> Result<(), ApiError> {
        let Some(lookup) = self.actors() else {
            return Ok(());
        };
        let fid: Fid = actor_fid
            .parse()
            .map_err(|_| ApiError::new(ErrorCode::Unauthorized))?;
        if lookup.is_active(&fid).await? {
            Ok(())
        } else {
            Err(ApiError::new(ErrorCode::Unauthorized).detail("this account is not active"))
        }
    }

    pub(crate) fn actors(&self) -> Option<Arc<dyn ActorLookup>> {
        self.actors
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The OIDC client: discovery and the client secret of `idp_config` are
    /// read on first use, and a failure is retried on the next call.
    pub(crate) async fn oidc(
        &self,
        config: &crate::Config,
        pool: &PgPool,
    ) -> Result<Arc<OidcClient>, ApiError> {
        self.idp
            .get_or_try_init(|| async {
                let not_ready = |why: &str| {
                    ApiError::new(ErrorCode::Unavailable)
                        .detail(format!("the identity provider is not ready: {why}"))
                };
                let credentials = pocket_id::PgStore(pool.clone());
                let credentials = pocket_id::Store::load(&credentials)
                    .await
                    .map_err(|err| {
                        tracing::warn!(error = %err, "cannot read the IdP credentials");
                        not_ready("credentials unavailable")
                    })?
                    .ok_or_else(|| not_ready("not set up yet"))?;
                let endpoints = discover(config).await.map_err(|err| {
                    tracing::warn!(error = %err, "OIDC discovery failed");
                    not_ready("discovery failed")
                })?;
                Ok(Arc::new(OidcClient::new(IdpSettings {
                    endpoints,
                    client_id: credentials.client_id,
                    client_secret: credentials.client_secret,
                })))
            })
            .await
            .cloned()
    }
}

async fn discover(config: &crate::Config) -> Result<OidcEndpoints, String> {
    if let Some(pocket) = &config.pocket_id {
        return OidcEndpoints::discover(&pocket.public_url, &pocket.url)
            .await
            .map_err(|err| err.to_string());
    }
    let url = config
        .oidc_discovery_url
        .as_deref()
        .ok_or("no OIDC discovery URL is configured")?;
    let document: serde_json::Value = crate::tls::client()
        .get(url)
        .send()
        .await
        .map_err(|err| err.without_url().to_string())?
        .json()
        .await
        .map_err(|err| err.without_url().to_string())?;
    let issuer = document["issuer"]
        .as_str()
        .ok_or("the discovery document has no issuer")?
        .to_owned();
    OidcEndpoints::from_discovery(&document, &issuer, &issuer)
}

/// Percent-encodes per RFC 3986, keeping only unreserved characters.
fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// The SCIM `externalId` for an OIDC identity (core §6.2.1). The bundled
/// Pocket ID provisions its user ID, which is the bare `sub`; any other `IdP`
/// uses the recommended `percent(iss)|percent(sub)`.
#[must_use]
pub fn external_id(iss: &str, sub: &str, bundled_pocket_id: bool) -> String {
    if bundled_pocket_id {
        sub.to_owned()
    } else {
        format!("{}|{}", percent_encode(iss), percent_encode(sub))
    }
}

/// Current UNIX time in seconds.
#[must_use]
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `len` random bytes, base64url without padding.
#[must_use]
pub fn random_string(len: usize) -> String {
    let mut bytes = vec![0u8; len];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// SHA-256 of a secret, for storage.
#[must_use]
pub fn hash_secret(secret: &str) -> Vec<u8> {
    Sha256::digest(secret.as_bytes()).to_vec()
}

/// A fresh HSAT and its storage hash. The token is returned to the client
/// once; only the hash is stored.
#[must_use]
pub fn new_hsat() -> (String, Vec<u8>) {
    let token = format!("{HSAT_PREFIX}{}", random_string(32));
    let hash = hash_secret(&token);
    (token, hash)
}

/// The gateway's authenticator for HSATs (core §6.4). Only active sessions,
/// whose ID-Cert is bound, can open a gateway connection.
#[derive(Clone, Debug)]
pub struct HsatAuthenticator {
    repo: SessionRepo,
    auth: Arc<AuthRuntime>,
}

impl HsatAuthenticator {
    /// Creates the authenticator.
    #[must_use]
    pub fn new(pool: PgPool, auth: Arc<AuthRuntime>) -> Self {
        Self {
            repo: SessionRepo::new(pool),
            auth,
        }
    }
}

impl SessionAuthenticator for HsatAuthenticator {
    fn authenticate<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<SessionKey, AuthError>> {
        Box::pin(async move {
            let session = self
                .repo
                .authenticate(&hash_secret(token))
                .await
                .map_err(|err| AuthError::Unavailable(err.to_string()))?
                .ok_or(AuthError::Invalid)?;
            self.auth
                .ensure_active(&session.actor_fid)
                .await
                .map_err(|err| match err.code() {
                    ErrorCode::Unauthorized => AuthError::Invalid,
                    _ => AuthError::Unavailable("actor lookup failed".into()),
                })?;
            let session_id = session.session_id.ok_or(AuthError::Invalid)?;
            let fid: Fid = session.actor_fid.parse().map_err(|_| AuthError::Invalid)?;
            let session_id: SessionId = session_id.parse().map_err(|_| AuthError::Invalid)?;
            Ok(SessionKey::new(fid, session_id))
        })
    }
}

/// Core §6.11: tells the actor's other sessions about a new session. The
/// ID-Cert issuance route calls it right after
/// `consume_initial_allowance` succeeded, because the event carries the new
/// ID-Cert.
pub async fn announce_new_session(
    state: &AppState,
    fid: &Fid,
    session_id: &SessionId,
    cert: CertPem,
) -> usize {
    let key = SessionKey::new(fid.clone(), session_id.clone());
    state.gateway.hub().announce_new_session(&key, cert).await
}

/// Marks the chat device of an ended session retired and drops its unused key packages.
async fn retire_chat_device(pool: &sqlx::PgPool, fid: &Fid, session: &SessionId) {
    let (fid, session) = (fid.to_string(), session.to_string());
    let result = async {
        sqlx::query("UPDATE chat_devices SET retired = true WHERE fid = $1 AND session_id = $2")
            .bind(&fid)
            .bind(&session)
            .execute(pool)
            .await?;
        sqlx::query("DELETE FROM chat_key_packages WHERE fid = $1 AND session_id = $2")
            .bind(&fid)
            .bind(&session)
            .execute(pool)
            .await
    }
    .await;
    if let Err(err) = result {
        tracing::warn!(error = %err, "could not retire the chat device of a revoked session");
    }
}

/// An actor was deactivated or deleted (SCIM): every session ends at once. The HSATs are
/// revoked, their ID-Certs invalidated (core §9.2), their gateway connections closed and their
/// chat devices retired, so group members remove them at the next reconcile. Chat devices
/// without a session record are retired the same way. (FSATs of a local actor are held by
/// other servers; they stop working through the invalidated certificates.)
pub(crate) async fn end_actor_sessions(state: &AppState, fid: &Fid) {
    use harmony_core::gateway::CloseCode;
    match SessionRepo::new(state.pool.clone())
        .revoke_all(&fid.to_string(), None)
        .await
    {
        Ok(revoked) => terminate_gateway_sessions(state, &revoked).await,
        Err(err) => {
            tracing::error!(error = %err, "could not revoke the sessions of a deactivated actor");
        }
    }
    let left: Result<Vec<String>, sqlx::Error> = sqlx::query_scalar(
        "UPDATE chat_devices SET retired = true WHERE fid = $1 AND NOT retired RETURNING session_id",
    )
    .bind(fid.to_string())
    .fetch_all(&state.pool)
    .await;
    for session in left.unwrap_or_default() {
        let Ok(session_id) = session.parse::<SessionId>() else {
            continue;
        };
        let _ = sqlx::query("DELETE FROM chat_key_packages WHERE fid = $1 AND session_id = $2")
            .bind(fid.to_string())
            .bind(&session)
            .execute(&state.pool)
            .await;
        let key = SessionKey::new(fid.clone(), session_id);
        if let Some(hooks) = state.gateway.hooks() {
            hooks.device_retired(&key).await;
        }
        state
            .gateway
            .hub()
            .terminate_session(&key, CloseCode::NotAuthenticated, "account deactivated")
            .await;
    }
}

/// What follows when sessions are revoked: their ID-Certs are invalidated
/// (core §9.2: revoking a session and invalidating its certificate go
/// together, so other servers learn of it through the cache validity
/// information) and their gateway connections are closed, so their tokens
/// stop working there too.
pub(crate) async fn terminate_gateway_sessions(state: &AppState, revoked: &[RevokedSession]) {
    for session in revoked {
        let (Some(session_id), Ok(fid)) = (&session.session_id, session.actor_fid.parse::<Fid>())
        else {
            continue;
        };
        if let Ok(session_id) = session_id.parse::<SessionId>() {
            if let Err(err) = state
                .actor_certs()
                .invalidate_session(&fid, &session_id, unix_now(), None)
                .await
            {
                tracing::error!(error = %err, "could not invalidate the ID-Certs of a revoked session");
            }
            // The device leaves its MLS groups at the next reconcile (harmony-chat §3.2); a
            // device of an ended session never comes back to do it itself.
            retire_chat_device(&state.pool, &fid, &session_id).await;
            disconnect_session(state, &SessionKey::new(fid, session_id)).await;
        }
    }
}

/// Tells the extensions that the session of `key` ended and closes its gateway connection.
pub(crate) async fn disconnect_session(state: &AppState, key: &SessionKey) {
    use harmony_core::gateway::CloseCode;
    if let Some(hooks) = state.gateway.hooks() {
        hooks.device_retired(key).await;
    }
    state
        .gateway
        .hub()
        .terminate_session(key, CloseCode::NotAuthenticated, "session revoked")
        .await;
}

/// Ends the sessions `sessions` of a local actor in the transaction `db`: the records, their
/// ID-Certs and chat devices, as [`terminate_gateway_sessions`] does for a sign-out. The caller
/// calls [`disconnect_session`] for each once it is committed.
pub(crate) async fn end_sessions(
    db: &mut sqlx::PgConnection,
    fid: &str,
    sessions: &[String],
) -> Result<(), sqlx::Error> {
    for sql in [
        "UPDATE sessions SET revoked_at = now() \
         WHERE actor_fid = $1 AND session_id = ANY($2) AND revoked_at IS NULL",
        "UPDATE id_certs SET invalidated_at = extract(epoch FROM now())::bigint \
         WHERE fid = $1 AND session_id = ANY($2) AND invalidated_at IS NULL",
        "UPDATE chat_devices SET retired = true WHERE fid = $1 AND session_id = ANY($2)",
        "DELETE FROM chat_key_packages WHERE fid = $1 AND session_id = ANY($2)",
    ] {
        sqlx::query(sql)
            .bind(fid)
            .bind(sessions)
            .execute(&mut *db)
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use super::*;

    /// Knows `known` only after `sync` ran `appears_after` times.
    struct Lookup {
        syncs: Arc<AtomicUsize>,
        appears_after: usize,
        lookups: Mutex<usize>,
        /// Known to the lookup, but never found (deactivated).
        inactive: bool,
    }

    impl ActorLookup for Lookup {
        fn find_by_external_id<'a>(
            &'a self,
            _external_id: &'a str,
        ) -> BoxFuture<'a, Result<Option<Fid>, ApiError>> {
            Box::pin(async move {
                *self.lookups.lock().unwrap() += 1;
                let known = self.syncs.load(Ordering::SeqCst) >= self.appears_after;
                Ok(known.then(|| "alice@example.org".parse().unwrap()))
            })
        }

        fn is_active<'a>(&'a self, _fid: &'a Fid) -> BoxFuture<'a, Result<bool, ApiError>> {
            Box::pin(async { Ok(true) })
        }

        fn knows_external_id<'a>(
            &'a self,
            _external_id: &'a str,
        ) -> BoxFuture<'a, Result<bool, ApiError>> {
            Box::pin(async move { Ok(self.inactive) })
        }
    }

    struct Sync(Arc<AtomicUsize>);

    impl IdpSync for Sync {
        fn trigger(&self) -> BoxFuture<'_, ()> {
            Box::pin(async {
                self.0.fetch_add(1, Ordering::SeqCst);
            })
        }

        fn poll_every(&self) -> Duration {
            Duration::from_millis(10)
        }

        fn wait(&self) -> Duration {
            Duration::from_millis(200)
        }
    }

    fn lookup(appears_after: usize) -> (Lookup, Sync) {
        let syncs = Arc::new(AtomicUsize::new(0));
        let lookup = Lookup {
            syncs: Arc::clone(&syncs),
            appears_after,
            lookups: Mutex::new(0),
            inactive: false,
        };
        (lookup, Sync(syncs))
    }

    #[tokio::test]
    async fn a_known_but_inactive_identity_is_denied_without_waiting_for_a_sync() {
        let (mut lookup, sync) = lookup(usize::MAX);
        lookup.inactive = true;
        let started = std::time::Instant::now();
        assert!(
            find_after_sync(&lookup, &sync, "dora")
                .await
                .unwrap()
                .is_none()
        );
        assert!(started.elapsed() < Duration::from_millis(100));
        assert_eq!(sync.0.load(Ordering::SeqCst), 0, "no sync was asked for");
    }

    #[tokio::test]
    async fn an_unknown_identity_is_found_once_the_sync_delivered_it() {
        let (lookup, sync) = lookup(1);
        let fid = find_after_sync(&lookup, &sync, "new-user").await.unwrap();
        assert_eq!(fid.unwrap().to_string(), "alice@example.org");
        assert_eq!(sync.0.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn an_identity_the_sync_does_not_deliver_is_denied_after_a_bounded_wait() {
        let (lookup, sync) = lookup(usize::MAX);
        let started = std::time::Instant::now();
        assert!(
            find_after_sync(&lookup, &sync, "ghost")
                .await
                .unwrap()
                .is_none()
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(*lookup.lookups.lock().unwrap() > 1, "must poll");
        assert!(sync.0.load(Ordering::SeqCst) >= 1);
    }

    #[test]
    fn external_id_for_bundled_pocket_id_is_the_bare_sub() {
        assert_eq!(
            external_id("https://id.example.org", "abc-123", true),
            "abc-123"
        );
    }

    #[test]
    fn external_id_for_other_idps_is_percent_encoded_iss_bar_sub() {
        assert_eq!(
            external_id("https://idp.example.com/realm", "user|1 é", false),
            "https%3A%2F%2Fidp.example.com%2Frealm|user%7C1%20%C3%A9"
        );
    }

    #[test]
    fn hsats_are_random_prefixed_and_stored_hashed() {
        let (a, hash_a) = new_hsat();
        let (b, _) = new_hsat();
        assert_ne!(a, b);
        assert!(a.starts_with(HSAT_PREFIX));
        assert_eq!(hash_a, hash_secret(&a));
        assert_ne!(hash_a, a.as_bytes());
        assert_eq!(hash_a.len(), 32);
    }

    #[test]
    fn random_strings_have_the_requested_entropy() {
        assert_eq!(random_string(32).len(), 43);
        assert_ne!(random_string(32), random_string(32));
    }
}
