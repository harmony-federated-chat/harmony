// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The home server's own identity: its Ed25519 key and self-signed ID-Cert for
//! the visible domain (core §4.3, §9.3), the cache validity information it
//! signs for certificates it serves (§9.7.1), and the actor certificate
//! issuance behind the `/.p2/core/v1/idcert/` routes (§6.7, §9.1).
//!
//! The private key lives in a file in the data directory (or comes from the
//! environment) and is never stored in the database or logged. The certificate
//! is stored in the database and renewed with the same key before it expires.

mod authorizer;
mod cache;
mod key;
mod store;

use std::{
    fmt,
    sync::{Arc, PoisonError, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use harmony_core::{
    certs::{CertError, IdCert, IdCsr, Serial, ValidityPeriod},
    gateway::{CertPem, Envelope, ServerCertificateChange, ServerPayload},
    keys::{SigningKey, VerifyingKey},
};
use sqlx::PgPool;

use crate::{
    config::{Config, IdentityConfig},
    error::{ApiError, ErrorCode},
    gateway::{BoxFuture, GatewayHub, Greeter, SessionKey},
};

pub use authorizer::{
    InitialGrant, IssuanceAuthorizer, IssuanceDecision, RejectAll, SensitiveActionRequest,
    SharedAuthorizer,
};
pub use cache::{CacheInfo, CacheInfoJson, decimal, signing_string};
pub use key::{KeyOrigin, KeySource, load_or_create as load_or_create_key};
pub use store::{ActorCertRepo, CertChange, ServerCertRepo, StoredCert};

/// How often the background task checks whether the server certificate is due
/// for renewal.
const RENEWAL_CHECK_INTERVAL: Duration = Duration::from_secs(3600);

/// Why the identity could not be set up or used.
#[derive(Debug)]
pub enum IdentityError {
    /// The key could not be read, parsed or written. The text contains no key
    /// material.
    Key(String),
    /// A certificate could not be built or decoded.
    Cert(String),
    /// A certificate for this session already exists.
    SessionExists,
    /// The database failed.
    Db(sqlx::Error),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Key(why) => write!(f, "server key: {why}"),
            Self::Cert(why) => write!(f, "server certificate: {why}"),
            Self::SessionExists => f.write_str("a certificate for this session already exists"),
            Self::Db(err) => write!(f, "database: {err}"),
        }
    }
}

impl std::error::Error for IdentityError {}

impl From<sqlx::Error> for IdentityError {
    fn from(err: sqlx::Error) -> Self {
        Self::Db(err)
    }
}

impl From<CertError> for IdentityError {
    fn from(err: CertError) -> Self {
        Self::Cert(err.to_string())
    }
}

impl From<IdentityError> for ApiError {
    fn from(err: IdentityError) -> Self {
        match err {
            IdentityError::SessionExists => Self::new(ErrorCode::Conflict)
                .detail("an ID-Cert for this session ID already exists"),
            IdentityError::Db(err) => err.into(),
            other => {
                tracing::error!(error = %other, "identity error");
                Self::new(ErrorCode::Internal)
            }
        }
    }
}

/// The current time in seconds since the Unix epoch.
#[must_use]
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The home server's key and current certificate.
pub struct ServerIdentity {
    key: SigningKey,
    cert: RwLock<IdCert>,
    domain: String,
    settings: IdentityConfig,
}

impl fmt::Debug for ServerIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerIdentity")
            .field("domain", &self.domain)
            .field("public_key", &self.key.verifying_key())
            .finish_non_exhaustive()
    }
}

impl ServerIdentity {
    /// An identity from an existing key and its certificate, without any
    /// persistence. Production code uses [`ServerIdentity::load`].
    #[must_use]
    pub fn new(key: SigningKey, cert: IdCert, domain: &str, settings: IdentityConfig) -> Self {
        Self {
            key,
            cert: RwLock::new(cert),
            domain: domain.to_owned(),
            settings,
        }
    }

    /// Loads the key (generating and storing it on the first start) and the
    /// certificate from the database, and issues a new self-signed one if there
    /// is none, or if the stored one does not fit the key and domain, has
    /// expired or is due for renewal.
    ///
    /// # Errors
    ///
    /// Any [`IdentityError`]. A key that exists but cannot be read is an error
    /// and is never replaced.
    pub async fn load(
        config: &Config,
        pool: &PgPool,
        now: u64,
    ) -> Result<Arc<Self>, IdentityError> {
        let settings = &config.identity;
        let (key, origin) = key::load_or_create(&KeySource {
            pem: settings.key.as_ref(),
            file: &settings.key_file,
        })?;
        match origin {
            KeyOrigin::Generated => tracing::info!(
                path = %settings.key_file.display(),
                "generated a new home server identity key"
            ),
            KeyOrigin::File => tracing::info!(
                path = %settings.key_file.display(),
                "loaded the home server identity key"
            ),
            KeyOrigin::Env => {
                tracing::info!("using the home server identity key from HARMONY_SERVER_KEY");
            }
        }
        let repo = ServerCertRepo::new(pool.clone());
        let stored = repo.get().await?;
        let reason = match &stored {
            None => Some("none stored"),
            Some(cert) => why_replace(cert, &key, &config.domain, settings, now),
        };
        let cert = match (stored, reason) {
            (Some(cert), None) => {
                tracing::info!(domain = %config.domain, "home server ID-Cert is current");
                cert
            }
            (_, reason) => {
                let serial = repo.next_serial().await?;
                let cert = self_signed(&key, &config.domain, serial, now, settings)?;
                repo.replace(&cert).await?;
                tracing::info!(
                    domain = %config.domain,
                    reason = reason.unwrap_or("none stored"),
                    "issued a new home server ID-Cert"
                );
                cert
            }
        };
        Ok(Arc::new(Self::new(
            key,
            cert,
            &config.domain,
            settings.clone(),
        )))
    }

    fn due(&self, cert: &IdCert, now: u64) -> bool {
        is_due(cert, &self.settings, now)
    }

    fn write_cert(&self) -> std::sync::RwLockWriteGuard<'_, IdCert> {
        self.cert.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Issues a new self-signed certificate with the same key, stores it and
    /// makes it current.
    async fn issue_new(&self, repo: &ServerCertRepo, now: u64) -> Result<(), IdentityError> {
        let serial = repo.next_serial().await?;
        let cert = self_signed(&self.key, &self.domain, serial, now, &self.settings)?;
        repo.replace(&cert).await?;
        *self.write_cert() = cert;
        Ok(())
    }

    /// Renews the certificate if it is within the configured time of its
    /// expiry. Returns whether it did.
    ///
    /// # Errors
    ///
    /// Any [`IdentityError`]; the old certificate stays in use.
    pub async fn renew_if_due(
        &self,
        repo: &ServerCertRepo,
        now: u64,
    ) -> Result<bool, IdentityError> {
        if !self.due(&self.cert(), now) {
            return Ok(false);
        }
        self.issue_new(repo, now).await?;
        tracing::info!(domain = %self.domain, "renewed the home server ID-Cert");
        Ok(true)
    }

    /// Starts the background task that renews the certificate before it
    /// expires and tells every connected client about the new one (§9.3).
    pub fn spawn_renewal(
        self: &Arc<Self>,
        pool: PgPool,
        hub: GatewayHub,
    ) -> tokio::task::JoinHandle<()> {
        let identity = Arc::clone(self);
        let repo = ServerCertRepo::new(pool);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(RENEWAL_CHECK_INTERVAL);
            loop {
                ticker.tick().await;
                let now = now_secs();
                match identity.renew_if_due(&repo, now).await {
                    Ok(true) => {
                        let told = hub
                            .announce_server_cert_change(CertPem(identity.cert().to_pem()), now)
                            .await;
                        tracing::info!(told, "announced the new home server ID-Cert");
                    }
                    Ok(false) => {}
                    Err(err) => tracing::error!(
                        error = %err,
                        "renewing the home server ID-Cert failed; will retry"
                    ),
                }
            }
        })
    }

    /// The current certificate.
    #[must_use]
    pub fn cert(&self) -> IdCert {
        self.cert
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The public identity key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    /// Signs cache validity information for `serial` (§9.7.1).
    #[must_use]
    pub fn cache_info(
        &self,
        serial: &Serial,
        not_valid_before: u64,
        not_valid_after: u64,
        invalidated_at: Option<u64>,
    ) -> CacheInfo {
        let text = signing_string(serial, not_valid_before, not_valid_after, invalidated_at);
        CacheInfo {
            not_valid_before,
            not_valid_after,
            signature: self.key.sign(text.as_bytes()).to_bytes(),
            invalidated_at,
        }
    }

    /// Cache validity information for a certificate valid during `validity`,
    /// whose window starts at `at` and lasts the configured TTL, but not
    /// beyond the certificate itself.
    #[must_use]
    pub fn cache_info_at(
        &self,
        serial: &Serial,
        validity: ValidityPeriod,
        at: u64,
        invalidated_at: Option<u64>,
    ) -> CacheInfo {
        let end = at
            .saturating_add(self.settings.cache_ttl.as_secs())
            .min(validity.not_after.max(at));
        self.cache_info(serial, at, end, invalidated_at)
    }

    /// Issues an actor certificate from a CSR that was already validated and
    /// authorised, valid from `now` for the configured lifetime, but not beyond
    /// the server certificate.
    ///
    /// # Errors
    ///
    /// The [`CertError`] of the library, for example a CSR for another domain.
    pub fn issue_actor(&self, csr: &IdCsr, serial: Serial, now: u64) -> Result<IdCert, CertError> {
        let server = self.cert();
        let not_before = now.max(server.validity().not_before);
        let not_after = now
            .saturating_add(self.settings.actor_cert_lifetime.as_secs())
            .min(server.validity().not_after);
        IdCert::issue(
            csr,
            &server,
            &self.key,
            serial,
            ValidityPeriod {
                not_before,
                not_after,
            },
            now,
        )
    }

    /// The configured time to live of cache validity information.
    #[must_use]
    pub const fn cache_ttl(&self) -> Duration {
        self.settings.cache_ttl
    }
}

fn self_signed(
    key: &SigningKey,
    domain: &str,
    serial: Serial,
    now: u64,
    settings: &IdentityConfig,
) -> Result<IdCert, IdentityError> {
    let csr = IdCsr::home_server(domain, key)?;
    let validity = ValidityPeriod {
        not_before: now,
        not_after: now.saturating_add(settings.server_cert_lifetime.as_secs()),
    };
    Ok(IdCert::self_sign(&csr, key, serial, validity)?)
}

/// Why `cert` must be replaced, or `None` if it can stay.
fn why_replace(
    cert: &IdCert,
    key: &SigningKey,
    domain: &str,
    settings: &IdentityConfig,
    now: u64,
) -> Option<&'static str> {
    let Ok(csr) = IdCsr::home_server(domain, key) else {
        return Some("cannot build the request");
    };
    if cert.public_key() != &key.verifying_key() {
        Some("the identity key changed")
    } else if cert.subject() != csr.subject() {
        Some("the domain changed")
    } else if cert.verify_self_signed(now).is_err() {
        Some("the stored certificate is not valid")
    } else if is_due(cert, settings, now) {
        Some("it is close to expiry")
    } else {
        None
    }
}

fn is_due(cert: &IdCert, settings: &IdentityConfig, now: u64) -> bool {
    now.saturating_add(settings.server_cert_renew_before.as_secs()) >= cert.validity().not_after
}

/// How long a server certificate change is told to clients that connect later.
const CHANGE_RETENTION_SECS: u64 = 30 * 24 * 3600;

/// Tells sessions that identify what happened to the server certificate while
/// they were away (§9.3: a client that was offline MUST be informed upon
/// reconnection). A client that already knows the certificate ignores it.
#[derive(Clone, Debug)]
pub struct CertChangeGreeter {
    repo: ServerCertRepo,
}

impl CertChangeGreeter {
    /// A greeter that reads the recorded changes from the database.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self {
            repo: ServerCertRepo::new(pool),
        }
    }
}

impl Greeter for CertChangeGreeter {
    fn greet<'a>(&'a self, _: &'a SessionKey) -> BoxFuture<'a, Vec<Envelope>> {
        Box::pin(async move {
            let since = now_secs().saturating_sub(CHANGE_RETENTION_SECS);
            match self.repo.changes_since(since).await {
                Ok(changes) => changes
                    .into_iter()
                    .map(|c| {
                        ServerPayload::ServerCertificateChange(ServerCertificateChange {
                            cert: CertPem(c.cert_pem),
                            old_invalid_since: c.old_invalid_since,
                        })
                        .to_envelope(None)
                    })
                    .collect(),
                Err(err) => {
                    tracing::warn!(error = %err, "cannot read the server certificate changes");
                    Vec::new()
                }
            }
        })
    }
}
