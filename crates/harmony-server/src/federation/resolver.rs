// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The certificate cache of core §9.6 and the freshness rules of §9.7.
//!
//! A foreign actor's ID-Cert is fetched from its home server together with the
//! cache validity information that server signed, and kept until
//! `cacheNotValidAfter` (the home server limits that to
//! `HARMONY_CACHE_TTL_SECS`). After that, or when a caller insists on fresh
//! data, it is fetched again. An invalidation (§9.2) that reaches this server
//! first makes the certificate revoked here for good.
//!
//! The decision itself is `harmony_core::message::certificate_status`.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError, RwLock},
};

use harmony_core::{
    certs::{IdCert, IdCsr, Serial},
    continuity::Reachability,
    fid::Fid,
    keys::SigningKey,
    message::{CacheValidity, VerificationState, certificate_status},
};

use super::make_room;
use super::{
    peers::{CertBundle, PeerError, Peers},
    policy::ServerPolicy,
};
use crate::{gateway::BoxFuture, identity::now_secs};

/// How far back a status query looks, so the home server does not refuse it as
/// "in the future" when its clock is a little behind ours.
const SKEW_SECS: u64 = 5;
/// Server certificates kept per domain (key changes, §9.3).
const SERVERS_PER_DOMAIN: usize = 4;

/// What is known about one actor certificate right now.
#[derive(Clone, Debug)]
pub enum CertStatus {
    /// `currentVerified`: the certificate and the home server's certificate
    /// that vouches for it.
    Current(Box<Resolved>),
    /// Invalidated at the home server (§9.2).
    Revoked,
    /// Unknown, expired, not vouched for, or from a server that is not
    /// allowed to federate here.
    Rejected,
    /// The home server cannot be asked right now.
    Unavailable,
}

/// A certificate that passed [`CertStatus::Current`].
#[derive(Clone, Debug)]
pub struct Resolved {
    /// The actor's certificate.
    pub cert: IdCert,
    /// The home server's certificate that issued it.
    pub home: IdCert,
}

#[derive(Clone)]
struct ActorEntry {
    bundle: CertBundle,
    home: IdCert,
}

/// Entries each of the caches may hold.
const CACHE_CAP: usize = 10_000;

#[derive(Default)]
struct Cache {
    actors: HashMap<(String, String), ActorEntry>,
    servers: HashMap<String, Vec<CertBundle>>,
    /// Certificates this server was told, with proof, are invalidated:
    /// `(fid, serial)` to the invalidation time.
    revoked: HashMap<(String, String), u64>,
}

/// Which home servers answered lately (core §11.2.2).
struct Reach {
    attempts: u32,
    gap: u64,
    servers: Mutex<HashMap<String, Reachability>>,
}

impl Reach {
    fn failed(&self, domain: &str) {
        let mut servers = self.servers.lock().unwrap_or_else(PoisonError::into_inner);
        let domain = domain.to_owned();
        make_room(&mut servers, &domain, CACHE_CAP, |r| !r.is_unreachable());
        servers
            .entry(domain)
            .or_insert_with(|| Reachability::new(self.attempts, self.gap))
            .failed(now_secs());
    }

    fn reached(&self, domain: &str) {
        self.servers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(domain);
    }

    fn unreachable(&self, domain: &str) -> bool {
        self.servers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(domain)
            .is_some_and(Reachability::is_unreachable)
    }
}

/// The peers, noting for every request whether the server answered.
struct Tracked {
    inner: Arc<dyn Peers>,
    reach: Arc<Reach>,
}

impl Tracked {
    fn note<T>(&self, domain: &str, result: &Result<T, PeerError>) {
        match result {
            Err(PeerError::Unreachable(_)) => self.reach.failed(domain),
            // Not asked at all.
            Err(PeerError::Busy) => {}
            _ => self.reach.reached(domain),
        }
    }
}

impl Peers for Tracked {
    fn server_cert<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<CertBundle, PeerError>> {
        Box::pin(async move {
            let result = self.inner.server_cert(domain).await;
            self.note(domain, &result);
            result
        })
    }

    fn actor_certs<'a>(
        &'a self,
        fid: &'a Fid,
        at: Option<u64>,
    ) -> BoxFuture<'a, Result<Vec<CertBundle>, PeerError>> {
        Box::pin(async move {
            let result = self.inner.actor_certs(fid, at).await;
            self.note(&fid.host(), &result);
            result
        })
    }

    fn api_base<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<String, PeerError>> {
        Box::pin(async move {
            let result = self.inner.api_base(domain).await;
            self.note(domain, &result);
            result
        })
    }

    fn redirect_of<'a>(&'a self, fid: &'a Fid) -> BoxFuture<'a, Result<Option<Fid>, PeerError>> {
        Box::pin(async move {
            let result = self.inner.redirect_of(fid).await;
            self.note(&fid.host(), &result);
            result
        })
    }

    fn device_approvals<'a>(
        &'a self,
        fid: &'a Fid,
    ) -> BoxFuture<'a, Result<serde_json::Value, PeerError>> {
        Box::pin(async move {
            let result = self.inner.device_approvals(fid).await;
            self.note(&fid.host(), &result);
            result
        })
    }
}

/// What a point-in-time request (§9.7.2) returned: the cache validity information with the
/// certificates it was checked against.
#[derive(Clone, Debug)]
pub struct Evidence {
    /// The information, its signature verified and its window covering the requested time.
    pub cache: CacheValidity,
    /// The actor's certificate.
    pub cert: IdCert,
    /// The home server certificate that signed `cache`.
    pub home: IdCert,
}

/// Fetches, caches and judges other servers' ID-Certs.
pub struct CertResolver {
    peers: RwLock<Arc<dyn Peers>>,
    policy: ServerPolicy,
    cache: Mutex<Cache>,
    reach: RwLock<Arc<Reach>>,
    store: Option<sqlx::PgPool>,
}

impl std::fmt::Debug for CertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertResolver").finish_non_exhaustive()
    }
}

fn key(fid: &Fid, serial: &Serial) -> (String, String) {
    (fid.to_string(), serial.to_decimal())
}

impl CertResolver {
    /// A resolver that asks `peers` and refuses servers `policy` blocks.
    #[must_use]
    pub fn new(peers: Arc<dyn Peers>, policy: ServerPolicy) -> Self {
        Self {
            peers: RwLock::new(peers),
            policy,
            cache: Mutex::new(Cache::default()),
            reach: RwLock::new(Arc::new(Reach {
                attempts: harmony_core::continuity::UNREACHABLE_ATTEMPTS,
                gap: harmony_core::continuity::ATTEMPT_GAP_SECS,
                servers: Mutex::default(),
            })),
            store: None,
        }
    }

    /// Keeps the invalidation marks in the database, so that they outlast a restart.
    #[must_use]
    pub fn with_store(mut self, pool: sqlx::PgPool) -> Self {
        self.store = Some(pool);
        self
    }

    /// Sets when a home server counts as unreachable: after `attempts` failed requests at least
    /// `gap_secs` apart (core §11.2.2). Forgets earlier attempts.
    pub fn set_unreachable_rule(&self, attempts: u32, gap_secs: u64) {
        *self.reach.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(Reach {
            attempts,
            gap: gap_secs,
            servers: Mutex::default(),
        });
    }

    fn reach(&self) -> Arc<Reach> {
        Arc::clone(&self.reach.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Whether the home server of `domain` is deemed unreachable (core §11.2.2).
    #[must_use]
    pub fn home_unreachable(&self, domain: &str) -> bool {
        self.reach().unreachable(domain)
    }

    /// Makes one attempt to reach the home server of `domain` (its certificate, ignoring the
    /// cache), so that the failed or successful attempt counts. Returns whether it answered.
    pub async fn probe(&self, domain: &str) -> bool {
        if !self.policy.permits(domain) {
            return false;
        }
        !matches!(
            self.peers().server_cert(domain).await,
            Err(PeerError::Unreachable(_) | PeerError::Busy)
        )
    }

    /// The certificate and its home server certificate as the cache has them, whatever their
    /// state, without asking anyone.
    #[must_use]
    pub fn known(&self, fid: &Fid, serial: &Serial) -> Option<(IdCert, IdCert)> {
        self.cache()
            .actors
            .get(&key(fid, serial))
            .map(|e| (e.bundle.cert.clone(), e.home.clone()))
    }

    /// The evidence a point-in-time request for `at` brings: the home server's cache validity
    /// information for `serial`, valid only if its signature verifies and it covers `at`
    /// (core §9.7.2). `Err(Unreachable)` if the home server cannot be asked.
    ///
    /// # Errors
    ///
    /// The peer error: unreachable, or an answer that is no evidence.
    pub async fn evidence_at(
        &self,
        fid: &Fid,
        serial: &Serial,
        at: u64,
    ) -> Result<Evidence, PeerError> {
        if !self.policy.permits(fid.domain()) {
            return Err(PeerError::Invalid("server not allowed".into()));
        }
        let now = now_secs();
        let homes = self.home_certs(&fid.host(), now).await?;
        let bundles = self.peers().actor_certs(fid, Some(at)).await?;
        let bundle = bundles
            .into_iter()
            .find(|b| b.cert.serial() == serial && b.cert.fid() == Some(fid))
            .ok_or(PeerError::NotFound)?;
        if !bundle.cache.covers(at) {
            return Err(PeerError::Invalid("window does not cover the time".into()));
        }
        let home = homes
            .iter()
            .find(|h| bundle.cache.verify(&bundle.cert, &h.cert).is_ok())
            .ok_or_else(|| PeerError::Invalid("cacheSignature does not verify".into()))?;
        Ok(Evidence {
            cache: bundle.cache,
            cert: bundle.cert,
            home: home.cert.clone(),
        })
    }

    /// Replaces the peers (tests wire in-process servers here).
    pub fn set_peers(&self, peers: Arc<dyn Peers>) {
        *self.peers.write().unwrap_or_else(PoisonError::into_inner) = peers;
    }

    /// Keeps fetch places back for the server at `server`, one this server has dealings with.
    pub fn keep_places_for(&self, server: &str) {
        self.peers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .keep_places_for(server);
    }

    /// How other servers are reached.
    pub(crate) fn peers(&self) -> Arc<dyn Peers> {
        Arc::new(Tracked {
            inner: Arc::clone(&self.peers.read().unwrap_or_else(PoisonError::into_inner)),
            reach: self.reach(),
        })
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records that `serial` of `fid` was invalidated at `at`, on proof
    /// the caller checked. The certificate is revoked here from now on.
    pub async fn mark_invalidated(&self, fid: &Fid, serial: &Serial, at: u64) {
        let until = self
            .cached_cert(fid, serial)
            .map(|cert| cert.validity().not_after);
        self.remember_mark(key(fid, serial), at);
        let Some(pool) = &self.store else { return };
        let (fid, serial) = key(fid, serial);
        let saved = sqlx::query(
            "WITH old AS (DELETE FROM foreign_revocations WHERE expires_at < $5) \
             INSERT INTO foreign_revocations (fid, cert_serial, invalidated_at, expires_at) \
             VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
        )
        .bind(fid)
        .bind(serial)
        .bind(i64::try_from(at).unwrap_or(i64::MAX))
        .bind(until.and_then(|t| i64::try_from(t).ok()))
        .bind(i64::try_from(now_secs()).unwrap_or(0))
        .execute(pool)
        .await;
        if let Err(err) = saved {
            tracing::error!(error = %err, "could not save an invalidation notice");
        }
    }

    fn remember_mark(&self, key: (String, String), at: u64) {
        let mut cache = self.cache();
        make_room(&mut cache.revoked, &key, CACHE_CAP, |_| false);
        cache.revoked.insert(key, at);
    }

    async fn marked(&self, fid: &Fid, serial: &Serial) -> Result<bool, sqlx::Error> {
        let key = key(fid, serial);
        if self.cache().revoked.contains_key(&key) {
            return Ok(true);
        }
        let Some(pool) = &self.store else {
            return Ok(false);
        };
        let at: Option<i64> = sqlx::query_scalar(
            "SELECT invalidated_at FROM foreign_revocations WHERE fid = $1 AND cert_serial = $2",
        )
        .bind(&key.0)
        .bind(&key.1)
        .fetch_optional(pool)
        .await?;
        if let Some(at) = at {
            self.remember_mark(key, u64::try_from(at).unwrap_or(0));
        }
        Ok(at.is_some())
    }

    /// Whether this server was told that the certificate is invalidated. `true` if that cannot
    /// be looked up: nothing is then trusted on the strength of an older answer.
    pub async fn is_marked_invalidated(&self, fid: &Fid, serial: &Serial) -> bool {
        self.marked(fid, serial).await.unwrap_or_else(|err| {
            tracing::error!(error = %err, "could not look up invalidation notices");
            true
        })
    }

    /// The certificate as the cache has it, without asking anyone. Used to
    /// check a signed invalidation against the certificate's own key.
    #[must_use]
    pub fn cached_cert(&self, fid: &Fid, serial: &Serial) -> Option<IdCert> {
        self.cache()
            .actors
            .get(&key(fid, serial))
            .map(|e| e.bundle.cert.clone())
    }

    /// The target of the confirmed redirect from `fid` at its home server, if any.
    ///
    /// # Errors
    ///
    /// The peer error if the home server cannot be reached.
    pub async fn redirect_of(&self, fid: &Fid) -> Result<Option<Fid>, PeerError> {
        if !self.policy.permits(fid.domain()) {
            return Ok(None);
        }
        self.peers().redirect_of(fid).await
    }

    /// The API base URL of `domain` (core §5.2), for pointing a client at that server. If the
    /// server's discovery cannot be read, or the policy forbids the domain, the plain
    /// `https://<domain>/.p2/core/v1`.
    pub async fn api_base(&self, domain: &str) -> String {
        if self.policy.permits(domain) {
            match self.peers().api_base(domain).await {
                Ok(base) => return base,
                Err(err) => tracing::debug!(domain, error = %err, "discovery failed"),
            }
        }
        format!("https://{domain}/.p2/core/v1")
    }

    /// Whether `fid` is a valid actor at its home server right now: the server is reachable
    /// and lists at least one active ID-Cert for it (core §12.2.1: redirection targets MUST be
    /// valid actors with reachable home servers).
    ///
    /// # Errors
    ///
    /// The peer error if the home server cannot be reached or answers nonsense.
    pub async fn actor_has_certs(&self, fid: &Fid) -> Result<bool, PeerError> {
        if !self.policy.permits(fid.domain()) {
            return Ok(false);
        }
        match self.peers().actor_certs(fid, None).await {
            Ok(certs) => Ok(!certs.is_empty()),
            Err(PeerError::NotFound) => Ok(false),
            Err(other) => Err(other),
        }
    }

    /// The status of the ID-Cert `serial` of `fid`. With `fresh`, the cache is
    /// bypassed and the home server asked (§6.8: a key trial checks with the
    /// home server); without it, a cache entry is used while the information
    /// the home server signed covers now.
    pub async fn actor_status(&self, fid: &Fid, serial: &Serial, fresh: bool) -> CertStatus {
        if !self.policy.permits(fid.domain()) {
            return CertStatus::Rejected;
        }
        let now = now_secs();
        match self.marked(fid, serial).await {
            Ok(true) => return CertStatus::Revoked,
            Ok(false) => {}
            Err(err) => {
                tracing::error!(error = %err, "could not look up invalidation notices");
                return CertStatus::Unavailable;
            }
        }
        let cached = self.cache().actors.get(&key(fid, serial)).cloned();
        if let Some(entry) = &cached {
            let revoked = entry.bundle.cache.invalidated_at.is_some();
            if revoked || (!fresh && entry.bundle.cache.covers(now)) {
                return judge(entry, now);
            }
        }
        match self.fetch_actor(fid, serial, now).await {
            Ok(entry) => {
                let status = judge(&entry, now_secs());
                let mut cache = self.cache();
                let now = now_secs();
                make_room(&mut cache.actors, &key(fid, serial), CACHE_CAP, |e| {
                    !e.bundle.cache.covers(now)
                });
                cache.actors.insert(key(fid, serial), entry);
                status
            }
            Err(PeerError::NotFound) => CertStatus::Rejected,
            Err(PeerError::Invalid(why)) => {
                tracing::warn!(fid = %fid, "invalid certificate answer: {why}");
                CertStatus::Rejected
            }
            Err(err @ (PeerError::Unreachable(_) | PeerError::Busy)) => {
                tracing::warn!(domain = fid.domain(), "cannot fetch certificate: {err}");
                CertStatus::Unavailable
            }
        }
    }

    async fn fetch_actor(
        &self,
        fid: &Fid,
        serial: &Serial,
        now: u64,
    ) -> Result<ActorEntry, PeerError> {
        let homes = self.home_certs(&fid.host(), now).await?;
        let peers = self.peers();
        let pick = |bundles: Vec<CertBundle>| {
            bundles.into_iter().find(|b| {
                b.cert.serial() == serial
                    && b.cert.fid() == Some(fid)
                    && homes.iter().any(|h| b.cert.verify(&h.cert, now).is_ok())
            })
        };
        // The active ones first; if the certificate is not among them it may
        // have been invalidated, which only a point-in-time query shows.
        let found = match pick(peers.actor_certs(fid, None).await?) {
            Some(bundle) => bundle,
            None => pick(
                peers
                    .actor_certs(fid, Some(now.saturating_sub(SKEW_SECS)))
                    .await?,
            )
            .ok_or(PeerError::NotFound)?,
        };
        let home = homes
            .iter()
            .find(|h| found.cert.verify(&h.cert, now).is_ok())
            .map(|h| h.cert.clone())
            .ok_or_else(|| PeerError::Invalid("no server certificate vouches for it".into()))?;
        Ok(ActorEntry {
            bundle: found,
            home,
        })
    }

    /// The server certificates of `domain` that are valid, newest first,
    /// fetched again when the cache information of the newest has run out.
    async fn home_certs(&self, domain: &str, now: u64) -> Result<Vec<CertBundle>, PeerError> {
        let known = self
            .cache()
            .servers
            .get(domain)
            .cloned()
            .unwrap_or_default();
        if let Some(newest) = known.first()
            && newest.cache.covers(now)
        {
            return Ok(known);
        }
        let bundle = match self.peers().server_cert(domain).await {
            Ok(bundle) => bundle,
            // The answer is unusable but an older one may still be valid.
            Err(err) if known.is_empty() => return Err(err),
            Err(_) => return Ok(known),
        };
        check_server_cert(domain, &bundle, now)?;
        let mut all: Vec<CertBundle> = known
            .into_iter()
            .filter(|b| b.cert.public_key() != bundle.cert.public_key())
            .collect();
        all.insert(0, bundle);
        all.truncate(SERVERS_PER_DOMAIN);
        let mut cache = self.cache();
        let domain = domain.to_owned();
        make_room(&mut cache.servers, &domain, CACHE_CAP, |certs| {
            !certs.first().is_some_and(|c| c.cache.covers(now))
        });
        cache.servers.insert(domain, all.clone());
        Ok(all)
    }
}

fn judge(entry: &ActorEntry, now: u64) -> CertStatus {
    // The home server's clock may run a few seconds ahead of ours; its
    // information then starts in our future. Judge at its start in that case.
    let now = now.max(entry.bundle.cache.not_valid_before.min(now + SKEW_SECS));
    let verdict = certificate_status(
        &entry.bundle.cert,
        &entry.home,
        Some(&entry.bundle.cache),
        now,
    );
    match verdict.state {
        VerificationState::CurrentVerified => CertStatus::Current(Box::new(Resolved {
            cert: entry.bundle.cert.clone(),
            home: entry.home.clone(),
        })),
        VerificationState::Revoked => CertStatus::Revoked,
        _ => CertStatus::Rejected,
    }
}

/// A server certificate must be self-signed, for `domain` (§5.2 point 5), valid now,
/// and its cache information must carry its own signature.
fn check_server_cert(domain: &str, bundle: &CertBundle, now: u64) -> Result<(), PeerError> {
    let invalid = |why: &str| PeerError::Invalid(format!("server certificate: {why}"));
    bundle
        .cert
        .verify_self_signed(now)
        .map_err(|err| PeerError::Invalid(format!("server certificate: {err}")))?;
    let expected = IdCsr::home_server(domain, &SigningKey::from_test_seed([0; 32]))
        .map_err(|_| invalid("not a valid domain"))?;
    if bundle.cert.subject() != expected.subject() {
        return Err(invalid("it is not for the domain asked"));
    }
    bundle
        .cache
        .verify(&bundle.cert, &bundle.cert)
        .map_err(|_| invalid("its cache information is not signed by itself"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Has no place for any fetch.
    struct Full;

    impl Peers for Full {
        fn server_cert<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<CertBundle, PeerError>> {
            Box::pin(async { Err(PeerError::Busy) })
        }

        fn actor_certs<'a>(
            &'a self,
            _: &'a Fid,
            _: Option<u64>,
        ) -> BoxFuture<'a, Result<Vec<CertBundle>, PeerError>> {
            Box::pin(async { Err(PeerError::Busy) })
        }
    }

    #[tokio::test]
    async fn a_fetch_that_got_no_place_does_not_count_against_the_home_server() {
        let policy = ServerPolicy::from_config(&crate::config::FederationConfig::default());
        let resolver = CertResolver::new(Arc::new(Full), policy);
        resolver.set_unreachable_rule(1, 0);
        assert!(!resolver.probe("b.test").await);
        assert!(!resolver.home_unreachable("b.test"));
    }

    #[test]
    fn marks_and_reachability_are_bounded() {
        let policy = ServerPolicy::from_config(&crate::config::FederationConfig::default());
        let resolver = CertResolver::new(Arc::new(Full), policy);
        resolver.set_unreachable_rule(1, 0);
        let reach = resolver.reach();
        for n in 0..CACHE_CAP + 100 {
            reach.failed(&format!("h{n}.test"));
        }
        assert!(reach.servers.lock().unwrap().len() <= CACHE_CAP);
    }
}
