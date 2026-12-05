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
    fid::Fid,
    keys::SigningKey,
    message::{VerificationState, certificate_status},
};

use super::{
    peers::{CertBundle, PeerError, Peers},
    policy::ServerPolicy,
};
use crate::identity::now_secs;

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

#[derive(Default)]
struct Cache {
    actors: HashMap<(String, String), ActorEntry>,
    servers: HashMap<String, Vec<CertBundle>>,
    /// Certificates this server was told, with proof, are invalidated:
    /// `(fid, serial)` to the invalidation time.
    revoked: HashMap<(String, String), u64>,
}

/// Fetches, caches and judges other servers' ID-Certs.
pub struct CertResolver {
    peers: RwLock<Arc<dyn Peers>>,
    policy: ServerPolicy,
    cache: Mutex<Cache>,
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
        }
    }

    /// Replaces the peers (tests wire in-process servers here).
    pub fn set_peers(&self, peers: Arc<dyn Peers>) {
        *self.peers.write().unwrap_or_else(PoisonError::into_inner) = peers;
    }

    fn peers(&self) -> Arc<dyn Peers> {
        Arc::clone(&self.peers.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records that `serial` of `fid` was invalidated at `at`, on proof
    /// the caller checked. The certificate is revoked here from now on.
    pub fn mark_invalidated(&self, fid: &Fid, serial: &Serial, at: u64) {
        self.cache().revoked.insert(key(fid, serial), at);
    }

    /// Whether this server was told that the certificate is invalidated.
    #[must_use]
    pub fn is_marked_invalidated(&self, fid: &Fid, serial: &Serial) -> bool {
        self.cache().revoked.contains_key(&key(fid, serial))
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
        if self.is_marked_invalidated(fid, serial) {
            return CertStatus::Revoked;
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
                self.cache().actors.insert(key(fid, serial), entry);
                status
            }
            Err(PeerError::NotFound) => CertStatus::Rejected,
            Err(PeerError::Invalid(why)) => {
                tracing::warn!(fid = %fid, "invalid certificate answer: {why}");
                CertStatus::Rejected
            }
            Err(PeerError::Unreachable(why)) => {
                tracing::warn!(domain = fid.domain(), "cannot fetch certificate: {why}");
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
        let homes = self.home_certs(fid.domain(), now).await?;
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
        self.cache().servers.insert(domain.to_owned(), all.clone());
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
