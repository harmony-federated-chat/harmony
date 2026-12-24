// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The real [`ChatCerts`]: which key signed a chat write, and whether the
//! certificate is `currentVerified` (core §9.5.3, harmony-chat §4.8.1).
//!
//! Actors of this server are looked up in the database; this server is their
//! home server, so a stored, not invalidated, unexpired certificate that
//! verifies against its own certificate is current. Actors of other servers go
//! through the certificate cache (§9.6, §9.7).

use std::sync::Arc;

use harmony_core::{certs::Serial, fid::Fid, session_id::SessionId};
use sqlx::PgPool;

use super::resolver::{CertResolver, CertStatus};
use crate::{
    chat::{CertLookup, ChatCerts},
    gateway::BoxFuture,
    identity::{ActorCertRepo, ServerIdentity, now_secs},
};

/// Certificate lookup for chat, local and foreign.
pub struct FederatedCerts {
    pool: PgPool,
    domain: String,
    identity: Option<Arc<ServerIdentity>>,
    resolver: Arc<CertResolver>,
}

impl FederatedCerts {
    /// A lookup for the server `domain` with its `identity` (without it,
    /// local certificates cannot be judged and stay unverifiable).
    #[must_use]
    pub fn new(
        pool: PgPool,
        domain: String,
        identity: Option<Arc<ServerIdentity>>,
        resolver: Arc<CertResolver>,
    ) -> Self {
        Self {
            pool,
            domain,
            identity,
            resolver,
        }
    }

    async fn local(&self, fid: &Fid, session: &SessionId, serial: &Serial) -> CertLookup {
        let Some(identity) = &self.identity else {
            return CertLookup::Unverifiable;
        };
        let found = match ActorCertRepo::new(self.pool.clone())
            .by_serial(serial)
            .await
        {
            Ok(found) => found,
            Err(err) => {
                tracing::warn!(error = %err, "certificate lookup failed");
                return CertLookup::Unverifiable;
            }
        };
        let now = now_secs();
        match found {
            Some((owner, owner_session, stored))
                if &owner == fid
                    && &owner_session == session
                    && stored.invalidated_at.is_none_or(|t| t > now)
                    && stored.cert.verify(&identity.cert(), now).is_ok() =>
            {
                CertLookup::Verified(stored.cert.public_key().clone())
            }
            _ => CertLookup::Rejected,
        }
    }

    /// The sessions of a local actor with the keys of their valid certificates. A session has more
    /// than one after a renewal.
    async fn keys_of(&self, fid: &str) -> Vec<(String, harmony_core::keys::VerifyingKey)> {
        let (Some(identity), Ok(fid)) = (&self.identity, fid.parse::<Fid>()) else {
            return Vec::new();
        };
        let all = match ActorCertRepo::new(self.pool.clone()).all_of(&fid).await {
            Ok(all) => all,
            Err(err) => {
                tracing::warn!(error = %err, "certificate lookup failed");
                return Vec::new();
            }
        };
        let (now, server) = (now_secs(), identity.cert());
        all.into_iter()
            .filter(|c| c.invalidated_at.is_none_or(|t| t > now))
            .filter(|c| c.cert.verify(&server, now).is_ok())
            .filter_map(|c| {
                Some((
                    c.cert.session_id()?.to_string(),
                    c.cert.public_key().clone(),
                ))
            })
            .collect()
    }

    async fn foreign(&self, fid: &Fid, session: &SessionId, serial: &Serial) -> CertLookup {
        match self.resolver.actor_status(fid, serial, false).await {
            CertStatus::Current(resolved) if resolved.cert.session_id() == Some(session) => {
                CertLookup::Verified(resolved.cert.public_key().clone())
            }
            CertStatus::Current(_) | CertStatus::Revoked | CertStatus::Rejected => {
                CertLookup::Rejected
            }
            CertStatus::Unavailable => CertLookup::Unverifiable,
        }
    }
}

impl FederatedCerts {
    /// The key of a foreign certificate this server holds a copy of and that was valid when
    /// saved: the cache, else the copy stored when its session started (core §11.2.3). The home
    /// server cannot be asked; the certificate must belong to `session`, be inside its validity
    /// period now, verify against the home server certificate saved with it, and not be known
    /// to be invalidated.
    async fn degraded(
        &self,
        fid: &Fid,
        session: &SessionId,
        serial: &Serial,
    ) -> Option<harmony_core::keys::VerifyingKey> {
        if fid.host().eq_ignore_ascii_case(&self.domain)
            || self.resolver.is_marked_invalidated(fid, serial).await
        {
            return None;
        }
        let (cert, home) = match self.resolver.known(fid, serial) {
            Some(known) => known,
            None => super::continuity::saved_cert(&self.pool, fid, serial).await?,
        };
        let now = now_secs();
        (cert.session_id() == Some(session)
            && cert.fid() == Some(fid)
            && cert.verify(&home, now).is_ok()
            && home.verify_self_signed(now).is_ok())
        .then(|| cert.public_key().clone())
    }
}

impl ChatCerts for FederatedCerts {
    fn session_keys<'a>(
        &'a self,
        fid: &'a str,
    ) -> BoxFuture<'a, Vec<(String, harmony_core::keys::VerifyingKey)>> {
        Box::pin(self.keys_of(fid))
    }

    fn lookup_degraded<'a>(
        &'a self,
        fid: &'a str,
        session_id: &'a str,
        serial: &'a str,
    ) -> BoxFuture<'a, Option<harmony_core::keys::VerifyingKey>> {
        Box::pin(async move {
            let (Ok(fid), Ok(session), Some(serial)) = (
                fid.parse::<Fid>(),
                session_id.parse::<SessionId>(),
                Serial::from_decimal(serial),
            ) else {
                return None;
            };
            self.degraded(&fid, &session, &serial).await
        })
    }

    fn lookup<'a>(
        &'a self,
        fid: &'a str,
        session_id: &'a str,
        serial: &'a str,
    ) -> BoxFuture<'a, CertLookup> {
        Box::pin(async move {
            let (Ok(fid), Ok(session), Some(serial)) = (
                fid.parse::<Fid>(),
                session_id.parse::<SessionId>(),
                Serial::from_decimal(serial),
            ) else {
                return CertLookup::Rejected;
            };
            if fid.host().eq_ignore_ascii_case(&self.domain) {
                self.local(&fid, &session, &serial).await
            } else {
                self.foreign(&fid, &session, &serial).await
            }
        })
    }
}
