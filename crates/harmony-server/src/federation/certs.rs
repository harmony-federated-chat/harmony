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

impl ChatCerts for FederatedCerts {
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
            if fid.domain().eq_ignore_ascii_case(&self.domain) {
                self.local(&fid, &session, &serial).await
            } else {
                self.foreign(&fid, &session, &serial).await
            }
        })
    }
}
