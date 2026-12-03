// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Foreign server access tokens (core §6.4, §6.8): the sessions of actors of
//! other servers on this server.
//!
//! A token is `fsat_` and 32 random bytes, stored only as its SHA-256. Each
//! token belongs to one ID-Cert, so to one device `(fid, session_id)`, and a
//! device has one active token. A token is accepted while its ID-Cert is
//! `currentVerified` according to the certificate cache, so a revocation at
//! the home server ends it within the cache window, or at once when the
//! invalidation reaches this server.

use std::sync::Arc;

use harmony_core::{fid::Fid, session_id::SessionId};
use sqlx::{PgPool, Row, postgres::PgRow};
use uuid::Uuid;

use super::{
    policy::ServerPolicy,
    resolver::{CertResolver, CertStatus},
};
use crate::{
    auth::{hash_secret, random_string},
    gateway::{AuthError, BoxFuture, SessionAuthenticator, SessionKey},
    identity::now_secs,
};

/// Prefix of foreign server access tokens.
pub const FSAT_PREFIX: &str = "fsat_";
/// Longest an FSAT lives, even if its certificate would last longer.
pub const FSAT_MAX_LIFETIME_SECS: u64 = 30 * 24 * 3600;

/// A fresh FSAT and its storage hash.
#[must_use]
pub fn new_fsat() -> (String, Vec<u8>) {
    let token = format!("{FSAT_PREFIX}{}", random_string(32));
    let hash = hash_secret(&token);
    (token, hash)
}

/// An active foreign session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForeignSession {
    /// Record handle.
    pub id: Uuid,
    /// The actor.
    pub fid: Fid,
    /// The device's session ID.
    pub session_id: SessionId,
    /// Decimal serial of the ID-Cert the token belongs to.
    pub cert_serial: String,
    /// When the token expires, UNIX seconds.
    pub expires_at: u64,
}

fn session(row: &PgRow) -> Result<ForeignSession, sqlx::Error> {
    let bad = |what: &str| sqlx::Error::Decode(format!("stored {what} is invalid").into());
    let fid: String = row.try_get("fid")?;
    let session_id: String = row.try_get("session_id")?;
    let expires: i64 = row.try_get("expires_at")?;
    Ok(ForeignSession {
        id: row.try_get("id")?,
        fid: fid.parse().map_err(|_| bad("fid"))?,
        session_id: session_id.parse().map_err(|_| bad("session id"))?,
        cert_serial: row.try_get("cert_serial")?,
        expires_at: u64::try_from(expires).unwrap_or(0),
    })
}

fn secs(t: u64) -> i64 {
    i64::try_from(t).unwrap_or(i64::MAX)
}

const COLUMNS: &str = "id, fid, session_id, cert_serial, expires_at";

/// What a new foreign session needs.
#[derive(Debug)]
pub struct NewForeignSession<'a> {
    /// The actor.
    pub fid: &'a Fid,
    /// The device's session ID.
    pub session_id: &'a SessionId,
    /// Decimal serial of the ID-Cert.
    pub cert_serial: &'a str,
    /// SHA-256 of the token.
    pub token_hash: &'a [u8],
    /// Expiry, UNIX seconds.
    pub expires_at: u64,
}

/// The foreign session and challenge tables.
#[derive(Clone, Debug)]
pub struct FsatRepo {
    pool: PgPool,
}

impl FsatRepo {
    /// Creates the repository.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Stores a challenge nonce until `expires_at`.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn create_challenge(&self, nonce: &str, expires_at: u64) -> Result<(), sqlx::Error> {
        sqlx::query("INSERT INTO key_trial_challenges (nonce, expires_at) VALUES ($1, $2)")
            .bind(nonce)
            .bind(secs(expires_at))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Uses a challenge once. `false` if it is unknown, expired or used.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn consume_challenge(&self, nonce: &str, now: u64) -> Result<bool, sqlx::Error> {
        Ok(sqlx::query(
            "UPDATE key_trial_challenges SET used_at = $2 \
             WHERE nonce = $1 AND used_at IS NULL AND expires_at >= $2",
        )
        .bind(nonce)
        .bind(secs(now))
        .execute(&self.pool)
        .await?
        .rows_affected()
            == 1)
    }

    /// Stores a session, ending the device's previous one: a session has one
    /// active access token (core §6.4).
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn create(&self, new: &NewForeignSession<'_>, now: u64) -> Result<Uuid, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "UPDATE foreign_sessions SET revoked_at = $3, revoked_reason = 'replaced' \
             WHERE fid = $1 AND session_id = $2 AND revoked_at IS NULL",
        )
        .bind(new.fid.to_string())
        .bind(new.session_id.as_str())
        .bind(secs(now))
        .execute(&mut *tx)
        .await?;
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO foreign_sessions (id, fid, domain, session_id, cert_serial, token_hash, \
             created_at, expires_at, checked_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $7)",
        )
        .bind(id)
        .bind(new.fid.to_string())
        .bind(new.fid.domain())
        .bind(new.session_id.as_str())
        .bind(new.cert_serial)
        .bind(new.token_hash)
        .bind(secs(now))
        .bind(secs(new.expires_at))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    /// The active session of a token.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn find(
        &self,
        token_hash: &[u8],
        now: u64,
    ) -> Result<Option<ForeignSession>, sqlx::Error> {
        let row = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM foreign_sessions \
             WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > $2"
        ))
        .bind(token_hash)
        .bind(secs(now))
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(session).transpose()
    }

    /// Ends one session.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn revoke(&self, id: Uuid, reason: &str, now: u64) -> Result<(), sqlx::Error> {
        sqlx::query(
            "UPDATE foreign_sessions SET revoked_at = $2, revoked_reason = $3 \
             WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(id)
        .bind(secs(now))
        .bind(reason)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Ends the sessions that use one ID-Cert, and returns them.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn revoke_cert(
        &self,
        fid: &Fid,
        cert_serial: &str,
        reason: &str,
        now: u64,
    ) -> Result<Vec<ForeignSession>, sqlx::Error> {
        let rows = sqlx::query(&format!(
            "UPDATE foreign_sessions SET revoked_at = $3, revoked_reason = $4 \
             WHERE fid = $1 AND cert_serial = $2 AND revoked_at IS NULL RETURNING {COLUMNS}"
        ))
        .bind(fid.to_string())
        .bind(cert_serial)
        .bind(secs(now))
        .bind(reason)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(session).collect()
    }

    /// Notes that a session's certificate was confirmed current.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn touch_checked(&self, id: Uuid, now: u64) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE foreign_sessions SET checked_at = $2 WHERE id = $1")
            .bind(id)
            .bind(secs(now))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Active sessions whose status was last confirmed before `before`, or
    /// that have expired.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn due_for_check(
        &self,
        before: u64,
        now: u64,
    ) -> Result<Vec<(ForeignSession, bool)>, sqlx::Error> {
        let rows = sqlx::query(&format!(
            "SELECT {COLUMNS}, (expires_at <= $2) AS expired FROM foreign_sessions \
             WHERE revoked_at IS NULL AND (checked_at < $1 OR expires_at <= $2) \
             ORDER BY checked_at LIMIT 500"
        ))
        .bind(secs(before))
        .bind(secs(now))
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|r| Ok((session(r)?, r.try_get::<bool, _>("expired")?)))
            .collect()
    }

    /// Whether the device `(fid, session_id)` has an active session.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn has_active(&self, fid: &Fid, session_id: &SessionId) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM foreign_sessions \
             WHERE fid = $1 AND session_id = $2 AND revoked_at IS NULL)",
        )
        .bind(fid.to_string())
        .bind(session_id.as_str())
        .fetch_one(&self.pool)
        .await
    }
}

/// The gateway's and the chat routes' authenticator for FSATs.
#[derive(Clone, Debug)]
pub struct FsatAuthenticator {
    repo: FsatRepo,
    resolver: Arc<CertResolver>,
    policy: ServerPolicy,
}

impl FsatAuthenticator {
    /// Creates the authenticator.
    #[must_use]
    pub fn new(repo: FsatRepo, resolver: Arc<CertResolver>, policy: ServerPolicy) -> Self {
        Self {
            repo,
            resolver,
            policy,
        }
    }
}

impl SessionAuthenticator for FsatAuthenticator {
    fn authenticate<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<SessionKey, AuthError>> {
        Box::pin(async move {
            if !token.starts_with(FSAT_PREFIX) {
                return Err(AuthError::Invalid);
            }
            let now = now_secs();
            let unavailable = |err: sqlx::Error| AuthError::Unavailable(err.to_string());
            let found = self
                .repo
                .find(&hash_secret(token), now)
                .await
                .map_err(unavailable)?
                .ok_or(AuthError::Invalid)?;
            if !self.policy.permits(found.fid.domain()) {
                return Err(AuthError::Invalid);
            }
            let serial = harmony_core::certs::Serial::from_decimal(&found.cert_serial)
                .ok_or(AuthError::Invalid)?;
            match self.resolver.actor_status(&found.fid, &serial, false).await {
                CertStatus::Current(_) => Ok(SessionKey::new(found.fid, found.session_id)),
                CertStatus::Revoked | CertStatus::Rejected => {
                    // The sweeper tells the gateway; here the token just stops working.
                    self.repo
                        .revoke(found.id, "certificate no longer valid", now)
                        .await
                        .map_err(unavailable)?;
                    Err(AuthError::Invalid)
                }
                CertStatus::Unavailable => Err(AuthError::Unavailable(
                    "the actor's home server cannot be reached".into(),
                )),
            }
        })
    }
}

/// Dispatches by token prefix: FSATs to the foreign sessions, everything else
/// to the home server's HSATs. Baseline tokens are not accepted anywhere.
#[derive(Clone)]
pub struct TokenAuthenticator {
    hsat: Arc<dyn SessionAuthenticator>,
    fsat: Arc<dyn SessionAuthenticator>,
}

impl TokenAuthenticator {
    /// Combines the two authenticators.
    #[must_use]
    pub fn new(hsat: Arc<dyn SessionAuthenticator>, fsat: Arc<dyn SessionAuthenticator>) -> Self {
        Self { hsat, fsat }
    }
}

impl std::fmt::Debug for TokenAuthenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenAuthenticator").finish_non_exhaustive()
    }
}

impl SessionAuthenticator for TokenAuthenticator {
    fn authenticate<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<SessionKey, AuthError>> {
        if token.starts_with(FSAT_PREFIX) {
            self.fsat.authenticate(token)
        } else {
            self.hsat.authenticate(token)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fsats_are_random_prefixed_and_stored_hashed() {
        let (a, hash) = new_fsat();
        let (b, _) = new_fsat();
        assert_ne!(a, b);
        assert!(a.starts_with(FSAT_PREFIX));
        assert_eq!(hash, hash_secret(&a));
        assert_eq!(hash.len(), 32);
    }
}
