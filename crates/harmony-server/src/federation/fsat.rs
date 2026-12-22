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

use harmony_core::{certs::IdCert, fid::Fid, gateway::ContinuityProfile, session_id::SessionId};
use sqlx::{PgPool, Row, postgres::PgRow};
use uuid::Uuid;

use super::{
    policy::ServerPolicy,
    resolver::{CertResolver, CertStatus},
};
use crate::{
    repo::sessions::MAX_OPEN_STARTS,
    auth::{hash_secret, random_string},
    gateway::{AuthError, AuthenticatedSession, BoxFuture, SessionAuthenticator, SessionKey},
    identity::now_secs,
};

/// Prefix of foreign server access tokens.
pub const FSAT_PREFIX: &str = "fsat_";
/// Prefix of baseline server access tokens (core §6.4, §11.2.1). Not `bsat_`: that is the
/// prefix of bot keys (core §6.9).
pub const BSAT_PREFIX: &str = "fbsat_";
/// Longest an FSAT lives, even if its certificate would last longer.
pub const FSAT_MAX_LIFETIME_SECS: u64 = 30 * 24 * 3600;
/// Longest a BSAT lives.
pub const BSAT_MAX_LIFETIME_SECS: u64 = 30 * 24 * 3600;

/// Which kind of token a foreign session has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenKind {
    /// A foreign server access token.
    Fsat,
    /// A baseline server access token: the baseline profile only.
    Bsat,
}

impl TokenKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Fsat => "fsat",
            Self::Bsat => "bsat",
        }
    }
}

/// A fresh BSAT and its storage hash.
#[must_use]
pub fn new_bsat() -> (String, Vec<u8>) {
    let token = format!("{BSAT_PREFIX}{}", random_string(32));
    let hash = hash_secret(&token);
    (token, hash)
}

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
    /// FSAT or BSAT.
    pub kind: TokenKind,
    /// The continuity profile the session was last told it is in.
    pub continuity: Option<ContinuityProfile>,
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
        kind: match row.try_get::<String, _>("token_kind")?.as_str() {
            "bsat" => TokenKind::Bsat,
            _ => TokenKind::Fsat,
        },
        continuity: row
            .try_get::<Option<String>, _>("continuity")?
            .as_deref()
            .and_then(ContinuityProfile::parse),
    })
}

fn secs(t: u64) -> i64 {
    i64::try_from(t).unwrap_or(i64::MAX)
}

const COLUMNS: &str = "id, fid, session_id, cert_serial, expires_at, token_kind, continuity";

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
    /// FSAT or BSAT.
    pub kind: TokenKind,
    /// The profile the session starts in (a BSAT session starts in baseline).
    pub continuity: Option<ContinuityProfile>,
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

    /// Stores a challenge nonce until `expires_at`. Beyond [`MAX_OPEN_STARTS`] unused ones the
    /// oldest are forgotten, which can only make their key trial fail.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn create_challenge(&self, nonce: &str, expires_at: u64) -> Result<(), sqlx::Error> {
        sqlx::query(
            "DELETE FROM key_trial_challenges WHERE nonce IN (SELECT nonce \
             FROM key_trial_challenges WHERE used_at IS NULL ORDER BY expires_at DESC OFFSET $1)",
        )
        .bind(MAX_OPEN_STARTS - 1)
        .execute(&self.pool)
        .await?;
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

    /// Whether the device has a session in use, full or baseline, that was made with a newer
    /// certificate than `cert` (after a key rotation, which keeps the session ID). Newer is the
    /// later start of validity, then the higher serial number.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn has_session_of_a_newer_cert(
        &self,
        fid: &Fid,
        session_id: &str,
        cert: &IdCert,
        now: u64,
    ) -> Result<bool, sqlx::Error> {
        let others: Vec<Option<String>> = sqlx::query_scalar(
            "SELECT c.cert_pem FROM foreign_sessions s LEFT JOIN foreign_certs c \
             ON c.fid = s.fid AND c.cert_serial = s.cert_serial \
             WHERE s.fid = $1 AND s.session_id = $2 AND s.cert_serial <> $3 \
             AND s.revoked_at IS NULL AND s.expires_at > $4",
        )
        .bind(fid.to_string())
        .bind(session_id)
        .bind(cert.serial().to_decimal())
        .bind(secs(now))
        .fetch_all(&self.pool)
        .await?;
        let age = |c: &IdCert| {
            let serial = c.serial().as_be_bytes();
            (c.validity().not_before, serial.len(), serial.to_vec())
        };
        // A session whose certificate cannot be read counts as newer.
        Ok(others.into_iter().any(|pem| {
            pem.and_then(|pem| IdCert::from_pem(&pem).ok())
                .is_none_or(|other| age(&other) > age(cert))
        }))
    }

    /// Whether a session of the certificate was moved to the baseline profile (§11.2.2), which
    /// leaves the actor able to get a BSAT for it.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn was_downgraded(&self, fid: &Fid, cert_serial: &str) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM foreign_sessions WHERE fid = $1 AND cert_serial = $2 \
             AND token_kind = 'fsat' AND continuity = 'baseline')",
        )
        .bind(fid.to_string())
        .bind(cert_serial)
        .fetch_one(&self.pool)
        .await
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
             created_at, expires_at, checked_at, token_kind, continuity) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $7, $9, $10)",
        )
        .bind(id)
        .bind(new.fid.to_string())
        .bind(new.fid.host())
        .bind(new.session_id.as_str())
        .bind(new.cert_serial)
        .bind(new.token_hash)
        .bind(secs(now))
        .bind(secs(new.expires_at))
        .bind(new.kind.as_str())
        .bind(new.continuity.map(ContinuityProfile::as_str))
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
             WHERE fid = $1 AND cert_serial = $2 AND revoked_at IS NULL AND token_kind = 'fsat' \
             RETURNING {COLUMNS}"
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
             WHERE revoked_at IS NULL AND token_kind = 'fsat' \
             AND (checked_at < $1 OR expires_at <= $2) \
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

    /// Every active session of a kind, oldest first.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn active(&self, kind: TokenKind) -> Result<Vec<ForeignSession>, sqlx::Error> {
        let rows = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM foreign_sessions \
             WHERE revoked_at IS NULL AND token_kind = $1 ORDER BY created_at LIMIT 5000"
        ))
        .bind(kind.as_str())
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(session).collect()
    }

    /// The active FSAT sessions that use one ID-Cert.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn active_for_cert(
        &self,
        fid: &Fid,
        cert_serial: &str,
    ) -> Result<Vec<ForeignSession>, sqlx::Error> {
        let rows = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM foreign_sessions \
             WHERE fid = $1 AND cert_serial = $2 AND revoked_at IS NULL AND token_kind = 'fsat'"
        ))
        .bind(fid.to_string())
        .bind(cert_serial)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(session).collect()
    }

    /// The server addresses this one has held a session or saved a certificate of.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn known_servers(&self) -> Result<Vec<String>, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT split_part(fid, '@', 2) FROM foreign_sessions \
             UNION SELECT split_part(fid, '@', 2) FROM foreign_certs",
        )
        .fetch_all(&self.pool)
        .await
    }

    /// The active session of the device `(fid, session_id)`, whatever its token kind.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn for_device(
        &self,
        fid: &Fid,
        session_id: &SessionId,
    ) -> Result<Option<ForeignSession>, sqlx::Error> {
        let row = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM foreign_sessions \
             WHERE fid = $1 AND session_id = $2 AND revoked_at IS NULL"
        ))
        .bind(fid.to_string())
        .bind(session_id.as_str())
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(session).transpose()
    }

    /// Records the continuity profile a session was told it is in (`None`: normal rules).
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn set_continuity(
        &self,
        id: Uuid,
        profile: Option<ContinuityProfile>,
    ) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE foreign_sessions SET continuity = $2 WHERE id = $1")
            .bind(id)
            .bind(profile.map(ContinuityProfile::as_str))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Moves the session from the continuity profile `from` to `to`, only if it still is in
    /// `from`. Returns whether this call made the change: of several concurrent transitions
    /// (the periodic sweep and another caller), exactly one wins and announces it.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn swap_continuity(
        &self,
        id: Uuid,
        from: Option<ContinuityProfile>,
        to: Option<ContinuityProfile>,
    ) -> Result<bool, sqlx::Error> {
        let done = sqlx::query(
            "UPDATE foreign_sessions SET continuity = $3 \
             WHERE id = $1 AND continuity IS NOT DISTINCT FROM $2",
        )
        .bind(id)
        .bind(from.map(ContinuityProfile::as_str))
        .bind(to.map(ContinuityProfile::as_str))
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// The database pool.
    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Whether the device `(fid, session_id)` has an active session.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn has_active(&self, fid: &Fid, session_id: &SessionId) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM foreign_sessions \
             WHERE fid = $1 AND session_id = $2 AND revoked_at IS NULL AND token_kind = 'fsat')",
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
        Box::pin(async move { Ok(self.authenticate_session(token).await?.key) })
    }

    fn authenticate_session<'a>(
        &'a self,
        token: &'a str,
    ) -> BoxFuture<'a, Result<AuthenticatedSession, AuthError>> {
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
                .filter(|f| f.kind == TokenKind::Fsat)
                .ok_or(AuthError::Invalid)?;
            if !self.policy.permits(found.fid.domain()) {
                return Err(AuthError::Invalid);
            }
            let serial = harmony_core::certs::Serial::from_decimal(&found.cert_serial)
                .ok_or(AuthError::Invalid)?;
            let session = |continuity| AuthenticatedSession {
                key: SessionKey::new(found.fid.clone(), found.session_id.clone()),
                continuity,
            };
            match self.resolver.actor_status(&found.fid, &serial, false).await {
                CertStatus::Current(_) => Ok(session(None)),
                CertStatus::Revoked | CertStatus::Rejected => {
                    // A session in continuity mode is downgraded to baseline by the
                    // continuity sweep (core §11.2.2), which needs the record. Otherwise the
                    // sweeper tells the gateway; here the token just stops working.
                    if found.continuity.is_none() {
                        self.repo
                            .revoke(found.id, "certificate no longer valid", now)
                            .await
                            .map_err(unavailable)?;
                    }
                    Err(AuthError::Invalid)
                }
                // The cache information ran out and the home server is deemed unreachable: the
                // session is honoured under the restricted profile, or availability if it was
                // upgraded (§11.2.2).
                CertStatus::Unavailable if self.resolver.home_unreachable(&found.fid.host()) => {
                    Ok(session(Some(
                        found.continuity.unwrap_or(ContinuityProfile::Restricted),
                    )))
                }
                CertStatus::Unavailable => Err(AuthError::Unavailable(
                    "the actor's home server cannot be reached".into(),
                )),
            }
        })
    }
}

/// The authenticator for baseline tokens: the baseline profile only (core §11.2.1). The
/// certificate's expiry or revocation does not end such a session, so the certificate is not
/// consulted; the sweep ends it when the certificate validates normally again.
#[derive(Clone, Debug)]
pub struct BsatAuthenticator {
    repo: FsatRepo,
    policy: ServerPolicy,
}

impl BsatAuthenticator {
    /// Creates the authenticator.
    #[must_use]
    pub fn new(repo: FsatRepo, policy: ServerPolicy) -> Self {
        Self { repo, policy }
    }
}

impl SessionAuthenticator for BsatAuthenticator {
    fn authenticate<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<SessionKey, AuthError>> {
        Box::pin(async move { Ok(self.authenticate_session(token).await?.key) })
    }

    fn authenticate_session<'a>(
        &'a self,
        token: &'a str,
    ) -> BoxFuture<'a, Result<AuthenticatedSession, AuthError>> {
        Box::pin(async move {
            if !token.starts_with(BSAT_PREFIX) {
                return Err(AuthError::Invalid);
            }
            let found = self
                .repo
                .find(&hash_secret(token), now_secs())
                .await
                .map_err(|err| AuthError::Unavailable(err.to_string()))?
                .filter(|f| f.kind == TokenKind::Bsat && self.policy.permits(f.fid.domain()))
                .ok_or(AuthError::Invalid)?;
            Ok(AuthenticatedSession {
                key: SessionKey::new(found.fid, found.session_id),
                continuity: Some(ContinuityProfile::Baseline),
            })
        })
    }
}

/// Dispatches by token prefix: FSATs to the foreign sessions, BSATs (if enabled) to the baseline
/// sessions, everything else to the home server's HSATs. Only the gateway enables BSATs: every
/// other route rejects them (core §6.4: a BSAT grants the baseline operations and nothing else).
#[derive(Clone)]
pub struct TokenAuthenticator {
    hsat: Arc<dyn SessionAuthenticator>,
    fsat: Arc<dyn SessionAuthenticator>,
    bsat: Option<Arc<dyn SessionAuthenticator>>,
}

impl TokenAuthenticator {
    /// Combines the two authenticators. Baseline tokens are not accepted.
    #[must_use]
    pub fn new(hsat: Arc<dyn SessionAuthenticator>, fsat: Arc<dyn SessionAuthenticator>) -> Self {
        Self {
            hsat,
            fsat,
            bsat: None,
        }
    }

    /// The same, also accepting baseline tokens.
    #[must_use]
    pub fn with_baseline(mut self, bsat: Arc<dyn SessionAuthenticator>) -> Self {
        self.bsat = Some(bsat);
        self
    }

    fn pick(&self, token: &str) -> Option<&Arc<dyn SessionAuthenticator>> {
        if token.starts_with(FSAT_PREFIX) {
            Some(&self.fsat)
        } else if token.starts_with(BSAT_PREFIX) {
            self.bsat.as_ref()
        } else {
            Some(&self.hsat)
        }
    }
}

impl std::fmt::Debug for TokenAuthenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenAuthenticator").finish_non_exhaustive()
    }
}

impl SessionAuthenticator for TokenAuthenticator {
    fn authenticate<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<SessionKey, AuthError>> {
        match self.pick(token) {
            Some(a) => a.authenticate(token),
            None => Box::pin(async { Err(AuthError::Invalid) }),
        }
    }

    fn authenticate_session<'a>(
        &'a self,
        token: &'a str,
    ) -> BoxFuture<'a, Result<AuthenticatedSession, AuthError>> {
        match self.pick(token) {
            Some(a) => a.authenticate_session(token),
            None => Box::pin(async { Err(AuthError::Invalid) }),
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
