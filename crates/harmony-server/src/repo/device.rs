// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! SQL of the device authorization flow (core §6.10). Device codes arrive hashed.

use sqlx::{PgPool, Row};
use uuid::Uuid;

/// Live (unanswered, unexpired) authorizations the server holds at most, against floods.
pub const MAX_PENDING: i64 = 5000;

/// A pending authorization, as shown to the person who approves it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingDevice {
    /// The authorization's id.
    pub id: Uuid,
    /// What the new device calls itself.
    pub client_hint: Option<String>,
    /// Seconds left to approve.
    pub expires_in: i64,
}

/// The identity the approved device's session takes over from the approving session.
#[derive(Clone, Debug)]
pub struct Approval<'a> {
    /// The approving actor.
    pub fid: &'a str,
    /// The identity provider of the approving session.
    pub iss: &'a str,
    /// Its subject.
    pub sub: &'a str,
    /// The scopes of the approving session.
    pub scopes: &'a str,
    /// The approving session record: the new session counts as signed in by it.
    pub approver: Uuid,
}

/// What a poll finds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Poll {
    /// Not answered yet.
    Pending,
    /// Polled before the interval passed; the interval is now this many seconds.
    SlowDown(i32),
    /// Unknown, expired or already collected: start again.
    Expired,
    /// The person said no.
    Denied,
    /// Approved: the pending session to give a token to. Returned once.
    Approved(Uuid),
}

/// Access to `device_authorizations`.
#[derive(Clone, Debug)]
pub struct DeviceRepo {
    pool: PgPool,
}

impl DeviceRepo {
    /// Creates the repository.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Stores a new authorization. `None` if the server has too many waiting or the user code
    /// is taken (the caller tries another).
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn create(
        &self,
        device_code_hash: &[u8],
        user_code: &str,
        client_hint: Option<&str>,
        ttl_secs: i64,
        interval: i32,
    ) -> Result<Option<Uuid>, sqlx::Error> {
        sqlx::query(
            "DELETE FROM device_authorizations WHERE expires_at < now() - interval '1 hour'",
        )
        .execute(&self.pool)
        .await?;
        // Expired codes free their user code at once.
        sqlx::query(
            "DELETE FROM device_authorizations WHERE status = 'pending' AND expires_at < now()",
        )
        .execute(&self.pool)
        .await?;
        let live: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM device_authorizations WHERE status = 'pending'",
        )
        .fetch_one(&self.pool)
        .await?;
        if live >= MAX_PENDING {
            return Ok(None);
        }
        let id = Uuid::new_v4();
        let inserted = sqlx::query(
            "INSERT INTO device_authorizations (id, device_code_hash, user_code, client_hint, \
             expires_at, poll_interval) VALUES ($1, $2, $3, $4, now() + $5 * interval '1 second', $6)",
        )
        .bind(id)
        .bind(device_code_hash)
        .bind(user_code)
        .bind(client_hint)
        .bind(ttl_secs)
        .bind(interval)
        .execute(&self.pool)
        .await;
        match inserted {
            Ok(_) => Ok(Some(id)),
            Err(err) if super::unique_violation(&err).is_some() => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// The live pending authorization of a canonical user code.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn find_pending(
        &self,
        user_code: &str,
    ) -> Result<Option<PendingDevice>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT id, client_hint, EXTRACT(EPOCH FROM expires_at - now())::bigint AS left \
             FROM device_authorizations \
             WHERE user_code = $1 AND status = 'pending' AND expires_at > now()",
        )
        .bind(user_code)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| {
            Ok(PendingDevice {
                id: row.try_get("id")?,
                client_hint: row.try_get("client_hint")?,
                expires_in: row.try_get("left")?,
            })
        })
        .transpose()
    }

    /// Approves a pending authorization: makes the device's session record, a copy of the
    /// approver's identity without a token, and links it. `None` if it was answered or expired
    /// in the meantime.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn approve(
        &self,
        id: Uuid,
        approval: &Approval<'_>,
    ) -> Result<Option<Uuid>, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        let hint: Option<Option<String>> = sqlx::query_scalar(
            "SELECT client_hint FROM device_authorizations \
             WHERE id = $1 AND status = 'pending' AND expires_at > now() FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(hint) = hint else { return Ok(None) };
        let session = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO sessions (id, actor_fid, oidc_iss, oidc_sub, oidc_scopes, client_hint, \
             sign_in_method, sign_in_approver) VALUES ($1, $2, $3, $4, $5, $6, 'device_flow', $7)",
        )
        .bind(session)
        .bind(approval.fid)
        .bind(approval.iss)
        .bind(approval.sub)
        .bind(approval.scopes)
        .bind(hint)
        .bind(approval.approver)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE device_authorizations SET status = 'approved', approved_by = $2, \
             session_id = $3 WHERE id = $1",
        )
        .bind(id)
        .bind(approval.fid)
        .bind(session)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(session))
    }

    /// Denies a pending authorization. False if it was not pending.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn deny(&self, id: Uuid) -> Result<bool, sqlx::Error> {
        let result = sqlx::query(
            "UPDATE device_authorizations SET status = 'denied' \
             WHERE id = $1 AND status = 'pending' AND expires_at > now()",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    /// One poll of a device code (core §6.10): rate limits it, and hands out an approval once.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn poll(&self, device_code_hash: &[u8]) -> Result<Poll, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "SELECT id, status, session_id, token_issued_at IS NOT NULL AS collected, \
             expires_at <= now() AS expired, poll_interval, \
             COALESCE(now() - last_poll_at < poll_interval * interval '1 second', false) AS fast \
             FROM device_authorizations WHERE device_code_hash = $1 FOR UPDATE",
        )
        .bind(device_code_hash)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Ok(Poll::Expired);
        };
        let id: Uuid = row.try_get("id")?;
        let status: String = row.try_get("status")?;
        let collected: bool = row.try_get("collected")?;
        let expired: bool = row.try_get("expired")?;
        let interval: i32 = row.try_get("poll_interval")?;
        let fast: bool = row.try_get("fast")?;
        if collected || expired {
            return Ok(Poll::Expired);
        }
        if fast {
            let interval = interval + 5;
            sqlx::query(
                "UPDATE device_authorizations SET poll_interval = $2, last_poll_at = now() \
                 WHERE id = $1",
            )
            .bind(id)
            .bind(interval)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(Poll::SlowDown(interval));
        }
        let outcome = match status.as_str() {
            "denied" => Poll::Denied,
            "approved" => {
                sqlx::query(
                    "UPDATE device_authorizations SET token_issued_at = now() WHERE id = $1",
                )
                .bind(id)
                .execute(&mut *tx)
                .await?;
                match row.try_get::<Option<Uuid>, _>("session_id")? {
                    Some(session) => Poll::Approved(session),
                    None => Poll::Expired,
                }
            }
            _ => Poll::Pending,
        };
        sqlx::query("UPDATE device_authorizations SET last_poll_at = now() WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(outcome)
    }
}
