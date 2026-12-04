// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Session queries of the user administration: sessions looked up by the identity provider
//! subject of a person, as an administrator sees them.

use sqlx::Row;
use uuid::Uuid;

use super::{RECORD_COLUMNS, RevokedSession, SessionRepo, USABLE, record, revoked};
use harmony_core::auth::SessionRecord;

impl SessionRepo {
    /// The usable sessions of the person `sub` at `iss`, newest first.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn list_for_sub(
        &self,
        iss: &str,
        sub: &str,
    ) -> Result<Vec<SessionRecord>, sqlx::Error> {
        let rows = sqlx::query(&format!(
            "SELECT {RECORD_COLUMNS} FROM sessions WHERE oidc_iss = $1 AND oidc_sub = $2 \
             AND {USABLE} ORDER BY issued_at DESC, id"
        ))
        .bind(iss)
        .bind(sub)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(|r| record(r, None)).collect()
    }

    /// Revokes one session of the person `sub`. `None` if it is not theirs or already revoked.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn revoke_for_sub(
        &self,
        iss: &str,
        sub: &str,
        id: Uuid,
    ) -> Result<Option<RevokedSession>, sqlx::Error> {
        let row = sqlx::query(
            "UPDATE sessions SET revoked_at = now() \
             WHERE id = $1 AND oidc_iss = $2 AND oidc_sub = $3 AND revoked_at IS NULL \
             RETURNING id, actor_fid, session_id",
        )
        .bind(id)
        .bind(iss)
        .bind(sub)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(revoked).transpose()
    }

    /// Every actor FID the person `sub` ever signed in as (revoked sessions included), so
    /// their chat devices can be retired when the account ends.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn fids_for_sub(&self, iss: &str, sub: &str) -> Result<Vec<String>, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT DISTINCT actor_fid FROM sessions WHERE oidc_iss = $1 AND oidc_sub = $2",
        )
        .bind(iss)
        .bind(sub)
        .fetch_all(&self.pool)
        .await
    }

    /// When each of `subs` last used a session (UNIX seconds); people without one are left out.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn last_seen_by_sub(
        &self,
        iss: &str,
        subs: &[String],
    ) -> Result<Vec<(String, u64)>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT oidc_sub, EXTRACT(EPOCH FROM max(last_seen_at))::bigint AS seen \
             FROM sessions WHERE oidc_iss = $1 AND oidc_sub = ANY($2) AND token_hash IS NOT NULL \
             GROUP BY oidc_sub",
        )
        .bind(iss)
        .bind(subs)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|r| {
                Ok((
                    r.try_get("oidc_sub")?,
                    u64::try_from(r.try_get::<i64, _>("seen")?).unwrap_or(0),
                ))
            })
            .collect()
    }
}
