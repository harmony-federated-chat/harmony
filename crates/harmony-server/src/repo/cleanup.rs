// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Removing what sign-ins and challenges leave behind, so that the tables do not only grow.

use sqlx::PgPool;

/// How often [`spawn_sweeper`] runs. An expired login attempt, and with it the code verifier of
/// the identity provider, stays at most this much longer.
const PERIOD: std::time::Duration = std::time::Duration::from_secs(60);

/// The most sign-ins that stay open. Anyone may start one, so beyond this the oldest make room
/// rather than new ones being refused: a flood has to replace all of them within the seconds a
/// person takes to sign in. Kept here, not at each start, which would walk the whole table.
const MAX_OPEN_SIGN_INS: i64 = 500_000;

/// A session nobody can use any more: revoked or expired for 30 days, and one of the same actor
/// and account that was used later stays, as the account's actors and last use are read from
/// these rows. Or one whose token was never collected.
const DEAD_SESSION: &str = "((s.token_hash IS NULL AND s.issued_at < now() - interval '1 day') \
     OR ((s.revoked_at < now() - interval '30 days' \
          OR s.id_cert_expires_at < now() - interval '30 days' \
          OR (s.id_cert_expires_at IS NULL AND s.issued_at < now() - interval '30 days')) \
         AND EXISTS (SELECT 1 FROM sessions n WHERE n.oidc_iss = s.oidc_iss \
             AND n.oidc_sub = s.oidc_sub AND n.actor_fid = s.actor_fid \
             AND n.token_hash IS NOT NULL AND n.issued_at > s.issued_at \
             AND n.last_seen_at >= s.last_seen_at))) \
     AND NOT EXISTS (SELECT 1 FROM auth_codes c WHERE c.session_id = s.id) \
     AND NOT EXISTS (SELECT 1 FROM device_authorizations d WHERE d.session_id = s.id) \
     AND NOT EXISTS (SELECT 1 FROM sessions a WHERE a.sign_in_approver = s.id)";

/// Deletes expired login attempts, challenges and authorization codes, dead sessions, and the
/// oldest login attempts above [`MAX_OPEN_SIGN_INS`].
/// Sensitive action nonces that were used are kept (core §6.6.1).
///
/// # Errors
///
/// The database error.
pub async fn sweep_expired(pool: &PgPool) -> Result<(), sqlx::Error> {
    for statement in [
        "DELETE FROM login_attempts WHERE expires_at < now()",
        "DELETE FROM key_trial_challenges WHERE expires_at < extract(epoch FROM now())",
        "DELETE FROM sensitive_challenges WHERE used_at IS NULL AND expires_at < now()",
        // A used code is kept for a day, so that a second use still ends its session.
        "DELETE FROM auth_codes WHERE expires_at < now() \
         AND (used_at IS NULL OR expires_at < now() - interval '1 day')",
        // Sessions of other servers' actors, long expired. One moved to the baseline profile
        // stays: a later key trial asks about it.
        "DELETE FROM foreign_sessions WHERE expires_at < extract(epoch FROM now()) - 90 * 86400 \
         AND revoked_at IS NOT NULL AND continuity IS DISTINCT FROM 'baseline'",
    ] {
        sqlx::query(statement).execute(pool).await?;
    }
    sqlx::query(
        "DELETE FROM login_attempts WHERE state_hash IN (SELECT state_hash \
         FROM login_attempts ORDER BY expires_at DESC OFFSET $1)",
    )
    .bind(MAX_OPEN_SIGN_INS - 1)
    .execute(pool)
    .await?;
    sqlx::query(&format!(
        "WITH dead AS (SELECT s.id FROM sessions s WHERE {DEAD_SESSION}), \
         keys AS (DELETE FROM bot_sessions WHERE session_id IN (SELECT id FROM dead)) \
         DELETE FROM sessions WHERE id IN (SELECT id FROM dead)"
    ))
    .execute(pool)
    .await?;
    Ok(())
}

/// Runs [`sweep_expired`] now and then every minute on a background task.
pub(crate) fn spawn_sweeper(pool: PgPool) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(PERIOD);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if let Err(err) = sweep_expired(&pool).await {
                tracing::warn!(error = %err, "cannot remove expired rows");
            }
        }
    })
}
