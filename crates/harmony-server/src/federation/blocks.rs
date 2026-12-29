// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Servers an administrator blocks while this one runs: stored in `server_blocks`, held by the
//! shared [`ServerPolicy`](super::ServerPolicy), and what a block does at once.

use harmony_core::{fid::Fid, gateway::CloseCode, session_id::SessionId};

use crate::{AppState, gateway::SessionKey, identity::now_secs};

/// A block added by an administrator.
#[derive(Clone, Debug, PartialEq, Eq, sqlx::FromRow)]
pub struct Block {
    pub domain: String,
    pub subdomains: bool,
    pub note: Option<String>,
    pub created_by: String,
    /// Unix seconds.
    pub created_at: i64,
}

/// Why a block could not be added or removed.
#[derive(Debug)]
pub enum BlockError {
    /// Not a domain name.
    Invalid,
    /// It would block this server itself.
    Own,
    /// Blocked by the configuration, which only the configuration undoes.
    Configured,
    NotBlocked,
    Database(sqlx::Error),
}

impl From<sqlx::Error> for BlockError {
    fn from(err: sqlx::Error) -> Self {
        Self::Database(err)
    }
}

/// The domain a block of `input` covers: lowercase, a port cut off.
///
/// # Errors
///
/// [`BlockError::Invalid`].
pub fn domain_of(input: &str) -> Result<String, BlockError> {
    let host = input.trim().to_ascii_lowercase();
    harmony_core::fid::split_host(&host).map_err(|_| BlockError::Invalid)?;
    Ok(harmony_core::fid::without_port(&host).to_owned())
}

/// The added blocks, by domain.
///
/// # Errors
///
/// The database error.
pub async fn all(pool: &sqlx::PgPool) -> Result<Vec<Block>, sqlx::Error> {
    sqlx::query_as(
        "SELECT domain, subdomains, note, created_by, created_at FROM server_blocks \
         ORDER BY domain",
    )
    .fetch_all(pool)
    .await
}

/// Puts the stored blocks into the policy. Call before anything is served.
///
/// # Errors
///
/// The database error.
pub async fn load(state: &AppState) -> Result<(), sqlx::Error> {
    let _changing = state.federation.blocking.lock().await;
    reload(state).await
}

async fn reload(state: &AppState) -> Result<(), sqlx::Error> {
    let blocks = all(&state.pool).await?;
    state
        .federation
        .policy
        .set_added(blocks.into_iter().map(|b| (b.domain, b.subdomains)));
    Ok(())
}

/// Blocks a server, or changes its block, and ends what it has here.
///
/// # Errors
///
/// See [`BlockError`].
pub async fn put(
    state: &AppState,
    server: &str,
    subdomains: bool,
    note: Option<&str>,
    by: &str,
) -> Result<Block, BlockError> {
    let domain = domain_of(server)?;
    let own = state.config.domain.to_ascii_lowercase();
    let own = harmony_core::fid::without_port(&own);
    if own == domain || (subdomains && own.ends_with(&format!(".{domain}"))) {
        return Err(BlockError::Own);
    }
    // Spawned: a caller that goes away must not leave the block half applied.
    let (state, note, by) = (state.clone(), note.map(str::to_owned), by.to_owned());
    let task = tokio::spawn(async move {
        // Held until everybody is cut off: a quick unblock must not overtake that.
        let (block, shut, keys) = {
            let _changing = state.federation.blocking.lock().await;
            let block: Block = sqlx::query_as(
                "INSERT INTO server_blocks (domain, subdomains, note, created_by, created_at) \
                 VALUES ($1, $2, $3, $4, $5) ON CONFLICT (domain) DO UPDATE SET \
                 subdomains = EXCLUDED.subdomains, note = EXCLUDED.note, \
                 created_by = EXCLUDED.created_by, created_at = EXCLUDED.created_at \
                 RETURNING domain, subdomains, note, created_by, created_at",
            )
            .bind(&domain)
            .bind(subdomains)
            .bind(note)
            .bind(by)
            .bind(i64::try_from(now_secs()).unwrap_or(i64::MAX))
            .fetch_one(&state.pool)
            .await?;
            reload(&state).await?;
            let (shut, keys) = cut(&state).await?;
            (block, shut, keys)
        };
        announce(&state, &shut, &keys).await?;
        Ok(block)
    });
    task.await.map_err(|err| {
        BlockError::Database(sqlx::Error::Protocol(format!("blocking failed: {err}")))
    })?
}

/// Removes an added block. What it ended does not come back: people sign in again, and their
/// devices are let into the groups then.
///
/// # Errors
///
/// See [`BlockError`].
pub async fn delete(state: &AppState, server: &str) -> Result<(), BlockError> {
    let domain = domain_of(server)?;
    // Spawned: a caller that goes away must not leave the policy behind the database.
    let state = state.clone();
    let task = tokio::spawn(async move {
        let _changing = state.federation.blocking.lock().await;
        let removed = sqlx::query("DELETE FROM server_blocks WHERE domain = $1")
            .bind(&domain)
            .execute(&state.pool)
            .await?
            .rows_affected();
        reload(&state).await?;
        match removed {
            0 if state.federation.policy.configured(&domain) => Err(BlockError::NotBlocked),
            0 => Err(BlockError::Configured),
            _ => Ok(()),
        }
    });
    task.await.map_err(|err| {
        BlockError::Database(sqlx::Error::Protocol(format!("unblocking failed: {err}")))
    })?
}

/// Whether the server-wide policy admits `fid`. Actors of this server always are.
#[must_use]
pub fn admits(state: &AppState, fid: &str) -> bool {
    fid.rsplit_once('@').is_none_or(|(_, host)| {
        host.eq_ignore_ascii_case(&state.config.domain) || state.federation.policy.permits(host)
    })
}

/// Ends the connections of everybody the policy no longer admits. Only looks at what is in
/// memory, so it is cheap enough to run often. Returns their sessions.
pub async fn end_connections(state: &AppState) -> Vec<SessionKey> {
    let hub = state.gateway.hub();
    let keys: Vec<SessionKey> = hub
        .session_keys()
        .into_iter()
        .filter(|k| !admits(state, &k.fid.to_string()))
        .collect();
    for key in &keys {
        hub.terminate_session(key, CloseCode::NotAuthenticated, "server blocked")
            .await;
    }
    keys
}

/// Ends everything that people of servers the policy does not admit have here: connections,
/// sessions, calls, push, their waiting requests and their places in MLS groups. Memberships,
/// DMs and history stay. Safe to run again.
///
/// # Errors
///
/// The database error.
pub async fn enforce(state: &AppState) -> Result<(), sqlx::Error> {
    let (shut, keys) = {
        let _changing = state.federation.blocking.lock().await;
        cut(state).await?
    };
    announce(state, &shut, &keys).await
}

/// Tells the extensions of those [`cut`] shut out.
async fn announce(
    state: &AppState,
    shut: &[String],
    keys: &[SessionKey],
) -> Result<(), sqlx::Error> {
    let Some(hooks) = state.gateway.hooks() else {
        return Ok(());
    };
    for key in keys {
        hooks.device_shut_out(key).await;
    }
    // Once for each group, however many of its members are gone.
    let groups: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT group_id FROM chat_group_members WHERE fid = ANY($1)")
            .bind(shut)
            .fetch_all(&state.pool)
            .await?;
    for group in groups {
        hooks.group_changed(&group).await;
    }
    Ok(())
}

/// The part of [`enforce`] that is quick enough to do before serving: what is stored. The
/// groups are reconciled when their members connect.
///
/// # Errors
///
/// The database error.
pub async fn cut_off(state: &AppState) -> Result<(), sqlx::Error> {
    let _changing = state.federation.blocking.lock().await;
    cut(state).await.map(drop)
}

/// With `blocking` held. Returns who is shut out of what is stored, and the sessions that were ended.
async fn cut(state: &AppState) -> Result<(Vec<String>, Vec<SessionKey>), sqlx::Error> {
    let fids: Vec<String> = sqlx::query_scalar(
        "SELECT fid FROM foreign_sessions WHERE revoked_at IS NULL \
         UNION SELECT fid FROM chat_devices \
         UNION SELECT fid FROM chat_group_members \
         UNION SELECT fid FROM chat_dm_recipients \
         UNION SELECT fid FROM chat_push_subscriptions \
         UNION SELECT from_fid FROM chat_inbox \
         UNION SELECT device_fid FROM chat_leases WHERE NOT used",
    )
    .fetch_all(&state.pool)
    .await?;
    let shut: Vec<String> = fids.into_iter().filter(|f| !admits(state, f)).collect();
    let revoked: Vec<(String, String)> = sqlx::query_as(
        "UPDATE foreign_sessions SET revoked_at = $2, revoked_reason = 'server blocked' \
         WHERE fid = ANY($1) AND revoked_at IS NULL RETURNING fid, session_id",
    )
    .bind(&shut)
    .bind(i64::try_from(now_secs()).unwrap_or(i64::MAX))
    .fetch_all(&state.pool)
    .await?;
    for sql in [
        // Not retired, which is for good: a device is let back when it signs in again.
        "UPDATE chat_devices SET shut_out = true WHERE fid = ANY($1) AND NOT shut_out",
        "DELETE FROM chat_push_subscriptions WHERE fid = ANY($1)",
        "DELETE FROM chat_inbox WHERE from_fid = ANY($1)",
        "UPDATE chat_leases SET used = true WHERE device_fid = ANY($1) AND NOT used",
    ] {
        sqlx::query(sql).bind(&shut).execute(&state.pool).await?;
    }
    let mut keys = end_connections(state).await;
    keys.extend(revoked.into_iter().filter_map(|(fid, session)| {
        let (fid, session) = (fid.parse::<Fid>().ok()?, session.parse::<SessionId>().ok()?);
        Some(SessionKey::new(fid, session))
    }));
    drop_requests(state, &shut).await?;
    Ok((shut, keys))
}

/// Deletes the DMs hosted here that only wait for an answer to people who are shut out.
async fn drop_requests(state: &AppState, shut: &[String]) -> Result<(), sqlx::Error> {
    let Some(hooks) = state.gateway.hooks() else {
        return Ok(());
    };
    let waiting: Vec<String> = sqlx::query_scalar(
        "SELECT channel_id FROM chat_dm_recipients GROUP BY channel_id \
         HAVING bool_or(NOT accepted) AND bool_or(accepted) \
         AND bool_and(fid = ANY($1) OR NOT accepted)",
    )
    .bind(shut)
    .fetch_all(&state.pool)
    .await?;
    for channel in waiting {
        hooks.request_dropped(&channel).await;
    }
    Ok(())
}
