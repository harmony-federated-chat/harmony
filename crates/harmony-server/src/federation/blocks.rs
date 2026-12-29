// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Servers an administrator blocks while this one runs: stored in `server_blocks`, held by the
//! shared [`ServerPolicy`](super::ServerPolicy), and what a block does at once.

use std::collections::BTreeSet;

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
        let block: Block = {
            let _changing = state.federation.blocking.lock().await;
            let block = sqlx::query_as(
                "INSERT INTO server_blocks (domain, subdomains, note, created_by, created_at) \
                 VALUES ($1, $2, $3, $4, $5) ON CONFLICT (domain) DO UPDATE SET \
                 subdomains = EXCLUDED.subdomains, note = EXCLUDED.note \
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
            block
        };
        enforce(&state).await?;
        // A narrowed block lets subdomains back in.
        if !block.subdomains {
            readmit(&state, &block.domain).await?;
        }
        Ok(block)
    });
    task.await.map_err(|err| {
        BlockError::Database(sqlx::Error::Protocol(format!("blocking failed: {err}")))
    })?
}

/// Removes an added block. What it ended does not come back: people sign in again.
///
/// # Errors
///
/// See [`BlockError`].
pub async fn delete(state: &AppState, server: &str) -> Result<(), BlockError> {
    let domain = domain_of(server)?;
    {
        let _changing = state.federation.blocking.lock().await;
        let removed = sqlx::query("DELETE FROM server_blocks WHERE domain = $1")
            .bind(&domain)
            .execute(&state.pool)
            .await?
            .rows_affected();
        if removed == 0 {
            return Err(if state.federation.policy.configured(&domain) {
                BlockError::NotBlocked
            } else {
                BlockError::Configured
            });
        }
        reload(state).await?;
    }
    readmit(state, &domain).await?;
    Ok(())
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
/// sessions, calls, push, their waiting message requests and their places in MLS groups.
/// Memberships, DMs and history stay. Safe to run again.
///
/// # Errors
///
/// The database error.
pub async fn enforce(state: &AppState) -> Result<(), sqlx::Error> {
    let fids: Vec<String> = sqlx::query_scalar(
        "SELECT fid FROM foreign_sessions WHERE revoked_at IS NULL \
         UNION SELECT fid FROM chat_group_members \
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
    let mut keys: BTreeSet<(String, String)> = end_connections(state)
        .await
        .into_iter()
        .map(|k| (k.fid.to_string(), k.session.to_string()))
        .collect();
    keys.extend(revoked);
    for sql in [
        "DELETE FROM chat_push_subscriptions WHERE fid = ANY($1)",
        "DELETE FROM chat_inbox WHERE from_fid = ANY($1)",
        "UPDATE chat_leases SET used = true WHERE device_fid = ANY($1) AND NOT used",
    ] {
        sqlx::query(sql).bind(&shut).execute(&state.pool).await?;
    }
    let Some(hooks) = state.gateway.hooks() else {
        return Ok(());
    };
    let mut done = BTreeSet::new();
    for (fid, session) in keys {
        let (Ok(parsed), Ok(session)) = (fid.parse::<Fid>(), session.parse::<SessionId>()) else {
            continue;
        };
        hooks
            .device_retired(&SessionKey::new(parsed, session))
            .await;
        done.insert(fid);
    }
    // Those without a session here still have devices in groups.
    for fid in shut.iter().filter(|f| !done.contains(*f)) {
        hooks.actor_changed(fid).await;
    }
    Ok(())
}

/// Has the groups of the people of `domain` and below looked at again, so that those admitted
/// once more are let into them.
async fn readmit(state: &AppState, domain: &str) -> Result<(), sqlx::Error> {
    let Some(hooks) = state.gateway.hooks() else {
        return Ok(());
    };
    let fids: Vec<String> = sqlx::query_scalar(
        "SELECT fid FROM (SELECT fid FROM chat_members UNION SELECT fid FROM chat_dm_recipients) p, \
         LATERAL (SELECT regexp_replace(split_part(p.fid, '@', 2), ':[0-9]+$', '') AS d) s \
         WHERE s.d = $1 OR right(s.d, length($1) + 1) = '.' || $1",
    )
    .bind(domain)
    .fetch_all(&state.pool)
    .await?;
    for fid in fids.iter().filter(|f| admits(state, f)) {
        hooks.actor_changed(fid).await;
    }
    Ok(())
}
