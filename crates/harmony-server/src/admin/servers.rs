// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The other servers seen here, and blocking them ([`crate::federation::blocks`]).

use std::collections::BTreeMap;

use axum::{
    Json,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
};

use super::{
    admin, bad_field,
    dto::{BlockBody, ListQuery, ServerDto, ServerListDto},
    step_up,
};
use crate::{
    AppState,
    auth::AuthSession,
    error::{ApiError, ErrorCode},
    federation::blocks::{self, Block, BlockError},
};

/// The longest note on a block, in characters.
const MAX_NOTE: usize = 500;

/// What is stored about other servers, one row per domain without port. `$1` is this server.
const SEEN: &str = "\
WITH seen (fid, at) AS ( \
    SELECT fid, NULL::bigint FROM chat_members \
    UNION ALL SELECT fid, NULL FROM chat_dm_recipients \
    UNION ALL SELECT fid, NULL FROM chat_profiles \
    UNION ALL SELECT fid, last_seen / 1000 FROM chat_devices \
    UNION ALL SELECT fid, GREATEST(created_at, checked_at) FROM foreign_sessions \
    UNION ALL SELECT fid, saved_at FROM foreign_certs \
    UNION ALL SELECT from_fid, created_at / 1000 FROM chat_inbox \
), people AS ( \
    SELECT fid, max(at) AS at FROM seen \
    WHERE position('@' IN fid) > 0 AND lower(split_part(fid, '@', 2)) <> $1 GROUP BY fid \
), members AS (SELECT DISTINCT fid FROM chat_members), \
servers AS ( \
    SELECT regexp_replace(lower(split_part(p.fid, '@', 2)), ':[0-9]+$', '') AS domain, \
        count(*) AS people, count(m.fid) AS members, max(p.at) AS last_seen \
    FROM people p LEFT JOIN members m ON m.fid = p.fid GROUP BY 1 \
), reported (fid) AS ( \
    SELECT author FROM chat_reports \
    UNION ALL SELECT from_fid FROM chat_dm_request_reports \
    UNION ALL SELECT '@' || domain FROM chat_server_reports \
), reports AS ( \
    SELECT regexp_replace(lower(split_part(fid, '@', 2)), ':[0-9]+$', '') AS domain, \
        count(*) AS reports \
    FROM reported \
    WHERE position('@' IN fid) > 0 AND lower(split_part(fid, '@', 2)) <> $1 GROUP BY 1 \
) \
SELECT domain, COALESCE(people, 0), COALESCE(members, 0), COALESCE(reports, 0), last_seen \
FROM servers FULL JOIN reports USING (domain)";

/// Every server seen or blocked: most reports first, then most people.
async fn servers(state: &AppState) -> Result<Vec<ServerDto>, ApiError> {
    let own = state.config.domain.to_ascii_lowercase();
    let rows: Vec<(String, i64, i64, i64, Option<i64>)> = sqlx::query_as(SEEN)
        .bind(&own)
        .fetch_all(&state.pool)
        .await?;
    let added: BTreeMap<String, Block> = blocks::all(&state.pool)
        .await?
        .into_iter()
        .map(|b| (b.domain.clone(), b))
        .collect();
    let mut list: BTreeMap<String, ServerDto> = rows
        .into_iter()
        .map(|(domain, people, members, reports, last_seen)| {
            let dto = ServerDto {
                people,
                members,
                reports,
                last_seen_at: last_seen,
                ..ServerDto::new(domain.clone())
            };
            (domain, dto)
        })
        .collect();
    let configured = state.federation.config.block.iter();
    for domain in configured
        .map(|d| harmony_core::fid::without_port(d))
        .chain(added.keys().map(String::as_str))
    {
        list.entry(domain.to_owned())
            .or_insert_with(|| ServerDto::new(domain.to_owned()));
    }
    let policy = &state.federation.policy;
    let mut list: Vec<ServerDto> = list.into_values().collect();
    for server in &mut list {
        let block = policy
            .added_block(&server.domain)
            .and_then(|d| added.get(&d));
        if let Some(block) = block {
            server.blocked = "admin";
            server.subdomains = Some(block.subdomains);
            server.covered_by = Some(block.domain.clone());
            server.note.clone_from(&block.note);
            server.by = Some(block.created_by.clone());
            server.at = Some(block.created_at);
        }
        // The configuration's block is the one that cannot be lifted here.
        if !policy.configured(&server.domain) {
            server.blocked = "config";
        }
    }
    list.sort_by(|a, b| (b.reports, b.people, &a.domain).cmp(&(a.reports, a.people, &b.domain)));
    Ok(list)
}

pub(super) async fn list(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    Query(query): Query<ListQuery>,
) -> Result<Json<ServerListDto>, ApiError> {
    admin(&state, &session).await?;
    let mut all = servers(&state).await?;
    if let Some(search) = query.search.as_deref() {
        let search = search.trim().to_ascii_lowercase();
        all.retain(|s| s.domain.contains(&search));
    }
    let limit = query.limit.unwrap_or(25).clamp(1, 100);
    let page = query.page.unwrap_or(1).max(1);
    let total = all.len() as u64;
    let skip = usize::try_from((page - 1).saturating_mul(limit)).unwrap_or(usize::MAX);
    Ok(Json(ServerListDto {
        servers: all
            .into_iter()
            .skip(skip)
            .take(usize::try_from(limit).unwrap_or(100))
            .collect(),
        total,
        page,
        pages: total.div_ceil(limit),
    }))
}

fn refusal(err: BlockError) -> ApiError {
    match err {
        BlockError::Invalid => bad_field("domain", "must be a domain name"),
        BlockError::Own => bad_field("domain", "this would block this server itself"),
        BlockError::Configured => ApiError::new(ErrorCode::Conflict)
            .detail("this server is blocked in the configuration, and can only be unblocked there"),
        BlockError::NotBlocked => {
            ApiError::new(ErrorCode::NotFound).detail("this server is not blocked")
        }
        BlockError::Database(err) => err.into(),
    }
}

pub(super) async fn block(
    State(state): State<AppState>,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    Path(server): Path<String>,
    body: Bytes,
) -> Result<Json<ServerDto>, ApiError> {
    admin(&state, &session).await?;
    let body: BlockBody = serde_json::from_slice(&body)
        .map_err(|_| ApiError::new(ErrorCode::BadRequest).detail("not a block"))?;
    let note = body
        .note
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty());
    if note.is_some_and(|n| n.chars().count() > MAX_NOTE) {
        return Err(bad_field("note", "must be at most 500 characters"));
    }
    let domain = blocks::domain_of(&server).map_err(refusal)?;
    step_up(&state, &headers).await?;
    blocks::put(
        &state,
        &domain,
        body.subdomains.unwrap_or(true),
        note,
        &session.actor_fid,
    )
    .await
    .map_err(refusal)?;
    servers(&state)
        .await?
        .into_iter()
        .find(|s| s.domain == domain)
        .map(Json)
        .ok_or_else(|| ApiError::new(ErrorCode::Internal))
}

pub(super) async fn unblock(
    State(state): State<AppState>,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    Path(server): Path<String>,
) -> Result<StatusCode, ApiError> {
    admin(&state, &session).await?;
    step_up(&state, &headers).await?;
    blocks::delete(&state, &server).await.map_err(refusal)?;
    Ok(StatusCode::NO_CONTENT)
}
