// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The communities of this server, and closing them ([`crate::closing`]).

use axum::{
    Json,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
};

use super::{
    admin, bad_field,
    dto::{CloseBody, ClosedDto, CommunityDto, CommunityListDto, ListQuery},
    step_up,
};
use crate::{
    AppState,
    auth::AuthSession,
    closing::{self, DeleteError},
    error::{ApiError, ErrorCode},
};

/// The longest note on a closed community, in characters.
const MAX_NOTE: usize = 500;

type Row = (
    String,
    String,
    String,
    i64,
    i64,
    i64,
    Option<i64>,
    Option<String>,
    Option<String>,
);

/// Reports of auto-moderation do not count, as in the inbox.
const SELECT: &str = "\
SELECT c.id, c.name, c.owner, COALESCE(m.n, 0), COALESCE(r.n, 0), c.created_at, \
    c.closed_at, c.closed_by, c.closed_note \
FROM chat_communities c \
LEFT JOIN (SELECT community_id, count(*) AS n FROM chat_members GROUP BY 1) m \
    ON m.community_id = c.id \
LEFT JOIN (SELECT community_id, count(*) AS n FROM chat_reports WHERE automod_rule IS NULL \
    GROUP BY 1) r ON r.community_id = c.id";

fn dto(row: Row) -> CommunityDto {
    let (id, name, owner, members, reports, created_at, closed_at, closed_by, note) = row;
    CommunityDto {
        id,
        name,
        owner,
        members,
        reports,
        created_at: created_at / 1000,
        closed: closed_at.map(|at| ClosedDto {
            by: closed_by.unwrap_or_default(),
            at: at / 1000,
            note,
        }),
    }
}

fn unknown() -> ApiError {
    ApiError::new(ErrorCode::NotFound).detail("there is no such community")
}

pub(super) async fn list(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    Query(query): Query<ListQuery>,
) -> Result<Json<CommunityListDto>, ApiError> {
    admin(&state, &session).await?;
    let search = query.search.as_deref().unwrap_or_default().trim();
    let limit = query.limit.unwrap_or(25).clamp(1, 100);
    let page = query.page.unwrap_or(1).max(1);
    let total: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat_communities WHERE position(lower($1) IN lower(name)) > 0 \
         OR $1 = ''",
    )
    .bind(search)
    .fetch_one(&state.pool)
    .await?;
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "{SELECT} WHERE position(lower($1) IN lower(c.name)) > 0 OR $1 = '' \
         ORDER BY COALESCE(r.n, 0) DESC, COALESCE(m.n, 0) DESC, c.id LIMIT $2 OFFSET $3"
    ))
    .bind(search)
    .bind(i64::try_from(limit).unwrap_or(100))
    .bind(i64::try_from((page - 1).saturating_mul(limit)).unwrap_or(i64::MAX))
    .fetch_all(&state.pool)
    .await?;
    let total = u64::try_from(total).unwrap_or(0);
    Ok(Json(CommunityListDto {
        communities: rows.into_iter().map(dto).collect(),
        total,
        page,
        pages: total.div_ceil(limit),
    }))
}

pub(super) async fn close(
    State(state): State<AppState>,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<CommunityDto>, ApiError> {
    admin(&state, &session).await?;
    let body: CloseBody = serde_json::from_slice(&body)
        .map_err(|_| ApiError::new(ErrorCode::BadRequest).detail("not a closing"))?;
    let note = body
        .note
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty());
    if note.is_some_and(|n| n.chars().count() > MAX_NOTE) {
        return Err(bad_field("note", "must be at most 500 characters"));
    }
    step_up(&state, &headers).await?;
    if !closing::close(&state, &id, &session.actor_fid, note).await? {
        return Err(unknown());
    }
    let row: Row = sqlx::query_as(&format!("{SELECT} WHERE c.id = $1"))
        .bind(&id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(unknown)?;
    Ok(Json(dto(row)))
}

pub(super) async fn open(
    State(state): State<AppState>,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    admin(&state, &session).await?;
    step_up(&state, &headers).await?;
    let ownerless: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM chat_communities WHERE id = $1 AND owner = '')",
    )
    .bind(&id)
    .fetch_one(&state.pool)
    .await?;
    if ownerless {
        return Err(ApiError::new(ErrorCode::Conflict)
            .detail("its owner's account was deleted: it can only be deleted"));
    }
    if !closing::open(&state, &id).await? {
        return Err(unknown());
    }
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    admin(&state, &session).await?;
    step_up(&state, &headers).await?;
    closing::delete(&state, &id)
        .await
        .map_err(|err| match err {
            DeleteError::Unknown => unknown(),
            DeleteError::Open => {
                ApiError::new(ErrorCode::Conflict).detail("only a closed community can be deleted")
            }
            DeleteError::Failed => ApiError::new(ErrorCode::Internal),
            DeleteError::Database(err) => err.into(),
        })?;
    tracing::info!(community = %id, by = %session.actor_fid, "a closed community was deleted");
    Ok(StatusCode::NO_CONTENT)
}
