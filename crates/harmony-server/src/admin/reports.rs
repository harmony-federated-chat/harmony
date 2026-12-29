// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The administrator's inbox of reports: of messages, of message requests and of whole
//! servers. The list never carries what was written; opening one report does.

use axum::{
    Json,
    body::Bytes,
    extract::{Path, Query, State},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::Value;
use sqlx::{Postgres, QueryBuilder, types::Json as SqlJson};

use super::{
    admin, bad_field,
    dto::{
        ReportCommunityDto, ReportDetailDto, ReportDto, ReportListDto, ReportMessageDto,
        ReportQuery, ReportStatusBody,
    },
};
use crate::{
    AppState,
    auth::AuthSession,
    error::{ApiError, ErrorCode},
    identity::now_secs,
};

/// The longest note on a report, in characters.
const MAX_NOTE: usize = 1000;

/// The three kinds as one, newest first by the indexes of each. Auto-moderation's are left out.
/// Never reads `evidence`.
const ALL: &str = "(\
    SELECT 'message'::text AS kind, id, reason, created_at, reporter, author, \
        author_domain AS domain, community_id, community_name, status AS moderators \
    FROM chat_reports WHERE automod_rule IS NULL \
    UNION ALL SELECT 'request'::text, id, NULL, created_at, reporter, from_fid, from_domain, \
        NULL, NULL, NULL FROM chat_dm_request_reports \
    UNION ALL SELECT 'server'::text, id, reason, created_at, reporter, NULL, domain, NULL, NULL, NULL \
        FROM chat_server_reports \
) r LEFT JOIN operator_report_states s ON s.kind = r.kind AND s.id = r.id";

const COLS: &str = "r.kind, r.id, r.reason, r.created_at, r.reporter, r.author, r.domain, \
    r.community_id, COALESCE(c.name, r.community_name, ''), c.id IS NULL, \
    COALESCE(s.status, 'open'), r.moderators";

const OPEN: &str = "COALESCE(s.status, 'open') = 'open'";

type Row = (
    String,
    String,
    Option<String>,
    i64,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
    bool,
    String,
    Option<String>,
);

fn dto(row: Row) -> ReportDto {
    let (
        kind,
        id,
        reason,
        at,
        reporter,
        author,
        domain,
        community,
        name,
        deleted,
        status,
        moderators,
    ) = row;
    let community = community.map(|id| ReportCommunityDto { id, name, deleted });
    ReportDto {
        kind,
        id,
        reason,
        created_at: at / 1000,
        reporter,
        author,
        domain: domain.filter(|d| !d.is_empty()),
        // A DM has no moderators.
        moderators: moderators.filter(|_| community.is_some()),
        community,
        status,
    }
}

#[derive(Clone, Default)]
struct Filter {
    kind: Option<String>,
    domain: Option<String>,
    open: Option<bool>,
}

impl Filter {
    /// Only what is asked for goes into the query, so that the indexes serve it.
    fn push(&self, sql: &mut QueryBuilder<'_, Postgres>) {
        sql.push(" WHERE true");
        if let Some(kind) = &self.kind {
            sql.push(" AND r.kind = ").push_bind(kind.clone());
        }
        if let Some(domain) = &self.domain {
            sql.push(" AND r.domain = ").push_bind(domain.clone());
        }
        match self.open {
            Some(true) => sql.push(format!(" AND {OPEN}")),
            Some(false) => sql.push(format!(" AND NOT {OPEN}")),
            None => sql,
        };
    }
}

pub(super) async fn list(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    Query(query): Query<ReportQuery>,
) -> Result<Json<ReportListDto>, ApiError> {
    admin(&state, &session).await?;
    let set = |v: Option<String>| v.filter(|v| !v.trim().is_empty());
    let filter = Filter {
        kind: match set(query.kind) {
            Some(k) if !matches!(k.as_str(), "message" | "request" | "server") => {
                return Err(bad_field("kind", "must be message, request or server"));
            }
            k => k,
        },
        domain: set(query.domain).map(|d| {
            let d = d.trim().to_ascii_lowercase();
            harmony_core::fid::without_port(&d).to_owned()
        }),
        open: match set(query.status).as_deref() {
            None => None,
            Some("open") => Some(true),
            Some("closed") => Some(false),
            Some(_) => return Err(bad_field("status", "must be open or closed")),
        },
    };
    let limit = query.limit.unwrap_or(25).clamp(1, 100);
    let page = query.page.unwrap_or(1).max(1);

    let mut count = QueryBuilder::new(format!("SELECT count(*) FROM {ALL}"));
    filter.push(&mut count);
    let total: i64 = count.build_query_scalar().fetch_one(&state.pool).await?;
    let open: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {ALL} WHERE {OPEN}"))
        .fetch_one(&state.pool)
        .await?;

    let mut sql = QueryBuilder::new(format!(
        "SELECT {COLS} FROM {ALL} LEFT JOIN chat_communities c ON c.id = r.community_id"
    ));
    filter.push(&mut sql);
    sql.push(" ORDER BY r.created_at DESC, r.id DESC LIMIT ")
        .push_bind(i64::try_from(limit).unwrap_or(100))
        .push(" OFFSET ")
        .push_bind(i64::try_from((page - 1).saturating_mul(limit)).unwrap_or(i64::MAX));
    let rows: Vec<Row> = sql.build_query_as().fetch_all(&state.pool).await?;
    let total = u64::try_from(total).unwrap_or(0);
    Ok(Json(ReportListDto {
        reports: rows.into_iter().map(dto).collect(),
        total,
        open: u64::try_from(open).unwrap_or(0),
        page,
        pages: total.div_ceil(limit),
    }))
}

fn unknown() -> ApiError {
    ApiError::new(ErrorCode::NotFound).detail("there is no such report")
}

/// What one piece of evidence shows. It is JSON a client sent: whatever is missing or of
/// another type is left empty.
fn message(evidence: &Value) -> ReportMessageDto {
    let signed: Value = evidence["plaintext"]
        .as_str()
        .and_then(|p| URL_SAFE_NO_PAD.decode(p).ok())
        .and_then(|p| serde_json::from_slice(&p).ok())
        .unwrap_or_default();
    let payload = &signed["payload"];
    let attachments = payload["body"]["attachments"]
        .as_array()
        .or_else(|| evidence["envelope"]["attachment_ids"].as_array())
        .map_or(0, Vec::len);
    ReportMessageDto {
        author: evidence["envelope"]["author"].as_str().map(str::to_owned),
        at: evidence["envelope"]["client_ts"].as_i64().map(|t| t / 1000),
        text: payload["body"]["text"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        attachments,
    }
}

async fn detail(state: &AppState, kind: &str, id: &str) -> Result<ReportDetailDto, ApiError> {
    let row: Option<Row> = sqlx::query_as(&format!(
        "SELECT {COLS} FROM {ALL} LEFT JOIN chat_communities c ON c.id = r.community_id \
         WHERE r.kind = $1 AND r.id = $2"
    ))
    .bind(kind)
    .bind(id)
    .fetch_optional(&state.pool)
    .await?;
    let report = dto(row.ok_or_else(unknown)?);
    let comment: Option<String>;
    let mut messages = Vec::new();
    match kind {
        "message" => {
            let (text, evidence): (Option<String>, SqlJson<Value>) =
                sqlx::query_as("SELECT comment, evidence FROM chat_reports WHERE id = $1")
                    .bind(id)
                    .fetch_one(&state.pool)
                    .await?;
            comment = text;
            let list = evidence.0.as_array();
            messages = list.into_iter().flatten().map(message).collect();
        }
        "request" => {
            comment = sqlx::query_scalar("SELECT note FROM chat_dm_request_reports WHERE id = $1")
                .bind(id)
                .fetch_one(&state.pool)
                .await?;
        }
        _ => {
            comment = sqlx::query_scalar("SELECT comment FROM chat_server_reports WHERE id = $1")
                .bind(id)
                .fetch_one(&state.pool)
                .await?;
        }
    }
    let handled: Option<(Option<String>, String, i64)> = sqlx::query_as(
        "SELECT note, updated_by, updated_at FROM operator_report_states \
         WHERE kind = $1 AND id = $2",
    )
    .bind(kind)
    .bind(id)
    .fetch_optional(&state.pool)
    .await?;
    let (note, by, at) = match handled {
        Some((note, by, at)) => (note, Some(by), Some(at / 1000)),
        None => (None, None, None),
    };
    Ok(ReportDetailDto {
        report,
        comment,
        note,
        by,
        at,
        messages,
        // A request is sealed to its recipient: there is nothing to read.
        sealed: kind == "request",
    })
}

pub(super) async fn show(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    Path((kind, id)): Path<(String, String)>,
) -> Result<Json<ReportDetailDto>, ApiError> {
    admin(&state, &session).await?;
    detail(&state, &kind, &id).await.map(Json)
}

pub(super) async fn update(
    State(state): State<AppState>,
    AuthSession(session): AuthSession,
    Path((kind, id)): Path<(String, String)>,
    body: Bytes,
) -> Result<Json<ReportDetailDto>, ApiError> {
    admin(&state, &session).await?;
    let body: ReportStatusBody = serde_json::from_slice(&body)
        .map_err(|_| ApiError::new(ErrorCode::BadRequest).detail("not a report status"))?;
    if !matches!(body.status.as_str(), "resolved" | "dismissed" | "open") {
        return Err(bad_field("status", "must be resolved, dismissed or open"));
    }
    let note = body.note.as_deref().map(str::trim);
    if note.is_some_and(|n| n.chars().count() > MAX_NOTE) {
        return Err(bad_field("note", "must be at most 1000 characters"));
    }
    let known: bool = sqlx::query_scalar(&format!(
        "SELECT EXISTS (SELECT 1 FROM {ALL} WHERE r.kind = $1 AND r.id = $2)"
    ))
    .bind(&kind)
    .bind(&id)
    .fetch_one(&state.pool)
    .await?;
    if !known {
        return Err(unknown());
    }
    // No note keeps the one there is; an empty one removes it.
    sqlx::query(
        "INSERT INTO operator_report_states AS s (kind, id, status, note, updated_by, updated_at) \
         VALUES ($1, $2, $3, NULLIF($4, ''), $5, $6) ON CONFLICT (kind, id) DO UPDATE SET \
         status = EXCLUDED.status, note = CASE WHEN $4 IS NULL THEN s.note ELSE EXCLUDED.note END, \
         updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at",
    )
    .bind(&kind)
    .bind(&id)
    .bind(&body.status)
    .bind(note)
    .bind(&session.actor_fid)
    .bind(i64::try_from(now_secs()).unwrap_or(0) * 1000)
    .execute(&state.pool)
    .await?;
    detail(&state, &kind, &id).await.map(Json)
}
