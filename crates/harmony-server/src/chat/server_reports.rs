// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! People of this server reporting another server to its administrators.

use std::time::Duration;

use axum::{Json, Router, extract::State, http::StatusCode, routing::post};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    auth::{Caller, ChatJson},
    error::{ChatError, ChatResult},
    ids::{now_ms, ulid},
    profile,
    reports::REASONS,
    state::ChatState,
    util,
};
use crate::federation::blocks;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new().route("/server-reports", post(create))
}

#[derive(Deserialize)]
struct CreateBody {
    domain: String,
    reason: String,
    comment: Option<String>,
}

async fn create(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<CreateBody>,
) -> ChatResult<(StatusCode, Json<Value>)> {
    caller.own()?;
    if profile::is_bot(&state, &caller.fid).await? {
        return Err(ChatError::missing_permission("PERSON"));
    }
    // The same allowance as for reports of messages.
    state.limiter().check(
        &format!("report:{}", caller.fid),
        20,
        Duration::from_secs(600),
    )?;
    let domain = blocks::domain_of(&body.domain)
        .map_err(|_| ChatError::validation("domain", "must be a domain name"))?;
    if domain.eq_ignore_ascii_case(harmony_core::fid::without_port(state.host())) {
        return Err(ChatError::validation("domain", "this is this server"));
    }
    if !REASONS.contains(&body.reason.as_str()) {
        return Err(ChatError::validation("reason", "unknown reason"));
    }
    let comment = util::optional_text("comment", body.comment.as_deref(), 1000)?;
    let (id, now) = (ulid(), now_ms());
    let mut tx = state.pool().begin().await?;
    // One at a time for each person and server, so that only one stays open.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1 || ' ' || $2, 0))")
        .bind(&caller.fid)
        .bind(&domain)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "DELETE FROM chat_server_reports r WHERE reporter = $1 AND domain = $2 AND NOT EXISTS \
         (SELECT 1 FROM operator_report_states s WHERE s.kind = 'server' AND s.id = r.id \
          AND s.status <> 'open')",
    )
    .bind(&caller.fid)
    .bind(&domain)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO chat_server_reports (id, domain, reporter, reason, comment, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&id)
    .bind(&domain)
    .bind(&caller.fid)
    .bind(&body.reason)
    .bind(&comment)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": id, "domain": domain, "reason": body.reason, "comment": comment,
            "created_at": now,
        })),
    ))
}
