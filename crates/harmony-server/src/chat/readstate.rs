// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Read state and typing (spec §5.8, §2.10).

use std::time::Duration;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post, put},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    access::{self, ChannelAccess},
    auth::{Caller, ChatJson},
    error::{ChatError, ChatResult},
    ids::now_ms,
    perms,
    state::ChatState,
    util,
};

/// Typing indicators last this long (spec §2.10).
const TYPING_MS: i64 = 8_000;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/me/read-states", get(list))
        .route("/channels/{cid}/read", put(mark))
        .route("/channels/{cid}/typing", post(typing))
}

/// `{ channel_id, last_read_id, mention_count }` for one channel and member.
pub(crate) async fn read_state(
    state: &ChatState,
    channel_id: &str,
    fid: &str,
) -> ChatResult<Value> {
    let last: Option<String> = sqlx::query_scalar(
        "SELECT last_read_id FROM chat_read_states WHERE channel_id = $1 AND fid = $2",
    )
    .bind(channel_id)
    .bind(fid)
    .fetch_optional(state.pool())
    .await?
    .flatten();
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat_messages WHERE channel_id = $1 AND kind = 'message' \
         AND thread_id IS NULL AND ($3::text IS NULL OR id > $3) AND $2 = ANY(mentioned)",
    )
    .bind(channel_id)
    .bind(fid)
    .bind(&last)
    .fetch_one(state.pool())
    .await?;
    Ok(json!({ "channel_id": channel_id, "last_read_id": last, "mention_count": count }))
}

/// Read states of every text channel the actor can view on this host (also used by `ready`).
pub(crate) async fn all_read_states(state: &ChatState, fid: &str) -> ChatResult<Vec<Value>> {
    let mut out = Vec::new();
    let communities: Vec<String> = sqlx::query_scalar(
        "SELECT community_id FROM chat_members WHERE fid = $1 ORDER BY community_id",
    )
    .bind(fid)
    .fetch_all(state.pool())
    .await?;
    for id in communities {
        let Some(access) = access::community_if_served(state, fid, &id).await? else {
            continue;
        };
        for channel in util::visible_channels(state, &access).await? {
            if channel.is_text() {
                out.push(read_state(state, &channel.id, fid).await?);
            }
        }
    }
    let dms: Vec<String> = sqlx::query_scalar(
        "SELECT channel_id FROM chat_dm_recipients WHERE fid = $1 AND accepted ORDER BY channel_id",
    )
    .bind(fid)
    .fetch_all(state.pool())
    .await?;
    for id in dms {
        out.push(read_state(state, &id, fid).await?);
    }
    Ok(out)
}

async fn list(State(state): State<ChatState>, caller: Caller) -> ChatResult<Json<Value>> {
    Ok(Json(
        json!({ "items": all_read_states(&state, &caller.fid).await? }),
    ))
}

#[derive(Deserialize)]
struct MarkBody {
    message_id: String,
}

async fn mark(
    State(state): State<ChatState>,
    caller: Caller,
    Path(cid): Path<String>,
    ChatJson(body): ChatJson<MarkBody>,
) -> ChatResult<Json<Value>> {
    let access: ChannelAccess = access::channel_access(&state, &caller.fid, &cid).await?;
    if !super::ids::is_ulid(&body.message_id) {
        return Err(ChatError::validation("message_id", "not a message id"));
    }
    let now = now_ms();
    let read_at: Option<i64> = sqlx::query_scalar(
        "INSERT INTO chat_read_states (channel_id, fid, last_read_id, read_at) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (channel_id, fid) DO UPDATE SET \
         read_at = CASE WHEN chat_read_states.last_read_id IS NULL \
             OR EXCLUDED.last_read_id > chat_read_states.last_read_id \
             THEN EXCLUDED.read_at ELSE chat_read_states.read_at END, \
         last_read_id = GREATEST(chat_read_states.last_read_id, EXCLUDED.last_read_id) \
         RETURNING read_at",
    )
    .bind(&access.channel.id)
    .bind(&caller.fid)
    .bind(&body.message_id)
    .bind(now)
    .fetch_one(state.pool())
    .await?;
    let value = read_state(&state, &cid, &caller.fid).await?;
    state
        .publish(
            std::slice::from_ref(&caller.fid),
            "read_state.update",
            value.clone(),
        )
        .await;
    // Other people see it only when the position moved forward (spec §2.10.1).
    if read_at == Some(now) {
        let last = value["last_read_id"].as_str().unwrap_or_default();
        state
            .publish_read(&access.channel, &caller.fid, Some((last, read_at)))
            .await?;
    }
    Ok(Json(value))
}

async fn typing(
    State(state): State<ChatState>,
    caller: Caller,
    Path(cid): Path<String>,
) -> ChatResult<StatusCode> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    access.require(perms::SEND_MESSAGES)?;
    state.limiter().check(
        &format!("typing:{}:{cid}", caller.fid),
        1,
        Duration::from_secs(5),
    )?;
    state
        .publish_typing(&access.channel, &caller.fid, now_ms() + TYPING_MS)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
