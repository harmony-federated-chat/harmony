// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pinned messages (spec §2.17, §5.16.2). The host keeps the channel, the message id, who pinned
//! it and when: nothing it does not already see. Works in communities and in DMs.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::get,
};
use serde_json::{Value, json};

use super::{
    access::{self, ChannelAccess},
    audit::{self, Entry},
    auth::Caller,
    envelope::{MESSAGE_COLS, MessageRow},
    error::{ChatError, ChatResult},
    ids::now_ms,
    messages, perms,
    state::ChatState,
};

/// Pins per channel (spec §7).
pub const MAX_PINS: i64 = 50;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/channels/{cid}/pins", get(list))
        .route(
            "/channels/{cid}/pins/{mid}",
            axum::routing::put(pin).delete(unpin),
        )
}

/// Pinning needs `PIN_MESSAGES`; moderators with `MANAGE_MESSAGES` may too (spec §2.17).
fn require_pin(access: &ChannelAccess) -> ChatResult<()> {
    if access.has(perms::PIN_MESSAGES) || access.has(perms::MANAGE_MESSAGES) {
        Ok(())
    } else {
        Err(ChatError::missing_permission(perms::name(
            perms::PIN_MESSAGES,
        )))
    }
}

async fn list(
    State(state): State<ChatState>,
    caller: Caller,
    Path(cid): Path<String>,
) -> ChatResult<Json<Value>> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    let pinned: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT message_id, pinned_by, pinned_at FROM chat_pins WHERE channel_id = $1 \
         ORDER BY pinned_at DESC, message_id DESC",
    )
    .bind(&cid)
    .fetch_all(state.pool())
    .await?;
    let ids: Vec<String> = pinned.iter().map(|p| p.0.clone()).collect();
    let found: Vec<MessageRow> = sqlx::query_as(&format!(
        "SELECT {MESSAGE_COLS} FROM chat_messages WHERE id = ANY($1) AND created_at >= $2"
    ))
    .bind(&ids)
    .bind(access.history_floor())
    .fetch_all(state.pool())
    .await?;
    // In pin order; a pin of a message the caller may not see is left out.
    let pins: Vec<(String, i64, MessageRow)> = pinned
        .into_iter()
        .filter_map(|(id, by, at)| {
            found
                .iter()
                .find(|m| m.id == id)
                .map(|m| (by, at, m.clone()))
        })
        .collect();
    let rows: Vec<MessageRow> = pins.iter().map(|(_, _, m)| m.clone()).collect();
    let decorated = messages::decorate(&state, &rows, &caller.fid).await?;
    let items: Vec<Value> = pins
        .iter()
        .zip(decorated)
        .map(|((by, at, _), message)| json!({ "pinned_by": by, "pinned_at": at, "message": message }))
        .collect();
    Ok(Json(json!({ "items": items })))
}

async fn pin(
    State(state): State<ChatState>,
    caller: Caller,
    Path((cid, mid)): Path<(String, String)>,
) -> ChatResult<Json<Value>> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    require_pin(&access)?;
    let message = messages::fetch_one(&state, &cid, &mid, access.history_floor()).await?;
    let mut tx = state.pool().begin().await?;
    // One pin at a time per channel, so the count below holds.
    sqlx::query("SELECT id FROM chat_channels WHERE id = $1 FOR UPDATE")
        .bind(&cid)
        .fetch_one(&mut *tx)
        .await?;
    let existing: Option<(String, i64)> = sqlx::query_as(
        "SELECT pinned_by, pinned_at FROM chat_pins WHERE channel_id = $1 AND message_id = $2",
    )
    .bind(&cid)
    .bind(&mid)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some((by, at)) = existing {
        return Ok(Json(
            json!({ "channel_id": cid, "message_id": mid, "pinned_by": by, "pinned_at": at }),
        ));
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM chat_pins WHERE channel_id = $1")
        .bind(&cid)
        .fetch_one(&mut *tx)
        .await?;
    if count >= MAX_PINS {
        return Err(ChatError::limit("pins per channel"));
    }
    let at = now_ms();
    // A message deleted meanwhile has no row to refer to: the foreign key says no.
    sqlx::query(
        "INSERT INTO chat_pins (channel_id, message_id, pinned_by, pinned_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(&cid)
    .bind(&mid)
    .bind(&caller.fid)
    .bind(at)
    .execute(&mut *tx)
    .await
    .map_err(|_| ChatError::not_found())?;
    tx.commit().await?;

    let data =
        json!({ "channel_id": cid, "message_id": mid, "pinned_by": caller.fid, "pinned_at": at });
    let viewers = access::channel_viewers(&state, &access.channel).await?;
    state.publish(&viewers, "pin.add", data.clone()).await;
    if let Some(community_id) = &access.channel.community_id {
        audit::record(
            &state,
            community_id,
            Entry {
                actor: &caller.fid,
                action: "message.pin",
                target_type: "message",
                target_id: Some(&mid),
                channel_id: Some(&cid),
                changes: Some(json!({ "author": message.author })),
                reason: None,
            },
        )
        .await?;
    }
    Ok(Json(data))
}

async fn unpin(
    State(state): State<ChatState>,
    caller: Caller,
    Path((cid, mid)): Path<(String, String)>,
) -> ChatResult<StatusCode> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    require_pin(&access)?;
    let author: Option<String> = sqlx::query_scalar(
        "DELETE FROM chat_pins p USING chat_messages m WHERE p.channel_id = $1 AND p.message_id = $2 \
         AND m.id = p.message_id RETURNING m.author",
    )
    .bind(&cid)
    .bind(&mid)
    .fetch_optional(state.pool())
    .await?;
    let Some(author) = author else {
        return Ok(StatusCode::NO_CONTENT);
    };
    let viewers = access::channel_viewers(&state, &access.channel).await?;
    state
        .publish(
            &viewers,
            "pin.remove",
            json!({ "channel_id": cid, "message_id": mid, "by": caller.fid }),
        )
        .await;
    if let Some(community_id) = &access.channel.community_id {
        audit::record(
            &state,
            community_id,
            Entry {
                actor: &caller.fid,
                action: "message.unpin",
                target_type: "message",
                target_id: Some(&mid),
                channel_id: Some(&cid),
                changes: Some(json!({ "author": author })),
                reason: None,
            },
        )
        .await?;
    }
    Ok(StatusCode::NO_CONTENT)
}
