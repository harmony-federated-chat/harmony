// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Community channels and categories (spec §2.4, §5.5).

use std::collections::BTreeSet;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{patch, post, put},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    access, audit,
    auth::{Caller, ChatJson},
    error::{ChatError, ChatResult},
    ids::{now_ms, ulid},
    model::ChannelRow,
    moderation,
    perms::{self, Overwrite},
    scope,
    state::ChatState,
    util::{self, double_option},
};

/// Channels and categories per community (spec §7).
pub const MAX_CHANNELS: i64 = 500;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/communities/{id}/channels", post(create))
        .route("/communities/{id}/channels/positions", put(reposition))
        .route("/channels/{cid}", patch(update).delete(delete))
}

fn role_ids(access: &access::CommunityAccess) -> BTreeSet<String> {
    access.roles.iter().map(|r| r.id.clone()).collect()
}

#[derive(Deserialize)]
struct CreateBody {
    #[serde(rename = "type")]
    kind: String,
    name: String,
    topic: Option<String>,
    parent_id: Option<String>,
    overwrites: Option<Vec<Overwrite>>,
    inherit_overwrites: Option<bool>,
    slowmode_seconds: Option<i64>,
}

/// Checks that `parent` is a category of the community, and locks it until the transaction
/// ends, so that it cannot be deleted while a channel is put into it.
async fn check_parent(
    tx: &mut sqlx::PgConnection,
    community_id: &str,
    parent: &str,
) -> ChatResult<()> {
    let found: Option<String> = sqlx::query_scalar(
        "SELECT id FROM chat_channels \
         WHERE id = $1 AND community_id = $2 AND type = 'category' FOR SHARE",
    )
    .bind(parent)
    .bind(community_id)
    .fetch_optional(tx)
    .await?;
    if found.is_none() {
        return Err(ChatError::validation(
            "parent_id",
            "must be a category of this community",
        ));
    }
    Ok(())
}

async fn create(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    ChatJson(body): ChatJson<CreateBody>,
) -> ChatResult<(StatusCode, Json<Value>)> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    access.require(perms::MANAGE_CHANNELS)?;
    match body.kind.as_str() {
        "text" | "announcement" | "forum" | "category" => {}
        // A voice channel is a channel like a text one (harmony-voice §2.1).
        "voice" if state.settings().voice => {}
        "voice" => {
            return Err(ChatError::unsupported(
                "voice channels are not available in v0.1",
            ));
        }
        _ => return Err(ChatError::validation("type", "unknown channel type")),
    }
    let is_category = body.kind == "category";
    let name = if is_category {
        util::text("name", &body.name, 1, 100)?
    } else {
        util::channel_name(&body.name)?
    };
    let topic = if is_category {
        None
    } else {
        util::optional_text("topic", body.topic.as_deref(), 1024)?
    };
    if is_category && body.parent_id.is_some() {
        return Err(ChatError::validation(
            "parent_id",
            "categories cannot be nested",
        ));
    }
    let overwrites = match &body.overwrites {
        Some(raw) if !raw.is_empty() => {
            access.require(perms::MANAGE_ROLES)?;
            util::overwrites(raw, &role_ids(&access))?
        }
        _ => Vec::new(),
    };
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat_channels WHERE community_id = $1")
            .bind(&id)
            .fetch_one(state.pool())
            .await?;
    if count >= MAX_CHANNELS {
        return Err(ChatError::limit("channels per community"));
    }
    let position: i32 = sqlx::query_scalar(
        "SELECT COALESCE(max(position) + 1, 0) FROM chat_channels \
         WHERE community_id = $1 AND parent_id IS NOT DISTINCT FROM $2 AND (type = 'category') = $3",
    )
    .bind(&id)
    .bind(&body.parent_id)
    .bind(is_category)
    .fetch_one(state.pool())
    .await?;
    let slowmode = match body.slowmode_seconds {
        Some(s) => moderation::check_slowmode(&body.kind, s)?,
        None => 0,
    };
    let before = util::visibility(&state, &id).await?;
    let cid = ulid();
    let mut tx = state.pool().begin().await?;
    if let Some(parent) = &body.parent_id {
        check_parent(&mut tx, &id, parent).await?;
    }
    sqlx::query(
        "INSERT INTO chat_channels (id, community_id, type, name, topic, parent_id, position, overwrites, \
         inherit_overwrites, created_at, slowmode_seconds) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(&cid)
    .bind(&id)
    .bind(&body.kind)
    .bind(&name)
    .bind(&topic)
    .bind(&body.parent_id)
    .bind(position)
    .bind(sqlx::types::Json(&overwrites))
    .bind(body.inherit_overwrites.unwrap_or(true))
    .bind(now_ms())
    .bind(slowmode)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let channel = access::channel(state.pool(), &cid)
        .await?
        .ok_or_else(ChatError::not_found)?;
    scope::after_channel_change(&state, &channel, &caller).await?;
    util::emit_visibility_diff(&state, &id, &before, &BTreeSet::new()).await?;
    let channel = access::channel(state.pool(), &cid)
        .await?
        .ok_or_else(ChatError::not_found)?;
    audit::record(
        &state,
        &id,
        audit::Entry {
            actor: &caller.fid,
            action: "channel.create",
            target_type: "channel",
            target_id: Some(&cid),
            channel_id: Some(&cid),
            changes: Some(json!({ "type": body.kind, "name": channel.name })),
            ..audit::Entry::default()
        },
    )
    .await?;
    Ok((StatusCode::CREATED, Json(channel.json(state.host(), None))))
}

#[derive(Deserialize)]
struct UpdateBody {
    name: Option<String>,
    #[serde(default, deserialize_with = "double_option")]
    topic: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    parent_id: Option<Option<String>>,
    overwrites: Option<Vec<Overwrite>>,
    inherit_overwrites: Option<bool>,
    slowmode_seconds: Option<i64>,
}

async fn update(
    State(state): State<ChatState>,
    caller: Caller,
    Path(cid): Path<String>,
    ChatJson(body): ChatJson<UpdateBody>,
) -> ChatResult<Json<Value>> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    let Some(community) = &access.community else {
        return Err(ChatError::not_found());
    };
    access.require(perms::MANAGE_CHANNELS)?;
    let community_id = community.community.id.clone();
    let is_category = access.channel.kind == "category";
    // Everything that needs no database row is validated first, so the transaction below
    // holds its lock only for the read-modify-write of this one row.
    let name = match &body.name {
        Some(name) => Some(if is_category {
            util::text("name", name, 1, 100)?
        } else {
            util::channel_name(name)?
        }),
        None => None,
    };
    let topic = match &body.topic {
        Some(topic) => Some(util::optional_text("topic", topic.as_deref(), 1024)?),
        None => None,
    };
    if is_category && matches!(body.parent_id, Some(Some(_))) {
        return Err(ChatError::validation(
            "parent_id",
            "categories cannot be nested",
        ));
    }
    let overwrites = match &body.overwrites {
        Some(raw) => {
            access.require(perms::MANAGE_ROLES)?;
            Some(sqlx::types::Json(util::overwrites(
                raw,
                &role_ids(community),
            )?))
        }
        None => None,
    };
    let slowmode = match body.slowmode_seconds {
        Some(seconds) => Some(moderation::check_slowmode(&access.channel.kind, seconds)?),
        None => None,
    };
    let before = util::visibility(&state, &community_id).await?;
    // The row is read again under a lock and only the fields of the body change, so two edits
    // of different fields both hold, and the permission check sees the current row.
    let mut tx = state.pool().begin().await?;
    // Rows are locked in the order of their IDs (as in `delete` and `reposition`).
    let parent = body.parent_id.as_ref().and_then(Option::as_deref);
    if let Some(parent) = parent.filter(|p| *p < cid.as_str()) {
        check_parent(&mut tx, &community_id, parent).await?;
    }
    let old = access::channel_for_update(&mut tx, &cid)
        .await?
        .ok_or_else(ChatError::not_found)?;
    if let Some(parent) = parent.filter(|p| *p >= cid.as_str()) {
        check_parent(&mut tx, &community_id, parent).await?;
    }
    let mut channel = old.clone();
    if let Some(name) = name {
        channel.name = Some(name);
    }
    if let Some(topic) = topic {
        channel.topic = topic;
    }
    if let Some(parent) = &body.parent_id {
        channel.parent_id.clone_from(parent);
    }
    if let Some(overwrites) = overwrites {
        channel.overwrites = overwrites;
    }
    if let Some(inherit) = body.inherit_overwrites {
        if inherit != channel.inherit_overwrites {
            access.require(perms::MANAGE_ROLES)?;
        }
        channel.inherit_overwrites = inherit;
    }
    if let Some(seconds) = slowmode {
        channel.slowmode_seconds = seconds;
    }
    sqlx::query(
        "UPDATE chat_channels SET name = $2, topic = $3, parent_id = $4, overwrites = $5, \
         inherit_overwrites = $6, slowmode_seconds = $7 WHERE id = $1",
    )
    .bind(&cid)
    .bind(&channel.name)
    .bind(&channel.topic)
    .bind(&channel.parent_id)
    .bind(&channel.overwrites)
    .bind(channel.inherit_overwrites)
    .bind(channel.slowmode_seconds)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    scope::refresh_community(&state, &community_id).await?;
    scope::reconcile_community(&state, &community_id).await?;
    let updated: BTreeSet<String> = std::iter::once(cid.clone()).collect();
    util::emit_visibility_diff(&state, &community_id, &before, &updated).await?;
    let channel = access::channel(state.pool(), &cid)
        .await?
        .ok_or_else(ChatError::not_found)?;
    let mut diff = audit::Diff::default();
    diff.field("name", old.name.clone(), channel.name.clone());
    diff.field("topic", old.topic.clone(), channel.topic.clone());
    diff.field(
        "parent_id",
        old.parent_id.clone(),
        channel.parent_id.clone(),
    );
    diff.field(
        "slowmode_seconds",
        old.slowmode_seconds,
        channel.slowmode_seconds,
    );
    if let Some(changes) = diff.into_value() {
        audit::record(
            &state,
            &community_id,
            audit::Entry {
                actor: &caller.fid,
                action: "channel.update",
                target_type: "channel",
                target_id: Some(&cid),
                channel_id: Some(&cid),
                changes: Some(changes),
                ..audit::Entry::default()
            },
        )
        .await?;
    }
    let mut diff = audit::Diff::default();
    diff.field(
        "overwrites",
        json!(old.overwrites.0),
        json!(channel.overwrites.0),
    );
    diff.field(
        "inherit_overwrites",
        old.inherit_overwrites,
        channel.inherit_overwrites,
    );
    if let Some(changes) = diff.into_value() {
        audit::record(
            &state,
            &community_id,
            audit::Entry {
                actor: &caller.fid,
                action: "channel.overwrite_update",
                target_type: "channel",
                target_id: Some(&cid),
                channel_id: Some(&cid),
                changes: Some(changes),
                ..audit::Entry::default()
            },
        )
        .await?;
    }
    Ok(Json(channel.json(state.host(), None)))
}

async fn delete(
    State(state): State<ChatState>,
    caller: Caller,
    Path(cid): Path<String>,
) -> ChatResult<StatusCode> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    let Some(community) = &access.community else {
        return Err(ChatError::not_found());
    };
    access.require(perms::MANAGE_CHANNELS)?;
    let community_id = community.community.id.clone();
    // Taken before the change: the category's own viewers and the children's current viewers.
    let before = util::visibility(&state, &community_id).await?;
    let (kind, name) = (access.channel.kind.clone(), access.channel.name.clone());
    super::attachments::remove_files_where(&state, "channel_id = $1", &cid).await?;
    // One transaction: children that inherit take the category's overwrites with them, so
    // a private category does not make its channels public (spec §5.5).
    let mut tx = state.pool().begin().await?;
    // The category first (or with) its channels, in the order of their IDs: what changes it
    // or puts a channel into it waits, and what was on its way is seen below.
    sqlx::query(
        "SELECT id FROM chat_channels WHERE id = $1 OR parent_id = $1 ORDER BY id FOR UPDATE",
    )
    .bind(&cid)
    .execute(&mut *tx)
    .await?;
    let children: Vec<String> =
        sqlx::query_scalar("SELECT id FROM chat_channels WHERE parent_id = $1")
            .bind(&cid)
            .fetch_all(&mut *tx)
            .await?;
    sqlx::query(
        "UPDATE chat_channels c SET overwrites = p.overwrites, inherit_overwrites = false \
         FROM chat_channels p WHERE c.parent_id = $1 AND p.id = $1 AND c.inherit_overwrites",
    )
    .bind(&cid)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE chat_channels SET parent_id = NULL WHERE parent_id = $1")
        .bind(&cid)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM chat_channels WHERE id = $1")
        .bind(&cid)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    scope::refresh_community(&state, &community_id).await?;
    scope::reconcile_community(&state, &community_id).await?;
    let updated: BTreeSet<String> = children.into_iter().collect();
    util::emit_visibility_diff(&state, &community_id, &before, &updated).await?;
    audit::record(
        &state,
        &community_id,
        audit::Entry {
            actor: &caller.fid,
            action: "channel.delete",
            target_type: "channel",
            target_id: Some(&cid),
            changes: Some(json!({ "type": kind, "name": name })),
            ..audit::Entry::default()
        },
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct PositionBody {
    id: String,
    position: i32,
    #[serde(default, deserialize_with = "double_option")]
    parent_id: Option<Option<String>>,
}

async fn reposition(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    ChatJson(body): ChatJson<Vec<PositionBody>>,
) -> ChatResult<Json<Value>> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    access.require(perms::MANAGE_CHANNELS)?;
    let before = util::visibility(&state, &id).await?;
    let mut touched = BTreeSet::new();
    let mut tx = state.pool().begin().await?;
    // The channels and the new categories are locked in the order of their IDs.
    let mut ids: BTreeSet<&str> = body.iter().map(|p| p.id.as_str()).collect();
    ids.extend(body.iter().filter_map(|p| p.parent_id.as_ref()?.as_deref()));
    let mut channels: Vec<ChannelRow> = Vec::new();
    for cid in ids {
        let row = if body.iter().any(|p| p.id == cid) {
            access::channel_for_update(&mut tx, cid).await?
        } else {
            access::channel_for_share(&mut tx, cid).await?
        };
        channels.extend(row.filter(|c| c.community_id.as_deref() == Some(id.as_str())));
    }
    for p in &body {
        let channel: &ChannelRow = channels
            .iter()
            .find(|c| c.id == p.id)
            .ok_or_else(|| ChatError::validation("id", "unknown channel"))?;
        if p.position < 0 {
            return Err(ChatError::validation("position", "must not be negative"));
        }
        if let Some(new_parent) = &p.parent_id {
            if channel.kind == "category" && new_parent.is_some() {
                return Err(ChatError::validation(
                    "parent_id",
                    "categories cannot be nested",
                ));
            }
            if let Some(np) = new_parent
                && !channels.iter().any(|c| &c.id == np && c.kind == "category")
            {
                return Err(ChatError::validation(
                    "parent_id",
                    "must be a category of this community",
                ));
            }
        }
        // Only what the item names is written: a move made meanwhile stands.
        sqlx::query(
            "UPDATE chat_channels SET position = $2, \
             parent_id = CASE WHEN $3 THEN $4 ELSE parent_id END WHERE id = $1",
        )
        .bind(&p.id)
        .bind(p.position)
        .bind(p.parent_id.is_some())
        .bind(p.parent_id.as_ref().and_then(Option::as_deref))
        .execute(&mut *tx)
        .await?;
        touched.insert(p.id.clone());
    }
    tx.commit().await?;
    scope::refresh_community(&state, &id).await?;
    scope::reconcile_community(&state, &id).await?;
    util::emit_visibility_diff(&state, &id, &before, &touched).await?;
    let access = access::community_access(&state, &caller.fid, &id).await?;
    let items = util::visible_channels(&state, &access).await?;
    Ok(Json(
        json!({ "items": items.iter().map(|c| c.json(state.host(), None)).collect::<Vec<_>>() }),
    ))
}
