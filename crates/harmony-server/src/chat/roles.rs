// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Roles (spec §2.3, §5.5).

use std::collections::BTreeSet;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, patch, put},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    access::{self, CommunityAccess},
    audit::{self, Diff, Entry},
    auth::{Caller, ChatJson},
    error::{ChatError, ChatResult},
    ids::ulid,
    model::{CHANNEL_COLS, ChannelRow, RoleRow},
    perms, scope,
    state::ChatState,
    util::{self, double_option},
};

/// Roles per community, including `@everyone` (spec §7).
pub const MAX_ROLES: i64 = 250;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/communities/{id}/roles", get(list).post(create))
        .route("/communities/{id}/roles/positions", put(reposition))
        .route("/roles/{rid}", patch(update).delete(delete))
        // A change of permissions and of the groups that follow from it is carried through.
        .layer(axum::middleware::from_fn(super::mls::detached))
}

async fn list(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ChatResult<Json<Value>> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    Ok(Json(
        json!({ "items": access.roles.iter().map(RoleRow::json).collect::<Vec<_>>() }),
    ))
}

/// Spec §2.3: only permissions the actor holds may be granted.
fn check_grant(access: &CommunityAccess, newly_granted: u64) -> ChatResult<()> {
    if perms::is_all(access.base) || newly_granted & !access.base == 0 {
        Ok(())
    } else {
        Err(ChatError::hierarchy().with("reason", "cannot grant permissions you do not hold"))
    }
}

/// Spec §2.3: only roles below the actor's highest role may be touched.
pub(crate) fn check_below(access: &CommunityAccess, role: &RoleRow) -> ChatResult<()> {
    if access.is_owner() || role.position < access.position() {
        Ok(())
    } else {
        Err(ChatError::hierarchy())
    }
}

#[derive(Deserialize)]
struct CreateBody {
    name: String,
    permissions: Option<String>,
    color: Option<i32>,
    hoist: Option<bool>,
    mentionable: Option<bool>,
}

fn check_color(color: Option<i32>) -> ChatResult<()> {
    match color {
        Some(c) if !(0..=0x00FF_FFFF).contains(&c) => {
            Err(ChatError::validation("color", "must be a 24-bit RGB value"))
        }
        _ => Ok(()),
    }
}

async fn create(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    ChatJson(body): ChatJson<CreateBody>,
) -> ChatResult<(StatusCode, Json<Value>)> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    access.require(perms::MANAGE_ROLES)?;
    let name = util::text("name", &body.name, 1, 100)?;
    let bits = match &body.permissions {
        Some(p) => util::bitset("permissions", p)?,
        None => 0,
    };
    check_color(body.color)?;
    check_grant(&access, bits)?;
    if i64::try_from(access.roles.len()).unwrap_or(i64::MAX) >= MAX_ROLES {
        return Err(ChatError::limit("roles per community"));
    }
    let role_id = ulid();
    let mut tx = state.pool().begin().await?;
    // New roles go to position 1; everything above shifts up (spec §5.5). The caller can only
    // create below their own highest role, so a non-owner's new role must stay below it.
    sqlx::query(
        "UPDATE chat_roles SET position = position + 1 WHERE community_id = $1 AND position >= 1",
    )
    .bind(&id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO chat_roles (id, community_id, name, color, position, permissions, hoist, mentionable) \
         VALUES ($1, $2, $3, $4, 1, $5, $6, $7)",
    )
    .bind(&role_id)
    .bind(&id)
    .bind(&name)
    .bind(body.color)
    .bind(i64::try_from(bits).unwrap_or(0))
    .bind(body.hoist.unwrap_or(false))
    .bind(body.mentionable.unwrap_or(false))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let roles = access::roles(state.pool(), &id).await?;
    let role = roles
        .iter()
        .find(|r| r.id == role_id)
        .cloned()
        .ok_or_else(ChatError::not_found)?;
    let members = access::member_fids(&state, &id).await?;
    state.publish(&members, "role.create", role.json()).await;
    audit::record(
        &state,
        &id,
        Entry {
            actor: &caller.fid,
            action: "role.create",
            target_type: "role",
            target_id: Some(&role_id),
            changes: Some(json!({ "name": role.name })),
            ..Entry::default()
        },
    )
    .await?;
    Ok((StatusCode::CREATED, Json(role.json())))
}

#[derive(Deserialize)]
struct UpdateBody {
    name: Option<String>,
    permissions: Option<String>,
    #[serde(default, deserialize_with = "double_option")]
    color: Option<Option<i32>>,
    hoist: Option<bool>,
    mentionable: Option<bool>,
}

async fn role_access(
    state: &ChatState,
    caller: &Caller,
    rid: &str,
) -> ChatResult<(CommunityAccess, RoleRow)> {
    let community_id: String =
        sqlx::query_scalar("SELECT community_id FROM chat_roles WHERE id = $1")
            .bind(rid)
            .fetch_optional(state.pool())
            .await?
            .ok_or_else(ChatError::not_found)?;
    let access = access::community_access(state, &caller.fid, &community_id).await?;
    let role = access
        .roles
        .iter()
        .find(|r| r.id == rid)
        .cloned()
        .ok_or_else(ChatError::not_found)?;
    Ok((access, role))
}

async fn update(
    State(state): State<ChatState>,
    caller: Caller,
    Path(rid): Path<String>,
    ChatJson(body): ChatJson<UpdateBody>,
) -> ChatResult<Json<Value>> {
    let (access, role) = role_access(&state, &caller, &rid).await?;
    access.require(perms::MANAGE_ROLES)?;
    let is_everyone = role.id == role.community_id;
    // @everyone sits at position 0, below every other role, so the hierarchy check passes for
    // anyone with MANAGE_ROLES except that nobody may rename it.
    check_below(&access, &role)?;
    if body.name.is_some() && is_everyone {
        return Err(ChatError::validation("name", "@everyone cannot be renamed"));
    }
    let name = match &body.name {
        Some(name) => Some(util::text("name", name, 1, 100)?),
        None => None,
    };
    let bits = match &body.permissions {
        Some(p) => Some(util::bitset("permissions", p)?),
        None => None,
    };
    if let Some(color) = body.color {
        check_color(color)?;
    }
    let before = util::visibility(&state, &role.community_id).await?;
    // The row is read again under a lock and only the fields of the body change, so two
    // edits of different fields both hold, and the grant check sees the current permissions.
    let mut tx = state.pool().begin().await?;
    let old: RoleRow = sqlx::query_as(
        "SELECT id, community_id, name, color, position, permissions, hoist, mentionable \
         FROM chat_roles WHERE id = $1 FOR UPDATE",
    )
    .bind(&rid)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(ChatError::not_found)?;
    check_below(&access, &old)?;
    let mut role = old.clone();
    if let Some(name) = name {
        role.name = name;
    }
    if let Some(bits) = bits {
        check_grant(&access, bits & !role.bits())?;
        role.permissions = i64::try_from(bits).unwrap_or(0);
    }
    if let Some(color) = body.color {
        role.color = color;
    }
    if let Some(h) = body.hoist {
        role.hoist = h;
    }
    if let Some(m) = body.mentionable {
        role.mentionable = m;
    }
    sqlx::query(
        "UPDATE chat_roles SET name = $2, color = $3, permissions = $4, hoist = $5, mentionable = $6 WHERE id = $1",
    )
    .bind(&rid)
    .bind(&role.name)
    .bind(role.color)
    .bind(role.permissions)
    .bind(role.hoist)
    .bind(role.mentionable)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let members = access::member_fids(&state, &role.community_id).await?;
    state.publish(&members, "role.update", role.json()).await;
    util::emit_visibility_diff(&state, &role.community_id, &before, &BTreeSet::new()).await?;
    scope::reconcile_community(&state, &role.community_id).await?;
    let mut diff = Diff::default();
    diff.field("name", old.name, role.name.clone());
    diff.field("color", old.color, role.color);
    diff.field(
        "permissions",
        old.permissions.to_string(),
        role.permissions.to_string(),
    );
    diff.field("hoist", old.hoist, role.hoist);
    diff.field("mentionable", old.mentionable, role.mentionable);
    if let Some(changes) = diff.into_value() {
        audit::record(
            &state,
            &role.community_id,
            Entry {
                actor: &caller.fid,
                action: "role.update",
                target_type: "role",
                target_id: Some(&rid),
                changes: Some(changes),
                ..Entry::default()
            },
        )
        .await?;
    }
    Ok(Json(role.json()))
}

async fn delete(
    State(state): State<ChatState>,
    caller: Caller,
    Path(rid): Path<String>,
) -> ChatResult<StatusCode> {
    let (access, role) = role_access(&state, &caller, &rid).await?;
    access.require(perms::MANAGE_ROLES)?;
    if role.id == role.community_id {
        return Err(ChatError::validation("id", "@everyone cannot be deleted"));
    }
    check_below(&access, &role)?;
    let community_id = role.community_id.clone();
    let before = util::visibility(&state, &community_id).await?;
    // Overwrites naming the role go with it.
    let mut changed = BTreeSet::new();
    let mut tx = state.pool().begin().await?;
    // Not while a member with this role moves to another account (§8.4).
    super::members::hold_community(&mut tx, &community_id).await?;
    scope::lock_scopes(&mut tx, &community_id).await?;
    for channel in sqlx::query_as::<_, ChannelRow>(&format!(
        "SELECT {CHANNEL_COLS} FROM chat_channels WHERE community_id = $1 ORDER BY id FOR UPDATE"
    ))
    .bind(&community_id)
    .fetch_all(&mut *tx)
    .await?
    {
        let kept: Vec<_> = channel
            .overwrites
            .0
            .iter()
            .filter(|o| !(o.kind == "role" && o.id == rid))
            .cloned()
            .collect();
        if kept.len() != channel.overwrites.0.len() {
            sqlx::query("UPDATE chat_channels SET overwrites = $2 WHERE id = $1")
                .bind(&channel.id)
                .bind(sqlx::types::Json(&kept))
                .execute(&mut *tx)
                .await?;
            changed.insert(channel.id);
        }
    }
    sqlx::query("DELETE FROM chat_roles WHERE id = $1")
        .bind(&rid)
        .execute(&mut *tx)
        .await?;
    scope::rescope(&mut tx, &community_id).await?;
    tx.commit().await?;
    let members = access::member_fids(&state, &community_id).await?;
    state
        .publish(
            &members,
            "role.delete",
            json!({ "id": rid, "community_id": community_id }),
        )
        .await;
    scope::refresh_community(&state, &community_id).await?;
    util::emit_visibility_diff(&state, &community_id, &before, &changed).await?;
    scope::reconcile_community(&state, &community_id).await?;
    audit::record(
        &state,
        &community_id,
        Entry {
            actor: &caller.fid,
            action: "role.delete",
            target_type: "role",
            target_id: Some(&rid),
            changes: Some(json!({ "name": role.name })),
            ..Entry::default()
        },
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Position {
    id: String,
    position: i32,
}

async fn reposition(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    ChatJson(body): ChatJson<Vec<Position>>,
) -> ChatResult<Json<Value>> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    access.require(perms::MANAGE_ROLES)?;
    let mut seen = BTreeSet::new();
    let mut positions: Vec<(String, i32)> = access
        .roles
        .iter()
        .map(|r| (r.id.clone(), r.position))
        .collect();
    for p in &body {
        let role = access
            .roles
            .iter()
            .find(|r| r.id == p.id)
            .ok_or_else(|| ChatError::validation("id", "unknown role"))?;
        if role.id == id || p.position < 1 {
            return Err(ChatError::validation(
                "position",
                "@everyone is fixed at 0; others start at 1",
            ));
        }
        if !seen.insert(p.id.clone()) {
            return Err(ChatError::validation("id", "duplicate role"));
        }
        check_below(&access, role)?;
        if !access.is_owner() && p.position >= access.position() {
            return Err(ChatError::hierarchy());
        }
        if let Some(entry) = positions.iter_mut().find(|e| e.0 == p.id) {
            entry.1 = p.position;
        }
    }
    let unique: BTreeSet<i32> = positions.iter().map(|e| e.1).collect();
    if unique.len() != positions.len() {
        return Err(ChatError::validation(
            "position",
            "positions must be unique",
        ));
    }
    let mut tx = state.pool().begin().await?;
    for (rid, position) in &positions {
        sqlx::query("UPDATE chat_roles SET position = $2 WHERE id = $1")
            .bind(rid)
            .bind(position)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    let roles = access::roles(state.pool(), &id).await?;
    let members = access::member_fids(&state, &id).await?;
    for role in roles.iter().filter(|r| seen.contains(&r.id)) {
        state.publish(&members, "role.update", role.json()).await;
    }
    Ok(Json(
        json!({ "items": roles.iter().map(RoleRow::json).collect::<Vec<_>>() }),
    ))
}
