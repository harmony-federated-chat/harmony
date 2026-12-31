// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Communities (spec §5.3).

use std::collections::BTreeSet;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    access::{self, CommunityAccess},
    audit,
    auth::{Caller, ChatJson},
    error::{ChatError, ChatResult},
    ids::{now_ms, ulid},
    model::CommunityRow,
    perms::{self, DEFAULT_EVERYONE},
    scope,
    state::ChatState,
    util::{self, double_option},
};

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/communities", post(create).get(list))
        .route("/communities/{id}", get(show).patch(update).delete(delete))
        .route("/communities/{id}/owner", post(transfer))
}

/// Communities per actor per host (spec §7).
pub const MAX_COMMUNITIES_PER_ACTOR: i64 = 200;

#[derive(Deserialize)]
struct CreateBody {
    name: String,
    icon: Option<String>,
}

/// The full community view a member gets: community, visible channels, roles, and themself.
pub(crate) async fn full_view(state: &ChatState, access: &CommunityAccess) -> ChatResult<Value> {
    let count = access::member_count(state.pool(), &access.community.id).await?;
    let channels = util::visible_channels(state, access).await?;
    let host = state.host();
    Ok(json!({
        "community": access.community.json(host, count),
        "channels": channels.iter().map(|c| c.json(host, None)).collect::<Vec<_>>(),
        "roles": access.roles.iter().map(super::model::RoleRow::json).collect::<Vec<_>>(),
        "me": access.member.json(&access.community.id),
    }))
}

async fn check_image(field: &str, state: &ChatState, image: Option<&str>) -> ChatResult<()> {
    if let Some(icon) = image
        && !super::profile::use_image(state.pool(), icon).await?
    {
        return Err(ChatError::validation(field, "unknown image"));
    }
    Ok(())
}

/// The permissions of a new community's `@everyone`: the chat defaults, plus `CONNECT | SPEAK |
/// VIDEO` on a host that implements harmony-voice (chat §2.5.1, harmony-voice §2.1).
fn everyone_defaults(state: &ChatState) -> u64 {
    if state.settings().voice {
        DEFAULT_EVERYONE | perms::VOICE_EVERYONE
    } else {
        DEFAULT_EVERYONE
    }
}

/// How many communities count towards [`MAX_COMMUNITIES_PER_ACTOR`]: closed ones do not.
pub(super) async fn joined(pool: &sqlx::PgPool, fid: &str) -> ChatResult<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM chat_members m JOIN chat_communities c ON c.id = m.community_id \
         WHERE m.fid = $1 AND c.closed_at IS NULL",
    )
    .bind(fid)
    .fetch_one(pool)
    .await?)
}

async fn create(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<CreateBody>,
) -> ChatResult<(StatusCode, Json<Value>)> {
    let policy = state.creation_policy().await?;
    if !super::creation::permits(&policy, state.admins(), &caller).await {
        return Err(super::creation::refusal(&caller));
    }
    let name = util::text("name", &body.name, 1, 100)?;
    check_image("icon", &state, body.icon.as_deref()).await?;
    let joined = joined(state.pool(), &caller.fid).await?;
    if joined >= MAX_COMMUNITIES_PER_ACTOR {
        return Err(ChatError::limit("communities per actor"));
    }
    let now = now_ms();
    let id = ulid();
    let category = ulid();
    let general = ulid();
    let mut tx = state.pool().begin().await?;
    sqlx::query(
        "INSERT INTO chat_communities (id, name, icon, owner, created_at) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&id)
    .bind(&name)
    .bind(&body.icon)
    .bind(&caller.fid)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO chat_roles (id, community_id, name, position, permissions) \
         VALUES ($1, $1, '@everyone', 0, $2)",
    )
    .bind(&id)
    .bind(i64::try_from(everyone_defaults(&state)).unwrap_or(0))
    .execute(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO chat_members (community_id, fid, joined_at) VALUES ($1, $2, $3)")
        .bind(&id)
        .bind(&caller.fid)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO chat_channels (id, community_id, type, name, position, created_at) \
         VALUES ($1, $2, 'category', 'Text Channels', 0, $3)",
    )
    .bind(&category)
    .bind(&id)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO chat_channels (id, community_id, type, name, parent_id, position, created_at) \
         VALUES ($1, $2, 'text', 'general', $3, 0, $4)",
    )
    .bind(&general)
    .bind(&id)
    .bind(&category)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    scope::refresh_channel(&state, &general, Some(&caller)).await?;
    let access = access::community_access(&state, &caller.fid, &id).await?;
    let view = full_view(&state, &access).await?;
    state
        .publish(
            std::slice::from_ref(&caller.fid),
            "community.create",
            view.clone(),
        )
        .await;
    Ok((StatusCode::CREATED, Json(view)))
}

async fn list(State(state): State<ChatState>, caller: Caller) -> ChatResult<Json<Value>> {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT community_id FROM chat_members WHERE fid = $1 ORDER BY community_id",
    )
    .bind(&caller.fid)
    .fetch_all(state.pool())
    .await?;
    let mut items = Vec::new();
    for id in ids {
        if let Some(c) = access::community(state.pool(), &id).await?
            && c.closed_at.is_none()
        {
            let count = access::member_count(state.pool(), &id).await?;
            items.push(c.json(state.host(), count));
        }
    }
    Ok(Json(json!({ "items": items })))
}

async fn show(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ChatResult<Json<Value>> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    Ok(Json(full_view(&state, &access).await?))
}

#[derive(Deserialize)]
struct UpdateBody {
    name: Option<String>,
    #[serde(default, deserialize_with = "double_option")]
    description: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    icon: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    banner: Option<Option<String>>,
    federation_policy: Option<FederationPolicy>,
}

/// After a change of the federation policy: the devices of the members it shuts out leave the
/// groups (new keys), those it lets back in are added again, and everyone's lists follow.
async fn apply_policy(
    state: &ChatState,
    id: &str,
    visibility: &util::Visibility,
    before: &[String],
    after: &[String],
) -> ChatResult<()> {
    // A pending lease may name, or be held by, a device that is no longer admitted.
    sqlx::query(
        "UPDATE chat_leases SET used = true WHERE NOT used AND (community_id = $1 \
         OR group_id IN (SELECT group_id FROM chat_groups WHERE community_id = $1))",
    )
    .bind(id)
    .execute(state.pool())
    .await?;
    scope::refresh_community(state, id).await?;
    scope::reconcile_community(state, id).await?;
    // Those let back in first get the community: their clients may have dropped it.
    for fid in after.iter().filter(|f| !before.contains(f)) {
        if let Some(access) = access::community_if_served(state, fid, id).await? {
            let view = full_view(state, &access).await?;
            state
                .publish(std::slice::from_ref(fid), "community.create", view)
                .await;
        }
    }
    util::emit_visibility_diff(state, id, visibility, &BTreeSet::new()).await?;
    state.presence_after_policy(id, before, after).await
}

/// Spec §10.1: which servers' actors may join. Stored and returned; enforced with federation.
#[derive(Deserialize, serde::Serialize)]
struct FederationPolicy {
    mode: String,
    #[serde(default)]
    domains: Vec<String>,
}

async fn update(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    ChatJson(body): ChatJson<UpdateBody>,
) -> ChatResult<Json<Value>> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    access.require(perms::MANAGE_COMMUNITY)?;
    let name = body
        .name
        .as_deref()
        .map(|n| util::text("name", n, 1, 100))
        .transpose()?;
    let description = match &body.description {
        Some(d) => Some(util::optional_text("description", d.as_deref(), 1000)?),
        None => None,
    };
    if let Some(icon) = &body.icon {
        check_image("icon", &state, icon.as_deref()).await?;
    }
    if let Some(banner) = &body.banner {
        check_image("banner", &state, banner.as_deref()).await?;
    }
    let mut new_policy = None;
    if let Some(policy) = &body.federation_policy {
        if !matches!(policy.mode.as_str(), "open" | "blocklist" | "allowlist")
            || policy.domains.len() > 1000
        {
            return Err(ChatError::validation(
                "federation_policy",
                "mode must be open, blocklist or allowlist",
            ));
        }
        let domains: Vec<String> = policy
            .domains
            .iter()
            .map(|d| d.to_ascii_lowercase())
            .collect();
        new_policy = Some(json!({ "mode": policy.mode, "domains": domains }));
    }
    let before = if new_policy.is_some() {
        Some((
            util::visibility(&state, &id).await?,
            access::member_fids(&state, &id).await?,
        ))
    } else {
        None
    };
    // The row is read again under a lock and only the fields of the body change, so two edits
    // of different fields both hold: a block is not undone by an edit of the name.
    let mut tx = state.pool().begin().await?;
    let old: CommunityRow = sqlx::query_as(
        "SELECT id, name, description, icon, banner, owner, created_at, federation_policy, closed_at \
         FROM chat_communities WHERE id = $1 FOR NO KEY UPDATE",
    )
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(ChatError::not_found)?;
    let mut community = old.clone();
    if let Some(name) = name {
        community.name = name;
    }
    if let Some(description) = description {
        community.description = description;
    }
    if let Some(icon) = &body.icon {
        community.icon.clone_from(icon);
    }
    if let Some(banner) = &body.banner {
        community.banner.clone_from(banner);
    }
    if let Some(policy) = new_policy {
        if policy != old.federation_policy.0 {
            access::check_owner_admitted(&state, "federation_policy", &policy, &old.owner)?;
        }
        community.federation_policy = sqlx::types::Json(policy);
    }
    let before = before.filter(|_| community.federation_policy.0 != old.federation_policy.0);
    sqlx::query(
        "UPDATE chat_communities SET name = $2, description = $3, icon = $4, federation_policy = $5, banner = $6 WHERE id = $1",
    )
        .bind(&id)
        .bind(&community.name)
        .bind(&community.description)
        .bind(&community.icon)
        .bind(&community.federation_policy)
        .bind(&community.banner)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let count = access::member_count(state.pool(), &id).await?;
    let json = community.json(state.host(), count);
    let members = access::member_fids(&state, &id).await?;
    state
        .publish(&members, "community.update", json.clone())
        .await;
    if let Some((visibility, admitted)) = before {
        apply_policy(&state, &id, &visibility, &admitted, &members).await?;
    }
    let mut diff = audit::Diff::default();
    diff.field("name", old.name, community.name.clone());
    diff.field(
        "description",
        old.description,
        community.description.clone(),
    );
    diff.field("icon", old.icon, community.icon.clone());
    diff.field(
        "federation_policy",
        old.federation_policy.0,
        community.federation_policy.0.clone(),
    );
    if let Some(changes) = diff.into_value() {
        audit::record(
            &state,
            &id,
            audit::Entry {
                actor: &caller.fid,
                action: "community.update",
                target_type: "community",
                target_id: Some(&id),
                changes: Some(changes),
                ..audit::Entry::default()
            },
        )
        .await?;
    }
    Ok(Json(json))
}

async fn delete(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ChatResult<StatusCode> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    if !access.is_owner() {
        return Err(ChatError::new(
            super::error::ChatCode::MissingPermission,
            "only the owner can delete a community",
        )
        .with("permission", "OWNER"));
    }
    let members = access::member_fids(&state, &id).await?;
    remove(&state, &id, &members).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Deletes a community and everything in it for good, and tells `members`.
pub(super) async fn remove(state: &ChatState, id: &str, members: &[String]) -> ChatResult<()> {
    super::attachments::remove_files_where(
        state,
        "channel_id IN (SELECT id FROM chat_channels WHERE community_id = $1)",
        &id.to_owned(),
    )
    .await?;
    sqlx::query("DELETE FROM chat_groups WHERE community_id = $1")
        .bind(id)
        .execute(state.pool())
        .await?;
    sqlx::query("DELETE FROM chat_leases WHERE community_id = $1")
        .bind(id)
        .execute(state.pool())
        .await?;
    // Reports stay in the administrator's inbox, with what the community was called. Those of
    // auto-moderation were only for its moderators.
    sqlx::query("DELETE FROM chat_reports WHERE community_id = $1 AND automod_rule IS NOT NULL")
        .bind(id)
        .execute(state.pool())
        .await?;
    sqlx::query(
        "UPDATE chat_reports r SET community_name = c.name FROM chat_communities c \
         WHERE c.id = $1 AND r.community_id = c.id",
    )
    .bind(id)
    .execute(state.pool())
    .await?;
    // The pictures of emoji and stickers are public images with the ids of their owners (§2.16).
    sqlx::query(
        "DELETE FROM chat_images WHERE id IN (SELECT id FROM chat_emoji WHERE community_id = $1 \
         UNION SELECT id FROM chat_stickers WHERE community_id = $1)",
    )
    .bind(id)
    .execute(state.pool())
    .await?;
    // The community first, as a move of memberships does (§8.4); then its channels, which go
    // with it, in the order of their IDs.
    let mut tx = state.pool().begin().await?;
    sqlx::query("SELECT 1 FROM chat_communities WHERE id = $1 FOR UPDATE")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT id FROM chat_channels WHERE community_id = $1 ORDER BY id FOR UPDATE")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM chat_communities WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    state
        .publish(
            members,
            "community.remove",
            json!({ "community_id": id, "reason": "deleted" }),
        )
        .await;
    Ok(())
}

#[derive(Deserialize)]
struct TransferBody {
    fid: String,
}

async fn transfer(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    ChatJson(body): ChatJson<TransferBody>,
) -> ChatResult<Json<Value>> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    if !access.is_owner() {
        return Err(ChatError::missing_permission("OWNER"));
    }
    let new_owner = util::fid("fid", &body.fid)?;
    if access::member(state.pool(), &id, &new_owner)
        .await?
        .is_none()
    {
        return Err(ChatError::validation(
            "fid",
            "the new owner must be a member",
        ));
    }
    if !access::server_admits(&state, &new_owner) {
        return Err(ChatError::missing_permission("FEDERATION"));
    }
    // The policy is read with the row held, so that a change of it cannot pass this.
    let mut tx = state.pool().begin().await?;
    let policy: sqlx::types::Json<Value> = sqlx::query_scalar(
        "SELECT federation_policy FROM chat_communities WHERE id = $1 AND owner = $2 \
         FOR NO KEY UPDATE",
    )
    .bind(&id)
    .bind(&caller.fid)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ChatError::missing_permission("OWNER"))?;
    access::check_owner_admitted(&state, "fid", &policy.0, &new_owner)?;
    sqlx::query("UPDATE chat_communities SET owner = $2 WHERE id = $1")
        .bind(&id)
        .bind(&new_owner)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let mut community = access.community;
    let old_owner = std::mem::replace(&mut community.owner, new_owner.clone());
    let count = access::member_count(state.pool(), &id).await?;
    let json = community.json(state.host(), count);
    let members = access::member_fids(&state, &id).await?;
    state
        .publish(&members, "community.update", json.clone())
        .await;
    audit::record(
        &state,
        &id,
        audit::Entry {
            actor: &caller.fid,
            action: "community.transfer",
            target_type: "community",
            target_id: Some(&id),
            changes: Some(json!({ "owner": { "old": old_owner, "new": new_owner } })),
            ..audit::Entry::default()
        },
    )
    .await?;
    Ok(Json(json))
}
