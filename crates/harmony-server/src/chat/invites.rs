// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Invites (spec §2.7, §5.7).

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    access, audit,
    auth::{Caller, MaybeCaller, OptionalJson},
    communities::{MAX_COMMUNITIES_PER_ACTOR, full_view, joined},
    error::{ChatCode, ChatError, ChatResult},
    ids::{invite_code, now_ms},
    perms, scope,
    state::ChatState,
    util::{self, Page, double_option},
};

/// Active invites per community (spec §7).
pub const MAX_INVITES: i64 = 1000;
/// Active personal (DM) invites per actor.
pub const MAX_DM_INVITES: i64 = 20;
const DEFAULT_EXPIRY_SECONDS: i64 = 604_800;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/communities/{id}/invites", post(create).get(list))
        .route("/me/invites", post(create_dm).get(list_dm))
        .route("/invites/{code}", get(preview).delete(revoke))
        .route("/invites/{code}/accept", post(accept))
}

#[derive(sqlx::FromRow)]
struct InviteRow {
    code: String,
    kind: String,
    community_id: Option<String>,
    channel_id: Option<String>,
    inviter: String,
    created_at: i64,
    expires_at: Option<i64>,
    max_uses: Option<i32>,
    uses: i32,
}

const INVITE_COLS: &str =
    "code, kind, community_id, channel_id, inviter, created_at, expires_at, max_uses, uses";

impl InviteRow {
    fn json(&self) -> Value {
        json!({
            "code": self.code, "kind": self.kind, "community_id": self.community_id,
            "target": (self.kind == "dm").then_some(&self.inviter), "channel_id": self.channel_id,
            "inviter": self.inviter, "created_at": self.created_at, "expires_at": self.expires_at,
            "max_uses": self.max_uses, "uses": self.uses,
        })
    }

    fn is_dm(&self) -> bool {
        self.kind == "dm"
    }

    fn usable(&self, now: i64) -> bool {
        self.expires_at.is_none_or(|e| e > now) && self.max_uses.is_none_or(|m| self.uses < m)
    }
}

#[derive(Deserialize, Default)]
struct CreateBody {
    channel_id: Option<String>,
    #[serde(default, deserialize_with = "double_option")]
    expires_in_seconds: Option<Option<i64>>,
    max_uses: Option<i32>,
}

async fn create(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    OptionalJson(body): OptionalJson<CreateBody>,
) -> ChatResult<(StatusCode, Json<Value>)> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    match &body.channel_id {
        Some(cid) => {
            let channel = access::channel_access(&state, &caller.fid, cid).await?;
            if channel.channel.community_id.as_deref() != Some(id.as_str()) {
                return Err(ChatError::validation(
                    "channel_id",
                    "not a channel of this community",
                ));
            }
            channel.require(perms::CREATE_INVITE)?;
        }
        None => access.require(perms::CREATE_INVITE)?,
    }
    let seconds = expiry_seconds(body.expires_in_seconds)?;
    if body.max_uses.is_some_and(|m| m < 1) {
        return Err(ChatError::validation("max_uses", "must be at least 1"));
    }
    let now = now_ms();
    let active: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat_invites WHERE community_id = $1 AND (expires_at IS NULL OR expires_at > $2) \
         AND (max_uses IS NULL OR uses < max_uses)",
    )
    .bind(&id)
    .bind(now)
    .fetch_one(state.pool())
    .await?;
    if active >= MAX_INVITES {
        return Err(ChatError::limit("invites per community"));
    }
    let code = invite_code();
    let expires_at = seconds.map(|s| now + s * 1000);
    sqlx::query(
        "INSERT INTO chat_invites (code, community_id, channel_id, inviter, created_at, expires_at, max_uses) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&code)
    .bind(&id)
    .bind(&body.channel_id)
    .bind(&caller.fid)
    .bind(now)
    .bind(expires_at)
    .bind(body.max_uses)
    .execute(state.pool())
    .await?;
    let row: InviteRow = sqlx::query_as(&format!(
        "SELECT {INVITE_COLS} FROM chat_invites WHERE code = $1"
    ))
    .bind(&code)
    .fetch_one(state.pool())
    .await?;
    audit::record(
        &state,
        &id,
        audit::Entry {
            actor: &caller.fid,
            action: "invite.create",
            target_type: "invite",
            target_id: Some(&code),
            channel_id: body.channel_id.as_deref(),
            changes: Some(json!({
                "channel_id": body.channel_id, "max_uses": body.max_uses, "expires_at": expires_at,
            })),
            ..audit::Entry::default()
        },
    )
    .await?;
    Ok((StatusCode::CREATED, Json(row.json())))
}

fn expiry_seconds(requested: Option<Option<i64>>) -> ChatResult<Option<i64>> {
    match requested {
        None => Ok(Some(DEFAULT_EXPIRY_SECONDS)),
        Some(None) => Ok(None),
        Some(Some(s)) if s > 0 => Ok(Some(s)),
        Some(Some(_)) => Err(ChatError::validation(
            "expires_in_seconds",
            "must be positive",
        )),
    }
}

/// `POST /me/invites`: a personal invite link that opens a DM with the caller (kind `dm`).
async fn create_dm(
    State(state): State<ChatState>,
    caller: Caller,
    OptionalJson(body): OptionalJson<CreateBody>,
) -> ChatResult<(StatusCode, Json<Value>)> {
    caller.own()?;
    let seconds = expiry_seconds(body.expires_in_seconds)?;
    if body.max_uses.is_some_and(|m| m < 1) {
        return Err(ChatError::validation("max_uses", "must be at least 1"));
    }
    let now = now_ms();
    let active: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat_invites WHERE kind = 'dm' AND inviter = $1 \
         AND (expires_at IS NULL OR expires_at > $2) AND (max_uses IS NULL OR uses < max_uses)",
    )
    .bind(&caller.fid)
    .bind(now)
    .fetch_one(state.pool())
    .await?;
    if active >= MAX_DM_INVITES {
        return Err(ChatError::limit("personal invites"));
    }
    let code = invite_code();
    sqlx::query(
        "INSERT INTO chat_invites (code, kind, community_id, inviter, created_at, expires_at, max_uses) \
         VALUES ($1, 'dm', NULL, $2, $3, $4, $5)",
    )
    .bind(&code)
    .bind(&caller.fid)
    .bind(now)
    .bind(seconds.map(|s| now + s * 1000))
    .bind(body.max_uses)
    .execute(state.pool())
    .await?;
    let row: InviteRow = sqlx::query_as(&format!(
        "SELECT {INVITE_COLS} FROM chat_invites WHERE code = $1"
    ))
    .bind(&code)
    .fetch_one(state.pool())
    .await?;
    Ok((StatusCode::CREATED, Json(row.json())))
}

/// `GET /me/invites`: the caller's own personal invites that still work.
async fn list_dm(State(state): State<ChatState>, caller: Caller) -> ChatResult<Json<Value>> {
    caller.own()?;
    let rows: Vec<InviteRow> = sqlx::query_as(&format!(
        "SELECT {INVITE_COLS} FROM chat_invites WHERE kind = 'dm' AND inviter = $1 \
         AND (expires_at IS NULL OR expires_at > $2) AND (max_uses IS NULL OR uses < max_uses) \
         ORDER BY created_at, code"
    ))
    .bind(&caller.fid)
    .bind(now_ms())
    .fetch_all(state.pool())
    .await?;
    let items: Vec<Value> = rows.iter().map(InviteRow::json).collect();
    Ok(Json(json!({ "items": items, "next": null })))
}

async fn list(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    Query(page): Query<Page>,
) -> ChatResult<Json<Value>> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    access.require(perms::MANAGE_COMMUNITY)?;
    let limit = page.limit(50, 100)?;
    let after = page.after.clone().unwrap_or_default();
    let rows: Vec<InviteRow> = sqlx::query_as(&format!(
        "SELECT {INVITE_COLS} FROM chat_invites WHERE community_id = $1 AND code > $2 ORDER BY code LIMIT $3"
    ))
    .bind(&id)
    .bind(&after)
    .bind(limit + 1)
    .fetch_all(state.pool())
    .await?;
    let more = i64::try_from(rows.len()).unwrap_or(0) > limit;
    let items: Vec<Value> = rows
        .iter()
        .take(usize::try_from(limit).unwrap_or(50))
        .map(InviteRow::json)
        .collect();
    let next = if more {
        items.last().map(|i| i["code"].clone())
    } else {
        None
    };
    Ok(Json(json!({ "items": items, "next": next })))
}

fn invalid() -> ChatError {
    ChatError::new(
        ChatCode::InviteInvalid,
        "the invite is expired, used up or revoked",
    )
}

async fn find(state: &ChatState, code: &str) -> ChatResult<InviteRow> {
    let row: Option<InviteRow> = sqlx::query_as(&format!(
        "SELECT {INVITE_COLS} FROM chat_invites WHERE code = $1"
    ))
    .bind(code)
    .fetch_optional(state.pool())
    .await?;
    let row = row.ok_or_else(invalid)?;
    // Nor does a link made by somebody of a blocked server.
    if row.usable(now_ms())
        && access::server_admits(state, &row.inviter)
        && !closed(state, &row).await?
    {
        Ok(row)
    } else {
        Err(invalid())
    }
}

/// Whether the invite is to a community that is closed: it is then like any dead link.
async fn closed(state: &ChatState, invite: &InviteRow) -> ChatResult<bool> {
    let Some(id) = &invite.community_id else {
        return Ok(false);
    };
    let community = access::community(state.pool(), id).await?;
    Ok(community.is_some_and(|c| c.closed_at.is_some()))
}

async fn preview(
    State(state): State<ChatState>,
    MaybeCaller(caller): MaybeCaller,
    Path(code): Path<String>,
) -> ChatResult<Json<Value>> {
    let invite = find(&state, &code).await?;
    if invite.is_dm() {
        return dm_preview(&state, &invite).await;
    }
    let community_id = invite.community_id.clone().ok_or_else(invalid)?;
    let community = access::community(state.pool(), &community_id)
        .await?
        .ok_or_else(invalid)?;
    // Anonymous previews cannot be told from anyone else; a caller known to be from an
    // excluded server is refused (spec §10.1).
    if let Some(caller) = &caller {
        access::federation_allows(&state, &community, &caller.fid)?;
    }
    let count = access::member_count(state.pool(), &community.id).await?;
    let display_name = super::profile::display_name(&state, &invite.inviter).await?;
    Ok(Json(json!({
        "code": invite.code, "kind": "community", "host": state.host(),
        "community": {
            "id": community.id, "name": community.name, "description": community.description,
            "icon": community.icon, "member_count": count,
        },
        "inviter": { "fid": invite.inviter, "display_name": display_name },
        "expires_at": invite.expires_at,
        // When true, a client without an account may start signup on this host from the invite
        // (the page at `/invite/<code>`, spec §10.1).
        "signup_available": state.settings().allow_invite_signups,
    })))
}

/// The preview of a personal invite: who it opens a DM with, but no community.
async fn dm_preview(state: &ChatState, invite: &InviteRow) -> ChatResult<Json<Value>> {
    let profile = super::profile::profile_value(state, &invite.inviter).await?;
    let (display_name, avatar) = (&profile["display_name"], &profile["avatar"]);
    Ok(Json(json!({
        "code": invite.code, "kind": "dm", "host": state.host(),
        "inviter": { "fid": invite.inviter, "display_name": display_name, "avatar": avatar },
        "expires_at": invite.expires_at,
        "signup_available": state.settings().allow_invite_signups,
    })))
}

/// Accepting a personal invite: checks it and counts the person once. The client then starts
/// the DM with the inviter, through the usual DM flow (spec §3.3), which also covers
/// inviters and invitees on different servers.
async fn accept_dm(
    state: &ChatState,
    caller: &Caller,
    invite: &InviteRow,
) -> ChatResult<Json<Value>> {
    if invite.inviter == caller.fid {
        return Err(ChatError::validation(
            "code",
            "this is your own invite link",
        ));
    }
    // A block looks like any dead link, so the blocked person learns nothing.
    let blocked: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM chat_blocks WHERE fid = $1 AND blocked = $2)",
    )
    .bind(&invite.inviter)
    .bind(&caller.fid)
    .fetch_one(state.pool())
    .await?;
    if blocked {
        return Err(invalid());
    }
    let answer = || Json(json!({ "kind": "dm", "inviter": invite.inviter }));
    let used: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM chat_invite_uses WHERE code = $1 AND fid = $2)",
    )
    .bind(&invite.code)
    .bind(&caller.fid)
    .fetch_one(state.pool())
    .await?;
    if used {
        return Ok(answer());
    }
    let now = now_ms();
    let claimed = sqlx::query(
        "UPDATE chat_invites SET uses = uses + 1 WHERE code = $1 \
         AND (expires_at IS NULL OR expires_at > $2) AND (max_uses IS NULL OR uses < max_uses)",
    )
    .bind(&invite.code)
    .bind(now)
    .execute(state.pool())
    .await?
    .rows_affected();
    if claimed == 0 {
        return Err(invalid());
    }
    sqlx::query("INSERT INTO chat_invite_uses (code, fid) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(&invite.code)
        .bind(&caller.fid)
        .execute(state.pool())
        .await?;
    Ok(answer())
}

/// The body of an accept: the persona to join as, if any (spec §2.11.6).
#[derive(Deserialize, Default)]
struct AcceptBody {
    persona: Option<harmony_core::persona::PersonaCert>,
}

async fn accept(
    State(state): State<ChatState>,
    caller: Caller,
    Path(code): Path<String>,
    super::auth::OptionalJson(body): super::auth::OptionalJson<AcceptBody>,
) -> ChatResult<Json<Value>> {
    let pool = state.pool();
    let now = now_ms();
    let row: Option<InviteRow> = sqlx::query_as(&format!(
        "SELECT {INVITE_COLS} FROM chat_invites WHERE code = $1"
    ))
    .bind(&code)
    .fetch_optional(pool)
    .await?;
    let invite = row.ok_or_else(invalid)?;
    if !access::server_admits(&state, &invite.inviter) || closed(&state, &invite).await? {
        return Err(invalid());
    }
    if invite.is_dm() {
        return accept_dm(&state, &caller, &invite).await;
    }
    let community_id = invite.community_id.clone().ok_or_else(invalid)?;
    if !caller.local
        && let Some(community) = access::community(pool, &community_id).await?
    {
        access::federation_allows(&state, &community, &caller.fid)?;
    }
    // Idempotent for members, before the validity check: they just get their view again.
    if let Some(member) = access::member(pool, &community_id, &caller.fid).await? {
        let access = access::community_access(&state, &caller.fid, &community_id).await?;
        let count = access::member_count(pool, &community_id).await?;
        return Ok(Json(json!({
            "community": access.community.json(state.host(), count),
            "member": member.json(&community_id), "channel_id": invite.channel_id,
        })));
    }
    if !invite.usable(now) {
        return Err(invalid());
    }
    // A persona to join as is checked before anything changes, so a bad one costs no invite
    // use and leaves no member behind.
    if let Some(cert) = &body.persona {
        super::members::check_persona_cert(
            &state,
            &caller.fid,
            &format!("chat:{community_id}"),
            cert,
        )
        .await?;
    }
    // Counted before the transaction: whoever holds the community must not need a second
    // connection, or waiting joins would use up the pool.
    let joined = joined(pool, &caller.fid).await?;
    // One step from the ban check to the new member, with the community held as `ban` holds it.
    let mut tx = pool.begin().await?;
    super::members::hold_community(&mut tx, &community_id).await?;
    // Read again under the lock: it may have been closed meanwhile.
    let closed: bool =
        sqlx::query_scalar("SELECT closed_at IS NOT NULL FROM chat_communities WHERE id = $1")
            .bind(&community_id)
            .fetch_optional(&mut *tx)
            .await?
            .unwrap_or(true);
    if closed {
        return Err(invalid());
    }
    let banned: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM chat_bans WHERE community_id = $1 AND fid = $2)",
    )
    .bind(&community_id)
    .bind(&caller.fid)
    .fetch_one(&mut *tx)
    .await?;
    if banned {
        return Err(ChatError::new(
            ChatCode::Banned,
            "you are banned from this community",
        ));
    }
    // Another accept of the same person may have come first: it costs no second use.
    let member: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM chat_members WHERE community_id = $1 AND fid = $2)",
    )
    .bind(&community_id)
    .bind(&caller.fid)
    .fetch_one(&mut *tx)
    .await?;
    if member {
        drop(tx);
        let access = access::community_access(&state, &caller.fid, &community_id).await?;
        let count = access::member_count(pool, &community_id).await?;
        return Ok(Json(json!({
            "community": access.community.json(state.host(), count),
            "member": access.member.json(&community_id), "channel_id": invite.channel_id,
        })));
    }
    if access::member_count(&mut *tx, &community_id).await?
        >= i64::from(state.settings().max_members)
    {
        return Err(ChatError::limit("members per community"));
    }
    if joined >= MAX_COMMUNITIES_PER_ACTOR {
        return Err(ChatError::limit("communities per actor"));
    }
    let claimed = sqlx::query(
        "UPDATE chat_invites SET uses = uses + 1 WHERE code = $1 \
         AND (expires_at IS NULL OR expires_at > $2) AND (max_uses IS NULL OR uses < max_uses)",
    )
    .bind(&code)
    .bind(now)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if claimed == 0 {
        return Err(invalid());
    }
    // The persona goes in with the member: the first `member.add` already carries it.
    sqlx::query(
        "INSERT INTO chat_members (community_id, fid, joined_at, persona) VALUES ($1, $2, $3, $4)",
    )
    .bind(&community_id)
    .bind(&caller.fid)
    .bind(now)
    .bind(
        body.persona
            .as_ref()
            .and_then(|c| serde_json::to_value(c).ok()),
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let access = access::community_access(&state, &caller.fid, &community_id).await?;
    let view = full_view(&state, &access).await?;
    state
        .publish(std::slice::from_ref(&caller.fid), "community.create", view)
        .await;
    let others: Vec<String> = access::member_fids(&state, &community_id)
        .await?
        .into_iter()
        .filter(|f| f != &caller.fid)
        .collect();
    state
        .publish(&others, "member.add", access.member.json(&community_id))
        .await;
    scope::reconcile_community(&state, &community_id).await?;
    announce_joined(&state, &access).await?;
    let channel_id = match &invite.channel_id {
        Some(cid)
            if access::channel_access(&state, &caller.fid, cid)
                .await
                .is_ok() =>
        {
            Some(cid.clone())
        }
        _ => None,
    };
    let count = access::member_count(pool, &community_id).await?;
    Ok(Json(json!({
        "community": access.community.json(state.host(), count),
        "member": access.member.json(&community_id), "channel_id": channel_id,
    })))
}

/// Spec §10.1: a "joined" system entry in every text channel the new member can see. Clients
/// render it from the `system.joined` event; it is not stored as a message (the host has no
/// content keys and cannot make an envelope).
async fn announce_joined(
    state: &ChatState,
    access: &super::access::CommunityAccess,
) -> ChatResult<()> {
    let at = now_ms();
    let viewing = access::Viewing::load(state, &access.community.id).await?;
    for channel in util::visible_channels(state, access).await? {
        if !channel.is_text() {
            continue;
        }
        let viewers = viewing.viewers(&channel);
        state
            .publish(
                &viewers,
                "system.joined",
                json!({
                    "channel_id": channel.id, "community_id": access.community.id,
                    "fid": access.member.fid, "at": at,
                }),
            )
            .await;
    }
    Ok(())
}

async fn revoke(
    State(state): State<ChatState>,
    caller: Caller,
    Path(code): Path<String>,
) -> ChatResult<StatusCode> {
    let row: Option<InviteRow> = sqlx::query_as(&format!(
        "SELECT {INVITE_COLS} FROM chat_invites WHERE code = $1"
    ))
    .bind(&code)
    .fetch_optional(state.pool())
    .await?;
    let invite = row.ok_or_else(ChatError::not_found)?;
    if invite.is_dm() {
        if invite.inviter != caller.fid {
            return Err(ChatError::not_found());
        }
        sqlx::query("DELETE FROM chat_invites WHERE code = $1")
            .bind(&code)
            .execute(state.pool())
            .await?;
        return Ok(StatusCode::NO_CONTENT);
    }
    let community_id = invite
        .community_id
        .clone()
        .ok_or_else(ChatError::not_found)?;
    let access = access::community_access(&state, &caller.fid, &community_id).await?;
    if invite.inviter != caller.fid {
        access.require(perms::MANAGE_COMMUNITY)?;
    }
    sqlx::query("DELETE FROM chat_invites WHERE code = $1")
        .bind(&code)
        .execute(state.pool())
        .await?;
    audit::record(
        &state,
        &community_id,
        audit::Entry {
            actor: &caller.fid,
            action: "invite.revoke",
            target_type: "invite",
            target_id: Some(&code),
            ..audit::Entry::default()
        },
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
