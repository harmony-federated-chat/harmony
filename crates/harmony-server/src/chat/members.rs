// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Members and bans (spec §5.4).

use std::collections::BTreeSet;

use std::time::Duration;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, put},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    access::{self, CommunityAccess},
    audit::{self, Entry, ReasonQuery},
    auth::{Caller, ChatJson, OptionalJson},
    error::{ChatError, ChatResult},
    ids::now_ms,
    perms,
    roles::check_below,
    scope,
    state::ChatState,
    util::{self, Page, double_option},
};

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/communities/{id}/members", get(list))
        .route(
            "/communities/{id}/members/@me",
            axum::routing::delete(leave),
        )
        .route(
            "/communities/{id}/members/@me/persona",
            put(set_persona).delete(clear_persona),
        )
        .route(
            "/communities/{id}/members/{fid}",
            get(show).patch(update).delete(kick),
        )
        .route("/communities/{id}/bans", get(bans))
        .route("/communities/{id}/bans/{fid}", put(ban).delete(unban))
}

async fn list(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    Query(page): Query<Page>,
) -> ChatResult<Json<Value>> {
    access::community_access(&state, &caller.fid, &id).await?;
    let limit = page.limit(50, 100)?;
    let after = page.after.clone().unwrap_or_default();
    let mut rows = access::members_after(state.pool(), &id, &after, limit + 1).await?;
    let next = (i64::try_from(rows.len()).unwrap_or(0) > limit).then(|| {
        rows.pop();
        rows.last().map(|m| m.fid.clone())
    });
    Ok(Json(json!({
        "items": rows.iter().map(|m| m.json(&id)).collect::<Vec<_>>(),
        "next": next.flatten(),
    })))
}

async fn show(
    State(state): State<ChatState>,
    caller: Caller,
    Path((id, fid)): Path<(String, String)>,
) -> ChatResult<Json<Value>> {
    access::community_access(&state, &caller.fid, &id).await?;
    let member = access::member(state.pool(), &id, &fid)
        .await?
        .ok_or_else(ChatError::not_found)?;
    Ok(Json(member.json(&id)))
}

#[derive(Deserialize)]
struct UpdateBody {
    #[serde(default, deserialize_with = "double_option")]
    nick: Option<Option<String>>,
    roles: Option<Vec<String>>,
}

/// Spec §2.3: members can only be touched by actors whose highest role is above the target's;
/// the owner cannot be targeted.
pub(crate) fn check_target(
    access: &CommunityAccess,
    target: &super::model::MemberRow,
) -> ChatResult<()> {
    if target.fid == access.community.owner {
        return Err(ChatError::hierarchy().with("reason", "the owner cannot be targeted"));
    }
    if access.is_owner() {
        return Ok(());
    }
    if access::highest_position(&access.roles, target) >= access.position() {
        return Err(ChatError::hierarchy());
    }
    Ok(())
}

async fn update(
    State(state): State<ChatState>,
    caller: Caller,
    Path((id, fid)): Path<(String, String)>,
    ChatJson(body): ChatJson<UpdateBody>,
) -> ChatResult<Json<Value>> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    // Who manages roles may do more: a bot that gives a role to each who joins.
    let limit = if access.require(perms::MANAGE_ROLES).is_ok() {
        600
    } else {
        60
    };
    state.limiter().check(
        &format!("member-update:{}", caller.fid),
        limit,
        Duration::from_secs(60),
    )?;
    let target = access::member(state.pool(), &id, &fid)
        .await?
        .ok_or_else(ChatError::not_found)?;
    let mut nick = target.nick.clone();
    if let Some(new_nick) = &body.nick {
        if fid == caller.fid {
            access.require(perms::CHANGE_NICKNAME)?;
        } else {
            access.require(perms::MANAGE_NICKNAMES)?;
            check_target(&access, &target)?;
        }
        nick = util::optional_text("nick", new_nick.as_deref(), 32)?;
    }
    let had: BTreeSet<&String> = target.roles.iter().collect();
    let new_roles = body
        .roles
        .as_ref()
        .filter(|new| new.iter().collect::<BTreeSet<_>>() != had);
    if body.roles.is_some() {
        access.require(perms::MANAGE_ROLES)?;
    }
    // Nothing to change: no work and no event.
    if nick == target.nick && new_roles.is_none() {
        return Ok(Json(target.json(&id)));
    }
    // Who sees which channel depends on the roles, not on the nickname.
    let before = match new_roles {
        Some(_) => Some(util::visibility(&state, &id).await?),
        None => None,
    };
    let mut role_change = None;
    if let Some(new_roles) = new_roles {
        let wanted: BTreeSet<&String> = new_roles.iter().collect();
        for rid in wanted.symmetric_difference(&had) {
            let role = access
                .roles
                .iter()
                .find(|r| &r.id == *rid)
                .ok_or_else(|| ChatError::validation("roles", "unknown role"))?;
            if role.id == id {
                return Err(ChatError::validation("roles", "@everyone is implicit"));
            }
            check_below(&access, role)?;
        }
        role_change = Some(json!({
            "added": wanted.difference(&had).collect::<Vec<_>>(),
            "removed": had.difference(&wanted).collect::<Vec<_>>(),
        }));
        let mut tx = state.pool().begin().await?;
        // Not while the member moves to another account (§8.4).
        hold_community(&mut tx, &id).await?;
        if access::member(&mut *tx, &id, &fid).await?.is_none() {
            return Err(ChatError::not_found());
        }
        sqlx::query("DELETE FROM chat_member_roles WHERE community_id = $1 AND fid = $2")
            .bind(&id)
            .bind(&fid)
            .execute(&mut *tx)
            .await?;
        for rid in &wanted {
            sqlx::query(
                "INSERT INTO chat_member_roles (community_id, fid, role_id) VALUES ($1, $2, $3)",
            )
            .bind(&id)
            .bind(&fid)
            .bind(rid)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
    }
    sqlx::query("UPDATE chat_members SET nick = $3 WHERE community_id = $1 AND fid = $2")
        .bind(&id)
        .bind(&fid)
        .bind(&nick)
        .execute(state.pool())
        .await?;
    if let Some(changes) = role_change {
        audit::record(
            &state,
            &id,
            Entry {
                actor: &caller.fid,
                action: "member.role_update",
                target_type: "member",
                target_id: Some(&fid),
                changes: Some(changes),
                ..Entry::default()
            },
        )
        .await?;
    }
    if fid != caller.fid && nick != target.nick {
        audit::record(
            &state,
            &id,
            Entry {
                actor: &caller.fid,
                action: "member.nick_update",
                target_type: "member",
                target_id: Some(&fid),
                changes: Some(json!({ "nick": { "old": target.nick, "new": nick } })),
                ..Entry::default()
            },
        )
        .await?;
    }
    let member = access::member(state.pool(), &id, &fid)
        .await?
        .ok_or_else(ChatError::not_found)?;
    let members = access::member_fids(&state, &id).await?;
    state
        .publish(&members, "member.update", member.json(&id))
        .await;
    if let Some(before) = before {
        util::emit_visibility_diff(&state, &id, &before, &BTreeSet::new()).await?;
        scope::reconcile_community(&state, &id).await?;
    }
    Ok(Json(member.json(&id)))
}

/// Removes a member and tells everyone (spec §6.3.2). Whether it was still one.
pub(crate) async fn remove_member(
    state: &ChatState,
    community_id: &str,
    fid: &str,
    reason: &str,
) -> ChatResult<bool> {
    let mut tx = state.pool().begin().await?;
    // Not while the member moves to another account (§8.4).
    hold_community(&mut tx, community_id).await?;
    let removed = sqlx::query("DELETE FROM chat_members WHERE community_id = $1 AND fid = $2")
        .bind(community_id)
        .bind(fid)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    tx.commit().await?;
    // A ban has deleted it already.
    if removed > 0 || reason == "banned" {
        announce_removed(state, community_id, fid, reason).await?;
    }
    Ok(removed > 0)
}

/// What follows once `fid` is no member of `community_id` any more.
pub(crate) async fn announce_removed(
    state: &ChatState,
    community_id: &str,
    fid: &str,
    reason: &str,
) -> ChatResult<()> {
    state.presence().unfocus(fid, community_id);
    sqlx::query(
        "DELETE FROM chat_read_states WHERE fid = $2 AND channel_id IN \
         (SELECT id FROM chat_channels WHERE community_id = $1)",
    )
    .bind(community_id)
    .bind(fid)
    .execute(state.pool())
    .await?;
    let remaining = access::member_fids(state, community_id).await?;
    state
        .publish(
            &remaining,
            "member.remove",
            json!({ "community_id": community_id, "fid": fid }),
        )
        .await;
    state
        .publish(
            &[fid.to_owned()],
            "community.remove",
            json!({ "community_id": community_id, "reason": reason }),
        )
        .await;
    // A pending lease may be held by the removed member's device, or not name its removal; it
    // would hold the removal, or a new channel's group, back until it expires.
    sqlx::query(
        "UPDATE chat_leases SET used = true WHERE NOT used AND (community_id = $1 \
         OR group_id IN (SELECT group_id FROM chat_groups WHERE community_id = $1))",
    )
    .bind(community_id)
    .execute(state.pool())
    .await?;
    scope::refresh_community(state, community_id).await?;
    scope::reconcile_community(state, community_id).await
}

async fn kick(
    State(state): State<ChatState>,
    caller: Caller,
    Path((id, fid)): Path<(String, String)>,
    Query(q): Query<ReasonQuery>,
) -> ChatResult<StatusCode> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    access.require(perms::KICK_MEMBERS)?;
    let reason = q.checked()?;
    let target = access::member(state.pool(), &id, &fid)
        .await?
        .ok_or_else(ChatError::not_found)?;
    if target.fid == caller.fid {
        return Err(ChatError::validation("fid", "use leave to remove yourself"));
    }
    check_target(&access, &target)?;
    if !remove_member(&state, &id, &fid, "kicked").await? {
        return Err(ChatError::not_found());
    }
    audit::record(
        &state,
        &id,
        Entry {
            actor: &caller.fid,
            action: "member.kick",
            target_type: "member",
            target_id: Some(&fid),
            reason: reason.as_deref(),
            ..Entry::default()
        },
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn leave(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ChatResult<StatusCode> {
    // A closed community serves nobody, but its members may still leave it.
    let community = access::community(state.pool(), &id)
        .await?
        .ok_or_else(ChatError::not_found)?;
    let owner = if community.closed_at.is_some() {
        access::member(state.pool(), &id, &caller.fid)
            .await?
            .ok_or_else(ChatError::not_found)?;
        community.owner == caller.fid
    } else {
        access::community_access(&state, &caller.fid, &id)
            .await?
            .is_owner()
    };
    if owner {
        return Err(ChatError::validation(
            "owner",
            "the owner must transfer ownership before leaving",
        ));
    }
    remove_member(&state, &id, &caller.fid, "left").await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn bans(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    Query(page): Query<Page>,
) -> ChatResult<Json<Value>> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    access.require(perms::BAN_MEMBERS)?;
    let limit = page.limit(50, 100)?;
    let after = page.after.clone().unwrap_or_default();
    let rows: Vec<(String, Option<String>, String, i64)> = sqlx::query_as(
        "SELECT fid, reason, banned_by, created_at FROM chat_bans \
         WHERE community_id = $1 AND fid > $2 ORDER BY fid LIMIT $3",
    )
    .bind(&id)
    .bind(&after)
    .bind(limit + 1)
    .fetch_all(state.pool())
    .await?;
    let more = i64::try_from(rows.len()).unwrap_or(0) > limit;
    let items: Vec<Value> = rows
        .iter()
        .take(usize::try_from(limit).unwrap_or(50))
        .map(|(fid, reason, by, at)| {
            json!({ "fid": fid, "reason": reason, "banned_by": by, "created_at": at })
        })
        .collect();
    let next = if more {
        items.last().map(|i| i["fid"].clone())
    } else {
        None
    };
    Ok(Json(json!({ "items": items, "next": next })))
}

#[derive(Deserialize, Default)]
struct BanBody {
    reason: Option<String>,
    delete_messages_seconds: Option<i64>,
}

/// Holds the community's row until the transaction ends, so that joins and bans come one
/// after the other.
pub(crate) async fn hold_community(
    db: &mut sqlx::PgConnection,
    community_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT 1 FROM chat_communities WHERE id = $1 FOR NO KEY UPDATE")
        .bind(community_id)
        .execute(db)
        .await?;
    Ok(())
}

async fn ban(
    State(state): State<ChatState>,
    caller: Caller,
    Path((id, fid)): Path<(String, String)>,
    OptionalJson(body): OptionalJson<BanBody>,
) -> ChatResult<Json<Value>> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    access.require(perms::BAN_MEMBERS)?;
    let fid = util::fid("fid", &fid)?;
    if fid == caller.fid {
        return Err(ChatError::validation("fid", "you cannot ban yourself"));
    }
    if fid == access.community.owner {
        return Err(ChatError::hierarchy().with("reason", "the owner cannot be targeted"));
    }
    let reason = util::optional_text("reason", body.reason.as_deref(), 512)?;
    let delete_seconds = body.delete_messages_seconds.unwrap_or(0);
    if !(0..=604_800).contains(&delete_seconds) {
        return Err(ChatError::validation(
            "delete_messages_seconds",
            "must be 0 to 604800",
        ));
    }
    let now = now_ms();
    let mut tx = state.pool().begin().await?;
    hold_community(&mut tx, &id).await?;
    // Read with the community held: a join under way has finished by now.
    let target = access::member(&mut *tx, &id, &fid).await?;
    if let Some(target) = &target {
        check_target(&access, target)?;
    }
    sqlx::query(
        "INSERT INTO chat_bans (community_id, fid, reason, banned_by, created_at) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (community_id, fid) DO UPDATE SET reason = EXCLUDED.reason, banned_by = EXCLUDED.banned_by",
    )
    .bind(&id)
    .bind(&fid)
    .bind(&reason)
    .bind(&caller.fid)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    // With the ban, so that a failure below leaves no banned member.
    sqlx::query("DELETE FROM chat_members WHERE community_id = $1 AND fid = $2")
        .bind(&id)
        .bind(&fid)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    // A ban clears stored server mute and deafen (harmony-voice §2.2).
    sqlx::query("DELETE FROM voice_member_states WHERE community_id = $1 AND fid = $2")
        .bind(&id)
        .bind(&fid)
        .execute(state.pool())
        .await?;
    // Before the purge: the member is gone already, and everyone has to hear of it.
    if target.is_some() {
        remove_member(&state, &id, &fid, "banned").await?;
    }
    if delete_seconds > 0 {
        super::messages::purge_author(&state, &id, &fid, now - delete_seconds * 1000).await?;
    }
    audit::record(
        &state,
        &id,
        Entry {
            actor: &caller.fid,
            action: "member.ban",
            target_type: "member",
            target_id: Some(&fid),
            changes: Some(json!({ "delete_messages_seconds": delete_seconds })),
            reason: reason.as_deref(),
            ..Entry::default()
        },
    )
    .await?;
    Ok(Json(
        json!({ "fid": fid, "reason": reason, "banned_by": caller.fid, "created_at": now }),
    ))
}

async fn unban(
    State(state): State<ChatState>,
    caller: Caller,
    Path((id, fid)): Path<(String, String)>,
    Query(q): Query<ReasonQuery>,
) -> ChatResult<StatusCode> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    access.require(perms::BAN_MEMBERS)?;
    let reason = q.checked()?;
    let removed = sqlx::query("DELETE FROM chat_bans WHERE community_id = $1 AND fid = $2")
        .bind(&id)
        .bind(&fid)
        .execute(state.pool())
        .await?
        .rows_affected();
    if removed == 0 {
        return Err(ChatError::not_found());
    }
    audit::record(
        &state,
        &id,
        Entry {
            actor: &caller.fid,
            action: "member.unban",
            target_type: "member",
            target_id: Some(&fid),
            reason: reason.as_deref(),
            ..Entry::default()
        },
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `PUT /communities/{id}/members/@me/persona` (spec §5.4): present a persona here. The body is
/// a persona certificate (core §8) the caller signed for `chat:<community id>`; the host checks
/// it against the signing session's ID-Cert like an envelope signature.
async fn set_persona(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    ChatJson(cert): ChatJson<harmony_core::persona::PersonaCert>,
) -> ChatResult<Json<Value>> {
    access::community_access(&state, &caller.fid, &id).await?;
    check_persona_cert(&state, &caller.fid, &format!("chat:{id}"), &cert).await?;
    store_persona(&state, &id, &caller.fid, serde_json::to_value(&cert).ok()).await
}

/// The checks the host makes of a persona certificate a participant puts in a community or DM
/// (spec §5.4, §5.6, §2.11.4): `fid` is the caller's, the scope is `scope`, the time rules hold
/// and the signature verifies against the ID-Cert the statement names.
pub(super) async fn check_persona_cert(
    state: &ChatState,
    caller_fid: &str,
    scope: &str,
    cert: &harmony_core::persona::PersonaCert,
) -> ChatResult<()> {
    let st = cert.statement();
    if st.fid().to_string() != caller_fid {
        return Err(ChatError::validation("statement", "fid is not the caller"));
    }
    if st.scope() != scope {
        return Err(ChatError::validation(
            "statement",
            format!("scope must be {scope}"),
        ));
    }
    let now = u64::try_from(now_ms() / 1000).unwrap_or(0);
    st.check_validity(now)
        .map_err(|e| ChatError::validation("statement", e.to_string()))?;
    let key = signer_key(
        state,
        caller_fid,
        st.session_id().as_str(),
        st.cert_serial(),
    )
    .await?;
    cert.verify_key(&key).map_err(|_| {
        ChatError::new(
            super::error::ChatCode::SignatureInvalid,
            "the signature does not verify",
        )
    })
}

/// The key of the certificate `serial` of a session, which must be valid now.
pub(super) async fn signer_key(
    state: &ChatState,
    fid: &str,
    session: &str,
    serial: &str,
) -> ChatResult<harmony_core::keys::VerifyingKey> {
    match state.certs().lookup(fid, session, serial).await {
        super::certs::CertLookup::Verified(key) => Ok(key),
        super::certs::CertLookup::Unverifiable => Err(ChatError::new(
            super::error::ChatCode::CertUnverifiable,
            "the certificate cannot be verified right now",
        )),
        super::certs::CertLookup::Rejected => Err(ChatError::new(
            super::error::ChatCode::SignatureInvalid,
            "unknown or revoked certificate",
        )),
    }
}

/// The member set or cleared a persona (spec §2.11).
async fn record_persona(state: &ChatState, id: &str, fid: &str, set: bool) -> ChatResult<()> {
    audit::record(
        state,
        id,
        Entry {
            actor: fid,
            action: "member.persona_update",
            target_type: "member",
            target_id: Some(fid),
            changes: Some(json!({ "persona": set })),
            ..Entry::default()
        },
    )
    .await
}

/// `DELETE /communities/{id}/members/@me/persona`: back to the root identity.
async fn clear_persona(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ChatResult<Json<Value>> {
    access::community_access(&state, &caller.fid, &id).await?;
    store_persona(&state, &id, &caller.fid, None).await
}

async fn store_persona(
    state: &ChatState,
    id: &str,
    fid: &str,
    persona: Option<Value>,
) -> ChatResult<Json<Value>> {
    let set = persona.is_some();
    sqlx::query("UPDATE chat_members SET persona = $3 WHERE community_id = $1 AND fid = $2")
        .bind(id)
        .bind(fid)
        .bind(persona)
        .execute(state.pool())
        .await?;
    record_persona(state, id, fid, set).await?;
    let member = access::member(state.pool(), id, fid)
        .await?
        .ok_or_else(ChatError::not_found)?;
    let members = access::member_fids(state, id).await?;
    state
        .publish(&members, "member.update", member.json(id))
        .await;
    Ok(Json(member.json(id)))
}
