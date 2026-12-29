// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Direct messages and group DMs (spec §5.6). A DM is hosted by the creator's provider.

use std::collections::BTreeSet;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, patch, post, put},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    access,
    auth::{Caller, ChatJson},
    dm_requests,
    error::{ChatError, ChatResult},
    ids::{lease_id, now_ms, ulid},
    model::{CHANNEL_COLS, ChannelRow},
    scope::{self, LEASE_MS},
    state::ChatState,
    util::{self, double_option},
};

/// Participants of a group DM, including the creator (spec §7).
pub const MAX_GROUP_DM: usize = 10;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/dms", get(list).post(create))
        .route("/dms/{cid}", patch(update))
        .route("/dms/{cid}/accept", post(accept))
        .route("/dms/{cid}/recipients/{fid}", put(add).delete(remove))
        .route(
            "/dms/{cid}/recipients/@me/persona",
            put(set_persona).delete(clear_persona),
        )
}

#[derive(Deserialize)]
struct CreateBody {
    recipients: Vec<String>,
    name: Option<String>,
    /// The channel ID the creator proposes (a ULID), so that `persona` can be scoped to it.
    id: Option<String>,
    /// The creator's persona in the new DM (spec §2.11.5); needs `id`.
    persona: Option<harmony_core::persona::PersonaCert>,
}

/// The Channel of a DM as `viewer` sees it, and its accepted participants (the ones that get
/// events). `recipients` lists everyone, those who have not accepted yet (`pending_recipients`)
/// included; `request` says whether the viewer is one of them (spec §3.3.1).
pub(super) async fn dm_json(
    state: &ChatState,
    channel: &ChannelRow,
    viewer: &str,
) -> ChatResult<(Value, Vec<String>)> {
    let all = access::dm_all_recipients(state.pool(), &channel.id).await?;
    let pending = access::dm_pending(state.pool(), &channel.id).await?;
    let accepted = access::dm_recipients(state.pool(), &channel.id).await?;
    let mut json = channel.json(state.host(), Some(&all));
    json["request"] = json!(pending.iter().any(|f| f == viewer));
    json["pending_recipients"] = json!(pending);
    // The personas the participants present here (spec §2.11.5); expired ones are left out.
    let personas: Vec<(String, sqlx::types::Json<Value>)> = sqlx::query_as(
        "SELECT fid, persona FROM chat_dm_recipients \
         WHERE channel_id = $1 AND persona IS NOT NULL ORDER BY fid",
    )
    .bind(&channel.id)
    .fetch_all(state.pool())
    .await?;
    let shown: serde_json::Map<String, Value> = personas
        .into_iter()
        .filter_map(|(fid, cert)| super::model::unexpired(&cert.0).map(|c| (fid, c.clone())))
        .collect();
    if !shown.is_empty() {
        json["personas"] = Value::Object(shown);
    }
    Ok((json, accepted))
}

/// Asks the creating device to make the MLS group of a DM (spec §4.3.5).
async fn request_dm_group(state: &ChatState, channel_id: &str, caller: &Caller) -> ChatResult<()> {
    let id = lease_id();
    let expires_at = now_ms() + LEASE_MS;
    sqlx::query(
        "INSERT INTO chat_leases (id, kind, group_kind, channel_id, device_fid, device_session, expires_at) \
         VALUES ($1, 'group_needed', 'dm', $2, $3, $4, $5)",
    )
    .bind(&id)
    .bind(channel_id)
    .bind(&caller.fid)
    .bind(&caller.session)
    .bind(expires_at)
    .execute(state.pool())
    .await?;
    state
        .publish_session(
            &caller.fid,
            &caller.session,
            "mls.group_needed",
            json!({
                "lease_id": id, "kind": "dm", "community_id": null, "scope_id": null,
                "channel_id": channel_id, "expires_at": expires_at,
            }),
        )
        .await;
    Ok(())
}

async fn create(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<CreateBody>,
) -> ChatResult<(StatusCode, Json<Value>)> {
    caller.own()?;
    let mut others = BTreeSet::new();
    for r in &body.recipients {
        let fid = util::fid("recipients", r)?;
        if fid != caller.fid {
            others.insert(fid);
        }
    }
    if others.is_empty() {
        return Err(ChatError::validation(
            "recipients",
            "at least one other recipient is required",
        ));
    }
    if others.len() + 1 > MAX_GROUP_DM {
        return Err(ChatError::limit("group DM participants"));
    }
    if !others.iter().all(|f| access::server_admits(&state, f)) {
        return Err(ChatError::missing_permission("FEDERATION"));
    }
    let name = util::optional_text("name", body.name.as_deref(), 100)?;
    let id = match (&body.id, &body.persona) {
        (Some(id), _) => {
            if id.len() != 26
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
            {
                return Err(ChatError::validation("id", "must be a ULID"));
            }
            id.clone()
        }
        (None, Some(_)) => {
            return Err(ChatError::validation("persona", "needs the DM's id"));
        }
        (None, None) => ulid(),
    };
    if body.id.is_some() && access::channel(state.pool(), &id).await?.is_some() {
        return Err(ChatError::validation("id", "is already in use"));
    }
    if let Some(cert) = &body.persona {
        super::members::check_persona_cert(&state, &caller.fid, &format!("dm:{id}"), cert).await?;
    }
    let kind = if others.len() == 1 { "dm" } else { "group_dm" };
    // A `dm` carries a pair key: the unique index makes two concurrent creations of the same
    // pair resolve to one channel.
    let pair_key = (kind == "dm").then(|| {
        let mut fids = [caller.fid.as_str(), others.iter().next().map_or("", |f| f)];
        fids.sort_unstable();
        fids.join("|")
    });
    let mut tx = state.pool().begin().await?;
    let inserted = sqlx::query(
        "INSERT INTO chat_channels (id, type, name, owner, created_at, pair_key) \
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (pair_key) WHERE pair_key IS NOT NULL DO NOTHING",
    )
    .bind(&id)
    .bind(kind)
    .bind(if kind == "dm" { None } else { name })
    .bind(if kind == "dm" {
        None
    } else {
        Some(&caller.fid)
    })
    .bind(now_ms())
    .bind(&pair_key)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if inserted == 0 {
        tx.rollback().await?;
        let existing: Option<String> =
            sqlx::query_scalar("SELECT id FROM chat_channels WHERE pair_key = $1")
                .bind(&pair_key)
                .fetch_optional(state.pool())
                .await?;
        let channel = access::channel(state.pool(), &existing.ok_or_else(ChatError::not_found)?)
            .await?
            .ok_or_else(ChatError::not_found)?;
        // Starting a DM with someone who asked you first is accepting their request.
        let json = accept_for(&state, &channel, &caller.fid).await?;
        return Ok((StatusCode::OK, Json(json)));
    }
    // Only the creator has accepted: everyone else is a request (spec §3.3.1) until they say so.
    for fid in others.iter().chain(std::iter::once(&caller.fid)) {
        // The creator's persona is there from the first moment the others see the DM.
        let persona = (fid == &caller.fid)
            .then(|| {
                body.persona
                    .as_ref()
                    .and_then(|c| serde_json::to_value(c).ok())
            })
            .flatten();
        sqlx::query(
            "INSERT INTO chat_dm_recipients (channel_id, fid, accepted, persona) VALUES ($1, $2, $3, $4)",
        )
        .bind(&id)
        .bind(fid)
        .bind(*fid == caller.fid)
        .bind(persona)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    // Writing first is consent to hear back (spec §3.3.1).
    for fid in &others {
        dm_requests::record_consent(&state, &caller.fid, fid, "wrote_first").await?;
    }
    let channel = access::channel(state.pool(), &id)
        .await?
        .ok_or_else(ChatError::not_found)?;
    let (json, recipients) = dm_json(&state, &channel, &caller.fid).await?;
    state.publish(&recipients, "dm.create", json.clone()).await;
    request_dm_group(&state, &id, &caller).await?;
    Ok((StatusCode::CREATED, Json(json)))
}

#[derive(Deserialize)]
struct ListQuery {
    with: Option<String>,
}

async fn list(
    State(state): State<ChatState>,
    caller: Caller,
    Query(q): Query<ListQuery>,
) -> ChatResult<Json<Value>> {
    let with = q
        .with
        .as_deref()
        .map(|w| util::fid("with", w))
        .transpose()?;
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT channel_id FROM chat_dm_recipients WHERE fid = $1 ORDER BY channel_id",
    )
    .bind(&caller.fid)
    .fetch_all(state.pool())
    .await?;
    let mut items = Vec::new();
    for id in ids {
        let Some(channel) = access::channel(state.pool(), &id).await? else {
            continue;
        };
        let (json, _) = dm_json(&state, &channel, &caller.fid).await?;
        let everyone = access::dm_all_recipients(state.pool(), &id).await?;
        if with.as_ref().is_none_or(|w| everyone.contains(w)) {
            items.push(json);
        }
    }
    Ok(Json(json!({ "items": items })))
}

#[derive(Deserialize)]
struct UpdateBody {
    #[serde(default, deserialize_with = "double_option")]
    name: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    icon: Option<Option<String>>,
}

/// Loads a group DM the caller takes part in.
async fn group_dm(state: &ChatState, caller: &Caller, cid: &str) -> ChatResult<ChannelRow> {
    let access = access::channel_access(state, &caller.fid, cid).await?;
    if access.channel.kind != "group_dm" {
        return Err(ChatError::validation(
            "channel",
            "only group DMs can be changed",
        ));
    }
    Ok(access.channel)
}

async fn update(
    State(state): State<ChatState>,
    caller: Caller,
    Path(cid): Path<String>,
    ChatJson(body): ChatJson<UpdateBody>,
) -> ChatResult<Json<Value>> {
    let channel = group_dm(&state, &caller, &cid).await?;
    if channel.owner.as_deref() != Some(caller.fid.as_str()) {
        return Err(ChatError::missing_permission("GROUP_DM_OWNER"));
    }
    let mut name = channel.name.clone();
    let mut icon = channel.icon.clone();
    if let Some(n) = &body.name {
        name = util::optional_text("name", n.as_deref(), 100)?;
    }
    if let Some(i) = &body.icon {
        if let Some(id) = i
            && !super::profile::use_image(state.pool(), id).await?
        {
            return Err(ChatError::validation("icon", "unknown image"));
        }
        icon.clone_from(i);
    }
    sqlx::query("UPDATE chat_channels SET name = $2, icon = $3 WHERE id = $1")
        .bind(&cid)
        .bind(&name)
        .bind(&icon)
        .execute(state.pool())
        .await?;
    let channel = access::channel(state.pool(), &cid)
        .await?
        .ok_or_else(ChatError::not_found)?;
    let (json, recipients) = dm_json(&state, &channel, &caller.fid).await?;
    state.publish(&recipients, "dm.update", json.clone()).await;
    Ok(Json(json))
}

/// Deletes a DM that is only a request from people of a blocked server, if it still is.
pub(super) async fn drop_request(state: &ChatState, cid: &str) -> ChatResult<()> {
    let mut tx = state.pool().begin().await?;
    // Held, so that nobody accepts while the DM goes.
    let people: Vec<(String, bool)> = sqlx::query_as(
        "SELECT fid, accepted FROM chat_dm_recipients WHERE channel_id = $1 FOR UPDATE",
    )
    .bind(cid)
    .fetch_all(&mut *tx)
    .await?;
    let waits = people.iter().any(|(_, accepted)| !accepted)
        && people.iter().any(|(_, accepted)| *accepted)
        && !(people.iter()).any(|(fid, accepted)| *accepted && access::server_admits(state, fid));
    if !waits {
        return Ok(());
    }
    let files: Vec<String> =
        sqlx::query_scalar("DELETE FROM chat_attachments WHERE channel_id = $1 RETURNING id")
            .bind(cid)
            .fetch_all(&mut *tx)
            .await?;
    sqlx::query("DELETE FROM chat_channels WHERE id = $1")
        .bind(cid)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    super::attachments::remove_files(state, &files).await;
    let everyone: Vec<String> = people.into_iter().map(|(fid, _)| fid).collect();
    state
        .publish(
            &everyone,
            "dm.remove",
            json!({ "id": cid, "reason": "removed" }),
        )
        .await;
    Ok(())
}

async fn add(
    State(state): State<ChatState>,
    caller: Caller,
    Path((cid, fid)): Path<(String, String)>,
) -> ChatResult<Json<Value>> {
    let channel = group_dm(&state, &caller, &cid).await?;
    let fid = util::fid("fid", &fid)?;
    let recipients = access::dm_all_recipients(state.pool(), &cid).await?;
    if !recipients.contains(&fid) {
        if !access::server_admits(&state, &fid) {
            return Err(ChatError::missing_permission("FEDERATION"));
        }
        if recipients.len() >= MAX_GROUP_DM {
            return Err(ChatError::limit("group DM participants"));
        }
        // Adding someone is a request for them (spec §3.3.1): they join the group on accept.
        sqlx::query(
            "INSERT INTO chat_dm_recipients (channel_id, fid, accepted) VALUES ($1, $2, false)",
        )
        .bind(&cid)
        .bind(&fid)
        .execute(state.pool())
        .await?;
        let (json, accepted) = dm_json(&state, &channel, &caller.fid).await?;
        state.publish(&accepted, "dm.update", json).await;
    }
    let channel = access::channel(state.pool(), &cid)
        .await?
        .ok_or_else(ChatError::not_found)?;
    Ok(Json(dm_json(&state, &channel, &caller.fid).await?.0))
}

async fn remove(
    State(state): State<ChatState>,
    caller: Caller,
    Path((cid, fid)): Path<(String, String)>,
) -> ChatResult<StatusCode> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    if access.channel.kind == "dm" {
        return Err(ChatError::validation(
            "channel",
            "a DM cannot be left, only hidden by the client",
        ));
    }
    let owner = access.channel.owner.clone();
    let is_self = fid == caller.fid;
    if !is_self && owner.as_deref() != Some(caller.fid.as_str()) {
        return Err(ChatError::missing_permission("GROUP_DM_OWNER"));
    }
    let pending = access::dm_pending(state.pool(), &cid).await?;
    if !access.recipients.contains(&fid) && !pending.contains(&fid) {
        return Err(ChatError::not_found());
    }
    sqlx::query("DELETE FROM chat_dm_recipients WHERE channel_id = $1 AND fid = $2")
        .bind(&cid)
        .bind(&fid)
        .execute(state.pool())
        .await?;
    let remaining = access::dm_all_recipients(state.pool(), &cid).await?;
    state
        .publish(
            std::slice::from_ref(&fid),
            "dm.remove",
            json!({ "id": cid, "reason": if is_self { "left" } else { "removed" } }),
        )
        .await;
    if remaining.is_empty() {
        // The rows go with the channel, so the sweep would never find the files.
        super::attachments::remove_files_where(&state, "channel_id = $1", &cid).await?;
        sqlx::query("DELETE FROM chat_channels WHERE id = $1")
            .bind(&cid)
            .execute(state.pool())
            .await?;
        return Ok(StatusCode::NO_CONTENT);
    }
    if owner.as_deref() == Some(fid.as_str()) {
        let accepted = access::dm_recipients(state.pool(), &cid).await?;
        sqlx::query("UPDATE chat_channels SET owner = $2 WHERE id = $1")
            .bind(&cid)
            .bind(accepted.first().unwrap_or(&remaining[0]))
            .execute(state.pool())
            .await?;
    }
    let channel: ChannelRow = sqlx::query_as(&format!(
        "SELECT {CHANNEL_COLS} FROM chat_channels WHERE id = $1"
    ))
    .bind(&cid)
    .fetch_one(state.pool())
    .await?;
    let (json, all) = dm_json(&state, &channel, &caller.fid).await?;
    state.publish(&all, "dm.update", json).await;
    if let Some(group) = &channel.group_id {
        scope::reconcile_group(&state, group).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /dms/{cid}/accept`: the caller, a participant who has not accepted yet, accepts the
/// request. Their devices are added to the DM's MLS group from now on (spec §3.3.1).
async fn accept(
    State(state): State<ChatState>,
    caller: Caller,
    Path(cid): Path<String>,
) -> ChatResult<Json<Value>> {
    let channel = access::channel(state.pool(), &cid)
        .await?
        .filter(ChannelRow::is_dm)
        .ok_or_else(ChatError::not_found)?;
    Ok(Json(accept_for(&state, &channel, &caller.fid).await?))
}

/// Marks `fid` as having accepted `channel` and tells everyone. Idempotent.
async fn accept_for(state: &ChatState, channel: &ChannelRow, fid: &str) -> ChatResult<Value> {
    let is_participant = access::dm_all_recipients(state.pool(), &channel.id)
        .await?
        .iter()
        .any(|f| f == fid);
    if !is_participant {
        return Err(ChatError::not_found());
    }
    let changed = sqlx::query(
        "UPDATE chat_dm_recipients SET accepted = true WHERE channel_id = $1 AND fid = $2 AND NOT accepted",
    )
    .bind(&channel.id)
    .bind(fid)
    .execute(state.pool())
    .await?
    .rows_affected();
    let (json, accepted) = dm_json(state, channel, fid).await?;
    if changed > 0 {
        state
            .publish(&[fid.to_owned()], "dm.create", json.clone())
            .await;
        let others: Vec<String> = accepted.into_iter().filter(|f| f != fid).collect();
        state.publish(&others, "dm.update", json.clone()).await;
        if let Some(group) = &channel.group_id {
            scope::reconcile_group(state, group).await?;
        }
    }
    Ok(json)
}

/// `PUT /dms/{cid}/recipients/@me/persona` (spec §2.11.5, §5.6): present a persona in this DM
/// with a certificate scoped to it. A participant of another server calls with its FSAT.
async fn set_persona(
    State(state): State<ChatState>,
    caller: Caller,
    Path(cid): Path<String>,
    ChatJson(cert): ChatJson<harmony_core::persona::PersonaCert>,
) -> ChatResult<Json<Value>> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    if !access.channel.is_dm() {
        return Err(ChatError::not_found());
    }
    super::members::check_persona_cert(&state, &caller.fid, &format!("dm:{cid}"), &cert).await?;
    store_persona(
        &state,
        &access.channel,
        &caller.fid,
        serde_json::to_value(&cert).ok(),
    )
    .await
}

/// `DELETE /dms/{cid}/recipients/@me/persona`: back to the root identity in this DM.
async fn clear_persona(
    State(state): State<ChatState>,
    caller: Caller,
    Path(cid): Path<String>,
) -> ChatResult<Json<Value>> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    if !access.channel.is_dm() {
        return Err(ChatError::not_found());
    }
    store_persona(&state, &access.channel, &caller.fid, None).await
}

async fn store_persona(
    state: &ChatState,
    channel: &ChannelRow,
    fid: &str,
    persona: Option<Value>,
) -> ChatResult<Json<Value>> {
    sqlx::query("UPDATE chat_dm_recipients SET persona = $3 WHERE channel_id = $1 AND fid = $2")
        .bind(&channel.id)
        .bind(fid)
        .bind(persona)
        .execute(state.pool())
        .await?;
    let (json, recipients) = dm_json(state, channel, fid).await?;
    state.publish(&recipients, "dm.update", json.clone()).await;
    Ok(Json(json))
}
