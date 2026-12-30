// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The MLS delivery service (spec §4.4, §5.10): groups, ordered commits, leases, welcomes,
//! targeted application messages and history key requests. MLS objects are opaque to the host.
//!
//! The host validates what it stores (spec §4.4.4) with the public group view of
//! `harmony_e2ee::host`: new groups, commits and the uploaded GroupInfo and Welcome are parsed,
//! the membership change is read from the commit itself, and credentials are checked against the
//! certificate store. The `added` and `removed` fields of a commit request are optional
//! cross-checks. With [`MlsPolicy::Trusting`](super::MlsPolicy) (tests with made-up blobs) the
//! MLS objects stay opaque and those fields are the membership change.

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Query, Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::Instrument as _;

use super::{
    access,
    auth::{Caller, ChatJson},
    error::{ChatCode, ChatError, ChatResult},
    ids::{now_ms, ulid, unb64u},
    mls_check::{expected_ext, group_ext, invalid, verify_credentials},
    perms,
    scope::{self, Device, GROUP_COLS, GroupRow},
    state::ChatState,
    util::Page,
};
use harmony_e2ee::host::{CommitFacts, LeafFacts};

/// Commit body: commit, GroupInfo and Welcome together (spec §7).
///
/// 32 MiB because the hybrid ML-KEM suite and the hybrid ML-DSA credential make every leaf of the
/// ratchet tree about 7.8 KB: a commit adding one device to a group of 1000 is about 16.9 MB
/// (spec §7).
const MAX_COMMIT_BYTES: usize = 32 * 1024 * 1024;
/// HTTP body limit of the commit route: the JSON carries the three blobs as base64url.
pub(crate) const COMMIT_BODY_LIMIT: usize = MAX_COMMIT_BYTES.div_ceil(3) * 4 + 64 * 1024;
/// Targeted application messages per sender and epoch (spec §7).
const MAX_TARGETED_PER_EPOCH: i64 = 500;
/// History request entries (spec §7).
const MAX_HISTORY_ENTRIES: usize = 1000;
const REQUEST_TTL_MS: i64 = 30 * 24 * 3_600_000;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/mls/groups", get(list_groups).post(create_group))
        .route("/mls/groups/{gid}", get(show_group))
        .route("/mls/groups/{gid}/group-info", get(group_info))
        .route(
            "/mls/groups/{gid}/commits",
            get(list_commits)
                .post(post_commit)
                .layer(DefaultBodyLimit::max(COMMIT_BODY_LIMIT)),
        )
        .route("/mls/groups/{gid}/stale-leaves", post(stale_leaves))
        .route("/mls/groups/{gid}/messages", post(post_app_message))
        .route("/mls/welcomes", get(welcomes))
        .route("/mls/welcomes/{id}", delete(ack_welcome))
        .route("/mls/messages", get(app_messages))
        .route("/mls/messages/{id}", delete(ack_message))
        .route("/history/requests", post(history_request))
        .route("/history/requests/{id}", get(history_status))
        .layer(axum::middleware::from_fn(detached))
}

/// Runs a request that changes something in its own task and waits for it: a client that goes
/// away (axum drops the handler's future) does not leave the change half done, for example a
/// commit that is stored but that nobody, the added devices above all, is told about.
pub(crate) async fn detached(req: Request, next: Next) -> Response {
    if req.method().is_safe() {
        return next.run(req).await;
    }
    tokio::spawn(next.run(req).in_current_span())
        .await
        .unwrap_or_else(|_| ChatError::new(ChatCode::Internal, "internal error").into_response())
}

fn group_json(g: &GroupRow) -> Value {
    json!({
        "group_id": g.group_id, "kind": g.kind, "community_id": g.community_id,
        "scope_id": g.scope_id, "channel_id": g.channel_id, "fid": g.fid, "epoch": g.epoch,
        "archived": g.archived, "created_at": g.created_at,
    })
}

fn device_json(d: &Device) -> Value {
    json!({ "fid": d.0, "session_id": d.1 })
}

/// Whether the caller's device is entitled to the group, and whether it is a leaf.
async fn standing(
    state: &ChatState,
    caller: &Caller,
    group: &GroupRow,
) -> ChatResult<(bool, bool)> {
    let me: Device = (caller.fid.clone(), caller.session.clone());
    // A leaf that a kick or a block has not removed yet is served nothing.
    if !scope::serves_actor(state, group, &caller.fid).await? {
        return Ok((false, false));
    }
    if scope::roster(state, &group.group_id).await?.contains(&me) {
        return Ok((true, true));
    }
    let entitled = !group.archived
        && scope::devices_of(state, std::slice::from_ref(&caller.fid))
            .await?
            .contains(&me);
    Ok((entitled, false))
}

async fn load_group(state: &ChatState, gid: &str) -> ChatResult<GroupRow> {
    scope::group(state, gid)
        .await?
        .ok_or_else(ChatError::not_found)
}

/// A group the caller's device is entitled to or is a member of; anything else is not found.
async fn entitled_group(
    state: &ChatState,
    caller: &Caller,
    gid: &str,
) -> ChatResult<(GroupRow, bool)> {
    let group = load_group(state, gid).await?;
    let (entitled, member) = standing(state, caller, &group).await?;
    if entitled {
        Ok((group, member))
    } else {
        Err(ChatError::not_found())
    }
}

#[derive(Deserialize)]
struct GroupsQuery {
    community_id: Option<String>,
}

/// The groups on this server the device is entitled to, with whether it is a leaf (spec §5.10.3).
pub(crate) async fn entitled_groups(
    state: &ChatState,
    caller: &Caller,
    community_id: Option<&str>,
) -> ChatResult<Vec<Value>> {
    let candidates: Vec<GroupRow> = sqlx::query_as(&format!(
        "SELECT {GROUP_COLS} FROM chat_groups g WHERE ($2::text IS NULL OR g.community_id = $2) AND ( \
           g.fid = $1 \
           OR g.community_id IN (SELECT community_id FROM chat_members WHERE fid = $1) \
           OR g.channel_id IN (SELECT channel_id FROM chat_dm_recipients WHERE fid = $1 AND accepted) \
           OR EXISTS (SELECT 1 FROM chat_group_members m WHERE m.group_id = g.group_id AND m.fid = $1)) \
         ORDER BY g.created_at"
    ))
    .bind(&caller.fid)
    .bind(community_id)
    .fetch_all(state.pool())
    .await?;
    let mut items = Vec::new();
    for group in candidates {
        let (entitled, member) = standing(state, caller, &group).await?;
        if entitled {
            items.push(json!({ "group": group_json(&group), "member": member }));
        }
    }
    Ok(items)
}

async fn list_groups(
    State(state): State<ChatState>,
    caller: Caller,
    Query(q): Query<GroupsQuery>,
) -> ChatResult<Json<Value>> {
    Ok(Json(
        json!({ "items": entitled_groups(&state, &caller, q.community_id.as_deref()).await? }),
    ))
}

#[derive(Deserialize)]
struct CreateGroupBody {
    group_id: String,
    lease_id: String,
    group_info: String,
}

#[derive(sqlx::FromRow)]
struct LeaseRow {
    kind: String,
    group_id: Option<String>,
    group_kind: Option<String>,
    community_id: Option<String>,
    scope_id: Option<String>,
    channel_id: Option<String>,
    fid: Option<String>,
    device_fid: String,
    device_session: String,
    adds: sqlx::types::Json<Vec<Value>>,
    removes: sqlx::types::Json<Vec<Value>>,
    expires_at: i64,
    used: bool,
}

const LEASE_COLS: &str = "kind, group_id, group_kind, community_id, scope_id, channel_id, fid, \
    device_fid, device_session, adds, removes, expires_at, used";

/// Loads a lease that the caller's device may still use.
async fn live_lease(
    state: &ChatState,
    caller: &Caller,
    id: &str,
    kind: &str,
) -> ChatResult<LeaseRow> {
    let lease: Option<LeaseRow> = sqlx::query_as(&format!(
        "SELECT {LEASE_COLS} FROM chat_leases WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(state.pool())
    .await?;
    match lease {
        Some(l)
            if l.kind == kind
                && !l.used
                && l.expires_at > now_ms()
                && l.device_fid == caller.fid
                && l.device_session == caller.session =>
        {
            Ok(l)
        }
        _ => Err(ChatError::new(
            ChatCode::NotEntitled,
            "no valid lease for this device",
        )),
    }
}

fn check_blob(field: &str, text: &str) -> ChatResult<usize> {
    unb64u(text)
        .filter(|b| !b.is_empty())
        .map(|b| b.len())
        .ok_or_else(|| ChatError::validation(field, "must be base64url bytes"))
}

async fn create_group(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<CreateGroupBody>,
) -> ChatResult<(StatusCode, Json<Value>)> {
    if unb64u(&body.group_id).is_none_or(|g| g.len() != 16) {
        return Err(ChatError::validation("group_id", "must be 16 bytes (b64u)"));
    }
    if check_blob("group_info", &body.group_info)? > MAX_COMMIT_BYTES {
        return Err(ChatError::new(
            ChatCode::PayloadTooLarge,
            "GroupInfo too large",
        ));
    }
    let lease = live_lease(&state, &caller, &body.lease_id, "group_needed").await?;
    let kind = lease.group_kind.clone().unwrap_or_default();
    // The holder may have been removed since it was asked, by a kick that was under way while
    // the lease was made.
    let wanted = GroupRow {
        group_id: body.group_id.clone(),
        kind: kind.clone(),
        community_id: lease.community_id.clone(),
        scope_id: lease.scope_id.clone(),
        channel_id: lease.channel_id.clone(),
        fid: lease.fid.clone(),
        epoch: 0,
        archived: false,
        created_at: 0,
        last_commit_at: 0,
    };
    if !scope::serves_actor(&state, &wanted, &caller.fid).await? {
        return Err(ChatError::new(
            ChatCode::NotEntitled,
            "the group is not yours to create",
        ));
    }
    if let Some(validator) = state.validator() {
        let ext = expected_ext(
            state.host(),
            &kind,
            lease.community_id.as_deref(),
            lease.scope_id.as_deref(),
            if kind == "dm" {
                lease.channel_id.as_deref()
            } else {
                None
            },
            lease.fid.as_deref(),
        )?;
        let (v, info, gid) = (
            Arc::clone(validator),
            unb64u(&body.group_info).unwrap_or_default(),
            unb64u(&body.group_id).unwrap_or_default(),
        );
        let creator = tokio::task::spawn_blocking(move || v.check_new_group(&info, &ext, &gid))
            .await
            .map_err(|_| ChatError::new(ChatCode::Internal, "validation failed"))?
            .map_err(|e| invalid(&e))?;
        if (
            creator.device.fid.as_str(),
            creator.device.session_id.as_str(),
        ) != (caller.fid.as_str(), caller.session.as_str())
        {
            return Err(ChatError::new(
                ChatCode::InvalidCommit,
                "the group's only member must be the creating device",
            ));
        }
        verify_credentials(&state, &[&creator]).await?;
    }
    let now = now_ms();
    let mut tx = state.pool().begin().await?;
    if kind == "scope" {
        if let Some(community) = &lease.community_id {
            scope::lock_scopes(&mut tx, community).await?;
        }
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM chat_groups WHERE kind = 'scope' AND community_id = $1 \
             AND scope_id = $2 AND NOT archived)",
        )
        .bind(&lease.community_id)
        .bind(&lease.scope_id)
        .fetch_one(&mut *tx)
        .await?;
        if exists {
            return Err(ChatError::new(
                ChatCode::AlreadyExists,
                "the scope already has a group",
            ));
        }
    }
    sqlx::query(
        "INSERT INTO chat_groups (group_id, kind, community_id, scope_id, channel_id, fid, group_info, \
         created_at, last_commit_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)",
    )
    .bind(&body.group_id)
    .bind(&kind)
    .bind(&lease.community_id)
    .bind(&lease.scope_id)
    .bind(if kind == "dm" { lease.channel_id.clone() } else { None })
    .bind(&lease.fid)
    .bind(&body.group_info)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO chat_group_members (group_id, fid, session_id, joined_epoch) VALUES ($1, $2, $3, 0)",
    )
    .bind(&body.group_id)
    .bind(&caller.fid)
    .bind(&caller.session)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE chat_leases SET used = true WHERE id = $1")
        .bind(&body.lease_id)
        .execute(&mut *tx)
        .await?;
    let mut channels: Vec<String> = Vec::new();
    match kind.as_str() {
        "scope" => {
            // Several rows: locked in the order of their IDs, like everywhere else.
            sqlx::query(
                "SELECT id FROM chat_channels WHERE community_id = $1 AND scope_id = $2 \
                 ORDER BY id FOR NO KEY UPDATE",
            )
            .bind(&lease.community_id)
            .bind(&lease.scope_id)
            .execute(&mut *tx)
            .await?;
            channels = sqlx::query_scalar(
                "UPDATE chat_channels SET group_id = $3 WHERE community_id = $1 AND scope_id = $2 RETURNING id",
            )
            .bind(&lease.community_id)
            .bind(&lease.scope_id)
            .bind(&body.group_id)
            .fetch_all(&mut *tx)
            .await?;
        }
        "dm" => {
            channels = sqlx::query_scalar(
                "UPDATE chat_channels SET group_id = $2 WHERE id = $1 RETURNING id",
            )
            .bind(&lease.channel_id)
            .bind(&body.group_id)
            .fetch_all(&mut *tx)
            .await?;
        }
        _ => {}
    }
    tx.commit().await?;
    for cid in channels {
        if let Some(channel) = access::channel(state.pool(), &cid).await? {
            let viewers = access::channel_viewers(&state, &channel).await?;
            let (event, json) = if channel.is_dm() {
                // It goes to those who accepted: for none of them it is a request.
                let (json, _) = super::dms::dm_json(&state, &channel, "").await?;
                ("dm.update", json)
            } else {
                ("channel.update", channel.json(state.host(), None))
            };
            state.publish(&viewers, event, json).await;
        }
    }
    scope::reconcile_group(&state, &body.group_id).await?;
    let group = load_group(&state, &body.group_id).await?;
    Ok((StatusCode::CREATED, Json(group_json(&group))))
}

async fn show_group(
    State(state): State<ChatState>,
    caller: Caller,
    Path(gid): Path<String>,
) -> ChatResult<Json<Value>> {
    let (group, _) = entitled_group(&state, &caller, &gid).await?;
    Ok(Json(group_json(&group)))
}

async fn group_info(
    State(state): State<ChatState>,
    caller: Caller,
    Path(gid): Path<String>,
) -> ChatResult<Json<Value>> {
    let (group, _) = entitled_group(&state, &caller, &gid).await?;
    let info: String = sqlx::query_scalar("SELECT group_info FROM chat_groups WHERE group_id = $1")
        .bind(&gid)
        .fetch_one(state.pool())
        .await?;
    Ok(Json(json!({ "epoch": group.epoch, "group_info": info })))
}

#[derive(Deserialize, Serialize, Clone, Debug)]
struct DeviceRef {
    fid: String,
    session_id: String,
}

impl DeviceRef {
    fn device(&self) -> Device {
        (self.fid.clone(), self.session_id.clone())
    }
}

#[derive(Deserialize)]
struct CommitBody {
    epoch: i64,
    kind: String,
    lease_id: Option<String>,
    commit: String,
    group_info: String,
    welcome: Option<String>,
    /// Devices added by the commit. See the module docs: this stands in for parsing the commit.
    #[serde(default)]
    added: Vec<DeviceRef>,
    /// Devices removed by the commit.
    #[serde(default)]
    removed: Vec<DeviceRef>,
}

/// Strict mode: reads the membership change out of the commit (spec §4.4.4) and checks it
/// against the committer, the kind of commit and the certificate store. Returns the devices
/// added and removed, as the commit says; the request's own `added` and `removed` must agree
/// if they are given.
async fn commit_facts(
    state: &ChatState,
    caller: &Caller,
    group: &GroupRow,
    body: &CommitBody,
    claimed_added: &BTreeSet<Device>,
    claimed_removed: &BTreeSet<Device>,
) -> ChatResult<(BTreeSet<Device>, BTreeSet<Device>, CommitFacts)> {
    let Some(validator) = state.validator() else {
        return Err(ChatError::new(ChatCode::Internal, "no validator"));
    };
    let previous: String =
        sqlx::query_scalar("SELECT group_info FROM chat_groups WHERE group_id = $1")
            .bind(&group.group_id)
            .fetch_one(state.pool())
            .await?;
    let ext = group_ext(state, group)?;
    let bytes = |text: &str| unb64u(text).unwrap_or_default();
    let (v, previous, commit, info, welcome, gid) = (
        Arc::clone(validator),
        bytes(&previous),
        bytes(&body.commit),
        bytes(&body.group_info),
        body.welcome.as_deref().map(bytes),
        bytes(&group.group_id),
    );
    let facts = tokio::task::spawn_blocking(move || {
        v.check_commit(&previous, &commit, &info, welcome.as_deref(), &ext, &gid)
    })
    .await
    .map_err(|_| ChatError::new(ChatCode::Internal, "validation failed"))?
    .map_err(|e| invalid(&e))?;
    let bad = |why: &str| ChatError::new(ChatCode::InvalidCommit, why.to_owned());
    let me = (caller.fid.as_str(), caller.session.as_str());
    let is_me = |l: &LeafFacts| (l.device.fid.as_str(), l.device.session_id.as_str()) == me;
    let device = |l: &LeafFacts| (l.device.fid.clone(), l.device.session_id.clone());
    let external = matches!(body.kind.as_str(), "external_join" | "resync");
    if facts.external != external {
        return Err(bad("the commit's sender does not fit its kind"));
    }
    if external {
        let joiner = facts
            .path_leaf
            .as_ref()
            .filter(|l| is_me(l))
            .ok_or_else(|| bad("an external commit adds exactly the committer"))?;
        if body.kind == "external_join" && facts.before.contains(&joiner.device) {
            return Err(bad("the device is already a member; use resync"));
        }
    } else {
        if !facts.sender.as_ref().is_some_and(is_me) {
            return Err(bad("the committer's leaf is not this device"));
        }
        if facts.path_leaf.as_ref().is_some_and(|l| !is_me(l)) {
            return Err(bad("the update path changes another device's leaf"));
        }
        if body.kind == "update" && (!facts.adds.is_empty() || !facts.removes.is_empty()) {
            return Err(bad("an update changes no members"));
        }
    }
    let mut to_verify: Vec<&LeafFacts> = facts.adds.iter().collect();
    to_verify.extend(facts.path_leaf.iter());
    verify_credentials(state, &to_verify).await?;
    let (added, removed): (BTreeSet<Device>, BTreeSet<Device>) = if external {
        (
            facts.path_leaf.iter().map(device).collect(),
            BTreeSet::new(),
        )
    } else {
        (
            facts.adds.iter().map(device).collect(),
            facts
                .removes
                .iter()
                .filter(|l| !facts.after.contains(&l.device))
                .map(device)
                .collect(),
        )
    };
    // The optional fields of the request must agree with the commit.
    if (!claimed_added.is_empty() && *claimed_added != added)
        || (!claimed_removed.is_empty() && *claimed_removed != removed)
    {
        return Err(bad("added/removed do not match the commit"));
    }
    Ok((added, removed, facts))
}

async fn post_commit(
    State(state): State<ChatState>,
    caller: Caller,
    Path(gid): Path<String>,
    ChatJson(body): ChatJson<CommitBody>,
) -> ChatResult<Json<Value>> {
    let group = load_group(&state, &gid).await?;
    let admitted = access::admission(&state, group.community_id.as_deref()).await?;
    if !admitted(&caller.fid) {
        return Err(ChatError::not_found());
    }
    let (entitled, member) = standing(&state, &caller, &group).await?;
    if !entitled || group.archived {
        return Err(ChatError::new(
            ChatCode::NotEntitled,
            "this device may not commit to the group",
        ));
    }
    let size = check_blob("commit", &body.commit)?
        + check_blob("group_info", &body.group_info)?
        + body
            .welcome
            .as_deref()
            .map_or(Ok(0), |w| check_blob("welcome", w))?;
    if size > MAX_COMMIT_BYTES {
        return Err(ChatError::new(
            ChatCode::PayloadTooLarge,
            "commit too large",
        ));
    }
    if body.epoch != group.epoch {
        return Err(ChatError::new(
            ChatCode::CommitConflict,
            "the commit is not for the current epoch",
        )
        .with("current_epoch", group.epoch));
    }
    let me: Device = (caller.fid.clone(), caller.session.clone());
    let desired = scope::desired_devices(&state, &group).await?;
    let before = scope::roster(&state, &gid).await?;
    let claimed_added: BTreeSet<Device> = body.added.iter().map(DeviceRef::device).collect();
    let claimed_removed: BTreeSet<Device> = body.removed.iter().map(DeviceRef::device).collect();
    let (added, removed, facts) = if state.validator().is_some() {
        let (added, removed, facts) = commit_facts(
            &state,
            &caller,
            &group,
            &body,
            &claimed_added,
            &claimed_removed,
        )
        .await?;
        (added, removed, Some(facts))
    } else {
        (claimed_added, claimed_removed, None)
    };
    let invalid = |why: &str| ChatError::new(ChatCode::InvalidCommit, why.to_owned());
    match body.kind.as_str() {
        "reconcile" => {
            let id = body
                .lease_id
                .clone()
                .ok_or_else(|| ChatError::validation("lease_id", "is required"))?;
            let lease = live_lease(&state, &caller, &id, "reconcile").await?;
            if lease.group_id.as_deref() != Some(gid.as_str()) {
                return Err(ChatError::new(
                    ChatCode::NotEntitled,
                    "the lease is for another group",
                ));
            }
            if !member {
                return Err(invalid("the committer is not a member of the group"));
            }
            let lease_set = |list: &[Value]| -> BTreeSet<Device> {
                list.iter()
                    .filter_map(|v| {
                        Some((
                            v.get("fid")?.as_str()?.to_owned(),
                            v.get("session_id")?.as_str()?.to_owned(),
                        ))
                    })
                    .collect()
            };
            let lease_removes = lease_set(&lease.removes.0);
            if !added.is_subset(&lease_set(&lease.adds.0))
                || !removed.is_subset(&lease_removes)
                || facts.as_ref().is_some_and(|f| {
                    f.removes.iter().any(|l| {
                        !lease_removes
                            .contains(&(l.device.fid.clone(), l.device.session_id.clone()))
                    })
                })
            {
                return Err(invalid(
                    "the commit changes members the lease does not list",
                ));
            }
            if added
                .iter()
                .any(|d| !desired.contains(d) || before.contains(d))
            {
                return Err(invalid(
                    "an added device is not entitled or already a member",
                ));
            }
        }
        "external_join" | "resync" => {
            if member && body.kind == "external_join" {
                return Err(invalid("the device is already a member; use resync"));
            }
            if !desired.contains(&me) {
                return Err(ChatError::new(
                    ChatCode::NotEntitled,
                    "this device is not entitled",
                ));
            }
            if added != BTreeSet::from([me.clone()]) {
                return Err(invalid("an external commit adds exactly the committer"));
            }
            if !removed.is_empty() {
                return Err(invalid("an external commit removes nobody"));
            }
        }
        "update" => {
            if !member {
                return Err(invalid("the committer is not a member of the group"));
            }
            if !added.is_empty() || !removed.is_empty() {
                return Err(invalid("an update changes no members"));
            }
        }
        _ => return Err(ChatError::validation("kind", "unknown commit kind")),
    }
    if body.kind == "reconcile" && added.is_empty() != body.welcome.is_none() {
        return Err(ChatError::validation(
            "welcome",
            "required exactly when members are added",
        ));
    }
    if body.kind != "reconcile" && body.welcome.is_some() {
        return Err(ChatError::validation(
            "welcome",
            "external commits carry no welcome",
        ));
    }
    if added.len() > scope::MAX_ADDS || removed.len() > scope::MAX_REMOVES {
        return Err(ChatError::limit("adds or removes per commit"));
    }
    let new_epoch = group.epoch + 1;
    let now = now_ms();
    let mut tx = state.pool().begin().await?;
    // First valid commit wins: lock the group and re-check the epoch.
    let current: i64 =
        sqlx::query_scalar("SELECT epoch FROM chat_groups WHERE group_id = $1 FOR UPDATE")
            .bind(&gid)
            .fetch_one(&mut *tx)
            .await?;
    if current != body.epoch {
        return Err(ChatError::new(
            ChatCode::CommitConflict,
            "the commit is not for the current epoch",
        )
        .with("current_epoch", current));
    }
    sqlx::query(
        "INSERT INTO chat_commits (group_id, epoch, commit, kind, sender_fid, sender_session, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&gid)
    .bind(new_epoch)
    .bind(&body.commit)
    .bind(&body.kind)
    .bind(&caller.fid)
    .bind(&caller.session)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE chat_groups SET epoch = $2, group_info = $3, last_commit_at = $4 WHERE group_id = $1")
        .bind(&gid)
        .bind(new_epoch)
        .bind(&body.group_info)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    for (fid, session) in &removed {
        sqlx::query(
            "DELETE FROM chat_group_members WHERE group_id = $1 AND fid = $2 AND session_id = $3",
        )
        .bind(&gid)
        .bind(fid)
        .bind(session)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM chat_stale_leaves WHERE group_id = $1 AND fid = $2 AND session_id = $3",
        )
        .bind(&gid)
        .bind(fid)
        .bind(session)
        .execute(&mut *tx)
        .await?;
    }
    if let Some(facts) = &facts {
        // Removed leaves are blank now; a report about one is spent.
        let indices: Vec<i32> = facts
            .removes
            .iter()
            .filter_map(|l| l.leaf_index.and_then(|i| i32::try_from(i).ok()))
            .collect();
        sqlx::query("DELETE FROM chat_stale_leaves WHERE group_id = $1 AND leaf_index = ANY($2)")
            .bind(&gid)
            .bind(&indices)
            .execute(&mut *tx)
            .await?;
    }
    let mut welcome_ids = Vec::new();
    for (fid, session) in &added {
        sqlx::query(
            "INSERT INTO chat_group_members (group_id, fid, session_id, joined_epoch) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (group_id, fid, session_id) DO UPDATE SET joined_epoch = EXCLUDED.joined_epoch",
        )
        .bind(&gid)
        .bind(fid)
        .bind(session)
        .bind(new_epoch)
        .execute(&mut *tx)
        .await?;
        if let Some(welcome) = &body.welcome {
            let id = ulid();
            sqlx::query(
                "INSERT INTO chat_welcomes (id, group_id, epoch, fid, session_id, welcome, created_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(&id)
            .bind(&gid)
            .bind(new_epoch)
            .bind(fid)
            .bind(session)
            .bind(welcome)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            welcome_ids.push(((fid.clone(), session.clone()), id));
        }
    }
    // Every lease of this group names the old epoch and cannot be used any more. Left
    // pending, it would keep the host from leasing the next change until it expires.
    sqlx::query(
        "UPDATE chat_leases SET used = true WHERE group_id = $1 AND kind = 'reconcile' AND NOT used",
    )
    .bind(&gid)
    .execute(&mut *tx)
    .await?;
    // A device that commits is asked in its usual place again.
    sqlx::query(
        "UPDATE chat_leases SET expired = false WHERE group_id = $1 AND expired \
         AND device_fid = $2 AND device_session = $3",
    )
    .bind(&gid)
    .bind(&caller.fid)
    .bind(&caller.session)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let after = scope::roster(&state, &gid).await?;
    let event = json!({
        "group_id": gid, "epoch": new_epoch, "commit": body.commit,
        "sender": { "fid": caller.fid, "session_id": caller.session }, "kind": body.kind,
    });
    // A removed leaf that is not served any more still learns of the commit that removes it.
    let served = scope::served_actors(&state, &group).await?;
    for (fid, session) in before
        .union(&after)
        .filter(|d| admitted(&d.0) && (served.contains(&d.0) || !after.contains(*d)))
    {
        state
            .publish_session(fid, session, "mls.commit", event.clone())
            .await;
    }
    for ((fid, session), id) in welcome_ids {
        let data = json!({
            "id": id, "group_id": gid, "epoch": new_epoch,
            "welcome": body.welcome,
        });
        state
            .publish_session(&fid, &session, "mls.welcome", data)
            .await;
    }
    scope::reconcile_group(&state, &gid).await?;
    Ok(Json(json!({ "epoch": new_epoch })))
}

#[derive(Deserialize)]
struct CommitsQuery {
    after_epoch: Option<i64>,
    limit: Option<i64>,
}

async fn list_commits(
    State(state): State<ChatState>,
    caller: Caller,
    Path(gid): Path<String>,
    Query(q): Query<CommitsQuery>,
) -> ChatResult<Json<Value>> {
    entitled_group(&state, &caller, &gid).await?;
    let limit = Page {
        limit: q.limit,
        after: None,
    }
    .limit(100, 100)?;
    let rows: Vec<(i64, String, String, String)> = sqlx::query_as(
        "SELECT epoch, commit, sender_fid, sender_session FROM chat_commits \
         WHERE group_id = $1 AND epoch > $2 ORDER BY epoch LIMIT $3",
    )
    .bind(&gid)
    .bind(q.after_epoch.unwrap_or(0))
    .bind(limit + 1)
    .fetch_all(state.pool())
    .await?;
    let more = i64::try_from(rows.len()).unwrap_or(0) > limit;
    let items: Vec<Value> = rows
        .iter()
        .take(usize::try_from(limit).unwrap_or(100))
        .map(|(epoch, commit, fid, session)| {
            json!({ "epoch": epoch, "commit": commit, "sender": { "fid": fid, "session_id": session } })
        })
        .collect();
    let next = if more {
        items.last().map(|i| i["epoch"].clone())
    } else {
        None
    };
    Ok(Json(json!({ "items": items, "next": next })))
}

#[derive(Deserialize)]
struct StaleBody {
    leaf_indices: Vec<i32>,
}

async fn stale_leaves(
    State(state): State<ChatState>,
    caller: Caller,
    Path(gid): Path<String>,
    ChatJson(body): ChatJson<StaleBody>,
) -> ChatResult<StatusCode> {
    let (_, member) = entitled_group(&state, &caller, &gid).await?;
    if !member {
        return Err(ChatError::new(
            ChatCode::NotEntitled,
            "only group members can report leaves",
        ));
    }
    if body.leaf_indices.len() > 100 || body.leaf_indices.iter().any(|i| *i < 0) {
        return Err(ChatError::validation(
            "leaf_indices",
            "up to 100 non-negative indices",
        ));
    }
    // Strict: only leaves whose credential really is invalid count (spec §4.4.6); the next lease
    // removes their device. Reports about valid leaves are ignored, as are unknown indices.
    let mut verified: Vec<(i32, Option<Device>)> = Vec::new();
    if let Some(validator) = state.validator() {
        let info: String =
            sqlx::query_scalar("SELECT group_info FROM chat_groups WHERE group_id = $1")
                .bind(&gid)
                .fetch_one(state.pool())
                .await?;
        let (v, bytes) = (Arc::clone(validator), unb64u(&info).unwrap_or_default());
        let leaves = tokio::task::spawn_blocking(move || v.members(&bytes))
            .await
            .map_err(|_| ChatError::new(ChatCode::Internal, "validation failed"))?
            .map_err(|e| invalid(&e))?;
        for index in &body.leaf_indices {
            let leaf = usize::try_from(*index)
                .ok()
                .and_then(|i| leaves.get(i))
                .and_then(Option::as_ref);
            let Some(leaf) = leaf else { continue };
            if verify_credentials(&state, &[leaf])
                .await
                .is_err_and(|e| e.code() == ChatCode::InvalidCommit)
            {
                verified.push((
                    *index,
                    Some((leaf.device.fid.clone(), leaf.device.session_id.clone())),
                ));
            }
        }
    } else {
        verified.extend(body.leaf_indices.iter().map(|i| (*i, None)));
    }
    for (index, device) in &verified {
        sqlx::query(
            "INSERT INTO chat_stale_leaves (group_id, leaf_index, reporter_fid, reporter_session, created_at, fid, session_id) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
        )
        .bind(&gid)
        .bind(index)
        .bind(&caller.fid)
        .bind(&caller.session)
        .bind(now_ms())
        .bind(device.as_ref().map(|d| &d.0))
        .bind(device.as_ref().map(|d| &d.1))
        .execute(state.pool())
        .await?;
    }
    if verified.iter().any(|(_, d)| d.is_some()) {
        scope::reconcile_group(&state, &gid).await?;
    }
    Ok(StatusCode::ACCEPTED)
}

async fn welcomes(State(state): State<ChatState>, caller: Caller) -> ChatResult<Json<Value>> {
    let rows: Vec<(String, String, i64, String)> = sqlx::query_as(
        "SELECT id, group_id, epoch, welcome FROM chat_welcomes w WHERE fid = $1 AND session_id = $2 AND NOT EXISTS (SELECT 1 FROM chat_groups g JOIN chat_communities c ON c.id = g.community_id \
         WHERE g.group_id = w.group_id AND c.closed_at IS NOT NULL) \
         ORDER BY id",
    )
    .bind(&caller.fid)
    .bind(&caller.session)
    .fetch_all(state.pool())
    .await?;
    Ok(Json(json!({
        "items": rows.iter().map(|(id, g, e, w)| json!({ "id": id, "group_id": g, "epoch": e, "welcome": w })).collect::<Vec<_>>(),
    })))
}

async fn ack_welcome(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ChatResult<StatusCode> {
    let n = sqlx::query("DELETE FROM chat_welcomes WHERE id = $1 AND fid = $2 AND session_id = $3")
        .bind(&id)
        .bind(&caller.fid)
        .bind(&caller.session)
        .execute(state.pool())
        .await?
        .rows_affected();
    if n == 0 {
        Err(ChatError::not_found())
    } else {
        Ok(StatusCode::NO_CONTENT)
    }
}

#[derive(Deserialize)]
struct Fulfil {
    channel_id: String,
    group_id: String,
    epoch: i64,
}

#[derive(Deserialize)]
struct AppMessageBody {
    epoch: i64,
    message: String,
    recipients: Vec<DeviceRef>,
    history_request_id: Option<String>,
    /// Null or absent for messages other than `history_share`.
    #[serde(default, deserialize_with = "null_as_empty")]
    fulfills: Vec<Fulfil>,
}

fn null_as_empty<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(d)?.unwrap_or_default())
}

async fn post_app_message(
    State(state): State<ChatState>,
    caller: Caller,
    Path(gid): Path<String>,
    ChatJson(body): ChatJson<AppMessageBody>,
) -> ChatResult<Json<Value>> {
    let group = load_group(&state, &gid).await?;
    let (_, member) = standing(&state, &caller, &group).await?;
    if !member {
        return Err(ChatError::new(
            ChatCode::NotEntitled,
            "only group members can send",
        ));
    }
    check_blob("message", &body.message)?;
    if body.recipients.is_empty() || body.recipients.len() > 100 {
        return Err(ChatError::validation(
            "recipients",
            "1 to 100 recipient devices are required",
        ));
    }
    if body.epoch != group.epoch {
        return Err(
            ChatError::new(ChatCode::StaleEpoch, "not the current epoch")
                .with("current_epoch", group.epoch),
        );
    }
    let mut roster = scope::roster(&state, &gid).await?;
    let served = scope::served_actors(&state, &group).await?;
    roster.retain(|d| served.contains(&d.0));
    if body
        .recipients
        .iter()
        .any(|r| !roster.contains(&r.device()))
    {
        return Err(ChatError::validation(
            "recipients",
            "every recipient must be a device in the group",
        ));
    }
    let sent: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat_app_messages WHERE group_id = $1 AND epoch = $2 \
         AND sender_fid = $3 AND sender_session = $4",
    )
    .bind(&gid)
    .bind(group.epoch)
    .bind(&caller.fid)
    .bind(&caller.session)
    .fetch_one(state.pool())
    .await?;
    if sent + i64::try_from(body.recipients.len()).unwrap_or(i64::MAX) > MAX_TARGETED_PER_EPOCH {
        return Err(ChatError::limit("targeted application messages per epoch"));
    }
    if body.fulfills.len() > MAX_HISTORY_ENTRIES {
        return Err(ChatError::limit("history entries"));
    }
    let mut requester: Option<Device> = None;
    if let Some(request_id) = &body.history_request_id {
        let row: Option<(String, String)> = sqlx::query_as(
            "SELECT requester_fid, requester_session FROM chat_history_requests WHERE id = $1 AND expires_at > $2",
        )
        .bind(request_id)
        .bind(now_ms())
        .fetch_optional(state.pool())
        .await?;
        let device = row.ok_or_else(ChatError::not_found)?;
        if body.recipients.len() != 1 || body.recipients[0].device() != device {
            return Err(ChatError::validation(
                "recipients",
                "a history share goes to the requester only",
            ));
        }
        requester = Some(device);
    }
    let id = ulid();
    let now = now_ms();
    let mut delivered = Vec::new();
    for r in &body.recipients {
        let mid = if delivered.is_empty() {
            id.clone()
        } else {
            ulid()
        };
        sqlx::query(
            "INSERT INTO chat_app_messages (id, group_id, epoch, sender_fid, sender_session, rcpt_fid, \
             rcpt_session, message, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&mid)
        .bind(&gid)
        .bind(group.epoch)
        .bind(&caller.fid)
        .bind(&caller.session)
        .bind(&r.fid)
        .bind(&r.session_id)
        .bind(&body.message)
        .bind(now)
        .execute(state.pool())
        .await?;
        delivered.push((r.clone(), mid));
    }
    for (r, mid) in &delivered {
        let data = json!({
            "id": mid, "group_id": gid, "epoch": group.epoch,
            "sender": { "fid": caller.fid, "session_id": caller.session }, "message": body.message,
        });
        state
            .publish_session(&r.fid, &r.session_id, "mls.app_message", data)
            .await;
    }
    if let (Some(request_id), Some((rfid, rsession))) = (&body.history_request_id, requester) {
        let mut fulfilled = Vec::new();
        for f in &body.fulfills {
            let n = sqlx::query(
                "UPDATE chat_history_entries SET fulfilled = true WHERE request_id = $1 AND group_id = $2 \
                 AND epoch = $3 AND NOT fulfilled AND EXISTS (SELECT 1 FROM chat_history_requests \
                   WHERE id = $1 AND channel_id = $4)",
            )
            .bind(request_id)
            .bind(&f.group_id)
            .bind(f.epoch)
            .bind(&f.channel_id)
            .execute(state.pool())
            .await?
            .rows_affected();
            if n > 0 {
                fulfilled.push(json!({ "group_id": f.group_id, "epoch": f.epoch }));
            }
        }
        let pending: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM chat_history_entries WHERE request_id = $1 AND NOT fulfilled",
        )
        .bind(request_id)
        .fetch_one(state.pool())
        .await?;
        state
            .publish_session(
                &rfid,
                &rsession,
                "history.update",
                json!({ "request_id": request_id, "fulfilled": fulfilled, "pending": pending }),
            )
            .await;
    }
    Ok(Json(json!({ "id": id })))
}

#[derive(Deserialize)]
struct AfterQuery {
    after: Option<String>,
}

async fn app_messages(
    State(state): State<ChatState>,
    caller: Caller,
    Query(q): Query<AfterQuery>,
) -> ChatResult<Json<Value>> {
    let rows: Vec<(String, String, i64, String, String, String)> = sqlx::query_as(
        "SELECT id, group_id, epoch, sender_fid, sender_session, message FROM chat_app_messages \
         WHERE rcpt_fid = $1 AND rcpt_session = $2 AND NOT acked AND id > $3 ORDER BY id LIMIT 101",
    )
    .bind(&caller.fid)
    .bind(&caller.session)
    .bind(q.after.unwrap_or_default())
    .fetch_all(state.pool())
    .await?;
    let more = rows.len() > 100;
    let items: Vec<Value> = rows
        .iter()
        .take(100)
        .map(|(id, g, e, f, s, m)| {
            json!({ "id": id, "group_id": g, "epoch": e, "sender": { "fid": f, "session_id": s }, "message": m })
        })
        .collect();
    let next = if more {
        items.last().map(|i| i["id"].clone())
    } else {
        None
    };
    Ok(Json(json!({ "items": items, "next": next })))
}

async fn ack_message(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ChatResult<StatusCode> {
    let n = sqlx::query(
        "UPDATE chat_app_messages SET acked = true, message = '' WHERE id = $1 AND rcpt_fid = $2 \
         AND rcpt_session = $3 AND NOT acked",
    )
    .bind(&id)
    .bind(&caller.fid)
    .bind(&caller.session)
    .execute(state.pool())
    .await?
    .rows_affected();
    if n == 0 {
        Err(ChatError::not_found())
    } else {
        Ok(StatusCode::NO_CONTENT)
    }
}

#[derive(Deserialize)]
struct EntryBody {
    group_id: String,
    epoch: i64,
}

#[derive(Deserialize)]
struct HistoryBody {
    channel_id: String,
    entries: Vec<EntryBody>,
}

/// Sends `history.request` to up to three online candidate devices (spec §4.6.4 step 3).
pub(crate) async fn dispatch_history(
    state: &ChatState,
    request_id: &str,
    requester: &Device,
    channel_id: &str,
    group_id: &str,
    entries: &[Value],
) -> ChatResult<usize> {
    let rows: Vec<(String, String, bool, i64)> = sqlx::query_as(
        "SELECT m.fid, m.session_id, COALESCE(d.keeper, false), m.joined_epoch FROM chat_group_members m \
         LEFT JOIN chat_devices d ON d.fid = m.fid AND d.session_id = m.session_id \
         WHERE m.group_id = $1 AND NOT COALESCE(d.retired, false) ORDER BY m.joined_epoch",
    )
    .bind(group_id)
    .fetch_all(state.pool())
    .await?;
    let mut candidates: Vec<(u8, i64, Device)> = rows
        .into_iter()
        .filter(|(f, s, ..)| &(f.clone(), s.clone()) != requester)
        .map(|(f, s, keeper, joined)| {
            let rank = if keeper {
                0
            } else if f == requester.0 {
                1
            } else {
                2
            };
            (rank, joined, (f, s))
        })
        .collect();
    candidates.sort();
    let Some(group) = scope::group(state, group_id).await? else {
        return Ok(0);
    };
    let served = scope::served_actors(state, &group).await?;
    if !served.contains(&requester.0) {
        return Ok(0);
    }
    candidates.retain(|c| served.contains(&c.2.0));
    let data = json!({
        "request_id": request_id, "requester": device_json(requester), "channel_id": channel_id,
        "group_id": group_id, "entries": entries,
    });
    let mut sent = 0;
    for (_, _, (fid, session)) in candidates {
        if state
            .publish_session(&fid, &session, "history.request", data.clone())
            .await
        {
            sent += 1;
            if sent == 3 {
                break;
            }
        }
    }
    Ok(sent)
}

async fn history_request(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<HistoryBody>,
) -> ChatResult<(StatusCode, Json<Value>)> {
    let access = access::channel_access(&state, &caller.fid, &body.channel_id).await?;
    if body.entries.is_empty() || body.entries.len() > MAX_HISTORY_ENTRIES {
        return Err(ChatError::validation(
            "entries",
            "1 to 1000 entries are required",
        ));
    }
    state.limiter().check(
        &format!("history:{}:{}", caller.fid, caller.session),
        10,
        Duration::from_secs(60),
    )?;
    let floor = access.history_floor();
    let all = access.has(perms::READ_MESSAGE_HISTORY);
    let (mut accepted, mut denied) = (Vec::new(), Vec::new());
    // Every group the channel ever had: its DM's, or one of its community (spec §4.6.4).
    let groups: Vec<String> = body.entries.iter().map(|e| e.group_id.clone()).collect();
    let own: BTreeSet<String> = sqlx::query_scalar(
        "SELECT group_id FROM chat_groups WHERE group_id = ANY($1) AND CASE WHEN $3::text IS NULL \
           THEN kind = 'dm' AND channel_id = $2 ELSE kind = 'scope' AND community_id = $3 END",
    )
    .bind(&groups)
    .bind(&body.channel_id)
    .bind(&access.channel.community_id)
    .fetch_all(state.pool())
    .await?
    .into_iter()
    .collect();
    for e in &body.entries {
        let of_channel = own.contains(&e.group_id);
        let allowed = of_channel
            && (all
                || access.channel.is_dm()
                || {
                    sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM chat_messages WHERE channel_id = $1 AND group_id = $2 \
                 AND epoch = $3 AND created_at >= $4)",
            )
            .bind(&body.channel_id)
            .bind(&e.group_id)
            .bind(e.epoch)
            .bind(floor)
            .fetch_one(state.pool())
            .await?
                });
        let entry = json!({ "group_id": e.group_id, "epoch": e.epoch });
        if allowed {
            accepted.push(entry);
        } else {
            denied.push(entry);
        }
    }
    let id = ulid();
    let now = now_ms();
    if !accepted.is_empty() {
        let mut tx = state.pool().begin().await?;
        sqlx::query(
            "INSERT INTO chat_history_requests (id, channel_id, requester_fid, requester_session, created_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&id)
        .bind(&body.channel_id)
        .bind(&caller.fid)
        .bind(&caller.session)
        .bind(now)
        .bind(now + REQUEST_TTL_MS)
        .execute(&mut *tx)
        .await?;
        for e in &accepted {
            sqlx::query(
                "INSERT INTO chat_history_entries (request_id, group_id, epoch) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
            )
            .bind(&id)
            .bind(e["group_id"].as_str())
            .bind(e["epoch"].as_i64())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        if let Some(group) = &access.channel.group_id {
            let me: Device = (caller.fid.clone(), caller.session.clone());
            dispatch_history(&state, &id, &me, &body.channel_id, group, &accepted).await?;
        }
    }
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({ "request_id": id, "accepted": accepted, "denied": denied })),
    ))
}

/// Forwards waiting history requests to a device that just came online (spec §4.6.4 step 3).
pub(crate) async fn forward_waiting(state: &ChatState, fid: &str, session: &str) -> ChatResult<()> {
    let rows: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT r.id, r.channel_id, r.requester_fid, r.requester_session, c.group_id \
         FROM chat_history_requests r JOIN chat_channels c ON c.id = r.channel_id \
         WHERE r.expires_at > $3 AND c.group_id IS NOT NULL \
           AND EXISTS (SELECT 1 FROM chat_group_members m WHERE m.group_id = c.group_id AND m.fid = $1 AND m.session_id = $2) \
           AND EXISTS (SELECT 1 FROM chat_history_entries e WHERE e.request_id = r.id AND NOT e.fulfilled) \
           AND NOT (r.requester_fid = $1 AND r.requester_session = $2)",
    )
    .bind(fid)
    .bind(session)
    .bind(now_ms())
    .fetch_all(state.pool())
    .await?;
    for (id, channel_id, rfid, rsession, group) in rows {
        let entries: Vec<(String, i64)> = sqlx::query_as(
            "SELECT group_id, epoch FROM chat_history_entries WHERE request_id = $1 AND NOT fulfilled",
        )
        .bind(&id)
        .fetch_all(state.pool())
        .await?;
        let entries: Vec<Value> = entries
            .iter()
            .map(|(g, e)| json!({ "group_id": g, "epoch": e }))
            .collect();
        let Some(row) = scope::group(state, &group).await? else {
            continue;
        };
        let served = scope::served_actors(state, &row).await?;
        if !served.contains(fid) || !served.contains(&rfid) {
            continue;
        }
        let data = json!({
            "request_id": id, "requester": { "fid": rfid, "session_id": rsession },
            "channel_id": channel_id, "group_id": group, "entries": entries,
        });
        state
            .publish_session(fid, session, "history.request", data)
            .await;
    }
    Ok(())
}

async fn history_status(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ChatResult<Json<Value>> {
    let expires: Option<i64> = sqlx::query_scalar(
        "SELECT expires_at FROM chat_history_requests WHERE id = $1 AND requester_fid = $2 AND requester_session = $3",
    )
    .bind(&id)
    .bind(&caller.fid)
    .bind(&caller.session)
    .fetch_optional(state.pool())
    .await?;
    let expires = expires.ok_or_else(ChatError::not_found)?;
    let rows: Vec<(String, i64, bool)> = sqlx::query_as(
        "SELECT group_id, epoch, fulfilled FROM chat_history_entries WHERE request_id = $1 ORDER BY group_id, epoch",
    )
    .bind(&id)
    .fetch_all(state.pool())
    .await?;
    let entry = |(g, e, _): &(String, i64, bool)| json!({ "group_id": g, "epoch": e });
    Ok(Json(json!({
        "request_id": id,
        "pending": rows.iter().filter(|r| !r.2).map(entry).collect::<Vec<_>>(),
        "fulfilled": rows.iter().filter(|r| r.2).map(entry).collect::<Vec<_>>(),
        "expires_at": expires,
    })))
}

/// Re-leases scope and DM groups whose creator did not answer in time (spec §4.3.4) and expires old
/// welcomes and application messages.
pub(crate) async fn sweep(state: &ChatState) -> ChatResult<()> {
    let now = now_ms();
    let expired: Vec<(Option<String>, Option<String>)> = sqlx::query_as(
        "UPDATE chat_leases SET used = true, expired = true WHERE NOT used AND expires_at <= $1 \
         RETURNING community_id, channel_id",
    )
    .bind(now)
    .fetch_all(state.pool())
    .await?;
    for (community, channel) in expired {
        if let (Some(_), Some(channel)) = (community, channel) {
            scope::refresh_channel(state, &channel, None).await?;
        }
    }
    scope::retry_dm_groups(state).await?;
    sqlx::query("DELETE FROM chat_welcomes WHERE created_at < $1")
        .bind(now - 30 * 24 * 3_600_000)
        .execute(state.pool())
        .await?;
    sqlx::query("DELETE FROM chat_app_messages WHERE created_at < $1")
        .bind(now - 30 * 24 * 3_600_000)
        .execute(state.pool())
        .await?;
    sqlx::query("DELETE FROM chat_history_requests WHERE expires_at < $1")
        .bind(now)
        .execute(state.pool())
        .await?;
    let groups: Vec<String> =
        sqlx::query_scalar("SELECT group_id FROM chat_groups WHERE NOT archived")
            .fetch_all(state.pool())
            .await?;
    for id in groups {
        scope::reconcile_group(state, &id).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Measured with hybrid ML-KEM and ML-DSA (crates/harmony-e2ee bench): one commit adding a
    /// member to a 1000-device group is 1.2 MB, with a 7.8 MB GroupInfo and a 7.8 MB Welcome
    /// (every leaf carries two 1.2 KB ML-KEM public keys and a 4.7 KB hybrid signature).
    const COMMIT_1000_DEVICES: usize = 1_200_000 + 7_840_000 + 7_840_000;

    #[test]
    fn commit_limit_fits_a_thousand_device_group_with_pq_keys() {
        const { assert!(MAX_COMMIT_BYTES >= COMMIT_1000_DEVICES * 3 / 2) };
    }

    #[test]
    fn commit_body_limit_counts_base64() {
        // The body is JSON with three base64url blobs, a third bigger than the bytes.
        const { assert!(COMMIT_BODY_LIMIT >= MAX_COMMIT_BYTES.div_ceil(3) * 4) };
    }
}
