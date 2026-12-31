// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Slow mode, member timeouts and auto-moderation (spec §2.13-§2.15, §5.15). The host enforces
//! what it can see: arrival times, member state and the cleartext metadata of envelopes. Rules
//! on message text are the clients' business and the host only stores them, encrypted.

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
    access::{self, ChannelAccess},
    audit::{self, Entry, ReasonQuery},
    auth::{Caller, ChatJson},
    dm_requests,
    envelope::EnvelopeRequest,
    error::{ChatCode, ChatError, ChatResult},
    ids::now_ms,
    members::check_target,
    messages, perms,
    state::ChatState,
    util,
};

/// Longest slow mode (spec §2.13).
pub const MAX_SLOWMODE: i64 = 21_600;
/// Longest timeout (spec §2.14).
const MAX_TIMEOUT_MS: i64 = 28 * 86_400_000;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route(
            "/communities/{id}/members/{fid}/timeout",
            put(set_timeout).delete(clear_timeout),
        )
        .route("/communities/{id}/timeouts", get(list_timeouts))
        .route("/channels/{cid}/attachment-limits", get(attachment_limits))
        .route(
            "/communities/{id}/automod",
            get(get_host_rules).put(put_host_rules),
        )
        .route(
            "/channels/{cid}/automod-rules",
            get(get_client_rules)
                .put(put_client_rules)
                .delete(delete_client_rules)
                .layer(axum::extract::DefaultBodyLimit::max(128 * 1024)),
        )
}

// ---- timeouts (§2.14) ---------------------------------------------------------------------

/// `MEMBER_TIMED_OUT` if `fid` is timed out in the community. Its owner never is: one who was
/// before they became the owner could not be helped by anybody.
pub(crate) async fn check_not_timed_out(
    state: &ChatState,
    community_id: &str,
    fid: &str,
) -> ChatResult<()> {
    let until: Option<i64> = sqlx::query_scalar(
        "SELECT until FROM chat_member_timeouts t \
         WHERE community_id = $1 AND fid = $2 AND until > $3 AND NOT EXISTS \
           (SELECT 1 FROM chat_communities c WHERE c.id = $1 AND c.owner = $2)",
    )
    .bind(community_id)
    .bind(fid)
    .bind(now_ms())
    .fetch_optional(state.pool())
    .await?;
    match until {
        Some(until) => Err(ChatError::new(
            ChatCode::MemberTimedOut,
            "you are timed out in this community",
        )
        .with("until", until)),
        None => Ok(()),
    }
}

/// Removes timeouts that have ended.
pub(crate) async fn sweep(state: &ChatState) -> ChatResult<()> {
    sqlx::query("DELETE FROM chat_member_timeouts WHERE until <= $1")
        .bind(now_ms())
        .execute(state.pool())
        .await?;
    Ok(())
}

/// Stores a timeout and tells the members; `by` is the actor, or `system`.
async fn apply_timeout(
    state: &ChatState,
    community_id: &str,
    fid: &str,
    until: Option<i64>,
    by: &str,
    reason: Option<&str>,
) -> ChatResult<bool> {
    let mut tx = state.pool().begin().await?;
    // Not while the member moves to another account (§8.4), and after it, it is gone.
    super::members::hold_community(&mut tx, community_id).await?;
    let member = access::member(&mut *tx, community_id, fid).await?.is_some();
    let hit = if let Some(until) = until {
        if member {
            sqlx::query(
                "INSERT INTO chat_member_timeouts (community_id, fid, until, set_by, reason) \
                     VALUES ($1, $2, $3, $4, $5) ON CONFLICT (community_id, fid) DO UPDATE \
                     SET until = EXCLUDED.until, set_by = EXCLUDED.set_by, \
                     reason = EXCLUDED.reason",
            )
            .bind(community_id)
            .bind(fid)
            .bind(until)
            .bind(by)
            .bind(reason)
            .execute(&mut *tx)
            .await?;
        }
        member
    } else {
        // A timeout stays when the person leaves (§2.14).
        let lifted =
            sqlx::query("DELETE FROM chat_member_timeouts WHERE community_id = $1 AND fid = $2")
                .bind(community_id)
                .bind(fid)
                .execute(&mut *tx)
                .await?
                .rows_affected();
        member || lifted > 0
    };
    tx.commit().await?;
    if !hit {
        return Ok(false);
    }
    let members = access::member_fids(state, community_id).await?;
    state
        .publish(
            &members,
            "member.timeout",
            json!({ "community_id": community_id, "fid": fid, "until": until }),
        )
        .await;
    audit::record(
        state,
        community_id,
        Entry {
            actor: by,
            action: "member.timeout",
            target_type: "member",
            target_id: Some(fid),
            changes: Some(json!({ "until": until })),
            reason,
            ..Entry::default()
        },
    )
    .await?;
    Ok(true)
}

#[derive(Deserialize)]
struct TimeoutBody {
    until: i64,
    reason: Option<String>,
}

async fn set_timeout(
    State(state): State<ChatState>,
    caller: Caller,
    Path((id, fid)): Path<(String, String)>,
    ChatJson(body): ChatJson<TimeoutBody>,
) -> ChatResult<Json<Value>> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    access.require(perms::KICK_MEMBERS)?;
    let target = access::member(state.pool(), &id, &fid)
        .await?
        .ok_or_else(ChatError::not_found)?;
    if target.fid == caller.fid {
        return Err(ChatError::validation("fid", "you cannot time yourself out"));
    }
    check_target(&access, &target)?;
    let now = now_ms();
    if body.until <= now || body.until > now + MAX_TIMEOUT_MS {
        return Err(ChatError::validation(
            "until",
            "must be in the future and at most 28 days away",
        ));
    }
    let reason = util::optional_text("reason", body.reason.as_deref(), audit::MAX_REASON)?;
    if !apply_timeout(
        &state,
        &id,
        &fid,
        Some(body.until),
        &caller.fid,
        reason.as_deref(),
    )
    .await?
    {
        return Err(ChatError::not_found());
    }
    Ok(Json(
        json!({ "community_id": id, "fid": fid, "until": body.until }),
    ))
}

async fn clear_timeout(
    State(state): State<ChatState>,
    caller: Caller,
    Path((id, fid)): Path<(String, String)>,
    Query(q): Query<ReasonQuery>,
) -> ChatResult<StatusCode> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    access.require(perms::KICK_MEMBERS)?;
    match access::member(state.pool(), &id, &fid).await? {
        Some(target) => check_target(&access, &target)?,
        // A timeout stays when the person leaves (§2.14), and can still be lifted then.
        None => check_not_timed_out(&state, &id, &fid)
            .await
            .err()
            .map(|_| ())
            .ok_or_else(ChatError::not_found)?,
    }
    let reason = q.checked()?;
    if !apply_timeout(&state, &id, &fid, None, &caller.fid, reason.as_deref()).await? {
        return Err(ChatError::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn list_timeouts(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ChatResult<Json<Value>> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    access.require(perms::KICK_MEMBERS)?;
    let rows: Vec<(String, i64, String, Option<String>)> = sqlx::query_as(
        "SELECT fid, until, set_by, reason FROM chat_member_timeouts \
         WHERE community_id = $1 AND until > $2 ORDER BY fid",
    )
    .bind(&id)
    .bind(now_ms())
    .fetch_all(state.pool())
    .await?;
    Ok(Json(json!({
        "items": rows.iter().map(|(fid, until, by, reason)| json!({
            "fid": fid, "until": until, "set_by": by, "reason": reason,
        })).collect::<Vec<_>>(),
    })))
}

// ---- slow mode (§2.13) -----------------------------------------------------------------------

/// The validated `slowmode_seconds` of a channel update.
pub(crate) fn check_slowmode(channel_kind: &str, seconds: i64) -> ChatResult<i32> {
    if !(0..=MAX_SLOWMODE).contains(&seconds) {
        return Err(ChatError::validation(
            "slowmode_seconds",
            "must be 0 to 21600",
        ));
    }
    if seconds != 0 && !matches!(channel_kind, "text" | "announcement") {
        return Err(ChatError::validation(
            "slowmode_seconds",
            "only text channels have a slow mode",
        ));
    }
    Ok(i32::try_from(seconds).unwrap_or(0))
}

fn exempt_from_slowmode(access: &ChannelAccess) -> bool {
    access.has(perms::MANAGE_MESSAGES) || access.has(perms::MANAGE_CHANNELS)
}

/// How long `fid` still has to wait in a channel with slow mode, in whole seconds.
async fn slowmode_wait(
    state: &ChatState,
    access: &ChannelAccess,
    fid: &str,
) -> ChatResult<Option<u64>> {
    let seconds = i64::from(access.channel.slowmode_seconds);
    if seconds == 0 || exempt_from_slowmode(access) {
        return Ok(None);
    }
    let last: Option<i64> = sqlx::query_scalar(
        "SELECT last_at FROM chat_slowmode_last WHERE channel_id = $1 AND fid = $2",
    )
    .bind(&access.channel.id)
    .bind(fid)
    .fetch_optional(state.pool())
    .await?;
    let free_at = last.map_or(0, |l| l + seconds * 1000);
    let left = free_at - now_ms();
    Ok((left > 0).then(|| u64::try_from((left + 999) / 1000).unwrap_or(1)))
}

/// Claims the member's slot in a slow-mode channel, atomically; `SLOWMODE` if it is not free.
async fn reserve_slot(state: &ChatState, access: &ChannelAccess, fid: &str) -> ChatResult<()> {
    let seconds = i64::from(access.channel.slowmode_seconds);
    if seconds == 0 || exempt_from_slowmode(access) {
        return Ok(());
    }
    let now = now_ms();
    let claimed: Option<i64> = sqlx::query_scalar(
        "INSERT INTO chat_slowmode_last (channel_id, fid, last_at) VALUES ($1, $2, $3) \
         ON CONFLICT (channel_id, fid) DO UPDATE SET last_at = EXCLUDED.last_at \
         WHERE chat_slowmode_last.last_at <= $3 - $4 RETURNING last_at",
    )
    .bind(&access.channel.id)
    .bind(fid)
    .bind(now)
    .bind(seconds * 1000)
    .fetch_optional(state.pool())
    .await?;
    if claimed.is_some() {
        return Ok(());
    }
    let wait = slowmode_wait(state, access, fid).await?.unwrap_or(1);
    Err(ChatError::slow_mode(wait))
}

// ---- host rules (§2.15a) ---------------------------------------------------------------------

const ACTIONS: [&str; 3] = ["block", "alert", "timeout"];

/// Validates a rule set and returns it normalised.
fn check_host_rules(raw: &Value) -> ChatResult<Value> {
    let bad = |why: &str| ChatError::validation("host_rules", why.to_owned());
    let obj = raw.as_object().ok_or_else(|| bad("must be an object"))?;
    let enabled = obj.get("enabled").and_then(Value::as_bool).unwrap_or(false);
    let number = |v: &Value, name: &str, lo: i64, hi: i64| -> ChatResult<i64> {
        v.get(name)
            .and_then(Value::as_i64)
            .filter(|n| (lo..=hi).contains(n))
            .ok_or_else(|| bad(&format!("{name} must be {lo} to {hi}")))
    };
    let mut out = json!({ "enabled": enabled });
    if let Some(m) = obj.get("mention_limit").filter(|v| !v.is_null()) {
        out["mention_limit"] = json!({ "max": number(m, "max", 1, 1000)? });
    }
    if let Some(r) = obj.get("rate").filter(|v| !v.is_null()) {
        out["rate"] = json!({
            "messages": number(r, "messages", 1, 100)?,
            "seconds": number(r, "seconds", 1, 3600)?,
        });
    }
    if let Some(a) = obj.get("attachments").filter(|v| !v.is_null()) {
        let mut v = json!({ "max_count": number(a, "max_count", 0, 10)? });
        if a.get("max_bytes").is_some_and(|b| !b.is_null()) {
            v["max_bytes"] = json!(number(a, "max_bytes", 0, i64::MAX)?);
        }
        out["attachments"] = v;
    }
    if let Some(n) = obj.get("new_member").filter(|v| !v.is_null()) {
        out["new_member"] = json!({
            "seconds": number(n, "seconds", 1, 2_592_000)?,
            "block_attachments": n["block_attachments"].as_bool().unwrap_or(false),
            "block_mention_everyone": n["block_mention_everyone"].as_bool().unwrap_or(false),
        });
    }
    let actions: Vec<&str> = match obj.get("actions") {
        None | Some(Value::Null) => vec!["block"],
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| x.as_str().filter(|s| ACTIONS.contains(s)))
            .collect::<Option<_>>()
            .ok_or_else(|| bad("actions must be block, alert or timeout"))?,
        Some(_) => return Err(bad("actions must be a list")),
    };
    out["actions"] = json!(actions);
    if actions.contains(&"timeout") {
        out["timeout_seconds"] = json!(number(raw, "timeout_seconds", 60, 2_419_200)?);
    }
    for list in ["exempt_roles", "exempt_channels"] {
        let items = obj
            .get(list)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if items.len() > 250 || items.iter().any(|i| !i.is_string()) {
            return Err(bad(&format!("{list} must be a list of ids")));
        }
        out[list] = Value::Array(items);
    }
    Ok(out)
}

async fn load_host_rules(state: &ChatState, community_id: &str) -> ChatResult<Value> {
    let rules: Option<sqlx::types::Json<Value>> =
        sqlx::query_scalar("SELECT rules FROM chat_automod_host WHERE community_id = $1")
            .bind(community_id)
            .fetch_optional(state.pool())
            .await?;
    Ok(rules.map_or_else(|| json!({ "enabled": false }), |r| r.0))
}

async fn get_host_rules(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ChatResult<Json<Value>> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    if !access.has(perms::MANAGE_COMMUNITY) {
        access.require(perms::MODERATE_REPORTS)?;
    }
    Ok(Json(
        json!({ "host_rules": load_host_rules(&state, &id).await? }),
    ))
}

#[derive(Deserialize)]
struct HostRulesBody {
    host_rules: Value,
    reason: Option<String>,
}

async fn put_host_rules(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    ChatJson(body): ChatJson<HostRulesBody>,
) -> ChatResult<Json<Value>> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    access.require(perms::MANAGE_COMMUNITY)?;
    let rules = check_host_rules(&body.host_rules)?;
    let reason = util::optional_text("reason", body.reason.as_deref(), audit::MAX_REASON)?;
    sqlx::query(
        "INSERT INTO chat_automod_host (community_id, rules, updated_at) VALUES ($1, $2, $3) \
         ON CONFLICT (community_id) DO UPDATE SET rules = EXCLUDED.rules, updated_at = EXCLUDED.updated_at",
    )
    .bind(&id)
    .bind(sqlx::types::Json(&rules))
    .bind(now_ms())
    .execute(state.pool())
    .await?;
    audit::record(
        &state,
        &id,
        Entry {
            actor: &caller.fid,
            action: "automod.update",
            target_type: "automod",
            changes: Some(json!({ "host_rules": true, "client_rules": false, "rules": rules })),
            reason: reason.as_deref(),
            ..Entry::default()
        },
    )
    .await?;
    Ok(Json(json!({ "host_rules": rules })))
}

/// Why a host rule refused or flagged a message.
struct Violation {
    rule: &'static str,
}

fn has_role(access: &access::CommunityAccess, ids: &[Value]) -> bool {
    ids.iter()
        .filter_map(Value::as_str)
        .any(|r| access.member.roles.iter().any(|m| m == r))
}

/// Whether the host rules do not apply to this member here.
fn exempt(rules: &Value, access: &ChannelAccess, community: &access::CommunityAccess) -> bool {
    let list = |name: &str| rules[name].as_array().cloned().unwrap_or_default();
    community.has(perms::MANAGE_MESSAGES)
        || community.has(perms::MANAGE_COMMUNITY)
        || access.has(perms::MANAGE_MESSAGES)
        || has_role(community, &list("exempt_roles"))
        || list("exempt_channels")
            .iter()
            .any(|c| c == &Value::from(access.channel.id.clone()))
}

/// How many attachments, of how many bytes, the message `mid` and its edits have.
async fn attached_to(state: &ChatState, mid: Option<&str>) -> ChatResult<(i64, i64)> {
    Ok(sqlx::query_as(
        "SELECT count(*), COALESCE(sum(size), 0)::bigint FROM chat_attachments \
         WHERE message_id = $1 OR message_id IN \
           (SELECT id FROM chat_messages WHERE kind = 'edit' AND target_id = $1)",
    )
    .bind(mid)
    .fetch_one(state.pool())
    .await?)
}

/// Whether the member is new enough for `rule` to keep them from attaching files.
fn too_new_to_attach(rule: &Value, community: &access::CommunityAccess) -> bool {
    let age = now_ms() - community.member.joined_at;
    rule["block_attachments"] == true && age < rule["seconds"].as_i64().unwrap_or(0) * 1000
}

#[derive(Deserialize)]
struct LimitsQuery {
    /// An own message that is being edited: what it has counts.
    message: Option<String>,
}

/// What the caller may still attach to a message here, so that a client can leave out what
/// would be refused, and what the auto-moderation would punish (spec §5.11.4). `null`: no limit.
async fn attachment_limits(
    State(state): State<ChatState>,
    caller: Caller,
    Path(cid): Path<String>,
    Query(q): Query<LimitsQuery>,
) -> ChatResult<Json<Value>> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    let mut allowed = access.has(perms::ATTACH_FILES)
        && !dm_requests::request_is_full(&state, &access.channel, &caller.fid).await?;
    let (mut max_count, mut max_bytes) = (None, None);
    if let Some(community) = &access.community {
        let rules = load_host_rules(&state, &community.community.id).await?;
        if rules["enabled"] == true && !exempt(&rules, &access, community) {
            let own: Option<String> = sqlx::query_scalar(
                "SELECT id FROM chat_messages WHERE id = $1 AND channel_id = $2 AND author = $3",
            )
            .bind(&q.message)
            .bind(&cid)
            .bind(&caller.fid)
            .fetch_optional(state.pool())
            .await?;
            let (count, bytes) = attached_to(&state, own.as_deref()).await?;
            let a = &rules["attachments"];
            max_count = a["max_count"].as_i64().map(|m| (m - count).max(0));
            max_bytes = a["max_bytes"].as_i64().map(|m| (m - bytes).max(0));
            allowed &= max_count != Some(0) && !too_new_to_attach(&rules["new_member"], community);
        }
    }
    Ok(Json(json!({
        "allowed": allowed, "max_count": max_count, "max_bytes": max_bytes,
    })))
}

/// Checks a new `message` envelope against the community's host rules (spec §2.15a). Blocks with
/// `AUTOMOD_BLOCKED`, and records and announces matches as the rules say.
pub(crate) async fn check_message(
    state: &ChatState,
    access: &ChannelAccess,
    caller: &Caller,
    req: &EnvelopeRequest,
    edited: Option<&str>,
) -> ChatResult<()> {
    let Some(community) = &access.community else {
        return Ok(());
    };
    let community_id = community.community.id.clone();
    let rules = load_host_rules(state, &community_id).await?;
    if rules["enabled"] != true {
        return Ok(());
    }
    if exempt(&rules, access, community) {
        return Ok(());
    }
    let Some(violation) =
        evaluate(state, &rules, community, caller, req, &community_id, edited).await?
    else {
        return Ok(());
    };
    let actions: Vec<&str> = rules["actions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let channel_id = access.channel.id.as_str();
    // Refused messages do not reach the send limit, so they have one of their own.
    if actions.contains(&"block") {
        state.limiter().check(
            &format!("automod-refused:{community_id}:{}", caller.fid),
            30,
            Duration::from_secs(60),
        )?;
    }
    // One alert for each member and rule in a minute: the moderators have heard.
    let alert = format!(
        "automod-alert:{community_id}:{}:{}",
        violation.rule, caller.fid
    );
    if actions.contains(&"alert")
        && (state.limiter())
            .check(&alert, 1, Duration::from_secs(60))
            .is_ok()
    {
        audit::record(
            state,
            &community_id,
            Entry {
                actor: audit::SYSTEM,
                action: "automod.trigger",
                target_type: "member",
                target_id: Some(&caller.fid),
                channel_id: Some(channel_id),
                changes: Some(json!({ "rule": violation.rule, "actions": actions })),
                ..Entry::default()
            },
        )
        .await?;
        let moderators = audit::members_with(state, &community_id, perms::MODERATE_REPORTS).await?;
        state
            .publish(
                &moderators,
                "automod.alert",
                json!({
                    "community_id": community_id, "channel_id": channel_id, "fid": caller.fid,
                    "rule": violation.rule, "actions": actions,
                }),
            )
            .await;
    }
    if actions.contains(&"timeout") {
        let seconds = rules["timeout_seconds"].as_i64().unwrap_or(600);
        let reason = format!("auto-moderation: {}", violation.rule);
        apply_timeout(
            state,
            &community_id,
            &caller.fid,
            Some(now_ms() + seconds * 1000),
            audit::SYSTEM,
            Some(&reason),
        )
        .await?;
    }
    if actions.contains(&"block") {
        return Err(ChatError::new(
            ChatCode::AutomodBlocked,
            "this message is not allowed by the community's auto-moderation",
        )
        .with("rule", violation.rule));
    }
    Ok(())
}

async fn evaluate(
    state: &ChatState,
    rules: &Value,
    community: &access::CommunityAccess,
    caller: &Caller,
    req: &EnvelopeRequest,
    community_id: &str,
    edited: Option<&str>,
) -> ChatResult<Option<Violation>> {
    let hints = req.mention_hints.clone().unwrap_or_default();
    // An edit notifies nobody and is no new message: only the attachment rules apply to it.
    if let Some(max) = rules["mention_limit"]["max"]
        .as_i64()
        .filter(|_| edited.is_none())
    {
        let count = hints.users.len() + hints.roles.len() + usize::from(hints.everyone);
        if i64::try_from(count).unwrap_or(i64::MAX) > max {
            return Ok(Some(Violation {
                rule: "mention_limit",
            }));
        }
    }
    if let Some(a) = rules.get("attachments").filter(|a| a.is_object()) {
        // Those the edited message and its earlier edits already have count too.
        let (old_count, old_bytes) = attached_to(state, edited).await?;
        let count = i64::try_from(req.attachment_ids.len()).unwrap_or(i64::MAX);
        let over_count = a["max_count"]
            .as_i64()
            .is_some_and(|m| count.saturating_add(old_count) > m);
        let over_bytes = match a["max_bytes"].as_i64() {
            Some(max) if count > 0 => {
                let total: i64 = sqlx::query_scalar(
                    "SELECT COALESCE(sum(size), 0)::bigint FROM chat_attachments WHERE id = ANY($1)",
                )
                .bind(&req.attachment_ids)
                .fetch_one(state.pool())
                .await?;
                total.saturating_add(old_bytes) > max
            }
            _ => false,
        };
        if over_count || over_bytes {
            return Ok(Some(Violation {
                rule: "attachments",
            }));
        }
    }
    if let Some(n) = rules.get("new_member").filter(|n| n.is_object()) {
        let age = now_ms() - community.member.joined_at;
        if (too_new_to_attach(n, community) && !req.attachment_ids.is_empty())
            || (age < n["seconds"].as_i64().unwrap_or(0) * 1000
                && n["block_mention_everyone"] == true
                && hints.everyone
                && edited.is_none())
        {
            return Ok(Some(Violation { rule: "new_member" }));
        }
    }
    if let (Some(messages), Some(seconds)) = (
        rules["rate"]["messages"].as_i64(),
        rules["rate"]["seconds"].as_i64(),
    ) && edited.is_none()
    {
        let recent: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM chat_messages m JOIN chat_channels c ON c.id = m.channel_id \
             WHERE c.community_id = $1 AND m.author = $2 AND m.kind = 'message' AND m.created_at > $3",
        )
        .bind(community_id)
        .bind(&caller.fid)
        .bind(now_ms() - seconds * 1000)
        .fetch_one(state.pool())
        .await?;
        if recent >= messages {
            return Ok(Some(Violation { rule: "rate" }));
        }
    }
    Ok(None)
}

/// All send-time checks for a new `message` envelope in a channel (spec §5.9.2 step 4a): timeout,
/// slow mode, host rules; `claim` then takes the member's slow-mode slot. Call `claim` last.
pub(crate) async fn check_send(
    state: &ChatState,
    access: &ChannelAccess,
    caller: &Caller,
    req: &EnvelopeRequest,
) -> ChatResult<()> {
    let Some(community) = &access.community else {
        return Ok(());
    };
    check_not_timed_out(state, &community.community.id, &caller.fid).await?;
    if let Some(wait) = slowmode_wait(state, access, &caller.fid).await? {
        return Err(ChatError::slow_mode(wait));
    }
    check_message(state, access, caller, req, None).await
}

/// Takes the member's slow-mode slot just before the envelope is stored.
pub(crate) async fn claim(
    state: &ChatState,
    access: &ChannelAccess,
    caller: &Caller,
) -> ChatResult<()> {
    if access.community.is_none() {
        return Ok(());
    }
    reserve_slot(state, access, &caller.fid).await
}

// ---- encrypted content rules (§2.15b) ---------------------------------------------------------

async fn rules_access(
    state: &ChatState,
    caller: &Caller,
    cid: &str,
    manage: bool,
) -> ChatResult<ChannelAccess> {
    let access = access::channel_access(state, &caller.fid, cid).await?;
    let Some(community) = &access.community else {
        return Err(ChatError::not_found());
    };
    if manage {
        community.require(perms::MANAGE_COMMUNITY)?;
    }
    Ok(access)
}

async fn client_rules_json(state: &ChatState, cid: &str) -> ChatResult<Value> {
    let row: Option<(sqlx::types::Json<Value>, i64)> =
        sqlx::query_as("SELECT envelope, updated_at FROM chat_automod_rules WHERE channel_id = $1")
            .bind(cid)
            .fetch_optional(state.pool())
            .await?;
    Ok(match row {
        Some((envelope, at)) => json!({ "envelope": envelope.0, "updated_at": at }),
        None => json!({ "envelope": null }),
    })
}

async fn get_client_rules(
    State(state): State<ChatState>,
    caller: Caller,
    Path(cid): Path<String>,
) -> ChatResult<Json<Value>> {
    rules_access(&state, &caller, &cid, false).await?;
    Ok(Json(client_rules_json(&state, &cid).await?))
}

async fn put_client_rules(
    State(state): State<ChatState>,
    caller: Caller,
    Path(cid): Path<String>,
    ChatJson(req): ChatJson<EnvelopeRequest>,
) -> ChatResult<Json<Value>> {
    let access = rules_access(&state, &caller, &cid, true).await?;
    // Checked like a message (§5.9.2 steps 1-3), then stored in place of the previous rules.
    super::envelope::validate(&req, &cid, "message")?;
    messages::check_envelope(&state, &caller, &access, &req, false).await?;
    if !req.attachment_ids.is_empty() {
        return Err(ChatError::validation("attachment_ids", "must be empty"));
    }
    let mut envelope =
        serde_json::to_value(&req).map_err(|_| ChatError::validation("envelope", "unreadable"))?;
    envelope["channel_id"] = json!(cid);
    let now = now_ms();
    sqlx::query(
        "INSERT INTO chat_automod_rules (channel_id, envelope, updated_by, updated_at) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (channel_id) DO UPDATE SET \
         envelope = EXCLUDED.envelope, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at",
    )
    .bind(&cid)
    .bind(sqlx::types::Json(&envelope))
    .bind(&caller.fid)
    .bind(now)
    .execute(state.pool())
    .await?;
    announce_rules(&state, &access, &caller, Some(&envelope)).await?;
    Ok(Json(json!({ "envelope": envelope, "updated_at": now })))
}

async fn delete_client_rules(
    State(state): State<ChatState>,
    caller: Caller,
    Path(cid): Path<String>,
) -> ChatResult<StatusCode> {
    let access = rules_access(&state, &caller, &cid, true).await?;
    sqlx::query("DELETE FROM chat_automod_rules WHERE channel_id = $1")
        .bind(&cid)
        .execute(state.pool())
        .await?;
    announce_rules(&state, &access, &caller, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn announce_rules(
    state: &ChatState,
    access: &ChannelAccess,
    caller: &Caller,
    envelope: Option<&Value>,
) -> ChatResult<()> {
    let viewers = access::channel_viewers(state, &access.channel).await?;
    state
        .publish(
            &viewers,
            "automod.rules_update",
            json!({ "channel_id": access.channel.id, "envelope": envelope }),
        )
        .await;
    // The log records that the rules changed, never what they say (it cannot know).
    audit::record(
        state,
        &access.channel.community_id.clone().unwrap_or_default(),
        Entry {
            actor: &caller.fid,
            action: "automod.update",
            target_type: "automod",
            channel_id: Some(&access.channel.id),
            changes: Some(json!({ "host_rules": false, "client_rules": true })),
            ..Entry::default()
        },
    )
    .await
}
