// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Webhooks and bot commands (spec §2.20, §5.19). A webhook post is plaintext to the host: it is
//! stored as a message row without envelope content and delivered as `kind: "webhook"`. Commands
//! are plaintext metadata a bot registers per community; invoking one is an ordinary encrypted
//! message that this host only relays.

use std::time::Duration;

use std::collections::BTreeSet;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::StatusCode,
    routing::{get, patch, post},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    access,
    audit::{self, Entry},
    auth::{Caller, ChatJson},
    envelope::{MESSAGE_COLS, MessageRow},
    error::{ChatCode, ChatError, ChatResult},
    ids::{now_ms, ulid},
    perms,
    state::ChatState,
    util,
};
use crate::auth::{hash_secret, random_string};

/// Webhooks per channel and per community (spec §7).
const MAX_PER_CHANNEL: i64 = 15;
const MAX_PER_COMMUNITY: i64 = 100;
/// Body of a webhook post (spec §7).
const POST_BODY_LIMIT: usize = 16 * 1024;
/// Longest webhook name, username and avatar URL.
const MAX_NAME: usize = 80;
const MAX_URL_BYTES: usize = 512;
/// Message text limit, as for encrypted messages (spec §7).
const MAX_CONTENT: usize = 4000;
/// Commands per bot and community, options per command (spec §7).
const MAX_COMMANDS: usize = 100;
const MAX_OPTIONS: usize = 10;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route(
            "/communities/{id}/webhooks",
            get(list_hooks).post(create_hook),
        )
        .route(
            "/communities/{id}/webhooks/{wid}",
            patch(update_hook).delete(delete_hook),
        )
        .route(
            "/webhooks/{wid}/{token}",
            post(execute).layer(DefaultBodyLimit::max(POST_BODY_LIMIT)),
        )
        .route(
            "/communities/{id}/commands",
            get(list_commands).put(put_commands),
        )
}

// ---- webhooks ---------------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct Hook {
    id: String,
    community_id: String,
    channel_id: String,
    name: String,
    avatar_url: Option<String>,
    created_by: String,
    created_at: i64,
}

const HOOK_COLS: &str = "id, community_id, channel_id, name, avatar_url, created_by, created_at";

impl Hook {
    fn json(&self) -> Value {
        json!({
            "id": self.id, "community_id": self.community_id, "channel_id": self.channel_id,
            "name": self.name, "avatar_url": self.avatar_url, "created_by": self.created_by,
            "created_at": self.created_at,
        })
    }
}

fn avatar(value: &str) -> ChatResult<String> {
    let url = value.trim();
    if !url.starts_with("https://")
        || url.len() > MAX_URL_BYTES
        || url.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ChatError::validation(
            "avatar_url",
            "must be an https URL of at most 512 bytes",
        ));
    }
    Ok(url.to_owned())
}

async fn fetch_hook(state: &ChatState, community_id: &str, wid: &str) -> ChatResult<Hook> {
    sqlx::query_as(&format!(
        "SELECT {HOOK_COLS} FROM chat_webhooks WHERE id = $1 AND community_id = $2"
    ))
    .bind(wid)
    .bind(community_id)
    .fetch_optional(state.pool())
    .await?
    .ok_or_else(ChatError::not_found)
}

/// The channels the caller can see: hooks of others are as unknown to them.
async fn visible_ids(
    state: &ChatState,
    access: &access::CommunityAccess,
) -> ChatResult<BTreeSet<String>> {
    Ok(util::visible_channels(state, access)
        .await?
        .into_iter()
        .map(|c| c.id)
        .collect())
}

/// The hook, if the caller can see its channel.
async fn visible_hook(
    state: &ChatState,
    access: &access::CommunityAccess,
    wid: &str,
) -> ChatResult<Hook> {
    let hook = fetch_hook(state, &access.community.id, wid).await?;
    if visible_ids(state, access).await?.contains(&hook.channel_id) {
        Ok(hook)
    } else {
        Err(ChatError::not_found())
    }
}

async fn list_hooks(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ChatResult<Json<Value>> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    access.require(perms::MANAGE_WEBHOOKS)?;
    let rows: Vec<Hook> = sqlx::query_as(&format!(
        "SELECT {HOOK_COLS} FROM chat_webhooks WHERE community_id = $1 ORDER BY id"
    ))
    .bind(&id)
    .fetch_all(state.pool())
    .await?;
    let visible = visible_ids(&state, &access).await?;
    let items: Vec<Value> = rows
        .iter()
        .filter(|h| visible.contains(&h.channel_id))
        .map(Hook::json)
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Deserialize)]
struct NewHook {
    channel_id: String,
    name: String,
    #[serde(default)]
    avatar_url: Option<String>,
}

/// Tells the managers who can see the hook's channel.
async fn announce(state: &ChatState, channel_id: &str, event: &str, data: Value) {
    let Ok(Some(channel)) = access::channel(state.pool(), channel_id).await else {
        return;
    };
    let Some(community_id) = &channel.community_id else {
        return;
    };
    let managers = audit::members_with(state, community_id, perms::MANAGE_WEBHOOKS).await;
    let viewers = access::channel_viewers(state, &channel).await;
    if let (Ok(mut managers), Ok(viewers)) = (managers, viewers) {
        managers.retain(|m| viewers.contains(m));
        state.publish(&managers, event, data).await;
    }
}

async fn create_hook(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    ChatJson(new): ChatJson<NewHook>,
) -> ChatResult<(StatusCode, Json<Value>)> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    access.require(perms::MANAGE_WEBHOOKS)?;
    let name = util::text("name", &new.name, 1, MAX_NAME)?;
    let avatar_url = new.avatar_url.as_deref().map(avatar).transpose()?;
    let visible = visible_ids(&state, &access).await?;
    let channel = access::channel(state.pool(), &new.channel_id)
        .await?
        .filter(|c| {
            visible.contains(&c.id)
                && c.community_id.as_deref() == Some(id.as_str())
                && matches!(c.kind.as_str(), "text" | "announcement")
        })
        .ok_or_else(|| {
            ChatError::validation("channel_id", "must be a text channel of this community")
        })?;
    let mut tx = state.pool().begin().await?;
    // One creation at a time per community, so the counts below hold.
    sqlx::query("SELECT id FROM chat_communities WHERE id = $1 FOR UPDATE")
        .bind(&id)
        .fetch_one(&mut *tx)
        .await?;
    let (in_channel, in_community): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE channel_id = $2), count(*) FROM chat_webhooks WHERE community_id = $1",
    )
    .bind(&id)
    .bind(&channel.id)
    .fetch_one(&mut *tx)
    .await?;
    if in_channel >= MAX_PER_CHANNEL || in_community >= MAX_PER_COMMUNITY {
        return Err(ChatError::limit("webhooks"));
    }
    let wid = ulid();
    let token = random_string(32);
    let at = now_ms();
    sqlx::query(
        "INSERT INTO chat_webhooks (id, community_id, channel_id, name, avatar_url, token_hash, \
         created_by, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(&wid)
    .bind(&id)
    .bind(&channel.id)
    .bind(&name)
    .bind(&avatar_url)
    .bind(hash_secret(&token))
    .bind(&caller.fid)
    .bind(at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let hook = fetch_hook(&state, &id, &wid).await?;
    announce(&state, &channel.id, "webhook.create", hook.json()).await;
    audit::record(
        &state,
        &id,
        Entry {
            actor: &caller.fid,
            action: "webhook.create",
            target_type: "webhook",
            target_id: Some(&wid),
            channel_id: Some(&channel.id),
            changes: Some(json!({ "name": name })),
            reason: None,
        },
    )
    .await?;
    let base = state.config().public_url.trim_end_matches('/');
    let mut body = hook.json();
    body["token"] = json!(token);
    body["url"] = json!(format!("{base}{}/webhooks/{wid}/{token}", super::BASE_PATH));
    Ok((StatusCode::CREATED, Json(body)))
}

#[derive(Deserialize)]
struct HookPatch {
    name: Option<String>,
    #[serde(default, deserialize_with = "util::double_option")]
    avatar_url: Option<Option<String>>,
}

async fn update_hook(
    State(state): State<ChatState>,
    caller: Caller,
    Path((id, wid)): Path<(String, String)>,
    ChatJson(patch): ChatJson<HookPatch>,
) -> ChatResult<Json<Value>> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    access.require(perms::MANAGE_WEBHOOKS)?;
    let old = visible_hook(&state, &access, &wid).await?;
    let name = match &patch.name {
        Some(n) => util::text("name", n, 1, MAX_NAME)?,
        None => old.name.clone(),
    };
    let avatar_url = match &patch.avatar_url {
        Some(Some(url)) => Some(avatar(url)?),
        Some(None) => None,
        None => old.avatar_url.clone(),
    };
    sqlx::query("UPDATE chat_webhooks SET name = $2, avatar_url = $3 WHERE id = $1")
        .bind(&wid)
        .bind(&name)
        .bind(&avatar_url)
        .execute(state.pool())
        .await?;
    let hook = fetch_hook(&state, &id, &wid).await?;
    announce(&state, &hook.channel_id, "webhook.update", hook.json()).await;
    Ok(Json(hook.json()))
}

async fn delete_hook(
    State(state): State<ChatState>,
    caller: Caller,
    Path((id, wid)): Path<(String, String)>,
) -> ChatResult<StatusCode> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    access.require(perms::MANAGE_WEBHOOKS)?;
    let hook = visible_hook(&state, &access, &wid).await?;
    sqlx::query("DELETE FROM chat_webhooks WHERE id = $1")
        .bind(&wid)
        .execute(state.pool())
        .await?;
    announce(
        &state,
        &hook.channel_id,
        "webhook.delete",
        json!({ "community_id": id, "id": wid }),
    )
    .await;
    audit::record(
        &state,
        &id,
        Entry {
            actor: &caller.fid,
            action: "webhook.delete",
            target_type: "webhook",
            target_id: Some(&wid),
            channel_id: Some(&hook.channel_id),
            changes: Some(json!({ "name": hook.name })),
            reason: None,
        },
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Post {
    content: String,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    avatar_url: Option<String>,
}

/// `POST /webhooks/{wid}/{token}`: the token is the credential, so no session is involved.
async fn execute(
    State(state): State<ChatState>,
    Path((wid, token)): Path<(String, String)>,
    ChatJson(post): ChatJson<Post>,
) -> ChatResult<(StatusCode, Json<Value>)> {
    let found: Option<(Hook, Vec<u8>)> = sqlx::query_as::<
        _,
        (
            String,
            String,
            String,
            String,
            Option<String>,
            String,
            i64,
            Vec<u8>,
        ),
    >(&format!(
        "SELECT {HOOK_COLS}, token_hash FROM chat_webhooks WHERE id = $1"
    ))
    .bind(&wid)
    .fetch_optional(state.pool())
    .await?
    .map(
        |(id, community_id, channel_id, name, avatar_url, created_by, created_at, hash)| {
            (
                Hook {
                    id,
                    community_id,
                    channel_id,
                    name,
                    avatar_url,
                    created_by,
                    created_at,
                },
                hash,
            )
        },
    );
    // The same answer for an unknown webhook and a wrong token.
    let Some((hook, hash)) = found.filter(|(_, hash)| *hash == hash_secret(&token)) else {
        return Err(ChatError::not_found());
    };
    let _ = hash;
    let content = util::text("content", &post.content, 1, MAX_CONTENT)?;
    let name = match post.username.as_deref() {
        Some(u) => util::text("username", u, 1, MAX_NAME)?,
        None => hook.name.clone(),
    };
    let avatar_url = match post.avatar_url.as_deref() {
        Some(url) => Some(avatar(url)?),
        None => hook.avatar_url.clone(),
    };
    // Accepted posts only count, so rejected ones do not lock the sender out.
    state
        .limiter()
        .check(&format!("webhook:{wid}"), 30, Duration::from_secs(60))?;
    state.limiter().check(
        &format!("webhook-channel:{}", hook.channel_id),
        5,
        Duration::from_secs(5),
    )?;
    let channel = access::channel(state.pool(), &hook.channel_id)
        .await?
        .ok_or_else(ChatError::not_found)?;
    let id = ulid();
    let now = now_ms();
    let author = format!("webhook:{wid}");
    let body = json!({ "name": name, "avatar_url": avatar_url, "content": content });
    let mut tx = state.pool().begin().await?;
    sqlx::query(
        "INSERT INTO chat_messages (id, channel_id, kind, author, session_id, cert_serial, \
         group_id, epoch, nonce, ciphertext, client_ref, client_ts, signature, created_at, \
         verification, webhook_id, webhook) \
         VALUES ($1, $2, 'message', $3, '', '0', '', 0, '', '', $4, $5, '', $5, 'unsigned', $6, $7)",
    )
    .bind(&id)
    .bind(&channel.id)
    .bind(&author)
    .bind(ulid())
    .bind(now)
    .bind(&wid)
    .bind(sqlx::types::Json(&body))
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE chat_channels SET last_message_id = $2 WHERE id = $1")
        .bind(&channel.id)
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let row: MessageRow = sqlx::query_as(&format!(
        "SELECT {MESSAGE_COLS} FROM chat_messages WHERE id = $1"
    ))
    .bind(&id)
    .fetch_one(state.pool())
    .await?;
    let viewers = access::channel_viewers(&state, &channel).await?;
    state.publish(&viewers, "message.create", row.json()).await;
    // Webhook mentions notify nobody (spec §2.20): a plain message push.
    state
        .push_message(&channel, &author, false, &viewers, &[])
        .await;
    Ok((StatusCode::CREATED, Json(row.json())))
}

// ---- commands ---------------------------------------------------------------------------------

#[derive(Deserialize)]
struct Commands {
    commands: Vec<Value>,
}

/// A command or option name: 1 to 32 characters of `a-z`, `0-9`, `_` and `-`.
fn command_name(field: &str, value: &Value) -> ChatResult<String> {
    let name = value
        .as_str()
        .filter(|n| {
            (1..=32).contains(&n.len())
                && n.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        })
        .ok_or_else(|| {
            ChatError::validation(field, "must be 1 to 32 characters of a-z, 0-9, _ and -")
        })?;
    Ok(name.to_owned())
}

fn describe(field: &str, value: &Value) -> ChatResult<String> {
    util::text(field, value.as_str().unwrap_or_default(), 1, 100)
}

/// Checks one command and returns it in its stored form (options and `required` filled in).
fn command(raw: &Value) -> ChatResult<Value> {
    let name = command_name("name", &raw["name"])?;
    let description = describe("description", &raw["description"])?;
    let raw_options = match &raw["options"] {
        Value::Null => &[][..],
        Value::Array(a) => a.as_slice(),
        _ => return Err(ChatError::validation("options", "must be a list")),
    };
    if raw_options.len() > MAX_OPTIONS {
        return Err(ChatError::validation("options", "at most 10 options"));
    }
    let mut options = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut optional_seen = false;
    for o in raw_options {
        let oname = command_name("options.name", &o["name"])?;
        if !seen.insert(oname.clone()) {
            return Err(ChatError::validation("options.name", "must be unique"));
        }
        let kind = o["type"]
            .as_str()
            .filter(|t| matches!(*t, "string" | "number" | "user" | "channel"))
            .ok_or_else(|| {
                ChatError::validation("options.type", "must be string, number, user or channel")
            })?;
        let required = o["required"].as_bool().unwrap_or(false);
        if required && optional_seen {
            return Err(ChatError::validation(
                "options.required",
                "required options come first",
            ));
        }
        optional_seen |= !required;
        options.push(json!({
            "name": oname, "description": describe("options.description", &o["description"])?,
            "type": kind, "required": required,
        }));
    }
    Ok(json!({ "name": name, "description": description, "options": options }))
}

async fn is_bot(state: &ChatState, caller: &Caller) -> ChatResult<bool> {
    let flagged: Option<bool> = sqlx::query_scalar("SELECT bot FROM chat_profiles WHERE fid = $1")
        .bind(&caller.fid)
        .fetch_optional(state.pool())
        .await?;
    if flagged == Some(true) {
        return Ok(true);
    }
    let Some((localpart, _)) = caller.fid.rsplit_once('@').filter(|_| caller.local) else {
        return Ok(false);
    };
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM bots WHERE localpart = $1 AND deleted_at IS NULL)",
    )
    .bind(localpart)
    .fetch_one(state.pool())
    .await?)
}

async fn put_commands(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    ChatJson(body): ChatJson<Commands>,
) -> ChatResult<Json<Value>> {
    access::community_access(&state, &caller.fid, &id).await?;
    if !is_bot(&state, &caller).await? {
        return Err(ChatError::new(
            ChatCode::MissingPermission,
            "only bots register commands",
        ));
    }
    if body.commands.len() > MAX_COMMANDS {
        return Err(ChatError::validation("commands", "at most 100 commands"));
    }
    let mut commands = Vec::new();
    let mut names = std::collections::BTreeSet::new();
    for raw in &body.commands {
        let c = command(raw)?;
        if !names.insert(c["name"].as_str().unwrap_or_default().to_owned()) {
            return Err(ChatError::validation(
                "name",
                "command names must be unique",
            ));
        }
        commands.push(c);
    }
    sqlx::query(
        "INSERT INTO chat_bot_commands (community_id, bot, commands, updated_at) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (community_id, bot) \
         DO UPDATE SET commands = $3, updated_at = $4",
    )
    .bind(&id)
    .bind(&caller.fid)
    .bind(sqlx::types::Json(&commands))
    .bind(now_ms())
    .execute(state.pool())
    .await?;
    let members = access::member_fids(&state, &id).await?;
    state
        .publish(
            &members,
            "commands.update",
            json!({ "community_id": id, "bot": caller.fid, "commands": commands }),
        )
        .await;
    Ok(Json(json!({ "commands": commands })))
}

async fn list_commands(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ChatResult<Json<Value>> {
    access::community_access(&state, &caller.fid, &id).await?;
    let rows: Vec<(String, sqlx::types::Json<Value>)> = sqlx::query_as(
        "SELECT c.bot, c.commands FROM chat_bot_commands c \
         JOIN chat_members m ON m.community_id = c.community_id AND m.fid = c.bot \
         WHERE c.community_id = $1 AND jsonb_array_length(c.commands) > 0 ORDER BY c.bot",
    )
    .bind(&id)
    .fetch_all(state.pool())
    .await?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|(bot, commands)| json!({ "bot": bot, "commands": commands.0 }))
        .collect();
    Ok(Json(json!({ "items": items })))
}
