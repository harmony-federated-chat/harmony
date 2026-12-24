// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Threads, forum posts and thread read state (spec §2.18, §5.17). A thread is a field of the
//! messages of its channel, so it shares the channel's MLS group; the host keeps its name,
//! owner, archive and lock state and the message it started from, never any content.

use std::time::Duration;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, put},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{FromRow, PgConnection};

use super::{
    access::{self, ChannelAccess},
    audit::{self, Entry},
    auth::{Caller, ChatJson},
    envelope::{EnvelopeRequest, validate},
    error::{ChatCode, ChatError, ChatResult},
    ids::{is_ulid, now_ms, ulid},
    messages::{self, Placement},
    moderation, perms,
    state::ChatState,
    util,
};

/// Unarchived threads per channel (spec §7).
pub const MAX_ACTIVE_THREADS: i64 = 1000;
/// Accepted `auto_archive_minutes` (spec §2.18.1).
const AUTO_ARCHIVE: [i32; 4] = [60, 1440, 4320, 10080];
const DEFAULT_AUTO_ARCHIVE: i32 = 1440;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/channels/{cid}/threads", get(list).post(create))
        .route("/threads/{tid}", get(show).patch(update).delete(remove))
        .route("/threads/{tid}/read", put(mark_read))
        .route("/threads/{tid}/read-positions", get(read_positions))
}

/// A thread to be created together with its first message (a forum post).
pub(crate) struct NewThread {
    pub id: String,
    pub name: String,
    pub owner: String,
    pub auto_archive_minutes: i32,
}

/// Stores a new thread inside the transaction that stores its first message.
pub(crate) async fn insert_new(
    tx: &mut PgConnection,
    channel_id: &str,
    new: &NewThread,
    now: i64,
) -> ChatResult<()> {
    sqlx::query(
        "INSERT INTO chat_threads (id, channel_id, name, owner, auto_archive_minutes, \
         last_activity_at, created_at) VALUES ($1, $2, $3, $4, $5, $6, $6)",
    )
    .bind(&new.id)
    .bind(channel_id)
    .bind(&new.name)
    .bind(&new.owner)
    .bind(new.auto_archive_minutes)
    .bind(now)
    .execute(tx)
    .await?;
    Ok(())
}

/// A thread with its derived fields, as the HTTP API and events serve it.
#[derive(Clone, Debug, FromRow)]
pub(crate) struct ThreadRow {
    pub id: String,
    pub channel_id: String,
    pub name: String,
    pub owner: String,
    pub origin_message_id: Option<String>,
    pub first_message_id: Option<String>,
    pub archived: bool,
    pub locked: bool,
    pub auto_archive_minutes: i32,
    pub last_activity_at: i64,
    pub created_at: i64,
    pub message_count: i64,
    pub last_message_id: Option<String>,
    pub last_read_id: Option<String>,
    pub mention_count: i64,
}

const SELECT: &str = "SELECT t.id, t.channel_id, t.name, t.owner, t.origin_message_id, \
    t.first_message_id, t.archived, t.locked, t.auto_archive_minutes, t.last_activity_at, \
    t.created_at, \
    t.message_count, \
    (SELECT max(m.id) FROM chat_messages m WHERE m.thread_id = t.id AND m.kind = 'message') \
        AS last_message_id, \
    r.last_read_id, \
    (SELECT count(*) FROM chat_messages m WHERE m.thread_id = t.id AND m.kind = 'message' \
        AND m.mentioned <> '{}' AND $1 = ANY(m.mentioned) AND (r.last_read_id IS NULL OR m.id > r.last_read_id)) \
        AS mention_count \
    FROM chat_threads t LEFT JOIN chat_thread_reads r ON r.thread_id = t.id AND r.fid = $1";

impl ThreadRow {
    /// Whether the thread counts as archived at `now`: set by a member or inactive too long.
    pub(crate) fn is_archived(&self, now: i64) -> bool {
        self.archived || self.last_activity_at + i64::from(self.auto_archive_minutes) * 60_000 < now
    }

    /// Spec §2.18.1. `with_read` adds the member's read state (HTTP only, never events).
    fn json(&self, community_id: Option<&str>, host: &str, with_read: bool) -> Value {
        let mut out = json!({
            "id": self.id, "channel_id": self.channel_id, "community_id": community_id,
            "host": host, "name": self.name, "owner": self.owner,
            "origin_message_id": self.origin_message_id,
            "first_message_id": self.first_message_id,
            "archived": self.is_archived(now_ms()), "locked": self.locked,
            "auto_archive_minutes": self.auto_archive_minutes,
            "last_activity_at": self.last_activity_at, "last_message_id": self.last_message_id,
            "message_count": self.message_count, "created_at": self.created_at,
        });
        if with_read {
            out["last_read_id"] = json!(self.last_read_id);
            out["mention_count"] = json!(self.mention_count);
        }
        out
    }
}

/// One thread of `channel_id`, for sending: `NOT_FOUND` if it is elsewhere.
pub(crate) async fn load_in(
    state: &ChatState,
    channel_id: &str,
    thread_id: &str,
) -> ChatResult<ThreadRow> {
    let row: Option<ThreadRow> =
        sqlx::query_as(&format!("{SELECT} WHERE t.id = $2 AND t.channel_id = $3"))
            .bind("")
            .bind(thread_id)
            .bind(channel_id)
            .fetch_optional(state.pool())
            .await?;
    row.ok_or_else(ChatError::not_found)
}

async fn load_for(state: &ChatState, fid: &str, thread_id: &str) -> ChatResult<ThreadRow> {
    let row: Option<ThreadRow> = sqlx::query_as(&format!("{SELECT} WHERE t.id = $2"))
        .bind(fid)
        .bind(thread_id)
        .fetch_optional(state.pool())
        .await?;
    row.ok_or_else(ChatError::not_found)
}

/// The thread with the access of the member who may see its channel.
async fn open(
    state: &ChatState,
    caller: &Caller,
    tid: &str,
) -> ChatResult<(ThreadRow, ChannelAccess)> {
    let thread = load_for(state, &caller.fid, tid).await?;
    let access = access::channel_access(state, &caller.fid, &thread.channel_id).await?;
    Ok((thread, access))
}

/// Sends `thread.update` to the channel's viewers.
pub(crate) async fn publish_update(
    state: &ChatState,
    access: &ChannelAccess,
    tid: &str,
) -> ChatResult<()> {
    let thread = load_in(state, &access.channel.id, tid).await?;
    let viewers = access::channel_viewers(state, &access.channel).await?;
    state
        .publish(
            &viewers,
            "thread.update",
            thread.json(access.channel.community_id.as_deref(), state.host(), false),
        )
        .await;
    Ok(())
}

fn community_only(access: &ChannelAccess) -> ChatResult<()> {
    if access.community.is_none() {
        return Err(ChatError::validation(
            "channel",
            "threads are not available in DMs",
        ));
    }
    Ok(())
}

fn auto_archive(value: Option<&Value>) -> ChatResult<i32> {
    let Some(v) = value.filter(|v| !v.is_null()) else {
        return Ok(DEFAULT_AUTO_ARCHIVE);
    };
    v.as_i64()
        .and_then(|n| i32::try_from(n).ok())
        .filter(|n| AUTO_ARCHIVE.contains(n))
        .ok_or_else(|| {
            ChatError::validation("auto_archive_minutes", "must be 60, 1440, 4320 or 10080")
        })
}

#[derive(Deserialize, Default)]
struct ListQuery {
    archived: Option<bool>,
    limit: Option<i64>,
    before: Option<i64>,
}

async fn list(
    State(state): State<ChatState>,
    caller: Caller,
    Path(cid): Path<String>,
    Query(q): Query<ListQuery>,
) -> ChatResult<Json<Value>> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    community_only(&access)?;
    let limit = util::Page {
        limit: q.limit,
        after: None,
    }
    .limit(50, 100)?;
    let now = now_ms();
    // Effective archived state: the flag, or inactive for longer than the window.
    let archived =
        "(t.archived OR t.last_activity_at + t.auto_archive_minutes::bigint * 60000 < $4)";
    let filter = match q.archived {
        Some(true) => format!("AND {archived}"),
        Some(false) => format!("AND NOT {archived}"),
        None => "AND ($4 = $4)".to_owned(),
    };
    let rows: Vec<ThreadRow> = sqlx::query_as(&format!(
        "{SELECT} WHERE t.channel_id = $2 AND t.last_activity_at < $3 {filter} \
         ORDER BY t.last_activity_at DESC, t.id DESC LIMIT $5"
    ))
    .bind(&caller.fid)
    .bind(&cid)
    .bind(q.before.unwrap_or(i64::MAX))
    .bind(now)
    .bind(limit)
    .fetch_all(state.pool())
    .await?;
    let community = access.channel.community_id.as_deref();
    Ok(Json(json!({
        "items": rows.iter().map(|t| t.json(community, state.host(), true)).collect::<Vec<_>>(),
    })))
}

async fn show(
    State(state): State<ChatState>,
    caller: Caller,
    Path(tid): Path<String>,
) -> ChatResult<Json<Value>> {
    let (thread, access) = open(&state, &caller, &tid).await?;
    Ok(Json(thread.json(
        access.channel.community_id.as_deref(),
        state.host(),
        true,
    )))
}

/// Starts a thread from a message, or a forum post with its first message (spec §2.18.3).
async fn create(
    State(state): State<ChatState>,
    caller: Caller,
    Path(cid): Path<String>,
    ChatJson(body): ChatJson<Value>,
) -> ChatResult<(StatusCode, Json<Value>)> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    community_only(&access)?;
    if !matches!(
        access.channel.kind.as_str(),
        "text" | "announcement" | "forum"
    ) {
        return Err(ChatError::validation(
            "channel",
            "this channel cannot have threads",
        ));
    }
    access.require(perms::CREATE_THREADS)?;
    // The same post again, after a lost answer (§2.9.1).
    if access.channel.kind == "forum"
        && let Ok(req) = serde_json::from_value::<EnvelopeRequest>(body.clone())
        && req.author == caller.fid
        && let Some(row) = messages::existing(&state, &cid, &req).await?
        && let Some(tid) = &row.thread_id
    {
        let thread = load_for(&state, &caller.fid, tid).await?;
        // The name may be that of a reply, which made no post.
        if thread.first_message_id.as_ref() == Some(&row.id) {
            let community = access.channel.community_id.as_deref();
            return Ok((
                StatusCode::OK,
                Json(json!({
                    "thread": thread.json(community, state.host(), true),
                    "message": row.json(),
                })),
            ));
        }
    }
    // The name of a thread is text everybody sees (§2.14).
    if let Some(community) = &access.community {
        moderation::check_not_timed_out(&state, &community.community.id, &caller.fid).await?;
    }
    let name = util::text("name", body["name"].as_str().unwrap_or_default(), 1, 100)?;
    let auto_archive_minutes = auto_archive(body.get("auto_archive_minutes"))?;
    let active: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat_threads WHERE channel_id = $1 AND NOT archived \
         AND last_activity_at + auto_archive_minutes::bigint * 60000 >= $2",
    )
    .bind(&cid)
    .bind(now_ms())
    .fetch_one(state.pool())
    .await?;
    if active >= MAX_ACTIVE_THREADS {
        return Err(ChatError::limit("threads per channel"));
    }
    state.limiter().check(
        &format!("thread:{}:{cid}", caller.fid),
        5,
        Duration::from_secs(60),
    )?;
    let new = NewThread {
        id: ulid(),
        name,
        owner: caller.fid.clone(),
        auto_archive_minutes,
    };
    let viewers = access::channel_viewers(&state, &access.channel).await?;
    let community = access.channel.community_id.clone();

    if access.channel.kind == "forum" {
        if body.get("message_id").is_some_and(|v| !v.is_null()) {
            return Err(ChatError::validation(
                "message_id",
                "a forum post starts from its own first message",
            ));
        }
        let req: EnvelopeRequest = serde_json::from_value(body).map_err(|_| {
            ChatError::validation(
                "envelope",
                "a forum post needs its first message as an envelope",
            )
        })?;
        validate(&req, &cid, "message")?;
        let sent =
            messages::submit(&state, &caller, &access, &req, &Placement::NewThread(&new)).await?;
        let thread = load_for(&state, &caller.fid, &new.id).await?;
        let event = thread.json(community.as_deref(), state.host(), false);
        state.publish(&viewers, "thread.create", event).await;
        sent.publish(&state, &access).await;
        return Ok((
            StatusCode::CREATED,
            Json(json!({
                "thread": thread.json(community.as_deref(), state.host(), true),
                "message": sent.row.json(),
            })),
        ));
    }

    let mid = body["message_id"]
        .as_str()
        .filter(|m| is_ulid(m))
        .ok_or_else(|| ChatError::validation("message_id", "the message to start from"))?;
    let message = messages::fetch_one(&state, &cid, mid, access.history_floor()).await?;
    if message.thread_id.is_some() {
        return Err(ChatError::validation(
            "message_id",
            "a message in a thread cannot start another",
        ));
    }
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM chat_threads WHERE origin_message_id = $1)",
    )
    .bind(mid)
    .fetch_one(state.pool())
    .await?;
    if taken {
        return Err(ChatError::new(
            ChatCode::AlreadyExists,
            "the message has a thread already",
        ));
    }
    let now = now_ms();
    let mut tx = state.pool().begin().await?;
    insert_new(&mut tx, &cid, &new, now).await?;
    sqlx::query("UPDATE chat_threads SET origin_message_id = $2 WHERE id = $1")
        .bind(&new.id)
        .bind(mid)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let thread = load_for(&state, &caller.fid, &new.id).await?;
    state
        .publish(
            &viewers,
            "thread.create",
            thread.json(community.as_deref(), state.host(), false),
        )
        .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "thread": thread.json(community.as_deref(), state.host(), true),
            "message": Value::Null,
        })),
    ))
}

#[derive(Deserialize)]
struct PatchBody {
    name: Option<String>,
    archived: Option<bool>,
    locked: Option<bool>,
    auto_archive_minutes: Option<i64>,
}

async fn update(
    State(state): State<ChatState>,
    caller: Caller,
    Path(tid): Path<String>,
    ChatJson(body): ChatJson<PatchBody>,
) -> ChatResult<Json<Value>> {
    let (thread, access) = open(&state, &caller, &tid).await?;
    let manage = access.has(perms::MANAGE_THREADS);
    // A locked thread is only in the hands of moderators.
    if !manage && (thread.owner != caller.fid || thread.locked || body.locked.is_some()) {
        return Err(ChatError::missing_permission(perms::name(
            perms::MANAGE_THREADS,
        )));
    }
    let name = body
        .name
        .as_deref()
        .map(|n| util::text("name", n, 1, 100))
        .transpose()?
        .unwrap_or_else(|| thread.name.clone());
    if name != thread.name {
        if let Some(community_id) = &access.channel.community_id {
            moderation::check_not_timed_out(&state, community_id, &caller.fid).await?;
        }
        state.limiter().check(
            &format!("thread-rename:{}", caller.fid),
            5,
            Duration::from_secs(60),
        )?;
    }
    let minutes = match body.auto_archive_minutes {
        Some(n) => auto_archive(Some(&json!(n)))?,
        None => thread.auto_archive_minutes,
    };
    let locked = body.locked.unwrap_or(thread.locked);
    let was_archived = thread.is_archived(now_ms());
    let flag = body.archived.unwrap_or(thread.archived);
    // Unarchiving a thread that only ran out of time restarts its window.
    let activity = if body.archived == Some(false) && was_archived {
        now_ms()
    } else {
        thread.last_activity_at
    };
    sqlx::query(
        "UPDATE chat_threads SET name = $2, archived = $3, locked = $4, auto_archive_minutes = $5, \
         last_activity_at = $6 WHERE id = $1",
    )
    .bind(&tid)
    .bind(&name)
    .bind(flag)
    .bind(locked)
    .bind(minutes)
    .bind(activity)
    .execute(state.pool())
    .await?;
    if let (true, Some(community_id)) = (locked != thread.locked, &access.channel.community_id) {
        audit::record(
            &state,
            community_id,
            Entry {
                actor: &caller.fid,
                action: if locked {
                    "thread.lock"
                } else {
                    "thread.unlock"
                },
                target_type: "thread",
                target_id: Some(&tid),
                channel_id: Some(&thread.channel_id),
                changes: Some(json!({ "name": name })),
                reason: None,
            },
        )
        .await?;
    }
    publish_update(&state, &access, &tid).await?;
    Ok(Json(load_for(&state, &caller.fid, &tid).await?.json(
        access.channel.community_id.as_deref(),
        state.host(),
        true,
    )))
}

async fn remove(
    State(state): State<ChatState>,
    caller: Caller,
    Path(tid): Path<String>,
) -> ChatResult<StatusCode> {
    let (thread, access) = open(&state, &caller, &tid).await?;
    if thread.owner != caller.fid {
        access.require(perms::MANAGE_THREADS)?;
    }
    super::attachments::remove_files_where(
        &state,
        "message_id IN (SELECT id FROM chat_messages WHERE thread_id = $1 \
         OR target_id IN (SELECT id FROM chat_messages WHERE thread_id = $1))",
        &tid,
    )
    .await?;
    // Edits and reactions follow their target, not a thread of their own.
    sqlx::query(
        "DELETE FROM chat_messages WHERE thread_id = $1 \
         OR target_id IN (SELECT id FROM chat_messages WHERE thread_id = $1)",
    )
    .bind(&tid)
    .execute(state.pool())
    .await?;
    sqlx::query("DELETE FROM chat_threads WHERE id = $1")
        .bind(&tid)
        .execute(state.pool())
        .await?;
    let viewers = access::channel_viewers(&state, &access.channel).await?;
    state
        .publish(
            &viewers,
            "thread.delete",
            json!({
                "id": tid, "channel_id": thread.channel_id,
                "community_id": access.channel.community_id,
            }),
        )
        .await;
    if let Some(community_id) = &access.channel.community_id {
        audit::record(
            &state,
            community_id,
            Entry {
                actor: &caller.fid,
                action: "thread.delete",
                target_type: "thread",
                target_id: Some(&tid),
                channel_id: Some(&thread.channel_id),
                changes: Some(json!({ "name": thread.name })),
                reason: None,
            },
        )
        .await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct MarkBody {
    message_id: String,
}

async fn mark_read(
    State(state): State<ChatState>,
    caller: Caller,
    Path(tid): Path<String>,
    ChatJson(body): ChatJson<MarkBody>,
) -> ChatResult<Json<Value>> {
    let (thread, access) = open(&state, &caller, &tid).await?;
    if !is_ulid(&body.message_id) {
        return Err(ChatError::validation("message_id", "not a message id"));
    }
    sqlx::query(
        "INSERT INTO chat_thread_reads (thread_id, fid, last_read_id) VALUES ($1, $2, $3) \
         ON CONFLICT (thread_id, fid) DO UPDATE SET \
         last_read_id = GREATEST(chat_thread_reads.last_read_id, EXCLUDED.last_read_id)",
    )
    .bind(&tid)
    .bind(&caller.fid)
    .bind(&body.message_id)
    .execute(state.pool())
    .await?;
    let now = load_for(&state, &caller.fid, &tid).await?;
    let value = json!({
        "thread_id": tid, "channel_id": thread.channel_id,
        "last_read_id": now.last_read_id, "mention_count": now.mention_count,
    });
    state
        .publish(
            std::slice::from_ref(&caller.fid),
            "thread.read_state.update",
            value.clone(),
        )
        .await;
    if let Some(last) = &now.last_read_id {
        state
            .publish_thread_read(&access.channel, &tid, &caller.fid, Some(last))
            .await?;
    }
    Ok(Json(value))
}

/// `GET /threads/{tid}/read-positions`: the shared positions of the members who share receipts
/// (§2.10.1), newest first.
async fn read_positions(
    State(state): State<ChatState>,
    caller: Caller,
    Path(tid): Path<String>,
) -> ChatResult<Json<Value>> {
    let (thread, access) = open(&state, &caller, &tid).await?;
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT r.fid, r.last_read_id FROM chat_thread_reads r \
         LEFT JOIN chat_receipt_prefs o ON o.fid = r.fid AND o.channel_id = $2 \
         LEFT JOIN chat_receipt_prefs g ON g.fid = r.fid AND g.channel_id = '' \
         WHERE r.thread_id = $1 AND r.last_read_id IS NOT NULL AND COALESCE(o.send, g.send, true) \
           AND EXISTS (SELECT 1 FROM chat_members m WHERE m.community_id = $3 AND m.fid = r.fid) \
         ORDER BY r.last_read_id DESC, r.fid LIMIT 200",
    )
    .bind(&tid)
    .bind(&thread.channel_id)
    .bind(&access.channel.community_id)
    .fetch_all(state.pool())
    .await?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|(fid, last)| json!({ "fid": fid, "last_read_id": last }))
        .collect();
    Ok(Json(json!({ "items": items })))
}
