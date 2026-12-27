// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Messages, edits, reactions and deletion (spec §5.9). The host stores and relays envelopes;
//! it checks permissions, the MLS epoch and the outer signature, never the content.

use std::collections::BTreeMap;
use std::time::Duration;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::StatusCode,
    routing::{delete, get, post, put},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    access::{self, ChannelAccess},
    audit,
    auth::{Caller, ChatJson},
    dm_requests,
    envelope::{
        EnvelopeRequest, MESSAGE_COLS, MentionHints, MessageRow, Verified, validate, verify_outer,
    },
    error::{ChatCode, ChatError, ChatResult},
    ids::{now_ms, ulid},
    moderation, perms, scope,
    state::ChatState,
    threads,
    util::Page,
};

/// Envelope request body limit (spec §7).
const ENVELOPE_BODY_LIMIT: usize = 128 * 1024;
/// Distinct reaction tags per message (spec §7).
pub const MAX_REACTION_TAGS: i64 = 20;
/// The reaction envelopes a message is served with for each tag.
const MAX_SAMPLES: usize = 10;

/// The most edits kept of one message.
const MAX_EDITS: i64 = 100;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route(
            "/channels/{cid}/messages",
            get(list)
                .post(send)
                .layer(DefaultBodyLimit::max(ENVELOPE_BODY_LIMIT)),
        )
        .route("/channels/{cid}/messages/{mid}", get(show).delete(remove))
        .route(
            "/channels/{cid}/messages/{mid}/edits",
            post(edit)
                .layer(DefaultBodyLimit::max(ENVELOPE_BODY_LIMIT))
                .get(edits),
        )
        .route(
            "/channels/{cid}/messages/{mid}/reactions",
            put(react).layer(DefaultBodyLimit::max(ENVELOPE_BODY_LIMIT)),
        )
        .route(
            "/channels/{cid}/messages/{mid}/reactions/{tag}",
            get(reactors),
        )
        .route(
            "/channels/{cid}/messages/{mid}/reactions/{tag}/@me",
            delete(unreact_me),
        )
        .route(
            "/channels/{cid}/messages/{mid}/reactions/{tag}/{fid}",
            delete(unreact_other),
        )
        .route("/channels/{cid}/key-epochs", get(key_epochs))
}

pub(crate) async fn fetch_one(
    state: &ChatState,
    cid: &str,
    mid: &str,
    floor: i64,
) -> ChatResult<MessageRow> {
    sqlx::query_as(&format!(
        "SELECT {MESSAGE_COLS} FROM chat_messages WHERE id = $1 AND channel_id = $2 \
         AND kind = 'message' AND created_at >= $3"
    ))
    .bind(mid)
    .bind(cid)
    .bind(floor)
    .fetch_optional(state.pool())
    .await?
    .ok_or_else(ChatError::not_found)
}

/// Adds `latest_edit` and `reactions` (spec §2.9.1) to messages.
pub(crate) async fn decorate(
    state: &ChatState,
    rows: &[MessageRow],
    me: &str,
) -> ChatResult<Vec<Value>> {
    let ids: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
    let edits: Vec<MessageRow> = sqlx::query_as(&format!(
        "SELECT DISTINCT ON (target_id) {MESSAGE_COLS} FROM chat_messages \
         WHERE kind = 'edit' AND target_id = ANY($1) ORDER BY target_id, id DESC"
    ))
    .bind(&ids)
    .fetch_all(state.pool())
    .await?;
    let summaries: Vec<(String, String, i64, bool)> = sqlx::query_as(
        "SELECT target_id, reaction_tag, count(*), bool_or(author = $2) \
         FROM chat_messages WHERE kind = 'reaction' AND target_id = ANY($1) \
         GROUP BY target_id, reaction_tag ORDER BY min(id)",
    )
    .bind(&ids)
    .bind(me)
    .fetch_all(state.pool())
    .await?;
    // Clients try the next sample if a picture cannot be opened: the oldest reaction for each
    // one, `MAX_SAMPLES` for a tag (spec §5.9.1).
    let pictured: Vec<MessageRow> = sqlx::query_as(&format!(
        "SELECT DISTINCT ON (target_id, reaction_tag, attachment_ids) {MESSAGE_COLS} \
         FROM chat_messages WHERE kind = 'reaction' AND target_id = ANY($1) \
         ORDER BY target_id, reaction_tag, attachment_ids, id"
    ))
    .bind(&ids)
    .fetch_all(state.pool())
    .await?;
    let mut samples: BTreeMap<(&str, &str), Vec<&MessageRow>> = BTreeMap::new();
    for row in &pictured {
        if let (Some(target), Some(tag)) = (&row.target_id, &row.reaction_tag) {
            samples.entry((target, tag)).or_default().push(row);
        }
    }
    for list in samples.values_mut() {
        list.sort_by(|a, b| a.id.cmp(&b.id));
        list.truncate(MAX_SAMPLES);
    }
    let mut reactions: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    for (target, tag, count, mine) in &summaries {
        let list: Vec<Value> = (samples.get(&(target.as_str(), tag.as_str())).into_iter())
            .flatten()
            .map(|s| s.json())
            .collect();
        reactions.entry(target.as_str()).or_default().push(json!({
            "tag": tag, "count": count, "me": mine,
            "sample": list.first(), "samples": list,
        }));
    }
    Ok(rows
        .iter()
        .map(|row| {
            let mut json = row.json();
            json["latest_edit"] = edits
                .iter()
                .find(|e| e.target_id.as_deref() == Some(&row.id))
                .map_or(Value::Null, MessageRow::json);
            json["reactions"] = Value::Array(reactions.remove(row.id.as_str()).unwrap_or_default());
            json
        })
        .collect())
}

#[derive(Deserialize, Default)]
struct ListQuery {
    before: Option<String>,
    after: Option<String>,
    around: Option<String>,
    limit: Option<i64>,
    /// Lists the messages of this thread (spec §5.17.2) instead of those outside any thread.
    thread_id: Option<String>,
}

async fn list(
    State(state): State<ChatState>,
    caller: Caller,
    Path(cid): Path<String>,
    Query(q): Query<ListQuery>,
) -> ChatResult<Json<Value>> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    let limit = Page {
        limit: q.limit,
        after: None,
    }
    .limit(50, 100)?;
    if [&q.before, &q.after, &q.around]
        .iter()
        .filter(|o| o.is_some())
        .count()
        > 1
    {
        return Err(ChatError::validation(
            "before",
            "use only one of before, after, around",
        ));
    }
    let floor = access.history_floor();
    let pool = state.pool();
    let in_thread = thread_filter(&state, &cid, q.thread_id.as_deref()).await?;
    let select = format!(
        "SELECT {MESSAGE_COLS} FROM chat_messages WHERE channel_id = $1 AND kind = 'message' AND created_at >= $2 AND {in_thread}"
    );
    let mut rows: Vec<MessageRow> = if let Some(before) = &q.before {
        let mut r: Vec<MessageRow> =
            sqlx::query_as(&format!("{select} AND id < $3 ORDER BY id DESC LIMIT $4"))
                .bind(&cid)
                .bind(floor)
                .bind(before)
                .bind(limit)
                .fetch_all(pool)
                .await?;
        r.reverse();
        r
    } else if let Some(after) = &q.after {
        sqlx::query_as(&format!("{select} AND id > $3 ORDER BY id LIMIT $4"))
            .bind(&cid)
            .bind(floor)
            .bind(after)
            .bind(limit)
            .fetch_all(pool)
            .await?
    } else if let Some(around) = &q.around {
        let half = limit / 2;
        let mut r: Vec<MessageRow> =
            sqlx::query_as(&format!("{select} AND id < $3 ORDER BY id DESC LIMIT $4"))
                .bind(&cid)
                .bind(floor)
                .bind(around)
                .bind(half)
                .fetch_all(pool)
                .await?;
        r.reverse();
        let rest: Vec<MessageRow> =
            sqlx::query_as(&format!("{select} AND id >= $3 ORDER BY id LIMIT $4"))
                .bind(&cid)
                .bind(floor)
                .bind(around)
                .bind(limit - half)
                .fetch_all(pool)
                .await?;
        r.extend(rest);
        r
    } else {
        let mut r: Vec<MessageRow> = sqlx::query_as(&format!("{select} ORDER BY id DESC LIMIT $3"))
            .bind(&cid)
            .bind(floor)
            .bind(limit)
            .fetch_all(pool)
            .await?;
        r.reverse();
        r
    };
    rows.sort_by(|a, b| a.id.cmp(&b.id));
    let exists = |op: &'static str, id: Option<String>| {
        let state = state.clone();
        let cid = cid.clone();
        let in_thread = in_thread.clone();
        async move {
            let Some(id) = id else {
                return Ok::<bool, ChatError>(false);
            };
            Ok(sqlx::query_scalar(&format!(
                "SELECT EXISTS (SELECT 1 FROM chat_messages WHERE channel_id = $1 AND kind = 'message' \
                 AND created_at >= $2 AND {in_thread} AND id {op} $3)"
            ))
            .bind(cid)
            .bind(floor)
            .bind(id)
            .fetch_one(state.pool())
            .await?)
        }
    };
    let has_more_before = exists("<", rows.first().map(|r| r.id.clone())).await?;
    let has_more_after = exists(">", rows.last().map(|r| r.id.clone())).await?;
    Ok(Json(json!({
        "items": decorate(&state, &rows, &caller.fid).await?,
        "has_more_before": has_more_before,
        "has_more_after": has_more_after,
    })))
}

/// The SQL condition that selects a thread's messages, or those outside threads. The id is
/// checked to be a ULID of a thread of the channel, so it is safe to put into the statement.
async fn thread_filter(
    state: &ChatState,
    cid: &str,
    thread_id: Option<&str>,
) -> ChatResult<String> {
    let Some(tid) = thread_id else {
        return Ok("thread_id IS NULL".to_owned());
    };
    let found: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM chat_threads WHERE id = $1 AND channel_id = $2)",
    )
    .bind(tid)
    .bind(cid)
    .fetch_one(state.pool())
    .await?;
    if !found || !super::ids::is_ulid(tid) {
        return Err(ChatError::not_found());
    }
    Ok(format!("thread_id = '{tid}'"))
}

async fn show(
    State(state): State<ChatState>,
    caller: Caller,
    Path((cid, mid)): Path<(String, String)>,
) -> ChatResult<Json<Value>> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    let row = fetch_one(&state, &cid, &mid, access.history_floor()).await?;
    let mut items = decorate(&state, &[row], &caller.fid).await?;
    Ok(Json(items.remove(0)))
}

async fn edits(
    State(state): State<ChatState>,
    caller: Caller,
    Path((cid, mid)): Path<(String, String)>,
    Query(page): Query<Page>,
) -> ChatResult<Json<Value>> {
    // Without a query, everything a message keeps.
    let limit = page.limit(MAX_EDITS, MAX_EDITS)?;
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    fetch_one(&state, &cid, &mid, access.history_floor()).await?;
    let mut rows: Vec<MessageRow> = sqlx::query_as(&format!(
        "SELECT {MESSAGE_COLS} FROM chat_messages WHERE kind = 'edit' AND target_id = $1 \
         AND ($2::text IS NULL OR id > $2) ORDER BY id LIMIT $3"
    ))
    .bind(&mid)
    .bind(&page.after)
    .bind(limit + 1)
    .fetch_all(state.pool())
    .await?;
    let kept = usize::try_from(limit).unwrap_or(usize::MAX);
    let more = rows.len() > kept;
    rows.truncate(kept);
    let next = rows.last().filter(|_| more).map(|r| r.id.clone());
    Ok(Json(json!({
        "items": rows.iter().map(MessageRow::json).collect::<Vec<_>>(),
        "next": next,
    })))
}

/// Keeps the first edit of a message and the latest ones, [`MAX_EDITS`] in all. What a dropped
/// edit attached stays with the message.
async fn cut_edits(state: &ChatState, mid: &str) -> ChatResult<()> {
    let mut tx = state.pool().begin().await?;
    // The message is not deleted while files move to it.
    lock_message(&mut tx, mid).await?;
    sqlx::query(
        "WITH gone AS ( \
             SELECT id FROM ( \
                 SELECT id, row_number() OVER (ORDER BY id) AS oldest, \
                        row_number() OVER (ORDER BY id DESC) AS newest \
                 FROM chat_messages WHERE kind = 'edit' AND target_id = $1 \
             ) e WHERE oldest > 1 AND newest >= $2 \
         ), moved AS ( \
             UPDATE chat_attachments SET message_id = $1 WHERE message_id IN (SELECT id FROM gone) \
         ) \
         DELETE FROM chat_messages WHERE id IN (SELECT id FROM gone)",
    )
    .bind(mid)
    .bind(MAX_EDITS)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Spec §5.9.2 steps 2 and 3: group, epoch, roster and the outer signature.
pub(crate) async fn check_envelope(
    state: &ChatState,
    caller: &Caller,
    access: &ChannelAccess,
    req: &EnvelopeRequest,
    allow_degraded: bool,
) -> ChatResult<Verified> {
    let channel = &access.channel;
    if !channel.is_text() {
        return Err(ChatError::validation(
            "channel",
            "this channel holds no messages",
        ));
    }
    if req.author != caller.fid || req.session_id != caller.session {
        return Err(ChatError::new(
            ChatCode::SignatureInvalid,
            "author and session must be the authenticated device",
        ));
    }
    let Some(group_id) = &channel.group_id else {
        return Err(ChatError::new(
            ChatCode::GroupPending,
            "the channel has no MLS group yet",
        ));
    };
    if &req.group_id != group_id {
        return Err(
            ChatError::new(ChatCode::StaleEpoch, "the channel uses another group")
                .with("group_id", group_id.clone()),
        );
    }
    let group = scope::group(state, group_id).await?.ok_or_else(|| {
        ChatError::new(ChatCode::GroupPending, "the channel has no MLS group yet")
    })?;
    if group.archived || req.epoch != group.epoch {
        return Err(ChatError::new(
            ChatCode::StaleEpoch,
            "the envelope is not for the current epoch",
        )
        .with("current_epoch", group.epoch)
        .with("group_id", group_id.clone()));
    }
    let member: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM chat_group_members WHERE group_id = $1 AND fid = $2 AND session_id = $3)",
    )
    .bind(group_id)
    .bind(&caller.fid)
    .bind(&caller.session)
    .fetch_one(state.pool())
    .await?;
    if !member {
        return Err(ChatError::new(
            ChatCode::NotEntitled,
            "this device is not in the group",
        ));
    }
    verify_outer(state, req, &channel.id, allow_degraded).await
}

fn rate_limit_send(state: &ChatState, caller: &Caller, cid: &str) -> ChatResult<()> {
    state.limiter().check(
        &format!("send:{}:{cid}", caller.fid),
        5,
        Duration::from_secs(5),
    )?;
    state.limiter().check(
        &format!("send-host:{}", caller.fid),
        50,
        Duration::from_secs(10),
    )
}

pub(super) async fn existing(
    state: &ChatState,
    cid: &str,
    req: &EnvelopeRequest,
) -> ChatResult<Option<MessageRow>> {
    Ok(sqlx::query_as(&format!(
        "SELECT {MESSAGE_COLS} FROM chat_messages WHERE author = $1 AND channel_id = $2 AND client_ref = $3"
    ))
    .bind(&req.author)
    .bind(cid)
    .bind(&req.client_ref)
    .fetch_optional(state.pool())
    .await?)
}

/// Checks the attachments of an envelope and returns how many there are.
async fn check_attachments(
    state: &ChatState,
    access: &ChannelAccess,
    caller: &Caller,
    req: &EnvelopeRequest,
) -> ChatResult<()> {
    if req.attachment_ids.is_empty() {
        return Ok(());
    }
    access.require(perms::ATTACH_FILES)?;
    let ok: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat_attachments WHERE id = ANY($1) AND channel_id = $2 \
         AND uploader = $3 AND message_id IS NULL AND uploaded",
    )
    .bind(&req.attachment_ids)
    .bind(&access.channel.id)
    .bind(&caller.fid)
    .fetch_one(state.pool())
    .await?;
    let distinct: std::collections::BTreeSet<_> = req.attachment_ids.iter().collect();
    if ok != i64::try_from(req.attachment_ids.len()).unwrap_or(-1)
        || distinct.len() != req.attachment_ids.len()
    {
        return Err(ChatError::validation(
            "attachment_ids",
            "every attachment must be an uploaded, unattached blob of yours in this channel",
        ));
    }
    Ok(())
}

/// Checks the picture that comes with a reaction: one of the caller's uploads, with the rules of
/// any upload, or the one of those who already have the reaction `tag` on `mid`, which they
/// share (spec §5.11).
async fn check_reaction_picture(
    state: &ChatState,
    access: &ChannelAccess,
    caller: &Caller,
    req: &EnvelopeRequest,
    mid: &str,
    tag: &str,
) -> ChatResult<()> {
    if req.attachment_ids.is_empty() {
        return Ok(());
    }
    if req.attachment_ids.len() > 1 {
        return Err(ChatError::validation(
            "attachment_ids",
            "a reaction has at most one picture",
        ));
    }
    let shared: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM chat_attachments a JOIN chat_messages r ON r.id = a.message_id \
         WHERE a.id = ANY($1) AND r.kind = 'reaction' AND r.target_id = $2 AND r.reaction_tag = $3)",
    )
    .bind(&req.attachment_ids)
    .bind(mid)
    .bind(tag)
    .fetch_one(state.pool())
    .await?;
    if shared {
        return Ok(());
    }
    // Otherwise a request that takes one message would take pictures without end.
    dm_requests::check_request_limit(state, &access.channel, &caller.fid).await?;
    check_attachments(state, access, caller, req).await?;
    // Like an edit it is no new message, and what the message itself has is not the caller's.
    moderation::check_message(state, access, caller, req, Some("")).await
}

/// Gives the attachments of `req` to its new row `id`. Fails if another message took one in the
/// meantime, or if a shared picture went with the last reaction that had it.
async fn attach(db: &mut sqlx::PgConnection, req: &EnvelopeRequest, id: &str) -> ChatResult<()> {
    // A reaction or edit of a message that is being deleted would stay behind, with its files.
    if req.kind == "reaction" || req.kind == "edit" {
        lock_message(db, req.target_id.as_deref().unwrap_or_default()).await?;
    }
    if req.attachment_ids.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "UPDATE chat_attachments SET message_id = $2 WHERE id = ANY($1) AND message_id IS NULL",
    )
    .bind(&req.attachment_ids)
    .bind(id)
    .execute(&mut *db)
    .await?;
    let held: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat_attachments a JOIN chat_messages m ON m.id = a.message_id \
         WHERE a.id = ANY($1) AND (m.id = $2 OR (m.kind = 'reaction' AND m.target_id = $3 \
         AND m.reaction_tag = $4) OR ($5 = 'edit' AND (m.id = $3 OR (m.kind = 'edit' \
         AND m.target_id = $3))))",
    )
    .bind(&req.attachment_ids)
    .bind(id)
    .bind(&req.target_id)
    .bind(&req.reaction_tag)
    .bind(&req.kind)
    .fetch_one(db)
    .await?;
    if held != i64::try_from(req.attachment_ids.len()).unwrap_or(-1) {
        return Err(ChatError::validation(
            "attachment_ids",
            "an attachment is not there any more",
        ));
    }
    Ok(())
}

/// Holds the message against deletion, and lets one transaction at a time change who shares the
/// pictures of its reactions. Fails if it is gone.
async fn lock_message(db: &mut sqlx::PgConnection, mid: &str) -> ChatResult<()> {
    sqlx::query("SELECT id FROM chat_messages WHERE id = $1 FOR NO KEY UPDATE")
        .bind(mid)
        .fetch_optional(db)
        .await?
        .ok_or_else(ChatError::not_found)?;
    Ok(())
}

/// What `req`, an edit of `mid`, attaches anew: not what the message or an earlier edit has.
async fn without_attached(
    state: &ChatState,
    mid: &str,
    req: &EnvelopeRequest,
) -> ChatResult<EnvelopeRequest> {
    let had: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM chat_attachments WHERE id = ANY($1) AND (message_id = $2 OR message_id IN \
           (SELECT id FROM chat_messages WHERE kind = 'edit' AND target_id = $2))",
    )
    .bind(&req.attachment_ids)
    .bind(mid)
    .fetch_all(state.pool())
    .await?;
    let mut new = req.clone();
    new.attachment_ids.retain(|a| !had.contains(a));
    Ok(new)
}

/// Deletes messages with their edits, reactions, files and rows, in one transaction that a new
/// reaction or edit waits for.
pub(crate) async fn delete_with_files(state: &ChatState, ids: &[String]) -> ChatResult<()> {
    let mut tx = state.pool().begin().await?;
    sqlx::query("SELECT id FROM chat_messages WHERE id = ANY($1) ORDER BY id FOR UPDATE")
        .bind(ids)
        .execute(&mut *tx)
        .await?;
    let files: Vec<String> = sqlx::query_scalar(
        "DELETE FROM chat_attachments WHERE message_id IN \
           (SELECT id FROM chat_messages WHERE id = ANY($1) OR target_id = ANY($1)) RETURNING id",
    )
    .bind(ids)
    .fetch_all(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM chat_messages WHERE id = ANY($1) OR target_id = ANY($1)")
        .bind(ids)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    // Only now: a deletion that failed must not leave rows without their files.
    super::attachments::remove_files(state, &files).await;
    Ok(())
}

/// Where a new message goes: the channel itself, an existing thread, or a thread that is
/// created together with it (a forum post, spec §2.18.3).
pub(crate) enum Placement<'a> {
    Channel,
    Thread(&'a str),
    NewThread(&'a threads::NewThread),
}

async fn insert(
    state: &ChatState,
    cid: &str,
    req: &EnvelopeRequest,
    mentioned: &[String],
    verified: Verified,
    placement: &Placement<'_>,
) -> ChatResult<MessageRow> {
    let id = ulid();
    let now = now_ms();
    let mut tx = state.pool().begin().await?;
    let thread_id = match placement {
        Placement::Channel => None,
        Placement::Thread(tid) => Some((*tid).to_owned()),
        Placement::NewThread(new) => {
            threads::insert_new(&mut tx, cid, new, now).await?;
            Some(new.id.clone())
        }
    };
    sqlx::query(
        "INSERT INTO chat_messages (id, channel_id, kind, target_id, author, session_id, cert_serial, \
         group_id, epoch, nonce, ciphertext, client_ref, client_ts, attachment_ids, mentioned, \
         mention_hints, reaction_tag, signature, created_at, verification, thread_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)",
    )
    .bind(&id)
    .bind(cid)
    .bind(&req.kind)
    .bind(&req.target_id)
    .bind(&req.author)
    .bind(&req.session_id)
    .bind(&req.cert_serial)
    .bind(&req.group_id)
    .bind(req.epoch)
    .bind(&req.nonce)
    .bind(&req.ciphertext)
    .bind(&req.client_ref)
    .bind(req.client_ts)
    .bind(sqlx::types::Json(&req.attachment_ids))
    .bind(mentioned)
    .bind(req.mention_hints.as_ref().map(sqlx::types::Json))
    .bind(&req.reaction_tag)
    .bind(&req.signature)
    .bind(now)
    .bind(match verified {
        Verified::Current => "currentVerified",
        Verified::Degraded => "degradedContinuity",
    })
    .bind(&thread_id)
    .execute(&mut *tx)
    .await?;
    if verified == Verified::Degraded {
        // The resolution record is committed with the message, before anyone is told of it
        // (core §11.4): if this fails, the write is rejected.
        sqlx::query(
            "INSERT INTO continuity_resolutions \
             (id, fid, cert_serial, subject, subject_id, sent_at, recorded_at) \
             VALUES ($1, $2, $3, 'chat.message', $4, $5, $6)",
        )
        .bind(uuid::Uuid::new_v4())
        .bind(&req.author)
        .bind(&req.cert_serial)
        .bind(&id)
        .bind(now / 1000)
        .bind(now / 1000)
        .execute(&mut *tx)
        .await?;
    }
    attach(&mut tx, req, &id).await?;
    if req.kind == "message" {
        if let Some(tid) = &thread_id {
            // The thread is active again, and a forum post knows its first message.
            sqlx::query(
                "UPDATE chat_threads SET last_activity_at = $2, archived = false, \
                 first_message_id = COALESCE(first_message_id, CASE WHEN $4 THEN $3 END) WHERE id = $1",
            )
            .bind(tid)
            .bind(now)
            .bind(&id)
            .bind(matches!(placement, Placement::NewThread(_)))
            .execute(&mut *tx)
            .await?;
        } else {
            sqlx::query("UPDATE chat_channels SET last_message_id = $2 WHERE id = $1")
                .bind(cid)
                .bind(&id)
                .execute(&mut *tx)
                .await?;
        }
    }
    tx.commit().await?;
    Ok(sqlx::query_as(&format!(
        "SELECT {MESSAGE_COLS} FROM chat_messages WHERE id = $1"
    ))
    .bind(&id)
    .fetch_one(state.pool())
    .await?)
}

/// Who a message notifies (spec §2.10): mentioned users, role members and `everyone`, limited
/// to the channel's viewers, honouring `MENTION_EVERYONE` and mentionable roles.
async fn resolve_mentions(
    state: &ChatState,
    access: &ChannelAccess,
    author: &str,
    hints: &MentionHints,
    viewers: &[String],
) -> ChatResult<Vec<String>> {
    let mut out = std::collections::BTreeSet::new();
    let can_everyone = access.has(perms::MENTION_EVERYONE);
    out.extend(hints.users.iter().filter(|u| viewers.contains(u)).cloned());
    if hints.everyone && can_everyone {
        out.extend(viewers.iter().cloned());
    }
    if let Some(community) = &access.community {
        for role in community
            .roles
            .iter()
            .filter(|r| hints.roles.contains(&r.id))
        {
            if role.mentionable || can_everyone {
                let members: Vec<String> = sqlx::query_scalar(
                    "SELECT fid FROM chat_member_roles WHERE community_id = $1 AND role_id = $2",
                )
                .bind(&community.community.id)
                .bind(&role.id)
                .fetch_all(state.pool())
                .await?;
                out.extend(members.into_iter().filter(|m| viewers.contains(m)));
            }
        }
    }
    out.remove(author);
    Ok(out.into_iter().collect())
}

#[derive(Deserialize, Default)]
struct SendQuery {
    thread_id: Option<String>,
}

/// An accepted message: what the route publishes and answers.
pub(crate) struct Sent {
    pub row: MessageRow,
    /// `false` for a retry that returns the stored message.
    pub created: bool,
    viewers: Vec<String>,
    mentioned: Vec<String>,
}

impl Sent {
    /// Tells the viewers (`message.create`) and the mentioned members (`mention`).
    pub(crate) async fn publish(&self, state: &ChatState, access: &ChannelAccess) {
        if !self.created {
            return;
        }
        state
            .publish(&self.viewers, "message.create", self.row.json())
            .await;
        state
            .publish(
                &self.mentioned,
                "mention",
                json!({
                    "channel_id": access.channel.id,
                    "community_id": access.channel.community_id,
                    "message_id": self.row.id,
                }),
            )
            .await;
        // Devices without a gateway connection are woken by Web Push (spec §2.21.4).
        state
            .push_message(
                &access.channel,
                (&self.row.id, &self.row.author),
                self.row.thread_id.as_deref(),
                &self.viewers,
                &self.mentioned,
            )
            .await;
    }
}

/// Spec §5.9.2 steps 1 to 5 for an envelope that is already authorised: checks it and stores it
/// at `placement`.
pub(crate) async fn submit(
    state: &ChatState,
    caller: &Caller,
    access: &ChannelAccess,
    req: &EnvelopeRequest,
    placement: &Placement<'_>,
) -> ChatResult<Sent> {
    let cid = &access.channel.id;
    // A session of the availability profile may send messages (core §11.2.3); they are marked
    // `degradedContinuity` and resolved later (§11.4).
    let verified = check_envelope(
        state,
        caller,
        access,
        req,
        caller.continuity == Some(harmony_core::gateway::ContinuityProfile::Availability),
    )
    .await?;
    check_attachments(state, access, caller, req).await?;
    dm_requests::check_request_limit(state, &access.channel, &caller.fid).await?;
    // Timeout, slow mode and host rules (spec §5.9.2 step 4a).
    moderation::check_send(state, access, caller, req).await?;
    // Only accepted envelopes count towards the limit, so rejected retries do not lock senders out.
    rate_limit_send(state, caller, cid)?;
    moderation::claim(state, access, caller).await?;
    let viewers = access::channel_viewers(state, &access.channel).await?;
    let mentioned = match &req.mention_hints {
        Some(hints) => resolve_mentions(state, access, &caller.fid, hints, &viewers).await?,
        None => Vec::new(),
    };
    let row = insert(state, cid, req, &mentioned, verified, placement).await?;
    Ok(Sent {
        row,
        created: true,
        viewers,
        mentioned,
    })
}

async fn send(
    State(state): State<ChatState>,
    caller: Caller,
    Path(cid): Path<String>,
    Query(q): Query<SendQuery>,
    ChatJson(req): ChatJson<EnvelopeRequest>,
) -> ChatResult<(StatusCode, Json<Value>)> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    if access.channel.kind == "voice" {
        return Err(ChatError::unsupported(
            "voice channels hold no messages in harmony-voice v0.1",
        ));
    }
    // Where the message goes decides which permission it needs (spec §2.18).
    let thread = if let Some(tid) = &q.thread_id {
        let thread = threads::load_in(&state, &cid, tid).await?;
        access.require(perms::SEND_MESSAGES_IN_THREADS)?;
        if thread.locked {
            access.require(perms::MANAGE_THREADS)?;
        }
        Some(thread)
    } else {
        if access.channel.kind == "forum" {
            return Err(ChatError::validation(
                "thread_id",
                "a forum holds threads only: start a post with POST /channels/{cid}/threads",
            ));
        }
        access.require(perms::SEND_MESSAGES)?;
        if access.channel.kind == "announcement" {
            access.require(perms::POST_ANNOUNCEMENTS)?;
        }
        None
    };
    validate(&req, &cid, "message")?;
    if let Some(row) = existing(&state, &cid, &req).await? {
        return Ok((StatusCode::OK, Json(row.json())));
    }
    let placement = thread
        .as_ref()
        .map_or(Placement::Channel, |t| Placement::Thread(&t.id));
    let was_archived = thread.as_ref().is_some_and(|t| t.is_archived(now_ms()));
    let sent = submit(&state, &caller, &access, &req, &placement).await?;
    if was_archived {
        threads::publish_update(
            &state,
            &access,
            &sent.row.thread_id.clone().unwrap_or_default(),
        )
        .await?;
    }
    sent.publish(&state, &access).await;
    Ok((StatusCode::CREATED, Json(sent.row.json())))
}

async fn edit(
    State(state): State<ChatState>,
    caller: Caller,
    Path((cid, mid)): Path<(String, String)>,
    ChatJson(mut req): ChatJson<EnvelopeRequest>,
) -> ChatResult<(StatusCode, Json<Value>)> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    let target = fetch_one(&state, &cid, &mid, access.history_floor()).await?;
    if target.author != caller.fid {
        return Err(ChatError::missing_permission("EDIT_OWN_MESSAGE"));
    }
    // An edit needs what posting at the same place needs (spec §2.18).
    if let Some(tid) = &target.thread_id {
        let thread = threads::load_in(&state, &cid, tid).await?;
        access.require(perms::SEND_MESSAGES_IN_THREADS)?;
        if thread.locked {
            access.require(perms::MANAGE_THREADS)?;
        }
    } else {
        access.require(perms::SEND_MESSAGES)?;
    }
    if req.target_id.is_none() {
        req.target_id = Some(mid.clone());
    }
    validate(&req, &cid, "edit")?;
    if req.target_id.as_deref() != Some(mid.as_str()) {
        return Err(ChatError::validation(
            "target_id",
            "does not match the path",
        ));
    }
    if let Some(row) = existing(&state, &cid, &req).await? {
        return Ok((StatusCode::OK, Json(row.json())));
    }
    let verified = check_envelope(&state, &caller, &access, &req, false).await?;
    let new = without_attached(&state, &mid, &req).await?;
    check_attachments(&state, &access, &caller, &new).await?;
    if let Some(community) = &access.community {
        moderation::check_not_timed_out(&state, &community.community.id, &caller.fid).await?;
    }
    // Otherwise a pending request could be a stream of edits, and the host rules on
    // attachments could be passed by adding them afterwards.
    dm_requests::check_request_limit(&state, &access.channel, &caller.fid).await?;
    if !new.attachment_ids.is_empty() {
        moderation::check_message(&state, &access, &caller, &new, Some(&mid)).await?;
    }
    // Only accepted envelopes count towards the limit, so rejected retries do not lock senders out.
    rate_limit_send(&state, &caller, &cid)?;
    let row = insert(&state, &cid, &req, &[], verified, &Placement::Channel).await?;
    cut_edits(&state, &mid).await?;
    let viewers = access::channel_viewers(&state, &access.channel).await?;
    let json = row.json();
    state
        .publish(
            &viewers,
            "message.update",
            json!({ "channel_id": cid, "message_id": mid, "edit": json }),
        )
        .await;
    Ok((StatusCode::CREATED, Json(json)))
}

async fn tag_count(state: &ChatState, mid: &str, tag: &str) -> ChatResult<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM chat_messages WHERE kind = 'reaction' AND target_id = $1 AND reaction_tag = $2",
    )
    .bind(mid)
    .bind(tag)
    .fetch_one(state.pool())
    .await?)
}

async fn react(
    State(state): State<ChatState>,
    caller: Caller,
    Path((cid, mid)): Path<(String, String)>,
    ChatJson(mut req): ChatJson<EnvelopeRequest>,
) -> ChatResult<(StatusCode, Json<Value>)> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    fetch_one(&state, &cid, &mid, access.history_floor()).await?;
    if req.target_id.is_none() {
        req.target_id = Some(mid.clone());
    }
    validate(&req, &cid, "reaction")?;
    if req.target_id.as_deref() != Some(mid.as_str()) {
        return Err(ChatError::validation(
            "target_id",
            "does not match the path",
        ));
    }
    let tag = req.reaction_tag.clone().unwrap_or_default();
    let mine: Option<MessageRow> = sqlx::query_as(&format!(
        "SELECT {MESSAGE_COLS} FROM chat_messages WHERE kind = 'reaction' AND target_id = $1 \
         AND reaction_tag = $2 AND author = $3"
    ))
    .bind(&mid)
    .bind(&tag)
    .bind(&caller.fid)
    .fetch_optional(state.pool())
    .await?;
    if let Some(row) = mine {
        return Ok((StatusCode::OK, Json(row.json())));
    }
    if let Some(row) = existing(&state, &cid, &req).await? {
        return Ok((StatusCode::OK, Json(row.json())));
    }
    let new_tag = tag_count(&state, &mid, &tag).await? == 0;
    if new_tag {
        access.require(perms::ADD_REACTIONS)?;
        let distinct: i64 = sqlx::query_scalar(
            "SELECT count(DISTINCT reaction_tag) FROM chat_messages WHERE kind = 'reaction' AND target_id = $1",
        )
        .bind(&mid)
        .fetch_one(state.pool())
        .await?;
        if distinct >= MAX_REACTION_TAGS {
            return Err(ChatError::limit("reactions per message"));
        }
    }
    if let Some(community) = &access.community {
        moderation::check_not_timed_out(&state, &community.community.id, &caller.fid).await?;
    }
    state
        .limiter()
        .check(&format!("react:{}", caller.fid), 10, Duration::from_secs(5))?;
    check_reaction_picture(&state, &access, &caller, &req, &mid, &tag).await?;
    let verified = check_envelope(&state, &caller, &access, &req, false).await?;
    let row = insert(&state, &cid, &req, &[], verified, &Placement::Channel).await?;
    let count = tag_count(&state, &mid, &tag).await?;
    let viewers = access::channel_viewers(&state, &access.channel).await?;
    let json = row.json();
    state
        .publish(
            &viewers,
            "reaction.add",
            json!({
                "channel_id": cid, "message_id": mid, "tag": tag, "fid": caller.fid,
                "count": count, "envelope": json,
            }),
        )
        .await;
    Ok((StatusCode::CREATED, Json(json)))
}

async fn remove_reaction(
    state: &ChatState,
    access: &ChannelAccess,
    mid: &str,
    tag: &str,
    fid: &str,
) -> ChatResult<StatusCode> {
    let mut tx = state.pool().begin().await?;
    lock_message(&mut tx, mid).await?;
    let removed: Option<String> = sqlx::query_scalar(
        "DELETE FROM chat_messages WHERE kind = 'reaction' AND target_id = $1 AND reaction_tag = $2 \
         AND author = $3 RETURNING id",
    )
    .bind(mid)
    .bind(tag)
    .bind(fid)
    .fetch_optional(&mut *tx)
    .await?;
    let removed = removed.ok_or_else(ChatError::not_found)?;
    // Its picture passes to another reaction that has it, or goes.
    sqlx::query(
        "UPDATE chat_attachments a SET message_id = r.id FROM chat_messages r \
         WHERE a.message_id = $1 AND r.id = (SELECT min(id) FROM chat_messages \
           WHERE kind = 'reaction' AND target_id = $2 AND reaction_tag = $3 \
           AND attachment_ids @> to_jsonb(a.id))",
    )
    .bind(&removed)
    .bind(mid)
    .bind(tag)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    super::attachments::remove_files_where(state, "message_id = $1", &removed).await?;
    let count = tag_count(state, mid, tag).await?;
    let viewers = access::channel_viewers(state, &access.channel).await?;
    state
        .publish(
            &viewers,
            "reaction.remove",
            json!({
                "channel_id": access.channel.id, "message_id": mid, "tag": tag, "fid": fid,
                "count": count,
            }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

async fn unreact_me(
    State(state): State<ChatState>,
    caller: Caller,
    Path((cid, mid, tag)): Path<(String, String, String)>,
) -> ChatResult<StatusCode> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    fetch_one(&state, &cid, &mid, access.history_floor()).await?;
    remove_reaction(&state, &access, &mid, &tag, &caller.fid).await
}

async fn unreact_other(
    State(state): State<ChatState>,
    caller: Caller,
    Path((cid, mid, tag, fid)): Path<(String, String, String, String)>,
) -> ChatResult<StatusCode> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    fetch_one(&state, &cid, &mid, access.history_floor()).await?;
    if fid != caller.fid {
        access.require(perms::MANAGE_MESSAGES)?;
    }
    remove_reaction(&state, &access, &mid, &tag, &fid).await
}

async fn reactors(
    State(state): State<ChatState>,
    caller: Caller,
    Path((cid, mid, tag)): Path<(String, String, String)>,
    Query(page): Query<Page>,
) -> ChatResult<Json<Value>> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    fetch_one(&state, &cid, &mid, access.history_floor()).await?;
    let limit = page.limit(50, 100)?;
    let after = page.after.clone().unwrap_or_default();
    let fids: Vec<String> = sqlx::query_scalar(
        "SELECT author FROM chat_messages WHERE kind = 'reaction' AND target_id = $1 \
         AND reaction_tag = $2 AND author > $3 ORDER BY author LIMIT $4",
    )
    .bind(&mid)
    .bind(&tag)
    .bind(&after)
    .bind(limit + 1)
    .fetch_all(state.pool())
    .await?;
    let more = i64::try_from(fids.len()).unwrap_or(0) > limit;
    let items: Vec<Value> = fids
        .iter()
        .take(usize::try_from(limit).unwrap_or(50))
        .map(|f| json!({ "fid": f }))
        .collect();
    let next = if more {
        items.last().map(|i| i["fid"].clone())
    } else {
        None
    };
    Ok(Json(json!({ "items": items, "next": next })))
}

/// Deletes messages with their edits, reactions and attachments, and tells viewers.
pub(crate) async fn delete_messages(
    state: &ChatState,
    channel: &super::model::ChannelRow,
    ids: &[String],
) -> ChatResult<()> {
    if ids.is_empty() {
        return Ok(());
    }
    delete_with_files(state, ids).await?;
    let last: Option<String> = sqlx::query_scalar(
        "SELECT max(id) FROM chat_messages WHERE channel_id = $1 AND kind = 'message' AND thread_id IS NULL",
    )
    .bind(&channel.id)
    .fetch_one(state.pool())
    .await?;
    sqlx::query("UPDATE chat_channels SET last_message_id = $2 WHERE id = $1")
        .bind(&channel.id)
        .bind(last)
        .execute(state.pool())
        .await?;
    let viewers = access::channel_viewers(state, channel).await?;
    for id in ids {
        state
            .publish(
                &viewers,
                "message.delete",
                json!({ "channel_id": channel.id, "id": id }),
            )
            .await;
    }
    Ok(())
}

async fn remove(
    State(state): State<ChatState>,
    caller: Caller,
    Path((cid, mid)): Path<(String, String)>,
    Query(q): Query<audit::ReasonQuery>,
) -> ChatResult<StatusCode> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    let row = fetch_one(&state, &cid, &mid, access.history_floor()).await?;
    let moderated = row.author != caller.fid;
    if moderated {
        access.require(perms::MANAGE_MESSAGES)?;
    }
    let reason = q.checked()?;
    delete_messages(&state, &access.channel, std::slice::from_ref(&mid)).await?;
    // Only another member's message counts as moderation; its content is never recorded.
    if let (true, Some(community_id)) = (moderated, &access.channel.community_id) {
        audit::record(
            &state,
            community_id,
            audit::Entry {
                actor: &caller.fid,
                action: "message.delete",
                target_type: "message",
                target_id: Some(&mid),
                channel_id: Some(&cid),
                changes: Some(json!({ "author": row.author })),
                reason: reason.as_deref(),
            },
        )
        .await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Deletes an actor's recent messages in a community (ban with `delete_messages_seconds`).
pub(crate) async fn purge_author(
    state: &ChatState,
    community_id: &str,
    fid: &str,
    since: i64,
) -> ChatResult<()> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT m.channel_id, m.id FROM chat_messages m JOIN chat_channels c ON c.id = m.channel_id \
         WHERE c.community_id = $1 AND m.author = $2 AND m.kind = 'message' AND m.created_at >= $3",
    )
    .bind(community_id)
    .bind(fid)
    .bind(since)
    .fetch_all(state.pool())
    .await?;
    let mut by_channel: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (channel, id) in rows {
        by_channel.entry(channel).or_default().push(id);
    }
    for (channel_id, ids) in by_channel {
        if let Some(channel) = access::channel(state.pool(), &channel_id).await? {
            delete_messages(state, &channel, &ids).await?;
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct EpochQuery {
    after: Option<String>,
    limit: Option<i64>,
}

async fn key_epochs(
    State(state): State<ChatState>,
    caller: Caller,
    Path(cid): Path<String>,
    Query(q): Query<EpochQuery>,
) -> ChatResult<Json<Value>> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    let limit = Page {
        limit: q.limit,
        after: None,
    }
    .limit(1000, 1000)?;
    let rows: Vec<(String, i64, String, String, i64)> = sqlx::query_as(
        "SELECT group_id, epoch, min(id), max(id), count(*) FROM chat_messages \
         WHERE channel_id = $1 AND created_at >= $2 AND webhook_id IS NULL \
         GROUP BY group_id, epoch HAVING ($3::text IS NULL OR max(id) < $3) \
         ORDER BY max(id) DESC LIMIT $4",
    )
    .bind(&cid)
    .bind(access.history_floor())
    .bind(&q.after)
    .bind(limit + 1)
    .fetch_all(state.pool())
    .await?;
    let more = i64::try_from(rows.len()).unwrap_or(0) > limit;
    let items: Vec<Value> = rows
        .iter()
        .take(usize::try_from(limit).unwrap_or(1000))
        .map(|(g, e, first, last, count)| {
            json!({ "group_id": g, "epoch": e, "first_message_id": first, "last_message_id": last, "count": count })
        })
        .collect();
    let next = if more {
        items.last().map(|i| i["last_message_id"].clone())
    } else {
        None
    };
    Ok(Json(json!({ "items": items, "next": next })))
}
