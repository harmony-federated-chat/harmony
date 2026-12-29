// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Encrypted attachment blobs (spec §5.11). The server stores opaque bytes in files below the
//! configured storage directory; sizes and the SHA-256 of the ciphertext are checked. An upload
//! is written to `attachments/tmp/` as it arrives and renamed into place when it is complete.

use std::{
    path::PathBuf,
    time::{Duration, SystemTime},
};

use axum::{
    Json, Router,
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use tokio::io::AsyncWriteExt;
use tower_http::services::ServeFile;

use super::{
    access,
    auth::{Caller, ChatJson},
    error::{ChatCode, ChatError, ChatResult},
    ids::{b64u, now_ms, ulid, unb64u},
    perms,
    state::ChatState,
    util,
};
use crate::http::{BodyError, next_chunk};

/// How long an upload slot is valid (spec §7).
const SLOT_MS: i64 = 3_600_000;
/// What an attachment counts at least: its row and file take room however small it is.
const MIN_COUNTED_BYTES: i64 = 4096;
/// Unattached uploads are deleted after this long (spec §7).
const UNATTACHED_MS: i64 = 24 * 3_600_000;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/channels/{cid}/attachments", post(create))
        .route("/attachments/{id}/content", get(download).put(upload))
}

fn file_path(state: &ChatState, id: &str) -> PathBuf {
    state.settings().storage_dir.join("attachments").join(id)
}

fn temporary_dir(state: &ChatState) -> PathBuf {
    file_path(state, "tmp")
}

/// An unfinished upload, removed when dropped: after any failure, and when the client goes away.
/// Once renamed into place there is nothing left to remove.
struct Temporary(PathBuf);

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[derive(Deserialize)]
struct CreateBody {
    size: i64,
    sha256: String,
}

async fn create(
    State(state): State<ChatState>,
    caller: Caller,
    Path(cid): Path<String>,
    ChatJson(body): ChatJson<CreateBody>,
) -> ChatResult<(StatusCode, Json<Value>)> {
    // Room for a message full of pictures and their thumbnails, several times over.
    state
        .limiter()
        .check(&format!("slot:{}", caller.fid), 60, Duration::from_secs(60))?;
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    access.require(perms::ATTACH_FILES)?;
    if !access.channel.is_text() {
        return Err(ChatError::validation(
            "channel",
            "this channel holds no messages",
        ));
    }
    if body.size < 0 {
        return Err(ChatError::validation("size", "must not be negative"));
    }
    if u64::try_from(body.size).unwrap_or(u64::MAX) > state.settings().max_attachment_bytes {
        return Err(ChatError::new(
            ChatCode::PayloadTooLarge,
            "the attachment is too large",
        ));
    }
    if unb64u(&body.sha256).is_none_or(|h| h.len() != 32) {
        return Err(ChatError::validation("sha256", "must be 32 bytes (b64u)"));
    }
    let id = ulid();
    let now = now_ms();
    let mut tx = state.pool().begin().await?;
    check_quota(&state, &mut tx, &caller.fid, body.size).await?;
    check_server_quota(&state, &mut tx, &caller.fid, body.size).await?;
    sqlx::query(
        "INSERT INTO chat_attachments (id, channel_id, uploader, size, sha256, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&id)
    .bind(&cid)
    .bind(&caller.fid)
    .bind(body.size)
    .bind(&body.sha256)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": id, "upload_path": format!("/attachments/{id}/content"),
            "expires_at": now + SLOT_MS,
        })),
    ))
}

/// Refuses a slot that would take `uploader` over the storage quota (spec §5.11.1). Every row
/// counts until it is deleted, except a slot whose time passed without content. Locks the uploader until `db`'s transaction
/// ends, so that requests made at the same moment are counted one after the other.
async fn check_quota(
    state: &ChatState,
    db: &mut PgConnection,
    uploader: &str,
    size: i64,
) -> ChatResult<()> {
    let limit = i64::try_from(state.settings().max_attachment_storage_bytes).unwrap_or(i64::MAX);
    if limit == 0 {
        return Ok(());
    }
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("storage:{uploader}"))
        .execute(&mut *db)
        .await?;
    let used: i64 = sqlx::query_scalar(
        "SELECT COALESCE(sum(GREATEST(size, $3)), 0)::bigint FROM chat_attachments \
         WHERE uploader = $1 AND (uploaded OR created_at >= $2)",
    )
    .bind(uploader)
    .bind(now_ms() - SLOT_MS)
    .bind(MIN_COUNTED_BYTES)
    .fetch_one(db)
    .await?;
    let needed = used
        .saturating_add(size.max(MIN_COUNTED_BYTES))
        .saturating_sub(limit);
    if needed <= 0 {
        return Ok(());
    }
    let mib = |bytes: i64| bytes / (1024 * 1024);
    Err(ChatError::new(
        ChatCode::QuotaExceeded,
        format!(
            "your attachment storage on this server is full ({} of {} MiB used)",
            mib(used),
            mib(limit)
        ),
    )
    .with("used", used)
    .with("limit", limit)
    .with("needed", needed))
}

/// Refuses a slot that would take the actors of another server, together, over what one server
/// may store here. Counts like [`check_quota`]; call it after that one, so that the two locks
/// are always taken in this order.
async fn check_server_quota(
    state: &ChatState,
    db: &mut PgConnection,
    uploader: &str,
    size: i64,
) -> ChatResult<()> {
    let limit =
        i64::try_from(state.settings().max_attachment_storage_per_server_bytes).unwrap_or(i64::MAX);
    let Some(domain) = util::foreign_domain(state, uploader).filter(|_| limit > 0) else {
        return Ok(());
    };
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("server-storage:{domain}"))
        .execute(&mut *db)
        .await?;
    let used: i64 = sqlx::query_scalar(
        "SELECT COALESCE(sum(GREATEST(size, $3)), 0)::bigint FROM chat_attachments \
         WHERE split_part(split_part(lower(uploader), '@', 2), ':', 1) = $1 \
         AND (uploaded OR created_at >= $2)",
    )
    .bind(domain)
    .bind(now_ms() - SLOT_MS)
    .bind(MIN_COUNTED_BYTES)
    .fetch_one(db)
    .await?;
    if used.saturating_add(size.max(MIN_COUNTED_BYTES)) > limit {
        return Err(ChatError::new(
            ChatCode::QuotaExceeded,
            "the attachment storage for your server is full on this server",
        ));
    }
    Ok(())
}

#[derive(sqlx::FromRow)]
struct AttachmentRow {
    channel_id: String,
    uploader: String,
    size: i64,
    sha256: String,
    uploaded: bool,
    message_id: Option<String>,
    created_at: i64,
}

async fn find(state: &ChatState, id: &str) -> ChatResult<AttachmentRow> {
    sqlx::query_as(
        "SELECT channel_id, uploader, size, sha256, uploaded, message_id, created_at \
         FROM chat_attachments WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(state.pool())
    .await?
    .ok_or_else(ChatError::not_found)
}

/// The uploads one person, local or remote, may have running at once.
const UPLOADS_AT_ONCE: usize = 4;

/// A running upload: one per slot, a few per person, so that nobody fills the disk with files
/// that are still arriving.
struct Uploading {
    state: ChatState,
    slot: String,
}

impl Uploading {
    fn claim(state: &ChatState, fid: &str, slot: &str) -> ChatResult<Self> {
        let mut running = state
            .uploads()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if running.contains_key(slot)
            || running.values().filter(|who| *who == fid).count() >= UPLOADS_AT_ONCE
        {
            return Err(ChatError::rate_limited(5));
        }
        running.insert(slot.to_owned(), fid.to_owned());
        Ok(Self {
            state: state.clone(),
            slot: slot.to_owned(),
        })
    }
}

impl Drop for Uploading {
    fn drop(&mut self) {
        self.state
            .uploads()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.slot);
    }
}

/// Refuses a channel of a community that is closed, its uploader included.
async fn refuse_closed(state: &ChatState, channel_id: &str) -> ChatResult<()> {
    let closed: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM chat_channels h JOIN chat_communities c \
         ON c.id = h.community_id WHERE h.id = $1 AND c.closed_at IS NOT NULL)",
    )
    .bind(channel_id)
    .fetch_one(state.pool())
    .await?;
    if closed {
        return Err(ChatError::missing_permission("CLOSED"));
    }
    Ok(())
}

async fn upload(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    body: Body,
) -> ChatResult<StatusCode> {
    let row = find(&state, &id).await?;
    if row.uploader != caller.fid || now_ms() > row.created_at + SLOT_MS {
        return Err(ChatError::not_found());
    }
    refuse_closed(&state, &row.channel_id).await?;
    if row.uploaded {
        return Err(ChatError::new(
            ChatCode::AlreadyExists,
            "the content was already uploaded",
        ));
    }
    let _uploading = Uploading::claim(&state, &caller.fid, &id)?;
    // Another upload of this slot may have finished since it was read.
    if find(&state, &id).await?.uploaded {
        return Err(ChatError::new(
            ChatCode::AlreadyExists,
            "the content was already uploaded",
        ));
    }
    let temporary = receive(&state, body, &row).await?;
    let path = file_path(&state, &id);
    tokio::fs::rename(&temporary.0, &path).await?;
    let marked = sqlx::query("UPDATE chat_attachments SET uploaded = true WHERE id = $1")
        .bind(&id)
        .execute(state.pool())
        .await?;
    // The slot went away while the content arrived.
    if marked.rows_affected() == 0 {
        let _ = tokio::fs::remove_file(path).await;
        return Err(ChatError::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Streams the content of a slot to a temporary file and checks its size and hash.
async fn receive(state: &ChatState, mut body: Body, row: &AttachmentRow) -> ChatResult<Temporary> {
    let wrong_size =
        || ChatError::validation("size", "the body size differs from the announced size");
    let size = u64::try_from(row.size).unwrap_or(0);
    let dir = temporary_dir(state);
    tokio::fs::create_dir_all(&dir).await?;
    let temporary = Temporary(dir.join(ulid()));
    let mut file = tokio::fs::File::create(&temporary.0).await?;
    let (mut hash, mut read) = (Sha256::new(), 0);
    let idle = state.settings().upload_idle_timeout;
    while let Some(chunk) = tokio::time::timeout(idle, next_chunk(&mut body, &mut read, size))
        .await
        .map_err(|_| ChatError::validation("body", "no data arrived for too long"))?
        .map_err(|e| match e {
            BodyError::TooLarge => wrong_size(),
            BodyError::Broken => ChatError::validation("body", "the body could not be read"),
        })?
    {
        hash.update(&chunk);
        file.write_all(&chunk).await?;
    }
    if read != size {
        return Err(wrong_size());
    }
    if b64u(&hash.finalize()) != row.sha256 {
        return Err(ChatError::validation(
            "sha256",
            "the body does not match the announced hash",
        ));
    }
    // The file is written in the background: only `flush` reports that a write failed
    // (a full disk), `sync_all` does not.
    file.flush().await?;
    file.sync_all().await?;
    if file.metadata().await?.len() != size {
        return Err(std::io::Error::other("the stored attachment is incomplete").into());
    }
    Ok(temporary)
}

/// Parses `bytes=a-b`, `bytes=a-` and `bytes=-n` for a blob of `size` bytes.
fn parse_range(value: &str, size: u64) -> Option<(u64, u64)> {
    let spec = value.strip_prefix("bytes=")?;
    if spec.contains(',') || size == 0 {
        return None;
    }
    let (start, end) = spec.split_once('-')?;
    let (start, end) = if start.is_empty() {
        let n: u64 = end.parse().ok()?;
        (size.saturating_sub(n), size - 1)
    } else {
        let s: u64 = start.parse().ok()?;
        let e = if end.is_empty() {
            size - 1
        } else {
            end.parse::<u64>().ok()?.min(size - 1)
        };
        (s, e)
    };
    (start <= end && start < size).then_some((start, end))
}

async fn download(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ChatResult<Response> {
    let row = find(&state, &id).await?;
    if !row.uploaded {
        return Err(ChatError::not_found());
    }
    refuse_closed(&state, &row.channel_id).await?;
    if row.uploader != caller.fid {
        let access = access::channel_access(&state, &caller.fid, &row.channel_id).await?;
        let message = row.message_id.as_deref().ok_or_else(ChatError::not_found)?;
        let visible: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM chat_messages WHERE id = $1 AND created_at >= $2)",
        )
        .bind(message)
        .bind(access.history_floor())
        .fetch_one(state.pool())
        .await?;
        if !visible {
            return Err(ChatError::not_found());
        }
    }
    let size = u64::try_from(row.size).unwrap_or(0);
    let range = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| parse_range(v, size));
    // `ServeFile` seeks and streams; it gets the range as understood here.
    let mut file_request = axum::http::Request::new(Body::empty());
    if let Some((start, end)) = range
        && let Ok(value) = HeaderValue::from_str(&format!("bytes={start}-{end}"))
    {
        file_request.headers_mut().insert(header::RANGE, value);
    }
    let file = ServeFile::new(file_path(&state, &id))
        .try_call(file_request)
        .await?;
    if !file.status().is_success() {
        return Err(ChatError::not_found());
    }
    let mut response = Response::builder()
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::ACCEPT_RANGES, "bytes");
    if let Some(length) = file.headers().get(header::CONTENT_LENGTH) {
        response = response.header(header::CONTENT_LENGTH, length);
    }
    if let Some((start, end)) = range {
        response = response
            .status(StatusCode::PARTIAL_CONTENT)
            .header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{size}"));
    }
    response
        .body(Body::new(file.into_body()))
        .map_err(|_| ChatError::new(ChatCode::Internal, "response error"))
}

/// Deletes the stored files of these attachments.
pub(crate) async fn remove_files(state: &ChatState, ids: &[String]) {
    for id in ids {
        // A missing file is fine: the upload may never have happened.
        let _ = tokio::fs::remove_file(file_path(state, id)).await;
    }
}

/// Deletes the stored files of the attachments selected by `condition` (a SQL condition on
/// `chat_attachments` with one bind), before their rows go. Used before cascading deletes.
pub(crate) async fn remove_files_where<T>(
    state: &ChatState,
    condition: &str,
    bind: &T,
) -> ChatResult<()>
where
    T: for<'q> sqlx::Encode<'q, sqlx::Postgres>
        + sqlx::Type<sqlx::Postgres>
        + Clone
        + Send
        + Sync
        + 'static,
{
    let ids: Vec<String> = sqlx::query_scalar(&format!(
        "SELECT id FROM chat_attachments WHERE {condition}"
    ))
    .bind(bind.clone())
    .fetch_all(state.pool())
    .await?;
    remove_files(state, &ids).await;
    sqlx::query(&format!("DELETE FROM chat_attachments WHERE {condition}"))
        .bind(bind.clone())
        .execute(state.pool())
        .await?;
    Ok(())
}

/// Removes the temporary files of uploads that stopped without cleaning up (a crash). One that
/// is still arriving keeps being written to.
async fn sweep_temporary(state: &ChatState) {
    let Ok(mut entries) = tokio::fs::read_dir(temporary_dir(state)).await else {
        return;
    };
    let cutoff = SystemTime::now() - Duration::from_millis(SLOT_MS.unsigned_abs());
    while let Ok(Some(entry)) = entries.next_entry().await {
        let modified = entry.metadata().await.and_then(|m| m.modified());
        if modified.is_ok_and(|t| t < cutoff) {
            let _ = tokio::fs::remove_file(entry.path()).await;
        }
    }
}

/// Deletes uploads that were never attached to a message (spec §5.11), and slots whose time
/// passed without content.
pub(crate) async fn sweep(state: &ChatState) -> ChatResult<u64> {
    sweep_temporary(state).await;
    let now = now_ms();
    let ids: Vec<String> = sqlx::query_scalar(
        "DELETE FROM chat_attachments WHERE message_id IS NULL \
         AND (created_at < $1 OR (NOT uploaded AND created_at < $2)) RETURNING id",
    )
    .bind(now - UNATTACHED_MS)
    .bind(now - SLOT_MS)
    .fetch_all(state.pool())
    .await?;
    for id in &ids {
        let _ = tokio::fs::remove_file(file_path(state, id)).await;
    }
    Ok(ids.len() as u64)
}

#[cfg(test)]
mod tests {
    use super::parse_range;

    #[test]
    fn ranges() {
        assert_eq!(parse_range("bytes=0-3", 10), Some((0, 3)));
        assert_eq!(parse_range("bytes=4-", 10), Some((4, 9)));
        assert_eq!(parse_range("bytes=-3", 10), Some((7, 9)));
        assert_eq!(parse_range("bytes=2-100", 10), Some((2, 9)));
        assert_eq!(parse_range("bytes=20-30", 10), None);
        assert_eq!(parse_range("bytes=0-1,3-4", 10), None);
    }
}
