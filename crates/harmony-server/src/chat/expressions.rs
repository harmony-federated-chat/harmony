// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Custom emoji and stickers (spec §2.16, §5.16.1). Community assets: their images are public
//! (`chat_images`, under the emoji's own id), their names are plaintext. What members send with
//! them stays inside the encrypted content, so nothing here sees a message.

#![allow(clippy::too_many_arguments)]

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    access,
    audit::{self, Entry},
    auth::{Caller, ChatJson},
    error::{ChatCode, ChatError, ChatResult},
    ids::{now_ms, ulid},
    perms, profile,
    state::ChatState,
    util,
};

/// Emoji of each kind (static, animated) per community (spec §7).
const MAX_EMOJI_PER_KIND: i64 = 50;
/// Stickers per community (spec §7).
const MAX_STICKERS: i64 = 30;
/// Bytes of an emoji upload (spec §7).
const MAX_EMOJI_BYTES: usize = 512 * 1024;
/// Bytes of a sticker upload (spec §7).
const MAX_STICKER_BYTES: usize = 1024 * 1024;
/// Pixels on the longest side (spec §7).
const MAX_EMOJI_SIDE: u32 = 256;
const MAX_STICKER_SIDE: u32 = 512;
/// Animated images are decoded only to be checked; anything bigger than this is refused before.
const MAX_ANIMATED_CANVAS: u32 = 2048;
/// Longest sticker description.
const MAX_DESCRIPTION: usize = 100;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route(
            "/communities/{id}/emoji",
            get(list_emoji).post(create_emoji),
        )
        .route(
            "/communities/{id}/emoji/{eid}",
            axum::routing::patch(rename_emoji).delete(delete_emoji),
        )
        .route(
            "/communities/{id}/stickers",
            get(list_stickers).post(create_sticker),
        )
        .route(
            "/communities/{id}/stickers/{sid}",
            axum::routing::patch(update_sticker).delete(delete_sticker),
        )
}

/// Which of the two kinds of asset.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Emoji,
    Sticker,
}

impl Kind {
    const fn table(self) -> &'static str {
        match self {
            Self::Emoji => "chat_emoji",
            Self::Sticker => "chat_stickers",
        }
    }

    /// The audit and event prefix, and the `target_type`.
    const fn noun(self) -> &'static str {
        match self {
            Self::Emoji => "emoji",
            Self::Sticker => "sticker",
        }
    }

    const fn max_bytes(self) -> usize {
        match self {
            Self::Emoji => MAX_EMOJI_BYTES,
            Self::Sticker => MAX_STICKER_BYTES,
        }
    }

    const fn max_side(self) -> u32 {
        match self {
            Self::Emoji => MAX_EMOJI_SIDE,
            Self::Sticker => MAX_STICKER_SIDE,
        }
    }
}

#[derive(sqlx::FromRow)]
struct Row {
    id: String,
    community_id: String,
    name: String,
    description: Option<String>,
    animated: bool,
    mime: String,
    size: i32,
    created_by: String,
    created_at: i64,
}

impl Row {
    fn json(&self, kind: Kind) -> Value {
        let mut v = json!({
            "id": self.id, "community_id": self.community_id, "name": self.name,
            "animated": self.animated, "mime": self.mime, "size": self.size,
            "created_by": self.created_by, "created_at": self.created_at,
        });
        if kind == Kind::Sticker {
            v["description"] = json!(self.description);
        }
        v
    }
}

const COLS: &str =
    "id, community_id, name, description, animated, mime, size, created_by, created_at";

fn select(kind: Kind) -> String {
    // Emoji have no description column.
    let cols = if kind == Kind::Emoji {
        COLS.replace("description", "NULL::text AS description")
    } else {
        COLS.to_owned()
    };
    format!("SELECT {cols} FROM {}", kind.table())
}

/// 2 to 32 characters from `a-z 0-9 _` (spec §2.16.1).
fn name(value: &str) -> ChatResult<String> {
    let ok = (2..=32).contains(&value.chars().count())
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if ok {
        Ok(value.to_owned())
    } else {
        Err(ChatError::validation(
            "name",
            "2 to 32 characters from a-z, 0-9 and _",
        ))
    }
}

/// The type of an upload by its magic bytes: PNG, GIF or WebP only.
fn sniff(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    profile::sniff(bytes).filter(|t| *t != "image/jpeg")
}

/// An upload ready to store.
struct Prepared {
    bytes: Vec<u8>,
    mime: &'static str,
    animated: bool,
}

/// Decodes the upload and decides what is kept. Static images are re-encoded to WebP and scaled
/// to fit; animated GIFs and WebPs are kept as they are, after checks, because re-encoding would
/// lose the animation. CPU work on untrusted input: call it off the async threads.
fn prepare(bytes: Vec<u8>, mime: &'static str, max_side: u32) -> ChatResult<Prepared> {
    let bad = |why: &str| ChatError::validation("body", why.to_owned());
    let too_big = || {
        ChatError::validation(
            "body",
            format!("animated images must be at most {max_side} px on each side"),
        )
    };
    // Before anything decodes it: a frame may be bigger than the picture says (§2.16.6).
    if (mime == "image/gif" || (mime == "image/webp" && webp_animation(&bytes)))
        && harmony_e2ee::expression::walk_picture(&bytes).is_none()
    {
        return Err(bad(
            "the image cannot be read, has too many frames or a frame outside of it",
        ));
    }
    match mime {
        "image/gif" => {
            use image::{AnimationDecoder, ImageDecoder, codecs::gif::GifDecoder};
            let decoder = GifDecoder::new(std::io::Cursor::new(&bytes[..]))
                .map_err(|_| bad("the image cannot be decoded"))?;
            let (w, h) = decoder.dimensions();
            if w.max(h) > MAX_ANIMATED_CANVAS {
                return Err(bad("the image is too large"));
            }
            let frames = decoder
                .into_frames()
                .take(2)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| bad("the image cannot be decoded"))?;
            if frames.len() > 1 {
                if w.max(h) > max_side {
                    return Err(too_big());
                }
                return Ok(Prepared {
                    bytes,
                    mime,
                    animated: true,
                });
            }
        }
        "image/webp" if webp_animation(&bytes) => {
            let (w, h) = webp_canvas(&bytes).ok_or_else(|| bad("the image cannot be decoded"))?;
            if w.max(h) > max_side {
                return Err(too_big());
            }
            // Only to prove that it decodes; the first frame is what clients without animation show.
            image::load_from_memory_with_format(&bytes, image::ImageFormat::WebP)
                .map_err(|_| bad("the image cannot be decoded"))?;
            return Ok(Prepared {
                bytes,
                mime,
                animated: true,
            });
        }
        _ => {}
    }
    Ok(Prepared {
        bytes: profile::reencode_to(&bytes, max_side)?,
        mime: "image/webp",
        animated: false,
    })
}

/// Whether a WebP file is animated: the `VP8X` header's animation flag.
fn webp_animation(b: &[u8]) -> bool {
    b.len() > 30 && &b[12..16] == b"VP8X" && b[20] & 0x02 != 0
}

/// The canvas of an extended WebP header.
fn webp_canvas(b: &[u8]) -> Option<(u32, u32)> {
    let dim = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], 0]) + 1;
    (b.len() > 30 && &b[12..16] == b"VP8X").then(|| (dim(24), dim(27)))
}

#[derive(Deserialize, Default)]
struct UploadQuery {
    name: Option<String>,
    description: Option<String>,
}

/// Tells the members, and records the change.
async fn announce(
    state: &ChatState,
    kind: Kind,
    community_id: &str,
    actor: &str,
    verb: &str,
    id: &str,
    event: Value,
    changes: Value,
) -> ChatResult<()> {
    let members = access::member_fids(state, community_id).await?;
    state
        .publish(&members, &format!("{}.{verb}", kind.noun()), event)
        .await;
    audit::record(
        state,
        community_id,
        Entry {
            actor,
            action: &format!("{}.{verb}", kind.noun()),
            target_type: kind.noun(),
            target_id: Some(id),
            changes: Some(changes),
            ..Entry::default()
        },
    )
    .await
}

async fn list(
    state: &ChatState,
    caller: &Caller,
    community_id: &str,
    kind: Kind,
) -> ChatResult<Json<Value>> {
    access::community_access(state, &caller.fid, community_id).await?;
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "{} WHERE community_id = $1 ORDER BY name",
        select(kind)
    ))
    .bind(community_id)
    .fetch_all(state.pool())
    .await?;
    Ok(Json(
        json!({ "items": rows.iter().map(|r| r.json(kind)).collect::<Vec<_>>() }),
    ))
}

/// Refuses a picture for a community that has no room for it, before it is decoded; the count
/// that holds is made with the insert. A GIF or WebP may turn out animated or not.
async fn check_room(
    state: &ChatState,
    community_id: &str,
    kind: Kind,
    mime: &str,
) -> ChatResult<()> {
    let (full, what) = match kind {
        Kind::Emoji => {
            let (still, animated): (i64, i64) = sqlx::query_as(
                "SELECT count(*) FILTER (WHERE NOT animated), count(*) FILTER (WHERE animated) \
                 FROM chat_emoji WHERE community_id = $1",
            )
            .bind(community_id)
            .fetch_one(state.pool())
            .await?;
            let still_full = still >= MAX_EMOJI_PER_KIND;
            (
                still_full && (mime == "image/png" || animated >= MAX_EMOJI_PER_KIND),
                "emoji per community",
            )
        }
        Kind::Sticker => {
            let count: i64 =
                sqlx::query_scalar("SELECT count(*) FROM chat_stickers WHERE community_id = $1")
                    .bind(community_id)
                    .fetch_one(state.pool())
                    .await?;
            (count >= MAX_STICKERS, "stickers per community")
        }
    };
    if full {
        return Err(ChatError::limit(what));
    }
    Ok(())
}

async fn create(
    state: &ChatState,
    caller: &Caller,
    community_id: &str,
    kind: Kind,
    q: UploadQuery,
    headers: &HeaderMap,
    body: Bytes,
) -> ChatResult<(StatusCode, Json<Value>)> {
    let access = access::community_access(state, &caller.fid, community_id).await?;
    access.require(perms::MANAGE_EXPRESSIONS)?;
    let name = name(q.name.as_deref().unwrap_or_default())?;
    let description = match kind {
        Kind::Sticker => {
            util::optional_text("description", q.description.as_deref(), MAX_DESCRIPTION)?
        }
        Kind::Emoji => None,
    };
    if body.len() > kind.max_bytes() {
        return Err(ChatError::new(
            ChatCode::PayloadTooLarge,
            format!(
                "{} must be at most {} KiB",
                kind.noun(),
                kind.max_bytes() / 1024
            ),
        ));
    }
    let declared = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    let actual = sniff(&body)
        .ok_or_else(|| ChatError::validation("body", "not a PNG, GIF or WebP image"))?;
    if declared != Some(actual) {
        return Err(ChatError::validation(
            "content-type",
            "does not match the image content",
        ));
    }
    let claim = state
        .decodes()
        .claim(&caller.fid, util::foreign_domain(state, &caller.fid))?;
    check_room(state, community_id, kind, actual).await?;
    let max_side = kind.max_side();
    let prepared =
        profile::decoding(claim, move || prepare(body.to_vec(), actual, max_side)).await?;

    let id = ulid();
    let now = now_ms();
    let mut tx = state.pool().begin().await?;
    // One upload at a time per community, so the counts below hold.
    sqlx::query("SELECT id FROM chat_communities WHERE id = $1 FOR UPDATE")
        .bind(community_id)
        .fetch_one(&mut *tx)
        .await?;
    let (count, limit, what) = match kind {
        Kind::Emoji => (
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM chat_emoji WHERE community_id = $1 AND animated = $2",
            )
            .bind(community_id)
            .bind(prepared.animated)
            .fetch_one(&mut *tx)
            .await?,
            MAX_EMOJI_PER_KIND,
            if prepared.animated {
                "animated emoji per community"
            } else {
                "static emoji per community"
            },
        ),
        Kind::Sticker => (
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM chat_stickers WHERE community_id = $1",
            )
            .bind(community_id)
            .fetch_one(&mut *tx)
            .await?,
            MAX_STICKERS,
            "stickers per community",
        ),
    };
    if count >= limit {
        return Err(ChatError::limit(what));
    }
    let size = i32::try_from(prepared.bytes.len()).unwrap_or(i32::MAX);
    let insert = match kind {
        Kind::Emoji => sqlx::query(
            "INSERT INTO chat_emoji (id, community_id, name, animated, mime, size, created_by, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (community_id, name) DO NOTHING",
        ),
        Kind::Sticker => sqlx::query(
            "INSERT INTO chat_stickers (id, community_id, name, animated, mime, size, created_by, created_at, description) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (community_id, name) DO NOTHING",
        ),
    };
    let mut insert = insert
        .bind(&id)
        .bind(community_id)
        .bind(&name)
        .bind(prepared.animated)
        .bind(prepared.mime)
        .bind(size)
        .bind(&caller.fid)
        .bind(now);
    if kind == Kind::Sticker {
        insert = insert.bind(&description);
    }
    if insert.execute(&mut *tx).await?.rows_affected() == 0 {
        return Err(ChatError::validation("name", "that name is already in use"));
    }
    sqlx::query(
        "INSERT INTO chat_images (id, owner, content_type, data, created_at) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&id)
    .bind(&caller.fid)
    .bind(prepared.mime)
    .bind(&prepared.bytes)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let row = fetch(state, kind, community_id, &id).await?;
    let json = row.json(kind);
    announce(
        state,
        kind,
        community_id,
        &caller.fid,
        "create",
        &id,
        json.clone(),
        json!({ "name": name }),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(json)))
}

async fn fetch(state: &ChatState, kind: Kind, community_id: &str, id: &str) -> ChatResult<Row> {
    sqlx::query_as(&format!(
        "{} WHERE community_id = $1 AND id = $2",
        select(kind)
    ))
    .bind(community_id)
    .bind(id)
    .fetch_optional(state.pool())
    .await?
    .ok_or_else(ChatError::not_found)
}

async fn remove(
    state: &ChatState,
    caller: &Caller,
    community_id: &str,
    kind: Kind,
    id: &str,
) -> ChatResult<StatusCode> {
    let access = access::community_access(state, &caller.fid, community_id).await?;
    access.require(perms::MANAGE_EXPRESSIONS)?;
    let row = fetch(state, kind, community_id, id).await?;
    sqlx::query(&format!("DELETE FROM {} WHERE id = $1", kind.table()))
        .bind(id)
        .execute(state.pool())
        .await?;
    sqlx::query("DELETE FROM chat_images WHERE id = $1")
        .bind(id)
        .execute(state.pool())
        .await?;
    announce(
        state,
        kind,
        community_id,
        &caller.fid,
        "delete",
        id,
        json!({ "community_id": community_id, "id": id }),
        json!({ "name": row.name }),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Patch {
    name: Option<String>,
    #[serde(default, deserialize_with = "util::double_option")]
    description: Option<Option<String>>,
}

async fn update(
    state: &ChatState,
    caller: &Caller,
    community_id: &str,
    kind: Kind,
    id: &str,
    patch: Patch,
) -> ChatResult<Json<Value>> {
    let access = access::community_access(state, &caller.fid, community_id).await?;
    access.require(perms::MANAGE_EXPRESSIONS)?;
    let old = fetch(state, kind, community_id, id).await?;
    let mut diff = audit::Diff::default();
    let new_name = match &patch.name {
        Some(n) => name(n)?,
        None => old.name.clone(),
    };
    if new_name != old.name {
        let taken: bool = sqlx::query_scalar(&format!(
            "SELECT EXISTS (SELECT 1 FROM {} WHERE community_id = $1 AND name = $2)",
            kind.table()
        ))
        .bind(community_id)
        .bind(&new_name)
        .fetch_one(state.pool())
        .await?;
        if taken {
            return Err(ChatError::validation("name", "that name is already in use"));
        }
    }
    diff.field("name", old.name.clone(), new_name.clone());
    let mut description = old.description.clone();
    if kind == Kind::Sticker
        && let Some(d) = &patch.description
    {
        description = util::optional_text("description", d.as_deref(), MAX_DESCRIPTION)?;
        diff.field("description", old.description.clone(), description.clone());
    }
    let Some(changes) = diff.into_value() else {
        return Ok(Json(old.json(kind)));
    };
    match kind {
        Kind::Emoji => {
            sqlx::query("UPDATE chat_emoji SET name = $2 WHERE id = $1")
                .bind(id)
                .bind(&new_name)
                .execute(state.pool())
                .await?;
        }
        Kind::Sticker => {
            sqlx::query("UPDATE chat_stickers SET name = $2, description = $3 WHERE id = $1")
                .bind(id)
                .bind(&new_name)
                .bind(&description)
                .execute(state.pool())
                .await?;
        }
    }
    let row = fetch(state, kind, community_id, id).await?;
    let json = row.json(kind);
    announce(
        state,
        kind,
        community_id,
        &caller.fid,
        "update",
        id,
        json.clone(),
        changes,
    )
    .await?;
    Ok(Json(json))
}

async fn list_emoji(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ChatResult<Json<Value>> {
    list(&state, &caller, &id, Kind::Emoji).await
}

async fn list_stickers(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ChatResult<Json<Value>> {
    list(&state, &caller, &id, Kind::Sticker).await
}

async fn create_emoji(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    Query(q): Query<UploadQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> ChatResult<(StatusCode, Json<Value>)> {
    create(&state, &caller, &id, Kind::Emoji, q, &headers, body).await
}

async fn create_sticker(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    Query(q): Query<UploadQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> ChatResult<(StatusCode, Json<Value>)> {
    create(&state, &caller, &id, Kind::Sticker, q, &headers, body).await
}

async fn rename_emoji(
    State(state): State<ChatState>,
    caller: Caller,
    Path((id, eid)): Path<(String, String)>,
    ChatJson(mut patch): ChatJson<Patch>,
) -> ChatResult<Json<Value>> {
    patch.description = None;
    update(&state, &caller, &id, Kind::Emoji, &eid, patch).await
}

async fn update_sticker(
    State(state): State<ChatState>,
    caller: Caller,
    Path((id, sid)): Path<(String, String)>,
    ChatJson(patch): ChatJson<Patch>,
) -> ChatResult<Json<Value>> {
    update(&state, &caller, &id, Kind::Sticker, &sid, patch).await
}

async fn delete_emoji(
    State(state): State<ChatState>,
    caller: Caller,
    Path((id, eid)): Path<(String, String)>,
) -> ChatResult<StatusCode> {
    remove(&state, &caller, &id, Kind::Emoji, &eid).await
}

async fn delete_sticker(
    State(state): State<ChatState>,
    caller: Caller,
    Path((id, sid)): Path<(String, String)>,
) -> ChatResult<StatusCode> {
    remove(&state, &caller, &id, Kind::Sticker, &sid).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A GIF of two frames of 600 pixels that decode, under a head that says `screen`.
    fn gif(screen: u16) -> Vec<u8> {
        use image::{Frame, RgbaImage, codecs::gif::GifEncoder};
        let mut bytes = Vec::new();
        let mut encoder = GifEncoder::new(&mut bytes);
        let frame = || Frame::new(RgbaImage::new(600, 600));
        encoder.encode_frames([frame(), frame()]).unwrap();
        drop(encoder);
        bytes[6..8].copy_from_slice(&screen.to_le_bytes());
        bytes[8..10].copy_from_slice(&screen.to_le_bytes());
        bytes
    }

    #[test]
    fn an_upload_with_a_frame_outside_its_picture_is_refused() {
        assert!(prepare(gif(600), "image/gif", 600).is_ok_and(|p| p.animated));
        assert!(prepare(gif(8), "image/gif", 256).is_err());
    }
}
