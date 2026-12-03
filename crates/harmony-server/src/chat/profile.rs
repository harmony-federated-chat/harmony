// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Provider-side data of an actor: profile, space list, blocks, public images and inbox
//! (spec §5.2, §5.6, §5.12, §5.13).

use std::time::Duration;

use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::Response,
    routing::{get, post, put},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    auth::{Caller, ChatJson},
    error::{ChatCode, ChatError, ChatResult},
    ids::{now_ms, ulid},
    state::ChatState,
    util::{self, Page, double_option},
};

/// Public image limit (spec §7).
const MAX_IMAGE_BYTES: usize = 2 * 1024 * 1024;
/// Entries in the space list (spec §5.2).
const MAX_SPACES: i64 = 1000;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/actors/{fid}/profile", get(profile))
        .route("/me/profile", axum::routing::patch(update_profile))
        .route("/me/spaces", get(spaces))
        .route("/me/spaces/{key}", put(put_space).delete(delete_space))
        .route("/me/blocks", get(blocks))
        .route("/me/blocks/{fid}", put(block).delete(unblock))
        .route(
            "/images",
            post(upload_image).layer(DefaultBodyLimit::max(MAX_IMAGE_BYTES + 1024)),
        )
        .route("/images/{id}", get(image))
        .route("/inbox", get(inbox))
        .route("/inbox/{key}", post(post_inbox).delete(delete_inbox))
}

pub(crate) async fn profile_value(state: &ChatState, fid: &str) -> ChatResult<Value> {
    let row: Option<(Option<String>, Option<String>, bool)> =
        sqlx::query_as("SELECT display_name, avatar, bot FROM chat_profiles WHERE fid = $1")
            .bind(fid)
            .fetch_optional(state.pool())
            .await?;
    let (display_name, avatar, bot) = row.unwrap_or((None, None, false));
    Ok(json!({ "fid": fid, "display_name": display_name, "avatar": avatar, "bot": bot }))
}

fn is_local(state: &ChatState, fid: &str) -> bool {
    fid.rsplit_once('@')
        .is_some_and(|(_, domain)| domain.eq_ignore_ascii_case(&state.config().domain))
}

async fn profile(
    State(state): State<ChatState>,
    Path(fid): Path<String>,
) -> ChatResult<Json<Value>> {
    let fid = util::fid("fid", &fid).map_err(|_| ChatError::not_found())?;
    if !is_local(&state, &fid) {
        return Err(ChatError::not_found());
    }
    Ok(Json(profile_value(&state, &fid).await?))
}

#[derive(Deserialize)]
struct ProfileBody {
    #[serde(default, deserialize_with = "double_option")]
    display_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    avatar: Option<Option<String>>,
}

async fn update_profile(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<ProfileBody>,
) -> ChatResult<Json<Value>> {
    caller.own()?;
    let current = profile_value(&state, &caller.fid).await?;
    let mut display_name = current["display_name"].as_str().map(str::to_owned);
    let mut avatar = current["avatar"].as_str().map(str::to_owned);
    if let Some(name) = &body.display_name {
        display_name = util::optional_text("display_name", name.as_deref(), 32)?;
    }
    if let Some(a) = &body.avatar {
        if let Some(id) = a {
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM chat_images WHERE id = $1)")
                    .bind(id)
                    .fetch_one(state.pool())
                    .await?;
            if !exists {
                return Err(ChatError::validation("avatar", "unknown image"));
            }
        }
        avatar.clone_from(a);
    }
    sqlx::query(
        "INSERT INTO chat_profiles (fid, display_name, avatar) VALUES ($1, $2, $3) \
         ON CONFLICT (fid) DO UPDATE SET display_name = EXCLUDED.display_name, avatar = EXCLUDED.avatar",
    )
    .bind(&caller.fid)
    .bind(&display_name)
    .bind(&avatar)
    .execute(state.pool())
    .await?;
    Ok(Json(profile_value(&state, &caller.fid).await?))
}

pub(crate) async fn space_values(state: &ChatState, fid: &str) -> ChatResult<Vec<Value>> {
    let rows: Vec<(String, String, String, String, i32)> = sqlx::query_as(
        "SELECT key, host, kind, id, position FROM chat_spaces WHERE fid = $1 ORDER BY position, key",
    )
    .bind(fid)
    .fetch_all(state.pool())
    .await?;
    Ok(rows
        .into_iter()
        .map(|(key, host, kind, id, position)| {
            json!({ "key": key, "host": host, "kind": kind, "id": id, "position": position })
        })
        .collect())
}

async fn spaces(State(state): State<ChatState>, caller: Caller) -> ChatResult<Json<Value>> {
    caller.own()?;
    Ok(Json(
        json!({ "items": space_values(&state, &caller.fid).await? }),
    ))
}

#[derive(Deserialize)]
struct SpaceBody {
    key: String,
    host: String,
    kind: String,
    id: String,
    #[serde(default)]
    position: i32,
}

async fn put_space(
    State(state): State<ChatState>,
    caller: Caller,
    Path(key): Path<String>,
    ChatJson(body): ChatJson<SpaceBody>,
) -> ChatResult<Json<Value>> {
    caller.own()?;
    if body.key != key || body.key != format!("{}/{}", body.host, body.id) {
        return Err(ChatError::validation(
            "key",
            "must be <host>/<id> and match the path",
        ));
    }
    if !matches!(body.kind.as_str(), "community" | "dm") || !super::ids::is_ulid(&body.id) {
        return Err(ChatError::validation(
            "kind",
            "kind must be community or dm, id a ULID",
        ));
    }
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat_spaces WHERE fid = $1 AND key <> $2")
            .bind(&caller.fid)
            .bind(&key)
            .fetch_one(state.pool())
            .await?;
    if count >= MAX_SPACES {
        return Err(ChatError::limit("spaces"));
    }
    sqlx::query(
        "INSERT INTO chat_spaces (fid, key, host, kind, id, position) VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (fid, key) DO UPDATE SET position = EXCLUDED.position",
    )
    .bind(&caller.fid)
    .bind(&key)
    .bind(&body.host)
    .bind(&body.kind)
    .bind(&body.id)
    .bind(body.position)
    .execute(state.pool())
    .await?;
    let items = space_values(&state, &caller.fid).await?;
    state
        .publish(
            std::slice::from_ref(&caller.fid),
            "spaces.update",
            json!({ "items": items }),
        )
        .await;
    let space = items
        .into_iter()
        .find(|s| s["key"] == key)
        .unwrap_or(Value::Null);
    Ok(Json(space))
}

async fn delete_space(
    State(state): State<ChatState>,
    caller: Caller,
    Path(key): Path<String>,
) -> ChatResult<StatusCode> {
    caller.own()?;
    sqlx::query("DELETE FROM chat_spaces WHERE fid = $1 AND key = $2")
        .bind(&caller.fid)
        .bind(&key)
        .execute(state.pool())
        .await?;
    let items = space_values(&state, &caller.fid).await?;
    state
        .publish(
            std::slice::from_ref(&caller.fid),
            "spaces.update",
            json!({ "items": items }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

async fn blocks(State(state): State<ChatState>, caller: Caller) -> ChatResult<Json<Value>> {
    caller.own()?;
    let items: Vec<String> =
        sqlx::query_scalar("SELECT blocked FROM chat_blocks WHERE fid = $1 ORDER BY blocked")
            .bind(&caller.fid)
            .fetch_all(state.pool())
            .await?;
    Ok(Json(
        json!({ "items": items.iter().map(|f| json!({ "fid": f })).collect::<Vec<_>>() }),
    ))
}

async fn block(
    State(state): State<ChatState>,
    caller: Caller,
    Path(fid): Path<String>,
) -> ChatResult<StatusCode> {
    caller.own()?;
    let fid = util::fid("fid", &fid)?;
    if fid == caller.fid {
        return Err(ChatError::validation("fid", "you cannot block yourself"));
    }
    sqlx::query("INSERT INTO chat_blocks (fid, blocked) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(&caller.fid)
        .bind(&fid)
        .execute(state.pool())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn unblock(
    State(state): State<ChatState>,
    caller: Caller,
    Path(fid): Path<String>,
) -> ChatResult<StatusCode> {
    caller.own()?;
    sqlx::query("DELETE FROM chat_blocks WHERE fid = $1 AND blocked = $2")
        .bind(&caller.fid)
        .bind(&fid)
        .execute(state.pool())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The content type of an image, judged by magic bytes (spec §5.12).
fn sniff(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.len() > 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

async fn upload_image(
    State(state): State<ChatState>,
    caller: Caller,
    headers: HeaderMap,
    body: Bytes,
) -> ChatResult<(StatusCode, Json<Value>)> {
    if body.len() > MAX_IMAGE_BYTES {
        return Err(ChatError::new(
            ChatCode::PayloadTooLarge,
            "images are limited to 2 MiB",
        ));
    }
    let declared = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    let actual = sniff(&body)
        .ok_or_else(|| ChatError::validation("body", "not a PNG, JPEG or WebP image"))?;
    if declared != Some(actual) {
        return Err(ChatError::validation(
            "content-type",
            "does not match the image content",
        ));
    }
    let id = ulid();
    sqlx::query("INSERT INTO chat_images (id, owner, content_type, data, created_at) VALUES ($1, $2, $3, $4, $5)")
        .bind(&id)
        .bind(&caller.fid)
        .bind(actual)
        .bind(body.to_vec())
        .bind(now_ms())
        .execute(state.pool())
        .await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

async fn image(State(state): State<ChatState>, Path(id): Path<String>) -> ChatResult<Response> {
    let row: (String, Vec<u8>) =
        sqlx::query_as("SELECT content_type, data FROM chat_images WHERE id = $1")
            .bind(&id)
            .fetch_optional(state.pool())
            .await?
            .ok_or_else(ChatError::not_found)?;
    Response::builder()
        .header(header::CONTENT_TYPE, row.0)
        .header(header::CACHE_CONTROL, "public, max-age=31536000, immutable")
        .body(Body::from(row.1))
        .map_err(|_| ChatError::new(ChatCode::Internal, "response error"))
}

#[derive(Deserialize)]
struct InboxBody {
    kind: String,
    host: String,
    channel_id: String,
}

async fn post_inbox(
    State(state): State<ChatState>,
    caller: Caller,
    Path(fid): Path<String>,
    ChatJson(body): ChatJson<InboxBody>,
) -> ChatResult<StatusCode> {
    let recipient = util::fid("fid", &fid)?;
    if !is_local(&state, &recipient) {
        return Err(ChatError::not_found());
    }
    if body.kind != "dm" || !super::ids::is_ulid(&body.channel_id) || body.host.is_empty() {
        return Err(ChatError::validation(
            "kind",
            "must be a dm item with host and channel_id",
        ));
    }
    state.limiter().check(
        &format!("inbox:{}:{recipient}", caller.fid),
        20,
        Duration::from_secs(3600),
    )?;
    let blocked: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM chat_blocks WHERE fid = $1 AND blocked = $2)",
    )
    .bind(&recipient)
    .bind(&caller.fid)
    .fetch_one(state.pool())
    .await?;
    if blocked {
        // Dropped silently: the sender must not learn about the block.
        return Ok(StatusCode::ACCEPTED);
    }
    let id = ulid();
    let now = now_ms();
    sqlx::query(
        "INSERT INTO chat_inbox (id, fid, from_fid, kind, host, channel_id, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&id)
    .bind(&recipient)
    .bind(&caller.fid)
    .bind(&body.kind)
    .bind(&body.host)
    .bind(&body.channel_id)
    .bind(now)
    .execute(state.pool())
    .await?;
    state
        .publish(
            &[recipient],
            "inbox.item",
            json!({
                "id": id, "from": caller.fid, "kind": body.kind, "host": body.host,
                "channel_id": body.channel_id, "created_at": now,
            }),
        )
        .await;
    Ok(StatusCode::ACCEPTED)
}

async fn inbox(
    State(state): State<ChatState>,
    caller: Caller,
    Query(page): Query<Page>,
) -> ChatResult<Json<Value>> {
    caller.own()?;
    let limit = page.limit(50, 100)?;
    let after = page.after.clone().unwrap_or_default();
    let rows: Vec<(String, String, String, String, String, i64)> = sqlx::query_as(
        "SELECT id, from_fid, kind, host, channel_id, created_at FROM chat_inbox \
         WHERE fid = $1 AND id > $2 ORDER BY id LIMIT $3",
    )
    .bind(&caller.fid)
    .bind(&after)
    .bind(limit + 1)
    .fetch_all(state.pool())
    .await?;
    let more = i64::try_from(rows.len()).unwrap_or(0) > limit;
    let items: Vec<Value> = rows
        .iter()
        .take(usize::try_from(limit).unwrap_or(50))
        .map(|(id, from, kind, host, channel_id, at)| {
            json!({ "id": id, "from": from, "kind": kind, "host": host, "channel_id": channel_id, "created_at": at })
        })
        .collect();
    let next = if more {
        items.last().map(|i| i["id"].clone())
    } else {
        None
    };
    Ok(Json(json!({ "items": items, "next": next })))
}

async fn delete_inbox(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ChatResult<StatusCode> {
    caller.own()?;
    let removed = sqlx::query("DELETE FROM chat_inbox WHERE id = $1 AND fid = $2")
        .bind(&id)
        .bind(&caller.fid)
        .execute(state.pool())
        .await?
        .rows_affected();
    if removed == 0 {
        return Err(ChatError::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}
