// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Provider-side data of an actor: profile, space list, blocks, public images and inbox
//! (spec §5.2, §5.6, §5.12, §5.13).

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};
use tokio::sync::Semaphore;

use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::Response,
    routing::{get, post, put},
};
use harmony_core::profile::{SignedProfile, picture};
use serde::Deserialize;
use serde_json::{Value, json};

use sqlx::PgConnection;

use super::{
    auth::{Caller, ChatJson},
    error::{ChatCode, ChatError, ChatResult},
    ids::{now_ms, ulid},
    state::ChatState,
    util::{self, Page, double_option},
};

/// Public image limit (spec §7).
const MAX_IMAGE_BYTES: usize = 2 * 1024 * 1024;
/// Images one owner may have stored, emoji and stickers apart.
const MAX_IMAGES: i64 = 200;
const DAY_MS: i64 = 24 * 3_600_000;
/// How long nothing must refer to an image before it is deleted: the longest life of a persona
/// certificate, which another server may hold and show it by.
const UNUSED_IMAGE_MS: i64 = 30 * DAY_MS;
/// Entries in the space list (spec §5.2).
const MAX_SPACES: i64 = 1000;
/// Folders among the spaces (spec §5.2).
const MAX_FOLDERS: i64 = 50;
/// Most pinned channels per community space.
const MAX_PINNED: usize = 100;
/// Characters in a folder's name.
const MAX_FOLDER_NAME: usize = 32;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/actors/{fid}/profile", get(profile))
        .route(
            "/me/profile",
            axum::routing::patch(update_profile).put(put_signed),
        )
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

/// Longest `bio`, in characters (spec §2.11.1).
const MAX_BIO: usize = 256;

/// The stored chat profile: its own name (not the account's), picture, bio, banner and bot flag,
/// and the signed form of it, if the actor's client made one (§2.11.7).
#[derive(Default)]
struct Stored {
    display_name: Option<String>,
    avatar: Option<String>,
    bio: Option<String>,
    banner: Option<String>,
    bot: bool,
    signed: Option<String>,
}

async fn stored_profile(state: &ChatState, fid: &str) -> ChatResult<Stored> {
    let row: Option<(
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        bool,
        Option<String>,
    )> = sqlx::query_as(
        "SELECT display_name, avatar, bio, banner, bot, signed FROM chat_profiles WHERE fid = $1",
    )
    .bind(fid)
    .fetch_optional(state.pool())
    .await?;
    let mut stored = row.map_or_else(
        Stored::default,
        |(display_name, avatar, bio, banner, bot, signed)| Stored {
            display_name,
            avatar,
            bio,
            banner,
            bot,
            signed,
        },
    );
    // Nothing else sets the flag: a bot account (made by its owner, not by signing up) is
    // marked the first time its profile is used.
    if !stored.bot && is_bot_account(state, fid).await? {
        sqlx::query(
            "INSERT INTO chat_profiles (fid, bot) VALUES ($1, true) \
             ON CONFLICT (fid) DO UPDATE SET bot = true",
        )
        .bind(fid)
        .execute(state.pool())
        .await?;
        stored.bot = true;
    }
    Ok(stored)
}

/// Whether `fid` is a bot: marked as one, or a bot account of this server.
pub(super) async fn is_bot(state: &ChatState, fid: &str) -> ChatResult<bool> {
    let flagged: Option<bool> = sqlx::query_scalar("SELECT bot FROM chat_profiles WHERE fid = $1")
        .bind(fid)
        .fetch_optional(state.pool())
        .await?;
    Ok(flagged == Some(true) || is_bot_account(state, fid).await?)
}

/// Whether `fid` is a live bot account of this server.
async fn is_bot_account(state: &ChatState, fid: &str) -> ChatResult<bool> {
    let Some((localpart, _)) = fid.rsplit_once('@').filter(|_| is_local(state, fid)) else {
        return Ok(false);
    };
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM bots WHERE localpart = $1 AND deleted_at IS NULL)",
    )
    .bind(localpart)
    .fetch_one(state.pool())
    .await?)
}

/// The name of a local actor's account, as the identity provider last pushed it (SCIM).
/// When the account was made on this server (ms), for a local actor.
async fn account_created(state: &ChatState, fid: &str) -> ChatResult<Option<i64>> {
    let Some((localpart, _)) = fid.rsplit_once('@').filter(|_| is_local(state, fid)) else {
        return Ok(None);
    };
    Ok(sqlx::query_scalar(
        "SELECT (extract(epoch FROM created_at) * 1000)::bigint FROM actors \
         WHERE localpart = $1 AND deleted_at IS NULL",
    )
    .bind(localpart.to_lowercase())
    .fetch_optional(state.pool())
    .await?)
}

async fn account_name(state: &ChatState, fid: &str) -> ChatResult<Option<String>> {
    let Some((localpart, _)) = fid.rsplit_once('@').filter(|_| is_local(state, fid)) else {
        return Ok(None);
    };
    let name: Option<Option<String>> = sqlx::query_scalar(
        "SELECT display_name FROM actors WHERE localpart = $1 AND deleted_at IS NULL",
    )
    .bind(localpart.to_lowercase())
    .fetch_optional(state.pool())
    .await?;
    Ok(name.flatten().filter(|n| !n.trim().is_empty()))
}

/// The name shown for a local actor: its chat name, else its account's name.
pub(crate) async fn display_name(state: &ChatState, fid: &str) -> ChatResult<Option<String>> {
    match stored_profile(state, fid).await?.display_name {
        Some(name) => Ok(Some(name)),
        None => account_name(state, fid).await,
    }
}

pub(crate) async fn profile_value(state: &ChatState, fid: &str) -> ChatResult<Value> {
    let stored = stored_profile(state, fid).await?;
    let own_name = stored.display_name.is_some();
    let display_name = match stored.display_name {
        Some(name) => Some(name),
        None => account_name(state, fid).await?,
    };
    let from_account = !own_name && display_name.is_some();
    let mut value = json!({
        "fid": fid, "display_name": display_name, "avatar": stored.avatar, "bot": stored.bot,
        "bio": stored.bio, "banner": stored.banner,
        "created_at": account_created(state, fid).await?,
    });
    if from_account {
        value["name_from_account"] = json!(true);
    }
    if let Some(signed) = stored.signed {
        value["signed"] = serde_json::from_str(&signed)
            .map_err(|_| ChatError::new(ChatCode::Internal, "stored profile error"))?;
    }
    Ok(value)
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
    #[serde(default, deserialize_with = "double_option")]
    bio: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    banner: Option<Option<String>>,
}

/// Marks the image `id` as in use, at once, so that the sweep does not delete one that was
/// unused for long. `false` if there is none.
pub(crate) async fn use_image(pool: &sqlx::PgPool, id: &str) -> Result<bool, sqlx::Error> {
    let found =
        sqlx::query("UPDATE chat_images SET unused_since = NULL, was_used = true WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await?;
    Ok(found.rows_affected() > 0)
}

/// A public image of this provider must exist (spec §2.11.1).
async fn check_image(state: &ChatState, field: &str, id: &str) -> ChatResult<()> {
    if use_image(state.pool(), id).await? {
        Ok(())
    } else {
        Err(ChatError::validation(field, "unknown image"))
    }
}

/// A bio: 1 to 256 characters, line breaks allowed, no other control characters; empty clears.
fn check_bio(value: Option<&str>) -> ChatResult<Option<String>> {
    let Some(value) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    if value.chars().any(|c| c.is_control() && c != '\n') {
        return Err(ChatError::validation(
            "bio",
            "must not contain control characters",
        ));
    }
    util::text("bio", value, 1, MAX_BIO).map(Some)
}

async fn update_profile(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<ProfileBody>,
) -> ChatResult<Json<Value>> {
    caller.own()?;
    // The stored values: the account's name is shown in place of a missing chat name, but is
    // not copied into the chat profile.
    let mut stored = stored_profile(&state, &caller.fid).await?;
    if let Some(name) = &body.display_name {
        stored.display_name = util::optional_text("display_name", name.as_deref(), 32)?;
    }
    if let Some(a) = &body.avatar {
        let a = a.as_deref().map(picture::id);
        if let Some(id) = a {
            check_image(&state, "avatar", id).await?;
        }
        stored.avatar = a.map(str::to_owned);
    }
    if let Some(b) = &body.banner {
        let b = b.as_deref().map(picture::id);
        if let Some(id) = b {
            check_image(&state, "banner", id).await?;
        }
        stored.banner = b.map(str::to_owned);
    }
    if let Some(bio) = &body.bio {
        stored.bio = check_bio(bio.as_deref())?;
    }
    // What the actor signed is not the profile any more once a field is another.
    sqlx::query(
        "INSERT INTO chat_profiles AS p (fid, display_name, avatar, bio, banner) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (fid) DO UPDATE SET display_name = EXCLUDED.display_name, \
         avatar = EXCLUDED.avatar, bio = EXCLUDED.bio, banner = EXCLUDED.banner, \
         signed = CASE WHEN (p.display_name, p.avatar, p.bio, p.banner) IS NOT DISTINCT FROM \
         (EXCLUDED.display_name, EXCLUDED.avatar, EXCLUDED.bio, EXCLUDED.banner) \
         THEN p.signed END",
    )
    .bind(&caller.fid)
    .bind(&stored.display_name)
    .bind(&stored.avatar)
    .bind(&stored.bio)
    .bind(&stored.banner)
    .execute(state.pool())
    .await?;
    if body.avatar.is_some() {
        state.picture_changed();
    }
    announce_profile(&state, &caller.fid).await
}

/// `PUT /me/profile` (spec §2.11.7): the profile signed by the caller's client. It is kept as it
/// was sent, and the plain fields are set from it for the clients that do not read it.
async fn put_signed(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<Value>,
) -> ChatResult<Json<Value>> {
    caller.own()?;
    let bad = |e: String| ChatError::validation("statement", e);
    let signed = SignedProfile::from_wire(&body).map_err(|e| bad(e.to_string()))?;
    let st = signed.statement();
    if st.fid().to_string() != caller.fid {
        return Err(bad("fid is not the caller".into()));
    }
    st.check_time(u64::try_from(now_ms() / 1000).unwrap_or(0))
        .map_err(|e| bad(e.to_string()))?;
    let key = super::members::signer_key(
        &state,
        &caller.fid,
        st.session_id().as_str(),
        st.cert_serial(),
    )
    .await?;
    signed
        .verify_key(&key)
        .map_err(|e| ChatError::new(ChatCode::SignatureInvalid, e.to_string()))?;
    let fields = st.profile();
    let (avatar, banner) = (
        fields.avatar().map(picture::id),
        fields.banner().map(picture::id),
    );
    for (field, id) in [("avatar", avatar), ("banner", banner)] {
        if let Some(id) = id {
            check_image(&state, field, id).await?;
        }
    }
    let version = i64::try_from(st.version()).map_err(|e| bad(e.to_string()))?;
    let text = serde_json::to_string(&signed)
        .map_err(|_| ChatError::new(ChatCode::Internal, "cannot store the profile"))?;
    let stored = sqlx::query(
        "INSERT INTO chat_profiles AS p \
         (fid, display_name, avatar, bio, banner, signed, signed_version) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (fid) DO UPDATE SET display_name = EXCLUDED.display_name, \
         avatar = EXCLUDED.avatar, bio = EXCLUDED.bio, banner = EXCLUDED.banner, \
         signed = EXCLUDED.signed, signed_version = EXCLUDED.signed_version \
         WHERE p.signed_version IS NULL OR p.signed_version < EXCLUDED.signed_version",
    )
    .bind(&caller.fid)
    .bind(fields.display_name())
    .bind(avatar)
    .bind(fields.bio())
    .bind(banner)
    .bind(text)
    .bind(version)
    .execute(state.pool())
    .await?;
    if stored.rows_affected() == 0 {
        // The client may have no other way to know: `signed` is gone after a plain change.
        let last: Option<i64> =
            sqlx::query_scalar("SELECT signed_version FROM chat_profiles WHERE fid = $1")
                .bind(&caller.fid)
                .fetch_one(state.pool())
                .await?;
        return Err(ChatError::new(
            ChatCode::StaleProfile,
            "there was a profile with this version or a higher one",
        )
        .with("version", last));
    }
    state.picture_changed();
    announce_profile(&state, &caller.fid).await
}

/// Tells the actor's devices of the changed profile, and returns it.
async fn announce_profile(state: &ChatState, fid: &str) -> ChatResult<Json<Value>> {
    let profile = profile_value(state, fid).await?;
    // The actor's other devices show the new name and picture without a restart.
    let fid = fid.to_owned();
    state
        .publish(
            std::slice::from_ref(&fid),
            "profile.update",
            profile.clone(),
        )
        .await;
    Ok(Json(profile))
}

type SpaceRow = (
    String,
    String,
    String,
    String,
    i32,
    Option<String>,
    Option<String>,
    Option<String>,
    Vec<String>,
);

fn space_json(row: SpaceRow) -> Value {
    let (key, host, kind, id, position, name, color, folder, pinned) = row;
    let mut v = json!({ "key": key, "host": host, "kind": kind, "id": id, "position": position });
    for (field, value) in [("name", name), ("color", color), ("folder", folder)] {
        if let Some(value) = value {
            v[field] = json!(value);
        }
    }
    if !pinned.is_empty() {
        v["pinned"] = json!(pinned);
    }
    v
}

pub(crate) async fn space_values(state: &ChatState, fid: &str) -> ChatResult<Vec<Value>> {
    let rows: Vec<SpaceRow> = sqlx::query_as(
        "SELECT key, host, kind, id, position, name, color, folder, pinned FROM chat_spaces \
         WHERE fid = $1 ORDER BY position, key",
    )
    .bind(fid)
    .fetch_all(state.pool())
    .await?;
    Ok(rows.into_iter().map(space_json).collect())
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
    /// Folders only.
    #[serde(default)]
    name: Option<String>,
    /// Folders only: `#rrggbb`.
    #[serde(default)]
    color: Option<String>,
    /// Communities only: the ID of the folder the space sits in.
    #[serde(default)]
    folder: Option<String>,
    /// Communities only (v0.2): the channels the user pinned, in their order.
    #[serde(default)]
    pinned: Vec<String>,
}

fn is_hex_color(s: &str) -> bool {
    s.len() == 7
        && s.starts_with('#')
        && s[1..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Checks the shape of a space (spec §5.2). Folders are keyed `folder/<id>` with an empty
/// host, carry a name and a colour and never sit in another folder; only communities can sit
/// in a folder.
fn check_space(key: &str, body: &SpaceBody) -> ChatResult<()> {
    if !matches!(body.kind.as_str(), "community" | "dm" | "folder")
        || !super::ids::is_ulid(&body.id)
    {
        return Err(ChatError::validation(
            "kind",
            "kind must be community, dm or folder, id a ULID",
        ));
    }
    let expected = if body.kind == "folder" {
        if !body.host.is_empty() {
            return Err(ChatError::validation("host", "a folder has no host"));
        }
        format!("folder/{}", body.id)
    } else {
        format!("{}/{}", body.host, body.id)
    };
    if body.key != key || body.key != expected {
        return Err(ChatError::validation(
            "key",
            "must be <host>/<id> (folder/<id> for folders) and match the path",
        ));
    }
    if body.kind != "folder" && (body.name.is_some() || body.color.is_some()) {
        return Err(ChatError::validation(
            "name",
            "only folders have a name and a colour",
        ));
    }
    if body.kind != "community" && body.folder.is_some() {
        return Err(ChatError::validation(
            "folder",
            "only communities sit in a folder",
        ));
    }
    if !body.pinned.is_empty() && body.kind != "community" {
        return Err(ChatError::validation(
            "pinned",
            "only communities have pinned channels",
        ));
    }
    let mut seen = std::collections::HashSet::new();
    if body.pinned.len() > MAX_PINNED
        || body
            .pinned
            .iter()
            .any(|p| !super::ids::is_ulid(p) || !seen.insert(p))
    {
        return Err(ChatError::validation(
            "pinned",
            "at most 100 different channel IDs",
        ));
    }
    if let Some(name) = &body.name
        && name.chars().count() > MAX_FOLDER_NAME
    {
        return Err(ChatError::validation("name", "at most 32 characters"));
    }
    if body.color.as_deref().is_some_and(|c| !is_hex_color(c)) {
        return Err(ChatError::validation("color", "must be #rrggbb"));
    }
    Ok(())
}

async fn put_space(
    State(state): State<ChatState>,
    caller: Caller,
    Path(key): Path<String>,
    ChatJson(mut body): ChatJson<SpaceBody>,
) -> ChatResult<Json<Value>> {
    caller.own()?;
    check_space(&key, &body)?;
    body.name = body
        .name
        .map(|n| n.trim().to_owned())
        .filter(|n| !n.is_empty());
    if let Some(folder) = &body.folder {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM chat_spaces WHERE fid = $1 AND kind = 'folder' AND id = $2)",
        )
        .bind(&caller.fid)
        .bind(folder)
        .fetch_one(state.pool())
        .await?;
        if !exists {
            return Err(ChatError::validation("folder", "unknown folder"));
        }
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
    if body.kind == "folder" {
        let folders: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM chat_spaces WHERE fid = $1 AND kind = 'folder' AND key <> $2",
        )
        .bind(&caller.fid)
        .bind(&key)
        .fetch_one(state.pool())
        .await?;
        if folders >= MAX_FOLDERS {
            return Err(ChatError::limit("folders"));
        }
    }
    sqlx::query(
        "INSERT INTO chat_spaces (fid, key, host, kind, id, position, name, color, folder, pinned) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
         ON CONFLICT (fid, key) DO UPDATE SET position = EXCLUDED.position, \
         name = EXCLUDED.name, color = EXCLUDED.color, folder = EXCLUDED.folder, \
         pinned = EXCLUDED.pinned",
    )
    .bind(&caller.fid)
    .bind(&key)
    .bind(&body.host)
    .bind(&body.kind)
    .bind(&body.id)
    .bind(body.position)
    .bind(&body.name)
    .bind(&body.color)
    .bind(&body.folder)
    .bind(&body.pinned)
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
    let mut tx = state.pool().begin().await?;
    // Deleting a folder dissolves it: what was inside goes back to the top level.
    if let Some(id) = key.strip_prefix("folder/") {
        sqlx::query("UPDATE chat_spaces SET folder = NULL WHERE fid = $1 AND folder = $2")
            .bind(&caller.fid)
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("DELETE FROM chat_spaces WHERE fid = $1 AND key = $2")
        .bind(&caller.fid)
        .bind(&key)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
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
    // A block removes the blocked actor's pending items (spec §3.3.1).
    sqlx::query("DELETE FROM chat_inbox WHERE fid = $1 AND from_fid = $2")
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

/// Pictures decoded at once, over all uploads of the process: one may take some hundred MiB.
const DECODING_AT_ONCE: usize = 1;
/// Decodes the accounts of one other server may have waiting or running; an account has one.
const DECODES_PER_SERVER: usize = 3;
static DECODING: Semaphore = Semaphore::const_new(DECODING_AT_ONCE);
/// How long an upload waits for its turn.
const DECODING_WAIT: Duration = Duration::from_secs(20);

/// Runs `work`, which decodes an uploaded picture, off the async threads and in its turn. The
/// `claim` lasts as long as the work.
pub(crate) async fn decoding<T: Send + 'static>(
    claim: DecodeClaim,
    work: impl FnOnce() -> ChatResult<T> + Send + 'static,
) -> ChatResult<T> {
    in_turn(&DECODING, DECODING_WAIT, move || {
        let _claim = claim;
        work()
    })
    .await
}

async fn in_turn<T: Send + 'static>(
    turns: &'static Semaphore,
    wait: Duration,
    work: impl FnOnce() -> ChatResult<T> + Send + 'static,
) -> ChatResult<T> {
    let turn = tokio::time::timeout(wait, turns.acquire())
        .await
        .map_err(|_| ChatError::rate_limited(5))?
        .map_err(|_| ChatError::new(ChatCode::Internal, "image processing failed"))?;
    tokio::task::spawn_blocking(move || {
        // Held until the work ends, also when the caller has gone.
        let _turn = turn;
        work()
    })
    .await
    .map_err(|_| ChatError::new(ChatCode::Internal, "image processing failed"))?
}

/// The decodes waiting or running: whose, and their server if that is another one.
#[derive(Clone, Debug, Default)]
pub(crate) struct Decodes(Arc<Mutex<HashMap<String, Option<String>>>>);

/// One account's place in the queue, given up when dropped.
#[derive(Debug)]
pub(crate) struct DecodeClaim {
    decodes: Decodes,
    fid: String,
}

impl Decodes {
    /// Claims the place of `fid`, of `server` if that is another one. Refused at once, so that
    /// a few accounts cannot fill the queue.
    pub(crate) fn claim(&self, fid: &str, server: Option<String>) -> ChatResult<DecodeClaim> {
        let mut claimed = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let server_full = server.as_ref().is_some_and(|domain| {
            claimed.values().flatten().filter(|d| *d == domain).count() >= DECODES_PER_SERVER
        });
        if claimed.contains_key(fid) || server_full {
            return Err(ChatError::rate_limited(5));
        }
        claimed.insert(fid.to_owned(), server);
        Ok(DecodeClaim {
            decodes: self.clone(),
            fid: fid.to_owned(),
        })
    }
}

impl Drop for DecodeClaim {
    fn drop(&mut self) {
        self.decodes
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.fid);
    }
}

/// Whether decoding a JPEG of `size` pixels and `output` decoded bytes stays within bounds. A
/// progressive one also holds two bytes per pixel and component while it is decoded.
fn jpeg_fits(bytes: &[u8], size: (u32, u32), channels: u8, output: u64) -> bool {
    // The progressive frame marker, wherever it is: nothing that reads the file differently from
    // the decoder can miss it. Its header names the number of components.
    let components = bytes
        .windows(2)
        .enumerate()
        .filter(|(_, marker)| *marker == [0xff, 0xc2])
        .map(|(at, _)| match bytes.get(at + 9) {
            Some(&n @ 1..=4) => n.max(channels),
            _ => channels,
        })
        .max();
    let coefficients = components.map_or(0, |n| {
        u64::from(size.0) * u64::from(size.1) * u64::from(n) * 2
    });
    output + coefficients <= MAX_JPEG_NEED
}

/// Longest side of a stored public image (spec §5.12).
const MAX_IMAGE_SIDE: u32 = 1024;
/// Decoder limits: nobody needs a profile picture above 8192 px, and a small file can declare
/// a huge canvas (decompression bomb).
const MAX_DECODE_SIDE: u32 = 8192;
/// Room for 8192×8192 in RGB, or a 50 megapixel picture with alpha.
const MAX_DECODE_ALLOC: u64 = 192 * 1024 * 1024;
/// What decoding one JPEG may need, its coefficients included.
const MAX_JPEG_NEED: u64 = 512 * 1024 * 1024;

/// Decodes an uploaded PNG, JPEG or WebP (first frame), applies its orientation, scales it to
/// fit 1024 px and encodes it as lossless WebP. Nothing of the original container survives, so
/// EXIF, GPS and text chunks are gone, and anything that does not decode is rejected.
fn reencode(bytes: &[u8]) -> ChatResult<Vec<u8>> {
    reencode_to(bytes, MAX_IMAGE_SIDE)
}

/// [`reencode`] to fit `max_side` pixels instead of the public image limit.
pub(crate) fn reencode_to(bytes: &[u8], max_side: u32) -> ChatResult<Vec<u8>> {
    use image::{ImageDecoder, ImageEncoder, codecs::webp::WebPEncoder};
    let bad = |why: &str| ChatError::validation("body", why.to_owned());
    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|_| bad("not a PNG, JPEG or WebP image"))?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_DECODE_SIDE);
    limits.max_image_height = Some(MAX_DECODE_SIDE);
    limits.max_alloc = Some(MAX_DECODE_ALLOC);
    reader.limits(limits);
    let mut decoder = reader
        .into_decoder()
        .map_err(|_| bad("the image cannot be decoded or is too large"))?;
    // The limits above do not count the decoded picture itself.
    if decoder.total_bytes() > MAX_DECODE_ALLOC
        || (bytes.starts_with(&[0xFF, 0xD8])
            && !jpeg_fits(
                bytes,
                decoder.dimensions(),
                decoder.color_type().channel_count(),
                decoder.total_bytes(),
            ))
    {
        return Err(bad("the image cannot be decoded or is too large"));
    }
    let orientation = decoder.orientation().ok();
    let mut img = image::DynamicImage::from_decoder(decoder)
        .map_err(|_| bad("the image cannot be decoded"))?;
    if let Some(orientation) = orientation {
        img.apply_orientation(orientation);
    }
    if img.width() > max_side || img.height() > max_side {
        img = img.resize(max_side, max_side, image::imageops::FilterType::Lanczos3);
    }
    let mut out = Vec::new();
    let encoded = if img.color().has_alpha() {
        let rgba = img.to_rgba8();
        WebPEncoder::new_lossless(&mut out).write_image(
            &rgba,
            rgba.width(),
            rgba.height(),
            image::ExtendedColorType::Rgba8,
        )
    } else {
        let rgb = img.to_rgb8();
        WebPEncoder::new_lossless(&mut out).write_image(
            &rgb,
            rgb.width(),
            rgb.height(),
            image::ExtendedColorType::Rgb8,
        )
    };
    encoded.map_err(|_| ChatError::new(ChatCode::Internal, "image encoding failed"))?;
    Ok(out)
}

/// The content type of an image, judged by magic bytes (spec §5.12).
pub(crate) fn sniff(bytes: &[u8]) -> Option<&'static str> {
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
    state.limiter().check(
        &format!("image:{}", caller.fid),
        20,
        Duration::from_secs(60),
    )?;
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
    let claim = state
        .decodes()
        .claim(&caller.fid, util::foreign_domain(&state, &caller.fid))?;
    // Who is at a limit is told before the work; the count that holds is made with the insert.
    let mut tx = state.pool().begin().await?;
    check_image_count(&mut tx, &caller.fid).await?;
    check_server_image_count(&state, &mut tx, &caller.fid).await?;
    tx.rollback().await?;
    // Decoding is CPU work and the input is untrusted: off the async threads.
    let clean = decoding(claim, move || reencode(&body)).await?;
    let id = ulid();
    let mut tx = state.pool().begin().await?;
    check_image_count(&mut tx, &caller.fid).await?;
    check_server_image_count(&state, &mut tx, &caller.fid).await?;
    sqlx::query("INSERT INTO chat_images (id, owner, content_type, data, created_at) VALUES ($1, $2, $3, $4, $5)")
        .bind(&id)
        .bind(&caller.fid)
        .bind("image/webp")
        .bind(clean)
        .bind(now_ms())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

/// Refuses another image to an owner at [`MAX_IMAGES`]. It counts those in use, and for a day
/// those not used yet; replaced ones are kept for a while ([`sweep_images`]) and do not count.
/// Emoji and stickers have limits of their own (§2.16) and do not count either.
async fn check_image_count(db: &mut PgConnection, owner: &str) -> ChatResult<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("images:{owner}"))
        .execute(&mut *db)
        .await?;
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat_images i WHERE owner = $1 \
         AND (unused_since IS NULL OR created_at > $2) \
         AND NOT EXISTS (SELECT 1 FROM chat_emoji e WHERE e.id = i.id) \
         AND NOT EXISTS (SELECT 1 FROM chat_stickers s WHERE s.id = i.id)",
    )
    .bind(owner)
    .bind(now_ms() - DAY_MS)
    .fetch_one(db)
    .await?;
    if count >= MAX_IMAGES {
        return Err(ChatError::limit("images"));
    }
    Ok(())
}

/// Refuses another image to the actors of another server that together keep as many as one
/// server may. Every stored one counts, also those nothing refers to: they are kept here for a
/// while. Call it after [`check_image_count`], so that the two locks are taken in one order.
async fn check_server_image_count(
    state: &ChatState,
    db: &mut PgConnection,
    owner: &str,
) -> ChatResult<()> {
    let limit = i64::try_from(state.settings().max_images_per_server).unwrap_or(i64::MAX);
    let Some(domain) = util::foreign_domain(state, owner).filter(|_| limit > 0) else {
        return Ok(());
    };
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("server-images:{domain}"))
        .execute(&mut *db)
        .await?;
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat_images i \
         WHERE split_part(split_part(lower(owner), '@', 2), ':', 1) = $1 \
         AND NOT EXISTS (SELECT 1 FROM chat_emoji e WHERE e.id = i.id) \
         AND NOT EXISTS (SELECT 1 FROM chat_stickers s WHERE s.id = i.id)",
    )
    .bind(domain)
    .fetch_one(db)
    .await?;
    if count >= limit {
        return Err(ChatError::limit("images of your server"));
    }
    Ok(())
}

/// The images whose use the sweep looks at: a day old, as a new one is set only after it was
/// uploaded, and neither emoji nor sticker.
const SWEPT_IMAGES: &str = "i.created_at < $1 \
    AND NOT EXISTS (SELECT 1 FROM chat_emoji e WHERE e.id = i.id) \
    AND NOT EXISTS (SELECT 1 FROM chat_stickers s WHERE s.id = i.id)";

/// Notes since when nothing current refers to a public image (§5.12), and deletes those for
/// which that is [`UNUSED_IMAGE_MS`], or a day after the upload if nothing ever did. Every
/// column that can name an image of this server has to be listed here; in JSON and URLs every
/// ID counts. It reads all messages: run it rarely.
pub(crate) async fn sweep_images(state: &ChatState) -> ChatResult<()> {
    let now = now_ms();
    let any: bool = sqlx::query_scalar(&format!(
        "SELECT EXISTS (SELECT 1 FROM chat_images i WHERE {SWEPT_IMAGES})"
    ))
    .bind(now - DAY_MS)
    .fetch_one(state.pool())
    .await?;
    if !any {
        return Ok(());
    }
    // A join, not `NOT IN`: that goes through the whole list once per image.
    sqlx::query(&format!(
        "UPDATE chat_images t SET unused_since = CASE WHEN c.used THEN NULL ELSE $2::bigint END, \
             was_used = t.was_used OR c.used \
         FROM (SELECT i.id, u.id IS NOT NULL AS used FROM chat_images i LEFT JOIN ( \
             SELECT DISTINCT r.id FROM ( \
                 SELECT icon AS id FROM chat_communities \
                 UNION ALL SELECT banner FROM chat_communities \
                 UNION ALL SELECT icon FROM chat_channels \
                 UNION ALL SELECT avatar FROM chat_profiles \
                 UNION ALL SELECT banner FROM chat_profiles \
                 UNION ALL SELECT split_part(avatar, '.', 1) FROM personas \
                 UNION ALL SELECT split_part(banner, '.', 1) FROM personas \
                 UNION ALL SELECT m[1] FROM ( \
                     SELECT persona::text AS t FROM chat_members WHERE persona IS NOT NULL \
                     UNION ALL SELECT persona::text FROM chat_dm_recipients WHERE persona IS NOT NULL \
                     UNION ALL SELECT request::text FROM chat_inbox WHERE request IS NOT NULL \
                     UNION ALL SELECT item::text FROM chat_dm_request_reports \
                     UNION ALL SELECT evidence::text FROM chat_reports \
                     UNION ALL SELECT avatar_url FROM chat_webhooks WHERE avatar_url IS NOT NULL \
                     UNION ALL SELECT DISTINCT webhook->>'avatar_url' FROM chat_messages \
                         WHERE webhook->>'avatar_url' IS NOT NULL \
                 ) texts, regexp_matches(texts.t, '[0-9A-HJKMNP-TV-Z]{{26}}', 'g') AS m \
             ) r WHERE r.id IS NOT NULL \
         ) u ON u.id = i.id WHERE {SWEPT_IMAGES}) c \
         WHERE t.id = c.id AND ((t.unused_since IS NOT NULL) = c.used OR (c.used AND NOT t.was_used))"
    ))
    .bind(now - DAY_MS)
    .bind(now)
    .execute(state.pool())
    .await?;
    // Checked again on the row itself: one that was taken into use meanwhile stays.
    sqlx::query(
        "DELETE FROM chat_images WHERE unused_since < $1 \
         OR (unused_since IS NOT NULL AND NOT was_used AND created_at < $2)",
    )
    .bind(now - UNUSED_IMAGE_MS)
    .bind(now - DAY_MS)
    .execute(state.pool())
    .await?;
    Ok(())
}

// Whether a community `c` shows image `i`.
const SHOWS: &str = "(c.icon = i.id OR c.banner = i.id \
    OR EXISTS (SELECT 1 FROM chat_emoji e WHERE e.id = i.id AND e.community_id = c.id) \
    OR EXISTS (SELECT 1 FROM chat_stickers s WHERE s.id = i.id AND s.community_id = c.id) \
    OR EXISTS (SELECT 1 FROM chat_channels h WHERE h.icon = i.id AND h.community_id = c.id))";

async fn image(State(state): State<ChatState>, Path(id): Path<String>) -> ChatResult<Response> {
    // A reader that does not know references with a hash (§2.11.8) asks for the whole of one.
    let id = picture::id(&id);
    let row: (String, Vec<u8>) =
        // Not the pictures of a closed community, unless they are shown elsewhere too.
        sqlx::query_as(&format!(
            "SELECT content_type, data FROM chat_images i WHERE id = $1 AND (\
             NOT EXISTS (SELECT 1 FROM chat_communities c WHERE c.closed_at IS NOT NULL AND {SHOWS}) \
             OR EXISTS (SELECT 1 FROM chat_communities c WHERE c.closed_at IS NULL AND {SHOWS}) \
             OR EXISTS (SELECT 1 FROM chat_profiles p WHERE p.avatar = i.id OR p.banner = i.id) \
             OR EXISTS (SELECT 1 FROM personas p WHERE split_part(p.avatar, '.', 1) = i.id \
                OR split_part(p.banner, '.', 1) = i.id))"
        ))
            .bind(id)
            .fetch_optional(state.pool())
            .await?
            .ok_or_else(ChatError::not_found)?;
    Response::builder()
        .header(header::CONTENT_TYPE, row.0)
        .header(header::CACHE_CONTROL, "public, max-age=31536000, immutable")
        .body(Body::from(row.1))
        .map_err(|_| ChatError::new(ChatCode::Internal, "response error"))
}

async fn post_inbox(
    State(state): State<ChatState>,
    caller: Caller,
    Path(fid): Path<String>,
    ChatJson(body): ChatJson<super::dm_requests::InboxBody>,
) -> ChatResult<StatusCode> {
    let recipient = util::fid("fid", &fid)?;
    if !is_local(&state, &recipient) {
        return Err(ChatError::not_found());
    }
    super::dm_requests::deliver(&state, &caller, &recipient, body).await
}

#[derive(sqlx::FromRow)]
struct InboxRow {
    id: String,
    from_fid: String,
    kind: String,
    host: String,
    channel_id: String,
    channel_type: String,
    created_at: i64,
    ignored: bool,
    request: Option<Value>,
}

async fn inbox(
    State(state): State<ChatState>,
    caller: Caller,
    Query(page): Query<Page>,
) -> ChatResult<Json<Value>> {
    caller.own()?;
    let limit = page.limit(50, 100)?;
    let after = page.after.clone().unwrap_or_default();
    let rows: Vec<InboxRow> = sqlx::query_as(
        "SELECT id, from_fid, kind, host, channel_id, channel_type, created_at, ignored, request \
         FROM chat_inbox WHERE fid = $1 AND id > $2 ORDER BY id LIMIT $3",
    )
    .bind(&caller.fid)
    .bind(&after)
    .bind(limit + 1)
    .fetch_all(state.pool())
    .await?;
    let more = i64::try_from(rows.len()).unwrap_or(0) > limit;
    let mut items: Vec<Value> = Vec::new();
    let page = &rows[..rows.len().min(usize::try_from(limit).unwrap_or(50))];
    for r in page {
        // Taken before hosts were checked: no client shows it, so nobody could delete it.
        if !super::dm_requests::is_address(&r.host) {
            sqlx::query("DELETE FROM chat_inbox WHERE id = $1")
                .bind(&r.id)
                .execute(state.pool())
                .await?;
            continue;
        }
        items.push(
            super::dm_requests::item_json(
                &state,
                &r.id,
                &r.from_fid,
                &r.kind,
                &r.host,
                &r.channel_id,
                &r.channel_type,
                r.created_at,
                r.ignored,
                r.request.as_ref(),
            )
            .await?,
        );
    }
    let next = if more {
        page.last().map(|r| r.id.clone())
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

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use tokio::sync::Semaphore;

    use super::{DECODING_AT_ONCE, Decodes, in_turn, jpeg_fits, reencode};
    use crate::chat::ChatCode;

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn only_so_many_pictures_are_decoded_at_once() {
        static TURNS: Semaphore = Semaphore::const_new(DECODING_AT_ONCE);
        let running = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let tasks: Vec<_> = (0..6)
            .map(|_| {
                let (running, most) = (running.clone(), most.clone());
                tokio::spawn(in_turn(&TURNS, Duration::from_secs(30), move || {
                    most.fetch_max(running.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(50));
                    running.fetch_sub(1, Ordering::SeqCst);
                    Ok(())
                }))
            })
            .collect();
        for task in tasks {
            task.await.unwrap().unwrap();
        }
        assert_eq!(most.load(Ordering::SeqCst), DECODING_AT_ONCE);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_caller_that_leaves_does_not_free_its_turn_while_the_work_goes_on() {
        static TURNS: Semaphore = Semaphore::const_new(1);
        let (started, has_started) = tokio::sync::oneshot::channel();
        let (finish, finished) = std::sync::mpsc::channel::<()>();
        let caller = tokio::spawn(in_turn(&TURNS, Duration::from_secs(30), move || {
            started.send(()).unwrap();
            let _ = finished.recv_timeout(Duration::from_secs(30));
            Ok(())
        }));
        has_started.await.unwrap();
        caller.abort();
        assert!(caller.await.is_err());
        let refused = in_turn(&TURNS, Duration::from_millis(50), || Ok(()))
            .await
            .unwrap_err();
        assert_eq!(refused.code(), ChatCode::RateLimited);
        finish.send(()).unwrap();
        in_turn(&TURNS, Duration::from_secs(30), || Ok(()))
            .await
            .unwrap();
    }

    /// A PNG that only says how big it is.
    fn png_header(side: u32, bit_depth: u8, color_type: u8) -> Vec<u8> {
        fn chunk(out: &mut Vec<u8>, kind: [u8; 4], data: &[u8]) {
            out.extend(u32::try_from(data.len()).unwrap().to_be_bytes());
            let start = out.len();
            out.extend(kind);
            out.extend(data);
            let mut crc = !0u32;
            for &b in &out[start..] {
                crc ^= u32::from(b);
                for _ in 0..8 {
                    crc = (crc >> 1) ^ (0xedb8_8320 * (crc & 1));
                }
            }
            out.extend((!crc).to_be_bytes());
        }
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = [side.to_be_bytes(), side.to_be_bytes()].concat();
        ihdr.extend([bit_depth, color_type, 0, 0, 0]);
        chunk(&mut out, *b"IHDR", &ihdr);
        chunk(&mut out, *b"IDAT", &[0x78, 0x9c]);
        chunk(&mut out, *b"IEND", &[]);
        out
    }

    #[test]
    fn a_picture_that_would_need_too_much_memory_is_refused_before_it_is_decoded() {
        // 512 MiB decoded, within the sides that are allowed.
        let err = reencode(&png_header(8192, 16, 6)).unwrap_err();
        assert!(format!("{err:?}").contains("too large"), "{err:?}");
    }

    #[test]
    fn an_account_has_one_decode_and_a_server_three() {
        let decodes = Decodes::default();
        let server = || Some("far.example".to_owned());
        let first = decodes.claim("a@far.example", server()).unwrap();
        let err = decodes.claim("a@far.example", server()).unwrap_err();
        assert_eq!(err.code(), ChatCode::RateLimited);
        let _b = decodes.claim("b@far.example", server()).unwrap();
        let _c = decodes.claim("c@far.example", server()).unwrap();
        assert!(decodes.claim("d@far.example:1", server()).is_err());
        // People of this server are not counted together.
        let _locals: Vec<_> = (0..8)
            .map(|n| decodes.claim(&format!("u{n}@here.example"), None).unwrap())
            .collect();
        drop(first);
        assert!(decodes.claim("d@far.example", server()).is_ok());
    }

    /// The start of a JPEG: the frame header with marker `sof`.
    fn jpeg_frame(sof: u8, width: u16, height: u16, components: u8) -> Vec<u8> {
        let mut out = vec![0xff, 0xd8, 0xff, sof, 0, 8 + 3 * components, 8];
        out.extend(height.to_be_bytes());
        out.extend(width.to_be_bytes());
        out.push(components);
        for n in 0..components {
            out.extend([n + 1, 0x11, 0]);
        }
        out
    }

    #[test]
    fn a_progressive_jpeg_counts_its_coefficients_too() {
        let fits = |sof, w: u16, h: u16| {
            let output = u64::from(w) * u64::from(h) * 3;
            jpeg_fits(&jpeg_frame(sof, w, h, 3), (w.into(), h.into()), 3, output)
        };
        // A 50 megapixel photo.
        assert!(fits(0xc2, 8160, 6120));
        assert!(fits(0xc0, 8192, 8192));
        assert!(!fits(0xc2, 8192, 8192));
    }
}
