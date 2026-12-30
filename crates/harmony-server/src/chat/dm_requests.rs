// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! DM message requests (spec §3.3.1, §4.3.8, §5.2, §5.6, §5.13), the provider's part.
//!
//! A DM from someone the recipient has not agreed to hear from is a request. The recipient's
//! provider alone decides: it applies the recipient's settings to every item, whether it comes
//! from its own users or from another server, and stores the item as `dm` (the recipient's client
//! accepts it itself) or `dm.request` (shown in the requests list). It also holds the actors' DM
//! request keys and the consent they gave, and rate-limits senders.

use std::time::Duration;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, patch, post, put},
};
use harmony_e2ee::dm_request::{KEM_NAME, MAX_SEALED, RequestKeyStatement};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{
    auth::{Caller, ChatJson},
    certs::CertLookup,
    error::{ChatCode, ChatError, ChatResult},
    ids::{is_ulid, now_ms, ulid},
    profile,
    state::ChatState,
    util,
};

/// The values of `dm_from` (spec §5.6). `friends` is reserved.
const DM_FROM: [&str; 3] = ["nobody", "community", "anyone"];
/// Size of an X-Wing public key (ML-KEM-768 and X25519).
const PUBLIC_KEY_LEN: usize = 1216;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/me/request-key", put(put_request_key))
        .route("/actors/{fid}/request-key", get(get_request_key))
        .route("/me/dm-settings", get(get_settings).put(put_settings))
        .route("/me/dm-settings/communities/{id}", put(put_community))
        .route("/inbox/{key}", patch(patch_item))
        .route("/inbox/{key}/accept", post(accept_item))
        .route("/inbox/{key}/report", post(report_item))
}

/// The waiting requests of strangers that one other server may hold of one recipient's.
const MAX_REQUESTS_PER_SERVER: i64 = 50;
/// How long a request of a stranger waits.
const REQUEST_TTL_MS: i64 = 30 * 24 * 3_600_000;

/// Removes the requests of strangers that nobody answered in [`REQUEST_TTL_MS`].
pub(crate) async fn sweep(state: &ChatState) -> ChatResult<()> {
    sqlx::query(
        "DELETE FROM chat_inbox i WHERE kind = 'dm.request' AND created_at < $1 \
         AND NOT EXISTS (SELECT 1 FROM chat_dm_consent c WHERE c.fid = i.fid AND c.peer = i.from_fid)",
    )
    .bind(now_ms() - REQUEST_TTL_MS)
    .execute(state.pool())
    .await?;
    Ok(())
}

fn is_local(state: &ChatState, fid: &str) -> bool {
    fid.rsplit_once('@')
        .is_some_and(|(_, domain)| domain.eq_ignore_ascii_case(state.host()))
}

// ----- consent and the decision ---------------------------------------------------------------

/// Records that `fid` agrees to hear from `peer` (an accepted request, or `fid` wrote first).
pub(crate) async fn record_consent(
    state: &ChatState,
    fid: &str,
    peer: &str,
    source: &str,
) -> ChatResult<()> {
    sqlx::query(
        "INSERT INTO chat_dm_consent (fid, peer, source, created_at) VALUES ($1, $2, $3, $4) \
         ON CONFLICT DO NOTHING",
    )
    .bind(fid)
    .bind(peer)
    .bind(source)
    .bind(now_ms())
    .execute(state.pool())
    .await?;
    Ok(())
}

async fn dm_from(state: &ChatState, fid: &str) -> ChatResult<String> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT dm_from FROM chat_dm_settings WHERE fid = $1")
            .bind(fid)
            .fetch_optional(state.pool())
            .await?;
    Ok(value.unwrap_or_else(|| "nobody".to_owned()))
}

/// Whether an item from `sender` skips the requests list (spec §3.3.1, rules 2 to 4; blocks
/// are handled before).
async fn skips_request(state: &ChatState, recipient: &str, sender: &str) -> ChatResult<bool> {
    let pool = state.pool();
    let consent: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM chat_dm_consent WHERE fid = $1 AND peer = $2) \
         OR EXISTS (SELECT 1 FROM chat_invite_uses u JOIN chat_invites i ON i.code = u.code \
                    WHERE i.kind = 'dm' AND i.inviter = $1 AND u.fid = $2)",
    )
    .bind(recipient)
    .bind(sender)
    .fetch_one(pool)
    .await?;
    if consent {
        return Ok(true);
    }
    let setting = dm_from(state, recipient).await?;
    if setting == "anyone" {
        return Ok(true);
    }
    let shared: Vec<String> = sqlx::query_scalar(
        "SELECT a.community_id FROM chat_members a JOIN chat_members b \
         ON a.community_id = b.community_id WHERE a.fid = $1 AND b.fid = $2 AND NOT EXISTS \
         (SELECT 1 FROM chat_communities c WHERE c.id = a.community_id AND c.closed_at IS NOT NULL)",
    )
    .bind(recipient)
    .bind(sender)
    .fetch_all(pool)
    .await?;
    for community in shared {
        let explicit: Option<bool> = sqlx::query_scalar(
            "SELECT allow FROM chat_dm_community_allow WHERE fid = $1 AND community_id = $2",
        )
        .bind(recipient)
        .bind(&community)
        .fetch_optional(pool)
        .await?;
        if explicit.unwrap_or(setting == "community") {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Messages the creator of a DM may send while nobody else has accepted it (spec §3.3.1).
const MESSAGES_WHILE_PENDING: i64 = 1;

/// Whether `sender` has sent what a DM takes while nobody else has accepted it.
pub(crate) async fn request_is_full(
    state: &ChatState,
    channel: &super::model::ChannelRow,
    sender: &str,
) -> ChatResult<bool> {
    if !channel.is_dm() {
        return Ok(false);
    }
    let others_accepted: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM chat_dm_recipients WHERE channel_id = $1 AND accepted AND fid <> $2)",
    )
    .bind(&channel.id)
    .bind(sender)
    .fetch_one(state.pool())
    .await?;
    if others_accepted {
        return Ok(false);
    }
    let sent: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat_messages WHERE channel_id = $1 AND author = $2 AND kind = 'message'",
    )
    .bind(&channel.id)
    .bind(sender)
    .fetch_one(state.pool())
    .await?;
    Ok(sent >= MESSAGES_WHILE_PENDING)
}

/// A DM nobody but the sender has accepted takes one message, so a request cannot become a stream.
pub(crate) async fn check_request_limit(
    state: &ChatState,
    channel: &super::model::ChannelRow,
    sender: &str,
) -> ChatResult<()> {
    if request_is_full(state, channel, sender).await? {
        return Err(ChatError::new(
            ChatCode::DmRequestPending,
            "the recipient has not accepted this conversation yet",
        ));
    }
    Ok(())
}

// ----- inbox items ----------------------------------------------------------------------------

#[derive(Deserialize)]
pub(crate) struct InboxBody {
    kind: String,
    host: String,
    channel_id: String,
    #[serde(default)]
    channel_type: Option<String>,
    #[serde(default)]
    request: Option<Value>,
}

fn check_sealed(request: &Value) -> ChatResult<()> {
    let bad = || ChatError::validation("request", "must be a sealed request");
    let obj = request.as_object().ok_or_else(bad)?;
    let key_id = obj.get("key_id").and_then(Value::as_str).ok_or_else(bad)?;
    let text = |k: &str| obj.get(k).and_then(Value::as_str).ok_or_else(bad);
    let (kem, ct) = (text("kem_output")?, text("ciphertext")?);
    if !is_ulid(key_id) || kem.is_empty() || ct.is_empty() {
        return Err(bad());
    }
    // The limit counts bytes of the sealed request, base64url inflates by a third.
    if (kem.len() + ct.len()) * 3 / 4 > MAX_SEALED {
        return Err(ChatError::validation(
            "request",
            "the sealed request is too large",
        ));
    }
    if obj.len() != 3 {
        return Err(bad());
    }
    Ok(())
}

/// Whether `host` is a domain with an optional port: it is shown to the recipient.
pub(super) fn is_address(host: &str) -> bool {
    host.len() <= 253 && harmony_core::fid::split_host(&host.to_ascii_lowercase()).is_ok()
}

/// `POST /inbox/{fid}` (spec §5.13): somebody started a DM with `recipient`.
pub(crate) async fn deliver(
    state: &ChatState,
    caller: &Caller,
    recipient: &str,
    body: InboxBody,
) -> ChatResult<StatusCode> {
    if !matches!(body.kind.as_str(), "dm" | "dm.request")
        || !is_ulid(&body.channel_id)
        || !is_address(&body.host)
    {
        return Err(ChatError::validation(
            "kind",
            "must be a dm or dm.request item with host and channel_id",
        ));
    }
    let channel_type = body.channel_type.as_deref().unwrap_or("dm");
    if !matches!(channel_type, "dm" | "group_dm") {
        return Err(ChatError::validation(
            "channel_type",
            "must be dm or group_dm",
        ));
    }
    if let Some(request) = &body.request {
        check_sealed(request)?;
    }
    // An item about a DM of this server must name a real one that holds both of them.
    if body.host.eq_ignore_ascii_case(state.host()) {
        let both: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM chat_dm_recipients WHERE channel_id = $1 AND fid = ANY($2)",
        )
        .bind(&body.channel_id)
        .bind(vec![caller.fid.clone(), recipient.to_owned()])
        .fetch_one(state.pool())
        .await?;
        if both != 2 {
            return Err(ChatError::not_found());
        }
    }
    let settings = state.settings();
    let hour = Duration::from_secs(3600);
    // The sender's own limit first: who is over it makes no key for one more recipient.
    state.limiter().check(
        &format!("dmreq:{}", caller.fid),
        settings.dm_request_per_sender_hour as usize,
        hour,
    )?;
    state
        .limiter()
        .check(&format!("inbox:{}:{recipient}", caller.fid), 20, hour)?;
    // The server, whatever port it says it is on.
    let server = util::foreign_domain(state, &caller.fid);
    if let Some(domain) = &server {
        state.limiter().check(
            &format!("dmreq-srv:{domain}"),
            settings.dm_request_per_server_hour as usize,
            hour,
        )?;
    }
    let blocked: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM chat_blocks WHERE fid = $1 AND blocked = $2)",
    )
    .bind(recipient)
    .bind(&caller.fid)
    .fetch_one(state.pool())
    .await?;
    if blocked {
        // Dropped silently: the sender must not learn about the block.
        return Ok(StatusCode::ACCEPTED);
    }
    let direct = skips_request(state, recipient, &caller.fid).await?;
    // The provider, not the sender, says which kind it is.
    let kind = if direct { "dm" } else { "dm.request" };
    // One request at a time per recipient, or those that arrive together pass the caps.
    let mut tx = state.pool().begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("inbox:{recipient}"))
        .execute(&mut *tx)
        .await?;
    // One request per conversation: a newer one takes the place of the one that waits, so it
    // needs no room. Whatever host it names, the sender and the channel say which it is.
    if !direct {
        let waiting: Option<(String, String, i64, bool, Option<Value>)> = sqlx::query_as(
            "UPDATE chat_inbox SET request = COALESCE($4, request), \
                 host = CASE WHEN $4 IS NULL AND request IS NOT NULL THEN host ELSE $5 END \
             WHERE id = (SELECT id FROM chat_inbox WHERE fid = $1 AND from_fid = $2 \
                 AND channel_id = $3 AND kind = 'dm.request' ORDER BY created_at, id LIMIT 1) \
             RETURNING id, host, created_at, ignored, request",
        )
        .bind(recipient)
        .bind(&caller.fid)
        .bind(&body.channel_id)
        .bind(&body.request)
        .bind(&body.host)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some((id, host, at, ignored, request)) = waiting {
            tx.commit().await?;
            let item = item_json(
                state,
                &id,
                &caller.fid,
                kind,
                &host,
                &body.channel_id,
                channel_type,
                at,
                ignored,
                request.as_ref(),
            )
            .await?;
            state
                .publish(&[recipient.to_owned()], "inbox.item", item)
                .await;
            return Ok(StatusCode::ACCEPTED);
        }
    }
    // Each kind has its own places, or strangers' requests would shut out everybody else; and
    // strangers cannot fill the direct ones for somebody the recipient knows.
    let (waiting, from_sender, known): (i64, i64, bool) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE from_fid = $2), \
             EXISTS (SELECT 1 FROM chat_dm_consent WHERE fid = $1 AND peer = $2) \
         FROM chat_inbox WHERE fid = $1 AND kind = $3",
    )
    .bind(recipient)
    .bind(&caller.fid)
    .bind(kind)
    .fetch_one(&mut *tx)
    .await?;
    let full = waiting >= i64::from(settings.dm_requests_pending_max);
    let too_many = from_sender >= i64::from(settings.dm_request_per_sender_hour);
    // One server holds only a part of the places for strangers' requests.
    let server_full = match &server {
        Some(domain) if !direct && !known => {
            let held: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM chat_inbox i WHERE fid = $1 AND kind = 'dm.request' \
                 AND split_part(split_part(lower(from_fid), '@', 2), ':', 1) = $2 \
                 AND NOT EXISTS (SELECT 1 FROM chat_dm_consent c \
                     WHERE c.fid = i.fid AND c.peer = i.from_fid)",
            )
            .bind(recipient)
            .bind(domain)
            .fetch_one(&mut *tx)
            .await?;
            held >= MAX_REQUESTS_PER_SERVER
        }
        _ => false,
    };
    if (full && !known) || (direct && too_many) || server_full {
        // Dropped quietly (§3.3.1): the answer does not say what the recipient has waiting.
        return Ok(StatusCode::ACCEPTED);
    }
    let request = (!direct).then_some(body.request).flatten();
    let id = ulid();
    let now = now_ms();
    sqlx::query(
        "INSERT INTO chat_inbox (id, fid, from_fid, kind, host, channel_id, created_at, channel_type, request) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(&id)
    .bind(recipient)
    .bind(&caller.fid)
    .bind(kind)
    .bind(&body.host)
    .bind(&body.channel_id)
    .bind(now)
    .bind(channel_type)
    .bind(&request)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let item = item_json(
        state,
        &id,
        &caller.fid,
        kind,
        &body.host,
        &body.channel_id,
        channel_type,
        now,
        false,
        request.as_ref(),
    )
    .await?;
    state
        .publish(&[recipient.to_owned()], "inbox.item", item)
        .await;
    Ok(StatusCode::ACCEPTED)
}

/// An inbox item as the recipient's devices see it (spec §5.13).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn item_json(
    state: &ChatState,
    id: &str,
    from: &str,
    kind: &str,
    host: &str,
    channel_id: &str,
    channel_type: &str,
    created_at: i64,
    ignored: bool,
    request: Option<&Value>,
) -> ChatResult<Value> {
    let mut item = json!({
        "id": id, "from": from, "kind": kind, "host": host, "channel_id": channel_id,
        "channel_type": channel_type, "created_at": created_at, "ignored": ignored,
        "request": request,
    });
    // The sender's profile comes with the item only for senders of this server, so that the
    // recipient's client never has to ask the sender's server about a request. A sender who
    // presents a persona in the DM, if it is here, shows nothing of the account.
    let persona = host.eq_ignore_ascii_case(state.host())
        && sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM chat_dm_recipients \
             WHERE channel_id = $1 AND fid = $2 AND persona IS NOT NULL)",
        )
        .bind(channel_id)
        .bind(from)
        .fetch_one(state.pool())
        .await?;
    if is_local(state, from) && !persona {
        let p = profile::profile_value(state, from).await?;
        item["from_profile"] = json!({ "display_name": p["display_name"], "avatar": p["avatar"] });
    }
    Ok(item)
}

/// `PATCH /inbox/{id}`: ignore or un-ignore a request.
async fn patch_item(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    ChatJson(body): ChatJson<Map<String, Value>>,
) -> ChatResult<StatusCode> {
    caller.own()?;
    let ignored = body
        .get("ignored")
        .and_then(Value::as_bool)
        .ok_or_else(|| ChatError::validation("ignored", "must be a boolean"))?;
    // With the other items the sender has waiting for the same conversation.
    let changed = sqlx::query(
        "UPDATE chat_inbox i SET ignored = $3 FROM chat_inbox t WHERE t.id = $1 AND t.fid = $2 \
         AND i.fid = t.fid AND i.from_fid = t.from_fid AND i.channel_id = t.channel_id",
    )
    .bind(&id)
    .bind(&caller.fid)
    .bind(ignored)
    .execute(state.pool())
    .await?
    .rows_affected();
    if changed == 0 {
        return Err(ChatError::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /inbox/{id}/accept`: the recipient agrees to hear from the sender (spec §3.3.1).
async fn accept_item(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ChatResult<StatusCode> {
    caller.own()?;
    // With the other items the sender has waiting for the same conversation.
    let from: Option<String> = sqlx::query_scalar(
        "DELETE FROM chat_inbox i USING chat_inbox t WHERE t.id = $1 AND t.fid = $2 \
         AND i.fid = t.fid AND i.from_fid = t.from_fid AND i.channel_id = t.channel_id \
         RETURNING i.from_fid",
    )
    .bind(&id)
    .bind(&caller.fid)
    .fetch_optional(state.pool())
    .await?;
    let from = from.ok_or_else(ChatError::not_found)?;
    record_consent(&state, &caller.fid, &from, "accepted").await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
struct ReportBody {
    #[serde(default)]
    note: Option<String>,
}

/// `POST /inbox/{id}/report`: keeps the item with its sealed payload for the operator.
async fn report_item(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    ChatJson(body): ChatJson<ReportBody>,
) -> ChatResult<StatusCode> {
    caller.own()?;
    let row: Option<(String, String, String, String, String, i64, Option<Value>)> = sqlx::query_as(
        "SELECT from_fid, kind, host, channel_id, channel_type, created_at, request \
             FROM chat_inbox WHERE id = $1 AND fid = $2",
    )
    .bind(&id)
    .bind(&caller.fid)
    .fetch_optional(state.pool())
    .await?;
    let (from, kind, host, channel_id, channel_type, at, request) =
        row.ok_or_else(ChatError::not_found)?;
    let note = util::optional_text("note", body.note.as_deref(), 1000)?;
    let item = json!({
        "id": id, "from": from, "kind": kind, "host": host, "channel_id": channel_id,
        "channel_type": channel_type, "created_at": at, "request": request,
    });
    sqlx::query(
        "INSERT INTO chat_dm_request_reports (id, reporter, from_fid, item, note, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(ulid())
    .bind(&caller.fid)
    .bind(&from)
    .bind(item)
    .bind(note)
    .bind(now_ms())
    .execute(state.pool())
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ----- settings -------------------------------------------------------------------------------

async fn settings_json(state: &ChatState, fid: &str) -> ChatResult<Value> {
    let rows: Vec<(String, bool)> = sqlx::query_as(
        "SELECT community_id, allow FROM chat_dm_community_allow WHERE fid = $1 ORDER BY community_id",
    )
    .bind(fid)
    .fetch_all(state.pool())
    .await?;
    let communities: Map<String, Value> = rows.into_iter().map(|(c, a)| (c, json!(a))).collect();
    Ok(json!({ "dm_from": dm_from(state, fid).await?, "communities": communities }))
}

async fn get_settings(State(state): State<ChatState>, caller: Caller) -> ChatResult<Json<Value>> {
    caller.own()?;
    Ok(Json(settings_json(&state, &caller.fid).await?))
}

#[derive(Deserialize)]
struct SettingsBody {
    #[serde(default)]
    dm_from: Option<String>,
}

async fn put_settings(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<SettingsBody>,
) -> ChatResult<Json<Value>> {
    caller.own()?;
    if let Some(value) = &body.dm_from {
        if !DM_FROM.contains(&value.as_str()) {
            return Err(ChatError::validation(
                "dm_from",
                "must be nobody, community or anyone (friends is reserved)",
            ));
        }
        sqlx::query(
            "INSERT INTO chat_dm_settings (fid, dm_from) VALUES ($1, $2) \
             ON CONFLICT (fid) DO UPDATE SET dm_from = $2",
        )
        .bind(&caller.fid)
        .bind(value)
        .execute(state.pool())
        .await?;
    }
    Ok(Json(settings_json(&state, &caller.fid).await?))
}

#[derive(Deserialize)]
struct CommunityBody {
    allow: Option<bool>,
}

async fn put_community(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    ChatJson(body): ChatJson<CommunityBody>,
) -> ChatResult<Json<Value>> {
    caller.own()?;
    let known: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM chat_communities WHERE id = $1)")
            .bind(&id)
            .fetch_one(state.pool())
            .await?;
    if !known {
        return Err(ChatError::not_found());
    }
    match body.allow {
        Some(allow) => {
            sqlx::query(
                "INSERT INTO chat_dm_community_allow (fid, community_id, allow) VALUES ($1, $2, $3) \
                 ON CONFLICT (fid, community_id) DO UPDATE SET allow = $3",
            )
            .bind(&caller.fid)
            .bind(&id)
            .bind(allow)
            .execute(state.pool())
            .await?;
        }
        None => {
            sqlx::query("DELETE FROM chat_dm_community_allow WHERE fid = $1 AND community_id = $2")
                .bind(&caller.fid)
                .bind(&id)
                .execute(state.pool())
                .await?;
        }
    }
    Ok(Json(settings_json(&state, &caller.fid).await?))
}

// ----- the DM request key ---------------------------------------------------------------------

#[derive(Deserialize)]
struct KeyBody {
    statement: Value,
    /// The published key this one is to take the place of.
    #[serde(default)]
    replaces: Option<String>,
}

/// `PUT /me/request-key` (spec §4.3.8).
async fn put_request_key(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<KeyBody>,
) -> ChatResult<StatusCode> {
    caller.own()?;
    let st: RequestKeyStatement = serde_json::from_value(body.statement.clone())
        .map_err(|_| ChatError::validation("statement", "not a request key statement"))?;
    if st.fid != caller.fid || st.session_id != caller.session {
        return Err(ChatError::validation(
            "statement",
            "must be for the caller's own actor and session",
        ));
    }
    if !is_ulid(&st.key_id) || st.kem != KEM_NAME || st.public.as_slice().len() != PUBLIC_KEY_LEN {
        return Err(ChatError::validation("statement", "malformed request key"));
    }
    if i64::try_from(st.issued_at).unwrap_or(i64::MAX) > now_ms() + 5 * 60 * 1000 {
        return Err(ChatError::validation("statement", "issued in the future"));
    }
    let key = match state
        .certs()
        .lookup(&st.fid, &st.session_id, &st.serial)
        .await
    {
        CertLookup::Verified(key) => key,
        CertLookup::Unverifiable => {
            return Err(ChatError::new(
                ChatCode::CertUnverifiable,
                "the certificate cannot be verified right now",
            ));
        }
        CertLookup::Rejected => {
            return Err(ChatError::new(
                ChatCode::SignatureInvalid,
                "the certificate is not valid for this session",
            ));
        }
    };
    st.verify_by(&key)
        .map_err(|_| ChatError::new(ChatCode::SignatureInvalid, "bad request key signature"))?;
    if state.approvals_enforced() {
        let approved: Option<bool> = sqlx::query_scalar(
            "SELECT approved FROM chat_devices WHERE fid = $1 AND session_id = $2 AND NOT retired",
        )
        .bind(&caller.fid)
        .bind(&caller.session)
        .fetch_optional(state.pool())
        .await?;
        if approved != Some(true) {
            return Err(ChatError::new(
                ChatCode::NotEntitled,
                "only an approved device can publish a request key",
            ));
        }
    }
    let issued = i64::try_from(st.issued_at).unwrap_or(i64::MAX);
    let stored = sqlx::query(
        "INSERT INTO chat_request_keys (fid, key_id, issued_at, statement) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (fid) DO UPDATE SET key_id = $2, issued_at = $3, statement = $4 \
         WHERE (chat_request_keys.key_id = $2 AND chat_request_keys.issued_at < $3) \
         OR (chat_request_keys.key_id = $5 AND $5 <> $2)",
    )
    .bind(&caller.fid)
    .bind(&st.key_id)
    .bind(issued)
    .bind(&body.statement)
    .bind(&body.replaces)
    .execute(state.pool())
    .await?
    .rows_affected();
    if stored == 0 {
        // Another key, or a newer statement of this one, is published: the first device to
        // publish after a removal makes the actor's key (§4.3.8), and one that replaces a key
        // names the one it saw.
        return Err(ChatError::new(
            ChatCode::AlreadyExists,
            "another request key, or a newer statement of it, is published",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Unpublishes the DM request key of `fid` after one of its devices was removed (spec §4.3.8):
/// the removed device holds it. The first remaining device to publish a new key makes the
/// actor's next one.
pub(crate) async fn unpublish_request_key(
    db: impl sqlx::PgExecutor<'_>,
    fid: &str,
) -> ChatResult<()> {
    sqlx::query("DELETE FROM chat_request_keys WHERE fid = $1")
        .bind(fid)
        .execute(db)
        .await?;
    Ok(())
}

/// `GET /actors/{fid}/request-key`: public, like device approvals (spec §5.10.7).
async fn get_request_key(
    State(state): State<ChatState>,
    Path(fid): Path<String>,
) -> ChatResult<Json<Value>> {
    let fid = util::fid("fid", &fid).map_err(|_| ChatError::not_found())?;
    if !is_local(&state, &fid) {
        return Err(ChatError::not_found());
    }
    let statement: Option<Value> =
        sqlx::query_scalar("SELECT statement FROM chat_request_keys WHERE fid = $1")
            .bind(&fid)
            .fetch_optional(state.pool())
            .await?;
    Ok(Json(
        json!({ "statement": statement.ok_or_else(ChatError::not_found)? }),
    ))
}
