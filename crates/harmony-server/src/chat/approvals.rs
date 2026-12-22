// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Device approval (spec §4.2.7, §5.10.7). The provider stores the approval statements its
//! actors' devices sign and serves them to anyone; it marks a device `approved` once a chain
//! leads to it. Hosts fetch the statements of foreign actors from their provider. Only approved
//! devices are in `D(g)` (spec §4.3.3), so unapproved ones get no lease, no Welcome, no
//! GroupInfo and none of the key packages of others.
//!
//! The host's flag does not bind keys: a provider could make a certificate with another key for
//! an approved session. Members check that binding themselves (`harmony_e2ee` engine).

use std::collections::BTreeSet;
use std::time::Duration;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use harmony_core::fid::Fid;
use harmony_e2ee::approval::{ApprovalKind, ApprovalSet, ApprovalStatement};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    auth::{Caller, ChatJson},
    error::{ChatCode, ChatError, ChatResult},
    ids::{b64u, now_ms},
    keys::ensure_personal_group,
    scope,
    state::ChatState,
    util,
};

/// How often a host asks a provider again about an unapproved foreign device.
pub(crate) const FOREIGN_RECHECK_MS: i64 = 10_000;
/// Statements per request.
const MAX_PER_REQUEST: usize = 50;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/approvals/{fid}", get(served))
        .route("/me/approvals", post(publish))
        .route("/me/approvals/request", post(request))
        .route("/me/approvals/verify", post(verify))
}

/// The stored statements of a local actor, oldest first.
pub(crate) async fn statements(state: &ChatState, fid: &str) -> ChatResult<Vec<ApprovalStatement>> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT statement FROM chat_device_approvals WHERE fid = $1 ORDER BY id",
    )
    .bind(fid)
    .fetch_all(state.pool())
    .await?;
    Ok(rows
        .iter()
        .filter_map(|r| serde_json::from_str(r).ok())
        .collect())
}

fn is_local(state: &ChatState, fid: &str) -> bool {
    fid.ends_with(&format!("@{}", state.config().domain))
}

/// `GET /approvals/{fid}`: public, like certificates (core §9.6).
async fn served(
    State(state): State<ChatState>,
    Path(fid): Path<String>,
) -> ChatResult<Json<Value>> {
    let fid = util::fid("fid", &fid)?;
    if !is_local(&state, &fid) {
        return Err(ChatError::not_found());
    }
    Ok(Json(json!({ "items": statements(&state, &fid).await? })))
}

#[derive(Deserialize)]
struct PublishBody {
    statements: Vec<Value>,
    #[serde(default)]
    reset: bool,
}

/// `POST /me/approvals`.
async fn publish(
    State(state): State<ChatState>,
    caller: Caller,
    headers: HeaderMap,
    ChatJson(body): ChatJson<PublishBody>,
) -> Result<Json<Value>, Response> {
    caller.own().map_err(IntoResponse::into_response)?;
    let parsed = parse(&caller, &body).map_err(IntoResponse::into_response)?;
    // Approving a device and starting fresh need the person, not only the device (core §6.6),
    // unless the person let that device in from this session moments ago (device flow,
    // new-device link), as this server's own records say.
    let mut sensitive = body.reset;
    for st in parsed.iter().filter(|s| {
        s.kind == ApprovalKind::Device
            && matches!(s.via.as_str(), "prompt" | "device_flow" | "new_device_link")
    }) {
        if !let_in_by(&state, &caller, st)
            .await
            .map_err(IntoResponse::into_response)?
        {
            sensitive = true;
        }
    }
    if sensitive {
        state.sensitive().check(&headers).await?;
    }
    store(&state, &caller, parsed, body.reset)
        .await
        .map(Json)
        .map_err(IntoResponse::into_response)
}

/// Whether the session `st` approves signed in through a device flow or new-device link that
/// the caller's session approved or made.
async fn let_in_by(state: &ChatState, caller: &Caller, st: &ApprovalStatement) -> ChatResult<bool> {
    let Some(session) = &st.session_id else {
        return Ok(false);
    };
    if st.via != "device_flow" && st.via != "new_device_link" {
        return Ok(false);
    }
    let found: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM sessions s JOIN sessions a ON a.id = s.sign_in_approver \
         WHERE s.actor_fid = $1 AND s.session_id = $2 AND s.sign_in_method = $3 \
         AND a.session_id = $4 AND a.revoked_at IS NULL LIMIT 1",
    )
    .bind(&caller.fid)
    .bind(session)
    .bind(&st.via)
    .bind(&caller.session)
    .fetch_optional(state.pool())
    .await?;
    Ok(found.is_some())
}

#[derive(Deserialize)]
struct RequestBody {
    commitment: String,
    #[serde(default)]
    link_proof: Option<String>,
}

/// Base64url of at most 64 bytes: what the pairing values are.
fn pairing_value(field: &str, v: &str) -> ChatResult<()> {
    if v.is_empty()
        || v.len() > 88
        || !v
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ChatError::validation(field, "base64url, at most 64 bytes"));
    }
    Ok(())
}

/// `POST /me/approvals/request`: a device waiting for approval offers its commitment (and a
/// link proof) to the actor's other devices (`device.request`).
async fn request(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<RequestBody>,
) -> ChatResult<Json<Value>> {
    caller.own()?;
    pairing_value("commitment", &body.commitment)?;
    if let Some(p) = &body.link_proof {
        pairing_value("link_proof", p)?;
    }
    sqlx::query(
        "UPDATE chat_devices SET pairing_commitment = $3, pairing_link_proof = $4 \
         WHERE fid = $1 AND session_id = $2",
    )
    .bind(&caller.fid)
    .bind(&caller.session)
    .bind(&body.commitment)
    .bind(&body.link_proof)
    .execute(state.pool())
    .await?;
    state
        .publish(
            std::slice::from_ref(&caller.fid),
            "device.request",
            json!({
                "session_id": caller.session,
                "commitment": body.commitment,
                "link_proof": body.link_proof,
            }),
        )
        .await;
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
struct VerifyBody {
    session_id: String,
    stage: String,
    value: String,
}

/// `POST /me/approvals/verify`: one step of the comparison code between two devices of the
/// actor (`device.verify`): the approver's nonce, or the new device's revealed nonce.
async fn verify(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<VerifyBody>,
) -> ChatResult<Json<Value>> {
    caller.own()?;
    if body.stage != "nonce" && body.stage != "reveal" {
        return Err(ChatError::validation("stage", "nonce or reveal"));
    }
    pairing_value("value", &body.value)?;
    let session = util::text("session_id", &body.session_id, 1, 128)?;
    state
        .publish(
            std::slice::from_ref(&caller.fid),
            "device.verify",
            json!({
                "from": caller.session,
                "session_id": session,
                "stage": body.stage,
                "value": body.value,
            }),
        )
        .await;
    Ok(Json(json!({})))
}

fn parse(caller: &Caller, body: &PublishBody) -> ChatResult<Vec<ApprovalStatement>> {
    if body.statements.is_empty() || body.statements.len() > MAX_PER_REQUEST {
        return Err(ChatError::validation("statements", "1 to 50 statements"));
    }
    body.statements
        .iter()
        .map(|v| {
            let st: ApprovalStatement = serde_json::from_value(v.clone())
                .map_err(|e| ChatError::validation("statements", e.to_string()))?;
            if st.fid != caller.fid {
                return Err(ChatError::validation(
                    "statements",
                    "a statement is for another actor",
                ));
            }
            Ok(st)
        })
        .collect()
}

async fn store(
    state: &ChatState,
    caller: &Caller,
    new: Vec<ApprovalStatement>,
    reset: bool,
) -> ChatResult<Value> {
    state.limiter().check(
        &format!("approvals:{}", caller.fid),
        30,
        Duration::from_secs(60),
    )?;
    let existing = statements(state, &caller.fid).await?;
    let before = ApprovalSet::evaluate(&caller.fid, &existing.clone().into(), &[]);
    if before.is_some() && !reset && new.iter().any(|s| s.kind == ApprovalKind::Root) {
        return Err(ChatError::new(
            ChatCode::AlreadyExists,
            "the actor has a root; a new one needs reset",
        ));
    }
    let mut all = existing.clone();
    all.extend(new.iter().cloned());
    let invalid = || ChatError::new(ChatCode::SignatureInvalid, "no approval chain");
    let after = ApprovalSet::evaluate(&caller.fid, &all.clone().into(), &[]).ok_or_else(invalid)?;
    // Every new statement must take effect: a valid signature by an approved key.
    for st in &new {
        let subject = st.subject().map_err(|_| invalid())?;
        let effective = match st.kind {
            ApprovalKind::Root => after.root == subject.fingerprint(),
            ApprovalKind::Device => st
                .session_id
                .as_deref()
                .is_some_and(|s| after.is_device_approved(s, &subject)),
            ApprovalKind::Vault => after.is_approver(&subject.fingerprint()),
        };
        if !effective {
            return Err(invalid());
        }
    }
    let now = now_ms();
    for st in &new {
        let kind = match st.kind {
            ApprovalKind::Root => "root",
            ApprovalKind::Device => "device",
            ApprovalKind::Vault => "vault",
        };
        let text = String::from_utf8(st.to_jcs().map_err(|_| invalid())?).map_err(|_| invalid())?;
        sqlx::query(
            "INSERT INTO chat_device_approvals \
             (fid, kind, session_id, statement, signature_hash, issued_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (fid, signature_hash) DO NOTHING",
        )
        .bind(&caller.fid)
        .bind(kind)
        .bind(&st.session_id)
        .bind(text)
        .bind(Sha256::digest(st.signature.as_slice()).to_vec())
        .bind(i64::try_from(st.issued_at).unwrap_or(i64::MAX))
        .bind(now)
        .execute(state.pool())
        .await?;
    }
    if before.as_ref().is_some_and(|b| b.root != after.root) {
        super::dm_requests::unpublish_request_key(state, &caller.fid).await?;
        state
            .publish(
                std::slice::from_ref(&caller.fid),
                "device.reset",
                json!({ "session_id": after.root_session }),
            )
            .await;
    }
    recompute(state, &caller.fid).await?;
    if after.has_session(&caller.session) {
        ensure_personal_group(state, caller).await?;
    }
    Ok(json!({
        "approved": after.sessions(),
        "root": b64u(&after.root),
    }))
}

/// Sets the `approved` flag of every device of a local actor from its statements, announces
/// newly approved devices (`device.approved`) and reconciles the actor's groups.
pub(crate) async fn recompute(state: &ChatState, fid: &str) -> ChatResult<()> {
    let set = ApprovalSet::evaluate(fid, &statements(state, fid).await?.into(), &[]);
    apply(state, fid, set.as_ref(), true).await
}

async fn apply(
    state: &ChatState,
    fid: &str,
    set: Option<&ApprovalSet>,
    local: bool,
) -> ChatResult<()> {
    let sessions: BTreeSet<String> = set.map_or_else(BTreeSet::new, ApprovalSet::sessions);
    let changed: Vec<(String, bool)> = sqlx::query_as(
        "UPDATE chat_devices SET approved = (session_id = ANY($2)), approval_checked_at = $3 \
         WHERE fid = $1 AND approved <> (session_id = ANY($2)) RETURNING session_id, approved",
    )
    .bind(fid)
    .bind(sessions.iter().cloned().collect::<Vec<_>>())
    .bind(now_ms())
    .fetch_all(state.pool())
    .await?;
    if changed.is_empty() {
        return Ok(());
    }
    if local {
        for (session, approved) in &changed {
            if *approved {
                state
                    .publish(
                        &[fid.to_owned()],
                        "device.approved",
                        json!({ "session_id": session }),
                    )
                    .await;
            }
        }
    }
    scope::reconcile_actor(state, fid).await
}

/// Asks the provider of a foreign actor for its statements and updates the actor's devices on
/// this host.
pub(crate) async fn check_foreign(state: &ChatState, fid: &str) -> ChatResult<()> {
    sqlx::query("UPDATE chat_devices SET approval_checked_at = $2 WHERE fid = $1")
        .bind(fid)
        .bind(now_ms())
        .execute(state.pool())
        .await?;
    let Ok(parsed) = fid.parse::<Fid>() else {
        return Ok(());
    };
    let peers = state.federation().resolver.peers();
    let answer = match peers.device_approvals(&parsed).await {
        Ok(v) => v,
        Err(err) => {
            tracing::debug!(%fid, %err, "cannot fetch device approvals");
            return Ok(());
        }
    };
    let items: Vec<ApprovalStatement> = answer["items"].as_array().map_or_else(Vec::new, |a| {
        a.iter()
            .filter_map(|v| serde_json::from_value(v.clone()).ok())
            .collect()
    });
    let set = ApprovalSet::evaluate(fid, &items.into(), &[]);
    apply(state, fid, set.as_ref(), false).await
}

/// The `device.add` event of a local device (spec §6.3.4): what the prompt on the actor's
/// approved devices shows, and how the session signed in.
pub(crate) async fn device_add_event(
    state: &ChatState,
    fid: &str,
    session: &str,
) -> ChatResult<Value> {
    let row: Option<(Option<String>, Option<String>, Option<String>, i64)> = sqlx::query_as(
        "SELECT s.client_hint, s.sign_in_method, a.session_id, \
         (extract(epoch from s.issued_at) * 1000)::bigint \
         FROM sessions s LEFT JOIN sessions a ON a.id = s.sign_in_approver \
         WHERE s.actor_fid = $1 AND s.session_id = $2 ORDER BY s.issued_at DESC LIMIT 1",
    )
    .bind(fid)
    .bind(session)
    .fetch_optional(state.pool())
    .await?;
    let (hint, method, approver, at) = row.unwrap_or((None, None, None, now_ms()));
    let device: Option<(bool, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT approved, pairing_commitment, pairing_link_proof FROM chat_devices \
         WHERE fid = $1 AND session_id = $2",
    )
    .bind(fid)
    .bind(session)
    .fetch_optional(state.pool())
    .await?;
    let (is_approved, commitment, link_proof) = device.unwrap_or((false, None, None));
    Ok(json!({
        "session_id": session, "client_hint": hint,
        "sign_in_method": method.unwrap_or_else(|| "browser".to_owned()),
        "approver_session": approver, "signed_in_at": at, "approved": is_approved,
        "commitment": commitment, "link_proof": link_proof,
    }))
}
