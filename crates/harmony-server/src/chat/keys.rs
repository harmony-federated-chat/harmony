// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Key package directory and device directory (spec §5.10.1, §5.10.2, §5.10.6).
//!
//! Uploaded key packages are checked in full (spec §4.2.5): ciphersuite `0x004F`, signature,
//! lifetime, capabilities and a `harmony_idcert` credential that names the uploading device and
//! verifies against its certificate. With [`MlsPolicy::Trusting`](super::MlsPolicy) they stay
//! opaque bytes and only size, encoding and counts are checked.

use std::{collections::BTreeSet, time::Duration};

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, patch, post},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    auth::{Caller, ChatJson},
    error::{ChatError, ChatResult},
    ids::{lease_id, now_ms, unb64u},
    scope::{self, LEASE_MS},
    state::ChatState,
    util,
};

/// Unused key packages the provider keeps per device (spec §7).
pub const MAX_KEY_PACKAGES: i64 = 100;
/// `mls.key_packages_low` is sent below this count (spec §4.2.5).
pub const LOW_WATER: i64 = 20;
const MAX_KEY_PACKAGE_BYTES: usize = 16 * 1024;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/mls/key-packages", post(upload))
        .route("/mls/key-packages/count", get(count))
        .route("/mls/key-packages/claim", post(claim))
        .route("/mls/devices/{fid}", get(devices))
        .route("/me/devices/{session_id}", patch(update_device))
        .route("/me/devices/{session_id}/retire", post(retire))
}

fn valid_blob(text: &str) -> bool {
    unb64u(text).is_some_and(|b| !b.is_empty() && b.len() <= MAX_KEY_PACKAGE_BYTES)
}

#[derive(Deserialize)]
struct UploadBody {
    #[serde(default)]
    key_packages: Vec<String>,
    last_resort: Option<String>,
}

async fn unused(state: &ChatState, fid: &str, session: &str) -> ChatResult<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM chat_key_packages WHERE fid = $1 AND session_id = $2 AND NOT last_resort",
    )
    .bind(fid)
    .bind(session)
    .fetch_one(state.pool())
    .await?)
}

async fn upload(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<UploadBody>,
) -> ChatResult<Json<Value>> {
    caller.own()?;
    if body
        .key_packages
        .iter()
        .chain(body.last_resort.iter())
        .any(|k| !valid_blob(k))
    {
        return Err(ChatError::validation(
            "key_packages",
            "every key package must be base64url bytes",
        ));
    }
    if let Some(validator) = state.validator() {
        check_key_packages(&state, validator, &caller, &body).await?;
    }
    let have = unused(&state, &caller.fid, &caller.session).await?;
    if have + i64::try_from(body.key_packages.len()).unwrap_or(i64::MAX) > MAX_KEY_PACKAGES {
        return Err(ChatError::limit("unused key packages per device"));
    }
    let now = now_ms();
    let mut tx = state.pool().begin().await?;
    for package in &body.key_packages {
        sqlx::query(
            "INSERT INTO chat_key_packages (fid, session_id, key_package, created_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(&caller.fid)
        .bind(&caller.session)
        .bind(package)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }
    if let Some(last) = &body.last_resort {
        sqlx::query(
            "DELETE FROM chat_key_packages WHERE fid = $1 AND session_id = $2 AND last_resort",
        )
        .bind(&caller.fid)
        .bind(&caller.session)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO chat_key_packages (fid, session_id, key_package, last_resort, created_at) \
             VALUES ($1, $2, $3, true, $4)",
        )
        .bind(&caller.fid)
        .bind(&caller.session)
        .bind(last)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    if device_approved(&state, &caller).await? {
        ensure_personal_group(&state, &caller).await?;
    }
    scope::reconcile_actor(&state, &caller.fid).await?;
    Ok(Json(
        json!({ "count": unused(&state, &caller.fid, &caller.session).await? }),
    ))
}

/// Strict mode: every uploaded package is for this device, is valid, and its credential
/// verifies; a last-resort package comes only in `last_resort` and the others never are one.
async fn check_key_packages(
    state: &ChatState,
    validator: &std::sync::Arc<harmony_e2ee::host::HostValidator>,
    caller: &Caller,
    body: &UploadBody,
) -> ChatResult<()> {
    let bad = |why: String| ChatError::validation("key_packages", why);
    let packages: Vec<(bool, Vec<u8>)> = body
        .key_packages
        .iter()
        .map(|k| (false, unb64u(k).unwrap_or_default()))
        .chain(
            body.last_resort
                .iter()
                .map(|k| (true, unb64u(k).unwrap_or_default())),
        )
        .collect();
    let v = std::sync::Arc::clone(validator);
    let facts = tokio::task::spawn_blocking(move || {
        packages
            .iter()
            .map(|(last, bytes)| v.inspect_key_package(bytes).map(|f| (*last, f)))
            .collect::<Result<Vec<_>, _>>()
    })
    .await
    .map_err(|_| ChatError::new(super::error::ChatCode::Internal, "validation failed"))?
    .map_err(|e| bad(e.to_string()))?;
    for (last, f) in &facts {
        if f.last_resort != *last {
            return Err(bad(
                "last-resort packages go in last_resort, and only they".into()
            ));
        }
        if (
            f.leaf.device.fid.as_str(),
            f.leaf.device.session_id.as_str(),
        ) != (caller.fid.as_str(), caller.session.as_str())
        {
            return Err(bad("a key package names another device".into()));
        }
    }
    let leaves: Vec<&harmony_e2ee::host::LeafFacts> = facts.iter().map(|(_, f)| &f.leaf).collect();
    super::mls_check::verify_credentials(state, &leaves)
        .await
        .map_err(|e| match e.code() {
            super::error::ChatCode::InvalidCommit => bad(e.message().to_owned()),
            _ => e,
        })
}

/// Whether the caller's device may receive key material (approved, or approval not enforced).
pub(super) async fn device_approved(state: &ChatState, caller: &Caller) -> ChatResult<bool> {
    if !state.approvals_enforced() {
        return Ok(true);
    }
    Ok(
        sqlx::query_scalar("SELECT approved FROM chat_devices WHERE fid = $1 AND session_id = $2")
            .bind(&caller.fid)
            .bind(&caller.session)
            .fetch_optional(state.pool())
            .await?
            .unwrap_or(false),
    )
}

/// Asks the first device of an actor to create the personal group (spec §4.3.7).
pub(crate) async fn ensure_personal_group(state: &ChatState, caller: &Caller) -> ChatResult<()> {
    let now = now_ms();
    let busy: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM chat_groups WHERE kind = 'personal' AND fid = $1 AND NOT archived) \
         OR EXISTS (SELECT 1 FROM chat_leases WHERE kind = 'group_needed' AND group_kind = 'personal' \
                    AND fid = $1 AND NOT used AND expires_at > $2)",
    )
    .bind(&caller.fid)
    .bind(now)
    .fetch_one(state.pool())
    .await?;
    if busy {
        return Ok(());
    }
    let id = lease_id();
    let expires_at = now + LEASE_MS;
    sqlx::query(
        "INSERT INTO chat_leases (id, kind, group_kind, fid, device_fid, device_session, expires_at) \
         VALUES ($1, 'group_needed', 'personal', $2, $2, $3, $4)",
    )
    .bind(&id)
    .bind(&caller.fid)
    .bind(&caller.session)
    .bind(expires_at)
    .execute(state.pool())
    .await?;
    state
        .publish_session(
            &caller.fid,
            &caller.session,
            "mls.group_needed",
            personal_lease(&id, expires_at),
        )
        .await;
    Ok(())
}

/// When a device connects, asks again for its actor's personal group if the first ask never
/// reached it (spec §4.3.7): `mls.group_needed` goes to the device's session only, and a client
/// posts its approval root and first key packages before its gateway connection is up. A lease
/// still pending for this device is sent again; with none, a new one is made.
pub(crate) async fn personal_group_on_connect(
    state: &ChatState,
    caller: &Caller,
) -> ChatResult<()> {
    if !caller.local || !device_approved(state, caller).await? {
        return Ok(());
    }
    let pending: Option<(String, i64)> = sqlx::query_as(
        "SELECT id, expires_at FROM chat_leases WHERE kind = 'group_needed' AND group_kind = 'personal' \
         AND fid = $1 AND device_session = $2 AND NOT used AND expires_at > $3 \
         AND NOT EXISTS (SELECT 1 FROM chat_groups WHERE kind = 'personal' AND fid = $1 AND NOT archived) \
         ORDER BY expires_at DESC LIMIT 1",
    )
    .bind(&caller.fid)
    .bind(&caller.session)
    .bind(now_ms())
    .fetch_optional(state.pool())
    .await?;
    let Some((id, expires_at)) = pending else {
        return ensure_personal_group(state, caller).await;
    };
    state
        .publish_session(
            &caller.fid,
            &caller.session,
            "mls.group_needed",
            personal_lease(&id, expires_at),
        )
        .await;
    Ok(())
}

fn personal_lease(id: &str, expires_at: i64) -> Value {
    json!({
        "lease_id": id, "kind": "personal", "community_id": null, "scope_id": null,
        "channel_id": null, "expires_at": expires_at,
    })
}

async fn count(State(state): State<ChatState>, caller: Caller) -> ChatResult<Json<Value>> {
    caller.own()?;
    let last_resort: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM chat_key_packages WHERE fid = $1 AND session_id = $2 AND last_resort)",
    )
    .bind(&caller.fid)
    .bind(&caller.session)
    .fetch_one(state.pool())
    .await?;
    Ok(Json(json!({
        "count": unused(&state, &caller.fid, &caller.session).await?, "last_resort": last_resort,
    })))
}

#[derive(Deserialize)]
struct ClaimBody {
    fid: String,
    session_ids: Option<Vec<String>>,
}

async fn claim(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<ClaimBody>,
) -> ChatResult<Json<Value>> {
    let target = util::fid("fid", &body.fid)?;
    if !target.ends_with(&format!("@{}", state.config().domain)) {
        return Err(ChatError::not_found());
    }
    state.limiter().check(
        &format!("claim:{}:{}", caller.fid, caller.session),
        60,
        Duration::from_secs(60),
    )?;
    state.limiter().check(
        &format!("claim-target:{}:{target}", caller.fid),
        20,
        Duration::from_secs(60),
    )?;
    let devices: Vec<String> = sqlx::query_scalar(
        "SELECT d.session_id FROM chat_devices d WHERE d.fid = $1 AND NOT d.retired \
         AND (d.approved OR NOT $2) \
         AND EXISTS (SELECT 1 FROM chat_key_packages k WHERE k.fid = d.fid AND k.session_id = d.session_id) \
         ORDER BY d.session_id",
    )
    .bind(&target)
    .bind(state.approvals_enforced())
    .fetch_all(state.pool())
    .await?;
    let wanted: Option<BTreeSet<&String>> = body.session_ids.as_ref().map(|s| s.iter().collect());
    let mut items = Vec::new();
    for session in devices
        .iter()
        .filter(|s| wanted.as_ref().is_none_or(|w| w.contains(s)))
    {
        // Oldest regular package first; the last-resort package is only handed out when none
        // is left, and is never deleted (spec §4.2.5).
        let taken: Option<(i64, String)> = sqlx::query_as(
            "DELETE FROM chat_key_packages WHERE id = (SELECT id FROM chat_key_packages \
             WHERE fid = $1 AND session_id = $2 AND NOT last_resort ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED) \
             RETURNING id, key_package",
        )
        .bind(&target)
        .bind(session)
        .fetch_optional(state.pool())
        .await?;
        let package = match taken {
            Some((_, package)) => Some(package),
            None => {
                sqlx::query_scalar(
                    "SELECT key_package FROM chat_key_packages WHERE fid = $1 AND session_id = $2 AND last_resort",
                )
                .bind(&target)
                .bind(session)
                .fetch_optional(state.pool())
                .await?
            }
        };
        let Some(package) = package else { continue };
        items.push(json!({ "session_id": session, "key_package": package }));
        let left = unused(&state, &target, session).await?;
        if left < LOW_WATER {
            state
                .publish_session(
                    &target,
                    session,
                    "mls.key_packages_low",
                    json!({ "count": left }),
                )
                .await;
        }
    }
    Ok(Json(json!({ "items": items })))
}

async fn devices(
    State(state): State<ChatState>,
    caller: Caller,
    Path(fid): Path<String>,
) -> ChatResult<Json<Value>> {
    let fid = util::fid("fid", &fid)?;
    if !fid.ends_with(&format!("@{}", state.config().domain)) {
        return Err(ChatError::not_found());
    }
    let rows: Vec<(String, Option<String>, bool, bool)> = sqlx::query_as(
        "SELECT d.session_id, COALESCE(d.client_hint, \
           (SELECT s.client_hint FROM sessions s WHERE s.actor_fid = d.fid AND s.session_id = d.session_id \
            ORDER BY s.issued_at DESC LIMIT 1)), d.keeper, d.approved \
         FROM chat_devices d WHERE d.fid = $1 AND NOT d.retired ORDER BY d.session_id",
    )
    .bind(&fid)
    .fetch_all(state.pool())
    .await?;
    // What the devices are called and how they signed in is for their owner alone.
    let own = caller.fid == fid;
    let mut items = Vec::with_capacity(rows.len());
    for (s, h, k, a) in &rows {
        let h = h.as_ref().filter(|_| own);
        let mut item = json!({ "session_id": s, "client_hint": h, "keeper": k, "approved": a });
        // A device waiting for approval: how and when it signed in, and what it offers for
        // the comparison code (spec §4.2.7).
        if own && !a {
            let more = super::approvals::device_add_event(&state, &fid, s).await?;
            for field in [
                "sign_in_method",
                "signed_in_at",
                "approver_session",
                "commitment",
                "link_proof",
            ] {
                item[field] = more[field].clone();
            }
        }
        items.push(item);
    }
    Ok(Json(json!({ "items": items })))
}

#[derive(Deserialize)]
struct DeviceBody {
    keeper: Option<bool>,
    client_hint: Option<String>,
}

async fn update_device(
    State(state): State<ChatState>,
    caller: Caller,
    Path(session): Path<String>,
    ChatJson(body): ChatJson<DeviceBody>,
) -> ChatResult<Json<Value>> {
    caller.own()?;
    let hint = body
        .client_hint
        .as_deref()
        .map(|h| util::text("client_hint", h, 1, 100))
        .transpose()?;
    let row: Option<(Option<String>, bool, Option<String>)> = sqlx::query_as(
        "UPDATE chat_devices SET keeper = COALESCE($3, keeper), client_hint = COALESCE($4, client_hint) \
         WHERE fid = $1 AND session_id = $2 AND NOT retired RETURNING client_hint, keeper, session_id",
    )
    .bind(&caller.fid)
    .bind(&session)
    .bind(body.keeper)
    .bind(&hint)
    .fetch_optional(state.pool())
    .await?;
    let (client_hint, keeper, session_id) = row.ok_or_else(ChatError::not_found)?;
    let key_packages = unused(&state, &caller.fid, &session).await?;
    Ok(Json(json!({
        "fid": caller.fid, "session_id": session_id, "client_hint": client_hint,
        "key_packages": key_packages, "keeper": keeper,
    })))
}

async fn retire(
    State(state): State<ChatState>,
    caller: Caller,
    Path(session): Path<String>,
) -> ChatResult<StatusCode> {
    let updated =
        sqlx::query("UPDATE chat_devices SET retired = true WHERE fid = $1 AND session_id = $2")
            .bind(&caller.fid)
            .bind(&session)
            .execute(state.pool())
            .await?
            .rows_affected();
    if updated == 0 {
        return Err(ChatError::not_found());
    }
    sqlx::query("DELETE FROM chat_key_packages WHERE fid = $1 AND session_id = $2")
        .bind(&caller.fid)
        .bind(&session)
        .execute(state.pool())
        .await?;
    // Before `device.remove`: the devices that hear it make the next key.
    super::dm_requests::unpublish_request_key(state.pool(), &caller.fid).await?;
    state
        .publish(
            std::slice::from_ref(&caller.fid),
            "device.remove",
            json!({ "session_id": session, "client_hint": null }),
        )
        .await;
    state.device_retired(&caller.fid, &session).await?;
    Ok(StatusCode::NO_CONTENT)
}
