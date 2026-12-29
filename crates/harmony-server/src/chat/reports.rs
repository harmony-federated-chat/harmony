// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Moderation reports with verifiable evidence (spec §4.11, §5.9.7).

use std::time::Duration;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    routing::{get, patch, post},
};
use harmony_core::{certs::IdCert, keys::Signature};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::types::Json as SqlJson;

use super::{
    access, audit,
    auth::{Caller, ChatJson},
    certs::CertLookup,
    envelope::{MESSAGE_COLS, MessageRow},
    error::{ChatCode, ChatError, ChatResult},
    ids::{now_ms, ulid, unb64u},
    perms,
    state::ChatState,
    util::{self, Page},
};

pub(super) const REASONS: [&str; 5] = ["spam", "harassment", "illegal", "self_harm", "other"];
/// The reported message plus up to five of context (spec §5.9.7).
const MAX_EVIDENCE: usize = 6;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/reports", post(create))
        .route("/communities/{id}/reports", get(list))
        .route("/reports/{rid}", patch(update))
}

#[derive(Deserialize)]
struct Evidence {
    envelope: Value,
    plaintext: String,
    cert: String,
}

#[derive(Deserialize)]
struct CreateBody {
    reason: String,
    comment: Option<String>,
    /// The content rule (spec §2.15b) whose match a moderator's client reports.
    automod_rule: Option<String>,
    evidence: Vec<Evidence>,
}

/// Fields of the envelope that must equal the stored one (spec §4.11 step 2).
const ENVELOPE_FIELDS: [&str; 13] = [
    "id",
    "channel_id",
    "kind",
    "author",
    "session_id",
    "cert_serial",
    "group_id",
    "epoch",
    "nonce",
    "ciphertext",
    "client_ref",
    "client_ts",
    "signature",
];

/// Checks one piece of evidence and returns the channel it is from.
async fn verify_evidence(state: &ChatState, e: &Evidence) -> ChatResult<(String, MessageRow)> {
    let bad = |why: &str| ChatError::validation("evidence", why.to_owned());
    let id = e.envelope["id"]
        .as_str()
        .ok_or_else(|| bad("envelope without id"))?;
    let stored: MessageRow = sqlx::query_as(&format!(
        "SELECT {MESSAGE_COLS} FROM chat_messages WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(state.pool())
    .await?
    .ok_or_else(ChatError::not_found)?;
    let stored_json = stored.json();
    if ENVELOPE_FIELDS
        .iter()
        .any(|f| e.envelope.get(*f) != Some(&stored_json[*f]))
    {
        return Err(bad("the envelope differs from the stored one"));
    }
    let plaintext = unb64u(&e.plaintext).ok_or_else(|| bad("plaintext is not base64url"))?;
    let signed: Value =
        serde_json::from_slice(&plaintext).map_err(|_| bad("plaintext is not JSON"))?;
    let payload = signed
        .get("payload")
        .ok_or_else(|| bad("plaintext has no payload"))?;
    if payload["context"] != "harmony-chat.v0.content" {
        return Err(bad("wrong payload context"));
    }
    for f in [
        "channel_id",
        "kind",
        "target_id",
        "author",
        "session_id",
        "cert_serial",
        "client_ref",
        "client_ts",
    ] {
        if payload.get(f) != Some(&stored_json[f]) {
            return Err(bad("the payload does not match the envelope"));
        }
    }
    let cert = IdCert::from_pem(&e.cert).map_err(|_| bad("the certificate is not valid PEM"))?;
    let serial = cert
        .serial()
        .as_be_bytes()
        .iter()
        .fold(0u128, |acc, b| (acc << 8) | u128::from(*b));
    let matches_author = cert.fid().is_some_and(|f| f.to_string() == stored.author)
        && cert
            .session_id()
            .is_some_and(|s| s.to_string() == stored.session_id)
        && serial.to_string() == stored.cert_serial;
    if !matches_author {
        return Err(bad("the certificate is not the author's"));
    }
    match state
        .certs()
        .lookup(&stored.author, &stored.session_id, &stored.cert_serial)
        .await
    {
        CertLookup::Verified(key) if &key == cert.public_key() => {}
        CertLookup::Verified(_) | CertLookup::Rejected => {
            return Err(ChatError::new(
                ChatCode::SignatureInvalid,
                "the certificate is not accepted",
            ));
        }
        CertLookup::Unverifiable => {
            return Err(ChatError::new(
                ChatCode::CertUnverifiable,
                "the certificate cannot be verified now",
            ));
        }
    }
    let signature = signed
        .get("signature")
        .and_then(Value::as_str)
        .and_then(unb64u)
        .and_then(|b| Signature::from_bytes(&b).ok())
        .ok_or_else(|| bad("missing inner signature"))?;
    let tbs = harmony_core::canonical_json::to_vec(payload)
        .map_err(|_| bad("payload is not canonicalizable"))?;
    cert.public_key().verify(&tbs, &signature).map_err(|_| {
        ChatError::new(
            ChatCode::SignatureInvalid,
            "the inner signature does not verify",
        )
    })?;
    Ok((stored.channel_id.clone(), stored))
}

fn report_json(
    row: &(
        String,
        Option<String>,
        String,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        SqlJson<Value>,
        i64,
        Option<String>,
    ),
) -> Value {
    let (id, community, channel, reporter, reason, status, comment, note, evidence, at, automod) =
        row;
    json!({
        "id": id, "community_id": community, "channel_id": channel, "reporter": reporter,
        "reason": reason, "status": status, "comment": comment, "note": note,
        "evidence": evidence.0, "created_at": at, "automod_rule": automod,
    })
}

const REPORT_COLS: &str = "id, community_id, channel_id, reporter, reason, status, comment, note, \
     evidence, created_at, automod_rule";
type ReportRow = (
    String,
    Option<String>,
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    SqlJson<Value>,
    i64,
    Option<String>,
);

async fn create(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<CreateBody>,
) -> ChatResult<(axum::http::StatusCode, Json<Value>)> {
    state.limiter().check(
        &format!("report:{}", caller.fid),
        20,
        Duration::from_secs(600),
    )?;
    if !REASONS.contains(&body.reason.as_str()) {
        return Err(ChatError::validation("reason", "unknown reason"));
    }
    let comment = util::optional_text("comment", body.comment.as_deref(), 1000)?;
    if body.evidence.is_empty() || body.evidence.len() > MAX_EVIDENCE {
        return Err(ChatError::validation(
            "evidence",
            "1 to 6 pieces of evidence are required",
        ));
    }
    let mut channel_id = None;
    let mut checked = Vec::new();
    for e in &body.evidence {
        let (channel, row) = verify_evidence(&state, e).await?;
        if channel_id.get_or_insert_with(|| channel.clone()) != &channel {
            return Err(ChatError::validation(
                "evidence",
                "all evidence must be from one channel",
            ));
        }
        checked.push(row);
    }
    let channel_id = channel_id.unwrap_or_default();
    let access = access::channel_access(&state, &caller.fid, &channel_id).await?;
    if checked
        .iter()
        .any(|m| m.created_at < access.history_floor())
    {
        return Err(ChatError::not_found());
    }
    let community_id = access.channel.community_id.clone();
    // Only moderators' clients file these (§2.15b): from anyone else, and in a DM, it is an
    // ordinary report, which the administrator sees too.
    let automod_rule = util::optional_text("automod_rule", body.automod_rule.as_deref(), 100)?;
    let automod_rule = match &community_id {
        Some(community)
            if automod_rule.is_some()
                && access::community_access(&state, &caller.fid, community)
                    .await?
                    .has(perms::MODERATE_REPORTS) =>
        {
            automod_rule
        }
        _ => None,
    };
    if let (Some(_), Some(community)) = (&automod_rule, &community_id) {
        // One open automod report per message, however many moderators' clients saw it.
        let message = checked.first().map_or_else(String::new, |m| m.id.clone());
        let open: Option<ReportRow> = sqlx::query_as(&format!(
            "SELECT {REPORT_COLS} FROM chat_reports WHERE community_id = $1 AND status = 'open' \
             AND automod_rule IS NOT NULL AND evidence -> 0 -> 'envelope' ->> 'id' = $2 LIMIT 1"
        ))
        .bind(community)
        .bind(&message)
        .fetch_optional(state.pool())
        .await?;
        if let Some(row) = open {
            return Ok((axum::http::StatusCode::OK, Json(report_json(&row))));
        }
    }
    let id = ulid();
    let now = now_ms();
    sqlx::query(
        "INSERT INTO chat_reports (id, community_id, channel_id, reporter, reason, comment, evidence, created_at, automod_rule, community_name) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, (SELECT name FROM chat_communities WHERE id = $2))",
    )
    .bind(&id)
    .bind(&community_id)
    .bind(&channel_id)
    .bind(&caller.fid)
    .bind(&body.reason)
    .bind(&comment)
    .bind(SqlJson(json!(body.evidence.iter().map(|e| json!({
        "envelope": e.envelope, "plaintext": e.plaintext, "cert": e.cert,
    })).collect::<Vec<_>>())))
    .bind(now)
    .bind(&automod_rule)
    .execute(state.pool())
    .await?;
    let row: ReportRow = sqlx::query_as(&format!(
        "SELECT {REPORT_COLS} FROM chat_reports WHERE id = $1"
    ))
    .bind(&id)
    .fetch_one(state.pool())
    .await?;
    let json = report_json(&row);
    if let Some(community) = &community_id {
        let moderators = moderators(&state, community).await?;
        state
            .publish(&moderators, "report.create", json.clone())
            .await;
    }
    Ok((axum::http::StatusCode::CREATED, Json(json)))
}

/// Members with `MODERATE_REPORTS`.
async fn moderators(state: &ChatState, community_id: &str) -> ChatResult<Vec<String>> {
    let Some(community) = access::community(state.pool(), community_id).await? else {
        return Ok(Vec::new());
    };
    let roles = access::roles(state.pool(), community_id).await?;
    Ok(access::admitted_members(state, &community)
        .await?
        .iter()
        .filter(|m| {
            let base = access::base_permissions(&community, &roles, m);
            perms::is_all(base) || base & perms::MODERATE_REPORTS != 0
        })
        .map(|m| m.fid.clone())
        .collect())
}

#[derive(Deserialize)]
struct ListQuery {
    status: Option<String>,
    #[serde(flatten)]
    page: Page,
}

async fn list(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    Query(q): Query<ListQuery>,
) -> ChatResult<Json<Value>> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    access.require(perms::MODERATE_REPORTS)?;
    let limit = q.page.limit(50, 100)?;
    let rows: Vec<ReportRow> = sqlx::query_as(&format!(
        "SELECT {REPORT_COLS} FROM chat_reports WHERE community_id = $1 AND ($2::text IS NULL OR status = $2) \
         AND id > $3 ORDER BY id LIMIT $4"
    ))
    .bind(&id)
    .bind(&q.status)
    .bind(q.page.after.clone().unwrap_or_default())
    .bind(limit + 1)
    .fetch_all(state.pool())
    .await?;
    let more = i64::try_from(rows.len()).unwrap_or(0) > limit;
    let mut items = Vec::new();
    for row in rows.iter().take(usize::try_from(limit).unwrap_or(50)) {
        items.push(report_json(row));
    }
    let next = if more {
        items.last().map(|i| i["id"].clone())
    } else {
        None
    };
    Ok(Json(json!({ "items": items, "next": next })))
}

#[derive(Deserialize)]
struct UpdateBody {
    status: String,
    note: Option<String>,
}

async fn update(
    State(state): State<ChatState>,
    caller: Caller,
    Path(rid): Path<String>,
    ChatJson(body): ChatJson<UpdateBody>,
) -> ChatResult<Json<Value>> {
    let community: Option<Option<String>> =
        sqlx::query_scalar("SELECT community_id FROM chat_reports WHERE id = $1")
            .bind(&rid)
            .fetch_optional(state.pool())
            .await?;
    let community = community.flatten().ok_or_else(ChatError::not_found)?;
    let access = access::community_access(&state, &caller.fid, &community).await?;
    access.require(perms::MODERATE_REPORTS)?;
    if !matches!(body.status.as_str(), "resolved" | "dismissed") {
        return Err(ChatError::validation(
            "status",
            "must be resolved or dismissed",
        ));
    }
    let note = util::optional_text("note", body.note.as_deref(), 1000)?;
    sqlx::query("UPDATE chat_reports SET status = $2, note = $3 WHERE id = $1")
        .bind(&rid)
        .bind(&body.status)
        .bind(&note)
        .execute(state.pool())
        .await?;
    audit::record(
        &state,
        &community,
        audit::Entry {
            actor: &caller.fid,
            action: "report.update",
            target_type: "report",
            target_id: Some(&rid),
            changes: Some(json!({ "status": body.status })),
            reason: note.as_deref(),
            ..audit::Entry::default()
        },
    )
    .await?;
    let row: ReportRow = sqlx::query_as(&format!(
        "SELECT {REPORT_COLS} FROM chat_reports WHERE id = $1"
    ))
    .bind(&rid)
    .fetch_one(state.pool())
    .await?;
    let json = report_json(&row);
    let moderators = moderators(&state, &community).await?;
    state
        .publish(&moderators, "report.update", json.clone())
        .await;
    Ok(Json(json))
}
