// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The vault: an encrypted key backup the provider stores (spec §4.9, §5.14). Everything in it
//! is ciphertext or wrapped key material; the server only enforces structure and limits.
//!
//! `DELETE /vault` is a sensitive action (core §6.6): it needs a fresh login proof, checked through
//! [`ChatSensitive`](super::ChatSensitive).

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post, put},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::types::Json as SqlJson;

use super::{
    auth::{Caller, ChatJson},
    error::{ChatCode, ChatError, ChatResult},
    ids::{is_ulid, now_ms, unb64u},
    state::ChatState,
    util::Page,
};

/// Records per actor (spec §7).
pub const MAX_RECORDS: i64 = 100_000;
/// Records per request (spec §7).
const MAX_PER_REQUEST: usize = 50;
const MAX_RECORD_BYTES: usize = 1024 * 1024;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/vault", get(show).post(create).delete(destroy))
        .route(
            "/vault/wrappers/{id}",
            put(put_wrapper).delete(delete_wrapper),
        )
        .route(
            "/vault/records",
            post(append).get(list).layer(DefaultBodyLimit::max(
                MAX_PER_REQUEST * MAX_RECORD_BYTES * 2,
            )),
        )
}

#[derive(Deserialize, Clone)]
struct Wrapper {
    id: String,
    kind: String,
    #[serde(default)]
    credential_id: Option<String>,
    #[serde(default)]
    rp_id: Option<String>,
    nonce: String,
    wrapped_key: String,
    #[serde(default)]
    created_at: Option<i64>,
}

impl Wrapper {
    fn validate(&self) -> ChatResult<()> {
        if !is_ulid(&self.id) {
            return Err(ChatError::validation(
                "wrappers",
                "wrapper id must be a ULID",
            ));
        }
        if !matches!(self.kind.as_str(), "prf" | "recovery") {
            return Err(ChatError::validation(
                "wrappers",
                "kind must be prf or recovery",
            ));
        }
        if self.kind == "prf" && (self.credential_id.is_none() || self.rp_id.is_none()) {
            return Err(ChatError::validation(
                "wrappers",
                "prf wrappers need credential_id and rp_id",
            ));
        }
        if unb64u(&self.nonce).is_none_or(|n| n.len() != 24)
            || unb64u(&self.wrapped_key).is_none_or(|k| k.is_empty() || k.len() > 1024)
        {
            return Err(ChatError::validation(
                "wrappers",
                "nonce must be 24 bytes and wrapped_key b64u",
            ));
        }
        Ok(())
    }

    fn json(&self) -> Value {
        json!({
            "id": self.id, "kind": self.kind, "credential_id": self.credential_id,
            "rp_id": self.rp_id, "nonce": self.nonce, "wrapped_key": self.wrapped_key,
            "created_at": self.created_at,
        })
    }
}

async fn vault_id(state: &ChatState, fid: &str) -> ChatResult<String> {
    sqlx::query_scalar("SELECT vault_id FROM chat_vaults WHERE fid = $1")
        .bind(fid)
        .fetch_optional(state.pool())
        .await?
        .ok_or_else(ChatError::not_found)
}

async fn wrappers(state: &ChatState, fid: &str) -> ChatResult<Vec<Value>> {
    let rows: Vec<(SqlJson<Value>,)> =
        sqlx::query_as("SELECT data FROM chat_vault_wrappers WHERE fid = $1 ORDER BY id")
            .bind(fid)
            .fetch_all(state.pool())
            .await?;
    Ok(rows.into_iter().map(|r| r.0.0).collect())
}

async fn record_count(state: &ChatState, fid: &str) -> ChatResult<i64> {
    Ok(
        sqlx::query_scalar("SELECT count(*) FROM chat_vault_records WHERE fid = $1")
            .bind(fid)
            .fetch_one(state.pool())
            .await?,
    )
}

async fn show(State(state): State<ChatState>, caller: Caller) -> ChatResult<Json<Value>> {
    caller.own()?;
    let id = vault_id(&state, &caller.fid).await?;
    Ok(Json(json!({
        "vault_id": id, "wrappers": wrappers(&state, &caller.fid).await?,
        "record_count": record_count(&state, &caller.fid).await?,
    })))
}

#[derive(Deserialize)]
struct CreateBody {
    vault_id: String,
    #[serde(default)]
    wrappers: Vec<Wrapper>,
}

async fn create(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<CreateBody>,
) -> ChatResult<(StatusCode, Json<Value>)> {
    caller.own()?;
    if !is_ulid(&body.vault_id) {
        return Err(ChatError::validation("vault_id", "must be a ULID"));
    }
    if body.wrappers.len() > 20 {
        return Err(ChatError::limit("vault wrappers"));
    }
    for w in &body.wrappers {
        w.validate()?;
    }
    let now = now_ms();
    let mut tx = state.pool().begin().await?;
    let inserted = sqlx::query(
        "INSERT INTO chat_vaults (fid, vault_id, created_at) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(&caller.fid)
    .bind(&body.vault_id)
    .bind(now)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if inserted == 0 {
        return Err(ChatError::new(
            ChatCode::AlreadyExists,
            "a vault already exists",
        ));
    }
    for w in &body.wrappers {
        let mut w = w.clone();
        w.created_at.get_or_insert(now);
        sqlx::query("INSERT INTO chat_vault_wrappers (fid, id, data) VALUES ($1, $2, $3)")
            .bind(&caller.fid)
            .bind(&w.id)
            .bind(SqlJson(w.json()))
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "vault_id": body.vault_id, "wrappers": wrappers(&state, &caller.fid).await?,
            "record_count": 0,
        })),
    ))
}

async fn put_wrapper(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    ChatJson(mut wrapper): ChatJson<Wrapper>,
) -> ChatResult<Json<Value>> {
    caller.own()?;
    vault_id(&state, &caller.fid).await?;
    if wrapper.id != id {
        return Err(ChatError::validation("id", "does not match the path"));
    }
    wrapper.validate()?;
    wrapper.created_at.get_or_insert_with(now_ms);
    let existing: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat_vault_wrappers WHERE fid = $1 AND id <> $2")
            .bind(&caller.fid)
            .bind(&id)
            .fetch_one(state.pool())
            .await?;
    if existing >= 20 {
        return Err(ChatError::limit("vault wrappers"));
    }
    sqlx::query(
        "INSERT INTO chat_vault_wrappers (fid, id, data) VALUES ($1, $2, $3) \
         ON CONFLICT (fid, id) DO UPDATE SET data = EXCLUDED.data",
    )
    .bind(&caller.fid)
    .bind(&id)
    .bind(SqlJson(wrapper.json()))
    .execute(state.pool())
    .await?;
    Ok(Json(wrapper.json()))
}

async fn delete_wrapper(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ChatResult<StatusCode> {
    caller.own()?;
    vault_id(&state, &caller.fid).await?;
    let all = wrappers(&state, &caller.fid).await?;
    if !all.iter().any(|w| w["id"] == id) {
        return Err(ChatError::not_found());
    }
    if all.len() == 1 && record_count(&state, &caller.fid).await? > 0 {
        return Err(ChatError::validation(
            "id",
            "the last wrapper cannot be deleted while records exist",
        ));
    }
    sqlx::query("DELETE FROM chat_vault_wrappers WHERE fid = $1 AND id = $2")
        .bind(&caller.fid)
        .bind(&id)
        .execute(state.pool())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Record {
    id: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Deserialize)]
struct AppendBody {
    /// The vault the records are sealed for; older clients do not say.
    #[serde(default)]
    vault_id: Option<String>,
    records: Vec<Record>,
}

async fn append(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<AppendBody>,
) -> ChatResult<StatusCode> {
    caller.own()?;
    vault_id(&state, &caller.fid).await?;
    if body.records.is_empty() || body.records.len() > MAX_PER_REQUEST {
        return Err(ChatError::validation(
            "records",
            "1 to 50 records per request",
        ));
    }
    for r in &body.records {
        let ok = is_ulid(&r.id)
            && unb64u(&r.nonce).is_some_and(|n| n.len() == 24)
            && unb64u(&r.ciphertext).is_some_and(|c| !c.is_empty());
        if !ok {
            return Err(ChatError::validation(
                "records",
                "id must be a ULID, nonce 24 bytes, ciphertext b64u",
            ));
        }
        if r.ciphertext.len() > MAX_RECORD_BYTES * 4 / 3 + 4 {
            return Err(ChatError::new(
                ChatCode::PayloadTooLarge,
                "record too large",
            ));
        }
    }
    if record_count(&state, &caller.fid).await?
        + i64::try_from(body.records.len()).unwrap_or(i64::MAX)
        > MAX_RECORDS
    {
        return Err(ChatError::limit("vault records"));
    }
    let now = now_ms();
    let mut tx = state.pool().begin().await?;
    // Locked, so that the vault is not replaced before the records are in.
    let current: Option<String> =
        sqlx::query_scalar("SELECT vault_id FROM chat_vaults WHERE fid = $1 FOR SHARE")
            .bind(&caller.fid)
            .fetch_optional(&mut *tx)
            .await?;
    let current = current.ok_or_else(ChatError::not_found)?;
    if body.vault_id.is_some_and(|id| id != current) {
        return Err(ChatError::new(
            ChatCode::VaultReplaced,
            "the key backup was replaced",
        ));
    }
    for r in &body.records {
        sqlx::query(
            "INSERT INTO chat_vault_records (fid, id, nonce, ciphertext, created_at) \
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
        )
        .bind(&caller.fid)
        .bind(&r.id)
        .bind(&r.nonce)
        .bind(&r.ciphertext)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list(
    State(state): State<ChatState>,
    caller: Caller,
    Query(page): Query<Page>,
) -> ChatResult<Json<Value>> {
    caller.own()?;
    vault_id(&state, &caller.fid).await?;
    let limit = page.limit(100, 500)?;
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT id, nonce, ciphertext FROM chat_vault_records WHERE fid = $1 AND id > $2 ORDER BY id LIMIT $3",
    )
    .bind(&caller.fid)
    .bind(page.after.clone().unwrap_or_default())
    .bind(limit + 1)
    .fetch_all(state.pool())
    .await?;
    let more = i64::try_from(rows.len()).unwrap_or(0) > limit;
    let items: Vec<Value> = rows
        .iter()
        .take(usize::try_from(limit).unwrap_or(100))
        .map(|(id, nonce, ct)| json!({ "id": id, "nonce": nonce, "ciphertext": ct }))
        .collect();
    let next = if more {
        items.last().map(|i| i["id"].clone())
    } else {
        None
    };
    Ok(Json(json!({ "items": items, "next": next })))
}

async fn destroy(
    State(state): State<ChatState>,
    caller: Caller,
    headers: axum::http::HeaderMap,
) -> Result<StatusCode, axum::response::Response> {
    caller.own().map_err(IntoResponse::into_response)?;
    state.sensitive().check(&headers).await?;
    destroy_vault(&state, &caller)
        .await
        .map_err(IntoResponse::into_response)
}

async fn destroy_vault(state: &ChatState, caller: &Caller) -> ChatResult<StatusCode> {
    let removed = sqlx::query("DELETE FROM chat_vaults WHERE fid = $1")
        .bind(&caller.fid)
        .execute(state.pool())
        .await?
        .rows_affected();
    if removed == 0 {
        Err(ChatError::not_found())
    } else {
        Ok(StatusCode::NO_CONTENT)
    }
}
