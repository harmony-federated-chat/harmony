// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The vault: an encrypted key backup the provider stores (spec §4.9, §5.14). Everything in it
//! is ciphertext or wrapped key material; the server only enforces structure and limits.
//!
//! A vault whose approver key is revoked is frozen (§4.9.4): it can be read and takes nothing any
//! more. Only the sweeper removes it, 30 days after a client said that another vault has
//! everything that is in it, or the user with `DELETE /vault`.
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
use sqlx::{PgConnection, types::Json as SqlJson};

use super::{
    approvals,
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
/// How long a frozen vault stays once another one has everything that is in it (spec §4.9.4).
const FROZEN_FOR_MS: i64 = 30 * 24 * 60 * 60 * 1000;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/vault", get(show).post(create).delete(destroy))
        .route("/vault/finished", post(finish))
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
    /// The vault whose key it wraps; older clients do not say. Not stored.
    #[serde(default)]
    vault_id: Option<String>,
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

/// A stored vault without what is in it.
#[derive(sqlx::FromRow)]
struct Stored {
    vault_id: String,
    frozen_at: Option<i64>,
    finished_at: Option<i64>,
}

fn replaced() -> ChatError {
    ChatError::new(ChatCode::VaultReplaced, "the key backup was replaced")
}

/// The vaults of an actor: the one in use, then the frozen ones, the newest first.
async fn vaults(state: &ChatState, fid: &str) -> ChatResult<Vec<Stored>> {
    Ok(sqlx::query_as(
        "SELECT vault_id, frozen_at, finished_at FROM chat_vaults WHERE fid = $1 \
         ORDER BY frozen_at DESC NULLS FIRST, vault_id DESC",
    )
    .bind(fid)
    .fetch_all(state.pool())
    .await?)
}

/// The vault in use, if the caller means that one: `named` is what the request says. A client
/// that says nothing may mean a frozen one. Locked, so that it is neither frozen nor replaced
/// before the transaction ends.
async fn in_use(db: &mut PgConnection, fid: &str, named: Option<&str>) -> ChatResult<String> {
    let current: Option<String> = sqlx::query_scalar(
        "SELECT vault_id FROM chat_vaults WHERE fid = $1 AND frozen_at IS NULL FOR SHARE",
    )
    .bind(fid)
    .fetch_optional(&mut *db)
    .await?;
    let frozen: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM chat_vaults WHERE fid = $1 AND frozen_at IS NOT NULL)",
    )
    .bind(fid)
    .fetch_one(&mut *db)
    .await?;
    match current {
        None if !frozen => Err(ChatError::not_found()),
        Some(id) if named.map_or(!frozen, |named| named == id) => Ok(id),
        _ => Err(replaced()),
    }
}

async fn wrappers(db: impl sqlx::PgExecutor<'_>, fid: &str, vault: &str) -> ChatResult<Vec<Value>> {
    let rows: Vec<(SqlJson<Value>,)> = sqlx::query_as(
        "SELECT data FROM chat_vault_wrappers WHERE fid = $1 AND vault_id = $2 ORDER BY id",
    )
    .bind(fid)
    .bind(vault)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(|r| r.0.0).collect())
}

async fn record_count(db: impl sqlx::PgExecutor<'_>, fid: &str, vault: &str) -> ChatResult<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM chat_vault_records WHERE fid = $1 AND vault_id = $2",
    )
    .bind(fid)
    .bind(vault)
    .fetch_one(db)
    .await?)
}

/// `GET /vault`: the vault in use, or else the frozen one of last. Without a frozen vault the
/// answer is what it was before there were any.
async fn show(State(state): State<ChatState>, caller: Caller) -> ChatResult<Json<Value>> {
    caller.own()?;
    let mut all = Vec::new();
    for v in vaults(&state, &caller.fid).await? {
        let mut item = json!({
            "vault_id": v.vault_id,
            "wrappers": wrappers(state.pool(), &caller.fid, &v.vault_id).await?,
            "record_count": record_count(state.pool(), &caller.fid, &v.vault_id).await?,
        });
        if v.frozen_at.is_some() {
            item["frozen_at"] = v.frozen_at.into();
            item["finished_at"] = v.finished_at.into();
            item["goes_at"] = v.finished_at.map(|at| at + FROZEN_FOR_MS).into();
        }
        all.push(item);
    }
    let mut shown = all.first().cloned().ok_or_else(ChatError::not_found)?;
    let is_frozen = |v: &Value| v.get("frozen_at").is_some();
    if is_frozen(&shown) {
        shown["frozen"] = true.into();
    }
    all.retain(is_frozen);
    if !all.is_empty() {
        shown["frozen_vaults"] = all.into();
    }
    Ok(Json(shown))
}

#[derive(Deserialize)]
struct CreateBody {
    vault_id: String,
    #[serde(default)]
    wrappers: Vec<Wrapper>,
    /// The fingerprint of the vault's approver key: the vault is frozen when that is revoked.
    #[serde(default)]
    approver: Option<String>,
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
    let approver = (body.approver.as_deref())
        .map(|a| {
            (unb64u(a).and_then(|a| <[u8; 32]>::try_from(a).ok()))
                .ok_or_else(|| ChatError::validation("approver", "must be a fingerprint"))
        })
        .transpose()?;
    let now = now_ms();
    let mut tx = state.pool().begin().await?;
    // No revocation in between: this vault would not be frozen.
    approvals::lock(&mut tx, &caller.fid).await?;
    if let Some(approver) = &approver
        && approvals::was_revoked(&mut tx, &caller.fid, approver).await?
    {
        return Err(replaced());
    }
    check_successor(&mut tx, &caller.fid, approver.as_ref()).await?;
    let inserted = sqlx::query(
        "INSERT INTO chat_vaults (fid, vault_id, created_at, approver) VALUES ($1, $2, $3, $4) \
         ON CONFLICT DO NOTHING",
    )
    .bind(&caller.fid)
    .bind(&body.vault_id)
    .bind(now)
    .bind(approver.map(|a| a.to_vec()))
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
        save_wrapper(&mut tx, &caller.fid, &body.vault_id, &w).await?;
    }
    let stored = wrappers(&mut *tx, &caller.fid, &body.vault_id).await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "vault_id": body.vault_id, "wrappers": stored, "record_count": 0,
        })),
    ))
}

/// While there is a frozen vault and none in use, the new one is that of the key that took the
/// place of the revoked one: any session of the actor could otherwise put its own key there, and
/// the devices with the right one could not make theirs.
async fn check_successor(
    db: &mut PgConnection,
    fid: &str,
    approver: Option<&[u8; 32]>,
) -> ChatResult<()> {
    let waiting: bool = sqlx::query_scalar(
        "SELECT count(*) > 0 AND count(*) = count(frozen_at) FROM chat_vaults WHERE fid = $1",
    )
    .bind(fid)
    .fetch_one(&mut *db)
    .await?;
    if !waiting {
        return Ok(());
    }
    let approver = approver.ok_or_else(replaced)?;
    let counting = approvals::vault_keys(db, fid).await?;
    if counting.is_empty() || counting.contains(approver) {
        Ok(())
    } else {
        Err(replaced())
    }
}

async fn save_wrapper(
    db: &mut PgConnection,
    fid: &str,
    vault: &str,
    wrapper: &Wrapper,
) -> ChatResult<()> {
    sqlx::query(
        "INSERT INTO chat_vault_wrappers (fid, vault_id, id, data) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (fid, vault_id, id) DO UPDATE SET data = EXCLUDED.data",
    )
    .bind(fid)
    .bind(vault)
    .bind(&wrapper.id)
    .bind(SqlJson(wrapper.json()))
    .execute(db)
    .await?;
    Ok(())
}

async fn put_wrapper(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    ChatJson(mut wrapper): ChatJson<Wrapper>,
) -> ChatResult<Json<Value>> {
    caller.own()?;
    let mut tx = state.pool().begin().await?;
    // One that wraps the key of another vault would open nothing.
    let vault = in_use(&mut tx, &caller.fid, wrapper.vault_id.as_deref()).await?;
    if wrapper.id != id {
        return Err(ChatError::validation("id", "does not match the path"));
    }
    wrapper.validate()?;
    wrapper.created_at.get_or_insert_with(now_ms);
    let existing: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat_vault_wrappers WHERE fid = $1 AND vault_id = $2 AND id <> $3",
    )
    .bind(&caller.fid)
    .bind(&vault)
    .bind(&id)
    .fetch_one(&mut *tx)
    .await?;
    if existing >= 20 {
        return Err(ChatError::limit("vault wrappers"));
    }
    save_wrapper(&mut tx, &caller.fid, &vault, &wrapper).await?;
    tx.commit().await?;
    Ok(Json(wrapper.json()))
}

async fn delete_wrapper(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ChatResult<StatusCode> {
    caller.own()?;
    let mut found = None;
    for v in vaults(&state, &caller.fid).await? {
        let all = wrappers(state.pool(), &caller.fid, &v.vault_id).await?;
        if all.iter().any(|w| w["id"] == id) {
            found = Some((v, all.len()));
            break;
        }
    }
    let (vault, all) = found.ok_or_else(ChatError::not_found)?;
    // The ways into a frozen vault stay as long as it does.
    if vault.frozen_at.is_some() {
        return Err(replaced());
    }
    if all == 1 && record_count(state.pool(), &caller.fid, &vault.vault_id).await? > 0 {
        return Err(ChatError::validation(
            "id",
            "the last wrapper cannot be deleted while records exist",
        ));
    }
    let deleted = sqlx::query(
        "DELETE FROM chat_vault_wrappers w USING chat_vaults v WHERE w.fid = $1 \
         AND w.vault_id = $2 AND w.id = $3 AND v.fid = w.fid AND v.vault_id = w.vault_id \
         AND v.frozen_at IS NULL",
    )
    .bind(&caller.fid)
    .bind(&vault.vault_id)
    .bind(&id)
    .execute(state.pool())
    .await?
    .rows_affected();
    if deleted == 0 {
        return Err(replaced());
    }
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
    if vaults(&state, &caller.fid).await?.is_empty() {
        return Err(ChatError::not_found());
    }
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
    let now = now_ms();
    let mut tx = state.pool().begin().await?;
    let vault = in_use(&mut tx, &caller.fid, body.vault_id.as_deref()).await?;
    if record_count(&mut *tx, &caller.fid, &vault).await?
        + i64::try_from(body.records.len()).unwrap_or(i64::MAX)
        > MAX_RECORDS
    {
        return Err(ChatError::limit("vault records"));
    }
    for r in &body.records {
        sqlx::query(
            "INSERT INTO chat_vault_records (fid, vault_id, id, nonce, ciphertext, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
        )
        .bind(&caller.fid)
        .bind(&vault)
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

#[derive(Deserialize)]
struct WhichVault {
    /// The one in use, or else the frozen one of last, if it is left out.
    #[serde(default)]
    vault_id: Option<String>,
}

async fn list(
    State(state): State<ChatState>,
    caller: Caller,
    Query(page): Query<Page>,
    Query(which): Query<WhichVault>,
) -> ChatResult<Json<Value>> {
    caller.own()?;
    let vault = (vaults(&state, &caller.fid).await?.into_iter())
        .map(|v| v.vault_id)
        .find(|id| which.vault_id.as_ref().is_none_or(|w| w == id))
        .ok_or_else(ChatError::not_found)?;
    let limit = page.limit(100, 500)?;
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT id, nonce, ciphertext FROM chat_vault_records \
         WHERE fid = $1 AND vault_id = $2 AND id > $3 ORDER BY id LIMIT $4",
    )
    .bind(&caller.fid)
    .bind(&vault)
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

#[derive(Deserialize)]
struct FinishedBody {
    vault_id: String,
}

/// `POST /vault/finished`: everything in this frozen vault is in the one in use too. It is removed
/// after [`FROZEN_FOR_MS`]. No step-up (core §6.6): it needs a vault that can take its place, and
/// there is time to notice a mistake.
async fn finish(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<FinishedBody>,
) -> ChatResult<StatusCode> {
    caller.own()?;
    let all = vaults(&state, &caller.fid).await?;
    if !(all.iter()).any(|v| v.vault_id == body.vault_id && v.frozen_at.is_some()) {
        return Err(ChatError::not_found());
    }
    let not_yet = |why: &str| ChatError::validation("vault_id", why);
    let new = (all.iter())
        .find(|v| v.frozen_at.is_none())
        .ok_or_else(|| not_yet("there is no other vault"))?;
    if record_count(state.pool(), &caller.fid, &new.vault_id).await? == 0 {
        return Err(not_yet("the other vault is empty"));
    }
    let ways = async |id: &str| wrappers(state.pool(), &caller.fid, id).await;
    if ways(&new.vault_id).await?.is_empty() && !ways(&body.vault_id).await?.is_empty() {
        return Err(not_yet("nothing opens the other vault"));
    }
    sqlx::query(
        "UPDATE chat_vaults SET finished_at = COALESCE(finished_at, $3) \
         WHERE fid = $1 AND vault_id = $2 AND frozen_at IS NOT NULL",
    )
    .bind(&caller.fid)
    .bind(&body.vault_id)
    .bind(now_ms())
    .execute(state.pool())
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Freezes the vault in use if its approver key is among `revoked`. An older client did not say
/// which one that is: then it is if the request names the vault (`named`), or `all` keys of
/// vaults that counted were revoked.
pub(crate) async fn freeze(
    db: &mut PgConnection,
    fid: &str,
    revoked: &[Vec<u8>],
    named: Option<&str>,
    all: bool,
) -> ChatResult<()> {
    sqlx::query(
        "UPDATE chat_vaults SET frozen_at = $2 WHERE fid = $1 AND frozen_at IS NULL \
         AND CASE WHEN approver IS NULL THEN $5 OR vault_id = $4 ELSE approver = ANY($3) END",
    )
    .bind(fid)
    .bind(now_ms())
    .bind(revoked)
    .bind(named)
    .bind(all)
    .execute(db)
    .await?;
    Ok(())
}

/// Removes the frozen vaults whose time is over, as long as there is something in another one.
/// Housekeeping, run by the sweeper.
pub(crate) async fn sweep(state: &ChatState) -> ChatResult<()> {
    sqlx::query(
        "DELETE FROM chat_vaults v WHERE v.frozen_at IS NOT NULL AND v.finished_at <= $1 \
         AND EXISTS (SELECT 1 FROM chat_vault_records r \
         WHERE r.fid = v.fid AND r.vault_id <> v.vault_id)",
    )
    .bind(now_ms() - FROZEN_FOR_MS)
    .execute(state.pool())
    .await?;
    Ok(())
}

/// Deletes the vault and every frozen one: the user confirmed that the backup is to go.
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
