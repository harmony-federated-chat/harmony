// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Migrations (core §12), under `/.p2/core/v1/`. The pinned spec fixes the behaviour but leaves
//! the routes to its API documentation; Harmony's reading is in `docs/spec-notes.md`.
//!
//! - Redirects (§12.2.1): `POST|PUT|DELETE /redirect`, `POST /redirect/confirm`,
//!   `GET /redirect/{fid}`.
//! - Re-signing (§12.3, §12.4): `POST|PUT /resign/grants`, `DELETE /resign/grants/{new}`,
//!   `GET|POST /resign/{old}`.
//! - Data (§12.5, §12.7): `POST /export`, `POST /import`, `DELETE /account`.
//!
//! Migrating is not a sensitive action (§12.1); exporting and deleting an account are (they take
//! data out, or end the account), and so is nothing else here.
//!
//! `PUT /redirect` wants every active key proven (§12.1.1). A device only holds its own key, so
//! the calling session's key is enough if the session passed a sensitive action check in the
//! last [`CONFIRMED_SECS`] (the apps export right before a move).

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{Arc, Mutex, PoisonError},
};

use axum::{
    Json, Router,
    body::Body,
    extract::{Extension, Path, Query, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use harmony_core::{
    certs::IdCert,
    challenge::{ChallengeString, KeyTrialRequest},
    fid::Fid,
    keys::Signature,
    migration::{
        BatchMessage, ExportArchive, MessageBatch, RawrFile, ResigningKey, ResourceId,
        export_file_name, ownership_only_change,
    },
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    rawr::{extension_of, type_of},
    services::{caller, sensitive},
};
use crate::{
    AppState,
    capabilities::{CORE_BASE_PATH, Capabilities, Endpoint},
    error::{ApiError, ApiJson, ErrorCode, FieldError},
    federation::CertStatus,
    gateway::{AuthError, SessionKey},
    http::{BodyError, read_body},
    identity::now_secs,
    idp::pocket_admin::{AdminError, PocketAdmin},
    migration::{ResignedMessage, StoredMessage},
    repo::{AccountRepo, GrantRepo, KeyBackupRepo, RawrRepo, Redirect, RedirectRepo, Resource},
};

/// How long a challenge string of a grant or redirect can be answered.
const CHALLENGE_TTL_SECS: u64 = 300;
/// How long a passed sensitive action check stands in for the keys of the other devices.
const CONFIRMED_SECS: i64 = 600;
/// Header of the body size limit (§12.4.2.1).
const BODY_LIMIT_HEADER: &str = "x-p2-return-body-size-limit";
/// The most keys a grant may allow.
const MAX_ALLOWED_KEYS: usize = 64;

pub fn register(capabilities: &mut Capabilities) {
    for (method, path) in [
        (Method::POST, "/redirect"),
        (Method::PUT, "/redirect"),
        (Method::DELETE, "/redirect"),
        (Method::POST, "/redirect/confirm"),
        (Method::GET, "/redirect/{fid}"),
        (Method::POST, "/resign/grants"),
        (Method::PUT, "/resign/grants"),
        (Method::DELETE, "/resign/grants/{new}"),
        (Method::GET, "/resign/{old}"),
        (Method::POST, "/resign/{old}"),
        (Method::POST, "/export"),
        (Method::POST, "/import"),
        (Method::DELETE, "/account"),
    ] {
        capabilities.register_endpoint(Endpoint::new(&method, format!("{CORE_BASE_PATH}{path}")));
    }
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/redirect",
            post(redirect_request)
                .put(redirect_complete)
                .delete(redirect_remove),
        )
        .route("/redirect/confirm", post(redirect_confirm))
        .route("/redirect/{fid}", get(redirect_status))
        .route("/resign/grants", post(grant_request).put(grant_complete))
        .route("/resign/grants/{new}", delete(grant_abort))
        .route("/resign/{old}", get(resign_fetch).post(resign_commit))
        .route("/export", post(export))
        .route("/import", post(import))
        .route("/account", delete(delete_account))
        .layer(Extension(Arc::new(Imports::default())))
}

/// The actors with an import running: one at a time each, as an archive is held in memory.
#[derive(Default)]
struct Imports(Mutex<HashSet<String>>);

impl Imports {
    fn start(self: &Arc<Self>, fid: String) -> Result<Importing, ApiError> {
        let mut running = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if !running.insert(fid.clone()) {
            return Err(
                ApiError::new(ErrorCode::RateLimited).detail("an import is already running")
            );
        }
        Ok(Importing(self.clone(), fid))
    }
}

/// A running import; dropping it (also when the client goes away) frees the actor's place.
struct Importing(Arc<Imports>, String);

impl Drop for Importing {
    fn drop(&mut self) {
        let mut running = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
        running.remove(&self.1);
    }
}

fn invalid(field: &str, why: impl std::fmt::Display) -> ApiError {
    ApiError::validation(vec![FieldError::new(field, why.to_string())])
}

fn parse_fid(field: &str, raw: &str) -> Result<Fid, ApiError> {
    raw.parse()
        .map_err(|_| invalid(field, "not a federation ID"))
}

/// The actor behind an HSAT or an FSAT: a migration call may come from an actor of another
/// server (§6.8, and the baseline profile §11.2 for re-signing).
async fn any_actor(state: &AppState, headers: &HeaderMap) -> Result<SessionKey, ApiError> {
    actor(state, headers, false).await
}

/// The same for the old actor's re-signing grants, which the baseline profile allows (§11.2.1):
/// a baseline token (BSAT) is accepted here and nowhere else in this module.
async fn old_actor(state: &AppState, headers: &HeaderMap) -> Result<SessionKey, ApiError> {
    actor(state, headers, true).await
}

async fn actor(
    state: &AppState,
    headers: &HeaderMap,
    allow_baseline: bool,
) -> Result<SessionKey, ApiError> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| ApiError::new(ErrorCode::Unauthorized))?;
    let authenticator: &dyn crate::gateway::SessionAuthenticator =
        if allow_baseline && token.starts_with(crate::federation::fsat::BSAT_PREFIX) {
            state.federation.bsat.as_ref()
        } else {
            state.tokens.as_ref()
        };
    authenticator
        .authenticate(token)
        .await
        .map_err(|err| match err {
            AuthError::Invalid => ApiError::new(ErrorCode::Unauthorized),
            AuthError::Unavailable(_) => ApiError::new(ErrorCode::Unavailable),
        })
}

fn is_local(state: &AppState, fid: &Fid) -> bool {
    fid.host().eq_ignore_ascii_case(&state.config.domain)
}

/// A fresh challenge string for a key trial, remembered so it can be used once.
async fn new_challenge(state: &AppState) -> Result<ChallengeString, ApiError> {
    let expires = now_secs() + CHALLENGE_TTL_SECS;
    let challenge =
        ChallengeString::generate(&mut rand::rngs::OsRng, &state.config.domain, expires).map_err(
            |err| {
                tracing::error!(error = %err, "cannot make a challenge string");
                ApiError::new(ErrorCode::Internal)
            },
        )?;
    state
        .federation
        .sessions
        .create_challenge(challenge.nonce(), expires)
        .await?;
    Ok(challenge)
}

fn challenge_body(challenge: &ChallengeString, certs: &[IdCert]) -> Value {
    json!({
        "challenge": String::from_utf8_lossy(&challenge.to_canonical_vec()),
        "keys": certs.iter().map(|c| c.serial().to_decimal()).collect::<Vec<_>>(),
    })
}

/// Checks the answers to a key trial: the challenge string is ours and unused, and for every
/// certificate in `certs` there is a signature by its key (§4.6, §12.1.1).
async fn check_trials(
    state: &AppState,
    fid: &Fid,
    challenge: &str,
    trials: &[KeyTrialRequest],
    certs: &[IdCert],
) -> Result<(), ApiError> {
    let parsed = redeem_challenge(state, challenge).await?;
    match certs
        .iter()
        .find(|cert| !proven(&parsed, fid, trials, cert))
    {
        Some(cert) => Err(unproven(cert)),
        None => Ok(()),
    }
}

/// The challenge string of a key trial, if it is ours and unused; it is used up now.
async fn redeem_challenge(state: &AppState, challenge: &str) -> Result<ChallengeString, ApiError> {
    let now = now_secs();
    let parsed = ChallengeString::parse_for_actor(challenge.as_bytes(), &state.config.domain, now)
        .map_err(|e| invalid("challenge", e))?;
    if !state
        .federation
        .sessions
        .consume_challenge(parsed.nonce(), now)
        .await?
    {
        return Err(ApiError::new(ErrorCode::Unauthorized)
            .detail("the challenge string is unknown, expired or used"));
    }
    Ok(parsed)
}

/// Whether `trials` holds a signature over `challenge` by the key of `cert`.
fn proven(
    challenge: &ChallengeString,
    fid: &Fid,
    trials: &[KeyTrialRequest],
    cert: &IdCert,
) -> bool {
    let now = now_secs();
    trials
        .iter()
        .filter(|t| t.federation_id == *fid && t.cert_serial == *cert.serial())
        .filter_map(|t| Signature::from_bytes(&t.signature).ok())
        .any(|signature| challenge.verify(&signature, cert, now).is_ok())
}

fn unproven(cert: &IdCert) -> ApiError {
    ApiError::new(ErrorCode::Forbidden).detail(format!(
        "the key trial for certificate {} is missing or does not verify",
        cert.serial().to_decimal()
    ))
}

#[derive(Deserialize)]
struct RedirectBody {
    target: String,
}

#[derive(Deserialize)]
struct RedirectComplete {
    target: String,
    challenge: String,
    trials: Vec<KeyTrialRequest>,
    /// The source's signed move statement (harmony-chat §8.4), which hosts check. Kept as it is.
    #[serde(default)]
    statement: Option<Value>,
}

/// The largest move statement, in bytes of JSON.
const MAX_STATEMENT: usize = 16 * 1024;

/// `POST /redirect`: the source asks for a redirect to `target`; the answer lists the keys to
/// prove and the challenge string to sign (§12.2.1).
async fn redirect_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<RedirectBody>,
) -> Result<Json<Value>, ApiError> {
    let (fid, _) = caller(&state, &headers).await?;
    let target = parse_fid("target", &body.target)?;
    if target == fid {
        return Err(invalid("target", "an actor cannot redirect to itself"));
    }
    ensure_valid_actor(&state, &target).await?;
    RedirectRepo::new(state.pool.clone())
        .request(&fid.to_string(), &target.to_string())
        .await?;
    let certs: Vec<IdCert> = state
        .actor_certs()
        .valid_at(&fid, None, now_secs(), true)
        .await?
        .into_iter()
        .map(|c| c.cert)
        .collect();
    let challenge = new_challenge(&state).await?;
    Ok(Json(challenge_body(&challenge, &certs)))
}

/// A redirection target is a valid actor of a reachable home server.
async fn ensure_valid_actor(state: &AppState, target: &Fid) -> Result<(), ApiError> {
    let valid = if is_local(state, target) {
        !state
            .actor_certs()
            .valid_at(target, None, now_secs(), true)
            .await?
            .is_empty()
    } else {
        state
            .federation
            .resolver
            .actor_has_certs(target)
            .await
            .map_err(|e| {
                ApiError::new(ErrorCode::Unavailable)
                    .detail(format!("the target's home server cannot be asked: {e}"))
            })?
    };
    if valid {
        Ok(())
    } else {
        Err(invalid("target", "not a valid actor"))
    }
}

/// `PUT /redirect`: the source completes the key trial for every active ID-Cert, or, right
/// after a sensitive action check, for the calling session's own.
async fn redirect_complete(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<RedirectComplete>,
) -> Result<Json<Value>, ApiError> {
    let (fid, session) = caller(&state, &headers).await?;
    let target = parse_fid("target", &body.target)?;
    // Before the challenge is used up.
    if let Some(statement) = &body.statement {
        let names = statement["from"] == json!(fid) && statement["to"] == json!(target);
        if !names || statement.to_string().len() > MAX_STATEMENT {
            return Err(invalid("statement", "not a statement of this move"));
        }
    }
    let repo = RedirectRepo::new(state.pool.clone());
    if repo
        .get(&fid.to_string())
        .await?
        .is_none_or(|r| r.target != target.to_string())
    {
        return Err(
            ApiError::new(ErrorCode::Conflict).detail("request the redirect to this target first")
        );
    }
    let certs: Vec<IdCert> = state
        .actor_certs()
        .valid_at(&fid, None, now_secs(), true)
        .await?
        .into_iter()
        .map(|c| c.cert)
        .collect();
    let parsed = redeem_challenge(&state, &body.challenge).await?;
    if let Some(missing) = certs
        .iter()
        .find(|cert| !proven(&parsed, &fid, &body.trials, cert))
    {
        let own_proven = state
            .actor_certs()
            .valid_at(&fid, Some(&session), now_secs(), true)
            .await?
            .iter()
            .any(|c| proven(&parsed, &fid, &body.trials, &c.cert));
        if !(own_proven
            && state
                .issuance
                .recently_confirmed(&headers, CONFIRMED_SECS)
                .await?)
        {
            return Err(unproven(missing));
        }
    }
    if let Some(statement) = &body.statement {
        repo.set_statement(&fid.to_string(), statement).await?;
    }
    let row = repo
        .confirm_source(&fid.to_string(), &target.to_string())
        .await?;
    announce(&state, &row).await;
    Ok(Json(json!({ "status": row.status() })))
}

#[derive(Deserialize)]
struct ConfirmBody {
    source: String,
}

/// `POST /redirect/confirm`: the target, authenticated with an HSAT or FSAT, confirms the
/// redirect from `source` (§12.2.1, "Alice New" in the diagram).
async fn redirect_confirm(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<ConfirmBody>,
) -> Result<Json<Value>, ApiError> {
    let target = any_actor(&state, &headers).await?;
    let source = parse_fid("source", &body.source)?;
    if !is_local(&state, &source) {
        return Err(invalid("source", "not an actor of this server"));
    }
    let repo = RedirectRepo::new(state.pool.clone());
    let known = repo.get(&source.to_string()).await?.is_some()
        || !state
            .actor_certs()
            .valid_at(&source, None, now_secs(), true)
            .await?
            .is_empty();
    if !known {
        return Err(ApiError::new(ErrorCode::NotFound).detail("no such actor"));
    }
    let row = repo
        .confirm_target(&source.to_string(), &target.fid.to_string())
        .await?
        .ok_or_else(|| {
            ApiError::new(ErrorCode::Conflict).detail("the source confirmed another target")
        })?;
    announce(&state, &row).await;
    Ok(Json(json!({ "status": row.status() })))
}

async fn announce(state: &AppState, row: &Redirect) {
    if !row.active() {
        return;
    }
    if let (Ok(source), Ok(target)) = (row.source.parse::<Fid>(), row.target.parse::<Fid>()) {
        for hooks in state.migration.all() {
            hooks.redirect_confirmed(&source, &target).await;
        }
    }
}

/// `DELETE /redirect`: the source ends its redirect.
async fn redirect_remove(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let (fid, _) = caller(&state, &headers).await?;
    RedirectRepo::new(state.pool.clone())
        .delete(&fid.to_string())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /redirect/{fid}`: public; whether requests for `fid` are redirected, and where. Other
/// servers (a chat host moving memberships, §8.4 of harmony-chat) ask this to see a confirmed
/// redirect without trusting the caller.
async fn redirect_status(
    State(state): State<AppState>,
    Path(fid): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let fid = parse_fid("fid", &fid)?;
    let row = if is_local(&state, &fid) {
        RedirectRepo::new(state.pool.clone())
            .get(&fid.to_string())
            .await?
            .filter(Redirect::active)
    } else {
        None
    };
    row.map(|r| Json(json!({ "source": r.source, "target": r.target, "permanent": r.permanent })))
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound).detail("no redirect"))
}

/// The 307 or 308 answer for requests about a redirected actor (§12.2.1), or `None`.
pub(super) async fn redirect_response(
    state: &AppState,
    fid: &Fid,
    service: Option<&str>,
) -> Result<Option<Response>, ApiError> {
    let Some(row) = RedirectRepo::new(state.pool.clone())
        .get(&fid.to_string())
        .await?
        .filter(Redirect::active)
    else {
        return Ok(None);
    };
    let target = parse_fid("target", &row.target)?;
    // A foreign target's API is where its home server publishes it (§5.2), not necessarily
    // `https://<domain>`.
    let base = if is_local(state, &target) {
        format!(
            "{}{CORE_BASE_PATH}",
            state.config.public_url.trim_end_matches('/')
        )
    } else {
        state.federation.resolver.api_base(&target.host()).await
    };
    let mut location = format!("{base}/services/discover/{target}");
    if let Some(service) = service {
        location.push('/');
        location.push_str(service);
    }
    let status = if row.permanent {
        StatusCode::PERMANENT_REDIRECT
    } else {
        StatusCode::TEMPORARY_REDIRECT
    };
    let mut response = status.into_response();
    if let Ok(value) = HeaderValue::from_str(&location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    Ok(Some(response))
}

// ----- Re-signing grants (§12.3) -----

async fn signing_certs(
    state: &AppState,
    owner: &Fid,
    only: &[u64],
) -> Result<Vec<IdCert>, ApiError> {
    let mut certs: Vec<IdCert> = Vec::new();
    for hooks in state.migration.all() {
        for cert in hooks.signing_certs(owner, only).await? {
            if !certs.iter().any(|c| c.serial() == cert.serial()) {
                certs.push(cert);
            }
        }
    }
    Ok(certs)
}

fn serial_u64(cert: &IdCert) -> Option<u64> {
    cert.serial().to_decimal().parse().ok()
}

#[derive(Deserialize)]
struct GrantRequest {
    new: String,
    #[serde(rename = "allowedResigningKeys")]
    allowed_resigning_keys: Vec<ResigningKey>,
    #[serde(default)]
    serials: Vec<String>,
}

/// `POST /resign/grants`: the old actor asks to allow `new` to re-sign its messages with the
/// listed keys; the answer is the key trial to complete.
async fn grant_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<GrantRequest>,
) -> Result<Json<Value>, ApiError> {
    let old = old_actor(&state, &headers).await?.fid;
    let new = parse_fid("new", &body.new)?;
    let keys = &body.allowed_resigning_keys;
    if keys.is_empty() || keys.len() > MAX_ALLOWED_KEYS {
        return Err(invalid(
            "allowedResigningKeys",
            format!("must list 1 to {MAX_ALLOWED_KEYS} keys"),
        ));
    }
    let only: Vec<u64> = body
        .serials
        .iter()
        .map(|s| {
            s.parse()
                .map_err(|_| invalid("serials", "must be decimal numbers"))
        })
        .collect::<Result<_, _>>()?;
    let certs = signing_certs(&state, &old, &only).await?;
    if certs.is_empty() {
        return Err(ApiError::new(ErrorCode::Conflict)
            .detail("this server holds no messages of yours that can be re-signed"));
    }
    let serials: Vec<i64> = certs
        .iter()
        .filter_map(|c| serial_u64(c).and_then(|n| i64::try_from(n).ok()))
        .collect();
    GrantRepo::new(state.pool.clone())
        .start(
            &old.to_string(),
            &new.to_string(),
            &keys
                .iter()
                .map(|k| k.as_str().to_owned())
                .collect::<Vec<_>>(),
            &serials,
        )
        .await?;
    let challenge = new_challenge(&state).await?;
    Ok(Json(challenge_body(&challenge, &certs)))
}

#[derive(Deserialize)]
struct GrantComplete {
    new: String,
    challenge: String,
    trials: Vec<KeyTrialRequest>,
}

/// `PUT /resign/grants`: the old actor passes the key trial for every key to verify; the grant
/// becomes active until `expires`.
async fn grant_complete(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<GrantComplete>,
) -> Result<Json<Value>, ApiError> {
    let old = old_actor(&state, &headers).await?.fid;
    let new = parse_fid("new", &body.new)?;
    let repo = GrantRepo::new(state.pool.clone());
    let grant = repo
        .get(&old.to_string(), &new.to_string())
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::Conflict).detail("request the grant first"))?;
    let only: Vec<u64> = grant
        .serials
        .iter()
        .filter_map(|s| u64::try_from(*s).ok())
        .collect();
    let certs = signing_certs(&state, &old, &only).await?;
    check_trials(&state, &old, &body.challenge, &body.trials, &certs).await?;
    let expires = now_secs() + state.config.migration.resign_window.as_secs();
    repo.activate(&old.to_string(), &new.to_string(), expires)
        .await?;
    Ok(Json(json!({ "expires": expires })))
}

/// `DELETE /resign/grants/{new}`: the old actor aborts re-signing for `new`.
async fn grant_abort(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(new): Path<String>,
) -> Result<StatusCode, ApiError> {
    let old = old_actor(&state, &headers).await?.fid;
    let new = parse_fid("new", &new)?;
    if GrantRepo::new(state.pool.clone())
        .delete(&old.to_string(), &new.to_string())
        .await?
    {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::new(ErrorCode::NotFound).detail("no such grant"))
    }
}

/// The active grant of `old` for the calling actor, or 403.
async fn active_grant(
    state: &AppState,
    old: &Fid,
    new: &Fid,
) -> Result<crate::repo::Grant, ApiError> {
    GrantRepo::new(state.pool.clone())
        .get(&old.to_string(), &new.to_string())
        .await?
        .filter(|g| g.active && g.expires_at > now_secs())
        .ok_or_else(|| {
            ApiError::new(ErrorCode::Forbidden)
                .detail("re-signing is not allowed for you, or the allowed time is over")
        })
}

fn with_limit_header(mut response: Response, limit: usize) -> Response {
    response
        .headers_mut()
        .insert(BODY_LIMIT_HEADER, HeaderValue::from(limit));
    response
}

/// Groups messages into batches by signing certificate (§12.4.1).
fn batches_of(messages: Vec<StoredMessage>) -> Vec<MessageBatch> {
    let mut order: Vec<String> = Vec::new();
    let mut by_cert: BTreeMap<String, MessageBatch> = BTreeMap::new();
    for message in messages {
        let serial = message.cert.serial().to_decimal();
        let batch = by_cert.entry(serial.clone()).or_insert_with(|| {
            order.push(serial);
            MessageBatch {
                id_cert: message.cert.to_pem(),
                messages: Vec::new(),
            }
        });
        batch.messages.push(BatchMessage {
            id: message.id,
            signature: message.signature,
            content: message.content,
        });
    }
    order
        .into_iter()
        .filter_map(|s| by_cert.remove(&s))
        .collect()
}

/// `GET /resign/{old}[?limit=&serial=]`: the next batches of messages the calling (new) actor
/// may re-sign.
async fn resign_fetch(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(old): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    let new = any_actor(&state, &headers).await?.fid;
    let old = parse_fid("old", &old)?;
    let grant = active_grant(&state, &old, &new).await?;
    let config = &state.config.migration;
    let limit = match query.get("limit") {
        Some(raw) => raw
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=config.resign_page).contains(n))
            .ok_or_else(|| invalid("limit", format!("must be 1 to {}", config.resign_page)))?,
        None => config.resign_page.min(100),
    };
    let mut only: Vec<u64> = grant
        .serials
        .iter()
        .filter_map(|s| u64::try_from(*s).ok())
        .collect();
    if let Some(raw) = query.get("serial") {
        let wanted: u64 = raw
            .parse()
            .map_err(|_| invalid("serial", "must be a decimal number"))?;
        only.retain(|s| *s == wanted);
        if only.is_empty() {
            return Err(ApiError::new(ErrorCode::Forbidden)
                .detail("the grant does not cover that certificate"));
        }
    }
    let mut messages: Vec<StoredMessage> = Vec::new();
    for hooks in state.migration.all() {
        let room = limit - messages.len();
        if room == 0 {
            break;
        }
        messages.extend(hooks.pending(&old, &only, room).await?);
    }
    // Stay within the body size limit the server announces: whole messages only, one at least.
    if config.resign_body_limit > 0 {
        let mut size = 0usize;
        let mut keep = 0usize;
        for message in &messages {
            size += message.content.to_string().len() + message.signature.len() + 256;
            if keep > 0 && size > config.resign_body_limit {
                break;
            }
            keep += 1;
        }
        messages.truncate(keep);
    }
    let response = if messages.is_empty() {
        StatusCode::NO_CONTENT.into_response()
    } else {
        Json(json!({ "batches": batches_of(messages) })).into_response()
    };
    Ok(with_limit_header(response, config.resign_body_limit))
}

#[derive(Deserialize)]
struct CommitBody {
    batches: Vec<MessageBatch>,
}

/// Whether `cert` is a currently valid ID-Cert of `fid`, issued by its home server (§12.3: "a
/// valid ID-Cert, issued by the correct home server").
async fn cert_is_valid(state: &AppState, fid: &Fid, cert: &IdCert) -> Result<(), String> {
    if cert.fid() != Some(fid) {
        return Err("the certificate belongs to another actor".into());
    }
    if is_local(state, fid) {
        let stored = state
            .actor_certs()
            .by_serial(cert.serial())
            .await
            .map_err(|e| e.to_string())?;
        let now = now_secs();
        match stored {
            Some((owner, _, stored))
                if owner == *fid
                    && stored.cert.as_der() == cert.as_der()
                    && stored.invalidated_at.is_none()
                    && stored.cert.validity().not_before <= now
                    && now <= stored.cert.validity().not_after =>
            {
                Ok(())
            }
            _ => Err("the certificate is not a valid ID-Cert of this server".into()),
        }
    } else {
        match state
            .federation
            .resolver
            .actor_status(fid, cert.serial(), true)
            .await
        {
            CertStatus::Current(resolved) if resolved.cert.as_der() == cert.as_der() => Ok(()),
            CertStatus::Unavailable => Err("the actor's home server cannot be reached".into()),
            _ => Err("the certificate is not valid at its home server".into()),
        }
    }
}

/// The messages a commit may store and the reasons for the others.
async fn vet(
    state: &AppState,
    new: &Fid,
    grant: &crate::repo::Grant,
    batches: &[MessageBatch],
    originals: &HashMap<String, (usize, StoredMessage)>,
) -> (Vec<FieldError>, Vec<(usize, ResignedMessage)>) {
    let allowed: HashSet<&str> = grant.allowed_keys.iter().map(String::as_str).collect();
    let mut rejected: Vec<FieldError> = Vec::new();
    let mut accepted: Vec<(usize, ResignedMessage)> = Vec::new();
    for batch in batches {
        let ids = || batch.messages.iter().map(|m| m.id.clone());
        let fail = |rejected: &mut Vec<FieldError>, why: String| {
            rejected.extend(ids().map(|id| FieldError::new(id, why.clone())));
        };
        let cert = match batch.verify() {
            Ok(cert) => cert,
            Err(err) => {
                fail(&mut rejected, err.to_string());
                continue;
            }
        };
        if !allowed.contains(ResigningKey::of(cert.public_key()).as_str()) {
            fail(&mut rejected, "the key is not on the allowed list".into());
            continue;
        }
        if let Err(why) = cert_is_valid(state, new, &cert).await {
            fail(&mut rejected, why);
            continue;
        }
        for message in &batch.messages {
            let Some((index, original)) = originals.get(&message.id) else {
                rejected.push(FieldError::new(&message.id, "no such message to re-sign"));
                continue;
            };
            let covered = serial_u64(&original.cert)
                .and_then(|n| i64::try_from(n).ok())
                .is_some_and(|n| grant.serials.contains(&n));
            if !covered {
                rejected.push(FieldError::new(
                    &message.id,
                    "the grant does not cover the old certificate",
                ));
            } else if !ownership_only_change(&original.content, &message.content) {
                rejected.push(FieldError::new(
                    &message.id,
                    "more than the owner and signature fields changed",
                ));
            } else {
                accepted.push((
                    *index,
                    ResignedMessage {
                        id: message.id.clone(),
                        cert: cert.clone(),
                        signature: message.signature.clone(),
                        content: message.content.clone(),
                    },
                ));
            }
        }
    }
    (rejected, accepted)
}

/// `POST /resign/{old}`: the new actor commits batches it re-signed. Everything is checked
/// first; one failure rejects the request (listing the message identifiers), and nothing is
/// stored.
async fn resign_commit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(old): Path<String>,
    body: Body,
) -> Result<Response, ApiError> {
    let new = any_actor(&state, &headers).await?.fid;
    let old = parse_fid("old", &old)?;
    let config = &state.config.migration;
    // 0 means no limit of its own; the server's hard limit still holds.
    let limit = match config.resign_body_limit {
        0 => usize::MAX,
        limit => limit,
    };
    let body = match read_body(body, limit).await {
        Ok(body) => body,
        Err(BodyError::TooLarge) => {
            return Ok(with_limit_header(
                ApiError::new(ErrorCode::PayloadTooLarge)
                    .detail(format!("at most {limit} bytes per request"))
                    .into_response(),
                config.resign_body_limit,
            ));
        }
        Err(broken) => return Err(broken.into()),
    };
    let grant = active_grant(&state, &old, &new).await?;
    let now = now_secs();
    let interval = u64::from(config.resign_interval_secs);
    if interval > 0 && now < grant.last_commit_at + interval {
        let wait = grant.last_commit_at + interval - now;
        let mut response = ApiError::new(ErrorCode::RateLimited)
            .detail("wait before sending the next batch")
            .into_response();
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(wait));
        return Ok(response);
    }
    let CommitBody { batches } = serde_json::from_slice(&body)
        .map_err(|e| invalid("body", format!("not a list of batches: {e}")))?;
    let hooks = state.migration.all();
    let mut ids: Vec<String> = batches
        .iter()
        .flat_map(|b| b.messages.iter().map(|m| m.id.clone()))
        .collect();
    let total = ids.len();
    ids.sort();
    ids.dedup();
    if ids.len() != total {
        return Err(invalid("body", "a message appears twice"));
    }
    if ids.is_empty() {
        return Err(invalid("body", "no messages"));
    }
    // Who holds the originals.
    let mut originals: HashMap<String, (usize, StoredMessage)> = HashMap::new();
    for (index, hook) in hooks.iter().enumerate() {
        for message in hook.originals(&old, &ids).await? {
            originals
                .entry(message.id.clone())
                .or_insert((index, message));
        }
    }
    let (rejected, accepted) = vet(&state, &new, &grant, &batches, &originals).await;
    if !rejected.is_empty() {
        return Err(ApiError::validation(rejected));
    }
    for (index, hook) in hooks.iter().enumerate() {
        let mine: Vec<ResignedMessage> = accepted
            .iter()
            .filter(|(i, _)| *i == index)
            .map(|(_, m)| m.clone())
            .collect();
        if !mine.is_empty() {
            hook.apply(&old, &new, &mine).await?;
        }
    }
    GrantRepo::new(state.pool.clone())
        .committed(&old.to_string(), &new.to_string(), now_secs())
        .await?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    if interval > 0 {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(interval));
    }
    Ok(response)
}

// ----- Export, import, delete (§12.5, §12.7) -----

fn digits(count: usize) -> String {
    use rand::Rng;
    let mut rng = rand::rngs::OsRng;
    (0..count)
        .map(|_| char::from(b'0' + rng.gen_range(0..10u8)))
        .collect()
}

/// `POST /export`: the actor's data as a `.tar.gz` (§12.7). A sensitive action: it takes the
/// actor's data (and encrypted key material) out of the server.
async fn export(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    let (fid, session) = caller(&state, &headers).await?;
    sensitive(&state, &headers, &fid, &session).await?;
    let mut messages: Vec<StoredMessage> = Vec::new();
    for hooks in state.migration.all() {
        messages.extend(hooks.export(&fid).await?);
    }
    let rawr = if state.config.migration.rawr_enabled {
        RawrRepo::new(state.pool.clone())
            .of_owner(&fid.to_string())
            .await?
            .into_iter()
            .map(|r| RawrFile {
                name: format!("{}{}", r.id, extension_of(&r.content_type)),
                data: r.data,
                access: r.access,
            })
            .collect()
    } else {
        Vec::new()
    };
    let archive = ExportArchive {
        messages: batches_of(messages),
        rawr,
        certs: state
            .actor_certs()
            .all_of(&fid)
            .await?
            .iter()
            .map(|c| c.cert.to_pem())
            .collect(),
        crypt_certs: KeyBackupRepo::new(state.pool.clone())
            .get(&fid.to_string(), None)
            .await?,
    };
    let bytes = archive.to_tar_gz().map_err(|e| {
        tracing::error!(error = %e, "cannot write the export archive");
        ApiError::new(ErrorCode::Internal)
    })?;
    let name = export_file_name(&fid, &digits(20));
    let mut response = bytes.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/gzip"),
    );
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

/// `POST /import`: the actor imports an archive it re-signed (§12.5 steps 3 and 4). The server
/// verifies every batch (signatures, and that its certificate is a valid one of the caller)
/// before it stores anything.
async fn import(
    State(state): State<AppState>,
    Extension(imports): Extension<Arc<Imports>>,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<Value>, ApiError> {
    let (fid, _) = caller(&state, &headers).await?;
    let config = &state.config.migration;
    let _importing = imports.start(fid.to_string())?;
    let body = read_body(body, config.import_max_bytes).await?;
    let archive =
        ExportArchive::from_tar_gz(&body, config.import_max_bytes).map_err(|e| match e {
            harmony_core::migration::ArchiveError::TooLarge => {
                ApiError::new(ErrorCode::PayloadTooLarge)
            }
            other => invalid("body", other),
        })?;
    let mut checked: Vec<(IdCert, MessageBatch)> = Vec::new();
    for batch in &archive.messages {
        let cert = batch.verify().map_err(|e| invalid("messages.p2mb", e))?;
        cert_is_valid(&state, &fid, &cert)
            .await
            .map_err(|why| invalid("messages.p2mb", why))?;
        checked.push((cert, batch.clone()));
    }
    let mut messages = 0;
    let mut skipped: Vec<String> = Vec::new();
    for hooks in state.migration.all() {
        let done = hooks.import(&fid, &checked).await?;
        messages += done.imported;
        skipped.extend(done.skipped);
    }
    let mut rawr = 0;
    let repo = RawrRepo::new(state.pool.clone());
    for file in archive.rawr {
        let stem = file.name.split('.').next().unwrap_or_default().to_owned();
        let ok = state.config.migration.rawr_enabled
            && file.data.len() <= config.rawr_max_bytes
            && stem.parse::<ResourceId>().is_ok();
        let stored = ok
            && repo
                .insert(&Resource {
                    id: stem.clone(),
                    owner: fid.to_string(),
                    content_type: type_of(&file.name),
                    data: file.data,
                    access: file.access,
                })
                .await?;
        if stored {
            rawr += 1;
        } else {
            skipped.push(stem);
        }
    }
    Ok(Json(
        json!({ "messages": messages, "rawr": rawr, "skipped": skipped }),
    ))
}

/// Deletes the Pocket ID user behind `fid` through the admin API, if Pocket ID is configured. The
/// user is the account row's external ID, never the subject of an old session under this name,
/// which may be somebody else's. A user Pocket ID does not know is fine.
async fn delete_pocket_user(state: &AppState, fid: &Fid) -> Result<(), ApiError> {
    let Some(config) = state.config.pocket_id.as_ref() else {
        return Ok(());
    };
    let Some(actor) = state.actors().find_by_localpart(fid.local_name()).await? else {
        return Ok(());
    };
    let _one_at_a_time = state.admin_removal.lock().await;
    crate::admin::keep_an_admin(state, &actor.external_id).await?;
    match PocketAdmin::new(config)
        .delete_user(&actor.external_id)
        .await
    {
        Ok(()) | Err(AdminError::NotFound) => Ok(()),
        Err(err) => Err(err.into()),
    }
}

/// `DELETE /account`: deletes the actor's account on this server (§12.5 step 5). A sensitive
/// action. Sessions end, stored data goes, an active redirect becomes permanent. ID-Certs stay,
/// so signatures made earlier verify.
async fn delete_account(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let (fid, session) = caller(&state, &headers).await?;
    sensitive(&state, &headers, &fid, &session).await?;
    // The person's user at the identity provider goes first: if it cannot be reached, nothing
    // is erased and the request can be repeated. Without this they could sign in again and
    // would get a fresh account.
    delete_pocket_user(&state, &fid).await?;
    for hooks in state.migration.all() {
        hooks.erase(&fid).await?;
    }
    let key = fid.to_string();
    AccountRepo::new(state.pool.clone()).purge(&key).await?;
    RedirectRepo::new(state.pool.clone())
        .make_permanent(&key)
        .await?;
    if let Some(actor) = state.actors().find_by_localpart(fid.local_name()).await? {
        state.actors().delete(actor.id).await?;
    }
    crate::auth::end_actor_sessions(&state, &fid).await;
    Ok(StatusCode::NO_CONTENT)
}
