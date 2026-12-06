// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The ID-Cert routes under `/.p2/core/v1/idcert/` (core §5.2, §6.7, §9.1,
//! §9.6, §9.7). The request and response bodies are Harmony's reading of the
//! API documentation, which the pinned spec only references; see
//! `docs/spec-notes.md`.
//!
//! - `GET  /idcert/server`: the home server's self-signed ID-Cert.
//! - `GET  /idcert/actor/{fid}[?timestamp=T]`: the actor's certificates.
//! - `GET  /idcert/actor/{fid}/{session_id}[?timestamp=T]`: one session's.
//! - `POST /idcert/generate`: issue a certificate from an ID-CSR.
//! - `POST /idcert/renew`: same-key renewal of the HSAT's session.

use std::{collections::HashMap, sync::Arc};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use harmony_core::{
    certs::{CertError, EntityKind, IdCert, IdCsr},
    fid::Fid,
    gateway::CertPem,
    session_id::SessionId,
};
use serde::{Deserialize, Serialize};

use crate::{
    AppState,
    capabilities::{CORE_BASE_PATH, Capabilities, Endpoint},
    error::{ApiError, ApiJson, ErrorCode, FieldError},
    gateway::SessionKey,
    identity::{
        CacheInfoJson, IssuanceDecision, SensitiveActionRequest, ServerIdentity, StoredCert,
        now_secs,
    },
    repo::sessions::SessionRepo,
};

pub fn register(capabilities: &mut Capabilities) {
    for path in [
        "/idcert/server",
        "/idcert/actor/{fid}",
        "/idcert/actor/{fid}/{session_id}",
    ] {
        capabilities.register_endpoint(Endpoint::get(format!("{CORE_BASE_PATH}{path}")));
    }
    for path in ["/idcert/generate", "/idcert/renew"] {
        capabilities.register_endpoint(Endpoint::post(format!("{CORE_BASE_PATH}{path}")));
    }
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/idcert/server", get(server_idcert))
        .route("/idcert/actor/{fid}", get(actor_idcerts))
        .route("/idcert/actor/{fid}/{session_id}", get(session_idcert))
        .route("/idcert/generate", post(generate))
        .route("/idcert/renew", post(renew))
}

/// An ID-Cert with its cache validity information (§9.7.1).
#[derive(Serialize)]
struct CertResponse {
    /// The certificate, PEM encoded.
    #[serde(rename = "idCert")]
    id_cert: String,
    #[serde(flatten)]
    cache: CacheInfoJson,
}

#[derive(Serialize)]
struct CertListResponse {
    certs: Vec<CertResponse>,
}

/// The body of `generate` and `renew`.
#[derive(Deserialize)]
struct CsrRequest {
    /// The ID-CSR, PEM encoded.
    #[serde(rename = "idCsr")]
    id_csr: String,
}

fn identity(state: &AppState) -> Result<&Arc<ServerIdentity>, ApiError> {
    state.identity.as_ref().ok_or_else(|| {
        ApiError::new(ErrorCode::Unavailable).detail("the server identity is not loaded yet")
    })
}

/// Certificates are public data that browser clients read cross-origin.
fn public(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    response
}

fn server_response(identity: &ServerIdentity, now: u64) -> CertResponse {
    let cert = identity.cert();
    let cache = identity.cache_info_at(cert.serial(), cert.validity(), now, None);
    CertResponse {
        id_cert: cert.to_pem(),
        cache: CacheInfoJson::from(&cache),
    }
}

fn stored_response(identity: &ServerIdentity, stored: &StoredCert, at: u64) -> CertResponse {
    let cache = identity.cache_info_at(
        stored.cert.serial(),
        stored.cert.validity(),
        at,
        stored.invalidated_at,
    );
    CertResponse {
        id_cert: stored.cert.to_pem(),
        cache: CacheInfoJson::from(&cache),
    }
}

async fn server_idcert(State(state): State<AppState>) -> Result<Response, ApiError> {
    let identity = identity(&state)?;
    Ok(public(
        Json(server_response(identity, now_secs())).into_response(),
    ))
}

/// The `timestamp` query parameter: a point in time that must not be in the
/// future (§9.7.2). Without it, the certificates are looked up for now.
fn timestamp(query: &HashMap<String, String>, now: u64) -> Result<Option<u64>, ApiError> {
    let Some(raw) = query.get("timestamp") else {
        return Ok(None);
    };
    let invalid = |why: &str| ApiError::validation(vec![FieldError::new("timestamp", why)]);
    let at: u64 = raw
        .parse()
        .map_err(|_| invalid("must be a UNIX timestamp in seconds"))?;
    if at > now {
        return Err(invalid("must not be in the future"));
    }
    Ok(Some(at))
}

/// A FID of this server's domain. Others are not found here.
pub(super) fn local_fid(state: &AppState, raw: &str) -> Result<Fid, ApiError> {
    let fid: Fid = raw.parse().map_err(|_| {
        ApiError::validation(vec![FieldError::new("fid", "not a valid federation ID")])
    })?;
    if !fid.host().eq_ignore_ascii_case(&state.config.domain) {
        return Err(ApiError::new(ErrorCode::NotFound)
            .detail("this server does not serve actors of that domain"));
    }
    Ok(fid)
}

async fn actor_idcerts(
    State(state): State<AppState>,
    Path(fid): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    let identity = identity(&state)?;
    let fid = local_fid(&state, &fid)?;
    let now = now_secs();
    let at = timestamp(&query, now)?;
    let found = state
        .actor_certs()
        .valid_at(&fid, None, at.unwrap_or(now), at.is_none())
        .await?;
    if found.is_empty() {
        return Err(ApiError::new(ErrorCode::NotFound).detail("no ID-Cert for that actor"));
    }
    let certs = found
        .iter()
        .map(|c| stored_response(identity, c, at.unwrap_or(now)))
        .collect();
    Ok(public(Json(CertListResponse { certs }).into_response()))
}

async fn session_idcert(
    State(state): State<AppState>,
    Path((fid, session)): Path<(String, String)>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    let identity = identity(&state)?;
    let fid = local_fid(&state, &fid)?;
    let session: SessionId = session.parse().map_err(|_| {
        ApiError::validation(vec![FieldError::new(
            "session_id",
            "not a valid session ID",
        )])
    })?;
    let now = now_secs();
    let at = timestamp(&query, now)?;
    let found = state
        .actor_certs()
        .valid_at(&fid, Some(&session), at.unwrap_or(now), at.is_none())
        .await?;
    let newest = found
        .last()
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound).detail("no ID-Cert for that session"))?;
    Ok(public(
        Json(stored_response(identity, newest, at.unwrap_or(now))).into_response(),
    ))
}

/// A parsed, fully validated ID-CSR of an actor of this server.
struct ActorCsr {
    csr: IdCsr,
    fid: Fid,
    session: SessionId,
}

fn parse_csr(state: &AppState, body: &CsrRequest) -> Result<ActorCsr, ApiError> {
    let invalid = |why: String| ApiError::validation(vec![FieldError::new("idCsr", why)]);
    let csr = IdCsr::from_pem(&body.id_csr).map_err(|err| invalid(err.to_string()))?;
    if csr.kind() != EntityKind::Actor {
        return Err(invalid("must be the ID-CSR of an actor".into()));
    }
    let (Some(fid), Some(session)) = (csr.fid().cloned(), csr.session_id().cloned()) else {
        return Err(invalid(
            "must carry a federation ID and a session ID".into(),
        ));
    };
    if !fid.host().eq_ignore_ascii_case(&state.config.domain) {
        return Err(invalid(format!(
            "the federation ID must be in {}",
            state.config.domain
        )));
    }
    Ok(ActorCsr { csr, fid, session })
}

fn cert_error(err: &CertError) -> ApiError {
    match err {
        CertError::DomainComponentMismatch | CertError::WrongKind | CertError::KeyMismatch => {
            ApiError::validation(vec![FieldError::new("idCsr", err.to_string())])
        }
        _ => {
            tracing::error!(error = %err, "issuing an ID-Cert failed");
            ApiError::new(ErrorCode::Internal)
        }
    }
}

fn created(identity: &ServerIdentity, cert: IdCert, now: u64) -> Response {
    let stored = StoredCert {
        cert,
        initial: false,
        invalidated_at: None,
    };
    (
        StatusCode::CREATED,
        Json(stored_response(identity, &stored, now)),
    )
        .into_response()
}

/// `POST /idcert/generate`: the first ID-Cert of a session with its HSAT
/// allowance (§6.7), or, once that is used up, a certificate for the session
/// after a sensitive action (§6.6, §9.1).
async fn generate(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CsrRequest>,
) -> Result<Response, ApiError> {
    let identity = identity(&state)?;
    let ActorCsr { csr, fid, session } = parse_csr(&state, &body)?;
    let decision = state.issuance.authorize(&headers).await?;
    let repo = state.actor_certs();
    let now = now_secs();
    match decision {
        IssuanceDecision::Initial(grant) => {
            ensure_same_actor(&grant.fid, &fid)?;
            let serial = repo.next_serial().await?;
            let cert = identity
                .issue_actor(&csr, serial.clone(), now)
                .map_err(|err| cert_error(&err))?;
            // Stored first: the unique index makes the session ID unique even
            // between concurrent requests.
            repo.insert(&cert, &fid, &session, true, now).await?;
            if let Err(err) = state
                .issuance
                .commit_initial(&grant, &session, &serial)
                .await
            {
                // The allowance was not ours to use: leave nothing behind.
                repo.delete(&serial).await?;
                return Err(err);
            }
            // Core 6.5: the first ID-Cert turns a provisioned account active.
            // A failure here must not undo the issued certificate.
            match state.actors().find_by_localpart(fid.local_name()).await {
                Ok(Some(actor)) => {
                    if let Err(err) = state.actors().mark_active(actor.id).await {
                        tracing::warn!(error = %err, "cannot mark the actor active");
                    }
                    // Core §7.2: the actor becomes discoverable for the chat service.
                    if let Err(err) =
                        crate::services::register_defaults(&state, &actor.localpart).await
                    {
                        tracing::warn!(error = %err, "cannot register the default services");
                    }
                }
                Ok(None) => {}
                Err(err) => tracing::warn!(error = %err, "cannot look up the actor to activate"),
            }
            let pem = cert.to_pem();
            let response = created(identity, cert, now);
            // §6.11: the actor's other sessions learn of the new one.
            state
                .gateway
                .hub()
                .announce_new_session(&SessionKey::new(fid, session), CertPem(pem))
                .await;
            Ok(response)
        }
        IssuanceDecision::Bound {
            fid: auth_fid,
            session: auth_session,
        } => {
            ensure_same_actor(&auth_fid, &fid)?;
            ensure_own_session(&auth_session, &session)?;
            state
                .issuance
                .sensitive_action(SensitiveActionRequest {
                    headers: &headers,
                    fid: &fid,
                    session: &session,
                })
                .await?;
            let serial = repo.next_serial().await?;
            let cert = identity
                .issue_actor(&csr, serial, now)
                .map_err(|err| cert_error(&err))?;
            let rotates = repo
                .latest(&fid, &session)
                .await?
                .is_some_and(|old| old.cert.public_key() != cert.public_key());
            repo.insert(&cert, &fid, &session, false, now).await?;
            extend_session(&state, &fid, &session, &cert).await?;
            if rotates {
                // §9.1: a new key replaces the old one. The old certificate is
                // invalidated now, so other servers stop accepting it.
                repo.invalidate_session(&fid, &session, now, Some(cert.serial()))
                    .await?;
            }
            Ok(created(identity, cert, now))
        }
    }
}

/// `POST /idcert/renew`: same session ID and same key as the session's
/// current certificate (§9.1). Not a sensitive action.
async fn renew(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CsrRequest>,
) -> Result<Response, ApiError> {
    let identity = identity(&state)?;
    let ActorCsr { csr, fid, session } = parse_csr(&state, &body)?;
    let IssuanceDecision::Bound {
        fid: auth_fid,
        session: auth_session,
    } = state.issuance.authorize(&headers).await?
    else {
        return Err(ApiError::new(ErrorCode::Conflict)
            .detail("this session has no ID-Cert yet; request one with /idcert/generate"));
    };
    ensure_same_actor(&auth_fid, &fid)?;
    ensure_own_session(&auth_session, &session)?;
    let repo = state.actor_certs();
    let current = repo
        .latest(&fid, &session)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound).detail("the session has no ID-Cert"))?;
    if current.invalidated_at.is_some() {
        return Err(ApiError::new(ErrorCode::Forbidden)
            .detail("the ID-Cert of this session was invalidated"));
    }
    if csr.public_key() != current.cert.public_key() {
        return Err(ApiError::validation(vec![FieldError::new(
            "idCsr",
            "renewal needs the same key as the current ID-Cert; use /idcert/generate for a new key",
        )]));
    }
    let now = now_secs();
    let serial = repo.next_serial().await?;
    let cert = identity
        .issue_actor(&csr, serial, now)
        .map_err(|err| cert_error(&err))?;
    if !cert.renews(&current.cert) {
        tracing::error!("a renewed ID-Cert does not renew the old one");
        return Err(ApiError::new(ErrorCode::Internal));
    }
    repo.insert(&cert, &fid, &session, false, now).await?;
    extend_session(&state, &fid, &session, &cert).await?;
    Ok(created(identity, cert, now))
}

/// A session lives as long as its latest certificate (`repo::sessions`): tell it about a new one.
async fn extend_session(
    state: &AppState,
    fid: &Fid,
    session: &SessionId,
    cert: &IdCert,
) -> Result<(), ApiError> {
    let serial = cert
        .serial()
        .as_be_bytes()
        .iter()
        .fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
    SessionRepo::new(state.pool.clone())
        .extend_id_cert(
            &fid.to_string(),
            session.as_str(),
            serial,
            cert.validity().not_after,
        )
        .await?;
    Ok(())
}

fn ensure_same_actor(authenticated: &Fid, requested: &Fid) -> Result<(), ApiError> {
    if authenticated == requested {
        Ok(())
    } else {
        Err(ApiError::new(ErrorCode::Forbidden)
            .detail("the federation ID in the ID-CSR is not the authenticated actor's"))
    }
}

fn ensure_own_session(authenticated: &SessionId, requested: &SessionId) -> Result<(), ApiError> {
    if authenticated == requested {
        Ok(())
    } else {
        Err(ApiError::new(ErrorCode::Forbidden)
            .detail("an HSAT only authorizes ID-Certs for its own session"))
    }
}
