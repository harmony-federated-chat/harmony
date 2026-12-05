// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Services and their discovery (core §7), under `/.p2/core/v1/services`. The pinned spec leaves
//! the route shapes to its API documentation; Harmony's reading is in `docs/spec-notes.md`.
//!
//! - `POST   /services`: register a provider of a service for the calling actor (§7.2).
//! - `DELETE /services?name=&url=`: remove a provider.
//! - `PUT    /services/primary`: make a provider the primary one (§7.3).
//! - `GET    /services/discover/{fid}[/{service}]`: public; the providers of an actor. An actor
//!   without providers, and one that does not exist, both answer 204: discovery does not tell
//!   whether an account exists.
//!
//! Replacing, changing or removing the primary provider is a sensitive action (§7.3, §6.6).

use std::collections::HashMap;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use harmony_core::{
    fid::Fid,
    services::{Service, ServiceName, ServiceUrl},
    session_id::SessionId,
};
use serde::{Deserialize, Serialize};

use super::idcert::local_fid;
use crate::{
    AppState,
    capabilities::{CORE_BASE_PATH, Capabilities, Endpoint},
    error::{ApiError, ApiJson, ErrorCode, FieldError},
    identity::{IssuanceDecision, SensitiveActionRequest},
    repo::{AddError, ServiceRepo},
};

/// The most providers one discovery answer lists.
const MAX_LIMIT: i64 = 100;

pub fn register(capabilities: &mut Capabilities) {
    for (method, path) in [
        (Method::POST, "/services"),
        (Method::DELETE, "/services"),
        (Method::PUT, "/services/primary"),
        (Method::GET, "/services/discover/{fid}"),
        (Method::GET, "/services/discover/{fid}/{service}"),
    ] {
        capabilities.register_endpoint(Endpoint::new(&method, format!("{CORE_BASE_PATH}{path}")));
    }
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/services", post(add).delete(remove))
        .route("/services/primary", put(set_primary))
        .route("/services/discover/{fid}", get(discover_all))
        .route("/services/discover/{fid}/{service}", get(discover_one))
}

/// The calling actor and its session. Only a session that has an ID-Cert may change its
/// service table: a sensitive action is bound to a session.
pub(super) async fn caller(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Fid, SessionId), ApiError> {
    match state.issuance.authorize(headers).await? {
        IssuanceDecision::Bound { fid, session } => Ok((fid, session)),
        IssuanceDecision::Initial(_) => Err(ApiError::new(ErrorCode::Conflict)
            .detail("this session has no ID-Cert yet; request one with /idcert/generate")),
    }
}

/// The sensitive action check (§6.6) for the caller.
pub(super) async fn sensitive(
    state: &AppState,
    headers: &HeaderMap,
    fid: &Fid,
    session: &SessionId,
) -> Result<(), ApiError> {
    state
        .issuance
        .sensitive_action(SensitiveActionRequest {
            headers,
            fid,
            session,
        })
        .await
}

fn invalid(field: &str, why: impl std::fmt::Display) -> ApiError {
    ApiError::validation(vec![FieldError::new(field, why.to_string())])
}

fn name(raw: &str) -> Result<ServiceName, ApiError> {
    raw.parse().map_err(|e| invalid("service", e))
}

fn url(raw: &str) -> Result<ServiceUrl, ApiError> {
    raw.parse().map_err(|e| invalid("url", e))
}

#[derive(Deserialize)]
struct AddBody {
    service: ServiceInput,
}

#[derive(Deserialize)]
struct ServiceInput {
    service: String,
    url: String,
    #[serde(default)]
    primary: bool,
}

/// `POST /services`. The first provider of a service is the primary one whatever `primary` says.
/// With `primary: true` while another primary exists, the new provider replaces it: sensitive.
async fn add(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<AddBody>,
) -> Result<Response, ApiError> {
    let (fid, session) = caller(&state, &headers).await?;
    let (service, url) = (name(&body.service.service)?, url(&body.service.url)?);
    let repo = ServiceRepo::new(state.pool.clone());
    let key = fid.to_string();
    if body.service.primary && repo.has_primary(&key, service.as_str()).await? {
        sensitive(&state, &headers, &fid, &session).await?;
    }
    let added: Service = match repo
        .add(&key, service.as_str(), url.as_str(), body.service.primary)
        .await
    {
        Ok(added) => added,
        Err(AddError::Exists) => {
            return Err(ApiError::new(ErrorCode::Conflict)
                .detail("that provider is registered for this service already"));
        }
        Err(AddError::Full) => {
            return Err(ApiError::new(ErrorCode::Conflict).detail("too many registered services"));
        }
        Err(AddError::Db(err)) => return Err(err.into()),
    };
    Ok((StatusCode::CREATED, Json(added)).into_response())
}

#[derive(Serialize, PartialEq, Eq, Debug)]
struct Promoted {
    service: String,
    #[serde(rename = "newPrimary")]
    new_primary: String,
}

/// `DELETE /services?name=&url=`: removes one provider. Answers with the primary providers that
/// took over, if the removed one was the primary one (which is a sensitive action).
async fn remove(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Vec<Promoted>>, ApiError> {
    let (fid, session) = caller(&state, &headers).await?;
    let required = |key: &str| {
        query
            .get(key)
            .ok_or_else(|| invalid(key, "is required"))
            .map(String::as_str)
    };
    let (service, url) = (name(required("name")?)?, url(required("url")?)?);
    let repo = ServiceRepo::new(state.pool.clone());
    let key = fid.to_string();
    let primary = repo
        .is_primary(&key, service.as_str(), url.as_str())
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound).detail("no such provider registered"))?;
    if primary {
        sensitive(&state, &headers, &fid, &session).await?;
    }
    let removed = repo
        .remove(&key, service.as_str(), url.as_str())
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound).detail("no such provider registered"))?;
    Ok(Json(
        removed
            .into_iter()
            .map(|p| Promoted {
                service: p.service,
                new_primary: p.new_primary,
            })
            .collect(),
    ))
}

#[derive(Deserialize)]
struct PrimaryBody {
    name: String,
    url: String,
}

/// `PUT /services/primary`: always a sensitive action (§7.3). Answers with the service's
/// providers.
async fn set_primary(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<PrimaryBody>,
) -> Result<Json<Vec<Service>>, ApiError> {
    let (fid, session) = caller(&state, &headers).await?;
    let (service, url) = (name(&body.name)?, url(&body.url)?);
    sensitive(&state, &headers, &fid, &session).await?;
    let list = ServiceRepo::new(state.pool.clone())
        .set_primary(&fid.to_string(), service.as_str(), url.as_str())
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound).detail("no such provider registered"))?;
    Ok(Json(list))
}

fn limit(query: &HashMap<String, String>) -> Result<i64, ApiError> {
    let Some(raw) = query.get("limit") else {
        return Ok(MAX_LIMIT);
    };
    raw.parse::<i64>()
        .ok()
        .filter(|n| (1..=MAX_LIMIT).contains(n))
        .ok_or_else(|| invalid("limit", format!("must be a number from 1 to {MAX_LIMIT}")))
}

async fn discover(
    state: AppState,
    fid: String,
    service: Option<String>,
    query: HashMap<String, String>,
) -> Result<Response, ApiError> {
    let fid = local_fid(&state, &fid)?;
    // A confirmed redirect answers for the actor (core §12.2.1).
    if let Some(response) =
        super::migration::redirect_response(&state, &fid, service.as_deref()).await?
    {
        return Ok(response);
    }
    let service = service.as_deref().map(name).transpose()?;
    let limit = limit(&query)?;
    let list = ServiceRepo::new(state.pool.clone())
        .list(
            &fid.to_string(),
            service.as_ref().map(ServiceName::as_str),
            limit,
        )
        .await?;
    let mut response = if list.is_empty() {
        StatusCode::NO_CONTENT.into_response()
    } else {
        Json(list).into_response()
    };
    // Discovery is public data that browser clients read cross-origin.
    response.headers_mut().insert(
        axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
        axum::http::HeaderValue::from_static("*"),
    );
    Ok(response)
}

async fn discover_all(
    State(state): State<AppState>,
    Path(fid): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    discover(state, fid, None, query).await
}

async fn discover_one(
    State(state): State<AppState>,
    Path((fid, service)): Path<(String, String)>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    discover(state, fid, Some(service), query).await
}
