// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Resource addressing with relative roots (core §12.6), under `/.p2/core/resource`.
//!
//! - `POST   /.p2/core/resource`: upload (the body is the resource, `Content-Type` its type,
//!   `X-P2-Resource-Private: true` makes it private); answers `{id, url}`.
//! - `GET    /.p2/core/resource/{id}`: download. Public resources need no token; private ones the
//!   uploader or an allowed actor. Anything the caller may not read is a 404.
//! - `PUT    /.p2/core/resource/{id}/access`: the uploader sets the access properties.
//! - `DELETE /.p2/core/resource/{id}`: the uploader deletes it.
//!
//! Without `HARMONY_RAWR_ENABLED` every route answers 404 (§12.6).

use axum::{
    Json, Router,
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use harmony_core::migration::{AccessProperties, RESOURCE_PATH, ResourceId, resource_id};
use rand::RngCore;
use serde_json::json;

use super::services::caller;
use crate::{
    AppState,
    capabilities::{Capabilities, Endpoint},
    error::{ApiError, ApiJson, ErrorCode, FieldError},
    gateway::SessionAuthenticator,
    http::{BodyError, read_body},
    repo::{RawrRepo, Resource},
};

/// The most entries in an allow or deny list.
const MAX_LIST: usize = 256;

pub fn register(capabilities: &mut Capabilities) {
    for (method, path) in [
        (Method::POST, ""),
        (Method::GET, "/{id}"),
        (Method::PUT, "/{id}/access"),
        (Method::DELETE, "/{id}"),
    ] {
        capabilities.register_endpoint(Endpoint::new(&method, format!("{RESOURCE_PATH}{path}")));
    }
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/", post(upload))
        .route("/{id}", get(download).delete(remove))
        .route("/{id}/access", put(set_access))
}

/// Media types and the file extensions the export uses for them (§12.7: "file extensions are
/// only added if they were known to the server").
const TYPES: [(&str, &str); 10] = [
    ("image/png", ".png"),
    ("image/jpeg", ".jpg"),
    ("image/webp", ".webp"),
    ("image/gif", ".gif"),
    ("image/jxl", ".jxl"),
    ("image/avif", ".avif"),
    ("text/plain", ".txt"),
    ("application/json", ".json"),
    ("application/pdf", ".pdf"),
    ("application/octet-stream", ""),
];

/// The extension (with the dot) for a media type, or none.
pub fn extension_of(content_type: &str) -> &'static str {
    TYPES
        .iter()
        .find(|(t, _)| *t == content_type)
        .map_or("", |(_, e)| e)
}

/// The media type of a file name by its extension.
pub fn type_of(name: &str) -> String {
    name.rsplit_once('.')
        .and_then(|(_, ext)| TYPES.iter().find(|(_, e)| *e == format!(".{ext}")))
        .map_or("application/octet-stream", |(t, _)| t)
        .to_owned()
}

fn not_found() -> ApiError {
    ApiError::new(ErrorCode::NotFound).detail("no such resource")
}

fn enabled(state: &AppState) -> Result<(), ApiError> {
    if state.config.migration.rawr_enabled {
        Ok(())
    } else {
        Err(ApiError::new(ErrorCode::NotFound))
    }
}

/// The type a resource is served as. Anything a browser could run as a page is served as plain
/// bytes, since this origin also holds the API.
fn served_type(stored: &str) -> &str {
    if TYPES.iter().any(|(t, _)| *t == stored) {
        stored
    } else {
        "application/octet-stream"
    }
}

async fn upload(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ApiError> {
    enabled(&state)?;
    let (fid, _) = caller(&state, &headers).await?;
    let max = state.config.migration.rawr_max_bytes;
    let size_error = || {
        ApiError::new(ErrorCode::PayloadTooLarge).detail(format!("a resource is 1 to {max} bytes"))
    };
    let body = read_body(body, max).await.map_err(|e| match e {
        BodyError::TooLarge => size_error(),
        broken @ BodyError::Broken => broken.into(),
    })?;
    if body.is_empty() {
        return Err(size_error());
    }
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map_or("application/octet-stream", |t| {
            t.split(';').next().unwrap_or("").trim()
        })
        .to_ascii_lowercase();
    let private = headers
        .get("x-p2-resource-private")
        .is_some_and(|v| v == "true" || v == "1");
    let mut nonce = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let id = resource_id(&nonce, &body);
    let resource = Resource {
        id: id.as_str().to_owned(),
        owner: fid.to_string(),
        content_type: served_type(&content_type).to_owned(),
        data: body.to_vec(),
        access: AccessProperties {
            private,
            ..AccessProperties::default()
        },
    };
    if !RawrRepo::new(state.pool.clone()).insert(&resource).await? {
        return Err(ApiError::new(ErrorCode::Conflict).detail("try again"));
    }
    let url = format!(
        "{}{RESOURCE_PATH}/{}",
        state.config.public_url.trim_end_matches('/'),
        resource.id
    );
    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": resource.id, "url": url })),
    )
        .into_response())
}

/// The resource with the identifier (a trailing extension is allowed).
async fn find(state: &AppState, raw: &str) -> Result<Resource, ApiError> {
    let id: ResourceId = raw.parse().map_err(|_| not_found())?;
    let repo = RawrRepo::new(state.pool.clone());
    if let Some(found) = repo.get(id.as_str()).await? {
        return Ok(found);
    }
    let stem = id.as_str().split('.').next().unwrap_or_default();
    repo.get(stem).await?.ok_or_else(not_found)
}

async fn download(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    enabled(&state)?;
    let resource = find(&state, &id).await?;
    // An invalid token is an error; no token is an anonymous reader.
    let reader = if headers.contains_key(header::AUTHORIZATION) {
        let token = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map_or("", str::trim);
        Some(
            state
                .tokens
                .authenticate(token)
                .await
                .map_err(|_| ApiError::new(ErrorCode::Unauthorized))?
                .fid,
        )
    } else {
        None
    };
    let allowed = match &reader {
        Some(fid) if fid.to_string() == resource.owner => true,
        Some(fid) => resource.access.allows(&fid.to_string(), fid.domain()),
        None => !resource.access.private,
    };
    if !allowed {
        return Err(not_found());
    }
    let mut response = resource.data.into_response();
    let h = response.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(served_type(&resource.content_type))
            .unwrap_or(HeaderValue::from_static("application/octet-stream")),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if resource.access.private {
            "private, no-store"
        } else {
            "public, max-age=3600"
        }),
    );
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    Ok(response)
}

fn check_list(field: &str, list: &[String]) -> Result<(), ApiError> {
    if list.len() > MAX_LIST || list.iter().any(|e| e.is_empty() || e.len() > 320) {
        return Err(ApiError::validation(vec![FieldError::new(
            field,
            format!("at most {MAX_LIST} entries of 1 to 320 characters"),
        )]));
    }
    Ok(())
}

async fn set_access(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    ApiJson(access): ApiJson<AccessProperties>,
) -> Result<StatusCode, ApiError> {
    enabled(&state)?;
    let (fid, _) = caller(&state, &headers).await?;
    check_list("allowlist", &access.allowlist)?;
    check_list("denylist", &access.denylist)?;
    let id: ResourceId = id.parse().map_err(|_| not_found())?;
    if RawrRepo::new(state.pool.clone())
        .set_access(id.as_str(), &fid.to_string(), &access)
        .await?
    {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(not_found())
    }
}

async fn remove(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    enabled(&state)?;
    let (fid, _) = caller(&state, &headers).await?;
    let id: ResourceId = id.parse().map_err(|_| not_found())?;
    if RawrRepo::new(state.pool.clone())
        .delete(id.as_str(), &fid.to_string())
        .await?
    {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(not_found())
    }
}
