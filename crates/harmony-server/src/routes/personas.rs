// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Personas (core §3.4, §8), under `/.p2/core/v1`. The pinned spec leaves the route shapes open;
//! Harmony's reading is in `docs/spec-notes.md`.
//!
//! - `GET    /me/personas`: the caller's personas (HSAT).
//! - `POST   /me/personas`: create one: `{ pid, display_name?, bio?, avatar?, banner? }`; the answer
//!   carries its `secret`, which is shown only here and on rotation.
//! - `PATCH  /me/personas/{pid}`: replace the profile fields that are present (`null` clears).
//! - `DELETE /me/personas/{pid}`: delete it; the ID is free again.
//! - `POST   /me/personas/{pid}/secret`: a new secret; the old one stops working.
//! - `GET    /personas/{fid}/{pid}`: public, with the secret in the `X-Persona-Secret` header
//!   (§8.2). A wrong secret, an unknown persona and `root` all answer the same 404.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, patch, post},
};
use harmony_core::persona::{PersonaId, PersonaProfile, PersonaSecret};
use harmony_core::profile::picture;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{idcert::local_fid, services::caller};
use crate::{
    AppState,
    capabilities::{CORE_BASE_PATH, Capabilities, Endpoint},
    error::{ApiError, ApiJson, ErrorCode, FieldError},
    repo::{PersonaCreateError, PersonaRepo, PersonaRow},
};

/// The header that carries a persona's secret.
pub const SECRET_HEADER: &str = "x-persona-secret";

pub fn register(capabilities: &mut Capabilities) {
    for (method, path) in [
        (Method::GET, "/me/personas"),
        (Method::POST, "/me/personas"),
        (Method::PATCH, "/me/personas/{pid}"),
        (Method::DELETE, "/me/personas/{pid}"),
        (Method::POST, "/me/personas/{pid}/secret"),
        (Method::GET, "/personas/{fid}/{pid}"),
    ] {
        capabilities.register_endpoint(Endpoint::new(&method, format!("{CORE_BASE_PATH}{path}")));
    }
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/me/personas", get(list).post(create))
        .route("/me/personas/{pid}", patch(update).delete(remove))
        .route("/me/personas/{pid}/secret", post(rotate))
        .route("/personas/{fid}/{pid}", get(show))
}

fn invalid(field: &str, why: impl std::fmt::Display) -> ApiError {
    ApiError::validation(vec![FieldError::new(field, why.to_string())])
}

fn not_found() -> ApiError {
    ApiError::new(ErrorCode::NotFound).detail("no such persona")
}

fn pid(raw: &str) -> Result<PersonaId, ApiError> {
    let pid: PersonaId = raw.parse().map_err(|e| invalid("pid", e))?;
    if pid.is_root() {
        return Err(invalid("pid", "root is the actor itself"));
    }
    Ok(pid)
}

fn profile_json(row: &PersonaRow) -> Value {
    json!({
        "pid": row.pid,
        "display_name": row.profile.display_name(),
        "bio": row.profile.bio(),
        "avatar": row.profile.avatar(),
        "banner": row.profile.banner(),
    })
}

/// An avatar or banner of a persona is a public image of the chat provider (chat spec §2.11.3):
/// it must exist there. It may be a reference with the picture's hash (§2.11.8), which is for the
/// readers of the persona's certificates and is kept as it is.
async fn check_images(state: &AppState, profile: &PersonaProfile) -> Result<(), ApiError> {
    for (field, id) in [("avatar", profile.avatar()), ("banner", profile.banner())] {
        let Some(id) = id else { continue };
        if id.contains('.') && !picture::is_pinned(id) {
            return Err(invalid(field, "malformed picture hash"));
        }
        if !crate::chat::use_image(&state.pool, picture::id(id)).await? {
            return Err(invalid(field, "unknown image"));
        }
    }
    Ok(())
}

fn new_secret() -> PersonaSecret {
    PersonaSecret::generate(&mut rand::rngs::OsRng)
}

async fn list(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Value>, ApiError> {
    let (fid, _) = caller(&state, &headers).await?;
    let rows = PersonaRepo::new(state.pool.clone())
        .list(&fid.to_string())
        .await?;
    Ok(Json(
        json!({ "items": rows.iter().map(profile_json).collect::<Vec<_>>() }),
    ))
}

#[derive(Deserialize)]
struct CreateBody {
    pid: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    bio: Option<String>,
    #[serde(default)]
    avatar: Option<String>,
    #[serde(default)]
    banner: Option<String>,
}

async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CreateBody>,
) -> Result<Response, ApiError> {
    let (fid, _) = caller(&state, &headers).await?;
    let pid = pid(&body.pid)?;
    let profile = PersonaProfile::new(body.display_name, body.bio, body.avatar, body.banner)
        .map_err(|e| invalid("profile", e))?;
    check_images(&state, &profile).await?;
    let secret = new_secret();
    match PersonaRepo::new(state.pool.clone())
        .create(&fid.to_string(), pid.as_str(), &profile, &secret.hash())
        .await
    {
        Ok(()) => {}
        Err(PersonaCreateError::Exists) => {
            return Err(ApiError::new(ErrorCode::Conflict).detail("that persona ID is in use"));
        }
        Err(PersonaCreateError::Full) => {
            return Err(ApiError::new(ErrorCode::Conflict).detail("too many personas"));
        }
        Err(PersonaCreateError::Db(err)) => return Err(err.into()),
    }
    let mut out = json!({
        "pid": pid,
        "display_name": profile.display_name(),
        "bio": profile.bio(),
        "avatar": profile.avatar(),
        "banner": profile.banner(),
    });
    out["secret"] = json!(secret.expose());
    Ok((StatusCode::CREATED, Json(out)).into_response())
}

#[derive(Deserialize)]
#[allow(clippy::option_option)]
struct UpdateBody {
    #[serde(default, deserialize_with = "present")]
    display_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    bio: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    avatar: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    banner: Option<Option<String>>,
}

/// Distinguishes an absent field from an explicit `null`.
#[allow(clippy::option_option)]
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}

async fn update(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(raw): Path<String>,
    ApiJson(body): ApiJson<UpdateBody>,
) -> Result<Json<Value>, ApiError> {
    let (fid, _) = caller(&state, &headers).await?;
    let pid = pid(&raw)?;
    let repo = PersonaRepo::new(state.pool.clone());
    let key = fid.to_string();
    let current = repo.get(&key, pid.as_str()).await?.ok_or_else(not_found)?;
    let pick = |new: Option<Option<String>>, old: Option<&str>| match new {
        Some(value) => value,
        None => old.map(str::to_owned),
    };
    let profile = PersonaProfile::new(
        pick(body.display_name, current.profile.display_name()),
        pick(body.bio, current.profile.bio()),
        pick(body.avatar, current.profile.avatar()),
        pick(body.banner, current.profile.banner()),
    )
    .map_err(|e| invalid("profile", e))?;
    check_images(&state, &profile).await?;
    repo.set_profile(&key, pid.as_str(), &profile).await?;
    Ok(Json(profile_json(&PersonaRow {
        pid: current.pid,
        profile,
        secret_hash: current.secret_hash,
    })))
}

async fn remove(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(raw): Path<String>,
) -> Result<StatusCode, ApiError> {
    let (fid, _) = caller(&state, &headers).await?;
    let pid = pid(&raw)?;
    if PersonaRepo::new(state.pool.clone())
        .delete(&fid.to_string(), pid.as_str())
        .await?
    {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(not_found())
    }
}

async fn rotate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(raw): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let (fid, _) = caller(&state, &headers).await?;
    let pid = pid(&raw)?;
    let secret = new_secret();
    if !PersonaRepo::new(state.pool.clone())
        .set_secret(&fid.to_string(), pid.as_str(), &secret.hash())
        .await?
    {
        return Err(not_found());
    }
    Ok(Json(json!({ "pid": pid, "secret": secret.expose() })))
}

/// `GET /personas/{fid}/{pid}`: persona data for whoever holds the secret (§8.2).
async fn show(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((fid, raw)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    // Every failure is the same answer, so nothing tells which personas exist.
    let fid = local_fid(&state, &fid).map_err(|_| not_found())?;
    let pid: PersonaId = raw.parse().map_err(|_| not_found())?;
    let secret: PersonaSecret = headers
        .get(SECRET_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .ok_or_else(not_found)?;
    let row = PersonaRepo::new(state.pool.clone())
        .get(&fid.to_string(), pid.as_str())
        .await?
        .filter(|row| secret.matches_hash(&row.secret_hash))
        .ok_or_else(not_found)?;
    let mut response = Json(profile_json(&row)).into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    Ok(response)
}
