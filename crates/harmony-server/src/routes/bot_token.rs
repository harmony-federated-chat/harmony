// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Automated actor authentication (core §6.9): `POST /.p2/core/v1/bot/token` trades an API key
//! (`Authorization: Bearer bsat_...`) for the session token of a new session. No identity
//! provider is involved. The session then enrols its own key and gets its ID-Cert like any
//! other session; see `docs/spec-notes.md`.

use std::{sync::Arc, time::Duration};

use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{Request, State},
    http::{HeaderValue, header},
    response::{IntoResponse, Response},
    routing::post,
};
use harmony_core::{
    auth::{CLIENT_HINT_MAX_CHARS, TOKEN_TYPE, TokenResponse},
    device_auth::is_bot_key,
};
use serde::Deserialize;

use super::invite_page::client_ip;
use crate::{
    AppState,
    auth::{extract_bearer, hash_secret, new_hsat, terminate_gateway_sessions},
    capabilities::{CORE_BASE_PATH, Capabilities, Endpoint},
    chat::RateLimiter,
    error::{ApiError, ErrorCode, FieldError},
    repo::{BotRepo, sessions::SessionRepo},
};

const PATH: &str = "/bot/token";
/// Failed key exchanges one address may make per [`WINDOW`].
const MAX_FAILURES: usize = 20;
const WINDOW: Duration = Duration::from_secs(600);

pub fn register(capabilities: &mut Capabilities) {
    capabilities.register_endpoint(Endpoint::post(format!("{CORE_BASE_PATH}{PATH}")));
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(PATH, post(token))
        .layer(Extension(Arc::new(Failures::default())))
}

/// Failed exchanges per address.
#[derive(Default)]
struct Failures(RateLimiter);

#[derive(Deserialize, Default)]
struct Body {
    client_hint: Option<String>,
}

async fn token(
    State(state): State<AppState>,
    Extension(failures): Extension<Arc<Failures>>,
    request: Request,
) -> Result<Response, ApiError> {
    let ip = client_ip(&state, request.headers(), request.extensions());
    let key = extract_bearer(request.headers()).map(str::to_owned);
    let bytes: Bytes = axum::body::to_bytes(request.into_body(), 4096)
        .await
        .map_err(|_| ApiError::new(ErrorCode::PayloadTooLarge))?;
    let body: Body = if bytes.is_empty() {
        Body::default()
    } else {
        serde_json::from_slice(&bytes).map_err(|_| {
            ApiError::new(ErrorCode::BadRequest).detail("the body is not valid JSON for this route")
        })?
    };
    if body
        .client_hint
        .as_ref()
        .is_some_and(|h| h.chars().count() > CLIENT_HINT_MAX_CHARS)
    {
        return Err(ApiError::validation(vec![FieldError::new(
            "client_hint",
            "at most 128 characters",
        )]));
    }
    let repo = BotRepo::new(state.pool.clone());
    let owner = match key.filter(|k| is_bot_key(k)) {
        Some(key) => repo.authenticate_key(&hash_secret(&key)).await?,
        None => None,
    };
    let Some(owner) = owner else {
        // Only failures count, so a busy bot is never throttled.
        failures
            .0
            .check(&ip, MAX_FAILURES, WINDOW)
            .map_err(|_| ApiError::new(ErrorCode::RateLimited).detail("too many wrong keys"))?;
        return Err(ApiError::new(ErrorCode::Unauthorized).detail("invalid key"));
    };
    let fid = format!("{}@{}", owner.localpart, state.config.domain);
    let hint = body.client_hint.filter(|h| !h.is_empty());
    let (session, ended) = repo.create_session(&owner, &fid, hint.as_deref()).await?;
    terminate_gateway_sessions(&state, &ended).await;
    let (access_token, hash) = new_hsat();
    let record = SessionRepo::new(state.pool.clone())
        .set_token(session, &hash)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::Internal))?;
    let mut response = Json(TokenResponse {
        access_token,
        token_type: TOKEN_TYPE.to_owned(),
        session: record,
    })
    .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}
