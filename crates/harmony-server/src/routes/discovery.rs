// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `/.well-known/polyproto-core` (§5.2).

use axum::{
    Json,
    extract::State,
    http::{HeaderValue, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;

use crate::{
    AppState,
    config::authority,
    error::{ApiError, ErrorCode},
};

/// The document §5.2 point 4 mandates. Both fields are REQUIRED.
// HOOK(server-identity): the spec has no certificate field here. The server
// ID-Cert is served at the idcert route (see `routes::core`), which clients
// check against the visible domain (§5.2 point 5).
#[derive(Serialize)]
struct PolyprotoCore {
    /// `[actual domain name]/.p2/core/`, written as in the spec's example.
    api: String,
    /// Discovery document URL of the home server's OIDC identity provider.
    oidc_discovery: String,
}

pub async fn polyproto_core(State(state): State<AppState>) -> Result<Response, ApiError> {
    let config = &state.config;
    let oidc_discovery = config.oidc_discovery_url.clone().ok_or_else(|| {
        ApiError::new(ErrorCode::NotConfigured)
            .detail("the identity provider is not configured on this server")
    })?;
    let body = PolyprotoCore {
        api: format!("{}/.p2/core/", authority(&config.public_url)),
        oidc_discovery,
    };
    let mut response = Json(body).into_response();
    let headers = response.headers_mut();
    // Browser clients read this cross-origin.
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    Ok(response)
}
