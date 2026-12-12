// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! HTTP conventions (§5.4-5.6): request context, error normalisation,
//! zstd compression, body limit and timeout.

use axum::{
    Router,
    extract::{DefaultBodyLimit, Request},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use tower::ServiceBuilder;
use tower_http::{
    compression::CompressionLayer, decompression::RequestDecompressionLayer,
    limit::RequestBodyLimitLayer, timeout::TimeoutLayer,
};

use crate::{
    Config,
    error::{ApiError, ErrorCode},
    telemetry,
};

/// Wraps the router in the shared HTTP layers. From outside to inside:
/// request ID and logging, response compression (zstd is offered, plain
/// responses stay available), error normalisation, timeout, request
/// decompression, and the body limit. The limit sits inside decompression, so
/// it counts decompressed bytes.
pub fn apply(router: Router, config: &Config) -> Router {
    // The extractor-level limit is the configured one; the hard limit below is larger so that
    // routes that opt out with `DefaultBodyLimit::disable()` (encrypted attachment uploads, up to
    // the configured attachment size) and MLS commits (hybrid ML-KEM trees are large) can take bigger
    // bodies.
    let hard_limit = config
        .max_body_bytes
        .max(
            usize::try_from(config.chat.max_attachment_bytes)
                .unwrap_or(usize::MAX)
                .saturating_add(1024),
        )
        .max(crate::chat::COMMIT_BODY_LIMIT)
        .max(config.migration.import_max_bytes.saturating_add(1024))
        .max(config.migration.rawr_max_bytes.saturating_add(1024));
    router
        .layer(DefaultBodyLimit::max(config.max_body_bytes))
        .layer(
            ServiceBuilder::new()
                .layer(middleware::from_fn(telemetry::request_context))
                .layer(CompressionLayer::new())
                .layer(middleware::from_fn(problem_for_protocol_errors))
                .layer(TimeoutLayer::with_status_code(
                    StatusCode::REQUEST_TIMEOUT,
                    config.request_timeout,
                ))
                .layer(RequestDecompressionLayer::new())
                .layer(RequestBodyLimitLayer::new(hard_limit)),
        )
        .layer(middleware::from_fn(browser_move_cors))
}

/// The routes a web client calls on another server to finish an account move (core §6.8, §12.2.1):
/// the key trial and the confirmation of a redirect.
const BROWSER_MOVE_PATHS: [&str; 2] =
    ["/.p2/core/v1/session/auth", "/.p2/core/v1/redirect/confirm"];

/// CORS for exactly [`BROWSER_MOVE_PATHS`], so that a browser on the new account's origin can
/// finish a move on the old server. They take a bearer token in a header, never a cookie, so any
/// origin may call them and credentials stay off. No other route is opened.
async fn browser_move_cors(request: Request, next: Next) -> Response {
    if !BROWSER_MOVE_PATHS.contains(&request.uri().path()) {
        return next.run(request).await;
    }
    let mut response = if request.method() == axum::http::Method::OPTIONS {
        let mut preflight = StatusCode::NO_CONTENT.into_response();
        let h = preflight.headers_mut();
        h.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, OPTIONS"),
        );
        h.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("authorization, content-type"),
        );
        h.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("600"),
        );
        preflight
    } else {
        next.run(request).await
    };
    response.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    response
}

/// Turns the bare error responses of axum and the tower layers (404, 405, 408,
/// 413, ...) into problem documents on protocol paths, so clients see one
/// error format. Operational and static routes keep their plain responses.
async fn problem_for_protocol_errors(request: Request, next: Next) -> Response {
    let protocol = {
        let path = request.uri().path();
        path.starts_with("/.p2/") || path.starts_with("/.well-known/")
    };
    let response = next.run(request).await;
    if !protocol || !(response.status().is_client_error() || response.status().is_server_error()) {
        return response;
    }
    let is_problem = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| {
            v == HeaderValue::from_static("application/problem+json")
                || v == HeaderValue::from_static("application/scim+json")
                // The sensitive action challenge (core 6.6.1) has a body shape
                // the spec fixes, so it is sent as plain JSON.
                || v == HeaderValue::from_static("application/json")
        });
    let Some(code) = ErrorCode::from_status(response.status()).filter(|_| !is_problem) else {
        return response;
    };
    let mut replacement = ApiError::new(code).into_response();
    // Keep headers such as Allow.
    for (name, value) in response.headers() {
        if name != header::CONTENT_TYPE && name != header::CONTENT_LENGTH {
            replacement
                .headers_mut()
                .append(name.clone(), value.clone());
        }
    }
    replacement
}
