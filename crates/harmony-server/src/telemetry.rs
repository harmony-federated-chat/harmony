// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Logging: `tracing` with text or JSON output, and a per-request span that
//! carries a request ID. Only the method and path are logged for a request,
//! never the query string, headers or bodies, because those may hold tokens.

use std::time::Instant;

use axum::{
    extract::Request,
    http::{HeaderName, HeaderValue},
    middleware::Next,
    response::Response,
};
use tracing::Instrument;
use tracing_subscriber::EnvFilter;

use crate::{Config, LogFormat};

/// Header carrying the request ID, in both directions.
pub const REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");

/// Installs the global subscriber. Call once at startup.
///
/// # Panics
///
/// Panics if a global subscriber is already set.
pub fn init(config: &Config) {
    let filter = EnvFilter::try_new(&config.log_level).unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    match config.log_format {
        LogFormat::Text => builder.init(),
        LogFormat::Json => builder.json().init(),
    }
}

/// A client-supplied ID is kept when it is short and made of safe characters.
fn acceptable(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// `path` as the logs may have it: webhook tokens, invite codes, sign-in codes and login-link
/// tokens are credentials and are left out. By the segments before them, so that it also holds
/// for requests no route answers.
fn logged_path(path: &str) -> String {
    let mut before: [&str; 2] = ["", ""];
    path.split('/')
        .map(|segment| {
            let secret = !segment.is_empty()
                && (matches!(before[1], "invite" | "invites" | "login-link" | "code")
                    // `/webhooks/{wid}/{token}`
                    || before[0] == "webhooks");
            if !segment.is_empty() {
                before = [before[1], segment];
            }
            if secret { "{secret}" } else { segment }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Middleware: assigns a request ID, runs the request in a span with it,
/// logs the outcome and echoes the ID in the response.
pub async fn request_context(request: Request, next: Next) -> Response {
    let id = request
        .headers()
        .get(&REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .filter(|id| acceptable(id))
        .map_or_else(|| uuid::Uuid::new_v4().to_string(), str::to_owned);
    let span = tracing::info_span!(
        "request",
        request_id = %id,
        method = %request.method(),
        path = %logged_path(request.uri().path()),
    );
    let start = Instant::now();
    let mut response = next.run(request).instrument(span.clone()).await;
    span.in_scope(|| {
        tracing::info!(
            status = response.status().as_u16(),
            latency_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
            "request finished"
        );
    });
    if let Ok(value) = HeaderValue::from_str(&id) {
        response.headers_mut().insert(REQUEST_ID_HEADER, value);
    }
    response
}
