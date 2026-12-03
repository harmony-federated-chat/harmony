// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The static web client and the fallback for unknown routes.

use std::path::Path;

use axum::{
    body::Body,
    extract::Request,
    response::{IntoResponse, Response},
};
use tower::ServiceExt;
use tower_http::services::{ServeDir, ServeFile};

use crate::error::{ApiError, ErrorCode};

/// Paths owned by the protocol. They never fall back to the web client, so an
/// unknown protocol route is a real 404 and not an HTML page.
const RESERVED_PREFIXES: [&str; 2] = ["/.p2/", "/.well-known/"];

pub type WebService = ServeDir<ServeFile>;

/// The web client service, or `None` (API only) if `dir` has no `index.html`.
pub fn service(dir: &Path) -> Option<WebService> {
    if dir.join("index.html").is_file() {
        Some(ServeDir::new(dir).fallback(ServeFile::new(dir.join("index.html"))))
    } else {
        tracing::warn!(dir = %dir.display(), "no web client found; serving the API only");
        None
    }
}

pub async fn fallback(web: Option<WebService>, request: Request) -> Response {
    let path = request.uri().path();
    let reserved = RESERVED_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
        || path == "/.p2"
        || path == "/.well-known";
    match web {
        Some(serve) if !reserved => match serve.oneshot(request).await {
            Ok(response) => response.map(Body::new),
            Err(never) => match never {},
        },
        _ => ApiError::new(ErrorCode::NotFound)
            .detail("no such route")
            .into_response(),
    }
}
