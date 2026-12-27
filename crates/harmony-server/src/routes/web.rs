// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The static web client and the fallback for unknown routes.

use std::{path::Path, sync::Arc};

use axum::{
    body::Body,
    extract::Request,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use tower_http::services::{ServeDir, ServeFile};

use crate::error::{ApiError, ErrorCode};

/// Paths owned by the protocol and by `/download`. They never fall back to the web client, so an
/// unknown route or file is a real 404 and not an HTML page.
const RESERVED_PREFIXES: [&str; 3] = ["/.p2/", "/.well-known/", "/download/"];

/// Where the web client's build puts the files named by their content: a name never gets other
/// content, so a browser keeps them, and the WebAssembly it compiled from them.
const IMMUTABLE_PREFIX: &str = "/_app/immutable/";

#[derive(Clone)]
pub struct WebService {
    files: ServeDir<ServeFile>,
    /// The same files without the fall back to the page: a hashed file that is not there must not
    /// be answered with something to keep for a year.
    hashed: ServeDir,
    index: Arc<str>,
    policy: HeaderValue,
}

impl WebService {
    /// The text of `index.html`, as read at the start.
    pub(super) fn index(&self) -> &str {
        &self.index
    }

    /// `html`, made from [`Self::index`] for one request, with the headers of the web client.
    pub(super) fn page(&self, html: String) -> Response {
        let mut response = (
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            html,
        )
            .into_response();
        self.secure(response.headers_mut());
        response
    }

    fn secure(&self, headers: &mut HeaderMap) {
        headers.insert(header::CONTENT_SECURITY_POLICY, self.policy.clone());
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        headers.insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        );
    }
}

/// The web client service, or `None` (API only) if `dir` has no `index.html`.
pub fn service(dir: &Path) -> Option<WebService> {
    // Read once: a web client put in place later needs a restart.
    let Ok(index) = std::fs::read_to_string(dir.join("index.html")) else {
        tracing::warn!(dir = %dir.display(), "no web client found; serving the API only");
        return None;
    };
    Some(WebService {
        files: ServeDir::new(dir).fallback(ServeFile::new(dir.join("index.html"))),
        hashed: ServeDir::new(dir),
        policy: policy(&index),
        index: index.into(),
    })
}

/// The Content-Security-Policy of the web client. Scripts come from this server only; the inline
/// ones of `index` (the one that starts the app) are allowed by their hashes. Other servers are
/// reached over `https` and `wss`, and pictures and files are shown from `blob:` URLs.
fn policy(index: &str) -> HeaderValue {
    // Browsers hash the text with line ends made plain.
    let index = index.replace("\r\n", "\n");
    let mut hashes = String::new();
    for rest in index.split("<script>").skip(1) {
        if let Some((script, _)) = rest.split_once("</script>") {
            let hash = STANDARD.encode(Sha256::digest(script));
            hashes.extend([" 'sha256-", &hash, "'"]);
        }
    }
    let policy = format!(
        "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'{hashes}; \
         style-src 'self' 'unsafe-inline'; img-src 'self' blob:; media-src 'self' blob:; \
         connect-src 'self' https: wss:; worker-src 'self'; object-src 'none'; \
         base-uri 'none'; frame-ancestors 'none'; form-action 'self';"
    );
    HeaderValue::from_str(&policy).expect("the policy is plain ASCII")
}

pub async fn fallback(web: Option<WebService>, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    let reserved = RESERVED_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
        || path == "/.p2"
        || path == "/.well-known";
    match web {
        Some(web) if !reserved => {
            let mut request = request;
            let hashed = path.starts_with(IMMUTABLE_PREFIX);
            // What is replaced by the next version under the same name: asked about each time.
            let renewed = path == "/service-worker.js" || path.starts_with("/_app/");
            // Going back to an older build must be noticed: a file's date says nothing about which
            // build a browser holds, so it is not compared.
            if !hashed {
                request.headers_mut().remove(header::IF_MODIFIED_SINCE);
                request.headers_mut().remove(header::IF_UNMODIFIED_SINCE);
            }
            let mut response = if hashed {
                match web.hashed.clone().oneshot(request).await {
                    Ok(response) => response.map(Body::new),
                    Err(never) => match never {},
                }
            } else {
                match web.files.clone().oneshot(request).await {
                    Ok(response) => response.map(Body::new),
                    Err(never) => match never {},
                }
            };
            web.secure(response.headers_mut());
            let found =
                response.status().is_success() || response.status() == StatusCode::NOT_MODIFIED;
            let page = response
                .headers()
                .get(header::CONTENT_TYPE)
                .is_some_and(|t| t.as_bytes().starts_with(b"text/html"));
            let kept = match (found, hashed) {
                (true, true) => Some("public, max-age=31536000, immutable"),
                (true, false) if renewed || page => Some("no-cache"),
                _ => None,
            };
            if let Some(kept) = kept {
                if !hashed {
                    response.headers_mut().remove(header::LAST_MODIFIED);
                }
                response
                    .headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static(kept));
            }
            response
        }
        _ => ApiError::new(ErrorCode::NotFound)
            .detail("no such route")
            .into_response(),
    }
}
