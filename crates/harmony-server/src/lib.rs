// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Harmony home server.

pub mod db;
pub mod idp;

use std::path::Path;

use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use sqlx::PgPool;
use tokio::{io::AsyncReadExt, io::AsyncWriteExt, net::TcpStream};
use tower::ServiceExt;
use tower_http::services::{ServeDir, ServeFile};

/// Paths owned by the protocol. They never fall back to the web client, so an
/// unknown protocol route is a real 404 and not an HTML page.
const RESERVED_PREFIXES: [&str; 2] = ["/.p2/", "/.well-known/"];

/// The crate version, as set in `Cargo.toml`.
#[must_use]
pub const fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Builds the HTTP router. When `web_dir` is given, the static web client in
/// it is served for every path no other route handles, with a single-page-app
/// fallback to `index.html`.
pub fn router(pool: PgPool, web_dir: Option<&Path>) -> Router {
    let router = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(pool);
    match web_dir {
        Some(dir) => {
            let serve = ServeDir::new(dir).fallback(ServeFile::new(dir.join("index.html")));
            router.fallback(move |request: Request| web_fallback(serve, request))
        }
        None => router,
    }
}

async fn web_fallback(serve: ServeDir<ServeFile>, request: Request) -> Response {
    let path = request.uri().path();
    if RESERVED_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    match serve.oneshot(request).await {
        Ok(response) => response.map(Body::new),
        Err(never) => match never {},
    }
}

/// Liveness: the process is up and serving.
async fn healthz() -> &'static str {
    "ok"
}

/// Readiness: the database answers.
async fn readyz(State(pool): State<PgPool>) -> Response {
    match sqlx::query("SELECT 1").execute(&pool).await {
        Ok(_) => "ready".into_response(),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "not ready").into_response(),
    }
}

/// Performs a plain HTTP `GET /healthz` against the local server listening on
/// `listen` (only the port is used) and succeeds on a 200 response. This backs
/// the container `HEALTHCHECK`, since the runtime image has no curl.
///
/// # Errors
///
/// Returns a description of the failure if the server is unreachable or does
/// not answer 200.
pub async fn healthcheck(listen: &str) -> Result<(), String> {
    let port = listen
        .rsplit_once(':')
        .map(|(_, port)| port)
        .ok_or_else(|| format!("no port in listen address {listen:?}"))?;
    let mut stream = TcpStream::connect(format!("127.0.0.1:{port}"))
        .await
        .map_err(|err| format!("connect: {err}"))?;
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .map_err(|err| format!("write: {err}"))?;
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .map_err(|err| format!("read: {err}"))?;
    let status_line = String::from_utf8_lossy(&response);
    if status_line.starts_with("HTTP/1.1 200") {
        Ok(())
    } else {
        Err(format!(
            "unexpected response: {}",
            status_line.lines().next().unwrap_or("")
        ))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_matches_package() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
