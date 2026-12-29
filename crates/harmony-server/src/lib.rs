// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Harmony home server.

pub mod db;
pub mod idp;

use tokio::{io::AsyncReadExt, io::AsyncWriteExt, net::TcpStream};

pub mod admin;
pub mod auth;
pub mod capabilities;
pub mod chat;
pub mod closing;
pub mod config;
mod error;
pub mod extensions;
pub mod federation;
pub mod gateway;
mod http;
pub mod identity;
pub mod migration;
mod net;
pub mod repo;
mod routes;
pub mod scim;
pub mod services;
pub mod signup;
mod state;
pub mod telemetry;
pub mod tls;
pub mod voice;

pub use capabilities::{Capability, Endpoint, Extension};
pub use config::{
    ChatConfig, Config, ConfigError, ContinuityConfig, FederationConfig, LogFormat, MigrationConfig,
};
pub use error::{ApiError, ApiJson, ErrorCode, FieldError};
pub use routes::{builtin_extensions, router, router_with};
pub use state::AppState;

/// The crate version, as set in `Cargo.toml`.
#[must_use]
pub const fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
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
