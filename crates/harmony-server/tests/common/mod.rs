// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#![allow(dead_code)]

use std::path::Path;

use axum::{Router, body::to_bytes, response::Response};
use harmony_server::{AppState, Config};
use sqlx::{PgPool, postgres::PgPoolOptions};

/// A pool that never connects: nothing listens on port 1.
pub fn dead_pool() -> PgPool {
    PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(500))
        .connect_lazy("postgres://harmony:harmony@127.0.0.1:1/harmony")
        .unwrap()
}

/// A valid configuration; `extra` entries override or add settings.
pub fn config(extra: &[(&str, &str)]) -> Config {
    let mut vars: Vec<(String, String)> = vec![
        (
            "HARMONY_DATABASE_URL".into(),
            "postgres://harmony:harmony@127.0.0.1:1/harmony".into(),
        ),
        ("HARMONY_DOMAIN".into(), "example.org".into()),
        ("HARMONY_WEB_DIR".into(), "/nonexistent/harmony-web".into()),
        (
            "HARMONY_OIDC_DISCOVERY_URL".into(),
            "https://id.example.org/.well-known/openid-configuration".into(),
        ),
    ];
    for (k, v) in extra {
        vars.retain(|(key, _)| key != k);
        vars.push(((*k).into(), (*v).into()));
    }
    Config::from_sources(None, |name| {
        vars.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
    })
    .unwrap()
}

pub fn state(config: Config, pool: PgPool) -> AppState {
    AppState::new(config, pool)
}

pub fn api_only() -> Router {
    harmony_server::router(state(config(&[]), dead_pool()))
}

pub fn with_config(extra: &[(&str, &str)]) -> Router {
    harmony_server::router(state(config(extra), dead_pool()))
}

pub fn with_web(dir: &Path) -> Router {
    let dir = dir.to_str().unwrap();
    with_config(&[("HARMONY_WEB_DIR", dir)])
}

pub async fn body_string(response: Response) -> String {
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

pub async fn body_json(response: Response) -> serde_json::Value {
    serde_json::from_str(&body_string(response).await).unwrap()
}
