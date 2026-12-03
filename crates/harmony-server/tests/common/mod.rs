// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#![allow(dead_code)]

use std::path::Path;

use axum::{Router, body::to_bytes, response::Response};
use sqlx::{PgPool, postgres::PgPoolOptions};

/// A pool that never connects: nothing listens on port 1.
pub fn dead_pool() -> PgPool {
    PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(500))
        .connect_lazy("postgres://harmony:harmony@127.0.0.1:1/harmony")
        .unwrap()
}

pub fn api_only() -> Router {
    harmony_server::router(dead_pool(), None)
}

pub fn with_web(dir: &Path) -> Router {
    harmony_server::router(dead_pool(), Some(dir))
}

pub async fn body_string(response: Response) -> String {
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}
