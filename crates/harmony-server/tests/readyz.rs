// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use tower::ServiceExt;

#[tokio::test]
async fn readyz_is_503_without_database() {
    let response = common::api_only()
        .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

/// Runs only when `HARMONY_TEST_DATABASE_URL` points at a disposable Postgres.
#[tokio::test]
async fn readyz_is_200_with_migrated_database() {
    let Ok(url) = std::env::var("HARMONY_TEST_DATABASE_URL") else {
        eprintln!("skipped: HARMONY_TEST_DATABASE_URL not set");
        return;
    };
    let pool = harmony_server::db::connect(&url, std::time::Duration::from_secs(30), 5)
        .await
        .unwrap();
    harmony_server::db::migrate(&pool).await.unwrap();

    let (count,): (i64,) = sqlx::query_as("SELECT count(*) FROM server_meta")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);

    let response = harmony_server::router(common::state(common::config(&[]), pool))
        .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(common::body_string(response).await, "ready");
}
