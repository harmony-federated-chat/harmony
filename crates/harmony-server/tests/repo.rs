// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

mod common;

use harmony_server::repo::ServerMetaRepo;

/// Runs only when `HARMONY_TEST_DATABASE_URL` points at a disposable Postgres.
#[tokio::test]
async fn server_meta_get_set_roundtrip() {
    let Ok(url) = std::env::var("HARMONY_TEST_DATABASE_URL") else {
        eprintln!("skipped: HARMONY_TEST_DATABASE_URL not set");
        return;
    };
    let pool = harmony_server::db::connect(&url, std::time::Duration::from_secs(30), 5)
        .await
        .unwrap();
    harmony_server::db::migrate(&pool).await.unwrap();

    let repo = ServerMetaRepo::new(pool);
    assert_eq!(repo.get("repo-test-key").await.unwrap(), None);
    repo.set("repo-test-key", "one").await.unwrap();
    assert_eq!(
        repo.get("repo-test-key").await.unwrap().as_deref(),
        Some("one")
    );
    repo.set("repo-test-key", "two").await.unwrap();
    assert_eq!(
        repo.get("repo-test-key").await.unwrap().as_deref(),
        Some("two")
    );
}

#[tokio::test]
async fn repo_errors_map_to_service_unavailable_when_the_db_is_down() {
    let repo = ServerMetaRepo::new(common::dead_pool());
    let err: harmony_server::ApiError = repo.get("k").await.unwrap_err().into();
    assert_eq!(err.code(), harmony_server::ErrorCode::Unavailable);
}
