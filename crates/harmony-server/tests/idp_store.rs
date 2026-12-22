// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

use harmony_server::idp::pocket_id::{Credentials, PgStore, Store};

/// Runs only when `HARMONY_TEST_DATABASE_URL` points at a disposable Postgres.
#[tokio::test]
async fn credentials_round_trip_through_the_database() {
    let Ok(url) = std::env::var("HARMONY_TEST_DATABASE_URL") else {
        eprintln!("skipped: HARMONY_TEST_DATABASE_URL not set");
        return;
    };
    let pool = harmony_server::db::connect(&url, std::time::Duration::from_secs(30), 5)
        .await
        .unwrap();
    harmony_server::db::migrate(&pool).await.unwrap();
    // Other test binaries share the database and may have stored credentials.
    sqlx::query("DELETE FROM idp_config")
        .execute(&pool)
        .await
        .unwrap();
    let store = PgStore(pool);

    assert!(store.load().await.unwrap().is_none());
    let mut credentials = Credentials {
        client_id: "harmony".into(),
        client_secret: "s3cret".into(),
        scim_token: "tok".into(),
        admin_setup_done: false,
    };
    store.save(&credentials).await.unwrap();
    assert_eq!(store.load().await.unwrap().unwrap(), credentials);

    credentials.admin_setup_done = true;
    store.save(&credentials).await.unwrap();
    assert_eq!(store.load().await.unwrap().unwrap(), credentials);
}
