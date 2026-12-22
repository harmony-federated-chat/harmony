// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Rows that unauthenticated or abandoned requests leave behind: the sweep removes them once
//! they are of no use, and starting them is limited per client address. Needs
//! `HARMONY_TEST_DATABASE_URL`.

mod common;

use axum::http::StatusCode;
use sqlx::PgPool;
use uuid::Uuid;

/// A session row of the person `sub`: `state` is the condition it was left in.
async fn session(pool: &PgPool, sub: &str, state: &str) -> Uuid {
    let id = Uuid::new_v4();
    let (token, issued, expires, revoked) = match state {
        "live" => (true, "now()", "now() + interval '1 day'", "NULL"),
        "never collected" => (false, "now() - interval '2 days'", "NULL", "NULL"),
        "just started" => (false, "now()", "NULL", "NULL"),
        "long revoked" => (
            true,
            "now() - interval '90 days'",
            "now() + interval '1 day'",
            "now() - interval '60 days'",
        ),
        "long expired" => (
            true,
            "now() - interval '90 days'",
            "now() - interval '60 days'",
            "NULL",
        ),
        other => panic!("{other}"),
    };
    let hash = token.then(|| id.as_bytes().to_vec());
    sqlx::query(&format!(
        "INSERT INTO sessions (id, actor_fid, oidc_iss, oidc_sub, token_hash, issued_at, \
         last_seen_at, id_cert_expires_at, revoked_at) \
         VALUES ($1, $2, 'iss', $3, $4, {issued}, {issued}, {expires}, {revoked})"
    ))
    .bind(id)
    .bind(format!("{sub}@example.org"))
    .bind(sub)
    .bind(hash)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn exists(pool: &PgPool, table: &str, column: &str, value: &str) -> bool {
    sqlx::query_scalar(&format!(
        "SELECT EXISTS (SELECT 1 FROM {table} WHERE {column}::text = $1)"
    ))
    .bind(value)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn the_sweep_removes_what_is_expired_and_keeps_what_is_still_needed() {
    let Some(pool) = common::test_pool().await else {
        return;
    };
    let tag = Uuid::new_v4().simple().to_string();
    let name = |what: &str| format!("{what}-{tag}");
    for (what, expires) in [("old", "-1 minute"), ("live", "5 minutes")] {
        sqlx::query(&format!(
            "INSERT INTO login_attempts (state_hash, nonce, idp_code_verifier, redirect_uri, \
             code_challenge, expires_at) VALUES ($1, $2, 'v', 'r', 'c', now() + interval '{expires}')"
        ))
        .bind(name(what).into_bytes())
        .bind(name(what))
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(&format!(
            "INSERT INTO key_trial_challenges (nonce, expires_at) \
             VALUES ($1, extract(epoch from now() + interval '{expires}')::bigint)"
        ))
        .bind(name(what))
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(&format!(
            "INSERT INTO sensitive_challenges (nonce, session_id, expires_at) \
             VALUES ($1, $2, now() + interval '{expires}')"
        ))
        .bind(name(what))
        .bind(Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO sensitive_challenges (nonce, session_id, expires_at, used_at) \
         VALUES ($1, $2, now() - interval '1 year', now() - interval '1 year')",
    )
    .bind(name("used"))
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();
    // Authorization codes: a used one is kept for a while, to notice a second use.
    let sub = name("codes");
    let owner = session(&pool, &sub, "live").await;
    for (what, expires, used) in [
        ("unused", "-1 minute", "NULL"),
        ("reusable", "-1 minute", "now()"),
        ("forgotten", "-2 days", "now() - interval '2 days'"),
    ] {
        sqlx::query(&format!(
            "INSERT INTO auth_codes (code_hash, session_id, redirect_uri, code_challenge, \
             expires_at, used_at) VALUES ($1, $2, $3, 'c', now() + interval '{expires}', {used})"
        ))
        .bind(name(what).into_bytes())
        .bind(owner)
        .bind(name(what))
        .execute(&pool)
        .await
        .unwrap();
    }
    // Sessions.
    let one = name("one");
    let live = session(&pool, &one, "live").await;
    let dead = [
        session(&pool, &one, "long revoked").await,
        session(&pool, &one, "long expired").await,
    ];
    let abandoned = session(&pool, &one, "never collected").await;
    let started = session(&pool, &one, "just started").await;
    // The only record of an account's actor stays: deleting the account needs it.
    let only = session(&pool, &name("only"), "long revoked").await;

    harmony_server::repo::sweep_expired(&pool).await.unwrap();

    for (table, column) in [
        ("login_attempts", "nonce"),
        ("key_trial_challenges", "nonce"),
        ("sensitive_challenges", "nonce"),
    ] {
        assert!(!exists(&pool, table, column, &name("old")).await, "{table}");
        assert!(exists(&pool, table, column, &name("live")).await, "{table}");
    }
    assert!(exists(&pool, "sensitive_challenges", "nonce", &name("used")).await);
    for (what, kept) in [("unused", false), ("reusable", true), ("forgotten", false)] {
        let found = exists(&pool, "auth_codes", "redirect_uri", &name(what)).await;
        assert_eq!(found, kept, "{what}");
    }
    for id in [live, started, only, owner] {
        assert!(exists(&pool, "sessions", "id", &id.to_string()).await);
    }
    for id in dead.into_iter().chain([abandoned]) {
        assert!(!exists(&pool, "sessions", "id", &id.to_string()).await);
    }
}

#[tokio::test]
async fn starting_a_sign_in_or_a_key_trial_is_limited_per_address() {
    let Some(pool) = common::test_pool().await else {
        return;
    };
    let app = harmony_server::router(common::state(common::config(&[]), pool));
    for path in ["/.p2/core/v1/session/auth", "/.p2/core/v1/auth/authorize"] {
        let ask = |address: &'static str| {
            let app = app.clone();
            async move {
                common::send(
                    &app,
                    "GET",
                    path,
                    None,
                    &[("x-forwarded-for", address)],
                    None,
                )
                .await
                .status()
            }
        };
        for _ in 0..60 {
            assert_ne!(ask("203.0.113.7").await, StatusCode::TOO_MANY_REQUESTS);
        }
        assert_eq!(ask("203.0.113.7").await, StatusCode::TOO_MANY_REQUESTS);
        assert_ne!(ask("203.0.113.8").await, StatusCode::TOO_MANY_REQUESTS);
    }
}
