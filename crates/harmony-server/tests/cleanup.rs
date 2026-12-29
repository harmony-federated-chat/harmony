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

const AUTHORIZE: &str = "/.p2/core/v1/auth/authorize";

/// Asks for a sign-in as the proxy would pass it on; the request is refused for its missing
/// parameters, after the address limit counted it.
async fn ask(app: &axum::Router, forwarded: &str) -> StatusCode {
    let headers = [("x-forwarded-for", forwarded)];
    common::send(app, "GET", AUTHORIZE, None, &headers, None)
        .await
        .status()
}

/// Uses up the limit of the address `forwarded` names.
async fn use_up(app: &axum::Router, forwarded: &str) {
    for _ in 0..60 {
        assert_ne!(ask(app, forwarded).await, StatusCode::TOO_MANY_REQUESTS);
    }
    assert_eq!(ask(app, forwarded).await, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn behind_two_proxies_the_clients_are_counted_apart() {
    let app = common::with_config(&[("HARMONY_TRUSTED_PROXY_HOPS", "2")]);
    use_up(&app, "203.0.113.7, 198.51.100.1").await;
    assert_ne!(
        ask(&app, "203.0.113.8, 198.51.100.1").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // What the client itself put in front changes nothing.
    assert_eq!(
        ask(&app, "192.0.2.1, 203.0.113.7, 198.51.100.1").await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn without_a_proxy_the_header_of_the_client_is_not_believed() {
    let app = common::with_config(&[("HARMONY_TRUSTED_PROXY_HOPS", "0")]);
    for i in 0..60 {
        ask(&app, &format!("203.0.113.{i}")).await;
    }
    assert_eq!(
        ask(&app, "203.0.113.200").await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn a_private_address_stands_for_many_and_gets_a_much_higher_limit() {
    let app = common::with_config(&[]);
    for address in ["10.89.0.1", "::ffff:192.168.1.1", "fd00::1"] {
        for _ in 0..200 {
            assert_ne!(
                ask(&app, address).await,
                StatusCode::TOO_MANY_REQUESTS,
                "{address}"
            );
        }
    }
}

#[tokio::test]
async fn the_addresses_of_one_ipv6_network_share_the_limit() {
    let app = common::with_config(&[]);
    use_up(&app, "2001:db8:1:2::1").await;
    assert_eq!(
        ask(&app, "2001:db8:1:2:ffff::9").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_ne!(
        ask(&app, "2001:db8:1:3::1").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // IPv4 written as IPv6 is not one network.
    use_up(&app, "::ffff:203.0.113.7").await;
    assert_ne!(
        ask(&app, "::ffff:203.0.113.8").await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

/// The most sign-ins that may be open on the server at once.
const MAX_OPEN_SIGN_INS: i64 = 500_000;
/// The same for key trials.
const MAX_OPEN: i64 = 10_000;

async fn count(pool: &PgPool, sql: &str, tag: &str) -> i64 {
    sqlx::query_scalar(sql)
        .bind(tag)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn the_networks_of_one_ipv6_site_share_a_wider_limit() {
    let app = common::with_config(&[]);
    for net in 0..10 {
        use_up(&app, &format!("2001:db8:5:{net}::1")).await;
    }
    assert_eq!(
        ask(&app, "2001:db8:5:ff::1").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_ne!(
        ask(&app, "2001:db8:6::1").await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn a_flood_of_sign_ins_pushes_the_oldest_ones_out() {
    let Some(pool) = common::test_pool().await else {
        return;
    };
    let tag = Uuid::new_v4().simple().to_string();
    // A flood, older than the sign-in that follows.
    sqlx::query(
        "INSERT INTO login_attempts (state_hash, nonce, idp_code_verifier, redirect_uri, \
         code_challenge, expires_at) SELECT convert_to($1 || n, 'UTF8'), $1, 'v', 'r', 'c', \
         now() + interval '1 minute' + n * interval '1 microsecond' \
         FROM generate_series(1, $2) n",
    )
    .bind(&tag)
    .bind(MAX_OPEN_SIGN_INS)
    .execute(&pool)
    .await
    .unwrap();
    let attempt = harmony_server::repo::sessions::LoginAttempt {
        nonce: format!("real-{tag}"),
        idp_code_verifier: "v".into(),
        redirect_uri: "r".into(),
        client_state: None,
        code_challenge: "c".into(),
        client_hint: None,
    };
    let repo = harmony_server::repo::sessions::SessionRepo::new(pool.clone());
    repo.create_login_attempt(format!("hash-{tag}").as_bytes(), &attempt, 600)
        .await
        .unwrap();
    harmony_server::repo::sweep_expired(&pool).await.unwrap();
    let flood = count(
        &pool,
        "SELECT count(*) FROM login_attempts WHERE nonce = $1",
        &tag,
    )
    .await;
    // Other tests share the table, so not exactly all but one.
    let kept = MAX_OPEN_SIGN_INS - 1000..MAX_OPEN_SIGN_INS;
    assert!(kept.contains(&flood), "{flood} of the flood are left");
    assert!(exists(&pool, "login_attempts", "nonce", &attempt.nonce).await);
    sqlx::query("DELETE FROM login_attempts WHERE nonce = $1 OR nonce = $2")
        .bind(&tag)
        .bind(&attempt.nonce)
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_flood_of_key_trials_pushes_the_oldest_challenges_out() {
    let Some(pool) = common::test_pool().await else {
        return;
    };
    let tag = Uuid::new_v4().simple().to_string();
    sqlx::query(
        "INSERT INTO key_trial_challenges (nonce, expires_at) \
         SELECT $1 || '-' || n, extract(epoch FROM now())::bigint + 60 \
         FROM generate_series(1, $2) n",
    )
    .bind(&tag)
    .bind(MAX_OPEN)
    .execute(&pool)
    .await
    .unwrap();
    let app = harmony_server::router(common::state(common::config(&[]), pool.clone()));
    let response = common::get(&app, "/.p2/core/v1/session/auth").await;
    assert_eq!(response.status(), StatusCode::OK);
    let flood = count(
        &pool,
        "SELECT count(*) FROM key_trial_challenges WHERE starts_with(nonce, $1)",
        &tag,
    )
    .await;
    assert!(flood < MAX_OPEN, "{flood} of the flood are left");
    sqlx::query("DELETE FROM key_trial_challenges WHERE starts_with(nonce, $1)")
        .bind(&tag)
        .execute(&pool)
        .await
        .unwrap();
}

/// A session of another server's actor that ran out long ago goes; one that says the actor was
/// moved to the baseline profile is still asked about.
#[tokio::test]
async fn the_sweep_forgets_foreign_sessions_that_expired_long_ago() {
    let Some(pool) = common::test_pool().await else {
        return;
    };
    let tag = Uuid::new_v4().simple().to_string();
    for (name, expired_days_ago, continuity, revoked) in [
        ("long", 100_i64, None, true),
        ("recent", 10, None, true),
        ("baseline", 100, Some("baseline"), true),
        ("unrevoked", 100, None, false),
    ] {
        sqlx::query(
            "INSERT INTO foreign_sessions (id, fid, domain, session_id, cert_serial, token_hash, \
             created_at, expires_at, checked_at, token_kind, continuity, revoked_at) \
             VALUES ($1, $2, 'x.example', 's', '1', $3, 0, \
             extract(epoch FROM now())::bigint - $4 * 86400, 0, 'fsat', $5, CASE WHEN $6 THEN 1 END)",
        )
        .bind(Uuid::new_v4())
        .bind(format!("{name}-{tag}@x.example"))
        .bind(Uuid::new_v4().as_bytes().to_vec())
        .bind(expired_days_ago)
        .bind(continuity)
        .bind(revoked)
        .execute(&pool)
        .await
        .unwrap();
    }
    harmony_server::repo::sweep_expired(&pool).await.unwrap();
    for (name, kept) in [
        ("long", false),
        ("recent", true),
        ("baseline", true),
        ("unrevoked", true),
    ] {
        let fid = format!("{name}-{tag}@x.example");
        let found = exists(&pool, "foreign_sessions", "fid", &fid).await;
        assert_eq!(found, kept, "{name}");
    }
}
