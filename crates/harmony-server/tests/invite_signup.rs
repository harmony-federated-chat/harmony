// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Signup through an invite link: the page at `/invite/<code>`, the single-use signup token
//! (a fake identity provider stands in for Pocket ID), and the refusals.

#![allow(clippy::too_many_lines, clippy::doc_markdown, clippy::assert_is_empty)]

mod chat_support;

use axum::http::StatusCode;
use chat_support::World;
use serde_json::json;

async fn invite(w: &World, body: serde_json::Value) -> (String, String, String) {
    let alice = w.user();
    let view = w.community(&alice, "Rust <Friends>").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    let (status, inv) = w
        .post(&alice, &format!("/communities/{id}/invites"), body)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{inv}");
    (alice.fid, id, inv["code"].as_str().unwrap().to_owned())
}

fn ip(n: u8) -> [(&'static str, String); 1] {
    [("x-forwarded-for", format!("203.0.113.{n}"))]
}

async fn signup(w: &World, code: &str, n: u8) -> (StatusCode, String, String) {
    let hdr = ip(n);
    let (status, headers, body) = w
        .root(
            "POST",
            &format!("/invite/{code}/signup"),
            &[(hdr[0].0, hdr[0].1.as_str())],
        )
        .await;
    let location = headers
        .get("location")
        .map_or_else(String::new, |v| v.to_str().unwrap().to_owned());
    (status, location, body)
}

#[tokio::test]
async fn the_invite_page_offers_an_account_and_escapes_the_name() {
    let w = world!();
    let (_, _, code) = invite(&w, json!({})).await;
    let (status, headers, html) = w.root("GET", &format!("/invite/{code}"), &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    assert!(html.contains("Create an account"), "{html}");
    assert!(html.contains("Rust &lt;Friends&gt;"), "{html}");
    assert!(!html.contains("Rust <Friends>"));
    assert!(html.contains(&format!("/invite/{code}/signup")));
    assert!(
        headers["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("default-src")
    );
}

#[tokio::test]
async fn signup_issues_one_short_lived_token_and_redirects_to_the_idp() {
    let w = world!();
    let (_, _, code) = invite(&w, json!({})).await;
    let (status, location, _) = signup(&w, &code, 1).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "http://id.test/st/fake1");
    let issued = w.signup.issued.lock().unwrap().clone();
    assert_eq!(issued.len(), 1);
    assert!(
        issued[0] <= std::time::Duration::from_mins(15),
        "{issued:?}"
    );
    // The token is bound to the invite.
    let bound: i64 = sqlx::query_scalar("SELECT count(*) FROM invite_signups WHERE code = $1")
        .bind(&code)
        .fetch_one(&w.pool)
        .await
        .unwrap();
    assert_eq!(bound, 1);
}

#[tokio::test]
async fn the_new_user_joins_the_community_with_the_same_invite() {
    let w = world!();
    let (_, id, code) = invite(&w, json!({ "max_uses": 1 })).await;
    let (status, ..) = signup(&w, &code, 2).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    // After the identity provider created the account and the user logged in, they accept.
    let newcomer = w.user();
    let (status, joined) = w
        .post(&newcomer, &format!("/invites/{code}/accept"), json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{joined}");
    assert_eq!(joined["community"]["id"], id);
    // The only use is taken: the link is spent now.
    let (status, _) = w.call(None, "GET", &format!("/invites/{code}"), None).await;
    assert_eq!(status, StatusCode::GONE);
}

#[tokio::test]
async fn with_signups_off_the_option_is_hidden_and_refused() {
    let w = world!(|c| c.allow_invite_signups = false);
    let (_, _, code) = invite(&w, json!({})).await;
    let (_, _, html) = w.root("GET", &format!("/invite/{code}"), &[]).await;
    assert!(!html.contains("Create an account"), "{html}");
    let (status, _, _) = signup(&w, &code, 3).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(w.signup.issued.lock().unwrap().is_empty());
}

#[tokio::test]
async fn expired_used_up_and_revoked_invites_get_no_token() {
    let w = world!();
    let (alice, _, code) = invite(&w, json!({})).await;
    sqlx::query("UPDATE chat_invites SET expires_at = 1 WHERE code = $1")
        .bind(&code)
        .execute(&w.pool)
        .await
        .unwrap();
    let (status, _, html) = w.root("GET", &format!("/invite/{code}"), &[]).await;
    assert_eq!(status, StatusCode::GONE);
    assert!(!html.contains("Create an account"));
    assert_eq!(signup(&w, &code, 4).await.0, StatusCode::GONE);

    let (_, _, used) = invite(&w, json!({ "max_uses": 1 })).await;
    let bob = w.user();
    w.post(&bob, &format!("/invites/{used}/accept"), json!({}))
        .await;
    assert_eq!(signup(&w, &used, 4).await.0, StatusCode::GONE);

    let (_, _, gone) = invite(&w, json!({})).await;
    sqlx::query("DELETE FROM chat_invites WHERE code = $1")
        .bind(&gone)
        .execute(&w.pool)
        .await
        .unwrap();
    assert_eq!(signup(&w, &gone, 4).await.0, StatusCode::GONE);
    assert!(w.signup.issued.lock().unwrap().is_empty());
    let _ = alice;
}

#[tokio::test]
async fn pending_signups_count_against_max_uses() {
    let w = world!();
    let (_, _, code) = invite(&w, json!({ "max_uses": 2 })).await;
    assert_eq!(signup(&w, &code, 5).await.0, StatusCode::SEE_OTHER);
    assert_eq!(signup(&w, &code, 6).await.0, StatusCode::SEE_OTHER);
    assert_eq!(signup(&w, &code, 7).await.0, StatusCode::GONE);
    assert_eq!(w.signup.issued.lock().unwrap().len(), 2);
    // Tokens that expired no longer hold a place.
    sqlx::query("UPDATE invite_signups SET expires_at = 1 WHERE code = $1")
        .bind(&code)
        .execute(&w.pool)
        .await
        .unwrap();
    assert_eq!(signup(&w, &code, 8).await.0, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn signups_are_rate_limited_per_ip_and_per_invite() {
    let w = world!();
    let (_, _, code) = invite(&w, json!({})).await;
    for _ in 0..5 {
        assert_eq!(signup(&w, &code, 20).await.0, StatusCode::SEE_OTHER);
    }
    let (status, _, _) = signup(&w, &code, 20).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    // Another address still works, until the invite as a whole hit its limit.
    let mut last = StatusCode::SEE_OTHER;
    for n in 30..80 {
        last = signup(&w, &code, n).await.0;
        if last != StatusCode::SEE_OTHER {
            break;
        }
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    assert!(w.signup.issued.lock().unwrap().len() <= 25);
}

#[tokio::test]
async fn an_unreachable_identity_provider_is_a_clean_error() {
    let w = world!();
    let (_, _, code) = invite(&w, json!({})).await;
    w.signup
        .fail
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (status, _, html) = signup(&w, &code, 90).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(html.contains("try again"), "{html}");
}

#[tokio::test]
async fn a_get_never_makes_a_token() {
    // `GET /invite/<code>/signup` is the same page (where the web client sends someone
    // without an account); only the form's POST makes a token.
    let w = world!();
    let (_, _, code) = invite(&w, json!({})).await;
    let (status, _, html) = w.root("GET", &format!("/invite/{code}/signup"), &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Create an account"), "{html}");
    assert!(w.signup.issued.lock().unwrap().is_empty());
}
