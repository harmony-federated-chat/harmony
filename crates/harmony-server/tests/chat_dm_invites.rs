// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Personal invite links that open a DM with the inviter (spec §5.7, kind `dm`).

#![allow(clippy::too_many_lines, clippy::doc_markdown, clippy::assert_is_empty)]

mod chat_support;

use axum::http::StatusCode;
use chat_support::code;
use serde_json::json;

#[tokio::test]
async fn a_dm_invite_is_created_listed_previewed_and_revoked() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    w.patch(&alice, "/me/profile", json!({ "display_name": "Alice A" }))
        .await;
    let (status, inv) = w
        .post(&alice, "/me/invites", json!({ "max_uses": 5 }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{inv}");
    assert_eq!(inv["kind"], "dm");
    assert_eq!(inv["target"], alice.fid);
    assert!(inv["community_id"].is_null());
    assert!(inv["expires_at"].is_number());
    let c = inv["code"].as_str().unwrap().to_owned();

    let (_, list) = w.get(&alice, "/me/invites").await;
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(list["items"][0]["code"], c);
    let (_, other) = w.get(&bob, "/me/invites").await;
    assert!(other["items"].as_array().unwrap().is_empty());

    let (status, preview) = w.call(None, "GET", &format!("/invites/{c}"), None).await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["kind"], "dm");
    assert_eq!(preview["inviter"]["fid"], alice.fid);
    assert_eq!(preview["inviter"]["display_name"], "Alice A");
    assert!(preview.get("community").is_none() || preview["community"].is_null());
    assert_eq!(preview["signup_available"], true);

    let (status, _) = w.delete(&bob, &format!("/invites/{c}")).await;
    assert_ne!(status, StatusCode::NO_CONTENT, "only the inviter revokes");
    let (status, _) = w.delete(&alice, &format!("/invites/{c}")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = w.call(None, "GET", &format!("/invites/{c}"), None).await;
    assert_eq!(status, StatusCode::GONE, "{body}");
    assert_eq!(code(&body), "INVITE_INVALID");
}

#[tokio::test]
async fn accepting_names_the_inviter_and_counts_each_person_once() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let (_, inv) = w
        .post(&alice, "/me/invites", json!({ "max_uses": 2 }))
        .await;
    let c = inv["code"].as_str().unwrap();
    let (status, got) = w
        .post(&bob, &format!("/invites/{c}/accept"), json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{got}");
    assert_eq!(got["kind"], "dm");
    assert_eq!(got["inviter"], alice.fid);
    // Again by the same person: no second use.
    let (status, _) = w
        .post(&bob, &format!("/invites/{c}/accept"), json!({}))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, list) = w.get(&alice, "/me/invites").await;
    assert_eq!(list["items"][0]["uses"], 1);
    let (status, _) = w
        .post(&carol, &format!("/invites/{c}/accept"), json!({}))
        .await;
    assert_eq!(status, StatusCode::OK);
    let dave = w.user();
    let (status, body) = w
        .post(&dave, &format!("/invites/{c}/accept"), json!({}))
        .await;
    assert_eq!(status, StatusCode::GONE, "used up: {body}");
    assert_eq!(code(&body), "INVITE_INVALID");
}

#[tokio::test]
async fn expiry_blocks_and_your_own_link_are_refused() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let (_, inv) = w.post(&alice, "/me/invites", json!({})).await;
    let c = inv["code"].as_str().unwrap().to_owned();
    let (status, body) = w
        .post(&alice, &format!("/invites/{c}/accept"), json!({}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // A block looks like an invalid link: the blocked person learns nothing.
    w.put(&alice, &format!("/me/blocks/{}", bob.fid), json!({}))
        .await;
    let (status, body) = w
        .post(&bob, &format!("/invites/{c}/accept"), json!({}))
        .await;
    assert_eq!(status, StatusCode::GONE, "{body}");
    assert_eq!(code(&body), "INVITE_INVALID");
    w.delete(&alice, &format!("/me/blocks/{}", bob.fid)).await;
    let (status, _) = w
        .post(&bob, &format!("/invites/{c}/accept"), json!({}))
        .await;
    assert_eq!(status, StatusCode::OK);

    sqlx::query("UPDATE chat_invites SET expires_at = 1 WHERE code = $1")
        .bind(&c)
        .execute(&w.pool)
        .await
        .unwrap();
    let carol = w.user();
    let (status, _) = w
        .post(&carol, &format!("/invites/{c}/accept"), json!({}))
        .await;
    assert_eq!(status, StatusCode::GONE);
    let (status, body) = w
        .post(&alice, "/me/invites", json!({ "max_uses": 0 }))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn a_dm_invite_works_with_signup_through_the_page() {
    let w = world!();
    let alice = w.user();
    w.patch(&alice, "/me/profile", json!({ "display_name": "Alice" }))
        .await;
    let (_, inv) = w.post(&alice, "/me/invites", json!({})).await;
    let c = inv["code"].as_str().unwrap();
    let (status, _, html) = w.root("GET", &format!("/invite/{c}"), &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("Alice") && html.contains("Create an account"),
        "{html}"
    );
    let (status, headers, _) = w
        .root(
            "POST",
            &format!("/invite/{c}/signup"),
            &[("x-forwarded-for", "198.51.100.9")],
        )
        .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers["location"], "http://id.test/st/fake1");
    // The newcomer logs in later and accepts the invite, which names the inviter.
    let newcomer = w.user();
    let (status, got) = w
        .post(&newcomer, &format!("/invites/{c}/accept"), json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{got}");
    assert_eq!(got["inviter"], alice.fid);
}
