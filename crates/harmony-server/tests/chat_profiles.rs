// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Profile bio and banner, community banner (harmony-chat §2.11.1, §5.2, §5.3). Needs
//! `HARMONY_TEST_DATABASE_URL`.

mod chat_support;

use axum::http::StatusCode;
use chat_support::World;
use serde_json::json;

/// Stores a tiny public image directly and returns its ID.
async fn image(w: &World, owner: &str) -> String {
    let id = harmony_server::chat::ulid();
    sqlx::query(
        "INSERT INTO chat_images (id, owner, content_type, data, created_at) \
         VALUES ($1, $2, 'image/webp', $3, 0)",
    )
    .bind(&id)
    .bind(owner)
    .bind(vec![1u8, 2, 3])
    .execute(&w.pool)
    .await
    .unwrap();
    id
}

#[tokio::test]
async fn bio_and_banner_are_part_of_the_profile() {
    let w = world!();
    let alice = w.user();
    let banner = image(&w, &alice.fid).await;
    let path = format!("/actors/{}/profile", alice.fid);
    let (_, p) = w.call(None, "GET", &path, None).await;
    assert!(p["bio"].is_null() && p["banner"].is_null(), "{p}");
    assert!(
        p["created_at"].is_null(),
        "no account row, no creation time: {p}"
    );
    let localpart = alice.fid.split_once('@').unwrap().0.to_owned();
    sqlx::query(
        "INSERT INTO actors (id, external_id, user_name, localpart) \
         VALUES (gen_random_uuid(), $1, $1, $1)",
    )
    .bind(&localpart)
    .execute(&w.pool)
    .await
    .unwrap();

    let (status, p) = w
        .patch(
            &alice,
            "/me/profile",
            json!({ "bio": "Rust\nand coffee", "banner": banner }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{p}");
    assert_eq!(p["bio"], "Rust\nand coffee");
    assert_eq!(p["banner"], banner.as_str());
    // The account's creation time is public, in milliseconds, and recent here.
    let (_, p) = w.call(None, "GET", &path, None).await;
    let created = p["created_at"].as_i64().expect("created_at");
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    assert!((now - created).abs() < 3_600_000, "{p}");
    // Anyone can read it, from the provider.
    let (_, seen) = w.call(None, "GET", &path, None).await;
    assert_eq!(seen["bio"], "Rust\nand coffee");
    assert_eq!(seen["banner"], banner.as_str());

    // Changing the name leaves the others alone; `null` and an empty bio clear.
    let (_, p) = w
        .patch(&alice, "/me/profile", json!({ "display_name": "Alice" }))
        .await;
    assert_eq!(
        (p["bio"].as_str(), p["banner"].as_str()),
        (Some("Rust\nand coffee"), Some(banner.as_str()))
    );
    let (_, p) = w
        .patch(&alice, "/me/profile", json!({ "bio": "", "banner": null }))
        .await;
    assert!(p["bio"].is_null() && p["banner"].is_null(), "{p}");
    assert_eq!(p["display_name"], "Alice");
}

#[tokio::test]
async fn bio_and_banner_are_checked() {
    let w = world!();
    let alice = w.user();
    for bad in [
        json!({ "bio": "x".repeat(257) }),
        json!({ "bio": "bell\u{7}" }),
        json!({ "banner": "01JE7R3A1D2E3F4G5H6J7K8M9N" }),
    ] {
        let (status, body) = w.patch(&alice, "/me/profile", bad.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
    let (status, p) = w
        .patch(&alice, "/me/profile", json!({ "bio": "x".repeat(256) }))
        .await;
    assert_eq!(status, StatusCode::OK, "{p}");
}

#[tokio::test]
async fn a_community_has_a_banner() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    assert!(view["community"]["banner"].is_null());
    w.join(&alice, &id, &bob).await;
    let banner = image(&w, &alice.fid).await;
    let path = format!("/communities/{id}");

    let (status, body) = w.patch(&bob, &path, json!({ "banner": banner })).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = w
        .patch(
            &alice,
            &path,
            json!({ "banner": "01JE7R3A1D2E3F4G5H6J7K8M9N" }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, c) = w.patch(&alice, &path, json!({ "banner": banner })).await;
    assert_eq!(status, StatusCode::OK, "{c}");
    assert_eq!(c["banner"], banner.as_str());
    let (_, got) = w.get(&bob, &path).await;
    assert_eq!(got["community"]["banner"], banner.as_str());
    let (_, c) = w.patch(&alice, &path, json!({ "banner": null })).await;
    assert!(c["banner"].is_null());
}
