// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Custom status and activities (spec §2.19, §5.18, v0.2): storage, validation, delivery with
//! presence, hiding while invisible, and expiry.

#![allow(clippy::too_many_lines, clippy::doc_markdown)]

mod chat_support;

use axum::http::StatusCode;
use chat_support::{User, World, code};
use serde_json::{Value, json};

/// Alice and Bob in one community; both are connected and Bob focuses it. Returns its id.
async fn club(w: &World, alice: &User, bob: &User) -> String {
    let view = w.community(alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    w.join(alice, &id, bob).await;
    for u in [alice, bob] {
        w.handle.subscribe(&u.fid, &u.session).await.unwrap();
    }
    w.handle
        .command(
            &bob.fid,
            &bob.session,
            "focus",
            &json!({ "community_id": id }),
        )
        .await
        .unwrap();
    id
}

/// The last `presence.update` about `who` that reached `to`.
fn last_presence(w: &World, to: &User, who: &User) -> Value {
    w.events
        .for_actor(&to.fid, "presence.update")
        .into_iter()
        .map(|e| e.data)
        .rfind(|d| d["fid"] == who.fid.as_str())
        .expect("a presence.update")
}

#[tokio::test]
async fn a_status_is_set_read_changed_and_cleared() {
    let w = world!();
    let alice = w.user();
    let (s, b) = w.get(&alice, "/me/status").await;
    assert_eq!((s, b), (StatusCode::OK, json!({})));

    let until = harmony_server::chat::now_ms() + 3_600_000;
    let (s, b) = w
        .put(
            &alice,
            "/me/status",
            json!({ "custom": { "emoji": { "unicode": "🙂" }, "text": "  Out for lunch ", "expires_at": until },
                    "activity": { "kind": "playing", "text": "Chess" } }),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["custom"]["text"], "Out for lunch");
    assert_eq!(b["custom"]["emoji"], json!({ "unicode": "🙂" }));
    assert_eq!(b["custom"]["expires_at"], until);
    assert_eq!(b["activity"], json!({ "kind": "playing", "text": "Chess" }));
    assert_eq!(w.get(&alice, "/me/status").await.1, b);

    // Absent fields stay; null clears.
    let (_, b2) = w.put(&alice, "/me/status", json!({ "custom": null })).await;
    assert_eq!(
        b2,
        json!({ "activity": { "kind": "playing", "text": "Chess" } })
    );
    let (_, b3) = w
        .put(
            &alice,
            "/me/status",
            json!({ "activity": { "kind": "working_on", "text": "Harmony" } }),
        )
        .await;
    assert_eq!(b3["activity"]["kind"], "working_on");
    let (_, b4) = w
        .put(&alice, "/me/status", json!({ "activity": null }))
        .await;
    assert_eq!(b4, json!({}));
}

#[tokio::test]
async fn bad_statuses_are_refused() {
    let w = world!();
    let alice = w.user();
    let view = w.community(&alice, "Club").await;
    let cid = view["community"]["id"].as_str().unwrap();
    let now = harmony_server::chat::now_ms();
    let long = "x".repeat(129);
    let cases = [
        json!({ "custom": {} }),
        json!({ "custom": { "text": "" } }),
        json!({ "custom": { "text": long } }),
        json!({ "custom": { "text": "hi", "expires_at": now - 1000 } }),
        json!({ "custom": { "text": "hi", "expires_at": now + 8 * 86_400_000 } }),
        json!({ "custom": { "emoji": { "unicode": "x".repeat(33) } } }),
        json!({ "custom": { "emoji": { "custom": { "community_id": cid, "id": "nope", "name": "n" } } } }),
        json!({ "activity": { "kind": "sleeping", "text": "Z" } }),
        json!({ "activity": { "kind": "playing", "text": "" } }),
        json!({ "activity": { "kind": "playing", "text": long } }),
    ];
    for body in cases {
        let (s, b) = w.put(&alice, "/me/status", body.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}: {b}");
        assert_eq!(code(&b), "VALIDATION_FAILED", "{body}");
    }
    assert_eq!(w.get(&alice, "/me/status").await.1, json!({}));
}

#[tokio::test]
async fn a_custom_emoji_needs_membership_of_its_community() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let cid = view["community"]["id"].as_str().unwrap().to_owned();
    sqlx::query(
        "INSERT INTO chat_emoji (id, community_id, name, animated, mime, size, created_by, created_at) \
         VALUES ('01EMOJI', $1, 'party', false, 'image/png', 10, $2, 1)",
    )
    .bind(&cid)
    .bind(&alice.fid)
    .execute(&w.pool)
    .await
    .unwrap();
    let body = json!({ "custom": { "emoji": { "custom": { "community_id": cid, "id": "01EMOJI", "name": "party" } } } });
    let (s, b) = w.put(&alice, "/me/status", body.clone()).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["custom"]["emoji"]["custom"]["name"], "party");
    let (s, b) = w.put(&bob, "/me/status", body).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
}

#[tokio::test]
async fn presence_carries_the_status_and_invisible_hides_it() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let id = club(&w, &alice, &bob).await;

    // Bob's `ready` and later updates show Alice's status.
    w.events.clear();
    let (s, _) = w
        .put(
            &alice,
            "/me/status",
            json!({ "custom": { "text": "Busy" }, "activity": { "kind": "listening", "text": "Jazz" } }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let p = last_presence(&w, &bob, &alice);
    assert_eq!(p["status"], "online");
    assert_eq!(p["custom_status"]["text"], "Busy");
    assert_eq!(p["activity"]["text"], "Jazz");
    // Her own devices hear presence and `status.update`.
    assert_eq!(
        last_presence(&w, &alice, &alice)["custom_status"]["text"],
        "Busy"
    );
    let own = w.events.for_actor(&alice.fid, "status.update");
    assert_eq!(own.last().unwrap().data["activity"]["kind"], "listening");

    w.handle.subscribe(&bob.fid, &bob.session).await.unwrap();
    let ready = w.events.for_actor(&bob.fid, "ready").pop().unwrap().data;
    let entry = ready["presences"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["fid"] == alice.fid.as_str())
        .unwrap()
        .clone();
    assert_eq!(entry["custom_status"]["text"], "Busy");
    // Subscribing again resets the focus.
    w.handle
        .command(
            &bob.fid,
            &bob.session,
            "focus",
            &json!({ "community_id": id }),
        )
        .await
        .unwrap();

    // Invisible: others see plain offline; Alice's own devices still get `status.update`.
    w.events.clear();
    w.handle
        .command(
            &alice.fid,
            &alice.session,
            "presence.set",
            &json!({ "status": "invisible" }),
        )
        .await
        .unwrap();
    let p = last_presence(&w, &bob, &alice);
    assert_eq!(p, json!({ "fid": alice.fid, "status": "offline" }));
    w.events.clear();
    w.put(&alice, "/me/status", json!({ "activity": null }))
        .await;
    assert_eq!(
        w.events
            .for_actor(&alice.fid, "status.update")
            .last()
            .unwrap()
            .data["custom"]["text"],
        "Busy"
    );
}

#[tokio::test]
async fn an_expired_custom_status_is_cleared_and_announced() {
    let w = world_exclusive!();
    let (alice, bob) = (w.user(), w.user());
    club(&w, &alice, &bob).await;
    let until = harmony_server::chat::now_ms() + 3_600_000;
    w.put(
        &alice,
        "/me/status",
        json!({ "custom": { "text": "Lunch", "expires_at": until }, "activity": { "kind": "watching", "text": "TV" } }),
    )
    .await;
    // Time passes.
    sqlx::query("UPDATE chat_user_status SET expires_at = 1, custom = jsonb_set(custom, '{expires_at}', '1') WHERE fid = $1")
        .bind(&alice.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    // Reads never return it, even before the housekeeping runs.
    assert!(w.get(&alice, "/me/status").await.1.get("custom").is_none());
    w.events.clear();
    w.handle.sweep().await.unwrap();
    let p = last_presence(&w, &bob, &alice);
    assert!(p.get("custom_status").is_none(), "{p}");
    assert_eq!(p["activity"]["text"], "TV");
    let own = w.events.for_actor(&alice.fid, "status.update");
    assert!(own.last().unwrap().data.get("custom").is_none());
    // A second sweep announces nothing more.
    w.events.clear();
    w.handle.sweep().await.unwrap();
    assert_eq!(w.events.for_actor(&alice.fid, "status.update").len(), 0);
}

#[tokio::test]
async fn somebody_banned_hears_no_more_presence_of_the_community() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let id = club(&w, &alice, &bob).await;
    let (s, body) = w
        .put(
            &alice,
            &format!("/communities/{id}/bans/{}", bob.fid),
            json!({}),
        )
        .await;
    assert!(s.is_success(), "{body}");
    let heard = w.events.for_actor(&bob.fid, "presence.update").len();
    w.handle
        .command(
            &alice.fid,
            &alice.session,
            "presence.set",
            &json!({ "status": "idle" }),
        )
        .await
        .unwrap();
    assert_eq!(w.events.for_actor(&bob.fid, "presence.update").len(), heard);
}

#[tokio::test]
async fn a_moved_account_hears_no_more_presence_of_the_community() {
    let w = world!();
    let (alice, bob, new) = (w.user(), w.user(), w.user());
    club(&w, &alice, &bob).await;
    sqlx::query(
        "INSERT INTO redirects (source_fid, target_fid, source_confirmed, target_confirmed) \
         VALUES ($1, $2, true, true)",
    )
    .bind(&bob.fid)
    .bind(&new.fid)
    .execute(&w.pool)
    .await
    .unwrap();
    let (s, body) = w
        .post(&new, "/migration/memberships", json!({ "from": bob.fid }))
        .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["communities"].as_array().unwrap().len(), 1);
    let heard = w.events.for_actor(&bob.fid, "presence.update").len();
    w.handle
        .command(
            &alice.fid,
            &alice.session,
            "presence.set",
            &json!({ "status": "idle" }),
        )
        .await
        .unwrap();
    assert_eq!(w.events.for_actor(&bob.fid, "presence.update").len(), heard);
}
