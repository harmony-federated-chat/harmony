// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Visible read receipts (spec §2.10.1, v0.2): positions in DMs and community channels, the
//! one-way opt-out enforced by the host, focus-only delivery and coalescing for communities.

#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::doc_markdown,
    clippy::assert_is_empty
)]

mod chat_support;

use std::time::Duration;

use axum::http::StatusCode;
use chat_support::{User, World, code};
use harmony_server::chat::ulid;
use serde_json::{Value, json};

/// A DM that `b` accepted: receipts only apply once nobody is a pending request (§3.3.1).
async fn dm(w: &World, a: &User, b: &User) -> String {
    let cid = request(w, a, b).await;
    let (status, body) = w.post(b, &format!("/dms/{cid}/accept"), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    cid
}

/// A DM that is still a message request.
async fn request(w: &World, a: &User, b: &User) -> String {
    let (status, body) = w.post(a, "/dms", json!({ "recipients": [b.fid] })).await;
    assert!(status.is_success(), "{body}");
    body["id"].as_str().unwrap().to_owned()
}

async fn read(w: &World, u: &User, cid: &str, mid: &str) -> Value {
    let (status, body) = w
        .put(
            u,
            &format!("/channels/{cid}/read"),
            json!({ "message_id": mid }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

async fn positions(w: &World, u: &User, cid: &str) -> Vec<Value> {
    let (status, body) = w.get(u, &format!("/channels/{cid}/read-positions")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["items"].as_array().unwrap().clone()
}

async fn focus(w: &World, u: &User, community: &str) {
    w.handle.subscribe(&u.fid, &u.session).await.unwrap();
    w.handle
        .command(
            &u.fid,
            &u.session,
            "focus",
            &json!({ "community_id": community }),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn a_dm_shares_read_positions_with_the_other_participants() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let cid = dm(&w, &alice, &bob).await;
    let m1 = ulid();
    read(&w, &bob, &cid, &m1).await;
    let got = w.events.for_actor(&alice.fid, "read.update");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].data["channel_id"], cid);
    assert_eq!(got[0].data["fid"], bob.fid);
    assert_eq!(got[0].data["last_read_id"], m1);
    assert!(got[0].data["read_at"].as_i64().unwrap() > 0);
    // The reader's own devices hear the private read_state.update, not read.update.
    assert!(w.events.for_actor(&bob.fid, "read.update").is_empty());
    // The state on open.
    let items = positions(&w, &alice, &cid).await;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["fid"], bob.fid);
    assert_eq!(items[0]["last_read_id"], m1);
    // Moving back is ignored and sends nothing; moving on sends again.
    w.events.clear();
    read(&w, &bob, &cid, "00000000000000000000000000").await;
    assert!(w.events.for_actor(&alice.fid, "read.update").is_empty());
    let m2 = ulid();
    read(&w, &bob, &cid, &m2).await;
    assert_eq!(w.events.for_actor(&alice.fid, "read.update").len(), 1);
    // A stranger cannot list positions.
    let eve = w.user();
    let (status, body) = w
        .get(&eve, &format!("/channels/{cid}/read-positions"))
        .await;
    assert!(!status.is_success(), "{body}");
}

#[tokio::test]
async fn opting_out_stops_publishing_but_not_storing_or_receiving() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let cid = dm(&w, &alice, &bob).await;
    let (status, prefs) = w.get(&bob, "/me/read-receipts").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(prefs["send"], true);
    read(&w, &bob, &cid, &ulid()).await;
    w.events.clear();
    // Turning off retracts the position the peer saw.
    let (status, prefs) = w
        .put(&bob, "/me/read-receipts", json!({ "send": false }))
        .await;
    assert_eq!(status, StatusCode::OK, "{prefs}");
    assert_eq!(prefs["send"], false);
    let retract = w.events.for_actor(&alice.fid, "read.update");
    assert_eq!(retract.len(), 1);
    assert_eq!(retract[0].data["fid"], bob.fid);
    assert!(retract[0].data["last_read_id"].is_null());
    assert!(positions(&w, &alice, &cid).await.is_empty());
    // Reading on shares nothing, but is stored for Bob's own devices.
    w.events.clear();
    let m = ulid();
    read(&w, &bob, &cid, &m).await;
    assert!(w.events.for_actor(&alice.fid, "read.update").is_empty());
    let (_, states) = w.get(&bob, "/me/read-states").await;
    let mine = states["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["channel_id"] == cid)
        .unwrap();
    assert_eq!(mine["last_read_id"], m);
    // One-way: Bob still sees Alice's receipts.
    let am = ulid();
    read(&w, &alice, &cid, &am).await;
    assert_eq!(w.events.for_actor(&bob.fid, "read.update").len(), 1);
    let items = positions(&w, &bob, &cid).await;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["fid"], alice.fid);
    // Turning on again publishes the current position.
    w.events.clear();
    w.put(&bob, "/me/read-receipts", json!({ "send": true }))
        .await;
    let back = w.events.for_actor(&alice.fid, "read.update");
    assert_eq!(back.len(), 1);
    assert_eq!(back[0].data["last_read_id"], m);
    let items = positions(&w, &alice, &cid).await;
    assert!(items.iter().any(|i| i["fid"] == bob.fid));
}

#[tokio::test]
async fn a_per_dm_override_beats_the_setting() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let d1 = dm(&w, &bob, &alice).await;
    let d2 = dm(&w, &bob, &carol).await;
    // Off for one DM only.
    let (status, prefs) = w
        .put(
            &bob,
            &format!("/dms/{d1}/read-receipts"),
            json!({ "send": false }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{prefs}");
    assert_eq!(prefs["overrides"][&d1], false);
    assert_eq!(prefs["send"], true);
    read(&w, &bob, &d1, &ulid()).await;
    read(&w, &bob, &d2, &ulid()).await;
    assert!(w.events.for_actor(&alice.fid, "read.update").is_empty());
    assert_eq!(w.events.for_actor(&carol.fid, "read.update").len(), 1);
    assert!(positions(&w, &alice, &d1).await.is_empty());
    assert_eq!(positions(&w, &carol, &d2).await.len(), 1);
    // On for one DM although the setting is off.
    w.put(&bob, "/me/read-receipts", json!({ "send": false }))
        .await;
    w.put(
        &bob,
        &format!("/dms/{d2}/read-receipts"),
        json!({ "send": true }),
    )
    .await;
    assert_eq!(positions(&w, &carol, &d2).await.len(), 1);
    assert!(positions(&w, &alice, &d1).await.is_empty());
    // null removes the override: the setting (off) applies again.
    let (_, prefs) = w
        .put(
            &bob,
            &format!("/dms/{d2}/read-receipts"),
            json!({ "send": null }),
        )
        .await;
    assert!(prefs["overrides"].get(&d2).is_none());
    assert!(positions(&w, &carol, &d2).await.is_empty());
    // Not a participant, and not a DM.
    let eve = w.user();
    let (status, _) = w
        .put(
            &eve,
            &format!("/dms/{d1}/read-receipts"),
            json!({ "send": false }),
        )
        .await;
    assert!(!status.is_success());
    let (status, body) = w
        .put(
            &bob,
            &format!("/dms/{}/read-receipts", ulid()),
            json!({ "send": false }),
        )
        .await;
    assert_eq!((status, code(&body)), (StatusCode::NOT_FOUND, "NOT_FOUND"));
}

#[tokio::test]
async fn community_receipts_go_only_to_focusing_devices_and_are_coalesced() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    let general = World::general(&view);
    w.join(&alice, &id, &bob).await;
    w.join(&alice, &id, &carol).await;
    // Alice focuses the community; Carol is connected but focuses nothing.
    focus(&w, &alice, &id).await;
    w.handle
        .subscribe(&carol.fid, &carol.session)
        .await
        .unwrap();
    focus(&w, &bob, &id).await;
    w.events.clear();

    let (m1, m2, m3) = (ulid(), ulid(), ulid());
    read(&w, &bob, &general, &m1).await;
    let got = w.events.for_actor(&alice.fid, "read.update");
    assert_eq!(got.len(), 1, "the first goes out at once");
    assert_eq!(got[0].data["last_read_id"], m1);
    assert!(w.events.for_actor(&carol.fid, "read.update").is_empty());
    assert!(
        w.events.for_actor(&bob.fid, "read.update").is_empty(),
        "never to the reader"
    );
    // Two more within the window merge into one with the latest position.
    read(&w, &bob, &general, &m2).await;
    read(&w, &bob, &general, &m3).await;
    assert_eq!(w.events.for_actor(&alice.fid, "read.update").len(), 1);
    tokio::time::sleep(Duration::from_millis(2300)).await;
    let got = w.events.for_actor(&alice.fid, "read.update");
    assert_eq!(got.len(), 2, "one trailing event");
    assert_eq!(got[1].data["last_read_id"], m3);
    // Positions load with the channel for everybody who can view it (even unfocused).
    let items = positions(&w, &carol, &general).await;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["last_read_id"], m3);
    // Opting out stops it and retracts it for focusing devices.
    w.events.clear();
    w.put(&bob, "/me/read-receipts", json!({ "send": false }))
        .await;
    let got = w.events.for_actor(&alice.fid, "read.update");
    assert_eq!(got.len(), 1, "retractions are not delayed");
    assert!(got.last().unwrap().data["last_read_id"].is_null());
    assert!(positions(&w, &carol, &general).await.is_empty());
}

#[tokio::test]
async fn positions_are_paged_and_newest_first() {
    let w = world!();
    let alice = w.user();
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    let general = World::general(&view);
    let mut readers = Vec::new();
    for _ in 0..5 {
        let u = w.user();
        w.join(&alice, &id, &u).await;
        read(&w, &u, &general, &ulid()).await;
        tokio::time::sleep(Duration::from_millis(3)).await;
        readers.push(u.fid.clone());
    }
    let (_, page) = w
        .get(
            &alice,
            &format!("/channels/{general}/read-positions?limit=2"),
        )
        .await;
    assert_eq!(page["items"].as_array().unwrap().len(), 2);
    assert_eq!(page["items"][0]["fid"], readers[4]);
    let mut seen: Vec<String> = Vec::new();
    let mut next = page["next"].as_str().map(str::to_owned);
    seen.extend(
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["fid"].as_str().unwrap().to_owned()),
    );
    while let Some(cursor) = next {
        let (_, page) = w
            .get(
                &alice,
                &format!("/channels/{general}/read-positions?limit=2&after={cursor}"),
            )
            .await;
        seen.extend(
            page["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i["fid"].as_str().unwrap().to_owned()),
        );
        next = page["next"].as_str().map(str::to_owned);
    }
    readers.reverse();
    assert_eq!(seen, readers);
    // Over the cap is clamped, junk is refused.
    let (status, page) = w
        .get(
            &alice,
            &format!("/channels/{general}/read-positions?limit=100000"),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["items"].as_array().unwrap().len(), 5);
    let (status, _) = w
        .get(
            &alice,
            &format!("/channels/{general}/read-positions?after=junk"),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn nothing_is_published_or_returned_while_the_dm_is_a_request() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let cid = request(&w, &alice, &bob).await;
    // The creator marks things read: stored, but nothing goes to the recipient, and no positions
    // are returned.
    let m1 = ulid();
    read(&w, &alice, &cid, &m1).await;
    assert!(w.events.for_actor(&bob.fid, "read.update").is_empty());
    assert!(positions(&w, &alice, &cid).await.is_empty());
    // The recipient cannot read or list yet.
    let (status, _) = w
        .put(
            &bob,
            &format!("/channels/{cid}/read"),
            json!({ "message_id": ulid() }),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = w
        .get(&bob, &format!("/channels/{cid}/read-positions"))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // After accept, positions are shared in both directions.
    let (status, _) = w.post(&bob, &format!("/dms/{cid}/accept"), json!({})).await;
    assert_eq!(status, StatusCode::OK);
    let m2 = ulid();
    read(&w, &bob, &cid, &m2).await;
    let got = w.events.for_actor(&alice.fid, "read.update");
    assert_eq!(got.len(), 1, "published after accept");
    assert_eq!(got[0].data["last_read_id"], m2);
    let items = positions(&w, &alice, &cid).await;
    assert_eq!(items.iter().filter(|i| i["fid"] == bob.fid).count(), 1);
}
