// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! DM message requests (spec §3.3.1, §4.3.8, §5.6, §5.13): the recipient's devices join the DM
//! only on accept, the provider decides who skips the list, and the request key is published.

#![allow(
    clippy::too_many_lines,
    clippy::doc_markdown,
    clippy::assert_is_empty,
    clippy::items_after_statements
)]

mod chat_support;

use axum::http::StatusCode;
use chat_support::{User, World, code};
use harmony_e2ee::dm_request::{RequestKeyPair, RequestKeyStatement};
use harmony_server::chat::{b64u, ulid};
use serde_json::{Value, json};

fn now() -> u64 {
    harmony_server::chat::now_ms().unsigned_abs()
}

fn sealed() -> Value {
    json!({ "key_id": ulid(), "kem_output": b64u(&[1u8; 64]), "ciphertext": b64u(&[2u8; 200]) })
}

/// Posts a request item from `from` about `dm` to `to`, as the client of the sender does.
async fn post_item(w: &World, from: &User, to: &User, dm: &Value, kind: &str) -> StatusCode {
    let (status, body) = w
        .post(
            from,
            &format!("/inbox/{}", to.fid),
            json!({
                "kind": kind, "host": "example.org", "channel_id": dm["id"],
                "channel_type": dm["type"], "request": sealed(),
            }),
        )
        .await;
    if status == StatusCode::ACCEPTED {
        assert!(body.is_null() || body == json!({}), "{body}");
    }
    status
}

async fn inbox(w: &World, u: &User) -> Vec<Value> {
    let (_, inbox) = w.get(u, "/inbox").await;
    inbox["items"].as_array().unwrap().clone()
}

async fn new_dm(w: &World, from: &User, to: &User) -> Value {
    let (status, dm) = w
        .post(from, "/dms", json!({ "recipients": [to.fid] }))
        .await;
    assert!(
        status == StatusCode::CREATED || status == StatusCode::OK,
        "{dm}"
    );
    dm
}

#[tokio::test]
async fn the_recipient_joins_the_dm_only_on_accept() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    w.get(&bob, "/mls/welcomes").await; // bob's device becomes known
    w.patch(&alice, "/me/profile", json!({ "display_name": "Alice" }))
        .await;
    let dm = new_dm(&w, &alice, &bob).await;
    let cid = dm["id"].as_str().unwrap();
    assert_eq!(dm["pending_recipients"], json!([bob.fid]));
    assert_eq!(dm["request"], false);
    assert!(
        w.events.for_actor(&bob.fid, "dm.create").is_empty(),
        "no dm.create before accept"
    );

    // The host adds only alice's devices, not bob's.
    w.make_group(&alice).await;
    assert!(
        w.events.all().iter().all(|(_, e)| e.name != "mls.reconcile"
            || e.data["add"]
                .as_array()
                .is_none_or(|a| a.iter().all(|d| d["fid"] != bob.fid))),
        "no lease adds bob"
    );

    // Bob can see the request on the host, but not the conversation.
    let (_, list) = w.get(&bob, "/dms").await;
    assert_eq!(list["items"][0]["request"], true);
    assert_eq!(list["items"][0]["id"], dm["id"]);
    let (status, _) = w.get(&bob, &format!("/channels/{cid}/messages")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = w
        .put(
            &bob,
            &format!("/channels/{cid}/read"),
            json!({ "message_id": ulid() }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "no read state while a request"
    );
    let (status, _) = w
        .post(&bob, &format!("/channels/{cid}/typing"), json!({}))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "no typing while a request");
    // Alice sees it as waiting.
    let (_, mine) = w.get(&alice, "/dms").await;
    assert_eq!(mine["items"][0]["pending_recipients"], json!([bob.fid]));

    // Someone else cannot accept; bob can, twice.
    let carol = w.user();
    let (status, _) = w
        .post(&carol, &format!("/dms/{cid}/accept"), json!({}))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, accepted) = w.post(&bob, &format!("/dms/{cid}/accept"), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{accepted}");
    assert_eq!(accepted["request"], false);
    assert_eq!(accepted["pending_recipients"], json!([]));
    assert!(!w.events.for_actor(&bob.fid, "dm.create").is_empty());
    assert!(!w.events.for_actor(&alice.fid, "dm.update").is_empty());
    let (status, _) = w.post(&bob, &format!("/dms/{cid}/accept"), json!({})).await;
    assert_eq!(status, StatusCode::OK, "idempotent");
    let (status, _) = w.get(&bob, &format!("/channels/{cid}/messages")).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_pending_recipients_devices_are_leased_in_only_after_accept() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    w.get(&bob, "/mls/welcomes").await;
    let dm = new_dm(&w, &alice, &bob).await;
    let cid = dm["id"].as_str().unwrap();
    w.make_group(&alice).await;
    let adds_bob = |w: &World| {
        w.events.all().iter().any(|(_, e)| {
            e.name == "mls.reconcile"
                && e.data["add"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|d| d["fid"] == bob.fid))
        })
    };
    assert!(!adds_bob(&w), "bob is not in D(g) while pending");
    w.events.clear();
    let (status, _) = w.post(&bob, &format!("/dms/{cid}/accept"), json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        adds_bob(&w),
        "after accept the host leases a commit that adds bob"
    );
}

#[tokio::test]
async fn the_provider_decides_whether_an_item_is_a_request() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let dm = new_dm(&w, &alice, &bob).await;
    // Default (`nobody`): a request, whatever the sender calls it.
    assert_eq!(
        post_item(&w, &alice, &bob, &dm, "dm").await,
        StatusCode::ACCEPTED
    );
    let items = inbox(&w, &bob).await;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["kind"], "dm.request");
    assert_eq!(items[0]["from"], alice.fid);
    assert_eq!(items[0]["ignored"], false);
    assert_eq!(items[0]["channel_type"], "dm");
    assert!(items[0]["request"]["kem_output"].is_string());
    assert_eq!(items[0]["from_profile"]["display_name"], Value::Null);
    let evs = w.events.for_actor(&bob.fid, "inbox.item");
    assert_eq!(evs.last().unwrap().data["kind"], "dm.request");

    // `anyone`: plain items; the sealed payload is dropped.
    let (status, s) = w
        .put(&bob, "/me/dm-settings", json!({ "dm_from": "anyone" }))
        .await;
    assert_eq!(status, StatusCode::OK, "{s}");
    let carol = w.user();
    let dm2 = new_dm(&w, &carol, &bob).await;
    assert_eq!(
        post_item(&w, &carol, &bob, &dm2, "dm.request").await,
        StatusCode::ACCEPTED
    );
    let items = inbox(&w, &bob).await;
    let direct = items.iter().find(|i| i["from"] == carol.fid).unwrap();
    assert_eq!(direct["kind"], "dm");
    assert!(direct["request"].is_null());

    // A block drops the item without a trace.
    w.put(&bob, &format!("/me/blocks/{}", carol.fid), json!({}))
        .await;
    let n = inbox(&w, &bob).await.len();
    assert_eq!(
        post_item(&w, &carol, &bob, &dm2, "dm.request").await,
        StatusCode::ACCEPTED
    );
    assert_eq!(inbox(&w, &bob).await.len(), n);

    // Reserved and unknown values are refused.
    for bad in ["friends", "everybody"] {
        let (status, body) = w
            .put(&bob, "/me/dm-settings", json!({ "dm_from": bad }))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    let (_, s) = w.get(&bob, "/me/dm-settings").await;
    assert_eq!(s["dm_from"], "anyone");
}

#[tokio::test]
async fn sharing_a_community_skips_the_request_when_the_toggle_allows_it() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let cid = view["community"]["id"].as_str().unwrap().to_owned();
    w.join(&alice, &cid, &bob).await;
    let dm = new_dm(&w, &alice, &bob).await;
    async fn kind(w: &World, bob: &User) -> Option<String> {
        inbox(w, bob)
            .await
            .last()
            .map(|i| i["kind"].as_str().unwrap().to_owned())
    }
    // Default policy `nobody` and no toggle: shared membership does not count.
    post_item(&w, &alice, &bob, &dm, "dm").await;
    assert_eq!(kind(&w, &bob).await.as_deref(), Some("dm.request"));
    // Toggle on for that community: members skip.
    let (status, s) = w
        .put(
            &bob,
            &format!("/me/dm-settings/communities/{cid}"),
            json!({ "allow": true }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{s}");
    assert_eq!(s["communities"][&cid], true);
    post_item(&w, &alice, &bob, &dm, "dm.request").await;
    assert_eq!(kind(&w, &bob).await.as_deref(), Some("dm"));
    // `community`: on by default, and an explicit off wins.
    w.put(
        &bob,
        &format!("/me/dm-settings/communities/{cid}"),
        json!({ "allow": null }),
    )
    .await;
    w.put(&bob, "/me/dm-settings", json!({ "dm_from": "community" }))
        .await;
    post_item(&w, &alice, &bob, &dm, "dm.request").await;
    assert_eq!(kind(&w, &bob).await.as_deref(), Some("dm"));
    w.put(
        &bob,
        &format!("/me/dm-settings/communities/{cid}"),
        json!({ "allow": false }),
    )
    .await;
    // An empty inbox: the first request still waits, and another one would take its place.
    sqlx::query("DELETE FROM chat_inbox WHERE fid = $1")
        .bind(&bob.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    post_item(&w, &alice, &bob, &dm, "dm").await;
    assert_eq!(kind(&w, &bob).await.as_deref(), Some("dm.request"));
    // Someone who shares no community still sends a request.
    let carol = w.user();
    let dm3 = new_dm(&w, &carol, &bob).await;
    w.put(
        &bob,
        &format!("/me/dm-settings/communities/{cid}"),
        json!({ "allow": true }),
    )
    .await;
    post_item(&w, &carol, &bob, &dm3, "dm").await;
    assert_eq!(kind(&w, &bob).await.as_deref(), Some("dm.request"));
    // Unknown communities are refused, and so is a toggle for a community the actor is not in.
    let (status, _) = w
        .put(
            &bob,
            "/me/dm-settings/communities/nope",
            json!({ "allow": true }),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn consent_makes_later_items_direct() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let dm = new_dm(&w, &alice, &bob).await;
    post_item(&w, &alice, &bob, &dm, "dm.request").await;
    let item = inbox(&w, &bob).await.remove(0);
    let iid = item["id"].as_str().unwrap();
    // Not yours.
    let (status, _) = w
        .post(&alice, &format!("/inbox/{iid}/accept"), json!({}))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = w
        .post(&bob, &format!("/inbox/{iid}/accept"), json!({}))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(inbox(&w, &bob).await.is_empty(), "the item is gone");
    // A new group DM from alice is direct now.
    let carol = w.user();
    let (_, group) = w
        .post(
            &alice,
            "/dms",
            json!({ "recipients": [bob.fid, carol.fid] }),
        )
        .await;
    post_item(&w, &alice, &bob, &group, "dm.request").await;
    assert_eq!(inbox(&w, &bob).await[0]["kind"], "dm");
    // But carol, who has not agreed to anything, still gets a request.
    post_item(&w, &alice, &carol, &group, "dm").await;
    assert_eq!(inbox(&w, &carol).await[0]["kind"], "dm.request");

    // Writing first is consent for answers: dave starts a DM with erin, erin's reply is direct.
    let (dave, erin) = (w.user(), w.user());
    new_dm(&w, &dave, &erin).await;
    let reply = new_dm(&w, &erin, &dave).await;
    assert_eq!(reply["request"], false);
}

#[tokio::test]
async fn a_personal_invite_the_recipient_made_is_consent() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let (_, inv) = w.post(&alice, "/me/invites", json!({})).await;
    let code = inv["code"].as_str().unwrap();
    let (status, _) = w
        .post(&bob, &format!("/invites/{code}/accept"), json!({}))
        .await;
    assert_eq!(status, StatusCode::OK);
    let dm = new_dm(&w, &bob, &alice).await;
    post_item(&w, &bob, &alice, &dm, "dm.request").await;
    assert_eq!(inbox(&w, &alice).await[0]["kind"], "dm");
    // An invite alice made does not make her free to message bob.
    let dm2 = new_dm(&w, &alice, &bob).await;
    assert_eq!(dm2["id"], dm["id"], "same pair, same DM");
    let carol = w.user();
    let dm3 = new_dm(&w, &alice, &carol).await;
    post_item(&w, &alice, &carol, &dm3, "dm").await;
    assert_eq!(inbox(&w, &carol).await[0]["kind"], "dm.request");
}

#[tokio::test]
async fn ignore_keeps_the_request_and_report_stores_it() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let dm = new_dm(&w, &alice, &bob).await;
    post_item(&w, &alice, &bob, &dm, "dm").await;
    let iid = inbox(&w, &bob).await[0]["id"].as_str().unwrap().to_owned();
    let (status, _) = w
        .patch(&bob, &format!("/inbox/{iid}"), json!({ "ignored": true }))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(inbox(&w, &bob).await[0]["ignored"], true);
    let (status, _) = w
        .patch(
            &alice,
            &format!("/inbox/{iid}"),
            json!({ "ignored": false }),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Alice learns nothing: her view of the DM does not change.
    let (_, mine) = w.get(&alice, "/dms").await;
    assert_eq!(mine["items"][0]["pending_recipients"], json!([bob.fid]));

    let (status, _) = w
        .post(
            &bob,
            &format!("/inbox/{iid}/report"),
            json!({ "note": "spam" }),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat_dm_request_reports WHERE reporter = $1 AND from_fid = $2",
    )
    .bind(&bob.fid)
    .bind(&alice.fid)
    .fetch_one(&w.pool)
    .await
    .unwrap();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn requests_are_rate_limited_per_sender_and_per_server() {
    let w = world!(|c| {
        c.dm_request_per_sender_hour = 3;
        c.dm_request_per_server_hour = 4;
        c.dm_requests_pending_max = 100;
    });
    let alice = w.user();
    let mut last = StatusCode::ACCEPTED;
    for i in 0..4 {
        let bob = w.user();
        let dm = new_dm(&w, &alice, &bob).await;
        last = post_item(&w, &alice, &bob, &dm, "dm.request").await;
        if i < 3 {
            assert_eq!(last, StatusCode::ACCEPTED);
        }
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS, "per sender");

    // Other servers: each sender is fine, but together they hit the server limit.
    let target: Vec<User> = (0..6).map(|_| w.user()).collect();
    let mut statuses = Vec::new();
    for (i, bob) in target.iter().enumerate() {
        let remote = w.user_on("far.example");
        let dm = json!({ "id": ulid(), "type": "dm" });
        let (status, _) = w
            .post(
                &remote,
                &format!("/inbox/{}", bob.fid),
                json!({ "kind": "dm.request", "host": "far.example", "channel_id": dm["id"],
                        "channel_type": "dm", "request": sealed() }),
            )
            .await;
        statuses.push((i, status));
    }
    let limited = statuses
        .iter()
        .filter(|(_, s)| *s == StatusCode::TOO_MANY_REQUESTS)
        .count();
    assert_eq!(limited, 2, "{statuses:?}");
}

#[tokio::test]
async fn too_many_pending_requests_are_dropped_quietly() {
    let w = world!(|c| c.dm_requests_pending_max = 2);
    let bob = w.user();
    for _ in 0..3 {
        let alice = w.user();
        let dm = new_dm(&w, &alice, &bob).await;
        assert_eq!(
            post_item(&w, &alice, &bob, &dm, "dm.request").await,
            StatusCode::ACCEPTED
        );
    }
    assert_eq!(inbox(&w, &bob).await.len(), 2);
}

/// Items that skip the request are capped too: for each recipient, and for each sender of one.
#[tokio::test]
async fn pending_direct_items_are_capped() {
    let w = world!(|c| {
        c.dm_requests_pending_max = 4;
        c.dm_request_per_sender_hour = 3;
        c.dm_request_per_server_hour = 100;
    });
    let bob = w.user();
    w.put(&bob, "/me/dm-settings", json!({ "dm_from": "anyone" }))
        .await;
    // Carol has three items waiting from an earlier hour.
    let carol = w.user();
    let alice = w.user();
    for (from, n) in [(&carol, 3), (&alice, 1)] {
        for _ in 0..n {
            sqlx::query(
                "INSERT INTO chat_inbox (id, fid, from_fid, kind, host, channel_id, created_at, channel_type) \
                 VALUES ($1, $2, $3, 'dm', 'far.example', $1, 0, 'dm')",
            )
            .bind(ulid())
            .bind(&bob.fid)
            .bind(&from.fid)
            .execute(&w.pool)
            .await
            .unwrap();
        }
    }
    let dave = w.user();
    // What is too much is dropped quietly, as a request is.
    for (sender, waiting) in [(&carol, 4), (&dave, 4), (&alice, 5)] {
        if sender.fid == alice.fid {
            // Bob knows Alice: strangers cannot fill his inbox for her.
            sqlx::query(
                "INSERT INTO chat_dm_consent (fid, peer, source, created_at) VALUES ($1, $2, 'accept', 0)",
            )
            .bind(&bob.fid)
            .bind(&alice.fid)
            .execute(&w.pool)
            .await
            .unwrap();
        }
        let dm = new_dm(&w, sender, &bob).await;
        let (status, body) = w
            .post(
                sender,
                &format!("/inbox/{}", bob.fid),
                json!({ "kind": "dm", "host": "example.org", "channel_id": dm["id"] }),
            )
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        assert_eq!(inbox(&w, &bob).await.len(), waiting);
    }
}

/// Requests of strangers do not take the place of direct items.
#[tokio::test]
async fn an_inbox_full_of_requests_still_takes_a_direct_item() {
    let w = world!(|c| c.dm_requests_pending_max = 2);
    let (bob, alice) = (w.user(), w.user());
    for _ in 0..2 {
        sqlx::query(
            "INSERT INTO chat_inbox (id, fid, from_fid, kind, host, channel_id, created_at, channel_type) \
             VALUES ($1, $2, 'x@far.example', 'dm.request', 'far.example', $1, 0, 'dm')",
        )
        .bind(ulid())
        .bind(&bob.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    }
    w.put(&bob, "/me/dm-settings", json!({ "dm_from": "anyone" }))
        .await;
    let dm = new_dm(&w, &alice, &bob).await;
    let (status, body) = w
        .post(
            &alice,
            &format!("/inbox/{}", bob.fid),
            json!({ "kind": "dm", "host": "example.org", "channel_id": dm["id"] }),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(inbox(&w, &bob).await.len(), 3);
}

/// The host is shown to the recipient, so it is an address and not any text.
#[tokio::test]
async fn the_host_of_an_item_is_a_domain_with_an_optional_port() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let post = |host: String| {
        let (w, alice, bob) = (&w, &alice, &bob);
        async move {
            w.post(
                alice,
                &format!("/inbox/{}", bob.fid),
                json!({ "kind": "dm.request", "host": host, "channel_id": ulid() }),
            )
            .await
        }
    };
    let long = format!("{}test", "abcdefg.".repeat(32));
    for bad in [
        "far.example, call 123",
        "a b.test",
        "http://far.example",
        "far.example:x",
        &long,
    ] {
        let (status, body) = post(bad.to_owned()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
    for good in [
        "far.example",
        "far.example:8443",
        "127.0.0.1:8080",
        "Far.Example",
    ] {
        let (status, body) = post(good.to_owned()).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{good}: {body}");
    }
}

#[tokio::test]
async fn an_item_for_a_local_dm_must_name_a_real_conversation() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let dm = new_dm(&w, &alice, &bob).await;
    // Carol claims alice's DM with bob is for her.
    assert_eq!(
        post_item(&w, &carol, &bob, &dm, "dm.request").await,
        StatusCode::NOT_FOUND
    );
    let (status, body) = w
        .post(
            &alice,
            &format!("/inbox/{}", bob.fid),
            json!({ "kind": "dm.request", "host": "example.org", "channel_id": ulid(), "channel_type": "dm" }),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    // An oversized sealed request is refused.
    let big = json!({ "key_id": ulid(), "kem_output": b64u(&[1u8; 64]), "ciphertext": b64u(&vec![2u8; 20_000]) });
    let (status, body) = w
        .post(
            &alice,
            &format!("/inbox/{}", bob.fid),
            json!({ "kind": "dm.request", "host": "example.org", "channel_id": dm["id"], "channel_type": "dm", "request": big }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn the_creator_may_send_one_message_while_the_dm_is_a_request() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let dm = new_dm(&w, &alice, &bob).await;
    let cid = dm["id"].as_str().unwrap();
    let gid = w.make_group(&alice).await;
    w.join_roster(&gid, &alice, 0).await;
    let first = w.envelope(&alice, cid, &gid, 0);
    let (status, body) = w.send_envelope(&alice, cid, &first).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let second = w.envelope(&alice, cid, &gid, 0);
    let (status, body) = w.send_envelope(&alice, cid, &second).await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::CONFLICT, "DM_REQUEST_PENDING")
    );
    // After accept there is no limit.
    let (status, _) = w.post(&bob, &format!("/dms/{cid}/accept"), json!({})).await;
    assert_eq!(status, StatusCode::OK);
    let third = w.envelope(&alice, cid, &gid, 0);
    let (status, body) = w.send_envelope(&alice, cid, &third).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn adding_to_a_group_dm_is_a_request_for_the_new_participant() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let (_, group) = w
        .post(
            &alice,
            "/dms",
            json!({ "recipients": [bob.fid, carol.fid] }),
        )
        .await;
    let gid = group["id"].as_str().unwrap();
    let mut both = vec![bob.fid.clone(), carol.fid.clone()];
    both.sort();
    assert_eq!(group["pending_recipients"], json!(both));
    // Bob accepts and adds dave: dave is pending.
    w.post(&bob, &format!("/dms/{gid}/accept"), json!({})).await;
    let dave = w.user();
    let (status, body) = w
        .put(
            &bob,
            &format!("/dms/{gid}/recipients/{}", dave.fid),
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["pending_recipients"]
            .as_array()
            .unwrap()
            .contains(&json!(dave.fid))
    );
    assert!(w.events.for_actor(&dave.fid, "dm.create").is_empty());
    // A pending participant cannot add people, or change the group.
    let erin = w.user();
    let (status, _) = w
        .put(
            &carol,
            &format!("/dms/{gid}/recipients/{}", erin.fid),
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = w
        .post(&dave, &format!("/dms/{gid}/accept"), json!({}))
        .await;
    assert_eq!(status, StatusCode::OK);
    // The owner can remove someone who never answered.
    let (status, _) = w
        .delete(&alice, &format!("/dms/{gid}/recipients/{}", carol.fid))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn the_request_key_is_published_with_a_statement_of_an_approved_device() {
    let w = world!();
    let bob = w.user();
    let pair = RequestKeyPair::generate(&ulid()).unwrap();
    let statement =
        RequestKeyStatement::sign(&bob.key, &bob.fid, &bob.session, &bob.serial, &pair, now())
            .unwrap();
    let (status, _) = w
        .call(
            None,
            "GET",
            &format!("/actors/{}/request-key", bob.fid),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "none yet");
    let (status, body) = w
        .put(&bob, "/me/request-key", json!({ "statement": statement }))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, got) = w
        .call(
            None,
            "GET",
            &format!("/actors/{}/request-key", bob.fid),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(got["statement"]["key_id"], pair.key_id);
    assert_eq!(got["statement"]["public"], statement.public.to_string());

    // Signed by the wrong key, for another actor, or by another session: refused.
    let eve = w.user();
    let forged = RequestKeyStatement::sign(
        &eve.key,
        &bob.fid,
        &bob.session,
        &bob.serial,
        &pair,
        now() + 5,
    )
    .unwrap();
    let (status, body) = w
        .put(&bob, "/me/request-key", json!({ "statement": forged }))
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::BAD_REQUEST, "SIGNATURE_INVALID"),
        "{body}"
    );
    let other = RequestKeyStatement::sign(
        &eve.key,
        &eve.fid,
        &eve.session,
        &eve.serial,
        &pair,
        now() + 5,
    )
    .unwrap();
    let (status, _) = w
        .put(&bob, "/me/request-key", json!({ "statement": other }))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let phone = w.device_of(&bob);
    let wrong_session = RequestKeyStatement::sign(
        &phone.key,
        &bob.fid,
        &bob.session,
        &bob.serial,
        &pair,
        now() + 5,
    )
    .unwrap();
    let (status, _) = w
        .put(
            &phone,
            "/me/request-key",
            json!({ "statement": wrong_session }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A newer statement of the same key replaces it; an older one does not.
    let refreshed = RequestKeyStatement::sign(
        &bob.key,
        &bob.fid,
        &bob.session,
        &bob.serial,
        &pair,
        now() + 1000,
    )
    .unwrap();
    let (status, _) = w
        .put(&bob, "/me/request-key", json!({ "statement": refreshed }))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let older =
        RequestKeyStatement::sign(&bob.key, &bob.fid, &bob.session, &bob.serial, &pair, now())
            .unwrap();
    let (status, body) = w
        .put(&bob, "/me/request-key", json!({ "statement": older }))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // Another key while one is published: the first one stays (another device was first).
    let next = RequestKeyPair::generate(&ulid()).unwrap();
    let competing = RequestKeyStatement::sign(
        &bob.key,
        &bob.fid,
        &bob.session,
        &bob.serial,
        &next,
        now() + 2000,
    )
    .unwrap();
    let (status, body) = w
        .put(&bob, "/me/request-key", json!({ "statement": competing }))
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::CONFLICT, "ALREADY_EXISTS"),
        "{body}"
    );
    let (_, got) = w
        .call(
            None,
            "GET",
            &format!("/actors/{}/request-key", bob.fid),
            None,
        )
        .await;
    assert_eq!(got["statement"]["key_id"], pair.key_id);
}

#[tokio::test]
async fn removing_a_device_unpublishes_the_request_key_and_the_first_new_one_wins() {
    let w = world!();
    let bob = w.user();
    let phone = w.device_of(&bob);
    w.get(&phone, "/mls/key-packages/count").await;
    let statement = |u: &User, pair: &RequestKeyPair| {
        json!({ "statement":
            RequestKeyStatement::sign(&u.key, &u.fid, &u.session, &u.serial, pair, now()).unwrap() })
    };
    let first = RequestKeyPair::generate(&ulid()).unwrap();
    let (status, _) = w
        .put(&bob, "/me/request-key", statement(&bob, &first))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let laptop = w.device_of(&bob);
    w.get(&laptop, "/mls/key-packages/count").await;

    // The phone is retired: the key it holds is no longer served.
    let (status, _) = w
        .post(
            &bob,
            &format!("/me/devices/{}/retire", phone.session),
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let path = format!("/actors/{}/request-key", bob.fid);
    let (status, _) = w.call(None, "GET", &path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "unpublished");

    // Two remaining devices race to rotate: the first one's key is the actor's.
    let (a, b) = (
        RequestKeyPair::generate(&ulid()).unwrap(),
        RequestKeyPair::generate(&ulid()).unwrap(),
    );
    let (status, _) = w
        .put(&laptop, "/me/request-key", statement(&laptop, &b))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = w.put(&bob, "/me/request-key", statement(&bob, &a)).await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::CONFLICT, "ALREADY_EXISTS"),
        "{body}"
    );
    let (_, got) = w.call(None, "GET", &path, None).await;
    assert_eq!(got["statement"]["key_id"], b.key_id);
}

/// A device that lacks the private half, or finds a statement that does not verify, puts a new
/// key in place of the one it saw, and of no other.
#[tokio::test]
async fn a_request_key_takes_the_place_of_the_one_it_names() {
    let w = world!();
    let bob = w.user();
    w.get(&bob, "/mls/key-packages/count").await;
    let path = format!("/actors/{}/request-key", bob.fid);
    let put = async |pair: &RequestKeyPair, replaces: Option<&str>| {
        let st =
            RequestKeyStatement::sign(&bob.key, &bob.fid, &bob.session, &bob.serial, pair, now())
                .unwrap();
        let mut body = json!({ "statement": st });
        if let Some(id) = replaces {
            body["replaces"] = json!(id);
        }
        let (status, body) = w.put(&bob, "/me/request-key", body).await;
        (status, body["code"].as_str().unwrap_or_default().to_owned())
    };
    let published = async || {
        let (_, got) = w.call(None, "GET", &path, None).await;
        got["statement"]["key_id"].as_str().unwrap().to_owned()
    };
    let keys: Vec<_> = (0..3)
        .map(|_| RequestKeyPair::generate(&ulid()).unwrap())
        .collect();
    let refused = (StatusCode::CONFLICT, "ALREADY_EXISTS".to_owned());
    assert_eq!(put(&keys[0], None).await.0, StatusCode::NO_CONTENT);
    assert_eq!(put(&keys[1], Some(&keys[2].key_id)).await, refused);
    assert_eq!(
        put(&keys[1], Some(&keys[0].key_id)).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(published().await, keys[1].key_id);
    // Another device saw the first one too: it is too late.
    assert_eq!(put(&keys[2], Some(&keys[0].key_id)).await, refused);
    assert_eq!(put(&keys[2], None).await, refused);
    assert_eq!(published().await, keys[1].key_id);
}

#[tokio::test]
async fn existing_dms_count_as_accepted() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let dm = new_dm(&w, &alice, &bob).await;
    // A row written before v0.2 has no `accepted` value: the column defaults to accepted.
    sqlx::query("DELETE FROM chat_dm_recipients WHERE channel_id = $1 AND fid = $2")
        .bind(dm["id"].as_str().unwrap())
        .bind(&bob.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO chat_dm_recipients (channel_id, fid) VALUES ($1, $2)")
        .bind(dm["id"].as_str().unwrap())
        .bind(&bob.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    let (_, list) = w.get(&bob, "/dms").await;
    assert_eq!(list["items"][0]["request"], false);
    assert_eq!(list["items"][0]["pending_recipients"], json!([]));
}

#[tokio::test]
async fn the_last_one_to_leave_a_group_takes_its_files_along() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let (_, group) = w
        .post(
            &alice,
            "/dms",
            json!({ "recipients": [bob.fid, carol.fid] }),
        )
        .await;
    let gid = group["id"].as_str().unwrap();
    let file = ulid();
    sqlx::query(
        "INSERT INTO chat_attachments (id, channel_id, uploader, size, sha256, uploaded, created_at) \
         VALUES ($1, $2, $3, 1, 'x', true, 0)",
    )
    .bind(&file)
    .bind(gid)
    .bind(&alice.fid)
    .execute(&w.pool)
    .await
    .unwrap();
    let path = w.dir.path().join("attachments").join(&file);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "x").unwrap();
    for u in [&bob, &carol] {
        w.post(u, &format!("/dms/{gid}/accept"), json!({})).await;
    }
    for u in [&bob, &carol, &alice] {
        let (s, body) = w
            .delete(u, &format!("/dms/{gid}/recipients/{}", u.fid))
            .await;
        assert!(s.is_success(), "{body}");
    }
    assert!(!path.exists());
}

/// R7: an item whose host is no address can never be followed and no client shows it: it goes,
/// so that it does not count against the limit.
#[tokio::test]
async fn an_item_with_a_host_that_is_no_address_is_deleted() {
    let w = world!();
    let bob = w.user();
    sqlx::query(
        "INSERT INTO chat_inbox (id, fid, from_fid, kind, host, channel_id, created_at, channel_type) \
         VALUES ($1, $2, 'x@far.example', 'dm', 'far.example, call 1', $1, 0, 'dm')",
    )
    .bind(ulid())
    .bind(&bob.fid)
    .execute(&w.pool)
    .await
    .unwrap();
    assert!(inbox(&w, &bob).await.is_empty());
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM chat_inbox WHERE fid = $1")
        .bind(&bob.fid)
        .fetch_one(&w.pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

/// One request from `from`, whose server is `from`'s own.
async fn remote_request(w: &World, from: &User, to: &User) -> StatusCode {
    let host = from.fid.rsplit_once('@').unwrap().1;
    let (status, _) = w
        .post(
            from,
            &format!("/inbox/{}", to.fid),
            json!({ "kind": "dm.request", "host": host, "channel_id": ulid(),
                    "channel_type": "dm", "request": sealed() }),
        )
        .await;
    status
}

#[tokio::test]
async fn the_hourly_limit_of_a_server_covers_all_its_ports() {
    let w = world!(|c| c.dm_request_per_server_hour = 2);
    let domain = format!("p{}.example", w.user().session);
    let mut statuses = Vec::new();
    for port in ["", ":1", ":2"] {
        let from = w.user_on(&format!("{domain}{port}"));
        statuses.push(remote_request(&w, &from, &w.user()).await);
    }
    assert_eq!(
        statuses,
        [
            StatusCode::ACCEPTED,
            StatusCode::ACCEPTED,
            StatusCode::TOO_MANY_REQUESTS
        ]
    );
}

/// Every waiting item of `u`: the listing is in pages.
async fn waiting(w: &World, u: &User) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM chat_inbox WHERE fid = $1")
        .bind(&u.fid)
        .fetch_one(&w.pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn one_server_holds_only_a_part_of_the_waiting_requests() {
    let w = world!();
    let domain = format!("p{}.example", w.user().session);
    let bob = w.user();
    for n in 0..52 {
        let port = if n % 2 == 0 { "" } else { ":8443" };
        let from = w.user_on(&format!("{domain}{port}"));
        assert_eq!(remote_request(&w, &from, &bob).await, StatusCode::ACCEPTED);
    }
    assert_eq!(waiting(&w, &bob).await, 50);
    // Others still get through.
    let elsewhere = w.user_on(&format!("other-{domain}"));
    remote_request(&w, &elsewhere, &bob).await;
    assert_eq!(waiting(&w, &bob).await, 51);
    let neighbour = w.user();
    let dm = new_dm(&w, &neighbour, &bob).await;
    post_item(&w, &neighbour, &bob, &dm, "dm.request").await;
    assert_eq!(waiting(&w, &bob).await, 52);
}

#[tokio::test]
async fn requests_of_strangers_expire_after_thirty_days() {
    let w = world_exclusive!();
    let bob = w.user();
    let (old, new) = (w.user(), w.user());
    for from in [&old, &new] {
        let dm = new_dm(&w, from, &bob).await;
        post_item(&w, from, &bob, &dm, "dm.request").await;
    }
    sqlx::query("UPDATE chat_inbox SET created_at = created_at - $1 WHERE from_fid = $2")
        .bind(31 * 24 * 3_600_000_i64)
        .bind(&old.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    w.handle.sweep().await.unwrap();
    let left = inbox(&w, &bob).await;
    assert_eq!(left.len(), 1, "{left:?}");
}

#[tokio::test]
async fn known_senders_do_not_use_a_servers_places() {
    let w = world!();
    let domain = format!("p{}.example", w.user().session);
    let bob = w.user();
    let friend = w.user_on(&domain);
    remote_request(&w, &friend, &bob).await;
    for _ in 0..49 {
        remote_request(&w, &w.user_on(&domain), &bob).await;
    }
    // Ignored ones are still held.
    sqlx::query("UPDATE chat_inbox SET ignored = true WHERE fid = $1")
        .bind(&bob.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    remote_request(&w, &w.user_on(&domain), &bob).await;
    assert_eq!(waiting(&w, &bob).await, 50);
    sqlx::query(
        "INSERT INTO chat_dm_consent (fid, peer, source, created_at) VALUES ($1, $2, 'test', 0)",
    )
    .bind(&bob.fid)
    .bind(&friend.fid)
    .execute(&w.pool)
    .await
    .unwrap();
    remote_request(&w, &w.user_on(&domain), &bob).await;
    assert_eq!(waiting(&w, &bob).await, 51);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_that_arrive_together_do_not_pass_the_cap() {
    let w = world!(|c| c.dm_requests_pending_max = 3);
    let bob = w.user();
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..24 {
        let from = w.user_on("crowd.example");
        let app = w.app.clone();
        let request = axum::http::Request::post(format!(
            "{}/inbox/{}",
            harmony_server::chat::BASE_PATH,
            bob.fid
        ))
        .header("authorization", format!("Bearer {}", from.token))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            json!({ "kind": "dm.request", "host": "crowd.example", "channel_id": ulid(),
                    "channel_type": "dm", "request": sealed() })
            .to_string(),
        ))
        .unwrap();
        tasks.spawn(async move { tower::ServiceExt::oneshot(app, request).await.unwrap() });
    }
    for answer in tasks.join_all().await {
        assert_eq!(answer.status(), StatusCode::ACCEPTED);
    }
    assert_eq!(waiting(&w, &bob).await, 3);
}

/// One request per conversation: what the sender posts again while it waits takes the place of
/// the request, which stays ignored if it was.
#[tokio::test]
async fn a_second_item_for_the_same_dm_takes_the_place_of_the_request() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let dm = new_dm(&w, &alice, &bob).await;
    post_item(&w, &alice, &bob, &dm, "dm").await;
    let first = inbox(&w, &bob).await.remove(0);
    let iid = first["id"].as_str().unwrap().to_owned();
    w.patch(&bob, &format!("/inbox/{iid}"), json!({ "ignored": true }))
        .await;

    let mut newer = sealed();
    newer["ciphertext"] = json!("bmV3ZXI");
    let again = |host: &str, request: Option<&Value>| {
        let mut body = json!({
            "kind": "dm", "host": host, "channel_id": dm["id"], "channel_type": dm["type"],
        });
        if let Some(request) = request {
            body["request"] = request.clone();
        }
        body
    };
    let to_bob = format!("/inbox/{}", bob.fid);
    let (status, _) = w
        .post(&alice, &to_bob, again("example.org", Some(&newer)))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let items = inbox(&w, &bob).await;
    assert_eq!(items.len(), 1, "{items:?}");
    assert_eq!(items[0]["id"], first["id"]);
    assert_eq!(items[0]["created_at"], first["created_at"]);
    assert_eq!(items[0]["ignored"], true);
    assert_eq!(items[0]["request"], newer);
    let told = w.events.for_actor(&bob.fid, "inbox.item");
    let told = &told.last().unwrap().data;
    assert_eq!(told["id"], first["id"]);
    assert_eq!(told["ignored"], true);

    // Without a new text the old one stays.
    w.post(&alice, &to_bob, again("example.org", None)).await;
    let items = inbox(&w, &bob).await;
    assert_eq!(items.len(), 1, "{items:?}");
    assert_eq!(items[0]["request"], newer);

    // The server the recipient was shown never changes: another host has its own item.
    w.post(&alice, &to_bob, again("chat.example.org", Some(&sealed())))
        .await;
    let items = inbox(&w, &bob).await;
    assert_eq!(items.len(), 2, "{items:?}");
    assert_eq!(items[0]["host"], "example.org");
    assert_eq!(items[0]["request"], newer);
    assert_eq!(items[1]["host"], "chat.example.org");
    w.post(&bob, &format!("/inbox/{iid}/accept"), json!({}))
        .await;
    assert!(inbox(&w, &bob).await.is_empty(), "both are answered");

    // Another conversation has its own item, and so has another sender.
    let (bob, carol) = (w.user(), w.user());
    let other = new_dm(&w, &alice, &bob).await;
    post_item(&w, &alice, &bob, &other, "dm").await;
    let group = w
        .post(
            &alice,
            "/dms",
            json!({ "recipients": [bob.fid, carol.fid] }),
        )
        .await
        .1;
    post_item(&w, &alice, &bob, &group, "dm").await;
    assert_eq!(inbox(&w, &bob).await.len(), 2);
    post_item(&w, &carol, &bob, &group, "dm").await;
    assert_eq!(inbox(&w, &bob).await.len(), 3);
}

/// Items that are there twice from before are answered together.
#[tokio::test]
async fn accepting_or_ignoring_takes_the_other_items_for_the_dm_along() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let dm = new_dm(&w, &alice, &bob).await;
    post_item(&w, &alice, &bob, &dm, "dm").await;
    let iid = inbox(&w, &bob).await[0]["id"].as_str().unwrap().to_owned();
    sqlx::query(
        "INSERT INTO chat_inbox (id, fid, from_fid, kind, host, channel_id, created_at, channel_type) \
         SELECT $1, fid, from_fid, kind, host, channel_id, created_at, channel_type \
         FROM chat_inbox WHERE id = $2",
    )
    .bind(ulid())
    .bind(&iid)
    .execute(&w.pool)
    .await
    .unwrap();
    w.patch(&bob, &format!("/inbox/{iid}"), json!({ "ignored": true }))
        .await;
    let items = inbox(&w, &bob).await;
    assert!(items.iter().all(|i| i["ignored"] == true), "{items:?}");
    let (status, _) = w
        .post(&bob, &format!("/inbox/{iid}/accept"), json!({}))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(inbox(&w, &bob).await.is_empty());
}

/// The `group_needed` leases of a DM that somebody can still use.
async fn pending_leases(w: &World, dm: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM chat_leases WHERE kind = 'group_needed' AND channel_id = $1 \
         AND NOT used AND expires_at > $2",
    )
    .bind(dm)
    .bind(i64::try_from(now()).unwrap())
    .fetch_one(&w.pool)
    .await
    .unwrap()
}

/// The newest lease for a DM's group that this device was sent.
fn dm_lease(w: &World, u: &User) -> Option<String> {
    w.events
        .all()
        .into_iter()
        .rev()
        .find_map(|(target, event)| match target {
            harmony_server::chat::Target::Session(f, s)
                if f == u.fid
                    && s == u.session
                    && event.name == "mls.group_needed"
                    && event.data["kind"] == "dm" =>
            {
                event.data["lease_id"].as_str().map(str::to_owned)
            }
            _ => None,
        })
}

async fn let_expire(w: &World, dm: &str) {
    sqlx::query("UPDATE chat_leases SET expires_at = 1 WHERE channel_id = $1")
        .bind(dm)
        .execute(&w.pool)
        .await
        .unwrap();
}

async fn connect(w: &World, u: &User) {
    w.handle.subscribe(&u.fid, &u.session).await.unwrap();
}

#[tokio::test]
async fn a_dm_without_a_group_is_asked_for_again_when_a_participant_connects() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    w.get(&bob, "/mls/welcomes").await;
    let dm = new_dm(&w, &alice, &bob).await;
    let id = dm["id"].as_str().unwrap();
    let first = dm_lease(&w, &alice).unwrap();
    connect(&w, &alice).await;
    assert_eq!(pending_leases(&w, id).await, 1, "never two");
    let_expire(&w, id).await;
    // Who has not accepted is not asked.
    connect(&w, &bob).await;
    assert_eq!(dm_lease(&w, &bob), None);
    assert_eq!(pending_leases(&w, id).await, 0);
    connect(&w, &alice).await;
    assert_ne!(dm_lease(&w, &alice).unwrap(), first);
    connect(&w, &alice).await;
    assert_eq!(pending_leases(&w, id).await, 1, "never two");
    w.make_group(&alice).await;
    let last = dm_lease(&w, &alice);
    connect(&w, &alice).await;
    assert_eq!(dm_lease(&w, &alice), last, "it has its group");
}

#[tokio::test]
async fn accepting_a_dm_without_a_group_asks_the_creator_and_then_adds_the_accepter() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    w.get(&bob, "/mls/welcomes").await;
    let dm = new_dm(&w, &alice, &bob).await;
    let id = dm["id"].as_str().unwrap();
    let first = dm_lease(&w, &alice).unwrap();
    let_expire(&w, id).await;
    let (status, _) = w.post(&bob, &format!("/dms/{id}/accept"), json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(dm_lease(&w, &alice).unwrap(), first);
    assert_eq!(dm_lease(&w, &bob), None);
    assert_eq!(pending_leases(&w, id).await, 1);
}

#[tokio::test]
async fn the_one_who_accepted_can_make_the_group_late_and_the_creator_is_added() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    w.get(&bob, "/mls/welcomes").await;
    let dm = new_dm(&w, &alice, &bob).await;
    let id = dm["id"].as_str().unwrap();
    w.post(&bob, &format!("/dms/{id}/accept"), json!({})).await;
    let_expire(&w, id).await;
    connect(&w, &bob).await;
    w.make_group(&bob).await;
    let added = w.events.all().iter().any(|(_, e)| {
        e.name == "mls.reconcile"
            && e.data["add"]
                .as_array()
                .is_some_and(|a| a.iter().any(|d| d["fid"] == alice.fid))
    });
    assert!(added, "the creator's device is to be added");
}

#[tokio::test]
async fn the_sweep_asks_another_device_and_the_same_one_only_after_a_pause() {
    let w = world_exclusive!();
    let (alice, bob) = (w.user(), w.user());
    let dm = new_dm(&w, &alice, &bob).await;
    let id = dm["id"].as_str().unwrap();
    let first = dm_lease(&w, &alice).unwrap();
    // Expired just now, and there is nobody else: not at once again.
    sqlx::query("UPDATE chat_leases SET expires_at = $2 WHERE channel_id = $1")
        .bind(id)
        .bind(i64::try_from(now()).unwrap() - 1000)
        .execute(&w.pool)
        .await
        .unwrap();
    w.handle.sweep().await.unwrap();
    assert_eq!(dm_lease(&w, &alice).unwrap(), first);
    assert_eq!(pending_leases(&w, id).await, 0);
    // Another device of hers is asked without waiting.
    let phone = w.device_of(&alice);
    w.get(&phone, "/mls/welcomes").await;
    w.handle.sweep().await.unwrap();
    let second = dm_lease(&w, &phone).expect("the phone is asked");
    assert_eq!(pending_leases(&w, id).await, 1);
    // Both let it pass; after a while one is asked again.
    let_expire(&w, id).await;
    w.handle.sweep().await.unwrap();
    assert_eq!(pending_leases(&w, id).await, 1);
    let now_asked = [dm_lease(&w, &alice).unwrap(), dm_lease(&w, &phone).unwrap()];
    assert_ne!(now_asked, [first, second]);
}
