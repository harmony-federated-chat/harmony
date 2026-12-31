// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Push notifications and notification settings (spec §2.21, §5.20, v0.2): subscriptions, the
//! VAPID key, settings and their sync, and delivery to a local mock push service that decrypts
//! the payload with the subscription's keys.

#![allow(
    clippy::too_many_lines,
    clippy::doc_markdown,
    clippy::many_single_char_names
)]

mod chat_support;

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Router,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::post,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use chat_support::{User, World, code};
use harmony_e2ee::webpush::{self, SubscriptionKeys};
use harmony_server::chat::envelope::MentionHints;
use serde_json::{Value, json};

/// One request the mock push service received.
struct Got {
    path: String,
    headers: HeaderMap,
    body: Vec<u8>,
}

/// A push service on a local port: `…/push/gone*` answers 410, `…/push/busy*` 503 with
/// `Retry-After: 0`, `…/push/slow*` 503 with `Retry-After: 3600`, everything else 201.
struct Push {
    base: String,
    log: Arc<Mutex<Vec<Got>>>,
}

impl Push {
    async fn start() -> Self {
        async fn take(
            State(log): State<Arc<Mutex<Vec<Got>>>>,
            Path(name): Path<String>,
            headers: HeaderMap,
            body: Bytes,
        ) -> (StatusCode, HeaderMap) {
            log.lock().unwrap().push(Got {
                path: name.clone(),
                headers,
                body: body.to_vec(),
            });
            let mut out = HeaderMap::new();
            let status = if name.starts_with("gone") {
                StatusCode::GONE
            } else if name.starts_with("slow") {
                out.insert("retry-after", "3600".parse().unwrap());
                StatusCode::SERVICE_UNAVAILABLE
            } else if name.starts_with("busy") {
                out.insert("retry-after", "0".parse().unwrap());
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::CREATED
            };
            (status, out)
        }
        let log = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new()
            .route("/push/{name}", post(take))
            .with_state(log.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { base, log }
    }

    fn count(&self) -> usize {
        self.log.lock().unwrap().len()
    }

    /// Waits until `n` requests arrived (and a little longer, to catch extra ones).
    async fn wait(&self, n: usize) {
        for _ in 0..100 {
            if self.count() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(self.count(), n, "number of pushes");
    }

    fn take_all(&self) -> Vec<Got> {
        std::mem::take(&mut *self.log.lock().unwrap())
    }
}

fn keys() -> SubscriptionKeys {
    webpush::generate_subscription_keys(&mut rand::rngs::OsRng)
}

fn sub_body(endpoint: &str, k: &SubscriptionKeys) -> Value {
    json!({ "endpoint": endpoint, "keys": { "p256dh": B64.encode(&k.public), "auth": B64.encode(&k.auth) } })
}

/// Registers a subscription for the device and returns its keys.
async fn subscribe(w: &World, u: &User, push: &Push, name: &str) -> SubscriptionKeys {
    let k = keys();
    let (s, b) = w
        .put(
            u,
            "/me/push-subscription",
            sub_body(&format!("{}/push/{name}", push.base), &k),
        )
        .await;
    assert!(s.is_success(), "{b}");
    k
}

fn local(c: &mut harmony_server::config::ChatConfig) {
    c.push_allow_local_endpoints = true;
}

/// Alice owns a community with Bob (sender) and Carol (recipient). Returns the community, the
/// general channel and the MLS group.
async fn club(w: &World, alice: &User, bob: &User, carol: &User) -> (String, String, String) {
    let view = w.community(alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    let general = World::general(&view);
    let group = w.make_group(alice).await;
    w.join(alice, &id, bob).await;
    w.join(alice, &id, carol).await;
    w.join_roster(&group, bob, 0).await;
    (id, general, group)
}

async fn say(w: &World, from: &User, channel: &str, group: &str, mention: Option<&User>) {
    let mut m = w.envelope(from, channel, group, 0);
    m.mention_hints = mention.map(|u| MentionHints {
        users: vec![u.fid.clone()],
        roles: vec![],
        everyone: false,
    });
    w.sign(from, channel, &mut m);
    let (s, b) = w.send_envelope(from, channel, &m).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
}

fn payload(got: &Got, k: &SubscriptionKeys) -> Value {
    let plain = webpush::decrypt(&got.body, &k.secret, &k.public, &k.auth).expect("decrypts");
    serde_json::from_slice(&plain).unwrap()
}

#[tokio::test]
async fn the_vapid_key_is_published_and_stable() {
    let w = world!();
    let u = w.user();
    let (s, a) = w.get(&u, "/push/vapid-key").await;
    assert_eq!(s, StatusCode::OK, "{a}");
    let key = B64.decode(a["public_key"].as_str().unwrap()).unwrap();
    assert!(webpush::valid_public_key(&key));
    assert_eq!(w.get(&w.user(), "/push/vapid-key").await.1, a);
}

#[tokio::test]
async fn subscriptions_are_validated_replaced_listed_and_deleted() {
    let w = world!(local);
    let push = Push::start().await;
    let (alice, bob) = (w.user(), w.user());
    let alice2 = w.device_of(&alice);
    let k = keys();

    let (s, one) = w
        .put(
            &alice,
            "/me/push-subscription",
            sub_body(&format!("{}/push/a", push.base), &k),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{one}");
    assert_eq!(one["session_id"], alice.session.as_str());
    assert!(one.get("keys").is_none(), "keys are not returned");
    // The same device again replaces its subscription.
    let (s, again) = w
        .put(
            &alice,
            "/me/push-subscription",
            sub_body(&format!("{}/push/b", push.base), &k),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{again}");
    let (s, _) = w
        .put(
            &alice2,
            "/me/push-subscription",
            sub_body(&format!("{}/push/c", push.base), &k),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, list) = w.get(&alice, "/me/push-subscriptions").await;
    assert_eq!(list["items"].as_array().unwrap().len(), 2, "{list}");
    assert_eq!(
        w.get(&bob, "/me/push-subscriptions").await.1["items"],
        json!([])
    );

    // Only the owner deletes.
    let id = one["id"].as_str().unwrap();
    let (s, b) = w
        .delete(&bob, &format!("/me/push-subscriptions/{id}"))
        .await;
    assert_eq!((s, code(&b)), (StatusCode::NOT_FOUND, "NOT_FOUND"));
    let (s, _) = w
        .delete(&alice2, &format!("/me/push-subscriptions/{id}"))
        .await;
    assert_eq!(
        s,
        StatusCode::NO_CONTENT,
        "any device of the actor may delete"
    );
    assert_eq!(
        w.get(&alice, "/me/push-subscriptions").await.1["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Bad keys and bodies.
    let ep = format!("{}/push/x", push.base);
    for body in [
        json!({ "endpoint": ep, "keys": { "p256dh": B64.encode([4u8; 65]), "auth": B64.encode(&k.auth) } }),
        json!({ "endpoint": ep, "keys": { "p256dh": B64.encode(&k.public), "auth": B64.encode([1u8; 8]) } }),
        json!({ "endpoint": ep, "keys": { "p256dh": "***", "auth": "***" } }),
        json!({ "endpoint": ep }),
    ] {
        let (s, b) = w.put(&alice, "/me/push-subscription", body).await;
        assert_eq!(
            (s, code(&b)),
            (StatusCode::BAD_REQUEST, "VALIDATION_FAILED"),
            "{b}"
        );
    }
}

#[tokio::test]
async fn unsafe_endpoints_are_refused_by_default() {
    let w = world!();
    let u = w.user();
    let k = keys();
    for ep in [
        "http://push.example/x",
        "https://localhost/x",
        "https://127.0.0.1/x",
        "https://10.1.2.3/x",
        "https://192.168.0.5/x",
        "https://169.254.169.254/x",
        "https://[::1]/x",
        "ftp://push.example/x",
        "not a url",
    ] {
        let (s, b) = w.put(&u, "/me/push-subscription", sub_body(ep, &k)).await;
        assert_eq!(
            (s, code(&b)),
            (StatusCode::BAD_REQUEST, "VALIDATION_FAILED"),
            "{ep}: {b}"
        );
    }
    let (s, b) = w
        .put(
            &u,
            "/me/push-subscription",
            sub_body("https://push.example/x", &k),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
}

#[tokio::test]
async fn notification_settings_validate_and_sync_across_devices() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let alice2 = w.device_of(&alice);
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    let general = World::general(&view);
    for u in [&alice, &alice2] {
        w.handle.subscribe(&u.fid, &u.session).await.unwrap();
    }
    assert_eq!(
        w.get(&alice, "/me/notification-settings").await.1,
        json!({ "communities": [], "channels": [] })
    );

    let until = harmony_server::chat::now_ms() + 3_600_000;
    let (s, b) = w
        .put(
            &alice,
            &format!("/communities/{id}/notification-settings"),
            json!({ "level": "all", "muted_until": until }),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(
        (b["level"].as_str(), b["muted_until"].as_i64()),
        (Some("all"), Some(until))
    );
    let (s, _) = w
        .put(
            &alice,
            &format!("/channels/{general}/notification-settings"),
            json!({ "level": "none" }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (_, all) = w.get(&alice2, "/me/notification-settings").await;
    assert_eq!(all["communities"][0]["community_id"], id.as_str(), "{all}");
    assert_eq!(all["channels"][0]["channel_id"], general.as_str());
    assert_eq!(all["channels"][0]["level"], "none");

    // The other device is told (both are told: the settings are the actor's).
    let events: Vec<Value> = w
        .events
        .for_actor(&alice.fid, "notification_settings.update")
        .into_iter()
        .map(|e| e.data)
        .collect();
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0]["scope"], "community");
    assert_eq!(events[1]["scope"], "channel");
    assert_eq!(events[1]["id"], general.as_str());

    // Absent fields stay, null clears, both null removes.
    let (_, b) = w
        .put(
            &alice,
            &format!("/communities/{id}/notification-settings"),
            json!({ "muted_until": null }),
        )
        .await;
    assert_eq!(
        (b["level"].as_str(), b["muted_until"].is_null()),
        (Some("all"), true)
    );
    let (_, b) = w
        .put(
            &alice,
            &format!("/communities/{id}/notification-settings"),
            json!({ "level": null }),
        )
        .await;
    assert!(b["level"].is_null());
    assert_eq!(
        w.get(&alice, "/me/notification-settings").await.1["communities"],
        json!([])
    );
    let last = w
        .events
        .for_actor(&alice.fid, "notification_settings.update");
    assert_eq!(last.last().unwrap().data["level"], Value::Null);

    // Validation and access.
    for body in [
        json!({ "level": "loud" }),
        json!({ "muted_until": "tomorrow" }),
        json!({ "muted_until": -5 }),
    ] {
        let (s, b) = w
            .put(
                &alice,
                &format!("/communities/{id}/notification-settings"),
                body,
            )
            .await;
        assert_eq!(
            (s, code(&b)),
            (StatusCode::BAD_REQUEST, "VALIDATION_FAILED"),
            "{b}"
        );
    }
    let (s, _) = w
        .put(
            &bob,
            &format!("/communities/{id}/notification-settings"),
            json!({ "level": "all" }),
        )
        .await;
    assert_ne!(s, StatusCode::OK, "not a member");
    let (s, _) = w
        .put(
            &bob,
            &format!("/channels/{general}/notification-settings"),
            json!({ "level": "all" }),
        )
        .await;
    assert_ne!(s, StatusCode::OK, "cannot see the channel");
    let (s, b) = w
        .put(
            &alice,
            "/channels/nope/notification-settings",
            json!({ "level": "all" }),
        )
        .await;
    assert_eq!((s, code(&b)), (StatusCode::NOT_FOUND, "NOT_FOUND"));
}

#[tokio::test]
async fn a_mention_pushes_a_content_free_encrypted_signed_message() {
    let w = world!(local);
    let push = Push::start().await;
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let (id, general, group) = club(&w, &alice, &bob, &carol).await;
    let k = subscribe(&w, &carol, &push, "carol").await;
    let (_, vapid) = w.get(&carol, "/push/vapid-key").await;

    // A plain message in a community: the default level is "mentions", so nothing is sent.
    say(&w, &bob, &general, &group, None).await;
    push.wait(0).await;

    say(&w, &bob, &general, &group, Some(&carol)).await;
    push.wait(1).await;
    let got = push.take_all().remove(0);
    assert_eq!(got.path, "carol");
    // Content-free: exactly these members, nothing about the text, the sender or counts.
    assert_eq!(
        payload(&got, &k),
        json!({ "v": 1, "kind": "mention", "community_id": id, "channel_id": general })
    );
    let h = |n: &str| got.headers.get(n).map(|v| v.to_str().unwrap().to_owned());
    assert_eq!(h("content-encoding").as_deref(), Some("aes128gcm"));
    assert_eq!(h("urgency").as_deref(), Some("high"));
    assert!(h("ttl").unwrap().parse::<u32>().unwrap() > 0);
    // The VAPID header verifies with the published key, for the push service's origin.
    let claims = webpush::verify_vapid(
        &h("authorization").unwrap(),
        harmony_server::chat::now_ms().unsigned_abs() / 1000,
    )
    .expect("vapid verifies");
    assert_eq!(
        claims.public_key,
        B64.decode(vapid["public_key"].as_str().unwrap()).unwrap()
    );
    assert_eq!(claims.audience, push.base);
    assert!(claims.subject.starts_with("https://"), "{}", claims.subject);
    // Nothing of the message is anywhere in the request.
    let raw = String::from_utf8_lossy(&got.body).to_string();
    assert!(!raw.contains(&bob.fid) && !raw.contains(&general));
}

#[tokio::test]
async fn a_blocked_member_is_not_woken() {
    let w = world!(local);
    let push = Push::start().await;
    let (alice, bob, carol) = (w.user(), w.user(), w.user_on("evil.test"));
    let (id, general, group) = club(&w, &alice, &bob, &carol).await;
    subscribe(&w, &carol, &push, "carol").await;
    let (s, b) = w
        .patch(
            &alice,
            &format!("/communities/{id}"),
            json!({ "federation_policy": { "mode": "blocklist", "domains": ["evil.test"] } }),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    say(&w, &bob, &general, &group, Some(&carol)).await;
    push.wait(0).await;
}

#[tokio::test]
async fn settings_decide_who_is_woken() {
    let w = world!(|c| {
        local(c);
        c.push_coalesce_secs = 0;
    });
    let push = Push::start().await;
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let (id, general, group) = club(&w, &alice, &bob, &carol).await;
    // Sends are limited to 5 per 5 seconds per sender and channel: take turns.
    let senders = [bob.clone(), w.user(), w.user()];
    for u in &senders[1..] {
        w.join(&alice, &id, u).await;
        w.join_roster(&group, u, 0).await;
    }
    let turn = std::cell::Cell::new(0usize);
    let next = |mention: Option<&User>| {
        let from = senders[turn.get() % 3].clone();
        turn.set(turn.get() + 1);
        let (w, general, group) = (&w, general.clone(), group.clone());
        let mention = mention.cloned();
        async move { say(w, &from, &general, &group, mention.as_ref()).await }
    };
    let k = subscribe(&w, &carol, &push, "carol").await;
    let comm = format!("/communities/{id}/notification-settings");
    let chan = format!("/channels/{general}/notification-settings");

    // Level "all" on the community wakes for every message, also a sleeping phone (urgency high).
    w.put(&carol, &comm, json!({ "level": "all" })).await;
    next(None).await;
    push.wait(1).await;
    let got = push.take_all().remove(0);
    assert_eq!(payload(&got, &k)["kind"], "message");
    assert_eq!(got.headers["urgency"], "high");

    // A channel setting wins over the community: "none" is silent even for a mention.
    w.put(&carol, &chan, json!({ "level": "none" })).await;
    next(Some(&carol)).await;
    push.wait(0).await;
    // "mentions" on the channel: only mentions.
    w.put(&carol, &chan, json!({ "level": "mentions" })).await;
    next(None).await;
    push.wait(0).await;
    next(Some(&carol)).await;
    push.wait(1).await;
    push.take_all();

    // Muted until a future time: silent; a past time: no effect.
    let future = harmony_server::chat::now_ms() + 3_600_000;
    w.put(&carol, &chan, json!({ "muted_until": future })).await;
    next(Some(&carol)).await;
    push.wait(0).await;
    w.put(&carol, &chan, json!({ "muted_until": 1 })).await;
    next(Some(&carol)).await;
    push.wait(1).await;
    push.take_all();
    // A mute on the community covers the channel.
    w.put(&carol, &comm, json!({ "muted_until": future })).await;
    next(Some(&carol)).await;
    push.wait(0).await;
    w.put(&carol, &comm, json!({ "muted_until": null })).await;

    // Do not disturb on a live connection of the actor suppresses everything.
    let carol2 = w.device_of(&carol);
    w.handle
        .subscribe(&carol2.fid, &carol2.session)
        .await
        .unwrap();
    w.handle
        .command(
            &carol2.fid,
            &carol2.session,
            "presence.set",
            &json!({ "status": "dnd" }),
        )
        .await
        .unwrap();
    next(Some(&carol)).await;
    push.wait(0).await;
    // Online again, but that connection is a different device: carol's own device (no live
    // connection) is still woken.
    w.handle
        .command(
            &carol2.fid,
            &carol2.session,
            "presence.set",
            &json!({ "status": "online" }),
        )
        .await
        .unwrap();
    next(Some(&carol)).await;
    push.wait(1).await;
    push.take_all();
    // A device with a live gateway connection is not pushed.
    w.handle
        .subscribe(&carol.fid, &carol.session)
        .await
        .unwrap();
    next(Some(&carol)).await;
    push.wait(0).await;
    // The author is never woken.
    subscribe(&w, &bob, &push, "bob").await;
    say(&w, &bob, &general, &group, Some(&bob)).await;
    push.wait(0).await;
}

#[tokio::test]
async fn a_dm_wakes_by_default_with_high_urgency() {
    let w = world!(local);
    let push = Push::start().await;
    let (alice, bob) = (w.user(), w.user());
    let k = subscribe(&w, &bob, &push, "bob").await;
    let (s, dm) = w
        .post(&alice, "/dms", json!({ "recipients": [bob.fid] }))
        .await;
    assert!(s.is_success(), "{dm}");
    let cid = dm["id"].as_str().unwrap().to_owned();
    let (s, b) = w.post(&bob, &format!("/dms/{cid}/accept"), json!({})).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let group = w.make_group(&alice).await;
    w.join_roster(&group, &alice, 0).await;
    say(&w, &alice, &cid, &group, None).await;
    push.wait(1).await;
    let got = push.take_all().remove(0);
    assert_eq!(
        payload(&got, &k),
        json!({ "v": 1, "kind": "dm", "channel_id": cid })
    );
    assert_eq!(got.headers["urgency"], "high");
}

#[tokio::test]
async fn a_gone_subscription_is_removed() {
    let w = world!(local);
    let push = Push::start().await;
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let (_, general, group) = club(&w, &alice, &bob, &carol).await;
    subscribe(&w, &carol, &push, "gone-1").await;
    assert_eq!(
        w.get(&carol, "/me/push-subscriptions").await.1["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    say(&w, &bob, &general, &group, Some(&carol)).await;
    push.wait(1).await;
    // The sender removes the row after the 410.
    for _ in 0..40 {
        let (_, l) = w.get(&carol, "/me/push-subscriptions").await;
        if l["items"] == json!([]) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the subscription was not removed");
}

#[tokio::test]
async fn pushes_are_coalesced_per_device_and_channel() {
    let w = world!(local);
    let push = Push::start().await;
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let (id, general, group) = club(&w, &alice, &bob, &carol).await;
    w.put(
        &carol,
        &format!("/communities/{id}/notification-settings"),
        json!({ "level": "all" }),
    )
    .await;
    subscribe(&w, &carol, &push, "carol").await;
    // Several plain messages in a row: one push.
    for _ in 0..3 {
        say(&w, &bob, &general, &group, None).await;
    }
    push.wait(1).await;
    // A mention is more urgent than the waiting hint: it goes out at once.
    say(&w, &bob, &general, &group, Some(&carol)).await;
    push.wait(2).await;
    // Another mention inside the window: coalesced.
    say(&w, &bob, &general, &group, Some(&carol)).await;
    push.wait(2).await;
}

#[tokio::test]
async fn a_retired_device_loses_its_subscription() {
    let w = world!(local);
    let push = Push::start().await;
    let alice = w.user();
    subscribe(&w, &alice, &push, "a").await;
    w.handle
        .device_retired(&alice.fid, &alice.session)
        .await
        .unwrap();
    let rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat_push_subscriptions WHERE fid = $1")
            .bind(&alice.fid)
            .fetch_one(&w.pool)
            .await
            .unwrap();
    assert_eq!(rows, 0);
}

#[tokio::test]
async fn a_busy_push_service_is_retried_after_its_retry_after() {
    let w = world!(local);
    let push = Push::start().await;
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let (_, general, group) = club(&w, &alice, &bob, &carol).await;
    subscribe(&w, &carol, &push, "busy-1").await;
    say(&w, &bob, &general, &group, Some(&carol)).await;
    // The first try gets 503 with Retry-After: 0; the sender tries again (at least once more).
    for _ in 0..60 {
        if push.count() >= 2 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no retry, {} requests", push.count());
}

async fn pending(w: &World, fid: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM chat_push_jobs j JOIN chat_push_subscriptions s ON s.id = j.sub_id \
         WHERE s.fid = $1",
    )
    .bind(fid)
    .fetch_one(&w.pool)
    .await
    .unwrap()
}

/// A job for the only subscription of the database; `age` seconds old, due now.
async fn stored_job(w: &World, fid: &str, created_ago_secs: i64, expires_in_secs: i64) {
    let now = chrono_ms();
    sqlx::query(
        "INSERT INTO chat_push_jobs (id, sub_id, payload, urgent, topic, attempt, \
         next_attempt_at, created_at, expires_at) \
         SELECT 'job1', id, $2, false, 't', 1, 0, $3, $4 FROM chat_push_subscriptions WHERE fid = $1",
    )
    .bind(fid)
    .bind(br#"{"v":1,"kind":"message"}"#.to_vec())
    .bind(now - created_ago_secs * 1000)
    .bind(now + expires_in_secs * 1000)
    .execute(&w.pool)
    .await
    .unwrap();
}

fn chrono_ms() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

#[tokio::test]
async fn a_webhook_post_wakes_a_member_with_a_content_free_message() {
    let w = world!(|c| {
        local(c);
        c.push_coalesce_secs = 0;
    });
    let push = Push::start().await;
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let (id, general, _) = club(&w, &alice, &bob, &carol).await;
    let k = subscribe(&w, &carol, &push, "carol").await;
    w.put(
        &carol,
        &format!("/communities/{id}/notification-settings"),
        json!({ "level": "all" }),
    )
    .await;
    let (s, hook) = w
        .post(
            &alice,
            &format!("/communities/{id}/webhooks"),
            json!({ "channel_id": general, "name": "CI" }),
        )
        .await;
    assert!(s.is_success(), "{hook}");
    let path = format!(
        "/webhooks/{}/{}",
        hook["id"].as_str().unwrap(),
        hook["token"].as_str().unwrap()
    );
    let (s, _, _) = w
        .raw(
            None,
            "POST",
            &path,
            Some("application/json"),
            serde_json::to_vec(&json!({ "content": "build @everyone failed" })).unwrap(),
            &[],
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    push.wait(1).await;
    let got = push.take_all().remove(0);
    let p = payload(&got, &k);
    assert_eq!(p["kind"], "message");
    assert_eq!(p["channel_id"], general.as_str());
    assert!(!p.to_string().contains("build"));
    assert_eq!(got.headers["urgency"], "high");
}

#[tokio::test]
async fn a_failed_push_is_stored_and_sent_after_a_restart() {
    let w = world_exclusive!(local);
    let push = Push::start().await;
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let (_, general, group) = club(&w, &alice, &bob, &carol).await;
    let k = subscribe(&w, &carol, &push, "slow-1").await;
    say(&w, &bob, &general, &group, Some(&carol)).await;
    push.wait(1).await;
    assert_eq!(pending(&w, &carol.fid).await, 1, "the retry is stored");
    // The push service recovers and the host restarts: the job is due and found in the table.
    sqlx::query("UPDATE chat_push_subscriptions SET endpoint = $1 WHERE fid = $2")
        .bind(format!("{}/push/ok", push.base))
        .bind(&carol.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE chat_push_jobs SET next_attempt_at = 0 WHERE sub_id IN (SELECT id FROM chat_push_subscriptions WHERE fid = $1)")
        .bind(&carol.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    w.handle.sweep().await.unwrap();
    push.wait(2).await;
    let got = push.take_all().remove(1);
    assert_eq!(payload(&got, &k)["kind"], "mention");
    assert_eq!(
        pending(&w, &carol.fid).await,
        0,
        "a delivered job is deleted"
    );
}

#[tokio::test]
async fn an_expired_job_is_dropped_without_sending() {
    let w = world_exclusive!(local);
    let push = Push::start().await;
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    club(&w, &alice, &bob, &carol).await;
    subscribe(&w, &carol, &push, "ok-1").await;
    stored_job(&w, &carol.fid, 4000, -400).await;
    assert_eq!(pending(&w, &carol.fid).await, 1);
    w.handle.sweep().await.unwrap();
    push.wait(0).await;
    assert_eq!(pending(&w, &carol.fid).await, 0);
    // A live job is sent, and a deleted subscription takes its jobs along.
    stored_job(&w, &carol.fid, 10, 3000).await;
    sqlx::query("DELETE FROM chat_push_subscriptions WHERE fid = $1")
        .bind(&carol.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    assert_eq!(
        pending(&w, &carol.fid).await,
        0,
        "jobs follow their subscription"
    );
}

fn short_window(c: &mut harmony_server::config::ChatConfig) {
    local(c);
    c.push_coalesce_secs = 3;
}

#[tokio::test]
async fn what_a_window_held_back_is_pushed_once_at_its_end() {
    let w = world!(short_window);
    let push = Push::start().await;
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let (id, general, group) = club(&w, &alice, &bob, &carol).await;
    let level = format!("/communities/{id}/notification-settings");
    w.put(&carol, &level, json!({ "level": "all" })).await;
    let k = subscribe(&w, &carol, &push, "carol").await;
    for _ in 0..4 {
        say(&w, &bob, &general, &group, None).await;
    }
    push.wait(1).await;
    // One for the three that were held back, and nothing after it.
    push.wait(2).await;
    tokio::time::sleep(Duration::from_millis(3500)).await;
    let got = push.take_all();
    assert_eq!(got.len(), 2);
    assert_eq!(payload(&got[1], &k), payload(&got[0], &k));
    // One message: one push.
    say(&w, &bob, &general, &group, None).await;
    tokio::time::sleep(Duration::from_millis(3500)).await;
    push.wait(1).await;
}

#[tokio::test]
async fn what_was_held_back_is_checked_again_before_it_is_pushed() {
    let w = world!(short_window);
    let push = Push::start().await;
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let (id, general, group) = club(&w, &alice, &bob, &carol).await;
    let level = format!("/communities/{id}/notification-settings");
    w.put(&carol, &level, json!({ "level": "all" })).await;
    subscribe(&w, &carol, &push, "carol").await;
    let burst = async || {
        tokio::time::sleep(Duration::from_millis(3500)).await;
        push.take_all();
        say(&w, &bob, &general, &group, None).await;
        say(&w, &bob, &general, &group, None).await;
        push.wait(1).await;
    };
    let over = || tokio::time::sleep(Duration::from_millis(3500));

    // Read on another device meanwhile.
    burst().await;
    let (_, page) = w
        .get(&carol, &format!("/channels/{general}/messages?limit=1"))
        .await;
    let newest = page["items"][0]["id"].as_str().unwrap();
    let read = format!("/channels/{general}/read");
    let (s, b) = w.put(&carol, &read, json!({ "message_id": newest })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    over().await;
    push.wait(1).await;

    // Muted meanwhile.
    burst().await;
    w.put(&carol, &level, json!({ "level": "none" })).await;
    over().await;
    push.wait(1).await;
    w.put(&carol, &level, json!({ "level": "all" })).await;

    // The device came online.
    burst().await;
    let (fid, session) = (&carol.fid, &carol.session);
    w.handle.subscribe(fid, session).await.unwrap();
    over().await;
    push.wait(1).await;
}

#[tokio::test]
async fn nobody_is_told_of_what_was_held_back_after_leaving() {
    let w = world!(short_window);
    let push = Push::start().await;
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let (id, general, group) = club(&w, &alice, &bob, &carol).await;
    subscribe(&w, &carol, &push, "carol").await;
    for _ in 0..2 {
        say(&w, &bob, &general, &group, Some(&carol)).await;
    }
    push.wait(1).await;
    let gone = format!("/communities/{id}/members/{}", carol.fid);
    let (s, b) = w.delete(&alice, &gone).await;
    assert!(s.is_success(), "{b}");
    tokio::time::sleep(Duration::from_millis(3500)).await;
    push.wait(1).await;
}

/// Bob mentions Carol, in the channel or in a thread of it, and returns the message.
async fn mention(
    w: &World,
    from: &User,
    (channel, thread): (&str, Option<&str>),
    group: &str,
    of: &User,
) -> String {
    let mut m = w.envelope(from, channel, group, 0);
    m.mention_hints = Some(MentionHints {
        users: vec![of.fid.clone()],
        roles: vec![],
        everyone: false,
    });
    w.sign(from, channel, &mut m);
    let in_thread = thread.map_or_else(String::new, |t| format!("?thread_id={t}"));
    let path = format!("/channels/{channel}/messages{in_thread}");
    let (s, b) = w.post(from, &path, serde_json::to_value(&m).unwrap()).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    b["id"].as_str().unwrap().to_owned()
}

async fn mark_read(w: &World, u: &User, path: &str, id: &str) {
    let (s, b) = w.put(u, path, json!({ "message_id": id })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

#[tokio::test]
async fn a_held_back_mention_in_a_thread_is_checked_against_the_thread_read_marker() {
    let w = world!(short_window);
    let push = Push::start().await;
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let (_, general, group) = club(&w, &alice, &bob, &carol).await;
    let k = subscribe(&w, &carol, &push, "carol").await;
    let root = mention(&w, &bob, (&general, None), &group, &alice).await;
    let threads = format!("/channels/{general}/threads");
    let body = json!({ "name": "Plans", "message_id": root });
    let (s, t) = w.post(&bob, &threads, body).await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let tid = t["thread"]["id"].as_str().unwrap().to_owned();
    let in_thread = (general.as_str(), Some(tid.as_str()));
    let in_channel = (general.as_str(), None);
    let thread_read = format!("/threads/{tid}/read");
    let channel_read = format!("/channels/{general}/read");
    let over = || tokio::time::sleep(Duration::from_millis(3500));
    let first_of_burst = async || {
        over().await;
        push.take_all();
    };

    // Both read on another device. The host says that the first was in a thread.
    mention(&w, &bob, in_thread, &group, &carol).await;
    let last = mention(&w, &bob, in_thread, &group, &carol).await;
    push.wait(1).await;
    assert_eq!(payload(&push.take_all()[0], &k)["thread"], true);
    mark_read(&w, &carol, &thread_read, &last).await;
    over().await;
    push.wait(0).await;

    // The thread is read, the channel is not: the push is one of the channel.
    first_of_burst().await;
    mention(&w, &bob, in_channel, &group, &carol).await;
    mention(&w, &bob, in_channel, &group, &carol).await;
    let last = mention(&w, &bob, in_thread, &group, &carol).await;
    mark_read(&w, &carol, &thread_read, &last).await;
    over().await;
    push.wait(2).await;
    let got = push.take_all();
    assert_eq!(payload(&got[1], &k).get("thread"), None);

    // The channel is read, the thread is not.
    first_of_burst().await;
    mention(&w, &bob, in_channel, &group, &carol).await;
    let seen = mention(&w, &bob, in_channel, &group, &carol).await;
    mention(&w, &bob, in_thread, &group, &carol).await;
    mark_read(&w, &carol, &channel_read, &seen).await;
    over().await;
    push.wait(2).await;
    assert_eq!(payload(&push.take_all()[1], &k)["thread"], true);

    // Both read.
    first_of_burst().await;
    mention(&w, &bob, in_channel, &group, &carol).await;
    let seen = mention(&w, &bob, in_channel, &group, &carol).await;
    let last = mention(&w, &bob, in_thread, &group, &carol).await;
    mark_read(&w, &carol, &channel_read, &seen).await;
    mark_read(&w, &carol, &thread_read, &last).await;
    over().await;
    push.wait(1).await;
}

#[tokio::test]
async fn a_message_deleted_within_the_window_is_not_announced() {
    let w = world!(short_window);
    let push = Push::start().await;
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let (_, general, group) = club(&w, &alice, &bob, &carol).await;
    subscribe(&w, &carol, &push, "carol").await;
    let at = (general.as_str(), None);
    mention(&w, &bob, at, &group, &carol).await;
    let second = mention(&w, &bob, at, &group, &carol).await;
    let (s, b) = w
        .delete(&bob, &format!("/channels/{general}/messages/{second}"))
        .await;
    assert!(s.is_success(), "{b}");
    tokio::time::sleep(Duration::from_millis(3500)).await;
    push.wait(1).await;
}

/// Addresses are checked again when a push goes out: one stored before a rule, or changed
/// since, is not asked.
#[tokio::test]
async fn a_stored_address_that_is_refused_now_loses_its_subscription() {
    let w = world_exclusive!();
    let carol = w.user();
    let (s, b) = w
        .put(
            &carol,
            "/me/push-subscription",
            sub_body("https://push.example.org/x", &keys()),
        )
        .await;
    assert!(s.is_success(), "{b}");
    sqlx::query("UPDATE chat_push_subscriptions SET endpoint = $1 WHERE fid = $2")
        .bind("https://100.64.0.1:9/x")
        .bind(&carol.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    stored_job(&w, &carol.fid, 0, 600).await;
    w.handle.sweep().await.unwrap();
    let mut count = 1;
    for _ in 0..100 {
        count = sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM chat_push_subscriptions WHERE fid = $1",
        )
        .bind(&carol.fid)
        .fetch_one(&w.pool)
        .await
        .unwrap();
        if count == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(count, 0);
}
