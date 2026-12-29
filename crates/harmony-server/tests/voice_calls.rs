// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! DM and group-DM calls (harmony-voice §3, conformance cases S-30 to S-39) against the fake SFU
//! and a mock push service. Test names start with the case id. Needs `HARMONY_TEST_DATABASE_URL`.

#![allow(
    clippy::too_many_lines,
    clippy::doc_markdown,
    clippy::assert_is_empty,
    clippy::many_single_char_names
)]

mod chat_support;

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Router,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::post,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use chat_support::{User, World};
use harmony_e2ee::webpush::{self, SubscriptionKeys};
use harmony_server::voice::VoiceSettings;
use serde_json::{Value, json};

// ---- a mock push service ----

struct Got {
    headers: HeaderMap,
    body: Vec<u8>,
}

struct Push {
    base: String,
    log: Arc<Mutex<Vec<Got>>>,
}

impl Push {
    async fn start() -> Self {
        async fn take(
            State(log): State<Arc<Mutex<Vec<Got>>>>,
            Path(_name): Path<String>,
            headers: HeaderMap,
            body: Bytes,
        ) -> StatusCode {
            log.lock().unwrap().push(Got {
                headers,
                body: body.to_vec(),
            });
            StatusCode::CREATED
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

    /// Waits until `n` requests arrived, and a little longer to catch extra ones.
    async fn wait(&self, n: usize) {
        for _ in 0..100 {
            if self.log.lock().unwrap().len() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(self.log.lock().unwrap().len(), n, "number of pushes");
    }

    fn take_all(&self) -> Vec<Got> {
        std::mem::take(&mut *self.log.lock().unwrap())
    }
}

fn payload(got: &Got, k: &SubscriptionKeys) -> Value {
    let plain = webpush::decrypt(&got.body, &k.secret, &k.public, &k.auth).expect("decrypts");
    serde_json::from_slice(&plain).unwrap()
}

async fn subscribe_push(w: &World, u: &User, push: &Push, name: &str) -> SubscriptionKeys {
    let k = webpush::generate_subscription_keys(&mut rand::rngs::OsRng);
    let (s, b) = w
        .put(
            u,
            "/me/push-subscription",
            json!({
                "endpoint": format!("{}/push/{name}", push.base),
                "keys": { "p256dh": B64.encode(&k.public), "auth": B64.encode(&k.auth) },
            }),
        )
        .await;
    assert!(s.is_success(), "{b}");
    k
}

fn local(c: &mut harmony_server::config::ChatConfig) {
    c.push_allow_local_endpoints = true;
}

// ---- helpers ----

fn timed() -> VoiceSettings {
    VoiceSettings {
        ring_timeout: Duration::from_millis(500),
        lone_timeout: Duration::from_millis(600),
        ..World::voice_settings()
    }
}

async fn voice_sub(w: &World, u: &User) {
    w.voice
        .as_ref()
        .unwrap()
        .subscribe(&u.fid, &u.session)
        .await;
}

fn events(w: &World, u: &User, name: &str) -> Vec<Value> {
    w.voice_events.for_session(&u.fid, &u.session, name)
}

async fn wait_for(w: &World, u: &User, name: &str, within: Duration) -> Option<Value> {
    let start = Instant::now();
    loop {
        if let Some(found) = events(w, u, name).into_iter().next_back() {
            return Some(found);
        }
        if start.elapsed() > within {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

/// A DM of `alice` and `bob`, accepted, with its MLS group; both devices known to the host.
async fn dm(w: &World, alice: &User, bob: &User) -> String {
    w.get(bob, "/mls/welcomes").await;
    let (s, dm) = w
        .post(alice, "/dms", json!({ "recipients": [bob.fid] }))
        .await;
    assert!(s.is_success(), "{dm}");
    let cid = dm["id"].as_str().unwrap().to_owned();
    let (s, b) = w.post(bob, &format!("/dms/{cid}/accept"), json!({})).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let group = w.make_group(alice).await;
    w.join_roster(&group, alice, 0).await;
    cid
}

async fn call(
    w: &World,
    u: &User,
    method: &str,
    cid: &str,
    tail: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    w.voice_call(u, method, &format!("/channels/{cid}{tail}"), body)
        .await
}

async fn start(w: &World, u: &User, cid: &str, body: Value) -> (StatusCode, Value) {
    voice_sub(w, u).await;
    call(w, u, "POST", cid, "/voice", Some(body)).await
}

async fn live(w: &World, u: &User, cid: &str) -> Value {
    let (s, b) = call(w, u, "GET", cid, "/call", None).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    b
}

#[tokio::test]
async fn s30_joining_a_dm_without_a_call_starts_one_and_rings() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let phone = w.device_of(&bob);
    w.get(&phone, "/mls/welcomes").await;
    let cid = dm(&w, &alice, &bob).await;
    voice_sub(&w, &bob).await;
    voice_sub(&w, &phone).await;
    let (s, b) = start(&w, &alice, &cid, json!({})).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let call_obj = &b["call"];
    assert_eq!(call_obj["channel_id"], cid);
    assert_eq!(call_obj["started_by"], alice.fid);
    assert_eq!(call_obj["ringing"], json!([bob.fid]));
    assert_eq!(call_obj["participants"], json!([alice.fid]));
    assert_eq!(call_obj["joined"], json!([alice.fid]));
    assert_eq!(call_obj["ended_at"], Value::Null);
    let id = call_obj["id"].as_str().unwrap();
    assert_eq!(events(&w, &alice, "call.create").len(), 1);
    assert_eq!(events(&w, &bob, "call.create")[0]["id"], id);
    for device in [&bob, &phone] {
        let rings = events(&w, device, "call.ring");
        assert_eq!(rings.len(), 1, "every device of Bob rings");
        assert_eq!(rings[0]["muted"], false);
        assert_eq!(rings[0]["call"]["id"], id);
    }
    assert_eq!(events(&w, &alice, "call.ring").len(), 0);
    assert_eq!(live(&w, &bob, &cid).await["id"], id);
    // A second join is not a new call.
    let (s, b) = start(&w, &bob, &cid, json!({})).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["call"]["id"], id);
    assert_eq!(b["call"]["ringing"], json!([]));
}

#[tokio::test]
async fn s31_ring_false_starts_a_silent_call() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let cid = dm(&w, &alice, &bob).await;
    voice_sub(&w, &bob).await;
    let (s, b) = start(&w, &alice, &cid, json!({ "ring": false })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["call"]["ringing"], json!([]));
    assert_eq!(events(&w, &bob, "call.create").len(), 1);
    assert_eq!(events(&w, &bob, "call.ring").len(), 0);
}

#[tokio::test]
async fn s32_declining_stops_the_ring_and_is_recorded() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let phone = w.device_of(&bob);
    w.get(&phone, "/mls/welcomes").await;
    let cid = dm(&w, &alice, &bob).await;
    voice_sub(&w, &bob).await;
    voice_sub(&w, &phone).await;
    start(&w, &alice, &cid, json!({})).await;
    let (s, _) = call(&w, &bob, "POST", &cid, "/call/decline", None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    for device in [&bob, &phone] {
        let stops = events(&w, device, "call.ring_stop");
        assert_eq!(stops.len(), 1);
        assert_eq!(stops[0]["reason"], "declined");
        assert_eq!(stops[0]["channel_id"], cid);
    }
    let c = live(&w, &alice, &cid).await;
    assert_eq!(c["declined"], json!([bob.fid]));
    assert_eq!(c["ringing"], json!([]));
    assert_eq!(
        events(&w, &alice, "call.update").last().unwrap()["declined"],
        json!([bob.fid])
    );
    // Nobody is ringing now: declining again, or without a ring, is NOT_FOUND.
    let (s, _) = call(&w, &bob, "POST", &cid, "/call/decline", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn s33_an_unanswered_ring_times_out_as_missed() {
    let w = World::voice_timed(timed()).await;
    let Some(w) = w else { return };
    let (alice, bob) = (w.user(), w.user());
    let cid = dm(&w, &alice, &bob).await;
    voice_sub(&w, &bob).await;
    start(&w, &alice, &cid, json!({})).await;
    let stop = wait_for(&w, &bob, "call.ring_stop", Duration::from_secs(3))
        .await
        .expect("the ring stops");
    assert_eq!(stop["reason"], "timeout");
    let missed = wait_for(&w, &bob, "call.missed", Duration::from_secs(1))
        .await
        .expect("call.missed");
    assert_eq!(missed["channel_id"], cid);
    assert_eq!(missed["from"], alice.fid);
    let c = live(&w, &alice, &cid).await;
    assert_eq!(c["missed"], json!([bob.fid]));
    assert_eq!(c["ringing"], json!([]));
}

#[tokio::test]
async fn s34_answering_on_one_device_stops_the_others() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let phone = w.device_of(&bob);
    w.get(&phone, "/mls/welcomes").await;
    let cid = dm(&w, &alice, &bob).await;
    voice_sub(&w, &bob).await;
    voice_sub(&w, &phone).await;
    start(&w, &alice, &cid, json!({})).await;
    let (s, b) = call(
        &w,
        &bob,
        "POST",
        &cid,
        "/voice",
        Some(json!({ "self_mute": false, "self_deaf": false })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    for device in [&bob, &phone] {
        let stops = events(&w, device, "call.ring_stop");
        assert_eq!(stops.len(), 1, "both devices stop");
        assert_eq!(stops[0]["reason"], "answered");
    }
    let c = live(&w, &alice, &cid).await;
    assert_eq!(c["ringing"], json!([]));
    assert_eq!(c["participants"].as_array().unwrap().len(), 2);
    assert_eq!(c["joined"].as_array().unwrap().len(), 2);
    assert_eq!(c["declined"], json!([]));
}

#[tokio::test]
async fn s35_leaving_while_others_ring_cancels_and_ends_the_call() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let cid = dm(&w, &alice, &bob).await;
    voice_sub(&w, &bob).await;
    let (_, b) = start(&w, &alice, &cid, json!({})).await;
    let id = b["call"]["id"].as_str().unwrap().to_owned();
    let (s, _) = call(&w, &alice, "DELETE", &cid, "/voice", None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(events(&w, &bob, "call.ring_stop")[0]["reason"], "cancelled");
    let end = events(&w, &bob, "call.end");
    assert_eq!(end.len(), 1);
    assert_eq!(end[0]["id"], id);
    assert!(end[0]["ended_at"].is_i64());
    assert_eq!(end[0]["missed"], json!([bob.fid]));
    assert_eq!(events(&w, &bob, "call.missed")[0]["from"], alice.fid);
    let (s, _) = call(&w, &bob, "GET", &cid, "/call", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "no live call any more");
    let (s, list) = call(&w, &bob, "GET", &cid, "/calls", None).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], id);
    assert_eq!(items[0]["missed"], json!([bob.fid]));
    assert!(items[0]["ended_at"].is_i64());
    assert_eq!(list["next"], Value::Null);
}

#[tokio::test]
async fn calls_are_listed_newest_first_with_a_cursor() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let cid = dm(&w, &alice, &bob).await;
    let mut ids = Vec::new();
    for _ in 0..3 {
        let (_, b) = start(&w, &alice, &cid, json!({ "ring": false })).await;
        ids.push(b["call"]["id"].as_str().unwrap().to_owned());
        call(&w, &alice, "DELETE", &cid, "/voice", None).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let (_, page) = call(&w, &bob, "GET", &cid, "/calls?limit=2", None).await;
    let got: Vec<&str> = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(got, [ids[2].as_str(), ids[1].as_str()]);
    let next = page["next"].as_str().expect("a cursor").to_owned();
    let (_, rest) = call(
        &w,
        &bob,
        "GET",
        &cid,
        &format!("/calls?limit=2&after={next}"),
        None,
    )
    .await;
    assert_eq!(rest["items"].as_array().unwrap().len(), 1);
    assert_eq!(rest["items"][0]["id"], ids[0]);
    assert_eq!(rest["next"], Value::Null);
}

#[tokio::test]
async fn s36_a_muted_dm_rings_silently_and_sends_no_push() {
    let w = world!(local);
    let push = Push::start().await;
    let (alice, bob) = (w.user(), w.user());
    subscribe_push(&w, &bob, &push, "bob").await;
    let cid = dm(&w, &alice, &bob).await;
    let (s, b) = w
        .put(
            &bob,
            &format!("/channels/{cid}/notification-settings"),
            json!({ "level": "none" }),
        )
        .await;
    assert!(s.is_success(), "{b}");
    voice_sub(&w, &bob).await;
    start(&w, &alice, &cid, json!({})).await;
    assert_eq!(events(&w, &bob, "call.ring")[0]["muted"], true);
    push.wait(0).await;
}

#[tokio::test]
async fn s37_a_push_rings_a_device_without_a_connection_and_ends_with_call_end() {
    let w = world!(local);
    let push = Push::start().await;
    let (alice, bob) = (w.user(), w.user());
    let k = subscribe_push(&w, &bob, &push, "bob").await;
    let cid = dm(&w, &alice, &bob).await;
    let (_, b) = start(&w, &alice, &cid, json!({})).await;
    let id = b["call"]["id"].as_str().unwrap().to_owned();
    push.wait(1).await;
    let got = push.take_all().remove(0);
    assert_eq!(
        payload(&got, &k),
        json!({ "v": 1, "kind": "call", "channel_id": cid, "call_id": id })
    );
    assert_eq!(got.headers["ttl"], "60");
    assert_eq!(got.headers["urgency"], "high");
    let topic = got.headers["topic"].to_str().unwrap().to_owned();
    assert!(!topic.is_empty() && topic.len() <= 32, "{topic}");
    let (s, _) = call(&w, &bob, "POST", &cid, "/call/decline", None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    push.wait(1).await;
    let end = push.take_all().remove(0);
    assert_eq!(
        payload(&end, &k),
        json!({ "v": 1, "kind": "call_end", "channel_id": cid, "call_id": id })
    );
    assert_eq!(end.headers["topic"].to_str().unwrap(), topic);
    assert_eq!(end.headers["ttl"], "60");
    assert_eq!(end.headers["urgency"], "high");
}

#[tokio::test]
async fn s37b_a_foreign_callee_with_a_subscription_at_the_dm_host_gets_the_call_push() {
    let w = world!(local);
    let push = Push::start().await;
    let (alice, bob) = (w.user(), w.user_on("other.example"));
    // The web client registers a push subscription at every host it uses, the DM host included.
    let k = subscribe_push(&w, &bob, &push, "bob").await;
    let cid = dm(&w, &alice, &bob).await;
    let (s, b) = start(&w, &alice, &cid, json!({})).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let id = b["call"]["id"].as_str().unwrap().to_owned();
    push.wait(1).await;
    let got = push.take_all().remove(0);
    assert_eq!(
        payload(&got, &k),
        json!({ "v": 1, "kind": "call", "channel_id": cid, "call_id": id })
    );
}

#[tokio::test]
async fn s38_a_lone_participant_is_ended_after_the_timeout() {
    let w = World::voice_timed(timed()).await;
    let Some(w) = w else { return };
    let (alice, bob) = (w.user(), w.user());
    let cid = dm(&w, &alice, &bob).await;
    start(&w, &alice, &cid, json!({ "ring": false })).await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(events(&w, &alice, "voice.disconnect").is_empty(), "not yet");
    let d = wait_for(&w, &alice, "voice.disconnect", Duration::from_secs(3))
        .await
        .expect("disconnected");
    assert_eq!(d["reason"], "call_ended");
    let end = wait_for(&w, &alice, "call.end", Duration::from_secs(1)).await;
    assert!(end.is_some());
}

#[tokio::test]
async fn s39_a_participant_who_has_not_accepted_cannot_join() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    w.get(&bob, "/mls/welcomes").await;
    let (s, dm) = w
        .post(&alice, "/dms", json!({ "recipients": [bob.fid] }))
        .await;
    assert!(s.is_success(), "{dm}");
    let cid = dm["id"].as_str().unwrap().to_owned();
    let group = w.make_group(&alice).await;
    w.join_roster(&group, &alice, 0).await;
    voice_sub(&w, &bob).await;
    let (s, b) = start(&w, &bob, &cid, json!({})).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{b}");
    // Alice's call does not ring the pending participant.
    let (s, b) = start(&w, &alice, &cid, json!({})).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["call"]["ringing"], json!([]));
    assert_eq!(events(&w, &bob, "call.ring").len(), 0);
}

#[tokio::test]
async fn ringing_again_is_limited_and_rings_only_those_not_connected() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let cid = dm(&w, &alice, &bob).await;
    voice_sub(&w, &bob).await;
    start(&w, &alice, &cid, json!({})).await;
    call(&w, &bob, "POST", &cid, "/call/decline", None).await;
    // Rung just now: at most once per 10 s per call.
    let (s, b) = call(&w, &alice, "POST", &cid, "/call/ring", Some(json!({}))).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{b}");
    // Someone who is not connected cannot ring.
    let (s, _) = call(&w, &bob, "POST", &cid, "/call/ring", Some(json!({}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn ringing_again_after_the_interval_rings_a_decliner() {
    let settings = VoiceSettings {
        ring_interval: Duration::from_millis(100),
        decline_ring_interval: Duration::from_millis(100),
        ..World::voice_settings()
    };
    let Some(w) = World::voice_timed(settings).await else {
        return;
    };
    let (alice, bob) = (w.user(), w.user());
    let cid = dm(&w, &alice, &bob).await;
    voice_sub(&w, &bob).await;
    start(&w, &alice, &cid, json!({})).await;
    call(&w, &bob, "POST", &cid, "/call/decline", None).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let (s, b) = call(
        &w,
        &alice,
        "POST",
        &cid,
        "/call/ring",
        Some(json!({ "fids": [bob.fid] })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["ringing"], json!([bob.fid]));
    assert_eq!(events(&w, &bob, "call.ring").len(), 2);
}

#[tokio::test]
async fn ready_lists_the_live_calls_of_the_devices_dms() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let cid = dm(&w, &alice, &bob).await;
    start(&w, &alice, &cid, json!({})).await;
    voice_sub(&w, &bob).await;
    voice_sub(&w, &carol).await;
    let ready = |u: &User| events(&w, u, "voice.ready").pop().unwrap();
    let calls = ready(&bob)["calls"].as_array().unwrap().clone();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0]["channel_id"], cid);
    assert_eq!(calls[0]["ringing"], json!([bob.fid]));
    assert_eq!(ready(&carol)["calls"], json!([]), "strangers see nothing");
}

#[tokio::test]
async fn an_availability_session_cannot_start_a_ringing_call() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let cid = dm(&w, &alice, &bob).await;
    voice_sub(&w, &bob).await;
    w.tokens.set_profile(
        &alice.token,
        Some(harmony_core::gateway::ContinuityProfile::Availability),
    );
    // The default is to ring: refused (voice §7, §9.2).
    let (s, b) = start(&w, &alice, &cid, json!({})).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{b}");
    assert_eq!(b["code"], "CONTINUITY_RESTRICTED", "{b}");
    assert_eq!(events(&w, &bob, "call.ring").len(), 0);
    // Without ringing it is allowed.
    let (s, b) = start(&w, &alice, &cid, json!({ "ring": false })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["call"]["ringing"], json!([]));
}

// ---- V1r5 ----

async fn leave(w: &World, u: &User, cid: &str) {
    let (s, b) = call(w, u, "DELETE", cid, "/voice", None).await;
    assert!(s.is_success(), "{b}");
}

/// v1h 6: a ring restored by `voice.ready` keeps its muted flag.
#[tokio::test]
async fn ready_carries_the_muted_flag_of_each_call() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let cid = dm(&w, &alice, &bob).await;
    start(&w, &alice, &cid, json!({})).await;
    voice_sub(&w, &bob).await;
    assert_eq!(
        events(&w, &bob, "voice.ready")[0]["calls"][0]["muted"],
        false
    );
    let (s, b) = w
        .put(
            &bob,
            &format!("/channels/{cid}/notification-settings"),
            json!({ "level": "none" }),
        )
        .await;
    assert!(s.is_success(), "{b}");
    voice_sub(&w, &bob).await;
    assert_eq!(
        events(&w, &bob, "voice.ready")[1]["calls"][0]["muted"],
        true
    );
}

/// v1h 4: the ring timer of an earlier call in the same DM does not cut a later ring short.
#[tokio::test]
async fn a_stale_ring_timer_does_not_time_out_a_later_call() {
    let settings = VoiceSettings {
        ring_timeout: Duration::from_millis(800),
        ..World::voice_settings()
    };
    let Some(w) = World::voice_timed(settings).await else {
        return;
    };
    let (alice, bob) = (w.user(), w.user());
    let cid = dm(&w, &alice, &bob).await;
    voice_sub(&w, &bob).await;
    start(&w, &alice, &cid, json!({})).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    leave(&w, &alice, &cid).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    start(&w, &alice, &cid, json!({})).await;
    // The first call's timer fires at 800 ms; the second ring runs until about 1000 ms.
    tokio::time::sleep(Duration::from_millis(650)).await;
    let timeouts = |w: &World| {
        events(w, &bob, "call.ring_stop")
            .iter()
            .filter(|e| e["reason"] == "timeout")
            .count()
    };
    assert_eq!(timeouts(&w), 0, "the later ring is still running");
    assert_eq!(live(&w, &alice, &cid).await["ringing"], json!([bob.fid]));
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(timeouts(&w), 1, "it times out on its own");
}

/// v1h 5: a call that ends while its ring is being sent leaves no ring behind.
#[tokio::test]
async fn a_ring_in_flight_when_the_call_is_cancelled_is_stopped_after_it() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let cid = dm(&w, &alice, &bob).await;
    voice_sub(&w, &bob).await;
    let gate = w.voice_events.gate_next("call.ring");
    let starting = start(&w, &alice, &cid, json!({}));
    let cancelling = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        leave(&w, &alice, &cid).await;
        gate.notify_one();
    };
    let ((s, b), ()) = tokio::join!(starting, cancelling);
    assert_eq!(s, StatusCode::OK, "{b}");
    let last = w
        .voice_events
        .of_session(&bob.fid, &bob.session)
        .into_iter()
        .map(|(t, _)| t)
        .rfind(|t| t == "call.ring" || t == "call.ring_stop");
    assert_eq!(last.as_deref(), Some("call.ring_stop"));
}

/// v1h 2: a connection that ended during its join starts no call.
#[tokio::test]
async fn a_join_ended_before_its_call_starts_leaves_no_call() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let cid = dm(&w, &alice, &bob).await;
    voice_sub(&w, &bob).await;
    voice_sub(&w, &alice).await;
    let gate = w.sfu.gate_add();
    let joining = call(&w, &alice, "POST", &cid, "/voice", Some(json!({})));
    let ending = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        leave(&w, &alice, &cid).await;
        gate.notify_one();
    };
    let ((s, b), ()) = tokio::join!(joining, ending);
    assert_eq!(s, StatusCode::NOT_FOUND, "{b}");
    let (s, _) = call(&w, &alice, "GET", &cid, "/call", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(events(&w, &bob, "call.ring").is_empty());
}

/// v1a 9: ringing a decliner or a missed actor again clears them from declined/missed, and a
/// decliner is rung again only once per decline interval.
#[tokio::test]
async fn re_ringing_clears_declined_and_missed_and_limits_decliners() {
    let settings = VoiceSettings {
        ring_interval: Duration::from_millis(100),
        decline_ring_interval: Duration::from_millis(1500),
        ring_timeout: Duration::from_millis(300),
        ..World::voice_settings()
    };
    let Some(w) = World::voice_timed(settings).await else {
        return;
    };
    let (alice, bob) = (w.user(), w.user());
    let cid = dm(&w, &alice, &bob).await;
    voice_sub(&w, &bob).await;
    start(&w, &alice, &cid, json!({})).await;
    call(&w, &bob, "POST", &cid, "/call/decline", None).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let ring = || call(&w, &alice, "POST", &cid, "/call/ring", Some(json!({})));
    let (s, b) = ring().await;
    assert_eq!(
        s,
        StatusCode::TOO_MANY_REQUESTS,
        "a decliner waits longer: {b}"
    );
    tokio::time::sleep(Duration::from_millis(1400)).await;
    let (s, b) = ring().await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["ringing"], json!([bob.fid]));
    assert_eq!(b["declined"], json!([]));
    // Missed, then rung again.
    wait_for(&w, &bob, "call.missed", Duration::from_secs(2))
        .await
        .expect("missed");
    let (s, b) = ring().await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["missed"], json!([]));
    assert_eq!(b["ringing"], json!([bob.fid]));
}

/// v1a 9: in a group DM, an actor who blocked the caller is not rung; the others are.
#[tokio::test]
async fn a_blocked_caller_does_not_ring_the_blocker_in_a_group_dm() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    w.get(&bob, "/mls/welcomes").await;
    w.get(&carol, "/mls/welcomes").await;
    let (s, g) = w
        .post(
            &alice,
            "/dms",
            json!({ "recipients": [bob.fid, carol.fid] }),
        )
        .await;
    assert!(s.is_success(), "{g}");
    let cid = g["id"].as_str().unwrap().to_owned();
    for u in [&bob, &carol] {
        let (s, b) = w.post(u, &format!("/dms/{cid}/accept"), json!({})).await;
        assert_eq!(s, StatusCode::OK, "{b}");
    }
    let group = w.make_group(&alice).await;
    w.join_roster(&group, &alice, 0).await;
    voice_sub(&w, &bob).await;
    voice_sub(&w, &carol).await;
    let (s, b) = w
        .put(&bob, &format!("/me/blocks/{}", alice.fid), json!({}))
        .await;
    assert!(s.is_success(), "{b}");
    let (s, b) = start(&w, &alice, &cid, json!({})).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["call"]["ringing"], json!([carol.fid]));
    assert!(events(&w, &bob, "call.ring").is_empty());
}

/// voice §2.3 step 2: a `dm` participant blocked by the other cannot join its call.
#[tokio::test]
async fn a_blocked_actor_cannot_join_the_dm_call() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let cid = dm(&w, &alice, &bob).await;
    let (s, b) = w
        .put(&bob, &format!("/me/blocks/{}", alice.fid), json!({}))
        .await;
    assert!(s.is_success(), "{b}");
    let (s, b) = start(&w, &alice, &cid, json!({})).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{b}");
    assert!(events(&w, &bob, "call.ring").is_empty());
}

// A server block ends the call of its people in a DM and stops the ring of one who is away.
#[tokio::test]
async fn a_blocked_servers_people_are_out_of_dm_calls_and_not_rung() {
    let w = world!();
    let evil = format!("evil-{:x}.test", rand::random::<u64>());
    let (alice, mallory) = (w.user(), w.user_on(&evil));
    let cid = dm(&w, &alice, &mallory).await;
    voice_sub(&w, &mallory).await;
    w.join_voice_hooks();
    let (s, b) = start(&w, &alice, &cid, json!({ "ring": false })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, b) = start(&w, &mallory, &cid, json!({})).await;
    assert_eq!(s, StatusCode::OK, "{b}");

    // A foreign actor is here with a foreign session.
    sqlx::query(
        "INSERT INTO foreign_sessions (id, fid, domain, session_id, cert_serial, token_hash, \
         created_at, expires_at, checked_at) \
         VALUES (gen_random_uuid(), $1, $2, $3, '7', $4, 0, 9999999999, 0)",
    )
    .bind(&mallory.fid)
    .bind(&evil)
    .bind(&mallory.session)
    .bind(mallory.token.as_bytes())
    .execute(&w.pool)
    .await
    .unwrap();
    harmony_server::federation::blocks::put(&w.state, &evil, true, None, "boss@example.org")
        .await
        .unwrap();
    let start_of = Instant::now();
    while live(&w, &alice, &cid).await["participants"] != json!([alice.fid]) {
        assert!(
            start_of.elapsed() < Duration::from_secs(2),
            "still in the call"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    w.voice_events.clear();
    let (s, b) = call(&w, &alice, "POST", &cid, "/call/ring", Some(json!({}))).await;
    assert!(s.is_success(), "{b}");
    assert!(events(&w, &mallory, "call.ring").is_empty(), "{b}");
}
