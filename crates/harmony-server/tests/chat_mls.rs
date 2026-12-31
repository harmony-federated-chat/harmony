// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::doc_markdown,
    clippy::assert_is_empty
)]

mod chat_support;

use axum::http::StatusCode;
use chat_support::{User, World, code};
use harmony_server::chat::{Target, b64u};
use serde_json::{Value, json};

fn blob(tag: &str) -> String {
    b64u(tag.as_bytes())
}

/// The newest `mls.reconcile` lease this device got.
fn reconcile_lease(w: &World, u: &User) -> Option<Value> {
    w.events.all().into_iter().rev().find_map(|(t, e)| match t {
        Target::Session(f, s) if f == u.fid && s == u.session && e.name == "mls.reconcile" => {
            Some(e.data)
        }
        _ => None,
    })
}

async fn commit(w: &World, u: &User, gid: &str, body: Value) -> (StatusCode, Value) {
    w.post(u, &format!("/mls/groups/{gid}/commits"), body).await
}

#[tokio::test]
async fn key_packages_upload_count_claim_and_last_resort() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let (status, body) = w
        .post(
            &alice,
            "/mls/key-packages",
            json!({ "key_packages": [blob("kp1"), blob("kp2")], "last_resort": blob("last") }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["count"], 2);
    let (_, count) = w.get(&alice, "/mls/key-packages/count").await;
    assert_eq!(
        (count["count"].as_i64(), count["last_resort"].as_bool()),
        (Some(2), Some(true))
    );
    let (status, _) = w
        .post(
            &alice,
            "/mls/key-packages",
            json!({ "key_packages": ["!!"] }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let many: Vec<String> = (0..99).map(|i| blob(&format!("k{i}"))).collect();
    let (status, body) = w
        .post(&alice, "/mls/key-packages", json!({ "key_packages": many }))
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::BAD_REQUEST, "LIMIT_REACHED")
    );
    // The first claims return regular packages, oldest first; then the last resort, repeatedly.
    let claim = |s: &str| json!({ "fid": alice.fid, "session_ids": [s] });
    let mut seen = Vec::new();
    for _ in 0..4 {
        let (status, body) = w
            .post(&bob, "/mls/key-packages/claim", claim(&alice.session))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        seen.push(body["items"][0]["key_package"].as_str().unwrap().to_owned());
    }
    assert_eq!(
        seen,
        vec![blob("kp1"), blob("kp2"), blob("last"), blob("last")]
    );
    assert!(
        !w.events
            .for_actor(&alice.fid, "mls.key_packages_low")
            .is_empty()
    );
    // Claims are per device; unknown or foreign actors are not found.
    let (_, none) = w
        .post(&bob, "/mls/key-packages/claim", json!({ "fid": bob.fid }))
        .await;
    assert!(none["items"].as_array().unwrap().is_empty());
    let (status, _) = w
        .post(
            &bob,
            "/mls/key-packages/claim",
            json!({ "fid": "x@other.example" }),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Rate limit: 20 per minute per target and claimer.
    let mut last = StatusCode::OK;
    for _ in 0..20 {
        last = w
            .post(&bob, "/mls/key-packages/claim", json!({ "fid": alice.fid }))
            .await
            .0;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    // Foreign actors cannot upload to this provider.
    let remote = w.user_on("other.example");
    let (status, _) = w
        .post(
            &remote,
            "/mls/key-packages",
            json!({ "key_packages": [blob("x")] }),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn devices_keeper_flag_and_retire() {
    let w = world!();
    let alice = w.user();
    let phone = w.device_of(&alice);
    w.get(&phone, "/mls/key-packages/count").await;
    let (status, body) = w
        .patch(
            &alice,
            &format!("/me/devices/{}", alice.session),
            json!({ "keeper": true, "client_hint": "Desktop" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["keeper"], true);
    let (_, list) = w.get(&phone, &format!("/mls/devices/{}", alice.fid)).await;
    assert_eq!(list["items"].as_array().unwrap().len(), 2);
    let named = |list: &Value| {
        list["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["client_hint"] == "Desktop")
    };
    assert!(named(&list), "{list}");
    // Anybody else learns which devices there are, not what they are called or how they got in.
    for other in [w.user(), w.user_on("other.example")] {
        let (status, seen) = w.get(&other, &format!("/mls/devices/{}", alice.fid)).await;
        assert_eq!(status, StatusCode::OK, "{seen}");
        for device in seen["items"].as_array().unwrap() {
            assert!(device["session_id"].is_string(), "{seen}");
            assert!(device["approved"].is_boolean(), "{seen}");
            for field in [
                "client_hint",
                "sign_in_method",
                "signed_in_at",
                "approver_session",
            ] {
                assert!(device[field].is_null(), "{field}: {seen}");
            }
        }
    }
    let (status, _) = w
        .post(
            &alice,
            &format!("/me/devices/{}/retire", phone.session),
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = w.get(&phone, "/mls/key-packages/count").await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "retired devices are cut off"
    );
    let (_, list) = w.get(&alice, &format!("/mls/devices/{}", alice.fid)).await;
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    let other = w.user();
    let (status, _) = w
        .post(
            &other,
            &format!("/me/devices/{}/retire", alice.session),
            json!({}),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "only the actor's own sessions"
    );
}

#[tokio::test]
async fn groups_need_a_lease_and_only_one_per_scope() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let lease = w.group_lease(&alice).unwrap();
    let group_id = b64u(&rand::random::<[u8; 16]>());
    let body = json!({ "group_id": group_id, "lease_id": lease, "group_info": blob("gi") });
    let (status, resp) = w.post(&bob, "/mls/groups", body.clone()).await;
    assert_eq!(
        (status, code(&resp)),
        (StatusCode::CONFLICT, "NOT_ENTITLED"),
        "someone else's lease"
    );
    let (status, resp) = w
        .post(
            &alice,
            "/mls/groups",
            json!({ "group_id": "short", "lease_id": lease, "group_info": blob("gi") }),
        )
        .await;
    assert_eq!(
        (status, code(&resp)),
        (StatusCode::BAD_REQUEST, "VALIDATION_FAILED")
    );
    let (status, resp) = w.post(&alice, "/mls/groups", body.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{resp}");
    assert_eq!(
        (resp["epoch"].as_i64(), resp["kind"].as_str()),
        (Some(0), Some("scope"))
    );
    let (status, resp) = w.post(&alice, "/mls/groups", body).await;
    assert_eq!(
        (status, code(&resp)),
        (StatusCode::CONFLICT, "NOT_ENTITLED"),
        "a lease works once"
    );
    assert!(!w.events.for_actor(&alice.fid, "channel.update").is_empty());
    let id = view["community"]["id"].as_str().unwrap();
    let (_, groups) = w
        .get(&alice, &format!("/mls/groups?community_id={id}"))
        .await;
    assert_eq!(groups["items"][0]["member"], true);
    let gid = groups["items"][0]["group"]["group_id"].as_str().unwrap();
    let (status, _) = w.get(&bob, &format!("/mls/groups/{gid}")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "outsiders do not see groups");
    let (status, _) = w.get(&bob, &format!("/mls/groups/{gid}/group-info")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // A private channel (a new scope) asks for its own group.
    let (_, ch) = w
        .post(&alice, &format!("/communities/{id}/channels"), json!({ "type": "text", "name": "secret", "overwrites": [{ "type": "role", "id": id, "allow": "0", "deny": "1" }], "inherit_overwrites": false }))
        .await;
    assert!(ch["group_id"].is_null());
    assert_ne!(w.group_lease(&alice).unwrap(), lease);
    let second = w.make_group(&alice).await;
    assert_ne!(second, gid);
}

#[tokio::test]
async fn a_kick_voids_the_group_needed_lease_of_the_removed_member() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    w.join(&alice, id, &bob).await;
    let lease = w.group_lease(&alice).unwrap();
    // As if the host had asked bob for the group instead.
    sqlx::query("UPDATE chat_leases SET device_fid = $2, device_session = $3 WHERE id = $1")
        .bind(&lease)
        .bind(&bob.fid)
        .bind(&bob.session)
        .execute(&w.pool)
        .await
        .unwrap();
    w.events.clear();
    w.delete(&alice, &format!("/communities/{id}/members/{}", bob.fid))
        .await;
    let next = w.group_lease(&alice).expect("alice is asked at once");
    assert_ne!(next, lease);
    let body = json!({ "group_id": b64u(&rand::random::<[u8; 16]>()), "lease_id": lease, "group_info": blob("gi") });
    let (status, resp) = w.post(&bob, "/mls/groups", body.clone()).await;
    assert_eq!(
        (status, code(&resp)),
        (StatusCode::CONFLICT, "NOT_ENTITLED"),
        "{resp}"
    );
    // A lease that the kick missed (made while it was under way) does not help him either.
    sqlx::query("UPDATE chat_leases SET used = false WHERE id = $1")
        .bind(&lease)
        .execute(&w.pool)
        .await
        .unwrap();
    let (status, resp) = w.post(&bob, "/mls/groups", body).await;
    assert_eq!(
        (status, code(&resp)),
        (StatusCode::CONFLICT, "NOT_ENTITLED"),
        "{resp}"
    );
}

#[tokio::test]
async fn commits_are_ordered_leased_and_deliver_welcomes() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    let gid = w.make_group(&alice).await;
    w.join(&alice, id, &bob).await;
    // Bob's device is entitled but not in the group: alice is leased to add him.
    let lease = reconcile_lease(&w, &alice).expect("a reconcile lease for alice");
    assert_eq!(lease["add"][0]["fid"], bob.fid);
    assert_eq!(lease["epoch"], 0);
    let lease_id = lease["lease_id"].as_str().unwrap();
    let add_bob = json!([{ "fid": bob.fid, "session_id": bob.session }]);
    let body = |epoch: i64, extra: Value| {
        let mut b = json!({ "epoch": epoch, "kind": "reconcile", "lease_id": lease_id, "commit": blob("c1"), "group_info": blob("gi1"), "welcome": blob("w1"), "added": add_bob });
        for (k, v) in extra.as_object().unwrap() {
            b[k] = v.clone();
        }
        b
    };
    let (status, resp) = commit(&w, &bob, &gid, body(0, json!({}))).await;
    assert_eq!(
        (status, code(&resp)),
        (StatusCode::CONFLICT, "NOT_ENTITLED"),
        "not the leased device"
    );
    let (status, resp) = commit(&w, &alice, &gid, body(5, json!({}))).await;
    assert_eq!(
        (status, code(&resp)),
        (StatusCode::CONFLICT, "COMMIT_CONFLICT")
    );
    assert_eq!(resp["details"]["current_epoch"], 0);
    let (status, resp) = commit(
        &w,
        &alice,
        &gid,
        body(
            0,
            json!({ "added": [{ "fid": carol.fid, "session_id": carol.session }] }),
        ),
    )
    .await;
    assert_eq!(
        (status, code(&resp)),
        (StatusCode::BAD_REQUEST, "INVALID_COMMIT"),
        "carol is not in the lease"
    );
    let (status, resp) = commit(&w, &alice, &gid, body(0, json!({ "welcome": null }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "adds need a welcome");
    let (status, resp2) = commit(&w, &alice, &gid, body(0, json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{resp2} {resp}");
    assert_eq!(resp2["epoch"], 1);
    let (status, resp) = commit(&w, &alice, &gid, body(0, json!({}))).await;
    assert_eq!(
        (status, code(&resp)),
        (StatusCode::CONFLICT, "COMMIT_CONFLICT"),
        "one commit per epoch"
    );
    // Delivery: commit event to both, welcome to bob, HTTP catch-up.
    assert!(!w.events.for_actor(&alice.fid, "mls.commit").is_empty());
    let got: Vec<_> = w
        .events
        .all()
        .into_iter()
        .filter(|(t, e)| {
            matches!(t, Target::Session(f, s) if *f == bob.fid && *s == bob.session)
                && e.name == "mls.welcome"
        })
        .collect();
    assert_eq!(got.len(), 1);
    let (_, welcomes) = w.get(&bob, "/mls/welcomes").await;
    assert_eq!(welcomes["items"][0]["epoch"], 1);
    let wid = welcomes["items"][0]["id"].as_str().unwrap();
    let (status, _) = w.delete(&bob, &format!("/mls/welcomes/{wid}")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, commits) = w
        .get(&bob, &format!("/mls/groups/{gid}/commits?after_epoch=0"))
        .await;
    assert_eq!(commits["items"][0]["epoch"], 1);
    assert_eq!(commits["items"][0]["sender"]["fid"], alice.fid);
    let (_, info) = w.get(&bob, &format!("/mls/groups/{gid}/group-info")).await;
    assert_eq!(info["epoch"], 1);
    // Sending now works for bob at epoch 1 only.
    let general = World::general(&view);
    let (status, _) = w
        .send_envelope(&bob, &general, &w.envelope(&bob, &general, &gid, 0))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, body) = w
        .send_envelope(&bob, &general, &w.envelope(&bob, &general, &gid, 1))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // Kicking bob leases alice again, this time with a removal.
    w.events.clear();
    w.delete(&alice, &format!("/communities/{id}/members/{}", bob.fid))
        .await;
    let lease = reconcile_lease(&w, &alice).expect("lease for the removal");
    assert_eq!(lease["remove"][0]["fid"], bob.fid);
    let (status, _) = w
        .send_envelope(&bob, &general, &w.envelope(&bob, &general, &gid, 1))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "the host stops serving a removed member at once"
    );
    let rm = json!({ "epoch": 1, "kind": "reconcile", "lease_id": lease["lease_id"], "commit": blob("c2"), "group_info": blob("gi2"), "removed": [{ "fid": bob.fid, "session_id": bob.session }] });
    let (status, resp) = commit(&w, &alice, &gid, rm).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    let (status, _) = w.get(&bob, &format!("/mls/groups/{gid}")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Updates change nobody.
    let upd =
        json!({ "epoch": 2, "kind": "update", "commit": blob("c3"), "group_info": blob("gi3") });
    let (status, resp) = commit(&w, &alice, &gid, upd).await;
    assert_eq!((status, resp["epoch"].as_i64()), (StatusCode::OK, Some(3)));
    let (status, resp) = commit(
        &w,
        &bob,
        &gid,
        json!({ "epoch": 3, "kind": "update", "commit": blob("x"), "group_info": blob("y") }),
    )
    .await;
    assert_eq!(
        (status, code(&resp)),
        (StatusCode::CONFLICT, "NOT_ENTITLED")
    );
}

#[tokio::test]
async fn external_joins_and_stale_leaf_reports() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    let gid = w.make_group(&alice).await;
    w.join(&alice, id, &bob).await;
    let join = |kind: &str| json!({ "epoch": 0, "kind": kind, "commit": blob("ext"), "group_info": blob("gi1"), "added": [{ "fid": bob.fid, "session_id": bob.session }] });
    let (status, resp) = commit(&w, &bob, &gid, join("external_join")).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    let (status, resp) = commit(&w, &bob, &gid, json!({ "epoch": 1, "kind": "external_join", "commit": blob("e"), "group_info": blob("g"), "added": [{ "fid": bob.fid, "session_id": bob.session }] })).await;
    assert_eq!(
        (status, code(&resp)),
        (StatusCode::BAD_REQUEST, "INVALID_COMMIT"),
        "members use resync"
    );
    let (status, resp) = commit(&w, &bob, &gid, json!({ "epoch": 1, "kind": "resync", "commit": blob("e"), "group_info": blob("g"), "added": [{ "fid": bob.fid, "session_id": bob.session }] })).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    let outsider = w.user();
    let (status, _) = commit(&w, &outsider, &gid, json!({ "epoch": 2, "kind": "external_join", "commit": blob("e"), "group_info": blob("g"), "added": [{ "fid": outsider.fid, "session_id": outsider.session }] })).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = w
        .post(
            &bob,
            &format!("/mls/groups/{gid}/stale-leaves"),
            json!({ "leaf_indices": [1] }),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (status, _) = w
        .post(
            &outsider,
            &format!("/mls/groups/{gid}/stale-leaves"),
            json!({ "leaf_indices": [1] }),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn application_messages_and_history_requests() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    let general = World::general(&view);
    let gid = w.make_group(&alice).await;
    // Alice writes while bob is not yet a member.
    for _ in 0..2 {
        w.send_envelope(&alice, &general, &w.envelope(&alice, &general, &gid, 0))
            .await;
    }
    w.join(&alice, id, &bob).await;
    w.join_roster(&gid, &bob, 0).await;
    // Bob asks for epoch 0 keys: READ_MESSAGE_HISTORY is in the defaults, so it is accepted;
    // a foreign channel is not found.
    let entries = json!([{ "group_id": gid, "epoch": 0 }]);
    let (status, req) = w
        .post(
            &bob,
            "/history/requests",
            json!({ "channel_id": general, "entries": entries }),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{req}");
    assert_eq!(req["accepted"].as_array().unwrap().len(), 1);
    let request_id = req["request_id"].as_str().unwrap();
    let asked: Vec<_> = w
        .events
        .all()
        .into_iter()
        .filter(|(t, e)| {
            matches!(t, Target::Session(f, s) if *f == alice.fid && *s == alice.session)
                && e.name == "history.request"
        })
        .collect();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].1.data["requester"]["fid"], bob.fid);
    // Alice answers with a targeted application message that fulfils the entry.
    let share = json!({
        "epoch": 0, "message": blob("history_share"),
        "recipients": [{ "fid": bob.fid, "session_id": bob.session }],
        "history_request_id": request_id,
        "fulfills": [{ "channel_id": general, "group_id": gid, "epoch": 0 }],
    });
    let (status, sent) = w
        .post(
            &alice,
            &format!("/mls/groups/{gid}/messages"),
            share.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{sent}");
    let update = w.events.for_actor(&bob.fid, "history.update");
    assert_eq!(update[0].data["pending"], 0);
    let (_, status_body) = w
        .get(&bob, &format!("/history/requests/{request_id}"))
        .await;
    assert_eq!(status_body["fulfilled"].as_array().unwrap().len(), 1);
    // Delivered only to the named device, available over HTTP until acknowledged.
    let (_, pending) = w.get(&bob, "/mls/messages").await;
    assert_eq!(pending["items"].as_array().unwrap().len(), 1);
    assert_eq!(pending["items"][0]["sender"]["fid"], alice.fid);
    let (_, mine) = w.get(&alice, "/mls/messages").await;
    assert!(mine["items"].as_array().unwrap().is_empty());
    let mid = pending["items"][0]["id"].as_str().unwrap();
    let (status, _) = w.delete(&bob, &format!("/mls/messages/{mid}")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, pending) = w.get(&bob, "/mls/messages").await;
    assert!(pending["items"].as_array().unwrap().is_empty());
    // Other targeted messages (a device sync, a request key) carry no history fields; null is
    // the same as leaving them out.
    let (status, sent) = w
        .post(
            &alice,
            &format!("/mls/groups/{gid}/messages"),
            json!({ "epoch": 0, "message": blob("device_sync"),
                    "recipients": [{ "fid": bob.fid, "session_id": bob.session }],
                    "history_request_id": null, "fulfills": null }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{sent}");
    // Broadcasts, non-members and stale epochs are refused.
    let (status, _) = w
        .post(
            &alice,
            &format!("/mls/groups/{gid}/messages"),
            json!({ "epoch": 0, "message": blob("m"), "recipients": [] }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = w.post(&alice, &format!("/mls/groups/{gid}/messages"), json!({ "epoch": 3, "message": blob("m"), "recipients": [{ "fid": bob.fid, "session_id": bob.session }] })).await;
    assert_eq!((status, code(&body)), (StatusCode::CONFLICT, "STALE_EPOCH"));
    // A request for keys the member may not have is denied.
    sqlx::query("UPDATE chat_roles SET permissions = 201344063 - 4 WHERE id = $1")
        .bind(id)
        .execute(&w.pool)
        .await
        .unwrap();
    let carol = w.user();
    w.join(&alice, id, &carol).await;
    let (status, req) = w
        .post(
            &carol,
            "/history/requests",
            json!({ "channel_id": general, "entries": entries }),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(
        req["denied"].as_array().unwrap().len(),
        1,
        "no READ_MESSAGE_HISTORY and no content since joining"
    );
    let (status, _) = w
        .post(
            &carol,
            "/history/requests",
            json!({ "channel_id": general, "entries": [] }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// E4 of the review: only entries of groups the channel has or had are passed on.
#[tokio::test]
async fn a_history_request_names_only_groups_of_the_channel() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let (id, general) = (
        view["community"]["id"].as_str().unwrap(),
        World::general(&view),
    );
    let own = w.make_group(&alice).await;
    w.join(&alice, id, &bob).await;
    w.join_roster(&own, &bob, 0).await;
    w.community(&alice, "Other").await;
    let other = w.make_group(&alice).await;
    let unknown = blob("nowhere");
    let entries: Vec<_> = [&own, &other, &unknown]
        .iter()
        .map(|g| json!({ "group_id": g, "epoch": 0 }))
        .collect();
    let body = json!({ "channel_id": general, "entries": entries });
    let (status, req) = w.post(&bob, "/history/requests", body).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{req}");
    assert_eq!(req["accepted"], json!([{ "group_id": own, "epoch": 0 }]));
    assert_eq!(req["denied"].as_array().unwrap().len(), 2);
}

/// A category's new overwrites give the channels that inherit them another group: they are told
/// too, or their clients would hold on to the old one.
#[tokio::test]
async fn a_categorys_channels_are_updated_with_its_overwrites() {
    let w = world!();
    let alice = w.user();
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    let path = format!("/communities/{id}/channels");
    let make = json!({ "type": "category", "name": "Staff" });
    let (_, category) = w.post(&alice, &path, make).await;
    let cat = category["id"].as_str().unwrap();
    let make = json!({ "type": "text", "name": "room", "parent_id": cat });
    let (_, room) = w.post(&alice, &path, make).await;
    let updates = |w: &World| {
        let events = w.events.for_actor(&alice.fid, "channel.update");
        events.iter().filter(|e| e.data["id"] == room["id"]).count()
    };
    let before = updates(&w);
    let deny = json!({ "overwrites": [{ "type": "role", "id": id, "allow": "0", "deny": "1" }] });
    let (status, body) = w.patch(&alice, &format!("/channels/{cat}"), deny).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(updates(&w), before + 1);
}

#[tokio::test]
async fn expired_group_leases_are_reissued_by_the_sweep() {
    let w = world_exclusive!();
    let alice = w.user();
    w.community(&alice, "Club").await;
    let first = w.group_lease(&alice).unwrap();
    sqlx::query("UPDATE chat_leases SET expires_at = 1 WHERE id = $1")
        .bind(&first)
        .execute(&w.pool)
        .await
        .unwrap();
    // No handle here: the sweep is reachable through the handle of the extension.
    let state = harmony_server::AppState::new(
        harmony_server::Config::from_sources(None, |n| match n {
            "HARMONY_DATABASE_URL" => Some(std::env::var("HARMONY_TEST_DATABASE_URL").unwrap()),
            "HARMONY_DOMAIN" => Some("example.org".into()),
            _ => None,
        })
        .unwrap(),
        w.pool.clone(),
    );
    let services = harmony_server::chat::ChatServices::new(&state)
        .with_auth(w.tokens.clone())
        .with_events(w.events.clone())
        .with_certs(w.certs.clone())
        .with_mls_policy(harmony_server::chat::MlsPolicy::Trusting)
        .with_device_approval(false);
    let (_, handle) = harmony_server::chat::extension_with_handle(&state, services);
    handle.sweep().await.unwrap();
    assert_ne!(
        w.group_lease(&alice).unwrap(),
        first,
        "another lease went out"
    );
}

#[tokio::test]
async fn the_sweeper_task_reissues_expired_leases_on_its_own() {
    let w = world_exclusive!();
    let alice = w.user();
    w.community(&alice, "Club").await;
    let first = w.group_lease(&alice).unwrap();
    sqlx::query("UPDATE chat_leases SET expires_at = 1 WHERE id = $1")
        .bind(&first)
        .execute(&w.pool)
        .await
        .unwrap();
    let state = harmony_server::AppState::new(
        harmony_server::Config::from_sources(None, |n| match n {
            "HARMONY_DATABASE_URL" => Some(std::env::var("HARMONY_TEST_DATABASE_URL").unwrap()),
            "HARMONY_DOMAIN" => Some("example.org".into()),
            _ => None,
        })
        .unwrap(),
        w.pool.clone(),
    );
    let services = harmony_server::chat::ChatServices::new(&state)
        .with_auth(w.tokens.clone())
        .with_events(w.events.clone())
        .with_certs(w.certs.clone())
        .with_mls_policy(harmony_server::chat::MlsPolicy::Trusting)
        .with_device_approval(false);
    let (_, handle) = harmony_server::chat::extension_with_handle(&state, services);
    let sweeper = handle.spawn_sweeper(std::time::Duration::from_millis(50));
    let mut reissued = false;
    for _ in 0..100 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        // Other tests share the database and may run the sweep first, so look at the lease
        // itself: the expired one is retired.
        let used: bool = sqlx::query_scalar("SELECT used FROM chat_leases WHERE id = $1")
            .bind(&first)
            .fetch_one(&w.pool)
            .await
            .unwrap();
        if used {
            reissued = true;
            break;
        }
    }
    sweeper.abort();
    assert!(reissued, "the sweeper did not run");
}

#[tokio::test]
async fn dm_groups_are_created_then_reconciled_with_the_other_devices() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    w.get(&bob, "/mls/welcomes").await; // bob's device becomes known
    let (_, dm) = w
        .post(&alice, "/dms", json!({ "recipients": [bob.fid] }))
        .await;
    let lease = w.events.all().into_iter().rev().find_map(|(t, e)| match t {
        Target::Session(f, s)
            if f == alice.fid && s == alice.session && e.name == "mls.group_needed" =>
        {
            Some(e.data)
        }
        _ => None,
    });
    assert_eq!(lease.as_ref().unwrap()["kind"], "dm");
    assert_eq!(lease.unwrap()["channel_id"], dm["id"]);
    let gid = w.make_group(&alice).await;
    // Bob's devices are added when he accepts, not before (spec §3.3.1).
    assert!(
        reconcile_lease(&w, &alice).is_none(),
        "nothing to add while bob is a request"
    );
    let (status, _) = w
        .post(
            &bob,
            &format!("/dms/{}/accept", dm["id"].as_str().unwrap()),
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let reconcile = reconcile_lease(&w, &alice).expect("a reconcile lease that adds bob");
    assert_eq!(reconcile["add"][0]["fid"], bob.fid);
    let (_, shown) = w.get(&alice, "/dms").await;
    assert_eq!(shown["items"][0]["group_id"], gid);
}

#[tokio::test]
async fn a_commit_voids_the_pending_leases_of_its_group() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    let gid = w.make_group(&alice).await;
    w.join(&alice, id, &bob).await;
    let stale = reconcile_lease(&w, &alice).expect("a lease for epoch 0");
    assert_eq!(stale["epoch"], 0);
    // Another commit wins the epoch (here an update), so the lease can never be used. It
    // must not keep the host from leasing the next change.
    let upd =
        json!({ "epoch": 0, "kind": "update", "commit": blob("c1"), "group_info": blob("gi1") });
    let (status, _) = commit(&w, &alice, &gid, upd).await;
    assert_eq!(status, StatusCode::OK);
    let fresh = reconcile_lease(&w, &alice).expect("a new lease");
    assert_eq!(fresh["epoch"], 1, "the lease of epoch 0 was voided");
    assert_ne!(fresh["lease_id"], stale["lease_id"]);
}

/// Puts `u` into the roster of `gid` (as a commit would have) without a pending welcome.
async fn in_roster(w: &World, gid: &str, u: &User) {
    w.join_roster(gid, u, 0).await;
}

#[tokio::test]
async fn a_retired_device_is_removed_at_once_by_a_member_device() {
    let w = world!();
    let alice = w.user();
    let phone = w.device_of(&alice);
    let bob = w.user();
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    let gid = w.make_group(&alice).await;
    w.join(&alice, id, &bob).await;
    // Alice's phone and bob are in the group; the earlier lease (to add them) is spent.
    for u in [&phone, &bob] {
        in_roster(&w, &gid, u).await;
    }
    sqlx::query("UPDATE chat_leases SET used = true WHERE group_id = $1")
        .bind(&gid)
        .execute(&w.pool)
        .await
        .unwrap();
    w.events.clear();
    // The session ended (logout, revocation): the host calls the handle, no HTTP request.
    sqlx::query("UPDATE chat_devices SET retired = true WHERE fid = $1 AND session_id = $2")
        .bind(&phone.fid)
        .bind(&phone.session)
        .execute(&w.pool)
        .await
        .unwrap();
    w.handle
        .device_retired(&phone.fid, &phone.session)
        .await
        .unwrap();
    let lease = reconcile_lease(&w, &alice)
        .or_else(|| reconcile_lease(&w, &bob))
        .expect("a member device is leased to remove the phone");
    assert_eq!(lease["remove"][0]["session_id"], phone.session);
    assert!(reconcile_lease(&w, &phone).is_none());
}

/// A device that signs out before the member that was to add it did so: that lease can do nothing
/// any more, and must not keep another signed-out device in the group until it expires.
#[tokio::test]
async fn a_lease_to_add_a_retired_device_does_not_hold_up_a_removal() {
    let w = world!();
    let alice = w.user();
    let (laptop, brief) = (w.device_of(&alice), w.device_of(&alice));
    let view = w.community(&alice, "Club").await;
    assert!(view["community"]["id"].is_string());
    let gid = w.make_group(&alice).await;
    in_roster(&w, &gid, &laptop).await;
    sqlx::query("UPDATE chat_leases SET used = true WHERE group_id = $1")
        .bind(&gid)
        .execute(&w.pool)
        .await
        .unwrap();
    w.get(&brief, "/mls/welcomes").await; // the new device becomes known
    w.handle.reconcile_actor(&alice.fid).await.unwrap();
    let adds = reconcile_lease(&w, &alice)
        .or_else(|| reconcile_lease(&w, &laptop))
        .expect("a lease to add the new device");
    assert_eq!(adds["add"][0]["session_id"], brief.session);
    w.events.clear();
    for device in [&brief, &laptop] {
        sqlx::query("UPDATE chat_devices SET retired = true WHERE fid = $1 AND session_id = $2")
            .bind(&device.fid)
            .bind(&device.session)
            .execute(&w.pool)
            .await
            .unwrap();
        w.handle
            .device_retired(&device.fid, &device.session)
            .await
            .unwrap();
    }
    let lease = reconcile_lease(&w, &alice).expect("a lease to remove the laptop");
    assert_eq!(lease["remove"][0]["session_id"], laptop.session);
    assert_eq!(lease["add"], json!([]));
}

/// A commit that lands between the host's look at the group and its lease must not leave a
/// lease for the epoch that is over: devices ignore it, and it holds up the next one.
#[tokio::test]
async fn a_commit_under_way_does_not_leave_a_lease_for_the_old_epoch() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    let gid = w.make_group(&alice).await;
    w.join(&alice, id, &bob).await;
    in_roster(&w, &gid, &bob).await;
    for sql in [
        "UPDATE chat_leases SET used = true WHERE group_id = $1",
        "UPDATE chat_devices SET retired = true WHERE (fid, session_id) IN \
         (SELECT fid, session_id FROM chat_group_members WHERE group_id = $1 AND fid = $2)",
    ] {
        let q = sqlx::query(sql).bind(&gid);
        let q = if sql.contains("$2") {
            q.bind(&bob.fid)
        } else {
            q
        };
        q.execute(&w.pool).await.unwrap();
    }
    w.events.clear();
    // The commit holds the group's row and has not ended yet.
    let mut tx = w.pool.begin().await.unwrap();
    sqlx::query("UPDATE chat_groups SET epoch = 1 WHERE group_id = $1")
        .bind(&gid)
        .execute(&mut *tx)
        .await
        .unwrap();
    let (retired, ()) = tokio::join!(w.handle.device_retired(&bob.fid, &bob.session), async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        tx.commit().await.unwrap();
    });
    retired.unwrap();
    let lease = reconcile_lease(&w, &alice).expect("alice is leased to remove bob");
    assert_eq!(lease["epoch"], 1);
    assert_eq!(lease["remove"][0]["session_id"], bob.session);
}

#[tokio::test]
async fn reconcile_leases_go_to_devices_that_joined_not_to_ones_with_a_pending_welcome() {
    let w = world!();
    let alice = w.user();
    let newer = w.device_of(&alice);
    let bob = w.user();
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    let gid = w.make_group(&alice).await;
    w.join(&alice, id, &bob).await;
    in_roster(&w, &gid, &newer).await;
    // The newer device was added but never processed its welcome; it was seen last.
    sqlx::query(
        "INSERT INTO chat_welcomes (id, group_id, epoch, fid, session_id, welcome, created_at) \
         VALUES ($4, $1, 1, $2, $3, 'x', 1)",
    )
    .bind(&gid)
    .bind(&newer.fid)
    .bind(&newer.session)
    .bind(format!("w-{}", newer.session))
    .execute(&w.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO chat_devices (fid, session_id, last_seen, created_at) VALUES ($1, $2, 9999999999999, 1) \
         ON CONFLICT (fid, session_id) DO UPDATE SET last_seen = 9999999999999",
    )
        .bind(&newer.fid)
        .bind(&newer.session)
        .execute(&w.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE chat_leases SET used = true WHERE group_id = $1")
        .bind(&gid)
        .execute(&w.pool)
        .await
        .unwrap();
    w.events.clear();
    w.handle.subscribe(&bob.fid, &bob.session).await.unwrap();
    assert!(reconcile_lease(&w, &newer).is_none(), "it has not joined");
}

#[tokio::test]
async fn a_group_lost_because_the_device_was_offline_is_asked_for_when_it_connects() {
    let w = world!();
    let alice = w.user();
    // The device has called the API but its gateway connection is not up yet (a client that
    // creates a community right after starting): the group_needed event reaches nobody.
    w.get(&alice, "/mls/welcomes").await;
    w.events.set_unreachable(&alice.fid, &alice.session, true);
    let view = w.community(&alice, "Club").await;
    assert!(w.group_lease(&alice).is_none(), "nobody could be asked");
    let id = view["community"]["id"].as_str().unwrap();
    let (_, groups) = w
        .get(&alice, &format!("/mls/groups?community_id={id}"))
        .await;
    assert_eq!(groups["items"], json!([]), "no group yet");

    // The gateway comes up and the device subscribes: the host asks again.
    w.events.set_unreachable(&alice.fid, &alice.session, false);
    w.handle
        .subscribe(&alice.fid, &alice.session)
        .await
        .unwrap();
    let gid = w.make_group(&alice).await;
    let (_, groups) = w
        .get(&alice, &format!("/mls/groups?community_id={id}"))
        .await;
    assert_eq!(groups["items"][0]["group"]["group_id"], gid);
}

#[tokio::test]
async fn a_personal_group_lost_because_the_device_was_offline_is_asked_for_when_it_connects() {
    let w = world!();
    let alice = w.user();
    // A client posts its first key packages (and its approval root) before its gateway
    // connection is up: the personal group's `mls.group_needed` reaches nobody.
    w.events.set_unreachable(&alice.fid, &alice.session, true);
    w.post(
        &alice,
        "/mls/key-packages",
        json!({ "key_packages": [b64u(b"kp-a")], "last_resort": b64u(b"lr-a") }),
    )
    .await;
    assert!(w.group_lease(&alice).is_none(), "nobody could be asked");

    // The device subscribes: the host sends the pending lease again, and the group can form.
    w.events.set_unreachable(&alice.fid, &alice.session, false);
    w.handle
        .subscribe(&alice.fid, &alice.session)
        .await
        .unwrap();
    let lease = w.group_lease(&alice).expect("asked again");
    let gid = w.make_group(&alice).await;
    let (_, groups) = w.get(&alice, "/mls/groups").await;
    assert_eq!(groups["items"][0]["group"]["group_id"], gid, "{groups}");

    // Once the group is there, connecting again asks for nothing.
    w.events.clear();
    w.handle
        .subscribe(&alice.fid, &alice.session)
        .await
        .unwrap();
    assert!(w.group_lease(&alice).is_none(), "{lease} was used");
}

/// How many events named `name` this device got.
fn count_to(w: &World, u: &User, name: &str) -> usize {
    w.events
        .all()
        .iter()
        .filter(|(t, e)| {
            matches!(t, Target::Session(f, s) if *f == u.fid && *s == u.session) && e.name == name
        })
        .count()
}

#[tokio::test]
async fn a_device_that_reconnects_gets_its_live_leases_again() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    let asked = w.group_lease(&alice).expect("asked for the group");
    // The page is reloaded before it made the group: the same lease comes again.
    w.events.clear();
    w.handle
        .subscribe(&alice.fid, &alice.session)
        .await
        .unwrap();
    assert_eq!(w.group_lease(&alice), Some(asked.clone()));
    let gid = w.make_group(&alice).await;
    w.join(&alice, id, &bob).await;
    let lease = reconcile_lease(&w, &alice).expect("a lease that adds bob");
    // And reloaded again, twice, before it committed.
    for _ in 0..2 {
        w.events.clear();
        w.handle
            .subscribe(&alice.fid, &alice.session)
            .await
            .unwrap();
        assert_eq!(count_to(&w, &alice, "mls.reconcile"), 1, "once a connect");
        // (That of her personal group is still open.)
        assert_ne!(w.group_lease(&alice).as_ref(), Some(&asked), "that is done");
        assert_eq!(
            reconcile_lease(&w, &alice).as_ref(),
            Some(&lease),
            "the same lease, not a longer one"
        );
    }
    // Nobody else gets it.
    w.events.clear();
    w.handle.subscribe(&bob.fid, &bob.session).await.unwrap();
    assert!(reconcile_lease(&w, &bob).is_none());
    // Used twice, it adds bob once: the epoch decides.
    let body = json!({ "epoch": 0, "kind": "reconcile", "lease_id": lease["lease_id"],
        "commit": blob("c1"), "group_info": blob("gi1"), "welcome": blob("w1"),
        "added": lease["add"] });
    let (status, resp) = commit(&w, &alice, &gid, body.clone()).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    let (status, resp) = commit(&w, &alice, &gid, body).await;
    assert_eq!(
        (status, code(&resp)),
        (StatusCode::CONFLICT, "COMMIT_CONFLICT")
    );
    // A used lease does not come again.
    w.events.clear();
    w.handle
        .subscribe(&alice.fid, &alice.session)
        .await
        .unwrap();
    assert!(reconcile_lease(&w, &alice).is_none());
}

#[tokio::test]
async fn the_lease_of_a_dm_group_comes_again_too() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    w.post(&alice, "/dms", json!({ "recipients": [bob.fid] }))
        .await;
    let asked = w.group_lease(&alice).expect("asked for the group");
    w.events.clear();
    w.handle
        .subscribe(&alice.fid, &alice.session)
        .await
        .unwrap();
    assert_eq!(w.group_lease(&alice), Some(asked));
}

/// A lease that lists a device which may not be added any more comes again, but does not let it
/// in; and a holder who may not commit any more gets none.
#[tokio::test]
async fn a_lease_that_comes_again_gives_no_more_than_the_host_allows_now() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    let gid = w.make_group(&alice).await;
    w.join(&alice, id, &bob).await;
    let lease = reconcile_lease(&w, &alice).expect("a lease that adds bob");
    sqlx::query("DELETE FROM chat_members WHERE community_id = $1 AND fid = $2")
        .bind(id)
        .bind(&bob.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    w.handle
        .subscribe(&alice.fid, &alice.session)
        .await
        .unwrap();
    let (status, resp) = commit(
        &w,
        &alice,
        &gid,
        json!({ "epoch": 0, "kind": "reconcile", "lease_id": lease["lease_id"],
            "commit": blob("c1"), "group_info": blob("gi1"), "welcome": blob("w1"),
            "added": lease["add"] }),
    )
    .await;
    assert_eq!(
        (status, code(&resp)),
        (StatusCode::BAD_REQUEST, "INVALID_COMMIT")
    );
    // A live lease of a device whose actor is not in the community.
    sqlx::query(
        "INSERT INTO chat_leases (id, kind, group_id, device_fid, device_session, epoch, expires_at) \
         VALUES ($1, 'reconcile', $2, $3, $4, 0, 9999999999999)",
    )
    .bind(format!("l-{}", carol.session))
    .bind(&gid)
    .bind(&carol.fid)
    .bind(&carol.session)
    .execute(&w.pool)
    .await
    .unwrap();
    w.handle
        .subscribe(&carol.fid, &carol.session)
        .await
        .unwrap();
    assert!(reconcile_lease(&w, &carol).is_none());
}

#[tokio::test]
async fn after_an_expired_lease_another_device_is_asked_first() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let phone = w.device_of(&alice);
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    let gid = w.make_group(&alice).await;
    // A lone device that let its lease expire is asked again: there is nobody else.
    w.join(&alice, id, &bob).await;
    let expire = async || {
        sqlx::query("UPDATE chat_leases SET expires_at = 1 WHERE group_id = $1 AND NOT used")
            .bind(&gid)
            .execute(&w.pool)
            .await
            .unwrap();
        w.events.clear();
        w.handle.reconcile_actor(&bob.fid).await.unwrap();
    };
    expire().await;
    assert!(reconcile_lease(&w, &alice).is_some());
    // The phone is in the group as well. Alice's first device is the one seen last.
    in_roster(&w, &gid, &phone).await;
    w.get(&phone, "/mls/welcomes").await;
    sqlx::query("UPDATE chat_devices SET last_seen = 9999999999999 WHERE session_id = $1")
        .bind(&alice.session)
        .execute(&w.pool)
        .await
        .unwrap();
    for asked in [&phone, &alice, &phone] {
        expire().await;
        for u in [&phone, &alice] {
            assert_eq!(
                reconcile_lease(&w, u).is_some(),
                u.session == asked.session,
                "they take turns"
            );
        }
    }
    // A device that committed is as good as any again.
    expire().await;
    let lease = reconcile_lease(&w, &alice).expect("alice's turn");
    w.join(&alice, id, &carol).await;
    let (status, resp) = commit(
        &w,
        &alice,
        &gid,
        json!({ "epoch": 0, "kind": "reconcile", "lease_id": lease["lease_id"],
            "commit": blob("c1"), "group_info": blob("gi1"), "welcome": blob("w1"),
            "added": lease["add"] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert!(
        reconcile_lease(&w, &alice).is_some_and(|l| l["add"][0]["fid"] == carol.fid),
        "alice's device was seen last and is asked before the phone"
    );
}

/// Whether `u` was told to join `gid` by itself.
fn told_to_join(w: &World, u: &User, gid: &str) -> bool {
    let told = w.events.for_actor(&u.fid, "mls.join_needed");
    told.iter().any(|e| e.data["group_id"] == gid)
}

#[tokio::test]
async fn a_member_that_lost_its_connection_does_not_keep_a_new_one_out() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let phone = w.device_of(&alice);
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    let gid = w.make_group(&alice).await;
    in_roster(&w, &gid, &phone).await;
    w.get(&phone, "/mls/welcomes").await;
    // Alice's first device is the one seen last, and gone a moment ago.
    sqlx::query("UPDATE chat_devices SET last_seen = 9999999999999 WHERE session_id = $1")
        .bind(&alice.session)
        .execute(&w.pool)
        .await
        .unwrap();
    w.events.set_away(&alice.fid, &alice.session, true);
    w.join(&alice, id, &bob).await;
    assert!(reconcile_lease(&w, &phone).is_some(), "it is connected");
    assert!(reconcile_lease(&w, &alice).is_none());
    assert!(!told_to_join(&w, &bob, &gid), "the phone adds him");

    // The phone goes as well, with the lease.
    w.events.set_away(&phone.fid, &phone.session, true);
    w.handle.reconcile_actor(&bob.fid).await.unwrap();
    assert!(told_to_join(&w, &bob, &gid));

    // No lease under way: one is kept for a device that may resume, and Bob is told at once.
    sqlx::query("UPDATE chat_leases SET used = true WHERE group_id = $1")
        .bind(&gid)
        .execute(&w.pool)
        .await
        .unwrap();
    w.events.clear();
    w.handle.reconcile_actor(&bob.fid).await.unwrap();
    assert!(reconcile_lease(&w, &alice).is_some());
    assert!(told_to_join(&w, &bob, &gid));
}

#[tokio::test]
async fn a_commit_is_delivered_also_when_its_sender_is_gone() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    let gid = w.make_group(&alice).await;
    w.join(&alice, id, &bob).await;
    let lease = reconcile_lease(&w, &alice).expect("a lease that adds bob");
    w.events.hold(Some("mls.commit"));
    let body = json!({ "epoch": 0, "kind": "reconcile", "lease_id": lease["lease_id"],
        "commit": blob("c1"), "group_info": blob("gi1"), "welcome": blob("w1"),
        "added": lease["add"] });
    // The page is reloaded while the host tells the others: the server drops the request.
    let stored = async {
        while w.events.waiting() == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    };
    tokio::select! {
        r = commit(&w, &alice, &gid, body) => panic!("answered: {r:?}"),
        () = stored => {}
    }
    w.events.hold(None);
    for _ in 0..200 {
        if count_to(&w, &bob, "mls.welcome") > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(count_to(&w, &bob, "mls.commit"), 1);
    assert_eq!(count_to(&w, &bob, "mls.welcome"), 1, "bob can read");
}

/// The id of the community's text channel.
fn general(view: &Value) -> &str {
    let mut all = view["channels"].as_array().unwrap().iter();
    all.find(|c| c["type"] == "text").unwrap()["id"]
        .as_str()
        .unwrap()
}

/// `u` uploads a key package, which looks at the channels without a group, while `change` is
/// made to `channel` by a transaction that ends half a second later.
async fn joins_during(w: &World, u: &User, channel: &str, change: &[(&str, &str)]) {
    let mut tx = w.pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM chat_channels WHERE id = $1 FOR NO KEY UPDATE")
        .bind(channel)
        .execute(&mut *tx)
        .await
        .unwrap();
    let uploading = w.post(
        u,
        "/mls/key-packages",
        json!({ "key_packages": [blob("kp")] }),
    );
    let ((status, resp), ()) = tokio::join!(uploading, async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        for (sql, value) in change {
            sqlx::query(sql)
                .bind(channel)
                .bind(value)
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
    });
    assert_eq!(status, StatusCode::OK, "{resp}");
}

/// A group that is made while another device joins stays the channel's group. The channel had
/// none any more, and nothing asked for one again before somebody connected.
#[tokio::test]
async fn a_group_made_while_a_device_joins_stays_with_its_channel() {
    let w = world!();
    let alice = w.user();
    let view = w.community(&alice, "Club").await;
    let channel = general(&view);
    let gid = b64u(&rand::random::<[u8; 16]>());
    joins_during(
        &w,
        &alice,
        channel,
        &[
            (
                "INSERT INTO chat_groups (group_id, kind, community_id, scope_id, group_info, \
                 created_at, last_commit_at) SELECT $2, 'scope', community_id, scope_id, 'Z2k', 1, 1 \
                 FROM chat_channels WHERE id = $1",
                &gid,
            ),
            ("UPDATE chat_channels SET group_id = $2 WHERE id = $1", &gid),
        ],
    )
    .await;
    let now: Option<String> =
        sqlx::query_scalar("SELECT group_id FROM chat_channels WHERE id = $1")
            .bind(channel)
            .fetch_one(&w.pool)
            .await
            .unwrap();
    assert_eq!(now.as_deref(), Some(gid.as_str()));
}

/// The scope is that of the overwrites the channel has when the scope is written: a channel that
/// is made private meanwhile does not get its open scope back.
#[tokio::test]
async fn a_channel_closed_while_a_device_joins_does_not_keep_the_open_scope() {
    let w = world!();
    let alice = w.user();
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    let channel = general(&view);
    let hidden = json!([{ "type": "role", "id": id, "allow": "0", "deny": "1" }]).to_string();
    let scope = || async {
        sqlx::query_scalar::<_, String>("SELECT scope_id FROM chat_channels WHERE id = $1")
            .bind(channel)
            .fetch_one(&w.pool)
            .await
            .unwrap()
    };
    let open = scope().await;
    let close = "UPDATE chat_channels SET inherit_overwrites = false, overwrites = $2::jsonb \
                 WHERE id = $1";
    joins_during(&w, &alice, channel, &[(close, &hidden)]).await;
    assert_ne!(scope().await, open);
}
