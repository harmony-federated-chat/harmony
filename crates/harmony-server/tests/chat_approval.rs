// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Device approval on the provider and the host (harmony-chat §4.2.7, §5.10.7): statements are
//! verified before they are stored, served to anyone, and only approved devices are in `D(g)`,
//! get leases and have their key packages handed out.

#![allow(clippy::too_many_lines)]

mod chat_support;

use axum::http::StatusCode;
use chat_support::{User, World, code};
use harmony_e2ee::approval::{ApprovalKind, ApprovalStatement};
use harmony_server::chat::{Target, b64u};
use serde_json::{Value, json};

fn now() -> u64 {
    u64::try_from(harmony_server::chat::now_ms()).unwrap()
}

fn root(u: &User) -> Value {
    serde_json::to_value(
        ApprovalStatement::sign(
            &u.key,
            &u.fid,
            ApprovalKind::Root,
            Some(&u.session),
            &u.key.verifying_key(),
            "first_device",
            now(),
        )
        .unwrap(),
    )
    .unwrap()
}

fn approval(by: &User, new: &User, via: &str) -> Value {
    approval_as(by, &by.fid, new, via)
}

/// A statement for `fid` signed with `by`'s key.
fn approval_as(by: &User, fid: &str, new: &User, via: &str) -> Value {
    serde_json::to_value(
        ApprovalStatement::sign(
            &by.key,
            fid,
            ApprovalKind::Device,
            Some(&new.session),
            &new.key.verifying_key(),
            via,
            now(),
        )
        .unwrap(),
    )
    .unwrap()
}

async fn publish(w: &World, u: &User, statements: Value) -> (StatusCode, Value) {
    w.post(u, "/me/approvals", json!({ "statements": statements }))
        .await
}

/// Publishes with the sensitive action proof the test worlds accept.
async fn publish_stepped(w: &World, u: &User, statements: Value) -> (StatusCode, Value) {
    let body = serde_json::to_vec(&json!({ "statements": statements })).unwrap();
    let (status, _, bytes) = w
        .raw(
            Some(u),
            "POST",
            "/me/approvals",
            Some("application/json"),
            body,
            &[("X-P2-Sensitive-Solution", "ok")],
        )
        .await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn get_public(w: &World, path: &str) -> (StatusCode, Value) {
    w.call(None, "GET", path, None).await
}

/// The newest `mls.reconcile` lease of a device.
fn reconcile_lease(w: &World, u: &User) -> Option<Value> {
    w.events.all().into_iter().rev().find_map(|(t, e)| match t {
        Target::Session(f, s) if f == u.fid && s == u.session && e.name == "mls.reconcile" => {
            Some(e.data)
        }
        _ => None,
    })
}

#[tokio::test]
async fn statements_are_verified_stored_and_served() {
    let Some(w) = World::approving().await else {
        return;
    };
    let alice = w.user();
    let phone = w.device_of(&alice);
    for u in [&alice, &phone] {
        w.get(u, "/mls/key-packages/count").await;
    }
    // Nobody is approved before the first device publishes the root.
    let (_, list) = w.get(&alice, &format!("/mls/devices/{}", alice.fid)).await;
    assert!(
        list["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|d| d["approved"] == false),
        "{list}"
    );
    let (status, body) = publish(&w, &alice, json!([root(&alice)])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["approved"], json!([alice.session]));
    // A second root needs `reset`.
    let (status, body) = publish(&w, &phone, json!([root(&phone)])).await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::CONFLICT, "ALREADY_EXISTS")
    );
    // A statement nobody approved can sign is refused, and so is one for another actor.
    let stranger = w.user();
    let forged = approval_as(&stranger, &alice.fid, &phone, "code");
    let (status, body) = publish(&w, &alice, json!([forged])).await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::BAD_REQUEST, "SIGNATURE_INVALID")
    );
    let mut other = approval(&alice, &phone, "code");
    other["fid"] = json!(stranger.fid);
    let (status, body) = publish(&w, &alice, json!([other])).await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::BAD_REQUEST, "VALIDATION_FAILED")
    );
    // An approval from the prompt is a sensitive action (core §6.6).
    let prompt = approval(&alice, &phone, "prompt");
    let (status, _) = publish(&w, &alice, json!([prompt.clone()])).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, body) = publish_stepped(&w, &alice, json!([prompt])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let approved = w.events.for_actor(&alice.fid, "device.approved");
    assert!(
        approved
            .iter()
            .any(|e| e.data["session_id"] == phone.session),
        "{approved:?}"
    );
    // Served without authentication: members on other servers verify them (§5.10.7).
    let (status, served) = get_public(&w, &format!("/approvals/{}", alice.fid)).await;
    assert_eq!(status, StatusCode::OK, "{served}");
    assert_eq!(served["items"].as_array().unwrap().len(), 2);
    let (_, list) = w.get(&alice, &format!("/mls/devices/{}", alice.fid)).await;
    assert!(
        list["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|d| d["approved"] == true),
        "{list}"
    );
    // Publishing the same statement again changes nothing.
    let (status, _) = publish(&w, &alice, json!([root(&alice)])).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = get_public(&w, "/approvals/x@other.example").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn unapproved_devices_get_no_group_lease_or_key_package() {
    let Some(w) = World::approving().await else {
        return;
    };
    let (alice, bob) = (w.user(), w.user());
    for u in [&alice, &bob] {
        w.get(u, "/mls/key-packages/count").await;
        assert_eq!(publish(&w, u, json!([root(u)])).await.0, StatusCode::OK);
    }
    let community = w.community(&alice, "Approvals").await;
    let community_id = community["community"]["id"].as_str().unwrap().to_owned();
    let gid = w.make_group(&alice).await;
    w.join(&alice, &community_id, &bob).await;
    let lease = reconcile_lease(&w, &alice).expect("a lease that adds bob");
    let add_bob = json!([{ "fid": bob.fid, "session_id": bob.session }]);
    let (status, body) = w
        .post(
            &alice,
            &format!("/mls/groups/{gid}/commits"),
            json!({ "epoch": lease["epoch"], "kind": "reconcile", "lease_id": lease["lease_id"],
                    "commit": b64u(b"c1"), "group_info": b64u(b"gi1"), "welcome": b64u(b"w1"),
                    "added": add_bob }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // A session the server made for alice, which none of her devices approved.
    let admin_made = w.device_of(&alice);
    w.post(
        &admin_made,
        "/mls/key-packages",
        json!({ "key_packages": [b64u(b"kp-x")], "last_resort": b64u(b"lr-x") }),
    )
    .await;
    let (_, groups) = w.get(&admin_made, "/mls/groups").await;
    assert!(groups["items"].as_array().unwrap().is_empty(), "{groups}");
    let (status, _) = w
        .get(&admin_made, &format!("/mls/groups/{gid}/group-info"))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, claimed) = w
        .post(&bob, "/mls/key-packages/claim", json!({ "fid": alice.fid }))
        .await;
    assert!(
        claimed["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["session_id"] != admin_made.session),
        "{claimed}"
    );
    if let Some(lease) = reconcile_lease(&w, &alice) {
        assert!(
            !lease["add"].to_string().contains(&admin_made.session),
            "{lease}"
        );
    }
    // Once alice's device approves it, a lease adds it.
    let (status, _) =
        publish_stepped(&w, &alice, json!([approval(&alice, &admin_made, "prompt")])).await;
    assert_eq!(status, StatusCode::OK);
    let adds: Vec<Value> = w
        .events
        .all()
        .into_iter()
        .filter_map(|(_, e)| (e.name == "mls.reconcile").then_some(e.data))
        .collect();
    assert!(
        adds.iter()
            .any(|l| l["add"].to_string().contains(&admin_made.session)),
        "{adds:?}"
    );
}

#[tokio::test]
async fn starting_fresh_is_a_sensitive_reset_that_unapproves_the_old_devices() {
    let Some(w) = World::approving().await else {
        return;
    };
    let alice = w.user();
    let fresh = w.device_of(&alice);
    for u in [&alice, &fresh] {
        w.get(u, "/mls/key-packages/count").await;
    }
    assert_eq!(
        publish(&w, &alice, json!([root(&alice)])).await.0,
        StatusCode::OK
    );
    let body = json!({ "statements": [root(&fresh)], "reset": true });
    let (status, _) = w.post(&fresh, "/me/approvals", body.clone()).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a reset needs the step-up"
    );
    let (status, _, bytes) = w
        .raw(
            Some(&fresh),
            "POST",
            "/me/approvals",
            Some("application/json"),
            serde_json::to_vec(&body).unwrap(),
            &[("X-P2-Sensitive-Solution", "ok")],
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let resets = w.events.for_actor(&alice.fid, "device.reset");
    assert!(
        resets.iter().any(|e| e.data["session_id"] == fresh.session),
        "{resets:?}"
    );
    let (_, list) = w.get(&fresh, &format!("/mls/devices/{}", alice.fid)).await;
    let approved: Vec<&Value> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["approved"] == true)
        .map(|d| &d["session_id"])
        .collect();
    assert_eq!(approved, [&json!(fresh.session)]);
}

/// A device from before approvals keeps its leaf only until its actor has an approved device:
/// members send nothing in a group that a device without approval is in (spec §4.2.7).
#[tokio::test]
async fn a_device_from_before_approvals_leaves_the_groups_once_its_actor_has_a_root() {
    let Some(w) = World::approving().await else {
        return;
    };
    let (alice, old) = (w.user(), w.user());
    for u in [&alice, &old] {
        w.get(u, "/mls/key-packages/count").await;
    }
    publish(&w, &alice, json!([root(&alice)])).await;
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    let gid = w.make_group(&alice).await;
    w.join(&alice, id, &old).await;
    w.join_roster(&gid, &old, 0).await;
    sqlx::query("UPDATE chat_devices SET legacy = true WHERE fid = $1")
        .bind(&old.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    w.handle
        .subscribe(&alice.fid, &alice.session)
        .await
        .unwrap();
    // Somebody new gives the host a reason to compare the group with its members.
    let lease = async || {
        sqlx::query("DELETE FROM chat_leases WHERE group_id = $1")
            .bind(&gid)
            .execute(&w.pool)
            .await
            .unwrap();
        w.events.clear();
        let carol = w.user();
        w.get(&carol, "/mls/key-packages/count").await;
        publish(&w, &carol, json!([root(&carol)])).await;
        w.join(&alice, id, &carol).await;
        reconcile_lease(&w, &alice).expect("a lease")
    };
    let removes_old = |lease: &Value| {
        let list = lease["remove"].as_array().unwrap();
        list.iter().any(|d| d["session_id"] == old.session.as_str())
    };
    assert!(!removes_old(&lease().await), "no root yet: it stays");
    let new = w.device_of(&old);
    w.get(&new, "/mls/key-packages/count").await;
    let (status, body) = publish(&w, &new, json!([root(&new)])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(removes_old(&lease().await), "it waits like a new device");
}
