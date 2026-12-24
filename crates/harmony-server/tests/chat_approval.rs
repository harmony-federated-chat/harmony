// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Device approval on the provider and the host (harmony-chat §4.2.7, §5.10.7): statements are
//! verified before they are stored, served to anyone, and only approved devices are in `D(g)`,
//! get leases and have their key packages handed out.

#![allow(clippy::too_many_lines)]

mod chat_support;

use axum::http::StatusCode;
use chat_support::{User, World, code};
use harmony_core::keys::SigningKey;
use harmony_e2ee::approval::{ApprovalKind, ApprovalStatement, Revocation, vault_approver_key};
use harmony_server::chat::{CertLookup, Target, b64u};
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
    post_stepped(w, u, json!({ "statements": statements })).await
}

async fn post_stepped(w: &World, u: &User, body: Value) -> (StatusCode, Value) {
    let body = serde_json::to_vec(&body).unwrap();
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
        // Cleared first: a lease given between the two would be lost with its event.
        w.events.clear();
        sqlx::query("DELETE FROM chat_leases WHERE group_id = $1")
            .bind(&gid)
            .execute(&w.pool)
            .await
            .unwrap();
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

// ---- revocations (§4.2.7) and who needs the step-up (§5.10.7) ----------------------

fn print(key: &SigningKey) -> [u8; 32] {
    key.verifying_key().fingerprint()
}

/// A device statement for `new`'s session, or a vault statement for `key` without one.
fn signed(by: &SigningKey, fid: &str, new: Option<&str>, key: &SigningKey, via: &str) -> Value {
    let kind = if new.is_some() {
        ApprovalKind::Device
    } else {
        ApprovalKind::Vault
    };
    let st = ApprovalStatement::sign(by, fid, kind, new, &key.verifying_key(), via, now());
    serde_json::to_value(st.unwrap()).unwrap()
}

fn hash(statement: &Value) -> [u8; 32] {
    serde_json::from_value::<ApprovalStatement>(statement.clone())
        .map(|s| s.hash())
        .or_else(|_| serde_json::from_value::<Revocation>(statement.clone()).map(|s| s.hash()))
        .unwrap()
        .unwrap()
}

/// `by` revokes `keys` under the root of `first`, and `keep` stays.
fn revocation(by: &User, first: &User, keys: &[[u8; 32]], keep: &[&Value]) -> Value {
    let keep: Vec<_> = keep.iter().map(|s| hash(s)).collect();
    let root = print(&first.key);
    let st = Revocation::sign(&by.key, &by.fid, &root, keys, &keep, "lost", now());
    serde_json::to_value(st.unwrap()).unwrap()
}

/// The session record a sign-in leaves, let in by the session of `by` with `method`.
async fn signed_in(w: &World, u: &User, method: &str, by: Option<&User>) {
    sqlx::query(
        "INSERT INTO sessions (id, actor_fid, oidc_iss, oidc_sub, session_id, token_hash, \
         id_cert_expires_at, sign_in_method, sign_in_approver) VALUES (gen_random_uuid(), $1, \
         'test', $1, $2, sha256($3::text::bytea), now() + interval '1 day', $4, \
         (SELECT id FROM sessions WHERE actor_fid = $1 AND session_id = $5))",
    )
    .bind(&u.fid)
    .bind(&u.session)
    .bind(&u.token)
    .bind(method)
    .bind(by.map(|b| &b.session))
    .execute(&w.pool)
    .await
    .unwrap();
}

async fn sign_out(w: &World, u: &User) {
    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE session_id = $1")
        .bind(&u.session)
        .execute(&w.pool)
        .await
        .unwrap();
}

/// An actor with its first device and `more` devices that one approved, all signed in; with the
/// statements that approve them.
async fn devices(w: &World, more: usize) -> (User, Vec<(User, Value)>) {
    let first = w.user();
    signed_in(w, &first, "browser", None).await;
    w.get(&first, "/mls/key-packages/count").await;
    let (status, body) = publish(w, &first, json!([root(&first)])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut out = Vec::new();
    for _ in 0..more {
        let u = w.device_of(&first);
        signed_in(w, &u, "browser", None).await;
        w.get(&u, "/mls/key-packages/count").await;
        let st = approval(&first, &u, "prompt");
        let (status, body) = publish_stepped(w, &first, json!([st.clone()])).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        out.push((u, st));
    }
    (first, out)
}

async fn served(w: &World, fid: &str) -> Vec<Value> {
    let (status, body) = get_public(w, &format!("/approvals/{fid}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["revocations"], true, "it says that it takes them");
    body["items"].as_array().unwrap().clone()
}

/// Whether the device may still use the chat routes.
async fn alive(w: &World, u: &User) -> bool {
    w.get(u, "/mls/key-packages/count").await.0 == StatusCode::OK
}

async fn approved(w: &World, u: &User) -> bool {
    sqlx::query_scalar("SELECT approved FROM chat_devices WHERE fid = $1 AND session_id = $2")
        .bind(&u.fid)
        .bind(&u.session)
        .fetch_one(&w.pool)
        .await
        .unwrap()
}

fn is(answer: &(StatusCode, Value), status: StatusCode, name: &str) {
    assert_eq!((answer.0, code(&answer.1)), (status, name), "{answer:?}");
}

const BAD: StatusCode = StatusCode::BAD_REQUEST;

#[tokio::test]
async fn a_revocation_is_served_and_ends_the_session_of_the_key() {
    let Some(w) = World::approving().await else {
        return;
    };
    let (alice, others) = devices(&w, 2).await;
    let (laptop, phone) = (&others[0].0, &others[1].0);
    w.post(
        laptop,
        "/mls/key-packages",
        json!({ "key_packages": [b64u(b"kp-x")], "last_resort": b64u(b"lr-x") }),
    )
    .await;
    sqlx::query(
        "INSERT INTO chat_request_keys (fid, key_id, issued_at, statement) \
         VALUES ($1, 'k', 1, '{}')",
    )
    .bind(&alice.fid)
    .execute(&w.pool)
    .await
    .unwrap();
    let revoke = revocation(phone, &alice, &[print(&laptop.key)], &[]);
    let (status, body) = publish_stepped(&w, phone, json!([revoke.clone()])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut left = vec![alice.session.clone(), phone.session.clone()];
    left.sort();
    assert_eq!(body["approved"], json!(left));
    assert_eq!(served(&w, &alice.fid).await.last(), Some(&revoke));

    assert!(!alive(&w, laptop).await, "the revoked device is signed out");
    assert!(alive(&w, phone).await && alive(&w, &alice).await);
    assert!(!approved(&w, laptop).await);
    let count = async |sql: &str| -> i64 {
        sqlx::query_scalar(sql)
            .bind(&alice.fid)
            .fetch_one(&w.pool)
            .await
            .unwrap()
    };
    let open = "SELECT count(*) FROM sessions WHERE actor_fid = $1 AND revoked_at IS NULL";
    assert_eq!(count(open).await, 2);
    let packages = "SELECT count(*) FROM chat_key_packages WHERE fid = $1";
    assert_eq!(count(packages).await, 0);
    let request_key = "SELECT count(*) FROM chat_request_keys WHERE fid = $1";
    assert_eq!(count(request_key).await, 0, "the lost device had it");
    let removed = w.events.for_actor(&alice.fid, "device.remove");
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].data["session_id"], laptop.session);

    // The same request once more, as after a lost answer.
    let (status, body) = publish_stepped(&w, phone, json!([revoke])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(served(&w, &alice.fid).await.len(), 4);

    // What the thief signs with the key approves nothing, whatever date it carries.
    let new = w.device_of(&alice);
    let forged = approval(laptop, &new, "prompt");
    let answer = publish_stepped(&w, &new, json!([forged])).await;
    is(&answer, BAD, "SIGNATURE_INVALID");
}

/// A date years ahead would make every later root an older one, for good.
#[tokio::test]
async fn statements_dated_in_the_future_are_refused() {
    let Some(w) = World::approving().await else {
        return;
    };
    let hours = |h: u64| now() + h * 3_600_000;
    let alice = w.user();
    let own = alice.key.verifying_key();
    let root_at = |at: u64| {
        let session = Some(alice.session.as_str());
        let via = "first_device";
        ApprovalStatement::sign(
            &alice.key,
            &alice.fid,
            ApprovalKind::Root,
            session,
            &own,
            via,
            at,
        )
        .unwrap()
    };
    let answer = publish(&w, &alice, json!([root_at(hours(25))])).await;
    is(&answer, BAD, "VALIDATION_FAILED");
    let (status, body) = publish(&w, &alice, json!([root_at(now())])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let vault = vault_approver_key(&[1; 32]);
    let vault_at = |at: u64| {
        let key = vault.verifying_key();
        ApprovalStatement::sign(
            &alice.key,
            &alice.fid,
            ApprovalKind::Vault,
            None,
            &key,
            "vault",
            at,
        )
        .unwrap()
    };
    let answer = publish_stepped(&w, &alice, json!([vault_at(hours(25))])).await;
    is(&answer, BAD, "VALIDATION_FAILED");
    // A clock that is some hours ahead does no harm.
    let (status, body) = publish_stepped(&w, &alice, json!([vault_at(hours(23))])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let root = print(&alice.key);
    let keys = [print(&vault)];
    let revoke =
        Revocation::sign(&alice.key, &alice.fid, &root, &keys, &[], "lost", hours(25)).unwrap();
    let answer = publish_stepped(&w, &alice, json!([revoke])).await;
    is(&answer, BAD, "VALIDATION_FAILED");
}

/// Two devices that revoke each other are both disputed for whoever sees both at once. The
/// server knows who was first, so the second one is refused.
#[tokio::test]
async fn the_later_revocation_of_a_revoked_key_is_refused() {
    let Some(w) = World::approving().await else {
        return;
    };
    let (alice, others) = devices(&w, 3).await;
    let [(thief, _), (phone, _), (tablet, _)] = others.as_slice() else {
        unreachable!()
    };
    let first = revocation(phone, &alice, &[print(&thief.key)], &[]);
    let (status, body) = publish_stepped(&w, phone, json!([first])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let before = served(&w, &alice.fid).await;
    // Posted from a session the thief still has.
    let later = revocation(thief, &alice, &[print(&phone.key)], &[]);
    let answer = publish_stepped(&w, tablet, json!([later])).await;
    is(&answer, BAD, "SIGNATURE_INVALID");
    assert_eq!(served(&w, &alice.fid).await, before);
    assert!(alive(&w, phone).await && approved(&w, phone).await);
}

#[tokio::test]
async fn a_revocation_must_take_something_away_and_leave_the_caller_approved() {
    let Some(w) = World::approving().await else {
        return;
    };
    let (alice, others) = devices(&w, 2).await;
    let [(phone, _), (old, _)] = others.as_slice() else {
        unreachable!()
    };
    let tablet = w.device_of(&alice);
    signed_in(&w, &tablet, "browser", None).await;
    assert!(alive(&w, &tablet).await);
    let by_phone = approval(phone, &tablet, "prompt");
    let (status, _) = publish_stepped(&w, phone, json!([by_phone.clone()])).await;
    assert_eq!(status, StatusCode::OK);
    let before = served(&w, &alice.fid).await;

    // A key nobody approved.
    let nothing = revocation(&alice, &alice, &[[7; 32]], &[]);
    let answer = publish_stepped(&w, &alice, json!([nothing])).await;
    is(&answer, BAD, "VALIDATION_FAILED");
    // The tablet drops the approval it stands on.
    let phones = [print(&phone.key)];
    let own_branch = revocation(&tablet, &alice, &phones, &[]);
    let answer = publish_stepped(&w, &tablet, json!([own_branch])).await;
    is(&answer, BAD, "SIGNATURE_INVALID");
    // The same with a signature that still counts afterwards.
    let by_backup = revocation(&alice, &alice, &phones, &[]);
    let answer = publish_stepped(&w, &tablet, json!([by_backup])).await;
    is(&answer, BAD, "VALIDATION_FAILED");
    // Two for the same key: the second takes nothing away.
    let olds = [print(&old.key)];
    let twice = json!([
        revocation(&alice, &alice, &olds, &[]),
        revocation(phone, &alice, &olds, &[])
    ]);
    let answer = publish_stepped(&w, &alice, twice).await;
    is(&answer, BAD, "VALIDATION_FAILED");
    assert_eq!(served(&w, &alice.fid).await, before);
    for u in [&alice, phone, &tablet, old] {
        assert!(alive(&w, u).await && approved(&w, u).await);
    }

    // The phone revokes the old device. Whoever revokes the phone has to keep that, or
    // those who come later would see the old device approved again.
    let of_old = revocation(phone, &alice, &olds, &[]);
    let (status, body) = publish_stepped(&w, phone, json!([of_old.clone()])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let forgets = revocation(&tablet, &alice, &phones, &[&by_phone]);
    let answer = publish_stepped(&w, &tablet, json!([forgets])).await;
    is(&answer, StatusCode::CONFLICT, "STALE_APPROVALS");
    assert!(alive(&w, phone).await);
    let keeps = revocation(&tablet, &alice, &phones, &[&by_phone, &of_old]);
    let (status, body) = publish_stepped(&w, &tablet, json!([keeps])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!alive(&w, phone).await && !approved(&w, old).await);
    assert!(approved(&w, &tablet).await, "it kept its own approval");

    // Its own sign-out may leave the caller unapproved. It keeps what it approved: the
    // revocations of the others stand on that too.
    let own = |keep: &[&Value]| revocation(&alice, &alice, &[print(&alice.key)], keep);
    let answer = publish(&w, &alice, json!([own(&[])])).await;
    is(&answer, StatusCode::CONFLICT, "STALE_APPROVALS");
    let own = own(&[&others[0].1, &others[1].1]);
    let (status, body) = publish(&w, &alice, json!([own])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!alive(&w, &alice).await);
}

#[tokio::test]
async fn all_statements_of_a_request_are_stored_or_none() {
    let Some(w) = World::approving().await else {
        return;
    };
    let (alice, others) = devices(&w, 1).await;
    let phone = &others[0].0;
    let before = served(&w, &alice.fid).await;
    let stranger = w.user();
    let new = w.device_of(&alice);
    let mixed = json!([
        revocation(&alice, &alice, &[print(&phone.key)], &[]),
        approval_as(&stranger, &alice.fid, &new, "prompt"),
    ]);
    let answer = publish_stepped(&w, &alice, mixed).await;
    is(&answer, BAD, "SIGNATURE_INVALID");
    assert_eq!(served(&w, &alice.fid).await, before);
    assert!(alive(&w, phone).await && approved(&w, phone).await);

    // Nor if the database fails on the way: here at the end of the sessions.
    sqlx::query(&format!(
        "CREATE FUNCTION {0}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
         IF NEW.fid = '{1}' AND NEW.retired THEN RAISE EXCEPTION 'no'; END IF; \
         RETURN NEW; END $$",
        phone.session, alice.fid
    ))
    .execute(&w.pool)
    .await
    .unwrap();
    sqlx::query(&format!(
        "CREATE TRIGGER {0} BEFORE UPDATE ON chat_devices FOR EACH ROW EXECUTE FUNCTION {0}()",
        phone.session
    ))
    .execute(&w.pool)
    .await
    .unwrap();
    let revoke = revocation(&alice, &alice, &[print(&phone.key)], &[]);
    let (status, _) = publish_stepped(&w, &alice, json!([revoke])).await;
    sqlx::query(&format!("DROP FUNCTION {} CASCADE", phone.session))
        .execute(&w.pool)
        .await
        .unwrap();
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(served(&w, &alice.fid).await, before);
    assert!(alive(&w, phone).await && approved(&w, phone).await);
    let open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sessions WHERE actor_fid = $1 AND revoked_at IS NULL",
    )
    .bind(&alice.fid)
    .fetch_one(&w.pool)
    .await
    .unwrap();
    assert_eq!(open, 2);
}

/// Stores `n` rows as they are, without the checks of the route.
async fn seed(w: &World, fid: &str, kind: &str, statement: &Value, n: i32) {
    sqlx::query(
        "INSERT INTO chat_device_approvals \
         (fid, kind, statement, signature_hash, issued_at, created_at) \
         SELECT $1, $2, $3, sha256(('seed' || md5($3) || i)::bytea), 0, 0 FROM generate_series(1, $4) i",
    )
    .bind(fid)
    .bind(kind)
    .bind(statement.to_string())
    .bind(n)
    .execute(&w.pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn neither_approvals_nor_revocations_can_push_the_others_out() {
    let Some(w) = World::approving().await else {
        return;
    };
    // 700 approvals: another one is refused, a revocation is not, and neither is a new root.
    let (alice, others) = devices(&w, 2).await;
    let mut junk = others[0].1.clone();
    junk["signer"] = json!(b64u(&[0; 32]));
    // Without the large fields, so that the number is reached before the size.
    junk["subject_key"] = json!("");
    junk["signature"] = json!("");
    seed(&w, &alice.fid, "device", &junk, 697).await;
    let new = w.device_of(&alice);
    let one_more = approval(&alice, &new, "prompt");
    let answer = publish_stepped(&w, &alice, json!([one_more])).await;
    is(&answer, BAD, "LIMIT_REACHED");
    let revoke = revocation(&alice, &alice, &[print(&others[0].0.key)], &[]);
    let (status, body) = publish_stepped(&w, &alice, json!([revoke])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let fresh = json!({ "statements": [root(&new)], "reset": true });
    let (status, body) = post_stepped(&w, &new, fresh).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["approved"], json!([new.session]));
    // The statements under the old root mean nothing any more and take up no place.
    assert_eq!(served(&w, &alice.fid).await.len(), 1);

    // One device may revoke 25 times: another one is refused, an approval is not, and neither is
    // the first one of another device.
    let (bob, others) = devices(&w, 3).await;
    let old: Vec<Value> = (0..25)
        .map(|n| revocation(&bob, &bob, &[print(&others[0].0.key), [n; 32]], &[]))
        .collect();
    for st in &old {
        seed(&w, &bob.fid, "revoke", st, 1).await;
    }
    let revoke = revocation(&bob, &bob, &[print(&others[1].0.key)], &[]);
    let answer = publish_stepped(&w, &bob, json!([revoke])).await;
    is(&answer, BAD, "LIMIT_REACHED");
    // The limit is the reason also if something else comes with it, which would not count now.
    let vault = signed(
        &bob.key,
        &bob.fid,
        None,
        &vault_approver_key(&[1; 32]),
        "vault",
    );
    let answer = publish_stepped(&w, &bob, json!([revoke, vault])).await;
    is(&answer, BAD, "LIMIT_REACHED");
    let new = w.device_of(&bob);
    let st = approval(&bob, &new, "prompt");
    let (status, body) = publish_stepped(&w, &bob, json!([st])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (phone, _) = &others[2];
    let mut keep: Vec<&Value> = others.iter().map(|(_, st)| st).collect();
    keep.push(&st);
    keep.extend(&old);
    let real = revocation(phone, &bob, &[print(&bob.key)], &keep);
    let (status, body) = publish_stepped(&w, phone, json!([real])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!alive(&w, &bob).await);
}

/// M1: a device that revoked as often as it may names the earlier keys again, and goes on. That
/// needs the step-up no more than the new key alone.
#[tokio::test]
async fn naming_the_earlier_keys_again_makes_room_and_needs_no_step_up() {
    let Some(w) = World::approving().await else {
        return;
    };
    let (alice, others) = devices(&w, 4).await;
    let key = |i: usize| print(&others[i].0.key);
    // There was a backup key, and it let in another device.
    let friend = w.device_of(&alice);
    signed_in(&w, &friend, "browser", None).await;
    w.get(&friend, "/mls/key-packages/count").await;
    let backup = vault_approver_key(&[1; 32]);
    let session = Some(&friend.session[..]);
    let by_backup = signed(&backup, &alice.fid, session, &friend.key, "recovery");
    let st = signed(&alice.key, &alice.fid, None, &backup, "vault");
    let answer = publish_stepped(&w, &alice, json!([st, by_backup])).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    let gone = [key(0), print(&backup)];
    let first = revocation(&alice, &alice, &gone, &[&by_backup]);
    let answer = publish_stepped(&w, &alice, json!([first])).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    for n in 1..25 {
        let st = revocation(&alice, &alice, &[[n; 32]], &[]);
        seed(&w, &alice.fid, "revoke", &st, 1).await;
    }
    sign_out(&w, &others[1].0).await;
    let alone = revocation(&alice, &alice, &[key(1)], &[]);
    is(
        &publish(&w, &alice, json!([alone])).await,
        BAD,
        "LIMIT_REACHED",
    );
    let mut named = vec![key(1), key(0), print(&backup)];
    named.extend((1..25).map(|n| [n; 32]));
    // Keeping less than before takes something away, which nobody has confirmed.
    let less = revocation(&alice, &alice, &named, &[]);
    assert_eq!(publish(&w, &alice, json!([less])).await.0, NO);
    assert!(approved(&w, &friend).await);
    let all = revocation(&alice, &alice, &named, &[&by_backup]);
    let answer = publish(&w, &alice, json!([all])).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    assert!(!approved(&w, &others[1].0).await && approved(&w, &friend).await);
    // There is room again, for others as well.
    let one = revocation(&alice, &alice, &[key(2)], &[]);
    let answer = publish_stepped(&w, &alice, json!([one])).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    assert!(approved(&w, &alice).await && approved(&w, &others[3].0).await);
}

/// What needs no step-up names the key of the session's certificate: a script in the client could
/// otherwise make a key of its own an approver.
#[tokio::test]
async fn without_the_step_up_the_key_is_that_of_the_certificate() {
    let Some(w) = World::approving().await else {
        return;
    };
    let foreign = SigningKey::from_test_seed([77; 32]);
    let alice = w.user();
    signed_in(&w, &alice, "browser", None).await;
    let phone = w.device_of(&alice);
    let with_root = |key: &SigningKey| {
        json!([
            root(&alice),
            signed(
                &alice.key,
                &alice.fid,
                Some(&phone.session),
                key,
                "migration"
            )
        ])
    };
    assert_eq!(
        publish(&w, &alice, with_root(&foreign)).await.0,
        NO,
        "migration"
    );
    let mut false_root = alice.clone();
    false_root.key = std::sync::Arc::new(foreign.clone());
    assert_eq!(
        publish(&w, &alice, json!([root(&false_root)])).await.0,
        NO,
        "root"
    );
    let (status, body) = publish(&w, &alice, with_root(&phone.key)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let vault = vault_approver_key(&[1; 32]);
    let st = signed(&alice.key, &alice.fid, None, &vault, "vault");
    assert_eq!(publish(&w, &alice, json!([st])).await.0, StatusCode::OK);
    let own = signed(
        &vault,
        &alice.fid,
        Some(&alice.session),
        &foreign,
        "recovery",
    );
    assert_eq!(
        publish(&w, &alice, json!([own])).await.0,
        NO,
        "the own session"
    );

    let let_in = w.device_of(&alice);
    signed_in(&w, &let_in, "new_device_link", Some(&alice)).await;
    let by_link = |key| {
        json!([signed(
            &alice.key,
            &alice.fid,
            Some(&let_in.session),
            key,
            "new_device_link"
        )])
    };
    assert_eq!(publish(&w, &alice, by_link(&foreign)).await.0, NO, "let in");
    let (status, body) = publish(&w, &alice, by_link(&let_in.key)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

const NO: StatusCode = StatusCode::UNAUTHORIZED;

/// E7: `via` is what the caller writes and decides nothing.
#[tokio::test]
async fn approving_a_device_needs_the_step_up_whatever_via_says() {
    let Some(w) = World::approving().await else {
        return;
    };
    let (alice, others) = devices(&w, 1).await;
    let phone = &others[0].0;
    let new = w.device_of(&alice);
    let vias = ["recovery", "passkey", "migration", "first_device", "code"];
    for via in vias
        .into_iter()
        .chain(["device_flow", "new_device_link", "x"])
    {
        let st = approval(&alice, &new, via);
        assert_eq!(publish(&w, &alice, json!([st])).await.0, NO, "{via}");
        // Nor if the new session posts it itself.
        let st = approval(&alice, &new, via);
        assert_eq!(publish(&w, &new, json!([st])).await.0, NO, "{via}");
    }

    // Let in by the caller's session, as the server's records say: none is needed.
    for method in ["device_flow", "new_device_link"] {
        let let_in = w.device_of(&alice);
        signed_in(&w, &let_in, method, Some(&alice)).await;
        let st = approval(phone, &let_in, method);
        assert_eq!(
            publish(&w, phone, json!([st])).await.0,
            NO,
            "not by the phone"
        );
        let st = approval(&alice, &let_in, "prompt");
        let (status, body) = publish(&w, &alice, json!([st])).await;
        assert_eq!(status, StatusCode::OK, "{method}: {body}");
    }
    // By an administrator's link: needed.
    let admins = w.device_of(&alice);
    signed_in(&w, &admins, "admin_link", Some(&alice)).await;
    let st = approval(&alice, &admins, "new_device_link");
    assert_eq!(publish(&w, &alice, json!([st])).await.0, NO);
}

#[tokio::test]
async fn the_vault_key_approves_only_the_callers_own_device_without_the_step_up() {
    let Some(w) = World::approving().await else {
        return;
    };
    let (alice, _) = devices(&w, 0).await;
    let vault = vault_approver_key(&[1; 32]);
    let st = signed(&alice.key, &alice.fid, None, &vault, "vault");
    let (status, body) = publish(&w, &alice, json!([st])).await;
    assert_eq!(status, StatusCode::OK, "the first backup: {body}");

    let new = w.device_of(&alice);
    let own = signed(&vault, &alice.fid, Some(&new.session), &new.key, "recovery");
    assert_eq!(publish(&w, &alice, json!([own.clone()])).await.0, NO);
    let (status, body) = publish(&w, &new, json!([own])).await;
    assert_eq!(status, StatusCode::OK, "recovery code: {body}");

    // Another vault key needs it, until the vault was deleted (which needs it) and made again.
    let other = |seed: u8| {
        let key = vault_approver_key(&[seed; 32]);
        json!([signed(&alice.key, &alice.fid, None, &key, "vault")])
    };
    assert_eq!(publish(&w, &alice, other(2)).await.0, NO);
    let make = async || {
        let body = json!({ "vault_id": harmony_server::chat::ulid(), "wrappers": [] });
        w.post(&alice, "/vault", body).await.0
    };
    // No vault was stored in this test so far; the key above counts for the one made now.
    sqlx::query("INSERT INTO chat_vaults (fid, vault_id, created_at) VALUES ($1, 'v', 1)")
        .bind(&alice.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    assert_eq!(publish(&w, &alice, other(2)).await.0, NO);
    let (status, ..) = w
        .raw(
            Some(&alice),
            "DELETE",
            "/vault",
            None,
            Vec::new(),
            &[("X-P2-Sensitive-Solution", "ok")],
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    assert_eq!(make().await, StatusCode::CREATED);
    // Two at once are not "the first one".
    let two = json!([other(2)[0], other(3)[0]]);
    assert_eq!(publish(&w, &alice, two).await.0, NO);
    let (status, body) = publish(&w, &alice, other(2)).await;
    assert_eq!(status, StatusCode::OK, "a new backup: {body}");
    assert_eq!(publish(&w, &alice, other(3)).await.0, NO);
    let (status, _) = publish_stepped(&w, &alice, other(3)).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn revoking_needs_the_step_up_unless_the_session_has_ended() {
    let Some(w) = World::approving().await else {
        return;
    };
    let (alice, others) = devices(&w, 4).await;
    let key = |i: usize| print(&others[i].0.key);
    let vault = vault_approver_key(&[1; 32]);
    let st = signed(&alice.key, &alice.fid, None, &vault, "vault");
    assert_eq!(publish(&w, &alice, json!([st])).await.0, StatusCode::OK);
    let revoke = |keys: &[[u8; 32]]| json!([revocation(&alice, &alice, keys, &[])]);

    assert_eq!(
        publish(&w, &alice, revoke(&[key(0)])).await.0,
        NO,
        "signed in"
    );
    sign_out(&w, &others[0].0).await;
    let mixed = revoke(&[key(0), key(1)]);
    assert_eq!(publish(&w, &alice, mixed).await.0, NO, "one is signed in");
    let vaults = revoke(&[key(0), print(&vault)]);
    assert_eq!(publish(&w, &alice, vaults).await.0, NO, "the backup key");
    let unknown = revoke(&[key(0), [7; 32]]);
    assert_eq!(publish(&w, &alice, unknown).await.0, NO, "an unknown key");
    let (status, body) = publish(&w, &alice, revoke(&[key(0)])).await;
    assert_eq!(status, StatusCode::OK, "ended: {body}");

    // A statement that names another device's key for the caller's session (it needs the
    // step-up) does not make that key the caller's own.
    let victim = &others[3].0;
    let false_own = signed(&vault, &alice.fid, Some(&alice.session), &victim.key, "x");
    let (status, body) = publish_stepped(&w, &alice, json!([false_own])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(publish(&w, &alice, revoke(&[key(3)])).await.0, NO);

    // An expired session has ended too. Its own key and ended ones go together.
    sqlx::query("UPDATE sessions SET id_cert_expires_at = now() WHERE session_id = $1")
        .bind(&others[1].0.session)
        .execute(&w.pool)
        .await
        .unwrap();
    let (phone, keep) = (&others[2].0, &others[2].1);
    let own = revocation(phone, &alice, &[key(2), key(1)], &[keep]);
    let (status, body) = publish(&w, phone, json!([own])).await;
    assert_eq!(status, StatusCode::OK, "its own sign-out: {body}");
    assert!(!alive(&w, phone).await);
}

/// The devices from before approvals, and the first device with its vault key.
#[tokio::test]
async fn the_statements_with_the_first_root_need_no_step_up() {
    let Some(w) = World::approving().await else {
        return;
    };
    let alice = w.user();
    let (phone, vault) = (w.device_of(&alice), vault_approver_key(&[1; 32]));
    let all = json!([
        root(&alice),
        approval(&alice, &phone, "migration"),
        signed(&alice.key, &alice.fid, None, &vault, "vault"),
    ]);
    let (status, body) = publish(&w, &alice, all).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["approved"].as_array().unwrap().len(), 2);
}

/// Migration 0244 on a database with statements in it.
#[tokio::test]
async fn the_migration_keeps_the_statements_and_allows_revocations() {
    use sqlx::Connection as _;
    let Ok(url) = std::env::var("HARMONY_TEST_DATABASE_URL") else {
        return;
    };
    let mut db = sqlx::PgConnection::connect(&url).await.unwrap();
    let schema = format!("mig_{:x}", rand::random::<u64>());
    for sql in [
        format!("CREATE SCHEMA {schema}"),
        format!("SET search_path TO {schema}"),
    ] {
        sqlx::raw_sql(&sql).execute(&mut db).await.unwrap();
    }
    let insert = |kind: &str| {
        format!(
            "INSERT INTO chat_device_approvals (fid, kind, statement, signature_hash, issued_at, \
             created_at) VALUES ('a@b.c', '{kind}', '{{}}', '{kind}', 1, 1)"
        )
    };
    for m in sqlx::migrate!("./migrations").iter() {
        if m.version == 244 {
            for kind in ["root", "device", "vault"] {
                sqlx::raw_sql(&insert(kind)).execute(&mut db).await.unwrap();
            }
            assert!(
                sqlx::raw_sql(&insert("revoke"))
                    .execute(&mut db)
                    .await
                    .is_err()
            );
        }
        sqlx::raw_sql(&m.sql).execute(&mut db).await.unwrap();
    }
    sqlx::raw_sql(&insert("revoke"))
        .execute(&mut db)
        .await
        .unwrap();
    assert!(sqlx::raw_sql(&insert("x")).execute(&mut db).await.is_err());
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM chat_device_approvals")
        .fetch_one(&mut db)
        .await
        .unwrap();
    assert_eq!(n, 4);
    let drop = format!("DROP SCHEMA {schema} CASCADE");
    sqlx::raw_sql(&drop).execute(&mut db).await.unwrap();
}

// ---- the backup key is replaced (§4.9.4) --------------------------------------------

async fn delete_backup(w: &World, u: &User) -> StatusCode {
    let proof = [("X-P2-Sensitive-Solution", "ok")];
    (w.raw(Some(u), "DELETE", "/vault", None, Vec::new(), &proof)
        .await)
        .0
}

/// The body of `POST /vault` for the vault key `seed`.
fn new_vault(id: &str, seed: Option<u8>) -> Value {
    let mut body = json!({ "vault_id": id, "wrappers": [] });
    if let Some(seed) = seed {
        body["approver"] = b64u(&print(&vault_approver_key(&[seed; 32]))).into();
    }
    body
}

fn wrapper(id: &str, vault: Option<&str>) -> Value {
    let mut w = json!({
        "id": id, "kind": "recovery", "nonce": b64u(&[1; 24]), "wrapped_key": b64u(&[2; 48]),
    });
    if let Some(vault) = vault {
        w["vault_id"] = vault.into();
    }
    w
}

fn records(vault: Option<&str>) -> Value {
    let mut body = json!({ "records": [{
        "id": harmony_server::chat::ulid(), "nonce": b64u(&[3; 24]), "ciphertext": b64u(&[4; 100]),
    }] });
    if let Some(vault) = vault {
        body["vault_id"] = vault.into();
    }
    body
}

/// Registers the vault key `seed` and makes its vault `id`, with a record and maybe a wrapper.
async fn backup(w: &World, u: &User, id: &str, seed: u8, named: bool, wrapped: bool) -> Value {
    let key = vault_approver_key(&[seed; 32]);
    let st = signed(&u.key, &u.fid, None, &key, "vault");
    let answer = publish_stepped(w, u, json!([st.clone()])).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    let answer = w
        .post(u, "/vault", new_vault(id, named.then_some(seed)))
        .await;
    assert_eq!(answer.0, StatusCode::CREATED, "{answer:?}");
    fill(w, u, id, wrapped).await;
    st
}

async fn fill(w: &World, u: &User, id: &str, wrapped: bool) {
    if wrapped {
        let wid = harmony_server::chat::ulid();
        let path = format!("/vault/wrappers/{wid}");
        let answer = w.put(u, &path, wrapper(&wid, Some(id))).await;
        assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    }
    let answer = w.post(u, "/vault/records", records(Some(id))).await;
    assert_eq!(answer.0, StatusCode::NO_CONTENT, "{answer:?}");
}

/// `alice` reports `lost` and puts the vault key `new` in place of `old`.
async fn replace_key(w: &World, alice: &User, lost: Option<&User>, old: u8, new: u8) -> Value {
    let key = vault_approver_key(&[new; 32]);
    let mut gone = vec![print(&vault_approver_key(&[old; 32]))];
    gone.extend(lost.map(|u| print(&u.key)));
    let st = signed(&alice.key, &alice.fid, None, &key, "vault");
    let body = json!([revocation(alice, alice, &gone, &[]), st]);
    let answer = publish_stepped(w, alice, body).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    answer.1
}

const IDS: [&str; 3] = [
    "01HZZZZZZZZZZZZZZZZZZZZZZ1",
    "01HZZZZZZZZZZZZZZZZZZZZZZ2",
    "01HZZZZZZZZZZZZZZZZZZZZZZ3",
];

#[tokio::test]
async fn a_vault_whose_key_is_revoked_is_frozen_and_stays_readable() {
    let Some(w) = World::approving().await else {
        return;
    };
    for named in [true, false] {
        let (alice, more) = devices(&w, 1).await;
        let lost = &more[0].0;
        backup(&w, &alice, IDS[0], 1, named, true).await;
        let (_, before) = w.get(&alice, "/vault").await;
        let mut fields: Vec<_> = before.as_object().unwrap().keys().cloned().collect();
        fields.sort();
        assert_eq!(
            fields,
            ["record_count", "vault_id", "wrappers"],
            "nothing new while nothing is frozen"
        );
        replace_key(&w, &alice, Some(lost), 1, 2).await;

        let (status, vault) = w.get(&alice, "/vault").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            (&vault["vault_id"], &vault["frozen"]),
            (&json!(IDS[0]), &json!(true))
        );
        assert_eq!(vault["wrappers"].as_array().unwrap().len(), 1);
        assert_eq!(vault["frozen_vaults"][0]["vault_id"], IDS[0]);
        let refused = async |vault: Option<&str>| {
            let wid = harmony_server::chat::ulid();
            let path = format!("/vault/wrappers/{wid}");
            let put = w.put(&alice, &path, wrapper(&wid, vault)).await;
            is(&put, StatusCode::CONFLICT, "VAULT_REPLACED");
            let post = w.post(&alice, "/vault/records", records(vault)).await;
            is(&post, StatusCode::CONFLICT, "VAULT_REPLACED");
        };
        refused(Some(IDS[0])).await;
        refused(None).await;

        // The new one next to it. Its key is not the revoked one, and there is only one.
        let again = w.post(&alice, "/vault", new_vault(IDS[1], Some(1))).await;
        is(&again, StatusCode::CONFLICT, "VAULT_REPLACED");
        let made = w.post(&alice, "/vault", new_vault(IDS[1], Some(2))).await;
        assert_eq!(made.0, StatusCode::CREATED, "{made:?}");
        let third = w.post(&alice, "/vault", new_vault(IDS[2], None)).await;
        is(&third, StatusCode::CONFLICT, "ALREADY_EXISTS");
        fill(&w, &alice, IDS[1], true).await;
        fill(&w, &alice, IDS[1], false).await;
        // Whoever does not say for which vault may mean the old one.
        refused(Some(IDS[0])).await;
        refused(None).await;

        let (_, vault) = w.get(&alice, "/vault").await;
        assert_eq!(vault["vault_id"], IDS[1]);
        assert_eq!(vault["record_count"], 2);
        assert!(vault.get("frozen").is_none());
        let frozen = vault["frozen_vaults"].as_array().unwrap();
        assert_eq!(frozen.len(), 1);
        assert_eq!(frozen[0]["record_count"], 1);
        assert_eq!(frozen[0]["wrappers"].as_array().unwrap().len(), 1);
        assert!(frozen[0]["frozen_at"].is_i64() && frozen[0]["finished_at"].is_null());
        let wid = frozen[0]["wrappers"][0]["id"].as_str().unwrap();
        let gone = w.delete(&alice, &format!("/vault/wrappers/{wid}")).await;
        is(&gone, StatusCode::CONFLICT, "VAULT_REPLACED");
        for (query, n) in [(String::new(), 2), (format!("?vault_id={}", IDS[0]), 1)] {
            let (_, found) = w.get(&alice, &format!("/vault/records{query}")).await;
            assert_eq!(found["items"].as_array().unwrap().len(), n, "{query}");
        }
        let other = format!("/vault/records?vault_id={}", IDS[2]);
        assert_eq!(w.get(&alice, &other).await.0, StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn a_vault_is_only_frozen_with_its_own_key() {
    let Some(w) = World::approving().await else {
        return;
    };
    let (alice, more) = devices(&w, 1).await;
    // A key left over from a vault that was deleted, and the one of the vault there is.
    let left = vault_approver_key(&[7; 32]);
    let st = signed(&alice.key, &alice.fid, None, &left, "vault");
    assert_eq!(
        publish_stepped(&w, &alice, json!([st])).await.0,
        StatusCode::OK
    );
    backup(&w, &alice, IDS[0], 1, true, true).await;
    let gone = json!([revocation(
        &alice,
        &alice,
        &[print(&left), print(&more[0].0.key)],
        &[]
    )]);
    assert_eq!(publish_stepped(&w, &alice, gone).await.0, StatusCode::OK);
    let (_, vault) = w.get(&alice, "/vault").await;
    assert!(vault.get("frozen").is_none(), "its key still counts");
    replace_key(&w, &alice, None, 1, 2).await;
    assert_eq!(w.get(&alice, "/vault").await.1["frozen"], true);

    // One whose key the server was not told, next to a key left over: the request names it.
    let (bob, _) = devices(&w, 0).await;
    let st = signed(&bob.key, &bob.fid, None, &left, "vault");
    assert_eq!(
        publish_stepped(&w, &bob, json!([st])).await.0,
        StatusCode::OK
    );
    backup(&w, &bob, IDS[0], 1, false, true).await;
    let revoke = |seed: u8| revocation(&bob, &bob, &[print(&vault_approver_key(&[seed; 32]))], &[]);
    let body = json!({ "statements": [revoke(1)], "freeze": IDS[0] });
    let answer = post_stepped(&w, &bob, body).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    assert_eq!(w.get(&bob, "/vault").await.1["frozen"], true);
}

#[tokio::test]
async fn a_vault_key_that_was_revoked_is_never_registered_again() {
    let Some(w) = World::approving().await else {
        return;
    };
    let (alice, _) = devices(&w, 0).await;
    backup(&w, &alice, IDS[0], 1, true, true).await;
    replace_key(&w, &alice, None, 1, 2).await;
    // Everything is lost, a new device starts fresh: the revocation is not served any more.
    let new = w.device_of(&alice);
    signed_in(&w, &new, "browser", None).await;
    w.get(&new, "/mls/key-packages/count").await;
    let body = json!({ "statements": [root(&new)], "reset": true });
    assert_eq!(post_stepped(&w, &new, body).await.0, StatusCode::OK);
    assert_eq!(served(&w, &alice.fid).await.len(), 1);
    let vault = |seed: u8| {
        let key = vault_approver_key(&[seed; 32]);
        json!([signed(&new.key, &new.fid, None, &key, "vault")])
    };
    let again = publish_stepped(&w, &new, vault(1)).await;
    is(&again, StatusCode::CONFLICT, "VAULT_REPLACED");
    // Nor by an older client that made its vault with it.
    let made = w.post(&new, "/vault", new_vault(IDS[1], Some(1))).await;
    is(&made, StatusCode::CONFLICT, "VAULT_REPLACED");
    assert_eq!(publish(&w, &new, vault(3)).await.0, StatusCode::OK);
    let made = w.post(&new, "/vault", new_vault(IDS[1], Some(3))).await;
    assert_eq!(made.0, StatusCode::CREATED, "{made:?}");
    // A key next to that of the vault needs the step-up, though it is newer than the vault.
    assert_eq!(publish(&w, &new, vault(4)).await.0, NO);
}

/// M2: the user chose "Later": the new key counts and has no vault yet. No session can put one of
/// its own in its place.
#[tokio::test]
async fn while_the_new_key_waits_nobody_plants_another_one() {
    let Some(w) = World::approving().await else {
        return;
    };
    let (alice, others) = devices(&w, 1).await;
    let phone = &others[0].0;
    backup(&w, &alice, IDS[0], 1, true, true).await;
    replace_key(&w, &alice, None, 1, 2).await;
    let plant = json!([signed(
        &phone.key,
        &phone.fid,
        None,
        &vault_approver_key(&[9; 32]),
        "vault"
    )]);
    assert_eq!(publish(&w, phone, plant.clone()).await.0, NO);
    for body in [new_vault(IDS[1], Some(9)), new_vault(IDS[1], None)] {
        let made = w.post(phone, "/vault", body).await;
        is(&made, StatusCode::CONFLICT, "VAULT_REPLACED");
    }
    assert_eq!(publish(&w, phone, plant.clone()).await.0, NO);
    let made = w.post(phone, "/vault", new_vault(IDS[1], Some(2))).await;
    assert_eq!(made.0, StatusCode::CREATED, "{made:?}");
    assert_eq!(publish(&w, phone, plant.clone()).await.0, NO);

    // Also if the server was made to take such a vault before it refused that.
    sqlx::query("UPDATE chat_vaults SET approver = NULL WHERE fid = $1 AND vault_id = $2")
        .bind(&alice.fid)
        .bind(IDS[1])
        .execute(&w.pool)
        .await
        .unwrap();
    assert_eq!(publish(&w, phone, plant).await.0, NO);

    // After the backup was deleted, which was confirmed, a client makes the vault first.
    let (bob, _) = devices(&w, 0).await;
    backup(&w, &bob, IDS[0], 1, true, true).await;
    let answer = delete_backup(&w, &bob).await;
    assert_eq!(answer, StatusCode::NO_CONTENT);
    let made = w.post(&bob, "/vault", new_vault(IDS[1], Some(2))).await;
    assert_eq!(made.0, StatusCode::CREATED, "{made:?}");
    let key = vault_approver_key(&[2; 32]);
    let st = signed(&bob.key, &bob.fid, None, &key, "vault");
    assert_eq!(publish(&w, &bob, json!([st])).await.0, StatusCode::OK);
}

/// Whoever revokes the key that registered the backup key and does not keep that statement takes
/// the backup key away unseen, and could then register one of their own.
#[tokio::test]
async fn a_backup_key_is_not_taken_away_by_leaving_it_out() {
    let Some(w) = World::approving().await else {
        return;
    };
    for later in [false, true] {
        let (alice, others) = devices(&w, 3).await;
        let (desktop, laptop, old) = (&others[0].0, &others[1].0, &others[2].0);
        let mut by_desktop = vec![backup(&w, desktop, IDS[0], 1, true, true).await];
        let mut seed = 1;
        if later {
            // The new key waits for its vault.
            let gone = [print(&vault_approver_key(&[1; 32]))];
            let key = vault_approver_key(&[2; 32]);
            let st = signed(&desktop.key, &desktop.fid, None, &key, "vault");
            let body = json!([revocation(desktop, &alice, &gone, &[]), st]);
            by_desktop.push(st);
            let answer = publish_stepped(&w, desktop, body).await;
            assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
            seed = 2;
        }
        let plant = json!([signed(
            &laptop.key,
            &laptop.fid,
            None,
            &vault_approver_key(&[9; 32]),
            "vault"
        )]);
        let earlier: Vec<Value> = (served(&w, &alice.fid).await.into_iter())
            .filter(|s| s.get("revoked").is_some())
            .collect();
        sign_out(&w, desktop).await;
        sign_out(&w, old).await;
        let desktop_key = print(&desktop.key);
        for named in [vec![desktop_key], vec![print(&old.key), desktop_key]] {
            let without = revocation(laptop, &alice, &named, &earlier.iter().collect::<Vec<_>>());
            assert_eq!(publish(&w, laptop, json!([without])).await.0, NO, "{later}");
        }
        assert_eq!(publish(&w, laptop, plant.clone()).await.0, NO, "{later}");

        // With everything the desktop signed no confirmation is needed, and the key stays.
        let mut keep: Vec<&Value> = earlier.iter().collect();
        keep.extend(&by_desktop);
        let whole = revocation(laptop, &alice, &[desktop_key], &keep);
        let answer = publish(&w, laptop, json!([whole])).await;
        assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
        assert_eq!(publish(&w, laptop, plant).await.0, NO, "{later}");
        let still = signed(
            &vault_approver_key(&[seed; 32]),
            &laptop.fid,
            Some(&laptop.session),
            &laptop.key,
            "recovery",
        );
        let answer = publish(&w, laptop, json!([still])).await;
        assert_eq!(answer.0, StatusCode::OK, "the key counts: {answer:?}");
    }

    // The same with the caller's own key: signing itself out takes nobody else along.
    let (alice, others) = devices(&w, 1).await;
    let desktop = &others[0].0;
    let st = backup(&w, desktop, IDS[0], 1, true, true).await;
    let own = |keep: &[&Value]| json!([revocation(desktop, &alice, &[print(&desktop.key)], keep)]);
    assert_eq!(publish(&w, desktop, own(&[])).await.0, NO);
    let answer = publish(&w, desktop, own(&[&st])).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
}

/// P1: every device knows the backup key, so a script in one can get a certificate for it, make it
/// a device's key as well and then take it away as that of a session, which nobody confirms.
#[tokio::test]
async fn a_backup_key_is_not_taken_away_as_a_devices_key() {
    let Some(w) = World::approving().await else {
        return;
    };
    for (later, by_itself) in [(false, false), (false, true), (true, false), (true, true)] {
        let case = format!("later {later}, by itself {by_itself}");
        let (alice, _) = devices(&w, 0).await;
        backup(&w, &alice, IDS[0], 1, true, true).await;
        let seed_now = if later {
            replace_key(&w, &alice, None, 1, 2).await;
            2
        } else {
            1
        };
        let backup_key = vault_approver_key(&[seed_now; 32]);
        let mut x = w.device_of(&alice);
        x.key = std::sync::Arc::new(backup_key.clone());
        let certified = CertLookup::Verified(x.key.verifying_key());
        w.certs.insert(&x.fid, &x.session, &x.serial, certified);
        signed_in(&w, &x, "browser", None).await;
        w.get(&x, "/mls/key-packages/count").await;
        let as_device = signed(&backup_key, &x.fid, Some(&x.session), &x.key, "recovery");
        let answer = publish(&w, &x, json!([as_device.clone()])).await;
        is(&answer, BAD, "VALIDATION_FAILED");
        let answer = publish_stepped(&w, &x, json!([as_device.clone()])).await;
        is(&answer, BAD, "VALIDATION_FAILED");
        let fresh = json!({ "statements": [root(&x)], "reset": true });
        is(&post_stepped(&w, &x, fresh).await, BAD, "VALIDATION_FAILED");

        // Also if a server took that before it refused it.
        seed(&w, &alice.fid, "device", &as_device, 1).await;
        let earlier = served(&w, &alice.fid).await;
        let by_key: Vec<&Value> = (earlier.iter())
            .filter(|s| s["signer"] == json!(b64u(&print(&backup_key))))
            .collect();
        assert_eq!(by_key.len(), 1, "{case}");
        let by = if by_itself {
            &x
        } else {
            sign_out(&w, &x).await;
            &alice
        };
        let gone = revocation(by, &alice, &[print(&backup_key)], &by_key);
        assert_eq!(publish(&w, by, json!([gone])).await.0, NO, "{case}");
        let key = vault_approver_key(&[9; 32]);
        let plant = signed(&alice.key, &alice.fid, None, &key, "vault");
        assert_eq!(publish(&w, &alice, json!([plant])).await.0, NO, "{case}");
        // With the confirmation it goes.
        let answer = publish_stepped(&w, by, json!([gone])).await;
        assert_eq!(answer.0, StatusCode::OK, "{case}: {answer:?}");
    }
}

/// The other way round, and both in one request.
#[tokio::test]
async fn a_devices_key_is_no_backup_key() {
    let Some(w) = World::approving().await else {
        return;
    };
    let (alice, others) = devices(&w, 1).await;
    for key in [&alice.key, &others[0].0.key] {
        let st = signed(&alice.key, &alice.fid, None, key, "vault");
        let answer = publish_stepped(&w, &alice, json!([st])).await;
        is(&answer, BAD, "VALIDATION_FAILED");
    }
    let new = w.device_of(&alice);
    let both = json!([
        signed(&alice.key, &alice.fid, None, &new.key, "vault"),
        approval(&alice, &new, "prompt"),
    ]);
    let answer = publish_stepped(&w, &alice, both).await;
    is(&answer, BAD, "VALIDATION_FAILED");
    let bob = w.user();
    w.get(&bob, "/mls/key-packages/count").await;
    let both = json!([
        root(&bob),
        signed(&bob.key, &bob.fid, None, &bob.key, "vault")
    ]);
    is(&publish(&w, &bob, both).await, BAD, "VALIDATION_FAILED");
    assert_eq!(served(&w, &alice.fid).await.len(), 2, "nothing was stored");
}

/// The answer to a request can get lost, and a later one can say the same and more by the time it
/// is sent again.
#[tokio::test]
async fn a_revocation_that_became_superfluous_is_accepted_again() {
    let Some(w) = World::approving().await else {
        return;
    };
    let (alice, others) = devices(&w, 3).await;
    let key = |i: usize| print(&others[i].0.key);
    let first = revocation(&alice, &alice, &[key(0)], &[]);
    let second = revocation(&alice, &alice, &[key(0), key(1)], &[]);
    for st in [&first, &second] {
        let answer = publish_stepped(&w, &alice, json!([st])).await;
        assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    }
    let before = served(&w, &alice.fid).await;
    for st in [&first, &second] {
        let answer = publish(&w, &alice, json!([st])).await;
        assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    }
    assert_eq!(served(&w, &alice.fid).await, before);
    assert!(approved(&w, &others[2].0).await);
}

/// S1: two devices report different losses, both with the same list in hand.
#[tokio::test]
async fn two_losses_at_once_leave_one_backup_key() {
    let Some(w) = World::approving().await else {
        return;
    };
    let (alice, others) = devices(&w, 3).await;
    let (laptop, tablet, phone) = (&others[0].0, &others[1].0, &others[2].0);
    backup(&w, &alice, IDS[0], 1, true, true).await;
    let old = print(&vault_approver_key(&[1; 32]));
    let loss = |by: &User, lost: &User, new: u8, more: &[[u8; 32]]| {
        let key = vault_approver_key(&[new; 32]);
        let mut gone = vec![old, print(&lost.key)];
        gone.extend(more);
        json!([
            revocation(by, &alice, &gone, &[]),
            signed(&by.key, &by.fid, None, &key, "vault"),
        ])
    };
    let answer = publish_stepped(&w, &alice, loss(&alice, tablet, 2, &[])).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    let second = publish_stepped(&w, laptop, loss(laptop, phone, 3, &[])).await;
    is(&second, StatusCode::CONFLICT, "STALE_APPROVALS");
    assert!(approved(&w, phone).await, "nothing of it is stored");
    // With the list as it is now it takes that key away as well.
    let quicker = print(&vault_approver_key(&[2; 32]));
    let answer = publish_stepped(&w, laptop, loss(laptop, phone, 3, &[quicker])).await;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    assert!(!approved(&w, phone).await);
}

#[tokio::test]
async fn a_frozen_vault_goes_thirty_days_after_its_replacement_is_finished() {
    let Some(w) = World::approving().await else {
        return;
    };
    let (alice, _) = devices(&w, 0).await;
    let finish = async |id: &str| {
        w.post(&alice, "/vault/finished", json!({ "vault_id": id }))
            .await
    };
    let age = async |days: i64| {
        sqlx::query(
            "UPDATE chat_vaults SET frozen_at = frozen_at - $2, finished_at = finished_at - $2 \
             WHERE fid = $1",
        )
        .bind(&alice.fid)
        .bind(days * 86_400_000)
        .execute(&w.pool)
        .await
        .unwrap();
        w.handle.sweep().await.unwrap();
    };
    let frozen = async || {
        let (_, vault) = w.get(&alice, "/vault").await;
        vault["frozen_vaults"].as_array().map_or(0, Vec::len)
    };
    backup(&w, &alice, IDS[0], 1, true, true).await;
    is(&finish(IDS[0]).await, StatusCode::NOT_FOUND, "NOT_FOUND");
    replace_key(&w, &alice, None, 1, 2).await;
    is(
        &finish(IDS[0]).await,
        StatusCode::BAD_REQUEST,
        "VALIDATION_FAILED",
    );
    age(4000).await;
    assert_eq!(frozen().await, 1, "\"Later\" never starts the 30 days");
    let made = w.post(&alice, "/vault", new_vault(IDS[1], Some(2))).await;
    assert_eq!(made.0, StatusCode::CREATED);
    is(
        &finish(IDS[0]).await,
        StatusCode::BAD_REQUEST,
        "VALIDATION_FAILED",
    );
    fill(&w, &alice, IDS[1], false).await;
    is(
        &finish(IDS[0]).await,
        StatusCode::BAD_REQUEST,
        "VALIDATION_FAILED",
    );
    fill(&w, &alice, IDS[1], true).await;
    age(4000).await;
    assert_eq!(frozen().await, 1, "not marked");

    let goes_at = async || w.get(&alice, "/vault").await.1["frozen_vaults"][0]["goes_at"].clone();
    assert!(goes_at().await.is_null(), "it stays until it is finished");
    assert_eq!(finish(IDS[0]).await.0, StatusCode::NO_CONTENT);
    let left = goes_at().await.as_i64().unwrap() - i64::try_from(now()).unwrap();
    assert!(
        (29 * 86_400_000..=30 * 86_400_000).contains(&left),
        "{left}"
    );
    age(29).await;
    assert_eq!(frozen().await, 1);
    // Said once more: the time does not start anew.
    assert_eq!(finish(IDS[0]).await.0, StatusCode::NO_CONTENT);
    age(1).await;
    assert_eq!(frozen().await, 0, "30 days");
    let (_, vault) = w.get(&alice, "/vault").await;
    assert_eq!(
        (&vault["vault_id"], &vault["record_count"]),
        (&json!(IDS[1]), &json!(2))
    );
    assert!(vault.get("frozen_vaults").is_none());
    let old = format!("/vault/records?vault_id={}", IDS[0]);
    assert_eq!(w.get(&alice, &old).await.0, StatusCode::NOT_FOUND);
}

/// Migration 0246 on a database with vaults in it.
#[tokio::test]
async fn the_migration_keeps_the_vaults() {
    use sqlx::Connection as _;
    let Ok(url) = std::env::var("HARMONY_TEST_DATABASE_URL") else {
        return;
    };
    let mut db = sqlx::PgConnection::connect(&url).await.unwrap();
    let schema = format!("mig_{:x}", rand::random::<u64>());
    let run = async |db: &mut sqlx::PgConnection, sql: &str| sqlx::raw_sql(sql).execute(db).await;
    run(&mut db, &format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    run(&mut db, &format!("SET search_path TO {schema}"))
        .await
        .unwrap();
    for m in sqlx::migrate!("./migrations").iter() {
        if m.version == 246 {
            for sql in [
                "INSERT INTO chat_vaults VALUES ('a@b.c', 'va', 1), ('d@b.c', 'vd', 2)",
                "INSERT INTO chat_vault_wrappers VALUES ('a@b.c', 'w', '{}')",
                "INSERT INTO chat_vault_records VALUES ('a@b.c', 'r', 'n', 'c', 1), \
                 ('d@b.c', 'r', 'n', 'c', 1)",
            ] {
                run(&mut db, sql).await.unwrap();
            }
        }
        sqlx::raw_sql(&m.sql).execute(&mut db).await.unwrap();
    }
    let kept: Vec<(String, String, i64, i64)> = sqlx::query_as(
        "SELECT fid, vault_id, (SELECT count(*) FROM chat_vault_records r WHERE r.fid = v.fid AND \
         r.vault_id = v.vault_id), (SELECT count(*) FROM chat_vault_wrappers w WHERE \
         w.fid = v.fid AND w.vault_id = v.vault_id) FROM chat_vaults v \
         WHERE frozen_at IS NULL AND approver IS NULL ORDER BY fid",
    )
    .fetch_all(&mut db)
    .await
    .unwrap();
    let of = |fid: &str, id: &str, w| (fid.to_owned(), id.to_owned(), 1, w);
    assert_eq!(kept, [of("a@b.c", "va", 1), of("d@b.c", "vd", 0)]);
    let second = "INSERT INTO chat_vaults (fid, vault_id, created_at) VALUES ('a@b.c', 'x', 1)";
    assert!(run(&mut db, second).await.is_err(), "one in use at most");
    run(&mut db, "UPDATE chat_vaults SET frozen_at = 1")
        .await
        .unwrap();
    run(&mut db, second).await.unwrap();
    run(&mut db, "DELETE FROM chat_vaults").await.unwrap();
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM chat_vault_records")
        .fetch_one(&mut db)
        .await
        .unwrap();
    assert_eq!(left, 0);
    run(&mut db, &format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
}

#[tokio::test]
async fn the_statements_kept_for_one_person_are_limited_in_size() {
    let Some(w) = World::approving().await else {
        return;
    };
    // Far below 700 of them, but over 6 MiB together.
    let (alice, others) = devices(&w, 1).await;
    let mut junk = others[0].1.clone();
    junk["signer"] = json!(b64u(&[0; 6000]));
    seed(&w, &alice.fid, "device", &junk, 360).await;
    let new = w.device_of(&alice);
    let one_more = approval(&alice, &new, "prompt");
    let answer = publish_stepped(&w, &alice, json!([one_more])).await;
    is(&answer, BAD, "LIMIT_REACHED");
    let revoke = revocation(&alice, &alice, &[print(&others[0].0.key)], &[]);
    let (status, body) = publish_stepped(&w, &alice, json!([revoke])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let fresh = json!({ "statements": [root(&new)], "reset": true });
    let (status, body) = post_stepped(&w, &new, fresh).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn two_hundred_ordinary_approvals_leave_room_for_another() {
    let Some(w) = World::approving().await else {
        return;
    };
    let (alice, others) = devices(&w, 1).await;
    seed(&w, &alice.fid, "device", &others[0].1, 200).await;
    let new = w.device_of(&alice);
    let one_more = approval(&alice, &new, "prompt");
    let (status, body) = publish_stepped(&w, &alice, json!([one_more])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}
