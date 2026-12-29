// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What an administrator's block of a server does at once to DMs, groups, webhooks, invites,
//! message requests and ownership, and what unblocking brings back.
//! Needs `HARMONY_TEST_DATABASE_URL`.

#![allow(clippy::too_many_lines, clippy::assert_is_empty)]

mod chat_support;

use std::sync::Arc;

use axum::http::StatusCode;
use chat_support::{User, World, code};
use harmony_server::{
    chat::{Target, b64u, migration::ChatMigration},
    federation::blocks,
    migration::MigrationHooks,
};
use serde_json::{Value, json};

/// A server domain no other test blocks: the worlds share one database.
fn domain() -> String {
    format!("evil-{:x}.test", rand::random::<u64>())
}

async fn block(w: &World, domain: &str) {
    w.state.gateway.set_hooks(Arc::new(w.handle.clone()));
    blocks::put(&w.state, domain, true, Some("spam"), "boss@example.org")
        .await
        .unwrap();
}

async fn unblock(w: &World, domain: &str) {
    blocks::delete(&w.state, domain).await.unwrap();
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

async fn say(w: &World, from: &User, channel: &str, group: &str, epoch: i64) -> StatusCode {
    let mut m = w.envelope(from, channel, group, epoch);
    w.sign(from, channel, &mut m);
    w.send_envelope(from, channel, &m).await.0
}

async fn dm(w: &World, from: &User, others: &[&User]) -> (StatusCode, Value) {
    let fids: Vec<&str> = others.iter().map(|u| u.fid.as_str()).collect();
    w.post(from, "/dms", json!({ "recipients": fids })).await
}

#[tokio::test]
async fn a_dm_keeps_its_history_but_the_blocked_side_leaves_the_group() {
    let w = world!();
    let evil = domain();
    let sub = format!("chat.{evil}");
    let (alice, mallory) = (w.user(), w.user_on(&sub));
    w.get(&mallory, "/mls/welcomes").await;
    let (status, view) = dm(&w, &alice, &[&mallory]).await;
    assert_eq!(status, StatusCode::CREATED, "{view}");
    let cid = view["id"].as_str().unwrap().to_owned();
    let gid = w.make_group(&alice).await;
    let (status, body) = w
        .post(&mallory, &format!("/dms/{cid}/accept"), json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    w.join_roster(&gid, &mallory, 0).await;
    sqlx::query("UPDATE chat_leases SET used = true WHERE group_id = $1")
        .bind(&gid)
        .execute(&w.pool)
        .await
        .unwrap();
    w.online(&alice).await;
    w.online(&mallory).await;
    assert_eq!(say(&w, &alice, &cid, &gid, 0).await, StatusCode::CREATED);

    w.events.clear();
    block(&w, &evil).await;
    let lease = reconcile_lease(&w, &alice).expect("a removal lease");
    assert_eq!(lease["remove"][0]["fid"], mallory.fid.as_str(), "{lease}");

    let messages = format!("/channels/{cid}/messages");
    let (status, body) = w.get(&mallory, &messages).await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "MISSING_PERMISSION")
    );
    let (status, body) = w.get(&alice, &messages).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 1, "{body}");
    w.events.clear();
    assert_eq!(say(&w, &alice, &cid, &gid, 0).await, StatusCode::CREATED);
    assert!(
        w.events
            .for_actor(&mallory.fid, "message.create")
            .is_empty()
    );

    // Creating and adding.
    let carol = w.user_on(&evil);
    for (status, body) in [dm(&w, &alice, &[&carol]).await, {
        let (_, group) = dm(&w, &alice, &[&w.user(), &w.user()]).await;
        let gdm = group["id"].as_str().unwrap();
        w.put(
            &alice,
            &format!("/dms/{gdm}/recipients/{}", carol.fid),
            json!({}),
        )
        .await
    }] {
        assert_eq!(
            (status, code(&body)),
            (StatusCode::FORBIDDEN, "MISSING_PERMISSION"),
            "{body}"
        );
    }

    // Alice removes the device, then the block is lifted: it is let in again.
    let (status, body) = w
        .post(
            &alice,
            &format!("/mls/groups/{gid}/commits"),
            json!({ "epoch": 0, "kind": "reconcile", "lease_id": lease["lease_id"],
                "commit": b64u(b"c1"), "group_info": b64u(b"gi1"),
                "removed": [{ "fid": mallory.fid, "session_id": mallory.session }] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    w.events.clear();
    unblock(&w, &evil).await;
    let lease = reconcile_lease(&w, &alice).expect("a lease that adds again");
    assert_eq!(lease["add"][0]["fid"], mallory.fid.as_str(), "{lease}");
    assert_eq!(say(&w, &alice, &cid, &gid, 1).await, StatusCode::CREATED);
    assert!(
        !w.events
            .for_actor(&mallory.fid, "message.create")
            .is_empty()
    );
    let (status, body) = w.get(&mallory, &messages).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn webhooks_and_invites_made_by_blocked_people_stop_working() {
    let w = world!();
    let evil = domain();
    let (alice, mallory) = (w.user(), w.user_on(&evil));
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    w.join(&alice, &id, &mallory).await;
    let role = w
        .role(
            &alice,
            &id,
            "Hooks",
            harmony_server::chat::perms::MANAGE_WEBHOOKS
                | harmony_server::chat::perms::CREATE_INVITE,
        )
        .await;
    w.give_role(&alice, &id, &mallory, &[&role]).await;
    let (status, hook) = w
        .post(
            &mallory,
            &format!("/communities/{id}/webhooks"),
            json!({ "channel_id": World::general(&view), "name": "CI" }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{hook}");
    let (status, invite) = w
        .post(&mallory, &format!("/communities/{id}/invites"), json!({}))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{invite}");
    let code_path = format!("/invites/{}", invite["code"].as_str().unwrap());
    let execute = || async {
        let path = format!(
            "/webhooks/{}/{}",
            hook["id"].as_str().unwrap(),
            hook["token"].as_str().unwrap()
        );
        w.raw(
            None,
            "POST",
            &path,
            Some("application/json"),
            json!({ "content": "hi" }).to_string().into_bytes(),
            &[],
        )
        .await
        .0
    };
    assert!(execute().await.is_success());

    block(&w, &evil).await;
    assert_eq!(execute().await, StatusCode::NOT_FOUND);
    let bob = w.user();
    let (status, body) = w.get(&bob, &code_path).await;
    assert_eq!(code(&body), "INVITE_INVALID", "{status} {body}");
    let (status, body) = w
        .post(&bob, &format!("{code_path}/accept"), json!({}))
        .await;
    assert_eq!(code(&body), "INVITE_INVALID", "{status} {body}");

    unblock(&w, &evil).await;
    assert!(execute().await.is_success());
    let (status, body) = w
        .post(&bob, &format!("{code_path}/accept"), json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn waiting_requests_and_push_subscriptions_are_dropped() {
    let w = world!();
    let evil = domain();
    let (alice, mallory) = (w.user(), w.user_on(&evil));
    let (status, body) = w
        .post(
            &mallory,
            &format!("/inbox/{}", alice.fid),
            json!({ "kind": "dm.request", "host": evil, "channel_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
                "channel_type": "dm",
                "request": { "key_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
                    "kem_output": b64u(&[1; 64]), "ciphertext": b64u(&[2; 200]) } }),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    sqlx::query(
        "INSERT INTO chat_push_subscriptions (id, fid, session_id, endpoint, p256dh, auth, \
         created_at) VALUES ($1, $1, $2, 'https://push.example/x', 'a', 'b', 0)",
    )
    .bind(&mallory.fid)
    .bind(&mallory.session)
    .execute(&w.pool)
    .await
    .unwrap();
    let waiting = |w: &World| {
        let pool = w.pool.clone();
        let fid = mallory.fid.clone();
        async move {
            sqlx::query_as::<_, (i64, i64)>(
                "SELECT (SELECT count(*) FROM chat_inbox WHERE from_fid = $1), \
                 (SELECT count(*) FROM chat_push_subscriptions WHERE fid = $1)",
            )
            .bind(fid)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(waiting(&w).await, (1, 1));

    block(&w, &evil).await;
    assert_eq!(waiting(&w).await, (0, 0));
    // Running it again changes nothing.
    blocks::enforce(&w.state).await.unwrap();

    unblock(&w, &evil).await;
    assert_eq!(waiting(&w).await, (0, 0), "nothing deleted comes back");
}

#[tokio::test]
async fn ownership_never_goes_to_a_blocked_member() {
    let w = world!();
    let evil = domain();
    let (alice, mallory, bob) = (w.user(), w.user_on(&evil), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    w.join(&alice, &id, &mallory).await;
    w.join(&alice, &id, &bob).await;
    block(&w, &evil).await;
    sqlx::query("DELETE FROM chat_members WHERE community_id = $1 AND fid = $2")
        .bind(&id)
        .bind(&bob.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    ChatMigration::new(w.handle.clone(), w.pool.clone())
        .erase(&alice.fid.parse().unwrap())
        .await
        .unwrap();
    let owner: String = sqlx::query_scalar("SELECT owner FROM chat_communities WHERE id = $1")
        .bind(&id)
        .fetch_one(&w.pool)
        .await
        .unwrap();
    assert_eq!(owner, alice.fid, "kept, with only a blocked member left");
}

#[tokio::test]
async fn unsuitable_domains_are_refused_and_ports_cut_off() {
    let w = world!();
    let by = "boss@example.org";
    for own in ["example.org", "EXAMPLE.org:8443", "org"] {
        let got = blocks::put(&w.state, own, true, None, by).await;
        assert!(
            matches!(got, Err(blocks::BlockError::Own)),
            "{own}: {got:?}"
        );
    }
    for bad in ["", "a b", "x@evil.test", "https://evil.test", "evil.test/x"] {
        let got = blocks::put(&w.state, bad, true, None, by).await;
        assert!(
            matches!(got, Err(blocks::BlockError::Invalid)),
            "{bad}: {got:?}"
        );
    }
    let evil = domain();
    let added = blocks::put(
        &w.state,
        &format!("{}:8443", evil.to_uppercase()),
        false,
        None,
        by,
    )
    .await
    .unwrap();
    assert_eq!((added.domain, added.subdomains), (evil.clone(), false));
    assert!(blocks::admits(&w.state, &format!("u@x.{evil}")));
    assert!(!blocks::admits(&w.state, &format!("u@{evil}:9000")));
    unblock(&w, &evil).await;
    let gone = blocks::delete(&w.state, &evil).await;
    assert!(
        matches!(gone, Err(blocks::BlockError::NotBlocked)),
        "{gone:?}"
    );
}
