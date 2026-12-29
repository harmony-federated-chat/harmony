// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What an administrator's block of a server does at once to DMs, groups, webhooks, invites,
//! message requests and ownership, and what unblocking brings back.
//! Needs `HARMONY_TEST_DATABASE_URL`.

#![allow(clippy::too_many_lines, clippy::assert_is_empty)]

mod chat_support;

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use axum::http::StatusCode;
use chat_support::{User, World, code};
use harmony_core::fid::Fid;
use harmony_server::{
    AppState,
    chat::{Target, b64u, migration::ChatMigration},
    federation::{CertBundle, PeerError, Peers, blocks},
    gateway::{BoxFuture, ServiceHooks},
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
    // A device is let in again when it signs in, not by the unblock: it may be gone for good.
    assert!(reconcile_lease(&w, &alice).is_none());
    // One that is away does not keep the group from rotating its key.
    sqlx::query("UPDATE chat_groups SET last_commit_at = 1 WHERE group_id = $1")
        .bind(&gid)
        .execute(&w.pool)
        .await
        .unwrap();
    assert_eq!(say(&w, &alice, &cid, &gid, 1).await, StatusCode::CREATED);
    w.handle.reconcile_actor(&alice.fid).await.unwrap();
    let rotation = reconcile_lease(&w, &alice).expect("a rotation lease");
    assert_eq!(
        (&rotation["rotate"], &rotation["add"]),
        (&json!(true), &json!([]))
    );
    sqlx::query("UPDATE chat_leases SET used = true WHERE group_id = $1")
        .bind(&gid)
        .execute(&w.pool)
        .await
        .unwrap();

    w.events.clear();
    w.online(&mallory).await;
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

/// A DM stored as a host may hold one: who accepted it, and who has not.
async fn stored_dm(w: &World, accepted: &[&User], pending: &[&User]) -> String {
    let id = format!("dm-{:x}", rand::random::<u64>());
    sqlx::query(
        "INSERT INTO chat_channels (id, type, owner, created_at) VALUES ($1, 'group_dm', $2, 0)",
    )
    .bind(&id)
    .bind(&accepted[0].fid)
    .execute(&w.pool)
    .await
    .unwrap();
    let people = (accepted.iter().map(|u| (u, true))).chain(pending.iter().map(|u| (u, false)));
    for (user, has) in people {
        sqlx::query(
            "INSERT INTO chat_dm_recipients (channel_id, fid, accepted) VALUES ($1, $2, $3)",
        )
        .bind(&id)
        .bind(&user.fid)
        .bind(has)
        .execute(&w.pool)
        .await
        .unwrap();
    }
    id
}

#[tokio::test]
async fn a_dm_that_waits_only_on_blocked_people_is_dropped() {
    let w = world!();
    let evil = domain();
    let (alice, bob, mallory) = (w.user(), w.user(), w.user_on(&evil));
    let request = stored_dm(&w, &[&mallory], &[&alice]).await;
    let group = stored_dm(&w, &[&mallory, &alice], &[&bob]).await;
    block(&w, &evil).await;
    let left: Vec<String> = sqlx::query_scalar("SELECT id FROM chat_channels WHERE id = ANY($1)")
        .bind(vec![request, group.clone()])
        .fetch_all(&w.pool)
        .await
        .unwrap();
    assert_eq!(left, [group]);
}

// At start only the stored state is changed: the groups are looked at when members connect.
#[tokio::test]
async fn cutting_off_at_start_reconciles_nothing() {
    let w = world!();
    let evil = domain();
    let (alice, mallory) = (w.user(), w.user_on(&evil));
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    let gid = w.make_group(&alice).await;
    w.join(&alice, &id, &mallory).await;
    w.join_roster(&gid, &mallory, 0).await;
    w.online(&alice).await;
    w.state.gateway.set_hooks(Arc::new(w.handle.clone()));
    sqlx::query("UPDATE chat_leases SET used = true WHERE group_id = $1")
        .bind(&gid)
        .execute(&w.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO server_blocks (domain, created_by, created_at) VALUES ($1, 'boss', 0)",
    )
    .bind(&evil)
    .execute(&w.pool)
    .await
    .unwrap();
    blocks::load(&w.state).await.unwrap();
    w.events.clear();
    blocks::cut_off(&w.state).await.unwrap();
    assert!(reconcile_lease(&w, &alice).is_none());
    let shut: bool =
        sqlx::query_scalar("SELECT bool_and(shut_out) FROM chat_devices WHERE fid = $1")
            .bind(&mallory.fid)
            .fetch_one(&w.pool)
            .await
            .unwrap();
    assert!(shut);
}

#[tokio::test]
async fn an_unblock_that_was_cut_short_is_finished_by_the_next() {
    let w = world!();
    let evil = domain();
    block(&w, &evil).await;
    // The row went, the policy was not told.
    sqlx::query("DELETE FROM server_blocks WHERE domain = $1")
        .bind(&evil)
        .execute(&w.pool)
        .await
        .unwrap();
    let gone = blocks::delete(&w.state, &evil).await;
    assert!(
        matches!(gone, Err(blocks::BlockError::NotBlocked)),
        "{gone:?}"
    );
    assert!(blocks::admits(&w.state, &format!("u@{evil}")));
}

#[tokio::test]
async fn a_changed_block_says_who_changed_it_and_when() {
    let w = world!();
    let evil = domain();
    blocks::put(&w.state, &evil, true, None, "first")
        .await
        .unwrap();
    sqlx::query("UPDATE server_blocks SET created_at = 1 WHERE domain = $1")
        .bind(&evil)
        .execute(&w.pool)
        .await
        .unwrap();
    let changed = blocks::put(&w.state, &evil, false, Some("x"), "second")
        .await
        .unwrap();
    assert_eq!(changed.created_by, "second");
    assert!(changed.created_at > 1);
}

#[tokio::test]
async fn ownership_is_not_handed_to_somebody_of_a_blocked_server() {
    let w = world!();
    let evil = domain();
    let (alice, mallory) = (w.user(), w.user_on(&evil));
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    w.join(&alice, &id, &mallory).await;
    block(&w, &evil).await;
    let (status, body) = w
        .post(
            &alice,
            &format!("/communities/{id}/owner"),
            json!({ "fid": mallory.fid }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

#[tokio::test]
async fn memberships_do_not_move_to_an_address_on_a_blocked_server() {
    let w = world!();
    let evil = domain();
    let (old, new) = (w.user(), w.user_on(&evil));
    let view = w.community(&w.user(), "Club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    sqlx::query("INSERT INTO chat_members (community_id, fid, joined_at) VALUES ($1, $2, 0)")
        .bind(&id)
        .bind(&old.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO redirects (source_fid, target_fid, source_confirmed, target_confirmed) \
         VALUES ($1, $2, true, true)",
    )
    .bind(&old.fid)
    .bind(&new.fid)
    .execute(&w.pool)
    .await
    .unwrap();
    block(&w, &evil).await;
    // The token of a test world outlives the block, as a request under way would.
    let (status, body) = w
        .post(&new, "/migration/memberships", json!({ "from": old.fid }))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

/// Counts the questions about device approvals.
#[derive(Default)]
struct Asked(AtomicUsize);

impl Peers for Asked {
    fn server_cert<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<CertBundle, PeerError>> {
        Box::pin(async { Err(PeerError::NotFound) })
    }

    fn actor_certs<'a>(
        &'a self,
        _: &'a Fid,
        _: Option<u64>,
    ) -> BoxFuture<'a, Result<Vec<CertBundle>, PeerError>> {
        Box::pin(async { Err(PeerError::NotFound) })
    }

    fn device_approvals<'a>(&'a self, _: &'a Fid) -> BoxFuture<'a, Result<Value, PeerError>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(PeerError::NotFound) })
    }
}

#[tokio::test]
async fn a_blocked_server_is_not_asked_about_approvals() {
    let Some(w) = World::approving().await else {
        return;
    };
    let evil = domain();
    let asked = Arc::new(Asked::default());
    w.state.federation.set_peers(asked.clone());
    w.get(&w.user_on("fine.test"), "/mls/welcomes").await;
    assert_eq!(asked.0.load(Ordering::SeqCst), 1);
    block(&w, &evil).await;
    w.get(&w.user_on(&evil), "/mls/welcomes").await;
    assert_eq!(asked.0.load(Ordering::SeqCst), 1);
}

// A stored retry is sent by itself, whatever list of listeners it came from.
#[tokio::test]
async fn no_push_retry_reaches_somebody_of_a_blocked_server() {
    let w = world_exclusive!(|c| c.push_allow_local_endpoints = true);
    let evil = domain();
    let mallory = w.user_on(&evil);
    let hits = Arc::new(AtomicUsize::new(0));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/push", listener.local_addr().unwrap());
    let seen = hits.clone();
    let app = axum::Router::new().route(
        "/push",
        axum::routing::post(move || async move {
            seen.fetch_add(1, Ordering::SeqCst);
            StatusCode::CREATED
        }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    block(&w, &evil).await;
    let secret = p256_public();
    sqlx::query(
        "INSERT INTO chat_push_subscriptions (id, fid, session_id, endpoint, p256dh, auth, \
         created_at) VALUES ($1, $1, $2, $3, $4, $5, 0)",
    )
    .bind(&mallory.fid)
    .bind(&mallory.session)
    .bind(&url)
    .bind(secret)
    .bind(b64u(&[1; 16]))
    .execute(&w.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO chat_push_jobs (id, sub_id, payload, urgent, topic, attempt, \
         next_attempt_at, created_at, expires_at) \
         VALUES ($1, $1, '{}', false, 't', 1, 0, 0, 9999999999999)",
    )
    .bind(&mallory.fid)
    .execute(&w.pool)
    .await
    .unwrap();
    w.handle.sweep().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

/// A public key a push payload can be encrypted to.
fn p256_public() -> String {
    b64u(&harmony_e2ee::webpush::generate_subscription_keys(&mut rand::rngs::OsRng).public)
}

#[tokio::test]
async fn a_leaf_from_before_approvals_is_not_kept_for_a_device_that_was_shut_out() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    let gid = w.make_group(&alice).await;
    w.join(&alice, &id, &bob).await;
    w.join_roster(&gid, &bob, 0).await;
    w.online(&alice).await;
    sqlx::query("UPDATE chat_leases SET used = true WHERE group_id = $1")
        .bind(&gid)
        .execute(&w.pool)
        .await
        .unwrap();
    // As after an unblock: admitted again, the device has not signed in since.
    sqlx::query(
        "UPDATE chat_devices SET legacy = true, approved = false, shut_out = true WHERE fid = $1",
    )
    .bind(&bob.fid)
    .execute(&w.pool)
    .await
    .unwrap();
    w.events.clear();
    w.handle.reconcile_actor(&alice.fid).await.unwrap();
    let lease = reconcile_lease(&w, &alice).expect("a removal lease");
    assert_eq!(lease["remove"][0]["fid"], bob.fid.as_str(), "{lease}");
}

#[tokio::test]
async fn a_request_accepted_since_it_was_listed_is_not_dropped() {
    let w = world!();
    let evil = domain();
    let (alice, mallory) = (w.user(), w.user_on(&evil));
    block(&w, &evil).await;
    let waiting = stored_dm(&w, &[&mallory], &[&alice]).await;
    let accepted = stored_dm(&w, &[&mallory, &alice], &[&w.user()]).await;
    for id in [&waiting, &accepted] {
        w.handle.request_dropped(id).await;
    }
    let left: Vec<String> = sqlx::query_scalar("SELECT id FROM chat_channels WHERE id = ANY($1)")
        .bind(vec![waiting, accepted.clone()])
        .fetch_all(&w.pool)
        .await
        .unwrap();
    assert_eq!(left, [accepted]);
}

/// Tries to lift the block while it is still being applied, and notes whether that got through.
struct UnblockMeanwhile {
    state: AppState,
    domain: String,
    got_through: Arc<AtomicUsize>,
}

impl ServiceHooks for UnblockMeanwhile {
    fn request_dropped<'a>(&'a self, _: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let lift = blocks::delete(&self.state, &self.domain);
            if tokio::time::timeout(std::time::Duration::from_millis(300), lift)
                .await
                .is_ok()
            {
                self.got_through.fetch_add(1, Ordering::SeqCst);
            }
        })
    }
}

#[tokio::test]
async fn an_unblock_waits_until_the_block_has_cut_off() {
    let w = world!();
    let evil = domain();
    let (alice, mallory) = (w.user(), w.user_on(&evil));
    stored_dm(&w, &[&mallory], &[&alice]).await;
    let got_through = Arc::new(AtomicUsize::new(0));
    w.state.gateway.set_hooks(Arc::new(UnblockMeanwhile {
        state: w.state.clone(),
        domain: evil.clone(),
        got_through: got_through.clone(),
    }));
    blocks::put(&w.state, &evil, true, None, "boss")
        .await
        .unwrap();
    assert_eq!(got_through.load(Ordering::SeqCst), 0);
}
