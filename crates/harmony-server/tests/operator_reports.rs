// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Reports of whole servers, and what a community closed by an administrator serves: nothing.

#[macro_use]
mod chat_support;

use axum::http::StatusCode;
use chat_support::{User, World, code};
use harmony_server::{chat::migration::ChatMigration, closing, migration::MigrationHooks};
use serde_json::{Value, json};
use sha2::Digest as _;

fn domain() -> String {
    format!("r{:08x}.example", rand::random::<u32>())
}

// ----- reports of servers ---------------------------------------------------------------------

async fn stored(w: &World, domain: &str) -> Vec<(String, String, Option<String>)> {
    sqlx::query_as(
        "SELECT reporter, reason, comment FROM chat_server_reports WHERE domain = $1 \
         ORDER BY created_at, id",
    )
    .bind(domain)
    .fetch_all(&w.pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn people_report_a_server_and_a_second_report_replaces_the_open_one() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let evil = domain();
    let body = |reason: &str| {
        json!({ "domain": format!("{}:8443", evil.to_uppercase()), "reason": reason,
                "comment": " bad " })
    };
    let (status, first) = w.post(&alice, "/server-reports", body("spam")).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert_eq!(first["domain"], evil.as_str(), "{first}");
    assert_eq!(first["comment"], "bad", "{first}");
    let (status, _) = w.post(&bob, "/server-reports", body("other")).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = w.post(&alice, "/server-reports", body("harassment")).await;
    assert_eq!(status, StatusCode::CREATED);
    let mine: Vec<_> = stored(&w, &evil)
        .await
        .into_iter()
        .filter(|r| r.0 == alice.fid)
        .collect();
    assert_eq!(mine.len(), 1, "{mine:?}");
    assert_eq!(mine[0].1, "harassment");
    assert_eq!(stored(&w, &evil).await.len(), 2);

    // One an administrator has dealt with is not replaced.
    sqlx::query(
        "INSERT INTO operator_report_states (kind, id, status, updated_by, updated_at) \
         SELECT 'server', id, 'resolved', 'boss', 0 FROM chat_server_reports WHERE reporter = $1",
    )
    .bind(&alice.fid)
    .execute(&w.pool)
    .await
    .unwrap();
    let (status, _) = w.post(&alice, "/server-reports", body("spam")).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(stored(&w, &evil).await.len(), 3);
}

#[tokio::test]
async fn a_server_report_is_checked() {
    let w = world!();
    let alice = w.user();
    for (domain, reason) in [
        ("example.org", "spam"),
        ("example.org:443", "spam"),
        ("not a domain", "spam"),
        ("evil.example", "boring"),
    ] {
        let (status, body) = w
            .post(
                &alice,
                "/server-reports",
                json!({ "domain": domain, "reason": reason }),
            )
            .await;
        assert_eq!(code(&body), "VALIDATION_FAILED", "{domain} {status} {body}");
    }
    let visitor = w.user_on(&domain());
    let (status, body) = w
        .post(
            &visitor,
            "/server-reports",
            json!({ "domain": "evil.example", "reason": "spam" }),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}

// ----- closed communities ---------------------------------------------------------------------

struct Club {
    owner: User,
    member: User,
    id: String,
    general: String,
    /// The path of an invite, a webhook's execution path and the group of the general channel.
    invite: String,
    hook: String,
    group: String,
}

async fn club(w: &World) -> Club {
    let (owner, member) = (w.user(), w.user());
    w.online(&owner).await;
    let view = w.community(&owner, &format!("Club {}", domain())).await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    let general = World::general(&view);
    w.join(&owner, &id, &member).await;
    w.online(&member).await;
    let (status, invite) = w
        .post(&owner, &format!("/communities/{id}/invites"), json!({}))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{invite}");
    let (status, hook) = w
        .post(
            &owner,
            &format!("/communities/{id}/webhooks"),
            json!({ "channel_id": general, "name": "CI" }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{hook}");
    let group = w.make_group(&owner).await;
    Club {
        invite: format!("/invites/{}", invite["code"].as_str().unwrap()),
        hook: format!(
            "/webhooks/{}/{}",
            hook["id"].as_str().unwrap(),
            hook["token"].as_str().unwrap()
        ),
        owner,
        member,
        id,
        general,
        group,
    }
}

async fn execute(w: &World, hook: &str) -> StatusCode {
    w.raw(
        None,
        "POST",
        hook,
        Some("application/json"),
        json!({ "content": "hi" }).to_string().into_bytes(),
        &[],
    )
    .await
    .0
}

fn lists(body: &Value, field: &str, id: &str) -> bool {
    body["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i.pointer(field).and_then(Value::as_str) == Some(id))
}

fn removed(w: &World, u: &User, id: &str) -> usize {
    w.events
        .for_actor(&u.fid, "community.remove")
        .iter()
        .filter(|e| e.data["community_id"] == id && e.data["reason"] == "closed")
        .count()
}

async fn ready(w: &World, u: &User) -> String {
    w.events.clear();
    w.handle.subscribe(&u.fid, &u.session).await.unwrap();
    w.events.for_actor(&u.fid, "ready")[0].data.to_string()
}

/// Everything a member could still ask for.
async fn served(w: &World, c: &Club, u: &User) -> Vec<String> {
    let mut out = Vec::new();
    for path in [
        format!("/communities/{}", c.id),
        format!("/communities/{}/members", c.id),
        format!("/communities/{}/invites", c.id),
        format!("/channels/{}", c.general),
        format!("/channels/{}/messages", c.general),
        format!("/mls/groups/{}", c.group),
        format!("/mls/groups/{}/group-info", c.group),
        c.invite.clone(),
    ] {
        if w.get(u, &path).await.0.is_success() {
            out.push(path);
        }
    }
    let (_, body) = w.get(u, "/communities").await;
    if lists(&body, "/id", &c.id) {
        out.push("/communities".into());
    }
    let (_, body) = w.get(u, "/mls/groups").await;
    if lists(&body, "/group/group_id", &c.group) {
        out.push("/mls/groups".into());
    }
    let ready = ready(w, u).await;
    if ready.contains(&c.id) || ready.contains(&c.general) {
        out.push("ready".into());
    }
    out
}

#[tokio::test]
async fn nobody_is_served_anything_of_a_closed_community() {
    let w = world!();
    w.join_voice_hooks();
    let c = club(&w).await;
    let before = served(&w, &c, &c.owner).await;
    assert!(before.len() >= 9, "{before:?}");
    assert!(execute(&w, &c.hook).await.is_success());

    assert!(
        closing::close(&w.state, &c.id, "boss", Some("why"))
            .await
            .unwrap()
    );
    for u in [&c.owner, &c.member] {
        assert_eq!(removed(&w, u, &c.id), 1);
    }
    for u in [&c.owner, &c.member] {
        let after = served(&w, &c, u).await;
        assert!(after.is_empty(), "{after:?}");
        let (status, body) = w
            .post(u, &format!("/channels/{}/typing", c.general), json!({}))
            .await;
        assert!(!status.is_success(), "{body}");
    }
    assert_eq!(execute(&w, &c.hook).await, StatusCode::NOT_FOUND);
    let stranger = w.user();
    let (status, body) = w.get(&stranger, &c.invite).await;
    assert_eq!(code(&body), "INVITE_INVALID", "{status} {body}");
    let anonymous = w.raw(None, "GET", &c.invite, None, Vec::new(), &[]).await;
    assert!(!anonymous.0.is_success());
    for u in [&stranger, &c.member] {
        let (status, body) = w.post(u, &format!("{}/accept", c.invite), json!({})).await;
        assert_eq!(code(&body), "INVITE_INVALID", "{status} {body}");
    }

    // Closing again cleans up again, in case that failed, and keeps the memberships.
    w.events.clear();
    sqlx::query("UPDATE chat_leases SET used = false WHERE community_id = $1")
        .bind(&c.id)
        .execute(&w.pool)
        .await
        .unwrap();
    assert!(closing::close(&w.state, &c.id, "boss", None).await.unwrap());
    assert_eq!(removed(&w, &c.member, &c.id), 1);
    let members: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat_members WHERE community_id = $1")
            .bind(&c.id)
            .fetch_one(&w.pool)
            .await
            .unwrap();
    assert_eq!(members, 2);

    w.events.clear();
    assert!(closing::open(&w.state, &c.id).await.unwrap());
    assert!(closing::open(&w.state, &c.id).await.unwrap());
    let created = w
        .events
        .for_actor(&c.member.fid, "community.create")
        .iter()
        .filter(|e| e.data["community"]["id"] == c.id.as_str())
        .count();
    assert_eq!(created, 1);
    assert_eq!(served(&w, &c, &c.owner).await, before);
    assert!(execute(&w, &c.hook).await.is_success());

    assert!(
        !closing::close(&w.state, "nothing", "boss", None)
            .await
            .unwrap()
    );
    assert!(!closing::open(&w.state, "nothing").await.unwrap());
}

#[tokio::test]
async fn a_closed_community_ends_calls_and_hides_its_pictures_and_waiting_items() {
    let w = world!();
    w.join_voice_hooks();
    let c = club(&w).await;
    let (status, lounge) = w
        .post(
            &c.owner,
            &format!("/communities/{}/channels", c.id),
            json!({ "type": "voice", "name": "Lounge" }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{lounge}");
    let voice = w.voice.as_ref().unwrap();
    voice.subscribe(&c.member.fid, &c.member.session).await;
    let path = format!("/channels/{}/voice", lounge["id"].as_str().unwrap());
    let (status, body) = w
        .voice_call(
            &c.member,
            "POST",
            &path,
            Some(json!({ "self_mute": false, "self_deaf": false })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let connections = || async {
        voice.subscribe(&c.owner.fid, &c.owner.session).await;
        let ready = w
            .voice_events
            .for_session(&c.owner.fid, &c.owner.session, "voice.ready");
        ready.last().unwrap()["voice_states"]
            .as_array()
            .unwrap()
            .len()
    };
    assert_eq!(connections().await, 1);

    let picture = format!("img{:016x}", rand::random::<u64>());
    sqlx::query(
        "INSERT INTO chat_images (id, owner, content_type, data, created_at) \
         VALUES ($1, $2, 'image/png', 'x', 0)",
    )
    .bind(&picture)
    .bind(&c.owner.fid)
    .execute(&w.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE chat_communities SET icon = $2 WHERE id = $1")
        .bind(&c.id)
        .bind(&picture)
        .execute(&w.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO chat_welcomes (id, group_id, epoch, fid, session_id, welcome, created_at) \
         VALUES ($1, $2, 1, $3, $4, 'w', 0)",
    )
    .bind(&picture)
    .bind(&c.group)
    .bind(&c.member.fid)
    .bind(&c.member.session)
    .execute(&w.pool)
    .await
    .unwrap();
    let image = format!("/images/{picture}");
    let page = c.invite.replace("/invites/", "/invite/");
    let open_invite = || async {
        let request = axum::http::Request::get(&page)
            .header("accept", "text/html")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = tower::ServiceExt::oneshot(w.app.clone(), request)
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        String::from_utf8_lossy(&bytes).into_owned()
    };
    let fetch = || async {
        w.raw(Some(&c.member), "GET", &image, None, Vec::new(), &[])
            .await
            .0
    };
    let welcomes = || async { w.get(&c.member, "/mls/welcomes").await.1 };
    assert!(fetch().await.is_success());
    assert!(open_invite().await.contains("You are invited to Club"));
    assert!(lists(&welcomes().await, "/id", &picture));

    assert!(closing::close(&w.state, &c.id, "boss", None).await.unwrap());
    assert_eq!(fetch().await, StatusCode::NOT_FOUND);
    let shown = open_invite().await;
    assert!(!shown.contains("Club"), "{shown}");
    assert!(!lists(&welcomes().await, "/id", &picture));
    // The permission check, every 200 ms here, takes the member out of the call.
    tokio::time::sleep(std::time::Duration::from_millis(800)).await;
    assert!(closing::open(&w.state, &c.id).await.unwrap());
    assert_eq!(connections().await, 0);
}

#[tokio::test]
async fn a_member_leaves_a_closed_community_and_it_counts_towards_no_limit() {
    let w = world!();
    w.join_voice_hooks();
    let c = club(&w).await;
    assert!(closing::close(&w.state, &c.id, "boss", None).await.unwrap());
    let path = format!("/communities/{}/members/@me", c.id);
    let (status, body) = w.delete(&c.owner, &path).await;
    assert_eq!(code(&body), "VALIDATION_FAILED", "{status} {body}");
    for (path, body) in [
        (
            format!("/communities/{}", c.id),
            Some(json!({ "name": "New" })),
        ),
        (format!("/communities/{}", c.id), None),
    ] {
        let (status, _) = match body {
            Some(body) => w.patch(&c.owner, &path, body).await,
            None => w.delete(&c.owner, &path).await,
        };
        assert!(!status.is_success(), "{path}");
    }

    // At the limit, with the closed one among them.
    let other = w.user();
    let view = w.community(&other, "Open").await;
    let (status, invite) = w
        .post(
            &other,
            &format!(
                "/communities/{}/invites",
                view["community"]["id"].as_str().unwrap()
            ),
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{invite}");
    sqlx::query(
        "WITH made AS (INSERT INTO chat_communities (id, name, owner, created_at) \
         SELECT $1 || g, 'x', 'x@example.org', 0 FROM generate_series(1, 199) g RETURNING id) \
         INSERT INTO chat_members (community_id, fid, joined_at) SELECT id, $1, 0 FROM made",
    )
    .bind(&c.member.fid)
    .execute(&w.pool)
    .await
    .unwrap();
    let accept = format!("/invites/{}/accept", invite["code"].as_str().unwrap());
    let (status, body) = w.post(&c.member, &accept, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = w
        .post(&c.member, "/communities", json!({ "name": "Full" }))
        .await;
    assert_eq!(code(&body), "LIMIT_REACHED", "{status} {body}");

    let path = format!("/communities/{}/members/@me", c.id);
    let (status, body) = w.delete(&c.member, &path).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, body) = w.delete(&c.member, &path).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
}

#[tokio::test]
async fn deleting_an_account_keeps_a_closed_community_without_an_owner() {
    let w = world!();
    w.join_voice_hooks();
    let owner = w.user();
    let view = w.community(&owner, "Alone").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    assert!(closing::close(&w.state, &id, "boss", None).await.unwrap());
    ChatMigration::new(w.handle.clone(), w.pool.clone())
        .erase(&owner.fid.parse().unwrap())
        .await
        .unwrap();
    let row: Option<(String, bool)> =
        sqlx::query_as("SELECT owner, closed_at IS NOT NULL FROM chat_communities WHERE id = $1")
            .bind(&id)
            .fetch_optional(&w.pool)
            .await
            .unwrap();
    assert_eq!(row, Some((String::new(), true)));
    // Nobody would own it: it stays closed.
    assert!(closing::open(&w.state, &id).await.unwrap());
    let closed: bool =
        sqlx::query_scalar("SELECT closed_at IS NOT NULL FROM chat_communities WHERE id = $1")
            .bind(&id)
            .fetch_one(&w.pool)
            .await
            .unwrap();
    assert!(closed);
    closing::delete(&w.state, &id).await.unwrap();
}

#[tokio::test]
async fn closing_and_opening_at_once_end_with_the_event_of_the_state() {
    let w = world!();
    w.join_voice_hooks();
    let c = club(&w).await;
    for round in 0..20 {
        w.events.clear();
        let (closed, opened) = tokio::join!(
            closing::close(&w.state, &c.id, "boss", None),
            closing::open(&w.state, &c.id)
        );
        assert!(closed.unwrap() && opened.unwrap());
        let is_closed: bool =
            sqlx::query_scalar("SELECT closed_at IS NOT NULL FROM chat_communities WHERE id = $1")
                .bind(&c.id)
                .fetch_one(&w.pool)
                .await
                .unwrap();
        let last = w
            .events
            .all()
            .into_iter()
            .rev()
            .find_map(|(_, e)| match e.name.as_str() {
                "community.remove" => Some(true),
                "community.create" => Some(false),
                _ => None,
            });
        assert_eq!(last, Some(is_closed), "round {round}");
        closing::open(&w.state, &c.id).await.unwrap();
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn a_closed_community_gives_no_pictures_emoji_or_shared_membership() {
    let w = world!();
    w.join_voice_hooks();
    let c = club(&w).await;
    let random = || format!("x{:016x}", rand::random::<u64>());
    let (banner, emoji) = (random(), random());
    for id in [&banner, &emoji] {
        sqlx::query(
            "INSERT INTO chat_images (id, owner, content_type, data, created_at) \
             VALUES ($1, $2, 'image/png', 'x', 0)",
        )
        .bind(id)
        .bind(&c.owner.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    }
    sqlx::query("UPDATE chat_communities SET banner = $2 WHERE id = $1")
        .bind(&c.id)
        .bind(&banner)
        .execute(&w.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO chat_emoji (id, community_id, name, animated, mime, size, created_by, \
         created_at) VALUES ($1, $2, 'party', false, 'image/png', 1, $3, 0)",
    )
    .bind(&emoji)
    .bind(&c.id)
    .bind(&c.owner.fid)
    .execute(&w.pool)
    .await
    .unwrap();
    let status_of = || async {
        let custom = json!({ "custom": { "emoji": { "custom": {
            "community_id": c.id, "id": emoji, "name": "party" } } } });
        w.put(&c.member, "/me/status", custom).await.0
    };
    let pictures = || async {
        let mut served = Vec::new();
        for id in [&banner, &emoji] {
            let path = format!("/images/{id}");
            served.push(
                w.raw(None, "GET", &path, None, Vec::new(), &[])
                    .await
                    .0
                    .is_success(),
            );
        }
        served
    };
    // What a message from the owner to the member arrives as.
    w.put(
        &c.member,
        "/me/dm-settings",
        json!({ "dm_from": "community" }),
    )
    .await;
    let path = format!("/me/dm-settings/communities/{}", c.id);
    w.put(&c.member, &path, json!({ "allow": true })).await;
    let (_, dm) = w
        .post(&c.owner, "/dms", json!({ "recipients": [c.member.fid] }))
        .await;
    let arrives_as = || async {
        let sealed = json!({ "key_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "kem_output": harmony_server::chat::b64u(&[1; 64]),
            "ciphertext": harmony_server::chat::b64u(&[2; 200]) });
        let item = json!({ "kind": "dm", "host": "example.org", "channel_id": dm["id"],
            "channel_type": dm["type"], "request": sealed });
        let (status, body) = w
            .post(&c.owner, &format!("/inbox/{}", c.member.fid), item)
            .await;
        assert!(status.is_success(), "{body}");
        let (_, list) = w.get(&c.member, "/inbox").await;
        list["items"].as_array().unwrap().last().unwrap()["kind"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(status_of().await, StatusCode::OK);
    assert_eq!(pictures().await, [true, true]);
    assert_eq!(arrives_as().await, "dm");

    assert!(closing::close(&w.state, &c.id, "boss", None).await.unwrap());
    assert_eq!(status_of().await, StatusCode::BAD_REQUEST);
    assert_eq!(pictures().await, [false, false]);
    assert_eq!(arrives_as().await, "dm.request");

    // One that a profile, a persona or an open community shows too stays.
    sqlx::query(
        "INSERT INTO chat_profiles (fid, avatar) VALUES ($1, $2) \
         ON CONFLICT (fid) DO UPDATE SET avatar = $2",
    )
    .bind(&c.owner.fid)
    .bind(&banner)
    .execute(&w.pool)
    .await
    .unwrap();
    assert_eq!(pictures().await, [true, false]);
    sqlx::query("UPDATE chat_profiles SET avatar = NULL WHERE fid = $1")
        .bind(&c.owner.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    let other = w.community(&c.owner, "Open").await;
    sqlx::query("UPDATE chat_communities SET icon = $2 WHERE id = $1")
        .bind(other["community"]["id"].as_str().unwrap())
        .bind(&banner)
        .execute(&w.pool)
        .await
        .unwrap();
    assert_eq!(pictures().await, [true, false]);
}

#[tokio::test]
async fn an_uploader_neither_uploads_to_nor_fetches_from_a_closed_community() {
    let w = world!();
    w.join_voice_hooks();
    let c = club(&w).await;
    let data = vec![7_u8; 100];
    let hash = harmony_server::chat::b64u(&sha2::Sha256::digest(&data));
    let slot = || async {
        let (status, slot) = w
            .post(
                &c.member,
                &format!("/channels/{}/attachments", c.general),
                json!({ "size": 100, "sha256": hash }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{slot}");
        format!("/attachments/{}/content", slot["id"].as_str().unwrap())
    };
    let put = |url: String| {
        let (w, c, data) = (&w, &c, data.clone());
        async move {
            let kind = Some("application/octet-stream");
            w.raw(Some(&c.member), "PUT", &url, kind, data, &[]).await.0
        }
    };
    let (uploaded, waiting) = (slot().await, slot().await);
    assert_eq!(put(uploaded.clone()).await, StatusCode::NO_CONTENT);
    let get = || async {
        w.raw(Some(&c.member), "GET", &uploaded, None, Vec::new(), &[])
            .await
            .0
    };
    assert_eq!(get().await, StatusCode::OK);

    assert!(closing::close(&w.state, &c.id, "boss", None).await.unwrap());
    assert_eq!(put(waiting.clone()).await, StatusCode::FORBIDDEN);
    assert_eq!(get().await, StatusCode::FORBIDDEN);
    assert!(closing::open(&w.state, &c.id).await.unwrap());
    assert_eq!(put(waiting).await, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn an_accept_that_races_a_closing_joins_nothing() {
    let w = world!();
    w.join_voice_hooks();
    let c = club(&w).await;
    let stranger = w.user();
    let mut tx = w.pool.begin().await.unwrap();
    sqlx::query("UPDATE chat_communities SET closed_at = 1 WHERE id = $1")
        .bind(&c.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    let accept = format!("{}/accept", c.invite);
    let (answer, ()) = tokio::join!(w.post(&stranger, &accept, json!({})), async {
        // By now it waits for the community's row.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        tx.commit().await.unwrap();
    });
    assert_eq!(
        code(&answer.1),
        "INVITE_INVALID",
        "{} {}",
        answer.0,
        answer.1
    );
    let spent: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM chat_members WHERE community_id = $1), \
         (SELECT sum(uses)::bigint FROM chat_invites WHERE community_id = $1)",
    )
    .bind(&c.id)
    .fetch_one(&w.pool)
    .await
    .unwrap();
    assert_eq!(spent, (2, 1));
}

#[tokio::test]
async fn deleting_a_community_keeps_its_reports_for_the_administrator() {
    let w = world!();
    w.join_voice_hooks();
    let c = club(&w).await;
    let report = format!("r{}", c.id);
    for (id, automod) in [(report.clone(), None), (format!("a{}", c.id), Some("rule"))] {
        sqlx::query(
            "INSERT INTO chat_reports (id, community_id, channel_id, reporter, reason, \
             evidence, created_at, automod_rule) VALUES ($1, $2, $3, $4, 'spam', '[]', 0, $5)",
        )
        .bind(id)
        .bind(&c.id)
        .bind(&c.general)
        .bind(&c.member.fid)
        .bind(automod)
        .execute(&w.pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO operator_report_states (kind, id, status, updated_by, updated_at) \
         VALUES ('message', $1, 'resolved', 'boss', 0)",
    )
    .bind(&report)
    .execute(&w.pool)
    .await
    .unwrap();
    let (status, body) = w.delete(&c.owner, &format!("/communities/{}", c.id)).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let kept: Vec<(String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT r.id, r.community_name, s.status FROM chat_reports r \
         LEFT JOIN operator_report_states s ON s.kind = 'message' AND s.id = r.id \
         WHERE r.community_id = $1",
    )
    .bind(&c.id)
    .fetch_all(&w.pool)
    .await
    .unwrap();
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(kept[0].0, report);
    assert!(
        kept[0].1.as_deref().unwrap().starts_with("Club "),
        "{kept:?}"
    );
    assert_eq!(kept[0].2.as_deref(), Some("resolved"));
}
