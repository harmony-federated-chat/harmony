// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Limits on what one actor can make the server keep or do (chat spec §5.11.1, §5.12, §7).
//! Needs `HARMONY_TEST_DATABASE_URL`.

#![allow(clippy::too_many_lines, clippy::similar_names, clippy::doc_markdown)]

mod chat_support;

use axum::http::StatusCode;
use chat_support::{User, World, code};
use harmony_server::chat::now_ms;
use serde_json::{Value, json};

const DAY: i64 = 86_400_000;

/// A community of `owner` with `members`: its id, the general channel and its group.
async fn club(w: &World, owner: &User, members: &[&User]) -> (String, String, String) {
    let view = w.community(owner, "Club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    let general = World::general(&view);
    let group = w.make_group(owner).await;
    for m in members {
        w.join(owner, &id, m).await;
        w.join_roster(&group, m, 0).await;
    }
    (id, general, group)
}

async fn slot(w: &World, u: &User, cid: &str, size: usize) -> (StatusCode, Value) {
    let body = json!({ "size": size, "sha256": "A".repeat(43) });
    w.post(u, &format!("/channels/{cid}/attachments"), body)
        .await
}

#[tokio::test(flavor = "multi_thread")]
async fn attachment_storage_has_a_quota_per_person() {
    let w = world!(|c| c.max_attachment_storage_bytes = 20_000);
    let (alice, bob) = (w.user(), w.user());
    let (_, general, group) = club(&w, &alice, &[&bob]).await;
    let (s, first) = slot(&w, &alice, &general, 12_000).await;
    assert_eq!(s, StatusCode::CREATED, "{first}");
    let (s, over) = slot(&w, &alice, &general, 10_000).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE, "{over}");
    assert_eq!(code(&over), "QUOTA_EXCEEDED");
    let details = &over["error"]["details"];
    assert_eq!(
        (&details["used"], &details["limit"], &details["needed"]),
        (&json!(12_000), &json!(20_000), &json!(2_000)),
        "{over}"
    );
    assert_eq!(
        slot(&w, &alice, &general, 8_000).await.0,
        StatusCode::CREATED
    );
    assert_eq!(
        slot(&w, &bob, &general, 12_000).await.0,
        StatusCode::CREATED
    );

    // A deleted message's files stop counting at once.
    let mut env = w.envelope(&alice, &general, &group, 0);
    env.attachment_ids = vec![first["id"].as_str().unwrap().to_owned()];
    w.sign(&alice, &general, &mut env);
    sqlx::query("UPDATE chat_attachments SET uploaded = true WHERE id = $1")
        .bind(&env.attachment_ids[0])
        .execute(&w.pool)
        .await
        .unwrap();
    let (s, message) = w.send_envelope(&alice, &general, &env).await;
    assert_eq!(s, StatusCode::CREATED, "{message}");
    assert_eq!(
        slot(&w, &alice, &general, 1).await.0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let path = format!(
        "/channels/{general}/messages/{}",
        message["id"].as_str().unwrap()
    );
    let (s, body) = w.delete(&alice, &path).await;
    assert!(s.is_success(), "{body}");
    assert_eq!(
        slot(&w, &alice, &general, 12_000).await.0,
        StatusCode::CREATED
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn parallel_requests_do_not_pass_the_quota() {
    let w = world!(|c| c.max_attachment_storage_bytes = 15_000);
    let alice = w.user();
    let (_, general, _) = club(&w, &alice, &[]).await;
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..10 {
        let app = w.app.clone();
        let request = axum::http::Request::post(format!(
            "{}/channels/{general}/attachments",
            harmony_server::chat::BASE_PATH
        ))
        .header("authorization", format!("Bearer {}", alice.token))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            json!({ "size": 5000, "sha256": "A".repeat(43) }).to_string(),
        ))
        .unwrap();
        tasks.spawn(async move { tower::ServiceExt::oneshot(app, request).await.unwrap() });
    }
    let answers = tasks.join_all().await;
    let created = answers
        .iter()
        .filter(|r| r.status() == StatusCode::CREATED)
        .count();
    assert_eq!(created, 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_quota_of_zero_is_none_and_slots_are_rate_limited() {
    let w = world!(|c| c.max_attachment_storage_bytes = 0);
    let alice = w.user();
    let (_, general, _) = club(&w, &alice, &[]).await;
    // Ten pictures and their thumbnails at once, and more than that, pass.
    for _ in 0..60 {
        let (s, body) = slot(&w, &alice, &general, 1024 * 1024).await;
        assert_eq!(s, StatusCode::CREATED, "{body}");
    }
    let (s, body) = slot(&w, &alice, &general, 1).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{body}");
}

fn png() -> Vec<u8> {
    let mut out = std::io::Cursor::new(Vec::new());
    image::RgbaImage::new(4, 4)
        .write_to(&mut out, image::ImageFormat::Png)
        .unwrap();
    out.into_inner()
}

async fn post_image(w: &World, u: &User) -> (StatusCode, Value) {
    let (status, _, bytes) = w
        .raw(Some(u), "POST", "/images", Some("image/png"), png(), &[])
        .await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn stored_image(w: &World, id: &str, owner: &str, age: i64) {
    sqlx::query(
        "INSERT INTO chat_images (id, owner, content_type, data, created_at) \
         VALUES ($1, $2, 'image/webp', ''::bytea, $3)",
    )
    .bind(id)
    .bind(owner)
    .bind(now_ms() - age)
    .execute(&w.pool)
    .await
    .unwrap();
}

async fn run(w: &World, sql: &str, binds: &[&str]) {
    let mut query = sqlx::query(sql);
    for b in binds {
        query = query.bind(*b);
    }
    query.execute(&w.pool).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn public_images_are_limited_per_owner() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    for _ in 0..20 {
        let (s, body) = post_image(&w, &alice).await;
        assert_eq!(s, StatusCode::CREATED, "{body}");
    }
    let (s, body) = post_image(&w, &alice).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{body}");
    for n in 0..200 {
        stored_image(&w, &format!("LIMIT{}{n}", bob.session), &bob.fid, 0).await;
    }
    let (s, body) = post_image(&w, &bob).await;
    assert_eq!(code(&body), "LIMIT_REACHED", "{s} {body}");
    // Emoji pictures have their own limits and do not count.
    let (community, _, _) = club(&w, &bob, &[]).await;
    run(
        &w,
        "INSERT INTO chat_emoji (id, community_id, name, animated, mime, size, created_by, created_at) \
         VALUES ($1, $2, 'one', false, 'image/png', 1, $3, 0)",
        &[&format!("LIMIT{}0", bob.session), &community, &bob.fid],
    )
    .await;
    let (s, body) = post_image(&w, &bob).await;
    assert_eq!(s, StatusCode::CREATED, "{body}");
}

/// Lets 31 days pass for the pictures of `owner` that are marked as unused.
async fn age_unused(w: &World, owner: &str) {
    run(
        w,
        "UPDATE chat_images SET unused_since = unused_since - 31 * 86400000::bigint \
         WHERE owner = $1",
        &[owner],
    )
    .await;
}

async fn kept(w: &World, id: &str) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM chat_images WHERE id = $1)")
        .bind(id)
        .fetch_one(&w.pool)
        .await
        .unwrap()
}

async fn set_avatar(w: &World, u: &User, id: &str) {
    let (s, body) = w.patch(u, "/me/profile", json!({ "avatar": id })).await;
    assert_eq!(s, StatusCode::OK, "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_picture_is_kept_for_a_month() {
    let w = world_exclusive!();
    let alice = w.user();
    let first = harmony_server::chat::ulid();
    let second = harmony_server::chat::ulid();
    for id in [&first, &second] {
        stored_image(&w, id, &alice.fid, 2 * DAY).await;
    }
    set_avatar(&w, &alice, &first).await;
    set_avatar(&w, &alice, &second).await;
    // Replaced just now: stays.
    w.handle.sweep_images().await.unwrap();
    w.handle.sweep_images().await.unwrap();
    assert!(kept(&w, &first).await);
    // Used again after most of its month: it is in use at once, and when it is replaced
    // again, the month starts anew.
    age_unused(&w, &alice.fid).await;
    set_avatar(&w, &alice, &first).await;
    set_avatar(&w, &alice, &second).await;
    w.handle.sweep_images().await.unwrap();
    assert!(kept(&w, &first).await);
    set_avatar(&w, &alice, &first).await;
    age_unused(&w, &alice.fid).await;
    w.handle.sweep_images().await.unwrap();
    assert!(kept(&w, &first).await);
    assert!(kept(&w, &second).await);
    age_unused(&w, &alice.fid).await;
    w.handle.sweep_images().await.unwrap();
    assert!(!kept(&w, &second).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_picture_that_was_never_used_is_deleted_after_a_day() {
    let w = world_exclusive!();
    let alice = w.user();
    let [never, new, used] =
        [2 * DAY, DAY / 2, 2 * DAY].map(|age| (harmony_server::chat::ulid(), age));
    for (id, age) in [&never, &new, &used] {
        stored_image(&w, id, &alice.fid, *age).await;
    }
    // Taken into use and replaced between two sweeps: no sweep ever sees it in use.
    set_avatar(&w, &alice, &used.0).await;
    let (s, body) = w
        .patch(&alice, "/me/profile", json!({ "avatar": null }))
        .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    w.handle.sweep_images().await.unwrap();
    assert!(!kept(&w, &never.0).await);
    assert!(kept(&w, &new.0).await);
    assert!(kept(&w, &used.0).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sweep_of_pictures_runs_at_most_once_an_hour() {
    let w = world_exclusive!();
    let alice = w.user();
    w.handle.sweep().await.unwrap();
    let id = harmony_server::chat::ulid();
    stored_image(&w, &id, &alice.fid, 2 * DAY).await;
    w.handle.sweep().await.unwrap();
    let marked: Option<i64> =
        sqlx::query_scalar("SELECT unused_since FROM chat_images WHERE id = $1")
            .bind(&id)
            .fetch_one(&w.pool)
            .await
            .unwrap();
    assert_eq!(marked, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn replaced_and_never_used_pictures_do_not_count_against_the_limit() {
    let w = world!();
    let bob = w.user();
    for n in 0..200 {
        stored_image(&w, &format!("OLD{}{n}", bob.session), &bob.fid, 2 * DAY).await;
    }
    run(
        &w,
        "UPDATE chat_images SET unused_since = 0 WHERE owner = $1",
        &[&bob.fid],
    )
    .await;
    let (s, body) = post_image(&w, &bob).await;
    assert_eq!(s, StatusCode::CREATED, "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_channel_has_a_limit_of_overwrites() {
    let w = world!();
    let alice = w.user();
    let (community, general, _) = club(&w, &alice, &[]).await;
    let many = |n: usize| -> Vec<Value> {
        (0..n)
            .map(|i| overwrite("member", &format!("u{i}@example.org"), 0, 0))
            .collect()
    };
    let path = format!("/communities/{community}/channels");
    let body = json!({ "type": "text", "name": "full", "overwrites": many(101) });
    let (s, answer) = w.post(&alice, &path, body).await;
    assert_eq!(code(&answer), "VALIDATION_FAILED", "{s} {answer}");
    let path = format!("/channels/{general}");
    let set = async |n: usize| {
        w.patch(&alice, &path, json!({ "overwrites": many(n) }))
            .await
    };
    let (s, answer) = set(101).await;
    assert_eq!(code(&answer), "VALIDATION_FAILED", "{s} {answer}");
    let (s, answer) = set(100).await;
    assert_eq!(s, StatusCode::OK, "{answer}");
    // A channel from before the limit can be made smaller.
    run(
        &w,
        "UPDATE chat_channels SET overwrites = $2::jsonb WHERE id = $1",
        &[&general, &json!(many(130)).to_string()],
    )
    .await;
    let (s, answer) = set(131).await;
    assert_eq!(code(&answer), "VALIDATION_FAILED", "{s} {answer}");
    let (s, answer) = set(120).await;
    assert_eq!(s, StatusCode::OK, "{answer}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_old_empty_slot_neither_counts_nor_stays() {
    let w = world_exclusive!();
    let alice = w.user();
    let (_, general, _) = club(&w, &alice, &[]).await;
    let (s, old) = slot(&w, &alice, &general, 25 * 1024 * 1024).await;
    assert_eq!(s, StatusCode::CREATED, "{old}");
    let id = old["id"].as_str().unwrap();
    sqlx::query(
        "UPDATE chat_attachments SET created_at = created_at - 3700000, size = $2 WHERE id = $1",
    )
    .bind(id)
    .bind(1_i64 << 30)
    .execute(&w.pool)
    .await
    .unwrap();
    let (s, body) = slot(&w, &alice, &general, 1000).await;
    assert_eq!(s, StatusCode::CREATED, "{body}");
    w.handle.sweep().await.unwrap();
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM chat_attachments WHERE uploader = $1")
        .bind(&alice.fid)
        .fetch_one(&w.pool)
        .await
        .unwrap();
    assert_eq!(left, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sweep_removes_only_old_images_nothing_refers_to() {
    let w = world_exclusive!();
    let alice = w.user();
    let (community, general, _) = club(&w, &alice, &[]).await;
    let fid = alice.fid.as_str();
    let prefix = harmony_server::chat::ulid;
    let names = [
        "icon", "cbanner", "dmicon", "avatar", "banner", "pavatar", "pbanner", "member", "dm",
        "inbox", "dmreport", "report", "hook", "post", "emoji", "sticker", "young", "orphan",
    ];
    let ids: std::collections::HashMap<&str, String> =
        names.iter().map(|n| (*n, prefix())).collect();
    for name in names {
        let age = if name == "young" { DAY / 2 } else { 2 * DAY };
        stored_image(&w, &ids[name], fid, age).await;
    }
    let id = |n: &str| ids[n].as_str();
    let cert = |n: &str| json!({ "statement": { "profile": { "avatar": id(n) } } }).to_string();
    let url = |n: &str| format!("https://chat.example/_harmony/images/{}", id(n));
    run(
        &w,
        "UPDATE chat_communities SET icon = $2, banner = $3 WHERE id = $1",
        &[&community, id("icon"), id("cbanner")],
    )
    .await;
    run(
        &w,
        "UPDATE chat_channels SET icon = $2 WHERE id = $1",
        &[&general, id("dmicon")],
    )
    .await;
    run(
        &w,
        "INSERT INTO chat_profiles (fid, avatar, banner) VALUES ($1, $2, $3) \
         ON CONFLICT (fid) DO UPDATE SET avatar = $2, banner = $3",
        &[fid, id("avatar"), id("banner")],
    )
    .await;
    run(
        &w,
        "INSERT INTO personas (actor_fid, pid, avatar, banner, secret_hash) VALUES ($1, 'p', $2, $3, '')",
        // One with its hash (§2.11.8).
        &[
            fid,
            &harmony_core::profile::picture::pin(id("pavatar"), b"x"),
            id("pbanner"),
        ],
    )
    .await;
    run(
        &w,
        "UPDATE chat_members SET persona = $3::jsonb WHERE community_id = $1 AND fid = $2",
        &[&community, fid, &cert("member")],
    )
    .await;
    run(
        &w,
        "INSERT INTO chat_dm_recipients (channel_id, fid, persona) VALUES ($1, $2, $3::jsonb)",
        &[&general, fid, &cert("dm")],
    )
    .await;
    run(
        &w,
        "INSERT INTO chat_inbox (id, fid, from_fid, kind, host, channel_id, created_at, request) \
         VALUES ($1, $2, $2, 'dm_request', 'h', 'c', 0, $3::jsonb)",
        &[&prefix(), fid, &cert("inbox")],
    )
    .await;
    run(
        &w,
        "INSERT INTO chat_dm_request_reports (id, reporter, from_fid, item, created_at) \
         VALUES ($1, $2, $2, $3::jsonb, 0)",
        &[&prefix(), fid, &cert("dmreport")],
    )
    .await;
    run(
        &w,
        "INSERT INTO chat_reports (id, channel_id, reporter, reason, evidence, created_at) \
         VALUES ($1, $2, $3, 'spam', $4::jsonb, 0)",
        &[&prefix(), &general, fid, &cert("report")],
    )
    .await;
    run(
        &w,
        "INSERT INTO chat_webhooks (id, community_id, channel_id, name, avatar_url, token_hash, \
         created_by, created_at) VALUES ($1, $2, $3, 'hook', $4, ''::bytea, $5, 0)",
        &[&prefix(), &community, &general, &url("hook"), fid],
    )
    .await;
    run(
        &w,
        "INSERT INTO chat_messages (id, channel_id, kind, author, session_id, cert_serial, \
         group_id, epoch, nonce, ciphertext, client_ref, client_ts, signature, created_at, webhook) \
         VALUES ($1, $2, 'message', 'hook', '', '', '', 0, '', '', $1, 0, '', 0, $3::jsonb)",
        &[
            &prefix(),
            &general,
            &json!({ "name": "hook", "avatar_url": url("post") }).to_string(),
        ],
    )
    .await;
    for (table, name) in [("chat_emoji", "emoji"), ("chat_stickers", "sticker")] {
        run(
            &w,
            &format!(
                "INSERT INTO {table} (id, community_id, name, animated, mime, size, created_by, \
                 created_at) VALUES ($1, $2, 'x', false, 'image/png', 1, $3, 0)"
            ),
            &[id(name), &community, fid],
        )
        .await;
    }

    // The first marks them as unused; a month later they go.
    w.handle.sweep_images().await.unwrap();
    age_unused(&w, fid).await;
    w.handle.sweep_images().await.unwrap();

    let left: Vec<String> = sqlx::query_scalar("SELECT id FROM chat_images WHERE id = ANY($1)")
        .bind(ids.values().cloned().collect::<Vec<_>>())
        .fetch_all(&w.pool)
        .await
        .unwrap();
    let mut gone: Vec<&str> = names
        .iter()
        .copied()
        .filter(|n| !left.contains(&ids[n]))
        .collect();
    gone.sort_unstable();
    assert_eq!(gone, ["orphan"]);
}

fn overwrite(kind: &str, id: &str, allow: u64, deny: u64) -> Value {
    json!({ "type": kind, "id": id, "allow": allow.to_string(), "deny": deny.to_string() })
}

async fn channel(w: &World, owner: &User, community: &str, body: Value) -> String {
    let path = format!("/communities/{community}/channels");
    let (s, ch) = w.post(owner, &path, body).await;
    assert_eq!(s, StatusCode::CREATED, "{ch}");
    ch["id"].as_str().unwrap().to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_that_changes_nothing_does_nothing() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let (community, _, _) = club(&w, &alice, &[&bob, &carol]).await;
    let role = w.role(&alice, &community, "r", 0).await;
    w.give_role(&alice, &community, &carol, &[&role]).await;
    let path = format!("/communities/{community}/members/{}", carol.fid);
    let before = w.events.all().len();
    // Bob may change nothing of Carol's, and asks for nothing.
    let (s, member) = w.patch(&bob, &path, json!({})).await;
    assert_eq!(s, StatusCode::OK, "{member}");
    assert_eq!(member["fid"], carol.fid.as_str());
    let (s, body) = w
        .patch(&alice, &path, json!({ "nick": null, "roles": [role] }))
        .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(w.events.all().len(), before, "no event");

    // A nickname is told once, and says nothing about channels.
    let seen = w.events.for_actor(&bob.fid, "channel.update").len();
    let (s, body) = w.patch(&alice, &path, json!({ "nick": "Caz" })).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["nick"], "Caz");
    assert_eq!(w.events.for_actor(&bob.fid, "member.update").len(), 2);
    assert_eq!(w.events.for_actor(&bob.fid, "channel.update").len(), seen);
}

#[tokio::test(flavor = "multi_thread")]
async fn member_changes_are_rate_limited() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let (community, _, _) = club(&w, &alice, &[&bob]).await;
    let path = format!("/communities/{community}/members/{}", bob.fid);
    for _ in 0..60 {
        let (s, body) = w.patch(&bob, &path, json!({})).await;
        assert_eq!(s, StatusCode::OK, "{body}");
    }
    let (s, body) = w.patch(&bob, &path, json!({})).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{body}");
    // Somebody who manages roles, as a bot that gives each who joins one, may do more.
    for _ in 0..600 {
        let (s, body) = w.patch(&alice, &path, json!({})).await;
        assert_eq!(s, StatusCode::OK, "{body}");
    }
    let (s, body) = w.patch(&alice, &path, json!({})).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{body}");
}

/// Computing all channels of a community at once gives what each channel alone gives.
#[tokio::test(flavor = "multi_thread")]
async fn visibility_in_one_pass_is_the_same_as_channel_by_channel() {
    use harmony_server::chat::perms::{SEND_MESSAGES, VIEW_CHANNEL};
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let (dave, mallory) = (w.user(), w.user_on("evil.test"));
    let (community, _, _) = club(&w, &alice, &[&bob, &carol, &dave, &mallory]).await;
    let mods = w.role(&alice, &community, "mods", 0).await;
    let admins = w
        .role(
            &alice,
            &community,
            "admins",
            harmony_server::chat::perms::ADMINISTRATOR,
        )
        .await;
    w.give_role(&alice, &community, &bob, &[&mods]).await;
    w.give_role(&alice, &community, &dave, &[&admins]).await;
    let private = overwrite("role", &community, 0, VIEW_CHANNEL);
    let category = channel(
        &w,
        &alice,
        &community,
        json!({ "type": "category", "name": "staff",
                "overwrites": [private, overwrite("role", &mods, VIEW_CHANNEL, 0)] }),
    )
    .await;
    for (name, extra) in [
        ("inherits", json!({ "parent_id": category })),
        (
            "own",
            json!({ "parent_id": category, "inherit_overwrites": false,
                    "overwrites": [private, overwrite("member", &carol.fid, VIEW_CHANNEL, 0)] }),
        ),
        (
            "open",
            json!({ "parent_id": category, "inherit_overwrites": false }),
        ),
        (
            "not-carol",
            json!({ "overwrites": [overwrite("member", &carol.fid, SEND_MESSAGES, VIEW_CHANNEL)] }),
        ),
    ] {
        let mut body = json!({ "type": "text", "name": name });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        channel(&w, &alice, &community, body).await;
    }
    let timeout = format!("/communities/{community}/members/{}/timeout", carol.fid);
    let until = json!({ "until": harmony_server::chat::now_ms() + 3_600_000 });
    let (s, body) = w.put(&alice, &timeout, until).await;
    assert!(s.is_success(), "{body}");
    // A channel whose category is gone.
    run(
        &w,
        "UPDATE chat_channels SET parent_id = 'gone' WHERE community_id = $1 AND name = 'open'",
        &[&community],
    )
    .await;
    let block = json!({ "federation_policy": { "mode": "blocklist", "domains": ["evil.test"] } });
    let (s, body) = w
        .patch(&alice, &format!("/communities/{community}"), block)
        .await;
    assert_eq!(s, StatusCode::OK, "{body}");

    let (at_once, each) = harmony_server::chat::testing::visibility_both(&w.handle, &community)
        .await
        .unwrap();
    assert_eq!(at_once, each);
    let sizes: std::collections::BTreeSet<usize> =
        each.values().map(std::collections::BTreeSet::len).collect();
    assert!(sizes.len() >= 2, "{sizes:?}");
    assert!(each.values().all(|v| !v.contains(&mallory.fid)));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_keeps_a_limited_number_of_edits_read_in_pages() {
    let w = world!();
    let alice = w.user();
    let (_, general, group) = club(&w, &alice, &[]).await;
    let env = w.envelope(&alice, &general, &group, 0);
    let (s, message) = w.send_envelope(&alice, &general, &env).await;
    assert_eq!(s, StatusCode::CREATED, "{message}");
    let mid = message["id"].as_str().unwrap();
    // Older than any ID the server gives out, and more than are kept.
    let old = |n: usize| format!("000000000000000000{n:08}");
    for n in 0..120 {
        run(
            &w,
            "INSERT INTO chat_messages (id, channel_id, kind, target_id, author, session_id, \
             cert_serial, group_id, epoch, nonce, ciphertext, client_ref, client_ts, signature, \
             created_at) SELECT $1 || id, channel_id, 'edit', id, author, session_id, cert_serial, \
             group_id, epoch, nonce, ciphertext, $1 || id, 0, signature, 0 \
             FROM chat_messages WHERE id = $2",
            &[&old(n), mid],
        )
        .await;
    }
    // A file the second edit added.
    let dropped = format!("{}{mid}", old(1));
    let file = harmony_server::chat::ulid();
    run(
        &w,
        "INSERT INTO chat_attachments (id, channel_id, uploader, size, sha256, message_id, created_at) \
         VALUES ($1, $2, $3, 1, '', $4, 0)",
        &[&file, &general, &alice.fid, &dropped],
    )
    .await;

    let mut edit = w.envelope(&alice, &general, &group, 0);
    edit.kind = "edit".into();
    edit.target_id = Some(mid.to_owned());
    w.sign(&alice, &general, &mut edit);
    let path = format!("/channels/{general}/messages/{mid}/edits");
    let body = serde_json::to_value(&edit).unwrap();
    let (s, latest) = w.post(&alice, &path, body).await;
    assert_eq!(s, StatusCode::CREATED, "{latest}");

    // Without a query, as clients before paging ask, everything comes.
    let (s, all) = w.get(&alice, &path).await;
    assert_eq!(s, StatusCode::OK, "{all}");
    let items = all["items"].as_array().unwrap();
    assert_eq!(items.len(), 100);
    assert_eq!(items[0]["id"], format!("{}{mid}", old(0)).as_str());
    assert_eq!(items[1]["id"], format!("{}{mid}", old(22)).as_str());
    assert_eq!(items[99]["id"], latest["id"]);
    assert!(all["next"].is_null());
    let attached: String =
        sqlx::query_scalar("SELECT message_id FROM chat_attachments WHERE id = $1")
            .bind(&file)
            .fetch_one(&w.pool)
            .await
            .unwrap();
    assert_eq!(attached, mid, "the file stays with the message");

    // Two at the same moment: both are taken and the number kept stays.
    let two = [0, 1].map(|_| {
        let mut e = w.envelope(&alice, &general, &group, 0);
        e.kind = "edit".into();
        e.target_id = Some(mid.to_owned());
        w.sign(&alice, &general, &mut e);
        serde_json::to_value(&e).unwrap()
    });
    let [a, b] = two;
    let (a, b) = tokio::join!(w.post(&alice, &path, a), w.post(&alice, &path, b));
    assert_eq!(a.0, StatusCode::CREATED, "{}", a.1);
    assert_eq!(b.0, StatusCode::CREATED, "{}", b.1);
    let (_, all) = w.get(&alice, &path).await;
    let items = all["items"].as_array().unwrap();
    assert_eq!(items.len(), 100);

    let mut seen = Vec::new();
    let mut query = "?limit=40".to_owned();
    loop {
        let (s, page) = w.get(&alice, &format!("{path}{query}")).await;
        assert_eq!(s, StatusCode::OK, "{page}");
        seen.extend(page["items"].as_array().unwrap().clone());
        let Some(next) = page["next"].as_str() else {
            break;
        };
        query = format!("?limit=40&after={next}");
    }
    assert_eq!(&seen, items);
}

/// Every account has its own allowance, so another server's accounts share one total.
#[tokio::test(flavor = "multi_thread")]
async fn another_servers_accounts_share_one_storage_total() {
    let w = world!(|c| {
        c.max_images_per_server = 2;
        c.max_attachment_storage_per_server_bytes = 9000;
    });
    // A server of its own for this run: the database is shared.
    let domain = format!("q{}.example", w.user().session);
    let (one, two) = (w.user_on(&domain), w.user_on(&domain));
    let ported = w.user_on(&format!("{domain}:8443"));
    for u in [&one, &two] {
        let (s, body) = post_image(&w, u).await;
        assert_eq!(s, StatusCode::CREATED, "{body}");
    }
    let (s, body) = post_image(&w, &ported).await;
    assert_eq!(code(&body), "LIMIT_REACHED", "{s} {body}");
    // One that nothing refers to any more is still kept here, so it counts.
    run(
        &w,
        "UPDATE chat_images SET unused_since = 1, created_at = 0 WHERE owner = $1",
        &[&one.fid],
    )
    .await;
    let (s, body) = post_image(&w, &ported).await;
    assert_eq!(code(&body), "LIMIT_REACHED", "{s} {body}");
    for u in [w.user(), w.user(), w.user()] {
        let (s, body) = post_image(&w, &u).await;
        assert_eq!(s, StatusCode::CREATED, "{body}");
    }

    let owner = w.user();
    let (_, general, _) = club(&w, &owner, &[&one, &two, &ported]).await;
    for u in [&one, &two] {
        let (s, body) = slot(&w, u, &general, 4500).await;
        assert_eq!(s, StatusCode::CREATED, "{body}");
    }
    let (s, body) = slot(&w, &ported, &general, 1).await;
    assert_eq!(code(&body), "QUOTA_EXCEEDED", "{s} {body}");
    let (s, body) = slot(&w, &owner, &general, 50_000).await;
    assert_eq!(s, StatusCode::CREATED, "{body}");
}

/// A tiny file takes a row, a file and its metadata all the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_small_attachment_counts_as_four_kib() {
    let w = world!(|c| c.max_attachment_storage_bytes = 10_000);
    let alice = w.user();
    let (_, general, _) = club(&w, &alice, &[]).await;
    for _ in 0..2 {
        let (s, body) = slot(&w, &alice, &general, 1).await;
        assert_eq!(s, StatusCode::CREATED, "{body}");
    }
    let (s, body) = slot(&w, &alice, &general, 1).await;
    assert_eq!(code(&body), "QUOTA_EXCEEDED", "{s} {body}");
    assert_eq!(body["error"]["details"]["used"], 8192, "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_owner_is_refused_before_the_picture_is_decoded() {
    let w = world!();
    let bob = w.user();
    for n in 0..200 {
        stored_image(&w, &format!("EARLY{}{n}", bob.session), &bob.fid, 0).await;
    }
    let broken = b"\x89PNG\r\n\x1a\nbroken".to_vec();
    let (status, _, bytes) = w
        .raw(
            Some(&bob),
            "POST",
            "/images",
            Some("image/png"),
            broken,
            &[],
        )
        .await;
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    assert_eq!(code(&body), "LIMIT_REACHED", "{status} {body}");
}

/// The counts per server have indexes of their own expression.
#[tokio::test(flavor = "multi_thread")]
async fn the_counts_per_server_can_use_an_index() {
    let w = world!();
    for (table, column, index) in [
        ("chat_images", "owner", "chat_images_server"),
        ("chat_attachments", "uploader", "chat_attachments_server"),
    ] {
        let mut tx = w.pool.begin().await.unwrap();
        sqlx::query("SET LOCAL enable_seqscan = off")
            .execute(&mut *tx)
            .await
            .unwrap();
        let plan: Vec<String> = sqlx::query_scalar(&format!(
            "EXPLAIN SELECT count(*) FROM {table} \
             WHERE split_part(split_part(lower({column}), '@', 2), ':', 1) = 'x.example'"
        ))
        .fetch_all(&mut *tx)
        .await
        .unwrap();
        assert!(plan.join("\n").contains(index), "{plan:?}");
    }
}
