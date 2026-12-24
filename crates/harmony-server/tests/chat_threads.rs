// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Threads, forum channels and announcement channels (chat spec v0.2 §2.18, §5.17). Needs
//! `HARMONY_TEST_DATABASE_URL`.

#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::doc_markdown,
    clippy::many_single_char_names,
    clippy::assert_is_empty
)]

mod chat_support;

use axum::http::StatusCode;
use chat_support::{User, World, code};
use harmony_server::chat::perms;
use serde_json::{Value, json};

struct Club {
    id: String,
    general: String,
    group: String,
}

async fn club(w: &World, owner: &User, members: &[&User]) -> Club {
    let view = w.community(owner, "Club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    let general = World::general(&view);
    let group = w.make_group(owner).await;
    for m in members {
        w.join(owner, &id, m).await;
        w.join_roster(&group, m, 0).await;
    }
    Club { id, general, group }
}

/// Creates a channel in the community's first scope.
async fn channel(w: &World, owner: &User, c: &Club, kind: &str, name: &str) -> String {
    let (s, ch) = w
        .post(
            owner,
            &format!("/communities/{}/channels", c.id),
            json!({ "type": kind, "name": name }),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{ch}");
    let id = ch["id"].as_str().unwrap().to_owned();
    // Same scope as `general`, so the channel shares its MLS group.
    assert_eq!(group_of(w, &id).await, c.group);
    id
}

async fn group_of(w: &World, cid: &str) -> String {
    sqlx::query_scalar("SELECT group_id FROM chat_channels WHERE id = $1")
        .bind(cid)
        .fetch_one(&w.pool)
        .await
        .unwrap()
}

async fn say(w: &World, _c: &Club, u: &User, cid: &str) -> String {
    let env = w.envelope(u, cid, &group_of(w, cid).await, 0);
    let (status, body) = w.send_envelope(u, cid, &env).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["id"].as_str().unwrap().to_owned()
}

async fn say_in(w: &World, _c: &Club, u: &User, cid: &str, tid: &str) -> (StatusCode, Value) {
    let env = w.envelope(u, cid, &group_of(w, cid).await, 0);
    w.post(
        u,
        &format!("/channels/{cid}/messages?thread_id={tid}"),
        serde_json::to_value(&env).unwrap(),
    )
    .await
}

async fn start(w: &World, u: &User, cid: &str, mid: &str, name: &str) -> (StatusCode, Value) {
    w.post(
        u,
        &format!("/channels/{cid}/threads"),
        json!({ "name": name, "message_id": mid }),
    )
    .await
}

async fn deny_for_everyone(w: &World, owner: &User, c: &Club, cid: &str, bits: u64) {
    let ow = json!([{ "type": "role", "id": c.id, "allow": "0", "deny": bits.to_string() }]);
    let (s, b) = w
        .patch(
            owner,
            &format!("/channels/{cid}"),
            json!({ "overwrites": ow, "inherit_overwrites": false }),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

#[tokio::test]
async fn a_thread_starts_from_a_message_and_keeps_its_messages_out_of_the_channel() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let c = club(&w, &alice, &[&bob]).await;
    let cid = &c.general;
    let m1 = say(&w, &c, &alice, cid).await;

    w.events.clear();
    let (s, t) = start(&w, &bob, cid, &m1, "Plans").await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let thread = &t["thread"];
    assert!(t["message"].is_null());
    assert_eq!(thread["name"], "Plans");
    assert_eq!(thread["owner"], bob.fid);
    assert_eq!(thread["origin_message_id"], m1);
    assert_eq!(thread["channel_id"], *cid);
    assert_eq!(thread["archived"], false);
    assert_eq!(thread["locked"], false);
    assert_eq!(thread["auto_archive_minutes"], 1440);
    assert_eq!(thread["message_count"], 0);
    let tid = thread["id"].as_str().unwrap().to_owned();
    for who in [&alice, &bob] {
        let got = w.events.for_actor(&who.fid, "thread.create");
        assert_eq!(got.len(), 1, "{}", who.fid);
        assert_eq!(got[0].data["id"], tid);
    }

    // One thread per message; bad input is refused.
    let (s, b) = start(&w, &alice, cid, &m1, "Again").await;
    assert_eq!((s, code(&b)), (StatusCode::CONFLICT, "ALREADY_EXISTS"));
    let m2 = say(&w, &c, &alice, cid).await;
    let (s, b) = start(&w, &alice, cid, &m2, "").await;
    assert_eq!(
        (s, code(&b)),
        (StatusCode::BAD_REQUEST, "VALIDATION_FAILED")
    );
    let (s, b) = w
        .post(
            &alice,
            &format!("/channels/{cid}/threads"),
            json!({ "name": "x", "message_id": m2, "auto_archive_minutes": 7 }),
        )
        .await;
    assert_eq!(
        (s, code(&b)),
        (StatusCode::BAD_REQUEST, "VALIDATION_FAILED")
    );
    let (s, b) = start(&w, &alice, cid, &harmony_server::chat::ulid(), "Ghost").await;
    assert_eq!((s, code(&b)), (StatusCode::NOT_FOUND, "NOT_FOUND"));

    // Messages in the thread: stored with thread_id, announced, counted, not in the channel.
    w.events.clear();
    let (s, in1) = say_in(&w, &c, &alice, cid, &tid).await;
    assert_eq!(s, StatusCode::CREATED, "{in1}");
    assert_eq!(in1["thread_id"], tid);
    let (s, in2) = say_in(&w, &c, &bob, cid, &tid).await;
    assert_eq!(s, StatusCode::CREATED, "{in2}");
    let got = w.events.for_actor(&bob.fid, "message.create");
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].data["thread_id"], tid);
    let (_, list) = w.get(&bob, &format!("/channels/{cid}/messages")).await;
    let ids: Vec<&str> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [m1.as_str(), m2.as_str()]);
    assert!(list["items"][0]["thread_id"].is_null());
    let (_, inside) = w
        .get(&bob, &format!("/channels/{cid}/messages?thread_id={tid}"))
        .await;
    assert_eq!(inside["items"].as_array().unwrap().len(), 2);
    assert_eq!(inside["items"][0]["id"], in1["id"]);
    assert_eq!(inside["has_more_before"], false);

    // The thread shows the count and last message; the list has it.
    let (s, got) = w.get(&bob, &format!("/threads/{tid}")).await;
    assert_eq!(s, StatusCode::OK, "{got}");
    assert_eq!(got["message_count"], 2);
    assert_eq!(got["last_message_id"], in2["id"]);
    let (_, all) = w.get(&bob, &format!("/channels/{cid}/threads")).await;
    assert_eq!(all["items"].as_array().unwrap().len(), 1);
    // A thread of another channel is not reachable through this one.
    let other = channel(&w, &alice, &c, "text", "other").await;
    let env = w.envelope(&alice, &other, &group_of(&w, &other).await, 0);
    let (s, b) = w
        .post(
            &alice,
            &format!("/channels/{other}/messages?thread_id={tid}"),
            serde_json::to_value(&env).unwrap(),
        )
        .await;
    assert_eq!((s, code(&b)), (StatusCode::NOT_FOUND, "NOT_FOUND"));
    // Nor can a message that is in a thread start another.
    let (s, b) = start(&w, &alice, cid, in1["id"].as_str().unwrap(), "Nested").await;
    assert_eq!(
        (s, code(&b)),
        (StatusCode::BAD_REQUEST, "VALIDATION_FAILED")
    );

    // Outsiders do not see threads.
    let eve = w.user();
    let (s, _) = w.get(&eve, &format!("/threads/{tid}")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // The kept count follows messages that are removed.
    let gone = in1["id"].as_str().unwrap();
    sqlx::query("DELETE FROM chat_messages WHERE id = $1")
        .bind(gone)
        .execute(&w.pool)
        .await
        .unwrap();
    let (_, got) = w.get(&bob, &format!("/threads/{tid}")).await;
    assert_eq!(got["message_count"], 1);
}

#[tokio::test]
async fn thread_permissions_are_separate_from_sending() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let c = club(&w, &alice, &[&bob]).await;
    let cid = &c.general;
    let m1 = say(&w, &c, &alice, cid).await;
    let (_, t) = start(&w, &alice, cid, &m1, "Open").await;
    let tid = t["thread"]["id"].as_str().unwrap().to_owned();

    deny_for_everyone(
        &w,
        &alice,
        &c,
        cid,
        perms::CREATE_THREADS | perms::SEND_MESSAGES_IN_THREADS,
    )
    .await;
    let m2 = say(&w, &c, &alice, cid).await;
    let (s, b) = start(&w, &bob, cid, &m2, "Mine").await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "MISSING_PERMISSION"));
    assert_eq!(b["details"]["permission"], "CREATE_THREADS");
    // SEND_MESSAGES does not let Bob into threads.
    let (s, b) = say_in(&w, &c, &bob, cid, &tid).await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "MISSING_PERMISSION"));
    assert_eq!(b["details"]["permission"], "SEND_MESSAGES_IN_THREADS");

    // ...but he can still talk in the channel, and read the thread.
    say(&w, &c, &bob, cid).await;
    let (s, _) = w.get(&bob, &format!("/threads/{tid}")).await;
    assert_eq!(s, StatusCode::OK);

    // Without SEND_MESSAGES, threads still work when SEND_MESSAGES_IN_THREADS is allowed.
    let ow = json!([
        { "type": "role", "id": c.id, "allow": "0", "deny": perms::SEND_MESSAGES.to_string() },
        { "type": "member", "id": bob.fid, "allow": perms::SEND_MESSAGES_IN_THREADS.to_string(), "deny": "0" },
    ]);
    let (s, b) = w
        .patch(
            &alice,
            &format!("/channels/{cid}"),
            json!({ "overwrites": ow, "inherit_overwrites": false }),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, b) = say_in(&w, &c, &bob, cid, &tid).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
}

#[tokio::test]
async fn threads_are_renamed_archived_locked_and_deleted_by_those_who_may() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let c = club(&w, &alice, &[&bob, &carol]).await;
    let cid = &c.general;
    let m1 = say(&w, &c, &alice, cid).await;
    let (_, t) = start(&w, &bob, cid, &m1, "Topic").await;
    let tid = t["thread"]["id"].as_str().unwrap().to_owned();
    let path = format!("/threads/{tid}");

    // The owner renames and archives; others cannot.
    let (s, b) = w.patch(&carol, &path, json!({ "name": "Hijack" })).await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "MISSING_PERMISSION"));
    assert_eq!(b["details"]["permission"], "MANAGE_THREADS");
    w.events.clear();
    let (s, b) = w
        .patch(&bob, &path, json!({ "name": "Renamed", "archived": true }))
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["name"], "Renamed");
    assert_eq!(b["archived"], true);
    let got = w.events.for_actor(&carol.fid, "thread.update");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].data["archived"], true);
    let (_, arch) = w
        .get(&carol, &format!("/channels/{cid}/threads?archived=true"))
        .await;
    assert_eq!(arch["items"].as_array().unwrap().len(), 1);
    let (_, live) = w
        .get(&carol, &format!("/channels/{cid}/threads?archived=false"))
        .await;
    assert_eq!(live["items"].as_array().unwrap().len(), 0);

    // A message unarchives it.
    w.events.clear();
    let (s, b) = say_in(&w, &c, &carol, cid, &tid).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let (_, now) = w.get(&carol, &path).await;
    assert_eq!(now["archived"], false);
    assert_eq!(w.events.for_actor(&bob.fid, "thread.update").len(), 1);

    // Only MANAGE_THREADS locks, even the owner.
    let (s, b) = w.patch(&bob, &path, json!({ "locked": true })).await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "MISSING_PERMISSION"));
    let mods = w.role(&alice, &c.id, "Mods", perms::MANAGE_THREADS).await;
    w.give_role(&alice, &c.id, &carol, &[&mods]).await;
    let (s, b) = w.patch(&carol, &path, json!({ "locked": true })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["locked"], true);
    let (s, b) = say_in(&w, &c, &bob, cid, &tid).await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "MISSING_PERMISSION"));
    let (s, b) = w.patch(&bob, &path, json!({ "archived": true })).await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "MISSING_PERMISSION"));
    let (s, _) = say_in(&w, &c, &carol, cid, &tid).await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = w.patch(&carol, &path, json!({ "locked": false })).await;
    assert_eq!(s, StatusCode::OK);

    // Auto-archive is derived from inactivity.
    sqlx::query(
        "UPDATE chat_threads SET last_activity_at = last_activity_at - 2 * 86400000 WHERE id = $1",
    )
    .bind(&tid)
    .execute(&w.pool)
    .await
    .unwrap();
    let (_, got) = w.get(&bob, &path).await;
    assert_eq!(got["archived"], true);
    let (_, arch) = w
        .get(&bob, &format!("/channels/{cid}/threads?archived=true"))
        .await;
    assert_eq!(arch["items"].as_array().unwrap().len(), 1);
    // A longer window keeps it open.
    let (s, got) = w
        .patch(&bob, &path, json!({ "auto_archive_minutes": 10080 }))
        .await;
    assert_eq!(s, StatusCode::OK, "{got}");
    assert_eq!(got["archived"], false);

    // Deleting: only the owner or MANAGE_THREADS; messages go with it.
    let dave = w.user();
    w.join(&alice, &c.id, &dave).await;
    let (s, _) = w.delete(&dave, &path).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    w.events.clear();
    let (s, _) = w.delete(&carol, &path).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let got = w.events.for_actor(&bob.fid, "thread.delete");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].data["id"], tid);
    let (s, _) = w.get(&bob, &path).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM chat_messages WHERE thread_id = $1")
        .bind(&tid)
        .fetch_one(&w.pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
    // The origin message stays.
    let (s, _) = w.get(&bob, &format!("/channels/{cid}/messages/{m1}")).await;
    assert_eq!(s, StatusCode::OK);
    // The audit log has the lock and the delete.
    let (_, log) = w
        .get(
            &alice,
            &format!("/communities/{}/audit-log?action=thread.", c.id),
        )
        .await;
    let actions: Vec<&str> = log["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["action"].as_str().unwrap())
        .collect();
    assert!(
        actions.contains(&"thread.lock") && actions.contains(&"thread.unlock"),
        "{actions:?}"
    );
    assert!(actions.contains(&"thread.delete"), "{actions:?}");

    // The owner may delete their own thread.
    let (_, t2) = start(&w, &bob, cid, &say(&w, &c, &alice, cid).await, "Mine").await;
    let (s, _) = w
        .delete(
            &bob,
            &format!("/threads/{}", t2["thread"]["id"].as_str().unwrap()),
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn thread_read_state_is_kept_per_member_and_apart_from_the_channel() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let c = club(&w, &alice, &[&bob]).await;
    let cid = &c.general;
    let m1 = say(&w, &c, &alice, cid).await;
    let (_, t) = start(&w, &alice, cid, &m1, "Talk").await;
    let tid = t["thread"]["id"].as_str().unwrap().to_owned();
    let (_, a) = say_in(&w, &c, &alice, cid, &tid).await;
    // A mention of Bob inside the thread.
    let mut env = w.envelope(&alice, cid, &c.group, 0);
    env.mention_hints = Some(harmony_server::chat::envelope::MentionHints {
        users: vec![bob.fid.clone()],
        roles: vec![],
        everyone: false,
    });
    w.sign(&alice, cid, &mut env);
    let (s, b) = w
        .post(
            &alice,
            &format!("/channels/{cid}/messages?thread_id={tid}"),
            serde_json::to_value(&env).unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");

    let (_, got) = w.get(&bob, &format!("/threads/{tid}")).await;
    assert!(got["last_read_id"].is_null());
    assert_eq!(got["mention_count"], 1);
    // The mention does not count in the channel.
    let (_, states) = w.get(&bob, "/me/read-states").await;
    let chan = states["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["channel_id"] == *cid)
        .unwrap();
    assert_eq!(chan["mention_count"], 0);

    w.events.clear();
    let (s, rs) = w
        .put(
            &bob,
            &format!("/threads/{tid}/read"),
            json!({ "message_id": b["id"] }),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{rs}");
    assert_eq!(rs["thread_id"], tid);
    assert_eq!(rs["last_read_id"], b["id"]);
    assert_eq!(rs["mention_count"], 0);
    assert_eq!(
        w.events
            .for_actor(&bob.fid, "thread.read_state.update")
            .len(),
        1
    );
    assert!(
        w.events
            .for_actor(&alice.fid, "thread.read_state.update")
            .is_empty()
    );
    // It only moves forward.
    let (_, rs) = w
        .put(
            &bob,
            &format!("/threads/{tid}/read"),
            json!({ "message_id": a["id"] }),
        )
        .await;
    assert_eq!(rs["last_read_id"], b["id"]);
    let (_, got) = w.get(&bob, &format!("/threads/{tid}")).await;
    assert_eq!(got["last_read_id"], b["id"]);
    // Alice's position is her own.
    let (_, mine) = w.get(&alice, &format!("/threads/{tid}")).await;
    assert!(mine["last_read_id"].is_null());
}

#[tokio::test]
async fn a_forum_holds_posts_that_are_threads() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let c = club(&w, &alice, &[&bob]).await;
    let forum = channel(&w, &alice, &c, "forum", "ideas").await;
    let fgroup = group_of(&w, &forum).await;

    // No top-level messages.
    let env = w.envelope(&bob, &forum, &fgroup, 0);
    let (s, b) = w.send_envelope(&bob, &forum, &env).await;
    assert_eq!(
        (s, code(&b)),
        (StatusCode::BAD_REQUEST, "VALIDATION_FAILED")
    );

    // A post needs its first message.
    let (s, b) = w
        .post(
            &bob,
            &format!("/channels/{forum}/threads"),
            json!({ "name": "Idea" }),
        )
        .await;
    assert_eq!(
        (s, code(&b)),
        (StatusCode::BAD_REQUEST, "VALIDATION_FAILED")
    );

    w.events.clear();
    let mut body = serde_json::to_value(w.envelope(&bob, &forum, &fgroup, 0)).unwrap();
    body["name"] = json!("Dark mode");
    let first = body.clone();
    let (s, b) = w
        .post(&bob, &format!("/channels/{forum}/threads"), body)
        .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let tid = b["thread"]["id"].as_str().unwrap().to_owned();
    assert_eq!(b["thread"]["name"], "Dark mode");
    assert_eq!(b["thread"]["owner"], bob.fid);
    assert!(b["thread"]["origin_message_id"].is_null());
    assert_eq!(b["thread"]["first_message_id"], b["message"]["id"]);
    assert_eq!(b["thread"]["message_count"], 1);
    assert_eq!(b["message"]["thread_id"], tid);
    assert_eq!(w.events.for_actor(&alice.fid, "thread.create").len(), 1);
    assert_eq!(w.events.for_actor(&alice.fid, "message.create").len(), 1);

    // The same post again, after a lost answer, is not made twice (§2.9.1).
    let (s, second) = w
        .post(&bob, &format!("/channels/{forum}/threads"), first.clone())
        .await;
    assert_eq!(s, StatusCode::OK, "{second}");
    assert_eq!(second["thread"]["id"], tid.as_str());
    assert_eq!(second["message"]["id"], b["message"]["id"]);
    assert_eq!(w.events.for_actor(&alice.fid, "thread.create").len(), 1);

    // Replies go in the post; the forum's timeline stays empty.
    let (s, b) = say_in(&w, &c, &alice, &forum, &tid).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let (_, inside) = w
        .get(
            &alice,
            &format!("/channels/{forum}/messages?thread_id={tid}"),
        )
        .await;
    assert_eq!(inside["items"].as_array().unwrap().len(), 2);
    let (_, top) = w.get(&alice, &format!("/channels/{forum}/messages")).await;
    assert_eq!(top["items"].as_array().unwrap().len(), 0);

    // Newest activity first.
    let mut body = serde_json::to_value(w.envelope(&alice, &forum, &fgroup, 0)).unwrap();
    body["name"] = json!("Light mode");
    let (s, second) = w
        .post(&alice, &format!("/channels/{forum}/threads"), body)
        .await;
    assert_eq!(s, StatusCode::CREATED, "{second}");
    let (_, list) = w.get(&bob, &format!("/channels/{forum}/threads")).await;
    let names: Vec<&str> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["Light mode", "Dark mode"]);
    let (s, b) = say_in(&w, &c, &bob, &forum, &tid).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let (_, list) = w.get(&bob, &format!("/channels/{forum}/threads")).await;
    assert_eq!(list["items"][0]["name"], "Dark mode");

    // The name of a reply is not the name of a post.
    let mut reply = serde_json::to_value(w.envelope(&bob, &forum, &fgroup, 0)).unwrap();
    let url = format!("/channels/{forum}/messages?thread_id={tid}");
    let (s, b) = w.post(&bob, &url, reply.clone()).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    reply["name"] = json!("A new post");
    let (s, b) = w
        .post(&bob, &format!("/channels/{forum}/threads"), reply)
        .await;
    assert_ne!(s, StatusCode::OK, "{b}");

    // Another author's post under the same name is its own.
    let mut env = w.envelope(&alice, &forum, &fgroup, 0);
    env.client_ref = first["client_ref"].as_str().unwrap().to_owned();
    w.sign(&alice, &forum, &mut env);
    let mut body = serde_json::to_value(env).unwrap();
    body["name"] = json!("Mine");
    let (s, b) = w
        .post(&alice, &format!("/channels/{forum}/threads"), body)
        .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");

    // After a deletion the post is made anew.
    let (s, b) = w.delete(&alice, &format!("/threads/{tid}")).await;
    assert!(s.is_success(), "{s} {b}");
    let (s, b) = w
        .post(&bob, &format!("/channels/{forum}/threads"), first.clone())
        .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    assert_ne!(b["thread"]["id"], tid.as_str());

    // CREATE_THREADS is what lets members post.
    deny_for_everyone(&w, &alice, &c, &forum, perms::CREATE_THREADS).await;
    let mut body = serde_json::to_value(w.envelope(&bob, &forum, &fgroup, 0)).unwrap();
    body["name"] = json!("Nope");
    let (s, b) = w
        .post(&bob, &format!("/channels/{forum}/threads"), body)
        .await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "MISSING_PERMISSION"));
}

#[tokio::test]
async fn only_announcers_post_in_an_announcement_channel() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let c = club(&w, &alice, &[&bob, &carol]).await;
    let news = channel(&w, &alice, &c, "announcement", "news").await;
    let ngroup = group_of(&w, &news).await;

    let env = w.envelope(&bob, &news, &ngroup, 0);
    let (s, b) = w.send_envelope(&bob, &news, &env).await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "MISSING_PERMISSION"));
    assert_eq!(b["details"]["permission"], "POST_ANNOUNCEMENTS");
    // MANAGE_MESSAGES is not enough on its own.
    let role = w
        .role(&alice, &c.id, "Editors", perms::MANAGE_MESSAGES)
        .await;
    w.give_role(&alice, &c.id, &bob, &[&role]).await;
    let env = w.envelope(&bob, &news, &ngroup, 0);
    let (s, _) = w.send_envelope(&bob, &news, &env).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let announcers = w
        .role(&alice, &c.id, "Announcers", perms::POST_ANNOUNCEMENTS)
        .await;
    w.give_role(&alice, &c.id, &carol, &[&announcers]).await;
    let post = say(&w, &c, &carol, &news).await;
    // The owner always may.
    say(&w, &c, &alice, &news).await;

    // Anybody discusses an announcement in a thread.
    let (s, t) = start(&w, &bob, &news, &post, "Discussion").await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let tid = t["thread"]["id"].as_str().unwrap();
    let (s, b) = say_in(&w, &c, &bob, &news, tid).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
}

#[tokio::test]
async fn new_communities_allow_threads_and_dms_have_none() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let everyone = view["roles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == view["community"]["id"])
        .unwrap();
    assert_eq!(everyone["permissions"], "203179071");

    // A thread cannot start in a DM.
    let (s, dm) = w
        .post(&alice, "/dms", json!({ "recipients": [bob.fid] }))
        .await;
    if s == StatusCode::CREATED || s == StatusCode::OK {
        let id = dm["id"].as_str().unwrap();
        let (s, b) = w
            .post(
                &alice,
                &format!("/channels/{id}/threads"),
                json!({ "name": "x", "message_id": harmony_server::chat::ulid() }),
            )
            .await;
        assert_eq!(
            (s, code(&b)),
            (StatusCode::BAD_REQUEST, "VALIDATION_FAILED")
        );
    }
}

#[tokio::test]
async fn a_channel_holds_a_thousand_unarchived_threads() {
    let w = world!();
    let alice = w.user();
    let c = club(&w, &alice, &[]).await;
    let cid = &c.general;
    sqlx::query(
        "INSERT INTO chat_threads (id, channel_id, name, owner, archived, locked, auto_archive_minutes, \
         last_activity_at, created_at) \
         SELECT lpad(i::text, 26, '0'), $1, 'bulk', $2, false, false, 10080, $3, $3 FROM generate_series(1, 1000) i",
    )
    .bind(cid)
    .bind(&alice.fid)
    .bind(harmony_server::chat::now_ms())
    .execute(&w.pool)
    .await
    .unwrap();
    let m = say(&w, &c, &alice, cid).await;
    let (s, b) = start(&w, &alice, cid, &m, "One too many").await;
    assert_eq!(
        (s, code(&b)),
        (StatusCode::BAD_REQUEST, "LIMIT_REACHED"),
        "{b}"
    );
}

async fn mark(w: &World, u: &User, tid: &str, id: Value) {
    let (s, b) = w
        .put(
            u,
            &format!("/threads/{tid}/read"),
            json!({ "message_id": id }),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

async fn thread_positions(w: &World, u: &User, tid: &str) -> Vec<Value> {
    let (s, b) = w.get(u, &format!("/threads/{tid}/read-positions")).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    b["items"].as_array().unwrap().clone()
}

#[tokio::test]
async fn thread_read_receipts_follow_the_receipt_setting() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let c = club(&w, &alice, &[&bob]).await;
    let cid = &c.general;
    let m1 = say(&w, &c, &alice, cid).await;
    let (_, t) = start(&w, &alice, cid, &m1, "Talk").await;
    let tid = t["thread"]["id"].as_str().unwrap().to_owned();
    let (_, a) = say_in(&w, &c, &alice, cid, &tid).await;
    w.events.clear();
    mark(&w, &bob, &tid, a["id"].clone()).await;
    let got = w.events.for_actor(&alice.fid, "thread.read.update");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].data["fid"], bob.fid);
    assert_eq!(got[0].data["thread_id"], tid);
    assert_eq!(got[0].data["last_read_id"], a["id"]);
    // The reader's own devices get the read state, not the receipt.
    assert!(
        w.events
            .for_actor(&bob.fid, "thread.read.update")
            .is_empty()
    );
    let items = thread_positions(&w, &alice, &tid).await;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["fid"], bob.fid);
    assert_eq!(items[0]["last_read_id"], a["id"]);

    // Opting out retracts, and shares nothing more; the position is still stored.
    w.events.clear();
    w.put(&bob, "/me/read-receipts", json!({ "send": false }))
        .await;
    let retract = w.events.for_actor(&alice.fid, "thread.read.update");
    assert_eq!(retract.len(), 1);
    assert!(retract[0].data["last_read_id"].is_null());
    assert!(thread_positions(&w, &alice, &tid).await.is_empty());
    w.events.clear();
    let (_, b) = say_in(&w, &c, &alice, cid, &tid).await;
    mark(&w, &bob, &tid, b["id"].clone()).await;
    assert!(
        w.events
            .for_actor(&alice.fid, "thread.read.update")
            .is_empty()
    );
    // One-way: Bob still sees Alice's.
    w.events.clear();
    mark(&w, &alice, &tid, b["id"].clone()).await;
    assert_eq!(w.events.for_actor(&bob.fid, "thread.read.update").len(), 1);
    assert_eq!(thread_positions(&w, &bob, &tid).await.len(), 1);
    // Turning on again publishes the stored position.
    w.events.clear();
    w.put(&bob, "/me/read-receipts", json!({ "send": true }))
        .await;
    let back = w.events.for_actor(&alice.fid, "thread.read.update");
    assert_eq!(back.len(), 1);
    assert_eq!(back[0].data["last_read_id"], b["id"]);
}

#[tokio::test]
async fn thread_messages_are_edited_reacted_to_and_moderated_like_channel_messages() {
    let w = world!();
    let (alice, bob, carol, dan) = (w.user(), w.user(), w.user(), w.user());
    let c = club(&w, &alice, &[&bob, &carol, &dan]).await;
    let cid = &c.general;
    let mods = w.role(&alice, &c.id, "Mods", perms::MANAGE_MESSAGES).await;
    w.give_role(&alice, &c.id, &carol, &[&mods]).await;
    let m1 = say(&w, &c, &alice, cid).await;
    let (s, t) = start(&w, &bob, cid, &m1, "Plans").await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let tid = t["thread"]["id"].as_str().unwrap().to_owned();
    let (s, posted) = say_in(&w, &c, &bob, cid, &tid).await;
    assert_eq!(s, StatusCode::CREATED, "{posted}");
    let mid = posted["id"].as_str().unwrap().to_owned();
    let group = group_of(&w, cid).await;

    // Anybody who can see the thread reacts.
    let tag = "AQEBAQEBAQEBAQEBAQEBAQ";
    let path = format!("/channels/{cid}/messages/{mid}/reactions");
    let mut r = w.envelope(&dan, cid, &group, 0);
    r.kind = "reaction".into();
    r.target_id = Some(mid.clone());
    r.reaction_tag = Some(tag.to_owned());
    w.sign(&dan, cid, &mut r);
    let (s, b) = w.put(&dan, &path, serde_json::to_value(r).unwrap()).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let (s, shown) = w
        .get(&bob, &format!("/channels/{cid}/messages/{mid}"))
        .await;
    assert_eq!(s, StatusCode::OK, "{shown}");
    assert_eq!(shown["reactions"][0]["count"], 1);

    // Only the author edits.
    let edit_by = |u: &User| {
        let mut e = w.envelope(u, cid, &group, 0);
        e.kind = "edit".into();
        e.target_id = Some(mid.clone());
        w.sign(u, cid, &mut e);
        serde_json::to_value(e).unwrap()
    };
    let epath = format!("/channels/{cid}/messages/{mid}/edits");
    let (s, _) = w.post(&carol, &epath, edit_by(&carol)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, b) = w.post(&bob, &epath, edit_by(&bob)).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");

    // Others delete with MANAGE_MESSAGES only.
    let url = format!("/channels/{cid}/messages/{mid}");
    let (s, _) = w.delete(&dan, &url).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = w.delete(&carol, &url).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = w.get(&bob, &url).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}
