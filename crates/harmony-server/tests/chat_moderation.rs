// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Moderation (chat spec v0.2 §2.12-§2.15): the audit log, slow mode, member timeouts and the
//! host's auto-moderation rules, plus a moderator of another server acting in a community
//! hosted here. Needs `HARMONY_TEST_DATABASE_URL`.

#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::doc_markdown,
    clippy::assert_is_empty
)]

mod chat_support;
mod fed_support;

use std::sync::Arc;

use axum::http::StatusCode;
use chat_support::{User, World, code};
use harmony_server::chat::{b64u, now_ms, perms};
use serde_json::{Value, json};

const CHAT: &str = "/.p2/harmony-chat/v0";

/// A community with an owner and one MLS group so members can send.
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

async fn say(w: &World, c: &Club, u: &User) -> (StatusCode, Value) {
    let env = w.envelope(u, &c.general, &c.group, 0);
    w.send_envelope(u, &c.general, &env).await
}

async fn log(w: &World, viewer: &User, c: &Club, query: &str) -> Vec<Value> {
    let (status, body) = w
        .get(
            viewer,
            &format!("/communities/{}/audit-log?limit=100{query}", c.id),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["items"].as_array().unwrap().clone()
}

fn actions(items: &[Value]) -> Vec<&str> {
    items
        .iter()
        .map(|i| i["action"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn the_audit_log_records_moderation_and_admin_actions() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let c = club(&w, &alice, &[&bob, &carol]).await;
    let id = &c.id;

    // Nobody but the owner (or a role with VIEW_AUDIT_LOG) reads it.
    let (status, body) = w.get(&bob, &format!("/communities/{id}/audit-log")).await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "MISSING_PERMISSION")
    );
    assert_eq!(body["details"]["permission"], "VIEW_AUDIT_LOG");
    // Joining went through invites the owner made; those are the first entries.
    let base = log(&w, &alice, &c, "").await.len();
    assert_eq!(base, 2);

    // Community and role changes.
    let (s, _) = w
        .patch(
            &alice,
            &format!("/communities/{id}"),
            json!({ "name": "Club 2" }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let mods = w
        .role(
            &alice,
            id,
            "Mods",
            perms::KICK_MEMBERS
                | perms::BAN_MEMBERS
                | perms::MANAGE_MESSAGES
                | perms::MODERATE_REPORTS,
        )
        .await;
    let (s, _) = w
        .patch(
            &alice,
            &format!("/roles/{mods}"),
            json!({ "name": "Moderators", "hoist": true }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    w.give_role(&alice, id, &bob, &[&mods]).await;
    // Channels, overwrites and slow mode.
    let (s, ch) = w
        .post(
            &alice,
            &format!("/communities/{id}/channels"),
            json!({ "type": "text", "name": "rules" }),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{ch}");
    let rules = ch["id"].as_str().unwrap().to_owned();
    let (s, _) = w
        .patch(
            &alice,
            &format!("/channels/{rules}"),
            json!({ "topic": "read them", "slowmode_seconds": 30 }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = w
        .patch(
            &alice,
            &format!("/channels/{rules}"),
            json!({ "overwrites": [{ "type": "role", "id": mods, "allow": "1", "deny": "0" }], "inherit_overwrites": false }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    // Invites.
    let (s, invite) = w
        .post(&alice, &format!("/communities/{id}/invites"), json!({}))
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let code_ = invite["code"].as_str().unwrap().to_owned();
    let (s, _) = w.delete(&alice, &format!("/invites/{code_}")).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    // Moderators act: delete a message, kick, ban, unban.
    let (s, msg) = say(&w, &c, &carol).await;
    assert_eq!(s, StatusCode::CREATED, "{msg}");
    let mid = msg["id"].as_str().unwrap().to_owned();
    let (s, _) = w
        .delete(
            &bob,
            &format!("/channels/{}/messages/{mid}?reason=rude", c.general),
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = say(&w, &c, &carol).await;
    assert_eq!(s, StatusCode::CREATED);
    // Deleting your own message is not a moderation action.
    let (_, own) = say(&w, &c, &carol).await;
    w.delete(
        &carol,
        &format!(
            "/channels/{}/messages/{}",
            c.general,
            own["id"].as_str().unwrap()
        ),
    )
    .await;
    let dave = w.user();
    w.join(&alice, id, &dave).await;
    let (s, _) = w
        .delete(
            &bob,
            &format!("/communities/{id}/members/{}?reason=spam", dave.fid),
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = w
        .put(
            &bob,
            &format!("/communities/{id}/bans/{}", carol.fid),
            json!({ "reason": "ban evasion", "delete_messages_seconds": 60 }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = w
        .delete(
            &bob,
            &format!("/communities/{id}/bans/{}?reason=appeal", carol.fid),
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    // Nickname by a moderator, role removal, role and channel deletion.
    let (s, _) = w
        .patch(
            &alice,
            &format!("/communities/{id}/members/{}", bob.fid),
            json!({ "nick": "Bob the mod" }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    w.give_role(&alice, id, &bob, &[]).await;
    let (s, _) = w.delete(&alice, &format!("/roles/{mods}")).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = w.delete(&alice, &format!("/channels/{rules}")).await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    let mut items = log(&w, &alice, &c, "").await;
    items.truncate(items.len() - base);
    let names = actions(&items);
    // Newest first.
    assert_eq!(
        names,
        [
            "channel.delete",
            "role.delete",
            "member.role_update",
            "member.nick_update",
            "member.unban",
            "member.ban",
            "member.kick",
            "invite.create",
            "message.delete",
            "invite.revoke",
            "invite.create",
            "channel.overwrite_update",
            "channel.update",
            "channel.create",
            "member.role_update",
            "role.update",
            "role.create",
            "community.update",
        ]
    );
    let by = |action: &str| {
        items
            .iter()
            .find(|i| i["action"] == action)
            .unwrap()
            .clone()
    };
    assert!(items.iter().all(|i| i["community_id"] == *id));
    assert_eq!(by("community.update")["actor"], alice.fid);
    assert_eq!(
        by("community.update")["changes"]["name"],
        json!({ "old": "Club", "new": "Club 2" })
    );
    assert_eq!(
        by("channel.update")["changes"]["slowmode_seconds"],
        json!({ "old": 0, "new": 30 })
    );
    assert_eq!(by("channel.update")["changes"]["topic"]["new"], "read them");
    assert_eq!(by("channel.update")["channel_id"], rules);
    assert_eq!(by("member.ban")["actor"], bob.fid);
    assert_eq!(by("member.ban")["target_id"], carol.fid);
    assert_eq!(by("member.ban")["reason"], "ban evasion");
    assert_eq!(by("member.ban")["changes"]["delete_messages_seconds"], 60);
    assert_eq!(by("member.unban")["reason"], "appeal");
    assert_eq!(by("member.kick")["target_id"], dave.fid);
    assert_eq!(by("member.kick")["reason"], "spam");
    let del = by("message.delete");
    assert_eq!(
        (del["actor"].clone(), del["target_id"].clone()),
        (json!(bob.fid), json!(mid))
    );
    assert_eq!(del["changes"]["author"], carol.fid);
    assert_eq!(del["reason"], "rude");
    assert_eq!(del["channel_id"], c.general);
    // The log holds no message content, only ids.
    assert!(
        !serde_json::to_string(&items)
            .unwrap()
            .contains("ciphertext")
    );

    // Filters and pagination.
    let only_bob = log(&w, &alice, &c, &format!("&actor={}", bob.fid)).await;
    assert_eq!(
        actions(&only_bob),
        [
            "member.unban",
            "member.ban",
            "member.kick",
            "message.delete"
        ]
    );
    let members = log(&w, &alice, &c, "&action=member.").await;
    assert_eq!(members.len(), 6);
    let exact = log(&w, &alice, &c, "&action=member.ban").await;
    assert_eq!(exact.len(), 1);
    let (_, page1) = w
        .get(&alice, &format!("/communities/{id}/audit-log?limit=5"))
        .await;
    assert_eq!(page1["items"].as_array().unwrap().len(), 5);
    let next = page1["next"].as_str().unwrap();
    let (_, page2) = w
        .get(
            &alice,
            &format!("/communities/{id}/audit-log?limit=100&before={next}"),
        )
        .await;
    assert_eq!(page2["items"].as_array().unwrap().len(), 15);
    assert!(page2["next"].is_null());
    assert!(page2["items"][0]["id"].as_str().unwrap() < next);

    // A role with bit 17 reads the log; live events go to those who can.
    let auditors = w.role(&alice, id, "Auditors", perms::VIEW_AUDIT_LOG).await;
    w.give_role(&alice, id, &bob, &[&auditors]).await;
    assert!(!log(&w, &bob, &c, "").await.is_empty());
    let (s, _) = w
        .patch(
            &alice,
            &format!("/communities/{id}"),
            json!({ "description": "d" }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(!w.events.for_actor(&alice.fid, "audit.create").is_empty());
    assert!(!w.events.for_actor(&bob.fid, "audit.create").is_empty());
    assert!(w.events.for_actor(&carol.fid, "audit.create").is_empty());
}

#[tokio::test]
async fn failed_actions_and_reads_leave_no_entries_and_old_entries_expire() {
    let w = world_exclusive!();
    let (alice, bob) = (w.user(), w.user());
    let c = club(&w, &alice, &[&bob]).await;
    // Refused: no permission.
    let (s, _) = w
        .patch(
            &bob,
            &format!("/communities/{}", c.id),
            json!({ "name": "x" }),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = w
        .delete(
            &bob,
            &format!("/communities/{}/members/{}", c.id, alice.fid),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let base = log(&w, &alice, &c, "").await.len();
    assert_eq!(base, 1, "only the invite that let bob join");
    // An entry past the retention limit is neither listed nor kept.
    let old = now_ms() - 91 * 86_400_000;
    sqlx::query(
        "INSERT INTO chat_audit_log (id, community_id, actor, action, target_type, created_at) \
         VALUES ('00000000000000000000000001', $1, $2, 'member.kick', 'member', $3)",
    )
    .bind(&c.id)
    .bind(&alice.fid)
    .bind(old)
    .execute(&w.pool)
    .await
    .unwrap();
    assert_eq!(log(&w, &alice, &c, "").await.len(), base);
    w.handle.sweep().await.unwrap();
    let left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat_audit_log WHERE community_id = $1")
            .bind(&c.id)
            .fetch_one(&w.pool)
            .await
            .unwrap();
    assert_eq!(left, 1);
}

#[tokio::test]
async fn slow_mode_limits_each_member_and_moderators_bypass_it() {
    let w = world!();
    let (alice, bob, carol, mod_) = (w.user(), w.user(), w.user(), w.user());
    let c = club(&w, &alice, &[&bob, &carol, &mod_]).await;
    let manage = w.role(&alice, &c.id, "Mods", perms::MANAGE_MESSAGES).await;
    w.give_role(&alice, &c.id, &mod_, &[&manage]).await;
    for bad in [-1, 21_601] {
        let (s, body) = w
            .patch(
                &alice,
                &format!("/channels/{}", c.general),
                json!({ "slowmode_seconds": bad }),
            )
            .await;
        assert_eq!(
            (s, code(&body)),
            (StatusCode::BAD_REQUEST, "VALIDATION_FAILED"),
            "{bad}"
        );
    }
    // Only MANAGE_CHANNELS sets it.
    let (s, _) = w
        .patch(
            &bob,
            &format!("/channels/{}", c.general),
            json!({ "slowmode_seconds": 60 }),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, ch) = w
        .patch(
            &alice,
            &format!("/channels/{}", c.general),
            json!({ "slowmode_seconds": 60 }),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{ch}");
    assert_eq!(ch["slowmode_seconds"], 60);
    let (_, view) = w.get(&bob, &format!("/communities/{}", c.id)).await;
    let general = view["channels"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == c.general)
        .unwrap();
    assert_eq!(general["slowmode_seconds"], 60);
    // A category has no slow mode.
    let (_, cat) = w
        .post(
            &alice,
            &format!("/communities/{}/channels", c.id),
            json!({ "type": "category", "name": "Cat" }),
        )
        .await;
    let (s, _) = w
        .patch(
            &alice,
            &format!("/channels/{}", cat["id"].as_str().unwrap()),
            json!({ "slowmode_seconds": 5 }),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // The first message goes through, the next one waits; others are not held back.
    let env = w.envelope(&bob, &c.general, &c.group, 0);
    let (s, first) = w.send_envelope(&bob, &c.general, &env).await;
    assert_eq!(s, StatusCode::CREATED, "{first}");
    let (s, body) = say(&w, &c, &bob).await;
    assert_eq!(
        (s, code(&body)),
        (StatusCode::TOO_MANY_REQUESTS, "SLOWMODE"),
        "{body}"
    );
    let wait = body["details"]["retry_after"].as_u64().unwrap();
    assert!((55..=60).contains(&wait), "{wait}");
    let (status, headers, _) = {
        let env = w.envelope(&bob, &c.general, &c.group, 0);
        w.raw(
            Some(&bob),
            "POST",
            &format!("/channels/{}/messages", c.general),
            Some("application/json"),
            serde_json::to_vec(&env).unwrap(),
            &[],
        )
        .await
    };
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(headers.get("retry-after").is_some());
    // A retry of the accepted message is the same message, not a violation.
    let (s, again) = w.send_envelope(&bob, &c.general, &env).await;
    assert_eq!((s, &again["id"]), (StatusCode::OK, &first["id"]));
    // Edits and reactions are not slowed.
    let mut edit = w.envelope(&bob, &c.general, &c.group, 0);
    edit.kind = "edit".into();
    edit.target_id = first["id"].as_str().map(str::to_owned);
    w.sign(&bob, &c.general, &mut edit);
    let (s, body) = w
        .post(
            &bob,
            &format!(
                "/channels/{}/messages/{}/edits",
                c.general,
                first["id"].as_str().unwrap()
            ),
            serde_json::to_value(&edit).unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{body}");
    assert_eq!(say(&w, &c, &carol).await.0, StatusCode::CREATED);
    // Moderators and the owner are exempt.
    for u in [&mod_, &alice] {
        assert_eq!(say(&w, &c, u).await.0, StatusCode::CREATED);
        assert_eq!(say(&w, &c, u).await.0, StatusCode::CREATED);
    }
    // Turning it off lifts the limit.
    let (s, _) = w
        .patch(
            &alice,
            &format!("/channels/{}", c.general),
            json!({ "slowmode_seconds": 0 }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(say(&w, &c, &bob).await.0, StatusCode::CREATED);
    // With a short interval, the next message is accepted once it has passed.
    let (s, _) = w
        .patch(
            &alice,
            &format!("/channels/{}", c.general),
            json!({ "slowmode_seconds": 2 }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    assert_eq!(say(&w, &c, &carol).await.0, StatusCode::CREATED);
    assert_eq!(say(&w, &c, &carol).await.0, StatusCode::TOO_MANY_REQUESTS);
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    assert_eq!(say(&w, &c, &carol).await.0, StatusCode::CREATED);
}

#[tokio::test]
async fn timeouts_stop_posting_until_they_end() {
    let w = world!();
    let (alice, bob, carol, mod_) = (w.user(), w.user(), w.user(), w.user());
    let c = club(&w, &alice, &[&bob, &carol, &mod_]).await;
    let kick = w.role(&alice, &c.id, "Mods", perms::KICK_MEMBERS).await;
    w.give_role(&alice, &c.id, &mod_, &[&kick]).await;
    let path = |u: &User| format!("/communities/{}/members/{}/timeout", c.id, u.fid);
    let until = now_ms() + 3_600_000;
    // Needs KICK_MEMBERS, and the hierarchy applies.
    let (s, _) = w.put(&carol, &path(&bob), json!({ "until": until })).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, body) = w.put(&mod_, &path(&alice), json!({ "until": until })).await;
    assert_eq!((s, code(&body)), (StatusCode::FORBIDDEN, "ROLE_HIERARCHY"));
    // At most 28 days, in the future.
    for bad in [now_ms() - 1000, now_ms() + 29 * 86_400_000] {
        let (s, _) = w.put(&mod_, &path(&bob), json!({ "until": bad })).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }
    let (s, set) = w
        .put(
            &mod_,
            &path(&bob),
            json!({ "until": until, "reason": "cool off" }),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{set}");
    assert_eq!(set["until"], until);
    assert!(!w.events.for_actor(&bob.fid, "member.timeout").is_empty());
    // Bob cannot send, edit or react; reading and others are fine.
    let (s, body) = say(&w, &c, &bob).await;
    assert_eq!(
        (s, code(&body)),
        (StatusCode::FORBIDDEN, "MEMBER_TIMED_OUT"),
        "{body}"
    );
    assert_eq!(body["details"]["until"], until);
    assert_eq!(say(&w, &c, &carol).await.0, StatusCode::CREATED);
    let (s, _) = w
        .get(&bob, &format!("/channels/{}/messages", c.general))
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, list) = w
        .get(&mod_, &format!("/communities/{}/timeouts", c.id))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(list["items"][0]["fid"], bob.fid);
    assert_eq!(list["items"][0]["reason"], "cool off");
    let (s, _) = w
        .get(&carol, &format!("/communities/{}/timeouts", c.id))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // Clearing lifts it.
    let (s, _) = w.delete(&mod_, &path(&bob)).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(say(&w, &c, &bob).await.0, StatusCode::CREATED);
    // A timeout that has ended does not matter any more.
    sqlx::query("INSERT INTO chat_member_timeouts (community_id, fid, until, set_by) VALUES ($1, $2, $3, $4)")
        .bind(&c.id)
        .bind(&carol.fid)
        .bind(now_ms() - 1000)
        .bind(&mod_.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    assert_eq!(say(&w, &c, &carol).await.0, StatusCode::CREATED);
    let entries = log(&w, &alice, &c, "&action=member.timeout").await;
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1]["changes"]["until"], until);
    assert_eq!(entries[1]["reason"], "cool off");
    assert!(entries[0]["changes"]["until"].is_null());
}

async fn upload_slot(w: &World, c: &Club, owner: &User, size: i64) -> String {
    let id = harmony_server::chat::ulid();
    sqlx::query(
        "INSERT INTO chat_attachments (id, channel_id, uploader, size, sha256, uploaded, created_at) \
         VALUES ($1, $2, $3, $4, 'x', true, $5)",
    )
    .bind(&id)
    .bind(&c.general)
    .bind(&owner.fid)
    .bind(size)
    .bind(now_ms())
    .execute(&w.pool)
    .await
    .unwrap();
    id
}

#[tokio::test]
async fn host_rules_limit_mentions_rate_attachments_and_new_members() {
    let w = world!();
    let (alice, bob, carol, mod_) = (w.user(), w.user(), w.user(), w.user());
    let c = club(&w, &alice, &[&bob, &carol, &mod_]).await;
    let path = format!("/communities/{}/automod", c.id);
    // Defaults: off. Only MANAGE_COMMUNITY changes it; moderators can read it.
    let (s, rules) = w.get(&alice, &path).await;
    assert_eq!(
        (s, rules["host_rules"]["enabled"].clone()),
        (StatusCode::OK, json!(false))
    );
    let (s, _) = w.get(&bob, &path).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = w
        .put(&bob, &path, json!({ "host_rules": { "enabled": true } }))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    for bad in [
        json!({ "enabled": true, "mention_limit": { "max": 0 } }),
        json!({ "enabled": true, "rate": { "messages": 0, "seconds": 10 } }),
        json!({ "enabled": true, "attachments": { "max_count": 11 } }),
        json!({ "enabled": true, "actions": ["explode"] }),
        json!({ "enabled": true, "timeout_seconds": 5, "actions": ["timeout"] }),
    ] {
        let (s, body) = w.put(&alice, &path, json!({ "host_rules": bad })).await;
        assert_eq!(
            (s, code(&body)),
            (StatusCode::BAD_REQUEST, "VALIDATION_FAILED"),
            "{bad}"
        );
    }
    let mods = w
        .role(
            &alice,
            &c.id,
            "Mods",
            perms::MODERATE_REPORTS | perms::MANAGE_MESSAGES,
        )
        .await;
    w.give_role(&alice, &c.id, &mod_, &[&mods]).await;
    let (s, saved) = w
        .put(
            &alice,
            &path,
            json!({ "reason": "raid", "host_rules": {
                "enabled": true,
                "mention_limit": { "max": 2 },
                "rate": { "messages": 3, "seconds": 60 },
                "attachments": { "max_count": 1, "max_bytes": 1000 },
                "actions": ["block", "alert"],
            } }),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{saved}");
    let (_, read) = w.get(&mod_, &path).await;
    assert_eq!(read["host_rules"]["mention_limit"]["max"], 2);
    let entry = &log(&w, &alice, &c, "&action=automod.update").await[0];
    assert_eq!(entry["reason"], "raid");
    assert_eq!(entry["changes"]["host_rules"], true);

    // Mentions: users + roles + 1 for everyone.
    let mut env = w.envelope(&bob, &c.general, &c.group, 0);
    env.mention_hints = Some(harmony_server::chat::envelope::MentionHints {
        users: vec![alice.fid.clone(), carol.fid.clone()],
        roles: vec![],
        everyone: true,
    });
    w.sign(&bob, &c.general, &mut env);
    let (s, body) = w.send_envelope(&bob, &c.general, &env).await;
    assert_eq!(
        (s, code(&body)),
        (StatusCode::FORBIDDEN, "AUTOMOD_BLOCKED"),
        "{body}"
    );
    assert_eq!(body["details"]["rule"], "mention_limit");
    env.mention_hints = Some(harmony_server::chat::envelope::MentionHints {
        users: vec![alice.fid.clone(), carol.fid.clone()],
        roles: vec![],
        everyone: false,
    });
    w.sign(&bob, &c.general, &mut env);
    assert_eq!(
        w.send_envelope(&bob, &c.general, &env).await.0,
        StatusCode::CREATED
    );
    // The block was recorded for administrators and announced to moderators.
    let hits = log(&w, &alice, &c, "&action=automod.trigger").await;
    assert_eq!(hits.len(), 1);
    assert_eq!(
        (hits[0]["actor"].clone(), hits[0]["target_id"].clone()),
        (json!("system"), json!(bob.fid))
    );
    assert_eq!(hits[0]["changes"]["rule"], "mention_limit");
    assert_eq!(hits[0]["channel_id"], c.general);
    assert!(!w.events.for_actor(&mod_.fid, "automod.alert").is_empty());
    assert!(w.events.for_actor(&carol.fid, "automod.alert").is_empty());

    // Rate: 3 per minute across the community (bob sent one already).
    assert_eq!(say(&w, &c, &bob).await.0, StatusCode::CREATED);
    assert_eq!(say(&w, &c, &bob).await.0, StatusCode::CREATED);
    let (s, body) = say(&w, &c, &bob).await;
    assert_eq!(
        (s, code(&body), body["details"]["rule"].clone()),
        (StatusCode::FORBIDDEN, "AUTOMOD_BLOCKED", json!("rate"))
    );
    // Moderators with MANAGE_MESSAGES and the owner are exempt.
    for _ in 0..4 {
        assert_eq!(say(&w, &c, &mod_).await.0, StatusCode::CREATED);
    }

    // Attachments: count and total size.
    let (a1, a2) = (
        upload_slot(&w, &c, &carol, 600).await,
        upload_slot(&w, &c, &carol, 600).await,
    );
    let mut env = w.envelope(&carol, &c.general, &c.group, 0);
    env.attachment_ids = vec![a1.clone(), a2.clone()];
    w.sign(&carol, &c.general, &mut env);
    let (s, body) = w.send_envelope(&carol, &c.general, &env).await;
    assert_eq!(
        (s, body["details"]["rule"].clone()),
        (StatusCode::FORBIDDEN, json!("attachments")),
        "{body}"
    );
    let mut env = w.envelope(&carol, &c.general, &c.group, 0);
    env.attachment_ids = vec![a1];
    w.sign(&carol, &c.general, &mut env);
    assert_eq!(
        w.send_envelope(&carol, &c.general, &env).await.0,
        StatusCode::CREATED
    );
    let big = upload_slot(&w, &c, &carol, 5000).await;
    let mut env = w.envelope(&carol, &c.general, &c.group, 0);
    env.attachment_ids = vec![big];
    w.sign(&carol, &c.general, &mut env);
    let (s, body) = w.send_envelope(&carol, &c.general, &env).await;
    assert_eq!(
        (s, body["details"]["rule"].clone()),
        (StatusCode::FORBIDDEN, json!("attachments")),
        "{body}"
    );

    // New members: no files and no @everyone for a while after joining; an exempt role skips it.
    let (s, _) = w
        .put(
            &alice,
            &path,
            json!({ "host_rules": {
                "enabled": true,
                "new_member": { "seconds": 3600, "block_attachments": true, "block_mention_everyone": true },
                "actions": ["block", "timeout"], "timeout_seconds": 600,
                "exempt_roles": [mods],
            } }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let dave = w.user();
    w.join(&alice, &c.id, &dave).await;
    w.join_roster(&c.group, &dave, 0).await;
    let slot = upload_slot(&w, &c, &dave, 10).await;
    let mut env = w.envelope(&dave, &c.general, &c.group, 0);
    env.attachment_ids = vec![slot];
    w.sign(&dave, &c.general, &mut env);
    let (s, body) = w.send_envelope(&dave, &c.general, &env).await;
    assert_eq!(
        (s, body["details"]["rule"].clone()),
        (StatusCode::FORBIDDEN, json!("new_member")),
        "{body}"
    );
    // The timeout action also silenced him.
    let (s, body) = say(&w, &c, &dave).await;
    assert_eq!(
        (s, code(&body)),
        (StatusCode::FORBIDDEN, "MEMBER_TIMED_OUT")
    );
    let t = &log(&w, &alice, &c, "&action=member.timeout").await[0];
    assert_eq!(t["actor"], "system");
    // Members who joined long ago are fine.
    sqlx::query("UPDATE chat_members SET joined_at = joined_at - 7200000 WHERE community_id = $1 AND fid = $2")
        .bind(&c.id)
        .bind(&carol.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    let slot = upload_slot(&w, &c, &carol, 10).await;
    let mut env = w.envelope(&carol, &c.general, &c.group, 0);
    env.attachment_ids = vec![slot];
    w.sign(&carol, &c.general, &mut env);
    assert_eq!(
        w.send_envelope(&carol, &c.general, &env).await.0,
        StatusCode::CREATED
    );
    // Switching the rules off lets everything through.
    let (s, _) = w
        .put(&alice, &path, json!({ "host_rules": { "enabled": false } }))
        .await;
    assert_eq!(s, StatusCode::OK);
    sqlx::query("DELETE FROM chat_member_timeouts WHERE community_id = $1")
        .bind(&c.id)
        .execute(&w.pool)
        .await
        .unwrap();
    assert_eq!(say(&w, &c, &dave).await.0, StatusCode::CREATED);
}

#[tokio::test]
async fn an_alert_only_rule_lets_the_message_through() {
    let w = world!();
    let (alice, bob, mod_) = (w.user(), w.user(), w.user());
    let c = club(&w, &alice, &[&bob, &mod_]).await;
    let mods = w.role(&alice, &c.id, "Mods", perms::MODERATE_REPORTS).await;
    w.give_role(&alice, &c.id, &mod_, &[&mods]).await;
    let (s, _) = w
        .put(
            &alice,
            &format!("/communities/{}/automod", c.id),
            json!({ "host_rules": { "enabled": true, "mention_limit": { "max": 1 }, "actions": ["alert"] } }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let mut env = w.envelope(&bob, &c.general, &c.group, 0);
    env.mention_hints = Some(harmony_server::chat::envelope::MentionHints {
        users: vec![alice.fid.clone(), mod_.fid.clone()],
        roles: vec![],
        everyone: false,
    });
    w.sign(&bob, &c.general, &mut env);
    assert_eq!(
        w.send_envelope(&bob, &c.general, &env).await.0,
        StatusCode::CREATED
    );
    assert_eq!(w.events.for_actor(&mod_.fid, "automod.alert").len(), 1);
    assert_eq!(
        log(&w, &alice, &c, "&action=automod.trigger").await.len(),
        1
    );
}

#[tokio::test]
async fn encrypted_content_rules_are_stored_per_channel_for_managers_only() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let c = club(&w, &alice, &[&bob, &carol]).await;
    let path = format!("/channels/{}/automod-rules", c.general);
    let (s, none) = w.get(&bob, &path).await;
    assert_eq!((s, none["envelope"].clone()), (StatusCode::OK, Value::Null));
    // Sealed like a message: the host sees ciphertext only.
    let env = w.envelope(&alice, &c.general, &c.group, 0);
    let (s, body) = w
        .put(&bob, &path, serde_json::to_value(&env).unwrap())
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
    let (s, body) = w
        .put(&alice, &path, serde_json::to_value(&env).unwrap())
        .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["envelope"]["ciphertext"], env.ciphertext);
    assert!(body["envelope"]["id"].is_null() || body["envelope"]["id"].is_string());
    let (_, read) = w.get(&carol, &path).await;
    assert_eq!(read["envelope"]["ciphertext"], env.ciphertext);
    assert!(
        !w.events
            .for_actor(&bob.fid, "automod.rules_update")
            .is_empty()
    );
    // It is not a message.
    let (_, msgs) = w
        .get(&bob, &format!("/channels/{}/messages", c.general))
        .await;
    assert!(msgs["items"].as_array().unwrap().is_empty());
    // A forged author or signature is refused.
    let mut forged = w.envelope(&alice, &c.general, &c.group, 0);
    forged.signature = b64u(&[1u8; 64]);
    let (s, _) = w
        .put(&alice, &path, serde_json::to_value(&forged).unwrap())
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // Newer rules replace older ones; the change is logged without content.
    let env2 = w.envelope(&alice, &c.general, &c.group, 0);
    let (s, _) = w
        .put(&alice, &path, serde_json::to_value(&env2).unwrap())
        .await;
    assert_eq!(s, StatusCode::OK);
    let (_, read) = w.get(&bob, &path).await;
    assert_eq!(read["envelope"]["ciphertext"], env2.ciphertext);
    let entries = log(&w, &alice, &c, "&action=automod.update").await;
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["changes"]["client_rules"], true);
    assert_eq!(entries[0]["channel_id"], c.general);
    assert!(
        !serde_json::to_string(&entries)
            .unwrap()
            .contains(&env2.ciphertext)
    );
    // Removing them.
    let (s, _) = w.delete(&alice, &path).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, read) = w.get(&bob, &path).await;
    assert!(read["envelope"].is_null());
}

#[tokio::test]
async fn automod_reports_are_kept_once_and_report_decisions_are_logged() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let c = club(&w, &alice, &[&bob, &carol]).await;
    let mods = w.role(&alice, &c.id, "Mods", perms::MODERATE_REPORTS).await;
    w.give_role(&alice, &c.id, &carol, &[&mods]).await;
    // Same set-up as the reports test of chat_misc: bob's message with a real certificate.
    let mut server = harmony_core::test_utils::home_server(&mut rand_core::OsRng, "example.org");
    let actor = server.issue_actor(&mut rand_core::OsRng, &bob.fid, &bob.session);
    let serial = actor
        .cert
        .serial()
        .as_be_bytes()
        .iter()
        .fold(0u128, |a, b| (a << 8) | u128::from(*b))
        .to_string();
    w.certs.insert(
        &bob.fid,
        &bob.session,
        &serial,
        harmony_server::chat::CertLookup::Verified(actor.key.verifying_key()),
    );
    let mut env = w.envelope(&bob, &c.general, &c.group, 0);
    env.cert_serial.clone_from(&serial);
    w.sign_with(&actor.key, &c.general, &mut env);
    let (s, stored) = w.send_envelope(&bob, &c.general, &env).await;
    assert_eq!(s, StatusCode::CREATED, "{stored}");
    let payload = json!({
        "context": "harmony-chat.v0.content", "channel_id": c.general, "kind": "message", "target_id": null,
        "author": bob.fid, "session_id": bob.session, "cert_serial": serial,
        "client_ref": env.client_ref, "client_ts": env.client_ts, "body": { "text": "badword" },
    });
    let inner = actor
        .key
        .sign(&harmony_core::canonical_json::to_vec(&payload).unwrap());
    let plaintext =
        serde_json::to_vec(&json!({ "payload": payload, "signature": b64u(&inner.to_bytes()) }))
            .unwrap();
    let evidence =
        json!([{ "envelope": stored, "plaintext": b64u(&plaintext), "cert": actor.cert.to_pem() }]);
    // A member who does not moderate reports files an ordinary report.
    let (s, plain) = w
        .post(
            &bob,
            "/reports",
            json!({ "reason": "other", "automod_rule": "No badwords", "evidence": evidence }),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{plain}");
    assert!(plain["automod_rule"].is_null(), "{plain}");
    sqlx::query("DELETE FROM chat_reports WHERE id = $1")
        .bind(plain["id"].as_str().unwrap())
        .execute(&w.pool)
        .await
        .unwrap();
    let (s, first) = w
        .post(&carol, "/reports", json!({ "reason": "other", "comment": "auto", "automod_rule": "No badwords", "evidence": evidence }))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{first}");
    assert_eq!(first["automod_rule"], "No badwords");
    let (s, again) = w
        .post(
            &alice,
            "/reports",
            json!({ "reason": "other", "automod_rule": "No badwords", "evidence": evidence }),
        )
        .await;
    assert_eq!((s, &again["id"]), (StatusCode::OK, &first["id"]), "{again}");
    // A person's report of the same message is separate.
    let (s, manual) = w
        .post(
            &carol,
            "/reports",
            json!({ "reason": "spam", "evidence": evidence }),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    assert_ne!(manual["id"], first["id"]);
    // Resolving is in the audit log with the note as the reason.
    let (s, _) = w
        .patch(
            &alice,
            &format!("/reports/{}", first["id"].as_str().unwrap()),
            json!({ "status": "dismissed", "note": "false alarm" }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let e = &log(&w, &alice, &c, "&action=report.update").await[0];
    assert_eq!(e["target_id"], first["id"]);
    assert_eq!(e["changes"]["status"], "dismissed");
    assert_eq!(e["reason"], "false alarm");
    assert_eq!(e["actor"], alice.fid);
    // Once closed, a new automod report for the message may be opened.
    let (s, third) = w
        .post(
            &carol,
            "/reports",
            json!({ "reason": "other", "automod_rule": "No badwords", "evidence": evidence }),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    assert_ne!(third["id"], first["id"]);
}

#[tokio::test]
async fn a_moderator_of_another_server_shows_up_in_the_audit_log_of_the_host() {
    use fed_support::{Mesh, Node, fsat};
    let mesh = Arc::new(Mesh::default());
    let Some(a) = Node::new("a.test", &mesh, &[]).await else {
        return;
    };
    let Some(b) = Node::new("b.test", &mesh, &[]).await else {
        return;
    };
    let tag = format!("{:x}", rand::random::<u32>());
    let bob = b.actor(&format!("bob{tag}")).await; // owner, local to the host B
    let carol = b.actor(&format!("carol{tag}")).await;
    let alice = a.actor(&format!("alice{tag}")).await; // moderator from A
    let token = fsat(&b, &alice).await;
    let call = |method: &'static str, path: String, token: Option<String>, body: Option<Value>| {
        let b = &b;
        async move {
            b.call(method, &format!("{CHAT}{path}"), token.as_deref(), body)
                .await
        }
    };
    let (s, view) = call(
        "POST",
        "/communities".into(),
        Some(bob.hsat.clone()),
        Some(json!({ "name": "Club" })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{view}");
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    let (_, invite) = call(
        "POST",
        format!("/communities/{id}/invites"),
        Some(bob.hsat.clone()),
        Some(json!({})),
    )
    .await;
    let code_ = invite["code"].as_str().unwrap().to_owned();
    for t in [&token, &carol.hsat] {
        let (s, body) = call(
            "POST",
            format!("/invites/{code_}/accept"),
            Some(t.clone()),
            Some(json!({})),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{body}");
    }
    let (s, role) = call(
        "POST",
        format!("/communities/{id}/roles"),
        Some(bob.hsat.clone()),
        Some(json!({ "name": "Mods", "permissions": (perms::KICK_MEMBERS | perms::BAN_MEMBERS | perms::VIEW_AUDIT_LOG).to_string() })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{role}");
    let rid = role["id"].as_str().unwrap();
    let (s, body) = call(
        "PATCH",
        format!("/communities/{id}/members/{}", alice.fid),
        Some(bob.hsat.clone()),
        Some(json!({ "roles": [rid] })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    // Alice, on server A, bans carol on server B's community; the ban is in B's log under her FID.
    let (s, body) = call(
        "PUT",
        format!("/communities/{id}/bans/{}", carol.fid),
        Some(token.clone()),
        Some(json!({ "reason": "spam" })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let (s, list) = call(
        "GET",
        format!("/communities/{id}/audit-log"),
        Some(bob.hsat.clone()),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{list}");
    let ban = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["action"] == "member.ban")
        .unwrap();
    assert_eq!(ban["actor"], alice.fid.to_string());
    assert!(alice.fid.to_string().ends_with("@a.test"));
    assert_eq!(ban["target_id"], carol.fid.to_string());
    assert_eq!(ban["reason"], "spam");
    // She may read the log herself, since her role has the permission.
    let (s, _) = call(
        "GET",
        format!("/communities/{id}/audit-log"),
        Some(token),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn a_member_cannot_flood_the_moderators_with_refused_messages() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let c = club(&w, &alice, &[&bob]).await;
    let (s, _) = w
        .put(
            &alice,
            &format!("/communities/{}/automod", c.id),
            json!({ "host_rules": { "enabled": true, "mention_limit": { "max": 1 }, "actions": ["block", "alert"] } }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let mut statuses = Vec::new();
    for _ in 0..100 {
        let mut env = w.envelope(&bob, &c.general, &c.group, 0);
        env.mention_hints = Some(harmony_server::chat::envelope::MentionHints {
            users: vec![alice.fid.clone(), bob.fid.clone()],
            roles: vec![],
            everyone: false,
        });
        w.sign(&bob, &c.general, &mut env);
        statuses.push(w.send_envelope(&bob, &c.general, &env).await.0);
    }
    assert_eq!(statuses[99], StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        log(&w, &alice, &c, "&action=automod.trigger").await.len(),
        1
    );
    assert_eq!(w.events.for_actor(&alice.fid, "automod.alert").len(), 1);
}

#[tokio::test]
async fn reports_are_rate_limited() {
    let w = world!();
    let u = w.user();
    let body = json!({ "reason": "none of these", "evidence": [] });
    let mut last = StatusCode::OK;
    for _ in 0..30 {
        last = w.post(&u, "/reports", body.clone()).await.0;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
}
