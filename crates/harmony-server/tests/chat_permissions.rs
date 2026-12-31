// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Permission faults: who may change overwrites (chat spec §2.5.3), timeouts that outlast a
//! membership (§2.14), the rules an edit obeys, and changes that must not be left half done.
//! Needs `HARMONY_TEST_DATABASE_URL`.

#![allow(clippy::too_many_lines, clippy::similar_names, clippy::doc_markdown)]

mod chat_support;

use std::time::Duration;

use axum::http::StatusCode;
use chat_support::{User, World, code};
use harmony_e2ee::approval::{ApprovalKind, ApprovalStatement};
use harmony_e2ee::move_statement::MoveStatement;
use harmony_server::chat::{b64u, now_ms, perms};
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

async fn channel(w: &World, owner: &User, c: &Club, body: Value) -> String {
    let path = format!("/communities/{}/channels", c.id);
    let (s, ch) = w.post(owner, &path, body).await;
    assert_eq!(s, StatusCode::CREATED, "{ch}");
    ch["id"].as_str().unwrap().to_owned()
}

fn ow(kind: &str, id: &str, allow: u64, deny: u64) -> Value {
    json!({ "type": kind, "id": id, "allow": allow.to_string(), "deny": deny.to_string() })
}

async fn set(w: &World, u: &User, cid: &str, overwrites: &[Value]) -> (StatusCode, Value) {
    let body = json!({ "overwrites": overwrites, "inherit_overwrites": false });
    w.patch(u, &format!("/channels/{cid}"), body).await
}

#[track_caller]
fn refused(answer: &(StatusCode, Value), expected: &str) {
    assert_eq!(code(&answer.1), expected, "{} {}", answer.0, answer.1);
}

#[track_caller]
fn ok(answer: &(StatusCode, Value)) {
    assert!(answer.0.is_success(), "{} {}", answer.0, answer.1);
}

/// Sends a message and returns its ID.
async fn say(w: &World, u: &User, cid: &str, group: &str) -> String {
    let env = w.envelope(u, cid, group, 0);
    let (s, body) = w.send_envelope(u, cid, &env).await;
    assert_eq!(s, StatusCode::CREATED, "{body}");
    body["id"].as_str().unwrap().to_owned()
}

async fn edit(
    w: &World,
    u: &User,
    cid: &str,
    group: &str,
    mid: &str,
    attachments: &[String],
) -> (StatusCode, Value) {
    let mut e = w.envelope(u, cid, group, 0);
    e.kind = "edit".into();
    e.target_id = Some(mid.to_owned());
    e.attachment_ids = attachments.to_vec();
    w.sign(u, cid, &mut e);
    let path = format!("/channels/{cid}/messages/{mid}/edits");
    w.post(u, &path, serde_json::to_value(e).unwrap()).await
}

/// An uploaded, unattached blob, without the upload.
async fn blob(w: &World, u: &User, cid: &str) -> String {
    let id = harmony_server::chat::ulid();
    sqlx::query(
        "INSERT INTO chat_attachments (id, channel_id, uploader, size, sha256, uploaded, created_at) \
         VALUES ($1, $2, $3, 100, 'x', true, $4)",
    )
    .bind(&id)
    .bind(cid)
    .bind(&u.fid)
    .bind(now_ms())
    .execute(&w.pool)
    .await
    .unwrap();
    id
}

async fn scope_of(w: &World, cid: &str) -> String {
    sqlx::query_scalar("SELECT scope_id FROM chat_channels WHERE id = $1")
        .bind(cid)
        .fetch_one(&w.pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn overwrites_change_only_what_the_caller_holds_and_outranks() {
    let w = world!();
    let (alice, junior, admin) = (w.user(), w.user(), w.user());
    let c = club(&w, &alice, &[&junior, &admin]).await;
    // Roles are created at the bottom: `low` ends up below `juniors`, `high` above.
    let high = w.role(&alice, &c.id, "High", 0).await;
    let admins = w.role(&alice, &c.id, "Admins", perms::ADMINISTRATOR).await;
    let juniors = w
        .role(
            &alice,
            &c.id,
            "Juniors",
            perms::MANAGE_CHANNELS | perms::MANAGE_ROLES,
        )
        .await;
    let low = w.role(&alice, &c.id, "Low", 0).await;
    let order = json!([
        { "id": high, "position": 4 }, { "id": admins, "position": 3 },
        { "id": juniors, "position": 2 }, { "id": low, "position": 1 },
    ]);
    ok(&w
        .put(
            &alice,
            &format!("/communities/{}/roles/positions", c.id),
            order,
        )
        .await);
    w.give_role(&alice, &c.id, &junior, &[&juniors]).await;
    w.give_role(&alice, &c.id, &admin, &[&admins]).await;
    let cid = channel(&w, &alice, &c, json!({ "type": "text", "name": "plans" })).await;
    let view = perms::VIEW_CHANNEL;
    let manage = perms::MANAGE_MESSAGES;

    // A bit the caller does not hold, for themselves or for a lower role.
    for o in [
        ow("member", &junior.fid, manage, 0),
        ow("role", &low, manage, 0),
        ow("role", &low, 0, manage),
    ] {
        refused(&set(&w, &junior, &cid, &[o]).await, "ROLE_HIERARCHY");
    }
    // A role that is not below the caller, their own included.
    for role in [&high, &juniors] {
        let answer = set(&w, &junior, &cid, &[ow("role", role, 0, view)]).await;
        refused(&answer, "ROLE_HIERARCHY");
    }
    // A member who is not below the caller.
    for user in [&alice, &admin] {
        let answer = set(&w, &junior, &cid, &[ow("member", &user.fid, 0, view)]).await;
        refused(&answer, "ROLE_HIERARCHY");
    }
    // Making a channel private, letting a lower role and oneself in.
    let private = [
        ow("role", &c.id, 0, view),
        ow("role", &low, view, 0),
        ow("member", &junior.fid, view, 0),
    ];
    ok(&set(&w, &junior, &cid, &private).await);

    // The owner may do everything; what stays as it is needs nothing.
    let mut list = private.to_vec();
    list.push(ow("role", &high, manage, 0));
    ok(&set(&w, &alice, &cid, &list).await);
    ok(&set(&w, &junior, &cid, &list).await);
    ok(&w
        .patch(
            &junior,
            &format!("/channels/{cid}"),
            json!({ "topic": "x" }),
        )
        .await);
    // Taking an overwrite away changes its bits.
    refused(&set(&w, &junior, &cid, &private).await, "ROLE_HIERARCHY");

    // An administrator holds every bit, but not the rank: what is for a higher role stays.
    refused(&set(&w, &admin, &cid, &private).await, "ROLE_HIERARCHY");
    list.push(ow("member", &junior.fid, manage, 0));
    list.remove(2);
    ok(&set(&w, &admin, &cid, &list).await);

    // A new channel.
    let path = format!("/communities/{}/channels", c.id);
    let answer = w
        .post(
            &junior,
            &path,
            json!({ "type": "text", "name": "mine", "overwrites": [ow("member", &junior.fid, manage, 0)] }),
        )
        .await;
    refused(&answer, "ROLE_HIERARCHY");
    ok(&w
        .post(
            &junior,
            &path,
            json!({ "type": "text", "name": "mine", "overwrites": private, "inherit_overwrites": false }),
        )
        .await);

    // A move into a category that would give the channel such a bit, or take it away.
    let category = channel(
        &w,
        &alice,
        &c,
        json!({ "type": "category", "name": "Mods" }),
    )
    .await;
    ok(&set(&w, &alice, &category, &[ow("role", &juniors, manage, 0)]).await);
    let other = channel(&w, &alice, &c, json!({ "type": "text", "name": "other" })).await;
    ok(&w
        .patch(
            &alice,
            &format!("/channels/{other}"),
            json!({ "parent_id": null }),
        )
        .await);
    let answer = w
        .patch(
            &junior,
            &format!("/channels/{other}"),
            json!({ "parent_id": category }),
        )
        .await;
    refused(&answer, "ROLE_HIERARCHY");
    let positions = format!("/communities/{}/channels/positions", c.id);
    let moved = json!([{ "id": other, "position": 0, "parent_id": category }]);
    refused(&w.put(&junior, &positions, moved).await, "ROLE_HIERARCHY");
}

/// Newly allowing, and taking a denial away, takes nothing from anybody: it needs the bits, not
/// the rank. Denying and taking an allowance away need both.
#[tokio::test]
async fn a_moderator_lets_their_own_and_higher_ranks_into_a_private_channel() {
    let w = world!();
    let (alice, moderator, senior, alt) = (w.user(), w.user(), w.user(), w.user());
    let c = club(&w, &alice, &[&moderator, &senior, &alt]).await;
    let high = w.role(&alice, &c.id, "High", 0).await;
    let mods = w
        .role(
            &alice,
            &c.id,
            "Moderators",
            perms::MANAGE_CHANNELS | perms::MANAGE_ROLES,
        )
        .await;
    ok(&w
        .put(
            &alice,
            &format!("/communities/{}/roles/positions", c.id),
            json!([{ "id": high, "position": 2 }, { "id": mods, "position": 1 }]),
        )
        .await);
    w.give_role(&alice, &c.id, &moderator, &[&mods]).await;
    w.give_role(&alice, &c.id, &senior, &[&high]).await;
    let cid = channel(&w, &alice, &c, json!({ "type": "text", "name": "mods" })).await;
    let (view, manage) = (perms::VIEW_CHANNEL, perms::MANAGE_MESSAGES);
    let private = [
        ow("role", &c.id, 0, view),
        ow("role", &mods, view, 0),
        ow("role", &high, view, 0),
        ow("member", &senior.fid, view, 0),
        ow("member", &alice.fid, view, 0),
    ];
    ok(&set(&w, &moderator, &cid, &private).await);

    // Nobody gets a bit the caller does not hold: not the caller, their role or anybody else.
    for o in [
        ow("member", &moderator.fid, manage, 0),
        ow("role", &mods, view | manage, 0),
        ow("member", &alt.fid, manage, 0),
    ] {
        let mut list = private.to_vec();
        list.retain(|p| p["id"] != o["id"]);
        list.push(o);
        refused(&set(&w, &moderator, &cid, &list).await, "ROLE_HIERARCHY");
    }
    // Taking an allowance of a higher role or person away needs the rank.
    for gone in [2, 3] {
        let mut list = private.to_vec();
        list.remove(gone);
        refused(&set(&w, &moderator, &cid, &list).await, "ROLE_HIERARCHY");
    }
    // A denial of a higher role can be lifted for a bit the caller holds, and only for one.
    let mut list = private.to_vec();
    list[2] = ow("role", &high, view, perms::SEND_MESSAGES | manage);
    ok(&set(&w, &alice, &cid, &list).await);
    let mut lifted = list.clone();
    lifted[2] = ow("role", &high, view, manage);
    ok(&set(&w, &moderator, &cid, &lifted).await);
    lifted[2] = ow("role", &high, view, 0);
    refused(&set(&w, &moderator, &cid, &lifted).await, "ROLE_HIERARCHY");

    // Somebody whom the channel denies a bit cannot lift that denial.
    let mut denied = private.to_vec();
    denied.push(ow(
        "member",
        &moderator.fid,
        0,
        manage | perms::SEND_MESSAGES,
    ));
    ok(&set(&w, &alice, &cid, &denied).await);
    refused(&set(&w, &moderator, &cid, &private).await, "ROLE_HIERARCHY");
}

/// What the overwrites in force become by syncing, or by a change of the category.
#[tokio::test]
async fn syncing_and_categories_are_checked_like_the_overwrites_themselves() {
    let w = world!();
    let (alice, junior) = (w.user(), w.user());
    let c = club(&w, &alice, &[&junior]).await;
    let juniors = w
        .role(
            &alice,
            &c.id,
            "Juniors",
            perms::MANAGE_CHANNELS | perms::MANAGE_ROLES,
        )
        .await;
    w.give_role(&alice, &c.id, &junior, &[&juniors]).await;
    let manage = perms::MANAGE_MESSAGES;
    let category = channel(
        &w,
        &alice,
        &c,
        json!({ "type": "category", "name": "Mods" }),
    )
    .await;
    ok(&set(&w, &alice, &category, &[ow("role", &c.id, 0, manage)]).await);
    let own = channel(
        &w,
        &alice,
        &c,
        json!({ "type": "text", "name": "own", "parent_id": category, "inherit_overwrites": false }),
    )
    .await;
    // Syncing alone brings the category's list into force.
    let sync = json!({ "inherit_overwrites": true });
    let path = format!("/channels/{own}");
    refused(&w.patch(&junior, &path, sync).await, "ROLE_HIERARCHY");
    // A change of the category is one of its synced channels.
    channel(
        &w,
        &alice,
        &c,
        json!({ "type": "text", "name": "synced", "parent_id": category }),
    )
    .await;
    let body = json!({ "overwrites": [] });
    let path = format!("/channels/{category}");
    refused(&w.patch(&junior, &path, body).await, "ROLE_HIERARCHY");
    // A list that a synced channel only stores is checked all the same.
    let synced = channel(
        &w,
        &alice,
        &c,
        json!({ "type": "text", "name": "stored", "parent_id": category }),
    )
    .await;
    let body =
        json!({ "overwrites": [ow("member", &junior.fid, manage | perms::SEND_MESSAGES, 0)] });
    let path = format!("/channels/{synced}");
    refused(&w.patch(&junior, &path, body).await, "ROLE_HIERARCHY");
}

/// The overwrite check reads the members it names on the connection that holds the locks.
#[tokio::test(flavor = "multi_thread")]
async fn overwrite_changes_at_once_need_no_second_connection() {
    let w = world!();
    let (alice, junior, bob) = (w.user(), w.user(), w.user());
    let c = club(&w, &alice, &[&junior, &bob]).await;
    let juniors = w
        .role(
            &alice,
            &c.id,
            "Juniors",
            perms::MANAGE_CHANNELS | perms::MANAGE_ROLES,
        )
        .await;
    w.give_role(&alice, &c.id, &junior, &[&juniors]).await;
    let one = channel(&w, &alice, &c, json!({ "type": "text", "name": "one" })).await;
    let two = channel(&w, &alice, &c, json!({ "type": "text", "name": "two" })).await;
    // Leaves the pool two connections.
    let mut held = Vec::new();
    for _ in 2..w.pool.options().get_max_connections() {
        held.push(w.pool.acquire().await.unwrap());
    }
    let list = [ow("member", &bob.fid, perms::VIEW_CHANNEL, 0)];
    let both = async { tokio::join!(set(&w, &junior, &one, &list), set(&w, &junior, &two, &list)) };
    let (a, b) = tokio::time::timeout(Duration::from_secs(10), both)
        .await
        .expect("the changes wait for each other");
    ok(&a);
    ok(&b);
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_a_category_and_changing_it_at_once_do_not_deadlock() {
    let w = world!();
    let alice = w.user();
    let c = club(&w, &alice, &[]).await;
    // A channel older than its category.
    let cid = channel(&w, &alice, &c, json!({ "type": "text", "name": "old" })).await;
    let category = channel(&w, &alice, &c, json!({ "type": "category", "name": "New" })).await;
    let path = format!("/channels/{cid}");
    ok(&w
        .patch(&alice, &path, json!({ "parent_id": category }))
        .await);
    // What a change of the category's overwrites does: the scope lock, the category, then its
    // channels.
    let mut update = w.pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("scopes:{}", c.id))
        .execute(&mut *update)
        .await
        .unwrap();
    let lock = "SELECT id FROM chat_channels WHERE id = $1 FOR UPDATE";
    sqlx::query(lock)
        .bind(&category)
        .execute(&mut *update)
        .await
        .unwrap();
    let path = format!("/channels/{category}");
    let delete = w.delete(&alice, &path);
    let rest = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        sqlx::query(lock).bind(&cid).execute(&mut *update).await?;
        update.commit().await
    };
    let (answer, rest) = tokio::join!(delete, rest);
    rest.unwrap();
    ok(&answer);
}

#[tokio::test]
async fn a_dropped_deletion_of_a_category_is_carried_through() {
    let w = world!();
    let alice = w.user();
    let c = club(&w, &alice, &[]).await;
    let category = channel(
        &w,
        &alice,
        &c,
        json!({ "type": "category", "name": "Gone" }),
    )
    .await;
    let mut hold = w.pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM chat_channels WHERE id = $1 FOR NO KEY UPDATE")
        .bind(&c.general)
        .execute(&mut *hold)
        .await
        .unwrap();
    let path = format!("/channels/{category}");
    let answer = tokio::time::timeout(Duration::from_millis(1500), w.delete(&alice, &path)).await;
    assert!(answer.is_err(), "the request was not held up");
    hold.rollback().await.unwrap();
    for _ in 0..50 {
        let entries: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM chat_audit_log WHERE community_id = $1 AND action = 'channel.delete'",
        )
        .bind(&c.id)
        .fetch_one(&w.pool)
        .await
        .unwrap();
        if entries == 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the deletion was left half done");
}

#[tokio::test]
async fn a_timed_out_member_who_becomes_the_owner_can_write() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let c = club(&w, &alice, &[&bob]).await;
    let timeout = format!("/communities/{}/members/{}/timeout", c.id, bob.fid);
    ok(&w
        .put(&alice, &timeout, json!({ "until": now_ms() + 3_600_000 }))
        .await);
    let owner = format!("/communities/{}/owner", c.id);
    ok(&w.post(&alice, &owner, json!({ "fid": bob.fid })).await);
    say(&w, &bob, &c.general, &c.group).await;
}

/// A confirmed redirect from `old` to `new`, and what `new` sends to take over the memberships:
/// the move statement of `old`'s device, which is approved.
async fn moved(w: &World, old: &User, new: &User) -> Value {
    sqlx::query(
        "INSERT INTO redirects (source_fid, target_fid, source_confirmed, target_confirmed) \
         VALUES ($1, $2, true, true)",
    )
    .bind(&old.fid)
    .bind(&new.fid)
    .execute(&w.pool)
    .await
    .unwrap();
    let at = u64::try_from(now_ms()).unwrap();
    let root = ApprovalStatement::sign(
        &old.key,
        &old.fid,
        ApprovalKind::Root,
        Some(&old.session),
        &old.key.verifying_key(),
        "first_device",
        at,
    )
    .unwrap();
    ok(&w
        .post(old, "/me/approvals", json!({ "statements": [root] }))
        .await);
    let statement = MoveStatement::sign(
        &old.key,
        &old.fid.parse().unwrap(),
        &new.fid.parse().unwrap(),
        &old.session.parse().unwrap(),
        &old.serial,
        at,
    )
    .unwrap();
    json!({ "from": old.fid, "statement": statement })
}

#[tokio::test]
async fn a_lifted_timeout_stays_lifted_when_memberships_are_moved_again() {
    let w = world!();
    let (alice, bob, bob2) = (w.user(), w.user(), w.user());
    let c = club(&w, &alice, &[&bob]).await;
    let timeout = |fid: &str| format!("/communities/{}/members/{fid}/timeout", c.id);
    let until = json!({ "until": now_ms() + 3_600_000 });
    ok(&w.put(&alice, &timeout(&bob.fid), until).await);
    let from = moved(&w, &bob, &bob2).await;
    w.join_roster(&c.group, &bob2, 0).await;
    ok(&w.post(&bob2, "/migration/memberships", from.clone()).await);
    ok(&w.delete(&alice, &timeout(&bob2.fid)).await);
    ok(&w.post(&bob2, "/migration/memberships", from).await);
    say(&w, &bob2, &c.general, &c.group).await;
}

#[tokio::test]
async fn a_timeout_outlasts_leaving_and_joining_again() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let c = club(&w, &alice, &[&bob]).await;
    let timeout = format!("/communities/{}/members/{}/timeout", c.id, bob.fid);
    let leave = format!("/communities/{}/members/@me", c.id);
    let until = now_ms() + 3_600_000;
    ok(&w.put(&alice, &timeout, json!({ "until": until })).await);
    ok(&w.delete(&bob, &leave).await);
    w.join(&alice, &c.id, &bob).await;
    let env = w.envelope(&bob, &c.general, &c.group, 0);
    refused(
        &w.send_envelope(&bob, &c.general, &env).await,
        "MEMBER_TIMED_OUT",
    );
    // A moderator can lift it, also while the person is away.
    ok(&w.delete(&bob, &leave).await);
    ok(&w.delete(&alice, &timeout).await);
    assert_eq!(w.delete(&alice, &timeout).await.0, StatusCode::NOT_FOUND);
    w.join(&alice, &c.id, &bob).await;
    say(&w, &bob, &c.general, &c.group).await;
    // A deleted community takes its timeouts along.
    ok(&w.put(&alice, &timeout, json!({ "until": until })).await);
    ok(&w.delete(&alice, &format!("/communities/{}", c.id)).await);
    let left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat_member_timeouts WHERE community_id = $1")
            .bind(&c.id)
            .fetch_one(&w.pool)
            .await
            .unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn an_edit_obeys_the_attachment_rules() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let c = club(&w, &alice, &[&bob]).await;
    let rules = format!("/communities/{}/automod", c.id);
    let new_member = json!({ "host_rules": { "enabled": true, "actions": ["block"],
        "new_member": { "seconds": 3600, "block_attachments": true } } });
    ok(&w.put(&alice, &rules, new_member).await);
    let mid = say(&w, &bob, &c.general, &c.group).await;
    let first = blob(&w, &bob, &c.general).await;
    let answer = edit(
        &w,
        &bob,
        &c.general,
        &c.group,
        &mid,
        std::slice::from_ref(&first),
    )
    .await;
    refused(&answer, "AUTOMOD_BLOCKED");
    // The count is that of the message with all its edits.
    let max = json!({ "host_rules": { "enabled": true, "actions": ["block"],
        "attachments": { "max_count": 1 } } });
    ok(&w.put(&alice, &rules, max).await);
    ok(&edit(&w, &bob, &c.general, &c.group, &mid, &[first]).await);
    let second = blob(&w, &bob, &c.general).await;
    let answer = edit(&w, &bob, &c.general, &c.group, &mid, &[second]).await;
    refused(&answer, "AUTOMOD_BLOCKED");
    ok(&edit(&w, &bob, &c.general, &c.group, &mid, &[]).await);
}

#[tokio::test]
async fn an_edit_counts_as_a_message_of_a_pending_dm_request() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    w.get(&bob, "/mls/welcomes").await;
    let (s, dm) = w
        .post(&alice, "/dms", json!({ "recipients": [bob.fid] }))
        .await;
    assert!(s.is_success(), "{dm}");
    let cid = dm["id"].as_str().unwrap();
    let group = w.make_group(&alice).await;
    let mid = say(&w, &alice, cid, &group).await;
    let answer = edit(&w, &alice, cid, &group, &mid, &[]).await;
    refused(&answer, "DM_REQUEST_PENDING");
    ok(&w.post(&bob, &format!("/dms/{cid}/accept"), json!({})).await);
    ok(&edit(&w, &alice, cid, &group, &mid, &[]).await);
}

#[tokio::test]
async fn an_edit_in_a_thread_needs_what_a_post_in_it_needs() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let c = club(&w, &alice, &[&bob]).await;
    let cid = &c.general;
    let start = say(&w, &alice, cid, &c.group).await;
    let (s, t) = w
        .post(
            &alice,
            &format!("/channels/{cid}/threads"),
            json!({ "name": "Plans", "message_id": start }),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let tid = t["thread"]["id"].as_str().unwrap();
    // Only threads are open to members.
    let denied = ow("role", &c.id, 0, perms::SEND_MESSAGES);
    ok(&set(&w, &alice, cid, &[denied]).await);
    let env = w.envelope(&bob, cid, &c.group, 0);
    let (s, posted) = w
        .post(
            &bob,
            &format!("/channels/{cid}/messages?thread_id={tid}"),
            serde_json::to_value(env).unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{posted}");
    let mid = posted["id"].as_str().unwrap();
    ok(&edit(&w, &bob, cid, &c.group, mid, &[]).await);
    ok(&w
        .patch(
            &alice,
            &format!("/threads/{tid}"),
            json!({ "locked": true }),
        )
        .await);
    refused(
        &edit(&w, &bob, cid, &c.group, mid, &[]).await,
        "MISSING_PERMISSION",
    );
}

#[tokio::test]
async fn a_timed_out_member_neither_starts_nor_renames_threads() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let c = club(&w, &alice, &[&bob]).await;
    let cid = &c.general;
    let first = say(&w, &alice, cid, &c.group).await;
    let second = say(&w, &alice, cid, &c.group).await;
    let threads = format!("/channels/{cid}/threads");
    let (s, t) = w
        .post(
            &bob,
            &threads,
            json!({ "name": "Plans", "message_id": first }),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let thread = format!("/threads/{}", t["thread"]["id"].as_str().unwrap());
    // Renames are limited.
    let mut limited = false;
    for n in 0..6 {
        let answer = w
            .patch(&bob, &thread, json!({ "name": format!("n{n}") }))
            .await;
        limited = answer.0 == StatusCode::TOO_MANY_REQUESTS;
    }
    assert!(limited);
    ok(&w.patch(&bob, &thread, json!({ "archived": false })).await);
    let timeout = format!("/communities/{}/members/{}/timeout", c.id, bob.fid);
    ok(&w
        .put(&alice, &timeout, json!({ "until": now_ms() + 3_600_000 }))
        .await);
    let answer = w.patch(&bob, &thread, json!({ "name": "spam" })).await;
    refused(&answer, "MEMBER_TIMED_OUT");
    let answer = w
        .post(
            &bob,
            &threads,
            json!({ "name": "spam", "message_id": second }),
        )
        .await;
    refused(&answer, "MEMBER_TIMED_OUT");
}

#[tokio::test]
async fn a_policy_cannot_shut_out_the_owners_server() {
    let w = world!();
    let alice = w.user();
    let owner = w.user_on("b.test");
    let c = club(&w, &alice, &[&owner]).await;
    let community = format!("/communities/{}", c.id);
    let block = json!({ "federation_policy": { "mode": "blocklist", "domains": ["B.test"] } });
    let allow = json!({ "federation_policy": { "mode": "allowlist", "domains": ["c.test"] } });
    // The owner cannot be made one who is shut out either.
    ok(&w.patch(&alice, &community, block.clone()).await);
    let answer = w
        .post(
            &alice,
            &format!("{community}/owner"),
            json!({ "fid": owner.fid }),
        )
        .await;
    refused(&answer, "VALIDATION_FAILED");
    ok(&w
        .patch(
            &alice,
            &community,
            json!({ "federation_policy": { "mode": "open" } }),
        )
        .await);
    ok(&w
        .post(
            &alice,
            &format!("{community}/owner"),
            json!({ "fid": owner.fid }),
        )
        .await);
    for policy in [block, allow] {
        refused(
            &w.patch(&owner, &community, policy).await,
            "VALIDATION_FAILED",
        );
    }
}

#[tokio::test]
async fn overlapping_edits_of_a_community_both_hold() {
    let w = world!();
    let alice = w.user();
    let c = club(&w, &alice, &[]).await;
    let community = format!("/communities/{}", c.id);
    // Both requests are under way before either can write.
    let mut hold = w.pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM chat_communities WHERE id = $1 FOR NO KEY UPDATE")
        .bind(&c.id)
        .execute(&mut *hold)
        .await
        .unwrap();
    let block = json!({ "federation_policy": { "mode": "blocklist", "domains": ["b.test"] } });
    let (a, b, ()) = tokio::join!(
        w.patch(&alice, &community, block),
        w.patch(&alice, &community, json!({ "description": "about" })),
        async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            hold.rollback().await.unwrap();
        }
    );
    ok(&a);
    ok(&b);
    let (_, view) = w.get(&alice, &community).await;
    assert_eq!(view["community"]["description"], "about", "{view}");
    assert_eq!(
        view["community"]["federation_policy"]["mode"], "blocklist",
        "{view}"
    );
}

#[tokio::test]
async fn a_dropped_permission_change_is_carried_through() {
    let w = world!();
    let alice = w.user();
    let c = club(&w, &alice, &[]).await;
    let cid = channel(&w, &alice, &c, json!({ "type": "text", "name": "plans" })).await;
    let public = scope_of(&w, &cid).await;
    // Holds the request up where it refreshes `general`, after the new overwrites are stored.
    let mut hold = w.pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM chat_channels WHERE id = $1 FOR NO KEY UPDATE")
        .bind(&c.general)
        .execute(&mut *hold)
        .await
        .unwrap();
    let private = [ow("role", &c.id, 0, perms::VIEW_CHANNEL)];
    let answer =
        tokio::time::timeout(Duration::from_millis(1500), set(&w, &alice, &cid, &private)).await;
    assert!(answer.is_err(), "the request was not held up");
    // The scope is never behind the overwrites.
    assert_ne!(scope_of(&w, &cid).await, public);
    hold.rollback().await.unwrap();
    // The client has gone away; the rest of the change happens all the same.
    for _ in 0..50 {
        let entries: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM chat_audit_log WHERE community_id = $1 AND action = 'channel.overwrite_update'",
        )
        .bind(&c.id)
        .fetch_one(&w.pool)
        .await
        .unwrap();
        if entries == 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the change was left half done");
}

#[tokio::test]
async fn the_sweep_repairs_scopes_and_forgets_ended_timeouts() {
    let w = world_exclusive!();
    let alice = w.user();
    let c = club(&w, &alice, &[]).await;
    let cid = channel(&w, &alice, &c, json!({ "type": "text", "name": "plans" })).await;
    let public = scope_of(&w, &cid).await;
    // As left by a change that failed half-way.
    sqlx::query(
        "UPDATE chat_channels SET overwrites = $2, inherit_overwrites = false WHERE id = $1",
    )
    .bind(&cid)
    .bind(sqlx::types::Json(json!([ow(
        "role",
        &c.id,
        0,
        perms::VIEW_CHANNEL
    )])))
    .execute(&w.pool)
    .await
    .unwrap();
    for (fid, until) in [
        ("old@example.org", now_ms() - 1),
        ("new@example.org", now_ms() + 60_000),
    ] {
        sqlx::query("INSERT INTO chat_member_timeouts (community_id, fid, until, set_by) VALUES ($1, $2, $3, 'system')")
            .bind(&c.id)
            .bind(fid)
            .bind(until)
            .execute(&w.pool)
            .await
            .unwrap();
    }
    w.handle.sweep().await.unwrap();
    assert_ne!(scope_of(&w, &cid).await, public);
    let group: Option<String> =
        sqlx::query_scalar("SELECT group_id FROM chat_channels WHERE id = $1")
            .bind(&cid)
            .fetch_one(&w.pool)
            .await
            .unwrap();
    assert_ne!(group.as_deref(), Some(c.group.as_str()));
    let left: Vec<String> =
        sqlx::query_scalar("SELECT fid FROM chat_member_timeouts WHERE community_id = $1")
            .bind(&c.id)
            .fetch_all(&w.pool)
            .await
            .unwrap();
    assert_eq!(left, ["new@example.org"]);
}

/// Reacts to `mid` with `tag`, naming `attachments`.
async fn react(
    w: &World,
    u: &User,
    c: &Club,
    mid: &str,
    tag: u8,
    attachments: &[&str],
) -> (StatusCode, Value) {
    let mut e = w.envelope(u, &c.general, &c.group, 0);
    e.kind = "reaction".into();
    e.target_id = Some(mid.to_owned());
    e.reaction_tag = Some(b64u(&[tag; 16]));
    e.attachment_ids = attachments.iter().map(|a| (*a).to_owned()).collect();
    w.sign(u, &c.general, &mut e);
    let path = format!("/channels/{}/messages/{mid}/reactions", c.general);
    w.put(u, &path, serde_json::to_value(e).unwrap()).await
}

async fn unreact(w: &World, u: &User, c: &Club, mid: &str, tag: u8) {
    let tag = b64u(&[tag; 16]);
    let path = format!("/channels/{}/messages/{mid}/reactions/{tag}/@me", c.general);
    ok(&w.delete(u, &path).await);
}

/// The message or reaction a blob belongs to; `None` if there is no such blob.
async fn owner_of(w: &World, blob: &str) -> Option<Option<String>> {
    sqlx::query_scalar("SELECT message_id FROM chat_attachments WHERE id = $1")
        .bind(blob)
        .fetch_optional(&w.pool)
        .await
        .unwrap()
}

/// The picture of a reaction (spec §5.11) lives as long as somebody has that reaction, and
/// nobody can take over the attachment of somebody else's message.
#[tokio::test]
async fn the_picture_of_a_reaction_is_shared_by_those_who_have_it() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let c = club(&w, &alice, &[&bob, &carol]).await;
    let mid = say(&w, &alice, &c.general, &c.group).await;

    let picture = blob(&w, &bob, &c.general).await;
    // Not of somebody else's upload, and not of more than one.
    refused(
        &react(&w, &carol, &c, &mid, 1, &[&picture]).await,
        "VALIDATION_FAILED",
    );
    let more = blob(&w, &bob, &c.general).await;
    refused(
        &react(&w, &bob, &c, &mid, 1, &[&picture, &more]).await,
        "VALIDATION_FAILED",
    );
    let first = react(&w, &bob, &c, &mid, 1, &[&picture]).await;
    ok(&first);
    let first = first.1["id"].as_str().unwrap().to_owned();
    assert_eq!(owner_of(&w, &picture).await, Some(Some(first)));

    // Others join with the same picture, but only the same reaction.
    refused(
        &react(&w, &carol, &c, &mid, 2, &[&picture]).await,
        "VALIDATION_FAILED",
    );
    let second = react(&w, &carol, &c, &mid, 1, &[&picture]).await;
    ok(&second);
    let second = second.1["id"].as_str().unwrap().to_owned();

    // The first one leaves: the picture stays for the other. Then it goes with the last.
    unreact(&w, &bob, &c, &mid, 1).await;
    assert_eq!(owner_of(&w, &picture).await, Some(Some(second)));
    unreact(&w, &carol, &c, &mid, 1).await;
    assert_eq!(owner_of(&w, &picture).await, None);

    // An attachment of a message is not to be had by reacting with it.
    let file = blob(&w, &alice, &c.general).await;
    let mut env = w.envelope(&alice, &c.general, &c.group, 0);
    env.attachment_ids = vec![file.clone()];
    w.sign(&alice, &c.general, &mut env);
    let sent = w.send_envelope(&alice, &c.general, &env).await;
    ok(&sent);
    let with_file = sent.1["id"].as_str().unwrap().to_owned();
    for u in [&alice, &bob] {
        refused(
            &react(&w, u, &c, &with_file, 1, &[&file]).await,
            "VALIDATION_FAILED",
        );
    }
    assert_eq!(owner_of(&w, &file).await, Some(Some(with_file.clone())));

    // It goes with the message too.
    let picture = blob(&w, &bob, &c.general).await;
    ok(&react(&w, &bob, &c, &with_file, 3, &[&picture]).await);
    let path = format!("/channels/{}/messages/{with_file}", c.general);
    ok(&w.delete(&alice, &path).await);
    assert_eq!(owner_of(&w, &picture).await, None);
}

/// A picture with a reaction is an upload like any other: `ATTACH_FILES` and the host rules hold.
/// Joining a reaction uploads nothing and needs neither.
#[tokio::test]
async fn a_picture_with_a_reaction_obeys_the_attachment_rules() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let c = club(&w, &alice, &[&bob]).await;
    let mid = say(&w, &alice, &c.general, &c.group).await;
    let theirs = blob(&w, &alice, &c.general).await;
    ok(&react(&w, &alice, &c, &mid, 1, &[&theirs]).await);

    let rules = format!("/communities/{}/automod", c.id);
    let new_member = json!({ "host_rules": { "enabled": true, "actions": ["block"],
        "new_member": { "seconds": 3600, "block_attachments": true } } });
    ok(&w.put(&alice, &rules, new_member).await);
    let picture = blob(&w, &bob, &c.general).await;
    refused(
        &react(&w, &bob, &c, &mid, 2, &[&picture]).await,
        "AUTOMOD_BLOCKED",
    );
    ok(&react(&w, &bob, &c, &mid, 3, &[]).await);
    ok(&react(&w, &bob, &c, &mid, 1, &[&theirs]).await);
    unreact(&w, &bob, &c, &mid, 1).await;

    let off = json!({ "host_rules": { "enabled": false } });
    ok(&w.put(&alice, &rules, off).await);
    let denied = ow("role", &c.id, 0, perms::ATTACH_FILES);
    ok(&set(&w, &alice, &c.general, &[denied]).await);
    refused(
        &react(&w, &bob, &c, &mid, 2, &[&picture]).await,
        "MISSING_PERMISSION",
    );
    ok(&react(&w, &bob, &c, &mid, 1, &[&theirs]).await);
}

/// A picture that arrives while its message is being deleted is not kept: nothing would ever
/// remove it, and it would count against its uploader for good.
#[tokio::test]
async fn a_reaction_to_a_message_that_is_being_deleted_fails() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let c = club(&w, &alice, &[&bob]).await;
    let mid = say(&w, &alice, &c.general, &c.group).await;
    let picture = blob(&w, &bob, &c.general).await;

    // The deletion holds the message until the reaction is waiting for it.
    let mut tx = w.pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM chat_messages WHERE id = $1 FOR UPDATE")
        .bind(&mid)
        .execute(&mut *tx)
        .await
        .unwrap();
    let pictures = [picture.as_str()];
    let (answer, ()) = tokio::join!(react(&w, &bob, &c, &mid, 1, &pictures), async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        sqlx::query("DELETE FROM chat_messages WHERE id = $1")
            .bind(&mid)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    });
    refused(&answer, "NOT_FOUND");
    assert_eq!(owner_of(&w, &picture).await, Some(None));
}

/// A request that is not accepted takes one message, and no pictures after it through reactions.
#[tokio::test]
async fn a_pending_dm_request_takes_no_picture_by_reaction() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let (s, dm) = w
        .post(&alice, "/dms", json!({ "recipients": [bob.fid] }))
        .await;
    assert!(s.is_success(), "{dm}");
    let cid = dm["id"].as_str().unwrap().to_owned();
    let group = w.make_group(&alice).await;
    let mid = say(&w, &alice, &cid, &group).await;
    let c = Club {
        id: String::new(),
        general: cid.clone(),
        group,
    };
    let picture = blob(&w, &alice, &cid).await;
    refused(
        &react(&w, &alice, &c, &mid, 1, &[&picture]).await,
        "DM_REQUEST_PENDING",
    );
    ok(&react(&w, &alice, &c, &mid, 2, &[]).await);
    let limits = format!("/channels/{cid}/attachment-limits");
    let (s, body) = w.get(&alice, &limits).await;
    assert_eq!(
        (s, &body["allowed"]),
        (StatusCode::OK, &json!(false)),
        "{body}"
    );
    ok(&w.post(&bob, &format!("/dms/{cid}/accept"), json!({})).await);
    ok(&react(&w, &alice, &c, &mid, 1, &[&picture]).await);
    assert_eq!(w.get(&alice, &limits).await.1["allowed"], true);
}

/// A member can ask what may be attached, and so sends nothing the rules would punish.
#[tokio::test]
async fn members_are_told_what_they_may_attach() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let c = club(&w, &alice, &[&bob]).await;
    let limits = format!("/channels/{}/attachment-limits", c.general);
    let told = async |u: &User| {
        let (s, body) = w.get(u, &limits).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        (
            body["allowed"].as_bool().unwrap(),
            body["max_count"].as_i64(),
            body["max_bytes"].as_i64(),
        )
    };
    assert_eq!(told(&bob).await, (true, None, None));

    let rules = format!("/communities/{}/automod", c.id);
    let set_rules = async |host_rules: Value| {
        ok(&w
            .put(&alice, &rules, json!({ "host_rules": host_rules }))
            .await);
    };
    set_rules(json!({ "enabled": true, "actions": ["block"],
        "attachments": { "max_count": 2, "max_bytes": 1000 } }))
    .await;
    assert_eq!(told(&bob).await, (true, Some(2), Some(1000)));
    // The owner is exempt.
    assert_eq!(told(&alice).await, (true, None, None));
    set_rules(json!({ "enabled": true, "actions": ["block"], "attachments": { "max_count": 0 } }))
        .await;
    assert!(!told(&bob).await.0);
    set_rules(json!({ "enabled": true, "actions": ["block"],
        "new_member": { "seconds": 3600, "block_attachments": true } }))
    .await;
    assert!(!told(&bob).await.0);
    set_rules(json!({ "enabled": false })).await;
    assert!(told(&bob).await.0);
    let denied = ow("role", &c.id, 0, perms::ATTACH_FILES);
    ok(&set(&w, &alice, &c.general, &[denied]).await);
    assert!(!told(&bob).await.0);
}

/// What an edit's message or earlier edits have, it may name again (§5.11.2): readers only open
/// what the envelope names.
#[tokio::test]
async fn an_edit_names_the_attachments_it_keeps() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let c = club(&w, &alice, &[&bob]).await;
    let mid = say(&w, &alice, &c.general, &c.group).await;
    let first = blob(&w, &alice, &c.general).await;
    ok(&edit(
        &w,
        &alice,
        &c.general,
        &c.group,
        &mid,
        std::slice::from_ref(&first),
    )
    .await);
    ok(&edit(
        &w,
        &alice,
        &c.general,
        &c.group,
        &mid,
        std::slice::from_ref(&first),
    )
    .await);
    let rules = format!("/communities/{}/automod", c.id);
    ok(&w
        .put(
            &alice,
            &rules,
            json!({ "host_rules": { "enabled": false } }),
        )
        .await);
    // Not what another message has.
    let other = say(&w, &alice, &c.general, &c.group).await;
    refused(
        &edit(
            &w,
            &alice,
            &c.general,
            &c.group,
            &other,
            std::slice::from_ref(&first),
        )
        .await,
        "VALIDATION_FAILED",
    );
}

/// The samples of a reaction are one for each picture: enough of them that a few broken ones do
/// not hide a good one.
#[tokio::test]
async fn a_reaction_has_a_sample_for_each_picture() {
    let w = world!();
    let users: Vec<User> = (0..6).map(|_| w.user()).collect();
    let others: Vec<&User> = users[1..].iter().collect();
    let c = club(&w, &users[0], &others).await;
    let mid = say(&w, &users[0], &c.general, &c.group).await;
    let mut pictures = Vec::new();
    for u in &users[..4] {
        let picture = blob(&w, u, &c.general).await;
        ok(&react(&w, u, &c, &mid, 1, &[&picture]).await);
        pictures.push(picture);
    }
    ok(&react(&w, &users[4], &c, &mid, 1, &[&pictures[0]]).await);
    ok(&react(&w, &users[4], &c, &mid, 2, &[]).await);
    ok(&react(&w, &users[5], &c, &mid, 2, &[]).await);
    let path = format!("/channels/{}/messages/{mid}", c.general);
    let (_, body) = w.get(&users[0], &path).await;
    let reactions = body["reactions"].as_array().unwrap();
    let shown = |r: &Value| {
        (r["samples"].as_array().unwrap().iter())
            .map(|s| s["attachment_ids"][0].as_str().map(str::to_owned))
            .collect::<Vec<_>>()
    };
    // The fourth is there, behind three that could all be broken.
    let all: Vec<_> = pictures.iter().map(|p| Some(p.clone())).collect();
    assert_eq!(shown(&reactions[0]), all);
    assert_eq!(reactions[0]["sample"], reactions[0]["samples"][0]);
    assert_eq!(
        (&reactions[0]["count"], shown(&reactions[1])),
        (&json!(5), vec![None])
    );
}

#[tokio::test]
async fn moving_memberships_skips_a_community_that_banned_the_new_address() {
    let w = world!();
    let (alice, bob, bob2) = (w.user(), w.user(), w.user());
    let c = club(&w, &alice, &[&bob, &bob2]).await;
    ok(&w
        .put(
            &alice,
            &format!("/communities/{}/bans/{}", c.id, bob2.fid),
            json!({}),
        )
        .await);
    let from = moved(&w, &bob, &bob2).await;
    let (status, body) = w.post(&bob2, "/migration/memberships", from).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["communities"], json!([]));
    let (status, _) = w.get(&bob2, &format!("/communities/{}", c.id)).await;
    assert_ne!(status, StatusCode::OK);
}
