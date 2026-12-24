// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Who is still served and who may change what others see: blocked servers (harmony-chat §10.1),
//! channel moves (§5.5) and webhooks of hidden channels (§2.20.1).
//! Needs `HARMONY_TEST_DATABASE_URL`.

#![allow(clippy::assert_is_empty)]

mod chat_support;

use axum::http::StatusCode;
use chat_support::{User, World, code};
use harmony_server::chat::{Target, b64u, perms, testing::served_both};
use serde_json::{Value, json};

/// The newest `mls.reconcile` lease this device got.
fn reconcile_lease(w: &World, u: &User) -> Option<Value> {
    w.events.all().into_iter().rev().find_map(|(t, e)| match t {
        Target::Session(f, s) if f == u.fid && s == u.session && e.name == "mls.reconcile" => {
            Some(e.data)
        }
        _ => None,
    })
}

/// The names of the events that reached `u`.
fn heard(w: &World, u: &User) -> Vec<String> {
    w.events
        .all()
        .into_iter()
        .filter(|(t, _)| match t {
            Target::Actor(f) | Target::Session(f, _) => *f == u.fid,
        })
        .map(|(_, e)| e.name.clone())
        .collect()
}

async fn block(w: &World, owner: &User, community: &str, domains: &[&str]) {
    let (status, body) = w
        .patch(
            owner,
            &format!("/communities/{community}"),
            json!({ "federation_policy": { "mode": "blocklist", "domains": domains } }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn focus(w: &World, u: &User, community: &str) {
    w.handle
        .command(
            &u.fid,
            &u.session,
            "focus",
            &json!({ "community_id": community }),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn a_kicked_members_device_from_before_approvals_leaves_the_groups() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    let gid = w.make_group(&alice).await;
    w.join(&alice, id, &bob).await;
    w.join_roster(&gid, &bob, 0).await;
    sqlx::query("UPDATE chat_devices SET legacy = true, approved = false WHERE fid = $1")
        .bind(&bob.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    w.handle
        .subscribe(&alice.fid, &alice.session)
        .await
        .unwrap();
    // The join left a lease pending; it must not hold the removal back.
    w.events.clear();
    w.delete(&alice, &format!("/communities/{id}/members/{}", bob.fid))
        .await;
    let lease = reconcile_lease(&w, &alice).expect("a removal lease");
    assert_eq!(lease["remove"][0]["fid"], bob.fid, "{lease}");
    assert_eq!(lease["remove"][0]["session_id"], bob.session, "{lease}");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn a_removed_members_device_can_neither_commit_nor_send() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    let gid = w.make_group(&alice).await;
    for u in [&bob, &carol] {
        w.join(&alice, id, u).await;
        w.join_roster(&gid, u, 0).await;
    }
    for u in [&alice, &carol] {
        w.handle.subscribe(&u.fid, &u.session).await.unwrap();
    }
    w.events.clear();
    w.delete(&alice, &format!("/communities/{id}/members/{}", bob.fid))
        .await;
    let lease = reconcile_lease(&w, &alice).expect("a removal lease");

    let commits = format!("/mls/groups/{gid}/commits");
    let update = |epoch: i64| {
        json!({ "epoch": epoch, "kind": "update",
            "commit": b64u(b"c"), "group_info": b64u(b"gi") })
    };
    let (status, body) = w.post(&bob, &commits, update(0)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(code(&body), "NOT_ENTITLED");
    let (epoch, used): (i64, bool) = sqlx::query_as(
        "SELECT g.epoch, l.used FROM chat_groups g JOIN chat_leases l ON l.group_id = g.group_id \
         WHERE l.id = $1",
    )
    .bind(lease["lease_id"].as_str())
    .fetch_one(&w.pool)
    .await
    .unwrap();
    assert_eq!((epoch, used), (0, false));

    let app = |to: &User| {
        json!({ "epoch": 0, "message": b64u(b"m"),
            "recipients": [{ "fid": to.fid, "session_id": to.session }] })
    };
    let messages = format!("/mls/groups/{gid}/messages");
    let (status, body) = w.post(&bob, &messages, app(&alice)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    // Nothing is sent to it either.
    let (status, body) = w.post(&alice, &messages, app(&bob)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // It is served no group data, with an answer a client does not repeat.
    for path in ["", "/group-info", "/commits"] {
        let (status, body) = w.get(&bob, &format!("/mls/groups/{gid}{path}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path} {body}");
    }
    let (_, listed) = w.get(&bob, "/mls/groups").await;
    assert_eq!(listed["items"], json!([]), "{listed}");
    w.events.clear();
    let (status, body) = w.post(&carol, &commits, update(0)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(w.events.for_actor(&bob.fid, "mls.commit").len(), 0);
    assert_eq!(w.events.for_actor(&alice.fid, "mls.commit").len(), 1);

    // The commit that removes it is sent to it: that is how its device learns of it.
    let (holder, lease) = [&alice, &carol]
        .into_iter()
        .find_map(|u| reconcile_lease(&w, u).map(|l| (u, l)))
        .expect("another removal lease");
    w.events.clear();
    let (status, body) = w
        .post(
            holder,
            &commits,
            json!({ "epoch": 1, "kind": "reconcile", "lease_id": lease["lease_id"],
                "commit": b64u(b"c2"), "group_info": b64u(b"gi2"),
                "removed": [{ "fid": bob.fid, "session_id": bob.session }] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(w.events.for_actor(&bob.fid, "mls.commit").len(), 1);

    // Somebody who leaves gets the same clean answers.
    w.delete(&carol, &format!("/communities/{id}/members/@me"))
        .await;
    let (status, body) = w.get(&carol, &format!("/mls/groups/{gid}/commits")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = w.post(&carol, &commits, update(2)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn blocked_members_get_no_more_events_and_leave_the_groups() {
    let w = world!();
    let (alice, bob, mallory) = (w.user(), w.user(), w.user_on("evil.test"));
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    let general = World::general(&view);
    let gid = w.make_group(&alice).await;
    w.join(&alice, id, &bob).await;
    w.join(&alice, id, &mallory).await;
    let other = w.community(&bob, "Other").await;
    let other_id = other["community"]["id"].as_str().unwrap();
    w.join(&bob, other_id, &mallory).await;
    for u in [&bob, &mallory] {
        w.join_roster(&gid, u, 0).await;
    }
    // A device from before device approval keeps its leaf only while its actor is a member.
    sqlx::query("UPDATE chat_devices SET legacy = true, approved = false WHERE fid = $1")
        .bind(&mallory.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    for u in [&alice, &bob, &mallory] {
        w.handle.subscribe(&u.fid, &u.session).await.unwrap();
    }
    focus(&w, &bob, id).await;
    focus(&w, &mallory, id).await;

    // The joins left a lease pending; it must not hold the removal back.
    w.events.clear();
    block(&w, &alice, id, &["evil.test"]).await;
    let lost = w.events.for_actor(&mallory.fid, "channel.delete");
    assert!(lost.iter().any(|e| e.data["id"] == general.as_str()));
    let (holder, lease) = [&alice, &bob]
        .into_iter()
        .find_map(|u| reconcile_lease(&w, u).map(|l| (u, l)))
        .expect("a removal lease");
    assert!(
        lease["remove"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["fid"] == mallory.fid.as_str()),
        "{lease}"
    );
    // Shown as gone.
    assert!(
        w.events
            .for_actor(&bob.fid, "presence.update")
            .iter()
            .any(|e| e.data["fid"] == mallory.fid.as_str() && e.data["status"] == "offline")
    );
    // The host no longer serves the group to the leaf that is still there.
    let (status, _) = w.get(&mallory, &format!("/mls/groups/{gid}")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Nothing of the community reaches the blocked member any more.
    w.events.clear();
    let (status, body) = w
        .send_envelope(&alice, &general, &w.envelope(&alice, &general, &gid, 0))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    w.post(
        &alice,
        &format!("/communities/{id}/channels"),
        json!({ "type": "text", "name": "later" }),
    )
    .await;
    w.role(&alice, id, "Staff", 0).await;
    w.patch(
        &alice,
        &format!("/communities/{id}"),
        json!({ "name": "C" }),
    )
    .await;
    w.patch(
        &alice,
        &format!("/communities/{id}/members/{}", bob.fid),
        json!({ "nick": "b" }),
    )
    .await;
    w.handle
        .command(
            &bob.fid,
            &bob.session,
            "presence.set",
            &json!({ "status": "idle" }),
        )
        .await
        .unwrap();
    assert_eq!(heard(&w, &mallory), Vec::<String>::new());
    assert_ne!(w.events.for_actor(&bob.fid, "message.create").len(), 0);

    // Its status is not passed on either.
    w.events.clear();
    w.handle
        .command(
            &mallory.fid,
            &mallory.session,
            "presence.set",
            &json!({ "status": "dnd" }),
        )
        .await
        .unwrap();
    assert!(
        w.events
            .for_actor(&bob.fid, "presence.update")
            .iter()
            .all(|e| e.data["fid"] != mallory.fid.as_str())
    );

    // `ready` and the read states skip the community and keep the others.
    w.events.clear();
    w.handle
        .subscribe(&mallory.fid, &mallory.session)
        .await
        .unwrap();
    let ready = w
        .events
        .for_actor(&mallory.fid, "ready")
        .pop()
        .unwrap()
        .data;
    let listed: Vec<&Value> = ready["communities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| &c["community"]["id"])
        .collect();
    assert_eq!(listed, [other_id]);
    assert!(
        ready["groups"]
            .as_array()
            .unwrap()
            .iter()
            .all(|g| g["group"]["community_id"] != id)
    );
    let (answered, read) = w.get(&mallory, "/me/read-states").await;
    assert_eq!(answered, StatusCode::OK, "{read}");
    assert!(
        read["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["channel_id"] != general.as_str())
    );
    // Others do not see it as present.
    w.handle
        .subscribe(&alice.fid, &alice.session)
        .await
        .unwrap();
    let ready = w.events.for_actor(&alice.fid, "ready").pop().unwrap().data;
    let presences = ready["presences"].as_array().unwrap();
    assert!(presences.iter().all(|p| p["fid"] != mallory.fid.as_str()));

    // The commit that removes the leaf is not sent to it.
    w.events.clear();
    let (status, body) = w
        .post(
            holder,
            &format!("/mls/groups/{gid}/commits"),
            json!({ "epoch": 0, "kind": "reconcile", "lease_id": lease["lease_id"],
                "commit": b64u(b"c1"), "group_info": b64u(b"gi1"),
                "removed": [{ "fid": mallory.fid, "session_id": mallory.session }] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(w.events.for_actor(&mallory.fid, "mls.commit").len(), 0);

    // Lifting the block brings the member back.
    w.events.clear();
    block(&w, &alice, id, &[]).await;
    let gained = w.events.for_actor(&mallory.fid, "channel.create");
    assert!(gained.iter().any(|e| e.data["id"] == general.as_str()));
    // A client learns of the community only from `community.create` or `ready`.
    let names = heard(&w, &mallory);
    let at = |name: &str| names.iter().position(|n| n == name);
    assert!(
        at("community.create").is_some_and(|c| Some(c) < at("channel.create")),
        "{names:?}"
    );
    let back = w.events.for_actor(&mallory.fid, "community.create");
    assert_eq!(back[0].data["community"]["id"], id);
    assert_eq!(w.events.for_actor(&bob.fid, "community.create").len(), 0);
    let lease = reconcile_lease(&w, &alice)
        .or_else(|| reconcile_lease(&w, &bob))
        .expect("an add lease");
    assert!(
        lease["add"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["fid"] == mallory.fid.as_str()),
        "{lease}"
    );
}

/// A community with a helper who has only `MANAGE_CHANNELS`, a category the helper cannot see
/// (`Board`, with `board-chat`), one it can see but not everyone (`Mods`, with `mod-chat`), and
/// the public `general`.
struct Office {
    w: World,
    owner: User,
    helper: User,
    helpers: String,
    id: String,
    general: String,
    board: String,
    board_chat: String,
    mods: String,
    mod_chat: String,
}

async fn office() -> Option<Office> {
    let w = World::new().await?;
    let (owner, helper) = (w.user(), w.user());
    let view = w.community(&owner, "Office").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    let general = World::general(&view);
    w.join(&owner, &id, &helper).await;
    // Out of the default category, so that its own overwrites apply.
    let (status, body) = w
        .patch(
            &owner,
            &format!("/channels/{general}"),
            json!({ "parent_id": null }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let helpers = w.role(&owner, &id, "Helpers", perms::MANAGE_CHANNELS).await;
    w.give_role(&owner, &id, &helper, &[&helpers]).await;
    let hide =
        json!({ "type": "role", "id": id, "allow": "0", "deny": perms::VIEW_CHANNEL.to_string() });
    let show = json!({ "type": "role", "id": helpers, "allow": perms::VIEW_CHANNEL.to_string(), "deny": "0" });
    let path = format!("/communities/{id}/channels");
    let make = async |body: Value| {
        let (status, channel) = w.post(&owner, &path, body).await;
        assert_eq!(status, StatusCode::CREATED, "{channel}");
        channel["id"].as_str().unwrap().to_owned()
    };
    let board = make(json!({ "type": "category", "name": "Board", "overwrites": [hide] })).await;
    let board_chat =
        make(json!({ "type": "text", "name": "board-chat", "parent_id": board })).await;
    let mods =
        make(json!({ "type": "category", "name": "Mods", "overwrites": [hide, show] })).await;
    let mod_chat = make(json!({ "type": "text", "name": "mod-chat", "parent_id": mods })).await;
    Some(Office {
        w,
        owner,
        helper,
        helpers,
        id,
        general,
        board,
        board_chat,
        mods,
        mod_chat,
    })
}

impl Office {
    async fn positions(&self, u: &User, body: Value) -> (StatusCode, Value) {
        self.w
            .put(
                u,
                &format!("/communities/{}/channels/positions", self.id),
                body,
            )
            .await
    }

    async fn patch(&self, channel: &str, body: Value) -> (StatusCode, Value) {
        self.w
            .patch(&self.helper, &format!("/channels/{channel}"), body)
            .await
    }

    async fn parent(&self, channel: &str) -> Value {
        let (_, view) = self
            .w
            .get(&self.owner, &format!("/communities/{}", self.id))
            .await;
        view["channels"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == channel)
            .unwrap()["parent_id"]
            .clone()
    }
}

#[tokio::test]
async fn a_hidden_channel_is_unknown_to_a_reorder() {
    let Some(o) = office().await else { return };
    let unknown = o
        .positions(
            &o.helper,
            json!([{ "id": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "position": 1, "parent_id": null }]),
        )
        .await;
    assert_eq!(unknown.0, StatusCode::BAD_REQUEST, "{}", unknown.1);
    for item in [
        json!({ "id": o.board_chat, "position": 1, "parent_id": null }),
        json!({ "id": o.board_chat, "position": 1 }),
        json!({ "id": o.board, "position": 5 }),
    ] {
        let got = o.positions(&o.helper, json!([item])).await;
        assert_eq!((got.0, code(&got.1)), (unknown.0, code(&unknown.1)));
        assert_eq!(got.1["message"], unknown.1["message"]);
        assert_eq!(got.1["details"], unknown.1["details"]);
    }
    assert_eq!(o.parent(&o.board_chat).await, o.board.as_str());
}

#[tokio::test]
async fn a_hidden_category_is_no_target() {
    let Some(o) = office().await else { return };
    let nowhere = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    for parent in [o.board.as_str(), nowhere] {
        let patched = o.patch(&o.general, json!({ "parent_id": parent })).await;
        let moved = o
            .positions(
                &o.helper,
                json!([{ "id": o.general, "position": 1, "parent_id": parent }]),
            )
            .await;
        for (status, body) in [patched, moved] {
            assert_eq!(
                (status, code(&body)),
                (StatusCode::BAD_REQUEST, "VALIDATION_FAILED"),
                "{body}"
            );
        }
    }
    assert_eq!(o.parent(&o.general).await, Value::Null);
}

#[tokio::test]
async fn moving_a_channel_to_other_viewers_needs_manage_roles() {
    let Some(o) = office().await else { return };
    // Out of a private category, and into one.
    for (channel, parent) in [(&o.mod_chat, Value::Null), (&o.general, json!(o.mods))] {
        let patched = o.patch(channel, json!({ "parent_id": parent })).await;
        let moved = o
            .positions(
                &o.helper,
                json!([{ "id": channel, "position": 1, "parent_id": parent }]),
            )
            .await;
        for (status, body) in [patched, moved] {
            assert_eq!(
                (status, code(&body)),
                (StatusCode::FORBIDDEN, "MISSING_PERMISSION"),
                "{body}"
            );
        }
    }
    assert_eq!(o.parent(&o.mod_chat).await, o.mods.as_str());
    assert_eq!(o.parent(&o.general).await, Value::Null);
    // With `MANAGE_ROLES` the move is allowed.
    let (status, body) =
        o.w.patch(
            &o.owner,
            &format!("/roles/{}", o.helpers),
            json!({ "permissions": (perms::MANAGE_CHANNELS | perms::MANAGE_ROLES).to_string() }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The move takes away what the category gave the helper's own role: only for a role above it
    // (§2.5.3).
    let (status, body) = o.patch(&o.mod_chat, json!({ "parent_id": null })).await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "ROLE_HIERARCHY")
    );
    let lead = o.w.role(&o.owner, &o.id, "Lead", 0).await;
    let order = json!([{ "id": lead, "position": 2 }, { "id": o.helpers, "position": 1 }]);
    let (status, body) =
        o.w.put(
            &o.owner,
            &format!("/communities/{}/roles/positions", o.id),
            order,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    o.w.give_role(&o.owner, &o.id, &o.helper, &[&o.helpers, &lead])
        .await;
    let (status, body) = o.patch(&o.mod_chat, json!({ "parent_id": null })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_reorder_of_what_is_visible_needs_only_manage_channels() {
    let Some(o) = office().await else { return };
    // The whole visible list, as the clients send it; `Board` lies in between.
    let (status, body) = o
        .positions(
            &o.helper,
            json!([
                { "id": o.mods, "position": 0, "parent_id": null },
                { "id": o.mod_chat, "position": 1, "parent_id": o.mods },
                { "id": o.general, "position": 2, "parent_id": null },
            ]),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // A move that leaves the viewers as they are.
    let (status, open) =
        o.w.post(
            &o.owner,
            &format!("/communities/{}/channels", o.id),
            json!({ "type": "category", "name": "Open" }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{open}");
    let (status, body) = o
        .patch(&o.general, json!({ "parent_id": open["id"] }))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = o
        .positions(
            &o.helper,
            json!([{ "id": o.general, "position": 3, "parent_id": null }]),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_channel_that_denies_managing_is_not_reordered() {
    let Some(o) = office().await else { return };
    let (status, body) =
        o.w.patch(
            &o.owner,
            &format!("/channels/{}", o.general),
            json!({ "overwrites": [{ "type": "role", "id": o.helpers, "allow": "0",
                "deny": perms::MANAGE_CHANNELS.to_string() }] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = o
        .positions(&o.helper, json!([{ "id": o.general, "position": 7 }]))
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "MISSING_PERMISSION"),
        "{body}"
    );
}

#[tokio::test]
async fn webhooks_of_hidden_channels_are_out_of_reach() {
    let Some(o) = office().await else { return };
    let (status, body) =
        o.w.patch(
            &o.owner,
            &format!("/roles/{}", o.helpers),
            json!({ "permissions": perms::MANAGE_WEBHOOKS.to_string() }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let base = format!("/communities/{}/webhooks", o.id);
    let new = |channel: &str| json!({ "channel_id": channel, "name": "hook" });
    let unknown =
        o.w.post(&o.helper, &base, new("01ARZ3NDEKTSV4RRFFQ69G5FAV"))
            .await;
    let hidden = o.w.post(&o.helper, &base, new(&o.board_chat)).await;
    assert_eq!(unknown.0, StatusCode::BAD_REQUEST, "{}", unknown.1);
    assert_eq!(hidden.0, unknown.0, "{}", hidden.1);
    assert_eq!(hidden.1["details"], unknown.1["details"]);

    o.w.events.clear();
    let (status, hook) = o.w.post(&o.owner, &base, new(&o.board_chat)).await;
    assert_eq!(status, StatusCode::CREATED, "{hook}");
    let wid = hook["id"].as_str().unwrap();
    let path = format!("{base}/{wid}");
    let (_, list) = o.w.get(&o.helper, &base).await;
    assert_eq!(list["items"], json!([]));
    let (status, body) = o.w.patch(&o.helper, &path, json!({ "name": "mine" })).await;
    assert_eq!((status, code(&body)), (StatusCode::NOT_FOUND, "NOT_FOUND"));
    let (status, body) = o.w.delete(&o.helper, &path).await;
    assert_eq!((status, code(&body)), (StatusCode::NOT_FOUND, "NOT_FOUND"));
    assert!(
        o.w.events
            .for_actor(&o.helper.fid, "webhook.create")
            .is_empty()
    );
    let (_, list) = o.w.get(&o.owner, &base).await;
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn asking_about_one_actor_agrees_with_all_who_are_served() {
    let Some(o) = office().await else {
        return;
    };
    let w = &o.w;
    let (blocked, outsider) = (w.user_on("evil.test"), w.user());
    w.join(&o.owner, &o.id, &blocked).await;
    block(w, &o.owner, &o.id, &["evil.test"]).await;
    let (status, dm) = w
        .post(&o.owner, "/dms", json!({ "recipients": [o.helper.fid] }))
        .await;
    assert!(status.is_success(), "{dm}");
    let dm = dm["id"].as_str().unwrap();
    // It may start as a request, which its recipient is not part of until accepting it.
    w.post(&o.helper, &format!("/dms/{dm}/accept"), json!({}))
        .await;
    let scope_of = async |channel: &str| {
        sqlx::query_scalar::<_, String>("SELECT scope_id FROM chat_channels WHERE id = $1")
            .bind(channel)
            .fetch_one(&w.pool)
            .await
            .unwrap()
    };
    let (open, hidden, mods) = (
        scope_of(&o.general).await,
        scope_of(&o.board_chat).await,
        scope_of(&o.mod_chat).await,
    );
    let (owner, helper) = (o.owner.fid.as_str(), o.helper.fid.as_str());
    let everyone = [owner, helper, blocked.fid.as_str(), outsider.fid.as_str()];
    let id = Some(o.id.as_str());
    // (group, kind, community, scope, channel, fid, archived, who is served)
    let groups = [
        (
            "open",
            "scope",
            id,
            Some(&open),
            None,
            None,
            false,
            vec![owner, helper],
        ),
        (
            "hidden",
            "scope",
            id,
            Some(&hidden),
            None,
            None,
            false,
            vec![owner],
        ),
        (
            "mods",
            "scope",
            id,
            Some(&mods),
            None,
            None,
            false,
            vec![owner, helper],
        ),
        ("empty", "scope", id, None, None, None, false, vec![]),
        (
            "old",
            "scope",
            id,
            Some(&hidden),
            None,
            None,
            true,
            vec![owner, helper],
        ),
        (
            "dm",
            "dm",
            None,
            None,
            Some(dm),
            None,
            false,
            vec![owner, helper],
        ),
        ("old-dm", "dm", None, None, Some(dm), None, true, vec![]),
        (
            "own",
            "personal",
            None,
            None,
            None,
            Some(helper),
            false,
            vec![helper],
        ),
        (
            "old-own",
            "personal",
            None,
            None,
            None,
            Some(helper),
            true,
            vec![],
        ),
    ];
    for (gid, kind, community, scope, channel, fid, archived, served) in groups {
        sqlx::query(
            "INSERT INTO chat_groups (group_id, kind, community_id, scope_id, channel_id, fid, \
             archived, group_info, created_at, last_commit_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, '', 0, 0)",
        )
        .bind(format!("{}-{gid}", o.id))
        .bind(kind)
        .bind(community)
        .bind(scope)
        .bind(channel)
        .bind(fid)
        .bind(archived)
        .execute(&w.pool)
        .await
        .unwrap();
        for who in everyone {
            let answers = served_both(&w.handle, &format!("{}-{gid}", o.id), who)
                .await
                .unwrap();
            let expected = served.contains(&who);
            assert_eq!(answers, (expected, expected), "{gid} {who}");
        }
    }
}
