// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Who is still served and who may change what others see: blocked servers (harmony-chat §10.1),
//! channel moves (§5.5) and webhooks of hidden channels (§2.20.1).
//! Needs `HARMONY_TEST_DATABASE_URL`.

#![allow(clippy::assert_is_empty)]

mod chat_support;

use axum::http::StatusCode;
use chat_support::{User, World};
use harmony_server::chat::{Target, b64u};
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
