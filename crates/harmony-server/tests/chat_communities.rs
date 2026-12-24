// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::doc_markdown,
    clippy::assert_is_empty
)]

mod chat_support;

use axum::http::StatusCode;
use chat_support::{User, World, code};
use harmony_server::chat::perms;
use serde_json::json;

#[tokio::test]
async fn requests_without_a_valid_token_are_unauthorized() {
    let w = world!();
    let (status, body) = w.call(None, "GET", "/communities", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(code(&body), "UNAUTHORIZED");
    assert_eq!(body["error"]["code"], "UNAUTHORIZED");
    let stranger = w.user();
    w.tokens.remove(&stranger.token);
    let (status, _) = w.get(&stranger, "/communities").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn creating_a_community_makes_the_defaults() {
    let w = world!();
    let alice = w.user();
    let view = w.community(&alice, "Rust Friends").await;
    assert_eq!(view["community"]["name"], "Rust Friends");
    assert_eq!(view["community"]["owner"], alice.fid);
    assert_eq!(view["community"]["member_count"], 1);
    assert_eq!(view["community"]["host"], "example.org");
    let id = view["community"]["id"].as_str().unwrap();
    let everyone = view["roles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == id)
        .unwrap();
    assert_eq!(everyone["name"], "@everyone");
    // The chat defaults plus CONNECT | SPEAK | VIDEO of harmony-voice (chat §2.5.1).
    assert_eq!(everyone["permissions"], "203179071");
    assert_eq!(everyone["position"], 0);
    let types: Vec<_> = view["channels"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["type"].as_str().unwrap())
        .collect();
    assert!(types.contains(&"category") && types.contains(&"text"));
    let general = view["channels"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "general")
        .unwrap();
    assert_eq!(
        general["group_id"],
        json!(null),
        "no MLS group until a device registers one"
    );
    assert!(
        w.group_lease(&alice).is_some(),
        "the creator's device is asked to create the group"
    );
    assert_eq!(w.events.for_actor(&alice.fid, "community.create").len(), 1);

    let (status, list) = w.get(&alice, "/communities").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["items"][0]["id"], id);
}

#[tokio::test]
async fn community_validation_and_visibility() {
    let w = world!();
    let alice = w.user();
    let (status, body) = w
        .post(&alice, "/communities", json!({ "name": "  " }))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(code(&body), "VALIDATION_FAILED");
    assert_eq!(body["details"]["field"], "name");
    let (status, body) = w
        .post(&alice, "/communities", json!({ "name": "x".repeat(101) }))
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::BAD_REQUEST, "VALIDATION_FAILED")
    );
    let (status, _) = w
        .post(
            &alice,
            "/communities",
            json!({ "name": "x", "icon": "01JE7R3A1D2E3F4G5H6J7K8M9N" }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "unknown icon");

    let view = w.community(&alice, "Private").await;
    let id = view["community"]["id"].as_str().unwrap();
    let outsider = w.user();
    let (status, body) = w.get(&outsider, &format!("/communities/{id}")).await;
    assert_eq!((status, code(&body)), (StatusCode::NOT_FOUND, "NOT_FOUND"));
}

#[tokio::test]
async fn editing_needs_manage_community() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    w.join(&alice, id, &bob).await;
    let (status, body) = w
        .patch(
            &bob,
            &format!("/communities/{id}"),
            json!({ "name": "Mine" }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(code(&body), "MISSING_PERMISSION");
    assert_eq!(body["details"]["permission"], "MANAGE_COMMUNITY");
    let mods = w.role(&alice, id, "Mods", perms::MANAGE_COMMUNITY).await;
    w.give_role(&alice, id, &bob, &[&mods]).await;
    let (status, body) = w
        .patch(
            &bob,
            &format!("/communities/{id}"),
            json!({ "name": "Ours", "description": "Hello" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["name"], "Ours");
    assert_eq!(body["description"], "Hello");
    let (_, body) = w
        .patch(
            &bob,
            &format!("/communities/{id}"),
            json!({ "description": null }),
        )
        .await;
    assert_eq!(body["description"], json!(null));
    assert!(
        !w.events
            .for_actor(&alice.fid, "community.update")
            .is_empty()
    );
}

#[tokio::test]
async fn only_the_owner_deletes_and_transfers() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    w.join(&alice, id, &bob).await;
    let admin = w.role(&alice, id, "Admin", perms::ADMINISTRATOR).await;
    w.give_role(&alice, id, &bob, &[&admin]).await;
    let (status, body) = w.delete(&bob, &format!("/communities/{id}")).await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "MISSING_PERMISSION"),
        "administrators are not owners"
    );
    let (status, _) = w
        .post(
            &bob,
            &format!("/communities/{id}/owner"),
            json!({ "fid": bob.fid }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = w
        .post(
            &alice,
            &format!("/communities/{id}/owner"),
            json!({ "fid": carol.fid }),
        )
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::BAD_REQUEST, "VALIDATION_FAILED"),
        "new owner must be a member"
    );
    let (status, body) = w
        .post(
            &alice,
            &format!("/communities/{id}/owner"),
            json!({ "fid": bob.fid }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["owner"], bob.fid);
    let (status, _) = w.delete(&alice, &format!("/communities/{id}")).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "the old owner is a plain member now"
    );
    let (status, _) = w.delete(&bob, &format!("/communities/{id}")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = w.get(&bob, &format!("/communities/{id}")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(
        !w.events
            .for_actor(&alice.fid, "community.remove")
            .is_empty()
    );
}

#[tokio::test]
async fn role_hierarchy_is_enforced() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    w.join(&alice, id, &bob).await;
    w.join(&alice, id, &carol).await;
    // Roles are created at position 1 and push the others up, so "low" ends below "high".
    let high = w
        .role(
            &alice,
            id,
            "high",
            perms::MANAGE_ROLES | perms::MANAGE_CHANNELS | perms::KICK_MEMBERS,
        )
        .await;
    let low = w.role(&alice, id, "low", perms::SEND_MESSAGES).await;
    w.give_role(&alice, id, &bob, &[&high]).await;
    // Bob can manage the lower role...
    let (status, body) = w
        .patch(&bob, &format!("/roles/{low}"), json!({ "name": "lower" }))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // ...but not his own highest role, and cannot grant what he does not hold.
    let (status, body) = w
        .patch(&bob, &format!("/roles/{high}"), json!({ "name": "x" }))
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "ROLE_HIERARCHY")
    );
    let (status, body) = w
        .patch(
            &bob,
            &format!("/roles/{low}"),
            json!({ "permissions": perms::BAN_MEMBERS.to_string() }),
        )
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "ROLE_HIERARCHY")
    );
    let (status, body) = w
        .post(
            &bob,
            &format!("/communities/{id}/roles"),
            json!({ "name": "n", "permissions": perms::BAN_MEMBERS.to_string() }),
        )
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "ROLE_HIERARCHY")
    );
    // Bob cannot hand out his own role, nor kick the owner; carol cannot manage roles at all.
    let (status, body) = w
        .patch(
            &bob,
            &format!("/communities/{id}/members/{}", carol.fid),
            json!({ "roles": [high] }),
        )
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "ROLE_HIERARCHY")
    );
    let (status, body) = w
        .delete(&bob, &format!("/communities/{id}/members/{}", alice.fid))
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "ROLE_HIERARCHY")
    );
    let (status, body) = w
        .patch(&carol, &format!("/roles/{low}"), json!({ "name": "z" }))
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "MISSING_PERMISSION")
    );
    // @everyone: no rename, no delete; reserved bits are rejected.
    let (status, _) = w
        .patch(&alice, &format!("/roles/{id}"), json!({ "name": "all" }))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = w.delete(&alice, &format!("/roles/{id}")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = w
        .patch(
            &alice,
            &format!("/roles/{low}"),
            json!({ "permissions": (1u64 << 40).to_string() }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Positions: only unique positions >= 1, and not above the caller for non-owners.
    let (status, body) = w
        .put(
            &alice,
            &format!("/communities/{id}/roles/positions"),
            json!([{ "id": low, "position": 5 }, { "id": high, "position": 2 }]),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = w.delete(&alice, &format!("/roles/{low}")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(!w.events.for_actor(&carol.fid, "role.delete").is_empty());
}

#[tokio::test]
async fn channels_create_edit_delete_and_overwrites() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    w.join(&alice, id, &bob).await;
    let (status, body) = w
        .post(
            &bob,
            &format!("/communities/{id}/channels"),
            json!({ "type": "text", "name": "x" }),
        )
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "MISSING_PERMISSION")
    );
    assert_eq!(body["details"]["permission"], "MANAGE_CHANNELS");
    let (status, body) = w
        .post(
            &alice,
            &format!("/communities/{id}/channels"),
            json!({ "type": "voice", "name": "v" }),
        )
        .await;
    // A host with harmony-voice accepts voice channels (harmony-voice §2.1; S-1 covers one
    // without it).
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["type"], "voice");
    let (status, body) = w
        .post(
            &alice,
            &format!("/communities/{id}/channels"),
            json!({ "type": "text", "name": "Off  Topic" }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["name"], "off-topic");
    let cid = body["id"].as_str().unwrap().to_owned();
    let (status, cat) = w
        .post(
            &alice,
            &format!("/communities/{id}/channels"),
            json!({ "type": "category", "name": "Fun" }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let cat_id = cat["id"].as_str().unwrap();
    let (status, body) = w
        .post(
            &alice,
            &format!("/communities/{id}/channels"),
            json!({ "type": "category", "name": "Deep", "parent_id": cat_id }),
        )
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::BAD_REQUEST, "VALIDATION_FAILED"),
        "categories do not nest"
    );
    let (status, body) = w
        .patch(
            &alice,
            &format!("/channels/{cid}"),
            json!({ "parent_id": cat_id, "topic": "Memes" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["parent_id"], cat_id);

    // A VIEW_CHANNEL deny for @everyone hides the channel from bob and gives it a new scope.
    let hide = json!([{ "type": "role", "id": id, "allow": "0", "deny": "1" }]);
    let (status, body) = w
        .patch(
            &bob,
            &format!("/channels/{cid}"),
            json!({ "overwrites": hide }),
        )
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "MISSING_PERMISSION")
    );
    let (status, body) = w
        .patch(
            &alice,
            &format!("/channels/{cid}"),
            json!({ "overwrites": hide, "inherit_overwrites": false }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, bobs_view) = w.get(&bob, &format!("/communities/{id}")).await;
    assert!(
        bobs_view["channels"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["id"] != cid),
        "hidden from bob"
    );
    let (status, body) = w.get(&bob, &format!("/channels/{cid}/messages")).await;
    assert_eq!((status, code(&body)), (StatusCode::NOT_FOUND, "NOT_FOUND"));
    assert!(!w.events.for_actor(&bob.fid, "channel.delete").is_empty());
    let (status, body) = w
        .patch(
            &alice,
            &format!("/channels/{cid}"),
            json!({ "overwrites": [{ "type": "role", "id": id, "allow": "1", "deny": "1" }] }),
        )
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::BAD_REQUEST, "VALIDATION_FAILED"),
        "allow and deny overlap"
    );
    // Unhide again, then delete the category: its children move to the top level.
    let (status, _) = w
        .patch(
            &alice,
            &format!("/channels/{cid}"),
            json!({ "overwrites": [] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = w.delete(&alice, &format!("/channels/{cat_id}")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, view) = w.get(&alice, &format!("/communities/{id}")).await;
    let moved = view["channels"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == cid)
        .unwrap();
    assert_eq!(moved["parent_id"], json!(null));
    // Reorder.
    let (status, body) = w
        .put(
            &alice,
            &format!("/communities/{id}/channels/positions"),
            json!([{ "id": cid, "position": 9 }]),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == cid)
            .unwrap()["position"],
        9
    );
}

#[tokio::test]
async fn deleting_a_private_category_keeps_its_children_private() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    w.join(&alice, id, &bob).await;
    let (_, cat) = w
        .post(
            &alice,
            &format!("/communities/{id}/channels"),
            json!({ "type": "category", "name": "Staff" }),
        )
        .await;
    let cat_id = cat["id"].as_str().unwrap();
    let (status, child) = w
        .post(
            &alice,
            &format!("/communities/{id}/channels"),
            json!({ "type": "text", "name": "staff-chat", "parent_id": cat_id }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{child}");
    let cid = child["id"].as_str().unwrap().to_owned();
    // A child that does not inherit keeps its own (empty) list.
    let (_, own) = w
        .post(
            &alice,
            &format!("/communities/{id}/channels"),
            json!({ "type": "text", "name": "open", "parent_id": cat_id }),
        )
        .await;
    let own_id = own["id"].as_str().unwrap().to_owned();
    let (status, body) = w
        .patch(
            &alice,
            &format!("/channels/{own_id}"),
            json!({ "inherit_overwrites": false }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let hide = json!([{ "type": "role", "id": id, "allow": "0", "deny": "1" }]);
    let (status, body) = w
        .patch(
            &alice,
            &format!("/channels/{cat_id}"),
            json!({ "overwrites": hide }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = w.get(&bob, &format!("/channels/{cid}/messages")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "hidden by the category");
    let creates = w.events.for_actor(&bob.fid, "channel.create").len();
    let deletes = w.events.for_actor(&bob.fid, "channel.delete").len();

    let (status, _) = w.delete(&alice, &format!("/channels/{cat_id}")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = w.get(&bob, &format!("/channels/{cid}/messages")).await;
    assert_eq!((status, code(&body)), (StatusCode::NOT_FOUND, "NOT_FOUND"));
    assert_eq!(
        w.events.for_actor(&bob.fid, "channel.create").len(),
        creates,
        "no channel.create for the private child"
    );
    assert_eq!(
        w.events.for_actor(&bob.fid, "channel.delete").len(),
        deletes,
        "bob never saw the category, so he gets no delete"
    );
    let (_, alice_view) = w.get(&alice, &format!("/communities/{id}")).await;
    let found = |cid: &str| {
        alice_view["channels"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == cid)
            .cloned()
            .unwrap()
    };
    assert_eq!(found(&cid)["parent_id"], json!(null));
    assert_eq!(found(&cid)["inherit_overwrites"], json!(false));
    assert_eq!(found(&cid)["overwrites"].as_array().unwrap().len(), 1);
    assert_eq!(found(&own_id)["overwrites"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn concurrent_edits_of_a_channel_and_of_a_role_both_hold() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    w.join(&alice, id, &bob).await;
    w.join(&alice, id, &carol).await;
    let (_, ch) = w
        .post(
            &alice,
            &format!("/communities/{id}/channels"),
            json!({ "type": "text", "name": "plans" }),
        )
        .await;
    let cid = ch["id"].as_str().unwrap().to_owned();
    let (_, role) = w
        .post(
            &alice,
            &format!("/communities/{id}/roles"),
            json!({ "name": "crew", "permissions": "0" }),
        )
        .await;
    let rid = role["id"].as_str().unwrap().to_owned();
    let hide = json!([{ "type": "role", "id": id, "allow": "0", "deny": "1" }]);
    for round in 0..12 {
        // Alternate: hide the channel while the topic changes, then show it again.
        let overwrites = if round % 2 == 0 {
            hide.clone()
        } else {
            json!([])
        };
        let topic = format!("topic {round}");
        let path = format!("/channels/{cid}");
        let (a, b) = tokio::join!(
            w.patch(
                &alice,
                &path,
                json!({ "overwrites": overwrites, "inherit_overwrites": false }),
            ),
            w.patch(&alice, &path, json!({ "topic": topic })),
        );
        assert_eq!((a.0, b.0), (StatusCode::OK, StatusCode::OK), "{a:?} {b:?}");
        let (_, view) = w.get(&alice, &format!("/communities/{id}")).await;
        let found = view["channels"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == cid)
            .unwrap()
            .clone();
        assert_eq!(found["topic"], json!(topic), "round {round}");
        assert_eq!(
            found["overwrites"].as_array().unwrap().len(),
            usize::from(round % 2 == 0),
            "round {round}: the overwrites were undone"
        );
        let bits = if round % 2 == 0 { "1" } else { "0" };
        let path = format!("/roles/{rid}");
        let (a, b) = tokio::join!(
            w.patch(&alice, &path, json!({ "permissions": bits })),
            w.patch(&alice, &path, json!({ "color": round })),
        );
        assert_eq!((a.0, b.0), (StatusCode::OK, StatusCode::OK), "{a:?} {b:?}");
        let (_, view) = w.get(&alice, &format!("/communities/{id}")).await;
        let found = view["roles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == rid)
            .unwrap()
            .clone();
        assert_eq!(found["color"], json!(round), "round {round}");
        assert_eq!(
            found["permissions"],
            json!(bits),
            "round {round}: permissions undone"
        );
    }
}

#[tokio::test]
async fn members_nicknames_kick_ban_and_leave() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    w.join(&alice, id, &bob).await;
    w.join(&alice, id, &carol).await;
    let (status, body) = w
        .patch(
            &bob,
            &format!("/communities/{id}/members/{}", bob.fid),
            json!({ "nick": "Bobby" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["nick"], "Bobby");
    let (status, body) = w
        .patch(
            &bob,
            &format!("/communities/{id}/members/{}", carol.fid),
            json!({ "nick": "Hax" }),
        )
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "MISSING_PERMISSION")
    );
    assert_eq!(body["details"]["permission"], "MANAGE_NICKNAMES");
    let (status, _) = w
        .patch(
            &alice,
            &format!("/communities/{id}/members/{}", bob.fid),
            json!({ "nick": "x".repeat(33) }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = w
        .get(&carol, &format!("/communities/{id}/members?limit=2"))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["items"].as_array().unwrap().len(), 2);
    assert!(body["next"].is_string());

    let (status, body) = w
        .delete(&bob, &format!("/communities/{id}/members/{}", carol.fid))
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "MISSING_PERMISSION")
    );
    let (status, _) = w
        .delete(&alice, &format!("/communities/{id}/members/{}", carol.fid))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        !w.events
            .for_actor(&carol.fid, "community.remove")
            .is_empty()
    );
    assert!(!w.events.for_actor(&bob.fid, "member.remove").is_empty());
    let (status, _) = w.get(&carol, &format!("/communities/{id}")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Ban: bob cannot ban, alice can; a banned actor cannot accept an invite.
    let (status, _) = w
        .put(
            &bob,
            &format!("/communities/{id}/bans/{}", carol.fid),
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, ban) = w
        .put(
            &alice,
            &format!("/communities/{id}/bans/{}", bob.fid),
            json!({ "reason": "spam" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{ban}");
    let (status, bans) = w.get(&alice, &format!("/communities/{id}/bans")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bans["items"][0]["fid"], bob.fid);
    let (_, invite) = w
        .post(&alice, &format!("/communities/{id}/invites"), json!({}))
        .await;
    let code_ = invite["code"].as_str().unwrap();
    let (status, body) = w
        .post(&bob, &format!("/invites/{code_}/accept"), json!({}))
        .await;
    assert_eq!((status, code(&body)), (StatusCode::FORBIDDEN, "BANNED"));
    let (status, _) = w
        .delete(&alice, &format!("/communities/{id}/bans/{}", bob.fid))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = w
        .post(&bob, &format!("/invites/{code_}/accept"), json!({}))
        .await;
    assert_eq!(status, StatusCode::OK);
    // Leaving: the owner cannot, members can.
    let (status, _) = w
        .delete(&alice, &format!("/communities/{id}/members/@me"))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = w
        .delete(&bob, &format!("/communities/{id}/members/@me"))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn invites_preview_accept_expire_and_revoke() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    let general = World::general(&view);
    let (status, invite) = w
        .post(
            &alice,
            &format!("/communities/{id}/invites"),
            json!({ "channel_id": general, "max_uses": 1 }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{invite}");
    let code_ = invite["code"].as_str().unwrap().to_owned();
    assert_eq!(code_.len(), 8);
    assert!(invite["expires_at"].is_number(), "default expiry is 7 days");
    // Preview needs no authentication.
    let (status, preview) = w
        .call(None, "GET", &format!("/invites/{code_}"), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["community"]["name"], "Club");
    assert_eq!(preview["inviter"]["fid"], alice.fid);
    let (status, body) = w
        .post(&bob, &format!("/invites/{code_}/accept"), json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["channel_id"], general);
    assert_eq!(body["community"]["member_count"], 2);
    // Idempotent for members; used up for everyone else.
    let (status, _) = w
        .post(&bob, &format!("/invites/{code_}/accept"), json!({}))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = w
        .post(&carol, &format!("/invites/{code_}/accept"), json!({}))
        .await;
    assert_eq!((status, code(&body)), (StatusCode::GONE, "INVITE_INVALID"));
    // Expired by the clock.
    let (_, other) = w
        .post(
            &alice,
            &format!("/communities/{id}/invites"),
            json!({ "expires_in_seconds": 60 }),
        )
        .await;
    let c2 = other["code"].as_str().unwrap();
    sqlx::query("UPDATE chat_invites SET expires_at = 1 WHERE code = $1")
        .bind(c2)
        .execute(&w.pool)
        .await
        .unwrap();
    let (status, body) = w.call(None, "GET", &format!("/invites/{c2}"), None).await;
    assert_eq!((status, code(&body)), (StatusCode::GONE, "INVITE_INVALID"));
    // Listing and revoking: bob may not list; the inviter may revoke.
    let (status, _) = w.get(&bob, &format!("/communities/{id}/invites")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, list) = w.get(&alice, &format!("/communities/{id}/invites")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(list["items"].as_array().unwrap().len() >= 2);
    let (_, third) = w
        .post(
            &alice,
            &format!("/communities/{id}/invites"),
            json!({ "expires_in_seconds": null }),
        )
        .await;
    assert_eq!(third["expires_at"], json!(null));
    let c3 = third["code"].as_str().unwrap();
    let (status, _) = w.delete(&bob, &format!("/invites/{c3}")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = w.delete(&alice, &format!("/invites/{c3}")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = w
        .post(&carol, &format!("/invites/{c3}/accept"), json!({}))
        .await;
    assert_eq!((status, code(&body)), (StatusCode::GONE, "INVITE_INVALID"));
    // Members limit.
    let tiny = world!(|c| c.max_members = 1);
    let (a, b) = (tiny.user(), tiny.user());
    let v = tiny.community(&a, "Tiny").await;
    let (_, inv) = tiny
        .post(
            &a,
            &format!(
                "/communities/{}/invites",
                v["community"]["id"].as_str().unwrap()
            ),
            json!({}),
        )
        .await;
    let (status, body) = tiny
        .post(
            &b,
            &format!("/invites/{}/accept", inv["code"].as_str().unwrap()),
            json!({}),
        )
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::BAD_REQUEST, "LIMIT_REACHED")
    );
}

#[tokio::test]
async fn foreign_actors_can_join_and_creation_can_be_restricted() {
    let w = world!(|c| c.local_communities_only = true);
    let (alice, remote) = (w.user(), w.user_on("other.example"));
    let (status, body) = w
        .post(&remote, "/communities", json!({ "name": "nope" }))
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "COMMUNITY_CREATION_RESTRICTED")
    );
    let view = w.community(&alice, "Open").await;
    let id = view["community"]["id"].as_str().unwrap();
    w.join(&alice, id, &remote).await;
    let (status, body) = w.get(&remote, &format!("/communities/{id}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Own-class routes refuse foreign actors.
    let (status, _) = w
        .patch(&remote, "/me/profile", json!({ "display_name": "R" }))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn federation_policy_is_stored_and_returned() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    assert_eq!(
        view["community"]["federation_policy"],
        json!({ "mode": "open", "domains": [] })
    );
    let id = view["community"]["id"].as_str().unwrap();
    w.join(&alice, id, &bob).await;
    let policy = json!({ "mode": "allowlist", "domains": ["Friends.Example"] });
    let (status, _) = w
        .patch(
            &bob,
            &format!("/communities/{id}"),
            json!({ "federation_policy": policy }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = w
        .patch(
            &alice,
            &format!("/communities/{id}"),
            json!({ "federation_policy": policy }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["federation_policy"],
        json!({ "mode": "allowlist", "domains": ["friends.example"] })
    );
    let (status, _) = w
        .patch(
            &alice,
            &format!("/communities/{id}"),
            json!({ "federation_policy": { "mode": "x" } }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, shown) = w.get(&bob, &format!("/communities/{id}")).await;
    assert_eq!(shown["community"]["federation_policy"]["mode"], "allowlist");
}

#[tokio::test]
async fn joining_announces_a_system_entry_and_invites_advertise_signup() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    let general = World::general(&view);
    let (_, invite) = w
        .post(&alice, &format!("/communities/{id}/invites"), json!({}))
        .await;
    let code_ = invite["code"].as_str().unwrap();
    let (_, preview) = w
        .call(None, "GET", &format!("/invites/{code_}"), None)
        .await;
    assert_eq!(preview["signup_available"], true);
    w.post(&bob, &format!("/invites/{code_}/accept"), json!({}))
        .await;
    let joined = w.events.for_actor(&alice.fid, "system.joined");
    assert!(
        joined
            .iter()
            .any(|e| e.data["channel_id"] == general && e.data["fid"] == bob.fid)
    );
    let off = world!(|c| c.allow_invite_signups = false);
    let a = off.user();
    let v = off.community(&a, "Closed").await;
    let (_, inv) = off
        .post(
            &a,
            &format!(
                "/communities/{}/invites",
                v["community"]["id"].as_str().unwrap()
            ),
            json!({}),
        )
        .await;
    let (_, p) = off
        .call(
            None,
            "GET",
            &format!("/invites/{}", inv["code"].as_str().unwrap()),
            None,
        )
        .await;
    assert_eq!(p["signup_available"], false);
}

// ---- who may create communities (chat spec §3.1) ----

use harmony_server::config::{ForeignCreation, LocalCreation};

#[tokio::test]
async fn community_creation_can_be_limited_to_server_admins() {
    let w = world!(|c| c.creation.local = LocalCreation::Admins);
    let (boss, plain) = (w.user(), w.user());
    w.admins.insert(&boss.fid);
    let (status, body) = w
        .post(&plain, "/communities", json!({ "name": "nope" }))
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "COMMUNITY_CREATION_RESTRICTED"),
        "{body}"
    );
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("administrator")
    );
    let view = w.community(&boss, "Admin's").await;
    let id = view["community"]["id"].as_str().unwrap();
    // Joining and reading stay open; existing communities are untouched.
    w.join(&boss, id, &plain).await;
    let (status, _) = w.get(&plain, &format!("/communities/{id}")).await;
    assert_eq!(status, StatusCode::OK);
    for (who, can) in [(&boss, true), (&plain, false)] {
        w.events.clear();
        w.handle.subscribe(&who.fid, &who.session).await.unwrap();
        let ready = &w.events.for_actor(&who.fid, "ready")[0].data;
        assert_eq!(ready["server"]["community_creation"]["local"], "admins");
        assert_eq!(ready["server"]["can_create_community"], can, "{}", who.fid);
    }
}

#[tokio::test]
async fn foreign_creation_follows_nobody_allowlist_everyone() {
    let w = world!();
    let b = w.user_on("b.example");
    // Default: nobody from other servers.
    let (status, body) = w.post(&b, "/communities", json!({ "name": "x" })).await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "COMMUNITY_CREATION_RESTRICTED"),
        "{body}"
    );
    let w = world!(|c| {
        c.creation.foreign = ForeignCreation::Allowlist;
        c.creation.foreign_allow = vec!["b.example".into()];
    });
    let (b, c) = (w.user_on("b.example"), w.user_on("c.example"));
    let (status, body) = w
        .post(&b, "/communities", json!({ "name": "From B" }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["community"]["owner"], b.fid);
    let (status, body) = w
        .post(&c, "/communities", json!({ "name": "From C" }))
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "COMMUNITY_CREATION_RESTRICTED")
    );
    let w = world!(|c| c.creation.foreign = ForeignCreation::Everyone);
    let c = w.user_on("c.example");
    let (status, _) = w
        .post(&c, "/communities", json!({ "name": "From C" }))
        .await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn the_policy_is_public_and_changes_at_runtime() {
    let w = world!(|c| c.creation.foreign = ForeignCreation::Nobody);
    let (status, body) = w.call(None, "GET", "/server", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["community_creation"]["local"], "everyone");
    assert_eq!(body["community_creation"]["foreign"], "nobody");
    assert_eq!(body["community_creation"]["foreign_allow"], json!([]));
}

#[tokio::test]
async fn everyone_may_create_communities_by_default() {
    let w = world!();
    let alice = w.user();
    w.community(&alice, "Open").await;
    w.events.clear();
    w.handle
        .subscribe(&alice.fid, &alice.session)
        .await
        .unwrap();
    let ready = &w.events.for_actor(&alice.fid, "ready")[0].data;
    assert_eq!(ready["server"]["community_creation"]["foreign"], "nobody");
    assert_eq!(ready["server"]["can_create_community"], true);
}

/// A community with a category and one channel in it.
async fn staff(w: &World) -> (User, String, String, String) {
    let alice = w.user();
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    let path = format!("/communities/{id}/channels");
    let (_, cat) = w
        .post(
            &alice,
            &path,
            json!({ "type": "category", "name": "Staff" }),
        )
        .await;
    let cat = cat["id"].as_str().unwrap().to_owned();
    let (status, child) = w
        .post(
            &alice,
            &path,
            json!({ "type": "text", "name": "plans", "parent_id": cat }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{child}");
    let child = child["id"].as_str().unwrap().to_owned();
    (alice, id, cat, child)
}

const PAUSE: std::time::Duration = std::time::Duration::from_millis(500);

/// A channel that inherits from a category that is not there is not public.
#[tokio::test]
async fn a_channel_with_a_missing_category_is_hidden() {
    let w = world!();
    let (alice, id, cat, child) = staff(&w).await;
    let bob = w.user();
    w.join(&alice, &id, &bob).await;
    let path = format!("/channels/{child}/messages");
    assert_eq!(w.get(&bob, &path).await.0, StatusCode::OK);
    sqlx::query("DELETE FROM chat_channels WHERE id = $1")
        .bind(&cat)
        .execute(&w.pool)
        .await
        .unwrap();
    assert_eq!(w.get(&bob, &path).await.0, StatusCode::NOT_FOUND);
    assert_eq!(w.get(&alice, &path).await.0, StatusCode::OK, "the owner");
    let (_, view) = w.get(&bob, &format!("/communities/{id}")).await;
    assert!(
        view["channels"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["id"] != child.as_str()),
        "{view}"
    );
}

/// R10: a reordering writes only what it names, so a move made meanwhile stands.
#[tokio::test]
async fn reordering_channels_does_not_undo_a_move() {
    let w = world!();
    let (alice, id, cat, child) = staff(&w).await;
    // A move out of the category that is not committed yet.
    let mut tx = w.pool.begin().await.unwrap();
    sqlx::query("UPDATE chat_channels SET parent_id = NULL WHERE id = $1")
        .bind(&child)
        .execute(&mut *tx)
        .await
        .unwrap();
    let path = format!("/communities/{id}/channels/positions");
    let (res, ()) = tokio::join!(
        w.put(&alice, &path, json!([{ "id": child, "position": 7 }])),
        async {
            tokio::time::sleep(PAUSE).await;
            tx.commit().await.unwrap();
        }
    );
    assert_eq!(res.0, StatusCode::OK, "{}", res.1);
    let parent: Option<String> =
        sqlx::query_scalar("SELECT parent_id FROM chat_channels WHERE id = $1")
            .bind(&child)
            .fetch_one(&w.pool)
            .await
            .unwrap();
    assert_eq!(parent, None, "moved out of {cat}, and it stays out");
}

/// R11: deleting a category that is being made private keeps its channels private.
#[tokio::test]
async fn deleting_a_category_waits_for_its_new_overwrites() {
    let w = world!();
    let (alice, id, cat, child) = staff(&w).await;
    let mut tx = w.pool.begin().await.unwrap();
    sqlx::query("UPDATE chat_channels SET overwrites = $2::jsonb WHERE id = $1")
        .bind(&cat)
        .bind(json!([{ "type": "role", "id": id, "allow": "0", "deny": "1" }]).to_string())
        .execute(&mut *tx)
        .await
        .unwrap();
    let path = format!("/channels/{cat}");
    let (res, ()) = tokio::join!(w.delete(&alice, &path), async {
        tokio::time::sleep(PAUSE).await;
        tx.commit().await.unwrap();
    });
    assert_eq!(res.0, StatusCode::NO_CONTENT, "{}", res.1);
    let own: String =
        sqlx::query_scalar("SELECT overwrites::text FROM chat_channels WHERE id = $1")
            .bind(&child)
            .fetch_one(&w.pool)
            .await
            .unwrap();
    assert!(own.contains("deny"), "{own}");
}

/// R11: a channel cannot slip into a category while it is deleted.
#[tokio::test]
async fn no_channel_is_left_in_a_deleted_category() {
    let w = world!();
    let (alice, id, cat, child) = staff(&w).await;
    // Holds the deletion up after it began.
    let mut tx = w.pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM chat_channels WHERE id = $1 FOR UPDATE")
        .bind(&child)
        .execute(&mut *tx)
        .await
        .unwrap();
    let cat_path = format!("/channels/{cat}");
    let path = format!("/communities/{id}/channels");
    let (deleted, created, ()) = tokio::join!(
        w.delete(&alice, &cat_path),
        async {
            tokio::time::sleep(PAUSE).await;
            let body = json!({ "type": "text", "name": "late", "parent_id": cat });
            w.post(&alice, &path, body).await
        },
        async {
            tokio::time::sleep(PAUSE * 3).await;
            tx.commit().await.unwrap();
        }
    );
    assert_eq!(deleted.0, StatusCode::NO_CONTENT, "{}", deleted.1);
    assert_eq!(
        (created.0, code(&created.1)),
        (StatusCode::BAD_REQUEST, "VALIDATION_FAILED")
    );
    let orphans: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat_channels WHERE parent_id = $1")
            .bind(&cat)
            .fetch_one(&w.pool)
            .await
            .unwrap();
    assert_eq!(orphans, 0);
}

#[tokio::test]
async fn a_ban_that_comes_while_a_join_is_under_way_holds() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    let (_, invite) = w
        .post(&alice, &format!("/communities/{id}/invites"), json!({}))
        .await;
    let code_ = invite["code"].as_str().unwrap().to_owned();
    // Holds the community as `ban` does while the join is under way.
    let mut tx = w.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM chat_communities WHERE id = $1 FOR UPDATE")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .unwrap();
    let path = format!("/invites/{code_}/accept");
    let join = w.post(&bob, &path, json!({}));
    let ban = async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        sqlx::query(
            "INSERT INTO chat_bans (community_id, fid, banned_by, created_at) \
             VALUES ($1, $2, $3, 0)",
        )
        .bind(&id)
        .bind(&bob.fid)
        .bind(&alice.fid)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
    };
    let ((status, body), ()) = tokio::join!(join, ban);
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

#[tokio::test]
async fn more_joins_at_once_than_the_pool_has_connections_all_succeed() {
    let w = world!();
    let alice = w.user();
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    let (_, invite) = w
        .post(&alice, &format!("/communities/{id}/invites"), json!({}))
        .await;
    let path = format!("/invites/{}/accept", invite["code"].as_str().unwrap());
    // The test pool has five connections.
    let users: Vec<User> = (0..20).map(|_| w.user()).collect();
    let mut joins: Vec<_> = users
        .iter()
        .map(|u| Some(Box::pin(w.post(u, &path, json!({})))))
        .collect();
    let mut answers = Vec::new();
    std::future::poll_fn(|cx| {
        for join in &mut joins {
            if let Some(future) = join
                && let std::task::Poll::Ready(answer) =
                    std::future::Future::poll(future.as_mut(), cx)
            {
                answers.push(answer);
                *join = None;
            }
        }
        if answers.len() == users.len() {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
    for (status, body) in answers {
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

#[tokio::test]
async fn a_ban_that_starts_while_a_join_is_under_way_removes_the_member() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    // Holds the community as a join does, and lets the member in only after the ban started.
    let mut tx = w.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM chat_communities WHERE id = $1 FOR NO KEY UPDATE")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .unwrap();
    let path = format!("/communities/{id}/bans/{}", bob.fid);
    let ban = w.put(&alice, &path, json!({}));
    let join = async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        sqlx::query("INSERT INTO chat_members (community_id, fid, joined_at) VALUES ($1, $2, 0)")
            .bind(&id)
            .bind(&bob.fid)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    };
    let ((status, body), ()) = tokio::join!(ban, join);
    assert!(status.is_success(), "{body}");
    let members: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat_members WHERE community_id = $1 AND fid = $2",
    )
    .bind(&id)
    .bind(&bob.fid)
    .fetch_one(&w.pool)
    .await
    .unwrap();
    assert_eq!(members, 0, "banned and a member");
}
