// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::doc_markdown,
    clippy::assert_is_empty
)]

mod chat_support;
mod open_request;

use axum::http::StatusCode;
use chat_support::{BASE, User, World, code};
use harmony_server::chat::{b64u, envelope::MentionHints, perms};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt as _;

/// A community with a registered group, `alice` as the only device in it, and general's id.
async fn setup(w: &World, alice: &User) -> (String, String, String) {
    let view = w.community(alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    let general = World::general(&view);
    let group = w.make_group(alice).await;
    (id, general, group)
}

#[tokio::test]
async fn sending_checks_group_epoch_roster_and_signature() {
    let w = world!();
    let alice = w.user();
    let view = w.community(&alice, "Club").await;
    let general = World::general(&view);
    // No group yet.
    let env = w.envelope(&alice, &general, "g", 0);
    let (status, body) = w.send_envelope(&alice, &general, &env).await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::CONFLICT, "GROUP_PENDING")
    );
    let group = w.make_group(&alice).await;
    let (_, channel_view) = w
        .get(
            &alice,
            &format!("/communities/{}", view["community"]["id"].as_str().unwrap()),
        )
        .await;
    let channel = channel_view["channels"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == general)
        .unwrap();
    assert_eq!(
        channel["group_id"], group,
        "the channel points at the registered group"
    );

    let (status, body) = w
        .send_envelope(&alice, &general, &w.envelope(&alice, &general, "other", 0))
        .await;
    assert_eq!((status, code(&body)), (StatusCode::CONFLICT, "STALE_EPOCH"));
    assert_eq!(body["details"]["group_id"], group);
    let (status, body) = w
        .send_envelope(&alice, &general, &w.envelope(&alice, &general, &group, 5))
        .await;
    assert_eq!((status, code(&body)), (StatusCode::CONFLICT, "STALE_EPOCH"));
    assert_eq!(body["details"]["current_epoch"], 0);
    // A second device of alice is not in the group yet.
    let phone = w.device_of(&alice);
    let (status, body) = w
        .send_envelope(&phone, &general, &w.envelope(&phone, &general, &group, 0))
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::CONFLICT, "NOT_ENTITLED")
    );
    // Tampered signature, and unknown certificate.
    let mut bad = w.envelope(&alice, &general, &group, 0);
    bad.ciphertext = b64u(&[9u8; 300]);
    let (status, body) = w.send_envelope(&alice, &general, &bad).await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::BAD_REQUEST, "SIGNATURE_INVALID")
    );
    // Hybrid signature (Ed25519 + ML-DSA): a valid half is not enough.
    for flipped in [3_usize, 200] {
        let mut half = w.envelope(&alice, &general, &group, 0);
        let mut sig = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            &half.signature,
        )
        .unwrap();
        sig[flipped] ^= 1;
        half.signature = b64u(&sig);
        let (status, body) = w.send_envelope(&alice, &general, &half).await;
        assert_eq!(
            (status, code(&body)),
            (StatusCode::BAD_REQUEST, "SIGNATURE_INVALID"),
            "byte {flipped}"
        );
    }
    let mut wrong_cert = w.envelope(&alice, &general, &group, 0);
    wrong_cert.cert_serial = "99".into();
    w.sign(&alice, &general, &mut wrong_cert);
    let (status, body) = w.send_envelope(&alice, &general, &wrong_cert).await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::BAD_REQUEST, "SIGNATURE_INVALID")
    );
    // Clock skew and impersonation.
    let mut old = w.envelope(&alice, &general, &group, 0);
    old.client_ts -= 10 * 60 * 1000;
    w.sign(&alice, &general, &mut old);
    let (status, body) = w.send_envelope(&alice, &general, &old).await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::BAD_REQUEST, "VALIDATION_FAILED")
    );
    let bob = w.user();
    let (status, body) = w
        .send_envelope(&alice, &general, &w.envelope(&bob, &general, &group, 0))
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::BAD_REQUEST, "SIGNATURE_INVALID")
    );
    // Good.
    let good = w.envelope(&alice, &general, &group, 0);
    let (status, body) = w.send_envelope(&alice, &general, &good).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["author"], alice.fid);
    assert_eq!(body["epoch"], 0);
    // The same client_ref again is a retry.
    let (status, again) = w.send_envelope(&alice, &general, &good).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["id"], body["id"]);
    // An unverifiable certificate is retried by clients (422).
    w.certs.insert(
        &alice.fid,
        &alice.session,
        "55",
        harmony_server::chat::CertLookup::Unverifiable,
    );
    let mut shaky = w.envelope(&alice, &general, &group, 0);
    shaky.cert_serial = "55".into();
    w.sign(&alice, &general, &mut shaky);
    let (status, body) = w.send_envelope(&alice, &general, &shaky).await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::UNPROCESSABLE_ENTITY, "CERT_UNVERIFIABLE")
    );
}

#[tokio::test]
async fn send_permissions_and_outsiders() {
    let w = world!();
    let (alice, bob, eve) = (w.user(), w.user(), w.user());
    let (id, general, group) = setup(&w, &alice).await;
    w.join(&alice, &id, &bob).await;
    w.join_roster(&group, &bob, 0).await;
    // Eve is not a member: the channel does not exist for her.
    let (status, body) = w
        .send_envelope(&eve, &general, &w.envelope(&eve, &general, &group, 0))
        .await;
    assert_eq!((status, code(&body)), (StatusCode::NOT_FOUND, "NOT_FOUND"));
    let (status, _) = w.get(&eve, &format!("/channels/{general}/messages")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // A SEND_MESSAGES deny for @everyone stops bob but not alice (owner).
    let deny = json!([{ "type": "role", "id": id, "allow": "0", "deny": perms::SEND_MESSAGES.to_string() }]);
    w.patch(
        &alice,
        &format!("/channels/{general}"),
        json!({ "overwrites": deny, "inherit_overwrites": false }),
    )
    .await;
    let (status, body) = w
        .send_envelope(&bob, &general, &w.envelope(&bob, &general, &group, 0))
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "MISSING_PERMISSION")
    );
    assert_eq!(body["details"]["permission"], "SEND_MESSAGES");
    let (status, _) = w
        .post(&bob, &format!("/channels/{general}/typing"), json!({}))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = w
        .send_envelope(&alice, &general, &w.envelope(&alice, &general, &group, 0))
        .await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn listing_pagination_edit_delete_and_events() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let (id, general, group) = setup(&w, &alice).await;
    w.join(&alice, &id, &bob).await;
    w.join_roster(&group, &bob, 0).await;
    let mut ids = Vec::new();
    for i in 0..7 {
        let author = if i % 2 == 0 { &alice } else { &bob };
        // Stay below the burst limit of 5 per 5 seconds per author.
        let (status, body) = w
            .send_envelope(author, &general, &w.envelope(author, &general, &group, 0))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        ids.push(body["id"].as_str().unwrap().to_owned());
    }
    assert!(ids.windows(2).all(|p| p[0] < p[1]));
    assert_eq!(w.events.for_actor(&bob.fid, "message.create").len(), 7);
    let (_, latest) = w
        .get(&bob, &format!("/channels/{general}/messages?limit=3"))
        .await;
    let got: Vec<&str> = latest["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert_eq!(got, ids[4..].iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(latest["has_more_before"], true);
    assert_eq!(latest["has_more_after"], false);
    let (_, before) = w
        .get(
            &bob,
            &format!("/channels/{general}/messages?limit=3&before={}", ids[4]),
        )
        .await;
    assert_eq!(before["items"][0]["id"], ids[1]);
    let (_, after) = w
        .get(
            &bob,
            &format!("/channels/{general}/messages?limit=2&after={}", ids[1]),
        )
        .await;
    assert_eq!(after["items"][0]["id"], ids[2]);
    assert_eq!(after["has_more_after"], true);
    let (_, around) = w
        .get(
            &bob,
            &format!("/channels/{general}/messages?limit=4&around={}", ids[3]),
        )
        .await;
    let around_ids: Vec<&str> = around["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert!(around_ids.contains(&ids[3].as_str()));
    let (status, _) = w
        .get(
            &bob,
            &format!(
                "/channels/{general}/messages?before={}&after={}",
                ids[3], ids[1]
            ),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Edits: only the author, and the newest is served as latest_edit.
    let mut edit = w.envelope(&alice, &general, &group, 0);
    edit.kind = "edit".into();
    edit.target_id = Some(ids[0].clone());
    w.sign(&alice, &general, &mut edit);
    let path = format!("/channels/{general}/messages/{}/edits", ids[0]);
    let (status, body) = w
        .post(&bob, &path, serde_json::to_value(&edit).unwrap())
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "MISSING_PERMISSION")
    );
    let (status, body) = w
        .post(&alice, &path, serde_json::to_value(&edit).unwrap())
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (_, shown) = w
        .get(&bob, &format!("/channels/{general}/messages/{}", ids[0]))
        .await;
    assert_eq!(shown["latest_edit"]["id"], body["id"]);
    let (_, revisions) = w.get(&bob, &path).await;
    assert_eq!(revisions["items"].as_array().unwrap().len(), 1);
    assert!(!w.events.for_actor(&bob.fid, "message.update").is_empty());

    // Deletion: authors may, others need MANAGE_MESSAGES.
    let url = format!("/channels/{general}/messages/{}", ids[1]);
    let (status, _) = w.delete(&alice, &url).await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "owners have MANAGE_MESSAGES"
    );
    let (status, _) = w.get(&bob, &url).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!w.events.for_actor(&bob.fid, "message.delete").is_empty());
    let (status, _) = w
        .delete(&bob, &format!("/channels/{general}/messages/{}", ids[0]))
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "bob may not delete alice's message"
    );
    let (status, _) = w
        .delete(&bob, &format!("/channels/{general}/messages/{}", ids[3]))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "bob deletes his own");
}

#[tokio::test]
async fn rate_limit_and_reactions_and_history_floor() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let (id, general, group) = setup(&w, &alice).await;
    w.join(&alice, &id, &bob).await;
    w.join_roster(&group, &bob, 0).await;
    let mut first = String::new();
    for i in 0..5 {
        let (status, body) = w
            .send_envelope(&alice, &general, &w.envelope(&alice, &general, &group, 0))
            .await;
        assert_eq!(status, StatusCode::CREATED);
        if i == 0 {
            first = body["id"].as_str().unwrap().to_owned();
        }
    }
    let (status, body) = w
        .send_envelope(&alice, &general, &w.envelope(&alice, &general, &group, 0))
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::TOO_MANY_REQUESTS, "RATE_LIMITED")
    );

    // Reactions with opaque tags.
    let tag = b64u(&[1u8; 16]);
    let react = |u: &User, tag: &str| {
        let mut r = w.envelope(u, &general, &group, 0);
        r.kind = "reaction".into();
        r.target_id = Some(first.clone());
        r.reaction_tag = Some(tag.to_owned());
        w.sign(u, &general, &mut r);
        serde_json::to_value(r).unwrap()
    };
    let path = format!("/channels/{general}/messages/{first}/reactions");
    let (status, body) = w.put(&bob, &path, react(&bob, &tag)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, again) = w.put(&bob, &path, react(&bob, &tag)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["id"], body["id"]);
    let (status, _) = w.put(&alice, &path, react(&alice, &tag)).await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, shown) = w
        .get(&bob, &format!("/channels/{general}/messages/{first}"))
        .await;
    assert_eq!(shown["reactions"][0]["count"], 2);
    assert_eq!(shown["reactions"][0]["me"], true);
    assert_eq!(shown["reactions"][0]["sample"]["kind"], "reaction");
    let (_, who) = w.get(&bob, &format!("{path}/{tag}")).await;
    assert_eq!(who["items"].as_array().unwrap().len(), 2);
    let (status, _) = w.delete(&bob, &format!("{path}/{tag}/{}", alice.fid)).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "removing others' reactions needs MANAGE_MESSAGES"
    );
    let (status, _) = w.delete(&alice, &format!("{path}/{tag}/{}", bob.fid)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = w.delete(&alice, &format!("{path}/{tag}/@me")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = w.delete(&alice, &format!("{path}/{tag}/@me")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!w.events.for_actor(&bob.fid, "reaction.remove").is_empty());

    // Without ADD_REACTIONS only existing tags can be used; without READ_MESSAGE_HISTORY a late
    // joiner does not get older messages.
    sqlx::query("UPDATE chat_roles SET permissions = $2 WHERE id = $1")
        .bind(&id)
        .bind(
            i64::try_from(
                perms::DEFAULT_EVERYONE & !perms::READ_MESSAGE_HISTORY & !perms::ADD_REACTIONS,
            )
            .unwrap(),
        )
        .execute(&w.pool)
        .await
        .unwrap();
    w.join(&alice, &id, &carol).await;
    w.join_roster(&group, &carol, 0).await;
    let (_, list) = w
        .get(&carol, &format!("/channels/{general}/messages"))
        .await;
    assert!(
        list["items"].as_array().unwrap().is_empty(),
        "history before joining is hidden"
    );
    let (status, _) = w
        .get(&carol, &format!("/channels/{general}/messages/{first}"))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, epochs) = w
        .get(&carol, &format!("/channels/{general}/key-epochs"))
        .await;
    assert!(epochs["items"].as_array().unwrap().is_empty());
    let (_, epochs) = w
        .get(&bob, &format!("/channels/{general}/key-epochs"))
        .await;
    assert_eq!(epochs["items"][0]["epoch"], 0);
    assert!(epochs["items"][0]["count"].as_i64().unwrap() >= 5);
}

#[tokio::test]
async fn role_mentions_notify_members_of_mentionable_roles_only() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let (id, general, group) = setup(&w, &alice).await;
    w.join(&alice, &id, &bob).await;
    w.join(&alice, &id, &carol).await;
    w.join_roster(&group, &bob, 0).await;
    let crew = w.role(&alice, &id, "crew", perms::SEND_MESSAGES).await;
    let staff = w.role(&alice, &id, "staff", perms::SEND_MESSAGES).await;
    w.give_role(&alice, &id, &carol, &[&crew, &staff]).await;
    let (status, _) = w
        .patch(
            &alice,
            &format!("/roles/{crew}"),
            json!({ "mentionable": true }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let mention = |roles: Vec<String>| MentionHints {
        users: vec![],
        roles,
        everyone: false,
    };
    let count = |states: &Value| {
        states["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["channel_id"] == general)
            .unwrap()["mention_count"]
            .as_i64()
            .unwrap()
    };
    // Bob has no MENTION_EVERYONE: a role that is not mentionable notifies nobody.
    let mut m = w.envelope(&bob, &general, &group, 0);
    m.mention_hints = Some(mention(vec![staff.clone()]));
    w.sign(&bob, &general, &mut m);
    let (status, body) = w.send_envelope(&bob, &general, &m).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(w.events.for_actor(&carol.fid, "mention").is_empty());
    // A mentionable role notifies its members, but not people without the role.
    let mut m = w.envelope(&bob, &general, &group, 0);
    m.mention_hints = Some(mention(vec![crew.clone()]));
    w.sign(&bob, &general, &mut m);
    let (status, body) = w.send_envelope(&bob, &general, &m).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(w.events.for_actor(&carol.fid, "mention").len(), 1);
    assert!(w.events.for_actor(&alice.fid, "mention").is_empty());
    let (_, states) = w.get(&carol, "/me/read-states").await;
    assert_eq!(count(&states), 1);
    // The owner may mention any role.
    let mut m = w.envelope(&alice, &general, &group, 0);
    m.mention_hints = Some(mention(vec![staff.clone()]));
    w.sign(&alice, &general, &mut m);
    w.send_envelope(&alice, &general, &m).await;
    let (_, states) = w.get(&carol, "/me/read-states").await;
    assert_eq!(count(&states), 2);
}

#[tokio::test]
async fn mentions_are_counted_and_read_state_tracks_them() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let (id, general, group) = setup(&w, &alice).await;
    w.join(&alice, &id, &bob).await;
    w.join(&alice, &id, &carol).await;
    w.join_roster(&group, &bob, 0).await;
    let mut m = w.envelope(&bob, &general, &group, 0);
    m.mention_hints = Some(MentionHints {
        users: vec![carol.fid.clone()],
        roles: vec![],
        everyone: true,
    });
    w.sign(&bob, &general, &mut m);
    let (status, body) = w.send_envelope(&bob, &general, &m).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let mid = body["id"].as_str().unwrap().to_owned();
    // bob lacks MENTION_EVERYONE: only the explicit mention notifies.
    assert_eq!(w.events.for_actor(&carol.fid, "mention").len(), 1);
    assert!(w.events.for_actor(&alice.fid, "mention").is_empty());
    let (_, states) = w.get(&carol, "/me/read-states").await;
    let st = states["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["channel_id"] == general)
        .unwrap();
    assert_eq!(st["mention_count"], 1);
    let (_, states) = w.get(&alice, "/me/read-states").await;
    assert_eq!(
        states["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["channel_id"] == general)
            .unwrap()["mention_count"],
        0
    );
    let (status, st) = w
        .put(
            &carol,
            &format!("/channels/{general}/read"),
            json!({ "message_id": mid }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{st}");
    assert_eq!(st["mention_count"], 0);
    assert_eq!(st["last_read_id"], mid);
    // A moderator may mention everyone: that notifies all other viewers.
    let mut m2 = w.envelope(&alice, &general, &group, 0);
    m2.mention_hints = Some(MentionHints {
        users: vec![],
        roles: vec![],
        everyone: true,
    });
    w.sign(&alice, &general, &mut m2);
    w.send_envelope(&alice, &general, &m2).await;
    assert_eq!(w.events.for_actor(&bob.fid, "mention").len(), 1);
    // Typing: rate limited, delivered to focused sessions only.
    let (status, _) = w
        .post(&alice, &format!("/channels/{general}/typing"), json!({}))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = w
        .post(&alice, &format!("/channels/{general}/typing"), json!({}))
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::TOO_MANY_REQUESTS, "RATE_LIMITED")
    );
}

#[tokio::test]
async fn attachments_upload_download_and_limits() {
    let w = world!(|c| c.max_attachment_bytes = 1024);
    let (alice, bob, eve) = (w.user(), w.user(), w.user());
    let (id, general, group) = setup(&w, &alice).await;
    w.join(&alice, &id, &bob).await;
    w.join_roster(&group, &bob, 0).await;
    let blob: Vec<u8> = (0..200u8).collect();
    let hash = b64u(&Sha256::digest(&blob));
    let (status, body) = w
        .post(
            &alice,
            &format!("/channels/{general}/attachments"),
            json!({ "size": 5000, "sha256": hash }),
        )
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::PAYLOAD_TOO_LARGE, "PAYLOAD_TOO_LARGE")
    );
    let (status, slot) = w
        .post(
            &alice,
            &format!("/channels/{general}/attachments"),
            json!({ "size": 200, "sha256": hash }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{slot}");
    let aid = slot["id"].as_str().unwrap().to_owned();
    assert_eq!(slot["upload_path"], format!("/attachments/{aid}/content"));
    let url = format!("/attachments/{aid}/content");
    let (status, _, _) = w
        .raw(
            Some(&alice),
            "PUT",
            &url,
            Some("application/octet-stream"),
            vec![0; 10],
            &[],
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "wrong size");
    let mut tampered = blob.clone();
    tampered[0] ^= 1;
    let (status, _, _) = w
        .raw(
            Some(&alice),
            "PUT",
            &url,
            Some("application/octet-stream"),
            tampered,
            &[],
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "wrong hash");
    let (status, _, _) = w
        .raw(
            Some(&bob),
            "PUT",
            &url,
            Some("application/octet-stream"),
            blob.clone(),
            &[],
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "only the uploader uploads");
    let (status, _, _) = w
        .raw(
            Some(&alice),
            "PUT",
            &url,
            Some("application/octet-stream"),
            blob.clone(),
            &[],
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    // Unattached: only the uploader may read it.
    let (status, _, _) = w.raw(Some(&bob), "GET", &url, None, vec![], &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let mut env = w.envelope(&alice, &general, &group, 0);
    env.attachment_ids = vec![aid.clone()];
    w.sign(&alice, &general, &mut env);
    let (status, body) = w.send_envelope(&alice, &general, &env).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    // Already attached: a second message cannot reuse it.
    let mut again = w.envelope(&alice, &general, &group, 0);
    again.attachment_ids = vec![aid.clone()];
    w.sign(&alice, &general, &mut again);
    let (status, _) = w.send_envelope(&alice, &general, &again).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, headers, bytes) = w.raw(Some(&bob), "GET", &url, None, vec![], &[]).await;
    assert_eq!((status, bytes), (StatusCode::OK, blob.clone()));
    // The files users supply are on the origin of the web client.
    assert_eq!(headers["x-content-type-options"], "nosniff");
    let (status, headers, bytes) = w
        .raw(
            Some(&bob),
            "GET",
            &url,
            None,
            vec![],
            &[("range", "bytes=10-19")],
        )
        .await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(bytes, blob[10..20].to_vec());
    assert_eq!(headers["content-range"], "bytes 10-19/200");
    let (status, _, _) = w.raw(Some(&eve), "GET", &url, None, vec![], &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Deleting the message deletes the blob.
    let mid = body["id"].as_str().unwrap();
    w.delete(&alice, &format!("/channels/{general}/messages/{mid}"))
        .await;
    let (status, _, _) = w.raw(Some(&alice), "GET", &url, None, vec![], &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Without ATTACH_FILES no upload slot.
    sqlx::query("UPDATE chat_roles SET permissions = $2 WHERE id = $1")
        .bind(&id)
        .bind(i64::try_from(perms::DEFAULT_EVERYONE & !perms::ATTACH_FILES).unwrap())
        .execute(&w.pool)
        .await
        .unwrap();
    let (status, body) = w
        .post(
            &bob,
            &format!("/channels/{general}/attachments"),
            json!({ "size": 10, "sha256": hash }),
        )
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "MISSING_PERMISSION")
    );
    let _: Value = body;
}

#[tokio::test]
async fn large_attachments_pass_the_global_body_limit() {
    let w = world!(|c| c.max_attachment_bytes = 3 * 1024 * 1024);
    let alice = w.user();
    let (_, general, _) = setup(&w, &alice).await;
    let blob = vec![5u8; 2 * 1024 * 1024];
    let hash = b64u(&Sha256::digest(&blob));
    let (_, slot) = w
        .post(
            &alice,
            &format!("/channels/{general}/attachments"),
            json!({ "size": blob.len(), "sha256": hash }),
        )
        .await;
    let url = format!("/attachments/{}/content", slot["id"].as_str().unwrap());
    let (status, _, _) = w
        .raw(
            Some(&alice),
            "PUT",
            &url,
            Some("application/octet-stream"),
            blob,
            &[],
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "the default limit is 1 MiB");
}

#[tokio::test]
async fn a_raised_limit_takes_a_file_above_25_mib_and_gives_it_back() {
    let w = world!(|c| c.max_attachment_bytes = 50 * 1024 * 1024 + 64 * 1024);
    let alice = w.user();
    let (_, general, _) = setup(&w, &alice).await;
    let blob: Vec<u8> = (0..30 * 1024 * 1024_u32)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let url = slot(
        &w,
        &alice,
        &general,
        blob.len(),
        &b64u(&Sha256::digest(&blob)),
    )
    .await;
    let url = url.strip_prefix(BASE).unwrap();
    let octets = Some("application/octet-stream");
    let (status, _, _) = w
        .raw(Some(&alice), "PUT", url, octets, blob.clone(), &[])
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, got) = w.raw(Some(&alice), "GET", url, None, Vec::new(), &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(got == blob, "{} of {} bytes", got.len(), blob.len());
}

#[tokio::test]
async fn ready_says_the_attachment_limit() {
    let w = world!(|c| c.max_attachment_bytes = 12345);
    let alice = w.user();
    w.events.clear();
    w.handle
        .subscribe(&alice.fid, &alice.session)
        .await
        .unwrap();
    let ready = &w.events.for_actor(&alice.fid, "ready")[0].data;
    assert_eq!(ready["limits"]["attachment_bytes"], 12345);
}

/// An upload slot of `size` bytes: the request path of its content.
async fn slot(w: &World, user: &User, channel: &str, size: usize, hash: &str) -> String {
    let (status, body) = w
        .post(
            user,
            &format!("/channels/{channel}/attachments"),
            json!({ "size": size, "sha256": hash }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    format!(
        "{BASE}/attachments/{}/content",
        body["id"].as_str().unwrap()
    )
}

/// A body of which nothing ever arrives.
struct Stalled;

impl http_body::Body for Stalled {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Pending
    }
}

/// An upload to `url` that sends nothing: the status it is answered with in the end.
fn stalled_upload(w: &World, user: &User, url: &str) -> tokio::task::JoinHandle<StatusCode> {
    let request = axum::http::Request::put(url)
        .header("authorization", format!("Bearer {}", user.token))
        .header("content-type", "application/octet-stream")
        .body(axum::body::Body::new(Stalled))
        .unwrap();
    let app = w.app.clone();
    tokio::spawn(async move { app.oneshot(request).await.unwrap().status() })
}

/// Uploads `blob` to `url`: the status.
async fn put(w: &World, user: &User, url: &str, blob: &[u8]) -> StatusCode {
    let octets = Some("application/octet-stream");
    let path = url.strip_prefix(BASE).unwrap();
    w.raw(Some(user), "PUT", path, octets, blob.to_vec(), &[])
        .await
        .0
}

async fn temporary_count(w: &World, n: usize) {
    for _ in 0..200 {
        if temporary_files(w).len() == n {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("{:?}", temporary_files(w));
}

#[tokio::test]
async fn uploads_run_once_per_slot_a_few_per_person_and_end_when_they_stall() {
    let w = world!(|c| c.upload_idle_timeout = std::time::Duration::from_secs(3));
    let (alice, bob) = (w.user(), w.user());
    let (id, general, _) = setup(&w, &alice).await;
    w.join(&alice, &id, &bob).await;
    let blob = b"abc".to_vec();
    let hash = b64u(&Sha256::digest(&blob));
    let mut urls = Vec::new();
    for _ in 0..5 {
        urls.push(slot(&w, &alice, &general, blob.len(), &hash).await);
    }
    let first = stalled_upload(&w, &alice, &urls[0]);
    temporary_count(&w, 1).await;
    // The same slot a second time.
    assert_eq!(
        put(&w, &alice, &urls[0], &blob).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    let others: Vec<_> = urls[1..4]
        .iter()
        .map(|url| stalled_upload(&w, &alice, url))
        .collect();
    temporary_count(&w, 4).await;
    // A fifth of the same person, and somebody else's first.
    assert_eq!(
        put(&w, &alice, &urls[4], &blob).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    let theirs = slot(&w, &bob, &general, blob.len(), &hash).await;
    assert_eq!(put(&w, &bob, &theirs, &blob).await, StatusCode::NO_CONTENT);
    // Nothing arrives: they end, and leave nothing behind.
    for upload in std::iter::once(first).chain(others) {
        let status = tokio::time::timeout(std::time::Duration::from_secs(10), upload)
            .await
            .expect("a stalled upload ends")
            .unwrap();
        assert!(status.is_client_error(), "{status}");
    }
    temporary_count(&w, 0).await;
    assert_eq!(
        put(&w, &alice, &urls[0], &blob).await,
        StatusCode::NO_CONTENT
    );
}

/// The names of the unfinished uploads.
fn temporary_files(w: &World) -> Vec<String> {
    let Ok(dir) = std::fs::read_dir(w.dir.path().join("attachments/tmp")) else {
        return Vec::new();
    };
    dir.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

async fn wait_for_files(w: &World, count: usize) {
    for _ in 0..100 {
        if temporary_files(w).len() == count {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!(
        "expected {count} unfinished uploads: {:?}",
        temporary_files(w)
    );
}

#[tokio::test]
async fn an_upload_is_checked_before_it_is_read_and_streams_to_a_temporary_file() {
    let w = world!();
    let alice = w.user();
    let (_, general, _) = setup(&w, &alice).await;
    let auth = format!("Bearer {}", alice.token);
    let headers = [("authorization", auth.as_str())];
    let unknown = format!("{BASE}/attachments/nothing/content");
    let mut request = open_request::open(&w.app, "PUT", &unknown, &headers).await;
    assert_eq!(request.status().await, 404);
    let mut request = open_request::open(&w.app, "PUT", &unknown, &[]).await;
    assert_eq!(request.status().await, 401);

    let hash = b64u(&Sha256::digest([1u8; 100]));
    let url = slot(&w, &alice, &general, 100, &hash).await;
    let mut request = open_request::open(&w.app, "PUT", &url, &headers).await;
    request.chunk(&[1; 101]).await;
    assert_eq!(request.status().await, 400, "more than the announced size");
    wait_for_files(&w, 0).await;

    // A client that goes away leaves nothing behind.
    let mut request = open_request::open(&w.app, "PUT", &url, &headers).await;
    request.chunk(&[1; 50]).await;
    wait_for_files(&w, 1).await;
    drop(request);
    wait_for_files(&w, 0).await;

    // The slot is still usable, and the content arrives in pieces.
    let mut request = open_request::open(&w.app, "PUT", &url, &headers).await;
    request.chunk(&[1; 60]).await;
    request.chunk(&[1; 40]).await;
    request.chunk(&[]).await;
    assert_eq!(request.status().await, 204);
    assert!(temporary_files(&w).is_empty());
}

#[tokio::test]
async fn the_sweep_removes_temporary_files_a_crash_left() {
    let w = world_exclusive!();
    let dir = w.dir.path().join("attachments/tmp");
    std::fs::create_dir_all(&dir).unwrap();
    let old = std::fs::File::create(dir.join("old")).unwrap();
    old.set_modified(std::time::SystemTime::now() - std::time::Duration::from_hours(2))
        .unwrap();
    std::fs::File::create(dir.join("new")).unwrap();
    w.handle.sweep().await.unwrap();
    assert_eq!(temporary_files(&w), ["new"]);
}
