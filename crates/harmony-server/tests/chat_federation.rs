// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Foreign actors in chat (harmony-chat §3.2, §10.1): joining by invite under
//! the federation policies, and signed writes checked against real ID-Certs.
//! Needs `HARMONY_TEST_DATABASE_URL`.

mod fed_support;

use std::sync::Arc;

use axum::http::StatusCode;
use fed_support::{Actor, Mesh, Node, fsat};
use harmony_server::chat::{
    b64u,
    envelope::{EnvelopeRequest, outer_tbs},
    now_ms,
};
use serde_json::{Value, json};

const CHAT: &str = "/.p2/harmony-chat/v0";

macro_rules! two {
    ($a:ident, $b:ident) => {
        let mesh = Arc::new(Mesh::default());
        let Some($a) = Node::new("a.test", &mesh, &[]).await else {
            return;
        };
        let Some($b) = Node::new("b.test", &mesh, &[]).await else {
            return;
        };
    };
}

/// A community on `host` owned by `owner` (an actor of the host), with an invite.
async fn community_with_invite(
    host: &Node,
    owner: &Actor,
    policy: Option<Value>,
) -> (Value, String) {
    let (status, view) = host
        .call(
            "POST",
            &format!("{CHAT}/communities"),
            Some(&owner.hsat),
            Some(json!({ "name": "Club" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{view}");
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    if let Some(policy) = policy {
        let (status, body) = host
            .call(
                "PATCH",
                &format!("{CHAT}/communities/{id}"),
                Some(&owner.hsat),
                Some(json!({ "federation_policy": policy })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let (status, invite) = host
        .call(
            "POST",
            &format!("{CHAT}/communities/{id}/invites"),
            Some(&owner.hsat),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{invite}");
    (view, invite["code"].as_str().unwrap().to_owned())
}

fn code(body: &Value) -> &str {
    body["code"].as_str().unwrap_or_default()
}

#[tokio::test]
async fn a_foreign_actor_previews_and_accepts_an_invite_on_an_open_community() {
    two!(a, b);
    let bob = b.actor("bob").await;
    let alice = a.actor("alice").await;
    let (view, invite) = community_with_invite(&b, &bob, None).await;
    let token = fsat(&b, &alice).await;

    let (status, preview) = b
        .call(
            "GET",
            &format!("{CHAT}/invites/{invite}"),
            Some(&token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["community"]["name"], "Club");

    let (status, joined) = b
        .call(
            "POST",
            &format!("{CHAT}/invites/{invite}/accept"),
            Some(&token),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{joined}");
    assert_eq!(joined["member"]["fid"], alice.fid.to_string());
    let id = view["community"]["id"].as_str().unwrap();
    let (status, members) = b
        .call(
            "GET",
            &format!("{CHAT}/communities/{id}/members"),
            Some(&token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{members}");
    assert_eq!(members["items"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn a_community_policy_limits_which_servers_may_preview_accept_and_act() {
    two!(a, b);
    let bob = b.actor("bob").await;
    let alice = a.actor("alice").await;
    let token = fsat(&b, &alice).await;

    for policy in [
        json!({ "mode": "blocklist", "domains": ["a.test"] }),
        json!({ "mode": "allowlist", "domains": ["c.test"] }),
        json!({ "mode": "allowlist", "domains": [] }),
    ] {
        let (_, invite) = community_with_invite(&b, &bob, Some(policy.clone())).await;
        let (status, body) = b
            .call(
                "GET",
                &format!("{CHAT}/invites/{invite}"),
                Some(&token),
                None,
            )
            .await;
        assert_eq!(
            (status, code(&body)),
            (StatusCode::FORBIDDEN, "MISSING_PERMISSION"),
            "{policy}"
        );
        let (status, body) = b
            .call(
                "POST",
                &format!("{CHAT}/invites/{invite}/accept"),
                Some(&token),
                Some(json!({})),
            )
            .await;
        assert_eq!(
            (status, code(&body)),
            (StatusCode::FORBIDDEN, "MISSING_PERMISSION"),
            "{policy}"
        );
        // Anonymous previews stay possible: the host does not know who is looking.
        assert_eq!(
            b.call("GET", &format!("{CHAT}/invites/{invite}"), None, None)
                .await
                .0,
            StatusCode::OK
        );
    }
    for policy in [
        json!({ "mode": "blocklist", "domains": ["c.test"] }),
        json!({ "mode": "allowlist", "domains": ["a.test"] }),
        json!({ "mode": "open", "domains": [] }),
    ] {
        let (_, invite) = community_with_invite(&b, &bob, Some(policy.clone())).await;
        let (status, body) = b
            .call(
                "POST",
                &format!("{CHAT}/invites/{invite}/accept"),
                Some(&token),
                Some(json!({})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{policy}: {body}");
    }
}

#[tokio::test]
async fn tightening_the_policy_shuts_out_members_who_are_already_in() {
    two!(a, b);
    let bob = b.actor("bob").await;
    let alice = a.actor("alice").await;
    let token = fsat(&b, &alice).await;
    let (view, invite) = community_with_invite(&b, &bob, None).await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    b.call(
        "POST",
        &format!("{CHAT}/invites/{invite}/accept"),
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(
        b.call(
            "GET",
            &format!("{CHAT}/communities/{id}"),
            Some(&token),
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    let (status, body) = b
        .call(
            "PATCH",
            &format!("{CHAT}/communities/{id}"),
            Some(&bob.hsat),
            Some(json!({ "federation_policy": { "mode": "blocklist", "domains": ["a.test"] } })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = b
        .call(
            "GET",
            &format!("{CHAT}/communities/{id}"),
            Some(&token),
            None,
        )
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "MISSING_PERMISSION")
    );
    // Local members are never affected.
    assert_eq!(
        b.call(
            "GET",
            &format!("{CHAT}/communities/{id}"),
            Some(&bob.hsat),
            None
        )
        .await
        .0,
        StatusCode::OK
    );
}

fn envelope(
    actor: &Actor,
    channel: &str,
    group: &str,
    signer: &harmony_core::keys::SigningKey,
) -> EnvelopeRequest {
    let mut req = EnvelopeRequest {
        channel_id: Some(channel.to_owned()),
        kind: "message".into(),
        target_id: None,
        author: actor.fid.to_string(),
        session_id: actor.session_id.to_string(),
        cert_serial: actor.cert.serial().to_decimal(),
        group_id: group.to_owned(),
        epoch: 0,
        nonce: b64u(&rand::random::<[u8; 24]>()),
        ciphertext: b64u(&[7u8; 300]),
        client_ref: b64u(&rand::random::<[u8; 16]>()),
        client_ts: now_ms(),
        attachment_ids: vec![],
        mention_hints: None,
        reaction_tag: None,
        signature: String::new(),
    };
    req.signature = b64u(&signer.sign(&outer_tbs(&req, channel)).to_bytes());
    req
}

/// Gives the channel an MLS group whose roster is `devices`, as the MLS
/// delivery would after the handshake (these tests are not about MLS).
async fn give_group(host: &Node, channel: &str, devices: &[&Actor]) -> String {
    let group = b64u(&rand::random::<[u8; 16]>());
    let now = now_ms();
    sqlx::query(
        "INSERT INTO chat_groups (group_id, kind, group_info, created_at, last_commit_at) \
         VALUES ($1, 'scope', 'x', $2, $2)",
    )
    .bind(&group)
    .bind(now)
    .execute(&host.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE chat_channels SET group_id = $2 WHERE id = $1")
        .bind(channel)
        .bind(&group)
        .execute(&host.pool)
        .await
        .unwrap();
    for d in devices {
        sqlx::query("INSERT INTO chat_group_members (group_id, fid, session_id, joined_epoch) VALUES ($1, $2, $3, 0)")
            .bind(&group)
            .bind(d.fid.to_string())
            .bind(d.session_id.as_str())
            .execute(&host.pool)
            .await
            .unwrap();
    }
    group
}

#[tokio::test]
async fn signed_writes_work_for_local_and_foreign_actors_with_real_certificates() {
    two!(a, b);
    let bob = b.actor("bob").await;
    let alice = a.actor("alice").await;
    let token = fsat(&b, &alice).await;
    let (view, invite) = community_with_invite(&b, &bob, None).await;
    b.call(
        "POST",
        &format!("{CHAT}/invites/{invite}/accept"),
        Some(&token),
        Some(json!({})),
    )
    .await;
    let general = view["channels"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "general")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let group = give_group(&b, &general, &[&bob, &alice]).await;
    let send = |token: String, req: EnvelopeRequest| {
        let b = &b;
        let general = general.clone();
        async move {
            b.call(
                "POST",
                &format!("{CHAT}/channels/{general}/messages"),
                Some(&token),
                Some(serde_json::to_value(&req).unwrap()),
            )
            .await
        }
    };

    // The local actor and the foreign one write.
    let (status, body) = send(bob.hsat.clone(), envelope(&bob, &general, &group, &bob.key)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = send(
        token.clone(),
        envelope(&alice, &general, &group, &alice.key),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // A signature by another key does not verify.
    let other = harmony_core::keys::SigningKey::generate_ed25519(&mut rand::rngs::OsRng);
    let (status, body) = send(token.clone(), envelope(&alice, &general, &group, &other)).await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::BAD_REQUEST, "SIGNATURE_INVALID")
    );

    // A certificate B has never seen is not accepted.
    let mut unknown = envelope(&alice, &general, &group, &alice.key);
    unknown.cert_serial = "424242".into();
    unknown.signature = b64u(&alice.key.sign(&outer_tbs(&unknown, &general)).to_bytes());
    let (status, body) = send(token.clone(), unknown).await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::BAD_REQUEST, "SIGNATURE_INVALID")
    );

    // A second write is answered from the cache.
    let (status, _) = send(
        token.clone(),
        envelope(&alice, &general, &group, &alice.key),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
}
