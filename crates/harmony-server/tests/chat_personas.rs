// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A member presents a persona in a community (harmony-chat §5.4, core §8): the persona
//! certificate of an actor of another server is verified by the host against the actor's real
//! ID-Cert. Needs `HARMONY_TEST_DATABASE_URL`.

mod fed_support;

use std::sync::Arc;

use axum::http::StatusCode;
use fed_support::{Actor, Mesh, Node, fsat};
use harmony_core::persona::{PersonaCert, PersonaId, PersonaProfile, PersonaStatement};
use serde_json::{Value, json};

const CHAT: &str = "/.p2/harmony-chat/v0";

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn statement(actor: &Actor, scope: &str, name: &str) -> PersonaStatement {
    statement_at(actor, scope, name, now_secs(), now_secs() + 14 * 24 * 3600)
}

fn statement_at(
    actor: &Actor,
    scope: &str,
    name: &str,
    issued: u64,
    expires: u64,
) -> PersonaStatement {
    PersonaStatement::new(
        actor.fid.clone(),
        "work".parse::<PersonaId>().unwrap(),
        actor.session_id.clone(),
        actor.cert.serial(),
        scope,
        PersonaProfile::new(
            Some(name.into()),
            Some("Works on things".into()),
            None,
            Some("banner1".into()),
        )
        .unwrap(),
        issued,
        expires,
    )
    .unwrap()
}

fn code(body: &Value) -> &str {
    body["error"]["code"]
        .as_str()
        .or_else(|| body["code"].as_str())
        .unwrap_or_default()
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn a_foreign_members_persona_certificate_verifies_on_the_host() {
    let mesh = Arc::new(Mesh::default());
    let (Some(a), Some(b)) = (
        Node::new("a.test", &mesh, &[]).await,
        Node::new("b.test", &mesh, &[]).await,
    ) else {
        return;
    };
    let bob = b.actor("bob").await;
    let alice = a.actor("alice").await;
    let (_, view) = b
        .call(
            "POST",
            &format!("{CHAT}/communities"),
            Some(&bob.hsat),
            Some(json!({ "name": "Club" })),
        )
        .await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    let (_, invite) = b
        .call(
            "POST",
            &format!("{CHAT}/communities/{id}/invites"),
            Some(&bob.hsat),
            Some(json!({})),
        )
        .await;
    let token = fsat(&b, &alice).await;
    let (status, joined) = b
        .call(
            "POST",
            &format!("{CHAT}/invites/{}/accept", invite["code"].as_str().unwrap()),
            Some(&token),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{joined}");
    assert!(joined["member"]["persona"].is_null());

    let path = format!("{CHAT}/communities/{id}/members/@me/persona");
    let scope = format!("chat:{id}");

    // Signed by another key, for another community, or for another actor: refused.
    let stranger = harmony_core::keys::SigningKey::generate(&mut rand::rngs::OsRng);
    for (cert, want) in [
        (
            PersonaCert::sign(&stranger, statement(&alice, &scope, "Eve")).unwrap(),
            (StatusCode::BAD_REQUEST, "SIGNATURE_INVALID"),
        ),
        (
            PersonaCert::sign(&alice.key, statement(&alice, "chat:other", "Alice")).unwrap(),
            (StatusCode::BAD_REQUEST, "VALIDATION_FAILED"),
        ),
    ] {
        let (status, body) = b
            .call(
                "PUT",
                &path,
                Some(&token),
                Some(serde_json::to_value(&cert).unwrap()),
            )
            .await;
        assert_eq!((status, code(&body)), want, "{body}");
    }

    let cert = PersonaCert::sign(&alice.key, statement(&alice, &scope, "Alice at work")).unwrap();
    let (status, member) = b
        .call(
            "PUT",
            &path,
            Some(&token),
            Some(serde_json::to_value(&cert).unwrap()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{member}");
    // What other members get is the certificate, which they can verify themselves.
    let (_, seen) = b
        .call(
            "GET",
            &format!("{CHAT}/communities/{id}/members/{}", alice.fid),
            Some(&bob.hsat),
            None,
        )
        .await;
    let shown: PersonaCert = serde_json::from_value(seen["persona"].clone()).unwrap();
    assert_eq!(shown, cert);
    shown.verify_key(alice.cert.public_key()).unwrap();
    assert_eq!(
        shown.statement().profile().display_name(),
        Some("Alice at work")
    );

    // The full profile travels in the certificate, banner included.
    assert_eq!(shown.statement().profile().banner(), Some("banner1"));
    assert_eq!(shown.statement().profile().bio(), Some("Works on things"));

    // A certificate that already ended, or that lasts longer than 30 days, is refused.
    let now = now_secs();
    for (issued, expires) in [(now - 3600, now - 60), (now, now + 31 * 24 * 3600)] {
        let cert = PersonaCert::sign(
            &alice.key,
            statement_at(&alice, &scope, "Alice", issued, expires),
        )
        .unwrap();
        let (status, body) = b
            .call(
                "PUT",
                &path,
                Some(&token),
                Some(serde_json::to_value(&cert).unwrap()),
            )
            .await;
        assert_eq!(
            (status, code(&body)),
            (StatusCode::BAD_REQUEST, "VALIDATION_FAILED"),
            "{body}"
        );
    }

    // A stored certificate that has run out is not handed out any more.
    sqlx_expire(&b, &id, &alice.fid.to_string()).await;
    let (_, seen) = b
        .call(
            "GET",
            &format!("{CHAT}/communities/{id}/members/{}", alice.fid),
            Some(&bob.hsat),
            None,
        )
        .await;
    assert!(seen["persona"].is_null(), "{seen}");

    let (status, cleared) = b.call("DELETE", &path, Some(&token), None).await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    assert!(cleared["persona"].is_null());
}

/// Rewrites the stored certificate of a member so that it ended a minute ago.
async fn sqlx_expire(node: &Node, community: &str, fid: &str) {
    sqlx::query(
        "UPDATE chat_members SET persona = jsonb_set(persona, '{statement,expires_at}', to_jsonb($3::bigint)) \
         WHERE community_id = $1 AND fid = $2",
    )
    .bind(community)
    .bind(fid)
    .bind(i64::try_from(now_secs()).unwrap() - 60)
    .execute(&node.pool)
    .await
    .unwrap();
}

/// A DM is hosted by the creator's provider; a participant of another server presents a
/// persona in it with a certificate scoped to the DM (harmony-chat §2.11.5).
#[tokio::test]
async fn a_foreign_participant_presents_a_persona_in_a_dm() {
    let mesh = Arc::new(Mesh::default());
    let (Some(a), Some(b)) = (
        Node::new("a.test", &mesh, &[]).await,
        Node::new("b.test", &mesh, &[]).await,
    ) else {
        return;
    };
    let bob = b.actor("bob").await;
    let alice = a.actor("alice").await;
    let (status, dm) = b
        .call(
            "POST",
            &format!("{CHAT}/dms"),
            Some(&bob.hsat),
            Some(json!({ "recipients": [alice.fid.to_string()] })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{dm}");
    let cid = dm["id"].as_str().unwrap().to_owned();
    let token = fsat(&b, &alice).await;
    // Alice takes part once she accepts the request (spec §3.3.1).
    let (status, body) = b
        .call(
            "POST",
            &format!("{CHAT}/dms/{cid}/accept"),
            Some(&token),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let path = format!("{CHAT}/dms/{cid}/recipients/@me/persona");
    let scope = format!("dm:{cid}");
    assert!(dm["personas"].is_null() || dm["personas"].as_object().unwrap().is_empty());

    // A certificate for a community scope, or somebody else's key, does not do.
    let stranger = harmony_core::keys::SigningKey::generate(&mut rand::rngs::OsRng);
    for (cert, want) in [
        (
            PersonaCert::sign(&alice.key, statement(&alice, "chat:other", "Alice")).unwrap(),
            (StatusCode::BAD_REQUEST, "VALIDATION_FAILED"),
        ),
        (
            PersonaCert::sign(&stranger, statement(&alice, &scope, "Eve")).unwrap(),
            (StatusCode::BAD_REQUEST, "SIGNATURE_INVALID"),
        ),
    ] {
        let (status, body) = b
            .call(
                "PUT",
                &path,
                Some(&token),
                Some(serde_json::to_value(&cert).unwrap()),
            )
            .await;
        assert_eq!((status, code(&body)), want, "{body}");
    }

    let cert = PersonaCert::sign(&alice.key, statement(&alice, &scope, "Alice at work")).unwrap();
    let (status, channel) = b
        .call(
            "PUT",
            &path,
            Some(&token),
            Some(serde_json::to_value(&cert).unwrap()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{channel}");
    // The other participant gets the certificate with the channel and can verify it itself.
    let (_, list) = b
        .call("GET", &format!("{CHAT}/dms"), Some(&bob.hsat), None)
        .await;
    let shown: PersonaCert =
        serde_json::from_value(list["items"][0]["personas"][alice.fid.to_string()].clone())
            .unwrap();
    assert_eq!(shown, cert);
    shown.verify_key(alice.cert.public_key()).unwrap();

    // Only a participant can set one.
    let outsider = b.actor("carol").await;
    let (status, _) = b
        .call(
            "PUT",
            &path,
            Some(&outsider.hsat),
            Some(serde_json::to_value(&cert).unwrap()),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, cleared) = b.call("DELETE", &path, Some(&token), None).await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    assert!(
        cleared["personas"].is_null() || cleared["personas"][alice.fid.to_string()].is_null(),
        "{cleared}"
    );
}

/// A persona travels with the join request, so nobody ever sees the member without it
/// (harmony-chat §2.11.6): the host checks it before the member exists and the first
/// `member.add` already carries it.
#[tokio::test]
async fn a_member_joins_with_the_persona_in_the_request() {
    let mesh = Arc::new(Mesh::default());
    let (Some(a), Some(b)) = (
        Node::new("a.test", &mesh, &[]).await,
        Node::new("b.test", &mesh, &[]).await,
    ) else {
        return;
    };
    let bob = b.actor("bob").await;
    let alice = a.actor("alice").await;
    let (_, view) = b
        .call(
            "POST",
            &format!("{CHAT}/communities"),
            Some(&bob.hsat),
            Some(json!({ "name": "Club" })),
        )
        .await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    let (_, invite) = b
        .call(
            "POST",
            &format!("{CHAT}/communities/{id}/invites"),
            Some(&bob.hsat),
            Some(json!({})),
        )
        .await;
    let accept = format!("{CHAT}/invites/{}/accept", invite["code"].as_str().unwrap());
    let token = fsat(&b, &alice).await;
    let scope = format!("chat:{id}");

    // A bad certificate refuses the join and leaves no member and no used invite behind.
    let stranger = harmony_core::keys::SigningKey::generate(&mut rand::rngs::OsRng);
    for cert in [
        PersonaCert::sign(&stranger, statement(&alice, &scope, "Eve")).unwrap(),
        PersonaCert::sign(&alice.key, statement(&alice, "chat:other", "Alice")).unwrap(),
    ] {
        let (status, body) = b
            .call(
                "POST",
                &accept,
                Some(&token),
                Some(json!({ "persona": cert })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    let (_, members) = b
        .call(
            "GET",
            &format!("{CHAT}/communities/{id}/members"),
            Some(&bob.hsat),
            None,
        )
        .await;
    assert_eq!(members["items"].as_array().unwrap().len(), 1, "{members}");

    let cert = PersonaCert::sign(&alice.key, statement(&alice, &scope, "Alice at work")).unwrap();
    let (status, joined) = b
        .call(
            "POST",
            &accept,
            Some(&token),
            Some(json!({ "persona": cert })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{joined}");
    assert_eq!(
        joined["member"]["persona"],
        serde_json::to_value(&cert).unwrap()
    );
    // The first time the other member's list has her, the persona is on her.
    let (_, members) = b
        .call(
            "GET",
            &format!("{CHAT}/communities/{id}/members"),
            Some(&bob.hsat),
            None,
        )
        .await;
    let she = members["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["fid"] == alice.fid.to_string())
        .unwrap();
    assert_eq!(she["persona"], serde_json::to_value(&cert).unwrap());
}

/// A DM can be created with the creator's persona; the creator names the DM's ID so the
/// certificate can be scoped to it (harmony-chat §2.11.5).
#[tokio::test]
async fn a_dm_is_created_with_the_creators_persona() {
    let mesh = Arc::new(Mesh::default());
    let (Some(a), Some(b)) = (
        Node::new("a.test", &mesh, &[]).await,
        Node::new("b.test", &mesh, &[]).await,
    ) else {
        return;
    };
    let bob = b.actor("bob").await;
    let alice = a.actor("alice").await;
    let cid = harmony_server::chat::ulid();
    let scope = format!("dm:{cid}");
    let cert = PersonaCert::sign(&bob.key, statement(&bob, &scope, "Bob the bard")).unwrap();
    // Somebody else's scope is refused, and no DM is made.
    let wrong = PersonaCert::sign(&bob.key, statement(&bob, "dm:other", "Bob")).unwrap();
    let (status, body) = b
        .call(
            "POST",
            &format!("{CHAT}/dms"),
            Some(&bob.hsat),
            Some(json!({ "recipients": [alice.fid.to_string()], "id": cid, "persona": wrong })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, dm) = b
        .call(
            "POST",
            &format!("{CHAT}/dms"),
            Some(&bob.hsat),
            Some(json!({ "recipients": [alice.fid.to_string()], "id": cid, "persona": cert })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{dm}");
    assert_eq!(dm["id"], cid.as_str());
    assert_eq!(
        dm["personas"][bob.fid.to_string()],
        serde_json::to_value(&cert).unwrap()
    );
}
