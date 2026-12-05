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
    PersonaStatement::new(
        actor.fid.clone(),
        "work".parse::<PersonaId>().unwrap(),
        actor.session_id.clone(),
        actor.cert.serial().clone(),
        scope,
        PersonaProfile::new(Some(name.into()), None, None).unwrap(),
        now_secs(),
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
            (StatusCode::UNPROCESSABLE_ENTITY, "VALIDATION_FAILED"),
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

    let (status, cleared) = b.call("DELETE", &path, Some(&token), None).await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    assert!(cleared["persona"].is_null());
}
