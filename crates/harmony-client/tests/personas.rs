// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The personas client against a real server (core §3.4, §8). Needs
//! `HARMONY_TEST_DATABASE_URL`.

#![allow(clippy::assert_is_empty)]

#[path = "../../harmony-server/tests/fed_support/mod.rs"]
mod fed_support;

use std::sync::Arc;

use fed_support::{Mesh, Node};
use harmony_client::login::Hsat;
use harmony_client::personas::{PersonasClient, community_cert, dm_cert, fetch};
use harmony_core::persona::{PersonaId, PersonaProfile, PersonaSecret};
use serde_json::json;

#[tokio::test]
async fn an_actor_manages_personas_and_others_read_them_with_the_secret() {
    let mesh = Arc::new(Mesh::default());
    let Some(node) = Node::new("a.test", &mesh, &[]).await else {
        return;
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let app = node.router.clone();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let alice = node.actor("alice").await;

    let http = reqwest::Client::new();
    let client = PersonasClient::new(http.clone(), &url, Hsat::new(alice.hsat.clone())).unwrap();
    assert!(client.list().await.unwrap().is_empty());
    let made = client
        .create("work", Some("Alice (work)"), None, None, None)
        .await
        .unwrap();
    let secret: PersonaSecret = made.secret.clone().unwrap().parse().unwrap();
    let pid: PersonaId = "work".parse().unwrap();

    let seen = fetch(&http, &url, &alice.fid, &pid, &secret).await.unwrap();
    assert_eq!(seen.display_name.as_deref(), Some("Alice (work)"));
    let wrong = PersonaSecret::generate(&mut rand::rngs::OsRng);
    let err = fetch(&http, &url, &alice.fid, &pid, &wrong)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("404"), "{err}");

    client
        .update("work", &json!({ "bio": "Mondays" }))
        .await
        .unwrap();
    let listed = client.list().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].bio.as_deref(), Some("Mondays"));
    assert!(listed[0].secret.is_none());

    let new = client.rotate_secret("work").await.unwrap();
    assert!(fetch(&http, &url, &alice.fid, &pid, &secret).await.is_err());
    assert!(
        fetch(&http, &url, &alice.fid, &pid, &new.parse().unwrap())
            .await
            .is_ok()
    );

    client.delete("work").await.unwrap();
    assert!(client.list().await.unwrap().is_empty());

    // The certificate for a community is signed by the session key.
    let cert = community_cert(
        &alice.key,
        &alice.fid,
        &alice.session_id,
        alice.cert.serial(),
        &pid,
        PersonaProfile::new(Some("Alice (work)".into()), None, None, None).unwrap(),
        "01ABC",
        1_800_000_000,
    )
    .unwrap();
    cert.verify_key(alice.cert.public_key()).unwrap();
    assert_eq!(cert.statement().scope(), "chat:01ABC");
    // It lasts 14 days and says so.
    assert_eq!(
        cert.statement().expires_at() - cert.statement().issued_at(),
        14 * 24 * 3600
    );
    let dm = dm_cert(
        &alice.key,
        &alice.fid,
        &alice.session_id,
        alice.cert.serial(),
        &pid,
        PersonaProfile::default(),
        "01DM",
        1_800_000_000,
    )
    .unwrap();
    assert_eq!(dm.statement().scope(), "dm:01DM");
}
