// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The services client and the key backup client against a real server (core §7, §9.8): the
//! public discovery, the actor's own table, and the encrypted identity key. Needs
//! `HARMONY_TEST_DATABASE_URL`.

#![allow(clippy::assert_is_empty)]

#[path = "../../harmony-server/tests/fed_support/mod.rs"]
mod fed_support;

use std::sync::Arc;

use fed_support::{Actor, Mesh, Node};
use harmony_client::keybackup::{self, KeyBackupClient};
use harmony_client::login::Hsat;
use harmony_client::services::{ServicesClient, discover};
use harmony_core::services::{Service, ServiceName, ServiceUrl};

async fn serve(node: &Node) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let app = node.router.clone();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

async fn setup() -> Option<(Node, String, Actor)> {
    let mesh = Arc::new(Mesh::default());
    let node = Node::new("a.test", &mesh, &[]).await?;
    let url = serve(&node).await;
    let alice = node.actor("alice").await;
    Some((node, url, alice))
}

fn service(name: &str, url: &str, primary: bool) -> Service {
    Service {
        service: name.parse().unwrap(),
        url: url.parse().unwrap(),
        primary,
    }
}

#[tokio::test]
async fn an_actor_registers_providers_and_anyone_discovers_them() {
    let Some((_node, url, alice)) = setup().await else {
        return;
    };
    let http = reqwest::Client::new();
    let client = ServicesClient::new(http.clone(), &url, Hsat::new(alice.hsat.clone())).unwrap();

    assert!(
        discover(&http, &url, &alice.fid, None)
            .await
            .unwrap()
            .is_empty()
    );
    let first = client
        .register(&service("voice", "https://v1.example.org/", false), None)
        .await
        .unwrap();
    assert!(first.primary, "the first provider is the primary one");
    let second = client
        .register(&service("voice", "https://v2.example.org", false), None)
        .await
        .unwrap();
    assert!(!second.primary);

    let voice: ServiceName = "voice".parse().unwrap();
    let found = discover(&http, &url, &alice.fid, Some(&voice))
        .await
        .unwrap();
    assert_eq!(found, vec![first, second]);
    let other: ServiceName = "other".parse().unwrap();
    assert!(
        discover(&http, &url, &alice.fid, Some(&other))
            .await
            .unwrap()
            .is_empty()
    );

    let err = client
        .register(&service("voice", "https://v1.example.org", false), None)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("409"), "{err}");
    let foreign = "x@elsewhere.test".parse().unwrap();
    let err = discover(&http, &url, &foreign, None).await.unwrap_err();
    assert!(err.to_string().contains("404"), "{err}");
}

#[tokio::test]
async fn removing_a_non_primary_provider_works_and_a_primary_change_without_a_prompt_fails() {
    let Some((_node, url, alice)) = setup().await else {
        return;
    };
    let http = reqwest::Client::new();
    let client = ServicesClient::new(http.clone(), &url, Hsat::new(alice.hsat.clone())).unwrap();
    client
        .register(&service("voice", "https://v1.example.org", false), None)
        .await
        .unwrap();
    client
        .register(&service("voice", "https://v2.example.org", false), None)
        .await
        .unwrap();

    let voice: ServiceName = "voice".parse().unwrap();
    let v1: ServiceUrl = "https://v1.example.org".parse().unwrap();
    let v2: ServiceUrl = "https://v2.example.org".parse().unwrap();
    // Without a way to ask the user, the sensitive actions are refused.
    for err in [
        client.set_primary(&voice, &v2, None).await.unwrap_err(),
        client.remove(&voice, &v1, None).await.unwrap_err(),
    ] {
        assert!(err.to_string().contains("401"), "{err}");
    }
    assert!(client.remove(&voice, &v2, None).await.unwrap().is_empty());
    let left = discover(&http, &url, &alice.fid, Some(&voice))
        .await
        .unwrap();
    assert_eq!(left.len(), 1);
}

#[tokio::test]
async fn the_identity_key_is_backed_up_encrypted_and_restored() {
    let Some((node, url, alice)) = setup().await else {
        return;
    };
    let http = reqwest::Client::new();
    let client = KeyBackupClient::new(http.clone(), &url, Hsat::new(alice.hsat.clone())).unwrap();
    assert!(client.size_limit().await.unwrap() >= 800);
    assert!(client.download(None).await.unwrap().is_empty());

    let backup_key = [9u8; 32];
    let serial = alice.cert.serial().clone();
    let number = serial
        .as_be_bytes()
        .iter()
        .fold(0u64, |a, b| (a << 8) | u64::from(*b));
    let entry =
        keybackup::seal_identity_key(&backup_key, &alice.fid, number, &alice.key, [3; 24]).unwrap();
    assert!(
        !entry
            .key_data
            .contains(&alice.key.to_pkcs8_pem().unwrap()[..20])
    );
    client.upload(std::slice::from_ref(&entry)).await.unwrap();

    let all = client.download(None).await.unwrap();
    assert_eq!(all, vec![entry.clone()]);
    let restored = keybackup::open_identity_key(&backup_key, &alice.fid, &all[0]).unwrap();
    assert_eq!(restored.verifying_key(), alice.key.verifying_key());

    // A wrong key, another actor's FID and a swapped serial all fail to open.
    assert!(keybackup::open_identity_key(&[8u8; 32], &alice.fid, &all[0]).is_err());
    let bob: harmony_core::fid::Fid = "bob@a.test".parse().unwrap();
    assert!(keybackup::open_identity_key(&backup_key, &bob, &all[0]).is_err());
    let mut swapped = all[0].clone();
    swapped.serial_number = (number + 1).to_string();
    assert!(keybackup::open_identity_key(&backup_key, &alice.fid, &swapped).is_err());

    // The server only ever held ciphertext.
    let stored: String = sqlx::query_scalar("SELECT key_data FROM key_backups")
        .fetch_one(&node.pool)
        .await
        .unwrap();
    assert_eq!(stored, entry.key_data);
}
