// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The client library's federation calls against real servers over HTTP.
//! Needs `HARMONY_TEST_DATABASE_URL`.

mod fed_support;

use std::sync::Arc;

use axum::http::StatusCode;
use fed_support::{Mesh, Node};
use harmony_client::federation::{FederationClient, FederationError};
use harmony_server::identity::now_secs;
use tokio::net::TcpListener;

async fn serve(node: &Node) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let router = node.router.clone();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    format!("http://localhost:{port}")
}

#[tokio::test]
async fn the_client_acquires_an_fsat_and_the_host_accepts_it() {
    let mesh = Arc::new(Mesh::default());
    let (Some(a), Some(b)) = (
        Node::new("a.test", &mesh, &[]).await,
        Node::new("b.test", &mesh, &[]).await,
    ) else {
        return;
    };
    let alice = a.actor("alice").await;
    let url = serve(&b).await;
    let client = FederationClient::new(harmony_client::tls::http_client().unwrap());

    let session = client
        .acquire_fsat(
            &url,
            "b.test",
            &alice.fid,
            alice.cert.serial(),
            &alice.key,
            now_secs(),
        )
        .await
        .unwrap();
    assert_eq!(session.session_id, alice.session_id);
    assert!(format!("{:?}", session.token).contains("redacted"));
    let (status, _) = b
        .call(
            "GET",
            "/.p2/harmony-chat/v0/communities",
            Some(session.token.expose()),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // The client refuses a challenge string meant for another server.
    let err = client
        .acquire_fsat(
            &url,
            "c.test",
            &alice.fid,
            alice.cert.serial(),
            &alice.key,
            now_secs(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, FederationError::Challenge(_)), "{err}");

    // After the client tells the host that its certificate is invalid, the token is dead.
    client
        .notify_invalidation(&url, &alice.fid, 0, 0, &alice.key)
        .await
        .unwrap_err();
    let serial: u64 = alice.cert.serial().to_decimal().parse().unwrap();
    client
        .notify_invalidation(&url, &alice.fid, serial, now_secs(), &alice.key)
        .await
        .unwrap();
    let (status, _) = b
        .call(
            "GET",
            "/.p2/harmony-chat/v0/communities",
            Some(session.token.expose()),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // And the host no longer gives it anything: the actor itself said the cert is invalid, so
    // there is no baseline session either (there was none in continuity mode to downgrade).
    let refused = client
        .acquire_fsat(
            &url,
            "b.test",
            &alice.fid,
            alice.cert.serial(),
            &alice.key,
            now_secs(),
        )
        .await;
    assert!(refused.is_err());
}
