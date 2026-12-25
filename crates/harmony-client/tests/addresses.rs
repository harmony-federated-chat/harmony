// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Nothing is sent to an address that is not secure: not by any client, and not after a
//! redirect (`harmony_client::address`).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::response::Redirect;
use harmony_client::address::AddressError;
use harmony_client::chat::{ChatClientConfig, ChatError, WebhookPost, post_webhook};
use harmony_client::federation::{FederationClient, FederationError};
use harmony_client::gateway::{Connector, TungsteniteConnector};
use harmony_client::login::{DeviceLogin, LoginError, PendingLogin};
use harmony_client::tls::http_client;

const CALLBACK: &str = "http://127.0.0.1:1/callback";

/// Counts the requests to it. Listens on 127.0.0.1, which is not an accepted address over
/// plain HTTP, although `localhost` reaches it.
async fn counting() -> (u16, Arc<AtomicUsize>) {
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    let app = Router::new().fallback(move || {
        seen.fetch_add(1, Ordering::SeqCst);
        async { "{}" }
    });
    (serve(app).await, count)
}

async fn serve(app: Router) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    port
}

#[tokio::test]
async fn the_clients_send_nothing_to_an_insecure_address() {
    let (port, requests) = counting().await;
    let url = format!("http://127.0.0.1:{port}");
    let http = http_client().unwrap();
    let insecure = |e: &LoginError| matches!(e, LoginError::Address(AddressError::Insecure));

    let pending = PendingLogin::new(&url, CALLBACK, None);
    assert!(pending.is_err_and(|e| insecure(&e)));
    let device = DeviceLogin::start(&http, &url, None).await;
    assert!(device.is_err_and(|e| insecure(&e)));
    let trial = FederationClient::new(http.clone())
        .notify_invalidation(
            &url,
            &"alice@example.org".parse().unwrap(),
            1,
            0,
            &harmony_core::keys::SigningKey::from_test_seed([1; 32]),
        )
        .await;
    assert!(matches!(
        trial,
        Err(FederationError::Address(AddressError::Insecure))
    ));
    assert!(matches!(
        ChatClientConfig::new(&url),
        Err(ChatError::Address(AddressError::Insecure))
    ));
    let posted = post_webhook(&http, &format!("{url}/w/token"), &WebhookPost::default()).await;
    assert!(matches!(
        posted,
        Err(ChatError::Address(AddressError::Insecure))
    ));
    let socket = TungsteniteConnector
        .connect(&format!("ws://127.0.0.1:{port}/gw"))
        .await;
    assert!(socket.is_err_and(|e| e.to_string().contains("not secure")));
    assert_eq!(requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_redirect_does_not_lead_to_an_insecure_address() {
    let (port, requests) = counting().await;
    let target = format!("http://127.0.0.1:{port}/stolen");
    let first = serve(Router::new().fallback(move || {
        let target = target.clone();
        async move { Redirect::temporary(&target) }
    }))
    .await;
    let answer = DeviceLogin::start(
        &http_client().unwrap(),
        &format!("http://localhost:{first}"),
        None,
    )
    .await;
    assert!(matches!(
        answer,
        Err(LoginError::Address(AddressError::Insecure))
    ));
    assert_eq!(requests.load(Ordering::SeqCst), 0);
}

#[test]
fn the_address_that_is_kept_is_the_one_that_was_checked() {
    for (typed, kept) in [
        ("HTTPS://Chat.Example.org/", "https://chat.example.org"),
        ("Https://http.example.org", "https://http.example.org"),
        ("HTTP://LocalHost:8080", "http://localhost:8080"),
    ] {
        let login = PendingLogin::new(typed, CALLBACK, None).unwrap();
        assert_eq!(login.server_url(), kept, "{typed}");
        assert_eq!(ChatClientConfig::new(typed).unwrap().server_url, kept);
        // And its gateway is one that is connected to.
        let gateway = harmony_client::gateway::gateway_url(typed);
        assert!(
            harmony_client::address::check_gateway_url(&gateway).is_ok(),
            "{gateway}"
        );
        let ws = kept.replacen("http", "ws", 1);
        assert_eq!(gateway, format!("{ws}/.p2/core/v1/gateway"));
    }
    let config = ChatClientConfig::new("HTTPS://Chat.Example.org:8443").unwrap();
    assert_eq!(config.host, "chat.example.org:8443");
}
