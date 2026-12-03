// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

mod common;

use tokio::net::TcpListener;

async fn serve() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        axum::serve(listener, common::api_only()).await.unwrap();
    });
    addr
}

#[tokio::test]
async fn healthcheck_succeeds_against_running_server() {
    let addr = serve().await;
    harmony_server::healthcheck(&addr).await.unwrap();
}

#[tokio::test]
async fn healthcheck_uses_port_of_wildcard_listen_address() {
    let addr = serve().await;
    let port = addr.rsplit(':').next().unwrap();
    harmony_server::healthcheck(&format!("0.0.0.0:{port}"))
        .await
        .unwrap();
}

#[tokio::test]
async fn healthcheck_fails_when_nothing_listens() {
    assert!(harmony_server::healthcheck("127.0.0.1:1").await.is_err());
}
