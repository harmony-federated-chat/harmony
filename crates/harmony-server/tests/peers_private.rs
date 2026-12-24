// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Requests to servers that other people name must not reach this machine or its network,
//! unless the setting allows it.

use std::net::TcpListener;
use std::time::Duration;

use harmony_server::config::FederationConfig;
use harmony_server::federation::{HttpPeers, Peers};

/// Whether asking `host:port` for its certificate connected to the listener on that port.
async fn connects(host: &str, bind: &str, allow_private_addresses: bool) -> bool {
    let listener = TcpListener::bind(bind).unwrap();
    listener.set_nonblocking(true).unwrap();
    let domain = format!("{host}:{}", listener.local_addr().unwrap().port());
    let peers = HttpPeers::new(&FederationConfig {
        allow_private_addresses,
        ..FederationConfig::default()
    })
    .unwrap();
    // Nothing answers the handshake, so only wait long enough to connect.
    let _ = tokio::time::timeout(Duration::from_secs(1), peers.server_cert(&domain)).await;
    listener.accept().is_ok()
}

#[tokio::test]
async fn private_addresses_are_not_reached_by_default() {
    // A name, checked after resolving, and address literals, which are never resolved.
    assert!(!connects("localhost", "127.0.0.1:0", false).await);
    assert!(!connects("127.0.0.1", "127.0.0.1:0", false).await);
    assert!(!connects("2130706433", "127.0.0.1:0", false).await);
    assert!(!connects("[::1]", "[::1]:0", false).await);
    assert!(!connects("[::ffff:127.0.0.1]", "127.0.0.1:0", false).await);
}

#[tokio::test]
async fn the_setting_allows_them() {
    assert!(connects("localhost", "127.0.0.1:0", true).await);
    assert!(connects("127.0.0.1", "127.0.0.1:0", true).await);
}
