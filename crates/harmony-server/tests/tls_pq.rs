// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Outbound federation HTTPS offers post-quantum key exchange: `HttpPeers` talks to a
//! local server that accepts only the hybrid `X25519MLKEM768` group, and the server sees
//! that group negotiated.

use std::io::{Read, Write};
use std::sync::{Arc, mpsc};
use std::thread;

use harmony_server::config::FederationConfig;
use harmony_server::federation::{HttpPeers, PeerError, Peers};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{NamedGroup, ServerConfig, ServerConnection, StreamOwned};

#[tokio::test]
async fn federation_https_negotiates_x25519mlkem768() {
    let key = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let ca_file = dir.path().join("ca.pem");
    std::fs::write(&ca_file, key.cert.pem()).unwrap();

    let provider = CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    };
    let config = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(key.cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.signing_key.serialize_der())),
            )
            .unwrap(),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, groups) = mpsc::channel();
    thread::spawn(move || {
        for tcp in listener.incoming() {
            let Ok(tcp) = tcp else { break };
            let mut tls = StreamOwned::new(ServerConnection::new(config.clone()).unwrap(), tcp);
            let mut buf = [0_u8; 512];
            // Reading drives the handshake; answer every request with 404.
            if tls.read(&mut buf).is_err() {
                let _ = tx.send(None);
                continue;
            }
            let _ = tx.send(
                tls.conn
                    .negotiated_key_exchange_group()
                    .map(rustls::crypto::SupportedKxGroup::name),
            );
            let _ = tls.write_all(
                b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            );
            let _ = tls.flush();
        }
    });

    let peers = HttpPeers::new(&FederationConfig {
        ca_file: Some(ca_file),
        allow_private_addresses: true,
        ..FederationConfig::default()
    })
    .unwrap();
    // The server answers 404 to everything; what matters is that the handshake succeeded.
    let err = peers
        .server_cert(&format!("localhost:{port}"))
        .await
        .unwrap_err();
    assert!(matches!(err, PeerError::NotFound), "{err}");
    assert_eq!(groups.recv().unwrap(), Some(NamedGroup::X25519MLKEM768));
}
