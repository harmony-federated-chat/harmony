// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `HttpPeers::redirect_of` and `api_base` over real HTTPS against a stub home server (core
//! §12.2.1, §5.2): the target of a redirect, "no redirect", a server that is down, and an API
//! base published in the `.well-known` document.
//!
//! FIDs carry no port, so the stub home server must be `localhost:443`. In the dev container that
//! works; where the port cannot be bound the test skips itself.

use std::io::{Read, Write};
use std::sync::Arc;
use std::thread;

use harmony_core::fid::Fid;
use harmony_server::config::FederationConfig;
use harmony_server::federation::{HttpPeers, PeerError, Peers};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

/// A TLS server on localhost answering by path; returns its `localhost:port` and a CA file.
fn stub(
    answer: impl Fn(&str) -> (u16, String) + Send + Sync + 'static,
) -> Option<(tempfile::TempDir, std::path::PathBuf)> {
    harmony_server::tls::install_crypto_provider();
    let key = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let ca_file = dir.path().join("ca.pem");
    std::fs::write(&ca_file, key.cert.pem()).unwrap();
    let config = Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(key.cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.signing_key.serialize_der())),
            )
            .unwrap(),
    );
    let Ok(listener) = std::net::TcpListener::bind("127.0.0.1:443") else {
        eprintln!("skipped: cannot bind 127.0.0.1:443");
        return None;
    };
    let answer = Arc::new(answer);
    thread::spawn(move || {
        for tcp in listener.incoming() {
            let Ok(tcp) = tcp else { break };
            let (config, answer) = (config.clone(), answer.clone());
            // One thread per connection; the client may keep it open for the next request.
            thread::spawn(move || {
                let mut tls = StreamOwned::new(ServerConnection::new(config).unwrap(), tcp);
                let mut buf = [0_u8; 2048];
                while let Ok(n) = tls.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
                    let (status, body) = answer(&path);
                    let _ = write!(
                        tls,
                        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = tls.flush();
                }
            });
        }
    });
    Some((dir, ca_file))
}

fn peers(ca_file: std::path::PathBuf) -> HttpPeers {
    HttpPeers::new(&FederationConfig {
        ca_file: Some(ca_file),
        allow_private_addresses: true,
        ..FederationConfig::default()
    })
    .unwrap()
}

#[tokio::test]
async fn redirect_of_and_api_base_work_over_https() {
    let well_known = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let published = well_known.clone();
    let Some((_dir, ca)) = stub(move |path| {
        if path.starts_with("/.well-known/polyproto-core") {
            if published.load(std::sync::atomic::Ordering::SeqCst) {
                (200, r#"{"api":"api.example.net/p2"}"#.to_owned())
            } else {
                (404, String::new())
            }
        } else if path.contains("/redirect/old@") {
            (
                200,
                r#"{"source":"old@localhost","target":"new@b.test","permanent":false}"#.to_owned(),
            )
        } else if path.contains("/redirect/none@") {
            (404, String::new())
        } else {
            (503, String::new())
        }
    }) else {
        return;
    };
    let old: Fid = "old@localhost".parse().unwrap();
    let none: Fid = "none@localhost".parse().unwrap();
    let broken: Fid = "broken@localhost".parse().unwrap();
    let plain = peers(ca.clone());
    assert_eq!(
        plain.redirect_of(&old).await.unwrap(),
        Some("new@b.test".parse().unwrap())
    );
    assert_eq!(plain.redirect_of(&none).await.unwrap(), None);
    assert!(matches!(
        plain.redirect_of(&broken).await,
        Err(PeerError::Unreachable(_))
    ));
    assert_eq!(
        plain.api_base("localhost").await.unwrap(),
        "https://localhost/.p2/core/v1"
    );
    // A server that publishes its API elsewhere (a fresh client, as discovery is cached).
    well_known.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        peers(ca).api_base("localhost").await.unwrap(),
        "https://api.example.net/p2/v1"
    );
}
