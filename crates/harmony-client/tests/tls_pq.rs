// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Native TLS offers post-quantum key exchange: against a local server that
//! accepts only the hybrid `X25519MLKEM768` group, both HTTPS (`reqwest`) and
//! `wss://` (`RootedConnector`) connections succeed, and the server saw that
//! group.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc;
use std::thread;

use harmony_client::gateway::{Connection, Connector, Frame, RootedConnector};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{NamedGroup, ServerConfig, ServerConnection, StreamOwned};

/// A TLS server whose only key exchange group is `X25519MLKEM768`.
struct PqOnlyServer {
    port: u16,
    ca_file: PathBuf,
    /// The group negotiated by each accepted connection.
    groups: mpsc::Receiver<Option<NamedGroup>>,
}

#[derive(Clone, Copy)]
enum Speak {
    Http,
    WebSocket,
}

fn spawn_server(speak: Speak) -> PqOnlyServer {
    let key = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let dir = std::env::temp_dir().join(format!("harmony-tls-pq-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let ca_file = dir.join("ca.pem");
    std::fs::write(&ca_file, key.cert.pem()).unwrap();

    let provider = CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    };
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(key.cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.signing_key.serialize_der())),
        )
        .unwrap();
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, groups) = mpsc::channel();
    thread::spawn(move || {
        for tcp in listener.incoming() {
            let Ok(tcp) = tcp else { break };
            let conn = ServerConnection::new(config.clone()).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            let mut hello = [0_u8; 1];
            // Reading drives the handshake; a failed handshake reports no group.
            if tls.read(&mut hello).is_err() {
                let _ = tx.send(None);
                continue;
            }
            let group = tls
                .conn
                .negotiated_key_exchange_group()
                .map(rustls::crypto::SupportedKxGroup::name);
            let _ = tx.send(group);
            serve(speak, tls, hello[0]);
        }
    });
    PqOnlyServer {
        port,
        ca_file,
        groups,
    }
}

fn serve(speak: Speak, mut tls: StreamOwned<ServerConnection, TcpStream>, first: u8) {
    match speak {
        Speak::Http => {
            // Drain the request head, answer 404 with an empty body.
            let mut seen = vec![first];
            let mut buf = [0_u8; 512];
            while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                match tls.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => seen.extend_from_slice(&buf[..n]),
                }
            }
            let _ = tls.write_all(
                b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            );
            let _ = tls.flush();
        }
        Speak::WebSocket => {
            // The byte already read belongs to the HTTP upgrade request; replay it.
            let replay = Replay {
                first: Some(first),
                inner: tls,
            };
            if let Ok(mut ws) = tokio_tungstenite::tungstenite::accept(replay) {
                let _ = ws.send(tokio_tungstenite::tungstenite::Message::text("hello"));
                let _ = ws.flush();
                let _ = ws.read();
            }
        }
    }
}

struct Replay<T> {
    first: Option<u8>,
    inner: T,
}

impl<T: Read> Read for Replay<T> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let (Some(b), Some(slot)) = (self.first.take(), buf.first_mut()) {
            *slot = b;
            return Ok(1);
        }
        self.inner.read(buf)
    }
}

impl<T: Write> Write for Replay<T> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[tokio::test]
async fn https_negotiates_x25519mlkem768() {
    let server = spawn_server(Speak::Http);
    let client = harmony_client::tls::client_with_roots(Some(&server.ca_file)).unwrap();
    let response = client
        .get(format!("https://localhost:{}/", server.port))
        .send()
        .await
        .expect("handshake with a PQ-only server");
    assert_eq!(response.status(), 404);
    assert_eq!(
        server.groups.recv().unwrap(),
        Some(NamedGroup::X25519MLKEM768)
    );
}

#[tokio::test]
async fn wss_negotiates_x25519mlkem768() {
    let server = spawn_server(Speak::WebSocket);
    let connector = RootedConnector::new(Some(&server.ca_file)).unwrap();
    let mut conn = connector
        .connect(&format!("wss://localhost:{}/", server.port))
        .await
        .expect("handshake with a PQ-only server");
    assert!(matches!(conn.recv().await, Frame::Text(t) if t == "hello"));
    assert_eq!(
        server.groups.recv().unwrap(),
        Some(NamedGroup::X25519MLKEM768)
    );
}

#[tokio::test]
async fn wss_without_extra_roots_still_offers_the_hybrid_group() {
    // The server's certificate is not in the built-in roots. The connection must fail on the
    // certificate (after the key exchange agreed on the hybrid group), not on the handshake.
    let server = spawn_server(Speak::WebSocket);
    let connector = RootedConnector::new(None).unwrap();
    let Err(err) = connector
        .connect(&format!("wss://localhost:{}/", server.port))
        .await
    else {
        panic!("an unknown certificate must be refused")
    };
    let err = err.to_string();
    assert!(err.contains("UnknownIssuer"), "{err}");
    assert!(!err.contains("HandshakeFailure"), "{err}");
}
