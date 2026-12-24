// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a foreign server can make this one spend (`HttpPeers`, over real HTTPS): an answer is
//! read only up to the limit, and fetches to one server run a few at a time without holding up
//! those to others.

use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use harmony_server::config::FederationConfig;
use harmony_server::federation::{HttpPeers, PeerError, Peers};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

type Tls = StreamOwned<ServerConnection, std::net::TcpStream>;

/// A TLS server on a free port of localhost that answers every request with `answer`; returns
/// its domain and its certificate.
fn stub(answer: impl Fn(&mut Tls) + Send + Sync + 'static) -> (String, String) {
    stub_as("localhost", answer)
}

/// Like [`stub`], known by `name`.
fn stub_as(name: &str, answer: impl Fn(&mut Tls) + Send + Sync + 'static) -> (String, String) {
    harmony_server::tls::install_crypto_provider();
    let key = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
    let config = Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(key.cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.signing_key.serialize_der())),
            )
            .unwrap(),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let domain = format!("{name}:{}", listener.local_addr().unwrap().port());
    let answer = Arc::new(answer);
    thread::spawn(move || {
        for tcp in listener.incoming() {
            let Ok(tcp) = tcp else { break };
            let (config, answer) = (config.clone(), answer.clone());
            thread::spawn(move || {
                let mut tls = StreamOwned::new(ServerConnection::new(config).unwrap(), tcp);
                let mut buf = [0_u8; 2048];
                while tls.read(&mut buf).is_ok_and(|n| n > 0) {
                    answer(&mut tls);
                }
            });
        }
    });
    (domain, key.cert.pem())
}

/// A client that trusts the stubs.
fn peers(certificates: &[&str]) -> Arc<HttpPeers> {
    let dir = tempfile::tempdir().unwrap();
    let ca_file = dir.path().join("ca.pem");
    std::fs::write(&ca_file, certificates.concat()).unwrap();
    let config = FederationConfig {
        ca_file: Some(ca_file),
        allow_private_addresses: true,
        ..FederationConfig::default()
    };
    Arc::new(HttpPeers::new(&config).unwrap())
}

fn not_found(tls: &mut Tls) {
    let _ = write!(tls, "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n");
    let _ = tls.flush();
}

#[tokio::test]
async fn an_answer_without_a_length_is_cut_off_at_the_limit() {
    let (domain, certificate) = stub(|tls| {
        let _ = write!(tls, "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n");
        let chunk = vec![b' '; 64 * 1024];
        for _ in 0..32 {
            let _ = write!(tls, "{:x}\r\n", chunk.len());
            let _ = tls.write_all(&chunk);
            let _ = write!(tls, "\r\n");
        }
        let _ = tls.flush();
        // The answer never ends.
        thread::sleep(Duration::from_secs(60));
    });
    let error = peers(&[&certificate])
        .server_cert(&domain)
        .await
        .unwrap_err();
    assert!(
        matches!(&error, PeerError::Invalid(why) if why == "answer too large"),
        "{error:?}"
    );
}

/// 500 approvals and 50 revocations are some 6 MB: a list that long must get through, or the
/// revocations in it would be lost with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_long_list_of_device_approvals_gets_through() {
    for (megabytes, fits) in [(7, true), (9, false)] {
        let asked = AtomicUsize::new(0);
        let (domain, certificate) = stub(move |tls| {
            // First the `.well-known` document, which this server does not have.
            if asked.fetch_add(1, Ordering::SeqCst) == 0 {
                return not_found(tls);
            }
            let body = format!("{{\"items\":[\"{}\"]}}", "x".repeat(megabytes << 20));
            let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
            let _ = tls.write_all(head.as_bytes());
            let _ = tls.write_all(body.as_bytes());
            let _ = tls.flush();
        });
        let fid = format!("alice@{domain}").parse().unwrap();
        let answer = peers(&[&certificate]).device_approvals(&fid).await;
        assert_eq!(answer.is_ok(), fits, "{:?}", answer.err());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_slow_server_gets_few_fetches_at_a_time_and_holds_up_no_other() {
    let (running, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (now, high) = (running.clone(), most.clone());
    let (slow, slow_certificate) = stub(move |tls| {
        high.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
        thread::sleep(Duration::from_millis(400));
        now.fetch_sub(1, Ordering::SeqCst);
        not_found(tls);
    });
    // Another domain: ports of one domain share its places.
    let (quick, quick_certificate) = stub_as("127.0.0.1", not_found);
    let peers = peers(&[&slow_certificate, &quick_certificate]);
    let waiting: Vec<_> = (0..10)
        .map(|_| {
            let (peers, slow) = (peers.clone(), slow.clone());
            tokio::spawn(async move { peers.server_cert(&slow).await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let start = Instant::now();
    assert!(matches!(
        peers.server_cert(&quick).await,
        Err(PeerError::NotFound)
    ));
    assert!(start.elapsed() < Duration::from_millis(400));
    for task in waiting {
        assert!(matches!(task.await.unwrap(), Err(PeerError::NotFound)));
    }
    assert!(most.load(Ordering::SeqCst) <= 4, "{most:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn many_ports_of_one_domain_do_not_take_the_places_of_others() {
    let hang = |_: &mut Tls| thread::sleep(Duration::from_secs(30));
    let slow: Vec<_> = (0..16).map(|_| stub(hang)).collect();
    let (quick, quick_certificate) = stub_as("127.0.0.1", not_found);
    let mut certificates: Vec<&str> = slow.iter().map(|(_, cert)| cert.as_str()).collect();
    certificates.push(&quick_certificate);
    let peers = peers(&certificates);
    for (domain, _) in &slow {
        for _ in 0..4 {
            let (peers, domain) = (peers.clone(), domain.clone());
            tokio::spawn(async move { peers.server_cert(&domain).await });
        }
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let start = Instant::now();
    assert!(matches!(
        peers.server_cert(&quick).await,
        Err(PeerError::NotFound)
    ));
    assert!(start.elapsed() < Duration::from_secs(2));
}
