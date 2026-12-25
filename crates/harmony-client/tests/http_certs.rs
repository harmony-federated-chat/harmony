// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `HttpCertResolver` against a stub of a home server's certificate routes.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{Path, State};
use axum::routing::get;
use axum::{Json, Router};
use harmony_client::certs::HttpCertResolver;
use harmony_core::certs::{IdCert, IdCsr, Serial, ValidityPeriod};
use harmony_core::fid::Fid;
use harmony_core::keys::SigningKey;
use harmony_core::message::CacheValidity;
use harmony_core::session_id::SessionId;
use harmony_e2ee::{CertResolver, Lookup};
use serde_json::{Value, json};

const DOMAIN: &str = "example.org";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct Stub {
    server: Value,
    actors: Value,
    hits: AtomicUsize,
}

fn bundle(cert: &IdCert, cache: &CacheValidity) -> Value {
    let mut v = serde_json::to_value(cache).unwrap();
    v["idCert"] = json!(cert.to_pem());
    v
}

struct Fixture {
    home_cert: IdCert,
    home_key: SigningKey,
}

impl Fixture {
    fn new() -> Self {
        let home_key = SigningKey::generate(&mut rand::rngs::OsRng);
        let csr = IdCsr::home_server(DOMAIN, &home_key).unwrap();
        let validity = ValidityPeriod {
            not_before: now() - 7200,
            not_after: now() + 365 * 86400,
        };
        let home_cert =
            IdCert::self_sign(&csr, &home_key, Serial::try_from(1).unwrap(), validity).unwrap();
        Self {
            home_cert,
            home_key,
        }
    }

    #[allow(clippy::unused_self)]
    fn cache(&self, cert: &IdCert, signer: &SigningKey, invalidated: Option<u64>) -> CacheValidity {
        CacheValidity::sign(cert.serial(), now() - 60, now() + 600, invalidated, signer)
    }

    fn actor(&self, fid: &str, session: &str, issuer_key: &SigningKey) -> IdCert {
        let key = SigningKey::generate(&mut rand::rngs::OsRng);
        let csr = IdCsr::actor(
            &fid.parse::<Fid>().unwrap(),
            session.parse::<SessionId>().unwrap(),
            &key,
        )
        .unwrap();
        IdCert::issue(
            &csr,
            &self.home_cert,
            issuer_key,
            Serial::try_from(1000).unwrap(),
            ValidityPeriod {
                not_before: now() - 3600,
                not_after: now() + 30 * 86400,
            },
            now(),
        )
        .unwrap()
    }

    fn server_bundle(&self) -> Value {
        bundle(
            &self.home_cert,
            &self.cache(&self.home_cert, &self.home_key, None),
        )
    }
}

async fn serve(stub: Stub) -> (String, Arc<Stub>) {
    let stub = Arc::new(stub);
    let app = Router::new()
        .route(
            "/.p2/core/v1/idcert/server",
            get(|State(s): State<Arc<Stub>>| async move {
                s.hits.fetch_add(1, Ordering::SeqCst);
                Json(s.server.clone())
            }),
        )
        .route(
            "/.p2/core/v1/idcert/actor/{fid}",
            get(
                |State(s): State<Arc<Stub>>, Path(_fid): Path<String>| async move {
                    s.hits.fetch_add(1, Ordering::SeqCst);
                    Json(s.actors.clone())
                },
            ),
        )
        .with_state(Arc::clone(&stub));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, stub)
}

async fn settled(
    resolver: &HttpCertResolver,
    fid: &Fid,
    session: &SessionId,
) -> Lookup<harmony_e2ee::SessionCerts> {
    let updated = resolver.updated();
    for _ in 0..50 {
        match resolver.session_certs(fid, session) {
            Lookup::Pending => {
                let _ = tokio::time::timeout(Duration::from_millis(200), updated.notified()).await;
            }
            other => return other,
        }
    }
    panic!("still pending");
}

#[tokio::test]
async fn certificates_are_fetched_verified_and_cached() {
    let f = Fixture::new();
    let cert = f.actor("ada@example.org", "s1", &f.home_key);
    let (url, stub) = serve(Stub {
        server: f.server_bundle(),
        actors: json!({ "certs": [bundle(&cert, &f.cache(&cert, &f.home_key, None))] }),
        hits: AtomicUsize::new(0),
    })
    .await;
    let resolver = HttpCertResolver::new(harmony_client::tls::http_client().unwrap())
        .with_server(DOMAIN, &url);
    let (fid, session) = ("ada@example.org".parse().unwrap(), "s1".parse().unwrap());
    assert!(matches!(
        resolver.session_certs(&fid, &session),
        Lookup::Pending
    ));
    let Lookup::Found(certs) = settled(&resolver, &fid, &session).await else {
        panic!("not found");
    };
    assert_eq!(certs.certs.len(), 1);
    assert_eq!(certs.certs[0].serial(), cert.serial());
    assert_eq!(certs.home_server.serial(), f.home_cert.serial());
    assert!(certs.revoked_at.is_none());
    let hits = stub.hits.load(Ordering::SeqCst);
    assert!(matches!(
        resolver.session_certs(&fid, &session),
        Lookup::Found(_)
    ));
    assert_eq!(stub.hits.load(Ordering::SeqCst), hits, "served from cache");
}

#[tokio::test]
async fn a_forged_cache_signature_is_rejected() {
    let f = Fixture::new();
    let cert = f.actor("ada@example.org", "s1", &f.home_key);
    let forger = SigningKey::generate(&mut rand::rngs::OsRng);
    let (url, _) = serve(Stub {
        server: f.server_bundle(),
        actors: json!({ "certs": [bundle(&cert, &f.cache(&cert, &forger, None))] }),
        hits: AtomicUsize::new(0),
    })
    .await;
    let resolver = HttpCertResolver::new(harmony_client::tls::http_client().unwrap())
        .with_server(DOMAIN, &url);
    let (fid, session) = ("ada@example.org".parse().unwrap(), "s1".parse().unwrap());
    assert!(matches!(
        settled(&resolver, &fid, &session).await,
        Lookup::NotFound
    ));
}

#[tokio::test]
async fn a_certificate_not_issued_by_the_home_server_is_rejected() {
    let f = Fixture::new();
    let impostor = Fixture::new();
    let cert = impostor.actor("ada@example.org", "s1", &impostor.home_key);
    let (url, _) = serve(Stub {
        server: f.server_bundle(),
        actors: json!({ "certs": [bundle(&cert, &impostor.cache(&cert, &impostor.home_key, None))] }),
        hits: AtomicUsize::new(0),
    })
    .await;
    let resolver = HttpCertResolver::new(harmony_client::tls::http_client().unwrap())
        .with_server(DOMAIN, &url);
    let (fid, session) = ("ada@example.org".parse().unwrap(), "s1".parse().unwrap());
    assert!(matches!(
        settled(&resolver, &fid, &session).await,
        Lookup::NotFound
    ));
}

#[tokio::test]
async fn other_sessions_are_not_found_and_invalidated_ones_are_revoked() {
    let f = Fixture::new();
    let cert = f.actor("ada@example.org", "s1", &f.home_key);
    let revoked_at = now() - 10;
    let (url, _) = serve(Stub {
        server: f.server_bundle(),
        actors: json!({ "certs": [bundle(&cert, &f.cache(&cert, &f.home_key, Some(revoked_at)))] }),
        hits: AtomicUsize::new(0),
    })
    .await;
    let resolver = HttpCertResolver::new(harmony_client::tls::http_client().unwrap())
        .with_server(DOMAIN, &url);
    let fid: Fid = "ada@example.org".parse().unwrap();
    let other: SessionId = "s2".parse().unwrap();
    assert!(matches!(
        settled(&resolver, &fid, &other).await,
        Lookup::NotFound
    ));
    let s1: SessionId = "s1".parse().unwrap();
    let Lookup::Found(certs) = settled(&resolver, &fid, &s1).await else {
        panic!("not found");
    };
    assert_eq!(certs.revoked_at, Some(revoked_at * 1000));
}

#[tokio::test]
async fn an_unreachable_server_stays_open_not_unknown() {
    let resolver = HttpCertResolver::new(harmony_client::tls::http_client().unwrap())
        .with_server(DOMAIN, "http://localhost:1");
    let (fid, session): (Fid, SessionId) =
        ("ada@example.org".parse().unwrap(), "s1".parse().unwrap());
    assert!(matches!(
        resolver.session_certs(&fid, &session),
        Lookup::Pending
    ));
    let updated = resolver.updated();
    let _ = tokio::time::timeout(Duration::from_secs(5), updated.notified()).await;
    // A failed fetch is retried later, not remembered as "no such certificate".
    assert!(matches!(
        resolver.session_certs(&fid, &session),
        Lookup::Pending
    ));
}

/// A ported server name (core §3.1) is reached at `domain:port`, not at the bare domain: an
/// actor of `example.org:8443` is fetched from the server registered for that host.
#[tokio::test]
async fn an_actor_of_a_ported_server_is_fetched_from_that_port() {
    let f = Fixture::new();
    let cert = f.actor("ada@example.org:8443", "s1", &f.home_key);
    let (url, _stub) = serve(Stub {
        server: f.server_bundle(),
        actors: json!({ "certs": [bundle(&cert, &f.cache(&cert, &f.home_key, None))] }),
        hits: AtomicUsize::new(0),
    })
    .await;
    let resolver = HttpCertResolver::new(harmony_client::tls::http_client().unwrap())
        .with_server(DOMAIN, "http://localhost:1")
        .with_server("example.org:8443", &url);
    let (fid, session) = (
        "ada@example.org:8443".parse().unwrap(),
        "s1".parse().unwrap(),
    );
    let Lookup::Found(certs) = settled(&resolver, &fid, &session).await else {
        panic!("not found");
    };
    assert_eq!(certs.certs[0].serial(), cert.serial());
}

/// Q1: a server that never answers costs a caller that waits a moment once, not ten seconds
/// for every question.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_server_does_not_hold_up_a_blocking_resolver() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    let resolver = HttpCertResolver::new(harmony_client::tls::http_client().unwrap())
        .with_server("silent.example", &url)
        .blocking();
    let began = std::time::Instant::now();
    for n in 0..5 {
        let fid = "bob@silent.example".parse().unwrap();
        let session = format!("s{n}").parse().unwrap();
        assert!(matches!(
            resolver.session_certs(&fid, &session),
            Lookup::Pending
        ));
    }
    let took = began.elapsed();
    assert!(took < Duration::from_secs(5), "waited {took:?}");
}

/// T4: many sessions of a server that never answers do not take the places of the others.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_server_leaves_places_for_the_others() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    // Counts what it is asked, and answers 404.
    let asked = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&asked);
    let app = Router::new().fallback(move || {
        count.fetch_add(1, Ordering::SeqCst);
        async { axum::http::StatusCode::NOT_FOUND }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let healthy = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let resolver = HttpCertResolver::new(harmony_client::tls::http_client().unwrap())
        .with_server("silent.example", &silent)
        .with_server("healthy.example", &healthy);
    let fid: Fid = "bob@silent.example".parse().unwrap();
    for n in 0..100 {
        let session: SessionId = format!("s{n}").parse().unwrap();
        assert!(matches!(
            resolver.session_certs(&fid, &session),
            Lookup::Pending
        ));
    }
    let fid: Fid = "carol@healthy.example".parse().unwrap();
    let session: SessionId = "s".parse().unwrap();
    let _ = resolver.session_certs(&fid, &session);
    tokio::time::timeout(Duration::from_secs(5), async {
        while asked.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the healthy server is asked while the silent one hangs");
}

/// After [`CertResolver::forget_approvals`] neither the copy nor the answer to a question from
/// before it is used.
#[tokio::test(flavor = "multi_thread")]
async fn forgotten_approvals_are_asked_for_anew() {
    let asked = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&asked);
    let key = SigningKey::from_test_seed([9; 32]);
    let app = Router::new().route(
        "/.p2/harmony-chat/v0/approvals/{fid}",
        get(move || {
            let n = count.fetch_add(1, Ordering::SeqCst);
            let st = harmony_e2ee::approval::ApprovalStatement::sign(
                &key,
                "alice@example.org",
                harmony_e2ee::approval::ApprovalKind::Root,
                Some("s1"),
                &key.verifying_key(),
                "first_device",
                n as u64,
            )
            .unwrap();
            async move {
                // The second answer is slow.
                if n == 1 {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                }
                Json(json!({ "items": [st] }))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let resolver = HttpCertResolver::new(harmony_client::tls::http_client().unwrap())
        .with_server(DOMAIN, &url);
    let fid: Fid = "alice@example.org".parse().unwrap();
    let session: SessionId = "s1".parse().unwrap();
    let answer = async || {
        for _ in 0..100 {
            if let Lookup::Found(st) = resolver.approvals(&fid, &session) {
                return st.approvals[0].issued_at;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("no answer");
    };
    assert_eq!(answer().await, 0);
    assert_eq!(answer().await, 0, "a copy");
    resolver.forget_approvals(&fid);
    assert_eq!(resolver.approvals(&fid, &session), Lookup::Pending);
    while asked.load(Ordering::SeqCst) < 2 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Forgotten again while the second question is under way: its answer comes too late.
    resolver.forget_approvals(&fid);
    assert_eq!(answer().await, 2);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(answer().await, 2);
}

/// Questions for the marks of messages stand in line, a few of a domain at a time, and nobody is
/// told of the answers; but whoever needs one of them is not kept waiting, and is told.
#[tokio::test(flavor = "multi_thread")]
async fn questions_for_marks_stand_in_line() {
    let (now, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (n, m) = (Arc::clone(&now), Arc::clone(&most));
    let app = Router::new().route(
        "/.p2/harmony-chat/v0/approvals/{fid}",
        get(move || {
            let (n, m) = (Arc::clone(&n), Arc::clone(&m));
            async move {
                m.fetch_max(n.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(200)).await;
                n.fetch_sub(1, Ordering::SeqCst);
                Json(json!({ "items": [] }))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let resolver = HttpCertResolver::new(harmony_client::tls::http_client().unwrap())
        .with_server(DOMAIN, &url);
    let updated = resolver.updated();
    let session: SessionId = "s1".parse().unwrap();
    let fid = |i: usize| format!("u{i}@example.org").parse::<Fid>().unwrap();
    for i in 0..40 {
        assert_eq!(resolver.ask_approvals(&fid(i), &session), Lookup::Pending);
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let quiet = tokio::time::timeout(Duration::from_millis(500), updated.notified()).await;
    assert!(quiet.is_err(), "nobody waits for these");
    assert!(most.load(Ordering::SeqCst) <= 6, "{most:?}");
    // The last one in line is wanted now.
    let started = std::time::Instant::now();
    assert_eq!(resolver.approvals(&fid(39), &session), Lookup::Pending);
    updated.notified().await;
    assert!(started.elapsed() < Duration::from_millis(600));
    assert!(resolver.known_approvals(&fid(39)).is_some());
    for _ in 0..100 {
        if (0..40).all(|i| resolver.known_approvals(&fid(i)).is_some()) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("not all were asked");
}
