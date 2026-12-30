// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Automatic renewal of the session's ID-Cert (core §9.1) against a stub of
//! `POST /idcert/renew` that issues short-lived certificates.

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Waker};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use harmony_client::chat::{RenewEvent, RenewingTokenSource, TokenSource};
use harmony_client::login::{Hsat, LoginError, renew_cert};
use harmony_core::certs::{IdCert, IdCsr, Serial, ValidityPeriod};
use harmony_core::fid::Fid;
use harmony_core::keys::SigningKey;
use harmony_core::session_id::SessionId;
use serde_json::{Value, json};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct Home {
    key: SigningKey,
    cert: IdCert,
    lifetime: u64,
    serial: AtomicU64,
    calls: AtomicU32,
    /// Answer 401 from this call on (the session was revoked).
    revoked_after: AtomicU32,
    /// That 401 is not the server's own.
    page: AtomicBool,
    /// Answer 502 (a server in trouble).
    broken: AtomicBool,
    /// Issue the certificate, but never answer (the answer is lost).
    silent: AtomicBool,
    seen: Mutex<Vec<String>>,
}

async fn renew(
    State(home): State<Arc<Home>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    let call = home.calls.fetch_add(1, Ordering::SeqCst) + 1;
    home.seen
        .lock()
        .unwrap()
        .push(headers["authorization"].to_str().unwrap().to_owned());
    if headers["authorization"] != "Bearer hsat_good"
        || call > home.revoked_after.load(Ordering::SeqCst)
    {
        // Harmony's own problem document, or the page of something in between.
        let body = if home.page.load(Ordering::SeqCst) {
            json!("Authorization Required")
        } else {
            json!({ "status": 401, "code": "unauthorized", "detail": "invalid session token" })
        };
        return Err((StatusCode::UNAUTHORIZED, Json(body)));
    }
    if home.broken.load(Ordering::SeqCst) {
        return Err((StatusCode::BAD_GATEWAY, Json(Value::Null)));
    }
    let csr = IdCsr::from_pem(body["idCsr"].as_str().unwrap()).unwrap();
    let t = now();
    let cert = IdCert::issue(
        &csr,
        &home.cert,
        &home.key,
        Serial::try_from(home.serial.fetch_add(1, Ordering::SeqCst)).unwrap(),
        ValidityPeriod {
            not_before: t,
            not_after: t + home.lifetime,
        },
        t,
    )
    .unwrap();
    if home.silent.load(Ordering::SeqCst) {
        std::future::pending::<()>().await;
    }
    Ok((
        StatusCode::CREATED,
        Json(json!({ "idCert": cert.to_pem() })),
    ))
}

struct Fixture {
    url: String,
    home: Arc<Home>,
    key: SigningKey,
    cert: IdCert,
}

/// A home server that issues certificates valid for `lifetime` seconds, and a session whose
/// first certificate was issued the same way.
async fn fixture(lifetime: u64) -> Fixture {
    let hkey = SigningKey::generate(&mut rand::rngs::OsRng);
    let csr = IdCsr::home_server("example.org", &hkey).unwrap();
    let hcert = IdCert::self_sign(
        &csr,
        &hkey,
        Serial::try_from(1).unwrap(),
        ValidityPeriod {
            not_before: now() - 7200,
            not_after: now() + 86400 * 365,
        },
    )
    .unwrap();
    let home = Arc::new(Home {
        key: hkey,
        cert: hcert,
        lifetime,
        serial: AtomicU64::new(100),
        calls: AtomicU32::new(0),
        revoked_after: AtomicU32::new(u32::MAX),
        page: AtomicBool::new(false),
        broken: AtomicBool::new(false),
        silent: AtomicBool::new(false),
        seen: Mutex::new(Vec::new()),
    });
    let app = Router::new()
        .route("/.p2/core/v1/idcert/renew", post(renew))
        .with_state(Arc::clone(&home));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let fid: Fid = "ada@example.org".parse().unwrap();
    let session: SessionId = "s1".parse().unwrap();
    let csr = IdCsr::actor(&fid, session, &key).unwrap();
    let t = now();
    let cert = IdCert::issue(
        &csr,
        &home.cert,
        &home.key,
        Serial::try_from(99).unwrap(),
        ValidityPeriod {
            not_before: t,
            not_after: t + lifetime,
        },
        t,
    )
    .unwrap();
    Fixture {
        url,
        home,
        key,
        cert,
    }
}

fn source(f: &Fixture) -> Arc<RenewingTokenSource> {
    Arc::new(RenewingTokenSource::new(
        harmony_client::tls::http_client().unwrap(),
        &f.url,
        Hsat::new("hsat_good"),
        f.key.clone(),
        f.cert.clone(),
    ))
}

#[tokio::test]
async fn renew_cert_asks_for_the_same_key_and_session_and_checks_the_answer() {
    let f = fixture(3600).await;
    let http = harmony_client::tls::http_client().unwrap();
    let new = renew_cert(&http, &f.url, &Hsat::new("hsat_good"), &f.key, &f.cert)
        .await
        .unwrap();
    assert!(new.renews(&f.cert));
    assert_eq!(new.session_id(), f.cert.session_id());
    assert_eq!(new.public_key(), &f.key.verifying_key());
    let err = renew_cert(&http, &f.url, &Hsat::new("hsat_bad"), &f.key, &f.cert)
        .await
        .unwrap_err();
    assert!(
        matches!(err, LoginError::Server { status: 401, .. }),
        "{err}"
    );
}

#[tokio::test]
async fn a_certificate_is_renewed_once_half_its_life_is_over_and_the_token_stays() {
    let f = fixture(4).await;
    let src = source(&f);
    assert_eq!(src.token().await.unwrap(), "hsat_good");
    assert_eq!(f.home.calls.load(Ordering::SeqCst), 0, "not due yet");
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(src.token().await.unwrap(), "hsat_good");
    let (key, cert) = src.identity().unwrap();
    assert!(
        cert.renews(&f.cert),
        "the identity moved to the renewed certificate"
    );
    assert_eq!(key.verifying_key(), f.key.verifying_key());
    assert_eq!(f.home.calls.load(Ordering::SeqCst), 1);
    // Several callers at once renew only once.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let (a, b, c) = tokio::join!(src.token(), src.token(), src.token());
    assert!(a.is_ok() && b.is_ok() && c.is_ok());
    assert_eq!(f.home.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn the_background_task_keeps_renewing_across_many_lifetimes() {
    let f = fixture(2).await;
    let src = source(&f);
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&events);
    let task = tokio::spawn(Arc::clone(&src).run(move |event| {
        let sink = Arc::clone(&sink);
        Box::pin(async move { sink.lock().unwrap().push(event) })
    }));
    // Over four lifetimes, so one slow round trip under load still leaves three renewals
    // (certificate times are whole seconds).
    tokio::time::sleep(Duration::from_millis(8500)).await;
    task.abort();
    let renewed: Vec<_> = events
        .lock()
        .unwrap()
        .iter()
        .filter_map(|e| match e {
            RenewEvent::Renewed(c) => Some((**c).clone()),
            _ => None,
        })
        .collect();
    assert!(
        renewed.len() >= 3,
        "{} renewals in three lifetimes",
        renewed.len()
    );
    // Never a gap: the certificate in use is always valid.
    let (_, cert) = src.identity().unwrap();
    assert!(cert.validity().not_after > now());
    assert!(cert.renews(&f.cert) || cert.serial() != f.cert.serial());
}

#[tokio::test]
async fn a_revoked_session_ends_the_task_with_one_clear_event() {
    let f = fixture(2).await;
    f.home.revoked_after.store(1, Ordering::SeqCst);
    let src = source(&f);
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&events);
    let task = tokio::spawn(Arc::clone(&src).run(move |event| {
        let sink = Arc::clone(&sink);
        Box::pin(async move { sink.lock().unwrap().push(event) })
    }));
    tokio::time::timeout(Duration::from_secs(8), task)
        .await
        .expect("the task ends")
        .unwrap();
    let events = events.lock().unwrap();
    assert!(
        matches!(events.first(), Some(RenewEvent::Renewed(_))),
        "{events:?}"
    );
    assert!(
        matches!(events.last(), Some(RenewEvent::SessionEnded(_))),
        "{events:?}"
    );
}

/// Q2: a proxy that refuses the renewal does not end the session.
#[tokio::test]
async fn a_refusal_that_is_not_the_servers_own_is_retried() {
    let f = fixture(2).await;
    f.home.page.store(true, Ordering::SeqCst);
    f.home.revoked_after.store(0, Ordering::SeqCst);
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&events);
    let task = tokio::spawn(source(&f).run(move |event| {
        let sink = Arc::clone(&sink);
        Box::pin(async move { sink.lock().unwrap().push(event) })
    }));
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(!task.is_finished());
    task.abort();
    let events = events.lock().unwrap();
    assert!(
        matches!(events.first(), Some(RenewEvent::Failed(_))),
        "{events:?}"
    );
    assert!(events.iter().all(|e| matches!(e, RenewEvent::Failed(_))));
}

#[tokio::test]
async fn a_network_failure_is_retried_and_does_not_end_the_session() {
    let f = fixture(2).await;
    // Nothing listens there: every attempt fails like a network outage.
    let src = Arc::new(
        RenewingTokenSource::new(
            harmony_client::tls::http_client().unwrap(),
            "http://localhost:1",
            Hsat::new("hsat_good"),
            f.key.clone(),
            f.cert.clone(),
        )
        .with_retry(Duration::from_millis(200)),
    );
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&events);
    let task = tokio::spawn(Arc::clone(&src).run(move |event| {
        let sink = Arc::clone(&sink);
        Box::pin(async move { sink.lock().unwrap().push(event) })
    }));
    tokio::time::sleep(Duration::from_millis(2600)).await;
    assert!(
        !task.is_finished(),
        "an outage is not the end of the session"
    );
    task.abort();
    let failures = events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| matches!(e, RenewEvent::Failed(_)))
        .count();
    assert!(failures >= 2, "retried: {failures}");
    // The old token still works for requests meanwhile.
    assert_eq!(src.token().await.unwrap(), "hsat_good");
}

/// R6: after a renewal that just failed, the task waits; it does not spin (the browser has one
/// thread, which a spinning task never gives back).
#[test]
fn a_renewal_that_just_failed_does_not_make_the_task_spin() {
    let (done, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (f, src) = rt.block_on(async {
            let f = fixture(4).await;
            f.home.broken.store(true, Ordering::SeqCst);
            let src = source(&f);
            tokio::time::sleep(Duration::from_millis(2500)).await;
            src.token().await.unwrap(); // the renewal fails
            (f, src)
        });
        // One poll by hand, outside of Tokio's tasks and their budget, as in the browser: a
        // task that loops without waiting never returns from it.
        let _timers = rt.enter();
        let mut task = std::pin::pin!(src.run(|_| Box::pin(async {})));
        let pending = task
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending();
        done.send((pending, f.home.calls.load(Ordering::SeqCst)))
            .unwrap();
    });
    let (pending, calls) = wait
        .recv_timeout(Duration::from_secs(10))
        .expect("the task yields");
    assert!(pending);
    assert_eq!(calls, 1, "one attempt, then a pause");
}

/// A phone that stops the app loses the answer to a renewal. Every request waits for one that is
/// due: they go on with the old certificate, which stays valid, and the renewal is made up for.
#[tokio::test]
async fn a_renewal_without_an_answer_holds_requests_up_for_a_moment_only() {
    let f = fixture(60).await;
    let session: SessionId = "s1".parse().unwrap();
    let csr = IdCsr::actor(&"ada@example.org".parse().unwrap(), session, &f.key).unwrap();
    // More than half of its life is over, and it is still valid for a while.
    let validity = ValidityPeriod {
        not_before: now() - 3600,
        not_after: now() + 3000,
    };
    let serial = Serial::try_from(98).unwrap();
    let old = IdCert::issue(&csr, &f.home.cert, &f.home.key, serial, validity, now()).unwrap();
    let src = RenewingTokenSource::new(
        harmony_client::tls::http_client().unwrap(),
        &f.url,
        Hsat::new("hsat_good"),
        f.key.clone(),
        old.clone(),
    )
    .with_retry(Duration::from_secs(1));

    f.home.silent.store(true, Ordering::SeqCst);
    let (a, b) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(src.token(), src.token())
    })
    .await
    .expect("the requests wait for the lost answer");
    assert_eq!(
        (a.unwrap().as_str(), b.unwrap().as_str()),
        ("hsat_good", "hsat_good")
    );
    assert_eq!(
        f.home.calls.load(Ordering::SeqCst),
        1,
        "one attempt for both"
    );
    assert_eq!(
        src.cert().serial(),
        old.serial(),
        "the old one is still used"
    );

    f.home.silent.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    src.token().await.unwrap();
    assert_eq!(f.home.calls.load(Ordering::SeqCst), 2);
    assert!(src.cert().renews(&old), "the renewal is made up for");
    assert_eq!(src.cert().serial(), src.identity().unwrap().1.serial());
}
