// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Which sessions count as ended, against a stub that keeps certificates as a server does.

use std::sync::atomic::AtomicUsize;

use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use harmony_core::certs::{Serial, ValidityPeriod};
use serde_json::json;

use super::*;

const DAY: u64 = 86400;
const FID: &str = "ada@example.org";

struct Stub {
    home: IdCert,
    key: SigningKey,
    /// The certificates of the session, and when each was given up.
    certs: Vec<(IdCert, Option<u64>)>,
    asked: AtomicUsize,
}

impl Stub {
    fn bundle(&self, cert: &IdCert, at: u64, given_up: Option<u64>) -> Value {
        // The window of the information is short, however long the certificate is valid.
        let cache = CacheValidity::sign(cert.serial(), at, at + 600, given_up, &self.key);
        let mut v = serde_json::to_value(cache).unwrap();
        v["idCert"] = json!(cert.to_pem());
        v
    }

    fn actor(&self, at: Option<u64>) -> Value {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let when = at.unwrap_or_else(now_secs);
        let certs: Vec<Value> = (self.certs.iter())
            .filter(|(cert, given_up)| {
                let valid = cert.validity();
                (valid.not_before..=valid.not_after).contains(&when)
                    && (at.is_some() || given_up.is_none())
            })
            .map(|(cert, given_up)| self.bundle(cert, when, *given_up))
            .collect();
        json!({ "certs": certs })
    }
}

/// Whether a session that was approved `since` seconds ago has ended, and how often the server
/// was asked. Each of `certs`: from, until and given up, in seconds before now.
async fn ended(since: u64, certs: &[(u64, i64, Option<u64>)]) -> (bool, usize) {
    let now = now_secs();
    let key = SigningKey::from_test_seed([1; 32]);
    let validity = ValidityPeriod {
        not_before: now - 1000 * DAY,
        not_after: now + 1000 * DAY,
    };
    let csr = IdCsr::home_server("example.org", &key).unwrap();
    let home = IdCert::self_sign(&csr, &key, Serial::try_from(1).unwrap(), validity).unwrap();
    let (fid, session): (Fid, SessionId) = (FID.parse().unwrap(), "s1".parse().unwrap());
    let certs = (certs.iter().zip(2u8..))
        .map(|((from, until, given_up), n)| {
            let csr =
                IdCsr::actor(&fid, session.clone(), &SigningKey::from_test_seed([n; 32])).unwrap();
            let validity = ValidityPeriod {
                not_before: now - from,
                not_after: now.checked_add_signed(-until).unwrap(),
            };
            let serial = Serial::try_from(u64::from(n)).unwrap();
            let cert =
                IdCert::issue(&csr, &home, &key, serial, validity, validity.not_before).unwrap();
            (cert, given_up.map(|t| now - t))
        })
        .collect();
    let stub = Arc::new(Stub {
        home,
        key,
        certs,
        asked: AtomicUsize::new(0),
    });
    let app = Router::new()
        .route(
            "/.p2/core/v1/idcert/server",
            get(|State(s): State<Arc<Stub>>| async move {
                Json(s.bundle(&s.home, now_secs() - 1, None))
            }),
        )
        .route(
            "/.p2/core/v1/idcert/actor/{fid}",
            get(
                |State(s): State<Arc<Stub>>, Query(q): Query<HashMap<String, u64>>| async move {
                    Json(s.actor(q.get("timestamp").copied()))
                },
            ),
        )
        .with_state(Arc::clone(&stub));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let resolver =
        HttpCertResolver::new(crate::tls::http_client().unwrap()).with_server("example.org", &url);
    let answer = resolver
        .session_was_ended(&fid, &session, now - since)
        .await
        .unwrap();
    (answer, stub.asked.load(Ordering::SeqCst))
}

const AHEAD: i64 = -30 * 86400;

#[tokio::test]
async fn a_session_that_ended_long_ago_is_told_with_few_questions() {
    for ago in [2, 30, 3600, 20 * DAY] {
        let (answer, asked) = ended(ago + 60, &[(ago + 70, AHEAD, Some(ago))]).await;
        assert!(answer, "ended {ago} s ago");
        assert!(
            asked <= 3,
            "{asked} questions about one that ended {ago} s ago"
        );
    }
}

#[tokio::test]
async fn one_that_ended_in_the_second_of_its_approval_or_before_has_ended() {
    assert!(ended(500, &[(600, AHEAD, Some(500))]).await.0);
    // The clock of the device that approved it was ahead.
    assert!(ended(500, &[(600, AHEAD, Some(510))]).await.0);
}

#[tokio::test]
async fn one_that_was_signed_out_after_it_ran_out_has_ended() {
    let ran_out = (20 * DAY, 10 * 86400);
    assert!(
        ended(15 * DAY, &[(ran_out.0, ran_out.1, Some(5 * DAY))])
            .await
            .0
    );
}

#[tokio::test]
async fn one_that_renewed_before_it_ended_has_ended() {
    // The server gives up those that ran out as well.
    let given_up = Some(2 * DAY);
    let certs = [
        (90 * DAY, 60 * 86400, given_up),
        (61 * DAY, 30 * 86400, given_up),
        (31 * DAY, 0, given_up),
    ];
    assert!(ended(80 * DAY, &certs).await.0);
}

#[tokio::test]
async fn one_that_is_only_away_has_not_ended() {
    // Offline, run out, and renewed before it ran out.
    assert!(!ended(DAY, &[(2 * DAY, AHEAD, None)]).await.0);
    assert!(!ended(80 * DAY, &[(90 * DAY, 60 * 86400, None)]).await.0);
    let renewed = [(90 * DAY, 60 * 86400, None), (61 * DAY, 30 * 86400, None)];
    assert!(!ended(80 * DAY, &renewed).await.0);
}

#[tokio::test]
async fn one_with_a_new_key_has_not_ended() {
    let old = (90 * DAY, 60 * 86400, Some(70 * DAY));
    // The new certificate is valid, or has run out by now.
    assert!(!ended(80 * DAY, &[old, (70 * DAY, AHEAD, None)]).await.0);
    assert!(
        !ended(80 * DAY, &[old, (70 * DAY, 40 * 86400, None)])
            .await
            .0
    );
    // The new key came after the old certificate had run out.
    let late = (90 * DAY, 60 * 86400, Some(50 * DAY));
    assert!(
        !ended(80 * DAY, &[late, (50 * DAY, 20 * 86400, None)])
            .await
            .0
    );
    // It ended after that.
    let gone = (70 * DAY, 40 * 86400, Some(45 * DAY));
    assert!(ended(80 * DAY, &[old, gone]).await.0);
}

/// T6: a hostile server's answer is not read beyond the bound, also without a length.
#[tokio::test]
async fn an_answer_is_read_only_up_to_the_bound() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = stream.read(&mut [0; 4096]).await;
        let head = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n";
        stream.write_all(head).await.unwrap();
        let chunk = format!("400\r\n{}\r\n", "1".repeat(1024));
        // Never ends.
        while stream.write_all(chunk.as_bytes()).await.is_ok() {}
    });
    let resolver = HttpCertResolver::new(crate::tls::http_client().unwrap());
    let found = get_json(&resolver.shared, 4096, &url).await;
    assert_eq!(found.unwrap_err(), "answer too large");
}

/// T6: all cached statements together stay within a budget; the oldest go.
#[test]
fn the_cache_of_approvals_drops_the_oldest() {
    let now = Instant::now();
    let entry = |age: u64, size: usize| {
        let at = now.checked_sub(Duration::from_secs(age)).unwrap();
        (Arc::new(Statements::default()), at, size)
    };
    let mut cache = HashMap::from([
        ("old".to_owned(), entry(30, 40)),
        ("mid".to_owned(), entry(20, 40)),
        ("new".to_owned(), entry(10, 40)),
    ]);
    trim_approvals(&mut cache, 100, "new");
    let mut left: Vec<&str> = cache.keys().map(String::as_str).collect();
    left.sort_unstable();
    assert_eq!(left, ["mid", "new"]);
    // The one just fetched stays even if it alone is above the budget.
    trim_approvals(&mut cache, 10, "new");
    assert_eq!(cache.keys().collect::<Vec<_>>(), ["new"]);
}

/// Answers the first request as `first` says, and all after it with `{}`; counts them.
async fn stumbling(first: &'static [u8]) -> (String, Arc<AtomicUsize>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let asked = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&asked);
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = stream.read(&mut [0; 4096]).await;
            let answer = match count.fetch_add(1, Ordering::SeqCst) {
                0 => first,
                _ => b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
            };
            let _ = stream.write_all(answer).await;
        }
    });
    (url, asked)
}

/// A connection that was kept open may be dead when it is used again after an hour.
#[tokio::test]
async fn a_connection_that_breaks_is_tried_once_more() {
    for broken in [
        &b""[..],
        b"HTTP/1.1 200 OK\r\ncontent-length: 20\r\nconnection: close\r\n\r\n{",
    ] {
        let (url, asked) = stumbling(broken).await;
        let resolver = HttpCertResolver::new(crate::tls::http_client().unwrap());
        let found = get_json(&resolver.shared, 4096, &url).await;
        assert_eq!(found, Ok(Some(json!({}))));
        assert_eq!(asked.load(Ordering::SeqCst), 2);
    }
}

/// Whoever waits for certificates that could not be fetched is told when to ask again, also if
/// nothing else happens in the application.
#[tokio::test]
async fn a_failed_fetch_wakes_those_who_wait_when_it_may_be_tried_again() {
    let refused = b"HTTP/1.1 503 Busy\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
    let (url, asked) = stumbling(refused).await;
    let resolver =
        HttpCertResolver::new(crate::tls::http_client().unwrap()).with_server("example.org", &url);
    let (fid, session): (Fid, SessionId) = (FID.parse().unwrap(), "s1".parse().unwrap());
    let pending = |l| matches!(l, Lookup::Pending);
    assert!(pending(resolver.session_certs(&fid, &session)));
    let updated = resolver.updated();
    updated.notified().await; // it failed
    assert!(pending(resolver.session_certs(&fid, &session)));
    assert_eq!(asked.load(Ordering::SeqCst), 1, "it is left alone a while");
    tokio::time::timeout(RETRY_AFTER * 2, updated.notified())
        .await
        .expect("nobody says that it may be asked again");
    assert!(pending(resolver.session_certs(&fid, &session)));
    updated.notified().await;
    assert_eq!(asked.load(Ordering::SeqCst), 2);
}

#[test]
fn the_pauses_after_failures_grow_up_to_a_limit() {
    let pauses: Vec<u64> = [1, 2, 3, 9, 40]
        .into_iter()
        .map(|n| pause_after(n).as_secs())
        .collect();
    assert_eq!(pauses, [3, 6, 12, 600, 600]);
}
