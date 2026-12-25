// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `login::enroll` against a stub of `POST /idcert/generate`.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use harmony_client::login::{Hsat, LoginError, enroll};
use harmony_core::certs::{IdCert, IdCsr, Serial, ValidityPeriod};
use harmony_core::keys::SigningKey;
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
    seen_auth: Mutex<Vec<String>>,
}

async fn generate(
    State(home): State<Arc<Home>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<(StatusCode, Json<Value>), StatusCode> {
    let auth = headers["authorization"].to_str().unwrap().to_owned();
    home.seen_auth.lock().unwrap().push(auth.clone());
    if auth != "Bearer hsat_good" {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let csr = IdCsr::from_pem(body["idCsr"].as_str().unwrap()).unwrap();
    let cert = IdCert::issue(
        &csr,
        &home.cert,
        &home.key,
        Serial::try_from(7).unwrap(),
        ValidityPeriod {
            not_before: now() - 60,
            not_after: now() + 86400,
        },
        now(),
    )
    .unwrap();
    Ok((
        StatusCode::CREATED,
        Json(json!({ "idCert": cert.to_pem() })),
    ))
}

async fn stub() -> (String, Arc<Home>) {
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let csr = IdCsr::home_server("example.org", &key).unwrap();
    let cert = IdCert::self_sign(
        &csr,
        &key,
        Serial::try_from(1).unwrap(),
        ValidityPeriod {
            not_before: now() - 7200,
            not_after: now() + 86400 * 365,
        },
    )
    .unwrap();
    let home = Arc::new(Home {
        key,
        cert,
        seen_auth: Mutex::new(Vec::new()),
    });
    let app = Router::new()
        .route("/.p2/core/v1/idcert/generate", post(generate))
        .with_state(Arc::clone(&home));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://localhost:{}/",
        listener.local_addr().unwrap().port()
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, home)
}

#[tokio::test]
async fn enrolling_makes_a_key_and_returns_the_issued_certificate() {
    let (url, home) = stub().await;
    let e = enroll(
        &harmony_client::tls::http_client().unwrap(),
        &url,
        &Hsat::new("hsat_good"),
        "ada@example.org",
    )
    .await
    .unwrap();
    assert_eq!(e.cert.fid().unwrap().to_string(), "ada@example.org");
    assert_eq!(e.cert.session_id(), Some(&e.session_id));
    assert_eq!(e.cert.public_key(), &e.key.verifying_key());
    e.cert.verify(&home.cert, now()).unwrap();
    assert_eq!(home.seen_auth.lock().unwrap().len(), 1);
    // Another enrollment is another session with another key.
    let e2 = enroll(
        &harmony_client::tls::http_client().unwrap(),
        &url,
        &Hsat::new("hsat_good"),
        "ada@example.org",
    )
    .await
    .unwrap();
    assert_ne!(e.session_id, e2.session_id);
}

#[tokio::test]
async fn a_refused_token_and_a_bad_fid_are_errors() {
    let (url, _) = stub().await;
    let err = enroll(
        &harmony_client::tls::http_client().unwrap(),
        &url,
        &Hsat::new("hsat_bad"),
        "ada@example.org",
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, LoginError::Server { status: 401, .. }),
        "{err}"
    );
    let err = enroll(
        &harmony_client::tls::http_client().unwrap(),
        &url,
        &Hsat::new("hsat_good"),
        "not a fid",
    )
    .await
    .unwrap_err();
    assert!(matches!(err, LoginError::Protocol(_)), "{err}");
}
