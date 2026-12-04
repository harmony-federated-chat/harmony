// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Private key backups (core §9.8): the server stores what the client encrypted and cannot read
//! it. Needs `HARMONY_TEST_DATABASE_URL`.

mod common;

use std::sync::Arc;

use axum::{Router, http::StatusCode};
use harmony_core::{certs::IdCert, fid::Fid};
use harmony_server::repo::{ActorData, ActorRepo};
use serde_json::{Value, json};
use sqlx::PgPool;

use common::{FakeAuthorizer, csr_pem, new_key, post, send, unique_fid};

const PATH: &str = "/.p2/core/v1/session/keymaterial";
const SENSITIVE: (&str, &str) = ("x-sensitive-action", "1");

struct Env {
    router: Router,
    pool: PgPool,
    authorizer: Arc<FakeAuthorizer>,
}

async fn env() -> Option<Env> {
    let pool = common::test_pool().await?;
    let authorizer = Arc::new(FakeAuthorizer::default());
    let state = common::state(common::config(&[]), pool.clone())
        .with_identity(common::identity())
        .with_issuance_authorizer(authorizer.clone());
    Some(Env {
        router: harmony_server::router(state),
        pool,
        authorizer,
    })
}

impl Env {
    /// A new actor with one ID-Cert; returns its FID and the serial of the certificate.
    async fn actor(&self, token: &str) -> (Fid, u64) {
        let fid = unique_fid();
        ActorRepo::new(self.pool.clone())
            .create(&ActorData {
                external_id: format!("ext-{}", fid.local_name()),
                user_name: fid.local_name().to_owned(),
                localpart: fid.local_name().to_owned(),
                display_name: None,
                given_name: None,
                family_name: None,
                emails: Vec::new(),
                active: true,
            })
            .await
            .unwrap();
        self.authorizer.pending(token, &fid);
        let body = json!({ "idCsr": csr_pem(&fid, "laptop", &new_key()) });
        let response = post(
            &self.router,
            "/.p2/core/v1/idcert/generate",
            Some(token),
            None,
            &body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = common::body_json(response).await;
        let cert = IdCert::from_pem(body["idCert"].as_str().unwrap()).unwrap();
        let serial = cert
            .serial()
            .as_be_bytes()
            .iter()
            .fold(0u64, |a, b| (a << 8) | u64::from(*b));
        (fid, serial)
    }

    async fn call(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        sensitive: bool,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let headers: &[(&str, &str)] = if sensitive { &[SENSITIVE] } else { &[] };
        let response = send(&self.router, method, path, token, headers, body.as_ref()).await;
        let status = response.status();
        let text = common::body_string(response).await;
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }
}

fn entry(serial: u64, data: &str) -> Value {
    json!({ "keyData": data, "serialNumber": serial.to_string(), "encryptionAlgorithms": ["XChaCha20-Poly1305"] })
}

#[tokio::test]
async fn the_size_limit_is_public_and_in_a_header() {
    let Some(env) = env().await else { return };
    let response = send(&env.router, "GET", &format!("{PATH}/size"), None, &[], None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let limit: usize = response.headers()["x-max-payload-size"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(limit >= 800, "{limit}");
}

#[tokio::test]
async fn a_backup_is_uploaded_listed_replaced_and_read_back_verbatim() {
    let Some(env) = env().await else { return };
    let (_, serial) = env.actor("t-km1").await;
    let (status, _) = env.call("GET", PATH, Some("t-km1"), false, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "nothing uploaded yet");

    let (status, _) = env
        .call(
            "POST",
            PATH,
            Some("t-km1"),
            false,
            Some(json!([entry(serial, "Zmlyc3Q")])),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = env.call("GET", PATH, Some("t-km1"), false, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!([entry(serial, "Zmlyc3Q")]));

    // Uploading the same serial again replaces it.
    env.call(
        "POST",
        PATH,
        Some("t-km1"),
        false,
        Some(json!([entry(serial, "c2Vjb25k")])),
    )
    .await;
    let (_, body) = env
        .call(
            "GET",
            &format!("{PATH}?serials={serial}"),
            Some("t-km1"),
            false,
            None,
        )
        .await;
    assert_eq!(body, json!([entry(serial, "c2Vjb25k")]));
    let (status, _) = env
        .call(
            "GET",
            &format!("{PATH}?serials={}", serial + 1000),
            Some("t-km1"),
            false,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = env
        .call(
            "GET",
            &format!("{PATH}?serials=abc"),
            Some("t-km1"),
            false,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn a_backup_needs_a_session_and_an_id_cert_of_the_actor() {
    let Some(env) = env().await else { return };
    let (_, mine) = env.actor("t-km2").await;
    let (_, theirs) = env.actor("t-km3").await;
    let body = json!([entry(mine, "AAAA")]);
    for token in [None, Some("bogus")] {
        let (status, _) = env
            .call("POST", PATH, token, false, Some(body.clone()))
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _) = env.call("GET", PATH, token, false, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    // Another actor's certificate, and one that does not exist.
    for serial in [theirs, 9_999_999_999] {
        let (status, _) = env
            .call(
                "POST",
                PATH,
                Some("t-km2"),
                false,
                Some(json!([entry(serial, "AAAA")])),
            )
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "serial {serial}");
    }
    // Backups are private to the actor.
    env.call("POST", PATH, Some("t-km2"), false, Some(body))
        .await;
    let (status, _) = env.call("GET", PATH, Some("t-km3"), false, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn malformed_and_oversized_uploads_are_refused() {
    let Some(env) = env().await else { return };
    let (_, serial) = env.actor("t-km4").await;
    let up = |body: Value| env.call("POST", PATH, Some("t-km4"), false, Some(body));
    assert_eq!(up(json!([])).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        up(json!([entry(serial, "")])).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        up(json!([{ "keyData": "A", "serialNumber": serial.to_string(), "encryptionAlgorithms": [] }])).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        up(json!({ "not": "a list" })).await.0,
        StatusCode::BAD_REQUEST
    );
    // More key data than the limit in one request.
    let big = "A".repeat(8000);
    let (status, _) = up(json!([
        entry(serial, &big),
        entry(serial + 1, &big),
        entry(serial + 2, &big)
    ]))
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn deleting_backups_is_a_sensitive_action() {
    let Some(env) = env().await else { return };
    let (_, serial) = env.actor("t-km5").await;
    env.call(
        "POST",
        PATH,
        Some("t-km5"),
        false,
        Some(json!([entry(serial, "AAAA")])),
    )
    .await;
    let path = format!("{PATH}?serials={serial}");
    let (status, _) = env.call("DELETE", &path, Some("t-km5"), false, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = env.call("GET", &path, Some("t-km5"), false, None).await;
    assert_eq!(status, StatusCode::OK, "still there");
    let (status, _) = env.call("DELETE", PATH, Some("t-km5"), true, None).await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "serials are required"
    );
    let (status, _) = env.call("DELETE", &path, Some("t-km5"), true, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = env.call("GET", &path, Some("t-km5"), false, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}
