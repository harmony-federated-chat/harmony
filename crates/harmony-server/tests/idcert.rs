// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The ID-Cert routes (core §5.2, §6.7, §9.1, §9.6). Tests that need the
//! database run only with `HARMONY_TEST_DATABASE_URL` set.

mod common;

use std::sync::Arc;

use axum::{Router, http::StatusCode};
use harmony_core::{
    certs::{IdCert, Serial},
    keys::{Signature, SigningKey},
};
use harmony_server::identity::{ServerIdentity, decimal, now_secs, signing_string};
use harmony_server::repo::{ActorData, ActorRepo, ActorStatus};
use serde_json::{Value, json};
use sqlx::PgPool;

use common::{FakeAuthorizer, body_json, csr_pem, get, new_key, post, unique_fid};

const GENERATE: &str = "/.p2/core/v1/idcert/generate";
const RENEW: &str = "/.p2/core/v1/idcert/renew";

fn app(pool: PgPool, authorizer: &Arc<FakeAuthorizer>) -> (Router, Arc<ServerIdentity>) {
    let identity = common::identity();
    let state = common::state(common::config(&[]), pool)
        .with_identity(identity.clone())
        .with_issuance_authorizer(authorizer.clone());
    (harmony_server::router(state), identity)
}

/// Checks a response body: a certificate that verifies against the server's,
/// and cache information with a valid signature (§9.7.1).
fn check_cert(body: &Value, server: &IdCert) -> IdCert {
    let cert = IdCert::from_pem(body["idCert"].as_str().unwrap()).unwrap();
    if cert.fid().is_some() {
        cert.verify(server, now_secs()).unwrap();
    } else {
        cert.verify_self_signed(now_secs()).unwrap();
    }
    let not_before: u64 = body["cacheNotValidBefore"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let not_after: u64 = body["cacheNotValidAfter"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let invalidated = body["invalidatedAt"].as_str().map(|t| t.parse().unwrap());
    assert!(not_before <= not_after);
    assert!(not_after <= cert.validity().not_after);
    let text = signing_string(cert.serial(), not_before, not_after, invalidated);
    let signature = hex_decode(body["cacheSignature"].as_str().unwrap());
    server
        .public_key()
        .verify(text.as_bytes(), &Signature::from_bytes(&signature).unwrap())
        .unwrap();
    cert
}

fn hex_decode(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

// ---- without a database ----

#[tokio::test]
async fn the_server_cert_is_self_signed_and_carries_cache_information() {
    let identity = common::identity();
    let router = harmony_server::router(
        common::state(common::config(&[]), common::dead_pool()).with_identity(identity.clone()),
    );
    let response = get(&router, "/.p2/core/v1/idcert/server").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["access-control-allow-origin"], "*");
    let body = body_json(response).await;
    let cert = check_cert(&body, &identity.cert());
    assert_eq!(cert, identity.cert());
    assert_eq!(cert.subject().to_string(), cert.issuer().to_string());
    assert!(body.get("invalidatedAt").is_none());
}

#[tokio::test]
async fn the_server_cert_is_unavailable_until_the_identity_is_loaded() {
    let response = get(&common::api_only(), "/.p2/core/v1/idcert/server").await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn the_idcert_routes_are_listed_in_the_capabilities() {
    let body = body_json(get(&common::api_only(), "/.p2/core/v1/capabilities").await).await;
    let listed: Vec<String> = body["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            format!(
                "{} {}",
                e["method"].as_str().unwrap(),
                e["path"].as_str().unwrap()
            )
        })
        .collect();
    for expected in [
        "GET /.p2/core/v1/idcert/server",
        "GET /.p2/core/v1/idcert/actor/{fid}",
        "GET /.p2/core/v1/idcert/actor/{fid}/{session_id}",
        "POST /.p2/core/v1/idcert/generate",
        "POST /.p2/core/v1/idcert/renew",
    ] {
        assert!(listed.iter().any(|l| l == expected), "{expected} missing");
    }
}

#[tokio::test]
async fn issuing_without_session_authentication_is_unauthorized() {
    let router = harmony_server::router(
        common::state(common::config(&[]), common::dead_pool()).with_identity(common::identity()),
    );
    let fid = unique_fid();
    let body = json!({ "idCsr": csr_pem(&fid, "s1", &new_key()) });
    for path in [GENERATE, RENEW] {
        let response = post(&router, path, Some("anything"), None, &body).await;
        // The default authorizer checks HSATs in the database: a token it
        // cannot look up is unauthorized, and with no database it is unavailable.
        assert!(
            [StatusCode::UNAUTHORIZED, StatusCode::SERVICE_UNAVAILABLE]
                .contains(&response.status()),
            "{path}: {}",
            response.status()
        );
    }
}

#[tokio::test]
async fn a_bad_csr_is_rejected_before_anything_is_consumed() {
    let authorizer = Arc::new(FakeAuthorizer::default());
    let fid = unique_fid();
    authorizer.pending("t1", &fid);
    let (router, _) = app(common::dead_pool(), &authorizer);

    let other_domain: harmony_core::fid::Fid = "alice@other.example".parse().unwrap();
    let mut tampered = csr_pem(&fid, "s1", &new_key());
    tampered.insert(80, 'A');
    for csr in [
        "not a csr".to_owned(),
        tampered,
        csr_pem(&other_domain, "s1", &new_key()),
        harmony_core::certs::IdCsr::home_server("example.org", &new_key())
            .unwrap()
            .to_pem(),
    ] {
        let response = post(
            &router,
            GENERATE,
            Some("t1"),
            None,
            &json!({ "idCsr": csr }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY, "{csr}");
    }
    let response = post(&router, GENERATE, Some("t1"), None, &json!({ "wrong": 1 })).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(authorizer.is_pending("t1"));
}

#[tokio::test]
async fn the_csr_must_name_the_authenticated_actor() {
    let authorizer = Arc::new(FakeAuthorizer::default());
    let (alice, mallory) = (unique_fid(), unique_fid());
    authorizer.pending("mallory", &mallory);
    let (router, _) = app(common::dead_pool(), &authorizer);
    let body = json!({ "idCsr": csr_pem(&alice, "s1", &new_key()) });
    let response = post(&router, GENERATE, Some("mallory"), None, &body).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(authorizer.is_pending("mallory"));
}

// ---- with a database ----

async fn pool_and_app(authorizer: &Arc<FakeAuthorizer>) -> Option<(Router, Arc<ServerIdentity>)> {
    let pool = common::test_pool().await?;
    Some(app(pool, authorizer))
}

#[tokio::test]
async fn the_initial_cert_is_issued_once_per_hsat() {
    let authorizer = Arc::new(FakeAuthorizer::default());
    let Some((router, identity)) = pool_and_app(&authorizer).await else {
        return;
    };
    let fid = unique_fid();
    authorizer.pending("t1", &fid);
    let key = new_key();
    let body = json!({ "idCsr": csr_pem(&fid, "laptop", &key) });

    let response = post(&router, GENERATE, Some("t1"), None, &body).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let cert = check_cert(&body_json(response).await, &identity.cert());
    assert_eq!(cert.fid(), Some(&fid));
    assert_eq!(cert.session_id().unwrap().as_str(), "laptop");
    assert_eq!(cert.public_key(), &key.verifying_key());
    assert!(!authorizer.is_pending("t1"));
    assert_eq!(authorizer.bound_serial("t1").as_ref(), Some(cert.serial()));

    // The allowance is spent: a second request needs the sensitive action.
    let second = json!({ "idCsr": csr_pem(&fid, "laptop", &new_key()) });
    let response = post(&router, GENERATE, Some("t1"), None, &second).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let response = post(
        &router,
        GENERATE,
        Some("t1"),
        Some(("x-sensitive-action", "done")),
        &second,
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let rotated = check_cert(&body_json(response).await, &identity.cert());
    assert_ne!(rotated.serial(), cert.serial());
    assert_ne!(rotated.public_key(), cert.public_key());

    // Another session's certificate cannot be requested with this HSAT.
    let elsewhere = json!({ "idCsr": csr_pem(&fid, "phone", &new_key()) });
    let response = post(
        &router,
        GENERATE,
        Some("t1"),
        Some(("x-sensitive-action", "done")),
        &elsewhere,
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_first_cert_makes_a_pending_actor_active() {
    let authorizer = Arc::new(FakeAuthorizer::default());
    let Some(pool) = common::test_pool().await else {
        return;
    };
    let (router, _) = app(pool.clone(), &authorizer);
    let fid = unique_fid();
    let repo = ActorRepo::new(pool);
    let actor = repo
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
    assert_eq!(actor.status, ActorStatus::Pending);
    authorizer.pending("t1", &fid);

    let body = json!({ "idCsr": csr_pem(&fid, "laptop", &new_key()) });
    let response = post(&router, GENERATE, Some("t1"), None, &body).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let actor = repo.find_by_id(actor.id).await.unwrap().unwrap();
    assert_eq!(actor.status, ActorStatus::Active);
}

#[tokio::test]
async fn a_rejected_request_does_not_consume_the_allowance() {
    let authorizer = Arc::new(FakeAuthorizer::default());
    let Some((router, _)) = pool_and_app(&authorizer).await else {
        return;
    };
    let fid = unique_fid();
    authorizer.pending("t1", &fid);
    let bad = post(
        &router,
        GENERATE,
        Some("t1"),
        None,
        &json!({ "idCsr": "x" }),
    )
    .await;
    assert_eq!(bad.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(authorizer.is_pending("t1"));
    let good = json!({ "idCsr": csr_pem(&fid, "s1", &new_key()) });
    let response = post(&router, GENERATE, Some("t1"), None, &good).await;
    assert_eq!(response.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn a_session_id_cannot_be_issued_twice_and_the_loser_keeps_its_allowance() {
    let authorizer = Arc::new(FakeAuthorizer::default());
    let Some((router, _)) = pool_and_app(&authorizer).await else {
        return;
    };
    let fid = unique_fid();
    authorizer.pending("first", &fid);
    authorizer.pending("second", &fid);
    let body = |key: &SigningKey| json!({ "idCsr": csr_pem(&fid, "same", key) });
    let response = post(&router, GENERATE, Some("first"), None, &body(&new_key())).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let response = post(&router, GENERATE, Some("second"), None, &body(&new_key())).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert!(authorizer.is_pending("second"));
    let response = post(
        &router,
        GENERATE,
        Some("second"),
        None,
        &json!({ "idCsr": csr_pem(&fid, "other", &new_key()) }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn serials_are_unique() {
    let authorizer = Arc::new(FakeAuthorizer::default());
    let Some((router, _)) = pool_and_app(&authorizer).await else {
        return;
    };
    let mut serials = std::collections::HashSet::new();
    for i in 0..5 {
        let fid = unique_fid();
        authorizer.pending("t", &fid);
        let body = json!({ "idCsr": csr_pem(&fid, &format!("s{i}"), &new_key()) });
        let response = post(&router, GENERATE, Some("t"), None, &body).await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let cert = IdCert::from_pem(body_json(response).await["idCert"].as_str().unwrap()).unwrap();
        assert!(serials.insert(decimal(cert.serial())));
    }
}

#[tokio::test]
async fn same_key_renewal_keeps_session_and_key() {
    let authorizer = Arc::new(FakeAuthorizer::default());
    let Some((router, identity)) = pool_and_app(&authorizer).await else {
        return;
    };
    let fid = unique_fid();
    authorizer.pending("t1", &fid);
    let key = new_key();
    let body = json!({ "idCsr": csr_pem(&fid, "laptop", &key) });

    // Nothing to renew before the initial certificate.
    let response = post(&router, RENEW, Some("t1"), None, &body).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert!(authorizer.is_pending("t1"));

    let response = post(&router, GENERATE, Some("t1"), None, &body).await;
    let old = check_cert(&body_json(response).await, &identity.cert());

    // Renewal is not a sensitive action: no extra header.
    let response = post(&router, RENEW, Some("t1"), None, &body).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let renewed = check_cert(&body_json(response).await, &identity.cert());
    assert!(renewed.renews(&old));

    // A different key is a rotation, not a renewal.
    let other_key = json!({ "idCsr": csr_pem(&fid, "laptop", &new_key()) });
    let response = post(&router, RENEW, Some("t1"), None, &other_key).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    // Only the HSAT's own session can be renewed.
    let other_session = json!({ "idCsr": csr_pem(&fid, "phone", &key) });
    let response = post(&router, RENEW, Some("t1"), None, &other_session).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn certificates_are_looked_up_by_fid_session_and_time() {
    let authorizer = Arc::new(FakeAuthorizer::default());
    let Some((router, identity)) = pool_and_app(&authorizer).await else {
        return;
    };
    let fid = unique_fid();
    let before = now_secs() - 1;
    for (token, session) in [("t1", "laptop"), ("t2", "phone")] {
        authorizer.pending(token, &fid);
        let body = json!({ "idCsr": csr_pem(&fid, session, &new_key()) });
        let response = post(&router, GENERATE, Some(token), None, &body).await;
        assert_eq!(response.status(), StatusCode::CREATED);
    }
    let base = format!("/.p2/core/v1/idcert/actor/{fid}");

    let response = get(&router, &base).await;
    assert_eq!(response.status(), StatusCode::OK);
    let list = body_json(response).await;
    let certs = list["certs"].as_array().unwrap();
    assert_eq!(certs.len(), 2);
    let sessions: Vec<String> = certs
        .iter()
        .map(|c| {
            check_cert(c, &identity.cert())
                .session_id()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(sessions, ["laptop", "phone"]);

    let response = get(&router, &format!("{base}/phone")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let one = check_cert(&body_json(response).await, &identity.cert());
    assert_eq!(one.session_id().unwrap().as_str(), "phone");

    // Point in time (§9.7.2): the window covers the requested timestamp.
    let now = now_secs();
    let response = get(&router, &format!("{base}/phone?timestamp={now}")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    let start: u64 = body["cacheNotValidBefore"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let end: u64 = body["cacheNotValidAfter"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(start <= now && now <= end);
    check_cert(&body, &identity.cert());

    for (path, status) in [
        (format!("{base}?timestamp={before}"), StatusCode::NOT_FOUND),
        (
            format!("{base}?timestamp={}", now + 1000),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            format!("{base}?timestamp=soon"),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (format!("{base}/tablet"), StatusCode::NOT_FOUND),
        (
            format!("/.p2/core/v1/idcert/actor/{}", unique_fid()),
            StatusCode::NOT_FOUND,
        ),
        (
            "/.p2/core/v1/idcert/actor/alice@other.example".into(),
            StatusCode::NOT_FOUND,
        ),
        (
            "/.p2/core/v1/idcert/actor/not-a-fid".into(),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ] {
        assert_eq!(get(&router, &path).await.status(), status, "{path}");
    }
}

#[tokio::test]
async fn invalidated_certificates_are_flagged_in_the_cache_information() {
    let authorizer = Arc::new(FakeAuthorizer::default());
    let Some(pool) = common::test_pool().await else {
        return;
    };
    let (router, identity) = app(pool.clone(), &authorizer);
    let fid = unique_fid();
    authorizer.pending("t1", &fid);
    let body = json!({ "idCsr": csr_pem(&fid, "laptop", &new_key()) });
    post(&router, GENERATE, Some("t1"), None, &body).await;
    let at = now_secs();
    sqlx::query("UPDATE id_certs SET invalidated_at = $1 WHERE fid = $2")
        .bind(i64::try_from(at).unwrap())
        .bind(fid.to_string())
        .execute(&pool)
        .await
        .unwrap();
    let base = format!("/.p2/core/v1/idcert/actor/{fid}");
    // Not an active certificate any more, but evidence stays available.
    assert_eq!(get(&router, &base).await.status(), StatusCode::NOT_FOUND);
    let response = get(&router, &format!("{base}/laptop?timestamp={at}")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["invalidatedAt"], at.to_string());
    check_cert(&body, &identity.cert());
    // And it cannot be renewed.
    let response = post(
        &router,
        RENEW,
        Some("t1"),
        None,
        &json!({ "idCsr": csr_pem(&fid, "laptop", &new_key()) }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let _ = Serial::try_from(1);
}

/// Accepts the token `gw` as the actor's existing session `laptop`.
struct GatewayAuth(harmony_core::fid::Fid);

impl harmony_server::gateway::SessionAuthenticator for GatewayAuth {
    fn authenticate<'a>(
        &'a self,
        token: &'a str,
    ) -> harmony_server::gateway::BoxFuture<
        'a,
        Result<harmony_server::gateway::SessionKey, harmony_server::gateway::AuthError>,
    > {
        let result = (token == "gw")
            .then(|| {
                harmony_server::gateway::SessionKey::new(self.0.clone(), common::session("laptop"))
            })
            .ok_or(harmony_server::gateway::AuthError::Invalid);
        Box::pin(async move { result })
    }
}

#[tokio::test]
async fn the_actors_other_sessions_are_told_of_a_new_session() {
    use harmony_client::gateway::{GatewayClient, GatewayClientConfig, GatewayEvent};
    use harmony_core::gateway::ServerPayload;
    use harmony_server::gateway::{GatewayConfig, GatewayState, StaticServices};

    let Some(pool) = common::test_pool().await else {
        return;
    };
    let authorizer = Arc::new(FakeAuthorizer::default());
    let fid = unique_fid();
    authorizer.pending("t1", &fid);
    let gateway = GatewayState::new(
        GatewayConfig::default(),
        Arc::new(GatewayAuth(fid.clone())),
        Arc::new(StaticServices::default()),
    );
    let identity = common::identity();
    let router = harmony_server::router(
        common::state(common::config(&[]), pool)
            .with_identity(identity.clone())
            .with_issuance_authorizer(authorizer.clone())
            .with_gateway(gateway),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let served = router.clone();
    tokio::spawn(async move { axum::serve(listener, served).await.unwrap() });

    let url = format!("ws://localhost:{port}/.p2/core/v1/gateway");
    let (_client, mut events) = GatewayClient::connect_native(GatewayClientConfig::new(&url, "gw"));
    let wait = std::time::Duration::from_secs(5);
    let first = tokio::time::timeout(wait, events.next_event())
        .await
        .unwrap();
    assert_eq!(first, Some(GatewayEvent::Connected { resumed: false }));

    let body = json!({ "idCsr": csr_pem(&fid, "phone", &new_key()) });
    let response = post(&router, GENERATE, Some("t1"), None, &body).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let issued = IdCert::from_pem(body_json(response).await["idCert"].as_str().unwrap()).unwrap();

    let event = tokio::time::timeout(wait, events.next_event())
        .await
        .unwrap();
    let Some(GatewayEvent::Event(ServerPayload::NewSession(new))) = event else {
        panic!("expected NEW_SESSION, got {event:?}");
    };
    assert_eq!(IdCert::from_pem(&new.cert.0).unwrap(), issued);

    // A renewal is not a new session.
    let response = post(&router, RENEW, Some("t1"), None, &body).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let quiet =
        tokio::time::timeout(std::time::Duration::from_millis(300), events.next_event()).await;
    assert!(quiet.is_err(), "unexpected event: {quiet:?}");
}

// Core §9.1: a new key for a session invalidates the old certificate, so
// other servers stop accepting it. A same-key renewal does not.
#[tokio::test]
async fn key_rotation_invalidates_the_old_cert_but_renewal_does_not() {
    let authorizer = Arc::new(FakeAuthorizer::default());
    let Some((router, identity)) = pool_and_app(&authorizer).await else {
        return;
    };
    let fid = unique_fid();
    authorizer.pending("t1", &fid);
    let key = new_key();
    let body = json!({ "idCsr": csr_pem(&fid, "laptop", &key) });
    let first = check_cert(
        &body_json(post(&router, GENERATE, Some("t1"), None, &body).await).await,
        &identity.cert(),
    );
    let renewed = check_cert(
        &body_json(post(&router, RENEW, Some("t1"), None, &body).await).await,
        &identity.cert(),
    );
    let active = |list: &Value| -> Vec<String> {
        list["certs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| decimal(check_cert(c, &identity.cert()).serial()))
            .collect()
    };
    let path = format!("/.p2/core/v1/idcert/actor/{fid}/laptop");
    let list = format!("/.p2/core/v1/idcert/actor/{fid}");
    assert_eq!(
        active(&body_json(get(&router, &list).await).await),
        [decimal(first.serial()), decimal(renewed.serial())],
        "a renewal leaves the old certificate valid"
    );

    let rotated_csr = json!({ "idCsr": csr_pem(&fid, "laptop", &new_key()) });
    let response = post(
        &router,
        GENERATE,
        Some("t1"),
        Some(("x-sensitive-action", "done")),
        &rotated_csr,
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let rotated = check_cert(&body_json(response).await, &identity.cert());
    assert_eq!(
        active(&body_json(get(&router, &list).await).await),
        [decimal(rotated.serial())],
        "only the new certificate is current"
    );
    // At a point in time the old ones are still there, marked invalidated.
    let at = now_secs();
    let all = body_json(get(&router, &format!("{list}?timestamp={at}")).await).await;
    let certs = all["certs"].as_array().unwrap();
    assert_eq!(certs.len(), 3);
    let invalidated: Vec<_> = certs
        .iter()
        .filter(|c| c.get("invalidatedAt").is_some())
        .collect();
    assert_eq!(invalidated.len(), 2);
    assert!(
        invalidated
            .iter()
            .all(|c| c["invalidatedAt"].as_str().unwrap().parse::<u64>().unwrap() <= at)
    );
    // The session route returns the newest certificate.
    let newest = body_json(get(&router, &path).await).await;
    assert_eq!(
        check_cert(&newest, &identity.cert()).serial(),
        rotated.serial()
    );
}

// A connection does not outlive the certificate it was authenticated with.
#[tokio::test]
async fn a_connection_ends_when_its_certificate_expires() {
    use harmony_client::gateway::{GatewayClient, GatewayClientConfig, GatewayEvent};
    use harmony_server::gateway::{GatewayConfig, GatewayState, StaticServices};

    let Some(pool) = common::test_pool().await else {
        return;
    };
    let fid = unique_fid();
    let gateway = GatewayState::new(
        GatewayConfig::default(),
        Arc::new(GatewayAuth(fid.clone())),
        Arc::new(StaticServices::default()),
    );
    let state = common::state(common::config(&[]), pool.clone()).with_gateway(gateway.clone());
    let router = harmony_server::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    sqlx::query(
        "INSERT INTO sessions (id, actor_fid, oidc_iss, oidc_sub, session_id, \
         id_cert_expires_at) VALUES ($1, $2, 'i', 's', 'laptop', now() + interval '1 hour')",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(fid.to_string())
    .execute(&pool)
    .await
    .unwrap();

    let url = format!("ws://localhost:{port}/.p2/core/v1/gateway");
    let (_client, mut events) = GatewayClient::connect_native(GatewayClientConfig::new(&url, "gw"));
    let wait = std::time::Duration::from_secs(5);
    let first = tokio::time::timeout(wait, events.next_event())
        .await
        .unwrap();
    assert_eq!(first, Some(GatewayEvent::Connected { resumed: false }));
    let key = harmony_server::gateway::SessionKey::new(fid.clone(), common::session("laptop"));
    harmony_server::federation::lifecycle::end_expired_local(&state).await;
    assert!(gateway.hub().is_connected(&key).await, "still valid");

    sqlx::query("UPDATE sessions SET id_cert_expires_at = now() WHERE actor_fid = $1")
        .bind(fid.to_string())
        .execute(&pool)
        .await
        .unwrap();
    harmony_server::federation::lifecycle::end_expired_local(&state).await;
    assert!(!gateway.hub().has_session(&key));
}
