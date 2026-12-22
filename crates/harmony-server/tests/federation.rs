// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Federation between two servers in one process (core §6.8, §9.2, §9.6,
//! §9.7): key trials, FSATs, the certificate cache and revocation. Needs
//! `HARMONY_TEST_DATABASE_URL`; each server gets its own schema.

mod fed_support;

use std::{sync::Arc, time::Duration};

use axum::http::StatusCode;
use fed_support::{Actor, BASE, Mesh, Node, fsat};
use harmony_core::keys::SigningKey;
use harmony_server::federation::lifecycle;
use serde_json::json;

const CHAT: &str = "/.p2/harmony-chat/v0";

macro_rules! two {
    ($a:ident, $b:ident, $mesh:ident) => {
        two!($a, $b, $mesh, &[], &[]);
    };
    ($a:ident, $b:ident, $mesh:ident, $ea:expr, $eb:expr) => {
        let $mesh = Arc::new(Mesh::default());
        let Some($a) = Node::new("a.test", &$mesh, $ea).await else {
            return;
        };
        let Some($b) = Node::new("b.test", &$mesh, $eb).await else {
            return;
        };
    };
}

/// A request only an authenticated chat device can make.
async fn chat_ok(host: &Node, token: &str) -> StatusCode {
    host.call("GET", &format!("{CHAT}/communities"), Some(token), None)
        .await
        .0
}

#[tokio::test]
async fn a_key_trial_gives_a_foreign_actor_an_fsat_that_chat_accepts() {
    two!(a, b, mesh);
    let alice = a.actor("alice").await;
    let (status, body) = b.key_trial(&alice).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let token = body["access_token"].as_str().unwrap();
    assert!(token.starts_with("fsat_"));
    assert_eq!(body["federation_id"], alice.fid.to_string());
    assert_eq!(body["session_id"], alice.session_id.to_string());
    assert_eq!(chat_ok(&b, token).await, StatusCode::OK);
    // Only the hash is stored.
    let stored: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM foreign_sessions")
        .fetch_one(&b.pool)
        .await
        .unwrap();
    assert_ne!(stored, token.as_bytes());
    // The HSAT of A means nothing on B, and neither does a made-up FSAT.
    assert_eq!(chat_ok(&b, &alice.hsat).await, StatusCode::UNAUTHORIZED);
    assert_eq!(chat_ok(&b, "fsat_nope").await, StatusCode::UNAUTHORIZED);
    // A second key trial replaces the first token.
    let second = fsat(&b, &alice).await;
    assert_eq!(chat_ok(&b, &second).await, StatusCode::OK);
    assert_eq!(chat_ok(&b, token).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_cache_spares_the_home_server_until_its_window_ends() {
    two!(a, b, mesh);
    let alice = a.actor("alice").await;
    let token = fsat(&b, &alice).await;
    let before = mesh.fetches();
    for _ in 0..3 {
        assert_eq!(chat_ok(&b, &token).await, StatusCode::OK);
    }
    assert_eq!(
        mesh.fetches(),
        before,
        "requests were served from the cache"
    );
}

/// Two servers of one domain on different ports (`a.test:8443`, `a.test:9443`) have the same
/// certificate subject (`dc=a,dc=test`), but the address, port included, is what binds a
/// certificate: certificates are fetched from `https://<host>`, caches are keyed by host, and
/// an actor certificate names its FID with the port. So one server's actor cannot pass as the
/// other's.
#[tokio::test]
async fn servers_of_one_domain_on_different_ports_are_not_interchangeable() {
    let mesh = Arc::new(Mesh::default());
    let (Some(a8), Some(a9), Some(b)) = (
        Node::new("a.test:8443", &mesh, &[]).await,
        Node::new("a.test:9443", &mesh, &[]).await,
        Node::new("b.test", &mesh, &[]).await,
    ) else {
        return;
    };
    let alice9 = a9.actor("alice").await;
    assert_eq!(alice9.fid.to_string(), "alice@a.test:9443");
    // The real one is accepted, and the FSAT names the FID with its port.
    let (status, body) = b.key_trial(&alice9).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["federation_id"], "alice@a.test:9443");

    // The same key and certificate claimed for the :8443 server: B asks a.test:8443, which
    // never issued it.
    let claim = fed_support::Actor {
        fid: "alice@a.test:8443".parse().unwrap(),
        session_id: alice9.session_id.clone(),
        key: alice9.key.clone(),
        cert: alice9.cert.clone(),
        hsat: alice9.hsat.clone(),
        record: alice9.record,
    };
    let (_, challenge) = b.challenge().await;
    assert_eq!(
        b.answer(&claim, &challenge).await.0,
        StatusCode::UNAUTHORIZED
    );
    // And a certificate of :8443 does not pass for :9443 either.
    let alice8 = a8.actor("alice").await;
    let claim = fed_support::Actor {
        fid: "alice@a.test:9443".parse().unwrap(),
        session_id: alice8.session_id.clone(),
        key: alice8.key.clone(),
        cert: alice8.cert.clone(),
        hsat: alice8.hsat.clone(),
        record: alice8.record,
    };
    let (_, challenge) = b.challenge().await;
    assert_eq!(
        b.answer(&claim, &challenge).await.0,
        StatusCode::UNAUTHORIZED
    );
    // A server certificate is cached per host.
    assert_eq!(b.key_trial(&alice8).await.0, StatusCode::CREATED);
}

#[tokio::test]
async fn bad_key_trials_are_refused() {
    two!(a, b, mesh);
    let alice = a.actor("alice").await;
    let local = b.actor("bob").await;

    // Signed with another key.
    let (_, challenge) = b.challenge().await;
    let mut forged = fed_support::Actor {
        key: SigningKey::generate(&mut rand::rngs::OsRng),
        ..a.actor("mallory").await
    };
    forged.fid = alice.fid.clone();
    forged.cert = alice.cert.clone();
    let (status, _) = b.answer(&forged, &challenge).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // A challenge can be used once.
    let (_, challenge) = b.challenge().await;
    assert_eq!(b.answer(&alice, &challenge).await.0, StatusCode::CREATED);
    assert_eq!(
        b.answer(&alice, &challenge).await.0,
        StatusCode::UNAUTHORIZED
    );

    // A challenge of another server is not accepted.
    let (_, other) = a.challenge().await;
    let trial = harmony_core::challenge::KeyTrialRequest::new(
        &harmony_core::challenge::ChallengeString::parse(other.as_bytes()).unwrap(),
        &alice.key,
        alice.fid.clone(),
        alice.cert.serial().clone(),
    );
    assert_eq!(
        b.post_trial(&other, &trial).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // Not a challenge string at all, or not in canonical form.
    assert_eq!(
        b.post_trial("{}", &trial).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // An actor of this very server uses its HSAT.
    let (status, _) = b.key_trial(&local).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // A certificate nobody issued.
    let (_, challenge) = b.challenge().await;
    let parsed = harmony_core::challenge::ChallengeString::parse(challenge.as_bytes()).unwrap();
    let trial = harmony_core::challenge::KeyTrialRequest::new(
        &parsed,
        &alice.key,
        alice.fid.clone(),
        harmony_core::certs::Serial::try_from(999_999).unwrap(),
    );
    assert_eq!(
        b.post_trial(&challenge, &trial).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_home_server_that_is_down_means_service_unavailable_not_a_session() {
    two!(a, b, mesh);
    let alice = a.actor("alice").await;
    mesh.set_down("a.test", true);
    let (status, _) = b.key_trial(&alice).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn server_wide_lists_decide_before_any_community_does() {
    two!(a, b, mesh, &[], &[("HARMONY_FEDERATION_BLOCK", "a.test")]);
    let alice = a.actor("alice").await;
    let (status, body) = b.key_trial(&alice).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    two!(
        a2,
        b2,
        mesh2,
        &[],
        &[("HARMONY_FEDERATION_ALLOW", "c.test")]
    );
    let alice = a2.actor("alice").await;
    assert_eq!(b2.key_trial(&alice).await.0, StatusCode::FORBIDDEN);

    two!(
        a3,
        b3,
        mesh3,
        &[],
        &[("HARMONY_FEDERATION_ALLOW", "a.test")]
    );
    let alice = a3.actor("alice").await;
    assert_eq!(b3.key_trial(&alice).await.0, StatusCode::CREATED);
}

#[tokio::test]
async fn a_signed_invalidation_at_the_foreign_server_ends_the_session_at_once() {
    two!(a, b, mesh);
    let alice = a.actor("alice").await;
    let token = fsat(&b, &alice).await;
    assert_eq!(chat_ok(&b, &token).await, StatusCode::OK);

    let now = harmony_server::identity::now_secs();
    // Not signed by the certificate's key: refused, and nothing changes.
    let mut forged = alice.invalidation(now);
    forged["signature"] = json!("00".repeat(64));
    let (status, _) = b
        .call(
            "POST",
            &format!("{BASE}/idcert/invalidate"),
            None,
            Some(forged),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(chat_ok(&b, &token).await, StatusCode::OK);

    let (status, body) = b
        .call(
            "POST",
            &format!("{BASE}/idcert/invalidate"),
            None,
            Some(alice.invalidation(now)),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(chat_ok(&b, &token).await, StatusCode::UNAUTHORIZED);
    // The device is gone from chat, and a new key trial with the cert fails.
    let retired: bool = sqlx::query_scalar("SELECT retired FROM chat_devices WHERE fid = $1")
        .bind(alice.fid.to_string())
        .fetch_one(&b.pool)
        .await
        .unwrap();
    assert!(retired);
    // Alice herself signed the notice, and this server held no session in continuity mode for
    // the certificate, so the revoked cert gets no baseline session either.
    let (status, body) = b.key_trial(&alice).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}

#[tokio::test]
async fn one_address_can_only_send_so_many_notices_and_trials() {
    two!(a, b, mesh);
    let alice = a.actor("alice").await;
    let mut forged = alice.invalidation(harmony_server::identity::now_secs());
    forged["signature"] = json!("00".repeat(64));
    let trial = json!({
        "challenge": "nonsense",
        "signature": "00",
        "federation_id": alice.fid.to_string(),
        "cert_serial": "1",
    });
    for (path, body) in [("idcert/invalidate", forged), ("session/auth", trial)] {
        let mut statuses = Vec::new();
        for _ in 0..61 {
            let (status, _) = b
                .call("POST", &format!("{BASE}/{path}"), None, Some(body.clone()))
                .await;
            statuses.push(status);
        }
        assert_eq!(statuses[60], StatusCode::TOO_MANY_REQUESTS, "{path}");
        assert!(
            !statuses[..60].contains(&StatusCode::TOO_MANY_REQUESTS),
            "{path}"
        );
    }
}

#[tokio::test]
async fn a_signed_invalidation_at_the_home_server_revokes_the_session_and_the_cert() {
    two!(a, b, mesh);
    let alice = a.actor("alice").await;
    assert_eq!(
        a.call("GET", &format!("{BASE}/sessions"), Some(&alice.hsat), None)
            .await
            .0,
        StatusCode::OK
    );
    let now = harmony_server::identity::now_secs();
    let (status, body) = a
        .call(
            "POST",
            &format!("{BASE}/idcert/invalidate"),
            None,
            Some(alice.invalidation(now)),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    // The session is revoked (§9.2) ...
    assert_eq!(
        a.call("GET", &format!("{BASE}/sessions"), Some(&alice.hsat), None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    // ... the certificate is listed with its invalidation time ...
    let (status, body) = a
        .call(
            "GET",
            &format!(
                "{BASE}/idcert/actor/{}/{}?timestamp={now}",
                alice.fid, alice.session_id
            ),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["invalidatedAt"], now.to_string());
    // ... and other servers refuse it from their next look.
    assert_eq!(b.key_trial(&alice).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn revoking_the_session_at_the_home_server_ends_foreign_access_when_the_cache_runs_out() {
    // Home cache information is good for one second here.
    two!(a, b, mesh, &[("HARMONY_CACHE_TTL_SECS", "1")], &[]);
    let alice = a.actor("alice").await;
    let token = fsat(&b, &alice).await;
    assert_eq!(chat_ok(&b, &token).await, StatusCode::OK);

    let (status, _) = a
        .call(
            "DELETE",
            &format!("{BASE}/sessions/{}", alice.record),
            Some(&alice.hsat),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    // B has not been told and still has valid cache information.
    tokio::time::sleep(Duration::from_millis(2200)).await;
    assert_eq!(chat_ok(&b, &token).await, StatusCode::UNAUTHORIZED);
    // The cert is known here and now invalid: a baseline session, not an FSAT (core §11.2.1).
    let (status, body) = b.key_trial(&alice).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["profile"], "baseline");
}

#[tokio::test]
async fn an_unreachable_home_server_pauses_a_session_once_its_cache_window_is_over() {
    two!(a, b, mesh, &[("HARMONY_CACHE_TTL_SECS", "1")], &[]);
    let alice = a.actor("alice").await;
    let token = fsat(&b, &alice).await;
    mesh.set_down("a.test", true);
    tokio::time::sleep(Duration::from_millis(2200)).await;
    assert_eq!(chat_ok(&b, &token).await, StatusCode::SERVICE_UNAVAILABLE);
    mesh.set_down("a.test", false);
    assert_eq!(chat_ok(&b, &token).await, StatusCode::OK);
}

#[tokio::test]
async fn the_periodic_recheck_ends_sessions_whose_cert_was_revoked() {
    two!(a, b, mesh, &[], &[("HARMONY_FEDERATION_RECHECK_SECS", "1")]);
    let alice = a.actor("alice").await;
    let bob = a.actor("bob").await;
    let _ = fsat(&b, &alice).await;
    let bob_token = fsat(&b, &bob).await;
    // Nothing is due yet.
    assert_eq!(lifecycle::recheck_due(&b.state).await, 0);
    a.call(
        "DELETE",
        &format!("{BASE}/sessions/{}", alice.record),
        Some(&alice.hsat),
        None,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(2200)).await;
    assert_eq!(lifecycle::recheck_due(&b.state).await, 1);
    let active: i64 =
        sqlx::query_scalar("SELECT count(*) FROM foreign_sessions WHERE revoked_at IS NULL")
            .fetch_one(&b.pool)
            .await
            .unwrap();
    assert_eq!(active, 1);
    assert_eq!(chat_ok(&b, &bob_token).await, StatusCode::OK);
}

/// Serves a node over HTTP on an ephemeral port and returns the gateway URL.
async fn next(
    events: &mut harmony_client::gateway::GatewayEvents,
) -> harmony_client::gateway::GatewayEvent {
    tokio::time::timeout(Duration::from_secs(5), events.next_event())
        .await
        .unwrap()
        .unwrap()
}

async fn serve_gateway(node: &Node) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = node.router.clone();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    format!("ws://{addr}/.p2/core/v1/gateway")
}

#[tokio::test]
async fn an_fsat_opens_a_gateway_connection_that_the_invalidation_closes() {
    use harmony_client::gateway::{GatewayClient, GatewayClientConfig, GatewayEvent};
    two!(a, b, mesh);
    let alice = a.actor("alice").await;
    let token = fsat(&b, &alice).await;
    let url = serve_gateway(&b).await;
    let (_client, mut events) =
        GatewayClient::connect_native(GatewayClientConfig::new(&url, &token));
    assert_eq!(
        next(&mut events).await,
        GatewayEvent::Connected { resumed: false }
    );
    assert!(
        b.state
            .gateway
            .hub()
            .has_session(&harmony_server::gateway::SessionKey::new(
                alice.fid.clone(),
                alice.session_id.clone()
            ))
    );

    let now = harmony_server::identity::now_secs();
    let (status, _) = b
        .call(
            "POST",
            &format!("{BASE}/idcert/invalidate"),
            None,
            Some(alice.invalidation(now)),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    loop {
        if matches!(next(&mut events).await, GatewayEvent::Closed { .. }) {
            break;
        }
    }
    assert!(
        !b.state
            .gateway
            .hub()
            .has_session(&harmony_server::gateway::SessionKey::new(
                alice.fid.clone(),
                alice.session_id.clone()
            ))
    );
}

#[tokio::test]
async fn the_home_server_tells_the_actors_other_sessions_of_an_invalidation() {
    use harmony_client::gateway::{GatewayClient, GatewayClientConfig, GatewayEvent};
    use harmony_core::gateway::ServerPayload;
    two!(a, b, mesh);
    let laptop = a.actor("alice").await;
    let phone = a.actor("alice").await;
    let url = serve_gateway(&a).await;
    let (_client, mut events) =
        GatewayClient::connect_native(GatewayClientConfig::new(&url, &phone.hsat));
    assert_eq!(
        next(&mut events).await,
        GatewayEvent::Connected { resumed: false }
    );

    let now = harmony_server::identity::now_secs();
    let (status, _) = a
        .call(
            "POST",
            &format!("{BASE}/idcert/invalidate"),
            None,
            Some(laptop.invalidation(now)),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let GatewayEvent::Event(ServerPayload::ActorCertificateInvalidation(event)) =
        next(&mut events).await
    else {
        panic!("expected an Actor Certificate Invalidation");
    };
    // Clients verify it against the certificate's own key (§10.7.6).
    event.verify(&laptop.cert).unwrap();
    assert_eq!(event.invalid_since, now);
    drop(b);
}

#[derive(Default)]
struct RetiredLog(std::sync::Mutex<Vec<String>>);

impl harmony_server::gateway::ServiceHooks for RetiredLog {
    fn device_retired<'a>(
        &'a self,
        key: &'a harmony_server::gateway::SessionKey,
    ) -> harmony_server::gateway::BoxFuture<'a, ()> {
        self.0.lock().unwrap().push(key.session.to_string());
        Box::pin(async {})
    }
}

#[tokio::test]
async fn a_local_revocation_retires_the_device_for_the_extensions() {
    two!(a, _b, mesh);
    let alice = a.actor("alice").await;
    let log = Arc::new(RetiredLog::default());
    a.state.gateway.add_hooks(log.clone());
    let now = harmony_server::identity::now_secs();
    let (status, body) = a
        .call(
            "POST",
            &format!("{BASE}/idcert/invalidate"),
            None,
            Some(alice.invalidation(now)),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(*log.0.lock().unwrap(), vec![alice.session_id.to_string()]);
}

#[tokio::test]
async fn a_rotated_key_cannot_push_the_new_one_out() {
    // Making a second certificate is a sensitive action.
    let mesh = std::sync::Arc::new(fed_support::Mesh::default());
    let Some(a) = fed_support::Node::with_header_sensitive("a.test", &mesh, &[]).await else {
        return;
    };
    let b = fed_support::Node::with_header_sensitive("b.test", &mesh, &[])
        .await
        .unwrap();
    let alice = a.actor("alice").await;
    fsat(&b, &alice).await;
    // Alice rotates her key: same session ID, new certificate.
    let key = harmony_core::keys::SigningKey::generate(&mut rand::rngs::OsRng);
    let csr =
        harmony_core::certs::IdCsr::actor(&alice.fid, alice.session_id.clone(), &key).unwrap();
    let (status, _, body) = a
        .raw(
            "POST",
            &format!("{BASE}/idcert/generate"),
            Some(&alice.hsat),
            &[
                ("content-type", "application/json"),
                ("x-sensitive-action", "1"),
            ],
            json!({ "idCsr": csr.to_pem() }).to_string().into_bytes(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let cert = harmony_core::certs::IdCert::from_pem(body["idCert"].as_str().unwrap()).unwrap();
    let rotated = Actor {
        fid: alice.fid.clone(),
        session_id: alice.session_id.clone(),
        key,
        cert,
        hsat: alice.hsat.clone(),
        record: alice.record,
    };
    let token = fsat(&b, &rotated).await;
    assert_eq!(chat_ok(&b, &token).await, StatusCode::OK);
    // The old key, in somebody else's hands.
    let (status, body) = b.key_trial(&alice).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(chat_ok(&b, &token).await, StatusCode::OK);
}

#[tokio::test]
async fn a_rotated_key_cannot_push_out_a_baseline_session_of_the_new_one() {
    // Making a second certificate is a sensitive action.
    let mesh = std::sync::Arc::new(fed_support::Mesh::default());
    let Some(a) = fed_support::Node::with_header_sensitive("a.test", &mesh, &[]).await else {
        return;
    };
    let outage = [
        ("HARMONY_CONTINUITY_ATTEMPTS", "3"),
        ("HARMONY_CONTINUITY_ATTEMPT_GAP_SECS", "0"),
    ];
    let b = fed_support::Node::with_header_sensitive("b.test", &mesh, &outage)
        .await
        .unwrap();
    let alice = a.actor("alice").await;
    fsat(&b, &alice).await;
    // Alice rotates her key: same session ID, new certificate.
    let key = harmony_core::keys::SigningKey::generate(&mut rand::rngs::OsRng);
    let csr =
        harmony_core::certs::IdCsr::actor(&alice.fid, alice.session_id.clone(), &key).unwrap();
    let (status, _, body) = a
        .raw(
            "POST",
            &format!("{BASE}/idcert/generate"),
            Some(&alice.hsat),
            &[
                ("content-type", "application/json"),
                ("x-sensitive-action", "1"),
            ],
            json!({ "idCsr": csr.to_pem() }).to_string().into_bytes(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let cert = harmony_core::certs::IdCert::from_pem(body["idCert"].as_str().unwrap()).unwrap();
    let rotated = Actor {
        fid: alice.fid.clone(),
        session_id: alice.session_id.clone(),
        key,
        cert,
        hsat: alice.hsat.clone(),
        record: alice.record,
    };
    fsat(&b, &rotated).await;
    // Alice's server goes away, and her device goes on with a baseline session.
    mesh.set_down("a.test", true);
    tokio::time::sleep(std::time::Duration::from_millis(2200)).await;
    for _ in 0..3 {
        b.state.federation.resolver.probe("a.test").await;
    }
    let (status, answer) = b.key_trial(&rotated).await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    assert_eq!(answer["profile"], "baseline");
    // The old key, in somebody else's hands.
    let (status, answer) = b.key_trial(&alice).await;
    // No baseline session: with the home server away that is all this trial could get.
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    let live: Vec<String> = sqlx::query_scalar(
        "SELECT cert_serial FROM foreign_sessions WHERE fid = $1 AND revoked_at IS NULL",
    )
    .bind(alice.fid.to_string())
    .fetch_all(&b.pool)
    .await
    .unwrap();
    assert_eq!(live, vec![rotated.cert.serial().to_decimal()]);
    // The new one still replaces its own token.
    let (status, answer) = b.key_trial(&rotated).await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
}
