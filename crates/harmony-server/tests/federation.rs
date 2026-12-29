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
use harmony_e2ee::approval::{ApprovalKind, ApprovalStatement, Revocation};
use harmony_server::config::FederationConfig;
use harmony_server::federation::{CertResolver, CertStatus, NoPeers, ServerPolicy, lifecycle};
use serde_json::{Value, json};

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
    // The notice is still known after a restart.
    let restarted = CertResolver::new(
        Arc::new(NoPeers),
        ServerPolicy::from_config(&FederationConfig::default()),
    )
    .with_store(b.pool.clone());
    let serial = alice.cert.serial();
    assert!(restarted.is_marked_invalidated(&alice.fid, serial).await);
    assert!(matches!(
        restarted.actor_status(&alice.fid, serial, true).await,
        CertStatus::Revoked
    ));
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
    let port = listener.local_addr().unwrap().port();
    let router = node.router.clone();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    format!("ws://localhost:{port}/.p2/core/v1/gateway")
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

// Blocking ends a live connection and the session at once, and unblocking lets the actor sign
// in again.
#[tokio::test]
async fn blocking_a_server_closes_its_connections_and_revokes_its_sessions() {
    use harmony_client::gateway::{GatewayClient, GatewayClientConfig, GatewayEvent};
    use harmony_server::federation::blocks;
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
    let key = harmony_server::gateway::SessionKey::new(alice.fid.clone(), alice.session_id.clone());
    assert!(b.state.gateway.hub().has_session(&key));

    blocks::put(&b.state, "a.test", true, None, "boss@b.test")
        .await
        .unwrap();
    assert!(!b.state.gateway.hub().has_session(&key));
    loop {
        if matches!(next(&mut events).await, GatewayEvent::Closed { .. }) {
            break;
        }
    }
    let (live,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM foreign_sessions WHERE fid = $1 AND revoked_at IS NULL",
    )
    .bind(alice.fid.to_string())
    .fetch_one(&b.pool)
    .await
    .unwrap();
    assert_eq!(live, 0);
    let (status, _) = b.key_trial(&alice).await;
    assert_ne!(status, StatusCode::CREATED);

    // A restart reads the block from the database again.
    b.state.federation.policy.set_added([]);
    blocks::load(&b.state).await.unwrap();
    assert!(!b.state.federation.policy.permits("a.test"));

    blocks::delete(&b.state, "a.test").await.unwrap();
    fsat(&b, &alice).await;
}

/// Reaches the mesh, but blocks `a.test` at `node` the first time it is asked for an actor's
/// certificates: a block that arrives while a re-check is under way.
struct BlockMeanwhile {
    mesh: Arc<Mesh>,
    node: std::sync::Mutex<Option<harmony_server::AppState>>,
}

impl harmony_server::federation::Peers for BlockMeanwhile {
    fn server_cert<'a>(
        &'a self,
        domain: &'a str,
    ) -> harmony_server::gateway::BoxFuture<
        'a,
        Result<harmony_server::federation::CertBundle, harmony_server::federation::PeerError>,
    > {
        self.mesh.server_cert(domain)
    }

    fn actor_certs<'a>(
        &'a self,
        fid: &'a harmony_core::fid::Fid,
        at: Option<u64>,
    ) -> harmony_server::gateway::BoxFuture<
        'a,
        Result<Vec<harmony_server::federation::CertBundle>, harmony_server::federation::PeerError>,
    > {
        Box::pin(async move {
            let node = self.node.lock().unwrap().take();
            if let Some(state) = node {
                harmony_server::federation::blocks::put(&state, "a.test", true, None, "boss")
                    .await
                    .unwrap();
            }
            self.mesh.actor_certs(fid, at).await
        })
    }
}

#[tokio::test]
async fn a_block_during_a_re_check_does_not_retire_devices_for_good() {
    use harmony_server::federation::blocks;
    two!(a, b, mesh);
    let (alice, bob) = (a.actor("alice").await, a.actor("bob").await);
    let tokens = [fsat(&b, &alice).await, fsat(&b, &bob).await];
    for token in &tokens {
        let (status, body) = b
            .call("GET", &format!("{CHAT}/communities"), Some(token), None)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    sqlx::query("UPDATE foreign_sessions SET checked_at = 0")
        .execute(&b.pool)
        .await
        .unwrap();
    b.state.federation.set_peers(Arc::new(BlockMeanwhile {
        mesh: mesh.clone(),
        node: std::sync::Mutex::new(Some(b.state.clone())),
    }));
    harmony_server::federation::lifecycle::recheck_due(&b.state).await;
    assert!(!b.state.federation.policy.permits("a.test"));

    blocks::delete(&b.state, "a.test").await.unwrap();
    b.state.federation.set_peers(mesh.clone());
    for actor in [&alice, &bob] {
        let token = fsat(&b, actor).await;
        let (status, body) = b
            .call("GET", &format!("{CHAT}/communities"), Some(&token), None)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

// The block ends the sessions itself: the continuity sweep leaves them alone, also one it has
// read before the block reached the table.
#[tokio::test]
async fn the_continuity_sweep_leaves_a_blocked_servers_sessions_alone() {
    two!(a, b, mesh);
    let alice = a.actor("alice").await;
    fsat(&b, &alice).await;
    // In a continuity mode, from which an unusable certificate would lead to baseline.
    sqlx::query("UPDATE foreign_sessions SET continuity = 'restricted'")
        .execute(&b.pool)
        .await
        .unwrap();
    b.state
        .federation
        .policy
        .set_added([("a.test".to_owned(), true)]);
    assert_eq!(
        harmony_server::federation::continuity::sweep(&b.state).await,
        0
    );
    let marked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM foreign_sessions \
         WHERE continuity <> 'restricted' OR revoked_at IS NOT NULL",
    )
    .fetch_one(&b.pool)
    .await
    .unwrap();
    assert_eq!(marked, 0);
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

// ---- device approvals of foreign actors (harmony-chat §4.2.7) ------------------------

fn now_ms() -> u64 {
    u64::try_from(harmony_server::chat::now_ms()).unwrap()
}

/// `by` approves `new`; the root if both are the same.
fn approval(by: &Actor, new: &Actor) -> Value {
    let kind = if by.session_id == new.session_id {
        ApprovalKind::Root
    } else {
        ApprovalKind::Device
    };
    let (fid, session) = (by.fid.to_string(), new.session_id.to_string());
    let key = new.key.verifying_key();
    let st = ApprovalStatement::sign(&by.key, &fid, kind, Some(&session), &key, "code", now_ms());
    serde_json::to_value(st.unwrap()).unwrap()
}

fn revocation(by: &Actor, root: &Actor, of: &Actor, keep: &[&Value]) -> Value {
    let hash = |s: &&Value| {
        let st: ApprovalStatement = serde_json::from_value((*s).clone()).unwrap();
        st.hash().unwrap()
    };
    let keep: Vec<_> = keep.iter().map(hash).collect();
    let print = |a: &Actor| a.key.verifying_key().fingerprint();
    let fid = by.fid.to_string();
    let st = Revocation::sign(
        &by.key,
        &fid,
        &print(root),
        &[print(of)],
        &keep,
        "lost",
        now_ms(),
    );
    serde_json::to_value(st.unwrap()).unwrap()
}

/// Posts a statement at the actor's home server.
async fn publish(home: &Node, actor: &Actor, statement: Value) {
    let body = json!({ "statements": [statement] });
    let path = format!("{CHAT}/me/approvals");
    let (status, body) = home
        .call("POST", &path, Some(&actor.hsat), Some(body))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// `by` approves `new`, whose sign-in it let in: that needs no confirmation.
async fn approve(home: &Node, by: &Actor, new: &Actor) {
    approve_with(home, by, new, approval(by, new)).await;
}

async fn approve_with(home: &Node, by: &Actor, new: &Actor, statement: Value) {
    sqlx::query(
        "UPDATE sessions SET sign_in_method = 'device_flow', sign_in_approver = $2 WHERE id = $1",
    )
    .bind(new.record)
    .bind(by.record)
    .execute(&home.pool)
    .await
    .unwrap();
    publish(home, by, statement).await;
}

/// `by` signs `of` out and revokes its key, as a client does: that needs none either.
async fn sign_out(home: &Node, by: &Actor, root: &Actor, of: &Actor, keep: &[&Value]) {
    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1")
        .bind(of.record)
        .execute(&home.pool)
        .await
        .unwrap();
    publish(home, by, revocation(by, root, of, keep)).await;
}

/// Whether `host` has the device as approved, and as retired.
async fn device_at(host: &Node, actor: &Actor) -> (bool, bool) {
    sqlx::query_as("SELECT approved, retired FROM chat_devices WHERE session_id = $1")
        .bind(actor.session_id.as_str())
        .fetch_one(&host.pool)
        .await
        .unwrap()
}

/// As if `minutes` had passed since `host` asked for approvals.
async fn later(host: &Node, minutes: i64) {
    sqlx::query("UPDATE chat_devices SET approval_checked_at = approval_checked_at - $1")
        .bind(minutes * 60_000)
        .execute(&host.pool)
        .await
        .unwrap();
}

async fn eventually(what: &str, mut check: impl AsyncFnMut() -> bool) {
    for _ in 0..200 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never: {what}");
}

/// Two servers; alice of the first has a phone and a tablet with approval, both known at the
/// second with these tokens.
async fn known_abroad() -> Option<(Node, Node, Arc<Mesh>, [Actor; 2], [String; 2])> {
    let mesh = Arc::new(Mesh::default());
    let a = Node::new("a.test", &mesh, &[]).await?;
    let b = Node::new("b.test", &mesh, &[]).await?;
    let (phone, tablet) = (a.actor("alice").await, a.actor("alice").await);
    publish(&a, &phone, approval(&phone, &phone)).await;
    approve(&a, &phone, &tablet).await;
    let tokens = [fsat(&b, &phone).await, fsat(&b, &tablet).await];
    for (actor, token) in [(&phone, &tokens[0]), (&tablet, &tokens[1])] {
        // The first request makes the device known, the second asks for its approval.
        for _ in 0..2 {
            assert_eq!(chat_ok(&b, token).await, StatusCode::OK);
        }
        eventually("approved at b", async || device_at(&b, actor).await.0).await;
    }
    Some((a, b, mesh, [phone, tablet], tokens))
}

#[tokio::test]
async fn a_host_asks_again_about_approved_devices_of_other_servers() {
    let Some((a, b, mesh, [phone, tablet], tokens)) = known_abroad().await else {
        return;
    };
    // The home server keeps the end of the session to itself: b sees only the statements.
    // The phone approved the tablet: that stays.
    let kept: Value = a
        .call(
            "GET",
            &format!("{CHAT}/approvals/{}", phone.fid),
            None,
            None,
        )
        .await
        .1["items"][1]
        .clone();
    sign_out(&a, &tablet, &phone, &phone, &[&kept]).await;
    sqlx::query("UPDATE chat_devices SET approved = true, retired = false")
        .execute(&b.pool)
        .await
        .unwrap();
    let asked = mesh.approval_fetches();
    later(&b, 9).await;
    assert_eq!(chat_ok(&b, &tokens[1]).await, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(mesh.approval_fetches(), asked, "not within 10 minutes");

    later(&b, 2).await;
    let b = Arc::new(b);
    let burst: Vec<_> = (tokens.iter().cycle().take(20).cloned())
        .map(|t| {
            let b = Arc::clone(&b);
            tokio::spawn(async move { chat_ok(&b, &t).await })
        })
        .collect();
    for request in burst {
        assert_eq!(request.await.unwrap(), StatusCode::OK);
    }
    eventually("the revoked device is out", async || {
        !device_at(&b, &phone).await.0
    })
    .await;
    assert!(device_at(&b, &tablet).await.0);
    // Now that it is not approved, the phone is asked about every 10 seconds, not at once.
    assert_eq!(mesh.approval_fetches(), asked + 1, "one question for all");

    // The home server leaves the revocation out: here it stays in force.
    let path = format!("{CHAT}/approvals/{}", phone.fid);
    let (_, mut list) = a.call("GET", &path, None, None).await;
    let items = list["items"].as_array_mut().unwrap();
    items.retain(|s| s.get("revoked").is_none());
    assert_eq!(items.len(), 2);
    mesh.answer_approvals(Some(list));
    later(&b, 11).await;
    assert_eq!(chat_ok(&b, &tokens[0]).await, StatusCode::OK);
    assert_eq!(chat_ok(&b, &tokens[1]).await, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(mesh.approval_fetches(), asked + 2);
    assert!(!device_at(&b, &phone).await.0 && device_at(&b, &tablet).await.0);
}

/// A provider and a stolen key can make as many revocations as they like. What a host does not
/// keep is not forgotten.
#[tokio::test]
async fn too_many_revocations_leave_no_device_approved_at_a_host() {
    let Some((a, b, mesh, [phone, tablet], tokens)) = known_abroad().await else {
        return;
    };
    let path = format!("{CHAT}/approvals/{}", phone.fid);
    let (_, honest) = a.call("GET", &path, None, None).await;
    let fid = phone.fid.to_string();
    let root = phone.key.verifying_key().fingerprint();
    let ask = async |list: &Value, want: (bool, bool), what: &str| {
        let asked = mesh.approval_fetches();
        mesh.answer_approvals(Some(list.clone()));
        later(&b, 11).await;
        for token in &tokens {
            assert_eq!(chat_ok(&b, token).await, StatusCode::OK);
        }
        eventually("the list is asked for", async || {
            mesh.approval_fetches() > asked
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        eventually(what, async || {
            let now = (
                device_at(&b, &phone).await.0,
                device_at(&b, &tablet).await.0,
            );
            now == want
        })
        .await;
    };
    let mut many = honest.clone();
    for n in 0..60 {
        let st = Revocation::sign(&phone.key, &fid, &root, &[[n; 32]], &[], "lost", now_ms());
        let items = many["items"].as_array_mut().unwrap();
        items.push(serde_json::to_value(st.unwrap()).unwrap());
    }
    ask(&many, (false, false), "too many").await;
    ask(&honest, (false, false), "not served any more").await;
    // The user's own revocation settles it.
    let kept = &honest["items"][1];
    let mut real = honest.clone();
    let st = revocation(&tablet, &phone, &phone, &[kept]);
    real["items"].as_array_mut().unwrap().push(st);
    ask(&real, (false, true), "the user's own").await;
    ask(&honest, (false, true), "it stays").await;
}

#[tokio::test]
async fn approved_devices_keep_their_place_when_their_server_does_not_answer() {
    let Some((_a, b, mesh, [phone, tablet], tokens)) = known_abroad().await else {
        return;
    };
    let mut asked = mesh.approval_fetches();
    let mut ask = async |what: &str| {
        later(&b, 11).await;
        assert_eq!(chat_ok(&b, &tokens[0]).await, StatusCode::OK, "{what}");
        eventually(what, async || mesh.approval_fetches() > asked).await;
        asked = mesh.approval_fetches();
        tokio::time::sleep(Duration::from_millis(200)).await;
        for u in [&phone, &tablet] {
            assert_eq!(device_at(&b, u).await, (true, false), "{what}");
        }
    };
    mesh.set_down("a.test", true);
    ask("down").await;
    mesh.set_down("a.test", false);
    mesh.answer_approvals(Some(json!({ "error": "maintenance" })));
    ask("another answer").await;
    mesh.answer_approvals(None);
    ask("back").await;
}

/// A revocation ends the session of the key. Hosts learn of that by the certificate and then
/// look at the other devices too: one that only the lost device approved is out as well.
#[tokio::test]
async fn an_invalidated_certificate_makes_a_host_ask_for_the_other_devices() {
    let Some((a, b, mesh, [phone, tablet], tokens)) = known_abroad().await else {
        return;
    };
    let third = a.actor("alice").await;
    let let_in = approval(&tablet, &third);
    approve_with(&a, &tablet, &third, let_in.clone()).await;
    let token = fsat(&b, &third).await;
    for _ in 0..2 {
        assert_eq!(chat_ok(&b, &token).await, StatusCode::OK);
    }
    eventually("approved", async || device_at(&b, &third).await.0).await;

    let log = Arc::new(RetiredLog::default());
    a.state.gateway.add_hooks(log.clone());
    sign_out(&a, &phone, &phone, &tablet, &[&let_in]).await;
    let retired = log.0.lock().unwrap().clone();
    assert_eq!(
        retired,
        [tablet.session_id.to_string()],
        "voice hears it too"
    );
    assert_eq!(chat_ok(&a, &tablet.hsat).await, StatusCode::UNAUTHORIZED);
    let invalid: bool =
        sqlx::query_scalar("SELECT invalidated_at IS NOT NULL FROM id_certs WHERE session_id = $1")
            .bind(tablet.session_id.as_str())
            .fetch_one(&a.pool)
            .await
            .unwrap();
    assert!(invalid, "its certificate ends with the session");
    // The third is signed out, too, but its certificate is not reported to b.
    sign_out(&a, &phone, &phone, &third, &[]).await;

    let asked = mesh.approval_fetches();
    let now = harmony_server::identity::now_secs();
    let (status, _) = b
        .call(
            "POST",
            &format!("{BASE}/idcert/invalidate"),
            None,
            Some(tablet.invalidation(now)),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(chat_ok(&b, &tokens[1]).await, StatusCode::UNAUTHORIZED);
    eventually("the third device is out", async || {
        !device_at(&b, &third).await.0
    })
    .await;
    assert!(device_at(&b, &phone).await.0);
    assert_eq!(mesh.approval_fetches(), asked + 1);
}

#[tokio::test]
async fn a_block_entry_with_a_port_refuses_that_server_at_sign_in() {
    let mesh = Arc::new(Mesh::default());
    let (Some(a), Some(b)) = (
        Node::new("a.test:8443", &mesh, &[]).await,
        Node::new(
            "b.test",
            &mesh,
            &[("HARMONY_FEDERATION_BLOCK", "a.test:8443")],
        )
        .await,
    ) else {
        return;
    };
    let alice = a.actor("alice").await;
    let (status, body) = b.key_trial(&alice).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}
