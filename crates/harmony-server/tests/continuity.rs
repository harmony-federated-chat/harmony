// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Continuity (core §11) between two servers in one process: `a.test` is the home server of
//! alice and goes down, `b.test` hosts a community she is in. Covers the mode changes and their
//! opcode 13 events over a real gateway connection, what each profile permits, the baseline
//! session, and resolving messages accepted as `degradedContinuity` once the home server is
//! back. Needs `HARMONY_TEST_DATABASE_URL`.

mod fed_support;

use std::{sync::Arc, time::Duration};

use axum::http::StatusCode;
use fed_support::{Actor, BASE, Mesh, Node, fsat};
use harmony_client::gateway::{GatewayClient, GatewayClientConfig, GatewayEvent, GatewayEvents};
use harmony_core::{
    challenge::{ChallengeString, KeyTrialRequest},
    gateway::{ContinuityModeChange, ContinuityProfile, LeftReason, ServerPayload},
};
use harmony_server::{
    chat::{
        ChatServices, b64u,
        envelope::{EnvelopeRequest, outer_tbs},
        extension_with_handle, now_ms,
    },
    federation::{
        continuity::{self, ChatApplier},
        lifecycle,
    },
    identity::now_secs,
};
use serde_json::{Value, json};

const CHAT: &str = "/.p2/harmony-chat/v0";

/// The two servers. `a` hands out cache information that lasts a second, so a short wait ends
/// it; `b` deems a home server unreachable after five failed requests, with no pause between them.
/// The servers' names. With `HARMONY_TEST_PORTED` set they carry a port (`a.test:8443`, core
/// §3.1), and the same tests then cover continuity and baseline sessions of ported servers.
fn a_host() -> &'static str {
    if std::env::var_os("HARMONY_TEST_PORTED").is_some() {
        "a.test:8443"
    } else {
        "a.test"
    }
}

fn b_host() -> &'static str {
    if std::env::var_os("HARMONY_TEST_PORTED").is_some() {
        "b.test:9443"
    } else {
        "b.test"
    }
}

async fn pair() -> Option<(Arc<Mesh>, Node, Node)> {
    pair_with_attempts("5").await
}

/// `b` calls a home server unreachable after this many failed attempts.
async fn pair_with_attempts(attempts: &str) -> Option<(Arc<Mesh>, Node, Node)> {
    let mesh = Arc::new(Mesh::default());
    let a = Node::new(a_host(), &mesh, &[("HARMONY_CACHE_TTL_SECS", "1")]).await?;
    let b = Node::new(
        b_host(),
        &mesh,
        &[
            ("HARMONY_CONTINUITY_ATTEMPTS", attempts),
            ("HARMONY_CONTINUITY_ATTEMPT_GAP_SECS", "0"),
        ],
    )
    .await?;
    Some((mesh, a, b))
}

/// Takes `a` down and lets the cache information of its certificates run out.
async fn a_goes_down(mesh: &Mesh) {
    mesh.set_down(a_host(), true);
    tokio::time::sleep(Duration::from_millis(2300)).await;
}

async fn next(events: &mut GatewayEvents) -> GatewayEvent {
    tokio::time::timeout(Duration::from_secs(10), events.next_event())
        .await
        .expect("a gateway event in time")
        .expect("the gateway client is running")
}

/// The next continuity mode change, skipping other events.
async fn next_mode(events: &mut GatewayEvents) -> ContinuityModeChange {
    loop {
        if let GatewayEvent::Event(ServerPayload::ContinuityModeChange(change)) = next(events).await
        {
            return change;
        }
    }
}

async fn serve(node: &Node) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let router = node.router.clone();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    format!("ws://localhost:{port}/.p2/core/v1/gateway")
}

async fn connect(url: &str, token: &str) -> (GatewayClient, GatewayEvents) {
    let (client, mut events) = GatewayClient::connect_native(GatewayClientConfig::new(url, token));
    assert_eq!(
        next(&mut events).await,
        GatewayEvent::Connected { resumed: false }
    );
    (client, events)
}

/// A community on `host` owned by `owner` (an actor of the host), with an invite.
async fn community_with_invite(
    host: &Node,
    owner: &Actor,
    policy: Option<Value>,
) -> (Value, String) {
    let (status, view) = host
        .call(
            "POST",
            &format!("{CHAT}/communities"),
            Some(&owner.hsat),
            Some(json!({ "name": "Club" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{view}");
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    if let Some(policy) = policy {
        let (status, body) = host
            .call(
                "PATCH",
                &format!("{CHAT}/communities/{id}"),
                Some(&owner.hsat),
                Some(json!({ "federation_policy": policy })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let (status, invite) = host
        .call(
            "POST",
            &format!("{CHAT}/communities/{id}/invites"),
            Some(&owner.hsat),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{invite}");
    (view, invite["code"].as_str().unwrap().to_owned())
}

fn code(body: &Value) -> &str {
    body["code"].as_str().unwrap_or_default()
}

fn envelope(
    actor: &Actor,
    channel: &str,
    group: &str,
    signer: &harmony_core::keys::SigningKey,
) -> EnvelopeRequest {
    let mut req = EnvelopeRequest {
        channel_id: Some(channel.to_owned()),
        kind: "message".into(),
        target_id: None,
        author: actor.fid.to_string(),
        session_id: actor.session_id.to_string(),
        cert_serial: actor.cert.serial().to_decimal(),
        group_id: group.to_owned(),
        epoch: 0,
        nonce: b64u(&rand::random::<[u8; 24]>()),
        ciphertext: b64u(&[7u8; 300]),
        client_ref: b64u(&rand::random::<[u8; 16]>()),
        client_ts: now_ms(),
        attachment_ids: vec![],
        mention_hints: None,
        reaction_tag: None,
        signature: String::new(),
    };
    req.signature = b64u(&signer.sign(&outer_tbs(&req, channel)).to_bytes());
    req
}

/// Gives the channel an MLS group whose roster is `devices`, as the MLS
/// delivery would after the handshake (these tests are not about MLS).
async fn give_group(host: &Node, channel: &str, devices: &[&Actor]) -> String {
    let group = b64u(&rand::random::<[u8; 16]>());
    let now = now_ms();
    sqlx::query(
        "INSERT INTO chat_groups (group_id, kind, group_info, created_at, last_commit_at) \
         VALUES ($1, 'scope', 'x', $2, $2)",
    )
    .bind(&group)
    .bind(now)
    .execute(&host.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE chat_channels SET group_id = $2 WHERE id = $1")
        .bind(channel)
        .bind(&group)
        .execute(&host.pool)
        .await
        .unwrap();
    for d in devices {
        sqlx::query("INSERT INTO chat_group_members (group_id, fid, session_id, joined_epoch) VALUES ($1, $2, $3, 0)")
            .bind(&group)
            .bind(d.fid.to_string())
            .bind(d.session_id.as_str())
            .execute(&host.pool)
            .await
            .unwrap();
    }
    group
}

/// bob's community on `b` with a `general` channel, alice (of `a`) a member with an MLS group
/// that has both devices. Returns the channel id and the group id.
async fn community(b: &Node, bob: &Actor, alice: &Actor, token: &str) -> (String, String) {
    let (view, invite) = community_with_invite(b, bob, None).await;
    let (status, joined) = b
        .call(
            "POST",
            &format!("{CHAT}/invites/{invite}/accept"),
            Some(token),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{joined}");
    let general = view["channels"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "general")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let group = give_group(b, &general, &[bob, alice]).await;
    (general, group)
}

async fn send(b: &Node, token: &str, channel: &str, req: &EnvelopeRequest) -> (StatusCode, Value) {
    b.call(
        "POST",
        &format!("{CHAT}/channels/{channel}/messages"),
        Some(token),
        Some(serde_json::to_value(req).unwrap()),
    )
    .await
}

async fn messages(b: &Node, token: &str, channel: &str) -> Vec<Value> {
    let (status, body) = b
        .call(
            "GET",
            &format!("{CHAT}/channels/{channel}/messages"),
            Some(token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["items"].as_array().unwrap().clone()
}

/// A key trial of `actor` answering a fresh challenge string of `host`.
async fn trial_body(host: &Node, actor: &Actor) -> Value {
    let (_, challenge) = host.challenge().await;
    let parsed =
        ChallengeString::parse_for_actor(challenge.as_bytes(), &host.domain, now_secs()).unwrap();
    let trial = KeyTrialRequest::new(
        &parsed,
        &actor.key,
        actor.fid.clone(),
        actor.cert.serial().clone(),
    );
    let mut body = serde_json::to_value(&trial).unwrap();
    body["challenge"] = json!(challenge);
    body
}

#[tokio::test]
async fn a_session_goes_restricted_when_the_home_server_stays_unreachable_and_leaves_when_it_returns()
 {
    let Some((mesh, a, b)) = pair_with_attempts("40").await else {
        return;
    };
    let alice = a.actor("alice").await;
    let token = fsat(&b, &alice).await;
    let url = serve(&b).await;
    let (_client, mut events) = connect(&url, &token).await;

    a_goes_down(&mesh).await;
    // One round of attempts is not enough to call the home server unreachable (§11.2.2).
    continuity::sweep(&b.state).await;
    let (status, body) = b
        .call("GET", &format!("{CHAT}/communities"), Some(&token), None)
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::SERVICE_UNAVAILABLE, "UNAVAILABLE")
    );
    // More attempts do: restricted, and the session is told (opcode 13).
    for _ in 0..40 {
        b.state.federation.resolver.probe(a_host()).await;
    }
    continuity::sweep(&b.state).await;
    assert_eq!(
        next_mode(&mut events).await,
        ContinuityModeChange::Entered {
            profile: ContinuityProfile::Restricted
        }
    );
    // Reading works; writing does not (§11.2.2).
    let (status, _) = b
        .call("GET", &format!("{CHAT}/communities"), Some(&token), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = b
        .call(
            "POST",
            &format!("{CHAT}/communities"),
            Some(&token),
            Some(json!({ "name": "Nope" })),
        )
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::SERVICE_UNAVAILABLE, "CONTINUITY_RESTRICTED")
    );
    // Sweeping again changes nothing and sends nothing.
    assert_eq!(continuity::sweep(&b.state).await, 0);

    // The home server returns: the session leaves continuity mode.
    mesh.set_down(a_host(), false);
    continuity::sweep(&b.state).await;
    assert_eq!(
        next_mode(&mut events).await,
        ContinuityModeChange::Left { reason: None }
    );
    let (_, body) = b
        .call(
            "POST",
            &format!("{CHAT}/communities"),
            Some(&token),
            Some(json!({ "name": "Nope" })),
        )
        .await;
    assert_ne!(code(&body), "CONTINUITY_RESTRICTED");
}

#[tokio::test]
async fn a_connection_made_in_continuity_mode_hears_it_first() {
    let Some((mesh, a, b)) = pair().await else {
        return;
    };
    let alice = a.actor("alice").await;
    let token = fsat(&b, &alice).await;
    a_goes_down(&mesh).await;
    continuity::sweep(&b.state).await;
    continuity::sweep(&b.state).await;

    // Identify only now, with the home server down: the first event after the ACK is the mode.
    let url = serve(&b).await;
    let (_client, mut events) = connect(&url, &token).await;
    assert_eq!(
        next(&mut events).await,
        GatewayEvent::Event(ServerPayload::ContinuityModeChange(
            ContinuityModeChange::Entered {
                profile: ContinuityProfile::Restricted
            }
        ))
    );
}

#[tokio::test]
async fn concurrent_sweeps_announce_a_transition_only_once() {
    let Some((mesh, a, b)) = pair().await else {
        return;
    };
    let alice = a.actor("alice").await;
    let token = fsat(&b, &alice).await;
    let url = serve(&b).await;
    let (_client, mut events) = connect(&url, &token).await;
    a_goes_down(&mesh).await;
    // Enough attempts for the home server to count as unreachable, then many sweeps at once
    // (the periodic sweeper runs beside any explicit one).
    for _ in 0..8 {
        b.state.federation.resolver.probe(a_host()).await;
    }
    let sweeps: Vec<_> = (0..8)
        .map(|_| {
            let state = b.state.clone();
            tokio::spawn(async move { continuity::sweep(&state).await })
        })
        .collect();
    let mut changed = 0;
    for sweep in sweeps {
        changed += sweep.await.unwrap();
    }
    // The periodic sweeper may have won it before these did; no more than one ever does.
    assert!(changed <= 1, "{changed} sweeps announced the transition");
    assert_eq!(
        next_mode(&mut events).await,
        ContinuityModeChange::Entered {
            profile: ContinuityProfile::Restricted
        }
    );
    // Opcode 13 is sent on transitions only (§10.7.10): nothing follows.
    let more = tokio::time::timeout(Duration::from_millis(1500), next_mode(&mut events)).await;
    assert!(more.is_err(), "a second mode event arrived: {more:?}");
}

#[tokio::test]
async fn an_upgraded_session_sends_degraded_messages_that_resolve_when_the_home_server_returns() {
    let Some((mesh, a, b)) = pair().await else {
        return;
    };
    let bob = b.actor("bob").await;
    let alice = a.actor("alice").await;
    let token = fsat(&b, &alice).await;
    let (general, group) = community(&b, &bob, &alice, &token).await;
    let url = serve(&b).await;
    let (_client, mut events) = connect(&url, &token).await;
    let (_ext, handle) = extension_with_handle(&b.state, ChatServices::new(&b.state));
    let applier = ChatApplier(handle);

    a_goes_down(&mesh).await;
    continuity::sweep(&b.state).await;
    continuity::sweep(&b.state).await;
    assert_eq!(
        next_mode(&mut events).await,
        ContinuityModeChange::Entered {
            profile: ContinuityProfile::Restricted
        }
    );
    // Restricted: no messages.
    let req = envelope(&alice, &general, &group, &alice.key);
    let (status, body) = send(&b, &token, &general, &req).await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::SERVICE_UNAVAILABLE, "CONTINUITY_RESTRICTED")
    );

    // A key trial upgrades it to the availability profile (§11.2.3); a trial for another
    // actor's key does not.
    let other = a.actor("mallory").await;
    let (status, _) = b
        .call(
            "POST",
            &format!("{BASE}/session/upgrade"),
            Some(&token),
            Some(trial_body(&b, &other).await),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, body) = b
        .call(
            "POST",
            &format!("{BASE}/session/upgrade"),
            Some(&token),
            Some(trial_body(&b, &alice).await),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["profile"], "availability");
    assert_eq!(
        next_mode(&mut events).await,
        ContinuityModeChange::Entered {
            profile: ContinuityProfile::Availability
        }
    );

    // The message is accepted, marked degradedContinuity, and its resolution record is stored.
    let (status, body) = send(&b, &token, &general, &req).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["verification"], "degradedContinuity");
    let id = body["id"].as_str().unwrap().to_owned();
    let open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM continuity_resolutions \
         WHERE subject_id = $1 AND resolved_state IS NULL AND cert_serial = $2",
    )
    .bind(&id)
    .bind(alice.cert.serial().to_decimal())
    .fetch_one(&b.pool)
    .await
    .unwrap();
    assert_eq!(open, 1);
    // Everyone sees it as degraded, not as verified.
    let listed = messages(&b, &bob.hsat, &general).await;
    assert_eq!(listed[0]["verification"], "degradedContinuity");

    // Still down: nothing can be resolved, and the message stays degraded (a valid end state).
    assert_eq!(continuity::resolve_pending(&b.state, &applier).await, 0);
    assert_eq!(
        messages(&b, &bob.hsat, &general).await[0]["verification"],
        "degradedContinuity"
    );

    // The home server returns: the record is resolved from signed evidence for the send time.
    mesh.set_down(a_host(), false);
    assert_eq!(continuity::resolve_pending(&b.state, &applier).await, 1);
    assert_eq!(
        messages(&b, &bob.hsat, &general).await[0]["verification"],
        "currentVerified"
    );
    // Nothing is left to do, and the session is back to normal.
    assert_eq!(continuity::resolve_pending(&b.state, &applier).await, 0);
    continuity::sweep(&b.state).await;
    assert_eq!(
        next_mode(&mut events).await,
        ContinuityModeChange::Left { reason: None }
    );
}

#[tokio::test]
async fn a_degraded_message_of_a_certificate_revoked_before_it_was_sent_resolves_to_revoked() {
    let Some((mesh, a, b)) = pair().await else {
        return;
    };
    let bob = b.actor("bob").await;
    let alice = a.actor("alice").await;
    let token = fsat(&b, &alice).await;
    let (general, group) = community(&b, &bob, &alice, &token).await;
    let (_ext, handle) = extension_with_handle(&b.state, ChatServices::new(&b.state));
    let applier = ChatApplier(handle);

    // The certificate was revoked at A a minute ago, but B has not heard (A went down first).
    a_goes_down(&mesh).await;
    for _ in 0..8 {
        b.state.federation.resolver.probe(a_host()).await;
    }
    continuity::sweep(&b.state).await;
    let (status, _) = b
        .call(
            "POST",
            &format!("{BASE}/session/upgrade"),
            Some(&token),
            Some(trial_body(&b, &alice).await),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = send(
        &b,
        &token,
        &general,
        &envelope(&alice, &general, &group, &alice.key),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    mesh.set_down(a_host(), false);
    let (status, _) = a
        .call(
            "POST",
            &format!("{BASE}/idcert/invalidate"),
            None,
            Some(alice.invalidation(now_secs().saturating_sub(60))),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    assert_eq!(continuity::resolve_pending(&b.state, &applier).await, 1);
    assert_eq!(
        messages(&b, &bob.hsat, &general).await[0]["verification"],
        "revoked"
    );
}

#[tokio::test]
async fn a_revocation_downgrades_a_session_in_continuity_mode_to_baseline() {
    let Some((mesh, a, b)) = pair().await else {
        return;
    };
    let alice = a.actor("alice").await;
    let token = fsat(&b, &alice).await;
    let url = serve(&b).await;
    let (_client, mut events) = connect(&url, &token).await;
    a_goes_down(&mesh).await;
    continuity::sweep(&b.state).await;
    continuity::sweep(&b.state).await;
    assert_eq!(
        next_mode(&mut events).await,
        ContinuityModeChange::Entered {
            profile: ContinuityProfile::Restricted
        }
    );

    // Alice's own signed notice reaches B: the session is not ended but downgraded (§11.2.2).
    let (status, _) = b
        .call(
            "POST",
            &format!("{BASE}/idcert/invalidate"),
            None,
            Some(alice.invalidation(now_secs())),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        next_mode(&mut events).await,
        ContinuityModeChange::Entered {
            profile: ContinuityProfile::Baseline
        }
    );
    // The FSAT no longer works.
    let (status, _) = b
        .call("GET", &format!("{CHAT}/communities"), Some(&token), None)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Another key trial gets a BSAT: the certificate is known here, and the home server cannot
    // vouch for it (§11.2.1). The answer says so.
    let (status, body) = b.key_trial(&alice).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["profile"], "baseline");
    let bsat = body["access_token"].as_str().unwrap().to_owned();
    assert!(bsat.starts_with("fbsat_"), "{bsat}");
    // Baseline operations only: no chat, no export, and the BSAT is no FSAT.
    let (status, _) = b
        .call("GET", &format!("{CHAT}/communities"), Some(&bsat), None)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = b
        .call("POST", &format!("{BASE}/export"), Some(&bsat), None)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // Re-signing is a baseline operation: the request gets past authentication.
    let (status, body) = b
        .call(
            "POST",
            &format!("{BASE}/resign/grants"),
            Some(&bsat),
            Some(json!({ "new": format!("alice2@{}", a_host()), "allowedResigningKeys": ["00"] })),
        )
        .await;
    assert_ne!(status, StatusCode::UNAUTHORIZED, "{body}");
    // The new actor's routes and everything else in migration still refuse a BSAT.
    for (method, path) in [
        ("GET", format!("{BASE}/resign/alice2@{}", a_host())),
        ("POST", format!("{BASE}/resign/alice2@{}", a_host())),
    ] {
        let (status, _) = b.call(method, &path, Some(&bsat), Some(json!({}))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
    }
    // The baseline session may open the gateway, and is told what it is first.
    let (_client, mut baseline_events) = connect(&url, &bsat).await;
    assert_eq!(
        next_mode(&mut baseline_events).await,
        ContinuityModeChange::Entered {
            profile: ContinuityProfile::Baseline
        }
    );
}

#[tokio::test]
async fn a_certificate_this_server_does_not_know_gets_no_baseline_session() {
    let Some((mesh, a, b)) = pair().await else {
        return;
    };
    let alice = a.actor("alice").await;
    // B has never seen this certificate: no key trial before the outage.
    a_goes_down(&mesh).await;
    continuity::sweep(&b.state).await;
    for _ in 0..3 {
        b.state.federation.resolver.probe(a_host()).await;
    }
    let (status, _) = b.key_trial(&alice).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn an_expired_fsat_downgrades_to_baseline_and_the_baseline_ends_when_the_home_server_returns()
{
    let Some((mesh, a, b)) = pair().await else {
        return;
    };
    let alice = a.actor("alice").await;
    let token = fsat(&b, &alice).await;
    let url = serve(&b).await;
    let (_client, mut events) = connect(&url, &token).await;
    a_goes_down(&mesh).await;
    continuity::sweep(&b.state).await;
    continuity::sweep(&b.state).await;
    assert_eq!(
        next_mode(&mut events).await,
        ContinuityModeChange::Entered {
            profile: ContinuityProfile::Restricted
        }
    );
    // Local session rules end the session (the FSAT expired): baseline.
    sqlx::query("UPDATE foreign_sessions SET expires_at = $1")
        .bind(i64::try_from(now_secs()).unwrap() - 1)
        .execute(&b.pool)
        .await
        .unwrap();
    continuity::sweep(&b.state).await;
    assert_eq!(
        next_mode(&mut events).await,
        ContinuityModeChange::Entered {
            profile: ContinuityProfile::Baseline
        }
    );
    let (status, body) = b.key_trial(&alice).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["profile"], "baseline");
    let bsat = body["access_token"].as_str().unwrap().to_owned();
    let (_client, mut baseline_events) = connect(&url, &bsat).await;
    assert_eq!(
        next_mode(&mut baseline_events).await,
        ContinuityModeChange::Entered {
            profile: ContinuityProfile::Baseline
        }
    );

    // The home server answers again and the certificate validates: the baseline session ends
    // with `left` and `recovered`, and the connection is closed with 4003 (§11.2.1).
    mesh.set_down(a_host(), false);
    // Not counted: the server sweeps by itself every second, and only one of the two announces it.
    continuity::sweep(&b.state).await;
    assert_eq!(
        next_mode(&mut baseline_events).await,
        ContinuityModeChange::Left {
            reason: Some(LeftReason::Recovered)
        }
    );
    loop {
        if let GatewayEvent::Disconnected { code, .. } | GatewayEvent::Closed { code, .. } =
            next(&mut baseline_events).await
        {
            assert_eq!(code, Some(4003));
            break;
        }
    }
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM foreign_sessions WHERE revoked_at IS NULL AND token_kind = 'bsat'",
    )
    .fetch_one(&b.pool)
    .await
    .unwrap();
    assert_eq!(live, 0);
    // A normal key trial gives an FSAT again.
    let (status, body) = b.key_trial(&alice).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(body["access_token"].as_str().unwrap().starts_with("fsat_"));
    assert!(body.get("profile").is_none());
    let _ = lifecycle::recheck_due(&b.state).await;
}
