// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The gateway end to end: the real `GatewayClient` against the server router
//! on an ephemeral port (core §10).

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use harmony_client::gateway::transport::{Connection, Connector, Frame};
use harmony_client::gateway::{
    GatewayClient, GatewayClientConfig, GatewayEvent, GatewayEvents, TransportError,
    TungsteniteConnector,
};
use harmony_core::gateway::{CertPem, ClientPayload, Envelope, Identify, ServerPayload};
use harmony_server::gateway::{
    AuthError, BoxFuture, GatewayConfig, GatewayState, SessionAuthenticator, SessionKey,
    StaticServices, gateway_router,
};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::Notify;

const WAIT: Duration = Duration::from_secs(5);

fn key(fid: &str, session: &str) -> SessionKey {
    SessionKey::new(fid.parse().unwrap(), session.parse().unwrap())
}

/// Accepts tokens of the form `<fid>/<session>`, except `bad`.
struct FakeAuth(HashMap<String, SessionKey>);

impl FakeAuth {
    fn with(tokens: &[(&str, SessionKey)]) -> Self {
        Self(
            tokens
                .iter()
                .map(|(t, k)| ((*t).to_owned(), k.clone()))
                .collect(),
        )
    }
}

impl SessionAuthenticator for FakeAuth {
    fn authenticate<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<SessionKey, AuthError>> {
        let result = self.0.get(token).cloned().ok_or(AuthError::Invalid);
        Box::pin(async move { result })
    }
}

fn fast_config() -> GatewayConfig {
    GatewayConfig {
        heartbeat_interval: Duration::from_millis(100),
        heartbeat_grace: Duration::from_millis(100),
        heartbeat_request_timeout: Duration::from_millis(150),
        identify_timeout: Duration::from_secs(2),
        resume_window: Duration::from_secs(5),
        ..GatewayConfig::default()
    }
}

fn tokens() -> FakeAuth {
    FakeAuth::with(&[
        ("a1", key("alice@example.org", "laptop")),
        ("a2", key("alice@example.org", "phone")),
        ("b1", key("bob@example.org", "laptop")),
    ])
}

fn gateway_state(config: GatewayConfig) -> GatewayState {
    GatewayState::new(
        config,
        Arc::new(tokens()),
        Arc::new(StaticServices::new(["chat", "voice"])),
    )
}

async fn serve(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // With the peer's address, as the server serves.
    let app = app.into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("ws://localhost:{port}/.p2/core/v1/gateway")
}

async fn serve_gateway(config: GatewayConfig) -> (String, GatewayState) {
    let state = gateway_state(config);
    let url = serve(gateway_router(state.clone())).await;
    (url, state)
}

fn client_config(url: &str, token: &str) -> GatewayClientConfig {
    let mut config = GatewayClientConfig::new(url, token);
    config.backoff_initial = Duration::from_millis(100);
    config.backoff_max = Duration::from_millis(400);
    config
}

async fn next(events: &mut GatewayEvents) -> GatewayEvent {
    tokio::time::timeout(WAIT, events.next_event())
        .await
        .expect("timed out waiting for a gateway event")
        .expect("event stream ended")
}

async fn expect_silence(events: &mut GatewayEvents) {
    let got = tokio::time::timeout(Duration::from_millis(300), events.next_event()).await;
    assert!(got.is_err(), "unexpected event: {got:?}");
}

fn test_event(n: u64) -> Envelope {
    Envelope::extension(
        "https://example.org/test".parse().unwrap(),
        1,
        &json!({ "n": n }),
    )
}

fn test_event_number(event: &GatewayEvent) -> u64 {
    let GatewayEvent::Event(ServerPayload::Extension(env)) = event else {
        panic!("expected an extension event, got {event:?}");
    };
    env.d.as_ref().unwrap()["n"].as_u64().unwrap()
}

async fn connected(events: &mut GatewayEvents) {
    assert_eq!(
        next(events).await,
        GatewayEvent::Connected { resumed: false }
    );
}

// ---- a raw connection, for what the client never does ----

struct Raw(<TungsteniteConnector as Connector>::Conn);

impl Raw {
    async fn open(url: &str) -> Self {
        let mut raw = Self(TungsteniteConnector.connect(url).await.unwrap());
        let hello = raw.recv().await.unwrap();
        assert_eq!(
            (hello.op, hello.s),
            (1, Some(0)),
            "Hello comes first, with s = 0"
        );
        raw
    }

    async fn send(&mut self, payload: &ClientPayload) {
        let text = serde_json::to_string(&payload.to_envelope()).unwrap();
        self.0.send_text(text).await.unwrap();
    }

    async fn send_text(&mut self, text: &str) {
        self.0.send_text(text.to_owned()).await.unwrap();
    }

    async fn identify(&mut self, token: &str) {
        self.send(&ClientPayload::Identify(Identify {
            token: token.into(),
        }))
        .await;
        let ack = self.recv().await.unwrap();
        assert_eq!((ack.op, ack.s), (12, Some(1)));
    }

    /// The next message, or the close code.
    async fn recv(&mut self) -> Result<Envelope, Option<u16>> {
        match tokio::time::timeout(WAIT, self.0.recv())
            .await
            .expect("timed out")
        {
            Frame::Text(text) => Ok(serde_json::from_str(&text).unwrap()),
            Frame::Closed { code, .. } => Err(code),
        }
    }

    async fn expect_close(&mut self, code: u16) {
        loop {
            // Events and ACKs sent before the close are skipped.
            if let Err(got) = self.recv().await {
                return assert_eq!(got, Some(code));
            }
        }
    }
}

// ---- tests ----

#[tokio::test]
async fn identify_establishes_a_session() {
    let (url, state) = serve_gateway(fast_config()).await;
    let (client, mut events) = GatewayClient::connect_native(client_config(&url, "a1"));
    connected(&mut events).await;
    assert!(state.hub().has_session(&key("alice@example.org", "laptop")));
    assert!(
        state
            .hub()
            .is_connected(&key("alice@example.org", "laptop"))
            .await
    );
    client.close();
    assert!(matches!(
        next(&mut events).await,
        GatewayEvent::Closed { .. }
    ));
}

#[tokio::test]
async fn an_invalid_token_is_closed_with_4004_and_not_retried() {
    let (url, _) = serve_gateway(fast_config()).await;
    let (_client, mut events) = GatewayClient::connect_native(client_config(&url, "bad"));
    assert_eq!(
        next(&mut events).await,
        GatewayEvent::Disconnected {
            code: Some(4004),
            reason: "invalid authentication".into()
        }
    );
    assert!(matches!(
        next(&mut events).await,
        GatewayEvent::Closed {
            code: Some(4004),
            ..
        }
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(500), events.next_event())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn heartbeats_are_acknowledged_and_keep_the_connection_open() {
    let (url, state) = serve_gateway(fast_config()).await;
    let (_client, mut events) = GatewayClient::connect_native(client_config(&url, "a1"));
    connected(&mut events).await;
    // Several heartbeat intervals plus grace pass without a disconnect.
    expect_silence(&mut events).await;
    expect_silence(&mut events).await;
    assert!(
        state
            .hub()
            .is_connected(&key("alice@example.org", "laptop"))
            .await
    );
}

#[tokio::test]
async fn a_silent_client_is_asked_for_a_heartbeat_and_then_closed_with_4009() {
    let (url, _) = serve_gateway(fast_config()).await;
    let mut raw = Raw::open(&url).await;
    raw.identify("a1").await;
    let request = raw.recv().await.unwrap();
    assert_eq!(
        (request.op, request.s),
        (11, None),
        "heartbeat request comes first"
    );
    raw.expect_close(4009).await;
}

#[tokio::test]
async fn answering_a_heartbeat_request_keeps_the_connection() {
    let (url, _) = serve_gateway(fast_config()).await;
    let mut raw = Raw::open(&url).await;
    raw.identify("a1").await;
    for _ in 0..3 {
        let request = raw.recv().await.unwrap();
        assert_eq!(request.op, 11);
        raw.send(&ClientPayload::Heartbeat(Some(1))).await;
        let ack = raw.recv().await.unwrap();
        assert_eq!(ack.op, 7);
    }
}

#[tokio::test]
async fn a_connection_that_never_identifies_times_out() {
    let config = GatewayConfig {
        identify_timeout: Duration::from_millis(200),
        ..fast_config()
    };
    let config = GatewayConfig {
        heartbeat_interval: Duration::from_secs(30),
        ..config
    };
    let (url, _) = serve_gateway(config).await;
    let mut raw = Raw::open(&url).await;
    raw.expect_close(4009).await;
}

#[tokio::test]
async fn protocol_violations_get_their_close_codes() {
    let (url, _) = serve_gateway(fast_config()).await;

    // Anything but heartbeat, identify and resume before identifying: 4003.
    let mut raw = Raw::open(&url).await;
    raw.send_text(r#"{"n":"core","op":8,"d":{"action":"subscribe","service":"chat"}}"#)
        .await;
    raw.expect_close(4003).await;

    // Identify twice: 4005.
    let mut raw = Raw::open(&url).await;
    raw.identify("a1").await;
    raw.send(&ClientPayload::Identify(Identify { token: "a1".into() }))
        .await;
    raw.expect_close(4005).await;

    // Unknown opcode: 4001.
    let mut raw = Raw::open(&url).await;
    raw.send_text(r#"{"n":"core","op":99,"d":{}}"#).await;
    raw.expect_close(4001).await;

    // Garbage and malformed payloads: 4002.
    let mut raw = Raw::open(&url).await;
    raw.send_text("not json").await;
    raw.expect_close(4002).await;
    let mut raw = Raw::open(&url).await;
    raw.send_text(r#"{"n":"core","op":2,"d":{"token":7}}"#)
        .await;
    raw.expect_close(4002).await;

    // A heartbeat acknowledging events that were never sent: 4007.
    let mut raw = Raw::open(&url).await;
    raw.identify("a1").await;
    raw.send(&ClientPayload::Heartbeat(Some(99))).await;
    raw.expect_close(4007).await;
}

#[tokio::test]
async fn too_many_messages_are_rate_limited_with_4008() {
    let config = GatewayConfig {
        rate_limit_messages: 5,
        heartbeat_interval: Duration::from_secs(30),
        ..fast_config()
    };
    let (url, _) = serve_gateway(config).await;
    let mut raw = Raw::open(&url).await;
    for _ in 0..10 {
        raw.send(&ClientPayload::Heartbeat(None)).await;
    }
    raw.expect_close(4008).await;
}

#[tokio::test]
async fn subscribing_delivers_service_events() {
    let (url, state) = serve_gateway(fast_config()).await;
    let mut config = client_config(&url, "a1");
    config.services = vec!["chat".into()];
    let (_client, mut events) = GatewayClient::connect_native(config);
    connected(&mut events).await;
    let GatewayEvent::Event(ServerPayload::ServiceChannelAck(ack)) = next(&mut events).await else {
        panic!("expected a service channel ACK");
    };
    assert!(ack.success && ack.service == "chat" && ack.error.is_none());

    assert_eq!(
        state.hub().publish_to_service("chat", &test_event(7)).await,
        1
    );
    assert_eq!(
        state
            .hub()
            .publish_to_service("voice", &test_event(8))
            .await,
        0
    );
    assert_eq!(test_event_number(&next(&mut events).await), 7);
}

#[tokio::test]
async fn unknown_services_are_refused_and_unsubscribing_stops_events() {
    let (url, state) = serve_gateway(fast_config()).await;
    let (client, mut events) = GatewayClient::connect_native(client_config(&url, "a1"));
    connected(&mut events).await;

    client.subscribe("nope");
    let GatewayEvent::Event(ServerPayload::ServiceChannelAck(ack)) = next(&mut events).await else {
        panic!("expected an ACK");
    };
    assert!(!ack.success);
    assert_eq!(ack.error.as_deref(), Some("Service not found"));

    client.subscribe("chat");
    let GatewayEvent::Event(ServerPayload::ServiceChannelAck(ack)) = next(&mut events).await else {
        panic!("expected an ACK");
    };
    assert!(ack.success);
    client.unsubscribe("chat");
    let GatewayEvent::Event(ServerPayload::ServiceChannelAck(ack)) = next(&mut events).await else {
        panic!("expected an ACK");
    };
    assert!(ack.success);
    assert_eq!(
        state.hub().publish_to_service("chat", &test_event(1)).await,
        0
    );
}

#[tokio::test]
async fn closing_a_service_tells_the_subscribers() {
    let (url, state) = serve_gateway(fast_config()).await;
    let mut config = client_config(&url, "a1");
    config.services = vec!["chat".into()];
    let (_client, mut events) = GatewayClient::connect_native(config);
    connected(&mut events).await;
    next(&mut events).await; // ACK
    state.hub().close_service("chat").await;
    let GatewayEvent::Event(ServerPayload::ServiceChannel(closed)) = next(&mut events).await else {
        panic!("expected a service channel event");
    };
    assert_eq!(closed.service, "chat");
    assert_eq!(
        state.hub().publish_to_service("chat", &test_event(1)).await,
        0
    );
}

/// A connector whose connections can be cut from the test.
#[derive(Clone)]
struct Flaky {
    cut: Arc<Notify>,
}

struct FlakyConn {
    inner: <TungsteniteConnector as Connector>::Conn,
    cut: Arc<Notify>,
}

impl Connector for Flaky {
    type Conn = FlakyConn;

    fn connect<'a>(
        &'a self,
        url: &'a str,
    ) -> harmony_client::gateway::transport::BoxFuture<'a, Result<FlakyConn, TransportError>> {
        Box::pin(async move {
            Ok(FlakyConn {
                inner: TungsteniteConnector.connect(url).await?,
                cut: Arc::clone(&self.cut),
            })
        })
    }
}

impl Connection for FlakyConn {
    fn send_text(
        &mut self,
        text: String,
    ) -> harmony_client::gateway::transport::BoxFuture<'_, Result<(), TransportError>> {
        self.inner.send_text(text)
    }

    fn recv(&mut self) -> harmony_client::gateway::transport::BoxFuture<'_, Frame> {
        Box::pin(async move {
            tokio::select! {
                frame = self.inner.recv() => frame,
                () = self.cut.notified() => {
                    // Vanish without a close handshake, like a network failure.
                    Frame::Closed { code: None, reason: "cut".into() }
                }
            }
        })
    }

    fn close(
        &mut self,
        code: u16,
        reason: &str,
    ) -> harmony_client::gateway::transport::BoxFuture<'_, ()> {
        self.inner.close(code, reason)
    }
}

#[tokio::test]
async fn a_dropped_connection_resumes_and_replays_missed_events_once() {
    let (url, state) = serve_gateway(fast_config()).await;
    let cut = Arc::new(Notify::new());
    let mut config = client_config(&url, "a1");
    config.services = vec!["chat".into()];
    let (_client, mut events) = GatewayClient::connect(
        Flaky {
            cut: Arc::clone(&cut),
        },
        config,
    );
    connected(&mut events).await;
    next(&mut events).await; // ACK

    state.hub().publish_to_service("chat", &test_event(1)).await;
    assert_eq!(test_event_number(&next(&mut events).await), 1);

    cut.notify_one();
    // Events published while the client is away, or before the server noticed.
    state.hub().publish_to_service("chat", &test_event(2)).await;
    state.hub().publish_to_service("chat", &test_event(3)).await;

    assert!(matches!(
        next(&mut events).await,
        GatewayEvent::Disconnected { .. }
    ));
    assert_eq!(
        next(&mut events).await,
        GatewayEvent::Connected { resumed: true }
    );
    assert_eq!(test_event_number(&next(&mut events).await), 2);
    assert_eq!(test_event_number(&next(&mut events).await), 3);

    // The subscription survived the resume, and new events keep coming in order.
    state.hub().publish_to_service("chat", &test_event(4)).await;
    assert_eq!(test_event_number(&next(&mut events).await), 4);
    expect_silence(&mut events).await;
}

#[tokio::test]
async fn a_session_that_was_away_too_long_gets_4010_and_starts_afresh() {
    let config = GatewayConfig {
        resume_window: Duration::from_millis(100),
        ..fast_config()
    };
    let (url, state) = serve_gateway(config).await;
    let cut = Arc::new(Notify::new());
    let mut client_cfg = client_config(&url, "a1");
    client_cfg.backoff_initial = Duration::from_millis(400);
    client_cfg.backoff_max = Duration::from_millis(400);
    let (_client, mut events) = GatewayClient::connect(
        Flaky {
            cut: Arc::clone(&cut),
        },
        client_cfg,
    );
    connected(&mut events).await;

    cut.notify_one();
    assert!(matches!(
        next(&mut events).await,
        GatewayEvent::Disconnected { code: None, .. }
    ));
    // The resume attempt comes after the window: refused with 4010 ...
    assert_eq!(
        next(&mut events).await,
        GatewayEvent::Disconnected {
            code: Some(4010),
            reason: "session cannot be resumed".into()
        }
    );
    // ... and the client identifies afresh.
    connected(&mut events).await;
    assert!(
        state
            .hub()
            .is_connected(&key("alice@example.org", "laptop"))
            .await
    );
}

#[tokio::test]
async fn a_new_session_is_announced_to_the_other_sessions_of_the_actor() {
    let (url, state) = serve_gateway(fast_config()).await;
    let (_c1, mut laptop) = GatewayClient::connect_native(client_config(&url, "a1"));
    let (_c2, mut phone) = GatewayClient::connect_native(client_config(&url, "a2"));
    let (_c3, mut bob) = GatewayClient::connect_native(client_config(&url, "b1"));
    connected(&mut laptop).await;
    connected(&mut phone).await;
    connected(&mut bob).await;

    let delivered = state
        .hub()
        .announce_new_session(
            &key("alice@example.org", "phone"),
            CertPem("-----BEGIN CERTIFICATE-----".into()),
        )
        .await;
    assert_eq!(delivered, 1);
    let GatewayEvent::Event(ServerPayload::NewSession(new)) = next(&mut laptop).await else {
        panic!("expected NEW_SESSION");
    };
    assert_eq!(new.cert, CertPem("-----BEGIN CERTIFICATE-----".into()));
    expect_silence(&mut phone).await;
    expect_silence(&mut bob).await;
}

#[tokio::test]
async fn a_terminated_session_is_closed_and_cannot_resume() {
    let (url, state) = serve_gateway(fast_config()).await;
    let (_client, mut events) = GatewayClient::connect_native(client_config(&url, "a1"));
    connected(&mut events).await;
    state
        .hub()
        .terminate_session(
            &key("alice@example.org", "laptop"),
            harmony_core::gateway::CloseCode::NotAuthenticated,
            "session invalidated",
        )
        .await;
    assert_eq!(
        next(&mut events).await,
        GatewayEvent::Disconnected {
            code: Some(4003),
            reason: "session invalidated".into()
        }
    );
    assert!(matches!(
        next(&mut events).await,
        GatewayEvent::Closed {
            code: Some(4003),
            ..
        }
    ));
    assert!(!state.hub().has_session(&key("alice@example.org", "laptop")));
}

#[tokio::test]
async fn the_full_server_router_mounts_the_gateway_and_lists_it() {
    let (config, pool) = (common::config(&[]), common::dead_pool());
    let state = common::state(config, pool).with_gateway(gateway_state(fast_config()));
    let app = harmony_server::router(state);
    let url = serve(app).await;
    let (_client, mut events) = GatewayClient::connect_native(client_config(&url, "a1"));
    connected(&mut events).await;

    let http = url
        .replace("ws://", "http://")
        .replace("/gateway", "/capabilities");
    let body = reqwest_free_get(&http).await;
    assert!(
        body.contains("/.p2/core/v1/gateway"),
        "capabilities: {body}"
    );
}

/// A minimal HTTP GET, to avoid another dependency.
async fn reqwest_free_get(url: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let rest = url.strip_prefix("http://").unwrap();
    let (host, path) = rest.split_once('/').unwrap();
    let mut stream = tokio::net::TcpStream::connect(host).await.unwrap();
    let request = format!("GET /{path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut out = String::new();
    stream.read_to_string(&mut out).await.unwrap();
    out
}

#[tokio::test]
async fn the_default_router_accepts_no_token_without_a_database() {
    // The default authenticator checks HSATs in the database; with none
    // reachable it cannot accept anything.
    let state = common::state(common::config(&[]), common::dead_pool());
    let url = serve(harmony_server::router(state)).await;
    let (_client, mut events) = GatewayClient::connect_native(client_config(&url, "a1"));
    assert!(matches!(
        next(&mut events).await,
        GatewayEvent::Disconnected { code: Some(_), .. }
    ));
}

// Core §9.3, §10.7.8: a new server certificate is announced to every connected
// session, and to sessions that connect afterwards.
#[tokio::test]
async fn a_server_certificate_change_reaches_every_session() {
    let (url, state) = serve_gateway(fast_config()).await;
    let (_c1, mut laptop) = GatewayClient::connect_native(client_config(&url, "a1"));
    let (_c2, mut bob) = GatewayClient::connect_native(client_config(&url, "b1"));
    connected(&mut laptop).await;
    connected(&mut bob).await;

    let delivered = state
        .hub()
        .announce_server_cert_change(CertPem("-----BEGIN CERTIFICATE-----".into()), 1234)
        .await;
    assert_eq!(delivered, 2);
    for events in [&mut laptop, &mut bob] {
        let GatewayEvent::Event(ServerPayload::ServerCertificateChange(change)) =
            next(events).await
        else {
            panic!("expected a server certificate change");
        };
        assert_eq!(change.cert, CertPem("-----BEGIN CERTIFICATE-----".into()));
        assert_eq!(change.old_invalid_since, 1234);
    }
}

struct Greeting(Vec<Envelope>);

impl harmony_server::gateway::Greeter for Greeting {
    fn greet<'a>(&'a self, _: &'a SessionKey) -> BoxFuture<'a, Vec<Envelope>> {
        Box::pin(async move { self.0.clone() })
    }
}

#[tokio::test]
async fn a_greeter_tells_a_newly_identified_session_what_it_missed() {
    let change =
        ServerPayload::ServerCertificateChange(harmony_core::gateway::ServerCertificateChange {
            cert: CertPem("-----BEGIN CERTIFICATE-----".into()),
            old_invalid_since: 7,
        })
        .to_envelope(None);
    let state = gateway_state(fast_config()).with_greeter(Arc::new(Greeting(vec![change])));
    let url = serve(gateway_router(state)).await;
    let (_c, mut events) = GatewayClient::connect_native(client_config(&url, "a1"));
    connected(&mut events).await;
    let GatewayEvent::Event(ServerPayload::ServerCertificateChange(change)) =
        next(&mut events).await
    else {
        panic!("expected the missed server certificate change");
    };
    assert_eq!(change.old_invalid_since, 7);
}

/// Accepts `once` a single time: a session that is revoked while it identifies.
struct RevokedSoon(std::sync::atomic::AtomicBool);

impl SessionAuthenticator for RevokedSoon {
    fn authenticate<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<SessionKey, AuthError>> {
        let first = !self.0.swap(true, std::sync::atomic::Ordering::SeqCst);
        let result = first
            .then(|| key("alice@example.org", "laptop"))
            .ok_or(AuthError::Invalid);
        Box::pin(async move { result })
    }
}

#[tokio::test]
async fn a_session_revoked_while_it_identifies_is_not_connected() {
    let state = GatewayState::new(
        fast_config(),
        Arc::new(RevokedSoon(false.into())),
        Arc::new(StaticServices::default()),
    );
    let url = serve(gateway_router(state.clone())).await;
    let mut raw = Raw::open(&url).await;
    raw.send(&ClientPayload::Identify(Identify { token: "t".into() }))
        .await;
    assert_eq!(raw.recv().await.map(|e| e.op), Err(Some(4004)));
    assert_eq!(state.hub().session_count(), 0);
}

#[tokio::test]
async fn a_client_that_stops_reading_is_dropped() {
    let (url, state) = serve_gateway(GatewayConfig {
        send_timeout: Duration::from_millis(500),
        replay_buffer_bytes: 256 * 1024 * 1024,
        ..fast_config()
    })
    .await;
    let mut raw = Raw::open(&url).await;
    raw.identify("a1").await;
    let alice = key("alice@example.org", "laptop");
    let mut big = test_event(1);
    big.d = Some(serde_json::Value::String("x".repeat(64 * 1024)));
    for _ in 0..500 {
        state.hub().publish_to_session(&alice, big.clone()).await;
    }
    // A message of 64 KiB may take four seconds on top of the timeout.
    tokio::time::sleep(Duration::from_secs(7)).await;
    assert!(!state.hub().is_connected(&alice).await);
}

#[tokio::test]
async fn a_huge_message_closes_the_connection() {
    let (url, _state) = serve_gateway(fast_config()).await;
    let mut raw = Raw::open(&url).await;
    // The server may hang up while this is still being sent.
    let _ = raw.0.send_text("x".repeat(2 * 1024 * 1024)).await;
    let answer = tokio::time::timeout(Duration::from_secs(1), raw.0.recv()).await;
    assert!(
        matches!(answer, Ok(Frame::Closed { code, .. }) if code != Some(4002)),
        "read as a payload: {answer:?}"
    );
}

#[tokio::test]
async fn one_address_may_hold_only_so_many_connections_that_have_not_identified() {
    let (url, _state) = serve_gateway(GatewayConfig {
        max_unidentified_per_address: 2,
        ..fast_config()
    })
    .await;
    // The test connects from a private address, which may stand for all users behind a
    // proxy: it gets 20 times as many.
    let mut held = Vec::new();
    for _ in 0..40 {
        held.push(Raw::open(&url).await);
    }
    assert!(TungsteniteConnector.connect(&url).await.is_err());
    // One that identified or left no longer counts.
    held[0].identify("a1").await;
    let _next = Raw::open(&url).await;
}
