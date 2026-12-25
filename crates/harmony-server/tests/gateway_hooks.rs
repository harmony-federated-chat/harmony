// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The gateway's service hooks: subscribing, leaving, commands of extension namespaces and
//! the end of a connection reach the extension that owns the service.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use harmony_client::gateway::TungsteniteConnector;
use harmony_client::gateway::transport::{Connection, Connector, Frame};
use harmony_core::gateway::{
    ChannelAction, ClientPayload, CloseCode, Envelope, GatewayNamespace, Identify, ServiceChannel,
};
use harmony_server::gateway::{
    AuthError, BoxFuture, GatewayConfig, GatewayState, Handled, ServiceHooks, SessionAuthenticator,
    SessionKey, StaticServices, gateway_router,
};
use serde_json::json;
use tokio::net::TcpListener;

const WAIT: Duration = Duration::from_secs(5);

struct Tokens(HashMap<String, SessionKey>);

impl SessionAuthenticator for Tokens {
    fn authenticate<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<SessionKey, AuthError>> {
        let found = self.0.get(token).cloned().ok_or(AuthError::Invalid);
        Box::pin(async move { found })
    }
}

#[derive(Default)]
struct Recorder {
    log: Mutex<Vec<String>>,
    /// When set, `disconnected` waits for `release` before it returns.
    hold_disconnect: std::sync::atomic::AtomicBool,
    release: tokio::sync::Notify,
}

impl Recorder {
    fn push(&self, line: String) {
        self.log.lock().unwrap().push(line);
    }
    fn lines(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
}

impl ServiceHooks for Recorder {
    fn subscribed<'a>(&'a self, key: &'a SessionKey, service: &'a str) -> BoxFuture<'a, ()> {
        self.push(format!("subscribed {} {}", key.fid, service));
        Box::pin(async {})
    }
    fn unsubscribed<'a>(&'a self, key: &'a SessionKey, service: &'a str) -> BoxFuture<'a, ()> {
        self.push(format!("unsubscribed {} {}", key.fid, service));
        Box::pin(async {})
    }
    fn command<'a>(
        &'a self,
        key: &'a SessionKey,
        envelope: &'a Envelope,
    ) -> BoxFuture<'a, Handled> {
        if envelope.n.as_str() != "https://chat" {
            return Box::pin(async { Handled::No });
        }
        self.push(format!(
            "command {} {}",
            key.fid,
            envelope.d.clone().unwrap()
        ));
        let reply = Envelope::new(
            envelope.n.clone(),
            2,
            Some(json!({ "t": "bad", "code": "UNSUPPORTED", "message": "no" })),
        );
        Box::pin(async move { Handled::Yes(Some(reply)) })
    }
    fn continuity_changed<'a>(
        &'a self,
        key: &'a SessionKey,
        profile: Option<harmony_core::gateway::ContinuityProfile>,
    ) -> BoxFuture<'a, ()> {
        self.push(format!("continuity {} {profile:?}", key.fid));
        Box::pin(async {})
    }
    fn disconnected<'a>(&'a self, key: &'a SessionKey) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.push(format!("disconnecting {}", key.fid));
            if self
                .hold_disconnect
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                self.release.notified().await;
            }
            self.push(format!("disconnected {}", key.fid));
        })
    }
    fn resumed<'a>(&'a self, key: &'a SessionKey, _services: &'a [String]) -> BoxFuture<'a, ()> {
        self.push(format!("resumed {}", key.fid));
        Box::pin(async {})
    }
    fn expired<'a>(&'a self, key: &'a SessionKey) -> BoxFuture<'a, ()> {
        self.push(format!("expired {}", key.fid));
        Box::pin(async {})
    }
}

struct Raw(<TungsteniteConnector as Connector>::Conn);

impl Raw {
    async fn open(url: &str) -> Self {
        let mut raw = Self(TungsteniteConnector.connect(url).await.unwrap());
        raw.recv().await.unwrap(); // Hello
        raw
    }
    async fn send(&mut self, payload: &ClientPayload) {
        let text = serde_json::to_string(&payload.to_envelope()).unwrap();
        self.0.send_text(text).await.unwrap();
    }
    async fn recv(&mut self) -> Result<Envelope, Option<u16>> {
        match tokio::time::timeout(WAIT, self.0.recv())
            .await
            .expect("timed out")
        {
            Frame::Text(text) => Ok(serde_json::from_str(&text).unwrap()),
            Frame::Closed { code, .. } => Err(code),
        }
    }
}

async fn eventually(rec: &Recorder, want: &str) {
    for _ in 0..100 {
        if rec.lines().iter().any(|l| l == want) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("never saw {want:?}; log: {:?}", rec.lines());
}

#[tokio::test]
async fn hooks_see_subscriptions_commands_and_disconnects() {
    let key = SessionKey::new("a@example.org".parse().unwrap(), "s1".parse().unwrap());
    let state = GatewayState::new(
        GatewayConfig::default(),
        Arc::new(Tokens(HashMap::from([("t".to_owned(), key)]))),
        Arc::new(StaticServices::new(["chat"])),
    );
    let rec = Arc::new(Recorder::default());
    state.set_hooks(rec.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "ws://localhost:{}/.p2/core/v1/gateway",
        listener.local_addr().unwrap().port()
    );
    let app = gateway_router::<()>(state);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mut raw = Raw::open(&url).await;
    raw.send(&ClientPayload::Identify(Identify { token: "t".into() }))
        .await;
    raw.recv().await.unwrap(); // Identify ACK
    raw.send(&ClientPayload::ServiceChannel(ServiceChannel {
        action: ChannelAction::Subscribe,
        service: "chat".into(),
    }))
    .await;
    raw.recv().await.unwrap(); // Service Channel ACK
    eventually(&rec, "subscribed a@example.org chat").await;

    // A command of an extension namespace goes to the hook, which may answer.
    let ns: harmony_core::namespace::Namespace = "https://chat".parse().unwrap();
    raw.send(&ClientPayload::Extension(Envelope::new(
        GatewayNamespace::Extension(ns),
        1,
        Some(json!({ "t": "focus", "data": {} })),
    )))
    .await;
    let reply = raw.recv().await.unwrap();
    assert_eq!(
        (reply.op, reply.d.unwrap()["code"].clone()),
        (2, json!("UNSUPPORTED"))
    );
    assert_eq!(
        rec.lines()
            .iter()
            .filter(|l| l.starts_with("command"))
            .count(),
        1
    );

    // Nobody owns this namespace: the connection is closed with 4001.
    let other: harmony_core::namespace::Namespace = "https://other".parse().unwrap();
    raw.send(&ClientPayload::Extension(Envelope::new(
        GatewayNamespace::Extension(other),
        1,
        Some(json!({})),
    )))
    .await;
    loop {
        if let Err(code) = raw.recv().await {
            assert_eq!(code, Some(4001));
            break;
        }
    }
    eventually(&rec, "disconnected a@example.org").await;
}

#[tokio::test]
async fn unsubscribing_reaches_the_hook() {
    let key = SessionKey::new("a@example.org".parse().unwrap(), "s1".parse().unwrap());
    let state = GatewayState::new(
        GatewayConfig::default(),
        Arc::new(Tokens(HashMap::from([("t".to_owned(), key)]))),
        Arc::new(StaticServices::new(["chat"])),
    );
    let rec = Arc::new(Recorder::default());
    state.set_hooks(rec.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "ws://localhost:{}/.p2/core/v1/gateway",
        listener.local_addr().unwrap().port()
    );
    let app = gateway_router::<()>(state);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut raw = Raw::open(&url).await;
    raw.send(&ClientPayload::Identify(Identify { token: "t".into() }))
        .await;
    raw.recv().await.unwrap();
    for action in [ChannelAction::Subscribe, ChannelAction::Unsubscribe] {
        raw.send(&ClientPayload::ServiceChannel(ServiceChannel {
            action,
            service: "chat".into(),
        }))
        .await;
        raw.recv().await.unwrap();
    }
    eventually(&rec, "unsubscribed a@example.org chat").await;
}

#[tokio::test]
async fn hooks_of_several_extensions_all_hear_the_session() {
    let key = SessionKey::new("a@example.org".parse().unwrap(), "s1".parse().unwrap());
    let state = GatewayState::new(
        GatewayConfig::default(),
        Arc::new(Tokens(HashMap::from([("t".to_owned(), key)]))),
        Arc::new(StaticServices::new(["chat", "voice"])),
    );
    let (first, second) = (Arc::new(Recorder::default()), Arc::new(Recorder::default()));
    state.set_hooks(first.clone());
    state.add_hooks(second.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "ws://localhost:{}/.p2/core/v1/gateway",
        listener.local_addr().unwrap().port()
    );
    let app = gateway_router::<()>(state);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mut raw = Raw::open(&url).await;
    raw.send(&ClientPayload::Identify(Identify { token: "t".into() }))
        .await;
    raw.recv().await.unwrap(); // Identify ACK
    raw.send(&ClientPayload::ServiceChannel(ServiceChannel {
        action: ChannelAction::Subscribe,
        service: "voice".into(),
    }))
    .await;
    raw.recv().await.unwrap(); // Service Channel ACK
    eventually(&first, "subscribed a@example.org voice").await;
    eventually(&second, "subscribed a@example.org voice").await;
    drop(raw);
    eventually(&first, "disconnected a@example.org").await;
    eventually(&second, "disconnected a@example.org").await;
}

/// Authenticates every token as a baseline session.
struct BaselineTokens(SessionKey);

impl SessionAuthenticator for BaselineTokens {
    fn authenticate<'a>(&'a self, _token: &'a str) -> BoxFuture<'a, Result<SessionKey, AuthError>> {
        let key = self.0.clone();
        Box::pin(async move { Ok(key) })
    }
    fn authenticate_session<'a>(
        &'a self,
        _token: &'a str,
    ) -> BoxFuture<'a, Result<harmony_server::gateway::AuthenticatedSession, AuthError>> {
        let key = self.0.clone();
        Box::pin(async move {
            Ok(harmony_server::gateway::AuthenticatedSession {
                key,
                continuity: Some(harmony_core::gateway::ContinuityProfile::Baseline),
            })
        })
    }
}

#[tokio::test]
async fn hooks_learn_the_profile_a_session_starts_with_before_it_subscribes() {
    let key = SessionKey::new("a@example.org".parse().unwrap(), "s1".parse().unwrap());
    let state = GatewayState::new(
        GatewayConfig::default(),
        Arc::new(BaselineTokens(key)),
        Arc::new(StaticServices::new(["chat"])),
    );
    let rec = Arc::new(Recorder::default());
    state.set_hooks(rec.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "ws://localhost:{}/.p2/core/v1/gateway",
        listener.local_addr().unwrap().port()
    );
    let app = gateway_router::<()>(state);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut raw = Raw::open(&url).await;
    raw.send(&ClientPayload::Identify(Identify { token: "t".into() }))
        .await;
    raw.recv().await.unwrap();
    eventually(&rec, "continuity a@example.org Some(Baseline)").await;
}

#[tokio::test]
async fn a_resumed_baseline_session_is_announced_again() {
    let key = SessionKey::new("a@example.org".parse().unwrap(), "s1".parse().unwrap());
    let state = GatewayState::new(
        GatewayConfig::default(),
        Arc::new(BaselineTokens(key)),
        Arc::new(StaticServices::new(["chat"])),
    );
    let rec = Arc::new(Recorder::default());
    state.set_hooks(rec.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "ws://localhost:{}/.p2/core/v1/gateway",
        listener.local_addr().unwrap().port()
    );
    let app = gateway_router::<()>(state);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut raw = Raw::open(&url).await;
    raw.send(&ClientPayload::Identify(Identify { token: "t".into() }))
        .await;
    raw.recv().await.unwrap();
    eventually(&rec, "continuity a@example.org Some(Baseline)").await;
    drop(raw);
    eventually(&rec, "disconnected a@example.org").await;
    let mut raw = Raw::open(&url).await;
    raw.send(&ClientPayload::Resume(harmony_core::gateway::Resume {
        token: "t".into(),
        s: 0,
    }))
    .await;
    // The profile comes before `resumed`, which voice must not turn into a subscription.
    for _ in 0..100 {
        let lines = rec.lines();
        if lines.iter().filter(|l| l.starts_with("continuity")).count() == 2 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no second continuity announcement: {:?}", rec.lines());
}

async fn serve_one_session() -> (Arc<Recorder>, String) {
    let (rec, url, _) = serve_with(GatewayConfig::default()).await;
    (rec, url)
}

async fn serve_with(config: GatewayConfig) -> (Arc<Recorder>, String, GatewayState) {
    let key = SessionKey::new("a@example.org".parse().unwrap(), "s1".parse().unwrap());
    let state = GatewayState::new(
        config,
        Arc::new(Tokens(HashMap::from([("t".to_owned(), key)]))),
        Arc::new(StaticServices::new(["chat"])),
    );
    let rec = Arc::new(Recorder::default());
    state.set_hooks(rec.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "ws://localhost:{}/.p2/core/v1/gateway",
        listener.local_addr().unwrap().port()
    );
    let app = gateway_router::<()>(state.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (rec, url, state)
}

async fn identify(url: &str) -> Raw {
    let mut raw = Raw::open(url).await;
    raw.send(&ClientPayload::Identify(Identify { token: "t".into() }))
        .await;
    raw.recv().await.unwrap();
    raw
}

async fn resume(url: &str, s: u64) -> Raw {
    let mut raw = Raw::open(url).await;
    raw.send(&ClientPayload::Resume(harmony_core::gateway::Resume {
        token: "t".into(),
        s,
    }))
    .await;
    raw
}

fn count(rec: &Recorder, line: &str) -> usize {
    rec.lines().iter().filter(|l| *l == line).count()
}

#[tokio::test]
async fn a_resume_over_a_live_connection_is_not_a_disconnect() {
    let (rec, url) = serve_one_session().await;
    let old = identify(&url).await;
    let mut new = resume(&url, 1).await;
    new.recv().await.unwrap(); // Resumed
    eventually(&rec, "resumed a@example.org").await;
    // The superseded connection ends (its socket closes), and the grace passes.
    drop(old);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        count(&rec, "disconnected a@example.org"),
        0,
        "{:?}",
        rec.lines()
    );
    // The live connection ending is a disconnect, once.
    drop(new);
    eventually(&rec, "disconnected a@example.org").await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(count(&rec, "disconnected a@example.org"), 1);
}

#[tokio::test]
async fn a_fresh_identify_over_a_live_connection_disconnects_the_old_one_once_first() {
    let (rec, url) = serve_one_session().await;
    let old = identify(&url).await;
    let mut new = identify(&url).await;
    new.send(&ClientPayload::ServiceChannel(ServiceChannel {
        action: ChannelAction::Subscribe,
        service: "chat".into(),
    }))
    .await;
    new.recv().await.unwrap();
    eventually(&rec, "subscribed a@example.org chat").await;
    drop(old);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let lines = rec.lines();
    assert_eq!(count(&rec, "disconnected a@example.org"), 1, "{lines:?}");
    let pos = |l: &str| lines.iter().position(|x| x == l).unwrap();
    assert!(
        pos("disconnected a@example.org") < pos("subscribed a@example.org chat"),
        "{lines:?}"
    );
}

#[tokio::test]
async fn the_hooks_of_one_session_run_in_order() {
    let (rec, url) = serve_one_session().await;
    let old = identify(&url).await;
    rec.hold_disconnect
        .store(true, std::sync::atomic::Ordering::SeqCst);
    // The old connection dies: its `disconnected` starts and blocks.
    drop(old);
    eventually(&rec, "disconnecting a@example.org").await;
    // A resume now must wait for it, so `resumed` cannot land before `disconnected` ended.
    let mut new = resume(&url, 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(count(&rec, "resumed a@example.org"), 0, "{:?}", rec.lines());
    rec.release.notify_one();
    new.recv().await.unwrap(); // Resumed
    eventually(&rec, "resumed a@example.org").await;
    let lines = rec.lines();
    let pos = |l: &str| lines.iter().position(|x| x == l).unwrap();
    assert!(pos("disconnected a@example.org") < pos("resumed a@example.org"));
}

#[tokio::test]
async fn every_drop_after_a_resume_is_a_disconnect() {
    let (rec, url) = serve_one_session().await;
    let first = identify(&url).await;
    drop(first);
    eventually(&rec, "disconnected a@example.org").await;
    let mut second = resume(&url, 1).await;
    second.recv().await.unwrap(); // Resumed
    eventually(&rec, "resumed a@example.org").await;
    drop(second);
    for _ in 0..100 {
        if count(&rec, "disconnected a@example.org") == 2 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("the second drop gave no disconnect: {:?}", rec.lines());
}

#[tokio::test]
async fn a_session_under_normal_rules_is_announced_as_such_on_identify_and_resume() {
    let (rec, url) = serve_one_session().await;
    let raw = identify(&url).await;
    // Before the session can subscribe, so a stale baseline mark is cleared first.
    eventually(&rec, "continuity a@example.org None").await;
    drop(raw);
    eventually(&rec, "disconnected a@example.org").await;
    let _raw = resume(&url, 0).await;
    for _ in 0..100 {
        if count(&rec, "continuity a@example.org None") == 2 {
            let lines = rec.lines();
            let last_resumed = lines
                .iter()
                .rposition(|l| l.starts_with("resumed"))
                .unwrap();
            let last_profile = lines
                .iter()
                .rposition(|l| l.starts_with("continuity"))
                .unwrap();
            assert!(last_profile < last_resumed, "{lines:?}");
            return;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("no second announcement: {:?}", rec.lines());
}

fn one_key() -> SessionKey {
    SessionKey::new("a@example.org".parse().unwrap(), "s1".parse().unwrap())
}

#[tokio::test]
async fn a_resume_after_the_window_tells_that_the_session_expired() {
    // The sweeper looks every half second from the first connection on, so the resume below
    // comes after the window and before the sweep that would remove the session.
    let (rec, url, _) = serve_with(GatewayConfig {
        resume_window: Duration::from_secs(2),
        ..GatewayConfig::default()
    })
    .await;
    drop(identify(&url).await);
    eventually(&rec, "disconnected a@example.org").await;
    tokio::time::sleep(Duration::from_millis(2050)).await;
    let mut raw = resume(&url, 0).await;
    assert_eq!(raw.recv().await.unwrap_err(), Some(4010));
    eventually(&rec, "expired a@example.org").await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(count(&rec, "expired a@example.org"), 1);
}

/// A session that is ended without retiring the device (a baseline session) is not left
/// behind as one that may resume.
#[tokio::test]
async fn a_dropped_session_expires_whether_or_not_it_is_connected() {
    let (rec, url, state) = serve_with(GatewayConfig::default()).await;
    let _raw = identify(&url).await;
    state
        .drop_session(&one_key(), CloseCode::NotAuthenticated, "over")
        .await;
    eventually(&rec, "disconnected a@example.org").await;
    eventually(&rec, "expired a@example.org").await;
    let lines = rec.lines();
    let at = |l: &str| lines.iter().rposition(|x| x == l).unwrap();
    assert!(at("disconnected a@example.org") < at("expired a@example.org"));

    let (rec, url, state) = serve_with(GatewayConfig::default()).await;
    drop(identify(&url).await);
    eventually(&rec, "disconnected a@example.org").await;
    state
        .drop_session(&one_key(), CloseCode::NotAuthenticated, "over")
        .await;
    eventually(&rec, "expired a@example.org").await;
}
