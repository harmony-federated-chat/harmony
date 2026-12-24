// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The background task of a gateway client.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use harmony_core::gateway::{
    ChannelAction, ClientPayload, CloseCode, DecodeError, Envelope, Identify, Opcode, Resume,
    ServerPayload, ServiceChannel,
};
use tokio::sync::mpsc;

use super::transport::{Connection, Connector, Frame};
use super::{Command, GatewayClientConfig, GatewayEvent};

/// What to do after a connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reaction {
    /// Give up: reconnecting cannot help.
    Stop,
    /// Reconnect and resume the session.
    Resume,
    /// Reconnect and identify afresh, immediately.
    FreshNow,
    /// Reconnect and identify afresh, after the backoff delay.
    Fresh,
}

/// How the client reacts to a close code (core §10.6).
pub(crate) fn react_to_close(code: Option<u16>) -> Reaction {
    match code.and_then(CloseCode::from_u16) {
        Some(CloseCode::InvalidAuthentication | CloseCode::NotAuthenticated) => Reaction::Stop,
        Some(CloseCode::Unresumeable) => Reaction::FreshNow,
        Some(CloseCode::AlreadyAuthenticated | CloseCode::RateLimited | CloseCode::Reserved) => {
            Reaction::Fresh
        }
        // Resumable codes, other close codes and plain network failures.
        _ => Reaction::Resume,
    }
}

/// The delay before reconnect attempt number `attempt` (0 is the first).
pub(crate) fn backoff_delay(attempt: u32, initial: Duration, max: Duration) -> Duration {
    initial
        .checked_mul(2u32.saturating_pow(attempt))
        .map_or(max, |d| d.min(max))
}

enum Ended {
    /// The application closed the client or dropped the handles.
    Shutdown,
    Lost {
        code: Option<u16>,
        reason: String,
    },
}

/// A change of a subscription the server may not have.
struct Change {
    action: ChannelAction,
    /// The heartbeats sent before it was written to the current connection, if it was.
    written: Option<u64>,
}

struct Driver<C: Connector> {
    connector: C,
    config: GatewayClientConfig,
    commands: mpsc::UnboundedReceiver<Command>,
    events: mpsc::Sender<GatewayEvent>,
    /// Services the application wants, re-subscribed after a fresh identify.
    desired: BTreeSet<String>,
    /// Changes a resumed session may not know of: made while there was no connection, or
    /// written to one that was not heard from afterwards.
    unconfirmed: BTreeMap<String, Change>,
    /// The heartbeats sent and answered on the current connection.
    beats: u64,
    acks: u64,
    /// Whether a session exists that can be resumed.
    established: bool,
    /// The last sequence number received on the session.
    last_seq: Option<u64>,
    /// Failed attempts since the last established connection.
    attempt: u32,
}

pub(crate) async fn run<C: Connector>(
    connector: C,
    config: GatewayClientConfig,
    commands: mpsc::UnboundedReceiver<Command>,
    events: mpsc::Sender<GatewayEvent>,
) {
    let desired = config.services.iter().cloned().collect();
    let mut driver = Driver {
        connector,
        config,
        commands,
        events,
        desired,
        unconfirmed: BTreeMap::new(),
        beats: 0,
        acks: 0,
        established: false,
        last_seq: None,
        attempt: 0,
    };
    driver.run().await;
}

impl<C: Connector> Driver<C> {
    async fn emit(&self, event: GatewayEvent) -> bool {
        self.events.send(event).await.is_ok()
    }

    async fn run(&mut self) {
        let mut delay = Duration::ZERO;
        loop {
            if !delay.is_zero() && self.sleep_or_shutdown(delay).await {
                return;
            }
            let (code, reason) = match self.connection().await {
                Ended::Shutdown => {
                    let _ = self
                        .emit(GatewayEvent::Closed {
                            code: None,
                            reason: "closed by client".into(),
                        })
                        .await;
                    return;
                }
                Ended::Lost { code, reason } => (code, reason),
            };
            if !self
                .emit(GatewayEvent::Disconnected {
                    code,
                    reason: reason.clone(),
                })
                .await
            {
                return;
            }
            let mut reaction = react_to_close(code);
            if reaction == Reaction::Stop && self.newer_token_exists().await {
                // The token the connection used was out of date; a renewed one may be accepted.
                reaction = Reaction::FreshNow;
            }
            match reaction {
                Reaction::Stop => {
                    let _ = self.emit(GatewayEvent::Closed { code, reason }).await;
                    return;
                }
                Reaction::Resume | Reaction::Fresh | Reaction::FreshNow => {
                    if reaction != Reaction::Resume {
                        self.established = false;
                        self.last_seq = None;
                    }
                }
            }
            delay = if reaction == Reaction::FreshNow {
                Duration::ZERO
            } else {
                let d = backoff_delay(
                    self.attempt,
                    self.config.backoff_initial,
                    self.config.backoff_max,
                );
                self.attempt = self.attempt.saturating_add(1);
                d
            };
        }
    }

    /// Takes the current token from the provider, if there is one.
    async fn refresh_token(&mut self) {
        if let Some(provider) = &self.config.token_provider
            && let Some(token) = provider.get().await
        {
            self.config.token = token;
        }
    }

    /// After the server refused the token: whether the provider has another one to try, which
    /// it has when the token was renewed since the connection was opened.
    async fn newer_token_exists(&mut self) -> bool {
        let Some(provider) = &self.config.token_provider else {
            return false;
        };
        match provider.get().await {
            Some(token) if token != self.config.token => {
                self.config.token = token;
                true
            }
            _ => false,
        }
    }

    /// Sleeps for `delay`; true if the client was closed meanwhile.
    async fn sleep_or_shutdown(&mut self, delay: Duration) -> bool {
        let sleep = crate::rt::sleep(delay);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                () = &mut sleep => return false,
                command = self.commands.recv() => match command {
                    None | Some(Command::Close) => {
                        let _ = self.emit(GatewayEvent::Closed { code: None, reason: "closed by client".into() }).await;
                        return true;
                    }
                    Some(Command::Subscribe(s)) => {
                        self.note_change(&s, ChannelAction::Subscribe, None);
                        self.desired.insert(s);
                    }
                    Some(Command::Unsubscribe(s)) => {
                        self.note_change(&s, ChannelAction::Unsubscribe, None);
                        self.desired.remove(&s);
                    }
                    Some(Command::Send(_)) => {}
                },
            }
        }
    }

    async fn connection(&mut self) -> Ended {
        let lost = |reason: String| Ended::Lost { code: None, reason };
        // What was written to the last connection and not answered may not have arrived.
        for change in self.unconfirmed.values_mut() {
            change.written = None;
        }
        (self.beats, self.acks) = (0, 0);
        self.refresh_token().await;
        let connect = self.connector.connect(&self.config.url);
        let mut conn = match crate::rt::timeout(self.config.hello_timeout, connect).await {
            Ok(Ok(conn)) => conn,
            Ok(Err(err)) => return lost(err.to_string()),
            Err(_) => return lost("timed out connecting".into()),
        };

        // Hello (core §10.7.2).
        let interval = match crate::rt::timeout(self.config.hello_timeout, conn.recv()).await {
            Err(_) => return lost("timed out waiting for Hello".into()),
            Ok(Frame::Closed { code, reason }) => return Ended::Lost { code, reason },
            Ok(Frame::Text(text)) => match parse_server(&text) {
                Some(ServerPayload::Hello(hello)) => {
                    Duration::from_millis(u64::from(hello.heartbeat_interval).max(1))
                }
                _ => return lost("expected Hello".into()),
            },
        };

        let first = if self.established {
            ClientPayload::Resume(Resume {
                s: self.last_seq.unwrap_or(0),
                token: self.config.token.clone(),
            })
        } else {
            ClientPayload::Identify(Identify {
                token: self.config.token.clone(),
            })
        };
        if conn.send_text(encode(&first)).await.is_err() {
            return lost("send failed".into());
        }

        // A heartbeat every `interval`; a late one delays the next (no catching up).
        let mut beat = Box::pin(crate::rt::sleep(interval));
        let mut awaiting_ack = false;
        loop {
            tokio::select! {
                frame = conn.recv() => {
                    let text = match frame {
                        Frame::Text(text) => text,
                        Frame::Closed { code, reason } => return Ended::Lost { code, reason },
                    };
                    match self.on_server_text(&mut conn, &text, &mut awaiting_ack).await {
                        Ok(()) => {}
                        Err(ended) => return ended,
                    }
                },
                command = self.commands.recv() => match command {
                    None | Some(Command::Close) => {
                        conn.close(1000, "client closing").await;
                        return Ended::Shutdown;
                    }
                    Some(Command::Subscribe(s)) => {
                        self.desired.insert(s.clone());
                        if self.established && self.change(&mut conn, ChannelAction::Subscribe, s).await.is_err() {
                            return lost("send failed".into());
                        }
                    }
                    Some(Command::Send(envelope)) => {
                        if self.established
                            && conn.send_text(serde_json::to_string(&envelope).expect("envelopes are JSON")).await.is_err()
                        {
                            return lost("send failed".into());
                        }
                    }
                    Some(Command::Unsubscribe(s)) => {
                        self.desired.remove(&s);
                        if self.established && self.change(&mut conn, ChannelAction::Unsubscribe, s).await.is_err() {
                            return lost("send failed".into());
                        }
                    }
                },
                () = &mut beat => {
                    beat.set(crate::rt::sleep(interval));
                    if awaiting_ack {
                        // The previous heartbeat was never acknowledged: the
                        // connection is dead.
                        conn.close(CloseCode::Timeout.into(), "heartbeat not acknowledged").await;
                        return Ended::Lost { code: Some(CloseCode::Timeout.into()), reason: "heartbeat not acknowledged".into() };
                    }
                    awaiting_ack = true;
                    if self.send_heartbeat(&mut conn).await.is_err() {
                        return lost("send failed".into());
                    }
                },
            }
        }
    }

    async fn send_heartbeat<K: Connection>(&mut self, conn: &mut K) -> Result<(), ()> {
        let beat = ClientPayload::Heartbeat(self.last_seq);
        conn.send_text(encode(&beat)).await.map_err(|_| ())?;
        self.beats += 1;
        Ok(())
    }

    fn note_change(&mut self, service: &str, action: ChannelAction, written: Option<u64>) {
        self.unconfirmed
            .insert(service.to_owned(), Change { action, written });
    }

    /// Sends a change of a subscription, which stays noted until a later heartbeat is answered.
    async fn change<K: Connection>(
        &mut self,
        conn: &mut K,
        action: ChannelAction,
        service: String,
    ) -> Result<(), ()> {
        self.note_change(&service, action, None);
        send_channel(conn, action, service.clone()).await?;
        self.note_change(&service, action, Some(self.beats));
        Ok(())
    }

    /// The server has carried out (or refused) `action`: nothing to repeat if that is what is
    /// wanted now. Else a later change is still on its way.
    fn answered(&mut self, service: &str, action: ChannelAction) {
        let wanted = if self.desired.contains(service) {
            ChannelAction::Subscribe
        } else {
            ChannelAction::Unsubscribe
        };
        if action == wanted {
            self.unconfirmed.remove(service);
        } else if !self.unconfirmed.contains_key(service) {
            self.note_change(service, wanted, Some(self.beats));
        }
    }

    /// The server has answered one more heartbeat: it has what was written before that one.
    fn confirm(&mut self) {
        self.acks += 1;
        let acks = self.acks;
        self.unconfirmed
            .retain(|_, c| c.written.is_none_or(|beats| beats >= acks));
    }

    async fn send_changes<K: Connection>(
        &mut self,
        conn: &mut K,
        changes: Vec<(String, ChannelAction)>,
    ) -> Result<(), Ended> {
        for (service, action) in changes {
            if self.change(conn, action, service).await.is_err() {
                return Err(Ended::Lost {
                    code: None,
                    reason: "send failed".into(),
                });
            }
        }
        Ok(())
    }

    async fn on_server_text<K: Connection>(
        &mut self,
        conn: &mut K,
        text: &str,
        awaiting_ack: &mut bool,
    ) -> Result<(), Ended> {
        let lost = |code: Option<u16>, reason: &str| Ended::Lost {
            code,
            reason: reason.into(),
        };
        let Ok(envelope) = serde_json::from_str::<Envelope>(text) else {
            // Not a gateway payload: protocol violation, reconnect and resume.
            conn.close(CloseCode::InvalidPayload.into(), "invalid payload")
                .await;
            return Err(lost(None, "invalid message from server"));
        };
        let seq = envelope.s;
        let opcode = envelope.op;
        let payload = ServerPayload::from_envelope(envelope);
        // A kind of frame this version does not know, outside the sequence, says nothing to it.
        if seq.is_none() && matches!(payload, Err(DecodeError::UnknownOpcode(_))) {
            return Ok(());
        }
        let Ok(payload) = payload else {
            // An event this version cannot read: the server would send it again after every
            // resume, so it is counted and passed over.
            if seq.is_some() && opcode != u16::from(Opcode::IdentifyAck) {
                return self.sequenced(conn, seq).await.map(|_| ());
            }
            conn.close(CloseCode::InvalidPayload.into(), "invalid payload")
                .await;
            return Err(lost(None, "invalid message from server"));
        };
        match payload {
            ServerPayload::HeartbeatAck => {
                *awaiting_ack = false;
                self.confirm();
            }
            ServerPayload::HeartbeatRequest => {
                if self.send_heartbeat(conn).await.is_err() {
                    return Err(lost(None, "send failed"));
                }
            }
            ServerPayload::Hello(_) => {
                conn.close(CloseCode::InvalidPayload.into(), "unexpected Hello")
                    .await;
                return Err(lost(None, "unexpected Hello"));
            }
            ServerPayload::Resumed(events) => {
                self.attempt = 0;
                if !self.emit(GatewayEvent::Connected { resumed: true }).await {
                    return Err(Ended::Shutdown);
                }
                for event in events {
                    let seq = event.s;
                    let Ok(payload) = ServerPayload::from_envelope(event) else {
                        self.sequenced(conn, seq).await?;
                        continue;
                    };
                    self.dispatch(conn, seq, payload).await?;
                }
                // Only what the session may lack: subscribing again brings `ready` again.
                let changes = (self.unconfirmed.iter())
                    .map(|(service, c)| (service.clone(), c.action))
                    .collect();
                self.send_changes(conn, changes).await?;
            }
            payload => self.dispatch(conn, seq, payload).await?,
        }
        Ok(())
    }

    /// Counts an event with sequence number `seq`; `false` if it was here already.
    async fn sequenced<K: Connection>(
        &mut self,
        conn: &mut K,
        seq: Option<u64>,
    ) -> Result<bool, Ended> {
        if let Some(seq) = seq {
            let expected = self.last_seq.map_or(1, |s| s + 1);
            if seq < expected {
                return Ok(false); // duplicate
            }
            if seq > expected && self.established {
                // Events are missing: reconnect and resume from `last_seq`.
                conn.close(CloseCode::UnknownError.into(), "sequence gap")
                    .await;
                return Err(Ended::Lost {
                    code: None,
                    reason: "sequence gap".into(),
                });
            }
            self.last_seq = Some(seq);
        }
        Ok(true)
    }

    /// Handles one sequenced event: drops duplicates, detects gaps, emits it.
    async fn dispatch<K: Connection>(
        &mut self,
        conn: &mut K,
        seq: Option<u64>,
        payload: ServerPayload,
    ) -> Result<(), Ended> {
        if !self.sequenced(conn, seq).await? {
            return Ok(());
        }
        if matches!(payload, ServerPayload::IdentifyAck(_)) {
            self.established = true;
            self.attempt = 0;
            if !self.emit(GatewayEvent::Connected { resumed: false }).await {
                return Err(Ended::Shutdown);
            }
            // A fresh session has no subscriptions, so only the wanted ones matter.
            self.unconfirmed.clear();
            let changes = (self.desired.iter())
                .map(|s| (s.clone(), ChannelAction::Subscribe))
                .collect();
            return self.send_changes(conn, changes).await;
        }
        if let ServerPayload::ServiceChannelAck(ack) = &payload {
            self.answered(&ack.service, ack.action);
        }
        if self.emit(GatewayEvent::Event(payload)).await {
            Ok(())
        } else {
            Err(Ended::Shutdown)
        }
    }
}

async fn send_channel<K: Connection>(
    conn: &mut K,
    action: ChannelAction,
    service: String,
) -> Result<(), ()> {
    let request = ClientPayload::ServiceChannel(ServiceChannel { action, service });
    conn.send_text(encode(&request)).await.map_err(|_| ())
}

fn encode(payload: &ClientPayload) -> String {
    serde_json::to_string(&payload.to_envelope()).expect("payloads are representable as JSON")
}

fn parse_server(text: &str) -> Option<ServerPayload> {
    let envelope = serde_json::from_str::<Envelope>(text).ok()?;
    ServerPayload::from_envelope(envelope).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn backoff_doubles_up_to_the_maximum() {
        let delays: Vec<_> = (0..6)
            .map(|n| backoff_delay(n, 500 * MS, 4000 * MS))
            .collect();
        assert_eq!(
            delays,
            [
                500 * MS,
                1000 * MS,
                2000 * MS,
                4000 * MS,
                4000 * MS,
                4000 * MS
            ]
        );
        assert_eq!(backoff_delay(u32::MAX, 500 * MS, 4000 * MS), 4000 * MS);
    }

    use std::sync::{Arc, Mutex};

    use harmony_core::gateway::{IdentifyAck, Opcode, ServiceChannelAck};
    use serde_json::{Value, json};

    use super::super::transport::{BoxFuture, TransportError};
    use super::super::{GatewayClient, TokenProvider};
    use harmony_core::gateway::Hello;

    /// A scripted server: every connection says Hello, notes the token of the Identify it
    /// gets, and closes with the next code of the script.
    struct Script {
        tokens: Arc<Mutex<Vec<String>>>,
        closes: Mutex<Vec<u16>>,
    }

    struct ScriptConn {
        tokens: Arc<Mutex<Vec<String>>>,
        close: u16,
        hello_sent: bool,
        identified: bool,
    }

    impl Connection for ScriptConn {
        fn send_text(&mut self, text: String) -> BoxFuture<'_, Result<(), TransportError>> {
            Box::pin(async move {
                if let Ok(env) = serde_json::from_str::<Envelope>(&text)
                    && let Ok(ClientPayload::Identify(id)) = ClientPayload::from_envelope(env)
                {
                    self.tokens.lock().unwrap().push(id.token);
                    self.identified = true;
                }
                Ok(())
            })
        }

        fn recv(&mut self) -> BoxFuture<'_, Frame> {
            Box::pin(async move {
                if !self.hello_sent {
                    self.hello_sent = true;
                    let hello = ServerPayload::Hello(Hello {
                        heartbeat_interval: 60_000,
                    });
                    return Frame::Text(serde_json::to_string(&hello.to_envelope(None)).unwrap());
                }
                if self.identified {
                    tokio::time::sleep(80 * MS).await;
                    return Frame::Closed {
                        code: Some(self.close),
                        reason: "scripted".into(),
                    };
                }
                std::future::pending().await
            })
        }

        fn close(&mut self, _: u16, _: &str) -> BoxFuture<'_, ()> {
            Box::pin(async {})
        }
    }

    impl Connector for Script {
        type Conn = ScriptConn;
        fn connect<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<ScriptConn, TransportError>> {
            Box::pin(async move {
                let close = self.closes.lock().unwrap().pop().unwrap_or(1006);
                Ok(ScriptConn {
                    tokens: Arc::clone(&self.tokens),
                    close,
                    hello_sent: false,
                    identified: false,
                })
            })
        }
    }

    fn provider(current: &Arc<Mutex<String>>) -> TokenProvider {
        let current = Arc::clone(current);
        TokenProvider::new(move || {
            let current = Arc::clone(&current);
            Box::pin(async move { Some(current.lock().unwrap().clone()) })
        })
    }

    async fn run_script(
        closes: Vec<u16>,
        current: &Arc<Mutex<String>>,
        until: &str,
    ) -> Vec<String> {
        let tokens = Arc::new(Mutex::new(Vec::new()));
        let mut config = GatewayClientConfig::new("ws://x", "first");
        config.token_provider = Some(provider(current));
        config.backoff_initial = MS;
        let (client, mut events) = GatewayClient::connect(
            Script {
                tokens: Arc::clone(&tokens),
                closes: Mutex::new(closes),
            },
            config,
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !tokens.lock().unwrap().iter().any(|t| t == until)
            && tokio::time::Instant::now() < deadline
        {
            tokio::select! {
                _ = events.next_event() => {}
                () = tokio::time::sleep(10 * MS) => {}
            }
        }
        client.close();
        tokens.lock().unwrap().clone()
    }

    #[tokio::test]
    async fn every_connection_uses_the_current_token() {
        let current = Arc::new(Mutex::new("t1".to_owned()));
        let c = Arc::clone(&current);
        let task = tokio::spawn(async move { run_script(vec![], &c, "t2").await });
        tokio::time::sleep(200 * MS).await;
        *current.lock().unwrap() = "t2".into();
        let seen = task.await.unwrap();
        assert_eq!(seen.first().map(String::as_str), Some("t1"));
        assert!(seen.len() >= 2, "{seen:?}");
        assert_eq!(seen.last().map(String::as_str), Some("t2"), "{seen:?}");
    }

    #[tokio::test]
    async fn a_refused_token_is_retried_once_with_a_renewed_one() {
        // The server refuses the first token with 4004; by then the source has a new one.
        let current = Arc::new(Mutex::new("old".to_owned()));
        let c = Arc::clone(&current);
        let tokens = Arc::new(Mutex::new(Vec::new()));
        let mut config = GatewayClientConfig::new("ws://x", "old");
        config.token_provider = Some(provider(&c));
        config.backoff_initial = MS;
        let (client, mut events) = GatewayClient::connect(
            Script {
                tokens: Arc::clone(&tokens),
                closes: Mutex::new(vec![4004]),
            },
            config,
        );
        // The renewal happens while the first connection is up.
        tokio::time::sleep(30 * MS).await;
        *current.lock().unwrap() = "renewed".into();
        let mut closed = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline && tokens.lock().unwrap().len() < 2 {
            tokio::select! {
                e = events.next_event() => { if matches!(e, Some(super::super::GatewayEvent::Closed { .. })) { closed = true; break; } }
                () = tokio::time::sleep(10 * MS) => {}
            }
        }
        client.close();
        let seen = tokens.lock().unwrap().clone();
        assert!(
            !closed,
            "the client gave up on a token that could be renewed: {seen:?}"
        );
        assert_eq!(seen.last().map(String::as_str), Some("renewed"), "{seen:?}");
    }

    #[test]
    fn close_codes_decide_how_to_reconnect() {
        assert_eq!(react_to_close(Some(4004)), Reaction::Stop);
        assert_eq!(react_to_close(Some(4003)), Reaction::Stop);
        assert_eq!(react_to_close(Some(4010)), Reaction::FreshNow);
        assert_eq!(react_to_close(Some(4005)), Reaction::Fresh);
        assert_eq!(react_to_close(Some(4008)), Reaction::Fresh);
        for code in [4000, 4001, 4002, 4007, 4009] {
            assert_eq!(react_to_close(Some(code)), Reaction::Resume, "{code}");
        }
        assert_eq!(react_to_close(None), Reaction::Resume);
        assert_eq!(react_to_close(Some(1006)), Reaction::Resume);
    }

    use std::collections::VecDeque;

    /// A server that says these frames on each connection in turn, after the client's first
    /// message, and then closes; `sent` is what the client said, by connection.
    #[derive(Clone, Default)]
    struct Frames {
        connections: Arc<Mutex<VecDeque<Vec<String>>>>,
        sent: Arc<Mutex<Vec<Vec<ClientPayload>>>>,
    }

    struct FramesConn {
        server: Frames,
        say: VecDeque<String>,
        number: usize,
        hello_sent: bool,
    }

    impl Connection for FramesConn {
        fn send_text(&mut self, text: String) -> BoxFuture<'_, Result<(), TransportError>> {
            Box::pin(async move {
                let env = serde_json::from_str::<Envelope>(&text).unwrap();
                let payload = ClientPayload::from_envelope(env).unwrap();
                self.server.sent.lock().unwrap()[self.number].push(payload);
                Ok(())
            })
        }

        fn recv(&mut self) -> BoxFuture<'_, Frame> {
            Box::pin(async move {
                if !self.hello_sent {
                    self.hello_sent = true;
                    let hello = ServerPayload::Hello(Hello {
                        heartbeat_interval: 60_000,
                    });
                    return Frame::Text(serde_json::to_string(&hello.to_envelope(None)).unwrap());
                }
                tokio::time::sleep(30 * MS).await;
                if let Some(frame) = self.say.pop_front() {
                    return Frame::Text(frame);
                }
                if self.server.connections.lock().unwrap().is_empty() {
                    return std::future::pending().await;
                }
                Frame::Closed {
                    code: Some(1006),
                    reason: "scripted".into(),
                }
            })
        }

        fn close(&mut self, _: u16, _: &str) -> BoxFuture<'_, ()> {
            Box::pin(async {})
        }
    }

    impl Connector for Frames {
        type Conn = FramesConn;
        fn connect<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<FramesConn, TransportError>> {
            Box::pin(async move {
                let say = self.connections.lock().unwrap().pop_front();
                let mut sent = self.sent.lock().unwrap();
                sent.push(Vec::new());
                Ok(FramesConn {
                    server: self.clone(),
                    say: say.unwrap_or_default().into(),
                    number: sent.len() - 1,
                    hello_sent: false,
                })
            })
        }
    }

    fn resumed(events: &[&str]) -> String {
        let events: Vec<Value> = (events.iter())
            .map(|e| serde_json::from_str(e).unwrap())
            .collect();
        json!({ "n": "core", "op": Opcode::Resumed as u16, "d": events }).to_string()
    }

    fn ack() -> String {
        let ack = ServerPayload::IdentifyAck(IdentifyAck {
            token: "session".to_owned(),
        });
        serde_json::to_string(&ack.to_envelope(Some(1))).unwrap()
    }

    /// K23: what was subscribed while offline is asked for after a resume too.
    #[tokio::test]
    async fn a_subscription_made_offline_reaches_a_resumed_session() {
        let server = Frames::default();
        server
            .connections
            .lock()
            .unwrap()
            .extend([vec![ack()], vec![resumed(&[])], vec![]]);
        let mut config = GatewayClientConfig::new("ws://x", "t");
        config.backoff_initial = 100 * MS;
        let (client, mut events) = GatewayClient::connect(server.clone(), config);
        let mut connected = 0;
        while connected < 2 {
            match tokio::time::timeout(Duration::from_secs(5), events.next_event()).await {
                Ok(Some(GatewayEvent::Disconnected { .. })) if connected == 1 => {
                    client.subscribe("late");
                }
                Ok(Some(GatewayEvent::Connected { .. })) => connected += 1,
                Ok(Some(_)) => {}
                other => panic!("{other:?}"),
            }
        }
        tokio::time::sleep(20 * MS).await;
        client.close();
        let sent = server.sent.lock().unwrap();
        assert!(
            sent[1]
                .iter()
                .any(|p| matches!(p, ClientPayload::ServiceChannel(c) if c.service == "late")),
            "{:?}",
            sent[1]
        );
    }

    /// K23: an event this version cannot read is counted and passed over, live and in a resume.
    #[tokio::test]
    async fn an_unknown_event_does_not_end_the_connection() {
        let unknown = r#"{"n":"core","op":200,"s":2,"d":{}}"#;
        let next = r#"{"n":"ext","op":1,"s":3,"d":{}}"#.replace("ext", "harmony-chat");
        let later = r#"{"n":"core","op":200,"s":4,"d":{}}"#;
        let last = r#"{"n":"harmony-chat","op":1,"s":5,"d":{}}"#;
        for second in [None, Some(resumed(&[later, last]))] {
            let server = Frames::default();
            let mut connections = vec![vec![ack(), unknown.to_owned(), next.clone()]];
            if let Some(second) = &second {
                connections.push(vec![second.clone()]);
            } else {
                connections[0].extend([later.to_owned(), last.to_owned()]);
            }
            server.connections.lock().unwrap().extend(connections);
            let mut config = GatewayClientConfig::new("ws://x", "t");
            config.backoff_initial = MS;
            let (client, mut events) = GatewayClient::connect(server.clone(), config);
            let mut got = 0;
            while got < 2 {
                match tokio::time::timeout(Duration::from_secs(5), events.next_event()).await {
                    Ok(Some(GatewayEvent::Event(_))) => got += 1,
                    Ok(Some(_)) => {}
                    other => panic!("{got}: {other:?}"),
                }
            }
            client.close();
            let connections = server.sent.lock().unwrap().len();
            assert_eq!(connections, 1 + usize::from(second.is_some()));
        }
    }

    /// The changes of subscriptions among what the client said.
    fn channels(sent: &[ClientPayload]) -> Vec<(ChannelAction, &str)> {
        sent.iter()
            .filter_map(|p| match p {
                ClientPayload::ServiceChannel(c) => Some((c.action, c.service.as_str())),
                _ => None,
            })
            .collect()
    }

    /// K23: a change written to a connection that was already dead, or made without one, is
    /// sent again after the resume.
    #[tokio::test]
    async fn changes_that_may_not_have_arrived_are_sent_again() {
        // The first connection says nothing after the session is up, so no heartbeat of the
        // client is answered; the resume finds the server without both changes.
        let server = Frames::default();
        server
            .connections
            .lock()
            .unwrap()
            .extend([vec![ack()], vec![resumed(&[])], vec![]]);
        let mut config = GatewayClientConfig::new("ws://x", "t");
        config.backoff_initial = 200 * MS;
        config.services = vec!["kept".to_owned(), "dropped".to_owned()];
        let (client, mut events) = GatewayClient::connect(server.clone(), config);
        let mut connected = 0;
        while connected < 2 {
            match tokio::time::timeout(Duration::from_secs(5), events.next_event()).await {
                Ok(Some(GatewayEvent::Connected { .. })) => {
                    connected += 1;
                    if connected == 1 {
                        client.subscribe("late");
                    }
                }
                Ok(Some(GatewayEvent::Disconnected { .. })) if connected == 1 => {
                    client.unsubscribe("dropped");
                }
                Ok(Some(_)) => {}
                other => panic!("{other:?}"),
            }
        }
        tokio::time::sleep(20 * MS).await;
        client.close();
        let sent = server.sent.lock().unwrap();
        let again = channels(&sent[1]);
        assert!(
            again.contains(&(ChannelAction::Subscribe, "late")),
            "{again:?}"
        );
        assert!(
            again.contains(&(ChannelAction::Unsubscribe, "dropped")),
            "{again:?}"
        );
    }

    /// A subscription the server has answered is not repeated after a resume: that would bring
    /// `ready` again, and the application would load everything anew.
    #[tokio::test]
    async fn an_answered_subscription_is_not_sent_again() {
        let answer = ServerPayload::ServiceChannelAck(ServiceChannelAck {
            action: ChannelAction::Subscribe,
            service: "answered".to_owned(),
            success: true,
            error: None,
        });
        let answer = serde_json::to_string(&answer.to_envelope(Some(2))).unwrap();
        let server = Frames::default();
        server.connections.lock().unwrap().extend([
            vec![ack(), answer],
            vec![resumed(&[])],
            vec![],
        ]);
        let mut config = GatewayClientConfig::new("ws://x", "t");
        config.backoff_initial = 200 * MS;
        config.services = vec!["answered".to_owned(), "silent".to_owned()];
        let (client, mut events) = GatewayClient::connect(server.clone(), config);
        let mut connected = 0;
        while connected < 2 {
            match tokio::time::timeout(Duration::from_secs(5), events.next_event()).await {
                Ok(Some(GatewayEvent::Connected { .. })) => connected += 1,
                Ok(Some(_)) => {}
                other => panic!("{other:?}"),
            }
        }
        tokio::time::sleep(20 * MS).await;
        client.close();
        let sent = server.sent.lock().unwrap();
        assert_eq!(channels(&sent[1]), [(ChannelAction::Subscribe, "silent")]);
    }

    /// K23: a frame with a code this version does not know and no number is passed over.
    #[tokio::test]
    async fn an_unknown_frame_without_a_number_does_not_end_the_connection() {
        let unknown = r#"{"n":"core","op":200,"d":{}}"#;
        let next = r#"{"n":"harmony-chat","op":1,"s":2,"d":{}}"#;
        let server = Frames::default();
        server.connections.lock().unwrap().push_back(vec![
            ack(),
            unknown.to_owned(),
            next.to_owned(),
        ]);
        let (client, mut events) =
            GatewayClient::connect(server.clone(), GatewayClientConfig::new("ws://x", "t"));
        loop {
            match tokio::time::timeout(Duration::from_secs(5), events.next_event()).await {
                Ok(Some(GatewayEvent::Event(_))) => break,
                Ok(Some(GatewayEvent::Connected { .. })) => {}
                other => panic!("{other:?}"),
            }
        }
        client.close();
        assert_eq!(server.sent.lock().unwrap().len(), 1);
    }
}
