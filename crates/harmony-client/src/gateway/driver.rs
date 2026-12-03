// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The background task of a gateway client.

use std::collections::BTreeSet;
use std::time::Duration;

use harmony_core::gateway::{
    ChannelAction, ClientPayload, CloseCode, Envelope, Identify, Resume, ServerPayload,
    ServiceChannel,
};
use tokio::sync::mpsc;
use tokio::time::{Instant, MissedTickBehavior, interval_at, timeout};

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

struct Driver<C: Connector> {
    connector: C,
    config: GatewayClientConfig,
    commands: mpsc::UnboundedReceiver<Command>,
    events: mpsc::Sender<GatewayEvent>,
    /// Services the application wants, re-subscribed after a fresh identify.
    desired: BTreeSet<String>,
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
            let reaction = react_to_close(code);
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

    /// Sleeps for `delay`; true if the client was closed meanwhile.
    async fn sleep_or_shutdown(&mut self, delay: Duration) -> bool {
        let sleep = tokio::time::sleep(delay);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                () = &mut sleep => return false,
                command = self.commands.recv() => match command {
                    None | Some(Command::Close) => {
                        let _ = self.emit(GatewayEvent::Closed { code: None, reason: "closed by client".into() }).await;
                        return true;
                    }
                    Some(Command::Subscribe(s)) => { self.desired.insert(s); }
                    Some(Command::Unsubscribe(s)) => { self.desired.remove(&s); }
                    Some(Command::Send(_)) => {}
                },
            }
        }
    }

    async fn connection(&mut self) -> Ended {
        let lost = |reason: String| Ended::Lost { code: None, reason };
        let mut conn = match self.connector.connect(&self.config.url).await {
            Ok(conn) => conn,
            Err(err) => return lost(err.to_string()),
        };

        // Hello (core §10.7.2).
        let interval = match timeout(self.config.hello_timeout, conn.recv()).await {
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

        let mut beat = interval_at(Instant::now() + interval, interval);
        beat.set_missed_tick_behavior(MissedTickBehavior::Delay);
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
                        if self.established && send_channel(&mut conn, ChannelAction::Subscribe, s).await.is_err() {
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
                        if self.established && send_channel(&mut conn, ChannelAction::Unsubscribe, s).await.is_err() {
                            return lost("send failed".into());
                        }
                    }
                },
                _ = beat.tick() => {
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

    async fn send_heartbeat<K: Connection>(&self, conn: &mut K) -> Result<(), ()> {
        let beat = ClientPayload::Heartbeat(self.last_seq);
        conn.send_text(encode(&beat)).await.map_err(|_| ())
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
        let Ok(payload) = ServerPayload::from_envelope(envelope) else {
            conn.close(CloseCode::InvalidPayload.into(), "invalid payload")
                .await;
            return Err(lost(None, "invalid message from server"));
        };
        match payload {
            ServerPayload::HeartbeatAck => *awaiting_ack = false,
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
                        continue;
                    };
                    self.dispatch(conn, seq, payload).await?;
                }
            }
            payload => self.dispatch(conn, seq, payload).await?,
        }
        Ok(())
    }

    /// Handles one sequenced event: drops duplicates, detects gaps, emits it.
    async fn dispatch<K: Connection>(
        &mut self,
        conn: &mut K,
        seq: Option<u64>,
        payload: ServerPayload,
    ) -> Result<(), Ended> {
        if let Some(seq) = seq {
            let expected = self.last_seq.map_or(1, |s| s + 1);
            if seq < expected {
                return Ok(()); // duplicate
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
        if matches!(payload, ServerPayload::IdentifyAck(_)) {
            self.established = true;
            self.attempt = 0;
            if !self.emit(GatewayEvent::Connected { resumed: false }).await {
                return Err(Ended::Shutdown);
            }
            for service in self.desired.clone() {
                if send_channel(conn, ChannelAction::Subscribe, service)
                    .await
                    .is_err()
                {
                    return Err(Ended::Lost {
                        code: None,
                        reason: "send failed".into(),
                    });
                }
            }
            return Ok(());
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
}
