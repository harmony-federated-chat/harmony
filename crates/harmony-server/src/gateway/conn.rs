// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! One gateway connection: Hello, identify or resume, heartbeats, service
//! channels and delivery of queued events (core §10).

use axum::extract::ws::{CloseFrame, Message, WebSocket};
use harmony_core::gateway::{
    ChannelAction, ClientPayload, CloseCode, ContinuityProfile, DecodeError, Envelope, Hello,
    IdentifyAck, ServerPayload, ServiceChannel, ServiceChannelAck,
};
use serde::Serialize;
use tokio::time::{Instant, sleep_until};

use super::auth::{AuthError, Handled, SessionKey};
use super::hub::{Attached, Command};
use super::timing::{HeartbeatAction, HeartbeatTracker, RateLimiter};
use super::{GatewayState, Slot};

/// How long the close frame of a connection ending may take to send.
const CLOSE_SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// How a connection ended.
enum Outcome {
    /// The peer went away or the socket failed.
    Gone,
    /// The server closes the connection.
    Close(CloseCode, &'static str),
}

struct Connection {
    state: GatewayState,
    attached: Option<Attached>,
    heartbeat: HeartbeatTracker,
    limiter: RateLimiter,
    identify_deadline: Instant,
    /// Held until the connection identified.
    unidentified: Option<Slot>,
}

/// Runs a connection to its end.
pub(super) async fn run(state: GatewayState, mut socket: WebSocket, slot: Slot) {
    let config = state.config();
    let now = Instant::now();
    let interval_ms = u32::try_from(config.heartbeat_interval.as_millis()).unwrap_or(u32::MAX);
    // The Hello event is sent with s = 0 and is not part of the session's
    // sequence (see docs/spec-notes.md).
    let hello = ServerPayload::Hello(Hello {
        heartbeat_interval: interval_ms,
    })
    .to_envelope(Some(0));
    if send(&mut socket, &hello, config.send_timeout)
        .await
        .is_err()
    {
        return;
    }
    let mut conn = Connection {
        heartbeat: HeartbeatTracker::new(
            config.heartbeat_interval,
            config.heartbeat_grace,
            config.heartbeat_request_timeout,
            now,
        ),
        limiter: RateLimiter::new(config.rate_limit_messages, config.rate_limit_window, now),
        identify_deadline: now + config.identify_timeout,
        attached: None,
        unidentified: Some(slot),
        state,
    };
    let outcome = conn.drive(&mut socket).await;
    // The end of the connection is settled before the close frame, whose send can hang on a
    // dead socket; the session lock is never held across a socket operation.
    if let Some(attached) = conn.attached.take() {
        let hub = conn.state.hub();
        let _order = hub.session_lock(&attached.key).await;
        if hub.detach(&attached.key, attached.attachment).await
            && let Some(hooks) = conn.state.hooks()
        {
            hooks.disconnected(&attached.key).await;
            // Removed while connected (see `GatewayState::drop_session`): nothing to resume.
            if !hub.has_session(&attached.key) {
                hooks.expired(&attached.key).await;
            }
        }
    }
    if let Outcome::Close(code, reason) = outcome {
        tracing::debug!(
            code = u16::from(code),
            reason,
            "gateway connection closed by server"
        );
        let frame = CloseFrame {
            code: code.into(),
            reason: reason.into(),
        };
        let _ = tokio::time::timeout(CLOSE_SEND_TIMEOUT, socket.send(Message::Close(Some(frame))))
            .await;
    }
}

/// The slowest line that still gets a large message: bytes per second on top of the timeout.
const SLOWEST_LINE: u64 = 16 * 1024;

/// How long a message of `bytes` may take.
fn send_timeout(base: std::time::Duration, bytes: usize) -> std::time::Duration {
    base + std::time::Duration::from_secs(bytes as u64 / SLOWEST_LINE)
}

/// Sends one message, giving up on a peer that does not take it within `timeout`, longer for a
/// large one.
async fn send<T: Serialize + Sync>(
    socket: &mut WebSocket,
    envelope: &T,
    timeout: std::time::Duration,
) -> Result<(), ()> {
    let text = serde_json::to_string(envelope).map_err(|_| ())?;
    tokio::time::timeout(
        send_timeout(timeout, text.len()),
        socket.send(Message::Text(text.into())),
    )
    .await
    .map_err(|_| ())?
    .map_err(|_| ())
}

async fn next_command(attached: &mut Option<Attached>) -> Option<Command> {
    match attached {
        Some(a) => a.rx.recv().await,
        None => std::future::pending().await,
    }
}

impl Connection {
    async fn send<T: Serialize + Sync>(
        &self,
        socket: &mut WebSocket,
        envelope: &T,
    ) -> Result<(), ()> {
        send(socket, envelope, self.state.config().send_timeout).await
    }

    async fn drive(&mut self, socket: &mut WebSocket) -> Outcome {
        loop {
            let identify_pending = self.attached.is_none();
            tokio::select! {
                frame = socket.recv() => match frame {
                    None | Some(Err(_)) => return Outcome::Gone,
                    Some(Ok(message)) => {
                        if let Some(outcome) = self.on_frame(socket, message).await {
                            return outcome;
                        }
                    }
                },
                command = next_command(&mut self.attached) => match command {
                    Some(Command::Event(event, _charge)) => {
                        if self.send(socket, &event).await.is_err() {
                            return Outcome::Gone;
                        }
                    }
                    Some(Command::Close(code, reason)) => return Outcome::Close(code, reason),
                    None => return Outcome::Close(CloseCode::UnknownError, "connection dropped"),
                },
                () = sleep_until(self.heartbeat.deadline()) => {
                    match self.heartbeat.poll(Instant::now()) {
                        HeartbeatAction::None => {}
                        HeartbeatAction::SendRequest => {
                            let request = ServerPayload::HeartbeatRequest.to_envelope(None);
                            if self.send(socket, &request).await.is_err() {
                                return Outcome::Gone;
                            }
                        }
                        HeartbeatAction::Timeout => {
                            return Outcome::Close(CloseCode::Timeout, "heartbeat timeout");
                        }
                    }
                },
                () = sleep_until(self.identify_deadline), if identify_pending => {
                    return Outcome::Close(CloseCode::Timeout, "identify timeout");
                },
            }
        }
    }

    async fn on_frame(&mut self, socket: &mut WebSocket, message: Message) -> Option<Outcome> {
        let text = match message {
            Message::Text(text) => text,
            Message::Binary(_) => {
                return Some(Outcome::Close(
                    CloseCode::InvalidPayload,
                    "binary frames are not supported",
                ));
            }
            Message::Ping(_) | Message::Pong(_) => return None,
            Message::Close(_) => return Some(Outcome::Gone),
        };
        if !self.limiter.allow(Instant::now()) {
            return Some(Outcome::Close(CloseCode::RateLimited, "rate limited"));
        }
        let payload = match serde_json::from_str::<Envelope>(&text)
            .map_err(|_| DecodeError::InvalidPayload("not a gateway payload".into()))
            .and_then(ClientPayload::from_envelope)
        {
            Ok(payload) => payload,
            Err(err) => return Some(Outcome::Close(err.close_code(), "invalid message")),
        };
        self.on_payload(socket, payload).await
    }

    #[allow(clippy::too_many_lines)]
    async fn on_payload(
        &mut self,
        socket: &mut WebSocket,
        payload: ClientPayload,
    ) -> Option<Outcome> {
        let hub = self.state.hub().clone();
        match payload {
            ClientPayload::Heartbeat(seq) => {
                let valid = match (&self.attached, seq) {
                    (_, None) => true,
                    (Some(a), Some(seq)) => hub.acknowledge(&a.key, seq).await.is_ok(),
                    (None, Some(_)) => false,
                };
                if !valid {
                    return Some(Outcome::Close(
                        CloseCode::InvalidSequenceNumber,
                        "invalid sequence number",
                    ));
                }
                self.heartbeat.beat(Instant::now());
                let ack = ServerPayload::HeartbeatAck.to_envelope(None);
                if self.send(socket, &ack).await.is_err() {
                    return Some(Outcome::Gone);
                }
            }
            ClientPayload::Identify(identify) => {
                if self.attached.is_some() {
                    return Some(Outcome::Close(
                        CloseCode::AlreadyAuthenticated,
                        "already authenticated",
                    ));
                }
                let (key, continuity) = match self.authenticate(&identify.token).await {
                    Ok(found) => found,
                    Err(close) => return Some(close),
                };
                tracing::debug!(fid = %key.fid, session = %key.session, "gateway identify");
                let order = hub.session_lock(&key).await;
                let attached = hub.attach_fresh(&key).await;
                if let Err(close) = self.still_valid(&identify.token, &key).await {
                    return Some(close);
                }
                if attached.replaced_live
                    && let Some(hooks) = self.state.hooks()
                {
                    // The replaced session's extensions hear it ended before this one can
                    // subscribe; its own connection's end is then no disconnect.
                    hooks.disconnected(&key).await;
                }
                drop(order);
                self.attached = Some(attached);
                self.unidentified = None;
                self.announce_profile(&key, continuity).await;
                let ack = ServerPayload::IdentifyAck(IdentifyAck {
                    token: identify.token,
                })
                .to_envelope(None);
                hub.publish_to_session(&key, ack).await;
                self.greet(&key).await;
            }
            ClientPayload::Resume(resume) => {
                if self.attached.is_some() {
                    return Some(Outcome::Close(
                        CloseCode::AlreadyAuthenticated,
                        "already authenticated",
                    ));
                }
                let (key, continuity) = match self.authenticate(&resume.token).await {
                    Ok(found) => found,
                    Err(close) => return Some(close),
                };
                let order = hub.session_lock(&key).await;
                match hub.attach_resume(&key, resume.s).await {
                    Ok(attached) => {
                        if let Err(close) = self.still_valid(&resume.token, &key).await {
                            return Some(close);
                        }
                        tracing::debug!(fid = %key.fid, session = %key.session, after = resume.s, "gateway resume");
                        self.attached = Some(attached);
                        self.unidentified = None;
                        self.heartbeat.beat(Instant::now());
                        self.announce_profile(&key, continuity).await;
                        if let Some(hooks) = self.state.hooks() {
                            let services = hub.subscriptions_of(&key).await;
                            hooks.resumed(&key, &services).await;
                        }
                        drop(order);
                        // A session in continuity mode is told so again (core §11.3).
                        for event in self.state.greeter().resumed(&key).await {
                            hub.publish_to_session(&key, event).await;
                        }
                    }
                    Err(refused) => {
                        // The sweeper has not seen it, and never will.
                        if refused.expired
                            && let Some(hooks) = self.state.hooks()
                        {
                            hooks.expired(&key).await;
                        }
                        return Some(Outcome::Close(
                            CloseCode::Unresumeable,
                            "session cannot be resumed",
                        ));
                    }
                }
            }
            ClientPayload::ServiceChannel(request) => {
                let Some(key) = self.attached.as_ref().map(|a| a.key.clone()) else {
                    return Some(Outcome::Close(
                        CloseCode::NotAuthenticated,
                        "not authenticated",
                    ));
                };
                self.on_service_channel(&key, request).await;
            }
            ClientPayload::ActorCertificateInvalidation(_) => {
                if self.attached.is_none() {
                    return Some(Outcome::Close(
                        CloseCode::NotAuthenticated,
                        "not authenticated",
                    ));
                }
                // TODO(m3-certs): verify the signature, record the
                // invalidation and fan it out to the actor's other sessions.
            }
            ClientPayload::Extension(envelope) => {
                let Some(key) = self.attached.as_ref().map(|a| a.key.clone()) else {
                    return Some(Outcome::Close(
                        CloseCode::NotAuthenticated,
                        "not authenticated",
                    ));
                };
                if let Some(hooks) = self.state.hooks()
                    && let Handled::Yes(reply) = hooks.command(&key, &envelope).await
                {
                    if let Some(reply) = reply {
                        hub.publish_to_session(&key, reply).await;
                    }
                    return None;
                }
                return Some(Outcome::Close(
                    CloseCode::UnknownOpcode,
                    "unknown namespace",
                ));
            }
            _ => return Some(Outcome::Close(CloseCode::UnknownOpcode, "unknown opcode")),
        }
        None
    }

    /// Sends the events a newly identified session missed while it was away.
    async fn greet(&self, key: &SessionKey) {
        let hub = self.state.hub();
        for event in self.state.greeter().greet(key).await {
            hub.publish_to_session(key, event).await;
        }
    }

    /// Tells the hooks the profile a session authenticated under, so that extensions know it
    /// before the session subscribes (e.g. baseline: no voice service). Normal rules (`None`)
    /// are announced too: a mark left by an earlier baseline session of the same id must not
    /// outlive it.
    async fn announce_profile(&self, key: &SessionKey, continuity: Option<ContinuityProfile>) {
        if let Some(hooks) = self.state.hooks() {
            hooks.continuity_changed(key, continuity).await;
        }
    }

    async fn authenticate(
        &self,
        token: &str,
    ) -> Result<(SessionKey, Option<ContinuityProfile>), Outcome> {
        match self.state.authenticator().authenticate_session(token).await {
            Ok(found) => Ok((found.key, found.continuity)),
            Err(AuthError::Invalid) => Err(Outcome::Close(
                CloseCode::InvalidAuthentication,
                "invalid authentication",
            )),
            Err(AuthError::Unavailable(why)) => {
                tracing::warn!(%why, "gateway authentication unavailable");
                Err(Outcome::Close(
                    CloseCode::UnknownError,
                    "authentication unavailable",
                ))
            }
        }
    }

    /// Checks the token again once the connection is attached: a session revoked between the
    /// two found no connection to close. Call it under the session lock.
    async fn still_valid(&self, token: &str, key: &SessionKey) -> Result<(), Outcome> {
        match self.authenticate(token).await {
            Ok(_) => Ok(()),
            Err(close) => {
                (self.state.hub())
                    .terminate_session(key, CloseCode::NotAuthenticated, "session revoked")
                    .await;
                Err(close)
            }
        }
    }

    async fn on_service_channel(&self, key: &SessionKey, request: ServiceChannel) {
        let hub = self.state.hub();
        let verdict = self
            .state
            .policy()
            .check(key, &request.service, request.action)
            .await;
        if verdict.is_ok() {
            match request.action {
                ChannelAction::Subscribe => hub.subscribe(key, &request.service).await,
                ChannelAction::Unsubscribe => hub.unsubscribe(key, &request.service).await,
            }
        }
        let accepted = verdict.is_ok();
        let (action, service) = (request.action, request.service.clone());
        let ack = ServerPayload::ServiceChannelAck(ServiceChannelAck {
            action: request.action,
            service: request.service,
            success: verdict.is_ok(),
            error: verdict.err(),
        })
        .to_envelope(None);
        hub.publish_to_session(key, ack).await;
        if accepted && let Some(hooks) = self.state.hooks() {
            match action {
                ChannelAction::Subscribe => hooks.subscribed(key, &service).await,
                ChannelAction::Unsubscribe => hooks.unsubscribed(key, &service).await,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    #[test]
    fn a_large_message_gets_more_time() {
        let base = Duration::from_secs(30);
        assert_eq!(super::send_timeout(base, 200), base);
        assert_eq!(
            super::send_timeout(base, 4 << 20),
            base + Duration::from_secs(256)
        );
    }
}
