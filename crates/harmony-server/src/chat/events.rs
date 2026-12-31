// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Gateway events (spec §6.3). The routes decide who gets an event; this module
//! only delivers. [`GatewayChatEvents`] publishes through the gateway hub;
//! [`RecordingEvents`] records for tests and [`NoEvents`] drops everything.

use std::sync::Mutex;

use harmony_core::{
    fid::Fid,
    gateway::{Envelope, GatewayNamespace},
    namespace::Namespace,
    session_id::SessionId,
};
use serde_json::{Value, json};

use crate::gateway::{BoxFuture, GatewayHub, SessionKey};

/// Gateway service name and namespace of the extension (spec §1.2, §6.1).
pub const SERVICE: &str = "harmony-chat";
/// Opcode of dispatch events (spec §6.2).
pub const OP_DISPATCH: u16 = 0;

/// One dispatch event: its name `t` and `data`.
#[derive(Clone, Debug, PartialEq)]
pub struct ChatEvent {
    /// Event name such as `message.create`.
    pub name: String,
    /// Payload.
    pub data: Value,
}

impl ChatEvent {
    /// Creates an event.
    #[must_use]
    pub fn new(name: &str, data: Value) -> Self {
        Self {
            name: name.to_owned(),
            data,
        }
    }

    /// The gateway envelope: `{ n, op: 0, d: { t, data } }`.
    #[must_use]
    pub fn envelope(&self) -> Envelope {
        let namespace: Namespace = SERVICE
            .parse()
            .expect("the service name is a valid namespace");
        Envelope::new(
            GatewayNamespace::Extension(namespace),
            OP_DISPATCH,
            Some(json!({ "t": self.name, "data": self.data })),
        )
    }
}

/// Where the chat routes publish events. Implemented over the gateway hub for production.
pub trait ChatEvents: Send + Sync + 'static {
    /// Sends `event` to every connected device of each actor.
    fn to_actors<'a>(&'a self, fids: &'a [String], event: &'a ChatEvent) -> BoxFuture<'a, ()>;

    /// Sends `event` to one device. Returns whether the device is known to the gateway.
    fn to_session<'a>(
        &'a self,
        fid: &'a str,
        session: &'a str,
        event: &'a ChatEvent,
    ) -> BoxFuture<'a, bool>;

    /// Whether the device has a connection now. An event to one that lost it a moment ago is only
    /// kept, in case it resumes.
    fn is_connected<'a>(&'a self, fid: &'a str, session: &'a str) -> BoxFuture<'a, bool>;

    /// Closes the gateway connection of a device that was retired, so it hears no more events.
    fn drop_session<'a>(&'a self, _fid: &'a str, _session: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
}

/// Publishes through the gateway hub.
#[derive(Clone, Debug)]
pub struct GatewayChatEvents(pub GatewayHub);

impl ChatEvents for GatewayChatEvents {
    fn to_actors<'a>(&'a self, fids: &'a [String], event: &'a ChatEvent) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let fids: Vec<Fid> = fids.iter().filter_map(|fid| fid.parse().ok()).collect();
            self.0
                .publish_to_actors(&fids, None, &event.envelope())
                .await;
        })
    }

    fn to_session<'a>(
        &'a self,
        fid: &'a str,
        session: &'a str,
        event: &'a ChatEvent,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let (Ok(fid), Ok(session)) = (fid.parse::<Fid>(), session.parse::<SessionId>()) else {
                return false;
            };
            self.0
                .publish_to_session(&SessionKey::new(fid, session), event.envelope())
                .await
        })
    }

    fn is_connected<'a>(&'a self, fid: &'a str, session: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let (Ok(fid), Ok(session)) = (fid.parse::<Fid>(), session.parse::<SessionId>()) else {
                return false;
            };
            self.0.is_connected(&SessionKey::new(fid, session)).await
        })
    }

    fn drop_session<'a>(&'a self, fid: &'a str, session: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if let (Ok(fid), Ok(session)) = (fid.parse::<Fid>(), session.parse::<SessionId>()) {
                self.0
                    .terminate_session(
                        &SessionKey::new(fid, session),
                        harmony_core::gateway::CloseCode::NotAuthenticated,
                        "device retired",
                    )
                    .await;
            }
        })
    }
}

/// Drops every event.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoEvents;

impl ChatEvents for NoEvents {
    fn to_actors<'a>(&'a self, _: &'a [String], _: &'a ChatEvent) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    fn to_session<'a>(&'a self, _: &'a str, _: &'a str, _: &'a ChatEvent) -> BoxFuture<'a, bool> {
        Box::pin(async { false })
    }

    fn is_connected<'a>(&'a self, _: &'a str, _: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async { false })
    }
}

/// Where a recorded event went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// All devices of this actor.
    Actor(String),
    /// One device.
    Session(String, String),
}

/// Records events instead of sending them, for tests.
#[derive(Debug, Default)]
pub struct RecordingEvents {
    log: Mutex<Vec<(Target, ChatEvent)>>,
    /// Devices whose gateway connection is "down": events to them are not recorded.
    unreachable: Mutex<Vec<(String, String)>>,
    /// Devices that lost their connection a moment ago: events to them are kept.
    away: Mutex<Vec<(String, String)>>,
    /// Events of this name to a session wait until it is cleared.
    held: Mutex<Option<String>>,
    waiting: std::sync::atomic::AtomicUsize,
}

impl RecordingEvents {
    /// Everything recorded so far.
    #[must_use]
    pub fn all(&self) -> Vec<(Target, ChatEvent)> {
        self.log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The events named `name` that reached `fid` (directly or on one of its devices).
    #[must_use]
    pub fn for_actor(&self, fid: &str, name: &str) -> Vec<ChatEvent> {
        self.all()
            .into_iter()
            .filter(|(t, e)| {
                e.name == name
                    && match t {
                        Target::Actor(f) | Target::Session(f, _) => f == fid,
                    }
            })
            .map(|(_, e)| e)
            .collect()
    }

    /// Makes a device unreachable (or reachable again), as when its gateway is not connected.
    pub fn set_unreachable(&self, fid: &str, session: &str, down: bool) {
        let mut list = self
            .unreachable
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        list.retain(|(f, s)| (f.as_str(), s.as_str()) != (fid, session));
        if down {
            list.push((fid.to_owned(), session.to_owned()));
        }
    }

    /// Makes a device lose its connection (or get it back) while the gateway still knows it.
    pub fn set_away(&self, fid: &str, session: &str, away: bool) {
        let mut list = self
            .away
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        list.retain(|(f, s)| (f.as_str(), s.as_str()) != (fid, session));
        if away {
            list.push((fid.to_owned(), session.to_owned()));
        }
    }

    /// Holds back the events named `name` to sessions, with whoever sends them, until called
    /// with `None`.
    pub fn hold(&self, name: Option<&str>) {
        *self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = name.map(str::to_owned);
    }

    /// How many events have been held back so far.
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.waiting.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Forgets everything recorded.
    pub fn clear(&self) {
        self.log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    fn push(&self, target: Target, event: &ChatEvent) {
        self.log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((target, event.clone()));
    }
}

impl ChatEvents for RecordingEvents {
    fn to_actors<'a>(&'a self, fids: &'a [String], event: &'a ChatEvent) -> BoxFuture<'a, ()> {
        for fid in fids {
            self.push(Target::Actor(fid.clone()), event);
        }
        Box::pin(async {})
    }

    fn to_session<'a>(
        &'a self,
        fid: &'a str,
        session: &'a str,
        event: &'a ChatEvent,
    ) -> BoxFuture<'a, bool> {
        let down = self
            .unreachable
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|(f, s)| (f.as_str(), s.as_str()) == (fid, session));
        if !down {
            self.push(Target::Session(fid.to_owned(), session.to_owned()), event);
        }
        Box::pin(async move {
            let held = || {
                self.held
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .as_deref()
                    == Some(event.name.as_str())
            };
            if held() {
                self.waiting
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                while held() {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            }
            !down
        })
    }

    fn is_connected<'a>(&'a self, fid: &'a str, session: &'a str) -> BoxFuture<'a, bool> {
        let gone = [&self.unreachable, &self.away].into_iter().any(|list| {
            list.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .any(|(f, s)| (f.as_str(), s.as_str()) == (fid, session))
        });
        Box::pin(async move { !gone })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_envelope_has_the_spec_shape() {
        let event = ChatEvent::new("message.create", json!({ "id": "x" }));
        let value = serde_json::to_value(event.envelope()).unwrap();
        assert_eq!(value["op"], 0);
        assert_eq!(value["d"]["t"], "message.create");
        assert_eq!(value["d"]["data"]["id"], "x");
    }
}
