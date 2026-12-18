// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Where the voice module sends its gateway dispatches (harmony-voice §8.2). It only sends to
//! devices subscribed to the `harmony-voice` service channel, one device at a time.

use std::sync::Mutex;

use harmony_core::{
    fid::Fid,
    gateway::{Envelope, GatewayNamespace},
    namespace::Namespace,
    session_id::SessionId,
};
use serde_json::{Value, json};

use super::SERVICE;
use crate::gateway::{BoxFuture, GatewayHub, SessionKey};

/// Opcode of dispatch events (chat §6.2).
const OP_DISPATCH: u16 = 0;

/// The gateway envelope of a voice dispatch: `{ n: "harmony-voice", op: 0, d: { t, data } }`.
#[must_use]
pub fn envelope(name: &str, data: &Value) -> Envelope {
    let namespace: Namespace = SERVICE
        .parse()
        .expect("the service name is a valid namespace");
    Envelope::new(
        GatewayNamespace::Extension(namespace),
        OP_DISPATCH,
        Some(json!({ "t": name, "data": data })),
    )
}

/// Delivers voice dispatches. Implemented over the gateway hub for production.
pub trait VoiceEvents: Send + Sync + 'static {
    /// Sends the dispatch `name` with `data` to one device.
    fn to_session<'a>(
        &'a self,
        fid: &'a str,
        session: &'a str,
        name: &'a str,
        data: &'a Value,
    ) -> BoxFuture<'a, ()>;
}

/// Publishes through the gateway hub.
#[derive(Clone, Debug)]
pub struct GatewayVoiceEvents(pub GatewayHub);

impl VoiceEvents for GatewayVoiceEvents {
    fn to_session<'a>(
        &'a self,
        fid: &'a str,
        session: &'a str,
        name: &'a str,
        data: &'a Value,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if let (Ok(fid), Ok(session)) = (fid.parse::<Fid>(), session.parse::<SessionId>()) {
                self.0
                    .publish_to_session(&SessionKey::new(fid, session), envelope(name, data))
                    .await;
            }
        })
    }
}

/// One recorded dispatch.
#[derive(Clone, Debug, PartialEq)]
pub struct VoiceEventRecord {
    /// The receiving actor.
    pub fid: String,
    /// The receiving device.
    pub session: String,
    /// `t`.
    pub name: String,
    /// `data`.
    pub data: Value,
}

/// Records every dispatch, for tests.
#[derive(Debug, Default)]
pub struct RecordingVoiceEvents {
    records: Mutex<Vec<VoiceEventRecord>>,
    gate: Mutex<Option<(String, std::sync::Arc<tokio::sync::Notify>)>>,
}

impl RecordingVoiceEvents {
    /// Makes the next dispatch named `name` wait (before it is recorded) until the returned
    /// handle is notified (`notify_one`).
    #[must_use]
    pub fn gate_next(&self, name: &str) -> std::sync::Arc<tokio::sync::Notify> {
        let gate = std::sync::Arc::new(tokio::sync::Notify::new());
        *self
            .gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((name.to_owned(), gate.clone()));
        gate
    }

    /// Everything recorded, oldest first.
    #[must_use]
    pub fn all(&self) -> Vec<VoiceEventRecord> {
        self.records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The `data` of the dispatches `name` one device received, oldest first.
    #[must_use]
    pub fn for_session(&self, fid: &str, session: &str, name: &str) -> Vec<Value> {
        self.all()
            .into_iter()
            .filter(|r| r.fid == fid && r.session == session && r.name == name)
            .map(|r| r.data)
            .collect()
    }

    /// Every dispatch one device received, as `(t, data)`, oldest first.
    #[must_use]
    pub fn of_session(&self, fid: &str, session: &str) -> Vec<(String, Value)> {
        self.all()
            .into_iter()
            .filter(|r| r.fid == fid && r.session == session)
            .map(|r| (r.name, r.data))
            .collect()
    }

    /// Forgets everything recorded so far.
    pub fn clear(&self) {
        self.records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

impl VoiceEvents for RecordingVoiceEvents {
    fn to_session<'a>(
        &'a self,
        fid: &'a str,
        session: &'a str,
        name: &'a str,
        data: &'a Value,
    ) -> BoxFuture<'a, ()> {
        let gate = {
            let mut gate = self
                .gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if gate.as_ref().is_some_and(|(n, _)| n == name) {
                gate.take().map(|(_, g)| g)
            } else {
                None
            }
        };
        let record = VoiceEventRecord {
            fid: fid.to_owned(),
            session: session.to_owned(),
            name: name.to_owned(),
            data: data.clone(),
        };
        Box::pin(async move {
            if let Some(gate) = gate {
                gate.notified().await;
            }
            self.records
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(record);
        })
    }
}
