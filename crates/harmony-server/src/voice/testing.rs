// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! An in-memory [`Sfu`] for tests: it moves no media, but records what the voice module asked
//! for and models what a real SFU would forward under the [`Enforcement`] flags.

use std::{
    collections::BTreeMap,
    sync::{Mutex, OnceLock},
};

use serde_json::Value;

use super::sfu::{
    Enforcement, Sfu, SfuError, SfuEvent, SfuParticipant, SfuSink, TrackKind, TrackMapping,
};
use crate::gateway::BoxFuture;

/// One participant as the fake SFU sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakeParticipant {
    /// The room.
    pub room: String,
    /// The device.
    pub fid: String,
    /// The device's session.
    pub session_id: String,
    /// The current flags.
    pub enforcement: Enforcement,
    /// The send tracks of the last accepted offer.
    pub tracks: Vec<TrackKind>,
}

/// Every signalling call the fake SFU received, in order.
#[derive(Clone, Debug, PartialEq)]
pub enum FakeCall {
    /// `offer(connection_id, sdp, seq)`.
    Offer(String, String, u64),
    /// `answer(connection_id, sdp, seq)`.
    Answer(String, String, u64),
    /// `answered(connection_id, seq)`: the `rtc.answer` was sent.
    Answered(String, u64),
    /// `candidate(connection_id, candidate, sdp_mid)`.
    Candidate(String, Option<String>, Option<String>),
    /// `subscribe(connection_id, data)`.
    Subscribe(String, Value),
}

/// The fake SFU.
#[derive(Debug, Default)]
pub struct FakeSfu {
    participants: Mutex<BTreeMap<String, FakeParticipant>>,
    calls: Mutex<Vec<FakeCall>>,
    /// The receive-track maps `resync` reports, by receiving connection.
    maps: Mutex<BTreeMap<String, Vec<TrackMapping>>>,
    /// Connections with a host offer the SFU made but has not emitted yet.
    offering: Mutex<Vec<String>>,
    /// While set, `add` completes only when this is notified (the participant appears then).
    add_gate: Mutex<Option<std::sync::Arc<tokio::sync::Notify>>>,
    /// While set, `remove` drops the participant at once but completes only when this is
    /// notified.
    remove_gate: Mutex<Option<std::sync::Arc<tokio::sync::Notify>>>,
    /// While set, `answer` refuses every answer.
    refuse_answers: Mutex<bool>,
    sink: OnceLock<SfuSink>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl FakeSfu {
    /// The participant of a connection, if the SFU has it.
    #[must_use]
    pub fn participant(&self, connection_id: &str) -> Option<FakeParticipant> {
        lock(&self.participants).get(connection_id).cloned()
    }

    /// The connections the SFU has.
    #[must_use]
    pub fn connections(&self) -> Vec<String> {
        lock(&self.participants).keys().cloned().collect()
    }

    /// The signalling calls so far.
    #[must_use]
    pub fn calls(&self) -> Vec<FakeCall> {
        lock(&self.calls).clone()
    }

    /// Whether audio `from` sends would reach `to` (§2.2): both in one room, `from` may be
    /// heard and `to` may hear.
    #[must_use]
    pub fn forwards_audio(&self, from: &str, to: &str) -> bool {
        let participants = lock(&self.participants);
        match (participants.get(from), participants.get(to)) {
            (Some(f), Some(t)) => {
                from != to
                    && f.room == t.room
                    && f.enforcement.send_audio
                    && t.enforcement.receive_audio
            }
            _ => false,
        }
    }

    /// Sets the receive-track map that `resync` reports for a connection.
    pub fn set_tracks(&self, connection_id: &str, tracks: Vec<TrackMapping>) {
        lock(&self.maps).insert(connection_id.to_owned(), tracks);
    }

    /// The SFU has made a host offer to `connection_id` whose event is still on its way to the
    /// voice module: client offers meet it until [`FakeSfu::emit`] sends an offer.
    pub fn offer_in_flight(&self, connection_id: &str) {
        lock(&self.offering).push(connection_id.to_owned());
    }

    /// From now on `answer` refuses every answer (`SfuError::Invalid`).
    pub fn refuse_answers(&self) {
        *lock(&self.refuse_answers) = true;
    }

    /// Makes the next `add` wait until the returned handle is notified (`notify_one`), as when
    /// the engine is busy: the participant is added only then.
    pub fn gate_add(&self) -> std::sync::Arc<tokio::sync::Notify> {
        let gate = std::sync::Arc::new(tokio::sync::Notify::new());
        *lock(&self.add_gate) = Some(gate.clone());
        gate
    }

    /// Makes the next `remove` drop the participant at once but return only when the returned
    /// handle is notified (`notify_one`): the voice module's `end` waits there, after the
    /// connection is gone from the room and before the device hears `voice.disconnect`.
    pub fn gate_remove(&self) -> std::sync::Arc<tokio::sync::Notify> {
        let gate = std::sync::Arc::new(tokio::sync::Notify::new());
        *lock(&self.remove_gate) = Some(gate.clone());
        gate
    }

    /// Emits an event as a real SFU would, and waits until it was dispatched.
    pub async fn emit(&self, event: SfuEvent) {
        if let SfuEvent::Offer { connection_id, .. } = &event {
            lock(&self.offering).retain(|c| c != connection_id);
        }
        if let Some(sink) = self.sink.get() {
            sink.emit(event).await;
        }
    }

    /// Reports ICE and DTLS done for a connection.
    pub async fn connect(&self, connection_id: &str) {
        self.emit(SfuEvent::Connected {
            connection_id: connection_id.to_owned(),
        })
        .await;
    }
}

impl Sfu for FakeSfu {
    fn attach(&self, sink: SfuSink) {
        let _ = self.sink.set(sink);
    }

    fn add(&self, participant: SfuParticipant) -> BoxFuture<'_, Result<(), SfuError>> {
        let gate = lock(&self.add_gate).take();
        Box::pin(async move {
            if let Some(gate) = gate {
                gate.notified().await;
            }
            lock(&self.participants).insert(
                participant.connection_id.clone(),
                FakeParticipant {
                    room: participant.room,
                    fid: participant.fid,
                    session_id: participant.session_id,
                    enforcement: participant.enforcement,
                    tracks: Vec::new(),
                },
            );
            Ok(())
        })
    }

    fn enforce(&self, connection_id: &str, enforcement: Enforcement) -> BoxFuture<'_, ()> {
        if let Some(p) = lock(&self.participants).get_mut(connection_id) {
            p.enforcement = enforcement;
        }
        Box::pin(async {})
    }

    fn remove(&self, connection_id: &str) -> BoxFuture<'_, ()> {
        lock(&self.participants).remove(connection_id);
        let gate = lock(&self.remove_gate).take();
        Box::pin(async move {
            if let Some(gate) = gate {
                gate.notified().await;
            }
        })
    }

    fn offer(
        &self,
        connection_id: &str,
        sdp: &str,
        seq: u64,
        tracks: &[TrackKind],
    ) -> BoxFuture<'_, Result<String, SfuError>> {
        lock(&self.calls).push(FakeCall::Offer(
            connection_id.to_owned(),
            sdp.to_owned(),
            seq,
        ));
        let in_flight = lock(&self.offering).iter().any(|c| c == connection_id);
        let result = match lock(&self.participants).get_mut(connection_id) {
            None => Err(SfuError::UnknownConnection),
            Some(_) if in_flight => Err(SfuError::HostOfferOutstanding),
            Some(p) if !p.enforcement.video && tracks.iter().any(|t| t.is_video()) => Err(
                SfuError::Invalid("video tracks need the VIDEO permission".to_owned()),
            ),
            Some(p) => {
                p.tracks = tracks.to_vec();
                Ok(format!("v=0\r\ns=fake-answer {seq}\r\n"))
            }
        };
        Box::pin(async move { result })
    }

    fn answer(
        &self,
        connection_id: &str,
        sdp: &str,
        seq: u64,
    ) -> BoxFuture<'_, Result<(), SfuError>> {
        lock(&self.calls).push(FakeCall::Answer(
            connection_id.to_owned(),
            sdp.to_owned(),
            seq,
        ));
        let result = if *lock(&self.refuse_answers) {
            Err(SfuError::Invalid("refused".to_owned()))
        } else {
            Ok(())
        };
        Box::pin(async move { result })
    }

    fn answered(&self, connection_id: &str, seq: u64) -> BoxFuture<'_, ()> {
        lock(&self.calls).push(FakeCall::Answered(connection_id.to_owned(), seq));
        Box::pin(async {})
    }

    fn candidate(
        &self,
        connection_id: &str,
        candidate: Option<&str>,
        sdp_mid: Option<&str>,
    ) -> BoxFuture<'_, Result<(), SfuError>> {
        lock(&self.calls).push(FakeCall::Candidate(
            connection_id.to_owned(),
            candidate.map(str::to_owned),
            sdp_mid.map(str::to_owned),
        ));
        Box::pin(async { Ok(()) })
    }

    fn subscribe(&self, connection_id: &str, data: &Value) -> BoxFuture<'_, Result<(), SfuError>> {
        lock(&self.calls).push(FakeCall::Subscribe(connection_id.to_owned(), data.clone()));
        Box::pin(async { Ok(()) })
    }

    fn resync(&self, connection_id: &str) -> BoxFuture<'_, ()> {
        let connection_id = connection_id.to_owned();
        Box::pin(async move {
            let Some(room) = lock(&self.participants)
                .get(&connection_id)
                .map(|p| p.room.clone())
            else {
                return;
            };
            let tracks = lock(&self.maps)
                .get(&connection_id)
                .cloned()
                .unwrap_or_default();
            self.emit(SfuEvent::Tracks {
                connection_id,
                tracks,
            })
            .await;
            self.emit(SfuEvent::Speaking {
                room,
                speaking: Vec::new(),
                active: None,
            })
            .await;
        })
    }
}
