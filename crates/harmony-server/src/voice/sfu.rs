// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The seam between the voice state (rooms, permissions, signalling routes) and the media
//! server (harmony-voice §4). The voice module decides *who* is in which room and *what* each
//! participant may send and receive; an [`Sfu`] moves the media and runs the WebRTC side.
//!
//! The contract, both ways:
//!
//! - The voice module calls [`Sfu::add`] after a join (after `voice_state.update` went out) and
//!   [`Sfu::remove`] when the connection ends (before `voice_state.remove` goes out), so an SFU
//!   that emits [`SfuEvent::Tracks`] from inside these calls keeps the order of §8.4.
//! - [`Enforcement`] carries the flags the SFU MUST enforce (§2.2, §2.5): it is set on `add` and
//!   updated with [`Sfu::enforce`] whenever mute, deafen or a permission changes.
//! - Client signalling (`rtc.offer`, `rtc.answer`, `rtc.candidate`, `rtc.subscribe`) reaches the
//!   SFU only after the voice module checked that the connection is the device's current one,
//!   the rate and size limits, glare (§4.2 rule 4) and the declared send tracks (§4.2 rule 5:
//!   counts and `VIDEO`). Codec and simulcast checks (§4.4, §4.5) are the SFU's: it refuses with
//!   [`SfuError::Invalid`], which becomes Command Error `VALIDATION_FAILED`.
//! - The SFU reports back through the [`SfuSink`] it gets in [`Sfu::attach`]: the host's own
//!   offers and candidates, the receive-track map, ICE/DTLS state and speaking. The voice module
//!   turns them into gateway dispatches and runs the 30-second timeouts (§2.3, §4.7).
//!
//! Locks: the voice module never holds a lock while it calls the SFU, so the SFU may emit
//! events from inside any call.

use std::sync::{Arc, OnceLock, Weak};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::gateway::BoxFuture;

/// What the SFU must enforce for one participant (§2.2, §2.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Enforcement {
    /// Forward this participant's `audio` (the microphone) to others. False while it has
    /// `self_mute`, `server_mute` or `suppress` (no `SPEAK`).
    pub send_audio: bool,
    /// Forward this participant's `screen_audio` to others. False while it has `server_mute`
    /// or `suppress`; `self_mute` silences only the microphone.
    pub send_screen_audio: bool,
    /// Forward others' audio to this participant. False while it has `server_deaf`.
    pub receive_audio: bool,
    /// The participant may send `camera` and `screen` (`VIDEO`, §2.5). Without it the SFU
    /// refuses such tracks in an offer and drops their packets.
    pub video: bool,
}

/// One participant handed to the SFU on join.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SfuParticipant {
    /// The room: the voice channel (or the DM channel of a call).
    pub room: String,
    /// The connection (§1.3); every later call names it.
    pub connection_id: String,
    /// The device.
    pub fid: String,
    /// The device's session.
    pub session_id: String,
    /// What to enforce from the start.
    pub enforcement: Enforcement,
}

/// A send track kind (§4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrackKind {
    /// The microphone (Opus).
    Audio,
    /// The camera (VP8, simulcast).
    Camera,
    /// The screen share (VP8).
    Screen,
    /// The screen share's audio (Opus).
    ScreenAudio,
}

impl TrackKind {
    /// The `a=msid` track id of the kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Audio => "audio",
            Self::Camera => "camera",
            Self::Screen => "screen",
            Self::ScreenAudio => "screen_audio",
        }
    }

    /// Parses an `a=msid` track id.
    #[must_use]
    pub fn parse(id: &str) -> Option<Self> {
        Some(match id {
            "audio" => Self::Audio,
            "camera" => Self::Camera,
            "screen" => Self::Screen,
            "screen_audio" => Self::ScreenAudio,
            _ => return None,
        })
    }

    /// Whether the track is video (needs `VIDEO`).
    #[must_use]
    pub const fn is_video(self) -> bool {
        matches!(self, Self::Camera | Self::Screen)
    }
}

/// One receive track in the map of [`SfuEvent::Tracks`]: which transceiver carries which
/// sender's track. The voice module adds the sender's `fid` and `session_id` for `rtc.tracks`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackMapping {
    /// The receiver's SDP `a=mid`.
    pub mid: String,
    /// The sender's connection.
    pub source: String,
    /// The sender's track.
    pub track: TrackKind,
}

/// What the SFU tells the voice module.
#[derive(Clone, Debug, PartialEq)]
pub enum SfuEvent {
    /// ICE and DTLS completed (again) for the connection. Stops the 30-second setup and
    /// media-loss timers (§2.3, §4.7).
    Connected {
        /// The connection.
        connection_id: String,
    },
    /// The connection lost ICE or media. The voice module ends it with reason `timeout`
    /// unless [`SfuEvent::Connected`] follows within 30 seconds (§4.7).
    Disconnected {
        /// The connection.
        connection_id: String,
    },
    /// The host's own offer to the participant (§4.2 rule 2). Sent as `rtc.offer`; the voice
    /// module ignores client offers until the client answers this `seq` (glare, rule 4).
    Offer {
        /// The receiving connection.
        connection_id: String,
        /// The SDP.
        sdp: String,
        /// The host's offer counter.
        seq: u64,
    },
    /// A host ICE candidate (`rtc.candidate`; `None` ends the candidates).
    Candidate {
        /// The receiving connection.
        connection_id: String,
        /// The candidate line.
        candidate: Option<String>,
        /// Its media id.
        sdp_mid: Option<String>,
    },
    /// The full receive-track map of a participant (`rtc.tracks`, §4.3). Sent before the
    /// offer that adds tracks, and before the source's `voice_state.remove` when they go.
    Tracks {
        /// The receiving connection.
        connection_id: String,
        /// Every receive track currently mapped.
        tracks: Vec<TrackMapping>,
    },
    /// Optional layer information for a receiver (`rtc.layers`, §4.5), passed through.
    Layers {
        /// The receiving connection.
        connection_id: String,
        /// The `data` of the dispatch, without `connection_id`.
        data: Value,
    },
    /// The connection's media failed for good (its peer died, V1r4), or its negotiation cannot
    /// converge (an offer unanswered after its last resend, an answer the media stack refused;
    /// §4.2 rule 4): the voice module ends it with reason `media_failed` at once, so the client
    /// joins again instead of waiting for the setup or loss timer.
    Failed {
        /// The connection.
        connection_id: String,
    },
    /// The speaking set of a room changed (§2.6). The SFU limits these to 5 per second per
    /// room; the voice module sends `voice.speaking` to the room's participants only (VQ8).
    Speaking {
        /// The room.
        room: String,
        /// Speaking connections.
        speaking: Vec<String>,
        /// The active speaker (§4.6).
        active: Option<String>,
    },
}

/// Why the SFU refused a call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SfuError {
    /// The client's SDP cannot be accepted (§4.2 rule 5): Command Error `VALIDATION_FAILED`
    /// with `details.reason`.
    Invalid(String),
    /// The SFU does not know the connection: Command Error `NOT_FOUND`.
    UnknownConnection,
    /// The SFU cannot serve the request now: Command Error `UNAVAILABLE`.
    Unavailable(String),
    /// A client offer met the host's own outstanding offer, which the voice module has not
    /// relayed yet (§4.2 rule 4): the offer is ignored like one that comes after the relay.
    HostOfferOutstanding,
}

/// Where an [`Sfu`] sends its events. Cheap to clone; emitting after the voice module is gone
/// does nothing.
#[derive(Clone, Default)]
pub struct SfuSink {
    target: Arc<OnceLock<Weak<dyn SfuEventHandler>>>,
}

impl std::fmt::Debug for SfuSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SfuSink").finish_non_exhaustive()
    }
}

/// The receiving end of an [`SfuSink`] (the voice module).
pub(crate) trait SfuEventHandler: Send + Sync + 'static {
    fn handle(&self, event: SfuEvent) -> BoxFuture<'_, ()>;
}

impl SfuSink {
    pub(crate) fn connect(&self, handler: Weak<dyn SfuEventHandler>) {
        let _ = self.target.set(handler);
    }

    /// Hands an event to the voice module and waits until it has been dispatched, so events
    /// emitted in sequence reach clients in that order.
    pub async fn emit(&self, event: SfuEvent) {
        let handler = self.target.get().and_then(Weak::upgrade);
        if let Some(handler) = handler {
            handler.handle(event).await;
        }
    }
}

/// The media server of the voice module. V1c implements it with str0m; tests use
/// [`crate::voice::testing::FakeSfu`].
pub trait Sfu: Send + Sync + 'static {
    /// Called once when the voice module starts: where to send events.
    fn attach(&self, sink: SfuSink);

    /// A participant joined `room`. It sends the first offer next (§4.2 rule 1).
    fn add(&self, participant: SfuParticipant) -> BoxFuture<'_, Result<(), SfuError>>;

    /// The participant's enforcement flags changed.
    fn enforce(&self, connection_id: &str, enforcement: Enforcement) -> BoxFuture<'_, ()>;

    /// The connection ended: stop forwarding its media and drop its tracks from every other
    /// participant's map (emitting their [`SfuEvent::Tracks`] before returning).
    fn remove(&self, connection_id: &str) -> BoxFuture<'_, ()>;

    /// A client offer (§4.2) whose send tracks the voice module already checked; `tracks` are
    /// the declared ones. Returns the answer SDP.
    fn offer(
        &self,
        connection_id: &str,
        sdp: &str,
        seq: u64,
        tracks: &[TrackKind],
    ) -> BoxFuture<'_, Result<String, SfuError>>;

    /// The client's answer to the host offer `seq`.
    fn answer(
        &self,
        connection_id: &str,
        sdp: &str,
        seq: u64,
    ) -> BoxFuture<'_, Result<(), SfuError>>;

    /// The voice module sent the `rtc.answer` for the client offer `seq`. A host offer to the
    /// same connection is held back until then, so the client has the answer first (§4.2 rule 4).
    fn answered(&self, connection_id: &str, seq: u64) -> BoxFuture<'_, ()> {
        let _ = (connection_id, seq);
        Box::pin(async {})
    }

    /// A client ICE candidate (`None`: end of candidates).
    fn candidate(
        &self,
        connection_id: &str,
        candidate: Option<&str>,
        sdp_mid: Option<&str>,
    ) -> BoxFuture<'_, Result<(), SfuError>>;

    /// Layer selection (`rtc.subscribe`, §4.5): the command's `data`.
    fn subscribe(&self, connection_id: &str, data: &Value) -> BoxFuture<'_, Result<(), SfuError>>;

    /// The connection's device resumed its gateway session (§8.4): emit a fresh
    /// [`SfuEvent::Tracks`] with the connection's complete receive-track map and a
    /// [`SfuEvent::Speaking`] with its room's current speaking set, before returning. The voice
    /// module sends `voice.speaking` to the whole room, as for any speaking change. An
    /// outstanding host offer is emitted again, with the same `seq` and SDP: the first may have
    /// been dropped with the old gateway connection (V1r4). Emit nothing for an unknown
    /// connection.
    fn resync(&self, connection_id: &str) -> BoxFuture<'_, ()>;

    /// The connection's device lost its gateway connection (§4.7): until [`Sfu::resync`],
    /// resends of an outstanding host offer reach nobody and do not count toward giving it up
    /// (§4.2 rule 4). Synchronous, so it is ordered before the `resync` of a later resume.
    fn detached(&self, connection_id: &str) {
        let _ = connection_id;
    }
}

/// The SFU of a server without media support yet: rooms and voice state work, signalling is
/// refused with `UNAVAILABLE`.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoSfu;

impl Sfu for NoSfu {
    fn attach(&self, _sink: SfuSink) {}

    fn add(&self, _participant: SfuParticipant) -> BoxFuture<'_, Result<(), SfuError>> {
        Box::pin(async { Ok(()) })
    }

    fn enforce(&self, _connection_id: &str, _enforcement: Enforcement) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    fn remove(&self, _connection_id: &str) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    fn offer(
        &self,
        _connection_id: &str,
        _sdp: &str,
        _seq: u64,
        _tracks: &[TrackKind],
    ) -> BoxFuture<'_, Result<String, SfuError>> {
        Box::pin(async {
            Err(SfuError::Unavailable(
                "this server has no media server".into(),
            ))
        })
    }

    fn answer(
        &self,
        _connection_id: &str,
        _sdp: &str,
        _seq: u64,
    ) -> BoxFuture<'_, Result<(), SfuError>> {
        Box::pin(async {
            Err(SfuError::Unavailable(
                "this server has no media server".into(),
            ))
        })
    }

    fn candidate(
        &self,
        _connection_id: &str,
        _candidate: Option<&str>,
        _sdp_mid: Option<&str>,
    ) -> BoxFuture<'_, Result<(), SfuError>> {
        Box::pin(async {
            Err(SfuError::Unavailable(
                "this server has no media server".into(),
            ))
        })
    }

    fn subscribe(
        &self,
        _connection_id: &str,
        _data: &Value,
    ) -> BoxFuture<'_, Result<(), SfuError>> {
        Box::pin(async {
            Err(SfuError::Unavailable(
                "this server has no media server".into(),
            ))
        })
    }

    fn resync(&self, _connection_id: &str) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}
