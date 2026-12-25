// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The media side of a voice connection, behind a small trait. Core drives the protocol (state,
//! signalling, perfect negotiation, resume, ICE restart); the media engine does what only it
//! can: make and apply SDP, hold the `PeerConnection`, capture and render.
//!
//! The web client implements [`PeerMedia`] with the browser's `RTCPeerConnection` (in
//! `harmony-wasm`, from a JavaScript object); the desktop client plugs in a str0m client.
//!
//! What the engine must do, so the host accepts its offers (harmony-voice §4.2 to §4.5):
//! - one `PeerConnection`, `max-bundle`, `rtcp-mux`; Opus for audio and VP8 for video (set the
//!   codec preferences; an H.264-only offer is refused);
//! - send tracks are declared with transceivers: `audio`, `camera` (simulcast rids `q`, `h`,
//!   `f`, or `q`, `h` for at most 640x360), `screen` (one encoding, or `h`, `f`) and
//!   `screen_audio`. Report which mid carries which track in [`LocalOffer::tracks`]; core
//!   rewrites the `a=msid` lines to `<connection_id> <track>` itself;
//! - tell core with `negotiation_needed` when the set of send tracks changes, with
//!   `ice_state_changed` when ICE disconnects or fails, and send local candidates with
//!   `local_candidate`.

use crate::gateway::transport::{BoxFuture, MaybeSend, MaybeSync};

use harmony_sframe::KeyUpdate;

use super::model::IceServer;
use crate::chat::ChatResult;

/// One send track of a local offer: the mid of its transceiver and what it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalTrack {
    /// The transceiver's mid.
    pub mid: String,
    /// `audio`, `camera`, `screen` or `screen_audio`.
    pub track: String,
}

/// The offer the engine made and set as its local description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalOffer {
    /// The SDP, as the engine made it (core rewrites the msid lines before it sends it).
    pub sdp: String,
    /// Which mid sends which track.
    pub tracks: Vec<LocalTrack>,
}

/// The state of the `PeerConnection` as far as core cares (the `connectionState` of browsers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaState {
    /// Created, nothing negotiated yet.
    New,
    /// ICE or DTLS in progress.
    Connecting,
    /// Media flows.
    Connected,
    /// ICE lost the path; it may come back.
    Disconnected,
    /// ICE failed.
    Failed,
    /// Closed.
    Closed,
}

impl MediaState {
    /// The state named like the browser's `RTCPeerConnectionState`.
    #[must_use]
    pub fn parse(name: &str) -> Self {
        match name {
            "connecting" => Self::Connecting,
            "connected" => Self::Connected,
            "disconnected" => Self::Disconnected,
            "failed" => Self::Failed,
            "closed" => Self::Closed,
            _ => Self::New,
        }
    }
}

/// A `PeerConnection` with the room's host, driven by core. Every method may be called from
/// any task; core never calls two of the SDP methods at once.
pub trait PeerMedia: MaybeSend + MaybeSync + 'static {
    /// Makes an offer and sets it as the local description (`setLocalDescription()`), with new
    /// ICE credentials when `ice_restart`.
    fn create_offer(&self, ice_restart: bool) -> BoxFuture<'_, ChatResult<LocalOffer>>;

    /// Applies the host's offer and returns the answer, which it has set as the local
    /// description. Core has rolled back its own pending offer before calling this.
    fn accept_offer(&self, sdp: String) -> BoxFuture<'_, ChatResult<String>>;

    /// Applies the host's answer to the offer made last.
    fn accept_answer(&self, sdp: String) -> BoxFuture<'_, ChatResult<()>>;

    /// Rolls the local description back to the last stable state.
    fn rollback(&self) -> BoxFuture<'_, ChatResult<()>>;

    /// Adds a remote ICE candidate (`None`: end of candidates).
    fn add_candidate(
        &self,
        candidate: Option<String>,
        sdp_mid: Option<String>,
    ) -> BoxFuture<'_, ChatResult<()>>;

    /// The connection's state now.
    fn state(&self) -> MediaState;

    /// New STUN/TURN credentials (§5.3): use them for the next ICE restart.
    fn set_ice_servers(&self, servers: Vec<IceServer>);

    /// The room's SFrame keys of the media group's current epoch (§6.2, §6.4): sent once the
    /// device is in the group after joining, and after every epoch change while connected. Give
    /// them to the engine's [`harmony_sframe::MediaCrypto`] (the web client: post them to the
    /// transform worker). Until the first update the engine sends no media and shows the room
    /// as connecting (C-8).
    fn set_media_keys(&self, keys: KeyUpdate);

    /// Stops sending at once (microphone, camera, screen) and leaves the `PeerConnection` open:
    /// of a call that is being left, which is closed once the host has heard of it.
    fn stop_sending(&self);

    /// Closes the `PeerConnection` and stops the media.
    fn close(&self);
}

/// Where a session sends its signalling and reports what happened; implemented over the host's
/// gateway connection.
pub(crate) trait SessionIo: MaybeSend + MaybeSync + 'static {
    /// Sends the command `name` (`rtc.offer`, ...) on the `harmony-voice` service channel.
    fn send(&self, name: &str, data: serde_json::Value);
    /// Tells the application.
    fn emit(&self, event: super::VoiceEvent);
}
