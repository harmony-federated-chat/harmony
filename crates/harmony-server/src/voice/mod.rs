// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The harmony-voice extension (harmony-spec `harmony-voice.md`): voice channels, voice state,
//! moderation and the signalling plumbing to the media server. Mounted at
//! `/.p2/harmony-voice/v0/`, gateway service channel `harmony-voice`.
//!
//! Built on harmony-chat: channels, members, permissions, MLS groups and the audit log are the
//! chat extension's. Voice state lives in memory (a connection is bound to a gateway
//! connection and ends with it); only server mute and deafen are stored (§2.2).
//!
//! Seams to the rest of the server:
//! - [`Sfu`] is the media server: [`MediaSfu`] (str0m), [`NoSfu`] when media is off,
//!   [`testing::FakeSfu`] in tests.
//! - [`VoiceEvents`] delivers dispatches; the default publishes through the gateway hub.
//! - [`VoiceHandle`] is for the gateway glue: subscriptions, connection ends, commands.
//!
//! DM and group-DM calls (§3) are `state/calls.rs`: ringing, call records, call pushes.

#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::doc_markdown,
    clippy::option_option,
    clippy::too_many_lines,
    clippy::struct_excessive_bools,
    clippy::single_match_else
)]

mod events;
#[cfg(feature = "test-hooks")]
pub mod gates;
mod handle;
pub mod media;
mod routes;
mod sdp;
mod sfu;
mod state;
pub mod testing;
pub mod turn;

use std::{sync::Arc, time::Duration};

pub use events::{
    GatewayVoiceEvents, RecordingVoiceEvents, VoiceEventRecord, VoiceEvents, envelope,
};
pub use handle::VoiceHandle;
pub use media::{MediaConfig, MediaSfu, PublicAddress, Refresh, Resolve};
pub use sdp::{MAX_SDP, send_tracks};
pub use sfu::{
    Enforcement, NoSfu, Sfu, SfuError, SfuEvent, SfuParticipant, SfuSink, TrackKind, TrackMapping,
};
pub use turn::TurnConfig;

use crate::{
    AppState,
    capabilities::{Endpoint, Extension},
    chat::ChatHandle,
};

/// Gateway service name and namespace of the extension (§1.2, §8.1).
pub const SERVICE: &str = "harmony-voice";
/// Base path of the extension (§7).
pub const BASE_PATH: &str = "/.p2/harmony-voice/v0";
/// The extension's version (§1.2).
pub const VERSION: &str = "0.1.0";

/// Every route: method and path relative to [`BASE_PATH`]. Listed in the capabilities response.
pub const ROUTES: &[(&str, &str)] = &[
    ("GET", "/ice-servers"),
    ("GET", "/channels/{cid}/voice"),
    ("POST", "/channels/{cid}/voice"),
    ("DELETE", "/channels/{cid}/voice"),
    ("PATCH", "/channels/{cid}/voice/me"),
    ("PATCH", "/channels/{cid}/voice/{fid}"),
    ("PATCH", "/communities/{id}/members/{fid}/voice"),
    ("GET", "/channels/{cid}/call"),
    ("POST", "/channels/{cid}/call/ring"),
    ("POST", "/channels/{cid}/call/decline"),
    ("GET", "/channels/{cid}/calls"),
];

/// Limits and timings (§10). The defaults are the spec's; tests shorten the timings.
#[derive(Clone, Debug)]
pub struct VoiceSettings {
    /// Participants per voice channel. At most 25 (§10).
    pub room_limit: usize,
    /// ICE and DTLS must complete within this after a join, and a connection without media is
    /// ended after it (§2.3, §4.7). Default 30 s.
    pub connect_timeout: Duration,
    /// A connection whose gateway connection closed and was not resumed within this ends with
    /// reason `timeout` (§4.7). Default 30 s.
    pub gateway_grace: Duration,
    /// How often connections are checked against permissions and deleted channels. Loss of
    /// `VIEW_CHANNEL` or `CONNECT` must end a connection within 5 s (§2.1). Default 2 s.
    pub recheck_period: Duration,
    /// How long a moved participant may join the target without `CONNECT` (§2.5). Default 10 s.
    pub move_grace: Duration,
    /// Signalling commands per connection per window (§4.2 rule 7): 50 per 10 s.
    pub signal_limit: (usize, Duration),
    /// `GET /ice-servers` requests per session per window (§5.3): 10 per minute.
    pub ice_limit: (usize, Duration),
    /// The TURN server whose credentials are issued; none: the list is empty (§5.3).
    pub turn: Option<TurnConfig>,
    /// How long a DM participant is rung before the ring times out (§3.3). Default 60 s.
    pub ring_timeout: Duration,
    /// A participant is rung at most once per this interval per call (§3.2). Default 10 s.
    pub ring_interval: Duration,
    /// A participant who declined is rung again at most once per this interval (§3.2).
    /// Default 60 s.
    pub decline_ring_interval: Duration,
    /// A call with one participant and nobody ringing ends after this (§3.4). Default 5 min.
    pub lone_timeout: Duration,
    /// How long ended calls are kept as records (§3.4). Default 90 days.
    pub call_retention: Duration,
}

impl Default for VoiceSettings {
    fn default() -> Self {
        Self {
            room_limit: 25,
            connect_timeout: Duration::from_secs(30),
            gateway_grace: Duration::from_secs(30),
            recheck_period: Duration::from_secs(2),
            move_grace: Duration::from_secs(10),
            signal_limit: (50, Duration::from_secs(10)),
            ice_limit: (10, Duration::from_secs(60)),
            turn: None,
            ring_timeout: Duration::from_secs(60),
            ring_interval: Duration::from_secs(10),
            decline_ring_interval: Duration::from_secs(60),
            lone_timeout: Duration::from_secs(300),
            call_retention: Duration::from_hours(90 * 24),
        }
    }
}

/// What the extension is built with.
#[derive(Clone)]
pub struct VoiceServices {
    events: Arc<dyn VoiceEvents>,
    sfu: Arc<dyn Sfu>,
    settings: VoiceSettings,
}

impl std::fmt::Debug for VoiceServices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VoiceServices")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl VoiceServices {
    /// Gateway events, no media server ([`NoSfu`]) and the spec's limits.
    #[must_use]
    pub fn new(state: &AppState) -> Self {
        Self {
            events: Arc::new(GatewayVoiceEvents(state.gateway.hub().clone())),
            sfu: Arc::new(NoSfu),
            settings: VoiceSettings {
                turn: state.config.voice_turn.clone(),
                ..VoiceSettings::default()
            },
        }
    }

    /// Delivers dispatches through `events`.
    #[must_use]
    pub fn with_events(mut self, events: Arc<dyn VoiceEvents>) -> Self {
        self.events = events;
        self
    }

    /// Uses `sfu` as the media server.
    #[must_use]
    pub fn with_sfu(mut self, sfu: Arc<dyn Sfu>) -> Self {
        self.sfu = sfu;
        self
    }

    /// Other limits and timings. `room_limit` is capped at 25.
    #[must_use]
    pub fn with_settings(mut self, mut settings: VoiceSettings) -> Self {
        settings.room_limit = settings.room_limit.min(25);
        self.settings = settings;
        self
    }
}

/// The extension and the handle the gateway glue needs. Must run inside a Tokio runtime for
/// the timers; outside one, the routes still work but connections never time out.
#[must_use]
pub fn extension_with_handle(
    chat: &ChatHandle,
    services: VoiceServices,
) -> (Extension, VoiceHandle) {
    let voice = state::Voice::new(chat.state().clone(), services);
    let mut extension = Extension::versioned(
        SERVICE,
        VERSION,
        BASE_PATH,
        routes::routes().with_state(voice.clone()),
    )
    .depends_on(crate::chat::SERVICE, crate::chat::VERSION);
    for (method, path) in ROUTES {
        let method = axum::http::Method::from_bytes(method.as_bytes()).expect("a valid method");
        extension = extension.endpoint(Endpoint::new(&method, format!("{BASE_PATH}{path}")));
    }
    (extension, VoiceHandle::new(voice))
}
