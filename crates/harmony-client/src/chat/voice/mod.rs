// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The voice client (harmony-spec `harmony-voice.md`): voice state, joining and leaving rooms,
//! and the signalling that negotiates a `PeerConnection` with the host's SFU. The media engine
//! sits behind [`PeerMedia`].

mod cache;
mod client;
mod event;
mod host;
mod media;
mod model;
mod negotiate;
mod sdp;
mod session;

pub use event::VoiceEvent;
pub use harmony_sframe::{KeyUpdate, MediaMember};
pub use host::{MediaFactory, MediaMaker};
pub use media::{LocalOffer, LocalTrack, MediaState, PeerMedia};
pub use model::{
    Call, CallPage, IceServer, IceServers, JoinInfo, JoinOptions, LayerChoice, ModerationPatch,
    Speaking, TrackInfo, VoiceCallState, VoiceState,
};
pub use sdp::rewrite_msid;

pub(crate) use host::{LEAVE_WAIT, VoiceHost};

/// Base path of the extension (spec §1.2).
pub const BASE_PATH: &str = "/.p2/harmony-voice/v0";

pub(crate) fn voice_namespace() -> harmony_core::namespace::Namespace {
    super::VOICE_SERVICE
        .parse()
        .expect("the service name is a valid namespace")
}

pub(crate) use session::VoiceSession;
