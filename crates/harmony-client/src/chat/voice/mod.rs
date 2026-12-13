// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The voice client (harmony-spec `harmony-voice.md`): voice state, joining and leaving rooms,
//! and the signalling that negotiates a PeerConnection with the host's SFU. The media engine
//! sits behind [`PeerMedia`].

mod cache;
mod event;
mod media;
mod model;
mod negotiate;
mod sdp;
mod session;

pub use event::VoiceEvent;
pub use media::{LocalOffer, LocalTrack, MediaState, PeerMedia};
pub use model::{
    Call, CallPage, IceServer, IceServers, JoinInfo, JoinOptions, LayerChoice, ModerationPatch,
    Speaking, TrackInfo, VoiceState,
};
pub use sdp::rewrite_msid;

pub(crate) use cache::VoiceCache;
pub(crate) use media::SessionIo;
pub(crate) use session::VoiceSession;
