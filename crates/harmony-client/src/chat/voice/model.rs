// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The objects of harmony-voice as the client sees them (§2.2, §4.3, §5.3).

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A call of a DM (§3.1). Kept as the host sent it until DM calls get their own API (V1h).
/// A call from `voice.ready` also has `muted`: whether its ring is silent for this actor (§8.2).
pub type Call = Value;

/// One participant's stay in a room (§2.2).
#[allow(clippy::struct_excessive_bools)] // the wire object has these flags
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct VoiceState {
    /// The voice channel, or the DM.
    pub channel_id: String,
    /// The community of the channel (`null` for a DM).
    pub community_id: Option<String>,
    /// The host-generated ID of this stay; a rejoin makes a new one.
    pub connection_id: String,
    /// The participant.
    pub fid: String,
    /// The participant's device.
    pub session_id: String,
    /// The participant muted themselves.
    pub self_mute: bool,
    /// The participant deafened themselves.
    pub self_deaf: bool,
    /// A moderator muted the participant.
    pub server_mute: bool,
    /// A moderator deafened the participant.
    pub server_deaf: bool,
    /// The participant may not speak here (stage-like suppression).
    pub suppress: bool,
    /// A camera track is being sent.
    pub camera: bool,
    /// A screen share is being sent.
    pub screen: bool,
    /// The screen share has audio.
    pub screen_audio: bool,
    /// When the participant joined (unix ms).
    pub joined_at: u64,
    /// The host's verification of the participant (`currentVerified`, ...).
    pub verification: String,
}

/// A STUN or TURN server for the `PeerConnection` (§5.3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct IceServer {
    /// `stun:`/`turn:`/`turns:` URLs.
    pub urls: Vec<String>,
    /// TURN user name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// TURN credential.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
}

/// What the host answers to a join (§2.3).
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct JoinInfo {
    /// The new `VoiceState` of this device.
    pub state: VoiceState,
    /// Everyone in the room, including this device.
    pub participants: Vec<VoiceState>,
    /// STUN and TURN servers for the `PeerConnection`.
    pub ice_servers: Vec<IceServer>,
    /// When the ICE credentials expire (unix ms; 0 when the host sent none).
    pub expires_at: u64,
    /// The call of a DM, when the room is one (V1h).
    pub call: Option<Call>,
}

/// What `GET /ice-servers` answers (§5.3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct IceServers {
    /// The servers.
    pub ice_servers: Vec<IceServer>,
    /// When the credentials expire (unix ms; 0 when the host sent none).
    pub expires_at: u64,
}

/// One receive track and whose it is (`rtc.tracks`, §4.3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct TrackInfo {
    /// The mid of the receive transceiver.
    pub mid: String,
    /// The sender's `connection_id`.
    pub source: String,
    /// The sender's FID.
    pub fid: String,
    /// The sender's device.
    pub session_id: String,
    /// `audio`, `camera`, `screen` or `screen_audio`.
    pub track: String,
}

/// Who is speaking in a room (`voice.speaking`, §2.6, §4.6).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct Speaking {
    /// The room.
    pub channel_id: String,
    /// The speaking connections.
    pub speaking: Vec<String>,
    /// The active speaker (§4.6).
    pub active: Option<String>,
}

/// Options of a join (§2.3).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct JoinOptions {
    /// Join muted.
    pub self_mute: bool,
    /// Join deafened.
    pub self_deaf: bool,
    /// Ring the other participants of a DM when this join starts the call (§3.2). On by
    /// default, as on the host.
    pub ring: bool,
}

impl Default for JoinOptions {
    fn default() -> Self {
        Self {
            self_mute: false,
            self_deaf: false,
            ring: true,
        }
    }
}

/// The call this device is in, from a successful join until it leaves or the client gives up
/// (also while it joins again after a lost connection, a failed media or a move).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VoiceCallState {
    /// The room: after a move, the room moved to.
    pub channel_id: String,
    /// There is no connection right now; the client joins again by itself.
    pub reconnecting: bool,
    /// The user's own mute, which every join of this call uses.
    pub self_mute: bool,
    /// The user's own deafen, which every join of this call uses.
    pub self_deaf: bool,
}

/// A moderator's change to someone's voice state, or a move (§2.5).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct ModerationPatch {
    /// Server-mute or unmute.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_mute: Option<bool>,
    /// Server-deafen or undeafen.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_deaf: Option<bool>,
}

/// The receiver's choice of simulcast layer for one received video mid (§4.5).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct LayerChoice {
    /// The receive transceiver.
    pub mid: String,
    /// `q`, `h`, `f` or `off`.
    pub layer: String,
}

/// An ended call in the history of a DM (§3.4).
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct CallPage {
    /// Calls, newest first.
    pub items: Vec<Call>,
    /// The cursor of the next page.
    pub next: Option<String>,
}
