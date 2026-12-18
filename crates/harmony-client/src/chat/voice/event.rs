// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! What the voice client reports to the application, on [`crate::chat::ChatEvents`] as
//! [`crate::chat::Event::Voice`].

use super::model::{Call, Speaking, TrackInfo, VoiceState};

/// Something that happened in voice on one host.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum VoiceEvent {
    /// `voice.ready`: the host's voice states and calls were (re)loaded. Read them with
    /// [`crate::chat::ChatClient::voice_room`].
    Ready,
    /// A participant joined, or their state changed.
    StateUpdated(VoiceState),
    /// A participant left, or was removed.
    StateRemoved {
        /// The room.
        channel_id: String,
        /// The connection that ended.
        connection_id: String,
        /// Its actor.
        fid: String,
        /// `left`, `replaced`, `moved`, `disconnected`, `timeout`, `permission`,
        /// `channel_deleted` or `call_ended`.
        reason: String,
    },
    /// The speaking set or active speaker of a room changed.
    Speaking(Speaking),
    /// The host ended this device's connection (`voice.disconnect`). The media is closed. For a
    /// move, `to_channel_id` names the room to join again. Also when the client gives up joining
    /// again after [`VoiceEvent::Lost`]: a fourth `media_failed` of the room within a minute, or
    /// a join again that failed (reason `media_failed`, or `timeout` after a lost connection).
    Disconnected {
        /// The room.
        channel_id: String,
        /// The ended connection.
        connection_id: String,
        /// Why (`disconnected`, `moved`, `timeout`, `permission`, `channel_deleted`, ...).
        reason: String,
        /// The room of a move.
        to_channel_id: Option<String>,
        /// The moderator, if one did it.
        by: Option<String>,
    },
    /// This device's connection was lost without the host saying so (the gateway reconnected
    /// without resuming and `voice.ready` no longer has it), or the host ended it because its
    /// media could not go on (`voice.disconnect` reason `media_failed`, §4.7). The client joins
    /// again by itself (after `media_failed`, after 1, 2 and 4 s); [`VoiceEvent::Joined`]
    /// follows, or [`VoiceEvent::Disconnected`] when it gives up.
    Lost {
        /// The room.
        channel_id: String,
    },
    /// This device joined (or joined again after [`VoiceEvent::Lost`]).
    Joined {
        /// The room.
        channel_id: String,
        /// The new connection.
        connection_id: String,
    },
    /// The receive tracks changed (`rtc.tracks`): the full list for this connection.
    Tracks {
        /// This connection.
        connection_id: String,
        /// Every receive track and whose it is.
        tracks: Vec<TrackInfo>,
    },
    /// `rtc.layers`: the layers of one of our send tracks that receivers currently want.
    Layers {
        /// The send track's mid.
        mid: String,
        /// `q`, `h`, `f`.
        active: Vec<String>,
    },
    /// A signalling command was refused or the media engine failed.
    SignalError {
        /// The command (`rtc.offer`, ...) or `media`.
        command: String,
        /// The Command Error code, or `MEDIA`.
        code: String,
        /// `details.reason` or the error text.
        reason: String,
    },
    /// A call of a DM was created, updated or ended (`call.create`, `call.update`, `call.end`).
    Call {
        /// The dispatch name.
        name: String,
        /// The call.
        call: Call,
    },
    /// Someone rings this actor (`call.ring`).
    CallRing {
        /// The call.
        call: Call,
        /// The ring is muted (§3.2).
        muted: bool,
    },
    /// A ring stopped (`call.ring_stop`).
    CallRingStop {
        /// The DM.
        channel_id: String,
        /// The call.
        call_id: String,
        /// `answered`, `declined`, `timeout` or `cancelled`.
        reason: String,
    },
    /// A call was missed (`call.missed`).
    CallMissed {
        /// The DM.
        channel_id: String,
        /// The call.
        call_id: String,
        /// Who called.
        from: String,
    },
}
