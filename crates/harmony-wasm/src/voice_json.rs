// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Voice events as the JSON objects JavaScript receives (see the `VoiceEvent` type of the
//! package). Members are named as on the wire of harmony-voice. Every object has `type`
//! (`voice…` / `call…`) and `host`.

use harmony_client::chat::VoiceEvent;
use serde_json::{Value, json};

/// The object for a voice `event` of `host`.
#[must_use]
pub fn voice_event_json(host: &str, event: &VoiceEvent) -> Value {
    let mut v = match event {
        VoiceEvent::Ready => json!({"type": "voiceReady"}),
        VoiceEvent::StateUpdated(state) => {
            json!({"type": "voiceStateUpdated", "state": to_value(state)})
        }
        VoiceEvent::StateRemoved {
            channel_id,
            connection_id,
            fid,
            reason,
        } => json!({
            "type": "voiceStateRemoved", "channel_id": channel_id,
            "connection_id": connection_id, "fid": fid, "reason": reason,
        }),
        VoiceEvent::Speaking(s) => json!({
            "type": "voiceSpeaking", "channel_id": s.channel_id,
            "speaking": s.speaking, "active": s.active,
        }),
        VoiceEvent::Disconnected {
            channel_id,
            connection_id,
            reason,
            to_channel_id,
            by,
        } => json!({
            "type": "voiceDisconnected", "channel_id": channel_id,
            "connection_id": connection_id, "reason": reason,
            "to_channel_id": to_channel_id, "by": by,
        }),
        VoiceEvent::Lost { channel_id } => {
            json!({"type": "voiceLost", "channel_id": channel_id})
        }
        VoiceEvent::Joined {
            channel_id,
            connection_id,
        } => json!({
            "type": "voiceJoined", "channel_id": channel_id, "connection_id": connection_id,
        }),
        VoiceEvent::Tracks {
            connection_id,
            tracks,
        } => json!({
            "type": "voiceTracks", "connection_id": connection_id, "tracks": to_value(tracks),
        }),
        VoiceEvent::Layers { mid, active } => {
            json!({"type": "voiceLayers", "mid": mid, "active": active})
        }
        VoiceEvent::SignalError {
            command,
            code,
            reason,
        } => json!({
            "type": "voiceSignalError", "command": command, "code": code, "reason": reason,
        }),
        VoiceEvent::Call { name, call } => {
            json!({"type": "callChanged", "name": name, "call": call})
        }
        VoiceEvent::CallRing { call, muted } => {
            json!({"type": "callRing", "call": call, "muted": muted})
        }
        VoiceEvent::CallRingStop {
            channel_id,
            call_id,
            reason,
        } => json!({
            "type": "callRingStop", "channel_id": channel_id, "call_id": call_id,
            "reason": reason,
        }),
        VoiceEvent::CallMissed {
            channel_id,
            call_id,
            from,
        } => json!({
            "type": "callMissed", "channel_id": channel_id, "call_id": call_id, "from": from,
        }),
        // A variant a newer client library adds: still an object JavaScript can ignore.
        _ => json!({"type": "voiceOther"}),
    };
    v["host"] = json!(host);
    v
}

fn to_value(value: &impl serde::Serialize) -> Value {
    serde_json::to_value(value).unwrap_or(Value::Null)
}

#[cfg(test)]
mod tests {
    use harmony_client::chat::{Speaking, TrackInfo, VoiceState};

    use super::*;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn every_voice_event_is_an_object_with_type_and_host() {
        let state = VoiceState {
            channel_id: "c1".into(),
            connection_id: "x1".into(),
            fid: "a@h".into(),
            self_mute: true,
            ..VoiceState::default()
        };
        let cases = [
            (VoiceEvent::Ready, "voiceReady"),
            (VoiceEvent::StateUpdated(state), "voiceStateUpdated"),
            (
                VoiceEvent::StateRemoved {
                    channel_id: "c1".into(),
                    connection_id: "x1".into(),
                    fid: "a@h".into(),
                    reason: "left".into(),
                },
                "voiceStateRemoved",
            ),
            (VoiceEvent::Speaking(Speaking::default()), "voiceSpeaking"),
            (
                VoiceEvent::Disconnected {
                    channel_id: "c1".into(),
                    connection_id: "x1".into(),
                    reason: "moved".into(),
                    to_channel_id: Some("c2".into()),
                    by: None,
                },
                "voiceDisconnected",
            ),
            (
                VoiceEvent::Lost {
                    channel_id: "c1".into(),
                },
                "voiceLost",
            ),
            (
                VoiceEvent::Joined {
                    channel_id: "c1".into(),
                    connection_id: "x2".into(),
                },
                "voiceJoined",
            ),
            (
                VoiceEvent::Tracks {
                    connection_id: "x1".into(),
                    tracks: vec![TrackInfo::default()],
                },
                "voiceTracks",
            ),
            (
                VoiceEvent::Layers {
                    mid: "1".into(),
                    active: vec!["q".into()],
                },
                "voiceLayers",
            ),
            (
                VoiceEvent::SignalError {
                    command: "rtc.offer".into(),
                    code: "VALIDATION_FAILED".into(),
                    reason: "no VP8".into(),
                },
                "voiceSignalError",
            ),
            (
                VoiceEvent::Call {
                    name: "call.end".into(),
                    call: json!({"id": "k"}),
                },
                "callChanged",
            ),
            (
                VoiceEvent::CallRing {
                    call: json!({"id": "k"}),
                    muted: true,
                },
                "callRing",
            ),
            (
                VoiceEvent::CallRingStop {
                    channel_id: "c".into(),
                    call_id: "k".into(),
                    reason: "declined".into(),
                },
                "callRingStop",
            ),
            (
                VoiceEvent::CallMissed {
                    channel_id: "c".into(),
                    call_id: "k".into(),
                    from: "a@h".into(),
                },
                "callMissed",
            ),
        ];
        for (event, name) in cases {
            let v = voice_event_json("h.example", &event);
            assert_eq!(v["type"], name, "{event:?}");
            assert_eq!(v["host"], "h.example");
        }
    }

    #[test]
    fn the_members_follow_the_wire_names() {
        let v = voice_event_json(
            "h",
            &VoiceEvent::StateUpdated(VoiceState {
                channel_id: "c1".into(),
                self_mute: true,
                ..VoiceState::default()
            }),
        );
        assert_eq!(v["state"]["channel_id"], "c1");
        assert_eq!(v["state"]["self_mute"], true);
        let v = voice_event_json(
            "h",
            &VoiceEvent::Disconnected {
                channel_id: "c1".into(),
                connection_id: "x".into(),
                reason: "moved".into(),
                to_channel_id: Some("c2".into()),
                by: Some("m@h".into()),
            },
        );
        assert_eq!(v["to_channel_id"], "c2");
        assert_eq!(v["by"], "m@h");
        assert_eq!(v["reason"], "moved");
        let v = voice_event_json(
            "h",
            &VoiceEvent::Tracks {
                connection_id: "x1".into(),
                tracks: vec![TrackInfo {
                    mid: "3".into(),
                    source: "x2".into(),
                    track: "camera".into(),
                    ..TrackInfo::default()
                }],
            },
        );
        assert_eq!(v["tracks"][0]["mid"], "3");
        assert_eq!(v["tracks"][0]["source"], "x2");
    }

    #[test]
    fn chat_events_carry_voice_events_through() {
        let v = crate::chat_json::chat_event_json(&harmony_client::chat::Event::Voice {
            host: "h.example".into(),
            event: VoiceEvent::Ready,
        });
        assert_eq!(v["type"], "voiceReady");
        assert_eq!(v["host"], "h.example");
    }

    /// The methods JavaScript calls: `docs` for V1g are written from this list, so a method
    /// added or renamed in `voice.rs` must be added here too.
    #[test]
    fn the_exported_voice_methods_are_the_documented_surface() {
        const SURFACE: &[&str] = &[
            "voiceAvailable",
            "joinVoice",
            "leaveVoice",
            "setVoiceSelf",
            "moderateVoice",
            "moveVoiceMember",
            "disconnectVoiceMember",
            "setVoiceMemberState",
            "voiceIceServers",
            "voiceParticipants",
            "voiceRoom",
            "voiceBusyRooms",
            "voiceSpeaking",
            "voiceOwn",
            "voiceTracks",
            "voiceCalls",
            "voiceNegotiationNeeded",
            "voiceCall",
            "voiceMediaState",
            "voiceRestartIce",
            "voiceMediaCatchUp",
            "voiceLocalCandidate",
            "voiceSubscribe",
            "getCall",
            "ringCall",
            "declineCall",
            "listCalls",
        ];
        let source = include_str!("voice.rs");
        let mut exported: Vec<&str> = source
            .split("js_name = \"")
            .skip(1)
            .filter_map(|rest| rest.split('"').next())
            .collect();
        let mut documented: Vec<&str> = SURFACE.to_vec();
        exported.sort_unstable();
        documented.sort_unstable();
        assert_eq!(exported, documented);
    }
}
