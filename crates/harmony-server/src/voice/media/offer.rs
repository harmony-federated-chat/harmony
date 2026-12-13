// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The SFU's check of a client offer (harmony-voice §4.2 rule 5): codecs (§4.4) and simulcast
//! (§4.5) of each declared send track. The voice module already checked the track ids and
//! counts (`voice::send_tracks`).

use super::layers::Layer;
use crate::voice::TrackKind;

/// A send track of a client offer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendTrack {
    /// Its `a=mid`.
    pub mid: String,
    /// What it is.
    pub kind: TrackKind,
    /// Its simulcast layers, lowest first; empty without simulcast.
    pub layers: Vec<Layer>,
}

/// Reads and checks the send tracks of a client offer: every `m=` section with an
/// `a=msid:<connection_id> <track>` that sends (`sendonly` or `sendrecv`). `video` is whether
/// the participant may send video (§2.5). The error is the `details.reason`.
pub fn send_tracks(sdp: &str, connection_id: &str, video: bool) -> Result<Vec<SendTrack>, String> {
    let mut tracks = Vec::new();
    for section in sections(sdp) {
        let Some(kind) = section.track(connection_id) else {
            continue;
        };
        if !section.sends() {
            continue;
        }
        let name = kind.as_str();
        if kind.is_video() {
            if !video {
                return Err("camera and screen need the VIDEO permission".to_owned());
            }
            if section.media != "video" {
                return Err(format!("{name} must be a video section"));
            }
            if !section.has_codec("VP8", "90000") {
                return Err(format!("{name} must offer VP8"));
            }
        } else {
            if section.media != "audio" {
                return Err(format!("{name} must be an audio section"));
            }
            if !section.has_codec("OPUS", "48000") {
                return Err(format!("{name} must offer Opus at 48 kHz"));
            }
        }
        let layers = section.layers()?;
        let allowed: &[&[Layer]] = match kind {
            TrackKind::Camera => &[&[Layer::Q, Layer::H], &[Layer::Q, Layer::H, Layer::F]],
            TrackKind::Screen => &[&[], &[Layer::H, Layer::F]],
            TrackKind::Audio | TrackKind::ScreenAudio => &[&[]],
        };
        if !allowed.contains(&layers.as_slice()) {
            return Err(match kind {
                TrackKind::Camera => {
                    "camera must be sent as simulcast with rids q and h, or q, h and f".to_owned()
                }
                TrackKind::Screen => "screen simulcast must use rids h and f".to_owned(),
                _ => format!("{name} must not use simulcast"),
            });
        }
        tracks.push(SendTrack {
            mid: section
                .mid
                .clone()
                .ok_or_else(|| format!("{name} has no a=mid"))?,
            kind,
            layers,
        });
    }
    Ok(tracks)
}

/// One `m=` section, as far as the check needs it.
#[derive(Debug, Default)]
struct Section {
    media: String,
    mid: Option<String>,
    msid: Option<(String, String)>,
    direction: Option<String>,
    /// `(encoding name, clock rate)`, the name in upper case.
    codecs: Vec<(String, String)>,
    /// `a=rid:<id> send`.
    rids: Vec<String>,
    /// The send side of `a=simulcast`, first choice of each layer.
    simulcast: Option<Vec<String>>,
}

impl Section {
    fn track(&self, connection_id: &str) -> Option<TrackKind> {
        let (stream, track) = self.msid.as_ref()?;
        (stream == connection_id)
            .then(|| TrackKind::parse(track))
            .flatten()
    }

    fn sends(&self) -> bool {
        matches!(
            self.direction.as_deref(),
            None | Some("sendonly" | "sendrecv")
        )
    }

    fn has_codec(&self, name: &str, rate: &str) -> bool {
        self.codecs.iter().any(|(n, r)| n == name && r == rate)
    }

    /// The simulcast layers, sorted; an error for unknown rids.
    fn layers(&self) -> Result<Vec<Layer>, String> {
        let rids = self.simulcast.as_ref().unwrap_or(&self.rids);
        let mut layers = rids
            .iter()
            .map(|rid| Layer::from_rid(rid).ok_or_else(|| format!("unknown simulcast rid {rid:?}")))
            .collect::<Result<Vec<_>, _>>()?;
        layers.sort_unstable();
        layers.dedup();
        Ok(layers)
    }
}

fn sections(sdp: &str) -> Vec<Section> {
    let mut out: Vec<Section> = Vec::new();
    for line in sdp.lines().map(str::trim_end) {
        if let Some(rest) = line.strip_prefix("m=") {
            out.push(Section {
                media: rest.split(' ').next().unwrap_or_default().to_owned(),
                ..Section::default()
            });
            continue;
        }
        let Some(section) = out.last_mut() else {
            continue;
        };
        let Some(attr) = line.strip_prefix("a=") else {
            continue;
        };
        let (name, value) = attr.split_once(':').unwrap_or((attr, ""));
        match name {
            "mid" => section.mid = Some(value.to_owned()),
            "msid" => {
                let (stream, track) = value.split_once(' ').unwrap_or((value, ""));
                section.msid = Some((stream.to_owned(), track.trim().to_owned()));
            }
            "sendonly" | "sendrecv" | "recvonly" | "inactive" => {
                section.direction = Some(name.to_owned());
            }
            "rtpmap" => {
                // `<pt> <name>/<rate>[/<channels>]`
                if let Some((_, codec)) = value.split_once(' ') {
                    let mut parts = codec.split('/');
                    let name = parts.next().unwrap_or_default().to_ascii_uppercase();
                    let rate = parts.next().unwrap_or_default().to_owned();
                    section.codecs.push((name, rate));
                }
            }
            "rid" => {
                let mut parts = value.split_whitespace();
                if let (Some(id), Some("send")) = (parts.next(), parts.next()) {
                    section.rids.push(id.to_owned());
                }
            }
            "simulcast" => {
                let mut parts = value.split_whitespace();
                while let (Some(dir), Some(list)) = (parts.next(), parts.next()) {
                    if dir == "send" {
                        let layers = list
                            .split(';')
                            .filter_map(|alt| alt.split(',').next())
                            .map(|rid| rid.trim_start_matches('~').to_owned())
                            .collect();
                        section.simulcast = Some(layers);
                    }
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;

    use super::*;

    fn audio(mid: &str, codec: &str) -> String {
        format!(
            "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\na=mid:{mid}\r\na=sendonly\r\n\
             a=msid:c1 audio\r\na=rtpmap:111 {codec}\r\n"
        )
    }

    fn video(mid: &str, track: &str, codecs: &[&str], rids: &[&str], dir: &str) -> String {
        let mut s = format!(
            "m=video 9 UDP/TLS/RTP/SAVPF 96 97\r\nc=IN IP4 0.0.0.0\r\na=mid:{mid}\r\na={dir}\r\n\
             a=msid:c1 {track}\r\n"
        );
        for (i, c) in codecs.iter().enumerate() {
            let _ = write!(s, "a=rtpmap:{} {c}\r\n", 96 + i);
        }
        for r in rids {
            let _ = write!(s, "a=rid:{r} send\r\n");
        }
        if !rids.is_empty() {
            let _ = write!(s, "a=simulcast:send {}\r\n", rids.join(";"));
        }
        s
    }

    fn sdp(sections: &[String]) -> String {
        format!(
            "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n{}",
            sections.concat()
        )
    }

    #[test]
    fn opus_audio_and_three_layer_vp8_camera_are_accepted() {
        let offer = sdp(&[
            audio("0", "opus/48000/2"),
            video(
                "1",
                "camera",
                &["VP8/90000", "H264/90000"],
                &["q", "h", "f"],
                "sendonly",
            ),
        ]);
        let tracks = send_tracks(&offer, "c1", true).unwrap();
        assert_eq!(
            tracks,
            vec![
                SendTrack {
                    mid: "0".into(),
                    kind: TrackKind::Audio,
                    layers: vec![]
                },
                SendTrack {
                    mid: "1".into(),
                    kind: TrackKind::Camera,
                    layers: vec![Layer::Q, Layer::H, Layer::F]
                },
            ]
        );
        // Two layers are fine too; ~rid alternatives and paused rids are read.
        let two = sdp(&[video(
            "1",
            "camera",
            &["VP8/90000"],
            &["q", "h"],
            "sendrecv",
        )]);
        assert_eq!(
            send_tracks(&two, "c1", true).unwrap()[0].layers,
            vec![Layer::Q, Layer::H]
        );
    }

    #[test]
    fn codecs_other_than_opus_and_vp8_are_refused() {
        let h264 = sdp(&[video(
            "1",
            "camera",
            &["H264/90000"],
            &["q", "h", "f"],
            "sendonly",
        )]);
        assert!(send_tracks(&h264, "c1", true).unwrap_err().contains("VP8"));
        let pcmu = sdp(&[audio("0", "PCMU/8000")]);
        assert!(send_tracks(&pcmu, "c1", true).unwrap_err().contains("Opus"));
        // An audio track in a video section.
        let wrong = sdp(&[video("1", "audio", &["VP8/90000"], &[], "sendonly")]);
        assert!(send_tracks(&wrong, "c1", true).is_err());
    }

    #[test]
    fn simulcast_rules_are_checked() {
        let one = sdp(&[video("1", "camera", &["VP8/90000"], &[], "sendonly")]);
        assert!(
            send_tracks(&one, "c1", true)
                .unwrap_err()
                .contains("simulcast")
        );
        let bad = sdp(&[video(
            "1",
            "camera",
            &["VP8/90000"],
            &["h", "f"],
            "sendonly",
        )]);
        assert!(send_tracks(&bad, "c1", true).is_err(), "camera needs q");
        let odd = sdp(&[video(
            "1",
            "camera",
            &["VP8/90000"],
            &["a", "b"],
            "sendonly",
        )]);
        assert!(send_tracks(&odd, "c1", true).is_err());
        // A screen share: one layer or `h` and `f`.
        let screen = sdp(&[video("2", "screen", &["VP8/90000"], &[], "sendonly")]);
        assert_eq!(send_tracks(&screen, "c1", true).unwrap()[0].layers, vec![]);
        let screen2 = sdp(&[video(
            "2",
            "screen",
            &["VP8/90000"],
            &["h", "f"],
            "sendonly",
        )]);
        assert_eq!(
            send_tracks(&screen2, "c1", true).unwrap()[0].layers,
            vec![Layer::H, Layer::F]
        );
        let screen3 = sdp(&[video(
            "2",
            "screen",
            &["VP8/90000"],
            &["q", "h", "f"],
            "sendonly",
        )]);
        assert!(send_tracks(&screen3, "c1", true).is_err());
    }

    #[test]
    fn video_needs_the_permission_and_only_sending_sections_count() {
        let cam = sdp(&[video(
            "1",
            "camera",
            &["VP8/90000"],
            &["q", "h", "f"],
            "sendonly",
        )]);
        assert!(
            send_tracks(&cam, "c1", false)
                .unwrap_err()
                .contains("VIDEO")
        );
        // A stopped camera (inactive) is not a send track, and needs no permission.
        let stopped = sdp(&[
            audio("0", "opus/48000/2"),
            video("1", "camera", &["VP8/90000"], &["q", "h"], "inactive"),
        ]);
        let tracks = send_tracks(&stopped, "c1", false).unwrap();
        assert_eq!(tracks.len(), 1);
        assert_eq!(tracks[0].kind, TrackKind::Audio);
        // Receive sections without msid are ignored.
        let recv = sdp(&[
            "m=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:5\r\na=recvonly\r\na=rtpmap:96 VP8/90000\r\n"
                .to_owned(),
        ]);
        assert_eq!(send_tracks(&recv, "c1", false).unwrap(), vec![]);
    }
}
