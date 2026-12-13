// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The host's own check of a client offer (harmony-voice §4.2 rule 5, §4.3): which send tracks
//! it declares. Codecs and simulcast are the SFU's to check.

use super::sfu::TrackKind;

/// Largest offer or answer (§4.2 rule 7).
pub const MAX_SDP: usize = 64 * 1024;

/// The send tracks a client offer declares with `a=msid:<connection_id> <track>` in its sending
/// (`sendonly` or `sendrecv`) `m=` sections: at most one of each kind, `screen_audio` only with
/// `screen`. Sections that only receive are skipped: in a re-offer they carry the msid the host
/// gave the other participants' tracks. The error is the `details.reason`.
pub fn send_tracks(sdp: &str, connection_id: &str) -> Result<Vec<TrackKind>, String> {
    if sdp.len() > MAX_SDP {
        return Err("the SDP is larger than 64 KiB".to_owned());
    }
    // Each m= section: its msid (stream, track) and whether it sends.
    let mut sections: Vec<(Option<(String, String)>, bool)> = Vec::new();
    let mut session = (None, true);
    for line in sdp.lines().map(str::trim_end) {
        if line.starts_with("m=") {
            sections.push((None, true));
            continue;
        }
        let current = sections.last_mut().unwrap_or(&mut session);
        if let Some(rest) = line.strip_prefix("a=msid:") {
            let (stream, track) = rest.split_once(' ').unwrap_or((rest, ""));
            current.0 = Some((stream.to_owned(), track.trim().to_owned()));
        } else if matches!(line, "a=recvonly" | "a=inactive") {
            current.1 = false;
        }
    }
    let mut tracks = Vec::new();
    for (msid, sends) in sections.into_iter().chain([session]) {
        let (Some((stream, track)), true) = (msid, sends) else {
            continue;
        };
        if stream != connection_id {
            return Err("the msid stream id must be the connection_id".to_owned());
        }
        let kind = TrackKind::parse(&track).ok_or_else(|| format!("unknown track id {track:?}"))?;
        if tracks.contains(&kind) {
            return Err(format!("more than one {} track", kind.as_str()));
        }
        tracks.push(kind);
    }
    if tracks.contains(&TrackKind::ScreenAudio) && !tracks.contains(&TrackKind::Screen) {
        return Err("screen_audio needs a screen track".to_owned());
    }
    Ok(tracks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_tracks_are_read_and_checked() {
        let sdp = "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=msid:c1 audio\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=msid:c1 camera\r\n";
        assert_eq!(
            send_tracks(sdp, "c1").unwrap(),
            vec![TrackKind::Audio, TrackKind::Camera]
        );
        assert!(send_tracks(sdp, "c2").is_err(), "foreign stream id");
        // A receive section of a re-offer carries the host's msid of another participant.
        let reoffer =
            format!("{sdp}m=video 9 UDP/TLS/RTP/SAVPF 96\r\na=recvonly\r\na=msid:c9 camera\r\n");
        assert_eq!(send_tracks(&reoffer, "c1").unwrap().len(), 2);
        assert!(send_tracks("m=audio\na=msid:c1 audio\nm=audio\na=msid:c1 audio\n", "c1").is_err());
        assert!(send_tracks("a=msid:c1 mic\n", "c1").is_err());
        assert!(send_tracks("a=msid:c1 screen_audio\n", "c1").is_err());
        assert!(send_tracks(&"x".repeat(MAX_SDP + 1), "c1").is_err());
    }
}
