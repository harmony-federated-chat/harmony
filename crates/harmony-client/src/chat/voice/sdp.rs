// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The one change core makes to the SDP the browser (or any media engine) produced: the msid
//! of every send track must name `<connection_id> <track>` (harmony-voice §4.3), whatever
//! stream and track ids the engine made up.

use super::media::LocalTrack;

/// `sdp` with the `a=msid:` (and `a=ssrc:<n> msid:`) lines of every media section named in
/// `tracks` rewritten to `<connection_id> <track>`. Sections without an msid line (receive
/// only) and sections not in `tracks` stay as they are. Line endings are kept.
#[must_use]
pub fn rewrite_msid(sdp: &str, connection_id: &str, tracks: &[LocalTrack]) -> String {
    let mut out = String::with_capacity(sdp.len());
    // The track the current m= section sends, once its mid is known; a section's mid may come
    // after its msid, so the section's lines are collected and rewritten at its end.
    let mut section: Vec<&str> = Vec::new();
    let flush = |section: &mut Vec<&str>, out: &mut String| {
        let mid = section
            .iter()
            .find_map(|l| l.trim_end().strip_prefix("a=mid:"));
        let track = mid.and_then(|m| tracks.iter().find(|t| t.mid == m.trim()));
        for line in section.drain(..) {
            out.push_str(&match track {
                Some(t) => rewrite_line(line, connection_id, &t.track),
                None => line.to_owned(),
            });
        }
    };
    for line in sdp.split_inclusive('\n') {
        if line.starts_with("m=") {
            flush(&mut section, &mut out);
        }
        section.push(line);
    }
    flush(&mut section, &mut out);
    out
}

fn rewrite_line(line: &str, connection_id: &str, track: &str) -> String {
    let body = line.trim_end_matches(['\r', '\n']);
    let ending = &line[body.len()..];
    if body.starts_with("a=msid:") {
        return format!("a=msid:{connection_id} {track}{ending}");
    }
    if let Some(rest) = body.strip_prefix("a=ssrc:")
        && let Some((ssrc, attribute)) = rest.split_once(' ')
        && attribute.starts_with("msid:")
    {
        return format!("a=ssrc:{ssrc} msid:{connection_id} {track}{ending}");
    }
    line.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tracks() -> Vec<LocalTrack> {
        vec![
            LocalTrack {
                mid: "0".into(),
                track: "audio".into(),
            },
            LocalTrack {
                mid: "1".into(),
                track: "camera".into(),
            },
        ]
    }

    #[test]
    fn msid_lines_of_the_send_tracks_name_the_connection_and_the_track() {
        let sdp = "v=0\r\nm=audio 9 RTP/SAVPF 111\r\na=mid:0\r\na=msid:{random-stream} {random-track}\r\n\
                   a=ssrc:111 cname:x\r\na=ssrc:111 msid:{random-stream} {random-track}\r\n\
                   m=video 9 RTP/SAVPF 96\r\na=msid:s2 t2\r\na=mid:1\r\na=sendonly\r\n";
        let out = rewrite_msid(sdp, "conn1", &tracks());
        assert!(out.contains("a=msid:conn1 audio\r\n"), "{out}");
        assert!(out.contains("a=ssrc:111 msid:conn1 audio\r\n"), "{out}");
        assert!(out.contains("a=ssrc:111 cname:x\r\n"));
        assert!(
            out.contains("a=msid:conn1 camera\r\n"),
            "mid after msid: {out}"
        );
        assert!(!out.contains("random"), "{out}");
        assert_eq!(out.matches("\r\n").count(), sdp.matches("\r\n").count());
    }

    #[test]
    fn receive_sections_and_unknown_mids_stay_untouched() {
        let sdp = "m=video 9 RTP/SAVPF 96\na=mid:5\na=recvonly\na=msid:other cam\nm=audio 9 X\na=mid:7\na=msid:s t\n";
        assert_eq!(rewrite_msid(sdp, "c", &tracks()), sdp);
        assert_eq!(rewrite_msid("", "c", &tracks()), "");
    }
}
