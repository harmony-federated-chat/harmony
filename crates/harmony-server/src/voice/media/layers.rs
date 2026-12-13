// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Simulcast layers (harmony-voice §4.5): which layer a receiver gets, when the SFU may switch
//! (VP8 keyframes, read from the clear prefix of §6.3), the keyframe-request limit, and the
//! sequence-number and timestamp rewriting that makes a switch seamless. Payloads are never
//! touched.

use std::time::{Duration, Instant};

/// A simulcast layer, lowest to highest. A video track sent without simulcast is one layer,
/// [`Layer::F`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Layer {
    /// Quarter resolution (`rid` `q`).
    Q,
    /// Half resolution (`rid` `h`).
    H,
    /// Full resolution (`rid` `f`).
    F,
}

impl Layer {
    /// The layer of a `rid`.
    #[must_use]
    pub fn from_rid(rid: &str) -> Option<Self> {
        Some(match rid {
            "q" => Self::Q,
            "h" => Self::H,
            "f" => Self::F,
            _ => return None,
        })
    }

    /// The `rid` of the layer.
    #[must_use]
    pub const fn rid(self) -> &'static str {
        match self {
            Self::Q => "q",
            Self::H => "h",
            Self::F => "f",
        }
    }

    /// A `layer` of `rtc.subscribe`: `Some(None)` is `off`.
    #[must_use]
    pub fn parse_request(value: &str) -> Option<Option<Self>> {
        if value == "off" {
            return Some(None);
        }
        Self::from_rid(value).map(Some)
    }
}

/// The layer to forward to one receiver (§4.5): the highest that is at most `requested`, that
/// the sender is sending (`sending`: layer and its measured bit rate, 0 when unknown) and that
/// fits `budget` (the receiver's bandwidth share, `None` without an estimate). When no layer
/// fits the budget the lowest one at most `requested` is still forwarded, and when the sender
/// sends nothing at most `requested`, its lowest layer. `requested == None` (`off`) forwards
/// nothing.
#[must_use]
pub fn choose(
    requested: Option<Layer>,
    sending: &[(Layer, u64)],
    budget: Option<u64>,
) -> Option<Layer> {
    let requested = requested?;
    let mut layers: Vec<(Layer, u64)> = sending.to_vec();
    layers.sort_unstable_by_key(|(layer, _)| *layer);
    let allowed: Vec<(Layer, u64)> = layers
        .iter()
        .copied()
        .filter(|(layer, _)| *layer <= requested)
        .collect();
    let Some(&(lowest, _)) = allowed.first() else {
        return layers.first().map(|(layer, _)| *layer);
    };
    let fits = |rate: u64| budget.is_none_or(|b| rate <= b);
    Some(
        allowed
            .iter()
            .rev()
            .find(|(_, rate)| fits(*rate))
            .map_or(lowest, |(layer, _)| *layer),
    )
}

/// Whether an RTP payload starts a VP8 keyframe: the payload descriptor (RFC 7741 §4.2) says a
/// frame starts here (`S` set, partition 0), and the frame tag after it (the clear prefix,
/// §6.3) has the inverse key frame bit clear.
#[must_use]
pub fn is_vp8_keyframe(payload: &[u8]) -> bool {
    let Some(&first) = payload.first() else {
        return false;
    };
    // X | R | N | S | R | PID (3 bits): a frame starts at S=1, partition 0.
    if first & 0x10 == 0 || first & 0x07 != 0 {
        return false;
    }
    let mut at = 1;
    if first & 0x80 != 0 {
        let Some(&ext) = payload.get(1) else {
            return false;
        };
        at = 2;
        if ext & 0x80 != 0 {
            // PictureID: 7 bits, or 15 with the M bit.
            let Some(&pid) = payload.get(at) else {
                return false;
            };
            at += if pid & 0x80 != 0 { 2 } else { 1 };
        }
        if ext & 0x40 != 0 {
            at += 1; // TL0PICIDX
        }
        if ext & 0x30 != 0 {
            at += 1; // TID | Y | KEYIDX
        }
    }
    // The frame tag: bit 0 is the inverse key frame flag (RFC 6386 §9.1).
    payload.get(at).is_some_and(|tag| tag & 0x01 == 0)
}

/// Keyframe requests (PLI) to one sender: at most one per layer per second (§4.5).
#[derive(Debug, Default)]
pub struct PliLimiter {
    last: [Option<Instant>; 3],
}

impl PliLimiter {
    /// The gap between two requests for the same layer.
    pub const INTERVAL: Duration = Duration::from_secs(1);

    /// Whether a request for `layer` may go out at `now`; records it when it may.
    pub fn allow(&mut self, layer: Layer, now: Instant) -> bool {
        let slot = &mut self.last[layer as usize];
        if slot.is_some_and(|last| now.duration_since(last) < Self::INTERVAL) {
            return false;
        }
        *slot = Some(now);
        true
    }
}

/// Rewrites sequence numbers and RTP timestamps of one forwarded track so the receiver sees
/// one continuous stream across layer switches.
#[derive(Debug, Default)]
pub struct Rewriter {
    offsets: Option<(u64, u32)>,
    last: Option<(u64, u32)>,
}

impl Rewriter {
    /// The timestamp gap put between the last frame of the old layer and the first of the new
    /// one: one frame at 30 fps on the 90 kHz video clock.
    pub const SWITCH_GAP: u32 = 3000;

    /// Starts forwarding a (new) layer whose first packet has `seq` and `time`.
    pub fn switch(&mut self, seq: u64, time: u32) {
        self.offsets = Some(match self.last {
            None => (0, 0),
            Some((last_seq, last_time)) => (
                last_seq.wrapping_add(1).wrapping_sub(seq),
                last_time.wrapping_add(Self::SWITCH_GAP).wrapping_sub(time),
            ),
        });
    }

    /// The outgoing sequence number and timestamp of an incoming packet.
    pub fn map(&mut self, seq: u64, time: u32) -> (u64, u32) {
        let (seq_offset, time_offset) = *self.offsets.get_or_insert((0, 0));
        let out = (seq.wrapping_add(seq_offset), time.wrapping_add(time_offset));
        // Only forward progress moves the base of the next switch.
        if self.last.is_none_or(|(last_seq, _)| out.0 > last_seq) {
            self.last = Some(out);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choose_takes_the_highest_sent_layer_at_most_the_requested_one() {
        let all = [(Layer::Q, 0), (Layer::H, 0), (Layer::F, 0)];
        assert_eq!(choose(Some(Layer::F), &all, None), Some(Layer::F));
        assert_eq!(choose(Some(Layer::H), &all, None), Some(Layer::H));
        assert_eq!(choose(Some(Layer::Q), &all, None), Some(Layer::Q));
        assert_eq!(choose(None, &all, None), None, "off");
        // The sender stopped `f`.
        let two = [(Layer::Q, 0), (Layer::H, 0)];
        assert_eq!(choose(Some(Layer::F), &two, None), Some(Layer::H));
        // Nothing sent: nothing forwarded.
        assert_eq!(choose(Some(Layer::F), &[], None), None);
        // Only layers above the request (a screen share sends `h` and `f`): its lowest.
        let screen = [(Layer::H, 0), (Layer::F, 0)];
        assert_eq!(choose(Some(Layer::Q), &screen, None), Some(Layer::H));
    }

    #[test]
    fn choose_respects_the_bandwidth_budget() {
        let rates = [
            (Layer::Q, 150_000),
            (Layer::H, 500_000),
            (Layer::F, 1_500_000),
        ];
        assert_eq!(
            choose(Some(Layer::F), &rates, Some(2_000_000)),
            Some(Layer::F)
        );
        assert_eq!(
            choose(Some(Layer::F), &rates, Some(1_000_000)),
            Some(Layer::H)
        );
        assert_eq!(
            choose(Some(Layer::F), &rates, Some(200_000)),
            Some(Layer::Q)
        );
        // Even `q` does not fit: still the lowest, never nothing.
        assert_eq!(choose(Some(Layer::F), &rates, Some(10_000)), Some(Layer::Q));
        // Unknown rates (0) always fit.
        let unknown = [(Layer::Q, 0), (Layer::F, 0)];
        assert_eq!(choose(Some(Layer::F), &unknown, Some(1)), Some(Layer::F));
    }

    #[test]
    fn subscribe_values_parse() {
        assert_eq!(Layer::parse_request("q"), Some(Some(Layer::Q)));
        assert_eq!(Layer::parse_request("f"), Some(Some(Layer::F)));
        assert_eq!(Layer::parse_request("off"), Some(None));
        assert_eq!(Layer::parse_request("x"), None);
        assert!(Layer::Q < Layer::H && Layer::H < Layer::F);
    }

    #[test]
    fn vp8_keyframes_are_read_from_the_descriptor_and_frame_tag() {
        // Minimal descriptor: S=1, PID=0; frame tag with P=0 (keyframe).
        assert!(is_vp8_keyframe(&[0x10, 0x00, 0x00, 0x00, 0x9d, 0x01, 0x2a]));
        // Same, delta frame (P=1).
        assert!(!is_vp8_keyframe(&[0x10, 0x01, 0x00, 0x00]));
        // Not the start of a frame (S=0).
        assert!(!is_vp8_keyframe(&[0x00, 0x00, 0x00, 0x00]));
        // Start of partition 1, not 0.
        assert!(!is_vp8_keyframe(&[0x11, 0x00, 0x00, 0x00]));
        // Extended descriptor: X=1, I=1 with a 15-bit picture id (M=1), L=1, T=1: 5 bytes.
        assert!(is_vp8_keyframe(&[
            0x90, 0xe0, 0x80, 0x01, 0x05, 0x20, 0x00, 0x9d
        ]));
        assert!(!is_vp8_keyframe(&[
            0x90, 0xe0, 0x80, 0x01, 0x05, 0x20, 0x01, 0x9d
        ]));
        // Extended with a 7-bit picture id only: 3 bytes.
        assert!(is_vp8_keyframe(&[0x90, 0x80, 0x05, 0x00]));
        // Truncated.
        assert!(!is_vp8_keyframe(&[0x90, 0x80]));
        assert!(!is_vp8_keyframe(&[]));
    }

    #[test]
    fn pli_is_limited_per_layer_per_second() {
        let mut limiter = PliLimiter::default();
        let t = Instant::now();
        assert!(limiter.allow(Layer::F, t));
        assert!(!limiter.allow(Layer::F, t + Duration::from_millis(500)));
        assert!(
            limiter.allow(Layer::H, t + Duration::from_millis(500)),
            "own budget"
        );
        assert!(limiter.allow(Layer::F, t + Duration::from_millis(1000)));
    }

    #[test]
    fn rewriting_keeps_the_stream_continuous_across_switches() {
        let mut r = Rewriter::default();
        r.switch(100, 9000);
        assert_eq!(r.map(100, 9000), (100, 9000));
        assert_eq!(r.map(101, 12000), (101, 12000));
        // A loss stays a gap.
        assert_eq!(r.map(103, 15000), (103, 15000));
        // Switch to another layer with unrelated numbers.
        r.switch(5000, 1_000_000);
        assert_eq!(r.map(5000, 1_000_000), (104, 18000));
        assert_eq!(r.map(5001, 1_003_000), (105, 21000));
        // Timestamps wrap.
        r.switch(7, u32::MAX - 10);
        assert_eq!(r.map(7, u32::MAX - 10), (106, 24000));
        assert_eq!(r.map(8, 20), (107, 24031));
    }
}
