// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The speaking set and the active speaker of a room (harmony-voice §2.6, §4.6), from the
//! RFC 6464 audio levels of the `audio` packets. Pure: the caller passes the time.

use std::{
    collections::{BTreeMap, VecDeque},
    time::{Duration, Instant},
};

/// A packet is loud when its level is above this (dBov, §2.6).
pub const THRESHOLD_DBOV: i8 = -50;
/// Loud packets among the last [`WINDOW`] that make a participant speaking.
pub const LOUD_PACKETS: usize = 3;
/// Packets looked at.
pub const WINDOW: usize = 10;
/// A participant stops speaking after this long without enough loud packets.
pub const HANGOVER: Duration = Duration::from_millis(400);
/// The active speaker is the loudest speaker over this period (§4.6)...
pub const ACTIVE_AVERAGE: Duration = Duration::from_secs(2);
/// ... and changes at most once per this.
pub const ACTIVE_HOLD: Duration = Duration::from_millis(1500);
/// At most 5 `voice.speaking` per second per room (§10).
pub const EMIT_GAP: Duration = Duration::from_millis(200);

/// One participant's `audio` track.
#[derive(Debug, Default)]
struct Speaker {
    window: VecDeque<bool>,
    levels: VecDeque<(Instant, i8)>,
    speaking: bool,
    last_loud: Option<Instant>,
}

/// The speaking state of one room.
#[derive(Debug, Default)]
pub struct SpeakingRoom {
    speakers: BTreeMap<String, Speaker>,
    active: Option<String>,
    active_since: Option<Instant>,
    emitted: Option<(Vec<String>, Option<String>)>,
    emitted_at: Option<Instant>,
}

impl Speaker {
    fn packet(&mut self, level: i8, now: Instant) {
        if self.window.len() == WINDOW {
            self.window.pop_front();
        }
        self.window.push_back(level > THRESHOLD_DBOV);
        self.levels.push_back((now, level));
        if self.window.iter().filter(|loud| **loud).count() >= LOUD_PACKETS {
            self.speaking = true;
            self.last_loud = Some(now);
        }
    }

    fn tick(&mut self, now: Instant) {
        if self.speaking
            && self
                .last_loud
                .is_none_or(|t| now.saturating_duration_since(t) >= HANGOVER)
        {
            self.speaking = false;
        }
        while self
            .levels
            .front()
            .is_some_and(|(t, _)| now.saturating_duration_since(*t) > ACTIVE_AVERAGE)
        {
            self.levels.pop_front();
        }
    }

    /// The average level over [`ACTIVE_AVERAGE`].
    fn average(&self) -> f64 {
        if self.levels.is_empty() {
            return -127.0;
        }
        let sum: f64 = self.levels.iter().map(|(_, l)| f64::from(*l)).sum();
        #[allow(clippy::cast_precision_loss)]
        let n = self.levels.len() as f64;
        sum / n
    }
}

impl SpeakingRoom {
    /// An `audio` packet of `connection` with `level` (dBov, -127 to 0) at `now`.
    pub fn packet(&mut self, connection: &str, level: i8, now: Instant) {
        self.speakers
            .entry(connection.to_owned())
            .or_default()
            .packet(level, now);
    }

    /// The participant became inaudible (muted, suppressed): it stops speaking now.
    pub fn silence(&mut self, connection: &str) {
        if let Some(speaker) = self.speakers.get_mut(connection) {
            *speaker = Speaker::default();
        }
    }

    /// The participant left the room.
    pub fn remove(&mut self, connection: &str) {
        self.speakers.remove(connection);
        if self.active.as_deref() == Some(connection) {
            self.active = None;
            self.active_since = None;
        }
    }

    /// The current speaking set (sorted) and active speaker.
    #[must_use]
    pub fn current(&self) -> (Vec<String>, Option<String>) {
        let speaking = self
            .speakers
            .iter()
            .filter(|(_, s)| s.speaking)
            .map(|(id, _)| id.clone())
            .collect();
        (speaking, self.active.clone())
    }

    /// Advances to `now`. Returns the new speaking set and active speaker when they changed
    /// since the last returned value and the emit limit allows sending it.
    pub fn poll(&mut self, now: Instant) -> Option<(Vec<String>, Option<String>)> {
        for speaker in self.speakers.values_mut() {
            speaker.tick(now);
        }
        // The loudest speaker; it replaces the active one at most once per ACTIVE_HOLD.
        let loudest = self
            .speakers
            .iter()
            .filter(|(_, s)| s.speaking)
            .max_by(|a, b| a.1.average().total_cmp(&b.1.average()))
            .map(|(id, _)| id.clone());
        if let Some(loudest) = loudest {
            let held = self
                .active_since
                .is_some_and(|t| now.saturating_duration_since(t) < ACTIVE_HOLD);
            if self.active.as_ref() != Some(&loudest) && (self.active.is_none() || !held) {
                self.active = Some(loudest);
                self.active_since = Some(now);
            }
        }
        let current = self.current();
        let empty = (Vec::new(), None);
        if self.emitted.as_ref().unwrap_or(&empty) == &current {
            return None;
        }
        if self
            .emitted_at
            .is_some_and(|t| now.saturating_duration_since(t) < EMIT_GAP)
        {
            return None;
        }
        self.emitted = Some(current.clone());
        self.emitted_at = Some(now);
        Some(current)
    }
}

#[cfg(test)]
#[allow(clippy::assert_is_empty, clippy::type_complexity)]
mod tests {
    use super::*;

    /// Feeds `level` every 20 ms from `from` for `ms`, polling after each packet; returns the
    /// emitted changes with their times.
    fn feed(
        room: &mut SpeakingRoom,
        who: &str,
        level: i8,
        from: Instant,
        ms: u64,
    ) -> Vec<(Instant, (Vec<String>, Option<String>))> {
        let mut out = Vec::new();
        let mut t = 0;
        while t < ms {
            let now = from + Duration::from_millis(t);
            room.packet(who, level, now);
            if let Some(change) = room.poll(now) {
                out.push((now, change));
            }
            t += 20;
        }
        out
    }

    #[test]
    fn speaking_starts_after_three_loud_packets_and_stops_after_400_ms() {
        let mut room = SpeakingRoom::default();
        let t0 = Instant::now();
        let loud = feed(&mut room, "a", -20, t0, 300);
        assert_eq!(loud.len(), 1, "{loud:?}");
        let (at, (set, active)) = &loud[0];
        assert_eq!(set, &vec!["a".to_owned()]);
        assert_eq!(active.as_deref(), Some("a"));
        assert_eq!(*at, t0 + Duration::from_millis(40), "the third loud packet");
        let quiet_from = t0 + Duration::from_millis(300);
        let quiet = feed(&mut room, "a", -127, quiet_from, 1500);
        assert_eq!(quiet.len(), 1, "{quiet:?}");
        let (at, (set, _)) = &quiet[0];
        assert!(set.is_empty());
        // Loud packets drop out of the window after 8 quiet ones (160 ms), then 400 ms.
        let stop = *at - quiet_from;
        assert!(stop >= Duration::from_millis(400), "{stop:?}");
        assert!(stop <= Duration::from_millis(600), "{stop:?}");
    }

    #[test]
    fn two_loud_packets_in_ten_are_not_speaking() {
        let mut room = SpeakingRoom::default();
        let t0 = Instant::now();
        for i in 0..40u64 {
            let level = if i % 5 == 0 { -10 } else { -90 };
            let now = t0 + Duration::from_millis(i * 20);
            room.packet("a", level, now);
            assert_eq!(room.poll(now), None, "packet {i}");
        }
        // -50 dBov exactly is not above the threshold.
        for i in 40..60u64 {
            let now = t0 + Duration::from_millis(i * 20);
            room.packet("a", -50, now);
            assert_eq!(room.poll(now), None, "packet {i}");
        }
    }

    #[test]
    fn a_speaker_without_packets_stops_too() {
        let mut room = SpeakingRoom::default();
        let t0 = Instant::now();
        assert!(!feed(&mut room, "a", -20, t0, 100).is_empty());
        // DTX: nothing more arrives.
        assert_eq!(room.poll(t0 + Duration::from_millis(300)), None);
        let (set, _) = room.poll(t0 + Duration::from_millis(600)).expect("stopped");
        assert!(set.is_empty());
    }

    #[test]
    fn silence_ends_speaking_at_once() {
        let mut room = SpeakingRoom::default();
        let t0 = Instant::now();
        assert!(!feed(&mut room, "a", -20, t0, 100).is_empty());
        room.silence("a");
        let (set, _) = room.poll(t0 + Duration::from_millis(400)).expect("change");
        assert!(set.is_empty());
        // Loud packets of a silenced participant start over from an empty window.
        room.packet("a", -20, t0 + Duration::from_millis(420));
        assert_eq!(room.poll(t0 + Duration::from_millis(420)), None);
    }

    #[test]
    fn changes_are_limited_to_five_per_second() {
        let mut room = SpeakingRoom::default();
        let t0 = Instant::now();
        assert!(!feed(&mut room, "a", -20, t0, 60).is_empty());
        let t1 = t0 + Duration::from_millis(60);
        // `b` starts 20 ms after the first emit: held back until 200 ms passed.
        let early = feed(&mut room, "b", -20, t1, 100);
        assert!(early.is_empty(), "{early:?}");
        let (set, _) = room.poll(t0 + Duration::from_millis(240)).expect("sent");
        assert_eq!(set, vec!["a".to_owned(), "b".to_owned()]);
    }

    #[test]
    fn the_active_speaker_is_the_loudest_and_holds_for_1_5_s() {
        let mut room = SpeakingRoom::default();
        let t0 = Instant::now();
        let mut last = None;
        // `a` at -30 dBov, `b` joins at -10 dBov 100 ms later; both keep talking.
        for i in 0..150u64 {
            let now = t0 + Duration::from_millis(i * 20);
            room.packet("a", -30, now);
            if i >= 5 {
                room.packet("b", -10, now);
            }
            if let Some((_, active)) = room.poll(now) {
                last = Some((now - t0, active));
            }
        }
        let (at, active) = last.expect("changes");
        assert_eq!(active.as_deref(), Some("b"));
        // `a` became active first (at 40 ms), so `b` may take over only 1.5 s later.
        assert!(at >= Duration::from_millis(1540), "{at:?}");
        assert_eq!(room.current().0, vec!["a".to_owned(), "b".to_owned()]);
    }

    #[test]
    fn a_leaving_active_speaker_is_replaced() {
        let mut room = SpeakingRoom::default();
        let t0 = Instant::now();
        assert!(!feed(&mut room, "a", -20, t0, 100).is_empty());
        room.remove("a");
        let (set, active) = room.poll(t0 + Duration::from_millis(400)).expect("change");
        assert!(set.is_empty());
        assert_eq!(active, None);
    }
}
