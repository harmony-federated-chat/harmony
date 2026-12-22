// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The voice state one host's gateway reports: who is in which room, who speaks, which DM
//! calls are live (harmony-voice §8.2). Fed by `voice.ready` and the `voice_state.*`,
//! `voice.speaking` and `call.*` dispatches; read by the application between events.

use std::collections::BTreeMap;

use serde_json::Value;

use super::model::{Call, Speaking, VoiceState};

/// What `voice.ready` said about this device (§8.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Readied {
    /// The device's own connection, if it has one.
    pub(crate) own: Option<VoiceState>,
}

#[derive(Debug, Default)]
pub(crate) struct VoiceCache {
    /// `channel_id` → `connection_id` → state.
    rooms: BTreeMap<String, BTreeMap<String, VoiceState>>,
    speaking: BTreeMap<String, Speaking>,
    calls: Vec<Call>,
    own: Option<String>,
    ready: bool,
}

fn id_of(call: &Call) -> &str {
    call["id"].as_str().unwrap_or_default()
}

impl VoiceCache {
    /// `voice.ready`: everything the device can view, replacing what the cache held (a fresh
    /// session's state is complete).
    #[cfg(test)]
    pub(crate) fn ready(&mut self, data: &Value) -> Readied {
        self.ready_keeping(data, None)
    }

    /// [`Self::ready`], except that the device's own connection `keep` stays when the
    /// snapshot lacks it: it joined after the snapshot was taken.
    pub(crate) fn ready_keeping(&mut self, data: &Value, keep: Option<&str>) -> Readied {
        let kept = keep
            .filter(|k| self.own.as_deref() == Some(*k))
            .and_then(|_| self.own());
        self.rooms.clear();
        self.speaking.clear();
        let states: Vec<VoiceState> =
            serde_json::from_value(data["voice_states"].clone()).unwrap_or_default();
        for state in states {
            self.insert(state);
        }
        self.calls = data["calls"].as_array().cloned().unwrap_or_default();
        let own: Option<VoiceState> = serde_json::from_value(data["self"].clone()).ok();
        if let Some(own) = &own {
            self.insert(own.clone());
        }
        self.own = own.as_ref().map(|s| s.connection_id.clone());
        if let (None, Some(kept)) = (&own, kept) {
            self.own = Some(kept.connection_id.clone());
            self.insert(kept);
        }
        self.ready = true;
        Readied { own }
    }

    /// A fresh gateway session opened (not a resume): readiness belonged to the old one, so a
    /// join waits for the new `voice.ready`. The cached rooms stay until it replaces them.
    pub(crate) const fn new_gateway_session(&mut self) {
        self.ready = false;
    }

    pub(crate) const fn is_ready(&self) -> bool {
        self.ready
    }

    fn insert(&mut self, state: VoiceState) {
        self.rooms
            .entry(state.channel_id.clone())
            .or_default()
            .insert(state.connection_id.clone(), state);
    }

    /// `voice_state.update`. Returns the state.
    pub(crate) fn update(&mut self, data: &Value) -> Option<VoiceState> {
        let state: VoiceState = serde_json::from_value(data.clone()).ok()?;
        if state.connection_id.is_empty() || state.channel_id.is_empty() {
            return None;
        }
        self.insert(state.clone());
        Some(state)
    }

    /// `voice_state.remove`. Returns the state that went, if the cache had it.
    pub(crate) fn remove(&mut self, data: &Value) -> Option<VoiceState> {
        let channel = data["channel_id"].as_str()?;
        let connection = data["connection_id"].as_str()?;
        let room = self.rooms.get_mut(channel)?;
        let gone = room.remove(connection);
        if room.is_empty() {
            self.rooms.remove(channel);
            self.speaking.remove(channel);
        }
        if self.own.as_deref() == Some(connection) {
            self.own = None;
        }
        gone
    }

    /// `voice.speaking`.
    pub(crate) fn set_speaking(&mut self, data: &Value) -> Option<Speaking> {
        let speaking: Speaking = serde_json::from_value(data.clone()).ok()?;
        self.speaking
            .insert(speaking.channel_id.clone(), speaking.clone());
        Some(speaking)
    }

    /// `call.create`, `call.update` and `call.end` (§3).
    pub(crate) fn call_event(&mut self, name: &str, call: &Value) {
        let id = id_of(call).to_owned();
        self.calls.retain(|c| id_of(c) != id);
        if name != "call.end" {
            self.calls.push(call.clone());
        }
    }

    /// This device joined as `state` (the answer to the join request).
    pub(crate) fn joined(&mut self, state: &VoiceState, participants: &[VoiceState]) {
        self.rooms.remove(&state.channel_id);
        for p in participants {
            self.insert(p.clone());
        }
        self.insert(state.clone());
        self.own = Some(state.connection_id.clone());
    }

    /// The participants of a room, in join order.
    pub(crate) fn room(&self, channel_id: &str) -> Vec<VoiceState> {
        let mut states: Vec<_> = self
            .rooms
            .get(channel_id)
            .map_or_else(Vec::new, |r| r.values().cloned().collect());
        states
            .sort_by(|a, b| (a.joined_at, &a.connection_id).cmp(&(b.joined_at, &b.connection_id)));
        states
    }

    /// Every room with at least one participant, as channel ids.
    pub(crate) fn busy_rooms(&self) -> Vec<String> {
        self.rooms.keys().cloned().collect()
    }

    pub(crate) fn speaking(&self, channel_id: &str) -> Option<Speaking> {
        self.speaking.get(channel_id).cloned()
    }

    pub(crate) fn calls(&self) -> Vec<Call> {
        self.calls.clone()
    }

    /// This device's own connection, if it has one.
    pub(crate) fn own(&self) -> Option<VoiceState> {
        let id = self.own.as_deref()?;
        self.rooms.values().find_map(|r| r.get(id).cloned())
    }

    #[cfg(test)]
    pub(crate) fn own_connection(&self) -> Option<&str> {
        self.own.as_deref()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::assert_is_empty)]

    use serde_json::json;

    use super::*;

    fn state(channel: &str, conn: &str, fid: &str, joined: u64) -> Value {
        json!({ "channel_id": channel, "community_id": "k1", "connection_id": conn, "fid": fid,
            "session_id": "s", "self_mute": false, "self_deaf": false, "server_mute": false,
            "server_deaf": false, "suppress": false, "camera": false, "screen": false,
            "screen_audio": false, "joined_at": joined, "verification": "currentVerified" })
    }

    #[test]
    fn ready_fills_the_cache_and_names_the_own_connection() {
        let mut c = VoiceCache::default();
        assert!(!c.is_ready());
        let own = state("c1", "x1", "me@a", 5);
        let r = c.ready(&json!({
            "voice_states": [state("c1", "x2", "bob@a", 9), state("c2", "x3", "eve@a", 1)],
            "calls": [{ "id": "k1" }], "self": own }));
        assert!(c.is_ready());
        assert_eq!(r.own.unwrap().connection_id, "x1");
        let room: Vec<_> = c.room("c1").into_iter().map(|s| s.connection_id).collect();
        assert_eq!(room, ["x1", "x2"], "in join order, own connection included");
        assert_eq!(c.busy_rooms(), ["c1", "c2"]);
        assert_eq!(c.calls().len(), 1);
        assert_eq!(c.own().unwrap().fid, "me@a");
    }

    #[test]
    fn a_new_gateway_session_makes_the_cache_wait_for_its_ready() {
        let mut c = VoiceCache::default();
        c.ready(&json!({ "voice_states": [state("c1", "x2", "bob@a", 9)], "calls": [] }));
        assert!(c.is_ready());
        c.new_gateway_session();
        assert!(!c.is_ready(), "a join waits for the new voice.ready");
        assert_eq!(
            c.room("c1").len(),
            1,
            "the rooms stay on screen until it comes"
        );
        c.ready(&json!({ "voice_states": [], "calls": [] }));
        assert!(c.is_ready());
    }

    #[test]
    fn a_ready_keeps_the_own_connection_that_joined_after_the_snapshot() {
        let mut c = VoiceCache::default();
        let own: VoiceState = serde_json::from_value(state("c1", "x1", "me@a", 5)).unwrap();
        c.joined(&own, &[]);
        c.ready_keeping(
            &json!({ "voice_states": [], "calls": [], "self": null }),
            Some("x1"),
        );
        assert_eq!(c.own().unwrap().connection_id, "x1");
        assert_eq!(c.room("c1").len(), 1);
        c.ready_keeping(
            &json!({ "voice_states": [], "calls": [], "self": null }),
            None,
        );
        assert!(c.own().is_none());
    }

    #[test]
    fn a_fresh_ready_replaces_everything() {
        let mut c = VoiceCache::default();
        c.ready(&json!({ "voice_states": [state("c1", "x2", "bob@a", 9)], "calls": [] }));
        c.set_speaking(&json!({ "channel_id": "c1", "speaking": ["x2"], "active": "x2" }));
        c.ready(&json!({ "voice_states": [], "calls": [], "self": null }));
        assert!(c.room("c1").is_empty());
        assert!(c.speaking("c1").is_none());
        assert!(c.own().is_none());
    }

    #[test]
    fn updates_replace_by_connection_and_removes_drop_it() {
        let mut c = VoiceCache::default();
        c.ready(&json!({ "voice_states": [], "calls": [] }));
        c.update(&state("c1", "x2", "bob@a", 9));
        let mut muted = state("c1", "x2", "bob@a", 9);
        muted["self_mute"] = json!(true);
        c.update(&muted);
        assert_eq!(c.room("c1").len(), 1);
        assert!(c.room("c1")[0].self_mute);
        let gone = c
            .remove(&json!({ "channel_id": "c1", "connection_id": "x2", "reason": "left" }))
            .unwrap();
        assert_eq!(gone.fid, "bob@a");
        assert!(c.room("c1").is_empty());
        assert!(
            c.remove(&json!({ "channel_id": "c1", "connection_id": "x2" }))
                .is_none()
        );
        assert!(c.update(&json!({ "nonsense": 1 })).is_none());
    }

    #[test]
    fn removing_the_own_connection_clears_it_and_the_speaking_set() {
        let mut c = VoiceCache::default();
        c.ready(&json!({ "voice_states": [], "calls": [], "self": state("c1", "x1", "me@a", 1) }));
        c.set_speaking(&json!({ "channel_id": "c1", "speaking": ["x1"], "active": null }));
        assert!(c.speaking("c1").is_some());
        c.remove(&json!({ "channel_id": "c1", "connection_id": "x1", "reason": "moved" }));
        assert!(c.own().is_none());
        assert!(c.own_connection().is_none());
        assert!(c.speaking("c1").is_none());
    }

    #[test]
    fn ready_calls_keep_their_muted_flag() {
        let mut c = VoiceCache::default();
        c.ready(&json!({ "voice_states": [], "calls": [{ "id": "k1", "muted": true }] }));
        assert_eq!(c.calls(), [json!({ "id": "k1", "muted": true })]);
    }

    #[test]
    fn calls_are_upserted_and_ended_ones_leave() {
        let mut c = VoiceCache::default();
        c.call_event("call.create", &json!({ "id": "k1", "ringing": ["a"] }));
        c.call_event("call.update", &json!({ "id": "k1", "ringing": [] }));
        assert_eq!(c.calls(), [json!({ "id": "k1", "ringing": [] })]);
        c.call_event("call.end", &json!({ "id": "k1", "ended_at": 5 }));
        assert!(c.calls().is_empty());
    }

    #[test]
    fn a_join_replaces_the_room_and_sets_the_own_connection() {
        let mut c = VoiceCache::default();
        c.update(&state("c1", "old", "bob@a", 1));
        let me: VoiceState = serde_json::from_value(state("c1", "x1", "me@a", 5)).unwrap();
        let bob: VoiceState = serde_json::from_value(state("c1", "x2", "bob@a", 2)).unwrap();
        c.joined(&me, &[bob]);
        let room: Vec<_> = c.room("c1").into_iter().map(|s| s.connection_id).collect();
        assert_eq!(room, ["x2", "x1"]);
        assert_eq!(c.own_connection(), Some("x1"));
    }
}
