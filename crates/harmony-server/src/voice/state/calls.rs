// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! DM and group-DM calls (harmony-voice §3): the live Call of a DM, ringing, declining, the
//! 60 s timeout, cancelling, the lone-participant end, call records and call pushes.
//!
//! A child module of `state` so it shares the one `Rooms` lock; as there, the lock is never
//! held across an `await`.

use std::{
    collections::{HashMap, HashSet},
    time::Instant,
};

use serde_json::{Value, json};

use super::{Inner, Rooms};
use crate::chat::{Caller, ChatError, access, now_ms};

/// A live call (§3.1). `participants` are derived from the room's connections.
pub(super) struct Call {
    id: String,
    channel_id: String,
    started_by: String,
    started_at: i64,
    ringing: Vec<String>,
    joined: Vec<String>,
    declined: Vec<String>,
    missed: Vec<String>,
    /// When each actor was last rung, and the epoch of that ring (stale timers do nothing).
    rung: HashMap<String, (Instant, u64)>,
    /// The sessions that got a `call` push, per actor: they get the matching `call_end`.
    pushed: HashMap<String, Vec<String>>,
    /// The epoch of the running lone-participant timer, if one runs. Timers also carry the
    /// call's id: a stale one of an earlier call in the same DM does nothing.
    lone: Option<u64>,
    counter: u64,
}

fn add(list: &mut Vec<String>, fid: &str) {
    if !list.iter().any(|f| f == fid) {
        list.push(fid.to_owned());
    }
}

fn remove(list: &mut Vec<String>, fid: &str) -> bool {
    let before = list.len();
    list.retain(|f| f != fid);
    list.len() != before
}

impl Call {
    fn ring(&mut self, fid: &str) -> u64 {
        // Rung again, the actor is no longer declined or missed (it could otherwise end up
        // `declined` and `joined`).
        remove(&mut self.declined, fid);
        remove(&mut self.missed, fid);
        add(&mut self.ringing, fid);
        self.counter += 1;
        self.rung
            .insert(fid.to_owned(), (Instant::now(), self.counter));
        self.counter
    }
}

/// The Call object (§3.1). An ended call has no participants.
fn value(rooms: &Rooms, call: &Call, ended_at: Option<i64>) -> Value {
    let mut conns: Vec<_> = rooms
        .conns
        .values()
        .filter(|c| c.state.channel_id == call.channel_id)
        .collect();
    conns.sort_by(|a, b| {
        (a.state.joined_at, &a.state.connection_id)
            .cmp(&(b.state.joined_at, &b.state.connection_id))
    });
    let mut participants = Vec::new();
    if ended_at.is_none() {
        for c in conns {
            add(&mut participants, &c.state.fid);
        }
    }
    json!({
        "id": call.id, "channel_id": call.channel_id, "started_by": call.started_by,
        "started_at": call.started_at, "ended_at": ended_at, "ringing": call.ringing,
        "participants": participants, "joined": call.joined, "declined": call.declined,
        "missed": call.missed,
    })
}

fn connected(rooms: &Rooms, channel_id: &str) -> HashSet<String> {
    rooms
        .conns
        .values()
        .filter(|c| c.state.channel_id == channel_id)
        .map(|c| c.state.fid.clone())
        .collect()
}

/// A stored call record: id, started by, started at, ended at, joined, declined, missed.
type RecordRow = (
    String,
    String,
    i64,
    i64,
    Vec<String>,
    Vec<String>,
    Vec<String>,
);

/// Body of `POST /channels/{cid}/call/ring`.
#[derive(serde::Deserialize)]
pub(crate) struct RingBody {
    fids: Option<Vec<String>>,
}

/// Query of `GET /channels/{cid}/calls`.
#[derive(serde::Deserialize)]
pub(crate) struct CallsQuery {
    after: Option<String>,
    limit: Option<i64>,
}

impl Inner {
    /// The devices of `fid` subscribed to `harmony-voice`.
    fn devices_of(&self, fid: &str) -> Vec<super::Device> {
        let mut devices: Vec<_> = self
            .rooms()
            .subs
            .keys()
            .filter(|(f, _)| f == fid)
            .cloned()
            .collect();
        devices.sort();
        devices
    }

    async fn send_to_actor(&self, fid: &str, name: &str, data: &Value) {
        for (fid, session) in self.devices_of(fid) {
            self.send(&fid, &session, name, data).await;
        }
    }

    fn live_value(&self, channel_id: &str) -> Option<Value> {
        let rooms = self.rooms();
        rooms.calls.get(channel_id).map(|c| value(&rooms, c, None))
    }

    /// `call.update` to the viewers of the DM.
    async fn call_update(&self, channel_id: &str) {
        if let Some(call) = self.live_value(channel_id) {
            self.to_viewers(channel_id, None, "call.update", &call)
                .await;
        }
    }

    /// A connection joined a DM channel (§3.2, §3.3): starts the call and rings, or joins the
    /// live one and stops the joiner's ringing. Returns the Call.
    pub(super) async fn call_joined(
        &self,
        fid: &str,
        channel_id: &str,
        recipients: &[String],
        ring: bool,
    ) -> Option<Value> {
        // An actor who blocked the starter is not rung, in a DM or a group DM (§3.2).
        let others: Vec<String> = if ring {
            let others: Vec<String> = recipients.iter().filter(|r| *r != fid).cloned().collect();
            let blockers = self.blockers(fid, &others).await;
            others
                .into_iter()
                .filter(|r| !blockers.contains(r))
                .collect()
        } else {
            Vec::new()
        };
        let (created, call, answered) = {
            let mut rooms = self.rooms();
            // A call is never created empty: the joiner's connection may have ended since the
            // join checked it (`call_left` found no call then).
            if !connected(&rooms, channel_id).contains(fid) {
                return None;
            }
            let mut answered = None;
            let created = !rooms.calls.contains_key(channel_id);
            if created {
                let mut call = Call {
                    id: crate::chat::ulid(),
                    channel_id: channel_id.to_owned(),
                    started_by: fid.to_owned(),
                    started_at: now_ms(),
                    ringing: Vec::new(),
                    joined: vec![fid.to_owned()],
                    declined: Vec::new(),
                    missed: Vec::new(),
                    rung: HashMap::new(),
                    pushed: HashMap::new(),
                    lone: None,
                    counter: 0,
                };
                for other in &others {
                    call.ring(other);
                }
                rooms.calls.insert(channel_id.to_owned(), call);
            } else if let Some(call) = rooms.calls.get_mut(channel_id) {
                add(&mut call.joined, fid);
                if remove(&mut call.ringing, fid) {
                    answered = Some(call.pushed.remove(fid).unwrap_or_default());
                }
            }
            let call = rooms
                .calls
                .get(channel_id)
                .map(|c| (c.id.clone(), value(&rooms, c, None)));
            let (id, call) = call.expect("the call exists");
            (created, (id, call), answered)
        };
        let (call_id, call) = call;
        if created {
            self.to_viewers(channel_id, None, "call.create", &call)
                .await;
            let ringing: Vec<String> = call["ringing"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|f| f.as_str().map(str::to_owned))
                .collect();
            for other in ringing {
                self.ring_actor(&call, &other).await;
            }
        } else {
            if let Some(pushed) = answered {
                self.ring_stopped(channel_id, &call_id, fid, "answered", pushed)
                    .await;
            }
            self.to_viewers(channel_id, None, "call.update", &call)
                .await;
        }
        self.lone_check(channel_id);
        Some(call)
    }

    /// The members of `fids` who have blocked `by` (§3.2).
    async fn blockers(&self, by: &str, fids: &[String]) -> HashSet<String> {
        if fids.is_empty() {
            return HashSet::new();
        }
        sqlx::query_scalar::<_, String>(
            "SELECT fid FROM chat_blocks WHERE blocked = $1 AND fid = ANY($2)",
        )
        .bind(by)
        .bind(fids)
        .fetch_all(self.chat.pool())
        .await
        .unwrap_or_default()
        .into_iter()
        .collect()
    }

    /// Whether `fid` is still being rung for the call `call_id`.
    fn is_ringing(&self, channel_id: &str, call_id: &str, fid: &str) -> bool {
        self.rooms()
            .calls
            .get(channel_id)
            .is_some_and(|c| c.id == call_id && c.ringing.iter().any(|f| f == fid))
    }

    /// Sends `call.ring` to the devices of `fid`, a push to those without a connection (unless
    /// the ring is muted), and starts the ring timeout.
    async fn ring_actor(&self, call: &Value, fid: &str) {
        let (Some(channel_id), Some(call_id)) = (call["channel_id"].as_str(), call["id"].as_str())
        else {
            return;
        };
        let muted = self.chat.call_muted(fid, channel_id).await;
        // The ring may have been answered, declined or cancelled while the DB was asked: no
        // ring then, and no push that nothing would end (§3.3).
        if !self.is_ringing(channel_id, call_id, fid) {
            return;
        }
        self.send_to_actor(fid, "call.ring", &json!({ "call": call, "muted": muted }))
            .await;
        if !muted {
            let sessions = self
                .chat
                .push_call(fid, "call", channel_id, call_id, None)
                .await;
            let mut late = Vec::new();
            {
                let mut rooms = self.rooms();
                let live = rooms
                    .calls
                    .get_mut(channel_id)
                    .filter(|c| c.id == call_id && c.ringing.iter().any(|f| f == fid));
                if let Some(live) = live {
                    let pushed = live.pushed.entry(fid.to_owned()).or_default();
                    for s in sessions {
                        if !pushed.contains(&s) {
                            pushed.push(s);
                        }
                    }
                } else {
                    late = sessions;
                }
            }
            // The ring stopped meanwhile: those devices get their `call_end` now.
            if !late.is_empty() {
                self.chat
                    .push_call(fid, "call_end", channel_id, call_id, Some(&late))
                    .await;
            }
        }
        if !self.is_ringing(channel_id, call_id, fid) {
            // The ring stopped while `call.ring` was on its way: it must not outlive its stop.
            self.send_to_actor(
                fid,
                "call.ring_stop",
                &json!({ "channel_id": channel_id, "call_id": call_id, "reason": "cancelled" }),
            )
            .await;
            return;
        }
        let epoch = self
            .rooms()
            .calls
            .get(channel_id)
            .and_then(|c| c.rung.get(fid))
            .map_or(0, |r| r.1);
        let (channel_id, call_id, fid) =
            (channel_id.to_owned(), call_id.to_owned(), fid.to_owned());
        self.after(self.settings.ring_timeout, move |me| async move {
            me.ring_timed_out(&channel_id, &call_id, &fid, epoch).await;
        });
    }

    /// `call.ring_stop` to the devices of `fid`, and `call_end` to those that got a push.
    async fn ring_stopped(
        &self,
        channel_id: &str,
        call_id: &str,
        fid: &str,
        reason: &str,
        pushed: Vec<String>,
    ) {
        self.send_to_actor(
            fid,
            "call.ring_stop",
            &json!({ "channel_id": channel_id, "call_id": call_id, "reason": reason }),
        )
        .await;
        if !pushed.is_empty() {
            self.chat
                .push_call(fid, "call_end", channel_id, call_id, Some(&pushed))
                .await;
        }
    }

    /// The ring of `fid` ran out (§3.3).
    async fn ring_timed_out(&self, channel_id: &str, call_id: &str, fid: &str, epoch: u64) {
        let (pushed, call_id, started_by) = {
            let mut rooms = self.rooms();
            let Some(call) = rooms.calls.get_mut(channel_id) else {
                return;
            };
            if call.id != call_id
                || call.rung.get(fid).is_none_or(|r| r.1 != epoch)
                || !remove(&mut call.ringing, fid)
            {
                return;
            }
            add(&mut call.missed, fid);
            (
                call.pushed.remove(fid).unwrap_or_default(),
                call.id.clone(),
                call.started_by.clone(),
            )
        };
        self.ring_stopped(channel_id, &call_id, fid, "timeout", pushed)
            .await;
        self.send_to_actor(
            fid,
            "call.missed",
            &json!({ "channel_id": channel_id, "call_id": call_id, "from": started_by }),
        )
        .await;
        self.call_update(channel_id).await;
        self.lone_check(channel_id);
    }

    /// Starts or stops the timer that ends a call with one participant and nobody ringing
    /// (§3.4).
    fn lone_check(&self, channel_id: &str) {
        let (epoch, call_id) = {
            let mut rooms = self.rooms();
            let count = connected(&rooms, channel_id).len();
            let Some(call) = rooms.calls.get_mut(channel_id) else {
                return;
            };
            if count == 1 && call.ringing.is_empty() {
                if call.lone.is_some() {
                    return;
                }
                call.counter += 1;
                call.lone = Some(call.counter);
                (call.counter, call.id.clone())
            } else {
                call.lone = None;
                return;
            }
        };
        let channel_id = channel_id.to_owned();
        self.after(self.settings.lone_timeout, move |me| async move {
            let id = {
                let rooms = me.rooms();
                let lone = rooms
                    .calls
                    .get(&channel_id)
                    .is_some_and(|c| c.id == call_id && c.lone == Some(epoch));
                rooms
                    .conns
                    .iter()
                    .find(|(_, c)| c.state.channel_id == channel_id)
                    .map(|(id, _)| id.clone())
                    .filter(|_| lone)
            };
            if let Some(id) = id {
                me.end(&id, "call_ended", None, None).await;
            }
        });
    }

    /// A connection left a DM channel (`end`): the call goes on, or ends when it was the last
    /// one, which cancels the ringing (§3.3, §3.4).
    pub(super) async fn call_left(&self, channel_id: &str) {
        let ended = {
            let mut rooms = self.rooms();
            if !rooms.calls.contains_key(channel_id) {
                return;
            }
            if connected(&rooms, channel_id).is_empty() {
                let mut call = rooms.calls.remove(channel_id).expect("checked above");
                let cancelled: Vec<(String, Vec<String>)> = std::mem::take(&mut call.ringing)
                    .into_iter()
                    .map(|f| {
                        let pushed = call.pushed.remove(&f).unwrap_or_default();
                        (f, pushed)
                    })
                    .collect();
                for (f, _) in &cancelled {
                    add(&mut call.missed, f);
                }
                let ended_at = now_ms();
                let v = value(&rooms, &call, Some(ended_at));
                Some((call, cancelled, ended_at, v))
            } else {
                None
            }
        };
        let Some((call, cancelled, ended_at, v)) = ended else {
            self.call_update(channel_id).await;
            self.lone_check(channel_id);
            return;
        };
        for (fid, pushed) in cancelled {
            self.ring_stopped(channel_id, &call.id, &fid, "cancelled", pushed)
                .await;
            self.send_to_actor(
                &fid,
                "call.missed",
                &json!({ "channel_id": channel_id, "call_id": call.id, "from": call.started_by }),
            )
            .await;
        }
        self.record_call(&call, ended_at).await;
        self.to_viewers(channel_id, None, "call.end", &v).await;
    }

    /// Stores the ended call and drops records past the retention (§3.4).
    async fn record_call(&self, call: &Call, ended_at: i64) {
        let pool = self.chat.pool();
        let stored = sqlx::query(
            "INSERT INTO voice_calls (id, channel_id, started_by, started_at, ended_at, joined, \
             declined, missed) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING",
        )
        .bind(&call.id)
        .bind(&call.channel_id)
        .bind(&call.started_by)
        .bind(call.started_at)
        .bind(ended_at)
        .bind(&call.joined)
        .bind(&call.declined)
        .bind(&call.missed)
        .execute(pool)
        .await;
        if let Err(err) = stored {
            tracing::warn!(%err, "storing a call record failed");
        }
        let keep = i64::try_from(self.settings.call_retention.as_millis()).unwrap_or(i64::MAX);
        let _ = sqlx::query("DELETE FROM voice_calls WHERE ended_at < $1")
            .bind(ended_at.saturating_sub(keep))
            .execute(pool)
            .await;
    }

    /// The live calls of the DMs `fid` takes part in, for `voice.ready` (§8.2).
    pub(super) async fn ready_calls(&self, fid: &str) -> Vec<Value> {
        let all: Vec<(String, Value)> = {
            let rooms = self.rooms();
            rooms
                .calls
                .iter()
                .map(|(ch, c)| (ch.clone(), value(&rooms, c, None)))
                .collect()
        };
        let mut out = Vec::new();
        for (channel_id, call) in all {
            let recipients = access::dm_recipients(self.chat.pool(), &channel_id)
                .await
                .unwrap_or_default();
            if recipients.iter().any(|r| r == fid) {
                // `muted` as `call.ring` carries it, for a ring restored after a reconnect.
                let mut call = call;
                call["muted"] = json!(self.chat.call_muted(fid, &channel_id).await);
                out.push(call);
            }
        }
        out.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
        out
    }

    async fn dm_access(
        &self,
        caller: &Caller,
        channel_id: &str,
    ) -> Result<access::ChannelAccess, ChatError> {
        let access = access::channel_access(&self.chat, &caller.fid, channel_id).await?;
        if !matches!(access.channel.kind.as_str(), "dm" | "group_dm") {
            return Err(ChatError::not_found());
        }
        Ok(access)
    }

    /// `GET /channels/{cid}/call`.
    pub(crate) async fn call_get(
        &self,
        caller: &Caller,
        channel_id: &str,
    ) -> Result<Value, ChatError> {
        self.dm_access(caller, channel_id).await?;
        self.live_value(channel_id).ok_or_else(ChatError::not_found)
    }

    /// `POST /channels/{cid}/call/decline` (§3.3).
    pub(crate) async fn call_decline(
        &self,
        caller: &Caller,
        channel_id: &str,
    ) -> Result<(), ChatError> {
        self.dm_access(caller, channel_id).await?;
        let (pushed, call_id) = {
            let mut rooms = self.rooms();
            let call = rooms
                .calls
                .get_mut(channel_id)
                .ok_or_else(ChatError::not_found)?;
            if !remove(&mut call.ringing, &caller.fid) {
                return Err(ChatError::not_found());
            }
            add(&mut call.declined, &caller.fid);
            (
                call.pushed.remove(&caller.fid).unwrap_or_default(),
                call.id.clone(),
            )
        };
        self.ring_stopped(channel_id, &call_id, &caller.fid, "declined", pushed)
            .await;
        self.call_update(channel_id).await;
        self.lone_check(channel_id);
        Ok(())
    }

    /// `POST /channels/{cid}/call/ring` (§3.2).
    pub(crate) async fn call_ring(
        &self,
        caller: &Caller,
        channel_id: &str,
        body: RingBody,
    ) -> Result<Value, ChatError> {
        let access = self.dm_access(caller, channel_id).await?;
        let recipients = &access.recipients;
        let wanted: Vec<String> = match body.fids {
            Some(fids) => {
                if let Some(bad) = fids.iter().find(|f| !recipients.contains(f)) {
                    return Err(ChatError::validation(
                        "fids",
                        format!("{bad} is not a participant of the DM"),
                    ));
                }
                fids
            }
            None => recipients.clone(),
        };
        // An actor who blocked the caller is not rung, in a DM or a group DM (§3.2).
        let blockers = self.blockers(&caller.fid, &wanted).await;
        let wanted: Vec<String> = wanted
            .into_iter()
            .filter(|f| !blockers.contains(f))
            .collect();
        let interval = self.settings.ring_interval;
        let decline_interval = self.settings.decline_ring_interval;
        let (call, rung, limited) = {
            let mut rooms = self.rooms();
            let here = connected(&rooms, channel_id);
            if !here.contains(&caller.fid) {
                return Err(ChatError::missing_permission("call"));
            }
            let call = rooms
                .calls
                .get_mut(channel_id)
                .ok_or_else(ChatError::not_found)?;
            let mut rung = Vec::new();
            let mut limited = None;
            let mut seen = HashSet::new();
            for fid in wanted
                .iter()
                .filter(|f| !here.contains(*f) && seen.insert((*f).clone()))
            {
                // A decliner is rung again less often than the others (§3.2).
                let every = if call.declined.contains(fid) {
                    decline_interval
                } else {
                    interval
                };
                let wait = call
                    .rung
                    .get(fid)
                    .and_then(|(at, _)| every.checked_sub(at.elapsed()));
                match wait {
                    Some(wait) => limited = Some(limited.unwrap_or(wait).min(wait)),
                    None => {
                        call.ring(fid);
                        rung.push(fid.clone());
                    }
                }
            }
            let v = rooms.calls.get(channel_id).map(|c| value(&rooms, c, None));
            (v.expect("the call exists"), rung, limited)
        };
        if rung.is_empty()
            && let Some(wait) = limited
        {
            return Err(ChatError::rate_limited(wait.as_secs() + 1));
        }
        for fid in &rung {
            self.ring_actor(&call, fid).await;
        }
        if !rung.is_empty() {
            self.call_update(channel_id).await;
            self.lone_check(channel_id);
        }
        Ok(self.live_value(channel_id).unwrap_or(call))
    }

    /// `GET /channels/{cid}/calls`: ended calls, newest first (§3.4).
    pub(crate) async fn calls_list(
        &self,
        caller: &Caller,
        channel_id: &str,
        query: CallsQuery,
    ) -> Result<Value, ChatError> {
        self.dm_access(caller, channel_id).await?;
        let limit = query.limit.unwrap_or(50).clamp(1, 100);
        let rows: Vec<RecordRow> = sqlx::query_as(
            "SELECT id, started_by, started_at, ended_at, joined, declined, missed \
                 FROM voice_calls WHERE channel_id = $1 AND ($2::text IS NULL OR (started_at, id) \
                 < (SELECT started_at, id FROM voice_calls WHERE id = $2)) \
                 ORDER BY started_at DESC, id DESC LIMIT $3",
        )
        .bind(channel_id)
        .bind(&query.after)
        .bind(limit + 1)
        .fetch_all(self.chat.pool())
        .await?;
        let more = i64::try_from(rows.len()).unwrap_or(i64::MAX) > limit;
        let items: Vec<Value> = rows
            .into_iter()
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .map(
                |(id, started_by, started_at, ended_at, joined, declined, missed)| {
                    json!({
                        "id": id, "channel_id": channel_id, "started_by": started_by,
                        "started_at": started_at, "ended_at": ended_at, "ringing": [],
                        "participants": [], "joined": joined, "declined": declined,
                        "missed": missed,
                    })
                },
            )
            .collect();
        let next = if more {
            items
                .last()
                .and_then(|c| c["id"].as_str().map(str::to_owned))
        } else {
            None
        };
        Ok(json!({ "items": items, "next": next }))
    }
}
