// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Rooms, connections and voice state (harmony-voice §2), the gateway subscriptions they are
//! bound to (§2.3, §4.7), moderation (§2.5) and the routing of signalling between devices and
//! the [`Sfu`] (§4.2).
//!
//! Everything but server mute and deafen lives in memory: a connection belongs to a gateway
//! connection, so it cannot outlive a restart. One lock guards it; it is never held across an
//! `await`, so the SFU may call back from inside any call.

use std::{
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex, MutexGuard, Weak},
    time::{Duration, Instant},
};

use harmony_core::gateway::ContinuityProfile;
use serde::Serialize;
use serde_json::{Value, json};

use super::{
    VoiceServices, VoiceSettings,
    events::VoiceEvents,
    sdp,
    sfu::{
        Enforcement, Sfu, SfuError, SfuEvent, SfuEventHandler, SfuParticipant, SfuSink, TrackKind,
    },
};
use crate::{
    chat::{
        Caller, ChatCode, ChatError, ChatEvent, ChatState, ViewHooks, access, audit, members,
        moderation, now_ms, perms, scope, ulid,
    },
    gateway::BoxFuture,
};

/// A participant's state (§2.2), as sent to clients.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct VoiceState {
    channel_id: String,
    community_id: Option<String>,
    connection_id: String,
    fid: String,
    session_id: String,
    self_mute: bool,
    self_deaf: bool,
    server_mute: bool,
    server_deaf: bool,
    suppress: bool,
    camera: bool,
    screen: bool,
    screen_audio: bool,
    joined_at: i64,
    verification: &'static str,
}

/// One connection (§1.3).
struct Conn {
    state: VoiceState,
    /// `VIDEO` in the channel (§2.5).
    video: bool,
    /// ICE and DTLS are up (§2.3, §4.7).
    connected: bool,
    /// Bumped on every connected/disconnected change, so a stale timer does nothing.
    media_epoch: u64,
    /// The `seq` of the host's outstanding offer (glare, §4.2 rule 4).
    host_offer: Option<u64>,
    /// The last client offer answered, `seq` and answer: a client that sends it again (its
    /// answer was lost) gets the same answer again (§4.2 rule 4).
    answered: Option<(u64, String)>,
    /// When the recent signalling commands came (§4.2 rule 7).
    signals: VecDeque<Instant>,
}

impl Conn {
    const fn enforcement(&self) -> Enforcement {
        let s = &self.state;
        Enforcement {
            send_audio: !(s.self_mute || s.server_mute || s.suppress),
            send_screen_audio: !(s.server_mute || s.suppress),
            receive_audio: !s.server_deaf,
            video: self.video,
        }
    }
}

/// A device's `harmony-voice` subscription.
struct Sub {
    /// Its gateway connection is up.
    attached: bool,
    /// Bumped on every attach and detach, so a stale timer does nothing.
    epoch: u64,
    /// The newest subscription run (see [`Voice::subscribed`]); only it sends `voice.ready`.
    /// Not the `epoch`, which a resume or a detach bumps too.
    run: u64,
    /// `voice.ready` was sent: until then every other event waits in `pending`, so ready is
    /// the first voice event of the subscription (§8.1).
    ready: bool,
    pending: Vec<(String, Value)>,
}

impl Sub {
    const fn new(ready: bool) -> Self {
        Self {
            attached: true,
            epoch: 0,
            run: 0,
            ready,
            pending: Vec::new(),
        }
    }
}

type Device = (String, String);

mod calls;
pub(crate) use calls::{CallsQuery, RingBody};

#[derive(Default)]
struct Rooms {
    conns: HashMap<String, Conn>,
    subs: HashMap<Device, Sub>,
    /// Moves granted (§2.5): `(fid, channel)` may join without `CONNECT` until then.
    moves: HashMap<Device, Instant>,
    /// Devices whose session is in the baseline profile: no voice gateway service (§9.2).
    baseline: HashSet<Device>,
    /// The live DM calls, by channel (§3).
    calls: HashMap<String, calls::Call>,
}

pub(crate) struct Inner {
    me: Weak<Inner>,
    chat: ChatState,
    events: Arc<dyn VoiceEvents>,
    sfu: Arc<dyn Sfu>,
    settings: VoiceSettings,
    ice_limiter: super::turn::IceLimiter,
    rooms: Mutex<Rooms>,
    /// Orders [`Inner::view_gained`] against what viewers are sent: it holds this for
    /// writing from its snapshot until that has gone out, so a `voice_state.remove` or a
    /// newer update cannot get in front of it and leave a ghost in the room.
    order: tokio::sync::RwLock<()>,
    /// The per-member locks of [`Inner::flag_lock`]; an entry exists only while somebody
    /// holds or waits for the lock.
    flag_locks: Mutex<HashMap<Device, Arc<tokio::sync::Mutex<()>>>>,
    /// Numbers the subscription runs of every device.
    next_run: std::sync::atomic::AtomicU64,
    #[cfg(feature = "test-hooks")]
    pub(crate) gates: super::gates::Gates,
}

/// The lock of one community member's server mute and deafen (see [`Inner::flag_lock`]).
struct FlagGuard {
    inner: Weak<Inner>,
    key: Device,
    lock: Arc<tokio::sync::Mutex<()>>,
    guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Drop for FlagGuard {
    fn drop(&mut self) {
        drop(self.guard.take());
        let Some(inner) = self.inner.upgrade() else {
            return;
        };
        let mut locks = inner
            .flag_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Ours and the map's: nobody else waits (waiters clone under the map's lock).
        if Arc::strong_count(&self.lock) == 2 {
            locks.remove(&self.key);
        }
    }
}

/// The voice extension's state. Cheap to clone.
#[derive(Clone)]
pub(crate) struct Voice(Arc<Inner>);

impl std::ops::Deref for Voice {
    type Target = Inner;

    fn deref(&self) -> &Inner {
        &self.0
    }
}

/// The voice state's end of [`ViewHooks`]; weak, since the state holds the chat state.
struct Views(Weak<Inner>);

impl ViewHooks for Views {
    fn view_gained<'a>(&'a self, fids: &'a [String], event: &'a ChatEvent) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if let Some(voice) = self.0.upgrade() {
                voice.view_gained(fids, event).await;
            }
        })
    }
}

/// Body of `POST /channels/{cid}/voice`.
#[derive(serde::Deserialize)]
pub(crate) struct JoinBody {
    #[serde(default)]
    self_mute: bool,
    #[serde(default)]
    self_deaf: bool,
    /// Ringing in DMs (§3.2); default true.
    ring: Option<bool>,
}

/// Body of `PATCH /channels/{cid}/voice/me`.
#[derive(serde::Deserialize)]
pub(crate) struct SelfBody {
    self_mute: Option<bool>,
    self_deaf: Option<bool>,
}

/// Body of the moderation routes.
#[derive(serde::Deserialize)]
pub(crate) struct ModerateBody {
    server_mute: Option<bool>,
    server_deaf: Option<bool>,
    #[serde(default, deserialize_with = "crate::chat::util::double_option")]
    channel_id: Option<Option<String>>,
}

fn sfu_error(err: SfuError) -> ChatError {
    match err {
        SfuError::Invalid(reason) => ChatError::new(
            ChatCode::ValidationFailed,
            "the media server refused the SDP",
        )
        .with("reason", reason),
        SfuError::UnknownConnection => ChatError::not_found(),
        SfuError::Unavailable(message) => ChatError::new(ChatCode::Unavailable, message),
        SfuError::HostOfferOutstanding => {
            ChatError::new(ChatCode::Unavailable, "a host offer is outstanding")
        }
    }
}

fn invalid_offer(reason: impl Into<String>) -> ChatError {
    ChatError::new(ChatCode::ValidationFailed, "the offer cannot be accepted")
        .with("reason", reason.into())
}

fn text<'a>(data: &'a Value, field: &str) -> Result<&'a str, ChatError> {
    data.get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| ChatError::validation(field, "required string"))
}

fn seq(data: &Value) -> Result<u64, ChatError> {
    data.get("seq")
        .and_then(Value::as_u64)
        .ok_or_else(|| ChatError::validation("seq", "required number"))
}

/// The stored server mute and deafen of a member (§2.2).
async fn stored(
    chat: &ChatState,
    community_id: &str,
    fid: &str,
) -> Result<(bool, bool), ChatError> {
    Ok(sqlx::query_as::<_, (bool, bool)>(
        "SELECT server_mute, server_deaf FROM voice_member_states WHERE community_id = $1 AND fid = $2",
    )
    .bind(community_id)
    .bind(fid)
    .fetch_optional(chat.pool())
    .await?
    .unwrap_or((false, false)))
}

impl Voice {
    pub(crate) fn new(chat: ChatState, services: VoiceServices) -> Self {
        let inner = Arc::new_cyclic(|me| Inner {
            me: me.clone(),
            chat,
            events: services.events,
            sfu: services.sfu,
            ice_limiter: super::turn::IceLimiter::new(
                services.settings.ice_limit.0,
                services.settings.ice_limit.1,
            ),
            settings: services.settings,
            rooms: Mutex::default(),
            order: tokio::sync::RwLock::default(),
            flag_locks: Mutex::default(),
            next_run: std::sync::atomic::AtomicU64::new(1),
            #[cfg(feature = "test-hooks")]
            gates: super::gates::Gates::default(),
        });
        let sink = SfuSink::default();
        let handler: Weak<dyn SfuEventHandler> = Arc::downgrade(&inner) as Weak<Inner>;
        sink.connect(handler);
        inner.sfu.attach(sink);
        inner
            .chat
            .set_view_hooks(Arc::new(Views(Arc::downgrade(&inner))));
        if tokio::runtime::Handle::try_current().is_ok() {
            let weak = Arc::downgrade(&inner);
            let period = inner.settings.recheck_period;
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(period).await;
                    let Some(inner) = weak.upgrade() else {
                        break;
                    };
                    inner.recheck().await;
                }
            });
        }
        Self(inner)
    }
}

impl Inner {
    /// The lock that covers storing a member's server mute and deafen and applying them to
    /// the member's live connections, so live and stored cannot end up different. A join
    /// takes it to read the flags again once its connection exists. Nothing held under it
    /// takes it again.
    async fn flag_lock(&self, community_id: &str, fid: &str) -> FlagGuard {
        let key = (community_id.to_owned(), fid.to_owned());
        let lock = Arc::clone(
            self.flag_locks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .entry(key.clone())
                .or_default(),
        );
        let guard = Arc::clone(&lock).lock_owned().await;
        FlagGuard {
            inner: self.me.clone(),
            key,
            lock,
            guard: Some(guard),
        }
    }

    /// Holds the code that reaches the point `_point` until a test lets it go.
    #[cfg(feature = "test-hooks")]
    async fn gate(&self, point: &'static str) {
        self.gates.pass(point).await;
    }

    #[cfg(not(feature = "test-hooks"))]
    #[allow(clippy::unused_async)]
    async fn gate(&self, _point: &'static str) {}

    pub(crate) const fn chat(&self) -> &ChatState {
        &self.chat
    }

    fn rooms(&self) -> MutexGuard<'_, Rooms> {
        self.rooms
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn with_conn<R>(&self, id: &str, f: impl FnOnce(&mut Conn) -> R) -> Option<R> {
        self.rooms().conns.get_mut(id).map(f)
    }

    /// Runs `task` after `wait`, if there is a runtime and the state still exists.
    fn after<F, Fut>(&self, wait: Duration, task: F)
    where
        F: FnOnce(Arc<Self>) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let Some(me) = self.me.upgrade() else {
            return;
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::spawn(async move {
                tokio::time::sleep(wait).await;
                task(me).await;
            });
        }
    }

    // ---- delivery ----

    async fn send(&self, fid: &str, session: &str, name: &str, data: &Value) {
        {
            let mut rooms = self.rooms();
            if let Some(sub) = rooms
                .subs
                .get_mut(&(fid.to_owned(), session.to_owned()))
                .filter(|s| !s.ready)
            {
                sub.pending.push((name.to_owned(), data.clone()));
                return;
            }
        }
        self.events.to_session(fid, session, name, data).await;
    }

    /// Subscribed devices of the actors who can view the channel; after a deletion, of every
    /// member of its community.
    async fn viewer_devices(&self, channel_id: &str, community_id: Option<&str>) -> Vec<Device> {
        if self.rooms().subs.is_empty() {
            return Vec::new();
        }
        let pool = self.chat.pool();
        let fids = match access::channel(pool, channel_id).await {
            Ok(Some(channel)) => access::channel_viewers(&self.chat, &channel)
                .await
                .unwrap_or_default(),
            _ => match community_id {
                Some(id) => access::member_fids(&self.chat, id)
                    .await
                    .unwrap_or_default(),
                None => Vec::new(),
            },
        };
        let mut devices: Vec<Device> = self
            .rooms()
            .subs
            .keys()
            .filter(|(fid, _)| fids.contains(fid))
            .cloned()
            .collect();
        devices.sort();
        devices
    }

    async fn to_viewers(
        &self,
        channel_id: &str,
        community_id: Option<&str>,
        name: &str,
        data: &Value,
    ) {
        let _order = self.order.read().await;
        for (fid, session) in self.viewer_devices(channel_id, community_id).await {
            self.send(&fid, &session, name, data).await;
        }
    }

    /// The actors were sent a community or a channel (`event`): their subscribed devices
    /// hear who is in its voice channels, which `voice.ready` could not tell them then.
    async fn view_gained(&self, fids: &[String], event: &ChatEvent) {
        let community = event.name == "community.create";
        let id = if community {
            &event.data["community"]["id"]
        } else {
            &event.data["id"]
        };
        let Some(id) = id.as_str() else {
            return;
        };
        let in_scope = |s: &VoiceState| {
            if community {
                s.community_id.as_deref() == Some(id)
            } else {
                s.channel_id == id
            }
        };
        let channels: BTreeSet<String> = self
            .rooms()
            .conns
            .values()
            .filter(|c| in_scope(&c.state))
            .map(|c| c.state.channel_id.clone())
            .collect();
        if channels.is_empty() {
            return;
        }
        for fid in fids {
            let devices: Vec<Device> = self
                .rooms()
                .subs
                .keys()
                .filter(|(f, _)| f == fid)
                .cloned()
                .collect();
            if devices.is_empty() {
                continue;
            }
            let mut visible = HashSet::new();
            for channel in &channels {
                if access::channel_access(&self.chat, fid, channel)
                    .await
                    .is_ok()
                {
                    visible.insert(channel.as_str());
                }
            }
            let _order = self.order.write().await;
            let mut states: Vec<VoiceState> = self
                .rooms()
                .conns
                .values()
                .filter(|c| visible.contains(c.state.channel_id.as_str()))
                .map(|c| c.state.clone())
                .collect();
            states.sort_by(|a, b| a.connection_id.cmp(&b.connection_id));
            for state in states {
                for (fid, session) in &devices {
                    self.send(fid, session, "voice_state.update", &json!(state))
                        .await;
                }
            }
        }
    }

    // ---- gateway ----

    /// The device subscribed. Each call is a run with its own number: only the newest run
    /// sends `voice.ready`, flushes what was held meanwhile and sets the flag. An older run
    /// stops where it finds a newer one; what was held stays for the newer run, whose
    /// snapshot is the later one.
    pub(crate) async fn subscribed(&self, fid: &str, session: &str) {
        let device = (fid.to_owned(), session.to_owned());
        let run = self
            .next_run
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        {
            let mut rooms = self.rooms();
            if rooms.baseline.contains(&device) {
                return;
            }
            let sub = rooms
                .subs
                .entry(device.clone())
                .or_insert_with(|| Sub::new(false));
            sub.attached = true;
            sub.ready = false;
            sub.epoch += 1;
            sub.run = run;
        }
        let ready = self.ready(fid, session).await;
        self.gate("ready_built").await;
        if !self.is_run(&device, run) {
            return;
        }
        self.events
            .to_session(fid, session, "voice.ready", &ready)
            .await;
        // What happened while ready was built follows it, in order. The snapshot may be older
        // than some of it; the events bring the client to the same state.
        loop {
            let batch = {
                let mut rooms = self.rooms();
                let Some(sub) = rooms.subs.get_mut(&device).filter(|s| s.run == run) else {
                    return;
                };
                if sub.pending.is_empty() {
                    sub.ready = true;
                    break;
                }
                std::mem::take(&mut sub.pending)
            };
            for (name, data) in batch {
                self.events.to_session(fid, session, &name, &data).await;
            }
        }
        // A new gateway connection of the device within the grace keeps its connections: what
        // was queued for the old one is gone, so the SFU resends the tracks and its
        // outstanding offer like after a resume (V1r4).
        for id in self.device_conns(fid, session) {
            self.resync(&id).await;
        }
    }

    /// Whether `run` is still the device's newest subscription run.
    fn is_run(&self, device: &Device, run: u64) -> bool {
        self.rooms().subs.get(device).is_some_and(|s| s.run == run)
    }

    pub(crate) async fn unsubscribed(&self, fid: &str, session: &str) {
        self.rooms()
            .subs
            .remove(&(fid.to_owned(), session.to_owned()));
        self.end_device(fid, session, "disconnected").await;
    }

    pub(crate) async fn retired(&self, fid: &str, session: &str) {
        {
            let mut rooms = self.rooms();
            let device = (fid.to_owned(), session.to_owned());
            rooms.subs.remove(&device);
            rooms.baseline.remove(&device);
        }
        self.end_device(fid, session, "permission").await;
    }

    /// The gateway connection closed: the room connection ends unless it resumes in time.
    pub(crate) fn detached(&self, fid: &str, session: &str) {
        let key = (fid.to_owned(), session.to_owned());
        let epoch = {
            let mut rooms = self.rooms();
            let Some(sub) = rooms.subs.get_mut(&key) else {
                return;
            };
            sub.attached = false;
            sub.epoch += 1;
            sub.epoch
        };
        // Resends of a host offer while the device is away do not count (§4.2 rule 4).
        for id in self.device_conns(&key.0, &key.1) {
            self.sfu.detached(&id);
        }
        self.after(self.settings.gateway_grace, move |me| async move {
            let lost = me
                .rooms()
                .subs
                .get(&key)
                .is_some_and(|s| !s.attached && s.epoch == epoch);
            if lost {
                me.end_device(&key.0, &key.1, "timeout").await;
            }
        });
    }

    /// The device resumed: its connections stay, and the SFU resends their `rtc.tracks` and
    /// the rooms' `voice.speaking` (§8.4).
    pub(crate) async fn resumed(&self, fid: &str, session: &str) {
        {
            let mut rooms = self.rooms();
            // A baseline session has no voice service, also after a resume (§9.2).
            if rooms
                .baseline
                .contains(&(fid.to_owned(), session.to_owned()))
            {
                return;
            }
            let sub = rooms
                .subs
                .entry((fid.to_owned(), session.to_owned()))
                .or_insert_with(|| Sub::new(true));
            sub.attached = true;
            sub.epoch += 1;
        }
        for id in self.device_conns(fid, session) {
            self.resync(&id).await;
        }
    }

    /// After a resume or a new gateway connection of the device: the stored answer to its last
    /// offer goes first, so a client whose answer was lost completes its offer instead of
    /// rolling it back for the host's, which the SFU then sends again with the tracks (§8.4).
    async fn resync(&self, id: &str) {
        let answered = self
            .with_conn(id, |c| {
                let device = (c.state.fid.clone(), c.state.session_id.clone());
                c.answered.clone().map(|a| (device, a))
            })
            .flatten();
        if let Some(((fid, session), (seq, answer))) = answered {
            let data = json!({ "connection_id": id, "sdp": answer, "seq": seq });
            self.send(&fid, &session, "rtc.answer", &data).await;
        }
        self.sfu.resync(id).await;
    }

    /// The session's continuity profile changed (§9.2). Restricted and baseline sessions
    /// cannot be in a room (ended with `permission`); baseline gets no voice service. The
    /// availability profile marks the connection `degradedContinuity`, normal rules
    /// `currentVerified` again.
    pub(crate) async fn continuity_changed(
        &self,
        fid: &str,
        session: &str,
        profile: Option<ContinuityProfile>,
    ) {
        let device = (fid.to_owned(), session.to_owned());
        {
            let mut rooms = self.rooms();
            if profile == Some(ContinuityProfile::Baseline) {
                rooms.baseline.insert(device.clone());
                rooms.subs.remove(&device);
            } else {
                rooms.baseline.remove(&device);
            }
        }
        match profile {
            Some(ContinuityProfile::Restricted | ContinuityProfile::Baseline) => {
                self.end_device(fid, session, "permission").await;
            }
            other => {
                let verification = if other.is_some() {
                    "degradedContinuity"
                } else {
                    "currentVerified"
                };
                for id in self.device_conns(fid, session) {
                    // Only a real change is told to the room: every identify announces.
                    let differs = self
                        .with_conn(&id, |c| c.state.verification != verification)
                        .unwrap_or(false);
                    if differs {
                        self.change(&id, true, |c| c.state.verification = verification)
                            .await;
                    }
                }
            }
        }
    }

    /// `voice.ready` (§8.2): every connection in a channel the device can view.
    async fn ready(&self, fid: &str, session: &str) -> Value {
        let mut states: Vec<VoiceState> = self
            .rooms()
            .conns
            .values()
            .map(|c| c.state.clone())
            .collect();
        states.sort_by(|a, b| a.connection_id.cmp(&b.connection_id));
        let own = states
            .iter()
            .find(|s| s.fid == fid && s.session_id == session)
            .cloned();
        let mut visible: HashMap<String, bool> = HashMap::new();
        let mut items = Vec::new();
        for state in states {
            let can_view = match visible.get(&state.channel_id) {
                Some(v) => *v,
                None => {
                    let v = access::channel_access(&self.chat, fid, &state.channel_id)
                        .await
                        .is_ok();
                    visible.insert(state.channel_id.clone(), v);
                    v
                }
            };
            if can_view {
                items.push(state);
            }
        }
        json!({ "voice_states": items, "calls": self.ready_calls(fid).await, "self": own })
    }

    // ---- connections ----

    fn device_conns(&self, fid: &str, session: &str) -> Vec<String> {
        self.rooms()
            .conns
            .iter()
            .filter(|(_, c)| c.state.fid == fid && c.state.session_id == session)
            .map(|(id, _)| id.clone())
            .collect()
    }

    async fn end_device(&self, fid: &str, session: &str, reason: &str) {
        for id in self.device_conns(fid, session) {
            self.end(&id, reason, None, None).await;
        }
    }

    /// Ends a connection: the SFU drops it, the device hears `voice.disconnect` (unless it
    /// left), and viewers `voice_state.remove` (§2.3, §8.2).
    async fn end(
        &self,
        id: &str,
        reason: &str,
        to: Option<&str>,
        by: Option<&str>,
    ) -> Option<VoiceState> {
        let conn = self.rooms().conns.remove(id)?;
        self.sfu.remove(id).await;
        self.gate("end_removed").await;
        let s = conn.state;
        if reason != "left" {
            let mut data = json!({ "channel_id": s.channel_id, "connection_id": s.connection_id, "reason": reason });
            if let Some(to) = to {
                data["to_channel_id"] = json!(to);
            }
            if let Some(by) = by {
                data["by"] = json!(by);
            }
            self.send(&s.fid, &s.session_id, "voice.disconnect", &data)
                .await;
        }
        let removed = json!({
            "channel_id": s.channel_id, "connection_id": s.connection_id, "fid": s.fid,
            "session_id": s.session_id, "reason": reason,
        });
        self.to_viewers(
            &s.channel_id,
            s.community_id.as_deref(),
            "voice_state.remove",
            &removed,
        )
        .await;
        if s.community_id.is_none() {
            self.call_left(&s.channel_id).await;
        }
        Some(s)
    }

    /// Ends the connection with reason `timeout` unless media is up by `connect_timeout`
    /// (§2.3, §4.7).
    fn watch_media(&self, id: &str, epoch: u64) {
        let id = id.to_owned();
        self.after(self.settings.connect_timeout, move |me| async move {
            let stale = me
                .with_conn(&id, |c| !c.connected && c.media_epoch == epoch)
                .unwrap_or(false);
            if stale {
                me.end(&id, "timeout", None, None).await;
            }
        });
    }

    /// `LIMIT_REACHED` if the room is full; `fid`'s own connections do not count, since a join
    /// replaces them.
    fn check_room(&self, channel_id: &str, fid: &str) -> Result<(), ChatError> {
        self.room_full(&self.rooms(), channel_id, fid)
    }

    fn room_full(&self, rooms: &Rooms, channel_id: &str, fid: &str) -> Result<(), ChatError> {
        let count = rooms
            .conns
            .values()
            .filter(|c| c.state.channel_id == channel_id && c.state.fid != fid)
            .count();
        if count >= self.settings.room_limit {
            return Err(ChatError::limit("room_participants"));
        }
        Ok(())
    }

    fn has_move(&self, fid: &str, channel_id: &str) -> bool {
        self.rooms()
            .moves
            .get(&(fid.to_owned(), channel_id.to_owned()))
            .is_some_and(|until| *until > Instant::now())
    }

    fn take_move(&self, fid: &str, channel_id: &str) -> bool {
        self.rooms()
            .moves
            .remove(&(fid.to_owned(), channel_id.to_owned()))
            .is_some_and(|until| until > Instant::now())
    }

    /// Applies a change to a connection, tells the SFU the new flags and, if `publish`, the
    /// viewers the new state.
    async fn change(
        &self,
        id: &str,
        publish: bool,
        f: impl FnOnce(&mut Conn),
    ) -> Option<VoiceState> {
        let (state, enforcement) = self.with_conn(id, |c| {
            f(c);
            (c.state.clone(), c.enforcement())
        })?;
        self.sfu.enforce(id, enforcement).await;
        if publish {
            self.to_viewers(
                &state.channel_id,
                state.community_id.as_deref(),
                "voice_state.update",
                &json!(state),
            )
            .await;
        }
        Some(state)
    }

    fn states_in(&self, channel_id: &str) -> Vec<VoiceState> {
        let mut states: Vec<VoiceState> = self
            .rooms()
            .conns
            .values()
            .filter(|c| c.state.channel_id == channel_id)
            .map(|c| c.state.clone())
            .collect();
        states.sort_by(|a, b| a.connection_id.cmp(&b.connection_id));
        states
    }

    fn conn_of(&self, channel_id: &str, fid: &str, session: Option<&str>) -> Option<String> {
        self.rooms()
            .conns
            .iter()
            .find(|(_, c)| {
                c.state.channel_id == channel_id
                    && c.state.fid == fid
                    && session.is_none_or(|s| c.state.session_id == s)
            })
            .map(|(id, _)| id.clone())
    }

    // ---- routes ----

    /// Credentials for the configured TURN server; an empty list without one (§5.3).
    pub(crate) fn ice_servers(&self) -> Value {
        let now = now_ms();
        match &self.settings.turn {
            Some(turn) => {
                let (servers, expires_at) = turn.issue(now);
                json!({ "ice_servers": servers, "expires_at": expires_at })
            }
            None => json!({ "ice_servers": [], "expires_at": now + 3_600_000 }),
        }
    }

    /// `GET /ice-servers`: rate limited per session.
    pub(crate) fn ice_servers_for(&self, caller: &Caller) -> Result<Value, ChatError> {
        if caller.continuity == Some(ContinuityProfile::Restricted) {
            return Err(ChatError::new(
                ChatCode::ContinuityRestricted,
                "a restricted session cannot join, so it gets no ICE servers",
            ));
        }
        if self.ice_limiter.allow(&caller.session, Instant::now()) {
            Ok(self.ice_servers())
        } else {
            Err(ChatError::rate_limited(60))
        }
    }

    pub(crate) async fn list(&self, caller: &Caller, channel_id: &str) -> Result<Value, ChatError> {
        access::channel_access(&self.chat, &caller.fid, channel_id).await?;
        Ok(json!({ "items": self.states_in(channel_id) }))
    }

    /// `POST /channels/{cid}/voice` (§2.3).
    pub(crate) async fn join(
        &self,
        caller: &Caller,
        channel_id: &str,
        body: JoinBody,
    ) -> Result<Value, ChatError> {
        let access = access::channel_access(&self.chat, &caller.fid, channel_id).await?;
        let is_dm = match access.channel.kind.as_str() {
            "voice" => false,
            "dm" | "group_dm" => true,
            _ => return Err(ChatError::unsupported("not a voice channel")),
        };
        // A DM call has no community: no CONNECT, SPEAK or VIDEO permissions, no timeouts and
        // no server mute (§3).
        let community_id = if is_dm {
            None
        } else {
            let community = access.community.as_ref().ok_or_else(ChatError::not_found)?;
            Some(community.community.id.clone())
        };
        if let Some(community_id) = &community_id {
            if !self.has_move(&caller.fid, channel_id) {
                access.require(perms::CONNECT)?;
            }
            moderation::check_not_timed_out(&self.chat, community_id, &caller.fid).await?;
        }
        // A `dm` participant blocked by the other one cannot join its calls (§2.3).
        if access.channel.kind == "dm" {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM chat_blocks WHERE blocked = $1 AND fid = ANY($2))",
            )
            .bind(&caller.fid)
            .bind(&access.recipients)
            .fetch_one(self.chat.pool())
            .await?;
            if blocked {
                return Err(ChatError::not_found());
            }
        }
        let ring = body.ring.unwrap_or(true);
        // A session without its home server may not start a call that rings (§9.2).
        if is_dm
            && caller.continuity.is_some()
            && ring
            && !self.rooms().calls.contains_key(channel_id)
        {
            return Err(ChatError::new(
                ChatCode::ContinuityRestricted,
                "the actor's home server cannot be reached: join without ringing",
            ));
        }
        let device = (caller.fid.clone(), caller.session.clone());
        let live = self.rooms().subs.get(&device).is_some_and(|s| s.attached);
        if !live {
            return Err(ChatError::new(
                ChatCode::GatewayRequired,
                "subscribe to the harmony-voice gateway service channel first",
            ));
        }
        let group = match &access.channel.group_id {
            Some(id) => scope::group(&self.chat, id).await?,
            None => None,
        }
        .ok_or_else(|| {
            ChatError::new(ChatCode::GroupPending, "the channel has no MLS group yet")
        })?;
        if !scope::desired_devices(&self.chat, &group)
            .await?
            .contains(&device)
        {
            return Err(ChatError::new(
                ChatCode::NotEntitled,
                "this device is not entitled to the channel's group",
            ));
        }
        self.check_room(channel_id, &caller.fid)?;
        let (server_mute, server_deaf) = match &community_id {
            Some(id) => stored(&self.chat, id, &caller.fid).await?,
            None => (false, false),
        };
        self.gate("join_flags_read").await;
        let connection_id = ulid();
        let mut state = VoiceState {
            channel_id: channel_id.to_owned(),
            community_id: community_id.clone(),
            connection_id: connection_id.clone(),
            fid: caller.fid.clone(),
            session_id: caller.session.clone(),
            self_mute: body.self_mute || body.self_deaf,
            self_deaf: body.self_deaf,
            server_mute,
            server_deaf,
            suppress: !is_dm && !access.has(perms::SPEAK),
            camera: false,
            screen: false,
            screen_audio: false,
            joined_at: now_ms(),
            verification: if caller.continuity.is_some() {
                "degradedContinuity"
            } else {
                "currentVerified"
            },
        };
        let conn = Conn {
            state: state.clone(),
            video: is_dm || access.has(perms::VIDEO),
            connected: false,
            media_epoch: 0,
            host_offer: None,
            answered: None,
            signals: VecDeque::new(),
        };
        let enforcement = conn.enforcement();
        // Every check passed: the move grant is spent (§2.5), and the TURN credentials of the
        // response count against the `/ice-servers` limit (§5.3).
        let ice = self.ice_servers_for(caller)?;
        self.take_move(&caller.fid, channel_id);
        // The limit check and the insert share one critical section, so simultaneous joins
        // cannot exceed the limit. One room per actor per host (§2.3): the actor's other
        // connections are replaced.
        let old: Vec<String> = {
            let mut rooms = self.rooms();
            self.room_full(&rooms, channel_id, &caller.fid)?;
            // The device may have unsubscribed or been retired since the check above: a
            // connection bound to no subscription would linger until its media watch ends it.
            if !rooms.subs.get(&device).is_some_and(|s| s.attached) {
                return Err(ChatError::new(
                    ChatCode::GatewayRequired,
                    "subscribe to the harmony-voice gateway service channel first",
                ));
            }
            let old = rooms
                .conns
                .iter()
                .filter(|(_, c)| c.state.fid == caller.fid)
                .map(|(id, _)| id.clone())
                .collect();
            rooms.conns.insert(connection_id.clone(), conn);
            old
        };
        // The media watch starts with the connection, whatever happens to the rest of the join.
        self.watch_media(&connection_id, 0);
        for id in old {
            self.end(&id, "replaced", None, None).await;
        }
        self.to_viewers(
            channel_id,
            community_id.as_deref(),
            "voice_state.update",
            &json!(state),
        )
        .await;
        let added = self
            .sfu
            .add(SfuParticipant {
                room: channel_id.to_owned(),
                connection_id: connection_id.clone(),
                fid: caller.fid.clone(),
                session_id: caller.session.clone(),
                enforcement,
            })
            .await;
        if let Err(err) = added {
            self.end(&connection_id, "disconnected", None, None).await;
            return Err(sfu_error(err));
        }
        // A second join of the actor may have replaced this connection while `add` was pending;
        // its `remove` could have come first, so the peer is removed again (V1r4).
        if self.with_conn(&connection_id, |_| ()).is_none() {
            self.sfu.remove(&connection_id).await;
            return Err(ChatError::not_found());
        }
        // A server mute stored since the flags were read found no connection to apply to
        // (and one applied before `add` reached the SFU did not reach it): read them again,
        // now that the connection exists, and apply the difference.
        if let Some(id) = &community_id {
            self.gate("join_flags_reread").await;
            let _flags = self.flag_lock(id, &caller.fid).await;
            let (mute, deaf) = match stored(&self.chat, id, &caller.fid).await {
                Ok(flags) => flags,
                Err(err) => {
                    self.end(&connection_id, "disconnected", None, None).await;
                    return Err(err);
                }
            };
            let differs = self
                .with_conn(&connection_id, |c| {
                    c.state.server_mute != mute || c.state.server_deaf != deaf
                })
                .unwrap_or(false);
            // Replaced while the flags were re-read: the connection is gone, and so is the join.
            state = self
                .change(&connection_id, differs, |c| {
                    c.state.server_mute = mute;
                    c.state.server_deaf = deaf;
                })
                .await
                .ok_or_else(ChatError::not_found)?;
        }
        let call = if is_dm {
            self.call_joined(
                &caller.fid,
                channel_id,
                &access.recipients,
                ring && caller.continuity.is_none(),
            )
            .await
            .ok_or_else(ChatError::not_found)?
        } else {
            Value::Null
        };
        Ok(json!({
            "state": state, "participants": self.states_in(channel_id),
            "ice_servers": ice["ice_servers"], "expires_at": ice["expires_at"], "call": call,
        }))
    }

    /// `DELETE /channels/{cid}/voice`.
    pub(crate) async fn leave(&self, caller: &Caller, channel_id: &str) -> Result<(), ChatError> {
        let id = self
            .conn_of(channel_id, &caller.fid, Some(&caller.session))
            .ok_or_else(ChatError::not_found)?;
        self.end(&id, "left", None, None).await;
        Ok(())
    }

    /// `PATCH /channels/{cid}/voice/me` (§2.4).
    pub(crate) async fn patch_self(
        &self,
        caller: &Caller,
        channel_id: &str,
        body: SelfBody,
    ) -> Result<Value, ChatError> {
        let id = self
            .conn_of(channel_id, &caller.fid, Some(&caller.session))
            .ok_or_else(ChatError::not_found)?;
        let state = self
            .change(&id, true, |c| {
                if let Some(mute) = body.self_mute {
                    c.state.self_mute = mute;
                }
                if let Some(deaf) = body.self_deaf {
                    c.state.self_deaf = deaf;
                }
                c.state.self_mute |= c.state.self_deaf;
            })
            .await
            .ok_or_else(ChatError::not_found)?;
        Ok(json!(state))
    }

    /// Stores server mute and deafen of a member, applies them to its live connections and
    /// writes the audit entries (§2.2, §2.5).
    async fn set_server_flags(
        &self,
        caller: &Caller,
        community_id: &str,
        fid: &str,
        mute: Option<bool>,
        deaf: Option<bool>,
        channel_id: Option<&str>,
    ) -> Result<(bool, bool), ChatError> {
        // Storing and applying to the live connections happen under one lock per member, so
        // the live state cannot end up as the older of two moderators' changes. The database
        // lock below chains the stored values and the `old` values of the audit.
        let flags = self.flag_lock(community_id, fid).await;
        let mut tx = self.chat.pool().begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(format!("voice-flags/{community_id}/{fid}"))
            .execute(&mut *tx)
            .await?;
        let (old_mute, old_deaf) = sqlx::query_as::<_, (bool, bool)>(
            "SELECT server_mute, server_deaf FROM voice_member_states WHERE community_id = $1 AND fid = $2",
        )
        .bind(community_id)
        .bind(fid)
        .fetch_optional(&mut *tx)
        .await?
        .unwrap_or((false, false));
        let (new_mute, new_deaf) = (mute.unwrap_or(old_mute), deaf.unwrap_or(old_deaf));
        sqlx::query(
            "INSERT INTO voice_member_states (community_id, fid, server_mute, server_deaf) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (community_id, fid) DO UPDATE SET server_mute = $3, server_deaf = $4",
        )
        .bind(community_id)
        .bind(fid)
        .bind(new_mute)
        .bind(new_deaf)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        self.gate("flags_committed").await;
        let live: Vec<String> = self
            .rooms()
            .conns
            .iter()
            .filter(|(_, c)| {
                c.state.fid == fid && c.state.community_id.as_deref() == Some(community_id)
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in live {
            self.change(&id, true, |c| {
                c.state.server_mute = new_mute;
                c.state.server_deaf = new_deaf;
            })
            .await;
        }
        drop(flags);
        for (action, field, old, new) in [
            ("voice.mute", "server_mute", old_mute, new_mute),
            ("voice.deafen", "server_deaf", old_deaf, new_deaf),
        ] {
            if old != new {
                self.audit(
                    caller,
                    community_id,
                    fid,
                    channel_id,
                    action,
                    json!({ field: { "old": old, "new": new } }),
                )
                .await?;
            }
        }
        Ok((new_mute, new_deaf))
    }

    async fn audit(
        &self,
        caller: &Caller,
        community_id: &str,
        fid: &str,
        channel_id: Option<&str>,
        action: &str,
        changes: Value,
    ) -> Result<(), ChatError> {
        audit::record(
            &self.chat,
            community_id,
            audit::Entry {
                actor: &caller.fid,
                action,
                target_type: "member",
                target_id: Some(fid),
                channel_id,
                changes: Some(changes),
                ..audit::Entry::default()
            },
        )
        .await
    }

    /// `PATCH /channels/{cid}/voice/{fid}` (§2.5). `None` answers 204 (a disconnect).
    pub(crate) async fn moderate(
        &self,
        caller: &Caller,
        channel_id: &str,
        fid: &str,
        body: ModerateBody,
    ) -> Result<Option<Value>, ChatError> {
        let access = access::channel_access(&self.chat, &caller.fid, channel_id).await?;
        let Some(community) = access
            .community
            .as_ref()
            .filter(|_| access.channel.kind == "voice")
        else {
            return Err(ChatError::validation(
                "channel",
                "not a community voice channel",
            ));
        };
        let community_id = community.community.id.clone();
        let id = self
            .conn_of(channel_id, fid, None)
            .ok_or_else(ChatError::not_found)?;
        if body.server_mute.is_some() {
            access.require(perms::MUTE_MEMBERS)?;
        }
        if body.server_deaf.is_some() {
            access.require(perms::DEAFEN_MEMBERS)?;
        }
        if body.channel_id.is_some() {
            access.require(perms::MOVE_MEMBERS)?;
        }
        let target = access::member(self.chat.pool(), &community_id, fid)
            .await?
            .ok_or_else(ChatError::not_found)?;
        members::check_target(community, &target)?;
        if let Some(Some(to)) = &body.channel_id {
            let dest = access::channel(self.chat.pool(), to).await?;
            if !dest.is_some_and(|c| {
                c.kind == "voice" && c.community_id.as_deref() == Some(&community_id)
            }) {
                return Err(ChatError::validation(
                    "channel_id",
                    "must be a voice channel of this community",
                ));
            }
            access::channel_access(&self.chat, &caller.fid, to)
                .await?
                .require(perms::MOVE_MEMBERS)?;
            access::channel_access(&self.chat, fid, to)
                .await
                .map_err(|_| ChatError::missing_permission("CONNECT"))?
                .require(perms::CONNECT)?;
            self.check_room(to, fid)?;
        }
        if body.server_mute.is_some() || body.server_deaf.is_some() {
            self.set_server_flags(
                caller,
                &community_id,
                fid,
                body.server_mute,
                body.server_deaf,
                Some(channel_id),
            )
            .await?;
        }
        match body.channel_id {
            None => {
                let state = self
                    .with_conn(&id, |c| c.state.clone())
                    .ok_or_else(ChatError::not_found)?;
                Ok(Some(json!(state)))
            }
            Some(None) => {
                self.end(&id, "disconnected", None, Some(&caller.fid)).await;
                self.audit(
                    caller,
                    &community_id,
                    fid,
                    Some(channel_id),
                    "voice.disconnect",
                    json!({ "channel_id": channel_id }),
                )
                .await?;
                Ok(None)
            }
            Some(Some(to)) => {
                self.rooms().moves.insert(
                    (fid.to_owned(), to.clone()),
                    Instant::now() + self.settings.move_grace,
                );
                let state = self.end(&id, "moved", Some(&to), Some(&caller.fid)).await;
                self.audit(
                    caller,
                    &community_id,
                    fid,
                    Some(channel_id),
                    "voice.move",
                    json!({ "channel_id": { "old": channel_id, "new": to } }),
                )
                .await?;
                Ok(state.map(|s| json!(s)))
            }
        }
    }

    /// The permission must hold in each channel the member is connected to, as on the channel
    /// route; channels already in `checked` are skipped, and the connections are re-read until
    /// nothing new appears.
    async fn check_connected(
        &self,
        caller: &Caller,
        community_id: &str,
        fid: &str,
        body: &ModerateBody,
        checked: &mut HashSet<String>,
    ) -> Result<(), ChatError> {
        loop {
            let fresh: Vec<String> = self
                .rooms()
                .conns
                .values()
                .filter(|c| {
                    c.state.fid == fid && c.state.community_id.as_deref() == Some(community_id)
                })
                .map(|c| c.state.channel_id.clone())
                .filter(|cid| !checked.contains(cid))
                .collect();
            if fresh.is_empty() {
                return Ok(());
            }
            for cid in fresh {
                let access = access::channel_access(&self.chat, &caller.fid, &cid).await?;
                if body.server_mute.is_some() {
                    access.require(perms::MUTE_MEMBERS)?;
                }
                if body.server_deaf.is_some() {
                    access.require(perms::DEAFEN_MEMBERS)?;
                }
                checked.insert(cid);
            }
        }
    }

    /// `PATCH /communities/{id}/members/{fid}/voice` (§2.5): for a member who is not connected.
    pub(crate) async fn member_flags(
        &self,
        caller: &Caller,
        community_id: &str,
        fid: &str,
        body: ModerateBody,
    ) -> Result<Value, ChatError> {
        let community = access::community_access(&self.chat, &caller.fid, community_id).await?;
        let pool = self.chat.pool();
        // A connected target is moderated in its current channel, like the channel route
        // (§2.5); otherwise the permission must hold in some voice channel of the community.
        let mut checked = HashSet::new();
        self.check_connected(caller, community_id, fid, &body, &mut checked)
            .await?;
        let current_empty = checked.is_empty();
        let mut bits = 0;
        for channel in access::channels(pool, community_id).await? {
            if channel.kind == "voice" {
                let overwrites = access::effective_overwrites(pool, &channel).await?;
                bits |= access::channel_permissions(
                    &community.community,
                    community.base,
                    &community.member,
                    &overwrites,
                );
            }
        }
        for (wanted, bit) in [
            (body.server_mute.is_some(), perms::MUTE_MEMBERS),
            (body.server_deaf.is_some(), perms::DEAFEN_MEMBERS),
        ] {
            if wanted && current_empty && !perms::is_all(bits) && bits & bit == 0 {
                return Err(ChatError::missing_permission(perms::name(bit)));
            }
        }
        let target = access::member(pool, community_id, fid)
            .await?
            .ok_or_else(ChatError::not_found)?;
        members::check_target(&community, &target)?;
        // A join during the awaits above is checked too, right before the flags apply.
        self.check_connected(caller, community_id, fid, &body, &mut checked)
            .await?;
        let (mute, deaf) = self
            .set_server_flags(
                caller,
                community_id,
                fid,
                body.server_mute,
                body.server_deaf,
                None,
            )
            .await?;
        Ok(json!({ "server_mute": mute, "server_deaf": deaf }))
    }

    // ---- permission re-check (§2.1, §2.5) ----

    async fn recheck(&self) {
        let now = Instant::now();
        self.rooms().moves.retain(|_, until| *until > now);
        let snapshot: Vec<(String, VoiceState, bool)> = self
            .rooms()
            .conns
            .iter()
            .map(|(id, c)| (id.clone(), c.state.clone(), c.video))
            .collect();
        for (id, state, video) in snapshot {
            let pool = self.chat.pool();
            match access::channel(pool, &state.channel_id).await {
                Ok(Some(_)) => {}
                Ok(None) => {
                    self.end(&id, "channel_deleted", None, None).await;
                    continue;
                }
                Err(_) => continue,
            }
            let access = match access::channel_access(&self.chat, &state.fid, &state.channel_id)
                .await
            {
                Ok(access) => access,
                Err(err)
                    if matches!(err.code(), ChatCode::NotFound | ChatCode::MissingPermission) =>
                {
                    self.end(&id, "permission", None, None).await;
                    continue;
                }
                Err(_) => continue,
            };
            let timed_out = match &state.community_id {
                Some(community) => matches!(
                    moderation::check_not_timed_out(&self.chat, community, &state.fid).await,
                    Err(err) if err.code() == ChatCode::MemberTimedOut
                ),
                None => false,
            };
            let dm = state.community_id.is_none();
            if timed_out || (!dm && !access.has(perms::CONNECT)) {
                self.end(&id, "permission", None, None).await;
                continue;
            }
            if dm {
                continue;
            }
            let suppress = !access.has(perms::SPEAK);
            let may_video = access.has(perms::VIDEO);
            if suppress != state.suppress || may_video != video {
                self.change(&id, suppress != state.suppress, |c| {
                    c.state.suppress = suppress;
                    c.video = may_video;
                })
                .await;
            }
        }
    }

    // ---- signalling (§4.2, §8.3) ----

    pub(crate) async fn command(
        &self,
        fid: &str,
        session: &str,
        name: &str,
        data: &Value,
    ) -> Result<(), ChatError> {
        let result = self.run_command(fid, session, name, data).await;
        // Every refusal of an offer or answer names it, whatever failed first (§4.2 rules 4
        // and 5, V1m).
        match (result, data.get("seq").and_then(Value::as_u64)) {
            (Err(e), Some(seq)) if name == "rtc.offer" || name == "rtc.answer" => {
                Err(e.with("seq", seq))
            }
            (result, _) => result,
        }
    }

    async fn run_command(
        &self,
        fid: &str,
        session: &str,
        name: &str,
        data: &Value,
    ) -> Result<(), ChatError> {
        if !matches!(
            name,
            "rtc.offer" | "rtc.answer" | "rtc.candidate" | "rtc.subscribe"
        ) {
            return Err(ChatError::unsupported(format!("unknown command {name}")));
        }
        let id = text(data, "connection_id")?.to_owned();
        let (limit, window) = self.settings.signal_limit;
        let checked = {
            let mut rooms = self.rooms();
            match rooms.conns.get_mut(&id) {
                Some(c) if c.state.fid == fid && c.state.session_id == session => {
                    let now = Instant::now();
                    while c
                        .signals
                        .front()
                        .is_some_and(|t| now.duration_since(*t) > window)
                    {
                        c.signals.pop_front();
                    }
                    if c.signals.len() >= limit {
                        // The next slot frees when the oldest signal leaves the window.
                        let wait = c
                            .signals
                            .front()
                            .map_or(window, |t| window.saturating_sub(now.duration_since(*t)));
                        Err(ChatError::rate_limited(wait.as_secs().max(1))
                            .with("retry_after", wait.as_secs_f64().max(0.1)))
                    } else {
                        c.signals.push_back(now);
                        Ok((c.video, c.host_offer, c.answered.clone()))
                    }
                }
                _ => Err(ChatError::not_found()),
            }
        };
        let (video, host_offer, answered) = checked?;
        match name {
            "rtc.offer" => {
                let sdp = text(data, "sdp")?;
                let seq = seq(data)?;
                // An offer answered already, sent again: the answer was lost (rule 4).
                if let Some((_, answer)) = answered.filter(|(s, _)| *s == seq) {
                    let data = json!({ "connection_id": id, "sdp": answer, "seq": seq });
                    self.send(fid, session, "rtc.answer", &data).await;
                    return Ok(());
                }
                // The host is impolite: a client offer during its own is ignored (rule 4).
                if host_offer.is_some() {
                    return Ok(());
                }
                // A refusal names the offer: the client may have rolled it back and made the
                // next one by the time the refusal arrives (V1m).
                let refused = |e: ChatError| e.with("seq", seq);
                let tracks = sdp::send_tracks(sdp, &id)
                    .map_err(invalid_offer)
                    .map_err(refused)?;
                if !video && tracks.iter().any(|t| t.is_video()) {
                    return Err(refused(invalid_offer(
                        "camera and screen need the VIDEO permission",
                    )));
                }
                let answer = match self.sfu.offer(&id, sdp, seq, &tracks).await {
                    Ok(answer) => answer,
                    // The SFU's own offer crossed this one and is on its way: ignored as above.
                    Err(SfuError::HostOfferOutstanding) => return Ok(()),
                    Err(e) => return Err(refused(sfu_error(e))),
                };
                self.with_conn(&id, |c| c.answered = Some((seq, answer.clone())));
                self.send(
                    fid,
                    session,
                    "rtc.answer",
                    &json!({ "connection_id": id, "sdp": answer, "seq": seq }),
                )
                .await;
                // Only now may the host make its own offer: the client has the answer first.
                self.sfu.answered(&id, seq).await;
                let has = |kind| tracks.contains(&kind);
                let changed = self
                    .with_conn(&id, |c| {
                        let before = (c.state.camera, c.state.screen, c.state.screen_audio);
                        c.state.camera = has(TrackKind::Camera);
                        c.state.screen = has(TrackKind::Screen);
                        c.state.screen_audio = has(TrackKind::ScreenAudio);
                        (before != (c.state.camera, c.state.screen, c.state.screen_audio))
                            .then(|| c.state.clone())
                    })
                    .flatten();
                if let Some(state) = changed {
                    self.to_viewers(
                        &state.channel_id,
                        state.community_id.as_deref(),
                        "voice_state.update",
                        &json!(state),
                    )
                    .await;
                }
                Ok(())
            }
            "rtc.answer" => {
                let seq = seq(data)?;
                if let Some(error) = data.get("error") {
                    // Only a string `error` is a refusal; anything else is not readable.
                    let error = error
                        .as_str()
                        .ok_or_else(|| ChatError::validation("error", "string"))?;
                    // The client cannot apply our offer: negotiation cannot converge, so the
                    // connection ends and the client joins anew (§4.2 rule 4). A refusal of
                    // another offer is stale.
                    if host_offer == Some(seq) {
                        tracing::debug!(connection = %id, seq, %error, "host offer refused");
                        self.end(&id, "media_failed", None, None).await;
                    }
                    return Ok(());
                }
                let sdp = text(data, "sdp")?;
                if sdp.len() > sdp::MAX_SDP {
                    return Err(invalid_offer("the SDP is larger than 64 KiB"));
                }
                self.sfu.answer(&id, sdp, seq).await.map_err(sfu_error)?;
                // Only an answer the SFU took settles the offer: a refused one leaves it
                // outstanding, and client offers ignored (rule 4).
                self.with_conn(&id, |c| {
                    if c.host_offer == Some(seq) {
                        c.host_offer = None;
                    }
                });
                Ok(())
            }
            "rtc.candidate" => {
                let candidate = data.get("candidate").and_then(Value::as_str);
                let sdp_mid = data.get("sdp_mid").and_then(Value::as_str);
                self.sfu
                    .candidate(&id, candidate, sdp_mid)
                    .await
                    .map_err(sfu_error)
            }
            _ => self.sfu.subscribe(&id, data).await.map_err(sfu_error),
        }
    }

    fn device_of(&self, id: &str) -> Option<Device> {
        self.with_conn(id, |c| (c.state.fid.clone(), c.state.session_id.clone()))
    }

    async fn on_sfu(&self, event: SfuEvent) {
        match event {
            SfuEvent::Connected { connection_id } => {
                self.with_conn(&connection_id, |c| {
                    c.connected = true;
                    c.media_epoch += 1;
                });
            }
            SfuEvent::Disconnected { connection_id } => {
                let epoch = self.with_conn(&connection_id, |c| {
                    c.connected = false;
                    c.media_epoch += 1;
                    c.media_epoch
                });
                if let Some(epoch) = epoch {
                    self.watch_media(&connection_id, epoch);
                }
            }
            SfuEvent::Offer {
                connection_id,
                sdp,
                seq,
            } => {
                let device = self.with_conn(&connection_id, |c| {
                    c.host_offer = Some(seq);
                    (c.state.fid.clone(), c.state.session_id.clone())
                });
                if let Some((fid, session)) = device {
                    let data = json!({ "connection_id": connection_id, "sdp": sdp, "seq": seq });
                    self.send(&fid, &session, "rtc.offer", &data).await;
                }
            }
            SfuEvent::Failed { connection_id } => {
                // Not here: `end` waits for the SFU's event queue, which waits for this.
                self.after(Duration::ZERO, move |me| async move {
                    me.end(&connection_id, "media_failed", None, None).await;
                });
            }
            SfuEvent::Candidate {
                connection_id,
                candidate,
                sdp_mid,
            } => {
                if let Some((fid, session)) = self.device_of(&connection_id) {
                    let data = json!({ "connection_id": connection_id, "candidate": candidate, "sdp_mid": sdp_mid });
                    self.send(&fid, &session, "rtc.candidate", &data).await;
                }
            }
            SfuEvent::Tracks {
                connection_id,
                tracks,
            } => {
                let Some((fid, session)) = self.device_of(&connection_id) else {
                    return;
                };
                let list: Vec<Value> = {
                    let rooms = self.rooms();
                    tracks
                        .iter()
                        .filter_map(|t| {
                            let source = rooms.conns.get(&t.source)?;
                            Some(json!({
                                "mid": t.mid, "source": t.source, "fid": source.state.fid,
                                "session_id": source.state.session_id, "track": t.track.as_str(),
                            }))
                        })
                        .collect()
                };
                let data = json!({ "connection_id": connection_id, "tracks": list });
                self.send(&fid, &session, "rtc.tracks", &data).await;
            }
            SfuEvent::Layers {
                connection_id,
                data,
            } => {
                if let Some((fid, session)) = self.device_of(&connection_id) {
                    let mut data = if data.is_object() {
                        data
                    } else {
                        json!({ "layers": data })
                    };
                    data["connection_id"] = json!(connection_id);
                    self.send(&fid, &session, "rtc.layers", &data).await;
                }
            }
            SfuEvent::Speaking {
                room,
                speaking,
                active,
            } => {
                // Only the room's participants (§2.6, VQ8).
                let devices: Vec<Device> = self
                    .states_in(&room)
                    .into_iter()
                    .map(|s| (s.fid, s.session_id))
                    .collect();
                let data = json!({ "channel_id": room, "speaking": speaking, "active": active });
                for (fid, session) in devices {
                    self.send(&fid, &session, "voice.speaking", &data).await;
                }
            }
        }
    }
}

impl SfuEventHandler for Inner {
    fn handle(&self, event: SfuEvent) -> BoxFuture<'_, ()> {
        Box::pin(self.on_sfu(event))
    }
}
