// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The voice client of one host connection: capability probe, the `harmony-voice` service
//! channel, the HTTP routes (§7) and the session of this device's connection.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use harmony_core::gateway::{Envelope, GatewayNamespace};
use harmony_e2ee::E2eeError;
use reqwest::Method;
use serde_json::{Value, json};
use tokio::sync::{Notify, mpsc};

use harmony_sframe::{KeyUpdate, MediaMember};

use super::cache::VoiceCache;
use super::media::{PeerMedia, SessionIo};
use super::model::{
    Call, CallPage, IceServers, JoinInfo, JoinOptions, ModerationPatch, Speaking, VoiceCallState,
    VoiceState,
};
use super::session::VoiceSession;
use super::{BASE_PATH, VoiceEvent, voice_namespace};
use crate::chat::error::{ChatError, ChatResult};
use crate::chat::events::{Event, HostEvent, ToApp};
use crate::chat::http::Api;
use crate::chat::inner::{ClientStorage, Inner};
use crate::gateway::GatewayClient;
use crate::gateway::transport::{BoxFuture, MaybeSend, MaybeSync};
use crate::rt::Instant;

/// How long the media of a call being left stays open for the host's answer.
pub(crate) const LEAVE_WAIT: Duration = Duration::from_secs(2);

/// Closes its session when dropped.
struct CloseOnDrop(Arc<VoiceSession>);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// How long a join waits for `voice.ready` of the new service channel (§8.1).
const READY_WAIT: Duration = Duration::from_secs(10);
/// Renew ICE credentials this long before they expire.
const ICE_MARGIN_MS: u64 = 5 * 60 * 1000;
/// `media_failed` rejoins of one room within [`MEDIA_REJOIN_WINDOW_MS`] before the client gives
/// up (§4.7); the n-th (from 0) waits 2^n seconds.
const MEDIA_REJOINS: usize = 3;
const MEDIA_REJOIN_WINDOW_MS: u64 = 60_000;

/// Makes the media engine of a new connection from the join's answer (its ICE servers). Kept
/// by the client to join again after a move or a lost connection. Any closure
/// `Fn(JoinInfo) -> BoxFuture<'static, ChatResult<Arc<dyn PeerMedia>>>` is one.
pub trait MediaMaker: MaybeSend + MaybeSync + 'static {
    /// Makes the `PeerConnection` for the connection `join` describes.
    fn make(&self, join: JoinInfo) -> BoxFuture<'static, ChatResult<Arc<dyn PeerMedia>>>;
}

impl<F> MediaMaker for F
where
    F: Fn(JoinInfo) -> BoxFuture<'static, ChatResult<Arc<dyn PeerMedia>>>
        + MaybeSend
        + MaybeSync
        + 'static,
{
    fn make(&self, join: JoinInfo) -> BoxFuture<'static, ChatResult<Arc<dyn PeerMedia>>> {
        self(join)
    }
}

/// A shared [`MediaMaker`].
pub type MediaFactory = Arc<dyn MediaMaker>;

struct Active {
    session: Arc<VoiceSession>,
    /// The value of `VoiceHost::gateway_sessions` when it was installed.
    gateway_session: u64,
    options: JoinOptions,
    factory: MediaFactory,
}

/// The call of this device, from a successful join until it leaves or the client gives up. Its
/// mute and deafen are the user's own choice and what every join of the call sends.
struct OwnCall {
    /// Names this call across moves and rejoins (a later call has another).
    id: u64,
    /// Counts the user's changes of mute or deafen, so only the newest request's answer is kept.
    seq: u64,
    state: VoiceCallState,
    /// The own state as last known, to answer a change made while there is no connection.
    last: VoiceState,
}

/// A session taken out of `active` (see `voice_take`).
struct Taken {
    session: Arc<VoiceSession>,
    options: JoinOptions,
    factory: MediaFactory,
    intents: u64,
}

/// Where a moderator sends a participant (§2.5).
#[derive(Debug, Clone, Copy)]
pub(crate) enum Target<'a> {
    /// Another voice channel of the community.
    Room(&'a str),
    /// Out of voice: a disconnect.
    Nowhere,
}

/// What a `voice.ready` snapshot says about the installed session.
#[derive(Debug, PartialEq, Eq)]
enum OwnCheck {
    /// The session was installed during the current gateway session: newer than the snapshot.
    Newer,
    /// The snapshot names the session's connection.
    Present,
    /// The host no longer has the connection.
    Gone,
}

fn own_check(installed: u64, current: u64, own: Option<&str>, connection: &str) -> OwnCheck {
    if installed == current {
        OwnCheck::Newer
    } else if own == Some(connection) {
        OwnCheck::Present
    } else {
        OwnCheck::Gone
    }
}

#[cfg(test)]
mod own_check_tests {
    use super::{OwnCheck, own_check};

    #[test]
    fn a_session_installed_during_this_gateway_session_is_left_alone() {
        assert_eq!(own_check(3, 3, None, "c1"), OwnCheck::Newer);
        assert_eq!(own_check(3, 3, Some("other"), "c1"), OwnCheck::Newer);
    }

    #[test]
    fn an_older_session_is_kept_only_if_the_snapshot_has_it() {
        assert_eq!(own_check(2, 3, Some("c1"), "c1"), OwnCheck::Present);
        assert_eq!(own_check(2, 3, None, "c1"), OwnCheck::Gone);
        assert_eq!(own_check(2, 3, Some("other"), "c1"), OwnCheck::Gone);
    }
}

/// What a host connection keeps for voice.
#[derive(Default)]
pub(crate) struct VoiceHost {
    cache: StdMutex<VoiceCache>,
    /// Whether the host lists `harmony-voice` (probed once).
    available: StdMutex<Option<bool>>,
    active: StdMutex<Option<Active>>,
    /// What a join again after a lost connection needs, once the session is gone.
    pub(crate) rejoin: StdMutex<Option<(JoinOptions, MediaFactory)>>,
    /// When each room's recent `media_failed` rejoins started (ms), for the cap (§4.7).
    media_rejoins: StdMutex<HashMap<String, Vec<u64>>>,
    /// Counts the app's joins and leaves (bumped under the `active` lock): a rejoin started
    /// before one must not bring the device back to the old room.
    intents: AtomicU64,
    /// Counts the app's joins (bumped with `intents`): a join the app superseded by a newer join
    /// must not give its connection back, because the host ends the connection by room.
    joins: AtomicU64,
    /// Counts the gateway sessions that opened fresh (not resumed) on this connection. A
    /// session installed during the current one is newer than the `voice.ready` snapshot.
    gateway_sessions: AtomicU64,
    /// Gives each call its id.
    call_ids: AtomicU64,
    /// The call, also while the client joins again (locked after `active`, never before it).
    call: StdMutex<Option<OwnCall>>,
    /// The connection of a join the host took but that is not installed yet, and a
    /// `voice.disconnect` for it that came meanwhile (handled once it is installed).
    pending: StdMutex<Option<(String, Option<Value>)>>,
    ready: Notify,
    subscribed: AtomicBool,
}

/// The gateway side of a session.
struct HostIo {
    gateway: GatewayClient,
    events: mpsc::UnboundedSender<ToApp>,
    host: String,
}

impl SessionIo for HostIo {
    fn send(&self, name: &str, data: Value) {
        self.gateway.send(Envelope::new(
            GatewayNamespace::Extension(voice_namespace()),
            1,
            Some(json!({ "t": name, "data": data })),
        ));
    }

    fn emit(&self, event: VoiceEvent) {
        let _ = self.events.send(ToApp::from(HostEvent {
            host: self.host.clone(),
            event: Event::Voice {
                host: self.host.clone(),
                event,
            },
        }));
    }
}

fn lock<T>(m: &StdMutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl<S: ClientStorage> Inner<S> {
    fn voice_api(&self) -> Api {
        self.api.with_base(BASE_PATH)
    }

    fn voice_io(&self) -> Arc<HostIo> {
        Arc::new(HostIo {
            gateway: self.gateway.clone(),
            events: self.events.clone(),
            host: self.host.clone(),
        })
    }

    pub(crate) fn voice_session(&self) -> Option<Arc<VoiceSession>> {
        lock(&self.voice.active)
            .as_ref()
            .map(|a| Arc::clone(&a.session))
    }

    /// Whether the host lists `harmony-voice` in a version this client speaks (§1.2). Asked
    /// once.
    pub(crate) async fn voice_available(&self) -> bool {
        if let Some(known) = *lock(&self.voice.available) {
            return known;
        }
        let found = async {
            let caps = crate::extensions::fetch(self.api.http(), self.api.server())
                .await
                .ok()?;
            let wanted = crate::chat::VOICE_SUPPORTED_VERSIONS.parse().ok()?;
            caps.negotiate(crate::chat::VOICE_SERVICE, &wanted).ok()
        }
        .await
        .is_some();
        *lock(&self.voice.available) = Some(found);
        found
    }

    /// A connection to the host opened: on a fresh session, subscribe the voice service
    /// channel when the host has voice (§8.1); after a resume, tell the session.
    pub(crate) fn voice_connected(self: &Arc<Self>, resumed: bool) {
        if !resumed {
            // Before anything can join: the server marks the new session's subscription
            // attached before it builds `voice.ready`, so a join that took the old `ready`
            // would meet a snapshot without the device's own connection and be torn down.
            self.voice.gateway_sessions.fetch_add(1, Ordering::SeqCst);
            lock(&self.voice.cache).new_gateway_session();
        }
        let this = Arc::clone(self);
        crate::rt::spawn(async move {
            if resumed {
                if let Some(session) = this.voice_session() {
                    session.resumed().await;
                }
            } else if this.voice_available().await {
                this.voice_subscribe_channel();
            }
        });
    }

    fn voice_subscribe_channel(&self) {
        if !self.voice.subscribed.swap(true, Ordering::SeqCst) {
            self.gateway.subscribe(crate::chat::VOICE_SERVICE);
        }
    }

    /// Subscribes the service channel (if not yet) and waits for `voice.ready`.
    async fn voice_ready(&self) -> ChatResult<()> {
        if !self.voice_available().await {
            return Err(ChatError::protocol(format!(
                "{} does not offer voice",
                self.host
            )));
        }
        let waiting = self.voice.ready.notified();
        tokio::pin!(waiting);
        waiting.as_mut().enable();
        if lock(&self.voice.cache).is_ready() {
            return Ok(());
        }
        self.voice_subscribe_channel();
        crate::rt::timeout(READY_WAIT, waiting)
            .await
            .map_err(|_| ChatError::Timeout("voice.ready".to_owned()))
    }

    // ---- gateway ---------------------------------------------------------------

    pub(crate) async fn on_voice(self: &Arc<Self>, env: Envelope) {
        let d = env.d.unwrap_or(Value::Null);
        let name = d["t"].as_str().unwrap_or_default().to_owned();
        match env.op {
            0 => self.voice_dispatch(&name, &d["data"]).await,
            2 => {
                let code = d["code"].as_str().unwrap_or_default();
                match self.voice_session() {
                    Some(session) if name.starts_with("rtc.") => {
                        session.on_command_error(&name, code, &d["details"]).await;
                    }
                    _ => self.emit(Event::Voice {
                        host: self.host.clone(),
                        event: VoiceEvent::SignalError {
                            command: name,
                            code: code.to_owned(),
                            reason: d["details"]["reason"]
                                .as_str()
                                .or_else(|| d["message"].as_str())
                                .unwrap_or_default()
                                .to_owned(),
                        },
                    }),
                }
            }
            _ => {}
        }
    }

    fn voice_emit(&self, event: VoiceEvent) {
        self.emit(Event::Voice {
            host: self.host.clone(),
            event,
        });
    }

    async fn voice_dispatch(self: &Arc<Self>, name: &str, data: &Value) {
        if name != "voice.ready" && self.names_anothers_object(name, data) {
            tracing::warn!(event = %name, host = %self.host, "ignoring an event about another server's object");
            return;
        }
        match name {
            "voice.ready" => {
                let data = &self.own_part(data);
                // A session installed during this gateway session joined after the snapshot
                // was taken (the host takes a join only once the subscription is attached).
                let newer = self.voice_installed_now();
                let ready = lock(&self.voice.cache).ready_keeping(data, newer.as_deref());
                self.voice_emit(VoiceEvent::Ready);
                self.voice.ready.notify_waiters();
                self.voice_check_own(ready.own.as_ref());
            }
            "voice_state.update" => {
                let state = lock(&self.voice.cache).update(data);
                if let Some(state) = state {
                    self.voice_emit(VoiceEvent::StateUpdated(state));
                }
            }
            "voice_state.remove" => {
                let gone = lock(&self.voice.cache).remove(data);
                self.voice_emit(VoiceEvent::StateRemoved {
                    channel_id: data["channel_id"].as_str().unwrap_or_default().to_owned(),
                    connection_id: data["connection_id"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    fid: data["fid"]
                        .as_str()
                        .map(str::to_owned)
                        .or_else(|| gone.map(|g| g.fid))
                        .unwrap_or_default(),
                    reason: data["reason"].as_str().unwrap_or_default().to_owned(),
                });
            }
            "voice.speaking" => {
                let speaking = lock(&self.voice.cache).set_speaking(data);
                if let Some(speaking) = speaking {
                    self.voice_emit(VoiceEvent::Speaking(speaking));
                }
            }
            "voice.disconnect" => self.on_voice_disconnect(data),
            "call.create" | "call.update" | "call.end" => {
                lock(&self.voice.cache).call_event(name, data);
                self.voice_emit(VoiceEvent::Call {
                    name: name.to_owned(),
                    call: data.clone(),
                });
            }
            "call.ring" => self.voice_emit(VoiceEvent::CallRing {
                call: data["call"].clone(),
                muted: data["muted"].as_bool().unwrap_or(false),
            }),
            "call.ring_stop" => self.voice_emit(VoiceEvent::CallRingStop {
                channel_id: data["channel_id"].as_str().unwrap_or_default().to_owned(),
                call_id: data["call_id"].as_str().unwrap_or_default().to_owned(),
                reason: data["reason"].as_str().unwrap_or_default().to_owned(),
            }),
            "call.missed" => self.voice_emit(VoiceEvent::CallMissed {
                channel_id: data["channel_id"].as_str().unwrap_or_default().to_owned(),
                call_id: data["call_id"].as_str().unwrap_or_default().to_owned(),
                from: data["from"].as_str().unwrap_or_default().to_owned(),
            }),
            n if n.starts_with("rtc.") => {
                if let Some(session) = self.voice_session() {
                    session.on_dispatch(n, data).await;
                }
            }
            _ => {}
        }
    }

    /// The connection of the installed session, if it was installed during the current
    /// gateway session.
    fn voice_installed_now(&self) -> Option<String> {
        let active = lock(&self.voice.active);
        let a = active.as_ref()?;
        (a.gateway_session == self.voice.gateway_sessions.load(Ordering::SeqCst))
            .then(|| a.session.connection_id.clone())
    }

    /// `voice.ready` after a gateway reconnect that could not resume (§4.7): if the host no
    /// longer has our connection, the session is gone; join again.
    fn voice_check_own(self: &Arc<Self>, own: Option<&VoiceState>) {
        let active = lock(&self.voice.active);
        let Some(a) = active.as_ref() else { return };
        let current = self.voice.gateway_sessions.load(Ordering::SeqCst);
        let check = own_check(
            a.gateway_session,
            current,
            own.as_ref().map(|o| o.connection_id.as_str()),
            &a.session.connection_id,
        );
        if check == OwnCheck::Newer {
            // Installed during the current gateway session: newer than the snapshot, which
            // may lack it. If the host did lose it, `voice.disconnect` or the media timeout
            // ends it.
            return;
        }
        if check == OwnCheck::Present {
            // Kept across a reconnect that could not resume: what was in flight on the old
            // gateway connection is gone, so an outstanding offer is sent again (V1r4).
            let session = Arc::clone(&a.session);
            drop(active);
            crate::rt::spawn(async move { session.resumed().await });
            return;
        }
        let channel_id = a.session.channel_id.clone();
        let connection_id = a.session.connection_id.clone();
        drop(active);
        let Some(ended) = self.voice_take(
            |a| a.session.connection_id == connection_id,
            |call| Self::set_reconnecting(call, None),
            true,
        ) else {
            return;
        };
        let intents = ended.intents;
        ended.session.close();
        self.voice_emit(VoiceEvent::Lost {
            channel_id: channel_id.clone(),
        });
        let this = Arc::clone(self);
        crate::rt::spawn(async move {
            this.voice_rejoin(&channel_id, &connection_id, "timeout", intents)
                .await;
        });
    }

    /// The host ended this device's connection (§8.2).
    fn on_voice_disconnect(self: &Arc<Self>, data: &Value) {
        let connection_id = data["connection_id"].as_str().unwrap_or_default();
        let channel_id = data["channel_id"].as_str().unwrap_or_default();
        let ours = {
            let active = lock(&self.voice.active);
            let ours = active
                .as_ref()
                .is_some_and(|a| a.session.connection_id == connection_id);
            if !ours
                && let Some((id, ended)) = lock(&self.voice.pending).as_mut()
                && id == connection_id
            {
                // A join in flight: handled once it is installed.
                *ended = Some(data.clone());
                return;
            }
            ours
        };
        let to = data["to_channel_id"].as_str().map(str::to_owned);
        let reason = data["reason"].as_str().unwrap_or_default().to_owned();
        if reason == "media_failed" {
            if ours {
                self.on_media_failed(channel_id, connection_id);
            }
            // Otherwise stale: a connection this device no longer has (it left, or joined anew).
            return;
        }
        let mut intents = 0;
        let rejoin = if ours {
            // The moved device joins the new room with the same media factory (§2.5).
            let moved = reason == "moved" && to.is_some();
            let ended = self.voice_take(
                |a| a.session.connection_id == connection_id,
                |call| match (&to, moved) {
                    (Some(to), true) => Self::set_reconnecting(call, Some(to)),
                    // The call is over.
                    _ => *call = None,
                },
                false,
            );
            ended.and_then(|ended| {
                intents = ended.intents;
                ended.session.close();
                moved.then_some((ended.options, ended.factory))
            })
        } else {
            None
        };
        self.voice_emit(VoiceEvent::Disconnected {
            channel_id: channel_id.to_owned(),
            connection_id: connection_id.to_owned(),
            reason,
            to_channel_id: to.clone(),
            by: data["by"].as_str().map(str::to_owned),
        });
        if let (Some((mut options, factory)), Some(to)) = (rejoin, to) {
            // Moving into a DM never starts a ring of its own.
            options.ring = false;
            self.voice_chosen(&mut options);
            let connection_id = connection_id.to_owned();
            let this = Arc::clone(self);
            crate::rt::spawn(async move {
                // A leave or a join of the app meanwhile (`intents`) cancels it.
                if let Err(err) = this
                    .voice_join_unless_superseded(&to, options, factory, Some(intents), false)
                    .await
                {
                    tracing::warn!(%err, "joining the room moved to failed");
                    this.voice_gave_up(
                        intents,
                        VoiceEvent::Disconnected {
                            channel_id: to,
                            connection_id,
                            reason: "moved".to_owned(),
                            to_channel_id: None,
                            by: None,
                        },
                    );
                }
            });
        }
    }

    /// The host ended our connection because its media could not go on (§4.7): join the same
    /// room anew with a fresh peer, after 1, 2, 4 s; a fourth time within a minute, give up.
    fn on_media_failed(self: &Arc<Self>, channel_id: &str, connection_id: &str) {
        let Some(ended) = self.voice_take(
            |a| a.session.connection_id == connection_id,
            |call| Self::set_reconnecting(call, None),
            true,
        ) else {
            return;
        };
        let intents = ended.intents;
        ended.session.close();
        let attempt = {
            let now = crate::chat::now_ms();
            let mut rejoins = lock(&self.voice.media_rejoins);
            let times = rejoins.entry(channel_id.to_owned()).or_default();
            times.retain(|t| now.saturating_sub(*t) < MEDIA_REJOIN_WINDOW_MS);
            (times.len() < MEDIA_REJOINS).then(|| {
                times.push(now);
                times.len() - 1
            })
        };
        let Some(attempt) = attempt else {
            self.voice_gave_up(
                intents,
                VoiceEvent::Disconnected {
                    channel_id: channel_id.to_owned(),
                    connection_id: connection_id.to_owned(),
                    reason: "media_failed".to_owned(),
                    to_channel_id: None,
                    by: None,
                },
            );
            return;
        };
        self.voice_emit(VoiceEvent::Lost {
            channel_id: channel_id.to_owned(),
        });
        let (channel_id, connection_id) = (channel_id.to_owned(), connection_id.to_owned());
        let this = Arc::clone(self);
        crate::rt::spawn(async move {
            crate::rt::sleep(Duration::from_secs(1 << attempt)).await;
            this.voice_rejoin(&channel_id, &connection_id, "media_failed", intents)
                .await;
        });
    }

    /// Joins `channel_id` again with the options and media factory of the lost connection
    /// `connection_id`, unless the app joined or left since `intents` was read. A join that fails ends the
    /// call: `Disconnected` with `reason`.
    async fn voice_rejoin(
        self: &Arc<Self>,
        channel_id: &str,
        connection_id: &str,
        reason: &str,
        intents: u64,
    ) {
        if self.voice.intents.load(Ordering::SeqCst) != intents {
            return;
        }
        let Some((mut options, factory)) = lock(&self.voice.rejoin).take() else {
            return;
        };
        // Joining again after a lost connection must not ring everyone a second time.
        options.ring = false;
        self.voice_chosen(&mut options);
        if let Err(err) = self
            .voice_join_unless_superseded(channel_id, options, factory, Some(intents), false)
            .await
        {
            tracing::warn!(%err, "joining again failed");
            self.voice_gave_up(
                intents,
                VoiceEvent::Disconnected {
                    channel_id: channel_id.to_owned(),
                    connection_id: connection_id.to_owned(),
                    reason: reason.to_owned(),
                    to_channel_id: None,
                    by: None,
                },
            );
        }
    }

    /// The user's own mute and deafen of the call: what every join of it sends.
    fn voice_chosen(&self, options: &mut JoinOptions) {
        if let Some(c) = lock(&self.voice.call).as_ref() {
            options.self_mute = c.state.self_mute;
            options.self_deaf = c.state.self_deaf;
        }
    }

    /// There is no connection right now: the call stays, in `channel` after a move.
    fn set_reconnecting(call: &mut Option<OwnCall>, channel: Option<&str>) {
        if let Some(c) = call.as_mut() {
            c.state.reconnecting = true;
            if let Some(channel) = channel {
                channel.clone_into(&mut c.state.channel_id);
                channel.clone_into(&mut c.last.channel_id);
            }
        }
    }

    /// A join again failed or the client gives up: the call is over (and nothing is joined
    /// again) unless the app joined or left since `intents`.
    fn voice_gave_up(&self, intents: u64, event: VoiceEvent) {
        {
            let _active = lock(&self.voice.active);
            if self.voice.intents.load(Ordering::SeqCst) == intents {
                *lock(&self.voice.call) = None;
                *lock(&self.voice.rejoin) = None;
            }
        }
        self.voice_emit(event);
    }

    /// Takes the session that `matches` out of `active` and, under the same lock, lets
    /// `on_call` change the call, keeps what a rejoin needs when `keep` and reads `intents`: a
    /// join or leave of the app that comes later never meets this change. The caller closes the
    /// session afterwards, outside the lock (closing joins the media's threads, which may call
    /// back into the client and need `active`).
    fn voice_take(
        &self,
        matches: impl FnOnce(&Active) -> bool,
        on_call: impl FnOnce(&mut Option<OwnCall>),
        keep: bool,
    ) -> Option<Taken> {
        let mut active = lock(&self.voice.active);
        if !active.as_ref().is_some_and(matches) {
            return None;
        }
        let a = active.take()?;
        on_call(&mut lock(&self.voice.call));
        if keep {
            *lock(&self.voice.rejoin) = Some((a.options.clone(), Arc::clone(&a.factory)));
        }
        Some(Taken {
            session: a.session,
            options: a.options,
            factory: a.factory,
            intents: self.voice.intents.load(Ordering::SeqCst),
        })
    }

    /// Gives the host's connection of a join back, unless the app joined again since `joins`:
    /// the host ends a connection by room, so that would end the newer join's.
    async fn voice_give_back(&self, api: &Api, path: &str, joins: u64) {
        if self.voice.joins.load(Ordering::SeqCst) == joins {
            let _ = api.call(Method::DELETE, path, &[], None).await;
        }
    }

    /// Ends the pending state of the join of `connection_id`; the `voice.disconnect` for it that
    /// came meanwhile, if any.
    fn take_pending(&self, connection_id: &str) -> Option<Value> {
        let mut pending = lock(&self.voice.pending);
        if pending.as_ref().is_some_and(|(id, _)| id == connection_id) {
            return pending.take().and_then(|(_, ended)| ended);
        }
        None
    }

    // ---- calls from the application -----------------------------------------------

    /// Joins the voice channel (or DM call) `channel_id`: `POST .../voice`, then the media
    /// engine `factory` makes from the answer, then the first offer (§2.3, §4.2).
    pub(crate) async fn voice_join(
        self: &Arc<Self>,
        channel_id: &str,
        options: JoinOptions,
        factory: MediaFactory,
    ) -> ChatResult<JoinInfo> {
        // A join supersedes a pending rejoin, and a leave cancels this join.
        let intents = {
            let _active = lock(&self.voice.active);
            self.voice.joins.fetch_add(1, Ordering::SeqCst);
            self.voice.intents.fetch_add(1, Ordering::SeqCst) + 1
        };
        *lock(&self.voice.rejoin) = None;
        {
            // The call that was joining again is gone with the rejoin.
            let mut call = lock(&self.voice.call);
            if call.as_ref().is_some_and(|c| c.state.reconnecting) {
                *call = None;
            }
        }
        self.voice_join_unless_superseded(channel_id, options, factory, Some(intents), true)
            .await?
            .ok_or_else(|| ChatError::protocol("left while joining"))
    }

    /// [`Self::voice_join`]; with `intents`, a join the app superseded meanwhile (joined or left:
    /// the count is no longer `intents`) gives the host's connection back and installs nothing
    /// (`None`). `options` carry the mute and deafen to join with; a change of the user's during
    /// the request is sent once the join is installed. `app` is a join of the app, which, once
    /// installed, ends any rejoin under way.
    #[allow(clippy::too_many_lines)]
    async fn voice_join_unless_superseded(
        self: &Arc<Self>,
        channel_id: &str,
        options: JoinOptions,
        factory: MediaFactory,
        intents: Option<u64>,
        app: bool,
    ) -> ChatResult<Option<JoinInfo>> {
        // What the user saw when they joined.
        let was_private = self.told_private(channel_id);
        self.voice_ready().await?;
        // Read before the check below: a newer join that comes after it is then always seen.
        let joins = self.voice.joins.load(Ordering::SeqCst);
        if intents.is_some_and(|i| i != self.voice.intents.load(Ordering::SeqCst)) {
            return Ok(None);
        }
        let body = json!({
            "self_mute": options.self_mute, "self_deaf": options.self_deaf, "ring": options.ring,
        });
        let api = self.voice_api();
        let path = api_path!("/channels/{}/voice", channel_id);
        // The group of a channel that was just made comes a moment after it.
        let mut tries = 0;
        let info: JoinInfo = loop {
            match api.typed(Method::POST, &path, &[], Some(&body)).await {
                Err(err)
                    if tries < 25
                        && matches!(err.code(), Some(crate::chat::ChatErrorCode::GroupPending)) =>
                {
                    tries += 1;
                    crate::rt::sleep(Duration::from_millis(200)).await;
                    if intents.is_some_and(|i| i != self.voice.intents.load(Ordering::SeqCst)) {
                        return Ok(None);
                    }
                }
                other => break other?,
            }
        };
        // Superseded during the request: nothing is made or cached for it, only the host's
        // connection is given back.
        if intents.is_some_and(|i| i != self.voice.intents.load(Ordering::SeqCst)) {
            self.voice_give_back(&api, &path, joins).await;
            return Ok(None);
        }
        lock(&self.voice.cache).joined(&info.state, &info.participants);
        let conn = info.state.connection_id.clone();
        *lock(&self.voice.pending) = Some((conn.clone(), None));
        let media = match factory.make(info.clone()).await {
            Ok(media) => media,
            Err(err) => {
                self.take_pending(&conn);
                // The cache must not show us in the room until the host's `voice_state.remove`.
                lock(&self.voice.cache)
                    .remove(&json!({ "channel_id": channel_id, "connection_id": conn }));
                // The host holds a connection now: give it back.
                self.voice_give_back(&api, &path, joins).await;
                return Err(err);
            }
        };
        let session = VoiceSession::new(
            channel_id,
            &info.state.connection_id,
            media,
            self.voice_io(),
        );
        session.opened(was_private);
        // Checked and installed under one lock, which a leave takes to count itself.
        let sent = (options.self_mute, options.self_deaf);
        let (installed, ended, resend) = {
            let mut active = lock(&self.voice.active);
            let ended = self.take_pending(&conn);
            let (installed, resend) =
                if intents.is_some_and(|i| i != self.voice.intents.load(Ordering::SeqCst)) {
                    (None, None)
                } else {
                    let resend = self.voice_install_call(channel_id, &info.state, sent);
                    if app {
                        // The app's join is the newest: a rejoin of a lost call that still waits
                        // finds the count changed and leaves the device alone.
                        *lock(&self.voice.rejoin) = None;
                        self.voice.intents.fetch_add(1, Ordering::SeqCst);
                    }
                    let old = active.replace(Active {
                        session: Arc::clone(&session),
                        gateway_session: self.voice.gateway_sessions.load(Ordering::SeqCst),
                        options,
                        factory,
                    });
                    (Some(old), resend)
                };
            (installed, ended, resend)
        };
        let Some(old) = installed else {
            session.close();
            // The host's `voice_state.remove` follows; the cache must not show us in the room
            // in the meantime.
            lock(&self.voice.cache)
                .remove(&json!({ "channel_id": channel_id, "connection_id": conn }));
            self.voice_give_back(&api, &path, joins).await;
            return Ok(None);
        };
        if let Some(old) = old {
            old.session.close();
        }
        self.voice_emit(VoiceEvent::Joined {
            channel_id: channel_id.to_owned(),
            connection_id: info.state.connection_id.clone(),
        });
        self.spawn_ice_refresh(&session, info.expires_at);
        if let Some((mute, deaf)) = resend {
            // The user changed mute or deafen while the join request was under way.
            let this = Arc::clone(self);
            let channel_id = channel_id.to_owned();
            crate::rt::spawn(async move {
                if let Err(err) = this
                    .voice_patch_self(&channel_id, Some(mute), Some(deaf))
                    .await
                {
                    tracing::warn!(%err, "sending the mute chosen during the join failed");
                }
            });
        }
        self.voice_push_keys().await;
        session.start().await;
        if let Some(data) = ended {
            // The host ended the connection before it was installed (e.g. a move).
            self.on_voice_disconnect(&data);
        }
        Ok(Some(info))
    }

    /// The join of `channel_id` is installed: the call is there, not reconnecting, with the
    /// user's mute and deafen. Returns those, when they differ from `sent` (what the join's
    /// request carried).
    fn voice_install_call(
        &self,
        channel_id: &str,
        state: &VoiceState,
        sent: (bool, bool),
    ) -> Option<(bool, bool)> {
        // The host mutes whoever deafens.
        let sent = (sent.0 || sent.1, sent.1);
        let mut call = lock(&self.voice.call);
        if let Some(c) = call
            .as_mut()
            .filter(|c| c.state.reconnecting && c.state.channel_id == channel_id)
        {
            c.state.reconnecting = false;
            c.last = state.clone();
            let now = (c.state.self_mute, c.state.self_deaf);
            return (now != sent).then_some(now);
        }
        *call = Some(OwnCall {
            id: self.voice.call_ids.fetch_add(1, Ordering::SeqCst),
            seq: 0,
            state: VoiceCallState {
                channel_id: channel_id.to_owned(),
                reconnecting: false,
                self_mute: sent.0,
                self_deaf: sent.1,
            },
            last: state.clone(),
        });
        None
    }

    /// Hands the media of this host's voice session the room's keys of its media group's
    /// current epoch (§6.1, §6.2): the voice channel's scope group or the DM's group, whichever
    /// the cached channel names now (a scope change switches groups, §6.4). Nothing while this
    /// device is not in the group yet (C-8). While the group is held (spec §4.2.7) the call sends
    /// nothing, and the application is told.
    pub(crate) async fn voice_push_keys(&self) {
        let Some(session) = self.voice_session() else {
            return;
        };
        let Some(gid) = self.media_group(&session.channel_id) else {
            return;
        };
        // The media group is checked again under the engine lock, and the keys are handed over
        // before releasing it: a push of a group the channel no longer names (a scope change
        // raced it) must not switch the media back, and pushes are serialised by the lock.
        let engine = self.engine.lock().await;
        if self.media_group(&session.channel_id).as_ref() != Some(&gid) {
            return;
        }
        let Some((expected, private)) = self.expected_group_and_lock(&session.channel_id) else {
            return;
        };
        if session.opened(private) {
            // More people could listen than the application shows: it hears of it first.
            session.hold_media(false);
            drop(engine);
            self.go_on_once_told(session);
            return;
        }
        self.note_expected(&engine, &expected);
        let secret = match engine.media_secret(&gid, &expected) {
            Ok(secret) => secret,
            Err(E2eeError::GroupMismatch) => {
                self.voice_group_misfit(&session.channel_id);
                return;
            }
            // Somebody is in the group who does not belong there, and could listen.
            Err(E2eeError::NotApproved(_)) => {
                // Unless they left a moment ago and are about to be removed: nothing is said.
                if session.hold_media(engine.quiet_for(&gid).is_none())
                    && let Some(held) = engine.held_by(&gid)
                {
                    self.emit_refused(&gid, held, Some(session.channel_id.clone()));
                }
                return;
            }
            // A member is still to be looked at again, or the host is asked about somebody in
            // it; then the call goes on.
            Err(E2eeError::CertPending | E2eeError::MembersUnknown) => {
                session.hold_media(false);
                drop(engine);
                self.look_at_held(vec![gid]);
                return;
            }
            Err(_) => return,
        };
        let members = engine.group_members(&gid).unwrap_or_default();
        session.set_media_keys(KeyUpdate {
            channel_id: session.channel_id.clone(),
            connection_id: session.connection_id.clone(),
            group_id: gid.to_b64u(),
            epoch: secret.epoch,
            epoch_secret: secret.secret,
            own_leaf: Some(secret.own_leaf),
            members: members
                .into_iter()
                .filter_map(|m| {
                    let d = m.device?;
                    Some(MediaMember {
                        leaf: m.leaf_index,
                        fid: d.fid,
                        session_id: d.session_id,
                    })
                })
                .collect(),
        });
    }

    /// The call goes on once the application has taken the news that the channel is no longer
    /// private ([`Event::ChannelUpdated`], which is on its way to it already).
    fn go_on_once_told(&self, session: Arc<VoiceSession>) {
        let Some(this) = self
            .registry
            .upgrade()
            .and_then(|r| r.connected(&self.host))
        else {
            return;
        };
        if !session.start_telling() {
            return;
        }
        // The news may not be on its way: the cache can have lost the channel in between.
        self.tell_channel_if_changed(&session.channel_id);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let _ = self.events.send(ToApp::Told(tx));
        let again: BoxFuture<'static, ()> = Box::pin(async move {
            if rx.await.is_ok() {
                session.app_knows();
                this.voice_push_keys().await;
            }
        });
        super::super::life::spawn(&self.life, again);
    }

    /// Whether this host's call sends nothing because its group is held.
    pub(crate) fn call_is_held(&self) -> bool {
        self.voice_session().is_some_and(|s| s.is_held())
    }

    /// Something was heard that the held call may have waited for: it tries again.
    pub(crate) fn resume_call_soon(&self) {
        if !self.call_is_held() {
            return;
        }
        let Some(this) = self
            .registry
            .upgrade()
            .and_then(|r| r.connected(&self.host))
        else {
            return;
        };
        let again: BoxFuture<'static, ()> = Box::pin(async move { this.voice_push_keys().await });
        super::super::life::spawn(&self.life, again);
    }

    /// The group named for the room does not fit it (§4.3.9): no keys come from it. What is
    /// known about the channel may be out of date, so it is read again, not too often.
    fn voice_group_misfit(&self, channel_id: &str) {
        const PAUSE: Duration = Duration::from_secs(5);
        {
            let mut last = self
                .voice_misfit
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if last.is_some_and(|t| t.elapsed() < PAUSE) {
                return;
            }
            *last = Some(Instant::now());
        }
        tracing::warn!(host = %self.host, channel = %channel_id, "the group named for a voice channel is not the channel's");
        let Some(this) = self
            .registry
            .upgrade()
            .and_then(|r| r.connected(&self.host))
        else {
            return;
        };
        let channel_id = channel_id.to_owned();
        let again: BoxFuture<'static, ()> = Box::pin(async move {
            if this.refresh_channel(&channel_id).await.is_ok() {
                this.voice_push_keys().await;
            }
        });
        super::super::life::spawn(&self.life, again);
    }

    pub(crate) async fn voice_media_catch_up(self: &Arc<Self>, channel_id: &str) -> ChatResult<()> {
        if let Some(gid) = self.media_group(channel_id) {
            self.catch_up(&gid).await?;
        }
        self.voice_push_keys().await;
        Ok(())
    }

    /// Leaves the room: stops sending, `DELETE .../voice`, and closes the media once the host
    /// has answered, or after [`LEAVE_WAIT`]. Not before: the host takes a connection that
    /// closes for a lost one.
    pub(crate) async fn voice_leave(&self, channel_id: &str) -> ChatResult<()> {
        {
            // Cancels every join, rejoin and move join under way, and ends the call.
            let _active = lock(&self.voice.active);
            self.voice.intents.fetch_add(1, Ordering::SeqCst);
            let mut call = lock(&self.voice.call);
            if call
                .as_ref()
                .is_some_and(|c| c.state.channel_id == channel_id || c.state.reconnecting)
            {
                *call = None;
            }
        }
        let ours = self
            .voice_session()
            .filter(|s| s.channel_id == channel_id)
            .map(|s| s.connection_id.clone());
        // The call is cleared above; nothing is kept for a rejoin. The session is out of the
        // way of any later join, and closes when this is dropped, also with the whole future.
        let ending = ours.as_ref().and_then(|_| {
            let ended = self.voice_take(|a| a.session.channel_id == channel_id, |_| {}, false)?;
            ended.session.hang_up();
            Some(CloseOnDrop(ended.session))
        });
        // Also during a rejoin's backoff: nothing to join again after a leave.
        *lock(&self.voice.rejoin) = None;
        let api = self.voice_api();
        let path = api_path!("/channels/{}/voice", channel_id);
        let mut request = std::pin::pin!(api.call(Method::DELETE, &path, &[], None));
        let answered = crate::rt::timeout(LEAVE_WAIT, request.as_mut()).await;
        drop(ending);
        let left = match answered {
            Ok(left) => left,
            Err(_) => request.await,
        };
        // Without a connection (a rejoin's wait) the host has nothing to end; a join that
        // is under way gives its connection back itself.
        if ours.is_some() {
            left?;
        }
        if let Some(connection_id) = ours {
            // The host's `voice_state.remove` follows; the cache must not show us in the room
            // in the meantime.
            lock(&self.voice.cache)
                .remove(&json!({ "channel_id": channel_id, "connection_id": connection_id }));
        }
        Ok(())
    }

    /// Fetches fresh credentials a little before the join's expire (§5.3) and hands them to
    /// the media engine for its next ICE restart.
    fn spawn_ice_refresh(self: &Arc<Self>, session: &Arc<VoiceSession>, expires_at: u64) {
        if expires_at == 0 {
            return;
        }
        let (this, session) = (Arc::downgrade(self), Arc::downgrade(session));
        crate::rt::spawn(async move {
            let mut expires_at = expires_at;
            loop {
                let wait = expires_at
                    .saturating_sub(crate::chat::now_ms())
                    .saturating_sub(ICE_MARGIN_MS)
                    .max(30_000);
                crate::rt::sleep(Duration::from_millis(wait)).await;
                let (Some(this), Some(session)) = (this.upgrade(), session.upgrade()) else {
                    return;
                };
                if this
                    .voice_session()
                    .is_none_or(|s| !Arc::ptr_eq(&s, &session))
                {
                    return;
                }
                match this.voice_ice_servers().await {
                    Ok(fresh) => {
                        expires_at = fresh.expires_at;
                        session.set_ice_servers(fresh.ice_servers);
                        if expires_at == 0 {
                            return;
                        }
                    }
                    Err(err) => {
                        tracing::debug!(%err, "refreshing the ICE servers failed");
                        expires_at = crate::chat::now_ms() + 60_000 + ICE_MARGIN_MS;
                    }
                }
            }
        });
    }

    /// `GET /ice-servers` (§5.3).
    pub(crate) async fn voice_ice_servers(&self) -> ChatResult<IceServers> {
        self.voice_api()
            .typed(Method::GET, "/ice-servers", &[], None)
            .await
    }

    pub(crate) async fn voice_set_self(
        &self,
        channel_id: &str,
        self_mute: Option<bool>,
        self_deaf: Option<bool>,
    ) -> ChatResult<VoiceState> {
        // Without a connection (between lost or moved and joined) the change is kept for the
        // join, which sends it if its request was already under way.
        let (id, seq) = {
            let mut call = lock(&self.voice.call);
            let c = call.as_mut().filter(|c| c.state.channel_id == channel_id);
            if let Some(c) = c {
                c.seq += 1;
                if c.state.reconnecting {
                    Self::store_self(c, self_mute, self_deaf);
                    return Ok(c.last.clone());
                }
                (Some(c.id), c.seq)
            } else {
                (None, 0)
            }
        };
        let state = self
            .voice_patch_self(channel_id, self_mute, self_deaf)
            .await;
        // Kept for the call (it may have moved or lost its connection meanwhile), unless a
        // newer change of the user's came since.
        if let Some(id) = id
            && state.is_ok()
            && let Some(c) = lock(&self.voice.call)
                .as_mut()
                .filter(|c| c.id == id && c.seq == seq)
        {
            Self::store_self(c, self_mute, self_deaf);
        }
        match state {
            Err(err) => {
                // The connection was lost while the request was under way.
                let mut call = lock(&self.voice.call);
                match call
                    .as_mut()
                    .filter(|c| Some(c.id) == id && c.state.reconnecting)
                {
                    Some(c) => {
                        Self::store_self(c, self_mute, self_deaf);
                        Ok(c.last.clone())
                    }
                    None => Err(err),
                }
            }
            ok => ok,
        }
    }

    /// Stores the user's change in the call; the host sets `self_mute` whenever `self_deaf` is
    /// set, and so do we, so a join again matches what the host showed.
    fn store_self(c: &mut OwnCall, self_mute: Option<bool>, self_deaf: Option<bool>) {
        c.state.self_mute = self_mute.unwrap_or(c.state.self_mute);
        c.state.self_deaf = self_deaf.unwrap_or(c.state.self_deaf);
        c.state.self_mute |= c.state.self_deaf;
        c.last.self_mute = c.state.self_mute;
        c.last.self_deaf = c.state.self_deaf;
    }

    /// `PATCH .../voice/me`: the request of [`Self::voice_set_self`].
    async fn voice_patch_self(
        &self,
        channel_id: &str,
        self_mute: Option<bool>,
        self_deaf: Option<bool>,
    ) -> ChatResult<VoiceState> {
        let body = json!({ "self_mute": self_mute, "self_deaf": self_deaf });
        let body = Value::Object(
            body.as_object()
                .into_iter()
                .flatten()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        );
        let state: VoiceState = self
            .voice_api()
            .typed(
                Method::PATCH,
                &api_path!("/channels/{}/voice/me", channel_id),
                &[],
                Some(&body),
            )
            .await?;
        lock(&self.voice.cache).update(&serde_json::to_value(&state).unwrap_or_default());
        Ok(state)
    }

    /// `PATCH /channels/{cid}/voice/{fid}`: server mute or deafen (§2.5), or move (`to`:
    /// `Some(Some(channel))`) or disconnect (`Some(None)`) a participant. A disconnect or a move
    /// answers `None`.
    pub(crate) async fn voice_moderate(
        &self,
        channel_id: &str,
        fid: &str,
        patch: &ModerationPatch,
        to: Option<Target<'_>>,
    ) -> ChatResult<Option<VoiceState>> {
        let mut body =
            serde_json::to_value(patch).map_err(|e| ChatError::protocol(e.to_string()))?;
        match to {
            Some(Target::Room(room)) => body["channel_id"] = json!(room),
            Some(Target::Nowhere) => body["channel_id"] = Value::Null,
            None => {}
        }
        let answer = self
            .voice_api()
            .call(
                Method::PATCH,
                &api_path!("/channels/{}/voice/{}", channel_id, fid),
                &[],
                Some(&body),
            )
            .await?;
        Ok(serde_json::from_value(answer).ok())
    }

    /// `PATCH /communities/{id}/members/{fid}/voice`: the stored server mute and deafen of a
    /// member who is not connected (§2.5). Returns `(server_mute, server_deaf)`.
    pub(crate) async fn voice_member(
        &self,
        community_id: &str,
        fid: &str,
        patch: &ModerationPatch,
    ) -> ChatResult<(bool, bool)> {
        let body = serde_json::to_value(patch).map_err(|e| ChatError::protocol(e.to_string()))?;
        let answer = self
            .voice_api()
            .call(
                Method::PATCH,
                &api_path!("/communities/{}/members/{}/voice", community_id, fid),
                &[],
                Some(&body),
            )
            .await?;
        Ok((
            answer["server_mute"].as_bool().unwrap_or(false),
            answer["server_deaf"].as_bool().unwrap_or(false),
        ))
    }

    /// `GET /channels/{cid}/voice`: the participants as the host lists them now.
    pub(crate) async fn voice_participants(&self, channel_id: &str) -> ChatResult<Vec<VoiceState>> {
        let answer = self
            .voice_api()
            .call(
                Method::GET,
                &api_path!("/channels/{}/voice", channel_id),
                &[],
                None,
            )
            .await?;
        Ok(serde_json::from_value(answer["items"].clone()).unwrap_or_default())
    }

    // The DM call routes (§7, server since V1h).

    pub(crate) async fn call_get(&self, channel_id: &str) -> ChatResult<Call> {
        self.voice_api()
            .call(
                Method::GET,
                &api_path!("/channels/{}/call", channel_id),
                &[],
                None,
            )
            .await
    }

    pub(crate) async fn call_ring(&self, channel_id: &str, fids: &[String]) -> ChatResult<Call> {
        let body = if fids.is_empty() {
            json!({})
        } else {
            json!({ "fids": fids })
        };
        self.voice_api()
            .call(
                Method::POST,
                &api_path!("/channels/{}/call/ring", channel_id),
                &[],
                Some(&body),
            )
            .await
    }

    pub(crate) async fn call_decline(&self, channel_id: &str) -> ChatResult<()> {
        self.voice_api()
            .call(
                Method::POST,
                &api_path!("/channels/{}/call/decline", channel_id),
                &[],
                None,
            )
            .await?;
        Ok(())
    }

    pub(crate) async fn calls_list(
        &self,
        channel_id: &str,
        after: Option<&str>,
        limit: Option<u32>,
    ) -> ChatResult<CallPage> {
        let mut query = Vec::new();
        if let Some(after) = after {
            query.push(("after", after.to_owned()));
        }
        if let Some(limit) = limit {
            query.push(("limit", limit.to_string()));
        }
        self.voice_api()
            .typed(
                Method::GET,
                &api_path!("/channels/{}/calls", channel_id),
                &query,
                None,
            )
            .await
    }

    // ---- reads ------------------------------------------------------------------

    pub(crate) fn voice_room(&self, channel_id: &str) -> Vec<VoiceState> {
        lock(&self.voice.cache).room(channel_id)
    }

    pub(crate) fn voice_busy_rooms(&self) -> Vec<String> {
        lock(&self.voice.cache).busy_rooms()
    }

    pub(crate) fn voice_speaking(&self, channel_id: &str) -> Option<Speaking> {
        lock(&self.voice.cache).speaking(channel_id)
    }

    pub(crate) fn voice_calls(&self) -> Vec<Call> {
        lock(&self.voice.cache).calls()
    }

    pub(crate) fn voice_own(&self) -> Option<VoiceState> {
        lock(&self.voice.cache).own()
    }

    pub(crate) fn voice_call(&self) -> Option<VoiceCallState> {
        lock(&self.voice.call).as_ref().map(|c| c.state.clone())
    }

    /// The client closes: the session ends locally and nothing is joined again.
    pub(crate) fn voice_shutdown(&self) {
        let ended = {
            let mut active = lock(&self.voice.active);
            self.voice.intents.fetch_add(1, Ordering::SeqCst);
            *lock(&self.voice.call) = None;
            active.take()
        };
        *lock(&self.voice.rejoin) = None;
        if let Some(a) = ended {
            a.session.close();
        }
    }
}
