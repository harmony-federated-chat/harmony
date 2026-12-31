// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The shared core of a chat client: the engine, the HTTP API, the channel cache and the
//! handling of every gateway event, including all of the MLS housekeeping.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use crate::rt::Instant;

use futures_util::StreamExt as _;
use harmony_core::gateway::{Envelope as GwEnvelope, GatewayNamespace, ServerPayload};
use harmony_core::namespace::Namespace;
use harmony_e2ee::content::{Emoji, Envelope, EnvelopeKind};
use harmony_e2ee::wire::{
    AppMessage, AppMessageRequest, ClaimedKeyPackage, CommitEvent, CommitKind, CommitRequest,
    CreateGroupRequest, DeviceRef, Group, GroupInfoResponse, GroupNeeded, HistoryRequestEvent,
    KeyEpoch, ReconcileLease, RemoveEntry, WelcomeItem,
};
use harmony_e2ee::{
    AppMessageOutcome, B64, CertResolver, ChannelGroup, CommitOutcome, Decrypted, E2eeEngine,
    E2eeError,
};
use reqwest::Method;
use serde_json::{Value, json};
use tokio::sync::{Mutex, MutexGuard, Notify, OwnedMutexGuard, Semaphore, mpsc, oneshot};

use super::error::{ChatError, ChatErrorCode, ChatResult};
use super::events::{Event, HostEvent, ToApp, translate_plain};
use super::http::Api;
use super::members::is_members_unknown;
use super::message::{
    Message, MessageContent, Pending, Reaction, body_from, content_from, only_attached,
};
use super::model::{Channel, CommunityView, Paged, Ready};
use super::storage::Persist;
use crate::gateway::{GatewayClient, GatewayEvent};

/// What the engine's storage must be.
pub trait ClientStorage: harmony_e2ee::Storage + Persist + Send + Sync + 'static {}
impl<T: harmony_e2ee::Storage + Persist + Send + Sync + 'static> ClientStorage for T {}

/// The shortest time between two uploads of keys to the vault (spec §4.9.1: five minutes).
static VAULT_INTERVAL_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(300_000);

static RETRY_PAUSE_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1000);

/// Changes the first pause of the retries of waiting messages and edits, which doubles up to 60
/// times that; for tests only.
#[doc(hidden)]
pub fn set_retry_pause(pause: Duration) {
    RETRY_PAUSE_MS.store(
        u64::try_from(pause.as_millis()).unwrap_or(u64::MAX),
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// Changes the time between vault uploads; for tests only.
#[doc(hidden)]
pub fn set_vault_upload_interval(interval: Duration) {
    VAULT_INTERVAL_MS.store(
        u64::try_from(interval.as_millis()).unwrap_or(u64::MAX),
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// Where the upload of keys to the vault stands.
#[derive(Default)]
struct VaultSchedule {
    /// A task is uploading, or waiting out the interval after an upload.
    running: bool,
    /// Keys arrived while the task ran: upload again once the interval is over.
    dirty: bool,
}

/// The longest a request made with the engine locked may take.
const LOCKED_REQUEST_LIMIT: Duration = Duration::from_secs(10);
/// How many unused key packages a device keeps on the server.
const KEY_PACKAGE_TARGET: usize = 30;
/// Below this the device tops up.
const KEY_PACKAGE_LOW: usize = 20;
/// How long a channel without a group is waited for.
const GROUP_WAIT: Duration = Duration::from_secs(20);
/// One wait for a channel's group to fit its permissions, which change one after the other, and
/// how many of them there are before the group counts as wrong. The channel is read again on the
/// second and then every few seconds.
const GROUP_NEWS_WAIT: Duration = Duration::from_millis(200);
pub(crate) const GROUP_NEWS_TRIES: u32 = 100;
const HISTORY_TRIES: u32 = 25;
/// How many channels and devices may wait at one host for their `history.request` to fit: a
/// newcomer asking about every channel of the largest community (500) is within it.
const HISTORY_WAITING: usize = 512;
/// The requests kept for one of them; a device asks again a few seconds later at the earliest.
const HISTORY_PER_TASK: usize = 4;

/// The `history.request`s waiting, by channel and requesting device.
#[derive(Default)]
struct HistoryWaiting(HashMap<(String, String, String), Vec<HistoryRequestEvent>>);

impl HistoryWaiting {
    /// Keeps the request; the key if a task is to be started for it.
    fn add(&mut self, ev: HistoryRequestEvent) -> Option<(String, String, String)> {
        let by = &ev.requester;
        let key = (ev.channel_id.clone(), by.fid.clone(), by.session_id.clone());
        if let Some(waiting) = self.0.get_mut(&key) {
            if waiting.len() == HISTORY_PER_TASK {
                waiting.remove(0);
            }
            waiting.push(ev);
            return None;
        }
        if self.0.len() == HISTORY_WAITING {
            tracing::warn!(channel = %ev.channel_id, "too many history requests are waiting");
            return None;
        }
        self.0.insert(key.clone(), vec![ev]);
        Some(key)
    }

    fn pending(&self, key: &(String, String, String)) -> Vec<HistoryRequestEvent> {
        self.0.get(key).cloned().unwrap_or_default()
    }

    /// Drops an answered request, and the key with its last one.
    fn settled(&mut self, key: &(String, String, String), request_id: &str) {
        if let Some(waiting) = self.0.get_mut(key) {
            waiting.retain(|ev| ev.request_id != request_id);
            if waiting.is_empty() {
                self.0.remove(key);
            }
        }
    }
}

/// Whether to read the channel again on the `n`th wait for its group to fit.
pub(crate) fn refresh_due(n: u32) -> bool {
    n % 25 == 1
}
/// How long `Ready` waits for the groups that can be brought up to date at once; the others are
/// finished afterwards.
const READY_BUDGET: Duration = Duration::from_secs(3);
/// How long the queued application messages wait for the first try of every group.
const FIRST_TRY_WAIT: Duration = Duration::from_secs(2);
/// How many groups (or welcomes) are worked on at a time.
const GROUPS_AT_ONCE: usize = 8;
/// The first pause before a group or a welcome is tried again.
/// How long an application message waits at most before it is tried again.
const READ_AGAIN: Duration = Duration::from_secs(3);
const SETTLE_PAUSE: Duration = Duration::from_millis(200);

/// What the application was told about a community channel.
struct Told {
    community: String,
    /// [`super::scope::view_of`].
    view: (bool, Option<B64>),
}

pub(crate) struct Inner<S: ClientStorage> {
    pub(crate) api: Api,
    pub(crate) host: String,
    /// One engine per device, shared by the connections to all hosts.
    pub(crate) engine: Arc<Mutex<E2eeEngine<S>>>,
    /// Whether this is the connection to the actor's home server (the provider, §3.1).
    pub(crate) home: bool,
    /// The largest attachment this server takes, as its last `ready` said; the ceiling until
    /// there was one, so that the server decides.
    pub(crate) attachment_bytes: AtomicU64,
    pub(crate) registry: std::sync::Weak<super::hosts::Registry<S>>,
    pub(crate) life: Arc<super::life::Life>,
    pub(crate) resolver: Arc<dyn CertResolver + Send + Sync>,
    pub(crate) me: DeviceRef,
    pub(crate) events: mpsc::UnboundedSender<ToApp>,
    pub(crate) gateway: GatewayClient,
    channels: StdMutex<HashMap<String, Channel>>,
    /// What the application was last told about each community channel. It stays when the channel
    /// leaves the cache: an answer without it is no news for the application. Locked after
    /// `channels` where both are.
    told: StdMutex<HashMap<String, Told>>,
    group_changed: Notify,
    /// Certificate lookups for personas that are not waited for any more.
    pub(crate) slow_lookups: super::profiles::SlowLookups,
    /// The actor's own profile: what may be signed of it, and how far that is.
    pub(super) own_profile: super::signed_profiles::Own,
    history_asked: StdMutex<HashMap<String, Instant>>,
    /// The channels whose keys are about to be asked for.
    history_due: StdMutex<HashSet<String>>,
    history_waiting: StdMutex<HistoryWaiting>,
    /// When a voice channel was last read again because its group did not fit it.
    pub(super) voice_misfit: StdMutex<Option<Instant>>,
    /// Raw envelopes of messages announced while unreadable, retried when keys arrive.
    pending: StdMutex<Vec<Value>>,
    /// `reaction.add` events announced while unreadable, retried like `pending`.
    late_reactions: StdMutex<Vec<Value>>,
    /// Welcomes that waited in vain for a member's certificate, retried when one arrives.
    welcomes: StdMutex<Vec<Value>>,
    /// This device waits for approval (§4.2.7).
    pub(crate) waiting: std::sync::atomic::AtomicBool,
    /// Link secrets and comparison codes of device approval (§4.2.7).
    pub(crate) pairing: StdMutex<super::approval::Pairing>,
    /// What the host last said about this session's continuity mode (core §11.3).
    continuity: StdMutex<harmony_core::continuity::ContinuityState>,
    /// harmony-voice: the host's voice state and this device's connection.
    pub(crate) voice: super::voice::VoiceHost,
    vault_upload: StdMutex<VaultSchedule>,
    /// One at a time: uploading keys, and making, replacing or deleting the backup.
    pub(crate) vault_gate: Mutex<()>,
    /// The key backup as the application was last told of it.
    pub(crate) backup_told: StdMutex<super::model::VaultStatus>,
    /// One per group: held by whoever catches it up, joins it or settles its join.
    group_guards: StdMutex<HashMap<String, Arc<Mutex<()>>>>,
    /// The groups a background task is working on; `true`: there is more to do for it.
    settling: StdMutex<HashMap<String, bool>>,
    group_slots: Semaphore,
    /// Something that was waited for, such as a certificate, may be there now.
    cert_arrived: Notify,
    /// A read of the queued application messages is due ([`Inner::read_app_messages_later`]).
    reading_later: AtomicBool,
    /// Edits that could not be applied yet, in the order they arrived.
    edits: StdMutex<Vec<QueuedEdit>>,
    /// One pass over the queued edits at a time.
    flushing: Mutex<()>,
    /// The newest edit of each message that was read, by the message's id.
    seen_edits: StdMutex<HashMap<String, Envelope>>,
    /// The heads of messages that were read, by id: what reactions to them are checked with.
    targets: StdMutex<HashMap<String, Envelope>>,
    /// The edits that cannot be read yet (see [`Inner::late`]).
    late_edits: StdMutex<Vec<Value>>,
    /// Counts the arrivals of keys, commits and edits that the application was told of.
    arrived: AtomicU64,
    /// A wait while a page is read, for tests ([`super::client::ChatClient::set_page_pause`]).
    pub(super) page_pause: StdMutex<Option<Duration>>,
    /// Held while a page is read: several at once would each take as long as all of them.
    pub(super) reading: Mutex<()>,
    /// The sends under way.
    pub(super) sends: super::sends::Sends,
    /// Messages of devices that are not known to be approved.
    pub(super) senders: super::senders::Senders,
    /// Who is in the communities, as far as the application and the host were asked.
    pub(super) lists: super::members::Lists,
    /// A task that retries the catch-up of pending messages and the queued edits.
    pending_retry: std::sync::atomic::AtomicBool,
    /// One task at a time tells the groups of revocations.
    pub(super) telling: Mutex<()>,
    /// How long this device waits for its turn to ask a provider, for tests.
    pub(super) fixed_turn: std::sync::Mutex<Option<Duration>>,
    /// Looking after the published DM request key: one at a time, and how often it was begun.
    pub(super) mending: Mutex<()>,
    pub(super) mended: std::sync::atomic::AtomicU64,
}

/// The pauses before a commit that got no answer is posted again.
const COMMIT_RETRY_PAUSES: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(3),
    Duration::from_secs(9),
];

/// How long a write of the key storage may take.
const STORE_LIMIT: Duration = Duration::from_secs(10);

/// The shortest time between two requests for the keys of a channel.
const HISTORY_PAUSE: Duration = Duration::from_secs(3);

/// How long to wait before asking for the keys of `channel`, or `None` if that is planned
/// already. `due` holds the channels with a plan, `last` when this one was asked for.
fn plan_ask(
    due: &mut HashSet<String>,
    channel: &str,
    last: Option<Instant>,
    now: Instant,
) -> Option<Duration> {
    due.insert(channel.to_owned()).then(|| {
        last.map_or(Duration::ZERO, |last| {
            HISTORY_PAUSE.saturating_sub(now.saturating_duration_since(last))
        })
    })
}

/// The announced reactions that wait to be read, over all messages.
const MAX_LATE_REACTIONS: usize = 500;

/// Whether two `reaction.add` or `reaction.remove` events are about the same reaction of a
/// message.
fn same_reaction(a: &Value, b: &Value) -> bool {
    ["channel_id", "message_id", "tag"]
        .iter()
        .all(|key| a[key] == b[key])
}

/// Keeps a `reaction.add` whose emoji cannot be read yet, once for each person, the newest
/// [`MAX_LATE_REACTIONS`].
fn keep_reaction(waiting: &mut Vec<Value>, data: &Value) {
    forget_reaction(waiting, data);
    if waiting.len() >= MAX_LATE_REACTIONS {
        waiting.remove(0);
    }
    waiting.push(data.clone());
}

/// A later event says how many there are now: what waits is not shown with an older count.
fn recount_reaction(waiting: &mut [Value], data: &Value) {
    for other in waiting.iter_mut().filter(|w| same_reaction(w, data)) {
        other["count"] = data["count"].clone();
    }
}

/// Drops the waiting reaction of the person of `data`.
fn forget_reaction(waiting: &mut Vec<Value>, data: &Value) {
    waiting.retain(|w| !(same_reaction(w, data) && w["fid"] == data["fid"]));
}

/// A list may bring a message that waits for its key with an edit that was made while this device
/// was away: the waiting one takes its place, or it would be shown with the old text.
fn renew_parked(parked: &mut [Value], raw: &Value) {
    let edited = |raw: &Value| raw["latest_edit"]["client_ts"].as_u64();
    let same = |p: &&mut Value| {
        ["id", "channel_id", "author"]
            .iter()
            .all(|key| p[key].is_string() && p[key] == raw[key])
    };
    if let Some(waiting) = parked.iter_mut().find(same)
        && edited(waiting) < edited(raw)
    {
        *waiting = raw.clone();
    }
}

/// Keeps `env` as the newest edit read of this message.
fn remember_edit(seen: &mut HashMap<String, Envelope>, message_id: &str, env: &Envelope) {
    if seen
        .get(message_id)
        .is_some_and(|newest| newest.client_ts > env.client_ts)
    {
        return;
    }
    if seen.len() >= MAX_SEEN_EDITS
        && !seen.contains_key(message_id)
        && let Some(any) = seen.keys().next().cloned()
    {
        seen.remove(&any);
    }
    seen.insert(message_id.to_owned(), env.clone());
}

/// The edits kept for later, and the tries each gets.
const MAX_QUEUED_EDITS: usize = 500;
const MAX_EDIT_ATTEMPTS: u32 = 8;
/// The messages whose newest edit is remembered.
const MAX_SEEN_EDITS: usize = 2000;
/// The samples read for one reaction of a message.
const MAX_SAMPLES: usize = 10;
/// The messages whose heads are kept to check reactions with.
const MAX_TARGETS: usize = 2000;

struct QueuedEdit {
    /// The `message.update` event.
    data: Value,
    attempts: u32,
    /// Tells this entry from every other.
    seq: u64,
}

/// Whether `env` is an envelope of this kind for this message. All of it is signed, so once `env`
/// is verified the author meant it so (§2.9.3).
fn is_for(env: &Envelope, kind: EnvelopeKind, channel_id: &str, message_id: &str) -> bool {
    env.kind == kind && env.channel_id == channel_id && env.target_id.as_deref() == Some(message_id)
}

/// The host answered and said no (an error code with a 4xx status). Anything else (the
/// network, a timeout, a 5xx) leaves open whether it took the request. So does 408: the host
/// answers it when its own time limit runs out, and the work goes on.
fn is_refusal(err: &ChatError) -> bool {
    matches!(
        err,
        ChatError::Api { status: status @ 400..=499, code, .. }
            if *status != 408
                && !matches!(code, ChatErrorCode::Other(c) if c.starts_with("HTTP_"))
    )
}

/// The host says that there is no such thing for this device.
fn is_shut_out(err: &ChatError) -> bool {
    is_refusal(err)
        && matches!(
            err,
            ChatError::Api {
                status: 403 | 404,
                ..
            }
        )
}

/// Certificates are still being fetched: try again shortly.
fn is_cert_pending(err: &ChatError) -> bool {
    matches!(err, ChatError::Crypto(m) if *m == E2eeError::CertPending.to_string())
}

/// A welcome is not to blame for this: a certificate is on its way, the host is busy (a 5xx, a
/// 408 or 429), or the network is gone.
fn can_be_taken_later(err: &ChatError) -> bool {
    is_cert_pending(err)
        || matches!(
            err,
            ChatError::Transport(_)
                | ChatError::Timeout(_)
                | ChatError::Api {
                    status: 408 | 429 | 500..=599,
                    ..
                }
        )
}

/// A device without approval is in the group or is being added to it (§4.2.7).
fn is_not_approved(err: &ChatError) -> bool {
    matches!(err, ChatError::Crypto(m) if m.starts_with("device not approved"))
}

pub(crate) fn b64_of(value: &Value) -> ChatResult<B64> {
    value
        .as_str()
        .and_then(B64::decode)
        .map(B64)
        .ok_or_else(|| ChatError::protocol("expected a b64u string"))
}

fn parse<T: serde::de::DeserializeOwned>(data: &Value, what: &str) -> ChatResult<T> {
    serde_json::from_value(data.clone()).map_err(|e| ChatError::protocol(format!("{what}: {e}")))
}

pub(crate) fn chat_namespace() -> Namespace {
    super::SERVICE
        .parse()
        .expect("the service name is a valid namespace")
}

/// Where the server says how many key packages of this device it holds.
pub(crate) const KEY_PACKAGE_COUNT: &str = "/mls/key-packages/count";

/// Uploads key packages when the device has fewer than [`KEY_PACKAGE_LOW`] or no last-resort one.
/// A fresh device does this before it connects the gateway: the host adds a device to groups as
/// soon as it knows it, and a lease that finds no key package is wasted for 30 s.
pub(crate) async fn top_up_key_packages<S: ClientStorage>(
    api: &Api,
    engine: &mut E2eeEngine<S>,
    count: Value,
) -> ChatResult<()> {
    let prepared = key_packages_to_upload(engine, &count)?;
    post_key_packages(api, prepared).await
}

/// New key packages, if the server has too few, and the wait for their private keys to be
/// stored.
fn key_packages_to_upload<S: ClientStorage>(
    engine: &mut E2eeEngine<S>,
    count: &Value,
) -> ChatResult<Option<(Value, impl Future<Output = ChatResult<()>> + Send + use<S>)>> {
    let have = usize::try_from(count["count"].as_u64().unwrap_or(0)).unwrap_or(0);
    let last_resort = count["last_resort"].as_bool().unwrap_or(false);
    if have >= KEY_PACKAGE_LOW && last_resort {
        return Ok(None);
    }
    let upload = engine.key_package_batch(KEY_PACKAGE_TARGET.saturating_sub(have), !last_resort)?;
    let body = serde_json::to_value(&upload).map_err(ChatError::crypto)?;
    Ok(Some((body, Inner::<S>::save_for_good(engine))))
}

async fn post_key_packages(
    api: &Api,
    prepared: Option<(Value, impl Future<Output = ChatResult<()>>)>,
) -> ChatResult<()> {
    let Some((body, saved)) = prepared else {
        return Ok(());
    };
    saved.await?;
    api.post("/mls/key-packages", &body).await?;
    Ok(())
}

impl<S: ClientStorage> Inner<S> {
    pub(crate) fn new(
        api: Api,
        host: String,
        home: bool,
        engine: Arc<Mutex<E2eeEngine<S>>>,
        me: DeviceRef,
        resolver: Arc<dyn CertResolver + Send + Sync>,
        events: mpsc::UnboundedSender<ToApp>,
        gateway: GatewayClient,
        registry: std::sync::Weak<super::hosts::Registry<S>>,
        life: Arc<super::life::Life>,
    ) -> Self {
        Self {
            api,
            host,
            home,
            attachment_bytes: AtomicU64::new(super::model::Limits::CEILING),
            registry,
            life,
            engine,
            resolver,
            me,
            events,
            gateway,
            channels: StdMutex::default(),
            seen_edits: StdMutex::default(),
            targets: StdMutex::default(),
            arrived: AtomicU64::new(0),
            page_pause: StdMutex::default(),
            reading: Mutex::default(),
            sends: super::sends::Sends::default(),
            late_edits: StdMutex::default(),
            senders: super::senders::Senders::default(),
            told: StdMutex::default(),
            group_changed: Notify::new(),
            slow_lookups: super::profiles::SlowLookups::default(),
            own_profile: super::signed_profiles::Own::default(),
            history_asked: StdMutex::default(),
            history_due: StdMutex::default(),
            history_waiting: StdMutex::default(),
            voice_misfit: StdMutex::default(),
            pending: StdMutex::default(),
            late_reactions: StdMutex::default(),
            welcomes: StdMutex::default(),
            waiting: std::sync::atomic::AtomicBool::new(false),
            pairing: StdMutex::default(),
            continuity: StdMutex::new(harmony_core::continuity::ContinuityState::Normal),
            voice: super::voice::VoiceHost::default(),
            vault_upload: StdMutex::default(),
            vault_gate: Mutex::new(()),
            backup_told: StdMutex::default(),
            group_guards: StdMutex::default(),
            settling: StdMutex::default(),
            group_slots: Semaphore::new(GROUPS_AT_ONCE),
            cert_arrived: Notify::new(),
            reading_later: AtomicBool::new(false),
            edits: StdMutex::default(),
            flushing: Mutex::new(()),
            lists: super::members::Lists::default(),
            pending_retry: std::sync::atomic::AtomicBool::new(false),
            telling: Mutex::new(()),
            fixed_turn: std::sync::Mutex::new(None),
            mending: Mutex::new(()),
            mended: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub(crate) fn emit(&self, mut event: Event) {
        if let Some(registry) = self.registry.upgrade() {
            registry.merge_statuses(&self.host, &mut event);
        }
        let _ = self.events.send(ToApp::from(HostEvent {
            host: self.host.clone(),
            event,
        }));
    }

    /// New keys arrived: tell the application and retry the messages announced as pending.
    pub(crate) async fn keys_updated(self: &Arc<Self>) {
        self.arrived.fetch_add(1, Ordering::SeqCst);
        self.emit(Event::KeysUpdated);
        self.voice_push_keys().await;
        self.check_senders().await;
        let resets = self.engine.lock().await.take_approval_resets();
        for fid in resets.unwrap_or_default() {
            self.emit(Event::DevicesReset { fid });
        }
        // The messages stay in the list while they are read, so that an edit or a deletion that
        // arrives meanwhile reaches them.
        let waiting: Vec<Value> = self.parked().clone();
        let mut without_key: Vec<String> = Vec::new();
        for seen in waiting {
            let mut raw = seen;
            loop {
                let message = self.message_from(&raw).await;
                let mut pending = self.parked();
                let Some(at) = pending.iter().position(|p| p["id"] == raw["id"]) else {
                    break; // deleted, or shown by another pass
                };
                if pending[at] != raw {
                    raw = pending[at].clone(); // edited meanwhile
                    continue;
                }
                match message {
                    Ok(m) if matches!(m.content, MessageContent::Pending(_)) => {
                        if m.content == MessageContent::Pending(Pending::Key)
                            && !without_key.contains(&m.channel_id)
                        {
                            without_key.push(m.channel_id);
                        }
                    }
                    Ok(m) => {
                        pending.remove(at);
                        if matches!(m.content, MessageContent::Ready(_)) {
                            self.emit_message(m, Event::MessageDecrypted);
                        }
                    }
                    Err(_) => {
                        pending.remove(at);
                    }
                }
                break;
            }
        }
        self.show_late_edits(&mut without_key).await;
        self.show_late_reactions(&mut without_key).await;
        // They may be the first ones of their author, and their mark comes later (§4.8.3).
        self.check_senders_soon();
        // The keys were not there when the request was made, or only some arrived: ask again
        // for what is still missing.
        for channel in without_key {
            self.ask_history_soon(channel);
        }
        // Last, because reading the waiting messages is what proves a shared key.
        self.upload_to_home_soon().await;
    }

    /// Changes when something arrives that may make a message read before readable or newer.
    pub(super) fn arrived(&self) -> u64 {
        self.arrived.load(Ordering::SeqCst)
    }

    /// The wait that a test asked for ([`super::client::ChatClient::set_page_pause`]).
    pub(super) async fn pause_in_page(&self) {
        let pause = self
            .page_pause
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(pause) = pause {
            crate::rt::sleep(pause).await;
        }
    }

    /// Whether an edit of `message`, read from the host's `raw`, waits to be read.
    pub(super) fn has_unread_edit(&self, message: &Message, raw: &Value) -> bool {
        self.late_edit(&message.id).is_some()
            || (!message.edited
                && raw["latest_edit"].is_object()
                && matches!(message.content, MessageContent::Ready(_)))
    }

    /// Asks for the keys of `channel` without holding up the caller, at most once in
    /// [`HISTORY_PAUSE`]: a catch-up brings many rounds, one for each commit.
    fn ask_history_soon(self: &Arc<Self>, channel: String) {
        let mut due = self.due_history();
        let last = self.history_asked().get(&channel).copied();
        let Some(wait) = plan_ask(&mut due, &channel, last, Instant::now()) else {
            return;
        };
        drop(due);
        let this = Arc::clone(self);
        super::life::spawn(&self.life, async move {
            if !wait.is_zero() {
                crate::rt::sleep(wait).await;
            }
            // Noted before the plan is gone, so that nothing is planned without the pause.
            this.history_asked().insert(channel.clone(), Instant::now());
            this.due_history().remove(&channel);
            if let Err(err) = this.ensure_history(&channel).await {
                tracing::debug!(%err, "history request failed");
            }
        });
    }

    fn history_asked(&self) -> std::sync::MutexGuard<'_, HashMap<String, Instant>> {
        self.history_asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn due_history(&self) -> std::sync::MutexGuard<'_, HashSet<String>> {
        self.history_due
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn parked(&self) -> std::sync::MutexGuard<'_, Vec<Value>> {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn late_reactions(&self) -> std::sync::MutexGuard<'_, Vec<Value>> {
        self.late_reactions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A reaction that was taken back is not shown late, and the others have the new count.
    fn on_reaction_remove(&self, data: &Value) {
        let mut late = self.late_reactions();
        forget_reaction(&mut late, data);
        recount_reaction(&mut late, data);
    }

    /// The session is over: nothing that waits is shown any more.
    pub(super) fn drop_late_reactions(&self) {
        self.late_reactions().clear();
    }

    /// Announces again, with their emoji, the reactions that can be read now.
    async fn show_late_reactions(&self, without_key: &mut Vec<String>) {
        // They stay in the list while they are read, so that a removal reaches them.
        let waiting: Vec<Value> = self.late_reactions().clone();
        for seen in waiting {
            let Ok(env) = parse::<Envelope>(&seen["envelope"], "reaction") else {
                continue;
            };
            let channel_id = seen["channel_id"].as_str().unwrap_or_default();
            let message_id = seen["message_id"].as_str().unwrap_or_default();
            match self.announced_emoji(channel_id, message_id, &env).await {
                Err(missing) => {
                    if missing == Pending::Key && !without_key.iter().any(|c| c == channel_id) {
                        without_key.push(channel_id.to_owned());
                    }
                }
                Ok(emoji) => {
                    let mut late = self.late_reactions();
                    let Some(at) = late.iter().position(|d| d["envelope"] == seen["envelope"])
                    else {
                        continue; // taken back, or shown by another pass
                    };
                    let data = late.remove(at);
                    if let Some(emoji) = emoji {
                        self.emit_reaction(&data, Some(&emoji));
                    }
                }
            }
        }
    }

    /// The edits that could not be read yet, at most one for each message, each in the shape of
    /// a `message.update` event, with the author of the message.
    fn late(&self) -> std::sync::MutexGuard<'_, Vec<Value>> {
        self.late_edits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Keeps an edit that cannot be read yet, to show it once keys or commits arrive (the
    /// newest one of its message). The caller has checked that the edit's author wrote the
    /// message.
    fn keep_late(&self, channel_id: &str, message_id: &str, edit: &Envelope) {
        let data = serde_json::json!({
            "channel_id": channel_id,
            "message_id": message_id,
            "author": edit.author,
            "edit": edit,
        });
        let mut late = self.late();
        if let Some(at) = late.iter().position(|d| d["message_id"] == message_id) {
            if late[at]["edit"]["client_ts"].as_u64() < Some(edit.client_ts) {
                late[at] = data;
            }
        } else {
            if late.len() >= MAX_QUEUED_EDITS {
                late.remove(0);
            }
            late.push(data);
        }
    }

    /// The edit of this message that waits for a commit or a key.
    fn late_edit(&self, message_id: &str) -> Option<Envelope> {
        let late = self.late();
        let data = late.iter().find(|d| d["message_id"] == message_id)?;
        serde_json::from_value(data["edit"].clone()).ok()
    }

    /// Shows the late edits that can be read by now, and adds to `without_key` the channels
    /// that still miss a key.
    async fn show_late_edits(self: &Arc<Self>, without_key: &mut Vec<String>) {
        let waiting: Vec<Value> = self.late().clone();
        for data in waiting {
            let Ok(env) = serde_json::from_value::<Envelope>(data["edit"].clone()) else {
                continue;
            };
            match self.decrypt(&env).await {
                Decrypted::PendingKey => {
                    if !without_key.contains(&env.channel_id) {
                        without_key.push(env.channel_id);
                    }
                }
                Decrypted::PendingEpoch | Decrypted::PendingVerify => {}
                decrypted => {
                    // Gone if the message was deleted or a newer edit waits meanwhile.
                    if !self.late().contains(&data) {
                        continue;
                    }
                    // The entry has what is needed of the message: no request.
                    if matches!(decrypted, Decrypted::Ready(_))
                        && let Err(err) = self.show_edit(&data, env, decrypted).await
                    {
                        tracing::debug!(%err, "showing a late edit failed");
                        continue;
                    }
                    self.late().retain(|d| *d != data);
                }
            }
        }
    }

    fn queued_edits(&self) -> std::sync::MutexGuard<'_, Vec<QueuedEdit>> {
        self.edits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn seen_edits(&self) -> std::sync::MutexGuard<'_, HashMap<String, Envelope>> {
        self.seen_edits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The edit of this message that was read last, if `env` is older.
    pub(super) fn newer_than(&self, message_id: &str, env: Option<&Envelope>) -> Option<Envelope> {
        self.seen_edits()
            .get(message_id)
            .filter(|seen| env.is_none_or(|env| env.client_ts < seen.client_ts))
            .cloned()
    }

    /// `env` is a verified edit of this message. An older one, read late, replaces none.
    fn note_edit(&self, message_id: &str, env: &Envelope) {
        remember_edit(&mut self.seen_edits(), message_id, env);
    }

    /// Whether the host's `raw` is a message of this channel, and not an edit or a reaction, or
    /// something of another channel.
    pub(crate) fn is_message_of(channel_id: &str, raw: &Value) -> bool {
        let fits = raw["channel_id"] == channel_id
            && (raw["kind"] == "message" || raw["kind"] == "webhook");
        if !fits {
            tracing::warn!(id = %raw["id"], "the server presents something else as a message");
        }
        fits
    }

    /// A deleted message (`message.delete`) is neither shown late nor edited.
    fn drop_waiting(&self, data: &Value) {
        let channel_id = data["channel_id"].as_str().unwrap_or_default();
        let message_id = data["id"].as_str().unwrap_or_default();
        self.seen_edits().remove(message_id);
        self.senders.forget(channel_id, message_id);
        self.parked().retain(|raw| raw["id"] != message_id);
        self.late_reactions()
            .retain(|d| d["message_id"] != message_id);
        self.queued_edits()
            .retain(|e| e.data["message_id"] != message_id);
        self.late().retain(|d| d["message_id"] != message_id);
    }

    pub(crate) fn save(engine: &E2eeEngine<S>) {
        if let Err(err) = engine.storage().persist() {
            tracing::error!(%err, "cannot persist the key storage");
        }
    }

    /// Like [`Self::save`], for what reading a message changed ([`Persist::persist_soon`]).
    fn save_soon(engine: &E2eeEngine<S>) {
        if let Err(err) = engine.storage().persist_soon() {
            tracing::error!(%err, "cannot persist the key storage");
        }
    }

    /// Like [`Self::save`], and returns a wait for the write: a private key must be stored
    /// before its public key is published. The wait does not need the engine's lock. A write
    /// that does not finish within [`STORE_LIMIT`] counts as failed.
    pub(crate) fn save_for_good(
        engine: &E2eeEngine<S>,
    ) -> impl Future<Output = ChatResult<()>> + Send + use<S> {
        let saved = engine
            .storage()
            .persist()
            .map(|()| engine.storage().saved());
        async move {
            let written = async {
                let saved = saved.map_err(ChatError::crypto)?;
                tokio::select! {
                    biased;
                    written = saved => written.map_err(ChatError::crypto),
                    () = crate::rt::sleep_send(STORE_LIMIT) => Err(ChatError::crypto(
                        "the key storage did not finish writing in time",
                    )),
                }
            }
            .await;
            if let Err(err) = &written {
                tracing::error!(%err, "cannot store the keys of this device");
            }
            written
        }
    }

    // ---- channel cache ----------------------------------------------------

    /// Takes over what this host says about a channel.
    ///
    /// # Errors
    ///
    /// If it is known to be another server's: then this host does not get to serve it.
    pub(crate) fn remember(&self, channel: &Channel) -> ChatResult<()> {
        self.claim_channel(channel)?;
        self.take_over(std::slice::from_ref(channel), None);
        Ok(())
    }

    fn claim_channel(&self, channel: &Channel) -> ChatResult<()> {
        self.claim_ids(channel.community_id.iter())?;
        if channel.kind == "category" {
            self.note_part(&channel.id);
        } else {
            self.claim_ids([&channel.id])?;
        }
        Ok(())
    }

    /// Like [`Self::remember`] for each of a list; the ones of another server are left out.
    pub(crate) fn remember_all(&self, channels: &mut Vec<Channel>) {
        self.claim_all(channels);
        self.take_over(channels, None);
    }

    /// Leaves out the channels of another server.
    fn claim_all(&self, channels: &mut Vec<Channel>) {
        channels.retain(|c| match self.claim_channel(c) {
            Ok(()) => true,
            Err(err) => {
                tracing::warn!(%err, "leaving out a channel");
                false
            }
        });
    }

    /// Takes over what the host says about channels. With `whole` these are all the channels of
    /// that community: others are not there any more, and no longer say which groups are in use.
    fn take_over(&self, new: &[Channel], whole: Option<&str>) {
        let mut channels = self
            .channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let used = super::scope::groups_in_use(&channels);
        // A category's permissions are those of the channels in it, so all of them are compared.
        let touched: HashSet<String> = new.iter().filter_map(|c| c.community_id.clone()).collect();
        let known: HashSet<String> = channels
            .values()
            .filter_map(|c| c.community_id.clone())
            .collect();
        if let Some(community) = whole {
            let there: HashSet<&str> = new.iter().map(|c| c.id.as_str()).collect();
            channels.retain(|id, c| {
                c.community_id.as_deref() != Some(community) || there.contains(id.as_str())
            });
        }
        for channel in new {
            let mut channel = channel.clone();
            // An HTTP answer can overtake the `channel.update` that announced the group.
            if channel.group_id.is_none()
                && let Some(known) = channels.get(&channel.id)
            {
                channel.group_id.clone_from(&known.group_id);
            }
            super::scope::keep_people(channels.get(&channel.id), &mut channel);
            channels.insert(channel.id.clone(), channel);
        }
        // What is new altogether is looked at when this device comes into its groups.
        let now_used: Vec<B64> = new
            .iter()
            .filter(|c| c.community_id.as_ref().is_some_and(|c| known.contains(c)))
            .filter_map(|c| super::scope::group_of(channels.get(&c.id)?))
            .filter(|gid| !used.contains(gid))
            .collect();
        // The application hears of it whatever this was read for, and before anybody else can
        // see it: nothing is sent to more people while a lock is shown.
        for (id, c) in channels.iter() {
            if c.community_id.as_ref().is_some_and(|c| touched.contains(c)) {
                self.tell_if_changed(&channels, id);
            }
        }
        drop(channels);
        self.group_changed.notify_waiters();
        self.look_at_used(now_used);
    }

    /// The host names these groups for channels now, and did not before: who is in them counts
    /// from now on.
    fn look_at_used(&self, groups: Vec<B64>) {
        if groups.is_empty() {
            return;
        }
        let Some(this) = self
            .registry
            .upgrade()
            .and_then(|r| r.connected(&self.host))
        else {
            return;
        };
        super::life::spawn(&self.life, async move {
            for gid in groups {
                // One this device is not in yet is looked at when it comes in.
                if this.engine.lock().await.group_epoch(&gid).is_some() {
                    this.settle_soon(gid, None);
                }
            }
        });
    }

    /// The groups the channels of this host have now.
    pub(crate) fn groups_in_use(&self) -> BTreeSet<B64> {
        let channels = self
            .channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        super::scope::groups_in_use(&channels)
    }

    /// Whether the group is a community's and no channel has it any more: the permissions of
    /// its channels changed. The host removes nobody from it, so nothing is said about who is
    /// in it, and nothing waits for them to be gone.
    async fn is_left_over(&self, gid: &B64) -> bool {
        self.engine.lock().await.community_of(gid).is_some() && !self.groups_in_use().contains(gid)
    }

    /// Records that these objects live on this host.
    fn claim_ids<'a>(&self, ids: impl IntoIterator<Item = &'a String>) -> ChatResult<()> {
        for id in ids {
            if !self.route(id) {
                return Err(ChatError::protocol(format!(
                    "{} names {id}, which is another server's",
                    self.host
                )));
            }
        }
        Ok(())
    }

    /// Records that object `id` lives on this host; whether it does.
    pub(crate) fn route(&self, id: &str) -> bool {
        self.registry
            .upgrade()
            .is_none_or(|registry| registry.route(id, &self.host))
    }

    /// [`Self::route`] by the user's own act, which wins over a host that merely named the ID.
    pub(crate) fn route_own(&self, id: &str) -> bool {
        self.registry
            .upgrade()
            .is_none_or(|registry| registry.route_own(id, &self.host))
    }

    /// Records that a role or category lives on this host.
    fn note_part(&self, id: &str) {
        if let Some(registry) = self.registry.upgrade() {
            registry.note_part(id, &self.host);
        }
    }

    /// Takes over what this host says about a community, without the channels that are known to
    /// be another server's, and works out which channels are private.
    ///
    /// # Errors
    ///
    /// As [`Self::remember`], for the community itself.
    pub(crate) fn remember_view(&self, view: &mut CommunityView) -> ChatResult<()> {
        self.claim_ids([&view.community.id])?;
        for r in &view.roles {
            self.note_part(&r.id);
        }
        self.claim_all(&mut view.channels);
        self.take_over(&view.channels, Some(&view.community.id));
        let channels = self
            .channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for c in &mut view.channels {
            c.private = super::scope::is_private(&channels, c);
        }
        Ok(())
    }

    /// The channel with [`Channel::private`] set, for the application: it counts as told.
    pub(crate) fn with_lock(&self, mut channel: Channel) -> Channel {
        let channels = self
            .channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        channel.private = super::scope::is_private(&channels, &channel);
        self.note_told(&channels, &channel);
        channel
    }

    /// The application gets this community as it is here.
    pub(crate) fn note_told_view(&self, view: &CommunityView) {
        let channels: HashMap<String, Channel> = view
            .channels
            .iter()
            .map(|c| (c.id.clone(), c.clone()))
            .collect();
        for c in &view.channels {
            self.note_told(&channels, c);
        }
    }

    /// Records what the application is told about `channel`, among `channels`.
    fn note_told(&self, channels: &HashMap<String, Channel>, channel: &Channel) {
        let Some(community) = channel.community_id.clone() else {
            return;
        };
        // The lock is the one the application gets; an older answer may say another than now.
        let view = (channel.private, super::scope::view_of(channels, channel).1);
        self.told
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(channel.id.clone(), Told { community, view });
    }

    /// Sends [`Event::ChannelUpdated`] if who can see the channel is not what the application was
    /// last told. Nothing about a channel it was never told about.
    fn tell_if_changed(&self, channels: &HashMap<String, Channel>, channel_id: &str) {
        let Some(channel) = channels.get(channel_id) else {
            return;
        };
        let now = super::scope::view_of(channels, channel);
        let mut told = self
            .told
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(told) = told.get_mut(channel_id)
            && told.view != now
        {
            let mut channel = channel.clone();
            channel.private = now.0;
            told.view = now;
            self.emit(Event::ChannelUpdated(channel));
        }
    }

    /// [`Self::tell_if_changed`] for a channel of the cache.
    pub(crate) fn tell_channel_if_changed(&self, channel_id: &str) {
        let channels = self
            .channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.tell_if_changed(&channels, channel_id);
    }

    /// Tells the engine who is in these DMs, before anything is sent or anybody joins their
    /// groups, and the application if that changed in a group DM.
    pub(crate) async fn note_participants(self: &Arc<Self>, dms: &[Channel]) {
        let mut held = Vec::new();
        {
            let engine = self.engine.lock().await;
            for dm in dms {
                self.note_dm_of(&engine, Some(&dm.id));
                let gid = dm.group_id.as_deref().and_then(B64::decode).map(B64);
                held.extend(gid.filter(|gid| engine.held_by(gid).is_some()));
            }
            Self::save(&engine);
        }
        // Whoever held the group may be in the DM now, or somebody left it.
        for gid in held {
            self.settle_soon(gid, None);
            self.cert_arrived.notify_waiters();
        }
    }

    /// [`Self::note_expected`] for the DM a group is for, if it is known.
    fn note_dm_of(&self, engine: &E2eeEngine<S>, channel_id: Option<&String>) {
        if let Some(expected) = channel_id.and_then(|id| self.expected_group(id)) {
            self.note_expected(engine, &expected);
        }
    }

    /// Tells the engine who is in the DM `expected` describes, before the engine finds out by
    /// itself, and the application if that changed in a group DM. Nothing for a channel.
    pub(crate) fn note_expected(&self, engine: &E2eeEngine<S>, expected: &ChannelGroup) {
        let id = &expected.channel_id;
        match engine.note_participants(expected) {
            Ok(true) => self.emit(Event::ParticipantsChanged {
                channel_id: id.clone(),
            }),
            Ok(false) => {}
            Err(err) => {
                tracing::warn!(%err, channel = %id, "the server puts somebody else into a DM");
            }
        }
    }

    /// This user left the community: its channels name no groups any more.
    pub(crate) fn forget_channels_of(&self, community: &str) {
        self.channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, c| c.community_id.as_deref() != Some(community));
        self.told
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, t| t.community != community);
    }

    fn forget(&self, channel_id: &str) {
        self.channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(channel_id);
        self.told
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(channel_id);
        self.parked().retain(|raw| raw["channel_id"] != channel_id);
        self.late_reactions()
            .retain(|d| d["channel_id"] != channel_id);
        self.late().retain(|d| d["channel_id"] != channel_id);
    }

    pub(super) fn cached(&self, channel_id: &str) -> Option<Channel> {
        self.channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(channel_id)
            .cloned()
    }

    /// Reads all channels again. What does not fit is left out, not the rest.
    pub(crate) async fn refresh_channels(&self) -> ChatResult<()> {
        let list: Paged<super::model::Community> = self
            .api
            .typed(Method::GET, "/communities", &[], None)
            .await?;
        for community in list.items {
            let mut view: CommunityView = self
                .api
                .typed(
                    Method::GET,
                    &api_path!("/communities/{}", community.id),
                    &[],
                    None,
                )
                .await?;
            if let Err(err) = self.remember_view(&mut view) {
                tracing::warn!(%err, "leaving out a community");
            }
        }
        self.refresh_dms().await
    }

    /// Reads who is in the DMs.
    async fn refresh_dms(&self) -> ChatResult<()> {
        let mut dms: Paged<Channel> = self.api.typed(Method::GET, "/dms", &[], None).await?;
        self.remember_all(&mut dms.items);
        let engine = self.engine.lock().await;
        for dm in &dms.items {
            self.note_dm_of(&engine, Some(&dm.id));
        }
        Self::save(&engine);
        Ok(())
    }

    /// The group a channel has to have by what this client knows about the channel (§4.3.9):
    /// the scope comes from the overwrites that apply to it (§4.3.2), not from the host's
    /// `group_id`. `None` for a channel that is not known or whose permissions make no sense.
    pub(crate) fn expected_group(&self, channel_id: &str) -> Option<ChannelGroup> {
        let channels = self
            .channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        super::scope::expected_group(&channels, &self.host, channel_id)
    }

    /// [`Self::expected_group`], and whether the channel is private by the same permissions.
    pub(crate) fn expected_group_and_lock(&self, channel_id: &str) -> Option<(ChannelGroup, bool)> {
        let channels = self
            .channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let expected = super::scope::expected_group(&channels, &self.host, channel_id)?;
        let private = super::scope::is_private(&channels, channels.get(channel_id)?);
        Some((expected, private))
    }

    /// Whether the application was last told that the channel is private.
    pub(crate) fn told_private(&self, channel_id: &str) -> bool {
        self.told
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(channel_id)
            .is_some_and(|t| t.view.0)
    }

    /// Reads a channel and what applies to it again: the overwrites or the group known here may
    /// be out of date.
    pub(crate) async fn refresh_channel(&self, channel_id: &str) -> ChatResult<()> {
        let Some(community) = self.cached(channel_id).and_then(|c| c.community_id) else {
            return self.refresh_channels().await;
        };
        let path = api_path!("/communities/{}", community);
        let mut view: CommunityView = self.api.typed(Method::GET, &path, &[], None).await?;
        self.remember_view(&mut view)
    }

    /// Waits a moment for news about channels and groups.
    pub(crate) async fn group_news(&self) {
        let changed = self.group_changed.notified();
        let _ = crate::rt::timeout(GROUP_NEWS_WAIT, changed).await;
    }

    /// The channel's current MLS group; waits while the group is being created (§4.3.4).
    pub(crate) async fn channel_group(&self, channel_id: &str) -> ChatResult<B64> {
        let deadline = Instant::now() + GROUP_WAIT;
        let mut refreshed = false;
        let mut refreshed_again = false;
        loop {
            let changed = self.group_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            match self.cached(channel_id) {
                Some(c) => {
                    if let Some(g) = c.group_id.as_deref().and_then(B64::decode) {
                        return Ok(B64(g));
                    }
                }
                None if !refreshed => {
                    refreshed = true;
                    self.refresh_channels().await?;
                    continue;
                }
                None => {
                    return Err(ChatError::Api {
                        status: 404,
                        code: ChatErrorCode::NotFound,
                        message: "unknown channel".into(),
                        details: Value::Null,
                        retry_after: None,
                    });
                }
            }
            if Instant::now() >= deadline {
                return Err(ChatError::Timeout(
                    "the channel has no encryption group yet".into(),
                ));
            }
            if !refreshed_again
                && deadline.saturating_duration_since(Instant::now()) < GROUP_WAIT / 2
            {
                // An update may have been missed: look again.
                refreshed_again = true;
                self.refresh_channels().await?;
                continue;
            }
            let _ = crate::rt::timeout(Duration::from_millis(250), changed).await;
        }
    }

    /// The MLS group the cache names for the channel, without waiting.
    pub(crate) fn media_group(&self, channel_id: &str) -> Option<B64> {
        self.cached(channel_id)?
            .group_id
            .as_deref()
            .and_then(B64::decode)
            .map(B64)
    }

    pub(crate) fn set_group(&self, channel_id: &str, group_id: &str) {
        if let Some(mut c) = self.cached(channel_id) {
            c.group_id = Some(group_id.to_owned());
            self.take_over(&[c], None);
        }
    }

    // ---- gateway ------------------------------------------------------------

    /// Tells this host the wished status: a new connection has none (spec §2.10).
    fn tell_status(&self) {
        if let Some(registry) = self.registry.upgrade() {
            let wished = registry
                .status
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            super::client::send_status(&self.gateway, &wished);
        }
    }

    /// Tells this host the community in view, which a new session does not know and a resumed
    /// one may have changed while the line was down.
    fn tell_focus(&self, resumed: bool) {
        let Some(registry) = self.registry.upgrade() else {
            return;
        };
        let wished = registry
            .focus
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let theirs = wished.as_deref().filter(|id| {
            registry
                .for_id(id)
                .is_none_or(|owner| std::ptr::eq(Arc::as_ptr(&owner), self))
        });
        if resumed || theirs.is_some() {
            super::client::send_focus(&self.gateway, theirs);
        }
    }

    pub(crate) async fn run(self: Arc<Self>, mut gw: crate::gateway::GatewayEvents) {
        while let Some(event) = gw.next_event().await {
            match event {
                GatewayEvent::Connected { resumed } => {
                    // §11.3: a connection that does not start with a mode change is normal.
                    if !resumed {
                        // Removals may have been missed, and the counts with them.
                        self.late_reactions().clear();
                        self.set_continuity(harmony_core::continuity::ContinuityState::Normal);
                    }
                    self.emit(Event::Connected {
                        host: self.host.clone(),
                        home: self.home,
                        resumed,
                    });
                    // What could not be written to the space list while the home server was away.
                    if self.home
                        && let Some(registry) = self.registry.upgrade()
                    {
                        super::life::spawn(&self.life, async move {
                            let _ = registry.write_spaces().await;
                        });
                    }
                    // A resumed connection has no status, and what was chosen while the line
                    // was down did not arrive. A new session is told after its `ready`.
                    if resumed {
                        self.tell_status();
                        self.tell_focus(true);
                    }
                    self.voice_connected(resumed);
                }
                GatewayEvent::Disconnected { reason, .. } => {
                    self.emit(Event::Disconnected {
                        host: self.host.clone(),
                        home: self.home,
                        reason,
                    });
                }
                GatewayEvent::Closed { reason, .. } => {
                    self.emit(Event::Closed { reason });
                    if self.home {
                        self.look_who_signed_out();
                    }
                    break;
                }
                GatewayEvent::Event(ServerPayload::Extension(env)) => self.on_extension(env).await,
                GatewayEvent::Event(ServerPayload::ContinuityModeChange(change)) => {
                    self.on_continuity(change);
                }
                GatewayEvent::Event(ServerPayload::Resumed(events)) => {
                    for env in events {
                        match ServerPayload::from_envelope(env) {
                            Ok(ServerPayload::Extension(env)) => self.on_extension(env).await,
                            Ok(ServerPayload::ContinuityModeChange(change)) => {
                                self.on_continuity(change);
                            }
                            _ => {}
                        }
                    }
                }
                GatewayEvent::Event(ServerPayload::ServiceChannelAck(ack)) if !ack.success => {
                    tracing::warn!(service = %ack.service, error = ?ack.error, "service channel refused");
                }
                _ => {}
            }
        }
    }

    fn set_continuity(&self, state: harmony_core::continuity::ContinuityState) {
        let mut current = self
            .continuity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *current != state {
            *current = state;
            drop(current);
            self.emit(Event::ContinuityChanged {
                host: self.host.clone(),
                state,
            });
        }
    }

    /// A continuity mode change event of this host's gateway (core §11.3).
    fn on_continuity(&self, change: harmony_core::gateway::ContinuityModeChange) {
        let mut state = *self
            .continuity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.apply(&change);
        self.set_continuity(state);
    }

    async fn on_extension(self: &Arc<Self>, env: GwEnvelope) {
        if env.n == GatewayNamespace::Extension(super::voice::voice_namespace()) {
            self.on_voice(env).await;
            return;
        }
        if env.n != GatewayNamespace::Extension(chat_namespace()) {
            return;
        }
        let d = env.d.unwrap_or(Value::Null);
        let name = d
            .get("t")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        match env.op {
            0 => {
                let data = d.get("data").cloned().unwrap_or(Value::Null);
                if let Err(err) = self.dispatch(&name, &data).await {
                    tracing::warn!(event = %name, %err, "event handling failed");
                }
            }
            2 => self.emit(Event::CommandError {
                command: name,
                code: d["code"].as_str().unwrap_or_default().to_owned(),
                message: d["message"].as_str().unwrap_or_default().to_owned(),
            }),
            _ => {}
        }
    }

    /// Whether an event of this host is about what is not its own.
    pub(crate) fn names_anothers_object(&self, name: &str, data: &Value) -> bool {
        self.registry.upgrade().is_some_and(|registry| {
            !super::hosts::event_allowed(name, data, &self.host, self.home, |id| {
                registry.host_of(id)
            })
        })
    }

    /// Whether an event is about an encryption group of another host.
    async fn names_anothers_group(&self, name: &str, data: &Value) -> bool {
        if !name.starts_with("mls.") && name != "history.request" {
            return false;
        }
        let Ok(gid) = b64_of(&data["group_id"]) else {
            return false;
        };
        let at = self.engine.lock().await.group_host(&gid);
        at.is_some_and(|at| at != self.host)
    }

    /// A snapshot of this host without the entries that name what is another server's.
    pub(crate) fn own_part(&self, data: &Value) -> Value {
        let mut data = data.clone();
        if let Some(registry) = self.registry.upgrade()
            && super::hosts::keep_own(&mut data, &self.host, &|id: &str| registry.host_of(id))
        {
            tracing::warn!(host = %self.host, "ignoring another server's objects in a snapshot");
        }
        data
    }

    /// Records where the objects live that an event of this host brings.
    fn note_objects(&self, name: &str, data: &Value) {
        match name {
            "role.create" | "role.update" => {
                if let Some(id) = data["id"].as_str() {
                    self.note_part(id);
                }
            }
            "thread.create" | "thread.update" => {
                if let Some(id) = data["id"].as_str() {
                    self.route(id);
                }
            }
            "spaces.update" => {
                if let (Some(registry), Ok(spaces)) = (
                    self.registry.upgrade(),
                    serde_json::from_value::<Vec<_>>(data["items"].clone()),
                ) {
                    registry.route_spaces(&spaces);
                }
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_lines)]
    pub(super) async fn dispatch(self: &Arc<Self>, name: &str, data: &Value) -> ChatResult<()> {
        tracing::debug!(event = %name, fid = %self.me.fid, session = %self.me.session_id, "chat event");
        let own;
        let data = if name == "community.create" {
            own = self.own_part(data);
            &own
        } else {
            data
        };
        if self.names_anothers_object(name, data) || self.names_anothers_group(name, data).await {
            tracing::warn!(event = %name, host = %self.host, "ignoring an event about another server's object");
            return Ok(());
        }
        match name {
            "ready" => {
                let done = self.on_ready(data).await;
                self.read_inbox_soon();
                done
            }
            "inbox.item" => {
                self.read_inbox_soon();
                Ok(())
            }
            "message.create" => self.on_message_create(data).await,
            "message.update" => self.on_message_update(data).await,
            "message.verification" => {
                self.emit(Event::MessageVerified {
                    channel_id: data["channel_id"].as_str().unwrap_or_default().to_owned(),
                    message_id: data["message_id"].as_str().unwrap_or_default().to_owned(),
                    verification: super::message::HostVerification::from_wire(
                        data["verification"].as_str(),
                    ),
                });
                Ok(())
            }
            "reaction.add" => self.on_reaction_add(data).await,
            "mls.group_needed" => self.on_group_needed(data).await,
            "mls.reconcile" => self.take_lease(data).await,
            "mls.commit" => self.on_commit(data).await,
            "mls.welcome" => self.on_welcome(data).await,
            "mls.app_message" => self.on_app_message(data).await,
            "mls.join_needed" => self.join_soon(b64_of(&data["group_id"])?).await,
            "mls.key_packages_low" if self.home => self.ensure_key_packages().await,
            "history.request" => self.on_history_request(data).await,
            "device.add" if self.home => {
                self.emit(Event::DeviceAdded {
                    session_id: data["session_id"].as_str().unwrap_or_default().to_owned(),
                });
                self.on_device_add(data);
                // For its name.
                self.finish_sign_outs_soon();
                Ok(())
            }
            "device.approved" if self.home => self.on_device_approved(data).await,
            "device.request" if self.home => self.on_device_request(data).await,
            "device.verify" if self.home => self.on_device_verify(data).await,
            "device.reset" if self.home => {
                // Another device started fresh: this one may no longer be approved.
                if data["session_id"].as_str() != Some(self.me.session_id.as_str()) {
                    self.set_waiting(true);
                } else if let Err(err) = self.ensure_request_key().await {
                    // The provider unpublished the DM request key: the new root makes the next.
                    tracing::warn!(%err, "rotating the DM request key failed");
                }
                self.emit(Event::DevicesReset {
                    fid: self.me.fid.clone(),
                });
                Ok(())
            }
            "history.update" => Ok(()),
            "profile.update" if self.home => {
                self.own_profile_soon(parse(data, "profile.update")?);
                Ok(())
            }
            _ => {
                match name {
                    "message.delete" => self.drop_waiting(data),
                    "reaction.remove" => self.on_reaction_remove(data),
                    "channel.create" | "channel.update" | "dm.create" | "dm.update" => {
                        if let Ok(c) = serde_json::from_value::<Channel>(data.clone()) {
                            self.remember(&c)?;
                        }
                    }
                    "channel.delete" => {
                        if let Some(id) = data["id"].as_str() {
                            self.forget(id);
                        }
                    }
                    "community.create" | "community.remove" => self.on_community(name, data)?,
                    _ => self.note_objects(name, data),
                }
                if !self.on_member(name, data).await {
                    self.tell(name, data).await;
                }
                if name == "device.remove"
                    && self.home
                    && data["session_id"].as_str() != Some(self.me.session_id.as_str())
                {
                    // A device is gone and the provider unpublished the DM request key it
                    // holds: the first remaining device to publish a new one wins (spec §4.3.8).
                    if let Err(err) = self.ensure_request_key().await {
                        tracing::warn!(%err, "rotating the DM request key failed");
                    }
                }
                Ok(())
            }
        }
    }

    /// Passes an event on to the application, and what the client noticed with it.
    async fn tell(self: &Arc<Self>, name: &str, data: &Value) {
        if let Some(registry) = self.registry.upgrade() {
            registry.emoji.heard(name, data, &self.me.fid);
        }
        let event = translate_plain(name, data).unwrap_or_else(|| Event::Unknown {
            name: name.to_owned(),
            data: data.clone(),
        });
        self.emit(match event {
            Event::ChannelCreated(c) => Event::ChannelCreated(self.with_lock(c)),
            Event::ChannelUpdated(c) => Event::ChannelUpdated(self.with_lock(c)),
            Event::CommunityCreated(mut view) => {
                view.channels = view
                    .channels
                    .into_iter()
                    .map(|c| self.with_lock(c))
                    .collect();
                Event::CommunityCreated(view)
            }
            other => other,
        });
        if matches!(
            name,
            "dm.create" | "dm.update" | "channel.create" | "channel.update"
        ) && let Ok(c) = serde_json::from_value::<Channel>(data.clone())
        {
            if c.community_id.is_none() {
                self.note_participants(&[c]).await;
            }
            // A voice channel's scope may have changed (harmony-voice §6.4), or who is in a DM.
            // The application has been told.
            self.voice_push_keys().await;
        }
    }

    // ---- ready and resynchronisation (§6.4) -----------------------------------

    /// The provider told us about an inbox item, or we connected: read the inbox (§3.3).
    fn read_inbox_soon(&self) {
        if self.home
            && let Some(registry) = self.registry.upgrade()
        {
            registry.process_inbox_soon();
        }
    }

    /// Uploads the keys the vault lacks, as records, and marks them as uploaded only after the
    /// server answered with success. Returns the number of records; without a vault key
    /// nothing is uploaded.
    pub(crate) async fn upload_vault_records(self: &Arc<Self>) -> ChatResult<usize> {
        let _one = self.vault_gate.lock().await;
        let made = {
            let engine = self.engine.lock().await;
            match engine.vault_id()? {
                None => return Ok(0),
                Some(_) => engine.vault_made()?,
            }
        };
        if !made {
            // The key may have no vault yet: it waits for a new way to open it.
            let vaults = self.vaults().await?;
            self.align(vaults.as_ref()).await?;
            let engine = self.engine.lock().await;
            if engine.vault_id()?.is_none() || !engine.vault_made()? {
                return Ok(0);
            }
        }
        let sent = self.upload_records().await;
        if let Err(err) = &sent
            && err.code() == Some(&ChatErrorCode::VaultReplaced)
        {
            self.settle_backup_soon();
        }
        sent
    }

    /// Uploads what the vault in use lacks; the caller holds `vault_gate`.
    pub(crate) async fn upload_records(&self) -> ChatResult<usize> {
        let batch = {
            let engine = self.engine.lock().await;
            engine
                .vault_records_to_upload()
                .map_err(|e| ChatError::protocol(e.to_string()))?
        };
        for chunk in batch.records.chunks(50) {
            let body = json!({ "vault_id": batch.vault_id, "records": chunk });
            if let Err(err) = self.api.post("/vault/records", &body).await {
                // The backup was deleted or replaced: nothing is sealed with this key any more.
                if matches!(
                    err.code(),
                    Some(ChatErrorCode::NotFound | ChatErrorCode::VaultReplaced)
                ) {
                    let mut engine = self.engine.lock().await;
                    engine.vault_retire(&batch.vault_id)?;
                    Self::save(&engine);
                }
                return Err(err);
            }
        }
        let mut engine = self.engine.lock().await;
        engine
            .vault_mark_uploaded(&batch)
            .map_err(|e| ChatError::protocol(e.to_string()))?;
        Self::save(&engine);
        Ok(batch.records.len())
    }

    /// Starts uploading new keys to the vault (spec §4.9.1: at most every five minutes), when
    /// there is a vault and this device holds its key. Keys that arrive while the interval runs
    /// are uploaded when it is over; a failed upload is repeated with growing pauses.
    pub(crate) async fn vault_upload_soon(self: &Arc<Self>) {
        if !self.home || self.engine.lock().await.vault_id().ok().flatten().is_none() {
            return;
        }
        {
            let mut st = self
                .vault_upload
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if st.running {
                st.dirty = true;
                return;
            }
            st.running = true;
            st.dirty = false;
        }
        super::life::spawn(&self.life, Arc::clone(self).vault_upload_loop());
    }

    async fn vault_upload_loop(self: Arc<Self>) {
        let mut failures: u32 = 0;
        loop {
            let interval = VAULT_INTERVAL_MS.load(std::sync::atomic::Ordering::Relaxed);
            let wait = match self.upload_vault_records().await {
                Ok(_) => {
                    failures = 0;
                    interval
                }
                // The session is over or the vault is not this device's: the next `ready` or
                // key tries again.
                Err(
                    err @ ChatError::Api {
                        status: 401 | 403 | 404 | 409,
                        ..
                    },
                ) => {
                    tracing::warn!(%err, "uploading keys to the vault was refused");
                    self.vault_upload
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .running = false;
                    return;
                }
                Err(err) => {
                    failures = failures.saturating_add(1);
                    tracing::warn!(%err, failures, "uploading keys to the vault failed; trying again");
                    interval
                        .min(30_000)
                        .saturating_mul(1 << failures.min(7))
                        .min(3_600_000)
                }
            };
            crate::rt::sleep(Duration::from_millis(wait)).await;
            let mut st = self
                .vault_upload
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if failures == 0 && !st.dirty {
                st.running = false;
                return;
            }
            st.dirty = false;
        }
    }

    async fn on_ready(self: &Arc<Self>, data: &Value) -> ChatResult<()> {
        // Before anything else that would show the person here.
        self.tell_status();
        let data = &self.own_part(data);
        let mut ready: Ready = parse(data, "ready")?;
        if !self.home {
            ready.profile = None;
        }
        ready.is_home = self.home;
        ready.host.clone_from(&self.host);
        self.attachment_bytes
            .store(ready.limits.attachment_bytes, Ordering::Relaxed);
        if self.home {
            // The account's own communities, so that no other server can claim them.
            for view in &ready.communities {
                self.route_own(&view.community.id);
            }
        }
        ready
            .communities
            .retain_mut(|view| match self.remember_view(view) {
                Ok(()) => true,
                Err(err) => {
                    tracing::warn!(%err, "leaving out a community");
                    false
                }
            });
        self.remember_all(&mut ready.dms);
        // An older server does not say here who has not accepted yet.
        if !ready.dms.iter().all(super::scope::names_everybody)
            && let Err(err) = self.refresh_dms().await
        {
            tracing::warn!(%err, "cannot read who is in the DMs");
        }
        // Before the groups are brought up to date: it says who may be in them.
        self.note_participants(&ready.dms).await;
        let groups: Vec<B64> = data["groups"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|g| g["member"].as_bool() == Some(true))
            .filter_map(|g| b64_of(&g["group"]["group_id"]).ok())
            .collect();
        if self.home {
            // First whether the backup key is still the right one: nothing more is sealed with one
            // that was replaced while this device was away.
            let this = Arc::clone(self);
            super::life::spawn(&self.life, async move {
                if let Err(err) = this.settle_backup().await {
                    tracing::debug!(%err, "the key backup is not settled yet");
                    this.settle_backup_soon();
                }
                this.vault_upload_soon().await;
            });
        }
        // Edits that waited when the retries ran out are tried again.
        if !self.queued_edits().is_empty()
            || !self.parked().is_empty()
            || !self.late().is_empty()
            || !self.late_reactions().is_empty()
        {
            self.retry_pending_soon();
        }
        // Ready waits a moment for the groups and no longer: what is not up to date by then (a
        // certificate on its way, a server that does not answer) is finished afterwards.
        let (done, synced) = oneshot::channel::<()>();
        let this = Arc::clone(self);
        super::life::spawn(&self.life, async move {
            if let Err(err) = this.sync_mls(&groups).await {
                tracing::warn!(%err, "resynchronising the encryption state failed");
            }
            drop(done);
            this.tell_revocations_soon();
            if this.home {
                this.finish_sign_outs_soon();
            }
        });
        let _ = crate::rt::timeout(READY_BUDGET, synced).await;
        // Publish the DM request key before saying ready: a request sent right after `Ready`
        // must find a key, or it arrives without its sealed first message (spec §4.3.8).
        if let Err(err) = self.ensure_request_key().await {
            tracing::warn!(%err, "publishing the DM request key failed");
        }
        for view in &ready.communities {
            self.note_told_view(view);
        }
        // Before the app sees `ready`: what the server answers follows it.
        self.tell_focus(false);
        // What changed while it was away was not announced.
        if let Some(registry) = self.registry.upgrade() {
            registry.emoji.forget_all();
        }
        let own_profile = ready.profile.clone();
        self.emit(Event::Ready(Box::new(ready)));
        if let Some(profile) = own_profile {
            self.own_profile_soon(profile);
        }
        if self.home && self.is_waiting() {
            self.emit(Event::ApprovalNeeded);
            // Offer a commitment, so that an approved device can compare codes with this one.
            if let Err(err) = self.request_approval(None).await {
                tracing::warn!(%err, "offering this device for approval failed");
            }
        } else if self.home {
            // A device that asked while this one was away was not announced here.
            self.tell_waiting_soon(None);
        }
        Ok(())
    }

    /// Brings every group of this host up to date: takes the waiting welcomes, settles joins
    /// that were never answered, joins the groups this device lacks (`members`: those the host
    /// counts it in) and catches up the others, each group by itself; then reads the queued
    /// application messages.
    async fn sync_mls(self: &Arc<Self>, members: &[B64]) -> ChatResult<()> {
        // Neither of these two failing keeps the groups from being settled.
        if self.home
            && let Err(err) = self.ensure_key_packages().await
        {
            tracing::warn!(%err, "topping up the key packages failed");
        }
        let welcomes = match self.api.get("/mls/welcomes").await {
            Ok(list) => list["items"].as_array().cloned().unwrap_or_default(),
            Err(err) => {
                tracing::warn!(%err, "reading the welcomes failed");
                Vec::new()
            }
        };
        futures_util::stream::iter(&welcomes)
            .for_each_concurrent(GROUPS_AT_ONCE, |item| async move {
                if let Err(err) = self.on_welcome(item).await {
                    tracing::warn!(%err, "welcome failed");
                }
            })
            .await;
        let (first_tries, mut tried) = mpsc::channel::<()>(1);
        for gid in self.groups_to_settle(members).await {
            self.settle_soon(gid, Some(first_tries.clone()));
        }
        // A group that waits out a pause after failures tries again now.
        self.cert_arrived.notify_waiters();
        drop(first_tries);
        let _ = crate::rt::timeout(FIRST_TRY_WAIT, tried.recv()).await;
        self.read_app_messages().await
    }

    /// The groups of `members` and those with a join to settle or to make, but for those a
    /// welcome will bring. Notes the ones this device lacks, so that the need to join them
    /// outlasts a restart.
    async fn groups_to_settle(&self, members: &[B64]) -> Vec<B64> {
        let mut engine = self.engine.lock().await;
        let members: Vec<&B64> = members
            .iter()
            .filter(|gid| engine.group_host(gid).is_none_or(|at| at == self.host))
            .collect();
        for gid in members.iter().copied() {
            if (engine.group_epoch(gid).is_none() || engine.is_of_another_host(gid, &self.host))
                && !self.welcomed(gid)
                && let Err(err) = engine.set_rejoin(&self.host, gid)
            {
                tracing::warn!(%err, "cannot note that a group has to be joined again");
            }
        }
        Self::save(&engine);
        let mut seen = HashSet::new();
        members
            .into_iter()
            .cloned()
            .chain(
                engine
                    .unconfirmed_external_joins(&self.host)
                    .unwrap_or_default(),
            )
            .chain(engine.rejoins(&self.host).unwrap_or_default())
            .filter(|g| !self.welcomed(g) && seen.insert(g.to_b64u()))
            .collect()
    }

    /// Reads the queue again once something arrived that a message in it waits for.
    fn read_app_messages_later(self: &Arc<Self>) {
        if self.reading_later.swap(true, Ordering::SeqCst) {
            return;
        }
        let this = Arc::clone(self);
        super::life::spawn(&self.life, async move {
            let _ = crate::rt::timeout(READ_AGAIN, this.cert_arrived.notified()).await;
            this.reading_later.store(false, Ordering::SeqCst);
            if let Err(err) = this.read_app_messages().await {
                tracing::debug!(%err, "reading the queued messages failed");
            }
        });
    }

    /// Reads the application messages the host has queued for this device.
    async fn read_app_messages(self: &Arc<Self>) -> ChatResult<()> {
        let mut after = String::new();
        loop {
            let query = if after.is_empty() {
                String::new()
            } else {
                format!("?after={}", crate::path::seg(&after))
            };
            let page = self.api.get(&format!("/mls/messages{query}")).await?;
            for item in page["items"].as_array().into_iter().flatten() {
                if let Err(err) = self.on_app_message(item).await {
                    tracing::warn!(%err, "application message failed");
                }
            }
            match page["next"].as_str() {
                Some(next) => after = next.to_owned(),
                None => return Ok(()),
            }
        }
    }

    // ---- one task per group at a time --------------------------------------

    async fn group_guard(&self, gid: &B64) -> OwnedMutexGuard<()> {
        let guard = Arc::clone(
            self.group_guards
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .entry(gid.to_b64u())
                .or_default(),
        );
        guard.lock_owned().await
    }

    fn settling(&self) -> std::sync::MutexGuard<'_, HashMap<String, bool>> {
        self.settling
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn is_settling(&self, gid: &B64) -> bool {
        self.settling().contains_key(&gid.to_b64u())
    }

    /// Settles the group in the background, again and again with growing pauses until it
    /// worked or the host does not want this device in it. `first_try` is dropped when the
    /// first attempt is over.
    pub(crate) fn settle_soon(self: &Arc<Self>, gid: B64, mut first_try: Option<mpsc::Sender<()>>) {
        let key = gid.to_b64u();
        {
            let mut settling = self.settling();
            if let Some(again) = settling.get_mut(&key) {
                *again = true;
                return;
            }
            settling.insert(key.clone(), false);
        }
        let this = Arc::clone(self);
        super::life::spawn(&self.life, async move {
            let mut pause = SETTLE_PAUSE;
            let mut failures: u32 = 0;
            let mut late = false;
            let mut refusals: u32 = 0;
            let mut asked_again: u32 = 0;
            let mut told = false;
            loop {
                let mut arrived = std::pin::pin!(this.cert_arrived.notified());
                arrived.as_mut().enable();
                let (result, asked) = this
                    .settle_and_ask(&gid, refusals > 0, &mut first_try)
                    .await;
                late |= asked;
                match result {
                    Ok(()) => {
                        if this.call_is_held() {
                            // A call that was silent goes on, whoever brought the news.
                            this.voice_push_keys().await;
                        }
                        this.look_again_later(&gid);
                        // Messages announced while the group was busy can be read now.
                        if !this.parked().is_empty()
                            || !this.late().is_empty()
                            || !this.late_reactions().is_empty()
                        {
                            this.keys_updated().await;
                        }
                        {
                            let mut settling = this.settling();
                            if settling.get(&key) != Some(&true) {
                                settling.remove(&key);
                                break;
                            }
                            settling.insert(key.clone(), false);
                        }
                        late = true;
                        told = false;
                        refusals = 0;
                        pause = SETTLE_PAUSE;
                    }
                    Err(err) => {
                        late = true;
                        tracing::warn!(%err, group = %gid, "the group is not up to date yet");
                        if is_not_approved(&err) && refusals >= 3 && this.is_left_over(&gid).await {
                            // Nobody is ever removed from it. If a channel gets it again, this
                            // starts again.
                            let mut settling = this.settling();
                            if settling.get(&key) != Some(&true) {
                                settling.remove(&key);
                                break;
                            }
                            settling.insert(key.clone(), false);
                            refusals = 0;
                        } else if is_not_approved(&err) {
                            // Until the device is approved or gone. The first tries say
                            // nothing: approvals and removals take a moment to get through.
                            refusals += 1;
                            this.voice_push_keys().await;
                            if this.call_is_held() {
                                this.ask_now(None).await;
                            }
                            pause = Duration::from_secs(1 << refusals.min(6));
                            // Somebody who left is mostly out in a moment.
                            let quiet = this.quiet_for(&gid).await;
                            if let Some(quiet) = quiet {
                                pause = pause.min(quiet + Duration::from_millis(10));
                            } else if refusals >= 3 && !told {
                                told = true;
                                this.tell_refused(&gid).await;
                            }
                        } else if is_cert_pending(&err) || is_members_unknown(&err) {
                            // The resolver asks again for approvals that did not name the
                            // device, and its answer is fresh for a few seconds only.
                            if asked_again != refusals {
                                asked_again = refusals;
                                pause = SETTLE_PAUSE;
                            }
                        } else {
                            failures += 1;
                            // What keeps failing for no passing reason is left to the next
                            // `ready`.
                            let passing = matches!(err, ChatError::Transport(_));
                            if is_shut_out(&err) || (!passing && failures >= 20) {
                                this.settling().remove(&key);
                                break;
                            }
                            pause = pause.max(Duration::from_secs(1));
                        }
                        let _ = crate::rt::timeout(pause, arrived).await;
                        pause = (pause * 2).min(Duration::from_secs(60));
                    }
                }
            }
            // Application messages of an epoch the group had not reached stayed queued.
            if late && let Err(err) = this.read_app_messages().await {
                tracing::debug!(%err, "reading the queued messages failed");
            }
        });
    }

    /// [`Self::settle_group`], and if that is due, asks the host who is in the community: with
    /// nothing locked, as it may take its time. `again`: also about those it said are no
    /// members. Whether it had to ask before the group could be used.
    async fn settle_and_ask(
        self: &Arc<Self>,
        gid: &B64,
        again: bool,
        first_try: &mut Option<mpsc::Sender<()>>,
    ) -> (ChatResult<()>, bool) {
        if again && let Err(err) = self.look_up_members(gid, true).await {
            tracing::debug!(%err, "cannot ask again who is in the community");
        }
        let mut asked = false;
        loop {
            let result = {
                let _slot = self.group_slots.acquire().await;
                let _one = self.group_guard(gid).await;
                self.settle_group(gid).await
            };
            drop(first_try.take());
            if result.as_ref().is_err_and(is_members_unknown) && self.is_left_over(gid).await {
                // Asked about when somebody wants to use it.
                return (Ok(()), asked);
            }
            if asked || !result.as_ref().is_err_and(is_members_unknown) {
                return (result, asked);
            }
            asked = true;
            if let Err(err) = self.look_up_members(gid, false).await {
                return (Err(err), asked);
            }
        }
    }

    /// Does what is due for one group, under its guard: settles an unanswered join, joins it
    /// (again), and catches up.
    async fn settle_group(self: &Arc<Self>, gid: &B64) -> ChatResult<()> {
        let (unanswered, rejoin) = {
            let engine = self.engine.lock().await;
            let lists = |l: Result<Vec<B64>, E2eeError>| l.is_ok_and(|l| l.contains(gid));
            (
                lists(engine.unconfirmed_external_joins(&self.host)),
                lists(engine.rejoins(&self.host)),
            )
        };
        if unanswered {
            if !self.settle_unanswered_join(gid).await? {
                self.join_group(gid, CommitKind::ExternalJoin).await?;
            }
        } else if rejoin && !self.welcomed(gid) {
            tracing::warn!(group = %gid, "this device has to join a group again");
            self.join_group(gid, CommitKind::Resync).await?;
        }
        match self.catch_up_pass(gid).await {
            // The refused device may be gone by now: the engine joins only then (or to take it
            // out, `on_reconcile`), and keeps the group as it is otherwise.
            Err(err) if is_not_approved(&err) && self.commit_refused(gid).await => {
                self.join_group(gid, CommitKind::Resync).await?;
                self.catch_up_pass(gid).await
            }
            other => other,
        }
    }

    async fn commit_refused(&self, gid: &B64) -> bool {
        self.engine.lock().await.commit_refused(gid)
    }

    /// Tells the application which device keeps this one from sending in the group.
    async fn tell_refused(&self, gid: &B64) {
        let held = self.engine.lock().await.held_by(gid);
        if let Some(held) = held {
            self.emit_refused(gid, held, None);
        }
    }

    pub(crate) fn emit_refused(&self, gid: &B64, held: harmony_e2ee::Held, call: Option<String>) {
        self.emit(Event::DeviceRefused {
            host: self.host.clone(),
            group_id: gid.to_b64u(),
            fid: held.device.fid,
            session_id: held.device.session_id,
            reason: held.reason,
            call,
            channel_ids: self.channels_of(&gid.to_b64u()),
        });
    }

    /// The channels known here whose current group is `gid`.
    fn channels_of(&self, gid: &str) -> Vec<String> {
        let channels = self
            .channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut ids: Vec<String> = channels
            .iter()
            .filter(|(_, c)| c.group_id.as_deref() == Some(gid))
            .map(|(id, _)| id.clone())
            .collect();
        ids.sort_unstable();
        ids
    }

    /// Why nothing can be sent in the channel or DM, if something keeps its group held.
    pub(crate) async fn held(&self, channel_id: &str) -> Option<harmony_e2ee::Held> {
        let gid = B64::decode(self.cached(channel_id)?.group_id.as_deref()?)?;
        let gid = B64(gid);
        // What is about to sort itself out is nothing to tell (`quiet_for`).
        if self.quiet_for(&gid).await.is_some() {
            return None;
        }
        self.engine.lock().await.held_by(&gid)
    }

    /// After an update of the app the members of a group are looked at once more. If that could
    /// not be finished (a server did not answer), it is tried again in the background, with
    /// growing pauses; nothing waits for it.
    fn look_again_later(self: &Arc<Self>, gid: &B64) {
        let this = Arc::clone(self);
        let gid = gid.clone();
        super::life::spawn(&self.life, async move {
            for n in 0..10 {
                if !this.engine.lock().await.unchecked(&gid) {
                    return;
                }
                crate::rt::sleep(Duration::from_secs(1 << n)).await;
                if this.settle_held(&gid).await.is_err() {
                    this.settle_soon(gid.clone(), None);
                    return;
                }
            }
        });
    }

    /// Groups that turned out to be held although nothing happened in them (the first root of
    /// an actor does not name a member): settles them, on whatever host they are.
    pub(crate) fn look_at_held(&self, groups: Vec<B64>) {
        let Some(registry) = self.registry.upgrade() else {
            return;
        };
        for gid in groups {
            for host in registry.all() {
                let gid = gid.clone();
                super::life::spawn(&self.life, async move {
                    let here = !host
                        .engine
                        .lock()
                        .await
                        .is_of_another_host(&gid, &host.host);
                    if here && !host.is_left_over(&gid).await {
                        host.settle_soon(gid, None);
                    }
                });
            }
        }
    }

    /// Looks whether the group is free of devices without approval, and sends what waited for
    /// that. Fails while it is not.
    async fn settle_held(&self, gid: &B64) -> ChatResult<()> {
        self.tell_people(gid).await;
        let (messages, newly_held) = {
            let mut engine = self.engine.lock().await;
            self.note_dm_of(&engine, engine.dm_of(gid).as_ref());
            let r = engine.settle_group(gid, &*self.resolver);
            Self::save(&engine);
            (r, engine.take_newly_held())
        };
        self.look_at_held(newly_held);
        if self.post_owed(gid, &messages?).await {
            Ok(())
        } else {
            // Made again and posted soon, like what waits for a certificate.
            Err(E2eeError::CertPending.into())
        }
    }

    /// Posts what is owed to the personal group. It stays owed until the host took all of it.
    pub(crate) async fn post_owed(&self, gid: &B64, messages: &[AppMessageRequest]) -> bool {
        if messages.is_empty() {
            return true;
        }
        for m in messages {
            if let Err(err) = self.post_app(m).await {
                tracing::warn!(%err, "sending to the personal group failed");
                return false;
            }
        }
        let mut engine = self.engine.lock().await;
        if let Err(err) = engine.owed_sent(gid) {
            tracing::warn!(%err, "cannot note that the personal group got its keys");
        }
        Self::save(&engine);
        true
    }

    /// The tasks that wait for something about a group try again.
    pub(crate) fn wake_groups(&self) {
        self.cert_arrived.notify_waiters();
    }

    /// Tries at once what waits in the background, and starts it for the groups that have to be
    /// joined again.
    pub(crate) async fn retry_groups(self: &Arc<Self>) {
        let rejoins = self
            .engine
            .lock()
            .await
            .rejoins(&self.host)
            .unwrap_or_default();
        for gid in rejoins {
            if !self.welcomed(&gid) && !self.is_settling(&gid) {
                self.settle_soon(gid, None);
            }
        }
        self.cert_arrived.notify_waiters();
    }

    // ---- key packages (§4.2.5) ----------------------------------------------

    pub(crate) async fn ensure_key_packages(&self) -> ChatResult<()> {
        // Nothing is asked of a server with the keys locked: every send waits for them.
        let count = self.api.get(KEY_PACKAGE_COUNT).await?;
        let prepared = key_packages_to_upload(&mut *self.engine.lock().await, &count)?;
        post_key_packages(&self.api, prepared).await
    }

    // ---- groups and leases (§4.3, §4.4) ---------------------------------------

    async fn on_group_needed(&self, data: &Value) -> ChatResult<()> {
        let lease: GroupNeeded = parse(data, "mls.group_needed")?;
        let (req, saved) = {
            let mut engine = self.engine.lock().await;
            let req = engine.create_group(&self.host, &lease)?;
            (req, Self::save_for_good(&engine))
        };
        if let Err(err) = saved.await {
            // Never posted: nobody else knows of it.
            let engine = self.engine.lock().await;
            let _ = engine.forget_group(&req.group_id);
            Self::save(&engine);
            return Err(err);
        }
        if let Err(err) = self.post_create_group(&req).await {
            if !is_refusal(&err) {
                // The host may have made the group: this device is its only member then.
                return Err(err);
            }
            let engine = self.engine.lock().await;
            let _ = engine.forget_group(&req.group_id);
            Self::save(&engine);
            return Err(err);
        }
        Ok(())
    }

    async fn post_create_group(&self, req: &CreateGroupRequest) -> ChatResult<()> {
        self.api
            .post(
                "/mls/groups",
                &serde_json::to_value(req).map_err(ChatError::crypto)?,
            )
            .await?;
        Ok(())
    }

    fn devices(list: &Value) -> Vec<DeviceRef> {
        list.as_array()
            .into_iter()
            .flatten()
            .filter_map(|d| {
                Some(DeviceRef::new(
                    d["fid"].as_str()?,
                    d["session_id"].as_str()?,
                ))
            })
            .collect()
    }

    async fn claim(&self, add: &[DeviceRef]) -> ChatResult<Vec<ClaimedKeyPackage>> {
        let mut by_fid: Vec<(String, Vec<String>)> = Vec::new();
        for d in add {
            match by_fid.iter_mut().find(|(f, _)| *f == d.fid) {
                Some((_, s)) => s.push(d.session_id.clone()),
                None => by_fid.push((d.fid.clone(), vec![d.session_id.clone()])),
            }
        }
        let mut out = Vec::new();
        for (fid, sessions) in by_fid {
            // Key packages live on the provider of the actor, which may be another server.
            let api = if fid.rsplit('@').next() == Some(self.host.as_str()) {
                self.api.clone()
            } else {
                let domain = fid.rsplit('@').next().unwrap_or_default();
                let registry = self.registry.upgrade().ok_or(ChatError::Closed)?;
                registry.host(domain).await?.api.clone()
            };
            let answer = api
                .post(
                    "/mls/key-packages/claim",
                    &json!({ "fid": fid, "session_ids": sessions }),
                )
                .await?;
            for item in answer["items"].as_array().into_iter().flatten() {
                if let (Some(session_id), Ok(key_package)) =
                    (item["session_id"].as_str(), b64_of(&item["key_package"]))
                {
                    out.push(ClaimedKeyPackage {
                        fid: fid.clone(),
                        session_id: session_id.to_owned(),
                        key_package,
                    });
                }
            }
        }
        Ok(out)
    }

    /// Whether the certificates and approvals of a device about to be added are there; asks for
    /// them if not.
    fn can_add(&self, device: &DeviceRef) -> bool {
        let (Ok(fid), Ok(session)) = (device.fid.parse(), device.session_id.parse()) else {
            return true;
        };
        // Its certificates, and its actor's approval statements (§4.2.7) once they name it
        // (or the actor has none): the host adds approved devices only, and statements
        // fetched a moment before the approval are fetched again shortly.
        !matches!(
            self.resolver.session_certs(&fid, &session),
            harmony_e2ee::Lookup::Pending
        ) && matches!(
            self.resolver.approvals(&fid, &session),
            harmony_e2ee::Lookup::Found(s)
                if s.is_empty() || crate::certs::names_session(&s, &device.session_id)
        )
    }

    /// Gives a resolver that fetches over the network a moment to find the certificates and
    /// approvals of devices about to be added: a commit skips devices whose certificates are
    /// unknown, and the host would only offer them again after the lease ran out. One wait for
    /// all of them, so that several that do not come cannot use up the lease.
    async fn await_certs(&self, devices: &[DeviceRef]) {
        let mut missing: Vec<&DeviceRef> = devices.iter().collect();
        for _ in 0..40 {
            missing.retain(|d| !self.can_add(d));
            if missing.is_empty() {
                return;
            }
            crate::rt::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Nothing else that the host says waits for a lease that has to wait: for a group that a
    /// background task is at work on, or for the certificates of a device to add.
    async fn take_lease(self: &Arc<Self>, data: &Value) -> ChatResult<()> {
        if !self.is_settling(&b64_of(&data["group_id"])?)
            && Self::devices(&data["add"]).iter().all(|d| self.can_add(d))
        {
            return self.on_reconcile(data).await;
        }
        let (this, data) = (Arc::clone(self), data.clone());
        super::life::spawn(&self.life, async move {
            if let Err(err) = this.on_reconcile(&data).await {
                tracing::warn!(%err, "committing for a lease failed");
            }
        });
        Ok(())
    }

    /// Commits what a lease asks for (§4.4.3).
    async fn on_reconcile(self: &Arc<Self>, data: &Value) -> ChatResult<()> {
        let gid = b64_of(&data["group_id"])?;
        let epoch = data["epoch"]
            .as_u64()
            .ok_or_else(|| ChatError::protocol("lease epoch"))?;
        let lease_id = data["lease_id"].as_str().unwrap_or_default().to_owned();
        let expires_at = data["expires_at"].as_u64().unwrap_or(0);
        if expires_at < super::now_ms() {
            return Ok(());
        }
        // A lease sent again after a reconnect may be done already.
        let have = self.engine.lock().await.group_epoch(&gid);
        if have.is_some_and(|have| have > epoch) {
            return Ok(());
        }
        let add = Self::devices(&data["add"]);
        let remove = Self::devices(&data["remove"]);
        let rotate = data["rotate"].as_bool().unwrap_or(false);
        self.await_certs(&add).await;
        let key_packages = self.claim(&add).await?;

        let mut engine = self.engine.lock().await;
        // A commit from before whose answer never came (a restart) may have been taken.
        if engine.group_epoch(&gid) != Some(epoch) || engine.has_pending_commit(&gid) {
            drop(engine);
            match self.catch_up(&gid).await {
                Err(err) if is_not_approved(&err) => {}
                other => other?,
            }
            engine = self.engine.lock().await;
            if engine.group_epoch(&gid) != Some(epoch) {
                // The host wants the refused device out, and every member may have refused it:
                // join to be able to commit that. Nothing is sent until it is done.
                if engine.join_to_remove(&gid, &remove)? {
                    Self::save(&engine);
                    drop(engine);
                    self.settle_soon(gid, None);
                    self.cert_arrived.notify_waiters();
                }
                return Ok(()); // the lease is outdated; the host issues a new one
            }
        }
        // The lease names devices; the leaves are ours to find (a device may hold several
        // after a resync, all of them go).
        let mut removes = Vec::new();
        for m in engine.group_members(&gid)? {
            if let Some(d) = &m.device
                && remove.contains(d)
            {
                removes.push(RemoveEntry {
                    leaf_index: m.leaf_index,
                    fid: d.fid.clone(),
                    session_id: d.session_id.clone(),
                });
            }
        }
        let lease = ReconcileLease {
            lease_id,
            group_id: gid.clone(),
            epoch,
            expires_at,
            add: add.clone(),
            remove: removes,
            rotate,
        };
        let out = engine.reconcile(&lease, &key_packages, &*self.resolver)?;
        let Some(req) = out.commit else {
            Self::save(&engine);
            return Ok(());
        };
        // Stored before it is posted: if the app stops in between or before the answer, the
        // commit is merged from the host's log. Without it the group would have to be joined
        // again. The lock is kept so that no other commit comes in between.
        if let Err(err) = Self::save_for_good(&engine).await {
            engine.commit_rejected(&gid)?;
            Self::save(&engine);
            return Err(err);
        }
        let added: Vec<DeviceRef> = add
            .into_iter()
            .filter(|d| !out.skipped.contains(d))
            .collect();
        if self.post_reconcile(engine, &req, &added, &remove).await? {
            self.settle_soon(gid, None);
            self.post_again_soon(req, added, remove, expires_at);
        }
        Ok(())
    }

    /// Posts a stored reconciliation commit and acts on the answer. `true`: the answer is
    /// unknown, and the commit still pending.
    async fn post_reconcile(
        self: &Arc<Self>,
        mut engine: MutexGuard<'_, E2eeEngine<S>>,
        req: &CommitRequest,
        added: &[DeviceRef],
        removed: &[DeviceRef],
    ) -> ChatResult<bool> {
        let gid = &req.group_id;
        let posted = self
            .post_commit(
                req,
                &added.iter().collect::<Vec<_>>(),
                &removed.iter().collect::<Vec<_>>(),
            )
            .await;
        match posted {
            Ok(()) => {
                let outcome = engine.commit_accepted(gid, &*self.resolver)?;
                Self::save(&engine);
                drop(engine);
                self.after_commit(gid, outcome).await;
                Ok(false)
            }
            // Another commit won, or this one did in an earlier request: the host's log tells.
            Err(err) if matches!(err.code(), Some(ChatErrorCode::CommitConflict)) => {
                drop(engine);
                self.catch_up(gid).await?;
                Ok(false)
            }
            Err(err) if is_refusal(&err) => {
                engine.commit_rejected(gid)?;
                Self::save(&engine);
                Err(err)
            }
            Err(err) => {
                drop(engine);
                tracing::warn!(%err, "the answer to a commit is unknown; asking the host");
                Ok(true)
            }
        }
    }

    /// The answer to a commit is unknown, and the request may not have arrived: a resumed
    /// connection brings no new lease. While the lease is live and the host's log does not have
    /// the commit, the same commit is posted again, a few times. The same bytes: if the first
    /// request still gets there, one of the two wins and the log tells.
    fn post_again_soon(
        self: &Arc<Self>,
        req: CommitRequest,
        added: Vec<DeviceRef>,
        removed: Vec<DeviceRef>,
        expires_at: u64,
    ) {
        let this = Arc::clone(self);
        super::life::spawn(&self.life, async move {
            for pause in COMMIT_RETRY_PAUSES {
                crate::rt::sleep(pause).await;
                if expires_at < super::now_ms() {
                    return;
                }
                // The log first: a commit that was taken is merged from it.
                if this.catch_up(&req.group_id).await.is_err() {
                    continue;
                }
                let engine = this.engine.lock().await;
                if engine.pending_commit(&req.group_id).as_ref() != Some(&req.commit) {
                    return;
                }
                match this.post_reconcile(engine, &req, &added, &removed).await {
                    Ok(true) => {}
                    Ok(false) => return,
                    Err(err) => {
                        tracing::warn!(%err, "posting a commit again failed");
                        return;
                    }
                }
            }
        });
    }

    /// `POST /mls/groups/{gid}/commits`. The host learns who joins and leaves from the
    /// request, because it never parses the commit.
    async fn post_commit(
        &self,
        req: &CommitRequest,
        added: &[&DeviceRef],
        removed: &[&DeviceRef],
    ) -> ChatResult<()> {
        let mut body = serde_json::to_value(req).map_err(ChatError::crypto)?;
        body["added"] = serde_json::to_value(added).map_err(ChatError::crypto)?;
        body["removed"] = serde_json::to_value(removed).map_err(ChatError::crypto)?;
        // A commit is posted with the keys locked, so not for long: with no answer in time, the
        // host's log says what became of it.
        let mut api = self.api.clone();
        api.limit = api.limit.min(LOCKED_REQUEST_LIMIT);
        api.post(&api_path!("/mls/groups/{}/commits", req.group_id), &body)
            .await?;
        Ok(())
    }

    /// Sends an application message. The state after it is stored first: the key and nonce it
    /// was encrypted with must not come again after a restart. Not to be called with the
    /// engine locked.
    pub(crate) async fn post_app(&self, m: &AppMessageRequest) -> ChatResult<()> {
        let saved = Self::save_for_good(&*self.engine.lock().await);
        saved.await?;
        self.api
            .post(
                &api_path!("/mls/groups/{}/messages", m.group_id),
                &serde_json::to_value(m).map_err(ChatError::crypto)?,
            )
            .await?;
        Ok(())
    }

    /// Sends what a merged commit asks for and tells the application.
    async fn after_commit(self: &Arc<Self>, gid: &B64, outcome: CommitOutcome) -> bool {
        match outcome {
            CommitOutcome::Applied {
                removed, outgoing, ..
            } => {
                let devices = self.engine.lock().await.take_removed_devices();
                self.ask_about_removed(gid, devices).await;
                // What fails is still owed: `settle_held` follows.
                self.post_owed(gid, &outgoing).await;
                self.tell_people(gid).await;
                if removed {
                    self.emit(Event::GroupLeft {
                        group_id: gid.to_b64u(),
                    });
                } else {
                    self.keys_updated().await;
                    // A task that waits for the group to be free of a refused device.
                    self.cert_arrived.notify_waiters();
                }
                false
            }
            CommitOutcome::PendingEpoch { .. } => true,
            _ => false,
        }
    }

    async fn on_commit(self: &Arc<Self>, data: &Value) -> ChatResult<()> {
        let ev: CommitEvent = parse(data, "mls.commit")?;
        self.apply_commit(&ev).await
    }

    /// Notes that the group is to be joined, and joins it in the background.
    async fn join_soon(self: &Arc<Self>, gid: B64) -> ChatResult<()> {
        {
            let mut engine = self.engine.lock().await;
            engine.set_rejoin(&self.host, &gid)?;
            Self::save(&engine);
        }
        self.settle_soon(gid, None);
        Ok(())
    }

    async fn apply_commit(self: &Arc<Self>, ev: &CommitEvent) -> ChatResult<()> {
        // The task at work on the group fetches this commit too.
        if self.is_settling(&ev.group_id) {
            self.settle_soon(ev.group_id.clone(), None);
            self.cert_arrived.notify_waiters();
            return Ok(());
        }
        let _one = self.group_guard(&ev.group_id).await;
        let result = {
            let mut engine = self.engine.lock().await;
            self.note_dm_of(&engine, engine.dm_of(&ev.group_id).as_ref());
            let r = engine.process_commit(ev, &*self.resolver);
            Self::save(&engine);
            r
        };
        let result = match result {
            Ok(outcome) => {
                if self.after_commit(&ev.group_id, outcome).await {
                    self.catch_up_pass(&ev.group_id).await
                } else {
                    self.settle_held(&ev.group_id).await
                }
            }
            // Never joined again for this: that would let the device in (§4.2.7).
            Err(err @ (E2eeError::CertPending | E2eeError::NotApproved(_))) => Err(err.into()),
            Err(err) => {
                // Lost or corrupted state: rejoin with a fresh key (§4.4.7).
                tracing::warn!(%err, "invalid commit; resyncing the group");
                {
                    let mut engine = self.engine.lock().await;
                    engine.set_rejoin(&self.host, &ev.group_id)?;
                    Self::save(&engine);
                }
                self.join_group(&ev.group_id, CommitKind::Resync).await
            }
        };
        match result {
            // The group is kept; the commit is taken again once the certificate or the approval
            // is there.
            Err(err)
                if is_cert_pending(&err) || is_members_unknown(&err) || is_not_approved(&err) =>
            {
                self.settle_soon(ev.group_id.clone(), None);
                Ok(())
            }
            other => other,
        }
    }

    /// Fetches commits the device missed (§4.4.1), waiting a while for certificates that are on
    /// their way (a resolver that fetches over the network answers "pending" first). A group
    /// whose state turns out to be lost is joined again.
    pub(crate) async fn catch_up(self: &Arc<Self>, gid: &B64) -> ChatResult<()> {
        let mut attempt = 0;
        let mut rejoined = 0;
        loop {
            let result = {
                let _one = self.group_guard(gid).await;
                self.catch_up_pass(gid).await
            };
            match result {
                Err(err) if is_cert_pending(&err) && attempt < 40 => {
                    attempt += 1;
                    crate::rt::sleep(Duration::from_millis(200)).await;
                }
                Err(err) if is_not_approved(&err) => {
                    self.settle_soon(gid.clone(), None);
                    return Err(err);
                }
                // The commits are taken; who is in the group is asked beside this.
                Err(err) if is_members_unknown(&err) => {
                    self.settle_soon(gid.clone(), None);
                    return Ok(());
                }
                // The state is lost (§4.4.7). The task at work on the group may have joined it
                // again by now.
                Err(ChatError::Crypto(err)) if rejoined < 3 => {
                    rejoined += 1;
                    let _one = self.group_guard(gid).await;
                    if !self.has_to_rejoin(gid).await {
                        continue;
                    }
                    tracing::warn!(%err, group = %gid, "the group's state is lost; joining again");
                    match self.join_group(gid, CommitKind::Resync).await {
                        Err(err) if is_cert_pending(&err) || is_not_approved(&err) => {
                            // Goes on in the background.
                            self.settle_soon(gid.clone(), None);
                            return Ok(());
                        }
                        other => other?,
                    }
                }
                other => return other,
            }
        }
    }

    async fn has_to_rejoin(&self, gid: &B64) -> bool {
        let engine = self.engine.lock().await;
        engine.rejoins(&self.host).is_ok_and(|l| l.contains(gid))
    }

    /// [`Self::catch_up`] for the handling of events, which waits for no certificate and for no
    /// task at work on the group: the rest happens in the background.
    async fn catch_up_now(self: &Arc<Self>, gid: &B64) -> ChatResult<()> {
        if self.is_settling(gid) {
            self.settle_soon(gid.clone(), None);
            return Err(E2eeError::CertPending.into());
        }
        let _one = self.group_guard(gid).await;
        let result = self.catch_up_pass(gid).await;
        if result.as_ref().is_err_and(is_members_unknown) {
            self.settle_soon(gid.clone(), None);
            return Ok(());
        }
        if result
            .as_ref()
            .is_err_and(|e| is_cert_pending(e) || is_not_approved(e))
        {
            self.settle_soon(gid.clone(), None);
        }
        result
    }

    /// One pass over the missed commits, under the group's guard, and a look at who is in it.
    async fn catch_up_pass(self: &Arc<Self>, gid: &B64) -> ChatResult<()> {
        self.missed_commits(gid).await?;
        self.settle_held(gid).await
    }

    async fn missed_commits(self: &Arc<Self>, gid: &B64) -> ChatResult<()> {
        loop {
            let Some(have) = self.engine.lock().await.group_epoch(gid) else {
                return Ok(());
            };
            let page = match self
                .api
                .get(&api_path!(
                    "/mls/groups/{}/commits?after_epoch={}&limit=100",
                    gid,
                    have
                ))
                .await
            {
                Ok(p) => p,
                Err(e) if matches!(e.code(), Some(ChatErrorCode::NotFound)) => return Ok(()),
                Err(e) => return Err(e),
            };
            let items = page["items"].as_array().cloned().unwrap_or_default();
            if items.is_empty() {
                return Ok(());
            }
            for item in &items {
                let ev = CommitEvent {
                    group_id: gid.clone(),
                    epoch: item["epoch"].as_u64().unwrap_or(0),
                    commit: b64_of(&item["commit"])?,
                    sender: serde_json::from_value(item["sender"].clone()).ok(),
                    kind: None,
                };
                let outcome = {
                    let mut engine = self.engine.lock().await;
                    self.note_dm_of(&engine, engine.dm_of(gid).as_ref());
                    let r = engine.process_commit(&ev, &*self.resolver);
                    Self::save(&engine);
                    match r {
                        Err(err)
                            if !matches!(
                                err,
                                E2eeError::CertPending | E2eeError::NotApproved(_)
                            ) =>
                        {
                            // Lost or corrupted state (§4.4.7), for example an own commit that
                            // was not saved: the group is joined again.
                            engine.set_rejoin(&self.host, gid)?;
                            Self::save(&engine);
                            return Err(err.into());
                        }
                        other => other?,
                    }
                };
                if self.after_commit(gid, outcome).await {
                    break;
                }
            }
            if page["next"].is_null() {
                return Ok(());
            }
        }
    }

    /// For a [`super::Peek`]: brings a group whose messages are at `epoch` there, with one page of
    /// commits, until `deadline`. Stops at the first problem; nothing is sent, repaired or joined.
    pub(crate) async fn follow_commits(
        &self,
        gid: &B64,
        epoch: u64,
        deadline: crate::rt::Instant,
    ) -> ChatResult<()> {
        let _one = self.group_guard(gid).await;
        let Some(have) = self.engine.lock().await.group_epoch(gid) else {
            return Ok(());
        };
        if have >= epoch {
            return Ok(());
        }
        let path = api_path!("/mls/groups/{}/commits?after_epoch={}&limit=100", gid, have);
        let page = self.api.get(&path).await?;
        for item in page["items"].as_array().into_iter().flatten() {
            // No further than what is asked for, nor than the time: with a turn for the timers
            // between the commits, which a big group takes a while over.
            let have = self.engine.lock().await.group_epoch(gid);
            if have.is_none_or(|have| have >= epoch) || crate::rt::Instant::now() >= deadline {
                break;
            }
            crate::rt::sleep_send(Duration::ZERO).await;
            let ev = CommitEvent {
                group_id: gid.clone(),
                epoch: item["epoch"].as_u64().unwrap_or(0),
                commit: b64_of(&item["commit"])?,
                sender: serde_json::from_value(item["sender"].clone()).ok(),
                kind: None,
            };
            let outcome = loop {
                let result = {
                    let mut engine = self.engine.lock().await;
                    self.note_dm_of(&engine, engine.dm_of(gid).as_ref());
                    engine.process_commit(&ev, &*self.resolver)
                };
                match result {
                    Err(E2eeError::CertPending) if crate::rt::Instant::now() < deadline => {
                        crate::rt::sleep_send(Duration::from_millis(50)).await;
                    }
                    other => break other?,
                }
            };
            match outcome {
                CommitOutcome::Applied { removed: false, .. }
                | CommitOutcome::ProposalStored
                | CommitOutcome::Duplicate => {}
                _ => return Ok(()),
            }
        }
        Ok(())
    }

    /// Joins a group by external commit (§4.4.5) or rejoins it after lost state (§4.4.7).
    ///
    /// Only an answer that refuses the commit counts as a rejection. When the answer is lost
    /// (the network, a timeout, a 5xx) the host may have taken the commit: the join stays
    /// unconfirmed until the host's commits tell, so a key is never stored for a join that
    /// failed and never lost for one that worked. While certificates are on their way, the
    /// group stays marked and is joined in the background.
    pub(crate) async fn external_join(
        self: &Arc<Self>,
        gid: &B64,
        kind: CommitKind,
    ) -> ChatResult<()> {
        let result = {
            let _one = self.group_guard(gid).await;
            self.join_group(gid, kind).await
        };
        if result
            .as_ref()
            .is_err_and(|e| is_cert_pending(e) || is_not_approved(e))
        {
            self.settle_soon(gid.clone(), None);
        }
        result
    }

    /// [`Self::external_join`] under the group's guard.
    async fn join_group(self: &Arc<Self>, gid: &B64, kind: CommitKind) -> ChatResult<()> {
        // Others may be changing the group all the time.
        for tries in 1..=8 {
            match self.external_join_once(gid, kind).await {
                Ok(true) => return Ok(()),
                Ok(false) => crate::rt::sleep(Duration::from_millis(50 * tries)).await,
                Err(err) => {
                    // The host does not want this device in the group (any more); if that
                    // changes, it says so with `mls.join_needed` or `ready`.
                    // Nor is a group joined that is not what the host may name (§4.3.7).
                    let not_ours = matches!(&err, ChatError::Crypto(m)
                        if *m == E2eeError::GroupMismatch.to_string());
                    if is_shut_out(&err) || not_ours {
                        let mut engine = self.engine.lock().await;
                        engine.clear_rejoin(gid)?;
                        Self::save(&engine);
                    }
                    return Err(err);
                }
            }
        }
        Err(ChatError::protocol(
            "the host kept refusing the external join",
        ))
    }

    /// One attempt. `false`: the commit did not win and the state was dropped; try again.
    async fn external_join_once(self: &Arc<Self>, gid: &B64, kind: CommitKind) -> ChatResult<bool> {
        let group: Group = self
            .api
            .typed(Method::GET, &api_path!("/mls/groups/{}", gid), &[], None)
            .await?;
        let info: GroupInfoResponse = self
            .api
            .typed(
                Method::GET,
                &api_path!("/mls/groups/{}/group-info", gid),
                &[],
                None,
            )
            .await?;
        let mut engine = self.engine.lock().await;
        self.note_dm_of(&engine, group.channel_id.as_ref());
        let req = engine.external_join(&self.host, &group, &info, kind, &*self.resolver)?;
        if let Err(err) = Self::save_for_good(&engine).await {
            engine.external_join_rejected(gid, &req.commit)?;
            Self::save(&engine);
            return Err(err);
        }
        match self.post_commit(&req, &[&self.me], &[]).await {
            Ok(()) => {
                // Only now is the epoch secret stored: a rejected join leaves no key behind.
                engine.external_join_accepted(gid, &req.commit)?;
                Self::save(&engine);
                drop(engine);
                self.keys_updated().await;
                Ok(true)
            }
            // A conflict is asked about below: another commit won, or this one did in an
            // earlier request.
            Err(err)
                if is_refusal(&err)
                    && !matches!(err.code(), Some(ChatErrorCode::CommitConflict)) =>
            {
                engine.external_join_rejected(gid, &req.commit)?;
                Self::save(&engine);
                Err(err)
            }
            Err(err) => {
                drop(engine);
                tracing::warn!(%err, "it is unknown who won with an external join; asking the host");
                match self.settle_unanswered_join(gid).await {
                    Ok(joined) => Ok(joined),
                    Err(again) => {
                        tracing::warn!(%again, "cannot tell yet whether the join worked");
                        self.settle_soon(gid.clone(), None);
                        Err(err)
                    }
                }
            }
        }
    }

    /// Asks the host whether it stored the commit of an unconfirmed external join as the next
    /// epoch's. If so the join is confirmed and its key stored (`true`); if not, the join is
    /// dropped (`false`).
    async fn settle_unanswered_join(self: &Arc<Self>, gid: &B64) -> ChatResult<bool> {
        let Some((base, commit)) = self
            .engine
            .lock()
            .await
            .unconfirmed_join_commit(gid)
            .map_err(|e| ChatError::protocol(e.to_string()))?
        else {
            return Ok(true);
        };
        let page = match self
            .api
            .get(&api_path!(
                "/mls/groups/{}/commits?after_epoch={}&limit=1",
                gid,
                base
            ))
            .await
        {
            Ok(page) => page,
            // A host that shows this device nothing of the group did not take the join.
            Err(err) if is_shut_out(&err) => Value::Null,
            Err(err) => return Err(err),
        };
        let won = page["items"]
            .as_array()
            .and_then(|i| i.first())
            .is_some_and(|item| {
                item["epoch"].as_u64() == Some(base + 1)
                    && b64_of(&item["commit"]).ok().as_ref() == Some(&commit)
            });
        let mut engine = self.engine.lock().await;
        if won {
            engine.external_join_accepted(gid, &commit)?;
        } else {
            engine.external_join_rejected(gid, &commit)?;
        }
        Self::save(&engine);
        drop(engine);
        if won {
            self.keys_updated().await;
        }
        Ok(won)
    }

    /// Takes a welcome. One that waits for a certificate, or for a host that did not help just
    /// now, is tried again in the background.
    async fn on_welcome(self: &Arc<Self>, data: &Value) -> ChatResult<()> {
        let gid = b64_of(&data["group_id"])?;
        let result = if self.is_settling(&gid) {
            // The group is busy: not to be waited for here.
            Err(E2eeError::CertPending.into())
        } else {
            self.take_welcome(data).await
        };
        if result.as_ref().is_err_and(can_be_taken_later) && self.keep_welcome(data) {
            let this = Arc::clone(self);
            let id = data["id"].clone();
            super::life::spawn(&self.life, async move {
                // At short intervals for some seconds, then ever longer ones: the server that has
                // the certificate may be away, and nothing says when it is back.
                let mut pause = SETTLE_PAUSE;
                for round in 0_u32.. {
                    crate::rt::sleep(pause).await;
                    if round >= 40 {
                        pause = (pause * 2).min(Duration::from_secs(60));
                    }
                    let Some(data) = this.welcomes().iter().find(|w| w["id"] == id).cloned() else {
                        break;
                    };
                    match this.take_welcome(&data).await {
                        Err(err) if can_be_taken_later(&err) => {}
                        _ => break,
                    }
                }
            });
        }
        result
    }

    fn welcomes(&self) -> std::sync::MutexGuard<'_, Vec<Value>> {
        self.welcomes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether a welcome that waits will bring the group.
    fn welcomed(&self, gid: &B64) -> bool {
        let gid = gid.to_b64u();
        self.welcomes()
            .iter()
            .any(|w| w["group_id"].as_str() == Some(&gid))
    }

    /// Whether the welcome is new to the list of those that wait.
    fn keep_welcome(&self, data: &Value) -> bool {
        let mut welcomes = self.welcomes();
        let new = !welcomes.iter().any(|w| w["id"] == data["id"]);
        if new {
            welcomes.push(data.clone());
        }
        new
    }

    async fn take_welcome(self: &Arc<Self>, data: &Value) -> ChatResult<()> {
        let item: WelcomeItem = parse(data, "welcome")?;
        let group: Group = self
            .api
            .typed(
                Method::GET,
                &api_path!("/mls/groups/{}", item.group_id),
                &[],
                None,
            )
            .await?;
        let _one = self.group_guard(&item.group_id).await;
        let (joined, saved) = {
            let mut engine = self.engine.lock().await;
            self.note_dm_of(&engine, group.channel_id.as_ref());
            let r = engine.process_welcome(&self.host, &item, &group, &*self.resolver);
            (r, Self::save_for_good(&engine))
        };
        // The key package is kept while a certificate is on its way, so the welcome can wait.
        if !matches!(joined, Err(E2eeError::CertPending)) {
            self.welcomes().retain(|w| w["id"] != data["id"]);
        }
        if matches!(joined, Err(E2eeError::CertPending)) {
            return Err(E2eeError::CertPending.into());
        }
        // The host keeps the welcome until the group is stored. A failed write costs only that:
        // the group is in memory, so the application is told and reads what waits.
        if saved.await.is_ok() {
            let _ = self
                .api
                .call(
                    Method::DELETE,
                    &api_path!("/mls/welcomes/{}", item.id),
                    &[],
                    None,
                )
                .await;
        }
        let joined = match joined {
            Ok(joined) => joined,
            Err(err) => {
                // A welcome that is no good. If the host's commits do not lead on from the
                // group this device has, it joins by itself.
                let _ = self.catch_up_pass(&item.group_id).await;
                if self
                    .engine
                    .lock()
                    .await
                    .group_epoch(&item.group_id)
                    .is_none_or(|have| have < item.epoch)
                {
                    self.join_soon(item.group_id.clone()).await?;
                }
                return Err(err.into());
            }
        };
        if !joined.already_member {
            if let Err(err) = self.catch_up_pass(&item.group_id).await {
                tracing::debug!(%err, "catching up after a welcome failed");
                self.settle_soon(item.group_id.clone(), None);
            }
            self.keys_updated().await;
        }
        Ok(())
    }

    /// Tries again the welcomes that wait for a certificate.
    pub(crate) async fn retry_welcomes(self: &Arc<Self>) {
        let waiting = self.welcomes().clone();
        for item in waiting {
            if b64_of(&item["group_id"]).is_ok_and(|g| self.is_settling(&g)) {
                continue;
            }
            if let Err(err) = self.take_welcome(&item).await {
                tracing::debug!(%err, "welcome failed again");
            }
        }
    }

    async fn on_app_message(self: &Arc<Self>, data: &Value) -> ChatResult<()> {
        let msg: AppMessage = parse(data, "mls.app_message")?;
        let (mut outcome, mut saved) = match self.process_app(&msg).await {
            // Whether the sender is approved is being asked. The host keeps the message.
            Err(err) if is_cert_pending(&err) => {
                self.read_app_messages_later();
                return Ok(());
            }
            other => other?,
        };
        if outcome == AppMessageOutcome::PendingEpoch {
            self.catch_up_now(&msg.group_id).await?;
            (outcome, saved) = self.process_app(&msg).await?;
        }
        match outcome {
            AppMessageOutcome::PendingEpoch => return Ok(()), // stays queued on the host
            AppMessageOutcome::HistoryShare { .. } | AppMessageOutcome::DeviceSync { .. } => {
                self.keys_updated().await;
            }
            // The device it takes away holds its groups until the provider has answered.
            AppMessageOutcome::Revocation { doubted, fid, .. } => {
                if doubted {
                    self.settle_in_turn(msg.group_id.clone(), fid.clone()).await;
                }
                // One of this actor's: the backup key may have been replaced with it.
                if fid == self.me.fid {
                    self.settle_backup_soon();
                }
            }
            AppMessageOutcome::VaultKey { new: true } => self.settle_backup_soon(),
            AppMessageOutcome::RequestKey { .. }
            | AppMessageOutcome::VaultKey { .. }
            | AppMessageOutcome::Ignored => {}
        }
        // The host keeps the message until what it carried is stored. An ignored one waits
        // too: it may have come again after a write that failed.
        saved.await?;
        let _ = self
            .api
            .call(
                Method::DELETE,
                &api_path!("/mls/messages/{}", msg.id),
                &[],
                None,
            )
            .await;
        Ok(())
    }

    /// The outcome, and a wait for the write of the state after it.
    async fn process_app(
        &self,
        msg: &AppMessage,
    ) -> ChatResult<(
        AppMessageOutcome,
        impl Future<Output = ChatResult<()>> + Send + use<S>,
    )> {
        let mut engine = self.engine.lock().await;
        let r = engine.process_app_message(msg, &*self.resolver);
        if let Ok(AppMessageOutcome::Revocation { doubted: true, fid }) = &r {
            // Before anything else looks at the groups and asks.
            let wait = self.turn_in(&engine, &msg.group_id);
            engine.ask_after(fid, u64::try_from(wait.as_millis()).unwrap_or(u64::MAX));
        }
        let saved = Self::save_for_good(&engine);
        Ok((r?, saved))
    }

    async fn on_history_request(self: &Arc<Self>, data: &Value) -> ChatResult<()> {
        let ev: HistoryRequestEvent = parse(data, "history.request")?;
        if self.answer_history(&ev).await? {
            return Ok(());
        }
        // The channel is changing groups, or the requester is just being added: later, beside
        // the events that bring the news.
        let Some(key) = self.history_waiting().add(ev) else {
            return Ok(());
        };
        let this = Arc::clone(self);
        super::life::spawn(&self.life, async move {
            for n in 0..HISTORY_TRIES {
                // Those that came in meanwhile are answered too.
                let pending = this.history_waiting().pending(&key);
                for ev in pending {
                    if refresh_due(n) {
                        let _ = this.refresh_channel(&ev.channel_id).await;
                        let _ = this.catch_up(&ev.group_id).await;
                    }
                    if let Err(err) = this.look_up_members(&ev.group_id, false).await {
                        tracing::debug!(%err, "cannot ask who is in the community");
                    }
                    this.group_news().await;
                    match this.answer_history(&ev).await {
                        Ok(false) => continue,
                        Ok(true) => {}
                        Err(err) => tracing::debug!(%err, "answering a history request failed"),
                    }
                    this.history_waiting().settled(&key, &ev.request_id);
                }
                if !this.history_waiting().0.contains_key(&key) {
                    return;
                }
            }
            this.history_waiting().0.remove(&key);
            tracing::warn!(host = %this.host, channel = %key.0, "a history request for a group or member that is not the channel's");
        });
        Ok(())
    }

    fn history_waiting(&self) -> std::sync::MutexGuard<'_, HistoryWaiting> {
        self.history_waiting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether the request is settled; not if the group does not fit the channel, the
    /// requester is not in it (yet), or it is still to be told who is in the community.
    async fn answer_history(&self, ev: &HistoryRequestEvent) -> ChatResult<bool> {
        let Some(expected) = self.expected_group(&ev.channel_id) else {
            return Ok(false);
        };
        let answers = {
            let mut engine = self.engine.lock().await;
            self.note_expected(&engine, &expected);
            let r = engine.answer_history_request(ev, &expected);
            Self::save(&engine);
            r
        };
        match answers {
            Ok(messages) => {
                for m in &messages {
                    self.post_app(m).await?;
                }
                Ok(true)
            }
            Err(E2eeError::GroupMismatch | E2eeError::NotMember | E2eeError::MembersUnknown) => {
                Ok(false)
            }
            Err(E2eeError::NotApproved(_)) if self.quiet_for(&ev.group_id).await.is_some() => {
                Ok(false)
            }
            Err(err) => {
                tracing::debug!(%err, "cannot answer the history request");
                Ok(true)
            }
        }
    }

    /// Asks other devices for the history keys of a channel this device lacks (§4.6.4).
    /// Call it through [`Inner::ask_history_soon`], which keeps the pause.
    async fn ensure_history(&self, channel_id: &str) -> ChatResult<()> {
        let mut epochs: Vec<KeyEpoch> = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let query: Vec<(&str, String)> = cursor.iter().map(|c| ("after", c.clone())).collect();
            let page = self
                .api
                .call(
                    Method::GET,
                    &api_path!("/channels/{}/key-epochs", channel_id),
                    &query,
                    None,
                )
                .await?;
            for item in page["items"].as_array().into_iter().flatten() {
                if let Ok(e) = serde_json::from_value(item.clone()) {
                    epochs.push(e);
                }
            }
            match page["next"] {
                Value::String(ref next) => cursor = Some(next.clone()),
                _ => break,
            }
        }
        let body = {
            let mut engine = self.engine.lock().await;
            let body = engine.missing_history(channel_id, &epochs);
            if body.is_some() {
                Self::save(&engine);
            }
            body
        };
        if let Some(body) = body
            && let Err(err) = self
                .api
                .post(
                    "/history/requests",
                    &serde_json::to_value(&body).map_err(ChatError::crypto)?,
                )
                .await
        {
            self.engine.lock().await.history_request_failed(&body);
            return Err(err);
        }
        Ok(())
    }

    // ---- messages ------------------------------------------------------------

    pub(crate) async fn decrypt(&self, env: &Envelope) -> Decrypted {
        crate::rt::breathe().await;
        let (decrypted, proven) = {
            let mut engine = self.engine.lock().await;
            let d = engine.decrypt(env, &*self.resolver);
            Self::save_soon(&engine);
            (d, engine.take_key_proven())
        };
        // A key that a message has proven may go to the vault now.
        if proven {
            self.upload_to_home_soon().await;
        }
        decrypted
    }

    /// The vault belongs to the home server; the engine and its keys are shared by all hosts.
    async fn upload_to_home_soon(&self) {
        if let Some(registry) = self.registry.upgrade()
            && let Some(home) = registry.all().into_iter().find(|h| h.home)
        {
            home.vault_upload_soon().await;
        }
    }

    /// The newest edit of the message `env` that can be read, of the one the host offers and
    /// the one read before. A newer one that may become readable is kept to be shown later.
    async fn read_edit(
        &self,
        raw: &Value,
        env: &Envelope,
        id: &str,
    ) -> Option<(Envelope, Decrypted)> {
        let offered = raw
            .get("latest_edit")
            .and_then(|v| serde_json::from_value::<Envelope>(v.clone()).ok());
        let seen = self.seen_edits().get(id).cloned();
        // An older one than was seen before, none, or one that is unreadable is not the latest.
        let mut edits: Vec<Envelope> = offered.into_iter().chain(seen).collect();
        edits.sort_by_key(|e| std::cmp::Reverse(e.client_ts));
        let mut late = false;
        for edit_env in edits {
            if !is_for(&edit_env, EnvelopeKind::Edit, &env.channel_id, id)
                || edit_env.author != env.author
            {
                continue;
            }
            let decrypted = self.decrypt(&edit_env).await;
            if matches!(decrypted, Decrypted::Ready(_)) {
                return Some((edit_env, decrypted));
            }
            if !late
                && matches!(
                    decrypted,
                    Decrypted::PendingEpoch | Decrypted::PendingKey | Decrypted::PendingVerify
                )
            {
                self.keep_late(&env.channel_id, id, &edit_env);
                late = true;
            }
        }
        None
    }

    /// The reactions of the message `env`, as far as the host's samples can be read.
    async fn reactions_of(&self, raw: &Value, env: &Envelope, id: &str) -> Vec<Reaction> {
        let mut reactions = Vec::new();
        for r in raw["reactions"].as_array().into_iter().flatten() {
            let samples = match r["samples"].as_array() {
                Some(samples) => samples.iter().collect(),
                // A host from before pictures gives one.
                None => r
                    .get("sample")
                    .filter(|v| !v.is_null())
                    .into_iter()
                    .collect::<Vec<_>>(),
            };
            let (mut emoji, mut pictures, mut foreign) = (None, Vec::new(), 0);
            for sample in samples.iter().take(MAX_SAMPLES) {
                let Ok(sample_env) = serde_json::from_value::<Envelope>((*sample).clone()) else {
                    continue;
                };
                if !is_for(&sample_env, EnvelopeKind::Reaction, &env.channel_id, id)
                    || sample["reaction_tag"] != r["tag"]
                {
                    foreign += 1;
                    continue;
                }
                if let Some(read) = self.reaction_emoji(env, &sample_env).await {
                    pictures.extend(read.picture().cloned());
                    emoji.get_or_insert(read);
                }
            }
            if foreign > 0 && foreign == samples.len() {
                continue;
            }
            reactions.push(Reaction {
                tag: r["tag"].as_str().unwrap_or_default().to_owned(),
                emoji: emoji.as_ref().map(Emoji::token),
                pictures,
                count: r["count"].as_u64().unwrap_or(0),
                me: r["me"].as_bool().unwrap_or(false),
            });
        }
        reactions
    }

    /// Builds a [`Message`] from a stored envelope with `latest_edit` and `reactions`.
    pub(crate) async fn message_from(&self, raw: &Value) -> ChatResult<Message> {
        if raw["kind"] == "webhook" {
            return super::message::webhook_message(raw)
                .ok_or_else(|| ChatError::protocol("malformed webhook message"));
        }
        let env: Envelope = parse(raw, "envelope")?;
        let decrypted = self.decrypt(&env).await;
        let mut content = content_from(&decrypted);
        if let MessageContent::Ready(body) = &mut content {
            only_attached(body, &env);
        }
        let mut signers = match decrypted {
            Decrypted::Ready(r) => Some((r.signer, None, r.certificate)),
            _ => None,
        };
        let mut edited = false;
        if env.kind != EnvelopeKind::Message {
            content = MessageContent::Rejected("not a message".into());
        }
        let id = env.id.clone().unwrap_or_default();
        self.note_target(&id, &env);
        if let MessageContent::Ready(body) = &mut content
            && let Some((edit_env, Decrypted::Ready(r))) = self.read_edit(raw, &env, &id).await
        {
            self.note_edit(&id, &edit_env);
            let mut edit = body_from(&r.payload.body, r.verification);
            only_attached(&mut edit, &edit_env);
            body.text = edit.text;
            body.mentions = edit.mentions;
            body.expressions = edit.expressions;
            body.verification = body.verification.with(edit.verification);
            if let Some((_, edit_signer, certificate)) = &mut signers {
                *edit_signer = Some((edit_env.client_ts, r.signer));
                *certificate = certificate.with(r.certificate);
            }
            edited = true;
        }
        let mut kept = None;
        if let (MessageContent::Ready(body), Some((signer, edit, certificate))) =
            (&mut content, signers)
        {
            let state = body.verification;
            (body.verification, kept) =
                self.note_sender(&env.channel_id, &id, signer, edit, certificate, state);
        }
        let reactions = self.reactions_of(raw, &env, &id).await;
        let mut message = Message {
            id,
            channel_id: env.channel_id.clone(),
            author: env.author.clone(),
            session_id: env.session_id.clone(),
            created_at: env.created_at.unwrap_or(0),
            content,
            edited,
            reactions,
            dropped_pictures: Vec::new(),
            host_verification: super::message::HostVerification::from_wire(
                raw["verification"].as_str(),
            ),
            thread_id: raw["thread_id"].as_str().map(str::to_owned),
            envelope: env,
        };
        // An answer may have come while the reactions were read.
        self.refresh(std::iter::once((&mut message, kept))).await;
        Ok(message)
    }

    /// Like [`Inner::message_from`], and gets the message readable if it can: catches up on
    /// commits for a pending epoch and asks for missing history keys.
    pub(crate) async fn readable_message(self: &Arc<Self>, raw: &Value) -> ChatResult<Message> {
        self.readable_in_page(raw, &mut Vec::new()).await
    }

    /// [`Self::readable_message`] for a list: `tried` holds the groups this list has already
    /// tried to catch up, which is done once for each.
    pub(crate) async fn readable_in_page(
        self: &Arc<Self>,
        raw: &Value,
        tried: &mut Vec<B64>,
    ) -> ChatResult<Message> {
        renew_parked(&mut self.parked(), raw);
        let mut message = self.message_from(raw).await?;
        if message.content == MessageContent::Pending(Pending::Epoch) {
            // A failed catch-up must not lose the message or fail a whole page: it stays
            // pending, is tried again later with growing pauses, and then shows up decrypted.
            if tried.contains(&message.envelope.group_id) {
                self.park(raw);
            } else {
                tried.push(message.envelope.group_id.clone());
                match self.catch_up_now(&message.envelope.group_id).await {
                    Ok(()) => message = self.message_from(raw).await?,
                    Err(err) => {
                        tracing::debug!(%err, "catching up failed; the message stays pending");
                        self.park(raw);
                    }
                }
            }
        }
        // The same for its edit: the message shows the old text until then.
        if let Some(edit) = self.late_edit(&message.id)
            && !tried.contains(&edit.group_id)
            && matches!(self.decrypt(&edit).await, Decrypted::PendingEpoch)
        {
            tried.push(edit.group_id.clone());
            match self.catch_up_now(&edit.group_id).await {
                Ok(()) => message = self.message_from(raw).await?,
                Err(err) => tracing::debug!(%err, "catching up failed; the edit stays unread"),
            }
        }
        let mut wants_key = message.content == MessageContent::Pending(Pending::Key);
        if let Some(edit) = self.late_edit(&message.id) {
            match self.decrypt(&edit).await {
                Decrypted::PendingKey => wants_key = true,
                Decrypted::PendingEpoch => self.retry_pending_soon(),
                _ => {}
            }
        }
        if wants_key {
            self.ask_history_soon(message.channel_id.clone());
        }
        self.check_senders_soon();
        Ok(message)
    }

    async fn on_message_create(self: &Arc<Self>, data: &Value) -> ChatResult<()> {
        if !Self::is_message_of(data["channel_id"].as_str().unwrap_or_default(), data) {
            return Ok(());
        }
        let message = self.readable_message(data).await?;
        if matches!(message.content, MessageContent::Pending(_)) {
            self.park(data);
        }
        self.emit_message(message, Event::MessageCreated);
        Ok(())
    }

    /// Keeps a message that cannot be read yet, once, to try again when keys or commits arrive
    /// and, for a missing epoch, on a timer.
    fn park(self: &Arc<Self>, raw: &Value) {
        {
            let mut pending = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !raw["id"].is_string() || !pending.iter().any(|p| p["id"] == raw["id"]) {
                if pending.len() >= 500 {
                    pending.remove(0);
                }
                pending.push(raw.clone());
            }
        }
        self.retry_pending_soon();
    }

    /// Starts the task that tries again, with growing pauses, to catch up on the commits of
    /// pending messages and to fetch the originals of queued edits.
    fn retry_pending_soon(self: &Arc<Self>) {
        if self
            .pending_retry
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            return;
        }
        let this = Arc::clone(self);
        super::life::spawn(&self.life, async move {
            let first = RETRY_PAUSE_MS.load(std::sync::atomic::Ordering::Relaxed);
            let mut delay = Duration::from_millis(first);
            for round in 1.. {
                crate::rt::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_millis(first.saturating_mul(60)));
                let mut raws: Vec<Value> = this.parked().clone();
                raws.extend(this.late().iter().map(|d| d["edit"].clone()));
                raws.extend(this.late_reactions().iter().map(|d| d["envelope"].clone()));
                let mut groups: Vec<B64> = Vec::new();
                for raw in &raws {
                    let (Some(gid), Some(epoch)) =
                        (b64_of(&raw["group_id"]).ok(), raw["epoch"].as_u64())
                    else {
                        continue;
                    };
                    let behind = this
                        .engine
                        .lock()
                        .await
                        .group_epoch(&gid)
                        .is_some_and(|have| have < epoch);
                    if behind && !groups.contains(&gid) {
                        groups.push(gid);
                    }
                }
                for gid in &groups {
                    if let Err(err) = this.catch_up_now(gid).await {
                        tracing::debug!(%err, "catching up again failed");
                    }
                }
                this.retry_groups().await;
                this.flush_edits().await;
                if !groups.is_empty() {
                    this.keys_updated().await;
                }
                // A group that stays behind is left alone after some rounds; every queued edit
                // runs out of attempts.
                if (groups.is_empty() || round >= 8) && this.queued_edits().is_empty() {
                    break;
                }
            }
            this.pending_retry
                .store(false, std::sync::atomic::Ordering::SeqCst);
            // An edit queued after the last look found the task still running.
            if !this.queued_edits().is_empty() {
                this.retry_pending_soon();
            }
        });
    }

    /// Applies the queued edits, those of one message in their order; a message whose edit
    /// cannot be applied yet does not hold up the others. An edit that keeps failing is given
    /// up: the message is then reported as changed, without the edit.
    async fn flush_edits(self: &Arc<Self>) {
        let _one = self.flushing.lock().await;
        let mut waiting: Vec<Value> = Vec::new();
        loop {
            let next = self
                .queued_edits()
                .iter()
                .find(|e| !waiting.contains(&e.data["message_id"]))
                .map(|e| (e.seq, e.data.clone()));
            let Some((seq, data)) = next else {
                return;
            };
            match self.apply_edit(&data).await {
                Err(err) if !matches!(err.code(), Some(ChatErrorCode::NotFound)) => {
                    tracing::debug!(%err, "applying an edit failed again");
                    let mut edits = self.queued_edits();
                    let Some(at) = edits.iter().position(|e| e.seq == seq) else {
                        continue;
                    };
                    edits[at].attempts += 1;
                    if edits[at].attempts >= MAX_EDIT_ATTEMPTS {
                        edits.remove(at);
                        drop(edits);
                        self.give_up_edit(&data);
                    } else {
                        waiting.push(data["message_id"].clone());
                    }
                }
                _ => self.queued_edits().retain(|e| e.seq != seq),
            }
        }
    }

    fn give_up_edit(&self, data: &Value) {
        self.emit(Event::MessageUpdated {
            channel_id: data["channel_id"].as_str().unwrap_or_default().to_owned(),
            message_id: data["message_id"].as_str().unwrap_or_default().to_owned(),
            author: data["edit"]["author"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            edit: None,
        });
    }

    fn queue_edit(self: &Arc<Self>, data: &Value) {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dropped = {
            let mut edits = self.queued_edits();
            edits.push(QueuedEdit {
                data: data.clone(),
                attempts: 0,
                seq: SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            });
            (edits.len() > MAX_QUEUED_EDITS).then(|| edits.remove(0))
        };
        if let Some(edit) = dropped {
            self.give_up_edit(&edit.data);
        }
        self.retry_pending_soon();
    }

    async fn on_message_update(self: &Arc<Self>, data: &Value) -> ChatResult<()> {
        let env: Envelope = parse(&data["edit"], "edit")?;
        let channel_id = data["channel_id"].as_str().unwrap_or_default();
        let message_id = data["message_id"].as_str().unwrap_or_default();
        if !is_for(&env, EnvelopeKind::Edit, channel_id, message_id) {
            tracing::warn!(message_id, "the server presents something else as an edit");
            return Ok(());
        }
        // A message that still waits to be read must come back with the edit, not without it.
        if data["message_id"].is_string() {
            for raw in self
                .parked()
                .iter_mut()
                .filter(|raw| {
                    raw["id"] == data["message_id"] && raw["author"] == env.author.as_str()
                })
                .filter(|raw| {
                    (raw["latest_edit"]["client_ts"].as_u64()).is_none_or(|ts| ts <= env.client_ts)
                })
            {
                raw["latest_edit"] = data["edit"].clone();
            }
        }
        // Edits wait behind earlier ones of the same message, to keep their order.
        let queued = self
            .queued_edits()
            .iter()
            .any(|e| e.data["message_id"] == data["message_id"]);
        if !queued {
            match self.apply_edit(data).await {
                Ok(()) => return Ok(()),
                Err(err) if matches!(err.code(), Some(ChatErrorCode::NotFound)) => return Ok(()),
                Err(err) => tracing::debug!(%err, "applying an edit failed; trying again later"),
            }
        }
        self.queue_edit(data);
        Ok(())
    }

    async fn apply_edit(self: &Arc<Self>, data: &Value) -> ChatResult<()> {
        let channel_id = data["channel_id"].as_str().unwrap_or_default().to_owned();
        let message_id = data["message_id"].as_str().unwrap_or_default().to_owned();
        let env: Envelope = parse(&data["edit"], "edit")?;
        let original = self.original(&channel_id, &message_id).await?;
        let mut decrypted = self.decrypt(&env).await;
        if matches!(decrypted, Decrypted::PendingEpoch) {
            // The edit is from an epoch this device has not reached: catch up first. A failure
            // keeps the edit queued instead of dropping it.
            let caught_up = self.catch_up_now(&env.group_id).await;
            decrypted = self.decrypt(&env).await;
            if let Err(err) = caught_up {
                self.wait_for_edit(&original, &env, &decrypted);
                return Err(err);
            }
        }
        self.show_edit(&original, env, decrypted).await
    }

    /// The message an edit is for, as the host has it.
    async fn original(&self, channel_id: &str, message_id: &str) -> ChatResult<Value> {
        self.api
            .get(&api_path!(
                "/channels/{}/messages/{}",
                channel_id,
                message_id
            ))
            .await
    }

    /// Tells the app the new text of `original`, if `env` could be read.
    async fn show_edit(
        self: &Arc<Self>,
        original: &Value,
        env: Envelope,
        decrypted: Decrypted,
    ) -> ChatResult<()> {
        let channel_id = env.channel_id.clone();
        let message_id = env.target_id.clone().unwrap_or_default();
        // An edit counts only if its author wrote the message (§2.9.3).
        let edit = match decrypted {
            Decrypted::Ready(r) if original["author"] == r.payload.author.as_str() => {
                if self.newer_than(&message_id, Some(&env)).is_some() {
                    return Ok(());
                }
                self.note_edit(&message_id, &env);
                self.arrived.fetch_add(1, Ordering::SeqCst);
                let state = self
                    .note_edit_sender(
                        &channel_id,
                        &message_id,
                        (env.client_ts, r.signer),
                        r.certificate,
                        r.verification,
                    )
                    .await;
                self.check_senders_soon();
                let mut edit = body_from(&r.payload.body, state);
                only_attached(&mut edit, &env);
                edit
            }
            Decrypted::PendingEpoch | Decrypted::PendingKey | Decrypted::PendingVerify => {
                self.wait_for_edit(original, &env, &decrypted);
                return Err(ChatError::Transport("the edit is not readable yet".into()));
            }
            _ => return Ok(()),
        };
        self.emit(Event::MessageUpdated {
            channel_id,
            message_id,
            author: env.author,
            edit: Some(edit),
        });
        Ok(())
    }

    /// A live edit that cannot be read yet: its tries in the queue run out, so it is also kept
    /// until keys or commits arrive.
    fn wait_for_edit(self: &Arc<Self>, original: &Value, env: &Envelope, decrypted: &Decrypted) {
        if original["author"] != env.author.as_str() {
            return;
        }
        let message_id = env.target_id.as_deref().unwrap_or_default();
        self.keep_late(&env.channel_id, message_id, env);
        if matches!(decrypted, Decrypted::PendingKey) {
            self.ask_history_soon(env.channel_id.clone());
        }
    }

    /// Keeps what the tags of a message's reactions are made with (§4.7.4).
    fn note_target(&self, message_id: &str, env: &Envelope) {
        let mut targets = self
            .targets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if targets.contains_key(message_id) {
            return;
        }
        if targets.len() >= MAX_TARGETS
            && let Some(any) = targets.keys().next().cloned()
        {
            targets.remove(&any);
        }
        let head = Envelope {
            ciphertext: B64::default(),
            signature: B64::default(),
            ..env.clone()
        };
        targets.insert(message_id.to_owned(), head);
    }

    /// The emoji of a reaction that was announced, `None` if it is not one. The tag is checked
    /// against the message, which is fetched only for a picture if it is not known here: an app
    /// that does not have the message shows nothing of it, and every client would ask.
    ///
    /// The error says what is missing to read it.
    async fn announced_emoji(
        &self,
        channel_id: &str,
        message_id: &str,
        reaction: &Envelope,
    ) -> Result<Option<Emoji>, Pending> {
        let ready = match self.decrypt(reaction).await {
            Decrypted::Ready(ready) => ready,
            Decrypted::PendingEpoch => return Err(Pending::Epoch),
            Decrypted::PendingKey => return Err(Pending::Key),
            Decrypted::PendingVerify => return Err(Pending::Verify),
            Decrypted::Rejected(_) => return Ok(None),
        };
        let Some(emoji) = Emoji::from_body(&ready.payload.body["emoji"]) else {
            return Ok(None);
        };
        let known = self
            .targets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(message_id)
            .cloned();
        let target = match known.filter(|t| t.channel_id == channel_id) {
            Some(target) => target,
            None if emoji.picture().is_none() => return Ok(Some(emoji)),
            None => {
                let raw = self.original(channel_id, message_id).await;
                let Ok(raw) = raw else {
                    return Err(Pending::Verify);
                };
                let Ok(target) = serde_json::from_value::<Envelope>(raw) else {
                    return Ok(None);
                };
                self.note_target(message_id, &target);
                target
            }
        };
        let engine = self.engine.lock().await;
        // The tag is made with the key of the message, which may be an older one.
        if matches!(
            engine.reaction_tag(&target, &emoji),
            Err(E2eeError::KeyMissing)
        ) {
            return Err(Pending::Key);
        }
        Ok(engine.reaction_emoji(&target, reaction, &ready.payload))
    }

    /// Tells the app of a `reaction.add`, with what could be read of it.
    fn emit_reaction(&self, data: &Value, emoji: Option<&Emoji>) {
        self.emit(Event::ReactionAdded {
            channel_id: data["channel_id"].as_str().unwrap_or_default().to_owned(),
            message_id: data["message_id"].as_str().unwrap_or_default().to_owned(),
            tag: data["tag"].as_str().unwrap_or_default().to_owned(),
            emoji: emoji.map(Emoji::token),
            pictures: (emoji.and_then(Emoji::picture).cloned())
                .into_iter()
                .collect(),
            fid: data["fid"].as_str().unwrap_or_default().to_owned(),
            count: data["count"].as_u64().unwrap_or(0),
        });
    }

    async fn on_reaction_add(self: &Arc<Self>, data: &Value) -> ChatResult<()> {
        let env: Envelope = parse(&data["envelope"], "reaction")?;
        let channel_id = data["channel_id"].as_str().unwrap_or_default();
        let message_id = data["message_id"].as_str().unwrap_or_default();
        if !is_for(&env, EnvelopeKind::Reaction, channel_id, message_id)
            || data["fid"] != env.author.as_str()
            || data["envelope"]["reaction_tag"] != data["tag"]
        {
            tracing::warn!(
                message_id,
                "the server presents something else as a reaction"
            );
            return Ok(());
        }
        recount_reaction(&mut self.late_reactions(), data);
        let arrived = self.arrived();
        match self.announced_emoji(channel_id, message_id, &env).await {
            Ok(emoji) => self.emit_reaction(data, emoji.as_ref()),
            Err(missing) => {
                self.emit_reaction(data, None);
                keep_reaction(&mut self.late_reactions(), data);
                match missing {
                    Pending::Key => self.ask_history_soon(channel_id.to_owned()),
                    Pending::Epoch => self.retry_pending_soon(),
                    Pending::Verify => {}
                }
                // What was missing may have arrived meanwhile.
                if self.arrived() != arrived {
                    self.show_late_reactions(&mut Vec::new()).await;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asks(channel: &str, device: &str, request: &str) -> HistoryRequestEvent {
        serde_json::from_value(serde_json::json!({
            "request_id": request,
            "requester": { "fid": "bob@b.example", "session_id": device },
            "channel_id": channel,
            "group_id": "AAAA",
            "entries": [],
        }))
        .unwrap()
    }

    fn reaction(message: &str, fid: &str, count: u64) -> Value {
        serde_json::json!({
            "channel_id": "c", "message_id": message, "tag": "t", "fid": fid, "count": count,
        })
    }

    /// A server can announce any number of reactions that nobody can read.
    #[test]
    fn waiting_reactions_are_bounded_and_follow_the_counts() {
        let mut waiting = Vec::new();
        for i in 0..MAX_LATE_REACTIONS + 10 {
            keep_reaction(&mut waiting, &reaction(&format!("m{i}"), "a", 1));
        }
        assert_eq!(waiting.len(), MAX_LATE_REACTIONS);
        assert_eq!(waiting[0]["message_id"], "m10", "the newest stay");

        let mut waiting = Vec::new();
        keep_reaction(&mut waiting, &reaction("m", "a", 1));
        keep_reaction(&mut waiting, &reaction("m", "b", 2));
        keep_reaction(&mut waiting, &reaction("m", "b", 2));
        assert_eq!(waiting.len(), 2, "one for each person");
        recount_reaction(&mut waiting, &reaction("m", "c", 3));
        assert!(waiting.iter().all(|r| r["count"] == 3));
        forget_reaction(&mut waiting, &reaction("m", "a", 2));
        recount_reaction(&mut waiting, &reaction("m", "a", 2));
        assert_eq!(waiting, [reaction("m", "b", 2)]);
    }

    /// H10: one task per channel and requester, and only so many of them.
    #[test]
    fn history_requests_cannot_pile_up() {
        let mut waiting = HistoryWaiting::default();
        let first = waiting.add(asks("c", "one", "r0"));
        assert!(first.is_some(), "a task is started");
        for i in 1..20 {
            assert!(waiting.add(asks("c", "one", &format!("r{i}"))).is_none());
        }
        let kept = waiting.pending(&first.unwrap());
        assert_eq!(kept.len(), HISTORY_PER_TASK);
        assert_eq!(kept.last().unwrap().request_id, "r19", "the newest stay");
        for i in 1..HISTORY_WAITING {
            assert!(waiting.add(asks(&format!("c{i}"), "one", "r")).is_some());
        }
        assert!(waiting.add(asks("too", "one", "r")).is_none());
        assert_eq!(waiting.0.len(), HISTORY_WAITING);
    }
}

#[cfg(test)]
mod history_round_tests {
    use super::*;

    /// K15: however many rounds miss the keys of a channel, one request is on its way, and the
    /// next one waits out the pause.
    #[test]
    fn many_rounds_ask_once_for_a_channel() {
        let mut due = HashSet::new();
        let start = Instant::now();
        assert_eq!(plan_ask(&mut due, "c", None, start), Some(Duration::ZERO));
        assert_eq!(plan_ask(&mut due, "c", None, start), None);
        assert_eq!(plan_ask(&mut due, "d", None, start), Some(Duration::ZERO));
        due.remove("c");
        let later = start + Duration::from_secs(1);
        assert_eq!(
            plan_ask(&mut due, "c", Some(start), later),
            HISTORY_PAUSE.checked_sub(Duration::from_secs(1))
        );
    }

    /// A message that waits for its key takes the edit that a list brings, and no older one.
    #[test]
    fn a_waiting_message_follows_the_list() {
        let raw = |channel: &str, edit: Option<u64>| {
            serde_json::json!({
                "id": "m", "channel_id": channel, "author": "a@a.example",
                "latest_edit": edit.map(|ts| serde_json::json!({ "client_ts": ts })),
            })
        };
        let mut parked = vec![raw("c", None)];
        renew_parked(&mut parked, &raw("other", Some(1)));
        assert_eq!(parked, [raw("c", None)]);
        renew_parked(&mut parked, &raw("c", Some(2)));
        assert_eq!(parked, [raw("c", Some(2))]);
        renew_parked(&mut parked, &raw("c", Some(1)));
        renew_parked(&mut parked, &raw("c", None));
        assert_eq!(parked, [raw("c", Some(2))]);
    }

    /// An older edit whose reading ended last does not take the place of a newer one.
    #[test]
    fn the_newest_edit_is_kept_in_whatever_order_edits_are_read() {
        let edit = |client_ts: u64| -> Envelope {
            serde_json::from_value(serde_json::json!({
                "channel_id": "c", "kind": "edit", "target_id": "m", "author": "a@a.example",
                "session_id": "s", "cert_serial": "1", "group_id": "AAAA", "epoch": 1,
                "nonce": "AAAA", "ciphertext": "AAAA", "client_ref": "AAAA",
                "client_ts": client_ts, "signature": "AAAA",
            }))
            .unwrap()
        };
        let mut seen = HashMap::new();
        remember_edit(&mut seen, "m", &edit(2));
        remember_edit(&mut seen, "m", &edit(1));
        assert_eq!(seen["m"].client_ts, 2);
        remember_edit(&mut seen, "m", &edit(3));
        assert_eq!(seen["m"].client_ts, 3);
    }
}
