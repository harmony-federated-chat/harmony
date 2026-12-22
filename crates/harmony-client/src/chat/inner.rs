// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The shared core of a chat client: the engine, the HTTP API, the channel cache and the
//! handling of every gateway event, including all of the MLS housekeeping.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use crate::rt::Instant;

use harmony_core::gateway::{Envelope as GwEnvelope, GatewayNamespace, ServerPayload};
use harmony_core::namespace::Namespace;
use harmony_e2ee::content::{Emoji, Envelope};
use harmony_e2ee::wire::{
    AppMessage, AppMessageRequest, ClaimedKeyPackage, CommitEvent, CommitKind, CommitRequest,
    CreateGroupRequest, DeviceRef, Group, GroupInfoResponse, GroupNeeded, HistoryRequestEvent,
    KeyEpoch, ReconcileLease, RemoveEntry, WelcomeItem,
};
use harmony_e2ee::{
    AppMessageOutcome, B64, CertResolver, CommitOutcome, Decrypted, E2eeEngine, E2eeError,
};
use reqwest::Method;
use serde_json::{Value, json};
use tokio::sync::{Mutex, Notify, mpsc};

use super::error::{ChatError, ChatErrorCode, ChatResult};
use super::events::{Event, translate_plain};
use super::http::Api;
use super::message::{Message, MessageContent, Pending, Reaction, body_from, content_from};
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

/// How many unused key packages a device keeps on the server.
const KEY_PACKAGE_TARGET: usize = 30;
/// Below this the device tops up.
const KEY_PACKAGE_LOW: usize = 20;
/// How long a channel without a group is waited for.
const GROUP_WAIT: Duration = Duration::from_secs(20);

pub(crate) struct Inner<S: ClientStorage> {
    pub(crate) api: Api,
    pub(crate) host: String,
    /// One engine per device, shared by the connections to all hosts.
    pub(crate) engine: Arc<Mutex<E2eeEngine<S>>>,
    /// Whether this is the connection to the actor's home server (the provider, §3.1).
    pub(crate) home: bool,
    pub(crate) registry: std::sync::Weak<super::hosts::Registry<S>>,
    pub(crate) life: Arc<super::life::Life>,
    pub(crate) resolver: Arc<dyn CertResolver + Send + Sync>,
    pub(crate) me: DeviceRef,
    pub(crate) events: mpsc::UnboundedSender<Event>,
    pub(crate) gateway: GatewayClient,
    channels: StdMutex<HashMap<String, Channel>>,
    group_changed: Notify,
    history_asked: StdMutex<HashMap<String, Instant>>,
    /// Raw envelopes of messages announced while unreadable, retried when keys arrive.
    pending: StdMutex<Vec<Value>>,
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
    /// Edits that could not be applied yet, in the order they arrived.
    edits: StdMutex<Vec<QueuedEdit>>,
    /// One pass over the queued edits at a time.
    flushing: Mutex<()>,
    /// A task that retries the catch-up of pending messages and the queued edits.
    pending_retry: std::sync::atomic::AtomicBool,
}

/// The edits kept for later, and the tries each gets.
const MAX_QUEUED_EDITS: usize = 500;
const MAX_EDIT_ATTEMPTS: u32 = 8;

struct QueuedEdit {
    /// The `message.update` event.
    data: Value,
    attempts: u32,
    /// Tells this entry from every other.
    seq: u64,
}

/// The host answered and said no (an error code with a 4xx status). Anything else (the
/// network, a timeout, a 5xx) leaves open whether it took the request.
fn is_refusal(err: &ChatError) -> bool {
    matches!(
        err,
        ChatError::Api { status: 400..=499, code, .. }
            if !matches!(code, ChatErrorCode::Other(c) if c.starts_with("HTTP_"))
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

fn b64_of(value: &Value) -> ChatResult<B64> {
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

/// Uploads key packages when the device has fewer than [`KEY_PACKAGE_LOW`] or no last-resort one.
/// A fresh device does this before it connects the gateway: the host adds a device to groups as
/// soon as it knows it, and a lease that finds no key package is wasted for 30 s.
pub(crate) async fn top_up_key_packages<S: ClientStorage>(
    api: &Api,
    engine: &mut E2eeEngine<S>,
) -> ChatResult<()> {
    let count = api.get("/mls/key-packages/count").await?;
    let have = usize::try_from(count["count"].as_u64().unwrap_or(0)).unwrap_or(0);
    let last_resort = count["last_resort"].as_bool().unwrap_or(false);
    if have >= KEY_PACKAGE_LOW && last_resort {
        return Ok(());
    }
    let upload = engine.key_package_batch(KEY_PACKAGE_TARGET.saturating_sub(have), !last_resort)?;
    Inner::<S>::save(engine);
    api.post(
        "/mls/key-packages",
        &serde_json::to_value(&upload).map_err(ChatError::crypto)?,
    )
    .await?;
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
        events: mpsc::UnboundedSender<Event>,
        gateway: GatewayClient,
        registry: std::sync::Weak<super::hosts::Registry<S>>,
        life: Arc<super::life::Life>,
    ) -> Self {
        Self {
            api,
            host,
            home,
            registry,
            life,
            engine,
            resolver,
            me,
            events,
            gateway,
            channels: StdMutex::default(),
            group_changed: Notify::new(),
            history_asked: StdMutex::default(),
            pending: StdMutex::default(),
            welcomes: StdMutex::default(),
            waiting: std::sync::atomic::AtomicBool::new(false),
            pairing: StdMutex::default(),
            continuity: StdMutex::new(harmony_core::continuity::ContinuityState::Normal),
            voice: super::voice::VoiceHost::default(),
            vault_upload: StdMutex::default(),
            edits: StdMutex::default(),
            flushing: Mutex::new(()),
            pending_retry: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub(crate) fn emit(&self, event: Event) {
        let _ = self.events.send(event);
    }

    /// New keys arrived: tell the application and retry the messages announced as pending.
    pub(crate) async fn keys_updated(&self) {
        self.emit(Event::KeysUpdated);
        self.voice_push_keys().await;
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
                            self.emit(Event::MessageDecrypted(m));
                        }
                    }
                    Err(_) => {
                        pending.remove(at);
                    }
                }
                break;
            }
        }
        // The keys were not there when the request was made, or only some arrived: ask again
        // for what is still missing.
        for channel in without_key {
            if let Err(err) = self.ensure_history(&channel, true).await {
                tracing::debug!(%err, "history request failed");
            }
        }
        // Last, because reading the waiting messages is what proves a shared key. The vault
        // belongs to the home server; the engine and its keys are shared by all hosts.
        if let Some(registry) = self.registry.upgrade()
            && let Some(home) = registry.all().into_iter().find(|h| h.home)
        {
            home.vault_upload_soon().await;
        }
    }

    fn parked(&self) -> std::sync::MutexGuard<'_, Vec<Value>> {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn queued_edits(&self) -> std::sync::MutexGuard<'_, Vec<QueuedEdit>> {
        self.edits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A deleted message is neither shown late nor edited.
    fn drop_waiting(&self, message_id: &str) {
        self.parked().retain(|raw| raw["id"] != message_id);
        self.queued_edits()
            .retain(|e| e.data["message_id"] != message_id);
    }

    pub(crate) fn save(engine: &E2eeEngine<S>) {
        if let Err(err) = engine.storage().persist() {
            tracing::error!(%err, "cannot persist the key storage");
        }
    }

    // ---- channel cache ----------------------------------------------------

    pub(crate) fn remember(&self, channel: &Channel) {
        let mut channels = self
            .channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut channel = channel.clone();
        // An HTTP answer can overtake the `channel.update` that announced the group.
        if channel.group_id.is_none()
            && let Some(known) = channels.get(&channel.id)
        {
            channel.group_id.clone_from(&known.group_id);
        }
        channels.insert(channel.id.clone(), channel.clone());
        drop(channels);
        self.route(&channel.id);
        if let Some(c) = &channel.community_id {
            self.route(c);
        }
        self.group_changed.notify_waiters();
    }

    /// Records that object `id` lives on this host.
    pub(crate) fn route(&self, id: &str) {
        if let Some(registry) = self.registry.upgrade() {
            registry.route(id, &self.host);
        }
    }

    pub(crate) fn remember_view(&self, view: &CommunityView) {
        self.route(&view.community.id);
        for r in &view.roles {
            self.route(&r.id);
        }
        for c in &view.channels {
            self.remember(c);
        }
    }

    fn forget(&self, channel_id: &str) {
        self.channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(channel_id);
    }

    fn cached(&self, channel_id: &str) -> Option<Channel> {
        self.channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(channel_id)
            .cloned()
    }

    pub(crate) async fn refresh_channels(&self) -> ChatResult<()> {
        let list: Paged<super::model::Community> = self
            .api
            .typed(Method::GET, "/communities", &[], None)
            .await?;
        for community in list.items {
            let view: CommunityView = self
                .api
                .typed(
                    Method::GET,
                    &format!("/communities/{}", community.id),
                    &[],
                    None,
                )
                .await?;
            self.remember_view(&view);
        }
        let dms: Paged<Channel> = self.api.typed(Method::GET, "/dms", &[], None).await?;
        for c in dms.items {
            self.remember(&c);
        }
        Ok(())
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
        if let Some(c) = self
            .channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(channel_id)
        {
            c.group_id = Some(group_id.to_owned());
        }
        self.group_changed.notify_waiters();
    }

    // ---- gateway ------------------------------------------------------------

    pub(crate) async fn run(self: Arc<Self>, mut gw: crate::gateway::GatewayEvents) {
        while let Some(event) = gw.next_event().await {
            match event {
                GatewayEvent::Connected { resumed } => {
                    // §11.3: a connection that does not start with a mode change is normal.
                    if !resumed {
                        self.set_continuity(harmony_core::continuity::ContinuityState::Normal);
                    }
                    self.emit(Event::Connected { resumed });
                    self.voice_connected(resumed);
                }
                GatewayEvent::Disconnected { reason, .. } => {
                    self.emit(Event::Disconnected { reason });
                }
                GatewayEvent::Closed { reason, .. } => {
                    self.emit(Event::Closed { reason });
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

    async fn dispatch(self: &Arc<Self>, name: &str, data: &Value) -> ChatResult<()> {
        tracing::debug!(event = %name, fid = %self.me.fid, session = %self.me.session_id, "chat event");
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
            "mls.reconcile" => self.on_reconcile(data).await,
            "mls.commit" => self.on_commit(data).await,
            "mls.welcome" => self.on_welcome(data).await,
            "mls.app_message" => self.on_app_message(data).await,
            "mls.join_needed" => {
                let gid = b64_of(&data["group_id"])?;
                self.external_join(&gid, CommitKind::ExternalJoin).await
            }
            "mls.key_packages_low" if self.home => self.ensure_key_packages().await,
            "history.request" => self.on_history_request(data).await,
            "device.add" if self.home => {
                self.emit(Event::DeviceAdded {
                    session_id: data["session_id"].as_str().unwrap_or_default().to_owned(),
                });
                self.on_device_add(data);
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
            _ => {
                match name {
                    "message.delete" => {
                        self.drop_waiting(data["id"].as_str().unwrap_or_default());
                    }
                    "channel.create" | "channel.update" | "dm.create" | "dm.update" => {
                        if let Ok(c) = serde_json::from_value::<Channel>(data.clone()) {
                            self.remember(&c);
                            // A voice channel's scope may have changed (harmony-voice §6.4).
                            self.voice_push_keys().await;
                        }
                    }
                    "channel.delete" => {
                        if let Some(id) = data["id"].as_str() {
                            self.forget(id);
                        }
                    }
                    "community.create" => {
                        if let Ok(v) = serde_json::from_value::<CommunityView>(data.clone()) {
                            self.remember_view(&v);
                        }
                    }
                    _ => {}
                }
                self.emit(
                    translate_plain(name, data).unwrap_or_else(|| Event::Unknown {
                        name: name.to_owned(),
                        data: data.clone(),
                    }),
                );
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
    pub(crate) async fn upload_vault_records(&self) -> ChatResult<usize> {
        let batch = {
            let engine = self.engine.lock().await;
            if engine
                .vault_id()
                .map_err(|e| ChatError::protocol(e.to_string()))?
                .is_none()
            {
                return Ok(0);
            }
            engine
                .vault_records_to_upload()
                .map_err(|e| ChatError::protocol(e.to_string()))?
        };
        for chunk in batch.records.chunks(50) {
            let body = json!({ "vault_id": batch.vault_id, "records": chunk });
            if let Err(err) = self.api.post("/vault/records", &body).await {
                // The backup was deleted or replaced: this device's key opens nothing.
                if matches!(
                    err.code(),
                    Some(ChatErrorCode::NotFound | ChatErrorCode::VaultReplaced)
                ) {
                    self.forget_vault(Some(&batch.vault_id)).await?;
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

    /// Forgets the key of the vault `id`, unless the device has another one by now.
    pub(crate) async fn forget_vault(&self, id: Option<&str>) -> ChatResult<()> {
        let mut engine = self.engine.lock().await;
        let held = engine
            .vault_id()
            .map_err(|e| ChatError::protocol(e.to_string()))?;
        if held.as_deref() == id {
            engine
                .vault_forget()
                .map_err(|e| ChatError::protocol(e.to_string()))?;
            Self::save(&engine);
        }
        Ok(())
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
        let mut ready: Ready = parse(data, "ready")?;
        ready.is_home = self.home;
        for view in &ready.communities {
            self.remember_view(view);
        }
        for dm in &ready.dms {
            self.remember(dm);
        }
        let groups: Vec<B64> = data["groups"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|g| g["member"].as_bool() == Some(true))
            .filter_map(|g| b64_of(&g["group"]["group_id"]).ok())
            .collect();
        self.vault_upload_soon().await;
        // Edits that waited when the retries ran out are tried again.
        if !self.queued_edits().is_empty() || !self.parked().is_empty() {
            self.retry_pending_soon();
        }
        // A join that was posted but never answered (a crash, a lost answer) has no key: find
        // out whether the host took it, and rejoin if it did not.
        let unanswered = self
            .engine
            .lock()
            .await
            .unconfirmed_external_joins(&self.host)
            .unwrap_or_default();
        for gid in unanswered {
            tracing::warn!(group = %gid, "an external join was never answered; asking the host");
            self.settle_or_retry(&gid).await;
        }
        if let Err(err) = self.sync_mls(&groups).await {
            tracing::warn!(%err, "resynchronising the encryption state failed");
        }
        self.rejoin_lost_groups(&groups).await;
        // Publish the DM request key before saying ready: a request sent right after `Ready`
        // must find a key, or it arrives without its sealed first message (spec §4.3.8).
        if let Err(err) = self.ensure_request_key().await {
            tracing::warn!(%err, "publishing the DM request key failed");
        }
        self.emit(Event::Ready(Box::new(ready)));
        if self.home && self.is_waiting() {
            self.emit(Event::ApprovalNeeded);
            // Offer a commitment, so that an approved device can compare codes with this one.
            if let Err(err) = self.request_approval(None).await {
                tracing::warn!(%err, "offering this device for approval failed");
            }
        }
        Ok(())
    }

    /// Joins again the groups of this host that a join was begun for and never made, and those
    /// the host counts this device in (`members`) while the engine has no state for them. What
    /// fails is tried again at the next `ready`.
    async fn rejoin_lost_groups(self: &Arc<Self>, members: &[B64]) {
        let lost: Vec<B64> = {
            let mut engine = self.engine.lock().await;
            let unanswered = engine
                .unconfirmed_external_joins(&self.host)
                .unwrap_or_default();
            // A Welcome that waits for a certificate brings the group later.
            let welcomed: Vec<Value> = self
                .welcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .map(|w| w["group_id"].clone())
                .collect();
            for gid in members {
                if engine.group_epoch(gid).is_none()
                    && !welcomed.iter().any(|w| w.as_str() == Some(&gid.to_b64u()))
                    && let Err(err) = engine.set_rejoin(&self.host, gid)
                {
                    tracing::warn!(%err, "cannot note that a group has to be joined again");
                }
            }
            Self::save(&engine);
            engine
                .rejoins(&self.host)
                .unwrap_or_default()
                .into_iter()
                .filter(|g| !unanswered.contains(g))
                .collect()
        };
        for gid in lost {
            tracing::warn!(group = %gid, "this device lacks a group it belongs to; joining again");
            if let Err(err) = self.external_join(&gid, CommitKind::Resync).await {
                tracing::warn!(%err, "rejoining failed");
            }
        }
    }

    async fn sync_mls(&self, groups: &[B64]) -> ChatResult<()> {
        if self.home {
            self.ensure_key_packages().await?;
        }
        let welcomes: Value = self.api.get("/mls/welcomes").await?;
        for item in welcomes["items"].as_array().into_iter().flatten() {
            if let Err(err) = self.on_welcome(item).await {
                tracing::warn!(%err, "welcome failed");
            }
        }
        for gid in groups {
            // One group that cannot catch up must not hold up the others.
            if let Err(err) = self.catch_up(gid).await {
                tracing::warn!(%err, group = %gid, "catching up failed");
            }
        }
        let mut after = String::new();
        loop {
            let query = if after.is_empty() {
                String::new()
            } else {
                format!("?after={after}")
            };
            let page = self.api.get(&format!("/mls/messages{query}")).await?;
            for item in page["items"].as_array().into_iter().flatten() {
                if let Err(err) = self.on_app_message(item).await {
                    tracing::warn!(%err, "application message failed");
                }
            }
            match page["next"].as_str() {
                Some(next) => after = next.to_owned(),
                None => break,
            }
        }
        Ok(())
    }

    // ---- key packages (§4.2.5) ----------------------------------------------

    pub(crate) async fn ensure_key_packages(&self) -> ChatResult<()> {
        let mut engine = self.engine.lock().await;
        top_up_key_packages(&self.api, &mut engine).await
    }

    // ---- groups and leases (§4.3, §4.4) ---------------------------------------

    async fn on_group_needed(&self, data: &Value) -> ChatResult<()> {
        let lease: GroupNeeded = parse(data, "mls.group_needed")?;
        let req = {
            let mut engine = self.engine.lock().await;
            let req = engine.create_group(&self.host, &lease)?;
            Self::save(&engine);
            req
        };
        if let Err(err) = self.post_create_group(&req).await {
            let mut engine = self.engine.lock().await;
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

    /// Gives a resolver that fetches over the network a moment to find the certificates and
    /// approvals of a device about to be added: a commit skips devices whose certificates are unknown, and
    /// the host would only offer them again after the lease ran out.
    async fn await_cert(&self, device: &DeviceRef) {
        let (Ok(fid), Ok(session)) = (device.fid.parse(), device.session_id.parse()) else {
            return;
        };
        for _ in 0..40 {
            // Its certificates, and its actor's approval statements (§4.2.7) once they name it
            // (or the actor has none): the host adds approved devices only, and statements
            // fetched a moment before the approval are fetched again shortly.
            if !matches!(
                self.resolver.session_certs(&fid, &session),
                harmony_e2ee::Lookup::Pending
            ) && matches!(
                self.resolver.approvals(&fid, &session),
                harmony_e2ee::Lookup::Found(s)
                    if s.is_empty() || crate::certs::names_session(&s, &device.session_id)
            ) {
                return;
            }
            crate::rt::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Commits what a lease asks for (§4.4.3).
    async fn on_reconcile(&self, data: &Value) -> ChatResult<()> {
        let gid = b64_of(&data["group_id"])?;
        let epoch = data["epoch"]
            .as_u64()
            .ok_or_else(|| ChatError::protocol("lease epoch"))?;
        let lease_id = data["lease_id"].as_str().unwrap_or_default().to_owned();
        let expires_at = data["expires_at"].as_u64().unwrap_or(0);
        if expires_at < super::now_ms() {
            return Ok(());
        }
        let add = Self::devices(&data["add"]);
        let remove = Self::devices(&data["remove"]);
        let rotate = data["rotate"].as_bool().unwrap_or(false);
        for device in &add {
            self.await_cert(device).await;
        }
        let key_packages = self.claim(&add).await?;

        let mut engine = self.engine.lock().await;
        if engine.group_epoch(&gid) != Some(epoch) {
            drop(engine);
            self.catch_up(&gid).await?;
            engine = self.engine.lock().await;
            if engine.group_epoch(&gid) != Some(epoch) {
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
        let added: Vec<&DeviceRef> = add.iter().filter(|d| !out.skipped.contains(d)).collect();
        let posted = self
            .post_commit(&req, &added, &remove.iter().collect::<Vec<_>>())
            .await;
        match posted {
            Ok(()) => {
                let outcome = engine.commit_accepted(&gid)?;
                Self::save(&engine);
                drop(engine);
                self.after_commit(&gid, outcome).await;
                Ok(())
            }
            Err(err) => {
                engine.commit_rejected(&gid)?;
                Self::save(&engine);
                drop(engine);
                if matches!(err.code(), Some(ChatErrorCode::CommitConflict)) {
                    self.catch_up(&gid).await?;
                    Ok(())
                } else {
                    Err(err)
                }
            }
        }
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
        self.api
            .post(&format!("/mls/groups/{}/commits", req.group_id), &body)
            .await?;
        Ok(())
    }

    pub(crate) async fn post_app(&self, m: &AppMessageRequest) -> ChatResult<()> {
        self.api
            .post(
                &format!("/mls/groups/{}/messages", m.group_id),
                &serde_json::to_value(m).map_err(ChatError::crypto)?,
            )
            .await?;
        Ok(())
    }

    /// Sends what a merged commit asks for and tells the application.
    async fn after_commit(&self, gid: &B64, outcome: CommitOutcome) -> bool {
        match outcome {
            CommitOutcome::Applied {
                removed, outgoing, ..
            } => {
                for m in &outgoing {
                    if let Err(err) = self.post_app(m).await {
                        tracing::warn!(%err, "sending a device sync failed");
                    }
                }
                if removed {
                    self.emit(Event::GroupLeft {
                        group_id: gid.to_b64u(),
                    });
                } else {
                    self.keys_updated().await;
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

    async fn apply_commit(self: &Arc<Self>, ev: &CommitEvent) -> ChatResult<()> {
        let mut attempt = 0;
        loop {
            let result = {
                let mut engine = self.engine.lock().await;
                let r = engine.process_commit(ev, &*self.resolver);
                Self::save(&engine);
                r
            };
            match result {
                Ok(outcome) => {
                    if self.after_commit(&ev.group_id, outcome).await {
                        self.catch_up(&ev.group_id).await?;
                    }
                    return Ok(());
                }
                Err(E2eeError::CertPending) if attempt < 10 => {
                    attempt += 1;
                    crate::rt::sleep(Duration::from_millis(200)).await;
                }
                Err(err) => {
                    // Lost or corrupted state: rejoin with a fresh key (§4.4.7).
                    tracing::warn!(%err, "invalid commit; resyncing the group");
                    return self.external_join(&ev.group_id, CommitKind::Resync).await;
                }
            }
        }
    }

    /// Fetches commits the device missed (§4.4.1).
    pub(crate) async fn catch_up(&self, gid: &B64) -> ChatResult<()> {
        loop {
            let Some(have) = self.engine.lock().await.group_epoch(gid) else {
                return Ok(());
            };
            let page = match self
                .api
                .get(&format!(
                    "/mls/groups/{gid}/commits?after_epoch={have}&limit=100"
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
                // A member the commit adds may have certificates still on their way (a
                // resolver that fetches over the network answers "pending" first).
                let mut attempt = 0;
                let outcome = loop {
                    let r = {
                        let mut engine = self.engine.lock().await;
                        let r = engine.process_commit(&ev, &*self.resolver);
                        Self::save(&engine);
                        r
                    };
                    match r {
                        Err(E2eeError::CertPending) if attempt < 40 => {
                            attempt += 1;
                            crate::rt::sleep(Duration::from_millis(200)).await;
                        }
                        Err(err) if !matches!(err, E2eeError::CertPending) => {
                            // Lost or corrupted state (§4.4.7), for example an own commit that
                            // was not saved: `rejoin_lost_groups` joins again.
                            let mut engine = self.engine.lock().await;
                            engine.set_rejoin(&self.host, gid)?;
                            Self::save(&engine);
                            return Err(err.into());
                        }
                        other => break other?,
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

    /// Joins a group by external commit (§4.4.5) or rejoins it after lost state (§4.4.7).
    ///
    /// Only an answer that refuses the commit counts as a rejection. When the answer is lost
    /// (the network, a timeout, a 5xx) the host may have taken the commit: the join stays
    /// unconfirmed until the host's commits tell, so a key is never stored for a join that
    /// failed and never lost for one that worked.
    pub(crate) async fn external_join(
        self: &Arc<Self>,
        gid: &B64,
        kind: CommitKind,
    ) -> ChatResult<()> {
        for _ in 0..3 {
            match self.external_join_once(gid, kind).await {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(err) => {
                    // The host does not want this device in the group (any more); if that
                    // changes, it says so with `mls.join_needed` or `ready`.
                    if is_shut_out(&err) {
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
            .typed(Method::GET, &format!("/mls/groups/{gid}"), &[], None)
            .await?;
        let info: GroupInfoResponse = self
            .api
            .typed(
                Method::GET,
                &format!("/mls/groups/{gid}/group-info"),
                &[],
                None,
            )
            .await?;
        let mut engine = self.engine.lock().await;
        let req = engine.external_join(&self.host, &group, &info, kind, &*self.resolver)?;
        Self::save(&engine);
        match self.post_commit(&req, &[&self.me], &[]).await {
            Ok(()) => {
                // Only now is the epoch secret stored: a rejected join leaves no key behind.
                engine.external_join_accepted(gid)?;
                Self::save(&engine);
                drop(engine);
                self.keys_updated().await;
                Ok(true)
            }
            Err(err) if is_refusal(&err) => {
                engine.external_join_rejected(gid)?;
                Self::save(&engine);
                Err(err)
            }
            Err(err) => {
                drop(engine);
                tracing::warn!(%err, "the answer to an external join is unknown; asking the host");
                match self.settle_unanswered_join(gid).await {
                    Ok(joined) => Ok(joined),
                    Err(again) => {
                        tracing::warn!(%again, "cannot tell yet whether the join worked");
                        self.settle_later(gid.clone());
                        Err(err)
                    }
                }
            }
        }
    }

    /// Asks the host whether it stored the commit of an unconfirmed external join as the next
    /// epoch's. If so the join is confirmed and its key stored (`true`); if not, the join is
    /// dropped (`false`).
    async fn settle_unanswered_join(&self, gid: &B64) -> ChatResult<bool> {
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
            .get(&format!(
                "/mls/groups/{gid}/commits?after_epoch={base}&limit=1"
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
                    && b64_of(&item["commit"]).ok() == Some(commit)
            });
        let mut engine = self.engine.lock().await;
        if won {
            engine.external_join_accepted(gid)?;
        } else {
            engine.external_join_rejected(gid)?;
        }
        Self::save(&engine);
        drop(engine);
        if won {
            self.keys_updated().await;
        }
        Ok(won)
    }

    /// Settles an unconfirmed join now; when that cannot be told yet, again later.
    async fn settle_or_retry(self: &Arc<Self>, gid: &B64) {
        match self.settle_unanswered_join(gid).await {
            Ok(true) => {}
            Ok(false) => {
                if let Err(err) = self.external_join(gid, CommitKind::ExternalJoin).await {
                    tracing::warn!(%err, "rejoining failed");
                }
            }
            Err(err) => {
                tracing::warn!(%err, "cannot tell yet whether the join worked");
                self.settle_later(gid.clone());
            }
        }
    }

    fn settle_later(self: &Arc<Self>, gid: B64) {
        let this = Arc::clone(self);
        super::life::spawn(&self.life, async move {
            let mut delay = Duration::from_secs(1);
            for _ in 0..8 {
                crate::rt::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(60));
                match this.settle_unanswered_join(&gid).await {
                    Ok(true) => return,
                    Ok(false) => {
                        if let Err(err) = this.external_join(&gid, CommitKind::ExternalJoin).await {
                            tracing::warn!(%err, "rejoining failed");
                        }
                        return;
                    }
                    Err(err) => tracing::debug!(%err, "still cannot tell whether the join worked"),
                }
            }
        });
    }

    async fn on_welcome(&self, data: &Value) -> ChatResult<()> {
        let item: WelcomeItem = parse(data, "welcome")?;
        let group: Group = self
            .api
            .typed(
                Method::GET,
                &format!("/mls/groups/{}", item.group_id),
                &[],
                None,
            )
            .await?;
        // The inviter's certificate may still be on its way (a resolver that fetches over the
        // network answers "pending" first): try again for a while before giving up.
        let mut attempt = 0;
        let joined = loop {
            let r = {
                let mut engine = self.engine.lock().await;
                let r = engine.process_welcome(&self.host, &item, &group, &*self.resolver);
                Self::save(&engine);
                r
            };
            match r {
                Err(E2eeError::CertPending) if attempt < 40 => {
                    attempt += 1;
                    crate::rt::sleep(Duration::from_millis(200)).await;
                }
                Err(E2eeError::CertPending) => {
                    // The key package was kept: take the welcome when a certificate arrives.
                    let mut welcomes = self
                        .welcomes
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if !welcomes.iter().any(|w| w["id"] == data["id"]) {
                        welcomes.push(data.clone());
                    }
                    return Err(E2eeError::CertPending.into());
                }
                other => break other?,
            }
        };
        let _ = self
            .api
            .call(
                Method::DELETE,
                &format!("/mls/welcomes/{}", item.id),
                &[],
                None,
            )
            .await;
        if !joined.already_member {
            self.catch_up(&item.group_id).await?;
            self.keys_updated().await;
        }
        Ok(())
    }

    /// Tries again the welcomes that waited in vain for a certificate.
    pub(crate) async fn retry_welcomes(&self) {
        let waiting = std::mem::take(
            &mut *self
                .welcomes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for item in waiting {
            if let Err(err) = self.on_welcome(&item).await {
                tracing::debug!(%err, "welcome failed again");
            }
        }
    }

    async fn on_app_message(&self, data: &Value) -> ChatResult<()> {
        let msg: AppMessage = parse(data, "mls.app_message")?;
        let mut outcome = self.process_app(&msg).await?;
        if outcome == AppMessageOutcome::PendingEpoch {
            self.catch_up(&msg.group_id).await?;
            outcome = self.process_app(&msg).await?;
        }
        match outcome {
            AppMessageOutcome::PendingEpoch => return Ok(()), // stays queued on the host
            AppMessageOutcome::HistoryShare { .. } | AppMessageOutcome::DeviceSync { .. } => {
                self.keys_updated().await;
            }
            AppMessageOutcome::RequestKey { .. } | AppMessageOutcome::Ignored => {}
        }
        let _ = self
            .api
            .call(
                Method::DELETE,
                &format!("/mls/messages/{}", msg.id),
                &[],
                None,
            )
            .await;
        Ok(())
    }

    async fn process_app(&self, msg: &AppMessage) -> ChatResult<AppMessageOutcome> {
        let mut engine = self.engine.lock().await;
        let r = engine.process_app_message(msg, &*self.resolver);
        Self::save(&engine);
        Ok(r?)
    }

    async fn on_history_request(&self, data: &Value) -> ChatResult<()> {
        let ev: HistoryRequestEvent = parse(data, "history.request")?;
        let answers = {
            let mut engine = self.engine.lock().await;
            let r = engine.answer_history_request(&ev);
            Self::save(&engine);
            r
        };
        match answers {
            Ok(messages) => {
                for m in &messages {
                    self.post_app(m).await?;
                }
                Ok(())
            }
            Err(err) => {
                tracing::debug!(%err, "cannot answer the history request");
                Ok(())
            }
        }
    }

    /// Asks other devices for the history keys of a channel this device lacks (§4.6.4).
    pub(crate) async fn ensure_history(&self, channel_id: &str, force: bool) -> ChatResult<()> {
        {
            let mut asked = self
                .history_asked
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !force
                && asked
                    .get(channel_id)
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(3))
            {
                return Ok(());
            }
            asked.insert(channel_id.to_owned(), Instant::now());
        }
        let mut epochs: Vec<KeyEpoch> = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let query: Vec<(&str, String)> = cursor.iter().map(|c| ("after", c.clone())).collect();
            let page = self
                .api
                .call(
                    Method::GET,
                    &format!("/channels/{channel_id}/key-epochs"),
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
        let mut engine = self.engine.lock().await;
        let d = engine.decrypt(env, &*self.resolver);
        Self::save(&engine);
        d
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
        let mut edited = false;
        if let Some(edit_raw) = raw.get("latest_edit").filter(|v| !v.is_null())
            && let Ok(edit_env) = serde_json::from_value::<Envelope>(edit_raw.clone())
            && let MessageContent::Ready(body) = &mut content
            && let Decrypted::Ready(r) = self.decrypt(&edit_env).await
            && r.payload.author == env.author
        {
            let edit = body_from(&r.payload.body, r.verification);
            body.text = edit.text;
            body.mentions = edit.mentions;
            edited = true;
        }
        let mut reactions = Vec::new();
        for r in raw["reactions"].as_array().into_iter().flatten() {
            let mut emoji = None;
            if let Some(sample) = r.get("sample").filter(|v| !v.is_null())
                && let Ok(sample_env) = serde_json::from_value::<Envelope>(sample.clone())
                && let Decrypted::Ready(ready) = self.decrypt(&sample_env).await
            {
                emoji = Emoji::from_body(&ready.payload.body["emoji"]).map(|e| e.token());
            }
            reactions.push(Reaction {
                tag: r["tag"].as_str().unwrap_or_default().to_owned(),
                emoji,
                count: r["count"].as_u64().unwrap_or(0),
                me: r["me"].as_bool().unwrap_or(false),
            });
        }
        Ok(Message {
            id: env.id.clone().unwrap_or_default(),
            channel_id: env.channel_id.clone(),
            author: env.author.clone(),
            session_id: env.session_id.clone(),
            created_at: env.created_at.unwrap_or(0),
            content,
            edited,
            reactions,
            host_verification: super::message::HostVerification::from_wire(
                raw["verification"].as_str(),
            ),
            thread_id: raw["thread_id"].as_str().map(str::to_owned),
            envelope: env,
        })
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
        let mut message = self.message_from(raw).await?;
        if message.content == MessageContent::Pending(Pending::Epoch) {
            // A failed catch-up must not lose the message or fail a whole page: it stays
            // pending, is tried again later with growing pauses, and then shows up decrypted.
            if tried.contains(&message.envelope.group_id) {
                self.park(raw);
            } else {
                tried.push(message.envelope.group_id.clone());
                match self.catch_up(&message.envelope.group_id).await {
                    Ok(()) => message = self.message_from(raw).await?,
                    Err(err) => {
                        tracing::debug!(%err, "catching up failed; the message stays pending");
                        self.park(raw);
                    }
                }
            }
        }
        if message.content == MessageContent::Pending(Pending::Key) {
            let this = Arc::clone(self);
            let channel = message.channel_id.clone();
            crate::rt::spawn(async move {
                if let Err(err) = this.ensure_history(&channel, false).await {
                    tracing::debug!(%err, "history request failed");
                }
            });
        }
        Ok(message)
    }

    async fn on_message_create(self: &Arc<Self>, data: &Value) -> ChatResult<()> {
        let message = self.readable_message(data).await?;
        if matches!(message.content, MessageContent::Pending(_)) {
            self.park(data);
        }
        self.emit(Event::MessageCreated(message));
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
                let raws: Vec<Value> = this
                    .pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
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
                    if let Err(err) = this.catch_up(gid).await {
                        tracing::debug!(%err, "catching up again failed");
                    }
                }
                this.rejoin_lost_groups(&[]).await;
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
    async fn flush_edits(&self) {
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
            edit: None,
        });
    }

    fn queue_edit(self: &Arc<Self>, data: &Value) {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dropped = {
            let mut edits = self.queued_edits();
            // The host may announce an edit more than once.
            if edits.iter().any(|e| e.data == *data) {
                return;
            }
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
        let _: Envelope = parse(&data["edit"], "edit")?;
        // A message that still waits to be read must come back with the edit, not without it.
        if data["message_id"].is_string() {
            for raw in self
                .parked()
                .iter_mut()
                .filter(|raw| raw["id"] == data["message_id"])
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

    async fn apply_edit(&self, data: &Value) -> ChatResult<()> {
        let channel_id = data["channel_id"].as_str().unwrap_or_default().to_owned();
        let message_id = data["message_id"].as_str().unwrap_or_default().to_owned();
        let env: Envelope = parse(&data["edit"], "edit")?;
        // An edit counts only if its author wrote the message (§2.9.3).
        let original = self
            .api
            .get(&format!("/channels/{channel_id}/messages/{message_id}"))
            .await?;
        let mut decrypted = self.decrypt(&env).await;
        if matches!(decrypted, Decrypted::PendingEpoch) {
            // The edit is from an epoch this device has not reached: catch up first. A failure
            // keeps the edit queued instead of dropping it.
            self.catch_up(&env.group_id).await?;
            decrypted = self.decrypt(&env).await;
        }
        let edit = match decrypted {
            Decrypted::Ready(r) if original["author"] == r.payload.author.as_str() => {
                Some(body_from(&r.payload.body, r.verification))
            }
            Decrypted::PendingEpoch | Decrypted::PendingKey | Decrypted::PendingVerify => {
                return Err(ChatError::Transport("the edit is not readable yet".into()));
            }
            _ => None,
        };
        self.emit(Event::MessageUpdated {
            channel_id,
            message_id,
            edit,
        });
        Ok(())
    }

    async fn on_reaction_add(self: &Arc<Self>, data: &Value) -> ChatResult<()> {
        let env: Envelope = parse(&data["envelope"], "reaction")?;
        let emoji = match self.decrypt(&env).await {
            Decrypted::Ready(r) => Emoji::from_body(&r.payload.body["emoji"]).map(|e| e.token()),
            _ => None,
        };
        self.emit(Event::ReactionAdded {
            channel_id: data["channel_id"].as_str().unwrap_or_default().to_owned(),
            message_id: data["message_id"].as_str().unwrap_or_default().to_owned(),
            tag: data["tag"].as_str().unwrap_or_default().to_owned(),
            emoji,
            fid: data["fid"].as_str().unwrap_or_default().to_owned(),
            count: data["count"].as_u64().unwrap_or(0),
        });
        Ok(())
    }
}
