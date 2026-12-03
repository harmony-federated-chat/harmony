// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The gateway hub: all live and resumable sessions, their sequence numbers,
//! subscriptions and replay buffers.
//!
//! Other features use the hub to publish: [`GatewayHub::publish_to_service`]
//! reaches everyone subscribed to a service channel, and
//! [`GatewayHub::publish_to_session`] one session. Each session has its own
//! lock and its own bounded queue to its connection, so publishing to one
//! session never waits for another. The registries are behind read-mostly
//! locks that are only written when a session is created, removed or
//! subscribes.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use harmony_core::fid::Fid;
use harmony_core::gateway::{
    CertPem, CloseCode, Envelope, GatewayNamespace, NewSession, ServerPayload, ServiceChannel,
    ChannelAction,
};
use harmony_core::session_id::SessionId;
use tokio::sync::{Mutex, mpsc};
use tokio::time::Instant;

use super::GatewayConfig;
use super::auth::SessionKey;
use super::store::{InMemoryReplayStore, ReplayStore};

/// What the hub tells a connection to do.
#[derive(Debug)]
pub(crate) enum Command {
    /// Send this envelope.
    Event(Envelope),
    /// Close the connection.
    Close(CloseCode, &'static str),
}

/// Why a heartbeat acknowledgement was refused.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct InvalidSequence;

/// Why a session cannot be resumed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct NotResumable;

struct Attachment {
    id: u64,
    tx: mpsc::Sender<Command>,
}

struct Core {
    /// The sequence number of the next sequenced event.
    next_seq: u64,
    /// Highest sequence number the client acknowledged.
    acked: u64,
    attached: Option<Attachment>,
    detached_since: Option<Instant>,
    subscriptions: HashSet<String>,
    /// The session was removed from the hub.
    dead: bool,
}

struct Entry {
    key: SessionKey,
    core: Mutex<Core>,
}

struct Inner {
    config: GatewayConfig,
    store: Arc<dyn ReplayStore>,
    sessions: RwLock<HashMap<SessionKey, Arc<Entry>>>,
    services: RwLock<HashMap<String, HashSet<SessionKey>>>,
    next_attachment: AtomicU64,
}

/// A live connection of a session, as seen by the connection task.
pub(crate) struct Attached {
    pub(crate) key: SessionKey,
    pub(crate) attachment: u64,
    pub(crate) rx: mpsc::Receiver<Command>,
}

/// The registry of gateway sessions. Cheap to clone.
#[derive(Clone)]
pub struct GatewayHub {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for GatewayHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayHub").finish_non_exhaustive()
    }
}

fn read<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

fn write<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}

impl GatewayHub {
    /// A hub with an in-memory replay store sized by the configuration.
    #[must_use]
    pub fn new(config: GatewayConfig) -> Self {
        let store = Arc::new(InMemoryReplayStore::new(config.replay_buffer_events));
        Self::with_store(config, store)
    }

    /// A hub with a custom replay store.
    #[must_use]
    pub fn with_store(config: GatewayConfig, store: Arc<dyn ReplayStore>) -> Self {
        Self {
            inner: Arc::new(Inner {
                config,
                store,
                sessions: RwLock::default(),
                services: RwLock::default(),
                next_attachment: AtomicU64::new(1),
            }),
        }
    }

    fn entry(&self, key: &SessionKey) -> Option<Arc<Entry>> {
        read(&self.inner.sessions).get(key).cloned()
    }

    /// Whether the session exists, connected or waiting for a resume.
    #[must_use]
    pub fn has_session(&self, key: &SessionKey) -> bool {
        read(&self.inner.sessions).contains_key(key)
    }

    /// Whether a connection is currently attached to the session.
    pub async fn is_connected(&self, key: &SessionKey) -> bool {
        match self.entry(key) {
            Some(entry) => entry.core.lock().await.attached.is_some(),
            None => false,
        }
    }

    /// The number of sessions, connected or waiting for a resume.
    #[must_use]
    pub fn session_count(&self) -> usize {
        read(&self.inner.sessions).len()
    }

    // ---- publishing ----

    /// Sends `event` to one session. The hub assigns the sequence number. The
    /// event is buffered for replay even if no connection is attached.
    /// Returns false if the session does not exist.
    pub async fn publish_to_session(&self, key: &SessionKey, event: Envelope) -> bool {
        match self.entry(key) {
            Some(entry) => {
                self.push(&entry, event).await;
                true
            }
            None => false,
        }
    }

    /// Sends `event` to every session subscribed to `service` (core §10.3).
    /// Returns the number of sessions it was queued for.
    pub async fn publish_to_service(&self, service: &str, event: &Envelope) -> usize {
        let keys: Vec<SessionKey> = read(&self.inner.services)
            .get(service)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default();
        let mut delivered = 0;
        for key in keys {
            if self.publish_to_session(&key, event.clone()).await {
                delivered += 1;
            }
        }
        delivered
    }

    /// Sends `event` to every session of `fid`, except `except`.
    pub async fn publish_to_actor(
        &self,
        fid: &Fid,
        except: Option<&SessionId>,
        event: &Envelope,
    ) -> usize {
        let entries: Vec<Arc<Entry>> = read(&self.inner.sessions)
            .values()
            .filter(|e| &e.key.fid == fid && except != Some(&e.key.session))
            .cloned()
            .collect();
        let count = entries.len();
        for entry in entries {
            self.push(&entry, event.clone()).await;
        }
        count
    }

    /// Dispatches the `NEW_SESSION` event for `new` to all other sessions of
    /// the actor (core §6.11). Returns how many sessions got it.
    pub async fn announce_new_session(&self, new: &SessionKey, cert: CertPem) -> usize {
        let event = ServerPayload::NewSession(NewSession { cert }).to_envelope(None);
        self.publish_to_actor(&new.fid, Some(&new.session), &event).await
    }

    /// Tells the subscribers of `service` that the channel was closed, and
    /// unsubscribes them (core §10.3).
    pub async fn close_service(&self, service: &str) {
        let closed = ServerPayload::ServiceChannel(ServiceChannel {
            action: ChannelAction::Unsubscribe,
            service: service.to_owned(),
        })
        .to_envelope(None);
        let keys = write(&self.inner.services).remove(service).unwrap_or_default();
        for key in keys {
            if let Some(entry) = self.entry(&key) {
                entry.core.lock().await.subscriptions.remove(service);
                self.push(&entry, closed.clone()).await;
            }
        }
    }

    /// Closes the connection of a session with `code` and removes the session,
    /// so it cannot be resumed (for example after its certificate was revoked).
    pub async fn terminate_session(&self, key: &SessionKey, code: CloseCode, reason: &'static str) {
        if let Some(entry) = self.entry(key) {
            if let Some(attachment) = &entry.core.lock().await.attached {
                let _ = attachment.tx.try_send(Command::Close(code, reason));
            }
            self.remove_entry(&entry).await;
        }
    }

    /// Queues one sequenced event. Assigning the number, buffering and queueing
    /// happen under the session lock, so events reach the client in order.
    async fn push(&self, entry: &Arc<Entry>, mut event: Envelope) {
        let mut core = entry.core.lock().await;
        if core.dead {
            return;
        }
        let seq = core.next_seq;
        let Some(next) = seq.checked_add(1) else {
            // The counter overflowed: the client must start a new session
            // (core §10.7.1.3).
            if let Some(attachment) = core.attached.take() {
                let _ = attachment.tx.try_send(Command::Close(CloseCode::Unresumeable, "sequence overflow"));
            }
            drop(core);
            self.remove_entry(entry).await;
            return;
        };
        core.next_seq = next;
        event.s = Some(seq);
        self.inner.store.append(&entry.key, event.clone()).await;
        if let Some(attachment) = &core.attached
            && attachment.tx.try_send(Command::Event(event)).is_err()
        {
            // Slow or gone: drop the connection, the client resumes from the buffer.
            core.attached = None;
            core.detached_since = Some(Instant::now());
        }
    }

    // ---- connection lifecycle (used by the connection task) ----

    /// Starts a fresh session for `key`, replacing any earlier one.
    pub(crate) async fn attach_fresh(&self, key: &SessionKey) -> Attached {
        self.inner.store.remove(key).await;
        let (tx, rx) = mpsc::channel(self.inner.config.replay_buffer_events.max(16));
        let attachment = self.inner.next_attachment.fetch_add(1, Ordering::Relaxed);
        let entry = Arc::new(Entry {
            key: key.clone(),
            core: Mutex::new(Core {
                next_seq: 1,
                acked: 0,
                attached: Some(Attachment { id: attachment, tx }),
                detached_since: None,
                subscriptions: HashSet::new(),
                dead: false,
            }),
        });
        let old = write(&self.inner.sessions).insert(key.clone(), Arc::clone(&entry));
        if let Some(old) = old {
            if let Some(attachment) = &old.core.lock().await.attached {
                let _ = attachment.tx.try_send(Command::Close(CloseCode::UnknownError, "superseded"));
            }
            self.retire(&old).await;
        }
        Attached { key: key.clone(), attachment, rx }
    }

    /// Re-attaches to a session after `after`, the last sequence number the
    /// client received. The first queued command is the `Resumed` event.
    pub(crate) async fn attach_resume(
        &self,
        key: &SessionKey,
        after: u64,
    ) -> Result<Attached, NotResumable> {
        let entry = self.entry(key).ok_or(NotResumable)?;
        let mut core = entry.core.lock().await;
        let expired = core
            .detached_since
            .is_some_and(|since| since.elapsed() > self.inner.config.resume_window);
        if core.dead || expired || after >= core.next_seq {
            drop(core);
            if expired {
                self.remove_entry(&entry).await;
            }
            return Err(NotResumable);
        }
        let events = self
            .inner
            .store
            .events_after(key, after)
            .await
            .map_err(|_| NotResumable)?;
        self.inner.store.acknowledge(key, after).await;
        core.acked = core.acked.max(after);
        if let Some(old) = core.attached.take() {
            let _ = old.tx.try_send(Command::Close(CloseCode::UnknownError, "superseded"));
        }
        let (tx, rx) = mpsc::channel(self.inner.config.replay_buffer_events.max(16));
        let resumed = ServerPayload::Resumed(events).to_envelope(None);
        tx.try_send(Command::Event(resumed)).map_err(|_| NotResumable)?;
        let attachment = self.inner.next_attachment.fetch_add(1, Ordering::Relaxed);
        core.attached = Some(Attachment { id: attachment, tx });
        core.detached_since = None;
        Ok(Attached { key: key.clone(), attachment, rx })
    }

    /// The connection ended. The session stays resumable for the resume window.
    pub(crate) async fn detach(&self, key: &SessionKey, attachment: u64) {
        if let Some(entry) = self.entry(key) {
            let mut core = entry.core.lock().await;
            if core.attached.as_ref().is_some_and(|a| a.id == attachment) {
                core.attached = None;
                core.detached_since = Some(Instant::now());
            }
        }
    }

    /// Records that the client received everything up to `seq` (heartbeat).
    pub(crate) async fn acknowledge(&self, key: &SessionKey, seq: u64) -> Result<(), InvalidSequence> {
        let entry = self.entry(key).ok_or(InvalidSequence)?;
        let mut core = entry.core.lock().await;
        if seq >= core.next_seq || seq < core.acked {
            return Err(InvalidSequence);
        }
        if seq > core.acked {
            core.acked = seq;
            self.inner.store.acknowledge(key, seq).await;
        }
        Ok(())
    }

    pub(crate) async fn subscribe(&self, key: &SessionKey, service: &str) {
        if let Some(entry) = self.entry(key) {
            let mut core = entry.core.lock().await;
            if !core.dead && core.subscriptions.insert(service.to_owned()) {
                write(&self.inner.services)
                    .entry(service.to_owned())
                    .or_default()
                    .insert(key.clone());
            }
        }
    }

    pub(crate) async fn unsubscribe(&self, key: &SessionKey, service: &str) {
        if let Some(entry) = self.entry(key) {
            let mut core = entry.core.lock().await;
            if core.subscriptions.remove(service) {
                self.drop_subscription(key, service);
            }
        }
    }

    fn drop_subscription(&self, key: &SessionKey, service: &str) {
        let mut services = write(&self.inner.services);
        if let Some(set) = services.get_mut(service) {
            set.remove(key);
            if set.is_empty() {
                services.remove(service);
            }
        }
    }

    /// Removes sessions that were disconnected for longer than the resume
    /// window (core §10.4). Returns how many were removed.
    pub async fn sweep(&self) -> usize {
        let candidates: Vec<Arc<Entry>> = read(&self.inner.sessions).values().cloned().collect();
        let mut removed = 0;
        for entry in candidates {
            let expired = entry.core.try_lock().is_ok_and(|core| {
                core.detached_since
                    .is_some_and(|since| since.elapsed() > self.inner.config.resume_window)
            });
            if expired {
                self.remove_entry(&entry).await;
                removed += 1;
            }
        }
        removed
    }

    /// Removes the session from the registry (if it is still the registered
    /// one) and retires it.
    async fn remove_entry(&self, entry: &Arc<Entry>) {
        {
            let mut sessions = write(&self.inner.sessions);
            if sessions.get(&entry.key).is_some_and(|e| Arc::ptr_eq(e, entry)) {
                sessions.remove(&entry.key);
            }
        }
        self.retire(entry).await;
    }

    /// Marks the entry dead and drops its subscriptions and replay buffer.
    async fn retire(&self, entry: &Arc<Entry>) {
        let subscriptions = {
            let mut core = entry.core.lock().await;
            core.dead = true;
            core.attached = None;
            std::mem::take(&mut core.subscriptions)
        };
        for service in subscriptions {
            self.drop_subscription(&entry.key, &service);
        }
        // A replacement session of the same key has its own buffer, which
        // `remove` would also clear, so only clear when nobody replaced it.
        if !self.has_session(&entry.key) {
            self.inner.store.remove(&entry.key).await;
        }
    }
}

/// An event for service channel subscribers: an envelope of `namespace`.
#[must_use]
pub fn service_event(namespace: GatewayNamespace, op: u16, d: serde_json::Value) -> Envelope {
    Envelope::new(namespace, op, Some(d))
}
