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
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use harmony_core::fid::Fid;
use harmony_core::gateway::{
    CertPem, ChannelAction, CloseCode, Envelope, GatewayNamespace, NewSession,
    ServerCertificateChange, ServerPayload, ServiceChannel,
};
use harmony_core::session_id::SessionId;
use tokio::sync::{Mutex, mpsc};
use tokio::time::Instant;

use super::GatewayConfig;
use super::auth::SessionKey;
use super::store::{InMemoryReplayStore, ReplayStore, Sequenced};

/// What the hub tells a connection to do.
#[derive(Debug)]
pub(crate) enum Command {
    /// Send this event. The charge is given back when the command is taken or thrown away.
    Event(Sequenced, Option<Charge>),
    /// Close the connection.
    Close(CloseCode, &'static str),
}

/// The bytes a queued event takes of its connection's allowance.
#[derive(Debug)]
pub(crate) struct Charge(Arc<AtomicUsize>, usize);

impl Drop for Charge {
    fn drop(&mut self) {
        self.0.fetch_sub(self.1, Ordering::Relaxed);
    }
}

/// Why a heartbeat acknowledgement was refused.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct InvalidSequence;

/// Why a session cannot be resumed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct NotResumable {
    /// The resume window had passed, and this call removed the session.
    pub expired: bool,
}

struct Attachment {
    id: u64,
    tx: mpsc::Sender<Command>,
    /// The bytes of the events in the queue.
    queued: Arc<AtomicUsize>,
}

impl Attachment {
    fn new(id: u64, tx: mpsc::Sender<Command>) -> Self {
        Self {
            id,
            tx,
            queued: Arc::default(),
        }
    }

    /// Queues `event`, unless the connection is gone or reads too slowly: the queue is full,
    /// or what waits in it would take more than `limit` bytes. An event counts for half the
    /// limit at most, so that one of any size arrives with what is sent around it.
    fn queue(&self, event: Sequenced, limit: usize) -> bool {
        let size = event.size().min(limit / 2);
        let before = self.queued.fetch_add(size, Ordering::Relaxed);
        let charge = Charge(Arc::clone(&self.queued), size);
        before.saturating_add(size) <= limit
            && self
                .tx
                .try_send(Command::Event(event, Some(charge)))
                .is_ok()
    }
}

struct Core {
    /// The sequence number of the next sequenced event.
    next_seq: u64,
    /// Highest sequence number the client acknowledged.
    acked: u64,
    attached: Option<Attachment>,
    /// The id of the latest attachment, also after the connection was dropped (a slow client).
    last_attachment: u64,
    /// The extensions have not yet been told `disconnected` about the latest attachment.
    hooks_pending: bool,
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
    /// By actor and then session, so that an actor's sessions are found without looking at
    /// the others.
    sessions: RwLock<Sessions>,
    services: RwLock<HashMap<String, HashSet<SessionKey>>>,
    next_attachment: AtomicU64,
    /// The per-session locks of [`GatewayHub::session_lock`]; an entry exists only while
    /// somebody holds or waits for the lock.
    session_locks: std::sync::Mutex<HashMap<SessionKey, Arc<Mutex<()>>>>,
}

type Sessions = HashMap<Fid, HashMap<SessionId, Arc<Entry>>>;

fn lookup<'a>(sessions: &'a Sessions, key: &SessionKey) -> Option<&'a Arc<Entry>> {
    sessions.get(&key.fid)?.get(&key.session)
}

fn all(sessions: &Sessions) -> Vec<Arc<Entry>> {
    sessions
        .values()
        .flat_map(HashMap::values)
        .cloned()
        .collect()
}

/// The ordering lock of one session's lifecycle hooks (see [`GatewayHub::session_lock`]).
pub(crate) struct SessionGuard {
    inner: Arc<Inner>,
    key: SessionKey,
    lock: Arc<Mutex<()>>,
    guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        drop(self.guard.take());
        let mut locks = self
            .inner
            .session_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Ours and the map's: nobody else waits (waiters clone under the map's lock).
        if Arc::strong_count(&self.lock) == 2 {
            locks.remove(&self.key);
        }
    }
}

/// A live connection of a session, as seen by the connection task.
pub(crate) struct Attached {
    pub(crate) key: SessionKey,
    pub(crate) attachment: u64,
    pub(crate) rx: mpsc::Receiver<Command>,
    /// A fresh session replaced one whose extensions were never told it disconnected: the
    /// caller owes them `disconnected` for it.
    pub(crate) replaced_live: bool,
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
        let store = Arc::new(
            InMemoryReplayStore::new(config.replay_buffer_events)
                .with_byte_limit(config.replay_buffer_bytes),
        );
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
                session_locks: std::sync::Mutex::default(),
            }),
        }
    }

    /// The lock under which the connection tasks of one session run their lifecycle hooks:
    /// attach with `resumed` or the replaced session's `disconnected`, and detach with
    /// `disconnected`. It is a separate lock from the entries' `core`, which hooks take when
    /// they publish through the hub, and no hook takes this one, so holding it across a hook
    /// cannot deadlock. It is never held across a socket operation.
    pub(crate) async fn session_lock(&self, key: &SessionKey) -> SessionGuard {
        let lock = Arc::clone(
            self.inner
                .session_locks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(key.clone())
                .or_default(),
        );
        let guard = Arc::clone(&lock).lock_owned().await;
        SessionGuard {
            inner: Arc::clone(&self.inner),
            key: key.clone(),
            lock,
            guard: Some(guard),
        }
    }

    fn entry(&self, key: &SessionKey) -> Option<Arc<Entry>> {
        lookup(&read(&self.inner.sessions), key).cloned()
    }

    /// The sessions that are connected or waiting for a resume.
    pub(crate) fn session_keys(&self) -> Vec<SessionKey> {
        let sessions = read(&self.inner.sessions);
        all(&sessions).iter().map(|e| e.key.clone()).collect()
    }

    /// Whether the session exists, connected or waiting for a resume.
    #[must_use]
    pub fn has_session(&self, key: &SessionKey) -> bool {
        lookup(&read(&self.inner.sessions), key).is_some()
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
        read(&self.inner.sessions).values().map(HashMap::len).sum()
    }

    // ---- publishing ----

    /// Sends `event` to one session. The hub assigns the sequence number. The
    /// event is buffered for replay even if no connection is attached.
    /// Returns false if the session does not exist.
    pub async fn publish_to_session(&self, key: &SessionKey, event: Envelope) -> bool {
        match self.entry(key) {
            Some(entry) => {
                self.push(&entry, Sequenced::new(event)).await;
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
            .map_or_else(Vec::new, |set| set.iter().cloned().collect());
        let entries: Vec<Arc<Entry>> = {
            let sessions = read(&self.inner.sessions);
            keys.iter()
                .filter_map(|key| lookup(&sessions, key).cloned())
                .collect()
        };
        self.push_all(entries, event).await
    }

    /// Sends `event` to every session of `fid`, except `except`.
    pub async fn publish_to_actor(
        &self,
        fid: &Fid,
        except: Option<&SessionId>,
        event: &Envelope,
    ) -> usize {
        self.publish_to_actors(std::slice::from_ref(fid), except, event)
            .await
    }

    /// Sends `event` to every session of each of `fids`, except `except`. The sessions share
    /// one copy of the event.
    pub async fn publish_to_actors(
        &self,
        fids: &[Fid],
        except: Option<&SessionId>,
        event: &Envelope,
    ) -> usize {
        let entries: Vec<Arc<Entry>> = {
            let sessions = read(&self.inner.sessions);
            fids.iter()
                .filter_map(|fid| sessions.get(fid))
                .flat_map(HashMap::values)
                .filter(|e| except != Some(&e.key.session))
                .cloned()
                .collect()
        };
        self.push_all(entries, event).await
    }

    async fn push_all(&self, entries: Vec<Arc<Entry>>, event: &Envelope) -> usize {
        let count = entries.len();
        if count > 0 {
            let event = Sequenced::new(event.clone());
            for entry in entries {
                self.push(&entry, event.clone()).await;
            }
        }
        count
    }

    /// Dispatches the `NEW_SESSION` event for `new` to all other sessions of
    /// the actor (core §6.11). Returns how many sessions got it.
    pub async fn announce_new_session(&self, new: &SessionKey, cert: CertPem) -> usize {
        let event = ServerPayload::NewSession(NewSession { cert }).to_envelope(None);
        self.publish_to_actor(&new.fid, Some(&new.session), &event)
            .await
    }

    /// Sends `event` to every session. Returns how many it was queued for.
    pub async fn broadcast(&self, event: &Envelope) -> usize {
        let entries = all(&read(&self.inner.sessions));
        self.push_all(entries, event).await
    }

    /// Dispatches the `SERVER_KEY_CHANGE` event (core §9.3, §10.7.8) to every
    /// session: `cert` is the new server ID-Cert, `old_invalid_since` the time
    /// the old one stopped being valid.
    pub async fn announce_server_cert_change(
        &self,
        cert: CertPem,
        old_invalid_since: u64,
    ) -> usize {
        let event = ServerPayload::ServerCertificateChange(ServerCertificateChange {
            cert,
            old_invalid_since,
        })
        .to_envelope(None);
        self.broadcast(&event).await
    }

    /// Tells the subscribers of `service` that the channel was closed, and
    /// unsubscribes them (core §10.3).
    pub async fn close_service(&self, service: &str) {
        let closed = ServerPayload::ServiceChannel(ServiceChannel {
            action: ChannelAction::Unsubscribe,
            service: service.to_owned(),
        })
        .to_envelope(None);
        let keys = write(&self.inner.services)
            .remove(service)
            .unwrap_or_default();
        let closed = Sequenced::new(closed);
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
    async fn push(&self, entry: &Arc<Entry>, mut event: Sequenced) {
        let mut core = entry.core.lock().await;
        if core.dead {
            return;
        }
        let seq = core.next_seq;
        let Some(next) = seq.checked_add(1) else {
            // The counter overflowed: the client must start a new session
            // (core §10.7.1.3).
            if let Some(attachment) = core.attached.take() {
                let _ = attachment
                    .tx
                    .try_send(Command::Close(CloseCode::Unresumeable, "sequence overflow"));
            }
            drop(core);
            self.remove_entry(entry).await;
            return;
        };
        core.next_seq = next;
        event.s = Some(seq);
        self.inner.store.append(&entry.key, event.clone()).await;
        // Half of what the buffer holds, so that it still has all of a queue that ran over.
        if let Some(attachment) = &core.attached
            && !attachment.queue(event, self.inner.config.replay_buffer_bytes / 2)
        {
            // Slow or gone: drop the connection, the client resumes from the buffer.
            core.attached = None;
            core.detached_since = Some(Instant::now());
        }
    }

    // ---- connection lifecycle (used by the connection task) ----

    /// Starts a fresh session for `key`, replacing any earlier one.
    pub(crate) async fn attach_fresh(&self, key: &SessionKey) -> Attached {
        // The old session goes first: once it is dead, nothing more lands in the buffer that
        // is then cleared for the new one.
        let old = self.entry(key);
        let mut replaced_live = false;
        if let Some(old) = old {
            {
                let mut core = old.core.lock().await;
                if let Some(attachment) = &core.attached {
                    let _ = attachment
                        .tx
                        .try_send(Command::Close(CloseCode::UnknownError, "superseded"));
                }
                replaced_live = std::mem::take(&mut core.hooks_pending);
            }
            self.remove_entry(&old).await;
        }
        self.inner.store.remove(key).await;
        let (tx, rx) = mpsc::channel(self.inner.config.replay_buffer_events.max(16));
        let attachment = self.inner.next_attachment.fetch_add(1, Ordering::Relaxed);
        let entry = Arc::new(Entry {
            key: key.clone(),
            core: Mutex::new(Core {
                next_seq: 1,
                acked: 0,
                attached: Some(Attachment::new(attachment, tx)),
                last_attachment: attachment,
                hooks_pending: true,
                detached_since: None,
                subscriptions: HashSet::new(),
                dead: false,
            }),
        });
        write(&self.inner.sessions)
            .entry(key.fid.clone())
            .or_default()
            .insert(key.session.clone(), entry);
        Attached {
            key: key.clone(),
            attachment,
            rx,
            replaced_live,
        }
    }

    /// Re-attaches to a session after `after`, the last sequence number the
    /// client received. The first queued command is the `Resumed` event.
    pub(crate) async fn attach_resume(
        &self,
        key: &SessionKey,
        after: u64,
    ) -> Result<Attached, NotResumable> {
        const REFUSED: NotResumable = NotResumable { expired: false };
        let entry = self.entry(key).ok_or(REFUSED)?;
        let mut core = entry.core.lock().await;
        let expired = core
            .detached_since
            .is_some_and(|since| since.elapsed() > self.inner.config.resume_window);
        if core.dead || expired || after >= core.next_seq {
            drop(core);
            if expired {
                self.remove_entry(&entry).await;
            }
            return Err(NotResumable { expired });
        }
        let events = self
            .inner
            .store
            .events_after(key, after)
            .await
            .map_err(|_| REFUSED)?;
        self.inner.store.acknowledge(key, after).await;
        core.acked = core.acked.max(after);
        if let Some(old) = core.attached.take() {
            let _ = old
                .tx
                .try_send(Command::Close(CloseCode::UnknownError, "superseded"));
        }
        let (tx, rx) = mpsc::channel(self.inner.config.replay_buffer_events.max(16));
        let events = events.iter().map(Sequenced::to_envelope).collect();
        let resumed = ServerPayload::Resumed(events).to_envelope(None);
        // Not charged: it is what the buffer held, within its limit.
        tx.try_send(Command::Event(Sequenced::new(resumed), None))
            .map_err(|_| REFUSED)?;
        let attachment = self.inner.next_attachment.fetch_add(1, Ordering::Relaxed);
        core.attached = Some(Attachment::new(attachment, tx));
        core.last_attachment = attachment;
        // The new connection's end is a disconnect again.
        core.hooks_pending = true;
        core.detached_since = None;
        Ok(Attached {
            key: key.clone(),
            attachment,
            rx,
            replaced_live: false,
        })
    }

    /// The connection ended. The session stays resumable for the resume window. Returns
    /// whether the connection was still the session's latest one, so the extensions are owed
    /// `disconnected` (once); a connection that a resume or a fresh identify superseded is no
    /// disconnect.
    pub(crate) async fn detach(&self, key: &SessionKey, attachment: u64) -> bool {
        let Some(entry) = self.entry(key) else {
            return true;
        };
        let mut core = entry.core.lock().await;
        if core.attached.as_ref().is_some_and(|a| a.id == attachment) {
            core.attached = None;
            core.detached_since = Some(Instant::now());
        }
        core.last_attachment == attachment && std::mem::take(&mut core.hooks_pending)
    }

    /// Records that the client received everything up to `seq` (heartbeat).
    pub(crate) async fn acknowledge(
        &self,
        key: &SessionKey,
        seq: u64,
    ) -> Result<(), InvalidSequence> {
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

    /// The service channels `key` is subscribed to.
    pub async fn subscriptions_of(&self, key: &SessionKey) -> Vec<String> {
        match self.entry(key) {
            Some(entry) => entry
                .core
                .lock()
                .await
                .subscriptions
                .iter()
                .cloned()
                .collect(),
            None => Vec::new(),
        }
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
        self.sweep_expired().await.len()
    }

    /// Like [`Self::sweep`], returning which sessions were removed.
    pub(crate) async fn sweep_expired(&self) -> Vec<SessionKey> {
        let candidates = all(&read(&self.inner.sessions));
        let mut removed = Vec::new();
        for entry in candidates {
            let expired = entry.core.try_lock().is_ok_and(|core| {
                core.detached_since
                    .is_some_and(|since| since.elapsed() > self.inner.config.resume_window)
            });
            if expired {
                self.remove_entry(&entry).await;
                removed.push(entry.key.clone());
            }
        }
        removed
    }

    /// Removes the session from the registry (if it is still the registered
    /// one) and retires it.
    async fn remove_entry(&self, entry: &Arc<Entry>) {
        {
            let mut sessions = write(&self.inner.sessions);
            if lookup(&sessions, &entry.key).is_some_and(|e| Arc::ptr_eq(e, entry))
                && let Some(of_actor) = sessions.get_mut(&entry.key.fid)
            {
                of_actor.remove(&entry.key.session);
                if of_actor.is_empty() {
                    sessions.remove(&entry.key.fid);
                }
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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::json;

    use super::*;

    fn key(session: &str) -> SessionKey {
        SessionKey::new("a@example.org".parse().unwrap(), session.parse().unwrap())
    }

    fn event(n: u64) -> Envelope {
        Envelope::extension(
            "https://example.org/test".parse().unwrap(),
            1,
            &json!({ "n": n }),
        )
    }

    async fn next_event(attached: &mut Attached) -> Envelope {
        match attached.rx.recv().await {
            Some(Command::Event(event, _)) => event.to_envelope(),
            other => panic!("expected an event, got {other:?}"),
        }
    }

    fn hub() -> GatewayHub {
        GatewayHub::new(GatewayConfig::default())
    }

    #[tokio::test]
    async fn events_get_consecutive_sequence_numbers_from_one() {
        let hub = hub();
        let mut a = hub.attach_fresh(&key("s1")).await;
        for n in 0..3 {
            assert!(hub.publish_to_session(&key("s1"), event(n)).await);
        }
        let seqs = [
            next_event(&mut a).await.s,
            next_event(&mut a).await.s,
            next_event(&mut a).await.s,
        ];
        assert_eq!(seqs, [Some(1), Some(2), Some(3)]);
    }

    #[tokio::test]
    async fn publishing_to_an_unknown_session_does_nothing() {
        assert!(!hub().publish_to_session(&key("nope"), event(0)).await);
    }

    #[tokio::test]
    async fn resume_replays_missed_events_first() {
        let hub = hub();
        let mut a = hub.attach_fresh(&key("s1")).await;
        for n in 0..4 {
            hub.publish_to_session(&key("s1"), event(n)).await;
        }
        let _ = next_event(&mut a).await; // seq 1 received
        hub.detach(&a.key, a.attachment).await;
        hub.publish_to_session(&key("s1"), event(4)).await; // seq 5, while detached

        let mut b = hub.attach_resume(&key("s1"), 1).await.unwrap();
        let resumed = next_event(&mut b).await;
        let Ok(ServerPayload::Resumed(replayed)) = ServerPayload::from_envelope(resumed) else {
            panic!("first command must be Resumed");
        };
        let seqs: Vec<_> = replayed.iter().map(|e| e.s.unwrap()).collect();
        assert_eq!(seqs, [2, 3, 4, 5]);
        hub.publish_to_session(&key("s1"), event(5)).await;
        assert_eq!(next_event(&mut b).await.s, Some(6));
    }

    #[tokio::test]
    async fn resume_is_refused_for_unknown_future_or_acknowledged_sequences() {
        let hub = hub();
        let a = hub.attach_fresh(&key("s1")).await;
        for n in 0..3 {
            hub.publish_to_session(&key("s1"), event(n)).await;
        }
        hub.detach(&a.key, a.attachment).await;
        assert!(hub.attach_resume(&key("unknown"), 0).await.is_err());
        assert!(
            hub.attach_resume(&key("s1"), 4).await.is_err(),
            "ahead of the server"
        );
        hub.acknowledge(&key("s1"), 2).await.unwrap();
        assert!(
            hub.attach_resume(&key("s1"), 1).await.is_err(),
            "below the acknowledged"
        );
        assert!(hub.attach_resume(&key("s1"), 2).await.is_ok());
    }

    #[tokio::test]
    async fn resume_fails_after_the_window() {
        let config = GatewayConfig {
            resume_window: Duration::from_millis(30),
            ..GatewayConfig::default()
        };
        let hub = GatewayHub::new(config);
        let a = hub.attach_fresh(&key("s1")).await;
        hub.detach(&a.key, a.attachment).await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(hub.attach_resume(&key("s1"), 0).await.is_err());
        assert!(!hub.has_session(&key("s1")), "expired sessions are removed");
    }

    #[tokio::test]
    async fn sweep_removes_only_expired_detached_sessions() {
        let config = GatewayConfig {
            resume_window: Duration::from_millis(30),
            ..GatewayConfig::default()
        };
        let hub = GatewayHub::new(config);
        let a = hub.attach_fresh(&key("gone")).await;
        let _b = hub.attach_fresh(&key("live")).await;
        hub.detach(&a.key, a.attachment).await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(hub.sweep().await, 1);
        assert!(hub.has_session(&key("live")));
        assert!(!hub.has_session(&key("gone")));
    }

    #[tokio::test]
    async fn heartbeat_acknowledgements_must_be_plausible() {
        let hub = hub();
        let _a = hub.attach_fresh(&key("s1")).await;
        for n in 0..3 {
            hub.publish_to_session(&key("s1"), event(n)).await;
        }
        assert!(hub.acknowledge(&key("s1"), 2).await.is_ok());
        assert!(
            hub.acknowledge(&key("s1"), 2).await.is_ok(),
            "repeating is fine"
        );
        assert_eq!(
            hub.acknowledge(&key("s1"), 1).await,
            Err(InvalidSequence),
            "going back"
        );
        assert_eq!(
            hub.acknowledge(&key("s1"), 9).await,
            Err(InvalidSequence),
            "from the future"
        );
    }

    #[tokio::test]
    async fn service_events_reach_only_subscribers() {
        let hub = hub();
        let mut a = hub.attach_fresh(&key("s1")).await;
        let mut b = hub.attach_fresh(&key("s2")).await;
        hub.subscribe(&key("s1"), "chat").await;
        assert_eq!(hub.publish_to_service("chat", &event(1)).await, 1);
        assert_eq!(next_event(&mut a).await.s, Some(1));
        hub.unsubscribe(&key("s1"), "chat").await;
        assert_eq!(hub.publish_to_service("chat", &event(2)).await, 0);
        assert!(b.rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_fresh_attach_replaces_the_old_session() {
        let hub = hub();
        let mut old = hub.attach_fresh(&key("s1")).await;
        hub.subscribe(&key("s1"), "chat").await;
        hub.publish_to_session(&key("s1"), event(0)).await;
        let mut new = hub.attach_fresh(&key("s1")).await;
        assert!(
            matches!(old.rx.recv().await, Some(Command::Event(..))),
            "queued before the replacement"
        );
        assert!(matches!(
            old.rx.recv().await,
            Some(Command::Close(CloseCode::UnknownError, _))
        ));
        assert_eq!(
            hub.publish_to_service("chat", &event(1)).await,
            0,
            "subscriptions are reset"
        );
        hub.publish_to_session(&key("s1"), event(2)).await;
        assert_eq!(next_event(&mut new).await.s, Some(1), "sequence restarts");
        assert_eq!(hub.session_count(), 1);
    }

    #[tokio::test]
    async fn new_session_goes_to_the_other_sessions_of_the_actor() {
        let hub = hub();
        let mut s1 = hub.attach_fresh(&key("s1")).await;
        let mut s2 = hub.attach_fresh(&key("s2")).await;
        let other = SessionKey::new("b@example.org".parse().unwrap(), "s1".parse().unwrap());
        let mut stranger = hub.attach_fresh(&other).await;
        let delivered = hub
            .announce_new_session(&key("s2"), CertPem("pem".into()))
            .await;
        assert_eq!(delivered, 1);
        let got = next_event(&mut s1).await;
        assert_eq!(got.op, 3);
        assert!(s2.rx.try_recv().is_err());
        assert!(stranger.rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_full_queue_detaches_the_connection_but_keeps_the_events() {
        let config = GatewayConfig {
            replay_buffer_events: 16,
            ..GatewayConfig::default()
        };
        let hub = GatewayHub::new(config);
        let mut a = hub.attach_fresh(&key("s1")).await;
        for n in 0..40 {
            hub.publish_to_session(&key("s1"), event(n)).await;
        }
        assert!(
            !hub.is_connected(&key("s1")).await,
            "slow consumer was detached"
        );
        drop(a.rx.try_recv());
        // The buffer holds the last 16; the client had seen none.
        assert!(hub.attach_resume(&key("s1"), 0).await.is_err());
        assert!(hub.attach_resume(&key("s1"), 24).await.is_ok());
    }

    /// An event whose data is about `bytes` long.
    fn large(bytes: usize) -> Envelope {
        Envelope::extension(
            "https://example.org/test".parse().unwrap(),
            1,
            &json!({ "text": "a".repeat(bytes) }),
        )
    }

    fn small_buffer() -> GatewayHub {
        GatewayHub::new(GatewayConfig {
            replay_buffer_bytes: 10_000,
            ..GatewayConfig::default()
        })
    }

    #[tokio::test]
    async fn the_replay_buffer_is_limited_in_bytes() {
        let hub = small_buffer();
        let a = hub.attach_fresh(&key("s1")).await;
        hub.detach(&a.key, a.attachment).await;
        for _ in 0..5 {
            hub.publish_to_session(&key("s1"), large(3000)).await;
        }
        // Three fit: 1 and 2 are gone.
        assert!(hub.attach_resume(&key("s1"), 1).await.is_err());
        assert!(hub.attach_resume(&key("s1"), 2).await.is_ok());
    }

    #[tokio::test]
    async fn a_queue_over_the_byte_limit_detaches_the_connection() {
        let hub = small_buffer();
        let _a = hub.attach_fresh(&key("s1")).await;
        for _ in 0..2 {
            hub.publish_to_session(&key("s1"), large(3000)).await;
        }
        assert!(hub.is_connected(&key("s1")).await);
        hub.publish_to_session(&key("s1"), large(3000)).await;
        assert!(!hub.is_connected(&key("s1")).await);
    }

    #[tokio::test]
    async fn an_event_over_the_byte_limit_arrives_with_what_is_queued_around_it() {
        let hub = small_buffer();
        let mut a = hub.attach_fresh(&key("s1")).await;
        // As when a device subscribes: the acknowledgement, `ready`, then more.
        for bytes in [10, 30_000, 100] {
            hub.publish_to_session(&key("s1"), large(bytes)).await;
        }
        assert!(hub.is_connected(&key("s1")).await);
        for _ in 0..3 {
            next_event(&mut a).await;
        }
    }

    #[tokio::test]
    async fn a_queue_that_ran_over_is_resumed_from_the_buffer() {
        let hub = small_buffer();
        let _a = hub.attach_fresh(&key("s1")).await;
        let mut sent = 0;
        while hub.is_connected(&key("s1")).await {
            hub.publish_to_session(&key("s1"), large(1500)).await;
            sent += 1;
            assert!(sent < 100);
        }
        // The client had received none of them.
        assert!(hub.attach_resume(&key("s1"), 0).await.is_ok());
    }

    #[tokio::test]
    async fn a_reading_connection_is_not_detached_by_bytes() {
        let hub = small_buffer();
        let mut a = hub.attach_fresh(&key("s1")).await;
        for _ in 0..20 {
            hub.publish_to_session(&key("s1"), large(3000)).await;
            next_event(&mut a).await;
        }
        assert!(hub.is_connected(&key("s1")).await);
    }

    #[tokio::test]
    async fn the_actor_index_follows_every_change_of_the_sessions() {
        let config = GatewayConfig {
            resume_window: Duration::from_millis(30),
            ..GatewayConfig::default()
        };
        let hub = GatewayHub::new(config);
        let fid: Fid = "a@example.org".parse().unwrap();
        let reached = async || hub.publish_to_actor(&fid, None, &event(0)).await;
        let a = hub.attach_fresh(&key("s1")).await;
        let _b = hub.attach_fresh(&key("s2")).await;
        let _c = hub.attach_fresh(&key("s3")).await;
        assert_eq!(reached().await, 3);
        let _replaced = hub.attach_fresh(&key("s2")).await;
        assert_eq!(reached().await, 3);
        hub.terminate_session(&key("s3"), CloseCode::UnknownError, "test")
            .await;
        assert_eq!(reached().await, 2);
        hub.detach(&a.key, a.attachment).await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        hub.sweep().await;
        assert_eq!(reached().await, 1);
        hub.terminate_session(&key("s2"), CloseCode::UnknownError, "test")
            .await;
        assert_eq!(reached().await, 0);
        assert_eq!(hub.session_count(), 0);
    }

    #[tokio::test]
    async fn sessions_share_the_body_of_an_event() {
        let hub = hub();
        let mut a = hub.attach_fresh(&key("s1")).await;
        let other = SessionKey::new("b@example.org".parse().unwrap(), "s1".parse().unwrap());
        let mut b = hub.attach_fresh(&other).await;
        let fids = [key("s1").fid, other.fid];
        assert_eq!(hub.publish_to_actors(&fids, None, &event(1)).await, 2);
        let (Some(Command::Event(x, _)), Some(Command::Event(y, _))) =
            (a.rx.recv().await, b.rx.recv().await)
        else {
            panic!("two events");
        };
        assert!(x.shares_body_with(&y));
    }

    #[tokio::test]
    async fn session_locks_do_not_pile_up_and_detach_says_if_current() {
        let hub = GatewayHub::new(GatewayConfig::default());
        for n in 0..20 {
            let _g = hub.session_lock(&key(&format!("s{n}"))).await;
        }
        assert!(hub.inner.session_locks.lock().unwrap().is_empty());
        let a = hub.attach_fresh(&key("s1")).await;
        let b = hub.attach_resume(&key("s1"), 0).await.unwrap();
        assert!(!hub.detach(&a.key, a.attachment).await, "superseded");
        assert!(hub.detach(&b.key, b.attachment).await, "the current one");
        assert!(!hub.detach(&b.key, b.attachment).await, "only once");
    }

    use crate::gateway::auth::BoxFuture;

    /// Sends the session one more event right after its buffer is cleared.
    struct PushOnRemove {
        inner: crate::gateway::store::InMemoryReplayStore,
        hub: std::sync::OnceLock<GatewayHub>,
        armed: std::sync::atomic::AtomicBool,
    }

    impl ReplayStore for PushOnRemove {
        fn append<'a>(&'a self, key: &'a SessionKey, event: Sequenced) -> BoxFuture<'a, ()> {
            self.inner.append(key, event)
        }
        fn acknowledge<'a>(&'a self, key: &'a SessionKey, through: u64) -> BoxFuture<'a, ()> {
            self.inner.acknowledge(key, through)
        }
        fn events_after<'a>(
            &'a self,
            key: &'a SessionKey,
            after: u64,
        ) -> BoxFuture<'a, Result<Vec<Sequenced>, crate::gateway::store::ReplayGap>> {
            self.inner.events_after(key, after)
        }
        fn remove<'a>(&'a self, key: &'a SessionKey) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                self.inner.remove(key).await;
                if self.armed.swap(false, Ordering::SeqCst) {
                    let hub = self.hub.get().unwrap();
                    hub.publish_to_session(key, event(99)).await;
                }
            })
        }
    }

    #[tokio::test]
    async fn a_new_session_inherits_no_event_of_the_one_it_replaces() {
        let store = Arc::new(PushOnRemove {
            inner: crate::gateway::store::InMemoryReplayStore::new(100),
            hub: std::sync::OnceLock::new(),
            armed: false.into(),
        });
        let hub = GatewayHub::with_store(GatewayConfig::default(), store.clone());
        assert!(store.hub.set(hub.clone()).is_ok());
        let _old = hub.attach_fresh(&key("s1")).await;
        for n in 0..3 {
            hub.publish_to_session(&key("s1"), event(n)).await;
        }
        store.armed.store(true, Ordering::SeqCst);
        let _new = hub.attach_fresh(&key("s1")).await;
        let left = store.inner.events_after(&key("s1"), 0).await.unwrap();
        assert!(left.is_empty(), "{} events of the old session", left.len());
    }
}
