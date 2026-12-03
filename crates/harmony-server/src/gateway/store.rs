// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The replay buffer of a gateway session (core §10.4, §10.5).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use harmony_core::gateway::Envelope;

use super::auth::{BoxFuture, SessionKey};

/// Events the buffer no longer holds were requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayGap;

/// Keeps the sequenced events sent to a session until the client has
/// acknowledged them, so a reconnecting client can resume. Every event is
/// stored with its sequence number in `s`.
///
/// The in-memory implementation is [`InMemoryReplayStore`]; a database-backed
/// store can implement this trait later.
pub trait ReplayStore: Send + Sync + 'static {
    /// Appends an event. Sequence numbers of one session only increase.
    fn append<'a>(&'a self, key: &'a SessionKey, event: Envelope) -> BoxFuture<'a, ()>;

    /// Drops the events up to and including `through`, which the client has
    /// received.
    fn acknowledge<'a>(&'a self, key: &'a SessionKey, through: u64) -> BoxFuture<'a, ()>;

    /// The events with a sequence number greater than `after`, oldest first.
    /// Fails if any of them is gone.
    fn events_after<'a>(
        &'a self,
        key: &'a SessionKey,
        after: u64,
    ) -> BoxFuture<'a, Result<Vec<Envelope>, ReplayGap>>;

    /// Forgets the session.
    fn remove<'a>(&'a self, key: &'a SessionKey) -> BoxFuture<'a, ()>;
}

#[derive(Debug, Default)]
struct Buffer {
    events: VecDeque<Envelope>,
    /// Highest sequence number that was dropped (acknowledged or evicted).
    dropped_through: u64,
}

/// A [`ReplayStore`] in process memory. Each session has its own buffer, so
/// appends of different sessions do not contend.
#[derive(Debug)]
pub struct InMemoryReplayStore {
    limit: usize,
    buffers: RwLock<HashMap<SessionKey, Arc<Mutex<Buffer>>>>,
}

impl InMemoryReplayStore {
    /// A store that keeps at most `limit` unacknowledged events per session.
    /// Beyond that the oldest event is evicted, and a client that missed it
    /// can no longer resume.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            limit: limit.max(1),
            buffers: RwLock::default(),
        }
    }

    fn buffer(&self, key: &SessionKey) -> Option<Arc<Mutex<Buffer>>> {
        self.buffers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .cloned()
    }

    fn buffer_or_create(&self, key: &SessionKey) -> Arc<Mutex<Buffer>> {
        if let Some(buffer) = self.buffer(key) {
            return buffer;
        }
        let mut map = self.buffers.write().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(map.entry(key.clone()).or_default())
    }
}

impl ReplayStore for InMemoryReplayStore {
    fn append<'a>(&'a self, key: &'a SessionKey, event: Envelope) -> BoxFuture<'a, ()> {
        let buffer = self.buffer_or_create(key);
        let mut buffer = buffer.lock().unwrap_or_else(PoisonError::into_inner);
        if buffer.events.len() >= self.limit
            && let Some(evicted) = buffer.events.pop_front()
        {
            buffer.dropped_through = buffer.dropped_through.max(evicted.s.unwrap_or(0));
        }
        buffer.events.push_back(event);
        Box::pin(async {})
    }

    fn acknowledge<'a>(&'a self, key: &'a SessionKey, through: u64) -> BoxFuture<'a, ()> {
        if let Some(buffer) = self.buffer(key) {
            let mut buffer = buffer.lock().unwrap_or_else(PoisonError::into_inner);
            while buffer
                .events
                .front()
                .is_some_and(|e| e.s.unwrap_or(0) <= through)
            {
                buffer.events.pop_front();
            }
            buffer.dropped_through = buffer.dropped_through.max(through);
        }
        Box::pin(async {})
    }

    fn events_after<'a>(
        &'a self,
        key: &'a SessionKey,
        after: u64,
    ) -> BoxFuture<'a, Result<Vec<Envelope>, ReplayGap>> {
        let result = match self.buffer(key) {
            None if after == 0 => Ok(Vec::new()),
            None => Err(ReplayGap),
            Some(buffer) => {
                let buffer = buffer.lock().unwrap_or_else(PoisonError::into_inner);
                if after < buffer.dropped_through {
                    Err(ReplayGap)
                } else {
                    Ok(buffer
                        .events
                        .iter()
                        .filter(|e| e.s.unwrap_or(0) > after)
                        .cloned()
                        .collect())
                }
            }
        };
        Box::pin(async move { result })
    }

    fn remove<'a>(&'a self, key: &'a SessionKey) -> BoxFuture<'a, ()> {
        self.buffers
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key);
        Box::pin(async {})
    }
}

#[cfg(test)]
mod tests {
    use harmony_core::gateway::GatewayNamespace;

    use super::*;

    fn key() -> SessionKey {
        SessionKey::new("a@example.org".parse().unwrap(), "s1".parse().unwrap())
    }

    fn event(seq: u64) -> Envelope {
        Envelope {
            n: GatewayNamespace::Core,
            op: 3,
            d: None,
            s: Some(seq),
        }
    }

    async fn fill(store: &InMemoryReplayStore, upto: u64) {
        for seq in 1..=upto {
            store.append(&key(), event(seq)).await;
        }
    }

    fn seqs(events: &[Envelope]) -> Vec<u64> {
        events.iter().map(|e| e.s.unwrap()).collect()
    }

    #[tokio::test]
    async fn replays_events_after_the_given_sequence() {
        let store = InMemoryReplayStore::new(10);
        fill(&store, 5).await;
        let events = store.events_after(&key(), 2).await.unwrap();
        assert_eq!(seqs(&events), [3, 4, 5]);
        assert_eq!(store.events_after(&key(), 5).await, Ok(Vec::new()));
    }

    #[tokio::test]
    async fn an_unknown_session_replays_nothing_from_zero() {
        let store = InMemoryReplayStore::new(10);
        assert_eq!(store.events_after(&key(), 0).await, Ok(Vec::new()));
        assert_eq!(store.events_after(&key(), 3).await, Err(ReplayGap));
    }

    #[tokio::test]
    async fn acknowledged_events_are_dropped() {
        let store = InMemoryReplayStore::new(10);
        fill(&store, 5).await;
        store.acknowledge(&key(), 3).await;
        assert_eq!(seqs(&store.events_after(&key(), 3).await.unwrap()), [4, 5]);
        // The client claims to have less than it acknowledged: not replayable.
        assert_eq!(store.events_after(&key(), 1).await, Err(ReplayGap));
    }

    #[tokio::test]
    async fn eviction_makes_older_resumes_impossible() {
        let store = InMemoryReplayStore::new(3);
        fill(&store, 5).await; // keeps 3, 4, 5; evicted 1 and 2
        assert_eq!(
            seqs(&store.events_after(&key(), 2).await.unwrap()),
            [3, 4, 5]
        );
        assert_eq!(store.events_after(&key(), 1).await, Err(ReplayGap));
    }

    #[tokio::test]
    async fn removed_sessions_are_forgotten() {
        let store = InMemoryReplayStore::new(10);
        fill(&store, 2).await;
        store.remove(&key()).await;
        assert_eq!(store.events_after(&key(), 1).await, Err(ReplayGap));
    }
}
