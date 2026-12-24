// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The replay buffer of a gateway session (core §10.4, §10.5).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use harmony_core::gateway::{Envelope, GatewayNamespace};
use serde::{Serialize, Serializer, ser::SerializeStruct};
use serde_json::Value;

use super::auth::{BoxFuture, SessionKey};

/// An event without its sequence number, shared by all sessions it goes to.
#[derive(Debug)]
struct Body {
    n: GatewayNamespace,
    op: u16,
    d: Option<Value>,
    /// The length of `d` as JSON.
    size: usize,
}

/// Counts what is written to it.
struct Length(usize);

impl std::io::Write for Length {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// One event of one session: the shared body and the session's sequence number. Serializes as
/// the [`Envelope`] it stands for. Cloning is cheap.
#[derive(Debug, Clone)]
pub struct Sequenced {
    body: Arc<Body>,
    /// The sequence number, if the event has one.
    pub s: Option<u64>,
}

impl Sequenced {
    /// Takes over `envelope`, its sequence number too.
    #[must_use]
    pub fn new(envelope: Envelope) -> Self {
        let mut length = Length(0);
        // A `Value` always serializes, and `Length` takes everything.
        let _ = envelope
            .d
            .as_ref()
            .map(|d| serde_json::to_writer(&mut length, d));
        Self {
            s: envelope.s,
            body: Arc::new(Body {
                n: envelope.n,
                op: envelope.op,
                d: envelope.d,
                size: length.0,
            }),
        }
    }

    /// Roughly the bytes of the event as JSON.
    #[must_use]
    pub fn size(&self) -> usize {
        // Namespace, opcode, sequence number and punctuation.
        self.body.size + 64
    }

    #[cfg(test)]
    pub(super) fn shares_body_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.body, &other.body)
    }

    /// A copy of the event as an envelope.
    #[must_use]
    pub fn to_envelope(&self) -> Envelope {
        Envelope {
            n: self.body.n.clone(),
            op: self.body.op,
            d: self.body.d.clone(),
            s: self.s,
        }
    }
}

impl PartialEq for Sequenced {
    fn eq(&self, other: &Self) -> bool {
        (self.s, &self.body.n, self.body.op, &self.body.d)
            == (other.s, &other.body.n, other.body.op, &other.body.d)
    }
}

/// The same fields as [`Envelope`], without copying the data.
impl Serialize for Sequenced {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let fields = 2 + usize::from(self.body.d.is_some()) + usize::from(self.s.is_some());
        let mut out = serializer.serialize_struct("Envelope", fields)?;
        out.serialize_field("n", &self.body.n)?;
        out.serialize_field("op", &self.body.op)?;
        if let Some(d) = &self.body.d {
            out.serialize_field("d", d)?;
        }
        if let Some(s) = self.s {
            out.serialize_field("s", &s)?;
        }
        out.end()
    }
}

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
    fn append<'a>(&'a self, key: &'a SessionKey, event: Sequenced) -> BoxFuture<'a, ()>;

    /// Drops the events up to and including `through`, which the client has
    /// received.
    fn acknowledge<'a>(&'a self, key: &'a SessionKey, through: u64) -> BoxFuture<'a, ()>;

    /// The events with a sequence number greater than `after`, oldest first.
    /// Fails if any of them is gone.
    fn events_after<'a>(
        &'a self,
        key: &'a SessionKey,
        after: u64,
    ) -> BoxFuture<'a, Result<Vec<Sequenced>, ReplayGap>>;

    /// Forgets the session.
    fn remove<'a>(&'a self, key: &'a SessionKey) -> BoxFuture<'a, ()>;
}

#[derive(Debug, Default)]
struct Buffer {
    events: VecDeque<Sequenced>,
    /// The sum of their sizes.
    bytes: usize,
    /// Highest sequence number that was dropped (acknowledged or evicted).
    dropped_through: u64,
}

/// A [`ReplayStore`] in process memory. Each session has its own buffer, so
/// appends of different sessions do not contend.
#[derive(Debug)]
pub struct InMemoryReplayStore {
    limit: usize,
    byte_limit: usize,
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
            byte_limit: usize::MAX,
            buffers: RwLock::default(),
        }
    }

    /// Also evicts the oldest events while a session's take more than `bytes` as JSON.
    #[must_use]
    pub fn with_byte_limit(mut self, bytes: usize) -> Self {
        self.byte_limit = bytes;
        self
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

impl Buffer {
    fn pop_front(&mut self) -> Option<Sequenced> {
        let event = self.events.pop_front()?;
        self.bytes -= event.size();
        Some(event)
    }
}

impl ReplayStore for InMemoryReplayStore {
    fn append<'a>(&'a self, key: &'a SessionKey, event: Sequenced) -> BoxFuture<'a, ()> {
        let buffer = self.buffer_or_create(key);
        let mut buffer = buffer.lock().unwrap_or_else(PoisonError::into_inner);
        buffer.bytes += event.size();
        buffer.events.push_back(event);
        while (buffer.events.len() > self.limit || buffer.bytes > self.byte_limit)
            && let Some(evicted) = buffer.pop_front()
        {
            buffer.dropped_through = buffer.dropped_through.max(evicted.s.unwrap_or(0));
        }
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
                buffer.pop_front();
            }
            buffer.dropped_through = buffer.dropped_through.max(through);
        }
        Box::pin(async {})
    }

    fn events_after<'a>(
        &'a self,
        key: &'a SessionKey,
        after: u64,
    ) -> BoxFuture<'a, Result<Vec<Sequenced>, ReplayGap>> {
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
    use super::*;

    fn key() -> SessionKey {
        SessionKey::new("a@example.org".parse().unwrap(), "s1".parse().unwrap())
    }

    fn event(seq: u64) -> Sequenced {
        Sequenced::new(Envelope {
            n: GatewayNamespace::Core,
            op: 3,
            d: None,
            s: Some(seq),
        })
    }

    async fn fill(store: &InMemoryReplayStore, upto: u64) {
        for seq in 1..=upto {
            store.append(&key(), event(seq)).await;
        }
    }

    #[test]
    fn serializes_like_the_envelope_it_stands_for() {
        let mut envelope = Envelope::new(
            GatewayNamespace::Core,
            3,
            Some(serde_json::json!({ "a": null })),
        );
        for s in [None, Some(7)] {
            envelope.s = s;
            let shared = Sequenced::new(envelope.clone());
            assert_eq!(
                serde_json::to_string(&shared).unwrap(),
                serde_json::to_string(&envelope).unwrap()
            );
        }
    }

    fn seqs(events: &[Sequenced]) -> Vec<u64> {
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
