// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The device's encrypted local store (harmony-chat §4.6.2): every secret the browser keeps is
//! encrypted at rest with the local storage key.
//!
//! [`EncryptedStore`] puts records into a [`Backend`] (`IndexedDB` in the browser) sealed by a
//! [`Cipher`] (AES-GCM under a non-extractable `WebCrypto` key in the browser). A record is the
//! JSON text `{"v":1,"data":"<base64url>"}`, where `data` is the ciphertext; the record's name is
//! the associated data, so a record moved to another name does not open. On top of it:
//! the [`KeyStore`] of signed-in sessions, and [`EngineStore`], the storage of the encryption
//! engine.

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use harmony_client::chat::{Persist, Saved};
use harmony_e2ee::{MemoryStore, Storage, StorageError};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, watch};

use crate::keystore::{KeyStore, KeyStoreError, LocalBoxFuture, StoredSession};

/// The version of the record format.
const FORMAT: u32 = 1;

/// Encrypts and decrypts records with the local storage key. `aad` is authenticated, not
/// encrypted.
pub trait Cipher {
    /// The ciphertext of `plain`, with whatever the cipher needs to open it (the IV).
    fn seal<'a>(
        &'a self,
        aad: &'a str,
        plain: &'a [u8],
    ) -> LocalBoxFuture<'a, Result<Vec<u8>, KeyStoreError>>;
    /// The plaintext of `sealed`; an error if it was sealed with another key or `aad`, or
    /// changed.
    fn open<'a>(
        &'a self,
        aad: &'a str,
        sealed: &'a [u8],
    ) -> LocalBoxFuture<'a, Result<Vec<u8>, KeyStoreError>>;
}

/// Where the records are: text values by key.
pub trait Backend {
    /// The pause of the writer of an [`EngineStore`] between two writes nobody waits for.
    fn rest(&self) -> LocalBoxFuture<'_, ()> {
        Box::pin(std::future::ready(()))
    }
    /// The value under `key`, if any.
    fn get<'a>(&'a self, key: &'a str)
    -> LocalBoxFuture<'a, Result<Option<String>, KeyStoreError>>;
    /// Stores `value` under `key`.
    fn put<'a>(
        &'a self,
        key: &'a str,
        value: &'a str,
    ) -> LocalBoxFuture<'a, Result<(), KeyStoreError>>;
    /// Removes `key`.
    fn delete<'a>(&'a self, key: &'a str) -> LocalBoxFuture<'a, Result<(), KeyStoreError>>;
    /// Stores `value` under `key` unless there is something under `guard`, in one step also
    /// against other tabs. Returns whether it stored.
    fn put_unless<'a>(
        &'a self,
        guard: &'a str,
        key: &'a str,
        value: &'a str,
    ) -> LocalBoxFuture<'a, Result<bool, KeyStoreError>>;
    /// Stores `value`, a record with a counter, under `key`: only if there is nothing under
    /// `guard` and the record stored under `key` has the counter `last` (none counts as 0).
    /// Compared and written in one step, also against other tabs.
    fn put_if<'a>(
        &'a self,
        guard: &'a str,
        key: &'a str,
        value: &'a str,
        last: u64,
    ) -> LocalBoxFuture<'a, Result<Put, KeyStoreError>>;
    /// The keys that start with `prefix`.
    fn keys<'a>(
        &'a self,
        prefix: &'a str,
    ) -> LocalBoxFuture<'a, Result<Vec<String>, KeyStoreError>>;
    /// Deletes the local storage key if no key of a record starts with `prefix`, in one step.
    fn drop_key_unless<'a>(
        &'a self,
        prefix: &'a str,
    ) -> LocalBoxFuture<'a, Result<(), KeyStoreError>>;
}

/// What became of a [`Backend::put_if`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Put {
    Stored,
    /// There is something under the guard.
    Guarded,
    /// Another store wrote the record since.
    Newer,
}

#[derive(Serialize, Deserialize)]
struct Record {
    v: u32,
    /// How often the record was written, for the engine records; bound into the ciphertext.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    n: Option<u64>,
    data: String,
}

/// The associated data of the record `name`.
fn aad(name: &str, counter: Option<u64>) -> String {
    match counter {
        Some(n) => format!("harmony-local-store/{FORMAT}/{n}/{name}"),
        None => format!("harmony-local-store/{FORMAT}/{name}"),
    }
}

/// Records encrypted with the local storage key.
pub struct EncryptedStore<C, B> {
    cipher: C,
    backend: B,
}

impl<C: Cipher, B: Backend> EncryptedStore<C, B> {
    /// A store of `backend`'s records, sealed with `cipher`.
    pub const fn new(cipher: C, backend: B) -> Self {
        Self { cipher, backend }
    }

    /// The decrypted record `name`, if there is one.
    ///
    /// # Errors
    ///
    /// If the backend fails, or the record is malformed, of an unknown format, or does not open
    /// (another key, another name, or changed).
    pub async fn get(&self, name: &str) -> Result<Option<Vec<u8>>, KeyStoreError> {
        Ok(self.counted(name).await?.map(|(plain, _)| plain))
    }

    /// [`Self::get`] with the record's counter, 0 if it has none.
    async fn counted(&self, name: &str) -> Result<Option<(Vec<u8>, u64)>, KeyStoreError> {
        let Some(text) = self.backend.get(name).await? else {
            return Ok(None);
        };
        let record: Record = serde_json::from_str(&text)
            .map_err(|e| KeyStoreError(format!("unreadable record {name}: {e}")))?;
        if record.v != FORMAT {
            return Err(KeyStoreError(format!(
                "record {name} has the unknown format {}",
                record.v
            )));
        }
        let sealed = URL_SAFE_NO_PAD
            .decode(record.data)
            .map_err(|e| KeyStoreError(format!("unreadable record {name}: {e}")))?;
        let plain = self.cipher.open(&aad(name, record.n), &sealed).await?;
        Ok(Some((plain, record.n.unwrap_or(0))))
    }

    /// Encrypts `plain` and stores it as the record `name`.
    ///
    /// # Errors
    ///
    /// If encrypting or the backend fails.
    ///
    /// # Panics
    ///
    /// Never: a record is plain strings.
    pub async fn put(&self, name: &str, plain: &[u8]) -> Result<(), KeyStoreError> {
        let text = self.sealed(name, plain, None).await?;
        self.backend.put(name, &text).await
    }

    /// The record `name` of `plain`.
    async fn sealed(
        &self,
        name: &str,
        plain: &[u8],
        counter: Option<u64>,
    ) -> Result<String, KeyStoreError> {
        let sealed = self.cipher.seal(&aad(name, counter), plain).await?;
        let record = Record {
            v: FORMAT,
            n: counter,
            data: URL_SAFE_NO_PAD.encode(sealed),
        };
        Ok(serde_json::to_string(&record).expect("a record is representable as JSON"))
    }

    /// Removes the record `name`.
    ///
    /// # Errors
    ///
    /// If the backend fails.
    pub async fn delete(&self, name: &str) -> Result<(), KeyStoreError> {
        self.backend.delete(name).await
    }
    /// Like [`Self::put`], unless the device was signed out here: [`Backend::put_unless`] with
    /// `guard`. Nothing is sealed then, so that no new local storage key is made for it.
    async fn put_unless(
        &self,
        guard: &str,
        name: &str,
        plain: &[u8],
    ) -> Result<bool, KeyStoreError> {
        if self.backend.get(guard).await?.is_some() {
            return Ok(false);
        }
        let text = self.sealed(name, plain, None).await?;
        self.backend.put_unless(guard, name, &text).await
    }

    /// Like [`Self::put_unless`] for a record with a counter, of which `last` is the one this
    /// store read or wrote last: it writes the next one. `unsure` holds what was sent and
    /// answered with an error; if one of those is what is stored, it went in and counts.
    async fn put_next(
        &self,
        guard: &str,
        name: &str,
        plain: &[u8],
        last: &mut u64,
        unsure: &mut Vec<String>,
    ) -> Result<Put, KeyStoreError> {
        if self.backend.get(guard).await?.is_some() {
            return Ok(Put::Guarded);
        }
        if !unsure.is_empty()
            && let Some(stored) = self.backend.get(name).await?
            && unsure.contains(&stored)
            && let Some(n) = counter_of(&stored)
        {
            *last = n;
            unsure.clear();
        }
        let text = self.sealed(name, plain, Some(*last + 1)).await?;
        let put = self.backend.put_if(guard, name, &text, *last).await;
        if put.is_err() {
            // The newest few are enough: each errored write is followed by such a look.
            unsure.truncate(3);
            unsure.insert(0, text);
        }
        put
    }

    /// Removes the session saved under `name` and everything kept for it. With `session_id`
    /// only if that is the session saved; otherwise only what that older one left goes. The
    /// local storage key goes with the last session.
    ///
    /// # Errors
    ///
    /// If the backend fails.
    pub async fn forget(&self, name: &str, session_id: Option<&str>) -> Result<(), KeyStoreError> {
        let saved = self.load(name).await;
        // Another tab was first: what it noted of the end stays.
        let gone_already = session_id.is_some() && matches!(saved, Ok(None));
        // One that cannot be read is of no use to anybody: it goes too.
        let saved = saved.ok().flatten();
        if let Some(id) = session_id {
            self.backend.put(&gone_record(id), "").await?;
        }
        if !gone_already
            && saved
                .as_ref()
                .is_none_or(|s| session_id.is_none_or(|id| id == s.session_id))
        {
            if let Some(saved) = saved {
                // Before the records go: from here on no tab writes them again.
                self.backend
                    .put(&gone_record(&saved.session_id), "")
                    .await?;
            }
            self.delete(&session_record(name)).await?;
            self.delete(ENDED).await?;
        }
        self.sweep().await
    }

    /// Removes the engine records that no saved session needs, and the local storage key if
    /// there is no session. Nothing goes while a saved session cannot be read.
    ///
    /// # Errors
    ///
    /// If the backend fails.
    pub async fn sweep(&self) -> Result<(), KeyStoreError> {
        // Listed before the sessions: a record's session is saved before it.
        let records = self.backend.keys(ENGINE).await?;
        let mut needed = Vec::new();
        for key in self.backend.keys(SESSION).await? {
            match self.load(&key[SESSION.len()..]).await {
                Ok(Some(s)) => needed.push(engine_record(&s.fid, &s.session_id)),
                Ok(None) => {}
                Err(_) => return Ok(()),
            }
        }
        for record in records.iter().filter(|r| !needed.contains(r)) {
            self.backend.put(&gone_of(record), "").await?;
            self.delete(record).await?;
        }
        self.backend.drop_key_unless(SESSION).await
    }

    /// What was noted of a session that the server ended, if anything: not encrypted, since it
    /// stays when the local storage key is gone. No key and no message is in it.
    ///
    /// # Errors
    ///
    /// If the backend fails.
    pub async fn ended_note(&self) -> Result<Option<String>, KeyStoreError> {
        self.backend.get(ENDED).await
    }

    /// Forgets [`Self::ended_note`].
    ///
    /// # Errors
    ///
    /// If the backend fails.
    pub async fn drop_ended_note(&self) -> Result<(), KeyStoreError> {
        self.backend.delete(ENDED).await
    }

    /// Keeps [`Self::ended_note`] until the next sign-in or sign-out.
    ///
    /// # Errors
    ///
    /// If the backend fails.
    pub async fn set_ended_note(&self, note: &str) -> Result<(), KeyStoreError> {
        self.backend.put(ENDED, note).await
    }
}

/// How the records of sessions, and of their engines, start.
const SESSION: &str = "session/";
const ENGINE: &str = "engine/";
/// Why a store was refused.
const TAKEN: &str = "another tab took over the encryption state";
/// The counter of the record `text`, 0 if it has none; `None` if it is no record.
fn counter_of(text: &str) -> Option<u64> {
    serde_json::from_str::<Record>(text)
        .ok()
        .map(|r| r.n.unwrap_or(0))
}
/// The record of [`EncryptedStore::ended_note`].
const ENDED: &str = "ended";

/// The mark that the device of this session was signed out here, so that no tab that still runs
/// writes its records back. It holds nothing.
fn gone_record(session_id: &str) -> String {
    format!("gone/{session_id}")
}

/// [`gone_record`] of the engine record `name`.
fn gone_of(name: &str) -> String {
    gone_record(name.rsplit('/').next().unwrap_or(name))
}

/// The record of the session saved under `name`.
fn session_record(name: &str) -> String {
    format!("{SESSION}{name}")
}

impl<C: Cipher, B: Backend> KeyStore for EncryptedStore<C, B> {
    fn load<'a>(
        &'a self,
        name: &'a str,
    ) -> LocalBoxFuture<'a, Result<Option<StoredSession>, KeyStoreError>> {
        Box::pin(async move {
            let Some(bytes) = self.get(&session_record(name)).await? else {
                return Ok(None);
            };
            let text = String::from_utf8(bytes)
                .map_err(|_| KeyStoreError("the session is not text".into()))?;
            StoredSession::decode(&text).map(Some)
        })
    }

    fn save<'a>(
        &'a self,
        name: &'a str,
        session: &'a StoredSession,
    ) -> LocalBoxFuture<'a, Result<(), KeyStoreError>> {
        Box::pin(async move {
            let guard = gone_record(&session.session_id);
            let (name, text) = (session_record(name), session.encode());
            // Another tab, signed out, may delete the local storage key after this was sealed and
            // before it is stored. Once it is stored the key stays, so the second time is good.
            for _ in 0..2 {
                if !self.put_unless(&guard, &name, text.as_bytes()).await? {
                    return Ok(());
                }
                if self.get(&name).await.is_ok() {
                    break;
                }
            }
            // Signed in: what was noted of an ended session is over.
            self.delete(ENDED).await
        })
    }

    fn remove<'a>(&'a self, name: &'a str) -> LocalBoxFuture<'a, Result<(), KeyStoreError>> {
        Box::pin(async move { self.delete(&session_record(name)).await })
    }
}

/// The record of the encryption engine of a device.
#[must_use]
pub fn engine_record(fid: &str, session_id: &str) -> String {
    format!("{ENGINE}{fid}/{session_id}")
}

/// What the writer has done: how many saves it handled, and its last error.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Written {
    count: u64,
    error: Option<String>,
    /// Another store wrote the record: this one writes no more.
    refused: bool,
}

/// The storage of the encryption engine: the state in memory, written to an
/// [`EncryptedStore`] record after every change. [`Persist::persist`] is synchronous and the
/// store is not, so `persist` only tells a writer task ([`EngineStore::open`]) that there is
/// something to write. The writer takes a copy of the state when its turn comes, one for all the
/// saves until then: the state is large, and a page of messages saves hundreds of times without
/// a pause. [`EngineStore::flush`] waits for the writes.
#[derive(Debug)]
pub struct EngineStore {
    writes: watch::Sender<()>,
    flusher: Flusher,
}

/// How many saves a copy of the state has, and the copy.
type StateCopy = (u64, Result<Vec<u8>, StorageError>);

/// What an [`EngineStore`], its [`Flusher`]s and its writer share.
#[derive(Debug, Default)]
struct Shared {
    state: MemoryStore,
    /// How many saves were asked for.
    queued: AtomicU64,
    /// Nothing more is taken to be written.
    stopped: AtomicBool,
    /// The state at the close, if it was not written yet, and the saves it has.
    closing: Mutex<Option<StateCopy>>,
    /// The next write is not to wait.
    wanted: Notify,
    #[cfg(test)]
    copies: AtomicU64,
}

impl Shared {
    /// The state to write now, and how many saves it has.
    fn copy(&self) -> StateCopy {
        let closing = lock(&self.closing).take();
        closing.unwrap_or_else(|| {
            #[cfg(test)]
            self.copies.fetch_add(1, Ordering::SeqCst);
            (self.queued.load(Ordering::SeqCst), self.state.export())
        })
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Waits for the writes of an [`EngineStore`], also once the engine owns the store.
#[derive(Clone, Debug)]
pub struct Flusher {
    shared: Arc<Shared>,
    written: Arc<Mutex<watch::Receiver<Written>>>,
}

impl Flusher {
    /// Waits until everything persisted so far is written.
    ///
    /// # Errors
    ///
    /// If the last write failed or the writer is gone.
    pub async fn flush(&self) -> Result<(), KeyStoreError> {
        let target = self.shared.queued.load(Ordering::SeqCst);
        let mut written = lock(&self.written).clone();
        if written.borrow().count < target {
            self.shared.wanted.notify_one();
        }
        let state = written
            .wait_for(|w| w.count >= target)
            .await
            .map_err(|_| KeyStoreError("the engine store's writer stopped".into()))?
            .clone();
        state.error.map_or(Ok(()), |e| Err(KeyStoreError(e)))
    }

    /// Takes nothing more to be written and waits for what was taken. From here on nothing
    /// counts as saved that was not stored by now.
    ///
    /// # Errors
    ///
    /// As [`Self::flush`].
    pub async fn close(&self) -> Result<(), KeyStoreError> {
        if !self.shared.stopped.swap(true, Ordering::SeqCst)
            && lock(&self.written).borrow().count < self.shared.queued.load(Ordering::SeqCst)
        {
            let copy = self.shared.copy();
            *lock(&self.shared.closing) = Some(copy);
        }
        self.flush().await
    }

    /// Waits until the store is refused because another one wrote the record; `false` if it
    /// ends without that.
    pub async fn refused(&self) -> bool {
        let mut written = lock(&self.written).clone();
        written.wait_for(|w| w.refused).await.is_ok()
    }
}

impl EngineStore {
    /// Opens the engine state in the record `name` of `store` (empty if there is none). Returns
    /// the storage and its writer, a task to run in the background for as long as the storage
    /// is used; it ends after the storage is dropped and its last write is done.
    ///
    /// # Errors
    ///
    /// If the record exists but cannot be read.
    pub async fn open<C: Cipher, B: Backend>(
        store: std::rc::Rc<EncryptedStore<C, B>>,
        name: String,
    ) -> Result<(Self, impl Future<Output = ()>), KeyStoreError> {
        let (state, mut last) = match store.counted(&name).await? {
            Some((bytes, n)) => (
                MemoryStore::import(&bytes).map_err(|e| KeyStoreError(e.0))?,
                n,
            ),
            None => (MemoryStore::new(), 0),
        };
        let shared = Arc::new(Shared {
            state,
            ..Shared::default()
        });
        let (ask, mut asked) = watch::channel(());
        let (done, written) = watch::channel(Written::default());
        let flusher = Flusher {
            shared: Arc::clone(&shared),
            written: Arc::new(Mutex::new(written)),
        };
        let writer = async move {
            let mut written = Written::default();
            // What was sent since the last write that succeeded: an error does not say that
            // nothing was written.
            let mut unsure = Vec::new();
            while asked.changed().await.is_ok() {
                let (count, copy) = shared.copy();
                if count == written.count {
                    // The close took it along.
                    continue;
                }
                written.count = count;
                if !written.refused {
                    let put = match copy {
                        Ok(bytes) => {
                            store
                                .put_next(&gone_of(&name), &name, &bytes, &mut last, &mut unsure)
                                .await
                        }
                        Err(e) => Err(KeyStoreError(e.0)),
                    };
                    written.error = match put {
                        Ok(Put::Stored) => {
                            last += 1;
                            unsure.clear();
                            None
                        }
                        Ok(Put::Guarded) => Some("this device was signed out".to_owned()),
                        Ok(Put::Newer) => {
                            written.refused = true;
                            shared.stopped.store(true, Ordering::SeqCst);
                            Some(TAKEN.to_owned())
                        }
                        Err(e) => Some(e.0),
                    };
                }
                let _ = done.send(written.clone());
                tokio::select! {
                    biased;
                    () = shared.wanted.notified() => {}
                    () = store.backend.rest() => {}
                }
            }
        };
        Ok((
            Self {
                writes: ask,
                flusher,
            },
            writer,
        ))
    }

    /// Waits until everything persisted so far is written.
    ///
    /// # Errors
    ///
    /// If the last write failed or the writer is gone.
    pub async fn flush(&self) -> Result<(), KeyStoreError> {
        self.flusher.flush().await
    }

    /// A handle that waits for the writes.
    #[must_use]
    pub fn flusher(&self) -> Flusher {
        self.flusher.clone()
    }
}

impl Persist for EngineStore {
    fn persist(&self) -> Result<(), StorageError> {
        self.persist_soon()?;
        self.flusher.shared.wanted.notify_one();
        Ok(())
    }

    fn persist_soon(&self) -> Result<(), StorageError> {
        if self.flusher.shared.stopped.load(Ordering::SeqCst) {
            return Err(StorageError("the engine store is closed".into()));
        }
        self.flusher.shared.queued.fetch_add(1, Ordering::SeqCst);
        self.writes
            .send(())
            .map_err(|_| StorageError("the engine store's writer stopped".into()))
    }

    fn saved(&self) -> Saved {
        let flusher = self.flusher.clone();
        // What comes after the close is not stored.
        let closed = flusher.shared.stopped.load(Ordering::SeqCst);
        Box::pin(async move {
            flusher.flush().await.map_err(|e| StorageError(e.0))?;
            if closed {
                return Err(StorageError("the engine store is closed".into()));
            }
            Ok(())
        })
    }
}

impl Storage for EngineStore {
    type Mls = <MemoryStore as Storage>::Mls;

    fn mls(&self) -> &Self::Mls {
        self.flusher.shared.state.mls()
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        self.flusher.shared.state.get(key)
    }

    fn put(&self, key: &str, value: &[u8]) -> Result<(), StorageError> {
        self.flusher.shared.state.put(key, value)
    }

    fn delete(&self, key: &str) -> Result<(), StorageError> {
        self.flusher.shared.state.delete(key)
    }

    fn scan(&self, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, StorageError> {
        self.flusher.shared.state.scan(prefix)
    }
}

/// A backend in memory, for tests.
#[derive(Debug, Default)]
pub struct MemoryBackend {
    entries: std::cell::RefCell<std::collections::HashMap<String, String>>,
    key_dropped: std::cell::Cell<bool>,
    reads: std::cell::Cell<usize>,
    /// The next counted write is stored and reports an error all the same.
    fail_after_write: std::cell::Cell<bool>,
    /// [`Backend::rest`] does not end.
    #[cfg(test)]
    never_rested: std::cell::Cell<bool>,
}

impl MemoryBackend {
    /// Whether the local storage key was deleted.
    #[must_use]
    pub fn key_dropped(&self) -> bool {
        self.key_dropped.get()
    }

    /// How often a record was read.
    #[must_use]
    pub fn reads(&self) -> usize {
        self.reads.get()
    }

    /// The raw value under `key`.
    #[must_use]
    pub fn raw(&self, key: &str) -> Option<String> {
        self.entries.borrow().get(key).cloned()
    }

    /// Makes the next counted write go in and report an error.
    pub fn fail_after_next_write(&self) {
        self.fail_after_write.set(true);
    }

    /// Sets the raw value under `key`.
    pub fn set_raw(&self, key: &str, value: &str) {
        self.entries
            .borrow_mut()
            .insert(key.to_owned(), value.to_owned());
    }
}

impl Backend for MemoryBackend {
    #[cfg(test)]
    fn rest(&self) -> LocalBoxFuture<'_, ()> {
        Box::pin(async {
            if self.never_rested.get() {
                std::future::pending::<()>().await;
            }
        })
    }

    fn get<'a>(
        &'a self,
        key: &'a str,
    ) -> LocalBoxFuture<'a, Result<Option<String>, KeyStoreError>> {
        Box::pin(async move {
            self.reads.set(self.reads.get() + 1);
            Ok(self.raw(key))
        })
    }

    fn put<'a>(
        &'a self,
        key: &'a str,
        value: &'a str,
    ) -> LocalBoxFuture<'a, Result<(), KeyStoreError>> {
        Box::pin(async move {
            self.set_raw(key, value);
            Ok(())
        })
    }

    fn delete<'a>(&'a self, key: &'a str) -> LocalBoxFuture<'a, Result<(), KeyStoreError>> {
        Box::pin(async move {
            self.entries.borrow_mut().remove(key);
            Ok(())
        })
    }

    fn put_unless<'a>(
        &'a self,
        guard: &'a str,
        key: &'a str,
        value: &'a str,
    ) -> LocalBoxFuture<'a, Result<bool, KeyStoreError>> {
        Box::pin(async move {
            let free = self.raw(guard).is_none();
            if free {
                self.set_raw(key, value);
            }
            Ok(free)
        })
    }

    fn put_if<'a>(
        &'a self,
        guard: &'a str,
        key: &'a str,
        value: &'a str,
        last: u64,
    ) -> LocalBoxFuture<'a, Result<Put, KeyStoreError>> {
        Box::pin(async move {
            if self.raw(guard).is_some() {
                return Ok(Put::Guarded);
            }
            if self.raw(key).map_or(Some(0), |t| counter_of(&t)) != Some(last) {
                return Ok(Put::Newer);
            }
            self.set_raw(key, value);
            if self.fail_after_write.take() {
                return Err(KeyStoreError("the transaction failed".into()));
            }
            Ok(Put::Stored)
        })
    }

    fn keys<'a>(
        &'a self,
        prefix: &'a str,
    ) -> LocalBoxFuture<'a, Result<Vec<String>, KeyStoreError>> {
        Box::pin(async move {
            let entries = self.entries.borrow();
            Ok(entries
                .keys()
                .filter(|k| k.starts_with(prefix))
                .cloned()
                .collect())
        })
    }

    fn drop_key_unless<'a>(
        &'a self,
        prefix: &'a str,
    ) -> LocalBoxFuture<'a, Result<(), KeyStoreError>> {
        Box::pin(async move {
            if self.keys(prefix).await?.is_empty() {
                self.key_dropped.set(true);
            }
            Ok(())
        })
    }
}

impl<B: Backend> Backend for std::rc::Rc<B> {
    fn rest(&self) -> LocalBoxFuture<'_, ()> {
        (**self).rest()
    }

    fn get<'a>(
        &'a self,
        key: &'a str,
    ) -> LocalBoxFuture<'a, Result<Option<String>, KeyStoreError>> {
        (**self).get(key)
    }

    fn put<'a>(
        &'a self,
        key: &'a str,
        value: &'a str,
    ) -> LocalBoxFuture<'a, Result<(), KeyStoreError>> {
        (**self).put(key, value)
    }

    fn delete<'a>(&'a self, key: &'a str) -> LocalBoxFuture<'a, Result<(), KeyStoreError>> {
        (**self).delete(key)
    }

    fn put_unless<'a>(
        &'a self,
        guard: &'a str,
        key: &'a str,
        value: &'a str,
    ) -> LocalBoxFuture<'a, Result<bool, KeyStoreError>> {
        (**self).put_unless(guard, key, value)
    }

    fn put_if<'a>(
        &'a self,
        guard: &'a str,
        key: &'a str,
        value: &'a str,
        last: u64,
    ) -> LocalBoxFuture<'a, Result<Put, KeyStoreError>> {
        (**self).put_if(guard, key, value, last)
    }

    fn keys<'a>(
        &'a self,
        prefix: &'a str,
    ) -> LocalBoxFuture<'a, Result<Vec<String>, KeyStoreError>> {
        (**self).keys(prefix)
    }

    fn drop_key_unless<'a>(
        &'a self,
        prefix: &'a str,
    ) -> LocalBoxFuture<'a, Result<(), KeyStoreError>> {
        (**self).drop_key_unless(prefix)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::rc::Rc;
    use std::task::{Context, Poll, Waker};

    use harmony_client::seal::{self, SealKey};

    use super::*;

    /// Whether the raw record `raw` contains `plain`, as text or in its decoded `data`.
    fn reveals(raw: &str, plain: &[u8]) -> bool {
        let record: serde_json::Value = serde_json::from_str(raw).unwrap();
        let data = URL_SAFE_NO_PAD
            .decode(record["data"].as_str().unwrap())
            .unwrap();
        let has = |hay: &[u8]| hay.windows(plain.len()).any(|w| w == plain);
        has(raw.as_bytes()) || has(&data)
    }

    /// Runs a future that never waits for anything outside it.
    pub(crate) fn ready<T>(future: impl Future<Output = T>) -> T {
        let mut future = std::pin::pin!(future);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("the future waited"),
        }
    }

    /// ChaCha20-Poly1305 in place of the browser's AES-GCM.
    pub(crate) struct SealCipher(SealKey);

    impl Cipher for SealCipher {
        fn seal<'a>(
            &'a self,
            aad: &'a str,
            plain: &'a [u8],
        ) -> LocalBoxFuture<'a, Result<Vec<u8>, KeyStoreError>> {
            Box::pin(async move { Ok(seal::seal(&self.0, aad, plain)) })
        }

        fn open<'a>(
            &'a self,
            aad: &'a str,
            sealed: &'a [u8],
        ) -> LocalBoxFuture<'a, Result<Vec<u8>, KeyStoreError>> {
            Box::pin(
                async move { seal::open(&self.0, aad, sealed).map_err(|e| KeyStoreError(e.0)) },
            )
        }
    }

    fn store(
        key: &SealKey,
        backend: &Rc<MemoryBackend>,
    ) -> EncryptedStore<SealCipher, Rc<MemoryBackend>> {
        EncryptedStore::new(SealCipher(key.clone()), Rc::clone(backend))
    }

    #[test]
    fn a_write_reads_the_record_only_after_an_error() {
        let backend = Rc::new(MemoryBackend::default());
        let s = store(&SealKey::generate(), &backend);
        let (mut last, mut unsure) = (0, Vec::new());
        ready(s.put_next("gone", "a", b"one", &mut last, &mut unsure)).unwrap();
        // The guard only.
        assert_eq!(backend.reads(), 1);
    }

    #[test]
    fn a_record_round_trips_and_is_ciphertext_in_the_backend() {
        let backend = Rc::new(MemoryBackend::default());
        let s = store(&SealKey::generate(), &backend);
        assert_eq!(ready(s.get("a")).unwrap(), None);
        ready(s.put("a", b"top secret value")).unwrap();
        assert_eq!(ready(s.get("a")).unwrap().unwrap(), b"top secret value");
        let raw = backend.raw("a").unwrap();
        assert!(!reveals(&raw, b"secret"), "{raw}");
        let record: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(record["v"], 1);
        assert!(record["data"].is_string(), "{raw}");
        assert_eq!(record.as_object().unwrap().len(), 2, "{raw}");
        ready(s.delete("a")).unwrap();
        assert_eq!(ready(s.get("a")).unwrap(), None);
    }

    #[test]
    fn another_key_a_moved_record_or_another_format_does_not_open() {
        let backend = Rc::new(MemoryBackend::default());
        let s = store(&SealKey::generate(), &backend);
        ready(s.put("a", b"value")).unwrap();
        let other = store(&SealKey::generate(), &backend);
        assert!(ready(other.get("a")).is_err());
        backend.set_raw("b", &backend.raw("a").unwrap());
        assert!(ready(s.get("b")).is_err(), "a record is bound to its name");
        backend.set_raw(
            "c",
            &backend.raw("a").unwrap().replace("\"v\":1", "\"v\":2"),
        );
        assert!(ready(s.get("c")).is_err());
        backend.set_raw("d", "not a record");
        assert!(ready(s.get("d")).is_err());
    }

    pub(crate) fn session() -> StoredSession {
        StoredSession {
            server_url: "http://localhost:8080".into(),
            fid: "alice@example.org".into(),
            hsat: "hsat-secret-1".into(),
            session_id: "d0123456789ab".into(),
            key_pem: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".into(),
            cert_pem: "cert".into(),
        }
    }

    #[test]
    fn sessions_are_kept_encrypted() {
        let backend = Rc::new(MemoryBackend::default());
        let key = SealKey::generate();
        let s = store(&key, &backend);
        ready(s.save("default", &session())).unwrap();
        let raw = backend.raw("session/default").unwrap();
        assert!(
            !reveals(&raw, b"hsat-secret-1") && !reveals(&raw, b"PRIVATE KEY"),
            "{raw}"
        );
        // A new instance on the same records and key reads it back.
        let again = store(&key, &backend);
        assert_eq!(ready(again.load("default")).unwrap(), Some(session()));
        ready(again.remove("default")).unwrap();
        assert_eq!(ready(s.load("default")).unwrap(), None);
    }

    #[test]
    fn the_engine_state_is_written_encrypted_and_read_back() {
        let backend = Rc::new(MemoryBackend::default());
        let key = SealKey::generate();
        let name = engine_record("alice@example.org", "d0123456789ab");
        let (engine, writer) = ready(EngineStore::open(
            Rc::new(store(&key, &backend)),
            name.clone(),
        ))
        .unwrap();
        engine.put("device", b"identity-key-bytes").unwrap();
        engine.persist().unwrap();
        engine.put("other", b"more").unwrap();
        engine.persist().unwrap();
        drop(engine);
        // The writer finishes once the storage is gone and everything is written.
        ready(writer);
        let raw = backend.raw(&name).unwrap();
        assert!(!reveals(&raw, b"identity-key-bytes"), "{raw}");
        let (again, _writer) =
            ready(EngineStore::open(Rc::new(store(&key, &backend)), name)).unwrap();
        assert_eq!(again.get("device").unwrap().unwrap(), b"identity-key-bytes");
        assert_eq!(again.get("other").unwrap().unwrap(), b"more");
    }

    #[test]
    fn flush_waits_for_the_writes_and_reports_a_failure() {
        let backend = Rc::new(MemoryBackend::default());
        let key = SealKey::generate();
        let (engine, writer) = ready(EngineStore::open(
            Rc::new(store(&key, &backend)),
            "e".into(),
        ))
        .unwrap();
        let mut writer = std::pin::pin!(writer);
        let mut cx = Context::from_waker(Waker::noop());
        engine.put("k", b"v").unwrap();
        engine.persist().unwrap();
        {
            let mut flush = std::pin::pin!(engine.flush());
            assert!(flush.as_mut().poll(&mut cx).is_pending(), "not written yet");
            let mut saved = engine.saved();
            assert!(saved.as_mut().poll(&mut cx).is_pending(), "nor saved");
            assert!(
                writer.as_mut().poll(&mut cx).is_pending(),
                "the writer waits for more"
            );
            assert_eq!(flush.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
            assert!(matches!(saved.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
        }
        assert!(backend.raw("e").is_some());
    }

    #[test]
    fn many_saves_in_one_go_make_one_copy_of_the_state() {
        let backend = Rc::new(MemoryBackend::default());
        let s = Rc::new(store(&SealKey::generate(), &backend));
        let (engine, writer) = ready(EngineStore::open(Rc::clone(&s), "e".into())).unwrap();
        let mut writer = std::pin::pin!(writer);
        let mut cx = Context::from_waker(Waker::noop());
        for i in 0..200_u8 {
            engine.put("k", &[i]).unwrap();
            engine.persist().unwrap();
        }
        assert!(writer.as_mut().poll(&mut cx).is_pending());
        ready(engine.flush()).unwrap();
        assert_eq!(engine.flusher.shared.copies.load(Ordering::SeqCst), 1);
        let (again, _writer) = ready(EngineStore::open(s, "e".into())).unwrap();
        assert_eq!(again.get("k").unwrap().unwrap(), [199]);
    }

    #[test]
    fn the_writer_rests_between_two_writes_unless_somebody_waits() {
        let backend = Rc::new(MemoryBackend::default());
        let s = Rc::new(store(&SealKey::generate(), &backend));
        let (engine, writer) = ready(EngineStore::open(s, "e".into())).unwrap();
        let mut writer = std::pin::pin!(writer);
        let mut cx = Context::from_waker(Waker::noop());
        let copies = |e: &EngineStore| e.flusher.shared.copies.load(Ordering::SeqCst);
        backend.never_rested.set(true);
        engine.persist_soon().unwrap();
        assert!(writer.as_mut().poll(&mut cx).is_pending());
        assert_eq!(copies(&engine), 1, "the first is written at once");
        engine.persist_soon().unwrap();
        assert!(writer.as_mut().poll(&mut cx).is_pending());
        assert_eq!(copies(&engine), 1, "the next waits");
        let mut saved = engine.saved();
        assert!(saved.as_mut().poll(&mut cx).is_pending());
        assert!(writer.as_mut().poll(&mut cx).is_pending());
        assert_eq!(copies(&engine), 2);
        assert!(matches!(saved.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
        // What others may depend on does not wait.
        engine.persist().unwrap();
        assert!(writer.as_mut().poll(&mut cx).is_pending());
        assert_eq!(copies(&engine), 3);
    }

    #[test]
    fn what_comes_after_the_close_is_not_stored() {
        let backend = Rc::new(MemoryBackend::default());
        let s = Rc::new(store(&SealKey::generate(), &backend));
        let (engine, writer) = ready(EngineStore::open(Rc::clone(&s), "e".into())).unwrap();
        let mut writer = std::pin::pin!(writer);
        let mut cx = Context::from_waker(Waker::noop());
        engine.put("k", b"before").unwrap();
        engine.persist().unwrap();
        let flusher = engine.flusher();
        let mut close = std::pin::pin!(flusher.close());
        assert!(close.as_mut().poll(&mut cx).is_pending());
        engine.put("k", b"after").unwrap();
        assert!(engine.persist().is_err());
        assert!(writer.as_mut().poll(&mut cx).is_pending());
        assert_eq!(close.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        let (again, _writer) = ready(EngineStore::open(s, "e".into())).unwrap();
        assert_eq!(again.get("k").unwrap().unwrap(), b"before");
    }

    /// The records of the device of `session`, with its engine store running.
    fn signed_in(
        key: &SealKey,
        backend: &Rc<MemoryBackend>,
        name: &str,
        session: &StoredSession,
    ) -> (EngineStore, std::pin::Pin<Box<dyn Future<Output = ()>>>) {
        let s = Rc::new(store(key, backend));
        ready(s.save(name, session)).unwrap();
        let record = engine_record(&session.fid, &session.session_id);
        let (engine, writer) = ready(EngineStore::open(s, record)).unwrap();
        (engine, Box::pin(writer))
    }

    type Writer = std::pin::Pin<Box<dyn Future<Output = ()>>>;

    type TestStore = EncryptedStore<SealCipher, Rc<MemoryBackend>>;

    /// A browser in which [`session`] is signed in: its records, what opens a store on them as
    /// a tab does, and the name of the engine record.
    pub(crate) fn signed_in_store() -> (Rc<MemoryBackend>, impl Fn() -> Rc<TestStore>, String) {
        let backend = Rc::new(MemoryBackend::default());
        let key = SealKey::generate();
        let (engine, mut writer) = signed_in(&key, &backend, "default", &session());
        persist(&engine, &mut writer, b"one").unwrap();
        let records = Rc::clone(&backend);
        let open = move || Rc::new(store(&key, &records));
        (backend, open, engine_of(&session()))
    }

    /// Persists `value` and lets the writer run.
    fn persist(
        engine: &EngineStore,
        writer: &mut std::pin::Pin<Box<dyn Future<Output = ()>>>,
        value: &[u8],
    ) -> Result<(), KeyStoreError> {
        engine.put("device", value).unwrap();
        engine.persist().unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(writer.as_mut().poll(&mut cx).is_pending());
        ready(engine.flush())
    }

    #[test]
    fn two_stores_on_one_backend_the_older_cannot_overwrite_the_newer() {
        let (backend, open, record) = signed_in_store();
        let (old, old_writer) = ready(EngineStore::open(open(), record.clone())).unwrap();
        let (new, new_writer) = ready(EngineStore::open(open(), record.clone())).unwrap();
        let (mut old_writer, mut new_writer): (Writer, Writer) =
            (Box::pin(old_writer), Box::pin(new_writer));
        persist(&new, &mut new_writer, b"newer").unwrap();
        let stored = backend.raw(&record);
        assert!(persist(&old, &mut old_writer, b"older").is_err());
        assert_eq!(backend.raw(&record), stored);
        assert!(ready(old.flusher().refused()), "the app is told");
        // For good: nothing is taken any more, and nothing counts as saved.
        assert!(old.persist().is_err());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            old.saved().as_mut().poll(&mut cx),
            Poll::Ready(Err(_))
        ));
        // The newer one goes on.
        persist(&new, &mut new_writer, b"newest").unwrap();
    }

    #[test]
    fn a_record_without_a_counter_is_read_and_counts_as_zero() {
        let (backend, open, record) = signed_in_store();
        // As an earlier version wrote it.
        let state = MemoryStore::new();
        state.put("device", b"old").unwrap();
        ready(open().put(&record, &state.export().unwrap())).unwrap();
        assert!(!backend.raw(&record).unwrap().contains("\"n\""));
        let (engine, writer) = ready(EngineStore::open(open(), record.clone())).unwrap();
        let mut writer: Writer = Box::pin(writer);
        assert_eq!(engine.get("device").unwrap().as_deref(), Some(&b"old"[..]));
        persist(&engine, &mut writer, b"new").unwrap();
        assert!(backend.raw(&record).unwrap().contains("\"n\":1"));
    }

    #[test]
    fn the_counter_is_bound_to_the_record() {
        let (backend, open, record) = signed_in_store();
        let raw = backend.raw(&record).unwrap();
        assert!(raw.contains("\"n\":1"), "{raw}");
        backend.set_raw(&record, &raw.replace("\"n\":1", "\"n\":7"));
        assert!(ready(open().get(&record)).is_err());
        backend.set_raw(&record, &raw.replace("\"n\":1,", ""));
        assert!(ready(open().get(&record)).is_err());
    }

    #[test]
    fn a_closed_store_writes_what_it_has_and_nothing_more() {
        let (backend, open, record) = signed_in_store();
        let (engine, writer) = ready(EngineStore::open(open(), record.clone())).unwrap();
        let mut writer: Writer = Box::pin(writer);
        engine.put("device", b"last").unwrap();
        engine.persist().unwrap();
        let flusher = engine.flusher();
        let mut closing = std::pin::pin!(flusher.close());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            closing.as_mut().poll(&mut cx).is_pending(),
            "not stored yet"
        );
        assert!(engine.persist().is_err());
        assert!(writer.as_mut().poll(&mut cx).is_pending());
        assert_eq!(closing.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        let (reopened, _) = ready(EngineStore::open(open(), record)).unwrap();
        assert_eq!(
            reopened.get("device").unwrap().as_deref(),
            Some(&b"last"[..])
        );
        drop(backend);
    }

    fn other_session() -> StoredSession {
        StoredSession {
            session_id: "other000000001".into(),
            ..session()
        }
    }

    fn engine_of(session: &StoredSession) -> String {
        engine_record(&session.fid, &session.session_id)
    }

    /// U10: a write that went in although it reported an error is not another tab's.
    #[test]
    fn a_write_that_went_in_with_an_error_is_known_as_ones_own() {
        let backend = Rc::new(MemoryBackend::default());
        let key = SealKey::generate();
        let (engine, mut writer) = signed_in(&key, &backend, "default", &session());
        persist(&engine, &mut writer, b"one").unwrap();
        backend.fail_after_next_write();
        assert!(persist(&engine, &mut writer, b"two").is_err());
        persist(&engine, &mut writer, b"three").unwrap();
        let record = engine_record(&session().fid, &session().session_id);
        let (again, _) = ready(EngineStore::open(Rc::new(store(&key, &backend)), record)).unwrap();
        assert_eq!(again.get("device").unwrap().as_deref(), Some(&b"three"[..]));
    }

    #[test]
    fn a_forgotten_session_leaves_no_engine_record_and_the_last_one_no_key() {
        let backend = Rc::new(MemoryBackend::default());
        let key = SealKey::generate();
        let (a, mut a_writer) = signed_in(&key, &backend, "default", &session());
        let (b, mut b_writer) = signed_in(&key, &backend, "second", &other_session());
        persist(&a, &mut a_writer, b"a").unwrap();
        persist(&b, &mut b_writer, b"b").unwrap();
        let s = store(&key, &backend);
        ready(s.forget("default", None)).unwrap();
        assert_eq!(backend.raw("session/default"), None);
        assert_eq!(backend.raw(&engine_of(&session())), None);
        assert!(backend.raw(&engine_of(&other_session())).is_some());
        assert!(!backend.key_dropped(), "another session needs it");
        ready(s.forget("second", None)).unwrap();
        assert_eq!(backend.raw(&engine_of(&other_session())), None);
        assert!(backend.key_dropped());
    }

    /// Also another tab's: it has its own store and writer of the same record.
    #[test]
    fn a_running_client_does_not_write_back_what_was_forgotten() {
        let backend = Rc::new(MemoryBackend::default());
        let key = SealKey::generate();
        let (engine, mut writer) = signed_in(&key, &backend, "default", &session());
        persist(&engine, &mut writer, b"one").unwrap();
        ready(store(&key, &backend).forget("default", None)).unwrap();
        assert!(persist(&engine, &mut writer, b"two").is_err());
        assert_eq!(backend.raw(&engine_of(&session())), None);
        // Nor the session, for example with a renewed certificate.
        ready(store(&key, &backend).save("default", &session())).unwrap();
        assert_eq!(backend.raw("session/default"), None);
    }

    #[test]
    fn a_sweep_removes_what_no_session_needs() {
        let backend = Rc::new(MemoryBackend::default());
        let key = SealKey::generate();
        let (engine, mut writer) = signed_in(&key, &backend, "default", &session());
        persist(&engine, &mut writer, b"one").unwrap();
        // Left behind by an earlier version's sign-out.
        let left = engine_record("alice@example.org", "gone000000001");
        backend.set_raw(&left, "anything");
        let s = store(&key, &backend);
        ready(s.sweep()).unwrap();
        assert_eq!(backend.raw(&left), None);
        assert!(backend.raw(&engine_of(&session())).is_some());
        assert!(!backend.key_dropped());
        persist(&engine, &mut writer, b"two").unwrap();
    }

    /// A tab that still has an old session signs out after another tab signed in again.
    #[test]
    fn forgetting_an_old_session_leaves_the_new_one() {
        let backend = Rc::new(MemoryBackend::default());
        let key = SealKey::generate();
        let (old, mut old_writer) = signed_in(&key, &backend, "default", &session());
        persist(&old, &mut old_writer, b"old").unwrap();
        let (new, mut new_writer) = signed_in(&key, &backend, "default", &other_session());
        persist(&new, &mut new_writer, b"new").unwrap();
        ready(store(&key, &backend).forget("default", Some(&session().session_id))).unwrap();
        assert!(backend.raw("session/default").is_some());
        assert_eq!(backend.raw(&engine_of(&session())), None);
        assert!(backend.raw(&engine_of(&other_session())).is_some());
        assert!(persist(&old, &mut old_writer, b"old again").is_err());
    }

    /// Encrypts with the key that is there at the moment, as the browser does.
    struct CurrentKey(Rc<std::cell::RefCell<SealKey>>, std::cell::Cell<u32>);

    impl Cipher for CurrentKey {
        fn seal<'a>(
            &'a self,
            aad: &'a str,
            plain: &'a [u8],
        ) -> LocalBoxFuture<'a, Result<Vec<u8>, KeyStoreError>> {
            Box::pin(async move {
                let sealed = seal::seal(&self.0.borrow(), aad, plain);
                if aad.ends_with("/session/default") {
                    self.1.set(self.1.get() + 1);
                    if self.1.get() == 1 {
                        // Another tab, signed out, sweeps before this is stored.
                        *self.0.borrow_mut() = SealKey::generate();
                    }
                }
                Ok(sealed)
            })
        }

        fn open<'a>(
            &'a self,
            aad: &'a str,
            sealed: &'a [u8],
        ) -> LocalBoxFuture<'a, Result<Vec<u8>, KeyStoreError>> {
            Box::pin(async move {
                seal::open(&self.0.borrow(), aad, sealed).map_err(|e| KeyStoreError(e.0))
            })
        }
    }

    /// Q8: the storage key goes between the sealing and the storing of a new session.
    #[test]
    fn a_new_session_can_be_read_although_the_key_went_while_it_was_saved() {
        let key = Rc::new(std::cell::RefCell::new(SealKey::generate()));
        let cipher = CurrentKey(key, std::cell::Cell::new(0));
        let s = EncryptedStore::new(cipher, Rc::new(MemoryBackend::default()));
        ready(s.save("default", &session())).unwrap();
        assert_eq!(ready(s.load("default")).unwrap(), Some(session()));
    }
}
