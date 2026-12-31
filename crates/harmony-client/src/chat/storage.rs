// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Persistence of the encryption engine. The engine writes into a [`Storage`]; the chat client
//! calls [`Persist::persist`] after every operation that changed it.

use harmony_e2ee::{MemoryStore, StorageError};

/// A storage that can write itself out.
pub trait Persist {
    /// Writes the current state to durable storage. A no-op for memory-only stores.
    ///
    /// # Errors
    ///
    /// If the write fails.
    fn persist(&self) -> Result<(), StorageError>;

    /// As [`Persist::persist`], but the write may wait a little and be shared with others. Only
    /// for changes that nothing outside this device depends on and that would be made again,
    /// such as those of reading a message.
    ///
    /// # Errors
    ///
    /// If the write fails.
    fn persist_soon(&self) -> Result<(), StorageError> {
        self.persist()
    }

    /// Waits until everything persisted so far is really stored. Await it before a public key
    /// is published: if the app stops in between, others use a key whose private part is gone.
    /// The default suits stores whose [`Persist::persist`] returns after the write.
    fn saved(&self) -> Saved {
        Box::pin(std::future::ready(Ok(())))
    }
}

/// See [`Persist::saved`].
pub type Saved =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), StorageError>> + Send>>;

impl Persist for MemoryStore {
    fn persist(&self) -> Result<(), StorageError> {
        Ok(())
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use file::{FileStore, FileStoreStop, no_locks};

#[cfg(not(target_arch = "wasm32"))]
mod file {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, MutexGuard};

    use harmony_e2ee::Storage;

    use super::{MemoryStore, Persist, Saved, StorageError};
    use crate::seal::{self, SealKey};

    /// A file-backed store: one JSON file per device below a data directory, replaced
    /// atomically (write to a temporary file, then rename) on every [`Persist::persist`].
    ///
    /// The file holds secrets (identity key, history keys). It is created readable by the
    /// owner only. [`FileStore::open_sealed`] also encrypts it with a key from the OS keychain
    /// (chat spec §4.6.2).
    #[derive(Debug)]
    pub struct FileStore {
        path: PathBuf,
        inner: MemoryStore,
        seal: Option<SealKey>,
        claim: Arc<Mutex<Claim>>,
    }

    /// The hold of a store on its file, shared with its [`FileStoreStop`].
    #[derive(Debug)]
    struct Claim {
        stopped: Option<Stopped>,
        /// The locked file beside the store's; the lock goes when it is closed. None also where
        /// the file system has no locks.
        lock: Option<std::fs::File>,
        /// The hash of the state this store wrote last.
        written: Option<u64>,
    }

    #[derive(Debug, Clone, Copy)]
    enum Stopped {
        /// The keys are deleted: nothing to store any more.
        Discarded,
        /// The store is closed and the keys stay: what is not written is refused.
        Closed,
    }

    /// Ends the writing of a [`FileStore`] that a client still holds, so that the file can be
    /// deleted for good ([`FileStore::stopper`]).
    #[derive(Debug, Clone)]
    pub struct FileStoreStop(Arc<Mutex<Claim>>);

    impl FileStoreStop {
        /// For keys that are deleted: nothing is written any more once this returns, the store
        /// goes on in memory without saying so, and its file can be opened again.
        pub fn stop(&self) {
            self.end(Stopped::Discarded);
        }

        /// For keys that stay: as [`FileStoreStop::stop`], but [`Persist::persist`] and
        /// [`Persist::saved`] fail from then on, so that nothing is published that is not on the
        /// disk.
        pub fn close(&self) {
            self.end(Stopped::Closed);
        }

        fn end(&self, how: Stopped) {
            let mut claim = lock(&self.0);
            claim.stopped.get_or_insert(how);
            claim.lock = None;
        }
    }

    const CLOSED: &str = "the key storage is closed";

    /// Whether this says that the file system cannot lock, rather than that something is wrong.
    #[must_use]
    pub fn no_locks(e: &std::io::Error) -> bool {
        // ENOLCK: an NFS mount without its lock service.
        let no_lock = if cfg!(any(target_os = "linux", target_os = "android")) {
            Some(37)
        } else if cfg!(target_vendor = "apple") {
            Some(77)
        } else {
            None
        };
        e.kind() == std::io::ErrorKind::Unsupported
            || (no_lock.is_some() && e.raw_os_error() == no_lock)
    }

    fn lock(claim: &Mutex<Claim>) -> MutexGuard<'_, Claim> {
        claim
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Locks the file beside `path`, so that no other store writes `path` meanwhile. None where
    /// the file system has no locks: there two programs are not kept apart.
    fn lock_beside(path: &Path) -> Result<Option<std::fs::File>, StorageError> {
        let io = |e: std::io::Error| StorageError(format!("{}: {e}", path.display()));
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(io)?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = options.open(path.with_extension("json.lock")).map_err(io)?;
        for _ in 0..LOCK_TRIES {
            match file.try_lock() {
                Ok(()) => return Ok(Some(file)),
                // A store that was just closed may not be dropped yet.
                Err(std::fs::TryLockError::WouldBlock) => std::thread::sleep(LOCK_PAUSE),
                Err(std::fs::TryLockError::Error(e)) if no_locks(&e) => {
                    tracing::warn!(%e, "the key storage cannot be locked here");
                    return Ok(None);
                }
                Err(std::fs::TryLockError::Error(e)) => return Err(io(e)),
            }
        }
        Err(StorageError(format!(
            "{}: {}",
            path.display(),
            FileStore::IN_USE
        )))
    }

    const LOCK_TRIES: u32 = 20;
    const LOCK_PAUSE: std::time::Duration = std::time::Duration::from_millis(25);

    impl FileStore {
        /// What the error of an open says when another store has the file.
        pub const IN_USE: &'static str = "the file is open in another program";

        /// What ends the writing of this store later.
        #[must_use]
        pub fn stopper(&self) -> FileStoreStop {
            FileStoreStop(Arc::clone(&self.claim))
        }

        /// The file of a device below `dir`.
        #[must_use]
        pub fn path_for(dir: &Path, fid: &str, session_id: &str) -> PathBuf {
            let safe = |s: &str| {
                s.chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect::<String>()
            };
            dir.join(format!("{}__{}.json", safe(fid), safe(session_id)))
        }

        /// Opens the store at `path`: its content if the file exists, an empty store otherwise.
        /// A file beside it is locked for as long as the store lives and writes.
        ///
        /// # Errors
        ///
        /// If the file exists but cannot be read or parsed, or another store has it
        /// ([`Self::IN_USE`]).
        pub fn open(path: impl Into<PathBuf>) -> Result<Self, StorageError> {
            Self::open_with(path.into(), None)
        }

        /// Opens the store at `path`, encrypted with `key`. A plaintext file from before is
        /// read and rewritten encrypted at once.
        ///
        /// # Errors
        ///
        /// If the file cannot be read, decrypted (another key, or changed) or parsed.
        pub fn open_sealed(path: impl Into<PathBuf>, key: &SealKey) -> Result<Self, StorageError> {
            Self::open_with(path.into(), Some(key.clone()))
        }

        fn open_with(path: PathBuf, seal: Option<SealKey>) -> Result<Self, StorageError> {
            let context = path
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            let err = |e: &dyn std::fmt::Display| StorageError(format!("{}: {e}", path.display()));
            // Before the file is read: what another store writes later would be lost.
            let lock = lock_beside(&path)?;
            let (inner, migrate) = match std::fs::read(&path) {
                Ok(bytes) if seal::is_sealed(&bytes) => {
                    let key = seal.as_ref().ok_or_else(|| {
                        err(&"the file is encrypted and no key is available (is the keychain locked?)")
                    })?;
                    let plain = seal::open(key, &context, &bytes).map_err(|e| err(&e))?;
                    (MemoryStore::import(&plain)?, false)
                }
                Ok(bytes) => (MemoryStore::import(&bytes)?, seal.is_some()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (MemoryStore::new(), false),
                Err(e) => return Err(err(&e)),
            };
            let store = Self {
                path,
                inner,
                seal,
                claim: Arc::new(Mutex::new(Claim {
                    stopped: None,
                    lock,
                    written: None,
                })),
            };
            if migrate {
                store.persist()?;
            }
            Ok(store)
        }

        /// Opens the device's store encrypted with `key`.
        ///
        /// # Errors
        ///
        /// As [`FileStore::open_sealed`].
        pub fn open_device_sealed(
            dir: &Path,
            fid: &str,
            session_id: &str,
            key: &SealKey,
        ) -> Result<Self, StorageError> {
            Self::open_sealed(Self::path_for(dir, fid, session_id), key)
        }

        /// Opens the store of a device below `dir`.
        ///
        /// # Errors
        ///
        /// As [`FileStore::open`].
        pub fn open_device(dir: &Path, fid: &str, session_id: &str) -> Result<Self, StorageError> {
            Self::open(Self::path_for(dir, fid, session_id))
        }
    }

    impl Persist for FileStore {
        fn persist(&self) -> Result<(), StorageError> {
            // Held while it writes: a file is deleted before or after, not in between.
            let mut claim = lock(&self.claim);
            match claim.stopped {
                Some(Stopped::Discarded) => return Ok(()),
                Some(Stopped::Closed) => return Err(StorageError(CLOSED.into())),
                None => {}
            }
            let io = |e: std::io::Error| StorageError(format!("{}: {e}", self.path.display()));
            let mut bytes = self.inner.export()?;
            // Reading a message saves too, mostly without a change.
            let state = std::hash::BuildHasher::hash_one(
                &std::hash::BuildHasherDefault::<std::hash::DefaultHasher>::default(),
                &bytes,
            );
            if claim.written == Some(state) && self.path.exists() {
                return Ok(());
            }
            if let Some(key) = &self.seal {
                let context = self
                    .path
                    .file_name()
                    .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
                bytes = seal::seal(key, &context, &bytes);
            }
            if let Some(parent) = self.path.parent() {
                std::fs::create_dir_all(parent).map_err(io)?;
            }
            let tmp = self.path.with_extension("json.tmp");
            {
                use std::io::Write as _;
                let mut options = std::fs::OpenOptions::new();
                options.write(true).create(true).truncate(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt as _;
                    options.mode(0o600);
                }
                let mut file = options.open(&tmp).map_err(io)?;
                file.write_all(&bytes).map_err(io)?;
                file.sync_all().map_err(io)?;
            }
            std::fs::rename(&tmp, &self.path).map_err(io)?;
            claim.written = Some(state);
            Ok(())
        }

        fn saved(&self) -> Saved {
            let closed = matches!(lock(&self.claim).stopped, Some(Stopped::Closed));
            Box::pin(std::future::ready(if closed {
                Err(StorageError(CLOSED.into()))
            } else {
                Ok(())
            }))
        }
    }

    impl Storage for FileStore {
        type Mls = <MemoryStore as Storage>::Mls;

        fn mls(&self) -> &Self::Mls {
            self.inner.mls()
        }

        fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
            self.inner.get(key)
        }

        fn put(&self, key: &str, value: &[u8]) -> Result<(), StorageError> {
            self.inner.put(key, value)
        }

        fn delete(&self, key: &str) -> Result<(), StorageError> {
            self.inner.delete(key)
        }

        fn scan(&self, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, StorageError> {
            self.inner.scan(prefix)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn state_survives_a_reopen_and_the_write_is_atomic() {
            let dir = tempfile::tempdir().unwrap();
            let path = FileStore::path_for(dir.path(), "alice@example.org", "s1");
            let store = FileStore::open(&path).unwrap();
            store.put("a/1", b"secret").unwrap();
            assert!(!path.exists(), "nothing is written before persist");
            store.persist().unwrap();
            store.put("a/2", b"more").unwrap();
            store.persist().unwrap();
            assert!(!path.with_extension("json.tmp").exists());
            drop(store);
            let again = FileStore::open(&path).unwrap();
            assert_eq!(again.get("a/1").unwrap().unwrap(), b"secret");
            assert_eq!(again.scan("a/").unwrap().len(), 2);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = std::fs::metadata(&path).unwrap().permissions().mode();
                assert_eq!(mode & 0o077, 0, "owner only");
            }
        }

        /// A client that is still open must not bring back what the app deleted.
        #[test]
        fn a_stopped_store_writes_nothing_back() {
            let dir = tempfile::tempdir().unwrap();
            let keys = dir.path().join("keys");
            let path = FileStore::path_for(&keys, "alice@example.org", "s1");
            let store = FileStore::open(&path).unwrap();
            store.persist().unwrap();
            store.stopper().stop();
            std::fs::remove_dir_all(&keys).unwrap();
            store.put("a/1", b"secret").unwrap();
            store.persist().unwrap();
            assert!(!keys.exists());
            assert_eq!(store.get("a/1").unwrap().unwrap(), b"secret");
        }

        #[test]
        fn a_sealed_store_holds_no_plaintext_and_needs_its_key() {
            use crate::seal::SealKey;
            let dir = tempfile::tempdir().unwrap();
            let path = FileStore::path_for(dir.path(), "alice@example.org", "s1");
            let key = SealKey::generate();
            let store = FileStore::open_sealed(&path, &key).unwrap();
            store.put("a/1", b"very-secret-bytes").unwrap();
            store.persist().unwrap();
            let raw = std::fs::read(&path).unwrap();
            assert!(crate::seal::is_sealed(&raw));
            assert!(!raw.windows(17).any(|w| w == b"very-secret-bytes"));
            drop(store);
            let again = FileStore::open_sealed(&path, &key).unwrap();
            assert_eq!(again.get("a/1").unwrap().unwrap(), b"very-secret-bytes");
            drop(again);
            assert!(FileStore::open_sealed(&path, &SealKey::generate()).is_err());
            assert!(
                FileStore::open(&path).is_err(),
                "no key, no plaintext fallback"
            );
        }

        #[test]
        fn a_plaintext_store_is_encrypted_when_opened_with_a_key() {
            use crate::seal::SealKey;
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("old.json");
            let old = FileStore::open(&path).unwrap();
            old.put("a/1", b"legacy-secret").unwrap();
            old.persist().unwrap();
            drop(old);
            assert!(!crate::seal::is_sealed(&std::fs::read(&path).unwrap()));
            let key = SealKey::generate();
            let migrated = FileStore::open_sealed(&path, &key).unwrap();
            assert_eq!(migrated.get("a/1").unwrap().unwrap(), b"legacy-secret");
            let raw = std::fs::read(&path).unwrap();
            assert!(
                crate::seal::is_sealed(&raw),
                "rewritten at once, not at the next change"
            );
            assert!(!raw.windows(13).any(|w| w == b"legacy-secret"));
        }

        #[test]
        fn a_state_without_a_change_is_not_written_again() {
            let dir = tempfile::tempdir().unwrap();
            let store = FileStore::open(dir.path().join("x.json")).unwrap();
            store.put("k", b"one").unwrap();
            store.persist().unwrap();
            // Nobody else writes the file, so what is put here shows whether the store did.
            std::fs::write(dir.path().join("x.json"), "mark").unwrap();
            store.persist().unwrap();
            assert_eq!(std::fs::read(dir.path().join("x.json")).unwrap(), b"mark");
            store.put("k", b"two").unwrap();
            store.persist().unwrap();
            assert_ne!(std::fs::read(dir.path().join("x.json")).unwrap(), b"mark");
            std::fs::remove_file(dir.path().join("x.json")).unwrap();
            store.persist().unwrap();
            assert!(dir.path().join("x.json").exists());
        }

        #[test]
        fn one_file_is_open_in_one_store_at_a_time() {
            let dir = tempfile::tempdir().unwrap();
            let path = FileStore::path_for(&dir.path().join("keys"), "alice@example.org", "s1");
            let first = FileStore::open(&path).unwrap();
            first.persist().unwrap();
            let err = FileStore::open(&path).unwrap_err();
            assert!(err.0.contains(FileStore::IN_USE), "{}", err.0);
            // Another device's file is another matter.
            FileStore::open(path.with_file_name("other.json")).unwrap();
            // The lock goes with the store, or with its writing.
            drop(first);
            let second = FileStore::open(&path).unwrap();
            let stop = second.stopper();
            stop.stop();
            let third = FileStore::open(&path).unwrap();
            drop(second);
            assert!(FileStore::open(&path).is_err(), "third still has it");
            // Deleting the device's files takes the lock file along.
            drop(third);
            std::fs::remove_dir_all(dir.path().join("keys")).unwrap();
            FileStore::open(&path).unwrap();
        }

        /// A closed store must not say "stored": what waits for it is not published.
        #[tokio::test]
        async fn a_closed_store_refuses_and_a_stopped_one_stays_silent() {
            let dir = tempfile::tempdir().unwrap();
            let path = FileStore::path_for(&dir.path().join("keys"), "alice@example.org", "s1");
            let store = FileStore::open(&path).unwrap();
            store.persist().unwrap();
            let before = std::fs::read(&path).unwrap();
            store.stopper().close();
            store.put("a/1", b"secret").unwrap();
            assert!(store.persist().is_err());
            assert!(store.saved().await.is_err());
            assert_eq!(std::fs::read(&path).unwrap(), before);
            // It gives up the file, as a stopped one does.
            let next = FileStore::open(&path).unwrap();
            // A sign-out stops silently, and a later close does not change that.
            next.stopper().stop();
            next.stopper().close();
            next.persist().unwrap();
            next.saved().await.unwrap();
        }

        #[test]
        fn only_a_system_without_locks_is_gone_on_without() {
            use std::io::{Error, ErrorKind};
            assert!(no_locks(&Error::from(ErrorKind::Unsupported)));
            #[cfg(target_os = "linux")]
            assert!(no_locks(&Error::from_raw_os_error(37)), "ENOLCK");
            assert!(!no_locks(&Error::from(ErrorKind::PermissionDenied)));
            assert!(!no_locks(&Error::from(ErrorKind::Other)));
        }

        #[test]
        fn device_files_are_named_safely() {
            let p = FileStore::path_for(Path::new("/d"), "a/../b@x.org", "s 1");
            assert_eq!(p, Path::new("/d/a_.._b_x.org__s_1.json"));
        }

        #[test]
        fn a_corrupt_file_is_an_error_not_an_empty_store() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("x.json");
            std::fs::write(&path, b"nope").unwrap();
            assert!(FileStore::open(&path).is_err());
        }
    }
}
