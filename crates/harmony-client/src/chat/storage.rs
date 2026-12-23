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
pub use file::{FileStore, FileStoreStop};

#[cfg(not(target_arch = "wasm32"))]
mod file {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, MutexGuard};

    use harmony_e2ee::Storage;

    use super::{MemoryStore, Persist, StorageError};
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
        stopped: Arc<Mutex<bool>>,
    }

    /// Ends the writing of a [`FileStore`] that a client still holds, so that the file can be
    /// deleted for good ([`FileStore::stopper`]).
    #[derive(Debug, Clone)]
    pub struct FileStoreStop(Arc<Mutex<bool>>);

    impl FileStoreStop {
        /// Nothing is written any more once this returns; the store goes on in memory.
        pub fn stop(&self) {
            *lock(&self.0) = true;
        }
    }

    fn lock(stopped: &Mutex<bool>) -> MutexGuard<'_, bool> {
        stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    impl FileStore {
        /// What ends the writing of this store later.
        #[must_use]
        pub fn stopper(&self) -> FileStoreStop {
            FileStoreStop(Arc::clone(&self.stopped))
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
        ///
        /// # Errors
        ///
        /// If the file exists but cannot be read or parsed.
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
                stopped: Arc::default(),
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
            let stopped = lock(&self.stopped);
            if *stopped {
                return Ok(());
            }
            let io = |e: std::io::Error| StorageError(format!("{}: {e}", self.path.display()));
            let mut bytes = self.inner.export()?;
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
            std::fs::rename(&tmp, &self.path).map_err(io)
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
            let again = FileStore::open_sealed(&path, &key).unwrap();
            assert_eq!(again.get("a/1").unwrap().unwrap(), b"very-secret-bytes");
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
