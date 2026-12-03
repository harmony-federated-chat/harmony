// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Persistence of the encryption engine. The engine writes into a [`Storage`]; the chat client
//! calls [`Persist::persist`] after every operation that changed it.

use harmony_e2ee::{MemoryStore, Storage, StorageError};

/// A storage that can write itself out.
pub trait Persist {
    /// Writes the current state to durable storage. A no-op for memory-only stores.
    ///
    /// # Errors
    ///
    /// If the write fails.
    fn persist(&self) -> Result<(), StorageError>;
}

impl Persist for MemoryStore {
    fn persist(&self) -> Result<(), StorageError> {
        Ok(())
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use file::FileStore;

#[cfg(not(target_arch = "wasm32"))]
mod file {
    use std::path::{Path, PathBuf};

    use super::{MemoryStore, Persist, Storage, StorageError};

    /// A file-backed store: one JSON file per device below a data directory, replaced
    /// atomically (write to a temporary file, then rename) on every [`Persist::persist`].
    ///
    /// The file holds secrets (identity key, history keys). It is created readable by the
    /// owner only. Encryption at rest with an OS-keychain key is not done yet.
    #[derive(Debug)]
    pub struct FileStore {
        path: PathBuf,
        inner: MemoryStore,
    }

    impl FileStore {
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
            let path = path.into();
            let inner = match std::fs::read(&path) {
                Ok(bytes) => MemoryStore::import(&bytes)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => MemoryStore::new(),
                Err(e) => return Err(StorageError(format!("{}: {e}", path.display()))),
            };
            Ok(Self { path, inner })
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
            let io = |e: std::io::Error| StorageError(format!("{}: {e}", self.path.display()));
            let bytes = self.inner.export()?;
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
