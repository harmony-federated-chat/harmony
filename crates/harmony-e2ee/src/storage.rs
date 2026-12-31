// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Persistence: openmls' storage provider plus the engine's own records.
//!
//! Records hold secrets (identity key, history keys, vault key). A
//! persistent implementation MUST encrypt them at rest with the device's
//! local storage key (§4.6.2); [`MemoryStore`] leaves that to whoever
//! persists its export.

use std::collections::{BTreeMap, HashMap};
use std::sync::RwLock;

use base64::display::Base64Display;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use openmls_memory_storage::MemoryStorage;
use openmls_traits::storage::{CURRENT_VERSION, StorageProvider};
use serde::{Deserialize, Serialize, Serializer};

use crate::B64;

/// A storage backend failure.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct StorageError(pub String);

/// Everything the engine persists.
///
/// Records are opaque bytes under string keys; keys use `/`-separated
/// namespaces so a backend can list by prefix.
pub trait Storage {
    /// The openmls storage provider.
    type Mls: StorageProvider<CURRENT_VERSION>;

    /// The openmls storage provider.
    fn mls(&self) -> &Self::Mls;

    /// Reads a record.
    ///
    /// # Errors
    ///
    /// On backend failure.
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError>;

    /// Writes a record.
    ///
    /// # Errors
    ///
    /// On backend failure.
    fn put(&self, key: &str, value: &[u8]) -> Result<(), StorageError>;

    /// Deletes a record (no error if absent).
    ///
    /// # Errors
    ///
    /// On backend failure.
    fn delete(&self, key: &str) -> Result<(), StorageError>;

    /// Lists records whose key starts with `prefix`, in key order.
    ///
    /// # Errors
    ///
    /// On backend failure.
    fn scan(&self, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, StorageError>;
}

/// In-memory storage. [`MemoryStore::export`] and [`MemoryStore::import`]
/// turn the whole state into bytes and back.
#[derive(Debug, Default)]
pub struct MemoryStore {
    mls: MemoryStorage,
    records: RwLock<BTreeMap<String, Vec<u8>>>,
}

#[derive(Deserialize)]
struct Snapshot {
    mls: Vec<(B64, B64)>,
    records: Vec<(String, B64)>,
}

/// [`Snapshot`] of a state that stays where it is.
#[derive(Serialize)]
struct Borrowed<'a> {
    mls: Vec<(B64Ref<'a>, B64Ref<'a>)>,
    records: Vec<(&'a str, B64Ref<'a>)>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct B64Ref<'a>(&'a [u8]);

impl Serialize for B64Ref<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&Base64Display::new(self.0, &URL_SAFE_NO_PAD))
    }
}

fn poisoned<T>(_: T) -> StorageError {
    StorageError("lock poisoned".into())
}

impl MemoryStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Serialises the whole state (JSON).
    ///
    /// # Errors
    ///
    /// If a lock is poisoned.
    pub fn export(&self) -> Result<Vec<u8>, StorageError> {
        let mls = self.mls.values.read().map_err(poisoned)?;
        let mut mls: Vec<_> = mls.iter().map(|(k, v)| (B64Ref(k), B64Ref(v))).collect();
        mls.sort_unstable();
        let records = self.records.read().map_err(poisoned)?;
        let records: Vec<_> = (records.iter())
            .map(|(k, v)| (k.as_str(), B64Ref(v)))
            .collect();
        // The text is a third longer than the bytes; growing it would copy it several times.
        let raw: usize = (mls.iter().map(|(k, v)| k.0.len() + v.0.len()))
            .chain(records.iter().map(|(k, v)| k.len() + v.0.len()))
            .map(|n| n / 3 * 4 + 16)
            .sum();
        let mut out = Vec::with_capacity(raw + 64);
        serde_json::to_writer(&mut out, &Borrowed { mls, records })
            .map_err(|e| StorageError(e.to_string()))?;
        Ok(out)
    }

    /// Restores a state written by [`MemoryStore::export`].
    ///
    /// # Errors
    ///
    /// If the bytes are not a valid export.
    pub fn import(bytes: &[u8]) -> Result<Self, StorageError> {
        let s: Snapshot = serde_json::from_slice(bytes).map_err(|e| StorageError(e.to_string()))?;
        let mls: HashMap<Vec<u8>, Vec<u8>> = s.mls.into_iter().map(|(k, v)| (k.0, v.0)).collect();
        let store = Self::default();
        *store.mls.values.write().map_err(poisoned)? = mls;
        *store.records.write().map_err(poisoned)? =
            s.records.into_iter().map(|(k, v)| (k, v.0)).collect();
        Ok(store)
    }
}

impl Storage for MemoryStore {
    type Mls = MemoryStorage;

    fn mls(&self) -> &MemoryStorage {
        &self.mls
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(self.records.read().map_err(poisoned)?.get(key).cloned())
    }

    fn put(&self, key: &str, value: &[u8]) -> Result<(), StorageError> {
        self.records
            .write()
            .map_err(poisoned)?
            .insert(key.to_owned(), value.to_vec());
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<(), StorageError> {
        self.records.write().map_err(poisoned)?.remove(key);
        Ok(())
    }

    fn scan(&self, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, StorageError> {
        Ok(self
            .records
            .read()
            .map_err(poisoned)?
            .range(prefix.to_owned()..)
            .take_while(|(k, _)| k.starts_with(prefix))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_import_round_trip() {
        let s = MemoryStore::new();
        s.put("a/1", b"x").unwrap();
        s.put("a/2", b"y").unwrap();
        s.put("b/1", b"z").unwrap();
        s.mls.values.write().unwrap().insert(vec![1], vec![2]);
        let t = MemoryStore::import(&s.export().unwrap()).unwrap();
        assert_eq!(t.scan("a/").unwrap().len(), 2);
        assert_eq!(t.get("b/1").unwrap().unwrap(), b"z");
        assert_eq!(
            t.mls.values.read().unwrap().get(&vec![1]).unwrap(),
            &vec![2]
        );
        t.delete("a/1").unwrap();
        assert_eq!(t.scan("a/").unwrap().len(), 1);
    }
}
