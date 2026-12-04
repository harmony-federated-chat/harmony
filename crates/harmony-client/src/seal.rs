// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Encryption of key material at rest (chat spec §4.6.2). A [`SealKey`] is a random 256-bit
//! key that lives in the operating system's keychain (a [`KeyVault`]); files that hold secrets
//! are written through [`seal`] and read through [`open`]. The cipher is ChaCha20-Poly1305
//! with a random nonce and the file's name as associated data, so a sealed file cannot be
//! swapped for another one unnoticed.

use std::collections::HashMap;
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::RngCore as _;

/// Marks a sealed file: a plaintext JSON file never starts with it.
const MAGIC: &[u8] = b"HSEAL1\n";
const NONCE_LEN: usize = 12;

/// Why sealing or a keychain operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct SealError(pub String);

/// The key that encrypts a profile's files. Debug output hides it.
#[derive(Clone, PartialEq, Eq)]
pub struct SealKey([u8; 32]);

impl std::fmt::Debug for SealKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SealKey(<redacted>)")
    }
}

impl SealKey {
    /// A fresh random key.
    #[must_use]
    pub fn generate() -> Self {
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        Self(key)
    }

    /// The key as text, for storing it in a keychain.
    #[must_use]
    pub fn to_text(&self) -> String {
        STANDARD.encode(self.0)
    }

    /// Parses [`SealKey::to_text`].
    ///
    /// # Errors
    ///
    /// If `text` is not a key.
    pub fn from_text(text: &str) -> Result<Self, SealError> {
        let bytes = STANDARD
            .decode(text.trim())
            .map_err(|e| SealError(format!("the key in the keychain is damaged: {e}")))?;
        <[u8; 32]>::try_from(bytes)
            .map(Self)
            .map_err(|_| SealError("the key in the keychain has the wrong length".into()))
    }
}

/// Whether `data` was written by [`seal`].
#[must_use]
pub fn is_sealed(data: &[u8]) -> bool {
    data.starts_with(MAGIC)
}

/// Encrypts `plaintext` for the file called `context`.
///
/// # Panics
///
/// Never in practice: ChaCha20-Poly1305 encrypts any message that fits in memory.
#[must_use]
pub fn seal(key: &SealKey, context: &str, plaintext: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key.0));
    let mut nonce = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: context.as_bytes(),
            },
        )
        .expect("ChaCha20-Poly1305 encrypts any message");
    let mut out = Vec::with_capacity(MAGIC.len() + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    out
}

/// Decrypts what [`seal`] made for the file called `context`.
///
/// # Errors
///
/// If `data` is not sealed, was sealed with another key, or was changed.
pub fn open(key: &SealKey, context: &str, data: &[u8]) -> Result<Vec<u8>, SealError> {
    let body = data
        .strip_prefix(MAGIC)
        .filter(|b| b.len() > NONCE_LEN)
        .ok_or_else(|| SealError(format!("{context} is not an encrypted file")))?;
    let (nonce, ciphertext) = body.split_at(NONCE_LEN);
    ChaCha20Poly1305::new(Key::from_slice(&key.0))
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: context.as_bytes(),
            },
        )
        .map_err(|_| {
            SealError(format!(
                "{context} cannot be decrypted: the key does not match or the file was changed"
            ))
        })
}

/// A place that keeps small secrets for the user, normally the OS keychain (Secret Service).
pub trait KeyVault: Send + Sync {
    /// The key stored under `account`, if any.
    ///
    /// # Errors
    ///
    /// If the keychain is unavailable or refuses.
    fn get(&self, account: &str) -> Result<Option<SealKey>, SealError>;

    /// Stores `key` under `account`.
    ///
    /// # Errors
    ///
    /// If the keychain is unavailable or refuses.
    fn set(&self, account: &str, key: &SealKey) -> Result<(), SealError>;

    /// Forgets the key of `account`. A key that is not there is not an error.
    ///
    /// # Errors
    ///
    /// If the keychain is unavailable or refuses.
    fn delete(&self, account: &str) -> Result<(), SealError>;
}

/// The key of `account`: the stored one, or a new one that is stored first.
///
/// # Errors
///
/// If the vault fails.
pub fn key_for(vault: &dyn KeyVault, account: &str) -> Result<SealKey, SealError> {
    if let Some(key) = vault.get(account)? {
        return Ok(key);
    }
    let key = SealKey::generate();
    vault.set(account, &key)?;
    Ok(key)
}

/// A vault in memory: a fake keychain for tests, and what a client without keychain can use
/// for a single run.
#[derive(Debug, Default)]
pub struct MemoryVault {
    keys: Mutex<HashMap<String, SealKey>>,
}

impl MemoryVault {
    /// An empty vault.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn keys(&self) -> std::sync::MutexGuard<'_, HashMap<String, SealKey>> {
        self.keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl KeyVault for MemoryVault {
    fn get(&self, account: &str) -> Result<Option<SealKey>, SealError> {
        Ok(self.keys().get(account).cloned())
    }

    fn set(&self, account: &str, key: &SealKey) -> Result<(), SealError> {
        self.keys().insert(account.to_owned(), key.clone());
        Ok(())
    }

    fn delete(&self, account: &str) -> Result<(), SealError> {
        self.keys().remove(account);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_data_opens_only_with_the_key_and_the_file_name() {
        let key = SealKey::generate();
        let sealed = seal(&key, "session.json", b"{\"hsat\":\"secret\"}");
        assert!(is_sealed(&sealed));
        assert!(!sealed.windows(6).any(|w| w == b"secret"));
        assert_eq!(
            open(&key, "session.json", &sealed).unwrap(),
            b"{\"hsat\":\"secret\"}"
        );
        assert!(open(&SealKey::generate(), "session.json", &sealed).is_err());
        assert!(open(&key, "other.json", &sealed).is_err(), "swapped file");
        let mut changed = sealed.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(open(&key, "session.json", &changed).is_err());
        assert!(open(&key, "session.json", b"{}").is_err());
    }

    #[test]
    fn two_seals_of_the_same_data_differ() {
        let key = SealKey::generate();
        assert_ne!(seal(&key, "x", b"same"), seal(&key, "x", b"same"));
    }

    #[test]
    fn keys_survive_their_text_form_and_hide_in_debug() {
        let key = SealKey::generate();
        assert_eq!(SealKey::from_text(&key.to_text()).unwrap(), key);
        assert!(SealKey::from_text("not a key").is_err());
        assert!(SealKey::from_text("AAAA").is_err());
        assert!(!format!("{key:?}").contains(&key.to_text()));
    }

    #[test]
    fn the_vault_hands_out_one_key_per_account() {
        let vault = MemoryVault::new();
        let a = key_for(&vault, "a").unwrap();
        assert_eq!(key_for(&vault, "a").unwrap(), a);
        assert_ne!(key_for(&vault, "b").unwrap(), a);
        vault.delete("a").unwrap();
        assert_ne!(key_for(&vault, "a").unwrap(), a);
    }
}
