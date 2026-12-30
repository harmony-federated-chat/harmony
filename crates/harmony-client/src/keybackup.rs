// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Private identity key backups on the home server (core §9.8).
//!
//! Core asks home servers to store the actor's past private identity keys, encrypted by the
//! client, so that the actor can migrate later (§9.1, §12). This module encrypts and decrypts
//! the keys ([`seal_identity_key`], [`open_identity_key`]) and talks to the server
//! ([`KeyBackupClient`]).
//!
//! # How this relates to the chat vault
//!
//! The chat vault (chat spec §4.9) backs up *chat* secrets: the MLS history keys. Core §9.8
//! backs up *identity* keys: one per ID-Cert. They are two stores on two routes
//! (`/.p2/harmony-chat/v0/vault`, `/.p2/core/v1/session/keymaterial`) and the server holds
//! no secret of either. They share one root of trust, so users keep one secret: the chat spec
//! (§4.9.1) derives the identity backup key from the vault key,
//! `HKDF-Expand-SHA256(VK, "harmony-chat.v0 identity backup", 32)`, which
//! `harmony_e2ee::E2eeEngine::identity_backup_key` returns. Whoever can open the vault (a passkey
//! with PRF, or the recovery code) can open the identity backups. This module takes that key as
//! a parameter and does not depend on where it comes from, so a client without chat can use any
//! other 32-byte key, for example one derived from a passphrase.
//!
//! The cipher is XChaCha20-Poly1305, the vault's. `keyData` is the unpadded base64url of the
//! 24-byte nonce followed by the ciphertext of the PKCS #8 encoding of the hybrid key. The
//! associated data binds the entry to the actor and the certificate:
//! `"harmony-core.v0 key backup:" || FID || ":" || serial`, so the server cannot hand an entry
//! out for another actor or serial.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use harmony_core::fid::Fid;
use harmony_core::keys::SigningKey;
use harmony_core::services::KeyBackup;
use harmony_e2ee::content::{xchacha_open, xchacha_seal};

/// The name of the encryption scheme, in `encryptionAlgorithms`.
pub const ALGORITHM: &str = "XChaCha20-Poly1305";
const NONCE_LEN: usize = 24;

/// Why a key backup could not be made or opened.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct BackupError(pub String);

fn aad(fid: &Fid, serial: u64) -> Vec<u8> {
    format!("harmony-core.v0 key backup:{fid}:{serial}").into_bytes()
}

/// Encrypts `key`, the private identity key of the ID-Cert `serial` of `fid`, under
/// `backup_key`. `nonce` must be random and never reused with the same key.
///
/// # Errors
///
/// If the key cannot be encoded or encrypted (not expected).
pub fn seal_identity_key(
    backup_key: &[u8; 32],
    fid: &Fid,
    serial: u64,
    key: &SigningKey,
    nonce: [u8; NONCE_LEN],
) -> Result<KeyBackup, BackupError> {
    let plain = key.to_pkcs8_der().map_err(|e| BackupError(e.to_string()))?;
    let ciphertext = xchacha_seal(backup_key, &nonce, &aad(fid, serial), &plain)
        .map_err(|e| BackupError(e.to_string()))?;
    let mut data = nonce.to_vec();
    data.extend_from_slice(&ciphertext);
    Ok(KeyBackup {
        key_data: URL_SAFE_NO_PAD.encode(data),
        serial_number: serial.to_string(),
        encryption_algorithms: vec![ALGORITHM.to_owned()],
    })
}

/// Like [`seal_identity_key`] with a random nonce.
///
/// # Errors
///
/// As [`seal_identity_key`].
pub fn seal_identity_key_random(
    backup_key: &[u8; 32],
    fid: &Fid,
    serial: u64,
    key: &SigningKey,
) -> Result<KeyBackup, BackupError> {
    let mut nonce = [0u8; NONCE_LEN];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
    seal_identity_key(backup_key, fid, serial, key, nonce)
}

/// Decrypts a backup made for `fid`.
///
/// # Errors
///
/// If the entry uses another scheme, was made with another key, for another actor or serial, or
/// was altered.
pub fn open_identity_key(
    backup_key: &[u8; 32],
    fid: &Fid,
    backup: &KeyBackup,
) -> Result<SigningKey, BackupError> {
    if backup.encryption_algorithms.first().map(String::as_str) != Some(ALGORITHM) {
        return Err(BackupError("unsupported encryption scheme".into()));
    }
    let serial = backup.serial().map_err(|e| BackupError(e.to_string()))?;
    let data = URL_SAFE_NO_PAD
        .decode(&backup.key_data)
        .map_err(|_| BackupError("keyData is not base64url".into()))?;
    if data.len() <= NONCE_LEN {
        return Err(BackupError("keyData is too short".into()));
    }
    let (nonce, ciphertext) = data.split_at(NONCE_LEN);
    let plain = xchacha_open(backup_key, nonce, &aad(fid, serial), ciphertext)
        .map_err(|_| BackupError("the backup does not open with this key".into()))?;
    SigningKey::from_pkcs8_der(&plain).map_err(|e| BackupError(e.to_string()))
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::KeyBackupClient;

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use harmony_core::services::KeyBackup;
    use reqwest::Method;

    use crate::login::{Hsat, LoginError, StepUpPrompt};
    use crate::services::authed;

    const PATH: &str = "/.p2/core/v1/session/keymaterial";

    fn ensure(status: u16, body: &[u8]) -> Result<(), LoginError> {
        crate::login::ensure_success(status, body)
    }

    /// The calling actor's key backups on its home server (core §9.8).
    #[derive(Clone, Debug)]
    pub struct KeyBackupClient {
        http: reqwest::Client,
        base: String,
        hsat: Hsat,
    }

    impl KeyBackupClient {
        /// Creates a client for the home server at `server_url`.
        ///
        /// # Errors
        ///
        /// If `server_url` is not an http(s) URL.
        pub fn new(
            http: reqwest::Client,
            server_url: &str,
            hsat: Hsat,
        ) -> Result<Self, LoginError> {
            Ok(Self {
                http,
                base: crate::login::base(server_url)?,
                hsat,
            })
        }

        /// The most key data the server takes in one upload, in bytes.
        ///
        /// # Errors
        ///
        /// If the server does not say.
        pub async fn size_limit(&self) -> Result<usize, LoginError> {
            let response = self
                .http
                .get(format!("{}{PATH}/size", self.base))
                .timeout(crate::rt::REQUEST_LIMIT)
                .send()
                .await?;
            let status = response.status().as_u16();
            let limit = response
                .headers()
                .get("x-max-payload-size")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse().ok());
            ensure(status, &[])?;
            limit.ok_or_else(|| LoginError::Protocol("no X-MAX-PAYLOAD-SIZE header".into()))
        }

        /// Uploads backups; one with the same serial is replaced.
        ///
        /// # Errors
        ///
        /// A refusal by the server (413 over the size limit, 422 for a serial that is not one
        /// of the actor's ID-Certs) and transport errors.
        pub async fn upload(&self, entries: &[KeyBackup]) -> Result<(), LoginError> {
            let body =
                serde_json::to_value(entries).map_err(|e| LoginError::Protocol(e.to_string()))?;
            let (status, bytes) = authed(
                &self.http,
                &self.base,
                &self.hsat,
                Method::POST,
                &format!("{}{PATH}", self.base),
                Some(&body),
                None,
            )
            .await?;
            ensure(status, &bytes)
        }

        /// Downloads the backups of the given certificate serials, or all of them.
        ///
        /// # Errors
        ///
        /// A refusal by the server and transport errors.
        pub async fn download(
            &self,
            serials: Option<&[u64]>,
        ) -> Result<Vec<KeyBackup>, LoginError> {
            let mut url = format!("{}{PATH}", self.base);
            if let Some(serials) = serials {
                url.push_str("?serials=");
                url.push_str(&join(serials));
            }
            let (status, bytes) = authed(
                &self.http,
                &self.base,
                &self.hsat,
                Method::GET,
                &url,
                None,
                None,
            )
            .await?;
            if status == 204 {
                return Ok(Vec::new());
            }
            ensure(status, &bytes)?;
            serde_json::from_slice(&bytes).map_err(|e| LoginError::Protocol(e.to_string()))
        }

        /// Deletes backups. A sensitive action (§6.6): the user confirms through `prompt`.
        ///
        /// # Errors
        ///
        /// A missing or failed confirmation, a refusal by the server and transport errors.
        pub async fn delete(
            &self,
            serials: &[u64],
            prompt: Option<&StepUpPrompt>,
        ) -> Result<(), LoginError> {
            let url = format!("{}{PATH}?serials={}", self.base, join(serials));
            let (status, bytes) = authed(
                &self.http,
                &self.base,
                &self.hsat,
                Method::DELETE,
                &url,
                None,
                prompt,
            )
            .await?;
            ensure(status, &bytes)
        }
    }

    fn join(serials: &[u64]) -> String {
        serials
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",")
    }
}
