// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

use serde::{Deserialize, Serialize};

/// The longest `keyData`, in characters.
pub const MAX_KEY_DATA_LEN: usize = 8192;
/// The most `encryptionAlgorithms` of one entry.
pub const MAX_ALGORITHMS: usize = 8;
const MAX_ALGORITHM_LEN: usize = 64;

/// Why a [`KeyBackup`] is not acceptable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeyBackupError {
    /// `keyData` is empty.
    #[error("keyData is empty")]
    EmptyData,
    /// `keyData` is longer than [`MAX_KEY_DATA_LEN`].
    #[error("keyData is longer than {MAX_KEY_DATA_LEN} characters")]
    DataTooLong,
    /// `encryptionAlgorithms` is empty, has more than [`MAX_ALGORITHMS`] entries or an entry is
    /// empty or too long.
    #[error("encryptionAlgorithms must have 1 to {MAX_ALGORITHMS} short names")]
    BadAlgorithms,
    /// The serial number is not a decimal `u64`.
    #[error("serialNumber must be a decimal number")]
    BadSerial,
}

/// The encrypted private identity key of one ID-Cert, as stored by the home server (core §9.8).
///
/// The server cannot read it: `key_data` is opaque to it. The serial number names the ID-Cert the
/// key belongs to; it travels as a decimal string because it can exceed 2^53.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyBackup {
    /// The ciphertext, as printable text (Harmony: unpadded base64url of nonce and ciphertext).
    pub key_data: String,
    /// The serial number of the ID-Cert whose key this is, as a decimal string.
    pub serial_number: String,
    /// The names of the encryption schemes, outermost first.
    pub encryption_algorithms: Vec<String>,
}

impl KeyBackup {
    /// The serial as a number.
    ///
    /// # Errors
    ///
    /// [`KeyBackupError::BadSerial`] if it is not a decimal `u64`.
    pub fn serial(&self) -> Result<u64, KeyBackupError> {
        let s = &self.serial_number;
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(KeyBackupError::BadSerial);
        }
        s.parse().map_err(|_| KeyBackupError::BadSerial)
    }

    /// Checks the shape of the entry. The contents of `key_data` cannot be checked.
    ///
    /// # Errors
    ///
    /// The first problem found.
    pub fn validate(&self) -> Result<(), KeyBackupError> {
        self.serial()?;
        if self.key_data.is_empty() {
            return Err(KeyBackupError::EmptyData);
        }
        if self.key_data.len() > MAX_KEY_DATA_LEN {
            return Err(KeyBackupError::DataTooLong);
        }
        let algs = &self.encryption_algorithms;
        if algs.is_empty()
            || algs.len() > MAX_ALGORITHMS
            || algs
                .iter()
                .any(|a| a.is_empty() || a.len() > MAX_ALGORITHM_LEN)
        {
            return Err(KeyBackupError::BadAlgorithms);
        }
        Ok(())
    }
}
