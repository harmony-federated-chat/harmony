// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The key schedule: sender base keys and KIDs (§6.2), key and salt per KID (RFC 9605 §4.4.2).

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroize;

use crate::{CIPHER_SUITE, SENDER_LABEL};

/// A sender's `base_key` in an epoch: `HKDF-Expand-SHA256(epoch_secret, "harmony-voice.v0
/// sender" || 0x00 || uint32_be(leaf) || connection_id, 32)`.
///
/// # Panics
///
/// Never: every length involved is fixed.
#[must_use]
pub fn base_key(epoch_secret: &[u8; 32], leaf: u32, connection_id: &str) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::from_prk(epoch_secret).expect("32 bytes is a SHA-256 PRK");
    let mut info = Vec::with_capacity(SENDER_LABEL.len() + 5 + connection_id.len());
    info.extend_from_slice(SENDER_LABEL);
    info.push(0);
    info.extend_from_slice(&leaf.to_be_bytes());
    info.extend_from_slice(connection_id.as_bytes());
    let mut out = [0; 32];
    hk.expand(&info, &mut out)
        .expect("32 bytes is a valid HKDF length");
    out
}

/// `KID = leaf * 256 + (epoch mod 256)`.
#[must_use]
pub fn kid(leaf: u32, epoch: u64) -> u64 {
    (u64::from(leaf) << 8) | (epoch & 0xff)
}

/// The leaf and the epoch's low byte of a KID; `None` if the leaf does not fit a `u32`.
#[must_use]
pub fn split_kid(kid: u64) -> Option<(u32, u8)> {
    let leaf = u32::try_from(kid >> 8).ok()?;
    Some((leaf, kid.to_be_bytes()[7]))
}

/// `sframe_key` and `sframe_salt` of one KID.
pub struct KeySalt {
    key: [u8; 16],
    salt: [u8; 12],
}

impl KeySalt {
    /// `derive_key_salt(KID, base_key)` of RFC 9605 §4.4.2 for suite `0x0004`.
    ///
    /// # Panics
    ///
    /// Never: every length involved is fixed.
    #[must_use]
    pub fn derive(kid: u64, base_key: &[u8]) -> Self {
        // An empty HKDF salt is the same HMAC key as the default of zeros.
        let hk = Hkdf::<Sha256>::new(None, base_key);
        let label = |name: &[u8]| {
            let mut l = name.to_vec();
            l.extend_from_slice(&kid.to_be_bytes());
            l.extend_from_slice(&CIPHER_SUITE.to_be_bytes());
            l
        };
        let mut out = Self {
            key: [0; 16],
            salt: [0; 12],
        };
        hk.expand(&label(b"SFrame 1.0 Secret key "), &mut out.key)
            .expect("16 bytes is a valid HKDF length");
        hk.expand(&label(b"SFrame 1.0 Secret salt "), &mut out.salt)
            .expect("12 bytes is a valid HKDF length");
        out
    }

    /// `sframe_key`.
    #[must_use]
    pub fn key(&self) -> &[u8; 16] {
        &self.key
    }

    /// `sframe_salt`.
    #[must_use]
    pub fn salt(&self) -> &[u8; 12] {
        &self.salt
    }
}

impl Drop for KeySalt {
    fn drop(&mut self) {
        self.key.zeroize();
        self.salt.zeroize();
    }
}
