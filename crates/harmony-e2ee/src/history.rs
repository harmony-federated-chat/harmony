// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! History keys (§4.6).

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::B64;
use crate::group_ext::Home;
use crate::labels::CHANNEL_KEY;

/// A 32-byte secret, zeroized on drop.
pub type Key32 = Zeroizing<[u8; 32]>;

/// `CK(c, g, e) = HKDF-Expand-SHA256(SK(g, e), "harmony-chat.v0 channel" || 0x00 || channel_id, 32)`
/// (§4.6.1).
#[must_use]
pub fn channel_key(scope_key: &[u8; 32], channel_id: &str) -> Key32 {
    let mut info = Vec::with_capacity(CHANNEL_KEY.len() + 1 + channel_id.len());
    info.extend_from_slice(CHANNEL_KEY);
    info.push(0);
    info.extend_from_slice(channel_id.as_bytes());
    expand(scope_key, &info)
}

/// HKDF-Expand-SHA256 with a 32-byte PRK and output.
///
/// # Panics
///
/// Never: both lengths are fixed and valid for SHA-256.
#[must_use]
pub fn expand(prk: &[u8; 32], info: &[u8]) -> Key32 {
    let hk = Hkdf::<Sha256>::from_prk(prk).expect("32 bytes is a valid SHA-256 PRK");
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, out.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

/// Where a stored key came from (§4.6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeySource {
    /// Derived from the MLS exporter by this device.
    Derived,
    /// Received in a `history_share`.
    Shared,
    /// Read from the vault.
    Vault,
    /// Received by `device_sync`.
    DeviceSync,
}

/// A stored history key (§4.6.2).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryKeyEntry {
    /// The group.
    pub group_id: B64,
    /// The epoch.
    pub epoch: u64,
    /// `None`: the entry holds `SK(g, e)`; otherwise `CK(channel_id, g, e)`.
    pub channel_id: Option<String>,
    /// The key.
    pub key: B64,
    /// Where it came from.
    pub source: KeySource,
    /// When it was stored (ms).
    pub added_at: u64,
    /// Where the group lives, with the first key of a group in a vault record (§4.3.9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home: Option<Home>,
}

impl std::fmt::Debug for HistoryKeyEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HistoryKeyEntry")
            .field("group_id", &self.group_id)
            .field("epoch", &self.epoch)
            .field("channel_id", &self.channel_id)
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

impl HistoryKeyEntry {
    /// The key as an array, if it has 32 bytes.
    #[must_use]
    pub fn key32(&self) -> Option<Key32> {
        let arr: [u8; 32] = self.key.as_slice().try_into().ok()?;
        Some(Zeroizing::new(arr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_keys_differ_per_channel_and_match_hkdf() {
        let sk = [7u8; 32];
        let a = channel_key(&sk, "01JE7R5C000000000000000000");
        let b = channel_key(&sk, "01JE7R5C000000000000000001");
        assert_ne!(*a, *b);
        // Same derivation by hand.
        let hk = Hkdf::<Sha256>::from_prk(&sk).unwrap();
        let mut out = [0u8; 32];
        hk.expand(
            b"harmony-chat.v0 channel\x0001JE7R5C000000000000000000",
            &mut out,
        )
        .unwrap();
        assert_eq!(*a, out);
    }
}
