// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! MLS application message payloads (§4.6.5).

use harmony_core::canonical_json;
use serde::{Deserialize, Serialize};

use crate::approval::Claim;
use crate::group_ext::Home;
use crate::labels::CTX_APP;
use crate::{B64, E2eeError};

/// Keys per `history_share` or `device_sync` message (§7).
pub const MAX_KEYS_PER_MESSAGE: usize = 1000;
/// Targeted application messages per sender per epoch (§4.6.5).
pub const MAX_TARGETED_PER_EPOCH: u32 = 500;

/// A channel key in a `history_share`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedKey {
    /// The channel.
    pub channel_id: String,
    /// The group.
    pub group_id: B64,
    /// The epoch.
    pub epoch: u64,
    /// `CK(channel_id, group_id, epoch)`.
    pub key: B64,
}

/// A key in a `device_sync` (`channel_id` `null` = scope secret).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncKey {
    /// The group.
    pub group_id: B64,
    /// The epoch.
    pub epoch: u64,
    /// The channel, or `null` for `SK`.
    pub channel_id: Option<String>,
    /// The key.
    pub key: B64,
    /// Where the group lives, with the first key of a group in a message (§4.3.9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home: Option<Home>,
}

/// The vault key in `device_sync` part 0.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultKeyShare {
    /// The vault.
    pub vault_id: String,
    /// `VK`.
    pub key: B64,
}

/// The DM request key (§4.3.8) shared among an actor's devices.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestKeyShare {
    /// The key's ID (ULID).
    pub key_id: String,
    /// The public key.
    pub public: B64,
    /// The private key.
    pub private: B64,
}

/// The typed part of an application message.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AppBody {
    /// Channel keys for a history request.
    HistoryShare {
        /// The request.
        request_id: String,
        /// The keys.
        keys: Vec<SharedKey>,
    },
    /// All keys from another device of the same actor.
    DeviceSync {
        /// Part number from 0.
        part: u32,
        /// Whether this is the last part.
        last: bool,
        /// The vault key (part 0 only).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault: Option<VaultKeyShare>,
        /// The keys.
        keys: Vec<SyncKey>,
        /// The DM request key (part 0 only, §4.3.8).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_key: Option<RequestKeyShare>,
    },
    /// A new DM request key, for the actor's other devices (personal group only, §4.3.8).
    RequestKey {
        /// The key.
        request_key: RequestKeyShare,
    },
    /// The vault key that takes the place of a revoked one, for the actor's other devices
    /// (personal group only, §4.9.4).
    VaultKey {
        /// The vault and its key.
        vault: VaultKeyShare,
    },
    /// Keys of a member's actor, or another's, that were revoked (§4.2.7).
    Revocation(Box<Claim>),
    /// A type of a later version: it is ignored.
    #[serde(other)]
    Unknown,
}

#[derive(Serialize, Deserialize)]
struct Wire {
    context: String,
    #[serde(flatten)]
    body: AppBody,
}

impl AppBody {
    /// UTF-8 JCS bytes with `context` (§4.6.5).
    ///
    /// # Errors
    ///
    /// [`E2eeError::Malformed`] if canonicalisation fails.
    pub fn to_bytes(&self) -> Result<Vec<u8>, E2eeError> {
        let value = serde_json::to_value(Wire {
            context: CTX_APP.to_owned(),
            body: self.clone(),
        })?;
        Ok(canonical_json::to_vec(&value)?)
    }

    /// Parses an application message plaintext.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Malformed`] for a wrong context or
    /// non-canonical JSON.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, E2eeError> {
        canonical_json::verify(bytes)?;
        let w: Wire = serde_json::from_slice(bytes)?;
        if w.context != CTX_APP {
            return Err(E2eeError::malformed("wrong app message context"));
        }
        let n = match &w.body {
            Self::HistoryShare { keys, .. } => keys.len(),
            Self::DeviceSync { keys, .. } => keys.len(),
            Self::RequestKey { .. }
            | Self::VaultKey { .. }
            | Self::Revocation(_)
            | Self::Unknown => 0,
        };
        if n > MAX_KEYS_PER_MESSAGE {
            return Err(E2eeError::Limit("too many keys".into()));
        }
        Ok(w.body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_share_json() {
        let b = AppBody::HistoryShare {
            request_id: "R".into(),
            keys: vec![SharedKey {
                channel_id: "C".into(),
                group_id: B64(vec![1]),
                epoch: 12,
                key: B64(vec![2]),
            }],
        };
        let bytes = b.to_bytes().unwrap();
        assert_eq!(
            std::str::from_utf8(&bytes).unwrap(),
            r#"{"context":"harmony-chat.v0.app","keys":[{"channel_id":"C","epoch":12,"group_id":"AQ","key":"Ag"}],"request_id":"R","type":"history_share"}"#
        );
        assert!(AppBody::from_bytes(&bytes).unwrap() == b);
    }
}
