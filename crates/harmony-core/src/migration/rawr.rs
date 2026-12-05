// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Resource addressing with relative roots (core §12.6).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Where a server serves its resources: `<server_url>` followed by this and the resource ID.
pub const RESOURCE_PATH: &str = "/.p2/core/resource";

/// The longest resource ID, with its optional extension.
const MAX_ID_LEN: usize = 100;

/// `hex(SHA-256(nonce || SHA-256(content)))` (core §12.6: hash the resource, join the hash to a
/// strong nonce and hash that). The nonce makes the identifier unique even for equal content.
#[must_use]
pub fn resource_id(nonce: &[u8], content: &[u8]) -> ResourceId {
    let inner = Sha256::digest(content);
    let mut outer = Sha256::new();
    outer.update(nonce);
    outer.update(inner);
    ResourceId(crate::encoding::hex_encode(&outer.finalize()))
}

/// A resource identifier: letters, digits, `-`, `_` and `.` only, so it is also a safe file name
/// in the export's `rawr` folder (an extension is appended if the server knows one).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ResourceId(String);

impl ResourceId {
    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::str::FromStr for ResourceId {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let ok = !s.is_empty()
            && s.len() <= MAX_ID_LEN
            && !s.starts_with('.')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err("not a resource ID".into())
        }
    }
}

impl TryFrom<String> for ResourceId {
    type Error = String;

    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

impl From<ResourceId> for String {
    fn from(id: ResourceId) -> Self {
        id.0
    }
}

/// Who may read a resource (core §12.6, `access_properties.p2al` of §12.7). Entries are FIDs
/// (`user@example.com`) or instance domains (`example.com`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessProperties {
    /// Private resources are readable only by their uploader and the allow list.
    #[serde(default)]
    pub private: bool,
    /// Actors and instances that may read a private resource.
    #[serde(default)]
    pub allowlist: Vec<String>,
    /// Actors and instances that may not read it, private or not. Wins over the allow list.
    #[serde(default)]
    pub denylist: Vec<String>,
}

impl AccessProperties {
    /// Whether the actor `fid` of server `domain` may read the resource. The uploader's own
    /// access is for the caller to grant first.
    #[must_use]
    pub fn allows(&self, fid: &str, domain: &str) -> bool {
        let listed = |list: &[String]| {
            list.iter()
                .any(|e| e.eq_ignore_ascii_case(fid) || e.eq_ignore_ascii_case(domain))
        };
        if listed(&self.denylist) {
            return false;
        }
        !self.private || listed(&self.allowlist)
    }
}
