// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The `harmony_group` group context extension (`0xF4A1`, §4.2.3).

use harmony_core::canonical_json;
use openmls::prelude::{Extension, Extensions, GroupContext, UnknownExtension};
use serde::{Deserialize, Serialize};

use crate::labels::CTX_GROUP;
use crate::wire::{Group, GroupKind};
use crate::{B64, E2eeError, GROUP_EXTENSION_TYPE};

/// The extension's content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupExt {
    /// Always `harmony-chat.v0.group`.
    pub context: String,
    /// The host's domain.
    pub host: String,
    /// The group kind.
    pub kind: GroupKind,
    /// Community, for `scope`.
    pub community_id: Option<String>,
    /// Scope id, for `scope`.
    pub scope_id: Option<B64>,
    /// DM channel, for `dm`.
    pub channel_id: Option<String>,
    /// The owner, for `personal` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fid: Option<String>,
}

impl GroupExt {
    /// Builds the extension for a group of `kind` on `host`.
    #[must_use]
    pub fn new(
        host: &str,
        kind: GroupKind,
        community_id: Option<String>,
        scope_id: Option<B64>,
        channel_id: Option<String>,
        fid: Option<String>,
    ) -> Self {
        Self {
            context: CTX_GROUP.to_owned(),
            host: host.to_owned(),
            kind,
            community_id,
            scope_id,
            channel_id,
            fid,
        }
    }

    /// Checks the fields allowed for the kind (§4.2.3).
    ///
    /// # Errors
    ///
    /// [`E2eeError::GroupMismatch`] if the shape is wrong.
    pub fn check_shape(&self) -> Result<(), E2eeError> {
        let ok = self.context == CTX_GROUP
            && match self.kind {
                GroupKind::Scope => {
                    self.community_id.is_some()
                        && self.scope_id.is_some()
                        && self.channel_id.is_none()
                        && self.fid.is_none()
                }
                GroupKind::Dm => {
                    self.community_id.is_none()
                        && self.scope_id.is_none()
                        && self.channel_id.is_some()
                        && self.fid.is_none()
                }
                GroupKind::Personal => {
                    self.community_id.is_none()
                        && self.scope_id.is_none()
                        && self.channel_id.is_none()
                        && self.fid.is_some()
                }
            };
        if ok {
            Ok(())
        } else {
            Err(E2eeError::GroupMismatch)
        }
    }

    /// Whether the extension matches the host's group record and the host
    /// the client talks to (§4.2.3).
    #[must_use]
    pub fn matches(&self, host: &str, group: &Group) -> bool {
        self.host == host
            && self.kind == group.kind
            && self.community_id == group.community_id
            && self.scope_id == group.scope_id
            && self.channel_id == group.channel_id
            && self.fid == group.fid
    }

    /// Encodes as an MLS extension (UTF-8 JCS bytes).
    ///
    /// # Errors
    ///
    /// [`E2eeError::Malformed`] if canonicalisation fails.
    pub fn to_extension(&self) -> Result<Extension, E2eeError> {
        Ok(Extension::Unknown(
            GROUP_EXTENSION_TYPE,
            UnknownExtension(canonical_json::to_vec(self)?),
        ))
    }

    /// Reads the extension from a group context's extensions.
    ///
    /// # Errors
    ///
    /// [`E2eeError::GroupMismatch`] if it is missing, malformed or not
    /// canonical.
    pub fn from_extensions(ext: &Extensions<GroupContext>) -> Result<Self, E2eeError> {
        let raw = ext
            .unknown(GROUP_EXTENSION_TYPE)
            .ok_or(E2eeError::GroupMismatch)?;
        canonical_json::verify(&raw.0).map_err(|_| E2eeError::GroupMismatch)?;
        let ext: Self = serde_json::from_slice(&raw.0).map_err(|_| E2eeError::GroupMismatch)?;
        ext.check_shape()?;
        Ok(ext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_extension_json() {
        let e = GroupExt::new(
            "chat.example.org",
            GroupKind::Scope,
            Some("01JE7R2V000000000000000000".into()),
            Some(B64(vec![1, 2])),
            None,
            None,
        );
        e.check_shape().unwrap();
        let json = canonical_json::to_string(&e).unwrap();
        assert_eq!(
            json,
            r#"{"channel_id":null,"community_id":"01JE7R2V000000000000000000","context":"harmony-chat.v0.group","host":"chat.example.org","kind":"scope","scope_id":"AQI"}"#
        );
    }

    #[test]
    fn personal_has_fid_and_nothing_else() {
        let e = GroupExt::new(
            "a.example",
            GroupKind::Personal,
            None,
            None,
            None,
            Some("alice@a.example".into()),
        );
        e.check_shape().unwrap();
        let bad = GroupExt {
            channel_id: Some("x".into()),
            ..e
        };
        assert!(bad.check_shape().is_err());
    }
}
