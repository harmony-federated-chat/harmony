// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The `harmony_group` group context extension (`0xF4A1`, §4.2.3).

use std::collections::BTreeSet;

use harmony_core::canonical_json;
use openmls::prelude::{Extension, Extensions, GroupContext, UnknownExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::labels::{CTX_GROUP, CTX_SCOPE};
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

/// The `VIEW_CHANNEL` permission bit (§2.5.1).
const VIEW_CHANNEL: u64 = 1;

/// The scope id of a channel (§4.3.2) from its effective overwrites: `(type, id, allow, deny)`.
/// The host and its clients compute it alike, so a host cannot name another scope's group for a
/// channel without showing other permissions for it.
///
/// # Panics
///
/// Never: the object is always canonicalizable.
#[must_use]
pub fn scope_id<'a>(
    community_id: &str,
    overwrites: impl IntoIterator<Item = (&'a str, &'a str, u64, u64)>,
) -> B64 {
    let mut view: Vec<(&str, &str, &str)> = Vec::new();
    for (kind, id, allow, deny) in overwrites {
        if allow & VIEW_CHANNEL != 0 {
            view.push((kind, id, "allow"));
        }
        if deny & VIEW_CHANNEL != 0 {
            view.push((kind, id, "deny"));
        }
    }
    view.sort_unstable();
    let view: Vec<serde_json::Value> = view
        .into_iter()
        .map(|(kind, id, effect)| serde_json::json!({ "type": kind, "id": id, "effect": effect }))
        .collect();
    let object = serde_json::json!({
        "context": CTX_SCOPE,
        "community_id": community_id,
        "view": view,
    });
    let bytes = canonical_json::to_vec(&object).expect("JSON is canonicalizable");
    B64(Sha256::digest(bytes).to_vec())
}

/// What the group of a channel has to be (§4.3.9). Made from what the client knows about the
/// channel, never from the group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelGroup {
    /// The host the channel is on.
    pub host: String,
    /// The channel.
    pub channel_id: String,
    /// The community and [`scope_id`] of a community's channel; `None` for a DM.
    pub scope: Option<(String, B64)>,
    /// The people in a DM; empty for a community's channel.
    pub participants: BTreeSet<String>,
    /// Whether that is a one-to-one DM, whose people never change.
    pub fixed: bool,
}

impl ChannelGroup {
    /// The group of a DM between `participants`; `fixed` for a one-to-one DM.
    #[must_use]
    pub fn dm(
        host: &str,
        channel_id: &str,
        participants: impl IntoIterator<Item = String>,
        fixed: bool,
    ) -> Self {
        Self {
            host: host.to_owned(),
            channel_id: channel_id.to_owned(),
            scope: None,
            participants: participants.into_iter().collect(),
            fixed,
        }
    }

    /// The group of a community's channel.
    #[must_use]
    pub fn scope(host: &str, channel_id: &str, community_id: &str, scope_id: B64) -> Self {
        Self {
            host: host.to_owned(),
            channel_id: channel_id.to_owned(),
            scope: Some((community_id.to_owned(), scope_id)),
            participants: BTreeSet::new(),
            fixed: false,
        }
    }

    /// Whether a group with this extension is the channel's.
    #[must_use]
    pub fn fits(&self, ext: &GroupExt) -> bool {
        ext.check_shape().is_ok()
            && ext.host == self.host
            && match &self.scope {
                None => {
                    ext.kind == GroupKind::Dm
                        && ext.channel_id.as_deref() == Some(self.channel_id.as_str())
                }
                Some((community, scope)) => {
                    ext.kind == GroupKind::Scope
                        && ext.community_id.as_ref() == Some(community)
                        && ext.scope_id.as_ref() == Some(scope)
                }
            }
    }

    pub(crate) fn home(&self) -> Home {
        let community_id = self.scope.as_ref().map(|(c, _)| c.clone());
        Home {
            host: self.host.clone(),
            channel_id: community_id.is_none().then(|| self.channel_id.clone()),
            community_id,
        }
    }
}

/// Where a group or channel lives, for good: the host, and the community or DM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Home {
    /// The host's domain.
    pub host: String,
    /// The community of a scope group or channel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub community_id: Option<String>,
    /// The DM channel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
}

impl Home {
    pub(crate) fn of(ext: &GroupExt) -> Self {
        Self {
            host: ext.host.clone(),
            community_id: ext.community_id.clone(),
            channel_id: ext.channel_id.clone(),
        }
    }

    /// Whether `channel` can be a channel of this home.
    pub(crate) fn may_hold(&self, channel: &str) -> bool {
        self.community_id.is_some() || self.channel_id.as_deref() == Some(channel)
    }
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
