// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Plain serde types matching the HTTP API (§5) and gateway payloads (§6)
//! that carry MLS data. The network layer sends and receives these as JSON;
//! the engine consumes and produces them.

use serde::{Deserialize, Serialize};

use crate::B64;

/// A device: `{ "fid", "session_id" }`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DeviceRef {
    /// The actor.
    pub fid: String,
    /// The session.
    pub session_id: String,
}

impl DeviceRef {
    /// Builds a device reference.
    #[must_use]
    pub fn new(fid: impl Into<String>, session_id: impl Into<String>) -> Self {
        Self {
            fid: fid.into(),
            session_id: session_id.into(),
        }
    }
}

/// Group kinds (§4.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupKind {
    /// Community channels with identical membership.
    Scope,
    /// A DM or group DM.
    Dm,
    /// All devices of one actor.
    Personal,
}

/// `POST /mls/key-packages` body (§5.10.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyPackageUpload {
    /// TLS-serialised `MLSMessage`s of type `key_package`.
    pub key_packages: Vec<B64>,
    /// The last-resort key package, if replaced by this upload.
    pub last_resort: Option<B64>,
}

/// One item of `POST /mls/key-packages/claim`, plus the claimed actor (the
/// response only names the session; the caller knows the FID it asked for).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimedKeyPackage {
    /// The actor the key package was claimed for.
    pub fid: String,
    /// The device.
    pub session_id: String,
    /// The key package.
    pub key_package: B64,
}

/// A group record (§5.10.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    /// MLS group id.
    pub group_id: B64,
    /// Group kind.
    pub kind: GroupKind,
    /// Community, for `scope`.
    pub community_id: Option<String>,
    /// Scope id, for `scope`.
    pub scope_id: Option<B64>,
    /// DM channel, for `dm`.
    pub channel_id: Option<String>,
    /// Owner, for `personal`.
    pub fid: Option<String>,
    /// Current epoch.
    pub epoch: u64,
    /// Whether the group is archived (§4.3.6).
    #[serde(default)]
    pub archived: bool,
    /// Creation time (ms).
    #[serde(default)]
    pub created_at: u64,
}

/// `POST /mls/groups` body (§5.10.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateGroupRequest {
    /// The new group's id (16 random bytes).
    pub group_id: B64,
    /// The lease from `mls.group_needed`.
    pub lease_id: String,
    /// The epoch-0 `GroupInfo` (`MLSMessage`).
    pub group_info: B64,
}

/// `GET /mls/groups/{gid}/group-info` response (§5.10.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupInfoResponse {
    /// The group's current epoch.
    pub epoch: u64,
    /// The `GroupInfo` (`MLSMessage`), with the ratchet tree.
    pub group_info: B64,
}

/// Why a commit was made (§5.10.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommitKind {
    /// Under a lease (§4.4.3).
    Reconcile,
    /// External join (§4.4.5).
    ExternalJoin,
    /// External rejoin after lost state (§4.4.7).
    Resync,
    /// Self update without a lease.
    Update,
}

/// `POST /mls/groups/{gid}/commits` body (§5.10.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitRequest {
    /// The group (not part of the body; the route's `{gid}`).
    #[serde(skip)]
    pub group_id: B64,
    /// The epoch the commit was made in.
    pub epoch: u64,
    /// Why.
    pub kind: CommitKind,
    /// The lease, required for `reconcile`.
    pub lease_id: Option<String>,
    /// The commit (`MLSMessage` `PublicMessage`).
    pub commit: B64,
    /// `GroupInfo` for the new epoch, with the ratchet tree.
    pub group_info: B64,
    /// Welcome for added members.
    pub welcome: Option<B64>,
}

/// One accepted commit, from `GET /mls/groups/{gid}/commits` or the
/// `mls.commit` event (§5.10.3, §6.3.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitEvent {
    /// The group.
    pub group_id: B64,
    /// The epoch the commit creates.
    pub epoch: u64,
    /// The commit (`MLSMessage`).
    pub commit: B64,
    /// The committing device, if known.
    #[serde(default)]
    pub sender: Option<DeviceRef>,
    /// Why it was made, if known.
    #[serde(default)]
    pub kind: Option<CommitKind>,
}

/// `mls.welcome` event / `GET /mls/welcomes` item (§6.3.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WelcomeItem {
    /// Welcome id (to delete it).
    pub id: String,
    /// The group.
    pub group_id: B64,
    /// The epoch it welcomes into.
    pub epoch: u64,
    /// The Welcome (`MLSMessage`).
    pub welcome: B64,
}

/// One `fulfills` entry of an [`AppMessageRequest`] (§5.10.3).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FulfillEntry {
    /// The channel.
    pub channel_id: String,
    /// The group.
    pub group_id: B64,
    /// The epoch.
    pub epoch: u64,
}

/// `POST /mls/groups/{gid}/messages` body (§5.10.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppMessageRequest {
    /// The group (the route's `{gid}`).
    #[serde(skip)]
    pub group_id: B64,
    /// The epoch the message was encrypted in.
    pub epoch: u64,
    /// The `PrivateMessage` (`MLSMessage`).
    pub message: B64,
    /// Target devices.
    pub recipients: Vec<DeviceRef>,
    /// For `history_share`: the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_request_id: Option<String>,
    /// For `history_share`: the entries covered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fulfills: Option<Vec<FulfillEntry>>,
}

/// A delivered application message (`mls.app_message`, `GET /mls/messages`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppMessage {
    /// Message id (to acknowledge it).
    pub id: String,
    /// The group.
    pub group_id: B64,
    /// The epoch.
    pub epoch: u64,
    /// The sender as the host saw it.
    pub sender: DeviceRef,
    /// The `PrivateMessage` (`MLSMessage`).
    pub message: B64,
}

/// A device to remove in a lease (§6.3.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveEntry {
    /// The leaf.
    pub leaf_index: u32,
    /// Its actor.
    pub fid: String,
    /// Its session.
    pub session_id: String,
}

/// `mls.reconcile` (§6.3.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileLease {
    /// The lease.
    pub lease_id: String,
    /// The group.
    pub group_id: B64,
    /// The epoch the commit must be made in.
    pub epoch: u64,
    /// Lease expiry (ms).
    pub expires_at: u64,
    /// Devices to add.
    pub add: Vec<DeviceRef>,
    /// Leaves to remove.
    pub remove: Vec<RemoveEntry>,
    /// Whether to rotate keys with an empty commit (§4.4.8).
    pub rotate: bool,
}

/// `mls.group_needed` (§6.3.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupNeeded {
    /// The lease.
    pub lease_id: String,
    /// The group kind.
    pub kind: GroupKind,
    /// Community, for `scope`.
    pub community_id: Option<String>,
    /// Scope id, for `scope`.
    pub scope_id: Option<B64>,
    /// DM channel, for `dm`.
    pub channel_id: Option<String>,
    /// Lease expiry (ms).
    pub expires_at: u64,
}

/// A `(group_id, epoch)` pair.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EpochRef {
    /// The group.
    pub group_id: B64,
    /// The epoch.
    pub epoch: u64,
}

/// `GET /channels/{cid}/key-epochs` item (§5.9.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyEpoch {
    /// The group.
    pub group_id: B64,
    /// The epoch.
    pub epoch: u64,
    /// First message in that epoch.
    #[serde(default)]
    pub first_message_id: Option<String>,
    /// Last message in that epoch.
    #[serde(default)]
    pub last_message_id: Option<String>,
    /// Number of messages.
    #[serde(default)]
    pub count: u64,
}

/// `POST /history/requests` body (§5.10.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryRequestBody {
    /// The channel.
    pub channel_id: String,
    /// Up to 1000 entries.
    pub entries: Vec<EpochRef>,
}

/// `history.request` event (§6.3.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryRequestEvent {
    /// The request.
    pub request_id: String,
    /// Who asked.
    pub requester: DeviceRef,
    /// The channel.
    pub channel_id: String,
    /// The current group to reply in.
    pub group_id: B64,
    /// The wanted keys.
    pub entries: Vec<EpochRef>,
}

/// The vault as returned by `GET /vault` (§5.14).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultInfo {
    /// The vault.
    pub vault_id: String,
    /// Its wrappers.
    pub wrappers: Vec<crate::vault::Wrapper>,
    /// Number of records.
    #[serde(default)]
    pub record_count: u64,
}

/// `PATCH /me/devices/{session_id}` body (§5.10.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSettings {
    /// Keeper flag (§4.6.6).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keeper: Option<bool>,
    /// Client hint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_hint: Option<String>,
}
