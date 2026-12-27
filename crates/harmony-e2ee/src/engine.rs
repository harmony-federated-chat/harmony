// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The high-level engine: one per device. Its methods follow the user-level
//! flows of Appendix A. Every method takes and returns plain data; the
//! network layer sends and receives it.

use harmony_core::certs::IdCert;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use harmony_core::keys::{Ed25519Key, SigningKey, VerifyingKey};
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::{
    Capabilities, CredentialType, CredentialWithKey, Extension, ExtensionType, Extensions, GroupId,
    KeyPackage, KeyPackageBundle, KeyPackageIn, KeyPackageRef, LeafNode, LeafNodeIndex,
    LeafNodeParameters, Lifetime, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig,
    MlsMessageBodyIn, MlsMessageIn, MlsMessageOut, OpenMlsRand, PURE_PLAINTEXT_WIRE_FORMAT_POLICY,
    ProcessedMessageContent, ProposalType, ProtocolMessage, ProtocolVersion,
    RequiredCapabilitiesExtension, Sender, SenderRatchetConfiguration, StagedWelcome, Welcome,
};
use openmls_libcrux_crypto::CryptoProvider;
use openmls_traits::storage::StorageProvider as _;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::app_message::{
    AppBody, MAX_KEYS_PER_MESSAGE, MAX_TARGETED_PER_EPOCH, RequestKeyShare, SharedKey, SyncKey,
    VaultKeyShare,
};
use crate::approval::{
    ApprovalKind, ApprovalSet, ApprovalStatement, Claim, MAX_AHEAD_MS, Revocation, Statements,
    View, last_root, too_far_ahead, vault_approver_key,
};
use crate::attachment::{FileKey, encrypt_file};
use crate::content::{
    Emoji, Envelope, EnvelopeKind, Evidence, MentionHints, Payload, SignedContent, open_content,
    reaction_tag, seal_content,
};
use crate::credential::{DeviceId, HarmonyCredential};
use crate::dm_request::{
    KEPT_KEYS, RequestDraft, RequestKeyPair, RequestKeyStatement, RequestPayload, SealedRequest,
};
use crate::group_ext::{ChannelGroup, GroupExt, Home};
use crate::history::{HistoryKeyEntry, Key32, KeySource, channel_key};
use crate::labels::{CTX_CONTENT, EXPORTER_HISTORY};
use crate::provider::{MlsSigner, Provider};
use crate::resolver::{CertResolver, Clock, Lookup};
use crate::signing::serial_to_uint64s;
use crate::storage::Storage;
use crate::ulid::ulid;
use crate::vault::{self, Record, Wrapper, WrapperKind};
use crate::wire::{
    AppMessage, AppMessageRequest, ClaimedKeyPackage, CommitEvent, CommitKind, CommitRequest,
    CreateGroupRequest, DeviceRef, FulfillEntry, Group, GroupInfoResponse, GroupKind, GroupNeeded,
    HistoryRequestEvent, KeyPackageUpload, ReconcileLease, VaultInfo, WelcomeItem,
};
use crate::{B64, CIPHERSUITE, CREDENTIAL_TYPE, E2eeError, GROUP_EXTENSION_TYPE};

mod backup;
#[cfg(test)]
mod backup_tests;
mod channel;
#[cfg(test)]
mod hostile_tests;
mod keys;
mod people;
#[cfg(test)]
mod revocation_tests;
mod revoke;
#[cfg(test)]
mod revoke_tests;
mod sender;
#[cfg(test)]
mod sender_tests;
mod told;
mod trust;
pub use backup::OldVaultRead;
pub use channel::ParticipantChange;
use keys::{FailedKeys, StoredKey, Unopened};
pub use revoke::{ApprovedDevice, DeviceTrace, OwedRevocation, Revoke, RevokedHere};
pub use sender::{SenderState, Signer};
pub use trust::{Held, HoldReason};
use trust::{HeldLeaf, KNOWN_NOTED};

/// Maximum key package lifetime (§4.2.5).
const KEY_PACKAGE_LIFETIME_S: u64 = 30 * 24 * 3600;
/// How long an MLS signer that no group uses is kept: its key packages run out after their
/// lifetime, and a Welcome for one may be read much later.
const SIGNER_KEPT_MS: u64 = (KEY_PACKAGE_LIFETIME_S + 60 * 24 * 3600) * 1000;
/// Since when a signer is unused.
const SIGNER_UNUSED_PREFIX: &str = "signer-unused/";
/// Clock margin for `not_before` of leaf lifetimes.
const LIFETIME_MARGIN_S: u64 = 3600;
/// Entries per history request (§7).
const MAX_HISTORY_ENTRIES: usize = 1000;

const DEVICE_KEY: &str = "device";
const VAULT_KEY: &str = "vault";
const REQUEST_KEY_PREFIX: &str = "reqkey/";
/// The id of the current DM request key, if it is not just the newest.
const CURRENT_REQUEST_KEY: &str = "reqkey-current";

// ---------------------------------------------------------------------------
// Public result types

/// A member leaf of a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMember {
    /// Leaf index.
    pub leaf_index: u32,
    /// The device named by the leaf's credential, if it parses.
    pub device: Option<DeviceRef>,
    /// The leaf's MLS signature key.
    pub signature_key: B64,
}

/// A room's SFrame epoch secret (harmony-voice §6.2).
#[derive(Clone, PartialEq, Eq)]
pub struct MediaSecret {
    /// The group's epoch.
    pub epoch: u64,
    /// `MLS-Exporter("harmony-voice.v0 sframe", channel_id, 32)`.
    pub secret: [u8; 32],
    /// This device's leaf.
    pub own_leaf: u32,
}

impl std::fmt::Debug for MediaSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaSecret")
            .field("epoch", &self.epoch)
            .field("own_leaf", &self.own_leaf)
            .finish_non_exhaustive()
    }
}

/// Where this device stands in its actor's approval tree (§4.2.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalStatus {
    /// The actor has no root yet: this is its first device, or none was migrated.
    NoRoot,
    /// Approved: the device may receive key material.
    Approved,
    /// Not approved yet: waiting for another device, the recovery code or the passkey.
    Waiting,
}

/// Result of [`E2eeEngine::reconcile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileOutcome {
    /// The commit to upload, or `None` if there was nothing to do.
    pub commit: Option<CommitRequest>,
    /// Lease adds that were skipped (no or invalid key package); they join
    /// by external commit later.
    pub skipped: Vec<DeviceRef>,
}

/// Result of processing or merging a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitOutcome {
    /// The commit was applied; the group is at `epoch`.
    Applied {
        /// The new epoch.
        epoch: u64,
        /// This device was removed by the commit.
        removed: bool,
        /// Messages to send now (`device_sync` to new own devices, §4.5).
        outgoing: Vec<AppMessageRequest>,
    },
    /// A standalone proposal was stored for the next commit.
    ProposalStored,
    /// Already applied (duplicate delivery or the echo of an own commit
    /// that was merged already).
    Duplicate,
    /// Commits are missing: fetch them after epoch `have` first (§4.4.1).
    PendingEpoch {
        /// The device's current epoch.
        have: u64,
    },
    /// This device is not a member of the group.
    NotMember,
}

/// Result of joining by Welcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Joined {
    /// The group.
    pub group_id: B64,
    /// The epoch joined at.
    pub epoch: u64,
    /// Whether this device was a member already (duplicate Welcome).
    pub already_member: bool,
}

/// Result of [`E2eeEngine::process_app_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppMessageOutcome {
    /// Keys from a `history_share` were stored (unconfirmed until used).
    HistoryShare {
        /// The request it answers.
        request_id: String,
        /// Number of keys stored.
        stored: usize,
    },
    /// Keys from a `device_sync` were stored.
    DeviceSync {
        /// Number of keys stored.
        stored: usize,
        /// Whether the vault key came with it.
        vault_key: bool,
    },
    /// A new DM request key from another device of the actor was stored (§4.3.8).
    RequestKey {
        /// Whether it replaced the current key.
        adopted: bool,
    },
    /// Another device of the actor offers a new vault key (§4.9.4).
    VaultKey {
        /// Whether it is not known yet; [`E2eeEngine::settle_vault`] takes it.
        new: bool,
    },
    /// Keys of an actor were revoked, says a member (§4.2.7).
    Revocation {
        /// The actor.
        fid: String,
        /// Whether devices are not trusted until the actor's provider has answered.
        doubted: bool,
    },
    /// The message is for a newer epoch; catch up on commits first.
    PendingEpoch,
    /// Dropped: duplicate, too old, or not decryptable (it is never shown).
    Ignored,
}

/// How an envelope's signatures were evaluated (core §9.5.3, §4.8.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verification {
    /// The author's certificate is valid now.
    CurrentVerified,
    /// The certificate was valid when the message was sent but has expired.
    HistoricallyVerified,
    /// The session was revoked after the message was sent.
    RevokedAfter,
    /// Whether the author approved the device is not known yet (§4.8.3). Not verified.
    ApprovalPending,
    /// The same, and the author's provider has not answered for a minute. The client says so, not
    /// the engine.
    ApprovalUnanswered,
    /// The author had not approved the device when it sent this. Not verified.
    Unapproved,
}

impl Verification {
    /// What the message says about its device, if two envelopes make it up: the message and its
    /// last edit.
    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        const fn rank(v: Verification) -> u8 {
            match v {
                Verification::Unapproved => 3,
                Verification::ApprovalUnanswered => 2,
                Verification::ApprovalPending => 1,
                _ => 0,
            }
        }
        if rank(other) > rank(self) {
            other
        } else {
            self
        }
    }
}

/// Decrypted and verified content.
#[derive(Debug, Clone, PartialEq)]
pub struct ReadyContent {
    /// The verified payload.
    pub payload: Payload,
    /// The plaintext bytes without padding (report evidence, §4.11).
    pub plaintext: Vec<u8>,
    /// The verification state.
    pub verification: Verification,
    /// What the certificate alone says: `verification` if the author approved the device.
    pub certificate: Verification,
    /// Who signed it, to look again later ([`E2eeEngine::sender_state`]).
    pub signer: Signer,
}

/// The internal state of an envelope (§4.10). `unavailable` is decided by
/// the network layer from the history request (`denied`, or 30 days).
#[derive(Debug, Clone, PartialEq)]
pub enum Decrypted {
    /// Decrypted and verified: show.
    Ready(Box<ReadyContent>),
    /// The envelope's epoch is newer than the device's group state, or the
    /// device is not in the group yet.
    PendingEpoch,
    /// The history key is missing: request it (§4.6.4).
    PendingKey,
    /// The author's certificate is not available yet.
    PendingVerify,
    /// Invalid: never shown, logged locally.
    Rejected(String),
}

/// What to encrypt (§4.7.1).
#[derive(Debug, Clone, PartialEq)]
pub struct EnvelopeDraft {
    /// The channel.
    pub channel_id: String,
    /// The channel's current group.
    pub group_id: B64,
    /// The kind.
    pub kind: EnvelopeKind,
    /// The target of an edit or reaction.
    pub target_id: Option<String>,
    /// The body (§2.9.2).
    pub body: serde_json::Value,
    /// Attachments referenced.
    pub attachment_ids: Vec<String>,
    /// Cleartext mentions.
    pub mention_hints: Option<MentionHints>,
    /// Reaction tag (reactions).
    pub reaction_tag: Option<B64>,
    /// Reuse on retries (`STALE_EPOCH`, §4.10); `None` picks a fresh one.
    pub client_ref: Option<B64>,
}

impl EnvelopeDraft {
    /// A `message` with the given body.
    #[must_use]
    pub fn message(channel_id: &str, group_id: &B64, body: serde_json::Value) -> Self {
        Self {
            channel_id: channel_id.to_owned(),
            group_id: group_id.clone(),
            kind: EnvelopeKind::Message,
            target_id: None,
            body,
            attachment_ids: Vec::new(),
            mention_hints: Some(MentionHints::default()),
            reaction_tag: None,
            client_ref: None,
        }
    }
}

/// The identity a device is created with.
pub struct DeviceIdentity {
    /// The session's polyproto identity key.
    pub identity_key: SigningKey,
    /// The session's actor ID-Cert.
    pub cert: IdCert,
}

// ---------------------------------------------------------------------------
// Stored records

#[derive(Serialize, Deserialize)]
struct DeviceRecord {
    fid: String,
    session_id: String,
    identity_key: B64,
    cert: B64,
    mls_key: B64,
    credential: HarmonyCredential,
    keeper: bool,
    personal_group: Option<B64>,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Serialize, Deserialize, Clone)]
struct GroupRecord {
    group_id: B64,
    ext: GroupExt,
    /// Public MLS key of this device's leaf.
    mls_key: B64,
    /// Bytes of an own commit waiting for the host's answer.
    pending_commit: Option<B64>,
    /// Own devices that the pending commit adds (device sync after merge).
    pending_own_adds: Vec<DeviceRef>,
    targeted_epoch: u64,
    targeted_count: u32,
    /// An external join was made but the host has not said yes yet: the epoch secret is
    /// not stored (§4.4.5, §4.6.1).
    #[serde(default)]
    unconfirmed_join: bool,
    /// The commit of that join, to find out whether the host took it.
    #[serde(default)]
    unconfirmed_commit: Option<B64>,
    /// The epoch that commit was made in.
    #[serde(default)]
    unconfirmed_epoch: Option<u64>,
    /// The device without approval that the next commit adds; the group stays before it.
    #[serde(default)]
    refused: Option<Held>,
    /// The host wants that device out, which takes a member at the group's epoch.
    #[serde(default)]
    refused_leaves: bool,
    /// Members that hold the group and were in it when this device joined, or were found later.
    #[serde(default)]
    unapproved: Vec<HeldLeaf>,
    /// New devices of this actor that still get a device sync (personal group).
    #[serde(default)]
    owed_sync: Vec<DeviceRef>,
    /// The other devices still get the DM request key (personal group).
    #[serde(default)]
    owed_request_key: bool,
    /// The other devices still get the vault key (personal group).
    #[serde(default)]
    owed_vault_key: bool,
    /// The version of the membership rules the members were checked by ([`trust::RULES`]).
    #[serde(default)]
    rules: u32,
}

impl GroupRecord {
    fn held_by(&self) -> Option<Held> {
        self.refused
            .clone()
            .or_else(|| self.unapproved.first().map(|h| h.held.clone()))
    }
}

#[derive(Serialize, Deserialize)]
struct StoredRequestKey {
    key_id: String,
    public: B64,
    private: B64,
    /// Made here and not known to be published: nothing can be sealed to it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    unpublished: bool,
}

/// Result of [`E2eeEngine::vault_import_records`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VaultImport {
    /// Number of keys imported.
    pub keys: usize,
    /// Records that do not open with the vault's key and were left out.
    pub skipped: usize,
}

/// A new DM request key, to publish and to send to the actor's other devices (§4.3.8).
#[derive(Debug, Clone)]
pub struct RequestKeyUpdate {
    /// The new key pair, now this device's current one.
    pub pair: RequestKeyPair,
    /// The statement to publish (`PUT /me/request-key`).
    pub statement: RequestKeyStatement,
    /// `request_key` application messages for the other devices in the personal group.
    pub messages: Vec<AppMessageRequest>,
}

/// Records to upload to the vault, and the keys in them (see
/// [`E2eeEngine::vault_records_to_upload`]).
#[derive(Debug, Clone)]
pub struct VaultBatch {
    /// The records for `POST /vault/records`.
    pub records: Vec<vault::Record>,
    /// The vault they were sealed for.
    pub vault_id: String,
    keys: Vec<(String, B64)>,
    full: bool,
}

#[derive(Serialize, Deserialize)]
struct VaultState {
    vault_id: String,
    key: B64,
    /// Keys marked as uploaded by versions that marked them before the server answered were
    /// uploaded once more. A vault made by this version needs no repair.
    #[serde(default)]
    resent: bool,
    /// The provider had it. Not said of a vault from before keys were replaced.
    #[serde(default = "yes")]
    made: bool,
}

fn yes() -> bool {
    true
}

fn group_key(gid: &B64) -> String {
    format!("group/{gid}")
}

fn hk_key(gid: &B64, epoch: u64, channel: Option<&str>) -> String {
    format!("hk/{gid}/{epoch:020}/{}", channel.unwrap_or("~"))
}

fn rejoin_key(gid: &B64) -> String {
    format!("rejoin/{gid}")
}

fn signer_key(public: &[u8]) -> String {
    format!("signer/{}", B64::encode(public))
}

// ---------------------------------------------------------------------------
// MLS configuration (§4.2.2)

fn capabilities() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[CIPHERSUITE]),
        // openmls 0.10 requires LastResort for last-resort key packages (§4.2.5).
        Some(&[
            ExtensionType::Unknown(GROUP_EXTENSION_TYPE),
            ExtensionType::LastResort,
        ]),
        None,
        Some(&[CredentialType::Other(CREDENTIAL_TYPE)]),
    )
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .padding_size(256)
        .max_past_epochs(3)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(32, 1000))
        .use_ratchet_tree_extension(true)
        .build()
}

fn mls_out_bytes(m: &MlsMessageOut) -> Result<B64, E2eeError> {
    m.to_bytes().map(B64).map_err(E2eeError::mls)
}

fn parse_mls(bytes: &B64) -> Result<MlsMessageBodyIn, E2eeError> {
    MlsMessageIn::tls_deserialize_exact(bytes.as_slice())
        .map(MlsMessageIn::extract)
        .map_err(|e| E2eeError::malformed(format!("MLS message: {e}")))
}

fn device_ref(d: &DeviceId) -> DeviceRef {
    DeviceRef::new(d.fid.to_string(), d.session_id.to_string())
}

fn allowed_proposal(t: ProposalType) -> bool {
    matches!(
        t,
        ProposalType::Add
            | ProposalType::Remove
            | ProposalType::Update
            | ProposalType::ExternalInit
    )
}

// ---------------------------------------------------------------------------
// The engine

/// The end-to-end encryption engine of one device.
pub struct E2eeEngine<S: Storage> {
    storage: S,
    crypto: CryptoProvider,
    clock: Box<dyn Clock + Send + Sync>,
    device: DeviceRecord,
    identity: SigningKey,
    cert: IdCert,
    /// Evaluated approval statements by actor, keyed by a digest of the statements (§4.2.7).
    approval_cache: std::sync::Mutex<HashMap<String, CachedApprovals>>,
    /// What is known of the authors of messages ([`Self::sender_state`]).
    senders: std::sync::Mutex<sender::Actors>,
    /// The identity keys of leaves whose certificates were checked, by their MLS keys, until they
    /// are noted with the group ([`Self::keep_keys`]).
    checked_keys: std::sync::Mutex<HashMap<Vec<u8>, [u8; 32]>>,
    /// Messages that no key opened, by channel, group and epoch (§4.6.4).
    failed_keys: FailedKeys,
    /// Set when a message proves a key ([`Self::take_key_proven`]).
    key_newly_proven: bool,
    /// The leaf the commit being processed was refused for.
    refused_leaf: Option<Held>,
    /// Groups that a later look at their members found to be held.
    newly_held: Vec<B64>,
    /// Who has a leaf in a community's group and is no member.
    outsiders: people::Outsiders,
    /// The devices that commits removed ([`Self::take_removed_devices`]).
    removed_devices: BTreeSet<DeviceRef>,
    /// Until when nobody is asked for somebody's statements only to look at them again
    /// ([`Self::ask_after`]).
    turns: HashMap<String, u64>,
    /// The messages for the personal group that wait for [`Self::owed_sent`].
    offered: Option<trust::Offered>,
    /// The engine of an attacker, which skips its own checks of who is in a group.
    #[cfg(test)]
    lax: bool,
}

impl<S: Storage> std::fmt::Debug for E2eeEngine<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("E2eeEngine")
            .field("fid", &self.device.fid)
            .field("session_id", &self.device.session_id)
            .finish_non_exhaustive()
    }
}

impl<S: Storage> E2eeEngine<S> {
    // ----- setup ---------------------------------------------------------

    /// Sets up a new device: generates its MLS signature key and credential
    /// (§4.2.4, §4.5 step 1) and stores everything in `storage`.
    ///
    /// # Errors
    ///
    /// If `cert` is not an actor certificate or storage fails.
    pub fn create(
        storage: S,
        identity: DeviceIdentity,
        clock: Box<dyn Clock + Send + Sync>,
    ) -> Result<Self, E2eeError> {
        let crypto = new_crypto()?;
        let fid = identity
            .cert
            .fid()
            .ok_or_else(|| E2eeError::InvalidCredential("not an actor cert".into()))?
            .to_string();
        let session_id = identity
            .cert
            .session_id()
            .ok_or_else(|| E2eeError::InvalidCredential("not an actor cert".into()))?
            .to_string();
        let identity_der = identity
            .identity_key
            .to_pkcs8_der()
            .map_err(|_| E2eeError::malformed("identity key"))?;
        let placeholder = HarmonyCredential::issue(
            &identity.identity_key,
            &identity.cert,
            &[0; 32],
            clock.now_ms(),
        )?;
        let mut engine = Self {
            storage,
            crypto,
            clock,
            device: DeviceRecord {
                fid,
                session_id,
                identity_key: B64(identity_der.to_vec()),
                cert: B64(identity.cert.as_der().to_vec()),
                mls_key: B64::default(),
                credential: placeholder,
                keeper: false,
                personal_group: None,
            },
            identity: identity.identity_key,
            cert: identity.cert,
            approval_cache: std::sync::Mutex::default(),
            senders: std::sync::Mutex::default(),
            checked_keys: std::sync::Mutex::default(),
            failed_keys: FailedKeys::default(),
            key_newly_proven: false,
            refused_leaf: None,
            newly_held: Vec::new(),
            outsiders: people::Outsiders::new(),
            removed_devices: BTreeSet::new(),
            turns: HashMap::new(),
            offered: None,
            #[cfg(test)]
            lax: false,
        };
        engine.rotate_mls_key()?;
        // A new store has no groups from before.
        engine.storage.put(KNOWN_NOTED, b"1")?;
        Ok(engine)
    }

    /// Loads a device from `storage` (written by an earlier engine).
    ///
    /// # Errors
    ///
    /// If the device record is missing or corrupt.
    pub fn load(storage: S, clock: Box<dyn Clock + Send + Sync>) -> Result<Self, E2eeError> {
        let raw = storage
            .get(DEVICE_KEY)?
            .ok_or_else(|| E2eeError::malformed("no device record"))?;
        let device: DeviceRecord = serde_json::from_slice(&raw)?;
        let identity = SigningKey::from_pkcs8_der(device.identity_key.as_slice())
            .map_err(|_| E2eeError::malformed("identity key"))?;
        let cert = IdCert::from_der(device.cert.as_slice())
            .map_err(|_| E2eeError::malformed("device cert"))?;
        let engine = Self {
            storage,
            crypto: new_crypto()?,
            clock,
            device,
            identity,
            cert,
            approval_cache: std::sync::Mutex::default(),
            senders: std::sync::Mutex::default(),
            checked_keys: std::sync::Mutex::default(),
            failed_keys: FailedKeys::default(),
            key_newly_proven: false,
            refused_leaf: None,
            newly_held: Vec::new(),
            outsiders: people::Outsiders::new(),
            removed_devices: BTreeSet::new(),
            turns: HashMap::new(),
            offered: None,
            #[cfg(test)]
            lax: false,
        };
        engine.store_live_keys_once()?;
        engine.note_known_once()?;
        engine.prune_signers()?;
        Ok(engine)
    }

    /// The storage backend.
    pub fn storage(&self) -> &S {
        &self.storage
    }

    /// Consumes the engine and returns its storage.
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// This device.
    #[must_use]
    pub fn device(&self) -> DeviceRef {
        DeviceRef::new(&self.device.fid, &self.device.session_id)
    }

    /// The session's newest certificate this device was given.
    #[must_use]
    pub const fn cert(&self) -> &IdCert {
        &self.cert
    }

    /// The device's current credential.
    #[must_use]
    pub fn credential(&self) -> &HarmonyCredential {
        &self.device.credential
    }

    /// Whether this device is a keeper (§4.6.6).
    #[must_use]
    pub fn is_keeper(&self) -> bool {
        self.device.keeper
    }

    /// Marks this device as keeper or not (§4.6.6). The network layer sends
    /// the matching `PATCH /me/devices/{session_id}`. A keeper answers every
    /// history request it can, and keeps all keys.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn set_keeper(&mut self, keeper: bool) -> Result<(), E2eeError> {
        self.device.keeper = keeper;
        self.save_device()
    }

    /// Replaces the session's ID-Cert after renewal (core §9.1) and issues a
    /// new credential for the same MLS key. Existing leaves stay valid. An
    /// older certificate than the present one changes nothing.
    ///
    /// # Errors
    ///
    /// If `cert` is for another session or storage fails.
    pub fn update_cert(&mut self, cert: IdCert) -> Result<(), E2eeError> {
        if cert.fid().map(ToString::to_string).as_deref() != Some(self.device.fid.as_str())
            || cert.session_id().map(ToString::to_string).as_deref()
                != Some(self.device.session_id.as_str())
        {
            return Err(E2eeError::InvalidCredential(
                "cert for another session".into(),
            ));
        }
        if cert.validity().not_before < self.cert.validity().not_before {
            return Ok(());
        }
        self.device.credential = HarmonyCredential::issue(
            &self.identity,
            &cert,
            self.device.mls_key.as_slice(),
            self.clock.now_ms(),
        )?;
        self.device.cert = B64(cert.as_der().to_vec());
        self.cert = cert;
        self.save_device()
    }

    fn save_device(&self) -> Result<(), E2eeError> {
        self.storage
            .put(DEVICE_KEY, &serde_json::to_vec(&self.device)?)?;
        Ok(())
    }

    fn provider(&self) -> Provider<'_, S> {
        Provider {
            crypto: &self.crypto,
            storage: &self.storage,
        }
    }

    fn random<const N: usize>(&self) -> Result<[u8; N], E2eeError> {
        self.crypto.random_array::<N>().map_err(E2eeError::mls)
    }

    fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    /// A new MLS signature key and credential (§4.2.4, §4.4.7).
    fn rotate_mls_key(&mut self) -> Result<(), E2eeError> {
        let seed = Zeroizing::new(self.random::<32>()?);
        let public = Ed25519Key::from_seed(*seed).public_bytes().to_vec();
        self.storage.put(&signer_key(&public), seed.as_ref())?;
        self.device.credential =
            HarmonyCredential::issue(&self.identity, &self.cert, &public, self.now_ms())?;
        self.device.mls_key = B64(public);
        self.save_device()?;
        self.prune_signers()
    }

    fn signer(&self, public: &B64) -> Result<MlsSigner, E2eeError> {
        let seed = Zeroizing::new(
            self.storage
                .get(&signer_key(public.as_slice()))?
                .ok_or_else(|| E2eeError::malformed("missing MLS signer"))?,
        );
        let arr: [u8; 32] = seed
            .as_slice()
            .try_into()
            .map_err(|_| E2eeError::malformed("MLS signer seed"))?;
        Ok(MlsSigner(Ed25519Key::from_seed(arr)))
    }

    /// Deletes old MLS signing keys (§4.4.7) that neither this device nor a group of it has
    /// used for [`SIGNER_KEPT_MS`].
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn prune_signers(&self) -> Result<(), E2eeError> {
        let mut used = BTreeSet::from([signer_key(self.device.mls_key.as_slice())]);
        for (_, raw) in self.storage.scan(&group_key(&B64::default()))? {
            // A record that cannot be read may use any of them.
            let Ok(record) = serde_json::from_slice::<GroupRecord>(&raw) else {
                return Ok(());
            };
            used.insert(signer_key(record.mls_key.as_slice()));
        }
        let now = self.now_ms();
        for (key, _) in self.storage.scan(&signer_key(&[]))? {
            let note = key.replacen("signer/", SIGNER_UNUSED_PREFIX, 1);
            if used.contains(&key) {
                self.storage.delete(&note)?;
                continue;
            }
            let since = (self.storage.get(&note)?)
                .and_then(|raw| std::str::from_utf8(&raw).ok()?.parse::<u64>().ok());
            match since.filter(|at| *at <= now) {
                Some(at) if now - at >= SIGNER_KEPT_MS => {
                    self.storage.delete(&key)?;
                    self.storage.delete(&note)?;
                }
                Some(_) => {}
                None => self.storage.put(&note, now.to_string().as_bytes())?,
            }
        }
        Ok(())
    }

    fn credential_with_key(&self) -> Result<CredentialWithKey, E2eeError> {
        Ok(CredentialWithKey {
            credential: self.device.credential.to_mls()?,
            signature_key: self.device.mls_key.0.clone().into(),
        })
    }

    /// Leaf lifetime: at most 30 days and not beyond the cert (§4.2.5).
    fn lifetime(&self) -> Lifetime {
        let now = self.now_ms() / 1000;
        let not_after = (now + KEY_PACKAGE_LIFETIME_S).min(self.cert.validity().not_after);
        Lifetime::init(now.saturating_sub(LIFETIME_MARGIN_S), not_after)
    }

    // ----- key packages (§4.2.5) -----------------------------------------

    /// Generates `count` key packages, plus a last-resort one if
    /// `last_resort`, for `POST /mls/key-packages`.
    ///
    /// # Errors
    ///
    /// If openmls or storage fails.
    pub fn key_package_batch(
        &mut self,
        count: usize,
        last_resort: bool,
    ) -> Result<KeyPackageUpload, E2eeError> {
        self.prune_signers()?;
        let mut key_packages = Vec::with_capacity(count);
        for _ in 0..count {
            key_packages.push(self.key_package(false)?);
        }
        let last_resort = if last_resort {
            Some(self.key_package(true)?)
        } else {
            None
        };
        Ok(KeyPackageUpload {
            key_packages,
            last_resort,
        })
    }

    fn key_package(&self, last_resort: bool) -> Result<B64, E2eeError> {
        let signer = self.signer(&self.device.mls_key)?;
        let mut builder = KeyPackage::builder()
            .leaf_node_capabilities(capabilities())
            .key_package_lifetime(self.lifetime());
        if last_resort {
            builder = builder.mark_as_last_resort();
        }
        let bundle = builder
            .build(
                CIPHERSUITE,
                &self.provider(),
                &signer,
                self.credential_with_key()?,
            )
            .map_err(E2eeError::mls)?;
        mls_out_bytes(&MlsMessageOut::from(bundle.key_package().clone()))
    }

    /// Validates a key package for `expected` (§4.4.3 step 2, §5.10.1).
    ///
    /// # Errors
    ///
    /// If it is malformed, has the wrong ciphersuite, an invalid credential,
    /// or names another device.
    pub fn validate_key_package(
        &self,
        key_package: &B64,
        expected: &DeviceRef,
        resolver: &dyn CertResolver,
    ) -> Result<KeyPackage, E2eeError> {
        let MlsMessageBodyIn::KeyPackage(kp_in) = parse_mls(key_package)? else {
            return Err(E2eeError::malformed("not a key package"));
        };
        let kp = validate_kp_in(kp_in, &self.crypto)?;
        let leaf = kp.leaf_node();
        let device = self.validate_new_leaf(leaf, resolver)?;
        if device_ref(&device) != *expected {
            return Err(E2eeError::InvalidCredential(
                "key package names another device".into(),
            ));
        }
        Ok(kp)
    }

    fn validate_leaf(
        &self,
        leaf: &LeafNode,
        resolver: &dyn CertResolver,
    ) -> Result<DeviceId, E2eeError> {
        HarmonyCredential::from_mls(leaf.credential())?.validate(
            leaf.signature_key().as_slice(),
            resolver,
            self.now_ms(),
        )
    }

    // ----- groups ----------------------------------------------------------

    fn load_group(&self, gid: &B64) -> Result<Option<MlsGroup>, E2eeError> {
        MlsGroup::load(self.storage.mls(), &GroupId::from_slice(gid.as_slice()))
            .map_err(E2eeError::mls)
    }

    fn active_group(&self, gid: &B64) -> Result<MlsGroup, E2eeError> {
        let group = self.load_group(gid)?.ok_or(E2eeError::UnknownGroup)?;
        if !group.is_active() {
            return Err(E2eeError::NotMember);
        }
        Ok(group)
    }

    fn record(&self, gid: &B64) -> Result<GroupRecord, E2eeError> {
        let raw = self
            .storage
            .get(&group_key(gid))?
            .ok_or(E2eeError::UnknownGroup)?;
        Ok(serde_json::from_slice(&raw)?)
    }

    fn save_record(&self, r: &GroupRecord) -> Result<(), E2eeError> {
        self.storage
            .put(&group_key(&r.group_id), &serde_json::to_vec(r)?)?;
        Ok(())
    }

    /// The current epoch of a group this device is in.
    #[must_use]
    pub fn group_epoch(&self, gid: &B64) -> Option<u64> {
        self.load_group(gid)
            .ok()
            .flatten()
            .filter(MlsGroup::is_active)
            .map(|g| g.epoch().as_u64())
    }

    /// The group's members, from the device's view.
    ///
    /// # Errors
    ///
    /// If the group is unknown.
    pub fn group_members(&self, gid: &B64) -> Result<Vec<GroupMember>, E2eeError> {
        let group = self.active_group(gid)?;
        Ok(group
            .members()
            .map(|m| GroupMember {
                leaf_index: m.index.u32(),
                device: HarmonyCredential::from_mls(&m.credential)
                    .and_then(|c| c.device())
                    .ok()
                    .map(|d| device_ref(&d)),
                signature_key: B64(m.signature_key.clone()),
            })
            .collect())
    }

    /// The media key material of the voice room `channel_id` in the group's current epoch
    /// (harmony-voice §6.2).
    ///
    /// # Errors
    ///
    /// [`E2eeError::GroupMismatch`] if the group is not the one `expected` describes;
    /// [`E2eeError::NotApproved`] while the group is held ([`Self::held_by`]); or if it is
    /// unknown or this device is not in it.
    pub fn media_secret(
        &self,
        gid: &B64,
        expected: &ChannelGroup,
    ) -> Result<MediaSecret, E2eeError> {
        let channel_id = &expected.channel_id;
        let group = self.active_group(gid)?;
        let record = self.channel_group(gid, channel_id, expected)?;
        self.check_not_held(&record, &group)?;
        let exported = group
            .export_secret(
                &self.crypto,
                crate::labels::EXPORTER_MEDIA,
                channel_id.as_bytes(),
                32,
            )
            .map_err(E2eeError::mls)?;
        let mut secret = [0; 32];
        secret.copy_from_slice(exported.as_slice());
        Ok(MediaSecret {
            epoch: group.epoch().as_u64(),
            secret,
            own_leaf: group.own_leaf_index().u32(),
        })
    }

    /// The personal group, once known.
    #[must_use]
    pub fn personal_group(&self) -> Option<&B64> {
        self.device.personal_group.as_ref()
    }

    /// Drops all MLS state of a group (lost or corrupted state, §4.4.7).
    /// History keys are kept. Rejoin with [`Self::external_join`] and
    /// [`CommitKind::Resync`].
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn forget_group(&self, gid: &B64) -> Result<(), E2eeError> {
        if let Some(mut g) = self.load_group(gid)? {
            g.delete(self.storage.mls()).map_err(E2eeError::mls)?;
        }
        // The keys stay, and with them the note where they belong.
        if let Some(home) = self.group_home(gid)? {
            self.note_group_home(gid, &home)?;
        }
        self.storage.delete(&group_key(gid))?;
        self.storage.delete(&trust::leaf_key(gid))?;
        Ok(())
    }

    /// Creates a group on `mls.group_needed` (§4.3.4, §4.3.5, §4.3.7):
    /// random 16-byte id, this device as the only member, the
    /// `harmony_group` extension. Returns the `POST /mls/groups` body.
    ///
    /// # Errors
    ///
    /// If the lease is malformed or openmls fails.
    pub fn create_group(
        &mut self,
        host: &str,
        lease: &GroupNeeded,
    ) -> Result<CreateGroupRequest, E2eeError> {
        let fid = (lease.kind == GroupKind::Personal).then(|| self.device.fid.clone());
        let ext = GroupExt::new(
            host,
            lease.kind,
            lease.community_id.clone(),
            lease.scope_id.clone(),
            lease.channel_id.clone(),
            fid,
        );
        ext.check_shape()?;
        self.check_personal(host, &ext)?;
        let gid = channel::group_id(host, self.random()?);
        self.make_room(&gid, &Home::of(&ext))?;
        let extensions = Extensions::from_vec(vec![
            ext.to_extension()?,
            Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
                &[ExtensionType::Unknown(GROUP_EXTENSION_TYPE)],
                &[],
                &[CredentialType::Other(CREDENTIAL_TYPE)],
            )),
        ])
        .map_err(E2eeError::mls)?;
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .padding_size(256)
            .max_past_epochs(3)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(32, 1000))
            .use_ratchet_tree_extension(true)
            .capabilities(capabilities())
            .lifetime(self.lifetime())
            .with_group_context_extensions(extensions)
            .build();
        let signer = self.signer(&self.device.mls_key)?;
        let group = MlsGroup::new_with_group_id(
            &self.provider(),
            &signer,
            &config,
            GroupId::from_slice(gid.as_slice()),
            self.credential_with_key()?,
        )
        .map_err(E2eeError::mls)?;
        let info = group
            .export_group_info(&self.crypto, &signer, true)
            .map_err(E2eeError::mls)?;
        self.after_join(&group, ext, true, Vec::new())?;
        Ok(CreateGroupRequest {
            group_id: gid,
            lease_id: lease.lease_id.clone(),
            group_info: mls_out_bytes(&info)?,
        })
    }

    /// Bookkeeping after this device enters a group at some epoch.
    fn after_join(
        &mut self,
        group: &MlsGroup,
        ext: GroupExt,
        secret: bool,
        unapproved: Vec<HeldLeaf>,
    ) -> Result<(), E2eeError> {
        let gid = B64(group.group_id().as_slice().to_vec());
        self.note_group_home(&gid, &Home::of(&ext))?;
        let mls_key = group.own_leaf_node().map_or_else(
            || self.device.mls_key.clone(),
            |l| B64(l.signature_key().as_slice().to_vec()),
        );
        if ext.kind == GroupKind::Personal {
            self.device.personal_group = Some(gid.clone());
            self.save_device()?;
        }
        self.save_record(&GroupRecord {
            group_id: gid,
            ext,
            mls_key,
            pending_commit: None,
            pending_own_adds: Vec::new(),
            targeted_epoch: group.epoch().as_u64(),
            targeted_count: 0,
            unconfirmed_join: !secret,
            unconfirmed_commit: None,
            unconfirmed_epoch: None,
            refused: None,
            refused_leaves: false,
            unapproved,
            owed_sync: Vec::new(),
            owed_request_key: false,
            owed_vault_key: false,
            rules: trust::RULES,
        })?;
        self.keep_keys(group)?;
        if secret {
            self.clear_rejoin(&B64(group.group_id().as_slice().to_vec()))?;
            self.store_epoch_secret(group)?;
        }
        Ok(())
    }

    /// Derives and stores `SK(g, e)` for the group's current epoch (§4.6.1).
    fn store_epoch_secret(&self, group: &MlsGroup) -> Result<(), E2eeError> {
        self.store_group_key(group, true)
    }

    /// `own_live` is false for a group whose join may not have got through: see
    /// [`Self::ensure_live_key`].
    fn store_group_key(&self, group: &MlsGroup, own_live: bool) -> Result<(), E2eeError> {
        let sk = group
            .export_secret(&self.crypto, EXPORTER_HISTORY, b"", 32)
            .map_err(E2eeError::mls)?;
        let gid = B64(group.group_id().as_slice().to_vec());
        self.store_live_key(
            &HistoryKeyEntry {
                group_id: gid,
                epoch: group.epoch().as_u64(),
                channel_id: None,
                key: B64(sk.as_slice().to_vec()),
                source: KeySource::Derived,
                added_at: self.now_ms(),
                home: None,
            },
            own_live,
        )
    }

    /// Commits the changes a lease asks for (§4.4.3). `key_packages` are the
    /// claimed key packages of the lease's `add` devices. Returns the
    /// `POST /mls/groups/{gid}/commits` body; then call
    /// [`Self::commit_accepted`] or [`Self::commit_rejected`].
    ///
    /// # Errors
    ///
    /// If the device is not at the lease's epoch, a remove names a leaf the
    /// lease does not describe, or openmls fails.
    pub fn reconcile(
        &mut self,
        lease: &ReconcileLease,
        key_packages: &[ClaimedKeyPackage],
        resolver: &dyn CertResolver,
    ) -> Result<ReconcileOutcome, E2eeError> {
        let mut group = self.active_group(&lease.group_id)?;
        let mut record = self.record(&lease.group_id)?;
        if group.epoch().as_u64() != lease.epoch {
            return Err(E2eeError::Profile("not at the lease's epoch".into()));
        }
        // Adds: only devices listed in the lease, with valid credentials.
        let mut adds = Vec::new();
        let mut added = Vec::new();
        let mut skipped = Vec::new();
        for want in &lease.add {
            let kp = key_packages
                .iter()
                .find(|k| k.fid == want.fid && k.session_id == want.session_id)
                .and_then(|k| {
                    self.validate_key_package(&k.key_package, want, resolver)
                        .ok()
                });
            match kp {
                Some(kp) => {
                    adds.push(kp);
                    added.push(want.clone());
                }
                None => skipped.push(want.clone()),
            }
        }
        // Removes: each leaf must be the device the lease names.
        let mut removes = Vec::new();
        for r in &lease.remove {
            let idx = LeafNodeIndex::new(r.leaf_index);
            let member = group
                .member_at(idx)
                .ok_or_else(|| E2eeError::Profile("remove of an empty leaf".into()))?;
            if idx == group.own_leaf_index() {
                return Err(E2eeError::Profile("lease removes this device".into()));
            }
            let named = HarmonyCredential::from_mls(&member.credential)
                .and_then(|c| c.device())
                .map(|d| device_ref(&d))?;
            if named.fid != r.fid || named.session_id != r.session_id {
                return Err(E2eeError::Profile("remove names another device".into()));
            }
            removes.push(idx);
        }
        if adds.is_empty() && removes.is_empty() && !lease.rotate {
            return Ok(ReconcileOutcome {
                commit: None,
                skipped,
            });
        }
        let signer = self.signer(&record.mls_key)?;
        let provider = self.provider();
        let bundle = group
            .commit_builder()
            .propose_adds(adds)
            .propose_removals(removes)
            .force_self_update(true)
            .load_psks(self.storage.mls())
            .map_err(E2eeError::mls)?
            .create_group_info(true)
            .use_ratchet_tree_extension(true)
            .build(&self.crypto, &self.crypto, &signer, |_| true)
            .map_err(E2eeError::mls)?
            .stage_commit(&provider)
            .map_err(E2eeError::mls)?;
        let commit = mls_out_bytes(bundle.commit())?;
        let welcome = bundle
            .to_welcome_msg()
            .map(|w| mls_out_bytes(&w))
            .transpose()?;
        let group_info = bundle
            .group_info()
            .cloned()
            .ok_or_else(|| E2eeError::mls("no group info"))?;
        record.pending_commit = Some(commit.clone());
        record.pending_own_adds = added
            .into_iter()
            .filter(|d| d.fid == self.device.fid)
            .collect();
        self.save_record(&record)?;
        Ok(ReconcileOutcome {
            commit: Some(CommitRequest {
                group_id: lease.group_id.clone(),
                epoch: lease.epoch,
                kind: CommitKind::Reconcile,
                lease_id: Some(lease.lease_id.clone()),
                commit,
                group_info: mls_out_bytes(&MlsMessageOut::from(group_info))?,
                welcome,
            }),
            skipped,
        })
    }

    /// An empty commit with an update path, without a lease (`kind:
    /// "update"`). Hosts normally ask for rotation through a lease with
    /// `rotate: true` (§4.4.8), handled by [`Self::reconcile`].
    ///
    /// # Errors
    ///
    /// If the group is unknown or openmls fails.
    pub fn self_update(&mut self, gid: &B64) -> Result<CommitRequest, E2eeError> {
        let mut group = self.active_group(gid)?;
        let mut record = self.record(gid)?;
        let epoch = group.epoch().as_u64();
        let signer = self.signer(&record.mls_key)?;
        let provider = self.provider();
        let bundle = group
            .commit_builder()
            .force_self_update(true)
            .load_psks(self.storage.mls())
            .map_err(E2eeError::mls)?
            .create_group_info(true)
            .use_ratchet_tree_extension(true)
            .build(&self.crypto, &self.crypto, &signer, |_| true)
            .map_err(E2eeError::mls)?
            .stage_commit(&provider)
            .map_err(E2eeError::mls)?;
        let commit = mls_out_bytes(bundle.commit())?;
        let group_info = bundle
            .group_info()
            .cloned()
            .ok_or_else(|| E2eeError::mls("no group info"))?;
        record.pending_commit = Some(commit.clone());
        record.pending_own_adds.clear();
        self.save_record(&record)?;
        Ok(CommitRequest {
            group_id: gid.clone(),
            epoch,
            kind: CommitKind::Update,
            lease_id: None,
            commit,
            group_info: mls_out_bytes(&MlsMessageOut::from(group_info))?,
            welcome: None,
        })
    }

    /// The host accepted this device's pending commit: merge it.
    ///
    /// # Errors
    ///
    /// If there is no pending commit or openmls fails.
    pub fn commit_accepted(
        &mut self,
        gid: &B64,
        resolver: &dyn CertResolver,
    ) -> Result<CommitOutcome, E2eeError> {
        let mut group = self.active_group(gid)?;
        let mut record = self.record(gid)?;
        if record.pending_commit.is_none() {
            return Ok(CommitOutcome::Duplicate);
        }
        let leaving = (group.pending_commit()).map_or_else(Vec::new, |c| Self::leaving(&group, c));
        group
            .merge_pending_commit(&self.provider())
            .map_err(E2eeError::mls)?;
        self.note_removed(&group, leaving);
        record.pending_commit = None;
        let own_adds = std::mem::take(&mut record.pending_own_adds);
        if record.ext.kind == GroupKind::Personal {
            record.owed_sync.extend(own_adds);
        }
        Self::forget_gone(&mut record, &group);
        self.keep_keys(&group)?;
        if let Some(l) = group.own_leaf_node() {
            record.mls_key = B64(l.signature_key().as_slice().to_vec());
        }
        self.save_record(&record)?;
        self.store_epoch_secret(&group)?;
        let outgoing = self.sync_when_approved(gid, resolver)?;
        Ok(CommitOutcome::Applied {
            epoch: group.epoch().as_u64(),
            removed: false,
            outgoing,
        })
    }

    /// The messages owed to the personal group; none while a leaf of it is not known to be an
    /// approved own device ([`Self::settle_group`] makes them later).
    fn sync_when_approved(
        &mut self,
        gid: &B64,
        resolver: &dyn CertResolver,
    ) -> Result<Vec<AppMessageRequest>, E2eeError> {
        match self.settle_group(gid, resolver) {
            Err(E2eeError::CertPending | E2eeError::MembersUnknown | E2eeError::NotApproved(_)) => {
                Ok(Vec::new())
            }
            other => other,
        }
    }

    /// Whether an own commit waits for the host's answer. After a restart, or when the answer was
    /// lost, the host's commits tell whether it was taken: [`Self::process_commit`] merges it if
    /// it comes back and discards it if another one won.
    #[must_use]
    pub fn has_pending_commit(&self, gid: &B64) -> bool {
        self.record(gid).is_ok_and(|r| r.pending_commit.is_some())
    }

    /// The commit that waits for the host's answer.
    #[must_use]
    pub fn pending_commit(&self, gid: &B64) -> Option<B64> {
        self.record(gid).ok().and_then(|r| r.pending_commit)
    }

    /// The host rejected the pending commit (`COMMIT_CONFLICT`): discard it
    /// (§4.4.3 step 5). Process the winning commit next.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn commit_rejected(&mut self, gid: &B64) -> Result<(), E2eeError> {
        let mut group = self.active_group(gid)?;
        let mut record = self.record(gid)?;
        group
            .clear_pending_commit(self.storage.mls())
            .map_err(E2eeError::mls)?;
        record.pending_commit = None;
        record.pending_own_adds.clear();
        self.save_record(&record)
    }

    /// Joins a group by external commit (§4.4.5), or rejoins after lost
    /// state with `kind` [`CommitKind::Resync`] and a fresh MLS key
    /// (§4.4.7). `group` is the host's group record. The device is in the
    /// group right away; if the host rejects the commit, call
    /// [`Self::external_join_rejected`] and retry with a fresh `GroupInfo`.
    ///
    /// # Errors
    ///
    /// If the `GroupInfo` is invalid, has another ciphersuite, its extension
    /// does not match `group`, or a leaf credential is invalid.
    pub fn external_join(
        &mut self,
        host: &str,
        group: &Group,
        info: &GroupInfoResponse,
        kind: CommitKind,
        resolver: &dyn CertResolver,
    ) -> Result<CommitRequest, E2eeError> {
        let joined = self.join_external(host, group, info, kind, resolver);
        self.recheck(None, resolver)?;
        joined
    }

    fn join_external(
        &mut self,
        host: &str,
        group: &Group,
        info: &GroupInfoResponse,
        kind: CommitKind,
        resolver: &dyn CertResolver,
    ) -> Result<CommitRequest, E2eeError> {
        if !matches!(kind, CommitKind::ExternalJoin | CommitKind::Resync) {
            return Err(E2eeError::Profile("external commits are joins".into()));
        }
        let MlsMessageBodyIn::GroupInfo(vgi) = parse_mls(&info.group_info)? else {
            return Err(E2eeError::malformed("not a group info"));
        };
        if vgi.ciphersuite() != CIPHERSUITE {
            return Err(E2eeError::Profile("wrong ciphersuite".into()));
        }
        let home = Home {
            host: host.to_owned(),
            community_id: group.community_id.clone(),
            channel_id: group.channel_id.clone(),
        };
        let gives_way = self.gives_way(&group.group_id, &home)?;
        self.make_room(&group.group_id, &home)?;
        let existing = self.load_group(&group.group_id)?.filter(|_| !gives_way);
        if kind == CommitKind::ExternalJoin && existing.as_ref().is_some_and(MlsGroup::is_active) {
            return Err(E2eeError::Profile("already a member".into()));
        }
        // Every leaf is checked before the old state goes. A device that refused a commit joins
        // only a group that is clean again (§4.2.7).
        let held = match self.check_group_info(host, group, info, resolver) {
            Ok(held) => held,
            Err(err) => {
                if matches!(err, E2eeError::CertPending | E2eeError::NotApproved(_))
                    && !self.stays_out(&group.group_id)
                {
                    self.set_rejoin(host, &group.group_id)?;
                }
                return Err(err);
            }
        };
        if let Some(leaf) = held.first()
            && self.stays_out(&group.group_id)
        {
            return Err(trust::not_approved(&leaf.held.device));
        }
        if gives_way {
            self.give_way(&group.group_id)?;
        }
        // Noted before the old state goes, so that a join that does not get through (a
        // certificate on its way) is made again.
        self.set_rejoin(host, &group.group_id)?;
        if existing.is_some() {
            self.forget_group(&group.group_id)?;
        }
        if kind == CommitKind::Resync {
            self.rotate_mls_key()?;
        }
        let signer = self.signer(&self.device.mls_key)?;
        let provider = self.provider();
        let (mut joined, bundle) = MlsGroup::external_commit_builder()
            .with_config(join_config())
            .build_group(&provider, vgi, self.credential_with_key()?)
            .map_err(E2eeError::mls)?
            .leaf_node_parameters(
                LeafNodeParameters::builder()
                    .with_capabilities(capabilities())
                    .build(),
            )
            .load_psks(self.storage.mls())
            .map_err(E2eeError::mls)?
            .create_group_info(true)
            .use_ratchet_tree_extension(true)
            .build(&self.crypto, &self.crypto, &signer, |_| true)
            .map_err(E2eeError::mls)?
            .finalize(&provider)
            .map_err(E2eeError::mls)?;
        let checked = Self::check_joined(host, group, &joined);
        if let Err(e) = checked {
            joined.delete(self.storage.mls()).map_err(E2eeError::mls)?;
            return Err(e);
        }
        let ext = checked?;
        let commit = mls_out_bytes(bundle.commit())?;
        let group_info = bundle
            .group_info()
            .cloned()
            .ok_or_else(|| E2eeError::mls("no group info"))?;
        self.after_join(&joined, ext, false, held)?;
        let mut record = self.record(&group.group_id)?;
        record.unconfirmed_commit = Some(commit.clone());
        record.unconfirmed_epoch = Some(info.epoch);
        self.save_record(&record)?;
        Ok(CommitRequest {
            group_id: group.group_id.clone(),
            epoch: info.epoch,
            kind,
            lease_id: None,
            commit,
            group_info: mls_out_bytes(&MlsMessageOut::from(group_info))?,
            welcome: None,
        })
    }

    /// Checks the extension of a group just joined; its leaves were checked before.
    fn check_joined(host: &str, expected: &Group, group: &MlsGroup) -> Result<GroupExt, E2eeError> {
        let ext = GroupExt::from_extensions(group.extensions())?;
        if !ext.matches(host, expected) || group.ciphersuite() != CIPHERSUITE {
            return Err(E2eeError::GroupMismatch);
        }
        Ok(ext)
    }

    /// Whether a message has proven a key since the last call: a proven key is one the vault
    /// may take.
    pub fn take_key_proven(&mut self) -> bool {
        std::mem::take(&mut self.key_newly_proven)
    }

    /// The host accepted the external join of [`Self::external_join`]: the epoch secret of the
    /// joined epoch is stored now, not before, so a rejected join leaves no key behind.
    ///
    /// # Errors
    ///
    /// If the group is unknown or storage fails.
    pub fn external_join_accepted(&mut self, gid: &B64, commit: &B64) -> Result<(), E2eeError> {
        if !self.join_is_open(gid, commit)? {
            return Ok(());
        }
        let mut record = self.record(gid)?;
        let group = self.active_group(gid)?;
        self.store_epoch_secret(&group)?;
        record.unconfirmed_join = false;
        record.unconfirmed_commit = None;
        record.unconfirmed_epoch = None;
        self.save_record(&record)?;
        self.clear_rejoin(gid)
    }

    /// Remembers that this device has to join a group of `host` again, until a join or a
    /// Welcome worked ([`Self::rejoins`]). [`Self::external_join`] does it by itself.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn set_rejoin(&mut self, host: &str, gid: &B64) -> Result<(), E2eeError> {
        self.storage.put(&rejoin_key(gid), host.as_bytes())?;
        Ok(())
    }

    /// The groups of `host` this device has to join again.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn rejoins(&self, host: &str) -> Result<Vec<B64>, E2eeError> {
        Ok(self
            .storage
            .scan("rejoin/")?
            .into_iter()
            .filter(|(_, h)| h == host.as_bytes())
            .filter_map(|(k, _)| B64::decode(k.strip_prefix("rejoin/")?).map(B64))
            .collect())
    }

    /// The host refuses this device in the group for good: it need not join again.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn clear_rejoin(&mut self, gid: &B64) -> Result<(), E2eeError> {
        self.storage.delete(&rejoin_key(gid))?;
        Ok(())
    }

    /// Groups of `host` with an external join it has not answered, for example after a crash
    /// between posting and storing. The answer is unknown: call
    /// [`Self::external_join_rejected`] and rejoin with [`CommitKind::Resync`], which also
    /// replaces the leaf of a join that was accepted after all.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn unconfirmed_external_joins(&self, host: &str) -> Result<Vec<B64>, E2eeError> {
        let mut out = Vec::new();
        for (_, raw) in self.storage.scan("group/")? {
            if let Ok(r) = serde_json::from_slice::<GroupRecord>(&raw)
                && r.unconfirmed_join
                && r.ext.host == host
            {
                out.push(r.group_id);
            }
        }
        Ok(out)
    }

    /// For a join listed by [`Self::unconfirmed_external_joins`]: the epoch the commit was made
    /// in and the commit itself, to compare with what the host stored at the next epoch.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn unconfirmed_join_commit(&self, gid: &B64) -> Result<Option<(u64, B64)>, E2eeError> {
        let record = self.record(gid)?;
        let Some(commit) = record.unconfirmed_commit else {
            return Ok(None);
        };
        // Records from before the epoch was noted: the group is still in the joined one.
        let base = record
            .unconfirmed_epoch
            .or_else(|| self.group_epoch(gid).map(|e| e.saturating_sub(1)));
        Ok(base.map(|base| (base, commit)))
    }

    /// The host rejected an external join: drop the group state.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn external_join_rejected(&mut self, gid: &B64, commit: &B64) -> Result<(), E2eeError> {
        if !self.join_is_open(gid, commit)? {
            return Ok(());
        }
        self.forget_group(gid)
    }

    /// Whether the join made with `commit` is still the unanswered one of the group.
    fn join_is_open(&self, gid: &B64, commit: &B64) -> Result<bool, E2eeError> {
        match self.record(gid) {
            Ok(r) => Ok(r.unconfirmed_join && r.unconfirmed_commit.as_ref() == Some(commit)),
            Err(E2eeError::UnknownGroup) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Joins by Welcome (`mls.welcome`, §4.4.4). `group` is the host's
    /// group record (`GET /mls/groups/{gid}`).
    ///
    /// A device that was removed and let in again still has the old group. That is replaced once
    /// the Welcome passed every check and is for a later epoch, not before: a bad Welcome
    /// changes nothing. History keys stay.
    ///
    /// # Errors
    ///
    /// If the Welcome does not match a key package of this device, has
    /// another ciphersuite, its extension does not match, or a leaf
    /// credential is invalid.
    pub fn process_welcome(
        &mut self,
        host: &str,
        item: &WelcomeItem,
        group: &Group,
        resolver: &dyn CertResolver,
    ) -> Result<Joined, E2eeError> {
        let home = Home {
            host: host.to_owned(),
            community_id: group.community_id.clone(),
            channel_id: group.channel_id.clone(),
        };
        let gives_way = self.gives_way(&item.group_id, &home)?;
        self.make_room(&item.group_id, &home)?;
        let old = self.load_group(&item.group_id)?;
        if let Some(g) = old.as_ref().filter(|_| !gives_way) {
            let have = g.epoch().as_u64();
            // The Welcome belongs to the commit that made this epoch, so the join did not win.
            let lost_join = have == item.epoch && self.record(&item.group_id)?.unconfirmed_join;
            if have >= item.epoch && !lost_join {
                if g.is_active() {
                    return Ok(Joined {
                        group_id: item.group_id.clone(),
                        epoch: have,
                        already_member: true,
                    });
                }
                return Err(E2eeError::Profile(
                    "the welcome is older than the group".into(),
                ));
            }
        }
        let MlsMessageBodyIn::Welcome(welcome) = parse_mls(&item.welcome)? else {
            return Err(E2eeError::malformed("not a welcome"));
        };
        if welcome.ciphersuite() != CIPHERSUITE {
            return Err(E2eeError::Profile("wrong ciphersuite".into()));
        }
        // Staging the welcome deletes the key package it was made for. Keep a copy, so that a
        // welcome that fails afterwards (a member's certificate is still being fetched) can be
        // processed again.
        let kept = self.welcome_key_packages(&welcome)?;
        let joined = self.join_welcome(host, item, group, resolver, welcome, old);
        if joined.is_err() {
            let mls = self.storage.mls();
            for (hash_ref, bundle) in &kept {
                mls.write_key_package(hash_ref, bundle)
                    .map_err(E2eeError::mls)?;
            }
        }
        self.recheck(None, resolver)?;
        joined
    }

    /// The key packages of this device that `welcome` was made for.
    fn welcome_key_packages(
        &self,
        welcome: &Welcome,
    ) -> Result<Vec<(KeyPackageRef, KeyPackageBundle)>, E2eeError> {
        let mls = self.storage.mls();
        let mut kept = Vec::new();
        for secrets in welcome.secrets() {
            let hash_ref = secrets.new_member();
            if let Some(bundle) = mls
                .key_package::<_, KeyPackageBundle>(&hash_ref)
                .map_err(E2eeError::mls)?
            {
                kept.push((hash_ref, bundle));
            }
        }
        Ok(kept)
    }

    fn join_welcome(
        &mut self,
        host: &str,
        item: &WelcomeItem,
        group: &Group,
        resolver: &dyn CertResolver,
        welcome: Welcome,
        old: Option<MlsGroup>,
    ) -> Result<Joined, E2eeError> {
        let provider = self.provider();
        let staged = StagedWelcome::build_from_welcome(&provider, &join_config(), welcome)
            .map_err(E2eeError::mls)?
            .replace_old_group()
            .build()
            .map_err(E2eeError::mls)?;
        let ext = GroupExt::from_extensions(staged.group_context().extensions())?;
        if !ext.matches(host, group)
            || B64(staged.group_context().group_id().as_slice().to_vec()) != item.group_id
            || staged.group_context().epoch().as_u64() != item.epoch
        {
            return Err(E2eeError::GroupMismatch);
        }
        let gives_way = self.gives_way(&item.group_id, &Home::of(&ext))?;
        let own = staged.own_leaf_index();
        // Made for a key package older than the signer is kept: joined again from outside.
        if let Some(me) = staged.members().find(|m| m.index == own)
            && self.signer(&B64(me.signature_key.clone())).is_err()
        {
            self.set_rejoin(host, &item.group_id)?;
            return Err(E2eeError::malformed("missing MLS signer"));
        }
        let leaves = staged
            .members()
            .filter(|m| m.index != own)
            .map(trust::Leaf::from)
            .collect();
        let held = self.check_tree(host, &ext, leaves, true, resolver)?;
        if let Some(leaf) = held.first()
            && self.stays_out(&item.group_id)
        {
            return Err(trust::not_approved(&leaf.held.device));
        }
        // Only now: everything about the Welcome is checked.
        if gives_way {
            self.give_way(&item.group_id)?;
        }
        if let Some(mut old) = old {
            old.delete(self.storage.mls()).map_err(E2eeError::mls)?;
        }
        let joined = staged.into_group(&provider).map_err(E2eeError::mls)?;
        self.after_join(&joined, ext, true, held)?;
        Ok(Joined {
            group_id: item.group_id.clone(),
            epoch: joined.epoch().as_u64(),
            already_member: false,
        })
    }

    /// Processes a commit from `mls.commit` or `GET .../commits` (§4.4.1).
    /// Validates every added or updated leaf (§4.2.4) and the proposal types
    /// (§4.2.2) before merging, then derives the new epoch's history secret.
    ///
    /// # Errors
    ///
    /// [`E2eeError::CertPending`] (retry later), or if the commit is invalid
    /// (the device then resyncs, §4.4.7), but for [`E2eeError::NotApproved`]: the group then
    /// stays at its epoch and nothing is sent in it ([`Self::held_by`]) until the commit is
    /// accepted or the group is joined again without the device.
    pub fn process_commit(
        &mut self,
        ev: &CommitEvent,
        resolver: &dyn CertResolver,
    ) -> Result<CommitOutcome, E2eeError> {
        self.refused_leaf = None;
        let result = self.take_commit(ev, resolver);
        if result.is_err() {
            self.note_refused(&ev.group_id)?;
        }
        self.recheck(None, resolver)?;
        result
    }

    #[allow(clippy::too_many_lines)]
    fn take_commit(
        &mut self,
        ev: &CommitEvent,
        resolver: &dyn CertResolver,
    ) -> Result<CommitOutcome, E2eeError> {
        let Some(mut group) = self.load_group(&ev.group_id)? else {
            return Ok(CommitOutcome::NotMember);
        };
        if !group.is_active() {
            return Ok(CommitOutcome::NotMember);
        }
        let mut record = self.record(&ev.group_id)?;
        let have = group.epoch().as_u64();
        // The commit of an unanswered join comes back: the host took it.
        if record.unconfirmed_join && record.unconfirmed_commit.as_ref() == Some(&ev.commit) {
            self.external_join_accepted(&ev.group_id, &ev.commit)?;
            return Ok(CommitOutcome::Applied {
                epoch: have,
                removed: false,
                outgoing: Vec::new(),
            });
        }
        if ev.epoch <= have {
            return Ok(CommitOutcome::Duplicate);
        }
        if ev.epoch > have + 1 {
            return Ok(CommitOutcome::PendingEpoch { have });
        }
        if let Some(pending) = &record.pending_commit {
            if *pending == ev.commit {
                return self.commit_accepted(&ev.group_id, resolver);
            }
            // Another commit won the epoch.
            group
                .clear_pending_commit(self.storage.mls())
                .map_err(E2eeError::mls)?;
            record.pending_commit = None;
            record.pending_own_adds.clear();
            self.save_record(&record)?;
        }
        let MlsMessageBodyIn::PublicMessage(pm) = parse_mls(&ev.commit)? else {
            return Err(E2eeError::Profile(
                "handshake must be a PublicMessage".into(),
            ));
        };
        let processed = group
            .process_message(&self.provider(), ProtocolMessage::from(pm))
            .map_err(E2eeError::mls)?;
        let sender = processed.sender().clone();
        let staged = match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(s) => s,
            ProcessedMessageContent::ProposalMessage(p) => {
                if !allowed_proposal(p.proposal().proposal_type()) {
                    return Err(E2eeError::Profile("proposal type not allowed".into()));
                }
                if let openmls::prelude::Proposal::Add(a) = p.proposal() {
                    self.gained_leaf(&record.ext, a.key_package().leaf_node(), resolver)?;
                }
                if let openmls::prelude::Proposal::Update(u) = p.proposal() {
                    let Sender::Member(index) = sender else {
                        return Err(E2eeError::Profile("an update from outside".into()));
                    };
                    self.kept_leaf(&record.ext, &group, index, u.leaf_node(), resolver)?;
                }
                group
                    .store_pending_proposal(self.storage.mls(), *p)
                    .map_err(E2eeError::mls)?;
                return Ok(CommitOutcome::ProposalStored);
            }
            _ => return Err(E2eeError::Profile("expected a commit".into())),
        };
        if let Some(bad) = staged
            .queued_proposals()
            .map(|q| q.proposal().proposal_type())
            .find(|t| !allowed_proposal(*t))
        {
            return Err(E2eeError::Profile(format!("proposal {bad:?} not allowed")));
        }
        let mut new_devices = Vec::new();
        // Leaves the group gains must be approved devices (§4.2.7); leaves of members that
        // update themselves were checked when they joined.
        let mut pending = false;
        for add in staged.add_proposals() {
            match self.gained_leaf(
                &record.ext,
                add.add_proposal().key_package().leaf_node(),
                resolver,
            ) {
                Ok(d) => new_devices.push(d),
                // The others are asked about too, so that they are fetched together.
                Err(E2eeError::CertPending) => pending = true,
                Err(err) => return Err(err),
            }
        }
        if pending {
            return Err(E2eeError::CertPending);
        }
        for upd in staged.update_proposals() {
            let Sender::Member(index) = upd.sender() else {
                return Err(E2eeError::Profile("an update from outside".into()));
            };
            let leaf = upd.update_proposal().leaf_node();
            self.kept_leaf(&record.ext, &group, *index, leaf, resolver)?;
        }
        if let Some(leaf) = staged.update_path_leaf_node() {
            match sender {
                Sender::NewMemberCommit => {
                    new_devices.push(self.gained_leaf(&record.ext, leaf, resolver)?);
                }
                Sender::Member(index) => {
                    self.kept_leaf(&record.ext, &group, index, leaf, resolver)?;
                }
                _ => return Err(E2eeError::Profile("a commit from outside".into())),
            }
        }
        let removed = staged.self_removed();
        // A commit that builds on an unanswered join proves that the host took it. The key of
        // the joined epoch is stored before the group moves on.
        if let Some(commit) = record
            .unconfirmed_commit
            .clone()
            .filter(|_| record.unconfirmed_join)
        {
            self.external_join_accepted(&ev.group_id, &commit)?;
        }
        let leaving = Self::leaving(&group, &staged);
        group
            .merge_staged_commit(&self.provider(), *staged)
            .map_err(E2eeError::mls)?;
        self.note_removed(&group, leaving);
        if removed || !group.is_active() {
            return Ok(CommitOutcome::Applied {
                epoch: ev.epoch,
                removed: true,
                outgoing: Vec::new(),
            });
        }
        self.store_epoch_secret(&group)?;
        let me = self.device();
        let mut record = self.record(&ev.group_id)?;
        if record.ext.kind == GroupKind::Personal {
            record.owed_sync.extend(
                new_devices
                    .into_iter()
                    .filter(|d| d.fid == me.fid && *d != me),
            );
        }
        Self::forget_gone(&mut record, &group);
        self.keep_keys(&group)?;
        self.save_record(&record)?;
        let outgoing = self.sync_when_approved(&ev.group_id, resolver)?;
        Ok(CommitOutcome::Applied {
            epoch: group.epoch().as_u64(),
            removed: false,
            outgoing,
        })
    }

    // ----- application messages (§4.6.5) ------------------------------------

    fn app_message(
        &self,
        group: &mut MlsGroup,
        body: &AppBody,
        recipients: Vec<DeviceRef>,
        request_id: Option<String>,
        fulfills: Option<Vec<FulfillEntry>>,
    ) -> Result<AppMessageRequest, E2eeError> {
        let record = self.record(&B64(group.group_id().as_slice().to_vec()))?;
        self.check_not_held(&record, group)?;
        self.seal_app(group, body, recipients, request_id, fulfills)
    }

    /// [`Self::app_message`] without asking whether the group is held. Only for a revocation
    /// ([`Self::revocation_message`]), which is public.
    fn seal_app(
        &self,
        group: &mut MlsGroup,
        body: &AppBody,
        recipients: Vec<DeviceRef>,
        request_id: Option<String>,
        fulfills: Option<Vec<FulfillEntry>>,
    ) -> Result<AppMessageRequest, E2eeError> {
        let gid = B64(group.group_id().as_slice().to_vec());
        let mut record = self.record(&gid)?;
        let epoch = group.epoch().as_u64();
        if record.targeted_epoch != epoch {
            record.targeted_epoch = epoch;
            record.targeted_count = 0;
        }
        if record.targeted_count >= MAX_TARGETED_PER_EPOCH {
            return Err(E2eeError::Limit("targeted messages in this epoch".into()));
        }
        let signer = self.signer(&record.mls_key)?;
        let msg = group
            .create_message(&self.provider(), &signer, &body.to_bytes()?)
            .map_err(E2eeError::mls)?;
        record.targeted_count += 1;
        self.save_record(&record)?;
        Ok(AppMessageRequest {
            group_id: gid,
            epoch,
            message: mls_out_bytes(&msg)?,
            recipients,
            history_request_id: request_id,
            fulfills,
        })
    }

    /// `device_sync` messages with every trusted key and the vault key, to
    /// `to` (new devices of this actor), in parts of 1000 keys (§4.6.5).
    fn device_sync_messages(
        &self,
        group: &mut MlsGroup,
        to: &[DeviceRef],
    ) -> Result<Vec<AppMessageRequest>, E2eeError> {
        let keys: Vec<SyncKey> = self
            .trusted_keys()?
            .into_iter()
            .map(|(_, s)| SyncKey {
                group_id: s.entry.group_id,
                epoch: s.entry.epoch,
                channel_id: s.entry.channel_id,
                key: s.entry.key,
                home: None,
            })
            .collect();
        let vault = self.sealing_vault()?.map(|v| VaultKeyShare {
            vault_id: v.vault_id,
            key: v.key,
        });
        let request_key = self.request_key()?.map(|k| RequestKeyShare {
            key_id: k.key_id.clone(),
            public: k.public.clone(),
            private: B64(k.private_bytes().to_vec()),
        });
        let chunks: Vec<&[SyncKey]> = if keys.is_empty() {
            vec![&[]]
        } else {
            keys.chunks(MAX_KEYS_PER_MESSAGE).collect()
        };
        let n = chunks.len();
        let mut out = Vec::new();
        for (i, chunk) in chunks.into_iter().enumerate() {
            let mut keys = chunk.to_vec();
            let mut told = HashSet::new();
            for k in &mut keys {
                if told.insert(k.group_id.clone()) {
                    k.home = self.group_home(&k.group_id)?;
                }
            }
            let body = AppBody::DeviceSync {
                part: u32::try_from(i).unwrap_or(u32::MAX),
                last: i + 1 == n,
                vault: if i == 0 { vault.clone() } else { None },
                keys,
                request_key: if i == 0 { request_key.clone() } else { None },
            };
            out.push(self.app_message(group, &body, to.to_vec(), None, None)?);
        }
        Ok(out)
    }

    /// Processes a delivered application message (`mls.app_message`).
    ///
    /// # Errors
    ///
    /// If the sender is not allowed to send that type (§4.6.5). [`E2eeError::CertPending`] if
    /// the message can be taken once a certificate or an approval is there.
    #[allow(clippy::too_many_lines)]
    pub fn process_app_message(
        &mut self,
        msg: &AppMessage,
        resolver: &dyn CertResolver,
    ) -> Result<AppMessageOutcome, E2eeError> {
        let Some(mut group) = self.load_group(&msg.group_id)? else {
            return Ok(AppMessageOutcome::PendingEpoch);
        };
        if !group.is_active() {
            return Ok(AppMessageOutcome::Ignored);
        }
        if msg.epoch > group.epoch().as_u64() {
            return Ok(AppMessageOutcome::PendingEpoch);
        }
        let record = self.record(&msg.group_id)?;
        // A device that is not approved has no say in this actor's keys. Asked before the
        // message is opened, which works only once.
        if record.ext.kind == GroupKind::Personal && self.checks() {
            self.check_own_sender(&group, &msg.sender, resolver)?;
        }
        let MlsMessageBodyIn::PrivateMessage(pm) = parse_mls(&msg.message)? else {
            return Err(E2eeError::Profile(
                "application messages are PrivateMessages".into(),
            ));
        };
        let Ok(processed) = group.process_message(&self.provider(), ProtocolMessage::from(pm))
        else {
            // Duplicate, too old or undecryptable: drop silently (§4.10).
            return Ok(AppMessageOutcome::Ignored);
        };
        // The leaf credential was validated when the sender joined.
        let sender = HarmonyCredential::from_mls(processed.credential())?.device()?;
        let sender = device_ref(&sender);
        if sender != msg.sender {
            return Err(E2eeError::Verification(
                "sender differs from the host's claim".into(),
            ));
        }
        let ProcessedMessageContent::ApplicationMessage(app) = processed.into_content() else {
            return Err(E2eeError::Profile("expected an application message".into()));
        };
        let plain = app.into_bytes();
        match AppBody::from_bytes(&plain)? {
            AppBody::HistoryShare { request_id, keys } => {
                let mut stored = 0;
                for k in keys {
                    if k.key.as_slice().len() != 32 {
                        continue;
                    }
                    let entry = HistoryKeyEntry {
                        group_id: k.group_id,
                        epoch: k.epoch,
                        channel_id: Some(k.channel_id),
                        key: k.key,
                        source: KeySource::Shared,
                        added_at: self.now_ms(),
                        home: None,
                    };
                    stored += usize::from(self.store_candidate(entry, &sender)?);
                }
                Ok(AppMessageOutcome::HistoryShare { request_id, stored })
            }
            AppBody::RequestKey { request_key } => {
                if record.ext.kind != GroupKind::Personal || sender.fid != self.device.fid {
                    return Err(E2eeError::Profile("request_key from another actor".into()));
                }
                let adopted = self.adopt_request_key(&request_key)?;
                Ok(AppMessageOutcome::RequestKey { adopted })
            }
            AppBody::VaultKey { vault } => {
                if record.ext.kind != GroupKind::Personal || sender.fid != self.device.fid {
                    return Err(E2eeError::Profile("vault_key from another actor".into()));
                }
                let new = self.take_offer(&vault)?;
                Ok(AppMessageOutcome::VaultKey { new })
            }
            AppBody::Unknown => Ok(AppMessageOutcome::Ignored),
            AppBody::Revocation(claim) => Ok(AppMessageOutcome::Revocation {
                fid: claim.revocation.fid.clone(),
                doubted: plain.len() <= told::MAX_MESSAGE && self.take_told(*claim, resolver)?,
            }),
            AppBody::DeviceSync {
                vault,
                keys,
                request_key,
                ..
            } => {
                if record.ext.kind != GroupKind::Personal || sender.fid != self.device.fid {
                    return Err(E2eeError::Profile("device_sync from another actor".into()));
                }
                if let Some(k) = &request_key {
                    self.adopt_request_key(k)?;
                }
                let mut stored = 0;
                for k in keys {
                    if k.key.as_slice().len() != 32 {
                        continue;
                    }
                    self.take_home(&k.group_id, k.home.as_ref())?;
                    self.store_own_key(
                        HistoryKeyEntry {
                            group_id: k.group_id,
                            epoch: k.epoch,
                            channel_id: k.channel_id,
                            key: k.key,
                            source: KeySource::DeviceSync,
                            added_at: self.now_ms(),
                            home: None,
                        },
                        Some(sender.clone()),
                    )?;
                    stored += 1;
                }
                let vault_key = match vault {
                    Some(v)
                        if v.key.as_slice().len() == 32
                            && !self.is_old_vault(&v.vault_id)?
                            && !self.vault_key_revoked(&v.key)? =>
                    {
                        if self.vault_state()?.is_none() {
                            self.save_vault(&VaultState {
                                vault_id: v.vault_id,
                                key: v.key,
                                resent: true,
                                made: false,
                            })?;
                            true
                        } else {
                            self.take_offer(&v)?;
                            false
                        }
                    }
                    _ => false,
                };
                Ok(AppMessageOutcome::DeviceSync { stored, vault_key })
            }
        }
    }

    // ----- DM request key (§4.3.8) --------------------------------------------

    fn stored_request_keys(&self) -> Result<Vec<StoredRequestKey>, E2eeError> {
        let mut keys: Vec<StoredRequestKey> = self
            .storage
            .scan(REQUEST_KEY_PREFIX)?
            .into_iter()
            .filter_map(|(_, raw)| serde_json::from_slice(&raw).ok())
            .collect();
        keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));
        Ok(keys)
    }

    fn pair_of(k: StoredRequestKey) -> RequestKeyPair {
        RequestKeyPair::from_parts(&k.key_id, k.public, k.private.0)
    }

    /// The current DM request key of this actor, if this device has one.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn request_key(&self) -> Result<Option<RequestKeyPair>, E2eeError> {
        let current = self.current_request_key_id()?;
        let mut keys = self.stored_request_keys()?;
        let at = keys
            .iter()
            .position(|k| Some(&k.key_id) == current.as_ref());
        Ok(match at {
            Some(at) => Some(keys.swap_remove(at)),
            None => keys.pop(),
        }
        .map(Self::pair_of))
    }

    /// Whether this device has the private half of the DM request key `key_id`.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn holds_request_key(&self, key_id: &str) -> Result<bool, E2eeError> {
        Ok((self.stored_request_keys()?.iter()).any(|k| k.key_id == key_id))
    }

    /// Whether this device is in the actor's personal group, where it is sent their keys.
    #[must_use]
    pub fn in_personal_group(&self) -> bool {
        (self.device.personal_group.as_ref()).is_some_and(|gid| self.active_group(gid).is_ok())
    }

    fn save_request_key(&self, k: &StoredRequestKey) -> Result<(), E2eeError> {
        self.storage.put(
            &format!("{REQUEST_KEY_PREFIX}{}", k.key_id),
            &serde_json::to_vec(k)?,
        )?;
        let current = self.current_request_key_id()?;
        let mut keys = self.stored_request_keys()?;
        let surplus = keys.len().saturating_sub(KEPT_KEYS);
        // Never the key just saved, whatever its date. Nothing is sealed to an unpublished
        // key, so those go first.
        keys.retain(|o| o.key_id != k.key_id && Some(&o.key_id) != current.as_ref());
        keys.sort_by_key(|o| !o.unpublished);
        for old in keys.iter().take(surplus) {
            self.storage
                .delete(&format!("{REQUEST_KEY_PREFIX}{}", old.key_id))?;
        }
        Ok(())
    }

    /// Stores a key another device of this actor made. It becomes the current key if it is newer.
    fn adopt_request_key(&self, share: &RequestKeyShare) -> Result<bool, E2eeError> {
        if !crate::ulid::is_ulid(&share.key_id) || share.private.as_slice().is_empty() {
            return Err(E2eeError::malformed("request key"));
        }
        let newest = match self.current_request_key_id()? {
            Some(id) => Some(id),
            None => self.stored_request_keys()?.pop().map(|k| k.key_id),
        };
        let adopted = newest.is_none_or(|n| n < share.key_id);
        self.save_request_key(&StoredRequestKey {
            key_id: share.key_id.clone(),
            public: share.public.clone(),
            private: share.private.clone(),
            unpublished: false,
        })?;
        if adopted {
            self.storage
                .put(CURRENT_REQUEST_KEY, share.key_id.as_bytes())?;
        }
        Ok(adopted)
    }

    /// Takes the key the provider published as the current one (§4.3.8), once its statement
    /// verifies, and drops the newer keys this device made that were never published: another
    /// device published first. A key that may have been published stays.
    ///
    /// # Errors
    ///
    /// If the statement does not verify, which leaves every key, or storage fails.
    pub fn keep_request_key(
        &self,
        published: &RequestKeyStatement,
        resolver: &dyn CertResolver,
    ) -> Result<(), E2eeError> {
        self.verify_request_key(published, &self.device.fid, resolver)?;
        for k in self.stored_request_keys()? {
            if k.unpublished && k.key_id > published.key_id {
                self.storage
                    .delete(&format!("{REQUEST_KEY_PREFIX}{}", k.key_id))?;
            }
        }
        self.request_key_published(&published.key_id)?;
        self.storage
            .put(CURRENT_REQUEST_KEY, published.key_id.as_bytes())?;
        Ok(())
    }

    /// Notes that the provider published the key `key_id`.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn request_key_published(&self, key_id: &str) -> Result<(), E2eeError> {
        for mut k in self.stored_request_keys()? {
            if k.key_id == key_id && k.unpublished {
                k.unpublished = false;
                self.storage.put(
                    &format!("{REQUEST_KEY_PREFIX}{}", k.key_id),
                    &serde_json::to_vec(&k)?,
                )?;
            }
        }
        Ok(())
    }

    fn current_request_key_id(&self) -> Result<Option<String>, E2eeError> {
        Ok((self.storage.get(CURRENT_REQUEST_KEY)?).and_then(|raw| String::from_utf8(raw).ok()))
    }

    /// Makes a new DM request key, the current one from now on (the first one, or a rotation
    /// after a device was removed, §4.3.8). Publish the statement and, once it is published,
    /// send the messages.
    ///
    /// # Errors
    ///
    /// If signing, storage or the personal group fails.
    pub fn rotate_request_key(
        &mut self,
        resolver: &dyn CertResolver,
    ) -> Result<RequestKeyUpdate, E2eeError> {
        let pair = RequestKeyPair::generate(&self.new_ulid()?)?;
        self.save_request_key(&StoredRequestKey {
            key_id: pair.key_id.clone(),
            public: pair.public.clone(),
            private: B64(pair.private_bytes().to_vec()),
            unpublished: true,
        })?;
        // Also if a clock that is ahead dated an older key later.
        self.storage
            .put(CURRENT_REQUEST_KEY, pair.key_id.as_bytes())?;
        let statement = self.sign_request_key(&pair)?;
        let messages = self.request_key_share(resolver)?;
        Ok(RequestKeyUpdate {
            pair,
            statement,
            messages,
        })
    }

    /// A `request_key` application message with the current DM request key for the actor's
    /// other devices in the personal group (§4.3.8), made in the group's current epoch. None
    /// without a key, a personal group, or another device in it. While a leaf of the group is not
    /// an approved own device the key stays owed ([`Self::settle_group`]).
    ///
    /// # Errors
    ///
    /// If storage or the personal group fails.
    pub fn request_key_share(
        &mut self,
        resolver: &dyn CertResolver,
    ) -> Result<Vec<AppMessageRequest>, E2eeError> {
        if self.request_key()?.is_none() {
            return Ok(Vec::new());
        }
        let Some(gid) = self.device.personal_group.clone() else {
            return Ok(Vec::new());
        };
        if self.active_group(&gid).is_err() {
            return Ok(Vec::new());
        }
        let mut record = self.record(&gid)?;
        record.owed_request_key = true;
        self.save_record(&record)?;
        self.sync_when_approved(&gid, resolver)
    }

    fn sign_request_key(&self, pair: &RequestKeyPair) -> Result<RequestKeyStatement, E2eeError> {
        RequestKeyStatement::sign(
            &self.identity,
            &self.device.fid,
            &self.device.session_id,
            &serial_to_uint64s(self.cert.serial())?,
            pair,
            self.now_ms(),
        )
    }

    /// A fresh statement for the current DM request key (for publishing it again), if there is
    /// one.
    ///
    /// # Errors
    ///
    /// If signing or storage fails.
    pub fn request_key_statement(&self) -> Result<Option<RequestKeyStatement>, E2eeError> {
        self.request_key()?
            .map(|k| self.sign_request_key(&k))
            .transpose()
    }

    /// The statement of the current key if it was made here and is not known to be published.
    ///
    /// # Errors
    ///
    /// If signing or storage fails.
    pub fn unpublished_request_key(&self) -> Result<Option<RequestKeyStatement>, E2eeError> {
        let Some(st) = self.request_key_statement()? else {
            return Ok(None);
        };
        let unpublished = self
            .stored_request_keys()?
            .iter()
            .any(|k| k.key_id == st.key_id && k.unpublished);
        Ok(unpublished.then_some(st))
    }

    /// Signs the first message of a request to `to` (§4.3.8) with this session's identity key.
    ///
    /// # Errors
    ///
    /// If the text is too long or signing fails.
    pub fn sign_request(
        &self,
        to: &str,
        host: &str,
        channel_id: &str,
        channel_type: &str,
        display_name: Option<&str>,
        text: &str,
    ) -> Result<RequestPayload, E2eeError> {
        RequestPayload::sign(
            &self.identity,
            &RequestDraft {
                from: &self.device.fid,
                to,
                host,
                channel_id,
                channel_type,
                display_name,
                text,
                session_id: &self.device.session_id,
                serial: &serial_to_uint64s(self.cert.serial())?,
                sent_at: self.now_ms(),
            },
        )
    }

    /// Opens the raw bytes of a request sealed to one of this actor's request keys.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Verification`] if this device does not hold the key or it does not open.
    pub fn open_request_bytes(
        &self,
        sealed: &SealedRequest,
        to: &str,
        from: &str,
        channel_id: &str,
    ) -> Result<Vec<u8>, E2eeError> {
        let key = self
            .stored_request_keys()?
            .into_iter()
            .find(|k| k.key_id == sealed.key_id)
            .map(Self::pair_of)
            .ok_or_else(|| E2eeError::Verification("the request key is gone".into()))?;
        key.open(sealed, to, from, channel_id)
    }

    /// Opens a request and parses it. The signature is checked by
    /// [`RequestPayload::verify`].
    ///
    /// # Errors
    ///
    /// If it does not open or is not a request.
    pub fn open_request(
        &self,
        sealed: &SealedRequest,
        to: &str,
        from: &str,
        channel_id: &str,
    ) -> Result<RequestPayload, E2eeError> {
        RequestPayload::from_bytes(&self.open_request_bytes(sealed, to, from, channel_id)?)
    }

    // ----- history keys (§4.6) ------------------------------------------------

    /// The records that this actor's vault and other devices may get, the most trusted first, so
    /// that a receiver which keeps one key per epoch takes the best.
    fn trusted_keys(&self) -> Result<Vec<(String, StoredKey)>, E2eeError> {
        let mut out: Vec<(String, StoredKey)> = self
            .storage
            .scan("hk/")?
            .into_iter()
            .filter_map(|(k, v)| serde_json::from_slice::<StoredKey>(&v).ok().map(|s| (k, s)))
            .filter(|(_, s)| s.is_trusted())
            .collect();
        self.drop_early(&mut out);
        out.sort_by_key(|(_, s)| s.rank().0);
        Ok(out)
    }

    /// Answers `history.request` (§4.6.4 step 4): a `history_share` with the
    /// channel keys this device holds, addressed to the requester only, in
    /// the current epoch of the event's group. Empty if it holds none. Keys of a group that
    /// belongs elsewhere are left out.
    ///
    /// # Errors
    ///
    /// [`E2eeError::GroupMismatch`] if the group to answer in is not the one `expected`
    /// describes, [`E2eeError::NotMember`] if the requester (or this device) is not in it;
    /// [`E2eeError::Limit`] when the epoch's budget of targeted messages is
    /// used up (retry in the next epoch), or if this device is not in the
    /// group.
    pub fn answer_history_request(
        &mut self,
        ev: &HistoryRequestEvent,
        expected: &ChannelGroup,
    ) -> Result<Vec<AppMessageRequest>, E2eeError> {
        let mut group = self.active_group(&ev.group_id)?;
        self.channel_group(&ev.group_id, &ev.channel_id, expected)?;
        if !self
            .group_members(&ev.group_id)?
            .iter()
            .any(|m| m.device.as_ref() == Some(&ev.requester))
        {
            return Err(E2eeError::NotMember);
        }
        let mut keys = Vec::new();
        for e in &ev.entries {
            if !self.keys_belong(&e.group_id, expected)? {
                continue;
            }
            for k in self.keys_to_hand_on(&ev.channel_id, &e.group_id, e.epoch)? {
                keys.push(SharedKey {
                    channel_id: ev.channel_id.clone(),
                    group_id: e.group_id.clone(),
                    epoch: e.epoch,
                    key: B64(k.to_vec()),
                });
            }
        }
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for chunk in keys.chunks(MAX_KEYS_PER_MESSAGE) {
            let mut fulfills: Vec<FulfillEntry> = chunk
                .iter()
                .map(|k| FulfillEntry {
                    channel_id: k.channel_id.clone(),
                    group_id: k.group_id.clone(),
                    epoch: k.epoch,
                })
                .collect();
            fulfills.dedup();
            let body = AppBody::HistoryShare {
                request_id: ev.request_id.clone(),
                keys: chunk.to_vec(),
            };
            out.push(self.app_message(
                &mut group,
                &body,
                vec![ev.requester.clone()],
                Some(ev.request_id.clone()),
                Some(fulfills),
            )?);
        }
        Ok(out)
    }

    // ----- content (§4.7, §4.8) -----------------------------------------------

    /// Encrypts and signs an envelope for the channel's group at its current
    /// epoch (Appendix A "Send a message"). On `STALE_EPOCH` catch up and
    /// call again with the same `client_ref`.
    ///
    /// # Errors
    ///
    /// [`E2eeError::GroupMismatch`] if the group is not the one `expected` describes; or if the
    /// device is not in the group or the plaintext is too large.
    pub fn encrypt(
        &mut self,
        draft: EnvelopeDraft,
        expected: &ChannelGroup,
    ) -> Result<Envelope, E2eeError> {
        self.encrypt_after(draft, expected, 0)
    }

    /// [`Self::encrypt`], dated later than `after` (ms) also if this device's clock is behind: for
    /// an edit, the date of the last one that was seen, as an older one does not count (§2.9.3).
    ///
    /// # Errors
    ///
    /// As [`Self::encrypt`].
    pub fn encrypt_after(
        &mut self,
        draft: EnvelopeDraft,
        expected: &ChannelGroup,
        after: u64,
    ) -> Result<Envelope, E2eeError> {
        let group = self.active_group(&draft.group_id)?;
        let epoch = group.epoch().as_u64();
        // Only the live group says what the key of this epoch is: a stored key may be wrong or
        // come from somebody else. While a join is unconfirmed not even the group is right.
        let record = self.channel_group(&draft.group_id, &draft.channel_id, expected)?;
        if record.unconfirmed_join {
            return Err(E2eeError::KeyMissing);
        }
        self.check_not_held(&record, &group)?;
        let sk = group
            .export_secret(&self.crypto, EXPORTER_HISTORY, b"", 32)
            .map_err(E2eeError::mls)?;
        let sk: Key32 = Zeroizing::new(
            sk.as_slice()
                .try_into()
                .map_err(|_| E2eeError::mls("exporter length"))?,
        );
        let ck = channel_key(&sk, &draft.channel_id);
        let client_ref = match draft.client_ref {
            Some(r) => r,
            None => B64(self.random::<16>()?.to_vec()),
        };
        let cert_serial = serial_to_uint64s(self.cert.serial())?;
        let client_ts = self.now_ms().max(after.saturating_add(1));
        let mut env = Envelope {
            id: None,
            channel_id: draft.channel_id.clone(),
            kind: draft.kind,
            target_id: draft.target_id.clone(),
            author: self.device.fid.clone(),
            session_id: self.device.session_id.clone(),
            cert_serial: cert_serial.clone(),
            group_id: draft.group_id.clone(),
            epoch,
            nonce: B64::default(),
            ciphertext: B64::default(),
            client_ref: client_ref.clone(),
            client_ts,
            attachment_ids: draft.attachment_ids,
            mention_hints: draft.mention_hints,
            reaction_tag: draft.reaction_tag,
            signature: B64::default(),
            created_at: None,
        };
        let payload = Payload {
            context: CTX_CONTENT.to_owned(),
            channel_id: draft.channel_id,
            kind: draft.kind,
            target_id: draft.target_id,
            author: env.author.clone(),
            session_id: env.session_id.clone(),
            cert_serial,
            client_ref,
            client_ts,
            body: draft.body,
        };
        let content = SignedContent::sign(payload, &self.identity)?;
        seal_content(&mut env, &content, &ck, self.random::<24>()?)?;
        env.sign_outer(&self.identity)?;
        self.channel_used(&env.channel_id, &env.group_id)?;
        Ok(env)
    }

    /// A reaction to `target` (§4.7.4), with the emoji's picture if it has one. The tag uses the
    /// target's channel key; the envelope itself the current epoch's.
    ///
    /// # Errors
    ///
    /// [`E2eeError::KeyMissing`] if the target's key is not available.
    pub fn react(
        &mut self,
        group_id: &B64,
        target: &Envelope,
        emoji: &Emoji,
        expected: &ChannelGroup,
    ) -> Result<Envelope, E2eeError> {
        let tag = self.reaction_tag(target, emoji)?;
        self.encrypt(
            EnvelopeDraft {
                channel_id: target.channel_id.clone(),
                group_id: group_id.clone(),
                kind: EnvelopeKind::Reaction,
                target_id: target.id.clone(),
                body: serde_json::json!({ "emoji": emoji }),
                attachment_ids: emoji.picture().iter().map(|p| p.id.clone()).collect(),
                mention_hints: None,
                reaction_tag: Some(B64(tag.to_vec())),
                client_ref: None,
            },
            expected,
        )
    }

    /// The reaction tag of `emoji` on `target` (§4.7.4).
    ///
    /// # Errors
    ///
    /// [`E2eeError::KeyMissing`] if the target's key is not available.
    pub fn reaction_tag(&self, target: &Envelope, emoji: &Emoji) -> Result<[u8; 16], E2eeError> {
        let ck = self.key_of(target).ok_or(E2eeError::KeyMissing)?;
        reaction_tag(&ck, emoji)
    }

    /// The emoji a decrypted reaction to `target` shows. `None` if it has none, if its tag is
    /// that of another one (§2.9.3): then one member would decide what the reactions of everybody
    /// with that tag look like; or if its picture is not one of its attachments (§5.11.2).
    #[must_use]
    pub fn reaction_emoji(
        &self,
        target: &Envelope,
        reaction: &Envelope,
        payload: &Payload,
    ) -> Option<Emoji> {
        let emoji = Emoji::from_body(&payload.body["emoji"])?;
        if let Some(picture) = emoji.picture()
            && !reaction.attachment_ids.contains(&picture.id)
        {
            return None;
        }
        let tag = self.reaction_tag(target, &emoji).ok()?;
        (reaction.reaction_tag.as_ref()?.as_slice() == tag).then_some(emoji)
    }

    /// Decrypts and verifies an envelope (§4.8, §4.10).
    pub fn decrypt(&mut self, env: &Envelope, resolver: &dyn CertResolver) -> Decrypted {
        match self.try_decrypt(env, resolver) {
            Ok(d) => d,
            Err(E2eeError::CertPending) => Decrypted::PendingVerify,
            Err(e) => Decrypted::Rejected(e.to_string()),
        }
    }

    fn try_decrypt(
        &mut self,
        env: &Envelope,
        resolver: &dyn CertResolver,
    ) -> Result<Decrypted, E2eeError> {
        let held = self.held_keys(&env.channel_id, &env.group_id, env.epoch)?;
        let mut unopened = None;
        let mut refused = None;
        for (k, key) in &held {
            let Some(ck) = Self::open_with(env, key) else {
                continue;
            };
            match open_content(env, &ck) {
                Err(e) => unopened = Some(e),
                Ok((plaintext, content)) => {
                    match self.check_content(env, content, plaintext, resolver) {
                        Ok(d) => {
                            if matches!(d, Decrypted::Ready(_)) {
                                self.key_proven(env, k, key)?;
                                self.channel_used(&env.channel_id, &env.group_id)?;
                            }
                            return Ok(d);
                        }
                        Err(E2eeError::CertPending) => return Err(E2eeError::CertPending),
                        Err(e) => refused = Some(e),
                    }
                }
            }
        }
        // The key was there and the message is not valid.
        if let Some(e) = refused {
            return Err(e);
        }
        if !held.iter().any(|(_, s)| s.own_live)
            && self.ensure_live_key(&env.group_id, env.epoch)?
        {
            return self.try_decrypt(env, resolver);
        }
        let reached = self.group_epoch(&env.group_id);
        let Some(err) = unopened else {
            return Ok(match reached {
                Some(e) if env.epoch <= e => Decrypted::PendingKey,
                _ => Decrypted::PendingEpoch,
            });
        };
        if reached.is_some_and(|e| env.epoch > e) {
            // Whatever is held, the own group will tell the key.
            return Ok(Decrypted::PendingEpoch);
        }
        match self.keys_failed(env, &held)? {
            Unopened::Bad => Err(err),
            Unopened::Pending => Ok(Decrypted::PendingKey),
        }
    }

    /// Checks everything about a message but its encryption (§4.8, §4.10).
    fn check_content(
        &self,
        env: &Envelope,
        content: SignedContent,
        plaintext: Vec<u8>,
        resolver: &dyn CertResolver,
    ) -> Result<Decrypted, E2eeError> {
        content.payload.check_matches(env)?;
        let fid = env
            .author
            .parse()
            .map_err(|_| E2eeError::Verification("bad author".into()))?;
        let sid = env
            .session_id
            .parse()
            .map_err(|_| E2eeError::Verification("bad session".into()))?;
        let certs = match resolver.session_certs(&fid, &sid) {
            Lookup::Found(c) => c,
            Lookup::Pending => return Ok(Decrypted::PendingVerify),
            Lookup::NotFound => return Err(E2eeError::Verification("unknown session".into())),
        };
        let cert = certs
            .by_serial(&env.cert_serial)
            .ok_or_else(|| E2eeError::Verification("unknown cert serial".into()))?;
        let sent_ms = env.created_at.unwrap_or(env.client_ts);
        cert.verify(&certs.home_server, sent_ms / 1000)
            .map_err(|_| E2eeError::Verification("cert invalid at send time".into()))?;
        env.verify_outer(cert)?;
        content.verify(cert)?;
        let verification = match certs.revoked_at {
            Some(r) if sent_ms >= r => {
                return Ok(Decrypted::Rejected("sent after revocation".into()));
            }
            Some(_) => Verification::RevokedAfter,
            None if cert
                .verify(&certs.home_server, self.now_ms() / 1000)
                .is_ok() =>
            {
                Verification::CurrentVerified
            }
            None => Verification::HistoricallyVerified,
        };
        let signer = Signer {
            device: DeviceId {
                fid,
                session_id: sid,
            },
            key: cert.public_key().fingerprint(),
            sent_ms,
            strict: false,
        };
        // Shown all the same: hiding it would let a server silence people by keeping the
        // approvals back (§4.8.3).
        let certificate = verification;
        let verification = match self.sender_state(&signer, resolver) {
            SenderState::Approved => certificate,
            SenderState::Pending => Verification::ApprovalPending,
            SenderState::Unapproved => Verification::Unapproved,
        };
        Ok(Decrypted::Ready(Box::new(ReadyContent {
            payload: content.payload,
            plaintext,
            verification,
            certificate,
            signer,
        })))
    }

    /// Report evidence for an envelope this device can read (§4.11).
    ///
    /// # Errors
    ///
    /// If the envelope is not readable or its cert is unknown.
    pub fn report_evidence(
        &mut self,
        env: &Envelope,
        resolver: &dyn CertResolver,
    ) -> Result<Evidence, E2eeError> {
        let Decrypted::Ready(ready) = self.decrypt(env, resolver) else {
            return Err(E2eeError::KeyMissing);
        };
        let fid = env
            .author
            .parse()
            .map_err(|_| E2eeError::malformed("author"))?;
        let sid = env
            .session_id
            .parse()
            .map_err(|_| E2eeError::malformed("session"))?;
        let Lookup::Found(certs) = resolver.session_certs(&fid, &sid) else {
            return Err(E2eeError::CertPending);
        };
        let cert = certs
            .by_serial(&env.cert_serial)
            .ok_or(E2eeError::CertPending)?;
        Ok(Evidence {
            envelope: env.clone(),
            plaintext: B64(ready.plaintext),
            cert: cert.to_pem(),
        })
    }

    /// Encrypts a file with a fresh key (§4.7.3). Upload the blob; put the
    /// key material in the message's `AttachmentRef`.
    ///
    /// # Errors
    ///
    /// If randomness fails.
    pub fn encrypt_attachment(&self, plaintext: &[u8]) -> Result<(FileKey, Vec<u8>), E2eeError> {
        let key = Zeroizing::new(self.random::<32>()?);
        encrypt_file(*key, self.random::<15>()?, plaintext)
    }

    // ----- vault (§4.9) ----------------------------------------------------

    fn vault_state(&self) -> Result<Option<VaultState>, E2eeError> {
        Ok(match self.storage.get(VAULT_KEY)? {
            Some(raw) => Some(serde_json::from_slice(&raw)?),
            None => None,
        })
    }

    fn save_vault(&self, v: &VaultState) -> Result<(), E2eeError> {
        if self.is_old_vault(&v.vault_id)? || self.vault_key_revoked(&v.key)? {
            return Err(E2eeError::Profile("this vault key was revoked".into()));
        }
        let same = |old: VaultState| old.vault_id == v.vault_id && old.resent;
        if !self.vault_state()?.is_some_and(same) {
            // What is marked is in another vault, or was marked before it was there.
            for (k, raw) in self.storage.scan("hk/")? {
                let mut s: StoredKey = serde_json::from_slice(&raw)?;
                if s.in_vault {
                    s.in_vault = false;
                    self.storage.put(&k, &serde_json::to_vec(&s)?)?;
                }
            }
        }
        self.storage.put(VAULT_KEY, &serde_json::to_vec(v)?)?;
        Ok(())
    }

    /// The key to seal, wrap and register with. None that was revoked.
    fn sealing_key32(&self) -> Result<(String, Key32), E2eeError> {
        match self.sealing_vault()? {
            Some(_) => self.vault_key32(),
            None => Err(E2eeError::VaultUnavailable),
        }
    }

    fn vault_key32(&self) -> Result<(String, Key32), E2eeError> {
        let v = self.vault_state()?.ok_or(E2eeError::VaultUnavailable)?;
        let arr: [u8; 32] = v
            .key
            .as_slice()
            .try_into()
            .map_err(|_| E2eeError::malformed("vault key"))?;
        Ok((v.vault_id, Zeroizing::new(arr)))
    }

    fn new_ulid(&self) -> Result<String, E2eeError> {
        Ok(ulid(self.now_ms(), self.random::<10>()?))
    }

    /// The vault id, if this device holds the vault key.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn vault_id(&self) -> Result<Option<String>, E2eeError> {
        Ok(self.vault_state()?.map(|v| v.vault_id))
    }

    /// Creates the vault on the first device (§4.9.3): a fresh `VK`.
    /// Returns the `POST /vault` body; add wrappers with
    /// [`Self::vault_prf_wrapper`].
    ///
    /// # Errors
    ///
    /// If a vault key is already held.
    pub fn vault_create(&mut self) -> Result<VaultInfo, E2eeError> {
        if self.vault_state()?.is_some() {
            return Err(E2eeError::Profile("vault exists".into()));
        }
        let vault_id = self.new_ulid()?;
        let key = Zeroizing::new(self.random::<32>()?);
        self.save_vault(&VaultState {
            vault_id: vault_id.clone(),
            key: B64(key.to_vec()),
            resent: true,
            made: false,
        })?;
        Ok(VaultInfo {
            vault_id,
            wrappers: Vec::new(),
            record_count: 0,
        })
    }

    /// A PRF wrapper for `VK` (§4.9.2). `prf_output` is the 32 bytes the
    /// platform's WebAuthn PRF returned for [`vault::prf_salt`].
    ///
    /// # Errors
    ///
    /// [`E2eeError::VaultUnavailable`] without a vault key.
    pub fn vault_prf_wrapper(
        &self,
        credential_id: &[u8],
        rp_id: &str,
        prf_output: &[u8; 32],
    ) -> Result<Wrapper, E2eeError> {
        let (vault_id, vk) = self.sealing_key32()?;
        let id = self.new_ulid()?;
        let wk = vault::prf_wrapping_key(prf_output, credential_id);
        let (nonce, wrapped_key) = vault::wrap_key(&vault_id, &id, &wk, &vk, self.random::<24>()?)?;
        Ok(Wrapper {
            id,
            kind: WrapperKind::Prf,
            credential_id: Some(B64(credential_id.to_vec())),
            rp_id: Some(rp_id.to_owned()),
            nonce,
            wrapped_key,
            created_at: self.now_ms(),
        })
    }

    /// Unlocks the vault with a PRF output for `credential_id` (§4.9.3).
    ///
    /// # Errors
    ///
    /// [`E2eeError::VaultUnavailable`] if no wrapper matches or the PRF
    /// output is wrong.
    pub fn vault_unlock_prf(
        &mut self,
        info: &VaultInfo,
        credential_id: &[u8],
        prf_output: &[u8; 32],
    ) -> Result<(), E2eeError> {
        let vk = Self::open_prf(info, credential_id, prf_output)?;
        self.save_vault(&VaultState {
            vault_id: info.vault_id.clone(),
            key: B64(vk.to_vec()),
            resent: true,
            made: true,
        })
    }

    fn open_prf(
        info: &VaultInfo,
        credential_id: &[u8],
        prf_output: &[u8; 32],
    ) -> Result<Key32, E2eeError> {
        let wk = vault::prf_wrapping_key(prf_output, credential_id);
        info.wrappers
            .iter()
            .filter(|w| {
                w.kind == WrapperKind::Prf
                    && w.credential_id.as_ref().map(B64::as_slice) == Some(credential_id)
            })
            .find_map(|w| vault::unwrap_key(&info.vault_id, w, &wk).ok())
            .ok_or(E2eeError::VaultUnavailable)
    }

    /// A recovery-code wrapper (§4.9.2; deferred in v0.1, §9.2). Returns the
    /// code to show once and the wrapper to upload.
    ///
    /// # Errors
    ///
    /// [`E2eeError::VaultUnavailable`] without a vault key.
    #[cfg(feature = "recovery-code")]
    pub fn vault_recovery_wrapper(&self) -> Result<(String, Wrapper), E2eeError> {
        let (vault_id, vk) = self.sealing_key32()?;
        let code = vault::recovery_code(self.random::<16>()?);
        let id = self.new_ulid()?;
        let wk = vault::recovery_wrapping_key(&code);
        let (nonce, wrapped_key) = vault::wrap_key(&vault_id, &id, &wk, &vk, self.random::<24>()?)?;
        Ok((
            code,
            Wrapper {
                id,
                kind: WrapperKind::Recovery,
                credential_id: None,
                rp_id: None,
                nonce,
                wrapped_key,
                created_at: self.now_ms(),
            },
        ))
    }

    /// Unlocks the vault with a recovery code.
    ///
    /// # Errors
    ///
    /// [`E2eeError::VaultUnavailable`] if the code is wrong.
    #[cfg(feature = "recovery-code")]
    pub fn vault_unlock_recovery(&mut self, info: &VaultInfo, code: &str) -> Result<(), E2eeError> {
        let vk = Self::open_recovery(info, code)?;
        self.save_vault(&VaultState {
            vault_id: info.vault_id.clone(),
            key: B64(vk.to_vec()),
            resent: true,
            made: true,
        })
    }

    #[cfg(feature = "recovery-code")]
    fn open_recovery(info: &VaultInfo, code: &str) -> Result<Key32, E2eeError> {
        let wk = vault::recovery_wrapping_key(code);
        info.wrappers
            .iter()
            .filter(|w| w.kind == WrapperKind::Recovery)
            .find_map(|w| vault::unwrap_key(&info.vault_id, w, &wk).ok())
            .ok_or(E2eeError::VaultUnavailable)
    }

    /// Records with every key not yet in the vault, for
    /// `POST /vault/records` (§4.9.1); the network layer calls this at most
    /// every 5 minutes. The keys are not marked: when the server has answered
    /// with success, hand the batch to [`Self::vault_mark_uploaded`], so a
    /// failed upload is made again. Once per vault, keys that older versions
    /// marked before the server answered are included again.
    ///
    /// # Errors
    ///
    /// [`E2eeError::VaultUnavailable`] without a vault key.
    pub fn vault_records_to_upload(&self) -> Result<VaultBatch, E2eeError> {
        let (vault_id, vk) = self.sealing_key32()?;
        let full = !self.vault_state()?.is_some_and(|v| v.resent);
        let mut pending = self.trusted_keys()?;
        pending.retain(|(_, s)| {
            if full {
                s.entry.source != KeySource::Vault
            } else {
                !s.in_vault
            }
        });
        let mut records = Vec::new();
        let mut keys = Vec::new();
        for chunk in pending.chunks(vault::MAX_KEYS_PER_RECORD) {
            let mut entries: Vec<HistoryKeyEntry> =
                chunk.iter().map(|(_, s)| s.entry.clone()).collect();
            let mut told = HashSet::new();
            for e in &mut entries {
                if told.insert(e.group_id.clone()) {
                    e.home = self.group_home(&e.group_id)?;
                }
            }
            let id = self.new_ulid()?;
            records.push(vault::seal_record(
                &vault_id,
                &id,
                &vk,
                self.random::<24>()?,
                &entries,
            )?);
            keys.extend(chunk.iter().map(|(k, s)| (k.clone(), s.entry.key.clone())));
        }
        Ok(VaultBatch {
            records,
            vault_id,
            keys,
            full,
        })
    }

    /// The server accepted the records of `batch`: mark its keys as in the vault. A key that
    /// was replaced meanwhile stays unmarked, and so do all if the vault is another one by now.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn vault_mark_uploaded(&mut self, batch: &VaultBatch) -> Result<(), E2eeError> {
        if self
            .vault_state()?
            .is_none_or(|v| v.vault_id != batch.vault_id)
        {
            return Ok(());
        }
        for (k, key) in &batch.keys {
            if let Some(raw) = self.storage.get(k)? {
                let mut s: StoredKey = serde_json::from_slice(&raw)?;
                if s.entry.key == *key && !s.in_vault {
                    s.in_vault = true;
                    self.storage.put(k, &serde_json::to_vec(&s)?)?;
                }
            }
        }
        if batch.full
            && let Some(mut v) = self.vault_state()?
        {
            v.resent = true;
            self.storage.put(VAULT_KEY, &serde_json::to_vec(&v)?)?;
        }
        Ok(())
    }

    /// Imports vault records (`GET /vault/records`). A record that does not open (another
    /// device may have sealed it for an earlier vault) is left out and counted.
    ///
    /// # Errors
    ///
    /// [`E2eeError::VaultUnavailable`] without a vault key.
    pub fn vault_import_records(&mut self, records: &[Record]) -> Result<VaultImport, E2eeError> {
        let (vault_id, vk) = self.vault_key32()?;
        self.import_records(records, true, |r| vault::open_record(&vault_id, &vk, r))
    }

    /// `in_use`: the records are in the vault in use, so their keys need no upload.
    fn import_records(
        &mut self,
        records: &[Record],
        in_use: bool,
        open: impl Fn(&Record) -> Result<Vec<HistoryKeyEntry>, E2eeError>,
    ) -> Result<VaultImport, E2eeError> {
        let mut done = VaultImport::default();
        for r in records {
            let Ok(entries) = open(r) else {
                done.skipped += 1;
                continue;
            };
            for mut e in entries {
                if e.key.as_slice().len() != 32 {
                    done.skipped += usize::from(!in_use);
                    continue;
                }
                e.source = if in_use {
                    KeySource::Vault
                } else {
                    KeySource::DeviceSync
                };
                let home = e.home.take();
                self.take_home(&e.group_id, home.as_ref())?;
                if self.store_own_key(e, None)? {
                    done.keys += 1;
                } else if !in_use {
                    done.skipped += 1;
                }
            }
        }
        Ok(done)
    }

    /// Forgets the vault key: the vault is gone or was replaced (spec §4.9.1).
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn vault_forget(&mut self) -> Result<(), E2eeError> {
        self.storage.delete(VAULT_KEY)?;
        Ok(())
    }

    /// The key of the core §9.8 identity backup (§4.9.1).
    ///
    /// # Errors
    ///
    /// [`E2eeError::VaultUnavailable`] without a vault key.
    pub fn identity_backup_key(&self) -> Result<[u8; 32], E2eeError> {
        let (_, vk) = self.vault_key32()?;
        Ok(*vault::identity_backup_key(&vk))
    }
}

// ----- device approval (§4.2.7) ----------------------------------------------

const PIN_PREFIX: &str = "approval-pin/";
const RESET_PREFIX: &str = "approval-reset/";
/// Set once a root of the own actor was seen: from then on there is one (§4.2.7).
const OWN_ROOT_SEEN: &str = "approval-own-root";

#[derive(Serialize, Deserialize, PartialEq, Clone)]
struct Pin {
    root: B64,
    issued_at: u64,
    /// The revocations under this root that were in force, within the limits
    /// ([`ApprovalSet::in_force`]): they stay so, whatever the server shows later.
    #[serde(default)]
    revocations: Vec<Revocation>,
    /// The devices that were approved when the statements were last looked at: session and
    /// fingerprint. `None` from an older version.
    #[serde(default)]
    devices: Option<BTreeSet<(String, B64)>>,
    /// The signers of revocations that did not fit: as long as there are any, nobody is approved.
    #[serde(default)]
    overfull: Vec<B64>,
    /// The date of the first root that was seen, which stays when the root changes (§4.8.3).
    /// `None` from an older version: `issued_at`, as nothing is known of a root before it.
    #[serde(default)]
    first: Option<u64>,
    /// The devices that were approved before and were signed out, or not taken over by the root
    /// that came after.
    #[serde(default)]
    earlier: Vec<EarlierDevice>,
}

/// A device that was approved until some time, for its messages from before (§4.8.3).
#[derive(Serialize, Deserialize, PartialEq, Clone)]
struct EarlierDevice {
    session: String,
    key: B64,
    /// The date of the revocation or of the next root (ms).
    until: u64,
}

/// The earlier devices that are kept of an actor, those that were approved last.
const MAX_EARLIER: usize = 500;

impl Pin {
    /// The date of the first root and the earlier devices, when `set` takes the place of this.
    fn past(self, set: &ApprovalSet) -> (u64, Vec<EarlierDevice>) {
        let first = self.first.unwrap_or(self.issued_at).min(set.root_issued_at);
        let same_root = self.root.as_slice() == set.root;
        let pins = if same_root { set.pins() } else { Vec::new() };
        let mut earlier = self.earlier;
        for (session, key) in self.devices.into_iter().flatten() {
            let Ok(hash) = <[u8; 32]>::try_from(key.as_slice()) else {
                continue;
            };
            let until = if !same_root {
                Some(set.root_issued_at)
            } else if set.is_fingerprint_approved(&session, &hash) {
                None
            } else {
                // A device that is only disputed, or not served any more, was not signed out.
                (pins.iter().filter(|r| r.revokes(&hash)))
                    .map(|r| r.issued_at)
                    .min()
            };
            let Some(until) = until else { continue };
            match (earlier.iter_mut()).find(|e| e.session == session && e.key == key) {
                Some(e) => e.until = e.until.max(until),
                None => earlier.push(EarlierDevice {
                    session,
                    key,
                    until,
                }),
            }
        }
        if earlier.len() > MAX_EARLIER {
            earlier.sort_by_key(|e| std::cmp::Reverse(e.until));
            earlier.truncate(MAX_EARLIER);
        }
        (first, earlier)
    }
}

/// What an actor's statements come to, given what this device pinned of them.
#[derive(Clone)]
enum Judgement {
    /// There is no valid root.
    NoRoot,
    /// The root is older than the pinned one: a server cannot roll a reset back.
    Older,
    Approvals(Arc<ApprovalSet>),
}

/// A judgement with a digest of what it came from: the statements, the pin and what was told.
struct CachedApprovals {
    digest: [u8; 32],
    /// When a statement counts that was dated too far ahead (ms).
    until: u64,
    judgement: Judgement,
}

impl<S: Storage> E2eeEngine<S> {
    /// The session's identity key: the key approvals of this device name.
    #[must_use]
    pub fn identity_key(&self) -> VerifyingKey {
        self.identity.verifying_key()
    }

    /// The root statement for this device as the actor's first device, or for a fresh start
    /// (`via` `reset`) when no approved device and no recovery code are left. `known` is what the
    /// provider serves: the new root is dated after the last one, or nobody would take it. One
    /// that is dated too far ahead is no reason, as nobody takes that one.
    ///
    /// # Errors
    ///
    /// [`E2eeError::RootAlready`] if this device's key is the root already. What was revoked and
    /// disputed under it would go on: it needs another key, that of a new sign-in.
    pub fn approval_root(
        &self,
        via: &str,
        known: &Statements,
    ) -> Result<ApprovalStatement, E2eeError> {
        let fid = &self.device.fid;
        let now = self.now_ms();
        let own = self.identity_key().fingerprint();
        let served = last_root(fid, known, now);
        let pin = self.pin_of(fid)?;
        // A provider that lost everything may get the same root again if nothing was revoked.
        let goes_on = |p: &Pin| !p.revocations.is_empty() || !p.overfull.is_empty();
        if served.is_some_and(|(root, _)| root == own)
            || (pin.as_ref()).is_some_and(|p| p.root.as_slice() == own && goes_on(p))
        {
            return Err(E2eeError::RootAlready);
        }
        let mut at = now;
        for date in (served.map(|(_, at)| at).into_iter()).chain(pin.map(|p| p.issued_at)) {
            at = at.max(date.saturating_add(1));
        }
        ApprovalStatement::sign(
            &self.identity,
            &self.device.fid,
            ApprovalKind::Root,
            Some(&self.device.session_id),
            &self.identity.verifying_key(),
            via,
            at,
        )
    }

    /// Approves another session of this actor whose identity key is `subject`. The caller has
    /// checked that `subject` is the key of the session's certificate.
    ///
    /// # Errors
    ///
    /// If signing fails.
    pub fn approve_device(
        &self,
        session_id: &str,
        subject: &VerifyingKey,
        via: &str,
    ) -> Result<ApprovalStatement, E2eeError> {
        ApprovalStatement::sign(
            &self.identity,
            &self.device.fid,
            ApprovalKind::Device,
            Some(session_id),
            subject,
            via,
            self.now_ms(),
        )
    }

    /// Approves another session of this actor by the key of its newest valid ID-Cert, as the
    /// resolver finds it (the home server's certificate chain is checked).
    ///
    /// # Errors
    ///
    /// [`E2eeError::CertPending`] while the certificates are fetched;
    /// [`E2eeError::InvalidCredential`] if the session has no valid certificate.
    pub fn approve_session(
        &self,
        session_id: &str,
        via: &str,
        resolver: &dyn CertResolver,
    ) -> Result<ApprovalStatement, E2eeError> {
        let key = self.session_key(session_id, resolver)?;
        self.approve_device(session_id, &key, via)
    }

    /// The identity key of the newest valid ID-Cert of another session of this actor, as the
    /// resolver finds it (the home server's certificate chain is checked): the key a link proof
    /// or a comparison code is checked against, and then approved.
    ///
    /// # Errors
    ///
    /// [`E2eeError::CertPending`] while the certificates are fetched;
    /// [`E2eeError::InvalidCredential`] if the session has no valid certificate.
    pub fn session_key(
        &self,
        session_id: &str,
        resolver: &dyn CertResolver,
    ) -> Result<VerifyingKey, E2eeError> {
        let invalid = |why: &str| E2eeError::InvalidCredential(why.to_owned());
        let fid: harmony_core::fid::Fid =
            self.device.fid.parse().map_err(|_| invalid("own fid"))?;
        let session: harmony_core::session_id::SessionId =
            session_id.parse().map_err(|_| invalid("session id"))?;
        let certs = match resolver.session_certs(&fid, &session) {
            Lookup::Found(c) => c,
            Lookup::Pending => return Err(E2eeError::CertPending),
            Lookup::NotFound => return Err(invalid("unknown session")),
        };
        if certs.revoked_at.is_some() {
            return Err(invalid("session revoked"));
        }
        let at = self.now_ms() / 1000;
        if certs.home_server.verify_self_signed(at).is_err()
            || certs.home_server.subject().domain_components().join(".") != fid.domain()
        {
            return Err(invalid("home server cert invalid"));
        }
        let cert = certs
            .certs
            .iter()
            .filter(|c| c.fid() == Some(&fid) && c.session_id() == Some(&session))
            .filter(|c| c.verify(&certs.home_server, at).is_ok())
            .max_by_key(|c| c.validity().not_before)
            .ok_or_else(|| invalid("no valid cert"))?;
        Ok(cert.public_key().clone())
    }

    /// This device's proof that it was given the new-device link with `secret` (§4.2.7).
    #[must_use]
    pub fn own_link_proof(&self, secret: &[u8; crate::pairing::SECRET_LEN]) -> [u8; 32] {
        crate::pairing::link_proof(
            secret,
            &self.device.fid,
            &self.device.session_id,
            &self.identity_key(),
        )
    }

    /// The comparison code this device shows while it waits for approval (§4.2.7).
    #[must_use]
    pub fn own_verification_code(
        &self,
        device_nonce: &[u8; crate::pairing::SECRET_LEN],
        approver_nonce: &[u8; crate::pairing::SECRET_LEN],
    ) -> String {
        crate::pairing::verification_code(
            &self.device.fid,
            &self.device.session_id,
            &self.identity_key(),
            device_nonce,
            approver_nonce,
        )
    }

    /// Approves the vault approver key, so that the vault key (recovery code, passkey) can
    /// approve devices when no approved device is left.
    ///
    /// # Errors
    ///
    /// [`E2eeError::VaultUnavailable`] without the vault key.
    pub fn approve_vault_key(&self) -> Result<ApprovalStatement, E2eeError> {
        let (_, vk) = self.sealing_key32()?;
        ApprovalStatement::sign(
            &self.identity,
            &self.device.fid,
            ApprovalKind::Vault,
            None,
            &vault_approver_key(&vk).verifying_key(),
            "vault",
            self.now_ms(),
        )
    }

    /// The fingerprint of the vault approver key, if this device holds the vault key.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn vault_approver(&self) -> Result<Option<[u8; 32]>, E2eeError> {
        Ok(match self.vault_key32() {
            Ok((_, vk)) => Some(vault_approver_key(&vk).verifying_key().fingerprint()),
            Err(E2eeError::VaultUnavailable) => None,
            Err(e) => return Err(e),
        })
    }

    /// Whether the vault approver key this device holds is still to be registered (§4.2.7): it is
    /// neither approved nor revoked.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn vault_key_unregistered(&self, statements: &Statements) -> Result<bool, E2eeError> {
        let Some(approver) = self.vault_approver()? else {
            return Ok(false);
        };
        let fid = &self.device.fid;
        Ok(
            match weigh(
                fid,
                statements,
                self.pin_of(fid)?.as_ref(),
                self.now_ms(),
                &[],
            ) {
                Judgement::Approvals(s) => {
                    !s.is_approver(&approver) && s.revoked_by(&approver).is_none()
                }
                Judgement::NoRoot | Judgement::Older => true,
            },
        )
    }

    /// Verifies a published DM request key of `fid` end to end (§4.3.8): the signer's certificate
    /// chain, the signature, and that the signing session is approved with that key, by what this
    /// device knows of the actor too. It notes nothing.
    ///
    /// # Errors
    ///
    /// [`E2eeError::CertPending`] while certificates or approvals are fetched;
    /// [`E2eeError::Verification`], [`E2eeError::InvalidCredential`] or
    /// [`E2eeError::NotApproved`] if the statement does not hold.
    pub fn verify_request_key(
        &self,
        statement: &crate::dm_request::RequestKeyStatement,
        fid: &str,
        resolver: &dyn CertResolver,
    ) -> Result<(), E2eeError> {
        let (key, statements) = statement.verify_signer(fid, resolver, self.now_ms())?;
        match self.weigh_answer(fid, &statements, false)? {
            Judgement::Approvals(s) if s.is_device_approved(&statement.session_id, &key) => Ok(()),
            _ => Err(E2eeError::NotApproved(format!(
                "{fid}/{}",
                statement.session_id
            ))),
        }
    }

    /// This device approves itself with the vault approver key, after unlocking the vault with
    /// the recovery code or a passkey.
    ///
    /// # Errors
    ///
    /// [`E2eeError::VaultUnavailable`] without the vault key.
    pub fn approve_self_with_vault(&self, via: &str) -> Result<ApprovalStatement, E2eeError> {
        let (_, vk) = self.vault_key32()?;
        ApprovalStatement::sign(
            &vault_approver_key(&vk),
            &self.device.fid,
            ApprovalKind::Device,
            Some(&self.device.session_id),
            &self.identity.verifying_key(),
            via,
            self.now_ms(),
        )
    }

    /// The statements that migrate an actor whose devices predate approvals: a root for this
    /// device and an approval for every other device in its personal group (devices the
    /// actor already trusted with its keys).
    ///
    /// # Errors
    ///
    /// [`E2eeError::CertPending`] while a member's certificate is being fetched.
    pub fn migration_statements(
        &self,
        resolver: &dyn CertResolver,
    ) -> Result<Vec<ApprovalStatement>, E2eeError> {
        if self.storage.get(OWN_ROOT_SEEN)?.is_some() {
            return Err(E2eeError::NotApproved(
                "this actor had a root before".into(),
            ));
        }
        let mut out = vec![self.approval_root("migration", &Statements::default())?];
        let Some(gid) = self.device.personal_group.clone() else {
            return Ok(out);
        };
        let Ok(group) = self.active_group(&gid) else {
            return Ok(out);
        };
        let own = group.own_leaf_index();
        for m in group.members().filter(|m| m.index != own) {
            let cred = HarmonyCredential::from_mls(&m.credential)?;
            let (device, key) =
                match cred.validate_key(&m.signature_key, resolver, self.now_ms(), false) {
                    Ok(found) => found,
                    Err(E2eeError::CertPending) => return Err(E2eeError::CertPending),
                    Err(_) => continue,
                };
            // Only devices that were there before the approval rules.
            if device.fid.to_string() != self.device.fid
                || !self.was_member_before(&device, &m.signature_key)?
            {
                continue;
            }
            out.push(self.approve_device(device.session_id.as_ref(), &key, "migration")?);
        }
        Ok(out)
    }

    /// Where this device stands, given its actor's statements. Once a root was seen there always
    /// is one: an answer without a root, or with an older one than this device was approved
    /// under, is a rollback and leaves the device waiting.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn own_approval(&self, statements: &Statements) -> Result<ApprovalStatus, E2eeError> {
        let fid = &self.device.fid;
        let pin = self.pin_of(fid)?;
        let now = self.now_ms();
        // A root from the future does not count, but whoever has one is not without devices.
        let ignored = (statements.approvals.iter())
            .any(|s| s.kind == ApprovalKind::Root && too_far_ahead(s.issued_at, now));
        let seen = pin.is_some() || self.storage.get(OWN_ROOT_SEEN)?.is_some();
        let set = match weigh(fid, statements, pin.as_ref(), now, &[]) {
            Judgement::NoRoot if !seen && !ignored => return Ok(ApprovalStatus::NoRoot),
            Judgement::NoRoot | Judgement::Older => return Ok(ApprovalStatus::Waiting),
            Judgement::Approvals(set) => set,
        };
        if !seen {
            self.look_again(fid)?;
        }
        self.storage.put(OWN_ROOT_SEEN, b"1")?;
        let approved = set.is_device_approved(&self.device.session_id, &self.identity_key());
        // A waiting device does not take a new root: it may be the server's. What is revoked
        // under the root it knows it takes.
        if approved || pin.as_ref().is_some_and(|p| p.root.as_slice() == set.root) {
            self.save_pin(fid, pin.as_ref(), &set)?;
        }
        Ok(if approved {
            ApprovalStatus::Approved
        } else {
            ApprovalStatus::Waiting
        })
    }

    /// Actors whose root changed (a reset, §4.2.7) since the last call. Each is reported once.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn take_approval_resets(&self) -> Result<Vec<String>, E2eeError> {
        let mut out = Vec::new();
        for (key, _) in self.storage.scan(RESET_PREFIX)? {
            self.storage.delete(&key)?;
            out.push(key[RESET_PREFIX.len()..].to_owned());
        }
        Ok(out)
    }

    /// Checks that the device with identity key `key` is approved (§4.2.7): its actor's
    /// statements have a root not older than the one this device pinned, and a chain from it
    /// to the device.
    fn check_approved(
        &self,
        device: &DeviceId,
        key: &VerifyingKey,
        resolver: &dyn CertResolver,
    ) -> Result<(), E2eeError> {
        let fid = device.fid.to_string();
        let statements = match resolver.approvals(&device.fid, &device.session_id) {
            Lookup::Found(s) => s,
            Lookup::Pending => return Err(E2eeError::CertPending),
            Lookup::NotFound => Statements::default(),
        };
        match self.judge(&fid, &statements)? {
            Judgement::NoRoot => Err(E2eeError::NotApproved(format!(
                "{fid} has no approved devices"
            ))),
            Judgement::Older => Err(E2eeError::NotApproved(format!(
                "{fid} presents an older root than the one seen before"
            ))),
            Judgement::Approvals(set)
                if set.is_device_approved(device.session_id.as_ref(), key) =>
            {
                Ok(())
            }
            Judgement::Approvals(_) => Err(E2eeError::NotApproved(format!(
                "{fid}/{} has no approval chain",
                device.session_id
            ))),
        }
    }

    fn pin_of(&self, fid: &str) -> Result<Option<Pin>, E2eeError> {
        let raw = self.storage.get(&format!("{PIN_PREFIX}{fid}"))?;
        let pin: Option<Pin> = raw.map(|raw| serde_json::from_slice(&raw)).transpose()?;
        // An older version took what is dated years ahead, too.
        let now = self.now_ms();
        Ok(pin
            .filter(|p| !too_far_ahead(p.issued_at, now))
            .map(|mut p| {
                p.revocations.retain(|r| !too_far_ahead(r.issued_at, now));
                p
            }))
    }

    /// Evaluates an actor's statements with what this device pinned, and pins what is new: the
    /// root on first sight, a newer root (which is reported as a reset) and revocations.
    fn judge(&self, fid: &str, statements: &Statements) -> Result<Judgement, E2eeError> {
        self.judge_hashed(fid, statements, &hash_of(statements))
    }

    /// [`Self::judge`] with the [`hash_of`] the statements.
    fn judge_hashed(
        &self,
        fid: &str,
        statements: &Statements,
        hash: &[u8; 32],
    ) -> Result<Judgement, E2eeError> {
        let key = format!("{PIN_PREFIX}{fid}");
        let now = self.now_ms();
        let raw = self.storage.get(&key)?;
        let digest = digest_of(hash, raw.as_deref(), self.told_raw(fid)?.as_deref());
        if let Some(c) = self.approval_cache().get(fid)
            && c.digest == digest
            && now < c.until
        {
            return Ok(c.judgement.clone());
        }
        let judgement = self.weigh_answer(fid, statements, true)?;
        if let Judgement::Approvals(set) = &judgement {
            // Also if the last one is not known any more because of its date.
            let last: Option<Pin> = raw.map(|raw| serde_json::from_slice(&raw)).transpose()?;
            if last.is_some_and(|p| p.root.as_slice() != set.root) {
                self.storage
                    .put(&format!("{RESET_PREFIX}{fid}"), set.root.as_slice())?;
            }
            self.save_pin(fid, self.pin_of(fid)?.as_ref(), set)?;
        }
        let raw = self.storage.get(&key)?;
        let cached = CachedApprovals {
            digest: digest_of(hash, raw.as_deref(), self.told_raw(fid)?.as_deref()),
            until: ignored_until(statements, now).min(crowded_until(&judgement, statements, now)),
            judgement: judgement.clone(),
        };
        self.approval_cache().insert(fid.to_owned(), cached);
        Ok(judgement)
    }

    fn approval_cache(&self) -> std::sync::MutexGuard<'_, HashMap<String, CachedApprovals>> {
        self.approval_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Pins what `set` says in place of `old`. If devices that were approved may not be any more
    /// (another root, a new revocation, a contradiction), the actor's devices are looked at again
    /// in every group.
    fn save_pin(&self, fid: &str, old: Option<&Pin>, set: &ApprovalSet) -> Result<(), E2eeError> {
        let key = format!("{PIN_PREFIX}{fid}");
        // Also one that is not used any more because of its date: what it knew of the past stays.
        let last: Option<Pin> = (self.storage.get(&key)?)
            .map(|raw| serde_json::from_slice(&raw))
            .transpose()?;
        let (first, earlier) = last.map_or((set.root_issued_at, Vec::new()), |p| p.past(set));
        let new = Pin {
            first: Some(first),
            earlier,
            root: B64(set.root.to_vec()),
            issued_at: set.root_issued_at,
            revocations: set.pins(),
            overfull: (set.overfull().iter()).map(|k| B64(k.to_vec())).collect(),
            devices: Some(
                (set.devices().iter())
                    .map(|(session, key)| (session.clone(), B64(key.to_vec())))
                    .collect(),
            ),
        };
        if old == Some(&new) {
            return Ok(());
        }
        let look_again = old.is_none_or(|old| {
            old.root != new.root
                || (new.revocations.iter()).any(|r| !old.revocations.contains(r))
                || old.devices.as_ref().map_or(set.has_disputes(), |devices| {
                    devices.iter().any(|(_, key)| {
                        <[u8; 32]>::try_from(key.as_slice()).is_ok_and(|k| set.is_disputed(&k))
                    })
                })
        });
        if look_again {
            self.look_again(fid)?;
        }
        self.storage.put(&key, &serde_json::to_vec(&new)?)?;
        Ok(())
    }

    /// Validates a leaf a group gains (an `Add`, or the joiner of an external commit): the
    /// credential (§4.2.4) and the device's approval (§4.2.7).
    fn validate_new_leaf(
        &self,
        leaf: &LeafNode,
        resolver: &dyn CertResolver,
    ) -> Result<DeviceId, E2eeError> {
        let (device, key) = HarmonyCredential::from_mls(leaf.credential())?.validate_key(
            leaf.signature_key().as_slice(),
            resolver,
            self.now_ms(),
            false,
        )?;
        self.note_key(leaf.signature_key().as_slice(), &key);
        self.check_approved(&device, &key, resolver)?;
        Ok(device)
    }
}

/// Evaluates an actor's statements with what this device pinned of them. Every use of approval
/// statements goes through here, so that none forgets the pins.
fn weigh(
    fid: &str,
    statements: &Statements,
    pin: Option<&Pin>,
    now: u64,
    claims: &[Claim],
) -> Judgement {
    let view = View {
        now,
        root: pin.and_then(|p| Some((p.root.as_slice().try_into().ok()?, p.issued_at))),
        pinned: pin.map_or(&[], |p| &p.revocations),
        overfull: pin.map_or(&[], |p| &p.overfull),
        claims,
    };
    match ApprovalSet::evaluate(fid, statements, &view) {
        None => Judgement::NoRoot,
        Some(set)
            if pin.is_some_and(|p| {
                p.root.as_slice() != set.root && set.root_issued_at <= p.issued_at
            }) =>
        {
            Judgement::Older
        }
        Some(set) => Judgement::Approvals(Arc::new(set)),
    }
}

/// When the first of the statements that are dated too far ahead now is not any more.
fn ignored_until(statements: &Statements, now: u64) -> u64 {
    (statements.approvals.iter().map(|s| s.issued_at))
        .chain(statements.revocations.iter().map(|s| s.issued_at))
        .filter(|at| too_far_ahead(*at, now))
        .map(|at| at.saturating_sub(MAX_AHEAD_MS))
        .min()
        .unwrap_or(u64::MAX)
}

/// When the next of the revocations that others wait for is not dated ahead any more, if there are
/// too many that wait.
fn crowded_until(judgement: &Judgement, statements: &Statements, now: u64) -> u64 {
    let Judgement::Approvals(set) = judgement else {
        return u64::MAX;
    };
    if !set.is_crowded() {
        return u64::MAX;
    }
    (statements.revocations.iter().chain(&set.pins()))
        .map(|r| r.issued_at)
        .filter(|at| *at > now)
        .min()
        .unwrap_or(u64::MAX)
}

fn hash_of(statements: &Statements) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    statements.digest(&mut h);
    h.finalize().into()
}

/// `statements` is their [`hash_of`], as there may be many of them.
fn digest_of(statements: &[u8; 32], pin: Option<&[u8]>, told: Option<&[u8]>) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(statements);
    for part in [pin, told] {
        let part = part.unwrap_or_default();
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    h.finalize().into()
}

fn new_crypto() -> Result<CryptoProvider, E2eeError> {
    CryptoProvider::new().map_err(E2eeError::mls)
}

fn validate_kp_in(kp: KeyPackageIn, crypto: &CryptoProvider) -> Result<KeyPackage, E2eeError> {
    let kp = kp
        .validate(crypto, ProtocolVersion::Mls10)
        .map_err(E2eeError::mls)?;
    if kp.ciphersuite() != CIPHERSUITE {
        return Err(E2eeError::Profile("wrong ciphersuite".into()));
    }
    Ok(kp)
}
