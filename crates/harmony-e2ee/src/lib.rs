// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! End-to-end encryption engine for harmony-chat (spec §4).
//!
//! The crate is a pure state machine: it performs no I/O, reads no clock and
//! never talks to the network. The network layer (the desktop app, later the
//! WASM web client) moves bytes between the host and [`E2eeEngine`]; inputs
//! and outputs are the plain serde types of [`wire`], which mirror the HTTP
//! API (§5) and gateway payloads (§6).
//!
//! - MLS (RFC 9420) via `openmls` with the libcrux provider, profile §4.2.
//!   Randomness comes from the provider; time from an injected [`Clock`].
//! - Credentials bound to ID-Certs (§4.2.4), checked through an injected
//!   [`CertResolver`].
//! - History keys (§4.6), content encryption and signatures (§4.7, §4.8),
//!   attachments, reaction tags, and the vault (§4.9).
//! - All state lives behind the [`Storage`] trait; [`MemoryStore`] is an
//!   in-memory implementation that can be exported and imported as bytes.

// The attack tests inside the crate share the simulated world of the integration tests.
#[cfg(test)]
extern crate self as harmony_e2ee;

pub mod app_message;
pub mod approval;
pub mod attachment;
mod b64;
pub mod content;
pub mod credential;
pub mod dm_request;
mod engine;
mod error;
pub mod expression;
pub mod group_ext;
pub mod history;
pub mod host;
pub mod move_statement;
pub mod pairing;
mod provider;
pub mod resolver;
pub mod signing;
pub mod storage;
pub mod ulid;
pub mod vault;
pub mod webpush;
pub mod wire;

pub use b64::B64;
pub use engine::{
    AppMessageOutcome, ApprovalStatus, ApprovedDevice, CommitOutcome, Decrypted, DeviceIdentity,
    DeviceTrace, E2eeEngine, EnvelopeDraft, GroupMember, Held, HoldReason, Joined, MediaSecret,
    OldVaultRead, OwedRevocation, ParticipantChange, ReadyContent, ReconcileOutcome,
    RequestKeyUpdate, Revoke, RevokedHere, SenderState, Signer, VaultBatch, VaultImport,
    Verification,
};
pub use error::E2eeError;
pub use group_ext::{ChannelGroup, scope_id};
/// The openmls version this crate is built on.
pub use openmls;
pub use resolver::{CertResolver, Clock, Lookup, SessionCerts};
pub use storage::{MemoryStore, Storage, StorageError};

/// MLS ciphersuite of every group (§4.2.1).
pub const CIPHERSUITE: openmls::prelude::Ciphersuite =
    openmls::prelude::Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;
/// Group context extension type `harmony_group` (§4.2.3).
pub const GROUP_EXTENSION_TYPE: u16 = 0xF4A1;
/// Credential type `harmony_idcert` (§4.2.4).
pub const CREDENTIAL_TYPE: u16 = 0xF4A2;

/// Labels and contexts of §4.14.
pub mod labels {
    /// MLS exporter label of the scope history secret (§4.6.1).
    pub const EXPORTER_HISTORY: &str = "harmony-chat.v0 history";
    /// MLS exporter label of a voice room's SFrame epoch secret (harmony-voice §6.2).
    pub const EXPORTER_MEDIA: &str = "harmony-voice.v0 sframe";
    /// HKDF info prefix of a channel history key (§4.6.1).
    pub const CHANNEL_KEY: &[u8] = b"harmony-chat.v0 channel";
    /// HKDF info of the reaction tag key (§4.7.4).
    pub const REACTION: &[u8] = b"harmony-chat.v0 reaction";
    /// HKDF info of the identity backup key (§4.9.1).
    pub const IDENTITY_BACKUP: &[u8] = b"harmony-chat.v0 identity backup";
    /// HKDF salt of vault wrapping keys (§4.9.2).
    pub const VAULT_SALT: &[u8] = b"harmony-chat.v0 vault";
    /// Input to the PRF salt (§4.9.2).
    pub const VAULT_PRF: &[u8] = b"harmony-chat.v0 vault prf";
    /// `context` of the outer signature (§4.8.1).
    pub const CTX_ENVELOPE: &str = "harmony-chat.v0.envelope";
    /// `context` of the inner payload (§4.8.2).
    pub const CTX_CONTENT: &str = "harmony-chat.v0.content";
    /// `context` of a credential (§4.2.4).
    pub const CTX_CREDENTIAL: &str = "harmony-chat.v0.credential";
    /// `context` of the group extension (§4.2.3).
    pub const CTX_GROUP: &str = "harmony-chat.v0.group";
    /// Scope id (§4.3.2).
    pub const CTX_SCOPE: &str = "harmony-chat.v0.scope";
    /// `context` of the envelope AAD (§4.7.1).
    pub const CTX_AAD: &str = "harmony-chat.v0.aad";
    /// `context` of MLS application messages (§4.6.5).
    pub const CTX_APP: &str = "harmony-chat.v0.app";
    /// `context` of a vault record (§4.9.1).
    pub const CTX_VAULT_RECORD: &str = "harmony-chat.v0.vault-record";
    /// `context` of a device approval statement (§4.2.7).
    pub const CTX_APPROVAL: &str = "harmony-chat.v0.device-approval";
    /// Revocations of device and vault approver keys (§4.2.7).
    pub const CTX_REVOCATION: &str = "harmony-chat.v0.device-revocation";
    /// `context` of a DM request key statement (§4.3.8).
    pub const CTX_DM_REQUEST_KEY: &str = "harmony-chat.v0.dm-request-key";
    /// `context` of a DM request payload (§4.3.8).
    pub const CTX_DM_REQUEST: &str = "harmony-chat.v0.dm-request";
    /// HPKE `info` prefix of a DM request (§4.3.8).
    pub const DM_REQUEST_INFO: &[u8] = b"harmony-chat.v0 dm-request";
    /// HKDF info of the Ed25519 seed of the vault approver key (§4.2.7).
    pub const APPROVAL_VAULT_ED25519: &[u8] = b"harmony-chat.v0 approval ed25519";
    /// HKDF info of the ML-DSA seed of the vault approver key (§4.2.7).
    pub const APPROVAL_VAULT_ML_DSA: &[u8] = b"harmony-chat.v0 approval ml-dsa";
    /// The channel name used for keys of the personal group (§4.6.1).
    pub const PERSONAL_CHANNEL: &str = "personal";
}
