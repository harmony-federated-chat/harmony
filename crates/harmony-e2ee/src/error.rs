// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Errors of the engine.

/// Why an engine operation failed.
///
/// None of these is meant to be shown to users (§4.10); the network layer
/// retries, re-fetches or drops the input.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum E2eeError {
    /// Input could not be parsed (JSON, TLS, base64, sizes).
    #[error("malformed input: {0}")]
    Malformed(String),
    /// A credential failed validation (§4.2.4).
    #[error("invalid credential: {0}")]
    InvalidCredential(String),
    /// A certificate needed for a check is not available yet; retry later.
    #[error("certificate not available yet")]
    CertPending,
    /// The host was not asked yet whether everybody in a community's group is a member
    /// ([`crate::E2eeEngine::members_to_ask`]).
    #[error("the community's members are not known yet")]
    MembersUnknown,
    /// The `harmony_group` extension does not match what the host announced (§4.2.3).
    #[error("group extension mismatch")]
    GroupMismatch,
    /// A handshake message violates the profile (§4.2.2) or the lease (§4.4.3).
    #[error("profile violation: {0}")]
    Profile(String),
    /// The group is unknown to this device.
    #[error("unknown group")]
    UnknownGroup,
    /// This device is no longer a member of the group.
    #[error("not a member of the group")]
    NotMember,
    /// A history key is missing.
    #[error("history key missing")]
    KeyMissing,
    /// A signature or AEAD check failed.
    #[error("verification failed: {0}")]
    Verification(String),
    /// A limit of §7 would be exceeded.
    #[error("limit exceeded: {0}")]
    Limit(String),
    /// The device has no valid approval chain (§4.2.7).
    #[error("device not approved: {0}")]
    NotApproved(String),
    /// This device's key is the root of its actor's devices already, so it cannot start fresh with
    /// it: the user has to sign in again, which makes a new key (§4.2.7).
    #[error("the key of this device is the root already: sign in again")]
    RootAlready,
    /// The vault is missing or locked.
    #[error("vault unavailable")]
    VaultUnavailable,
    /// An error from openmls.
    #[error("mls: {0}")]
    Mls(String),
    /// The storage backend failed.
    #[error("storage: {0}")]
    Storage(#[from] crate::storage::StorageError),
}

impl E2eeError {
    pub(crate) fn mls(e: impl std::fmt::Debug) -> Self {
        Self::Mls(format!("{e:?}"))
    }

    pub(crate) fn malformed(what: impl Into<String>) -> Self {
        Self::Malformed(what.into())
    }
}

impl From<serde_json::Error> for E2eeError {
    fn from(e: serde_json::Error) -> Self {
        Self::Malformed(e.to_string())
    }
}

impl From<harmony_core::canonical_json::CanonicalJsonError> for E2eeError {
    fn from(e: harmony_core::canonical_json::CanonicalJsonError) -> Self {
        Self::Malformed(e.to_string())
    }
}
