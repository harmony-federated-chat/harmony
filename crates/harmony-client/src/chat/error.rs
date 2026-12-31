// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Errors of the chat client. API errors carry the code of spec §5.1.

use crate::address::AddressError;
use serde_json::Value;

use crate::login::LoginError;

/// The `code` of an error body (spec §5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChatErrorCode {
    /// `VALIDATION_FAILED`.
    ValidationFailed,
    /// `SIGNATURE_INVALID`.
    SignatureInvalid,
    /// `INVALID_COMMIT`.
    InvalidCommit,
    /// `LIMIT_REACHED`.
    LimitReached,
    /// `UNAUTHORIZED`.
    Unauthorized,
    /// `MISSING_PERMISSION`; the bit is in `details.permission`.
    MissingPermission,
    /// `MOVE_NOT_PROVEN` (§8.4).
    MoveNotProven,
    /// `BANNED`.
    Banned,
    /// `ROLE_HIERARCHY`.
    RoleHierarchy,
    /// `NOT_FOUND`.
    NotFound,
    /// `STALE_EPOCH`.
    StaleEpoch,
    /// `GROUP_PENDING`.
    GroupPending,
    /// `COMMIT_CONFLICT`.
    CommitConflict,
    /// `STALE_PROFILE`: another device signed a newer profile (§2.11.7).
    StaleProfile,
    /// `NOT_ENTITLED`.
    NotEntitled,
    /// `ALREADY_EXISTS`.
    AlreadyExists,
    /// `INVITE_INVALID`.
    InviteInvalid,
    /// `QUOTA_EXCEEDED`: the attachment storage on that server is full (§5.11.1).
    QuotaExceeded,
    /// `PAYLOAD_TOO_LARGE`.
    PayloadTooLarge,
    /// `CERT_UNVERIFIABLE`.
    CertUnverifiable,
    /// `RATE_LIMITED`.
    RateLimited,
    /// `UNSUPPORTED`.
    Unsupported,
    /// `SLOWMODE`: the channel's slow mode (spec §2.13); wait `retry_after` seconds.
    SlowMode,
    /// `MEMBER_TIMED_OUT`: the member is timed out (§2.14); `details.until` says until when.
    MemberTimedOut,
    /// `AUTOMOD_BLOCKED`: a host auto-moderation rule refused the message (§2.15a); `details.rule`.
    AutomodBlocked,
    /// `COMMUNITY_CREATION_RESTRICTED`: the host does not let this actor create communities.
    CommunityCreationRestricted,
    /// `VAULT_REPLACED`: the records are sealed for a key backup that is not the current one.
    VaultReplaced,
    /// `STALE_APPROVALS`: a signed revocation does not know an earlier one (§5.10.7): read the
    /// statements again and sign a new one.
    StaleApprovals,
    /// A code this client does not know.
    Other(String),
}

impl ChatErrorCode {
    /// Parses the wire name.
    #[must_use]
    pub fn parse(code: &str) -> Self {
        match code {
            "VALIDATION_FAILED" => Self::ValidationFailed,
            "STALE_APPROVALS" => Self::StaleApprovals,
            "VAULT_REPLACED" => Self::VaultReplaced,
            "COMMUNITY_CREATION_RESTRICTED" => Self::CommunityCreationRestricted,
            "SIGNATURE_INVALID" => Self::SignatureInvalid,
            "INVALID_COMMIT" => Self::InvalidCommit,
            "LIMIT_REACHED" => Self::LimitReached,
            "UNAUTHORIZED" => Self::Unauthorized,
            "MISSING_PERMISSION" => Self::MissingPermission,
            "MOVE_NOT_PROVEN" => Self::MoveNotProven,
            "BANNED" => Self::Banned,
            "ROLE_HIERARCHY" => Self::RoleHierarchy,
            "NOT_FOUND" => Self::NotFound,
            "STALE_EPOCH" => Self::StaleEpoch,
            "GROUP_PENDING" => Self::GroupPending,
            "COMMIT_CONFLICT" => Self::CommitConflict,
            "STALE_PROFILE" => Self::StaleProfile,
            "NOT_ENTITLED" => Self::NotEntitled,
            "ALREADY_EXISTS" => Self::AlreadyExists,
            "INVITE_INVALID" => Self::InviteInvalid,
            "PAYLOAD_TOO_LARGE" => Self::PayloadTooLarge,
            "QUOTA_EXCEEDED" => Self::QuotaExceeded,
            "CERT_UNVERIFIABLE" => Self::CertUnverifiable,
            "RATE_LIMITED" => Self::RateLimited,
            "UNSUPPORTED" => Self::Unsupported,
            "SLOWMODE" => Self::SlowMode,
            "MEMBER_TIMED_OUT" => Self::MemberTimedOut,
            "AUTOMOD_BLOCKED" => Self::AutomodBlocked,
            other => Self::Other(other.to_owned()),
        }
    }
}

/// Why a chat operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ChatError {
    /// The server answered with an error body (spec §5.1).
    #[error("{code:?} ({status}): {message}")]
    Api {
        /// HTTP status.
        status: u16,
        /// The error code.
        code: ChatErrorCode,
        /// The human-readable message.
        message: String,
        /// The `details` object.
        details: Value,
        /// `Retry-After` in seconds, if the server sent it.
        retry_after: Option<u64>,
    },
    /// The server could not be reached.
    #[error("cannot reach the server: {0}")]
    Transport(String),
    /// A server's address is refused ([`crate::address`]).
    #[error(transparent)]
    Address(#[from] AddressError),
    /// Somebody cannot be sent a DM (§3.3): they offer no chat provider (they never signed
    /// in), or with `unreachable` their server could not be asked.
    #[error("{fid} cannot receive DMs: {why}")]
    PeerUnavailable {
        /// Who.
        fid: String,
        /// Their server did not answer; else they have no chat provider.
        unreachable: bool,
        /// Why, for people who debug.
        why: String,
    },
    /// The server's answer was not what the protocol defines.
    #[error("unexpected answer: {0}")]
    Protocol(String),
    /// The end-to-end encryption engine refused something.
    #[error("encryption: {0}")]
    Crypto(String),
    /// The server handed out another picture than the one whose hash was signed (§2.11.8). It must
    /// not be shown.
    #[error("the picture is not the one that was signed")]
    WrongPicture,
    /// The local key storage failed.
    #[error("storage: {0}")]
    Storage(String),
    /// Something the caller waited for did not happen in time.
    #[error("timed out: {0}")]
    Timeout(String),
    /// The server does not offer a usable `harmony-chat` (core §13.3, §13.4): the extension is
    /// missing, in an incompatible version, or only yanked.
    #[error("the server cannot be used for chat: {0}")]
    Extension(#[from] harmony_core::extension::ExtensionError),
    /// The channel was private when the send began and is open to more people now. Nothing was
    /// sent: whoever wrote it may not want everybody to read it. Sending again works.
    #[error("the channel is no longer private; nothing was sent")]
    ChannelOpened,
    /// This device's key is the root of the actor's devices already, so it cannot start fresh:
    /// what was revoked under it would go on. Signing in again makes a new key.
    #[error("this device's key is the root already; sign in again to start fresh")]
    RootAlready,
    /// The client was closed.
    #[error("the client is closed")]
    Closed,
    /// The session's certificate ran out (core §9.1): the user has to sign in again.
    #[error("your session has ended; sign in again")]
    SessionExpired,
    /// The actor has no key backup (vault, spec §4.9) on the provider.
    #[error("there is no key backup to restore")]
    NoVault,
    /// The recovery code or the passkey's PRF output does not open the key backup. Nothing was
    /// kept.
    #[error("that recovery code or passkey is not right")]
    VaultKeyWrong,
    /// That recovery code or passkey opens only a backup whose key was replaced after a device was
    /// lost. It cannot approve a device any more, and nothing was kept: start fresh, then open the
    /// old history with it.
    #[error("that opens only the old key backup; start fresh, then restore the history with it")]
    BackupReplaced,
    /// The key backup has a new key that this device has not received from the user's other
    /// devices yet, so it cannot add a way to open it.
    #[error("the new backup key has not arrived from your other devices yet")]
    BackupKeyMissing,
    /// The key backup at the provider is not the one of the key that the user's devices agreed on
    /// ([`super::VaultStatus::foreign`]). Nothing goes into it; the way out is to delete it
    /// (`ChatClient::delete_vault`) and to make a new one.
    #[error("the key backup on the server is not yours; delete it, then make a new one")]
    BackupForeign,
    /// A sensitive action (core §6.6) the user must confirm at the identity provider, and no
    /// proof was given (`StepUpPrompt::with_proof`): do a `StepUpRedirect` with `nonce` and
    /// call again with its proof.
    #[error("the user must confirm this at the identity provider")]
    StepUpRequired {
        /// The challenge's nonce.
        nonce: String,
    },
}

impl ChatError {
    /// The API error code, if this is an API error.
    #[must_use]
    pub fn code(&self) -> Option<&ChatErrorCode> {
        match self {
            Self::Api { code, .. } => Some(code),
            _ => None,
        }
    }

    /// Seconds to wait before retrying, if the server said so: the `Retry-After` header, or
    /// `details.retry_after` (slow mode, spec §2.13).
    #[must_use]
    pub fn retry_after_seconds(&self) -> Option<u64> {
        match self {
            Self::Api {
                retry_after,
                details,
                ..
            } => retry_after.or_else(|| details.get("retry_after").and_then(Value::as_u64)),
            _ => None,
        }
    }

    /// Builds an API error from a response status and body.
    #[must_use]
    pub fn from_response(status: u16, retry_after: Option<u64>, body: &[u8]) -> Self {
        let value: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let error = value.get("error").unwrap_or(&value);
        let code = error.get("code").and_then(Value::as_str).map_or_else(
            || ChatErrorCode::Other(format!("HTTP_{status}")),
            ChatErrorCode::parse,
        );
        let message = error
            .get("message")
            .or_else(|| value.get("detail"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let details = error.get("details").cloned().unwrap_or(Value::Null);
        Self::Api {
            status,
            code,
            message,
            details,
            retry_after,
        }
    }

    pub(crate) fn crypto(err: impl std::fmt::Display) -> Self {
        Self::Crypto(err.to_string())
    }

    pub(crate) fn protocol(what: impl Into<String>) -> Self {
        Self::Protocol(what.into())
    }
}

impl From<reqwest::Error> for ChatError {
    fn from(err: reqwest::Error) -> Self {
        match crate::address::refused_redirect(&err) {
            Some(refused) => Self::Address(refused),
            None => Self::Transport(err.without_url().to_string()),
        }
    }
}

impl From<harmony_e2ee::E2eeError> for ChatError {
    fn from(err: harmony_e2ee::E2eeError) -> Self {
        match err {
            harmony_e2ee::E2eeError::RootAlready => Self::RootAlready,
            err => Self::Crypto(err.to_string()),
        }
    }
}

impl From<LoginError> for ChatError {
    fn from(err: LoginError) -> Self {
        match err {
            LoginError::Denied(_) | LoginError::Timeout => {
                Self::protocol(format!("the confirmation was not completed: {err}"))
            }
            LoginError::StepUpRequired { nonce } => Self::StepUpRequired { nonce },
            LoginError::Address(refused) => Self::Address(refused),
            LoginError::Server { status, detail, .. } => Self::Api {
                status,
                code: ChatErrorCode::Other(format!("HTTP_{status}")),
                message: detail,
                details: Value::Null,
                retry_after: None,
            },
            other => Self::Transport(other.to_string()),
        }
    }
}

impl From<harmony_e2ee::StorageError> for ChatError {
    fn from(err: harmony_e2ee::StorageError) -> Self {
        Self::Storage(err.0)
    }
}

/// The result type of the chat client.
pub type ChatResult<T> = Result<T, ChatError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_address_is_no_transport_fault() {
        let err = ChatError::from(LoginError::Address(AddressError::Insecure));
        assert!(
            matches!(err, ChatError::Address(AddressError::Insecure)),
            "{err:?}"
        );
    }

    #[test]
    fn spec_error_bodies_become_typed_errors() {
        let body = br#"{"error":{"code":"MISSING_PERMISSION","message":"no","details":{"permission":"MANAGE_CHANNELS"}}}"#;
        let err = ChatError::from_response(403, None, body);
        assert_eq!(err.code(), Some(&ChatErrorCode::MissingPermission));
        let ChatError::Api {
            details, status, ..
        } = err
        else {
            panic!()
        };
        assert_eq!(status, 403);
        assert_eq!(details["permission"], "MANAGE_CHANNELS");
    }

    #[test]
    fn the_servers_problem_documents_parse_too() {
        let body = br#"{"code":"RATE_LIMITED","detail":"slow down","status":429}"#;
        let err = ChatError::from_response(429, Some(3), body);
        let ChatError::Api {
            code,
            message,
            retry_after,
            ..
        } = err
        else {
            panic!()
        };
        assert_eq!(
            (code, message.as_str(), retry_after),
            (ChatErrorCode::RateLimited, "slow down", Some(3))
        );
    }

    #[test]
    fn moderation_codes_are_typed_and_slow_mode_carries_the_wait() {
        let body =
            br#"{"error":{"code":"SLOWMODE","message":"wait","details":{"retry_after":12}}}"#;
        let err = ChatError::from_response(429, None, body);
        assert_eq!(err.code(), Some(&ChatErrorCode::SlowMode));
        assert_eq!(err.retry_after_seconds(), Some(12));
        let err = ChatError::from_response(429, Some(7), body);
        assert_eq!(err.retry_after_seconds(), Some(7));
        let body =
            br#"{"error":{"code":"MEMBER_TIMED_OUT","message":"no","details":{"until":99}}}"#;
        assert_eq!(
            ChatError::from_response(403, None, body).code(),
            Some(&ChatErrorCode::MemberTimedOut)
        );
        assert_eq!(
            ChatErrorCode::parse("AUTOMOD_BLOCKED"),
            ChatErrorCode::AutomodBlocked
        );
        assert_eq!(ChatError::Closed.retry_after_seconds(), None);
    }

    #[test]
    fn a_stale_revocation_and_a_refused_fresh_start_have_errors_of_their_own() {
        assert_eq!(
            ChatErrorCode::parse("STALE_APPROVALS"),
            ChatErrorCode::StaleApprovals
        );
        assert!(matches!(
            ChatError::from(harmony_e2ee::E2eeError::RootAlready),
            ChatError::RootAlready
        ));
    }

    #[test]
    fn an_answer_without_a_text_is_a_sentence_too() {
        let other = |status: u16| ChatErrorCode::Other(format!("HTTP_{status}"));
        // A proxy's page while the server restarts refuses nothing.
        assert_eq!(
            api_error_text(&other(502), "", None),
            "The server did not answer properly. Try again in a moment."
        );
        assert_eq!(
            api_error_text(&other(418), "", None),
            "The server refused this (418)."
        );
    }

    #[test]
    fn unknown_codes_and_bodies_are_kept() {
        let err = ChatError::from_response(502, None, b"<html>");
        assert_eq!(err.code(), Some(&ChatErrorCode::Other("HTTP_502".into())));
        assert_eq!(
            ChatErrorCode::parse("NEW_THING"),
            ChatErrorCode::Other("NEW_THING".into())
        );
    }
}

/// What the server refused, as a sentence to show (not the code and the status).
#[must_use]
pub fn api_error_text(code: &ChatErrorCode, message: &str, retry_after: Option<u64>) -> String {
    let again = || match retry_after {
        Some(1) => "Try again in 1 second.".to_owned(),
        Some(n) => format!("Try again in {n} seconds."),
        None => "Try again in a moment.".to_owned(),
    };
    match code {
        ChatErrorCode::RateLimited => return format!("Too many requests. {}", again()),
        ChatErrorCode::SlowMode => return format!("Slow mode is on. {}", again()),
        _ => {}
    }
    let words = |name: &str| name.to_lowercase().replace('_', " ");
    if let Some(limit) = message.strip_prefix("limit reached: ") {
        return format!("A limit was reached ({}).", words(limit));
    }
    if let Some(bit) = message.strip_prefix("missing permission ") {
        return format!("You do not have the permission for this ({}).", words(bit));
    }
    if message.is_empty() {
        // Without a body of Harmony's own, the code is `HTTP_` and the status.
        let status = match code {
            ChatErrorCode::Other(code) => code.strip_prefix("HTTP_").and_then(|s| s.parse().ok()),
            _ => None,
        };
        return match status {
            Some(500_u16..) => {
                "The server did not answer properly. Try again in a moment.".to_owned()
            }
            Some(status) => format!("The server refused this ({status})."),
            None => format!("The server refused this ({code:?})."),
        };
    }
    // A name of a field stays as it is.
    let first = message.split([' ', ':']).next().unwrap_or_default();
    let mut text = message.to_owned();
    if !first.contains('_')
        && let Some(c) = text.get_mut(..1)
    {
        c.make_ascii_uppercase();
    }
    if !text.ends_with(['.', '!', '?']) {
        text.push('.');
    }
    text
}

#[cfg(test)]
mod text_tests {
    use super::{ChatErrorCode, api_error_text};

    #[test]
    fn a_refusal_of_the_server_is_a_sentence() {
        use ChatErrorCode as Code;
        let full = "your attachment storage on this server is full (1024 of 1024 MiB used)";
        for (code, message, retry, want) in [
            (
                Code::QuotaExceeded,
                full,
                None,
                "Your attachment storage on this server is full (1024 of 1024 MiB used).",
            ),
            (
                Code::LimitReached,
                "limit reached: pinned_messages",
                None,
                "A limit was reached (pinned messages).",
            ),
            (
                Code::RateLimited,
                "rate limited",
                Some(7),
                "Too many requests. Try again in 7 seconds.",
            ),
            (
                Code::RateLimited,
                "rate limited",
                None,
                "Too many requests. Try again in a moment.",
            ),
            (
                Code::SlowMode,
                "slow mode: wait before sending again",
                Some(1),
                "Slow mode is on. Try again in 1 second.",
            ),
            (
                Code::MissingPermission,
                "missing permission MANAGE_ROLES",
                None,
                "You do not have the permission for this (manage roles).",
            ),
            (Code::NotFound, "not found", None, "Not found."),
            (
                Code::ValidationFailed,
                "attachment_ids: unattached blob",
                None,
                "attachment_ids: unattached blob.",
            ),
            (Code::Banned, "", None, "The server refused this (Banned)."),
        ] {
            assert_eq!(api_error_text(&code, message, retry), want);
        }
    }
}
