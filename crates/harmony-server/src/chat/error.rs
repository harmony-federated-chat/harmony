// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The error codes of the harmony-chat HTTP API (spec §5.1), rendered in the
//! server's problem+json style: the usual problem fields plus the spec's
//! `error` object, so both kinds of clients can read the same body.

use axum::{
    Json,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde_json::{Map, Value, json};

/// A code of §5.1 (plus two server-side codes the spec does not list).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChatCode {
    ValidationFailed,
    SignatureInvalid,
    InvalidCommit,
    LimitReached,
    Unauthorized,
    MissingPermission,
    MoveNotProven,
    Banned,
    RoleHierarchy,
    NotFound,
    StaleEpoch,
    /// A device statement was made from an old list of them (spec §5.10.7).
    StaleApprovals,
    /// The signed profile is not newer than the last one (spec §2.11.7).
    StaleProfile,
    GroupPending,
    CommitConflict,
    NotEntitled,
    AlreadyExists,
    /// The key backup named by the request was deleted or replaced.
    VaultReplaced,
    InviteInvalid,
    PayloadTooLarge,
    /// The caller's attachment storage on this server is full (§5.11.1).
    QuotaExceeded,
    CertUnverifiable,
    RateLimited,
    Unsupported,
    Internal,
    Unavailable,
    CommunityCreationRestricted,
    ContinuityRestricted,
    DmRequestPending,
    SlowMode,
    MemberTimedOut,
    AutomodBlocked,
    /// harmony-voice §7: the device has no live `harmony-voice` gateway subscription.
    GatewayRequired,
}

impl ChatCode {
    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ValidationFailed => "VALIDATION_FAILED",
            Self::SignatureInvalid => "SIGNATURE_INVALID",
            Self::InvalidCommit => "INVALID_COMMIT",
            Self::LimitReached => "LIMIT_REACHED",
            Self::Unauthorized => "UNAUTHORIZED",
            Self::MissingPermission => "MISSING_PERMISSION",
            Self::MoveNotProven => "MOVE_NOT_PROVEN",
            Self::Banned => "BANNED",
            Self::RoleHierarchy => "ROLE_HIERARCHY",
            Self::NotFound => "NOT_FOUND",
            Self::StaleEpoch => "STALE_EPOCH",
            Self::StaleApprovals => "STALE_APPROVALS",
            Self::StaleProfile => "STALE_PROFILE",
            Self::GroupPending => "GROUP_PENDING",
            Self::CommitConflict => "COMMIT_CONFLICT",
            Self::NotEntitled => "NOT_ENTITLED",
            Self::AlreadyExists => "ALREADY_EXISTS",
            Self::VaultReplaced => "VAULT_REPLACED",
            Self::InviteInvalid => "INVITE_INVALID",
            Self::PayloadTooLarge => "PAYLOAD_TOO_LARGE",
            Self::QuotaExceeded => "QUOTA_EXCEEDED",
            Self::CertUnverifiable => "CERT_UNVERIFIABLE",
            Self::RateLimited => "RATE_LIMITED",
            Self::Unsupported => "UNSUPPORTED",
            Self::Internal => "INTERNAL",
            Self::Unavailable => "UNAVAILABLE",
            Self::CommunityCreationRestricted => "COMMUNITY_CREATION_RESTRICTED",
            Self::ContinuityRestricted => "CONTINUITY_RESTRICTED",
            Self::DmRequestPending => "DM_REQUEST_PENDING",
            Self::SlowMode => "SLOWMODE",
            Self::MemberTimedOut => "MEMBER_TIMED_OUT",
            Self::AutomodBlocked => "AUTOMOD_BLOCKED",
            Self::GatewayRequired => "GATEWAY_REQUIRED",
        }
    }

    /// The HTTP status of the code.
    #[must_use]
    pub const fn status(self) -> StatusCode {
        match self {
            Self::ValidationFailed
            | Self::SignatureInvalid
            | Self::InvalidCommit
            | Self::LimitReached => StatusCode::BAD_REQUEST,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::MissingPermission
            | Self::MoveNotProven
            | Self::Banned
            | Self::RoleHierarchy
            | Self::CommunityCreationRestricted
            | Self::MemberTimedOut
            | Self::AutomodBlocked => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::StaleEpoch
            | Self::StaleApprovals
            | Self::StaleProfile
            | Self::GroupPending
            | Self::CommitConflict
            | Self::NotEntitled
            | Self::AlreadyExists
            | Self::VaultReplaced
            | Self::DmRequestPending
            | Self::GatewayRequired => StatusCode::CONFLICT,
            Self::InviteInvalid => StatusCode::GONE,
            Self::PayloadTooLarge | Self::QuotaExceeded => StatusCode::PAYLOAD_TOO_LARGE,
            Self::CertUnverifiable => StatusCode::UNPROCESSABLE_ENTITY,
            Self::RateLimited | Self::SlowMode => StatusCode::TOO_MANY_REQUESTS,
            Self::Unsupported => StatusCode::NOT_IMPLEMENTED,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Unavailable | Self::ContinuityRestricted => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

/// An error of the chat API.
#[derive(Clone, Debug)]
pub struct ChatError {
    code: ChatCode,
    message: String,
    details: Map<String, Value>,
    retry_after: Option<u64>,
}

/// The result type of chat handlers.
pub type ChatResult<T> = Result<T, ChatError>;

impl ChatError {
    /// An error with a code and a client-visible message (never internals).
    #[must_use]
    pub fn new(code: ChatCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: Map::new(),
            retry_after: None,
        }
    }

    /// The code.
    #[must_use]
    pub const fn code(&self) -> ChatCode {
        self.code
    }

    /// The `details` object of the error.
    #[must_use]
    pub const fn details(&self) -> &Map<String, Value> {
        &self.details
    }

    /// The client-visible message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Adds a `details` entry.
    #[must_use]
    pub fn with(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.details.insert(key.to_owned(), value.into());
        self
    }

    /// `VALIDATION_FAILED` naming the field.
    #[must_use]
    pub fn validation(field: &str, message: impl Into<String>) -> Self {
        Self::new(ChatCode::ValidationFailed, message).with("field", field)
    }

    /// `MISSING_PERMISSION` naming the bit.
    #[must_use]
    pub fn missing_permission(permission: &str) -> Self {
        Self::new(
            ChatCode::MissingPermission,
            format!("missing permission {permission}"),
        )
        .with("permission", permission)
    }

    /// `NOT_FOUND`.
    #[must_use]
    pub fn not_found() -> Self {
        Self::new(ChatCode::NotFound, "not found")
    }

    /// `UNAUTHORIZED`.
    #[must_use]
    pub fn unauthorized() -> Self {
        Self::new(ChatCode::Unauthorized, "missing or invalid session token")
    }

    /// `LIMIT_REACHED` naming the limit.
    #[must_use]
    pub fn limit(name: &str) -> Self {
        Self::new(ChatCode::LimitReached, format!("limit reached: {name}")).with("limit", name)
    }

    /// `ROLE_HIERARCHY`.
    #[must_use]
    pub fn hierarchy() -> Self {
        Self::new(
            ChatCode::RoleHierarchy,
            "the target is not below your highest role",
        )
    }

    /// `RATE_LIMITED` with a `Retry-After`.
    #[must_use]
    pub fn rate_limited(retry_after: u64) -> Self {
        let mut err = Self::new(ChatCode::RateLimited, "rate limited");
        err.retry_after = Some(retry_after.max(1));
        err
    }

    /// `SLOWMODE` (spec §2.13): `retry_after` whole seconds, also in `details`.
    #[must_use]
    pub fn slow_mode(retry_after: u64) -> Self {
        let mut err = Self::new(ChatCode::SlowMode, "slow mode: wait before sending again")
            .with("retry_after", retry_after.max(1));
        err.retry_after = Some(retry_after.max(1));
        err
    }

    /// `UNSUPPORTED`.
    #[must_use]
    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::new(ChatCode::Unsupported, message)
    }
}

impl std::fmt::Display for ChatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<sqlx::Error> for ChatError {
    /// The real error is logged; clients only get a generic message.
    fn from(err: sqlx::Error) -> Self {
        match &err {
            sqlx::Error::RowNotFound => Self::not_found(),
            sqlx::Error::Database(db) if db.is_unique_violation() => {
                Self::new(ChatCode::AlreadyExists, "the object already exists")
            }
            sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed | sqlx::Error::Io(_) => {
                tracing::warn!(error = %err, "database unavailable");
                Self::new(
                    ChatCode::Unavailable,
                    "the service is temporarily unavailable",
                )
            }
            _ => {
                tracing::error!(error = %err, "database error");
                Self::new(ChatCode::Internal, "internal error")
            }
        }
    }
}

impl From<std::io::Error> for ChatError {
    fn from(err: std::io::Error) -> Self {
        tracing::error!(error = %err, "storage error");
        Self::new(ChatCode::Internal, "storage error")
    }
}

impl IntoResponse for ChatError {
    fn into_response(self) -> Response {
        let status = self.code.status();
        let details = Value::Object(self.details);
        let body = json!({
            "type": format!("urn:harmony:error:{}", self.code.as_str().to_lowercase()),
            "title": status.canonical_reason().unwrap_or("Error"),
            "status": status.as_u16(),
            "code": self.code.as_str(),
            "detail": self.message,
            "details": details,
            "error": { "code": self.code.as_str(), "message": self.message, "details": details },
        });
        let mut response = (status, Json(body)).into_response();
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        if let Some(seconds) = self.retry_after {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
        }
        response
    }
}
