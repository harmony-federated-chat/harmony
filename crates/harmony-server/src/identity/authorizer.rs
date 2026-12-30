// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The seam between ID-Cert issuance and session authentication.
//!
//! Issuance (this crate) validates the ID-CSR, picks serial numbers and
//! validity, and stores the certificate. Whether the caller may have a
//! certificate at all depends on its HSAT, the session record with the
//! one-time initial allowance (core §6.4.1, §6.7) and the sensitive-action
//! framework (§6.6), which live elsewhere. An [`IssuanceAuthorizer`] is how the
//! issuance routes ask them. The default, [`RejectAll`], authorizes nobody.

use std::sync::Arc;

use axum::http::HeaderMap;
use harmony_core::{certs::Serial, fid::Fid, session_id::SessionId};

use crate::{
    error::{ApiError, ErrorCode},
    gateway::BoxFuture,
};

/// What the HSAT of a request permits, as far as it was found valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssuanceDecision {
    /// The session is pending and its one-time initial allowance is unused
    /// (§6.7). Issuing consumes it, see [`IssuanceAuthorizer::commit_initial`].
    Initial(InitialGrant),
    /// The session already has its initial ID-Cert. Same-key renewal (§9.1) is
    /// allowed for this session; any other request needs the sensitive-action
    /// flow ([`IssuanceAuthorizer::sensitive_action`]).
    Bound {
        /// The authenticated actor.
        fid: Fid,
        /// The session of the HSAT.
        session: SessionId,
    },
}

/// The unused initial allowance of a pending session. `handle` is opaque to
/// issuance and is handed back to the authorizer on commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialGrant {
    /// The authenticated actor.
    pub fid: Fid,
    /// The authorizer's own reference to the pending session record.
    pub handle: String,
}

/// A request for sensitive-action validation (§6.6).
#[derive(Debug)]
pub struct SensitiveActionRequest<'a> {
    /// The request headers, with the HSAT and the sensitive-action proof.
    pub headers: &'a HeaderMap,
    /// The authenticated actor.
    pub fid: &'a Fid,
    /// The session of the HSAT.
    pub session: &'a SessionId,
}

/// Decides who may be issued an ID-Cert.
pub trait IssuanceAuthorizer: Send + Sync + 'static {
    /// Authenticates the HSAT in `headers` and says what it permits.
    ///
    /// Must not consume anything. Errors are returned to the client as they
    /// are: `Unauthorized` for a missing or invalid token, `Forbidden` for a
    /// token that may not be used here, `Unavailable` if the check failed.
    fn authorize<'a>(
        &'a self,
        headers: &'a HeaderMap,
    ) -> BoxFuture<'a, Result<IssuanceDecision, ApiError>>;

    /// Checks that the sensitive action behind this request was completed
    /// (§6.6). `Ok` lets the request proceed; the error is the answer to send,
    /// normally a 401 with a challenge.
    fn sensitive_action<'a>(
        &'a self,
        request: SensitiveActionRequest<'a>,
    ) -> BoxFuture<'a, Result<(), ApiError>>;

    /// Whether the session behind these headers passed a sensitive action check
    /// (§6.6) in the last `within_secs` seconds. Without an implementation: never.
    fn recently_confirmed<'a>(
        &'a self,
        _headers: &'a HeaderMap,
        _within_secs: i64,
    ) -> BoxFuture<'a, Result<bool, ApiError>> {
        Box::pin(async { Ok(false) })
    }

    /// Atomically consumes the initial allowance and binds `session` and
    /// `serial` to the session record (§6.4.1), after the certificate was
    /// stored. An error means the allowance was not (or no longer) available;
    /// issuance then removes the certificate again, so a failed request never
    /// leaves one behind.
    fn commit_initial<'a>(
        &'a self,
        grant: &'a InitialGrant,
        session: &'a SessionId,
        serial: &'a Serial,
    ) -> BoxFuture<'a, Result<(), ApiError>>;
}

/// The authorizer used until real authentication is plugged in: every request
/// is unauthorized.
#[derive(Debug, Clone, Copy, Default)]
pub struct RejectAll;

impl IssuanceAuthorizer for RejectAll {
    fn authorize<'a>(
        &'a self,
        _headers: &'a HeaderMap,
    ) -> BoxFuture<'a, Result<IssuanceDecision, ApiError>> {
        Box::pin(async {
            Err(ApiError::new(ErrorCode::Unauthorized)
                .detail("session authentication is not available on this server yet"))
        })
    }

    fn sensitive_action<'a>(
        &'a self,
        _request: SensitiveActionRequest<'a>,
    ) -> BoxFuture<'a, Result<(), ApiError>> {
        Box::pin(async { Err(ApiError::new(ErrorCode::Unauthorized)) })
    }

    fn commit_initial<'a>(
        &'a self,
        _grant: &'a InitialGrant,
        _session: &'a SessionId,
        _serial: &'a Serial,
    ) -> BoxFuture<'a, Result<(), ApiError>> {
        Box::pin(async { Err(ApiError::new(ErrorCode::Unauthorized)) })
    }
}

/// A shared authorizer.
pub type SharedAuthorizer = Arc<dyn IssuanceAuthorizer>;
