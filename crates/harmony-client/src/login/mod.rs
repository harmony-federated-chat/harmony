// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Witnessed login (core §6.1, §6.7) and session management (§6.4.1) from the
//! client's side.
//!
//! The client is a public client. It never talks to the `IdP` during login: it
//! sends the user's browser to the home server's authorize endpoint with a
//! PKCE challenge, receives the home server's own authorization code on its
//! redirect URI and redeems it with the PKCE verifier for an HSAT.
//!
//! - [`PendingLogin`] is the transport-free core: it builds the URL, checks
//!   the callback and runs the token exchange over `reqwest`, which also
//!   works in WASM. A web client uses it with its own redirect URI.
//! - [`LoopbackLogin`] (native only) adds RFC 8252's loopback redirect: it
//!   listens on `127.0.0.1:<random port>` and finishes the login by itself.
//! - [`SessionsClient`] lists and revokes sessions with an HSAT.
//! - [`AccountClient`] is the account self-service and user administration (native only).
//! - [`renew_cert`] renews the session's ID-Cert with the same key (§9.1).
//! - [`run_sensitive`] runs a request that may need the user to confirm at the `IdP` (§6.6);
//!   [`StepUpRedirect`] is that confirmation for a web client, by redirect.
//! - [`bot_login`] trades an automated actor's API key for a session (§6.9).
//! - [`DeviceLogin`] and [`DeviceApprover`] are the device authorization flow (§6.10).
//! - [`enroll`] makes the session's key and has the server issue its first ID-Cert.

mod account;
mod automation;
mod device;
mod enroll;
#[cfg(not(target_arch = "wasm32"))]
mod loopback;
mod onetime;
mod pending;
mod renew;
mod sessions;
mod stepup;

pub use account::{
    AccessLink, AccountClient, AccountUser, AdminCommunity, AdminCommunityList, AdminLoginLink,
    ClosedCommunity, Me, OperatorReport, OperatorReportDetail, Passkey, ReportCommunity,
    ReportList, ReportedMessage, ServerList, ServerRecord, ServerSettings, SignupLink, UserDetail,
    UserList,
};
pub use automation::{Bot, BotCreated, BotKey, BotKeyCreated, bot_login};
pub use device::{DeviceApprover, DeviceLogin, DevicePoll};
pub use enroll::{Enrollment, enroll};
#[cfg(not(target_arch = "wasm32"))]
pub use loopback::LoopbackLogin;
pub use onetime::{
    OneTimeError, OneTimeInput, idp_origin, link_to_open, one_time_page, parse_one_time,
    passkeys_page,
};
pub use pending::{LoginOutcome, PendingLogin};
pub use renew::renew_cert;
pub use sessions::{END_APART, EndCheck, EndVerdict, SessionAnswer, SessionsClient};
#[cfg(not(target_arch = "wasm32"))]
pub use stepup::StepUpLogin;
pub use stepup::{StepUpPrompt, StepUpRedirect, ensure_success, parse_challenge, run_sensitive};

use crate::address::{AddressError, server_address};
use std::fmt;

/// A home server access token. Debug output hides it.
#[derive(Clone, PartialEq, Eq)]
pub struct Hsat(String);

impl Hsat {
    /// Wraps a token string, for example one loaded from the OS keychain.
    #[must_use]
    pub fn new(token: impl Into<String>) -> Self {
        Self(token.into())
    }

    /// The token, for an `Authorization: Bearer` header.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Hsat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Hsat(<redacted>)")
    }
}

/// Why a login or a session call failed.
#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    /// The server's address, or one it names, is refused ([`crate::address`]).
    #[error(transparent)]
    Address(#[from] AddressError),
    /// The server URL or redirect URI is unusable.
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    /// The server could not be reached.
    #[error("cannot reach the server: {0}")]
    Http(String),
    /// The server answered with an error.
    #[error("the server answered {status}: {detail}")]
    Server {
        /// HTTP status.
        status: u16,
        /// The problem document's `code`; empty if the answer is not one of Harmony's.
        code: String,
        /// The problem document's `detail`, if any.
        detail: String,
    },
    /// The login was refused (cancelled, unknown user, `IdP` error).
    #[error("login refused: {0}")]
    Denied(String),
    /// The callback is malformed or does not belong to this login.
    #[error("invalid callback: {0}")]
    Callback(String),
    /// Nobody completed the login in time.
    #[error("the login timed out")]
    Timeout,
    /// The loopback listener failed.
    #[error("loopback listener: {0}")]
    Listener(String),
    /// The server's answer was not what the protocol defines.
    #[error("unexpected answer: {0}")]
    Protocol(String),
    /// The server asks the user to confirm at the identity provider (core §6.6), and no proof
    /// was given ([`StepUpPrompt::with_proof`]): start a [`StepUpRedirect`] with `nonce`.
    #[error("the user must confirm this at the identity provider")]
    StepUpRequired {
        /// The challenge's nonce.
        nonce: String,
    },
}

impl LoginError {
    /// The error in the answer `body` of a request that was not successful.
    pub(crate) fn from_answer(status: u16, body: &[u8]) -> Self {
        let problem = serde_json::from_slice(body).unwrap_or(serde_json::Value::Null);
        let text = |field: &str| problem[field].as_str().unwrap_or_default().to_owned();
        Self::Server {
            status,
            code: text("code"),
            detail: text("detail"),
        }
    }

    /// Whether the home server itself says, in answer to an authenticated request, that the
    /// session is over. An error page of something in between does not, nor a refusal for
    /// another reason (an account that is not active may become so again).
    #[must_use]
    pub fn session_over(&self) -> bool {
        match self {
            Self::Server {
                status: 401,
                code,
                detail,
            } => code == "unauthorized" && detail == "invalid session token",
            Self::Server {
                status: 403,
                code,
                detail,
            } => code == "forbidden" && detail == "the ID-Cert of this session was invalidated",
            _ => false,
        }
    }
}

impl From<reqwest::Error> for LoginError {
    fn from(err: reqwest::Error) -> Self {
        match crate::address::refused_redirect(&err) {
            Some(refused) => Self::Address(refused),
            None => Self::Http(err.without_url().to_string()),
        }
    }
}

/// Turns a non-success response into [`LoginError::Server`].
pub(crate) async fn check(response: reqwest::Response) -> Result<reqwest::Response, LoginError> {
    if response.status().is_success() {
        return Ok(response);
    }
    let status = response.status().as_u16();
    let body = response.bytes().await.unwrap_or_default();
    Err(LoginError::from_answer(status, &body))
}

/// [`server_address`] of `server_url`.
pub(crate) fn base(server_url: &str) -> Result<String, LoginError> {
    Ok(server_address(server_url)?)
}
