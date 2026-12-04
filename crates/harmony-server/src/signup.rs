// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Signup through invite links (spec §10.1). A person without an account opens
//! `/invite/<code>`; this server asks the identity provider for a single-use, short-lived
//! signup token and sends the browser to the provider's signup page. The provider is the only
//! place that creates accounts: Harmony learns the new user by SCIM (or the sync at login)
//! like any other.

use std::time::Duration;

use crate::gateway::BoxFuture;
use crate::idp::pocket_id::PocketSignup;

/// How long a signup token lives. The person has to finish the signup within this time.
pub const TOKEN_TTL: Duration = Duration::from_secs(15 * 60);
/// Signup starts per address and hour.
pub const PER_IP_PER_HOUR: usize = 5;
/// Signup starts per invite and hour.
pub const PER_INVITE_PER_HOUR: usize = 20;

/// A signup token the identity provider made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedSignup {
    /// The provider's ID of the token, for the record.
    pub id: String,
    /// Where to send the browser: the provider's signup page for this token.
    pub url: String,
}

/// Why no token was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignupError {
    /// The provider could not be reached or refused.
    Unavailable,
}

/// Makes signup tokens at the identity provider.
pub trait SignupIssuer: Send + Sync + 'static {
    /// Makes one single-use token that expires after `ttl`.
    fn issue(&self, ttl: Duration) -> BoxFuture<'_, Result<IssuedSignup, SignupError>>;
}

impl SignupIssuer for PocketSignup {
    fn issue(&self, ttl: Duration) -> BoxFuture<'_, Result<IssuedSignup, SignupError>> {
        Box::pin(async move {
            self.create_token(ttl).await.map_err(|err| {
                tracing::warn!("making a Pocket ID signup token failed: {err}");
                SignupError::Unavailable
            })
        })
    }
}
