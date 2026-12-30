// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Acting on a server that is not the actor's home server (core §6.8, §9.2).
//!
//! - [`FederationClient::acquire_fsat`] runs the key trial: it asks the host
//!   for a challenge string, checks it (valid scheme, issued by the host, not
//!   expired, in the canonical form that is signed), signs it with the
//!   session's identity key and trades the signature for a foreign server
//!   access token.
//! - [`FederationClient::notify_invalidation`] tells a server, the home server
//!   or any other, that an ID-Cert is no longer valid. The notice carries a
//!   signature by the certificate's own key, so no token is needed (§9.2: the
//!   actor informs the servers before it sends them anything else).
//!
//! Time is a parameter: this crate never reads the clock for protocol decisions.

use crate::address::{AddressError, server_address};
use std::fmt;

use harmony_core::{
    certs::Serial,
    challenge::{ChallengeError, ChallengeString, KeyTrialRequest},
    fid::Fid,
    gateway::ActorCertificateInvalidation,
    keys::SigningKey,
    session_id::SessionId,
};
use serde::Deserialize;
use serde_json::json;

const CORE: &str = "/.p2/core/v1";

/// A foreign server access token. Debug output hides it.
#[derive(Clone, PartialEq, Eq)]
pub struct Fsat(String);

impl Fsat {
    /// Wraps a token string, for example one loaded from the OS keychain.
    #[must_use]
    pub fn new(token: impl Into<String>) -> Self {
        Self(token.into())
    }

    /// The token, for an `Authorization: Bearer` header or a gateway Identify.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Fsat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Fsat(<redacted>)")
    }
}

/// What a successful key trial returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignSession {
    /// The access token.
    pub token: Fsat,
    /// The device the token belongs to.
    pub session_id: SessionId,
    /// When the token expires (UNIX seconds).
    pub expires_at: u64,
    /// `true` if the host could not check the certificate with the home server and gave a
    /// baseline token (BSAT, core §11.2.1): it only allows migrating content, not chatting.
    pub baseline: bool,
}

/// Why a federation call failed.
#[derive(Debug, thiserror::Error)]
pub enum FederationError {
    /// The server's address is refused ([`crate::address`]).
    #[error(transparent)]
    Address(#[from] AddressError),
    /// The server could not be reached.
    #[error("cannot reach the server: {0}")]
    Http(String),
    /// The server answered with an error.
    #[error("the server answered {status}: {detail}")]
    Server {
        /// HTTP status.
        status: u16,
        /// The problem document's `detail`, if any.
        detail: String,
    },
    /// The challenge string is not safe to sign: another server's, expired,
    /// or not a key trial at all. The actor must not sign it (§4.6).
    #[error("refusing the challenge string: {0}")]
    Challenge(#[from] ChallengeError),
    /// The answer is not what the protocol defines.
    #[error("unexpected answer: {0}")]
    Protocol(String),
}

impl From<reqwest::Error> for FederationError {
    fn from(err: reqwest::Error) -> Self {
        match crate::address::refused_redirect(&err) {
            Some(refused) => Self::Address(refused),
            None => Self::Http(err.without_url().to_string()),
        }
    }
}

async fn check(response: reqwest::Response) -> Result<reqwest::Response, FederationError> {
    if response.status().is_success() {
        return Ok(response);
    }
    let status = response.status().as_u16();
    let detail = response
        .json::<serde_json::Value>()
        .await
        .ok()
        .and_then(|v| v["detail"].as_str().map(str::to_owned))
        .unwrap_or_default();
    Err(FederationError::Server { status, detail })
}

fn base(server_url: &str) -> Result<String, FederationError> {
    Ok(server_address(server_url)?)
}

#[derive(Deserialize)]
struct TrialAnswer {
    access_token: String,
    session_id: SessionId,
    expires_at: u64,
    #[serde(default)]
    profile: Option<String>,
}

/// Federation calls of an actor's client.
#[derive(Clone, Debug)]
pub struct FederationClient {
    http: reqwest::Client,
}

impl FederationClient {
    /// A client that uses `http` (which decides which roots are trusted).
    #[must_use]
    pub const fn new(http: reqwest::Client) -> Self {
        Self { http }
    }

    /// Runs a key trial against the host at `server_url` (whose domain, the
    /// one on its certificates, is `host_domain`) with the ID-Cert `cert_serial`
    /// of the actor's current session, and returns the foreign session.
    ///
    /// # Errors
    ///
    /// [`FederationError::Challenge`] if the host's challenge string is not safe
    /// to sign, [`FederationError::Server`] if the host refuses the trial
    /// (for example because the certificate was revoked).
    pub async fn acquire_fsat(
        &self,
        server_url: &str,
        host_domain: &str,
        fid: &Fid,
        cert_serial: &Serial,
        key: &SigningKey,
        now: u64,
    ) -> Result<ForeignSession, FederationError> {
        let base = base(server_url)?;
        let response = self
            .http
            .get(format!("{base}{CORE}/session/auth"))
            .timeout(crate::rt::REQUEST_LIMIT)
            .send()
            .await?;
        let text = check(response).await?.bytes().await?;
        let challenge = ChallengeString::parse_for_actor(&text, host_domain, now)?;
        let trial = KeyTrialRequest::new(&challenge, key, fid.clone(), cert_serial.clone());
        let mut body =
            serde_json::to_value(&trial).map_err(|e| FederationError::Protocol(e.to_string()))?;
        body["challenge"] = json!(String::from_utf8_lossy(&challenge.to_canonical_vec()));
        let response = self
            .http
            .post(format!("{base}{CORE}/session/auth"))
            .json(&body)
            .timeout(crate::rt::REQUEST_LIMIT)
            .send()
            .await?;
        let answer: TrialAnswer = check(response)
            .await?
            .json()
            .await
            .map_err(|e| FederationError::Protocol(e.without_url().to_string()))?;
        Ok(ForeignSession {
            token: Fsat::new(answer.access_token),
            session_id: answer.session_id,
            expires_at: answer.expires_at,
            baseline: answer.profile.as_deref() == Some("baseline"),
        })
    }

    /// Asks the host to upgrade the session `fsat` from the restricted to the availability
    /// profile (core §11.2.3), which lets it send messages while the home server is down. The
    /// key trial is run against the host's copy of the certificate.
    ///
    /// # Errors
    ///
    /// [`FederationError::Server`] if the host refuses (the session is not in continuity mode,
    /// or the trial fails).
    #[allow(clippy::too_many_arguments)]
    pub async fn upgrade_to_availability(
        &self,
        server_url: &str,
        host_domain: &str,
        fsat: &Fsat,
        fid: &Fid,
        cert_serial: &Serial,
        key: &SigningKey,
        now: u64,
    ) -> Result<(), FederationError> {
        let base = base(server_url)?;
        let response = self
            .http
            .get(format!("{base}{CORE}/session/auth"))
            .timeout(crate::rt::REQUEST_LIMIT)
            .send()
            .await?;
        let text = check(response).await?.bytes().await?;
        let challenge = ChallengeString::parse_for_actor(&text, host_domain, now)?;
        let trial = KeyTrialRequest::new(&challenge, key, fid.clone(), cert_serial.clone());
        let mut body =
            serde_json::to_value(&trial).map_err(|e| FederationError::Protocol(e.to_string()))?;
        body["challenge"] = json!(String::from_utf8_lossy(&challenge.to_canonical_vec()));
        let response = self
            .http
            .post(format!("{base}{CORE}/session/upgrade"))
            .bearer_auth(fsat.expose())
            .json(&body)
            .timeout(crate::rt::REQUEST_LIMIT)
            .send()
            .await?;
        check(response).await?;
        Ok(())
    }

    /// Tells the server at `server_url` that the ID-Cert `serial` of `fid`
    /// became invalid at `invalid_since`, signed with the certificate's own key.
    ///
    /// # Errors
    ///
    /// [`FederationError::Server`] if the server does not accept the notice.
    pub async fn notify_invalidation(
        &self,
        server_url: &str,
        fid: &Fid,
        serial: u64,
        invalid_since: u64,
        key: &SigningKey,
    ) -> Result<(), FederationError> {
        let base = base(server_url)?;
        let event = ActorCertificateInvalidation::sign(key, serial, invalid_since);
        let response = self
            .http
            .post(format!("{base}{CORE}/idcert/invalidate"))
            .json(&json!({
                "federation_id": fid.to_string(),
                "serial": serial.to_string(),
                "invalidSince": invalid_since.to_string(),
                "signature": event.signature,
            }))
            .timeout(crate::rt::REQUEST_LIMIT)
            .send()
            .await?;
        check(response).await?;
        Ok(())
    }
}
