// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The home server as a confidential OIDC client of the `IdP` (core §6.1):
//! building the authorization request and exchanging the code.

use std::{fmt, time::Duration};

use harmony_core::pkce;
use serde::Deserialize;
use url::{Url, form_urlencoded};

use super::idtoken::{Claims, Expect, IdTokenValidator, JwksCache, TokenError};
use crate::idp::pocket_id::OidcEndpoints;

/// Scopes requested at the `IdP`. The p2 scopes of core §6.3 are not requested;
/// the scopes the `IdP` grants anyway are stored with the session.
pub const REQUEST_SCOPE: &str = "openid";

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Minimum time between JWKS refetches triggered by unknown key IDs.
const JWKS_MIN_REFETCH: Duration = Duration::from_secs(10);

/// How to reach the `IdP` and who the server is there.
#[derive(Clone)]
pub struct IdpSettings {
    /// Endpoints, with the issuer/internal-URL split already applied.
    pub endpoints: OidcEndpoints,
    /// The server's client ID.
    pub client_id: String,
    /// The server's client secret.
    pub client_secret: String,
}

impl fmt::Debug for IdpSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdpSettings")
            .field("endpoints", &self.endpoints)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .finish()
    }
}

/// Parameters of an upstream authorization request.
#[derive(Clone, Copy, Debug)]
pub struct AuthorizationRequest<'a> {
    /// The server's callback URL.
    pub redirect_uri: &'a str,
    /// Opaque state, echoed by the `IdP`.
    pub state: &'a str,
    /// Nonce the ID token must carry.
    pub nonce: &'a str,
    /// S256 challenge of the upstream PKCE.
    pub code_challenge: &'a str,
    /// Force a fresh interactive login (`prompt=login&max_age=0`), for a sensitive action
    /// (core §6.6.2).
    pub fresh_login: bool,
}

/// Why the code exchange failed.
#[derive(Debug)]
pub enum OidcError {
    /// The `IdP` could not be reached or answered garbage.
    Unavailable(String),
    /// The `IdP` refused the code.
    Rejected(String),
    /// The ID token is not acceptable.
    Token(TokenError),
}

impl fmt::Display for OidcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(why) => write!(f, "identity provider unavailable: {why}"),
            Self::Rejected(why) => write!(f, "identity provider rejected the code: {why}"),
            Self::Token(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for OidcError {}

/// A successful login at the `IdP`. The `IdP`'s tokens are dropped after
/// validation; only what the session record needs survives.
#[derive(Clone, Debug)]
pub struct IdpLogin {
    /// The validated ID token claims.
    pub claims: Claims,
    /// The scopes the `IdP` granted, space separated.
    pub scopes: String,
    /// The ID token itself. Only a sensitive action's step-up hands it on (to the client that
    /// started it, who presents it as the proof of core §6.6.2); a login drops it.
    pub id_token: String,
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: Option<String>,
    scope: Option<String>,
}

/// The server's OIDC client.
#[derive(Debug)]
pub struct OidcClient {
    settings: IdpSettings,
    http: reqwest::Client,
    validator: IdTokenValidator,
}

impl OidcClient {
    /// Creates the client.
    #[must_use]
    pub fn new(settings: IdpSettings) -> Self {
        let http = crate::tls::client();
        let jwks = JwksCache::new(
            settings.endpoints.jwks.clone(),
            http.clone(),
            JWKS_MIN_REFETCH,
        );
        let validator = IdTokenValidator::new(
            settings.endpoints.issuer.clone(),
            settings.client_id.clone(),
            jwks,
        );
        Self {
            settings,
            http,
            validator,
        }
    }

    /// The token validator, shared with the sensitive action and logout code.
    #[must_use]
    pub const fn validator(&self) -> &IdTokenValidator {
        &self.validator
    }

    /// The issuer.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.settings.endpoints.issuer
    }

    /// Builds the URL a browser is sent to (RFC 6749 §4.1.1 with PKCE).
    ///
    /// # Panics
    ///
    /// Panics if the discovered authorization endpoint is not a URL; discovery
    /// has validated it.
    #[must_use]
    pub fn authorization_url(&self, request: &AuthorizationRequest<'_>) -> String {
        let mut url = Url::parse(&self.settings.endpoints.authorization)
            .expect("the authorization endpoint is a URL");
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.settings.client_id)
            .append_pair("redirect_uri", request.redirect_uri)
            .append_pair("scope", REQUEST_SCOPE)
            .append_pair("state", request.state)
            .append_pair("nonce", request.nonce)
            .append_pair("code_challenge", request.code_challenge)
            .append_pair("code_challenge_method", pkce::METHOD_S256);
        if request.fresh_login {
            url.query_pairs_mut()
                .append_pair("prompt", "login")
                .append_pair("max_age", "0");
        }
        url.into()
    }

    /// Exchanges the code at the token endpoint, authenticating with the
    /// client secret, and validates the ID token (signature, issuer,
    /// audience, expiry, nonce).
    ///
    /// # Errors
    ///
    /// Returns why the exchange or the validation failed.
    pub async fn exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
        redirect_uri: &str,
        nonce: &str,
        now: u64,
    ) -> Result<IdpLogin, OidcError> {
        let enc = |s: &str| form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
        let response = self
            .http
            .post(&self.settings.endpoints.token)
            .timeout(REQUEST_TIMEOUT)
            .basic_auth(
                enc(&self.settings.client_id),
                Some(enc(&self.settings.client_secret)),
            )
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", redirect_uri),
                ("code_verifier", code_verifier),
            ])
            .send()
            .await
            .map_err(|err| OidcError::Unavailable(err.without_url().to_string()))?;
        let status = response.status();
        if status.is_server_error() {
            return Err(OidcError::Unavailable(format!("token endpoint {status}")));
        }
        if !status.is_success() {
            return Err(OidcError::Rejected(format!("token endpoint {status}")));
        }
        let body: TokenResponse = response
            .json()
            .await
            .map_err(|err| OidcError::Unavailable(err.without_url().to_string()))?;
        let id_token = body
            .id_token
            .ok_or_else(|| OidcError::Rejected("no id_token in the response".into()))?;
        let claims = self
            .validator
            .validate_id_token(
                &id_token,
                &Expect {
                    nonce: Some(nonce),
                    max_auth_age: None,
                },
                now,
            )
            .await
            .map_err(OidcError::Token)?;
        Ok(IdpLogin {
            claims,
            scopes: body.scope.unwrap_or_else(|| REQUEST_SCOPE.to_owned()),
            id_token,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> OidcClient {
        OidcClient::new(IdpSettings {
            endpoints: OidcEndpoints {
                issuer: "https://idp.test".into(),
                authorization: "https://idp.test/authorize".into(),
                token: "http://internal/token".into(),
                userinfo: String::new(),
                jwks: "http://internal/jwks".into(),
                end_session: String::new(),
            },
            client_id: "harmony".into(),
            client_secret: "s3cret".into(),
        })
    }

    #[test]
    fn a_step_up_asks_the_idp_for_a_fresh_login() {
        let url = client().authorization_url(&AuthorizationRequest {
            redirect_uri: "https://hs.test/cb",
            state: "st",
            nonce: "no",
            code_challenge: "ch",
            fresh_login: true,
        });
        let q: std::collections::HashMap<_, _> = Url::parse(&url)
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect();
        assert_eq!(q["prompt"], "login");
        assert_eq!(q["max_age"], "0");
        assert_eq!(q["nonce"], "no");
    }

    #[test]
    fn authorization_url_carries_pkce_state_and_nonce() {
        let url = client().authorization_url(&AuthorizationRequest {
            redirect_uri: "https://hs.test/.p2/core/v1/auth/oidc/callback",
            state: "st",
            nonce: "no",
            code_challenge: "ch",
            fresh_login: false,
        });
        let url = Url::parse(&url).unwrap();
        assert_eq!(url.host_str(), Some("idp.test"));
        assert!(
            url.query_pairs()
                .all(|(k, _)| k != "prompt" && k != "max_age")
        );
        let q: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["client_id"], "harmony");
        assert_eq!(q["scope"], "openid");
        assert_eq!(q["state"], "st");
        assert_eq!(q["nonce"], "no");
        assert_eq!(q["code_challenge"], "ch");
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(
            q["redirect_uri"],
            "https://hs.test/.p2/core/v1/auth/oidc/callback"
        );
        assert!(!url.as_str().contains("s3cret"));
    }

    #[test]
    fn debug_hides_the_secret() {
        assert!(!format!("{:?}", client()).contains("s3cret"));
    }
}
