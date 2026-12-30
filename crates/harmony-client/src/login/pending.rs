// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

use crate::address::check_server_url;
use harmony_core::{
    auth::{AUTHORIZE_PATH, CLIENT_HINT_MAX_CHARS, SessionRecord, TOKEN_PATH, TokenResponse},
    pkce,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use url::{Url, form_urlencoded};

use super::{Hsat, LoginError, base, check};

/// The result of a completed login.
#[derive(Clone, Debug)]
pub struct LoginOutcome {
    /// The access token. Keep it secret.
    pub hsat: Hsat,
    /// The pending session record it belongs to.
    pub session: SessionRecord,
}

/// A started login: the PKCE verifier and state of one authorization request.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingLogin {
    base: String,
    redirect_uri: String,
    verifier: String,
    pub(super) state: String,
    authorize_url: String,
}

fn random_b64(len: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes
}

impl PendingLogin {
    /// Starts a login at the home server `server_url` (for example
    /// `https://chat.example.org`) that returns to `redirect_uri`. The server
    /// only accepts its own web client's callback and loopback URIs.
    ///
    /// # Errors
    ///
    /// Fails if a URL is unusable or `client_hint` is longer than 128 characters.
    pub fn new(
        server_url: &str,
        redirect_uri: &str,
        client_hint: Option<&str>,
    ) -> Result<Self, LoginError> {
        use base64::Engine as _;
        let base = base(server_url)?;
        Url::parse(redirect_uri).map_err(|e| LoginError::InvalidUrl(e.to_string()))?;
        if client_hint.is_some_and(|h| h.chars().count() > CLIENT_HINT_MAX_CHARS) {
            return Err(LoginError::InvalidUrl("client hint is too long".into()));
        }
        let verifier = pkce::verifier_from_random(&random_b64(32));
        let state = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random_b64(24));
        let mut url = Url::parse(&format!("{base}{AUTHORIZE_PATH}"))
            .map_err(|e| LoginError::InvalidUrl(e.to_string()))?;
        {
            let mut query = url.query_pairs_mut();
            query
                .append_pair("response_type", "code")
                .append_pair("redirect_uri", redirect_uri)
                .append_pair("state", &state)
                .append_pair("code_challenge", &pkce::challenge_s256(&verifier))
                .append_pair("code_challenge_method", pkce::METHOD_S256);
            if let Some(hint) = client_hint {
                query.append_pair("client_hint", hint);
            }
        }
        Ok(Self {
            base,
            redirect_uri: redirect_uri.to_owned(),
            verifier,
            state,
            authorize_url: url.into(),
        })
    }

    /// The URL to open in the user's browser.
    #[must_use]
    pub fn authorize_url(&self) -> &str {
        &self.authorize_url
    }

    /// The home server's URL, without a trailing slash.
    #[must_use]
    pub fn server_url(&self) -> &str {
        &self.base
    }

    /// The redirect URI of this login.
    #[must_use]
    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// Whether `query` (the query string of the callback request, without
    /// `?`) carries this login's `state`.
    #[must_use]
    pub fn matches_state(&self, query: &str) -> bool {
        form_urlencoded::parse(query.as_bytes()).any(|(k, v)| k == "state" && v == self.state)
    }

    /// Reads the callback's query string and returns the authorization code.
    ///
    /// # Errors
    ///
    /// [`LoginError::Callback`] if `state` is missing or wrong,
    /// [`LoginError::Denied`] if the server reports an error, and
    /// [`LoginError::Callback`] if there is no code.
    pub fn parse_callback(&self, query: &str) -> Result<String, LoginError> {
        let mut code = None;
        let mut error = None;
        let mut state_ok = false;
        for (key, value) in form_urlencoded::parse(query.as_bytes()) {
            match &*key {
                "state" => state_ok = value == self.state,
                "code" => code = Some(value.into_owned()),
                "error" => error = Some(value.into_owned()),
                _ => {}
            }
        }
        if !state_ok {
            return Err(LoginError::Callback("state does not match".into()));
        }
        if let Some(error) = error {
            return Err(LoginError::Denied(error));
        }
        code.ok_or_else(|| LoginError::Callback("no code".into()))
    }

    /// Reads the URL the browser was sent back to (the redirect URI with the callback's query)
    /// and returns the authorization code.
    ///
    /// # Errors
    ///
    /// As [`Self::parse_callback`], and [`LoginError::Callback`] if `url` is not at the
    /// redirect URI.
    pub fn parse_callback_url(&self, url: &str) -> Result<String, LoginError> {
        let bad = |why: &str| LoginError::Callback(why.into());
        let mut url = Url::parse(url).map_err(|_| bad("not a URL"))?;
        let query = url.query().unwrap_or_default().to_owned();
        url.set_query(None);
        url.set_fragment(None);
        if url.as_str() != self.redirect_uri {
            return Err(bad("not the redirect URI of this login"));
        }
        self.parse_callback(&query)
    }

    /// The login as text, to keep while the browser is at the authorize URL (a web client's
    /// page is gone by then). It holds the PKCE verifier: keep it in session storage only.
    ///
    /// # Panics
    ///
    /// Never: a login is plain strings.
    #[must_use]
    pub fn to_saved(&self) -> String {
        serde_json::to_string(self).expect("a login is representable as JSON")
    }

    /// A login saved with [`Self::to_saved`].
    ///
    /// # Errors
    ///
    /// [`LoginError::Protocol`] if `saved` is not a saved login.
    pub fn from_saved(saved: &str) -> Result<Self, LoginError> {
        let saved: Self = serde_json::from_str(saved)
            .map_err(|e| LoginError::Protocol(format!("saved login: {e}")))?;
        check_server_url(&saved.base)?;
        check_server_url(&saved.authorize_url)?;
        Ok(saved)
    }

    /// Redeems the code with the PKCE verifier for an HSAT.
    ///
    /// # Errors
    ///
    /// Fails if the server is unreachable or refuses the code.
    pub async fn exchange(
        &self,
        http: &reqwest::Client,
        code: &str,
    ) -> Result<LoginOutcome, LoginError> {
        let response = http
            .post(format!("{}{TOKEN_PATH}", self.base))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", self.redirect_uri.as_str()),
                ("code_verifier", self.verifier.as_str()),
            ])
            .timeout(crate::rt::REQUEST_LIMIT)
            .send()
            .await?;
        let body: TokenResponse = check(response)
            .await?
            .json()
            .await
            .map_err(|e| LoginError::Protocol(e.without_url().to_string()))?;
        Ok(LoginOutcome {
            hsat: Hsat::new(body.access_token),
            session: body.session,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn pending() -> PendingLogin {
        PendingLogin::new(
            "https://chat.example.org/",
            "http://127.0.0.1:5000/callback",
            Some("Laptop"),
        )
        .unwrap()
    }

    fn query(url: &str) -> HashMap<String, String> {
        Url::parse(url)
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect()
    }

    #[test]
    fn authorize_url_has_pkce_and_no_secret() {
        let login = pending();
        let url = Url::parse(login.authorize_url()).unwrap();
        assert_eq!(url.host_str(), Some("chat.example.org"));
        assert_eq!(url.path(), AUTHORIZE_PATH);
        let q = query(login.authorize_url());
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["redirect_uri"], "http://127.0.0.1:5000/callback");
        assert_eq!(q["client_hint"], "Laptop");
        assert!(pkce::is_valid_challenge(&q["code_challenge"]));
        assert!(pkce::verify(&login.verifier, &q["code_challenge"]));
        assert!(!login.authorize_url().contains(&login.verifier));
    }

    #[test]
    fn every_login_has_fresh_secrets() {
        let (a, b) = (pending(), pending());
        assert_ne!(a.verifier, b.verifier);
        assert_ne!(a.state, b.state);
    }

    #[test]
    fn callback_requires_the_matching_state() {
        let login = pending();
        let ok = format!("code=abc&state={}", login.state);
        assert_eq!(login.parse_callback(&ok).unwrap(), "abc");
        assert!(matches!(
            login.parse_callback("code=abc&state=other"),
            Err(LoginError::Callback(_))
        ));
        assert!(matches!(
            login.parse_callback("code=abc"),
            Err(LoginError::Callback(_))
        ));
        assert!(login.matches_state(&ok));
        assert!(!login.matches_state("state=other"));
    }

    #[test]
    fn callback_errors_are_reported_as_denied() {
        let login = pending();
        let err = format!("error=access_denied&state={}", login.state);
        assert!(
            matches!(login.parse_callback(&err), Err(LoginError::Denied(e)) if e == "access_denied")
        );
        let none = format!("state={}", login.state);
        assert!(matches!(
            login.parse_callback(&none),
            Err(LoginError::Callback(_))
        ));
    }

    #[test]
    fn a_callback_url_is_read_at_the_redirect_uri() {
        let login = pending();
        let url = format!(
            "http://127.0.0.1:5000/callback?code=abc&state={}",
            login.state
        );
        assert_eq!(login.parse_callback_url(&url).unwrap(), "abc");
        let elsewhere = format!("http://127.0.0.1:5000/other?code=abc&state={}", login.state);
        assert!(matches!(
            login.parse_callback_url(&elsewhere),
            Err(LoginError::Callback(_))
        ));
        assert!(matches!(
            login.parse_callback_url("http://127.0.0.1:5000/callback?code=abc&state=x"),
            Err(LoginError::Callback(_))
        ));
        assert!(matches!(
            login.parse_callback_url("not a url"),
            Err(LoginError::Callback(_))
        ));
    }

    #[test]
    fn a_saved_login_finishes_like_the_original() {
        // A web client leaves the page for the authorize URL and comes back to a fresh one.
        let login = pending();
        let saved = login.to_saved();
        let restored = PendingLogin::from_saved(&saved).unwrap();
        assert_eq!(restored.authorize_url(), login.authorize_url());
        assert_eq!(restored.redirect_uri(), login.redirect_uri());
        assert_eq!(restored.verifier, login.verifier);
        let ok = format!("code=abc&state={}", login.state);
        assert_eq!(restored.parse_callback(&ok).unwrap(), "abc");
        assert!(PendingLogin::from_saved("{}").is_err());
    }

    #[test]
    fn bad_input_is_refused() {
        assert!(PendingLogin::new("ftp://x", "http://127.0.0.1:5000/callback", None).is_err());
        assert!(PendingLogin::new("not a url", "http://127.0.0.1:5000/callback", None).is_err());
        assert!(PendingLogin::new("https://x.test", "nope", None).is_err());
        let long = "x".repeat(129);
        assert!(
            PendingLogin::new(
                "https://x.test",
                "http://127.0.0.1:5000/callback",
                Some(&long)
            )
            .is_err()
        );
    }
}
