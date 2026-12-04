// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The client side of sensitive actions (core §6.6). A sensitive route answers a request with
//! a challenge (401, §6.6.1). The client then has the user log in again at the identity
//! provider, through the system browser (§6.6.2), and repeats the request with the resulting
//! ID token in `X-P2-Sensitive-Solution`. [`run_sensitive`] does all of that around any request;
//! a request that is not sensitive goes through untouched, so callers do not need to know
//! which routes a server protects.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use harmony_core::auth::{SENSITIVE_ACTION_REQUIRED, SensitiveChallenge};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::time::{Instant, timeout_at};
use url::form_urlencoded;

use super::loopback::{CALLBACK_PATH, read_target, respond};
use super::{Hsat, LoginError, base, check};

const STEP_UP_PATH: &str = "/.p2/core/v1/auth/step-up";

/// How the user is asked to log in again: the app opens the URL in the system browser.
#[derive(Clone)]
pub struct StepUpPrompt {
    open: Arc<dyn Fn(&str) + Send + Sync>,
    wait: Duration,
}

impl std::fmt::Debug for StepUpPrompt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StepUpPrompt")
            .field("wait", &self.wait)
            .finish_non_exhaustive()
    }
}

impl StepUpPrompt {
    /// `open` shows `url` to the user (opens the browser); the user has `wait` to finish.
    pub fn new(open: impl Fn(&str) + Send + Sync + 'static, wait: Duration) -> Self {
        Self {
            open: Arc::new(open),
            wait,
        }
    }
}

/// A step-up in progress: a loopback listener and the `IdP` URL the user is sent to.
#[derive(Debug)]
pub struct StepUpLogin {
    listener: TcpListener,
    state: String,
    authorize_url: String,
}

impl StepUpLogin {
    /// Starts the step-up for `nonce` (from the challenge) with the home server.
    ///
    /// # Errors
    ///
    /// If the listener cannot be bound or the server refuses (the HSAT is not valid, the nonce
    /// is malformed).
    pub async fn start(
        http: &reqwest::Client,
        server_url: &str,
        hsat: &Hsat,
        nonce: &str,
    ) -> Result<Self, LoginError> {
        use base64::Engine as _;
        use rand::RngCore as _;
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| LoginError::Listener(e.to_string()))?;
        let port = listener
            .local_addr()
            .map_err(|e| LoginError::Listener(e.to_string()))?
            .port();
        let mut raw = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let state = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        let response = http
            .post(format!("{}{STEP_UP_PATH}", base(server_url)?))
            .bearer_auth(hsat.expose())
            .json(&json!({
                "nonce": nonce,
                "redirect_uri": format!("http://127.0.0.1:{port}{CALLBACK_PATH}"),
                "state": state,
            }))
            .send()
            .await?;
        let body: serde_json::Value = check(response)
            .await?
            .json()
            .await
            .map_err(|e| LoginError::Protocol(e.without_url().to_string()))?;
        let authorize_url = body["authorize_url"]
            .as_str()
            .ok_or_else(|| LoginError::Protocol("no authorize_url in the answer".into()))?
            .to_owned();
        Ok(Self {
            listener,
            state,
            authorize_url,
        })
    }

    /// The URL to open in the user's browser.
    #[must_use]
    pub fn authorize_url(&self) -> &str {
        &self.authorize_url
    }

    /// Waits for the browser to come back and returns the ID token. Requests that do not carry
    /// this step-up's `state` are answered and ignored.
    ///
    /// # Errors
    ///
    /// [`LoginError::Timeout`] if nobody finishes within `wait`, [`LoginError::Denied`] if the
    /// user cancelled or the identity provider refused.
    pub async fn complete(self, wait: Duration) -> Result<String, LoginError> {
        let deadline = Instant::now() + wait;
        loop {
            let (mut stream, _) = timeout_at(deadline, self.listener.accept())
                .await
                .map_err(|_| LoginError::Timeout)?
                .map_err(|e| LoginError::Listener(e.to_string()))?;
            let Some(target) = read_target(&mut stream).await else {
                respond(&mut stream, "400 Bad Request", "Bad request.").await;
                continue;
            };
            let Some(query) = target
                .strip_prefix(CALLBACK_PATH)
                .and_then(|rest| rest.strip_prefix('?'))
            else {
                respond(&mut stream, "404 Not Found", "Not found.").await;
                continue;
            };
            let pairs: Vec<(String, String)> = form_urlencoded::parse(query.as_bytes())
                .into_owned()
                .collect();
            let get = |name: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| v.clone())
            };
            if get("state").as_deref() != Some(self.state.as_str()) {
                respond(
                    &mut stream,
                    "400 Bad Request",
                    "This request does not belong to the confirmation.",
                )
                .await;
                continue;
            }
            if let Some(token) = get("id_token") {
                respond(
                    &mut stream,
                    "200 OK",
                    "Confirmed. You can close this window and return to the app.",
                )
                .await;
                return Ok(token);
            }
            respond(
                &mut stream,
                "200 OK",
                "The confirmation was not completed. You can close this window.",
            )
            .await;
            return Err(LoginError::Denied(
                get("error").unwrap_or_else(|| "access_denied".into()),
            ));
        }
    }
}

/// Whether a 401 body is the sensitive action challenge of §6.6.1; its nonce if so.
#[must_use]
pub fn parse_challenge(body: &[u8]) -> Option<String> {
    let challenge: SensitiveChallenge = serde_json::from_slice(body).ok()?;
    (challenge.kind == SENSITIVE_ACTION_REQUIRED
        && SensitiveChallenge::nonce_is_valid(&challenge.nonce))
    .then_some(challenge.nonce)
}

/// Sends a request with `send`, and if the server answers with a sensitive action challenge,
/// has the user confirm at the identity provider and sends it again with the proof.
///
/// `send(None)` must make the request as it is, `send(Some(token))` again with the
/// `X-P2-Sensitive-Solution` header set to `token`; both return the HTTP status and body. A
/// failed or cancelled confirmation discards everything, and the next call starts with a fresh
/// challenge (§6.6.2).
///
/// # Errors
///
/// Whatever `send` fails with, [`LoginError::Denied`] / [`LoginError::Timeout`] if the user did
/// not confirm, [`LoginError::Protocol`] if the server challenges again after a proof.
pub async fn run_sensitive<F, Fut>(
    http: &reqwest::Client,
    server_url: &str,
    hsat: &Hsat,
    prompt: &StepUpPrompt,
    send: F,
) -> Result<(u16, Vec<u8>), LoginError>
where
    F: Fn(Option<String>) -> Fut,
    Fut: Future<Output = Result<(u16, Vec<u8>), LoginError>>,
{
    let (status, body) = send(None).await?;
    let Some(nonce) = (status == 401).then(|| parse_challenge(&body)).flatten() else {
        return Ok((status, body));
    };
    let login = StepUpLogin::start(http, server_url, hsat, &nonce).await?;
    (prompt.open)(login.authorize_url());
    let token = login.complete(prompt.wait).await?;
    let (status, body) = send(Some(token)).await?;
    if status == 401 && parse_challenge(&body).is_some() {
        return Err(LoginError::Protocol(
            "the server asked for a confirmation again after it was given".into(),
        ));
    }
    Ok((status, body))
}

/// Turns the final answer of [`run_sensitive`] into an error unless it is a success.
///
/// # Errors
///
/// [`LoginError::Server`] with the problem document's `detail`.
pub fn ensure_success(status: u16, body: &[u8]) -> Result<(), LoginError> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    let detail = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v["detail"].as_str().map(str::to_owned))
        .unwrap_or_default();
    Err(LoginError::Server { status, detail })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_real_challenge_is_one() {
        let nonce = "n".repeat(43);
        let ok =
            json!({ "type": "sensitive_action_required", "nonce": nonce, "max_auth_age": 120 });
        assert_eq!(parse_challenge(ok.to_string().as_bytes()), Some(nonce));
        assert_eq!(parse_challenge(b"{}"), None);
        assert_eq!(parse_challenge(b"not json"), None);
        let short =
            json!({ "type": "sensitive_action_required", "nonce": "short", "max_auth_age": 120 });
        assert_eq!(parse_challenge(short.to_string().as_bytes()), None);
        let other = json!({ "type": "other", "nonce": "n".repeat(43), "max_auth_age": 120 });
        assert_eq!(parse_challenge(other.to_string().as_bytes()), None);
    }

    #[tokio::test]
    async fn a_request_that_is_not_sensitive_never_opens_the_browser() {
        crate::tls::install_crypto_provider();
        let http = reqwest::Client::new();
        let prompt = StepUpPrompt::new(
            |_| panic!("no browser for a normal request"),
            Duration::from_secs(1),
        );
        let (status, body) = run_sensitive(
            &http,
            "http://127.0.0.1:1",
            &Hsat::new("h"),
            &prompt,
            |_| async { Ok((200, b"fine".to_vec())) },
        )
        .await
        .unwrap();
        assert_eq!((status, body.as_slice()), (200, b"fine".as_slice()));
    }
}
