// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The client side of sensitive actions (core §6.6). A sensitive route answers a request with
//! a challenge (401, §6.6.1). The client then has the user log in again at the identity
//! provider, through the system browser (§6.6.2), and repeats the request with the resulting
//! ID token in `X-P2-Sensitive-Solution`. [`run_sensitive`] does all of that around any request;
//! a request that is not sensitive goes through untouched, so callers do not need to know
//! which routes a server protects.
//!
//! A web client cannot listen on a loopback port, and a redirect leaves its page. There the app
//! does the confirmation itself: a sensitive call made without a proof ends with
//! [`LoginError::StepUpRequired`] and the challenge's nonce; [`StepUpRedirect`] sends the
//! browser to the identity provider and reads the proof from the URL it comes back to; and the
//! call is made again with [`StepUpPrompt::with_proof`].

use std::future::Future;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;

use harmony_core::auth::{SENSITIVE_ACTION_REQUIRED, SensitiveChallenge};
use serde::{Deserialize, Serialize};
use serde_json::json;
#[cfg(not(target_arch = "wasm32"))]
use tokio::net::TcpListener;
#[cfg(not(target_arch = "wasm32"))]
use tokio::sync::watch;
#[cfg(not(target_arch = "wasm32"))]
use tokio::time::{Instant, timeout_at};
use url::{Url, form_urlencoded};

#[cfg(not(target_arch = "wasm32"))]
use super::loopback::{CALLBACK_PATH, read_target, respond};
use super::{Hsat, LoginError, base, check};

const STEP_UP_PATH: &str = "/.p2/core/v1/auth/step-up";

/// How the user confirms a sensitive action: natively, the app opens the URL in the system
/// browser; on any platform, the app may also hand over a proof it got beforehand.
#[derive(Clone)]
pub struct StepUpPrompt {
    confirm: Confirm,
}

#[derive(Clone)]
enum Confirm {
    /// Open the browser and wait for it on a loopback listener.
    #[cfg(not(target_arch = "wasm32"))]
    Browser {
        open: Arc<dyn Fn(&str) + Send + Sync>,
        wait: Duration,
        stop: Option<watch::Receiver<bool>>,
    },
    /// The ID token of a step-up the app already did ([`StepUpRedirect`]), or none.
    Proof(Option<String>),
}

impl std::fmt::Debug for StepUpPrompt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("StepUpPrompt");
        match &self.confirm {
            #[cfg(not(target_arch = "wasm32"))]
            Confirm::Browser { wait, .. } => s.field("wait", wait),
            Confirm::Proof(proof) => s.field("proof", &proof.is_some()),
        };
        s.finish_non_exhaustive()
    }
}

impl StepUpPrompt {
    /// `open` shows `url` to the user (opens the browser); the user has `wait` to finish.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn new(open: impl Fn(&str) + Send + Sync + 'static, wait: Duration) -> Self {
        Self {
            confirm: Confirm::Browser {
                open: Arc::new(open),
                wait,
                stop: None,
            },
        }
    }

    /// The same, but the wait for the user ends with [`LoginError::Denied`] once the sender of
    /// `stop` says `true`: a "Cancel" in the app. A request that was sent already goes on: one
    /// that needs no confirmation, and the one with the proof.
    #[cfg(not(target_arch = "wasm32"))]
    #[must_use]
    pub fn stopped_by(mut self, stop: watch::Receiver<bool>) -> Self {
        if let Confirm::Browser { stop: s, .. } = &mut self.confirm {
            *s = Some(stop);
        }
        self
    }

    /// The proof of a step-up the app did itself ([`StepUpRedirect::parse_callback_url`]),
    /// sent with the request right away. With `None`, a request the server challenges fails
    /// with [`LoginError::StepUpRequired`].
    #[must_use]
    pub const fn with_proof(proof: Option<String>) -> Self {
        Self {
            confirm: Confirm::Proof(proof),
        }
    }

    /// For another request after one that this prompt confirmed: a proof is good for one request
    /// only, so the next one asks for a new one ([`LoginError::StepUpRequired`]).
    pub(crate) fn once_more(&self) -> Self {
        match &self.confirm {
            #[cfg(not(target_arch = "wasm32"))]
            Confirm::Browser { .. } => self.clone(),
            Confirm::Proof(_) => Self::with_proof(None),
        }
    }
}

/// A random `state` for a step-up.
fn new_state() -> String {
    use base64::Engine as _;
    use rand::RngCore as _;
    let mut raw = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
}

/// Asks the home server for a step-up of `nonce` that returns to `redirect_uri`; returns the
/// `IdP` URL to send the user to.
async fn request_step_up(
    http: &reqwest::Client,
    server_url: &str,
    hsat: &Hsat,
    nonce: &str,
    redirect_uri: &str,
    state: &str,
) -> Result<String, LoginError> {
    let response = http
        .post(format!("{}{STEP_UP_PATH}", base(server_url)?))
        .bearer_auth(hsat.expose())
        .json(&json!({ "nonce": nonce, "redirect_uri": redirect_uri, "state": state }))
        .send()
        .await?;
    let body: serde_json::Value = check(response)
        .await?
        .json()
        .await
        .map_err(|e| LoginError::Protocol(e.without_url().to_string()))?;
    body["authorize_url"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| LoginError::Protocol("no authorize_url in the answer".into()))
}

/// The ID token from the query of a step-up's callback.
///
/// # Errors
///
/// [`LoginError::Callback`] if `state` is not this step-up's, [`LoginError::Denied`] if the
/// user cancelled or the identity provider refused.
fn token_from_callback(query: &str, state: &str) -> Result<String, LoginError> {
    let pairs: Vec<(String, String)> = form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    let get = |name: &str| {
        pairs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    };
    if get("state").as_deref() != Some(state) {
        return Err(LoginError::Callback(
            "the request does not belong to this confirmation".into(),
        ));
    }
    get("id_token")
        .ok_or_else(|| LoginError::Denied(get("error").unwrap_or_else(|| "access_denied".into())))
}

/// A step-up in progress: a loopback listener and the `IdP` URL the user is sent to.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
pub struct StepUpLogin {
    listener: TcpListener,
    state: String,
    authorize_url: String,
}

#[cfg(not(target_arch = "wasm32"))]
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
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| LoginError::Listener(e.to_string()))?;
        let port = listener
            .local_addr()
            .map_err(|e| LoginError::Listener(e.to_string()))?
            .port();
        let state = new_state();
        let redirect_uri = format!("http://127.0.0.1:{port}{CALLBACK_PATH}");
        let authorize_url =
            request_step_up(http, server_url, hsat, nonce, &redirect_uri, &state).await?;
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
            match token_from_callback(query, &self.state) {
                Err(LoginError::Callback(_)) => {
                    respond(
                        &mut stream,
                        "400 Bad Request",
                        "This request does not belong to the confirmation.",
                    )
                    .await;
                }
                Ok(token) => {
                    respond(
                        &mut stream,
                        "200 OK",
                        "Confirmed. You can close this window and return to the app.",
                    )
                    .await;
                    return Ok(token);
                }
                Err(err) => {
                    respond(
                        &mut stream,
                        "200 OK",
                        "The confirmation was not completed. You can close this window.",
                    )
                    .await;
                    return Err(err);
                }
            }
        }
    }
}

/// A step-up by redirect, for a web client: send the browser to `authorize_url`; it comes back
/// to the redirect URI with the proof. Keep it with [`Self::to_saved`] while the browser is
/// away if the page may be left.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepUpRedirect {
    redirect_uri: String,
    state: String,
    authorize_url: String,
}

impl StepUpRedirect {
    /// Starts the step-up for `nonce` (from [`LoginError::StepUpRequired`]) that returns to
    /// `redirect_uri` (the web client's `<server>/auth/callback`).
    ///
    /// # Errors
    ///
    /// If `redirect_uri` is not a URL, or the server refuses (the HSAT is not valid, the nonce
    /// is malformed, the redirect URI is not the server's).
    pub async fn start(
        http: &reqwest::Client,
        server_url: &str,
        hsat: &Hsat,
        nonce: &str,
        redirect_uri: &str,
    ) -> Result<Self, LoginError> {
        Url::parse(redirect_uri).map_err(|e| LoginError::InvalidUrl(e.to_string()))?;
        let state = new_state();
        let authorize_url =
            request_step_up(http, server_url, hsat, nonce, redirect_uri, &state).await?;
        Ok(Self {
            redirect_uri: redirect_uri.to_owned(),
            state,
            authorize_url,
        })
    }

    /// The URL to send the browser to.
    #[must_use]
    pub fn authorize_url(&self) -> &str {
        &self.authorize_url
    }

    /// Whether the query of a callback (without `?`) belongs to this step-up, so a callback
    /// page can tell it from a sign-in.
    #[must_use]
    pub fn matches_state(&self, query: &str) -> bool {
        form_urlencoded::parse(query.as_bytes()).any(|(k, v)| k == "state" && v == self.state)
    }

    /// Reads the URL the browser came back to and returns the proof (an ID token) for
    /// [`StepUpPrompt::with_proof`].
    ///
    /// # Errors
    ///
    /// [`LoginError::Callback`] if `url` is not at the redirect URI or carries another
    /// `state`, [`LoginError::Denied`] if the user cancelled or the identity provider refused.
    pub fn parse_callback_url(&self, url: &str) -> Result<String, LoginError> {
        let bad = |why: &str| LoginError::Callback(why.into());
        let mut url = Url::parse(url).map_err(|_| bad("not a URL"))?;
        let query = url.query().unwrap_or_default().to_owned();
        url.set_query(None);
        url.set_fragment(None);
        if url.as_str() != self.redirect_uri {
            return Err(bad("not the redirect URI of this confirmation"));
        }
        token_from_callback(&query, &self.state)
    }

    /// The step-up as text, to keep in session storage while the browser is away.
    ///
    /// # Panics
    ///
    /// Never: a step-up is plain strings.
    #[must_use]
    pub fn to_saved(&self) -> String {
        serde_json::to_string(self).expect("a step-up is representable as JSON")
    }

    /// A step-up saved with [`Self::to_saved`].
    ///
    /// # Errors
    ///
    /// [`LoginError::Protocol`] if `saved` is not a saved step-up.
    pub fn from_saved(saved: &str) -> Result<Self, LoginError> {
        serde_json::from_str(saved).map_err(|e| LoginError::Protocol(format!("saved step-up: {e}")))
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
/// challenge (§6.6.2). With a prompt made by [`StepUpPrompt::with_proof`], the request is sent
/// once, with the proof if there is one.
///
/// # Errors
///
/// Whatever `send` fails with, [`LoginError::Denied`] / [`LoginError::Timeout`] if the user did
/// not confirm, [`LoginError::Protocol`] if the server challenges again after a proof from the
/// browser, [`LoginError::StepUpRequired`] if it challenges a request sent with
/// [`StepUpPrompt::with_proof`].
#[cfg_attr(target_arch = "wasm32", allow(unused_variables))]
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
    match &prompt.confirm {
        Confirm::Proof(proof) => {
            let (status, body) = send(proof.clone()).await?;
            match (status == 401).then(|| parse_challenge(&body)).flatten() {
                Some(nonce) => Err(LoginError::StepUpRequired { nonce }),
                None => Ok((status, body)),
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        Confirm::Browser { open, wait, stop } => {
            let (status, body) = send(None).await?;
            let Some(nonce) = (status == 401).then(|| parse_challenge(&body)).flatten() else {
                return Ok((status, body));
            };
            let confirm = async {
                let login = StepUpLogin::start(http, server_url, hsat, &nonce).await?;
                open(login.authorize_url());
                login.complete(*wait).await
            };
            let token = tokio::select! {
                biased;
                () = stopped(stop.clone()) => Err(LoginError::Denied("cancelled".into())),
                token = confirm => token,
            }?;
            let (status, body) = send(Some(token)).await?;
            if status == 401 && parse_challenge(&body).is_some() {
                return Err(LoginError::Protocol(
                    "the server asked for a confirmation again after it was given".into(),
                ));
            }
            Ok((status, body))
        }
    }
}

/// Ends once `stop` says so; without one, never.
#[cfg(not(target_arch = "wasm32"))]
async fn stopped(stop: Option<watch::Receiver<bool>>) {
    if let Some(mut stop) = stop
        && stop.wait_for(|stop| *stop).await.is_ok()
    {
        return;
    }
    std::future::pending::<()>().await;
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
    /// "Cancel" ends the wait for the browser, not a request that is on its way.
    #[tokio::test]
    async fn a_cancelled_confirmation_ends_the_wait_and_sends_nothing_more() {
        crate::tls::install_crypto_provider();
        let app = axum::Router::new().route(
            STEP_UP_PATH,
            axum::routing::post(|| async {
                axum::Json(json!({ "authorize_url": "https://idp.test/" }))
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let challenge = json!({ "type": "sensitive_action_required", "nonce": "n".repeat(43), "max_auth_age": 120 });
        for challenged in [true, false] {
            let (cancel, stop) = watch::channel(false);
            let opened = Arc::new(watch::Sender::new(cancel));
            let on_open = Arc::clone(&opened);
            let prompt = StepUpPrompt::new(
                move |_| {
                    let _ = on_open.borrow().send(true);
                },
                Duration::from_mins(1),
            )
            .stopped_by(stop);
            let sent = std::sync::atomic::AtomicUsize::new(0);
            let http = reqwest::Client::new();
            let hsat = Hsat::new("h");
            let run = run_sensitive(&http, &url, &hsat, &prompt, |_| {
                sent.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let answer = if challenged {
                    (401, challenge.to_string().into_bytes())
                } else {
                    // Cancelled while it is on its way: it is done all the same.
                    let _ = opened.borrow().send(true);
                    (200, Vec::new())
                };
                async move { Ok(answer) }
            });
            let done = tokio::time::timeout(Duration::from_secs(10), run).await;
            let done = done.expect("the wait ends");
            if challenged {
                assert!(matches!(done, Err(LoginError::Denied(_))), "{done:?}");
            } else {
                assert_eq!(done.unwrap().0, 200);
            }
            assert_eq!(sent.into_inner(), 1);
        }
    }

    /// The proofs `send` was called with, and the answers it gives in turn.
    async fn run_with(
        prompt: &StepUpPrompt,
        answers: Vec<(u16, Vec<u8>)>,
    ) -> (Result<(u16, Vec<u8>), LoginError>, Vec<Option<String>>) {
        let calls = std::sync::Mutex::new(Vec::new());
        let answers = std::sync::Mutex::new(answers);
        let http = reqwest::Client::new();
        let result = run_sensitive(
            &http,
            "http://127.0.0.1:1",
            &Hsat::new("h"),
            prompt,
            |proof| {
                calls.lock().unwrap().push(proof);
                let answer = answers.lock().unwrap().remove(0);
                async move { Ok(answer) }
            },
        )
        .await;
        (result, calls.into_inner().unwrap())
    }

    fn challenge(nonce: &str) -> Vec<u8> {
        json!({ "type": "sensitive_action_required", "nonce": nonce, "max_auth_age": 120 })
            .to_string()
            .into_bytes()
    }

    #[tokio::test]
    async fn a_proof_goes_with_the_first_request() {
        crate::tls::install_crypto_provider();
        let prompt = StepUpPrompt::with_proof(Some("token".into()));
        let (result, calls) = run_with(&prompt, vec![(204, Vec::new())]).await;
        assert_eq!(result.unwrap().0, 204);
        assert_eq!(calls, [Some("token".to_owned())]);
    }

    #[tokio::test]
    async fn without_a_proof_a_challenge_asks_the_app_for_a_step_up() {
        crate::tls::install_crypto_provider();
        let nonce = "n".repeat(43);
        let prompt = StepUpPrompt::with_proof(None);
        let (result, calls) = run_with(&prompt, vec![(401, challenge(&nonce))]).await;
        assert!(
            matches!(&result, Err(LoginError::StepUpRequired { nonce: n }) if *n == nonce),
            "{result:?}"
        );
        assert_eq!(calls, [None]);
        // A request that is not sensitive goes through as it is.
        let (result, _) = run_with(&prompt, vec![(200, b"fine".to_vec())]).await;
        assert_eq!(result.unwrap(), (200, b"fine".to_vec()));
    }

    fn redirect() -> StepUpRedirect {
        StepUpRedirect {
            redirect_uri: "https://chat.example.org/auth/callback".into(),
            state: "s1".into(),
            authorize_url: "https://idp.example.org/authorize?x=1".into(),
        }
    }

    #[test]
    fn a_redirect_step_up_reads_the_proof_from_its_callback() {
        let r = StepUpRedirect::from_saved(&redirect().to_saved()).unwrap();
        assert_eq!(r.authorize_url(), "https://idp.example.org/authorize?x=1");
        let back = "https://chat.example.org/auth/callback";
        assert_eq!(
            r.parse_callback_url(&format!("{back}?state=s1&id_token=T"))
                .unwrap(),
            "T"
        );
        assert!(r.matches_state("state=s1&id_token=T"));
        assert!(!r.matches_state("state=s2&code=c"));
        assert!(matches!(
            r.parse_callback_url(&format!("{back}?state=s2&id_token=T")),
            Err(LoginError::Callback(_))
        ));
        assert!(matches!(
            r.parse_callback_url("https://chat.example.org/elsewhere?state=s1&id_token=T"),
            Err(LoginError::Callback(_))
        ));
        assert!(matches!(
            r.parse_callback_url(&format!("{back}?state=s1&error=access_denied")),
            Err(LoginError::Denied(e)) if e == "access_denied"
        ));
        assert!(StepUpRedirect::from_saved("{}").is_err());
    }
}
