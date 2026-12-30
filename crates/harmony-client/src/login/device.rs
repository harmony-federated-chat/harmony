// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The device authorization flow (core §6.10) from both sides.
//!
//! The new device uses [`DeviceLogin`]: it asks for a code, shows it (and a QR code of the
//! verification URI), and polls until a signed-in device approves. The signed-in device uses
//! [`DeviceApprover`]: it looks the typed code up, shows what is being approved, and approves
//! with the step-up of core §6.6, or denies.

use crate::address::check_server_url;
use std::time::Duration;

use crate::rt::Instant;
use harmony_core::{
    auth::{CLIENT_HINT_MAX_CHARS, TokenResponse},
    device_auth::{
        DEVICE_APPROVE_PATH, DEVICE_AUTHORIZE_PATH, DEVICE_DENY_PATH, DEVICE_PREVIEW_PATH,
        DEVICE_TOKEN_PATH, DeviceAuthorizeRequest, DeviceAuthorizeResponse, DeviceError,
        DeviceErrorBody, DevicePreview, DeviceTokenRequest, UserCodeRequest,
    },
};

use super::{
    Hsat, LoginError, LoginOutcome, StepUpPrompt, base, check, ensure_success, run_sensitive,
};

/// What one poll found.
#[derive(Debug)]
pub enum DevicePoll {
    /// Nobody answered yet.
    Pending,
    /// Approved: the session token.
    Approved(LoginOutcome),
}

/// A started device flow, on the new device.
#[derive(Clone, Debug)]
pub struct DeviceLogin {
    http: reqwest::Client,
    base: String,
    /// The codes to show: `user_code` and `verification_uri_complete` (as a QR code).
    pub codes: DeviceAuthorizeResponse,
    interval: Duration,
}

impl DeviceLogin {
    /// Asks the home server for codes. `client_hint` names this device to the person who
    /// approves it.
    ///
    /// # Errors
    ///
    /// If the server cannot be reached or refuses (rate limit).
    pub async fn start(
        http: &reqwest::Client,
        server_url: &str,
        client_hint: Option<&str>,
    ) -> Result<Self, LoginError> {
        if client_hint.is_some_and(|h| h.chars().count() > CLIENT_HINT_MAX_CHARS) {
            return Err(LoginError::Protocol("client_hint is too long".into()));
        }
        let base = base(server_url)?;
        let response = http
            .post(format!("{base}{DEVICE_AUTHORIZE_PATH}"))
            .json(&DeviceAuthorizeRequest {
                client_hint: client_hint.map(str::to_owned),
            })
            .timeout(crate::rt::REQUEST_LIMIT)
            .send()
            .await?;
        let codes: DeviceAuthorizeResponse = check(response)
            .await?
            .json()
            .await
            .map_err(|e| LoginError::Protocol(e.without_url().to_string()))?;
        // The person opens these.
        check_server_url(codes.verification_uri.as_str())?;
        check_server_url(codes.verification_uri_complete.as_str())?;
        Ok(Self {
            http: http.clone(),
            base,
            interval: Duration::from_secs(codes.interval.max(1)),
            codes,
        })
    }

    /// The time to wait between polls; grows when the server says `slow_down`.
    #[must_use]
    pub const fn interval(&self) -> Duration {
        self.interval
    }

    /// Polls once.
    ///
    /// # Errors
    ///
    /// [`LoginError::Denied`] if the person said no, [`LoginError::Timeout`] if the codes
    /// expired (start again). `slow_down` is not an error: the interval grows by 5 seconds and
    /// the poll reports [`DevicePoll::Pending`].
    pub async fn poll(&mut self) -> Result<DevicePoll, LoginError> {
        let response = self
            .http
            .post(format!("{}{DEVICE_TOKEN_PATH}", self.base))
            .json(&DeviceTokenRequest {
                device_code: self.codes.device_code.clone(),
            })
            .timeout(crate::rt::REQUEST_LIMIT)
            .send()
            .await?;
        if response.status().as_u16() == 400 {
            let bytes = response.bytes().await?;
            let body: DeviceErrorBody = serde_json::from_slice(&bytes)
                .map_err(|e| LoginError::Protocol(format!("bad error body: {e}")))?;
            return match DeviceError::parse(&body.error) {
                Some(DeviceError::AuthorizationPending) => Ok(DevicePoll::Pending),
                Some(DeviceError::SlowDown) => {
                    self.interval += Duration::from_secs(5);
                    Ok(DevicePoll::Pending)
                }
                Some(DeviceError::ExpiredToken) => Err(LoginError::Timeout),
                Some(DeviceError::AccessDenied) => {
                    Err(LoginError::Denied("the sign-in was denied".into()))
                }
                None => Err(LoginError::Protocol(format!(
                    "unknown error {}",
                    body.error
                ))),
            };
        }
        let body: TokenResponse = check(response)
            .await?
            .json()
            .await
            .map_err(|e| LoginError::Protocol(e.without_url().to_string()))?;
        Ok(DevicePoll::Approved(LoginOutcome {
            hsat: Hsat::new(body.access_token),
            session: body.session,
        }))
    }

    /// Polls every [`interval`](Self::interval) until the person approves.
    ///
    /// # Errors
    ///
    /// As [`poll`](Self::poll), and [`LoginError::Timeout`] after `wait`.
    pub async fn complete(mut self, wait: Duration) -> Result<LoginOutcome, LoginError> {
        let deadline = Instant::now() + wait;
        loop {
            // The first poll comes after one interval, as the spec's loop does.
            crate::rt::sleep(self.interval).await;
            if Instant::now() >= deadline {
                return Err(LoginError::Timeout);
            }
            if let DevicePoll::Approved(outcome) = self.poll().await? {
                return Ok(outcome);
            }
        }
    }
}

/// The signed-in device's side: approving the code another device shows.
#[derive(Clone, Debug)]
pub struct DeviceApprover {
    http: reqwest::Client,
    base: String,
    hsat: Hsat,
}

impl DeviceApprover {
    /// Creates the approver for the home server at `server_url`.
    ///
    /// # Errors
    ///
    /// Fails if `server_url` is not an http(s) URL.
    pub fn new(http: reqwest::Client, server_url: &str, hsat: Hsat) -> Result<Self, LoginError> {
        Ok(Self {
            http,
            base: base(server_url)?,
            hsat,
        })
    }

    async fn post(&self, path: &str, code: &str) -> Result<reqwest::Response, LoginError> {
        let response = self
            .http
            .post(format!("{}{path}", self.base))
            .bearer_auth(self.hsat.expose())
            .json(&UserCodeRequest {
                user_code: code.to_owned(),
            })
            .timeout(crate::rt::REQUEST_LIMIT)
            .send()
            .await?;
        check(response).await
    }

    /// What the typed code is for.
    ///
    /// # Errors
    ///
    /// 404 if no sign-in waits for this code, 429 after too many wrong ones.
    pub async fn preview(&self, code: &str) -> Result<DevicePreview, LoginError> {
        self.post(DEVICE_PREVIEW_PATH, code)
            .await?
            .json()
            .await
            .map_err(|e| LoginError::Protocol(e.without_url().to_string()))
    }

    /// Approves the sign-in: the other device gets a session of this account. A sensitive
    /// action, so the user confirms at the identity provider.
    ///
    /// # Errors
    ///
    /// If the user does not confirm, or the code is unknown, expired or answered.
    pub async fn approve(&self, prompt: &StepUpPrompt, code: &str) -> Result<(), LoginError> {
        let body = UserCodeRequest {
            user_code: code.to_owned(),
        };
        let (status, bytes) = run_sensitive(&self.http, &self.base, &self.hsat, prompt, |proof| {
            let mut request = self
                .http
                .post(format!("{}{DEVICE_APPROVE_PATH}", self.base))
                .bearer_auth(self.hsat.expose())
                .json(&body)
                .timeout(crate::rt::REQUEST_LIMIT);
            if let Some(proof) = proof {
                request = request.header(harmony_core::auth::SENSITIVE_SOLUTION_HEADER, proof);
            }
            async move {
                let response = request.send().await?;
                let status = response.status().as_u16();
                Ok((status, response.bytes().await?.to_vec()))
            }
        })
        .await?;
        ensure_success(status, &bytes)
    }

    /// Refuses the sign-in.
    ///
    /// # Errors
    ///
    /// If the code is unknown or already answered.
    pub async fn deny(&self, code: &str) -> Result<(), LoginError> {
        self.post(DEVICE_DENY_PATH, code).await.map(drop)
    }
}
