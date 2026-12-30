// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::time::Duration;

use harmony_core::auth::{LOGOUT_PATH, RevokedCount, SESSIONS_PATH, SessionList, SessionRecord};
use serde::{Deserialize, Serialize};

use super::stepup::{StepUpPrompt, ensure_success, run_sensitive};
use super::{Hsat, LoginError, base, check};

/// How long the server may take to say whether a session goes on.
const ASK_LIMIT: Duration = Duration::from_secs(10);
/// How far apart the two answers are that end a session for good ([`EndCheck`]).
pub const END_APART: Duration = Duration::from_secs(30);

/// What the home server says when asked with a session's token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionAnswer {
    /// It answered the request.
    GoesOn,
    /// The session is over, in its own words ([`LoginError::session_over`]).
    Ended,
    /// No answer, or one that says nothing about the session.
    Unknown,
}

/// What follows from the answers so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndVerdict {
    /// The session is valid.
    GoesOn,
    /// The server said that it is over: the user is signed out, but the keys stay. Ask again
    /// after [`END_APART`]; a later start may do that.
    Ended,
    /// It said so twice, some time apart: the keys go.
    EndedForGood,
    /// Nothing new is known.
    Unknown,
}

/// Decides when the keys of a session that the user did not sign out of may be deleted: only
/// after the server has said twice that it is over, [`END_APART`] apart. The date of the
/// certificate, this computer's clock and an error page only give reason to ask. Keep it with
/// the session, so that the second answer may come after a restart.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndCheck {
    /// When the server first said so (ms).
    first: Option<u64>,
}

impl EndCheck {
    /// Asks the server and takes its answer.
    pub async fn ask(&mut self, sessions: &SessionsClient) -> EndVerdict {
        let answer = sessions.ask().await;
        self.hear(answer, crate::rt::unix_ms())
    }

    /// Takes an answer that came at `now` (ms).
    pub fn hear(&mut self, answer: SessionAnswer, now: u64) -> EndVerdict {
        match (answer, self.first) {
            (SessionAnswer::Unknown, _) => EndVerdict::Unknown,
            (SessionAnswer::GoesOn, _) => {
                self.first = None;
                EndVerdict::GoesOn
            }
            (SessionAnswer::Ended, Some(first))
                if u128::from(now.saturating_sub(first)) >= END_APART.as_millis() =>
            {
                EndVerdict::EndedForGood
            }
            (SessionAnswer::Ended, first) => {
                // A clock that was put back counts anew.
                self.first = Some(first.map_or(now, |first| first.min(now)));
                EndVerdict::Ended
            }
        }
    }
}

/// Session calls of a logged-in client (core §6.4.1).
#[derive(Clone, Debug)]
pub struct SessionsClient {
    http: reqwest::Client,
    base: String,
    hsat: Hsat,
}

impl SessionsClient {
    /// Creates a client for the home server at `server_url`.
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

    fn auth(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        request
            .bearer_auth(self.hsat.expose())
            .timeout(crate::rt::REQUEST_LIMIT)
    }

    /// Asks whether the session goes on.
    pub async fn ask(&self) -> SessionAnswer {
        match crate::rt::timeout(ASK_LIMIT, self.list()).await {
            Ok(Ok(_)) => SessionAnswer::GoesOn,
            Ok(Err(err)) if err.session_over() => SessionAnswer::Ended,
            _ => SessionAnswer::Unknown,
        }
    }

    /// Lists the actor's own sessions. The calling one has `current` set.
    ///
    /// # Errors
    ///
    /// Fails if the server refuses the token or is unreachable.
    pub async fn list(&self) -> Result<Vec<SessionRecord>, LoginError> {
        let response = self
            .auth(self.http.get(format!("{}{SESSIONS_PATH}", self.base)))
            .send()
            .await?;
        let list: SessionList = check(response)
            .await?
            .json()
            .await
            .map_err(|e| LoginError::Protocol(e.without_url().to_string()))?;
        Ok(list.sessions)
    }

    /// Revokes one session by its record `id`.
    ///
    /// # Errors
    ///
    /// Fails if the session is not the actor's or the server is unreachable.
    pub async fn revoke(&self, id: &str) -> Result<(), LoginError> {
        let url = format!("{}{SESSIONS_PATH}/{}", self.base, crate::path::seg(&id));
        check(self.auth(self.http.delete(url)).send().await?).await?;
        Ok(())
    }

    /// Revokes all sessions, optionally keeping the calling one. Returns how
    /// many were revoked.
    ///
    /// # Errors
    ///
    /// Fails if the server is unreachable or refuses the token.
    pub async fn revoke_all(&self, keep_current: bool) -> Result<usize, LoginError> {
        let url = format!("{}{SESSIONS_PATH}?keep_current={keep_current}", self.base);
        let count: RevokedCount = check(self.auth(self.http.delete(url)).send().await?)
            .await?
            .json()
            .await
            .map_err(|e| LoginError::Protocol(e.without_url().to_string()))?;
        Ok(count.revoked)
    }

    /// Signs out every other session. The server may treat this as a sensitive action
    /// (core §6.6): then the user confirms at the identity provider first, through `prompt`.
    /// Returns how many sessions were revoked.
    ///
    /// # Errors
    ///
    /// Fails if the user does not confirm, the server refuses or is unreachable.
    pub async fn revoke_others(&self, prompt: &StepUpPrompt) -> Result<usize, LoginError> {
        let url = format!("{}{SESSIONS_PATH}?keep_current=true", self.base);
        let (status, body) = run_sensitive(&self.http, &self.base, &self.hsat, prompt, |proof| {
            let mut request = self.auth(self.http.delete(&url));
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
        ensure_success(status, &body)?;
        serde_json::from_slice::<RevokedCount>(&body)
            .map(|c| c.revoked)
            .map_err(|e| LoginError::Protocol(e.to_string()))
    }

    /// Logs out: revokes the calling session.
    ///
    /// # Errors
    ///
    /// Fails if the server is unreachable or refuses the token.
    pub async fn logout(&self) -> Result<(), LoginError> {
        let url = format!("{}{LOGOUT_PATH}", self.base);
        check(self.auth(self.http.post(url)).send().await?).await?;
        Ok(())
    }
}
