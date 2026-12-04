// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

use harmony_core::auth::{LOGOUT_PATH, RevokedCount, SESSIONS_PATH, SessionList, SessionRecord};

#[cfg(not(target_arch = "wasm32"))]
use super::stepup::{StepUpPrompt, ensure_success, run_sensitive};
use super::{Hsat, LoginError, base, check};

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
        request.bearer_auth(self.hsat.expose())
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
        let url = format!("{}{SESSIONS_PATH}/{}", self.base, id);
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
    #[cfg(not(target_arch = "wasm32"))]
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
