// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Automated actors (core §6.9) from both sides: the owner's calls that make, list and delete
//! bots and their API keys ([`AccountClient`], sensitive actions), and the bot's own login,
//! [`bot_login`], which trades an API key for a session token. A bot then enrols its session
//! key with [`enroll`](super::enroll) and runs the chat client like any other device.

use harmony_core::{
    auth::{CLIENT_HINT_MAX_CHARS, TokenResponse},
    device_auth::BOT_TOKEN_PATH,
};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{AccountClient, Hsat, LoginError, LoginOutcome, StepUpPrompt, base, check};

/// An API key without its secret.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct BotKey {
    pub id: String,
    pub name: String,
    /// The last characters of the key, to tell keys apart.
    pub hint: String,
    /// UNIX seconds.
    pub created_at: u64,
    /// UNIX seconds of the last login with this key.
    pub last_used_at: Option<u64>,
}

/// An automated actor of the signed-in person.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Bot {
    pub id: String,
    /// The localpart of its FID.
    pub username: String,
    pub fid: String,
    pub name: String,
    pub created_at: u64,
    pub keys: Vec<BotKey>,
}

/// A bot just made, with its first key. The secret is shown once and cannot be fetched again.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct BotCreated {
    pub bot: Bot,
    pub secret: String,
}

impl std::fmt::Debug for BotCreated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BotCreated")
            .field("bot", &self.bot)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// A key just made. The secret is shown once.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct BotKeyCreated {
    pub key: BotKey,
    pub secret: String,
}

impl std::fmt::Debug for BotKeyCreated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BotKeyCreated")
            .field("key", &self.key)
            .field("secret", &"<redacted>")
            .finish()
    }
}

#[derive(Deserialize)]
struct BotList {
    bots: Vec<Bot>,
}

fn enc(part: &str) -> String {
    url::form_urlencoded::byte_serialize(part.as_bytes()).collect()
}

impl AccountClient {
    /// The own automated actors.
    ///
    /// # Errors
    ///
    /// Fails if the server refuses or is unreachable.
    pub async fn bots(&self) -> Result<Vec<Bot>, LoginError> {
        let list: BotList = self.plain(Method::GET, "/me/bots", None).await?;
        Ok(list.bots)
    }

    /// Makes an automated actor with its first API key (a sensitive action).
    ///
    /// # Errors
    ///
    /// Fails if the user does not confirm, the username is taken or malformed, or the limit of
    /// bots is reached.
    pub async fn create_bot(
        &self,
        prompt: &StepUpPrompt,
        username: &str,
        name: &str,
    ) -> Result<BotCreated, LoginError> {
        self.sensitive_with(
            prompt,
            Method::POST,
            "/me/bots",
            Some(&json!({ "username": username, "name": name })),
        )
        .await
    }

    /// Deletes an automated actor, its keys and sessions (a sensitive action).
    ///
    /// # Errors
    ///
    /// Fails if the user does not confirm or the bot is not theirs.
    pub async fn delete_bot(&self, prompt: &StepUpPrompt, id: &str) -> Result<(), LoginError> {
        self.sensitive_with::<serde_json::Value>(
            prompt,
            Method::DELETE,
            &format!("/me/bots/{}", enc(id)),
            None,
        )
        .await
        .map(drop)
    }

    /// Adds an API key to a bot (a sensitive action).
    ///
    /// # Errors
    ///
    /// Fails if the user does not confirm, or the bot has the maximum number of keys.
    pub async fn add_bot_key(
        &self,
        prompt: &StepUpPrompt,
        id: &str,
        name: &str,
    ) -> Result<BotKeyCreated, LoginError> {
        self.sensitive_with(
            prompt,
            Method::POST,
            &format!("/me/bots/{}/keys", enc(id)),
            Some(&json!({ "name": name })),
        )
        .await
    }

    /// Revokes an API key and ends the sessions it made (a sensitive action).
    ///
    /// # Errors
    ///
    /// Fails if the user does not confirm or there is no such key.
    pub async fn delete_bot_key(
        &self,
        prompt: &StepUpPrompt,
        id: &str,
        key: &str,
    ) -> Result<(), LoginError> {
        self.sensitive_with::<serde_json::Value>(
            prompt,
            Method::DELETE,
            &format!("/me/bots/{}/keys/{}", enc(id), enc(key)),
            None,
        )
        .await
        .map(drop)
    }
}

/// Trades an API key for the session token of a new session (core §6.9). The identity
/// provider is not involved. The session still needs its ID-Cert: call
/// [`enroll`](super::enroll) with the token.
///
/// # Errors
///
/// [`LoginError::Server`] with status 401 for a wrong or revoked key.
pub async fn bot_login(
    http: &reqwest::Client,
    server_url: &str,
    key: &str,
    client_hint: Option<&str>,
) -> Result<LoginOutcome, LoginError> {
    if client_hint.is_some_and(|h| h.chars().count() > CLIENT_HINT_MAX_CHARS) {
        return Err(LoginError::Protocol("client_hint is too long".into()));
    }
    let response = http
        .post(format!("{}{BOT_TOKEN_PATH}", base(server_url)?))
        .bearer_auth(key)
        .json(&json!({ "client_hint": client_hint }))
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
