// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Helpers for tests of code that uses the chat extension: a token directory that implements
//! [`SessionAuthenticator`]. Not for production use.

use std::{collections::HashMap, sync::Mutex};

use harmony_core::{fid::Fid, session_id::SessionId};

use crate::gateway::{AuthError, BoxFuture, SessionAuthenticator, SessionKey};

/// Maps bearer tokens to devices.
#[derive(Debug, Default)]
pub struct StaticTokens {
    tokens: Mutex<HashMap<String, SessionKey>>,
}

impl StaticTokens {
    /// Registers `token` for `(fid, session)`.
    ///
    /// # Panics
    ///
    /// If `fid` or `session` is invalid.
    pub fn insert(&self, token: &str, fid: &str, session: &str) {
        let key = SessionKey::new(
            fid.parse::<Fid>().expect("valid FID"),
            session.parse::<SessionId>().expect("valid session ID"),
        );
        self.tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(token.to_owned(), key);
    }

    /// Forgets a token.
    pub fn remove(&self, token: &str) {
        self.tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(token);
    }
}

impl SessionAuthenticator for StaticTokens {
    fn authenticate<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<SessionKey, AuthError>> {
        let found = self
            .tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(token)
            .cloned();
        Box::pin(async move { found.ok_or(AuthError::Invalid) })
    }
}
