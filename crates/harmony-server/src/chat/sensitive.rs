// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The sensitive action seam (core §6.6): routes such as `DELETE /vault` need a fresh
//! interactive login at the `IdP`, proved by an ID token bound to a challenge nonce. The real
//! check is the core one, shared with the core routes; tests plug in a simpler one.

use axum::{
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};

use crate::{AppState, gateway::BoxFuture};

/// Checks the sensitive action proof of a request.
pub trait ChatSensitive: Send + Sync + 'static {
    /// `Ok(())` if the request carries a valid proof; otherwise the response to send: the 401
    /// challenge of core §6.6.1, or an error.
    fn check<'a>(&'a self, headers: &'a HeaderMap) -> BoxFuture<'a, Result<(), Response>>;
}

/// The core §6.6 check against the HSAT session of the request.
pub struct CoreSensitive {
    state: AppState,
}

impl CoreSensitive {
    /// The check for `state`.
    #[must_use]
    pub fn new(state: &AppState) -> Self {
        Self {
            state: state.clone(),
        }
    }
}

impl ChatSensitive for CoreSensitive {
    fn check<'a>(&'a self, headers: &'a HeaderMap) -> BoxFuture<'a, Result<(), Response>> {
        Box::pin(async move {
            crate::auth::sensitive_session(&self.state, headers)
                .await
                .map(|_| ())
                .map_err(IntoResponse::into_response)
        })
    }
}

/// For tests: the request passes when `X-P2-Sensitive-Solution` is `ok`, and gets a 401
/// otherwise. The real nonce and ID token are covered by the core tests.
#[derive(Clone, Copy, Debug, Default)]
pub struct HeaderSensitive;

impl ChatSensitive for HeaderSensitive {
    fn check<'a>(&'a self, headers: &'a HeaderMap) -> BoxFuture<'a, Result<(), Response>> {
        let ok = headers
            .get(harmony_core::auth::SENSITIVE_SOLUTION_HEADER)
            .is_some_and(|v| v == "ok");
        Box::pin(async move {
            if ok {
                Ok(())
            } else {
                Err((
                    StatusCode::UNAUTHORIZED,
                    axum::Json(serde_json::json!({
                        "type": harmony_core::auth::SENSITIVE_ACTION_REQUIRED,
                        "nonce": "test",
                    })),
                )
                    .into_response())
            }
        })
    }
}
