// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Authentication seam. The real HSAT/FSAT validation is the gateway's
//! [`SessionAuthenticator\]; the chat routes only need "which device is this".

use axum::{
    extract::{FromRequest, FromRequestParts, Request, rejection::JsonRejection},
    http::{Method, header, request::Parts},
};
use serde::de::DeserializeOwned;

use super::{
    error::{ChatCode, ChatError},
    state::ChatState,
};
use crate::gateway::{AuthError, AuthenticatedSession, SessionAuthenticator};
use harmony_core::gateway::ContinuityProfile;

/// Resolves a bearer token to a device `(fid, session_id)`.
///
/// Any [`SessionAuthenticator`] is a `ChatAuth`, so wiring the chat routes to the real token
/// validation is one `Arc`: `ChatServices::new(&state).with_auth(authenticator)`. The real
/// implementation MUST reject BSATs (spec §5.1).
pub trait ChatAuth: Send + Sync + 'static {
    /// Looks up the device a token belongs to.
    fn authenticate<'a>(
        &'a self,
        token: &'a str,
    ) -> crate::gateway::BoxFuture<'a, Result<AuthenticatedSession, AuthError>>;
}

impl<T: SessionAuthenticator> ChatAuth for T {
    fn authenticate<'a>(
        &'a self,
        token: &'a str,
    ) -> crate::gateway::BoxFuture<'a, Result<AuthenticatedSession, AuthError>> {
        SessionAuthenticator::authenticate_session(self, token)
    }
}

/// The authenticated device making a request.
#[derive(Clone, Debug)]
pub struct Caller {
    /// The actor.
    pub fid: String,
    /// The session of the actor.
    pub session: String,
    /// Whether the actor's home server is this server (an HSAT session).
    pub local: bool,
    /// The continuity profile the session operates under (core §11), if its home server cannot
    /// be reached. Under it the session may only do what the profile permits.
    pub continuity: Option<ContinuityProfile>,
}

/// Whether a session under `profile` may make this request (core §11.2): restricted sessions
/// read; availability sessions also send messages (the one non-sensitive write harmony-chat
/// permits, §9 of the extension). Baseline sessions never use chat routes.
#[must_use]
pub fn continuity_allows(profile: ContinuityProfile, method: &Method, path: &str) -> bool {
    use harmony_core::continuity::Operation;
    let read = matches!(*method, Method::GET | Method::HEAD);
    if read {
        return profile.allows(Operation::ReadStoredData);
    }
    let sends = *method == Method::POST
        && path.strip_suffix("/messages").is_some_and(|rest| {
            rest.rsplit_once("/channels/")
                .is_some_and(|(_, id)| !id.contains('/'))
        });
    sends && profile.allows(Operation::SendMessage)
}

impl FromRequestParts<ChatState> for Caller {
    type Rejection = ChatError;

    async fn from_request_parts(parts: &mut Parts, state: &ChatState) -> Result<Self, ChatError> {
        authenticate(parts, state, continuity_allows).await
    }
}

/// Authenticates the bearer token of a request. `allows` says what a session under a
/// continuity profile may do on the routes of the calling extension.
pub(crate) async fn authenticate(
    parts: &Parts,
    state: &ChatState,
    allows: fn(ContinuityProfile, &Method, &str) -> bool,
) -> Result<Caller, ChatError> {
    let token = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(ChatError::unauthorized)?;
    let AuthenticatedSession { key, continuity } =
        state
            .auth()
            .authenticate(token)
            .await
            .map_err(|err| match err {
                AuthError::Invalid => ChatError::unauthorized(),
                AuthError::Unavailable(_) => ChatError::new(
                    ChatCode::Unavailable,
                    "authentication is temporarily unavailable",
                ),
            })?;
    // Baseline sessions have no use for chat (core §6.4).
    if continuity == Some(ContinuityProfile::Baseline) {
        return Err(ChatError::unauthorized());
    }
    if let Some(profile) = continuity
        && !allows(profile, &parts.method, parts.uri.path())
    {
        return Err(ChatError::new(
            ChatCode::ContinuityRestricted,
            "the actor's home server cannot be reached, so this session may only do what its continuity profile allows",
        ));
    }
    let caller = Caller {
        fid: key.fid.to_string(),
        session: key.session.to_string(),
        local: key.fid.host().eq_ignore_ascii_case(&state.config().domain),
        continuity,
    };
    state.touch_device(&caller).await?;
    Ok(caller)
}

/// A caller who may or may not have sent a token: `None` without an `Authorization` header, a
/// rejection for an invalid one. For routes that are public but treat known callers
/// differently, such as the invite preview.
#[derive(Clone, Debug)]
pub struct MaybeCaller(pub Option<Caller>);

impl FromRequestParts<ChatState> for MaybeCaller {
    type Rejection = ChatError;

    async fn from_request_parts(parts: &mut Parts, state: &ChatState) -> Result<Self, ChatError> {
        if parts.headers.get(header::AUTHORIZATION).is_none() {
            return Ok(Self(None));
        }
        Caller::from_request_parts(parts, state)
            .await
            .map(|caller| Self(Some(caller)))
    }
}

impl Caller {
    /// Requires an actor of this server (auth class **Own**, spec §5.1).
    ///
    /// # Errors
    ///
    /// `UNAUTHORIZED` for foreign actors.
    pub fn own(&self) -> Result<(), ChatError> {
        if self.local {
            Ok(())
        } else {
            Err(ChatError::unauthorized())
        }
    }
}

/// `Json` extractor whose rejections are chat errors.
pub struct ChatJson<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for ChatJson<T> {
    type Rejection = ChatError;

    async fn from_request(request: Request, state: &S) -> Result<Self, ChatError> {
        match axum::Json::<T>::from_request(request, state).await {
            Ok(axum::Json(value)) => Ok(Self(value)),
            Err(JsonRejection::BytesRejection(_)) => Err(ChatError::new(
                ChatCode::PayloadTooLarge,
                "the request body is too large",
            )),
            Err(JsonRejection::MissingJsonContentType(_)) => Err(ChatError::validation(
                "content-type",
                "expected Content-Type: application/json",
            )),
            Err(other) => Err(ChatError::validation("body", other.body_text())),
        }
    }
}

/// Like [`ChatJson`], but an empty body is the default value (for optional request bodies).
pub struct OptionalJson<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned + Default> FromRequest<S> for OptionalJson<T> {
    type Rejection = ChatError;

    async fn from_request(request: Request, state: &S) -> Result<Self, ChatError> {
        let bytes = axum::body::Bytes::from_request(request, state)
            .await
            .map_err(|_| {
                ChatError::new(ChatCode::PayloadTooLarge, "the request body is too large")
            })?;
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Ok(Self(T::default()));
        }
        serde_json::from_slice(&bytes)
            .map(Self)
            .map_err(|err| ChatError::validation("body", err.to_string()))
    }
}
