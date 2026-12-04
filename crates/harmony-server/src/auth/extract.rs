// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Extractors for authenticated routes: [`AuthSession`] (a valid HSAT) and
//! [`SensitiveAction`] (an HSAT plus a fresh ID token bound to a challenge
//! nonce, core §6.6).

use axum::{
    Json,
    extract::FromRequestParts,
    http::{HeaderMap, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
};
use harmony_core::auth::{
    MAX_AUTH_AGE_SECS, SENSITIVE_ACTION_REQUIRED, SENSITIVE_SOLUTION_HEADER, SensitiveChallenge,
};

use super::{CHALLENGE_TTL_SECS, hash_secret, idtoken::Expect, random_string, unix_now};
use crate::{
    AppState,
    error::{ApiError, ErrorCode},
    repo::sessions::{AuthenticatedSession, SessionRepo},
};

/// The session of the `Authorization: Bearer <HSAT>` header. Updates
/// `last_seen_at`. Rejects with 401 when the token is missing, unknown,
/// revoked or expired.
#[derive(Clone, Debug)]
pub struct AuthSession(pub AuthenticatedSession);

pub(crate) fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty()).then(|| token.trim())
}

impl FromRequestParts<AppState> for AuthSession {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let unauthorized =
            || ApiError::new(ErrorCode::Unauthorized).detail("invalid session token");
        let token = bearer(&parts.headers).ok_or_else(unauthorized)?;
        let session = SessionRepo::new(state.pool.clone())
            .authenticate(&hash_secret(token))
            .await?
            .ok_or_else(unauthorized)?;
        state.auth.ensure_active(&session.actor_fid).await?;
        Ok(Self(session))
    }
}

/// An HSAT whose holder also proved a fresh interactive login at the `IdP`
/// (core §6.6). Use it as an extractor on a sensitive route. Without the
/// `X-P2-Sensitive-Solution` header the route answers 401 with a challenge
/// nonce; with an invalid one, 403.
#[derive(Clone, Debug)]
pub struct SensitiveAction(pub AuthenticatedSession);

/// Why a sensitive route did not run.
#[derive(Debug)]
pub enum SensitiveRejection {
    /// A challenge was issued (401, core §6.6.1).
    Challenge(SensitiveChallenge),
    /// Any other error, including 401 for a bad HSAT and 403 for a bad proof.
    Api(ApiError),
}

impl From<ApiError> for SensitiveRejection {
    fn from(err: ApiError) -> Self {
        Self::Api(err)
    }
}

impl From<sqlx::Error> for SensitiveRejection {
    fn from(err: sqlx::Error) -> Self {
        Self::Api(err.into())
    }
}

impl IntoResponse for SensitiveRejection {
    fn into_response(self) -> Response {
        match self {
            Self::Challenge(challenge) => {
                (StatusCode::UNAUTHORIZED, Json(challenge)).into_response()
            }
            Self::Api(err) => err.into_response(),
        }
    }
}

/// The sensitive action check of core §6.6 for an authenticated `session`:
/// without `solution` a challenge is issued; with one, the ID token is
/// validated and its nonce consumed. Shared by the [`SensitiveAction`]
/// extractor and the ID-Cert issuance authorizer.
pub(crate) async fn verify_sensitive(
    state_config: &crate::Config,
    pool: &sqlx::PgPool,
    auth: &super::AuthRuntime,
    session: &AuthenticatedSession,
    solution: Option<&str>,
) -> Result<(), SensitiveRejection> {
    let repo = SessionRepo::new(pool.clone());
    let Some(token) = solution else {
        let nonce = random_string(32);
        repo.create_challenge(&nonce, session.id, CHALLENGE_TTL_SECS)
            .await?;
        return Err(SensitiveRejection::Challenge(SensitiveChallenge {
            kind: SENSITIVE_ACTION_REQUIRED.to_owned(),
            nonce,
            max_auth_age: MAX_AUTH_AGE_SECS,
        }));
    };
    let forbidden = |why: &str| {
        SensitiveRejection::Api(ApiError::new(ErrorCode::Forbidden).detail(why.to_owned()))
    };
    let oidc = auth.oidc(state_config, pool).await?;
    let claims = oidc
        .validator()
        .validate_id_token(
            token,
            &Expect {
                nonce: None,
                max_auth_age: Some(MAX_AUTH_AGE_SECS),
            },
            unix_now(),
        )
        .await
        .map_err(|err| {
            tracing::info!(error = %err, "sensitive action proof rejected");
            match err {
                super::idtoken::TokenError::Jwks(_) => SensitiveRejection::Api(
                    ApiError::new(ErrorCode::Unavailable)
                        .detail("the identity provider is unavailable"),
                ),
                _ => forbidden("the sensitive action proof is not valid"),
            }
        })?;
    if claims.sub.as_deref() != Some(session.oidc_sub.as_str()) || claims.iss != session.oidc_iss {
        return Err(forbidden("the proof belongs to another identity"));
    }
    let nonce = claims.nonce.as_deref().unwrap_or_default();
    if !SensitiveChallenge::nonce_is_valid(nonce)
        || !repo.consume_challenge(nonce, session.id).await?
    {
        return Err(forbidden("the challenge nonce is unknown, used or expired"));
    }
    Ok(())
}

impl SensitiveRejection {
    /// The same answer as an [`ApiError`], for callers that return one.
    pub(crate) fn into_api_error(self) -> ApiError {
        match self {
            Self::Challenge(challenge) => {
                ApiError::json_challenge(serde_json::to_value(challenge).unwrap_or_default())
            }
            Self::Api(err) => err,
        }
    }
}

/// The HSAT session of `headers` with the sensitive action check of core §6.6 passed. For
/// extensions that have their own request state (harmony-chat); routes of the core router use
/// the [`SensitiveAction`] extractor.
pub(crate) async fn sensitive_session(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AuthenticatedSession, SensitiveRejection> {
    let unauthorized = || ApiError::new(ErrorCode::Unauthorized).detail("invalid session token");
    let token = bearer(headers).ok_or_else(unauthorized)?;
    let session = SessionRepo::new(state.pool.clone())
        .authenticate(&hash_secret(token))
        .await?
        .ok_or_else(unauthorized)?;
    state.auth.ensure_active(&session.actor_fid).await?;
    let solution = match headers.get(SENSITIVE_SOLUTION_HEADER) {
        None => None,
        Some(value) => Some(value.to_str().map_err(|_| {
            SensitiveRejection::Api(
                ApiError::new(ErrorCode::Forbidden)
                    .detail("the sensitive action proof is not valid"),
            )
        })?),
    };
    verify_sensitive(&state.config, &state.pool, &state.auth, &session, solution).await?;
    Ok(session)
}

impl FromRequestParts<AppState> for SensitiveAction {
    type Rejection = SensitiveRejection;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let AuthSession(session) = AuthSession::from_request_parts(parts, state).await?;
        let solution = match parts.headers.get(SENSITIVE_SOLUTION_HEADER) {
            None => None,
            Some(value) => Some(value.to_str().map_err(|_| {
                SensitiveRejection::Api(
                    ApiError::new(ErrorCode::Forbidden)
                        .detail("the sensitive action proof is not valid"),
                )
            })?),
        };
        verify_sensitive(&state.config, &state.pool, &state.auth, &session, solution).await?;
        Ok(Self(session))
    }
}
