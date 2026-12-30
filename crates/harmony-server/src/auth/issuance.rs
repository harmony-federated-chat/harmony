// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The ID-Cert issuance authorizer backed by session records (core §6.4.1,
//! §6.7): an HSAT of a pending session has the one-time initial allowance,
//! and every other issuance needs the sensitive action flow (§6.6).

use std::sync::Arc;

use axum::http::HeaderMap;
use harmony_core::{auth::SENSITIVE_SOLUTION_HEADER, certs::Serial, session_id::SessionId};
use sqlx::PgPool;
use uuid::Uuid;

use super::{
    AuthRuntime,
    extract::{bearer, verify_sensitive},
    hash_secret,
};
use crate::{
    Config,
    error::{ApiError, ErrorCode},
    gateway::BoxFuture,
    identity::{
        ActorCertRepo, InitialGrant, IssuanceAuthorizer, IssuanceDecision, SensitiveActionRequest,
    },
    repo::sessions::{AuthenticatedSession, SessionRepo},
};

/// Authorizes ID-Cert issuance from HSATs and session records.
#[derive(Debug, Clone)]
pub struct SessionIssuance {
    config: Arc<Config>,
    pool: PgPool,
    auth: Arc<AuthRuntime>,
}

impl SessionIssuance {
    /// Creates the authorizer.
    #[must_use]
    pub const fn new(config: Arc<Config>, pool: PgPool, auth: Arc<AuthRuntime>) -> Self {
        Self { config, pool, auth }
    }

    async fn session(&self, headers: &HeaderMap) -> Result<AuthenticatedSession, ApiError> {
        let token = bearer(headers).ok_or_else(|| {
            ApiError::new(ErrorCode::Unauthorized).detail("invalid session token")
        })?;
        let session = SessionRepo::new(self.pool.clone())
            .authenticate(&hash_secret(token))
            .await?
            .ok_or_else(|| {
                ApiError::new(ErrorCode::Unauthorized).detail("invalid session token")
            })?;
        self.auth.ensure_active(&session.actor_fid).await?;
        Ok(session)
    }
}

fn parse<T: std::str::FromStr>(value: &str) -> Result<T, ApiError> {
    value
        .parse()
        .map_err(|_| ApiError::new(ErrorCode::Internal))
}

impl IssuanceAuthorizer for SessionIssuance {
    fn authorize<'a>(
        &'a self,
        headers: &'a HeaderMap,
    ) -> BoxFuture<'a, Result<IssuanceDecision, ApiError>> {
        Box::pin(async move {
            let session = self.session(headers).await?;
            let fid = parse(&session.actor_fid)?;
            Ok(match session.session_id {
                Some(id) => IssuanceDecision::Bound {
                    fid,
                    session: parse::<SessionId>(&id)?,
                },
                None => IssuanceDecision::Initial(InitialGrant {
                    fid,
                    handle: session.id.to_string(),
                }),
            })
        })
    }

    fn sensitive_action<'a>(
        &'a self,
        request: SensitiveActionRequest<'a>,
    ) -> BoxFuture<'a, Result<(), ApiError>> {
        Box::pin(async move {
            let session = self.session(request.headers).await?;
            let solution = match request.headers.get(SENSITIVE_SOLUTION_HEADER) {
                None => None,
                Some(value) => Some(value.to_str().map_err(|_| {
                    ApiError::new(ErrorCode::Forbidden)
                        .detail("the sensitive action proof is not valid")
                })?),
            };
            verify_sensitive(&self.config, &self.pool, &self.auth, &session, solution)
                .await
                .map_err(super::SensitiveRejection::into_api_error)
        })
    }

    fn recently_confirmed<'a>(
        &'a self,
        headers: &'a HeaderMap,
        within_secs: i64,
    ) -> BoxFuture<'a, Result<bool, ApiError>> {
        Box::pin(async move {
            let session = self.session(headers).await?;
            Ok(SessionRepo::new(self.pool.clone())
                .confirmed_within(session.id, within_secs)
                .await?)
        })
    }

    fn commit_initial<'a>(
        &'a self,
        grant: &'a InitialGrant,
        session: &'a SessionId,
        serial: &'a Serial,
    ) -> BoxFuture<'a, Result<(), ApiError>> {
        Box::pin(async move {
            let id: Uuid = grant
                .handle
                .parse()
                .map_err(|_| ApiError::new(ErrorCode::Internal))?;
            let serial_bytes = serial.as_be_bytes();
            let serial_u64 = (serial_bytes.len() <= 8).then(|| {
                serial_bytes
                    .iter()
                    .fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
            });
            let not_after = ActorCertRepo::new(self.pool.clone())
                .latest(&grant.fid, session)
                .await
                .map_err(|_| ApiError::new(ErrorCode::Internal))?
                .map(|stored| stored.cert.validity().not_after);
            let (Some(serial), Some(not_after)) = (serial_u64, not_after) else {
                return Err(ApiError::new(ErrorCode::Internal));
            };
            let consumed = SessionRepo::new(self.pool.clone())
                .consume_initial_allowance(id, session.as_str(), serial, not_after)
                .await?;
            if consumed {
                Ok(())
            } else {
                Err(ApiError::new(ErrorCode::Unauthorized)
                    .detail("the initial ID-Cert allowance of this session is used up"))
            }
        })
    }
}
