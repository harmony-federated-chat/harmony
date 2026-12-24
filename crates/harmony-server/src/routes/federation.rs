// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The routes federation adds to core (below `/.p2/core/v1/`). The spec fixes
//! the first path (`session/auth`, §6.8) and the members of the key trial, but
//! not the rest; see `docs/spec-notes.md`.
//!
//! - `GET  /session/auth`: a challenge string for a key trial (§4.6).
//! - `POST /session/auth`: the key trial of an actor of another server; the
//!   answer is an FSAT (§6.8).
//! - `POST /session/upgrade`: the key trial that upgrades a restricted session to the
//!   availability profile (§11.2.3).
//! - `POST /idcert/invalidate`: an Actor Certificate Invalidation (§9.2): the
//!   actor tells a server, which may be its home server or any other, that an
//!   ID-Cert is no longer valid, proving it with the certificate's own key.

use axum::{
    Json, Router,
    extract::{Request, State},
    http::{Extensions, HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use harmony_core::{
    certs::Serial,
    challenge::{ChallengeError, ChallengeString, KeyTrialRequest},
    fid::Fid,
    gateway::ActorCertificateInvalidation,
    session_id::SessionId,
};
use serde::Deserialize;
use serde_json::json;

use crate::{
    AppState,
    capabilities::{CORE_BASE_PATH, Capabilities, Endpoint},
    error::{ApiError, ApiJson, ErrorCode, FieldError},
    federation::{
        CertStatus, Federation, Resolved, continuity,
        fsat::{
            BSAT_MAX_LIFETIME_SECS, FSAT_MAX_LIFETIME_SECS, NewForeignSession, TokenKind, new_bsat,
            new_fsat,
        },
        lifecycle,
    },
    gateway::SessionAuthenticator,
    identity::now_secs,
    routes::invite_page::limit_starts,
};

/// How long a challenge string can be answered.
const CHALLENGE_TTL_SECS: u64 = 300;
/// How far an invalidation time may lie in the future (clock skew).
const FUTURE_SLACK_SECS: u64 = 120;

const SESSION_AUTH: &str = "/session/auth";
const UPGRADE: &str = "/session/upgrade";
const INVALIDATE: &str = "/idcert/invalidate";

pub fn register(capabilities: &mut Capabilities) {
    let full = |path: &str| format!("{CORE_BASE_PATH}{path}");
    capabilities.register_endpoint(Endpoint::get(full(SESSION_AUTH)));
    capabilities.register_endpoint(Endpoint::post(full(SESSION_AUTH)));
    capabilities.register_endpoint(Endpoint::post(full(UPGRADE)));
    capabilities.register_endpoint(Endpoint::post(full(INVALIDATE)));
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(SESSION_AUTH, get(challenge).post(key_trial))
        .route(UPGRADE, post(upgrade))
        .route(INVALIDATE, post(invalidate))
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// `GET /session/auth`: a fresh challenge string, as its canonical JSON. The
/// bytes of the body are exactly what the actor signs.
async fn challenge(State(state): State<AppState>, request: Request) -> Result<Response, ApiError> {
    limit_starts(
        &state,
        "key trials",
        request.headers(),
        request.extensions(),
    )?;
    let expires = now_secs() + CHALLENGE_TTL_SECS;
    let challenge =
        ChallengeString::generate(&mut rand::rngs::OsRng, &state.config.domain, expires).map_err(
            |err| {
                tracing::error!(error = %err, "cannot make a challenge string");
                ApiError::new(ErrorCode::Internal)
            },
        )?;
    state
        .federation
        .sessions
        .create_challenge(challenge.nonce(), expires)
        .await?;
    let mut response = challenge.to_canonical_vec().into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Ok(no_store(response))
}

/// The body of a key trial: the three members the spec names (§6.8), and the
/// challenge string they answer, as the text that was signed.
#[derive(Deserialize)]
struct TrialBody {
    challenge: String,
    signature: String,
    federation_id: String,
    cert_serial: String,
}

fn trial_failed(why: &str) -> ApiError {
    ApiError::new(ErrorCode::Unauthorized).detail(format!("authentication failed: {why}"))
}

/// Keeps what a full key trial showed: the certificate, for baseline sessions and for resolving
/// degraded messages later (§11.2.1, §11.4), and that its server is one to keep fetch places for.
async fn keep_cert(
    federation: &Federation,
    fid: &Fid,
    resolved: &Resolved,
    session_id: &SessionId,
    now: u64,
) -> Result<(), ApiError> {
    continuity::save_cert(
        federation.sessions.pool(),
        fid,
        &resolved.cert,
        &resolved.home,
        session_id.as_str(),
        now,
    )
    .await?;
    federation.resolver.keep_places_for(&fid.host());
    Ok(())
}

/// `POST /session/auth`: checks the key trial against the actor's home server
/// and hands out an FSAT (§6.8).
async fn key_trial(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    ApiJson(body): ApiJson<TrialBody>,
) -> Result<Response, ApiError> {
    limit_starts(&state, "key trial answers", &headers, &extensions)?;
    let bad = |field: &str, why: String| ApiError::validation(vec![FieldError::new(field, why)]);
    let challenge = ChallengeString::parse(body.challenge.as_bytes())
        .map_err(|err| bad("challenge", err.to_string()))?;
    let trial: KeyTrialRequest = serde_json::from_value(json!({
        "signature": body.signature,
        "federation_id": body.federation_id,
        "cert_serial": body.cert_serial,
    }))
    .map_err(|err| bad("keytrial", err.to_string()))?;
    let fid = trial.federation_id.clone();
    let domain = &state.config.domain;
    if challenge.requesting_server() != domain {
        return Err(bad("challenge", "issued for another server".into()));
    }
    if fid.host().eq_ignore_ascii_case(domain) {
        return Err(bad(
            "federation_id",
            "actors of this server authenticate with their HSAT".into(),
        ));
    }
    let federation = &state.federation;
    if !federation.policy.permits(fid.domain()) {
        return Err(ApiError::new(ErrorCode::Forbidden)
            .detail("this server does not federate with the actor's server"));
    }
    let now = now_secs();
    let accepted = check_trial(&state, &challenge, &trial, now).await?;
    let (kind, cert, expires_at) = match &accepted {
        Accepted::Full(resolved) => (
            TokenKind::Fsat,
            &resolved.cert,
            resolved
                .cert
                .validity()
                .not_after
                .min(now + FSAT_MAX_LIFETIME_SECS),
        ),
        // The certificate may have expired: the session does not depend on it (§11.2.1).
        Accepted::Baseline(cert) => (TokenKind::Bsat, cert, now + BSAT_MAX_LIFETIME_SECS),
    };
    let session_id = cert
        .session_id()
        .cloned()
        .ok_or_else(|| trial_failed("the ID-Cert has no session ID"))?;
    if let Accepted::Full(resolved) = &accepted {
        keep_cert(federation, &fid, resolved, &session_id, now).await?;
    }
    let (token, hash) = match kind {
        TokenKind::Fsat => new_fsat(),
        TokenKind::Bsat => new_bsat(),
    };
    federation
        .sessions
        .create(
            &NewForeignSession {
                fid: &fid,
                session_id: &session_id,
                cert_serial: &trial.cert_serial.to_decimal(),
                token_hash: &hash,
                expires_at,
                kind,
                continuity: (kind == TokenKind::Bsat)
                    .then_some(harmony_core::gateway::ContinuityProfile::Baseline),
            },
            now,
        )
        .await?;
    // A device has one session: the token it had before is gone, and so is its connection.
    state
        .gateway
        .hub()
        .terminate_session(
            &crate::gateway::SessionKey::new(fid.clone(), session_id.clone()),
            harmony_core::gateway::CloseCode::NotAuthenticated,
            "replaced by a new session",
        )
        .await;
    let mut answer = json!({
        "access_token": token,
        "token_type": "Bearer",
        "federation_id": fid.to_string(),
        "session_id": session_id.to_string(),
        "expires_at": expires_at,
    });
    if kind == TokenKind::Bsat {
        // §11.2.1: the answer says the session operates under the baseline profile.
        answer["profile"] = json!("baseline");
    }
    let mut response = (StatusCode::CREATED, Json(answer)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

/// What a passed key trial earns.
#[allow(clippy::large_enum_variant)]
enum Accepted {
    /// The home server vouches for the certificate: an FSAT.
    Full(Resolved),
    /// The home server cannot vouch for it but this server knows it: a BSAT (§11.2.1).
    Baseline(harmony_core::certs::IdCert),
}

/// Everything a key trial must pass before a token is issued: the challenge string is unused,
/// the actor's home server vouches for the certificate right now, and the signature is the
/// certificate's.
async fn check_trial(
    state: &AppState,
    challenge: &ChallengeString,
    trial: &KeyTrialRequest,
    now: u64,
) -> Result<Accepted, ApiError> {
    let federation = &state.federation;
    // Single use, whatever the outcome.
    if !federation
        .sessions
        .consume_challenge(challenge.nonce(), now)
        .await?
    {
        return Err(trial_failed(
            "the challenge string is unknown, expired or used",
        ));
    }
    // Ask the home server now, not the cache: this is where a revocation must show.
    let status = federation
        .resolver
        .actor_status(&trial.federation_id, &trial.cert_serial, true)
        .await;
    let resolved = match status {
        CertStatus::Current(resolved) => *resolved,
        // The home server cannot vouch for the certificate now. If this server knows it, the
        // actor gets a baseline session so that it can migrate its content (§11.2.1).
        CertStatus::Revoked | CertStatus::Rejected => {
            return baseline(state, challenge, trial, now)
                .await?
                .ok_or_else(|| {
                    trial_failed(if matches!(status, CertStatus::Revoked) {
                        "the ID-Cert was invalidated"
                    } else {
                        "the ID-Cert is not valid"
                    })
                });
        }
        CertStatus::Unavailable => {
            if federation
                .resolver
                .home_unreachable(&trial.federation_id.host())
                && let Some(accepted) = baseline(state, challenge, trial, now).await?
            {
                return Ok(accepted);
            }
            return Err(ApiError::new(ErrorCode::Unavailable)
                .detail("the actor's home server cannot be reached"));
        }
    };
    trial
        .verify(challenge, &resolved.cert, &resolved.home, now)
        .map_err(|err| match err {
            ChallengeError::Key(_) => trial_failed("the signature does not verify"),
            other => trial_failed(&other.to_string()),
        })?;
    Ok(Accepted::Full(resolved))
}

/// The key trial of a baseline session (§11.2.1): the foreign server must already know the
/// certificate (a session before, or content signed with it), and the actor proves it holds the
/// key. `None` if the certificate is unknown here: unknown ID-Certs get no baseline session.
///
/// A token for this session ID replaces the one before, so `None` also where the old key must
/// not do that: the device has a session with a newer certificate, or the actor's own signed
/// notice said the certificate is invalid (unless that notice downgraded a session in
/// continuity mode, §11.2.2).
async fn baseline(
    state: &AppState,
    challenge: &ChallengeString,
    trial: &KeyTrialRequest,
    now: u64,
) -> Result<Option<Accepted>, ApiError> {
    let pool = state.federation.sessions.pool();
    let Some((cert, _home)) =
        continuity::saved_cert(pool, &trial.federation_id, &trial.cert_serial).await
    else {
        return Ok(None);
    };
    trial
        .verify_key_proof(challenge, &cert, now)
        .map_err(|err| match err {
            ChallengeError::Key(_) => trial_failed("the signature does not verify"),
            other => trial_failed(&other.to_string()),
        })?;
    let sessions = &state.federation.sessions;
    let serial = trial.cert_serial.to_decimal();
    if let Some(session_id) = cert.session_id()
        && sessions
            .has_session_of_a_newer_cert(&trial.federation_id, session_id.as_str(), &cert, now)
            .await?
    {
        return Ok(None);
    }
    if state
        .federation
        .resolver
        .is_marked_invalidated(&trial.federation_id, &trial.cert_serial)
        .await
        && !sessions
            .was_downgraded(&trial.federation_id, &serial)
            .await?
    {
        return Ok(None);
    }
    Ok(Some(Accepted::Baseline(cert)))
}

/// `POST /session/upgrade`: moves a session in the restricted profile to the availability
/// profile after a key trial against this server's copy of its certificate (§11.2.3). The
/// session authenticates with its FSAT.
async fn upgrade(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<TrialBody>,
) -> Result<Response, ApiError> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .ok_or_else(|| ApiError::new(ErrorCode::Unauthorized))?;
    let session = state
        .federation
        .fsat
        .authenticate_session(token)
        .await
        .map_err(|err| match err {
            crate::gateway::AuthError::Invalid => ApiError::new(ErrorCode::Unauthorized),
            crate::gateway::AuthError::Unavailable(_) => ApiError::new(ErrorCode::Unavailable),
        })?;
    if session.continuity != Some(harmony_core::gateway::ContinuityProfile::Restricted)
        && session.continuity != Some(harmony_core::gateway::ContinuityProfile::Availability)
    {
        return Err(ApiError::new(ErrorCode::Forbidden)
            .detail("only a session in continuity mode can be upgraded"));
    }
    let bad = |field: &str, why: String| ApiError::validation(vec![FieldError::new(field, why)]);
    let challenge = ChallengeString::parse(body.challenge.as_bytes())
        .map_err(|err| bad("challenge", err.to_string()))?;
    let trial: KeyTrialRequest = serde_json::from_value(json!({
        "signature": body.signature,
        "federation_id": body.federation_id,
        "cert_serial": body.cert_serial,
    }))
    .map_err(|err| bad("keytrial", err.to_string()))?;
    let federation = &state.federation;
    let row = federation
        .sessions
        .for_device(&session.key.fid, &session.key.session)
        .await?
        .filter(|r| {
            r.kind == TokenKind::Fsat
                && r.fid == trial.federation_id
                && r.cert_serial == trial.cert_serial.to_decimal()
        })
        .ok_or_else(|| trial_failed("the key trial is not for this session"))?;
    let now = now_secs();
    if challenge.requesting_server() != state.config.domain {
        return Err(bad("challenge", "issued for another server".into()));
    }
    if !federation
        .sessions
        .consume_challenge(challenge.nonce(), now)
        .await?
    {
        return Err(trial_failed(
            "the challenge string is unknown, expired or used",
        ));
    }
    let cert = match federation.resolver.known(&row.fid, &trial.cert_serial) {
        Some((cert, _)) => cert,
        None => {
            continuity::saved_cert(federation.sessions.pool(), &row.fid, &trial.cert_serial)
                .await
                .ok_or_else(|| trial_failed("this server has no copy of the ID-Cert"))?
                .0
        }
    };
    trial
        .verify_key_proof(&challenge, &cert, now)
        .map_err(|err| match err {
            ChallengeError::Key(_) => trial_failed("the signature does not verify"),
            other => trial_failed(&other.to_string()),
        })?;
    // Already in availability: nothing to do, the answer is the same.
    continuity::upgrade(&state, &row).await;
    Ok(no_store(
        Json(json!({ "profile": "availability" })).into_response(),
    ))
}

/// The body of an invalidation notice: the members of the gateway event of
/// §10.7.6, plus whose certificate it is. Numbers are decimal text, as in the
/// spec's examples.
#[derive(Deserialize)]
struct InvalidateBody {
    federation_id: String,
    serial: String,
    #[serde(rename = "invalidSince")]
    invalid_since: String,
    signature: String,
}

/// `POST /idcert/invalidate`: the actor's own notice that an ID-Cert is
/// invalid (§9.2). The signature by the certificate's key is the
/// authentication, so no token is needed. At the actor's home server this
/// invalidates the certificate and ends the session; elsewhere it ends the
/// foreign sessions that use it and makes the cache treat it as revoked.
async fn invalidate(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    ApiJson(body): ApiJson<InvalidateBody>,
) -> Result<StatusCode, ApiError> {
    limit_starts(&state, "invalidation notices", &headers, &extensions)?;
    let bad = |field: &str, why: &str| ApiError::validation(vec![FieldError::new(field, why)]);
    let fid: Fid = body
        .federation_id
        .parse()
        .map_err(|_| bad("federation_id", "not a valid federation ID"))?;
    let serial: u64 = body
        .serial
        .parse()
        .map_err(|_| bad("serial", "must be a decimal number"))?;
    let invalid_since: u64 = body
        .invalid_since
        .parse()
        .map_err(|_| bad("invalidSince", "must be a UNIX timestamp in seconds"))?;
    let now = now_secs();
    if invalid_since > now + FUTURE_SLACK_SECS {
        return Err(bad("invalidSince", "must not be in the future"));
    }
    let event = ActorCertificateInvalidation {
        serial,
        invalid_since,
        signature: body.signature,
    };
    let serial = Serial::try_from(serial).map_err(|_| bad("serial", "not a serial number"))?;
    if fid.host().eq_ignore_ascii_case(&state.config.domain) {
        invalidate_local(&state, &fid, &serial, event).await
    } else {
        invalidate_foreign(&state, &fid, &serial, &event).await
    }
}

async fn invalidate_local(
    state: &AppState,
    fid: &Fid,
    serial: &Serial,
    event: ActorCertificateInvalidation,
) -> Result<StatusCode, ApiError> {
    let found = state.actor_certs().by_serial(serial).await?;
    let Some((owner, session, stored)) = found.filter(|(owner, ..)| owner == fid) else {
        return Err(ApiError::new(ErrorCode::NotFound).detail("no such ID-Cert for that actor"));
    };
    event
        .verify(&stored.cert)
        .map_err(|err| ApiError::new(ErrorCode::Forbidden).detail(err.to_string()))?;
    lifecycle::revoke_local_session(state, &owner, &session, event.invalid_since, Some(event))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn invalidate_foreign(
    state: &AppState,
    fid: &Fid,
    serial: &Serial,
    event: &ActorCertificateInvalidation,
) -> Result<StatusCode, ApiError> {
    if !state.federation.policy.permits(fid.domain()) {
        return Err(ApiError::new(ErrorCode::Forbidden)
            .detail("this server does not federate with the actor's server"));
    }
    let resolver = &state.federation.resolver;
    // Learn the certificate if this server has not seen it; whatever its
    // status, the signature is checked against the certificate itself.
    let unavailable = matches!(
        resolver.actor_status(fid, serial, false).await,
        CertStatus::Unavailable
    );
    let Some(cert) = resolver.cached_cert(fid, serial) else {
        return Err(if unavailable {
            ApiError::new(ErrorCode::Unavailable)
                .detail("the actor's home server cannot be reached")
        } else {
            ApiError::new(ErrorCode::NotFound).detail("no such ID-Cert for that actor")
        });
    };
    event
        .verify(&cert)
        .map_err(|err| ApiError::new(ErrorCode::Forbidden).detail(err.to_string()))?;
    lifecycle::certificate_invalidated(state, fid, serial, event.invalid_since).await;
    Ok(StatusCode::NO_CONTENT)
}
