// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The device authorization flow (core §6.10), below `/.p2/core/v1/device/`.
//!
//! The new device asks for codes (`authorize`) and polls (`token`). The person approves on a
//! device that is already signed in, by typing or scanning the user code: `preview` shows what
//! they are about to approve, `approve` (a sensitive action, §6.6) hands the new device a
//! session of the same identity, `deny` refuses. This replaces the browser visit of the spec's
//! diagram by an approval on a trusted device; the session record and the ID-Cert flow that
//! follow are the same as for a browser login. `GET /device` is the page the verification URI
//! points at. See `docs/spec-notes.md`.

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Extension, Json, Router,
    extract::{Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use harmony_core::{
    auth::{CLIENT_HINT_MAX_CHARS, TOKEN_TYPE, TokenResponse},
    device_auth::{
        DeviceAuthorizeRequest, DeviceAuthorizeResponse, DeviceError, DeviceErrorBody,
        DevicePreview, DeviceTokenRequest, UserCodeRequest, generate_user_code,
        normalize_user_code,
    },
};
use rand::rngs::OsRng;
use serde::Deserialize;

use super::invite_page::{client_and_site, escape, html};
use crate::{
    AppState,
    auth::{
        AuthSession, SensitiveRejection, hash_secret, new_hsat, random_string, sensitive_session,
    },
    capabilities::{CORE_BASE_PATH, Capabilities, Endpoint},
    error::{ApiError, ApiJson, ErrorCode, FieldError},
    repo::{
        Approval, BOT_ISS, DeviceRepo, Poll,
        sessions::{AuthenticatedSession, SessionRepo},
    },
    routes::invite_page::SITE_FACTOR,
};

const AUTHORIZE: &str = "/device/authorize";
const TOKEN: &str = "/device/token";
const PREVIEW: &str = "/device/preview";
const APPROVE: &str = "/device/approve";
const DENY: &str = "/device/deny";
/// How long a user code lives (core §6.10 recommends at most 10 minutes).
pub const CODE_TTL_SECS: i64 = 600;
/// Seconds between polls the device is told.
pub const INTERVAL_SECS: i32 = 5;
/// Authorizations one address may start per [`START_WINDOW`].
const MAX_STARTS: usize = 20;
const START_WINDOW: Duration = Duration::from_secs(600);
/// Wrong user codes one person may enter per [`GUESS_WINDOW`].
const MAX_GUESSES: usize = 10;
const GUESS_WINDOW: Duration = Duration::from_secs(300);

pub fn register(capabilities: &mut Capabilities) {
    for path in [AUTHORIZE, TOKEN, PREVIEW, APPROVE, DENY] {
        capabilities.register_endpoint(Endpoint::post(format!("{CORE_BASE_PATH}{path}")));
    }
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(AUTHORIZE, post(authorize))
        .route(TOKEN, post(token))
        .route(PREVIEW, post(preview))
        .route(APPROVE, post(approve))
        .route(DENY, post(deny))
        .layer(Extension(Arc::new(Limits::default())))
}

/// Counts events per key in a sliding window.
#[derive(Default)]
struct Window(Mutex<HashMap<String, VecDeque<Instant>>>);

impl Window {
    fn count(&self, key: &str, window: Duration) -> usize {
        let mut map = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        map.retain(|_, q| q.back().is_some_and(|t| now.duration_since(*t) < window));
        map.get_mut(key).map_or(0, |q| {
            q.retain(|t| now.duration_since(*t) < window);
            q.len()
        })
    }

    fn add(&self, key: &str) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(key.to_owned())
            .or_default()
            .push_back(Instant::now());
    }
}

#[derive(Default)]
struct Limits {
    starts: Window,
    guesses: Window,
}

impl Limits {
    /// Counts a start from `ip`, in the site `site`; false if either has had its share.
    fn allow_start(&self, ip: &str, site: Option<&str>) -> bool {
        // The network first: what it is refused must not count against its neighbours.
        if self.starts.count(ip, START_WINDOW) >= MAX_STARTS
            || site.is_some_and(|s| self.starts.count(s, START_WINDOW) >= SITE_FACTOR * MAX_STARTS)
        {
            return false;
        }
        self.starts.add(ip);
        if let Some(site) = site {
            self.starts.add(site);
        }
        true
    }
}

fn rate_limited(what: &str) -> ApiError {
    ApiError::new(ErrorCode::RateLimited).detail(format!("too many {what}; wait a few minutes"))
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn device_error(error: DeviceError) -> Response {
    no_store(
        (
            StatusCode::BAD_REQUEST,
            Json(DeviceErrorBody {
                error: error.as_str().to_owned(),
            }),
        )
            .into_response(),
    )
}

async fn authorize(
    State(state): State<AppState>,
    Extension(limits): Extension<Arc<Limits>>,
    request: Request,
) -> Result<Response, ApiError> {
    let (ip, site) = client_and_site(&state, request.headers(), request.extensions());
    let bytes = axum::body::to_bytes(request.into_body(), 4096)
        .await
        .map_err(|_| ApiError::new(ErrorCode::PayloadTooLarge))?;
    let body: DeviceAuthorizeRequest = if bytes.is_empty() {
        DeviceAuthorizeRequest::default()
    } else {
        serde_json::from_slice(&bytes).map_err(|_| {
            ApiError::new(ErrorCode::BadRequest).detail("the body is not valid JSON for this route")
        })?
    };
    if body
        .client_hint
        .as_ref()
        .is_some_and(|h| h.chars().count() > CLIENT_HINT_MAX_CHARS)
    {
        return Err(ApiError::validation(vec![FieldError::new(
            "client_hint",
            "at most 128 characters",
        )]));
    }
    if !limits.allow_start(&ip, site.as_deref()) {
        return Err(rate_limited("sign-in requests"));
    }
    let hint = body.client_hint.filter(|h| !h.trim().is_empty());
    let repo = DeviceRepo::new(state.pool.clone());
    for _ in 0..5 {
        let device_code = format!("dev_{}", random_string(32));
        let user_code = generate_user_code(&mut OsRng);
        let stored = repo
            .create(
                &hash_secret(&device_code),
                &user_code,
                hint.as_deref(),
                CODE_TTL_SECS,
                INTERVAL_SECS,
            )
            .await?;
        if stored.is_some() {
            let base = format!("{}/device", state.config.public_url.trim_end_matches('/'));
            return Ok(no_store(
                Json(DeviceAuthorizeResponse {
                    device_code,
                    verification_uri_complete: format!("{base}?user_code={user_code}"),
                    user_code,
                    verification_uri: base,
                    expires_in: CODE_TTL_SECS.unsigned_abs(),
                    interval: u64::try_from(INTERVAL_SECS).unwrap_or(5),
                })
                .into_response(),
            ));
        }
    }
    Err(ApiError::new(ErrorCode::Unavailable).detail("too many sign-ins are waiting; try again"))
}

async fn token(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<DeviceTokenRequest>,
) -> Result<Response, ApiError> {
    match DeviceRepo::new(state.pool.clone())
        .poll(&hash_secret(&body.device_code))
        .await?
    {
        Poll::Pending => Ok(device_error(DeviceError::AuthorizationPending)),
        Poll::SlowDown(_) => Ok(device_error(DeviceError::SlowDown)),
        Poll::Expired => Ok(device_error(DeviceError::ExpiredToken)),
        Poll::Denied => Ok(device_error(DeviceError::AccessDenied)),
        Poll::Approved(session) => {
            let (access_token, hash) = new_hsat();
            let record = SessionRepo::new(state.pool.clone())
                .set_token(session, &hash)
                .await?;
            let Some(record) = record else {
                return Ok(device_error(DeviceError::ExpiredToken));
            };
            Ok(no_store(
                Json(TokenResponse {
                    access_token,
                    token_type: TOKEN_TYPE.to_owned(),
                    session: record,
                })
                .into_response(),
            ))
        }
    }
}

/// Only people sign in new devices; a bot has no one to approve for.
fn people_only(session: &AuthenticatedSession) -> Result<(), ApiError> {
    if session.oidc_iss == BOT_ISS {
        Err(ApiError::new(ErrorCode::Forbidden).detail("an automated actor cannot sign in devices"))
    } else {
        Ok(())
    }
}

/// The pending authorization of a typed code. Wrong codes count against the person, so that
/// the short code cannot be guessed.
async fn find(
    state: &AppState,
    limits: &Limits,
    fid: &str,
    typed: &str,
) -> Result<crate::repo::PendingDevice, ApiError> {
    if limits.guesses.count(fid, GUESS_WINDOW) >= MAX_GUESSES {
        return Err(rate_limited("wrong codes"));
    }
    let found = match normalize_user_code(typed) {
        Some(code) => {
            DeviceRepo::new(state.pool.clone())
                .find_pending(&code)
                .await?
        }
        None => None,
    };
    found.ok_or_else(|| {
        limits.guesses.add(fid);
        ApiError::new(ErrorCode::NotFound).detail("no sign-in is waiting for this code")
    })
}

async fn preview(
    State(state): State<AppState>,
    Extension(limits): Extension<Arc<Limits>>,
    AuthSession(session): AuthSession,
    ApiJson(body): ApiJson<UserCodeRequest>,
) -> Result<Response, ApiError> {
    people_only(&session)?;
    let pending = find(&state, &limits, &session.actor_fid, &body.user_code).await?;
    Ok(no_store(
        Json(DevicePreview {
            client_hint: pending.client_hint,
            expires_in: pending.expires_in.unsigned_abs(),
        })
        .into_response(),
    ))
}

async fn approve(
    State(state): State<AppState>,
    Extension(limits): Extension<Arc<Limits>>,
    headers: HeaderMap,
    AuthSession(session): AuthSession,
    ApiJson(body): ApiJson<UserCodeRequest>,
) -> Result<StatusCode, ApiError> {
    // A bot never gets a challenge it cannot answer.
    people_only(&session)?;
    sensitive_session(&state, &headers)
        .await
        .map_err(SensitiveRejection::into_api_error)?;
    let pending = find(&state, &limits, &session.actor_fid, &body.user_code).await?;
    let scopes = session.scopes.join(" ");
    let approved = DeviceRepo::new(state.pool.clone())
        .approve(
            pending.id,
            &Approval {
                fid: &session.actor_fid,
                iss: &session.oidc_iss,
                sub: &session.oidc_sub,
                scopes: &scopes,
                approver: session.id,
            },
        )
        .await?;
    if approved.is_none() {
        return Err(ApiError::new(ErrorCode::NotFound)
            .detail("this sign-in was answered or expired in the meantime"));
    }
    tracing::info!("a device sign-in was approved");
    Ok(StatusCode::NO_CONTENT)
}

async fn deny(
    State(state): State<AppState>,
    Extension(limits): Extension<Arc<Limits>>,
    AuthSession(session): AuthSession,
    ApiJson(body): ApiJson<UserCodeRequest>,
) -> Result<StatusCode, ApiError> {
    people_only(&session)?;
    let pending = find(&state, &limits, &session.actor_fid, &body.user_code).await?;
    DeviceRepo::new(state.pool.clone()).deny(pending.id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct PageQuery {
    user_code: Option<String>,
}

/// `GET /device`: what the verification URI shows in a browser. Approving happens in the app,
/// on a device that is already signed in, so the page only says how.
pub async fn page(Query(query): Query<PageQuery>) -> Response {
    let code = query
        .user_code
        .as_deref()
        .and_then(normalize_user_code)
        .map_or_else(String::new, |code| {
            format!(
                "<p>Your code is <strong><code>{}</code></strong>.</p>",
                escape(&code)
            )
        });
    html(
        StatusCode::OK,
        "Sign in another device",
        &format!(
            "{code}<p>To sign in the device that shows this code, open Harmony on a device you \
             are already signed in on, go to <strong>Settings, Approve a sign-in</strong> and \
             enter the code.</p>\
             <p class=\"muted\">Only approve a code that you see on a device you are holding. \
             Approving gives that device full access to your account.</p>"
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::{Limits, MAX_STARTS, SITE_FACTOR};

    #[test]
    fn the_networks_of_one_site_share_a_limit_of_starts() {
        let limits = Limits::default();
        let site = Some("2001:db8:1::/48");
        for net in 0..SITE_FACTOR {
            let key = format!("2001:db8:1:{net}::/64");
            for _ in 0..MAX_STARTS {
                assert!(limits.allow_start(&key, site));
            }
            assert!(!limits.allow_start(&key, site));
        }
        assert!(!limits.allow_start("2001:db8:1:ff::/64", site));
        assert!(limits.allow_start("2001:db8:2::/64", Some("2001:db8:2::/48")));
    }
}
