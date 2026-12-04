// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#![allow(dead_code)]

use std::path::Path;

use axum::{Router, body::to_bytes, response::Response};
use harmony_server::{AppState, Config};
use sqlx::{PgPool, postgres::PgPoolOptions};

/// A pool that never connects: nothing listens on port 1.
pub fn dead_pool() -> PgPool {
    PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(500))
        .connect_lazy("postgres://harmony:harmony@127.0.0.1:1/harmony")
        .unwrap()
}

/// A valid configuration; `extra` entries override or add settings.
pub fn config(extra: &[(&str, &str)]) -> Config {
    let mut vars: Vec<(String, String)> = vec![
        (
            "HARMONY_DATABASE_URL".into(),
            "postgres://harmony:harmony@127.0.0.1:1/harmony".into(),
        ),
        ("HARMONY_DOMAIN".into(), "example.org".into()),
        ("HARMONY_WEB_DIR".into(), "/nonexistent/harmony-web".into()),
        (
            "HARMONY_OIDC_DISCOVERY_URL".into(),
            "https://id.example.org/.well-known/openid-configuration".into(),
        ),
    ];
    for (k, v) in extra {
        vars.retain(|(key, _)| key != k);
        vars.push(((*k).into(), (*v).into()));
    }
    Config::from_sources(None, |name| {
        vars.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
    })
    .unwrap()
}

pub fn state(config: Config, pool: PgPool) -> AppState {
    AppState::new(config, pool)
}

pub fn api_only() -> Router {
    harmony_server::router(state(config(&[]), dead_pool()))
}

pub fn with_config(extra: &[(&str, &str)]) -> Router {
    harmony_server::router(state(config(extra), dead_pool()))
}

pub fn with_web(dir: &Path) -> Router {
    let dir = dir.to_str().unwrap();
    with_config(&[("HARMONY_WEB_DIR", dir)])
}

pub async fn body_string(response: Response) -> String {
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

pub async fn body_json(response: Response) -> serde_json::Value {
    serde_json::from_str(&body_string(response).await).unwrap()
}

// ---- ID-Cert fixtures ----

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::http::{HeaderMap, Request, header};
use harmony_core::{
    certs::{IdCert, IdCsr, Serial, ValidityPeriod},
    fid::Fid,
    keys::SigningKey,
    session_id::SessionId,
};
use harmony_server::{
    ApiError, ErrorCode,
    gateway::BoxFuture,
    identity::{
        InitialGrant, IssuanceAuthorizer, IssuanceDecision, SensitiveActionRequest, ServerIdentity,
        now_secs,
    },
};
use tower::ServiceExt;

/// An in-memory home server identity for `example.org`, valid now.
pub fn identity() -> Arc<ServerIdentity> {
    let settings = config(&[]).identity;
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let csr = IdCsr::home_server("example.org", &key).unwrap();
    let now = now_secs();
    let cert = IdCert::self_sign(
        &csr,
        &key,
        Serial::try_from(1).unwrap(),
        ValidityPeriod {
            not_before: now - 60,
            not_after: now + 365 * 24 * 3600,
        },
    )
    .unwrap();
    Arc::new(ServerIdentity::new(key, cert, "example.org", settings))
}

/// A pool for the database tests, or `None` (skip) without
/// `HARMONY_TEST_DATABASE_URL`.
pub async fn test_pool() -> Option<PgPool> {
    let Ok(url) = std::env::var("HARMONY_TEST_DATABASE_URL") else {
        eprintln!("skipped: HARMONY_TEST_DATABASE_URL not set");
        return None;
    };
    let pool = harmony_server::db::connect(&url, std::time::Duration::from_secs(30), 5)
        .await
        .unwrap();
    harmony_server::db::migrate(&pool).await.unwrap();
    Some(pool)
}

/// A FID no other test uses, so tests can share one database.
pub fn unique_fid() -> Fid {
    format!("u{}@example.org", uuid::Uuid::new_v4().simple())
        .parse()
        .unwrap()
}

pub fn session(id: &str) -> SessionId {
    id.parse().unwrap()
}

pub fn csr_pem(fid: &Fid, session_id: &str, key: &SigningKey) -> String {
    IdCsr::actor(fid, session(session_id), key)
        .unwrap()
        .to_pem()
}

pub fn new_key() -> SigningKey {
    SigningKey::generate(&mut rand::rngs::OsRng)
}

/// What the fake knows about one HSAT.
#[derive(Clone, Debug)]
struct FakeToken {
    fid: Fid,
    /// `None` while the session is pending its initial ID-Cert.
    bound: Option<SessionId>,
    /// `Some` once the allowance was consumed, with the serial bound to it.
    serial: Option<Serial>,
}

/// A test double for the session machinery that issuance depends on: tokens
/// are pending or bound, and sensitive actions succeed when the request has
/// an `x-sensitive-action` header.
#[derive(Default)]
pub struct FakeAuthorizer {
    tokens: Mutex<HashMap<String, FakeToken>>,
}

impl FakeAuthorizer {
    /// A token whose session awaits its initial ID-Cert.
    pub fn pending(&self, token: &str, fid: &Fid) {
        self.tokens.lock().unwrap().insert(
            token.into(),
            FakeToken {
                fid: fid.clone(),
                bound: None,
                serial: None,
            },
        );
    }

    /// Whether the token's allowance is still unused.
    pub fn is_pending(&self, token: &str) -> bool {
        self.tokens.lock().unwrap()[token].serial.is_none()
    }

    /// The serial bound to the token's session.
    pub fn bound_serial(&self, token: &str) -> Option<Serial> {
        self.tokens.lock().unwrap()[token].serial.clone()
    }
}

impl IssuanceAuthorizer for FakeAuthorizer {
    fn authorize<'a>(
        &'a self,
        headers: &'a HeaderMap,
    ) -> BoxFuture<'a, Result<IssuanceDecision, ApiError>> {
        let token = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::to_owned);
        let found = token.and_then(|t| self.tokens.lock().unwrap().get(&t).cloned());
        Box::pin(async move {
            let Some(token) = found else {
                return Err(ApiError::new(ErrorCode::Unauthorized));
            };
            Ok(match token.bound {
                Some(session) => IssuanceDecision::Bound {
                    fid: token.fid,
                    session,
                },
                None => IssuanceDecision::Initial(InitialGrant {
                    handle: headers
                        .get(header::AUTHORIZATION)
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .trim_start_matches("Bearer ")
                        .to_owned(),
                    fid: token.fid,
                }),
            })
        })
    }

    fn sensitive_action<'a>(
        &'a self,
        request: SensitiveActionRequest<'a>,
    ) -> BoxFuture<'a, Result<(), ApiError>> {
        let ok = request.headers.contains_key("x-sensitive-action");
        Box::pin(async move {
            if ok {
                Ok(())
            } else {
                Err(ApiError::new(ErrorCode::Unauthorized).detail("sensitive action required"))
            }
        })
    }

    fn commit_initial<'a>(
        &'a self,
        grant: &'a InitialGrant,
        session: &'a SessionId,
        serial: &'a Serial,
    ) -> BoxFuture<'a, Result<(), ApiError>> {
        Box::pin(async move {
            let mut tokens = self.tokens.lock().unwrap();
            let token = tokens.get_mut(&grant.handle).unwrap();
            if token.serial.is_some() {
                return Err(ApiError::new(ErrorCode::Conflict).detail("allowance consumed"));
            }
            token.bound = Some(session.clone());
            token.serial = Some(serial.clone());
            Ok(())
        })
    }
}

/// `POST path` with a JSON body and an optional bearer token.
pub async fn post(
    router: &Router,
    path: &str,
    token: Option<&str>,
    extra_header: Option<(&str, &str)>,
    body: &serde_json::Value,
) -> Response {
    let mut request = Request::post(path).header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    if let Some((k, v)) = extra_header {
        request = request.header(k, v);
    }
    router
        .clone()
        .oneshot(
            request
                .body(axum::body::Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

pub async fn get(router: &Router, path: &str) -> Response {
    router
        .clone()
        .oneshot(Request::get(path).body(axum::body::Body::empty()).unwrap())
        .await
        .unwrap()
}

/// Any request with an optional bearer token, extra headers and JSON body.
pub async fn send(
    router: &Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    headers: &[(&str, &str)],
    body: Option<&serde_json::Value>,
) -> Response {
    let mut request = Request::builder().method(method).uri(path);
    if body.is_some() {
        request = request.header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    for (k, v) in headers {
        request = request.header(*k, *v);
    }
    let body = body.map_or_else(axum::body::Body::empty, |b| {
        axum::body::Body::from(b.to_string())
    });
    router
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap()
}
