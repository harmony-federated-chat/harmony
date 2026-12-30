// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The witnessed login end to end: the real `harmony-client` login flow
//! against the real server routes and database, with a fake `IdP`. Runs only
//! when `HARMONY_TEST_DATABASE_URL` points at a disposable Postgres.

#![allow(clippy::similar_names)]

#[path = "fixtures/idp_keys.rs"]
mod keys;

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Form, Json, Router,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::Redirect,
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use harmony_client::login::{AccountClient, Hsat, LoginError, LoopbackLogin, SessionsClient};
use harmony_core::{fid::Fid, pkce};
use harmony_server::{
    ApiError, AppState, Capability, Config, Extension,
    auth::{ActorLookup, HsatAuthenticator, IdpSettings, SensitiveAction, idtoken, unix_now},
    gateway::{AuthError, BoxFuture, SessionAuthenticator},
    idp::pocket_id::OidcEndpoints,
    repo::sessions::SessionRepo,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::net::TcpListener;
use uuid::Uuid;

const CLIENT_ID: &str = "harmony";
const CLIENT_SECRET: &str = "fake-secret";

// ---------------------------------------------------------------- fake IdP

#[derive(Default)]
struct IdpInner {
    /// `code` to (nonce, challenge, redirect URI, sub, sid).
    codes: HashMap<String, (String, String, String, String, String)>,
    /// The identity the next login authenticates as.
    login_sub: String,
    next_sid: u32,
    requests: Vec<HashMap<String, String>>,
    /// How many passkeys the bundled Pocket ID says a user has; `None`: it fails to say.
    passkeys: Option<usize>,
}

#[derive(Clone)]
struct Idp {
    base: String,
    inner: Arc<Mutex<IdpInner>>,
}

async fn idp_authorize(
    State(idp): State<Idp>,
    Query(q): Query<HashMap<String, String>>,
) -> Redirect {
    let mut inner = idp.inner.lock().unwrap();
    let code = format!("idpcode-{}", inner.codes.len());
    inner.next_sid += 1;
    let sid = format!("sid-{}", inner.next_sid);
    let sub = inner.login_sub.clone();
    inner.codes.insert(
        code.clone(),
        (
            q["nonce"].clone(),
            q["code_challenge"].clone(),
            q["redirect_uri"].clone(),
            sub,
            sid,
        ),
    );
    inner.requests.push(q.clone());
    let sep = if q["redirect_uri"].contains('?') {
        '&'
    } else {
        '?'
    };
    Redirect::to(&format!(
        "{}{sep}code={code}&state={}",
        q["redirect_uri"], q["state"]
    ))
}

async fn idp_token(
    State(idp): State<Idp>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Json<Value>, StatusCode> {
    let expected = format!(
        "Basic {}",
        STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"))
    );
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        != Some(&expected)
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let inner = idp.inner.lock().unwrap();
    let (nonce, challenge, redirect, sub, sid) = inner
        .codes
        .get(&form["code"])
        .ok_or(StatusCode::BAD_REQUEST)?;
    if form["redirect_uri"] != *redirect || !pkce::verify(&form["code_verifier"], challenge) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let now = unix_now();
    let id_token = keys::sign(&json!({
        "iss": idp.base, "aud": CLIENT_ID, "sub": sub, "sid": sid, "nonce": nonce,
        "iat": now, "exp": now + 300, "auth_time": now
    }));
    Ok(Json(json!({
        "access_token": "idp-access-token-never-leaves-the-server",
        "id_token": id_token, "token_type": "Bearer", "scope": "openid p2:core:fid:manage"
    })))
}

async fn idp_passkeys(State(idp): State<Idp>) -> Result<Json<Value>, StatusCode> {
    let count = idp.inner.lock().unwrap().passkeys;
    let count = count.ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(
        (0..count)
            .map(|n| json!({ "id": format!("pk-{n}"), "name": "Key" }))
            .collect(),
    ))
}

async fn start_idp() -> Idp {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let idp = Idp {
        base,
        inner: Arc::new(Mutex::new(IdpInner {
            login_sub: "alice".into(),
            passkeys: Some(1),
            ..IdpInner::default()
        })),
    };
    let app = Router::new()
        .route("/authorize", get(idp_authorize))
        .route("/token", post(idp_token))
        .route("/jwks", get(|| async { Json(keys::jwks(&["key-a"])) }))
        // The part of the bundled Pocket ID's API the server asks about a new user.
        .route(
            "/api/users/{id}",
            get(
                |axum::extract::Path(id): axum::extract::Path<String>| async move {
                    Json(json!({ "id": id, "username": id }))
                },
            ),
        )
        .route("/api/users/{id}/webauthn-credentials", get(idp_passkeys))
        .with_state(idp.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    idp
}

// ---------------------------------------------------------------- the server

/// Accepts `alice`, `bob` and `carol` as `<sub>@example.org`; nobody else.
/// Names in `deactivated` stay known but may not sign in.
#[derive(Default)]
struct FakeActors {
    deactivated: Mutex<Vec<String>>,
}

impl ActorLookup for FakeActors {
    fn find_by_external_id<'a>(
        &'a self,
        external_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<Fid>, ApiError>> {
        Box::pin(async move {
            let sub = external_id.rsplit('|').next().unwrap_or_default();
            let off = self.deactivated.lock().unwrap().iter().any(|n| n == sub);
            Ok(["alice", "bob", "carol", "dora"]
                .contains(&sub)
                .then_some(sub)
                .filter(|_| !off)
                .map(|sub| format!("{sub}@example.org").parse().unwrap()))
        })
    }

    fn is_active<'a>(&'a self, fid: &'a Fid) -> BoxFuture<'a, Result<bool, ApiError>> {
        Box::pin(async move {
            let name = fid.local_name();
            let off = self.deactivated.lock().unwrap().iter().any(|n| n == name);
            Ok(["alice", "bob", "carol", "dora"].contains(&name) && !off)
        })
    }
}

struct Env {
    url: String,
    idp: Idp,
    pool: PgPool,
    http: reqwest::Client,
    state: AppState,
    actors: Arc<FakeActors>,
}

async fn sensitive_handler(SensitiveAction(session): SensitiveAction) -> Json<Value> {
    Json(json!({ "ok": true, "actor": session.actor_fid }))
}

async fn env() -> Option<Env> {
    env_with(false).await
}

/// `bundled`: the identity provider is the bundled Pocket ID.
async fn env_with(bundled: bool) -> Option<Env> {
    env_configured(bundled, &[]).await
}

/// Like [`env_with`], with `extra` settings, which win.
async fn env_configured(bundled: bool, extra: &[(&str, &str)]) -> Option<Env> {
    let Ok(db) = std::env::var("HARMONY_TEST_DATABASE_URL") else {
        eprintln!("skipped: HARMONY_TEST_DATABASE_URL not set");
        return None;
    };
    let pool = harmony_server::db::connect(&db, Duration::from_secs(30), 5)
        .await
        .unwrap();
    harmony_server::db::migrate(&pool).await.unwrap();
    let idp = start_idp().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let config = Config::from_sources(None, |name| match name {
        _ if extra.iter().any(|(n, _)| *n == name) => extra
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| (*v).to_owned()),
        "HARMONY_POCKET_ID_URL" | "HARMONY_POCKET_ID_PUBLIC_URL" if bundled => {
            Some(idp.base.clone())
        }
        "HARMONY_POCKET_ID_API_KEY" if bundled => Some("key".into()),
        "HARMONY_DATABASE_URL" => Some(db.clone()),
        "HARMONY_DOMAIN" => Some("example.org".into()),
        "HARMONY_PUBLIC_URL" => Some(url.clone()),
        "HARMONY_WEB_DIR" => Some("/nonexistent/harmony-web".into()),
        "HARMONY_OIDC_DISCOVERY_URL" => {
            Some(format!("{}/.well-known/openid-configuration", idp.base))
        }
        _ => None,
    })
    .unwrap();
    let state = AppState::new(config, pool.clone());
    let actors = Arc::new(FakeActors::default());
    state.auth.set_actor_lookup(actors.clone());
    assert!(state.auth.set_idp(IdpSettings {
        endpoints: OidcEndpoints {
            issuer: idp.base.clone(),
            authorization: format!("{}/authorize", idp.base),
            token: format!("{}/token", idp.base),
            userinfo: String::new(),
            jwks: format!("{}/jwks", idp.base),
            end_session: String::new(),
        },
        client_id: CLIENT_ID.into(),
        client_secret: CLIENT_SECRET.into(),
    }));
    let test_ext = Extension::new(
        "/.p2/test/v1",
        Capability::new("urn:test", ["1"]),
        Router::new().route("/sensitive", post(sensitive_handler)),
    );
    let app = harmony_server::router_with(
        state.clone(),
        vec![test_ext, harmony_server::admin::extension()],
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Some(Env {
        url,
        idp,
        pool,
        http: harmony_server::tls::client(),
        state,
        actors,
    })
}

/// A user's browser: follows every redirect, from the server to the `IdP`
/// and back to the client's loopback listener.
fn browser() -> reqwest::Client {
    harmony_server::tls::client()
}

impl Env {
    fn set_user(&self, sub: &str) {
        sub.clone_into(&mut self.idp.inner.lock().unwrap().login_sub);
    }

    /// Logs in with the real native flow.
    async fn login(
        &self,
        hint: &str,
    ) -> Result<(Hsat, harmony_core::auth::SessionRecord), LoginError> {
        let login = LoopbackLogin::start(&self.url, Some(hint)).await?;
        let authorize = login.authorize_url().to_owned();
        let task = {
            let http = self.http.clone();
            tokio::spawn(async move { login.complete(&http, Duration::from_secs(20)).await })
        };
        let page = browser().get(&authorize).send().await.unwrap();
        assert_eq!(page.status(), 200, "the browser ends on the loopback page");
        let outcome = task.await.unwrap()?;
        Ok((outcome.hsat, outcome.session))
    }

    fn sessions(&self, hsat: &Hsat) -> SessionsClient {
        SessionsClient::new(self.http.clone(), &self.url, hsat.clone()).unwrap()
    }

    fn repo(&self) -> SessionRepo {
        SessionRepo::new(self.pool.clone())
    }
}

#[tokio::test]
async fn native_login_returns_an_hsat_and_a_pending_session() {
    let Some(env) = env().await else { return };
    env.set_user("alice");
    let (hsat, session) = env.login("Test laptop").await.unwrap();
    assert!(hsat.expose().starts_with("hsat_"));
    assert!(!format!("{hsat:?}").contains(hsat.expose()));
    assert_eq!(session.session_id, None);
    assert_eq!(session.id_cert_serial, None);
    assert!(!session.initial_id_cert_issued);
    assert!(
        session
            .fid
            .as_deref()
            .is_some_and(|f| f.starts_with("alice@"))
    );
    assert_eq!(session.client_hint.as_deref(), Some("Test laptop"));

    // The IdP saw the home server as a confidential client with PKCE, state
    // and nonce, and the callback is the server's, not the client's.
    let idp_request = env
        .idp
        .inner
        .lock()
        .unwrap()
        .requests
        .last()
        .unwrap()
        .clone();
    assert_eq!(idp_request["client_id"], CLIENT_ID);
    assert_eq!(idp_request["code_challenge_method"], "S256");
    assert_eq!(
        idp_request["redirect_uri"],
        format!("{}/.p2/core/v1/auth/oidc/callback", env.url)
    );
    assert!(!idp_request["state"].is_empty() && !idp_request["nonce"].is_empty());

    let listed = env.sessions(&hsat).list().await.unwrap();
    assert!(listed.iter().any(|s| s.id == session.id && s.current));
}

#[tokio::test]
async fn hsats_are_stored_only_as_hashes() {
    let Some(env) = env().await else { return };
    env.set_user("bob");
    let (hsat, _) = env.login("hash check").await.unwrap();
    let plain: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE token_hash = $1")
        .bind(hsat.expose().as_bytes())
        .fetch_one(&env.pool)
        .await
        .unwrap();
    assert_eq!(plain, 0);
    let hashed: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE token_hash = $1")
        .bind(harmony_server::auth::hash_secret(hsat.expose()))
        .fetch_one(&env.pool)
        .await
        .unwrap();
    assert_eq!(hashed, 1);
}

#[tokio::test]
async fn sessions_are_listed_and_revoked_per_actor() {
    let Some(env) = env().await else { return };
    env.set_user("carol");
    let (h1, s1) = env.login("one").await.unwrap();
    let (h2, s2) = env.login("two").await.unwrap();
    let (h3, _) = env.login("three").await.unwrap();
    let api = env.sessions(&h1);
    let listed = api.list().await.unwrap();
    let mine: Vec<_> = listed.iter().filter(|s| s.current).collect();
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].id, s1.id);
    assert!(listed.iter().any(|s| s.id == s2.id));

    // Someone else cannot see or revoke Carol's sessions.
    env.set_user("bob");
    let (bob, _) = env.login("bob's").await.unwrap();
    let bob_api = env.sessions(&bob);
    assert!(bob_api.list().await.unwrap().iter().all(|s| s.id != s1.id));
    assert!(matches!(
        bob_api.revoke(&s1.id).await,
        Err(LoginError::Server { status: 404, .. })
    ));

    api.revoke(&s2.id).await.unwrap();
    assert!(matches!(
        env.sessions(&h2).list().await,
        Err(LoginError::Server { status: 401, .. })
    ));
    assert!(api.list().await.unwrap().iter().all(|s| s.id != s2.id));

    let count = api.revoke_all(true).await.unwrap();
    assert!(count >= 1);
    assert!(api.list().await.is_ok(), "the calling session was kept");
    assert!(matches!(
        env.sessions(&h3).list().await,
        Err(LoginError::Server { status: 401, .. })
    ));

    api.logout().await.unwrap();
    assert!(matches!(
        api.list().await,
        Err(LoginError::Server { status: 401, .. })
    ));
    assert!(bob_api.list().await.is_ok());
}

#[tokio::test]
async fn an_identity_without_an_actor_is_denied() {
    let Some(env) = env().await else { return };
    env.set_user("stranger");
    let err = env.login("nobody").await.unwrap_err();
    assert!(
        matches!(&err, LoginError::Denied(e) if e == "access_denied"),
        "{err:?}"
    );
    env.set_user("alice");
}

#[tokio::test]
async fn a_sign_up_with_a_reserved_name_is_told_why_it_cannot_sign_in() {
    let Some(env) = env_with(true).await else {
        return;
    };
    // Somebody had the name; the fake Pocket ID calls every user by their ID.
    let name = format!("taken{}", uuid::Uuid::new_v4().simple());
    let repo = harmony_server::repo::ActorRepo::new(env.pool.clone());
    let actor = repo
        .create(&harmony_server::repo::ActorData {
            external_id: uuid::Uuid::new_v4().to_string(),
            user_name: name.clone(),
            localpart: name.clone(),
            display_name: None,
            given_name: None,
            family_name: None,
            emails: Vec::new(),
            active: true,
        })
        .await
        .unwrap();
    repo.delete(actor.id).await.unwrap();
    env.set_user(&name);
    let url = format!(
        "{}/.p2/core/v1/auth/authorize?response_type=code&state=xyz\
         &redirect_uri=http://127.0.0.1:59999/callback&code_challenge={}\
         &code_challenge_method=S256",
        env.url,
        pkce::challenge_s256(&pkce::verifier_from_random(&[7; 32]))
    );
    harmony_server::tls::install_crypto_provider();
    let no_follow = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let mut location = no_follow.get(&url).send().await.unwrap();
    for _ in 0..2 {
        let next = location.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .to_owned();
        location = no_follow.get(&next).send().await.unwrap();
    }
    let back = url::Url::parse(location.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    let q: HashMap<_, _> = back.query_pairs().into_owned().collect();
    assert_eq!(q["error"], "access_denied");
    assert!(
        q.get("error_description")
            .is_some_and(|why| why.contains("username") && why.contains("administrator")),
        "{back}"
    );
}

#[tokio::test]
async fn a_flood_from_one_ipv6_network_does_not_stop_a_sign_in_under_way() {
    let Some(env) = env().await else { return };
    let flooding = format!("flood{}", uuid::Uuid::new_v4().simple());
    env.set_user("alice");
    let url = format!(
        "{}/.p2/core/v1/auth/authorize?response_type=code&state=xyz\
         &redirect_uri=http://127.0.0.1:59999/callback&code_challenge={}\
         &code_challenge_method=S256",
        env.url,
        pkce::challenge_s256(&pkce::verifier_from_random(&[3; 32]))
    );
    harmony_server::tls::install_crypto_provider();
    let no_follow = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let mut location = no_follow.get(&url).send().await.unwrap();
    assert_eq!(location.status(), 303);

    // 200 networks of size /64 in one /48, each using up its own limit.
    let mut flood = tokio::task::JoinSet::new();
    for net in 0..200 {
        let (http, url, flooding) = (no_follow.clone(), url.clone(), flooding.clone());
        flood.spawn(async move {
            let url = url.replace("state=xyz", &format!("state={flooding}"));
            let address = format!("2001:db8:77:{net:x}::1");
            let mut started = 0;
            for _ in 0..60 {
                let request = http.get(&url).header("x-forwarded-for", &address);
                started += u32::from(request.send().await.unwrap().status() == 303);
            }
            started
        });
    }
    let started: u32 = flood.join_all().await.into_iter().sum();
    harmony_server::repo::sweep_expired(&env.pool)
        .await
        .unwrap();

    for _ in 0..2 {
        let next = location.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .to_owned();
        location = no_follow.get(&next).send().await.unwrap();
    }
    sqlx::query("DELETE FROM login_attempts WHERE client_state = $1")
        .bind(&flooding)
        .execute(&env.pool)
        .await
        .unwrap();
    assert_eq!(location.status(), 303, "the sign-in completes");
    let back = url::Url::parse(location.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    assert!(back.query_pairs().any(|(k, _)| k == "code"), "{back}");
    assert!(started <= 600, "{started} of the flood were let in");
}

/// Starts a login by hand and returns the HS code and the client's secrets.
async fn manual_code(env: &Env) -> (String, String, String) {
    let verifier = pkce::verifier_from_random(&[9; 32]);
    let redirect = "http://127.0.0.1:59999/callback";
    let url = format!(
        "{}/.p2/core/v1/auth/authorize?response_type=code&redirect_uri={redirect}&state=xyz\
         &code_challenge={}&code_challenge_method=S256",
        env.url,
        pkce::challenge_s256(&verifier)
    );
    harmony_server::tls::install_crypto_provider();
    let no_follow = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let mut location = no_follow.get(&url).send().await.unwrap();
    assert_eq!(location.status(), 303);
    // server -> IdP -> server callback -> client redirect
    for _ in 0..2 {
        let next = location.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .to_owned();
        location = no_follow.get(&next).send().await.unwrap();
    }
    let back = url::Url::parse(location.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    assert!(back.as_str().starts_with(redirect));
    let q: HashMap<_, _> = back.query_pairs().into_owned().collect();
    assert_eq!(q["state"], "xyz");
    (q["code"].clone(), verifier, redirect.to_owned())
}

async fn redeem(env: &Env, code: &str, verifier: &str, redirect: &str) -> reqwest::Response {
    env.http
        .post(format!("{}/.p2/core/v1/auth/token", env.url))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn the_token_endpoint_enforces_pkce_and_single_use() {
    let Some(env) = env().await else { return };
    env.set_user("alice");
    let (code, verifier, redirect) = manual_code(&env).await;
    let wrong = pkce::verifier_from_random(&[1; 32]);
    assert_eq!(redeem(&env, &code, &wrong, &redirect).await.status(), 400);
    assert_eq!(
        redeem(&env, &code, &verifier, &redirect).await.status(),
        400,
        "a failed attempt burns the code"
    );

    let (code, verifier, redirect) = manual_code(&env).await;
    let other = "http://127.0.0.1:59998/callback";
    assert_eq!(redeem(&env, &code, &verifier, other).await.status(), 400);

    let (code, verifier, redirect2) = manual_code(&env).await;
    let ok = redeem(&env, &code, &verifier, &redirect2).await;
    assert_eq!(ok.status(), 200);
    assert_eq!(ok.headers()[header::CACHE_CONTROL], "no-store");
    let body: Value = ok.json().await.unwrap();
    assert_eq!(body["token_type"], "Bearer");
    assert!(body.get("id_token").is_none() && !body.to_string().contains("idp-access"));
    let hsat = Hsat::new(body["access_token"].as_str().unwrap());
    assert!(env.sessions(&hsat).list().await.is_ok());
    // Replaying the code is refused and revokes the session it created.
    assert_eq!(
        redeem(&env, &code, &verifier, &redirect2).await.status(),
        400
    );
    assert!(env.sessions(&hsat).list().await.is_err());
    let _ = redirect;
}

#[tokio::test]
async fn a_replayed_code_also_ends_what_the_session_set_up() {
    let Some(env) = env().await else { return };
    env.set_user("alice");
    let (code, verifier, redirect) = manual_code(&env).await;
    assert_eq!(
        redeem(&env, &code, &verifier, &redirect).await.status(),
        200
    );
    // As after `/idcert/generate` and the device joining chat.
    let fid: String = sqlx::query_scalar(
        "UPDATE sessions SET session_id = 'laptop', \
         id_cert_expires_at = now() + interval '1 day' WHERE oidc_iss = $1 RETURNING actor_fid",
    )
    .bind(&env.idp.base)
    .fetch_one(&env.pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO chat_devices (fid, session_id, last_seen, created_at) VALUES ($1, 'laptop', 0, 0) \
         ON CONFLICT (fid, session_id) DO UPDATE SET retired = false")
        .bind(&fid)
        .execute(&env.pool)
        .await
        .unwrap();
    assert_eq!(
        redeem(&env, &code, &verifier, &redirect).await.status(),
        400
    );
    let retired: bool = sqlx::query_scalar(
        "SELECT retired FROM chat_devices WHERE fid = $1 AND session_id = 'laptop'",
    )
    .bind(&fid)
    .fetch_one(&env.pool)
    .await
    .unwrap();
    assert!(retired);
}

#[tokio::test]
async fn authorize_rejects_bad_requests_without_redirecting() {
    let Some(env) = env().await else { return };
    harmony_server::tls::install_crypto_provider();
    let no_follow = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let challenge = pkce::challenge_s256(&pkce::verifier_from_random(&[3; 32]));
    let good = |redirect: &str, method: &str| {
        format!(
            "{}/.p2/core/v1/auth/authorize?response_type=code&redirect_uri={redirect}\
             &code_challenge={challenge}&code_challenge_method={method}",
            env.url
        )
    };
    for url in [
        good("https://evil.example/callback", "S256"),
        good("http://localhost:5000/callback", "S256"),
        good("http://127.0.0.1:5000/callback", "plain"),
        good("http://127.0.0.1:5000/callback?x=1", "S256"),
        format!(
            "{}/.p2/core/v1/auth/authorize?response_type=token&redirect_uri=http://127.0.0.1:5000/callback",
            env.url
        ),
    ] {
        let response = no_follow.get(&url).send().await.unwrap();
        assert_eq!(response.status(), 422, "{url}");
        assert!(response.headers().get(header::LOCATION).is_none());
    }
    // The web client's own callback is accepted.
    let web = good(&format!("{}/auth/callback", env.url), "S256");
    assert_eq!(no_follow.get(&web).send().await.unwrap().status(), 303);
}

#[tokio::test]
async fn the_callback_rejects_unknown_and_replayed_state() {
    let Some(env) = env().await else { return };
    let url = format!(
        "{}/.p2/core/v1/auth/oidc/callback?code=x&state=unknown",
        env.url
    );
    let client = env.http.get(&url).send().await.unwrap();
    assert_eq!(client.status(), 400);
    assert_eq!(
        client.headers()[header::CONTENT_TYPE],
        "application/problem+json"
    );
    let page = in_a_browser(&env.http, &url).await;
    assert_expired(page).await;
}

#[tokio::test]
async fn a_callback_that_is_opened_twice_is_answered_the_same() {
    let Some(env) = env().await else { return };
    let (hsat, _) = env.login("twice").await.unwrap();
    let started: Value = env
        .http
        .post(format!("{}/.p2/core/v1/auth/step-up", env.url))
        .bearer_auth(hsat.expose())
        .json(&json!({ "nonce": challenge(&env, &hsat).await, "redirect_uri": CLIENT_REDIRECT }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let http = stepping_browser();
    let to = |response: reqwest::Response| {
        assert_eq!(response.status(), 303);
        response.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .to_owned()
    };
    let callback = to(http
        .get(started["authorize_url"].as_str().unwrap())
        .send()
        .await
        .unwrap());
    let (first, second) = tokio::join!(
        in_a_browser(&http, &callback),
        in_a_browser(&http, &callback)
    );
    let first = to(first);
    assert!(first.contains("id_token="), "{first}");
    assert_eq!(to(second), first);
    assert_eq!(to(in_a_browser(&http, &callback).await), first);

    // Knowing the state alone gets nothing.
    let mut other = url::Url::parse(&callback).unwrap();
    let state = other
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    other
        .query_pairs_mut()
        .clear()
        .extend_pairs([("code", "another"), ("state", &state)]);
    assert_expired(in_a_browser(&http, other.as_str()).await).await;
}

fn logout_token(env: &Env, claims: &Value) -> String {
    let mut base = json!({
        "iss": env.idp.base, "aud": CLIENT_ID, "iat": unix_now(),
        "jti": Uuid::new_v4().to_string(),
        "events": { idtoken::BACKCHANNEL_LOGOUT_EVENT: {} }
    });
    for (k, v) in claims.as_object().unwrap() {
        base[k] = v.clone();
    }
    keys::sign(&base)
}

async fn post_logout(env: &Env, token: &str) -> reqwest::Response {
    env.http
        .post(format!(
            "{}/.p2/core/v1/auth/oidc/backchannel-logout",
            env.url
        ))
        .form(&[("logout_token", token)])
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn backchannel_logout_revokes_the_matching_sessions() {
    let Some(env) = env().await else { return };
    env.set_user("alice");
    let (h1, _) = env.login("one").await.unwrap();
    let (h2, _) = env.login("two").await.unwrap();
    let sid1: String = sqlx::query_scalar("SELECT oidc_sid FROM sessions WHERE token_hash = $1")
        .bind(harmony_server::auth::hash_secret(h1.expose()))
        .fetch_one(&env.pool)
        .await
        .unwrap();

    // A forged token is refused.
    let forged = keys::sign_raw(
        "key-b",
        Some("key-a"),
        &json!({
            "iss": env.idp.base, "aud": CLIENT_ID, "iat": unix_now(), "jti": "f",
            "sid": sid1, "events": { idtoken::BACKCHANNEL_LOGOUT_EVENT: {} }
        }),
    );
    assert_eq!(post_logout(&env, &forged).await.status(), 400);
    assert!(env.sessions(&h1).list().await.is_ok());

    let token = logout_token(&env, &json!({ "sid": sid1 }));
    let ok = post_logout(&env, &token).await;
    assert_eq!(ok.status(), 200);
    assert_eq!(ok.headers()[header::CACHE_CONTROL], "no-store");
    assert!(
        env.sessions(&h1).list().await.is_err(),
        "session of that sid is gone"
    );
    assert!(
        env.sessions(&h2).list().await.is_ok(),
        "other sessions stay"
    );
    assert_eq!(
        post_logout(&env, &token).await.status(),
        400,
        "replay of the jti"
    );

    // Without a sid, all sessions of the subject end.
    let all = logout_token(&env, &json!({ "sub": "alice" }));
    assert_eq!(post_logout(&env, &all).await.status(), 200);
    assert!(env.sessions(&h2).list().await.is_err());

    // A token without the logout event, or with a nonce, is refused.
    let no_event = logout_token(&env, &json!({ "sub": "alice", "events": {} }));
    assert_eq!(post_logout(&env, &no_event).await.status(), 400);
    let with_nonce = logout_token(&env, &json!({ "sub": "alice", "nonce": "n" }));
    assert_eq!(post_logout(&env, &with_nonce).await.status(), 400);
}

#[tokio::test]
async fn a_logout_that_failed_can_be_tried_again() {
    let Some(env) = env().await else { return };
    env.set_user("alice");
    let (hsat, _) = env.login("one").await.unwrap();
    // Other tests share the database: only this test's IdP, under a name of its own.
    let name = format!("fail_revoke_{}", Uuid::new_v4().simple());
    sqlx::raw_sql(&format!(
        "CREATE FUNCTION {name}() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION 'no'; END $$; \
         CREATE TRIGGER {name} BEFORE UPDATE OF revoked_at ON sessions \
         FOR EACH ROW WHEN (OLD.oidc_iss = '{}') EXECUTE FUNCTION {name}()",
        env.idp.base
    ))
    .execute(&env.pool)
    .await
    .unwrap();
    let token = logout_token(&env, &json!({ "sub": "alice" }));
    assert_eq!(post_logout(&env, &token).await.status(), 500);
    sqlx::raw_sql(&format!(
        "DROP TRIGGER {name} ON sessions; DROP FUNCTION {name}()"
    ))
    .execute(&env.pool)
    .await
    .unwrap();
    assert_eq!(post_logout(&env, &token).await.status(), 200);
    assert!(env.sessions(&hsat).list().await.is_err());
}

#[tokio::test]
async fn the_gateway_authenticator_accepts_only_active_sessions() {
    let Some(env) = env().await else { return };
    env.set_user("bob");
    let (hsat, session) = env.login("gw").await.unwrap();
    let auth = HsatAuthenticator::new(env.pool.clone(), Arc::clone(&env.state.auth));
    assert_eq!(
        auth.authenticate(hsat.expose()).await,
        Err(AuthError::Invalid),
        "a pending session has no session ID yet"
    );
    let id: Uuid = session.id.parse().unwrap();
    let far = unix_now() + 3600;
    assert!(
        env.repo()
            .consume_initial_allowance(id, "dev1", 5, far)
            .await
            .unwrap()
    );
    let key = auth.authenticate(hsat.expose()).await.unwrap();
    assert_eq!(key.fid.to_string(), "bob@example.org");
    assert_eq!(key.session.to_string(), "dev1");
    assert_eq!(
        auth.authenticate("hsat_nope").await,
        Err(AuthError::Invalid)
    );
    env.sessions(&hsat).logout().await.unwrap();
    assert_eq!(
        auth.authenticate(hsat.expose()).await,
        Err(AuthError::Invalid)
    );
}

#[tokio::test]
async fn ending_a_session_retires_its_chat_device() {
    let Some(env) = env().await else { return };
    env.set_user("dora");
    let (hsat, session) = env.login("chat").await.unwrap();
    let id: Uuid = session.id.parse().unwrap();
    assert!(
        env.repo()
            .consume_initial_allowance(id, "devchat", 5, unix_now() + 3600)
            .await
            .unwrap()
    );
    sqlx::query(
        "INSERT INTO chat_devices (fid, session_id, last_seen, created_at) \
         VALUES ('dora@example.org', 'devchat', 1, 1) ON CONFLICT DO NOTHING",
    )
    .execute(&env.pool)
    .await
    .unwrap();
    let retired = || async {
        sqlx::query_scalar::<_, bool>(
            "SELECT retired FROM chat_devices WHERE fid = 'dora@example.org' AND session_id = 'devchat'",
        )
        .fetch_one(&env.pool)
        .await
        .unwrap()
    };
    assert!(!retired().await);
    env.sessions(&hsat).logout().await.unwrap();
    assert!(
        retired().await,
        "the logout leaves the chat device in its groups"
    );
}

fn solution(env: &Env, sub: &str, nonce: &str, auth_age: u64) -> String {
    let now = unix_now();
    keys::sign(&json!({
        "iss": env.idp.base, "aud": CLIENT_ID, "sub": sub, "nonce": nonce,
        "iat": now, "exp": now + 300, "auth_time": now - auth_age
    }))
}

async fn sensitive(env: &Env, hsat: &Hsat, proof: Option<&str>) -> reqwest::Response {
    let mut request = env
        .http
        .post(format!("{}/.p2/test/v1/sensitive", env.url))
        .bearer_auth(hsat.expose());
    if let Some(proof) = proof {
        request = request.header("X-P2-Sensitive-Solution", proof);
    }
    request.send().await.unwrap()
}

async fn challenge(env: &Env, hsat: &Hsat) -> String {
    let response = sensitive(env, hsat, None).await;
    assert_eq!(response.status(), 401);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["type"], "sensitive_action_required");
    assert_eq!(body["max_auth_age"], 120);
    let nonce = body["nonce"].as_str().unwrap().to_owned();
    assert!(harmony_core::auth::SensitiveChallenge::nonce_is_valid(
        &nonce
    ));
    nonce
}

#[tokio::test]
async fn sensitive_actions_need_a_fresh_proof_bound_to_a_nonce() {
    let Some(env) = env().await else { return };
    env.set_user("alice");
    let (hsat, _) = env.login("sensitive").await.unwrap();
    let (other, _) = env.login("other session").await.unwrap();

    let nonce = challenge(&env, &hsat).await;
    assert_ne!(nonce, challenge(&env, &hsat).await, "unique per challenge");

    // Wrong identity, stale authentication, wrong nonce, foreign session.
    let bad = [
        solution(&env, "bob", &nonce, 0),
        solution(&env, "alice", &nonce, 121),
        solution(&env, "alice", &"x".repeat(43), 0),
        "not-a-jwt".to_owned(),
    ];
    for proof in &bad {
        assert_eq!(sensitive(&env, &hsat, Some(proof)).await.status(), 403);
    }
    assert_eq!(
        sensitive(&env, &other, Some(&solution(&env, "alice", &nonce, 0)))
            .await
            .status(),
        403,
        "a nonce is bound to the session it was issued to"
    );
    let no_aud = keys::sign(&json!({
        "iss": env.idp.base, "aud": ["harmony", "other"], "sub": "alice", "nonce": nonce,
        "iat": unix_now(), "exp": unix_now() + 300, "auth_time": unix_now()
    }));
    assert_eq!(sensitive(&env, &hsat, Some(&no_aud)).await.status(), 403);

    // The right proof works once.
    let good = solution(&env, "alice", &nonce, 5);
    let ok = sensitive(&env, &hsat, Some(&good)).await;
    assert_eq!(ok.status(), 200);
    assert_eq!(
        ok.json::<Value>().await.unwrap()["actor"],
        "alice@example.org"
    );
    assert_eq!(
        sensitive(&env, &hsat, Some(&good)).await.status(),
        403,
        "single use"
    );

    // Without an HSAT there is no challenge, only 401.
    let anonymous = env
        .http
        .post(format!("{}/.p2/test/v1/sensitive", env.url))
        .send()
        .await
        .unwrap();
    assert_eq!(anonymous.status(), 401);
    assert!(
        anonymous
            .json::<Value>()
            .await
            .unwrap()
            .get("nonce")
            .is_none()
    );
}

/// A prompt that plays the browser: it follows the URL (`IdP`, server callback, loopback page).
fn browser_prompt(opened: &Arc<Mutex<Vec<String>>>) -> harmony_client::login::StepUpPrompt {
    let opened = Arc::clone(opened);
    harmony_client::login::StepUpPrompt::new(
        move |url| {
            opened.lock().unwrap().push(url.to_owned());
            let url = url.to_owned();
            tokio::spawn(async move {
                let _ = browser().get(&url).send().await;
            });
        },
        Duration::from_secs(20),
    )
}

async fn sensitive_with_step_up(
    env: &Env,
    hsat: &Hsat,
    prompt: &harmony_client::login::StepUpPrompt,
) -> Result<(u16, Vec<u8>), LoginError> {
    let url = format!("{}/.p2/test/v1/sensitive", env.url);
    harmony_client::login::run_sensitive(&env.http, &env.url, hsat, prompt, |proof| {
        let mut request = env.http.post(&url).bearer_auth(hsat.expose());
        if let Some(proof) = proof {
            request = request.header("X-P2-Sensitive-Solution", proof);
        }
        async move {
            let response = request.send().await?;
            Ok((response.status().as_u16(), response.bytes().await?.to_vec()))
        }
    })
    .await
}

#[tokio::test]
async fn the_client_runs_the_step_up_in_the_browser_and_repeats_the_request() {
    let Some(env) = env().await else { return };
    env.set_user("alice");
    let (hsat, _) = env.login("step-up").await.unwrap();
    let opened = Arc::new(Mutex::new(Vec::new()));
    let (status, body) = sensitive_with_step_up(&env, &hsat, &browser_prompt(&opened))
        .await
        .unwrap();
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["actor"],
        "alice@example.org"
    );
    assert_eq!(opened.lock().unwrap().len(), 1, "the user confirmed once");

    // The IdP was asked the way core 6.6.2 says: fresh login, the challenge's nonce, the server's callback.
    let idp_request = env
        .idp
        .inner
        .lock()
        .unwrap()
        .requests
        .last()
        .unwrap()
        .clone();
    assert_eq!(idp_request["prompt"], "login");
    assert_eq!(idp_request["max_age"], "0");
    assert_eq!(idp_request["scope"], "openid");
    assert!(harmony_core::auth::SensitiveChallenge::nonce_is_valid(
        &idp_request["nonce"]
    ));
    assert_eq!(
        idp_request["redirect_uri"],
        format!("{}/.p2/core/v1/auth/oidc/callback", env.url)
    );
}

#[tokio::test]
async fn a_step_up_that_the_user_cancels_ends_with_a_denial_and_nothing_runs() {
    let Some(env) = env().await else { return };
    env.set_user("alice");
    let (hsat, _) = env.login("cancel").await.unwrap();
    // The browser reports the IdP's refusal to the loopback listener.
    let prompt = harmony_client::login::StepUpPrompt::new(
        |url| {
            let url = url::Url::parse(url).unwrap();
            // What the IdP does when the user cancels: back to the server's callback with an error.
            let idp_state = url
                .query_pairs()
                .find(|(k, _)| k == "state")
                .map(|(_, v)| v.into_owned())
                .unwrap();
            let callback = url
                .query_pairs()
                .find(|(k, _)| k == "redirect_uri")
                .map(|(_, v)| v.into_owned())
                .unwrap();
            tokio::spawn(async move {
                let _ = browser()
                    .get(format!("{callback}?error=access_denied&state={idp_state}"))
                    .send()
                    .await;
            });
        },
        Duration::from_secs(20),
    );
    let err = sensitive_with_step_up(&env, &hsat, &prompt)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, LoginError::Denied(e) if e == "access_denied"),
        "{err}"
    );
}

#[tokio::test]
async fn the_step_up_route_needs_a_session_and_checks_its_input() {
    let Some(env) = env().await else { return };
    env.set_user("alice");
    let (hsat, _) = env.login("route").await.unwrap();
    let url = format!("{}/.p2/core/v1/auth/step-up", env.url);
    let body = |nonce: &str, redirect: &str| json!({ "nonce": nonce, "redirect_uri": redirect, "state": "s" });
    let anonymous = env
        .http
        .post(&url)
        .json(&body(&"n".repeat(43), "http://127.0.0.1:40000/callback"))
        .send()
        .await
        .unwrap();
    assert_eq!(anonymous.status(), 401);
    for bad in [
        body("short", "http://127.0.0.1:40000/callback"),
        body(&"n".repeat(43), "https://evil.example/callback"),
        body(&"n".repeat(43), "http://localhost:40000/callback"),
    ] {
        let response = env
            .http
            .post(&url)
            .bearer_auth(hsat.expose())
            .json(&bad)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 422, "{bad}");
    }
}

#[tokio::test]
async fn a_deactivated_actor_cannot_log_in_and_loses_its_sessions() {
    let Some(env) = env().await else { return };
    env.set_user("dora");
    let (hsat, session) = env.login("before").await.unwrap();
    let api = env.sessions(&hsat);
    assert!(api.list().await.is_ok());
    let id: Uuid = session.id.parse().unwrap();
    assert!(
        env.repo()
            .consume_initial_allowance(id, "dev9", 9, unix_now() + 3600)
            .await
            .unwrap()
    );
    let auth = HsatAuthenticator::new(env.pool.clone(), Arc::clone(&env.state.auth));
    assert!(auth.authenticate(hsat.expose()).await.is_ok());

    // SCIM deactivates the actor: the existing HSAT stops working everywhere,
    // and a new login is refused.
    env.actors.deactivated.lock().unwrap().push("dora".into());
    assert!(matches!(
        api.list().await,
        Err(LoginError::Server { status: 401, .. })
    ));
    assert_eq!(
        auth.authenticate(hsat.expose()).await,
        Err(AuthError::Invalid)
    );
    let denied = env.login("after").await.unwrap_err();
    assert!(
        matches!(&denied, LoginError::Denied(e) if e == "access_denied"),
        "{denied:?}"
    );
    env.actors.deactivated.lock().unwrap().clear();
}

// ---------------------------------------------------------------- nobody without a passkey

impl Env {
    fn set_passkeys(&self, count: Option<usize>) {
        self.idp.inner.lock().unwrap().passkeys = count;
    }

    /// How long the login attempt behind this `IdP` URL still waits.
    async fn seconds_left(&self, idp_url: &url::Url) -> i64 {
        let (_, state) = idp_url
            .query_pairs()
            .find(|(name, _)| name == "state")
            .unwrap();
        sqlx::query_scalar(
            "SELECT EXTRACT(EPOCH FROM expires_at - now())::bigint FROM login_attempts \
             WHERE state_hash = $1",
        )
        .bind(harmony_server::auth::hash_secret(&state))
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    /// Pending or active sessions that were started with this client hint.
    async fn sessions_with_hint(&self, hint: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM sessions WHERE client_hint = $1")
            .bind(hint)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
}

/// A browser that shows every redirect instead of following it.
fn stepping_browser() -> reqwest::Client {
    harmony_server::tls::install_crypto_provider();
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// Follows redirects from `url` until the server answers with a page or sends the browser back
/// to the client.
async fn until_stopped(url: String) -> reqwest::Response {
    let http = stepping_browser();
    let mut response = http.get(url).send().await.unwrap();
    while let Some(next) = response.headers().get(header::LOCATION) {
        let next = next.to_str().unwrap().to_owned();
        if next.starts_with(CLIENT_REDIRECT) {
            break;
        }
        response = http.get(next).send().await.unwrap();
    }
    response
}

const CLIENT_REDIRECT: &str = "http://127.0.0.1:59999/callback";

/// Signs in as far as the server lets the browser get, as a client with this `state` and hint.
async fn sign_in(env: &Env, client_state: &str, hint: &str) -> (reqwest::Response, String) {
    let verifier = pkce::verifier_from_random(&[11; 32]);
    let mut url = url::Url::parse(&format!("{}/.p2/core/v1/auth/authorize", env.url)).unwrap();
    url.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("redirect_uri", CLIENT_REDIRECT),
        ("state", client_state),
        ("client_hint", hint),
        ("code_challenge", &pkce::challenge_s256(&verifier)),
        ("code_challenge_method", "S256"),
    ]);
    (until_stopped(url.into()).await, verifier)
}

/// The client got a code for this `state` which its verifier redeems.
async fn assert_signed_in(env: &Env, response: reqwest::Response, state: &str, verifier: &str) {
    let back = url::Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    let q: HashMap<_, _> = back.query_pairs().into_owned().collect();
    assert_eq!(q["state"], state);
    let token = redeem(env, &q["code"], verifier, CLIENT_REDIRECT).await;
    assert_eq!(token.status(), 200);
}

/// The target of the page's link with this text.
fn link(page: &str, text: &str) -> String {
    let before = &page[..page.find(&format!(">{text}</a>")).expect(text)];
    let tag = &before[before.rfind("<a ").unwrap()..];
    let from = tag.find("href=\"").unwrap() + 6;
    let to = from + tag[from..].find('"').unwrap();
    tag[from..to].replace("&amp;", "&")
}

fn unique_hint() -> String {
    format!("passkey-{}", Uuid::new_v4().simple())
}

#[tokio::test]
async fn without_a_passkey_a_sign_in_waits_until_there_is_one() {
    let Some(env) = env_with(true).await else {
        return;
    };
    env.set_passkeys(Some(0));
    let (state, hint) = ("\"><script>alert(1)</script>&x='y", unique_hint());
    let (response, verifier) = sign_in(&env, state, &hint).await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/html; charset=utf-8"
    );
    // The page has an address of its own, which says nothing about the client, and a reload
    // shows it again.
    let address = response.url().clone();
    assert_eq!(address.path(), "/.p2/core/v1/auth/add-passkey");
    assert!(!address.as_str().contains("alert"), "{address}");
    let page = response.text().await.unwrap();
    let reloaded = stepping_browser()
        .get(address.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(reloaded.status(), 200);
    assert_eq!(reloaded.text().await.unwrap(), page);
    let mut unknown = address;
    unknown.set_query(Some("state=nothing"));
    assert_expired(in_a_browser(&stepping_browser(), unknown.as_str()).await).await;
    assert!(page.contains("<h1>Add a passkey</h1>"), "{page}");
    // Making a passkey takes a while: this attempt waits half an hour.
    let waiting = url::Url::parse(&link(&page, "Continue")).unwrap();
    let seconds = env.seconds_left(&waiting).await;
    assert!((1700..=1800).contains(&seconds), "{seconds}");
    assert!(!page.contains("<script"), "{page}");
    assert_eq!(env.sessions_with_hint(&hint).await, 0);
    assert_eq!(
        link(&page, "Add a passkey"),
        format!("{}/.p2/core/v1/auth/passkeys", env.url)
    );
    assert!(
        page.contains("target=\"_blank\" rel=\"noopener\""),
        "{page}"
    );

    // Still none: the same page again.
    let again = until_stopped(link(&page, "Continue")).await;
    assert_eq!(again.status(), 200);
    let page = again.text().await.unwrap();
    assert_eq!(env.sessions_with_hint(&hint).await, 0);

    let next = url::Url::parse(&link(&page, "Continue")).unwrap();
    assert!(next.as_str().starts_with(&env.idp.base), "{next}");
    assert!(!next.query_pairs().any(|(name, _)| name == "prompt"));
    env.set_passkeys(Some(1));
    let done = until_stopped(next.into()).await;
    assert_signed_in(&env, done, state, &verifier).await;
    assert_eq!(env.sessions_with_hint(&hint).await, 1);
}

#[tokio::test]
async fn a_sign_in_goes_through_when_the_passkeys_cannot_be_asked_for_or_need_not_be() {
    for (bundled, extra, passkeys) in [
        // One passkey.
        (true, &[][..], Some(1)),
        // Pocket ID fails.
        (true, &[][..], None),
        // Switched off.
        (true, &[("HARMONY_REQUIRE_PASSKEY", "false")][..], Some(0)),
        // Another login service, with a bundled Pocket ID configured beside it.
        (
            true,
            &[("HARMONY_POCKET_ID_PUBLIC_URL", "http://id.example.org")][..],
            Some(0),
        ),
    ] {
        let Some(env) = env_configured(bundled, extra).await else {
            return;
        };
        env.set_passkeys(passkeys);
        let hint = unique_hint();
        let (response, verifier) = sign_in(&env, "xyz", &hint).await;
        assert_eq!(response.status(), 303, "{extra:?} {passkeys:?}");
        assert_signed_in(&env, response, "xyz", &verifier).await;
    }
}

#[tokio::test]
async fn a_step_up_does_not_ask_for_passkeys() {
    let Some(env) = env_with(true).await else {
        return;
    };
    let (hsat, _) = env.login("laptop").await.unwrap();
    env.set_passkeys(Some(0));
    let opened = Arc::new(Mutex::new(Vec::new()));
    let (status, _) = sensitive_with_step_up(&env, &hsat, &browser_prompt(&opened))
        .await
        .unwrap();
    assert_eq!(status, 200);
    assert_eq!(opened.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn the_client_is_told_when_a_passkey_is_needed_and_missing() {
    for (extra, required) in [
        (&[][..], true),
        (&[("HARMONY_REQUIRE_PASSKEY", "false")][..], false),
        // Another login service than the bundled Pocket ID.
        (
            &[("HARMONY_POCKET_ID_PUBLIC_URL", "http://id.example.org")][..],
            false,
        ),
    ] {
        let Some(env) = env_configured(true, extra).await else {
            return;
        };
        let (hsat, _) = env.login("laptop").await.unwrap();
        let account = AccountClient::new(env.http.clone(), &env.url, hsat).unwrap();
        assert!(!account.needs_passkey().await.unwrap(), "{extra:?}");
        env.set_passkeys(Some(0));
        assert_eq!(
            account.needs_passkey().await.unwrap(),
            required,
            "{extra:?}"
        );
    }
}

/// `url` as a browser asks for it.
async fn in_a_browser(http: &reqwest::Client, url: &str) -> reqwest::Response {
    http.get(url)
        .header(header::ACCEPT, "text/html,application/xhtml+xml,*/*;q=0.8")
        .send()
        .await
        .unwrap()
}

async fn assert_expired(response: reqwest::Response) {
    assert_eq!(response.status(), 400);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/html; charset=utf-8"
    );
    let page = response.text().await.unwrap();
    assert!(page.contains("<h1>This sign-in has expired</h1>"), "{page}");
    assert!(
        page.contains("Go back to the app and sign in again."),
        "{page}"
    );
}

#[tokio::test]
async fn an_ordinary_sign_in_waits_ten_minutes_and_a_step_up_has_no_passkey_page() {
    let Some(env) = env_with(true).await else {
        return;
    };
    let (hsat, _) = env.login("laptop").await.unwrap();
    let url = format!(
        "{}/.p2/core/v1/auth/authorize?response_type=code&redirect_uri={CLIENT_REDIRECT}\
         &code_challenge={}&code_challenge_method=S256",
        env.url,
        pkce::challenge_s256(&pkce::verifier_from_random(&[13; 32]))
    );
    let response = stepping_browser().get(url).send().await.unwrap();
    let to_idp = url::Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    let seconds = env.seconds_left(&to_idp).await;
    assert!((500..=600).contains(&seconds), "{seconds}");

    let started: Value = env
        .http
        .post(format!("{}/.p2/core/v1/auth/step-up", env.url))
        .bearer_auth(hsat.expose())
        .json(&json!({ "nonce": challenge(&env, &hsat).await, "redirect_uri": CLIENT_REDIRECT }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let step_up = url::Url::parse(started["authorize_url"].as_str().unwrap()).unwrap();
    let (_, state) = step_up
        .query_pairs()
        .find(|(name, _)| name == "state")
        .unwrap();
    let page = format!("{}/.p2/core/v1/auth/add-passkey?state={state}", env.url);
    assert_expired(in_a_browser(&stepping_browser(), &page).await).await;
}
