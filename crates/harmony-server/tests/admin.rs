// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! User administration and account self-service (`/.p2/harmony-admin/v0`) against a fake
//! Pocket ID and the real database. Runs only when `HARMONY_TEST_DATABASE_URL` points at a
//! disposable Postgres.

#![allow(clippy::assert_is_empty, clippy::await_holding_lock)]

#[path = "fixtures/idp_keys.rs"]
mod keys;

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{delete, get, post},
};
use harmony_core::fid::Fid;
use harmony_server::{
    ApiError, AppState, Config,
    auth::{ActorLookup, IdpSettings, hash_secret, new_hsat, unix_now},
    gateway::BoxFuture,
    idp::pocket_id::{OidcEndpoints, PgStore, ServerAdmin, Store as _},
    repo::sessions::{NewCode, NewSession, SessionRepo},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::net::TcpListener;
use uuid::Uuid;

const API_KEY: &str = "fake-pocket-key";
const BASE: &str = "/.p2/harmony-admin/v0";

// ---------------------------------------------------------------- fake Pocket ID

#[derive(Default)]
struct Pocket {
    users: Vec<Value>,
    passkeys: HashMap<String, Vec<Value>>,
    signup_tokens: Vec<Value>,
    settings: HashMap<String, String>,
    syncs: usize,
    next: u32,
    deleted: Vec<String>,
    redeemed: Vec<String>,
    /// The passkey list answers with an error.
    passkeys_broken: bool,
}

type Shared = Arc<Mutex<Pocket>>;

fn keyed(headers: &HeaderMap) -> Result<(), StatusCode> {
    if headers.get("x-api-key").and_then(|v| v.to_str().ok()) == Some(API_KEY) {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

fn not_found() -> (StatusCode, Json<Value>) {
    (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" })))
}

async fn list_users(
    State(p): State<Shared>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<Value>, StatusCode> {
    keyed(&headers)?;
    let p = p.lock().unwrap();
    let search = q.get("search").cloned().unwrap_or_default().to_lowercase();
    let data: Vec<Value> = p
        .users
        .iter()
        .filter(|u| {
            search.is_empty()
                || u["username"]
                    .as_str()
                    .unwrap()
                    .to_lowercase()
                    .contains(&search)
                || u["email"]
                    .as_str()
                    .unwrap_or("")
                    .to_lowercase()
                    .contains(&search)
        })
        .cloned()
        .collect();
    Ok(Json(json!({ "data": data, "pagination": {
        "totalItems": data.len(), "currentPage": 1, "totalPages": 1, "itemsPerPage": 25 } })))
}

async fn create_user(
    State(p): State<Shared>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    keyed(&headers).map_err(|c| (c, Json(json!({}))))?;
    let mut p = p.lock().unwrap();
    if p.users.iter().any(|u| u["username"] == body["username"]) {
        return Err((
            StatusCode::CONFLICT,
            Json(json!({ "error": "Username is already in use" })),
        ));
    }
    p.next += 1;
    let mut user = body;
    user["id"] = json!(format!("pid-{}", p.next));
    user["disabled"] = json!(false);
    p.users.push(user.clone());
    Ok((StatusCode::CREATED, Json(user)))
}

async fn get_user(
    State(p): State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    keyed(&headers).map_err(|c| (c, Json(json!({}))))?;
    let p = p.lock().unwrap();
    p.users
        .iter()
        .find(|u| u["id"] == id.as_str())
        .cloned()
        .map(Json)
        .ok_or_else(not_found)
}

async fn put_user(
    State(p): State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    keyed(&headers).map_err(|c| (c, Json(json!({}))))?;
    // Slow, so that two changes made at the same moment overlap.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let mut p = p.lock().unwrap();
    let user = p
        .users
        .iter_mut()
        .find(|u| u["id"] == id.as_str())
        .ok_or_else(not_found)?;
    let mut body = body;
    body["id"] = json!(id);
    *user = body.clone();
    Ok(Json(body))
}

async fn delete_user(
    State(p): State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<Value>)> {
    keyed(&headers).map_err(|c| (c, Json(json!({}))))?;
    let mut p = p.lock().unwrap();
    let before = p.users.len();
    p.users.retain(|u| u["id"] != id.as_str());
    if p.users.len() == before {
        return Err(not_found());
    }
    p.deleted.push(id);
    Ok(StatusCode::NO_CONTENT)
}

async fn one_time_token(
    State(p): State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    keyed(&headers).map_err(|c| (c, Json(json!({}))))?;
    let mut p = p.lock().unwrap();
    if !p.users.iter().any(|u| u["id"] == id.as_str()) {
        return Err(not_found());
    }
    p.next += 1;
    let ttl = body["ttl"].as_str().unwrap_or("?");
    Ok((
        StatusCode::CREATED,
        Json(json!({ "token": format!("otp{}-{id}-{ttl}", p.next) })),
    ))
}

async fn list_passkeys(
    State(p): State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, StatusCode> {
    keyed(&headers)?;
    let p = p.lock().unwrap();
    if p.passkeys_broken {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    Ok(Json(json!(
        p.passkeys.get(&id).cloned().unwrap_or_default()
    )))
}

async fn delete_passkey(
    State(p): State<Shared>,
    headers: HeaderMap,
    Path((id, passkey)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, Json<Value>)> {
    keyed(&headers).map_err(|c| (c, Json(json!({}))))?;
    let mut p = p.lock().unwrap();
    let list = p.passkeys.entry(id).or_default();
    let before = list.len();
    list.retain(|k| k["id"] != passkey.as_str());
    if list.len() == before {
        return Err(not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn list_signup_tokens(
    State(p): State<Shared>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    keyed(&headers)?;
    Ok(Json(
        json!({ "data": p.lock().unwrap().signup_tokens.clone() }),
    ))
}

async fn create_signup_token(
    State(p): State<Shared>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<(StatusCode, Json<Value>), StatusCode> {
    keyed(&headers)?;
    let mut p = p.lock().unwrap();
    p.next += 1;
    let token = json!({
        "id": format!("st-{}", p.next), "token": format!("signup{}", p.next),
        "expiresAt": "2030-01-01T00:00:00Z", "usageLimit": body["usageLimit"],
        "usageCount": 0, "ttl": body["ttl"],
    });
    p.signup_tokens.push(token.clone());
    Ok((StatusCode::CREATED, Json(token)))
}

async fn delete_signup_token(
    State(p): State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, StatusCode> {
    keyed(&headers)?;
    p.lock()
        .unwrap()
        .signup_tokens
        .retain(|t| t["id"] != id.as_str());
    Ok(StatusCode::NO_CONTENT)
}

async fn redeem_token(State(p): State<Shared>, Path(token): Path<String>) -> StatusCode {
    p.lock().unwrap().redeemed.push(token);
    StatusCode::OK
}

async fn all_settings(
    State(p): State<Shared>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    keyed(&headers)?;
    let p = p.lock().unwrap();
    let list: Vec<Value> = p
        .settings
        .iter()
        .map(|(k, v)| json!({ "key": k, "value": v, "type": "", "isPublic": false }))
        .collect();
    Ok(Json(json!(list)))
}

async fn put_settings(
    State(p): State<Shared>,
    headers: HeaderMap,
    Json(body): Json<HashMap<String, String>>,
) -> Result<Json<Value>, StatusCode> {
    keyed(&headers)?;
    p.lock().unwrap().settings = body;
    Ok(Json(json!({})))
}

async fn scim_provider(
    State(p): State<Shared>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    keyed(&headers)?;
    let _ = p;
    Ok(Json(json!({ "id": "scim-1" })))
}

async fn scim_sync(State(p): State<Shared>, headers: HeaderMap) -> Result<StatusCode, StatusCode> {
    keyed(&headers)?;
    p.lock().unwrap().syncs += 1;
    Ok(StatusCode::NO_CONTENT)
}

async fn start_pocket() -> (String, Shared) {
    let shared: Shared = Arc::new(Mutex::new(Pocket::default()));
    {
        let mut p = shared.lock().unwrap();
        p.settings = [
            ("allowUserSignups", "withToken"),
            ("emailOneTimeAccessAsUnauthenticatedEnabled", "true"),
            ("smtpHost", ""),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    }
    let app = Router::new()
        .route("/api/users", get(list_users).post(create_user))
        .route(
            "/api/users/{id}",
            get(get_user).put(put_user).delete(delete_user),
        )
        .route(
            "/api/users/{id}/one-time-access-token",
            post(one_time_token),
        )
        .route("/api/one-time-access-token/{token}", post(redeem_token))
        .route("/api/users/{id}/webauthn-credentials", get(list_passkeys))
        .route(
            "/api/users/{id}/webauthn-credentials/{passkey}",
            delete(delete_passkey),
        )
        .route(
            "/api/signup-tokens",
            get(list_signup_tokens).post(create_signup_token),
        )
        .route("/api/signup-tokens/{id}", delete(delete_signup_token))
        .route("/api/application-configuration/all", get(all_settings))
        .route(
            "/api/application-configuration",
            axum::routing::put(put_settings),
        )
        .route(
            "/api/oidc/clients/harmony/scim-service-provider",
            get(scim_provider),
        )
        .route("/api/scim/service-provider/{id}/sync", post(scim_sync))
        .with_state(shared.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, shared)
}

// ---------------------------------------------------------------- the server

/// Every actor named `<sub>@example.org` is known and active.
struct AllActors;

impl ActorLookup for AllActors {
    fn find_by_external_id<'a>(
        &'a self,
        external_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<Fid>, ApiError>> {
        Box::pin(async move { Ok(Some(format!("{external_id}@example.org").parse().unwrap())) })
    }

    fn is_active<'a>(&'a self, _fid: &'a Fid) -> BoxFuture<'a, Result<bool, ApiError>> {
        Box::pin(async { Ok(true) })
    }
}

struct Env {
    url: String,
    idp: String,
    tag: String,
    pool: PgPool,
    pocket: Shared,
    http: reqwest::Client,
}

fn user(id: &str, username: &str, email: &str, is_admin: bool) -> Value {
    json!({
        "id": id, "username": username, "email": email, "emailVerified": true,
        "firstName": username, "lastName": "", "displayName": username,
        "isAdmin": is_admin, "disabled": false, "customClaims": [], "userGroups": [],
    })
}

fn passkey(id: &str, name: &str) -> Value {
    json!({ "id": id, "name": name, "createdAt": "2026-12-01T10:00:00Z" })
}

async fn env() -> Option<Env> {
    env_where(true).await
}

/// [`env`] with the passkey requirement on or off.
async fn env_where(require_passkey: bool) -> Option<Env> {
    let Ok(db) = std::env::var("HARMONY_TEST_DATABASE_URL") else {
        eprintln!("skipped: HARMONY_TEST_DATABASE_URL not set");
        return None;
    };
    harmony_server::tls::install_crypto_provider();
    let pool = harmony_server::db::connect(&db, Duration::from_secs(30), 5)
        .await
        .unwrap();
    harmony_server::db::migrate(&pool).await.unwrap();
    // The IdP only serves its keys; sessions are created straight in the database.
    let idp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idp = format!("http://{}", idp_listener.local_addr().unwrap());
    let idp_app = Router::new().route("/jwks", get(|| async { Json(keys::jwks(&["key-a"])) }));
    tokio::spawn(async move { axum::serve(idp_listener, idp_app).await.unwrap() });
    let (pocket_url, pocket) = start_pocket().await;
    {
        let mut p = pocket.lock().unwrap();
        p.users = vec![
            user("boss", "boss", "boss@example.org", false),
            user("flagged", "flagged", "flagged@example.org", true),
            user("alice", "alice", "alice@example.org", false),
            user("bob", "bob", "bob@example.org", false),
        ];
        p.passkeys.insert(
            "alice".into(),
            vec![passkey("pk-a1", "Laptop"), passkey("pk-a2", "Phone")],
        );
        p.passkeys
            .insert("bob".into(), vec![passkey("pk-b1", "Only one")]);
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let config = Config::from_sources(None, |name| match name {
        "HARMONY_DATABASE_URL" => Some(db.clone()),
        "HARMONY_DOMAIN" => Some("example.org".into()),
        "HARMONY_PUBLIC_URL" => Some(url.clone()),
        "HARMONY_WEB_DIR" => Some("/nonexistent/harmony-web".into()),
        "HARMONY_OIDC_DISCOVERY_URL" => Some(format!("{idp}/.well-known/openid-configuration")),
        "HARMONY_POCKET_ID_URL" => Some(pocket_url.clone()),
        "HARMONY_POCKET_ID_PUBLIC_URL" => Some("http://pocket.example".into()),
        "HARMONY_POCKET_ID_API_KEY" => Some(API_KEY.into()),
        "ADMIN_EMAIL" => Some("boss@example.org".into()),
        "HARMONY_FEDERATION_BLOCK" => Some("configured.test".into()),
        "HARMONY_REQUIRE_PASSKEY" => Some(require_passkey.to_string()),
        _ => None,
    })
    .unwrap();
    // Start-up stored the ADMIN_EMAIL user as the first administrator.
    PgStore(pool.clone())
        .save_admin(&ServerAdmin {
            user_id: "boss".into(),
            email: "boss@example.org".into(),
        })
        .await
        .unwrap();
    let state = AppState::new(config, pool.clone());
    state.auth.set_actor_lookup(Arc::new(AllActors));
    assert!(state.auth.set_idp(IdpSettings {
        endpoints: OidcEndpoints {
            issuer: idp.clone(),
            authorization: format!("{idp}/authorize"),
            token: format!("{idp}/token"),
            userinfo: String::new(),
            jwks: format!("{idp}/jwks"),
            end_session: String::new(),
        },
        client_id: "harmony".into(),
        client_secret: "secret".into(),
    }));
    let app = harmony_server::router(state);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let tag = url.rsplit(':').next().unwrap().to_owned();
    Some(Env {
        url,
        tag,
        idp,
        pool,
        pocket,
        http: harmony_server::tls::client(),
    })
}

impl Env {
    /// A signed-in session of the person `sub`, returned as its HSAT and record ID.
    async fn session(&self, sub: &str) -> (String, Uuid) {
        self.session_from(&self.idp, sub).await
    }

    /// A session that signed in at the identity provider `iss`.
    async fn session_from(&self, iss: &str, sub: &str) -> (String, Uuid) {
        let repo = SessionRepo::new(self.pool.clone());
        let id = repo
            .create_pending_session(
                &NewSession {
                    // Unique per test environment: ending the sessions of one actor must not touch
                    // the sessions other tests share this database for.
                    actor_fid: &format!("{sub}-{}@example.org", self.tag),
                    iss,
                    sub,
                    sid: None,
                    scopes: "openid",
                    client_hint: Some("test"),
                },
                &NewCode {
                    code_hash: Uuid::new_v4().as_bytes(),
                    redirect_uri: "http://127.0.0.1:1/callback",
                    code_challenge: &"c".repeat(43),
                    ttl_secs: 60,
                },
            )
            .await
            .unwrap();
        let (token, hash) = new_hsat();
        repo.set_token(id, &hash).await.unwrap().unwrap();
        (token, id)
    }

    fn proof(&self, sub: &str, nonce: &str) -> String {
        let now = unix_now();
        keys::sign(&json!({
            "iss": self.idp, "aud": "harmony", "sub": sub, "nonce": nonce,
            "iat": now, "exp": now + 300, "auth_time": now
        }))
    }

    async fn call(
        &self,
        method: &str,
        path: &str,
        hsat: Option<&str>,
        proof: Option<&str>,
        body: Option<Value>,
    ) -> (u16, Value) {
        let mut request = self
            .http
            .request(method.parse().unwrap(), format!("{}{BASE}{path}", self.url));
        if let Some(hsat) = hsat {
            request = request.bearer_auth(hsat);
        }
        if let Some(proof) = proof {
            request = request.header("X-P2-Sensitive-Solution", proof);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        let bytes = response.bytes().await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn get(&self, path: &str, hsat: &str) -> (u16, Value) {
        self.call("GET", path, Some(hsat), None, None).await
    }

    /// A call that may ask for the step-up, which the person `sub` then gives.
    async fn approved(
        &self,
        method: &str,
        path: &str,
        hsat: &str,
        sub: &str,
        body: Option<Value>,
    ) -> (u16, Value) {
        let (status, first) = self
            .call(method, path, Some(hsat), None, body.clone())
            .await;
        if first["type"] != "sensitive_action_required" {
            return (status, first);
        }
        let proof = self.proof(sub, first["nonce"].as_str().unwrap());
        self.call(method, path, Some(hsat), Some(&proof), body)
            .await
    }

    /// A destructive call: first the challenge, then the proof of the person `sub`.
    async fn sensitive(
        &self,
        method: &str,
        path: &str,
        hsat: &str,
        sub: &str,
        body: Option<Value>,
    ) -> (u16, Value) {
        let (status, challenge) = self
            .call(method, path, Some(hsat), None, body.clone())
            .await;
        assert_eq!(
            status, 401,
            "{method} {path} must ask for the step-up: {challenge}"
        );
        assert_eq!(challenge["type"], "sensitive_action_required");
        let nonce = challenge["nonce"].as_str().unwrap();
        let proof = self.proof(sub, nonce);
        self.call(method, path, Some(hsat), Some(&proof), body)
            .await
    }
}

// ---------------------------------------------------------------- tests

#[tokio::test]
async fn the_admin_routes_are_for_administrators_only() {
    let Some(env) = env().await else { return };
    let (alice, _) = env.session("alice").await;
    let routes = [
        ("GET", "/admin/users"),
        ("POST", "/admin/users"),
        ("GET", "/admin/users/bob"),
        ("PATCH", "/admin/users/bob"),
        ("DELETE", "/admin/users/bob"),
        ("POST", "/admin/users/bob/disable"),
        ("POST", "/admin/users/bob/enable"),
        ("GET", "/admin/servers"),
        ("PUT", "/admin/servers/evil.test"),
        ("DELETE", "/admin/servers/evil.test"),
        ("GET", "/admin/reports"),
        ("GET", "/admin/reports/message/x"),
        ("PATCH", "/admin/reports/message/x"),
        ("GET", "/admin/communities"),
        ("PUT", "/admin/communities/x/closed"),
        ("DELETE", "/admin/communities/x/closed"),
        ("DELETE", "/admin/communities/x"),
        ("POST", "/admin/users/bob/login-link"),
        ("DELETE", "/admin/users/bob/passkeys/pk-b1"),
        ("DELETE", "/admin/users/bob/sessions"),
        (
            "DELETE",
            "/admin/users/bob/sessions/00000000-0000-0000-0000-000000000000",
        ),
        ("GET", "/admin/signup-links"),
        ("POST", "/admin/signup-links"),
        ("DELETE", "/admin/signup-links/st-1"),
        ("GET", "/admin/settings"),
        ("PATCH", "/admin/settings"),
    ];
    for (method, path) in routes {
        // Valid bodies, so that only the missing rights can be the reason for the answer.
        let body = Some(match (method, path) {
            ("POST", "/admin/users") => {
                json!({ "username": "x", "email": "x@example.org", "display_name": "X" })
            }
            ("POST", "/admin/signup-links") => json!({ "hours": 1, "uses": 1 }),
            ("PATCH", "/admin/settings") => json!({ "allow_signups": "disabled" }),
            _ => json!({ "display_name": "Changed" }),
        });
        let (status, _) = env
            .call(method, path, Some(&alice), None, body.clone())
            .await;
        assert_eq!(status, 403, "{method} {path} for a plain user");
        let (status, _) = env.call(method, path, None, None, body.clone()).await;
        assert_eq!(status, 401, "{method} {path} without a session");
        let (bot, _) = env.session_from("bot", "a-bot").await;
        let (status, _) = env.call(method, path, Some(&bot), None, body).await;
        assert_eq!(status, 403, "{method} {path} for a bot");
    }
    // Nothing happened at Pocket ID.
    let p = env.pocket.lock().unwrap();
    assert_eq!(p.users.len(), 4);
    assert!(p.deleted.is_empty());
}

#[tokio::test]
async fn admin_is_the_admin_email_or_a_pocket_id_administrator() {
    let Some(env) = env().await else { return };
    for (sub, expected) in [("boss", true), ("flagged", true), ("alice", false)] {
        let (hsat, _) = env.session(sub).await;
        let (status, me) = env.get("/me", &hsat).await;
        assert_eq!(status, 200);
        assert_eq!(me["is_admin"], expected, "{sub}");
        let (status, _) = env.get("/admin/users", &hsat).await;
        assert_eq!(status, if expected { 200 } else { 403 }, "{sub}");
    }
}

fn set_email(env: &Env, id: &str, email: &str) {
    let mut pocket = env.pocket.lock().unwrap();
    let user = pocket.users.iter_mut().find(|u| u["id"] == id).unwrap();
    user["email"] = json!(email);
}

#[tokio::test]
async fn a_free_admin_email_gives_nobody_the_role() {
    let Some(env) = env().await else { return };
    let (boss, _) = env.session("boss").await;
    let (alice, _) = env.session("alice").await;
    set_email(&env, "boss", "boss.new@example.org");
    let steal = json!({ "email": "Boss@example.org" });
    let (status, body) = env
        .call("PATCH", "/me", Some(&alice), None, Some(steal.clone()))
        .await;
    assert_eq!(status, 409, "{body}");
    let (status, body) = env
        .call(
            "PATCH",
            "/admin/users/bob",
            Some(&boss),
            None,
            Some(steal.clone()),
        )
        .await;
    assert_eq!(status, 409, "{body}");
    // Even with the address (changed at the identity provider), the role stays where it is.
    set_email(&env, "alice", "boss@example.org");
    let (status, _) = env.get("/admin/users", &alice).await;
    assert_eq!(status, 403);
    let (status, me) = env.get("/me", &boss).await;
    assert_eq!((status, &me["is_admin"]), (200, &json!(true)));
}

#[tokio::test]
async fn nobody_is_created_with_a_free_admin_email() {
    let Some(env) = env().await else { return };
    let (boss, _) = env.session("boss").await;
    set_email(&env, "boss", "boss.new@example.org");
    for is_admin in [false, true] {
        let body = json!({
            "username": "mallory", "email": "Boss@example.org",
            "display_name": "Mallory", "is_admin": is_admin,
        });
        let (status, body) = env
            .approved("POST", "/admin/users", &boss, "boss", Some(body))
            .await;
        assert_eq!(status, 409, "{body}");
    }
}

#[tokio::test]
async fn users_are_listed_searched_and_show_their_last_sign_in() {
    let Some(env) = env().await else { return };
    let (boss, _) = env.session("boss").await;
    let _ = env.session("alice").await;
    let (status, list) = env.get("/admin/users", &boss).await;
    assert_eq!(status, 200);
    assert_eq!(list["total"], 4);
    let alice = list["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["id"] == "alice")
        .unwrap();
    assert!(
        alice["last_seen_at"].as_u64().unwrap() > 0,
        "alice signed in"
    );
    let bob = list["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["id"] == "bob")
        .unwrap();
    assert!(bob["last_seen_at"].is_null(), "bob never signed in");
    let (_, found) = env.get("/admin/users?search=ali", &boss).await;
    assert_eq!(found["users"].as_array().unwrap().len(), 1);
    assert_eq!(found["users"][0]["username"], "alice");
}

#[tokio::test]
async fn a_name_that_was_ever_in_use_cannot_be_given_to_a_new_user() {
    let Some(env) = env().await else { return };
    let (boss, _) = env.session("boss").await;
    let name = format!("old{}", env.tag);
    let repo = harmony_server::repo::ActorRepo::new(env.pool.clone());
    let actor = repo
        .create(&harmony_server::repo::ActorData {
            external_id: Uuid::new_v4().to_string(),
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
    let (status, body) = env
        .call(
            "POST",
            "/admin/users",
            Some(&boss),
            None,
            Some(json!({ "username": name, "email": "n@example.org", "display_name": "N" })),
        )
        .await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(env.pocket.lock().unwrap().users.len(), 4);
}

#[tokio::test]
async fn a_user_with_a_reserved_name_is_shown_and_can_be_renamed_by_an_administrator() {
    let Some(env) = env().await else { return };
    let (boss, _) = env.session("boss").await;
    let repo = harmony_server::repo::ActorRepo::new(env.pool.clone());
    let data = |external: &str, name: &str| harmony_server::repo::ActorData {
        external_id: external.to_owned(),
        user_name: name.to_owned(),
        localpart: name.to_owned(),
        display_name: None,
        given_name: None,
        family_name: None,
        emails: Vec::new(),
        active: true,
    };
    // Somebody had the name once; a new person picked it at Pocket ID's sign-up page.
    let (gone, new) = (format!("gone{}", env.tag), format!("new{}", env.tag));
    let actor = repo
        .create(&data(&Uuid::new_v4().to_string(), &gone))
        .await
        .unwrap();
    repo.delete(actor.id).await.unwrap();
    let id = format!("nb{}", env.tag);
    env.pocket
        .lock()
        .unwrap()
        .users
        .push(user(&id, &gone, "nb@example.org", false));
    let path = format!("/admin/users/{id}");
    let (_, detail) = env.get(&path, &boss).await;
    assert_eq!(detail["user"]["problem"], "username_reserved", "{detail}");
    let (_, list) = env.get("/admin/users?limit=100", &boss).await;
    let listed = list["users"].as_array().unwrap();
    let problem = |id: &str| {
        listed
            .iter()
            .find(|u| u["id"] == id)
            .map(|u| u["problem"].clone())
    };
    assert_eq!(problem(&id), Some(json!("username_reserved")), "{list}");
    assert_eq!(problem("alice"), Some(Value::Null), "{list}");

    // Not to another name that is taken or not a name, and not without the step-up.
    let other = format!("other{}", env.tag);
    repo.create(&data(&Uuid::new_v4().to_string(), &other))
        .await
        .unwrap();
    for (name, expected) in [(other.as_str(), 409), ("bad name", 422)] {
        let body = Some(json!({ "username": name }));
        let (status, answer) = env.approved("PATCH", &path, &boss, "boss", body).await;
        assert_eq!(status, expected, "{answer}");
    }
    let body = Some(json!({ "username": new }));
    let (status, renamed) = env
        .sensitive("PATCH", &path, &boss, "boss", body.clone())
        .await;
    assert_eq!(status, 200, "{renamed}");
    assert_eq!(renamed["username"], new.as_str());
    assert_eq!(renamed["problem"], Value::Null, "{renamed}");

    // Once the user has a certificate the name stays.
    let actor = repo.create(&data(&id, &new)).await.unwrap();
    repo.mark_active(actor.id).await.unwrap();
    let body = Some(json!({ "username": format!("later{}", env.tag) }));
    let (status, answer) = env.approved("PATCH", &path, &boss, "boss", body).await;
    assert_eq!(status, 409, "{answer}");
}

#[tokio::test]
async fn a_user_is_created_edited_and_a_sync_is_requested() {
    let Some(env) = env().await else { return };
    let (boss, _) = env.session("boss").await;
    let syncs = env.pocket.lock().unwrap().syncs;
    let (status, created) = env
        .approved("POST", "/admin/users", &boss, "boss", Some(json!({ "username": "carol", "email": "carol@example.org", "display_name": "Carol C" })),
        )
        .await;
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["username"], "carol");
    assert_eq!(created["display_name"], "Carol C");
    assert!(
        env.pocket.lock().unwrap().syncs > syncs,
        "the new user is pushed to Harmony"
    );
    let id = created["id"].as_str().unwrap();

    // Taken names and bad fields are refused before or by Pocket ID.
    let (status, _) = env
        .approved(
            "POST",
            "/admin/users",
            &boss,
            "boss",
            Some(json!({ "username": "carol", "email": "x@example.org", "display_name": "X" })),
        )
        .await;
    assert_eq!(status, 409);
    for bad in [
        json!({ "username": "bad name", "email": "x@example.org", "display_name": "X" }),
        json!({ "username": "dave", "email": "nope", "display_name": "X" }),
        json!({ "username": "dave", "email": "d@example.org", "display_name": "" }),
    ] {
        let (status, _) = env
            .approved("POST", "/admin/users", &boss, "boss", Some(bad))
            .await;
        assert_eq!(status, 422);
    }

    let (status, edited) = env
        .approved(
            "PATCH",
            &format!("/admin/users/{id}"),
            &boss,
            "boss",
            Some(json!({ "display_name": "Carol Q", "email": "carol.q@example.org" })),
        )
        .await;
    assert_eq!(status, 200, "{edited}");
    assert_eq!(edited["display_name"], "Carol Q");
    assert_eq!(edited["email"], "carol.q@example.org");
    assert_eq!(edited["username"], "carol", "the username stays fixed");
}

#[tokio::test]
async fn disabling_needs_the_step_up_and_ends_the_users_sessions() {
    let Some(env) = env().await else { return };
    let (boss, _) = env.session("boss").await;
    let (alice, alice_session) = env.session("alice").await;
    let (alice2, _) = env.session("alice").await;
    let (status, _) = env.get("/me", &alice).await;
    assert_eq!(status, 200);
    let syncs = env.pocket.lock().unwrap().syncs;

    let (status, disabled) = env
        .sensitive("POST", "/admin/users/alice/disable", &boss, "boss", None)
        .await;
    assert_eq!(status, 200, "{disabled}");
    assert_eq!(disabled["disabled"], true);
    assert_eq!(
        env.pocket
            .lock()
            .unwrap()
            .users
            .iter()
            .find(|u| u["id"] == "alice")
            .unwrap()["disabled"],
        true
    );
    assert!(env.pocket.lock().unwrap().syncs > syncs);
    // Their tokens stopped working at once.
    for token in [&alice, &alice2] {
        let (status, _) = env.get("/me", token).await;
        assert_eq!(status, 401);
    }
    let revoked: Option<chrono_free::Revoked> =
        sqlx::query_as("SELECT revoked_at IS NOT NULL AS revoked FROM sessions WHERE id = $1")
            .bind(alice_session)
            .fetch_optional(&env.pool)
            .await
            .unwrap();
    assert!(revoked.unwrap().revoked);

    let (status, enabled) = env
        .call("POST", "/admin/users/alice/enable", Some(&boss), None, None)
        .await;
    assert_eq!(status, 200);
    assert_eq!(enabled["disabled"], false);
}

mod chrono_free {
    #[derive(sqlx::FromRow)]
    pub struct Revoked {
        pub revoked: bool,
    }
}

fn flag_of(env: &Env, id: &str) -> bool {
    let p = env.pocket.lock().unwrap();
    p.users.iter().find(|u| u["id"] == id).unwrap()["isAdmin"] == true
}

#[tokio::test]
async fn an_administrator_grants_and_revokes_server_admin() {
    let Some(env) = env().await else { return };
    let (flagged, _) = env.session("flagged").await;
    let (alice, _) = env.session("alice").await;
    let (status, user) = env
        .approved(
            "PUT",
            "/admin/users/alice/admin",
            &flagged,
            "flagged",
            Some(json!({ "admin": true })),
        )
        .await;
    assert_eq!(status, 200, "{user}");
    assert_eq!(user["is_admin"], true);
    assert_eq!(user["admin_by_config"], false);
    assert!(flag_of(&env, "alice"));
    // It takes effect at once, with the same session.
    let (status, me) = env.get("/me", &alice).await;
    assert_eq!((status, &me["is_admin"]), (200, &json!(true)));
    let (status, _) = env.get("/admin/users", &alice).await;
    assert_eq!(status, 200);
    let (status, user) = env
        .approved(
            "PUT",
            "/admin/users/alice/admin",
            &flagged,
            "flagged",
            Some(json!({ "admin": false })),
        )
        .await;
    assert_eq!(status, 200, "{user}");
    assert_eq!(user["is_admin"], false);
    assert!(!flag_of(&env, "alice"));
    let (status, _) = env.get("/admin/users", &alice).await;
    assert_eq!(status, 403);
    let (status, _) = env
        .approved(
            "PUT",
            "/admin/users/nobody/admin",
            &flagged,
            "flagged",
            Some(json!({ "admin": true })),
        )
        .await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn only_administrators_may_grant_server_admin() {
    let Some(env) = env().await else { return };
    let (alice, _) = env.session("alice").await;
    let (status, _) = env
        .call(
            "PUT",
            "/admin/users/alice/admin",
            Some(&alice),
            None,
            Some(json!({ "admin": true })),
        )
        .await;
    assert_eq!(status, 403);
    assert!(!flag_of(&env, "alice"));
    let (status, _) = env
        .call(
            "PUT",
            "/admin/users/alice/admin",
            None,
            None,
            Some(json!({ "admin": true })),
        )
        .await;
    assert_eq!(status, 401);
}

#[tokio::test]
async fn the_last_administrator_cannot_be_removed() {
    let Some(env) = env().await else { return };
    let (flagged, _) = env.session("flagged").await;
    // Without the ADMIN_EMAIL user, "flagged" is the only administrator.
    env.pocket
        .lock()
        .unwrap()
        .users
        .retain(|u| u["id"] != "boss");
    let (status, body) = env
        .approved(
            "PUT",
            "/admin/users/flagged/admin",
            &flagged,
            "flagged",
            Some(json!({ "admin": false })),
        )
        .await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["code"], "conflict");
    assert!(flag_of(&env, "flagged"));
    // With a second administrator it works.
    let (status, _) = env
        .approved(
            "PUT",
            "/admin/users/alice/admin",
            &flagged,
            "flagged",
            Some(json!({ "admin": true })),
        )
        .await;
    assert_eq!(status, 200);
    let (status, _) = env
        .approved(
            "PUT",
            "/admin/users/flagged/admin",
            &flagged,
            "flagged",
            Some(json!({ "admin": false })),
        )
        .await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn two_administrators_cannot_disable_or_delete_each_other_at_once() {
    for (method, suffix, done) in [("POST", "/disable", 200), ("DELETE", "", 204)] {
        let Some(env) = env().await else { return };
        let (boss, _) = env.session("boss").await;
        let (flagged, _) = env.session("flagged").await;
        let (on_flagged, on_boss) = (
            format!("/admin/users/flagged{suffix}"),
            format!("/admin/users/boss{suffix}"),
        );
        let (first, second) = tokio::join!(
            env.sensitive(method, &on_flagged, &boss, "boss", None),
            env.sensitive(method, &on_boss, &flagged, "flagged", None),
        );
        let mut got = [first.0, second.0];
        got.sort_unstable();
        // The loser is refused at the check, or with 401 if its session ended before that.
        assert!(
            got[0] == done && matches!(got[1], 401 | 403),
            "{method}: {first:?} {second:?}"
        );
    }
}

#[tokio::test]
async fn the_admin_email_user_stays_administrator_whatever_the_flag() {
    let Some(env) = env().await else { return };
    let (flagged, _) = env.session("flagged").await;
    let (status, user) = env
        .call(
            "PUT",
            "/admin/users/boss/admin",
            Some(&flagged),
            None,
            Some(json!({ "admin": false })),
        )
        .await;
    assert_eq!(status, 200, "{user}");
    assert_eq!(user["is_admin"], true);
    assert_eq!(user["admin_by_config"], true);
    let (_, list) = env.get("/admin/users", &flagged).await;
    let boss = list["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["id"] == "boss")
        .unwrap();
    assert_eq!(
        (&boss["is_admin"], &boss["admin_by_config"]),
        (&json!(true), &json!(true))
    );
    let alice = list["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["id"] == "alice")
        .unwrap();
    assert_eq!(alice["admin_by_config"], false);
}

#[tokio::test]
async fn an_administrator_cannot_disable_or_delete_themselves() {
    let Some(env) = env().await else { return };
    let (boss, _) = env.session("boss").await;
    for (method, path) in [
        ("POST", "/admin/users/boss/disable"),
        ("DELETE", "/admin/users/boss"),
    ] {
        let (status, _) = env.call(method, path, Some(&boss), None, None).await;
        assert_eq!(status, 409, "{method} {path}");
    }
    assert!(env.pocket.lock().unwrap().deleted.is_empty());
}

#[tokio::test]
async fn deleting_a_user_needs_the_step_up() {
    let Some(env) = env().await else { return };
    let (boss, _) = env.session("boss").await;
    let (alice, _) = env.session("alice").await;
    let (status, _) = env
        .sensitive("DELETE", "/admin/users/alice", &boss, "boss", None)
        .await;
    assert_eq!(status, 204);
    assert_eq!(env.pocket.lock().unwrap().deleted, vec!["alice".to_owned()]);
    let (status, _) = env.get("/me", &alice).await;
    assert_eq!(status, 401, "their sessions ended with the account");
    let (status, _) = env
        .call("DELETE", "/admin/users/nobody", Some(&boss), None, None)
        .await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn one_time_login_links_are_made_and_rate_limited() {
    let Some(env) = env().await else { return };
    let (boss, _) = env.session("boss").await;
    let (status, link) = env
        .approved("POST", "/admin/users/alice/login-link", &boss, "boss", None)
        .await;
    assert_eq!(status, 200, "{link}");
    let url = link["url"].as_str().unwrap();
    assert!(url.starts_with("http://pocket.example/lc/otp"), "{url}");
    assert!(
        url.ends_with("alice-15m"),
        "default lifetime is 15 minutes: {url}"
    );
    assert!(link["expires_at"].as_u64().unwrap() > unix_now());
    let (_, custom) = env
        .approved(
            "POST",
            "/admin/users/alice/login-link",
            &boss,
            "boss",
            Some(json!({ "minutes": 60 })),
        )
        .await;
    assert!(custom["url"].as_str().unwrap().ends_with("alice-60m"));
    let (status, _) = env
        .approved(
            "POST",
            "/admin/users/alice/login-link",
            &boss,
            "boss",
            Some(json!({ "minutes": 0 })),
        )
        .await;
    assert_eq!(status, 422);
    let (status, _) = env
        .approved(
            "POST",
            "/admin/users/nobody/login-link",
            &boss,
            "boss",
            None,
        )
        .await;
    assert_eq!(status, 404);

    let mut limited = false;
    for _ in 0..15 {
        let (status, _) = env
            .approved("POST", "/admin/users/alice/login-link", &boss, "boss", None)
            .await;
        if status == 429 {
            limited = true;
            break;
        }
    }
    assert!(limited, "link creation is rate limited");
}

#[tokio::test]
async fn everybody_gets_a_new_device_link_for_themselves() {
    let Some(env) = env().await else { return };
    let (alice, _) = env.session("alice").await;
    let (status, link) = env
        .approved("POST", "/me/login-link", &alice, "alice", None)
        .await;
    assert_eq!(status, 200, "{link}");
    assert!(
        link["url"].as_str().unwrap().ends_with("alice-15m"),
        "for alice, not for somebody else"
    );
    assert!(link["token"].as_str().unwrap().starts_with("otp"));
    let (status, _) = env.call("POST", "/me/login-link", None, None, None).await;
    assert_eq!(status, 401);
}

#[tokio::test]
async fn what_gives_lasting_access_needs_the_step_up() {
    let Some(env) = env().await else { return };
    let (boss, _) = env.session("boss").await;
    let (alice, _) = env.session("alice").await;
    for (method, path, hsat, body) in [
        ("POST", "/me/login-link", &alice, None),
        ("POST", "/admin/users/alice/login-link", &boss, None),
        (
            "PATCH",
            "/me",
            &alice,
            Some(json!({ "email": "thief@example.org" })),
        ),
        (
            "PATCH",
            "/admin/users/bob",
            &boss,
            Some(json!({ "email": "thief@example.org" })),
        ),
        (
            "PUT",
            "/admin/users/alice/admin",
            &boss,
            Some(json!({ "admin": true })),
        ),
        (
            "POST",
            "/admin/users",
            &boss,
            Some(json!({ "username": "eve", "email": "eve@example.org",
                         "display_name": "Eve", "is_admin": true })),
        ),
    ] {
        let (status, challenge) = env.call(method, path, Some(hsat), None, body).await;
        assert_eq!(status, 401, "{method} {path}: {challenge}");
        assert_eq!(challenge["type"], "sensitive_action_required", "{path}");
    }
    assert_eq!(env.pocket.lock().unwrap().users.len(), 4);
    assert!(!flag_of(&env, "alice"));
    // Nothing that gives no new access asks: the name, the same address, removing the role.
    for (method, path, hsat, body) in [
        ("PATCH", "/me", &alice, json!({ "display_name": "A" })),
        (
            "PATCH",
            "/me",
            &alice,
            json!({ "display_name": "A", "email": "Alice@example.org" }),
        ),
        (
            "PUT",
            "/admin/users/bob/admin",
            &boss,
            json!({ "admin": false }),
        ),
    ] {
        let (status, body) = env.call(method, path, Some(hsat), None, Some(body)).await;
        assert_eq!(status, 200, "{method} {path}: {body}");
    }
    // With the proof it goes through.
    let (status, link) = env
        .sensitive("POST", "/me/login-link", &alice, "alice", None)
        .await;
    assert_eq!(status, 200, "{link}");
}

#[tokio::test]
async fn passkeys_are_listed_and_removed_with_the_step_up_but_never_the_last_of_your_own() {
    let Some(env) = env().await else { return };
    let (alice, _) = env.session("alice").await;
    let (bob, _) = env.session("bob").await;
    let (status, list) = env.get("/me/passkeys", &alice).await;
    assert_eq!(status, 200);
    assert_eq!(list["passkeys"].as_array().unwrap().len(), 2);
    assert_eq!(list["passkeys"][0]["name"], "Laptop");
    let (_, me) = env.get("/me", &alice).await;
    assert_eq!(me["passkeys"].as_array().unwrap().len(), 2);

    // Not somebody else's, and not the last one.
    let (status, _) = env
        .call("DELETE", "/me/passkeys/pk-b1", Some(&alice), None, None)
        .await;
    assert_eq!(status, 404);
    let (status, body) = env
        .call("DELETE", "/me/passkeys/pk-b1", Some(&bob), None, None)
        .await;
    assert_eq!(status, 409, "{body}");

    let (status, _) = env
        .sensitive("DELETE", "/me/passkeys/pk-a1", &alice, "alice", None)
        .await;
    assert_eq!(status, 204);
    let (status, _) = env
        .call("DELETE", "/me/passkeys/pk-a2", Some(&alice), None, None)
        .await;
    assert_eq!(status, 409, "alice's last passkey stays");
    assert_eq!(env.pocket.lock().unwrap().passkeys["alice"].len(), 1);
}

#[tokio::test]
async fn an_administrator_removes_any_passkey_with_the_step_up() {
    let Some(env) = env().await else { return };
    let (boss, _) = env.session("boss").await;
    let (_, detail) = env.get("/admin/users/bob", &boss).await;
    assert_eq!(detail["passkeys"].as_array().unwrap().len(), 1);
    let (status, _) = env
        .sensitive(
            "DELETE",
            "/admin/users/bob/passkeys/pk-b1",
            &boss,
            "boss",
            None,
        )
        .await;
    assert_eq!(
        status, 204,
        "a lost passkey: the administrator may remove the last one"
    );
    assert!(env.pocket.lock().unwrap().passkeys["bob"].is_empty());
    let (status, _) = env
        .call(
            "DELETE",
            "/admin/users/bob/passkeys/pk-b1",
            Some(&boss),
            None,
            None,
        )
        .await;
    assert_eq!(status, 401, "challenge first");
}

#[tokio::test]
async fn sessions_of_a_user_are_listed_and_revoked_with_the_step_up() {
    let Some(env) = env().await else { return };
    let (boss, _) = env.session("boss").await;
    let (alice1, id1) = env.session("alice").await;
    let (alice2, _) = env.session("alice").await;
    let (_, detail) = env.get("/admin/users/alice", &boss).await;
    assert_eq!(detail["sessions"].as_array().unwrap().len(), 2);
    assert_eq!(detail["user"]["username"], "alice");

    let (status, _) = env
        .sensitive(
            "DELETE",
            &format!("/admin/users/alice/sessions/{id1}"),
            &boss,
            "boss",
            None,
        )
        .await;
    assert_eq!(status, 204);
    assert_eq!(env.get("/me", &alice1).await.0, 401);
    assert_eq!(env.get("/me", &alice2).await.0, 200);
    // A session of somebody else is not found under this user.
    let (_, other) = env.session("bob").await;
    let (status, _) = env
        .sensitive(
            "DELETE",
            &format!("/admin/users/alice/sessions/{other}"),
            &boss,
            "boss",
            None,
        )
        .await;
    assert_eq!(status, 404);

    let (status, all) = env
        .sensitive("DELETE", "/admin/users/alice/sessions", &boss, "boss", None)
        .await;
    assert_eq!(status, 200);
    assert_eq!(all["revoked"], 1);
    assert_eq!(env.get("/me", &alice2).await.0, 401);
}

#[tokio::test]
async fn signup_links_are_made_listed_and_deleted() {
    let Some(env) = env().await else { return };
    let (boss, _) = env.session("boss").await;
    let (status, made) = env
        .call(
            "POST",
            "/admin/signup-links",
            Some(&boss),
            None,
            Some(json!({ "hours": 24, "uses": 3 })),
        )
        .await;
    assert_eq!(status, 201, "{made}");
    assert!(
        made["url"]
            .as_str()
            .unwrap()
            .starts_with("http://pocket.example/st/signup")
    );
    assert_eq!(made["usage_limit"], 3);
    assert_eq!(env.pocket.lock().unwrap().signup_tokens[0]["ttl"], "24h");
    let (_, list) = env.get("/admin/signup-links", &boss).await;
    assert_eq!(list["links"].as_array().unwrap().len(), 1);
    for bad in [
        json!({ "hours": 0, "uses": 1 }),
        json!({ "hours": 1, "uses": 0 }),
        json!({ "hours": 1000, "uses": 1 }),
    ] {
        let (status, _) = env
            .call("POST", "/admin/signup-links", Some(&boss), None, Some(bad))
            .await;
        assert_eq!(status, 422);
    }
    let id = made["id"].as_str().unwrap();
    let (status, _) = env
        .call(
            "DELETE",
            &format!("/admin/signup-links/{id}"),
            Some(&boss),
            None,
            None,
        )
        .await;
    assert_eq!(status, 204);
    assert!(env.pocket.lock().unwrap().signup_tokens.is_empty());
}

#[tokio::test]
async fn server_settings_are_read_and_changed() {
    let Some(env) = env().await else { return };
    let (boss, _) = env.session("boss").await;
    let (_, settings) = env.get("/admin/settings", &boss).await;
    assert_eq!(settings["allow_signups"], "withToken");
    assert_eq!(settings["email_login_codes"], true);
    assert_eq!(settings["smtp_configured"], false);
    let (status, changed) = env
        .call(
            "PATCH",
            "/admin/settings",
            Some(&boss),
            None,
            Some(json!({ "allow_signups": "disabled", "email_login_codes": false })),
        )
        .await;
    assert_eq!(status, 200, "{changed}");
    assert_eq!(changed["allow_signups"], "disabled");
    assert_eq!(changed["email_login_codes"], false);
    let p = env.pocket.lock().unwrap();
    assert_eq!(p.settings["allowUserSignups"], "disabled");
    assert_eq!(
        p.settings["smtpHost"], "",
        "the other settings are sent back unchanged"
    );
    drop(p);
    let (status, _) = env
        .call(
            "PATCH",
            "/admin/settings",
            Some(&boss),
            None,
            Some(json!({ "allow_signups": "everybody" })),
        )
        .await;
    assert_eq!(status, 422);
}

#[tokio::test]
async fn everybody_edits_their_own_name_and_email() {
    let Some(env) = env().await else { return };
    let (alice, _) = env.session("alice").await;
    let (status, edited) = env
        .approved(
            "PATCH",
            "/me",
            &alice,
            "alice",
            Some(json!({ "display_name": "Alice Liddell", "email": "alice@new.example.org" })),
        )
        .await;
    assert_eq!(status, 200, "{edited}");
    assert_eq!(edited["display_name"], "Alice Liddell");
    let p = env.pocket.lock().unwrap();
    let stored = p.users.iter().find(|u| u["id"] == "alice").unwrap();
    assert_eq!(stored["displayName"], "Alice Liddell");
    assert_eq!(stored["email"], "alice@new.example.org");
    assert_eq!(stored["username"], "alice", "the username is fixed");
    assert_eq!(
        stored["isAdmin"], false,
        "a profile edit never changes the admin flag"
    );
    drop(p);
    for bad in [
        json!({}),
        json!({ "display_name": "" }),
        json!({ "email": "nope" }),
        json!({ "display_name": "x".repeat(65) }),
    ] {
        let (status, _) = env
            .approved("PATCH", "/me", &alice, "alice", Some(bad))
            .await;
        assert_eq!(status, 422);
    }
}

#[tokio::test]
async fn the_routes_are_listed_in_the_capabilities() {
    let Some(env) = env().await else { return };
    let caps: Value = env
        .http
        .get(format!("{}/.p2/core/v1/capabilities", env.url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let text = caps.to_string();
    assert!(text.contains("harmony-admin"));
    assert!(text.contains("/.p2/harmony-admin/v0/admin/users"));
    let _ = hash_secret("unused");
}

#[tokio::test]
async fn who_may_create_communities_is_a_server_setting() {
    let Some(env) = env().await else { return };
    let (boss, _) = env.session("boss").await;
    let (alice, _) = env.session("alice").await;
    let (status, changed) = env
        .call(
            "PATCH",
            "/admin/settings",
            Some(&boss),
            None,
            Some(json!({ "community_creation": {
                "local": "admins", "foreign": "allowlist", "foreign_allow": ["B.example", " c.example "] } })),
        )
        .await;
    assert_eq!(status, 200, "{changed}");
    assert_eq!(changed["community_creation"]["local"], "admins");
    assert_eq!(
        changed["community_creation"]["foreign_allow"],
        json!(["b.example", "c.example"])
    );
    // The chat server advertises it at once, without a token.
    let advertised: Value = env
        .http
        .get(format!("{}/.p2/harmony-chat/v0/server", env.url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(advertised["community_creation"]["foreign"], "allowlist");
    // Plain users may not change it; bad values are refused.
    let (status, _) = env
        .call(
            "PATCH",
            "/admin/settings",
            Some(&alice),
            None,
            Some(json!({ "community_creation": { "local": "everyone" } })),
        )
        .await;
    assert_eq!(status, 403);
    let (status, _) = env
        .call(
            "PATCH",
            "/admin/settings",
            Some(&boss),
            None,
            Some(json!({ "community_creation": { "foreign": "some" } })),
        )
        .await;
    assert_eq!(status, 422);
    // Back to the configured defaults, which the chat tests of this database expect.
    sqlx::query("DELETE FROM server_meta WHERE key = 'community_creation_policy'")
        .execute(&env.pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_new_device_link_can_be_cancelled_by_using_it_up() {
    let Some(env) = env().await else { return };
    let (alice, _) = env.session("alice").await;
    let (_, link) = env
        .approved("POST", "/me/login-link", &alice, "alice", None)
        .await;
    let token = link["token"].as_str().unwrap().to_owned();
    let (status, _) = env
        .call(
            "DELETE",
            &format!("/me/login-link/{token}"),
            Some(&alice),
            None,
            None,
        )
        .await;
    assert_eq!(status, 204);
    assert_eq!(env.pocket.lock().unwrap().redeemed, vec![token.clone()]);
    let (status, _) = env
        .call(
            "DELETE",
            &format!("/me/login-link/{token}"),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, 401);
}

/// How a session record signed in (harmony-chat §4.2.7, the new-sign-in notice).
async fn sign_in_of(pool: &PgPool, id: Uuid) -> (Option<String>, Option<Uuid>) {
    sqlx::query_as("SELECT sign_in_method, sign_in_approver FROM sessions WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn login_links_are_recorded_and_label_the_next_sign_in() {
    let Some(env) = env().await else { return };
    // A person of its own: other tests sign bob in at the same time.
    let carol = format!("carol-{}", env.tag);
    env.pocket.lock().unwrap().users.push(user(
        &carol,
        &carol,
        &format!("{carol}@example.org"),
        false,
    ));
    let (boss, _) = env.session("boss").await;
    let (bob, bob_record) = env.session(&carol).await;
    assert_eq!(
        sign_in_of(&env.pool, bob_record).await.0.as_deref(),
        Some("browser")
    );
    // A link bob makes for his new device: the next sign-in counts as approved by this session.
    let (status, _) = env
        .approved("POST", "/me/login-link", &bob, &carol, None)
        .await;
    assert_eq!(status, 200);
    let (_, bob_new) = env.session(&carol).await;
    assert_eq!(
        sign_in_of(&env.pool, bob_new).await,
        (Some("new_device_link".to_owned()), Some(bob_record))
    );
    // The link is used up: the sign-in after it is a plain one.
    let (_, bob_third) = env.session(&carol).await;
    assert_eq!(
        sign_in_of(&env.pool, bob_third).await.0.as_deref(),
        Some("browser")
    );
    // An administrator's link for bob is recorded, labels the sign-in and is shown to bob.
    let (status, _) = env
        .approved(
            "POST",
            &format!("/admin/users/{carol}/login-link"),
            &boss,
            "boss",
            None,
        )
        .await;
    assert_eq!(status, 200);
    let (_, minted) = env.session(&carol).await;
    assert_eq!(
        sign_in_of(&env.pool, minted).await,
        (Some("admin_link".to_owned()), None)
    );
    let (status, links) = env.get("/me/login-links", &bob).await;
    assert_eq!(status, 200, "{links}");
    let items = links["items"].as_array().unwrap();
    let admin = items
        .iter()
        .find(|l| l["kind"] == "admin")
        .expect("the admin link");
    assert!(
        admin["created_by"].as_str().unwrap().starts_with("boss"),
        "{admin}"
    );
    assert_eq!(admin["session_record"], json!(minted.to_string()));
    assert!(admin["created_at"].as_u64().is_some() && admin["expires_at"].as_u64().is_some());
    // The administrator's own list does not show bob's links.
    let (_, own) = env.get("/me/login-links", &boss).await;
    assert!(own["items"].as_array().unwrap().is_empty(), "{own}");
}

/// The issuer of a sign-in through the bundled Pocket ID of [`env`].
const BUNDLED: &str = "http://pocket.example";

#[tokio::test]
async fn an_account_without_a_passkey_gets_a_short_link_to_add_one() {
    let Some(env) = env().await else { return };
    env.pocket.lock().unwrap().passkeys.remove("alice");
    let (alice, _) = env.session_from(BUNDLED, "alice").await;
    let response = env
        .http
        .post(format!("{}{BASE}/me/passkey-link", env.url))
        .bearer_auth(&alice)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let link: Value = response.json().await.unwrap();
    // The fake's token names the account and the lifetime asked for.
    let url = link["url"].as_str().unwrap();
    assert!(
        url.starts_with("http://pocket.example/lc/otp") && url.ends_with("-alice-60s"),
        "{url}"
    );
    assert!(link.get("token").is_none(), "{link}");
    // A new link each time.
    let (status, again) = env
        .call("POST", "/me/passkey-link", Some(&alice), None, None)
        .await;
    assert_eq!(status, 200);
    assert_ne!(again["url"], link["url"]);
    // It is not a link for a new device: no later sign-in is taken for one made by this session.
    let made: i64 = sqlx::query_scalar("SELECT count(*) FROM login_links WHERE created_by LIKE $1")
        .bind(format!("alice-{}@%", env.tag))
        .fetch_one(&env.pool)
        .await
        .unwrap();
    assert_eq!(made, 0);
}

#[tokio::test]
async fn no_passkey_link_for_anyone_else() {
    let Some(env) = env().await else { return };
    let ask =
        async |hsat: Option<&str>| env.call("POST", "/me/passkey-link", hsat, None, None).await;
    assert_eq!(ask(None).await.0, 401);

    // An account that has a passkey.
    let (bob, _) = env.session_from(BUNDLED, "bob").await;
    let (status, body) = ask(Some(&bob)).await;
    assert_eq!((status, &body["code"]), (409, &json!("conflict")), "{body}");

    // Pocket ID's administrators: the link would sign in with all their rights there.
    let (flagged, _) = env.session_from(BUNDLED, "flagged").await;
    let (status, body) = ask(Some(&flagged)).await;
    assert_eq!(status, 403, "{body}");

    // The administrator appointed by ADMIN_EMAIL, without Pocket ID's flag.
    let (boss, _) = env.session_from(BUNDLED, "boss").await;
    let (status, body) = ask(Some(&boss)).await;
    assert_eq!(status, 403, "{body}");

    // A sign-in through another login service, and a bot.
    env.pocket.lock().unwrap().passkeys.remove("alice");
    for iss in [env.idp.as_str(), "bot"] {
        let (other, _) = env.session_from(iss, "alice").await;
        let (status, body) = ask(Some(&other)).await;
        assert_eq!(body["code"], "not_configured", "{iss}: {status} {body}");
    }

    // Pocket ID cannot say whether there is a passkey.
    let (alice, _) = env.session_from(BUNDLED, "alice").await;
    env.pocket.lock().unwrap().passkeys_broken = true;
    let (status, body) = ask(Some(&alice)).await;
    assert_eq!(status, 503, "{body}");
    assert!(body.get("url").is_none());
    assert_eq!(env.pocket.lock().unwrap().next, 0, "no token was made");
}

#[tokio::test]
async fn no_passkey_link_where_no_passkey_is_required() {
    let Some(env) = env_where(false).await else {
        return;
    };
    env.pocket.lock().unwrap().passkeys.remove("alice");
    let (alice, _) = env.session_from(BUNDLED, "alice").await;
    let (status, body) = env
        .call("POST", "/me/passkey-link", Some(&alice), None, None)
        .await;
    assert_eq!(body["code"], "not_configured", "{status} {body}");
    assert_eq!(env.pocket.lock().unwrap().next, 0, "no token was made");
}

#[tokio::test]
async fn passkey_links_are_rate_limited() {
    let Some(env) = env().await else { return };
    env.pocket.lock().unwrap().passkeys.remove("alice");
    let (alice, _) = env.session_from(BUNDLED, "alice").await;
    for _ in 0..10 {
        let (status, _) = env
            .call("POST", "/me/passkey-link", Some(&alice), None, None)
            .await;
        assert_eq!(status, 200);
    }
    let (status, body) = env
        .call("POST", "/me/passkey-link", Some(&alice), None, None)
        .await;
    assert_eq!(status, 429, "{body}");
}

/// What people of `domain` left here: `(people, members among them, reports about them)`.
async fn seen_from(env: &Env, domain: &str) {
    let community = format!("c-{domain}");
    let run = |sql: &'static str| sqlx::query(sql).bind(&community).bind(domain);
    run("INSERT INTO chat_communities (id, name, owner, created_at) VALUES ($1, $2, 'x@example.org', 0)")
        .execute(&env.pool)
        .await
        .unwrap();
    // Two people, one of them on a ported host and a member here.
    run("INSERT INTO chat_members (community_id, fid, joined_at) VALUES ($1, 'ann@' || $2 || ':8443', 0)")
        .execute(&env.pool)
        .await
        .unwrap();
    run(
        "INSERT INTO chat_devices (fid, session_id, last_seen, created_at) \
         VALUES ('ben@' || $2, $1, 5000000, 0)",
    )
    .execute(&env.pool)
    .await
    .unwrap();
    run(
        "INSERT INTO chat_dm_request_reports (id, reporter, from_fid, item, created_at) \
         VALUES ($1, 'x@example.org', 'ben@' || $2, '{}', 0)",
    )
    .execute(&env.pool)
    .await
    .unwrap();
    run(
        "INSERT INTO chat_reports (id, channel_id, reporter, reason, evidence, created_at) \
         VALUES ($1, 'ch', 'x@example.org', 'spam', \
         jsonb_build_array(jsonb_build_object('envelope', \
         jsonb_build_object('author', 'ann@' || $2 || ':8443'))), 0)",
    )
    .execute(&env.pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn an_administrator_lists_blocks_and_unblocks_servers() {
    let Some(env) = env().await else { return };
    let (boss, _) = env.session("boss").await;
    let tag = &env.tag;
    let domain = format!("seen-{tag}.test");
    seen_from(&env, &domain).await;
    let list = format!("/admin/servers?search=-{tag}.");

    let (status, body) = env.get(&list, &boss).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body,
        json!({ "total": 1, "page": 1, "pages": 1, "servers": [{
            "domain": domain, "people": 2, "members": 1, "reports": 2, "last_seen_at": 5000,
            "blocked": "no", "subdomains": null, "covered_by": null, "note": null,
            "by": null, "at": null,
        }] })
    );

    // Blocking and unblocking need the step-up; a port is cut off.
    let path = format!("/admin/servers/{domain}:8443");
    let (status, blocked) = env
        .sensitive("PUT", &path, &boss, "boss", Some(json!({ "note": "spam" })))
        .await;
    assert_eq!(status, 200, "{blocked}");
    assert_eq!(blocked["domain"], domain.as_str());
    assert_eq!(blocked["blocked"], "admin");
    assert_eq!(blocked["subdomains"], true);
    assert_eq!(blocked["covered_by"], domain.as_str());
    assert_eq!(blocked["note"], "spam");
    assert!(
        blocked["by"].as_str().unwrap().starts_with("boss-"),
        "{blocked}"
    );
    assert!(blocked["at"].as_u64().unwrap() > 0);
    // A blocked server never seen is listed too.
    let never = format!("never-{tag}.test");
    let (status, body) = env
        .sensitive(
            "PUT",
            &format!("/admin/servers/{never}"),
            &boss,
            "boss",
            Some(json!({ "subdomains": false })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let (_, body) = env.get(&format!("{list}&limit=1&page=2"), &boss).await;
    assert_eq!((&body["total"], &body["pages"]), (&json!(2), &json!(2)));
    assert_eq!(body["servers"][0]["domain"], never.as_str(), "{body}");
    assert_eq!(body["servers"][0]["people"], 0);
    assert_eq!(body["servers"][0]["subdomains"], false);

    for domain in [&domain, &never] {
        let path = format!("/admin/servers/{domain}");
        let (status, body) = env.sensitive("DELETE", &path, &boss, "boss", None).await;
        assert_eq!(status, 204, "{body}");
    }
    let (_, body) = env.get(&list, &boss).await;
    assert_eq!(body["total"], 1, "{body}");
    assert_eq!(body["servers"][0]["blocked"], "no");

    // What the configuration blocks is shown, and cannot be removed here.
    let (_, body) = env
        .get("/admin/servers?search=configured.test", &boss)
        .await;
    assert_eq!(body["servers"][0]["blocked"], "config", "{body}");
    let (status, body) = env
        .approved(
            "DELETE",
            "/admin/servers/configured.test",
            &boss,
            "boss",
            None,
        )
        .await;
    assert_eq!(status, 409, "{body}");

    for (method, path, expected) in [
        ("PUT", "/admin/servers/example.org", 422),
        ("PUT", "/admin/servers/not%20a%20domain", 422),
        ("DELETE", "/admin/servers/unknown.test", 404),
    ] {
        let body = (method == "PUT").then(|| json!({}));
        let (status, answer) = env.approved(method, path, &boss, "boss", body).await;
        assert_eq!(status, expected, "{method} {path}: {answer}");
    }
}

/// Evidence as a client sends it, holding `text` and two attachments.
fn evidence_of(author: &str, text: &str) -> Value {
    use base64::Engine as _;
    let payload = json!({ "payload": { "author": author,
        "body": { "text": text, "attachments": [{}, {}] } }, "signature": "" });
    json!([{ "envelope": { "author": author, "client_ts": 7000 },
        "plaintext": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.to_string()),
        "cert": "" }])
}

/// One report of each kind about `domain`, newest first: a server, a request, a message in a
/// community, a DM's message with evidence nobody can read, and one of auto-moderation.
async fn reported(env: &Env, domain: &str) {
    let community = format!("c-{domain}");
    sqlx::query(
        "INSERT INTO chat_communities (id, name, owner, created_at) VALUES ($1, $1, \
         'x@example.org', 3000)",
    )
    .bind(&community)
    .execute(&env.pool)
    .await
    .unwrap();
    for (n, at, community, evidence, automod) in [
        (
            "m1",
            2000_i64,
            Some(community.clone()),
            evidence_of(&format!("ann@{domain}:8443"), "secret words"),
            None,
        ),
        (
            "m2",
            1000,
            None,
            json!([{ "envelope": { "author": format!("ann@{domain}") }, "plaintext": 5 }, "odd"]),
            None,
        ),
        (
            "m3",
            9000,
            Some(community.clone()),
            evidence_of(&format!("ann@{domain}"), "matched"),
            Some("rule"),
        ),
    ] {
        sqlx::query(
            "INSERT INTO chat_reports (id, community_id, channel_id, reporter, reason, comment, \
             evidence, created_at, automod_rule) \
             VALUES ($1, $2, 'ch', 'rep@example.org', 'spam', 'look', $3, $4, $5)",
        )
        .bind(format!("{n}-{domain}"))
        .bind(community)
        .bind(evidence)
        .bind(at)
        .bind(automod)
        .execute(&env.pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO chat_dm_request_reports (id, reporter, from_fid, item, note, created_at) \
         VALUES ('q-' || $1, 'rep@example.org', 'ben@' || $1, '{}', 'pest', 3000)",
    )
    .bind(domain)
    .execute(&env.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO chat_server_reports (id, domain, reporter, reason, comment, created_at) \
         VALUES ('s-' || $1, $1, 'rep@example.org', 'illegal', NULL, 4000)",
    )
    .bind(domain)
    .execute(&env.pool)
    .await
    .unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn an_administrator_reads_and_settles_reports() {
    let Some(env) = env().await else { return };
    let (boss, _) = env.session("boss").await;
    let domain = format!("rep-{}.test", env.tag);
    reported(&env, &domain).await;
    let list = format!("/admin/reports?domain={}:443", domain.to_uppercase());

    let (status, body) = env.get(&list, &boss).await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.to_string().contains("secret words"), "{body}");
    assert_eq!(
        (&body["total"], &body["pages"]),
        (&json!(4), &json!(1)),
        "{body}"
    );
    assert!(body["open"].as_u64().unwrap() >= 4, "{body}");
    let ids: Vec<&str> = body["reports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        [
            format!("s-{domain}"),
            format!("q-{domain}"),
            format!("m1-{domain}"),
            format!("m2-{domain}")
        ]
    );
    let community = format!("c-{domain}");
    assert_eq!(
        body["reports"][2],
        json!({
            "id": format!("m1-{domain}"), "kind": "message", "reason": "spam", "created_at": 2,
            "reporter": "rep@example.org", "author": format!("ann@{domain}:8443"), "domain": domain,
            "community": { "id": community, "name": community }, "status": "open",
            "moderators": "open",
        }),
        "{body}"
    );
    assert_eq!(body["reports"][0]["author"], Value::Null);
    assert_eq!(body["reports"][1]["reason"], Value::Null);
    assert!(body["reports"][3].get("moderators").is_none(), "{body}");

    let (_, body) = env
        .get(&format!("{list}&kind=message&limit=1&page=2"), &boss)
        .await;
    assert_eq!(
        (&body["total"], &body["pages"]),
        (&json!(2), &json!(2)),
        "{body}"
    );
    assert_eq!(body["reports"][0]["id"], format!("m2-{domain}"));
    for bad in ["kind=x", "status=x"] {
        let (status, body) = env.get(&format!("/admin/reports?{bad}"), &boss).await;
        assert_eq!(status, 422, "{body}");
    }

    let one = format!("/admin/reports/message/m1-{domain}");
    let (status, body) = env.get(&one, &boss).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["comment"], "look");
    assert_eq!(body["sealed"], false);
    assert_eq!(
        body["messages"],
        json!([{
            "author": format!("ann@{domain}:8443"), "at": 7, "text": "secret words", "attachments": 2,
        }]),
        "{body}"
    );
    let (status, body) = env
        .get(&format!("/admin/reports/message/m2-{domain}"), &boss)
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["messages"][0]["text"], "", "{body}");
    assert_eq!(body["messages"][1]["author"], Value::Null, "{body}");
    let (_, body) = env
        .get(&format!("/admin/reports/request/q-{domain}"), &boss)
        .await;
    assert_eq!(
        (&body["sealed"], &body["comment"]),
        (&json!(true), &json!("pest")),
        "{body}"
    );
    assert_eq!(body["messages"], json!([]));
    for unknown in [
        format!("/admin/reports/message/m3-{domain}"),
        format!("/admin/reports/server/m1-{domain}"),
        "/admin/reports/nothing/x".into(),
    ] {
        let (status, body) = env.get(&unknown, &boss).await;
        assert_eq!(status, 404, "{unknown} {body}");
    }

    let (status, body) = env
        .call(
            "PATCH",
            &one,
            Some(&boss),
            None,
            Some(json!({ "status": "resolved", "note": " done " })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        (&body["status"], &body["note"], &body["moderators"]),
        (&json!("resolved"), &json!("done"), &json!("open")),
        "{body}"
    );
    assert!(
        body["by"].is_string() && body["at"].as_i64().unwrap() > 0,
        "{body}"
    );
    let (_, body) = env.get(&format!("{list}&status=closed"), &boss).await;
    assert_eq!(body["total"], 1, "{body}");
    assert_eq!(body["reports"][0]["status"], "resolved");
    let (_, body) = env.get(&format!("{list}&status=open"), &boss).await;
    assert_eq!(body["total"], 3, "{body}");
    let (_, body) = env
        .call(
            "PATCH",
            &one,
            Some(&boss),
            None,
            Some(json!({ "status": "open" })),
        )
        .await;
    assert_eq!(
        (&body["status"], &body["note"]),
        (&json!("open"), &json!("done")),
        "{body}"
    );
    let (status, body) = env
        .call(
            "PATCH",
            &one,
            Some(&boss),
            None,
            Some(json!({ "status": "gone" })),
        )
        .await;
    assert_eq!(status, 422, "{body}");
    let (status, body) = env
        .call(
            "PATCH",
            "/admin/reports/message/none",
            Some(&boss),
            None,
            Some(json!({ "status": "dismissed" })),
        )
        .await;
    assert_eq!(status, 404, "{body}");

    // Reports of its people count for the server too.
    let (_, body) = env
        .get(&format!("/admin/servers?search={domain}"), &boss)
        .await;
    assert_eq!(body["servers"][0]["reports"], 5, "{body}");
}

#[tokio::test]
async fn an_administrator_closes_and_deletes_a_community() {
    let Some(env) = env().await else { return };
    let (boss, _) = env.session("boss").await;
    let domain = format!("com-{}.test", env.tag);
    reported(&env, &domain).await;
    let id = format!("c-{domain}");
    let list = format!("/admin/communities?search={}", id.to_uppercase());
    let (status, body) = env.get(&list, &boss).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body,
        json!({ "total": 1, "page": 1, "pages": 1, "communities": [{
        "id": id, "name": id, "owner": "x@example.org", "members": 0, "reports": 1,
        "created_at": 3,
    }] }),
        "{body}"
    );

    let path = format!("/admin/communities/{id}");
    let closed = format!("{path}/closed");
    let (status, body) = env.approved("DELETE", &path, &boss, "boss", None).await;
    assert_eq!(status, 409, "{body}");
    let (status, body) = env
        .sensitive(
            "PUT",
            &closed,
            &boss,
            "boss",
            Some(json!({ "note": "bad" })),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["closed"]["note"], "bad", "{body}");
    assert!(body["closed"]["by"].is_string(), "{body}");
    // Without an owner, after their account was deleted, it can only stay closed or go.
    let owner = |owner: &'static str| {
        sqlx::query("UPDATE chat_communities SET owner = $2 WHERE id = $1")
            .bind(&id)
            .bind(owner)
            .execute(&env.pool)
    };
    owner("").await.unwrap();
    let (status, body) = env.approved("DELETE", &closed, &boss, "boss", None).await;
    assert_eq!(status, 409, "{body}");
    owner("x@example.org").await.unwrap();
    let (status, _) = env.approved("DELETE", &closed, &boss, "boss", None).await;
    assert_eq!(status, 204);
    let (_, body) = env.get(&list, &boss).await;
    assert!(body["communities"][0].get("closed").is_none(), "{body}");
    let (status, _) = env
        .approved("PUT", &closed, &boss, "boss", Some(json!({})))
        .await;
    assert_eq!(status, 200);
    let (status, body) = env.approved("DELETE", &path, &boss, "boss", None).await;
    assert_eq!(status, 204, "{body}");
    let (_, body) = env.get(&list, &boss).await;
    assert_eq!(body["total"], 0, "{body}");
    for (method, path) in [("PUT", &closed), ("DELETE", &closed), ("DELETE", &path)] {
        let (status, body) = env
            .approved(method, path, &boss, "boss", Some(json!({})))
            .await;
        assert_eq!(status, 404, "{method} {path} {body}");
    }
    // Its reports stay in the inbox, those of auto-moderation apart.
    let (status, body) = env
        .get(&format!("/admin/reports/message/m1-{domain}"), &boss)
        .await;
    assert_eq!(status, 200, "{body}");
    let community = format!("c-{domain}");
    assert_eq!(
        body["community"],
        json!({ "id": community, "name": community, "deleted": true })
    );
}
