// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Automated actors (core §6.9: owner routes in `harmony-admin`, the key exchange in core) and
//! the device authorization flow (§6.10), against a fake identity provider and the real
//! database. Runs only when `HARMONY_TEST_DATABASE_URL` points at a disposable Postgres.

#![allow(clippy::assert_is_empty)]

#[path = "fixtures/idp_keys.rs"]
mod keys;

use std::{sync::Arc, time::Duration};

use axum::{Json, Router, routing::get};
use harmony_core::fid::Fid;
use harmony_server::{
    ApiError, AppState, Config,
    auth::{ActorLookup, IdpSettings, hash_secret, new_hsat, unix_now},
    gateway::BoxFuture,
    idp::pocket_id::OidcEndpoints,
    repo::{
        ActorRepo,
        sessions::{NewCode, NewSession, SessionRepo},
    },
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::net::TcpListener;
use uuid::Uuid;

const ADMIN: &str = "/.p2/harmony-admin/v0";
const CORE: &str = "/.p2/core/v1";

/// People signed in through the identity provider have no account row in these tests; bots
/// and every other account that has one are active as the row says.
struct Accounts(PgPool);

impl ActorLookup for Accounts {
    fn find_by_external_id<'a>(
        &'a self,
        _: &'a str,
    ) -> BoxFuture<'a, Result<Option<Fid>, ApiError>> {
        Box::pin(async { Ok(None) })
    }

    fn is_active<'a>(&'a self, fid: &'a Fid) -> BoxFuture<'a, Result<bool, ApiError>> {
        Box::pin(async move {
            let row = ActorRepo::new(self.0.clone())
                .find_by_localpart(fid.local_name())
                .await?;
            Ok(row.is_none_or(|actor| actor.active))
        })
    }
}

struct Env {
    url: String,
    tag: String,
    idp: String,
    pool: PgPool,
    http: reqwest::Client,
}

async fn env() -> Option<Env> {
    let Ok(db) = std::env::var("HARMONY_TEST_DATABASE_URL") else {
        eprintln!("skipped: HARMONY_TEST_DATABASE_URL not set");
        return None;
    };
    harmony_server::tls::install_crypto_provider();
    let pool = harmony_server::db::connect(&db, Duration::from_secs(30), 5)
        .await
        .unwrap();
    harmony_server::db::migrate(&pool).await.unwrap();
    let idp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idp = format!("http://{}", idp_listener.local_addr().unwrap());
    let idp_app = Router::new().route("/jwks", get(|| async { Json(keys::jwks(&["key-a"])) }));
    tokio::spawn(async move { axum::serve(idp_listener, idp_app).await.unwrap() });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let config = Config::from_sources(None, |name| match name {
        "HARMONY_DATABASE_URL" => Some(db.clone()),
        "HARMONY_DOMAIN" => Some("example.org".into()),
        "HARMONY_PUBLIC_URL" => Some(url.clone()),
        "HARMONY_WEB_DIR" => Some("/nonexistent/harmony-web".into()),
        "HARMONY_OIDC_DISCOVERY_URL" => Some(format!("{idp}/.well-known/openid-configuration")),
        _ => None,
    })
    .unwrap();
    let state = AppState::new(config, pool.clone());
    state
        .auth
        .set_actor_lookup(Arc::new(Accounts(pool.clone())));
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
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let tag = format!("{:x}", Uuid::new_v4().as_u128() & 0xffff_ffff);
    Some(Env {
        url,
        tag,
        idp,
        pool,
        http: harmony_server::tls::client(),
    })
}

/// A person: their identity provider subject and a signed-in session.
struct Person {
    sub: String,
    fid: String,
    hsat: String,
}

impl Env {
    async fn person(&self, name: &str) -> Person {
        let sub = format!("{name}-{}", self.tag);
        let fid = format!("{sub}@example.org");
        let repo = SessionRepo::new(self.pool.clone());
        let id = repo
            .create_pending_session(
                &NewSession {
                    actor_fid: &fid,
                    iss: &self.idp,
                    sub: &sub,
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
        let (hsat, hash) = new_hsat();
        repo.set_token(id, &hash).await.unwrap().unwrap();
        Person { sub, fid, hsat }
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
        token: Option<&str>,
        proof: Option<&str>,
        body: Option<Value>,
    ) -> (u16, Value) {
        let mut request = self
            .http
            .request(method.parse().unwrap(), format!("{}{path}", self.url));
        if let Some(token) = token {
            request = request.bearer_auth(token);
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

    /// A sensitive call: first the challenge, then the proof of `person`.
    async fn sensitive(
        &self,
        method: &str,
        path: &str,
        person: &Person,
        body: Option<Value>,
    ) -> (u16, Value) {
        let (status, challenge) = self
            .call(method, path, Some(&person.hsat), None, body.clone())
            .await;
        assert_eq!(
            status, 401,
            "{method} {path} asks for the step-up: {challenge}"
        );
        assert_eq!(challenge["type"], "sensitive_action_required");
        let proof = self.proof(&person.sub, challenge["nonce"].as_str().unwrap());
        self.call(method, path, Some(&person.hsat), Some(&proof), body)
            .await
    }

    /// Makes a bot owned by `owner`; returns (bot id, username, secret).
    async fn bot(&self, owner: &Person, name: &str) -> (String, String, String) {
        let username = format!("{name}-{}", self.tag);
        let (status, body) = self
            .sensitive(
                "POST",
                &format!("{ADMIN}/me/bots"),
                owner,
                Some(json!({ "username": username, "name": "Test bot" })),
            )
            .await;
        assert_eq!(status, 201, "{body}");
        (
            body["bot"]["id"].as_str().unwrap().to_owned(),
            username,
            body["secret"].as_str().unwrap().to_owned(),
        )
    }

    /// Exchanges a key for a session token.
    async fn bot_login(&self, key: &str) -> (u16, Value) {
        self.call(
            "POST",
            &format!("{CORE}/bot/token"),
            Some(key),
            None,
            Some(json!({ "client_hint": "my bot" })),
        )
        .await
    }
}

// ---------------------------------------------------------------- bots

#[tokio::test]
async fn creating_a_bot_needs_the_step_up_and_shows_the_key_once() {
    let Some(env) = env().await else { return };
    let alice = env.person("alice").await;
    let (id, username, secret) = env.bot(&alice, "helper").await;
    assert!(secret.starts_with("bsat_"), "{secret}");

    let (status, list) = env
        .call(
            "GET",
            &format!("{ADMIN}/me/bots"),
            Some(&alice.hsat),
            None,
            None,
        )
        .await;
    assert_eq!(status, 200);
    let bots = list["bots"].as_array().unwrap();
    assert_eq!(bots.len(), 1);
    assert_eq!(bots[0]["id"], id.as_str());
    assert_eq!(bots[0]["fid"], format!("{username}@example.org"));
    assert_eq!(bots[0]["name"], "Test bot");
    let keys = bots[0]["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0]["hint"], &secret[secret.len() - 4..]);
    assert!(
        !list.to_string().contains(&secret),
        "the secret is never listed again"
    );

    // The username is taken for good, and malformed ones are refused.
    let (status, _) = env
        .sensitive(
            "POST",
            &format!("{ADMIN}/me/bots"),
            &alice,
            Some(json!({ "username": username, "name": "Again" })),
        )
        .await;
    assert_eq!(status, 409);
    let (status, _) = env
        .call(
            "POST",
            &format!("{ADMIN}/me/bots"),
            Some(&alice.hsat),
            None,
            Some(json!({ "username": "Not Valid!", "name": "x" })),
        )
        .await;
    assert_eq!(status, 422, "a bad username is refused before the step-up");
    // Without a session nothing works.
    let (status, _) = env
        .call("GET", &format!("{ADMIN}/me/bots"), None, None, None)
        .await;
    assert_eq!(status, 401);
}

#[tokio::test]
async fn a_key_is_traded_for_a_session_that_works_like_any_other() {
    let Some(env) = env().await else { return };
    let alice = env.person("alice").await;
    let (_, username, secret) = env.bot(&alice, "chatty").await;
    let (status, token) = env.bot_login(&secret).await;
    assert_eq!(status, 200, "{token}");
    let hsat = token["access_token"].as_str().unwrap();
    assert_eq!(token["token_type"], "Bearer");
    assert_eq!(token["session"]["initial_id_cert_issued"], false);
    assert_eq!(token["session"]["fid"], format!("{username}@example.org"));
    assert_eq!(token["session"]["client_hint"], "my bot");
    let (status, sessions) = env
        .call("GET", &format!("{CORE}/sessions"), Some(hsat), None, None)
        .await;
    assert_eq!(status, 200);
    assert_eq!(sessions["sessions"].as_array().unwrap().len(), 1);
    // Each login is its own session.
    let (_, second) = env.bot_login(&secret).await;
    assert_ne!(second["access_token"], token["access_token"]);

    for key in ["bsat_nonsense", "hsat_nonsense", ""] {
        let (status, _) = env.bot_login(key).await;
        assert_eq!(status, 401, "{key:?}");
    }
    // An HSAT is not a key.
    let (status, _) = env.bot_login(hsat).await;
    assert_eq!(status, 401);
}

#[tokio::test]
async fn revoking_a_key_ends_its_sessions_and_other_keys_stay() {
    let Some(env) = env().await else { return };
    let alice = env.person("alice").await;
    let (id, _, first) = env.bot(&alice, "keys").await;
    let (status, added) = env
        .sensitive(
            "POST",
            &format!("{ADMIN}/me/bots/{id}/keys"),
            &alice,
            Some(json!({ "name": "second" })),
        )
        .await;
    assert_eq!(status, 201, "{added}");
    let second = added["secret"].as_str().unwrap().to_owned();
    let second_id = added["key"]["id"].as_str().unwrap().to_owned();
    assert_ne!(first, second);
    let (_, a) = env.bot_login(&first).await;
    let (_, b) = env.bot_login(&second).await;
    let (a, b) = (
        a["access_token"].as_str().unwrap(),
        b["access_token"].as_str().unwrap(),
    );

    let (status, _) = env
        .sensitive(
            "DELETE",
            &format!("{ADMIN}/me/bots/{id}/keys/{second_id}"),
            &alice,
            None,
        )
        .await;
    assert_eq!(status, 204);
    let (status, _) = env.bot_login(&second).await;
    assert_eq!(status, 401, "a revoked key cannot log in");
    let (status, _) = env
        .call("GET", &format!("{CORE}/sessions"), Some(b), None, None)
        .await;
    assert_eq!(status, 401, "its sessions ended");
    let (status, _) = env
        .call("GET", &format!("{CORE}/sessions"), Some(a), None, None)
        .await;
    assert_eq!(status, 200, "the other key's sessions did not");
    let (_, list) = env
        .call(
            "GET",
            &format!("{ADMIN}/me/bots"),
            Some(&alice.hsat),
            None,
            None,
        )
        .await;
    assert_eq!(list["bots"][0]["keys"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn deleting_a_bot_needs_the_step_up_and_ends_everything_for_good() {
    let Some(env) = env().await else { return };
    let alice = env.person("alice").await;
    let bob = env.person("bob").await;
    let (id, username, secret) = env.bot(&alice, "doomed").await;
    let (_, token) = env.bot_login(&secret).await;
    let hsat = token["access_token"].as_str().unwrap();

    // Another person cannot see or delete it.
    let (status, _) = env
        .call(
            "DELETE",
            &format!("{ADMIN}/me/bots/{id}"),
            Some(&bob.hsat),
            None,
            None,
        )
        .await;
    assert_eq!(status, 404, "no challenge for somebody else's bot");
    let (status, _) = env
        .call("GET", &format!("{CORE}/sessions"), Some(hsat), None, None)
        .await;
    assert_eq!(status, 200);

    let (status, _) = env
        .sensitive("DELETE", &format!("{ADMIN}/me/bots/{id}"), &alice, None)
        .await;
    assert_eq!(status, 204);
    let (status, _) = env
        .call("GET", &format!("{CORE}/sessions"), Some(hsat), None, None)
        .await;
    assert_eq!(status, 401, "its session ended");
    let (status, _) = env.bot_login(&secret).await;
    assert_eq!(status, 401, "its key stopped working");
    let (_, list) = env
        .call(
            "GET",
            &format!("{ADMIN}/me/bots"),
            Some(&alice.hsat),
            None,
            None,
        )
        .await;
    assert!(list["bots"].as_array().unwrap().is_empty());
    // The FID is never given out again.
    let (status, _) = env
        .sensitive(
            "POST",
            &format!("{ADMIN}/me/bots"),
            &alice,
            Some(json!({ "username": username, "name": "Back" })),
        )
        .await;
    assert_eq!(status, 409);
}

#[tokio::test]
async fn bots_cannot_manage_bots_or_approve_devices() {
    let Some(env) = env().await else { return };
    let alice = env.person("alice").await;
    let (_, _, secret) = env.bot(&alice, "limited").await;
    let (_, token) = env.bot_login(&secret).await;
    let hsat = token["access_token"].as_str().unwrap();
    for (method, path, body) in [
        ("GET", format!("{ADMIN}/me/bots"), None),
        (
            "POST",
            format!("{ADMIN}/me/bots"),
            Some(json!({ "username": "x1", "name": "x" })),
        ),
        (
            "POST",
            format!("{CORE}/device/preview"),
            Some(json!({ "user_code": "BCDF-GHJK" })),
        ),
        (
            "POST",
            format!("{CORE}/device/approve"),
            Some(json!({ "user_code": "BCDF-GHJK" })),
        ),
    ] {
        let (status, _) = env.call(method, &path, Some(hsat), None, body).await;
        assert_eq!(status, 403, "{method} {path}");
    }
}

// ---------------------------------------------------------------- device flow

async fn start_device(env: &Env, hint: Option<&str>) -> Value {
    let body = hint.map(|h| json!({ "client_hint": h }));
    let (status, started) = env
        .call(
            "POST",
            &format!("{CORE}/device/authorize"),
            None,
            None,
            body,
        )
        .await;
    assert_eq!(status, 200, "{started}");
    started
}

async fn poll(env: &Env, device_code: &str) -> (u16, Value) {
    env.call(
        "POST",
        &format!("{CORE}/device/token"),
        None,
        None,
        Some(json!({ "device_code": device_code })),
    )
    .await
}

/// Lets the next poll through without waiting out the interval.
async fn allow_poll(env: &Env, device_code: &str) {
    sqlx::query("UPDATE device_authorizations SET last_poll_at = now() - interval '1 hour' WHERE device_code_hash = $1")
        .bind(hash_secret(device_code))
        .execute(&env.pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_device_gets_its_session_once_a_signed_in_device_approves() {
    let Some(env) = env().await else { return };
    let alice = env.person("alice").await;
    let started = start_device(&env, Some("Living room TV")).await;
    let device_code = started["device_code"].as_str().unwrap();
    let user_code = started["user_code"].as_str().unwrap();
    assert_eq!(user_code.len(), 9);
    assert_eq!(started["verification_uri"], format!("{}/device", env.url));
    assert_eq!(
        started["verification_uri_complete"],
        format!("{}/device?user_code={user_code}", env.url)
    );
    assert!(started["expires_in"].as_u64().unwrap() <= 600);
    assert!(started["interval"].as_u64().unwrap() >= 5);

    let (status, pending) = poll(&env, device_code).await;
    assert_eq!(
        (status, pending["error"].as_str()),
        (400, Some("authorization_pending"))
    );
    // Polling again at once is too fast.
    let (status, slow) = poll(&env, device_code).await;
    assert_eq!((status, slow["error"].as_str()), (400, Some("slow_down")));

    // The signed-in person sees what they approve, typing the code sloppily.
    let sloppy = user_code.to_lowercase().replace('-', " ");
    let (status, preview) = env
        .call(
            "POST",
            &format!("{CORE}/device/preview"),
            Some(&alice.hsat),
            None,
            Some(json!({ "user_code": sloppy })),
        )
        .await;
    assert_eq!(status, 200, "{preview}");
    assert_eq!(preview["client_hint"], "Living room TV");
    // Approving is a sensitive action.
    let (status, approved) = env
        .sensitive(
            "POST",
            &format!("{CORE}/device/approve"),
            &alice,
            Some(json!({ "user_code": user_code })),
        )
        .await;
    assert_eq!(status, 204, "{approved}");

    allow_poll(&env, device_code).await;
    let (status, token) = poll(&env, device_code).await;
    assert_eq!(status, 200, "{token}");
    assert_eq!(token["token_type"], "Bearer");
    assert_eq!(token["session"]["fid"], alice.fid);
    assert_eq!(token["session"]["client_hint"], "Living room TV");
    let hsat = token["access_token"].as_str().unwrap();
    let (status, sessions) = env
        .call("GET", &format!("{CORE}/sessions"), Some(hsat), None, None)
        .await;
    assert_eq!(status, 200);
    assert_eq!(
        sessions["sessions"].as_array().unwrap().len(),
        2,
        "the TV and the approver"
    );

    // A device code is single use.
    allow_poll(&env, device_code).await;
    let (status, again) = poll(&env, device_code).await;
    assert_eq!(
        (status, again["error"].as_str()),
        (400, Some("expired_token"))
    );
    // And so is the user code.
    let (status, _) = env
        .call(
            "POST",
            &format!("{CORE}/device/preview"),
            Some(&alice.hsat),
            None,
            Some(json!({ "user_code": user_code })),
        )
        .await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn denied_expired_and_unknown_codes_end_the_flow() {
    let Some(env) = env().await else { return };
    let alice = env.person("alice").await;
    let started = start_device(&env, None).await;
    let (device_code, user_code) = (
        started["device_code"].as_str().unwrap(),
        started["user_code"].as_str().unwrap(),
    );
    let (status, _) = env
        .call(
            "POST",
            &format!("{CORE}/device/deny"),
            Some(&alice.hsat),
            None,
            Some(json!({ "user_code": user_code })),
        )
        .await;
    assert_eq!(status, 204);
    allow_poll(&env, device_code).await;
    let (status, denied) = poll(&env, device_code).await;
    assert_eq!(
        (status, denied["error"].as_str()),
        (400, Some("access_denied"))
    );

    let started = start_device(&env, None).await;
    let device_code = started["device_code"].as_str().unwrap();
    sqlx::query("UPDATE device_authorizations SET expires_at = now() - interval '1 second' WHERE device_code_hash = $1")
        .bind(hash_secret(device_code))
        .execute(&env.pool)
        .await
        .unwrap();
    let (status, expired) = poll(&env, device_code).await;
    assert_eq!(
        (status, expired["error"].as_str()),
        (400, Some("expired_token"))
    );
    // An expired code cannot be approved.
    let (status, _) = env
        .sensitive(
            "POST",
            &format!("{CORE}/device/approve"),
            &alice,
            Some(json!({ "user_code": started["user_code"] })),
        )
        .await;
    assert_eq!(status, 404);

    let (status, unknown) = poll(&env, "dev_unknown").await;
    assert_eq!(
        (status, unknown["error"].as_str()),
        (400, Some("expired_token"))
    );
}

#[tokio::test]
async fn guessing_user_codes_is_limited_and_the_hint_is_checked() {
    let Some(env) = env().await else { return };
    let alice = env.person("alice").await;
    let mut last = 0;
    for _ in 0..15 {
        let (status, _) = env
            .call(
                "POST",
                &format!("{CORE}/device/preview"),
                Some(&alice.hsat),
                None,
                Some(json!({ "user_code": "BCDF-GHJK" })),
            )
            .await;
        last = status;
        if status == 429 {
            break;
        }
        assert_eq!(status, 404);
    }
    assert_eq!(last, 429, "too many wrong codes");
    let (status, _) = env
        .call(
            "POST",
            &format!("{CORE}/device/authorize"),
            None,
            None,
            Some(json!({ "client_hint": "x".repeat(129) })),
        )
        .await;
    assert!(status == 400 || status == 422, "{status}");
}

#[tokio::test]
async fn the_verification_page_names_the_steps() {
    let Some(env) = env().await else { return };
    let response = env
        .http
        .get(format!("{}/device?user_code=BCDF-GHJK", env.url))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let page = response.text().await.unwrap();
    assert!(page.contains("BCDF-GHJK"), "{page}");
    assert!(page.contains("Approve a sign-in"), "{page}");
}
