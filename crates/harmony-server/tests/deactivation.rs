// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Deactivating or deleting an actor through SCIM ends its sessions at once: HSATs revoked,
//! chat devices retired. Runs only when `HARMONY_TEST_DATABASE_URL` points at a disposable
//! Postgres.

mod common;

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use harmony_server::{
    AppState,
    idp::pocket_id::{Credentials, PgStore, Store},
    repo::sessions::{CodeOutcome, NewCode, NewSession, SessionRepo},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const TOKEN: &str = "test-scim-token";
const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

struct Harness {
    router: Router,
    pool: PgPool,
    state: AppState,
}

async fn harness() -> Option<Harness> {
    let Ok(url) = std::env::var("HARMONY_TEST_DATABASE_URL") else {
        eprintln!("skipped: HARMONY_TEST_DATABASE_URL not set");
        return None;
    };
    let pool = harmony_server::db::connect(&url, std::time::Duration::from_secs(30), 5)
        .await
        .unwrap();
    harmony_server::db::migrate(&pool).await.unwrap();
    PgStore(pool.clone())
        .save(&Credentials {
            client_id: "harmony".into(),
            client_secret: "x".into(),
            scim_token: TOKEN.into(),
            admin_setup_done: true,
        })
        .await
        .unwrap();
    let state = common::state(common::config(&[]), pool.clone());
    let router = harmony_server::router(state.clone());
    Some(Harness {
        router,
        pool,
        state,
    })
}

impl Harness {
    async fn scim(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/.p2/core/v1/scim/v2{path}"))
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"));
        let body = body.map_or_else(Body::empty, |b| {
            request =
                std::mem::take(&mut request).header(header::CONTENT_TYPE, "application/scim+json");
            Body::from(b.to_string())
        });
        let response = self
            .router
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// A user with an active session that has a chat device (and one device that has none).
    async fn user_with_devices(&self) -> (String, String, Uuid, String) {
        let name = format!("deact{}", Uuid::new_v4().simple());
        let body = json!({"schemas": [USER], "userName": name, "externalId": format!("ext-{name}"),
            "displayName": "D", "name": {"givenName": "G", "familyName": "F"},
            "emails": [{"value": format!("{name}@example.org"), "primary": true}], "active": true});
        let (status, user) = self.scim(Method::POST, "/Users", Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{user}");
        let id = user["id"].as_str().unwrap().to_owned();
        let actor = self
            .state
            .actors()
            .find_by_id(id.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        let fid = format!("{}@example.org", actor.localpart);
        let repo = SessionRepo::new(self.pool.clone());
        let code = Uuid::new_v4().simple().to_string().into_bytes();
        let session = repo
            .create_pending_session(
                &NewSession {
                    actor_fid: &fid,
                    iss: "https://idp.test",
                    sub: "sub",
                    sid: None,
                    scopes: "openid",
                    client_hint: None,
                },
                &NewCode {
                    code_hash: &code,
                    redirect_uri: "http://127.0.0.1:4000/callback",
                    code_challenge: &"c".repeat(43),
                    ttl_secs: 60,
                },
            )
            .await
            .unwrap();
        assert!(matches!(
            repo.redeem_code(&code).await.unwrap(),
            CodeOutcome::Redeemed(_)
        ));
        let token = format!("hsat_{}", Uuid::new_v4().simple());
        repo.set_token(session, &harmony_server::auth::hash_secret(&token))
            .await
            .unwrap()
            .unwrap();
        let serial = u64::from(rand::random::<u32>()) + 1_000_000;
        assert!(
            repo.consume_initial_allowance(session, "devsess", serial, 4_000_000_000)
                .await
                .unwrap()
        );
        for dev in ["devsess", "devplain"] {
            sqlx::query(
                "INSERT INTO chat_devices (fid, session_id, last_seen, created_at) VALUES ($1, $2, 1, 1)",
            )
            .bind(&fid)
            .bind(dev)
            .execute(&self.pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO chat_key_packages (fid, session_id, key_package, created_at) VALUES ($1, $2, 'kp', 1)",
            )
            .bind(&fid)
            .bind(dev)
            .execute(&self.pool)
            .await
            .unwrap();
        }
        (id, fid, session, token)
    }

    async fn assert_ended(&self, fid: &str, session: Uuid) {
        let revoked: bool =
            sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM sessions WHERE id = $1")
                .bind(session)
                .fetch_one(&self.pool)
                .await
                .unwrap();
        assert!(revoked, "the HSAT session is revoked");
        let retired: Vec<bool> =
            sqlx::query_scalar("SELECT retired FROM chat_devices WHERE fid = $1")
                .bind(fid)
                .fetch_all(&self.pool)
                .await
                .unwrap();
        assert_eq!(retired, [true, true], "every chat device is retired");
        let packages: i64 =
            sqlx::query_scalar("SELECT count(*) FROM chat_key_packages WHERE fid = $1")
                .bind(fid)
                .fetch_one(&self.pool)
                .await
                .unwrap();
        assert_eq!(packages, 0);
    }
}

#[tokio::test]
async fn deactivating_through_scim_ends_sessions_and_retires_devices() {
    let Some(h) = harness().await else { return };
    let (id, fid, session, _) = h.user_with_devices().await;
    let ops = json!({"schemas": [PATCH], "Operations": [{"op": "replace", "path": "active", "value": false}]});
    let (status, _) = h
        .scim(Method::PATCH, &format!("/Users/{id}"), Some(ops))
        .await;
    assert_eq!(status, StatusCode::OK);
    h.assert_ended(&fid, session).await;
}

#[tokio::test]
async fn deleting_through_scim_ends_sessions_and_retires_devices() {
    let Some(h) = harness().await else { return };
    let (id, fid, session, _) = h.user_with_devices().await;
    let (status, _) = h.scim(Method::DELETE, &format!("/Users/{id}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    h.assert_ended(&fid, session).await;
}

#[tokio::test]
async fn an_update_that_keeps_the_actor_active_ends_nothing() {
    let Some(h) = harness().await else { return };
    let (id, fid, session, _) = h.user_with_devices().await;
    let ops = json!({"schemas": [PATCH], "Operations": [{"op": "replace", "path": "name.givenName", "value": "New"}]});
    let (status, _) = h
        .scim(Method::PATCH, &format!("/Users/{id}"), Some(ops))
        .await;
    assert_eq!(status, StatusCode::OK);
    let revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM sessions WHERE id = $1")
            .bind(session)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert!(!revoked);
    let retired: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat_devices WHERE fid = $1 AND retired")
            .bind(&fid)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(retired, 0);
}

#[tokio::test]
async fn deleting_the_vault_with_a_real_hsat_needs_the_core_challenge() {
    let Some(h) = harness().await else { return };
    let (_, _, _, token) = h.user_with_devices().await;
    let request = |solution: Option<&str>| {
        let mut r = Request::builder()
            .method(Method::DELETE)
            .uri("/.p2/harmony-chat/v0/vault")
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        if let Some(s) = solution {
            r = r.header("X-P2-Sensitive-Solution", s);
        }
        r.body(Body::empty()).unwrap()
    };
    let response = h.router.clone().oneshot(request(None)).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["type"], "sensitive_action_required");
    assert!(body["nonce"].as_str().is_some_and(|n| n.len() >= 32));
    // A proof that is no ID token is refused, and the vault is not touched.
    let response = h
        .router
        .clone()
        .oneshot(request(Some("not-a-token")))
        .await
        .unwrap();
    assert!(
        matches!(
            response.status(),
            StatusCode::FORBIDDEN | StatusCode::SERVICE_UNAVAILABLE
        ),
        "{}",
        response.status()
    );
}
