// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The account client against a stand-in server that answers with the documented bodies of
//! `docs/admin-api.md`. The real routes are tested in `harmony-server` (`tests/admin.rs`).

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    extract::Query,
    http::{HeaderMap, StatusCode},
    routing::{get, patch, post},
};
use harmony_client::login::{AccountClient, Hsat, LoginError, StepUpPrompt};
use serde_json::{Value, json};
use std::{collections::HashMap, time::Duration};

type Seen = Arc<Mutex<Vec<(String, Value)>>>;

fn user() -> Value {
    json!({ "id": "u1", "username": "alice", "display_name": "Alice", "first_name": "Alice",
        "last_name": "", "email": "alice@example.org", "is_admin": false, "disabled": false,
        "last_seen_at": 1_700_000_000 })
}

fn server() -> Value {
    json!({ "domain": "evil.test", "people": 3, "members": 1, "reports": 2,
        "last_seen_at": 1_700_000_000, "blocked": "admin", "subdomains": true,
        "covered_by": "evil.test", "note": "spam", "by": "alice@example.org",
        "at": 1_700_000_100 })
}

async fn start() -> (String, Seen) {
    let seen: Seen = Arc::default();
    let record =
        |seen: &Seen, what: &str, body: Value| seen.lock().unwrap().push((what.into(), body));
    let app = Router::new()
        .route("/.p2/harmony-admin/v0/me", get({
            let seen = seen.clone();
            move |headers: HeaderMap| async move {
                seen.lock().unwrap().push(("me".into(), json!(headers["authorization"].to_str().unwrap())));
                Json(json!({ "user": user(), "is_admin": true, "passkeys": [
                    { "id": "p1", "name": "Laptop", "created_at": "2026-12-01T10:00:00Z" }] }))
            }
        }).patch({
            let seen = seen.clone();
            move |Json(body): Json<Value>| async move {
                seen.lock().unwrap().push(("profile".into(), body));
                Json(user())
            }
        }))
        .route("/.p2/harmony-admin/v0/me/login-link", post(|| async {
            Json(json!({ "url": "http://pid/lc/abc123", "token": "abc123", "expires_at": 1_700_000_900 }))
        }))
        .route("/.p2/harmony-admin/v0/admin/users", get(|Query(q): Query<HashMap<String, String>>| async move {
            assert_eq!(q["search"], "al ice");
            Json(json!({ "users": [user()], "total": 1, "page": 1, "pages": 1 }))
        }))
        .route("/.p2/harmony-admin/v0/admin/signup-links", post({
            let seen = seen.clone();
            move |Json(body): Json<Value>| async move {
                seen.lock().unwrap().push(("signup".into(), body));
                (StatusCode::CREATED, Json(json!({ "id": "s1", "url": "http://pid/st/x",
                    "expires_at": "2030-01-01T00:00:00Z", "usage_limit": 3, "usage_count": 0 })))
            }
        }))
        .route("/.p2/harmony-admin/v0/admin/users/u1/disable", post(|| async {
            (StatusCode::FORBIDDEN, Json(json!({ "detail": "this needs a server administrator" })))
        }))
        .route("/.p2/harmony-admin/v0/admin/users/u1/admin", axum::routing::put({
            let seen = seen.clone();
            move |Json(body): Json<Value>| async move {
                seen.lock().unwrap().push(("admin".into(), body.clone()));
                let mut u = user();
                u["is_admin"] = body["admin"].clone();
                u["admin_by_config"] = json!(false);
                Json(u)
            }
        }))
        .route("/.p2/harmony-admin/v0/admin/servers", get(|Query(q): Query<HashMap<String, String>>| async move {
            assert_eq!(q["search"], "evil");
            Json(json!({ "servers": [server()], "total": 1, "page": 1, "pages": 1 }))
        }))
        .route("/.p2/harmony-admin/v0/admin/servers/evil.test", axum::routing::put({
            let seen = seen.clone();
            move |Json(body): Json<Value>| async move {
                seen.lock().unwrap().push(("block".into(), body));
                Json(server())
            }
        }).delete({
            let seen = seen.clone();
            move || async move {
                seen.lock().unwrap().push(("unblock".into(), Value::Null));
                StatusCode::NO_CONTENT
            }
        }))
        .merge(report_routes(&seen))
        .route("/.p2/harmony-admin/v0/admin/settings", patch(|Json(body): Json<Value>| async move {
            Json(json!({ "allow_signups": if body["allow_signups"].is_null() { json!("withToken") } else { body["allow_signups"].clone() }, "email_login_codes": true, "smtp_configured": false,
                "community_creation": if body["community_creation"].is_null() { json!({}) } else { body["community_creation"].clone() } }))
        }));
    let _ = record;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, seen)
}

fn report_routes(seen: &Seen) -> Router {
    Router::new()
        .route("/.p2/harmony-admin/v0/admin/reports", get(|Query(q): Query<HashMap<String, String>>| async move {
            assert_eq!((q["status"].as_str(), q["kind"].as_str(), q["domain"].as_str()), ("open", "", "evil.test"));
            Json(json!({ "reports": [report()], "total": 1, "open": 3, "page": 1, "pages": 1 }))
        }))
        .route("/.p2/harmony-admin/v0/admin/reports/request/r1", get(|| async {
            let mut one = report();
            one["sealed"] = json!(true);
            one["messages"] = json!([]);
            Json(one)
        }).patch({
            let seen = seen.clone();
            move |Json(body): Json<Value>| async move {
                seen.lock().unwrap().push(("settle".into(), body));
                let mut one = report();
                one["sealed"] = json!(false);
                one["messages"] = json!([{ "author": "a@evil.test", "at": 7, "text": "hi", "attachments": 1 }]);
                Json(one)
            }
        }))
        .route("/.p2/harmony-admin/v0/admin/communities", get(|| async {
            Json(json!({ "communities": [community()], "total": 1, "page": 1, "pages": 1 }))
        }))
        .route("/.p2/harmony-admin/v0/admin/communities/c1/closed", axum::routing::put({
            let seen = seen.clone();
            move |Json(body): Json<Value>| async move {
                seen.lock().unwrap().push(("close".into(), body));
                let mut one = community();
                one["closed"] = json!({ "by": "boss@a.test", "at": 9, "note": "bad" });
                Json(one)
            }
        }).delete(|| async { StatusCode::NO_CONTENT }))
        .route("/.p2/harmony-admin/v0/admin/communities/c1", axum::routing::delete(|| async { StatusCode::NO_CONTENT }))
}

fn client(url: &str) -> AccountClient {
    AccountClient::new(
        harmony_client::tls::http_client().unwrap(),
        url,
        Hsat::new("hsat_test"),
    )
    .unwrap()
}

#[tokio::test]
async fn own_account_calls_decode_and_send_the_token() {
    let (url, seen) = start().await;
    let c = client(&url);
    let me = c.me().await.unwrap();
    assert!(me.is_admin);
    assert_eq!(me.user.username, "alice");
    assert_eq!(me.passkeys[0].name, "Laptop");
    assert_eq!(seen.lock().unwrap()[0].1, "Bearer hsat_test");
    let link = c
        .login_link(&StepUpPrompt::with_proof(None), None)
        .await
        .unwrap();
    assert_eq!(link.url, "http://pid/lc/abc123");
    assert_eq!(link.token, "abc123");
    c.update_profile(&StepUpPrompt::with_proof(None), Some("Alice L"), None)
        .await
        .unwrap();
    let body = seen
        .lock()
        .unwrap()
        .iter()
        .find(|(k, _)| k == "profile")
        .unwrap()
        .1
        .clone();
    assert_eq!(body["display_name"], "Alice L");
    assert!(body["email"].is_null());
}

#[tokio::test]
async fn administration_calls_decode() {
    let (url, seen) = start().await;
    let c = client(&url);
    let list = c.users("al ice", 1).await.unwrap();
    assert_eq!(list.users[0].last_seen_at, Some(1_700_000_000));
    let link = c.create_signup_link(24, 3).await.unwrap();
    assert_eq!(link.usage_limit, 3);
    assert_eq!(
        seen.lock()
            .unwrap()
            .iter()
            .find(|(k, _)| k == "signup")
            .unwrap()
            .1,
        json!({ "hours": 24, "uses": 3 })
    );
    let promoted = c
        .set_user_admin(&StepUpPrompt::with_proof(None), "u1", true)
        .await
        .unwrap();
    assert!(promoted.is_admin && !promoted.admin_by_config);
    assert_eq!(
        seen.lock()
            .unwrap()
            .iter()
            .find(|(k, _)| k == "admin")
            .unwrap()
            .1,
        json!({ "admin": true })
    );
    let settings = c.set_settings(Some("disabled"), None, None).await.unwrap();
    assert_eq!(settings.allow_signups, "disabled");
    let policy = harmony_client::chat::CreationPolicy {
        local: "admins".into(),
        foreign: "allowlist".into(),
        foreign_allow: vec!["b.test".into()],
    };
    let settings = c.set_settings(None, None, Some(&policy)).await.unwrap();
    assert_eq!(settings.community_creation, policy);
}

#[tokio::test]
async fn a_refused_sensitive_call_reports_the_servers_reason() {
    let (url, _) = start().await;
    let prompt = StepUpPrompt::new(
        |_| panic!("no confirmation expected"),
        Duration::from_secs(1),
    );
    let err = client(&url).disable_user(&prompt, "u1").await.unwrap_err();
    assert!(
        matches!(err, LoginError::Server { status: 403, ref detail, .. } if detail.contains("administrator")),
        "{err:?}"
    );
}

#[tokio::test]
async fn server_block_calls_decode() {
    let (url, seen) = start().await;
    let c = client(&url);
    let list = c.servers("evil", 1).await.unwrap();
    assert_eq!(list.servers[0].blocked, "admin");
    assert_eq!(list.servers[0].reports, 2);
    let prompt = StepUpPrompt::with_proof(None);
    let server = c
        .block_server(&prompt, "evil.test", true, Some("spam"))
        .await
        .unwrap();
    assert_eq!(server.covered_by.as_deref(), Some("evil.test"));
    c.unblock_server(&prompt, "evil.test").await.unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].1, json!({ "subdomains": true, "note": "spam" }));
    assert_eq!(seen[1].0, "unblock");
}

fn report() -> Value {
    json!({ "id": "r1", "kind": "request", "reason": null, "created_at": 5, "reporter": "b@a.test",
        "author": "a@evil.test", "domain": "evil.test", "status": "open" })
}

fn community() -> Value {
    json!({ "id": "c1", "name": "Club", "owner": "a@a.test", "members": 2, "reports": 1,
        "created_at": 3 })
}

#[tokio::test]
async fn report_inbox_and_community_calls_decode() {
    let (url, seen) = start().await;
    let c = client(&url);
    let list = c
        .reports(Some("open"), None, Some("evil.test"), 1)
        .await
        .unwrap();
    assert_eq!((list.open, list.reports[0].reason.as_deref()), (3, None));
    assert!(c.report("request", "r1").await.unwrap().sealed);
    let prompt = StepUpPrompt::with_proof(None);
    let settled = c
        .set_report_status(&prompt, "request", "r1", "resolved", Some("done"))
        .await
        .unwrap();
    assert_eq!(settled.messages[0].attachments, 1);
    let list = c.communities("cl", 1).await.unwrap();
    assert!(list.communities[0].closed.is_none());
    let closed = c.close_community(&prompt, "c1", Some("bad")).await.unwrap();
    assert_eq!(closed.closed.unwrap().at, 9);
    c.open_community(&prompt, "c1").await.unwrap();
    c.delete_community(&prompt, "c1").await.unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].1, json!({ "status": "resolved", "note": "done" }));
    assert_eq!(seen[1].1, json!({ "note": "bad" }));
}
