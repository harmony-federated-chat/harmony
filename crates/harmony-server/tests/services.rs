// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Services, discovery and primary providers (core §7), and the default `harmony-chat`
//! registration. Needs `HARMONY_TEST_DATABASE_URL`.

mod common;

use std::sync::Arc;

use axum::{Router, http::StatusCode};
use harmony_core::fid::Fid;
use harmony_server::repo::{ActorData, ActorRepo};
use serde_json::{Value, json};
use sqlx::PgPool;

use common::{FakeAuthorizer, body_json, csr_pem, get, new_key, post, send, unique_fid};

const SERVICES: &str = "/.p2/core/v1/services";
const SENSITIVE: (&str, &str) = ("x-sensitive-action", "1");

struct Env {
    router: Router,
    pool: PgPool,
    authorizer: Arc<FakeAuthorizer>,
    state: harmony_server::AppState,
}

async fn env() -> Option<Env> {
    let pool = common::test_pool().await?;
    let authorizer = Arc::new(FakeAuthorizer::default());
    let state = common::state(
        common::config(&[("HARMONY_PUBLIC_URL", "https://home.example.org")]),
        pool.clone(),
    )
    .with_identity(common::identity())
    .with_issuance_authorizer(authorizer.clone());
    Some(Env {
        router: harmony_server::router(state.clone()),
        pool,
        authorizer,
        state,
    })
}

impl Env {
    /// A new actor with a first ID-Cert, so its token is bound to a session.
    async fn actor(&self, token: &str) -> Fid {
        let fid = unique_fid();
        ActorRepo::new(self.pool.clone())
            .create(&ActorData {
                external_id: format!("ext-{}", fid.local_name()),
                user_name: fid.local_name().to_owned(),
                localpart: fid.local_name().to_owned(),
                display_name: None,
                given_name: None,
                family_name: None,
                emails: Vec::new(),
                active: true,
            })
            .await
            .unwrap();
        self.authorizer.pending(token, &fid);
        let body = json!({ "idCsr": csr_pem(&fid, "laptop", &new_key()) });
        let response = post(
            &self.router,
            "/.p2/core/v1/idcert/generate",
            Some(token),
            None,
            &body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        fid
    }

    async fn call(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        sensitive: bool,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let headers: &[(&str, &str)] = if sensitive { &[SENSITIVE] } else { &[] };
        let response = send(&self.router, method, path, token, headers, body.as_ref()).await;
        let status = response.status();
        let text = common::body_string(response).await;
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    async fn register(
        &self,
        token: &str,
        service: &str,
        url: &str,
        primary: bool,
    ) -> (StatusCode, Value) {
        let body = json!({ "service": { "service": service, "url": url, "primary": primary } });
        self.call("POST", SERVICES, Some(token), false, Some(body))
            .await
    }

    async fn discover(&self, fid: &Fid, service: Option<&str>) -> (StatusCode, Value) {
        let path = match service {
            Some(s) => format!("{SERVICES}/discover/{fid}/{s}"),
            None => format!("{SERVICES}/discover/{fid}"),
        };
        self.call("GET", &path, None, false, None).await
    }
}

#[tokio::test]
async fn the_first_provider_becomes_the_primary_one() {
    let Some(env) = env().await else { return };
    let fid = env.actor("t-first").await;
    // The server registers harmony-chat for new actors; use another service here.
    let (status, body) = env
        .register("t-first", "voice", "https://v.example.org/", false)
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        body,
        json!({ "service": "voice", "url": "https://v.example.org", "primary": true })
    );
    let (status, body) = env.discover(&fid, Some("voice")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!([{ "service": "voice", "url": "https://v.example.org", "primary": true }])
    );
}

#[tokio::test]
async fn discovery_is_public_filters_by_service_and_reports_no_content_and_foreign_domains() {
    let Some(env) = env().await else { return };
    let fid = env.actor("t-disc").await;
    env.register("t-disc", "voice", "https://v.example.org", false)
        .await;
    let (_, all) = env.discover(&fid, None).await;
    let names: Vec<_> = all
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["service"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"voice") && names.contains(&"harmony-chat"),
        "{names:?}"
    );
    let (status, _) = env.discover(&fid, Some("nothing")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    // Nobody learns whether an account exists: an unknown actor offers nothing, too.
    let unknown = unique_fid();
    assert_eq!(env.discover(&unknown, None).await.0, StatusCode::NO_CONTENT);
    let foreign: Fid = "x@other.example".parse().unwrap();
    assert_eq!(env.discover(&foreign, None).await.0, StatusCode::NOT_FOUND);
    let (status, _) = env
        .call(
            "GET",
            &format!("{SERVICES}/discover/{fid}/Bad%20Name"),
            None,
            false,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, limited) = env
        .call(
            "GET",
            &format!("{SERVICES}/discover/{fid}?limit=1"),
            None,
            false,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(limited.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn registering_needs_an_authenticated_session_and_valid_input() {
    let Some(env) = env().await else { return };
    env.actor("t-reg").await;
    let body = json!({ "service": { "service": "voice", "url": "https://v.example.org", "primary": false } });
    let (status, _) = env
        .call("POST", SERVICES, None, false, Some(body.clone()))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = env
        .call("POST", SERVICES, Some("nope"), false, Some(body))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    for (service, url) in [
        ("Voice", "https://v.example.org"),
        ("voice", "ftp://v"),
        ("voice", "https://v/?q"),
    ] {
        let (status, _) = env.register("t-reg", service, url, false).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{service} {url}");
    }
    assert_eq!(
        env.register("t-reg", "voice", "https://v.example.org", false)
            .await
            .0,
        StatusCode::CREATED
    );
    // The same entry twice, also with a different spelling of the URL.
    assert_eq!(
        env.register("t-reg", "voice", "https://V.example.org/", false)
            .await
            .0,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn a_second_provider_is_not_primary_and_replacing_the_primary_is_a_sensitive_action() {
    let Some(env) = env().await else { return };
    let fid = env.actor("t-two").await;
    env.register("t-two", "voice", "https://one.example.org", false)
        .await;
    let (status, second) = env
        .register("t-two", "voice", "https://two.example.org", false)
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(second["primary"], false);

    // Registering as the primary replaces the existing primary: §7.3 calls that sensitive.
    let body = json!({ "service": { "service": "voice", "url": "https://three.example.org", "primary": true } });
    let (status, _) = env
        .call("POST", SERVICES, Some("t-two"), false, Some(body.clone()))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, third) = env
        .call("POST", SERVICES, Some("t-two"), true, Some(body))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(third["primary"], true);

    let (_, list) = env.discover(&fid, Some("voice")).await;
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 3);
    assert_eq!(
        list[0]["url"], "https://three.example.org",
        "the primary comes first"
    );
    assert_eq!(list.iter().filter(|s| s["primary"] == true).count(), 1);
}

#[tokio::test]
async fn changing_the_primary_provider_needs_the_sensitive_flow() {
    let Some(env) = env().await else { return };
    let fid = env.actor("t-prim").await;
    env.register("t-prim", "voice", "https://one.example.org", false)
        .await;
    env.register("t-prim", "voice", "https://two.example.org", false)
        .await;
    let body = json!({ "name": "voice", "url": "https://two.example.org/" });
    let path = format!("{SERVICES}/primary");
    let (status, _) = env
        .call("PUT", &path, Some("t-prim"), false, Some(body.clone()))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, list) = env
        .call("PUT", &path, Some("t-prim"), true, Some(body))
        .await;
    assert_eq!(status, StatusCode::OK);
    let list = list.as_array().unwrap();
    assert_eq!(
        list[0],
        json!({ "service": "voice", "url": "https://two.example.org", "primary": true })
    );
    assert_eq!(list[1]["primary"], false);
    assert_eq!(
        env.discover(&fid, Some("voice")).await.1[0]["url"],
        "https://two.example.org"
    );

    let missing = json!({ "name": "voice", "url": "https://nowhere.example.org" });
    let (status, _) = env
        .call("PUT", &path, Some("t-prim"), true, Some(missing))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn deleting_a_non_primary_provider_is_not_sensitive_and_deleting_the_primary_promotes_another()
 {
    let Some(env) = env().await else { return };
    let fid = env.actor("t-del").await;
    env.register("t-del", "voice", "https://one.example.org", false)
        .await;
    env.register("t-del", "voice", "https://two.example.org", false)
        .await;

    let del = |url: &str| format!("{SERVICES}?name=voice&url={url}");
    let (status, body) = env
        .call(
            "DELETE",
            &del("https://two.example.org"),
            Some("t-del"),
            false,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!([]));

    env.register("t-del", "voice", "https://three.example.org", false)
        .await;
    let (status, _) = env
        .call(
            "DELETE",
            &del("https://one.example.org"),
            Some("t-del"),
            false,
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the primary needs a sensitive action"
    );
    let (status, body) = env
        .call(
            "DELETE",
            &del("https://one.example.org"),
            Some("t-del"),
            true,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!([{ "service": "voice", "newPrimary": "https://three.example.org" }])
    );
    assert_eq!(
        env.discover(&fid, Some("voice")).await.1[0]["primary"],
        true
    );

    // The last provider goes without a successor.
    let (status, body) = env
        .call(
            "DELETE",
            &del("https://three.example.org"),
            Some("t-del"),
            true,
            None,
        )
        .await;
    assert_eq!((status, body), (StatusCode::OK, json!([])));
    assert_eq!(
        env.discover(&fid, Some("voice")).await.0,
        StatusCode::NO_CONTENT
    );

    let (status, _) = env
        .call(
            "DELETE",
            &del("https://gone.example.org"),
            Some("t-del"),
            true,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = env
        .call(
            "DELETE",
            &format!("{SERVICES}?name=voice"),
            Some("t-del"),
            true,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "url is required");
}

#[tokio::test]
async fn actors_only_change_their_own_table() {
    let Some(env) = env().await else { return };
    let alice = env.actor("t-alice").await;
    env.actor("t-mallory").await;
    env.register("t-alice", "voice", "https://a.example.org", false)
        .await;
    let (status, _) = env
        .call(
            "DELETE",
            &format!("{SERVICES}?name=voice&url=https://a.example.org"),
            Some("t-mallory"),
            true,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(env.discover(&alice, Some("voice")).await.0, StatusCode::OK);
}

#[tokio::test]
async fn the_first_id_cert_registers_harmony_chat_at_the_public_url() {
    let Some(env) = env().await else { return };
    let fid = env.actor("t-default").await;
    let (status, body) = env.discover(&fid, Some("harmony-chat")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!([{ "service": "harmony-chat", "url": "https://home.example.org", "primary": true }])
    );

    // Deleting the default sticks: neither a new session nor the start-up backfill brings it back.
    let (status, _) = env
        .call(
            "DELETE",
            &format!("{SERVICES}?name=harmony-chat&url=https://home.example.org"),
            Some("t-default"),
            true,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    harmony_server::services::apply_default_services(&env.state)
        .await
        .unwrap();
    assert_eq!(
        env.discover(&fid, Some("harmony-chat")).await.0,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn the_startup_backfill_registers_existing_active_actors_once() {
    let Some(env) = env().await else { return };
    let repo = ActorRepo::new(env.pool.clone());
    let fid = unique_fid();
    let actor = repo
        .create(&ActorData {
            external_id: format!("ext-{}", fid.local_name()),
            user_name: fid.local_name().to_owned(),
            localpart: fid.local_name().to_owned(),
            display_name: None,
            given_name: None,
            family_name: None,
            emails: Vec::new(),
            active: true,
        })
        .await
        .unwrap();
    // Pending actors are not discoverable yet.
    harmony_server::services::apply_default_services(&env.state)
        .await
        .unwrap();
    assert_eq!(env.discover(&fid, None).await.0, StatusCode::NO_CONTENT);
    repo.mark_active(actor.id).await.unwrap();
    harmony_server::services::apply_default_services(&env.state)
        .await
        .unwrap();
    harmony_server::services::apply_default_services(&env.state)
        .await
        .unwrap();
    let (_, body) = env.discover(&fid, None).await;
    assert_eq!(body.as_array().unwrap().len(), 1, "{body}");
}

#[tokio::test]
async fn the_routes_are_listed_in_the_capabilities() {
    let Some(env) = env().await else { return };
    let response = get(&env.router, "/.p2/core/v1/capabilities").await;
    let body = body_json(response).await;
    let endpoints: Vec<String> = body["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            format!(
                "{} {}",
                e["method"].as_str().unwrap(),
                e["path"].as_str().unwrap()
            )
        })
        .collect();
    for want in [
        "POST /.p2/core/v1/services",
        "DELETE /.p2/core/v1/services",
        "PUT /.p2/core/v1/services/primary",
        "GET /.p2/core/v1/services/discover/{fid}",
        "GET /.p2/core/v1/services/discover/{fid}/{service}",
        "POST /.p2/core/v1/session/keymaterial",
        "GET /.p2/core/v1/session/keymaterial",
        "DELETE /.p2/core/v1/session/keymaterial",
        "GET /.p2/core/v1/session/keymaterial/size",
    ] {
        assert!(endpoints.iter().any(|e| e == want), "missing {want}");
    }
}
