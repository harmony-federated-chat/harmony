// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! SCIM endpoint tests. They run only when `HARMONY_TEST_DATABASE_URL` points
//! at a disposable Postgres.

mod common;

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use harmony_server::idp::pocket_id::{Credentials, PgStore, Store};
use serde_json::{Value, json};
use tower::ServiceExt;

const TOKEN: &str = "test-scim-token";
const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

struct Harness {
    router: Router,
    pool: sqlx::PgPool,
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
    let router = harmony_server::router(common::state(common::config(&[]), pool.clone()));
    Some(Harness { router, pool })
}

fn unique(prefix: &str) -> String {
    format!("{prefix}{}", uuid::Uuid::new_v4().simple())
}

impl Harness {
    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        token: Option<&str>,
        extra: &[(&str, &str)],
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/.p2/core/v1/scim/v2{path}"));
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        for (k, v) in extra {
            request = request.header(*k, *v);
        }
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
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, json)
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let (status, _, json) = self.send(method, path, body, Some(TOKEN), &[]).await;
        (status, json)
    }

    async fn create_user(&self, name: &str, external: &str) -> Value {
        let (status, json) = self
            .call(Method::POST, "/Users", Some(user_body(name, external)))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{json}");
        json
    }
}

fn user_body(name: &str, external: &str) -> Value {
    json!({"schemas": [USER], "userName": name, "externalId": external,
           "displayName": "Display", "name": {"givenName": "G", "familyName": "F"},
           "emails": [{"value": format!("{external}@example.org"), "primary": true}],
           "active": true})
}

const STATIC_API_USER: &str = "00000000-0000-0000-0000-000000000000";

#[tokio::test]
async fn pocket_ids_static_api_user_is_acknowledged_but_never_stored() {
    let Some(h) = harness().await else { return };
    let name = unique("static-api-user-");
    let (status, created) = h
        .call(
            Method::POST,
            "/Users",
            Some(user_body(&name, STATIC_API_USER)),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    assert_ne!(id, "");

    // Pocket ID keeps syncing the resource it was given: all of it succeeds.
    let path = format!("/Users/{id}");
    let (status, _) = h
        .call(Method::PUT, &path, Some(user_body(&name, STATIC_API_USER)))
        .await;
    assert_eq!(status, StatusCode::OK);
    let ops = json!({"schemas": [PATCH], "Operations": [{"op": "replace", "path": "active", "value": false}]});
    let (status, _) = h.call(Method::PATCH, &path, Some(ops)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = h.call(Method::GET, &path, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = h.call(Method::DELETE, &path, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // No actor exists, neither by external ID nor by name.
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM actors WHERE external_id = $1 OR user_name = $2")
            .bind(STATIC_API_USER)
            .bind(&name)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(count, 0);
    // A user name of that kind is ignored whatever its external ID.
    let other = unique("static-api-user-");
    let (status, _) = h
        .call(
            Method::POST,
            "/Users",
            Some(user_body(&other, &unique("x"))),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM actors WHERE user_name = $1")
        .bind(&other)
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn requires_the_bearer_token() {
    let Some(h) = harness().await else { return };
    for token in [None, Some("wrong"), Some(""), Some("test-scim-toke")] {
        let (status, headers, body) = h.send(Method::GET, "/Users", None, token, &[]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(headers[header::WWW_AUTHENTICATE], "Bearer");
        assert_eq!(headers[header::CONTENT_TYPE], "application/scim+json");
        assert_eq!(
            body["schemas"][0],
            "urn:ietf:params:scim:api:messages:2.0:Error"
        );
        assert_eq!(body["status"], "401");
    }
}

#[tokio::test]
async fn discovery_documents() {
    let Some(h) = harness().await else { return };
    let (status, config) = h.call(Method::GET, "/ServiceProviderConfig", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(config["patch"]["supported"], true);
    assert_eq!(config["bulk"]["supported"], false);
    assert_eq!(
        config["authenticationSchemes"][0]["type"],
        "oauthbearertoken"
    );
    let (_, types) = h.call(Method::GET, "/ResourceTypes", None).await;
    assert_eq!(types["totalResults"], 2);
    let (status, user) = h.call(Method::GET, "/ResourceTypes/User", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(user["endpoint"], "/Users");
    let (_, schemas) = h.call(Method::GET, "/Schemas", None).await;
    assert_eq!(schemas["totalResults"], 2);
    let (status, _) = h.call(Method::GET, &format!("/Schemas/{USER}"), None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = h.call(Method::GET, "/Schemas/nope", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn creates_and_reads_a_user() {
    let Some(h) = harness().await else { return };
    let name = unique("Alice");
    let external = unique("ext-");
    let (status, headers, user) = h
        .send(
            Method::POST,
            "/Users",
            Some(user_body(&name, &external)),
            Some(TOKEN),
            &[],
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = user["id"].as_str().unwrap();
    assert_eq!(
        headers[header::LOCATION],
        user["meta"]["location"].as_str().unwrap()
    );
    assert!(headers.contains_key(header::ETAG));
    assert_eq!(user["userName"], name.as_str());
    assert_eq!(user["externalId"], external.as_str());
    assert_eq!(user["meta"]["resourceType"], "User");
    assert_eq!(user["meta"]["version"], "W/\"1\"");

    let (status, got) = h.call(Method::GET, &format!("/Users/{id}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(got, user);

    // The repository finds the account the way the OIDC login will.
    let repo = harmony_server::repo::ActorRepo::new(h.pool.clone());
    let actor = repo.find_by_external_id(&external).await.unwrap().unwrap();
    assert_eq!(actor.id.to_string(), id);
    assert_eq!(actor.localpart, name.to_lowercase());
    assert_eq!(
        repo.find_by_localpart(&name).await.unwrap().unwrap().id,
        actor.id
    );
    assert_eq!(
        repo.find_by_id(actor.id)
            .await
            .unwrap()
            .unwrap()
            .external_id,
        external
    );
    assert_eq!(actor.status, harmony_server::repo::ActorStatus::Pending);
    assert!(repo.find_by_external_id("nobody").await.unwrap().is_none());
}

#[tokio::test]
async fn last_modified_has_whole_second_precision() {
    // Pocket ID stores timestamps in whole seconds and skips an update when its own timestamp is
    // before the provider's lastModified. A sub-second lastModified would hide changes made in
    // the same second the resource was created.
    let Some(h) = harness().await else { return };
    let (status, _, user) = h
        .send(
            Method::POST,
            "/Users",
            Some(user_body(&unique("Sec"), &unique("ext-"))),
            Some(TOKEN),
            &[],
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let modified = user["meta"]["lastModified"].as_str().unwrap();
    assert!(
        modified.len() == 20 && modified.ends_with('Z') && !modified.contains('.'),
        "unexpected lastModified {modified}"
    );
}

#[tokio::test]
async fn conflicts_are_uniqueness_errors() {
    let Some(h) = harness().await else { return };
    let name = unique("bob");
    let external = unique("ext-");
    h.create_user(&name, &external).await;
    // Same userName in another case, new externalId.
    let (status, err) = h
        .call(
            Method::POST,
            "/Users",
            Some(user_body(&name.to_uppercase(), &unique("ext-"))),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["scimType"], "uniqueness");
    assert_eq!(err["status"], "409");
    // Same externalId, new userName.
    let (status, err) = h
        .call(
            Method::POST,
            "/Users",
            Some(user_body(&unique("carol"), &external)),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["scimType"], "uniqueness");
}

#[tokio::test]
async fn invalid_user_names_and_bodies_are_rejected() {
    let Some(h) = harness().await else { return };
    for bad in ["has space", "a@b", "ünï", &"x".repeat(161)] {
        let (status, err) = h
            .call(
                Method::POST,
                "/Users",
                Some(user_body(bad, &unique("ext-"))),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(err["scimType"], "invalidValue");
    }
    let mut no_external = user_body(&unique("dave"), "x");
    no_external.as_object_mut().unwrap().remove("externalId");
    let (status, _) = h.call(Method::POST, "/Users", Some(no_external)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, err) = h.send(Method::POST, "/Users", None, Some(TOKEN), &[]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["scimType"], "invalidSyntax");
}

#[tokio::test]
async fn lists_with_filter_and_pagination() {
    let Some(h) = harness().await else { return };
    let tag = unique("pg");
    for i in 0..3 {
        h.create_user(&format!("{tag}-{i}"), &unique("ext-")).await;
    }
    let by = |q: String| format!("/Users?{q}");
    let filter = format!("filter=userName%20sw%20%22{tag}%22");
    let (status, page) = h.call(Method::GET, &by(filter.clone()), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["totalResults"], 3);
    assert_eq!(page["startIndex"], 1);
    assert_eq!(page["itemsPerPage"], 3);
    assert_eq!(page["Resources"][0]["userName"], format!("{tag}-0"));

    let (_, page) = h
        .call(
            Method::GET,
            &by(format!("{filter}&startIndex=2&count=1")),
            None,
        )
        .await;
    assert_eq!(page["totalResults"], 3);
    assert_eq!(page["startIndex"], 2);
    assert_eq!(page["itemsPerPage"], 1);
    assert_eq!(page["Resources"][0]["userName"], format!("{tag}-1"));

    let (_, page) = h
        .call(Method::GET, &by(format!("{filter}&count=0")), None)
        .await;
    assert_eq!(page["totalResults"], 3);
    assert_eq!(page["Resources"].as_array().unwrap().len(), 0);

    // eq on the case-insensitive userName and the exact externalId.
    let (_, page) = h
        .call(
            Method::GET,
            &by(format!(
                "filter=userName%20eq%20%22{}%22",
                format!("{tag}-2").to_uppercase()
            )),
            None,
        )
        .await;
    assert_eq!(page["totalResults"], 1);
    let external = page["Resources"][0]["externalId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, page) = h
        .call(
            Method::GET,
            &by(format!("filter=externalId%20eq%20%22{external}%22")),
            None,
        )
        .await;
    assert_eq!(page["totalResults"], 1);

    let (status, err) = h
        .call(Method::GET, &by("filter=userName%20bogus".into()), None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["scimType"], "invalidFilter");
    let (status, err) = h
        .call(Method::GET, &by("filter=password%20pr".into()), None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["scimType"], "invalidFilter");
}

#[tokio::test]
async fn put_replaces_and_localpart_follows_user_name() {
    let Some(h) = harness().await else { return };
    let user = h.create_user(&unique("erin"), &unique("ext-")).await;
    let id = user["id"].as_str().unwrap();
    let mut body = user_body(&unique("Erin2"), user["externalId"].as_str().unwrap());
    body["displayName"] = "Changed".into();
    let (status, updated) = h
        .call(Method::PUT, &format!("/Users/{id}"), Some(body.clone()))
        .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["displayName"], "Changed");
    assert_eq!(updated["meta"]["version"], "W/\"2\"");
    let repo = harmony_server::repo::ActorRepo::new(h.pool.clone());
    let actor = repo.find_by_id(id.parse().unwrap()).await.unwrap().unwrap();
    assert_eq!(
        actor.localpart,
        body["userName"].as_str().unwrap().to_lowercase()
    );

    // With a persisted override (core 6.3.1) userName changes keep the localpart.
    repo.set_localpart_persist(actor.id, true).await.unwrap();
    body["userName"] = unique("erin3").into();
    let (status, updated) = h
        .call(Method::PUT, &format!("/Users/{id}"), Some(body.clone()))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated["userName"], body["userName"]);
    let after = repo.find_by_id(actor.id).await.unwrap().unwrap();
    assert_eq!(after.localpart, actor.localpart);

    // Unknown id.
    let (status, _) = h
        .call(
            Method::PUT,
            &format!("/Users/{}", uuid::Uuid::new_v4()),
            Some(body),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn put_to_a_taken_user_name_conflicts() {
    let Some(h) = harness().await else { return };
    let first = h.create_user(&unique("fay"), &unique("ext-")).await;
    let second = h.create_user(&unique("gus"), &unique("ext-")).await;
    let body = user_body(
        first["userName"].as_str().unwrap(),
        second["externalId"].as_str().unwrap(),
    );
    let (status, err) = h
        .call(
            Method::PUT,
            &format!("/Users/{}", second["id"].as_str().unwrap()),
            Some(body),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["scimType"], "uniqueness");
}

#[tokio::test]
async fn patch_updates_and_deactivates() {
    let Some(h) = harness().await else { return };
    let user = h.create_user(&unique("hana"), &unique("ext-")).await;
    let path = format!("/Users/{}", user["id"].as_str().unwrap());
    let ops = json!({"schemas": [PATCH], "Operations": [
        {"op": "replace", "path": "active", "value": false},
        {"op": "replace", "path": "name.givenName", "value": "Renamed"},
        {"op": "add", "path": "emails", "value": [{"value": "second@example.org", "type": "work"}]},
    ]});
    let (status, patched) = h.call(Method::PATCH, &path, Some(ops)).await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    assert_eq!(patched["active"], false);
    assert_eq!(patched["name"]["givenName"], "Renamed");
    assert_eq!(patched["emails"].as_array().unwrap().len(), 2);
    assert_eq!(patched["userName"], user["userName"]);
    // A deactivated account still exists and can be found.
    let (_, page) = h
        .call(
            Method::GET,
            &format!(
                "/Users?filter=active%20eq%20false%20and%20userName%20eq%20%22{}%22",
                user["userName"].as_str().unwrap()
            ),
            None,
        )
        .await;
    assert_eq!(page["totalResults"], 1);

    let bad = json!({"schemas": [PATCH], "Operations": [{"op": "remove", "path": "userName"}]});
    let (status, err) = h.call(Method::PATCH, &path, Some(bad)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["scimType"], "invalidValue");
    let weird =
        json!({"schemas": [PATCH], "Operations": [{"op": "replace", "path": "nope", "value": 1}]});
    let (status, err) = h.call(Method::PATCH, &path, Some(weird)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["scimType"], "invalidPath");
}

#[tokio::test]
async fn if_match_guards_writes() {
    let Some(h) = harness().await else { return };
    let user = h.create_user(&unique("ivy"), &unique("ext-")).await;
    let path = format!("/Users/{}", user["id"].as_str().unwrap());
    let body = user_body(
        user["userName"].as_str().unwrap(),
        user["externalId"].as_str().unwrap(),
    );
    let (status, _, _) = h
        .send(
            Method::PUT,
            &path,
            Some(body.clone()),
            Some(TOKEN),
            &[("if-match", "W/\"99\"")],
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let (status, _, _) = h
        .send(
            Method::PUT,
            &path,
            Some(body),
            Some(TOKEN),
            &[("if-match", "W/\"1\"")],
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn delete_tombstones_and_reserves_the_identity() {
    let Some(h) = harness().await else { return };
    let name = unique("jon");
    let external = unique("ext-");
    let user = h.create_user(&name, &external).await;
    let path = format!("/Users/{}", user["id"].as_str().unwrap());
    let (status, _, _) = h.send(Method::DELETE, &path, None, Some(TOKEN), &[]).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = h.call(Method::GET, &path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = h.call(Method::DELETE, &path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = h
        .call(Method::PUT, &path, Some(user_body(&name, &external)))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let repo = harmony_server::repo::ActorRepo::new(h.pool.clone());
    assert!(repo.find_by_external_id(&external).await.unwrap().is_none());
    // The localpart is never given to somebody else.
    let (status, err) = h
        .call(
            Method::POST,
            "/Users",
            Some(user_body(&name, &unique("ext-"))),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["scimType"], "uniqueness");
    let (_, page) = h
        .call(
            Method::GET,
            &format!("/Users?filter=userName%20eq%20%22{name}%22"),
            None,
        )
        .await;
    assert_eq!(page["totalResults"], 0);
}

#[tokio::test]
async fn groups_hold_members_and_support_patch() {
    let Some(h) = harness().await else { return };
    let a = h.create_user(&unique("kim"), &unique("ext-")).await;
    let b = h.create_user(&unique("lou"), &unique("ext-")).await;
    let (a_id, b_id) = (a["id"].as_str().unwrap(), b["id"].as_str().unwrap());
    let group = json!({"schemas": [GROUP], "displayName": unique("team"), "externalId": unique("g-"),
                       "members": [{"value": a_id}]});
    let (status, created) = h.call(Method::POST, "/Groups", Some(group.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["members"][0]["value"], a_id);
    let path = format!("/Groups/{}", created["id"].as_str().unwrap());

    let (status, err) = h.call(Method::POST, "/Groups", Some(group)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");

    let add = json!({"schemas": [PATCH], "Operations": [
        {"op": "add", "path": "members", "value": [{"value": b_id}]}]});
    let (status, patched) = h.call(Method::PATCH, &path, Some(add)).await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    assert_eq!(patched["members"].as_array().unwrap().len(), 2);

    let remove = json!({"schemas": [PATCH], "Operations": [
        {"op": "remove", "path": format!("members[value eq \"{a_id}\"]")}]});
    let (_, patched) = h.call(Method::PATCH, &path, Some(remove)).await;
    assert_eq!(patched["members"].as_array().unwrap().len(), 1);

    let unknown = json!({"schemas": [GROUP], "displayName": "x",
                         "members": [{"value": uuid::Uuid::new_v4().to_string()}]});
    let (status, err) = h.call(Method::PUT, &path, Some(unknown)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["scimType"], "invalidValue");

    let replace = json!({"schemas": [GROUP], "displayName": "Renamed", "members": []});
    let (status, replaced) = h.call(Method::PUT, &path, Some(replace)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replaced["members"].as_array().unwrap().len(), 0);

    let (_, page) = h
        .call(
            Method::GET,
            "/Groups?filter=displayName%20eq%20%22renamed%22",
            None,
        )
        .await;
    assert!(page["totalResults"].as_i64().unwrap() >= 1);

    let (status, _, _) = h.send(Method::DELETE, &path, None, Some(TOKEN), &[]).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = h.call(Method::GET, &path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn deleted_users_leave_their_groups() {
    let Some(h) = harness().await else { return };
    let user = h.create_user(&unique("max"), &unique("ext-")).await;
    let group = json!({"schemas": [GROUP], "displayName": unique("g"),
                       "members": [{"value": user["id"]}]});
    let (_, created) = h.call(Method::POST, "/Groups", Some(group)).await;
    h.call(
        Method::DELETE,
        &format!("/Users/{}", user["id"].as_str().unwrap()),
        None,
    )
    .await;
    let (_, got) = h
        .call(
            Method::GET,
            &format!("/Groups/{}", created["id"].as_str().unwrap()),
            None,
        )
        .await;
    assert_eq!(got["members"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn scim_endpoints_are_listed_as_capabilities() {
    let Some(h) = harness().await else { return };
    let response = h
        .router
        .clone()
        .oneshot(
            Request::get("/.p2/core/v1/capabilities")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = common::body_json(response).await;
    assert!(
        body["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["method"] == "POST" && e["path"] == "/.p2/core/v1/scim/v2/Users")
    );
}

/// A pending session of `fid`, signed in as the identity provider's subject `sub`.
async fn session_of(pool: &sqlx::PgPool, fid: &str, sub: &str) -> uuid::Uuid {
    harmony_server::repo::sessions::SessionRepo::new(pool.clone())
        .create_pending_session(
            &harmony_server::repo::sessions::NewSession {
                actor_fid: fid,
                iss: "https://idp.test",
                sub,
                sid: None,
                scopes: "",
                client_hint: None,
            },
            &harmony_server::repo::sessions::NewCode {
                code_hash: uuid::Uuid::new_v4().as_bytes(),
                redirect_uri: "http://127.0.0.1/cb",
                code_challenge: "x",
                ttl_secs: 60,
            },
        )
        .await
        .unwrap()
}

async fn revoked(pool: &sqlx::PgPool, session: uuid::Uuid) -> bool {
    sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM sessions WHERE id = $1")
        .bind(session)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn localpart_of(pool: &sqlx::PgPool, user: &Value) -> String {
    harmony_server::repo::ActorRepo::new(pool.clone())
        .find_by_id(user["id"].as_str().unwrap().parse().unwrap())
        .await
        .unwrap()
        .unwrap()
        .localpart
}

fn taken(status: StatusCode, body: &Value) {
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["scimType"], "uniqueness");
}

#[tokio::test]
async fn a_certified_localpart_is_fixed_and_the_new_user_name_is_reported_back() {
    let Some(h) = harness().await else { return };
    let (old, new, ext) = (unique("alice"), unique("alicia"), unique("ext-"));
    let user = h.create_user(&old, &ext).await;
    let path = format!("/Users/{}", user["id"].as_str().unwrap());
    let repo = harmony_server::repo::ActorRepo::new(h.pool.clone());
    repo.mark_active(user["id"].as_str().unwrap().parse().unwrap())
        .await
        .unwrap();
    let session = session_of(&h.pool, &format!("{old}@example.org"), &ext).await;

    let (status, updated) = h
        .call(Method::PUT, &path, Some(user_body(&new, &ext)))
        .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["userName"], new.as_str());
    assert_eq!(localpart_of(&h.pool, &user).await, old);
    assert!(!revoked(&h.pool, session).await, "the FID did not change");

    let (_, got) = h.call(Method::GET, &path, None).await;
    assert_eq!(got["userName"], new.as_str());
    let (_, found) = h
        .call(
            Method::GET,
            &format!("/Users?filter=userName%20eq%20%22{new}%22"),
            None,
        )
        .await;
    assert_eq!(found["totalResults"], 1, "{found}");
    assert_eq!(found["Resources"][0]["id"], user["id"]);

    // Nobody else gets the old name; a PATCH of the same user still works.
    let (status, body) = h
        .call(
            Method::POST,
            "/Users",
            Some(user_body(&old, &unique("ext-"))),
        )
        .await;
    taken(status, &body);
    let (status, body) = h
        .call(
            Method::PATCH,
            &path,
            Some(json!({"schemas": [PATCH], "Operations": [
                {"op": "replace", "path": "displayName", "value": "Still me"}]})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_name_somebody_ever_had_is_never_given_to_another() {
    let Some(h) = harness().await else { return };
    let (first, second, ext) = (unique("carol"), unique("carola"), unique("ext-"));
    let user = h.create_user(&first, &ext).await;
    let path = format!("/Users/{}", user["id"].as_str().unwrap());
    let session = session_of(&h.pool, &format!("{first}@example.org"), &ext).await;
    // Before the first certificate the localpart follows, and the old sessions end.
    let (status, body) = h
        .call(Method::PUT, &path, Some(user_body(&second, &ext)))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(localpart_of(&h.pool, &user).await, second);
    assert!(revoked(&h.pool, session).await);

    let other_ext = unique("ext-");
    let (status, body) = h
        .call(Method::POST, "/Users", Some(user_body(&first, &other_ext)))
        .await;
    taken(status, &body);
    let other = h.create_user(&unique("mallory"), &other_ext).await;
    let other_path = format!("/Users/{}", other["id"].as_str().unwrap());
    let (status, body) = h
        .call(
            Method::PUT,
            &other_path,
            Some(user_body(&first, &other_ext)),
        )
        .await;
    taken(status, &body);
    // A certified actor's rename to such a name is refused too, although it would not move.
    harmony_server::repo::ActorRepo::new(h.pool.clone())
        .mark_active(other["id"].as_str().unwrap().parse().unwrap())
        .await
        .unwrap();
    let (status, body) = h
        .call(
            Method::PUT,
            &other_path,
            Some(user_body(&first, &other_ext)),
        )
        .await;
    taken(status, &body);
    // Its own old name is its own.
    let (status, body) = h
        .call(Method::PUT, &path, Some(user_body(&first, &ext)))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(localpart_of(&h.pool, &user).await, first);
}

#[tokio::test]
async fn a_refused_rename_still_deactivates_the_user() {
    let Some(h) = harness().await else { return };
    let (name, other, ext) = (unique("dora"), unique("dorb"), unique("ext-"));
    h.create_user(&other, &unique("ext-")).await;
    let user = h.create_user(&name, &ext).await;
    let path = format!("/Users/{}", user["id"].as_str().unwrap());
    let session = session_of(&h.pool, &format!("{name}@example.org"), &ext).await;
    let mut body = user_body(&other, &ext);
    body["active"] = json!(false);
    let (status, answer) = h.call(Method::PUT, &path, Some(body)).await;
    taken(status, &answer);
    let (_, got) = h.call(Method::GET, &path, None).await;
    assert_eq!(got["active"], false, "{got}");
    assert_eq!(got["userName"], name.as_str());
    assert_eq!(localpart_of(&h.pool, &user).await, name);
    assert!(revoked(&h.pool, session).await);
}

/// Gives the sessions `stale` and `own` of `alice` each a device with a certificate.
async fn give_devices(pool: &sqlx::PgPool, stale: uuid::Uuid, own: uuid::Uuid) {
    for (serial, session, device) in [(2_i64, stale, "stale"), (3, own, "own")] {
        sqlx::query("UPDATE sessions SET session_id = $2 WHERE id = $1")
            .bind(session)
            .bind(device)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO id_certs (serial, fid, session_id, cert_der, not_before, not_after, \
             initial, issued_at) VALUES ($1, 'alice@example.org', $2, '\\x00', 0, 4000000000, true, 0)",
        )
        .bind(serial)
        .bind(device)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO chat_devices (fid, session_id, last_seen, created_at) \
             VALUES ('alice@example.org', $1, 0, 0)",
        )
        .bind(device)
        .execute(pool)
        .await
        .unwrap();
    }
}

/// Other servers judge by the certificate: the stale one goes, and so does its chat device.
async fn devices_went_with_their_sessions(pool: &sqlx::PgPool) {
    for (device, gone) in [("stale", true), ("own", false)] {
        let invalidated: bool = sqlx::query_scalar(
            "SELECT invalidated_at IS NOT NULL FROM id_certs WHERE session_id = $1",
        )
        .bind(device)
        .fetch_one(pool)
        .await
        .unwrap();
        let retired: bool =
            sqlx::query_scalar("SELECT retired FROM chat_devices WHERE session_id = $1")
                .bind(device)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!((invalidated, retired), (gone, gone), "{device}");
    }
}

#[tokio::test]
async fn upgrading_reserves_every_name_that_was_in_use_before() {
    let Ok(url) = std::env::var("HARMONY_TEST_DATABASE_URL") else {
        eprintln!("skipped: HARMONY_TEST_DATABASE_URL not set");
        return;
    };
    let admin = sqlx::PgPool::connect(&url).await.unwrap();
    let name = unique("upgrade_");
    sqlx::query(&format!("CREATE DATABASE {name}"))
        .execute(&admin)
        .await
        .unwrap();
    let options: sqlx::postgres::PgConnectOptions = url.parse().unwrap();
    let pool = sqlx::PgPool::connect_with(options.database(&name))
        .await
        .unwrap();
    let mut before = sqlx::migrate!("./migrations");
    before.migrations = before
        .iter()
        .filter(|m| m.version < 240)
        .cloned()
        .collect::<Vec<_>>()
        .into();
    before.run(&pool).await.unwrap();

    // alice was renamed to alicia, then mallory took "alice". bob was deleted, "gone" was only
    // ever in a certificate.
    for (localpart, ext, deleted) in [
        ("alicia", "sub-a", false),
        ("alice", "sub-m", false),
        ("bob", "sub-b", true),
    ] {
        sqlx::query(
            "INSERT INTO actors (id, external_id, user_name, localpart, deleted_at) \
             VALUES ($1, $2, $3, $3, CASE WHEN $4 THEN now() END)",
        )
        .bind(uuid::Uuid::new_v4())
        .bind(ext)
        .bind(localpart)
        .bind(deleted)
        .execute(&pool)
        .await
        .unwrap();
    }
    let stale = session_of(&pool, "alice@example.org", "sub-a").await;
    let own = session_of(&pool, "alice@example.org", "sub-m").await;
    session_of(&pool, "ally@example.org", "sub-a").await;
    give_devices(&pool, stale, own).await;
    sqlx::query(
        "INSERT INTO id_certs (serial, fid, session_id, cert_der, not_before, not_after, initial, \
         issued_at) VALUES (1, 'gone@example.org', 's', '\\x00', 0, 0, true, 0)",
    )
    .execute(&pool)
    .await
    .unwrap();
    harmony_server::db::migrate(&pool).await.unwrap();

    // Alice's leftover session would sign in as mallory.
    assert!(revoked(&pool, stale).await);
    assert!(!revoked(&pool, own).await);
    devices_went_with_their_sessions(&pool).await;
    let repo = harmony_server::repo::ActorRepo::new(pool.clone());
    let data = |localpart: &str| harmony_server::repo::ActorData {
        external_id: unique("x"),
        user_name: localpart.to_owned(),
        localpart: localpart.to_owned(),
        display_name: None,
        given_name: None,
        family_name: None,
        emails: Vec::new(),
        active: true,
    };
    for reserved in ["bob", "ally", "gone"] {
        assert!(repo.create(&data(reserved)).await.is_err(), "{reserved}");
    }
    // "ally" was alice(a)'s own name, so she may have it back.
    let alicia = repo.find_by_external_id("sub-a").await.unwrap().unwrap();
    let mut back = data("ally");
    back.external_id = "sub-a".into();
    repo.replace(alicia.id, &back).await.unwrap().unwrap();
    pool.close().await;
    sqlx::query(&format!("DROP DATABASE {name} WITH (FORCE)"))
        .execute(&admin)
        .await
        .unwrap();
}
