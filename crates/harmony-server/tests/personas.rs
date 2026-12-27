// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Personas (core §3.4, §8): own routes and secret-guarded persona data. Needs
//! `HARMONY_TEST_DATABASE_URL`.

mod common;

use std::sync::Arc;

use axum::{Router, http::StatusCode};
use harmony_core::fid::Fid;
use harmony_server::repo::{ActorData, ActorRepo};
use serde_json::{Value, json};
use sqlx::PgPool;

use common::{FakeAuthorizer, csr_pem, new_key, post, send, unique_fid};

const SENSITIVE: (&str, &str) = ("x-sensitive-action", "1");

struct Env {
    router: Router,
    pool: PgPool,
    authorizer: Arc<FakeAuthorizer>,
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
}

const ME: &str = "/.p2/core/v1/me/personas";

impl Env {
    async fn create(&self, token: &str, pid: &str) -> (StatusCode, Value) {
        let body = json!({ "pid": pid, "display_name": "Work me", "bio": "hi" });
        self.call("POST", ME, Some(token), false, Some(body)).await
    }

    async fn show(&self, fid: &Fid, pid: &str, secret: Option<&str>) -> (StatusCode, Value) {
        let path = format!("/.p2/core/v1/personas/{fid}/{pid}");
        let headers: Vec<(&str, &str)> = secret
            .map(|s| ("x-persona-secret", s))
            .into_iter()
            .collect();
        let response = send(&self.router, "GET", &path, None, &headers, None).await;
        let status = response.status();
        let text = common::body_string(response).await;
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }
}

#[tokio::test]
async fn personas_are_created_listed_and_read_with_their_secret() {
    let Some(env) = env().await else { return };
    let fid = env.actor("t-p1").await;
    let (status, made) = env.create("t-p1", "work").await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    let secret = made["secret"].as_str().unwrap().to_owned();
    assert_eq!(made["display_name"], "Work me");

    let (status, list) = env.call("GET", ME, Some("t-p1"), false, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert!(list["items"][0].get("secret").is_none());

    let (status, data) = env.show(&fid, "work", Some(&secret)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(data["display_name"], "Work me");
    assert_eq!(data["bio"], "hi");
    assert!(data.get("secret").is_none());
}

#[tokio::test]
async fn a_wrong_secret_an_unknown_persona_and_root_all_look_alike() {
    let Some(env) = env().await else { return };
    let fid = env.actor("t-p2").await;
    let (_, made) = env.create("t-p2", "work").await;
    let secret = made["secret"].as_str().unwrap();
    let wrong = "A".repeat(43);
    let a = env.show(&fid, "work", Some(&wrong)).await;
    let b = env.show(&fid, "nothere", Some(secret)).await;
    let c = env.show(&fid, "work", None).await;
    let d = env.show(&fid, "root", Some(secret)).await;
    for r in [&a, &b, &c, &d] {
        assert_eq!(r.0, StatusCode::NOT_FOUND);
    }
    assert_eq!(a.1, b.1);
    assert_eq!(a.1, c.1);
    assert_eq!(a.1, d.1);
}

#[tokio::test]
async fn ids_are_validated_unique_and_free_again_after_deleting() {
    let Some(env) = env().await else { return };
    env.actor("t-p3").await;
    assert_eq!(
        env.create("t-p3", "root").await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        env.create("t-p3", "Bad Id").await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(env.create("t-p3", "work").await.0, StatusCode::CREATED);
    assert_eq!(env.create("t-p3", "work").await.0, StatusCode::CONFLICT);
    let path = format!("{ME}/work");
    assert_eq!(
        env.call("DELETE", &path, Some("t-p3"), false, None).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        env.call("DELETE", &path, Some("t-p3"), false, None).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(env.create("t-p3", "work").await.0, StatusCode::CREATED);
    assert_eq!(
        env.call("DELETE", &format!("{ME}/root"), Some("t-p3"), false, None)
            .await
            .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
}

#[tokio::test]
async fn rotating_the_secret_cuts_off_the_old_one_and_patch_edits_the_profile() {
    let Some(env) = env().await else { return };
    let fid = env.actor("t-p4").await;
    let (_, made) = env.create("t-p4", "work").await;
    let old = made["secret"].as_str().unwrap().to_owned();
    let (status, rotated) = env
        .call(
            "POST",
            &format!("{ME}/work/secret"),
            Some("t-p4"),
            false,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let new = rotated["secret"].as_str().unwrap().to_owned();
    assert_ne!(old, new);
    assert_eq!(
        env.show(&fid, "work", Some(&old)).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(env.show(&fid, "work", Some(&new)).await.0, StatusCode::OK);

    let (status, patched) = env
        .call(
            "PATCH",
            &format!("{ME}/work"),
            Some("t-p4"),
            false,
            Some(json!({ "display_name": "Boss", "bio": null })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    assert_eq!(patched["display_name"], "Boss");
    assert!(patched["bio"].is_null());
    let (_, data) = env.show(&fid, "work", Some(&new)).await;
    assert_eq!(data["display_name"], "Boss");
}

#[tokio::test]
async fn own_routes_need_a_login_and_the_cap_holds() {
    let Some(env) = env().await else { return };
    assert_eq!(
        env.call("GET", ME, None, false, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    env.actor("t-p5").await;
    for i in 0..harmony_core::persona::MAX_PERSONAS {
        assert_eq!(
            env.create("t-p5", &format!("p{i}")).await.0,
            StatusCode::CREATED
        );
    }
    assert_eq!(env.create("t-p5", "extra").await.0, StatusCode::CONFLICT);
}

#[tokio::test]
async fn a_persona_has_a_banner_and_its_pictures_must_exist_as_chat_images() {
    let Some(env) = env().await else { return };
    let fid = env.actor("t-p9").await;
    let image = harmony_server::chat::ulid();
    sqlx::query(
        "INSERT INTO chat_images (id, owner, content_type, data, created_at) \
         VALUES ($1, $2, 'image/webp', $3, 0)",
    )
    .bind(&image)
    .bind(fid.to_string())
    .bind(vec![1u8, 2, 3])
    .execute(&env.pool)
    .await
    .unwrap();

    // The hash of the picture is kept for the certificates; a broken one is refused.
    let pinned = harmony_core::profile::picture::pin(&image, &[1, 2, 3]);
    let body = json!({ "pid": "work", "avatar": format!("{image}.abc") });
    let (status, _) = env.call("POST", ME, Some("t-p9"), false, Some(body)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // An avatar or banner that is no chat image is refused, on create and on edit.
    let unknown = harmony_server::chat::ulid();
    for field in ["avatar", "banner"] {
        let body = json!({ "pid": "work", field: unknown });
        let (status, _) = env.call("POST", ME, Some("t-p9"), false, Some(body)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{field}");
    }
    let body = json!({ "pid": "work", "display_name": "Work", "bio": "a\nb", "avatar": pinned, "banner": image });
    let (status, made) = env.call("POST", ME, Some("t-p9"), false, Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    assert_eq!(made["banner"], image.as_str());
    let secret = made["secret"].as_str().unwrap().to_owned();
    let path = format!("{ME}/work");
    let (status, _) = env
        .call(
            "PATCH",
            &path,
            Some("t-p9"),
            false,
            Some(json!({ "banner": unknown })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, edited) = env
        .call(
            "PATCH",
            &path,
            Some("t-p9"),
            false,
            Some(json!({ "banner": null })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{edited}");
    assert!(edited["banner"].is_null());
    assert_eq!(edited["avatar"], pinned.as_str());
    assert_eq!(edited["bio"], "a\nb");
    let (_, shown) = env.show(&fid, "work", Some(&secret)).await;
    assert!(shown["banner"].is_null());
    assert_eq!(shown["avatar"], pinned.as_str());
}
