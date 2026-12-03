// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use tower::ServiceExt;

#[tokio::test]
async fn well_known_has_exactly_the_required_fields() {
    let response = common::with_config(&[("HARMONY_PUBLIC_URL", "https://api.example.org")])
        .oneshot(
            Request::get("/.well-known/polyproto-core")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    assert_eq!(response.headers()["access-control-allow-origin"], "*");
    let body = common::body_json(response).await;
    assert_eq!(
        body,
        serde_json::json!({
            "api": "api.example.org/.p2/core/",
            "oidc_discovery": "https://id.example.org/.well-known/openid-configuration",
        })
    );
}

#[tokio::test]
async fn well_known_api_keeps_a_non_default_port() {
    let response = common::with_config(&[("HARMONY_PUBLIC_URL", "http://localhost:8080")])
        .oneshot(
            Request::get("/.well-known/polyproto-core")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        common::body_json(response).await["api"],
        "localhost:8080/.p2/core/"
    );
}

#[tokio::test]
async fn well_known_without_oidc_configured_is_a_503_problem() {
    let router = harmony_server::router(common::state(
        {
            let mut config = common::config(&[]);
            config.oidc_discovery_url = None;
            config
        },
        common::dead_pool(),
    ));
    let response = router
        .oneshot(
            Request::get("/.well-known/polyproto-core")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(common::body_json(response).await["code"], "not_configured");
}

#[tokio::test]
async fn other_well_known_paths_are_404_problem_json() {
    let response = common::api_only()
        .oneshot(
            Request::get("/.well-known/other")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(common::body_json(response).await["code"], "not_found");
}

#[tokio::test]
async fn server_idcert_is_a_marked_501_until_server_keys_exist() {
    let response = common::api_only()
        .oneshot(
            Request::get("/.p2/core/v1/idcert/server")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
    assert_eq!(common::body_json(response).await["code"], "not_implemented");
}
