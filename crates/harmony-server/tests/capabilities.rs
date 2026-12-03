// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

mod common;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
    routing::get,
};
use harmony_server::{AppState, Capability, Endpoint, Extension, capabilities::CORE_NAMESPACE};
use tower::ServiceExt;

async fn fetch(router: Router) -> serde_json::Value {
    let response = router
        .oneshot(
            Request::get("/.p2/core/v1/capabilities")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    common::body_json(response).await
}

#[tokio::test]
async fn lists_core_and_its_endpoints() {
    let body = fetch(common::api_only()).await;
    assert_eq!(body["capabilities"][0]["namespace"], CORE_NAMESPACE);
    assert_eq!(body["capabilities"][0]["versions"][0], "1.0-beta.16");
    let endpoints = body["endpoints"].as_array().unwrap();
    assert!(
        endpoints
            .iter()
            .any(|e| e["method"] == "GET" && e["path"] == "/.p2/core/v1/capabilities")
    );
    assert!(
        endpoints
            .iter()
            .any(|e| e["method"] == "GET" && e["path"] == "/.p2/core/v1/idcert/server")
    );
    // Discovery is not an API endpoint.
    assert!(
        !endpoints
            .iter()
            .any(|e| e["path"].as_str().unwrap().contains("well-known"))
    );
}

#[tokio::test]
async fn registered_extensions_appear_and_are_mounted() {
    let extension = Extension::new(
        "/.p2/test/v1",
        Capability::new("https://example.org/test", ["1"]),
        Router::<AppState>::new().route("/ping", get(|| async { "pong" })),
    )
    .endpoint(Endpoint::get("/.p2/test/v1/ping"));
    let router = harmony_server::router_with(
        common::state(common::config(&[]), common::dead_pool()),
        vec![extension],
    );

    let body = fetch(router.clone()).await;
    let namespaces: Vec<_> = body["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["namespace"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(namespaces, [CORE_NAMESPACE, "https://example.org/test"]);
    assert!(
        body["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["path"] == "/.p2/test/v1/ping")
    );

    let response = router
        .oneshot(
            Request::get("/.p2/test/v1/ping")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(common::body_string(response).await, "pong");
}

#[test]
#[should_panic(expected = "base path")]
fn extension_cannot_mount_outside_p2() {
    let _ = Extension::new(
        "/api/v1",
        Capability::new("https://example.org/x", ["1"]),
        Router::<AppState>::new(),
    );
}

#[test]
#[should_panic(expected = "core")]
fn extension_cannot_mount_over_core() {
    let _ = Extension::new(
        "/.p2/core/v1",
        Capability::new("https://example.org/x", ["1"]),
        Router::<AppState>::new(),
    );
}
