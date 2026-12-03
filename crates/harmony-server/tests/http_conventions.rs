// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

mod common;

use axum::{
    Router,
    body::{Body, Bytes},
    http::{Request, StatusCode, header},
    routing::{get, post},
};
use harmony_server::{AppState, Capability, Extension};
use tower::ServiceExt;

use axum::body::to_bytes;

fn zstd_compress(data: &[u8]) -> Vec<u8> {
    zstd::stream::encode_all(data, 3).unwrap()
}

#[tokio::test]
async fn responses_are_zstd_compressed_when_offered() {
    let response = common::api_only()
        .oneshot(
            Request::get("/.p2/core/v1/capabilities")
                .header(header::ACCEPT_ENCODING, "zstd")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CONTENT_ENCODING], "zstd");
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let plain = zstd::stream::decode_all(&bytes[..]).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&plain).unwrap();
    assert!(json["capabilities"].is_array());
}

#[tokio::test]
async fn uncompressed_responses_remain_available() {
    let response = common::api_only()
        .oneshot(
            Request::get("/.p2/core/v1/capabilities")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(!response.headers().contains_key(header::CONTENT_ENCODING));
    assert!(common::body_json(response).await["capabilities"].is_array());
}

#[tokio::test]
async fn zstd_request_bodies_are_accepted() {
    // The capabilities route ignores bodies, so only decoding must not fail.
    let response = common::api_only()
        .oneshot(
            Request::get("/.p2/core/v1/capabilities")
                .header(header::CONTENT_ENCODING, "zstd")
                .body(Body::from(zstd_compress(b"hello")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

fn router_with_test_routes(extra: &[(&str, &str)]) -> Router {
    let extension = Extension::new(
        "/.p2/test/v1",
        Capability::new("https://example.org/test", ["1"]),
        Router::<AppState>::new()
            .route(
                "/echo",
                post(|body: Bytes| async move { body.len().to_string() }),
            )
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                    "late"
                }),
            ),
    );
    harmony_server::router_with(
        common::state(common::config(extra), common::dead_pool()),
        vec![extension],
    )
}

#[tokio::test]
async fn oversized_bodies_get_413_problem_json() {
    let router = router_with_test_routes(&[("HARMONY_MAX_BODY_BYTES", "16")]);
    let response = router
        .oneshot(
            Request::post("/.p2/test/v1/echo")
                .body(Body::from(vec![b'x'; 100]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        common::body_json(response).await["code"],
        "payload_too_large"
    );
}

#[tokio::test]
async fn bodies_within_the_limit_pass() {
    let router = router_with_test_routes(&[("HARMONY_MAX_BODY_BYTES", "16")]);
    let response = router
        .oneshot(
            Request::post("/.p2/test/v1/echo")
                .body(Body::from("0123456789"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(common::body_string(response).await, "10");
}

#[tokio::test]
async fn decompressed_size_counts_against_the_body_limit() {
    let router = router_with_test_routes(&[("HARMONY_MAX_BODY_BYTES", "1024")]);
    let bomb = zstd_compress(&vec![b'a'; 1 << 20]);
    assert!(bomb.len() < 1024);
    let response = router
        .oneshot(
            Request::post("/.p2/test/v1/echo")
                .header(header::CONTENT_ENCODING, "zstd")
                .body(Body::from(bomb))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn slow_requests_time_out_with_408_problem_json() {
    let router = router_with_test_routes(&[("HARMONY_REQUEST_TIMEOUT_SECS", "1")]);
    let response = router
        .oneshot(
            Request::get("/.p2/test/v1/slow")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    assert_eq!(common::body_json(response).await["code"], "request_timeout");
}
