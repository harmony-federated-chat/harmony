// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A browser finishing an account move on another server calls the old server across origins: the
//! key trial (`GET` and `POST /session/auth`) and `POST /redirect/confirm`, with a bearer token and
//! no cookies. Every protocol route answers the preflight and carries the CORS header (a web app calls other
//! servers directly; token-authenticated, no cookies).

mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use tower::ServiceExt;

const AUTH: &str = "/.p2/core/v1/session/auth";
const CONFIRM: &str = "/.p2/core/v1/redirect/confirm";

fn preflight(path: &str, method: &str) -> Request<Body> {
    Request::options(path)
        .header(header::ORIGIN, "https://web.example")
        .header("access-control-request-method", method)
        .header(
            "access-control-request-headers",
            "authorization,content-type",
        )
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn the_routes_of_a_browser_move_answer_the_preflight() {
    for (path, method) in [(AUTH, "POST"), (AUTH, "GET"), (CONFIRM, "POST")] {
        let response = common::with_config(&[])
            .oneshot(preflight(path, method))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT, "{path}");
        let h = response.headers();
        assert_eq!(h["access-control-allow-origin"], "*", "{path}");
        assert!(
            h["access-control-allow-methods"]
                .to_str()
                .unwrap()
                .contains(method)
        );
        let allowed = h["access-control-allow-headers"]
            .to_str()
            .unwrap()
            .to_lowercase();
        assert!(allowed.contains("authorization") && allowed.contains("content-type"));
        assert!(h.get("access-control-allow-credentials").is_none());
    }
}

#[tokio::test]
async fn their_answers_carry_the_origin_header() {
    // Whatever the status (this server has no identity set up), the header is there.
    let response = common::with_config(&[])
        .oneshot(Request::get(AUTH).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.headers()["access-control-allow-origin"], "*");
    // Also an error does, or the browser would hide the reason.
    let response = common::with_config(&[])
        .oneshot(
            Request::post(CONFIRM)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(response.status().is_client_error());
    assert_eq!(response.headers()["access-control-allow-origin"], "*");
}

#[tokio::test]
async fn every_protocol_route_answers_the_preflight_for_other_servers() {
    // A web app on one server calls the others directly: DMs, profiles, read states, push.
    for (path, method) in [
        ("/.p2/core/v1/export", "POST"),
        ("/.p2/core/v1/dms", "GET"),
        ("/.p2/core/v1/me/read-states", "GET"),
        ("/.p2/core/v1/actors/a@b.example/profile", "GET"),
        ("/.p2/core/v1/push/subscriptions/x", "DELETE"),
        ("/.p2/core/v1/profile", "PUT"),
        ("/.p2/core/v1/profile", "PATCH"),
        ("/.well-known/p2", "GET"),
    ] {
        let response = common::with_config(&[])
            .oneshot(preflight(path, method))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT, "{path}");
        let h = response.headers();
        assert_eq!(h["access-control-allow-origin"], "*", "{path}");
        assert!(
            h["access-control-allow-methods"]
                .to_str()
                .unwrap()
                .contains(method),
            "{path}"
        );
        assert!(h.get("access-control-allow-credentials").is_none());
    }
}

#[tokio::test]
async fn operational_routes_stay_closed_to_other_origins() {
    let response = common::with_config(&[])
        .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert!(
        response
            .headers()
            .get("access-control-allow-origin")
            .is_none()
    );
}
