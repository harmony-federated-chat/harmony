// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

mod common;

use std::sync::{Arc, Mutex};

use axum::{
    body::Body,
    http::{Request, header},
};
use tower::ServiceExt;
use tracing_subscriber::fmt::MakeWriter;

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Capture {
    type Writer = Capture;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[tokio::test]
async fn responses_carry_a_generated_request_id() {
    capture();
    let response = common::api_only()
        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let id = response.headers()["x-request-id"].to_str().unwrap();
    assert_eq!(id.len(), 36, "{id}");
}

#[tokio::test]
async fn a_sane_inbound_request_id_is_kept_and_a_bad_one_replaced() {
    capture();
    let router = common::api_only();
    let response = router
        .clone()
        .oneshot(
            Request::get("/healthz")
                .header("x-request-id", "client-abc_123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.headers()["x-request-id"], "client-abc_123");

    let response = router
        .oneshot(
            Request::get("/healthz")
                .header("x-request-id", "evil$(id) \"quote")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        response.headers()[header::HeaderName::from_static("x-request-id")].len(),
        36
    );
}

/// Installs one global capturing subscriber for the whole test binary. A
/// per-test subscriber would race with tests that run without one, because
/// tracing caches whether a call site is enabled.
fn capture() -> Capture {
    static CAPTURE: std::sync::OnceLock<Capture> = std::sync::OnceLock::new();
    CAPTURE
        .get_or_init(|| {
            let capture = Capture::default();
            tracing_subscriber::fmt()
                .json()
                .with_writer(capture.clone())
                .with_max_level(tracing::Level::DEBUG)
                .init();
            capture
        })
        .clone()
}

#[tokio::test]
async fn request_logs_have_the_id_and_no_secrets() {
    let capture = capture();

    let response = common::api_only()
        .oneshot(
            Request::get("/.p2/core/v1/capabilities?token=sekrit-query")
                .header(header::AUTHORIZATION, "Bearer sekrit-token")
                .header(header::COOKIE, "session=sekrit-cookie")
                .header("x-request-id", "trace-me")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(response.status().is_success());

    let logs = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("trace-me"), "{logs}");
    assert!(logs.contains("/.p2/core/v1/capabilities"), "{logs}");
    assert!(!logs.contains("sekrit"), "{logs}");
}

/// A one-time code signs its holder in, so the request for it is logged without it.
#[tokio::test]
async fn request_logs_do_not_have_one_time_codes() {
    let capture = capture();

    let response = common::with_config(&[
        ("HARMONY_POCKET_ID_URL", "http://pocket-id:1411"),
        ("HARMONY_POCKET_ID_API_KEY", "key-123"),
    ])
    .oneshot(
        Request::get("/.p2/core/v1/auth/code/sekritCode")
            .header("x-request-id", "trace-code")
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert!(response.status().is_redirection());

    let logs = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("trace-code"), "{logs}");
    assert!(logs.contains("/.p2/core/v1/auth/code/{secret}"), "{logs}");
    assert!(!logs.contains("sekritCode"), "{logs}");
}

/// Webhook tokens, invite codes and login-link tokens are credentials, so requests that carry
/// one in the path are logged without it, whether or not a route answers.
#[tokio::test]
async fn request_logs_do_not_have_tokens_or_invite_codes() {
    let capture = capture();

    for path in [
        "/.p2/harmony-chat/v0/webhooks/01J0/sekritHook",
        "/.p2/harmony-chat/v0/webhooks/01J0/sekritHook/",
        "/.p2/harmony-chat/v0/invites/sekritCode",
        "/.p2/harmony-chat/v0/invites/sekritCode/accept",
        "/invite/sekritPage",
        "/invite/sekritPage/signup",
        "/.p2/harmony-chat/v0/me/login-link/sekritLink",
        "/.p2/core/v1/auth/code/sekritSignIn/",
    ] {
        common::with_config(&[])
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
    }

    let logs = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(
        logs.contains("/.p2/harmony-chat/v0/webhooks/01J0/"),
        "{logs}"
    );
    assert!(logs.contains("/invite/{secret}/signup"), "{logs}");
    assert!(!logs.contains("sekrit"), "{logs}");
}
