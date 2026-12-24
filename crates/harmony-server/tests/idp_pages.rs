// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The redirects to the identity provider's pages. A web client cannot find that provider
//! itself: the browser does not let it follow `/auth/authorize` to another origin.

mod common;

use axum::{http::StatusCode, http::header, response::Response};

const PASSKEYS: &str = "/.p2/core/v1/auth/passkeys";
const CODE: &str = "/.p2/core/v1/auth/code";

fn bundled() -> axum::Router {
    common::with_config(&[
        ("HARMONY_POCKET_ID_URL", "http://pocket-id:1411"),
        ("HARMONY_POCKET_ID_PUBLIC_URL", "https://id.example.org/"),
        ("HARMONY_POCKET_ID_API_KEY", "key-123"),
    ])
}

fn assert_redirect(response: &Response, to: &str) {
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(response.headers()[header::LOCATION], to);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()[header::REFERRER_POLICY], "no-referrer");
}

#[tokio::test]
async fn the_passkeys_page_is_on_the_identity_provider() {
    let response = common::get(&bundled(), PASSKEYS).await;
    assert_redirect(&response, "https://id.example.org/settings/account");
}

#[tokio::test]
async fn a_one_time_code_opens_on_the_identity_provider() {
    let router = bundled();
    for code in ["BBmjB5", "ab-_", &"a".repeat(64)] {
        let response = common::get(&router, &format!("{CODE}/{code}")).await;
        assert_redirect(&response, &format!("https://id.example.org/lc/{code}"));
    }
}

#[tokio::test]
async fn what_is_not_a_code_is_not_redirected() {
    let router = bundled();
    for code in [
        "abc",
        &"a".repeat(65),
        "..%2F..%2Fx",
        "%2F%2Fevil.example",
        "abcd%3Fx%3D1",
        "abcd%23x",
        "abcd%0D%0Ax",
        "evil.example",
        "abc%C3%A9",
    ] {
        let response = common::get(&router, &format!("{CODE}/{code}")).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{code}");
        assert!(!response.headers().contains_key(header::LOCATION), "{code}");
    }
}

#[tokio::test]
async fn without_a_configured_identity_provider_there_is_no_redirect() {
    let router = common::api_only();
    for path in [PASSKEYS.to_owned(), format!("{CODE}/BBmjB5")] {
        let response = common::get(&router, &path).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        // A browser shows this: a sentence, not the problem document.
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/html; charset=utf-8"
        );
        let body = axum::body::to_bytes(response.into_body(), 10_000)
            .await
            .unwrap();
        let page = String::from_utf8_lossy(&body);
        assert!(page.contains("no passkey page"), "{page}");
    }
}
