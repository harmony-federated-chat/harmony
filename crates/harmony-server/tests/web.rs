// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use tower::ServiceExt;

const INDEX: &str = "<html>Harmony index</html>";

fn web_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("index.html"), INDEX).unwrap();
    std::fs::write(dir.path().join("healthz"), "static shadow").unwrap();
    dir
}

async fn get(dir: &tempfile::TempDir, path: &str) -> (StatusCode, String) {
    let response = common::with_web(dir.path())
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    (response.status(), common::body_string(response).await)
}

#[tokio::test]
async fn root_serves_index() {
    let dir = web_dir();
    assert_eq!(get(&dir, "/").await, (StatusCode::OK, INDEX.to_owned()));
}

#[tokio::test]
async fn client_routes_fall_back_to_index() {
    let dir = web_dir();
    assert_eq!(
        get(&dir, "/some/client/route").await,
        (StatusCode::OK, INDEX.to_owned())
    );
}

#[tokio::test]
async fn invite_links_open_the_web_client() {
    // With a web client, a browser that follows an invite link gets the app, which joins for
    // a signed-in person and sends someone without an account to `/invite/<code>/signup`.
    let dir = web_dir();
    assert_eq!(
        get(&dir, "/invite/abc123").await,
        (StatusCode::OK, INDEX.to_owned())
    );
}

#[tokio::test]
async fn protocol_prefixes_never_fall_back() {
    let dir = web_dir();
    for path in [
        "/.p2/x",
        "/.p2/core/v1/x",
        "/.well-known/x",
        "/.well-known/",
    ] {
        let (status, body) = get(&dir, path).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert!(!body.contains("Harmony index"), "{path}");
    }
}

#[tokio::test]
async fn health_routes_win_over_static_files() {
    let dir = web_dir();
    assert_eq!(
        get(&dir, "/healthz").await,
        (StatusCode::OK, "ok".to_owned())
    );
}

#[tokio::test]
async fn missing_web_dir_serves_api_only() {
    let router = common::with_web(std::path::Path::new("/nonexistent/harmony-web"));
    let response = router
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_web_client_is_served_with_a_content_security_policy() {
    let dir = web_dir();
    std::fs::write(
        dir.path().join("index.html"),
        "<html><script src=\"/a.js\"></script><script>start(\"a\");\n</script></html>",
    )
    .unwrap();
    std::fs::write(dir.path().join("a.js"), "1").unwrap();
    for path in ["/", "/channels/x", "/a.js"] {
        let response = common::with_web(dir.path())
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let headers = response.headers();
        let policy = headers["content-security-policy"].to_str().unwrap();
        // The one inline script, by its hash; no other inline script and no eval.
        assert!(
            policy.contains(
                "script-src 'self' 'wasm-unsafe-eval' 'sha256-uM36vrqS4VKLIJY+Jivf6Q5+IgHez8med+zMVHY1n9g=';"
            ),
            "{path}: {policy}"
        );
        for part in [
            "default-src 'self';",
            "object-src 'none';",
            "base-uri 'none';",
            "frame-ancestors 'none';",
            "form-action 'self';",
            "connect-src 'self' https: wss:;",
        ] {
            assert!(policy.contains(part), "{path}: {part}");
        }
        assert_eq!(headers["x-content-type-options"], "nosniff", "{path}");
        assert_eq!(headers["referrer-policy"], "no-referrer", "{path}");
    }
}
