// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The extension registry (core §13): versions, yanking, dependencies and route mounting.

mod common;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
    routing::get,
};
use harmony_server::{
    AppState, Endpoint, Extension,
    extensions::{ExtensionRegistry, RegistryError},
};
use tower::ServiceExt;

fn ext(namespace: &str, version: &str) -> Extension {
    let base = format!("/.p2/{namespace}/v{version}");
    let body = format!("{namespace} {version}");
    Extension::versioned(
        namespace,
        version,
        base.clone(),
        Router::<AppState>::new().route("/ping", get(move || async move { body })),
    )
    .endpoint(Endpoint::get(format!("{base}/ping")))
}

fn build(extensions: Vec<Extension>) -> Result<ExtensionRegistry, RegistryError> {
    ExtensionRegistry::new(extensions)
}

fn router(extensions: Vec<Extension>) -> Router {
    harmony_server::router_with(
        common::state(common::config(&[]), common::dead_pool()),
        extensions,
    )
}

async fn get_path(router: &Router, path: &str) -> (StatusCode, String) {
    let response = router
        .clone()
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    (response.status(), common::body_string(response).await)
}

async fn capability(router: &Router, namespace: &str) -> serde_json::Value {
    let (status, body) = get_path(router, "/.p2/core/v1/capabilities").await;
    assert_eq!(status, StatusCode::OK);
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
    body["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["namespace"] == namespace)
        .unwrap_or_else(|| panic!("{namespace} not advertised"))
        .clone()
}

#[test]
fn accepts_independent_extensions_and_two_versions_of_one() {
    build(vec![
        ext("alpha", "1.0.0"),
        ext("beta", "0.3.1"),
        ext("alpha", "2.0.0"),
    ])
    .unwrap();
}

#[test]
fn rejects_the_same_version_twice() {
    let mut second = ext("alpha", "1.0.0");
    second.set_base_path("/.p2/alpha/other");
    let err = build(vec![ext("alpha", "1.0.0"), second]).err().unwrap();
    assert!(
        matches!(err, RegistryError::DuplicateVersion { .. }),
        "{err:?}"
    );
}

#[test]
fn rejects_clashing_base_paths() {
    // §13.5: an extension must not take over routes of another one.
    let mut other = ext("beta", "1.0.0");
    other.set_base_path("/.p2/alpha/v1.0.0/inner");
    let err = build(vec![ext("alpha", "1.0.0"), other]).err().unwrap();
    assert!(matches!(err, RegistryError::PathConflict { .. }), "{err:?}");
}

#[test]
fn a_dependency_must_be_registered_and_fit() {
    let missing = build(vec![ext("app", "1.0.0").depends_on("base", "1")])
        .err()
        .unwrap();
    assert!(
        matches!(missing, RegistryError::MissingDependency { .. }),
        "{missing:?}"
    );

    let wrong_major = build(vec![
        ext("base", "2.0.0"),
        ext("app", "1.0.0").depends_on("base", "1.0"),
    ])
    .err()
    .unwrap();
    assert!(
        matches!(wrong_major, RegistryError::UnsatisfiedDependency { .. }),
        "{wrong_major:?}"
    );

    // `1.1` needs minor 1; 1.0.x does not do.
    let too_old = build(vec![
        ext("base", "1.0.9"),
        ext("app", "1.0.0").depends_on("base", "1.1"),
    ])
    .err()
    .unwrap();
    assert!(matches!(
        too_old,
        RegistryError::UnsatisfiedDependency { .. }
    ));

    build(vec![
        ext("base", "1.1.4"),
        ext("app", "1.0.0")
            .depends_on("base", "1.1")
            .depends_on("base", "1"),
    ])
    .unwrap();
}

#[test]
fn a_dependency_on_a_yanked_version_alone_is_refused() {
    let err = build(vec![
        ext("base", "1.0.0").yanked(),
        ext("app", "1.0.0").depends_on("base", "1"),
    ])
    .err()
    .unwrap();
    assert!(
        matches!(err, RegistryError::YankedDependency { .. }),
        "{err:?}"
    );
    // A newer, unyanked version fixes it.
    build(vec![
        ext("base", "1.0.0").yanked(),
        ext("base", "1.0.1"),
        ext("app", "1.0.0").depends_on("base", "1"),
    ])
    .unwrap();
}

#[test]
fn dependency_cycles_are_refused() {
    let err = build(vec![
        ext("a", "1.0.0").depends_on("b", "1"),
        ext("b", "1.0.0").depends_on("a", "1"),
    ])
    .err()
    .unwrap();
    assert!(matches!(err, RegistryError::Cycle { .. }), "{err:?}");
    let own = build(vec![ext("a", "1.0.0").depends_on("a", "1")])
        .err()
        .unwrap();
    assert!(matches!(own, RegistryError::Cycle { .. }));
}

#[test]
#[should_panic(expected = "version")]
fn a_bad_version_is_a_programming_error() {
    let _ = ext("alpha", "one");
}

#[tokio::test]
async fn a_sample_extension_mounts_and_advertises_its_versions_and_dependencies() {
    let app = router(vec![
        ext("base", "1.2.0"),
        ext("base", "1.0.0"),
        ext("app", "0.1.0").depends_on("base", "1.2"),
    ]);
    // Route mounting through the registry.
    assert_eq!(
        get_path(&app, "/.p2/base/v1.2.0/ping").await.0,
        StatusCode::OK
    );
    let (status, body) = get_path(&app, "/.p2/app/v0.1.0/ping").await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "app 0.1.0"));

    // Both versions of `base` are one capability, oldest first.
    let base = capability(&app, "base").await;
    assert_eq!(base["versions"], serde_json::json!(["1.0.0", "1.2.0"]));
    assert!(base.get("yanked").is_none() && base.get("dependencies").is_none());
    let app_cap = capability(&app, "app").await;
    assert_eq!(app_cap["versions"], serde_json::json!(["0.1.0"]));
    assert_eq!(
        app_cap["dependencies"]["0.1.0"],
        serde_json::json!([{"namespace": "base", "version": "1.2"}])
    );
}

#[tokio::test]
async fn yanked_versions_are_advertised_apart_but_stay_mounted() {
    let mut old = ext("base", "1.0.0").yanked();
    old.set_base_path("/.p2/base/v1-old");
    let app = router(vec![old, ext("base", "1.1.0")]);
    let base = capability(&app, "base").await;
    assert_eq!(base["versions"], serde_json::json!(["1.1.0"]));
    assert_eq!(base["yanked"], serde_json::json!(["1.0.0"]));
    // Yanking only deprecates: clients that already use it keep working (§13.3.1).
    assert_eq!(
        get_path(&app, "/.p2/base/v1-old/ping").await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn chat_and_admin_are_advertised_through_the_registry_at_their_old_paths() {
    let state = common::state(common::config(&[]), common::dead_pool());
    let app = harmony_server::router(state);
    let chat = capability(&app, "harmony-chat").await;
    assert_eq!(chat["versions"], serde_json::json!(["0.1.0"]));
    let admin = capability(&app, "harmony-admin").await;
    assert_eq!(admin["versions"], serde_json::json!(["0.1.0"]));
    // Unauthenticated: the route exists (401), it is not a 404.
    assert_eq!(
        get_path(&app, "/.p2/harmony-chat/v0/communities").await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get_path(&app, "/.p2/harmony-admin/v0/admin/users").await.0,
        StatusCode::UNAUTHORIZED
    );
}
