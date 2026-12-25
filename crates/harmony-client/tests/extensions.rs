// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Extension discovery (core §5.7, §13) against a stub server, and the chat client's refusal
//! of servers without a compatible `harmony-chat`.

use std::sync::Arc;

use axum::{Json, Router, routing::get};
use harmony_client::chat::{ChatClient, ChatClientConfig, ChatError, TokenSource};
use harmony_client::extensions::{self, ServerCapabilities};
use harmony_client::gateway::transport::BoxFuture;
use harmony_core::certs::IdCert;
use harmony_core::extension::{ExtensionError, Version, VersionReq};
use harmony_core::fid::Fid;
use harmony_core::keys::SigningKey;
use harmony_core::session_id::SessionId;
use harmony_e2ee::{CertResolver, Lookup, MemoryStore, SessionCerts};
use serde_json::{Value, json};

async fn serve(capabilities: Value) -> String {
    let app = Router::new().route(
        "/.p2/core/v1/capabilities",
        get(move || {
            let body = capabilities.clone();
            async move { Json(body) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

#[allow(clippy::needless_pass_by_value)]
fn caps(chat: Value) -> Value {
    json!({
        "capabilities": [
            {"namespace": "urn:oid:1.3.6.1.4.1.61536.1.1", "versions": ["1.0-beta.16"]},
            chat,
            {"namespace": "app", "versions": ["0.1.0"], "yanked": ["0.0.1"],
             "dependencies": {"0.1.0": [{"namespace": "harmony-chat", "version": "0.1"}]}},
        ],
        "endpoints": [{"method": "GET", "path": "/.p2/core/v1/capabilities"}]
    })
}

fn req(s: &str) -> VersionReq {
    s.parse().unwrap()
}

#[tokio::test]
async fn reads_extensions_versions_yanks_and_dependencies() {
    let url = serve(caps(
        json!({"namespace": "harmony-chat", "versions": ["0.1.0", "0.1.4"]}),
    ))
    .await;
    let found = extensions::fetch(&harmony_client::tls::http_client().unwrap(), &url)
        .await
        .unwrap();
    let chat = found.extension("harmony-chat").unwrap();
    assert_eq!(chat.versions, ["0.1.0", "0.1.4"]);
    assert!(found.extension("missing").is_none());
    let app = found.extension("app").unwrap();
    assert_eq!(app.yanked, ["0.0.1"]);
    assert_eq!(app.dependencies["0.1.0"][0].namespace, "harmony-chat");
    assert!(found.has_endpoint("GET", "/.p2/core/v1/capabilities"));
}

#[tokio::test]
async fn negotiates_the_highest_fitting_version() {
    let url = serve(caps(
        json!({"namespace": "harmony-chat", "versions": ["0.1.0", "0.1.4", "0.2.0"]}),
    ))
    .await;
    let found = extensions::fetch(&harmony_client::tls::http_client().unwrap(), &url)
        .await
        .unwrap();
    assert_eq!(
        found.negotiate("harmony-chat", &req("0.1")).unwrap(),
        "0.1.4".parse::<Version>().unwrap()
    );
    assert!(matches!(
        found.negotiate("harmony-chat", &req("1")),
        Err(ExtensionError::IncompatibleVersion { .. })
    ));
    assert!(matches!(
        found.negotiate("nope", &req("1")),
        Err(ExtensionError::Missing { .. })
    ));
    // The yanked 0.0.1 fits `0.0`, but must not be used.
    assert!(matches!(
        found.negotiate("app", &req("0.0")),
        Err(ExtensionError::Yanked { .. })
    ));
}

#[test]
fn malformed_answers_are_protocol_errors() {
    assert!(ServerCapabilities::parse(b"not json").is_err());
    assert!(ServerCapabilities::parse(br#"{"capabilities": [{"namespace": 1}]}"#).is_err());
}

struct NoTokens;

impl TokenSource for NoTokens {
    fn token(&self) -> BoxFuture<'_, harmony_client::chat::ChatResult<String>> {
        Box::pin(async { Ok(String::new()) })
    }

    // A refused server must be noticed before any credentials are touched.
    fn identity(&self) -> harmony_client::chat::ChatResult<(SigningKey, IdCert)> {
        panic!("the client read its identity before checking the server");
    }
}

struct NoCerts;

impl CertResolver for NoCerts {
    fn session_certs(&self, _: &Fid, _: &SessionId) -> Lookup<SessionCerts> {
        Lookup::NotFound
    }

    fn approvals(&self, _: &Fid, _: &SessionId) -> Lookup<harmony_e2ee::approval::Statements> {
        Lookup::NotFound
    }

    fn forget_approvals(&self, _: &Fid) {}
}

async fn start(url: &str) -> ChatError {
    let config = ChatClientConfig::new(url).unwrap();
    match ChatClient::start(
        config,
        Arc::new(NoTokens),
        MemoryStore::new(),
        Arc::new(NoCerts),
    )
    .await
    {
        Ok(_) => panic!("the client started"),
        Err(e) => e,
    }
}

#[tokio::test]
async fn chat_refuses_a_server_without_harmony_chat() {
    let mut body = caps(json!({"namespace": "other", "versions": ["1.0.0"]}));
    body["capabilities"]
        .as_array_mut()
        .unwrap()
        .retain(|c| c["namespace"] != "app");
    let err = start(&serve(body).await).await;
    assert!(
        matches!(err, ChatError::Extension(ExtensionError::Missing { .. })),
        "{err:?}"
    );
}

#[tokio::test]
async fn chat_refuses_an_incompatible_major_version() {
    let url = serve(caps(
        json!({"namespace": "harmony-chat", "versions": ["1.0.0"]}),
    ))
    .await;
    let err = start(&url).await;
    assert!(
        matches!(
            err,
            ChatError::Extension(ExtensionError::IncompatibleVersion { .. })
        ),
        "{err:?}"
    );
}

#[tokio::test]
async fn chat_refuses_when_only_a_yanked_version_fits() {
    let url = serve(caps(
        json!({"namespace": "harmony-chat", "versions": [], "yanked": ["0.1.0"]}),
    ))
    .await;
    let err = start(&url).await;
    assert!(
        matches!(err, ChatError::Extension(ExtensionError::Yanked { .. })),
        "{err:?}"
    );
}
