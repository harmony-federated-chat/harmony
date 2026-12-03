// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The HTTP side: one authenticated call at a time, errors mapped to [`ChatError`].

use std::sync::Arc;

use reqwest::Method;
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::auth::TokenSource;
use super::error::{ChatError, ChatResult};

/// Base path of the extension (spec §1.2).
pub const BASE_PATH: &str = "/.p2/harmony-chat/v0";

/// Raw access to the routes of one server.
#[derive(Clone)]
pub(crate) struct Api {
    http: reqwest::Client,
    base: String,
    tokens: Arc<dyn TokenSource>,
}

impl Api {
    pub(crate) fn new(server_url: &str, tokens: Arc<dyn TokenSource>) -> ChatResult<Self> {
        let server = server_url.trim_end_matches('/');
        let url = reqwest::Url::parse(server)
            .map_err(|e| ChatError::protocol(format!("server URL: {e}")))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(ChatError::protocol("the server URL must be http(s)"));
        }
        Ok(Self {
            http: client()?,
            base: format!("{server}{BASE_PATH}"),
            tokens,
        })
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Body<'_>,
    ) -> ChatResult<reqwest::Response> {
        let token = self.tokens.token().await?;
        let mut request = self
            .http
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(token);
        if !query.is_empty() {
            request = request.query(query);
        }
        request = match body {
            Body::None => request,
            Body::Json(v) => request.json(v),
            Body::Bytes(b) => request
                .header("content-type", "application/octet-stream")
                .body(b),
        };
        let response = request.send().await?;
        if response.status().is_success() {
            return Ok(response);
        }
        let status = response.status().as_u16();
        let retry_after = response
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok());
        let bytes = response.bytes().await.unwrap_or_default();
        Err(ChatError::from_response(status, retry_after, &bytes))
    }

    /// A call with an optional JSON body; the answer as JSON (`null` for 204).
    pub(crate) async fn call(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> ChatResult<Value> {
        let response = self
            .send(method, path, query, body.map_or(Body::None, Body::Json))
            .await?;
        if response.status() == reqwest::StatusCode::NO_CONTENT {
            return Ok(Value::Null);
        }
        let bytes = response.bytes().await?;
        if bytes.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&bytes).map_err(|e| ChatError::protocol(e.to_string()))
    }

    /// Like [`Api::call`], parsed into `T`.
    pub(crate) async fn typed<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> ChatResult<T> {
        let value = self.call(method, path, query, body).await?;
        serde_json::from_value(value).map_err(|e| ChatError::protocol(format!("{path}: {e}")))
    }

    pub(crate) async fn get(&self, path: &str) -> ChatResult<Value> {
        self.call(Method::GET, path, &[], None).await
    }

    pub(crate) async fn post(&self, path: &str, body: &Value) -> ChatResult<Value> {
        self.call(Method::POST, path, &[], Some(body)).await
    }

    pub(crate) async fn put_bytes(&self, path: &str, bytes: Vec<u8>) -> ChatResult<()> {
        self.send(Method::PUT, path, &[], Body::Bytes(bytes))
            .await?;
        Ok(())
    }

    pub(crate) async fn get_bytes(&self, path: &str) -> ChatResult<Vec<u8>> {
        let response = self.send(Method::GET, path, &[], Body::None).await?;
        Ok(response.bytes().await?.to_vec())
    }
}

enum Body<'a> {
    None,
    Json(&'a Value),
    Bytes(Vec<u8>),
}

/// The HTTP client: it trusts `HARMONY_EXTRA_CA_FILE` too (see [`crate::tls`]).
#[cfg(not(target_arch = "wasm32"))]
fn client() -> ChatResult<reqwest::Client> {
    crate::tls::http_client().map_err(ChatError::Transport)
}

#[cfg(target_arch = "wasm32")]
fn client() -> ChatResult<reqwest::Client> {
    Ok(reqwest::Client::new())
}
