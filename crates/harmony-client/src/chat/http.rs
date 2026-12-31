// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The HTTP side: one authenticated call at a time, errors mapped to [`ChatError`].

use crate::address::server_address;
use futures_util::StreamExt as _;
use std::sync::Arc;
use std::time::Duration;

use reqwest::Method;
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::auth::TokenSource;
use super::error::{ChatError, ChatResult};
use crate::login::{Hsat, StepUpPrompt, run_sensitive};
use harmony_core::auth::SENSITIVE_SOLUTION_HEADER;

/// Base path of the extension (spec §1.2).
pub const BASE_PATH: &str = "/.p2/harmony-chat/v0";

/// The longest a request for data may take, unless a client says otherwise; uploads and
/// downloads have no limit but the one of the connection.
pub(crate) const REQUEST_TIMEOUT: Duration = crate::rt::REQUEST_LIMIT;

/// Raw access to the routes of one server.
#[derive(Clone)]
pub(crate) struct Api {
    http: reqwest::Client,
    base: String,
    /// The server's URL without the extension's path.
    server: String,
    tokens: Arc<dyn TokenSource>,
    /// How long a request for data may take.
    pub(crate) limit: Duration,
    /// Only GET requests are sent.
    read_only: bool,
}

impl Api {
    /// The same, but it refuses everything that could change something on the server.
    pub(crate) fn read_only(self) -> Self {
        Self {
            read_only: true,
            ..self
        }
    }

    /// Asks the host (whose domain is `host_domain`) to upgrade this session to the availability
    /// profile (core §11.2.3) with a key trial.
    pub(crate) async fn upgrade_availability(&self, host_domain: &str) -> ChatResult<()> {
        let token = self.tokens.token().await?;
        let (key, cert) = self.tokens.identity()?;
        let fid = cert
            .fid()
            .ok_or_else(|| ChatError::protocol("the certificate has no FID"))?;
        crate::federation::FederationClient::new(self.http.clone())
            .upgrade_to_availability(
                &self.server,
                host_domain,
                &crate::federation::Fsat::new(token),
                fid,
                cert.serial(),
                &key,
                super::now_ms() / 1000,
            )
            .await
            .map_err(|e| ChatError::Transport(format!("upgrading the session: {e}")))
    }

    /// The same server and credentials under another extension's base path (harmony-voice).
    pub(crate) fn with_base(&self, base_path: &str) -> Self {
        Self {
            base: format!("{}{base_path}", self.server),
            ..self.clone()
        }
    }

    /// The token of the session at this server.
    pub(crate) async fn token(&self) -> ChatResult<String> {
        self.tokens.token().await
    }

    /// The server's URL without the extension's path.
    pub(crate) fn server(&self) -> &str {
        &self.server
    }

    pub(crate) fn http(&self) -> &reqwest::Client {
        &self.http
    }

    pub(crate) fn new(server_url: &str, tokens: Arc<dyn TokenSource>) -> ChatResult<Self> {
        let server = server_address(server_url)?;
        Ok(Self {
            http: client()?,
            base: format!("{server}{BASE_PATH}"),
            server,
            tokens,
            limit: REQUEST_TIMEOUT,
            read_only: false,
        })
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Body<'_>,
    ) -> ChatResult<reqwest::Response> {
        if !crate::path::unchanged(&self.base, path) {
            return Err(ChatError::protocol(format!("not a request path: {path}")));
        }
        if self.read_only && method != Method::GET {
            return Err(ChatError::protocol("only reading is allowed here"));
        }
        let token = self.tokens.token().await?;
        let limited = matches!(body, Body::None | Body::Json(_));
        let mut request = self
            .http
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(token);
        if !query.is_empty() {
            request = request.query(query);
        }
        request = match body {
            Body::None | Body::Download => request,
            Body::Json(v) => request.json(v),
            Body::Bytes(b) => request
                .header("content-type", "application/octet-stream")
                .body(b),
            Body::Typed(b, content_type) => request.header("content-type", content_type).body(b),
        };
        // A server that does not answer must not hold an event or a lock for ever. A browser
        // does not give up by itself for minutes, if at all.
        if limited {
            request = request.timeout(self.limit);
        }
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

    /// Drops the kept token, after the server refused it.
    pub(crate) async fn forget_token(&self) {
        self.tokens.forget_token().await;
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

    /// A POST with a raw body of type `content_type`; the JSON answer.
    pub(crate) async fn post_bytes(
        &self,
        path: &str,
        query: &[(&str, String)],
        bytes: Vec<u8>,
        content_type: &str,
    ) -> ChatResult<Value> {
        let response = self
            .send(Method::POST, path, query, Body::Typed(bytes, content_type))
            .await?;
        let bytes = response.bytes().await?;
        serde_json::from_slice(&bytes).map_err(|e| ChatError::protocol(e.to_string()))
    }

    /// Uploads a public image (spec §7); returns its ID.
    pub(crate) async fn post_image(
        &self,
        bytes: Vec<u8>,
        content_type: &str,
    ) -> ChatResult<String> {
        let response = self
            .send(
                Method::POST,
                "/images",
                &[],
                Body::Typed(bytes, content_type),
            )
            .await?;
        let body: Value = response.json().await?;
        body["id"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| ChatError::protocol("image id"))
    }

    /// A call the server may answer with a sensitive action challenge (core §6.6): the user
    /// confirms at the identity provider through `prompt` and the call is repeated with the
    /// proof. Returns the JSON answer (`null` for 204).
    pub(crate) async fn sensitive(
        &self,
        method: Method,
        path: &str,
        prompt: &StepUpPrompt,
    ) -> ChatResult<Value> {
        self.sensitive_with(method, path, None, prompt).await
    }

    /// [`Api::sensitive`] with a JSON body.
    pub(crate) async fn sensitive_with(
        &self,
        method: Method,
        path: &str,
        json: Option<&Value>,
        prompt: &StepUpPrompt,
    ) -> ChatResult<Value> {
        let hsat = Hsat::new(self.tokens.token().await?);
        let (status, body) = run_sensitive(&self.http, &self.server, &hsat, prompt, |proof| {
            let mut request = self
                .http
                .request(method.clone(), format!("{}{path}", self.base))
                .bearer_auth(hsat.expose())
                .timeout(self.limit);
            if let Some(json) = json {
                request = request.json(json);
            }
            if let Some(proof) = proof {
                request = request.header(SENSITIVE_SOLUTION_HEADER, proof);
            }
            async move {
                let response = request.send().await?;
                let status = response.status().as_u16();
                Ok((status, response.bytes().await?.to_vec()))
            }
        })
        .await?;
        if (200..300).contains(&status) {
            return Ok(serde_json::from_slice(&body).unwrap_or(Value::Null));
        }
        Err(ChatError::from_response(status, None, &body))
    }

    pub(crate) async fn get_bytes(&self, path: &str) -> ChatResult<Vec<u8>> {
        let response = self.send(Method::GET, path, &[], Body::Download).await?;
        download(response, super::model::Limits::CEILING).await
    }

    /// [`Api::get_bytes`] for something that may not be longer than `max`. A native app stops
    /// reading there; in a browser only a length the server announces stops the download early.
    pub(crate) async fn get_bytes_up_to(&self, path: &str, max: usize) -> ChatResult<Vec<u8>> {
        let too_long = || ChatError::protocol("the server sends more than expected");
        let response = self.send(Method::GET, path, &[], Body::Download).await?;
        if response.content_length().is_some_and(|n| n > max as u64) {
            return Err(too_long());
        }
        #[cfg(not(target_arch = "wasm32"))]
        let bytes = {
            let (mut response, mut bytes) = (response, Vec::new());
            while let Some(chunk) = response.chunk().await? {
                if chunk.len() > max - bytes.len() {
                    return Err(too_long());
                }
                bytes.extend_from_slice(&chunk);
            }
            bytes
        };
        #[cfg(target_arch = "wasm32")]
        let bytes = response.bytes().await?.to_vec();
        if bytes.len() > max {
            return Err(too_long());
        }
        Ok(bytes)
    }
}

/// The body of a download of at most `limit` bytes: no server makes this device hold more.
async fn download(response: reqwest::Response, limit: u64) -> ChatResult<Vec<u8>> {
    let too_large = || ChatError::protocol("the download is too large");
    if response.content_length().is_some_and(|n| n > limit) {
        return Err(too_large());
    }
    // Counted as it arrives, in a browser too: the length need not be announced.
    let announced = response.content_length().unwrap_or(0);
    let mut all = Vec::with_capacity(usize::try_from(announced).unwrap_or(0));
    let mut pieces = std::pin::pin!(response.bytes_stream());
    while let Some(piece) = pieces.next().await {
        let piece = piece?;
        if (all.len() + piece.len()) as u64 > limit {
            return Err(too_large());
        }
        all.extend_from_slice(&piece);
    }
    Ok(all)
}

enum Body<'a> {
    None,
    /// No body, and an answer that may take long to arrive.
    Download,
    Json(&'a Value),
    Bytes(Vec<u8>),
    Typed(Vec<u8>, &'a str),
}

/// The HTTP client: it trusts `HARMONY_EXTRA_CA_FILE` too (see [`crate::tls`]).
#[cfg(not(target_arch = "wasm32"))]
fn client() -> ChatResult<reqwest::Client> {
    super::http_client().map_err(ChatError::Transport)
}

#[cfg(target_arch = "wasm32")]
#[allow(clippy::unnecessary_wraps)]
fn client() -> ChatResult<reqwest::Client> {
    Ok(reqwest::Client::new())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::time::Duration;

    use super::*;

    struct Fixed;

    impl TokenSource for Fixed {
        fn token(&self) -> crate::gateway::transport::BoxFuture<'_, ChatResult<String>> {
            Box::pin(async { Ok("token".to_owned()) })
        }

        fn identity(
            &self,
        ) -> ChatResult<(harmony_core::keys::SigningKey, harmony_core::certs::IdCert)> {
            Err(ChatError::protocol("no identity"))
        }
    }

    /// A download stops at its limit, also when the server names no length.
    #[tokio::test]
    async fn a_download_without_a_length_is_counted() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://localhost:{}/",
            listener.local_addr().unwrap().port()
        );
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let _ = stream.read(&mut [0; 4096]).await;
                let head = b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n";
                let _ = stream.write_all(head).await;
                let _ = stream.write_all(&[7; 10_000]).await;
            }
        });
        let http = client().unwrap();
        let get = || async { http.get(&url).send().await.unwrap() };
        assert_eq!(download(get().await, 10_000).await.unwrap(), [7; 10_000]);
        assert!(download(get().await, 9_999).await.is_err());
    }

    /// K6: a server that accepts and never answers does not hold a caller for ever.
    #[tokio::test]
    async fn a_server_that_never_answers_is_given_up() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let mut api = Api::new(&url, Arc::new(Fixed)).unwrap();
        api.limit = Duration::from_millis(300);
        let answer = tokio::time::timeout(Duration::from_secs(5), api.get("/x")).await;
        assert!(matches!(answer, Ok(Err(_))), "{answer:?}");
    }

    /// A host that announces no length and never stops is not read into memory.
    #[tokio::test]
    async fn an_endless_answer_is_given_up_at_the_limit() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = stream.read(&mut [0; 4096]).await;
            let head = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n";
            let mut sent = stream.write_all(head).await;
            while sent.is_ok() {
                sent = stream.write_all(b"8\r\nendless!\r\n").await;
            }
        });
        let api = Api::new(&url, Arc::new(Fixed)).unwrap();
        let read = api.get_bytes_up_to("/x", 1000);
        let answer = tokio::time::timeout(Duration::from_secs(20), read).await;
        assert!(matches!(answer, Ok(Err(_))), "{answer:?}");
    }
}
