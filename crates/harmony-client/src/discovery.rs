// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Where the server of a domain is (core §5.2): a server's web address need not be its domain.
//! The domain's `.well-known` document says it. It says only where to ask: who answers is still
//! checked against the domain.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use harmony_core::fid::Fid;
use serde::Deserialize;
use tokio::sync::Mutex as AsyncMutex;

use crate::address::{check_server_url, is_local_host};
use crate::rt::Instant;

/// How long an answer is kept.
const TTL: Duration = Duration::from_secs(3600);
const TIMEOUT: Duration = Duration::from_secs(10);
/// The document is one short line.
const MAX_BYTES: usize = 16 * 1024;
/// Domains come from other people: no more than this many are remembered.
const CAP: usize = 1024;

/// Why a move cannot be finished when the old server's address cannot be had.
pub(crate) const OLD_SERVER_UNREACHABLE: &str =
    "Your old server can't be reached. Try again later.";

type Answer = Arc<AsyncMutex<Option<(String, Instant)>>>;

#[derive(Deserialize)]
struct WellKnown {
    api: String,
}

/// Looks up and remembers where servers are.
#[derive(Default)]
pub(crate) struct Discovery {
    /// One lock per domain, so that those who ask at the same time share one request.
    found: Mutex<HashMap<String, Answer>>,
    /// Where to ask about a domain instead, over plain HTTP; for tests.
    plain: Mutex<HashMap<String, String>>,
}

/// Whether `domain`, with an optional port, is this machine: nothing is looked up for it.
pub(crate) fn is_local(domain: &str) -> bool {
    is_local_host(domain.split_once(':').map_or(domain, |(host, _)| host))
}

impl Discovery {
    /// Asks about `domain` at `url` from now on, over plain HTTP; for tests only.
    pub(crate) fn set_plain(&self, domain: &str, url: &str) {
        self.plain
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(domain.to_owned(), url.trim_end_matches('/').to_owned());
    }

    fn plain(&self, domain: &str) -> Option<String> {
        self.plain
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(domain)
            .cloned()
    }

    /// The address that is `name` itself: `https://<name>`.
    pub(crate) fn address_of(&self, name: &str) -> String {
        self.plain(name)
            .unwrap_or_else(|| format!("https://{name}"))
    }

    /// The URL of the server of `domain`: what its `.well-known` document says, or the domain
    /// itself. That it has none (404) is remembered; a document that cannot be had is asked for
    /// again the next time.
    ///
    /// # Errors
    ///
    /// If the document is there and wrong.
    pub(crate) async fn server_url(
        &self,
        http: &reqwest::Client,
        domain: &str,
    ) -> Result<String, String> {
        let found = self.lookup(http, domain).await?;
        // Where a client went before it looked: who answers is checked all the same.
        Ok(found.unwrap_or_else(|| self.address_of(domain)))
    }

    /// The web address of the server of `domain`, to open in a browser. Unlike
    /// [`Self::server_url`], `None` when the domain could not be asked: a person is not sent to
    /// a guess.
    pub(crate) async fn web_url(&self, http: &reqwest::Client, domain: &str) -> Option<String> {
        let found = self.lookup(http, domain).await.ok()??;
        check_server_url(&found).ok()?;
        Some(found)
    }

    /// The server of the account `old`, which a move is finished at.
    ///
    /// # Errors
    ///
    /// [`OLD_SERVER_UNREACHABLE`] if its domain cannot say where it is.
    pub(crate) async fn old_server(
        &self,
        http: &reqwest::Client,
        old: &Fid,
    ) -> Result<String, String> {
        self.web_url(http, &old.host())
            .await
            .ok_or_else(|| OLD_SERVER_UNREACHABLE.to_owned())
    }

    /// What `domain` says of its server; `None` when it could not be asked.
    async fn lookup(&self, http: &reqwest::Client, domain: &str) -> Result<Option<String>, String> {
        let plain = self.plain(domain);
        if plain.is_none() && is_local(domain) {
            return Ok(Some(format!("https://{domain}")));
        }
        let answer = {
            let mut found = self.found.lock().unwrap_or_else(PoisonError::into_inner);
            if found.len() >= CAP && !found.contains_key(domain) {
                found.clear();
            }
            Arc::clone(found.entry(domain.to_owned()).or_default())
        };
        let mut answer = answer.lock().await;
        if let Some((url, at)) = answer.as_ref()
            && at.elapsed() < TTL
        {
            return Ok(Some(url.clone()));
        }
        // The domain may be any text of a FID: it must not turn into a path or a user name.
        if harmony_core::fid::split_host(&domain.to_ascii_lowercase()).is_err() {
            return Err(format!("{domain:?} is not a domain"));
        }
        let found = fetch(http, domain, plain.as_deref())
            .await
            .map_err(|why| format!("looking up where {domain} is served failed: {why}"))?;
        if let Some(url) = &found {
            *answer = Some((url.clone(), Instant::now()));
        }
        Ok(found)
    }
}

async fn fetch(
    http: &reqwest::Client,
    domain: &str,
    plain: Option<&str>,
) -> Result<Option<String>, String> {
    let (scheme, address) = match plain {
        Some(url) => ("http", url.to_owned()),
        None => ("https", format!("https://{domain}")),
    };
    let url = format!("{address}/.well-known/polyproto-core");
    check_server_url(&url).map_err(|e| e.to_string())?;
    let Ok(response) = http.get(url).timeout(TIMEOUT).send().await else {
        return Ok(None);
    };
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(Some(address));
    }
    if !status.is_success() {
        return Ok(None);
    }
    let bytes = match crate::certs::read_up_to(response, MAX_BYTES).await {
        Ok(bytes) => bytes,
        // The connection broke.
        Err(crate::certs::NoAnswer::Broken(_)) => return Ok(None),
        Err(e) => return Err(format!("its well-known: {}", e.why())),
    };
    let document: WellKnown =
        serde_json::from_slice(&bytes).map_err(|e| format!("its well-known: {e}"))?;
    served_at(scheme, &document.api).map(Some)
}

/// The server URL in the `api` of a well-known document (`host/.p2/core/`), checked as the
/// server checks it (`federation/peers.rs`).
fn served_at(scheme: &str, api: &str) -> Result<String, String> {
    let api = api.trim_end_matches('/');
    if api.is_empty() || api.contains(['?', '#', ' ']) || api.contains("://") {
        return Err("its well-known has a bad api value".into());
    }
    let url = format!("{scheme}://{api}");
    let url = url
        .strip_suffix("/.p2/core")
        .ok_or("its well-known names an API that is not at /.p2/core/")?;
    check_server_url(url).map_err(|e| e.to_string())?;
    Ok(url.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_api_value_names_the_server() {
        assert_eq!(
            served_at("https", "chat.example.org/.p2/core/").as_deref(),
            Ok("https://chat.example.org")
        );
        assert_eq!(
            served_at("https", "example.org:8443/x/.p2/core").as_deref(),
            Ok("https://example.org:8443/x")
        );
    }

    #[test]
    fn a_bad_api_value_is_refused() {
        for api in [
            "",
            "https://example.org/.p2/core/",
            "example.org/.p2/core/?a",
            "example.org/.p2/core/#a",
            "exa mple.org/.p2/core/",
            "user@example.org/.p2/core/",
            "example.org/api/",
        ] {
            assert!(served_at("https", api).is_err(), "{api:?}");
        }
        // Plain HTTP stays on this machine.
        assert!(served_at("http", "example.org/.p2/core/").is_err());
    }

    #[test]
    fn this_machine_is_not_looked_up() {
        assert!(is_local("localhost:8080"));
        assert!(is_local("a.localhost"));
        assert!(!is_local("example.org:8443"));
    }

    /// A document that cannot be had leaves the domain to serve itself, as a 404 does, and is
    /// asked for again; one that is there and wrong is an error.
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn only_a_wrong_document_is_an_error() {
        use axum::http::StatusCode;
        use axum::routing::get;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let http = crate::tls::http_client().unwrap();
        let answer = async |status: StatusCode, body: String| {
            let asked = Arc::new(AtomicUsize::new(0));
            let count = Arc::clone(&asked);
            let app = axum::Router::new().route(
                "/.well-known/polyproto-core",
                get(move || async move {
                    count.fetch_add(1, Ordering::SeqCst);
                    (status, body)
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://localhost:{}", listener.local_addr().unwrap().port());
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let discovery = Discovery::default();
            discovery.set_plain("example.org", &base);
            let first = discovery.server_url(&http, "example.org").await;
            assert_eq!(discovery.server_url(&http, "example.org").await, first);
            (first, base, asked.load(Ordering::SeqCst))
        };
        let (url, base, asked) = answer(StatusCode::NOT_FOUND, String::new()).await;
        assert_eq!((url, asked), (Ok(base), 1));
        for status in [
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::FORBIDDEN,
        ] {
            let (url, base, asked) = answer(status, String::new()).await;
            assert_eq!((url, asked), (Ok(base), 2), "{status}");
        }
        for body in [
            "no document".to_owned(),
            r#"{"api":"example.org/elsewhere"}"#.to_owned(),
            " ".repeat(MAX_BYTES + 1),
        ] {
            let app = answer_error(&http, body).await;
            assert!(app.contains("where example.org is served"), "{app}");
        }
        // Nobody listens.
        let discovery = Discovery::default();
        discovery.set_plain("example.org", "http://localhost:1");
        assert_eq!(
            discovery.server_url(&http, "example.org").await.as_deref(),
            Ok("http://localhost:1")
        );
    }

    /// Why a 200 answer with `body` is refused.
    #[cfg(not(target_arch = "wasm32"))]
    async fn answer_error(http: &reqwest::Client, body: String) -> String {
        let app = axum::Router::new().route(
            "/.well-known/polyproto-core",
            axum::routing::get(move || async move { body }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://localhost:{}", listener.local_addr().unwrap().port());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let discovery = Discovery::default();
        discovery.set_plain("example.org", &base);
        discovery.server_url(http, "example.org").await.unwrap_err()
    }

    /// A server on this machine whose well-known is `status` and `body`; returns its address.
    async fn serves(status: u16, body: &'static str) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = axum::Router::new().fallback(move || async move {
            (axum::http::StatusCode::from_u16(status).unwrap(), body)
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://localhost:{port}")
    }

    async fn web(address: &str) -> Option<String> {
        let discovery = Discovery::default();
        discovery.set_plain("new.example", address);
        let http = crate::chat::http_client().unwrap();
        discovery.web_url(&http, "new.example").await
    }

    #[tokio::test]
    async fn the_web_address_is_what_the_domain_says() {
        let at = serves(200, r#"{"api":"chat.localhost:9/.p2/core/"}"#).await;
        assert_eq!(web(&at).await.as_deref(), Some("http://chat.localhost:9"));
        // A domain without the document is served at its own address.
        let at = serves(404, "").await;
        assert_eq!(web(&at).await.as_deref(), Some(at.as_str()));
    }

    #[tokio::test]
    async fn no_web_address_is_made_up_when_the_lookup_fails() {
        for (status, body) in [
            (500, ""),
            (200, "not json"),
            (200, r#"{"api":"other.example/.p2/core/"}"#),
        ] {
            let at = serves(status, body).await;
            assert_eq!(web(&at).await, None, "{status} {body}");
        }
        // Nothing answers.
        assert_eq!(web("http://localhost:1").await, None);
    }

    /// Finishing a move asks the old server, which need not be at its domain.
    #[tokio::test]
    async fn the_old_server_of_a_move_is_where_its_domain_says() {
        let old: Fid = "alice@old.example".parse().unwrap();
        let http = crate::chat::http_client().unwrap();
        let at = serves(200, r#"{"api":"chat.localhost:9/.p2/core/"}"#).await;
        let discovery = Discovery::default();
        discovery.set_plain("old.example", &at);
        assert_eq!(
            discovery.old_server(&http, &old).await.as_deref(),
            Ok("http://chat.localhost:9")
        );
        // No answer, or a wrong one: nothing is guessed.
        let wrong = serves(500, "").await;
        for at in [wrong.as_str(), "http://localhost:1"] {
            let discovery = Discovery::default();
            discovery.set_plain("old.example", at);
            assert_eq!(
                discovery.old_server(&http, &old).await,
                Err(OLD_SERVER_UNREACHABLE.to_owned())
            );
        }
    }
}
