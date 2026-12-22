// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Talking to other servers: fetching their ID-Certs with the cache validity
//! information their home server signed (core §9.6, §9.7.1).
//!
//! [`Peers`] is the seam. [`HttpPeers`] is the real thing: it finds a server by
//! the domain of a FID (the `.well-known` document of §5.2, or the domain
//! itself) and speaks HTTPS to its `/.p2/core/v1/idcert/` routes. Tests
//! substitute an in-process directory.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use harmony_core::{certs::IdCert, fid::Fid, message::CacheValidity};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{config::FederationConfig, gateway::BoxFuture};

/// How long a discovered API base is reused.
const DISCOVERY_TTL: Duration = Duration::from_secs(300);
/// Longest wait for another server.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest accepted answer.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// Fetches running at once to one server, and to all of them together. Somebody's slow or
/// hostile server then holds only its own few, not the fetches to the others.
const MAX_PER_DOMAIN: usize = 4;
const MAX_FETCHES: usize = 64;

/// An ID-Cert with the cache validity information that came with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertBundle {
    /// The certificate.
    pub cert: IdCert,
    /// What its home server signed about it (§9.7.1).
    pub cache: CacheValidity,
}

/// Why another server's certificate could not be fetched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerError {
    /// The server cannot be reached or answered with an error status. The
    /// question is open: try again later.
    Unreachable(String),
    /// The server answered that it has no such certificate.
    NotFound,
    /// The answer is not what the protocol defines.
    Invalid(String),
}

impl std::fmt::Display for PeerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreachable(why) => write!(f, "server unreachable: {why}"),
            Self::NotFound => f.write_str("no such certificate"),
            Self::Invalid(why) => write!(f, "invalid answer: {why}"),
        }
    }
}

impl std::error::Error for PeerError {}

/// Where other servers' certificates come from.
pub trait Peers: Send + Sync + 'static {
    /// The server ID-Cert of `domain` (`GET /idcert/server`).
    fn server_cert<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<CertBundle, PeerError>>;

    /// The ID-Certs of `fid` at its home server (`GET /idcert/actor/{fid}`):
    /// the currently active ones, or, with `at`, those valid then including
    /// invalidated ones (§9.7.2).
    fn actor_certs<'a>(
        &'a self,
        fid: &'a Fid,
        at: Option<u64>,
    ) -> BoxFuture<'a, Result<Vec<CertBundle>, PeerError>>;

    /// The `https://.../.p2/core/v1` base of the server serving `domain` (core §5.2: the
    /// `.well-known` document, else the domain itself). Used to point a client at another
    /// server, for example in a redirect's `Location` (§12.2.1).
    fn api_base<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<String, PeerError>> {
        Box::pin(async move { Ok(format!("https://{domain}/.p2/core/v1")) })
    }

    /// The target of the confirmed redirect from `fid` at its home server (core §12.2.1,
    /// `GET /redirect/{fid}`), if there is one.
    fn redirect_of<'a>(&'a self, _fid: &'a Fid) -> BoxFuture<'a, Result<Option<Fid>, PeerError>> {
        Box::pin(async { Err(PeerError::Unreachable("not supported".into())) })
    }

    /// The device approval statements of `fid` at its provider (harmony-chat §5.10.7,
    /// `GET /.p2/harmony-chat/v0/approvals/{fid}`), as the JSON answer.
    fn device_approvals<'a>(&'a self, _fid: &'a Fid) -> BoxFuture<'a, Result<Value, PeerError>> {
        Box::pin(async { Err(PeerError::Unreachable("not supported".into())) })
    }
}

/// Reaches nobody. Used when the HTTP client cannot be built.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoPeers;

impl Peers for NoPeers {
    fn server_cert<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<CertBundle, PeerError>> {
        Box::pin(async { Err(PeerError::Unreachable("federation is not available".into())) })
    }

    fn actor_certs<'a>(
        &'a self,
        _: &'a Fid,
        _: Option<u64>,
    ) -> BoxFuture<'a, Result<Vec<CertBundle>, PeerError>> {
        Box::pin(async { Err(PeerError::Unreachable("federation is not available".into())) })
    }
}

#[derive(Deserialize)]
struct WellKnown {
    api: String,
}

/// HTTPS access to other servers.
#[derive(Debug)]
pub struct HttpPeers {
    client: reqwest::Client,
    discovered: Mutex<HashMap<String, (String, Instant)>>,
    fetches: Fetches,
}

/// Permits for the fetches in progress.
#[derive(Debug)]
struct Fetches {
    total: Arc<Semaphore>,
    domains: Mutex<HashMap<String, Arc<Semaphore>>>,
    per_domain: usize,
}

impl Fetches {
    fn new(total: usize, per_domain: usize) -> Self {
        Self {
            total: Arc::new(Semaphore::new(total)),
            domains: Mutex::default(),
            per_domain,
        }
    }

    /// Waits for a place to fetch from `domain`. Its own permit comes first, so that a waiting
    /// fetch takes none of the total.
    async fn start(&self, domain: &str) -> Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
        let own = {
            let mut domains = self
                .domains
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if domains.len() > 1000 {
                domains.retain(|_, permits| Arc::strong_count(permits) > 1);
            }
            domains
                .entry(domain.to_owned())
                .or_insert_with(|| Arc::new(Semaphore::new(self.per_domain)))
                .clone()
        };
        let own = own.acquire_owned().await.ok()?;
        let total = self.total.clone().acquire_owned().await.ok()?;
        Some((own, total))
    }
}

impl HttpPeers {
    /// A client that trusts the system roots and, if configured, the
    /// certificates in `HARMONY_FEDERATION_CA_FILE`.
    ///
    /// # Errors
    ///
    /// A description of the problem if the CA file cannot be read or parsed,
    /// or the client cannot be built.
    pub fn new(config: &FederationConfig) -> Result<Self, String> {
        crate::tls::install_crypto_provider();
        let mut builder = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("harmony-server/", env!("CARGO_PKG_VERSION")));
        if let Some(path) = &config.ca_file {
            let pem = std::fs::read(path)
                .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem).map_err(|err| {
                format!("{} is not a PEM certificate bundle: {err}", path.display())
            })?;
            if certs.is_empty() {
                return Err(format!("{} holds no certificate", path.display()));
            }
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }
        let client = builder.build().map_err(|err| err.to_string())?;
        Ok(Self {
            client,
            discovered: Mutex::new(HashMap::new()),
            fetches: Fetches::new(MAX_FETCHES, MAX_PER_DOMAIN),
        })
    }

    /// The `https://.../.p2/core/v1` base of the server serving `domain`
    /// (core §5.2): what its `.well-known` document says, else the domain itself.
    async fn discover_api_base(&self, domain: &str) -> Result<String, PeerError> {
        if let Some((base, at)) = self
            .discovered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(domain)
            && at.elapsed() < DISCOVERY_TTL
        {
            return Ok(base.clone());
        }
        let well_known = format!("https://{domain}/.well-known/polyproto-core");
        let base = match self.get_json(&well_known).await {
            Ok(value) => {
                let doc: WellKnown = serde_json::from_value(value)
                    .map_err(|err| PeerError::Invalid(format!("well-known: {err}")))?;
                let api = doc.api.trim_end_matches('/');
                if api.is_empty() || api.contains(['?', '#', ' ']) || api.contains("://") {
                    return Err(PeerError::Invalid("well-known: bad api value".into()));
                }
                format!("https://{api}/v1")
            }
            Err(PeerError::NotFound) => format!("https://{domain}/.p2/core/v1"),
            Err(other) => return Err(other),
        };
        self.discovered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(domain.to_owned(), (base.clone(), Instant::now()));
        Ok(base)
    }

    async fn get_json(&self, url: &str) -> Result<Value, PeerError> {
        // The host and port, which is what can be slow.
        let server = reqwest::Url::parse(url)
            .map_err(|err| PeerError::Invalid(err.to_string()))?;
        let server = format!(
            "{}:{}",
            server.host_str().unwrap_or_default(),
            server.port_or_known_default().unwrap_or_default()
        );
        let _permits = tokio::time::timeout(REQUEST_TIMEOUT, self.fetches.start(&server))
            .await
            .ok()
            .flatten()
            .ok_or_else(|| PeerError::Unreachable("too many fetches waiting".into()))?;
        let mut response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|err| PeerError::Unreachable(err.without_url().to_string()))?;
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(PeerError::NotFound);
        }
        if !status.is_success() {
            return Err(PeerError::Unreachable(format!("answered {status}")));
        }
        if response
            .content_length()
            .is_some_and(|n| n > MAX_RESPONSE_BYTES as u64)
        {
            return Err(PeerError::Invalid("answer too large".into()));
        }
        // Without a length the answer could go on for ever: stop at the limit while reading.
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|err| PeerError::Unreachable(err.without_url().to_string()))?
        {
            if bytes.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(PeerError::Invalid("answer too large".into()));
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|err| PeerError::Invalid(err.to_string()))
    }
}

/// Parses one `{ "idCert": ..., "cacheNotValidBefore": ... }` object.
///
/// # Errors
///
/// [`PeerError::Invalid`] if the certificate or the information is malformed.
pub fn parse_bundle(value: &Value) -> Result<CertBundle, PeerError> {
    let invalid = |why: String| PeerError::Invalid(why);
    let mut object = value
        .as_object()
        .cloned()
        .ok_or_else(|| invalid("not an object".into()))?;
    let pem = object
        .remove("idCert")
        .and_then(|v| v.as_str().map(str::to_owned))
        .ok_or_else(|| invalid("no idCert".into()))?;
    let cert = IdCert::from_pem(&pem).map_err(|err| invalid(format!("idCert: {err}")))?;
    let cache: CacheValidity = serde_json::from_value(Value::Object(object))
        .map_err(|err| invalid(format!("cache information: {err}")))?;
    Ok(CertBundle { cert, cache })
}

impl Peers for HttpPeers {
    fn api_base<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<String, PeerError>> {
        Box::pin(self.discover_api_base(domain))
    }

    fn server_cert<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<CertBundle, PeerError>> {
        Box::pin(async move {
            let base = self.discover_api_base(domain).await?;
            let value = self.get_json(&format!("{base}/idcert/server")).await?;
            parse_bundle(&value)
        })
    }

    fn actor_certs<'a>(
        &'a self,
        fid: &'a Fid,
        at: Option<u64>,
    ) -> BoxFuture<'a, Result<Vec<CertBundle>, PeerError>> {
        Box::pin(async move {
            let base = self.discover_api_base(&fid.host()).await?;
            let url = match at {
                Some(at) => format!("{base}/idcert/actor/{fid}?timestamp={at}"),
                None => format!("{base}/idcert/actor/{fid}"),
            };
            let value = self.get_json(&url).await?;
            value["certs"]
                .as_array()
                .ok_or_else(|| PeerError::Invalid("no certs array".into()))?
                .iter()
                .map(parse_bundle)
                .collect()
        })
    }

    fn device_approvals<'a>(&'a self, fid: &'a Fid) -> BoxFuture<'a, Result<Value, PeerError>> {
        Box::pin(async move {
            // The chat extension sits next to the core routes (`.../.p2/core/v1`).
            let base = self.discover_api_base(&fid.host()).await?;
            let chat = base
                .strip_suffix("/core/v1")
                .map_or_else(|| base.clone(), |p| format!("{p}/harmony-chat/v0"));
            self.get_json(&format!("{chat}/approvals/{fid}")).await
        })
    }

    fn redirect_of<'a>(&'a self, fid: &'a Fid) -> BoxFuture<'a, Result<Option<Fid>, PeerError>> {
        Box::pin(async move {
            let base = self.discover_api_base(&fid.host()).await?;
            match self.get_json(&format!("{base}/redirect/{fid}")).await {
                Ok(value) => value["target"]
                    .as_str()
                    .and_then(|t| t.parse().ok())
                    .map(Some)
                    .ok_or_else(|| PeerError::Invalid("no target".into())),
                Err(PeerError::NotFound) => Ok(None),
                Err(other) => Err(other),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::Fetches;

    async fn starts(fetches: &Fetches, domain: &str) -> bool {
        tokio::time::timeout(Duration::from_millis(20), fetches.start(domain))
            .await
            .is_ok()
    }

    #[tokio::test]
    async fn fetches_are_capped_per_domain_and_in_total() {
        let fetches = Fetches::new(2, 1);
        let first = fetches.start("a").await;
        assert!(!starts(&fetches, "a").await);
        let second = fetches.start("b").await;
        assert!(!starts(&fetches, "c").await, "the total is reached");
        drop(first);
        assert!(starts(&fetches, "c").await);
        drop(second);
    }
}
