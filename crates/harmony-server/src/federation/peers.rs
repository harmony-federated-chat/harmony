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
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use harmony_core::{
    certs::IdCert,
    fid::{Fid, without_port},
    message::CacheValidity,
};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::make_room;
use crate::{
    config::FederationConfig,
    gateway::BoxFuture,
    net::{PublicOnly, public_ip},
};

/// How long a discovered API base is reused.
const DISCOVERY_TTL: Duration = Duration::from_secs(300);
/// Discovered API bases kept.
const DISCOVERY_CAP: usize = 10_000;
/// Longest wait for another server.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest accepted answer.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// Largest accepted list of device statements: 500 approvals of 10 kB and 50 revocations (§7).
const MAX_APPROVALS_BYTES: usize = 8 * 1024 * 1024;
/// One certificate with its cache information.
const MAX_CERT_BYTES: usize = 64 * 1024;
/// Fetches running at once to one server, and to all of them together. Somebody's slow or
/// hostile server then holds only its own few, not the fetches to the others.
const MAX_PER_DOMAIN: usize = 4;
const MAX_FETCHES: usize = 64;
/// How many of those places only servers this one already has dealings with may take, so that
/// strangers, however many names they make up, cannot use them all.
const KEPT_FETCHES: usize = 16;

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
    /// Too many fetches are running here, so the server was not asked. This says nothing about
    /// it: the question is open.
    Busy,
}

impl std::fmt::Display for PeerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreachable(why) => write!(f, "server unreachable: {why}"),
            Self::NotFound => f.write_str("no such certificate"),
            Self::Invalid(why) => write!(f, "invalid answer: {why}"),
            Self::Busy => f.write_str("too many fetches waiting"),
        }
    }
}

impl std::error::Error for PeerError {}

/// Where other servers' certificates come from.
pub trait Peers: Send + Sync + 'static {
    /// Notes that this server has sessions or a saved certificate from the server at
    /// `server` (the part of a FID after the `@`): fetches to it may use the places kept back.
    fn keep_places_for(&self, _server: &str) {}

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
    allow_private: bool,
}

/// Says in the log why a server was not asked, at most once in ten seconds: the names come
/// from anybody.
fn refused(host: &str) {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    let mut last = LAST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if last.is_none_or(|at| at.elapsed() >= Duration::from_secs(10)) {
        *last = Some(Instant::now());
        tracing::warn!(
            host,
            "did not contact a server with a private or local address; if it is meant to be \
             reached (development, or a home network), set \
             HARMONY_FEDERATION_ALLOW_PRIVATE_ADDRESSES=true"
        );
    }
}

/// Whether `url` names a non-public address as its host. A literal is never resolved, so the
/// resolver does not see it.
fn private_literal(url: &str) -> Option<String> {
    let url = reqwest::Url::parse(url).ok()?;
    let host = url.host_str()?;
    let ip = host.trim_matches(['[', ']']).parse().ok()?;
    (!public_ip(ip)).then(|| host.to_owned())
}

/// Permits for the fetches in progress.
#[derive(Debug)]
struct Fetches {
    open: Arc<Semaphore>,
    kept: Arc<Semaphore>,
    /// The domains that may use the kept places too.
    known: Mutex<HashSet<String>>,
    domains: Mutex<HashMap<String, Arc<Semaphore>>>,
    per_domain: usize,
}

/// The domain of a server address, which is what places are counted by: any number of ports
/// can lead to one host.
fn domain_of(server: &str) -> String {
    without_port(server).to_ascii_lowercase()
}

impl Fetches {
    fn new(total: usize, kept: usize, per_domain: usize) -> Self {
        Self {
            open: Arc::new(Semaphore::new(total - kept)),
            kept: Arc::new(Semaphore::new(kept)),
            known: Mutex::default(),
            domains: Mutex::default(),
            per_domain,
        }
    }

    fn keep_places_for(&self, server: &str) {
        self.known
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(domain_of(server));
    }

    /// Waits for a place to fetch from `server`. Its domain's own permit comes first, so that a
    /// waiting fetch takes none of the total.
    async fn start(&self, server: &str) -> Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
        let domain = domain_of(server);
        let known = self
            .known
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&domain);
        let own = {
            let mut domains = self
                .domains
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if domains.len() > 1000 {
                domains.retain(|_, permits| Arc::strong_count(permits) > 1);
            }
            domains
                .entry(domain)
                .or_insert_with(|| Arc::new(Semaphore::new(self.per_domain)))
                .clone()
        };
        let own = own.acquire_owned().await.ok()?;
        let open = self.open.clone().acquire_owned();
        // Open places first: the kept ones are for when strangers have filled those.
        let place = if known {
            tokio::select! {
                biased;
                place = open => place,
                place = self.kept.clone().acquire_owned() => place,
            }
        } else {
            open.await
        };
        Some((own, place.ok()?))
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
        if !config.allow_private_addresses {
            // A proxy would resolve the names itself, past the check.
            builder = builder
                .no_proxy()
                .dns_resolver(Arc::new(PublicOnly { refused }));
        }
        let client = builder.build().map_err(|err| err.to_string())?;
        Ok(Self {
            client,
            discovered: Mutex::new(HashMap::new()),
            fetches: Fetches::new(MAX_FETCHES, KEPT_FETCHES, MAX_PER_DOMAIN),
            allow_private: config.allow_private_addresses,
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
        let base = match self.get_json(domain, &well_known).await {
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
        let mut discovered = self
            .discovered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let domain = domain.to_owned();
        make_room(&mut discovered, &domain, DISCOVERY_CAP, |(_, at)| {
            at.elapsed() >= DISCOVERY_TTL
        });
        discovered.insert(domain, (base.clone(), Instant::now()));
        Ok(base)
    }

    /// The JSON at `url`, asked of the server at `server`. Places are counted by that
    /// server's domain, wherever its API is.
    async fn get_json(&self, server: &str, url: &str) -> Result<Value, PeerError> {
        self.get_json_up_to(server, url, MAX_RESPONSE_BYTES).await
    }

    /// [`Self::get_json`] of at most `limit` bytes.
    async fn get_json_up_to(
        &self,
        server: &str,
        url: &str,
        limit: usize,
    ) -> Result<Value, PeerError> {
        if !self.allow_private
            && let Some(host) = private_literal(url)
        {
            refused(&host);
            return Err(PeerError::Unreachable("error sending request".into()));
        }
        let _permits = tokio::time::timeout(REQUEST_TIMEOUT, self.fetches.start(server))
            .await
            .ok()
            .flatten()
            .ok_or(PeerError::Busy)?;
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
        if response.content_length().is_some_and(|n| n > limit as u64) {
            return Err(PeerError::Invalid("answer too large".into()));
        }
        // Without a length the answer could go on for ever: stop at the limit while reading.
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|err| PeerError::Unreachable(err.without_url().to_string()))?
        {
            if bytes.len() + chunk.len() > limit {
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
    // Kept in memory: a padded answer must not fill it.
    if value.to_string().len() > MAX_CERT_BYTES {
        return Err(invalid("certificate too large".into()));
    }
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
    fn keep_places_for(&self, server: &str) {
        self.fetches.keep_places_for(server);
    }

    fn api_base<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<String, PeerError>> {
        Box::pin(self.discover_api_base(domain))
    }

    fn server_cert<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<CertBundle, PeerError>> {
        Box::pin(async move {
            let base = self.discover_api_base(domain).await?;
            let value = self
                .get_json(domain, &format!("{base}/idcert/server"))
                .await?;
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
            let value = self.get_json(&fid.host(), &url).await?;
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
            let url = format!("{chat}/approvals/{fid}");
            self.get_json_up_to(&fid.host(), &url, MAX_APPROVALS_BYTES)
                .await
        })
    }

    fn redirect_of<'a>(&'a self, fid: &'a Fid) -> BoxFuture<'a, Result<Option<Fid>, PeerError>> {
        Box::pin(async move {
            let base = self.discover_api_base(&fid.host()).await?;
            match self
                .get_json(&fid.host(), &format!("{base}/redirect/{fid}"))
                .await
            {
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

    use super::{Fetches, PeerError, parse_bundle};

    #[test]
    fn a_padded_certificate_is_refused() {
        let padded = serde_json::json!({ "idCert": "x".repeat(70_000) });
        let Err(PeerError::Invalid(why)) = parse_bundle(&padded) else {
            panic!("taken");
        };
        assert!(why.contains("too large"), "{why}");
    }

    async fn starts(fetches: &Fetches, domain: &str) -> bool {
        tokio::time::timeout(Duration::from_millis(20), fetches.start(domain))
            .await
            .is_ok()
    }

    #[tokio::test]
    async fn fetches_are_capped_per_domain_and_in_total() {
        let fetches = Fetches::new(2, 0, 1);
        let first = fetches.start("a").await;
        assert!(!starts(&fetches, "a").await);
        assert!(!starts(&fetches, "a:8443").await, "ports do not count");
        let second = fetches.start("b").await;
        assert!(!starts(&fetches, "c").await, "the total is reached");
        drop(first);
        assert!(starts(&fetches, "c").await);
        drop(second);
    }

    #[tokio::test]
    async fn made_up_names_leave_the_places_kept_for_known_servers() {
        let fetches = Fetches::new(8, 2, 4);
        fetches.keep_places_for("home.test:8443");
        let mut held = Vec::new();
        for i in 0..6 {
            held.push(fetches.start(&format!("{i}.evil.test")).await);
        }
        assert!(!starts(&fetches, "x.evil.test").await);
        assert!(!starts(&fetches, "stranger.test").await);
        let first = fetches.start("home.test").await;
        let second = fetches.start("home.test:8443").await;
        assert!(!starts(&fetches, "home.test").await, "the total holds");
        drop((first, second));
        held.clear();
        // With room to spare a known server takes the open places too.
        for _ in 0..4 {
            held.push(fetches.start("home.test").await);
        }
    }

    #[tokio::test]
    async fn known_servers_use_the_open_places_before_the_kept_ones() {
        // 4 open places and 2 kept ones.
        let fetches = Fetches::new(6, 2, 4);
        let take = async |server: &str| {
            tokio::time::timeout(Duration::from_millis(20), fetches.start(server))
                .await
                .ok()
                .flatten()
        };
        for server in ["a.test", "b.test", "c.test"] {
            fetches.keep_places_for(server);
        }
        let mut held = vec![take("a.test").await, take("b.test").await];
        for n in 0..4 {
            held.push(take(&format!("stranger{n}.test")).await);
        }
        assert!(take("c.test").await.is_some());
    }
}
