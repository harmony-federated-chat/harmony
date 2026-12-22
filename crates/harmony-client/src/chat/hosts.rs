// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! One connection per host (spec §3.1). The actor's home server is the provider; every
//! community and DM lives on a host, which can be another server. For a host that is not the
//! home server the actor holds an FSAT (core §6.8) obtained by a key trial, and a gateway
//! connection of its own.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};

use harmony_core::certs::IdCert;
use harmony_core::keys::SigningKey;
use harmony_e2ee::CertResolver;
use harmony_e2ee::E2eeEngine;
use harmony_e2ee::wire::DeviceRef;
use tokio::sync::{Mutex, mpsc};

use super::auth::TokenSource;
use super::error::{ChatError, ChatResult};
use super::events::Event;
use super::http::Api;
use super::inner::{ClientStorage, Inner};
use crate::federation::FederationClient;
use crate::gateway::transport::BoxFuture;
use crate::gateway::{GatewayClient, GatewayClientConfig};
use reqwest::Method;
use serde_json::Value;

/// The credentials for a host that is not the home server: an FSAT, renewed by a new key
/// trial shortly before it expires.
pub(crate) struct FsatSource {
    federation: FederationClient,
    server_url: String,
    domain: String,
    home: Arc<dyn TokenSource>,
    cached: Mutex<Option<(String, u64)>>,
}

/// Seconds before expiry at which the token is renewed.
const RENEW_MARGIN: u64 = 60;

impl TokenSource for FsatSource {
    fn token(&self) -> BoxFuture<'_, ChatResult<String>> {
        Box::pin(async move {
            let now = super::now_ms() / 1000;
            let mut cached = self.cached.lock().await;
            if let Some((token, expires)) = &*cached
                && *expires > now + RENEW_MARGIN
            {
                return Ok(token.clone());
            }
            let (key, cert) = self.home.identity()?;
            let fid = cert
                .fid()
                .ok_or_else(|| ChatError::protocol("the certificate has no FID"))?;
            let session = self
                .federation
                .acquire_fsat(
                    &self.server_url,
                    &self.domain,
                    fid,
                    cert.serial(),
                    &key,
                    now,
                )
                .await
                .map_err(|e| ChatError::Transport(format!("key trial at {}: {e}", self.domain)))?;
            if session.baseline {
                return Err(ChatError::Transport(format!(
                    "{} cannot confirm this session with its home server and only allows moving messages",
                    self.domain
                )));
            }
            let token = session.token.expose().to_owned();
            *cached = Some((token.clone(), session.expires_at));
            Ok(token)
        })
    }

    fn identity(&self) -> ChatResult<(SigningKey, IdCert)> {
        self.home.identity()
    }
}

/// A server's address as FIDs and community hosts write it: its certificate names the domain
/// only, so an explicit port of an `https://` URL is added (`https://a.localhost:8443` is
/// `a.localhost:8443`). Plain HTTP URLs are development setups whose port is not part of the name.
/// Whether an event of another server than the home server is taken. It may not name what is
/// known to live elsewhere (`known` gives the server of an object), and it takes away only a
/// community that is known to live on `host`.
pub(super) fn foreign_event_allowed(
    name: &str,
    data: &Value,
    host: &str,
    known: impl Fn(&str) -> Option<String>,
) -> bool {
    let elsewhere = [
        &data["community_id"],
        &data["channel_id"],
        &data["id"],
        &data["community"]["id"],
    ]
    .into_iter()
    .filter_map(Value::as_str)
    .any(|id| known(id).is_some_and(|at| at != host));
    if elsewhere {
        return false;
    }
    name != "community.remove"
        || data["community_id"]
            .as_str()
            .and_then(known)
            .is_some_and(|at| at == host)
}

pub(crate) fn with_url_port(domain: String, url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(u) if u.scheme() == "https" => match u.port() {
            Some(port) => format!("{domain}:{port}"),
            None => domain,
        },
        _ => domain,
    }
}

/// What every host connection of a device shares.
pub(crate) struct Registry<S: ClientStorage> {
    pub(crate) home_domain: String,
    home_tokens: Arc<dyn TokenSource>,
    server_urls: StdMutex<HashMap<String, String>>,
    /// Where service discovery found the chat provider of a domain. Wins over `server_urls`.
    chat_urls: StdMutex<HashMap<String, String>>,
    pub(crate) engine: Arc<Mutex<E2eeEngine<S>>>,
    pub(crate) me: DeviceRef,
    pub(crate) resolver: Arc<dyn CertResolver + Send + Sync>,
    pub(super) events: mpsc::UnboundedSender<Event>,
    http: reqwest::Client,
    pub(super) space: super::spaces::SpaceState,
    hosts: StdMutex<HashMap<String, Arc<Inner<S>>>>,
    routes: StdMutex<HashMap<String, String>>,
    /// One lock per domain: a server that hangs while being connected holds up no other.
    connecting: StdMutex<HashMap<String, Arc<Mutex<()>>>>,
    pub(crate) inbox_lock: Mutex<()>,
    /// Requests already announced with [`Event::DmRequest`] (spec §3.3.1).
    pub(crate) requests_seen: StdMutex<std::collections::HashSet<String>>,
    /// Ends the background work of every connection.
    pub(crate) life: Arc<super::life::Life>,
}

/// Dropping the client ends it like [`super::ChatClient::close`].
impl<S: ClientStorage> Drop for Registry<S> {
    fn drop(&mut self) {
        self.life.end();
        let hosts = self
            .hosts
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for host in hosts.values() {
            host.gateway.close();
        }
    }
}

impl<S: ClientStorage> Registry<S> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        home_domain: String,
        home_tokens: Arc<dyn TokenSource>,
        server_urls: HashMap<String, String>,
        engine: Arc<Mutex<E2eeEngine<S>>>,
        me: DeviceRef,
        resolver: Arc<dyn CertResolver + Send + Sync>,
        events: mpsc::UnboundedSender<Event>,
        http: reqwest::Client,
    ) -> Arc<Self> {
        Arc::new(Self {
            home_domain,
            home_tokens,
            server_urls: StdMutex::new(server_urls),
            chat_urls: StdMutex::default(),
            engine,
            me,
            resolver,
            events,
            http,
            space: super::spaces::SpaceState::default(),
            hosts: StdMutex::default(),
            routes: StdMutex::default(),
            connecting: StdMutex::default(),
            inbox_lock: Mutex::new(()),
            requests_seen: StdMutex::default(),
            life: Arc::default(),
        })
    }

    /// Records that object `id` lives on `host`. The first server to name an ID keeps it,
    /// unless the home server names it: another server cannot take over what is not its own.
    pub(crate) fn route(&self, id: &str, host: &str) {
        let mut routes = self
            .routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if host == self.home_domain {
            routes.insert(id.to_owned(), host.to_owned());
        } else {
            routes
                .entry(id.to_owned())
                .or_insert_with(|| host.to_owned());
        }
    }

    /// The server object `id` is known to live on.
    pub(crate) fn host_of(&self, id: &str) -> Option<String> {
        self.routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .cloned()
    }

    /// The connection of the host that holds object `id`, if it is known.
    pub(crate) fn for_id(&self, id: &str) -> Option<Arc<Inner<S>>> {
        self.connected(&self.host_of(id)?)
    }

    pub(crate) fn connected(&self, domain: &str) -> Option<Arc<Inner<S>>> {
        self.hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(domain)
            .cloned()
    }

    pub(crate) fn all(&self) -> Vec<Arc<Inner<S>>> {
        self.hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }

    fn server_url(&self, domain: &str) -> String {
        self.server_urls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(domain)
            .cloned()
            .unwrap_or_else(|| format!("https://{domain}"))
    }

    /// The URL to connect to for the chat host `domain`: where discovery found it, else the
    /// server of that domain.
    fn chat_url(&self, domain: &str) -> String {
        self.chat_urls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(domain)
            .cloned()
            .unwrap_or_else(|| self.server_url(domain))
    }

    /// The domain of the server at `url`, and whether this client already knows how to reach it
    /// (its address book maps the domain, or `url` is just `https://<domain>`). A server that
    /// is not known that way is asked for its self-signed server certificate (core §5.2, §6.7).
    async fn domain_at(&self, url: &str, peer_domain: &str) -> ChatResult<(String, bool)> {
        let wanted = url.trim_end_matches('/');
        let known: Vec<(String, String)> = {
            let book = self
                .server_urls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            book.iter().map(|(d, u)| (d.clone(), u.clone())).collect()
        };
        let domains = known
            .iter()
            .map(|(d, _)| d.as_str())
            .chain([self.home_domain.as_str(), peer_domain]);
        for domain in domains {
            let default = format!("https://{domain}");
            let mapped = known.iter().any(|(d, u)| d == domain && u == wanted);
            if mapped || wanted == default {
                return Ok((domain.to_owned(), true));
            }
        }
        let fetch = async {
            let response = self
                .http
                .get(format!("{wanted}/.p2/core/v1/idcert/server"))
                .send()
                .await
                .map_err(|e| e.without_url().to_string())?;
            if !response.status().is_success() {
                return Err(format!("answered {}", response.status()));
            }
            let body: serde_json::Value = response.json().await.map_err(|e| e.to_string())?;
            let pem = body["idCert"].as_str().ok_or("no idCert")?;
            let cert = harmony_core::certs::IdCert::from_pem(pem).map_err(|e| e.to_string())?;
            cert.verify_self_signed(super::now_ms() / 1000)
                .map_err(|e| e.to_string())?;
            Ok::<_, String>(cert.domain())
        };
        fetch
            .await
            .map(|domain| (with_url_port(domain, wanted), false))
            .map_err(|e| ChatError::Transport(format!("server certificate of {wanted}: {e}")))
    }

    /// The connection to the server that provides the chat service for `fid` (core §7.2):
    /// asks the actor's home server where they use [`super::SERVICE`] and connects there. The
    /// home server is found by `https://<domain>` or the address book
    /// ([`Registry::set_server_url`]). The primary provider is used.
    ///
    /// # Errors
    ///
    /// "cannot receive DMs" if the lookup fails, the actor offers no chat provider, or the
    /// provider cannot be reached.
    pub(crate) async fn chat_provider_of(self: &Arc<Self>, fid: &str) -> ChatResult<Arc<Inner<S>>> {
        let cannot = |why: String| ChatError::protocol(format!("{fid} cannot receive DMs: {why}"));
        let domain = fid
            .rsplit_once('@')
            .map(|(_, d)| d)
            .filter(|d| !d.is_empty())
            .ok_or_else(|| ChatError::protocol(format!("{fid:?} is not a FID")))?;
        let actor: harmony_core::fid::Fid = fid
            .parse()
            .map_err(|e| ChatError::protocol(format!("{fid:?} is not a FID: {e}")))?;
        let service: harmony_core::services::ServiceName = super::SERVICE
            .parse()
            .map_err(|_| ChatError::protocol("the chat service name"))?;
        let found =
            crate::services::discover(&self.http, &self.server_url(domain), &actor, Some(&service))
                .await
                .map_err(|e| {
                    cannot(format!(
                        "looking up their {} provider failed: {e}",
                        super::SERVICE
                    ))
                })?;
        let provider = found
            .first()
            .ok_or_else(|| cannot(format!("no {} provider is registered", super::SERVICE)))?;
        let (host, known) = self
            .domain_at(provider.url.as_str(), domain)
            .await
            .map_err(|e| {
                cannot(format!(
                    "their {} provider is unreachable: {e}",
                    super::SERVICE
                ))
            })?;
        if !known && self.connected(&host).is_none() {
            self.chat_urls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(host.clone(), provider.url.as_str().to_owned());
        }
        self.host(&host).await.map_err(|e| {
            cannot(format!(
                "their {} provider is unreachable: {e}",
                super::SERVICE
            ))
        })
    }

    /// Sets the URL of the server of `domain`, for hosts that are not `https://<domain>`.
    pub(crate) fn set_server_url(&self, domain: &str, url: &str) {
        self.server_urls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(domain.to_owned(), url.trim_end_matches('/').to_owned());
    }

    /// Adds the home server's connection.
    pub(crate) fn add_home(
        self: &Arc<Self>,
        api: Api,
        gateway: GatewayClient,
        gateway_events: crate::gateway::GatewayEvents,
    ) -> Arc<Inner<S>> {
        let inner = Arc::new(Inner::new(
            api,
            self.home_domain.clone(),
            true,
            Arc::clone(&self.engine),
            self.me.clone(),
            Arc::clone(&self.resolver),
            self.events.clone(),
            gateway,
            Arc::downgrade(self),
            Arc::clone(&self.life),
        ));
        self.hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(self.home_domain.clone(), Arc::clone(&inner));
        crate::rt::spawn(Arc::clone(&inner).run(gateway_events));
        inner
    }

    /// The connection to `domain`, opened (with an FSAT unless it is the home server) when
    /// it does not exist yet.
    pub(crate) fn host<'a>(
        self: &'a Arc<Self>,
        domain: &'a str,
    ) -> crate::gateway::transport::BoxFuture<'a, ChatResult<Arc<Inner<S>>>> {
        // Boxed: opening a host spawns the task that may open another one.
        Box::pin(self.open(domain))
    }

    /// `GET <path>` on the chat extension of `domain` without any credentials: no FSAT, no
    /// connection, no gateway, and a client that keeps no cookies. For the public routes only
    /// (the invite preview, §5.7), so that looking at a link reveals nothing of this actor to
    /// a host it has not chosen to join.
    pub(crate) async fn anonymous_get<T: serde::de::DeserializeOwned>(
        &self,
        domain: &str,
        path: &str,
    ) -> ChatResult<T> {
        let url = format!(
            "{}{}{path}",
            self.chat_url(domain).trim_end_matches('/'),
            super::http::BASE_PATH
        );
        let response = self.http.get(url).send().await?;
        let status = response.status();
        let retry_after = response
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok());
        let bytes = response.bytes().await?;
        if !status.is_success() {
            return Err(ChatError::from_response(
                status.as_u16(),
                retry_after,
                &bytes,
            ));
        }
        serde_json::from_slice(&bytes).map_err(|e| ChatError::protocol(format!("{path}: {e}")))
    }

    async fn open(self: &Arc<Self>, domain: &str) -> ChatResult<Arc<Inner<S>>> {
        if let Some(h) = self.connected(domain) {
            return Ok(h);
        }
        let connecting = Arc::clone(
            self.connecting
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .entry(domain.to_owned())
                .or_default(),
        );
        let _one_at_a_time = connecting.lock().await;
        if let Some(h) = self.connected(domain) {
            return Ok(h);
        }
        let server_url = self.chat_url(domain);
        let tokens: Arc<dyn TokenSource> = Arc::new(FsatSource {
            federation: FederationClient::new(self.http.clone()),
            server_url: server_url.clone(),
            domain: domain.to_owned(),
            home: Arc::clone(&self.home_tokens),
            cached: Mutex::new(None),
        });
        let api = Api::new(&server_url, Arc::clone(&tokens))?;
        let mut config = GatewayClientConfig::new(
            super::client::gateway_url(&server_url),
            tokens.token().await?,
        );
        config.token_provider = Some(super::auth::provider_of(&tokens));
        config.services = vec![super::SERVICE.to_owned()];
        let (gateway, events) = super::connect_gateway(config);
        let inner = Arc::new(Inner::new(
            api,
            domain.to_owned(),
            false,
            Arc::clone(&self.engine),
            self.me.clone(),
            Arc::clone(&self.resolver),
            self.events.clone(),
            gateway,
            Arc::downgrade(self),
            Arc::clone(&self.life),
        ));
        self.hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(domain.to_owned(), Arc::clone(&inner));
        crate::rt::spawn(Arc::clone(&inner).run(events));
        self.carry_read_receipt_opt_out(&inner).await;
        self.carry_status(&inner).await;
        Ok(inner)
    }

    /// A host that has not heard from this actor defaults to sharing read positions, so one
    /// the user turned off at home is turned off here too (spec §2.10.1, "Per host"). Best
    /// effort: a host that refuses just keeps its default.
    async fn carry_read_receipt_opt_out(&self, new: &Arc<Inner<S>>) {
        let Some(home) = self.connected(&self.home_domain) else {
            return;
        };
        let Ok(prefs) = home
            .api
            .typed::<super::model::ReadReceiptPrefs>(Method::GET, "/me/read-receipts", &[], None)
            .await
        else {
            return;
        };
        if !prefs.send {
            let _ = new
                .api
                .call(
                    Method::PUT,
                    "/me/read-receipts",
                    &[],
                    Some(&serde_json::json!({ "send": false })),
                )
                .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::with_url_port;

    #[test]
    fn another_server_changes_only_what_is_its_own() {
        let known = |id: &str| match id {
            "home-community" | "home-channel" => Some("home.test".to_owned()),
            "theirs" => Some("evil.test".to_owned()),
            _ => None,
        };
        let allowed =
            |name: &str, data: Value| super::foreign_event_allowed(name, &data, "evil.test", known);
        let remove = |id: &str| allowed("community.remove", json!({ "community_id": id }));
        assert!(remove("theirs"));
        assert!(!remove("home-community"));
        assert!(!remove("never-seen"));
        assert!(!remove(r"\..\..\communities\home-community"));
        assert!(!allowed("channel.delete", json!({ "id": "home-channel" })));
        assert!(!allowed(
            "message.create",
            json!({ "channel_id": "home-channel" })
        ));
        assert!(!allowed(
            "community.create",
            json!({ "community": { "id": "home-community" } })
        ));
        assert!(allowed(
            "channel.create",
            json!({ "id": "new", "community_id": "theirs" })
        ));
    }

    #[test]
    fn https_port_becomes_part_of_the_host() {
        assert_eq!(
            with_url_port("a.test".into(), "https://a.test:8443"),
            "a.test:8443"
        );
        assert_eq!(with_url_port("a.test".into(), "https://a.test"), "a.test");
        assert_eq!(
            with_url_port("a.test".into(), "https://a.test:443"),
            "a.test"
        );
        assert_eq!(
            with_url_port("localhost".into(), "http://localhost:8080"),
            "localhost"
        );
    }
}
