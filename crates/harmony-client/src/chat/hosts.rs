// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! One connection per host (spec §3.1). The actor's home server is the provider; every
//! community and DM lives on a host, which can be another server. For a host that is not the
//! home server the actor holds an FSAT (core §6.8) obtained by a key trial, and a gateway
//! connection of its own.

use crate::address::check_server_url;
use crate::discovery::Discovery;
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
use super::events::ToApp;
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
    /// How long the key trial may take.
    limit: std::time::Duration,
}

/// The credentials for the server of `domain` at `server_url`, by a key trial that may take `limit`.
pub(super) fn key_trial_tokens(
    domain: &str,
    server_url: &str,
    home: Arc<dyn TokenSource>,
    limit: std::time::Duration,
) -> ChatResult<Arc<dyn TokenSource>> {
    let http = super::http_client().map_err(ChatError::Transport)?;
    Ok(Arc::new(FsatSource {
        federation: FederationClient::new(http),
        server_url: server_url.to_owned(),
        domain: domain.to_owned(),
        home,
        cached: Mutex::new(None),
        limit,
    }))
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
            let trial = self.federation.acquire_fsat(
                &self.server_url,
                &self.domain,
                fid,
                cert.serial(),
                &key,
                now,
            );
            let session = crate::rt::timeout(self.limit, trial)
                .await
                .map_err(|_| ChatError::Transport(format!("{} does not answer", self.domain)))?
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

    fn forget_token(&self) -> BoxFuture<'_, ()> {
        Box::pin(async { *self.cached.lock().await = None })
    }

    fn identity(&self) -> ChatResult<(SigningKey, IdCert)> {
        self.home.identity()
    }
}

/// How many IDs one host's word alone is remembered for: 500 channels a community and their
/// threads stay far below it, and what the user did is not counted.
const MAX_NAMED: usize = 100_000;
/// The same for roles and categories: at most 250 and 500 a community.
const MAX_PARTS: usize = 50_000;

#[derive(Default)]
struct Routes {
    by_id: HashMap<String, Route>,
    /// How many entries each host added by naming them.
    named: HashMap<String, usize>,
}

/// The host of each role or category, and how many each has.
#[derive(Default)]
struct Parts {
    by_id: HashMap<String, String>,
    named: HashMap<String, usize>,
}

/// Counts one more name of `host`; not if it has `max` already.
fn count(named: &mut HashMap<String, usize>, host: &str, max: usize) -> bool {
    let count = named.entry(host.to_ascii_lowercase()).or_default();
    let free = *count < max;
    *count += usize::from(free);
    free
}

/// Where a community, channel or thread lives.
struct Route {
    host: String,
    /// Known by what the user did, not only because the host named it.
    own: bool,
}

fn claim(routes: &mut Routes, id: &str, host: &str, own: bool) -> bool {
    let Some(route) = routes.by_id.get_mut(id) else {
        // Beyond the limit a new ID is this host's all the same, only not remembered.
        if own || count(&mut routes.named, host, MAX_NAMED) {
            let host = host.to_owned();
            routes.by_id.insert(id.to_owned(), Route { host, own });
        }
        return true;
    };
    if route.host.eq_ignore_ascii_case(host) {
        route.own |= own;
    } else if own && !route.own {
        host.clone_into(&mut route.host);
        route.own = true;
    } else {
        return false;
    }
    true
}

/// Whether a server may say `name` at all: these are about the account, which only its home
/// server has (spec §6.3.4).
fn home_only(name: &str) -> bool {
    name.starts_with("device.")
        || matches!(
            name,
            "profile.update"
                | "spaces.update"
                | "status.update"
                | "inbox.item"
                | "mls.key_packages_low"
        )
}

/// Fields that name parts of a community: roles, categories, emoji and so on. Each host has its
/// own, and they are looked up in its own data only, so the same ID elsewhere is no clash.
const BY_HOST: [&str; 12] = [
    "emoji_id",
    "emojis",
    "overwrites",
    "parent_id",
    "role_id",
    "role_ids",
    "roles",
    "sticker_id",
    "sticker_ids",
    "stickers",
    "webhook_id",
    "webhooks",
];

/// Whether `data` names, in any ID field at any depth, a community, channel or thread known to
/// live on another server than `host` (`known` gives the server of an object).
pub(super) fn names_elsewhere(
    data: &Value,
    host: &str,
    known: &impl Fn(&str) -> Option<String>,
) -> bool {
    fn is_id_field(key: &str) -> bool {
        key == "id" || key.ends_with("_id") || key.ends_with("_ids")
    }
    let elsewhere = |v: &Value| {
        v.as_str()
            .and_then(known)
            .is_some_and(|at| !at.eq_ignore_ascii_case(host))
    };
    match data {
        Value::Object(fields) => {
            let category = data["type"] == "category";
            let by_host = |key: &str| BY_HOST.contains(&key) || (category && key == "id");
            fields.iter().any(|(key, v)| {
                !by_host(key)
                    && ((is_id_field(key)
                        && (elsewhere(v)
                            || v.as_array().is_some_and(|ids| ids.iter().any(elsewhere))))
                        || names_elsewhere(v, host, known))
            })
        }
        Value::Array(items) => items.iter().any(|v| names_elsewhere(v, host, known)),
        _ => false,
    }
}

/// Leaves out of the lists in `data`, at any depth, the entries that name what lives on another
/// server than `host`, each by itself: one clash does not take a community away. Whether any
/// was left out.
pub(super) fn keep_own(
    data: &mut Value,
    host: &str,
    known: &impl Fn(&str) -> Option<String>,
) -> bool {
    let mut found = false;
    match data {
        Value::Object(fields) => {
            for (key, v) in fields {
                if !BY_HOST.contains(&key.as_str()) && key != "spaces" {
                    found |= keep_own(v, host, known);
                }
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                found |= keep_own(item, host, known);
            }
            let all = items.len();
            items.retain(|item| !names_elsewhere(item, host, known));
            found |= items.len() < all;
        }
        _ => {}
    }
    found
}

/// Whether an event of the server `host` is taken. No server, the home server included, may name
/// what is known to live elsewhere, and each takes away only a community that is known to live
/// on it. What is about the account itself comes from the home server only.
pub(super) fn event_allowed(
    name: &str,
    data: &Value,
    host: &str,
    home: bool,
    known: impl Fn(&str) -> Option<String>,
) -> bool {
    if home_only(name) {
        // The home server's lists name communities of other servers.
        return home;
    }
    // Read entry by entry (`Inner::own_part`); the home server's holds the space list too.
    if name == "ready" {
        return true;
    }
    let part = ["role.", "emoji.", "sticker.", "webhook."];
    let clash = if part.iter().any(|p| name.starts_with(p)) {
        let mut data = data.clone();
        if let Some(fields) = data.as_object_mut() {
            fields.remove("id");
        }
        names_elsewhere(&data, host, &known)
    } else {
        names_elsewhere(data, host, &known)
    };
    if clash {
        return false;
    }
    let own = |id: &Value| {
        id.as_str()
            .and_then(&known)
            .is_some_and(|at| at.eq_ignore_ascii_case(host))
    };
    match name {
        "community.remove" => own(&data["community_id"]),
        // Every host keeps the settings of its own communities and channels (§2.21.3).
        "notification_settings.update" => home || own(&data["id"]),
        _ => true,
    }
}

/// A server's address as FIDs and community hosts write it: its certificate names the domain
/// only, so an explicit port of an `https://` URL is added (`https://a.localhost:8443` is
/// `a.localhost:8443`). Plain HTTP URLs are development setups whose port is not part of the name.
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
    /// Where the servers of domains without an entry in `server_urls` are.
    pub(crate) discovery: Discovery,
    /// Web addresses that stood for a server's name, and the name.
    aliases: StdMutex<HashMap<String, String>>,
    /// Where service discovery found the chat provider of a domain. Wins over `server_urls`.
    chat_urls: StdMutex<HashMap<String, String>>,
    pub(crate) engine: Arc<Mutex<E2eeEngine<S>>>,
    pub(crate) me: DeviceRef,
    pub(crate) resolver: Arc<dyn CertResolver + Send + Sync>,
    pub(super) events: mpsc::UnboundedSender<ToApp>,
    http: reqwest::Client,
    /// How long a request to a host opened from now on may take.
    pub(crate) request_limit: StdMutex<std::time::Duration>,
    /// The presence status the user wishes, told to every host (spec §2.10).
    pub(crate) status: StdMutex<String>,
    /// The community in view, told to the hosts again after a lost connection.
    pub(crate) focus: StdMutex<Option<String>>,
    pub(super) space: super::spaces::SpaceState,
    pub(super) statuses: StdMutex<super::status::StatusBoard>,
    hosts: StdMutex<HashMap<String, Arc<Inner<S>>>>,
    routes: StdMutex<Routes>,
    /// The host of a role or category, for calls that name only it. The first to name one is
    /// asked; two hosts may have the same.
    parts: StdMutex<Parts>,
    /// One lock per domain: a server that hangs while being connected holds up no other.
    connecting: StdMutex<HashMap<String, Arc<Mutex<()>>>>,
    pub(crate) inbox_lock: Mutex<()>,
    /// Requests already announced with [`Event::DmRequest`] (spec §3.3.1).
    pub(crate) requests_seen: StdMutex<std::collections::HashSet<String>>,
    /// One-to-one DMs whose request did not get out: the next message asks again.
    pub(super) unasked: StdMutex<std::collections::HashSet<String>>,
    /// The emoji of the account's communities.
    pub(super) emoji: super::emoji::EmojiStore,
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
    /// The session's identity key and its current ID-Cert.
    pub(crate) fn identity(&self) -> ChatResult<(SigningKey, IdCert)> {
        self.home_tokens.identity()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        home_domain: String,
        home_tokens: Arc<dyn TokenSource>,
        server_urls: HashMap<String, String>,
        engine: Arc<Mutex<E2eeEngine<S>>>,
        me: DeviceRef,
        resolver: Arc<dyn CertResolver + Send + Sync>,
        events: mpsc::UnboundedSender<ToApp>,
        http: reqwest::Client,
        status: String,
    ) -> Arc<Self> {
        Arc::new(Self {
            home_domain,
            home_tokens,
            server_urls: StdMutex::new(server_urls),
            discovery: Discovery::default(),
            aliases: StdMutex::default(),
            chat_urls: StdMutex::default(),
            engine,
            me,
            resolver,
            events,
            http,
            request_limit: StdMutex::new(super::http::REQUEST_TIMEOUT),
            status: StdMutex::new(status),
            focus: StdMutex::default(),
            space: super::spaces::SpaceState::default(),
            statuses: StdMutex::default(),
            hosts: StdMutex::default(),
            routes: StdMutex::default(),
            parts: StdMutex::default(),
            connecting: StdMutex::default(),
            inbox_lock: Mutex::new(()),
            requests_seen: StdMutex::default(),
            unasked: StdMutex::default(),
            emoji: super::emoji::EmojiStore::default(),
            life: Arc::default(),
        })
    }

    /// Records that object `id` lives on `host`, and tells whether it does: the first server to
    /// name an ID keeps it. None can take over what is another's, not even the home server.
    pub(crate) fn route(&self, id: &str, host: &str) -> bool {
        self.claim(id, host, false)
    }

    /// Like [`Self::route`] for what the user did (joined it there, wrote in it) or their space
    /// list says: this wins over a server that merely named the ID first.
    pub(crate) fn route_own(&self, id: &str, host: &str) -> bool {
        self.claim(id, host, true)
    }

    fn claim(&self, id: &str, host: &str, own: bool) -> bool {
        let host = &self.canonical(host);
        let mut routes = self
            .routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        claim(&mut routes, id, host, own)
    }

    /// Records that a role or category lives on `host`.
    pub(crate) fn note_part(&self, id: &str, host: &str) {
        let mut parts = self
            .parts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !parts.by_id.contains_key(id) && count(&mut parts.named, host, MAX_PARTS) {
            parts.by_id.insert(id.to_owned(), host.to_owned());
        }
    }

    /// The home server's space list says where the communities and DMs of other servers are,
    /// before those servers are connected.
    pub(crate) fn route_spaces(&self, spaces: &[super::model::Space]) {
        for s in spaces {
            if s.kind != "folder" {
                self.route_own(&s.id, &s.host);
            }
        }
    }

    /// The server the community, channel or thread `id` is known to live on.
    pub(crate) fn host_of(&self, id: &str) -> Option<String> {
        self.routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .by_id
            .get(id)
            .map(|route| route.host.clone())
    }

    /// The connection of the host that holds object `id`, if it is known.
    pub(crate) fn for_id(&self, id: &str) -> Option<Arc<Inner<S>>> {
        let part = || {
            self.parts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .by_id
                .get(id)
                .cloned()
        };
        self.connected(&self.host_of(id).or_else(part)?)
    }

    pub(crate) fn connected(&self, domain: &str) -> Option<Arc<Inner<S>>> {
        let domain = self.canonical(domain);
        self.hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&domain)
            .cloned()
    }

    /// The server's name for `host`, which may be its web address.
    pub(crate) fn canonical(&self, host: &str) -> String {
        self.aliases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(host)
            .map_or_else(|| host.to_owned(), Clone::clone)
    }

    /// Takes the web address `address` for the name of the server of `domain`.
    pub(crate) fn add_alias(&self, address: &str, domain: &str) {
        self.aliases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(address.to_owned(), domain.to_owned());
    }

    /// The web addresses that stood for the name of the server of `domain`.
    pub(crate) fn former_names(&self, domain: &str) -> Vec<String> {
        self.aliases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|(_, d)| *d == domain)
            .map(|(a, _)| a.clone())
            .collect()
    }

    /// Entries of the space list that name a server by its web address say its name instead.
    /// Their keys stay as the home server has them.
    pub(crate) fn name_spaces(&self, spaces: &mut [super::model::Space]) {
        for s in spaces.iter_mut().filter(|s| s.kind != "folder") {
            s.host = self.canonical(&s.host);
        }
    }

    pub(crate) fn all(&self) -> Vec<Arc<Inner<S>>> {
        self.hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }

    /// The URL of the server of `domain`: the address book's, else what the domain says
    /// ([`Discovery`]).
    async fn server_url(&self, domain: &str) -> ChatResult<String> {
        let booked = self
            .server_urls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(domain)
            .cloned();
        match booked {
            Some(url) => Ok(url),
            None => self
                .discovery
                .server_url(&self.http, domain)
                .await
                .map_err(ChatError::Transport),
        }
    }

    /// The web address of the server of `domain` ([`Discovery::web_url`]).
    pub(super) async fn web_url(&self, domain: &str) -> Option<String> {
        self.discovery.web_url(&self.http, domain).await
    }

    /// The server of the account `old` ([`Discovery::old_server`]).
    pub(super) async fn old_server(&self, old: &harmony_core::fid::Fid) -> Result<String, String> {
        self.discovery.old_server(&self.http, old).await
    }

    /// The URL to connect to for the chat host `domain`: where service discovery found it, else
    /// the server of that domain.
    async fn chat_url(&self, domain: &str) -> ChatResult<String> {
        let found = self
            .chat_urls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(domain)
            .cloned();
        match found {
            Some(url) => Ok(url),
            None => self.server_url(domain).await,
        }
    }

    /// The domain that the self-signed certificate of the server at `url` names (core §5.2,
    /// §6.7).
    async fn certified_domain(&self, url: &str) -> Result<String, String> {
        check_server_url(url).map_err(|e| e.to_string())?;
        let response = self
            .http
            .get(format!("{url}/.p2/core/v1/idcert/server"))
            .timeout(crate::rt::REQUEST_LIMIT)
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
        Ok(with_url_port(cert.domain(), url))
    }

    /// The name of the server whose web address `name` is, when somebody took the address for
    /// the name: the certificate there names a domain, and that domain says it is served at this
    /// very address.
    async fn name_at(&self, name: &str) -> Option<String> {
        let booked = |book: &StdMutex<HashMap<String, String>>| {
            book.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains_key(name)
        };
        if booked(&self.server_urls)
            || booked(&self.chat_urls)
            || harmony_core::fid::split_host(&name.to_ascii_lowercase()).is_err()
        {
            return None;
        }
        let address = self.discovery.address_of(name);
        let domain = self.certified_domain(&address).await.ok()?;
        if domain == name {
            return None;
        }
        (self.server_url(&domain).await.ok()? == address).then_some(domain)
    }

    /// The domain of the server at `url`, and whether this client already knows how to reach it
    /// (its address book maps the domain, or `url` is just `https://<domain>`). A server that
    /// is not known that way is asked for its self-signed server certificate (core §5.2, §6.7).
    async fn domain_at(&self, url: &str, peer_domain: &str) -> ChatResult<(String, bool)> {
        check_server_url(url)?;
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
        self.certified_domain(wanted)
            .await
            .map(|domain| (domain, false))
            .map_err(|e| ChatError::Transport(format!("server certificate of {wanted}: {e}")))
    }

    /// The connection to the server that provides the chat service for `fid` (core §7.2):
    /// asks the actor's home server where they use [`super::SERVICE`] and connects there. The
    /// home server is found by `https://<domain>` or the address book
    /// ([`Registry::set_server_url`]). The primary provider is used.
    ///
    /// # Errors
    ///
    /// [`ChatError::PeerUnavailable`] if the lookup fails, the actor offers no chat provider,
    /// or the provider cannot be reached.
    pub(crate) async fn chat_provider_of(self: &Arc<Self>, fid: &str) -> ChatResult<Arc<Inner<S>>> {
        let unavailable = |unreachable: bool, why: String| ChatError::PeerUnavailable {
            fid: fid.to_owned(),
            unreachable,
            why,
        };
        let cannot = |why: String| unavailable(true, why);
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
        let home_server = self
            .server_url(domain)
            .await
            .map_err(|e| cannot(e.to_string()))?;
        let found = crate::services::discover(&self.http, &home_server, &actor, Some(&service))
            .await
            .map_err(|e| {
                cannot(format!(
                    "looking up their {} provider failed: {e}",
                    super::SERVICE
                ))
            })?;
        let provider = found.first().ok_or_else(|| {
            unavailable(
                false,
                format!("no {} provider is registered", super::SERVICE),
            )
        })?;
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

    /// Whether the home server of `fid` has an ID-Cert of theirs: they signed in once. It
    /// answers 404 for a name it does not have.
    pub(crate) async fn has_idcert(&self, fid: &str) -> bool {
        let Some((_, domain)) = fid.rsplit_once('@') else {
            return false;
        };
        let Ok(server) = self.server_url(domain).await else {
            return false;
        };
        if check_server_url(&server).is_err() {
            return false;
        }
        let url = format!(
            "{server}/.p2/core/v1/idcert/actor/{}",
            crate::path::seg(&fid)
        );
        self.http
            .get(url)
            .timeout(crate::rt::REQUEST_LIMIT)
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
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
        let server = self.chat_url(&self.canonical(domain)).await?;
        check_server_url(&server)?;
        let url = format!(
            "{}{}{path}",
            server.trim_end_matches('/'),
            super::http::BASE_PATH
        );
        let response = self
            .http
            .get(url)
            .timeout(crate::rt::REQUEST_LIMIT)
            .send()
            .await?;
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
        let domain = &self.canonical(domain);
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
        match self.connect_to(domain).await {
            // Only after a failure: the name may be a server's web address (an earlier client
            // wrote that into its requests and lists).
            Err(err) => match self.name_at(domain).await {
                Some(name) => {
                    self.add_alias(domain, &name);
                    self.host(&name).await
                }
                None => Err(err),
            },
            opened => opened,
        }
    }

    async fn connect_to(self: &Arc<Self>, domain: &str) -> ChatResult<Arc<Inner<S>>> {
        let server_url = self.chat_url(domain).await?;
        let limit = *self
            .request_limit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tokens: Arc<dyn TokenSource> = Arc::new(FsatSource {
            federation: FederationClient::new(self.http.clone()),
            server_url: server_url.clone(),
            domain: domain.to_owned(),
            home: Arc::clone(&self.home_tokens),
            cached: Mutex::new(None),
            limit,
        });
        let mut api = Api::new(&server_url, Arc::clone(&tokens))?;
        api.limit = limit;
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

    fn known(id: &str) -> Option<String> {
        match id {
            "home-community" | "home-channel" | "home-role" | "home-thread" => {
                Some("home.test".to_owned())
            }
            "theirs" | "their-channel" => Some("evil.test".to_owned()),
            _ => None,
        }
    }

    #[test]
    fn a_server_changes_only_what_is_its_own() {
        let allowed =
            |name: &str, data: Value| super::event_allowed(name, &data, "evil.test", false, known);
        let remove = |id: &str| allowed("community.remove", json!({ "community_id": id }));
        assert!(remove("theirs"));
        assert!(!remove("home-community"));
        assert!(!remove("never-seen"));
        assert!(!remove(r"\..\..\communities\home-community"));
        for (name, data) in [
            ("channel.delete", json!({ "id": "home-channel" })),
            ("message.create", json!({ "channel_id": "home-channel" })),
            (
                "community.create",
                json!({ "community": { "id": "home-community" } }),
            ),
            // Not only in the first fields: K5 of the review.
            (
                "channel.update",
                json!({ "id": "home-channel", "community_id": "theirs", "type": "text" }),
            ),
            (
                "role.update",
                json!({ "id": "new", "community_id": "home-community" }),
            ),
            (
                "thread.delete",
                json!({ "channel_id": "their-channel", "thread_id": "home-thread" }),
            ),
            (
                "member.update",
                json!({ "community_id": "home-community", "roles": ["new"] }),
            ),
        ] {
            assert!(!allowed(name, data.clone()), "{name} {data}");
        }
        assert!(allowed(
            "channel.create",
            json!({ "id": "new", "community_id": "theirs" })
        ));
    }

    /// H6: another server named IDs of this one's parts first. Roles and categories are each
    /// host's own, and of a snapshot only the entry that clashes is left out.
    #[test]
    fn a_clash_leaves_out_only_the_entry() {
        let taken = |id: &str| {
            ["role", "cat", "c-channel"]
                .contains(&id)
                .then(|| "evil.test".to_owned())
        };
        let allowed =
            |name: &str, data: &Value| super::event_allowed(name, data, "c.test", false, taken);
        for (name, data) in [
            ("role.create", json!({ "id": "role", "community_id": "c" })),
            (
                "channel.update",
                json!({ "id": "cat", "type": "category", "community_id": "c" }),
            ),
            (
                "channel.update",
                json!({ "id": "x", "type": "text", "community_id": "c", "parent_id": "cat",
                    "overwrites": [{ "type": "role", "id": "role" }] }),
            ),
            (
                "member.update",
                json!({ "community_id": "c", "roles": ["role"] }),
            ),
        ] {
            assert!(allowed(name, &data), "{name} {data}");
        }
        let mut ready = json!({ "communities": [{
            "community": { "id": "c" },
            "roles": [{ "id": "role" }],
            "channels": [
                { "id": "cat", "type": "category" },
                { "id": "c-channel", "type": "text" },
                { "id": "x", "type": "text", "overwrites": [{ "type": "role", "id": "role" }] },
            ],
        }] });
        assert!(super::keep_own(&mut ready, "c.test", &taken));
        let view = &ready["communities"][0];
        assert_eq!(view["roles"].as_array().unwrap().len(), 1);
        let ids: Vec<_> = view["channels"].as_array().unwrap().iter().collect();
        assert_eq!(ids.len(), 2);
        assert_eq!((&ids[0]["id"], &ids[1]["id"]), (&json!("cat"), &json!("x")));
        assert_eq!(ids[1]["overwrites"].as_array().unwrap().len(), 1);
    }

    /// H6: what the user did wins over a server that named the ID first, and nothing over that.
    #[test]
    fn what_the_user_did_says_where_a_community_lives() {
        let mut routes = super::Routes::default();
        let mut claim = |host: &str, own| super::claim(&mut routes, "c", host, own);
        assert!(claim("evil.test", false));
        assert!(!claim("c.test", false), "the first to name it keeps it");
        assert!(claim("c.test", true), "joined there");
        assert!(!claim("evil.test", false));
        assert!(!claim("evil.test", true), "not even by joining elsewhere");
        assert!(claim("c.test", false));
    }

    /// H10: what a host only names is remembered up to a limit; what the user did always is.
    #[test]
    fn a_host_cannot_pile_up_names() {
        let mut routes = super::Routes::default();
        for i in 0..super::MAX_NAMED {
            assert!(super::claim(
                &mut routes,
                &i.to_string(),
                "evil.test",
                false
            ));
        }
        assert!(super::claim(&mut routes, "more", "evil.test", false));
        assert_eq!(routes.by_id.len(), super::MAX_NAMED);
        assert!(super::claim(&mut routes, "other", "c.test", false));
        assert!(super::claim(&mut routes, "joined", "evil.test", true));
        assert_eq!(routes.by_id.len(), super::MAX_NAMED + 2);
    }

    #[test]
    fn the_home_server_changes_only_what_is_its_own() {
        let allowed =
            |name: &str, data: Value| super::event_allowed(name, &data, "home.test", true, known);
        assert!(allowed(
            "message.create",
            json!({ "channel_id": "home-channel" })
        ));
        assert!(!allowed(
            "message.create",
            json!({ "channel_id": "their-channel" })
        ));
        assert!(!allowed(
            "community.remove",
            json!({ "community_id": "theirs" })
        ));
        // Its space list names the communities of other servers.
        assert!(allowed(
            "spaces.update",
            json!({ "items": [{ "id": "theirs", "host": "evil.test" }] })
        ));
        assert!(allowed(
            "ready",
            json!({ "spaces": [{ "id": "theirs", "host": "evil.test" }] })
        ));
    }

    #[test]
    fn only_the_home_server_speaks_about_the_account() {
        for name in [
            "profile.update",
            "spaces.update",
            "status.update",
            "inbox.item",
            "device.add",
            "device.remove",
            "device.reset",
        ] {
            let by = |host: &str, home| super::event_allowed(name, &json!({}), host, home, known);
            assert!(!by("evil.test", false), "{name}");
            assert!(by("home.test", true), "{name}");
        }
        // A notification setting is kept by the host of what it is for.
        let setting = |id: &str| {
            let data = json!({ "scope": "community", "id": id });
            super::event_allowed(
                "notification_settings.update",
                &data,
                "evil.test",
                false,
                known,
            )
        };
        assert!(setting("theirs"));
        assert!(!setting("home-community"));
        assert!(!setting("never-seen"));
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
