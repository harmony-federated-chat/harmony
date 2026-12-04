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
            let token = session.token.expose().to_owned();
            *cached = Some((token.clone(), session.expires_at));
            Ok(token)
        })
    }

    fn identity(&self) -> ChatResult<(SigningKey, IdCert)> {
        self.home.identity()
    }
}

/// What every host connection of a device shares.
pub(crate) struct Registry<S: ClientStorage> {
    pub(crate) home_domain: String,
    home_tokens: Arc<dyn TokenSource>,
    server_urls: StdMutex<HashMap<String, String>>,
    engine: Arc<Mutex<E2eeEngine<S>>>,
    me: DeviceRef,
    resolver: Arc<dyn CertResolver + Send + Sync>,
    events: mpsc::UnboundedSender<Event>,
    http: reqwest::Client,
    hosts: StdMutex<HashMap<String, Arc<Inner<S>>>>,
    routes: StdMutex<HashMap<String, String>>,
    connecting: Mutex<()>,
    pub(crate) inbox_lock: Mutex<()>,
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
            engine,
            me,
            resolver,
            events,
            http,
            hosts: StdMutex::default(),
            routes: StdMutex::default(),
            connecting: Mutex::new(()),
            inbox_lock: Mutex::new(()),
        })
    }

    pub(crate) fn route(&self, id: &str, host: &str) {
        self.routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id.to_owned(), host.to_owned());
    }

    /// The connection of the host that holds object `id`, if it is known.
    pub(crate) fn for_id(&self, id: &str) -> Option<Arc<Inner<S>>> {
        let host = self
            .routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .cloned()?;
        self.connected(&host)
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
        ));
        self.hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(self.home_domain.clone(), Arc::clone(&inner));
        tokio::spawn(Arc::clone(&inner).run(gateway_events));
        inner
    }

    /// The connection to `domain`, opened (with an FSAT unless it is the home server) when
    /// it does not exist yet.
    pub(crate) fn host<'a>(
        self: &'a Arc<Self>,
        domain: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ChatResult<Arc<Inner<S>>>> + Send + 'a>>
    {
        // Boxed: opening a host spawns the task that may open another one.
        Box::pin(self.open(domain))
    }

    async fn open(self: &Arc<Self>, domain: &str) -> ChatResult<Arc<Inner<S>>> {
        if let Some(h) = self.connected(domain) {
            return Ok(h);
        }
        let _one_at_a_time = self.connecting.lock().await;
        if let Some(h) = self.connected(domain) {
            return Ok(h);
        }
        let server_url = self.server_url(domain);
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
        let (gateway, events) = GatewayClient::connect_native(config);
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
        ));
        self.hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(domain.to_owned(), Arc::clone(&inner));
        tokio::spawn(Arc::clone(&inner).run(events));
        Ok(inner)
    }
}
