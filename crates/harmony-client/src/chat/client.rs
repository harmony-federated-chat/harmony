// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The public chat client.

use crate::address::{check_gateway_url, check_server_url, server_address};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::Stream;
use harmony_core::certs::IdCert;
use harmony_core::fid::Fid;
use harmony_core::gateway::{Envelope as GwEnvelope, GatewayNamespace};
use harmony_e2ee::attachment::{AttachmentRef, FileDecryptor, FileKey};
use harmony_e2ee::content::{Emoji, Envelope, EnvelopeKind, MentionHints};
use harmony_e2ee::{
    B64, CertResolver, ChannelGroup, DeviceIdentity, E2eeEngine, E2eeError, EnvelopeDraft,
};
use reqwest::Method;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::auth::TokenSource;
use super::dm::NewGroup;
use super::error::{ChatError, ChatErrorCode, ChatResult};
use super::events::{Event, HostEvent, ToApp};
use super::hosts::Registry;
use super::http::Api;
use super::inner::{ClientStorage, GROUP_NEWS_TRIES, Inner, chat_namespace, refresh_due};
use super::message::{Message, MessageContent, MessageDraft};
use super::model::{
    Ban, Channel, Community, CommunityView, FederationPolicy, Invite, InvitePreview,
    JoinedCommunity, Limits, Member, NewChannel, NewInvite, NewRole, Paged, Profile, ReadPosition,
    ReadReceiptPrefs, ReadState, Role, ServerInfo, Space,
};
use super::renew::{RenewEvent, Renewals, RenewingTokenSource};
use super::sends;
use super::spaces::UnavailableHost;
use super::threads::SendTarget;
use crate::gateway::{GatewayClientConfig, MaybeSend};
use crate::rt::Instant;

/// How often a page is read again at most because something arrived meanwhile.
const PAGE_ROUNDS: u32 = 8;
/// When the application is told to look again after that.
const PAGE_LOOK_AGAIN: Duration = Duration::from_secs(1);
/// After this long a send that still waits for the keys says so in the log.
const SLOW_SEND: Duration = Duration::from_secs(10);
/// How much longer it then waits. Whoever holds the keys for ever does not keep the user waiting
/// as well: the send fails, and nothing of it has left the device.
const KEYS_PATIENCE: Duration = Duration::from_secs(10);
/// How long a page waits for its turn to be read.
const READING_TURN: Duration = Duration::from_secs(3);

/// How long a send waits for the channel's group to take it. Whoever is to change the group may
/// have gone while holding its lease, which only after 30 s goes to another device (§4.4.2),
/// and that one then has to commit.
const SEND_PATIENCE: Duration = Duration::from_secs(45);

/// Settings of a [`ChatClient`].
#[derive(Debug, Clone)]
pub struct ChatClientConfig {
    /// The server's base URL, for example `https://chat.example.org`.
    pub server_url: String,
    /// The server's domain name: the `host` of its communities (spec §2.2). Normally the
    /// host part of `server_url`.
    pub host: String,
    /// The gateway URL; derived from `server_url` when `None`.
    pub gateway_url: Option<String>,
    /// Server URLs of other hosts by domain, for those that are not `https://<domain>`.
    pub server_urls: std::collections::HashMap<String, String>,
    /// The presence status to start with: `online` (the default), `idle`, `dnd` or
    /// `invisible`. See [`ChatClient::set_presence`].
    pub status: String,
}

impl ChatClientConfig {
    /// A configuration for `server_url` with the host taken from it.
    ///
    /// # Errors
    ///
    /// If the address is refused ([`crate::address`]).
    pub fn new(server_url: &str) -> ChatResult<Self> {
        let url = check_server_url(server_url)?;
        let server_url = server_address(server_url)?;
        Ok(Self {
            // The name FIDs and communities use: with the port of an `https://` address.
            host: super::hosts::with_url_port(
                url.host_str().unwrap_or_default().to_owned(),
                &server_url,
            ),
            server_url,
            gateway_url: None,
            server_urls: std::collections::HashMap::new(),
            status: "online".to_owned(),
        })
    }

    fn gateway(&self) -> String {
        self.gateway_url
            .clone()
            .unwrap_or_else(|| gateway_url(&self.server_url))
    }
}

pub(crate) use crate::gateway::gateway_url;

/// The people in the answer of `GET /me/blocks`.
pub(super) fn blocked_fids(answer: &Value) -> Vec<String> {
    (answer["items"].as_array().into_iter().flatten())
        .filter_map(|i| i.as_str().or_else(|| i["fid"].as_str()))
        .map(str::to_owned)
        .collect()
}

/// A gateway command of the chat service (spec §6.5).
fn command_envelope(name: &str, data: &Value) -> GwEnvelope {
    GwEnvelope::new(
        GatewayNamespace::Extension(chat_namespace()),
        1,
        Some(json!({ "t": name, "data": data })),
    )
}

pub(super) fn send_focus(gateway: &crate::gateway::GatewayClient, community_id: Option<&str>) {
    gateway.send(command_envelope(
        "focus",
        &json!({ "community_id": community_id }),
    ));
}

pub(super) fn send_status(gateway: &crate::gateway::GatewayClient, status: &str) {
    gateway.send(command_envelope(
        "presence.set",
        &json!({ "status": status }),
    ));
}

/// The stream of [`Event`]s of a [`ChatClient`].
#[derive(Debug)]
pub struct ChatEvents {
    rx: mpsc::UnboundedReceiver<ToApp>,
}

impl ChatEvents {
    /// The next event, or `None` after the client ended.
    pub async fn next_event(&mut self) -> Option<Event> {
        self.next_from_host().await.map(|e| e.event)
    }

    /// The next event with the server it came from, or `None` after the client ended.
    pub async fn next_from_host(&mut self) -> Option<HostEvent> {
        std::future::poll_fn(|cx| self.poll_from_host(cx)).await
    }

    fn poll_from_host(&mut self, cx: &mut Context<'_>) -> Poll<Option<HostEvent>> {
        loop {
            match std::task::ready!(self.rx.poll_recv(cx)) {
                Some(ToApp::Event(event)) => return Poll::Ready(Some(*event)),
                Some(ToApp::Told(told)) => {
                    let _ = told.send(());
                }
                None => return Poll::Ready(None),
            }
        }
    }
}

impl Stream for ChatEvents {
    type Item = Event;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Event>> {
        self.poll_from_host(cx).map(|e| e.map(|e| e.event))
    }
}

/// Which messages to list (§5.9.1). At most one of `before`, `after`, `around`.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default)]
pub struct MessageQuery {
    /// Messages before this ID.
    pub before: Option<String>,
    /// Messages after this ID.
    pub after: Option<String>,
    /// Messages around this ID.
    pub around: Option<String>,
    /// 1 to 100, default 50.
    pub limit: Option<u32>,
    /// Lists the messages of this thread (§5.17.2); without it, those outside any thread.
    pub thread_id: Option<String>,
}

/// A page of messages, ascending by ID.
#[derive(Debug, Clone)]
pub struct MessagePage {
    /// The messages, decrypted where possible.
    pub items: Vec<Message>,
    /// Whether older messages exist.
    pub has_more_before: bool,
    /// Whether newer messages exist.
    pub has_more_after: bool,
}

/// What [`ChatClient::keep_session`] reports.
#[derive(Debug)]
pub enum SessionEvent {
    /// The session has a new certificate, already applied: save it in the session record.
    CertRenewed(Box<IdCert>),
    /// The certificate ran out while renewing it kept failing: the user has to sign in again.
    Expired,
    /// The server no longer accepts the session: the user has to sign in again.
    Refused,
}

/// The chat client of one device on one server. Cheap to clone.
pub struct ChatClient<S: ClientStorage> {
    /// The connection to the home server (the provider).
    pub(super) inner: Arc<Inner<S>>,
    pub(super) registry: Arc<Registry<S>>,
}

impl<S: ClientStorage> Clone for ChatClient<S> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            registry: Arc::clone(&self.registry),
        }
    }
}

impl<S: ClientStorage> std::fmt::Debug for ChatClient<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatClient")
            .field("device", &self.inner.me)
            .finish_non_exhaustive()
    }
}

fn json_of<T: Serialize>(v: &T) -> ChatResult<Value> {
    serde_json::to_value(v).map_err(|e| ChatError::protocol(e.to_string()))
}

impl<S: ClientStorage> ChatClient<S> {
    /// Starts a client: loads or creates the device's encryption state in `storage`, connects
    /// the gateway and subscribes to the chat service. Natively it must run inside a Tokio
    /// runtime; on wasm32 it runs on the browser's event loop (`wasm_bindgen_futures`).
    ///
    /// `resolver` answers the engine's questions about other sessions' certificates
    /// (core §9.6); it should return `Lookup::Pending` while it fetches.
    ///
    /// # Errors
    ///
    /// If the server URL, the credentials or the storage are unusable.
    pub async fn start(
        config: ChatClientConfig,
        tokens: Arc<dyn TokenSource>,
        storage: S,
        resolver: Arc<dyn CertResolver + Send + Sync>,
    ) -> ChatResult<(Self, ChatEvents)> {
        // Before anything is read, made or sent.
        check_server_url(&config.server_url)?;
        check_gateway_url(&config.gateway())?;
        // Refuse a server without a compatible harmony-chat before touching any credentials.
        let http = super::http_client().map_err(ChatError::Transport)?;
        super::check_server(&http, &config.server_url).await?;
        let (key, cert) = tokens.identity()?;
        let clock = || super::now_ms();
        let engine = if storage.get("device")?.is_some() {
            let mut engine = E2eeEngine::load(storage, Box::new(clock))?;
            let same_session = cert.fid().map(ToString::to_string).as_deref()
                == Some(engine.device().fid.as_str())
                && cert.session_id().map(ToString::to_string).as_deref()
                    == Some(engine.device().session_id.as_str());
            if !same_session {
                return Err(ChatError::Storage(
                    "the key storage belongs to another session".into(),
                ));
            }
            engine.update_cert(cert)?;
            // The application may not have saved the last renewal.
            tokens.adopt_cert(engine.cert());
            engine
        } else {
            E2eeEngine::create(
                storage,
                DeviceIdentity {
                    identity_key: key,
                    cert,
                },
                Box::new(clock),
            )?
        };
        engine.storage().persist()?;
        // The server dropped the session with its certificate; say so instead of a 401.
        if engine.cert().validity().not_after <= super::now_ms() / 1000 {
            return Err(ChatError::SessionExpired);
        }
        let api = Api::new(&config.server_url, Arc::clone(&tokens))?;
        let mut engine = engine;
        // The home host is the server's name, as FIDs have it, which its web address need not
        // be. One taken from the address gives way to the actor's own.
        let address_name = ChatClientConfig::new(&config.server_url)?.host;
        let mut home = config.host.clone();
        if home == address_name
            && let Some((_, own)) = engine.device().fid.rsplit_once('@')
        {
            own.clone_into(&mut home);
        }
        // Both are asked for at once: a start waits for one round trip, not two.
        let me = engine.device();
        let (count, statements) = futures_util::future::join(
            api.get(super::inner::KEY_PACKAGE_COUNT),
            super::approval::statements(&api, &me.fid),
        )
        .await;
        super::inner::top_up_key_packages(&api, &mut engine, count?).await?;
        let approval = super::approval::settle(&api, &engine, &*resolver, statements?).await?;
        let token = tokens.token().await?;
        // Asking for the token may have renewed the certificate.
        engine.update_cert(tokens.identity()?.1)?;
        engine.storage().persist()?;
        let mut gateway_config = GatewayClientConfig::new(config.gateway(), token);
        gateway_config.token_provider = Some(super::auth::provider_of(&tokens));
        gateway_config.services = vec![super::SERVICE.to_owned()];
        let (gateway, gateway_events) = super::connect_gateway(gateway_config);
        let (tx, rx) = mpsc::unbounded_channel();
        // The home server is at `server_url`, whatever its domain: service discovery for
        // an actor of the home domain asks it.
        let mut server_urls = config.server_urls;
        server_urls
            .entry(home.clone())
            .or_insert_with(|| config.server_url.clone());
        // What is known from its encryption to live on a server is not another's, whoever speaks
        // first.
        let known = engine.known_hosts().map_err(ChatError::crypto)?;
        let former = (address_name != home && !crate::discovery::is_local(&address_name))
            .then(|| (address_name, home.clone()));
        let registry = Registry::new(
            home,
            tokens,
            server_urls,
            Arc::new(tokio::sync::Mutex::new(engine)),
            me,
            resolver,
            tx,
            http,
            config.status,
        );
        // Before the change above, the space list and requests named it by the address.
        if let Some((address, name)) = &former {
            registry.add_alias(address, name);
        }
        for (id, host) in known {
            registry.route_own(&id, &host);
        }
        let inner = registry.add_home(api, gateway, gateway_events);
        inner.set_waiting(approval != harmony_e2ee::ApprovalStatus::Approved);
        Ok((Self { inner, registry }, ChatEvents { rx }))
    }

    /// Waits this long after the next message that is read for a page of this server; for tests
    /// only.
    #[doc(hidden)]
    pub fn set_page_pause(&self, pause: std::time::Duration) {
        *self
            .inner
            .page_pause
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(pause);
    }

    /// Waits until the key storage is free. If this does not end, nothing that needs a key does.
    pub async fn keys_free(&self) {
        drop(self.inner.engine.lock().await);
    }

    /// Whether something uses the key storage right now.
    #[must_use]
    pub fn keys_in_use(&self) -> bool {
        self.inner.engine.try_lock().is_err()
    }

    /// The sends under way and what they wait for.
    #[must_use]
    pub fn waiting_sends(&self) -> Vec<super::WaitingSend> {
        let hosts = self.registry.all();
        hosts.iter().flat_map(|h| h.sends.waiting()).collect()
    }

    /// Holds the key storage while `until` runs; for tests only.
    #[doc(hidden)]
    pub async fn hold_keys(&self, until: impl Future<Output = ()>) {
        let _held = self.inner.engine.lock().await;
        until.await;
    }

    /// Changes how long a request to a host opened from now on may take; for tests only.
    #[doc(hidden)]
    pub fn set_request_limit(&self, limit: std::time::Duration) {
        *self
            .registry
            .request_limit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = limit;
    }

    /// Connects to another host: opens a gateway connection and, for a host that is not the
    /// home server, obtains an FSAT by key trial (core §6.8). Communities and DMs of that
    /// host are used with their IDs as before; the client routes by ID. Called automatically
    /// by [`ChatClient::accept_invite_on`].
    ///
    /// # Errors
    ///
    /// If the key trial fails or the server is unreachable.
    pub async fn connect_host(&self, domain: &str) -> ChatResult<()> {
        self.registry.host(domain).await?;
        Ok(())
    }

    /// The domains of the hosts this client has opened (the home server and every host it joined
    /// or connected to). Previewing an invite does not open one.
    #[must_use]
    pub fn connected_hosts(&self) -> Vec<String> {
        self.registry.all().iter().map(|h| h.host.clone()).collect()
    }

    /// Tells the client where the server of `domain` is, for hosts that are not at
    /// `https://<domain>` (a port, or plain HTTP for local testing). Call it before the first
    /// use of that host, for example before [`ChatClient::accept_invite_on`].
    pub fn set_host_url(&self, domain: &str, url: &str) {
        self.registry.set_server_url(domain, url);
    }

    /// The page of the web app of `new`'s server where the move from `old` is finished
    /// ([`finish_move_link`](crate::migration::finish_move_link)). `None` if that server
    /// cannot be looked up.
    pub async fn finish_move_link(&self, old: &Fid, new: &Fid) -> Option<String> {
        let web = self.registry.web_url(&new.host()).await?;
        crate::migration::finish_move_link(&web, old, new)
    }

    /// Where the server of the account `old` is, to finish a move from it: its address need
    /// not be its domain.
    ///
    /// # Errors
    ///
    /// A message for the person when the domain cannot say where its server is.
    pub async fn old_server_url(&self, old: &Fid) -> Result<String, String> {
        self.registry.old_server(old).await
    }

    /// Where discovery asks about `domain`, over plain HTTP to this machine; for tests only.
    #[doc(hidden)]
    pub fn set_discovery_address(&self, domain: &str, url: &str) {
        self.registry.discovery.set_plain(domain, url);
    }

    pub(super) fn api(&self) -> &Api {
        &self.inner.api
    }

    pub(super) fn engine(&self) -> &tokio::sync::Mutex<E2eeEngine<S>> {
        &self.inner.engine
    }

    /// Runs `f` on the key storage; for tests only.
    #[doc(hidden)]
    pub async fn storage_for_tests<T>(&self, f: impl FnOnce(&S) -> T) -> T {
        f(self.inner.engine.lock().await.storage())
    }

    /// Takes a gateway event as if the host had sent it; for tests only.
    ///
    /// # Errors
    ///
    /// If the event cannot be taken.
    #[doc(hidden)]
    pub async fn event_for_tests(&self, name: &str, data: &Value) -> ChatResult<()> {
        self.inner.dispatch(name, data).await
    }

    /// Lets this client wait so long for its turn to ask a provider, whatever the size of the
    /// group; for tests only.
    #[doc(hidden)]
    pub fn fix_turn_for_tests(&self, wait: Duration) {
        for host in self.registry.all() {
            *host
                .fixed_turn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(wait);
        }
    }

    pub(super) fn on_id(&self, id: &str) -> Arc<Inner<S>> {
        self.on(id)
    }

    /// The connection that serves object `id` (community, channel, DM): the host it was
    /// seen on, else the home server.
    pub(crate) fn on(&self, id: &str) -> Arc<Inner<S>> {
        self.registry
            .for_id(id)
            .unwrap_or_else(|| Arc::clone(&self.inner))
    }

    /// Asks `host` to let this session send messages while the home server cannot be reached
    /// (core §11.2.3: the availability profile). Only works after the host reported
    /// [`Event::ContinuityChanged`] into continuity mode. The messages are sent marked as
    /// unverified until the home server is back.
    ///
    /// # Errors
    ///
    /// [`ChatError`] if the host is not connected or refuses.
    pub async fn enable_availability(&self, host: &str) -> ChatResult<()> {
        let inner = self
            .registry
            .connected(host)
            .ok_or_else(|| ChatError::protocol("not connected to that host"))?;
        inner.api.upgrade_availability(host).await
    }

    /// Disconnects and stops the client; the event stream ends. A voice session ends locally
    /// (its media is closed) and nothing is joined again.
    pub fn close(&self) {
        self.inner.life.end();
        self.close_voice();
        for host in self.registry.all() {
            host.gateway.close();
            host.drop_late_reactions();
        }
    }

    /// Ends the voice sessions locally, for good: of a client whose session is over, but which
    /// stays open until it knows who signed this device out ([`super::Event::SignedOut`]).
    pub fn close_voice(&self) {
        for host in self.registry.all() {
            host.voice_shutdown();
        }
    }

    /// This device: actor and session.
    #[must_use]
    pub fn device(&self) -> harmony_e2ee::wire::DeviceRef {
        self.inner.me.clone()
    }

    /// Whether this device is a keeper (§4.6.6) and tells the server.
    ///
    /// # Errors
    ///
    /// On failure of the request or the storage.
    pub async fn set_keeper(&self, keeper: bool) -> ChatResult<()> {
        {
            let mut engine = self.inner.engine.lock().await;
            engine.set_keeper(keeper)?;
            engine.storage().persist()?;
        }
        let path = api_path!("/me/devices/{}", self.inner.me.session_id);
        self.inner
            .api
            .call(
                Method::PATCH,
                &path,
                &[],
                Some(&json!({ "keeper": keeper })),
            )
            .await?;
        Ok(())
    }

    /// Tries again the welcomes and the messages that arrived while a certificate or key was
    /// missing, and emits [`Event::KeysUpdated`]. Call it when something the client waits for outside
    /// its own protocol arrived, such as a certificate fetched by the resolver.
    pub async fn retry_pending(&self) {
        for host in self.registry.all() {
            host.retry_welcomes().await;
            host.retry_groups().await;
            host.keys_updated().await;
        }
    }

    /// Calls [`ChatClient::retry_pending`] each time `updated` is notified, such as
    /// [`crate::certs::HttpCertResolver::updated`] after a certificate fetch, until the client
    /// is dropped.
    pub fn retry_pending_when(&self, updated: Arc<tokio::sync::Notify>) {
        let (inner, registry) = (Arc::downgrade(&self.inner), Arc::downgrade(&self.registry));
        super::life::spawn(&self.inner.life, async move {
            loop {
                updated.notified().await;
                let (Some(inner), Some(registry)) = (inner.upgrade(), registry.upgrade()) else {
                    return;
                };
                Self { inner, registry }.retry_pending().await;
            }
        });
    }

    /// Rejoins a group by external commit as after lost state (§4.4.7); for tests.
    ///
    /// # Errors
    ///
    /// If the id is malformed or the join fails.
    #[doc(hidden)]
    pub async fn rejoin_group_for_tests(&self, group_id: &str) -> ChatResult<()> {
        let gid = harmony_e2ee::B64::decode(group_id)
            .map(harmony_e2ee::B64)
            .ok_or_else(|| ChatError::protocol("group id"))?;
        self.inner
            .external_join(&gid, harmony_e2ee::wire::CommitKind::Resync)
            .await
    }

    /// Has an actor's devices looked at once more, as when their first root is seen, in groups
    /// from before their identity keys were noted, so that it takes their certificates; for tests.
    ///
    /// # Errors
    ///
    /// If storage fails.
    #[doc(hidden)]
    pub async fn look_again_for_tests(&self, fid: &str) -> ChatResult<()> {
        {
            let engine = self.inner.engine.lock().await;
            engine.forget_keys_for_tests()?;
            engine.look_again_for_tests(fid)?;
        }
        self.inner.voice_push_keys().await;
        Ok(())
    }

    /// Notes that a group has to be joined again, as a commit that did not fit does; for tests.
    ///
    /// # Errors
    ///
    /// If the id is malformed or storage fails.
    #[doc(hidden)]
    pub async fn mark_rejoin_for_tests(&self, group_id: &str) -> ChatResult<()> {
        let gid = harmony_e2ee::B64::decode(group_id)
            .map(harmony_e2ee::B64)
            .ok_or_else(|| ChatError::protocol("group id"))?;
        let mut engine = self.inner.engine.lock().await;
        engine.set_rejoin(&self.inner.host, &gid)?;
        super::inner::Inner::save(&engine);
        Ok(())
    }

    /// Drops the encryption state of a group, as a crash in the middle of a join did; for tests.
    ///
    /// # Errors
    ///
    /// If the id is malformed or storage fails.
    #[doc(hidden)]
    pub async fn forget_group_for_tests(&self, group_id: &str) -> ChatResult<()> {
        let gid = harmony_e2ee::B64::decode(group_id)
            .map(harmony_e2ee::B64)
            .ok_or_else(|| ChatError::protocol("group id"))?;
        let engine = self.inner.engine.lock().await;
        engine.forget_group(&gid)?;
        Inner::save(&engine);
        Ok(())
    }

    /// Replaces the session's ID-Cert after renewal (core §9.1).
    ///
    /// # Errors
    ///
    /// If the token source has no certificate or it is for another session.
    pub async fn refresh_identity(&self, tokens: &dyn TokenSource) -> ChatResult<()> {
        let (_, cert) = tokens.identity()?;
        let mut engine = self.inner.engine.lock().await;
        engine.update_cert(cert)?;
        engine.storage().persist()?;
        Ok(())
    }

    /// Keeps the session of `tokens` alive until the client is closed or dropped: renews the
    /// certificate on schedule, gives every renewal (also one a request caused) to the
    /// encryption engine and then to `on_event`, and says when the session is over. Call
    /// [`RenewingTokenSource::subscribe`] before [`ChatClient::start`] for `renewals`, so that
    /// a renewal during the start is not missed.
    pub fn keep_session(
        &self,
        tokens: Arc<RenewingTokenSource>,
        renewals: Renewals,
        mut on_event: impl FnMut(SessionEvent) + MaybeSend + 'static,
    ) {
        let (inner, registry) = (Arc::downgrade(&self.inner), Arc::downgrade(&self.registry));
        let life = Arc::clone(&self.inner.life);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let renew = Arc::clone(&tokens).run_from(renewals, move |event| {
            let _ = tx.send(event);
            Box::pin(async {})
        });
        super::life::spawn(&self.inner.life, async move {
            let report = async move {
                while let Some(event) = rx.recv().await {
                    if life.ended() {
                        return;
                    }
                    match event {
                        RenewEvent::Renewed(cert) => {
                            let (Some(inner), Some(_registry)) =
                                (inner.upgrade(), registry.upgrade())
                            else {
                                return;
                            };
                            {
                                let mut engine = inner.engine.lock().await;
                                if let Err(err) = engine.update_cert((*cert).clone()) {
                                    tracing::warn!(%err, "the renewed certificate was not applied");
                                }
                                super::inner::Inner::save(&engine);
                            }
                            on_event(SessionEvent::CertRenewed(cert));
                        }
                        RenewEvent::Failed(why) => {
                            tracing::warn!(%why, "renewing the session failed; trying again");
                            // Only an expired certificate is the user's business.
                            if tokens.cert().validity().not_after <= super::now_ms() / 1000 {
                                on_event(SessionEvent::Expired);
                                return;
                            }
                        }
                        RenewEvent::SessionEnded(_) => on_event(SessionEvent::Refused),
                    }
                }
            };
            let mut report = std::pin::pin!(report);
            tokio::select! {
                () = &mut report => {}
                // The task ends after its last event, which is still to be reported.
                () = renew => report.await,
            }
        });
    }

    // ---- communities ----------------------------------------------------------

    /// Creates a community with its default roles and channels (§5.3).
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn create_community(&self, name: &str) -> ChatResult<CommunityView> {
        let mut view: CommunityView = self
            .inner
            .api
            .typed(
                Method::POST,
                "/communities",
                &[],
                Some(&json!({ "name": name })),
            )
            .await?;
        self.inner.route_own(&view.community.id);
        self.inner.remember_view(&mut view)?;
        self.inner.note_told_view(&view);
        Ok(view)
    }

    /// What the host of `domain` says about itself: who may create communities there. Needs no
    /// account on that host, but connects to it (an FSAT for a foreign host).
    ///
    /// # Errors
    ///
    /// If the host cannot be reached.
    pub async fn server_info_on(&self, domain: &str) -> ChatResult<ServerInfo> {
        self.registry
            .host(domain)
            .await?
            .api
            .typed(Method::GET, "/server", &[], None)
            .await
    }

    /// Creates a community on `domain` (chat spec §3.1: any host the creator has an account or
    /// an FSAT on). For a foreign host the actor gets an FSAT first and the host's advertised
    /// policy is checked before anything is sent.
    ///
    /// # Errors
    ///
    /// `COMMUNITY_CREATION_RESTRICTED` when the policy refuses (also decided locally from the
    /// advertised policy), if the host cannot be reached, or any API error.
    pub async fn create_community_on(&self, domain: &str, name: &str) -> ChatResult<CommunityView> {
        let host = self.registry.host(domain).await?;
        if !host.home {
            let info: ServerInfo = host.api.typed(Method::GET, "/server", &[], None).await?;
            if let Some(reason) = info
                .community_creation
                .foreign_refusal(&self.registry.home_domain)
            {
                return Err(ChatError::Api {
                    status: 403,
                    code: ChatErrorCode::CommunityCreationRestricted,
                    message: reason,
                    details: serde_json::Value::Null,
                    retry_after: None,
                });
            }
        }
        let mut view: CommunityView = host
            .api
            .typed(
                Method::POST,
                "/communities",
                &[],
                Some(&json!({ "name": name })),
            )
            .await?;
        host.route_own(&view.community.id);
        host.remember_view(&mut view)?;
        if !host.home {
            self.registry
                .list_community(&host.host, &view.community.id, true)
                .await;
        }
        host.note_told_view(&view);
        Ok(view)
    }

    /// The communities this actor is a member of, on every host: the home server's, those the
    /// space list names on other servers (their hosts are connected first), and those of any
    /// other connected host. A host that does not answer is left out here; it is reported
    /// ([`Event::HostUnavailable`], [`ChatClient::unavailable_hosts`]) and tried again until it
    /// does ([`Event::HostAvailable`]).
    ///
    /// # Errors
    ///
    /// If the home server's list, or the account's space list, cannot be read: without the
    /// latter it is not known which servers to ask.
    pub async fn list_communities(&self) -> ChatResult<Vec<Community>> {
        let page: Paged<Community> = self
            .inner
            .api
            .typed(Method::GET, "/communities", &[], None)
            .await?;
        let mut all = page.items;
        // So that no other server can claim them.
        all.retain(|c| self.inner.route_own(&c.id));
        let spaces = self.list_spaces().await?;
        let mut domains: std::collections::BTreeSet<String> = spaces
            .iter()
            .filter(|s| s.kind == "community" && s.host != self.registry.home_domain)
            .map(|s| s.host.clone())
            .collect();
        domains.extend(
            self.registry
                .all()
                .iter()
                .filter(|h| !h.home)
                .map(|h| h.host.clone()),
        );
        // All at once: each server that hangs would add to the wait of the next.
        let answers = futures_util::future::join_all(
            domains
                .iter()
                .map(|domain| self.registry.listed_communities(domain, &spaces)),
        )
        .await;
        for found in answers {
            for c in found.into_iter().flatten() {
                if !all.iter().any(|known| known.id == c.id) {
                    all.push(c);
                }
            }
        }
        Ok(all)
    }

    /// The other servers that did not answer at the last look and have not answered since.
    #[must_use]
    pub fn unavailable_hosts(&self) -> Vec<UnavailableHost> {
        self.registry.unavailable()
    }

    /// A community with the channels the caller can view. Connects its server when that is
    /// known (from the space list) and not connected yet.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn get_community(&self, id: &str) -> ChatResult<CommunityView> {
        let reached = self.registry.reach(id).await?;
        let host = reached.unwrap_or_else(|| Arc::clone(&self.inner));
        let mut view: CommunityView = host
            .api
            .typed(Method::GET, &api_path!("/communities/{}", id), &[], None)
            .await?;
        host.remember_view(&mut view)?;
        host.note_told_view(&view);
        Ok(view)
    }

    /// Changes name, description or icon. Fields that are `None` stay as they are.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn update_community(
        &self,
        id: &str,
        name: Option<&str>,
        description: Option<&str>,
    ) -> ChatResult<Community> {
        let host = self.on(id);
        let mut body = json!({});
        if let Some(n) = name {
            body["name"] = json!(n);
        }
        if let Some(d) = description {
            body["description"] = json!(d);
        }
        host.api
            .typed(
                Method::PATCH,
                &api_path!("/communities/{}", id),
                &[],
                Some(&body),
            )
            .await
    }

    /// Sets which servers may take part (needs `MANAGE_COMMUNITY`).
    ///
    /// # Errors
    ///
    /// On any API error, for example a policy that shuts out the owner's server.
    pub async fn set_community_federation_policy(
        &self,
        id: &str,
        policy: &FederationPolicy,
    ) -> ChatResult<Community> {
        let host = self.on(id);
        host.api
            .typed(
                Method::PATCH,
                &api_path!("/communities/{}", id),
                &[],
                Some(&json!({ "federation_policy": policy })),
            )
            .await
    }

    /// Deletes a community (owner only).
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn delete_community(&self, id: &str) -> ChatResult<()> {
        let host = self.on(id);
        host.api
            .call(Method::DELETE, &api_path!("/communities/{}", id), &[], None)
            .await?;
        self.registry.list_community(&host.host, id, false).await;
        Ok(())
    }

    /// Hands the community to another member (owner only).
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn transfer_ownership(&self, id: &str, fid: &str) -> ChatResult<Community> {
        let host = self.on(id);
        host.api
            .typed(
                Method::POST,
                &api_path!("/communities/{}/owner", id),
                &[],
                Some(&json!({ "fid": fid })),
            )
            .await
    }

    // ---- members -------------------------------------------------------------

    /// A page of members sorted by FID.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn list_members(
        &self,
        community_id: &str,
        after: Option<&str>,
        limit: Option<u32>,
    ) -> ChatResult<Paged<Member>> {
        let limit = limit.and_then(|l| usize::try_from(l).ok());
        let host = self.on(community_id);
        let page = host.member_page(community_id, after, limit).await?;
        host.tell_new(community_id, &page.items);
        Ok(page)
    }

    /// The members to show: the server's list (up to about 1000), and everybody else who can
    /// read the community's encrypted chats, whether the server names them or not. When that
    /// changes, one of the member events comes.
    ///
    /// # Errors
    ///
    /// On any API error of the list.
    pub async fn all_members(&self, community_id: &str) -> ChatResult<Vec<Member>> {
        self.on(community_id).all_members(community_id).await
    }

    /// Who can read the channel: the people with a device in the encryption group it names now,
    /// this account included, sorted, whatever the host's permissions say. `None` if that is
    /// not known: this device is not in the group, or the group is not the channel's. It may
    /// have changed after [`Event::KeysUpdated`], [`Event::GroupLeft`] and
    /// [`Event::ChannelUpdated`].
    pub async fn channel_readers(&self, channel_id: &str) -> Option<Vec<String>> {
        self.on(channel_id).channel_readers(channel_id).await
    }

    /// One member.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn get_member(&self, community_id: &str, fid: &str) -> ChatResult<Member> {
        let host = self.on(community_id);
        let member = host.member(community_id, fid).await?;
        host.tell_new(community_id, std::slice::from_ref(&member));
        Ok(member)
    }

    /// Changes a member's roles and/or nickname (`Some(None)` clears the nickname).
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn update_member(
        &self,
        community_id: &str,
        fid: &str,
        nick: Option<Option<&str>>,
        roles: Option<&[String]>,
    ) -> ChatResult<Member> {
        let host = self.on(community_id);
        let mut body = json!({});
        if let Some(n) = nick {
            body["nick"] = json!(n);
        }
        if let Some(r) = roles {
            body["roles"] = json!(r);
        }
        host.api
            .typed(
                Method::PATCH,
                &api_path!("/communities/{}/members/{}", community_id, fid),
                &[],
                Some(&body),
            )
            .await
    }

    /// Presents a persona in a community with a certificate the caller signed for it
    /// ([`crate::personas::community_cert`]). The host verifies it against the signing
    /// session's ID-Cert.
    ///
    /// # Errors
    ///
    /// `SIGNATURE_INVALID` for a certificate the host cannot verify, and other API errors.
    pub async fn set_member_persona(
        &self,
        community_id: &str,
        cert: &harmony_core::persona::PersonaCert,
    ) -> ChatResult<Member> {
        let host = self.on(community_id);
        let body = json_of(cert)?;
        host.api
            .typed(
                Method::PUT,
                &api_path!("/communities/{}/members/@me/persona", community_id),
                &[],
                Some(&body),
            )
            .await
    }

    /// Goes back to the root identity in a community.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn clear_member_persona(&self, community_id: &str) -> ChatResult<Member> {
        let host = self.on(community_id);
        host.api
            .typed(
                Method::DELETE,
                &api_path!("/communities/{}/members/@me/persona", community_id),
                &[],
                None,
            )
            .await
    }

    /// Kicks a member.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn kick_member(&self, community_id: &str, fid: &str) -> ChatResult<()> {
        let host = self.on(community_id);
        host.api
            .call(
                Method::DELETE,
                &api_path!("/communities/{}/members/{}", community_id, fid),
                &[],
                None,
            )
            .await?;
        Ok(())
    }

    /// Leaves a community.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn leave_community(&self, community_id: &str) -> ChatResult<()> {
        let host = self.on(community_id);
        let left = host
            .api
            .call(
                Method::DELETE,
                &api_path!("/communities/{}/members/@me", community_id),
                &[],
                None,
            )
            .await;
        // Not a member, or no such community: the entry in the list is all that is left.
        if let Err(err) = left
            && err.code() != Some(&ChatErrorCode::NotFound)
        {
            return Err(err);
        }
        self.registry
            .list_community(&host.host, community_id, false)
            .await;
        Ok(())
    }

    /// The bans of a community.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn list_bans(&self, community_id: &str) -> ChatResult<Vec<Ban>> {
        let host = self.on(community_id);
        let page: Paged<Ban> = host
            .api
            .typed(
                Method::GET,
                &api_path!("/communities/{}/bans", community_id),
                &[],
                None,
            )
            .await?;
        Ok(page.items)
    }

    /// Bans an actor.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn ban_member(
        &self,
        community_id: &str,
        fid: &str,
        reason: Option<&str>,
    ) -> ChatResult<Ban> {
        let host = self.on(community_id);
        host.api
            .typed(
                Method::PUT,
                &api_path!("/communities/{}/bans/{}", community_id, fid),
                &[],
                Some(&json!({ "reason": reason })),
            )
            .await
    }

    /// Lifts a ban.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn unban_member(&self, community_id: &str, fid: &str) -> ChatResult<()> {
        let host = self.on(community_id);
        host.api
            .call(
                Method::DELETE,
                &api_path!("/communities/{}/bans/{}", community_id, fid),
                &[],
                None,
            )
            .await?;
        Ok(())
    }

    // ---- channels and roles ------------------------------------------------------

    /// Creates a channel or category.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn create_channel(
        &self,
        community_id: &str,
        channel: &NewChannel,
    ) -> ChatResult<Channel> {
        let host = self.on(community_id);
        let c: Channel = host
            .api
            .typed(
                Method::POST,
                &api_path!("/communities/{}/channels", community_id),
                &[],
                Some(&json_of(channel)?),
            )
            .await?;
        host.remember(&c)?;
        Ok(host.with_lock(c))
    }

    /// Changes a channel; `patch` holds any of `name`, `topic`, `parent_id`, `overwrites`,
    /// `inherit_overwrites`.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn update_channel(&self, channel_id: &str, patch: &Value) -> ChatResult<Channel> {
        let host = self.on(channel_id);
        let c: Channel = host
            .api
            .typed(
                Method::PATCH,
                &api_path!("/channels/{}", channel_id),
                &[],
                Some(patch),
            )
            .await?;
        host.remember(&c)?;
        Ok(host.with_lock(c))
    }

    /// Sets the positions of some channels and categories, and the category of the channels
    /// (`None` takes a channel out of its category). Returns the channels the caller can see.
    ///
    /// # Errors
    ///
    /// On any API error, such as an unknown channel or a category inside a category.
    pub async fn reposition_channels(
        &self,
        community_id: &str,
        positions: &[(String, i32, Option<String>)],
    ) -> ChatResult<Vec<Channel>> {
        let host = self.on(community_id);
        let body: Vec<Value> = positions
            .iter()
            .map(|(id, position, parent)| {
                json!({ "id": id, "position": position, "parent_id": parent })
            })
            .collect();
        let mut page: Paged<Channel> = host
            .api
            .typed(
                Method::PUT,
                &api_path!("/communities/{}/channels/positions", community_id),
                &[],
                Some(&Value::Array(body)),
            )
            .await?;
        host.remember_all(&mut page.items);
        Ok(page.items.into_iter().map(|c| host.with_lock(c)).collect())
    }

    /// Deletes a channel.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn delete_channel(&self, channel_id: &str) -> ChatResult<()> {
        let host = self.on(channel_id);
        host.api
            .call(
                Method::DELETE,
                &api_path!("/channels/{}", channel_id),
                &[],
                None,
            )
            .await?;
        Ok(())
    }

    /// The roles of a community.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn list_roles(&self, community_id: &str) -> ChatResult<Vec<Role>> {
        let host = self.on(community_id);
        let page: Paged<Role> = host
            .api
            .typed(
                Method::GET,
                &api_path!("/communities/{}/roles", community_id),
                &[],
                None,
            )
            .await?;
        Ok(page.items)
    }

    /// Creates a role.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn create_role(&self, community_id: &str, role: &NewRole) -> ChatResult<Role> {
        let host = self.on(community_id);
        host.api
            .typed(
                Method::POST,
                &api_path!("/communities/{}/roles", community_id),
                &[],
                Some(&json_of(role)?),
            )
            .await
    }

    /// Changes a role (any Role field except `id` and `position`).
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn update_role(&self, role_id: &str, patch: &Value) -> ChatResult<Role> {
        let host = self.on(role_id);
        host.api
            .typed(
                Method::PATCH,
                &api_path!("/roles/{}", role_id),
                &[],
                Some(patch),
            )
            .await
    }

    /// Sets the positions of some roles (§5.5: 1 is the lowest; `@everyone` stays at 0). Every
    /// position must stay unique in the community. Returns all roles afterwards.
    ///
    /// # Errors
    ///
    /// On any API error, such as a role at or above the caller's own highest role.
    pub async fn reposition_roles(
        &self,
        community_id: &str,
        positions: &[(String, i32)],
    ) -> ChatResult<Vec<Role>> {
        let host = self.on(community_id);
        let body: Vec<Value> = positions
            .iter()
            .map(|(id, position)| json!({ "id": id, "position": position }))
            .collect();
        let page: Paged<Role> = host
            .api
            .typed(
                Method::PUT,
                &api_path!("/communities/{}/roles/positions", community_id),
                &[],
                Some(&Value::Array(body)),
            )
            .await?;
        Ok(page.items)
    }

    /// Deletes a role.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn delete_role(&self, role_id: &str) -> ChatResult<()> {
        let host = self.on(role_id);
        host.api
            .call(Method::DELETE, &api_path!("/roles/{}", role_id), &[], None)
            .await?;
        Ok(())
    }

    // ---- invites ---------------------------------------------------------------

    /// Creates an invite.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn create_invite(
        &self,
        community_id: &str,
        invite: &NewInvite,
    ) -> ChatResult<Invite> {
        let host = self.on(community_id);
        host.api
            .typed(
                Method::POST,
                &api_path!("/communities/{}/invites", community_id),
                &[],
                Some(&json_of(invite)?),
            )
            .await
    }

    /// The invites of a community.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn list_invites(&self, community_id: &str) -> ChatResult<Vec<Invite>> {
        let host = self.on(community_id);
        let page: Paged<Invite> = host
            .api
            .typed(
                Method::GET,
                &api_path!("/communities/{}/invites", community_id),
                &[],
                None,
            )
            .await?;
        Ok(page.items)
    }

    /// What an invite shows before joining.
    ///
    /// # Errors
    ///
    /// `INVITE_INVALID` or `NOT_FOUND`.
    pub async fn preview_invite(&self, code: &str) -> ChatResult<InvitePreview> {
        self.inner
            .api
            .typed(Method::GET, &api_path!("/invites/{}", code), &[], None)
            .await
    }

    /// Joins a community with an invite. The encryption groups follow by themselves: another
    /// member's device adds this one and the welcome arrives through the gateway.
    ///
    /// # Errors
    ///
    /// `INVITE_INVALID`, `BANNED` or any API error.
    pub async fn accept_invite(&self, code: &str) -> ChatResult<JoinedCommunity> {
        let joined: JoinedCommunity = self
            .inner
            .api
            .typed(
                Method::POST,
                &api_path!("/invites/{}/accept", code),
                &[],
                Some(&json!({})),
            )
            .await?;
        self.get_community(&joined.community.id).await?;
        Ok(joined)
    }

    /// What an invite of another host shows before joining. The host is not opened for it: the
    /// preview is fetched without credentials.
    ///
    /// # Errors
    ///
    /// If the host cannot be reached, `INVITE_INVALID` or `NOT_FOUND`.
    pub async fn preview_invite_on(&self, domain: &str, code: &str) -> ChatResult<InvitePreview> {
        self.registry
            .anonymous_get(domain, &api_path!("/invites/{}", code))
            .await
    }

    /// Joins a community of another host with an invite, connecting to the host first. The
    /// actor holds an FSAT there; the host adds this device to the encryption groups through
    /// the usual leases.
    ///
    /// # Errors
    ///
    /// If the host cannot be reached or refuses the invite.
    pub async fn accept_invite_on(&self, domain: &str, code: &str) -> ChatResult<JoinedCommunity> {
        let host = self.registry.host(domain).await?;
        let joined: JoinedCommunity = host
            .api
            .typed(
                Method::POST,
                &api_path!("/invites/{}/accept", code),
                &[],
                Some(&json!({})),
            )
            .await?;
        let mut view: CommunityView = host
            .api
            .typed(
                Method::GET,
                &api_path!("/communities/{}", joined.community.id),
                &[],
                None,
            )
            .await?;
        host.route_own(&view.community.id);
        host.remember_view(&mut view)?;
        if !host.home {
            self.registry
                .list_community(&host.host, &joined.community.id, true)
                .await;
        }
        Ok(joined)
    }

    /// Creates a personal invite link: whoever opens it can start a DM with this actor.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn create_dm_invite(&self, invite: &NewInvite) -> ChatResult<Invite> {
        self.inner
            .api
            .typed(Method::POST, "/me/invites", &[], Some(&json_of(invite)?))
            .await
    }

    /// This actor's personal invites that still work.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn list_dm_invites(&self) -> ChatResult<Vec<Invite>> {
        let page: Paged<Invite> = self
            .inner
            .api
            .typed(Method::GET, "/me/invites", &[], None)
            .await?;
        Ok(page.items)
    }

    /// Uses a personal invite of `domain` (this actor's own server or another one): the host
    /// checks and counts it, then the DM with the inviter is started through the usual DM flow
    /// (§3.3), which also works across servers. Returns the DM.
    ///
    /// # Errors
    ///
    /// `INVITE_INVALID` (also when the inviter blocked this actor), or any API error.
    pub async fn accept_dm_invite_on(&self, domain: &str, code: &str) -> ChatResult<Channel> {
        let host = if self.registry.canonical(domain) == self.registry.home_domain {
            self.inner.clone()
        } else {
            self.registry.host(domain).await?
        };
        let answer: Value = host
            .api
            .typed(
                Method::POST,
                &api_path!("/invites/{}/accept", code),
                &[],
                Some(&json!({})),
            )
            .await?;
        let inviter = answer["inviter"]
            .as_str()
            .ok_or_else(|| ChatError::protocol("the invite names no inviter"))?
            .to_owned();
        self.start_dm(&inviter).await
    }

    /// Revokes an invite.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn revoke_invite(&self, code: &str) -> ChatResult<()> {
        self.inner
            .api
            .call(Method::DELETE, &api_path!("/invites/{}", code), &[], None)
            .await?;
        Ok(())
    }

    // ---- DMs -------------------------------------------------------------------

    /// Starts a DM (one recipient) or group DM (several). Returns the existing DM if there is
    /// one. Everyone who is not in it yet gets a message request (§3.3.1) from this actor
    /// through their provider.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn create_dm(&self, recipients: &[&str], name: Option<&str>) -> ChatResult<Channel> {
        self.create_dm_with(recipients, name, None, None).await
    }

    /// Like [`ChatClient::create_dm`], optionally presenting a persona from the first moment
    /// (§2.11.5) and with a first message sealed into the requests (§4.3.8) and sent into the
    /// DM. The requests show the persona's name when there is one.
    ///
    /// # Errors
    ///
    /// [`ChatError::PeerUnavailable`] if somebody cannot be asked, and then nothing is made;
    /// else on any API error, also the first failed request (see [`ChatClient::create_group`]).
    pub async fn create_dm_with(
        &self,
        recipients: &[&str],
        name: Option<&str>,
        persona: Option<super::profiles::PersonaSigner<'_>>,
        first: Option<&str>,
    ) -> ChatResult<Channel> {
        let (c, failed) = self
            .create_and_ask(recipients, name, persona, first, false)
            .await?;
        if let Some((_, e)) = failed.into_iter().next() {
            return Err(e);
        }
        if let Some(text) = first {
            self.send_text(&c.id, text).await?;
        }
        Ok(c)
    }

    /// Starts a group DM, optionally presenting a persona from the first moment. Every
    /// recipient's provider is found before anything is made; a request that fails after that
    /// does not stop the others, and the group is returned with who was not asked. Somebody of
    /// this server who never signed in (or a name it does not have) cannot be asked.
    ///
    /// # Errors
    ///
    /// [`ChatError::PeerUnavailable`] if somebody cannot be asked, and then nothing is made;
    /// else on any API error.
    pub async fn create_group(
        &self,
        recipients: &[&str],
        name: Option<&str>,
        persona: Option<super::profiles::PersonaSigner<'_>>,
    ) -> ChatResult<NewGroup> {
        let (channel, failed) = self
            .create_and_ask(recipients, name, persona, None, true)
            .await?;
        Ok(NewGroup {
            channel,
            not_asked: failed.into_iter().map(|(fid, _)| fid).collect(),
        })
    }

    /// `POST /dms` without telling the recipients' providers.
    pub(crate) async fn create_dm_raw(
        &self,
        recipients: &[&str],
        name: Option<&str>,
    ) -> ChatResult<Channel> {
        let id = super::profiles::new_dm_id();
        let mut body = json!({ "recipients": recipients, "id": id });
        if let Some(n) = name {
            body["name"] = json!(n);
        }
        let c = self.post_dm(&body, &id).await?;
        self.inner.remember(&c)?;
        Ok(c)
    }

    /// Adds a participant to a group DM.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn add_dm_recipient(&self, channel_id: &str, fid: &str) -> ChatResult<Channel> {
        let host = self.on(channel_id);
        let channel: Channel = host
            .api
            .typed(
                Method::PUT,
                &api_path!("/dms/{}/recipients/{}", channel_id, fid),
                &[],
                None,
            )
            .await?;
        // Adding someone is a request for them (§3.3.1).
        if channel.pending().iter().any(|f| f == fid) {
            let mut only_them = channel.clone();
            only_them.pending_recipients = Some(vec![fid.to_owned()]);
            self.announce_pending(&only_them).await?;
        }
        Ok(channel)
    }

    /// Removes a participant from a group DM, or leaves it (own FID).
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn remove_dm_recipient(&self, channel_id: &str, fid: &str) -> ChatResult<()> {
        let host = self.on(channel_id);
        host.api
            .call(
                Method::DELETE,
                &api_path!("/dms/{}/recipients/{}", channel_id, fid),
                &[],
                None,
            )
            .await?;
        if fid == self.inner.me.fid {
            self.drop_request_texts(channel_id, |_| true).await;
        }
        Ok(())
    }

    /// How the people of a group DM changed, as this device saw it, the oldest first. The client
    /// notices this itself, so it is there also when the server says nothing about it: show it
    /// in the chat ([`Event::ParticipantsChanged`] says when there is something new).
    ///
    /// # Errors
    ///
    /// If the local store fails.
    pub async fn participant_changes(
        &self,
        channel_id: &str,
    ) -> ChatResult<Vec<harmony_e2ee::ParticipantChange>> {
        let host = self.on(channel_id);
        let engine = host.engine.lock().await;
        engine
            .participant_changes(&host.host, channel_id)
            .map_err(ChatError::crypto)
    }

    /// The device that keeps this one from sending in the channel or DM `channel_id`, and why:
    /// show it in the chat for as long as this answers ([`Event::DeviceRefused`] says when to
    /// ask). Sends nothing and asks no server.
    ///
    /// # Errors
    ///
    /// None yet.
    pub async fn held(&self, channel_id: &str) -> ChatResult<Option<harmony_e2ee::Held>> {
        Ok(self.on(channel_id).held(channel_id).await)
    }

    /// The actors this actor blocked (provider).
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn list_blocks(&self) -> ChatResult<Vec<String>> {
        Ok(blocked_fids(&self.inner.api.get("/me/blocks").await?))
    }

    /// Blocks an actor.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn block(&self, fid: &str) -> ChatResult<()> {
        self.inner
            .api
            .call(Method::PUT, &api_path!("/me/blocks/{}", fid), &[], None)
            .await?;
        self.drop_request_texts_from(fid).await;
        Ok(())
    }

    /// Unblocks an actor.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn unblock(&self, fid: &str) -> ChatResult<()> {
        self.inner
            .api
            .call(Method::DELETE, &api_path!("/me/blocks/{}", fid), &[], None)
            .await?;
        Ok(())
    }

    // ---- messages ----------------------------------------------------------------

    /// Lists messages, decrypted. Messages whose keys are still missing come back as
    /// `Pending`; the client asks other devices for the keys, and [`Event::KeysUpdated`]
    /// says when to list again.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn list_messages(
        &self,
        channel_id: &str,
        query: &MessageQuery,
    ) -> ChatResult<MessagePage> {
        let host = self.on(channel_id);
        let mut q = Vec::new();
        for (k, v) in [
            ("before", &query.before),
            ("after", &query.after),
            ("around", &query.around),
            ("thread_id", &query.thread_id),
        ] {
            if let Some(v) = v {
                q.push((k, v.clone()));
            }
        }
        if let Some(l) = query.limit {
            q.push(("limit", l.to_string()));
        }
        let page = host
            .api
            .call(
                Method::GET,
                &api_path!("/channels/{}/messages", channel_id),
                &q,
                None,
            )
            .await?;
        // Without its turn after a while: another page may wait for the server.
        let _turn = crate::rt::timeout(READING_TURN, host.reading.lock()).await;
        let mut items = Vec::new();
        let mut kept = Vec::new();
        let mut tried = Vec::new();
        let mut unread = Vec::new();
        let mut arrived = host.arrived();
        for raw in page["items"].as_array().into_iter().flatten() {
            if Inner::<S>::is_message_of(channel_id, raw) {
                let message = host.readable_in_page(raw, &mut tried).await?;
                kept.push(host.senders.of(&message));
                unread.push((raw, host.has_unread_edit(&message, raw)));
                items.push(message);
                host.pause_in_page().await;
            }
        }
        // What arrived meanwhile was reported to an application that does not have these
        // messages yet: read again, from what is here, the ones it may change, until nothing
        // arrives during that. After a break the certificates of the authors come one by one.
        for round in 1.. {
            let now = host.arrived();
            if now != arrived {
                arrived = now;
                for ((message, kept), (raw, unread)) in items.iter_mut().zip(&mut kept).zip(&unread)
                {
                    let offered = (raw.get("latest_edit"))
                        .and_then(|v| serde_json::from_value::<Envelope>(v.clone()).ok());
                    if *unread
                        || matches!(message.content, MessageContent::Pending(_))
                        || host.newer_than(&message.id, offered.as_ref()).is_some()
                    {
                        *message = host.message_from(raw).await?;
                        *kept = host.senders.of(message);
                        host.pause_in_page().await;
                    }
                }
            }
            // An answer may have come while the rest was read.
            host.refresh(items.iter_mut().zip(kept.iter().cloned()))
                .await;
            if query.thread_id.is_none() {
                self.drop_read_request_texts(channel_id, &items).await;
            }
            if host.arrived() == arrived {
                break;
            }
            if round == PAGE_ROUNDS {
                // The page must not keep the user waiting: the application looks again soon.
                let host = Arc::clone(&host);
                super::life::spawn(&self.inner.life, async move {
                    crate::rt::sleep(PAGE_LOOK_AGAIN).await;
                    host.emit(Event::KeysUpdated);
                });
                break;
            }
        }
        Ok(MessagePage {
            items,
            has_more_before: page["has_more_before"].as_bool().unwrap_or(false),
            has_more_after: page["has_more_after"].as_bool().unwrap_or(false),
        })
    }

    /// One message, decrypted.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn get_message(&self, channel_id: &str, message_id: &str) -> ChatResult<Message> {
        let host = self.on(channel_id);
        let raw = host
            .api
            .get(&api_path!(
                "/channels/{}/messages/{}",
                channel_id,
                message_id
            ))
            .await?;
        if raw["id"] != message_id || !Inner::<S>::is_message_of(channel_id, &raw) {
            return Err(ChatError::protocol(
                "the server answers with another message",
            ));
        }
        host.readable_message(&raw).await
    }

    /// Decrypts a raw envelope with this device's keys.
    pub async fn decrypt_envelope(&self, envelope: &Envelope) -> MessageContent {
        super::message::content_from(&self.inner.decrypt(envelope).await)
    }

    /// Posts `build`'s envelope, catching up and retrying while the group or epoch is not
    /// current (§4.10).
    pub(super) async fn post_signed(
        &self,
        channel_id: &str,
        method: Method,
        path: &str,
        build: impl FnMut(
            &mut E2eeEngine<S>,
            &B64,
            Option<&B64>,
            &ChannelGroup,
        ) -> Result<Envelope, E2eeError>,
    ) -> ChatResult<Value> {
        self.post_signed_with(channel_id, method, path, None, build)
            .await
    }

    /// Like [`ChatClient::post_signed`], with `extra` members added to the request body next to
    /// the envelope (a forum post's `name`, §5.17.1).
    #[allow(clippy::too_many_lines)]
    pub(super) async fn post_signed_with(
        &self,
        channel_id: &str,
        method: Method,
        path: &str,
        extra: Option<&Value>,
        mut build: impl FnMut(
            &mut E2eeEngine<S>,
            &B64,
            Option<&B64>,
            &ChannelGroup,
        ) -> Result<Envelope, E2eeError>,
    ) -> ChatResult<Value> {
        let host = self.on(channel_id);
        // What the user saw when they wrote this.
        let was_private = host.told_private(channel_id);
        let mut client_ref: Option<B64> = None;
        let mut held = 0;
        let mut misfits = 0;
        let mut waits: u64 = 0;
        // Refusals that only mean "not yet" do not count while this has not run out.
        let since = Instant::now();
        let sending = host.sends.begin();
        let mut tries: u64 = 0;
        while tries < 12 {
            tries += 1;
            sending.waits_for(sends::GROUP);
            let gid = host.channel_group(channel_id).await?;
            sending.waits_for(sends::KEYS);
            let built = match host.expected_group_and_lock(channel_id) {
                // Not for more people than it was written for. Whoever sends again knows.
                Some((_, false)) if was_private => {
                    // So that the next send goes through.
                    host.tell_channel_if_changed(channel_id);
                    return Err(ChatError::ChannelOpened);
                }
                Some((expected, _)) => {
                    let mut lock = std::pin::pin!(host.engine.lock());
                    let mut engine = if let Ok(engine) =
                        crate::rt::timeout(SLOW_SEND, lock.as_mut()).await
                    {
                        engine
                    } else {
                        tracing::warn!(
                            "a message has waited 10 seconds for the keys: something else holds them"
                        );
                        crate::rt::timeout(KEYS_PATIENCE, lock).await.map_err(|_| {
                            ChatError::Timeout("the keys of this device are in use".into())
                        })?
                    };
                    host.note_expected(&engine, &expected);
                    let r = build(&mut engine, &gid, client_ref.as_ref(), &expected);
                    // The message has used up its key: if that were forgotten, the next one would
                    // use the same, and nobody could read it.
                    r.map(|envelope| (envelope, Inner::save_for_good(&engine)))
                }
                None => Err(E2eeError::GroupMismatch),
            };
            let envelope = match built {
                Ok((envelope, saved)) => {
                    sending.waits_for(sends::STORE);
                    saved.await?;
                    envelope
                }
                Err(
                    err @ (E2eeError::NotMember | E2eeError::UnknownGroup | E2eeError::KeyMissing),
                ) => {
                    sending.waits_for(match err {
                        E2eeError::NotMember => "NotMember",
                        E2eeError::UnknownGroup => "UnknownGroup",
                        _ => "KeyMissing",
                    });
                    // Not in the group yet: the welcome is on its way. On a slow server or phone
                    // that takes a while.
                    if since.elapsed() < SEND_PATIENCE {
                        tries -= 1;
                    }
                    crate::rt::sleep(Duration::from_millis(200)).await;
                    continue;
                }
                // The channel's permissions and its group change one after the other. If they do
                // not come to fit, the host names a group that is not the channel's.
                Err(E2eeError::GroupMismatch) if misfits < GROUP_NEWS_TRIES => {
                    sending.waits_for("GroupMismatch");
                    misfits += 1;
                    tries -= 1;
                    host.group_news().await;
                    if refresh_due(misfits) {
                        host.refresh_channel(channel_id).await?;
                    }
                    continue;
                }
                Err(E2eeError::GroupMismatch) => {
                    return Err(ChatError::protocol(
                        "the server names an encryption group that does not belong to this channel",
                    ));
                }
                // A device without approval is in the group. Usually it is on its way out (its
                // user started fresh), so this waits a few seconds before it gives up. The same
                // for a member that is still to be looked at again.
                // Whoever left the community gets a little longer: then the user is told.
                Err(err @ (E2eeError::NotApproved(_) | E2eeError::CertPending)) => {
                    sending.waits_for(if matches!(err, E2eeError::CertPending) {
                        "CertPending"
                    } else {
                        "NotApproved"
                    });
                    if held >= 25 && host.quiet_for(&gid).await.is_none() {
                        return Err(err.into());
                    }
                    host.ask_now(None).await;
                    if held == 0 {
                        host.settle_soon(gid.clone(), None);
                    }
                    // The server may see it differently by now (asked every few seconds at
                    // most, however many messages wait).
                    if held % 5 == 0
                        && let Err(err) = host.look_up_members(&gid, true).await
                    {
                        tracing::debug!(%err, "cannot ask again who is in the community");
                    }
                    held += 1;
                    tries -= 1;
                    crate::rt::sleep(Duration::from_millis(200)).await;
                    continue;
                }
                // Somebody is in the group the server has not named as a member yet.
                Err(E2eeError::MembersUnknown) => {
                    host.look_up_members(&gid, false).await?;
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            client_ref = Some(envelope.client_ref.clone());
            let mut body =
                serde_json::to_value(&envelope).map_err(|e| ChatError::protocol(e.to_string()))?;
            if let (Some(Value::Object(add)), Value::Object(base)) = (extra, &mut body) {
                base.extend(add.clone());
            }
            sending.waits_for(sends::POST);
            match host.api.call(method.clone(), path, &[], Some(&body)).await {
                Ok(v) => return Ok(v),
                Err(ChatError::Api {
                    code:
                        code @ (ChatErrorCode::StaleEpoch
                        | ChatErrorCode::GroupPending
                        | ChatErrorCode::NotEntitled
                        | ChatErrorCode::CertUnverifiable),
                    details,
                    ..
                }) => {
                    if let Some(g) = details["group_id"].as_str() {
                        host.set_group(channel_id, g);
                    }
                    sending.waits_for(sends::COMMITS);
                    host.catch_up(&envelope.group_id).await?;
                    // The group is being changed, and whoever is to do that may be slow,
                    // however fast this device is. The other refusals get 12 tries.
                    if matches!(
                        code,
                        ChatErrorCode::StaleEpoch | ChatErrorCode::GroupPending
                    ) && since.elapsed() < SEND_PATIENCE
                    {
                        tries -= 1;
                    }
                    // Longer each time, about 11 s for the first 12.
                    waits = (waits + 1).min(12);
                    crate::rt::sleep(Duration::from_millis(150 * waits)).await;
                }
                Err(e) => return Err(e),
            }
        }
        Err(ChatError::Timeout(
            "the message could not be sent in the current epoch".into(),
        ))
    }

    /// Sends a message: encrypts and signs it and posts it, retrying across epoch changes.
    ///
    /// # Errors
    ///
    /// On API or encryption errors. [`ChatError::ChannelOpened`] if the channel was private and
    /// turned public meanwhile: nothing was sent.
    pub async fn send_message(
        &self,
        channel_id: &str,
        draft: &MessageDraft,
    ) -> ChatResult<Message> {
        self.ask_again_if_owed(channel_id, &draft.text).await?;
        self.send_message_in(channel_id, &SendTarget::Channel, draft)
            .await
            .map(|(m, _)| m)
    }

    /// Builds, signs and posts a message into the channel, or into one of its threads.
    /// A forum post answers with its thread as well.
    pub(super) async fn send_message_in(
        &self,
        channel_id: &str,
        target: &SendTarget<'_>,
        draft: &MessageDraft,
    ) -> ChatResult<(Message, Value)> {
        let host = self.on(channel_id);
        let (path, extra) = match target {
            SendTarget::Channel => (api_path!("/channels/{}/messages", channel_id), None),
            SendTarget::Thread(t) => (
                api_path!("/channels/{}/messages?thread_id={}", channel_id, t),
                None,
            ),
            SendTarget::Post {
                name,
                auto_archive_minutes,
            } => (
                api_path!("/channels/{}/threads", channel_id),
                Some(json!({ "name": name, "auto_archive_minutes": auto_archive_minutes })),
            ),
        };
        let body = json!({
            "text": draft.text, "format": "markdown", "reply_to": draft.reply_to,
            "attachments": draft.attachments, "embeds": [], "silent": draft.silent,
            "mentions": draft.mentions,
        });
        let mut body = body;
        if let Some(sticker) = &draft.sticker {
            body["sticker"] = json!(sticker);
        }
        if let Some(command) = &draft.command {
            body["command"] = json!(command);
        }
        let pictures = self
            .pictures_for(channel_id, &draft.text, &draft.attachments, None)
            .await?;
        if !pictures.expressions.is_empty() {
            body["expressions"] = json!(pictures.expressions);
        }
        let hints = (!draft.silent).then(|| MentionHints {
            users: draft.mentions.users.clone(),
            roles: draft.mentions.roles.clone(),
            everyone: draft.mentions.everyone,
        });
        let mut ids: Vec<String> = draft.attachments.iter().map(|a| a.id.clone()).collect();
        ids.extend(pictures.attachment_ids);
        let named = match &draft.client_ref {
            Some(name) => Some(
                B64::decode(name)
                    .filter(|bytes| bytes.len() == 16)
                    .map(B64)
                    .ok_or_else(|| ChatError::protocol("client_ref: 16 bytes in base64url"))?,
            ),
            None => None,
        };
        let raw = self
            .post_signed_with(
                channel_id,
                Method::POST,
                &path,
                extra.as_ref(),
                |engine, gid, cref, expected| {
                    let mut d = EnvelopeDraft::message(channel_id, gid, body.clone());
                    d.mention_hints.clone_from(&hints);
                    d.attachment_ids.clone_from(&ids);
                    d.client_ref = cref.cloned().or_else(|| named.clone());
                    engine.encrypt(d, expected)
                },
            )
            .await?;
        // A forum post answers `{ "thread", "message" }`.
        let message = raw.get("message").filter(|m| !m.is_null()).unwrap_or(&raw);
        let mut message = host.message_from(message).await?;
        message.dropped_pictures = pictures.dropped;
        Ok((message, raw["thread"].clone()))
    }

    /// Sends a plain text message.
    ///
    /// # Errors
    ///
    /// As [`ChatClient::send_message`].
    pub async fn send_text(&self, channel_id: &str, text: &str) -> ChatResult<Message> {
        self.send_message(channel_id, &MessageDraft::text(text))
            .await
    }

    /// Edits one of this actor's messages. Returns the ids of the emoji from outside the
    /// community whose picture was not sent along.
    ///
    /// # Errors
    ///
    /// On API or encryption errors.
    pub async fn edit_message(
        &self,
        channel_id: &str,
        message_id: &str,
        text: &str,
    ) -> ChatResult<Vec<String>> {
        let mut body = json!({ "text": text, "embeds": [], "mentions": { "users": [], "roles": [], "everyone": false }, "kept_attachments": [] });
        let pictures = self
            .pictures_for(channel_id, text, &[], Some(message_id))
            .await?;
        if !pictures.expressions.is_empty() {
            body["expressions"] = json!(pictures.expressions);
        }
        // An older edit than the last one does not count, and that one may be from a device whose
        // clock is ahead of this one's.
        let last = (self.on(channel_id).newer_than(message_id, None)).map_or(0, |e| e.client_ts);
        self.post_signed(
            channel_id,
            Method::POST,
            &api_path!("/channels/{}/messages/{}/edits", channel_id, message_id),
            |engine, gid, cref, expected| {
                engine.encrypt_after(
                    EnvelopeDraft {
                        channel_id: channel_id.to_owned(),
                        group_id: gid.clone(),
                        kind: EnvelopeKind::Edit,
                        target_id: Some(message_id.to_owned()),
                        body: body.clone(),
                        attachment_ids: pictures.attachment_ids.clone(),
                        mention_hints: None,
                        reaction_tag: None,
                        client_ref: cref.cloned(),
                    },
                    expected,
                    last,
                )
            },
        )
        .await?;
        Ok(pictures.dropped)
    }

    /// Deletes a message (own, or any with `MANAGE_MESSAGES`).
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn delete_message(&self, channel_id: &str, message_id: &str) -> ChatResult<()> {
        let host = self.on(channel_id);
        host.api
            .call(
                Method::DELETE,
                &api_path!("/channels/{}/messages/{}", channel_id, message_id),
                &[],
                None,
            )
            .await?;
        Ok(())
    }

    /// Reacts to a message with an emoji: Unicode, or `<:name:id>` for a custom one. One from
    /// outside the channel's community gets its picture sent along (§2.16.6). Returns its id if
    /// that could not be done: readers see `:name:`. To join a reaction that is there, use
    /// [`Self::join_reaction`].
    ///
    /// # Errors
    ///
    /// On API or encryption errors, e.g. when the message's key is missing.
    pub async fn add_reaction(
        &self,
        channel_id: &str,
        message_id: &str,
        emoji: &str,
    ) -> ChatResult<Vec<String>> {
        let raw = self.raw_message(channel_id, message_id).await?;
        let (emoji, dropped) = self.chosen_reaction(channel_id, &raw, emoji).await?;
        self.react_with(channel_id, message_id, raw, &emoji).await?;
        Ok(dropped)
    }

    /// Reacts to a message as others did: with the reaction `tag`
    /// ([`crate::chat::Reaction::tag`]). This account need not have its emoji. This is how to
    /// join any reaction.
    ///
    /// # Errors
    ///
    /// As [`Self::add_reaction`]; also if the reaction is gone or cannot be read, or if none of
    /// its pictures opens and this account cannot upload the same one.
    pub async fn join_reaction(
        &self,
        channel_id: &str,
        message_id: &str,
        tag: &str,
    ) -> ChatResult<()> {
        let raw = self.raw_message(channel_id, message_id).await?;
        let there = self.on(channel_id).message_from(&raw).await?.reactions;
        let joined = there.into_iter().find(|r| r.tag == tag);
        let Some((token, pictures)) = joined.and_then(|r| Some((r.emoji?, r.pictures))) else {
            return Err(ChatError::protocol("there is no such reaction to join"));
        };
        let mut emoji = Emoji::parse(&token);
        if let Emoji::Custom(custom) = &mut emoji
            && let Some(wanted) = pictures.first()
        {
            custom.picture = self.first_opening(channel_id, &pictures).await;
            if custom.picture.is_none() {
                custom.picture = self
                    .same_picture(channel_id, &custom.id, &wanted.digest)
                    .await;
            }
            if custom.picture.is_none() {
                return Err(ChatError::protocol(
                    "the reaction's picture cannot be opened",
                ));
            }
        }
        // What is sent must be that reaction, not another with the same look.
        let target: Envelope =
            serde_json::from_value(raw.clone()).map_err(|e| ChatError::protocol(e.to_string()))?;
        let host = self.on(channel_id);
        let computed = host.engine.lock().await.reaction_tag(&target, &emoji)?;
        if B64::encode(&computed) != tag {
            return Err(ChatError::protocol("there is no such reaction to join"));
        }
        self.react_with(channel_id, message_id, raw, &emoji).await
    }

    async fn react_with(
        &self,
        channel_id: &str,
        message_id: &str,
        raw: Value,
        emoji: &Emoji,
    ) -> ChatResult<()> {
        let target: Envelope =
            serde_json::from_value(raw).map_err(|e| ChatError::protocol(e.to_string()))?;
        self.post_signed(
            channel_id,
            Method::PUT,
            &api_path!("/channels/{}/messages/{}/reactions", channel_id, message_id),
            |engine, gid, _, expected| engine.react(gid, &target, emoji, expected),
        )
        .await?;
        Ok(())
    }

    /// A message as the host has it.
    async fn raw_message(&self, channel_id: &str, message_id: &str) -> ChatResult<Value> {
        let path = api_path!("/channels/{}/messages/{}", channel_id, message_id);
        self.on(channel_id).api.get(&path).await
    }

    /// Who reacted with the reaction `tag` (from [`crate::chat::Reaction::tag`]): the actors'
    /// FIDs, sorted, at most 1000.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn list_reactors(
        &self,
        channel_id: &str,
        message_id: &str,
        tag: &str,
    ) -> ChatResult<Vec<String>> {
        let host = self.on(channel_id);
        let path = api_path!(
            "/channels/{}/messages/{}/reactions/{}",
            channel_id,
            message_id,
            tag
        );
        let mut out: Vec<String> = Vec::new();
        let mut after: Option<String> = None;
        while out.len() < 1000 {
            let query: Vec<(&str, String)> = after
                .iter()
                .map(|a| ("after", a.clone()))
                .chain([("limit", "100".to_owned())])
                .collect();
            let page = host.api.call(Method::GET, &path, &query, None).await?;
            out.extend(
                page["items"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|i| i["fid"].as_str().map(str::to_owned)),
            );
            match page["next"].as_str() {
                Some(next) => after = Some(next.to_owned()),
                None => break,
            }
        }
        Ok(out)
    }

    /// Removes this actor's reaction, named by its emoji as in [`Self::add_reaction`].
    /// [`Self::leave_reaction`] is exact where two reactions have the same emoji.
    ///
    /// # Errors
    ///
    /// On API or encryption errors.
    pub async fn remove_reaction(
        &self,
        channel_id: &str,
        message_id: &str,
        emoji: &str,
    ) -> ChatResult<()> {
        let raw = self.raw_message(channel_id, message_id).await?;
        let emoji = Emoji::parse(emoji);
        // One with a picture has another tag than its text form says.
        if let Emoji::Custom(custom) = &emoji {
            let there = self.reactions_with(channel_id, &raw, &custom.id).await?;
            if let Some(mine) = there.into_iter().find(|r| r.me) {
                return self.leave_reaction(channel_id, message_id, &mine.tag).await;
            }
        }
        let host = self.on(channel_id);
        let target: Envelope =
            serde_json::from_value(raw).map_err(|e| ChatError::protocol(e.to_string()))?;
        let tag = host.engine.lock().await.reaction_tag(&target, &emoji)?;
        self.leave_reaction(channel_id, message_id, &B64::encode(&tag))
            .await
    }

    /// Removes this actor's reaction `tag` ([`crate::chat::Reaction::tag`]).
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn leave_reaction(
        &self,
        channel_id: &str,
        message_id: &str,
        tag: &str,
    ) -> ChatResult<()> {
        let path = api_path!(
            "/channels/{}/messages/{}/reactions/{}/@me",
            channel_id,
            message_id,
            tag
        );
        let host = self.on(channel_id);
        host.api.call(Method::DELETE, &path, &[], None).await?;
        Ok(())
    }

    // ---- attachments ---------------------------------------------------------------

    /// What the server that hosts `channel_id` takes, which may differ from what the home server
    /// does. While that is not known (no `ready` from it yet, or nobody knows where the channel
    /// is) the ceiling, so that the server decides.
    #[must_use]
    pub fn limits(&self, channel_id: &str) -> Limits {
        let attachment_bytes = self
            .registry
            .for_id(channel_id)
            .map_or(Limits::CEILING, |host| {
                host.attachment_bytes.load(Ordering::Relaxed)
            });
        Limits { attachment_bytes }
    }

    /// Encrypts and uploads a file; put the result into a [`MessageDraft`].
    ///
    /// # Errors
    ///
    /// On API or encryption errors.
    pub async fn upload_attachment(
        &self,
        channel_id: &str,
        name: &str,
        mime: &str,
        data: &[u8],
    ) -> ChatResult<AttachmentRef> {
        let (id, file) = self.upload_blob(channel_id, data).await?;
        Ok(AttachmentRef {
            id,
            name: name.to_owned(),
            mime: mime.to_owned(),
            size: data.len() as u64,
            file,
            width: None,
            height: None,
            duration_ms: None,
            spoiler: false,
            thumbnail: None,
        })
    }

    /// Encrypts and uploads `data`: the attachment's ID and its key.
    pub(super) async fn upload_blob(
        &self,
        channel_id: &str,
        data: &[u8],
    ) -> ChatResult<(String, FileKey)> {
        let host = self.on(channel_id);
        let (file, blob) = host.engine.lock().await.encrypt_attachment(data)?;
        let slot = host
            .api
            .post(
                &api_path!("/channels/{}/attachments", channel_id),
                &json!({ "size": blob.len(), "sha256": file.sha256 }),
            )
            .await?;
        let id = slot["id"]
            .as_str()
            .ok_or_else(|| ChatError::protocol("attachment id"))?
            .to_owned();
        host.api
            .put_bytes(&api_path!("/attachments/{}/content", id), blob)
            .await?;
        Ok((id, file))
    }

    /// Downloads and decrypts an attachment of a message in `channel_id`, from the server that
    /// hosts the channel (where [`Self::upload_attachment`] put it).
    ///
    /// # Errors
    ///
    /// On API errors, or if the blob does not match its digest.
    pub async fn download_attachment(
        &self,
        channel_id: &str,
        attachment: &AttachmentRef,
    ) -> ChatResult<Vec<u8>> {
        let blob = self
            .on(channel_id)
            .api
            .get_bytes(&api_path!("/attachments/{}/content", attachment.id))
            .await?;
        let mut dec = FileDecryptor::new(&attachment.file)?;
        let mut out = dec.update(&blob)?;
        out.extend(dec.finish()?);
        Ok(out)
    }

    // ---- typing, presence, read state --------------------------------------------

    /// Tells the channel this actor is typing.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn typing(&self, channel_id: &str) -> ChatResult<()> {
        let host = self.on(channel_id);
        host.api
            .call(
                Method::POST,
                &api_path!("/channels/{}/typing", channel_id),
                &[],
                None,
            )
            .await?;
        Ok(())
    }

    /// Sets the status on every host: `online`, `idle`, `dnd` or `invisible`. A connection has
    /// none until it is told (spec §2.10), so the client sends this one after every `ready`
    /// and resume, also to hosts connected later.
    pub fn set_presence(&self, status: &str) {
        // Held while sending, so that a `ready` cannot send the old one afterwards.
        let mut wished = self
            .registry
            .status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        status.clone_into(&mut wished);
        for host in self.registry.all() {
            send_status(&host.gateway, status);
        }
    }

    /// Focuses a community to receive its typing and presence events (`None` = none). The
    /// client remembers it and sends it again after every `ready` and resume.
    ///
    /// Only the server that hosts the community hears of it; every other server is told no
    /// community is focused (it does not know the community and would answer "not found").
    pub fn focus(&self, community_id: Option<&str>) {
        // Held while sending, so that a `ready` cannot send the old one afterwards.
        let mut wished = self
            .registry
            .focus
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *wished = community_id.map(str::to_owned);
        let owner = community_id.and_then(|id| self.registry.for_id(id));
        for host in self.registry.all() {
            let theirs = owner.as_ref().is_none_or(|owner| Arc::ptr_eq(&host, owner));
            send_focus(&host.gateway, community_id.filter(|_| theirs));
        }
    }

    /// The read states of all channels on every host. A remote host that cannot be reached is
    /// skipped.
    ///
    /// # Errors
    ///
    /// If the home server's states cannot be read.
    pub async fn list_read_states(&self) -> ChatResult<Vec<ReadState>> {
        let mut all = Vec::new();
        for host in self.registry.all() {
            let page: Result<Paged<ReadState>, _> = host
                .api
                .typed(Method::GET, "/me/read-states", &[], None)
                .await;
            // One host being down must not hide the others' states; the home one is required.
            match page {
                Ok(page) => all.extend(page.items),
                Err(e) if host.home => return Err(e),
                Err(_) => {}
            }
        }
        Ok(all)
    }

    /// Marks a channel read up to a message.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn mark_read(&self, channel_id: &str, message_id: &str) -> ChatResult<ReadState> {
        let host = self.on(channel_id);
        host.api
            .typed(
                Method::PUT,
                &api_path!("/channels/{}/read", channel_id),
                &[],
                Some(&json!({ "message_id": message_id })),
            )
            .await
    }

    /// The read positions of other actors in a channel (§2.10.1, v0.2), newest first. Reads
    /// pages until `max` positions are collected or the host has no more; the host never
    /// returns actors who turned receipts off. Includes this actor's own, if shared.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn read_positions(
        &self,
        channel_id: &str,
        max: usize,
    ) -> ChatResult<Vec<ReadPosition>> {
        let host = self.on(channel_id);
        let mut out: Vec<ReadPosition> = Vec::new();
        let mut after: Option<String> = None;
        while out.len() < max {
            let mut query = vec![("limit", "100".to_owned())];
            if let Some(cursor) = &after {
                query.push(("after", cursor.clone()));
            }
            let page: Paged<ReadPosition> = host
                .api
                .typed(
                    Method::GET,
                    &api_path!("/channels/{}/read-positions", channel_id),
                    &query,
                    None,
                )
                .await?;
            out.extend(page.items);
            match page.next {
                Some(Value::String(next)) => after = Some(next),
                _ => break,
            }
        }
        out.truncate(max);
        Ok(out)
    }

    /// This actor's read receipt settings on its home server.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn read_receipt_prefs(&self) -> ChatResult<ReadReceiptPrefs> {
        self.inner
            .api
            .typed(Method::GET, "/me/read-receipts", &[], None)
            .await
    }

    /// Turns sharing of this actor's read positions on or off. Every host enforces it for what
    /// it hosts, so this is sent to every host the client uses. Returns the home server's
    /// settings.
    ///
    /// # Errors
    ///
    /// On any API error of the home server (other hosts that fail are skipped).
    pub async fn set_read_receipts(&self, send: bool) -> ChatResult<ReadReceiptPrefs> {
        let body = json!({ "send": send });
        for host in self.registry.all() {
            if !Arc::ptr_eq(&host, &self.inner) {
                let _: ChatResult<ReadReceiptPrefs> = host
                    .api
                    .typed(Method::PUT, "/me/read-receipts", &[], Some(&body))
                    .await;
            }
        }
        self.inner
            .api
            .typed(Method::PUT, "/me/read-receipts", &[], Some(&body))
            .await
    }

    /// Overrides the sharing of this actor's read positions in one DM (`None` removes the
    /// override). Returns the settings of the DM's host.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn set_dm_read_receipts(
        &self,
        dm_id: &str,
        send: Option<bool>,
    ) -> ChatResult<ReadReceiptPrefs> {
        self.on(dm_id)
            .api
            .typed(
                Method::PUT,
                &api_path!("/dms/{}/read-receipts", dm_id),
                &[],
                Some(&json!({ "send": send })),
            )
            .await
    }

    // ---- profile and spaces ----------------------------------------------------------

    /// A profile from the server of `fid`, checked against the actor's certificates
    /// ([`Profile::state`], spec §2.11.7). It waits a few seconds for them at most.
    ///
    /// # Errors
    ///
    /// `NOT_FOUND` for unknown actors.
    pub async fn get_profile(&self, fid: &str) -> ChatResult<Profile> {
        let profile = self
            .provider_api(fid)
            .await?
            .typed(
                Method::GET,
                &api_path!("/actors/{}/profile", fid),
                &[],
                None,
            )
            .await?;
        Ok(self.inner.check_profile(fid, profile).await)
    }

    /// The API of the server that provides `fid`: a profile and its public images live on the
    /// actor's provider, which may be another server (`domain` or `domain:port`, core §3.1).
    pub(super) async fn provider_api(&self, fid: &str) -> ChatResult<Api> {
        let host = fid.rsplit_once('@').map_or("", |(_, h)| h);
        Ok(if host.is_empty() || host == self.inner.host {
            self.inner.api.clone()
        } else {
            self.registry.host(host).await?.api.clone()
        })
    }

    /// Changes this actor's display name (`Some(None)` clears it).
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn update_profile(&self, display_name: Option<Option<&str>>) -> ChatResult<Profile> {
        self.edit_profile(super::ProfileEdit {
            display_name: display_name.map(|n| n.map(str::to_owned)),
            ..Default::default()
        })
        .await
    }

    /// The space list (§5.2).
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn list_spaces(&self) -> ChatResult<Vec<Space>> {
        let mut page: Paged<Space> = self
            .inner
            .api
            .typed(Method::GET, "/me/spaces", &[], None)
            .await?;
        self.registry.name_spaces(&mut page.items);
        self.registry.route_spaces(&page.items);
        Ok(page.items)
    }

    /// Removes a space. Removing a folder dissolves it: its communities stay in the list.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn delete_space(&self, key: &str) -> ChatResult<()> {
        self.inner
            .api
            .call(Method::DELETE, &api_path!("/me/spaces/{}", key), &[], None)
            .await
            .map(|_| ())
    }

    /// Adds or replaces a space.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn put_space(&self, space: &Space) -> ChatResult<Space> {
        let mut space = space.clone();
        // An entry written by the web address keeps it: its key names it.
        if let Some((host, _)) = space.key.split_once('/')
            && host != space.host
            && self.registry.canonical(host) == space.host
        {
            space.host = host.to_owned();
        }
        self.inner
            .api
            .typed(
                Method::PUT,
                &api_path!("/me/spaces/{}", space.key),
                &[],
                Some(&json_of(&space)?),
            )
            .await
    }

    /// Retires one of this actor's devices on this server (§5.10.6).
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn retire_device(&self, session_id: &str) -> ChatResult<()> {
        self.inner
            .api
            .call(
                Method::POST,
                &api_path!("/me/devices/{}/retire", session_id),
                &[],
                None,
            )
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod config_tests {
    use super::ChatClientConfig;

    #[test]
    fn the_home_host_carries_the_port_of_an_https_address_like_the_fids_do() {
        let host = |url| ChatClientConfig::new(url).unwrap().host;
        assert_eq!(host("https://a.localhost:8443"), "a.localhost:8443");
        assert_eq!(host("https://chat.example.org"), "chat.example.org");
        assert_eq!(host("http://localhost:8080"), "localhost");
    }
}
