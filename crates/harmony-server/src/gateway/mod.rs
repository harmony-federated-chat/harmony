// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The polyproto gateway: the WebSocket endpoint of core §5.3 and §10.
//!
//! [`gateway_router`] serves the endpoint. [`GatewayHub`] is how the rest of
//! the server pushes events to service channels and to single sessions.
//! Authentication ([`SessionAuthenticator`]) and service channel permissions
//! ([`ServicePolicy`]) are traits, so the real token validation plugs in
//! without changes here.
//!
//! Continuity mode changes (core §10.7.10, §11.3) are sent through the [`Greeter`] (on identify
//! and resume) and the hub (on transitions); see `federation::continuity`. Not implemented
//! yet: the handling of client-sent actor certificate invalidations.

mod auth;
mod conn;
mod hub;
mod store;
mod timing;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::{
    Router,
    extract::{FromRequestParts, Request},
    extract::{State, WebSocketUpgrade},
    http::StatusCode,
    response::IntoResponse,
    response::Response,
    routing::get,
};
use harmony_core::gateway::CloseCode;

use crate::capabilities::{CORE_BASE_PATH, Capabilities, Endpoint};

pub use auth::{
    AuthError, AuthenticatedSession, BoxFuture, Greeter, Handled, RejectAll, ServiceHooks,
    ServicePolicy, SessionAuthenticator, SessionKey, Silent, StaticServices,
};
pub use hub::{GatewayHub, service_event};
pub use store::{InMemoryReplayStore, ReplayGap, ReplayStore, Sequenced};
pub use timing::{HeartbeatAction, HeartbeatTracker, RateLimiter};

/// Path of the gateway endpoint. The spec (core §5.3, §10) names no path, so it
/// lives under the core base path (see docs/spec-notes.md).
pub const GATEWAY_PATH: &str = "/.p2/core/v1/gateway";

/// Tunable gateway behaviour.
#[derive(Debug, Clone)]
pub struct GatewayConfig {
    /// Interval clients are told to heartbeat at (core §10.2 recommends 30 to 60 s).
    pub heartbeat_interval: Duration,
    /// Extra time a heartbeat may take to arrive.
    pub heartbeat_grace: Duration,
    /// Time a client has to answer a heartbeat request.
    pub heartbeat_request_timeout: Duration,
    /// Time a new connection has to identify.
    pub identify_timeout: Duration,
    /// How long a disconnected session stays resumable (core §10.4: two minutes).
    pub resume_window: Duration,
    /// Unacknowledged events kept per session for replay.
    pub replay_buffer_events: usize,
    /// The bytes (as JSON) those events may take per session, and the events queued for a
    /// connection that does not read.
    pub replay_buffer_bytes: usize,
    /// Messages a client may send per `rate_limit_window`.
    pub rate_limit_messages: u32,
    /// The window of the message rate limit.
    pub rate_limit_window: Duration,
    /// How long one message may take to send before the connection is given up.
    pub send_timeout: Duration,
    /// Connections one client address may have open that have not identified yet.
    pub max_unidentified_per_address: usize,
    /// Reverse proxies in front of the server, to tell client addresses apart.
    pub trusted_proxy_hops: usize,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            heartbeat_interval: Duration::from_secs(45),
            heartbeat_grace: Duration::from_secs(10),
            heartbeat_request_timeout: Duration::from_secs(10),
            identify_timeout: Duration::from_secs(15),
            resume_window: Duration::from_secs(120),
            replay_buffer_events: 1024,
            replay_buffer_bytes: 8 * 1024 * 1024,
            rate_limit_messages: 120,
            rate_limit_window: Duration::from_secs(60),
            send_timeout: Duration::from_secs(30),
            max_unidentified_per_address: 64,
            trusted_proxy_hops: 0,
        }
    }
}

struct StateInner {
    config: GatewayConfig,
    hub: GatewayHub,
    authenticator: Arc<dyn SessionAuthenticator>,
    policy: Arc<dyn ServicePolicy>,
    hooks: std::sync::RwLock<Vec<Arc<dyn ServiceHooks>>>,
    greeter: Arc<dyn Greeter>,
    sweeper_started: AtomicBool,
    unidentified: Unidentified,
    warned_shared_address: Arc<std::sync::atomic::AtomicBool>,
}

/// How many connections each client address has open that have not identified yet.
type Unidentified = Arc<Mutex<HashMap<String, usize>>>;

/// One such connection; dropping it gives the place back.
struct Slot {
    open: Unidentified,
    address: String,
    /// How many the address held with this one.
    held: usize,
}

impl Slot {
    fn take(open: &Unidentified, address: String, max: usize) -> Option<Self> {
        let mut counts = open.lock().unwrap_or_else(PoisonError::into_inner);
        let count = counts.entry(address.clone()).or_default();
        if *count >= max {
            return None;
        }
        *count += 1;
        let held = *count;
        Some(Self {
            open: Arc::clone(open),
            address,
            held,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut counts = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.address) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.address);
            }
        }
    }
}

/// Everything the gateway endpoint needs. Cheap to clone.
#[derive(Clone)]
pub struct GatewayState {
    inner: Arc<StateInner>,
}

/// A [`GatewayState`] for the extensions whose hooks it holds: they must not keep it alive.
#[derive(Clone)]
pub(crate) struct WeakGateway(std::sync::Weak<StateInner>);

impl WeakGateway {
    /// The gateway, unless the server is gone.
    pub(crate) fn get(&self) -> Option<GatewayState> {
        self.0.upgrade().map(|inner| GatewayState { inner })
    }
}

impl std::fmt::Debug for GatewayState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayState").finish_non_exhaustive()
    }
}

impl GatewayState {
    /// A gateway with an in-memory replay store.
    #[must_use]
    pub fn new(
        config: GatewayConfig,
        authenticator: Arc<dyn SessionAuthenticator>,
        policy: Arc<dyn ServicePolicy>,
    ) -> Self {
        let hub = GatewayHub::new(config.clone());
        Self::with_hub(config, hub, authenticator, policy)
    }

    /// A gateway around an existing hub (for example with another replay store).
    /// `config` must be the configuration the hub was built with.
    #[must_use]
    pub fn with_hub(
        config: GatewayConfig,
        hub: GatewayHub,
        authenticator: Arc<dyn SessionAuthenticator>,
        policy: Arc<dyn ServicePolicy>,
    ) -> Self {
        Self {
            inner: Arc::new(StateInner {
                config,
                hub,
                authenticator,
                policy,
                hooks: std::sync::RwLock::new(Vec::new()),
                greeter: Arc::new(Silent),
                sweeper_started: AtomicBool::new(false),
                unidentified: Arc::default(),
                warned_shared_address: Arc::default(),
            }),
        }
    }

    /// The same gateway, greeting each session that identifies with the
    /// events `greeter` has for it. Call it right after construction.
    #[must_use]
    pub fn with_greeter(self, greeter: Arc<dyn Greeter>) -> Self {
        let old = &self.inner;
        Self {
            inner: Arc::new(StateInner {
                config: old.config.clone(),
                hub: old.hub.clone(),
                authenticator: Arc::clone(&old.authenticator),
                policy: Arc::clone(&old.policy),
                hooks: std::sync::RwLock::new(
                    old.hooks
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone(),
                ),
                greeter,
                sweeper_started: AtomicBool::new(old.sweeper_started.load(Ordering::Acquire)),
                unidentified: Arc::clone(&old.unidentified),
                warned_shared_address: Arc::clone(&old.warned_shared_address),
            }),
        }
    }

    /// A gateway that rejects every token and knows no services, until the
    /// real authentication is plugged in with [`GatewayState::new`].
    #[must_use]
    pub fn unauthenticated(config: GatewayConfig) -> Self {
        Self::new(
            config,
            Arc::new(RejectAll),
            Arc::new(StaticServices::default()),
        )
    }

    /// The hub other features publish through.
    #[must_use]
    pub fn hub(&self) -> &GatewayHub {
        &self.inner.hub
    }

    /// Installs the hooks of the extension that owns the service channel. A later call
    /// replaces all earlier hooks.
    pub fn set_hooks(&self, hooks: Arc<dyn ServiceHooks>) {
        *self
            .inner
            .hooks
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = vec![hooks];
    }

    /// Adds the hooks of another extension that owns a service channel. Every installed hook
    /// hears every subscription and connection event, in the order they were installed; a
    /// command goes to the first that handles it.
    pub fn add_hooks(&self, hooks: Arc<dyn ServiceHooks>) {
        self.inner
            .hooks
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(hooks);
    }

    pub(crate) fn hooks(&self) -> Option<Arc<dyn ServiceHooks>> {
        let hooks = self
            .inner
            .hooks
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        match hooks.len() {
            0 => None,
            1 => hooks.into_iter().next(),
            _ => Some(Arc::new(auth::HookChain(hooks))),
        }
    }

    pub(crate) fn downgrade(&self) -> WeakGateway {
        WeakGateway(Arc::downgrade(&self.inner))
    }

    /// The session of `key` was revoked: tells the extensions and closes its connection.
    pub(crate) async fn session_ended(&self, key: &SessionKey) {
        if let Some(hooks) = self.hooks() {
            hooks.device_retired(key).await;
        }
        self.hub()
            .terminate_session(key, CloseCode::NotAuthenticated, "session revoked")
            .await;
    }

    /// Ends the session of `key` for good without retiring the device, as when a baseline
    /// session ends: its connection is closed with `code` and it cannot be resumed.
    pub async fn drop_session(&self, key: &SessionKey, code: CloseCode, reason: &'static str) {
        let _order = self.hub().session_lock(key).await;
        self.hub().terminate_session(key, code, reason).await;
        // A connected session hears `disconnected` and then this once its connection ends;
        // for one that lost it before, this is the only time.
        if let Some(hooks) = self.hooks() {
            hooks.expired(key).await;
        }
    }

    pub(crate) fn config(&self) -> &GatewayConfig {
        &self.inner.config
    }

    pub(crate) fn authenticator(&self) -> &dyn SessionAuthenticator {
        &*self.inner.authenticator
    }

    pub(crate) fn policy(&self) -> &dyn ServicePolicy {
        &*self.inner.policy
    }

    pub(crate) fn greeter(&self) -> &dyn Greeter {
        &*self.inner.greeter
    }

    /// Starts the task that removes expired sessions, once.
    fn ensure_sweeper(&self) {
        if self.inner.sweeper_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let hub = self.inner.hub.clone();
        let gateway = self.downgrade();
        let period = (self.inner.config.resume_window / 4).max(Duration::from_millis(50));
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(period).await;
                let removed = hub.sweep_expired().await;
                if removed.is_empty() {
                    continue;
                }
                tracing::debug!(removed = removed.len(), "expired gateway sessions removed");
                if let Some(hooks) = gateway.get().and_then(|g| g.hooks()) {
                    for key in &removed {
                        hooks.expired(key).await;
                    }
                }
            }
        });
    }
}

/// The router serving [`GATEWAY_PATH`].
pub fn gateway_router<S>(state: GatewayState) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(GATEWAY_PATH, get(upgrade))
        .with_state(state)
}

/// The largest message a client may send; what it sends is small.
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
/// A private address may be a proxy's that does not say who calls, and stand for all users.
const PRIVATE_FACTOR: usize = 20;

async fn upgrade(State(state): State<GatewayState>, request: Request) -> Response {
    let config = state.config();
    let (address, private) = crate::routes::client_key_private(
        config.trusted_proxy_hops,
        request.headers(),
        request.extensions(),
    );
    let max = config.max_unidentified_per_address;
    let limit = if private { PRIVATE_FACTOR * max } else { max };
    let Some(slot) = Slot::take(&state.inner.unidentified, address, limit) else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    if slot.held > max
        && !state
            .inner
            .warned_shared_address
            .swap(true, std::sync::atomic::Ordering::Relaxed)
    {
        tracing::warn!(
            address = %slot.address,
            "many connections come from one private address; if it is a proxy's or a \
             gateway's, set HARMONY_TRUSTED_PROXY_HOPS or have it send X-Forwarded-For"
        );
    }
    let (mut parts, _) = request.into_parts();
    let ws = match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
        Ok(ws) => ws,
        Err(rejection) => return rejection.into_response(),
    };
    state.ensure_sweeper();
    ws.max_message_size(MAX_MESSAGE_BYTES)
        .max_frame_size(MAX_MESSAGE_BYTES)
        .on_upgrade(move |socket| conn::run(state, socket, slot))
}

/// Lists the gateway in the capabilities registry.
pub fn register(capabilities: &mut Capabilities) {
    debug_assert!(GATEWAY_PATH.starts_with(CORE_BASE_PATH));
    capabilities.register_endpoint(Endpoint::get(GATEWAY_PATH));
}
