// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared state of the chat routes and the seams to the rest of the server.

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use serde_json::Value;
use sqlx::PgPool;

use super::{
    auth::{Caller, ChatAuth},
    certs::{ChatCerts, UnverifiableCerts},
    error::{ChatError, ChatResult},
    events::{ChatEvent, ChatEvents, GatewayChatEvents},
    ids::now_ms,
    mls_check::{MlsPolicy, Validator, new_validator},
    sensitive::{ChatSensitive, CoreSensitive},
};
use crate::{
    AppState, Config,
    config::ChatConfig,
    gateway::{BoxFuture, RejectAll},
};

/// The pluggable parts of the extension. [`ChatServices::new`] gives a working default:
/// events go through the gateway hub, and until the real authenticator and certificate store
/// are plugged in every request is `UNAUTHORIZED` and every signed write `CERT_UNVERIFIABLE`.
pub struct ChatServices {
    pub(crate) auth: Arc<dyn ChatAuth>,
    pub(crate) events: Arc<dyn ChatEvents>,
    pub(crate) certs: Arc<dyn ChatCerts>,
    pub(crate) sensitive: Arc<dyn ChatSensitive>,
    pub(crate) mls: MlsPolicy,
    pub(crate) settings: ChatConfig,
    pub(crate) admins: Arc<dyn super::creation::ServerAdmins>,
    pub(crate) device_approval: bool,
}

impl ChatServices {
    /// Defaults for `state`.
    #[must_use]
    pub fn new(state: &AppState) -> Self {
        Self {
            auth: Arc::new(RejectAll),
            events: Arc::new(GatewayChatEvents(state.gateway.hub().clone())),
            certs: Arc::new(UnverifiableCerts),
            sensitive: Arc::new(CoreSensitive::new(state)),
            mls: MlsPolicy::Strict,
            settings: state.config.chat.clone(),
            admins: Arc::new(crate::admin::PocketAdmins::new(state)),
            device_approval: true,
        }
    }

    /// Whether only approved devices (spec §4.2.7) are in `D(g)`. On by default; tests of the
    /// delivery service with made-up MLS objects turn it off.
    #[must_use]
    pub fn with_device_approval(mut self, on: bool) -> Self {
        self.device_approval = on;
        self
    }

    /// Replaces how server administrators are told (tests list them by FID).
    #[must_use]
    pub fn with_admins(mut self, admins: Arc<dyn super::creation::ServerAdmins>) -> Self {
        self.admins = admins;
        self
    }

    /// Replaces the token authentication (`router()` wires the HSAT and FSAT authenticator).
    #[must_use]
    pub fn with_auth(mut self, auth: Arc<dyn ChatAuth>) -> Self {
        self.auth = auth;
        self
    }

    /// Replaces event delivery.
    #[must_use]
    pub fn with_events(mut self, events: Arc<dyn ChatEvents>) -> Self {
        self.events = events;
        self
    }

    /// Replaces the certificate lookup (`router()` wires the ID-Cert store and the certificate cache).
    #[must_use]
    pub fn with_certs(mut self, certs: Arc<dyn ChatCerts>) -> Self {
        self.certs = certs;
        self
    }

    /// Replaces the sensitive action check (core §6.6); the default is the core one.
    #[must_use]
    pub fn with_sensitive(mut self, sensitive: Arc<dyn ChatSensitive>) -> Self {
        self.sensitive = sensitive;
        self
    }

    /// Replaces how strictly MLS objects are checked (default [`MlsPolicy::Strict`]).
    #[must_use]
    pub fn with_mls_policy(mut self, mls: MlsPolicy) -> Self {
        self.mls = mls;
        self
    }

    /// Replaces the chat settings.
    #[must_use]
    pub fn with_settings(mut self, settings: ChatConfig) -> Self {
        self.settings = settings;
        self
    }
}

/// The most keys a [`RateLimiter`] counts at once for one length of window.
const MAX_KEYS: usize = 50_000;
/// How many keys at their limit a full table passes over to find one to forget.
const SPARED: usize = 64;

#[derive(Debug, Default)]
struct Hits {
    by_key: HashMap<String, Counted>,
    /// The keys, oldest first: a full table forgets from here, without looking at all.
    order: VecDeque<String>,
}

#[derive(Debug, Default)]
struct Counted {
    hits: VecDeque<Instant>,
    max: usize,
}

impl Hits {
    /// Forgets the oldest key that is not at its limit, or else one that is.
    fn forget_one(&mut self, now: Instant, window: Duration) {
        for tries in 0..=SPARED {
            let Some(key) = self.order.pop_front() else {
                return;
            };
            let limiting = self.by_key.get(&key).is_some_and(|c| {
                c.hits.len() >= c.max
                    && c.hits
                        .back()
                        .is_some_and(|t| now.duration_since(*t) < window)
            });
            if limiting && tries < SPARED {
                self.order.push_back(key);
            } else {
                self.by_key.remove(&key);
                return;
            }
        }
    }
}

/// A sliding-window rate limiter keyed by string (spec §7). Each length of window has its own
/// table, so that many short-lived keys do not push out the hourly ones.
#[derive(Debug, Default)]
pub struct RateLimiter {
    hits: Mutex<HashMap<Duration, Hits>>,
}

impl RateLimiter {
    /// Records a hit for `key` unless it already had `max` hits within `window`.
    ///
    /// # Errors
    ///
    /// `RATE_LIMITED` with the seconds until the oldest hit leaves the window.
    pub fn check(&self, key: &str, max: usize, window: Duration) -> ChatResult<()> {
        let now = Instant::now();
        let mut tables = self
            .hits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let table = tables.entry(window).or_default();
        if !table.by_key.contains_key(key) {
            if table.by_key.len() >= MAX_KEYS {
                table.forget_one(now, window);
            }
            table.order.push_back(key.to_owned());
        }
        let counted = table.by_key.entry(key.to_owned()).or_default();
        counted.max = max;
        let queue = &mut counted.hits;
        while queue
            .front()
            .is_some_and(|t| now.duration_since(*t) >= window)
        {
            queue.pop_front();
        }
        if queue.len() >= max {
            let wait = queue.front().map_or(1, |t| {
                (window.saturating_sub(now.duration_since(*t))).as_secs() + 1
            });
            return Err(ChatError::rate_limited(wait));
        }
        queue.push_back(now);
        Ok(())
    }
}

struct Inner {
    pool: PgPool,
    config: Arc<Config>,
    auth: Arc<dyn ChatAuth>,
    events: Arc<dyn ChatEvents>,
    view_hooks: std::sync::RwLock<Option<Arc<dyn ViewHooks>>>,
    certs: Arc<dyn ChatCerts>,
    sensitive: Arc<dyn ChatSensitive>,
    validator: Option<Validator>,
    settings: ChatConfig,
    admins: Arc<dyn super::creation::ServerAdmins>,
    uploads: std::sync::Mutex<HashMap<String, String>>,
    decodes: super::profile::Decodes,
    limiter: RateLimiter,
    /// When the unused public images were last looked for.
    images_swept: std::sync::Mutex<Option<std::time::Instant>>,
    presence: super::presence::PresenceHub,
    receipts: super::receipts::ReceiptHub,
    push: super::push::PushHub,
    federation: Arc<crate::federation::Federation>,
    device_approval: bool,
    gateway: crate::gateway::WeakGateway,
    picture_changed: Arc<tokio::sync::Notify>,
}

/// Lets an extension beside the chat hear that actors were sent a community or channel they
/// may view now, to tell them what is going on in it.
pub(crate) trait ViewHooks: Send + Sync + 'static {
    /// `event` (`community.create` or `channel.create`) has gone out to `fids`.
    fn view_gained<'a>(&'a self, fids: &'a [String], event: &'a ChatEvent) -> BoxFuture<'a, ()>;
}

/// State of every chat handler. Cheap to clone.
#[derive(Clone)]
pub struct ChatState {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for ChatState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatState").finish_non_exhaustive()
    }
}

impl ChatState {
    pub(crate) fn new(state: &AppState, services: ChatServices) -> Self {
        Self {
            inner: Arc::new(Inner {
                pool: state.pool.clone(),
                config: Arc::clone(&state.config),
                auth: services.auth,
                events: services.events,
                view_hooks: std::sync::RwLock::default(),
                certs: services.certs,
                sensitive: services.sensitive,
                validator: (services.mls == MlsPolicy::Strict).then(new_validator),
                settings: services.settings,
                admins: services.admins,
                limiter: RateLimiter::default(),
                uploads: std::sync::Mutex::default(),
                decodes: super::profile::Decodes::default(),
                images_swept: std::sync::Mutex::default(),
                presence: super::presence::PresenceHub::default(),
                receipts: super::receipts::ReceiptHub::default(),
                push: super::push::PushHub::default(),
                federation: Arc::clone(&state.federation),
                device_approval: services.device_approval,
                gateway: state.gateway.downgrade(),
                picture_changed: Arc::clone(&state.picture_changed),
            }),
        }
    }

    /// The gateway, to end sessions; `None` while the server shuts down.
    pub(crate) fn gateway(&self) -> Option<crate::gateway::GatewayState> {
        self.inner.gateway.get()
    }

    /// The pictures waiting to be decoded or being decoded.
    pub(crate) fn decodes(&self) -> &super::profile::Decodes {
        &self.inner.decodes
    }

    /// The attachment uploads running now: the slot and whose it is.
    pub(crate) fn uploads(&self) -> &std::sync::Mutex<HashMap<String, String>> {
        &self.inner.uploads
    }

    pub(crate) fn pool(&self) -> &PgPool {
        &self.inner.pool
    }

    pub(crate) fn config(&self) -> &Config {
        &self.inner.config
    }

    /// Has a changed main profile picture sent on to the bundled identity provider.
    pub(crate) fn picture_changed(&self) {
        self.inner.picture_changed.notify_one();
    }

    pub(crate) fn admins(&self) -> &Arc<dyn super::creation::ServerAdmins> {
        &self.inner.admins
    }

    /// The policy in force for community creation.
    pub(crate) async fn creation_policy(&self) -> ChatResult<crate::config::CreationPolicy> {
        Ok(super::creation::current(self.pool(), &self.settings().creation).await?)
    }

    pub(crate) fn settings(&self) -> &ChatConfig {
        &self.inner.settings
    }

    pub(crate) fn auth(&self) -> &dyn ChatAuth {
        &*self.inner.auth
    }

    pub(crate) fn certs(&self) -> &dyn ChatCerts {
        &*self.inner.certs
    }

    /// The MLS validator, unless the policy trusts the clients' claims.
    pub(crate) fn validator(&self) -> Option<&Validator> {
        self.inner.validator.as_ref()
    }

    pub(crate) fn sensitive(&self) -> &dyn ChatSensitive {
        &*self.inner.sensitive
    }

    pub(crate) fn federation(&self) -> &crate::federation::Federation {
        &self.inner.federation
    }

    pub(crate) fn presence(&self) -> &super::presence::PresenceHub {
        &self.inner.presence
    }

    pub(crate) fn push(&self) -> &super::push::PushHub {
        &self.inner.push
    }

    pub(crate) fn receipts(&self) -> &super::receipts::ReceiptHub {
        &self.inner.receipts
    }

    /// Whether device approval (spec §4.2.7) decides `D(g)`.
    pub(crate) fn approvals_enforced(&self) -> bool {
        self.inner.device_approval
    }

    /// Whether the sweep of unused public images is due: at once after a start, then hourly.
    pub(crate) fn images_due(&self) -> bool {
        let mut last = self
            .inner
            .images_swept
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let due = last.is_none_or(|at| at.elapsed() >= std::time::Duration::from_secs(3600));
        if due {
            *last = Some(std::time::Instant::now());
        }
        due
    }

    pub(crate) fn limiter(&self) -> &RateLimiter {
        &self.inner.limiter
    }

    /// The domain of this server: the `host` of everything it hosts.
    pub(crate) fn host(&self) -> &str {
        &self.inner.config.domain
    }

    /// Delivers `name` with `data` to every device of each actor.
    pub(crate) async fn publish(&self, fids: &[String], name: &str, data: Value) {
        if fids.is_empty() {
            return;
        }
        let event = ChatEvent::new(name, data);
        self.inner.events.to_actors(fids, &event).await;
        // Every way of being let into something goes out as one of these two.
        if matches!(name, "community.create" | "channel.create") {
            let hooks = self
                .inner
                .view_hooks
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(hooks) = hooks {
                hooks.view_gained(fids, &event).await;
            }
        }
    }

    /// Sets who hears that actors were sent something they can view now.
    pub(crate) fn set_view_hooks(&self, hooks: Arc<dyn ViewHooks>) {
        *self
            .inner
            .view_hooks
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hooks);
    }

    /// Delivers an event to one device; false if the gateway does not know it.
    pub(crate) async fn publish_session(
        &self,
        fid: &str,
        session: &str,
        name: &str,
        data: Value,
    ) -> bool {
        self.inner
            .events
            .to_session(fid, session, &ChatEvent::new(name, data))
            .await
    }

    /// Whether a device has a gateway connection now, not only one it may still resume.
    pub(crate) async fn is_connected(&self, fid: &str, session: &str) -> bool {
        self.inner.events.is_connected(fid, session).await
    }

    /// A device was retired: it hears no more events, and the groups it is in get a reconcile
    /// lease right away, so its leaf is removed and it can no longer read what follows.
    pub(crate) async fn device_retired(&self, fid: &str, session: &str) -> ChatResult<()> {
        self.inner.events.drop_session(fid, session).await;
        self.disconnect(fid, session, false).await?;
        self.drop_push_subscription(fid, session).await?;
        super::scope::reconcile_actor(self, fid).await
    }

    /// A device of a server that was blocked: it hears no more events. It is not retired,
    /// and its groups are reconciled once each by the caller.
    pub(crate) async fn device_shut_out(&self, fid: &str, session: &str) -> ChatResult<()> {
        // It may hold the actor's DM request key, as in a retirement.
        super::dm_requests::unpublish_request_key(self.pool(), fid).await?;
        self.inner.events.drop_session(fid, session).await;
        self.disconnect(fid, session, false).await
    }

    /// Records that a device was seen and refuses retired devices. A new device of a local
    /// actor is announced to the actor's other devices (`device.add`, spec §6.3.4).
    pub(crate) async fn touch_device(&self, caller: &Caller) -> ChatResult<()> {
        let now = now_ms();
        let (retired, inserted, approved, checked_at): (bool, bool, bool, i64) = sqlx::query_as(
            "INSERT INTO chat_devices (fid, session_id, last_seen, created_at) \
             VALUES ($1, $2, $3, $3) \
             ON CONFLICT (fid, session_id) DO UPDATE SET last_seen = EXCLUDED.last_seen, \
             shut_out = chat_devices.shut_out AND NOT $4 \
             RETURNING retired, (xmax = 0), approved, approval_checked_at",
        )
        .bind(&caller.fid)
        .bind(&caller.session)
        .bind(now)
        // Not by a request that was under way when its server was blocked.
        .bind(super::access::server_admits(self, &caller.fid))
        .fetch_one(self.pool())
        .await?;
        if retired {
            return Err(ChatError::unauthorized());
        }
        if inserted && caller.local {
            // Statements may name the session before its first chat request.
            super::approvals::recompute(self, &caller.fid).await?;
            let data =
                super::approvals::device_add_event(self, &caller.fid, &caller.session).await?;
            self.publish(std::slice::from_ref(&caller.fid), "device.add", data)
                .await;
        } else if !caller.local && self.approvals_enforced() {
            super::approvals::check_if_due(self, &caller.fid, approved, checked_at).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod limiter_tests {
    use super::*;

    #[test]
    fn the_table_of_a_limiter_does_not_grow_without_end() {
        let limiter = RateLimiter::default();
        let window = Duration::from_secs(600);
        for i in 0..50_100 {
            limiter.check(&i.to_string(), 2, window).unwrap();
        }
        assert!(limiter.hits.lock().unwrap()[&window].by_key.len() <= 50_000);
        // The newest keys are still counted.
        limiter.check("50099", 2, window).unwrap();
        assert!(limiter.check("50099", 2, window).is_err());
    }

    #[test]
    fn a_flood_of_keys_does_not_forget_a_limit_that_is_reached() {
        let limiter = RateLimiter::default();
        let (short, hour) = (Duration::from_secs(5), Duration::from_secs(3600));
        limiter.check("hourly", 1, hour).unwrap();
        for i in 0..50_001 {
            limiter.check(&format!("m{i}"), 10, short).unwrap();
        }
        assert!(limiter.check("hourly", 1, hour).is_err(), "other window");
        for i in 0..50_001 {
            limiter.check(&format!("h{i}"), 10, hour).unwrap();
        }
        assert!(limiter.check("hourly", 1, hour).is_err(), "same window");
    }
}
