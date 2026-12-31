// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Push notifications and notification settings (spec §2.21, §5.20, v0.2): Web Push
//! subscriptions, the host's VAPID key, per-community and per-channel settings, and a background
//! sender. Payloads are content-free and encrypted for the subscription (RFC 8291).

use crate::net::PublicOnly;
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get, put},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use harmony_e2ee::webpush;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    access,
    auth::{Caller, ChatJson},
    error::{ChatError, ChatResult},
    ids::{now_ms, ulid},
    model::ChannelRow,
    state::ChatState,
    util::double_option,
};

const MAX_ENDPOINT: usize = 2048;
fn millis(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX / 4)
}

/// Seconds a push service keeps a message it cannot deliver.
const TTL_SECS: u32 = 3600;
/// Lifetime of a VAPID token.
const VAPID_SECS: u64 = 12 * 3600;
/// Waits between delivery attempts (spec §2.21.6); five attempts in all.
const BACKOFF: [Duration; 4] = [
    Duration::from_secs(5),
    Duration::from_secs(30),
    Duration::from_secs(120),
    Duration::from_secs(600),
];
const MAX_RETRY_AFTER: Duration = Duration::from_secs(3600);
const MIN_RETRY_AFTER: Duration = Duration::from_millis(200);
const LEVELS: [&str; 3] = ["all", "mentions", "none"];

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/push/vapid-key", get(vapid_key))
        .route("/me/push-subscription", put(subscribe))
        .route("/me/push-subscriptions", get(list))
        .route("/me/push-subscriptions/{id}", delete(remove))
        .route("/me/notification-settings", get(settings))
        .route(
            "/communities/{id}/notification-settings",
            put(set_community),
        )
        .route("/channels/{cid}/notification-settings", put(set_channel))
}

// ---- pushes sent so far (coalescing) ----

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Kind {
    Message,
    Mention,
    Dm,
}

impl Kind {
    const fn name(self) -> &'static str {
        match self {
            Self::Message => "message",
            Self::Mention => "mention",
            Self::Dm => "dm",
        }
    }

    /// Mentions and DMs pass the coalescing window of a plain message.
    const fn urgent(self) -> bool {
        !matches!(self, Self::Message)
    }
}

/// Actor, session and channel.
type Key = (String, String, String);

/// The most messages kept of one kind in the channel itself or in one thread of it.
const HELD: usize = 8;
/// How often what was held back is tried while the database fails.
const HELD_TRIES: u32 = 3;

/// The messages that woke nobody because their window was open, the newest last.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Held(Vec<HeldMessage>);

#[derive(Clone, Debug, PartialEq, Eq)]
struct HeldMessage {
    id: String,
    /// The thread it is in, which has a read marker of its own.
    thread: Option<String>,
    kind: Kind,
    mentioned: bool,
}

impl Held {
    fn and(mut self, later: Self) -> Self {
        for message in later.0 {
            let alike = |m: &HeldMessage| m.thread == message.thread && m.kind == message.kind;
            if self.0.iter().filter(|m| alike(m)).count() == HELD
                && let Some(oldest) = self.0.iter().position(alike)
            {
                self.0.remove(oldest);
            }
            self.0.push(message);
        }
        self
    }

    /// The most urgent of them.
    fn kind(&self) -> Kind {
        (self.0.iter().map(|m| m.kind).max()).unwrap_or(Kind::Message)
    }

    fn in_thread(&self) -> bool {
        self.0.iter().any(|m| m.thread.is_some())
    }
}

struct Window {
    since: Instant,
    kind: Kind,
    held: Option<Held>,
}

#[derive(Debug, PartialEq, Eq)]
enum Admit {
    Now,
    /// Held back, as the first of its window: somebody has to look when the window ends.
    First,
    /// Held back with others.
    Held,
}

/// What the host sent recently: one push per device and channel at the start of a window, and one
/// at its end if something was held back in it (spec §2.21.4). In memory only: a restart forgets
/// what was held back.
#[derive(Default)]
pub struct PushHub {
    recent: Mutex<HashMap<Key, Window>>,
    client: std::sync::OnceLock<reqwest::Client>,
}

impl PushHub {
    /// The HTTP client of the sender: short timeout, no redirects, and (unless local
    /// endpoints are allowed for development) a resolver that only yields public addresses,
    /// so an endpoint name cannot point the server at its own network.
    fn client(&self, allow_local: bool) -> &reqwest::Client {
        self.client.get_or_init(|| {
            crate::tls::install_crypto_provider();
            let builder = reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .redirect(reqwest::redirect::Policy::none());
            let builder = if allow_local {
                builder
            } else {
                builder
                    .no_proxy()
                    .dns_resolver(std::sync::Arc::new(PublicOnly { refused: |_| {} }))
            };
            builder.build().unwrap_or_default()
        })
    }

    fn windows(&self) -> std::sync::MutexGuard<'_, HashMap<Key, Window>> {
        self.recent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether a push for `message` may go out now, which opens a window; else it is held back.
    fn admit(&self, key: Key, message: Held, window: Duration) -> Admit {
        let mut map = self.windows();
        let mut held = None;
        if let Some(open) = map.get_mut(&key) {
            if open.since.elapsed() < window && (!message.kind().urgent() || open.kind.urgent()) {
                let first = open.held.is_none();
                open.held = Some(match open.held.take() {
                    Some(held) => held.and(message),
                    None => message,
                });
                return if first { Admit::First } else { Admit::Held };
            }
            // A mention passes the messages held back before it, which still wait. Once the window
            // is over, this push tells of them too, unless they were more urgent or in a thread,
            // where a push says nothing of the others.
            held = (open.held.take()).filter(|h| {
                open.since.elapsed() < window
                    || h.kind() > message.kind()
                    || h.in_thread()
                    || message.in_thread()
            });
        }
        let (since, kind) = (Instant::now(), message.kind());
        map.insert(key, Window { since, kind, held });
        Admit::Now
    }

    /// Takes what is held back for `keys` in windows that have ended; each opens the next window.
    /// `keys` keeps those that still wait, the first of them for the time returned.
    fn take_ended(
        &self,
        keys: &mut Vec<Key>,
        window: Duration,
    ) -> (Vec<(Key, Held)>, Option<Duration>) {
        let mut map = self.windows();
        let (mut ended, mut wait) = (Vec::new(), None::<Duration>);
        keys.retain(|key| {
            let Some(open) = map.get_mut(key) else {
                return false;
            };
            let left = window.saturating_sub(open.since.elapsed());
            if open.held.is_some() && !left.is_zero() {
                wait = Some(wait.map_or(left, |w| w.min(left)));
                return true;
            }
            if let Some(held) = open.held.take() {
                (open.since, open.kind) = (Instant::now(), held.kind());
                ended.push((key.clone(), held));
            }
            false
        });
        (ended, wait)
    }

    /// Puts back what [`Self::take_ended`] gave and could not be pushed: it waits in the window
    /// that was opened for it, with what has been held back there since.
    fn give_back(&self, key: Key, held: Held) {
        let mut map = self.windows();
        let open = map.entry(key).or_insert_with(|| Window {
            since: Instant::now(),
            kind: held.kind(),
            held: None,
        });
        open.held = Some(match open.held.take() {
            Some(later) => held.and(later),
            None => held,
        });
    }

    /// Closes the window that [`Self::take_ended`] opened: nothing was pushed after all.
    fn close(&self, key: &Key) {
        let mut map = self.windows();
        if map.get(key).is_some_and(|open| open.held.is_none()) {
            map.remove(key);
        }
    }

    /// Forgets entries whose window has passed. One with something held back is taken at the end of
    /// its window; if that never came, it goes a window later.
    pub(crate) fn prune(&self, window: Duration) {
        self.windows().retain(|_, open| {
            let kept = window * if open.held.is_some() { 2 } else { 1 };
            open.since.elapsed() < kept
        });
    }
}

// ---- pure rules ----

/// Checks a push endpoint (spec §2.21.1).
fn check_endpoint(endpoint: &str, allow_local: bool) -> Result<(), &'static str> {
    if endpoint.len() > MAX_ENDPOINT {
        return Err("the endpoint is at most 2048 bytes");
    }
    let url = url::Url::parse(endpoint).map_err(|_| "the endpoint is not a URL")?;
    match url.scheme() {
        "https" => {}
        "http" if allow_local => {}
        _ => return Err("the endpoint must be an https URL"),
    }
    if allow_local {
        return Ok(());
    }
    match url.host() {
        None => Err("the endpoint has no host"),
        Some(url::Host::Domain(d)) => {
            let d = d.to_ascii_lowercase();
            if d == "localhost" || d.ends_with(".localhost") {
                Err("the endpoint must not name this machine")
            } else {
                Ok(())
            }
        }
        Some(url::Host::Ipv4(ip)) => public_address(ip.into()),
        Some(url::Host::Ipv6(ip)) => public_address(ip.into()),
    }
}

/// The address check of federation, for an endpoint that names an address.
fn public_address(ip: IpAddr) -> Result<(), &'static str> {
    if crate::net::public_ip(ip) {
        Ok(())
    } else {
        Err("the endpoint must not name a private address")
    }
}

#[derive(Default, Clone)]
struct Prefs {
    level: Option<String>,
    muted_until: Option<i64>,
}

/// Whether the member's settings let this message wake them (spec §2.21.3, §2.21.4 step 3).
fn wanted(channel: &Prefs, community: &Prefs, dm: bool, mentioned: bool, now: i64) -> bool {
    let muted = |p: &Prefs| p.muted_until.is_some_and(|t| t > now);
    if muted(channel) || muted(community) {
        return false;
    }
    let default = if dm { "all" } else { "mentions" };
    match channel
        .level
        .as_deref()
        .or(community.level.as_deref())
        .unwrap_or(default)
    {
        "all" => true,
        "mentions" => mentioned,
        _ => false,
    }
}

fn retry_after(value: &str) -> Option<Duration> {
    value
        .trim()
        .parse::<u64>()
        .ok()
        .map(|s| Duration::from_secs(s).clamp(MIN_RETRY_AFTER, MAX_RETRY_AFTER))
}

// ---- subscriptions ----

#[derive(Deserialize)]
struct Keys {
    p256dh: String,
    auth: String,
}

#[derive(Deserialize)]
struct SubscribeBody {
    endpoint: String,
    keys: Keys,
}

fn subscription_json(id: &str, session: &str, endpoint: &str, created_at: i64) -> Value {
    json!({ "id": id, "session_id": session, "endpoint": endpoint, "created_at": created_at })
}

async fn subscribe(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<SubscribeBody>,
) -> ChatResult<(StatusCode, Json<Value>)> {
    check_endpoint(&body.endpoint, state.settings().push_allow_local_endpoints)
        .map_err(|m| ChatError::validation("endpoint", m))?;
    let p256dh = B64
        .decode(&body.keys.p256dh)
        .ok()
        .filter(|k| webpush::valid_public_key(k))
        .ok_or_else(|| ChatError::validation("keys.p256dh", "not a P-256 public key"))?;
    let auth = B64
        .decode(&body.keys.auth)
        .ok()
        .filter(|a| a.len() == 16)
        .ok_or_else(|| ChatError::validation("keys.auth", "must be 16 bytes"))?;
    let now = now_ms();
    let (id, inserted): (String, bool) = sqlx::query_as(
        "INSERT INTO chat_push_subscriptions (id, fid, session_id, endpoint, p256dh, auth, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (fid, session_id) DO UPDATE SET endpoint = EXCLUDED.endpoint, \
         p256dh = EXCLUDED.p256dh, auth = EXCLUDED.auth, created_at = EXCLUDED.created_at \
         RETURNING id, (xmax = 0)",
    )
    .bind(ulid())
    .bind(&caller.fid)
    .bind(&caller.session)
    .bind(&body.endpoint)
    .bind(B64.encode(&p256dh))
    .bind(B64.encode(&auth))
    .bind(now)
    .fetch_one(state.pool())
    .await?;
    Ok((
        if inserted {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(subscription_json(&id, &caller.session, &body.endpoint, now)),
    ))
}

async fn list(State(state): State<ChatState>, caller: Caller) -> ChatResult<Json<Value>> {
    let rows: Vec<(String, String, String, i64)> = sqlx::query_as(
        "SELECT id, session_id, endpoint, created_at FROM chat_push_subscriptions \
         WHERE fid = $1 ORDER BY created_at, id",
    )
    .bind(&caller.fid)
    .fetch_all(state.pool())
    .await?;
    let items: Vec<Value> = rows
        .iter()
        .map(|(id, s, e, c)| subscription_json(id, s, e, *c))
        .collect();
    Ok(Json(json!({ "items": items })))
}

async fn remove(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
) -> ChatResult<StatusCode> {
    let done = sqlx::query("DELETE FROM chat_push_subscriptions WHERE id = $1 AND fid = $2")
        .bind(&id)
        .bind(&caller.fid)
        .execute(state.pool())
        .await?;
    if done.rows_affected() == 0 {
        return Err(ChatError::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---- VAPID key ----

impl ChatState {
    /// The host's VAPID private key, generated and stored on first use.
    async fn vapid_secret(&self) -> ChatResult<Vec<u8>> {
        let secret: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT secret FROM chat_push_vapid WHERE id")
                .fetch_optional(self.pool())
                .await?;
        if let Some(secret) = secret {
            return Ok(secret);
        }
        let (fresh, _) = webpush::generate_vapid_key(&mut rand::rngs::OsRng);
        // Two requests may race: the first row wins and both use it.
        sqlx::query(
            "INSERT INTO chat_push_vapid (id, secret) VALUES (true, $1) ON CONFLICT DO NOTHING",
        )
        .bind(&fresh)
        .execute(self.pool())
        .await?;
        Ok(
            sqlx::query_scalar("SELECT secret FROM chat_push_vapid WHERE id")
                .fetch_one(self.pool())
                .await?,
        )
    }
}

async fn vapid_key(State(state): State<ChatState>, _caller: Caller) -> ChatResult<Json<Value>> {
    let secret = state.vapid_secret().await?;
    let public = webpush::vapid_public_key(&secret)
        .map_err(|_| ChatError::validation("vapid", "the stored key is invalid"))?;
    Ok(Json(json!({ "public_key": B64.encode(public) })))
}

// ---- notification settings ----

#[derive(Deserialize)]
struct SettingBody {
    #[serde(default, deserialize_with = "double_option")]
    level: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    muted_until: Option<Option<i64>>,
}

fn setting_json(scope: &str, id: &str, community: Option<&str>, p: &Prefs) -> Value {
    let mut out = json!({ "level": p.level, "muted_until": p.muted_until });
    if scope == "community" {
        out["community_id"] = id.into();
    } else {
        out["channel_id"] = id.into();
        if let Some(c) = community {
            out["community_id"] = c.into();
        }
    }
    out
}

async fn settings(State(state): State<ChatState>, caller: Caller) -> ChatResult<Json<Value>> {
    let rows: Vec<(String, String, Option<String>, Option<String>, Option<i64>)> = sqlx::query_as(
        "SELECT scope, scope_id, community_id, level, muted_until FROM chat_notification_settings \
         WHERE fid = $1 ORDER BY scope_id",
    )
    .bind(&caller.fid)
    .fetch_all(state.pool())
    .await?;
    let (mut communities, mut channels) = (Vec::new(), Vec::new());
    for (scope, id, community, level, muted_until) in rows {
        let item = setting_json(
            &scope,
            &id,
            community.as_deref(),
            &Prefs { level, muted_until },
        );
        if scope == "community" {
            communities.push(item);
        } else {
            channels.push(item);
        }
    }
    Ok(Json(
        json!({ "communities": communities, "channels": channels }),
    ))
}

/// Applies a change to the stored setting, announces it and returns the new value.
async fn change(
    state: &ChatState,
    fid: &str,
    scope: &str,
    id: &str,
    community: Option<&str>,
    body: SettingBody,
) -> ChatResult<Json<Value>> {
    if let Some(Some(level)) = &body.level
        && !LEVELS.contains(&level.as_str())
    {
        return Err(ChatError::validation(
            "level",
            "must be all, mentions or none",
        ));
    }
    if let Some(Some(t)) = body.muted_until
        && t < 0
    {
        return Err(ChatError::validation("muted_until", "must be a timestamp"));
    }
    let current: Option<(Option<String>, Option<i64>)> = sqlx::query_as(
        "SELECT level, muted_until FROM chat_notification_settings \
         WHERE fid = $1 AND scope = $2 AND scope_id = $3",
    )
    .bind(fid)
    .bind(scope)
    .bind(id)
    .fetch_optional(state.pool())
    .await?;
    let (mut level, mut muted_until) = current.unwrap_or((None, None));
    if let Some(v) = body.level {
        level = v;
    }
    if let Some(v) = body.muted_until {
        muted_until = v;
    }
    if level.is_none() && muted_until.is_none() {
        sqlx::query(
            "DELETE FROM chat_notification_settings WHERE fid = $1 AND scope = $2 AND scope_id = $3",
        )
        .bind(fid)
        .bind(scope)
        .bind(id)
        .execute(state.pool())
        .await?;
    } else {
        sqlx::query(
            "INSERT INTO chat_notification_settings (fid, scope, scope_id, community_id, level, muted_until) \
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (fid, scope, scope_id) DO UPDATE SET \
             level = EXCLUDED.level, muted_until = EXCLUDED.muted_until",
        )
        .bind(fid)
        .bind(scope)
        .bind(id)
        .bind(community)
        .bind(&level)
        .bind(muted_until)
        .execute(state.pool())
        .await?;
    }
    let prefs = Prefs { level, muted_until };
    state
        .publish(
            &[fid.to_owned()],
            "notification_settings.update",
            json!({ "scope": scope, "id": id, "community_id": community,
                    "level": prefs.level, "muted_until": prefs.muted_until }),
        )
        .await;
    Ok(Json(setting_json(scope, id, community, &prefs)))
}

async fn set_community(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    ChatJson(body): ChatJson<SettingBody>,
) -> ChatResult<Json<Value>> {
    access::community_access(&state, &caller.fid, &id).await?;
    change(&state, &caller.fid, "community", &id, None, body).await
}

async fn set_channel(
    State(state): State<ChatState>,
    caller: Caller,
    Path(cid): Path<String>,
    ChatJson(body): ChatJson<SettingBody>,
) -> ChatResult<Json<Value>> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    change(
        &state,
        &caller.fid,
        "channel",
        &cid,
        access.channel.community_id.as_deref(),
        body,
    )
    .await
}

// ---- sending ----

struct Job {
    sub_id: String,
    endpoint: String,
    p256dh: Vec<u8>,
    auth: Vec<u8>,
    payload: Vec<u8>,
    urgent: bool,
    topic: String,
    /// Seconds the push service keeps the message.
    ttl: u32,
}

enum Outcome {
    Done,
    Gone,
    Drop,
    Retry(Option<Duration>),
}

/// A device's subscription as stored: ID, actor, session, endpoint, `p256dh`, `auth`.
type Sub = (String, String, String, String, String, String);

/// A read marker: actor, thread (`None` for the channel itself) and the last message read.
type ReadRow = (String, Option<String>, Option<String>);

/// The subscriptions of `fids` in a channel, with what decides whether they are woken.
struct Listeners {
    subs: Vec<Sub>,
    prefs: Vec<(String, String, String, Option<String>, Option<i64>)>,
    dm: bool,
    now: i64,
}

impl Listeners {
    fn prefs(&self, fid: &str, scope: &str) -> Prefs {
        (self.prefs.iter())
            .find(|r| r.0 == fid && r.1 == scope)
            .map_or_else(Prefs::default, |r| Prefs {
                level: r.3.clone(),
                muted_until: r.4,
            })
    }
}

impl ChatState {
    /// Decides who the new message `id` wakes and hands each push to the background sender. Never
    /// fails the message: problems are logged.
    pub(crate) async fn push_message(
        &self,
        channel: &ChannelRow,
        (id, author): (&str, &str),
        thread: Option<&str>,
        viewers: &[String],
        mentioned: &[String],
    ) {
        if let Err(err) = self
            .plan_pushes(channel, (id, author), thread, viewers, mentioned)
            .await
        {
            tracing::warn!(code = err.code().as_str(), "planning pushes failed");
        }
    }

    async fn plan_pushes(
        &self,
        channel: &ChannelRow,
        (id, author): (&str, &str),
        thread: Option<&str>,
        viewers: &[String],
        mentioned: &[String],
    ) -> ChatResult<()> {
        let recipients: Vec<String> = viewers.iter().filter(|f| *f != author).cloned().collect();
        let listeners = self.listeners(channel, &recipients).await?;
        let window = Duration::from_secs(self.settings().push_coalesce_secs);
        let mut held = Vec::new();
        for sub in &listeners.subs {
            let was_mentioned = mentioned.contains(&sub.1);
            // Messages in threads wake the mentioned only (spec §2.21.4).
            if (thread.is_some() && !was_mentioned) || !self.wakes(&listeners, sub, was_mentioned) {
                continue;
            }
            let kind = if listeners.dm {
                Kind::Dm
            } else if was_mentioned {
                Kind::Mention
            } else {
                Kind::Message
            };
            let message = Held(vec![HeldMessage {
                id: id.to_owned(),
                thread: thread.map(str::to_owned),
                kind,
                mentioned: was_mentioned,
            }]);
            let key = (sub.1.clone(), sub.2.clone(), channel.id.clone());
            match self.push().admit(key.clone(), message, window) {
                Admit::Now => self.push_to(channel, sub, kind, thread.is_some()),
                Admit::First => held.push(key),
                Admit::Held => {}
            }
        }
        if !held.is_empty() {
            let (state, channel) = (self.clone(), channel.id.clone());
            tokio::spawn(async move { state.push_held(&channel, held, window).await });
        }
        Ok(())
    }

    /// At the end of their windows, pushes what was held back for `keys` in the channel.
    async fn push_held(&self, channel: &str, mut keys: Vec<Key>, window: Duration) {
        let mut failed = 0;
        loop {
            let (ended, mut wait) = self.push().take_ended(&mut keys, window);
            if !ended.is_empty() {
                match self.push_ended(channel, &ended).await {
                    Ok(()) => failed = 0,
                    Err(err) => {
                        tracing::warn!(
                            code = err.code().as_str(),
                            "pushing what was held back failed"
                        );
                        failed += 1;
                        for (key, held) in ended {
                            if failed < HELD_TRIES {
                                self.push().give_back(key.clone(), held);
                                keys.push(key);
                                wait = Some(wait.map_or(window, |w| w.min(window)));
                            } else {
                                // No window stays open for a push that will not come.
                                self.push().close(&key);
                            }
                        }
                    }
                }
            }
            let Some(wait) = wait else { return };
            tokio::time::sleep(wait).await;
        }
    }

    /// One push for each of `ended`, by the rules as they are now, of what is neither deleted nor
    /// read meanwhile. Fails before anything is pushed.
    async fn push_ended(&self, channel: &str, ended: &[(Key, Held)]) -> ChatResult<()> {
        let Some(channel) = access::channel(self.pool(), channel).await? else {
            return Ok(());
        };
        let viewers = access::channel_viewers(self, &channel).await?;
        let recipients: Vec<String> = (ended.iter().map(|(key, _)| key.0.clone()))
            .filter(|fid| viewers.contains(fid))
            .collect();
        let listeners = self.listeners(&channel, &recipients).await?;
        let messages = ended.iter().flat_map(|(_, held)| &held.0);
        let ids: Vec<&str> = messages.clone().map(|m| m.id.as_str()).collect();
        let threads: Vec<&str> = messages.filter_map(|m| m.thread.as_deref()).collect();
        let exist: HashSet<String> =
            sqlx::query_scalar("SELECT id FROM chat_messages WHERE id = ANY($1)")
                .bind(&ids)
                .fetch_all(self.pool())
                .await?
                .into_iter()
                .collect();
        // The read markers, by member and by thread; `None` for the channel itself.
        let read: HashMap<(String, Option<String>), Option<String>> = sqlx::query_as::<_, ReadRow>(
            "SELECT fid, NULL, last_read_id FROM chat_read_states \
             WHERE channel_id = $1 AND fid = ANY($2) \
             UNION ALL SELECT fid, thread_id, last_read_id FROM chat_thread_reads \
             WHERE thread_id = ANY($3) AND fid = ANY($2)",
        )
        .bind(&channel.id)
        .bind(&recipients)
        .bind(&threads)
        .fetch_all(self.pool())
        .await?
        .into_iter()
        .map(|(fid, thread, last)| ((fid, thread), last))
        .collect();
        for (key, held) in ended {
            let unread = |m: &&HeldMessage| {
                let last = read.get(&(key.0.clone(), m.thread.clone()));
                exist.contains(&m.id) && last.and_then(Option::as_ref) < Some(&m.id)
            };
            let left = Held(held.0.iter().filter(unread).cloned().collect());
            let mentioned = left.0.iter().any(|m| m.mentioned);
            let sub = (listeners.subs.iter()).find(|sub| sub.1 == key.0 && sub.2 == key.1);
            match sub {
                Some(sub) if !left.0.is_empty() && self.wakes(&listeners, sub, mentioned) => {
                    self.push_to(&channel, sub, left.kind(), left.in_thread());
                }
                _ => self.push().close(key),
            }
        }
        Ok(())
    }

    async fn listeners(&self, channel: &ChannelRow, fids: &[String]) -> ChatResult<Listeners> {
        let mut listeners = Listeners {
            subs: Vec::new(),
            prefs: Vec::new(),
            dm: channel.community_id.is_none(),
            now: now_ms(),
        };
        let fids: Vec<&String> = fids
            .iter()
            .filter(|fid| super::access::server_admits(self, fid))
            .collect();
        if fids.is_empty() {
            return Ok(listeners);
        }
        listeners.subs = sqlx::query_as(
            "SELECT id, fid, session_id, endpoint, p256dh, auth FROM chat_push_subscriptions \
             WHERE fid = ANY($1)",
        )
        .bind(&fids)
        .fetch_all(self.pool())
        .await?;
        if listeners.subs.is_empty() {
            return Ok(listeners);
        }
        listeners.prefs = sqlx::query_as(
            "SELECT fid, scope, scope_id, level, muted_until FROM chat_notification_settings \
             WHERE fid = ANY($1) AND ((scope = 'channel' AND scope_id = $2) \
             OR (scope = 'community' AND scope_id = $3))",
        )
        .bind(&fids)
        .bind(&channel.id)
        .bind(channel.community_id.as_deref().unwrap_or(""))
        .fetch_all(self.pool())
        .await?;
        Ok(listeners)
    }

    /// Whether a message wakes the device now: not connected, not on do-not-disturb, and the
    /// member's settings want it.
    fn wakes(&self, listeners: &Listeners, sub: &Sub, mentioned: bool) -> bool {
        let (fid, session) = (&sub.1, &sub.2);
        !self.presence().is_connected(fid, session)
            && self.presence().effective(fid) != "dnd"
            && wanted(
                &listeners.prefs(fid, "channel"),
                &listeners.prefs(fid, "community"),
                listeners.dm,
                mentioned,
                listeners.now,
            )
    }

    /// `thread`: the push is of a mention in a thread, which the client is told (§2.21.5).
    fn push_to(&self, channel: &ChannelRow, sub: &Sub, kind: Kind, thread: bool) {
        let (sub_id, _, _, endpoint, p256dh, auth) = sub;
        let (Ok(p256dh), Ok(auth)) = (B64.decode(p256dh), B64.decode(auth)) else {
            return;
        };
        let mut payload = json!({ "v": 1, "kind": kind.name() });
        if let Some(c) = &channel.community_id {
            payload["community_id"] = c.clone().into();
        }
        payload["channel_id"] = channel.id.clone().into();
        if thread {
            payload["thread"] = true.into();
        }
        let job = Job {
            sub_id: sub_id.clone(),
            endpoint: endpoint.clone(),
            p256dh,
            auth,
            payload: payload.to_string().into_bytes(),
            // Whatever the member asked to be told of: a sleeping phone gets nothing less than
            // high until it is picked up (spec §2.21.4).
            urgent: true,
            topic: B64.encode(&Sha256::digest(channel.id.as_bytes())[..24]),
            ttl: TTL_SECS,
        };
        let state = self.clone();
        tokio::spawn(async move { state.deliver(job).await });
    }

    /// Whether a ring for `fid` in the DM `channel_id` is silent: the DM is muted or its level
    /// is `none`, or the actor is on do-not-disturb (voice §3.2).
    pub(crate) async fn call_muted(&self, fid: &str, channel_id: &str) -> bool {
        if self.presence().effective(fid) == "dnd" {
            return true;
        }
        let row: Option<(Option<String>, Option<i64>)> = sqlx::query_as(
            "SELECT level, muted_until FROM chat_notification_settings \
             WHERE fid = $1 AND scope = 'channel' AND scope_id = $2",
        )
        .bind(fid)
        .bind(channel_id)
        .fetch_optional(self.pool())
        .await
        .unwrap_or(None);
        row.is_some_and(|(level, until)| {
            level.as_deref() == Some("none") || until.is_some_and(|t| t > now_ms())
        })
    }

    /// Sends a call push (voice §3.5): kind `call` to the devices of `fid` with a subscription
    /// and no live gateway connection, or `call_end` to `only` (the devices that got `call`).
    /// Urgent, TTL 60 s, one topic per call, never coalesced. Returns the sessions pushed to.
    pub(crate) async fn push_call(
        &self,
        fid: &str,
        kind: &str,
        channel_id: &str,
        call_id: &str,
        only: Option<&[String]>,
    ) -> Vec<String> {
        if !super::access::server_admits(self, fid) {
            return Vec::new();
        }
        let subs: Vec<(String, String, String, String, String)> = sqlx::query_as(
            "SELECT id, session_id, endpoint, p256dh, auth FROM chat_push_subscriptions \
             WHERE fid = $1",
        )
        .bind(fid)
        .fetch_all(self.pool())
        .await
        .unwrap_or_default();
        let topic = B64.encode(&Sha256::digest(call_id.as_bytes())[..24]);
        let payload = json!({
            "v": 1, "kind": kind, "channel_id": channel_id, "call_id": call_id,
        })
        .to_string()
        .into_bytes();
        let mut sent = Vec::new();
        for (sub_id, session, endpoint, p256dh, auth) in subs {
            let wanted = match only {
                Some(sessions) => sessions.contains(&session),
                None => !self.presence().is_connected(fid, &session),
            };
            let (Ok(p256dh), Ok(auth)) = (B64.decode(&p256dh), B64.decode(&auth)) else {
                continue;
            };
            if !wanted {
                continue;
            }
            let job = Job {
                sub_id,
                endpoint,
                p256dh,
                auth,
                payload: payload.clone(),
                urgent: true,
                topic: topic.clone(),
                ttl: 60,
            };
            sent.push(session);
            let state = self.clone();
            tokio::spawn(async move { state.deliver(job).await });
        }
        sent
    }

    /// Sends a push once; a retryable failure is stored for the due-job sender (spec §2.21.6).
    async fn deliver(&self, job: Job) {
        match self.attempt(&job).await {
            Outcome::Done | Outcome::Drop => {}
            Outcome::Gone => self.forget_subscription(&job.sub_id).await,
            // A call push is worthless once its TTL has passed: no retries (voice §3.5).
            Outcome::Retry(_) if job.ttl < TTL_SECS => {}
            Outcome::Retry(after) => {
                let now = now_ms();
                let wait = after.unwrap_or(BACKOFF[0]);
                let stored = sqlx::query(
                    "INSERT INTO chat_push_jobs (id, sub_id, payload, urgent, topic, attempt, \
                     next_attempt_at, created_at, expires_at) \
                     VALUES ($1, $2, $3, $4, $5, 1, $6, $7, $8)",
                )
                .bind(ulid())
                .bind(&job.sub_id)
                .bind(&job.payload)
                .bind(job.urgent)
                .bind(&job.topic)
                .bind(now + millis(wait))
                .bind(now)
                .bind(now + i64::from(TTL_SECS) * 1000)
                .execute(self.pool())
                .await;
                match stored {
                    Ok(_) => self.drain_later(wait),
                    Err(err) => tracing::warn!(%err, "storing a push retry failed"),
                }
            }
        }
    }

    async fn forget_subscription(&self, sub_id: &str) {
        let _ = sqlx::query("DELETE FROM chat_push_subscriptions WHERE id = $1")
            .bind(sub_id)
            .execute(self.pool())
            .await;
    }

    /// One attempt: encrypts the payload for the subscription and posts it.
    async fn attempt(&self, job: &Job) -> Outcome {
        let Ok(secret) = self.vapid_secret().await else {
            return Outcome::Drop;
        };
        let Ok(body) =
            webpush::encrypt(&job.payload, &job.p256dh, &job.auth, &mut rand::rngs::OsRng)
        else {
            return Outcome::Drop;
        };
        self.send_once(job, &secret, &body).await
    }

    /// Sends the stored retries that are due after `wait`, and keeps going while any remain.
    fn drain_later(&self, wait: Duration) {
        let state = self.clone();
        tokio::spawn(async move {
            let mut wait = wait;
            loop {
                tokio::time::sleep(wait).await;
                match state.run_due_pushes().await {
                    Ok(Some(next)) => wait = next,
                    Ok(None) => break,
                    Err(err) => {
                        tracing::warn!(code = err.code().as_str(), "sending push retries failed");
                        break;
                    }
                }
            }
        });
    }

    /// Drops expired retries, sends the due ones and returns the wait until the next one (none
    /// when nothing is pending). Also resumes the retries left over by a restart.
    pub(crate) async fn run_due_pushes(&self) -> ChatResult<Option<Duration>> {
        let now = now_ms();
        sqlx::query("DELETE FROM chat_push_jobs WHERE expires_at <= $1")
            .bind(now)
            .execute(self.pool())
            .await?;
        loop {
            // Claiming moves the due time ahead, so concurrent senders skip the job and a
            // crash during the send only delays it.
            let claimed: Option<(String, String, Vec<u8>, bool, String, i32)> = sqlx::query_as(
                "UPDATE chat_push_jobs SET next_attempt_at = $1 + 120000 WHERE id = ( \
                 SELECT id FROM chat_push_jobs WHERE next_attempt_at <= $1 \
                 ORDER BY next_attempt_at LIMIT 1 FOR UPDATE SKIP LOCKED) \
                 RETURNING id, sub_id, payload, urgent, topic, attempt",
            )
            .bind(now_ms())
            .fetch_optional(self.pool())
            .await?;
            let Some((id, sub_id, payload, urgent, topic, made)) = claimed else {
                break;
            };
            let sub: Option<(String, String, String, String)> = sqlx::query_as(
                "SELECT endpoint, p256dh, auth, fid FROM chat_push_subscriptions WHERE id = $1",
            )
            .bind(&sub_id)
            .fetch_optional(self.pool())
            .await?;
            let sub = sub.filter(|(.., fid)| super::access::server_admits(self, fid));
            let keys = sub.and_then(|(endpoint, p256dh, auth, _)| {
                Some((endpoint, B64.decode(p256dh).ok()?, B64.decode(auth).ok()?))
            });
            let outcome = match keys {
                Some((endpoint, p256dh, auth)) => {
                    let job = Job {
                        sub_id: sub_id.clone(),
                        endpoint,
                        p256dh,
                        auth,
                        payload,
                        urgent,
                        topic,
                        ttl: TTL_SECS,
                    };
                    self.attempt(&job).await
                }
                None => Outcome::Drop,
            };
            let made = usize::try_from(made)
                .unwrap_or(usize::MAX)
                .saturating_add(1);
            match outcome {
                Outcome::Retry(after) if made <= BACKOFF.len() => {
                    let wait = after.unwrap_or(BACKOFF[made - 1]);
                    sqlx::query(
                        "UPDATE chat_push_jobs SET attempt = $2, next_attempt_at = $3 \
                         WHERE id = $1",
                    )
                    .bind(&id)
                    .bind(i32::try_from(made).unwrap_or(i32::MAX))
                    .bind(now_ms() + millis(wait))
                    .execute(self.pool())
                    .await?;
                    continue;
                }
                Outcome::Gone => self.forget_subscription(&sub_id).await,
                _ => {}
            }
            sqlx::query("DELETE FROM chat_push_jobs WHERE id = $1")
                .bind(&id)
                .execute(self.pool())
                .await?;
        }
        let next: Option<i64> =
            sqlx::query_scalar("SELECT min(next_attempt_at) FROM chat_push_jobs")
                .fetch_one(self.pool())
                .await?;
        Ok(next.map(|at| {
            Duration::from_millis(u64::try_from(at - now_ms()).unwrap_or(0)).max(MIN_RETRY_AFTER)
        }))
    }

    async fn send_once(&self, job: &Job, secret: &[u8], body: &[u8]) -> Outcome {
        let allow_local = self.settings().push_allow_local_endpoints;
        // Checked when it was stored, maybe by an older rule.
        if check_endpoint(&job.endpoint, allow_local).is_err() {
            return Outcome::Gone;
        }
        let Ok(url) = url::Url::parse(&job.endpoint) else {
            return Outcome::Drop;
        };
        let exp = now_ms().unsigned_abs() / 1000 + VAPID_SECS;
        let Ok(auth) = webpush::vapid_authorization(
            secret,
            &url.origin().ascii_serialization(),
            &format!("https://{}", self.host()),
            exp,
        ) else {
            return Outcome::Drop;
        };
        let response = self
            .push()
            .client(allow_local)
            .post(url)
            .header("Authorization", auth)
            .header("Content-Encoding", "aes128gcm")
            .header("Content-Type", "application/octet-stream")
            .header("TTL", job.ttl.to_string())
            .header("Urgency", if job.urgent { "high" } else { "normal" })
            .header("Topic", &job.topic)
            .body(body.to_vec())
            .send()
            .await;
        let Ok(response) = response else {
            return Outcome::Retry(None);
        };
        let status = response.status();
        if status.is_success() {
            Outcome::Done
        } else if status == StatusCode::NOT_FOUND || status == StatusCode::GONE {
            Outcome::Gone
        } else if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
            let after = response
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(retry_after);
            Outcome::Retry(after)
        } else {
            tracing::warn!(status = status.as_u16(), "push service refused a push");
            Outcome::Drop
        }
    }

    /// Housekeeping: forgets old coalescing entries.
    pub(crate) fn sweep_push(&self) {
        self.push()
            .prune(Duration::from_secs(self.settings().push_coalesce_secs));
    }

    /// Housekeeping: sends the stored retries that are due. The sweeper's first run resumes
    /// the ones left over by a restart.
    pub(crate) async fn resume_pushes(&self) -> ChatResult<()> {
        self.run_due_pushes().await.map(drop)
    }

    /// A device's subscription ends with its session (spec §2.21.1).
    pub(crate) async fn drop_push_subscription(&self, fid: &str, session: &str) -> ChatResult<()> {
        sqlx::query("DELETE FROM chat_push_subscriptions WHERE fid = $1 AND session_id = $2")
            .bind(fid)
            .bind(session)
            .execute(self.pool())
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(level: Option<&str>, muted: Option<i64>) -> Prefs {
        Prefs {
            level: level.map(str::to_owned),
            muted_until: muted,
        }
    }

    #[test]
    fn levels_default_to_mentions_in_communities_and_all_in_dms() {
        let none = Prefs::default();
        assert!(!wanted(&none, &none, false, false, 10));
        assert!(wanted(&none, &none, false, true, 10));
        assert!(wanted(&none, &none, true, false, 10));
    }

    #[test]
    fn a_channel_overrides_its_community_and_mutes_stack() {
        assert!(wanted(
            &p(Some("all"), None),
            &p(Some("none"), None),
            false,
            false,
            10
        ));
        assert!(!wanted(
            &p(Some("none"), None),
            &p(Some("all"), None),
            false,
            true,
            10
        ));
        assert!(wanted(
            &p(None, None),
            &p(Some("all"), None),
            false,
            false,
            10
        ));
        assert!(!wanted(
            &p(None, Some(11)),
            &p(Some("all"), None),
            false,
            true,
            10
        ));
        assert!(!wanted(
            &p(None, None),
            &p(Some("all"), Some(11)),
            false,
            true,
            10
        ));
        assert!(wanted(
            &p(None, Some(10)),
            &p(Some("all"), None),
            false,
            false,
            10
        ));
    }

    #[test]
    fn endpoints_must_be_public_https() {
        for ok in [
            "https://fcm.googleapis.com/fcm/send/abc",
            "https://push.example:8443/x",
        ] {
            assert!(check_endpoint(ok, false).is_ok(), "{ok}");
        }
        for bad in [
            "http://push.example/x",
            "https://localhost/x",
            "https://a.localhost/x",
            "https://127.0.0.1/x",
            "https://0.0.0.0/x",
            "https://10.0.0.1/x",
            "https://172.16.0.1/x",
            "https://[::1]/x",
            "https://[fd00::1]/x",
            "https://[::ffff:127.0.0.1]/x",
            "file:///etc/passwd",
        ] {
            assert!(check_endpoint(bad, false).is_err(), "{bad}");
        }
        assert!(check_endpoint("http://127.0.0.1:9/x", true).is_ok());
        assert!(check_endpoint(&format!("https://a.example/{}", "x".repeat(2100)), true).is_err());
    }

    fn held(kind: Kind, id: &str) -> Held {
        Held(vec![HeldMessage {
            id: id.to_owned(),
            thread: None,
            kind,
            mentioned: kind == Kind::Mention,
        }])
    }

    #[test]
    fn push_endpoints_must_be_public_addresses() {
        for host in [
            "100.64.0.1",
            "192.0.0.1",
            "198.18.0.1",
            "240.0.0.1",
            "0.1.2.3",
            "[64:ff9b::a00:1]",
            "[2002:c0a8:1::1]",
            "[::ffff:127.0.0.1]",
            "127.0.0.1",
            "a.localhost",
        ] {
            let url = format!("https://{host}/p");
            assert!(check_endpoint(&url, false).is_err(), "{host}");
            assert!(check_endpoint(&url, true).is_ok(), "{host}");
        }
        for host in ["93.184.216.34", "[2606:4700::1111]", "push.example.org"] {
            assert!(
                check_endpoint(&format!("https://{host}/p"), false).is_ok(),
                "{host}"
            );
        }
    }

    #[test]
    fn the_window_lets_urgent_pushes_through_a_plain_one() {
        let hub = PushHub::default();
        let key = || ("a".to_owned(), "s".to_owned(), "c".to_owned());
        let w = Duration::from_secs(60);
        let admit = |kind, w| hub.admit(key(), held(kind, "1"), w);
        assert_eq!(admit(Kind::Message, w), Admit::Now);
        assert_eq!(admit(Kind::Message, w), Admit::First);
        assert_eq!(admit(Kind::Mention, w), Admit::Now);
        // The message held back before the mention still waits, so somebody looks already.
        assert_eq!(admit(Kind::Mention, w), Admit::Held);
        assert_eq!(admit(Kind::Message, w), Admit::Held);
        let other = ("a".into(), "s".into(), "other".into());
        assert_eq!(hub.admit(other, held(Kind::Message, "1"), w), Admit::Now);
        // The mention that waits is more than a message tells of.
        assert_eq!(admit(Kind::Message, Duration::ZERO), Admit::Now);
        assert!(hub.windows()[&key()].held.is_some());
        assert_eq!(admit(Kind::Mention, Duration::ZERO), Admit::Now);
        assert!(hub.windows()[&key()].held.is_none());
    }

    #[test]
    fn what_is_held_back_is_taken_once_when_the_window_ends() {
        let hub = PushHub::default();
        let key: Key = ("a".into(), "s".into(), "c".into());
        let w = Duration::from_secs(60);
        for (kind, id) in [
            (Kind::Message, "1"),
            (Kind::Message, "2"),
            (Kind::Message, "3"),
        ] {
            hub.admit(key.clone(), held(kind, id), w);
        }
        let mut keys = vec![key.clone()];
        let (ended, wait) = hub.take_ended(&mut keys, w);
        assert!(ended.is_empty() && wait.is_some_and(|t| t <= w) && keys.len() == 1);
        hub.prune(Duration::ZERO);
        assert!(hub.windows().is_empty(), "never kept without end");

        hub.admit(key.clone(), held(Kind::Message, "1"), w);
        hub.admit(key.clone(), held(Kind::Message, "2"), w);
        hub.admit(key.clone(), held(Kind::Message, "3"), w);
        let (ended, wait) = hub.take_ended(&mut keys, Duration::ZERO);
        // The first went out at once.
        let all = held(Kind::Message, "2").and(held(Kind::Message, "3"));
        assert_eq!(ended, [(key.clone(), all)]);
        assert!(wait.is_none() && keys.is_empty());
        // It opened a window; nothing is held back in that.
        assert_eq!(hub.take_ended(&mut vec![key.clone()], w).0, []);
        assert_eq!(
            hub.admit(key.clone(), held(Kind::Message, "4"), w),
            Admit::First
        );
        // Not closed while something waits in it.
        hub.close(&key);
        assert_eq!(hub.windows().len(), 1);
        hub.take_ended(&mut vec![key.clone()], Duration::ZERO);
        hub.close(&key);
        assert!(hub.windows().is_empty());
    }

    #[test]
    fn what_is_held_back_together_is_bounded_and_as_urgent_as_the_most_urgent() {
        let mut both = held(Kind::Mention, "0");
        for n in 1..=20 {
            both = both.and(held(Kind::Message, &n.to_string()));
        }
        assert_eq!(both.kind(), Kind::Mention);
        let ids: Vec<&str> = both.0.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(ids, ["0", "13", "14", "15", "16", "17", "18", "19", "20"]);
    }

    #[test]
    fn what_could_not_be_pushed_waits_for_another_window() {
        let hub = PushHub::default();
        let key: Key = ("a".into(), "s".into(), "c".into());
        let w = Duration::from_secs(60);
        hub.admit(key.clone(), held(Kind::Message, "1"), w);
        hub.admit(key.clone(), held(Kind::Message, "2"), w);
        let mut keys = vec![key.clone()];
        let (ended, _) = hub.take_ended(&mut keys, Duration::ZERO);
        hub.admit(key.clone(), held(Kind::Message, "3"), w);
        for (key, held) in ended {
            hub.give_back(key, held);
        }
        let (ended, _) = hub.take_ended(&mut vec![key.clone()], Duration::ZERO);
        let all = held(Kind::Message, "2").and(held(Kind::Message, "3"));
        assert_eq!(ended, [(key, all)]);
    }

    #[test]
    fn retry_after_is_clamped() {
        assert_eq!(retry_after("0"), Some(MIN_RETRY_AFTER));
        assert_eq!(retry_after("30"), Some(Duration::from_secs(30)));
        assert_eq!(retry_after("999999"), Some(MAX_RETRY_AFTER));
        assert_eq!(retry_after("Wed, 21 Oct 2026 07:28:00 GMT"), None);
    }
}
