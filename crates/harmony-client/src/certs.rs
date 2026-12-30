// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! A [`CertResolver`] that fetches other sessions' ID-Certs over HTTP (core §9.6, §9.7.1).
//!
//! The engine asks synchronously. The first question about a session answers
//! [`Lookup::Pending`] and starts a fetch from the actor's home server: its server certificate
//! (`/idcert/server`, self-signed, for the domain) and the actor's certificates
//! (`/idcert/actor/{fid}`). Everything is verified before it is believed: the server
//! certificate is self-signed and valid, every actor certificate verifies against it, is the
//! requested actor's and session's, and carries cache validity information the home server
//! signed. The result is kept until the information's `cacheNotValidAfter` (but at most
//! [`MAX_AGE`]), then fetched again. [`HttpCertResolver::updated`] fires after every fetch, so
//! the application can retry what was waiting.

use crate::address::check_server_url;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::rt::Instant;

use harmony_core::certs::{IdCert, IdCsr};
use harmony_core::fid::Fid;
use harmony_core::keys::SigningKey;
use harmony_core::message::CacheValidity;
use harmony_core::session_id::SessionId;
use harmony_e2ee::approval::Statements;
use harmony_e2ee::{CertResolver, Lookup, SessionCerts};
use serde_json::Value;
use tokio::sync::Notify;

/// The answers about certificates of some time in the past that are kept.
const MAX_PAST: usize = 512;
const CORE: &str = "/.p2/core/v1";
/// Longest time an answer is used without asking again, whatever the server allows.
pub const MAX_AGE: Duration = Duration::from_secs(300);
/// How long a failed fetch is left alone before the next question starts another.
const RETRY_AFTER: Duration = Duration::from_secs(3);
/// How far back the point-in-time query looks, so the server does not call it "in the future".
const SKEW_SECS: u64 = 5;
/// The longest pause before those who wait are told to ask again after failures in a row.
const LONGEST_PAUSE: Duration = Duration::from_mins(10);

/// Certificates of one session that are looked at to see whether it ended.
const MAX_RENEWALS: usize = 50;
/// Largest answer that is read.
const MAX_ANSWER: usize = 1024 * 1024;
/// Largest list of approval statements that is read: a provider serves at most 6 MiB of approvals,
/// and the revocations besides.
const MAX_APPROVALS: usize = 16 * 1024 * 1024;
/// Most bytes of approval statements that are cached of all actors together.
const MAX_CACHED_APPROVALS: usize = 64 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(10);
/// How many sessions' certificates are fetched at a time.
const FETCHES_AT_ONCE: usize = 32;
/// How many of those may be of one domain: a server that does not answer keeps only these.
const FETCHES_PER_DOMAIN: usize = 6;
/// The longest a blocking lookup waits; the fetch goes on after it.
#[cfg(not(target_arch = "wasm32"))]
const BLOCKING_WAIT: Duration = Duration::from_secs(2);
/// Approval statements that do not name the session asked about are fetched again after this,
/// so that a device approved a moment ago is seen.
const APPROVALS_FRESH: Duration = Duration::from_secs(2);
const CHAT: &str = "/.p2/harmony-chat/v0";

type Key = (String, String);

enum Entry {
    Found {
        certs: Box<SessionCerts>,
        until: Instant,
    },
    Unknown {
        since: Instant,
    },
    Failed {
        at: Instant,
        /// How often in a row.
        times: u32,
    },
}

/// How long after the last of `times` failures in a row those who wait are told to ask again.
fn pause_after(times: u32) -> Duration {
    let factor = 2u32.saturating_pow(times.saturating_sub(1));
    RETRY_AFTER.saturating_mul(factor).min(LONGEST_PAUSE)
}

#[derive(Default)]
struct State {
    entries: HashMap<Key, Entry>,
    inflight: HashSet<Key>,
    /// Device approval statements by actor (harmony-chat §4.2.7), with when they were fetched.
    approvals: HashMap<String, (Arc<Statements>, Instant, usize)>,
    /// The questions for them under way, by number: the answer to one that is not here any more
    /// is dropped.
    approvals_inflight: HashMap<String, Question>,
    approvals_asked: u64,
    /// Domains that did not answer a blocking lookup in time, with when: nothing waits for
    /// them for a while.
    #[cfg(not(target_arch = "wasm32"))]
    slow: HashMap<String, Instant>,
}

/// A question for an actor's approval statements under way.
struct Question {
    number: u64,
    /// It is only for the marks of messages ([`CertResolver::ask_approvals`]): nothing waits for
    /// the answer, so it may stand in line, and nobody is told that it came.
    in_background: bool,
    /// It stands in line and has not been sent.
    queued: bool,
}

struct Shared {
    http: reqwest::Client,
    /// Server URLs by domain, for hosts that are not `https://<domain>`.
    servers: Mutex<HashMap<String, String>>,
    discovery: crate::discovery::Discovery,
    state: Mutex<State>,
    updated: Arc<Notify>,
    fetches: tokio::sync::Semaphore,
    domain_fetches: Mutex<HashMap<String, Arc<tokio::sync::Semaphore>>>,
}

/// Resolves certificates over HTTP. Cheap to clone.
#[derive(Clone)]
pub struct HttpCertResolver {
    shared: Arc<Shared>,
    #[cfg(not(target_arch = "wasm32"))]
    runtime: tokio::runtime::Handle,
    #[cfg(not(target_arch = "wasm32"))]
    blocking: bool,
}

impl std::fmt::Debug for HttpCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HttpCertResolver")
    }
}

fn now_secs() -> u64 {
    crate::rt::unix_ms() / 1000
}

fn lock(state: &Mutex<State>) -> std::sync::MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

impl HttpCertResolver {
    /// A resolver that fetches with `http` (which decides which roots are trusted). Natively it
    /// must be created inside a Tokio runtime, whose handle runs the fetches; on wasm32 they
    /// run on the browser's event loop.
    ///
    /// # Panics
    ///
    /// Natively, outside a Tokio runtime.
    #[must_use]
    pub fn new(http: reqwest::Client) -> Self {
        Self {
            shared: Arc::new(Shared {
                http,
                fetches: tokio::sync::Semaphore::new(FETCHES_AT_ONCE),
                domain_fetches: Mutex::default(),
                servers: Mutex::new(HashMap::new()),
                discovery: crate::discovery::Discovery::default(),
                state: Mutex::new(State::default()),
                updated: Arc::new(Notify::new()),
            }),
            #[cfg(not(target_arch = "wasm32"))]
            runtime: tokio::runtime::Handle::current(),
            #[cfg(not(target_arch = "wasm32"))]
            blocking: false,
        }
    }

    /// Uses `url` for the server of `domain` instead of `https://<domain>`.
    #[must_use]
    pub fn with_server(self, domain: &str, url: &str) -> Self {
        self.set_server(domain, url);
        self
    }

    /// Uses `url` for the server of `domain` from now on.
    pub fn set_server(&self, domain: &str, url: &str) {
        self.shared
            .servers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(domain.to_owned(), url.trim_end_matches('/').to_owned());
    }

    /// Notified after every finished fetch, successful or not. One waiter is woken, and a
    /// notification that finds nobody waiting is kept for the next one.
    #[must_use]
    pub fn updated(&self) -> Arc<Notify> {
        Arc::clone(&self.shared.updated)
    }
}

impl HttpCertResolver {
    /// Makes a lookup that is not cached wait for the answer instead of answering
    /// [`Lookup::Pending`]. For callers that cannot ask again, such as processing a Welcome,
    /// which consumes the device's key package. Only on a multi-threaded Tokio runtime: the
    /// wait blocks a worker thread (`block_in_place`).
    #[cfg(not(target_arch = "wasm32"))]
    #[must_use]
    pub const fn blocking(mut self) -> Self {
        self.blocking = true;
        self
    }

    fn cached(&self, key: &Key) -> Option<Lookup<SessionCerts>> {
        let state = lock(&self.shared.state);
        match state.entries.get(key)? {
            Entry::Found { certs, until } if Instant::now() < *until => {
                Some(Lookup::Found((**certs).clone()))
            }
            Entry::Unknown { since } if since.elapsed() < RETRY_AFTER => Some(Lookup::NotFound),
            _ => None,
        }
    }
}

impl Shared {
    /// Where the server of `host` (the domain, or `domain:port`) is.
    async fn server_of(&self, host: &str, domain: &str) -> Result<String, String> {
        let booked = {
            let servers = self.servers.lock().unwrap_or_else(PoisonError::into_inner);
            servers.get(host).or_else(|| servers.get(domain)).cloned()
        };
        match booked {
            Some(url) => Ok(url),
            None => self.discovery.server_url(&self.http, host).await,
        }
    }

    /// The places for fetches from one domain.
    fn places_of(&self, domain: &str) -> Arc<tokio::sync::Semaphore> {
        Arc::clone(
            self.domain_fetches
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(domain.to_owned())
                .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(FETCHES_PER_DOMAIN))),
        )
    }
}

/// What the certificates of a session are filed under: a session ID has no space in it.
fn key_of(fid: &Fid, session: &SessionId, at: Option<u64>) -> Key {
    let session = at.map_or_else(|| session.to_string(), |at| format!("{session} {at}"));
    (fid.to_string(), session)
}

/// Fetches one session's certificates and files the answer.
/// `queued` is set while the fetch waits for one of the places all domains share.
/// `at`: those of that time, instead of the present ones.
async fn resolve(
    shared: Arc<Shared>,
    fid: Fid,
    session: SessionId,
    at: Option<u64>,
    queued: Arc<AtomicBool>,
) {
    // The domain's own place first, so that its queue takes none of the shared ones.
    let domain = shared.places_of(fid.domain());
    let _of_domain = domain.acquire().await;
    queued.store(true, Ordering::Relaxed);
    let _permit = shared.fetches.acquire().await;
    queued.store(false, Ordering::Relaxed);
    let result = fetch(&shared, &fid, &session, at).await;
    let key = key_of(&fid, &session, at);
    let entry = match result {
        Ok(Some((certs, ttl))) => Entry::Found {
            certs: Box::new(certs),
            until: Instant::now() + ttl,
        },
        Ok(None) => Entry::Unknown {
            since: Instant::now(),
        },
        Err(why) => {
            tracing::debug!(%fid, %why, "cannot fetch certificates");
            Entry::Failed {
                at: Instant::now(),
                times: 1,
            }
        }
    };
    let mut state = lock(&shared.state);
    state.inflight.remove(&key);
    // Whoever serves a statement picks its time, so there may be any number of these.
    if at.is_some() && state.entries.keys().filter(|k| k.1.contains(' ')).count() >= MAX_PAST {
        state.entries.retain(|k, _| !k.1.contains(' '));
    }
    let before = state.entries.insert(key.clone(), entry);
    let mut again = None;
    if let Some(Entry::Failed { times, .. }) = state.entries.get_mut(&key) {
        if let Some(Entry::Failed { times: earlier, .. }) = before {
            *times = times.saturating_add(earlier);
        }
        again = Some(pause_after(*times));
    }
    drop(state);
    shared.updated.notify_one();
    // Nothing else may happen that makes those who wait ask again.
    if let Some(pause) = again {
        let updated = Arc::downgrade(&shared.updated);
        crate::rt::spawn(async move {
            crate::rt::sleep_send(pause).await;
            if let Some(updated) = updated.upgrade() {
                updated.notify_one();
            }
        });
    }
}

pub(crate) fn names_session(statements: &Statements, session: &str) -> bool {
    statements
        .approvals
        .iter()
        .any(|s| s.session_id.as_deref() == Some(session))
}

impl State {
    fn new_question(&mut self, fid: &str, in_background: bool, queued: bool) -> u64 {
        self.approvals_asked += 1;
        let number = self.approvals_asked;
        let question = Question {
            number,
            in_background,
            queued,
        };
        self.approvals_inflight.insert(fid.to_owned(), question);
        number
    }

    /// Whether the question was not replaced or dropped meanwhile.
    fn is_open(&self, fid: &str, number: u64) -> bool {
        (self.approvals_inflight.get(fid)).is_some_and(|q| q.number == number)
    }
}

impl HttpCertResolver {
    /// The number of a new question for an actor's statements; `None` if one is under way. Of
    /// one in the background nobody hears, and it may take long: whoever needs the answer takes
    /// its place if it was not sent yet or if they wait for it, and else is told when it is there.
    fn start_asking(&self, fid: &str) -> Option<u64> {
        #[cfg(not(target_arch = "wasm32"))]
        let waits = self.blocking;
        #[cfg(target_arch = "wasm32")]
        let waits = false;
        let mut state = lock(&self.shared.state);
        if let Some(q) = state.approvals_inflight.get_mut(fid)
            && !(q.queued || (q.in_background && waits))
        {
            q.in_background = false;
            return None;
        }
        Some(state.new_question(fid, false, false))
    }

    fn cached_approvals(&self, fid: &str, session: &str) -> Option<Statements> {
        let state = lock(&self.shared.state);
        let (statements, at, _) = state.approvals.get(fid)?;
        let age = at.elapsed();
        (age < MAX_AGE && (age < APPROVALS_FRESH || names_session(statements, session)))
            .then(|| (**statements).clone())
    }
}

/// [`resolve_approvals`] when it is its turn, like a certificate.
async fn resolve_approvals_in_turn(shared: Arc<Shared>, fid: Fid, question: u64) {
    let domain = shared.places_of(fid.domain());
    let _of_domain = domain.acquire().await;
    let _permit = shared.fetches.acquire().await;
    {
        let mut state = lock(&shared.state);
        match state.approvals_inflight.get_mut(&fid.to_string()) {
            Some(q) if q.number == question => q.queued = false,
            _ => return,
        }
    }
    resolve_approvals(Arc::clone(&shared), fid, question).await;
}

/// Fetches an actor's approval statements from its provider and files them.
/// Drops the statements fetched longest ago, but not those of `keep`, until all are within
/// `budget`. They are fetched again when they are needed.
fn trim_approvals(
    cache: &mut HashMap<String, (Arc<Statements>, Instant, usize)>,
    budget: usize,
    keep: &str,
) {
    let mut total: usize = cache.values().map(|(_, _, size)| size).sum();
    while total > budget {
        let oldest = (cache.iter())
            .filter(|(fid, _)| *fid != keep)
            .min_by_key(|(_, (_, at, _))| *at)
            .map(|(fid, _)| fid.clone());
        let Some((_, _, size)) = oldest.and_then(|fid| cache.remove(&fid)) else {
            return;
        };
        total -= size;
    }
}

async fn resolve_approvals(shared: Arc<Shared>, fid: Fid, question: u64) {
    // The provider is reached at the actor's host, `domain` or `domain:port` (core §3.1).
    let host = fid.host();
    let found = match shared.server_of(&host, fid.domain()).await {
        Ok(base) => {
            get_json(
                &shared,
                MAX_APPROVALS,
                &format!("{base}{CHAT}/approvals/{}", crate::path::seg(&fid)),
            )
            .await
        }
        Err(why) => Err(why),
    };
    let mut state = lock(&shared.state);
    if !state.is_open(&fid.to_string(), question) {
        return;
    }
    let answered = state.approvals_inflight.remove(&fid.to_string());
    match found {
        Ok(value) => {
            let items = value.as_ref().and_then(|v| v["items"].as_array());
            let statements = items.map_or_else(Statements::default, |a| Statements::from_items(a));
            let read = statements.approvals.len() + statements.revocations.len();
            if items.is_some_and(|a| a.len() > read) {
                tracing::warn!(%fid, "some device approvals are left out: unknown or too many");
            }
            let (key, size) = (fid.to_string(), statements.size());
            state
                .approvals
                .insert(key.clone(), (Arc::new(statements), Instant::now(), size));
            trim_approvals(&mut state.approvals, MAX_CACHED_APPROVALS, &key);
        }
        // What was pinned from earlier answers stays.
        Err(why) => tracing::warn!(%fid, %why, "cannot fetch device approvals"),
    }
    drop(state);
    if answered.is_some_and(|q| !q.in_background) {
        shared.updated.notify_one();
    }
}

impl HttpCertResolver {
    /// Runs a fetch in the background: on the resolver's Tokio runtime natively (the engine may
    /// ask from outside it), on the event loop on wasm32.
    #[cfg_attr(target_arch = "wasm32", allow(clippy::unused_self))]
    fn spawn(
        &self,
        task: impl std::future::Future<Output = ()> + crate::gateway::MaybeSend + 'static,
    ) {
        #[cfg(not(target_arch = "wasm32"))]
        self.runtime.spawn(task);
        #[cfg(target_arch = "wasm32")]
        crate::rt::spawn(task);
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl HttpCertResolver {
    /// Runs a fetch and waits for it, but not for long and not at all for a domain that just
    /// kept a caller waiting: the callers hold the lock of the key storage.
    fn wait_for(
        &self,
        fid: &Fid,
        queued: &AtomicBool,
        task: impl Future<Output = ()> + Send + 'static,
    ) {
        let fid = fid.to_string();
        let domain = fid.rsplit_once('@').map_or("", |(_, d)| d).to_owned();
        let fetch = self.runtime.spawn(task);
        if lock(&self.shared.state)
            .slow
            .get(&domain)
            .is_some_and(|since| since.elapsed() < TIMEOUT)
        {
            return;
        }
        let answered = tokio::task::block_in_place(|| {
            self.runtime
                .block_on(async { tokio::time::timeout(BLOCKING_WAIT, fetch).await.is_ok() })
        });
        let mut state = lock(&self.shared.state);
        if answered {
            state.slow.remove(&domain);
        } else if !queued.load(Ordering::Relaxed) {
            // Waiting behind other domains says nothing about this one.
            state.slow.insert(domain, Instant::now());
        }
    }
}

impl CertResolver for HttpCertResolver {
    fn approvals(&self, fid: &Fid, session_id: &SessionId) -> Lookup<Statements> {
        let (key, session) = (fid.to_string(), session_id.to_string());
        if let Some(found) = self.cached_approvals(&key, &session) {
            return Lookup::Found(found);
        }
        if let Some(question) = self.start_asking(&key) {
            let task = resolve_approvals(Arc::clone(&self.shared), fid.clone(), question);
            #[cfg(not(target_arch = "wasm32"))]
            if self.blocking {
                // These fetches wait for no place.
                self.wait_for(fid, &AtomicBool::new(false), task);
                return lock(&self.shared.state)
                    .approvals
                    .get(&key)
                    .map_or(Lookup::Pending, |(s, ..)| Lookup::Found((**s).clone()));
            }
            self.spawn(task);
        }
        Lookup::Pending
    }

    fn known_approvals(&self, fid: &Fid) -> Option<Arc<Statements>> {
        let state = lock(&self.shared.state);
        let (statements, at, _) = state.approvals.get(&fid.to_string())?;
        (at.elapsed() < MAX_AGE).then(|| Arc::clone(statements))
    }

    fn ask_approvals(&self, fid: &Fid, _: &SessionId) -> Lookup<Statements> {
        let key = fid.to_string();
        let question = {
            let mut state = lock(&self.shared.state);
            state.approvals.remove(&key);
            let before = state.approvals_inflight.get(&key);
            if before.is_some_and(|q| q.queued) {
                // It will be sent later than now.
                return Lookup::Pending;
            }
            // Whoever waits for the one before is told about this one.
            let in_background = before.is_none_or(|q| q.in_background);
            state.new_question(&key, in_background, true)
        };
        self.spawn(resolve_approvals_in_turn(
            Arc::clone(&self.shared),
            fid.clone(),
            question,
        ));
        Lookup::Pending
    }

    fn forget_approvals(&self, fid: &Fid) {
        let mut state = lock(&self.shared.state);
        state.approvals.remove(&fid.to_string());
        state.approvals_inflight.remove(&fid.to_string());
    }

    fn session_certs(&self, fid: &Fid, session_id: &SessionId) -> Lookup<SessionCerts> {
        self.look_up(fid, session_id, None)
    }

    fn session_certs_at(&self, fid: &Fid, session_id: &SessionId, at: u64) -> Lookup<SessionCerts> {
        // The server answers for no time that it takes for the future.
        let latest = now_secs().saturating_sub(SKEW_SECS);
        if at > latest {
            return self.session_certs(fid, session_id);
        }
        self.look_up(fid, session_id, Some(at))
    }
}

impl HttpCertResolver {
    fn look_up(&self, fid: &Fid, session_id: &SessionId, at: Option<u64>) -> Lookup<SessionCerts> {
        let key = key_of(fid, session_id, at);
        if let Some(answer) = self.cached(&key) {
            return answer;
        }
        let mut state = lock(&self.shared.state);
        let start = !matches!(
            state.entries.get(&key),
            Some(Entry::Failed { at, .. }) if at.elapsed() < RETRY_AFTER
        );
        if start && state.inflight.insert(key.clone()) {
            drop(state);
            let queued = Arc::new(AtomicBool::new(false));
            let task = resolve(
                Arc::clone(&self.shared),
                fid.clone(),
                session_id.clone(),
                at,
                Arc::clone(&queued),
            );
            #[cfg(not(target_arch = "wasm32"))]
            if self.blocking {
                self.wait_for(fid, &queued, task);
                return self.cached(&key).unwrap_or(Lookup::Pending);
            }
            self.spawn(task);
        }
        Lookup::Pending
    }
}

/// What a fetch found: `Ok(None)` for "definitely not there", `Err` when it is not known.
async fn fetch(
    shared: &Shared,
    fid: &Fid,
    session: &SessionId,
    past: Option<u64>,
) -> Result<Option<(SessionCerts, Duration)>, String> {
    // The server certificate names the bare domain; the server is reached at the actor's
    // host, `domain` or `domain:port` (core §3.1).
    let domain = fid.domain();
    let host = fid.host();
    let base = shared.server_of(&host, domain).await?;
    let now = now_secs();
    let home = get_bundle(shared, &format!("{base}{CORE}/idcert/server"))
        .await?
        .ok_or("the server has no certificate")?;
    check_server_cert(domain, &home, now)?;
    let mut bundles = actor_bundles(shared, &base, fid, past).await?;
    bundles.retain(|b| b.cert.session_id() == Some(session));
    if bundles.is_empty() && past.is_none() {
        // Invalidated certificates only show in a point-in-time query.
        bundles = actor_bundles(shared, &base, fid, Some(now.saturating_sub(SKEW_SECS))).await?;
        bundles.retain(|b| b.cert.session_id() == Some(session));
    }
    let mut certs = Vec::new();
    let mut revoked: Option<u64> = None;
    let mut until = now + MAX_AGE.as_secs();
    until = until.min(home.cache.not_valid_after);
    for b in bundles {
        if b.cert.fid() != Some(fid) {
            continue;
        }
        // The home server's clock may be a little ahead of ours.
        let at = past.unwrap_or_else(|| now.max(b.cache.not_valid_before.min(now + SKEW_SECS)));
        if b.cert.verify(&home.cert, at).is_err() || b.cache.verify(&b.cert, &home.cert).is_err() {
            tracing::warn!(%fid, "ignoring a certificate that does not verify");
            continue;
        }
        if let Some(t) = b.cache.invalidated_at {
            revoked = Some(revoked.map_or(t, |r| r.min(t)));
        }
        if past.is_none() {
            until = until.min(b.cache.not_valid_after);
        }
        certs.push(b.cert);
    }
    if certs.is_empty() {
        return Ok(None);
    }
    let ttl = Duration::from_secs(until.saturating_sub(now));
    Ok(Some((
        SessionCerts {
            home_server: home.cert,
            certs,
            revoked_at: revoked.map(|t| t.saturating_mul(1000)),
        },
        ttl,
    )))
}

impl HttpCertResolver {
    /// Whether the server gave up the certificates of `session`, which had one at `since`
    /// (seconds): the session cannot come back. It has not ended like that if its last
    /// certificate is valid or has just run out. An old certificate also ends when a new one
    /// takes its place, so the later ones are looked at too.
    ///
    /// # Errors
    ///
    /// If the server does not answer or its answer does not verify.
    pub(crate) async fn session_was_ended(
        &self,
        fid: &Fid,
        session: &SessionId,
        since: u64,
    ) -> Result<bool, String> {
        let base = lock_servers(&self.shared)
            .get(fid.domain())
            .cloned()
            .ok_or("no server")?;
        let now = now_secs();
        let home = get_bundle(&self.shared, &format!("{base}{CORE}/idcert/server"))
            .await?
            .ok_or("the server has no certificate")?;
        check_server_cert(fid.domain(), &home, now)?;
        let (mut at, mut given_up) = (since, false);
        for round in 0..=MAX_RENEWALS {
            if round == MAX_RENEWALS {
                return Ok(false);
            }
            if at > now {
                break;
            }
            let bundles = actor_bundles(&self.shared, &base, fid, Some(at)).await?;
            // When the last of them ends, and whether it was given up then.
            let mut last = None;
            for b in bundles {
                if b.cert.session_id() != Some(session) || b.cert.fid() != Some(fid) {
                    continue;
                }
                (b.cert.verify(&home.cert, at)).map_err(|_| "a certificate does not verify")?;
                (b.cache.verify(&b.cert, &home.cert)).map_err(|_| "forged cache information")?;
                // The server also gives up those that ran out before.
                let end = match b.cache.invalidated_at {
                    Some(t) => (t, true),
                    None => (b.cert.validity().not_after.saturating_add(1), false),
                };
                last = last.max(Some(end));
            }
            let Some((end, invalidated)) = last else {
                break;
            };
            given_up = invalidated;
            // The server shows one that was given up for every time until it runs out. That it was
            // is known then, and nothing took its place.
            if end <= at {
                break;
            }
            // From this second on, one for a new key takes its place.
            at = end;
        }
        if !given_up {
            return Ok(false);
        }
        // The server's clock may be ahead of this one: what it shows for its present decides.
        let present = actor_bundles(&self.shared, &base, fid, None).await?;
        Ok(!present
            .iter()
            .any(|b| b.cert.session_id() == Some(session) && b.cache.invalidated_at.is_none()))
    }
}

fn lock_servers(shared: &Shared) -> std::sync::MutexGuard<'_, HashMap<String, String>> {
    (shared.servers.lock()).unwrap_or_else(PoisonError::into_inner)
}

struct Bundle {
    cert: IdCert,
    cache: CacheValidity,
}

fn parse_bundle(value: &Value) -> Result<Bundle, String> {
    let mut object = value.as_object().cloned().ok_or("not an object")?;
    let pem = object
        .remove("idCert")
        .and_then(|v| v.as_str().map(str::to_owned))
        .ok_or("no idCert")?;
    let cert = IdCert::from_pem(&pem).map_err(|e| format!("idCert: {e}"))?;
    let cache: CacheValidity = serde_json::from_value(Value::Object(object))
        .map_err(|e| format!("cache information: {e}"))?;
    Ok(Bundle { cert, cache })
}

/// Why there is no answer.
pub(crate) enum NoAnswer {
    /// The connection broke.
    Broken(String),
    Other(String),
}

impl NoAnswer {
    pub(crate) fn why(&self) -> &str {
        match self {
            Self::Broken(why) | Self::Other(why) => why,
        }
    }

    fn of(error: reqwest::Error) -> Self {
        let late = error.is_timeout();
        let why = error.without_url().to_string();
        if late {
            Self::Other(why)
        } else {
            Self::Broken(why)
        }
    }
}

/// `Ok(None)` for a 404. A connection that breaks is tried once more: it may be one that was kept
/// open and that somebody on the way has long forgotten.
async fn get_json(shared: &Shared, max: usize, url: &str) -> Result<Option<Value>, String> {
    // The server may be one that another server named.
    check_server_url(url).map_err(|e| e.to_string())?;
    let mut found = get_json_once(shared, max, url).await;
    if let Err(NoAnswer::Broken(why)) = &found {
        tracing::debug!(%why, "the connection broke; asking once more");
        found = get_json_once(shared, max, url).await;
    }
    found.map_err(|(NoAnswer::Broken(why) | NoAnswer::Other(why))| why)
}

async fn get_json_once(shared: &Shared, max: usize, url: &str) -> Result<Option<Value>, NoAnswer> {
    let response = (shared.http.get(url).timeout(TIMEOUT).send().await).map_err(NoAnswer::of)?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(NoAnswer::Other(format!("{url} answered {status}")));
    }
    let bytes = read_up_to(response, max).await?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| NoAnswer::Other(e.to_string()))
}

/// The body of `response`, if it has at most `max` bytes. Natively no more than that is read.
pub(crate) async fn read_up_to(
    response: reqwest::Response,
    max: usize,
) -> Result<Vec<u8>, NoAnswer> {
    let too_large = || Err(NoAnswer::Other("answer too large".to_owned()));
    if response.content_length().is_some_and(|n| n > max as u64) {
        return too_large();
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut response = response;
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(NoAnswer::of)? {
            if bytes.len() + chunk.len() > max {
                return too_large();
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }
    // The browser's answer can only be read whole here.
    #[cfg(target_arch = "wasm32")]
    {
        let bytes = (response.bytes().await).map_err(NoAnswer::of)?;
        if bytes.len() > max {
            return too_large();
        }
        Ok(bytes.to_vec())
    }
}

async fn get_bundle(shared: &Shared, url: &str) -> Result<Option<Bundle>, String> {
    match get_json(shared, MAX_ANSWER, url).await? {
        Some(v) => parse_bundle(&v).map(Some),
        None => Ok(None),
    }
}

async fn actor_bundles(
    shared: &Shared,
    base: &str,
    fid: &Fid,
    at: Option<u64>,
) -> Result<Vec<Bundle>, String> {
    let url = match at {
        Some(at) => format!(
            "{base}{CORE}/idcert/actor/{}?timestamp={}",
            crate::path::seg(&fid),
            crate::path::seg(&at)
        ),
        None => format!("{base}{CORE}/idcert/actor/{}", crate::path::seg(&fid)),
    };
    let Some(value) = get_json(shared, MAX_ANSWER, &url).await? else {
        return Ok(Vec::new());
    };
    value["certs"]
        .as_array()
        .ok_or("no certs array")?
        .iter()
        .map(parse_bundle)
        .collect()
}

/// A server certificate must be self-signed, for `domain`, valid now, and its cache
/// information must carry its own signature.
fn check_server_cert(domain: &str, bundle: &Bundle, now: u64) -> Result<(), String> {
    bundle
        .cert
        .verify_self_signed(now)
        .map_err(|e| format!("server certificate: {e}"))?;
    let expected = IdCsr::home_server(domain, &SigningKey::from_test_seed([0; 32]))
        .map_err(|_| "not a valid domain".to_owned())?;
    if bundle.cert.subject() != expected.subject() {
        return Err("server certificate: not for the domain asked".into());
    }
    bundle
        .cache
        .verify(&bundle.cert, &bundle.cert)
        .map_err(|_| "server certificate: cache information not self-signed".to_owned())
}

#[cfg(test)]
mod tests;
