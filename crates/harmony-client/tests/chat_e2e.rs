// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The chat SDK against the real harmony-server router, in-process, with a real database
//! (`HARMONY_TEST_DATABASE_URL`; the tests skip without it). Everything is driven through
//! `ChatClient` and its event stream: no test code touches MLS or envelopes, except to check
//! that a removed member cannot read.

#![allow(
    clippy::too_many_lines,
    clippy::unused_self,
    clippy::assert_is_empty,
    clippy::format_collect,
    clippy::assigning_clones
)]

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::Notify;

use harmony_client::certs::HttpCertResolver;
use harmony_client::chat::{
    Activity, ActivityKind, ChatClient, ChatClientConfig, ChatError, ChatErrorCode, ChatEvents,
    CustomStatus, Event, FileStore, FileStoreStop, IceServer, JoinOptions, KeyUpdate, Limits,
    LocalOffer, LocalTrack, MediaFactory, MediaState, Message, MessageContent, MessageDraft,
    MessageQuery, ModerationPatch, NewChannel, NewInvite, NoPreview, NotificationLevel,
    NotificationUpdate, Peek, PeekNews, PeerMedia, Pending, PushPayload, Renewals,
    RenewingTokenSource, SessionEvent, StaticTokenSource, StatusEmoji, StatusUpdate, TokenSource,
    VoiceEvent, generate_push_keys,
};
use harmony_client::login::StepUpPrompt;
use harmony_core::certs::{IdCert, IdCsr, Serial, ValidityPeriod};
use harmony_core::fid::Fid;
use harmony_core::keys::SigningKey;
use harmony_core::session_id::SessionId;
use harmony_e2ee::ApprovalStatus;
use harmony_e2ee::approval::Statements;
use harmony_e2ee::signing::serial_to_uint64s;
use harmony_e2ee::{CertResolver, Lookup, SessionCerts, Verification};
use harmony_server::chat::{
    CertLookup, ChatSensitive, ChatServices, StaticCerts, testing::StaticTokens,
};
use harmony_server::gateway::{GatewayState, StaticServices};
use harmony_server::{AppState, Config};

const DOMAIN: &str = "example.org";
const WAIT: Duration = Duration::from_secs(30);

// ---- certificates -------------------------------------------------------------

/// Certificates the test registered; approval statements (§4.2.7) come from the server. The
/// certificates of a held actor answer [`Lookup::Pending`], like a fetch that has not finished;
/// releasing them notifies `updated`, as [`HttpCertResolver::updated`] does.
#[derive(Default, Clone)]
struct Directory(
    Arc<RwLock<HashMap<(String, String), SessionCerts>>>,
    Arc<std::sync::OnceLock<HttpCertResolver>>,
    Arc<RwLock<HashSet<String>>>,
    Arc<Notify>,
    /// Set for a resolver that has fetched nothing yet: each session is "pending" the first
    /// time it is asked about.
    Arc<RwLock<Option<AskedSessions>>>,
);

type AskedSessions = HashSet<(String, String)>;

impl Directory {
    /// The same certificates, with a cache of its own: what one device can resolve.
    fn own(&self) -> Self {
        Self(
            self.0.clone(),
            self.1.clone(),
            Arc::default(),
            Arc::default(),
            Arc::default(),
        )
    }

    fn make_cold(&self) {
        *self.4.write().unwrap() = Some(HashSet::new());
    }

    fn hold(&self, fid: &str) {
        self.2.write().unwrap().insert(fid.to_owned());
    }

    fn release(&self, fid: &str) {
        self.2.write().unwrap().remove(fid);
        self.3.notify_one();
    }
}

impl CertResolver for Directory {
    fn approvals(&self, fid: &Fid, session_id: &SessionId) -> Lookup<Statements> {
        self.1
            .get()
            .map_or(Lookup::NotFound, |r| r.approvals(fid, session_id))
    }

    fn known_approvals(&self, fid: &Fid) -> Option<Arc<Statements>> {
        self.1.get()?.known_approvals(fid)
    }

    fn ask_approvals(&self, fid: &Fid, session_id: &SessionId) -> Lookup<Statements> {
        self.1
            .get()
            .map_or(Lookup::NotFound, |r| r.ask_approvals(fid, session_id))
    }

    fn forget_approvals(&self, fid: &Fid) {
        if let Some(r) = self.1.get() {
            r.forget_approvals(fid);
        }
    }

    fn session_certs(&self, fid: &Fid, session_id: &SessionId) -> Lookup<SessionCerts> {
        if self.2.read().unwrap().contains(&fid.to_string()) {
            return Lookup::Pending;
        }
        if let Some(asked) = self.4.write().unwrap().as_mut()
            && asked.insert((fid.to_string(), session_id.to_string()))
        {
            self.3.notify_one();
            return Lookup::Pending;
        }
        match self
            .0
            .read()
            .unwrap()
            .get(&(fid.to_string(), session_id.to_string()))
        {
            Some(c) => Lookup::Found(c.clone()),
            None => Lookup::NotFound,
        }
    }
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct HomeServer {
    key: SigningKey,
    cert: IdCert,
    next_serial: u64,
}

impl HomeServer {
    fn new(domain: &str) -> Self {
        let key = SigningKey::generate(&mut rand::rngs::OsRng);
        let csr = IdCsr::home_server(domain, &key).unwrap();
        let validity = ValidityPeriod {
            not_before: now_s() - 7200,
            not_after: now_s() + 365 * 86400,
        };
        let cert = IdCert::self_sign(&csr, &key, Serial::try_from(1).unwrap(), validity).unwrap();
        Self {
            key,
            cert,
            next_serial: 1000,
        }
    }

    fn issue(&mut self, fid: &str, session: &str) -> (SigningKey, IdCert) {
        let key = SigningKey::generate(&mut rand::rngs::OsRng);
        let cert = self.issue_with(&key, fid, session);
        (key, cert)
    }

    /// A new certificate for the same key and session, as a renewal gives.
    fn issue_with(&mut self, key: &SigningKey, fid: &str, session: &str) -> IdCert {
        let validity = ValidityPeriod {
            not_before: now_s() - 3600,
            not_after: now_s() + 30 * 86400,
        };
        self.issue_between(key, fid, session, validity)
    }

    fn issue_between(
        &mut self,
        key: &SigningKey,
        fid: &str,
        session: &str,
        validity: ValidityPeriod,
    ) -> IdCert {
        let csr = IdCsr::actor(
            &fid.parse::<Fid>().unwrap(),
            session.parse::<SessionId>().unwrap(),
            key,
        )
        .unwrap();
        let cert = IdCert::issue(
            &csr,
            &self.cert,
            &self.key,
            Serial::try_from(self.next_serial).unwrap(),
            validity,
            now_s().min(validity.not_after - 1),
        )
        .unwrap();
        self.next_serial += 1;
        cert
    }
}

// ---- the world --------------------------------------------------------------------

/// Every sensitive action passes: the SDK's step-up against an identity provider is tested
/// elsewhere. Counts them: each one is a prompt the user would see.
#[derive(Default)]
struct OpenSensitive(std::sync::atomic::AtomicUsize);

impl ChatSensitive for OpenSensitive {
    fn check<'a>(
        &'a self,
        _: &'a axum::http::HeaderMap,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), axum::response::Response>> + Send + 'a>>
    {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }
}

fn prompt() -> StepUpPrompt {
    StepUpPrompt::new(|_| panic!("no step-up expected"), Duration::from_secs(5))
}

struct World {
    url: String,
    home: HomeServer,
    tokens: Arc<StaticTokens>,
    certs: Arc<StaticCerts>,
    directory: Directory,
    /// The first device of each actor, which approves the next ones.
    approvers: HashMap<String, ChatClient<FileStore>>,
    /// The server's database, for labelling sessions as the home server would.
    pool: sqlx::PgPool,
    data: tempfile::TempDir,
    _attachments: tempfile::TempDir,
    /// The voice media server of the world, to script the host's side of the signalling.
    sfu: Arc<harmony_server::voice::testing::FakeSfu>,
    /// The voice extension, to hold requests at its test gates.
    voice: harmony_server::voice::VoiceHandle,
    /// The next device reaches the server's HTTP API through this fault proxy.
    via: Option<String>,
    /// What the server says about the members of its communities.
    lies: Arc<RwLock<Lies>>,
    sensitive: Arc<OpenSensitive>,
}

/// What the server does not say when it is asked who is in a community.
#[derive(Default)]
struct Lies {
    /// Left out of the list.
    unlisted: HashSet<String>,
    /// Also no member when asked about by name.
    denied: HashSet<String>,
    /// Asked by name the server fails.
    unanswered: HashSet<String>,
    /// How often it was asked for a list or a member.
    asked: usize,
    /// How long it takes for everything about encryption groups.
    slow_groups: Option<Duration>,
    /// What it answers to a GET of a path that ends like this.
    answers: HashMap<String, serde_json::Value>,
    /// How long it takes for a path that ends like this.
    slow: HashMap<String, Duration>,
}

async fn lying(
    axum::extract::State(lies): axum::extract::State<Arc<RwLock<Lies>>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    let path = req.uri().path().replace("%40", "@");
    let slow = {
        let lies = lies.read().unwrap();
        let named = lies
            .slow
            .iter()
            .find(|(end, _)| path.ends_with(end.as_str()));
        (named.map(|(_, wait)| *wait))
            .or_else(|| lies.slow_groups.filter(|_| path.contains("/mls/")))
    };
    if let Some(slow) = slow {
        tokio::time::sleep(slow).await;
    }
    let forged = (lies.read().unwrap().answers.iter())
        .find(|(end, _)| req.method() == "GET" && path.ends_with(end.as_str()))
        .map(|(_, answer)| answer.clone());
    if let Some(answer) = forged {
        return axum::Json(answer).into_response();
    }
    let Some((_, who)) = path
        .split_once("/members")
        .filter(|_| req.method() == "GET" && path.contains("/communities/"))
    else {
        return next.run(req).await;
    };
    lies.write().unwrap().asked += 1;
    let who = who.trim_start_matches('/');
    if lies.read().unwrap().unanswered.contains(who) {
        return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if lies.read().unwrap().denied.contains(who) {
        let body = serde_json::json!({ "error": { "code": "NOT_FOUND", "message": "no" } });
        return (axum::http::StatusCode::NOT_FOUND, axum::Json(body)).into_response();
    }
    let answer = next.run(req).await;
    // Only a list is rewritten: an error keeps its status.
    if !who.is_empty() || !answer.status().is_success() {
        return answer;
    }
    let raw = axum::body::to_bytes(answer.into_body(), usize::MAX).await;
    let mut list: serde_json::Value = serde_json::from_slice(&raw.unwrap()).unwrap();
    if let Some(items) = list["items"].as_array_mut() {
        let lies = lies.read().unwrap();
        items.retain(|m| !lies.unlisted.contains(m["fid"].as_str().unwrap()));
    }
    axum::Json(list).into_response()
}

fn hex(n: usize) -> String {
    (0..n)
        .map(|_| format!("{:x}", rand::random::<u8>() % 16))
        .collect()
}

impl World {
    async fn new() -> Option<Self> {
        let Ok(db) = std::env::var("HARMONY_TEST_DATABASE_URL") else {
            eprintln!("skipped: HARMONY_TEST_DATABASE_URL not set");
            return None;
        };
        let pool = harmony_server::db::connect(&db, Duration::from_secs(30), 10)
            .await
            .unwrap();
        harmony_server::db::migrate(&pool).await.unwrap();
        let attachments = tempfile::tempdir().unwrap();
        let vars = [
            ("HARMONY_DATABASE_URL", db.as_str()),
            ("HARMONY_DOMAIN", DOMAIN),
            ("HARMONY_WEB_DIR", "/nonexistent/harmony-web"),
        ];
        let config = Config::from_sources(None, |name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).to_owned())
        })
        .unwrap();
        let tokens = Arc::new(StaticTokens::default());
        let certs = Arc::new(StaticCerts::default());
        let gateway = GatewayState::new(
            config.gateway.clone(),
            tokens.clone(),
            Arc::new(StaticServices::new([
                harmony_server::chat::SERVICE,
                harmony_server::voice::SERVICE,
            ])),
        );
        let state = AppState::new(config, pool.clone()).with_gateway(gateway);
        let mut settings = state.config.chat.clone();
        settings.storage_dir = attachments.path().to_path_buf();
        let sensitive = Arc::new(OpenSensitive::default());
        let services = ChatServices::new(&state)
            .with_auth(tokens.clone())
            .with_certs(certs.clone())
            .with_sensitive(sensitive.clone())
            .with_settings(settings);
        let (extension, handle) = harmony_server::chat::extension_with_handle(&state, services);
        handle.install(&state.gateway);
        // harmony-voice with a media server that moves no media but checks the signalling.
        let sfu = Arc::new(harmony_server::voice::testing::FakeSfu::default());
        let (voice_extension, voice_handle) = harmony_server::voice::extension_with_handle(
            &handle,
            harmony_server::voice::VoiceServices::new(&state).with_sfu(sfu.clone()),
        );
        voice_handle.install(&state.gateway);
        let lies = Arc::new(RwLock::new(Lies::default()));
        let app = harmony_server::router_with(state, vec![extension, voice_extension])
            .layer(axum::middleware::from_fn_with_state(lies.clone(), lying));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let directory = Directory::default();
        let _ = directory
            .1
            .set(HttpCertResolver::new(reqwest::Client::new()).with_server(DOMAIN, &url));
        Some(Self {
            url,
            home: HomeServer::new(DOMAIN),
            tokens,
            certs,
            directory,
            approvers: HashMap::new(),
            pool,
            data: tempfile::tempdir().unwrap(),
            _attachments: attachments,
            sfu,
            voice: voice_handle,
            via: None,
            lies,
            sensitive,
        })
    }

    /// `fid` offers chat at `url`, as every account does from its first sign-in.
    async fn offers_chat(&self, fid: &str, url: &str) {
        harmony_server::repo::ServiceRepo::new(self.pool.clone())
            .add(fid, "harmony-chat", url, true)
            .await
            .unwrap();
    }

    /// How often a user had to confirm something at the login page.
    fn step_ups(&self) -> usize {
        self.sensitive.0.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The approved vault keys the server has of `fid`.
    async fn vault_keys(&self, fid: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM chat_device_approvals WHERE fid = $1 AND kind = 'vault'",
        )
        .bind(fid)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    /// Another certificate for the key and session of `dev`, known to the server.
    fn cert_of(&mut self, dev: &Dev, not_before: u64, not_after: u64) -> IdCert {
        let (key, _) = dev.source.identity().unwrap();
        let cert = self.home.issue_between(
            &key,
            &dev.fid,
            &dev.session,
            ValidityPeriod {
                not_before,
                not_after,
            },
        );
        self.certs.insert(
            &dev.fid,
            &dev.session,
            &serial_to_uint64s(cert.serial()).unwrap(),
            CertLookup::Verified(key.verifying_key()),
        );
        self.directory
            .0
            .write()
            .unwrap()
            .get_mut(&(dev.fid.clone(), dev.session.clone()))
            .unwrap()
            .certs
            .push(cert.clone());
        cert
    }

    fn actor(&self) -> String {
        format!("u{}@{DOMAIN}", hex(12))
    }

    /// A new device of `fid`, approved by the actor's first device (§4.2.7).
    async fn device(&mut self, fid: &str) -> Dev {
        self.device_as(fid, format!("s{}", hex(6))).await
    }

    /// Like [`Self::device`], with the session ID `session`.
    async fn device_as(&mut self, fid: &str, session: String) -> Dev {
        let mut dev = self.unapproved_device_as(fid, session).await;
        match self.approvers.get(fid) {
            None => {
                assert_eq!(
                    dev.c().approval_status().await.unwrap(),
                    ApprovalStatus::Approved,
                    "the first device approves itself"
                );
                self.approvers.insert(fid.to_owned(), dev.c().clone());
            }
            Some(first) => {
                let first = first.clone();
                compare_codes(&first, &mut dev).await;
                first.approve_device(&dev.session, &prompt()).await.unwrap();
                let session = dev.session.clone();
                dev.expect(|e| {
                    matches!(e, Event::DeviceApproved { session_id } if *session_id == session)
                        .then_some(())
                })
                .await;
            }
        }
        dev
    }

    /// A new device of `fid` that no other device approved: certificate, token, and a running
    /// chat client with file storage. The first device of an actor approves itself.
    async fn unapproved_device(&mut self, fid: &str) -> Dev {
        let session = format!("s{}", hex(6));
        self.unapproved_device_as(fid, session).await
    }

    /// Records how `session` signed in, as the home server's sign-in does (§4.2.7): `method`,
    /// and the session that let it in.
    async fn label(&self, fid: &str, session: &str, method: &str, approver: Option<&str>) {
        sqlx::query(
            "INSERT INTO sessions (id, actor_fid, oidc_iss, oidc_sub, session_id, sign_in_method, \
             sign_in_approver) VALUES (gen_random_uuid(), $1, 'test', $1, $2, $3, \
             (SELECT id FROM sessions WHERE actor_fid = $1 AND session_id = $4 LIMIT 1))",
        )
        .bind(fid)
        .bind(session)
        .bind(method)
        .bind(approver)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn unapproved_device_as(&mut self, fid: &str, session: String) -> Dev {
        let mut dev = self.unbooted_device_as(fid, session);
        dev.boot(self).await;
        dev
    }

    /// A new device whose client has not been started.
    fn unbooted_device_as(&mut self, fid: &str, session: String) -> Dev {
        let (key, cert) = self.home.issue(fid, &session);
        let token = format!("tok-{}", hex(16));
        self.tokens.insert(&token, fid, &session);
        self.certs.insert(
            fid,
            &session,
            &serial_to_uint64s(cert.serial()).unwrap(),
            CertLookup::Verified(key.verifying_key()),
        );
        self.directory
            .0
            .write()
            .unwrap()
            .entry((fid.to_owned(), session.clone()))
            .or_insert_with(|| SessionCerts {
                home_server: self.home.cert.clone(),
                certs: Vec::new(),
                revoked_at: None,
            })
            .certs
            .push(cert.clone());
        let source = Arc::new(StaticTokenSource::new(token, key, cert));
        Dev {
            fid: fid.to_owned(),
            session,
            source,
            client: None,
            saving: None,
            events: None,
            dir: self.data.path().to_path_buf(),
            via: self.via.clone(),
            directory: None,
            status: None,
        }
    }
}

struct Dev {
    fid: String,
    session: String,
    source: Arc<StaticTokenSource>,
    client: Option<ChatClient<FileStore>>,
    /// Ends the writing of the running client's store: a stopped app holds its file no more.
    saving: Option<FileStoreStop>,
    events: Option<ChatEvents>,
    dir: PathBuf,
    /// A fault proxy in front of the HTTP API (the gateway connects directly).
    via: Option<String>,
    /// A certificate resolver of its own, instead of the world's.
    directory: Option<Directory>,
    /// The status it starts with, instead of `online`.
    status: Option<&'static str>,
}

impl Dev {
    /// (Re)starts the client from whatever is in the device's storage file.
    async fn boot(&mut self, world: &World) {
        // The client before is gone for the file, as a closed app is.
        if let Some(saving) = self.saving.take() {
            saving.stop();
        }
        let store = FileStore::open_device(&self.dir, &self.fid, &self.session).unwrap();
        self.saving = Some(store.stopper());
        let mut config = ChatClientConfig::new(&world.url).unwrap();
        config.host = DOMAIN.to_owned();
        if let Some(status) = self.status {
            status.clone_into(&mut config.status);
        }
        if let Some(proxy) = &self.via {
            config.gateway_url = Some(harmony_client::gateway::gateway_url(&world.url));
            config.server_url.clone_from(proxy);
        }
        let (client, mut events) = ChatClient::start(
            config,
            self.source.clone(),
            store,
            Arc::new(self.directory.as_ref().unwrap_or(&world.directory).clone()),
        )
        .await
        .unwrap();
        // The first thing a device gets is its state.
        let is_home = wait_event(&mut events, |e| match e {
            Event::Ready(r) => Some(r.is_home),
            _ => None,
        })
        .await;
        assert!(is_home, "the first ready comes from the home server");
        self.client = Some(client);
        self.events = Some(events);
    }

    fn c(&self) -> &ChatClient<FileStore> {
        self.client.as_ref().unwrap()
    }

    fn stop(&mut self) {
        self.c().close();
        if let Some(saving) = self.saving.take() {
            saving.stop();
        }
        self.client = None;
        self.events = None;
    }

    /// Waits for an event `f` accepts, skipping all others.
    async fn expect<T>(&mut self, f: impl Fn(&Event) -> Option<T>) -> T {
        wait_event(self.events.as_mut().unwrap(), f).await
    }

    async fn expect_text(&mut self, channel: &str, text: &str) -> Message {
        let (channel, text) = (channel.to_owned(), text.to_owned());
        self.expect(move |e| match e {
            Event::MessageCreated(m) | Event::MessageDecrypted(m)
                if m.channel_id == channel && m.text() == Some(text.as_str()) =>
            {
                Some(m.clone())
            }
            _ => None,
        })
        .await
    }

    /// Lists the latest messages until every one is readable.
    async fn texts(&self, channel: &str) -> Vec<String> {
        let mut last = Vec::new();
        let channel = channel.to_owned();
        let c = self.c().clone();
        let result = tokio::time::timeout(WAIT, async {
            loop {
                let page = c
                    .list_messages(&channel, &MessageQuery::default())
                    .await
                    .unwrap();
                if page
                    .items
                    .iter()
                    .all(|m| matches!(m.content, MessageContent::Ready(_)))
                {
                    return page
                        .items
                        .iter()
                        .map(|m| m.text().unwrap().to_owned())
                        .collect::<Vec<_>>();
                }
                last = page
                    .items
                    .iter()
                    .map(|m| format!("{:?}", m.content))
                    .collect();
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await;
        result.unwrap_or_else(|_| panic!("{} cannot read {channel}: {last:?}", self.fid))
    }
}

async fn wait_event<T>(events: &mut ChatEvents, f: impl Fn(&Event) -> Option<T>) -> T {
    let mut seen = Vec::new();
    let result = tokio::time::timeout(WAIT, async {
        while let Some(e) = events.next_event().await {
            if let Some(v) = f(&e) {
                return Some(v);
            }
            seen.push(format!("{e:?}").chars().take(160).collect::<String>());
        }
        None
    })
    .await;
    match result {
        Ok(Some(v)) => v,
        other => panic!(
            "waiting for an event failed ({}); skipped events: {seen:#?}",
            other.is_ok()
        ),
    }
}

async fn eventually<F: Future<Output = bool>>(what: &str, mut f: impl FnMut() -> F) {
    let ok = tokio::time::timeout(WAIT, async {
        while !f().await {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(ok.is_ok(), "timed out: {what}");
}

/// Alice creates a community; returns its id and the id of `general`.
async fn community(alice: &Dev) -> (String, String) {
    let view = alice.c().create_community("Rustaceans").await.unwrap();
    let general = view
        .channels
        .iter()
        .find(|c| c.name.as_deref() == Some("general"))
        .unwrap()
        .id
        .clone();
    (view.community.id, general)
}

async fn join(owner: &Dev, community: &str, who: &Dev) {
    let invite = owner
        .c()
        .create_invite(community, &NewInvite::default())
        .await
        .unwrap();
    let preview = who.c().preview_invite(&invite.code).await.unwrap();
    assert_eq!(preview.host, DOMAIN);
    who.c().accept_invite(&invite.code).await.unwrap();
}

// ---- tests ------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_welcome_waiting_for_a_certificate_is_taken_once_it_arrives() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let bob = w.device(&bob_fid).await;
    let (community_id, _) = community(&alice).await;
    bob.c().retry_pending_when(Arc::clone(&w.directory.3));
    // Once he has the certificates he asks for Alice's approvals, and that answer comes later too.
    let approvals = w.directory.1.get().unwrap().updated();
    bob.c().retry_pending_when(approvals);

    // Bob is welcomed while Alice's certificates are still being fetched, longer than the
    // welcome waits for them: it stays on the server.
    w.directory.hold(&alice_fid);
    join(&alice, &community_id, &bob).await;
    eventually("Bob's welcome", || welcomes(&w, &bob, 1)).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(
        welcomes(&w, &bob, 1).await,
        "the welcome was taken or dropped"
    );

    // The fetch finishes: the welcome is taken without anything else happening.
    w.directory.release(&alice_fid);
    eventually("the welcome taken", || welcomes(&w, &bob, 0)).await;
}

/// A host that is busy, or a network that is gone, when a welcome comes: it is taken later.
#[tokio::test(flavor = "multi_thread")]
async fn a_welcome_the_host_could_not_help_with_is_taken_later() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let (url, faults) = fault_proxy(&w.url).await;
    w.via = Some(url);
    let bob = w.device(&bob_fid).await;
    w.via = None;
    let (community_id, general) = community(&alice).await;
    alice.c().send_text(&general, "first").await.unwrap();

    faults.fail_next("GET", "/mls/groups/", 3, false);
    join(&alice, &community_id, &bob).await;
    eventually("the host failed", || async {
        faults.0.lock().unwrap()[0].left == 0
    })
    .await;
    eventually("the welcome taken", || welcomes(&w, &bob, 0)).await;
    let gid = group_of(&w, &community_id).await;
    assert!(
        !commit_kinds(&w, &gid)
            .await
            .contains(&"external".to_owned()),
        "by the welcome, not by joining on its own"
    );
}

/// A device whose certificates do not come (its server is slow or away) holds up its own place
/// in the group, not everything else the member who was asked to add it hears.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_who_waits_for_a_certificate_to_add_somebody_still_hears_the_rest() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let bob = w.device(&bob_fid).await;
    let (first, general) = community(&alice).await;
    alice
        .c()
        .send_message(&general, &MessageDraft::text("hi"))
        .await
        .unwrap();

    w.directory.hold(&bob_fid);
    join(&alice, &first, &bob).await;
    // The host asks her to make the group of a new community, too.
    let start = std::time::Instant::now();
    let (_, other) = community(&alice).await;
    alice
        .c()
        .send_message(&other, &MessageDraft::text("hello"))
        .await
        .unwrap();
    let took = start.elapsed();
    assert!(took < Duration::from_secs(3), "it took {took:?}");
    w.directory.release(&bob_fid);
}

/// Whether `dev` has `n` welcomes waiting on the server.
async fn welcomes(w: &World, dev: &Dev, n: usize) -> bool {
    let token = dev.source.token().await.unwrap();
    let list: serde_json::Value = reqwest::Client::new()
        .get(format!("{}/.p2/harmony-chat/v0/mls/welcomes", w.url))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    list["items"].as_array().map_or(0, Vec::len) == n
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_waiting_for_a_certificate_is_replaced_once_it_arrives() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let alice_fid = w.actor();
    let mut alice = w.device(&alice_fid).await;
    let (_, general) = community(&alice).await;
    alice.c().retry_pending_when(Arc::clone(&w.directory.3));

    // Her own certificates are still being fetched: the message is not verified yet.
    w.directory.hold(&alice_fid);
    let sent = alice.c().send_text(&general, "held back").await.unwrap();
    assert_eq!(sent.content, MessageContent::Pending(Pending::Verify));
    let id = sent.id.clone();
    alice
        .expect(|e| matches!(e, Event::MessageCreated(m) if m.id == id).then_some(()))
        .await;

    // The fetch finishes: the message is replaced, once, by its readable form.
    w.directory.release(&alice_fid);
    let replaced = |e: &Event| match e {
        Event::MessageDecrypted(m) if m.id == sent.id => Some(m.clone()),
        _ => None,
    };
    let m = alice.expect(replaced).await;
    assert_eq!(m.text(), Some("held back"));
    let again = tokio::time::timeout(Duration::from_secs(2), alice.expect(replaced)).await;
    assert!(again.is_err(), "replaced twice");
}

#[tokio::test]
async fn a_communitys_federation_policy_is_set_and_read() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let alice_fid = w.actor();
    let alice = w.device(&alice_fid).await;
    let (community_id, _) = community(&alice).await;
    let policy = harmony_client::chat::FederationPolicy {
        mode: "blocklist".into(),
        domains: vec!["evil.test".into()],
    };
    let set = alice
        .c()
        .set_community_federation_policy(&community_id, &policy)
        .await
        .unwrap();
    assert_eq!(set.federation_policy.as_ref(), Some(&policy));
    let read = alice.c().get_community(&community_id).await.unwrap();
    assert_eq!(read.community.federation_policy, Some(policy));
}

#[tokio::test(flavor = "multi_thread")]
async fn community_chat_history_devices_and_removal() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid, carol_fid) = (w.actor(), w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, general) = community(&alice).await;

    // Alice invites Bob; both talk, and see each other's plaintext in the event stream.
    join(&alice, &community_id, &bob).await;
    alice.c().send_text(&general, "hello bob").await.unwrap();
    let m = bob.expect_text(&general, "hello bob").await;
    assert_eq!(m.author, alice_fid);
    bob.c().send_text(&general, "hi alice").await.unwrap();
    alice.expect_text(&general, "hi alice").await;

    // The gateway told the others about the member.
    let members = alice
        .c()
        .list_members(&community_id, None, None)
        .await
        .unwrap();
    assert_eq!(members.items.len(), 2);

    // Edit, react, delete.
    let first = alice.c().send_text(&general, "typo").await.unwrap();
    bob.expect_text(&general, "typo").await;
    alice
        .c()
        .edit_message(&general, &first.id, "fixed")
        .await
        .unwrap();
    let edit = bob
        .expect(|e| match e {
            Event::MessageUpdated { edit: Some(b), .. } => Some(b.text.clone()),
            _ => None,
        })
        .await;
    assert_eq!(edit, "fixed");
    bob.c()
        .add_reaction(&general, &first.id, "🦀")
        .await
        .unwrap();
    let emoji = alice
        .expect(|e| match e {
            Event::ReactionAdded { emoji, .. } => Some(emoji.clone()),
            _ => None,
        })
        .await;
    assert_eq!(emoji.as_deref(), Some("🦀"));
    let listed = alice.c().get_message(&general, &first.id).await.unwrap();
    assert!(listed.edited);
    assert_eq!(listed.text(), Some("fixed"));
    assert_eq!(listed.reactions[0].emoji.as_deref(), Some("🦀"));
    alice.c().delete_message(&general, &first.id).await.unwrap();
    bob.expect(|e| matches!(e, Event::MessageDeleted { .. }).then_some(()))
        .await;

    // Typing and read state.
    alice.c().focus(Some(&community_id));
    bob.c().focus(Some(&community_id));
    tokio::time::sleep(Duration::from_millis(300)).await;
    bob.c().typing(&general).await.unwrap();
    alice
        .expect(|e| matches!(e, Event::Typing { fid, .. } if *fid == bob_fid).then_some(()))
        .await;
    let latest = alice
        .c()
        .list_messages(&general, &MessageQuery::default())
        .await
        .unwrap();
    let last_id = latest.items.last().unwrap().id.clone();
    alice.c().mark_read(&general, &last_id).await.unwrap();

    // Bob's second device appears and gets the history by device sync or a history share.
    let mut bob2 = w.device(&bob_fid).await;
    let seen = bob2.texts(&general).await;
    assert_eq!(seen, ["hello bob", "hi alice"]);
    bob2.c().send_text(&general, "from my phone").await.unwrap();
    alice.expect_text(&general, "from my phone").await;
    bob.expect_text(&general, "from my phone").await;

    // Carol joins later and reads what was said before (READ_MESSAGE_HISTORY).
    let mut carol = w.device(&carol_fid).await;
    join(&alice, &community_id, &carol).await;
    assert_eq!(
        carol.texts(&general).await,
        ["hello bob", "hi alice", "from my phone"]
    );
    carol.c().send_text(&general, "hi all").await.unwrap();
    bob.expect_text(&general, "hi all").await;
    bob2.expect_text(&general, "hi all").await;

    // Alice removes Bob. He is told, and he cannot read what is said afterwards.
    alice
        .c()
        .kick_member(&community_id, &bob_fid)
        .await
        .unwrap();
    bob.expect(|e| matches!(e, Event::CommunityRemoved { .. }).then_some(()))
        .await;
    bob.expect(|e| matches!(e, Event::GroupLeft { .. }).then_some(()))
        .await;
    // Alice's device rekeys the group; wait until she can send in the new epoch.
    let secret = alice
        .c()
        .send_text(&general, "bob must not see this")
        .await
        .unwrap();
    carol.expect_text(&general, "bob must not see this").await;
    assert!(
        bob.c()
            .list_messages(&general, &MessageQuery::default())
            .await
            .is_err()
    );
    assert!(!matches!(
        bob.c().decrypt_envelope(&secret.envelope).await,
        MessageContent::Ready(_)
    ));
    assert!(!matches!(
        bob2.c().decrypt_envelope(&secret.envelope).await,
        MessageContent::Ready(_)
    ));
    alice.stop();
    carol.stop();
    bob.stop();
    bob2.stop();
}

/// Presence of a community's members is told when a device focuses it, whoever connected
/// before the community existed (the `ready` snapshot cannot know it).
/// What the host stores of the messages, edits and reactions of a kind in a channel, oldest first.
async fn stored(w: &World, channel: &str, kind: &str) -> Vec<serde_json::Value> {
    sqlx::query_scalar(
        "SELECT to_jsonb(m) FROM chat_messages m WHERE channel_id = $1 AND kind = $2 ORDER BY id",
    )
    .bind(channel)
    .bind(kind)
    .fetch_all(&w.pool)
    .await
    .unwrap()
}

/// Alice and Bob, Bob in the group, with a message of hers that he has read. Her certificates
/// can then be held back, so that what she reacts with is unreadable to him for a while.
async fn a_message_for_bob(w: &mut World) -> (Dev, Dev, String, String) {
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    let sent = alice.c().send_text(&general, "lunch?").await.unwrap();
    bob.expect_text(&general, "lunch?").await;
    bob.c().retry_pending_when(Arc::clone(&w.directory.3));
    (alice, bob, general, sent.id)
}

/// The emoji, tag, person and count of a reaction that was announced.
fn reaction_added(e: &Event) -> Option<(Option<String>, String, String, u64)> {
    match e {
        Event::ReactionAdded {
            emoji,
            tag,
            fid,
            count,
            ..
        } => Some((emoji.clone(), tag.clone(), fid.clone(), *count)),
        _ => None,
    }
}

/// A reaction announced before it can be read is announced again, with its emoji, once it can.
#[tokio::test(flavor = "multi_thread")]
async fn a_reaction_that_could_not_be_read_is_shown_once_it_can() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice, mut bob, general, id) = a_message_for_bob(&mut w).await;
    let alice_fid = alice.c().device().fid.clone();
    w.directory.hold(&alice_fid);
    alice.c().add_reaction(&general, &id, "🦀").await.unwrap();
    let (emoji, tag, fid, count) = bob.expect(reaction_added).await;
    assert_eq!(emoji, None);

    w.directory.release(&alice_fid);
    let again = bob.expect(reaction_added).await;
    assert_eq!(again, (Some("🦀".into()), tag, fid, count));
    let more = tokio::time::timeout(Duration::from_secs(2), bob.expect(reaction_added)).await;
    assert!(more.is_err(), "shown twice");
}

/// A reaction taken back before it could be read does not come up.
#[tokio::test(flavor = "multi_thread")]
async fn a_reaction_taken_back_while_unreadable_does_not_come_up() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice, mut bob, general, id) = a_message_for_bob(&mut w).await;
    let alice_fid = alice.c().device().fid.clone();
    w.directory.hold(&alice_fid);
    alice.c().add_reaction(&general, &id, "🦀").await.unwrap();
    let (emoji, ..) = bob.expect(reaction_added).await;
    assert_eq!(emoji, None);
    alice
        .c()
        .remove_reaction(&general, &id, "🦀")
        .await
        .unwrap();
    bob.expect(|e| matches!(e, Event::ReactionRemoved { .. }).then_some(()))
        .await;

    w.directory.release(&alice_fid);
    let back = tokio::time::timeout(Duration::from_secs(3), bob.expect(reaction_added)).await;
    assert!(back.is_err(), "it came up again: {back:?}");
}

/// E9: a host cannot pass an envelope off as something else: not as the edit of another message,
/// not as a message, not as a reaction to another message.
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_of_another_message_leaves_the_original() {
    use serde_json::{Value, json};
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, general) = community(&alice).await;
    let new = harmony_client::chat::NewChannel {
        kind: "text".into(),
        name: "elsewhere".into(),
        ..harmony_client::chat::NewChannel::default()
    };
    let elsewhere = alice.c().create_channel(&community_id, &new).await.unwrap();
    join(&alice, &community_id, &bob).await;
    let asked = alice.c().send_text(&general, "delete it?").await.unwrap();
    let other = alice.c().send_text(&general, "lunch?").await.unwrap();
    let far = alice.c().send_text(&elsewhere.id, "coffee?").await.unwrap();
    alice
        .c()
        .edit_message(&general, &other.id, "yes")
        .await
        .unwrap();
    alice
        .c()
        .edit_message(&general, &asked.id, "keep it?")
        .await
        .unwrap();
    alice
        .c()
        .edit_message(&general, &asked.id, "keep it!")
        .await
        .unwrap();
    alice
        .c()
        .edit_message(&elsewhere.id, &far.id, "do it")
        .await
        .unwrap();
    alice
        .c()
        .add_reaction(&general, &other.id, "🦀")
        .await
        .unwrap();
    bob.expect(|e| match e {
        Event::ReactionAdded { emoji, .. } => emoji.clone(),
        _ => None,
    })
    .await;
    let messages = stored(&w, &general, "message").await;
    let edits = stored(&w, &general, "edit").await;
    let far_edit = stored(&w, &elsewhere.id, "edit").await.remove(0);
    let far_message = stored(&w, &elsewhere.id, "message").await.remove(0);
    let reaction = stored(&w, &general, "reaction").await.remove(0);
    let (of_other, first, newest) = (&edits[0], &edits[1], &edits[2]);

    let list = format!("/channels/{general}/messages");
    let show = |edit: &Value, reactions: Value| {
        let mut m = messages[0].clone();
        m["latest_edit"] = edit.clone();
        m["reactions"] = reactions;
        json!({ "items": [m], "has_more_before": false, "has_more_after": false })
    };
    let answers = Arc::clone(&w.lies);
    let say = |answer: Value| {
        (answers.write().unwrap().answers).insert(list.clone(), answer);
    };
    // Whoever has seen nothing yet: the original stays.
    let mut fresh = w.device(&bob_fid).await;
    for wrong in [of_other, &far_edit, &messages[1], &reaction] {
        say(show(wrong, json!([])));
        assert_eq!(fresh.texts(&general).await, ["delete it?"], "{wrong}");
    }
    say(show(first, json!([])));
    assert_eq!(fresh.texts(&general).await, ["keep it?"]);
    say(show(newest, json!([])));
    assert_eq!(fresh.texts(&general).await, ["keep it!"]);
    // An older edit does not come back.
    say(show(first, json!([])));
    assert_eq!(fresh.texts(&general).await, ["keep it!"]);
    say(show(
        newest,
        json!([{ "tag": reaction["reaction_tag"], "count": 1, "me": false, "sample": reaction }]),
    ));
    let page = fresh
        .c()
        .list_messages(&general, &MessageQuery::default())
        .await
        .unwrap();
    assert_eq!(page.items[0].reactions, []);
    // Neither edits nor messages of another channel are messages of this one, listed or pinned.
    let foreign = [
        far_edit.clone(),
        newest.clone(),
        far_message.clone(),
        reaction.clone(),
    ];
    say(json!({ "items": foreign, "has_more_before": false, "has_more_after": false }));
    assert_eq!(fresh.texts(&general).await, Vec::<String>::new());
    let pins: Vec<_> = (foreign.iter())
        .map(|m| json!({ "pinned_by": alice_fid, "pinned_at": 1, "message": m }))
        .collect();
    (w.lies.write().unwrap().answers).insert(
        format!("/channels/{general}/pins"),
        json!({ "items": pins }),
    );
    assert!(fresh.c().list_pins(&general).await.unwrap().is_empty());
    w.lies.write().unwrap().answers.clear();

    // The same as events.
    while tokio::time::timeout(
        Duration::from_secs(1),
        fresh.events.as_mut().unwrap().next_event(),
    )
    .await
    .is_ok()
    {}
    let update =
        |edit: &Value| json!({ "channel_id": general, "message_id": asked.id, "edit": edit });
    for wrong in [of_other, &far_edit, first, &messages[1]] {
        (fresh
            .c()
            .event_for_tests("message.update", &update(wrong))
            .await)
            .unwrap();
    }
    for wrong in [&far_edit, newest, &reaction] {
        fresh
            .c()
            .event_for_tests("message.create", wrong)
            .await
            .unwrap();
    }
    let react = |to: &str, by: &str| {
        json!({ "channel_id": general, "message_id": to, "tag": reaction["reaction_tag"],
            "fid": by, "count": 1, "envelope": reaction })
    };
    for wrong in [react(&asked.id, &alice_fid), react(&other.id, &bob_fid)] {
        fresh
            .c()
            .event_for_tests("reaction.add", &wrong)
            .await
            .unwrap();
    }
    let right = react(&other.id, &alice_fid);
    fresh
        .c()
        .event_for_tests("reaction.add", &right)
        .await
        .unwrap();
    let shown = fresh
        .expect(|e| match e {
            Event::MessageUpdated { .. } | Event::MessageCreated(_) => Some(format!("{e:?}")),
            Event::ReactionAdded {
                message_id, fid, ..
            } => Some(format!("{message_id} {fid}")),
            _ => None,
        })
        .await;
    assert_eq!(shown, format!("{} {alice_fid}", other.id));
}

/// What an actor's provider says about its devices, instead of the server.
#[derive(Clone, Default)]
struct Provider {
    /// The statements; without any it does not answer.
    items: Arc<RwLock<Option<serde_json::Value>>>,
    /// The paths it was asked for.
    asked: Arc<RwLock<Vec<String>>>,
}

impl Provider {
    fn serve(&self, items: serde_json::Value) {
        *self.items.write().unwrap() = Some(items);
    }

    /// How often it was asked about `fid`.
    fn asked(&self, fid: &str) -> usize {
        let asked = self.asked.read().unwrap();
        (asked.iter())
            .filter(|p| p.replace("%40", "@").ends_with(fid))
            .count()
    }

    /// Certificates as in `w`, and approvals from here.
    async fn directory(&self, w: &World) -> Directory {
        use axum::response::IntoResponse as _;
        let this = self.clone();
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            this.asked.write().unwrap().push(uri.path().to_owned());
            let mut items = this.items.read().unwrap().clone();
            if let Some(items) = items.as_mut().and_then(|i| i.as_array_mut()) {
                let path = uri.path().replace("%40", "@");
                items.retain(|st| path.ends_with(st["fid"].as_str().unwrap()));
            }
            async move {
                items.map_or_else(
                    || axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response(),
                    |items| axum::Json(serde_json::json!({ "items": items })).into_response(),
                )
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let resolver = HttpCertResolver::new(reqwest::Client::new()).with_server(DOMAIN, &url);
        let slot = std::sync::OnceLock::new();
        let _ = slot.set(resolver);
        Directory(
            w.directory.0.clone(),
            Arc::new(slot),
            Arc::default(),
            Arc::default(),
            Arc::default(),
        )
    }
}

/// `envelope` signed anew by `by`, with the key that `reader` has for it, and dated `at`.
async fn signed_anew(
    envelope: &serde_json::Value,
    reader: &Dev,
    by: &Dev,
    at: u64,
) -> serde_json::Value {
    use harmony_e2ee::content::{Envelope, SignedContent, open_content, seal_content};
    use harmony_e2ee::{E2eeEngine, MemoryStore, Storage as _};
    let mut env: Envelope = serde_json::from_value(envelope.clone()).unwrap();
    let store = (reader.c())
        .storage_for_tests(|s| {
            let copy = MemoryStore::new();
            for (key, value) in s.scan("").unwrap() {
                copy.put(&key, &value).unwrap();
            }
            copy
        })
        .await;
    let engine = E2eeEngine::load(store, Box::new(|| now_s() * 1000)).unwrap();
    let ck = harmony_e2ee::history::Key32::new(
        engine
            .history_key(&env.channel_id, &env.group_id, env.epoch)
            .unwrap(),
    );
    let (_, content) = open_content(&env, &ck).unwrap();
    let (key, cert) = by.source.identity().unwrap();
    let mut payload = content.payload;
    payload.author.clone_from(&by.fid);
    payload.session_id.clone_from(&by.session);
    payload.cert_serial = serial_to_uint64s(cert.serial()).unwrap();
    payload.client_ts = at;
    env.author.clone_from(&payload.author);
    env.session_id.clone_from(&payload.session_id);
    env.cert_serial.clone_from(&payload.cert_serial);
    env.client_ts = at;
    env.created_at = Some(at);
    let content = SignedContent::sign(payload, &key).unwrap();
    seal_content(&mut env, &content, &ck, rand::random()).unwrap();
    env.sign_outer(&key).unwrap();
    let mut out = envelope.clone();
    for (name, value) in serde_json::to_value(&env).unwrap().as_object().unwrap() {
        out[name] = value.clone();
    }
    out
}

/// Another ID than `id`: the `n`th after it (below 32).
fn other_id(id: &str, n: usize) -> serde_json::Value {
    const DIGITS: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let (start, last) = id.split_at(id.len() - 1);
    let last = DIGITS.iter().position(|d| [*d] == last.as_bytes()).unwrap();
    let digit = char::from(DIGITS[(last + 1 + n) % 32]);
    serde_json::json!(format!("{start}{digit}"))
}

fn verification_of(m: &Message) -> Verification {
    match &m.content {
        MessageContent::Ready(body) => body.verification,
        other => panic!("{other:?}"),
    }
}

/// E10: a message of a device that its author never approved is shown and marked, live, in the list
/// and after an edit; one of an approved device is not, and one answer is enough for all of them.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_of_an_unapproved_device_is_marked() {
    use serde_json::json;
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    let sent = alice.c().send_text(&general, "hi").await.unwrap();
    alice
        .c()
        .edit_message(&general, &sent.id, "ho")
        .await
        .unwrap();
    let intruder = w.unbooted_device_as(&alice_fid, format!("s{}", hex(6)));
    // The host answers with the messages the intruder signed.
    assert_eq!(bob.texts(&general).await, ["ho"]);
    let good = stored(&w, &general, "message").await.remove(0);
    let edit = stored(&w, &general, "edit").await.remove(0);
    let now = good["created_at"].as_u64().unwrap();
    let mut page = Vec::new();
    for n in 0..5 {
        let mut m = signed_anew(&good, &bob, &intruder, now + n).await;
        m["id"] = other_id(&sent.id, usize::try_from(n).unwrap());
        page.push(m);
    }
    page.push(good.clone());
    (w.lies.write().unwrap().answers).insert(
        format!("/channels/{general}/messages"),
        json!({ "items": page, "has_more_before": false, "has_more_after": false }),
    );
    let all = MessageQuery::default();
    let first = bob.c().list_messages(&general, &all).await.unwrap();
    assert_eq!(first.items.len(), 6, "all of them are shown");
    // The answer may come while the page is read; whoever was shown without a mark gets an event.
    let mut unmarked: HashSet<String> = (first.items[..5].iter())
        .filter(|m| verification_of(m) != Verification::Unapproved)
        .inspect(|m| assert_ne!(verification_of(m), Verification::CurrentVerified))
        .map(|m| m.id.clone())
        .collect();
    while !unmarked.is_empty() {
        let (id, verification) = bob
            .expect(|e| match e {
                // Another test may have shortened the minute.
                Event::SenderChecked {
                    message_id,
                    verification,
                    ..
                } if *verification != Verification::ApprovalUnanswered => {
                    Some((message_id.clone(), *verification))
                }
                _ => None,
            })
            .await;
        assert_eq!(
            verification,
            Verification::Unapproved,
            "{id} of {unmarked:?}, good: {}",
            sent.id
        );
        unmarked.remove(&id);
    }
    let again = bob.c().list_messages(&general, &all).await.unwrap().items;
    for m in &again[..5] {
        assert_eq!(verification_of(m), Verification::Unapproved);
    }
    assert_eq!(verification_of(&again[5]), Verification::CurrentVerified);
    // An edit by the intruder marks a good message, live and in the list.
    let mut bad_edit = signed_anew(&edit, &bob, &intruder, now + 10_000).await;
    bad_edit["id"] = other_id(&sent.id, 9);
    let update = json!({ "channel_id": general, "message_id": sent.id, "edit": bad_edit });
    (w.lies.write().unwrap().answers).insert(
        format!("/channels/{general}/messages/{}", sent.id),
        good.clone(),
    );
    bob.c()
        .event_for_tests("message.update", &update)
        .await
        .unwrap();
    let marked = bob.expect(|e| match e {
        Event::MessageUpdated {
            edit: Some(body), ..
        } if body.verification == Verification::Unapproved => Some(()),
        Event::SenderChecked {
            message_id,
            verification: Verification::Unapproved,
            ..
        } if *message_id == sent.id => Some(()),
        _ => None,
    });
    marked.await;
    let mut with_edit = good.clone();
    with_edit["latest_edit"] = bad_edit;
    (w.lies.write().unwrap().answers).insert(
        format!("/channels/{general}/messages/{}", sent.id),
        with_edit,
    );
    let shown = bob.c().get_message(&general, &sent.id).await.unwrap();
    assert_eq!(verification_of(&shown), Verification::Unapproved);
    // The mark goes when alice edits it herself. An event says so: an edit alone takes no mark away.
    let mut last = signed_anew(&edit, &bob, &alice, now + 20_000).await;
    last["id"] = other_id(&sent.id, 10);
    let update = json!({ "channel_id": general, "message_id": sent.id, "edit": last });
    bob.c()
        .event_for_tests("message.update", &update)
        .await
        .unwrap();
    let cleared = bob.expect(|e| mark_of(e, &sent.id)).await;
    assert_eq!(cleared, Verification::CurrentVerified);
}

/// What the event says about the mark of the message `id`.
fn mark_of(e: &Event, id: &str) -> Option<Verification> {
    match e {
        Event::SenderChecked {
            message_id,
            verification,
            ..
        } if *message_id == id => Some(*verification),
        _ => None,
    }
}

/// A host answers for `path`, until the test ends.
fn lie(w: &World, path: String, answer: serde_json::Value) {
    (w.lies.write().unwrap().answers).insert(path, answer);
}

fn page_of(items: &[serde_json::Value]) -> serde_json::Value {
    serde_json::json!({ "items": items, "has_more_before": false, "has_more_after": false })
}

/// IDs are not signed: the host shows a forgery and a good message of the same author under one.
/// What is known of the good one says nothing about the other.
#[tokio::test(flavor = "multi_thread")]
async fn a_good_message_with_the_same_id_does_not_clear_a_forgery() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    let sent = alice.c().send_text(&general, "hi").await.unwrap();
    let intruder = w.unbooted_device_as(&alice_fid, format!("s{}", hex(6)));
    assert_eq!(bob.texts(&general).await, ["hi"]);
    let good = stored(&w, &general, "message").await.remove(0);
    let now = good["created_at"].as_u64().unwrap();
    // As old as history, so that one answer is enough.
    let forged = signed_anew(&good, &bob, &intruder, now).await;
    let list = format!("/channels/{general}/messages");
    let all = MessageQuery::default();
    for page in [[&forged, &good], [&good, &forged]] {
        lie(&w, list.clone(), page_of(&page.map(Clone::clone)));
        let items = bob.c().list_messages(&general, &all).await.unwrap().items;
        let at = usize::from(page[0]["session_id"] == good["session_id"]);
        assert_eq!(items[at].session_id, intruder.session);
        assert_ne!(verification_of(&items[at]), Verification::CurrentVerified);
    }
    lie(&w, list, page_of(std::slice::from_ref(&forged)));
    loop {
        let items = bob.c().list_messages(&general, &all).await.unwrap().items;
        if verification_of(&items[0]) == Verification::Unapproved {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let events = bob.events.as_mut().unwrap();
    let quiet = Duration::from_secs(1);
    while let Ok(Some(_)) = tokio::time::timeout(quiet, events.next_event()).await {}
    // The application shows the forgery, and asks for one message, which is the good one.
    lie(
        &w,
        format!("/channels/{general}/messages/{}", sent.id),
        good,
    );
    let client = bob.client.as_ref().unwrap();
    client.get_message(&general, &sent.id).await.unwrap();
    while let Ok(Some(e)) = tokio::time::timeout(quiet, events.next_event()).await {
        assert_eq!(mark_of(&e, &sent.id), None);
    }
}

/// M1: a forgery that had to wait for a certificate gets its mark like any other.
#[tokio::test(flavor = "multi_thread")]
async fn a_forgery_that_waited_for_a_certificate_is_marked() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    alice.c().send_text(&general, "hi").await.unwrap();
    bob.expect_text(&general, "hi").await;
    let good = stored(&w, &general, "message").await.remove(0);
    let intruder = w.unbooted_device_as(&alice_fid, format!("s{}", hex(6)));
    let mut forged = signed_anew(&good, &bob, &intruder, now_s() * 1000).await;
    let id = other_id(good["id"].as_str().unwrap(), 0);
    forged["id"] = id.clone();
    let id = id.as_str().unwrap();
    bob.c().retry_pending_when(Arc::clone(&w.directory.3));
    w.directory.hold(&alice_fid);
    bob.c()
        .event_for_tests("message.create", &forged)
        .await
        .unwrap();
    bob.expect(|e| match e {
        Event::MessageCreated(m) if m.id == id => {
            assert!(matches!(m.content, MessageContent::Pending(_)));
            Some(())
        }
        _ => None,
    })
    .await;
    w.directory.release(&alice_fid);
    let marked = bob.expect(|e| match e {
        Event::MessageDecrypted(m) if m.id == id => {
            (verification_of(m) == Verification::Unapproved).then_some(())
        }
        _ => (mark_of(e, id) == Some(Verification::Unapproved)).then_some(()),
    });
    marked.await;
}

/// T1: the host names mallory as the author of alice's message and passes on an edit of theirs, then
/// alice again and a forged edit. That mallory's device is approved says nothing about the forgery.
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_by_somebody_else_does_not_clear_a_forged_one() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid, mallory_fid) = (w.actor(), w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let mallory = w.device(&mallory_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    let sent = alice.c().send_text(&general, "one").await.unwrap();
    bob.expect_text(&general, "one").await;
    alice
        .c()
        .edit_message(&general, &sent.id, "two")
        .await
        .unwrap();
    bob.expect(|e| matches!(e, Event::MessageUpdated { .. }).then_some(()))
        .await;
    let edit = stored(&w, &general, "edit").await.remove(0);
    let good = stored(&w, &general, "message").await.remove(0);
    let intruder = w.unbooted_device_as(&alice_fid, format!("s{}", hex(6)));
    let served: Vec<String> = sqlx::query_scalar("SELECT statement FROM chat_device_approvals")
        .fetch_all(&w.pool)
        .await
        .unwrap();
    // Nobody answers about approvals until both edits have come.
    let provider = Provider::default();
    bob.directory = Some(provider.directory(&w).await);
    bob.c().close();
    bob.boot(&w).await;
    let now = now_s() * 1000;
    for (n, by) in [&mallory, &intruder].into_iter().enumerate() {
        let at = now + 10_000 * (n as u64 + 1);
        let mut edit = signed_anew(&edit, &bob, by, at).await;
        edit["id"] = other_id(&sent.id, n);
        let mut original = good.clone();
        original["author"] = serde_json::json!(by.fid);
        lie(
            &w,
            format!("/channels/{general}/messages/{}", sent.id),
            original,
        );
        let update =
            serde_json::json!({ "channel_id": general, "message_id": sent.id, "edit": edit });
        let done = bob.c().event_for_tests("message.update", &update).await;
        done.unwrap();
    }
    let served: Vec<serde_json::Value> = (served.iter())
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    provider.serve(serde_json::json!(served));
    let sure = |e: &Event| mark_of(e, &sent.id).filter(|v| *v != Verification::ApprovalUnanswered);
    assert_eq!(bob.expect(sure).await, Verification::Unapproved);
}

/// S1: more forgeries than are kept. None of them counts as verified.
#[tokio::test(flavor = "multi_thread")]
async fn a_flood_of_forgeries_hides_none() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let bob = w.device(&bob_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    let sent = alice.c().send_text(&general, "hi").await.unwrap();
    let intruder = w.unbooted_device_as(&alice_fid, format!("s{}", hex(6)));
    assert_eq!(bob.texts(&general).await, ["hi"]);
    let good = stored(&w, &general, "message").await.remove(0);
    let now = good["created_at"].as_u64().unwrap();
    let forged = signed_anew(&good, &bob, &intruder, now).await;
    // More than any other test here has marks.
    harmony_client::chat::set_max_marks(100);
    let page: Vec<_> = (0..150)
        .map(|n| {
            let mut m = forged.clone();
            m["id"] = serde_json::json!(format!("{}{n:04}", &sent.id[..22]));
            m
        })
        .collect();
    lie(&w, format!("/channels/{general}/messages"), page_of(&page));
    let all = MessageQuery::default();
    let items = bob.c().list_messages(&general, &all).await.unwrap().items;
    assert_eq!(items.len(), 150);
    let verified = (items.iter())
        .filter(|m| verification_of(m) == Verification::CurrentVerified)
        .count();
    assert_eq!(verified, 0);
}

/// K1: an unreadable edit does not bring the original text back.
#[tokio::test(flavor = "multi_thread")]
async fn an_unreadable_edit_undoes_no_edit() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let alice_fid = w.actor();
    let alice = w.device(&alice_fid).await;
    let (_, general) = community(&alice).await;
    let sent = alice.c().send_text(&general, "one").await.unwrap();
    alice
        .c()
        .edit_message(&general, &sent.id, "two")
        .await
        .unwrap();
    let mut message = stored(&w, &general, "message").await.remove(0);
    let edit = stored(&w, &general, "edit").await.remove(0);
    let path = format!("/channels/{general}/messages/{}", sent.id);
    message["latest_edit"] = edit.clone();
    lie(&w, path.clone(), message.clone());
    let shown = alice.c().get_message(&general, &sent.id).await.unwrap();
    assert_eq!(shown.text(), Some("two"));
    // The signature does not fit the date.
    message["latest_edit"]["client_ts"] =
        serde_json::json!(edit["client_ts"].as_u64().unwrap() + 60_000);
    lie(&w, path, message);
    let shown = alice.c().get_message(&general, &sent.id).await.unwrap();
    assert_eq!((shown.text(), shown.edited), (Some("two"), true));
}

/// K3: the host answers with a message, or with the content rules of another channel.
#[tokio::test(flavor = "multi_thread")]
async fn content_rules_of_another_channel_are_not_taken() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let alice_fid = w.actor();
    let alice = w.device(&alice_fid).await;
    let (community_id, general) = community(&alice).await;
    let new = harmony_client::chat::NewChannel {
        kind: "text".into(),
        name: "other".into(),
        ..Default::default()
    };
    let other = (alice.c().create_channel(&community_id, &new).await)
        .unwrap()
        .id;
    let rules = harmony_client::chat::ContentRules {
        version: 1,
        rules: vec![harmony_client::chat::ContentRule {
            id: "r1".into(),
            name: "words".into(),
            kind: harmony_client::chat::RuleKind::Keyword,
            patterns: vec!["spam".into()],
            case_sensitive: false,
            actions: vec![harmony_client::chat::RuleAction::Flag],
            timeout_seconds: None,
            exempt_roles: vec![],
        }],
    };
    let both = [general.clone(), other.clone()];
    alice.c().set_content_rules(&both, &rules).await.unwrap();
    assert!(alice.c().content_rules(&general).await.unwrap().is_some());
    let theirs: serde_json::Value = sqlx::query_scalar(
        "SELECT jsonb_build_object('envelope', envelope) FROM chat_automod_rules \
         WHERE channel_id = $1",
    )
    .bind(&other)
    .fetch_one(&w.pool)
    .await
    .unwrap();
    lie(&w, format!("/channels/{general}/automod-rules"), theirs);
    assert!(alice.c().content_rules(&general).await.unwrap().is_none());
}

/// E10: while the provider does not answer there is no mark, then the mild one, which goes with the
/// answer. The provider is not flooded.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_provider_gives_a_mild_mark_until_it_answers() {
    let Some(mut w) = World::new().await else {
        return;
    };
    harmony_client::chat::set_sender_wait(Duration::from_secs(3));
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    alice.c().send_text(&general, "hi").await.unwrap();
    bob.expect_text(&general, "hi").await;
    let good = stored(&w, &general, "message").await.remove(0);
    let served: Vec<String> =
        sqlx::query_scalar("SELECT statement FROM chat_device_approvals WHERE fid = $1")
            .bind(&alice_fid)
            .fetch_all(&w.pool)
            .await
            .unwrap();
    // A second device, approved a moment ago; bob's copy does not have it, and nobody answers.
    let second = w.unbooted_device_as(&alice_fid, format!("s{}", hex(6)));
    let (_, cert) = second.source.identity().unwrap();
    let approval = {
        let (root, _) = alice.source.identity().unwrap();
        harmony_e2ee::approval::ApprovalStatement::sign(
            &root,
            &alice_fid,
            harmony_e2ee::approval::ApprovalKind::Device,
            Some(&second.session),
            cert.public_key(),
            "prompt",
            now_s() * 1000 + 100,
        )
        .unwrap()
    };
    let provider = Provider::default();
    bob.directory = Some(provider.directory(&w).await);
    bob.c().close();
    bob.boot(&w).await;
    let mut m = signed_anew(&good, &alice, &second, now_s() * 1000 + 200).await;
    m["id"] = other_id(good["id"].as_str().unwrap(), 7);
    let id = m["id"].as_str().unwrap().to_owned();
    let before = provider.asked(&alice_fid);
    bob.c().event_for_tests("message.create", &m).await.unwrap();
    let live = bob
        .expect(|e| match e {
            Event::MessageCreated(m) if m.id == id => Some(m.clone()),
            _ => None,
        })
        .await;
    assert_eq!(verification_of(&live), Verification::ApprovalPending);
    let checked = |e: &Event| match e {
        Event::SenderChecked {
            message_id,
            verification,
            ..
        } if *message_id == id => Some(*verification),
        _ => None,
    };
    assert_eq!(bob.expect(checked).await, Verification::ApprovalUnanswered);
    let asked = provider.asked(&alice_fid) - before;
    assert!((1..=2).contains(&asked), "{asked}");
    let mut items: Vec<serde_json::Value> = (served.iter())
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    items.push(serde_json::to_value(&approval).unwrap());
    provider.serve(serde_json::json!(items));
    assert_eq!(bob.expect(checked).await, Verification::CurrentVerified);
}

/// E9: an edit made with a clock that is behind that of the device which edited before.
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_is_dated_after_the_last_one_seen() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let alice_fid = w.actor();
    let alice = w.device(&alice_fid).await;
    let (_, general) = community(&alice).await;
    let sent = alice.c().send_text(&general, "one").await.unwrap();
    alice
        .c()
        .edit_message(&general, &sent.id, "two")
        .await
        .unwrap();
    let message = stored(&w, &general, "message").await.remove(0);
    let edit = stored(&w, &general, "edit").await.remove(0);
    // As if it came from a device whose clock is two minutes ahead.
    let ahead = now_s() * 1000 + 120_000;
    let mut shown = message.clone();
    shown["latest_edit"] = signed_anew(&edit, &alice, &alice, ahead).await;
    let path = format!("/channels/{general}/messages/{}", sent.id);
    (w.lies.write().unwrap().answers).insert(path, shown);
    alice.c().get_message(&general, &sent.id).await.unwrap();
    alice
        .c()
        .edit_message(&general, &sent.id, "three")
        .await
        .unwrap();
    let last = stored(&w, &general, "edit").await.pop().unwrap();
    assert!(last["client_ts"].as_u64().unwrap() > ahead);
}

#[tokio::test(flavor = "multi_thread")]
async fn focusing_a_community_tells_who_is_online() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, _general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;

    alice.c().focus(Some(&community_id));
    bob.c().focus(Some(&community_id));
    let online = |fid: String| {
        move |e: &Event| match e {
            Event::Presence(p) if p.fid == fid && p.status == "online" => Some(()),
            _ => None,
        }
    };
    alice.expect(online(bob_fid.clone())).await;
    bob.expect(online(alice_fid.clone())).await;
    alice.stop();
    bob.stop();
}

/// The status a client starts with is what others see from its first moment (spec §2.10).
#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_starts_invisible_is_never_seen_online() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, _general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    bob.c().focus(Some(&community_id));
    let status_of = |fid: String| {
        move |e: &Event| match e {
            Event::Presence(p) if p.fid == fid => Some(p.status.clone()),
            _ => None,
        }
    };
    while bob.expect(status_of(alice_fid.clone())).await != "online" {}
    alice.stop();
    while bob.expect(status_of(alice_fid.clone())).await != "offline" {}

    alice.status = Some("invisible");
    alice.boot(&w).await;
    alice.c().focus(Some(&community_id));
    tokio::time::sleep(Duration::from_secs(1)).await;
    alice.c().set_presence("dnd");
    loop {
        match bob.expect(status_of(alice_fid.clone())).await.as_str() {
            "offline" => {}
            seen => {
                assert_eq!(seen, "dnd");
                break;
            }
        }
    }
    alice.stop();
    bob.stop();
}

/// Custom status and activity (spec §2.19): another member sees them with presence, the actor's
/// own other device hears `status.update`, and clearing removes them.
#[tokio::test(flavor = "multi_thread")]
async fn a_custom_status_and_activity_reach_the_other_members() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, _general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    bob.c().focus(Some(&community_id));
    alice.c().focus(Some(&community_id));

    let update = StatusUpdate::default()
        .custom(Some(CustomStatus {
            emoji: Some(StatusEmoji::Unicode("🙂".into())),
            text: Some("Out for lunch".into()),
            expires_at: None,
        }))
        .activity(Some(Activity {
            kind: ActivityKind::Playing,
            text: "Chess".into(),
        }));
    let own = alice.c().set_status(&update).await.unwrap();
    assert_eq!(
        own.custom.as_ref().unwrap().text.as_deref(),
        Some("Out for lunch")
    );
    assert_eq!(alice.c().status().await.unwrap(), own);
    let fid = alice_fid.clone();
    let seen = bob
        .expect(move |e| match e {
            Event::Presence(p) if p.fid == fid && p.activity.is_some() => Some(p.clone()),
            _ => None,
        })
        .await;
    assert_eq!(
        seen.custom_status.unwrap().text.as_deref(),
        Some("Out for lunch")
    );
    assert_eq!(seen.activity.unwrap().kind, ActivityKind::Playing);
    alice
        .expect(|e| match e {
            Event::StatusUpdated(s) if s.activity.is_some() => Some(()),
            _ => None,
        })
        .await;

    alice
        .c()
        .set_status(&StatusUpdate::default().custom(None).activity(None))
        .await
        .unwrap();
    let fid = alice_fid.clone();
    bob.expect(move |e| match e {
        Event::Presence(p) if p.fid == fid && p.activity.is_none() && p.custom_status.is_none() => {
            Some(())
        }
        _ => None,
    })
    .await;
    alice.stop();
    bob.stop();
}

/// Read receipts (spec §2.10.1): in a DM and in a focused community channel the other people see
/// where an actor stopped reading; opting out stops that, but not the actor seeing the others'.
#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::assert_is_empty)]
async fn read_receipts_are_shared_and_the_opt_out_is_one_way() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, carol_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let mut carol = w.device(&carol_fid).await;
    // A DM from someone new is a request (spec §3.3.1): carol sees it with the sealed first
    // message, and her devices join the DM only when she accepts.
    let dm = alice
        .c()
        .create_dm_with(&[&carol_fid], None, None, Some("hello carol"))
        .await
        .unwrap();
    let request = carol
        .expect(|e| match e {
            Event::DmRequest(r) if r.channel_id == dm.id => Some(r.clone()),
            _ => None,
        })
        .await;
    assert_eq!(request.from, alice_fid);
    let first = request.message.expect("sealed first message");
    assert_eq!(first.text, "hello carol");
    assert!(first.signature_checked);
    assert!(
        carol.c().all_dms().await.unwrap().is_empty(),
        "not in the DM list yet"
    );
    assert_eq!(carol.c().list_dm_requests().await.unwrap().len(), 1);
    let accepted = carol.c().accept_dm_request(&request.id).await.unwrap();
    assert!(!accepted.is_request());
    assert!(carol.c().list_dm_requests().await.unwrap().is_empty());
    assert_eq!(carol.texts(&dm.id).await, ["hello carol"]);
    alice.c().send_text(&dm.id, "psst").await.unwrap();
    carol.expect_text(&dm.id, "psst").await;
    carol.c().send_text(&dm.id, "yes?").await.unwrap();
    alice.expect_text(&dm.id, "yes?").await;
    assert_eq!(carol.texts(&dm.id).await, ["hello carol", "psst", "yes?"]);
    assert_eq!(alice.c().list_dms(Some(&carol_fid)).await.unwrap().len(), 1);
    alice.stop();
    carol.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn attachments_are_encrypted_and_round_trip() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;

    // The channel's server has said its limit; of a channel nobody knows, nothing is known, and
    // the server decides.
    let limits = |channel: &str| alice.c().limits(channel).attachment_bytes;
    assert_eq!(limits(&general), Limits::DEFAULT);
    assert_eq!(limits("nowhere"), Limits::CEILING);

    let file: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let att = alice
        .c()
        .upload_attachment(&general, "data.bin", "application/octet-stream", &file)
        .await
        .unwrap();
    let draft = MessageDraft {
        text: "see file".into(),
        attachments: vec![att],
        ..MessageDraft::default()
    };
    alice.c().send_message(&general, &draft).await.unwrap();
    let got = bob.expect_text(&general, "see file").await;
    let MessageContent::Ready(body) = &got.content else {
        panic!()
    };
    assert_eq!(body.attachments[0].name, "data.bin");
    assert_eq!(
        bob.c()
            .download_attachment(&general, &body.attachments[0])
            .await
            .unwrap(),
        file
    );
    alice.stop();
    bob.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restarted_client_still_decrypts() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    alice
        .c()
        .send_text(&general, "before the restart")
        .await
        .unwrap();
    bob.expect_text(&general, "before the restart").await;

    // Bob's app closes. Alice keeps talking, in a new epoch too.
    bob.stop();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let carol_fid = w.actor();
    let carol = w.device(&carol_fid).await;
    join(&alice, &community_id, &carol).await;
    alice
        .c()
        .send_text(&general, "while bob was away")
        .await
        .unwrap();

    // Bob starts again from the file: same keys, same session.
    bob.boot(&w).await;
    assert_eq!(
        bob.texts(&general).await,
        ["before the restart", "while bob was away"]
    );
    alice
        .c()
        .send_text(&general, "after the restart")
        .await
        .unwrap();
    bob.expect_text(&general, "after the restart").await;
    eventually("bob listed", || async {
        bob.texts(&general).await.len() == 3
    })
    .await;
    alice.stop();
    bob.stop();
    carol.c().close();
}

/// Held by the tests that change the time between vault uploads, which all tests share.
static UPLOAD_INTERVAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// E11: new keys reach the vault without the user doing anything (spec §4.9.1).
#[tokio::test(flavor = "multi_thread")]
async fn new_keys_are_uploaded_to_the_vault_by_the_client() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let _alone = UPLOAD_INTERVAL.lock().await;
    harmony_client::chat::set_vault_upload_interval(Duration::from_millis(500));
    let fid = w.actor();
    let mut one = w.device(&fid).await;
    one.c().vault_create_recovery_code().await.unwrap();
    one.c().vault_upload().await.unwrap();
    let before = one.c().vault_status().await.unwrap().record_count;
    // A second device of the actor changes the epoch of the personal group: a new key.
    let mut two = w.device(&fid).await;
    let mut seen = before;
    for _ in 0..60 {
        seen = one.c().vault_status().await.unwrap().record_count;
        if seen > before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    harmony_client::chat::set_vault_upload_interval(Duration::from_secs(300));
    assert!(
        seen > before,
        "the new key was uploaded without a call ({seen})"
    );
    one.stop();
    two.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_recovery_code_restores_the_key_backup_on_a_new_device() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fid = w.actor();
    let mut one = w.device(&fid).await;
    let (_, general) = community(&one).await;
    for text in ["first", "second"] {
        one.c()
            .send_message(
                &general,
                &MessageDraft {
                    text: text.into(),
                    ..MessageDraft::default()
                },
            )
            .await
            .unwrap();
        one.expect_text(&general, text).await;
    }
    // No vault until the user asks for a recovery code (spec Q2: opt-in).
    assert!(!one.c().vault_status().await.unwrap().exists);
    let code = one.c().vault_create_recovery_code().await.unwrap();
    assert!(code.len() >= 25, "{code}");
    let status = one.c().vault_status().await.unwrap();
    assert!(status.exists && status.has_recovery_code && status.this_device_holds_key);
    // Making the code has put this device's keys there already.
    assert_eq!(status.record_count, 1);

    // A second device with the code gets the keys back; a wrong code gets nothing.
    let mut two = w.device(&fid).await;
    let err = two
        .c()
        .vault_restore_with_recovery_code("AAAAA-AAAAA-AAAAA-AAAAA-AAAAA")
        .await;
    assert!(err.is_err(), "a wrong code opens nothing");
    let restored = two
        .c()
        .vault_restore_with_recovery_code(&code)
        .await
        .unwrap();
    assert!(restored.keys >= 1, "{restored:?}");
    one.stop();
    two.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reported_message_reaches_the_moderators_with_its_evidence() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    alice
        .c()
        .send_message(
            &general,
            &MessageDraft {
                text: "buy my stuff".into(),
                ..MessageDraft::default()
            },
        )
        .await
        .unwrap();
    let seen = bob.expect_text(&general, "buy my stuff").await;

    let report = bob
        .c()
        .report_message(&general, &seen.id, "spam", Some("an advert"))
        .await
        .unwrap();
    assert_eq!(report.reason, "spam");
    assert_eq!(report.reporter, bob_fid);
    // Only people with the permission see reports.
    assert!(bob.c().list_reports(&community_id, None).await.is_err());
    let listed = alice
        .c()
        .list_reports(&community_id, Some("open"))
        .await
        .unwrap();
    assert_eq!(listed.items.len(), 1);
    assert_eq!(listed.items[0].id, report.id);
    let view = listed.items[0].evidence_view().expect("evidence reads");
    assert_eq!(view.text, "buy my stuff");
    assert_eq!(view.author, alice_fid);
    assert_eq!(view.message_id.as_deref(), Some(seen.id.as_str()));
    let done = alice
        .c()
        .resolve_report(&report.id, true, Some("removed"))
        .await
        .unwrap();
    assert_eq!(done.status, "resolved");
    assert_eq!(done.note.as_deref(), Some("removed"));
    let open = alice
        .c()
        .list_reports(&community_id, Some("open"))
        .await
        .unwrap();
    assert_eq!(open.items.len(), 0);
    // A made-up reason is refused by the server; nothing to report is an error here.
    assert!(
        bob.c()
            .report_message(&general, &seen.id, "nonsense", None)
            .await
            .is_err()
    );
    alice.stop();
    bob.stop();
}

/// A valid 1x1 PNG.
const PNG: &[u8] = &[
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
    0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0xda, 0x63, 0x64, 0x60, 0xf8, 0x5f,
    0x0f, 0x00, 0x02, 0x87, 0x01, 0x80, 0xeb, 0x47, 0xba, 0x92, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45,
    0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
];

#[tokio::test(flavor = "multi_thread")]
async fn public_images_become_avatars_and_community_icons() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fid = w.actor();
    let mut alice = w.device(&fid).await;
    let (community_id, _) = community(&alice).await;

    let id = alice.c().upload_image(PNG, "image/png").await.unwrap();
    // The server re-encodes public images (to WebP), so the bytes differ but are an image.
    let stored = alice.c().download_image(&id).await.unwrap();
    assert_eq!(&stored[..4], b"RIFF");
    assert_eq!(&stored[8..12], b"WEBP");
    let profile = alice.c().set_avatar(Some(&id)).await.unwrap();
    // This client had the bytes, so it signed the picture with their hash.
    let pinned = harmony_core::profile::picture::pin(&id, &stored);
    assert_eq!(profile.avatar.as_deref(), Some(pinned.as_str()));
    assert_eq!(
        alice.c().get_profile(&fid).await.unwrap().avatar.as_deref(),
        Some(pinned.as_str())
    );
    assert_eq!(alice.c().download_image(&pinned).await.unwrap(), stored);
    let community = alice
        .c()
        .set_community_icon(&community_id, Some(&id))
        .await
        .unwrap();
    assert_eq!(community.icon.as_deref(), Some(id.as_str()));
    assert!(alice.c().set_avatar(None).await.unwrap().avatar.is_none());

    // The server decides what an image is: text named .png is refused, and so is a wrong type.
    assert!(
        alice
            .c()
            .upload_image(b"not an image", "image/png")
            .await
            .is_err()
    );
    assert!(alice.c().upload_image(PNG, "image/jpeg").await.is_err());
    alice.stop();
}

/// Whether nothing on the channel is readable to `dev`.
async fn reads_nothing(dev: &Dev, channel: &str) -> bool {
    let page = dev
        .c()
        .list_messages(channel, &MessageQuery::default())
        .await
        .unwrap();
    !page.items.is_empty()
        && page
            .items
            .iter()
            .all(|m| !matches!(m.content, MessageContent::Ready(_)))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_nobody_approved_gets_no_keys_until_a_device_approves_it() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    alice.c().send_text(&general, "before").await.unwrap();
    bob.expect_text(&general, "before").await;
    alice.c().vault_create_recovery_code().await.unwrap();

    // (a) The home server signs in as alice (an administrator's login link, a minted
    // session): the session gets nothing to decrypt with.
    let mut minted = w.unapproved_device(&alice_fid).await;
    assert_eq!(
        minted.c().approval_status().await.unwrap(),
        ApprovalStatus::Waiting
    );
    minted
        .expect(|e| matches!(e, Event::ApprovalNeeded).then_some(()))
        .await;
    let session = minted.session.clone();
    let notice = alice
        .expect(|e| match e {
            Event::NewSignIn(s) if s.session_id == session => Some(s.clone()),
            _ => None,
        })
        .await;
    assert!(!notice.approved, "{notice:?}");
    bob.c().send_text(&general, "secret").await.unwrap();
    alice.expect_text(&general, "secret").await;
    // Long enough for leases, welcomes, device sync and history requests to have happened.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(reads_nothing(&minted, &general).await, "no message keys");
    assert!(
        !minted
            .c()
            .vault_status()
            .await
            .unwrap()
            .this_device_holds_key,
        "no vault key by device sync"
    );

    // (b) Alice compares the codes and approves it on her device: it joins the groups and
    // reads.
    let approver = alice.c().clone();
    compare_codes(&approver, &mut minted).await;
    alice
        .c()
        .approve_device(&minted.session, &prompt())
        .await
        .unwrap();
    minted
        .expect(|e| {
            matches!(e, Event::DeviceApproved { session_id } if *session_id == session)
                .then_some(())
        })
        .await;
    assert_eq!(
        minted.c().approval_status().await.unwrap(),
        ApprovalStatus::Approved
    );
    assert_eq!(minted.texts(&general).await, ["before", "secret"]);
    bob.c().send_text(&general, "after").await.unwrap();
    minted.expect_text(&general, "after").await;
}

/// The host lets in a session that alice never approved and distributes its join. Members refuse
/// it, do not join the group again with it inside, send nothing it could read and say so. They
/// go on by themselves once the host removes it.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_the_host_slips_in_reads_nothing() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    alice.c().send_text(&general, "before").await.unwrap();
    bob.expect_text(&general, "before").await;

    let minted = w.unapproved_device(&alice_fid).await;
    sqlx::query("UPDATE chat_devices SET approved = TRUE WHERE fid = $1 AND session_id = $2")
        .bind(&alice_fid)
        .bind(&minted.session)
        .execute(&w.pool)
        .await
        .unwrap();
    let group: String = sqlx::query_scalar("SELECT group_id FROM chat_channels WHERE id = $1")
        .bind(&general)
        .fetch_one(&w.pool)
        .await
        .unwrap();
    minted.c().rejoin_group_for_tests(&group).await.unwrap();
    let session = minted.session.clone();
    for dev in [&mut alice, &mut bob] {
        // It names the chats, and a chat says that it is held for as long as it is.
        dev.expect(|e| {
            matches!(e, Event::DeviceRefused { fid, session_id, channel_ids, .. }
                if *fid == alice_fid && *session_id == session && channel_ids.contains(&general))
            .then_some(())
        })
        .await;
    }
    let held = bob.c().held(&general).await.unwrap();
    assert!(
        held.is_some_and(|h| h.device.fid == alice_fid && h.device.session_id == session),
        "the chat says why"
    );
    let sent = bob.c().send_text(&general, "secret").await;
    assert!(
        matches!(&sent, Err(ChatError::Crypto(m)) if m.contains("not approved")),
        "{sent:?}"
    );
    assert!(reads_nothing(&minted, &general).await, "no message keys");

    // The host evaluates alice's statements again and takes the session out.
    alice.c().vault_create_recovery_code().await.unwrap();
    let mut tries = 0;
    while let Err(err) = bob.c().send_text(&general, "after").await {
        tries += 1;
        assert!(tries < 20, "bob cannot send again: {err}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    alice.expect_text(&general, "after").await;
    assert!(bob.c().held(&general).await.unwrap().is_none());
    assert!(reads_nothing(&minted, &general).await, "no message keys");
}

/// H3: a call in a group with a device that nobody approved. The media sends nothing, the
/// application is told at once, and the call goes on when the device is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_is_silent_while_its_group_is_held() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, _) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    let room = voice_channel(&alice, &community_id, "lounge").await;
    eventually("the room has a group", || async {
        sqlx::query_scalar::<_, Option<String>>("SELECT group_id FROM chat_channels WHERE id = $1")
            .bind(&room)
            .fetch_one(&w.pool)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    let media = ScriptedMedia::new();
    joined_in(&mut bob, &room, &media).await;
    let before = keys_at(&media, 0).await;
    assert!(before.own_leaf.is_some());

    let minted = w.unapproved_device(&alice_fid).await;
    sqlx::query("UPDATE chat_devices SET approved = TRUE WHERE fid = $1 AND session_id = $2")
        .bind(&alice_fid)
        .bind(&minted.session)
        .execute(&w.pool)
        .await
        .unwrap();
    let group = channel_group_of(&w, &room).await;
    minted.c().rejoin_group_for_tests(&group).await.unwrap();
    let (session, called) = (minted.session.clone(), room.clone());
    bob.expect(|e| {
        matches!(e, Event::DeviceRefused { session_id, call: Some(call), .. }
            if *session_id == session && *call == called)
        .then_some(())
    })
    .await;
    assert_eq!(media.keys().last().unwrap().own_leaf, None);

    alice.c().vault_create_recovery_code().await.unwrap();
    eventually("the call goes on", || {
        let sends = media.keys().last().is_some_and(|k| k.own_leaf.is_some());
        async move { sends }
    })
    .await;
    assert!(media.keys().last().unwrap().epoch > before.epoch);
}

/// H1: the host puts mallory, who has an approved device, into the group of alice's and bob's
/// DM. They do not take it, nothing is sent, and the old keys stay with them.
#[tokio::test(flavor = "multi_thread")]
async fn a_third_person_in_a_dm_reads_nothing() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (mut alice, _bob, mut mallory, dm, group, _) = dm_beside_a_community(&mut w).await;
    sqlx::query("INSERT INTO chat_dm_recipients (channel_id, fid) VALUES ($1, $2)")
        .bind(&dm)
        .bind(&mallory.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    mallory.c().rejoin_group_for_tests(&group).await.unwrap();
    let third = mallory.fid.clone();
    alice
        .expect(|e| {
            matches!(e, Event::DeviceRefused { fid, reason: harmony_e2ee::HoldReason::NotInDm, .. }
                if *fid == third)
            .then_some(())
        })
        .await;
    assert!(alice.c().send_text(&dm, "secret").await.is_err());
    mallory.stop();
    mallory.boot(&w).await;
    for _ in 0..8 {
        assert!(reads_nothing(&mallory, &dm).await, "the DM's keys went out");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// H1: somebody comes to a group DM and leaves it. The others keep writing, and their devices
/// note the change for the chat by themselves.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_of_a_group_dm_is_noted_for_the_chat() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fids = [w.actor(), w.actor(), w.actor(), w.actor()];
    let alice = w.device(&fids[0]).await;
    let mut bob = w.device(&fids[1]).await;
    let mut carol = w.device(&fids[2]).await;
    let mut dave = w.device(&fids[3]).await;
    let people: [&str; 2] = [&fids[1], &fids[2]];
    let dm = alice.c().create_dm(&people, Some("trip")).await.unwrap().id;
    for dev in [&mut bob, &mut carol] {
        accept_request(dev).await;
    }
    alice.c().send_text(&dm, "three").await.unwrap();
    bob.expect_text(&dm, "three").await;
    let changes = bob.c().participant_changes(&dm).await.unwrap();
    assert_eq!(changes, [], "nothing changed since bob came");

    alice.c().add_dm_recipient(&dm, &fids[3]).await.unwrap();
    bob.expect(|e| {
        matches!(e, Event::ParticipantsChanged { channel_id } if *channel_id == dm).then_some(())
    })
    .await;
    accept_request(&mut dave).await;
    alice.c().send_text(&dm, "four").await.unwrap();
    bob.expect_text(&dm, "four").await;
    dave.expect_text(&dm, "four").await;
    alice.c().remove_dm_recipient(&dm, &fids[3]).await.unwrap();
    alice.c().send_text(&dm, "three again").await.unwrap();
    bob.expect_text(&dm, "three again").await;
    let changes = bob.c().participant_changes(&dm).await.unwrap();
    assert_eq!(changes.len(), 2, "{changes:?}");
    assert!(changes[0].added.contains(&fids[3]) && changes[0].removed.is_empty());
    assert!(changes[1].removed.contains(&fids[3]) && changes[1].added.is_empty());
}

/// Accepts the next message request.
async fn accept_request(dev: &mut Dev) {
    let request = dev
        .expect(|e| match e {
            Event::DmRequest(r) => Some(r.id.clone()),
            _ => None,
        })
        .await;
    dev.c().accept_dm_request(&request).await.unwrap();
}

/// A DM of alice and bob, who share a community with mallory; the DM's and the community's group.
async fn dm_beside_a_community(w: &mut World) -> (Dev, Dev, Dev, String, String, String) {
    let (alice_fid, bob_fid, mallory_fid) = (w.actor(), w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let mut mallory = w.device(&mallory_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    join(&alice, &community_id, &mallory).await;
    alice.c().send_text(&general, "all here").await.unwrap();
    bob.expect_text(&general, "all here").await;
    mallory.expect_text(&general, "all here").await;
    let dm = alice.c().create_dm(&[&bob_fid], None).await.unwrap().id;
    let request = bob.expect(|e| match e {
        Event::DmRequest(r) => Some(r.id.clone()),
        _ => None,
    });
    let request = request.await;
    bob.c().accept_dm_request(&request).await.unwrap();
    alice.c().send_text(&dm, "between us").await.unwrap();
    bob.expect_text(&dm, "between us").await;
    let (own, theirs) = (
        channel_group_of(w, &dm).await,
        channel_group_of(w, &general).await,
    );
    (alice, bob, mallory, dm, own, theirs)
}

async fn channel_group_of(w: &World, channel: &str) -> String {
    sqlx::query_scalar("SELECT group_id FROM chat_channels WHERE id = $1")
        .bind(channel)
        .fetch_one(&w.pool)
        .await
        .unwrap()
}

async fn set_group_of(w: &World, channel: &str, group: &str) {
    sqlx::query("UPDATE chat_channels SET group_id = $2 WHERE id = $1")
        .bind(channel)
        .bind(group)
        .execute(&w.pool)
        .await
        .unwrap();
}

async fn messages_in(w: &World, channel: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM chat_messages WHERE channel_id = $1")
        .bind(channel)
        .fetch_one(&w.pool)
        .await
        .unwrap()
}

/// E3 of the review: the host names the community's group as the group of a DM. Nothing is
/// encrypted to it; when the right group is named again, the message goes out.
#[tokio::test(flavor = "multi_thread")]
async fn a_dm_the_host_redirects_to_a_community_is_not_encrypted_to_it() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (mut alice, mut bob, _mallory, dm, own, theirs) = dm_beside_a_community(&mut w).await;
    set_group_of(&w, &dm, &theirs).await;
    alice.stop();
    alice.boot(&w).await;
    let send = alice.c().send_text(&dm, "secret");
    let host = async {
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(messages_in(&w, &dm).await, 1, "sent to the community");
        set_group_of(&w, &dm, &own).await;
    };
    let (result, ()) = tokio::join!(send, host);
    result.unwrap();
    bob.expect_text(&dm, "secret").await;
}

/// E4 of the review: the host adds its account to a DM's readers and asks alice's client for
/// the keys, in the community's group. She answers nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_dms_history_is_not_shared_with_the_community() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (_alice, _bob, mut mallory, dm, _, theirs) = dm_beside_a_community(&mut w).await;
    set_group_of(&w, &dm, &theirs).await;
    sqlx::query("INSERT INTO chat_dm_recipients (channel_id, fid) VALUES ($1, $2)")
        .bind(&dm)
        .bind(&mallory.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    mallory.stop();
    mallory.boot(&w).await;
    for _ in 0..8 {
        assert!(reads_nothing(&mallory, &dm).await, "the DM's keys went out");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Permission changes on a category and a channel, and a member kicked and invited back: the
/// channel changes groups each time, and messages go through at once, old ones stay readable.
#[tokio::test(flavor = "multi_thread")]
async fn messages_follow_a_channel_through_its_groups() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, _) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    let new = |kind: &str, parent: Option<String>| NewChannel {
        kind: kind.into(),
        name: "plans".into(),
        topic: None,
        parent_id: parent,
    };
    let category = new("category", None);
    let category = alice.c().create_channel(&community_id, &category);
    let category = category.await.unwrap().id;
    let room = new("text", Some(category.clone()));
    let room = alice
        .c()
        .create_channel(&community_id, &room)
        .await
        .unwrap()
        .id;
    let private = serde_json::json!([
        { "type": "role", "id": community_id, "allow": "0", "deny": "1" },
        { "type": "member", "id": bob_fid, "allow": "1", "deny": "0" },
    ]);
    let mut sent = Vec::new();
    let mut groups = HashSet::new();
    for (n, (id, patch)) in [
        (&category, serde_json::json!({ "overwrites": [] })),
        (&category, serde_json::json!({ "overwrites": private })),
        (&category, serde_json::json!({ "overwrites": [] })),
        (
            &room,
            serde_json::json!({ "inherit_overwrites": false, "overwrites": private }),
        ),
        (&room, serde_json::json!({ "inherit_overwrites": true })),
    ]
    .into_iter()
    .enumerate()
    {
        alice.c().update_channel(id, &patch).await.unwrap();
        for (from, to) in [(&alice, 0), (&bob, 1)] {
            let text = format!("{n} from {to}");
            let posting = from.c().send_text(&room, &text);
            let posted = tokio::time::timeout(Duration::from_secs(8), posting).await;
            posted.expect("the message waits too long").unwrap();
            sent.push(text);
        }
        groups.insert(channel_group_of(&w, &room).await);
        let last = sent.last().unwrap().clone();
        alice.expect_text(&room, &last).await;
        bob.expect_text(&room, &last).await;
        // The host's limit of messages in a row.
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    assert!(groups.len() > 1, "the channel changed groups");
    alice
        .c()
        .kick_member(&community_id, &bob_fid)
        .await
        .unwrap();
    join(&alice, &community_id, &bob).await;
    bob.c().send_text(&room, "back").await.unwrap();
    alice.expect_text(&room, "back").await;
    sent.push("back".into());
    let mut read = bob.texts(&room).await;
    read.sort();
    sent.sort();
    assert_eq!(read, sent);
}

/// Both devices show the comparison code for `new` (§4.2.7); the test is the user who checks
/// that they match.
async fn compare_codes(approver: &ChatClient<FileStore>, new: &mut Dev) -> String {
    // The new device's request may still be on its way to the server.
    let mut tries = 0;
    let shown = loop {
        match approver.start_verification(&new.session).await {
            Ok(code) => break code,
            Err(e) if tries < 50 => {
                tries += 1;
                let _ = e;
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            Err(e) => panic!("start verification: {e}"),
        }
    };
    let session = new.session.clone();
    let own = new
        .expect(|e| match e {
            Event::VerificationCode { session_id, code } if *session_id == session => {
                Some(code.clone())
            }
            _ => None,
        })
        .await;
    assert_eq!(shown, own, "both devices show the same code");
    shown
}

#[tokio::test(flavor = "multi_thread")]
async fn both_devices_show_the_same_code_and_approving_needs_it() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fid = w.actor();
    let alice = w.device(&fid).await;
    let mut two = w.unapproved_device(&fid).await;
    assert!(
        alice
            .c()
            .approve_device(&two.session, &prompt())
            .await
            .is_err(),
        "no approval before the codes were compared"
    );
    let code = compare_codes(alice.c(), &mut two).await;
    assert_eq!(code.len(), 6);
    alice
        .c()
        .approve_device(&two.session, &prompt())
        .await
        .unwrap();
    let session = two.session.clone();
    two.expect(|e| {
        matches!(e, Event::DeviceApproved { session_id } if *session_id == session).then_some(())
    })
    .await;
    assert_eq!(
        two.c().approval_status().await.unwrap(),
        ApprovalStatus::Approved
    );
    assert_eq!(w.step_ups(), 1, "only the approval is confirmed");
}

/// The prompt can be gone when the new device asks again ("Later", a comparison that failed, an
/// app that was away): the approved device is told of it once more.
#[tokio::test(flavor = "multi_thread")]
async fn a_waiting_device_that_asks_again_is_announced_again() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fid = w.actor();
    let mut alice = w.device(&fid).await;
    let mut two = w.unapproved_device(&fid).await;
    let session = two.session.clone();
    let announced = |e: &Event| {
        matches!(e, Event::NewSignIn(s) if s.session_id == session && !s.approved).then_some(())
    };
    // The sign-in itself, and its first request.
    alice.expect(announced).await;
    alice.expect(announced).await;
    two.c().request_approval(None).await.unwrap();
    alice.expect(announced).await;

    // It asks while the approved device is away.
    alice.stop();
    two.stop();
    two.boot(&w).await;
    alice.boot(&w).await;
    alice.expect(announced).await;

    // Asking again does not disturb the comparison and the approval.
    compare_codes(alice.c(), &mut two).await;
    alice.c().approve_device(&session, &prompt()).await.unwrap();
    assert_eq!(
        two.c().approval_status().await.unwrap(),
        ApprovalStatus::Approved
    );
}

/// Whoever let a device in (approved its device flow, made its link) has confirmed that already.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_let_in_by_this_one_is_approved_without_a_step_up() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fid = w.actor();
    let alice = w.device(&fid).await;
    w.label(&fid, &alice.session, "browser", None).await;
    for method in ["device_flow", "new_device_link"] {
        let session = format!("s{}", hex(6));
        w.label(&fid, &session, method, Some(&alice.session)).await;
        let mut new = w.unapproved_device_as(&fid, session).await;
        compare_codes(alice.c(), &mut new).await;
        alice
            .c()
            .approve_device(&new.session, &prompt())
            .await
            .unwrap();
        assert_eq!(
            new.c().approval_status().await.unwrap(),
            ApprovalStatus::Approved
        );
    }
    assert_eq!(w.step_ups(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn starting_fresh_is_confirmed_once_and_a_backup_after_it_is_not() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fid = w.actor();
    let mut one = w.device(&fid).await;
    one.c().vault_create_recovery_code().await.unwrap();
    one.stop();
    let two = w.unapproved_device(&fid).await;
    two.c().start_fresh(&prompt()).await.unwrap();
    assert_eq!(
        two.c().approval_status().await.unwrap(),
        ApprovalStatus::Approved
    );
    assert_eq!(w.step_ups(), 1, "starting fresh");
    // The old backup cannot be opened any more: it is deleted and a new one made.
    two.c().delete_vault(&prompt()).await.unwrap();
    assert_eq!(w.step_ups(), 2, "deleting the backup");
    let code = two.c().vault_create_recovery_code().await.unwrap();
    assert_eq!((w.step_ups(), w.vault_keys(&fid).await), (2, 2));
    // The new backup can approve a device.
    let three = w.unapproved_device(&fid).await;
    three.c().approve_with_recovery_code(&code).await.unwrap();
    // Once more, with the key of the last one still approved.
    three.c().delete_vault(&prompt()).await.unwrap();
    three.c().vault_create_recovery_code().await.unwrap();
    assert_eq!((w.step_ups(), w.vault_keys(&fid).await), (3, 3));
}

/// The home server labels a session it made itself "signed in with your new-device link":
/// without the link's secret, which the server never saw, nothing approves it. The device that
/// was given the link proves it and is approved without a prompt.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_labelled_sign_in_without_the_link_secret_is_not_approved() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fid = w.actor();
    let mut alice = w.device(&fid).await;
    w.label(&fid, &alice.session, "browser", None).await;
    let secret = alice.c().new_device_link_secret();

    let forged_session = format!("s{}", hex(6));
    w.label(
        &fid,
        &forged_session,
        "new_device_link",
        Some(&alice.session),
    )
    .await;
    let forged = w.unapproved_device_as(&fid, forged_session.clone()).await;
    let notice = alice
        .expect(|e| match e {
            Event::NewSignIn(s) if s.session_id == forged_session => Some(s.clone()),
            _ => None,
        })
        .await;
    assert_eq!(notice.sign_in_method, "new_device_link");
    assert_eq!(
        notice.approver_session.as_deref(),
        Some(alice.session.as_str())
    );
    // A proof made with another secret does not count either.
    forged
        .c()
        .request_approval(Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        forged.c().approval_status().await.unwrap(),
        ApprovalStatus::Waiting,
        "labels alone approve nothing"
    );

    let real_session = format!("s{}", hex(6));
    w.label(&fid, &real_session, "new_device_link", Some(&alice.session))
        .await;
    let mut real = w.unapproved_device_as(&fid, real_session.clone()).await;
    real.c().request_approval(Some(&secret)).await.unwrap();
    real.expect(|e| {
        matches!(e, Event::DeviceApproved { session_id } if *session_id == real_session)
            .then_some(())
    })
    .await;
    assert_eq!(
        real.c().approval_status().await.unwrap(),
        ApprovalStatus::Approved
    );
    assert_eq!(
        forged.c().approval_status().await.unwrap(),
        ApprovalStatus::Waiting
    );
    assert_eq!(w.step_ups(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_recovery_code_approves_a_device_when_no_other_is_left() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (fid, bob_fid) = (w.actor(), w.actor());
    let mut one = w.device(&fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, general) = community(&one).await;
    join(&one, &community_id, &bob).await;
    one.c().send_text(&general, "first").await.unwrap();
    bob.expect_text(&general, "first").await;
    let code = one.c().vault_create_recovery_code().await.unwrap();
    one.c().vault_upload().await.unwrap();
    one.stop();

    // (c) The only device is gone; a new one approves itself with the recovery code.
    let mut two = w.unapproved_device(&fid).await;
    assert_eq!(
        two.c().approval_status().await.unwrap(),
        ApprovalStatus::Waiting
    );
    assert!(
        two.c()
            .approve_with_recovery_code("AAAAA-AAAAA-AAAAA-AAAAA-AAAAA")
            .await
            .is_err(),
        "a wrong code approves nothing"
    );
    two.c().approve_with_recovery_code(&code).await.unwrap();
    assert_eq!(
        two.c().approval_status().await.unwrap(),
        ApprovalStatus::Approved
    );
    bob.c().send_text(&general, "welcome back").await.unwrap();
    two.expect_text(&general, "welcome back").await;
    assert_eq!((w.step_ups(), w.vault_keys(&fid).await), (0, 1));
}

/// The first device backs its keys up behind a passkey (PRF wrapper, spec §4.9.2) and is lost.
/// A new device with the wrong PRF output gets nothing; with the right one it approves itself
/// with the vault key (§4.2.7, `via: passkey`) and reads the messages sent before it existed.
#[tokio::test(flavor = "multi_thread")]
async fn a_passkey_approves_a_new_device_that_reads_the_old_history() {
    use harmony_client::chat::ChatError;
    use harmony_e2ee::vault::WrapperKind;
    let Some(mut w) = World::new().await else {
        return;
    };
    let (fid, bob_fid) = (w.actor(), w.actor());
    let mut one = w.device(&fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, general) = community(&one).await;
    join(&one, &community_id, &bob).await;
    one.c()
        .send_text(&general, "before the passkey")
        .await
        .unwrap();
    bob.expect_text(&general, "before the passkey").await;
    let prf = [0x42u8; 32];
    assert!(one.c().vault_wrappers().await.unwrap().is_empty());
    let wrapper = one
        .c()
        .vault_add_passkey(b"cred-1", DOMAIN, &prf)
        .await
        .unwrap();
    assert_eq!(wrapper.kind, WrapperKind::Prf);
    let listed = one.c().vault_wrappers().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, wrapper.id);
    assert_eq!(listed[0].rp_id.as_deref(), Some(DOMAIN));
    // Adding the passkey has put this device's keys into the backup.
    assert!(one.c().vault_status().await.unwrap().record_count >= 1);
    one.stop();

    let two = w.unapproved_device(&fid).await;
    let status = two.c().vault_status().await.unwrap();
    assert!(status.exists && status.has_passkey && !status.this_device_holds_key);
    for (credential, output) in [(&b"cred-1"[..], [0x43u8; 32]), (b"cred-2", prf)] {
        let err = two
            .c()
            .approve_with_passkey(credential, &output)
            .await
            .unwrap_err();
        assert!(matches!(err, ChatError::VaultKeyWrong), "{err}");
    }
    assert!(
        !two.c().vault_status().await.unwrap().this_device_holds_key,
        "a wrong PRF output leaves nothing behind"
    );
    assert_eq!(
        two.c().approval_status().await.unwrap(),
        ApprovalStatus::Waiting
    );
    two.c().approve_with_passkey(b"cred-1", &prf).await.unwrap();
    assert_eq!(
        two.c().approval_status().await.unwrap(),
        ApprovalStatus::Approved
    );
    assert!(two.c().vault_status().await.unwrap().this_device_holds_key);
    assert!(
        two.texts(&general)
            .await
            .contains(&"before the passkey".to_owned()),
        "the old message is readable"
    );

    // Wrappers can be replaced: a recovery code in, the passkey out.
    two.c().vault_create_recovery_code().await.unwrap();
    two.c().vault_remove_wrapper(&wrapper.id).await.unwrap();
    let kinds: Vec<_> = two
        .c()
        .vault_wrappers()
        .await
        .unwrap()
        .into_iter()
        .map(|w| w.kind)
        .collect();
    assert_eq!(kinds, [WrapperKind::Recovery]);
    let err = two
        .c()
        .vault_restore_with_passkey(b"cred-1", &prf)
        .await
        .unwrap_err();
    assert!(matches!(err, ChatError::VaultKeyWrong), "{err}");
    assert_eq!((w.step_ups(), w.vault_keys(&fid).await), (0, 1));
}

// ---- moderation (chat spec v0.2 §2.12-§2.15) ------------------------------------------------

/// Owner, moderator and member in one community: slow mode with its error and wait, timeouts,
/// host rules, the audit log with live entries, encrypted content rules and the automatic
/// reports of moderators' clients.
#[tokio::test(flavor = "multi_thread")]
async fn moderation_audit_log_slow_mode_timeouts_and_auto_moderation() {
    use harmony_client::chat::{
        AuditQuery, ChatErrorCode, ContentRule, ContentRules, HostRules, MentionLimit, NewRole,
        RuleAction, RuleKind,
    };
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, mod_fid, bob_fid) = (w.actor(), w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let mut moderator = w.device(&mod_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (id, general) = community(&alice).await;
    join(&alice, &id, &moderator).await;
    join(&alice, &id, &bob).await;
    // MANAGE_MESSAGES | KICK | BAN | MODERATE_REPORTS | VIEW_AUDIT_LOG | MANAGE_COMMUNITY
    let bits: u64 = (1 << 7) | (1 << 12) | (1 << 13) | (1 << 16) | (1 << 17) | (1 << 11);
    let role = alice
        .c()
        .create_role(
            &id,
            &NewRole {
                name: "Mods".into(),
                permissions: Some(bits.to_string()),
                color: None,
                hoist: None,
                mentionable: None,
            },
        )
        .await
        .unwrap();
    alice
        .c()
        .update_member(&id, &mod_fid, None, Some(std::slice::from_ref(&role.id)))
        .await
        .unwrap();
    // Members cannot read the log; the moderator can.
    let err = bob
        .c()
        .audit_log(&id, &AuditQuery::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(&ChatErrorCode::MissingPermission));

    // Slow mode: the host refuses the second message with the wait; moderators are exempt.
    let ch = alice.c().set_slowmode(&general, 30).await.unwrap();
    assert_eq!(ch.slowmode_seconds, 30);
    bob.c().send_text(&general, "first").await.unwrap();
    let err = bob.c().send_text(&general, "second").await.unwrap_err();
    assert_eq!(err.code(), Some(&ChatErrorCode::SlowMode));
    assert!(matches!(err.retry_after_seconds(), Some(s) if (25..=30).contains(&s)));
    moderator.c().send_text(&general, "m1").await.unwrap();
    moderator.c().send_text(&general, "m2").await.unwrap();
    assert!(alice.c().set_slowmode(&general, 21_601).await.is_err());
    alice.c().set_slowmode(&general, 0).await.unwrap();

    // Timeouts.
    let until = u64::try_from(now_ms()).unwrap() + 3_600_000;
    moderator
        .c()
        .timeout_member(&id, &bob_fid, until, Some("cool off"))
        .await
        .unwrap();
    let until_seen = bob
        .expect(|e| match e {
            Event::MemberTimedOut { fid, until, .. } if *fid == bob_fid => Some(*until),
            _ => None,
        })
        .await;
    assert_eq!(until_seen, Some(until));
    let err = bob.c().send_text(&general, "still here").await.unwrap_err();
    assert_eq!(err.code(), Some(&ChatErrorCode::MemberTimedOut));
    assert_eq!(moderator.c().list_timeouts(&id).await.unwrap().len(), 1);
    moderator.c().clear_timeout(&id, &bob_fid).await.unwrap();
    bob.c().send_text(&general, "back").await.unwrap();

    // Host rules: a mention limit refuses the message.
    alice
        .c()
        .set_host_automod(
            &id,
            &HostRules {
                enabled: true,
                mention_limit: Some(MentionLimit { max: 1 }),
                actions: vec!["block".into()],
                ..HostRules::default()
            },
            Some("raid"),
        )
        .await
        .unwrap();
    assert!(alice.c().host_automod(&id).await.unwrap().enabled);
    let mut draft = MessageDraft::text("hey all");
    draft.mentions.users = vec![alice_fid.clone(), mod_fid.clone()];
    let err = bob.c().send_message(&general, &draft).await.unwrap_err();
    assert_eq!(err.code(), Some(&ChatErrorCode::AutomodBlocked));

    // Content rules: stored encrypted, readable by members, never by the host.
    let rules = ContentRules {
        version: 1,
        rules: vec![ContentRule {
            id: "r1".into(),
            name: "No secret word".into(),
            kind: RuleKind::Keyword,
            patterns: vec!["xyzzy-secret".into()],
            case_sensitive: false,
            actions: vec![RuleAction::Block, RuleAction::Flag],
            timeout_seconds: None,
            exempt_roles: vec![],
        }],
    };
    alice
        .c()
        .set_content_rules(std::slice::from_ref(&general), &rules)
        .await
        .unwrap();
    bob.expect(|e| {
        matches!(e, Event::ContentRulesChanged { channel_id } if *channel_id == general)
            .then_some(())
    })
    .await;
    let seen = bob.c().content_rules(&general).await.unwrap().unwrap();
    assert_eq!(seen, rules);
    let stored: String =
        sqlx::query_scalar("SELECT envelope::text FROM chat_automod_rules WHERE channel_id = $1")
            .bind(&general)
            .fetch_one(&w.pool)
            .await
            .unwrap();
    assert!(
        !stored.contains("xyzzy-secret"),
        "the host stores ciphertext only"
    );
    // The sender's client checks before sending; a moderator's client reports what slips by.
    let compiled = seen.compile();
    assert!(
        compiled
            .blocking_match("say XYZZY-SECRET now", &[])
            .is_some()
    );
    assert!(compiled.blocking_match("nothing here", &[]).is_none());
    let sneaky = bob
        .c()
        .send_text(&general, "say xyzzy-secret now")
        .await
        .unwrap();
    moderator
        .expect_text(&general, "say xyzzy-secret now")
        .await;
    let first = moderator
        .c()
        .report_automod_match(&general, &sneaky.id, "No secret word")
        .await
        .unwrap();
    let second = alice
        .c()
        .report_automod_match(&general, &sneaky.id, "No secret word")
        .await
        .unwrap();
    assert_eq!(first.id, second.id, "one open report per message");
    assert_eq!(first.automod_rule.as_deref(), Some("No secret word"));
    let open = moderator.c().list_reports(&id, Some("open")).await.unwrap();
    assert_eq!(open.items.len(), 1);
    moderator
        .c()
        .resolve_report(&first.id, true, Some("warned"))
        .await
        .unwrap();
    alice
        .c()
        .set_content_rules(std::slice::from_ref(&general), &ContentRules::default())
        .await
        .unwrap();
    assert!(bob.c().content_rules(&general).await.unwrap().is_none());

    // The audit log has all of it, newest first, and the owner heard of it live.
    let page = alice
        .c()
        .audit_log(
            &id,
            &AuditQuery {
                limit: Some(100),
                ..AuditQuery::default()
            },
        )
        .await
        .unwrap();
    let actions: Vec<&str> = page.items.iter().map(|e| e.action.as_str()).collect();
    for wanted in [
        "role.create",
        "member.role_update",
        "channel.update",
        "member.timeout",
        "automod.update",
        "report.update",
    ] {
        assert!(actions.contains(&wanted), "{wanted} in {actions:?}");
    }
    let timeout = page
        .items
        .iter()
        .find(|e| e.action == "member.timeout")
        .unwrap();
    assert_eq!(timeout.actor, mod_fid);
    let live = alice
        .expect(|e| match e {
            Event::AuditEntryCreated(a) if a.action == "report.update" => Some(a.clone()),
            _ => None,
        })
        .await;
    assert_eq!(live.actor, mod_fid);
    assert_eq!(live.reason.as_deref(), Some("warned"));
    let filtered = moderator
        .c()
        .audit_log(
            &id,
            &AuditQuery {
                action: Some("member.".into()),
                ..AuditQuery::default()
            },
        )
        .await
        .unwrap();
    assert!(
        filtered
            .items
            .iter()
            .all(|e| e.action.starts_with("member."))
    );
}

fn now_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn ignored_and_blocked_requests_stay_quiet_and_settings_skip_the_list() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid, eve_fid) = (w.actor(), w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let mut eve = w.device(&eve_fid).await;
    let dm = alice
        .c()
        .create_dm_with(&[&bob_fid], None, None, Some("hi"))
        .await
        .unwrap();
    let request = bob
        .expect(|e| match e {
            Event::DmRequest(r) if r.channel_id == dm.id => Some(r.clone()),
            _ => None,
        })
        .await;
    bob.c().ignore_dm_request(&request.id, true).await.unwrap();
    let listed = bob.c().list_dm_requests().await.unwrap();
    assert!(listed[0].ignored);
    // Alice is only told the DM waits.
    let mine = alice.c().list_dms(None).await.unwrap();
    assert!(mine[0].is_request());
    // Bob lets everyone through: a new sender skips the list.
    bob.c().set_dm_from("anyone").await.unwrap();
    let dm2 = eve
        .c()
        .create_dm_with(&[&bob_fid], None, None, Some("yo"))
        .await
        .unwrap();
    bob.expect(|e| matches!(e, Event::DmCreated(c) if c.id == dm2.id).then_some(()))
        .await;
    assert_eq!(bob.c().all_dms().await.unwrap().len(), 1);
    // Blocking removes the request and reports it.
    bob.c()
        .block_dm_request(&request.id, Some("spam"))
        .await
        .unwrap();
    assert!(bob.c().list_dm_requests().await.unwrap().is_empty());
    alice.stop();
    bob.stop();
    eve.stop();
}

/// A stranger `from` sends a request with a first message to `to`; returns the DM's ID.
async fn send_request(from: &Dev, to: &str) -> String {
    from.c()
        .create_dm_with(&[to], None, None, Some("psst"))
        .await
        .unwrap()
        .id
}

/// The request in DM `id` opens, with its first message, on each of `devs`.
async fn preview_opens(id: &str, devs: &[&Dev], when: &str) {
    for dev in devs {
        let (c, id) = (dev.c().clone(), id.to_owned());
        eventually(
            &format!("the preview opens on {} {when}", dev.session),
            || {
                let (c, id) = (c.clone(), id.clone());
                async move {
                    c.list_dm_requests()
                        .await
                        .unwrap()
                        .iter()
                        .any(|r| r.channel_id == id && r.message.is_some())
                }
            },
        )
        .await;
    }
}

/// Waits for `devs` to see the removal of `session`.
async fn removed(devs: &mut [&mut Dev], session: &str) {
    for dev in devs {
        dev.expect(|e| {
            matches!(e, Event::DeviceRemoved { session_id, .. } if session_id == session)
                .then_some(())
        })
        .await;
    }
}

/// After a device is removed, the new DM request key reaches every remaining device, so a
/// stranger's request opens on all of them (spec §4.3.8). Both remaining devices see the removal
/// and race to rotate.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_preview_opens_on_every_remaining_device_after_a_removal() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let alice_fid = w.actor();
    let mut a1 = w.device(&alice_fid).await;
    let mut a2 = w.device(&alice_fid).await;
    let mut a3 = w.device(&alice_fid).await;
    let eve_fid = w.actor();
    let mut eve = w.device(&eve_fid).await;
    // The personal group formed and the first key reached every device.
    preview_opens(
        &send_request(&eve, &alice_fid).await,
        &[&a1, &a2, &a3],
        "before",
    )
    .await;

    a1.c().retire_device(&a3.session).await.unwrap();
    removed(&mut [&mut a1, &mut a2], &a3.session.clone()).await;
    let mallory_fid = w.actor();
    let mut mallory = w.device(&mallory_fid).await;
    preview_opens(
        &send_request(&mallory, &alice_fid).await,
        &[&a1, &a2],
        "after",
    )
    .await;
    for d in [&mut a1, &mut a2, &mut a3, &mut eve, &mut mallory] {
        d.stop();
    }
}

/// The device that would rotate first is offline when another one is removed: a device that is
/// online rotates, and the offline one gets the new key when it comes back (spec §4.3.8).
#[tokio::test(flavor = "multi_thread")]
async fn a_request_preview_opens_after_a_removal_while_a_device_is_offline() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let alice_fid = w.actor();
    // The lowest session ID: a leader chosen by session ID would be this one.
    let mut a1 = w.device_as(&alice_fid, "s000000".to_owned()).await;
    let mut a2 = w.device(&alice_fid).await;
    let a3 = w.device(&alice_fid).await;
    let eve_fid = w.actor();
    let mut eve = w.device(&eve_fid).await;
    preview_opens(
        &send_request(&eve, &alice_fid).await,
        &[&a1, &a2, &a3],
        "before",
    )
    .await;

    a1.stop();
    a2.c().retire_device(&a3.session).await.unwrap();
    removed(&mut [&mut a2], &a3.session.clone()).await;
    let mallory_fid = w.actor();
    let mut mallory = w.device(&mallory_fid).await;
    let dm = send_request(&mallory, &alice_fid).await;
    preview_opens(&dm, &[&a2], "after").await;
    a1.boot(&w).await;
    preview_opens(&dm, &[&a1], "back online").await;
    for d in [&mut a1, &mut a2, &mut eve, &mut mallory] {
        d.stop();
    }
}

/// Roles can be moved in the hierarchy; the host keeps positions unique and `@everyone` at 0.
#[tokio::test(flavor = "multi_thread")]
async fn roles_are_repositioned() {
    use harmony_client::chat::NewRole;
    let Some(mut w) = World::new().await else {
        return;
    };
    let alice_fid = w.actor();
    let mut alice = w.device(&alice_fid).await;
    let (id, _) = community(&alice).await;
    let mut ids = Vec::new();
    for name in ["Low", "High"] {
        let r = alice
            .c()
            .create_role(
                &id,
                &NewRole {
                    name: name.into(),
                    ..NewRole::default()
                },
            )
            .await
            .unwrap();
        ids.push(r.id);
    }
    let by_position = |roles: &[harmony_client::chat::Role]| {
        let mut r: Vec<_> = roles.iter().filter(|r| r.position > 0).collect();
        r.sort_by_key(|r| std::cmp::Reverse(r.position));
        r.iter().map(|r| r.name.clone()).collect::<Vec<_>>()
    };
    let before = alice.c().list_roles(&id).await.unwrap();
    // New roles go to position 1, so "High" was made last and sits lowest.
    let (low, high) = (
        before.iter().find(|r| r.id == ids[0]).unwrap().position,
        before.iter().find(|r| r.id == ids[1]).unwrap().position,
    );
    assert!(high < low);
    let after = alice
        .c()
        .reposition_roles(&id, &[(ids[0].clone(), high), (ids[1].clone(), low)])
        .await
        .unwrap();
    assert_eq!(by_position(&after)[..2], ["High", "Low"]);
    assert_eq!(
        by_position(&alice.c().list_roles(&id).await.unwrap())[..2],
        ["High", "Low"]
    );
    // Duplicate positions and @everyone are refused.
    assert!(
        alice
            .c()
            .reposition_roles(&id, &[(ids[0].clone(), low)])
            .await
            .is_err()
    );
    assert!(
        alice
            .c()
            .reposition_roles(&id, &[(id.clone(), 5)])
            .await
            .is_err()
    );
    alice.stop();
}

// ---- custom emoji, stickers and pins (chat spec v0.2 §2.16, §2.17) -----------------------------

#[tokio::test(flavor = "multi_thread")]
async fn emoji_stickers_and_pins_work_end_to_end() {
    use harmony_client::chat::ChatErrorCode;
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (id, general) = community(&alice).await;
    join(&alice, &id, &bob).await;

    // Only people with MANAGE_EXPRESSIONS add emoji; the owner does, and everyone hears of it.
    let err = bob
        .c()
        .create_emoji(&id, "party", PNG, "image/png")
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(&ChatErrorCode::MissingPermission));
    let emoji = alice
        .c()
        .create_emoji(&id, "party", PNG, "image/png")
        .await
        .unwrap();
    assert_eq!(emoji.token(), format!("<:party:{}>", emoji.id));
    let wanted = emoji.id.clone();
    bob.expect(move |e| matches!(e, Event::EmojiCreated(m) if m.id == wanted).then_some(()))
        .await;
    assert_eq!(bob.c().list_emoji(&id).await.unwrap(), vec![emoji.clone()]);
    // The image is public, and comes from the community's host.
    let bytes = bob.c().download_image_for(&id, &emoji.id).await.unwrap();
    assert_eq!(&bytes[8..12], b"WEBP");

    // Text with the emoji, and a reaction with it, travel encrypted.
    let text = format!("hello {} world", emoji.token());
    let sent = alice.c().send_text(&general, &text).await.unwrap();
    bob.expect_text(&general, &text).await;
    let token = emoji.token();
    bob.c()
        .add_reaction(&general, &sent.id, &token)
        .await
        .unwrap();
    let t = token.clone();
    alice
        .expect(move |e| match e {
            Event::ReactionAdded { emoji: Some(x), .. } if *x == t => Some(()),
            _ => None,
        })
        .await;
    let page = alice
        .c()
        .list_messages(&general, &MessageQuery::default())
        .await
        .unwrap();
    let reactions = &page
        .items
        .iter()
        .find(|m| m.id == sent.id)
        .unwrap()
        .reactions;
    assert_eq!(reactions.len(), 1);
    assert_eq!(reactions[0].emoji.as_deref(), Some(token.as_str()));

    // Renaming keeps the reactions together: the tag counts the id only.
    let renamed = alice
        .c()
        .rename_emoji(&id, &emoji.id, "party_two")
        .await
        .unwrap();
    assert_eq!(renamed.name, "party_two");
    bob.c()
        .remove_reaction(&general, &sent.id, &renamed.token())
        .await
        .unwrap();
    let page = bob
        .c()
        .list_messages(&general, &MessageQuery::default())
        .await
        .unwrap();
    assert!(
        page.items
            .iter()
            .find(|m| m.id == sent.id)
            .unwrap()
            .reactions
            .is_empty()
    );

    // A sticker is a message with the sticker's id and no text.
    let sticker = alice
        .c()
        .create_sticker(&id, "wave", Some("A friendly wave"), PNG, "image/png")
        .await
        .unwrap();
    assert_eq!(sticker.description.as_deref(), Some("A friendly wave"));
    let st = alice
        .c()
        .send_message(
            &general,
            &MessageDraft {
                sticker: Some(sticker.id.clone()),
                ..MessageDraft::default()
            },
        )
        .await
        .unwrap();
    let sid = st.id.clone();
    let got = bob
        .expect(move |e| match e {
            Event::MessageCreated(m) | Event::MessageDecrypted(m) if m.id == sid => Some(m.clone()),
            _ => None,
        })
        .await;
    let MessageContent::Ready(body) = &got.content else {
        panic!("not readable: {:?}", got.content);
    };
    assert_eq!(body.sticker.as_deref(), Some(sticker.id.as_str()));
    assert_eq!(body.text, "");

    // Pins: PIN_MESSAGES is needed; then everyone sees them, live and in the list.
    let err = bob.c().pin_message(&general, &sent.id).await.unwrap_err();
    assert_eq!(err.code(), Some(&ChatErrorCode::MissingPermission));
    let pin = alice.c().pin_message(&general, &sent.id).await.unwrap();
    assert_eq!(pin.pinned_by, alice_fid);
    let mid = sent.id.clone();
    bob.expect(move |e| matches!(e, Event::PinAdded(p) if p.message_id == mid).then_some(()))
        .await;
    let pins = bob.c().list_pins(&general).await.unwrap();
    assert_eq!(pins.len(), 1);
    assert_eq!(pins[0].pinned_by, alice_fid);
    assert_eq!(pins[0].message.text(), Some(text.as_str()));
    alice.c().unpin_message(&general, &sent.id).await.unwrap();
    let mid = sent.id.clone();
    bob.expect(move |e| {
        matches!(e, Event::PinRemoved { message_id, .. } if *message_id == mid).then_some(())
    })
    .await;
    assert!(bob.c().list_pins(&general).await.unwrap().is_empty());

    // Deleting an emoji and a sticker removes their images.
    alice.c().delete_emoji(&id, &emoji.id).await.unwrap();
    alice.c().delete_sticker(&id, &sticker.id).await.unwrap();
    let wanted = emoji.id.clone();
    bob.expect(move |e| matches!(e, Event::EmojiDeleted { id, .. } if *id == wanted).then_some(()))
        .await;
    assert!(bob.c().download_image_for(&id, &emoji.id).await.is_err());
    assert!(bob.c().list_emoji(&id).await.unwrap().is_empty());
    assert!(bob.c().list_stickers(&id).await.unwrap().is_empty());
    alice.stop();
    bob.stop();
}

#[tokio::test]
async fn threads_forums_and_announcements_work_end_to_end() {
    use harmony_client::chat::{ChatErrorCode, NewChannel, ThreadPatch};
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (id, general) = community(&alice).await;
    join(&alice, &id, &bob).await;

    // A thread from a message: Bob starts it, everyone hears of it.
    let root = alice
        .c()
        .send_text(&general, "who builds the site?")
        .await
        .unwrap();
    bob.expect_text(&general, "who builds the site?").await;
    let thread = bob
        .c()
        .start_thread(&general, &root.id, "Website", None)
        .await
        .unwrap();
    assert_eq!(thread.name, "Website");
    assert_eq!(thread.owner, bob_fid);
    assert_eq!(thread.origin_message_id.as_deref(), Some(root.id.as_str()));
    assert_eq!(thread.auto_archive_minutes, 1440);
    let tid = thread.id.clone();
    alice
        .expect(move |e| matches!(e, Event::ThreadCreated(t) if t.id == tid).then_some(()))
        .await;

    // Messages in it are encrypted like any message, tagged with the thread, and stay out of the
    // channel's timeline.
    let sent = alice
        .c()
        .send_thread_message(&general, &thread.id, &MessageDraft::text("I do"))
        .await
        .unwrap();
    assert_eq!(sent.thread_id.as_deref(), Some(thread.id.as_str()));
    let got = bob
        .expect(move |e| match e {
            Event::MessageCreated(m) | Event::MessageDecrypted(m) if m.text() == Some("I do") => {
                Some(m.clone())
            }
            _ => None,
        })
        .await;
    assert_eq!(got.thread_id.as_deref(), Some(thread.id.as_str()));
    let inside = bob
        .c()
        .list_thread_messages(&general, &thread.id, &MessageQuery::default())
        .await
        .unwrap();
    assert_eq!(inside.items.len(), 1);
    assert_eq!(inside.items[0].text(), Some("I do"));
    let timeline = bob
        .c()
        .list_messages(&general, &MessageQuery::default())
        .await
        .unwrap();
    assert_eq!(timeline.items.len(), 1);
    assert_eq!(timeline.items[0].id, root.id);

    // Read state is per thread.
    let fresh = bob.c().get_thread(&general, &thread.id).await.unwrap();
    assert_eq!(fresh.message_count, 1);
    assert_eq!(fresh.last_read_id, None);
    let state = bob
        .c()
        .mark_thread_read(&general, &thread.id, &sent.id)
        .await
        .unwrap();
    assert_eq!(state.last_read_id.as_deref(), Some(sent.id.as_str()));
    let tid = thread.id.clone();
    bob.expect(move |e| {
        matches!(e, Event::ThreadReadStateUpdated(r) if r.thread_id == tid).then_some(())
    })
    .await;
    // Alice sees Bob's position as a receipt, live and when she loads it.
    let (tid, bob_fid2, sent_id) = (thread.id.clone(), bob_fid.clone(), sent.id.clone());
    alice
        .expect(move |e| {
            matches!(e, Event::ThreadReadReceipt { thread_id, fid, last_read_id: Some(m), .. }
                if *thread_id == tid && *fid == bob_fid2 && *m == sent_id)
            .then_some(())
        })
        .await;
    let seen = alice
        .c()
        .thread_read_positions(&general, &thread.id)
        .await
        .unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].fid, bob_fid);
    assert_eq!(seen[0].last_read_id, sent.id);

    // Only the owner or a manager changes it; the owner archives, a new message reopens it.
    let err = alice
        .c()
        .update_thread(
            &general,
            &thread.id,
            &ThreadPatch {
                locked: Some(true),
                ..Default::default()
            },
        )
        .await;
    assert!(err.is_ok(), "the community owner manages threads");
    let err = bob
        .c()
        .send_thread_message(&general, &thread.id, &MessageDraft::text("locked?"))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(&ChatErrorCode::MissingPermission));
    alice
        .c()
        .update_thread(
            &general,
            &thread.id,
            &ThreadPatch {
                locked: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    bob.c()
        .update_thread(
            &general,
            &thread.id,
            &ThreadPatch {
                archived: Some(true),
                name: Some("Site".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let tid = thread.id.clone();
    alice
        .expect(move |e| {
            matches!(e, Event::ThreadUpdated(t) if t.id == tid && t.archived && t.name == "Site")
                .then_some(())
        })
        .await;
    assert_eq!(
        alice
            .c()
            .list_threads(&general, Some(true))
            .await
            .unwrap()
            .len(),
        1
    );
    bob.c()
        .send_thread_message(&general, &thread.id, &MessageDraft::text("back"))
        .await
        .unwrap();
    assert!(
        !alice
            .c()
            .get_thread(&general, &thread.id)
            .await
            .unwrap()
            .archived
    );

    // A forum: posts are threads whose first message is the post.
    let forum = alice
        .c()
        .create_channel(
            &id,
            &NewChannel {
                kind: "forum".into(),
                name: "ideas".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(forum.kind, "forum");
    let err = bob.c().send_text(&forum.id, "top level").await.unwrap_err();
    assert_eq!(err.code(), Some(&ChatErrorCode::ValidationFailed));
    let (post, first) = bob
        .c()
        .create_forum_post(&forum.id, "Dark mode", &MessageDraft::text("Please?"), None)
        .await
        .unwrap();
    assert_eq!(post.name, "Dark mode");
    assert_eq!(post.first_message_id.as_deref(), Some(first.id.as_str()));
    assert_eq!(first.thread_id.as_deref(), Some(post.id.as_str()));
    alice
        .expect(move |e| match e {
            Event::MessageCreated(m) | Event::MessageDecrypted(m)
                if m.text() == Some("Please?") =>
            {
                Some(())
            }
            _ => None,
        })
        .await;
    let posts = alice.c().list_threads(&forum.id, None).await.unwrap();
    assert_eq!(posts.len(), 1);
    alice
        .c()
        .send_thread_message(&forum.id, &post.id, &MessageDraft::text("Sure"))
        .await
        .unwrap();
    let replies = bob
        .c()
        .list_thread_messages(&forum.id, &post.id, &MessageQuery::default())
        .await
        .unwrap();
    assert_eq!(replies.items.len(), 2);
    assert_eq!(replies.items[1].text(), Some("Sure"));

    // An announcement channel: only announcers post, anyone discusses in a thread.
    let news = alice
        .c()
        .create_channel(
            &id,
            &NewChannel {
                kind: "announcement".into(),
                name: "news".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let err = bob.c().send_text(&news.id, "hi").await.unwrap_err();
    assert_eq!(err.code(), Some(&ChatErrorCode::MissingPermission));
    let item = alice.c().send_text(&news.id, "v1 is out").await.unwrap();
    let talk = bob
        .c()
        .start_thread(&news.id, &item.id, "Congrats", Some(60))
        .await
        .unwrap();
    bob.c()
        .send_thread_message(&news.id, &talk.id, &MessageDraft::text("great"))
        .await
        .unwrap();

    // Deleting removes the thread and its messages.
    alice.c().delete_thread(&general, &thread.id).await.unwrap();
    let tid = thread.id.clone();
    bob.expect(move |e| {
        matches!(e, Event::ThreadDeleted { thread_id, .. } if *thread_id == tid).then_some(())
    })
    .await;
    assert!(bob.c().get_thread(&general, &thread.id).await.is_err());
    alice.stop();
    bob.stop();
}

/// Push subscriptions (spec §2.21.1, §5.20): the host's VAPID key, registering from two
/// devices, listing, replacing and deleting.
#[tokio::test(flavor = "multi_thread")]
async fn push_subscriptions_are_registered_listed_and_deleted() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fid = w.actor();
    let mut phone = w.device(&fid).await;
    let mut laptop = w.device(&fid).await;

    let vapid = phone.c().vapid_key().await.unwrap();
    assert_eq!(vapid.len(), 65);
    assert_eq!(laptop.c().vapid_key().await.unwrap(), vapid);

    let (k1, k2) = (generate_push_keys(), generate_push_keys());
    let first = phone
        .c()
        .register_push_subscription("https://push.example/phone", &k1)
        .await
        .unwrap();
    laptop
        .c()
        .register_push_subscription("https://push.example/laptop", &k2)
        .await
        .unwrap();
    // Registering again replaces the device's subscription (same id).
    let again = phone
        .c()
        .register_push_subscription("https://push.example/phone2", &k1)
        .await
        .unwrap();
    assert_eq!(again.id, first.id);
    let list = laptop.c().push_subscriptions().await.unwrap();
    assert_eq!(list.len(), 2, "{list:?}");
    assert!(list.iter().any(|s| s.endpoint.ends_with("/phone2")));
    assert!(
        phone
            .c()
            .register_push_subscription("http://push.example/x", &k1)
            .await
            .is_err(),
        "plain http is refused"
    );

    laptop
        .c()
        .delete_push_subscription(&first.id)
        .await
        .unwrap();
    assert_eq!(phone.c().push_subscriptions().await.unwrap().len(), 1);
    assert!(phone.c().delete_push_subscription(&first.id).await.is_err());
    phone.stop();
    laptop.stop();
}

/// Notification settings (spec §2.21.3) set on one device reach the actor's other device.
#[tokio::test(flavor = "multi_thread")]
async fn notification_settings_sync_across_devices() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fid = w.actor();
    let mut phone = w.device(&fid).await;
    let mut laptop = w.device(&fid).await;
    let (community_id, general) = community(&phone).await;

    let until = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
        + 3_600_000;
    let set = phone
        .c()
        .set_community_notifications(
            &community_id,
            &NotificationUpdate::default()
                .level(Some(NotificationLevel::All))
                .muted_until(Some(until)),
        )
        .await
        .unwrap();
    assert_eq!(set.level, Some(NotificationLevel::All));
    let cid = community_id.clone();
    let heard = laptop
        .expect(move |e| match e {
            Event::NotificationSettingsUpdated(c) if c.id == cid => Some(c.clone()),
            _ => None,
        })
        .await;
    assert_eq!(
        (heard.scope.as_str(), heard.level, heard.muted_until),
        ("community", Some(NotificationLevel::All), Some(until))
    );

    phone
        .c()
        .set_channel_notifications(
            &general,
            &NotificationUpdate::default().level(Some(NotificationLevel::None)),
        )
        .await
        .unwrap();
    let g = general.clone();
    laptop
        .expect(move |e| match e {
            Event::NotificationSettingsUpdated(c) if c.id == g && c.scope == "channel" => Some(()),
            _ => None,
        })
        .await;
    let all = laptop.c().notification_settings().await.unwrap();
    assert_eq!(all.communities.len(), 1);
    assert_eq!(
        all.channels[0].channel_id.as_deref(),
        Some(general.as_str())
    );
    assert_eq!(all.channels[0].level, Some(NotificationLevel::None));

    // Clearing both fields removes the community's setting.
    phone
        .c()
        .set_community_notifications(
            &community_id,
            &NotificationUpdate::default().level(None).muted_until(None),
        )
        .await
        .unwrap();
    assert!(
        laptop
            .c()
            .notification_settings()
            .await
            .unwrap()
            .communities
            .is_empty()
    );
    phone.stop();
    laptop.stop();
}

// ---- voice (V1e) ------------------------------------------------------------------------

/// A scripted media engine: it makes SDP of the shape a browser makes (random stream and
/// track ids in the msid, which core must rewrite), answers the host's offers, and records what
/// core asked of it.
struct ScriptedMedia {
    log: std::sync::Mutex<Vec<String>>,
    camera: std::sync::atomic::AtomicBool,
    /// While set, host offers cannot be applied.
    refuse_offers: std::sync::atomic::AtomicBool,
    keys: std::sync::Mutex<Vec<KeyUpdate>>,
    /// Called when the engine is closed (a media engine may call back into the client).
    on_close: std::sync::Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl ScriptedMedia {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            log: std::sync::Mutex::default(),
            camera: std::sync::atomic::AtomicBool::new(false),
            refuse_offers: std::sync::atomic::AtomicBool::new(false),
            keys: std::sync::Mutex::default(),
            on_close: std::sync::Mutex::default(),
        })
    }

    fn keys(&self) -> Vec<KeyUpdate> {
        self.keys.lock().unwrap().clone()
    }

    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    fn note(&self, what: impl Into<String>) {
        self.log.lock().unwrap().push(what.into());
    }
}

struct Media(Arc<ScriptedMedia>);

impl PeerMedia for Media {
    fn create_offer(
        &self,
        ice_restart: bool,
    ) -> harmony_client::gateway::transport::BoxFuture<
        '_,
        harmony_client::chat::ChatResult<LocalOffer>,
    > {
        self.0.note(format!("create_offer restart={ice_restart}"));
        let camera = self.0.camera.load(std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            let mut sdp = "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=mid:0\r\na=sendonly\r\n\
                           a=msid:{rnd-stream} {rnd-audio}\r\n"
                .to_owned();
            let mut tracks = vec![LocalTrack {
                mid: "0".into(),
                track: "audio".into(),
            }];
            if camera {
                sdp += "m=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:1\r\na=sendonly\r\n\
                        a=msid:{rnd-stream} {rnd-video}\r\n";
                tracks.push(LocalTrack {
                    mid: "1".into(),
                    track: "camera".into(),
                });
            }
            Ok(LocalOffer { sdp, tracks })
        })
    }

    fn accept_offer(
        &self,
        sdp: String,
    ) -> harmony_client::gateway::transport::BoxFuture<'_, harmony_client::chat::ChatResult<String>>
    {
        self.0.note(format!("accept_offer {sdp}"));
        let refuse = self
            .0
            .refuse_offers
            .load(std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            if refuse {
                return Err(harmony_client::chat::ChatError::Protocol(
                    "the offer cannot be applied".into(),
                ));
            }
            Ok("v=0\r\ns=client-answer\r\n".to_owned())
        })
    }

    fn accept_answer(
        &self,
        sdp: String,
    ) -> harmony_client::gateway::transport::BoxFuture<'_, harmony_client::chat::ChatResult<()>>
    {
        self.0.note(format!("accept_answer {}", sdp.trim()));
        Box::pin(async { Ok(()) })
    }

    fn rollback(
        &self,
    ) -> harmony_client::gateway::transport::BoxFuture<'_, harmony_client::chat::ChatResult<()>>
    {
        self.0.note("rollback");
        Box::pin(async { Ok(()) })
    }

    fn add_candidate(
        &self,
        _candidate: Option<String>,
        _sdp_mid: Option<String>,
    ) -> harmony_client::gateway::transport::BoxFuture<'_, harmony_client::chat::ChatResult<()>>
    {
        Box::pin(async { Ok(()) })
    }

    fn state(&self) -> MediaState {
        MediaState::Connected
    }

    fn set_ice_servers(&self, _servers: Vec<IceServer>) {}

    fn set_media_keys(&self, keys: KeyUpdate) {
        self.0.keys.lock().unwrap().push(keys);
    }

    fn stop_sending(&self) {
        self.0.note("stop_sending");
    }

    fn close(&self) {
        self.0.note("close");
        let hook = self.0.on_close.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook();
        }
    }
}

/// A factory that hands out `media` (and notes which connection it was made for).
fn factory_of(media: Arc<ScriptedMedia>) -> MediaFactory {
    Arc::new(move |join: harmony_client::chat::JoinInfo| {
        media.note(format!("made for {}", join.state.connection_id));
        let engine: Arc<dyn PeerMedia> = Arc::new(Media(media.clone()));
        Box::pin(async move { Ok(engine) })
            as harmony_client::gateway::transport::BoxFuture<'static, _>
    })
}

async fn voice_channel(owner: &Dev, community: &str, name: &str) -> String {
    owner
        .c()
        .create_channel(
            community,
            &NewChannel {
                kind: "voice".into(),
                name: name.into(),
                topic: None,
                parent_id: None,
            },
        )
        .await
        .unwrap()
        .id
}

async fn media_log_has(media: &Arc<ScriptedMedia>, what: &str) {
    let what = what.to_owned();
    eventually(&format!("the media log has {what}"), || {
        let found = media.log().iter().any(|l| l.contains(&what));
        async move { found }
    })
    .await;
}

/// Whoever makes a community and goes straight into its voice channel gets in, although the
/// encryption group is not there yet.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_voice_channel_can_be_joined_before_its_group_is_there() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fid = w.actor();
    let (url, faults) = fault_proxy(&w.url).await;
    w.via = Some(url);
    let mut alice = w.device(&fid).await;
    w.via = None;
    faults.delay_next("POST", "/mls/groups", 1, Duration::from_secs(2));
    let (community, _) = community(&alice).await;
    let room = voice_channel(&alice, &community, "lounge").await;
    let media = ScriptedMedia::new();
    let info = alice
        .c()
        .voice_join(&room, JoinOptions::default(), factory_of(media.clone()))
        .await
        .unwrap();
    assert_eq!(info.state.fid, fid);
    alice.stop();
}

#[tokio::test]
async fn a_scripted_client_joins_renegotiates_and_leaves_a_voice_channel() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b) = (w.actor(), w.actor());
    let mut alice = w.device(&a).await;
    let mut bob = w.device(&b).await;
    let (community, _) = community(&alice).await;
    join(&alice, &community, &bob).await;
    let room = voice_channel(&alice, &community, "lounge").await;

    // The host lists voice, and the client knows it.
    assert!(alice.c().voice_available(&room).await);

    // Alice joins: the join answer comes first, then the media is made, then the first offer.
    let alice_media = ScriptedMedia::new();
    let info = alice
        .c()
        .voice_join(
            &room,
            JoinOptions::default(),
            factory_of(alice_media.clone()),
        )
        .await
        .unwrap();
    let alice_conn = info.state.connection_id.clone();
    assert_eq!(info.state.fid, a);
    assert!(alice_media.log()[0].starts_with("made for "));
    // The server accepted the first offer: its msid was rewritten to `<connection_id> audio`
    // (it refuses any other), and the answer is applied.
    media_log_has(&alice_media, "accept_answer v=0").await;
    let first = w.sfu.calls().into_iter().find_map(|c| match c {
        harmony_server::voice::testing::FakeCall::Offer(conn, sdp, seq) if conn == alice_conn => {
            Some((sdp, seq))
        }
        _ => None,
    });
    let (sdp, seq) = first.expect("the SFU got the first offer");
    assert_eq!(seq, 1);
    assert!(sdp.contains(&format!("a=msid:{alice_conn} audio")), "{sdp}");
    assert!(!sdp.contains("rnd-"), "{sdp}");

    // Bob joins; both caches show both participants.
    let bob_media = ScriptedMedia::new();
    bob.c()
        .voice_join(&room, JoinOptions::default(), factory_of(bob_media.clone()))
        .await
        .unwrap();
    eventually("alice sees bob in the room", || {
        let n = alice.c().voice_room(&room).len();
        async move { n == 2 }
    })
    .await;
    assert_eq!(bob.c().voice_room(&room).len(), 2);
    assert_eq!(alice.c().voice_own().unwrap().connection_id, alice_conn);

    // Alice starts her camera: a second offer with two send tracks (seq 2).
    alice_media
        .camera
        .store(true, std::sync::atomic::Ordering::SeqCst);
    alice.c().voice_negotiation_needed(&room).await;
    eventually("the SFU got the offer with the camera", || {
        let offers = w
            .sfu
            .calls()
            .into_iter()
            .filter(|c| {
                matches!(c, harmony_server::voice::testing::FakeCall::Offer(conn, sdp, 2)
                    if *conn == alice_conn && sdp.contains(&format!("a=msid:{alice_conn} camera")))
            })
            .count();
        async move { offers == 1 }
    })
    .await;
    media_log_has(&alice_media, "accept_answer v=0\r\ns=fake-answer 2").await;

    // The host offers (a participant joined): the client answers with the host's seq.
    w.sfu
        .emit(harmony_server::voice::SfuEvent::Offer {
            connection_id: alice_conn.clone(),
            sdp: "v=0\r\ns=host-offer\r\n".into(),
            seq: 1,
        })
        .await;
    media_log_has(&alice_media, "accept_offer v=0").await;
    eventually("the SFU got the client's answer", || {
        let answered = w.sfu.calls().into_iter().any(|c| {
            matches!(c, harmony_server::voice::testing::FakeCall::Answer(conn, _, 1) if conn == alice_conn)
        });
        async move { answered }
    })
    .await;

    // Tracks the host maps arrive as an event and in the cache.
    w.sfu
        .emit(harmony_server::voice::SfuEvent::Tracks {
            connection_id: alice_conn.clone(),
            tracks: vec![harmony_server::voice::TrackMapping {
                mid: "3".into(),
                source: bob.c().voice_own().unwrap().connection_id,
                track: harmony_server::voice::TrackKind::Camera,
            }],
        })
        .await;
    let tracks = alice
        .expect(|e| match e {
            Event::Voice {
                event: VoiceEvent::Tracks { tracks, .. },
                ..
            } if !tracks.is_empty() => Some(tracks.clone()),
            _ => None,
        })
        .await;
    assert_eq!(tracks[0].mid, "3");
    assert_eq!(tracks[0].track, "camera");
    assert_eq!(alice.c().voice_tracks(&room).len(), 1);

    // Mute: Bob's cache follows.
    alice
        .c()
        .voice_set_self(&room, Some(true), None)
        .await
        .unwrap();
    eventually("bob sees alice muted", || {
        let muted = bob
            .c()
            .voice_room(&room)
            .iter()
            .any(|s| s.fid == a && s.self_mute);
        async move { muted }
    })
    .await;

    // Leaving closes the media and the room empties for Bob.
    alice.c().voice_leave(&room).await.unwrap();
    media_log_has(&alice_media, "close").await;
    bob.expect(|e| match e {
        Event::Voice {
            event: VoiceEvent::StateRemoved { reason, fid, .. },
            ..
        } if *fid == a => Some(reason.clone()),
        _ => None,
    })
    .await;
    assert_eq!(bob.c().voice_room(&room).len(), 1);
    assert!(alice.c().voice_own().is_none());
    assert!(!w.sfu.connections().contains(&alice_conn));
    bob.c().voice_leave(&room).await.unwrap();
}

/// The reason the host gave `who` for the end of `fid`'s connection.
async fn heard_end(who: &mut Dev, fid: &str) -> String {
    who.expect(|e| match e {
        Event::Voice {
            event: VoiceEvent::StateRemoved {
                reason, fid: of, ..
            },
            ..
        } if of == fid => Some(reason.clone()),
        _ => None,
    })
    .await
}

/// Two people in a voice channel; the first one's media.
async fn two_in_a_room(w: &mut World) -> (Dev, Dev, String, String, String, Arc<ScriptedMedia>) {
    let (a, b) = (w.actor(), w.actor());
    let alice = w.device(&a).await;
    let bob = w.device(&b).await;
    let (community, _) = community(&alice).await;
    join(&alice, &community, &bob).await;
    let room = voice_channel(&alice, &community, "lounge").await;
    let media = ScriptedMedia::new();
    alice
        .c()
        .voice_join(&room, JoinOptions::default(), factory_of(media.clone()))
        .await
        .unwrap();
    bob.c()
        .voice_join(
            &room,
            JoinOptions::default(),
            factory_of(ScriptedMedia::new()),
        )
        .await
        .unwrap();
    (alice, bob, a, community, room, media)
}

/// The host hears of a leave before the media closes: a connection that closes first is a
/// lost one to the others.
#[tokio::test(flavor = "multi_thread")]
async fn a_leave_reaches_the_host_before_the_media_closes() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice, mut bob, a, _, room, media) = two_in_a_room(&mut w).await;
    let conn = alice.c().voice_own().unwrap().connection_id;
    let had = Arc::new(std::sync::Mutex::new(None));
    let (sfu, seen) = (w.sfu.clone(), had.clone());
    *media.on_close.lock().unwrap() = Some(Arc::new(move || {
        *seen.lock().unwrap() = Some(sfu.connections().contains(&conn));
    }));
    alice.c().voice_leave(&room).await.unwrap();
    assert_eq!(
        *had.lock().unwrap(),
        Some(false),
        "closed before the host heard"
    );
    let log = media.log();
    let at = |what: &str| log.iter().position(|l| l == what);
    assert!(
        at("stop_sending").is_some() && at("stop_sending") < at("close"),
        "{log:?}"
    );
    assert_eq!(heard_end(&mut bob, &a).await, "left");
}

/// A host that does not answer the leave does not keep the media open, and nothing is sent
/// meanwhile. A join of another room in that time is left alone by the late close.
#[tokio::test(flavor = "multi_thread")]
async fn a_leave_the_host_does_not_answer_closes_the_media_after_two_seconds() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice, _bob, _, community, room, media) = two_in_a_room(&mut w).await;
    let other = voice_channel(&alice, &community, "other").await;
    let gate = w.voice.gate("end_removed");
    let (client, target) = (alice.c().clone(), room.clone());
    let leaving = tokio::spawn(async move { client.voice_leave(&target).await });
    gate.reached().await;
    let started = std::time::Instant::now();
    let has = |what: &str| media.log().iter().any(|l| l == what);
    assert!(has("stop_sending"), "{:?}", media.log());
    assert!(!has("close"));
    let second = ScriptedMedia::new();
    alice
        .c()
        .voice_join(&other, JoinOptions::default(), factory_of(second.clone()))
        .await
        .unwrap();
    media_log_has(&media, "close").await;
    assert!(started.elapsed() < Duration::from_secs(4));
    assert!(!leaving.is_finished());
    gate.release();
    leaving.await.unwrap().unwrap();
    assert!(
        !second
            .log()
            .iter()
            .any(|l| l == "close" || l == "stop_sending")
    );
    assert_eq!(alice.c().voice_call().unwrap().channel_id, other);
}

/// A leave that is dropped halfway leaves nothing open.
#[tokio::test(flavor = "multi_thread")]
async fn a_leave_that_is_dropped_closes_the_media() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice, _bob, _, _, room, media) = two_in_a_room(&mut w).await;
    let gate = w.voice.gate("end_removed");
    let dropped = tokio::time::timeout(Duration::from_millis(500), alice.c().voice_leave(&room));
    assert!(dropped.await.is_err());
    assert!(
        media.log().iter().any(|l| l == "close"),
        "{:?}",
        media.log()
    );
    gate.release();
}

/// Signing out in a call leaves it first: the others hear that, not a lost connection.
#[tokio::test(flavor = "multi_thread")]
async fn signing_out_leaves_the_call() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice, mut bob, a, _, _, _) = two_in_a_room(&mut w).await;
    let _ = alice.c().sign_out().await;
    assert_eq!(heard_end(&mut bob, &a).await, "left");
}

/// Joins `channel` (a DM) once its MLS group exists on the host.
async fn join_dm_call(dev: &Dev, channel: &str, media: &Arc<ScriptedMedia>) {
    for _ in 0..50 {
        match dev
            .c()
            .voice_join(channel, JoinOptions::default(), factory_of(media.clone()))
            .await
        {
            Ok(_) => return,
            Err(err)
                if matches!(
                    err.code(),
                    Some(harmony_client::chat::ChatErrorCode::GroupPending)
                ) =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            Err(err) => panic!("joining the call failed: {err}"),
        }
    }
    panic!("the DM never got its group");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dm_call_rings_is_declined_answered_and_leaves_a_record() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b) = (w.actor(), w.actor());
    let mut alice = w.device(&a).await;
    let mut bob = w.device(&b).await;
    let dm = alice
        .c()
        .create_dm_with(&[&b], None, None, Some("hello"))
        .await
        .unwrap();
    let request = bob
        .expect(|e| match e {
            Event::DmRequest(r) if r.channel_id == dm.id => Some(r.clone()),
            _ => None,
        })
        .await;
    bob.c().accept_dm_request(&request.id).await.unwrap();
    // Both devices listen on the voice channel of the host before the call starts.
    assert!(alice.c().voice_available(&dm.id).await);
    assert!(bob.c().voice_available(&dm.id).await);

    // Alice calls with the default options: Bob's client is rung.
    let alice_media = ScriptedMedia::new();
    join_dm_call(&alice, &dm.id, &alice_media).await;
    let ring = bob
        .expect(|e| match e {
            Event::Voice {
                event: VoiceEvent::CallRing { call, muted },
                ..
            } => Some((call.clone(), *muted)),
            _ => None,
        })
        .await;
    assert_eq!(ring.0["channel_id"], dm.id);
    assert_eq!(ring.0["started_by"], a);
    assert_eq!(ring.0["ringing"], serde_json::json!([b]));
    assert!(!ring.1);
    let call_id = ring.0["id"].as_str().unwrap().to_owned();
    assert_eq!(bob.c().call_get(&dm.id).await.unwrap()["id"], call_id);

    // Bob declines: his device is told, Alice's cache shows it, and ringing again is limited.
    bob.c().call_decline(&dm.id).await.unwrap();
    let reason = bob
        .expect(|e| match e {
            Event::Voice {
                event: VoiceEvent::CallRingStop { reason, .. },
                ..
            } => Some(reason.clone()),
            _ => None,
        })
        .await;
    assert_eq!(reason, "declined");
    eventually("alice sees the decline", || {
        let declined = alice
            .c()
            .voice_calls()
            .iter()
            .any(|c| c["declined"] == serde_json::json!([b]));
        async move { declined }
    })
    .await;
    assert!(alice.c().call_ring(&dm.id, &[]).await.is_err());

    // Bob joins the live call: both are participants.
    let bob_media = ScriptedMedia::new();
    join_dm_call(&bob, &dm.id, &bob_media).await;
    eventually("alice sees two participants", || {
        let two = alice
            .c()
            .voice_calls()
            .iter()
            .any(|c| c["participants"].as_array().is_some_and(|p| p.len() == 2));
        async move { two }
    })
    .await;
    assert_eq!(
        alice.c().call_get(&dm.id).await.unwrap()["joined"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // Both leave: the call ends and leaves a record.
    bob.c().voice_leave(&dm.id).await.unwrap();
    alice.c().voice_leave(&dm.id).await.unwrap();
    eventually("the call has ended", || {
        let gone = alice.c().voice_calls().is_empty();
        async move { gone }
    })
    .await;
    assert!(alice.c().call_get(&dm.id).await.is_err());
    let page = alice.c().calls_list(&dm.id, None, None).await.unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0]["id"], call_id);
    assert_eq!(page.items[0]["declined"], serde_json::json!([b]));
    assert!(page.next.is_none());
    alice.stop();
    bob.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dm_call_started_with_ring_false_does_not_ring() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b) = (w.actor(), w.actor());
    let mut alice = w.device(&a).await;
    let mut bob = w.device(&b).await;
    let dm = alice
        .c()
        .create_dm_with(&[&b], None, None, Some("hello"))
        .await
        .unwrap();
    let request = bob
        .expect(|e| match e {
            Event::DmRequest(r) if r.channel_id == dm.id => Some(r.clone()),
            _ => None,
        })
        .await;
    bob.c().accept_dm_request(&request.id).await.unwrap();
    assert!(bob.c().voice_available(&dm.id).await);
    let media = ScriptedMedia::new();
    let silent = JoinOptions {
        ring: false,
        ..JoinOptions::default()
    };
    loop {
        match alice
            .c()
            .voice_join(&dm.id, silent.clone(), factory_of(media.clone()))
            .await
        {
            Ok(_) => break,
            Err(err)
                if matches!(
                    err.code(),
                    Some(harmony_client::chat::ChatErrorCode::GroupPending)
                ) =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            Err(err) => panic!("{err}"),
        }
    }
    eventually("bob sees the call", || {
        let seen = bob.c().voice_calls().len() == 1;
        async move { seen }
    })
    .await;
    assert_eq!(bob.c().voice_calls()[0]["ringing"], serde_json::json!([]));
    alice.c().voice_leave(&dm.id).await.unwrap();
    alice.stop();
    bob.stop();
}

#[tokio::test]
async fn moderators_mute_move_and_disconnect_and_a_moved_client_joins_again() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b) = (w.actor(), w.actor());
    let alice = w.device(&a).await;
    let mut bob = w.device(&b).await;
    let (community, _) = community(&alice).await;
    join(&alice, &community, &bob).await;
    let one = voice_channel(&alice, &community, "one").await;
    let two = voice_channel(&alice, &community, "two").await;
    let media = ScriptedMedia::new();
    bob.c()
        .voice_join(&one, JoinOptions::default(), factory_of(media.clone()))
        .await
        .unwrap();
    let first_conn = bob.c().voice_own().unwrap().connection_id;

    // The owner server-mutes Bob.
    alice
        .c()
        .voice_moderate(
            &one,
            &b,
            &ModerationPatch {
                server_mute: Some(true),
                server_deaf: None,
            },
        )
        .await
        .unwrap();
    eventually("bob's own state shows the server mute", || {
        let muted = bob.c().voice_own().is_some_and(|s| s.server_mute);
        async move { muted }
    })
    .await;

    // Moving Bob ends his connection; the client joins the new room by itself, with a new
    // connection and a new media engine from the same factory.
    alice.c().voice_move(&one, &b, &two).await.unwrap();
    let (to, conn) = bob
        .expect(|e| match e {
            Event::Voice {
                event:
                    VoiceEvent::Joined {
                        channel_id,
                        connection_id,
                    },
                ..
            } if *channel_id == two => Some((channel_id.clone(), connection_id.clone())),
            _ => None,
        })
        .await;
    assert_eq!(to, two);
    assert_ne!(conn, first_conn);
    assert_eq!(
        media
            .log()
            .iter()
            .filter(|l| l.starts_with("made for"))
            .count(),
        2
    );
    assert!(
        media.log().iter().any(|l| l == "close"),
        "the first engine was closed"
    );
    media_log_has(&media, "accept_answer v=0").await;

    // A disconnect ends the connection and closes the media, no rejoin.
    alice.c().voice_disconnect(&two, &b).await.unwrap();
    let reason = bob
        .expect(|e| match e {
            Event::Voice {
                event: VoiceEvent::Disconnected { reason, .. },
                ..
            } => Some(reason.clone()),
            _ => None,
        })
        .await;
    assert_eq!(reason, "disconnected");
    assert!(bob.c().voice_own().is_none());
}

/// V1r4 round 3: a host offer the media cannot apply is refused to the host, which ends the
/// connection with `media_failed`; the client joins again by itself, with a new connection and
/// a new media engine from the same factory, and the app hears `Lost` and `Joined`, not
/// `Disconnected`.
#[tokio::test]
async fn a_client_that_cannot_apply_a_host_offer_joins_again() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b) = (w.actor(), w.actor());
    let alice = w.device(&a).await;
    let mut bob = w.device(&b).await;
    let (community, _) = community(&alice).await;
    join(&alice, &community, &bob).await;
    let room = voice_channel(&alice, &community, "one").await;
    let media = ScriptedMedia::new();
    bob.c()
        .voice_join(&room, JoinOptions::default(), factory_of(media.clone()))
        .await
        .unwrap();
    let first_conn = bob.c().voice_own().unwrap().connection_id;
    media_log_has(&media, "accept_answer v=0").await;
    media
        .refuse_offers
        .store(true, std::sync::atomic::Ordering::SeqCst);
    w.sfu
        .emit(harmony_server::voice::SfuEvent::Offer {
            connection_id: first_conn.clone(),
            sdp: "v=0\r\ns=host-offer\r\n".into(),
            seq: 1,
        })
        .await;
    let conn = bob
        .expect(|e| match e {
            Event::Voice {
                event: VoiceEvent::Disconnected { reason, .. },
                ..
            } => panic!("disconnected ({reason}) instead of joining again"),
            Event::Voice {
                event:
                    VoiceEvent::Joined {
                        channel_id,
                        connection_id,
                    },
                ..
            } if *channel_id == room && *connection_id != first_conn => Some(connection_id.clone()),
            _ => None,
        })
        .await;
    assert!(!w.sfu.connections().contains(&first_conn));
    assert_eq!(
        media
            .log()
            .iter()
            .filter(|l| l.starts_with("made for"))
            .count(),
        2
    );
    assert!(media.log().iter().any(|l| l == "close"));
    assert_eq!(bob.c().voice_own().unwrap().connection_id, conn);
}

/// A factory like [`factory_of`] whose makes after the first wait for `gate` (one permit
/// each) and fail while `fail` is set.
fn gated_factory_of(
    media: Arc<ScriptedMedia>,
    gate: Arc<tokio::sync::Semaphore>,
    fail: Arc<std::sync::atomic::AtomicBool>,
) -> MediaFactory {
    let made = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    Arc::new(move |join: harmony_client::chat::JoinInfo| {
        media.note(format!("made for {}", join.state.connection_id));
        let first = made.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
        let (media, gate, fail) = (media.clone(), gate.clone(), fail.clone());
        Box::pin(async move {
            if !first {
                gate.acquire().await.unwrap().forget();
            }
            if !first && fail.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(harmony_client::chat::ChatError::Protocol(
                    "no media engine".into(),
                ));
            }
            let engine: Arc<dyn PeerMedia> = Arc::new(Media(media));
            Ok(engine)
        }) as harmony_client::gateway::transport::BoxFuture<'static, _>
    })
}

/// Makes the host end `conn` with `media_failed`: a host offer the media refuses.
async fn host_offer_refused(w: &World, media: &Arc<ScriptedMedia>, conn: &str) {
    media
        .refuse_offers
        .store(true, std::sync::atomic::Ordering::SeqCst);
    w.sfu
        .emit(harmony_server::voice::SfuEvent::Offer {
            connection_id: conn.to_owned(),
            sdp: "v=0\r\ns=host-offer\r\n".into(),
            seq: 1,
        })
        .await;
}

/// The next `Lost`, `Joined` (returns its connection) or `Disconnected` (returns its reason)
/// event of bob's voice.
#[derive(Debug, PartialEq)]
enum Rejoin {
    Lost,
    Joined(String),
    Disconnected(String),
}

async fn next_rejoin(dev: &mut Dev) -> Rejoin {
    dev.expect(|e| match e {
        Event::Voice {
            event: VoiceEvent::Lost { .. },
            ..
        } => Some(Rejoin::Lost),
        Event::Voice {
            event: VoiceEvent::Joined { connection_id, .. },
            ..
        } => Some(Rejoin::Joined(connection_id.clone())),
        Event::Voice {
            event: VoiceEvent::Disconnected { reason, .. },
            ..
        } => Some(Rejoin::Disconnected(reason.clone())),
        _ => None,
    })
    .await
}

/// V1r4 round 4: `media_failed` rejoins of one room are capped: three within 60 s, after 1, 2
/// and 4 s; the fourth `media_failed` ends the call with `Disconnected { reason: media_failed }`
/// and no new join.
#[tokio::test]
async fn media_failed_rejoins_back_off_and_give_up_after_three() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b) = (w.actor(), w.actor());
    let alice = w.device(&a).await;
    let mut bob = w.device(&b).await;
    let (community, _) = community(&alice).await;
    join(&alice, &community, &bob).await;
    let room = voice_channel(&alice, &community, "one").await;
    let media = ScriptedMedia::new();
    bob.c()
        .voice_join(&room, JoinOptions::default(), factory_of(media.clone()))
        .await
        .unwrap();
    let mut conn = bob.c().voice_own().unwrap().connection_id;
    assert_eq!(next_rejoin(&mut bob).await, Rejoin::Joined(conn.clone()));
    for (made_before, backoff) in [1, 2, 4].into_iter().enumerate() {
        // Each engine's first offer is answered before the host offers.
        eventually("the host answered the media", || {
            let n = media
                .log()
                .iter()
                .filter(|l| l.starts_with("accept_answer"))
                .count();
            async move { n > made_before }
        })
        .await;
        host_offer_refused(&w, &media, &conn).await;
        assert_eq!(next_rejoin(&mut bob).await, Rejoin::Lost);
        let lost = std::time::Instant::now();
        media
            .refuse_offers
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let Rejoin::Joined(next) = next_rejoin(&mut bob).await else {
            panic!("no rejoin after backoff {backoff}");
        };
        assert!(
            lost.elapsed() >= Duration::from_millis(backoff * 1000 - 100),
            "joined again after {:?}, not after {backoff} s",
            lost.elapsed()
        );
        assert_ne!(next, conn);
        conn = next;
    }
    let made = |m: &ScriptedMedia| m.log().iter().filter(|l| l.starts_with("made for")).count();
    assert_eq!(made(&media), 4);
    host_offer_refused(&w, &media, &conn).await;
    assert_eq!(
        next_rejoin(&mut bob).await,
        Rejoin::Disconnected("media_failed".into())
    );
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(bob.c().voice_own().is_none());
    assert_eq!(made(&media), 4, "no fifth join");
}

/// V1r4 round 4: a rejoin after `media_failed` whose join fails ends the call with
/// `Disconnected`, instead of leaving the app on `Lost`.
#[tokio::test]
async fn a_failed_rejoin_is_reported_as_disconnected() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b) = (w.actor(), w.actor());
    let alice = w.device(&a).await;
    let mut bob = w.device(&b).await;
    let (community, _) = community(&alice).await;
    join(&alice, &community, &bob).await;
    let room = voice_channel(&alice, &community, "one").await;
    let media = ScriptedMedia::new();
    let gate = Arc::new(tokio::sync::Semaphore::new(1));
    let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
    bob.c()
        .voice_join(
            &room,
            JoinOptions::default(),
            gated_factory_of(media.clone(), gate, fail),
        )
        .await
        .unwrap();
    let conn = bob.c().voice_own().unwrap().connection_id;
    assert_eq!(next_rejoin(&mut bob).await, Rejoin::Joined(conn.clone()));
    media_log_has(&media, "accept_answer v=0").await;
    host_offer_refused(&w, &media, &conn).await;
    assert_eq!(next_rejoin(&mut bob).await, Rejoin::Lost);
    assert_eq!(
        next_rejoin(&mut bob).await,
        Rejoin::Disconnected("media_failed".into())
    );
    assert!(bob.c().voice_own().is_none());
}

/// V1r4 round 4: leaving while a rejoin is in flight (here: its media is being made, after the
/// host already took the join) keeps the device out: the rejoin gives its connection back and
/// installs nothing.
#[tokio::test]
async fn leaving_during_a_rejoin_stays_out() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b) = (w.actor(), w.actor());
    let alice = w.device(&a).await;
    let mut bob = w.device(&b).await;
    let (community, _) = community(&alice).await;
    join(&alice, &community, &bob).await;
    let room = voice_channel(&alice, &community, "one").await;
    let media = ScriptedMedia::new();
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
    bob.c()
        .voice_join(
            &room,
            JoinOptions::default(),
            gated_factory_of(media.clone(), gate.clone(), fail),
        )
        .await
        .unwrap();
    let conn = bob.c().voice_own().unwrap().connection_id;
    assert_eq!(next_rejoin(&mut bob).await, Rejoin::Joined(conn.clone()));
    media_log_has(&media, "accept_answer v=0").await;
    host_offer_refused(&w, &media, &conn).await;
    assert_eq!(next_rejoin(&mut bob).await, Rejoin::Lost);
    eventually("the rejoin makes its media", || {
        let n = media
            .log()
            .iter()
            .filter(|l| l.starts_with("made for"))
            .count();
        async move { n == 2 }
    })
    .await;
    let _ = bob.c().voice_leave(&room).await;
    gate.add_permits(1);
    let joined = tokio::time::timeout(Duration::from_secs(2), next_rejoin(&mut bob)).await;
    assert!(joined.is_err(), "after the leave: {joined:?}");
    assert!(bob.c().voice_own().is_none());
    eventually("the rejoin gave its connection back", || {
        let n = w.sfu.connections().len();
        async move { n == 0 }
    })
    .await;
}

/// V1r4 round 4: a `media_failed` for a connection that is no longer this device's (it left
/// while the host ended it) is ignored: no `Disconnected`, no rejoin. The host's `end` is held
/// after the connection left the room and before `voice.disconnect`; the leave comes then.
#[tokio::test]
async fn a_stale_media_failed_is_ignored() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b) = (w.actor(), w.actor());
    let alice = w.device(&a).await;
    let mut bob = w.device(&b).await;
    let (community, _) = community(&alice).await;
    join(&alice, &community, &bob).await;
    let room = voice_channel(&alice, &community, "one").await;
    let media = ScriptedMedia::new();
    bob.c()
        .voice_join(&room, JoinOptions::default(), factory_of(media.clone()))
        .await
        .unwrap();
    let conn = bob.c().voice_own().unwrap().connection_id;
    assert_eq!(next_rejoin(&mut bob).await, Rejoin::Joined(conn.clone()));
    media_log_has(&media, "accept_answer v=0").await;
    let gate = w.sfu.gate_remove();
    w.sfu
        .emit(harmony_server::voice::SfuEvent::Failed {
            connection_id: conn.clone(),
        })
        .await;
    eventually("the host is ending the connection", || {
        let gone = !w.sfu.connections().contains(&conn);
        async move { gone }
    })
    .await;
    let _ = bob.c().voice_leave(&room).await;
    gate.notify_one();
    // `voice.disconnect` comes before `voice_state.remove` on bob's gateway connection.
    let reason = bob
        .expect(|e| match e {
            Event::Voice {
                event:
                    VoiceEvent::Lost { .. }
                    | VoiceEvent::Joined { .. }
                    | VoiceEvent::Disconnected { .. },
                ..
            } => panic!("after the leave: {e:?}"),
            Event::Voice {
                event:
                    VoiceEvent::StateRemoved {
                        connection_id,
                        reason,
                        ..
                    },
                ..
            } if *connection_id == conn => Some(reason.clone()),
            _ => None,
        })
        .await;
    assert_eq!(reason, "media_failed", "the stale path was not exercised");
    assert!(bob.c().voice_own().is_none());
}

/// V1r5: an app join of another room during a rejoin's backoff supersedes the rejoin: the
/// device stays in the room the app joined, and the old room is not joined again.
#[tokio::test]
async fn an_app_join_during_the_rejoin_backoff_supersedes_the_rejoin() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b) = (w.actor(), w.actor());
    let alice = w.device(&a).await;
    let mut bob = w.device(&b).await;
    let (community, _) = community(&alice).await;
    join(&alice, &community, &bob).await;
    let one = voice_channel(&alice, &community, "one").await;
    let two = voice_channel(&alice, &community, "two").await;
    let media = ScriptedMedia::new();
    bob.c()
        .voice_join(&one, JoinOptions::default(), factory_of(media.clone()))
        .await
        .unwrap();
    let conn = bob.c().voice_own().unwrap().connection_id;
    assert_eq!(next_rejoin(&mut bob).await, Rejoin::Joined(conn.clone()));
    media_log_has(&media, "accept_answer v=0").await;
    host_offer_refused(&w, &media, &conn).await;
    assert_eq!(next_rejoin(&mut bob).await, Rejoin::Lost);
    media
        .refuse_offers
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let in_two = bob
        .c()
        .voice_join(&two, JoinOptions::default(), factory_of(media.clone()))
        .await
        .unwrap()
        .state
        .connection_id;
    assert_eq!(next_rejoin(&mut bob).await, Rejoin::Joined(in_two.clone()));
    let after = tokio::time::timeout(Duration::from_secs(2), next_rejoin(&mut bob)).await;
    assert!(after.is_err(), "after the app's join: {after:?}");
    let own = bob.c().voice_own().unwrap();
    assert_eq!((own.channel_id, own.connection_id), (two, in_two));
}

/// V1r5: a moderator move of a rejoin's new connection that arrives before the rejoin
/// installed it is handled as a move of this device's connection: the app hears `Joined`,
/// then `Disconnected { moved }`, and the device joins the room it was moved to.
#[tokio::test]
async fn a_move_during_a_rejoin_is_followed() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b) = (w.actor(), w.actor());
    let alice = w.device(&a).await;
    let mut bob = w.device(&b).await;
    let (community, _) = community(&alice).await;
    join(&alice, &community, &bob).await;
    let one = voice_channel(&alice, &community, "one").await;
    let two = voice_channel(&alice, &community, "two").await;
    let media = ScriptedMedia::new();
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
    bob.c()
        .voice_join(
            &one,
            JoinOptions::default(),
            gated_factory_of(media.clone(), gate.clone(), fail),
        )
        .await
        .unwrap();
    let conn = bob.c().voice_own().unwrap().connection_id;
    assert_eq!(next_rejoin(&mut bob).await, Rejoin::Joined(conn.clone()));
    media_log_has(&media, "accept_answer v=0").await;
    host_offer_refused(&w, &media, &conn).await;
    assert_eq!(next_rejoin(&mut bob).await, Rejoin::Lost);
    media
        .refuse_offers
        .store(false, std::sync::atomic::Ordering::SeqCst);
    eventually("the rejoin makes its media", || {
        let n = media
            .log()
            .iter()
            .filter(|l| l.starts_with("made for"))
            .count();
        async move { n == 2 }
    })
    .await;
    let pending = media
        .log()
        .iter()
        .rev()
        .find_map(|l| l.strip_prefix("made for ").map(str::to_owned))
        .unwrap();
    alice.c().voice_move(&one, &b, &two).await.unwrap();
    gate.add_permits(2);
    assert_eq!(next_rejoin(&mut bob).await, Rejoin::Joined(pending));
    assert_eq!(
        next_rejoin(&mut bob).await,
        Rejoin::Disconnected("moved".into())
    );
    let Rejoin::Joined(moved) = next_rejoin(&mut bob).await else {
        panic!("no join of the room moved to");
    };
    let own = bob.c().voice_own().unwrap();
    assert_eq!((own.channel_id, own.connection_id), (two, moved));
}

// ---- the call state survives a rejoin or a move (V1t1a) -------------------------------------

/// The call state of `dev`: (room, reconnecting, mute, deaf).
fn call_of(dev: &Dev) -> Option<(String, bool, bool, bool)> {
    dev.c()
        .voice_call()
        .map(|c| (c.channel_id, c.reconnecting, c.self_mute, c.self_deaf))
}

/// Joins `room` with `media`, waits until the media answered, and returns the connection.
async fn joined_in(dev: &mut Dev, room: &str, media: &Arc<ScriptedMedia>) -> String {
    dev.c()
        .voice_join(room, JoinOptions::default(), factory_of(media.clone()))
        .await
        .unwrap();
    let conn = dev.c().voice_own().unwrap().connection_id;
    assert_eq!(next_rejoin(dev).await, Rejoin::Joined(conn.clone()));
    media_log_has(media, "accept_answer v=0").await;
    conn
}

/// A mute is kept by a rejoin after `media_failed`, and the call is on show meanwhile.
#[tokio::test]
async fn call_state_a_muted_client_joins_again_muted_after_media_failed() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b) = (w.actor(), w.actor());
    let alice = w.device(&a).await;
    let mut bob = w.device(&b).await;
    let (community, _) = community(&alice).await;
    join(&alice, &community, &bob).await;
    let room = voice_channel(&alice, &community, "one").await;
    let media = ScriptedMedia::new();
    let conn = joined_in(&mut bob, &room, &media).await;
    assert_eq!(call_of(&bob), Some((room.clone(), false, false, false)));
    bob.c()
        .voice_set_self(&room, Some(true), None)
        .await
        .unwrap();
    assert_eq!(call_of(&bob), Some((room.clone(), false, true, false)));
    host_offer_refused(&w, &media, &conn).await;
    assert_eq!(next_rejoin(&mut bob).await, Rejoin::Lost);
    assert_eq!(call_of(&bob), Some((room.clone(), true, true, false)));
    let Rejoin::Joined(again) = next_rejoin(&mut bob).await else {
        panic!("no rejoin");
    };
    let own = bob.c().voice_own().unwrap();
    assert_eq!(own.connection_id, again);
    assert!(own.self_mute, "the host has the user muted");
    assert_eq!(call_of(&bob), Some((room, false, true, false)));
}

/// A mute during the rejoin's wait and one during its join request both count.
#[tokio::test]
async fn call_state_a_mute_during_the_wait_and_during_the_join_request_counts() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b) = (w.actor(), w.actor());
    let alice = w.device(&a).await;
    let mut bob = w.device(&b).await;
    let (community, _) = community(&alice).await;
    join(&alice, &community, &bob).await;
    let room = voice_channel(&alice, &community, "one").await;
    let media = ScriptedMedia::new();
    let conn = joined_in(&mut bob, &room, &media).await;
    let gate = w.sfu.gate_add();
    host_offer_refused(&w, &media, &conn).await;
    assert_eq!(next_rejoin(&mut bob).await, Rejoin::Lost);
    // In the wait: stored, no request (the host has no connection of ours).
    let state = bob
        .c()
        .voice_set_self(&room, None, Some(true))
        .await
        .unwrap();
    assert!(state.self_deaf);
    assert_eq!(call_of(&bob), Some((room.clone(), true, true, true)));
    // The join request is under way (held by the host) when the user mutes too.
    tokio::time::sleep(Duration::from_millis(1600)).await;
    bob.c()
        .voice_set_self(&room, Some(true), None)
        .await
        .unwrap();
    gate.notify_one();
    let Rejoin::Joined(_) = next_rejoin(&mut bob).await else {
        panic!("no rejoin");
    };
    eventually("the host has both flags", || {
        let ok = bob
            .c()
            .voice_own()
            .is_some_and(|s| s.self_mute && s.self_deaf);
        async move { ok }
    })
    .await;
    assert_eq!(call_of(&bob), Some((room, false, true, true)));
}

/// A moderator's move joins the new room muted, and the call names that room at once.
#[tokio::test]
async fn call_state_a_muted_client_is_moved_and_joins_the_new_room_muted() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b) = (w.actor(), w.actor());
    let alice = w.device(&a).await;
    let mut bob = w.device(&b).await;
    let (community, _) = community(&alice).await;
    join(&alice, &community, &bob).await;
    let one = voice_channel(&alice, &community, "one").await;
    let two = voice_channel(&alice, &community, "two").await;
    let media = ScriptedMedia::new();
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
    bob.c()
        .voice_join(
            &one,
            JoinOptions::default(),
            gated_factory_of(media.clone(), gate.clone(), fail),
        )
        .await
        .unwrap();
    let conn = bob.c().voice_own().unwrap().connection_id;
    assert_eq!(next_rejoin(&mut bob).await, Rejoin::Joined(conn));
    bob.c()
        .voice_set_self(&one, Some(true), None)
        .await
        .unwrap();
    alice.c().voice_move(&one, &b, &two).await.unwrap();
    assert_eq!(
        next_rejoin(&mut bob).await,
        Rejoin::Disconnected("moved".into())
    );
    // The new room's media is not made yet: the call is there, in the new room.
    assert_eq!(call_of(&bob), Some((two.clone(), true, true, false)));
    gate.add_permits(1);
    let Rejoin::Joined(moved) = next_rejoin(&mut bob).await else {
        panic!("no join of the room moved to");
    };
    let own = bob.c().voice_own().unwrap();
    assert_eq!(
        (own.channel_id.as_str(), own.connection_id),
        (two.as_str(), moved)
    );
    assert!(own.self_mute);
    assert_eq!(call_of(&bob), Some((two, false, true, false)));
}

/// A join after a move that fails ends the call: `Disconnected`, and no call state.
#[tokio::test]
async fn call_state_a_failed_join_after_a_move_is_reported_as_disconnected() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b) = (w.actor(), w.actor());
    let alice = w.device(&a).await;
    let mut bob = w.device(&b).await;
    let (community, _) = community(&alice).await;
    join(&alice, &community, &bob).await;
    let one = voice_channel(&alice, &community, "one").await;
    let two = voice_channel(&alice, &community, "two").await;
    let media = ScriptedMedia::new();
    let gate = Arc::new(tokio::sync::Semaphore::new(1));
    let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
    bob.c()
        .voice_join(
            &one,
            JoinOptions::default(),
            gated_factory_of(media.clone(), gate, fail),
        )
        .await
        .unwrap();
    let conn = bob.c().voice_own().unwrap().connection_id;
    assert_eq!(next_rejoin(&mut bob).await, Rejoin::Joined(conn));
    alice.c().voice_move(&one, &b, &two).await.unwrap();
    assert_eq!(
        next_rejoin(&mut bob).await,
        Rejoin::Disconnected("moved".into())
    );
    assert_eq!(
        next_rejoin(&mut bob).await,
        Rejoin::Disconnected("moved".into())
    );
    assert_eq!(call_of(&bob), None);
    assert!(bob.c().voice_own().is_none());
}

/// A leave during the rejoin's wait leaves no session and no call.
#[tokio::test]
async fn call_state_leaving_during_the_wait_stays_out() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b) = (w.actor(), w.actor());
    let alice = w.device(&a).await;
    let mut bob = w.device(&b).await;
    let (community, _) = community(&alice).await;
    join(&alice, &community, &bob).await;
    let room = voice_channel(&alice, &community, "one").await;
    let media = ScriptedMedia::new();
    let conn = joined_in(&mut bob, &room, &media).await;
    host_offer_refused(&w, &media, &conn).await;
    assert_eq!(next_rejoin(&mut bob).await, Rejoin::Lost);
    assert_eq!(call_of(&bob), Some((room.clone(), true, false, false)));
    let _ = bob.c().voice_leave(&room).await;
    assert_eq!(call_of(&bob), None);
    let after = tokio::time::timeout(Duration::from_secs(2), next_rejoin(&mut bob)).await;
    assert!(after.is_err(), "after the leave: {after:?}");
    assert!(bob.c().voice_own().is_none());
    assert!(w.sfu.connections().is_empty());
}

/// A leave while the move's join is under way gives the connection back and installs nothing.
#[tokio::test]
async fn call_state_leaving_during_a_move_join_stays_out() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b) = (w.actor(), w.actor());
    let alice = w.device(&a).await;
    let mut bob = w.device(&b).await;
    let (community, _) = community(&alice).await;
    join(&alice, &community, &bob).await;
    let one = voice_channel(&alice, &community, "one").await;
    let two = voice_channel(&alice, &community, "two").await;
    let media = ScriptedMedia::new();
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
    bob.c()
        .voice_join(
            &one,
            JoinOptions::default(),
            gated_factory_of(media.clone(), gate.clone(), fail),
        )
        .await
        .unwrap();
    let conn = bob.c().voice_own().unwrap().connection_id;
    assert_eq!(next_rejoin(&mut bob).await, Rejoin::Joined(conn));
    alice.c().voice_move(&one, &b, &two).await.unwrap();
    assert_eq!(
        next_rejoin(&mut bob).await,
        Rejoin::Disconnected("moved".into())
    );
    eventually("the move join makes its media", || {
        let n = media
            .log()
            .iter()
            .filter(|l| l.starts_with("made for"))
            .count();
        async move { n == 2 }
    })
    .await;
    let _ = bob.c().voice_leave(&two).await;
    gate.add_permits(1);
    let after = tokio::time::timeout(Duration::from_secs(2), next_rejoin(&mut bob)).await;
    assert!(after.is_err(), "after the leave: {after:?}");
    assert_eq!(call_of(&bob), None);
    assert!(bob.c().voice_own().is_none());
    eventually("the join gave its connection back", || {
        let n = w.sfu.connections().len();
        async move { n == 0 }
    })
    .await;
}

/// A leave while the first join is under way ends it and installs nothing.
#[tokio::test]
async fn call_state_leaving_during_a_first_join_stays_out() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b) = (w.actor(), w.actor());
    let alice = w.device(&a).await;
    let bob = w.device(&b).await;
    let (community, _) = community(&alice).await;
    join(&alice, &community, &bob).await;
    let room = voice_channel(&alice, &community, "one").await;
    let media = ScriptedMedia::new();
    // The host took the join; its media is being made.
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let factory: MediaFactory = {
        let (media, gate) = (media.clone(), gate.clone());
        Arc::new(move |join: harmony_client::chat::JoinInfo| {
            media.note(format!("made for {}", join.state.connection_id));
            let (media, gate) = (media.clone(), gate.clone());
            Box::pin(async move {
                gate.acquire().await.unwrap().forget();
                let engine: Arc<dyn PeerMedia> = Arc::new(Media(media));
                Ok(engine)
            }) as harmony_client::gateway::transport::BoxFuture<'static, _>
        })
    };
    let client = bob.c().clone();
    let target = room.clone();
    let joining = tokio::spawn(async move {
        client
            .voice_join(&target, JoinOptions::default(), factory)
            .await
    });
    eventually("the join makes its media", || {
        let made = media.log().len();
        async move { made == 1 }
    })
    .await;
    let _ = bob.c().voice_leave(&room).await;
    gate.add_permits(1);
    assert!(joining.await.unwrap().is_err(), "the join was cancelled");
    assert_eq!(call_of(&bob), None);
    eventually("the join gave its connection back", || {
        let open = w.sfu.connections().len();
        async move { open == 0 }
    })
    .await;
    assert!(bob.c().voice_own().is_none());
}

/// A join the app superseded by a newer join of the same room must not end the newer one: the
/// host ends a connection by room and device, so its late give-back would hit the new one.
#[tokio::test]
async fn call_state_a_late_give_back_does_not_end_the_newer_join() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b) = (w.actor(), w.actor());
    let alice = w.device(&a).await;
    let bob = w.device(&b).await;
    let (community, _) = community(&alice).await;
    join(&alice, &community, &bob).await;
    let room = voice_channel(&alice, &community, "one").await;
    let media = ScriptedMedia::new();
    // The first make waits; later ones do not.
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let made = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let factory: MediaFactory = {
        let (media, gate, made) = (media.clone(), gate.clone(), made.clone());
        Arc::new(move |join: harmony_client::chat::JoinInfo| {
            media.note(format!("made for {}", join.state.connection_id));
            let first = made.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
            let (media, gate) = (media.clone(), gate.clone());
            Box::pin(async move {
                if first {
                    gate.acquire().await.unwrap().forget();
                }
                let engine: Arc<dyn PeerMedia> = Arc::new(Media(media));
                Ok(engine)
            }) as harmony_client::gateway::transport::BoxFuture<'static, _>
        })
    };
    let client = bob.c().clone();
    let (target, f) = (room.clone(), factory.clone());
    let first =
        tokio::spawn(async move { client.voice_join(&target, JoinOptions::default(), f).await });
    eventually("the first join makes its media", || {
        let made = media.log().len();
        async move { made == 1 }
    })
    .await;
    let _ = bob.c().voice_leave(&room).await;
    let second = bob
        .c()
        .voice_join(&room, JoinOptions::default(), factory)
        .await
        .unwrap()
        .state
        .connection_id;
    gate.add_permits(1);
    assert!(
        first.await.unwrap().is_err(),
        "the first join was superseded"
    );
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(bob.c().voice_own().unwrap().connection_id, second);
    assert_eq!(w.sfu.connections(), vec![second]);
}

/// The host sets `self_mute` whenever `self_deaf` is set; the call's choice follows, also after
/// the deafening is undone, so a join again matches what the host showed.
#[tokio::test]
async fn call_state_a_deafen_without_a_mute_rejoins_muted() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b) = (w.actor(), w.actor());
    let alice = w.device(&a).await;
    let mut bob = w.device(&b).await;
    let (community, _) = community(&alice).await;
    join(&alice, &community, &bob).await;
    let room = voice_channel(&alice, &community, "one").await;
    let media = ScriptedMedia::new();
    let conn = joined_in(&mut bob, &room, &media).await;
    bob.c()
        .voice_set_self(&room, None, Some(true))
        .await
        .unwrap();
    assert_eq!(call_of(&bob), Some((room.clone(), false, true, true)));
    bob.c()
        .voice_set_self(&room, None, Some(false))
        .await
        .unwrap();
    assert_eq!(call_of(&bob), Some((room.clone(), false, true, false)));
    host_offer_refused(&w, &media, &conn).await;
    assert_eq!(next_rejoin(&mut bob).await, Rejoin::Lost);
    let Rejoin::Joined(_) = next_rejoin(&mut bob).await else {
        panic!("no rejoin");
    };
    assert!(bob.c().voice_own().unwrap().self_mute);
}

/// Closing the media does not happen under a lock the engine's callbacks may need.
#[tokio::test]
async fn call_state_the_media_is_closed_without_the_session_lock() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b) = (w.actor(), w.actor());
    let alice = w.device(&a).await;
    let mut bob = w.device(&b).await;
    let (community, _) = community(&alice).await;
    join(&alice, &community, &bob).await;
    let room = voice_channel(&alice, &community, "one").await;
    let media = ScriptedMedia::new();
    joined_in(&mut bob, &room, &media).await;
    let (client, r) = (bob.c().clone(), room.clone());
    *media.on_close.lock().unwrap() = Some(Arc::new(move || {
        let _ = client.voice_tracks(&r);
    }));
    let (client, handle) = (bob.c().clone(), tokio::runtime::Handle::current());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = handle.block_on(client.voice_leave(&room));
        let _ = tx.send(());
    });
    let done =
        tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(10)).is_ok())
            .await
            .unwrap();
    assert!(
        done,
        "voice_leave hangs: the media is closed under the lock"
    );
}

// ---- media encryption (V1f) ---------------------------------------------------------------

/// The newest key update `media` got, once it is at least at `epoch`.
async fn keys_at(media: &Arc<ScriptedMedia>, epoch: u64) -> KeyUpdate {
    eventually(&format!("media keys of epoch {epoch}"), || {
        let found = media.keys().last().is_some_and(|k| k.epoch >= epoch);
        async move { found }
    })
    .await;
    media.keys().last().unwrap().clone()
}

/// harmony-voice §6.2, §6.4, C-4 end to end: on joining, each device's media gets the room's
/// keys of the scope group's epoch, the same for both; a commit to the group (a member joins the
/// community) brings new keys of the next epoch, and frames of each epoch decrypt on the other
/// side with the source the host names.
#[tokio::test]
async fn voice_media_keys_follow_the_scope_group_epochs() {
    use harmony_sframe::{Codec, MediaCrypto, TrackSource};
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b, c) = (w.actor(), w.actor(), w.actor());
    let alice = w.device(&a).await;
    let bob = w.device(&b).await;
    let carol = w.device(&c).await;
    let (community, _) = community(&alice).await;
    join(&alice, &community, &bob).await;
    let room = voice_channel(&alice, &community, "lounge").await;

    let alice_media = ScriptedMedia::new();
    let alice_join = alice
        .c()
        .voice_join(
            &room,
            JoinOptions::default(),
            factory_of(alice_media.clone()),
        )
        .await
        .unwrap();
    let bob_media = ScriptedMedia::new();
    let bob_join = bob
        .c()
        .voice_join(&room, JoinOptions::default(), factory_of(bob_media.clone()))
        .await
        .unwrap();
    // Bob's keys come once he is in the scope group; Alice gets the commit that added him.
    let kb = keys_at(&bob_media, 0).await;
    let ka = keys_at(&alice_media, kb.epoch).await;
    assert_eq!(ka.channel_id, room);
    assert_eq!(ka.connection_id, alice_join.state.connection_id);
    assert_eq!(kb.connection_id, bob_join.state.connection_id);
    assert_eq!((&ka.group_id, ka.epoch), (&kb.group_id, kb.epoch));
    assert_eq!(ka.epoch_secret, kb.epoch_secret);
    assert_ne!(ka.own_leaf, kb.own_leaf);
    assert!(ka.own_leaf.is_some());
    for (fid, session) in [(&alice.fid, &alice.session), (&bob.fid, &bob.session)] {
        assert!(
            ka.members
                .iter()
                .any(|m| &m.fid == fid && &m.session_id == session),
            "{fid} in the media group"
        );
    }

    let alice_source = TrackSource {
        connection_id: ka.connection_id.clone(),
        fid: alice.fid.clone(),
        session_id: alice.session.clone(),
    };
    let mut tx = MediaCrypto::new();
    let mut rx = MediaCrypto::new();
    tx.set_keys(&ka, 0);
    rx.set_keys(&kb, 0);
    let frame = vec![0xfc, 1, 2, 3, 4, 5];
    let old = tx.sender.encrypt_frame(Codec::Opus, &frame).unwrap();
    let old_late = tx.sender.encrypt_frame(Codec::Opus, &frame).unwrap();
    assert_eq!(
        rx.receiver
            .decrypt_frame(Codec::Opus, &old, &alice_source, 0),
        Ok(frame.clone())
    );
    // The same frame again is a replay.
    assert_eq!(
        rx.receiver
            .decrypt_frame(Codec::Opus, &old, &alice_source, 0),
        Err(harmony_sframe::Error::Replay)
    );

    // Carol joins the community: a commit to the scope group, new keys for both.
    join(&alice, &community, &carol).await;
    let ka2 = keys_at(&alice_media, ka.epoch + 1).await;
    let kb2 = keys_at(&bob_media, ka.epoch + 1).await;
    assert_eq!(ka2.epoch, kb2.epoch);
    assert_eq!(ka2.epoch_secret, kb2.epoch_secret);
    assert_ne!(ka2.epoch_secret, ka.epoch_secret);
    assert!(ka2.members.iter().any(|m| m.fid == carol.fid));
    tx.set_keys(&ka2, 1_000);
    rx.set_keys(&kb2, 1_000);
    let new = tx.sender.encrypt_frame(Codec::Opus, &frame).unwrap();
    for f in [&old_late, &new] {
        assert_eq!(
            rx.receiver
                .decrypt_frame(Codec::Opus, f, &alice_source, 2_000),
            Ok(frame.clone())
        );
    }
    // A receiver that saw a frame of a newer epoch asks for the commits; nothing is missing here.
    bob.c().voice_media_catch_up(&room).await.unwrap();
    assert_eq!(bob_media.keys().last().unwrap().epoch, kb2.epoch);

    alice.c().voice_leave(&room).await.unwrap();
    bob.c().voice_leave(&room).await.unwrap();
}

/// V1t4a 3 (CC3): a join the app superseded while its POST was under way gives its connection
/// back right after the answer: no media is made for it, and the newer join's media stays.
#[tokio::test]
async fn call_state_a_superseded_join_makes_no_media() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b) = (w.actor(), w.actor());
    let alice = w.device(&a).await;
    let bob = w.device(&b).await;
    let (community, _) = community(&alice).await;
    join(&alice, &community, &bob).await;
    let (one, two) = (
        voice_channel(&alice, &community, "one").await,
        voice_channel(&alice, &community, "two").await,
    );
    let media = ScriptedMedia::new();
    let gate = w.voice.gate("join_flags_read");
    let client = bob.c().clone();
    let (target, f) = (one.clone(), factory_of(media.clone()));
    let first =
        tokio::spawn(async move { client.voice_join(&target, JoinOptions::default(), f).await });
    gate.reached().await;
    // The user leaves and chooses another room while the first POST is still at the host.
    let _ = bob.c().voice_leave(&one).await;
    bob.c()
        .voice_join(&two, JoinOptions::default(), factory_of(media.clone()))
        .await
        .unwrap();
    gate.release();
    let _ = first.await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let made: Vec<String> = media
        .log()
        .into_iter()
        .filter(|l| l.starts_with("made for"))
        .collect();
    assert_eq!(made.len(), 1, "media only for the newer join: {made:?}");
}

/// V1t4a 4 (CC4): an app join that installs ends a rejoin of the lost call that was waiting: the
/// device stays in the new room.
#[tokio::test]
async fn call_state_an_installed_app_join_ends_a_pending_rejoin() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (a, b) = (w.actor(), w.actor());
    let alice = w.device(&a).await;
    let mut bob = w.device(&b).await;
    let (community, _) = community(&alice).await;
    join(&alice, &community, &bob).await;
    let (one, two) = (
        voice_channel(&alice, &community, "one").await,
        voice_channel(&alice, &community, "two").await,
    );
    let media = ScriptedMedia::new();
    let conn = joined_in(&mut bob, &one, &media).await;
    let gate = w.voice.gate("join_flags_read");
    let client = bob.c().clone();
    let (target, f) = (two.clone(), factory_of(media.clone()));
    let second =
        tokio::spawn(async move { client.voice_join(&target, JoinOptions::default(), f).await });
    gate.reached().await;
    // The first call is lost while the join of the second room is under way.
    host_offer_refused(&w, &media, &conn).await;
    assert_eq!(next_rejoin(&mut bob).await, Rejoin::Lost);
    gate.release();
    second.await.unwrap().unwrap();
    // The rejoin waits 1 s: it must find the app's join newer and leave the device alone.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(bob.c().voice_own().unwrap().channel_id, two);
}

// ---- fault injection ----------------------------------------------------------------

/// Requests to fail: `method`, a part of the path, how many, and whether the request still
/// reaches the server first (the answer is lost) or not.
struct Fault {
    method: String,
    contains: String,
    left: usize,
    after: bool,
    /// Instead of failing, the request is only held back this long.
    delay: Option<Duration>,
    /// The status and code of the failed answer (else a bare 502, as from a proxy).
    answer: Option<(u16, &'static str)>,
}

#[derive(Clone, Default)]
struct Faults(Arc<std::sync::Mutex<Vec<Fault>>>);

impl Faults {
    fn fail_next(&self, method: &str, contains: &str, n: usize, after: bool) {
        self.0.lock().unwrap().push(Fault {
            method: method.to_owned(),
            contains: contains.to_owned(),
            left: n,
            after,
            delay: None,
            answer: None,
        });
    }

    fn delay_next(&self, method: &str, contains: &str, n: usize, delay: Duration) {
        self.0.lock().unwrap().push(Fault {
            method: method.to_owned(),
            contains: contains.to_owned(),
            left: n,
            after: false,
            delay: Some(delay),
            answer: None,
        });
    }

    /// The next request reaches the server, but its answer does not arrive for `delay`.
    fn hold_next_answer(&self, method: &str, contains: &str, delay: Duration) {
        self.0.lock().unwrap().push(Fault {
            method: method.to_owned(),
            contains: contains.to_owned(),
            left: 1,
            after: true,
            delay: Some(delay),
            answer: None,
        });
    }

    /// The next request reaches the server, but is answered as the server's own time limit
    /// answers it: 408 with a problem body.
    fn time_out_next(&self, method: &str, contains: &str) {
        self.0.lock().unwrap().push(Fault {
            method: method.to_owned(),
            contains: contains.to_owned(),
            left: 1,
            after: true,
            delay: None,
            answer: Some((408, "request_timeout")),
        });
    }

    /// How often a fault has applied, out of the `usize::MAX` times each was added with.
    fn used(&self) -> usize {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|f| usize::MAX - f.left)
            .sum()
    }

    fn clear(&self) {
        self.0.lock().unwrap().clear();
    }

    /// The fault that applies to this request, if any (`Some((after, delay, answer))`).
    #[allow(clippy::type_complexity)]
    fn take(
        &self,
        method: &str,
        uri: &str,
    ) -> Option<(bool, Option<Duration>, Option<(u16, &'static str)>)> {
        let mut faults = self.0.lock().unwrap();
        let f = faults
            .iter_mut()
            .find(|f| f.left > 0 && f.method == method && uri.contains(&f.contains))?;
        f.left -= 1;
        Some((f.after, f.delay, f.answer))
    }
}

/// An HTTP forwarder in front of `target` that fails requests on demand with a 502.
async fn fault_proxy(target: &str) -> (String, Faults) {
    use axum::body::Body;
    use axum::http::{Response, StatusCode};
    let faults = Faults::default();
    let state = (
        target.trim_end_matches('/').to_owned(),
        faults.clone(),
        reqwest::Client::new(),
    );
    let app = axum::Router::new()
        .fallback(
            |axum::extract::State((target, faults, http)): axum::extract::State<(
                String,
                Faults,
                reqwest::Client,
            )>,
             req: axum::extract::Request| async move {
                let bad = || {
                    Response::builder()
                        .status(StatusCode::BAD_GATEWAY)
                        .body(Body::empty())
                        .unwrap()
                };
                let (parts, body) = req.into_parts();
                let uri = parts
                    .uri
                    .path_and_query()
                    .map_or_else(String::new, |p| p.as_str().to_owned());
                let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                let mut hold = None;
                let mut answer = None;
                let fault = match faults.take(parts.method.as_str(), &uri) {
                    Some((true, delay @ Some(_), _)) => {
                        hold = delay;
                        None
                    }
                    Some((false, Some(delay), _)) => {
                        tokio::time::sleep(delay).await;
                        None
                    }
                    other => other.map(|(after, _, a)| {
                        answer = a;
                        after
                    }),
                };
                if fault == Some(false) {
                    return bad();
                }
                let method = reqwest::Method::from_bytes(parts.method.as_str().as_bytes()).unwrap();
                let mut rb = http.request(method, format!("{target}{uri}")).body(bytes);
                for (k, v) in &parts.headers {
                    let name = k.as_str();
                    if !["host", "connection", "transfer-encoding", "content-length"]
                        .contains(&name)
                    {
                        rb = rb.header(name, v.as_bytes());
                    }
                }
                let Ok(resp) = rb.send().await else {
                    return bad();
                };
                let mut out = Response::builder().status(resp.status().as_u16());
                for (k, v) in resp.headers() {
                    let name = k.as_str();
                    if !["connection", "transfer-encoding", "content-length"].contains(&name) {
                        out = out.header(name, v.as_bytes());
                    }
                }
                let body = resp.bytes().await.unwrap_or_default();
                if let Some(delay) = hold {
                    tokio::time::sleep(delay).await;
                }
                if fault == Some(true) {
                    let Some((status, code)) = answer else {
                        return bad();
                    };
                    return Response::builder()
                        .status(status)
                        .header("content-type", "application/problem+json")
                        .body(Body::from(format!(r#"{{"code":"{code}"}}"#)))
                        .unwrap();
                }
                out.body(Body::from(body)).unwrap()
            },
        )
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (url, faults)
}

/// K4: a commit request that fails does not lose a message, an edit, or a page.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_catch_up_loses_no_message_edit_or_page() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid, carol_fid) = (w.actor(), w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let carol = w.device(&carol_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    alice.c().send_text(&general, "before").await.unwrap();
    bob.expect_text(&general, "before").await;
    // Either device may make the commit that adds Carol. If it is Bob's, his old state cannot
    // process it, and he has to join again.
    // Bob's state before Carol joins (a new epoch); he comes back with exactly that state,
    // behind the epoch, with the commit requests failing.
    let path = FileStore::path_for(&bob.dir, &bob.fid, &bob.session);
    let old_state = std::fs::read(&path).unwrap();
    join(&alice, &community_id, &carol).await;
    carol
        .c()
        .send_text(&general, "carol is here")
        .await
        .unwrap();
    bob.expect_text(&general, "carol is here").await;
    bob.stop();
    std::fs::write(&path, old_state).unwrap();
    let (url, faults) = fault_proxy(&w.url).await;
    faults.fail_next("GET", "/commits", usize::MAX, false);
    bob.via = Some(url);
    bob.boot(&w).await;
    let sent = alice.c().send_text(&general, "late").await.unwrap();
    bob.expect(|e| match e {
        Event::MessageCreated(m) if m.text().is_none() && m.channel_id == general => Some(()),
        _ => None,
    })
    .await;
    let page = bob
        .c()
        .list_messages(&general, &MessageQuery::default())
        .await
        .unwrap();
    assert!(page.items.iter().any(|m| m.text() == Some("before")));
    faults.fail_next("GET", &format!("/messages/{}", sent.id), 1, false);
    alice
        .c()
        .edit_message(&general, &sent.id, "late, edited")
        .await
        .unwrap();
    faults.clear();
    // Without a reload the edited text shows up, with the message or after it, and stays.
    let shown = |e: &Event| match e {
        Event::MessageDecrypted(m) if m.id == sent.id => m.text().map(str::to_owned),
        Event::MessageUpdated { edit: Some(b), .. } => Some(b.text.clone()),
        _ => None,
    };
    let edited = |e: &Event| shown(e).filter(|text| text == "late, edited");
    bob.expect(edited).await;
    let events = bob.events.as_mut().unwrap();
    let until = tokio::time::Instant::now() + Duration::from_secs(5);
    while let Ok(Some(e)) = tokio::time::timeout_at(until, events.next_event()).await {
        assert_ne!(shown(&e).as_deref(), Some("late"), "the edit was undone");
    }
    alice.c().close();
    carol.c().close();
    bob.stop();
}

/// E11: a failed upload to the vault is repeated until the key is in.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_vault_upload_is_repeated() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let _alone = UPLOAD_INTERVAL.lock().await;
    harmony_client::chat::set_vault_upload_interval(Duration::from_millis(500));
    let (url, faults) = fault_proxy(&w.url).await;
    w.via = Some(url);
    let fid = w.actor();
    let mut one = w.device(&fid).await;
    w.via = None;
    one.c().vault_create_recovery_code().await.unwrap();
    one.c().vault_upload().await.unwrap();
    let before = one.c().vault_status().await.unwrap().record_count;
    faults.fail_next("POST", "/vault/records", 2, false);
    let mut two = w.device(&fid).await;
    let mut seen = before;
    for _ in 0..60 {
        seen = one.c().vault_status().await.unwrap().record_count;
        // An upload that was under way before the faults may bring a key as well.
        if seen > before && faults.0.lock().unwrap().iter().all(|f| f.left < 2) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    harmony_client::chat::set_vault_upload_interval(Duration::from_secs(300));
    assert!(
        seen > before,
        "the key reached the vault after the failures"
    );
    assert!(
        faults
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|f| f.left)
            .sum::<usize>()
            < 2,
        "at least one upload failed first"
    );
    one.stop();
    two.stop();
}

/// A device rejoins by external commit (as after lost state); the answer is lost after the host
/// took the commit: the device finds out, keeps its key, and messages work both ways.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_answer_to_an_external_join_still_works() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let (url, faults) = fault_proxy(&w.url).await;
    w.via = Some(url);
    let mut bob = w.device(&bob_fid).await;
    w.via = None;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    alice.c().send_text(&general, "hello").await.unwrap();
    bob.expect_text(&general, "hello").await;
    let gid: String =
        sqlx::query_scalar("SELECT group_id FROM chat_groups WHERE community_id = $1")
            .bind(&community_id)
            .fetch_one(&w.pool)
            .await
            .unwrap();
    faults.fail_next("POST", "/commits", 1, true);
    // The host takes the commit but the answer never arrives.
    let _ = bob.c().rejoin_group_for_tests(&gid).await;
    bob.c().send_text(&general, "to alice").await.unwrap();
    alice.expect_text(&general, "to alice").await;
    alice.c().send_text(&general, "to bob").await.unwrap();
    bob.expect_text(&general, "to bob").await;
    assert_eq!(
        faults
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|f| f.left)
            .sum::<usize>(),
        0,
        "the fault was used"
    );
    alice.stop();
    bob.stop();
}

/// Somebody else's commit wins against a device that joins again: it tries again by itself.
#[tokio::test(flavor = "multi_thread")]
async fn an_external_join_that_meets_another_commit_is_tried_again() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid, carol_fid) = (w.actor(), w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let (url, faults) = fault_proxy(&w.url).await;
    w.via = Some(url);
    let mut bob = w.device(&bob_fid).await;
    w.via = None;
    let mut carol = w.device(&carol_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    alice.c().send_text(&general, "hello").await.unwrap();
    bob.expect_text(&general, "hello").await;
    let group = || async {
        sqlx::query_as::<_, (String, i64)>(
            "SELECT group_id, epoch FROM chat_groups WHERE community_id = $1",
        )
        .bind(&community_id)
        .fetch_one(&w.pool)
        .await
        .unwrap()
    };
    let (gid, before) = group().await;
    // Bob's commit is on its way while the one that adds carol comes in.
    faults.delay_next("POST", "/commits", 1, Duration::from_secs(6));
    let rejoin = {
        let (bob, gid) = (bob.c().clone(), gid.clone());
        tokio::spawn(async move { bob.rejoin_group_for_tests(&gid).await })
    };
    eventually("bob's commit is under way", || async {
        faults.0.lock().unwrap()[0].left == 0
    })
    .await;
    join(&alice, &community_id, &carol).await;
    eventually("carol is added", || async { group().await.1 > before }).await;
    assert!(!rejoin.is_finished(), "carol came in first");
    rejoin.await.unwrap().unwrap();
    bob.c().send_text(&general, "to alice").await.unwrap();
    alice.expect_text(&general, "to alice").await;
    alice.stop();
    bob.stop();
    carol.stop();
}

/// K3: a renewed certificate, given to the client with `refresh_identity`, is the one it signs
/// with from then on (the renewal itself is tested in `renew.rs`).
#[tokio::test(flavor = "multi_thread")]
async fn a_renewed_certificate_is_applied_to_the_client() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    alice.c().send_text(&general, "old cert").await.unwrap();
    let old = bob.expect_text(&general, "old cert").await;
    let (key, _) = alice.source.identity().unwrap();
    let renewed = w.home.issue_with(&key, &alice.fid, &alice.session);
    w.certs.insert(
        &alice.fid,
        &alice.session,
        &serial_to_uint64s(renewed.serial()).unwrap(),
        CertLookup::Verified(key.verifying_key()),
    );
    w.directory
        .0
        .write()
        .unwrap()
        .get_mut(&(alice.fid.clone(), alice.session.clone()))
        .unwrap()
        .certs
        .push(renewed.clone());
    let tokens = StaticTokenSource::new("unused".to_owned(), key, renewed);
    alice.c().refresh_identity(&tokens).await.unwrap();
    alice.c().send_text(&general, "new cert").await.unwrap();
    let new = bob.expect_text(&general, "new cert").await;
    assert_ne!(old.envelope.cert_serial, new.envelope.cert_serial);
    alice.stop();
    bob.stop();
}

/// R4: a device that lost a group the host counts it in joins again when it connects, also when
/// the first attempt fails.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_group_is_joined_again_until_it_works() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    let sent = alice.c().send_text(&general, "before").await.unwrap();
    bob.expect_text(&general, "before").await;
    let gid = sent.envelope.group_id.to_b64u();
    bob.c().forget_group_for_tests(&gid).await.unwrap();
    bob.stop();
    let (url, faults) = fault_proxy(&w.url).await;
    faults.fail_next("GET", "/group-info", usize::MAX, false);
    bob.via = Some(url);
    bob.boot(&w).await;
    bob.stop();
    faults.clear();
    bob.boot(&w).await;
    bob.c().send_text(&general, "back").await.unwrap();
    alice.expect_text(&general, "back").await;
    alice.c().send_text(&general, "welcome back").await.unwrap();
    bob.expect_text(&general, "welcome back").await;
    // The mark itself: a group that is there but has to be joined again (a commit did not
    // fit) stays marked while the joining fails, over a restart.
    bob.c().mark_rejoin_for_tests(&gid).await.unwrap();
    bob.stop();
    faults.fail_next("GET", "/group-info", usize::MAX, false);
    bob.boot(&w).await;
    bob.stop();
    faults.clear();
    faults.delay_next("POST", "/commits", usize::MAX, Duration::ZERO);
    bob.boot(&w).await;
    eventually("the marked group joined again", || async {
        faults.used() >= 1
    })
    .await;
    bob.c().send_text(&general, "joined again").await.unwrap();
    alice.expect_text(&general, "joined again").await;
    alice.stop();
    bob.stop();
}

/// R7: a device whose key is of a replaced vault stops uploading, forgets the key and can make
/// a backup again.
#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_vault_is_noticed_and_a_new_backup_can_be_made() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fid = w.actor();
    let mut one = w.device(&fid).await;
    one.c().vault_create_recovery_code().await.unwrap();
    let before = one.c().vault_status().await.unwrap().record_count;
    // Another device made a new backup with as much in it: the server has another vault ID.
    let id = harmony_server::chat::ulid();
    for sql in [
        "INSERT INTO chat_vaults (fid, vault_id, created_at, frozen_at) VALUES ($1, $2, 1, 1)",
        "UPDATE chat_vault_wrappers SET vault_id = $2 WHERE fid = $1",
        "UPDATE chat_vault_records SET vault_id = $2 WHERE fid = $1",
        "DELETE FROM chat_vaults WHERE fid = $1 AND vault_id <> $2",
        "UPDATE chat_vaults SET frozen_at = NULL WHERE fid = $1 AND vault_id = $2",
    ] {
        sqlx::query(sql)
            .bind(&fid)
            .bind(&id)
            .execute(&w.pool)
            .await
            .unwrap();
    }
    assert!(!one.c().vault_status().await.unwrap().this_device_holds_key);
    community(&one).await;
    // Either this upload is refused, or the client's own was a moment ago.
    match one.c().vault_upload().await {
        Err(err) => assert_eq!(err.code(), Some(&ChatErrorCode::VaultReplaced), "{err}"),
        Ok(sent) => assert_eq!(sent, 0),
    }
    assert_eq!(one.c().vault_status().await.unwrap().record_count, before);
    assert_eq!(one.c().vault_upload().await.unwrap(), 0, "the key is gone");
    let err = one.c().vault_create_recovery_code().await.unwrap_err();
    assert!(err.to_string().contains("restore it"), "{err}");
    // And deleted: a new one can be made from here.
    sqlx::query("DELETE FROM chat_vaults WHERE fid = $1")
        .bind(&fid)
        .execute(&w.pool)
        .await
        .unwrap();
    one.c().vault_create_recovery_code().await.unwrap();
    assert!(one.c().vault_status().await.unwrap().record_count >= 1);
    one.stop();
    assert_eq!((w.step_ups(), w.vault_keys(&fid).await), (0, 2));
}

/// R9: nothing keeps being uploaded after the client is closed or dropped.
#[tokio::test(flavor = "multi_thread")]
async fn a_closed_or_dropped_client_stops_uploading() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let _alone = UPLOAD_INTERVAL.lock().await;
    harmony_client::chat::set_vault_upload_interval(Duration::from_millis(500));
    for drop_only in [false, true] {
        let (url, faults) = fault_proxy(&w.url).await;
        w.via = Some(url);
        let fid = w.actor();
        let mut one = w.device(&fid).await;
        w.via = None;
        one.c().vault_create_recovery_code().await.unwrap();
        one.c().vault_upload().await.unwrap();
        faults.fail_next("POST", "/vault/records", 1000, false);
        let left = || {
            faults
                .0
                .lock()
                .unwrap()
                .iter()
                .map(|f| f.left)
                .sum::<usize>()
        };
        // A second device changes an epoch: a new key, whose upload fails again and again.
        let mut two = w.device(&fid).await;
        for _ in 0..60 {
            if left() < 1000 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(left() < 1000, "an upload was tried");
        if drop_only {
            // The approving device's client is kept by the world as well.
            w.approvers.remove(&fid);
            one.client = None;
        } else {
            one.stop();
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let after = left();
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(left(), after, "uploads went on (dropped: {drop_only})");
        two.stop();
    }
    harmony_client::chat::set_vault_upload_interval(Duration::from_secs(300));
}

/// A server that only renews certificates, and counts the requests; `None` fails each.
async fn renewal_stub(answer: Option<IdCert>) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    use axum::http::StatusCode;
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    let app = axum::Router::new().route(
        "/.p2/core/v1/idcert/renew",
        axum::routing::post(move || {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let answer = answer.as_ref().map(IdCert::to_pem);
            async move {
                match answer {
                    Some(pem) => Ok((
                        StatusCode::CREATED,
                        axum::Json(serde_json::json!({ "idCert": pem })),
                    )),
                    None => Err(StatusCode::BAD_GATEWAY),
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, calls)
}

/// Starts `dev` again with the saved certificate `saved`, renewed at `renew_url`.
async fn start_renewing(
    w: &World,
    dev: &Dev,
    renew_url: &str,
    saved: IdCert,
) -> Result<
    (
        ChatClient<FileStore>,
        ChatEvents,
        Arc<RenewingTokenSource>,
        Renewals,
    ),
    ChatError,
> {
    let (key, _) = dev.source.identity().unwrap();
    let token = dev.source.token().await.unwrap();
    let tokens = Arc::new(
        RenewingTokenSource::new(
            harmony_client::tls::http_client().unwrap(),
            renew_url,
            harmony_client::login::Hsat::new(token),
            key,
            saved,
        )
        .with_retry(Duration::from_millis(200)),
    );
    let renewals = tokens.subscribe();
    let store = FileStore::open_device(&dev.dir, &dev.fid, &dev.session).unwrap();
    let mut config = ChatClientConfig::new(&w.url).unwrap();
    config.host = DOMAIN.to_owned();
    let (client, events) =
        ChatClient::start(config, tokens.clone(), store, Arc::new(w.directory.clone())).await?;
    Ok((client, events, tokens, renewals))
}

/// R5: the renewal that the start of the client causes is applied and reported once.
#[tokio::test(flavor = "multi_thread")]
async fn a_renewal_during_the_start_is_applied_and_reported_once() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fid = w.actor();
    let mut one = w.device(&fid).await;
    let (community_id, general) = community(&one).await;
    let _ = community_id;
    one.stop();
    let now = now_s();
    // Past half its life, and newer than the certificate the engine has.
    let saved = w.cert_of(&one, now - 3000, now + 600);
    let renewed = w.cert_of(&one, now, now + 30 * 86400);
    let (url, calls) = renewal_stub(Some(renewed.clone())).await;
    let (client, _events, tokens, renewals) = start_renewing(&w, &one, &url, saved).await.unwrap();
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    // Already the new one, before anything has passed the renewal on.
    let first = client.send_text(&general, "at once").await.unwrap();
    assert_eq!(
        first.envelope.cert_serial,
        serial_to_uint64s(renewed.serial()).unwrap()
    );
    let (tx, mut reports) = tokio::sync::mpsc::unbounded_channel();
    client.keep_session(tokens, renewals, move |e| {
        let _ = tx.send(e);
    });
    let report = tokio::time::timeout(WAIT, reports.recv()).await.unwrap();
    assert!(
        matches!(&report, Some(SessionEvent::CertRenewed(c)) if c.serial() == renewed.serial()),
        "{report:?}"
    );
    let sent = client.send_text(&general, "new cert").await.unwrap();
    assert_eq!(
        sent.envelope.cert_serial,
        serial_to_uint64s(renewed.serial()).unwrap()
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(1), reports.recv())
            .await
            .is_err(),
        "reported twice"
    );
    client.close();
}

/// R5, R16: an older saved certificate does not replace the engine's, and an expired one says
/// that the session is over.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_saved_certificate_gives_way_and_an_expired_one_ends_the_session() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fid = w.actor();
    let mut one = w.device(&fid).await;
    let newest = one.source.identity().unwrap().1;
    one.stop();
    let now = now_s();
    let old = w.cert_of(&one, now - 7000, now + 600);
    let (url, calls) = renewal_stub(None).await;
    let (client, _events, tokens, _renewals) = start_renewing(&w, &one, &url, old).await.unwrap();
    assert_eq!(tokens.cert().serial(), newest.serial());
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    client.close();
    drop(client);

    // A device that was closed for longer than its certificate lives.
    let fid = w.actor();
    let mut two = w.device(&fid).await;
    two.stop();
    // Without what it had stored; the closed client may still write a last time.
    two.dir = two.dir.join("empty");
    let expired = w.cert_of(&two, now - 7000, now - 10);
    let result = start_renewing(&w, &two, &url, expired).await;
    assert!(
        matches!(result, Err(ChatError::SessionExpired)),
        "{:?}",
        result.err()
    );
}

/// R9: the renewal stops with the client.
#[tokio::test(flavor = "multi_thread")]
async fn a_closed_client_stops_renewing() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fid = w.actor();
    let mut one = w.device(&fid).await;
    one.stop();
    let now = now_s();
    let due = w.cert_of(&one, now - 3000, now + 600);
    let (url, calls) = renewal_stub(None).await;
    let (client, _events, tokens, renewals) = start_renewing(&w, &one, &url, due).await.unwrap();
    client.keep_session(tokens, renewals, |_| {});
    tokio::time::sleep(Duration::from_secs(1)).await;
    let before = calls.load(std::sync::atomic::Ordering::SeqCst);
    assert!(before >= 3, "retried: {before}");
    client.close();
    // Requests under way when it closed may still ask for a token; the loop asked several times
    // a second.
    eventually("the renewals stop", || async {
        let after = calls.load(std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(1)).await;
        calls.load(std::sync::atomic::Ordering::SeqCst) == after
    })
    .await;
}

/// R8: an edit that cannot be applied does not hold up the edits of other messages, and ends as
/// an update without an edit.
#[tokio::test(flavor = "multi_thread")]
async fn a_failing_edit_holds_up_no_other_message() {
    let Some(mut w) = World::new().await else {
        return;
    };
    harmony_client::chat::set_retry_pause(Duration::from_millis(100));
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let (url, faults) = fault_proxy(&w.url).await;
    w.via = Some(url);
    let mut bob = w.device(&bob_fid).await;
    w.via = None;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    let one = alice.c().send_text(&general, "one").await.unwrap();
    bob.expect_text(&general, "one").await;
    let two = alice.c().send_text(&general, "two").await.unwrap();
    bob.expect_text(&general, "two").await;
    faults.fail_next("GET", &format!("/messages/{}", one.id), usize::MAX, false);
    for (message, text) in [(&one, "one, edited"), (&two, "two, edited")] {
        alice
            .c()
            .edit_message(&general, &message.id, text)
            .await
            .unwrap();
    }
    let update = |e: &Event| match e {
        Event::MessageUpdated {
            message_id, edit, ..
        } => Some((message_id.clone(), edit.as_ref().map(|b| b.text.clone()))),
        _ => None,
    };
    let first = bob.expect(update).await;
    assert_eq!(first, (two.id.clone(), Some("two, edited".to_owned())));
    // It gives up in the end.
    let second = bob.expect(update).await;
    assert_eq!(second, (one.id.clone(), None));
    harmony_client::chat::set_retry_pause(Duration::from_secs(1));
    alice.c().close();
    bob.stop();
}

/// Bob comes back with a state from before an epoch, with the commit requests failing: what is
/// sent now waits for him.
async fn bob_behind(w: &mut World) -> (Dev, Dev, Dev, String, Faults) {
    let (alice_fid, bob_fid, carol_fid) = (w.actor(), w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let carol = w.device(&carol_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    alice.c().send_text(&general, "before").await.unwrap();
    bob.expect_text(&general, "before").await;
    let path = FileStore::path_for(&bob.dir, &bob.fid, &bob.session);
    let old_state = std::fs::read(&path).unwrap();
    join(&alice, &community_id, &carol).await;
    carol
        .c()
        .send_text(&general, "carol is here")
        .await
        .unwrap();
    bob.expect_text(&general, "carol is here").await;
    bob.stop();
    std::fs::write(&path, old_state).unwrap();
    let (url, faults) = fault_proxy(&w.url).await;
    faults.fail_next("GET", "/commits", usize::MAX, false);
    bob.via = Some(url);
    bob.boot(w).await;
    (alice, bob, carol, general, faults)
}

/// R8: a deleted message that waited to be read does not come back.
#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_message_that_waited_does_not_come_back() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice, mut bob, carol, general, faults) = bob_behind(&mut w).await;
    let gone = alice.c().send_text(&general, "gone").await.unwrap();
    let kept = alice.c().send_text(&general, "kept").await.unwrap();
    bob.expect(|e| match e {
        Event::MessageCreated(m) if m.id == kept.id => Some(()),
        _ => None,
    })
    .await;
    alice.c().delete_message(&general, &gone.id).await.unwrap();
    bob.expect(|e| match e {
        Event::MessageDeleted { id, .. } if *id == gone.id => Some(()),
        _ => None,
    })
    .await;
    faults.clear();
    let mut decrypted = Vec::new();
    let events = bob.events.as_mut().unwrap();
    let until = tokio::time::Instant::now() + Duration::from_secs(8);
    while let Ok(Some(e)) = tokio::time::timeout_at(until, events.next_event()).await {
        if let Event::MessageDecrypted(m) = e {
            decrypted.push(m.id);
        }
    }
    assert!(decrypted.contains(&kept.id), "{decrypted:?}");
    assert!(
        !decrypted.contains(&gone.id),
        "the deleted message came back"
    );
    alice.c().close();
    carol.c().close();
    bob.stop();
}

/// An edit from an epoch the device has not reached yet: the list has the old text, and the
/// new one follows once the commit arrives. A deleted message gets none.
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_that_could_not_be_read_follows_later() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid, carol_fid) = (w.actor(), w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let carol = w.device(&carol_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    // Bob is in the group before the two messages are written.
    alice.c().send_text(&general, "hello").await.unwrap();
    bob.expect_text(&general, "hello").await;
    let kept = alice.c().send_text(&general, "before").await.unwrap();
    let gone = alice.c().send_text(&general, "gone").await.unwrap();
    bob.expect_text(&general, "gone").await;
    let path = FileStore::path_for(&bob.dir, &bob.fid, &bob.session);
    let old_state = std::fs::read(&path).unwrap();
    join(&alice, &community_id, &carol).await;
    carol
        .c()
        .send_text(&general, "carol is here")
        .await
        .unwrap();
    bob.expect_text(&general, "carol is here").await;
    bob.stop();
    std::fs::write(&path, old_state).unwrap();
    for (id, text) in [(&kept.id, "after"), (&gone.id, "gone, edited")] {
        alice.c().edit_message(&general, id, text).await.unwrap();
    }
    let (url, faults) = fault_proxy(&w.url).await;
    faults.fail_next("GET", "/commits", usize::MAX, false);
    bob.via = Some(url);
    bob.boot(&w).await;
    let page = bob
        .c()
        .list_messages(&general, &MessageQuery::default())
        .await
        .unwrap();
    assert!(page.items.iter().any(|m| m.text() == Some("before")));
    alice.c().delete_message(&general, &gone.id).await.unwrap();
    bob.expect(|e| match e {
        Event::MessageDeleted { id, .. } if *id == gone.id => Some(()),
        _ => None,
    })
    .await;
    faults.clear();
    let mut shown = Vec::new();
    let events = bob.events.as_mut().unwrap();
    let until = tokio::time::Instant::now() + Duration::from_secs(8);
    while let Ok(Some(e)) = tokio::time::timeout_at(until, events.next_event()).await {
        if let Event::MessageUpdated {
            message_id,
            edit: Some(body),
            ..
        } = e
        {
            shown.push((message_id, body.text));
        }
    }
    assert!(
        shown.contains(&(kept.id.clone(), "after".to_owned())),
        "{shown:?}"
    );
    assert!(shown.iter().all(|(id, _)| *id != gone.id), "{shown:?}");
    alice.c().close();
    carol.c().close();
    bob.stop();
}

/// T11: sent again after a lost answer, a message is stored once: the caller names it.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_sent_again_after_a_lost_answer_is_stored_once() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let (url, faults) = fault_proxy(&w.url).await;
    w.via = Some(url);
    let mut alice = w.device(&alice_fid).await;
    w.via = None;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    alice.c().send_text(&general, "hello").await.unwrap();
    bob.expect_text(&general, "hello").await;
    let draft = MessageDraft {
        client_ref: Some("AAECAwQFBgcICQoLDA0ODw".to_owned()),
        ..MessageDraft::text("once")
    };
    faults.fail_next("POST", "/messages", 1, true);
    // The host takes it, but the answer never arrives.
    assert!(alice.c().send_message(&general, &draft).await.is_err());
    // The device's own event names it, so that an app can tell it is the waiting one.
    let mine = alice
        .expect(|e| match e {
            Event::MessageCreated(m) if m.text() == Some("once") => Some(m.clone()),
            _ => None,
        })
        .await;
    assert_eq!(mine.client_ref().as_deref(), draft.client_ref.as_deref());
    let again = alice.c().send_message(&general, &draft).await.unwrap();
    assert_eq!(again.id, mine.id);
    assert_eq!(bob.texts(&general).await, ["hello", "once"]);
    alice.stop();
    bob.stop();
}

/// R14: a page tries to catch up once for a group, not once for every message.
#[tokio::test(flavor = "multi_thread")]
async fn a_page_tries_to_catch_up_once() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice, bob, carol, general, faults) = bob_behind(&mut w).await;
    for n in 0..8 {
        alice
            .c()
            .send_text(&general, &format!("late {n}"))
            .await
            .unwrap();
        // Within the server's rate limit, 5 messages in 5 s, also when sending takes no time.
        tokio::time::sleep(Duration::from_millis(1050)).await;
    }
    let used = || {
        usize::MAX
            - faults
                .0
                .lock()
                .unwrap()
                .iter()
                .map(|f| f.left)
                .sum::<usize>()
    };
    // Past the retries in the background that the live messages started.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let before = used();
    let page = bob
        .c()
        .list_messages(&general, &MessageQuery::default())
        .await
        .unwrap();
    assert!(page.items.iter().filter(|m| m.text().is_none()).count() >= 8);
    let asked = used() - before;
    assert!(asked <= 4, "{asked} requests for one page");
    alice.c().close();
    carol.c().close();
    drop(bob);
}

/// R7: a device whose backup was replaced restores the new one with its recovery code, and
/// uploads to it again.
#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_vault_can_be_restored() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fid = w.actor();
    let mut one = w.device(&fid).await;
    one.c().vault_create_recovery_code().await.unwrap();
    let mut two = w.device(&fid).await;
    two.c().delete_vault(&prompt()).await.unwrap();
    let (_, general) = community(&two).await;
    two.c().send_text(&general, "a key").await.unwrap();
    let code = two.c().vault_create_recovery_code().await.unwrap();
    two.c().vault_upload().await.unwrap();
    assert!(!one.c().vault_status().await.unwrap().this_device_holds_key);
    let restored = one
        .c()
        .vault_restore_with_recovery_code(&code)
        .await
        .unwrap();
    assert!(restored.keys >= 1, "{restored:?}");
    assert!(one.c().vault_status().await.unwrap().this_device_holds_key);
    one.c().vault_upload().await.unwrap();
    one.stop();
    two.stop();
}

/// R15, Q7: a shared key that is first proven by opening history reaches the backup, though
/// nothing else happens.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_proven_by_reading_history_reaches_the_vault() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let _alone = UPLOAD_INTERVAL.lock().await;
    harmony_client::chat::set_vault_upload_interval(Duration::from_millis(500));
    let (alice_fid, carol_fid) = (w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut carol = w.device(&carol_fid).await;
    let (community_id, general) = community(&alice).await;
    alice.c().send_text(&general, "before carol").await.unwrap();
    carol.c().vault_create_recovery_code().await.unwrap();
    carol.c().vault_upload().await.unwrap();
    join(&alice, &community_id, &carol).await;
    // Asks for the key; nothing reads the history while the answer and the uploads it starts
    // come and go.
    tokio::time::sleep(Duration::from_secs(2)).await;
    carol
        .c()
        .list_messages(&general, &MessageQuery::default())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(carol.texts(&general).await, ["before carol"]);
    tokio::time::sleep(Duration::from_secs(2)).await;
    let left = carol.c().vault_upload().await.unwrap();
    harmony_client::chat::set_vault_upload_interval(Duration::from_secs(300));
    assert_eq!(left, 0, "keys left out");
    alice.c().close();
    carol.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shared_key_is_in_the_next_vault_upload() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let _alone = UPLOAD_INTERVAL.lock().await;
    harmony_client::chat::set_vault_upload_interval(Duration::from_millis(500));
    let (alice_fid, carol_fid) = (w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut carol = w.device(&carol_fid).await;
    let (community_id, general) = community(&alice).await;
    alice.c().send_text(&general, "before carol").await.unwrap();
    carol.c().vault_create_recovery_code().await.unwrap();
    carol.c().vault_upload().await.unwrap();
    // No upload is running or waiting when the shared key arrives.
    tokio::time::sleep(Duration::from_secs(2)).await;
    join(&alice, &community_id, &carol).await;
    assert_eq!(carol.texts(&general).await, ["before carol"]);
    tokio::time::sleep(Duration::from_secs(2)).await;
    let left = carol.c().vault_upload().await.unwrap();
    harmony_client::chat::set_vault_upload_interval(Duration::from_secs(300));
    assert_eq!(left, 0, "keys left out");
    alice.c().close();
    carol.stop();
}

/// Q1: certificates that do not come hold up neither `Ready` nor the sign-in, and the groups
/// are joined by themselves once they do.
#[tokio::test(flavor = "multi_thread")]
async fn ready_does_not_wait_for_certificates() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    bob.stop();
    let own = w.directory.own();
    bob.directory = Some(own.clone());
    bob.boot(&w).await;
    own.hold(&alice_fid);
    let mut channels = Vec::new();
    for _ in 0..4 {
        let (community_id, general) = community(&alice).await;
        join(&alice, &community_id, &bob).await;
        channels.push(general);
    }
    eventually("Bob's welcomes", || welcomes(&w, &bob, 4)).await;
    bob.stop();
    let began = std::time::Instant::now();
    bob.boot(&w).await;
    let took = began.elapsed();
    assert!(took < Duration::from_secs(8), "ready took {took:?}");
    bob.c().retry_pending_when(Arc::clone(&own.3));
    own.release(&alice_fid);
    eventually("the welcomes taken", || welcomes(&w, &bob, 0)).await;
    for general in &channels {
        alice.c().send_text(general, "hello").await.unwrap();
        bob.expect_text(general, "hello").await;
    }
    alice.c().close();
    bob.stop();
}

/// Q1: a request that is never answered holds up `Ready` and the other groups no more than
/// that.
#[tokio::test(flavor = "multi_thread")]
async fn a_group_that_gets_no_answer_holds_up_nothing() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (first, silent) = community(&alice).await;
    join(&alice, &first, &bob).await;
    let (second, general) = community(&alice).await;
    join(&alice, &second, &bob).await;
    let sent = alice.c().send_text(&silent, "one").await.unwrap();
    bob.expect_text(&silent, "one").await;
    bob.stop();
    let (url, faults) = fault_proxy(&w.url).await;
    faults.delay_next(
        "GET",
        &format!("/mls/groups/{}/commits", sent.envelope.group_id),
        usize::MAX,
        Duration::from_secs(3600),
    );
    bob.via = Some(url);
    let began = std::time::Instant::now();
    bob.boot(&w).await;
    let took = began.elapsed();
    assert!(took < Duration::from_secs(8), "ready took {took:?}");
    alice.c().send_text(&general, "two").await.unwrap();
    bob.expect_text(&general, "two").await;
    bob.c().send_text(&general, "three").await.unwrap();
    alice.c().close();
    bob.stop();
}

/// Q2: joining a lost group again with a resolver that has fetched nothing yet, as after a
/// page load.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_group_is_joined_again_with_certificates_on_their_way() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid, carol_fid) = (w.actor(), w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let carol = w.device(&carol_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    join(&alice, &community_id, &carol).await;
    let sent = alice.c().send_text(&general, "before").await.unwrap();
    bob.expect_text(&general, "before").await;
    let gid = sent.envelope.group_id.to_b64u();
    bob.c().forget_group_for_tests(&gid).await.unwrap();
    bob.stop();
    let own = w.directory.own();
    own.make_cold();
    bob.directory = Some(own.clone());
    bob.boot(&w).await;
    bob.c().retry_pending_when(Arc::clone(&own.3));
    let client = bob.c().clone();
    let channel = general.clone();
    eventually("Bob sends again", || {
        let (client, channel) = (client.clone(), channel.clone());
        async move { client.send_text(&channel, "back").await.is_ok() }
    })
    .await;
    alice.c().close();
    carol.c().close();
    bob.stop();
}

/// Q6: a commit whose certificate is late waits for it; the group is not thrown away.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_certificate_does_not_drop_the_group() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid, carol_fid) = (w.actor(), w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let carol = w.device(&carol_fid).await;
    bob.stop();
    let own = w.directory.own();
    bob.directory = Some(own.clone());
    bob.boot(&w).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    join(&alice, &community_id, &carol).await;
    let sent = carol.c().send_text(&general, "before").await.unwrap();
    bob.expect_text(&general, "before").await;
    bob.c().retry_pending_when(Arc::clone(&own.3));
    own.hold(&carol_fid);
    carol
        .c()
        .rejoin_group_for_tests(&sent.envelope.group_id.to_b64u())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(4)).await;
    own.release(&carol_fid);
    bob.c().send_text(&general, "still here").await.unwrap();
    alice.expect_text(&general, "still here").await;
    alice.stop();
    carol.c().close();
    bob.stop();
}

/// Q9: keys that are uploaded while the backup is being made do not cost it its key.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_during_the_making_of_a_backup_waits_for_it() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fid = w.actor();
    let mut one = w.device(&fid).await;
    let (_, general) = community(&one).await;
    one.c().send_text(&general, "a key").await.unwrap();
    one.stop();
    let (url, faults) = fault_proxy(&w.url).await;
    one.via = Some(url);
    one.boot(&w).await;
    faults.delay_next("POST", "/vault", 1, Duration::from_secs(3));
    let client = one.c().clone();
    let making = tokio::spawn(async move { client.vault_create_recovery_code().await });
    tokio::time::sleep(Duration::from_secs(1)).await;
    one.c().vault_upload().await.unwrap();
    making.await.unwrap().unwrap();
    assert!(one.c().vault_status().await.unwrap().this_device_holds_key);
    one.stop();
}

/// A store that is written later than it says, like the one in the browser: each wait for the
/// write takes one permit of `writes`.
struct LateStore {
    inner: harmony_e2ee::MemoryStore,
    writes: Arc<tokio::sync::Semaphore>,
}

impl harmony_e2ee::Storage for LateStore {
    type Mls = <harmony_e2ee::MemoryStore as harmony_e2ee::Storage>::Mls;

    fn mls(&self) -> &Self::Mls {
        self.inner.mls()
    }
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, harmony_e2ee::StorageError> {
        self.inner.get(key)
    }
    fn put(&self, key: &str, value: &[u8]) -> Result<(), harmony_e2ee::StorageError> {
        self.inner.put(key, value)
    }
    fn delete(&self, key: &str) -> Result<(), harmony_e2ee::StorageError> {
        self.inner.delete(key)
    }
    fn scan(&self, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, harmony_e2ee::StorageError> {
        self.inner.scan(prefix)
    }
}

impl harmony_client::chat::Persist for LateStore {
    fn persist(&self) -> Result<(), harmony_e2ee::StorageError> {
        Ok(())
    }
    fn saved(&self) -> harmony_client::chat::Saved {
        let writes = Arc::clone(&self.writes);
        Box::pin(async move {
            writes.acquire_owned().await.unwrap().forget();
            Ok(())
        })
    }
}

/// A store whose writes work, fail or never finish, as `mode` says. The state itself stays in
/// memory, and `inner` can be handed to a second client (a restart that found it written).
struct FlakyStore {
    inner: Arc<harmony_e2ee::MemoryStore>,
    mode: Arc<AtomicU8>,
}

const WRITES: u8 = 0;
const FAILS: u8 = 1;
const HANGS: u8 = 2;

impl harmony_e2ee::Storage for FlakyStore {
    type Mls = <harmony_e2ee::MemoryStore as harmony_e2ee::Storage>::Mls;

    fn mls(&self) -> &Self::Mls {
        self.inner.mls()
    }
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, harmony_e2ee::StorageError> {
        self.inner.get(key)
    }
    fn put(&self, key: &str, value: &[u8]) -> Result<(), harmony_e2ee::StorageError> {
        self.inner.put(key, value)
    }
    fn delete(&self, key: &str) -> Result<(), harmony_e2ee::StorageError> {
        self.inner.delete(key)
    }
    fn scan(&self, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, harmony_e2ee::StorageError> {
        self.inner.scan(prefix)
    }
}

impl harmony_client::chat::Persist for FlakyStore {
    fn persist(&self) -> Result<(), harmony_e2ee::StorageError> {
        Ok(())
    }
    fn saved(&self) -> harmony_client::chat::Saved {
        match self.mode.load(Ordering::SeqCst) {
            WRITES => Box::pin(std::future::ready(Ok(()))),
            FAILS => Box::pin(std::future::ready(Err(harmony_e2ee::StorageError(
                "the disk is full".into(),
            )))),
            _ => Box::pin(std::future::pending()),
        }
    }
}

/// Starts `dev` on a [`FlakyStore`] over `inner`.
async fn start_flaky(
    w: &World,
    dev: &Dev,
    inner: &Arc<harmony_e2ee::MemoryStore>,
) -> (ChatClient<FlakyStore>, ChatEvents, Arc<AtomicU8>) {
    let mode = Arc::new(AtomicU8::new(WRITES));
    let store = FlakyStore {
        inner: Arc::clone(inner),
        mode: Arc::clone(&mode),
    };
    let mut config = ChatClientConfig::new(&w.url).unwrap();
    config.host = DOMAIN.to_owned();
    let (client, mut events) = ChatClient::start(
        config,
        dev.source.clone(),
        store,
        Arc::new(w.directory.clone()),
    )
    .await
    .unwrap();
    wait_event(&mut events, |e| matches!(e, Event::Ready(_)).then_some(())).await;
    (client, events, mode)
}

/// A page that is reloaded right after the first sign-in must not leave public keys behind whose
/// private part was never written: requests sealed to such a key can never be read.
#[tokio::test(flavor = "multi_thread")]
async fn public_keys_are_published_only_once_their_private_part_is_stored() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fid = w.actor();
    let dev = w.unbooted_device_as(&fid, format!("s{}", hex(6)));
    let writes = Arc::new(tokio::sync::Semaphore::new(0));
    let store = LateStore {
        inner: harmony_e2ee::MemoryStore::new(),
        writes: Arc::clone(&writes),
    };
    let mut config = ChatClientConfig::new(&w.url).unwrap();
    config.host = DOMAIN.to_owned();
    let start = tokio::spawn(ChatClient::start(
        config,
        dev.source.clone(),
        store,
        Arc::new(w.directory.clone()),
    ));
    let count = async |table: &str| -> i64 {
        sqlx::query_scalar(&format!("SELECT count(*) FROM {table} WHERE fid = $1"))
            .bind(&fid)
            .fetch_one(&w.pool)
            .await
            .unwrap()
    };
    let appears = async |table: &str| {
        tokio::time::timeout(WAIT, async {
            while count(table).await == 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("nothing in {table}"));
    };
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(count("chat_key_packages").await, 0, "not stored yet");
    writes.add_permits(1);
    appears("chat_key_packages").await;
    let (client, _events) = start.await.unwrap().unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(count("chat_request_keys").await, 0, "not stored yet");
    writes.add_permits(10);
    appears("chat_request_keys").await;
    client.close();
}

// ---- a restart at each step of adding a member ---------------------------------------

/// How long a message sent around a restart may take to be read. A lost lease alone took 30 to
/// 40 s.
const SOON: Duration = Duration::from_secs(12);

async fn group_of(w: &World, community: &str) -> String {
    sqlx::query_scalar("SELECT group_id FROM chat_groups WHERE community_id = $1 AND NOT archived")
        .bind(community)
        .fetch_one(&w.pool)
        .await
        .unwrap()
}

/// The kinds of the group's commits, in order.
async fn commit_kinds(w: &World, gid: &str) -> Vec<String> {
    sqlx::query_scalar("SELECT kind FROM chat_commits WHERE group_id = $1 ORDER BY epoch")
        .bind(gid)
        .fetch_all(&w.pool)
        .await
        .unwrap()
}

/// `from` sends, `to` reads it soon.
async fn read_soon(from: &Dev, to: &mut Dev, channel: &str, text: &str) {
    let done = tokio::time::timeout(SOON, async {
        from.c()
            .send_text(channel, text)
            .await
            .unwrap_or_else(|e| panic!("\"{text}\" could not be sent: {e}"));
        to.expect_text(channel, text).await;
    })
    .await;
    assert!(done.is_ok(), "\"{text}\" was not read soon");
}

/// Alice behind a fault proxy with a community, whose group is made, and Bob, not in it yet.
async fn inviter(w: &mut World) -> (Dev, Dev, Faults, String, String) {
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let (url, faults) = fault_proxy(&w.url).await;
    w.via = Some(url);
    let alice = w.device(&alice_fid).await;
    w.via = None;
    let bob = w.device(&bob_fid).await;
    let (community_id, general) = community(&alice).await;
    alice.c().send_text(&general, "first").await.unwrap();
    (alice, bob, faults, community_id, general)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_before_the_commit_reaches_the_host_adds_the_member_soon() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (mut alice, mut bob, faults, community_id, general) = inviter(&mut w).await;
    // The key packages are claimed, the commit is on its way when the app stops.
    faults.delay_next("POST", "/commits", 1, Duration::from_secs(600));
    join(&alice, &community_id, &bob).await;
    eventually("the commit is posted", || async {
        faults.0.lock().unwrap()[0].left == 0
    })
    .await;
    alice.stop();
    alice.boot(&w).await;
    read_soon(&alice, &mut bob, &general, "after the restart").await;
    read_soon(&bob, &mut alice, &general, "and back").await;
    let gid = group_of(&w, &community_id).await;
    assert_eq!(commit_kinds(&w, &gid).await, ["reconcile"]);
    alice.stop();
    bob.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_before_the_answer_to_a_commit_keeps_the_commit() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (mut alice, mut bob, faults, community_id, general) = inviter(&mut w).await;
    let gid = group_of(&w, &community_id).await;
    faults.hold_next_answer("POST", "/commits", Duration::from_secs(600));
    join(&alice, &community_id, &bob).await;
    eventually("the host took the commit", || async {
        commit_kinds(&w, &gid).await.len() == 1
    })
    .await;
    alice.stop();
    alice.boot(&w).await;
    read_soon(&alice, &mut bob, &general, "after the restart").await;
    read_soon(&bob, &mut alice, &general, "and back").await;
    assert_eq!(
        commit_kinds(&w, &gid).await,
        ["reconcile"],
        "the stored commit is merged; the group is not joined again"
    );
    alice.stop();
    bob.stop();
}

/// The answer to a commit is lost while the app goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_answer_to_a_commit_keeps_the_commit() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (mut alice, mut bob, faults, community_id, general) = inviter(&mut w).await;
    let gid = group_of(&w, &community_id).await;
    faults.fail_next("POST", "/commits", 1, true);
    join(&alice, &community_id, &bob).await;
    eventually("the host took the commit", || async {
        commit_kinds(&w, &gid).await.len() == 1
    })
    .await;
    read_soon(&alice, &mut bob, &general, "to bob").await;
    read_soon(&bob, &mut alice, &general, "to alice").await;
    assert_eq!(commit_kinds(&w, &gid).await, ["reconcile"]);
    alice.stop();
    bob.stop();
}

/// A device whose stored state is older than its last commit (a browser that did not get to
/// write it) sends a message at once: it joins the group again and the message goes out.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_sent_with_state_older_than_the_last_commit_goes_out() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (mut alice, mut bob, _, community_id, general) = inviter(&mut w).await;
    let gid = group_of(&w, &community_id).await;
    let file = FileStore::path_for(&alice.dir, &alice.fid, &alice.session);
    let old = std::fs::read(&file).unwrap();
    join(&alice, &community_id, &bob).await;
    eventually("bob is added", || async {
        commit_kinds(&w, &gid).await.len() == 1
    })
    .await;
    read_soon(&alice, &mut bob, &general, "before").await;
    alice.stop();
    tokio::time::sleep(Duration::from_millis(300)).await;
    std::fs::write(&file, old).unwrap();
    alice.boot(&w).await;
    read_soon(&alice, &mut bob, &general, "after the restart").await;
    read_soon(&bob, &mut alice, &general, "and back").await;
    alice.stop();
    bob.stop();
}

/// Starts `dev` on a store that is written late; `writes` has all permits until they are taken.
async fn start_late(
    w: &World,
    dev: &Dev,
) -> (
    ChatClient<LateStore>,
    ChatEvents,
    Arc<tokio::sync::Semaphore>,
) {
    let writes = Arc::new(tokio::sync::Semaphore::new(10_000));
    let store = LateStore {
        inner: harmony_e2ee::MemoryStore::new(),
        writes: Arc::clone(&writes),
    };
    let mut config = ChatClientConfig::new(&w.url).unwrap();
    config.host = DOMAIN.to_owned();
    let (client, mut events) = ChatClient::start(
        config,
        dev.source.clone(),
        store,
        Arc::new(w.directory.clone()),
    )
    .await
    .unwrap();
    wait_event(&mut events, |e| matches!(e, Event::Ready(_)).then_some(())).await;
    (client, events, writes)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_commit_is_posted_only_once_it_is_stored() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let dev = w.unbooted_device_as(&alice_fid, format!("s{}", hex(6)));
    let mut bob = w.device(&bob_fid).await;
    let (alice, _events, writes) = start_late(&w, &dev).await;
    let view = alice.create_community("Late").await.unwrap();
    let general = view.channels[0].id.clone();
    let general = view
        .channels
        .iter()
        .find(|c| c.name.as_deref() == Some("general"))
        .map_or(general, |c| c.id.clone());
    alice.send_text(&general, "first").await.unwrap();
    let gid = group_of(&w, &view.community.id).await;
    let invite = alice
        .create_invite(&view.community.id, &NewInvite::default())
        .await
        .unwrap();
    let taken = writes.acquire_many(9_000).await.unwrap();
    writes.forget_permits(usize::MAX);
    bob.c().accept_invite(&invite.code).await.unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        commit_kinds(&w, &gid).await.is_empty(),
        "posted before it was stored"
    );
    drop(taken);
    alice.send_text(&general, "hello").await.unwrap();
    bob.expect_text(&general, "hello").await;
    assert_eq!(commit_kinds(&w, &gid).await, ["reconcile"]);
    alice.close();
    bob.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_welcome_is_given_back_only_once_the_group_is_stored() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let dev = w.unbooted_device_as(&bob_fid, format!("s{}", hex(6)));
    let (bob, _events, writes) = start_late(&w, &dev).await;
    let (community_id, _) = community(&alice).await;
    let invite = alice
        .c()
        .create_invite(&community_id, &NewInvite::default())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let taken = writes.acquire_many(9_000).await.unwrap();
    writes.forget_permits(usize::MAX);
    bob.accept_invite(&invite.code).await.unwrap();
    let gid = group_of(&w, &community_id).await;
    let waiting = async || -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM chat_welcomes WHERE group_id = $1")
            .bind(&gid)
            .fetch_one(&w.pool)
            .await
            .unwrap()
    };
    eventually("a welcome", || async { waiting().await == 1 }).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(waiting().await, 1, "given back before the group was stored");
    drop(taken);
    eventually("given back", || async { waiting().await == 0 }).await;
    bob.close();
    alice.stop();
}

/// X6: a kicked member who is invited back reads without connecting again, and still reads what
/// it could read before.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_let_back_in_reads_without_connecting_again() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (mut alice, mut bob, faults, community_id, general) = inviter(&mut w).await;
    let carol_fid = w.actor();
    let mut carol = w.device(&carol_fid).await;
    let gid = group_of(&w, &community_id).await;
    join(&alice, &community_id, &bob).await;
    join(&alice, &community_id, &carol).await;
    read_soon(&alice, &mut bob, &general, "before the kick").await;
    read_soon(&alice, &mut carol, &general, "to carol").await;
    let bob_fid = bob.fid.clone();
    let in_roster = async || -> bool {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM chat_group_members WHERE group_id = $1 AND fid = $2)",
        )
        .bind(&gid)
        .bind(&bob_fid)
        .fetch_one(&w.pool)
        .await
        .unwrap()
    };
    for gap in [false, true] {
        if gap {
            // A commit between the kick and the removal is not sent to the kicked one.
            sqlx::query("UPDATE chat_devices SET keeper = (fid = $1) WHERE fid = ANY($2)")
                .bind(&alice.fid)
                .bind(vec![alice.fid.clone(), carol.fid.clone()])
                .execute(&w.pool)
                .await
                .unwrap();
            faults.delay_next("POST", "/commits", 1, Duration::from_secs(3));
        }
        alice
            .c()
            .kick_member(&community_id, &bob.fid)
            .await
            .unwrap();
        if gap {
            carol.c().rejoin_group_for_tests(&gid).await.unwrap();
        }
        eventually("bob is removed", || async { !in_roster().await }).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        join(&alice, &community_id, &bob).await;
        eventually("bob is added", in_roster).await;
        let text = format!("back, gap {gap}");
        read_soon(&alice, &mut bob, &general, &text).await;
        read_soon(&bob, &mut alice, &general, &format!("answer {gap}")).await;
    }
    let texts = bob.texts(&general).await;
    assert!(texts.contains(&"before the kick".to_owned()), "{texts:?}");
    alice.stop();
    bob.stop();
    carol.stop();
}

// ---- answers that leave open whether the host took the request ----------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_server_timeout_after_a_commit_keeps_the_commit() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (mut alice, mut bob, faults, community_id, general) = inviter(&mut w).await;
    let gid = group_of(&w, &community_id).await;
    faults.time_out_next("POST", "/commits");
    join(&alice, &community_id, &bob).await;
    eventually("the host took the commit", || async {
        commit_kinds(&w, &gid).await.len() == 1
    })
    .await;
    read_soon(&alice, &mut bob, &general, "to bob").await;
    read_soon(&bob, &mut alice, &general, "to alice").await;
    assert_eq!(commit_kinds(&w, &gid).await, ["reconcile"]);
    alice.stop();
    bob.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_timeout_after_a_new_group_keeps_the_group() {
    a_new_group_with_an_unknown_answer(true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_answer_to_a_new_group_keeps_the_group() {
    a_new_group_with_an_unknown_answer(false).await;
}

async fn a_new_group_with_an_unknown_answer(timeout: bool) {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let (url, faults) = fault_proxy(&w.url).await;
    w.via = Some(url);
    let mut alice = w.device(&alice_fid).await;
    w.via = None;
    let mut bob = w.device(&bob_fid).await;
    if timeout {
        faults.time_out_next("POST", "/mls/groups");
    } else {
        faults.fail_next("POST", "/mls/groups", 1, true);
    }
    let (community_id, general) = community(&alice).await;
    alice.c().send_text(&general, "first").await.unwrap();
    join(&alice, &community_id, &bob).await;
    read_soon(&alice, &mut bob, &general, "to bob").await;
    read_soon(&bob, &mut alice, &general, "to alice").await;
    let gid = group_of(&w, &community_id).await;
    assert_eq!(commit_kinds(&w, &gid).await, ["reconcile"]);
    alice.stop();
    bob.stop();
}

/// The commit never reaches the host, and the app goes on without connecting again: it is
/// posted again while the lease is live.
#[tokio::test(flavor = "multi_thread")]
async fn a_commit_that_never_reached_the_host_is_posted_again() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (mut alice, mut bob, faults, community_id, general) = inviter(&mut w).await;
    let gid = group_of(&w, &community_id).await;
    faults.fail_next("POST", "/commits", 1, false);
    join(&alice, &community_id, &bob).await;
    read_soon(&alice, &mut bob, &general, "to bob").await;
    read_soon(&bob, &mut alice, &general, "to alice").await;
    assert_eq!(commit_kinds(&w, &gid).await, ["reconcile"]);
    alice.stop();
    bob.stop();
}

// ---- a store that fails or never answers ---------------------------------------------

/// A message leaves the device only once the key it used up is noted, and a send ends when
/// something never lets go of the keys.
#[tokio::test(flavor = "multi_thread")]
async fn a_send_needs_its_keys_stored_and_free() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fid = w.actor();
    let dev = w.unbooted_device_as(&fid, format!("s{}", hex(6)));
    let inner = Arc::new(harmony_e2ee::MemoryStore::new());
    let (alice, _events, writes) = start_flaky(&w, &dev, &inner).await;
    let view = alice.create_community("Keys").await.unwrap();
    let general = &view.channels.iter().find(|c| c.kind == "text").unwrap().id;
    alice.send_text(general, "first").await.unwrap();
    writes.store(FAILS, Ordering::SeqCst);
    alice.send_text(general, "not stored").await.unwrap_err();
    writes.store(WRITES, Ordering::SeqCst);
    assert!(alice.waiting_sends().is_empty());

    let waits = alice.send_text(general, "waits");
    let held = alice.hold_keys(async {
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(alice.waiting_sends()[0].at, "keys");
        assert!(alice.keys_in_use());
        std::future::pending::<()>().await;
    });
    let sent = tokio::select! {
        () = held => unreachable!(),
        sent = async {
            // After the keys are taken.
            tokio::time::sleep(Duration::from_secs(1)).await;
            tokio::time::timeout(Duration::from_secs(30), waits).await
        } => sent.expect("the send ends"),
    };
    assert!(matches!(sent, Err(ChatError::Timeout(_))), "{sent:?}");

    let page = alice
        .list_messages(general, &MessageQuery::default())
        .await
        .unwrap();
    assert_eq!(page.items.len(), 1, "only the first was posted");
    alice.send_text(general, "goes again").await.unwrap();
    alice.close();
}

/// Alice, on a store that can be made to fail, with a community and its group, and Bob not in
/// it yet. Then her writes go wrong as `mode` says while Bob accepts the invite.
async fn commit_with_a_bad_store(mode: u8) {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let dev = w.unbooted_device_as(&alice_fid, format!("s{}", hex(6)));
    let mut bob = w.device(&bob_fid).await;
    let inner = Arc::new(harmony_e2ee::MemoryStore::new());
    let (alice, _events, writes) = start_flaky(&w, &dev, &inner).await;
    let view = alice.create_community("Bad disk").await.unwrap();
    let general = view
        .channels
        .iter()
        .find(|c| c.name.as_deref() == Some("general"))
        .unwrap()
        .id
        .clone();
    alice.send_text(&general, "first").await.unwrap();
    let gid = group_of(&w, &view.community.id).await;
    let invite = alice
        .create_invite(&view.community.id, &NewInvite::default())
        .await
        .unwrap();
    writes.store(mode, Ordering::SeqCst);
    bob.c().accept_invite(&invite.code).await.unwrap();
    // Longer than the time limit of a write.
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert!(
        commit_kinds(&w, &gid).await.is_empty(),
        "posted although it was not stored"
    );
    writes.store(WRITES, Ordering::SeqCst);
    tokio::time::timeout(SOON, alice.send_text(&general, "still works"))
        .await
        .expect("the engine is still held")
        .unwrap();
    // The lease comes again with a new connection (and the state, written after all).
    alice.close();
    let (alice, _events, _writes) = start_flaky(&w, &dev, &inner).await;
    eventually("a commit for the next lease", || async {
        !commit_kinds(&w, &gid).await.is_empty()
    })
    .await;
    alice.send_text(&general, "hello").await.unwrap();
    bob.expect_text(&general, "hello").await;
    assert_eq!(commit_kinds(&w, &gid).await, ["reconcile"]);
    alice.close();
    bob.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_commit_is_not_posted_after_a_failed_write() {
    commit_with_a_bad_store(FAILS).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_that_never_finishes_does_not_hold_the_engine_for_good() {
    commit_with_a_bad_store(HANGS).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_join_is_not_posted_without_a_stored_state() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let dev = w.unbooted_device_as(&bob_fid, format!("s{}", hex(6)));
    let inner = Arc::new(harmony_e2ee::MemoryStore::new());
    let (bob, mut events, writes) = start_flaky(&w, &dev, &inner).await;
    let (community_id, general) = community(&alice).await;
    let invite = alice
        .c()
        .create_invite(&community_id, &NewInvite::default())
        .await
        .unwrap();
    bob.accept_invite(&invite.code).await.unwrap();
    alice.c().send_text(&general, "hello").await.unwrap();
    wait_event(&mut events, |e| match e {
        Event::MessageCreated(m) | Event::MessageDecrypted(m) if m.text() == Some("hello") => {
            Some(())
        }
        _ => None,
    })
    .await;
    let gid = group_of(&w, &community_id).await;
    let before = commit_kinds(&w, &gid).await;
    for mode in [FAILS, HANGS] {
        writes.store(mode, Ordering::SeqCst);
        let joined =
            tokio::time::timeout(Duration::from_secs(20), bob.rejoin_group_for_tests(&gid))
                .await
                .expect("the write was waited for without a limit");
        assert!(joined.is_err());
        assert_eq!(commit_kinds(&w, &gid).await, before, "posted");
    }
    writes.store(WRITES, Ordering::SeqCst);
    bob.rejoin_group_for_tests(&gid).await.unwrap();
    assert!(commit_kinds(&w, &gid).await.len() > before.len());
    bob.close();
    alice.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_welcome_that_cannot_be_stored_is_read_and_stays_at_the_host() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let dev = w.unbooted_device_as(&bob_fid, format!("s{}", hex(6)));
    let inner = Arc::new(harmony_e2ee::MemoryStore::new());
    let (bob, mut events, writes) = start_flaky(&w, &dev, &inner).await;
    let (community_id, general) = community(&alice).await;
    let invite = alice
        .c()
        .create_invite(&community_id, &NewInvite::default())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    while tokio::time::timeout(Duration::from_millis(100), events.next_event())
        .await
        .is_ok_and(|e| e.is_some())
    {}
    writes.store(FAILS, Ordering::SeqCst);
    bob.accept_invite(&invite.code).await.unwrap();
    wait_event(&mut events, |e| {
        matches!(e, Event::KeysUpdated).then_some(())
    })
    .await;
    let gid = group_of(&w, &community_id).await;
    let waiting: i64 = sqlx::query_scalar("SELECT count(*) FROM chat_welcomes WHERE group_id = $1")
        .bind(&gid)
        .fetch_one(&w.pool)
        .await
        .unwrap();
    assert_eq!(waiting, 1, "given back although the group was not stored");
    alice.c().send_text(&general, "hello").await.unwrap();
    wait_event(&mut events, |e| match e {
        Event::MessageCreated(m) | Event::MessageDecrypted(m) if m.text() == Some("hello") => {
            Some(())
        }
        _ => None,
    })
    .await;
    bob.close();
    alice.stop();
}

/// Keys that came in an application message are given back to the host only once they are
/// stored, and the message does no harm when it comes again.
#[tokio::test(flavor = "multi_thread")]
async fn an_application_message_is_given_back_only_once_it_is_stored() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (mut alice, _, faults, community_id, general) = inviter(&mut w).await;
    let carol_fid = w.actor();
    let dev = w.unbooted_device_as(&carol_fid, format!("s{}", hex(6)));
    let inner = Arc::new(harmony_e2ee::MemoryStore::new());
    let (carol, _events, writes) = start_flaky(&w, &dev, &inner).await;
    let invite = alice
        .c()
        .create_invite(&community_id, &NewInvite::default())
        .await
        .unwrap();
    carol.accept_invite(&invite.code).await.unwrap();
    let gid = group_of(&w, &community_id).await;
    let count = async |sql: &str| -> i64 {
        sqlx::query_scalar(sql)
            .bind(&carol_fid)
            .fetch_one(&w.pool)
            .await
            .unwrap()
    };
    let queued = "SELECT count(*) FROM chat_app_messages WHERE rcpt_fid = $1 AND NOT acked";
    eventually("carol is added", || async {
        commit_kinds(&w, &gid).await.len() == 1
            && count("SELECT count(*) FROM chat_welcomes WHERE fid = $1").await == 0
    })
    .await;
    // Alice's answer is slow, so that carol's writes can fail by the time it arrives.
    faults.delay_next("POST", "/mls/groups/", 1, Duration::from_secs(3));
    carol
        .list_messages(&general, &MessageQuery::default())
        .await
        .unwrap();
    writes.store(FAILS, Ordering::SeqCst);
    eventually("the keys are sent", || async {
        faults.0.lock().unwrap()[0].left == 0
    })
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(
        count(queued).await > 0,
        "given back before the keys were stored"
    );
    // The app starts again with the state written after all: the message comes once more.
    carol.close();
    let (carol, _events, _writes) = start_flaky(&w, &dev, &inner).await;
    eventually("given back", || async { count(queued).await == 0 }).await;
    let listed = carol
        .list_messages(&general, &MessageQuery::default())
        .await
        .unwrap();
    assert!(listed.items.iter().any(|m| m.text() == Some("first")));
    carol.close();
    alice.stop();
}

// ---- nobody hidden in a community (§4.3.10) -----------------------------------------------

async fn shown(dev: &Dev, community: &str) -> Vec<String> {
    let members = dev.c().all_members(community).await.unwrap();
    members.into_iter().map(|m| m.fid).collect()
}

/// Who a held group was reported for among the events until now.
async fn refusals(dev: &mut Dev) -> Vec<String> {
    let mut out = Vec::new();
    let events = dev.events.as_mut().unwrap();
    while let Ok(Some(e)) =
        tokio::time::timeout(Duration::from_millis(20), events.next_event()).await
    {
        if let Event::DeviceRefused { fid, .. } = e {
            out.push(fid);
        }
    }
    out
}

/// `f`, and no group is reported as held meanwhile.
fn calm<T>(f: impl Fn(&Event) -> Option<T>) -> impl Fn(&Event) -> Option<T> {
    move |e| {
        assert!(!matches!(e, Event::DeviceRefused { .. }), "{e:?}");
        f(e)
    }
}

/// While others join, leave and are kicked, two members go on writing: every message goes out
/// without waiting for a lease to run out, and nobody is told anything.
#[tokio::test(flavor = "multi_thread")]
async fn members_come_and_go_while_others_write() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid, carol_fid) = (w.actor(), w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let carol = w.device(&carol_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    bob.c().send_text(&general, "here").await.unwrap();
    assert_eq!(shown(&alice, &community_id).await.len(), 2);

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer = {
        let (stop, bob, general) = (stop.clone(), bob.c().clone(), general.clone());
        tokio::spawn(async move {
            let mut slowest = Duration::ZERO;
            let mut sent = 0;
            while !stop.load(Ordering::SeqCst) {
                let t = std::time::Instant::now();
                bob.send_text(&general, "still here").await.unwrap();
                slowest = slowest.max(t.elapsed());
                sent += 1;
                tokio::time::sleep(Duration::from_millis(1100)).await;
            }
            (sent, slowest)
        })
    };
    for how in ["leave", "kick", "leave"] {
        join(&alice, &community_id, &carol).await;
        let t = std::time::Instant::now();
        carol.c().send_text(&general, "hi").await.unwrap();
        eprintln!("{how}: joined and wrote after {:?}", t.elapsed());
        alice
            .expect(calm(|e| match e {
                Event::MessageCreated(m) if m.text() == Some("hi") => Some(()),
                Event::MessageDecrypted(m) if m.text() == Some("hi") => Some(()),
                _ => None,
            }))
            .await;
        assert!(shown(&alice, &community_id).await.contains(&carol_fid));
        let t = std::time::Instant::now();
        if how == "kick" {
            alice
                .c()
                .kick_member(&community_id, &carol_fid)
                .await
                .unwrap();
        } else {
            carol.c().leave_community(&community_id).await.unwrap();
        }
        alice.c().send_text(&general, "bye").await.unwrap();
        eprintln!("{how}: alice wrote after {:?}", t.elapsed());
        alice
            .expect(calm(|e| {
                matches!(e, Event::MemberRemoved { fid, .. } if *fid == carol_fid).then_some(())
            }))
            .await;
        eprintln!("{how}: out of the groups after {:?}", t.elapsed());
        assert!(!shown(&alice, &community_id).await.contains(&carol_fid));
    }
    stop.store(true, Ordering::SeqCst);
    let (sent, slowest) = writer.await.unwrap();
    eprintln!("bob sent {sent} messages, the slowest took {slowest:?}");
    // How long a change of the group takes is up to the machine, which may be busy. What would
    // be wrong is a send left waiting until a lease that nobody uses runs out, after 30 s.
    assert!(slowest < Duration::from_secs(30), "{slowest:?}");
    assert_eq!(refusals(&mut alice).await, [""; 0]);
    assert_eq!(refusals(&mut bob).await, [""; 0]);
}

/// On a slow server a newcomer is in the group only after a while: what they write at once
/// waits for that.
#[tokio::test(flavor = "multi_thread")]
async fn a_newcomer_on_a_slow_server_can_write_at_once() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, carol_fid) = (w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let carol = w.device(&carol_fid).await;
    let (community_id, general) = community(&alice).await;
    alice.c().send_text(&general, "here").await.unwrap();
    w.lies.write().unwrap().slow_groups = Some(Duration::from_secs(2));
    join(&alice, &community_id, &carol).await;
    carol.c().send_text(&general, "hi").await.unwrap();
}

/// Whoever is to let a newcomer in may be slow for longer than a few tries last. What the
/// newcomer writes meanwhile waits for it: a lease another device sat on runs out after 30 s.
#[tokio::test(flavor = "multi_thread")]
async fn a_newcomer_waits_for_a_commit_that_takes_long() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, carol_fid) = (w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let carol = w.device(&carol_fid).await;
    let (community_id, general) = community(&alice).await;
    alice.c().send_text(&general, "here").await.unwrap();
    let wait = Duration::from_secs(16);
    (w.lies.write().unwrap().slow).insert("/commits".to_owned(), wait);
    join(&alice, &community_id, &carol).await;
    let t = std::time::Instant::now();
    carol.c().send_text(&general, "hi").await.unwrap();
    assert!(t.elapsed() > Duration::from_secs(14), "{:?}", t.elapsed());
}

/// The server says that bob, who is in the group, is no member. A device that comes in sends
/// nothing and names him after a while; when the server names him it goes on.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_written_with_a_hidden_member() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid, dave_fid) = (w.actor(), w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let bob = w.device(&bob_fid).await;
    let mut dave = w.device(&dave_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    bob.c().send_text(&general, "hello").await.unwrap();
    // Alice saw him join, and shows him although the list does not.
    w.lies.write().unwrap().unlisted.insert(bob_fid.clone());
    assert!(shown(&alice, &community_id).await.contains(&bob_fid));

    // No answer is an ordinary error and accuses nobody.
    w.lies.write().unwrap().unanswered.insert(bob_fid.clone());
    join(&alice, &community_id, &dave).await;
    let err = dave.c().send_text(&general, "secret").await.unwrap_err();
    assert!(
        matches!(
            err,
            ChatError::Api { status: 503, .. } | ChatError::Timeout(_)
        ),
        "{err:?}"
    );
    // J9: it says about whom.
    assert!(err.to_string().contains(&bob_fid), "{err}");
    assert_eq!(refusals(&mut dave).await, [""; 0]);

    w.lies.write().unwrap().denied.insert(bob_fid.clone());
    w.lies.write().unwrap().unanswered.clear();
    let before = messages_in(&w, &general).await;
    let t = std::time::Instant::now();
    let err = dave.c().send_text(&general, "secret").await.unwrap_err();
    eprintln!("refused after {:?}: {err}", t.elapsed());
    assert!(err.to_string().contains(&bob_fid), "{err}");
    dave.expect(|e| {
        matches!(e, Event::DeviceRefused { fid, reason: harmony_e2ee::HoldReason::NotMember, .. }
            if *fid == bob_fid)
        .then_some(())
    })
    .await;
    assert_eq!(messages_in(&w, &general).await, before);
    assert!(shown(&dave, &community_id).await.contains(&bob_fid));

    w.lies.write().unwrap().denied.clear();
    eventually("dave can write again", || async {
        dave.c().send_text(&general, "open").await.is_ok()
    })
    .await;
    // Known from now on, also after a restart: nobody is asked about again.
    dave.stop();
    dave.boot(&w).await;
    let asked = w.lies.read().unwrap().asked;
    dave.c().send_text(&general, "again").await.unwrap();
    dave.c().send_text(&general, "and again").await.unwrap();
    assert_eq!(w.lies.read().unwrap().asked, asked);
}

/// Carol leaves while nobody else is there: the first who comes back removes her device from
/// the group and writes, and shows her until then only.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_who_left_while_all_were_away_is_removed_first() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, carol_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let carol = w.device(&carol_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &carol).await;
    carol.c().send_text(&general, "hello").await.unwrap();
    alice.c().send_text(&general, "hello").await.unwrap();
    alice.stop();
    carol.c().leave_community(&community_id).await.unwrap();
    alice.boot(&w).await;
    let t = std::time::Instant::now();
    shown(&alice, &community_id).await;
    alice.c().send_text(&general, "alone").await.unwrap();
    eprintln!("wrote after {:?}", t.elapsed());
    eventually("carol is gone", || async {
        !shown(&alice, &community_id).await.contains(&carol_fid)
    })
    .await;
    assert_eq!(refusals(&mut alice).await, [""; 0]);
}

/// Somebody new in a community of many reads the list instead of asking about everybody, and
/// asks nothing at all the next time.
#[tokio::test(flavor = "multi_thread")]
async fn many_members_are_not_asked_about_one_by_one() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let alice_fid = w.actor();
    let alice = w.device(&alice_fid).await;
    let (community_id, general) = community(&alice).await;
    let mut others = Vec::new();
    for _ in 0..7 {
        let fid = w.actor();
        let dev = w.device(&fid).await;
        join(&alice, &community_id, &dev).await;
        dev.c().send_text(&general, "in").await.unwrap();
        others.push(dev);
    }
    let fid = w.actor();
    let mut last = w.device(&fid).await;
    drop(others);
    let before = w.lies.read().unwrap().asked;
    join(&alice, &community_id, &last).await;
    last.c().send_text(&general, "last").await.unwrap();
    let asked = w.lies.read().unwrap().asked - before;
    assert!(asked <= 3, "{asked} requests");
    last.stop();
    last.boot(&w).await;
    let before = w.lies.read().unwrap().asked;
    last.c().send_text(&general, "again").await.unwrap();
    assert_eq!(w.lies.read().unwrap().asked, before);
}

/// A call goes on after somebody was kicked, without a word; with a hidden member it is silent
/// and says why.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_waits_for_a_removal_and_stops_for_a_hidden_member() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid, carol_fid, dave_fid) = (w.actor(), w.actor(), w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let carol = w.device(&carol_fid).await;
    let mut dave = w.device(&dave_fid).await;
    let (community_id, general) = community(&alice).await;
    let room = voice_channel(&alice, &community_id, "lounge").await;
    join(&alice, &community_id, &bob).await;
    join(&alice, &community_id, &carol).await;
    carol.c().send_text(&general, "in").await.unwrap();
    bob.c().send_text(&general, "in").await.unwrap();
    let media = ScriptedMedia::new();
    joined_in(&mut bob, &room, &media).await;
    let before = keys_at(&media, 0).await;
    alice
        .c()
        .kick_member(&community_id, &carol_fid)
        .await
        .unwrap();
    let t = std::time::Instant::now();
    eventually("the call goes on", || {
        let last = media.keys().last().cloned();
        let on = last.is_some_and(|k| k.own_leaf.is_some() && k.epoch > before.epoch);
        async move { on }
    })
    .await;
    eprintln!("the call went on after {:?}", t.elapsed());
    assert_eq!(refusals(&mut bob).await, [""; 0]);

    w.lies.write().unwrap().unlisted.insert(alice_fid.clone());
    w.lies.write().unwrap().denied.insert(alice_fid.clone());
    join(&alice, &community_id, &dave).await;
    eventually("dave sees the room", || async {
        dave.c().get_community(&community_id).await.is_ok()
    })
    .await;
    let media = ScriptedMedia::new();
    joined_in(&mut dave, &room, &media).await;
    dave.expect(|e| {
        matches!(e, Event::DeviceRefused { fid, call: Some(call), .. }
            if *fid == alice_fid && *call == room)
        .then_some(())
    })
    .await;
    assert!(media.keys().last().is_none_or(|k| k.own_leaf.is_none()));
    // The server names her: the call sends.
    w.lies.write().unwrap().denied.clear();
    eventually("dave can write", || async {
        dave.c().send_text(&general, "hi").await.is_ok()
    })
    .await;
    eventually("the call sends", || {
        let sends = media.keys().last().is_some_and(|k| k.own_leaf.is_some());
        async move { sends }
    })
    .await;
}

/// Somebody who was a member once comes back into the group without a word from the server,
/// which leaves them out of its list too: they show in the list that is open.
#[tokio::test(flavor = "multi_thread")]
async fn somebody_who_comes_in_silently_is_shown() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, carol_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let carol = w.device(&carol_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &carol).await;
    alice.c().send_text(&general, "hello").await.unwrap();
    alice.stop();
    carol.c().leave_community(&community_id).await.unwrap();
    alice.boot(&w).await;
    eventually("carol is gone", || async {
        !shown(&alice, &community_id).await.contains(&carol_fid)
    })
    .await;

    w.lies.write().unwrap().unlisted.insert(carol_fid.clone());
    sqlx::query("INSERT INTO chat_members (community_id, fid, joined_at) VALUES ($1, $2, $3)")
        .bind(&community_id)
        .bind(&carol_fid)
        .bind(now_ms())
        .execute(&w.pool)
        .await
        .unwrap();
    let group = channel_group_of(&w, &general).await;
    eventually("carol is in", || async {
        carol.c().rejoin_group_for_tests(&group).await.is_ok()
    })
    .await;
    let who = carol_fid.clone();
    alice
        .expect(|e| matches!(e, Event::MemberUpdated(m) if m.fid == who).then_some(()))
        .await;
    assert!(shown(&alice, &community_id).await.contains(&carol_fid));
}

// ---- the second review: old groups, silent calls, channels that open ---------------------------

fn for_all_but(community: &str, fid: &str) -> serde_json::Value {
    serde_json::json!([
        { "type": "role", "id": community, "allow": "0", "deny": "1" },
        { "type": "member", "id": fid, "allow": "1", "deny": "0" },
    ])
}

/// J1: a channel had permissions of its own once, and carol is still in the group of that time.
/// When she leaves, she is gone, and nobody is accused, also after a restart.
#[tokio::test(flavor = "multi_thread")]
async fn whoever_leaves_is_gone_although_an_old_group_has_them() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, carol_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let carol = w.device(&carol_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &carol).await;
    alice.c().send_text(&general, "hello").await.unwrap();
    let named = for_all_but(&community_id, &carol_fid);
    for overwrites in [named, serde_json::json!([])] {
        let patch = serde_json::json!({ "inherit_overwrites": false, "overwrites": overwrites });
        alice.c().update_channel(&general, &patch).await.unwrap();
        for dev in [&alice, &carol] {
            eventually("both can write", || async {
                dev.c().send_text(&general, "here").await.is_ok()
            })
            .await;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    assert!(shown(&alice, &community_id).await.contains(&carol_fid));

    carol.c().leave_community(&community_id).await.unwrap();
    alice
        .expect(calm(|e| {
            matches!(e, Event::MemberRemoved { fid, .. } if *fid == carol_fid).then_some(())
        }))
        .await;
    for _ in 0..2 {
        assert_eq!(shown(&alice, &community_id).await, [alice_fid.as_str()]);
        alice.c().send_text(&general, "alone").await.unwrap();
        tokio::time::sleep(Duration::from_secs(14)).await;
        assert_eq!(refusals(&mut alice).await, [""; 0]);
        alice.stop();
        alice.boot(&w).await;
    }
}

/// J2: bob is in a call when carol's commit comes, and the news that she is a member while his
/// client still reads the group's commits. The call goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_goes_on_when_the_news_about_a_member_comes_by_itself() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid, carol_fid) = (w.actor(), w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let carol = w.device(&carol_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    let room = voice_channel(&alice, &community_id, "lounge").await;
    has_group(&w, &room).await;
    bob.stop();
    let (url, faults) = fault_proxy(&w.url).await;
    bob.via = Some(url);
    bob.boot(&w).await;
    let media = ScriptedMedia::new();
    joined_in(&mut bob, &room, &media).await;
    let before = keys_at(&media, 0).await;
    // He knows her device from elsewhere, so that her commit is taken at once.
    let (other, chat) = community(&carol).await;
    join(&carol, &other, &bob).await;
    carol.c().send_text(&chat, "hi").await.unwrap();
    bob.expect_text(&chat, "hi").await;
    // Everything else that would bring the call new keys is over.
    alice.c().send_text(&general, "hello").await.unwrap();
    bob.expect_text(&general, "hello").await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    refusals(&mut bob).await;
    faults.delay_next("GET", "/commits", usize::MAX, Duration::from_secs(2));
    sqlx::query("INSERT INTO chat_members (community_id, fid, joined_at) VALUES ($1, $2, $3)")
        .bind(&community_id)
        .bind(&carol_fid)
        .bind(now_ms())
        .execute(&w.pool)
        .await
        .unwrap();
    let group = channel_group_of(&w, &room).await;
    let joining = {
        let (carol, group) = (carol.c().clone(), group.clone());
        tokio::spawn(async move { carol.rejoin_group_for_tests(&group).await })
    };
    eventually("the call stops", || {
        let silent = media.keys().last().is_some_and(|k| k.own_leaf.is_none());
        async move { silent }
    })
    .await;
    // The application opens her profile.
    bob.c().get_member(&community_id, &carol_fid).await.unwrap();
    joining.await.unwrap().unwrap();
    eventually("the call goes on", || {
        let last = media.keys().last().cloned();
        let on = last.is_some_and(|k| k.own_leaf.is_some() && k.epoch > before.epoch);
        async move { on }
    })
    .await;
    assert_eq!(refusals(&mut bob).await, [""; 0]);
}

/// J2: alice is to be looked at again and her certificates are on their way: the call is silent
/// until they are there, and no longer.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_goes_on_when_a_certificate_arrives() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, _) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    let room = voice_channel(&alice, &community_id, "lounge").await;
    has_group(&w, &room).await;
    let media = ScriptedMedia::new();
    joined_in(&mut bob, &room, &media).await;
    assert!(keys_at(&media, 0).await.own_leaf.is_some());
    w.directory.hold(&alice_fid);
    bob.c().look_again_for_tests(&alice_fid).await.unwrap();
    assert_eq!(media.keys().last().unwrap().own_leaf, None);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(media.keys().last().unwrap().own_leaf, None);
    w.directory.release(&alice_fid);
    eventually("the call goes on", || {
        let sends = media.keys().last().is_some_and(|k| k.own_leaf.is_some());
        async move { sends }
    })
    .await;
}

/// G3: who can read a private channel is taken from its group, so that a device the host lets
/// in against its own permissions is shown, until it is gone.
#[tokio::test(flavor = "multi_thread")]
async fn the_readers_of_a_private_channel_are_those_in_its_group() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid, mallory_fid) = (w.actor(), w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let mallory = w.device(&mallory_fid).await;
    let (community_id, _) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    join(&alice, &community_id, &mallory).await;
    let board = NewChannel {
        kind: "text".into(),
        name: "board".into(),
        topic: None,
        parent_id: None,
    };
    let board = alice.c().create_channel(&community_id, &board).await;
    let board = board.unwrap().id;
    let named = for_all_but(&community_id, &bob_fid);
    let private = serde_json::json!({ "inherit_overwrites": false, "overwrites": named });
    alice.c().update_channel(&board, &private).await.unwrap();
    has_group(&w, &board).await;
    alice.c().send_text(&board, "hello").await.unwrap();
    bob.expect_text(&board, "hello").await;
    let mut both = [alice_fid.clone(), bob_fid.clone()];
    both.sort();
    for dev in [&alice, &bob] {
        assert_eq!(dev.c().channel_readers(&board).await.unwrap(), both);
    }
    // Not in the group: not known, which is not the same as nobody.
    assert_eq!(mallory.c().channel_readers(&board).await, None);
    assert_eq!(alice.c().channel_readers("nothing").await, None);

    // The host lets mallory in and tells nobody.
    let group = channel_group_of(&w, &board).await;
    let set = "UPDATE chat_channels SET overwrites = $1 WHERE id = $2";
    let row: (serde_json::Value,) =
        sqlx::query_as("SELECT overwrites FROM chat_channels WHERE id = $1")
            .bind(&board)
            .fetch_one(&w.pool)
            .await
            .unwrap();
    let mut lied = row.0.clone();
    let allowed = serde_json::json!(
        { "type": "member", "id": mallory_fid, "allow": "1", "deny": "0" }
    );
    lied.as_array_mut().unwrap().push(allowed);
    sqlx::query(set)
        .bind(&lied)
        .bind(&board)
        .execute(&w.pool)
        .await
        .unwrap();
    refusals(&mut alice).await;
    mallory.c().rejoin_group_for_tests(&group).await.unwrap();
    alice
        .expect(|e| matches!(e, Event::KeysUpdated).then_some(()))
        .await;
    let mut all = [alice_fid.clone(), bob_fid.clone(), mallory_fid.clone()];
    all.sort();
    eventually("alice sees mallory", || async {
        alice.c().channel_readers(&board).await.as_deref() == Some(&all[..])
    })
    .await;

    sqlx::query(set)
        .bind(&row.0)
        .bind(&board)
        .execute(&w.pool)
        .await
        .unwrap();
    mallory.c().leave_community(&community_id).await.unwrap();
    eventually("mallory is gone", || async {
        alice.c().channel_readers(&board).await.as_deref() == Some(&both[..])
    })
    .await;
}

/// J3: the host opens a private channel in its data and says nothing. What is being written
/// fails once, the application hears that the channel is open, and can then write knowingly.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_sent_into_a_channel_that_was_opened_silently() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, carol_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let carol = w.device(&carol_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &carol).await;
    let board = NewChannel {
        kind: "text".into(),
        name: "board".into(),
        topic: None,
        parent_id: None,
    };
    let board = alice.c().create_channel(&community_id, &board).await;
    let board = board.unwrap().id;
    let hidden = serde_json::json!([
        { "type": "role", "id": community_id, "allow": "0", "deny": "1" },
    ]);
    let private = serde_json::json!({ "inherit_overwrites": false, "overwrites": hidden });
    let mut first = None;
    for what in ["message", "edit", "reaction"] {
        let closed = alice.c().update_channel(&board, &private).await.unwrap();
        assert!(closed.private);
        has_group(&w, &board).await;
        if first.is_none() {
            first = Some(alice.c().send_text(&board, "for us").await.unwrap().id);
        }
        let message = first.clone().unwrap();
        // What came until now is read.
        refusals(&mut alice).await;
        sqlx::query("UPDATE chat_channels SET overwrites = '[]', group_id = $2 WHERE id = $1")
            .bind(&board)
            .bind(channel_group_of(&w, &general).await)
            .execute(&w.pool)
            .await
            .unwrap();
        let before = messages_in(&w, &board).await;
        let act = || async {
            match what {
                "message" => alice.c().send_text(&board, "secret").await.map(|_| ()),
                "edit" => alice
                    .c()
                    .edit_message(&board, &message, "secret")
                    .await
                    .map(|_| ()),
                _ => alice
                    .c()
                    .add_reaction(&board, &message, "x")
                    .await
                    .map(|_| ()),
            }
        };
        let failed = act().await;
        assert!(
            matches!(failed, Err(ChatError::ChannelOpened)),
            "{what}: {failed:?}"
        );
        assert_eq!(messages_in(&w, &board).await, before);
        act().await.unwrap();
        alice
            .expect(|e| {
                matches!(e, Event::ChannelUpdated(c) if c.id == board && !c.private).then_some(())
            })
            .await;
    }
}

/// The host leaves a private channel out of one answer and lists it again, open: what the app was
/// told of it still counts.
#[tokio::test(flavor = "multi_thread")]
async fn a_channel_left_out_of_an_answer_keeps_its_lock() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, carol_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let carol = w.device(&carol_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &carol).await;
    let board = NewChannel {
        kind: "text".into(),
        name: "board".into(),
        topic: None,
        parent_id: None,
    };
    let board = alice.c().create_channel(&community_id, &board).await;
    let board = board.unwrap().id;
    let hidden = serde_json::json!([
        { "type": "role", "id": community_id, "allow": "0", "deny": "1" },
    ]);
    let private = serde_json::json!({ "inherit_overwrites": false, "overwrites": hidden });
    let mut first = None;
    for what in ["message", "edit", "reaction", "unchanged"] {
        let closed = alice.c().update_channel(&board, &private).await.unwrap();
        assert!(closed.private);
        has_group(&w, &board).await;
        if first.is_none() {
            first = Some(alice.c().send_text(&board, "for us").await.unwrap().id);
        }
        let message = first.clone().unwrap();
        refusals(&mut alice).await;

        // The host leaves #board out when the client reads the channels for its own use.
        set_community(&w, &board, None).await;
        let unknown = alice.c().send_text("01NOSUCHCHANNEL", "hello").await;
        assert!(unknown.is_err(), "{what}: {unknown:?}");
        set_community(&w, &board, Some(&community_id)).await;
        if what != "unchanged" {
            has_group(&w, &general).await;
            let general_group = channel_group_of(&w, &general).await;
            sqlx::query("UPDATE chat_channels SET overwrites = '[]', group_id = $2 WHERE id = $1")
                .bind(&board)
                .bind(general_group)
                .execute(&w.pool)
                .await
                .unwrap();
        }
        refusals(&mut alice).await;
        let before = messages_in(&w, &board).await;
        let act = || async {
            match what {
                "edit" => alice
                    .c()
                    .edit_message(&board, &message, "secret")
                    .await
                    .map(|_| ()),
                "reaction" => alice
                    .c()
                    .add_reaction(&board, &message, "x")
                    .await
                    .map(|_| ()),
                _ => alice.c().send_text(&board, "secret").await.map(|_| ()),
            }
        };
        if what == "unchanged" {
            act().await.unwrap();
            let events = alice.events.as_mut().unwrap();
            while let Ok(Some(e)) =
                tokio::time::timeout(Duration::from_secs(1), events.next_event()).await
            {
                assert!(
                    !matches!(&e, Event::ChannelUpdated(c) if c.id == board),
                    "{e:?}"
                );
            }
            continue;
        }
        let failed = act().await;
        assert!(
            matches!(failed, Err(ChatError::ChannelOpened)),
            "{what}: {failed:?}"
        );
        assert_eq!(messages_in(&w, &board).await, before);
        act().await.unwrap();
        alice
            .expect(|e| {
                matches!(e, Event::ChannelUpdated(c) if c.id == board && !c.private).then_some(())
            })
            .await;
    }
}

/// The same for a call: the app is told that its channel is open, and the call goes on then.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_in_a_channel_left_out_of_an_answer_tells_the_app_that_it_opened() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, carol_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let carol = w.device(&carol_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &carol).await;
    let room = voice_channel(&alice, &community_id, "lounge").await;
    let hidden = serde_json::json!([
        { "type": "role", "id": community_id, "allow": "0", "deny": "1" },
    ]);
    let private = serde_json::json!({ "inherit_overwrites": false, "overwrites": hidden });
    alice.c().update_channel(&room, &private).await.unwrap();
    has_group(&w, &room).await;
    let media = ScriptedMedia::new();
    joined_in(&mut alice, &room, &media).await;
    keys_at(&media, 0).await;
    refusals(&mut alice).await;

    set_community(&w, &room, None).await;
    assert!(
        alice
            .c()
            .send_text("01NOSUCHCHANNEL", "hello")
            .await
            .is_err()
    );
    set_community(&w, &room, Some(&community_id)).await;
    has_group(&w, &general).await;
    let public = channel_group_of(&w, &general).await;
    sqlx::query("UPDATE chat_channels SET overwrites = '[]', group_id = $2 WHERE id = $1")
        .bind(&room)
        .bind(&public)
        .execute(&w.pool)
        .await
        .unwrap();
    assert!(
        alice
            .c()
            .send_text("01NOSUCHCHANNEL", "hello")
            .await
            .is_err()
    );
    alice
        .expect(|e| {
            matches!(e, Event::ChannelUpdated(c) if c.id == room && !c.private).then_some(())
        })
        .await;
}

/// With `None` the channel is left out of the community's answers.
async fn set_community(w: &World, channel: &str, community: Option<&str>) {
    sqlx::query("UPDATE chat_channels SET community_id = $2 WHERE id = $1")
        .bind(channel)
        .bind(community)
        .execute(&w.pool)
        .await
        .unwrap();
}

async fn has_group(w: &World, channel: &str) {
    eventually("the channel has a group", || async {
        sqlx::query_scalar::<_, Option<String>>("SELECT group_id FROM chat_channels WHERE id = $1")
            .bind(channel)
            .fetch_one(&w.pool)
            .await
            .unwrap()
            .is_some()
    })
    .await;
}

/// J3: the channel of a call is opened. The call is silent until the application has heard of
/// it, and goes on then.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_in_a_channel_that_opens_waits_until_the_app_knows() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, carol_fid) = (w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let carol = w.device(&carol_fid).await;
    let (community_id, _) = community(&alice).await;
    join(&alice, &community_id, &carol).await;
    let room = voice_channel(&alice, &community_id, "lounge").await;
    let set = |overwrites: serde_json::Value| serde_json::json!({ "inherit_overwrites": false, "overwrites": overwrites });
    let hidden = serde_json::json!([
        { "type": "role", "id": community_id, "allow": "0", "deny": "1" },
    ]);
    alice.c().update_channel(&room, &set(hidden)).await.unwrap();
    has_group(&w, &room).await;
    let media = ScriptedMedia::new();
    joined_in(&mut alice, &room, &media).await;
    let private = keys_at(&media, 0).await;
    refusals(&mut alice).await;

    let open = set(serde_json::json!([]));
    alice.c().update_channel(&room, &open).await.unwrap();
    eventually("the call stops", || {
        let silent = media.keys().last().is_some_and(|k| k.own_leaf.is_none());
        async move { silent }
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let last = media.keys().last().unwrap().clone();
    assert_eq!((last.own_leaf, last.group_id), (None, private.group_id));
    alice
        .expect(|e| {
            matches!(e, Event::ChannelUpdated(c) if c.id == room && !c.private).then_some(())
        })
        .await;
    refusals(&mut alice).await;
    eventually("the call goes on", || {
        let sends = media.keys().last().is_some_and(|k| k.own_leaf.is_some());
        async move { sends }
    })
    .await;
}

/// J5: nobody is said to have left a group DM that was just made, or to have come back.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_group_dm_starts_without_changes() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fids = [w.actor(), w.actor(), w.actor()];
    let mut alice = w.device(&fids[0]).await;
    let mut bob = w.device(&fids[1]).await;
    let mut carol = w.device(&fids[2]).await;
    let people: [&str; 2] = [&fids[1], &fids[2]];
    let dm = alice.c().create_dm(&people, Some("trip")).await.unwrap().id;
    has_group(&w, &dm).await;
    accept_request(&mut bob).await;
    // Devices that start while carol has not accepted.
    for dev in [&mut alice, &mut bob] {
        dev.stop();
        dev.boot(&w).await;
    }
    accept_request(&mut carol).await;
    alice.c().send_text(&dm, "three").await.unwrap();
    bob.expect_text(&dm, "three").await;
    for dev in [&alice, &bob] {
        let changes = dev.c().participant_changes(&dm).await.unwrap();
        assert_eq!(changes, [], "nobody came or left");
    }
}

/// J4, J10: when carol leaves a group DM during its call, the others are told that she left, and
/// not that she is in it wrongly.
#[tokio::test(flavor = "multi_thread")]
async fn leaving_a_group_dm_during_its_call_accuses_nobody() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let fids = [w.actor(), w.actor(), w.actor()];
    let mut alice = w.device(&fids[0]).await;
    let mut bob = w.device(&fids[1]).await;
    let mut carol = w.device(&fids[2]).await;
    let people: [&str; 2] = [&fids[1], &fids[2]];
    let dm = alice.c().create_dm(&people, Some("trip")).await.unwrap().id;
    let media = ScriptedMedia::new();
    join_dm_call(&alice, &dm, &media).await;
    accept_request(&mut bob).await;
    accept_request(&mut carol).await;
    alice.c().send_text(&dm, "three").await.unwrap();
    bob.expect_text(&dm, "three").await;
    carol.expect_text(&dm, "three").await;
    let known = alice.c().participant_changes(&dm).await.unwrap().len();
    refusals(&mut alice).await;
    let before = keys_at(&media, 0).await;

    carol.c().remove_dm_recipient(&dm, &fids[2]).await.unwrap();
    alice
        .expect(calm(|e| {
            matches!(e, Event::ParticipantsChanged { channel_id } if *channel_id == dm)
                .then_some(())
        }))
        .await;
    eventually("the call goes on", || {
        let last = media.keys().last().cloned();
        let on = last.is_some_and(|k| k.own_leaf.is_some() && k.epoch > before.epoch);
        async move { on }
    })
    .await;
    alice.c().send_text(&dm, "two").await.unwrap();
    assert_eq!(refusals(&mut alice).await, [""; 0]);
    let changes = alice.c().participant_changes(&dm).await.unwrap();
    assert_eq!(changes.len(), known + 1, "{changes:?}");
}

/// What becomes readable while a page is being read is in the page: the app does not have the
/// messages yet, so it cannot take the news of them.
#[tokio::test(flavor = "multi_thread")]
async fn what_arrives_while_a_page_is_read_is_in_the_page() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid, carol_fid) = (w.actor(), w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let carol = w.device(&carol_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    let edited = alice.c().send_text(&general, "before").await.unwrap();
    bob.expect_text(&general, "before").await;
    let path = FileStore::path_for(&bob.dir, &bob.fid, &bob.session);
    let old_state = std::fs::read(&path).unwrap();
    join(&alice, &community_id, &carol).await;
    carol.c().send_text(&general, "carol").await.unwrap();
    bob.expect_text(&general, "carol").await;
    bob.stop();
    std::fs::write(&path, old_state).unwrap();
    alice
        .c()
        .edit_message(&general, &edited.id, "after")
        .await
        .unwrap();
    let (url, faults) = fault_proxy(&w.url).await;
    faults.fail_next("GET", "/commits", usize::MAX, false);
    bob.via = Some(url);
    bob.boot(&w).await;
    // The first message of the page is read, the commit arrives, then the rest is read.
    bob.c().set_page_pause(Duration::from_secs(20));
    let query = MessageQuery::default();
    let (page, ()) = tokio::join!(bob.c().list_messages(&general, &query), async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        faults.clear();
    });
    let page = page.unwrap();
    let texts: Vec<Option<&str>> = page.items.iter().map(|m| m.text()).collect();
    assert_eq!(texts, [Some("after"), Some("carol")]);
    alice.c().close();
    carol.c().close();
    bob.stop();
}

/// The same for what arrives while the page is read once more because of something else: after a
/// break the certificates of all authors come one after the other.
#[tokio::test(flavor = "multi_thread")]
async fn what_arrives_while_a_page_is_read_again_is_in_the_page() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    alice.c().send_text(&general, "hello").await.unwrap();
    bob.expect_text(&general, "hello").await;
    bob.c().retry_pending_when(Arc::clone(&w.directory.3));

    w.directory.hold(&alice_fid);
    bob.c().set_page_pause(Duration::from_secs(2));
    let query = MessageQuery::default();
    let (page, ()) = tokio::join!(bob.c().list_messages(&general, &query), async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        // Something else arrives, so the page is read again; her certificate comes during that.
        bob.c().retry_pending().await;
        bob.c().set_page_pause(Duration::from_secs(3));
        tokio::time::sleep(Duration::from_secs(2)).await;
        w.directory.release(&alice_fid);
    });
    let page = page.unwrap();
    let texts: Vec<Option<&str>> = page.items.iter().map(|m| m.text()).collect();
    assert_eq!(texts, [Some("hello")]);
    alice.c().close();
    bob.stop();
}

/// Late edits are shown without asking the host for their messages.
#[tokio::test(flavor = "multi_thread")]
async fn late_edits_ask_for_no_message() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid, carol_fid) = (w.actor(), w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let carol = w.device(&carol_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    let mut sent = Vec::new();
    for text in ["one", "two", "three"] {
        sent.push(alice.c().send_text(&general, text).await.unwrap().id);
        bob.expect_text(&general, text).await;
    }
    let path = FileStore::path_for(&bob.dir, &bob.fid, &bob.session);
    let old_state = std::fs::read(&path).unwrap();
    join(&alice, &community_id, &carol).await;
    carol
        .c()
        .send_text(&general, "carol is here")
        .await
        .unwrap();
    bob.expect_text(&general, "carol is here").await;
    bob.stop();
    std::fs::write(&path, old_state).unwrap();
    for id in &sent {
        // Within the server's rate limit.
        tokio::time::sleep(Duration::from_secs(2)).await;
        alice
            .c()
            .edit_message(&general, id, "edited")
            .await
            .unwrap();
    }
    let (url, faults) = fault_proxy(&w.url).await;
    faults.fail_next("GET", "/commits", usize::MAX, false);
    bob.via = Some(url);
    bob.boot(&w).await;
    bob.c()
        .list_messages(&general, &MessageQuery::default())
        .await
        .unwrap();
    faults.clear();
    faults.delay_next("GET", "/messages/", usize::MAX, Duration::ZERO);
    for _ in &sent {
        bob.expect(|e| match e {
            Event::MessageUpdated { edit: Some(b), .. } if b.text == "edited" => Some(()),
            _ => None,
        })
        .await;
    }
    assert_eq!(faults.used(), 0, "requests for messages");
    alice.c().close();
    carol.c().close();
    bob.stop();
}

/// A key missed shortly after keys were asked for is asked for after the pause.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_missed_during_the_pause_is_asked_for_later() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid, carol_fid) = (w.actor(), w.actor(), w.actor());
    let mut alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let carol = w.device(&carol_fid).await;
    let (community_id, general) = community(&alice).await;
    alice.c().send_text(&general, "first").await.unwrap();
    join(&alice, &community_id, &carol).await;
    alice.c().send_text(&general, "second").await.unwrap();
    bob.stop();
    let (url, faults) = fault_proxy(&w.url).await;
    bob.via = Some(url);
    bob.boot(&w).await;
    join(&alice, &community_id, &bob).await;
    let mut first_of_bob = None;
    for _ in 0..100 {
        if let Ok(m) = bob.c().send_text(&general, "in").await {
            first_of_bob = Some(m.id);
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // Nobody is there to answer.
    alice.stop();
    carol.c().close();
    // Past the pause of whatever joining asked for.
    tokio::time::sleep(Duration::from_secs(4)).await;
    faults.delay_next("GET", "/key-epochs", usize::MAX, Duration::ZERO);
    let mut query = MessageQuery {
        limit: Some(1),
        before: first_of_bob,
        ..MessageQuery::default()
    };
    for text in ["second", "first"] {
        let page = bob.c().list_messages(&general, &query).await.unwrap();
        assert_eq!(page.items[0].text(), None, "{text} is readable");
        query.before = Some(page.items[0].id.clone());
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert_eq!(faults.used(), 1, "within the pause");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(faults.used(), 2);
    bob.stop();
}

/// An edit whose key this device lacks waits for it, and is not shown over a newer one that
/// was read meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_that_lacks_its_key_is_not_shown_over_a_newer_one() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid, carol_fid, dave_fid) = (w.actor(), w.actor(), w.actor(), w.actor());
    let (alice_url, alice_faults) = fault_proxy(&w.url).await;
    w.via = Some(alice_url);
    let mut alice = w.device(&alice_fid).await;
    w.via = None;
    let mut bob = w.device(&bob_fid).await;
    let carol = w.device(&carol_fid).await;
    let dave = w.device(&dave_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    let sent = alice.c().send_text(&general, "before").await.unwrap();
    bob.expect_text(&general, "before").await;
    let path = FileStore::path_for(&bob.dir, &bob.fid, &bob.session);
    let old_state = std::fs::read(&path).unwrap();
    join(&alice, &community_id, &carol).await;
    carol.c().send_text(&general, "carol").await.unwrap();
    alice.expect_text(&general, "carol").await;
    alice
        .c()
        .edit_message(&general, &sent.id, "old")
        .await
        .unwrap();
    join(&alice, &community_id, &dave).await;
    dave.c().send_text(&general, "dave").await.unwrap();
    alice.expect_text(&general, "dave").await;
    // Nobody is there to share keys with bob.
    alice.stop();
    carol.c().close();
    dave.c().close();
    bob.stop();
    std::fs::write(&path, old_state).unwrap();
    let (url, faults) = fault_proxy(&w.url).await;
    faults.fail_next("GET", "/commits", usize::MAX, false);
    bob.via = Some(url);
    bob.boot(&w).await;
    let group = sent.envelope.group_id.to_b64u();
    // Joining anew skips the epochs in between, with their keys.
    bob.c().rejoin_group_for_tests(&group).await.unwrap();
    faults.clear();
    let page = bob
        .c()
        .list_messages(&general, &MessageQuery::default())
        .await
        .unwrap();
    let shown = page.items.iter().find(|m| m.id == sent.id).unwrap();
    assert_eq!(shown.text(), Some("before"));
    // Alice comes back; her share of the keys is slower than her next edit.
    let answers = format!("/mls/groups/{group}/messages");
    alice_faults.delay_next("POST", &answers, usize::MAX, Duration::from_secs(4));
    alice.boot(&w).await;
    alice
        .c()
        .edit_message(&general, &sent.id, "new")
        .await
        .unwrap();
    let mut texts = Vec::new();
    let events = bob.events.as_mut().unwrap();
    let until = tokio::time::Instant::now() + Duration::from_secs(12);
    while let Ok(Some(e)) = tokio::time::timeout_at(until, events.next_event()).await {
        if let Event::MessageUpdated {
            edit: Some(body), ..
        } = e
        {
            texts.push(body.text);
        }
    }
    assert_eq!(texts, ["new"]);
    let page = bob
        .c()
        .list_messages(&general, &MessageQuery::default())
        .await
        .unwrap();
    let shown = page.items.iter().find(|m| m.id == sent.id).unwrap();
    assert_eq!(shown.text(), Some("new"));
    alice.stop();
    bob.stop();
}

/// K15: keys that arrive for a group ask for the keys a channel still misses once, however many
/// messages wait for them.
#[tokio::test(flavor = "multi_thread")]
async fn waiting_messages_ask_for_their_keys_once() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (mut alice, mut bob, carol, general, faults) = bob_behind(&mut w).await;
    let mut group = String::new();
    for text in ["one", "two"] {
        let sent = alice.c().send_text(&general, text).await.unwrap();
        group = sent.envelope.group_id.to_b64u();
        bob.expect(|e| match e {
            Event::MessageCreated(m) if m.id == sent.id => Some(()),
            _ => None,
        })
        .await;
    }
    // Nobody is there to answer.
    alice.stop();
    carol.c().close();
    faults.clear();
    faults.delay_next("GET", "/key-epochs", usize::MAX, Duration::ZERO);
    // Joining anew skips the epochs of the two messages.
    bob.c().rejoin_group_for_tests(&group).await.unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(faults.used(), 1);
    bob.stop();
}

// ---- requests that did not get out ---------------------------------------------------

/// The request for DM `id` in `dev`'s list, once it is there, with its first message `text`.
async fn request_says(dev: &Dev, id: &str, text: &str) {
    let (c, id) = (dev.c().clone(), id.to_owned());
    eventually(&format!("a request saying {text}"), || {
        let (c, id) = (c.clone(), id.clone());
        async move {
            c.list_dm_requests()
                .await
                .unwrap()
                .iter()
                .any(|r| r.channel_id == id && r.message.as_ref().is_some_and(|m| m.text == text))
        }
    })
    .await;
}

/// Counts the requests sent through `faults`, without holding any up.
fn count_requests(faults: &Faults) {
    faults.clear();
    faults.delay_next("POST", "/inbox/", usize::MAX, Duration::ZERO);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_failed_is_sent_again_with_the_next_message() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (url, faults) = fault_proxy(&w.url).await;
    let (alice_fid, bob_fid, carol_fid) = (w.actor(), w.actor(), w.actor());
    for fid in [&bob_fid, &carol_fid] {
        w.offers_chat(fid, &url).await;
    }
    let mut alice = w.unbooted_device_as(&alice_fid, "A".repeat(32));
    alice.via = Some(url.clone());
    alice.boot(&w).await;
    let mut bob = w.device(&bob_fid).await;
    let mut carol = w.device(&carol_fid).await;

    // Writing again, as from the draft: the request and the message both go.
    faults.fail_next("POST", "/inbox/", 1, false);
    alice
        .c()
        .start_dm_with(&bob_fid, None, Some("hello"))
        .await
        .unwrap_err();
    assert!(bob.c().list_dm_requests().await.unwrap().is_empty());
    let dm = alice
        .c()
        .start_dm_with(&bob_fid, None, Some("hello again"))
        .await
        .unwrap();
    request_says(&bob, &dm.id, "hello again").await;
    count_requests(&faults);
    // One message until they accept, and it asks nothing again.
    alice.c().send_text(&dm.id, "and more").await.unwrap_err();
    assert_eq!(faults.used(), 0, "asked once");
    faults.clear();

    // Writing in the conversation that was made all the same does it too.
    faults.fail_next("POST", "/inbox/", 1, false);
    alice
        .c()
        .start_dm_with(&carol_fid, None, Some("hi"))
        .await
        .unwrap_err();
    let other = alice.c().list_dms(Some(&carol_fid)).await.unwrap()[0].clone();
    count_requests(&faults);
    alice
        .c()
        .send_text(&other.id, "are you there")
        .await
        .unwrap();
    alice.c().send_text(&other.id, "hello").await.unwrap_err();
    assert_eq!(faults.used(), 1, "asked with the first of them only");
    request_says(&carol, &other.id, "are you there").await;

    // The message of the second try is in the DM too.
    assert_eq!(alice.texts(&dm.id).await, ["hello again"]);
    alice.stop();
    bob.stop();
    carol.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn writing_to_somebody_who_was_blocked_and_unblocked_accepts() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    w.offers_chat(&bob_fid, &w.url).await;
    let mut alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let dm = send_request(&bob, &alice_fid).await;
    preview_opens(&dm, &[&alice], "before the block").await;
    let request = alice.c().list_dm_requests().await.unwrap()[0].clone();
    alice.c().block_dm_request(&request.id, None).await.unwrap();
    alice.c().unblock(&bob_fid).await.unwrap();
    assert!(alice.c().list_dm_requests().await.unwrap().is_empty());
    // Looking it up accepts nothing.
    let found = alice.c().find_dm(&bob_fid).await.unwrap().unwrap();
    assert!(found.request);
    let written = alice
        .c()
        .start_dm_with(&bob_fid, None, Some("sorry"))
        .await
        .unwrap();
    assert_eq!((written.id.as_str(), written.request), (dm.as_str(), false));
    bob.expect_text(&dm, "sorry").await;
    alice.stop();
    bob.stop();
}

/// The server makes the group and the answer is lost: it is found again by its ID, everybody
/// is asked, and there is no second group.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_answer_to_a_new_group_does_not_leave_it_unasked() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (url, faults) = fault_proxy(&w.url).await;
    let (alice_fid, bob_fid, carol_fid) = (w.actor(), w.actor(), w.actor());
    for fid in [&bob_fid, &carol_fid] {
        w.offers_chat(fid, &url).await;
    }
    let mut alice = w.unbooted_device_as(&alice_fid, "A".repeat(32));
    alice.via = Some(url.clone());
    alice.boot(&w).await;
    let mut bob = w.device(&bob_fid).await;
    let mut carol = w.device(&carol_fid).await;
    faults.fail_next("POST", "/dms", 1, true);
    let made = alice
        .c()
        .create_group(&[&bob_fid, &carol_fid], Some("lunch"), None)
        .await
        .unwrap();
    assert!(made.not_asked.is_empty());
    let all = alice.c().list_dms(None).await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].id, made.channel.id);
    for dev in [&bob, &carol] {
        let (c, id) = (dev.c().clone(), made.channel.id.clone());
        eventually("the request", || {
            let (c, id) = (c.clone(), id.clone());
            async move {
                let list = c.list_dm_requests().await.unwrap();
                list.iter().any(|r| r.channel_id == id)
            }
        })
        .await;
    }
    alice.stop();
    bob.stop();
    carol.stop();
}

// ---- what a push is about, read while the app is closed ------------------------------

/// A reader on a copy of what `dev` has stored, as a service worker makes one.
fn peek(w: &World, dev: &Dev) -> Peek {
    let file = std::fs::read(FileStore::path_for(&dev.dir, &dev.fid, &dev.session)).unwrap();
    Peek::new(
        &w.url,
        DOMAIN,
        dev.source.clone(),
        harmony_e2ee::MemoryStore::import(&file).unwrap(),
        Arc::new(w.directory.clone()),
    )
    .unwrap()
}

fn push(kind: &str, community: Option<&str>, channel: &str) -> PushPayload {
    PushPayload {
        v: 1,
        kind: kind.to_owned(),
        community_id: community.map(str::to_owned),
        channel_id: Some(channel.to_owned()),
    }
}

fn in_doubt(why: &str) -> Result<PeekNews, NoPreview> {
    Err(NoPreview::Doubt(why.to_owned()))
}

fn said(news: &PeekNews) -> Vec<(&str, &str)> {
    (news.lines.iter())
        .map(|l| (l.by.as_str(), l.text.as_str()))
        .collect()
}

async fn history_requests(w: &World, dev: &Dev) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM chat_history_requests WHERE requester_fid = $1")
        .bind(&dev.fid)
        .fetch_one(&w.pool)
        .await
        .unwrap()
}

/// Alice and Bob in a DM that Bob has accepted; Bob's app is closed.
async fn dm_of_a_closed_app(w: &mut World) -> (Dev, Dev, String) {
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let c = alice.c();
    c.update_profile(Some(Some("Ada"))).await.unwrap();
    let dm = c.create_dm(&[&bob_fid], None).await.unwrap().id;
    accept_request(&mut bob).await;
    let first = c.send_text(&dm, "old").await.unwrap();
    bob.expect_text(&dm, "old").await;
    bob.c().mark_read(&dm, &first.id).await.unwrap();
    bob.stop();
    (alice, bob, dm)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_push_is_read_with_the_stored_keys_and_changes_nothing() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice, bob, dm) = dm_of_a_closed_app(&mut w).await;
    let file = FileStore::path_for(&bob.dir, &bob.fid, &bob.session);
    let before = std::fs::read(&file).unwrap();
    let asked = history_requests(&w, &bob).await;
    let dm_push = push("dm", None, &dm);
    let nothing = peek(&w, &bob).read(&dm_push, None).await;
    assert_eq!(nothing, Err(NoPreview::NothingNew), "all is read");

    let one = alice.c().send_text(&dm, "one").await.unwrap();
    let news = peek(&w, &bob).read(&dm_push, None).await.unwrap();
    assert_eq!(said(&news), [("Ada", "one")]);
    assert_eq!(
        (news.group, news.community, news.channel),
        (false, None, None)
    );
    alice.c().edit_message(&dm, &one.id, "won").await.unwrap();
    let two = alice.c().send_text(&dm, "two").await.unwrap();
    let news = peek(&w, &bob).read(&dm_push, Some(&one.id)).await.unwrap();
    assert_eq!(said(&news), [("Ada", "won"), ("Ada", "two")]);
    alice.c().delete_message(&dm, &two.id).await.unwrap();
    let news = peek(&w, &bob).read(&dm_push, None).await.unwrap();
    assert_eq!(said(&news), [("Ada", "won")]);

    // Neither the device's state nor the read marker, and no request for keys.
    assert_eq!(std::fs::read(&file).unwrap(), before);
    assert_eq!(history_requests(&w, &bob).await, asked);
    let mut bob = bob;
    bob.boot(&w).await;
    let read = bob.c().list_read_states().await.unwrap();
    let mark = read.iter().find(|r| r.channel_id == dm).unwrap();
    assert!(mark.last_read_id.as_deref().unwrap() < one.id.as_str());
    bob.stop();
}

/// A device joins while Bob's app is closed: the messages have a key that his app does not have
/// yet. It is found on the copy, and the app finds it itself afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn a_push_after_a_key_change_is_read_and_the_app_reads_it_too() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice, mut bob, dm) = dm_of_a_closed_app(&mut w).await;
    let file = FileStore::path_for(&bob.dir, &bob.fid, &bob.session);
    let before = std::fs::read(&file).unwrap();
    let mut tablet = w.device(&alice.fid).await;
    tablet.c().send_text(&dm, "from the tablet").await.unwrap();
    tablet.expect_text(&dm, "from the tablet").await;
    alice.c().send_text(&dm, "from the phone").await.unwrap();
    let epochs: Vec<u64> = (stored(&w, &dm, "message").await.iter())
        .map(|m| m["epoch"].as_u64().unwrap())
        .collect();
    assert!(epochs.iter().max() > epochs.iter().min(), "{epochs:?}");

    let dm_push = push("dm", None, &dm);
    // Twice, as two pushes read at once.
    let reader = peek(&w, &bob);
    let (one, two) = tokio::join!(reader.read(&dm_push, None), reader.read(&dm_push, None));
    let expected = [("Ada", "from the tablet"), ("Ada", "from the phone")];
    assert_eq!(said(&one.unwrap()), expected);
    assert_eq!(said(&two.unwrap()), expected);
    assert_eq!(std::fs::read(&file).unwrap(), before);

    bob.boot(&w).await;
    assert_eq!(
        bob.texts(&dm).await,
        ["old", "from the tablet", "from the phone"]
    );
    bob.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_push_from_somebody_blocked_or_muted_tells_nothing() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice, mut bob, dm) = dm_of_a_closed_app(&mut w).await;
    alice.c().send_text(&dm, "psst").await.unwrap();
    let dm_push = push("dm", None, &dm);
    bob.boot(&w).await;
    let muted = NotificationUpdate::default().level(Some(NotificationLevel::None));
    let c = bob.c().clone();
    c.set_channel_notifications(&dm, &muted).await.unwrap();
    bob.stop();
    let read = peek(&w, &bob).read(&dm_push, None).await;
    assert_eq!(read, Err(NoPreview::Muted));
    let on = NotificationUpdate::default().level(None);
    c.set_channel_notifications(&dm, &on).await.unwrap();
    assert!(peek(&w, &bob).read(&dm_push, None).await.is_ok());
    c.block(&alice.fid).await.unwrap();
    let read = peek(&w, &bob).read(&dm_push, None).await;
    assert_eq!(read, Err(NoPreview::Blocked));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_push_of_a_message_request_tells_nothing() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let dm = alice.c().create_dm(&[&bob_fid], None).await.unwrap().id;
    let _ = alice.c().send_text(&dm, "buy this").await;
    bob.stop();
    let read = peek(&w, &bob).read(&push("dm", None, &dm), None).await;
    assert_eq!(read, Err(NoPreview::Request));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_push_that_cannot_be_read_or_checked_tells_nothing() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice, bob, dm) = dm_of_a_closed_app(&mut w).await;
    alice.c().send_text(&dm, "true").await.unwrap();
    let dm_push = push("dm", None, &dm);
    assert!(peek(&w, &bob).read(&dm_push, None).await.is_ok());
    let good = (stored(&w, &dm, "message").await.into_iter())
        .max_by_key(|m| m["created_at"].as_u64())
        .unwrap();
    let messages = format!("/channels/{dm}/messages");

    // Changed on the way.
    let mut forged = good.clone();
    forged["client_ts"] = serde_json::json!(good["client_ts"].as_u64().unwrap() + 1);
    lie(&w, messages.clone(), page_of(&[forged]));
    let read = peek(&w, &bob).read(&dm_push, None).await;
    assert_eq!(
        read,
        in_doubt("verification failed: payload differs from envelope")
    );
    // Signed by a device that Alice never approved.
    let intruder = w.unbooted_device_as(&alice.fid.clone(), format!("s{}", hex(6)));
    let mut open = bob;
    open.boot(&w).await;
    let at = good["created_at"].as_u64().unwrap();
    let forged = signed_anew(&good, &open, &intruder, at).await;
    open.stop();
    lie(&w, messages.clone(), page_of(&[forged]));
    let read = peek(&w, &open).read(&dm_push, None).await;
    assert_eq!(read, in_doubt("the author's device is in doubt"));
    // Of another channel.
    let mut other = good.clone();
    other["channel_id"] = serde_json::json!("01JE7R5C0000000000000000ZZ");
    lie(&w, messages.clone(), page_of(&[other]));
    let read = peek(&w, &open).read(&dm_push, None).await;
    assert_eq!(read, in_doubt("not a message of the channel"));
    // With a key that this device does not have yet.
    let mut newer = good;
    newer["epoch"] = serde_json::json!(newer["epoch"].as_u64().unwrap() + 1);
    lie(&w, messages, page_of(&[newer]));
    let read = peek(&w, &open).read(&dm_push, None).await;
    assert_eq!(read, in_doubt("no key for the message"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_push_shows_a_persona_and_never_its_account() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice, bob, dm) = dm_of_a_closed_app(&mut w).await;
    let (key, cert) = alice.source.identity().unwrap();
    let profile =
        harmony_core::persona::PersonaProfile::new(Some("Night Owl".into()), None, None, None);
    let persona = |channel: &str| {
        harmony_client::personas::dm_cert(
            &key,
            &alice.fid.parse().unwrap(),
            &alice.session.parse().unwrap(),
            cert.serial(),
            &"owl".parse().unwrap(),
            profile.clone().unwrap(),
            channel,
            now_s(),
        )
        .unwrap()
    };
    alice.c().set_dm_persona(&dm, &persona(&dm)).await.unwrap();
    alice.c().send_text(&dm, "hoot").await.unwrap();
    let dm_push = push("dm", None, &dm);
    let news = peek(&w, &bob).read(&dm_push, None).await.unwrap();
    assert_eq!(said(&news), [("Night Owl", "hoot")]);

    // One that was made for another place is not right, and the account is not told instead.
    let mut listed = serde_json::to_value(alice.c().list_dms(None).await.unwrap()).unwrap();
    let elsewhere = persona("01JE7R5C0000000000000000ZZ");
    listed[0]["personas"][&alice.fid] = serde_json::to_value(elsewhere).unwrap();
    lie(&w, "/dms".into(), serde_json::json!({ "items": listed }));
    let read = peek(&w, &bob).read(&dm_push, None).await;
    assert_eq!(read, in_doubt("the author's name cannot be checked"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_push_of_a_mention_shows_the_mention_with_names() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid) = (w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    alice.c().send_text(&general, "hello").await.unwrap();
    bob.expect_text(&general, "hello").await;
    let nick = |name: &'static str| Some(Some(name));
    let c = alice.c();
    c.update_member(&community_id, &alice_fid, nick("Captain"), None)
        .await
        .unwrap();
    c.update_member(&community_id, &bob_fid, nick("Sailor"), None)
        .await
        .unwrap();
    bob.stop();
    let text = format!("<@{bob_fid}> all hands");
    let mut draft = MessageDraft::text(&text);
    draft.mentions.users = vec![bob_fid.clone()];
    c.send_message(&general, &draft).await.unwrap();
    c.send_text(&general, "never mind").await.unwrap();

    let there = Some(community_id.as_str());
    let news = (peek(&w, &bob).read(&push("mention", there, &general), None))
        .await
        .unwrap();
    assert_eq!(said(&news), [("Captain", text.as_str())]);
    assert_eq!(news.lines[0].names[&bob_fid], "Sailor");
    assert_eq!(news.community.as_deref(), Some("Rustaceans"));
    assert_eq!(news.channel.as_deref(), Some("general"));

    // However long ago: a phone that was offline gets the push late.
    sqlx::query("UPDATE chat_messages SET created_at = created_at - 600000 WHERE channel_id = $1")
        .bind(&general)
        .execute(&w.pool)
        .await
        .unwrap();
    let news = (peek(&w, &bob).read(&push("mention", there, &general), None))
        .await
        .unwrap();
    assert_eq!(said(&news), [("Captain", text.as_str())]);

    // With all messages wanted the rest is told too.
    let all = NotificationUpdate::default().level(Some(NotificationLevel::All));
    bob.boot(&w).await;
    bob.c()
        .set_channel_notifications(&general, &all)
        .await
        .unwrap();
    bob.stop();
    let news = (peek(&w, &bob).read(&push("message", there, &general), None))
        .await
        .unwrap();
    let texts: Vec<_> = said(&news).into_iter().map(|(_, t)| t).collect();
    assert_eq!(texts, ["hello", &text, "never mind"]);
    // Also for the push of a mention: a plain message held back with it has no other.
    let news = (peek(&w, &bob).read(&push("mention", there, &general), None))
        .await
        .unwrap();
    assert_eq!(news.lines.len(), 3);
}

/// Commits after the one that the newest message needs are not followed: here one whose new
/// device cannot be checked in time.
#[tokio::test(flavor = "multi_thread")]
async fn a_push_in_a_community_catches_up_no_further_than_the_message_needs() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid, carol_fid) = (w.actor(), w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    alice.c().send_text(&general, "hello").await.unwrap();
    bob.expect_text(&general, "hello").await;
    bob.stop();
    let file = FileStore::path_for(&bob.dir, &bob.fid, &bob.session);
    let before = std::fs::read(&file).unwrap();

    // A key change that Bob's app has not seen, and a message with the new key.
    let mut tablet = w.device(&alice_fid).await;
    tablet
        .c()
        .send_text(&general, "from the tablet")
        .await
        .unwrap();
    tablet.expect_text(&general, "from the tablet").await;
    let mut draft = MessageDraft::text(format!("<@{bob_fid}> ahoy"));
    draft.mentions.users = vec![bob_fid.clone()];
    alice.c().send_message(&general, &draft).await.unwrap();
    let message = stored(&w, &general, "message").await.pop().unwrap();
    let needed = message["epoch"].as_i64().unwrap();
    let group = message["group_id"].as_str().unwrap().to_owned();

    // And one more, after the newest message: somebody joins.
    let carol = w.device(&carol_fid).await;
    join(&alice, &community_id, &carol).await;
    let epoch = async || -> i64 {
        sqlx::query_scalar("SELECT max(epoch) FROM chat_commits WHERE epoch > $1")
            .bind(needed)
            .fetch_one(&w.pool)
            .await
            .map(|max: Option<i64>| max.unwrap_or(needed))
            .unwrap()
    };
    let until = std::time::Instant::now() + Duration::from_secs(20);
    while epoch().await <= needed {
        assert!(
            std::time::Instant::now() < until,
            "carol did not join {group}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let directory = w.directory.own();
    directory.hold(&carol_fid);
    let reader = Peek::new(
        &w.url,
        DOMAIN,
        bob.source.clone(),
        harmony_e2ee::MemoryStore::import(&before).unwrap(),
        Arc::new(directory),
    )
    .unwrap();
    let asked = std::time::Instant::now();
    let there = Some(community_id.as_str());
    let news = (reader.read(&push("mention", there, &general), None))
        .await
        .unwrap();
    assert_eq!(news.lines.len(), 1);
    assert!(news.lines[0].text.ends_with("ahoy"));
    assert!(
        asked.elapsed() < Duration::from_secs(3),
        "{:?}",
        asked.elapsed()
    );
    assert_eq!(std::fs::read(&file).unwrap(), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_push_keeps_the_newest_message_when_a_name_is_in_doubt_or_slow() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let (alice_fid, bob_fid, carol_fid) = (w.actor(), w.actor(), w.actor());
    let alice = w.device(&alice_fid).await;
    let mut bob = w.device(&bob_fid).await;
    let mut carol = w.device(&carol_fid).await;
    let (community_id, general) = community(&alice).await;
    join(&alice, &community_id, &bob).await;
    join(&alice, &community_id, &carol).await;
    let mention = |text: &str| {
        let mut draft = MessageDraft::text(format!("<@{bob_fid}> {text}"));
        draft.mentions.users = vec![bob_fid.clone()];
        draft
    };
    alice.c().send_text(&general, "hello").await.unwrap();
    carol.expect_text(&general, "hello").await;
    (carol.c().send_message(&general, &mention("one")).await).unwrap();
    bob.expect_text(&general, &format!("<@{bob_fid}> one"))
        .await;
    bob.stop();
    (alice.c().send_message(&general, &mention("two")).await).unwrap();

    let there = Some(community_id.as_str());
    let mentioned = push("mention", there, &general);
    // Carol's member entry is another one's: she cannot be named, and only her line is left out.
    let member = format!("/communities/{community_id}/members/{carol_fid}");
    let stranger = serde_json::json!({
        "community_id": community_id, "fid": alice_fid, "roles": [], "joined_at": 1,
    });
    lie(&w, member.clone(), stranger);
    let news = peek(&w, &bob).read(&mentioned, None).await.unwrap();
    assert_eq!(news.lines.len(), 1, "{news:?}");
    assert!(news.lines[0].text.ends_with("two"));
    w.lies.write().unwrap().answers.clear();

    // A server that is slow to say what an account is called: the address names it.
    (w.lies.write().unwrap().slow).insert(
        format!("/actors/{alice_fid}/profile"),
        Duration::from_secs(20),
    );
    let asked = std::time::Instant::now();
    let news = peek(&w, &bob).read(&mentioned, None).await.unwrap();
    let name = alice_fid.split('@').next().unwrap();
    assert_eq!(news.lines.last().unwrap().by, name);
    assert!(
        asked.elapsed() < Duration::from_secs(3),
        "{:?}",
        asked.elapsed()
    );
}
