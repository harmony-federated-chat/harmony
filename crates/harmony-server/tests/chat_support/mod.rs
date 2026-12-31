// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Test world for the harmony-chat routes: a real database (HARMONY_TEST_DATABASE_URL), the
//! chat extension with fake authentication, a recording event sink and a certificate directory.
//! Tests use random FIDs, so they can share one database.

#![allow(
    dead_code,
    clippy::missing_panics_doc,
    clippy::must_use_candidate,
    clippy::unused_self,
    clippy::format_collect,
    clippy::doc_markdown
)]

use std::sync::Arc;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Method, Request, StatusCode},
};
use harmony_core::keys::SigningKey;
use harmony_server::{
    AppState, ChatConfig, Config,
    chat::{
        CertLookup, ChatServices, HeaderSensitive, MlsPolicy, RecordingEvents, StaticCerts,
        envelope::{EnvelopeRequest, outer_tbs},
        perms,
        testing::StaticTokens,
    },
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

pub const BASE: &str = "/.p2/harmony-chat/v0";

/// Worlds share one database, and `ChatHandle::sweep` works on every group in it: it voids
/// leases, re-leases other worlds' groups into its own event sink and deletes old welcomes.
/// A test that sweeps therefore runs alone (`world_exclusive!`); every other world holds a
/// shared guard for as long as it lives. Without this, tests such as
/// `commits_are_ordered_leased_and_deliver_welcomes` failed now and then when a sweep from
/// another test ran in the middle of them.
static SWEEP_LOCK: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

#[allow(dead_code)]
enum Guard {
    Shared(tokio::sync::RwLockReadGuard<'static, ()>),
    Exclusive(tokio::sync::RwLockWriteGuard<'static, ()>),
}

/// Like `world!`, for tests that run `ChatHandle::sweep`.
#[macro_export]
macro_rules! world_exclusive {
    () => {
        match $crate::chat_support::World::exclusive().await {
            Some(w) => w,
            None => return,
        }
    };
    ($f:expr) => {
        match $crate::chat_support::World::exclusive_with($f).await {
            Some(w) => w,
            None => return,
        }
    };
}

/// Skips the test (returns) when no database is configured.
#[macro_export]
macro_rules! world {
    () => {
        match $crate::chat_support::World::new().await {
            Some(w) => w,
            None => return,
        }
    };
    ($f:expr) => {
        match $crate::chat_support::World::with($f).await {
            Some(w) => w,
            None => return,
        }
    };
}

/// A signup issuer that records its calls and hands out predictable links.
#[derive(Default)]
pub struct FakeSignup {
    pub issued: std::sync::Mutex<Vec<std::time::Duration>>,
    pub fail: std::sync::atomic::AtomicBool,
}

impl harmony_server::signup::SignupIssuer for FakeSignup {
    fn issue(
        &self,
        ttl: std::time::Duration,
    ) -> harmony_server::gateway::BoxFuture<
        '_,
        Result<harmony_server::signup::IssuedSignup, harmony_server::signup::SignupError>,
    > {
        let n = {
            let mut issued = self.issued.lock().unwrap();
            issued.push(ttl);
            issued.len()
        };
        let fail = self.fail.load(std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            if fail {
                return Err(harmony_server::signup::SignupError::Unavailable);
            }
            Ok(harmony_server::signup::IssuedSignup {
                id: format!("token-{n}"),
                url: format!("http://id.test/st/fake{n}"),
            })
        })
    }
}

pub struct World {
    pub app: Router,
    /// The server state behind `app`, to start background tasks on.
    pub state: AppState,
    pub signup: Arc<FakeSignup>,
    pub events: Arc<RecordingEvents>,
    pub tokens: Arc<StaticTokens>,
    pub certs: Arc<StaticCerts>,
    pub admins: Arc<harmony_server::chat::testing::StaticAdmins>,
    pub pool: PgPool,
    pub handle: harmony_server::chat::ChatHandle,
    /// The voice extension, when the world has it (`ChatConfig::voice`).
    pub voice: Option<harmony_server::voice::VoiceHandle>,
    pub sfu: Arc<harmony_server::voice::testing::FakeSfu>,
    pub voice_events: Arc<harmony_server::voice::RecordingVoiceEvents>,
    pub dir: tempfile::TempDir,
    _guard: Guard,
}

#[derive(Clone)]
pub struct User {
    pub fid: String,
    pub token: String,
    pub session: String,
    pub key: Arc<SigningKey>,
    pub serial: String,
}

fn random_hex(n: usize) -> String {
    (0..n)
        .map(|_| format!("{:x}", rand::random::<u8>() % 16))
        .collect()
}

impl World {
    /// A confirmed redirect from `old` to `new`, and what `new` sends to take over the memberships:
    /// the move statement of `old`'s device, which is approved.
    pub async fn moved(&self, old: &User, new: &User) -> Value {
        sqlx::query(
            "INSERT INTO redirects (source_fid, target_fid, source_confirmed, target_confirmed) \
             VALUES ($1, $2, true, true)",
        )
        .bind(&old.fid)
        .bind(&new.fid)
        .execute(&self.pool)
        .await
        .unwrap();
        let at = u64::try_from(harmony_server::chat::now_ms()).unwrap();
        let root = harmony_e2ee::approval::ApprovalStatement::sign(
            &old.key,
            &old.fid,
            harmony_e2ee::approval::ApprovalKind::Root,
            Some(&old.session),
            &old.key.verifying_key(),
            "first_device",
            at,
        )
        .unwrap();
        let (status, body) = self
            .post(old, "/me/approvals", json!({ "statements": [root] }))
            .await;
        assert!(status.is_success(), "{body}");
        let statement = harmony_e2ee::move_statement::MoveStatement::sign(
            &old.key,
            &old.fid.parse().unwrap(),
            &new.fid.parse().unwrap(),
            &old.session.parse().unwrap(),
            &old.serial,
            at,
        )
        .unwrap();
        json!({ "from": old.fid, "statement": statement })
    }

    pub async fn new() -> Option<Self> {
        Self::with(|_| {}).await
    }

    pub async fn with(adjust: impl FnOnce(&mut ChatConfig)) -> Option<Self> {
        Self::build(false, adjust).await
    }

    /// A world that no other world of this test binary overlaps with.
    pub async fn exclusive() -> Option<Self> {
        Self::build(true, |_| {}).await
    }

    /// Like `exclusive`, with a changed configuration.
    pub async fn exclusive_with(adjust: impl FnOnce(&mut ChatConfig)) -> Option<Self> {
        Self::build(true, adjust).await
    }

    /// A world that validates MLS objects like production (`MlsPolicy::Strict`); its tests need
    /// real key packages, GroupInfos and commits.
    pub async fn strict() -> Option<Self> {
        Self::build_with(false, MlsPolicy::Strict, |_| {}).await
    }

    /// A world with opaque MLS objects that enforces device approval (§4.2.7) like production.
    pub async fn approving() -> Option<Self> {
        Self::build_full(false, MlsPolicy::Trusting, true, |_| {}).await
    }

    /// Like `approving`, for tests that run `ChatHandle::sweep`.
    pub async fn approving_exclusive() -> Option<Self> {
        Self::build_full(true, MlsPolicy::Trusting, true, |_| {}).await
    }

    /// A world whose voice extension uses `settings` (shorter timeouts).
    pub async fn voice_timed(settings: harmony_server::voice::VoiceSettings) -> Option<Self> {
        Self::build_voice(false, MlsPolicy::Trusting, false, |_| {}, settings, None).await
    }

    /// A world whose voice extension uses `sfu` as its media server.
    pub async fn voice_media(sfu: Arc<dyn harmony_server::voice::Sfu>) -> Option<Self> {
        let settings = Self::voice_settings();
        Self::build_voice(
            false,
            MlsPolicy::Trusting,
            false,
            |_| {},
            settings,
            Some(sfu),
        )
        .await
    }

    /// The voice settings of test worlds: the spec's limits and timeouts, with a fast
    /// permission re-check.
    pub fn voice_settings() -> harmony_server::voice::VoiceSettings {
        harmony_server::voice::VoiceSettings {
            recheck_period: std::time::Duration::from_millis(200),
            ..harmony_server::voice::VoiceSettings::default()
        }
    }

    async fn build(exclusive: bool, adjust: impl FnOnce(&mut ChatConfig)) -> Option<Self> {
        Self::build_with(exclusive, MlsPolicy::Trusting, adjust).await
    }

    async fn build_with(
        exclusive: bool,
        policy: MlsPolicy,
        adjust: impl FnOnce(&mut ChatConfig),
    ) -> Option<Self> {
        // Opaque-blob worlds test the delivery service, not approvals; strict ones are real.
        Self::build_full(exclusive, policy, policy == MlsPolicy::Strict, adjust).await
    }

    async fn build_full(
        exclusive: bool,
        policy: MlsPolicy,
        approvals: bool,
        adjust: impl FnOnce(&mut ChatConfig),
    ) -> Option<Self> {
        Self::build_voice(
            exclusive,
            policy,
            approvals,
            adjust,
            Self::voice_settings(),
            None,
        )
        .await
    }

    async fn build_voice(
        exclusive: bool,
        policy: MlsPolicy,
        approvals: bool,
        adjust: impl FnOnce(&mut ChatConfig),
        voice_settings: harmony_server::voice::VoiceSettings,
        media: Option<Arc<dyn harmony_server::voice::Sfu>>,
    ) -> Option<Self> {
        let guard = if exclusive {
            Guard::Exclusive(SWEEP_LOCK.write().await)
        } else {
            Guard::Shared(SWEEP_LOCK.read().await)
        };
        let Ok(url) = std::env::var("HARMONY_TEST_DATABASE_URL") else {
            eprintln!("skipped: HARMONY_TEST_DATABASE_URL not set");
            return None;
        };
        let pool = harmony_server::db::connect(&url, std::time::Duration::from_secs(30), 5)
            .await
            .unwrap();
        harmony_server::db::migrate(&pool).await.unwrap();
        // A runtime override of the creation policy (set by the administration tests) would
        // win over the configuration these tests build.
        sqlx::query("DELETE FROM server_meta WHERE key = 'community_creation_policy'")
            .execute(&pool)
            .await
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut config: Config = {
            let vars = [
                ("HARMONY_DATABASE_URL", url.as_str()),
                ("HARMONY_DOMAIN", "example.org"),
                ("HARMONY_WEB_DIR", "/nonexistent/harmony-web"),
            ];
            Config::from_sources(None, |name| {
                vars.iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| (*v).to_owned())
            })
            .unwrap()
        };
        let mut settings = config.chat.clone();
        settings.storage_dir = dir.path().to_path_buf();
        adjust(&mut settings);
        config.chat = settings.clone();
        let config_voice = settings.voice;
        let signup = Arc::new(FakeSignup::default());
        let state = AppState::new(config, pool.clone()).with_signup_issuer(signup.clone());
        let events = Arc::new(RecordingEvents::default());
        let tokens = Arc::new(StaticTokens::default());
        let certs = Arc::new(StaticCerts::default());
        let admins = Arc::new(harmony_server::chat::testing::StaticAdmins::default());
        let services = ChatServices::new(&state)
            .with_auth(tokens.clone())
            .with_events(events.clone())
            .with_certs(certs.clone())
            .with_admins(admins.clone())
            .with_sensitive(Arc::new(HeaderSensitive))
            .with_mls_policy(policy)
            .with_device_approval(approvals)
            .with_settings(settings);
        let (extension, handle) = harmony_server::chat::extension_with_handle(&state, services);
        let sfu = Arc::new(harmony_server::voice::testing::FakeSfu::default());
        let voice_events = Arc::new(harmony_server::voice::RecordingVoiceEvents::default());
        let mut extensions = vec![extension];
        let voice = config_voice.then(|| {
            let (extension, voice) = harmony_server::voice::extension_with_handle(
                &handle,
                harmony_server::voice::VoiceServices::new(&state)
                    .with_events(voice_events.clone())
                    .with_sfu(media.unwrap_or_else(|| sfu.clone()))
                    .with_settings(voice_settings),
            );
            extensions.push(extension);
            voice
        });
        let app = harmony_server::router_with(state.clone(), extensions);
        Some(Self {
            app,
            state,
            signup,
            events,
            tokens,
            certs,
            admins,
            pool,
            handle,
            voice,
            sfu,
            voice_events,
            dir,
            _guard: guard,
        })
    }

    /// Gives the gateway the hooks of chat and voice, as the router of the server does.
    pub fn join_voice_hooks(&self) {
        self.state.gateway.set_hooks(Arc::new(self.handle.clone()));
        if let Some(voice) = &self.voice {
            self.state.gateway.add_hooks(Arc::new(voice.clone()));
        }
    }

    /// A new local user with a fresh token, session and certificate key.
    pub fn user(&self) -> User {
        self.user_on("example.org")
    }

    pub fn user_on(&self, domain: &str) -> User {
        let fid = format!("u{}@{domain}", random_hex(12));
        let token = format!("tok-{}", random_hex(16));
        let session = format!("s{}", random_hex(6));
        let key = Arc::new(SigningKey::from_test_seed(rand::random()));
        let serial = "7".to_owned();
        self.tokens.insert(&token, &fid, &session);
        self.certs.insert(
            &fid,
            &session,
            &serial,
            CertLookup::Verified(key.verifying_key()),
        );
        User {
            fid,
            token,
            session,
            key,
            serial,
        }
    }

    /// Another device of the same actor.
    pub fn device_of(&self, user: &User) -> User {
        let token = format!("tok-{}", random_hex(16));
        let session = format!("s{}", random_hex(6));
        let key = Arc::new(SigningKey::from_test_seed(rand::random()));
        self.tokens.insert(&token, &user.fid, &session);
        self.certs.insert(
            &user.fid,
            &session,
            &user.serial,
            CertLookup::Verified(key.verifying_key()),
        );
        User {
            fid: user.fid.clone(),
            token,
            session,
            key,
            serial: user.serial.clone(),
        }
    }

    pub async fn raw(
        &self,
        user: Option<&User>,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
        extra: &[(&str, &str)],
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut request = Request::builder()
            .method(Method::from_bytes(method.as_bytes()).unwrap())
            .uri(format!("{BASE}{path}"));
        if let Some(u) = user {
            request = request.header("authorization", format!("Bearer {}", u.token));
        }
        if let Some(ct) = content_type {
            request = request.header("content-type", ct);
        }
        for (k, v) in extra {
            request = request.header(*k, *v);
        }
        let response = self
            .app
            .clone()
            .oneshot(request.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), 64 << 20)
            .await
            .unwrap()
            .to_vec();
        (status, headers, bytes)
    }

    pub async fn call(
        &self,
        user: Option<&User>,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let (ct, bytes) = match body {
            Some(b) => (Some("application/json"), serde_json::to_vec(&b).unwrap()),
            None => (None, Vec::new()),
        };
        let (status, _, bytes) = self.raw(user, method, path, ct, bytes, &[]).await;
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, json)
    }

    /// A request outside the extension (the invite pages). `extra` are headers.
    pub async fn root(
        &self,
        method: &str,
        path: &str,
        extra: &[(&str, &str)],
    ) -> (StatusCode, HeaderMap, String) {
        let mut request = Request::builder()
            .method(Method::from_bytes(method.as_bytes()).unwrap())
            .uri(path);
        for (k, v) in extra {
            request = request.header(*k, *v);
        }
        let response = self
            .app
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (
            status,
            headers,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }

    /// A JSON request to the voice extension (`path` relative to its base path).
    pub async fn voice_call(
        &self,
        u: &User,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(Method::from_bytes(method.as_bytes()).unwrap())
            .uri(format!("{}{path}", harmony_server::voice::BASE_PATH))
            .header("authorization", format!("Bearer {}", u.token));
        let body = match body {
            Some(b) => {
                request = request.header("content-type", "application/json");
                Body::from(serde_json::to_vec(&b).unwrap())
            }
            None => Body::empty(),
        };
        let response = self
            .app
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    pub async fn get(&self, u: &User, path: &str) -> (StatusCode, Value) {
        self.call(Some(u), "GET", path, None).await
    }

    pub async fn post(&self, u: &User, path: &str, body: Value) -> (StatusCode, Value) {
        self.call(Some(u), "POST", path, Some(body)).await
    }

    pub async fn put(&self, u: &User, path: &str, body: Value) -> (StatusCode, Value) {
        self.call(Some(u), "PUT", path, Some(body)).await
    }

    pub async fn patch(&self, u: &User, path: &str, body: Value) -> (StatusCode, Value) {
        self.call(Some(u), "PATCH", path, Some(body)).await
    }

    pub async fn delete(&self, u: &User, path: &str) -> (StatusCode, Value) {
        self.call(Some(u), "DELETE", path, None).await
    }

    /// Connects the device to the service channel and sends its status, as clients do after
    /// `ready` (spec §2.10).
    pub async fn online(&self, u: &User) {
        self.handle.subscribe(&u.fid, &u.session).await.unwrap();
        self.handle
            .command(
                &u.fid,
                &u.session,
                "presence.set",
                &json!({ "status": "online" }),
            )
            .await
            .unwrap();
    }

    /// Creates a community and returns the response body (`community`, `channels`, `roles`, `me`).
    pub async fn community(&self, owner: &User, name: &str) -> Value {
        let (status, body) = self
            .post(owner, "/communities", json!({ "name": name }))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body
    }

    /// Makes `member` join the community with an invite from `owner`.
    pub async fn join(&self, owner: &User, community_id: &str, member: &User) {
        let (status, invite) = self
            .post(
                owner,
                &format!("/communities/{community_id}/invites"),
                json!({}),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{invite}");
        let code = invite["code"].as_str().unwrap();
        let (status, body) = self
            .post(member, &format!("/invites/{code}/accept"), json!({}))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// Creates a role and returns its id.
    pub async fn role(&self, owner: &User, community_id: &str, name: &str, bits: u64) -> String {
        let (status, body) = self
            .post(
                owner,
                &format!("/communities/{community_id}/roles"),
                json!({ "name": name, "permissions": bits.to_string() }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["id"].as_str().unwrap().to_owned()
    }

    pub async fn give_role(&self, owner: &User, community_id: &str, member: &User, roles: &[&str]) {
        let (status, body) = self
            .patch(
                owner,
                &format!("/communities/{community_id}/members/{}", member.fid),
                json!({ "roles": roles }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// The `lease_id` of the newest `mls.group_needed` event this device received.
    pub fn group_lease(&self, u: &User) -> Option<String> {
        self.events
            .all()
            .into_iter()
            .rev()
            .find_map(|(target, event)| match target {
                harmony_server::chat::Target::Session(f, s)
                    if f == u.fid && s == u.session && event.name == "mls.group_needed" =>
                {
                    event.data["lease_id"].as_str().map(str::to_owned)
                }
                _ => None,
            })
    }

    /// Answers the newest `mls.group_needed` lease of `u` by registering a group; returns its id.
    pub async fn make_group(&self, u: &User) -> String {
        let lease = self.group_lease(u).expect("a group_needed lease");
        let group_id = harmony_server::chat::b64u(&rand::random::<[u8; 16]>());
        let (status, body) = self
            .post(
                u,
                "/mls/groups",
                json!({ "group_id": group_id, "lease_id": lease, "group_info": harmony_server::chat::b64u(b"group-info-0") }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        group_id
    }

    /// A signed text envelope for `channel_id` as `u`.
    pub fn envelope(
        &self,
        u: &User,
        channel_id: &str,
        group_id: &str,
        epoch: i64,
    ) -> EnvelopeRequest {
        let mut req = EnvelopeRequest {
            channel_id: Some(channel_id.to_owned()),
            kind: "message".into(),
            target_id: None,
            author: u.fid.clone(),
            session_id: u.session.clone(),
            cert_serial: u.serial.clone(),
            group_id: group_id.to_owned(),
            epoch,
            nonce: harmony_server::chat::b64u(&rand::random::<[u8; 24]>()),
            ciphertext: harmony_server::chat::b64u(&[7u8; 300]),
            client_ref: harmony_server::chat::b64u(&rand::random::<[u8; 16]>()),
            client_ts: harmony_server::chat::now_ms(),
            attachment_ids: vec![],
            mention_hints: None,
            reaction_tag: None,
            signature: String::new(),
        };
        self.sign(u, channel_id, &mut req);
        req
    }

    pub fn sign(&self, u: &User, channel_id: &str, req: &mut EnvelopeRequest) {
        let tbs = outer_tbs(req, channel_id);
        req.signature = harmony_server::chat::b64u(&u.key.sign(&tbs).to_bytes());
    }

    pub fn sign_with(&self, key: &SigningKey, channel_id: &str, req: &mut EnvelopeRequest) {
        let tbs = outer_tbs(req, channel_id);
        req.signature = harmony_server::chat::b64u(&key.sign(&tbs).to_bytes());
    }

    pub async fn send_envelope(
        &self,
        u: &User,
        channel_id: &str,
        req: &EnvelopeRequest,
    ) -> (StatusCode, Value) {
        self.post(
            u,
            &format!("/channels/{channel_id}/messages"),
            serde_json::to_value(req).unwrap(),
        )
        .await
    }

    /// Adds a device to the roster of a group directly (tests that are not about MLS).
    pub async fn join_roster(&self, group_id: &str, u: &User, epoch: i64) {
        sqlx::query(
            "INSERT INTO chat_group_members (group_id, fid, session_id, joined_epoch) VALUES ($1, $2, $3, $4) \
             ON CONFLICT DO NOTHING",
        )
        .bind(group_id)
        .bind(&u.fid)
        .bind(&u.session)
        .bind(epoch)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    /// The `general` channel id of a community view.
    pub fn general(view: &Value) -> String {
        view["channels"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "general")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

pub const ALL_BASIC: u64 = perms::DEFAULT_EVERYONE;

pub fn code(body: &Value) -> &str {
    body["code"].as_str().unwrap_or_default()
}
