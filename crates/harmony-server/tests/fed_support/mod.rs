// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Two (or more) full servers in one test process, each with its own database
//! schema and identity, reaching each other through [`Mesh`] instead of HTTPS:
//! the fake resolver of domains to routers.

#![allow(dead_code, clippy::missing_panics_doc, clippy::must_use_candidate)]

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode},
};
use harmony_core::{
    certs::{IdCert, IdCsr, Serial, ValidityPeriod},
    challenge::{ChallengeString, KeyTrialRequest},
    fid::Fid,
    gateway::ActorCertificateInvalidation,
    keys::SigningKey,
    session_id::SessionId,
};
use harmony_server::{
    AppState, Config,
    auth::{ActorLookup, hash_secret, new_hsat},
    federation::{CertBundle, PeerError, Peers, peers::parse_bundle},
    gateway::BoxFuture,
    identity::{ServerIdentity, now_secs},
    repo::sessions::{NewCode, NewSession, SessionRepo},
};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;

pub const BASE: &str = "/.p2/core/v1";

/// Resolves domains to in-process routers and fetches certificates from them
/// the way `HttpPeers` does over HTTPS, through the real routes.
#[derive(Default)]
pub struct Mesh {
    servers: Mutex<HashMap<String, Router>>,
    down: Mutex<Vec<String>>,
    api_bases: Mutex<HashMap<String, String>>,
    fetches: std::sync::atomic::AtomicUsize,
    /// How often servers asked for device approvals.
    approval_fetches: std::sync::atomic::AtomicUsize,
    /// What every server answers to that, instead of what it has.
    approvals: Mutex<Option<Value>>,
}

impl Mesh {
    pub fn register(&self, domain: &str, router: Router) {
        self.servers
            .lock()
            .unwrap()
            .insert(domain.to_owned(), router);
    }

    /// Makes a server unreachable (or reachable again).
    pub fn set_down(&self, domain: &str, down: bool) {
        let mut list = self.down.lock().unwrap();
        list.retain(|d| d != domain);
        if down {
            list.push(domain.to_owned());
        }
    }

    /// Makes `domain` publish its API at `base` (as its `.well-known` document would, §5.2).
    pub fn set_api_base(&self, domain: &str, base: &str) {
        self.api_bases
            .lock()
            .unwrap()
            .insert(domain.to_owned(), base.to_owned());
    }

    /// How many requests other servers made so far.
    pub fn fetches(&self) -> usize {
        self.fetches.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// How many times servers asked another one for device approvals so far.
    pub fn approval_fetches(&self) -> usize {
        self.approval_fetches
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Every server answers this when asked for device approvals.
    pub fn answer_approvals(&self, answer: Option<Value>) {
        *self.approvals.lock().unwrap() = answer;
    }

    /// A core fetch (certificates); [`Mesh::fetches`] counts these.
    async fn get(&self, domain: &str, path: &str) -> Result<Value, PeerError> {
        self.fetches
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.get_path(domain, &format!("{BASE}{path}")).await
    }

    async fn get_path(&self, domain: &str, path: &str) -> Result<Value, PeerError> {
        if self.down.lock().unwrap().iter().any(|d| d == domain) {
            return Err(PeerError::Unreachable("down".into()));
        }
        let router = self
            .servers
            .lock()
            .unwrap()
            .get(domain)
            .cloned()
            .ok_or_else(|| PeerError::Unreachable(format!("unknown host {domain}")))?;
        let response = router
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        match response.status() {
            StatusCode::OK => {
                let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
                Ok(serde_json::from_slice(&bytes).unwrap())
            }
            StatusCode::NOT_FOUND => Err(PeerError::NotFound),
            other => Err(PeerError::Unreachable(format!("answered {other}"))),
        }
    }
}

impl Peers for Mesh {
    fn device_approvals<'a>(&'a self, fid: &'a Fid) -> BoxFuture<'a, Result<Value, PeerError>> {
        Box::pin(async move {
            self.approval_fetches
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Some(answer) = self.approvals.lock().unwrap().clone() {
                return Ok(answer);
            }
            self.get_path(
                &fid.host(),
                &format!("/.p2/harmony-chat/v0/approvals/{fid}"),
            )
            .await
        })
    }

    fn api_base<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<String, PeerError>> {
        Box::pin(async move {
            Ok(self
                .api_bases
                .lock()
                .unwrap()
                .get(domain)
                .cloned()
                .unwrap_or_else(|| format!("https://{domain}{BASE}")))
        })
    }

    fn redirect_of<'a>(&'a self, fid: &'a Fid) -> BoxFuture<'a, Result<Option<Fid>, PeerError>> {
        Box::pin(async move {
            match self.get(fid.domain(), &format!("/redirect/{fid}")).await {
                Ok(value) => Ok(value["target"].as_str().and_then(|t| t.parse().ok())),
                Err(PeerError::NotFound) => Ok(None),
                Err(other) => Err(other),
            }
        })
    }

    fn server_cert<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<CertBundle, PeerError>> {
        Box::pin(async move { parse_bundle(&self.get(domain, "/idcert/server").await?) })
    }

    fn actor_certs<'a>(
        &'a self,
        fid: &'a Fid,
        at: Option<u64>,
    ) -> BoxFuture<'a, Result<Vec<CertBundle>, PeerError>> {
        Box::pin(async move {
            let path = match at {
                Some(at) => format!("/idcert/actor/{fid}?timestamp={at}"),
                None => format!("/idcert/actor/{fid}"),
            };
            let value = self.get(&fid.host(), &path).await?;
            value["certs"]
                .as_array()
                .unwrap()
                .iter()
                .map(parse_bundle)
                .collect()
        })
    }
}

struct EveryoneActive;

impl ActorLookup for EveryoneActive {
    fn find_by_external_id<'a>(
        &'a self,
        _: &'a str,
    ) -> BoxFuture<'a, Result<Option<Fid>, harmony_server::ApiError>> {
        Box::pin(async { Ok(None) })
    }

    fn is_active<'a>(
        &'a self,
        _: &'a Fid,
    ) -> BoxFuture<'a, Result<bool, harmony_server::ApiError>> {
        Box::pin(async { Ok(true) })
    }
}

/// The real session authorization, with the sensitive action check replaced by a header. A passed
/// check is stored as the real one stores it (a used challenge of the session).
struct HeaderSensitive(harmony_server::identity::SharedAuthorizer, bool, PgPool);

impl harmony_server::identity::IssuanceAuthorizer for HeaderSensitive {
    fn authorize<'a>(
        &'a self,
        headers: &'a axum::http::HeaderMap,
    ) -> BoxFuture<'a, Result<harmony_server::identity::IssuanceDecision, harmony_server::ApiError>>
    {
        self.0.authorize(headers)
    }

    fn sensitive_action<'a>(
        &'a self,
        request: harmony_server::identity::SensitiveActionRequest<'a>,
    ) -> BoxFuture<'a, Result<(), harmony_server::ApiError>> {
        let ok = self.1 || request.headers.contains_key("x-sensitive-action");
        Box::pin(async move {
            if ok {
                // Without a proof the real check stores a challenge; mark that one used.
                let _ = self.0.sensitive_action(request).await;
                sqlx::query(
                    "UPDATE sensitive_challenges SET used_at = now() WHERE nonce = \
                     (SELECT nonce FROM sensitive_challenges WHERE used_at IS NULL \
                      ORDER BY expires_at DESC LIMIT 1)",
                )
                .execute(&self.2)
                .await
                .unwrap();
                Ok(())
            } else {
                Err(harmony_server::ApiError::new(
                    harmony_server::ErrorCode::Unauthorized,
                ))
            }
        })
    }

    fn recently_confirmed<'a>(
        &'a self,
        headers: &'a axum::http::HeaderMap,
        within_secs: i64,
    ) -> BoxFuture<'a, Result<bool, harmony_server::ApiError>> {
        self.0.recently_confirmed(headers, within_secs)
    }

    fn commit_initial<'a>(
        &'a self,
        grant: &'a harmony_server::identity::InitialGrant,
        session: &'a SessionId,
        serial: &'a Serial,
    ) -> BoxFuture<'a, Result<(), harmony_server::ApiError>> {
        self.0.commit_initial(grant, session, serial)
    }
}

/// One server: its state, router and database schema.
pub struct Node {
    pub domain: String,
    pub state: AppState,
    pub router: Router,
    pub pool: PgPool,
    pub identity: Arc<ServerIdentity>,
    /// The key of `identity`, for certificates that the server would not issue.
    pub identity_key: SigningKey,
    /// Where uploads go, removed with the node. The default is only root's to create.
    _storage: tempfile::TempDir,
}

fn config(domain: &str, extra: &[(&str, &str)]) -> Config {
    let mut vars: Vec<(String, String)> = vec![
        (
            "HARMONY_DATABASE_URL".into(),
            "postgres://harmony:harmony@127.0.0.1:1/harmony".into(),
        ),
        ("HARMONY_DOMAIN".into(), domain.into()),
        ("HARMONY_WEB_DIR".into(), "/nonexistent/harmony-web".into()),
    ];
    for (k, v) in extra {
        vars.retain(|(key, _)| key != k);
        vars.push(((*k).into(), (*v).into()));
    }
    Config::from_sources(None, |name| {
        vars.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
    })
    .unwrap()
}

impl Node {
    /// A server for `domain` in a fresh schema of the test database, or `None`
    /// (skip) without `HARMONY_TEST_DATABASE_URL`.
    pub async fn new(domain: &str, mesh: &Arc<Mesh>, extra: &[(&str, &str)]) -> Option<Self> {
        Self::build(domain, mesh, extra, false, false).await
    }

    /// Like [`Node::new`], but a request passes the sensitive action check (§6.6) when it has
    /// the header `x-sensitive-action`, instead of needing a real `IdP` proof.
    pub async fn with_header_sensitive(
        domain: &str,
        mesh: &Arc<Mesh>,
        extra: &[(&str, &str)],
    ) -> Option<Self> {
        Self::build(domain, mesh, extra, true, false).await
    }

    /// Like [`Node::with_header_sensitive`], but every sensitive action passes (for SDK tests
    /// that cannot run an `IdP`).
    pub async fn with_open_sensitive(
        domain: &str,
        mesh: &Arc<Mesh>,
        extra: &[(&str, &str)],
    ) -> Option<Self> {
        Self::build(domain, mesh, extra, true, true).await
    }

    async fn build(
        domain: &str,
        mesh: &Arc<Mesh>,
        extra: &[(&str, &str)],
        header_sensitive: bool,
        open_sensitive: bool,
    ) -> Option<Self> {
        let Ok(url) = std::env::var("HARMONY_TEST_DATABASE_URL") else {
            eprintln!("skipped: HARMONY_TEST_DATABASE_URL not set");
            return None;
        };
        let schema = format!("fed_{}", uuid::Uuid::new_v4().simple());
        let admin = PgPoolOptions::new()
            .max_connections(1)
            .connect(&url)
            .await
            .unwrap();
        sqlx::query(&format!("CREATE SCHEMA {schema}"))
            .execute(&admin)
            .await
            .unwrap();
        // The connections of PostgreSQL are limited, and every node holds a pool.
        admin.close().await;
        let set_path = format!("SET search_path TO {schema}");
        let pool = PgPoolOptions::new()
            .max_connections(5)
            // Many worlds share one PostgreSQL: what they do not use is given back.
            .idle_timeout(Duration::from_secs(3))
            .acquire_timeout(Duration::from_secs(10))
            .after_connect(move |conn, _| {
                let set_path = set_path.clone();
                Box::pin(async move {
                    sqlx::query(&set_path).execute(conn).await?;
                    Ok(())
                })
            })
            .connect(&url)
            .await
            .unwrap();
        harmony_server::db::migrate(&pool).await.unwrap();

        let storage = tempfile::tempdir().unwrap();
        let mut settings = vec![("HARMONY_CHAT_STORAGE_DIR", storage.path().to_str().unwrap())];
        settings.extend_from_slice(extra);
        let config = config(domain, &settings);
        let key = SigningKey::generate(&mut rand::rngs::OsRng);
        let csr = IdCsr::home_server(domain, &key).unwrap();
        let now = now_secs();
        let cert = IdCert::self_sign(
            &csr,
            &key,
            Serial::try_from(1).unwrap(),
            ValidityPeriod {
                not_before: now - 60,
                not_after: now + 365 * 24 * 3600,
            },
        )
        .unwrap();
        let identity = Arc::new(ServerIdentity::new(
            key.clone(),
            cert,
            domain,
            config.identity.clone(),
        ));
        let mut state = AppState::new(config, pool.clone())
            .with_identity(identity.clone())
            .with_peers(mesh.clone());
        if header_sensitive {
            let inner = state.issuance.clone();
            state = state.with_issuance_authorizer(Arc::new(HeaderSensitive(
                inner,
                open_sensitive,
                pool.clone(),
            )));
        }
        state.auth.set_actor_lookup(Arc::new(EveryoneActive));
        let router = harmony_server::router(state.clone());
        mesh.register(domain, router.clone());
        Some(Self {
            domain: domain.to_owned(),
            state,
            router,
            pool,
            identity,
            identity_key: key,
            _storage: storage,
        })
    }

    /// Sends a request; returns status and parsed JSON (`Null` if none).
    pub async fn call(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(Method::from_bytes(method.as_bytes()).unwrap())
            .uri(path);
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        let body = match body {
            Some(b) => {
                request = request.header("content-type", "application/json");
                Body::from(b.to_string())
            }
            None => Body::empty(),
        };
        let response = self
            .router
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

    /// Sends a request with any headers and body; returns status, headers and the raw body.
    pub async fn raw(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let mut request = Request::builder()
            .method(Method::from_bytes(method.as_bytes()).unwrap())
            .uri(path);
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        for (k, v) in headers {
            request = request.header(*k, *v);
        }
        let response = self
            .router
            .clone()
            .oneshot(request.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), 64 << 20).await.unwrap();
        (status, headers, bytes.to_vec())
    }

    /// A local actor with an HSAT and an ID-Cert for a new session.
    pub async fn actor(&self, localpart: &str) -> Actor {
        let fid: Fid = format!("{localpart}@{}", self.domain).parse().unwrap();
        let repo = SessionRepo::new(self.pool.clone());
        let (hsat, hash) = new_hsat();
        let code_hash = hash_secret(&uuid::Uuid::new_v4().to_string());
        let record = repo
            .create_pending_session(
                &NewSession {
                    actor_fid: &fid.to_string(),
                    iss: "https://idp.test",
                    sub: localpart,
                    sid: None,
                    scopes: "",
                    client_hint: Some("test"),
                },
                &NewCode {
                    code_hash: &code_hash,
                    redirect_uri: "http://127.0.0.1/cb",
                    code_challenge: "x",
                    ttl_secs: 60,
                },
            )
            .await
            .unwrap();
        repo.set_token(record, &hash).await.unwrap().unwrap();
        let session_id: SessionId = format!("s{}", &uuid::Uuid::new_v4().simple().to_string()[..8])
            .parse()
            .unwrap();
        let key = SigningKey::generate(&mut rand::rngs::OsRng);
        let csr = IdCsr::actor(&fid, session_id.clone(), &key).unwrap();
        let (status, body) = self
            .call(
                "POST",
                &format!("{BASE}/idcert/generate"),
                Some(&hsat),
                Some(json!({ "idCsr": csr.to_pem() })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let cert = IdCert::from_pem(body["idCert"].as_str().unwrap()).unwrap();
        Actor {
            fid,
            session_id,
            key,
            cert,
            hsat,
            record,
        }
    }

    /// Runs a key trial of `actor` against this server and returns the answer.
    pub async fn key_trial(&self, actor: &Actor) -> (StatusCode, Value) {
        let (status, challenge) = self.challenge().await;
        assert_eq!(status, StatusCode::OK);
        self.answer(actor, &challenge).await
    }

    /// The challenge string text this server hands out.
    pub async fn challenge(&self) -> (StatusCode, String) {
        let response = self
            .router
            .clone()
            .oneshot(
                Request::get(format!("{BASE}/session/auth"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (status, String::from_utf8(bytes.to_vec()).unwrap())
    }

    /// Signs `challenge` as `actor` and posts the key trial.
    pub async fn answer(&self, actor: &Actor, challenge: &str) -> (StatusCode, Value) {
        let parsed =
            ChallengeString::parse_for_actor(challenge.as_bytes(), &self.domain, now_secs())
                .unwrap();
        let trial = KeyTrialRequest::new(
            &parsed,
            &actor.key,
            actor.fid.clone(),
            actor.cert.serial().clone(),
        );
        self.post_trial(challenge, &trial).await
    }

    pub async fn post_trial(
        &self,
        challenge: &str,
        trial: &KeyTrialRequest,
    ) -> (StatusCode, Value) {
        let mut body = serde_json::to_value(trial).unwrap();
        body["challenge"] = json!(challenge);
        self.call("POST", &format!("{BASE}/session/auth"), None, Some(body))
            .await
    }
}

/// A local actor of a node: its session, key and certificate.
pub struct Actor {
    pub fid: Fid,
    pub session_id: SessionId,
    pub key: SigningKey,
    pub cert: IdCert,
    pub hsat: String,
    pub record: uuid::Uuid,
}

impl Actor {
    /// The signed notice that this actor's certificate is invalid, as
    /// the JSON body of `POST /idcert/invalidate`.
    pub fn invalidation(&self, since: u64) -> Value {
        let serial: u64 = self.cert.serial().to_decimal().parse().unwrap();
        let event = ActorCertificateInvalidation::sign(&self.key, serial, since);
        json!({
            "federation_id": self.fid.to_string(),
            "serial": serial.to_string(),
            "invalidSince": since.to_string(),
            "signature": event.signature,
        })
    }
}

/// Fetches an FSAT for `actor` on `host` or panics.
pub async fn fsat(host: &Node, actor: &Actor) -> String {
    let (status, body) = host.key_trial(actor).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["access_token"].as_str().unwrap().to_owned()
}
