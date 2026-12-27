// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Tests against a fake Pocket ID that implements the subset of its v2 API the
//! bootstrap uses.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
use tokio::net::TcpListener;

use super::*;

const KEY: &str = "test-api-key";

#[derive(Default)]
struct Fake {
    config: HashMap<String, String>,
    client: Option<Value>,
    secrets: Vec<String>,
    scim: Option<Value>,
    users: Vec<Value>,
    calls: Vec<String>,
    sync_status: u16,
    next_id: u32,
    signup_bodies: Vec<Value>,
}

type Shared = Arc<Mutex<Fake>>;

impl Fake {
    fn new() -> Self {
        let config = [
            ("appName", "Pocket ID"),
            ("allowUserSignups", "disabled"),
            ("allowOwnAccountEdit", "true"),
            ("emailOneTimeAccessAsUnauthenticatedEnabled", "false"),
            ("emailLoginNotificationMode", "disabled"),
        ];
        Self {
            config: config
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect(),
            sync_status: 500,
            ..Self::default()
        }
    }

    fn count(&self, call: &str) -> usize {
        self.calls.iter().filter(|c| c.as_str() == call).count()
    }

    fn client_json(&self) -> Value {
        let mut client = self.client.clone().unwrap();
        let secrets: Vec<Value> = self
            .secrets
            .iter()
            .map(|s| json!({"id": s, "prefix": &s[..4], "isActive": true}))
            .collect();
        client["credentials"] = json!({ "secrets": secrets });
        client
    }
}

fn mint(fake: &mut Fake) -> String {
    fake.next_id += 1;
    format!("{:04}secretvalue{:016}", fake.next_id, fake.next_id)
}

async fn handle(
    State(state): State<Shared>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if headers.get("x-api-key").and_then(|v| v.to_str().ok()) != Some(KEY) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let mut fake = state.lock().unwrap();
    let path = uri.path().to_owned();
    fake.calls.push(format!("{method} {path}"));
    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let json = |status: StatusCode, value: Value| (status, axum::Json(value)).into_response();
    match (method.as_str(), path.as_str()) {
        ("GET", "/api/application-configuration/all") => {
            let list: Vec<Value> = fake
                .config
                .iter()
                .map(|(k, v)| json!({"key": k, "value": v, "type": ""}))
                .collect();
            json(StatusCode::OK, Value::Array(list))
        }
        ("PUT", "/api/application-configuration") => {
            for (k, v) in body.as_object().unwrap() {
                fake.config.insert(k.clone(), v.as_str().unwrap().into());
            }
            json(StatusCode::OK, json!([]))
        }
        ("GET", "/api/oidc/clients/harmony") if fake.client.is_some() => {
            json(StatusCode::OK, fake.client_json())
        }
        ("POST", "/api/oidc/clients") => {
            let secret = mint(&mut fake);
            fake.secrets.push(secret.clone());
            fake.client = Some(body);
            let mut created = fake.client_json();
            created["createdSecret"] = json!({"secret": secret});
            json(StatusCode::CREATED, created)
        }
        ("PUT", "/api/oidc/clients/harmony") => {
            let mut body = body;
            body["id"] = json!("harmony");
            fake.client = Some(body);
            json(StatusCode::OK, fake.client_json())
        }
        ("POST", "/api/oidc/clients/harmony/secrets") => {
            let secret = mint(&mut fake);
            fake.secrets.push(secret.clone());
            json(StatusCode::CREATED, json!({"secret": secret}))
        }
        ("GET", "/api/oidc/clients/harmony/scim-service-provider") if fake.scim.is_some() => {
            json(StatusCode::OK, fake.scim.clone().unwrap())
        }
        ("POST", "/api/scim/service-provider") => {
            let mut body = body;
            body["id"] = json!("scim-1");
            fake.scim = Some(body.clone());
            json(StatusCode::CREATED, body)
        }
        ("PUT", "/api/scim/service-provider/scim-1") => {
            let mut body = body;
            body["id"] = json!("scim-1");
            fake.scim = Some(body.clone());
            json(StatusCode::OK, body)
        }
        ("POST", "/api/scim/service-provider/scim-1/sync") => {
            StatusCode::from_u16(fake.sync_status)
                .unwrap()
                .into_response()
        }
        ("GET", "/api/users") => json(StatusCode::OK, json!({"data": fake.users})),
        ("POST", "/api/users") => {
            if fake.users.iter().any(|u| u["username"] == body["username"]) {
                return json(StatusCode::BAD_REQUEST, json!({"error": "name in use"}));
            }
            let mut body = body;
            body["id"] = json!(format!("user-{}", fake.users.len() + 1));
            fake.users.push(body.clone());
            json(StatusCode::CREATED, body)
        }
        ("GET", path) if path.starts_with("/api/users/") => {
            let id = path.trim_start_matches("/api/users/");
            match fake.users.iter().find(|u| u["id"] == id) {
                Some(user) => json(StatusCode::OK, user.clone()),
                None => json(StatusCode::NOT_FOUND, json!({"error": "not found"})),
            }
        }
        ("POST", path) if path.ends_with("/one-time-access-token") => {
            json(StatusCode::CREATED, json!({"token": "onetimetoken"}))
        }
        ("POST", "/api/signup-tokens") => {
            fake.signup_bodies.push(body);
            json(
                StatusCode::CREATED,
                json!({"id": "st-1", "token": "SignupTok1234567", "usageLimit": 1}),
            )
        }
        _ => json(StatusCode::NOT_FOUND, json!({"error": "not found"})),
    }
}

async fn serve(state: Shared) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().fallback(handle).with_state(state);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

fn config(url: &str) -> Config {
    Config {
        internal_url: url.into(),
        public_url: "https://id.example.org".into(),
        api_key: KEY.into(),
        harmony_url: "https://chat.example.org".into(),
        harmony_internal_url: "http://harmony:8080".into(),
        admin_email: Some("admin@example.org".into()),
        admin_username: None,
        admin_display_name: None,
    }
}

async fn setup() -> (Shared, String) {
    let state = Shared::default();
    *state.lock().unwrap() = Fake::new();
    let url = serve(state.clone()).await;
    (state, url)
}

#[tokio::test]
async fn first_run_creates_everything() {
    let (state, url) = setup().await;
    let store = MemoryStore::default();
    let report = bootstrap(&config(&url), &store).await.unwrap();
    assert!(report.changed);
    assert_eq!(
        report.admin_link.as_deref(),
        Some("https://id.example.org/lc/onetimetoken")
    );

    let stored = store.load().await.unwrap().unwrap();
    let fake = state.lock().unwrap();
    let client = fake.client.clone().unwrap();
    assert_eq!(client["id"], "harmony");
    assert_eq!(client["name"], "Harmony");
    assert_eq!(client["isPublic"], false);
    assert_eq!(client["pkceEnabled"], true);
    assert_eq!(
        client["callbackURLs"],
        json!(["https://chat.example.org/.p2/core/v1/auth/oidc/callback"])
    );
    assert_eq!(
        client["backchannelLogoutURL"],
        "http://harmony:8080/.p2/core/v1/auth/oidc/backchannel-logout"
    );
    assert_eq!(fake.config["allowUserSignups"], "withToken");
    // Users cannot change their own username or e-mail at the identity provider.
    assert_eq!(fake.config["allowOwnAccountEdit"], "false");
    assert_eq!(
        fake.config["emailOneTimeAccessAsUnauthenticatedEnabled"],
        "true"
    );
    // Every sign-in is emailed to the user once SMTP is set up (harmony-chat §4.5).
    assert_eq!(fake.config["emailLoginNotificationMode"], "always");
    assert_eq!(fake.config["appName"], "Pocket ID");

    assert_eq!(stored.client_id, "harmony");
    assert_eq!(stored.client_secret, fake.secrets[0]);
    assert!(stored.admin_setup_done);
    let scim = fake.scim.clone().unwrap();
    assert_eq!(scim["endpoint"], "http://harmony:8080/.p2/core/v1/scim/v2");
    assert_eq!(scim["token"], stored.scim_token.as_str());
    assert_eq!(scim["oidcClientId"], "harmony");
    assert!(stored.scim_token.len() >= 32);
    assert_eq!(fake.users[0]["email"], "admin@example.org");
    assert_eq!(fake.users[0]["isAdmin"], true);
    // The failing sync (the SCIM server does not exist yet) is tolerated.
    // One sync with the provider's creation, one after the administrator
    // exists; otherwise the administrator would reach Harmony only when
    // Pocket ID next pushes by itself.
    assert_eq!(fake.count("POST /api/scim/service-provider/scim-1/sync"), 2);
    let last_sync = fake
        .calls
        .iter()
        .rposition(|c| c == "POST /api/scim/service-provider/scim-1/sync");
    let user_created = fake.calls.iter().position(|c| c == "POST /api/users");
    assert!(last_sync > user_created, "{:?}", fake.calls);
}

fn quick_policy() -> SyncPolicy {
    SyncPolicy {
        min_interval: Duration::from_millis(300),
        poll_every: Duration::from_millis(50),
        wait: Duration::from_secs(1),
    }
}

async fn provisioned() -> (Shared, PocketSync) {
    let (state, url) = setup().await;
    bootstrap(&config(&url), &MemoryStore::default())
        .await
        .unwrap();
    {
        let mut fake = state.lock().unwrap();
        fake.sync_status = 200;
        fake.calls.clear();
    }
    let sync = PocketSync::new(&url, KEY, quick_policy());
    (state, sync)
}

#[tokio::test]
async fn on_demand_sync_asks_pocket_id_to_push() {
    let (state, sync) = provisioned().await;
    sync.trigger().await;
    let fake = state.lock().unwrap();
    assert_eq!(
        fake.calls,
        [
            "GET /api/oidc/clients/harmony/scim-service-provider",
            "POST /api/scim/service-provider/scim-1/sync"
        ]
    );
}

#[tokio::test]
async fn on_demand_sync_is_rate_limited() {
    let (state, sync) = provisioned().await;
    for _ in 0..5 {
        sync.trigger().await;
    }
    assert_eq!(
        state
            .lock()
            .unwrap()
            .count("POST /api/scim/service-provider/scim-1/sync"),
        1
    );
    tokio::time::sleep(Duration::from_millis(350)).await;
    sync.trigger().await;
    assert_eq!(
        state
            .lock()
            .unwrap()
            .count("POST /api/scim/service-provider/scim-1/sync"),
        2
    );
}

#[tokio::test]
async fn concurrent_logins_share_one_sync() {
    let (state, sync) = provisioned().await;
    let sync = Arc::new(sync);
    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let sync = Arc::clone(&sync);
            tokio::spawn(async move { sync.trigger().await })
        })
        .collect();
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(
        state
            .lock()
            .unwrap()
            .count("POST /api/scim/service-provider/scim-1/sync"),
        1
    );
}

#[tokio::test]
async fn failed_on_demand_sync_does_not_panic_and_is_still_paced() {
    let (state, sync) = provisioned().await;
    state.lock().unwrap().sync_status = 500;
    sync.trigger().await;
    sync.trigger().await;
    assert_eq!(
        state
            .lock()
            .unwrap()
            .count("POST /api/scim/service-provider/scim-1/sync"),
        1
    );
}

#[tokio::test]
async fn rerun_changes_nothing() {
    let (state, url) = setup().await;
    let store = MemoryStore::default();
    bootstrap(&config(&url), &store).await.unwrap();
    let before = store.load().await.unwrap().unwrap();
    state.lock().unwrap().calls.clear();

    let report = bootstrap(&config(&url), &store).await.unwrap();
    assert!(!report.changed);
    assert!(report.admin_link.is_none());
    {
        let fake = state.lock().unwrap();
        for call in &fake.calls {
            assert!(call.starts_with("GET "), "unexpected write: {call}");
        }
        assert_eq!(fake.secrets.len(), 1);
        assert_eq!(fake.users.len(), 1);
    }
    assert_eq!(store.load().await.unwrap().unwrap(), before);
}

#[tokio::test]
async fn drifted_client_and_scim_are_updated() {
    let (state, url) = setup().await;
    let store = MemoryStore::default();
    bootstrap(&config(&url), &store).await.unwrap();
    {
        let mut fake = state.lock().unwrap();
        fake.client.as_mut().unwrap()["callbackURLs"] = json!(["http://old/cb"]);
        fake.scim.as_mut().unwrap()["endpoint"] = json!("http://old/scim");
        fake.config
            .insert("allowUserSignups".into(), "disabled".into());
        fake.calls.clear();
    }
    let report = bootstrap(&config(&url), &store).await.unwrap();
    assert!(report.changed);
    let fake = state.lock().unwrap();
    assert_eq!(
        fake.client.as_ref().unwrap()["callbackURLs"],
        json!(["https://chat.example.org/.p2/core/v1/auth/oidc/callback"])
    );
    assert_eq!(
        fake.scim.as_ref().unwrap()["endpoint"],
        "http://harmony:8080/.p2/core/v1/scim/v2"
    );
    assert_eq!(fake.config["allowUserSignups"], "withToken");
    // Users cannot change their own username or e-mail at the identity provider.
    assert_eq!(fake.config["allowOwnAccountEdit"], "false");
    assert_eq!(fake.count("POST /api/oidc/clients"), 0);
    assert_eq!(fake.count("POST /api/scim/service-provider"), 0);
    assert_eq!(fake.secrets.len(), 1);
}

#[tokio::test]
async fn lost_secret_is_replaced() {
    let (state, url) = setup().await;
    let store = MemoryStore::default();
    bootstrap(&config(&url), &store).await.unwrap();
    store
        .save(&Credentials {
            client_secret: "gone".into(),
            ..store.load().await.unwrap().unwrap()
        })
        .await
        .unwrap();
    bootstrap(&config(&url), &store).await.unwrap();
    let secrets = state.lock().unwrap().secrets.clone();
    assert_eq!(secrets.len(), 2);
    assert_eq!(
        store.load().await.unwrap().unwrap().client_secret,
        secrets[1]
    );
}

#[tokio::test]
async fn the_first_administrator_is_remembered_by_user_id() {
    let (_state, url) = setup().await;
    let store = MemoryStore::default();
    bootstrap(&config(&url), &store).await.unwrap();
    assert_eq!(
        store.load_admin().await.unwrap(),
        Some(ServerAdmin {
            user_id: "user-1".into(),
            email: "admin@example.org".into()
        })
    );
}

#[tokio::test]
async fn an_upgraded_server_adopts_the_admin_email_user_once_per_address() {
    let (state, url) = setup().await;
    let store = MemoryStore::default();
    bootstrap(&config(&url), &store).await.unwrap();
    // As after the upgrade: set up, but no administrator stored.
    let upgraded = MemoryStore::default();
    upgraded
        .save(&store.load().await.unwrap().unwrap())
        .await
        .unwrap();
    bootstrap(&config(&url), &upgraded).await.unwrap();
    assert_eq!(
        upgraded.load_admin().await.unwrap().unwrap().user_id,
        "user-1"
    );

    // The address passes to somebody else: the stored administrator stays.
    state.lock().unwrap().users = vec![
        json!({"id": "user-1", "email": "old@example.org"}),
        json!({"id": "other", "email": "admin@example.org"}),
    ];
    let report = bootstrap(&config(&url), &upgraded).await.unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert_eq!(
        upgraded.load_admin().await.unwrap().unwrap().user_id,
        "user-1"
    );

    // A new ADMIN_EMAIL that one user has appoints that user.
    let mut cfg = config(&url);
    cfg.admin_email = Some("New@example.org".into());
    state.lock().unwrap().users = vec![json!({"id": "second", "email": "new@example.org"})];
    bootstrap(&cfg, &upgraded).await.unwrap();
    assert_eq!(
        upgraded.load_admin().await.unwrap(),
        Some(ServerAdmin {
            user_id: "second".into(),
            email: "New@example.org".into()
        })
    );
}

/// A server that is set up, with `admin` as its stored administrator.
async fn set_up(url: &str, admin: Option<ServerAdmin>) -> MemoryStore {
    let first = MemoryStore::default();
    bootstrap(&config(url), &first).await.unwrap();
    let store = MemoryStore::default();
    store
        .save(&first.load().await.unwrap().unwrap())
        .await
        .unwrap();
    if let Some(admin) = admin {
        store.save_admin(&admin).await.unwrap();
    }
    store
}

#[tokio::test]
async fn a_changed_admin_email_nobody_has_creates_that_user() {
    let (state, url) = setup().await;
    let store = set_up(
        &url,
        Some(ServerAdmin {
            user_id: "user-1".into(),
            email: "admin@example.org".into(),
        }),
    )
    .await;
    let mut cfg = config(&url);
    cfg.admin_email = Some("admin@new.example.org".into());
    let report = bootstrap(&cfg, &store).await.unwrap();
    assert!(report.admin_link.is_some());
    let created = state.lock().unwrap().users.last().unwrap().clone();
    assert_eq!(created["email"], "admin@new.example.org");
    assert_eq!(created["isAdmin"], true);
    // The first administrator holds the name "admin".
    assert_eq!(created["username"], "admin2");
    assert_eq!(
        store.load_admin().await.unwrap().unwrap().user_id,
        created["id"].as_str().unwrap()
    );
}

#[tokio::test]
async fn an_address_nobody_had_at_the_upgrade_never_appoints() {
    let (state, url) = setup().await;
    let store = set_up(&url, None).await;
    state.lock().unwrap().users.clear();
    let report = bootstrap(&config(&url), &store).await.unwrap();
    assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
    assert_eq!(state.lock().unwrap().users.len(), 0);
    // Somebody signs up with it.
    state.lock().unwrap().users = vec![json!({"id": "late", "email": "admin@example.org"})];
    bootstrap(&config(&url), &store).await.unwrap();
    assert_eq!(store.load_admin().await.unwrap().unwrap().user_id, "");
}

#[tokio::test]
async fn a_stored_administrator_who_is_gone_is_warned_about_and_not_replaced() {
    let (state, url) = setup().await;
    let admin = ServerAdmin {
        user_id: "gone".into(),
        email: "admin@example.org".into(),
    };
    let store = set_up(&url, Some(admin.clone())).await;
    state.lock().unwrap().users = vec![json!({"id": "late", "email": "admin@example.org"})];
    let report = bootstrap(&config(&url), &store).await.unwrap();
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("no longer exists")),
        "{:?}",
        report.warnings
    );
    assert_eq!(store.load_admin().await.unwrap(), Some(admin));
}

#[test]
fn addresses_are_compared_as_pocket_id_stores_them() {
    // The Kelvin sign becomes a K under NFC.
    assert!(same_email("\u{212a}im@example.org", "kim@example.org"));
    assert!(same_email("Kim@Example.org", "kim@example.org"));
    assert!(!same_email("jim@example.org", "kim@example.org"));
}

fn chosen(url: &str) -> Config {
    Config {
        admin_username: Some("kim".into()),
        admin_display_name: Some("Kim Larsen".into()),
        ..config(url)
    }
}

#[tokio::test]
async fn the_administrator_gets_the_chosen_names() {
    let (state, url) = setup().await;
    bootstrap(&chosen(&url), &MemoryStore::default())
        .await
        .unwrap();
    let user = state.lock().unwrap().users[0].clone();
    assert_eq!(user["username"], "kim");
    assert_eq!(user["displayName"], "Kim Larsen");
    assert_eq!(user["firstName"], "Kim Larsen");
    assert_eq!(user["email"], "admin@example.org");
}

#[tokio::test]
async fn a_long_display_name_fits_pocket_ids_first_name() {
    let (state, url) = setup().await;
    let mut cfg = chosen(&url);
    cfg.admin_display_name = Some("å".repeat(64));
    bootstrap(&cfg, &MemoryStore::default()).await.unwrap();
    let user = state.lock().unwrap().users[0].clone();
    assert_eq!(user["displayName"], "å".repeat(64));
    assert_eq!(user["firstName"], "å".repeat(50));
}

/// A store in which the name `kim` once belonged to somebody.
struct KimIsReserved(MemoryStore);

impl Store for KimIsReserved {
    async fn load(&self) -> Result<Option<Credentials>, String> {
        self.0.load().await
    }
    async fn save(&self, credentials: &Credentials) -> Result<(), String> {
        self.0.save(credentials).await
    }
    async fn load_admin(&self) -> Result<Option<ServerAdmin>, String> {
        self.0.load_admin().await
    }
    async fn save_admin(&self, admin: &ServerAdmin) -> Result<(), String> {
        self.0.save_admin(admin).await
    }
    fn name_is_reserved(&self, name: &str) -> impl Future<Output = Result<bool, String>> + Send {
        std::future::ready(Ok(name == "kim"))
    }
}

#[tokio::test]
async fn a_chosen_username_that_is_taken_is_not_numbered() {
    let (state, url) = setup().await;
    state
        .lock()
        .unwrap()
        .users
        .push(json!({"id": "other", "username": "Kim", "email": "kim@example.org"}));
    let store = MemoryStore::default();
    let err = bootstrap(&chosen(&url), &store).await.unwrap_err();
    assert!(err.to_string().contains("ADMIN_USERNAME"), "{err}");
    assert!(err.to_string().contains("kim"), "{err}");
    assert_eq!(state.lock().unwrap().users.len(), 1);
    assert!(!store.load().await.unwrap().unwrap().admin_setup_done);
}

#[tokio::test]
async fn a_chosen_username_that_is_reserved_is_not_numbered() {
    let (state, url) = setup().await;
    let store = KimIsReserved(MemoryStore::default());
    let err = bootstrap(&chosen(&url), &store).await.unwrap_err();
    assert!(err.to_string().contains("ADMIN_USERNAME"), "{err}");
    assert_eq!(state.lock().unwrap().users.len(), 0);
}

#[tokio::test]
async fn the_chosen_names_are_only_for_the_first_setup() {
    let (state, url) = setup().await;
    let store = MemoryStore::default();
    bootstrap(&chosen(&url), &store).await.unwrap();
    let mut cfg = chosen(&url);
    cfg.admin_email = Some("new@example.org".into());
    let report = bootstrap(&cfg, &store).await.unwrap();
    assert!(report.admin_link.is_some(), "{:?}", report.warnings);
    let user = state.lock().unwrap().users[1].clone();
    assert_eq!(user["username"], "new");
    assert_eq!(user["firstName"], "Admin");
    assert!(user.get("displayName").is_none());
}

#[tokio::test]
async fn no_admin_email_means_no_admin() {
    let (state, url) = setup().await;
    let mut cfg = config(&url);
    cfg.admin_email = None;
    let report = bootstrap(&cfg, &MemoryStore::default()).await.unwrap();
    assert!(report.admin_link.is_none());
    assert_eq!(state.lock().unwrap().users.len(), 0);
}

#[tokio::test]
async fn unavailable_pocket_id_is_an_error() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let err = bootstrap(&config(&url), &MemoryStore::default())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Unavailable(_)), "{err}");
}

#[tokio::test]
async fn retry_waits_for_pocket_id_to_come_up() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let url = format!("http://{addr}");
    let state = Shared::default();
    *state.lock().unwrap() = Fake::new();
    let late = state.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(700)).await;
        let listener = TcpListener::bind(addr).await.unwrap();
        let app = Router::new().fallback(handle).with_state(late);
        axum::serve(listener, app).await.unwrap();
    });
    let store = MemoryStore::default();
    let report = bootstrap_with_retry(&config(&url), &store, Duration::from_secs(20))
        .await
        .unwrap();
    assert!(report.changed);
    assert!(state.lock().unwrap().client.is_some());
}

#[tokio::test]
async fn retry_gives_up_after_the_deadline() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let result = bootstrap_with_retry(
        &config(&url),
        &MemoryStore::default(),
        Duration::from_secs(1),
    )
    .await;
    assert!(matches!(result, Err(Error::Unavailable(_))));
}

#[tokio::test]
async fn wrong_api_key_is_not_retried() {
    let (_, url) = setup().await;
    let mut cfg = config(&url);
    cfg.api_key = "wrong".into();
    let start = std::time::Instant::now();
    let result = bootstrap_with_retry(&cfg, &MemoryStore::default(), Duration::from_secs(30)).await;
    assert!(matches!(result, Err(Error::Api { .. })));
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn errors_never_contain_secrets() {
    let (state, url) = setup().await;
    let store = MemoryStore::default();
    bootstrap(&config(&url), &store).await.unwrap();
    let creds = store.load().await.unwrap().unwrap();
    let debug = format!("{creds:?}");
    assert!(!debug.contains(&creds.client_secret));
    assert!(!debug.contains(&creds.scim_token));
    drop(state);
}

#[test]
fn discovery_uses_public_issuer_and_internal_back_channel() {
    let doc = json!({
        "issuer": "https://id.example.org",
        "authorization_endpoint": "https://id.example.org/authorize",
        "token_endpoint": "https://id.example.org/api/oidc/token",
        "userinfo_endpoint": "https://id.example.org/api/oidc/userinfo",
        "jwks_uri": "https://id.example.org/.well-known/jwks.json",
        "end_session_endpoint": "https://id.example.org/api/oidc/end-session"
    });
    let endpoints =
        OidcEndpoints::from_discovery(&doc, "https://id.example.org", "http://pocket-id:1411")
            .unwrap();
    assert_eq!(endpoints.issuer, "https://id.example.org");
    assert_eq!(endpoints.authorization, "https://id.example.org/authorize");
    assert_eq!(endpoints.token, "http://pocket-id:1411/api/oidc/token");
    assert_eq!(
        endpoints.userinfo,
        "http://pocket-id:1411/api/oidc/userinfo"
    );
    assert_eq!(
        endpoints.jwks,
        "http://pocket-id:1411/.well-known/jwks.json"
    );
    assert_eq!(
        endpoints.end_session,
        "https://id.example.org/api/oidc/end-session"
    );
}

#[test]
fn discovery_rejects_a_foreign_issuer() {
    let doc = json!({"issuer": "https://evil.example", "authorization_endpoint": "x",
        "token_endpoint": "x", "userinfo_endpoint": "x", "jwks_uri": "x"});
    assert!(
        OidcEndpoints::from_discovery(&doc, "https://id.example.org", "http://pocket-id:1411")
            .is_err()
    );
}

#[tokio::test]
async fn a_signup_token_is_single_use_short_lived_and_points_at_the_public_url() {
    let (state, url) = setup().await;
    let signup = PocketSignup::new(&url, "https://id.example.org/", KEY);
    let issued = signup.create_token(Duration::from_mins(15)).await.unwrap();
    assert_eq!(issued.id, "st-1");
    assert_eq!(issued.url, "https://id.example.org/st/SignupTok1234567");
    let body = state.lock().unwrap().signup_bodies[0].clone();
    assert_eq!(body, json!({"ttl": "900s", "usageLimit": 1}));
}

#[tokio::test]
async fn a_signup_token_error_does_not_leak_the_key() {
    let (_, url) = setup().await;
    let signup = PocketSignup::new(&url, "https://id.example.org", "wrong-key");
    let err = signup
        .create_token(Duration::from_secs(60))
        .await
        .unwrap_err();
    assert!(!err.to_string().contains("wrong-key"));
}

#[tokio::test]
async fn the_line_says_who_the_administrator_is() {
    let (_, url) = setup().await;
    let store = MemoryStore::default();
    let cfg = chosen(&url);
    // At the first start, and at every later one.
    for _ in 0..2 {
        let outcome = bootstrap(&cfg, &store).await;
        assert_eq!(
            admin_line(&cfg, &store, &outcome).await.as_deref(),
            Some("ADMIN READY: username=kim")
        );
    }
    let mut none = cfg.clone();
    none.admin_email = None;
    let outcome = bootstrap(&none, &store).await;
    assert_eq!(admin_line(&none, &store, &outcome).await, None);
    let mut other = cfg.clone();
    other.admin_email = Some("new@example.org".into());
    let outcome = bootstrap(&other, &store).await;
    assert_eq!(
        admin_line(&other, &store, &outcome).await.as_deref(),
        Some("ADMIN READY: username=new")
    );
}

#[tokio::test]
async fn the_line_says_why_there_is_no_administrator() {
    let (state, url) = setup().await;
    state
        .lock()
        .unwrap()
        .users
        .push(json!({"id": "other", "username": "kim", "email": "kim@example.org"}));
    let store = MemoryStore::default();
    let cfg = chosen(&url);
    let outcome = bootstrap(&cfg, &store).await;
    let line = admin_line(&cfg, &store, &outcome).await.unwrap();
    assert!(line.starts_with("ADMIN FAILED: "), "{line}");
    assert!(line.contains("taken or reserved"), "{line}");
    assert!(!line.contains('\n') && !line.contains("admin@"), "{line}");
    // With another name it works.
    let mut again = cfg.clone();
    again.admin_username = Some("kim2".into());
    let outcome = bootstrap(&again, &store).await;
    assert_eq!(
        admin_line(&again, &store, &outcome).await.as_deref(),
        Some("ADMIN READY: username=kim2")
    );
    // A later failure says nothing about an administrator who is there.
    let failed = Err(Error::Unavailable("away".into()));
    assert_eq!(admin_line(&again, &store, &failed).await, None);
}

#[tokio::test]
async fn the_username_from_the_email_follows_the_rule() {
    let (state, url) = setup().await;
    let long = format!("{}.tail@example.org", "x".repeat(31));
    for (email, name) in [
        ("_kim_@example.org", "kim".to_owned()),
        ("+.+@example.org", "admin".to_owned()),
        ("Kim.X@example.org", "Kim.X".to_owned()),
        (long.as_str(), "x".repeat(31)),
    ] {
        state.lock().unwrap().users.clear();
        let mut cfg = config(&url);
        cfg.admin_email = Some(email.into());
        bootstrap(&cfg, &MemoryStore::default()).await.unwrap();
        assert_eq!(state.lock().unwrap().users[0]["username"], name, "{email}");
    }
    // A number does not make it too long.
    let taken = "y".repeat(32);
    {
        let mut fake = state.lock().unwrap();
        fake.users = vec![json!({"id": "other", "username": taken, "email": "y@example.org"})];
    }
    let mut cfg = config(&url);
    cfg.admin_email = Some(format!("{taken}@example.org"));
    bootstrap(&cfg, &MemoryStore::default()).await.unwrap();
    let name = state.lock().unwrap().users[1]["username"].clone();
    assert_eq!(name, format!("{}2", "y".repeat(31)));
}
