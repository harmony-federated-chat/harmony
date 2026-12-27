// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Automatic setup of the bundled [Pocket ID](https://pocket-id.org) instance,
//! so that `compose up` yields an identity provider that is fully configured
//! for Harmony.
//!
//! [`bootstrap`] talks to the Pocket ID admin API (authenticated with its
//! `STATIC_API_KEY`) and makes sure that
//!
//! - an OIDC client `harmony` exists: confidential, PKCE, with Harmony's
//!   callback and back-channel logout URLs (core 6.1);
//! - a SCIM service provider points at Harmony's SCIM base URL with a random
//!   bearer token (core 6.2);
//! - invite-based signups and email login codes are enabled;
//! - the first administrator exists and got a one-time setup link.
//!
//! It only writes what differs, so running it on every start is a no-op once
//! everything matches. Secrets (the client secret and the SCIM token) go to
//! the `idp_config` table and are never logged or put in an error.

use std::{
    fmt,
    time::{Duration, Instant},
};

use rand::{Rng, distributions::Alphanumeric};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sqlx::PgPool;
use unicode_normalization::UnicodeNormalization;

use crate::admin::MAX_USERNAME;

use super::{OIDC_BACKCHANNEL_LOGOUT_PATH, OIDC_CALLBACK_PATH, SCIM_BASE_PATH};

/// Fixed Pocket ID client ID of Harmony. Pocket ID accepts a caller-chosen ID,
/// which makes the lookup trivial and idempotent.
pub const CLIENT_ID: &str = "harmony";

/// Settings the bootstrap enforces. Pocket ID stores all of them as strings.
const DESIRED_SETTINGS: [(&str, &str); 4] = [
    // Users may not rename themselves or change their address there; Harmony's own
    // `PATCH /me` goes through the admin API.
    ("allowOwnAccountEdit", "false"),
    // Sign up only with an invite link created by an administrator.
    ("allowUserSignups", "withToken"),
    // "Email me a login code" for users who lost their passkey. Pocket ID only
    // sends mail once SMTP is configured; see docs/architecture.md.
    ("emailOneTimeAccessAsUnauthenticatedEnabled", "true"),
    // Every sign-in is emailed to the user, so that one made by an administrator is seen
    // (harmony-chat §4.5). Also only once SMTP is configured.
    ("emailLoginNotificationMode", "always"),
];

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const FIRST_DELAY: Duration = Duration::from_millis(250);
const MAX_DELAY: Duration = Duration::from_secs(5);
/// Lifetime of the administrator's setup link.
const ADMIN_LINK_TTL: &str = "168h";

/// Settings for [`bootstrap`].
#[derive(Clone)]
pub struct Config {
    /// Pocket ID as reached by Harmony, such as `http://pocket-id:1411`.
    pub internal_url: String,
    /// Pocket ID as reached by browsers (its `APP_URL`), and its OIDC issuer.
    pub public_url: String,
    /// Pocket ID's `STATIC_API_KEY`.
    pub api_key: String,
    /// Harmony as reached by browsers. Used for the OIDC redirect URI.
    pub harmony_url: String,
    /// Harmony as reached by Pocket ID, such as `http://harmony:8080`. Used
    /// for the SCIM endpoint and back-channel logout.
    pub harmony_internal_url: String,
    /// Email of the first administrator, created on the first run.
    pub admin_email: Option<String>,
    /// Username of that administrator. Without it, one is made from the email.
    pub admin_username: Option<String>,
    /// Display name of that administrator.
    pub admin_display_name: Option<String>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("internal_url", &self.internal_url)
            .field("public_url", &self.public_url)
            .field("harmony_url", &self.harmony_url)
            .finish_non_exhaustive()
    }
}

/// What Harmony keeps about its identity provider.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Credentials {
    pub client_id: String,
    pub client_secret: String,
    pub scim_token: String,
    pub admin_setup_done: bool,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("client_id", &self.client_id)
            .field("admin_setup_done", &self.admin_setup_done)
            .finish_non_exhaustive()
    }
}

/// Whether two addresses are one to Pocket ID, which stores them in Unicode NFC and compares
/// without case.
pub(crate) fn same_email(a: &str, b: &str) -> bool {
    let nfc = |email: &str| email.nfc().collect::<String>();
    nfc(a).eq_ignore_ascii_case(&nfc(b))
}

/// The administrator appointed through `ADMIN_EMAIL`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerAdmin {
    /// The identity provider's user ID. This, never the address, makes the user administrator.
    /// Empty when the address was handled and nobody was appointed for it.
    pub user_id: String,
    /// The `ADMIN_EMAIL` the user was appointed for.
    pub email: String,
}

/// Persistence of [`Credentials`] and the [`ServerAdmin`].
pub trait Store {
    /// Returns the stored credentials, if any.
    fn load(&self) -> impl Future<Output = Result<Option<Credentials>, String>> + Send;
    /// Stores the credentials, replacing earlier ones.
    fn save(&self, credentials: &Credentials) -> impl Future<Output = Result<(), String>> + Send;
    /// Returns the appointed administrator, if any.
    fn load_admin(&self) -> impl Future<Output = Result<Option<ServerAdmin>, String>> + Send;
    /// Stores the appointed administrator, replacing an earlier one.
    fn save_admin(&self, admin: &ServerAdmin) -> impl Future<Output = Result<(), String>> + Send;
    /// Whether Harmony would refuse a new account called `name`.
    fn name_is_reserved(&self, name: &str) -> impl Future<Output = Result<bool, String>> + Send;
}

/// [`Store`] backed by the `idp_config` table.
pub struct PgStore(pub PgPool);

impl Store for PgStore {
    async fn load(&self) -> Result<Option<Credentials>, String> {
        let row: Option<(String, String, String, bool)> = sqlx::query_as(
            "SELECT client_id, client_secret, scim_token, admin_setup_done \
             FROM idp_config WHERE id = 1",
        )
        .fetch_optional(&self.0)
        .await
        .map_err(|err| err.to_string())?;
        Ok(row.map(
            |(client_id, client_secret, scim_token, admin_setup_done)| Credentials {
                client_id,
                client_secret,
                scim_token,
                admin_setup_done,
            },
        ))
    }

    async fn load_admin(&self) -> Result<Option<ServerAdmin>, String> {
        let row: Option<(String, String)> =
            sqlx::query_as("SELECT user_id, email FROM server_admin WHERE id = 1")
                .fetch_optional(&self.0)
                .await
                .map_err(|err| err.to_string())?;
        Ok(row.map(|(user_id, email)| ServerAdmin { user_id, email }))
    }

    async fn save_admin(&self, admin: &ServerAdmin) -> Result<(), String> {
        sqlx::query(
            "INSERT INTO server_admin (id, user_id, email) VALUES (1, $1, $2) \
             ON CONFLICT (id) DO UPDATE SET user_id = $1, email = $2",
        )
        .bind(&admin.user_id)
        .bind(&admin.email)
        .execute(&self.0)
        .await
        .map(drop)
        .map_err(|err| err.to_string())
    }

    async fn name_is_reserved(&self, name: &str) -> Result<bool, String> {
        crate::repo::ActorRepo::new(self.0.clone())
            .localpart_is_reserved(name, None)
            .await
            .map_err(|err| err.to_string())
    }

    async fn save(&self, credentials: &Credentials) -> Result<(), String> {
        sqlx::query(
            "INSERT INTO idp_config (id, client_id, client_secret, scim_token, admin_setup_done) \
             VALUES (1, $1, $2, $3, $4) \
             ON CONFLICT (id) DO UPDATE SET client_id = $1, client_secret = $2, \
             scim_token = $3, admin_setup_done = $4",
        )
        .bind(&credentials.client_id)
        .bind(&credentials.client_secret)
        .bind(&credentials.scim_token)
        .bind(credentials.admin_setup_done)
        .execute(&self.0)
        .await
        .map_err(|err| err.to_string())?;
        Ok(())
    }
}

/// In-memory [`Store`], for tests.
#[derive(Default)]
pub struct MemoryStore(
    std::sync::Mutex<Option<Credentials>>,
    std::sync::Mutex<Option<ServerAdmin>>,
);

impl Store for MemoryStore {
    fn load(&self) -> impl Future<Output = Result<Option<Credentials>, String>> + Send {
        std::future::ready(Ok(self.0.lock().unwrap().clone()))
    }

    fn save(&self, credentials: &Credentials) -> impl Future<Output = Result<(), String>> + Send {
        *self.0.lock().unwrap() = Some(credentials.clone());
        std::future::ready(Ok(()))
    }

    fn load_admin(&self) -> impl Future<Output = Result<Option<ServerAdmin>, String>> + Send {
        std::future::ready(Ok(self.1.lock().unwrap().clone()))
    }

    fn save_admin(&self, admin: &ServerAdmin) -> impl Future<Output = Result<(), String>> + Send {
        *self.1.lock().unwrap() = Some(admin.clone());
        std::future::ready(Ok(()))
    }

    fn name_is_reserved(&self, _: &str) -> impl Future<Output = Result<bool, String>> + Send {
        std::future::ready(Ok(false))
    }
}

/// Outcome of one [`bootstrap`] run.
#[derive(Debug, Default)]
pub struct Report {
    /// Whether anything was created or changed.
    pub changed: bool,
    /// One-time setup link for an administrator who was just created.
    pub admin_link: Option<String>,
    /// The username of the administrator for `ADMIN_EMAIL`, or why none was made for it.
    pub admin: Option<Result<String, String>>,
    /// What the operator has to look at; also logged.
    pub warnings: Vec<String>,
}

/// Why a bootstrap run failed.
#[derive(Debug)]
pub enum Error {
    /// Pocket ID did not answer or is not ready; worth retrying.
    Unavailable(String),
    /// Pocket ID refused a request; retrying will not help.
    Api { status: u16, path: String },
    /// Pocket ID answered something unexpected.
    Unexpected(String),
    /// The credentials store failed.
    Store(String),
    /// The username chosen for the first administrator is not free.
    NameTaken(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(why) => write!(f, "Pocket ID unavailable: {why}"),
            Self::Api { status, path } => write!(f, "Pocket ID answered {status} for {path}"),
            Self::Unexpected(why) => write!(f, "unexpected answer from Pocket ID: {why}"),
            Self::Store(why) => write!(f, "credentials store: {why}"),
            Self::NameTaken(name) => write!(
                f,
                "cannot create the administrator: the username {name:?} in ADMIN_USERNAME is \
                 taken or reserved. Set another one and restart"
            ),
        }
    }
}

impl std::error::Error for Error {}

/// The OIDC endpoints Harmony uses. Browsers reach Pocket ID at its public
/// URL, while Harmony reaches it at an internal one, so the endpoints Harmony
/// calls itself are rewritten to the internal URL, and the issuer stays the
/// public one (it is part of the signed tokens).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcEndpoints {
    /// Issuer, the public URL. Matches the `iss` claim of tokens.
    pub issuer: String,
    /// Where browsers are sent to log in (public).
    pub authorization: String,
    /// Where Harmony exchanges the authorization code (internal).
    pub token: String,
    /// Where Harmony fetches claims (internal).
    pub userinfo: String,
    /// Where Harmony fetches signing keys (internal).
    pub jwks: String,
    /// Where browsers are sent to log out (public).
    pub end_session: String,
}

impl OidcEndpoints {
    /// Builds the endpoints from a discovery document fetched from the
    /// internal URL.
    ///
    /// # Errors
    ///
    /// Returns a description if the document lacks an endpoint or names an
    /// issuer other than `public_url`.
    pub fn from_discovery(
        document: &Value,
        public_url: &str,
        internal_url: &str,
    ) -> Result<Self, String> {
        let public_url = public_url.trim_end_matches('/');
        let internal_url = internal_url.trim_end_matches('/');
        let field = |name: &str| {
            document[name]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("discovery document has no {name}"))
        };
        let issuer = field("issuer")?;
        if issuer.trim_end_matches('/') != public_url {
            return Err(format!(
                "discovery issuer {issuer:?} is not the configured public URL {public_url:?}"
            ));
        }
        let internal = |url: String| match url.strip_prefix(public_url) {
            Some(rest) => format!("{internal_url}{rest}"),
            None => url,
        };
        Ok(Self {
            issuer,
            authorization: field("authorization_endpoint")?,
            token: internal(field("token_endpoint")?),
            userinfo: internal(field("userinfo_endpoint")?),
            jwks: internal(field("jwks_uri")?),
            end_session: field("end_session_endpoint").unwrap_or_default(),
        })
    }

    /// Fetches `/.well-known/openid-configuration` from the internal URL.
    ///
    /// # Errors
    ///
    /// Returns an error if Pocket ID cannot be reached or answers an invalid
    /// document.
    pub async fn discover(public_url: &str, internal_url: &str) -> Result<Self, Error> {
        let url = format!(
            "{}/.well-known/openid-configuration",
            internal_url.trim_end_matches('/')
        );
        let response = crate::tls::client()
            .get(&url)
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(|err| Error::Unavailable(err.without_url().to_string()))?;
        if !response.status().is_success() {
            return Err(Error::Unavailable(format!(
                "discovery answered {}",
                response.status()
            )));
        }
        let document: Value = response
            .json()
            .await
            .map_err(|err| Error::Unexpected(err.without_url().to_string()))?;
        Self::from_discovery(&document, public_url, internal_url).map_err(Error::Unexpected)
    }
}

/// Minimal client of the Pocket ID admin API.
struct Api {
    http: reqwest::Client,
    base: String,
    key: String,
}

impl Api {
    fn new(config: &Config) -> Self {
        Self::with(&config.internal_url, &config.api_key)
    }

    fn with(internal_url: &str, key: &str) -> Self {
        Self {
            http: crate::tls::client(),
            base: internal_url.trim_end_matches('/').to_owned(),
            key: key.to_owned(),
        }
    }

    /// Asks Pocket ID to push its users and groups to Harmony's SCIM
    /// endpoint now. `Ok(false)` means there is no service provider yet.
    async fn sync_scim(&self) -> Result<bool, Error> {
        let Some(provider) = self
            .call(
                Method::GET,
                &format!("/api/oidc/clients/{CLIENT_ID}/scim-service-provider"),
                None,
            )
            .await?
        else {
            return Ok(false);
        };
        let id = string_field(&provider, "id", "scim-service-provider")?;
        self.call(
            Method::POST,
            &format!("/api/scim/service-provider/{id}/sync"),
            None,
        )
        .await?;
        Ok(true)
    }

    /// Sends a request. `Ok(None)` means 404. Bodies and URLs of failures are
    /// left out of errors, since they can carry secrets.
    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Option<Value>, Error> {
        let mut request = self
            .http
            .request(method, format!("{}{path}", self.base))
            .header("X-API-KEY", &self.key)
            .timeout(REQUEST_TIMEOUT);
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request
            .send()
            .await
            .map_err(|err| Error::Unavailable(err.without_url().to_string()))?;
        let status = response.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if matches!(
            status,
            StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT
        ) {
            return Err(Error::Unavailable(format!("{path} answered {status}")));
        }
        if !status.is_success() {
            return Err(Error::Api {
                status: status.as_u16(),
                path: path.to_owned(),
            });
        }
        let bytes = response
            .bytes()
            .await
            .map_err(|err| Error::Unavailable(err.without_url().to_string()))?;
        if bytes.is_empty() {
            return Ok(Some(Value::Null));
        }
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| Error::Unexpected(format!("{path} answered invalid JSON")))
    }

    async fn need(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Value, Error> {
        self.call(method, path, body).await?.ok_or(Error::Api {
            status: 404,
            path: path.to_owned(),
        })
    }
}

fn random_secret() -> String {
    rand::thread_rng()
        .sample_iter(Alphanumeric)
        .take(48)
        .map(char::from)
        .collect()
}

fn string_field(value: &Value, name: &str, path: &str) -> Result<String, Error> {
    value[name]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| Error::Unexpected(format!("{path} answered no {name}")))
}

/// Makes Pocket ID match Harmony's needs. See the module documentation.
///
/// # Errors
///
/// Returns [`Error::Unavailable`] while Pocket ID is down, and other errors
/// when it refuses or answers something unexpected.
pub async fn bootstrap<S: Store>(config: &Config, store: &S) -> Result<Report, Error> {
    let api = Api::new(config);
    let mut report = Report::default();
    let mut creds = store
        .load()
        .await
        .map_err(Error::Store)?
        .unwrap_or_default();

    let admin_email = config.admin_email.as_deref().filter(|e| !e.is_empty());
    // A server set up before the administrator was stored by ID, or whose ADMIN_EMAIL was
    // changed. First, so that a later step that fails does not leave it without one.
    if let (true, Some(email)) = (creds.admin_setup_done, admin_email) {
        handle_admin_email(&api, config, store, email, &mut report).await?;
    }

    report.changed |= ensure_settings(&api).await?;

    let outcome = ensure_client(&api, config, &creds.client_secret).await?;
    report.changed |= outcome.changed;
    if outcome.secret.is_some() || creds.scim_token.is_empty() {
        if let Some(secret) = outcome.secret {
            creds.client_secret = secret;
        }
        CLIENT_ID.clone_into(&mut creds.client_id);
        if creds.scim_token.is_empty() {
            creds.scim_token = random_secret();
        }
        // Persist right away: Pocket ID never shows the secret again.
        store.save(&creds).await.map_err(Error::Store)?;
    }

    report.changed |= ensure_scim(&api, config, &creds.scim_token).await?;

    // Without an ADMIN_EMAIL this stays open, so that setting it later still
    // creates the administrator.
    if let (false, Some(email)) = (creds.admin_setup_done, admin_email) {
        let names = Names {
            username: config.admin_username.as_deref(),
            display_name: config.admin_display_name.as_deref(),
        };
        let (user_id, link) = ensure_admin(&api, config, store, email, names).await?;
        report.admin_link = Some(link);
        store
            .save_admin(&ServerAdmin {
                user_id,
                email: email.to_owned(),
            })
            .await
            .map_err(Error::Store)?;
        // The sync of `ensure_scim` ran before the administrator existed, and
        // Pocket ID would only push the new user on its own schedule.
        if let Err(err) = api.sync_scim().await {
            tracing::warn!("SCIM sync not accepted yet ({err}); Pocket ID will retry");
        }
        report.changed = true;
        creds.admin_setup_done = true;
        store.save(&creds).await.map_err(Error::Store)?;
    }
    if let (None, Some(email)) = (&report.admin, admin_email) {
        report.admin = appointed_name(&api, store, email).await.map(Ok);
    }
    Ok(report)
}

/// The username that the administrator appointed for `email` has now.
async fn appointed_name<S: Store>(api: &Api, store: &S, email: &str) -> Option<String> {
    let admin = store.load_admin().await.ok()??;
    if !same_email(&admin.email, email) || admin.user_id.is_empty() {
        return None;
    }
    let path = format!("/api/users/{}", admin.user_id);
    let user = api.call(Method::GET, &path, None).await.ok()??;
    user["username"].as_str().map(str::to_owned)
}

/// The one line of the log that says how it went with the administrator. `harmony-deploy` reads
/// it, so its beginning stays as it is.
pub async fn admin_line<S: Store>(
    config: &Config,
    store: &S,
    outcome: &Result<Report, Error>,
) -> Option<String> {
    config.admin_email.as_deref().filter(|e| !e.is_empty())?;
    match outcome {
        Ok(report) => Some(match report.admin.as_ref()? {
            Ok(name) => format!("ADMIN READY: username={name}"),
            Err(why) => format!("ADMIN FAILED: {why}"),
        }),
        // Nothing to say when there is an administrator from before.
        Err(err) => {
            let creds = store.load().await.ok().flatten();
            let done = creds.is_some_and(|c| c.admin_setup_done);
            (!done).then(|| format!("ADMIN FAILED: {err}"))
        }
    }
}

async fn ensure_settings(api: &Api) -> Result<bool, Error> {
    let all = api
        .need(Method::GET, "/api/application-configuration/all", None)
        .await?;
    let mut settings = serde_json::Map::new();
    for entry in all.as_array().into_iter().flatten() {
        if let (Some(key), Some(value)) = (entry["key"].as_str(), entry["value"].as_str()) {
            settings.insert(key.to_owned(), Value::String(value.to_owned()));
        }
    }
    let mut changed = false;
    for (key, value) in DESIRED_SETTINGS {
        if settings.get(key).and_then(Value::as_str) != Some(value) {
            settings.insert(key.to_owned(), Value::String(value.to_owned()));
            changed = true;
        }
    }
    if changed {
        // The endpoint replaces the whole configuration, so send it all back.
        api.need(
            Method::PUT,
            "/api/application-configuration",
            Some(&Value::Object(settings)),
        )
        .await?;
    }
    Ok(changed)
}

struct ClientOutcome {
    changed: bool,
    /// A newly minted secret that must be stored.
    secret: Option<String>,
}

fn desired_client(config: &Config) -> Value {
    let harmony = config.harmony_url.trim_end_matches('/');
    let internal = config.harmony_internal_url.trim_end_matches('/');
    json!({
        "name": "Harmony",
        "callbackURLs": [format!("{harmony}{OIDC_CALLBACK_PATH}")],
        "logoutCallbackURLs": [format!("{harmony}/")],
        "backchannelLogoutURL": format!("{internal}{OIDC_BACKCHANNEL_LOGOUT_PATH}"),
        "isPublic": false,
        "pkceEnabled": true,
        // Harmony is first-party: no consent screen.
        "skipConsent": true,
    })
}

fn client_matches(current: &Value, desired: &Value) -> bool {
    desired
        .as_object()
        .into_iter()
        .flatten()
        .all(|(key, value)| &current[key] == value)
}

async fn ensure_client(
    api: &Api,
    config: &Config,
    stored_secret: &str,
) -> Result<ClientOutcome, Error> {
    let desired = desired_client(config);
    let path = format!("/api/oidc/clients/{CLIENT_ID}");
    let Some(current) = api.call(Method::GET, &path, None).await? else {
        let mut body = desired;
        body["id"] = json!(CLIENT_ID);
        let created = api
            .need(Method::POST, "/api/oidc/clients", Some(&body))
            .await?;
        let secret = created["createdSecret"]["secret"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| Error::Unexpected("created client has no secret".to_owned()))?;
        return Ok(ClientOutcome {
            changed: true,
            secret: Some(secret),
        });
    };
    let mut changed = false;
    if !client_matches(&current, &desired) {
        api.need(Method::PUT, &path, Some(&desired)).await?;
        changed = true;
    }
    // Pocket ID keeps only a hash plus a short prefix of each secret, so the
    // stored secret is valid if some active secret has its prefix.
    let valid = stored_secret.len() >= 4
        && current["credentials"]["secrets"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|s| {
                s["isActive"].as_bool().unwrap_or(true)
                    && s["prefix"].as_str() == stored_secret.get(..4)
            });
    if valid {
        return Ok(ClientOutcome {
            changed,
            secret: None,
        });
    }
    let minted = api
        .need(Method::POST, &format!("{path}/secrets"), Some(&json!({})))
        .await?;
    let secret = string_field(&minted, "secret", &path)?;
    Ok(ClientOutcome {
        changed: true,
        secret: Some(secret),
    })
}

async fn ensure_scim(api: &Api, config: &Config, token: &str) -> Result<bool, Error> {
    let endpoint = format!(
        "{}{SCIM_BASE_PATH}",
        config.harmony_internal_url.trim_end_matches('/')
    );
    let desired = json!({
        "endpoint": endpoint,
        "token": token,
        "oidcClientId": CLIENT_ID,
    });
    let current = api
        .call(
            Method::GET,
            &format!("/api/oidc/clients/{CLIENT_ID}/scim-service-provider"),
            None,
        )
        .await?;
    let id = match current {
        None => {
            let created = api
                .need(Method::POST, "/api/scim/service-provider", Some(&desired))
                .await?;
            string_field(&created, "id", "/api/scim/service-provider")?
        }
        Some(current) => {
            if current["endpoint"] == desired["endpoint"] && current["token"] == desired["token"] {
                return Ok(false);
            }
            let id = string_field(&current, "id", "scim-service-provider")?;
            api.need(
                Method::PUT,
                &format!("/api/scim/service-provider/{id}"),
                Some(&desired),
            )
            .await?;
            id
        }
    };
    // Harmony's own SCIM server receives this sync. If it is not reachable yet,
    // Pocket ID syncs again by itself later.
    match api
        .call(
            Method::POST,
            &format!("/api/scim/service-provider/{id}/sync"),
            None,
        )
        .await
    {
        Ok(_) => {}
        Err(err) => tracing::warn!("SCIM sync not accepted yet ({err}); Pocket ID will retry"),
    }
    Ok(true)
}

/// What a start does with `ADMIN_EMAIL` on a server that is set up. Each address is handled
/// once, also when nobody gets the role for it: otherwise whoever signs up with a free address
/// later would be appointed at the next start.
async fn handle_admin_email<S: Store>(
    api: &Api,
    config: &Config,
    store: &S,
    email: &str,
    report: &mut Report,
) -> Result<(), Error> {
    let stored = store.load_admin().await.map_err(Error::Store)?;
    if let Some(admin) = &stored
        && same_email(&admin.email, email)
    {
        if !admin.user_id.is_empty()
            && api
                .call(Method::GET, &format!("/api/users/{}", admin.user_id), None)
                .await?
                .is_none()
        {
            warn(
                report,
                "the administrator appointed for ADMIN_EMAIL no longer exists. Give an account \
                 the administrator role in Pocket ID, or set ADMIN_EMAIL to another address and \
                 restart"
                    .to_owned(),
            );
        }
        return Ok(());
    }
    let users = users_with_email(api, email).await?;
    let user_id = match users.as_slice() {
        [user] => {
            let user_id = string_field(user, "id", "/api/users")?;
            tracing::info!("the user with ADMIN_EMAIL is now stored as administrator ({user_id})");
            user_id
        }
        // The address was changed: make that administrator, as the first setup does.
        // The chosen names belong to the first administrator, so this one gets none.
        [] if stored.is_some() => {
            match ensure_admin(api, config, store, email, Names::default()).await {
                Ok((user_id, link)) => {
                    report.admin_link = Some(link);
                    report.changed = true;
                    if let Err(err) = api.sync_scim().await {
                        tracing::warn!("SCIM sync not accepted yet ({err}); Pocket ID will retry");
                    }
                    user_id
                }
                Err(err @ (Error::Unavailable(_) | Error::Store(_))) => return Err(err),
                Err(err) => {
                    let why = format!("cannot create the administrator for ADMIN_EMAIL: {err}");
                    report.admin = Some(Err(why.clone()));
                    warn(report, why);
                    String::new()
                }
            }
        }
        _ => {
            warn(
                report,
                format!(
                    "{} users have the ADMIN_EMAIL address, so none is appointed administrator \
                     by it, also not later. Give an account the administrator role in Pocket ID, \
                     or set ADMIN_EMAIL to another address and restart",
                    users.len()
                ),
            );
            String::new()
        }
    };
    store
        .save_admin(&ServerAdmin {
            user_id,
            email: email.to_owned(),
        })
        .await
        .map_err(Error::Store)
}

fn warn(report: &mut Report, text: String) {
    tracing::warn!("{text}");
    report.warnings.push(text);
}

async fn all_users(api: &Api) -> Result<Vec<Value>, Error> {
    let mut found = Vec::new();
    let mut page = 1;
    loop {
        let path = format!("/api/users?pagination%5Bpage%5D={page}&pagination%5Blimit%5D=100");
        let list = api.need(Method::GET, &path, None).await?;
        found.extend(list["data"].as_array().into_iter().flatten().cloned());
        if page >= list["pagination"]["totalPages"].as_u64().unwrap_or(1) {
            return Ok(found);
        }
        page += 1;
    }
}

async fn users_with_email(api: &Api, email: &str) -> Result<Vec<Value>, Error> {
    let mut users = all_users(api).await?;
    users.retain(|u| u["email"].as_str().is_some_and(|e| same_email(e, email)));
    Ok(users)
}

/// A username for a new administrator with `email`: its local part under the rule for a
/// username, `admin` if nothing is left, numbered if that is taken.
async fn free_username<S: Store>(api: &Api, store: &S, email: &str) -> Result<String, Error> {
    let edge = |c: char| !c.is_ascii_alphanumeric();
    let local: String = email
        .split('@')
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    let cut = |length: usize| {
        let name: String = local
            .trim_start_matches(edge)
            .chars()
            .take(length)
            .collect();
        match name.trim_end_matches(edge) {
            "" => "admin".to_owned(),
            name => name.to_owned(),
        }
    };
    let users = all_users(api).await?;
    let mut name = cut(MAX_USERNAME);
    let mut number = 1_u32;
    loop {
        if name_is_free(&users, store, &name).await? {
            return Ok(name);
        }
        number += 1;
        let suffix = number.to_string();
        name = cut(MAX_USERNAME - suffix.len()) + &suffix;
    }
}

/// What was chosen for a new administrator.
#[derive(Clone, Copy, Default)]
struct Names<'a> {
    username: Option<&'a str>,
    display_name: Option<&'a str>,
}

/// `name` if nobody has or had it. A chosen name is never numbered.
async fn chosen_username<S: Store>(api: &Api, store: &S, name: &str) -> Result<String, Error> {
    if name_is_free(&all_users(api).await?, store, name).await? {
        Ok(name.to_owned())
    } else {
        Err(Error::NameTaken(name.to_owned()))
    }
}

async fn name_is_free<S: Store>(users: &[Value], store: &S, name: &str) -> Result<bool, Error> {
    let used = users.iter().any(|u| {
        u["username"]
            .as_str()
            .is_some_and(|have| have.eq_ignore_ascii_case(name))
    });
    Ok(!used && !store.name_is_reserved(name).await.map_err(Error::Store)?)
}

/// Creates the administrator unless that email already has an account, and
/// returns the user's ID and a one-time sign-in link for registering a passkey.
async fn ensure_admin<S: Store>(
    api: &Api,
    config: &Config,
    store: &S,
    email: &str,
    names: Names<'_>,
) -> Result<(String, String), Error> {
    let users = users_with_email(api, email).await?;
    let existing = users.first();
    let id = if let Some(user) = existing {
        string_field(user, "id", "/api/users")?
    } else {
        let username = match names.username {
            Some(name) => chosen_username(api, store, name).await?,
            None => free_username(api, store, email).await?,
        };
        // Pocket ID takes at most 50 characters as the first name.
        let first_name: String = names
            .display_name
            .unwrap_or("Admin")
            .chars()
            .take(50)
            .collect();
        let mut body = json!({
            "username": username,
            "email": email,
            "firstName": first_name,
            "lastName": "",
            "isAdmin": true,
        });
        if let Some(name) = names.display_name {
            body["displayName"] = name.into();
        }
        let created = api.need(Method::POST, "/api/users", Some(&body)).await?;
        string_field(&created, "id", "/api/users")?
    };
    let token = api
        .need(
            Method::POST,
            &format!("/api/users/{id}/one-time-access-token"),
            Some(&json!({ "ttl": ADMIN_LINK_TTL })),
        )
        .await?;
    let token = string_field(&token, "token", "one-time-access-token")?;
    let link = format!("{}/lc/{token}", config.public_url.trim_end_matches('/'));
    Ok((id, link))
}

/// Makes single-use signup tokens at the bundled Pocket ID (`POST /api/signup-tokens`, admin API
/// key), for signup through invite links. Pocket ID itself expires and counts the tokens.
pub struct PocketSignup {
    api: Api,
    public_url: String,
}

impl PocketSignup {
    /// Creates the issuer for the Pocket ID at `internal_url`; browsers reach it at
    /// `public_url`.
    #[must_use]
    pub fn new(internal_url: &str, public_url: &str, api_key: &str) -> Self {
        Self {
            api: Api::with(internal_url, api_key),
            public_url: public_url.trim_end_matches('/').to_owned(),
        }
    }

    /// Makes a token that works once and expires after `ttl`.
    ///
    /// # Errors
    ///
    /// If Pocket ID cannot be reached, refuses, or answers without a token.
    pub async fn create_token(&self, ttl: Duration) -> Result<crate::signup::IssuedSignup, Error> {
        let body = json!({ "ttl": format!("{}s", ttl.as_secs()), "usageLimit": 1 });
        let made = self
            .api
            .need(Method::POST, "/api/signup-tokens", Some(&body))
            .await?;
        let token = string_field(&made, "token", "/api/signup-tokens")?;
        Ok(crate::signup::IssuedSignup {
            id: string_field(&made, "id", "/api/signup-tokens")?,
            url: format!("{}/st/{token}", self.public_url),
        })
    }
}

/// How [`PocketSync`] paces itself.
#[derive(Clone, Copy, Debug)]
pub struct SyncPolicy {
    /// Smallest time between two syncs requested at Pocket ID.
    pub min_interval: Duration,
    /// How often a login looks for its actor again while waiting.
    pub poll_every: Duration,
    /// How long a login waits for its actor in total.
    pub wait: Duration,
}

impl Default for SyncPolicy {
    fn default() -> Self {
        Self {
            min_interval: Duration::from_secs(3),
            poll_every: Duration::from_millis(500),
            wait: Duration::from_secs(8),
        }
    }
}

/// On-demand SCIM sync of the bundled Pocket ID. A user created there reaches
/// Harmony only when Pocket ID pushes, so a login that finds no actor asks for
/// a push first. Syncs are serialised and rate-limited: callers that arrive
/// while one runs, or shortly after, share it instead of calling Pocket ID.
pub struct PocketSync {
    api: Api,
    policy: SyncPolicy,
    last: tokio::sync::Mutex<Option<Instant>>,
}

impl PocketSync {
    /// Creates the trigger for the Pocket ID at `internal_url`.
    #[must_use]
    pub fn new(internal_url: &str, api_key: &str, policy: SyncPolicy) -> Self {
        Self {
            api: Api::with(internal_url, api_key),
            policy,
            last: tokio::sync::Mutex::new(None),
        }
    }

    /// The pacing of this trigger.
    #[must_use]
    pub const fn policy(&self) -> SyncPolicy {
        self.policy
    }

    /// Requests a sync unless one ran within the minimum interval. Failures
    /// are logged only; the caller then simply finds no actor.
    pub async fn trigger(&self) {
        // The lock is held across the request: a second caller waits for it
        // and then finds the interval running.
        let mut last = self.last.lock().await;
        if last.is_some_and(|at| at.elapsed() < self.policy.min_interval) {
            return;
        }
        *last = Some(Instant::now());
        match self.api.sync_scim().await {
            Ok(true) => tracing::info!("requested a SCIM sync at Pocket ID for a new login"),
            Ok(false) => tracing::warn!("Pocket ID has no SCIM service provider to sync"),
            Err(err) => tracing::warn!("on-demand SCIM sync failed: {err}"),
        }
    }
}

/// Runs [`bootstrap`], retrying with backoff while Pocket ID is unavailable,
/// for at most `deadline`. Other errors are returned at once.
///
/// # Errors
///
/// Returns the last error.
pub async fn bootstrap_with_retry<S: Store>(
    config: &Config,
    store: &S,
    deadline: Duration,
) -> Result<Report, Error> {
    let start = Instant::now();
    let mut delay = FIRST_DELAY;
    loop {
        match bootstrap(config, store).await {
            Err(Error::Unavailable(why)) if start.elapsed() + delay < deadline => {
                tracing::info!("Pocket ID not ready ({why}); retrying in {delay:?}");
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(MAX_DELAY);
            }
            other => return other,
        }
    }
}

#[cfg(test)]
mod tests;
