// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The slice of the Pocket ID admin API that Harmony's user administration and account
//! self-service use. Every path and field here was checked against a running Pocket ID v2.19.
//!
//! Harmony proxies these calls with the static API key it already holds for [`bootstrap`]
//! (`super::pocket_id`); clients never talk to Pocket ID's admin API. A failure carries
//! Pocket ID's status and its short message (no URLs, no keys).

use std::{fmt, time::Duration};

use reqwest::{Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::config::PocketIdConfig;

const TIMEOUT: Duration = Duration::from_secs(10);

/// A user as Pocket ID has it (the fields Harmony reads and writes).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PocketUser {
    pub id: String,
    pub username: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub email_verified: bool,
    #[serde(default)]
    pub first_name: String,
    #[serde(default)]
    pub last_name: Option<String>,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub is_admin: bool,
    #[serde(default)]
    pub disabled: bool,
}

/// One page of users.
#[derive(Clone, Debug)]
pub struct UserPage {
    pub users: Vec<PocketUser>,
    pub total: u64,
    pub page: u64,
    pub pages: u64,
}

/// A passkey (WebAuthn credential) of a user.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PocketPasskey {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub created_at: String,
}

/// A signup token (an invitation to create an account).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PocketSignupToken {
    pub id: String,
    pub token: String,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default)]
    pub usage_limit: u64,
    #[serde(default)]
    pub usage_count: u64,
}

/// What may be set when a user is created or edited.
#[derive(Clone, Debug, Default)]
pub struct UserFields {
    pub username: Option<String>,
    pub email: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub display_name: Option<String>,
    pub is_admin: Option<bool>,
    pub disabled: Option<bool>,
}

/// Why a call failed.
#[derive(Debug)]
pub enum AdminError {
    /// Pocket ID did not answer.
    Unavailable(String),
    /// No such resource (404).
    NotFound,
    /// Pocket ID refused the request; `message` is its own explanation.
    Rejected { status: u16, message: String },
    /// An answer Harmony cannot read.
    Unexpected(String),
}

impl fmt::Display for AdminError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(why) => write!(f, "Pocket ID unavailable: {why}"),
            Self::NotFound => f.write_str("not found at Pocket ID"),
            Self::Rejected { status, message } => {
                write!(f, "Pocket ID answered {status}: {message}")
            }
            Self::Unexpected(why) => write!(f, "unexpected answer from Pocket ID: {why}"),
        }
    }
}

impl std::error::Error for AdminError {}

/// The admin API client.
#[derive(Clone)]
pub struct PocketAdmin {
    http: reqwest::Client,
    base: String,
    key: String,
    public_url: String,
}

impl fmt::Debug for PocketAdmin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PocketAdmin")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

/// One client for all calls, so connections are reused and TLS is set up once.
fn shared_client() -> reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT.get_or_init(crate::tls::client).clone()
}

fn percent(input: &str) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

impl PocketAdmin {
    /// The client for the Pocket ID `config` names.
    #[must_use]
    pub fn new(config: &PocketIdConfig) -> Self {
        Self::with(&config.url, config.api_key.expose(), &config.public_url)
    }

    /// The client for the Pocket ID at `internal_url`, whose browsers use `public_url`.
    #[must_use]
    pub fn with(internal_url: &str, api_key: &str, public_url: &str) -> Self {
        crate::tls::install_crypto_provider();
        Self {
            http: shared_client(),
            base: internal_url.trim_end_matches('/').to_owned(),
            key: api_key.to_owned(),
            public_url: public_url.trim_end_matches('/').to_owned(),
        }
    }

    /// The one-time login link for `token`, as browsers open it.
    #[must_use]
    pub fn login_link(&self, token: &str) -> String {
        format!("{}/lc/{token}", self.public_url)
    }

    /// The signup link for `token`.
    #[must_use]
    pub fn signup_link(&self, token: &str) -> String {
        format!("{}/st/{token}", self.public_url)
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, AdminError> {
        let mut request = self
            .http
            .request(method, format!("{}{path}", self.base))
            .header("X-API-KEY", &self.key)
            .timeout(TIMEOUT);
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request
            .send()
            .await
            .map_err(|err| AdminError::Unavailable(err.without_url().to_string()))?;
        let status = response.status();
        let bytes = response
            .bytes()
            .await
            .map_err(|err| AdminError::Unavailable(err.without_url().to_string()))?;
        if status == StatusCode::NOT_FOUND {
            return Err(AdminError::NotFound);
        }
        if matches!(
            status,
            StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT
        ) {
            return Err(AdminError::Unavailable(format!("answered {status}")));
        }
        if !status.is_success() {
            let message = serde_json::from_slice::<Value>(&bytes)
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_owned))
                .unwrap_or_default();
            return Err(AdminError::Rejected {
                status: status.as_u16(),
                message,
            });
        }
        if bytes.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&bytes)
            .map_err(|_| AdminError::Unexpected(format!("{path} answered invalid JSON")))
    }

    async fn typed<T: serde::de::DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T, AdminError> {
        let value = self.call(method, path, body).await?;
        serde_json::from_value(value)
            .map_err(|err| AdminError::Unexpected(format!("{path}: {err}")))
    }

    /// One page of users, optionally filtered by `search` (name, username, email).
    ///
    /// # Errors
    ///
    /// See [`AdminError`].
    pub async fn list_users(
        &self,
        search: Option<&str>,
        page: u64,
        limit: u64,
    ) -> Result<UserPage, AdminError> {
        let mut path = format!(
            "/api/users?pagination%5Bpage%5D={page}&pagination%5Blimit%5D={limit}\
             &sort%5Bcolumn%5D=username&sort%5Bdirection%5D=asc"
        );
        if let Some(search) = search.filter(|s| !s.is_empty()) {
            path.push_str("&search=");
            path.push_str(&percent(search));
        }
        let value = self.call(Method::GET, &path, None).await?;
        let users = serde_json::from_value(value["data"].clone())
            .map_err(|err| AdminError::Unexpected(format!("users: {err}")))?;
        let pagination = &value["pagination"];
        Ok(UserPage {
            users,
            total: pagination["totalItems"].as_u64().unwrap_or(0),
            page: pagination["currentPage"].as_u64().unwrap_or(page),
            pages: pagination["totalPages"].as_u64().unwrap_or(1),
        })
    }

    /// One user.
    ///
    /// # Errors
    ///
    /// [`AdminError::NotFound`] if there is none; see [`AdminError`].
    pub async fn user(&self, id: &str) -> Result<PocketUser, AdminError> {
        self.typed(Method::GET, &format!("/api/users/{}", percent(id)), None)
            .await
    }

    /// Creates a user. Pocket ID needs at least `username`, `email` and `first_name`.
    ///
    /// # Errors
    ///
    /// [`AdminError::Rejected`] with Pocket ID's message if a field is invalid or taken.
    pub async fn create_user(&self, fields: &UserFields) -> Result<PocketUser, AdminError> {
        let first = fields.first_name.clone().unwrap_or_default();
        let body = json!({
            "username": fields.username,
            "email": fields.email,
            "emailVerified": true,
            "firstName": first,
            "lastName": fields.last_name.clone().unwrap_or_default(),
            "displayName": fields.display_name.clone().unwrap_or(first),
            "isAdmin": fields.is_admin.unwrap_or(false),
            "disabled": fields.disabled.unwrap_or(false),
        });
        self.typed(Method::POST, "/api/users", Some(&body)).await
    }

    /// Changes the given fields of a user. Pocket ID's update replaces the whole record, so
    /// the current one is read first and only `fields` are overlaid.
    ///
    /// # Errors
    ///
    /// See [`AdminError`].
    pub async fn update_user(
        &self,
        id: &str,
        fields: &UserFields,
    ) -> Result<PocketUser, AdminError> {
        let path = format!("/api/users/{}", percent(id));
        let mut record = self.call(Method::GET, &path, None).await?;
        let set = |record: &mut Value, key: &str, value: Option<Value>| {
            if let Some(value) = value {
                record[key] = value;
            }
        };
        set(
            &mut record,
            "username",
            fields.username.clone().map(Value::from),
        );
        set(&mut record, "email", fields.email.clone().map(Value::from));
        set(
            &mut record,
            "firstName",
            fields.first_name.clone().map(Value::from),
        );
        set(
            &mut record,
            "lastName",
            fields.last_name.clone().map(Value::from),
        );
        set(
            &mut record,
            "displayName",
            fields.display_name.clone().map(Value::from),
        );
        set(&mut record, "isAdmin", fields.is_admin.map(Value::from));
        set(&mut record, "disabled", fields.disabled.map(Value::from));
        self.typed(Method::PUT, &path, Some(&record)).await
    }

    /// Deletes a user.
    ///
    /// # Errors
    ///
    /// See [`AdminError`].
    pub async fn delete_user(&self, id: &str) -> Result<(), AdminError> {
        self.call(Method::DELETE, &format!("/api/users/{}", percent(id)), None)
            .await
            .map(drop)
    }

    /// A one-time login token for the user. Pocket ID makes a short login code for a
    /// lifetime of up to 15 minutes and a long token beyond that.
    ///
    /// # Errors
    ///
    /// See [`AdminError`].
    pub async fn one_time_token(&self, id: &str, ttl: &str) -> Result<String, AdminError> {
        let value = self
            .call(
                Method::POST,
                &format!("/api/users/{}/one-time-access-token", percent(id)),
                Some(&json!({ "ttl": ttl })),
            )
            .await?;
        value["token"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| AdminError::Unexpected("one-time-access-token has no token".into()))
    }

    /// Uses a one-time login token up, so that nobody can sign in with it any more. Pocket ID has
    /// no call that deletes one. An unknown token (used, expired) counts as done.
    ///
    /// # Errors
    ///
    /// See [`AdminError`].
    pub async fn redeem_one_time_token(&self, token: &str) -> Result<(), AdminError> {
        match self
            .call(
                Method::POST,
                &format!("/api/one-time-access-token/{}", percent(token)),
                None,
            )
            .await
        {
            Ok(_)
            | Err(
                AdminError::NotFound
                | AdminError::Rejected {
                    status: 400 | 401 | 403,
                    ..
                },
            ) => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// The passkeys of a user.
    ///
    /// # Errors
    ///
    /// See [`AdminError`].
    pub async fn passkeys(&self, id: &str) -> Result<Vec<PocketPasskey>, AdminError> {
        self.typed(
            Method::GET,
            &format!("/api/users/{}/webauthn-credentials", percent(id)),
            None,
        )
        .await
    }

    /// Removes a passkey of a user.
    ///
    /// # Errors
    ///
    /// [`AdminError::NotFound`] if the user does not have it.
    pub async fn delete_passkey(&self, id: &str, passkey: &str) -> Result<(), AdminError> {
        self.call(
            Method::DELETE,
            &format!(
                "/api/users/{}/webauthn-credentials/{}",
                percent(id),
                percent(passkey)
            ),
            None,
        )
        .await
        .map(drop)
    }

    /// The signup tokens, newest first as Pocket ID lists them.
    ///
    /// # Errors
    ///
    /// See [`AdminError`].
    pub async fn signup_tokens(&self) -> Result<Vec<PocketSignupToken>, AdminError> {
        let value = self
            .call(
                Method::GET,
                "/api/signup-tokens?pagination%5Blimit%5D=100",
                None,
            )
            .await?;
        serde_json::from_value(value["data"].clone())
            .map_err(|err| AdminError::Unexpected(format!("signup-tokens: {err}")))
    }

    /// Creates a signup token that lives `ttl` (such as `24h`) and works `usage_limit` times.
    ///
    /// # Errors
    ///
    /// See [`AdminError`].
    pub async fn create_signup_token(
        &self,
        ttl: &str,
        usage_limit: u64,
    ) -> Result<PocketSignupToken, AdminError> {
        self.typed(
            Method::POST,
            "/api/signup-tokens",
            Some(&json!({ "ttl": ttl, "usageLimit": usage_limit })),
        )
        .await
    }

    /// Deletes a signup token.
    ///
    /// # Errors
    ///
    /// See [`AdminError`].
    pub async fn delete_signup_token(&self, id: &str) -> Result<(), AdminError> {
        self.call(
            Method::DELETE,
            &format!("/api/signup-tokens/{}", percent(id)),
            None,
        )
        .await
        .map(drop)
    }

    /// All application settings as Pocket ID has them (key to string value).
    ///
    /// # Errors
    ///
    /// See [`AdminError`].
    pub async fn settings(&self) -> Result<serde_json::Map<String, Value>, AdminError> {
        let all = self
            .call(Method::GET, "/api/application-configuration/all", None)
            .await?;
        let mut settings = serde_json::Map::new();
        for entry in all.as_array().into_iter().flatten() {
            if let (Some(key), Some(value)) = (entry["key"].as_str(), entry["value"].as_str()) {
                settings.insert(key.to_owned(), Value::String(value.to_owned()));
            }
        }
        Ok(settings)
    }

    /// Changes some settings. The endpoint replaces the whole configuration, so the current
    /// one is sent back with `changes` overlaid.
    ///
    /// # Errors
    ///
    /// See [`AdminError`].
    pub async fn update_settings(&self, changes: &[(&str, &str)]) -> Result<(), AdminError> {
        let mut settings = self.settings().await?;
        for (key, value) in changes {
            settings.insert((*key).to_owned(), Value::String((*value).to_owned()));
        }
        self.call(
            Method::PUT,
            "/api/application-configuration",
            Some(&Value::Object(settings)),
        )
        .await
        .map(drop)
    }

    /// Asks Pocket ID to push its users to Harmony's SCIM endpoint now, so that a change
    /// reaches Harmony at once. Failures are logged only: Pocket ID syncs by itself later.
    pub async fn sync_scim(&self) {
        let result = async {
            let provider = self
                .call(
                    Method::GET,
                    &format!(
                        "/api/oidc/clients/{}/scim-service-provider",
                        super::pocket_id::CLIENT_ID
                    ),
                    None,
                )
                .await?;
            let id = provider["id"]
                .as_str()
                .ok_or_else(|| AdminError::Unexpected("scim-service-provider has no id".into()))?;
            self.call(
                Method::POST,
                &format!("/api/scim/service-provider/{}/sync", percent(id)),
                None,
            )
            .await
        }
        .await;
        if let Err(err) = result {
            tracing::warn!(
                "SCIM sync after an admin change not accepted ({err}); Pocket ID retries"
            );
        }
    }
}
