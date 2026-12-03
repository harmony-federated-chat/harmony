// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Typed configuration: environment variables (prefix `HARMONY_`) layered over
//! an optional TOML file, validated once at startup. Every option is
//! documented in `docs/configuration.md`.

use std::{fmt, net::SocketAddr, path::PathBuf, time::Duration};

use serde::Deserialize;
use tracing_subscriber::EnvFilter;

use crate::gateway::GatewayConfig;

const DEFAULT_LISTEN: &str = "0.0.0.0:8080";
const DEFAULT_DOMAIN: &str = "localhost";
const DEFAULT_WEB_DIR: &str = "/usr/share/harmony/web";
/// This server as the other containers of the compose stack reach it.
const DEFAULT_INTERNAL_URL: &str = "http://harmony:8080";
const DEFAULT_LOG_LEVEL: &str = "info";
const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;
const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;
const DEFAULT_DATABASE_CONNECT_TIMEOUT_SECS: u64 = 60;
const DEFAULT_DATABASE_MAX_CONNECTIONS: u32 = 10;
const DEFAULT_DATA_DIR: &str = "/var/lib/harmony";
const DEFAULT_SERVER_CERT_LIFETIME_DAYS: u64 = 5 * 365;
const DEFAULT_SERVER_CERT_RENEW_BEFORE_DAYS: u64 = 90;
const DEFAULT_ACTOR_CERT_LIFETIME_DAYS: u64 = 30;
const DEFAULT_CACHE_TTL_SECS: u64 = 3600;
/// Core §9.6 recommends a cache TTL of one to twelve hours.
const MAX_CACHE_TTL_SECS: u64 = 12 * 3600;
const DAY: Duration = Duration::from_secs(24 * 3600);

/// A value that must never be printed, such as a database URL with a password.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    /// The secret itself. Only pass it to the code that needs it, never to a log.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Secret {
    /// Wraps a value.
    #[must_use]
    pub const fn new(value: String) -> Self {
        Self(value)
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// Log output format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// Human-readable lines.
    Text,
    /// One JSON object per line.
    Json,
}

/// Validated server configuration.
#[derive(Clone, Debug)]
pub struct Config {
    /// Address the HTTP server binds to (IPv4 or IPv6).
    pub listen: SocketAddr,
    /// The visible domain name: the domain on the ID-Certs this server issues.
    pub domain: String,
    /// Public base URL of this server (the actual domain name), no trailing slash.
    pub public_url: String,
    /// PostgreSQL connection URL.
    pub database_url: Secret,
    /// Directory of the built web client.
    pub web_dir: PathBuf,
    /// Log output format.
    pub log_format: LogFormat,
    /// Log filter directives (`info`, `harmony_server=debug,info`, ...).
    pub log_level: String,
    /// `OpenID` Provider configuration document URL, for `.well-known` discovery.
    pub oidc_discovery_url: Option<String>,
    /// Pocket ID setup; `None` skips it.
    pub pocket_id: Option<PocketIdConfig>,
    /// Largest accepted request body, after decompression.
    pub max_body_bytes: usize,
    /// Time a request may take before it is answered with 408.
    pub request_timeout: Duration,
    /// How long startup waits for the database.
    pub database_connect_timeout: Duration,
    /// Size of the database connection pool.
    pub database_max_connections: u32,
    /// Gateway (WebSocket) behaviour.
    pub gateway: GatewayConfig,
    /// The home server's identity key and ID-Certs.
    pub identity: IdentityConfig,
}

/// Where the home server's identity key lives and how long certificates last.
#[derive(Clone, Debug)]
pub struct IdentityConfig {
    /// Directory for state that must survive restarts, such as the key file.
    pub data_dir: PathBuf,
    /// The identity key as PKCS #8 PEM, from `HARMONY_SERVER_KEY`. Wins over
    /// the file and is never written anywhere.
    pub key: Option<Secret>,
    /// The key file. A new key is generated and written here on the first start.
    pub key_file: PathBuf,
    /// Lifetime of the home server's own ID-Cert (§9.3 suggests 3 to 15 years).
    pub server_cert_lifetime: Duration,
    /// The server certificate is renewed this long before it expires.
    pub server_cert_renew_before: Duration,
    /// Lifetime of actor ID-Certs (§9.1 recommends at most 60 days).
    pub actor_cert_lifetime: Duration,
    /// Time to live of the cache validity information (§9.6: 1 to 12 hours).
    pub cache_ttl: Duration,
}

/// How Harmony sets up and talks to its bundled Pocket ID. Present when
/// `HARMONY_POCKET_ID_URL` is set.
#[derive(Clone, Debug)]
pub struct PocketIdConfig {
    /// Pocket ID as reached by this server, such as `http://pocket-id:1411`.
    pub url: String,
    /// Pocket ID as reached by browsers (its `APP_URL`), and the OIDC issuer.
    pub public_url: String,
    /// Pocket ID's `STATIC_API_KEY`.
    pub api_key: Secret,
    /// This server as reached by Pocket ID (SCIM endpoint, back-channel logout).
    pub harmony_internal_url: String,
    /// Email of the first administrator, created on the first run.
    pub admin_email: Option<String>,
}

/// All problems found while loading the configuration.
#[derive(Debug)]
pub struct ConfigError(Vec<String>);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid configuration: {}", self.0.join("; "))
    }
}

impl std::error::Error for ConfigError {}

/// The settings as they appear in the TOML file. Keys are the lower-case env
/// names without the `HARMONY_` prefix.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    listen: Option<String>,
    domain: Option<String>,
    public_url: Option<String>,
    database_url: Option<String>,
    web_dir: Option<String>,
    log_format: Option<String>,
    log_level: Option<String>,
    oidc_discovery_url: Option<String>,
    pocket_id_url: Option<String>,
    pocket_id_public_url: Option<String>,
    pocket_id_api_key: Option<String>,
    internal_url: Option<String>,
    admin_email: Option<String>,
    max_body_bytes: Option<u64>,
    request_timeout_secs: Option<u64>,
    database_connect_timeout_secs: Option<u64>,
    database_max_connections: Option<u32>,
    gateway_heartbeat_interval_secs: Option<u64>,
    gateway_resume_window_secs: Option<u64>,
    gateway_replay_buffer_events: Option<u64>,
    data_dir: Option<String>,
    server_key: Option<String>,
    server_key_file: Option<String>,
    server_cert_lifetime_days: Option<u64>,
    server_cert_renew_before_days: Option<u64>,
    actor_cert_lifetime_days: Option<u64>,
    cache_ttl_secs: Option<u64>,
}

/// Reads settings with env priority over the file and collects problems.
struct Reader<'a, F: Fn(&str) -> Option<String>> {
    file: FileConfig,
    lookup: &'a F,
    problems: Vec<String>,
}

impl<F: Fn(&str) -> Option<String>> Reader<'_, F> {
    /// Env value if set and non-empty, else the file value.
    fn text(&self, env: &str, file: Option<&String>) -> Option<String> {
        (self.lookup)(env)
            .filter(|value| !value.is_empty())
            .or_else(|| file.cloned())
    }

    /// A positive integer setting.
    fn number(&mut self, env: &str, file: Option<u64>, default: u64) -> u64 {
        let value = match (self.lookup)(env).filter(|v| !v.is_empty()) {
            Some(raw) => {
                let Ok(n) = raw.parse::<u64>() else {
                    self.problems
                        .push(format!("{env} must be a whole number, got {raw:?}"));
                    return default;
                };
                n
            }
            None => file.unwrap_or(default),
        };
        if value == 0 {
            self.problems.push(format!("{env} must be greater than 0"));
            return default;
        }
        value
    }
}

impl Config {
    /// Loads the configuration from the process environment and the TOML file
    /// named by `HARMONY_CONFIG`, if set.
    ///
    /// # Errors
    ///
    /// Returns every problem found, so an operator can fix them in one go.
    pub fn load() -> Result<Self, ConfigError> {
        let file = match std::env::var("HARMONY_CONFIG")
            .ok()
            .filter(|p| !p.is_empty())
        {
            Some(path) => Some(std::fs::read_to_string(&path).map_err(|err| {
                ConfigError(vec![format!("cannot read config file {path:?}: {err}")])
            })?),
            None => None,
        };
        Self::from_sources(file.as_deref(), |name| std::env::var(name).ok())
    }

    /// Builds the configuration from TOML text and a variable lookup (the
    /// process environment in production). Variables win over the file.
    ///
    /// # Errors
    ///
    /// Returns every problem found.
    pub fn from_sources(
        file: Option<&str>,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, ConfigError> {
        let file = match file {
            Some(text) => toml::from_str::<FileConfig>(text)
                .map_err(|err| ConfigError(vec![format!("config file: {err}")]))?,
            None => FileConfig::default(),
        };
        let mut reader = Reader {
            file,
            lookup: &lookup,
            problems: Vec::new(),
        };
        let config = reader.build();
        if reader.problems.is_empty() {
            Ok(config)
        } else {
            Err(ConfigError(reader.problems))
        }
    }
}

/// The listen address from the environment, without validating anything else.
/// The container health check needs only this, not the database settings.
#[must_use]
pub fn listen_from_env() -> String {
    std::env::var("HARMONY_LISTEN")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_LISTEN.to_owned())
}

impl<F: Fn(&str) -> Option<String>> Reader<'_, F> {
    #[allow(clippy::too_many_lines)]
    fn build(&mut self) -> Config {
        let listen_raw = self
            .text("HARMONY_LISTEN", self.file.listen.as_ref())
            .unwrap_or_else(|| DEFAULT_LISTEN.to_owned());
        let listen = listen_raw.parse().unwrap_or_else(|_| {
            self.problems.push(format!(
                "HARMONY_LISTEN must be an IP address and port such as 0.0.0.0:8080 or [::]:8080, got {listen_raw:?}"
            ));
            DEFAULT_LISTEN.parse().expect("default listen address")
        });

        let domain = self
            .text("HARMONY_DOMAIN", self.file.domain.as_ref())
            .unwrap_or_else(|| DEFAULT_DOMAIN.to_owned());
        if !valid_domain(&domain) {
            self.problems.push(format!(
                "HARMONY_DOMAIN must be a bare domain name such as example.org (no scheme, port or path), got {domain:?}"
            ));
        }

        let public_url = match self.text("HARMONY_PUBLIC_URL", self.file.public_url.as_ref()) {
            Some(raw) => normalize_public_url(&raw).unwrap_or_else(|| {
                self.problems.push(format!(
                    "HARMONY_PUBLIC_URL must be an http(s) URL with a host and no path, got {raw:?}"
                ));
                format!("https://{domain}")
            }),
            None => format!("https://{domain}"),
        };

        let database_url = match self.text("HARMONY_DATABASE_URL", self.file.database_url.as_ref())
        {
            None => {
                self.problems
                    .push("HARMONY_DATABASE_URL is required (a postgres:// URL)".to_owned());
                String::new()
            }
            Some(url) if !(url.starts_with("postgres://") || url.starts_with("postgresql://")) => {
                // The URL may contain a password, so it is not echoed.
                self.problems.push(
                    "HARMONY_DATABASE_URL must start with postgres:// or postgresql://".to_owned(),
                );
                String::new()
            }
            Some(url) => url,
        };

        let web_dir = PathBuf::from(
            self.text("HARMONY_WEB_DIR", self.file.web_dir.as_ref())
                .unwrap_or_else(|| DEFAULT_WEB_DIR.to_owned()),
        );

        let log_format = match self
            .text("HARMONY_LOG_FORMAT", self.file.log_format.as_ref())
            .as_deref()
        {
            None | Some("text") => LogFormat::Text,
            Some("json") => LogFormat::Json,
            Some(other) => {
                self.problems.push(format!(
                    "HARMONY_LOG_FORMAT must be \"text\" or \"json\", got {other:?}"
                ));
                LogFormat::Text
            }
        };

        let log_level = self
            .text("HARMONY_LOG_LEVEL", self.file.log_level.as_ref())
            .unwrap_or_else(|| DEFAULT_LOG_LEVEL.to_owned());
        if EnvFilter::try_new(&log_level).is_err() {
            self.problems.push(format!(
                "HARMONY_LOG_LEVEL is not a valid filter (examples: info, debug, harmony_server=debug,info), got {log_level:?}"
            ));
        }

        let oidc_discovery_url = self.text(
            "HARMONY_OIDC_DISCOVERY_URL",
            self.file.oidc_discovery_url.as_ref(),
        );
        if let Some(url) = &oidc_discovery_url
            && !valid_http_url(url)
        {
            self.problems.push(format!(
                "HARMONY_OIDC_DISCOVERY_URL must be an http(s) URL, got {url:?}"
            ));
        }

        let pocket_id = self.pocket_id();

        let max_body_bytes = self.number(
            "HARMONY_MAX_BODY_BYTES",
            self.file.max_body_bytes,
            DEFAULT_MAX_BODY_BYTES as u64,
        );
        let request_timeout_secs = self.number(
            "HARMONY_REQUEST_TIMEOUT_SECS",
            self.file.request_timeout_secs,
            DEFAULT_REQUEST_TIMEOUT_SECS,
        );
        let connect_timeout_secs = self.number(
            "HARMONY_DATABASE_CONNECT_TIMEOUT_SECS",
            self.file.database_connect_timeout_secs,
            DEFAULT_DATABASE_CONNECT_TIMEOUT_SECS,
        );
        let max_connections = self.number(
            "HARMONY_DATABASE_MAX_CONNECTIONS",
            self.file.database_max_connections.map(u64::from),
            u64::from(DEFAULT_DATABASE_MAX_CONNECTIONS),
        );

        let defaults = GatewayConfig::default();
        let heartbeat_secs = self.number(
            "HARMONY_GATEWAY_HEARTBEAT_INTERVAL_SECS",
            self.file.gateway_heartbeat_interval_secs,
            defaults.heartbeat_interval.as_secs(),
        );
        let resume_secs = self.number(
            "HARMONY_GATEWAY_RESUME_WINDOW_SECS",
            self.file.gateway_resume_window_secs,
            defaults.resume_window.as_secs(),
        );
        let replay_events = self.number(
            "HARMONY_GATEWAY_REPLAY_BUFFER_EVENTS",
            self.file.gateway_replay_buffer_events,
            defaults.replay_buffer_events as u64,
        );
        let gateway = GatewayConfig {
            heartbeat_interval: Duration::from_secs(heartbeat_secs),
            resume_window: Duration::from_secs(resume_secs),
            replay_buffer_events: usize::try_from(replay_events).unwrap_or(usize::MAX),
            ..defaults
        };

        let identity = self.identity();

        Config {
            listen,
            domain,
            public_url,
            database_url: Secret(database_url),
            web_dir,
            log_format,
            log_level,
            oidc_discovery_url,
            pocket_id,
            max_body_bytes: usize::try_from(max_body_bytes).unwrap_or(usize::MAX),
            request_timeout: Duration::from_secs(request_timeout_secs),
            database_connect_timeout: Duration::from_secs(connect_timeout_secs),
            database_max_connections: u32::try_from(max_connections).unwrap_or(u32::MAX),
            gateway,
            identity,
        }
    }

    fn identity(&mut self) -> IdentityConfig {
        let data_dir = PathBuf::from(
            self.text("HARMONY_DATA_DIR", self.file.data_dir.as_ref())
                .unwrap_or_else(|| DEFAULT_DATA_DIR.to_owned()),
        );
        let key_file = self
            .text(
                "HARMONY_SERVER_KEY_FILE",
                self.file.server_key_file.as_ref(),
            )
            .map_or_else(|| data_dir.join("server-key.pem"), PathBuf::from);
        let key = self.text("HARMONY_SERVER_KEY", self.file.server_key.as_ref());
        let lifetime = self.number(
            "HARMONY_SERVER_CERT_LIFETIME_DAYS",
            self.file.server_cert_lifetime_days,
            DEFAULT_SERVER_CERT_LIFETIME_DAYS,
        );
        let renew_before = self.number(
            "HARMONY_SERVER_CERT_RENEW_BEFORE_DAYS",
            self.file.server_cert_renew_before_days,
            DEFAULT_SERVER_CERT_RENEW_BEFORE_DAYS,
        );
        if renew_before >= lifetime {
            self.problems.push(
                "HARMONY_SERVER_CERT_RENEW_BEFORE_DAYS must be less than HARMONY_SERVER_CERT_LIFETIME_DAYS"
                    .to_owned(),
            );
        }
        let actor_lifetime = self.number(
            "HARMONY_ACTOR_CERT_LIFETIME_DAYS",
            self.file.actor_cert_lifetime_days,
            DEFAULT_ACTOR_CERT_LIFETIME_DAYS,
        );
        let cache_ttl = self.number(
            "HARMONY_CACHE_TTL_SECS",
            self.file.cache_ttl_secs,
            DEFAULT_CACHE_TTL_SECS,
        );
        if cache_ttl > MAX_CACHE_TTL_SECS {
            self.problems.push(format!(
                "HARMONY_CACHE_TTL_SECS must be at most {MAX_CACHE_TTL_SECS} (12 hours, core §9.6)"
            ));
        }
        IdentityConfig {
            data_dir,
            key: key.map(Secret),
            key_file,
            server_cert_lifetime: DAY * u32::try_from(lifetime).unwrap_or(u32::MAX),
            server_cert_renew_before: DAY * u32::try_from(renew_before).unwrap_or(u32::MAX),
            actor_cert_lifetime: DAY * u32::try_from(actor_lifetime).unwrap_or(u32::MAX),
            cache_ttl: Duration::from_secs(cache_ttl),
        }
    }
}

impl<F: Fn(&str) -> Option<String>> Reader<'_, F> {
    fn pocket_id(&mut self) -> Option<PocketIdConfig> {
        let url = self.text("HARMONY_POCKET_ID_URL", self.file.pocket_id_url.as_ref())?;
        let public_url = self
            .text(
                "HARMONY_POCKET_ID_PUBLIC_URL",
                self.file.pocket_id_public_url.as_ref(),
            )
            .unwrap_or_else(|| url.clone());
        let internal = self
            .text("HARMONY_INTERNAL_URL", self.file.internal_url.as_ref())
            .unwrap_or_else(|| DEFAULT_INTERNAL_URL.to_owned());
        for (name, value) in [
            ("HARMONY_POCKET_ID_URL", &url),
            ("HARMONY_POCKET_ID_PUBLIC_URL", &public_url),
            ("HARMONY_INTERNAL_URL", &internal),
        ] {
            if !valid_http_url(value) {
                self.problems
                    .push(format!("{name} must be an http(s) URL, got {value:?}"));
            }
        }
        let api_key = self.text(
            "HARMONY_POCKET_ID_API_KEY",
            self.file.pocket_id_api_key.as_ref(),
        );
        if api_key.is_none() {
            self.problems.push(
                "HARMONY_POCKET_ID_API_KEY is required when HARMONY_POCKET_ID_URL is set"
                    .to_owned(),
            );
        }
        Some(PocketIdConfig {
            url,
            public_url,
            api_key: Secret(api_key.unwrap_or_default()),
            harmony_internal_url: internal,
            admin_email: self.text("ADMIN_EMAIL", self.file.admin_email.as_ref()),
        })
    }
}

fn valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

fn valid_http_url(url: &str) -> bool {
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return false;
    };
    !rest.is_empty()
        && !rest.starts_with('/')
        && !rest.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Accepts `http(s)://host[:port][/]` and returns it without the trailing slash.
fn normalize_public_url(raw: &str) -> Option<String> {
    let trimmed = raw.strip_suffix('/').unwrap_or(raw);
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))?;
    let valid = valid_http_url(trimmed) && !rest.contains(['/', '?', '#', '@']);
    valid.then(|| trimmed.to_owned())
}

/// The `host[:port]` part of a public URL.
#[must_use]
pub fn authority(public_url: &str) -> &str {
    public_url
        .split_once("://")
        .map_or(public_url, |(_, rest)| rest)
}
