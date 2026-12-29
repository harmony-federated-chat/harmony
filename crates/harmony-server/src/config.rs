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
const DEFAULT_FEDERATION_RECHECK_SECS: u64 = 6 * 3600;
/// harmony-chat §3.2: member devices are re-checked at least every 24 hours.
const MAX_FEDERATION_RECHECK_SECS: u64 = 24 * 3600;
const DAY: Duration = Duration::from_hours(24);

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
    /// The files offered at `/download`.
    pub downloads_dir: PathBuf,
    /// Log output format.
    pub log_format: LogFormat,
    /// Log filter directives (`info`, `harmony_server=debug,info`, ...).
    pub log_level: String,
    /// `OpenID` Provider configuration document URL, for `.well-known` discovery.
    pub oidc_discovery_url: Option<String>,
    /// Pocket ID setup; `None` skips it.
    pub pocket_id: Option<PocketIdConfig>,
    /// Proxies in front of the server whose `X-Forwarded-For` entry is believed, when the
    /// connection comes from a private address. `0` never reads the header.
    pub trusted_proxy_hops: usize,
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
    /// The harmony-chat extension.
    pub chat: ChatConfig,
    /// Federation controls and outbound certificate fetching.
    pub federation: FederationConfig,
    /// Migrations (core §12).
    pub migration: MigrationConfig,
    /// The voice media server (harmony-voice §4, §5.1). `None` when voice or its media are off:
    /// voice state still works, signalling answers `UNAVAILABLE`.
    pub voice_media: Option<crate::voice::MediaConfig>,
    /// The TURN server whose credentials `GET /ice-servers` issues (harmony-voice §5.3). `None`:
    /// the list is empty and clients use direct UDP and TCP.
    pub voice_turn: Option<crate::voice::TurnConfig>,
}

/// Migration settings (core §12): the limits a server imposes on re-signing (§12.4.2), and `RawR`.
#[derive(Clone, Debug)]
pub struct MigrationConfig {
    /// How long a re-signing grant lasts after its key trials passed (§12.3 `expires`).
    pub resign_window: Duration,
    /// Seconds a client must wait between re-signed batches (§12.4.2.2); 0 means none.
    pub resign_interval_secs: u16,
    /// The largest HTTP body of re-signed messages, in bytes (§12.4.2.1); 0 means none.
    pub resign_body_limit: usize,
    /// The most messages one re-signing query returns.
    pub resign_page: usize,
    /// Whether the server implements `RawR` (§12.6). Without it the routes answer 404.
    pub rawr_enabled: bool,
    /// The largest `RawR` resource, in bytes.
    pub rawr_max_bytes: usize,
    /// The largest accepted import archive (compressed), and the most it may unpack to.
    pub import_max_bytes: usize,
}

impl Default for MigrationConfig {
    fn default() -> Self {
        Self {
            resign_window: Duration::from_hours(7 * 24),
            resign_interval_secs: 0,
            resign_body_limit: 4 * 1024 * 1024,
            resign_page: 200,
            rawr_enabled: true,
            rawr_max_bytes: 16 * 1024 * 1024,
            import_max_bytes: 256 * 1024 * 1024,
        }
    }
}

/// Federation settings: which servers may federate with this one, and how
/// this server reaches others.
#[derive(Clone, Debug)]
pub struct FederationConfig {
    /// Server-wide allowlist of foreign server domains. Empty means no
    /// allowlist: every server is allowed unless blocked.
    pub allow: Vec<String>,
    /// Server-wide blocklist of foreign server domains. Wins over `allow` and
    /// over every community's own policy.
    pub block: Vec<String>,
    /// Extra trusted root certificate(s), PEM, for outbound HTTPS to other
    /// servers (a private test CA).
    pub ca_file: Option<PathBuf>,
    /// Lets requests to other servers reach loopback, private, link-local and similar
    /// addresses (development, or servers on one home network). Default off.
    pub allow_private_addresses: bool,
    /// How often the status of foreign devices' ID-Certs is re-checked in the
    /// background (spec §3.2 asks for at most 24 hours).
    pub recheck_interval: Duration,
    /// When a home server counts as unreachable and how often it is probed (core §11.2.2).
    pub continuity: ContinuityConfig,
}

/// Settings of continuity (core §11): the rules for deeming a home server unreachable.
#[derive(Clone, Debug)]
pub struct ContinuityConfig {
    /// Failed attempts after which a home server is deemed unreachable. Default 3.
    pub attempts: u32,
    /// Least time between two attempts for them to count as separate. Default 60 s.
    pub attempt_gap: Duration,
    /// How often an unreachable home server, and open resolution records, are probed. Default
    /// 5 minutes.
    pub probe_interval: Duration,
}

impl Default for ContinuityConfig {
    fn default() -> Self {
        Self {
            attempts: harmony_core::continuity::UNREACHABLE_ATTEMPTS,
            attempt_gap: Duration::from_secs(harmony_core::continuity::ATTEMPT_GAP_SECS),
            probe_interval: Duration::from_secs(harmony_core::continuity::RECHECK_SECS),
        }
    }
}

impl Default for FederationConfig {
    fn default() -> Self {
        Self {
            allow: Vec::new(),
            block: Vec::new(),
            ca_file: None,
            allow_private_addresses: false,
            recheck_interval: Duration::from_secs(DEFAULT_FEDERATION_RECHECK_SECS),
            continuity: ContinuityConfig::default(),
        }
    }
}

/// Settings of the harmony-chat extension (spec §7: the limits marked configurable).
#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)]
pub struct ChatConfig {
    /// Where encrypted attachment blobs are stored.
    pub storage_dir: PathBuf,
    /// Largest attachment (ciphertext) in bytes. Default 25 MiB.
    pub max_attachment_bytes: u64,
    /// How long an attachment upload may send nothing before it is given up. Default 30 s.
    pub upload_idle_timeout: Duration,
    /// Attachment storage per actor on this server in bytes (spec §5.11.1); 0 means no limit.
    /// Default 1 GiB.
    pub max_attachment_storage_bytes: u64,
    /// Public images all actors of one other server may keep here together; 0 means no limit.
    /// Default 2000.
    pub max_images_per_server: u64,
    /// Attachment storage all actors of one other server may use here together, in bytes; 0
    /// means no limit. Default 10 GiB.
    pub max_attachment_storage_per_server_bytes: u64,
    /// Members per community. Default 10 000.
    pub max_members: u32,
    /// Whether only local actors may create communities (spec §5.3).
    pub local_communities_only: bool,
    /// Whether accepting an invite without an account may start signup on this host (spec
    /// §10.1). The signup flow itself comes later. Default true.
    pub allow_invite_signups: bool,
    /// Whether `/invite/<code>` carries the community's name and picture for link preview cards.
    /// Default true.
    pub invite_previews: bool,
    /// Who may create communities on this server. An administrator can change it at runtime;
    /// that override is kept in the database and wins over this value.
    pub creation: CreationPolicy,
    /// DM requests (spec §3.3.1) one sender actor may post per hour. Default 30.
    pub dm_request_per_sender_hour: u32,
    /// DM requests per hour from one other server. Default 300.
    pub dm_request_per_server_hour: u32,
    /// Pending requests (inbox items) one actor keeps; further ones are dropped. Default 500.
    pub dm_requests_pending_max: u32,
    /// Days the audit log keeps its entries (spec §2.12). Default 90, at least 7.
    pub audit_retention_days: u32,
    /// Seconds between two pushes to one device for one channel (spec §2.21.4). Default 30.
    pub push_coalesce_secs: u64,
    /// Whether push endpoints may be plain `http` or name loopback and private addresses
    /// (spec §2.21.1). For development and tests only. Default false.
    pub push_allow_local_endpoints: bool,
    /// Whether the server implements harmony-voice (voice channels, its routes and gateway
    /// service). Default true.
    pub voice: bool,
}

/// Which of this server's own users may create communities.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LocalCreation {
    /// Every local user.
    #[default]
    Everyone,
    /// Only server administrators.
    Admins,
}

impl LocalCreation {
    /// The wire and configuration name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Everyone => "everyone",
            Self::Admins => "admins",
        }
    }

    /// Parses the wire and configuration name.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "everyone" => Some(Self::Everyone),
            "admins" => Some(Self::Admins),
            _ => None,
        }
    }
}

/// Which actors of other servers (on FSATs) may create communities here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ForeignCreation {
    /// Nobody from other servers.
    #[default]
    Nobody,
    /// Actors of every (allowed) server.
    Everyone,
    /// Actors of the servers on the allow list.
    Allowlist,
}

impl ForeignCreation {
    /// The wire and configuration name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nobody => "nobody",
            Self::Everyone => "everyone",
            Self::Allowlist => "allowlist",
        }
    }

    /// Parses the wire and configuration name.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "nobody" => Some(Self::Nobody),
            "everyone" => Some(Self::Everyone),
            "allowlist" => Some(Self::Allowlist),
            _ => None,
        }
    }
}

/// Who may create communities on this server (chat spec §3.1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CreationPolicy {
    /// This server's own users.
    pub local: LocalCreation,
    /// Actors of other servers.
    pub foreign: ForeignCreation,
    /// The domains `foreign = allowlist` admits, lowercase.
    pub foreign_allow: Vec<String>,
}

impl CreationPolicy {
    /// Whether an actor may create a community here. `admin` only matters for local actors;
    /// `domain` is the home domain of a foreign actor.
    #[must_use]
    pub fn permits(&self, local: bool, admin: bool, domain: &str) -> bool {
        if local {
            return self.local == LocalCreation::Everyone || admin;
        }
        match self.foreign {
            ForeignCreation::Nobody => false,
            ForeignCreation::Everyone => true,
            ForeignCreation::Allowlist => self.foreign_allow.iter().any(|d| {
                d.eq_ignore_ascii_case(domain)
                    || d.eq_ignore_ascii_case(harmony_core::fid::without_port(domain))
            }),
        }
    }
}

impl Default for ChatConfig {
    fn default() -> Self {
        Self {
            storage_dir: PathBuf::from("/var/lib/harmony/chat"),
            max_attachment_bytes: 25 * 1024 * 1024,
            upload_idle_timeout: Duration::from_secs(30),
            max_attachment_storage_bytes: 1024 * 1024 * 1024,
            max_images_per_server: 2000,
            max_attachment_storage_per_server_bytes: 10 * 1024 * 1024 * 1024,
            max_members: 10_000,
            local_communities_only: false,
            allow_invite_signups: true,
            invite_previews: true,
            creation: CreationPolicy::default(),
            dm_request_per_sender_hour: 30,
            dm_request_per_server_hour: 300,
            dm_requests_pending_max: 500,
            audit_retention_days: 90,
            push_coalesce_secs: 30,
            push_allow_local_endpoints: false,
            voice: true,
        }
    }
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
    /// Username of that administrator, lower-case. Without it, the local part of the email.
    pub admin_username: Option<String>,
    /// Display name of that administrator.
    pub admin_display_name: Option<String>,
    /// Whether a sign-in of an account without a passkey is held back until it has one.
    /// Default true.
    pub require_passkey: bool,
}

impl PocketIdConfig {
    /// Whether `issuer` is this Pocket ID.
    #[must_use]
    pub fn is_issuer(&self, issuer: &str) -> bool {
        self.public_url.trim_end_matches('/') == issuer.trim_end_matches('/')
    }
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
    downloads_dir: Option<String>,
    log_format: Option<String>,
    log_level: Option<String>,
    oidc_discovery_url: Option<String>,
    pocket_id_url: Option<String>,
    pocket_id_public_url: Option<String>,
    pocket_id_api_key: Option<String>,
    internal_url: Option<String>,
    admin_email: Option<String>,
    admin_username: Option<String>,
    admin_display_name: Option<String>,
    trusted_proxy_hops: Option<u64>,
    max_body_bytes: Option<u64>,
    request_timeout_secs: Option<u64>,
    database_connect_timeout_secs: Option<u64>,
    database_max_connections: Option<u32>,
    gateway_heartbeat_interval_secs: Option<u64>,
    gateway_resume_window_secs: Option<u64>,
    gateway_replay_buffer_events: Option<u64>,
    gateway_replay_buffer_bytes: Option<u64>,
    data_dir: Option<String>,
    server_key: Option<String>,
    server_key_file: Option<String>,
    server_cert_lifetime_days: Option<u64>,
    server_cert_renew_before_days: Option<u64>,
    actor_cert_lifetime_days: Option<u64>,
    cache_ttl_secs: Option<u64>,
    chat_storage_dir: Option<String>,
    chat_max_attachment_bytes: Option<u64>,
    chat_max_attachment_storage_bytes: Option<u64>,
    chat_max_images_per_server: Option<u64>,
    chat_max_attachment_storage_per_server_bytes: Option<u64>,
    chat_max_members: Option<u32>,
    chat_local_communities_only: Option<bool>,
    allow_invite_signups: Option<bool>,
    invite_previews: Option<bool>,
    require_passkey: Option<bool>,
    community_creation_local: Option<String>,
    community_creation_foreign: Option<String>,
    community_creation_foreign_allow: Option<Vec<String>>,
    federation_allow: Option<Vec<String>>,
    federation_block: Option<Vec<String>>,
    federation_ca_file: Option<String>,
    federation_allow_private_addresses: Option<bool>,
    federation_recheck_secs: Option<u64>,
    continuity_attempts: Option<u64>,
    continuity_attempt_gap_secs: Option<u64>,
    continuity_probe_secs: Option<u64>,
    migration_resign_window_secs: Option<u64>,
    migration_resign_interval_secs: Option<u64>,
    migration_resign_body_limit: Option<u64>,
    rawr_enabled: Option<bool>,
    rawr_max_bytes: Option<u64>,
    migration_import_max_bytes: Option<u64>,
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
        let value = self.whole_number(env, file, default);
        if value == 0 {
            self.problems.push(format!("{env} must be greater than 0"));
            return default;
        }
        value
    }

    /// An integer setting where 0 means something.
    fn whole_number(&mut self, env: &str, file: Option<u64>, default: u64) -> u64 {
        match (self.lookup)(env).filter(|v| !v.is_empty()) {
            Some(raw) => raw.parse::<u64>().unwrap_or_else(|_| {
                self.problems
                    .push(format!("{env} must be a whole number, got {raw:?}"));
                default
            }),
            None => file.unwrap_or(default),
        }
    }
}

impl Config {
    /// Says once at the start that a proxy in the environment is passed by: a proxy would
    /// resolve the names itself, past the check of addresses.
    pub fn warn_unused_proxy(&self) {
        let set = ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"]
            .iter()
            .any(|name| {
                [(*name).to_owned(), name.to_lowercase()]
                    .iter()
                    .any(|n| std::env::var_os(n).is_some_and(|v| !v.is_empty()))
            });
        let federation = !self.federation.allow_private_addresses;
        let push = !self.chat.push_allow_local_endpoints;
        if set && (federation || push) {
            tracing::warn!(
                federation,
                push,
                "a proxy is set in the environment and not used for these requests; \
                 HARMONY_FEDERATION_ALLOW_PRIVATE_ADDRESSES and \
                 HARMONY_CHAT_PUSH_ALLOW_LOCAL_ENDPOINTS bring it back, without the address check"
            );
        }
    }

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
        if harmony_core::fid::split_host(&domain).is_err() {
            self.problems.push(format!(
                "HARMONY_DOMAIN must be a bare domain name such as example.org, optionally with a port (example.org:8443), no scheme or path, got {domain:?}"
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

        let trusted_proxy_hops = self.whole_number(
            "HARMONY_TRUSTED_PROXY_HOPS",
            self.file.trusted_proxy_hops,
            1,
        );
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
        let replay_bytes = self.number(
            "HARMONY_GATEWAY_REPLAY_BUFFER_BYTES",
            self.file.gateway_replay_buffer_bytes,
            defaults.replay_buffer_bytes as u64,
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
            replay_buffer_bytes: usize::try_from(replay_bytes).unwrap_or(usize::MAX),
            trusted_proxy_hops: usize::try_from(trusted_proxy_hops).unwrap_or(usize::MAX),
            ..defaults
        };

        let identity = self.identity();
        let downloads_dir = self
            .text("HARMONY_DOWNLOADS_DIR", self.file.downloads_dir.as_ref())
            .map_or_else(|| identity.data_dir.join("downloads"), PathBuf::from);
        let chat = self.chat();
        let federation = self.federation();
        let migration = self.migration();
        let voice_media = self.voice_media(chat.voice);
        let voice_turn = self.voice_turn(chat.voice);

        Config {
            listen,
            domain,
            public_url,
            database_url: Secret(database_url),
            web_dir,
            downloads_dir,
            log_format,
            log_level,
            oidc_discovery_url,
            pocket_id,
            trusted_proxy_hops: usize::try_from(trusted_proxy_hops).unwrap_or(usize::MAX),
            max_body_bytes: usize::try_from(max_body_bytes).unwrap_or(usize::MAX),
            request_timeout: Duration::from_secs(request_timeout_secs),
            database_connect_timeout: Duration::from_secs(connect_timeout_secs),
            database_max_connections: u32::try_from(max_connections).unwrap_or(u32::MAX),
            gateway,
            identity,
            chat,
            federation,
            migration,
            voice_media,
            voice_turn,
        }
    }

    /// `HARMONY_VOICE_MEDIA` (default true), `HARMONY_VOICE_MEDIA_BIND` (default 0.0.0.0),
    /// `HARMONY_VOICE_MEDIA_PORT` (UDP and TCP, default 7882) and `HARMONY_VOICE_PUBLIC_IPS`
    /// (comma-separated addresses, or host names of them, to advertise; default the bind
    /// address, or the address of the default route).
    fn voice_media(&mut self, voice: bool) -> Option<crate::voice::MediaConfig> {
        let defaults = crate::voice::MediaConfig::default();
        let enabled = self.flag("HARMONY_VOICE_MEDIA", None, true);
        let bind = match self.text("HARMONY_VOICE_MEDIA_BIND", None) {
            None => defaults.bind,
            Some(raw) => raw.trim().parse().unwrap_or_else(|_| {
                self.problems.push(format!(
                    "HARMONY_VOICE_MEDIA_BIND must be an IP address, got {raw:?}"
                ));
                defaults.bind
            }),
        };
        let port = self.number("HARMONY_VOICE_MEDIA_PORT", None, u64::from(defaults.port));
        let port = u16::try_from(port).unwrap_or_else(|_| {
            self.problems.push(format!(
                "HARMONY_VOICE_MEDIA_PORT must be a port number, got {port}"
            ));
            defaults.port
        });
        let mut public = Vec::new();
        if let Some(raw) = self.text("HARMONY_VOICE_PUBLIC_IPS", None) {
            for part in raw.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                if let Ok(ip) = part.parse() {
                    public.push(crate::voice::PublicAddress::Ip(ip));
                } else if is_host_name(part) {
                    public.push(crate::voice::PublicAddress::Name(part.to_owned()));
                } else {
                    self.problems.push(format!(
                        "HARMONY_VOICE_PUBLIC_IPS must list IP addresses or host names, \
                         got {part:?}"
                    ));
                }
            }
        }
        (voice && enabled).then_some(crate::voice::MediaConfig {
            bind,
            port,
            public,
            ..defaults
        })
    }

    /// `HARMONY_VOICE_TURN_URLS` (comma-separated `turn:`/`turns:` URLs) with
    /// `HARMONY_VOICE_TURN_SECRET` (the TURN server's `static-auth-secret`) turn TURN on;
    /// `HARMONY_VOICE_TURN_TTL_SECS` (default 3600, at most 86400) is the credential lifetime.
    /// Either of the first two without the other is an error.
    fn voice_turn(&mut self, voice: bool) -> Option<crate::voice::TurnConfig> {
        let urls = self.text("HARMONY_VOICE_TURN_URLS", None);
        let secret = self.text("HARMONY_VOICE_TURN_SECRET", None);
        let ttl = self.number("HARMONY_VOICE_TURN_TTL_SECS", None, 3600);
        let max = crate::voice::turn::MAX_TTL.as_secs();
        if ttl == 0 || ttl > max {
            self.problems.push(format!(
                "HARMONY_VOICE_TURN_TTL_SECS must be between 1 and {max}, got {ttl}"
            ));
        }
        let (urls, secret) = match (urls, secret) {
            (None, None) => return None,
            (Some(urls), Some(secret)) => (urls, secret),
            _ => {
                self.problems.push(
                    "HARMONY_VOICE_TURN_URLS and HARMONY_VOICE_TURN_SECRET must be set together"
                        .to_owned(),
                );
                return None;
            }
        };
        let urls: Vec<String> = urls
            .split(',')
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .map(str::to_owned)
            .collect();
        if urls.is_empty()
            || urls
                .iter()
                .any(|u| !u.starts_with("turn:") && !u.starts_with("turns:"))
        {
            self.problems
                .push("HARMONY_VOICE_TURN_URLS must list turn: or turns: URLs".to_owned());
            return None;
        }
        voice.then(|| crate::voice::TurnConfig {
            urls,
            secret,
            ttl: Duration::from_secs(ttl.clamp(1, max)),
        })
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
            admin_username: self.admin_username(),
            admin_display_name: self.admin_display_name(),
            require_passkey: self.flag("HARMONY_REQUIRE_PASSKEY", self.file.require_passkey, true),
        })
    }

    /// The same rule as for a username given on the admin pages.
    fn admin_username(&mut self) -> Option<String> {
        let name = self.text("ADMIN_USERNAME", self.file.admin_username.as_ref())?;
        if !crate::admin::valid_username(&name) {
            self.problems.push(format!(
                "ADMIN_USERNAME must be {}, got {name:?}",
                crate::admin::USERNAME_RULE
            ));
        }
        Some(name.to_ascii_lowercase())
    }

    fn admin_display_name(&mut self) -> Option<String> {
        let name = self.text("ADMIN_DISPLAY_NAME", self.file.admin_display_name.as_ref())?;
        let name = name.trim();
        if name.chars().count() > crate::admin::MAX_NAME || name.chars().any(char::is_control) {
            self.problems.push(format!(
                "ADMIN_DISPLAY_NAME must be 1 to {} characters on one line",
                crate::admin::MAX_NAME
            ));
        }
        (!name.is_empty()).then(|| name.to_owned())
    }
}

/// Whether `name` can be looked up as a host: labels of letters, digits, `-` and `_`, with an
/// optional final dot. A last label of digits only is a mistyped IPv4 address.
fn is_host_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    name.len() <= 253
        && name.split('.').all(label)
        && name
            .rsplit('.')
            .next()
            .is_some_and(|l| !l.bytes().all(|b| b.is_ascii_digit()))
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

impl<F: Fn(&str) -> Option<String>> Reader<'_, F> {
    #[allow(clippy::too_many_lines)]
    fn chat(&mut self) -> ChatConfig {
        let defaults = ChatConfig::default();
        let storage_dir = self
            .text(
                "HARMONY_CHAT_STORAGE_DIR",
                self.file.chat_storage_dir.as_ref(),
            )
            .map_or(defaults.storage_dir, PathBuf::from);
        let max_attachment_bytes = self.number(
            "HARMONY_CHAT_MAX_ATTACHMENT_BYTES",
            self.file.chat_max_attachment_bytes,
            defaults.max_attachment_bytes,
        );
        let max_attachment_storage_bytes = self.whole_number(
            "HARMONY_CHAT_MAX_ATTACHMENT_STORAGE_BYTES",
            self.file.chat_max_attachment_storage_bytes,
            defaults.max_attachment_storage_bytes,
        );
        let max_images_per_server = self.whole_number(
            "HARMONY_CHAT_MAX_IMAGES_PER_SERVER",
            self.file.chat_max_images_per_server,
            defaults.max_images_per_server,
        );
        let max_attachment_storage_per_server_bytes = self.whole_number(
            "HARMONY_CHAT_MAX_ATTACHMENT_STORAGE_PER_SERVER_BYTES",
            self.file.chat_max_attachment_storage_per_server_bytes,
            defaults.max_attachment_storage_per_server_bytes,
        );
        let max_members = self.number(
            "HARMONY_CHAT_MAX_MEMBERS",
            self.file.chat_max_members.map(u64::from),
            u64::from(defaults.max_members),
        );
        let local_communities_only = self.flag(
            "HARMONY_CHAT_LOCAL_COMMUNITIES_ONLY",
            self.file.chat_local_communities_only,
            false,
        );
        let allow_invite_signups = self.flag(
            "HARMONY_ALLOW_INVITE_SIGNUPS",
            self.file.allow_invite_signups,
            true,
        );
        let invite_previews = self.flag("HARMONY_INVITE_PREVIEWS", self.file.invite_previews, true);
        let local = match self.text(
            "HARMONY_COMMUNITY_CREATION_LOCAL",
            self.file.community_creation_local.as_ref(),
        ) {
            None => LocalCreation::Everyone,
            Some(raw) => LocalCreation::parse(&raw).unwrap_or_else(|| {
                self.problems.push(format!(
                    "HARMONY_COMMUNITY_CREATION_LOCAL must be everyone or admins, got {raw:?}"
                ));
                LocalCreation::Everyone
            }),
        };
        let foreign = match self.text(
            "HARMONY_COMMUNITY_CREATION_FOREIGN",
            self.file.community_creation_foreign.as_ref(),
        ) {
            None => ForeignCreation::Nobody,
            Some(raw) => ForeignCreation::parse(&raw).unwrap_or_else(|| {
                self.problems.push(format!(
                    "HARMONY_COMMUNITY_CREATION_FOREIGN must be nobody, everyone or allowlist, got {raw:?}"
                ));
                ForeignCreation::Nobody
            }),
        };
        let foreign_allow = match self.text("HARMONY_COMMUNITY_CREATION_FOREIGN_ALLOW", None) {
            Some(raw) => raw
                .split(',')
                .map(|d| d.trim().to_ascii_lowercase())
                .filter(|d| !d.is_empty())
                .collect(),
            None => self
                .file
                .community_creation_foreign_allow
                .clone()
                .unwrap_or_default(),
        };
        // The older switch stays: with it, nobody from other servers creates communities.
        let foreign = if local_communities_only {
            ForeignCreation::Nobody
        } else {
            foreign
        };
        let creation = CreationPolicy {
            local,
            foreign,
            foreign_allow,
        };
        let dm_request_per_sender_hour = self.number(
            "HARMONY_CHAT_DM_REQUESTS_PER_SENDER_HOUR",
            None,
            u64::from(defaults.dm_request_per_sender_hour),
        );
        let dm_request_per_server_hour = self.number(
            "HARMONY_CHAT_DM_REQUESTS_PER_SERVER_HOUR",
            None,
            u64::from(defaults.dm_request_per_server_hour),
        );
        let dm_requests_pending_max = self.number(
            "HARMONY_CHAT_DM_REQUESTS_PENDING_MAX",
            None,
            u64::from(defaults.dm_requests_pending_max),
        );
        let mut audit_retention_days = u32::try_from(self.number(
            "HARMONY_CHAT_AUDIT_RETENTION_DAYS",
            None,
            u64::from(defaults.audit_retention_days),
        ))
        .unwrap_or(u32::MAX);
        if audit_retention_days < 7 {
            self.problems
                .push("HARMONY_CHAT_AUDIT_RETENTION_DAYS must be at least 7".to_owned());
            audit_retention_days = defaults.audit_retention_days;
        }
        let push_coalesce_secs = self.number(
            "HARMONY_CHAT_PUSH_COALESCE_SECS",
            None,
            defaults.push_coalesce_secs,
        );
        let push_allow_local_endpoints = self.flag(
            "HARMONY_CHAT_PUSH_ALLOW_LOCAL_ENDPOINTS",
            None,
            defaults.push_allow_local_endpoints,
        );
        let voice = self.flag("HARMONY_VOICE", None, defaults.voice);
        ChatConfig {
            storage_dir,
            max_attachment_bytes,
            upload_idle_timeout: defaults.upload_idle_timeout,
            max_attachment_storage_bytes,
            max_images_per_server,
            max_attachment_storage_per_server_bytes,
            max_members: u32::try_from(max_members).unwrap_or(u32::MAX),
            local_communities_only,
            allow_invite_signups,
            invite_previews,
            creation,
            dm_request_per_sender_hour: u32::try_from(dm_request_per_sender_hour)
                .unwrap_or(u32::MAX),
            dm_request_per_server_hour: u32::try_from(dm_request_per_server_hour)
                .unwrap_or(u32::MAX),
            dm_requests_pending_max: u32::try_from(dm_requests_pending_max).unwrap_or(u32::MAX),
            audit_retention_days,
            push_coalesce_secs,
            push_allow_local_endpoints,
            voice,
        }
    }

    /// A true/false setting.
    fn flag(&mut self, env: &str, file: Option<bool>, default: bool) -> bool {
        match self.text(env, None).as_deref() {
            None => file.unwrap_or(default),
            Some("true" | "1") => true,
            Some("false" | "0") => false,
            Some(other) => {
                self.problems
                    .push(format!("{env} must be true or false, got {other:?}"));
                default
            }
        }
    }
}

impl<F: Fn(&str) -> Option<String>> Reader<'_, F> {
    fn migration(&mut self) -> MigrationConfig {
        let d = MigrationConfig::default();
        let window = self.number(
            "HARMONY_MIGRATION_RESIGN_WINDOW_SECS",
            self.file.migration_resign_window_secs,
            d.resign_window.as_secs(),
        );
        // Zero is meaningful for these two ("no limit"), which `number` refuses.
        let zero_ok = |this: &mut Self, env: &str, file: Option<u64>, default: u64| -> u64 {
            match (this.lookup)(env).filter(|v| !v.is_empty()) {
                Some(raw) => raw.parse().unwrap_or_else(|_| {
                    this.problems
                        .push(format!("{env} must be a whole number, got {raw:?}"));
                    default
                }),
                None => file.unwrap_or(default),
            }
        };
        let interval = zero_ok(
            self,
            "HARMONY_MIGRATION_RESIGN_INTERVAL_SECS",
            self.file.migration_resign_interval_secs,
            0,
        );
        if interval > u64::from(u16::MAX) {
            self.problems.push(format!(
                "HARMONY_MIGRATION_RESIGN_INTERVAL_SECS must be at most {} (a 16-bit number, core §12.4.2.2)",
                u16::MAX
            ));
        }
        let body_limit = zero_ok(
            self,
            "HARMONY_MIGRATION_RESIGN_BODY_LIMIT",
            self.file.migration_resign_body_limit,
            d.resign_body_limit as u64,
        );
        let rawr_max = self.number(
            "HARMONY_RAWR_MAX_BYTES",
            self.file.rawr_max_bytes,
            d.rawr_max_bytes as u64,
        );
        let import_max = self.number(
            "HARMONY_MIGRATION_IMPORT_MAX_BYTES",
            self.file.migration_import_max_bytes,
            d.import_max_bytes as u64,
        );
        MigrationConfig {
            resign_window: Duration::from_secs(window),
            resign_interval_secs: u16::try_from(interval).unwrap_or(u16::MAX),
            resign_body_limit: usize::try_from(body_limit).unwrap_or(usize::MAX),
            resign_page: d.resign_page,
            rawr_enabled: self.flag("HARMONY_RAWR_ENABLED", self.file.rawr_enabled, true),
            rawr_max_bytes: usize::try_from(rawr_max).unwrap_or(usize::MAX),
            import_max_bytes: usize::try_from(import_max).unwrap_or(usize::MAX),
        }
    }

    fn federation(&mut self) -> FederationConfig {
        let allow = self.domain_list(
            "HARMONY_FEDERATION_ALLOW",
            self.file.federation_allow.clone(),
        );
        let block = self.domain_list(
            "HARMONY_FEDERATION_BLOCK",
            self.file.federation_block.clone(),
        );
        let ca_file = self
            .text(
                "HARMONY_FEDERATION_CA_FILE",
                self.file.federation_ca_file.as_ref(),
            )
            .map(PathBuf::from);
        let allow_private_addresses = self.flag(
            "HARMONY_FEDERATION_ALLOW_PRIVATE_ADDRESSES",
            self.file.federation_allow_private_addresses,
            false,
        );
        let recheck = self.number(
            "HARMONY_FEDERATION_RECHECK_SECS",
            self.file.federation_recheck_secs,
            DEFAULT_FEDERATION_RECHECK_SECS,
        );
        if recheck > MAX_FEDERATION_RECHECK_SECS {
            self.problems.push(format!(
                "HARMONY_FEDERATION_RECHECK_SECS must be at most {MAX_FEDERATION_RECHECK_SECS} (24 hours)"
            ));
        }
        FederationConfig {
            allow,
            block,
            ca_file,
            allow_private_addresses,
            recheck_interval: Duration::from_secs(recheck),
            continuity: self.continuity(),
        }
    }

    fn continuity(&mut self) -> ContinuityConfig {
        let defaults = ContinuityConfig::default();
        let attempts = self.number(
            "HARMONY_CONTINUITY_ATTEMPTS",
            self.file.continuity_attempts,
            u64::from(defaults.attempts),
        );
        // A gap of 0 is allowed: every failed request then counts (tests, very small setups).
        let gap =
            match (self.lookup)("HARMONY_CONTINUITY_ATTEMPT_GAP_SECS").filter(|v| !v.is_empty()) {
                Some(raw) => raw.parse::<u64>().unwrap_or_else(|_| {
                    self.problems.push(format!(
                        "HARMONY_CONTINUITY_ATTEMPT_GAP_SECS must be a whole number, got {raw:?}"
                    ));
                    defaults.attempt_gap.as_secs()
                }),
                None => self
                    .file
                    .continuity_attempt_gap_secs
                    .unwrap_or(defaults.attempt_gap.as_secs()),
            };
        let probe = self.number(
            "HARMONY_CONTINUITY_PROBE_SECS",
            self.file.continuity_probe_secs,
            defaults.probe_interval.as_secs(),
        );
        ContinuityConfig {
            attempts: u32::try_from(attempts).unwrap_or(u32::MAX),
            attempt_gap: Duration::from_secs(gap),
            probe_interval: Duration::from_secs(probe),
        }
    }

    /// A comma-separated list of domain names (env) or an array (file), lowercased.
    fn domain_list(&mut self, env: &str, file: Option<Vec<String>>) -> Vec<String> {
        let raw: Vec<String> = match (self.lookup)(env).filter(|v| !v.is_empty()) {
            Some(text) => text.split(',').map(str::to_owned).collect(),
            None => file.unwrap_or_default(),
        };
        let mut out = Vec::new();
        for item in raw {
            let domain = item.trim().to_ascii_lowercase();
            if domain.is_empty() {
                continue;
            }
            if harmony_core::fid::split_host(&domain).is_ok() {
                out.push(domain);
            } else {
                self.problems
                    .push(format!("{env} has an invalid domain name: {item:?}"));
            }
        }
        out
    }
}
