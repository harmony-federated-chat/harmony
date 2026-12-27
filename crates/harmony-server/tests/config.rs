// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::{collections::HashMap, time::Duration};

use harmony_server::voice::PublicAddress;
use harmony_server::{Config, LogFormat};

fn load(file: Option<&str>, vars: &[(&str, &str)]) -> Result<Config, String> {
    let map: HashMap<String, String> = vars
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    Config::from_sources(file, |name| map.get(name).cloned()).map_err(|err| err.to_string())
}

const DB: (&str, &str) = ("HARMONY_DATABASE_URL", "postgres://u:hunter2@db:5432/h");

#[test]
fn defaults_apply_when_only_the_database_is_set() {
    let config = load(None, &[DB]).unwrap();
    assert_eq!(config.listen.to_string(), "0.0.0.0:8080");
    assert_eq!(config.domain, "localhost");
    assert_eq!(config.public_url, "https://localhost");
    assert_eq!(config.web_dir.to_str(), Some("/usr/share/harmony/web"));
    assert_eq!(config.log_format, LogFormat::Text);
    assert_eq!(config.log_level, "info");
    assert_eq!(config.oidc_discovery_url, None);
    assert_eq!(config.max_body_bytes, 1024 * 1024);
    assert_eq!(config.request_timeout, Duration::from_secs(30));
    assert_eq!(config.database_connect_timeout, Duration::from_secs(60));
    assert_eq!(config.database_max_connections, 10);
}

#[test]
fn database_url_is_required() {
    let err = load(None, &[]).unwrap_err();
    assert!(err.contains("HARMONY_DATABASE_URL"), "{err}");
}

#[test]
fn legacy_env_names_still_work() {
    let config = load(
        None,
        &[
            DB,
            ("HARMONY_LISTEN", "127.0.0.1:9"),
            ("HARMONY_WEB_DIR", "/w"),
        ],
    )
    .unwrap();
    assert_eq!(config.listen.to_string(), "127.0.0.1:9");
    assert_eq!(config.web_dir.to_str(), Some("/w"));
}

#[test]
fn ipv6_listen_address_is_accepted() {
    let config = load(None, &[DB, ("HARMONY_LISTEN", "[::]:8080")]).unwrap();
    assert!(config.listen.is_ipv6());
}

#[test]
fn public_url_defaults_from_domain_and_is_normalized() {
    let config = load(None, &[DB, ("HARMONY_DOMAIN", "chat.example.org")]).unwrap();
    assert_eq!(config.public_url, "https://chat.example.org");
    let config = load(
        None,
        &[DB, ("HARMONY_PUBLIC_URL", "https://h.example.org:8443/")],
    )
    .unwrap();
    assert_eq!(config.public_url, "https://h.example.org:8443");
}

#[test]
fn a_domain_with_a_port_is_kept_and_gives_the_public_url() {
    let config = load(None, &[DB, ("HARMONY_DOMAIN", "a.localhost:8443")]).unwrap();
    assert_eq!(config.domain, "a.localhost:8443");
    assert_eq!(config.public_url, "https://a.localhost:8443");
    for bad in [
        "a.localhost:",
        "a.localhost:0",
        "a.localhost:70000",
        "a.localhost:80:80",
        "https://a.localhost",
    ] {
        assert!(
            load(None, &[DB, ("HARMONY_DOMAIN", bad)]).is_err(),
            "{bad:?}"
        );
    }
}

#[test]
fn toml_file_is_used_and_env_overrides_it() {
    let file = r#"
        database_url = "postgres://u:p@filedb/h"
        domain = "file.example.org"
        log_format = "json"
        max_body_bytes = 2048
    "#;
    let config = load(Some(file), &[("HARMONY_DOMAIN", "env.example.org")]).unwrap();
    assert_eq!(config.database_url.expose(), "postgres://u:p@filedb/h");
    assert_eq!(config.domain, "env.example.org");
    assert_eq!(config.log_format, LogFormat::Json);
    assert_eq!(config.max_body_bytes, 2048);
}

#[test]
fn unknown_toml_keys_are_rejected() {
    let err = load(Some("databse_url = 'x'"), &[DB]).unwrap_err();
    assert!(err.contains("databse_url"), "{err}");
}

#[test]
fn invalid_toml_is_reported() {
    let err = load(Some("this is not toml"), &[DB]).unwrap_err();
    assert!(err.to_lowercase().contains("config file"), "{err}");
}

#[test]
fn all_problems_are_reported_together() {
    let err = load(
        None,
        &[
            ("HARMONY_DATABASE_URL", "mysql://x"),
            ("HARMONY_LISTEN", "nope"),
            ("HARMONY_DOMAIN", "https://bad/"),
            ("HARMONY_LOG_FORMAT", "yaml"),
            ("HARMONY_MAX_BODY_BYTES", "0"),
            ("HARMONY_REQUEST_TIMEOUT_SECS", "soon"),
            ("HARMONY_PUBLIC_URL", "ftp://x"),
            ("HARMONY_OIDC_DISCOVERY_URL", "not a url"),
        ],
    )
    .unwrap_err();
    for needle in [
        "HARMONY_DATABASE_URL",
        "HARMONY_LISTEN",
        "HARMONY_DOMAIN",
        "HARMONY_LOG_FORMAT",
        "HARMONY_MAX_BODY_BYTES",
        "HARMONY_REQUEST_TIMEOUT_SECS",
        "HARMONY_PUBLIC_URL",
        "HARMONY_OIDC_DISCOVERY_URL",
    ] {
        assert!(err.contains(needle), "missing {needle} in: {err}");
    }
}

#[test]
fn invalid_log_level_is_rejected() {
    let err = load(None, &[DB, ("HARMONY_LOG_LEVEL", "info,[bad")]).unwrap_err();
    assert!(err.contains("HARMONY_LOG_LEVEL"), "{err}");
}

#[test]
fn secrets_never_appear_in_debug_or_error_output() {
    let config = load(None, &[DB]).unwrap();
    assert!(!format!("{config:?}").contains("hunter2"));
    let err = load(None, &[("HARMONY_DATABASE_URL", "mysql://u:hunter2@db/x")]).unwrap_err();
    assert!(!err.contains("hunter2"), "{err}");
}

#[test]
fn gateway_settings_have_defaults_and_can_be_overridden() {
    let config = load(None, &[DB]).unwrap();
    assert_eq!(config.gateway.heartbeat_interval, Duration::from_secs(45));
    assert_eq!(config.gateway.resume_window, Duration::from_secs(120));
    assert_eq!(config.gateway.replay_buffer_events, 1024);

    let config = load(
        Some("gateway_resume_window_secs = 60"),
        &[
            DB,
            ("HARMONY_GATEWAY_HEARTBEAT_INTERVAL_SECS", "30"),
            ("HARMONY_GATEWAY_REPLAY_BUFFER_EVENTS", "50"),
        ],
    )
    .unwrap();
    assert_eq!(config.gateway.heartbeat_interval, Duration::from_secs(30));
    assert_eq!(config.gateway.resume_window, Duration::from_secs(60));
    assert_eq!(config.gateway.replay_buffer_events, 50);

    let err = load(None, &[DB, ("HARMONY_GATEWAY_RESUME_WINDOW_SECS", "0")]).unwrap_err();
    assert!(err.contains("HARMONY_GATEWAY_RESUME_WINDOW_SECS"), "{err}");
}

#[test]
fn pocket_id_is_optional() {
    assert!(load(None, &[DB]).unwrap().pocket_id.is_none());
}

#[test]
fn pocket_id_settings_are_read_and_the_key_stays_secret() {
    let config = load(
        None,
        &[
            DB,
            ("HARMONY_POCKET_ID_URL", "http://pocket-id:1411"),
            ("HARMONY_POCKET_ID_API_KEY", "key-123"),
            ("ADMIN_EMAIL", "a@example.org"),
        ],
    )
    .unwrap();
    let pid = config.pocket_id.as_ref().unwrap();
    assert_eq!(pid.url, "http://pocket-id:1411");
    assert_eq!(pid.public_url, "http://pocket-id:1411");
    assert_eq!(pid.harmony_internal_url, "http://harmony:8080");
    assert_eq!(pid.admin_email.as_deref(), Some("a@example.org"));
    assert_eq!(pid.api_key.expose(), "key-123");
    assert!(!format!("{config:?}").contains("key-123"));
}

const POCKET: [(&str, &str); 2] = [
    ("HARMONY_POCKET_ID_URL", "http://pocket-id:1411"),
    ("HARMONY_POCKET_ID_API_KEY", "key-123"),
];

#[test]
fn the_administrators_names_are_optional_settings() {
    let none = load(None, &[DB, POCKET[0], POCKET[1]]).unwrap();
    let pid = none.pocket_id.unwrap();
    assert_eq!((pid.admin_username, pid.admin_display_name), (None, None));

    let env = [
        DB,
        POCKET[0],
        POCKET[1],
        ("ADMIN_USERNAME", "Kim.L"),
        ("ADMIN_DISPLAY_NAME", " Kim Larsen "),
    ];
    let pid = load(None, &env).unwrap().pocket_id.unwrap();
    assert_eq!(pid.admin_username.as_deref(), Some("kim.l"));
    assert_eq!(pid.admin_display_name.as_deref(), Some("Kim Larsen"));

    let file = "admin_username = \"kim\"\nadmin_display_name = \"Kim\"";
    let pid = load(Some(file), &[DB, POCKET[0], POCKET[1]])
        .unwrap()
        .pocket_id
        .unwrap();
    assert_eq!(pid.admin_username.as_deref(), Some("kim"));
    assert_eq!(pid.admin_display_name.as_deref(), Some("Kim"));
}

#[test]
fn an_invalid_administrator_name_stops_the_start() {
    let long_name = "x".repeat(65);
    let long_user = "x".repeat(33);
    for (setting, value) in [
        ("ADMIN_USERNAME", "kim@example.org"),
        ("ADMIN_USERNAME", "kim larsen"),
        ("ADMIN_USERNAME", ".kim"),
        ("ADMIN_USERNAME", "kim+x"),
        ("ADMIN_USERNAME", "kåre"),
        ("ADMIN_USERNAME", long_user.as_str()),
        ("ADMIN_DISPLAY_NAME", long_name.as_str()),
        ("ADMIN_DISPLAY_NAME", "Kim\nLarsen"),
    ] {
        let err = load(None, &[DB, POCKET[0], POCKET[1], (setting, value)]).unwrap_err();
        assert!(err.contains(setting), "{value:?}: {err}");
    }
}

#[test]
fn pocket_id_url_without_api_key_is_rejected() {
    let err = load(
        None,
        &[DB, ("HARMONY_POCKET_ID_URL", "http://pocket-id:1411")],
    )
    .unwrap_err();
    assert!(err.contains("HARMONY_POCKET_ID_API_KEY"), "{err}");
}

#[test]
fn identity_defaults_keep_the_key_in_the_data_dir() {
    let identity = load(None, &[DB]).unwrap().identity;
    assert_eq!(identity.data_dir.to_str(), Some("/var/lib/harmony"));
    assert_eq!(
        identity.key_file.to_str(),
        Some("/var/lib/harmony/server-key.pem")
    );
    assert!(identity.key.is_none());
    assert_eq!(identity.actor_cert_lifetime, Duration::from_hours(720));
    assert_eq!(identity.cache_ttl, Duration::from_secs(3600));
    assert!(identity.server_cert_renew_before < identity.server_cert_lifetime);

    let moved = load(None, &[DB, ("HARMONY_DATA_DIR", "/data")])
        .unwrap()
        .identity;
    assert_eq!(moved.key_file.to_str(), Some("/data/server-key.pem"));
    let explicit = load(None, &[DB, ("HARMONY_SERVER_KEY_FILE", "/run/secrets/key")])
        .unwrap()
        .identity;
    assert_eq!(explicit.key_file.to_str(), Some("/run/secrets/key"));
}

#[test]
fn the_server_key_is_a_secret_and_never_printed() {
    let config = load(None, &[DB, ("HARMONY_SERVER_KEY", "super-secret-pem")]).unwrap();
    assert_eq!(
        config.identity.key.as_ref().unwrap().expose(),
        "super-secret-pem"
    );
    assert!(!format!("{config:?}").contains("super-secret-pem"));
}

#[test]
fn certificate_lifetimes_are_checked() {
    let err = load(
        None,
        &[
            DB,
            ("HARMONY_SERVER_CERT_LIFETIME_DAYS", "30"),
            ("HARMONY_SERVER_CERT_RENEW_BEFORE_DAYS", "30"),
            ("HARMONY_CACHE_TTL_SECS", "86400"),
        ],
    )
    .unwrap_err();
    assert!(err.contains("RENEW_BEFORE_DAYS"), "{err}");
    assert!(err.contains("HARMONY_CACHE_TTL_SECS"), "{err}");
}

// ---- federation ----

#[test]
fn federation_defaults_to_open() {
    let config = load(None, &[DB]).unwrap();
    assert_eq!(config.federation.allow, Vec::<String>::new());
    assert_eq!(config.federation.block, Vec::<String>::new());
    assert_eq!(config.federation.ca_file, None);
    assert_eq!(config.federation.recheck_interval, Duration::from_hours(6));
}

#[test]
fn federation_lists_are_comma_separated_lowercase_domains() {
    let config = load(
        None,
        &[
            DB,
            (
                "HARMONY_FEDERATION_ALLOW",
                " A.Example.org, b.example.org ,",
            ),
            ("HARMONY_FEDERATION_BLOCK", "evil.example"),
            ("HARMONY_FEDERATION_CA_FILE", "/etc/harmony/ca.pem"),
            ("HARMONY_FEDERATION_RECHECK_SECS", "600"),
        ],
    )
    .unwrap();
    assert_eq!(config.federation.allow, ["a.example.org", "b.example.org"]);
    assert_eq!(config.federation.block, ["evil.example"]);
    assert_eq!(
        config
            .federation
            .ca_file
            .as_deref()
            .and_then(|p| p.to_str()),
        Some("/etc/harmony/ca.pem")
    );
    assert_eq!(config.federation.recheck_interval, Duration::from_secs(600));
}

#[test]
fn federation_lists_can_come_from_the_file() {
    let file = "federation_allow = [\"x.example\"]\nfederation_block = [\"y.example\"]\n";
    let config = load(Some(file), &[DB]).unwrap();
    assert_eq!(config.federation.allow, ["x.example"]);
    assert_eq!(config.federation.block, ["y.example"]);
}

#[test]
fn federation_rejects_bad_domains_and_a_recheck_beyond_24_hours() {
    let err = load(
        None,
        &[
            DB,
            ("HARMONY_FEDERATION_BLOCK", "not a domain"),
            ("HARMONY_FEDERATION_RECHECK_SECS", "90000"),
        ],
    )
    .unwrap_err();
    assert!(err.contains("HARMONY_FEDERATION_BLOCK"), "{err}");
    assert!(err.contains("HARMONY_FEDERATION_RECHECK_SECS"), "{err}");
}

#[test]
fn community_creation_is_open_to_locals_and_closed_to_foreigners_by_default() {
    use harmony_server::config::{ForeignCreation, LocalCreation};
    let policy = load(None, &[DB]).unwrap().chat.creation;
    assert_eq!(policy.local, LocalCreation::Everyone);
    assert_eq!(policy.foreign, ForeignCreation::Nobody);
    assert_eq!(policy.foreign_allow, Vec::<String>::new());
    let config = load(
        None,
        &[
            DB,
            ("HARMONY_COMMUNITY_CREATION_LOCAL", "admins"),
            ("HARMONY_COMMUNITY_CREATION_FOREIGN", "allowlist"),
            (
                "HARMONY_COMMUNITY_CREATION_FOREIGN_ALLOW",
                "B.example, c.example ,",
            ),
        ],
    )
    .unwrap();
    assert_eq!(config.chat.creation.local, LocalCreation::Admins);
    assert_eq!(config.chat.creation.foreign, ForeignCreation::Allowlist);
    assert_eq!(
        config.chat.creation.foreign_allow,
        ["b.example", "c.example"]
    );
    for name in [
        "HARMONY_COMMUNITY_CREATION_LOCAL",
        "HARMONY_COMMUNITY_CREATION_FOREIGN",
    ] {
        let err = load(None, &[DB, (name, "nobody-ish")]).unwrap_err();
        assert!(err.contains(name), "{err}");
    }
}

#[test]
fn the_policy_decides_per_actor() {
    use harmony_server::config::{CreationPolicy, ForeignCreation, LocalCreation};
    let mut p = CreationPolicy::default();
    assert!(p.permits(true, false, "a.example"));
    assert!(!p.permits(false, false, "b.example"), "foreigners: nobody");
    p.local = LocalCreation::Admins;
    assert!(!p.permits(true, false, "a.example"));
    assert!(p.permits(true, true, "a.example"));
    assert!(
        !p.permits(false, true, "b.example"),
        "a foreign admin is no admin here"
    );
    p.foreign = ForeignCreation::Allowlist;
    p.foreign_allow = vec!["b.example".into()];
    assert!(p.permits(false, false, "B.example"));
    assert!(!p.permits(false, false, "c.example"));
    p.foreign = ForeignCreation::Everyone;
    assert!(p.permits(false, false, "c.example"));
}

#[test]
fn continuity_defaults_follow_the_spec_and_can_be_tuned() {
    let c = load(None, &[DB]).unwrap().federation.continuity;
    assert_eq!(c.attempts, 3);
    assert_eq!(c.attempt_gap.as_secs(), 60);
    assert_eq!(c.probe_interval.as_secs(), 300);
    let c = load(
        None,
        &[
            DB,
            ("HARMONY_CONTINUITY_ATTEMPTS", "5"),
            ("HARMONY_CONTINUITY_ATTEMPT_GAP_SECS", "0"),
            ("HARMONY_CONTINUITY_PROBE_SECS", "30"),
        ],
    )
    .unwrap()
    .federation
    .continuity;
    assert_eq!(
        (
            c.attempts,
            c.attempt_gap.as_secs(),
            c.probe_interval.as_secs()
        ),
        (5, 0, 30)
    );
    let err = load(None, &[DB, ("HARMONY_CONTINUITY_ATTEMPTS", "0")]).unwrap_err();
    assert!(err.contains("HARMONY_CONTINUITY_ATTEMPTS"), "{err}");
}

#[test]
fn voice_media_defaults_and_settings() {
    let db = DB;
    let config = load(None, &[db]).unwrap();
    let media = config.voice_media.expect("on by default");
    assert_eq!(media.port, 7882);
    assert!(media.bind.is_unspecified());
    assert_eq!(media.public, Vec::new());

    let config = load(
        None,
        &[
            db,
            ("HARMONY_VOICE_MEDIA_PORT", "40000"),
            ("HARMONY_VOICE_MEDIA_BIND", "127.0.0.1"),
            ("HARMONY_VOICE_PUBLIC_IPS", "203.0.113.7, 2001:db8::7"),
        ],
    )
    .unwrap();
    let media = config.voice_media.unwrap();
    assert_eq!(media.port, 40000);
    assert_eq!(media.bind.to_string(), "127.0.0.1");
    assert_eq!(media.public, [ip("203.0.113.7"), ip("2001:db8::7")]);

    // Off with HARMONY_VOICE_MEDIA=false, and with voice itself off.
    assert!(
        load(None, &[db, ("HARMONY_VOICE_MEDIA", "false")])
            .unwrap()
            .voice_media
            .is_none()
    );
    assert!(
        load(None, &[db, ("HARMONY_VOICE", "false")])
            .unwrap()
            .voice_media
            .is_none()
    );

    let err = load(
        None,
        &[
            db,
            ("HARMONY_VOICE_PUBLIC_IPS", "http://example.org"),
            ("HARMONY_VOICE_MEDIA_BIND", "x"),
        ],
    )
    .unwrap_err();
    assert!(err.contains("HARMONY_VOICE_PUBLIC_IPS"), "{err}");
    assert!(err.contains("HARMONY_VOICE_MEDIA_BIND"), "{err}");
}

fn ip(text: &str) -> PublicAddress {
    PublicAddress::Ip(text.parse().unwrap())
}

#[test]
fn voice_public_addresses_may_be_names() {
    let load_public = |value: &str| load(None, &[DB, ("HARMONY_VOICE_PUBLIC_IPS", value)]);
    let name = |n: &str| PublicAddress::Name(n.to_owned());
    let config =
        load_public("community.takset.net, 203.0.113.7,localhost,a-1.example.ORG.").unwrap();
    assert_eq!(
        config.voice_media.unwrap().public,
        [
            name("community.takset.net"),
            ip("203.0.113.7"),
            name("localhost"),
            name("a-1.example.ORG."),
        ]
    );
    for bad in [
        "http://example.org",
        "example.org:7882",
        "example..org",
        ".example.org",
        "-a.example.org",
        "two words",
        "999.1.1.1",
        "10.0.0",
        "[2001:db8::7]",
    ] {
        let err = load_public(bad).unwrap_err();
        assert!(err.contains("HARMONY_VOICE_PUBLIC_IPS"), "{bad}: {err}");
        assert!(err.contains(bad), "{bad}: {err}");
    }
}

#[test]
fn voice_turn_is_off_by_default_and_configured_by_env() {
    assert!(load(None, &[DB]).unwrap().voice_turn.is_none());
    let config = load(
        None,
        &[
            DB,
            (
                "HARMONY_VOICE_TURN_URLS",
                "turn:t.example.org:3478?transport=udp, turns:t.example.org:5349?transport=tcp",
            ),
            ("HARMONY_VOICE_TURN_SECRET", "s3cret"),
        ],
    )
    .unwrap();
    let turn = config.voice_turn.unwrap();
    assert_eq!(turn.urls.len(), 2);
    assert_eq!(turn.secret, "s3cret");
    assert_eq!(turn.ttl, Duration::from_secs(3600));

    let config = load(
        None,
        &[
            DB,
            ("HARMONY_VOICE_TURN_URLS", "turn:t:3478"),
            ("HARMONY_VOICE_TURN_SECRET", "x"),
            ("HARMONY_VOICE_TURN_TTL_SECS", "600"),
        ],
    )
    .unwrap();
    assert_eq!(config.voice_turn.unwrap().ttl, Duration::from_secs(600));

    for bad in [
        vec![("HARMONY_VOICE_TURN_URLS", "turn:t:3478")],
        vec![("HARMONY_VOICE_TURN_SECRET", "x")],
        vec![
            ("HARMONY_VOICE_TURN_URLS", "http://t"),
            ("HARMONY_VOICE_TURN_SECRET", "x"),
        ],
        vec![
            ("HARMONY_VOICE_TURN_URLS", "turn:t"),
            ("HARMONY_VOICE_TURN_SECRET", "x"),
            ("HARMONY_VOICE_TURN_TTL_SECS", "100000"),
        ],
    ] {
        let mut vars = vec![DB];
        vars.extend(bad);
        let err = load(None, &vars).unwrap_err();
        assert!(err.contains("HARMONY_VOICE_TURN"), "{err}");
    }
}
