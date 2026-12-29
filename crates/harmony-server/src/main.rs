// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::{env, process::ExitCode, sync::Arc};

use harmony_server::{AppState, Config, identity, idp::pocket_id};
use tokio::{net::TcpListener, signal};

/// How long to wait for Pocket ID to come up.
const IDP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);
#[tokio::main]
async fn main() -> ExitCode {
    let result = match env::args().nth(1).as_deref() {
        None => run().await,
        // The health check needs only the listen address, not a full config.
        Some("healthcheck") => {
            harmony_server::healthcheck(&harmony_server::config::listen_from_env()).await
        }
        Some(other) => Err(format!("unknown command {other:?} (expected: healthcheck)")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            // Logging may not be initialised yet (e.g. a configuration error).
            eprintln!("harmony-server: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let config = Config::load().map_err(|err| err.to_string())?;
    harmony_server::telemetry::init(&config);
    harmony_server::tls::install_crypto_provider();
    if let Err(err) = harmony_server::federation::HttpPeers::new(&config.federation) {
        return Err(format!("federation: {err}"));
    }

    let pool = harmony_server::db::connect(
        config.database_url.expose(),
        config.database_connect_timeout,
        config.database_max_connections,
    )
    .await
    .map_err(|err| format!("database: {err}"))?;
    harmony_server::db::migrate(&pool)
        .await
        .map_err(|err| format!("migrations: {err}"))?;

    let identity =
        harmony_server::identity::ServerIdentity::load(&config, &pool, identity::now_secs())
            .await
            .map_err(|err| err.to_string())?;

    start_idp_bootstrap(&config, &pool);

    if config.oidc_discovery_url.is_none() {
        tracing::warn!(
            "HARMONY_OIDC_DISCOVERY_URL is not set; /.well-known/polyproto-core answers 503"
        );
    }

    config.warn_unused_proxy();
    let listener = TcpListener::bind(config.listen)
        .await
        .map_err(|err| format!("bind {}: {err}", config.listen))?;
    tracing::info!(
        version = harmony_server::version(),
        listen = %listener.local_addr().map_err(|err| err.to_string())?,
        domain = %config.domain,
        public_url = %config.public_url,
        "harmony-server listening"
    );
    // The voice media server (harmony-voice §4): one UDP and one TCP port for every room.
    let voice_sfu = match config.voice_media.clone() {
        Some(media) => {
            let sfu = harmony_server::voice::MediaSfu::start(media.clone())
                .await
                .map_err(|err| format!("voice media on {}:{}: {err}", media.bind, media.port))?;
            tracing::info!(
                udp = %sfu.udp_addr(),
                tcp = %sfu.tcp_addr(),
                public = ?sfu.public_ips(),
                "voice media server listening"
            );
            Some(sfu)
        }
        None => None,
    };
    let mut state = AppState::new(config, pool.clone()).with_identity(Arc::clone(&identity));
    if let Some(sfu) = voice_sfu {
        state = state.with_voice_sfu(sfu);
    }
    // Before anything is served. What a block ends is ended again, in case the server stopped
    // while it was doing so.
    harmony_server::federation::blocks::load(&state)
        .await
        .map_err(|err| format!("cannot read the blocked servers: {err}"))?;
    identity.spawn_renewal(pool, state.gateway.hub().clone());
    let _pictures = harmony_server::idp::picture::spawn(
        &state,
        harmony_server::idp::picture::Policy::default(),
    );
    if let Err(err) = state.federation.keep_known_servers().await {
        tracing::warn!(error = %err, "cannot read which other servers are known");
    }
    let router = harmony_server::router(state.clone());
    if let Err(err) = harmony_server::federation::blocks::cut_off(&state).await {
        tracing::warn!(error = %err, "cannot apply the blocked servers to what is stored");
    }
    // After that: it would take a blocked server's certificates as no longer valid.
    let _recheck = harmony_server::federation::lifecycle::spawn_recheck(&state);
    // Actors that were active before services existed become discoverable for chat (core §7.2).
    match harmony_server::services::apply_default_services(&state).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(actors = n, "registered the default services"),
        Err(err) => tracing::warn!(error = %err, "cannot register the default services"),
    }
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(|err| err.to_string())
}

/// Starts the Pocket ID setup in the background, so the server serves requests
/// while the identity provider is still starting. Skipped without
/// `HARMONY_POCKET_ID_URL`.
fn start_idp_bootstrap(config: &Config, pool: &sqlx::PgPool) {
    let Some(pid) = &config.pocket_id else {
        tracing::info!("HARMONY_POCKET_ID_URL is not set; skipping identity provider setup");
        return;
    };
    let setup = pocket_id::Config {
        internal_url: pid.url.clone(),
        public_url: pid.public_url.clone(),
        api_key: pid.api_key.expose().to_owned(),
        harmony_url: config.public_url.clone(),
        harmony_internal_url: pid.harmony_internal_url.clone(),
        admin_email: pid.admin_email.clone(),
        admin_username: pid.admin_username.clone(),
        admin_display_name: pid.admin_display_name.clone(),
    };
    let store = pocket_id::PgStore(pool.clone());
    // `harmony-deploy` reads the lines about the administrator that come after this one.
    tracing::warn!("identity provider setup starting");
    tokio::spawn(async move {
        let outcome = pocket_id::bootstrap_with_retry(&setup, &store, IDP_TIMEOUT).await;
        let admin = pocket_id::admin_line(&setup, &store, &outcome).await;
        match outcome {
            Ok(report) => {
                if let Some(link) = report.admin_link {
                    tracing::warn!(
                        "ADMIN SETUP: open {link} to register a passkey for the administrator (shown once)"
                    );
                }
                tracing::info!(
                    "identity provider setup done ({})",
                    if report.changed {
                        "configured"
                    } else {
                        "already up to date"
                    }
                );
            }
            Err(err) => tracing::error!("identity provider setup failed: {err}"),
        }
        // After the link, at the same level: whoever sees the one sees the other.
        if let Some(line) = admin {
            tracing::warn!("{line}");
        }
    });
}

/// Resolves on ctrl-c or SIGTERM.
async fn shutdown_signal() {
    let ctrl_c = async {
        signal::ctrl_c()
            .await
            .expect("failed to install ctrl-c handler");
    };
    #[cfg(unix)]
    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}
