// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::{env, process::ExitCode};

use harmony_server::{AppState, Config};
use tokio::{net::TcpListener, signal};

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

    if config.oidc_discovery_url.is_none() {
        tracing::warn!(
            "HARMONY_OIDC_DISCOVERY_URL is not set; /.well-known/polyproto-core answers 503"
        );
    }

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
    axum::serve(
        listener,
        harmony_server::router(AppState::new(config, pool)),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(|err| err.to_string())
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
