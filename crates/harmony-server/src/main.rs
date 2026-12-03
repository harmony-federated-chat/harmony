// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::{env, path::PathBuf, process::ExitCode, time::Duration};

use harmony_server::idp::pocket_id;
use tokio::{net::TcpListener, signal};

const DEFAULT_LISTEN: &str = "0.0.0.0:8080";
const DEFAULT_WEB_DIR: &str = "/usr/share/harmony/web";
const DATABASE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long to wait for Pocket ID to come up.
const IDP_TIMEOUT: Duration = Duration::from_secs(300);
/// Harmony as the other containers of the compose stack reach it.
const DEFAULT_INTERNAL_URL: &str = "http://harmony:8080";

#[tokio::main]
async fn main() -> ExitCode {
    let listen = env::var("HARMONY_LISTEN").unwrap_or_else(|_| DEFAULT_LISTEN.to_owned());
    let result = match env::args().nth(1).as_deref() {
        None => run(&listen).await,
        Some("healthcheck") => harmony_server::healthcheck(&listen).await,
        Some(other) => Err(format!("unknown command {other:?} (expected: healthcheck)")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("harmony-server: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(listen: &str) -> Result<(), String> {
    let database_url = env::var("HARMONY_DATABASE_URL")
        .map_err(|_| "HARMONY_DATABASE_URL is not set".to_owned())?;
    let pool = harmony_server::db::connect(&database_url, DATABASE_TIMEOUT)
        .await
        .map_err(|err| format!("database: {err}"))?;
    harmony_server::db::migrate(&pool)
        .await
        .map_err(|err| format!("migrations: {err}"))?;

    start_idp_bootstrap(&pool);

    let web_dir =
        PathBuf::from(env::var("HARMONY_WEB_DIR").unwrap_or_else(|_| DEFAULT_WEB_DIR.to_owned()));
    let web_dir = if web_dir.join("index.html").is_file() {
        Some(web_dir)
    } else {
        eprintln!(
            "warning: no web client in {}; serving the API only",
            web_dir.display()
        );
        None
    };

    let listener = TcpListener::bind(listen)
        .await
        .map_err(|err| format!("bind {listen}: {err}"))?;
    eprintln!(
        "harmony-server {} listening on {}",
        harmony_server::version(),
        listener.local_addr().map_err(|err| err.to_string())?
    );
    axum::serve(listener, harmony_server::router(pool, web_dir.as_deref()))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|err| err.to_string())
}

/// Starts the Pocket ID setup in the background, so the server serves requests
/// while the identity provider is still starting. Skipped without
/// `HARMONY_POCKET_ID_URL`.
fn start_idp_bootstrap(pool: &sqlx::PgPool) {
    let Ok(internal_url) = env::var("HARMONY_POCKET_ID_URL") else {
        eprintln!("HARMONY_POCKET_ID_URL is not set; skipping identity provider setup");
        return;
    };
    let var = |name: &str| env::var(name).ok().filter(|v| !v.is_empty());
    let Some(api_key) = var("HARMONY_POCKET_ID_API_KEY") else {
        eprintln!("error: HARMONY_POCKET_ID_API_KEY is not set; skipping identity provider setup");
        return;
    };
    let harmony_url = var("HARMONY_PUBLIC_URL").unwrap_or_else(|| {
        format!(
            "http://{}",
            var("HARMONY_DOMAIN").unwrap_or_else(|| "localhost".to_owned())
        )
    });
    let config = pocket_id::Config {
        public_url: var("HARMONY_POCKET_ID_PUBLIC_URL").unwrap_or_else(|| internal_url.clone()),
        internal_url,
        api_key,
        harmony_url,
        harmony_internal_url: var("HARMONY_INTERNAL_URL")
            .unwrap_or_else(|| DEFAULT_INTERNAL_URL.to_owned()),
        admin_email: var("ADMIN_EMAIL"),
    };
    let store = pocket_id::PgStore(pool.clone());
    tokio::spawn(async move {
        match pocket_id::bootstrap_with_retry(&config, &store, IDP_TIMEOUT).await {
            Ok(report) => {
                if let Some(link) = report.admin_link {
                    eprintln!(
                        "ADMIN SETUP: open {link} to register a passkey for the administrator (shown once)"
                    );
                }
                eprintln!(
                    "identity provider setup done ({})",
                    if report.changed {
                        "configured"
                    } else {
                        "already up to date"
                    }
                );
            }
            Err(err) => eprintln!("error: identity provider setup failed: {err}"),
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
