// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::{env, path::PathBuf, process::ExitCode, time::Duration};

use tokio::{net::TcpListener, signal};

const DEFAULT_LISTEN: &str = "0.0.0.0:8080";
const DEFAULT_WEB_DIR: &str = "/usr/share/harmony/web";
const DATABASE_TIMEOUT: Duration = Duration::from_secs(60);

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
