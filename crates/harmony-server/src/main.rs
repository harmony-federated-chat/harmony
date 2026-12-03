// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::{env, process::ExitCode};

use tokio::{net::TcpListener, signal};

const DEFAULT_LISTEN: &str = "0.0.0.0:8080";

#[tokio::main]
async fn main() -> ExitCode {
    let addr = env::var("HARMONY_LISTEN").unwrap_or_else(|_| DEFAULT_LISTEN.to_owned());
    match run(&addr).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("harmony-server: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(addr: &str) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    eprintln!(
        "harmony-server {} listening on {}",
        harmony_server::version(),
        listener.local_addr()?
    );
    axum::serve(listener, harmony_server::router())
        .with_graceful_shutdown(shutdown_signal())
        .await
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
