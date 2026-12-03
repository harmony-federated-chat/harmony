// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `PostgreSQL` connection and schema migrations.

use std::time::{Duration, Instant};

use sqlx::{PgPool, postgres::PgPoolOptions};

const FIRST_DELAY: Duration = Duration::from_millis(250);
const MAX_DELAY: Duration = Duration::from_secs(5);

/// Connects to the database, retrying with exponential backoff until `timeout`
/// has elapsed. The database may still be starting when the server does.
///
/// # Errors
///
/// Returns the last connection error once `timeout` is exceeded.
pub async fn connect(
    url: &str,
    timeout: Duration,
    max_connections: u32,
) -> Result<PgPool, sqlx::Error> {
    let start = Instant::now();
    let mut delay = FIRST_DELAY;
    loop {
        match PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(Duration::from_secs(5))
            .connect(url)
            .await
        {
            Ok(pool) => return Ok(pool),
            Err(err) if start.elapsed() + delay >= timeout => return Err(err),
            Err(err) => {
                tracing::warn!(error = %err, ?delay, "database not ready; retrying");
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(MAX_DELAY);
            }
        }
    }
}

/// Applies the embedded migrations from `migrations/`.
///
/// # Errors
///
/// Returns an error if a migration fails.
pub async fn migrate(pool: &PgPool) -> Result<(), sqlx::migrate::MigrateError> {
    sqlx::migrate!("./migrations").run(pool).await
}
