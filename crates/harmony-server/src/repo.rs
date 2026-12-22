// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Repositories: the only code that writes SQL. Each owns a pool handle, takes
//! plain values and returns `sqlx::Error`, which handlers convert into an
//! `ApiError` with `?`. A new feature adds a repository struct here (or a
//! submodule when it grows) and a getter on `AppState`.

mod cleanup;
pub mod sessions;

use sqlx::PgPool;

mod actors;
mod bots;
mod device;
mod groups;
mod migration;
mod personas;
mod services;

pub use actors::{
    Actor, ActorData, ActorRepo, ActorStatus, Email, ListError, unique_violation, user_column,
};
pub use bots::{
    BOT_ISS, BotRepo, BotRow, CreateError, KeyOwner, KeyRow, MAX_BOTS_PER_OWNER, MAX_KEYS_PER_BOT,
    MAX_SESSIONS_PER_BOT, NewKey,
};
pub(crate) use cleanup::spawn_sweeper;
pub use cleanup::sweep_expired;
pub use device::{Approval, DeviceRepo, MAX_PENDING, PendingDevice, Poll};
pub use groups::{Group, GroupData, GroupRepo};
pub use migration::{AccountRepo, Grant, GrantRepo, RawrRepo, Redirect, RedirectRepo, Resource};
pub use personas::{CreateError as PersonaCreateError, PersonaRepo, PersonaRow};
pub use services::{
    AddError, KeyBackupRepo, MAX_BACKUPS_PER_ACTOR, MAX_SERVICES_PER_ACTOR, Promotion, ServiceRepo,
};

/// Access to the `server_meta` key-value table.
#[derive(Clone, Debug)]
pub struct ServerMetaRepo {
    pool: PgPool,
}

impl ServerMetaRepo {
    /// Creates the repository.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Reads a value.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn get(&self, key: &str) -> Result<Option<String>, sqlx::Error> {
        sqlx::query_scalar("SELECT value FROM server_meta WHERE key = $1")
            .bind(key)
            .fetch_optional(&self.pool)
            .await
    }

    /// Inserts or replaces a value.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn set(&self, key: &str, value: &str) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO server_meta (key, value) VALUES ($1, $2) \
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
        )
        .bind(key)
        .bind(value)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
