// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Personas (core §3.4, §8).

use harmony_core::persona::{MAX_PERSONAS, PersonaProfile};
use sqlx::{PgPool, Row};

/// A stored persona. The profile is rebuilt from validated columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonaRow {
    /// The persona ID.
    pub pid: String,
    /// Display name, bio and avatar.
    pub profile: PersonaProfile,
    /// Hash of the persona's secret.
    pub secret_hash: String,
}

/// Why creating a persona did not work.
#[derive(Debug)]
pub enum CreateError {
    /// The actor has that persona ID already.
    Exists,
    /// The actor has [`MAX_PERSONAS`] personas.
    Full,
    /// The database failed.
    Db(sqlx::Error),
}

impl From<sqlx::Error> for CreateError {
    fn from(err: sqlx::Error) -> Self {
        Self::Db(err)
    }
}

/// Access to `personas`.
#[derive(Clone, Debug)]
pub struct PersonaRepo {
    pool: PgPool,
}

fn row_of(row: &sqlx::postgres::PgRow) -> Result<PersonaRow, sqlx::Error> {
    Ok(PersonaRow {
        pid: row.try_get("pid")?,
        profile: PersonaProfile::new(
            row.try_get("display_name")?,
            row.try_get("bio")?,
            row.try_get("avatar")?,
            row.try_get("banner")?,
        )
        .map_err(|e| sqlx::Error::Decode(e.to_string().into()))?,
        secret_hash: row.try_get("secret_hash")?,
    })
}

const COLS: &str = "pid, display_name, bio, avatar, banner, secret_hash";

impl PersonaRepo {
    /// Creates the repository.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The actor's personas, by ID.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn list(&self, fid: &str) -> Result<Vec<PersonaRow>, sqlx::Error> {
        let rows = sqlx::query(&format!(
            "SELECT {COLS} FROM personas WHERE actor_fid = $1 ORDER BY pid"
        ))
        .bind(fid)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(row_of).collect()
    }

    /// One persona.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn get(&self, fid: &str, pid: &str) -> Result<Option<PersonaRow>, sqlx::Error> {
        sqlx::query(&format!(
            "SELECT {COLS} FROM personas WHERE actor_fid = $1 AND pid = $2"
        ))
        .bind(fid)
        .bind(pid)
        .fetch_optional(&self.pool)
        .await?
        .as_ref()
        .map(row_of)
        .transpose()
    }

    /// Creates a persona.
    ///
    /// # Errors
    ///
    /// [`CreateError::Exists`] and [`CreateError::Full`].
    pub async fn create(
        &self,
        fid: &str,
        pid: &str,
        profile: &PersonaProfile,
        secret_hash: &str,
    ) -> Result<(), CreateError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(fid)
            .execute(&mut *tx)
            .await?;
        let total: i64 = sqlx::query_scalar("SELECT count(*) FROM personas WHERE actor_fid = $1")
            .bind(fid)
            .fetch_one(&mut *tx)
            .await?;
        if usize::try_from(total).unwrap_or(usize::MAX) >= MAX_PERSONAS {
            return Err(CreateError::Full);
        }
        let inserted = sqlx::query(
            "INSERT INTO personas (actor_fid, pid, display_name, bio, avatar, banner, secret_hash) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
        )
        .bind(fid)
        .bind(pid)
        .bind(profile.display_name())
        .bind(profile.bio())
        .bind(profile.avatar())
        .bind(profile.banner())
        .bind(secret_hash)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if inserted == 0 {
            return Err(CreateError::Exists);
        }
        tx.commit().await?;
        Ok(())
    }

    /// Replaces a persona's profile. `false` if there is no such persona.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn set_profile(
        &self,
        fid: &str,
        pid: &str,
        profile: &PersonaProfile,
    ) -> Result<bool, sqlx::Error> {
        Ok(sqlx::query(
            "UPDATE personas SET display_name = $3, bio = $4, avatar = $5, banner = $6 \
             WHERE actor_fid = $1 AND pid = $2",
        )
        .bind(fid)
        .bind(pid)
        .bind(profile.display_name())
        .bind(profile.bio())
        .bind(profile.avatar())
        .bind(profile.banner())
        .execute(&self.pool)
        .await?
        .rows_affected()
            > 0)
    }

    /// Replaces a persona's secret hash. `false` if there is no such persona.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn set_secret(
        &self,
        fid: &str,
        pid: &str,
        secret_hash: &str,
    ) -> Result<bool, sqlx::Error> {
        Ok(
            sqlx::query("UPDATE personas SET secret_hash = $3 WHERE actor_fid = $1 AND pid = $2")
                .bind(fid)
                .bind(pid)
                .bind(secret_hash)
                .execute(&self.pool)
                .await?
                .rows_affected()
                > 0,
        )
    }

    /// Deletes a persona, which frees its ID (core §3.4). `false` if there is none.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn delete(&self, fid: &str, pid: &str) -> Result<bool, sqlx::Error> {
        Ok(
            sqlx::query("DELETE FROM personas WHERE actor_fid = $1 AND pid = $2")
                .bind(fid)
                .bind(pid)
                .execute(&self.pool)
                .await?
                .rows_affected()
                > 0,
        )
    }
}
