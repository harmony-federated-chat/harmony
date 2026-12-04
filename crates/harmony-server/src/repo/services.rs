// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The service table (core §7) and the key backups (core §9.8).

use harmony_core::services::{KeyBackup, Service};
use sqlx::{PgPool, Row};

/// How many providers one actor may have registered, over all services.
pub const MAX_SERVICES_PER_ACTOR: i64 = 64;
/// How many key backups one actor may store.
pub const MAX_BACKUPS_PER_ACTOR: i64 = 1024;

/// Why adding a provider did not work.
#[derive(Debug)]
pub enum AddError {
    /// The provider is registered already.
    Exists,
    /// The actor has [`MAX_SERVICES_PER_ACTOR`] entries.
    Full,
    /// The database failed.
    Db(sqlx::Error),
}

impl From<sqlx::Error> for AddError {
    fn from(err: sqlx::Error) -> Self {
        Self::Db(err)
    }
}

/// A primary provider that a deletion replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Promotion {
    /// The service.
    pub service: String,
    /// The new primary provider's URL.
    pub new_primary: String,
}

/// Access to `actor_services`.
#[derive(Clone, Debug)]
pub struct ServiceRepo {
    pool: PgPool,
}

fn service_of(row: &sqlx::postgres::PgRow) -> Result<Service, sqlx::Error> {
    let bad = |e: &dyn std::fmt::Display| sqlx::Error::Decode(e.to_string().into());
    Ok(Service {
        service: row
            .try_get::<String, _>("service")?
            .parse()
            .map_err(|e| bad(&e))?,
        url: row
            .try_get::<String, _>("url")?
            .parse()
            .map_err(|e| bad(&e))?,
        primary: row.try_get("is_primary")?,
    })
}

impl ServiceRepo {
    /// Creates the repository.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The actor's providers, the primary first, then oldest first. `service` narrows the
    /// list; at most `limit` entries.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn list(
        &self,
        fid: &str,
        service: Option<&str>,
        limit: i64,
    ) -> Result<Vec<Service>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT service, url, is_primary FROM actor_services \
             WHERE actor_fid = $1 AND ($2::text IS NULL OR service = $2) \
             ORDER BY is_primary DESC, created_at, url LIMIT $3",
        )
        .bind(fid)
        .bind(service)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(service_of).collect()
    }

    /// Adds a provider. The first provider of a service is always the primary one. With
    /// `primary`, the new provider replaces the current primary one. Returns the stored entry.
    ///
    /// # Errors
    ///
    /// [`AddError::Exists`] for a known provider, [`AddError::Full`] at the cap.
    pub async fn add(
        &self,
        fid: &str,
        service: &str,
        url: &str,
        primary: bool,
    ) -> Result<Service, AddError> {
        let mut tx = self.pool.begin().await?;
        // Serializes changes of one actor's table, so "the first one is primary" holds.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(fid)
            .execute(&mut *tx)
            .await?;
        let total: i64 =
            sqlx::query_scalar("SELECT count(*) FROM actor_services WHERE actor_fid = $1")
                .bind(fid)
                .fetch_one(&mut *tx)
                .await?;
        if total >= MAX_SERVICES_PER_ACTOR {
            return Err(AddError::Full);
        }
        let others: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM actor_services WHERE actor_fid = $1 AND service = $2",
        )
        .bind(fid)
        .bind(service)
        .fetch_one(&mut *tx)
        .await?;
        let is_primary = primary || others == 0;
        if is_primary && others > 0 {
            sqlx::query(
                "UPDATE actor_services SET is_primary = false \
                 WHERE actor_fid = $1 AND service = $2",
            )
            .bind(fid)
            .bind(service)
            .execute(&mut *tx)
            .await?;
        }
        let inserted = sqlx::query(
            "INSERT INTO actor_services (actor_fid, service, url, is_primary) \
             VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
        )
        .bind(fid)
        .bind(service)
        .bind(url)
        .bind(is_primary)
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() == 0 {
            return Err(AddError::Exists);
        }
        tx.commit().await?;
        Ok(Service {
            service: service
                .parse()
                .map_err(|_| sqlx::Error::Protocol("service".into()))?,
            url: url
                .parse()
                .map_err(|_| sqlx::Error::Protocol("url".into()))?,
            primary: is_primary,
        })
    }

    /// Whether the provider is registered and whether it is the primary one.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn is_primary(
        &self,
        fid: &str,
        service: &str,
        url: &str,
    ) -> Result<Option<bool>, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT is_primary FROM actor_services \
             WHERE actor_fid = $1 AND service = $2 AND url = $3",
        )
        .bind(fid)
        .bind(service)
        .bind(url)
        .fetch_optional(&self.pool)
        .await
    }

    /// Whether the service has a primary provider.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn has_primary(&self, fid: &str, service: &str) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM actor_services \
             WHERE actor_fid = $1 AND service = $2 AND is_primary)",
        )
        .bind(fid)
        .bind(service)
        .fetch_one(&self.pool)
        .await
    }

    /// Makes a registered provider the primary one. Returns the service's providers afterwards,
    /// or `None` if the provider is not registered.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn set_primary(
        &self,
        fid: &str,
        service: &str,
        url: &str,
    ) -> Result<Option<Vec<Service>>, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(fid)
            .execute(&mut *tx)
            .await?;
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM actor_services \
             WHERE actor_fid = $1 AND service = $2 AND url = $3)",
        )
        .bind(fid)
        .bind(service)
        .bind(url)
        .fetch_one(&mut *tx)
        .await?;
        if !exists {
            return Ok(None);
        }
        sqlx::query(
            "UPDATE actor_services SET is_primary = (url = $3) \
             WHERE actor_fid = $1 AND service = $2",
        )
        .bind(fid)
        .bind(service)
        .bind(url)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(self.list(fid, Some(service), 1000).await?))
    }

    /// Removes a provider. If it was the primary one and others remain, the oldest of them
    /// becomes the primary one. Returns `None` if the provider is not registered, else the
    /// promotion, if any.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn remove(
        &self,
        fid: &str,
        service: &str,
        url: &str,
    ) -> Result<Option<Option<Promotion>>, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(fid)
            .execute(&mut *tx)
            .await?;
        let was_primary: Option<bool> = sqlx::query_scalar(
            "DELETE FROM actor_services WHERE actor_fid = $1 AND service = $2 AND url = $3 \
             RETURNING is_primary",
        )
        .bind(fid)
        .bind(service)
        .bind(url)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(was_primary) = was_primary else {
            return Ok(None);
        };
        let mut promotion = None;
        if was_primary {
            let next: Option<String> = sqlx::query_scalar(
                "UPDATE actor_services SET is_primary = true WHERE (actor_fid, service, url) = \
                 (SELECT actor_fid, service, url FROM actor_services \
                  WHERE actor_fid = $1 AND service = $2 ORDER BY created_at, url LIMIT 1) \
                 RETURNING url",
            )
            .bind(fid)
            .bind(service)
            .fetch_optional(&mut *tx)
            .await?;
            promotion = next.map(|new_primary| Promotion {
                service: service.to_owned(),
                new_primary,
            });
        }
        tx.commit().await?;
        Ok(Some(promotion))
    }

    /// Registers `defaults` for an actor that was not given its defaults yet, once: the flag
    /// `actors.services_defaulted` is set in the same transaction, so what the actor deletes
    /// later stays deleted. Returns whether the defaults were applied.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn apply_defaults(
        &self,
        localpart: &str,
        fid: &str,
        defaults: &[(&str, &str)],
    ) -> Result<bool, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(fid)
            .execute(&mut *tx)
            .await?;
        let flagged = sqlx::query(
            "UPDATE actors SET services_defaulted = true \
             WHERE localpart = $1 AND NOT services_defaulted",
        )
        .bind(localpart)
        .execute(&mut *tx)
        .await?;
        if flagged.rows_affected() == 0 {
            return Ok(false);
        }
        for (service, url) in defaults {
            // Primary unless the actor registered a provider of that service itself already.
            sqlx::query(
                "INSERT INTO actor_services (actor_fid, service, url, is_primary) \
                 VALUES ($1, $2, $3, NOT EXISTS (SELECT 1 FROM actor_services \
                    WHERE actor_fid = $1 AND service = $2)) ON CONFLICT DO NOTHING",
            )
            .bind(fid)
            .bind(service)
            .bind(url)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    /// Localparts of active actors that were not given their defaults yet.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn actors_without_defaults(&self) -> Result<Vec<String>, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT localpart FROM actors \
             WHERE status = 'active' AND active AND deleted_at IS NULL AND NOT services_defaulted",
        )
        .fetch_all(&self.pool)
        .await
    }
}

/// Access to `key_backups`.
#[derive(Clone, Debug)]
pub struct KeyBackupRepo {
    pool: PgPool,
}

impl KeyBackupRepo {
    /// Creates the repository.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Stores backups, replacing those of the same serial. Returns `false` if that would put
    /// the actor over [`MAX_BACKUPS_PER_ACTOR`].
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn put(&self, fid: &str, entries: &[(i64, &KeyBackup)]) -> Result<bool, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(fid)
            .execute(&mut *tx)
            .await?;
        for (serial, entry) in entries {
            sqlx::query(
                "INSERT INTO key_backups (actor_fid, serial, key_data, encryption_algorithms) \
                 VALUES ($1, $2, $3, $4) ON CONFLICT (actor_fid, serial) DO UPDATE SET \
                 key_data = EXCLUDED.key_data, \
                 encryption_algorithms = EXCLUDED.encryption_algorithms, updated_at = now()",
            )
            .bind(fid)
            .bind(serial)
            .bind(&entry.key_data)
            .bind(&entry.encryption_algorithms)
            .execute(&mut *tx)
            .await?;
        }
        let total: i64 =
            sqlx::query_scalar("SELECT count(*) FROM key_backups WHERE actor_fid = $1")
                .bind(fid)
                .fetch_one(&mut *tx)
                .await?;
        if total > MAX_BACKUPS_PER_ACTOR {
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }

    /// The actor's backups, by serial; all of them if `serials` is `None`.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn get(
        &self,
        fid: &str,
        serials: Option<&[i64]>,
    ) -> Result<Vec<KeyBackup>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT serial, key_data, encryption_algorithms FROM key_backups \
             WHERE actor_fid = $1 AND ($2::bigint[] IS NULL OR serial = ANY($2)) ORDER BY serial",
        )
        .bind(fid)
        .bind(serials)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(KeyBackup {
                    key_data: row.try_get("key_data")?,
                    serial_number: row.try_get::<i64, _>("serial")?.to_string(),
                    encryption_algorithms: row.try_get("encryption_algorithms")?,
                })
            })
            .collect()
    }

    /// Deletes backups; returns how many existed.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn delete(&self, fid: &str, serials: &[i64]) -> Result<u64, sqlx::Error> {
        Ok(
            sqlx::query("DELETE FROM key_backups WHERE actor_fid = $1 AND serial = ANY($2)")
                .bind(fid)
                .bind(serials)
                .execute(&self.pool)
                .await?
                .rows_affected(),
        )
    }
}
