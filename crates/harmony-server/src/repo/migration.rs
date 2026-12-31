// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Redirects, re-signing grants, stored messages and `RawR` resources (core §12).

use harmony_core::migration::AccessProperties;
use sqlx::{PgPool, Row};

/// A redirect row (core §12.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    /// The redirection source.
    pub source: String,
    /// The redirection target.
    pub target: String,
    /// The source passed its key trial.
    pub source_confirmed: bool,
    /// The target authenticated itself.
    pub target_confirmed: bool,
    /// The source account is deleted: 308 instead of 307.
    pub permanent: bool,
}

impl Redirect {
    /// Whether both sides confirmed, so requests are redirected.
    #[must_use]
    pub const fn active(&self) -> bool {
        self.source_confirmed && self.target_confirmed
    }

    /// The status name the routes report.
    #[must_use]
    pub const fn status(&self) -> &'static str {
        match (self.source_confirmed, self.target_confirmed) {
            (true, true) => "active",
            (true, false) => "confirmedBySource",
            (false, true) => "confirmedByTarget",
            (false, false) => "pending",
        }
    }
}

fn redirect_of(row: &sqlx::postgres::PgRow) -> Result<Redirect, sqlx::Error> {
    Ok(Redirect {
        source: row.try_get("source_fid")?,
        target: row.try_get("target_fid")?,
        source_confirmed: row.try_get("source_confirmed")?,
        target_confirmed: row.try_get("target_confirmed")?,
        permanent: row.try_get("permanent")?,
    })
}

/// Access to `redirects`.
#[derive(Clone, Debug)]
pub struct RedirectRepo {
    pool: PgPool,
}

impl RedirectRepo {
    /// Creates the repository.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The redirect of `source`, confirmed or not.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn get(&self, source: &str) -> Result<Option<Redirect>, sqlx::Error> {
        sqlx::query("SELECT * FROM redirects WHERE source_fid = $1")
            .bind(source)
            .fetch_optional(&self.pool)
            .await?
            .as_ref()
            .map(redirect_of)
            .transpose()
    }

    /// The source asks for a redirect to `target`: a new target resets both confirmations.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn request(&self, source: &str, target: &str) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO redirects (source_fid, target_fid, target_confirmed) VALUES ($1, $2, \
               EXISTS (SELECT 1 FROM redirect_confirmations \
                       WHERE source_fid = $1 AND target_fid = $2)) \
             ON CONFLICT (source_fid) DO UPDATE SET \
               source_confirmed = redirects.source_confirmed AND redirects.target_fid = $2, \
               target_confirmed = redirects.target_confirmed AND redirects.target_fid = $2 OR EXISTS \
                 (SELECT 1 FROM redirect_confirmations WHERE source_fid = $1 AND target_fid = $2), \
               target_fid = $2, updated_at = now(), \
               statement = CASE WHEN redirects.target_fid = $2 THEN redirects.statement END",
        )
        .bind(source)
        .bind(target)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Keeps the source's move statement with its redirect.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn set_statement(
        &self,
        source: &str,
        statement: &serde_json::Value,
    ) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE redirects SET statement = $2 WHERE source_fid = $1")
            .bind(source)
            .bind(statement)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// The move statement of `source`'s redirect.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn statement(&self, source: &str) -> Result<Option<serde_json::Value>, sqlx::Error> {
        let kept: Option<Option<serde_json::Value>> =
            sqlx::query_scalar("SELECT statement FROM redirects WHERE source_fid = $1")
                .bind(source)
                .fetch_optional(&self.pool)
                .await?;
        Ok(kept.flatten())
    }

    /// The source's key trial passed.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn confirm_source(
        &self,
        source: &str,
        target: &str,
    ) -> Result<Redirect, sqlx::Error> {
        let row = sqlx::query(
            "INSERT INTO redirects (source_fid, target_fid, source_confirmed, target_confirmed) \
             VALUES ($1, $2, true, EXISTS (SELECT 1 FROM redirect_confirmations \
                                           WHERE source_fid = $1 AND target_fid = $2)) \
             ON CONFLICT (source_fid) DO UPDATE SET source_confirmed = true, \
               target_confirmed = redirects.target_confirmed AND redirects.target_fid = $2 OR EXISTS \
                 (SELECT 1 FROM redirect_confirmations WHERE source_fid = $1 AND target_fid = $2), \
               target_fid = $2, updated_at = now() RETURNING *",
        )
        .bind(source)
        .bind(target)
        .fetch_one(&self.pool)
        .await?;
        redirect_of(&row)
    }

    /// The target proved itself. A confirmation the source has not asked for is kept apart and
    /// leaves the source's redirect alone. `None` if the source already confirmed another
    /// target.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn confirm_target(
        &self,
        source: &str,
        target: &str,
    ) -> Result<Option<Redirect>, sqlx::Error> {
        let row = sqlx::query(
            "UPDATE redirects SET target_confirmed = true, updated_at = now() \
             WHERE source_fid = $1 AND target_fid = $2 RETURNING *",
        )
        .bind(source)
        .bind(target)
        .fetch_optional(&self.pool)
        .await?;
        if let Some(row) = row {
            return redirect_of(&row).map(Some);
        }
        if self.get(source).await?.is_some_and(|r| r.source_confirmed) {
            return Ok(None);
        }
        sqlx::query(
            "INSERT INTO redirect_confirmations (target_fid, source_fid) VALUES ($2, $1) \
             ON CONFLICT (target_fid) DO UPDATE SET source_fid = $1",
        )
        .bind(source)
        .bind(target)
        .execute(&self.pool)
        .await?;
        Ok(Some(Redirect {
            source: source.to_owned(),
            target: target.to_owned(),
            source_confirmed: false,
            target_confirmed: true,
            permanent: false,
        }))
    }

    /// Removes the redirect.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn delete(&self, source: &str) -> Result<bool, sqlx::Error> {
        sqlx::query("DELETE FROM redirect_confirmations WHERE source_fid = $1")
            .bind(source)
            .execute(&self.pool)
            .await?;
        Ok(sqlx::query("DELETE FROM redirects WHERE source_fid = $1")
            .bind(source)
            .execute(&self.pool)
            .await?
            .rows_affected()
            > 0)
    }

    /// The source account is gone: an active redirect becomes permanent (core §12.2.1).
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn make_permanent(&self, source: &str) -> Result<(), sqlx::Error> {
        sqlx::query(
            "UPDATE redirects SET permanent = true WHERE source_fid = $1 \
             AND source_confirmed AND target_confirmed",
        )
        .bind(source)
        .execute(&self.pool)
        .await?;
        sqlx::query("DELETE FROM redirect_confirmations WHERE source_fid = $1")
            .bind(source)
            .execute(&self.pool)
            .await?;
        sqlx::query("DELETE FROM redirects WHERE source_fid = $1 AND NOT permanent")
            .bind(source)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

/// A re-signing grant (core §12.3).
#[derive(Debug, Clone)]
pub struct Grant {
    /// The keys (fingerprints) the new actor may sign with.
    pub allowed_keys: Vec<String>,
    /// The serials of the old certificates the key trials cover.
    pub serials: Vec<i64>,
    /// Whether the key trials passed.
    pub active: bool,
    /// Until when (UNIX seconds) messages may be re-signed.
    pub expires_at: u64,
    /// When the last batch was accepted.
    pub last_commit_at: u64,
}

/// Access to `resign_grants`.
#[derive(Clone, Debug)]
pub struct GrantRepo {
    pool: PgPool,
}

impl GrantRepo {
    /// Creates the repository.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Records a request, not yet active (replaces an earlier one for the pair).
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn start(
        &self,
        old: &str,
        new: &str,
        keys: &[String],
        serials: &[i64],
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO resign_grants (old_fid, new_fid, allowed_keys, serials) \
             VALUES ($1, $2, $3, $4) ON CONFLICT (old_fid, new_fid) DO UPDATE SET \
             allowed_keys = $3, serials = $4, active = false, expires_at = 0, last_commit_at = 0",
        )
        .bind(old)
        .bind(new)
        .bind(keys)
        .bind(serials)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The key trials passed.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn activate(&self, old: &str, new: &str, expires_at: u64) -> Result<(), sqlx::Error> {
        sqlx::query(
            "UPDATE resign_grants SET active = true, expires_at = $3 WHERE old_fid = $1 AND new_fid = $2",
        )
        .bind(old)
        .bind(new)
        .bind(i64::try_from(expires_at).unwrap_or(i64::MAX))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The grant of the pair, if any.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn get(&self, old: &str, new: &str) -> Result<Option<Grant>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT allowed_keys, serials, active, expires_at, last_commit_at \
             FROM resign_grants WHERE old_fid = $1 AND new_fid = $2",
        )
        .bind(old)
        .bind(new)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| {
            Ok(Grant {
                allowed_keys: row.try_get("allowed_keys")?,
                serials: row.try_get("serials")?,
                active: row.try_get("active")?,
                expires_at: u64::try_from(row.try_get::<i64, _>("expires_at")?).unwrap_or(0),
                last_commit_at: u64::try_from(row.try_get::<i64, _>("last_commit_at")?)
                    .unwrap_or(0),
            })
        })
        .transpose()
    }

    /// Notes that a batch was accepted at `now`.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn committed(&self, old: &str, new: &str, now: u64) -> Result<(), sqlx::Error> {
        sqlx::query(
            "UPDATE resign_grants SET last_commit_at = $3 WHERE old_fid = $1 AND new_fid = $2",
        )
        .bind(old)
        .bind(new)
        .bind(i64::try_from(now).unwrap_or(i64::MAX))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Aborts (core §2504: "re-signing messages abortion request").
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn delete(&self, old: &str, new: &str) -> Result<bool, sqlx::Error> {
        Ok(
            sqlx::query("DELETE FROM resign_grants WHERE old_fid = $1 AND new_fid = $2")
                .bind(old)
                .bind(new)
                .execute(&self.pool)
                .await?
                .rows_affected()
                > 0,
        )
    }

    /// Removes every grant of an actor, as old or new party.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn purge(&self, fid: &str) -> Result<(), sqlx::Error> {
        sqlx::query("DELETE FROM resign_grants WHERE old_fid = $1 OR new_fid = $1")
            .bind(fid)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

/// A stored `RawR` resource.
#[derive(Debug, Clone)]
pub struct Resource {
    /// The identifier.
    pub id: String,
    /// The uploader.
    pub owner: String,
    /// The media type.
    pub content_type: String,
    /// The bytes.
    pub data: Vec<u8>,
    /// Who may read it.
    pub access: AccessProperties,
}

/// Access to `rawr_resources`.
#[derive(Clone, Debug)]
pub struct RawrRepo {
    pool: PgPool,
}

fn resource_of(row: &sqlx::postgres::PgRow) -> Result<Resource, sqlx::Error> {
    Ok(Resource {
        id: row.try_get("id")?,
        owner: row.try_get("owner_fid")?,
        content_type: row.try_get("content_type")?,
        data: row.try_get("data")?,
        access: AccessProperties {
            private: row.try_get("private")?,
            allowlist: row.try_get("allowlist")?,
            denylist: row.try_get("denylist")?,
        },
    })
}

impl RawrRepo {
    /// Creates the repository.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Stores a resource; `false` if the identifier is taken.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn insert(&self, resource: &Resource) -> Result<bool, sqlx::Error> {
        Ok(sqlx::query(
            "INSERT INTO rawr_resources (id, owner_fid, content_type, data, private, allowlist, denylist) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (id) DO NOTHING",
        )
        .bind(&resource.id)
        .bind(&resource.owner)
        .bind(&resource.content_type)
        .bind(&resource.data)
        .bind(resource.access.private)
        .bind(&resource.access.allowlist)
        .bind(&resource.access.denylist)
        .execute(&self.pool)
        .await?
        .rows_affected()
            > 0)
    }

    /// A resource by identifier.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn get(&self, id: &str) -> Result<Option<Resource>, sqlx::Error> {
        sqlx::query("SELECT * FROM rawr_resources WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .as_ref()
            .map(resource_of)
            .transpose()
    }

    /// Everything an actor uploaded.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn of_owner(&self, owner: &str) -> Result<Vec<Resource>, sqlx::Error> {
        sqlx::query("SELECT * FROM rawr_resources WHERE owner_fid = $1 ORDER BY created_at, id")
            .bind(owner)
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(resource_of)
            .collect()
    }

    /// Replaces the access properties of the owner's resource.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn set_access(
        &self,
        id: &str,
        owner: &str,
        access: &AccessProperties,
    ) -> Result<bool, sqlx::Error> {
        Ok(sqlx::query(
            "UPDATE rawr_resources SET private = $3, allowlist = $4, denylist = $5 \
             WHERE id = $1 AND owner_fid = $2",
        )
        .bind(id)
        .bind(owner)
        .bind(access.private)
        .bind(&access.allowlist)
        .bind(&access.denylist)
        .execute(&self.pool)
        .await?
        .rows_affected()
            > 0)
    }

    /// Deletes the owner's resource.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn delete(&self, id: &str, owner: &str) -> Result<bool, sqlx::Error> {
        Ok(
            sqlx::query("DELETE FROM rawr_resources WHERE id = $1 AND owner_fid = $2")
                .bind(id)
                .bind(owner)
                .execute(&self.pool)
                .await?
                .rows_affected()
                > 0,
        )
    }

    /// Deletes everything of the owner.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn delete_all(&self, owner: &str) -> Result<(), sqlx::Error> {
        sqlx::query("DELETE FROM rawr_resources WHERE owner_fid = $1")
            .bind(owner)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

/// Removes what an actor's account holds, for account deletion (core §12.5 step 5).
#[derive(Clone, Debug)]
pub struct AccountRepo {
    pool: PgPool,
}

impl AccountRepo {
    /// Creates the repository.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Deletes the actor's service entries, key backups, resources and grants. Certificates
    /// stay: other servers verify old messages with them.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn purge(&self, fid: &str) -> Result<(), sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        for sql in [
            "DELETE FROM actor_services WHERE actor_fid = $1",
            "DELETE FROM key_backups WHERE actor_fid = $1",
            "DELETE FROM rawr_resources WHERE owner_fid = $1",
            "DELETE FROM resign_grants WHERE old_fid = $1 OR new_fid = $1",
        ] {
            sqlx::query(sql).bind(fid).execute(&mut *tx).await?;
        }
        tx.commit().await
    }
}
