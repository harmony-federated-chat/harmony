// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Actor accounts (`actors` table), provisioned over SCIM.
//!
//! Deleted actors are tombstones: they stay in the table, so a federation ID
//! or external ID is never given to somebody else, but every lookup here
//! ignores them.

use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, QueryBuilder, types::Json};
use uuid::Uuid;

use crate::scim::filter::{Column, ColumnKind, Filter, push_sql};

/// One SCIM email.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Email {
    /// The address.
    pub value: String,
    /// The SCIM `type`, such as `work`.
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "type")]
    pub kind: Option<String>,
    /// Whether this is the primary address.
    #[serde(default)]
    pub primary: bool,
}

/// The lifecycle state of an actor account (core 6.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActorStatus {
    /// Provisioned, but no ID-Cert was issued yet.
    Pending,
    /// The first ID-Cert was issued.
    Active,
}

/// A stored actor account.
#[derive(Clone, Debug)]
pub struct Actor {
    /// The SCIM `id`.
    pub id: Uuid,
    /// The SCIM `externalId`, which the OIDC login maps back to the account.
    pub external_id: String,
    /// The SCIM `userName`, as pushed.
    pub user_name: String,
    /// The FID localpart, lowercase.
    pub localpart: String,
    /// Whether SCIM `userName` changes leave the localpart alone (core 6.3.1).
    pub localpart_persist: bool,
    /// The display name.
    pub display_name: Option<String>,
    /// The given name.
    pub given_name: Option<String>,
    /// The family name.
    pub family_name: Option<String>,
    /// All emails.
    pub emails: Vec<Email>,
    /// SCIM `active`: false means the account may not sign in.
    pub active: bool,
    /// Pending or active (core 6.5).
    pub status: ActorStatus,
    /// SCIM `meta.version`, increments on every change.
    pub version: i64,
    /// Creation time, ISO 8601 UTC.
    pub created_at: String,
    /// Last change, ISO 8601 UTC.
    pub updated_at: String,
}

/// The attributes a SCIM client writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActorData {
    /// The SCIM `externalId`.
    pub external_id: String,
    /// The SCIM `userName`.
    pub user_name: String,
    /// The localpart `user_name` maps to (lowercase, validated).
    pub localpart: String,
    /// The display name.
    pub display_name: Option<String>,
    /// The given name.
    pub given_name: Option<String>,
    /// The family name.
    pub family_name: Option<String>,
    /// All emails.
    pub emails: Vec<Email>,
    /// SCIM `active`.
    pub active: bool,
}

const TS: &str = r#"'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'"#;

fn columns() -> String {
    format!(
        "id, external_id, user_name, localpart, localpart_persist, display_name, given_name, \
         family_name, emails, active, status, version, \
         to_char(created_at AT TIME ZONE 'utc', {TS}) AS created_at, \
         to_char(updated_at AT TIME ZONE 'utc', {TS}) AS updated_at"
    )
}

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    external_id: String,
    user_name: String,
    localpart: String,
    localpart_persist: bool,
    display_name: Option<String>,
    given_name: Option<String>,
    family_name: Option<String>,
    emails: Json<Vec<Email>>,
    active: bool,
    status: String,
    version: i64,
    created_at: String,
    updated_at: String,
}

impl From<Row> for Actor {
    fn from(row: Row) -> Self {
        Self {
            id: row.id,
            external_id: row.external_id,
            user_name: row.user_name,
            localpart: row.localpart,
            localpart_persist: row.localpart_persist,
            display_name: row.display_name,
            given_name: row.given_name,
            family_name: row.family_name,
            emails: row.emails.0,
            active: row.active,
            status: if row.status == "active" {
                ActorStatus::Active
            } else {
                ActorStatus::Pending
            },
            version: row.version,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

/// The filterable attributes of a SCIM User.
#[must_use]
pub fn user_column(path: &crate::scim::filter::AttrPath) -> Option<Column> {
    let text = |sql| {
        Some(Column {
            sql,
            kind: ColumnKind::Text,
        })
    };
    match (path.name.as_str(), path.sub.as_deref()) {
        ("id", None) => Some(Column {
            sql: "id::text",
            kind: ColumnKind::ExactText,
        }),
        ("externalid", None) => Some(Column {
            sql: "external_id",
            kind: ColumnKind::ExactText,
        }),
        ("username", None) => text("user_name"),
        ("displayname", None) => text("display_name"),
        ("name", Some("givenname")) => text("given_name"),
        ("name", Some("familyname")) => text("family_name"),
        ("active", None) => Some(Column {
            sql: "active",
            kind: ColumnKind::Bool,
        }),
        ("emails", Some("value")) => text("email"),
        ("meta", Some("created")) => Some(Column {
            sql: "created_at",
            kind: ColumnKind::Time,
        }),
        ("meta", Some("lastmodified")) => Some(Column {
            sql: "updated_at",
            kind: ColumnKind::Time,
        }),
        _ => None,
    }
}

/// Access to the `actors` table.
#[derive(Clone, Debug)]
pub struct ActorRepo {
    pool: PgPool,
}

impl ActorRepo {
    /// Creates the repository.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn find_by(&self, column: &str, value: &str) -> Result<Option<Actor>, sqlx::Error> {
        let sql = format!(
            "SELECT {} FROM actors WHERE {column} = $1 AND deleted_at IS NULL",
            columns()
        );
        Ok(sqlx::query_as::<_, Row>(&sql)
            .bind(value)
            .fetch_optional(&self.pool)
            .await?
            .map(Into::into))
    }

    /// Finds an actor by its SCIM `id`. Deleted actors are not found.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn find_by_id(&self, id: Uuid) -> Result<Option<Actor>, sqlx::Error> {
        self.find_by("id::text", &id.to_string()).await
    }

    /// Finds an actor by SCIM `externalId`. This is how the OIDC login (core
    /// 6.2.1) locates the account of an authenticated subject. Deleted actors
    /// are not found.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn find_by_external_id(
        &self,
        external_id: &str,
    ) -> Result<Option<Actor>, sqlx::Error> {
        self.find_by("external_id", external_id).await
    }

    /// Whether any actor row, deactivated or tombstoned included, has this `externalId`.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn external_id_exists(&self, external_id: &str) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM actors WHERE external_id = $1)")
            .bind(external_id)
            .fetch_one(&self.pool)
            .await
    }

    /// Finds an actor by FID localpart (any case). Deleted actors are not
    /// found.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn find_by_localpart(&self, localpart: &str) -> Result<Option<Actor>, sqlx::Error> {
        self.find_by("localpart", &localpart.to_ascii_lowercase())
            .await
    }

    /// Creates an actor in the pending state. A conflict on `externalId` or on
    /// the localpart or `userName` is a unique violation; see
    /// [`unique_violation`].
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn create(&self, data: &ActorData) -> Result<Actor, sqlx::Error> {
        let sql = format!(
            "INSERT INTO actors (id, external_id, user_name, localpart, display_name, given_name, \
             family_name, email, emails, active) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING {}",
            columns()
        );
        let row = sqlx::query_as::<_, Row>(&sql)
            .bind(Uuid::new_v4())
            .bind(&data.external_id)
            .bind(&data.user_name)
            .bind(&data.localpart)
            .bind(&data.display_name)
            .bind(&data.given_name)
            .bind(&data.family_name)
            .bind(primary_email(&data.emails))
            .bind(Json(&data.emails))
            .bind(data.active)
            .fetch_one(&self.pool)
            .await?;
        Ok(row.into())
    }

    /// Whether `localpart` belongs or ever belonged to an actor other than `except`, so that
    /// nobody else may have it.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn localpart_is_reserved(
        &self,
        localpart: &str,
        except: Option<Uuid>,
    ) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM reserved_localparts \
             WHERE localpart = $1 AND actor_id IS DISTINCT FROM $2)",
        )
        .bind(localpart.to_ascii_lowercase())
        .bind(except)
        .fetch_one(&self.pool)
        .await
    }

    /// Which of the identity provider's users, as (`externalId`, user name), have no account
    /// here and cannot get one, because the name belongs or belonged to another. Returns their
    /// `externalId`s.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn blocked_by_reserved_name(
        &self,
        users: &[(&str, &str)],
    ) -> Result<Vec<String>, sqlx::Error> {
        let (ids, names): (Vec<&str>, Vec<String>) = users
            .iter()
            .map(|(id, name)| (*id, name.to_ascii_lowercase()))
            .unzip();
        sqlx::query_scalar(
            "SELECT u.id FROM unnest($1::text[], $2::text[]) AS u(id, name) \
             WHERE NOT EXISTS (SELECT 1 FROM actors a WHERE a.external_id = u.id) \
             AND EXISTS (SELECT 1 FROM reserved_localparts r WHERE r.localpart = u.name)",
        )
        .bind(ids)
        .bind(names)
        .fetch_all(&self.pool)
        .await
    }

    /// Whether the actor's name can no longer change: it has, or had, an ID-Cert, or the
    /// localpart is persisted (see [`ActorRepo::replace`]).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn localpart_is_frozen(&self, id: Uuid) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM actors WHERE id = $1 AND (localpart_persist \
             OR status = 'active' OR EXISTS (SELECT 1 FROM id_certs c \
             WHERE split_part(c.fid, '@', 1) = actors.localpart)))",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await
    }

    /// Replaces the SCIM-writable attributes. The localpart follows `userName` until the
    /// first ID-Cert was issued, unless the actor has a persisted manual override (core
    /// 6.3.1). `userName` is always stored as sent. Returns
    /// `None` if the actor does not exist or was deleted.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn replace(&self, id: Uuid, data: &ActorData) -> Result<Option<Actor>, sqlx::Error> {
        let sql = format!(
            "UPDATE actors SET external_id = $2, user_name = $3, \
             localpart = CASE WHEN localpart_persist OR status = 'active' OR EXISTS ( \
             SELECT 1 FROM id_certs c WHERE split_part(c.fid, '@', 1) = actors.localpart) \
             THEN localpart ELSE $4 END, \
             display_name = $5, given_name = $6, family_name = $7, email = $8, emails = $9, \
             active = $10, version = version + 1, updated_at = now() \
             WHERE id = $1 AND deleted_at IS NULL RETURNING {}",
            columns()
        );
        Ok(sqlx::query_as::<_, Row>(&sql)
            .bind(id)
            .bind(&data.external_id)
            .bind(&data.user_name)
            .bind(&data.localpart)
            .bind(&data.display_name)
            .bind(&data.given_name)
            .bind(&data.family_name)
            .bind(primary_email(&data.emails))
            .bind(Json(&data.emails))
            .bind(data.active)
            .fetch_optional(&self.pool)
            .await?
            .map(Into::into))
    }

    /// Deletes an actor by tombstoning it (SCIM `DELETE`). Returns whether an
    /// actor was deleted.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn delete(&self, id: Uuid) -> Result<bool, sqlx::Error> {
        let done = sqlx::query(
            "UPDATE actors SET deleted_at = now(), active = false, version = version + 1, \
             updated_at = now() WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Moves a pending actor to active, after its first ID-Cert was issued
    /// (core 6.5). Returns whether the status changed.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn mark_active(&self, id: Uuid) -> Result<bool, sqlx::Error> {
        let done = sqlx::query(
            "UPDATE actors SET status = 'active', version = version + 1, updated_at = now() \
             WHERE id = $1 AND deleted_at IS NULL AND status = 'pending'",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Sets whether the localpart ignores SCIM `userName` changes (the scope
    /// `p2:core:fid:manage:persist`, core 6.3.1).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn set_localpart_persist(&self, id: Uuid, persist: bool) -> Result<(), sqlx::Error> {
        sqlx::query(
            "UPDATE actors SET localpart_persist = $2 WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(id)
        .bind(persist)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Lists actors in creation order. `start` is 1-based. Returns the total
    /// number of matches and the requested page.
    ///
    /// # Errors
    ///
    /// Returns the database error, or a protocol error if the filter cannot be
    /// applied to actors.
    pub async fn list(
        &self,
        filter: Option<&Filter>,
        start: i64,
        count: i64,
    ) -> Result<(i64, Vec<Actor>), ListError> {
        let where_clause = |builder: &mut QueryBuilder<'_, Postgres>| -> Result<(), ListError> {
            // Automated actors are not the identity provider's users.
            builder.push(" FROM actors WHERE deleted_at IS NULL AND external_id NOT LIKE 'bot:%'");
            if let Some(filter) = filter {
                builder.push(" AND (");
                push_sql(filter, &user_column, builder).map_err(ListError::Filter)?;
                builder.push(")");
            }
            Ok(())
        };
        let mut total = QueryBuilder::<Postgres>::new("SELECT count(*)");
        where_clause(&mut total)?;
        let total: i64 = total.build_query_scalar().fetch_one(&self.pool).await?;

        let mut page = QueryBuilder::<Postgres>::new(format!("SELECT {}", columns()));
        where_clause(&mut page)?;
        page.push(" ORDER BY created_at, id OFFSET ")
            .push_bind((start - 1).max(0))
            .push(" LIMIT ")
            .push_bind(count.max(0));
        let rows: Vec<Row> = page.build_query_as().fetch_all(&self.pool).await?;
        Ok((total, rows.into_iter().map(Into::into).collect()))
    }
}

/// Why a list failed.
#[derive(Debug)]
pub enum ListError {
    /// The filter does not fit the resource.
    Filter(crate::scim::filter::FilterError),
    /// The database failed.
    Db(sqlx::Error),
}

impl From<sqlx::Error> for ListError {
    fn from(err: sqlx::Error) -> Self {
        Self::Db(err)
    }
}

fn primary_email(emails: &[Email]) -> Option<&str> {
    emails
        .iter()
        .find(|e| e.primary)
        .or_else(|| emails.first())
        .map(|e| e.value.as_str())
}

/// The name of the violated unique constraint, if the error is a unique
/// violation.
#[must_use]
pub fn unique_violation(err: &sqlx::Error) -> Option<&str> {
    match err {
        sqlx::Error::Database(db) if db.is_unique_violation() => {
            Some(db.constraint().unwrap_or_default())
        }
        _ => None,
    }
}
