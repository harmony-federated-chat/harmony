// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! SCIM groups (`groups` and `group_members` tables).

use sqlx::{PgPool, Postgres, QueryBuilder};
use uuid::Uuid;

use super::actors::ListError;
use crate::scim::filter::{AttrPath, Column, ColumnKind, Filter, push_sql};

/// A stored group with its members.
#[derive(Clone, Debug)]
pub struct Group {
    /// The SCIM `id`.
    pub id: Uuid,
    /// The SCIM `externalId`.
    pub external_id: Option<String>,
    /// The display name.
    pub display_name: String,
    /// The member actors.
    pub members: Vec<Uuid>,
    /// SCIM `meta.version`.
    pub version: i64,
    /// Creation time, ISO 8601 UTC.
    pub created_at: String,
    /// Last change, ISO 8601 UTC.
    pub updated_at: String,
}

/// The attributes a SCIM client writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupData {
    /// The SCIM `externalId`.
    pub external_id: Option<String>,
    /// The display name.
    pub display_name: String,
    /// The member actors.
    pub members: Vec<Uuid>,
}

const TS: &str = r#"'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'"#;

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    external_id: Option<String>,
    display_name: String,
    version: i64,
    created_at: String,
    updated_at: String,
}

fn columns() -> String {
    format!(
        "id, external_id, display_name, version, \
         to_char(created_at AT TIME ZONE 'utc', {TS}) AS created_at, \
         to_char(updated_at AT TIME ZONE 'utc', {TS}) AS updated_at"
    )
}

/// The filterable attributes of a SCIM Group.
#[must_use]
pub fn group_column(path: &AttrPath) -> Option<Column> {
    match (path.name.as_str(), path.sub.as_deref()) {
        ("id", None) => Some(Column {
            sql: "id::text",
            kind: ColumnKind::ExactText,
        }),
        ("externalid", None) => Some(Column {
            sql: "external_id",
            kind: ColumnKind::ExactText,
        }),
        ("displayname", None) => Some(Column {
            sql: "display_name",
            kind: ColumnKind::Text,
        }),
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

/// Access to groups.
#[derive(Clone, Debug)]
pub struct GroupRepo {
    pool: PgPool,
}

impl GroupRepo {
    /// Creates the repository.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn with_members(&self, rows: Vec<Row>) -> Result<Vec<Group>, sqlx::Error> {
        let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
        let pairs: Vec<(Uuid, Uuid)> = sqlx::query_as(
            "SELECT m.group_id, m.actor_id FROM group_members m \
             JOIN actors a ON a.id = m.actor_id \
             WHERE m.group_id = ANY($1) AND a.deleted_at IS NULL ORDER BY m.actor_id",
        )
        .bind(&ids)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| Group {
                members: pairs
                    .iter()
                    .filter(|(g, _)| *g == r.id)
                    .map(|(_, a)| *a)
                    .collect(),
                id: r.id,
                external_id: r.external_id,
                display_name: r.display_name,
                version: r.version,
                created_at: r.created_at,
                updated_at: r.updated_at,
            })
            .collect())
    }

    /// Finds a group by its SCIM `id`.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn find_by_id(&self, id: Uuid) -> Result<Option<Group>, sqlx::Error> {
        let row =
            sqlx::query_as::<_, Row>(&format!("SELECT {} FROM groups WHERE id = $1", columns()))
                .bind(id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(self.with_members(row.into_iter().collect()).await?.pop())
    }

    /// Returns which of `ids` are existing, non-deleted actors.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn existing_actors(&self, ids: &[Uuid]) -> Result<Vec<Uuid>, sqlx::Error> {
        sqlx::query_scalar("SELECT id FROM actors WHERE id = ANY($1) AND deleted_at IS NULL")
            .bind(ids)
            .fetch_all(&self.pool)
            .await
    }

    async fn set_members(
        tx: &mut sqlx::Transaction<'_, Postgres>,
        group: Uuid,
        members: &[Uuid],
    ) -> Result<(), sqlx::Error> {
        sqlx::query("DELETE FROM group_members WHERE group_id = $1")
            .bind(group)
            .execute(&mut **tx)
            .await?;
        sqlx::query(
            "INSERT INTO group_members (group_id, actor_id) \
             SELECT $1, unnest($2::uuid[]) ON CONFLICT DO NOTHING",
        )
        .bind(group)
        .bind(members)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// Creates a group.
    ///
    /// # Errors
    ///
    /// Returns the database error; a clash on `externalId` is a unique violation.
    pub async fn create(&self, data: &GroupData) -> Result<Group, sqlx::Error> {
        let id = Uuid::new_v4();
        let mut tx = self.pool.begin().await?;
        sqlx::query("INSERT INTO groups (id, external_id, display_name) VALUES ($1, $2, $3)")
            .bind(id)
            .bind(&data.external_id)
            .bind(&data.display_name)
            .execute(&mut *tx)
            .await?;
        Self::set_members(&mut tx, id, &data.members).await?;
        tx.commit().await?;
        self.find_by_id(id).await?.ok_or(sqlx::Error::RowNotFound)
    }

    /// Replaces a group. `None` if it does not exist.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn replace(&self, id: Uuid, data: &GroupData) -> Result<Option<Group>, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        let done = sqlx::query(
            "UPDATE groups SET external_id = $2, display_name = $3, version = version + 1, \
             updated_at = now() WHERE id = $1",
        )
        .bind(id)
        .bind(&data.external_id)
        .bind(&data.display_name)
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() == 0 {
            return Ok(None);
        }
        Self::set_members(&mut tx, id, &data.members).await?;
        tx.commit().await?;
        self.find_by_id(id).await
    }

    /// Deletes a group (and its memberships). Returns whether it existed.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn delete(&self, id: Uuid) -> Result<bool, sqlx::Error> {
        let done = sqlx::query("DELETE FROM groups WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Lists groups in creation order. `start` is 1-based.
    ///
    /// # Errors
    ///
    /// Returns the database error, or a protocol error for an unusable filter.
    pub async fn list(
        &self,
        filter: Option<&Filter>,
        start: i64,
        count: i64,
    ) -> Result<(i64, Vec<Group>), ListError> {
        let where_clause = |builder: &mut QueryBuilder<'_, Postgres>| -> Result<(), ListError> {
            builder.push(" FROM groups WHERE true");
            if let Some(filter) = filter {
                builder.push(" AND (");
                push_sql(filter, &group_column, builder).map_err(ListError::Filter)?;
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
        Ok((total, self.with_members(rows).await?))
    }
}
