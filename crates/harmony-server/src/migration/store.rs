// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The built-in message store: `migration_messages`.

use harmony_core::{certs::IdCert, fid::Fid, migration::MessageBatch};
use serde_json::Value;
use sqlx::{PgPool, Row};

use super::{Imported, MigrationHooks, ResignedMessage, StoredMessage};
use crate::{error::ApiError, gateway::BoxFuture};

fn serial(cert: &IdCert) -> Result<i64, sqlx::Error> {
    cert.serial()
        .to_decimal()
        .parse::<i64>()
        .map_err(|_| sqlx::Error::Decode("serial does not fit 63 bits".into()))
}

fn stored(row: &sqlx::postgres::PgRow) -> Result<StoredMessage, sqlx::Error> {
    let pem: String = row.try_get("id_cert")?;
    Ok(StoredMessage {
        id: row.try_get("message_id")?,
        cert: IdCert::from_pem(&pem).map_err(|e| sqlx::Error::Decode(e.to_string().into()))?,
        signature: row.try_get("signature")?,
        content: row.try_get::<Value, _>("content")?,
    })
}

/// Access to `migration_messages`.
#[derive(Clone, Debug)]
pub struct MessageRepo {
    pool: PgPool,
}

/// Messages of `owner` that have no re-signed variant (a row whose `resigned_from` is theirs).
const PENDING: &str = "owner_fid = $1 AND NOT EXISTS \
    (SELECT 1 FROM migration_messages v WHERE v.resigned_from = migration_messages.row_id)";

impl MessageRepo {
    /// Creates the repository.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Stores a message of `owner`, signed with `cert`. `false` if it is stored already.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn insert(
        &self,
        owner: &Fid,
        cert: &IdCert,
        id: &str,
        signature: &str,
        content: &Value,
    ) -> Result<bool, sqlx::Error> {
        Ok(sqlx::query(
            "INSERT INTO migration_messages (message_id, owner_fid, cert_serial, id_cert, signature, content) \
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(owner.to_string())
        .bind(serial(cert)?)
        .bind(cert.to_pem())
        .bind(signature)
        .bind(content)
        .execute(&self.pool)
        .await?
        .rows_affected()
            > 0)
    }

    async fn pending(
        &self,
        owner: &Fid,
        only: &[u64],
        limit: usize,
    ) -> Result<Vec<StoredMessage>, sqlx::Error> {
        let only: Vec<i64> = only.iter().filter_map(|s| i64::try_from(*s).ok()).collect();
        sqlx::query(&format!(
            "SELECT * FROM migration_messages WHERE {PENDING} \
             AND (cardinality($2::bigint[]) = 0 OR cert_serial = ANY($2)) ORDER BY row_id LIMIT $3"
        ))
        .bind(owner.to_string())
        .bind(&only)
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(stored)
        .collect()
    }
}

/// The built-in hooks over [`MessageRepo`].
#[derive(Clone, Debug)]
pub struct MessageStore {
    repo: MessageRepo,
}

impl MessageStore {
    /// The store on `pool`.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self {
            repo: MessageRepo::new(pool),
        }
    }
}

fn db(err: &sqlx::Error) -> ApiError {
    tracing::error!(error = %err, "migration message store failed");
    ApiError::new(crate::ErrorCode::Internal)
}

impl MigrationHooks for MessageStore {
    fn signing_certs<'a>(
        &'a self,
        owner: &'a Fid,
        only: &'a [u64],
    ) -> BoxFuture<'a, Result<Vec<IdCert>, ApiError>> {
        Box::pin(async move {
            let all = self
                .repo
                .pending(owner, only, usize::MAX >> 1)
                .await
                .map_err(|e| db(&e))?;
            let mut certs: Vec<IdCert> = Vec::new();
            for message in all {
                if !certs.iter().any(|c| c.serial() == message.cert.serial()) {
                    certs.push(message.cert);
                }
            }
            Ok(certs)
        })
    }

    fn pending<'a>(
        &'a self,
        owner: &'a Fid,
        only: &'a [u64],
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<StoredMessage>, ApiError>> {
        Box::pin(async move {
            self.repo
                .pending(owner, only, limit)
                .await
                .map_err(|e| db(&e))
        })
    }

    fn originals<'a>(
        &'a self,
        owner: &'a Fid,
        ids: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<StoredMessage>, ApiError>> {
        Box::pin(async move {
            sqlx::query(&format!(
                "SELECT * FROM migration_messages WHERE {PENDING} AND message_id = ANY($2)"
            ))
            .bind(owner.to_string())
            .bind(ids)
            .fetch_all(&self.repo.pool)
            .await
            .and_then(|rows| rows.iter().map(stored).collect())
            .map_err(|e| db(&e))
        })
    }

    fn apply<'a>(
        &'a self,
        owner: &'a Fid,
        new_owner: &'a Fid,
        messages: &'a [ResignedMessage],
    ) -> BoxFuture<'a, Result<(), ApiError>> {
        Box::pin(async move {
            let run = async {
                let mut tx = self.repo.pool.begin().await?;
                for message in messages {
                    let parent: Option<i64> = sqlx::query_scalar(&format!(
                        "SELECT row_id FROM migration_messages WHERE {PENDING} AND message_id = $2 \
                         FOR UPDATE"
                    ))
                    .bind(owner.to_string())
                    .bind(&message.id)
                    .fetch_optional(&mut *tx)
                    .await?;
                    let Some(parent) = parent else {
                        return Err(sqlx::Error::RowNotFound);
                    };
                    sqlx::query(
                        "INSERT INTO migration_messages (message_id, owner_fid, cert_serial, id_cert, \
                         signature, content, resigned_from) VALUES ($1, $2, $3, $4, $5, $6, $7)",
                    )
                    .bind(&message.id)
                    .bind(new_owner.to_string())
                    .bind(serial(&message.cert)?)
                    .bind(message.cert.to_pem())
                    .bind(&message.signature)
                    .bind(&message.content)
                    .bind(parent)
                    .execute(&mut *tx)
                    .await?;
                }
                tx.commit().await
            };
            run.await.map_err(|err| match err {
                sqlx::Error::RowNotFound => ApiError::new(crate::ErrorCode::Conflict)
                    .detail("a message was re-signed in the meantime"),
                sqlx::Error::Database(ref d) if d.is_unique_violation() => {
                    ApiError::new(crate::ErrorCode::Conflict)
                        .detail("a message was re-signed in the meantime")
                }
                other => db(&other),
            })
        })
    }

    fn export<'a>(&'a self, owner: &'a Fid) -> BoxFuture<'a, Result<Vec<StoredMessage>, ApiError>> {
        Box::pin(async move {
            sqlx::query("SELECT * FROM migration_messages WHERE owner_fid = $1 ORDER BY row_id")
                .bind(owner.to_string())
                .fetch_all(&self.repo.pool)
                .await
                .and_then(|rows| rows.iter().map(stored).collect())
                .map_err(|e| db(&e))
        })
    }

    fn import<'a>(
        &'a self,
        owner: &'a Fid,
        batches: &'a [(IdCert, MessageBatch)],
    ) -> BoxFuture<'a, Result<Imported, ApiError>> {
        Box::pin(async move {
            let mut out = Imported::default();
            for (cert, batch) in batches {
                for message in &batch.messages {
                    let fresh = self
                        .repo
                        .insert(
                            owner,
                            cert,
                            &message.id,
                            &message.signature,
                            &message.content,
                        )
                        .await
                        .map_err(|e| db(&e))?;
                    if fresh {
                        out.imported += 1;
                    } else {
                        out.skipped.push(message.id.clone());
                    }
                }
            }
            Ok(out)
        })
    }

    fn erase<'a>(&'a self, owner: &'a Fid) -> BoxFuture<'a, Result<(), ApiError>> {
        Box::pin(async move {
            sqlx::query("DELETE FROM migration_messages WHERE owner_fid = $1")
                .bind(owner.to_string())
                .execute(&self.repo.pool)
                .await
                .map(|_| ())
                .map_err(|e| db(&e))
        })
    }
}
