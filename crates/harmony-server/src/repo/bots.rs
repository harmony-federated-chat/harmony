// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Automated actors (core §6.9) and their API keys. A bot is an `actors` row plus a `bots` row
//! that names its owner; keys are stored as hashes and every session a key makes is recorded,
//! so that revoking a key (or deleting the bot) ends them.

use sqlx::{PgPool, Row};
use uuid::Uuid;

use super::sessions::RevokedSession;

/// The identity provider name of bot sessions (`oidc_iss`): no identity provider is involved.
pub const BOT_ISS: &str = "harmony:bot";

/// How many bots one person may own.
pub const MAX_BOTS_PER_OWNER: i64 = 25;
/// How many live keys one bot may have.
pub const MAX_KEYS_PER_BOT: i64 = 10;
/// Live sessions of one bot; a newer login ends the oldest ones past this.
pub const MAX_SESSIONS_PER_BOT: i64 = 50;

/// A bot as listed to its owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BotRow {
    /// The bot's id.
    pub id: Uuid,
    /// The owner's FID.
    pub owner_fid: String,
    /// The FID localpart.
    pub localpart: String,
    /// The display name.
    pub name: String,
    /// Creation time, UNIX seconds.
    pub created_at: i64,
}

/// An API key without its secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRow {
    /// The key's id.
    pub id: Uuid,
    /// The owner's label.
    pub name: String,
    /// The last characters of the key.
    pub hint: String,
    /// Creation time, UNIX seconds.
    pub created_at: i64,
    /// Last time the key was exchanged, UNIX seconds.
    pub last_used_at: Option<i64>,
}

/// A new key to store.
#[derive(Clone, Debug)]
pub struct NewKey<'a> {
    /// The key's id.
    pub id: Uuid,
    /// The owner's label.
    pub name: &'a str,
    /// SHA-256 of the secret.
    pub hash: &'a [u8],
    /// The last characters of the secret.
    pub hint: &'a str,
}

/// What a valid key stands for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyOwner {
    /// The bot.
    pub bot: Uuid,
    /// The key.
    pub key: Uuid,
    /// The bot's localpart.
    pub localpart: String,
}

/// Why a bot or key was not stored.
#[derive(Debug)]
pub enum CreateError {
    /// The username (FID) is taken, now or in the past.
    Taken,
    /// The owner has the maximum number of bots or the bot of keys.
    Limit,
    /// The database failed.
    Db(sqlx::Error),
}

impl From<sqlx::Error> for CreateError {
    fn from(err: sqlx::Error) -> Self {
        if super::unique_violation(&err).is_some() {
            Self::Taken
        } else {
            Self::Db(err)
        }
    }
}

/// Access to bots and their keys.
#[derive(Clone, Debug)]
pub struct BotRepo {
    pool: PgPool,
}

const SESSION_REVOKE: &str = "UPDATE sessions SET revoked_at = now() WHERE revoked_at IS NULL \
     AND id IN (SELECT session_id FROM bot_sessions WHERE key_id = ANY($1)) \
     RETURNING id, actor_fid, session_id";

fn revoked(rows: &[sqlx::postgres::PgRow]) -> Result<Vec<RevokedSession>, sqlx::Error> {
    rows.iter()
        .map(|row| {
            Ok(RevokedSession {
                id: row.try_get("id")?,
                actor_fid: row.try_get("actor_fid")?,
                session_id: row.try_get("session_id")?,
            })
        })
        .collect()
}

impl BotRepo {
    /// Creates the repository.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Makes the account, the bot and its first key.
    ///
    /// # Errors
    ///
    /// [`CreateError::Taken`] if the localpart (or its account) exists, [`CreateError::Limit`]
    /// if the owner has too many bots.
    pub async fn create(
        &self,
        id: Uuid,
        owner_fid: &str,
        localpart: &str,
        name: &str,
        key: &NewKey<'_>,
    ) -> Result<(), CreateError> {
        let mut tx = self.pool.begin().await?;
        // Serialises one owner's creations, so the limit holds.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(owner_fid)
            .execute(&mut *tx)
            .await?;
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM bots WHERE owner_fid = $1 AND deleted_at IS NULL",
        )
        .bind(owner_fid)
        .fetch_one(&mut *tx)
        .await?;
        if count >= MAX_BOTS_PER_OWNER {
            return Err(CreateError::Limit);
        }
        sqlx::query(
            "INSERT INTO actors (id, external_id, user_name, localpart, display_name) \
             VALUES ($1, $2, $3, $3, $4)",
        )
        .bind(id)
        .bind(format!("bot:{id}"))
        .bind(localpart)
        .bind(name)
        .execute(&mut *tx)
        .await?;
        sqlx::query("INSERT INTO bots (id, owner_fid, localpart, name) VALUES ($1, $2, $3, $4)")
            .bind(id)
            .bind(owner_fid)
            .bind(localpart)
            .bind(name)
            .execute(&mut *tx)
            .await?;
        insert_key(&mut tx, id, key).await?;
        tx.commit().await?;
        Ok(())
    }

    /// The owner's live bots, oldest first.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn list(&self, owner_fid: &str) -> Result<Vec<BotRow>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT id, owner_fid, localpart, name, EXTRACT(EPOCH FROM created_at)::bigint AS at \
             FROM bots WHERE owner_fid = $1 AND deleted_at IS NULL ORDER BY created_at, id",
        )
        .bind(owner_fid)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(bot_row).collect()
    }

    /// One of the owner's live bots.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn get(&self, owner_fid: &str, id: Uuid) -> Result<Option<BotRow>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT id, owner_fid, localpart, name, EXTRACT(EPOCH FROM created_at)::bigint AS at \
             FROM bots WHERE id = $1 AND owner_fid = $2 AND deleted_at IS NULL",
        )
        .bind(id)
        .bind(owner_fid)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(bot_row).transpose()
    }

    /// The live keys of a bot.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn keys(&self, bot: Uuid) -> Result<Vec<KeyRow>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT id, name, hint, EXTRACT(EPOCH FROM created_at)::bigint AS at, \
             EXTRACT(EPOCH FROM last_used_at)::bigint AS used \
             FROM bot_keys WHERE bot_id = $1 AND revoked_at IS NULL ORDER BY created_at, id",
        )
        .bind(bot)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(KeyRow {
                    id: row.try_get("id")?,
                    name: row.try_get("name")?,
                    hint: row.try_get("hint")?,
                    created_at: row.try_get("at")?,
                    last_used_at: row.try_get("used")?,
                })
            })
            .collect()
    }

    /// Adds a key to a bot.
    ///
    /// # Errors
    ///
    /// [`CreateError::Limit`] with too many keys.
    pub async fn add_key(&self, bot: Uuid, key: &NewKey<'_>) -> Result<(), CreateError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(bot.to_string())
            .execute(&mut *tx)
            .await?;
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM bot_keys WHERE bot_id = $1 AND revoked_at IS NULL",
        )
        .bind(bot)
        .fetch_one(&mut *tx)
        .await?;
        if count >= MAX_KEYS_PER_BOT {
            return Err(CreateError::Limit);
        }
        insert_key(&mut tx, bot, key).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Revokes a key and ends the sessions it made. `None` if the bot has no such live key.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn revoke_key(
        &self,
        bot: Uuid,
        key: Uuid,
    ) -> Result<Option<Vec<RevokedSession>>, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        let found = sqlx::query(
            "UPDATE bot_keys SET revoked_at = now() \
             WHERE id = $1 AND bot_id = $2 AND revoked_at IS NULL",
        )
        .bind(key)
        .bind(bot)
        .execute(&mut *tx)
        .await?;
        if found.rows_affected() == 0 {
            return Ok(None);
        }
        let rows = sqlx::query(SESSION_REVOKE)
            .bind(vec![key])
            .fetch_all(&mut *tx)
            .await?;
        tx.commit().await?;
        revoked(&rows).map(Some)
    }

    /// Deletes a bot: its account becomes a tombstone (the FID is never reused), its keys stop
    /// working and its sessions end. `None` if the owner has no such bot.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn delete(
        &self,
        owner_fid: &str,
        id: Uuid,
    ) -> Result<Option<Vec<RevokedSession>>, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        let found = sqlx::query(
            "UPDATE bots SET deleted_at = now() \
             WHERE id = $1 AND owner_fid = $2 AND deleted_at IS NULL",
        )
        .bind(id)
        .bind(owner_fid)
        .execute(&mut *tx)
        .await?;
        if found.rows_affected() == 0 {
            return Ok(None);
        }
        sqlx::query(
            "UPDATE actors SET deleted_at = now(), active = false, version = version + 1, \
             updated_at = now() WHERE id = $1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        let keys: Vec<Uuid> = sqlx::query_scalar(
            "UPDATE bot_keys SET revoked_at = COALESCE(revoked_at, now()) \
             WHERE bot_id = $1 RETURNING id",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
        let rows = sqlx::query(SESSION_REVOKE)
            .bind(keys)
            .fetch_all(&mut *tx)
            .await?;
        tx.commit().await?;
        revoked(&rows).map(Some)
    }

    /// The bot a live key belongs to, and records that the key was used.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn authenticate_key(&self, hash: &[u8]) -> Result<Option<KeyOwner>, sqlx::Error> {
        let row = sqlx::query(
            "UPDATE bot_keys k SET last_used_at = now() FROM bots b, actors a \
             WHERE k.key_hash = $1 AND k.revoked_at IS NULL AND b.id = k.bot_id \
               AND b.deleted_at IS NULL AND a.id = b.id AND a.active AND a.deleted_at IS NULL \
             RETURNING k.id AS key, b.id AS bot, b.localpart",
        )
        .bind(hash)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| {
            Ok(KeyOwner {
                bot: row.try_get("bot")?,
                key: row.try_get("key")?,
                localpart: row.try_get("localpart")?,
            })
        })
        .transpose()
    }

    /// Makes a pending session for a bot (the caller then sets its HSAT, as the login does) and
    /// returns the sessions that were ended to stay below [`MAX_SESSIONS_PER_BOT`].
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn create_session(
        &self,
        owner: &KeyOwner,
        fid: &str,
        client_hint: Option<&str>,
    ) -> Result<(Uuid, Vec<RevokedSession>), sqlx::Error> {
        let id = Uuid::new_v4();
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO sessions (id, actor_fid, oidc_iss, oidc_sub, oidc_scopes, \
             client_hint, sign_in_method) VALUES ($1, $2, $3, $4, '', $5, 'bot')",
        )
        .bind(id)
        .bind(fid)
        .bind(BOT_ISS)
        .bind(owner.bot.to_string())
        .bind(client_hint)
        .execute(&mut *tx)
        .await?;
        sqlx::query("INSERT INTO bot_sessions (session_id, key_id) VALUES ($1, $2)")
            .bind(id)
            .bind(owner.key)
            .execute(&mut *tx)
            .await?;
        let rows = sqlx::query(
            "UPDATE sessions SET revoked_at = now() WHERE id IN ( \
                SELECT id FROM sessions WHERE actor_fid = $1 AND revoked_at IS NULL \
                ORDER BY issued_at DESC, id OFFSET $2) \
             RETURNING id, actor_fid, session_id",
        )
        .bind(fid)
        .bind(MAX_SESSIONS_PER_BOT)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok((id, revoked(&rows)?))
    }

    /// The number of live sessions of a bot.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn session_count(&self, fid: &str) -> Result<i64, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT count(*) FROM sessions WHERE actor_fid = $1 AND revoked_at IS NULL",
        )
        .bind(fid)
        .fetch_one(&self.pool)
        .await
    }
}

fn bot_row(row: &sqlx::postgres::PgRow) -> Result<BotRow, sqlx::Error> {
    Ok(BotRow {
        id: row.try_get("id")?,
        owner_fid: row.try_get("owner_fid")?,
        localpart: row.try_get("localpart")?,
        name: row.try_get("name")?,
        created_at: row.try_get("at")?,
    })
}

async fn insert_key(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    bot: Uuid,
    key: &NewKey<'_>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO bot_keys (id, bot_id, name, key_hash, hint) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(key.id)
    .bind(bot)
    .bind(key.name)
    .bind(key.hash)
    .bind(key.hint)
    .execute(&mut **tx)
    .await?;
    Ok(())
}
