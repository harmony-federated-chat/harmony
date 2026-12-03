// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Repositories of the home server's own certificate and of the actor
//! certificates it issued.

use harmony_core::{
    certs::{IdCert, Serial},
    fid::Fid,
    session_id::SessionId,
};
use sqlx::{PgPool, Row, postgres::PgRow};

use super::IdentityError;

/// The home server's certificate (single row).
#[derive(Clone, Debug)]
pub struct ServerCertRepo {
    pool: PgPool,
}

impl ServerCertRepo {
    /// Creates the repository.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The stored certificate, if any.
    ///
    /// # Errors
    ///
    /// The database error, or [`IdentityError::Cert`] if the stored bytes are
    /// not a valid certificate.
    pub async fn get(&self) -> Result<Option<IdCert>, IdentityError> {
        let der: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT cert_der FROM server_identity WHERE id = 1")
                .fetch_optional(&self.pool)
                .await?;
        der.map(|der| IdCert::from_der(&der).map_err(|e| IdentityError::Cert(e.to_string())))
            .transpose()
    }

    /// Stores `cert` as the current one, replacing the old.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn replace(&self, cert: &IdCert) -> Result<(), IdentityError> {
        sqlx::query(
            "INSERT INTO server_identity (id, serial, cert_der, not_before, not_after) \
             VALUES (1, $1, $2, $3, $4) \
             ON CONFLICT (id) DO UPDATE SET serial = EXCLUDED.serial, \
             cert_der = EXCLUDED.cert_der, not_before = EXCLUDED.not_before, \
             not_after = EXCLUDED.not_after",
        )
        .bind(serial_to_i64(cert.serial())?)
        .bind(cert.as_der())
        .bind(secs(cert.validity().not_before)?)
        .bind(secs(cert.validity().not_after)?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Takes the next serial number from the server-wide sequence.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn next_serial(&self) -> Result<Serial, IdentityError> {
        next_serial(&self.pool).await
    }
}

pub(super) async fn next_serial(pool: &PgPool) -> Result<Serial, IdentityError> {
    let n: i64 = sqlx::query_scalar("SELECT nextval('id_cert_serial_seq')")
        .fetch_one(pool)
        .await?;
    u64::try_from(n)
        .ok()
        .and_then(|n| Serial::try_from(n).ok())
        .ok_or_else(|| IdentityError::Cert("serial sequence out of range".into()))
}

fn serial_to_i64(serial: &Serial) -> Result<i64, IdentityError> {
    let bytes = serial.as_be_bytes();
    if bytes.len() > 8 {
        return Err(IdentityError::Cert("serial does not fit 64 bits".into()));
    }
    let mut buf = [0u8; 8];
    buf[8 - bytes.len()..].copy_from_slice(bytes);
    i64::try_from(u64::from_be_bytes(buf))
        .map_err(|_| IdentityError::Cert("serial does not fit 63 bits".into()))
}

fn secs(t: u64) -> Result<i64, IdentityError> {
    i64::try_from(t).map_err(|_| IdentityError::Cert("time out of range".into()))
}

/// An issued actor certificate with the bookkeeping around it.
#[derive(Clone, Debug)]
pub struct StoredCert {
    /// The certificate.
    pub cert: IdCert,
    /// Whether this is the initial certificate of its session (§6.4.1).
    pub initial: bool,
    /// When it was invalidated early (§9.2), if it was.
    pub invalidated_at: Option<u64>,
}

/// Actor certificates.
#[derive(Clone, Debug)]
pub struct ActorCertRepo {
    pool: PgPool,
}

impl ActorCertRepo {
    /// Creates the repository.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Takes the next serial number.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn next_serial(&self) -> Result<Serial, IdentityError> {
        next_serial(&self.pool).await
    }

    /// Stores a certificate. `initial` marks the first one of a session; a
    /// second initial certificate for the same session is
    /// [`IdentityError::SessionExists`].
    ///
    /// # Errors
    ///
    /// As above, or the database error.
    pub async fn insert(
        &self,
        cert: &IdCert,
        fid: &Fid,
        session: &SessionId,
        initial: bool,
        now: u64,
    ) -> Result<(), IdentityError> {
        let result = sqlx::query(
            "INSERT INTO id_certs (serial, fid, session_id, cert_der, not_before, not_after, \
             initial, issued_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(serial_to_i64(cert.serial())?)
        .bind(fid.to_string())
        .bind(session.as_str())
        .bind(cert.as_der())
        .bind(secs(cert.validity().not_before)?)
        .bind(secs(cert.validity().not_after)?)
        .bind(initial)
        .bind(secs(now)?)
        .execute(&self.pool)
        .await;
        match result {
            Ok(_) => Ok(()),
            Err(sqlx::Error::Database(db)) if db.is_unique_violation() => {
                Err(IdentityError::SessionExists)
            }
            Err(err) => Err(err.into()),
        }
    }

    /// Removes a certificate again, for an issuance that failed after storing.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn delete(&self, serial: &Serial) -> Result<(), IdentityError> {
        sqlx::query("DELETE FROM id_certs WHERE serial = $1")
            .bind(serial_to_i64(serial)?)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// The newest certificate of a session.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn latest(
        &self,
        fid: &Fid,
        session: &SessionId,
    ) -> Result<Option<StoredCert>, IdentityError> {
        let row = sqlx::query(
            "SELECT cert_der, initial, invalidated_at FROM id_certs \
             WHERE fid = $1 AND session_id = $2 ORDER BY serial DESC LIMIT 1",
        )
        .bind(fid.to_string())
        .bind(session.as_str())
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(stored).transpose()
    }

    /// The certificate with this serial number, with its owner.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn by_serial(
        &self,
        serial: &Serial,
    ) -> Result<Option<(Fid, SessionId, StoredCert)>, IdentityError> {
        let Ok(number) = serial_to_i64(serial) else {
            return Ok(None);
        };
        let row = sqlx::query(
            "SELECT fid, session_id, cert_der, initial, invalidated_at FROM id_certs \
             WHERE serial = $1",
        )
        .bind(number)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else { return Ok(None) };
        let fid: String = row.try_get("fid")?;
        let session: String = row.try_get("session_id")?;
        let bad = || IdentityError::Cert("stored owner is invalid".into());
        Ok(Some((
            fid.parse().map_err(|_| bad())?,
            session.parse().map_err(|_| bad())?,
            stored(&row)?,
        )))
    }

    /// Invalidates (core §9.2) every certificate of the session that is not
    /// invalidated yet, with `at` as the time, except `keep`. Returns the
    /// serial numbers it invalidated.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn invalidate_session(
        &self,
        fid: &Fid,
        session: &SessionId,
        at: u64,
        keep: Option<&Serial>,
    ) -> Result<Vec<u64>, IdentityError> {
        let keep = keep.map(serial_to_i64).transpose()?;
        let serials: Vec<i64> = sqlx::query_scalar(
            "UPDATE id_certs SET invalidated_at = $3 \
             WHERE fid = $1 AND session_id = $2 AND invalidated_at IS NULL \
             AND ($4::bigint IS NULL OR serial <> $4) RETURNING serial",
        )
        .bind(fid.to_string())
        .bind(session.as_str())
        .bind(secs(at)?)
        .bind(keep)
        .fetch_all(&self.pool)
        .await?;
        Ok(serials
            .into_iter()
            .filter_map(|s| u64::try_from(s).ok())
            .collect())
    }

    /// Whether any certificate exists for the session.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn session_exists(
        &self,
        fid: &Fid,
        session: &SessionId,
    ) -> Result<bool, IdentityError> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM id_certs WHERE fid = $1 AND session_id = $2)",
        )
        .bind(fid.to_string())
        .bind(session.as_str())
        .fetch_one(&self.pool)
        .await?)
    }

    /// The certificates of an actor valid at `at` (inclusive), optionally only
    /// of one session, ordered by session ID and serial. With `active_only`,
    /// invalidated ones are left out.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn valid_at(
        &self,
        fid: &Fid,
        session: Option<&SessionId>,
        at: u64,
        active_only: bool,
    ) -> Result<Vec<StoredCert>, IdentityError> {
        let rows = sqlx::query(
            "SELECT cert_der, initial, invalidated_at FROM id_certs \
             WHERE fid = $1 AND ($2::text IS NULL OR session_id = $2) \
             AND not_before <= $3 AND not_after >= $3 \
             AND (NOT $4 OR invalidated_at IS NULL) \
             ORDER BY session_id, serial",
        )
        .bind(fid.to_string())
        .bind(session.map(SessionId::as_str))
        .bind(secs(at)?)
        .bind(active_only)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(stored).collect()
    }
}

fn stored(row: &PgRow) -> Result<StoredCert, IdentityError> {
    let der: Vec<u8> = row.try_get("cert_der")?;
    let invalidated: Option<i64> = row.try_get("invalidated_at")?;
    Ok(StoredCert {
        cert: IdCert::from_der(&der).map_err(|e| IdentityError::Cert(e.to_string()))?,
        initial: row.try_get("initial")?,
        invalidated_at: invalidated.and_then(|t| u64::try_from(t).ok()),
    })
}
