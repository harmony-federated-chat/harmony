// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! SQL of the witnessed login: login attempts, authorization codes, session
//! records (core §6.4.1), sensitive action challenges (§6.6) and back-channel
//! logout replay protection. Secrets arrive here already hashed.

mod admin;

use harmony_core::auth::SessionRecord;
use sqlx::{PgConnection, PgPool, Row, postgres::PgRow};
use uuid::Uuid;

/// The most sign-ins, and the most key trials, that are open on the whole server.
pub(crate) const MAX_OPEN_STARTS: i64 = 10_000;

/// A login started by a client, waiting for the `IdP` callback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginAttempt {
    /// Nonce sent to the `IdP`; the ID token must echo it.
    pub nonce: String,
    /// The PKCE verifier of the upstream (home server to `IdP`) exchange.
    pub idp_code_verifier: String,
    /// The validated redirect URI of the public client.
    pub redirect_uri: String,
    /// The client's `state`, echoed back to it.
    pub client_state: Option<String>,
    /// The client's PKCE challenge.
    pub code_challenge: String,
    /// Label of the client.
    pub client_hint: Option<String>,
}

/// What the callback learned about the actor, to create a pending session.
#[derive(Clone, Debug)]
pub struct NewSession<'a> {
    /// The actor's FID.
    pub actor_fid: &'a str,
    /// OIDC issuer.
    pub iss: &'a str,
    /// OIDC subject.
    pub sub: &'a str,
    /// OIDC session ID (`sid`), if the `IdP` sent one.
    pub sid: Option<&'a str>,
    /// Scopes granted by the `IdP`.
    pub scopes: &'a str,
    /// Label of the client.
    pub client_hint: Option<&'a str>,
}

/// The authorization code bound to a new pending session.
#[derive(Clone, Debug)]
pub struct NewCode<'a> {
    /// SHA-256 of the code.
    pub code_hash: &'a [u8],
    /// The redirect URI it is bound to.
    pub redirect_uri: &'a str,
    /// The PKCE challenge it is bound to.
    pub code_challenge: &'a str,
    /// Lifetime in seconds.
    pub ttl_secs: i64,
}

/// A redeemed authorization code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedeemedCode {
    /// The pending session.
    pub session: Uuid,
    /// Redirect URI the code was bound to.
    pub redirect_uri: String,
    /// PKCE challenge the code was bound to.
    pub code_challenge: String,
}

/// The result of presenting an authorization code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodeOutcome {
    /// Valid; now marked as used.
    Redeemed(RedeemedCode),
    /// Unknown or expired.
    Invalid,
    /// Presented a second time; the session it created has been revoked. The caller ends
    /// what that session set up, if this presentation is the one that revoked it.
    Reused(Option<RevokedSession>),
}

/// A session that presented a valid HSAT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedSession {
    /// Record handle.
    pub id: Uuid,
    /// The actor's FID.
    pub actor_fid: String,
    /// Session ID from the ID-Cert, `None` while pending.
    pub session_id: Option<String>,
    /// Serial of the ID-Cert, `None` while pending.
    pub id_cert_serial: Option<u64>,
    /// OIDC issuer of the login.
    pub oidc_iss: String,
    /// OIDC subject of the login.
    pub oidc_sub: String,
    /// Scopes the `IdP` granted at login.
    pub scopes: Vec<String>,
}

/// A session revoked by a logout, with what is needed to tell the gateway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokedSession {
    /// Record handle.
    pub id: Uuid,
    /// The actor's FID.
    pub actor_fid: String,
    /// Session ID of the ID-Cert, if the session was active.
    pub session_id: Option<String>,
}

/// Access to the login and session tables.
#[derive(Clone, Debug)]
pub struct SessionRepo {
    pool: PgPool,
}

const RECORD_COLUMNS: &str = "id, session_id, id_cert_serial, \
    EXTRACT(EPOCH FROM issued_at)::bigint AS issued_at, \
    EXTRACT(EPOCH FROM last_seen_at)::bigint AS last_seen_at, \
    client_hint, initial_id_cert_issued, actor_fid";

/// Sessions that may authenticate: not revoked, token delivered, and either
/// active (ID-Cert not expired) or still pending and younger than a day.
pub(crate) const USABLE: &str = "revoked_at IS NULL AND token_hash IS NOT NULL AND \
    ((id_cert_expires_at IS NULL AND issued_at > now() - interval '1 day') \
     OR id_cert_expires_at > now())";

fn record(row: &PgRow, current: Option<Uuid>) -> Result<SessionRecord, sqlx::Error> {
    let id: Uuid = row.try_get("id")?;
    let serial: Option<i64> = row.try_get("id_cert_serial")?;
    Ok(SessionRecord {
        id: id.to_string(),
        session_id: row.try_get("session_id")?,
        id_cert_serial: serial.and_then(|s| u64::try_from(s).ok()),
        issued_at: u64::try_from(row.try_get::<i64, _>("issued_at")?).unwrap_or(0),
        last_seen_at: u64::try_from(row.try_get::<i64, _>("last_seen_at")?).unwrap_or(0),
        client_hint: row.try_get("client_hint")?,
        initial_id_cert_issued: row.try_get("initial_id_cert_issued")?,
        current: current == Some(id),
        fid: row.try_get("actor_fid")?,
    })
}

fn revoked(row: &PgRow) -> Result<RevokedSession, sqlx::Error> {
    Ok(RevokedSession {
        id: row.try_get("id")?,
        actor_fid: row.try_get("actor_fid")?,
        session_id: row.try_get("session_id")?,
    })
}

async fn insert_jti(
    conn: &mut PgConnection,
    iss: &str,
    jti: &str,
    ttl_secs: i64,
) -> Result<bool, sqlx::Error> {
    sqlx::query("DELETE FROM backchannel_jtis WHERE expires_at < now()")
        .execute(&mut *conn)
        .await?;
    let result = sqlx::query(
        "INSERT INTO backchannel_jtis (iss, jti, expires_at) \
         VALUES ($1, $2, now() + $3 * interval '1 second') ON CONFLICT DO NOTHING",
    )
    .bind(iss)
    .bind(jti)
    .bind(ttl_secs)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

async fn revoke_oidc(
    conn: &mut PgConnection,
    iss: &str,
    sub: Option<&str>,
    sid: Option<&str>,
) -> Result<Vec<RevokedSession>, sqlx::Error> {
    let rows = sqlx::query(
        "UPDATE sessions SET revoked_at = now() \
         WHERE oidc_iss = $1 AND revoked_at IS NULL \
           AND ($2::text IS NULL OR oidc_sub = $2) \
           AND ($3::text IS NULL OR oidc_sid = $3) \
         RETURNING id, actor_fid, session_id",
    )
    .bind(iss)
    .bind(sub)
    .bind(sid)
    .fetch_all(conn)
    .await?;
    rows.iter().map(revoked).collect()
}

impl SessionRepo {
    /// Creates the repository.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Stores a started login.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn create_login_attempt(
        &self,
        state_hash: &[u8],
        attempt: &LoginAttempt,
        ttl_secs: i64,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO login_attempts (state_hash, nonce, idp_code_verifier, redirect_uri, \
             client_state, code_challenge, client_hint, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, now() + $8 * interval '1 second')",
        )
        .bind(state_hash)
        .bind(&attempt.nonce)
        .bind(&attempt.idp_code_verifier)
        .bind(&attempt.redirect_uri)
        .bind(&attempt.client_state)
        .bind(&attempt.code_challenge)
        .bind(&attempt.client_hint)
        .bind(ttl_secs)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// A login attempt that is still waiting, left in place.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn login_attempt(
        &self,
        state_hash: &[u8],
    ) -> Result<Option<LoginAttempt>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT nonce, idp_code_verifier, redirect_uri, client_state, code_challenge, \
             client_hint FROM login_attempts WHERE state_hash = $1 AND expires_at > now()",
        )
        .bind(state_hash)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| {
            Ok(LoginAttempt {
                nonce: row.try_get("nonce")?,
                idp_code_verifier: row.try_get("idp_code_verifier")?,
                redirect_uri: row.try_get("redirect_uri")?,
                client_state: row.try_get("client_state")?,
                code_challenge: row.try_get("code_challenge")?,
                client_hint: row.try_get("client_hint")?,
            })
        })
        .transpose()
    }

    /// Consumes a login attempt (each state is single-use). Expired attempts
    /// are deleted and not returned.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn take_login_attempt(
        &self,
        state_hash: &[u8],
    ) -> Result<Option<LoginAttempt>, sqlx::Error> {
        let row = sqlx::query(
            "DELETE FROM login_attempts WHERE state_hash = $1 \
             RETURNING nonce, idp_code_verifier, redirect_uri, client_state, code_challenge, \
             client_hint, expires_at > now() AS live",
        )
        .bind(state_hash)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else { return Ok(None) };
        if !row.try_get::<bool, _>("live")? {
            return Ok(None);
        }
        Ok(Some(LoginAttempt {
            nonce: row.try_get("nonce")?,
            idp_code_verifier: row.try_get("idp_code_verifier")?,
            redirect_uri: row.try_get("redirect_uri")?,
            client_state: row.try_get("client_state")?,
            code_challenge: row.try_get("code_challenge")?,
            client_hint: row.try_get("client_hint")?,
        }))
    }

    /// Commits a pending session record together with its authorization code,
    /// before the code is delivered (core §6.4.1).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn create_pending_session(
        &self,
        new: &NewSession<'_>,
        code: &NewCode<'_>,
    ) -> Result<Uuid, sqlx::Error> {
        let id = Uuid::new_v4();
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO sessions (id, actor_fid, oidc_iss, oidc_sub, oidc_sid, oidc_scopes, \
             client_hint) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(id)
        .bind(new.actor_fid)
        .bind(new.iss)
        .bind(new.sub)
        .bind(new.sid)
        .bind(new.scopes)
        .bind(new.client_hint)
        .execute(&mut *tx)
        .await?;
        // The first sign-in while a login link is outstanding is attributed to it; an
        // administrator's link wins, so that it is never taken for one the user made.
        let link: Option<(String, Option<Uuid>)> = sqlx::query_as(
            "UPDATE login_links SET session_record = $1 WHERE id = \
             (SELECT id FROM login_links WHERE oidc_sub = $2 AND session_record IS NULL \
              AND expires_at > now() ORDER BY kind = 'admin' DESC, created_at LIMIT 1 FOR UPDATE) \
             RETURNING kind, created_by_session",
        )
        .bind(id)
        .bind(new.sub)
        .fetch_optional(&mut *tx)
        .await?;
        let (method, approver) = match link {
            Some((kind, _)) if kind == "admin" => ("admin_link", None),
            Some((_, by)) => ("new_device_link", by),
            None => ("browser", None),
        };
        sqlx::query("UPDATE sessions SET sign_in_method = $2, sign_in_approver = $3 WHERE id = $1")
            .bind(id)
            .bind(method)
            .bind(approver)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO auth_codes (code_hash, session_id, redirect_uri, code_challenge, \
             expires_at) VALUES ($1, $2, $3, $4, now() + $5 * interval '1 second')",
        )
        .bind(code.code_hash)
        .bind(id)
        .bind(code.redirect_uri)
        .bind(code.code_challenge)
        .bind(code.ttl_secs)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Marks an authorization code as used. A second presentation revokes the
    /// session the code created (RFC 6749 §4.1.2).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn redeem_code(&self, code_hash: &[u8]) -> Result<CodeOutcome, sqlx::Error> {
        let row = sqlx::query(
            "UPDATE auth_codes SET used_at = now() \
             WHERE code_hash = $1 AND used_at IS NULL AND expires_at > now() \
             RETURNING session_id, redirect_uri, code_challenge",
        )
        .bind(code_hash)
        .fetch_optional(&self.pool)
        .await?;
        if let Some(row) = row {
            return Ok(CodeOutcome::Redeemed(RedeemedCode {
                session: row.try_get("session_id")?,
                redirect_uri: row.try_get("redirect_uri")?,
                code_challenge: row.try_get("code_challenge")?,
            }));
        }
        let reused = sqlx::query(
            "UPDATE sessions SET revoked_at = now() WHERE revoked_at IS NULL AND id = \
             (SELECT session_id FROM auth_codes WHERE code_hash = $1 AND used_at IS NOT NULL) \
             RETURNING id, actor_fid, session_id",
        )
        .bind(code_hash)
        .fetch_optional(&self.pool)
        .await?;
        let was_used: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM auth_codes WHERE code_hash = $1 AND used_at IS NOT NULL)",
        )
        .bind(code_hash)
        .fetch_one(&self.pool)
        .await?;
        Ok(if reused.is_some() || was_used {
            CodeOutcome::Reused(reused.as_ref().map(revoked).transpose()?)
        } else {
            CodeOutcome::Invalid
        })
    }

    /// Stores the hash of the HSAT of a pending session and returns the
    /// record. It happens before the token is delivered, and only once per
    /// session.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn set_token(
        &self,
        session: Uuid,
        token_hash: &[u8],
    ) -> Result<Option<SessionRecord>, sqlx::Error> {
        let row = sqlx::query(&format!(
            "UPDATE sessions SET token_hash = $2 \
             WHERE id = $1 AND token_hash IS NULL AND revoked_at IS NULL RETURNING {RECORD_COLUMNS}"
        ))
        .bind(session)
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(|r| record(r, Some(session))).transpose()
    }

    /// Revokes a session whose code exchange failed.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn revoke_by_id(&self, session: Uuid) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL")
            .bind(session)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Finds the session of an HSAT hash and updates `last_seen_at`.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn authenticate(
        &self,
        token_hash: &[u8],
    ) -> Result<Option<AuthenticatedSession>, sqlx::Error> {
        let row = sqlx::query(&format!(
            "UPDATE sessions SET last_seen_at = now() WHERE token_hash = $1 AND {USABLE} \
             RETURNING id, actor_fid, session_id, id_cert_serial, oidc_iss, oidc_sub, oidc_scopes"
        ))
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else { return Ok(None) };
        let serial: Option<i64> = row.try_get("id_cert_serial")?;
        let scopes: String = row.try_get("oidc_scopes")?;
        Ok(Some(AuthenticatedSession {
            id: row.try_get("id")?,
            actor_fid: row.try_get("actor_fid")?,
            session_id: row.try_get("session_id")?,
            id_cert_serial: serial.and_then(|s| u64::try_from(s).ok()),
            oidc_iss: row.try_get("oidc_iss")?,
            oidc_sub: row.try_get("oidc_sub")?,
            scopes: scopes.split_whitespace().map(str::to_owned).collect(),
        }))
    }

    /// The usable sessions of an actor, newest first. `current` is flagged.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn list(
        &self,
        actor_fid: &str,
        current: Uuid,
    ) -> Result<Vec<SessionRecord>, sqlx::Error> {
        let rows = sqlx::query(&format!(
            "SELECT {RECORD_COLUMNS} FROM sessions WHERE actor_fid = $1 AND {USABLE} \
             ORDER BY issued_at DESC, id"
        ))
        .bind(actor_fid)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(|r| record(r, Some(current))).collect()
    }

    /// Revokes one session of an actor. `None` if it is not theirs or already
    /// revoked.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn revoke(
        &self,
        actor_fid: &str,
        id: Uuid,
    ) -> Result<Option<RevokedSession>, sqlx::Error> {
        let row = sqlx::query(
            "UPDATE sessions SET revoked_at = now() \
             WHERE id = $1 AND actor_fid = $2 AND revoked_at IS NULL \
             RETURNING id, actor_fid, session_id",
        )
        .bind(id)
        .bind(actor_fid)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(revoked).transpose()
    }

    /// Revokes all sessions of an actor, except `keep`.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn revoke_all(
        &self,
        actor_fid: &str,
        keep: Option<Uuid>,
    ) -> Result<Vec<RevokedSession>, sqlx::Error> {
        let rows = sqlx::query(
            "UPDATE sessions SET revoked_at = now() \
             WHERE actor_fid = $1 AND revoked_at IS NULL AND ($2::uuid IS NULL OR id <> $2) \
             RETURNING id, actor_fid, session_id",
        )
        .bind(actor_fid)
        .bind(keep)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(revoked).collect()
    }

    /// Revokes the session of an actor that uses the session ID of an ID-Cert,
    /// for the invalidation of that certificate (core §9.2).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn revoke_by_session_id(
        &self,
        actor_fid: &str,
        session_id: &str,
    ) -> Result<Vec<RevokedSession>, sqlx::Error> {
        let rows = sqlx::query(
            "UPDATE sessions SET revoked_at = now() \
             WHERE actor_fid = $1 AND session_id = $2 AND revoked_at IS NULL \
             RETURNING id, actor_fid, session_id",
        )
        .bind(actor_fid)
        .bind(session_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(revoked).collect()
    }

    /// Revokes the sessions a back-channel logout names: those with this
    /// `sid`, or, without a `sid`, all of the subject's.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn revoke_by_oidc(
        &self,
        iss: &str,
        sub: Option<&str>,
        sid: Option<&str>,
    ) -> Result<Vec<RevokedSession>, sqlx::Error> {
        revoke_oidc(&mut *self.pool.acquire().await?, iss, sub, sid).await
    }

    /// A back-channel logout as one step: remembers its `jti` and revokes the sessions, or
    /// does neither, so that a failed logout can be sent again. `None` if the `jti` was used.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn logout_once(
        &self,
        iss: &str,
        jti: &str,
        ttl_secs: i64,
        sub: Option<&str>,
        sid: Option<&str>,
    ) -> Result<Option<Vec<RevokedSession>>, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        if !insert_jti(&mut tx, iss, jti, ttl_secs).await? {
            return Ok(None);
        }
        let revoked = revoke_oidc(&mut tx, iss, sub, sid).await?;
        tx.commit().await?;
        Ok(Some(revoked))
    }

    /// Atomically consumes the one-time initial ID-Cert allowance and binds
    /// the session ID and serial (core §6.4.1). `false` if the allowance was
    /// used already, the session is revoked, or it does not exist. A rejected
    /// ID-CSR must not call this, so it does not consume the allowance.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn consume_initial_allowance(
        &self,
        session: Uuid,
        session_id: &str,
        serial: u64,
        cert_not_after_unix: u64,
    ) -> Result<bool, sqlx::Error> {
        let result = sqlx::query(
            "UPDATE sessions SET initial_id_cert_issued = true, session_id = $2, \
             id_cert_serial = $3, id_cert_expires_at = to_timestamp($4::double precision) \
             WHERE id = $1 AND NOT initial_id_cert_issued AND revoked_at IS NULL",
        )
        .bind(session)
        .bind(session_id)
        .bind(i64::try_from(serial).unwrap_or(i64::MAX))
        .bind(i64::try_from(cert_not_after_unix).unwrap_or(i64::MAX))
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    /// Records a renewed ID-Cert of a session: its serial, and its end if that is later than
    /// the one on record. A session works while its latest certificate is valid, so without
    /// this a session would end when its first certificate expired, however often the client
    /// renewed. `false` if the actor has no live session with this session ID.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn extend_id_cert(
        &self,
        actor_fid: &str,
        session_id: &str,
        serial: u64,
        cert_not_after_unix: u64,
    ) -> Result<bool, sqlx::Error> {
        let result = sqlx::query(
            "UPDATE sessions SET id_cert_serial = $3, \
             id_cert_expires_at = GREATEST(id_cert_expires_at, to_timestamp($4::double precision)) \
             WHERE actor_fid = $1 AND session_id = $2 AND revoked_at IS NULL",
        )
        .bind(actor_fid)
        .bind(session_id)
        .bind(i64::try_from(serial).unwrap_or(i64::MAX))
        .bind(i64::try_from(cert_not_after_unix).unwrap_or(i64::MAX))
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    /// Stores a challenge nonce for a session (core §6.6.1).
    ///
    /// # Errors
    ///
    /// Returns the database error; a duplicate nonce is a unique violation.
    pub async fn create_challenge(
        &self,
        nonce: &str,
        session: Uuid,
        ttl_secs: i64,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO sensitive_challenges (nonce, session_id, expires_at) \
             VALUES ($1, $2, now() + $3 * interval '1 second')",
        )
        .bind(nonce)
        .bind(session)
        .bind(ttl_secs)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Consumes a challenge nonce, once, if it belongs to the session and has
    /// not expired. The row stays so the nonce is never issued again.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn consume_challenge(&self, nonce: &str, session: Uuid) -> Result<bool, sqlx::Error> {
        let result = sqlx::query(
            "UPDATE sensitive_challenges SET used_at = now() \
             WHERE nonce = $1 AND session_id = $2 AND used_at IS NULL AND expires_at > now()",
        )
        .bind(nonce)
        .bind(session)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    /// Whether the session consumed a challenge (passed a sensitive action check) in the last
    /// `secs` seconds.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn confirmed_within(&self, session: Uuid, secs: i64) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM sensitive_challenges \
             WHERE session_id = $1 AND used_at > now() - $2 * interval '1 second')",
        )
        .bind(session)
        .bind(secs)
        .fetch_one(&self.pool)
        .await
    }

    /// Remembers a logout token ID. `false` means it was seen before (replay).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn remember_jti(
        &self,
        iss: &str,
        jti: &str,
        ttl_secs: i64,
    ) -> Result<bool, sqlx::Error> {
        insert_jti(&mut *self.pool.acquire().await?, iss, jti, ttl_secs).await
    }
}
