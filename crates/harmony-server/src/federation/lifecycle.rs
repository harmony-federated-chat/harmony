// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What follows when an ID-Cert stops being valid (core §9.1, §9.2, §9.7) and
//! the periodic status checks that find out (harmony-chat §3.2 step 4).

use std::time::Duration;

use harmony_core::{
    certs::Serial,
    fid::Fid,
    gateway::{ActorCertificateInvalidation, CloseCode, ServerPayload},
    session_id::SessionId,
};

use super::{fsat::ForeignSession, resolver::CertStatus};
use crate::{
    AppState, error::ApiError, gateway::SessionKey, identity::now_secs, repo::sessions::SessionRepo,
};

/// Longest pause between two runs of the re-check task.
const MAX_TICK: Duration = Duration::from_secs(300);
/// How often connections with an expired certificate of this server are closed.
const EXPIRY_TICK: Duration = Duration::from_secs(60);

/// Ends foreign sessions whose token was revoked in the database: the gateway
/// connection is closed and the device is retired from chat, so it is removed
/// from the groups it was in (harmony-chat §3.2).
pub async fn end_foreign_sessions(state: &AppState, sessions: &[ForeignSession]) {
    for s in sessions {
        state
            .gateway
            .hub()
            .terminate_session(
                &SessionKey::new(s.fid.clone(), s.session_id.clone()),
                CloseCode::NotAuthenticated,
                "certificate invalidated",
            )
            .await;
        // The chat extension owns this table; retiring the device is what
        // makes the host drop it from MLS groups on the next reconcile.
        if let Err(err) =
            sqlx::query("UPDATE chat_devices SET retired = true WHERE fid = $1 AND session_id = $2")
                .bind(s.fid.to_string())
                .bind(s.session_id.as_str())
                .execute(&state.pool)
                .await
        {
            tracing::warn!(error = %err, "could not retire a foreign device");
        }
        if let Some(hooks) = state.gateway.hooks() {
            hooks
                .device_retired(&SessionKey::new(s.fid.clone(), s.session_id.clone()))
                .await;
        }
    }
}

/// A foreign certificate is known to be invalid: remember it, end the
/// sessions that use it. Returns how many sessions ended.
pub async fn certificate_invalidated(
    state: &AppState,
    fid: &Fid,
    serial: &Serial,
    since: u64,
) -> usize {
    let federation = &state.federation;
    federation
        .resolver
        .mark_invalidated(fid, serial, since)
        .await;
    // A session in continuity mode is not ended by a revocation but downgraded to the baseline
    // profile (core §11.2.2): the actor keeps the ability to migrate its content.
    let mut downgraded = 0;
    for s in federation
        .sessions
        .active_for_cert(fid, &serial.to_decimal())
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|s| s.continuity.is_some())
    {
        super::continuity::downgrade(state, &s).await;
        downgraded += 1;
    }
    let ended = federation
        .sessions
        .revoke_cert(
            fid,
            &serial.to_decimal(),
            "certificate invalidated",
            now_secs(),
        )
        .await
        .unwrap_or_else(|err| {
            tracing::error!(error = %err, "could not revoke foreign sessions");
            Vec::new()
        });
    end_foreign_sessions(state, &ended).await;
    ended.len() + downgraded
}

/// Checks the status of foreign devices whose certificate was last confirmed
/// more than the configured interval ago (or whose token expired) and ends
/// the sessions of those that are no longer valid. Returns how many ended.
pub async fn recheck_due(state: &AppState) -> usize {
    let federation = &state.federation;
    let now = now_secs();
    let before = now.saturating_sub(federation.config.recheck_interval.as_secs());
    let due = match federation.sessions.due_for_check(before, now).await {
        Ok(due) => due,
        Err(err) => {
            tracing::error!(error = %err, "foreign session re-check failed");
            return 0;
        }
    };
    let mut ended = Vec::new();
    for (session, expired) in due {
        // Sessions in continuity mode are the continuity sweep's: they are downgraded, not ended.
        if session.continuity.is_some() {
            continue;
        }
        // A blocked server's sessions are ended by the block, which does not retire devices.
        if !federation.policy.permits(&session.fid.host()) {
            continue;
        }
        let fate = if expired {
            Some("token expired")
        } else {
            match Serial::from_decimal(&session.cert_serial) {
                None => Some("bad serial"),
                Some(serial) => match federation
                    .resolver
                    .actor_status(&session.fid, &serial, true)
                    .await
                {
                    CertStatus::Current(_) => {
                        let _ = federation.sessions.touch_checked(session.id, now).await;
                        None
                    }
                    CertStatus::Revoked => Some("certificate invalidated"),
                    CertStatus::Rejected => Some("certificate no longer valid"),
                    // Cannot ask: keep the session, ask again next time.
                    CertStatus::Unavailable => None,
                },
            }
        };
        // Asked again: the block may have come while the home server was asked.
        if let Some(reason) = fate
            && federation.policy.permits(&session.fid.host())
            && federation
                .sessions
                .revoke(session.id, reason, now)
                .await
                .is_ok()
        {
            tracing::info!(fid = %session.fid, reason, "foreign session ended");
            ended.push(session);
        }
    }
    end_foreign_sessions(state, &ended).await;
    ended.len()
}

/// Closes the connections of local sessions whose ID-Cert ran out. Returns how many.
pub async fn end_expired_local(state: &AppState) -> usize {
    let hub = state.gateway.hub();
    let (fids, sessions): (Vec<String>, Vec<String>) = hub
        .session_keys()
        .iter()
        .map(|k| (k.fid.to_string(), k.session.to_string()))
        .unzip();
    if fids.is_empty() {
        return 0;
    }
    // Foreign sessions have no row here: theirs are `recheck_due`'s.
    let expired: Vec<(String, String)> = match sqlx::query_as(
        "SELECT actor_fid, session_id FROM sessions \
         WHERE (actor_fid, session_id) IN (SELECT * FROM unnest($1::text[], $2::text[])) \
         GROUP BY actor_fid, session_id \
         HAVING bool_and(revoked_at IS NOT NULL OR COALESCE(id_cert_expires_at <= now(), false))",
    )
    .bind(fids)
    .bind(sessions)
    .fetch_all(&state.pool)
    .await
    {
        Ok(expired) => expired,
        Err(err) => {
            tracing::error!(error = %err, "could not look for expired certificates");
            return 0;
        }
    };
    for (fid, session) in &expired {
        if let (Ok(fid), Ok(session)) = (fid.parse(), session.parse()) {
            hub.terminate_session(
                &SessionKey::new(fid, session),
                CloseCode::NotAuthenticated,
                "certificate expired",
            )
            .await;
        }
    }
    expired.len()
}

/// Starts the task that re-checks foreign devices for the life of the process.
#[must_use]
pub fn spawn_recheck(state: &AppState) -> tokio::task::JoinHandle<()> {
    let state = state.clone();
    tokio::spawn(async move {
        let period =
            (state.federation.config.recheck_interval / 4).clamp(Duration::from_secs(1), MAX_TICK);
        let mut ticker = tokio::time::interval(period);
        // Expiry has its own, short one: the query is cheap, and the re-check may be hours.
        let mut expiry = tokio::time::interval(period.min(EXPIRY_TICK));
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    recheck_due(&state).await;
                }
                _ = expiry.tick() => {
                    end_expired_local(&state).await;
                    // One that connected while a block was being made.
                    super::blocks::end_connections(&state).await;
                }
            }
        }
    })
}

/// Tells the actor's other sessions that `serial` was invalidated (core
/// §10.7.6): the event the actor's own signature makes possible.
pub async fn announce_invalidation(
    state: &AppState,
    key: &SessionKey,
    event: ActorCertificateInvalidation,
) -> usize {
    let envelope = ServerPayload::ActorCertificateInvalidation(event).to_envelope(None);
    state
        .gateway
        .hub()
        .publish_to_actor(&key.fid, Some(&key.session), &envelope)
        .await
}

/// An actor of this server revoked an ID-Cert, signed by the certificate's own
/// key: every certificate of that session is invalidated at `at`, the session
/// record is revoked, the gateway connection closed, and, with the signed
/// `event`, the actor's other sessions are told (§10.7.6).
///
/// # Errors
///
/// The database error.
pub async fn revoke_local_session(
    state: &AppState,
    fid: &Fid,
    session: &SessionId,
    at: u64,
    event: Option<ActorCertificateInvalidation>,
) -> Result<(), ApiError> {
    state
        .actor_certs()
        .invalidate_session(fid, session, at, None)
        .await?;
    SessionRepo::new(state.pool.clone())
        .revoke_by_session_id(&fid.to_string(), session.as_str())
        .await?;
    let key = SessionKey::new(fid.clone(), session.clone());
    // Extensions drop what they hold for the device at once (voice ends with `permission`).
    if let Some(hooks) = state.gateway.hooks() {
        hooks.device_retired(&key).await;
    }
    state
        .gateway
        .hub()
        .terminate_session(&key, CloseCode::NotAuthenticated, "session revoked")
        .await;
    if let Some(event) = event {
        announce_invalidation(state, &key, event).await;
    }
    Ok(())
}
