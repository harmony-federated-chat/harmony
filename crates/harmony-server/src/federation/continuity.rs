// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Continuity (core §11): what this server does for actors of other servers while their home
//! server cannot be reached.
//!
//! - [`facts_for`] and [`sweep`] run the state machine of `harmony_core::continuity` for every
//!   foreign session and send the mode change events (§11.3, opcode 13): restricted when the
//!   cache information ran out and the home server is deemed unreachable, back to normal when
//!   it answers, baseline when the certificate or the session ended.
//! - [`ContinuityGreeter`] reports a session's state when its gateway connection starts or
//!   resumes.
//! - [`resolve_pending`] resolves the messages accepted as `degradedContinuity` once evidence
//!   from the home server can be had (§11.4).
//! - [`save_cert`] and [`saved_cert`] keep copies of the certificates sessions use, which
//!   baseline sessions (§11.2.1) and resolution need when the cache cannot help.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use harmony_core::{
    certs::{IdCert, Serial},
    continuity::{ContinuityState, Facts, Resolution, resolve_degraded, uncovered},
    fid::Fid,
    gateway::{CloseCode, ContinuityModeChange, ContinuityProfile, Envelope, ServerPayload},
};
use sqlx::PgPool;
use uuid::Uuid;

use super::{
    fsat::{ForeignSession, FsatRepo, TokenKind},
    resolver::{CertResolver, CertStatus},
};
use crate::{
    AppState,
    gateway::{BoxFuture, Greeter, SessionKey},
    identity::now_secs,
};

fn secs(t: u64) -> i64 {
    i64::try_from(t).unwrap_or(i64::MAX)
}

/// Keeps a copy of `cert` and of the home server certificate `home` that vouched for it.
///
/// # Errors
///
/// The database error.
pub async fn save_cert(
    pool: &PgPool,
    fid: &Fid,
    cert: &IdCert,
    home: &IdCert,
    session_id: &str,
    now: u64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO foreign_certs (fid, cert_serial, session_id, cert_pem, home_pem, saved_at) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (fid, cert_serial) DO UPDATE SET home_pem = $5, saved_at = $6",
    )
    .bind(fid.to_string())
    .bind(cert.serial().to_decimal())
    .bind(session_id)
    .bind(cert.to_pem())
    .bind(home.to_pem())
    .bind(secs(now))
    .execute(pool)
    .await?;
    Ok(())
}

/// The saved copies of a certificate and of its home server certificate, if this server has
/// seen the certificate before.
pub async fn saved_cert(pool: &PgPool, fid: &Fid, serial: &Serial) -> Option<(IdCert, IdCert)> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT cert_pem, home_pem FROM foreign_certs WHERE fid = $1 AND cert_serial = $2",
    )
    .bind(fid.to_string())
    .bind(serial.to_decimal())
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    let (cert, home) = row?;
    Some((IdCert::from_pem(&cert).ok()?, IdCert::from_pem(&home).ok()?))
}

/// What is known about a session's certificate right now (§11.2.2). Asks the home server if the
/// cache information ran out, which counts as an attempt to reach it.
pub async fn facts_for(resolver: &CertResolver, s: &ForeignSession) -> Facts {
    let now = now_secs();
    let status = match Serial::from_decimal(&s.cert_serial) {
        Some(serial) => resolver.actor_status(&s.fid, &serial, false).await,
        None => CertStatus::Rejected,
    };
    Facts {
        cache_valid: matches!(status, CertStatus::Current(_)),
        home_unreachable: resolver.home_unreachable(&s.fid.host()),
        cert_expired: matches!(status, CertStatus::Rejected),
        cert_revoked: matches!(status, CertStatus::Revoked),
        session_valid: s.expires_at > now,
    }
}

fn state_of(s: &ForeignSession) -> ContinuityState {
    s.continuity
        .map_or(ContinuityState::Normal, ContinuityState::In)
}

fn envelope(event: ContinuityModeChange) -> Envelope {
    ServerPayload::ContinuityModeChange(event).to_envelope(None)
}

/// Sends the continuity state of sessions that identify or resume (core §11.3): the mode change
/// event first, then whatever the inner greeter has.
pub struct ContinuityGreeter {
    inner: Arc<dyn Greeter>,
    repo: FsatRepo,
    resolver: Arc<CertResolver>,
}

impl ContinuityGreeter {
    /// A greeter that adds the continuity event to `inner`'s.
    #[must_use]
    pub fn new(inner: Arc<dyn Greeter>, repo: FsatRepo, resolver: Arc<CertResolver>) -> Self {
        Self {
            inner,
            repo,
            resolver,
        }
    }

    async fn event(&self, key: &SessionKey) -> Option<Envelope> {
        let row = self.repo.for_device(&key.fid, &key.session).await.ok()??;
        // A baseline session reports baseline for as long as it lasts; the others are judged
        // now, so a session whose cache ran out a moment ago is not told it is normal.
        let state = if row.kind == TokenKind::Bsat {
            state_of(&row)
        } else {
            state_of(&row).next(&facts_for(&self.resolver, &row).await)
        };
        state
            .profile()
            .map(|profile| envelope(ContinuityModeChange::Entered { profile }))
    }
}

impl Greeter for ContinuityGreeter {
    fn greet<'a>(&'a self, session: &'a SessionKey) -> BoxFuture<'a, Vec<Envelope>> {
        Box::pin(async move {
            let mut events: Vec<Envelope> = self.event(session).await.into_iter().collect();
            events.extend(self.inner.greet(session).await);
            events
        })
    }

    fn resumed<'a>(&'a self, session: &'a SessionKey) -> BoxFuture<'a, Vec<Envelope>> {
        Box::pin(async move { self.event(session).await.into_iter().collect() })
    }
}

/// Applies a transition of one session: stores it and sends the event.
async fn transition(
    state: &AppState,
    s: &ForeignSession,
    before: ContinuityState,
    after: ContinuityState,
) -> bool {
    let repo = &state.federation.sessions;
    let key = SessionKey::new(s.fid.clone(), s.session_id.clone());
    let hub = state.gateway.hub();
    let now = now_secs();
    // Only the caller that changes the stored profile announces the transition: the periodic
    // sweep, an explicit one and the upgrade route can all find the same session.
    match repo
        .swap_continuity(s.id, before.profile(), after.profile())
        .await
    {
        Ok(true) => {}
        Ok(false) => return false,
        Err(err) => {
            tracing::error!(error = %err, "could not store a continuity transition");
            return false;
        }
    }
    let ended = match (s.kind, after) {
        // The FSAT of a downgraded session is invalidated (§11.2.2); the actor may get a BSAT.
        (TokenKind::Fsat, ContinuityState::In(ContinuityProfile::Baseline)) => {
            repo.revoke(s.id, "downgraded to the baseline profile", now)
                .await
        }
        (TokenKind::Bsat, ContinuityState::Normal) => {
            repo.revoke(s.id, "certificate valid again", now).await
        }
        _ => Ok(()),
    };
    if let Err(err) = ended {
        tracing::error!(error = %err, "could not end the session of a continuity transition");
    }
    let event = if s.kind == TokenKind::Bsat && after == ContinuityState::Normal {
        Some(ContinuityState::recovered())
    } else {
        ContinuityState::event(before, after)
    };
    tracing::info!(fid = %s.fid, ?before, ?after, "continuity mode changed");
    if let Some(hooks) = state.gateway.hooks() {
        hooks.continuity_changed(&key, after.profile()).await;
    }
    if let Some(event) = event {
        hub.publish_to_session(&key, envelope(event)).await;
    }
    if s.kind == TokenKind::Bsat && after == ContinuityState::Normal {
        // §11.2.1: a connection made with the BSAT is closed (4003) when the session ends.
        state
            .gateway
            .drop_session(&key, CloseCode::NotAuthenticated, "baseline session ended")
            .await;
    }
    true
}

/// Re-evaluates every foreign session and sends the mode change events that follow (core
/// §11.2). Returns how many sessions changed. Run periodically; it asks the home servers whose
/// cache information ran out, which is what counts attempts for §11.2.2.
pub async fn sweep(state: &AppState) -> usize {
    let federation = &state.federation;
    let now = now_secs();
    let mut changed = 0;
    for kind in [TokenKind::Fsat, TokenKind::Bsat] {
        let rows = match federation.sessions.active(kind).await {
            Ok(rows) => rows,
            Err(err) => {
                tracing::error!(error = %err, "continuity sweep failed");
                continue;
            }
        };
        for s in rows {
            if kind == TokenKind::Bsat && s.expires_at <= now {
                let _ = federation.sessions.revoke(s.id, "token expired", now).await;
                continue;
            }
            // A blocked server's sessions are ended by the block.
            if !federation.policy.permits(&s.fid.host()) {
                continue;
            }
            let before = state_of(&s);
            let facts = facts_for(&federation.resolver, &s).await;
            // Asked again: the block may have come while the home server was asked.
            if !federation.policy.permits(&s.fid.host()) {
                continue;
            }
            let after = before.next(&facts);
            if after != before && transition(state, &s, before, after).await {
                changed += 1;
            }
        }
    }
    changed
}

/// Downgrades a session in continuity mode to the baseline profile, for example because it was
/// told its certificate is revoked (core §11.2.2). The FSAT is invalidated.
pub async fn downgrade(state: &AppState, s: &ForeignSession) {
    let before = state_of(s);
    if before != ContinuityState::In(ContinuityProfile::Baseline) {
        let _ = transition(
            state,
            s,
            before,
            ContinuityState::In(ContinuityProfile::Baseline),
        )
        .await;
    }
}

/// Moves a session that passed an upgrade key trial to the availability profile and tells it
/// (core §11.2.3). The caller has seen the session in continuity mode (restricted), which the
/// sweep may not have recorded yet. `false` if the session is already in availability or is
/// a baseline session, or another transition got there first.
pub async fn upgrade(state: &AppState, s: &ForeignSession) -> bool {
    let before = state_of(s);
    if matches!(
        before,
        ContinuityState::In(ContinuityProfile::Availability | ContinuityProfile::Baseline)
    ) {
        return false;
    }
    transition(
        state,
        s,
        before,
        ContinuityState::In(ContinuityProfile::Availability),
    )
    .await
}

/// Applies the outcome of resolving a record to the thing it was about.
pub trait Applier: Send + Sync {
    /// The subject (`chat.message`, ...) `subject_id` is now `state`: `currentVerified` or
    /// `revoked`.
    fn apply<'a>(
        &'a self,
        subject: &'a str,
        subject_id: &'a str,
        state: &'a str,
    ) -> BoxFuture<'a, ()>;
}

type OpenRecord = (Uuid, String, i64);

/// Resolves the open resolution records (core §11.4) for which the home server's evidence can
/// be had now: asks, per certificate, for the window covering the newest send time, uses it for
/// every record it covers, and asks again for the rest. Records without usable evidence stay
/// `degradedContinuity`. Returns how many were reclassified.
pub async fn resolve_pending(state: &AppState, applier: &dyn Applier) -> usize {
    let pool = state.federation.sessions.pool();
    let rows: Vec<(Uuid, String, String, String, String, i64)> = match sqlx::query_as(
        "SELECT id, fid, cert_serial, subject, subject_id, sent_at FROM continuity_resolutions \
         WHERE resolved_state IS NULL ORDER BY fid, cert_serial, sent_at",
    )
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(err) => {
            tracing::error!(error = %err, "cannot read the resolution records");
            return 0;
        }
    };
    #[allow(clippy::type_complexity)]
    let mut groups: BTreeMap<(String, String), Vec<(OpenRecord, String, String)>> = BTreeMap::new();
    for (id, fid, serial, subject, subject_id, sent_at) in rows {
        groups.entry((fid.clone(), serial)).or_default().push((
            (id, fid, sent_at),
            subject,
            subject_id,
        ));
    }
    let mut resolved = 0;
    for ((fid, serial), records) in groups {
        let (Ok(fid), Some(serial)) = (fid.parse::<Fid>(), Serial::from_decimal(&serial)) else {
            continue;
        };
        let mut times: Vec<u64> = records
            .iter()
            .map(|((_, _, t), ..)| u64::try_from(*t).unwrap_or(0))
            .collect();
        while let Some(&newest) = uncovered(&times, None).first() {
            let evidence = match state
                .federation
                .resolver
                .evidence_at(&fid, &serial, newest)
                .await
            {
                Ok(evidence) => evidence,
                // Unreachable or no evidence: they stay degraded until a later attempt.
                Err(err) => {
                    tracing::debug!(fid = %fid, "no evidence for degraded messages: {err}");
                    break;
                }
            };
            let mut covered = Vec::new();
            for ((id, _, sent), subject, subject_id) in &records {
                let sent = u64::try_from(*sent).unwrap_or(0);
                if !times.contains(&sent) || !evidence.cache.covers(sent) {
                    continue;
                }
                let outcome =
                    resolve_degraded(sent, Some(&evidence.cache), &evidence.cert, &evidence.home);
                let label = match outcome {
                    Resolution::CurrentVerified => "currentVerified",
                    Resolution::Revoked => "revoked",
                    Resolution::Degraded => continue,
                };
                let stored = sqlx::query(
                    "UPDATE continuity_resolutions SET resolved_state = $2, resolved_at = $3 \
                     WHERE id = $1 AND resolved_state IS NULL",
                )
                .bind(id)
                .bind(label)
                .bind(secs(now_secs()))
                .execute(pool)
                .await;
                if stored.is_ok() {
                    applier.apply(subject, subject_id, label).await;
                    resolved += 1;
                    covered.push(sent);
                }
            }
            times.retain(|t| !covered.contains(t));
            if covered.is_empty() {
                break;
            }
        }
    }
    resolved
}

/// The chat extension applies resolutions to its messages.
pub struct ChatApplier(pub crate::chat::ChatHandle);

impl Applier for ChatApplier {
    fn apply<'a>(
        &'a self,
        subject: &'a str,
        subject_id: &'a str,
        state: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if subject == "chat.message"
                && let Err(err) = self.0.reclassify_message(subject_id, state).await
            {
                tracing::warn!(error = %err.code().as_str(), "could not reclassify a message");
            }
        })
    }
}

/// Starts the task that keeps continuity going for the life of the process: it re-evaluates the
/// sessions and retries resolution records. While a home server stays unreachable it is probed
/// every `probe_interval`, as §11.2.2 asks.
#[must_use]
pub fn spawn(state: &AppState, applier: Arc<dyn Applier>) -> tokio::task::JoinHandle<()> {
    let state = state.clone();
    tokio::spawn(async move {
        let config = state.federation.config.continuity.clone();
        let tick = config
            .attempt_gap
            .clamp(Duration::from_secs(1), Duration::from_secs(30));
        let mut ticker = tokio::time::interval(tick);
        let mut last_resolution: Option<std::time::Instant> = None;
        loop {
            ticker.tick().await;
            sweep(&state).await;
            if last_resolution.is_none_or(|t| t.elapsed() >= config.probe_interval.min(tick * 10)) {
                last_resolution = Some(std::time::Instant::now());
                resolve_pending(&state, &*applier).await;
            }
        }
    })
}
