// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! A [`TokenSource`] that keeps the session alive. An HSAT has no lifetime of its own: it
//! works as long as the session's ID-Cert is valid, so renewing the certificate (core §9.1)
//! before it expires, with the same key, is all it takes to stay signed in without the browser.
//! A session whose certificate lapsed (the app was closed for longer than a certificate lives)
//! cannot be revived; it needs a new sign-in.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use harmony_core::certs::IdCert;
use harmony_core::keys::SigningKey;
use tokio::sync::mpsc;

use super::auth::TokenSource;
use super::error::ChatResult;
use crate::gateway::transport::BoxFuture;
use crate::login::{Hsat, LoginError, renew_cert};

/// What the renewal task reports.
#[derive(Debug)]
pub enum RenewEvent {
    /// The session has a new certificate; store it and tell the encryption engine.
    Renewed(Box<IdCert>),
    /// A renewal failed for a reason that may pass (the network, a busy server). It is tried
    /// again.
    Failed(String),
    /// The server no longer accepts the session (revoked, signed out elsewhere, certificate
    /// invalidated). The task ends; the user has to sign in again.
    SessionEnded(String),
}

/// The certificates of the renewals of a session, as [`RenewingTokenSource::subscribe`] gives
/// them.
pub type Renewals = mpsc::UnboundedReceiver<Box<IdCert>>;

/// Never wait longer than this between looks at the clock, so a machine that slept notices.
const MAX_SLEEP: Duration = Duration::from_secs(300);

/// The HSAT, the identity key and the current ID-Cert of a session, with automatic renewal.
pub struct RenewingTokenSource {
    http: reqwest::Client,
    server_url: String,
    hsat: Hsat,
    key: SigningKey,
    cert: Mutex<IdCert>,
    /// One renewal at a time; callers that waited find the work done.
    renewing: tokio::sync::Mutex<()>,
    retry: Duration,
    /// When the last renewal failed: requests do not hammer a server that is down.
    failed_at: Mutex<Option<crate::rt::Instant>>,
    listeners: Mutex<Vec<mpsc::UnboundedSender<Box<IdCert>>>>,
}

impl std::fmt::Debug for RenewingTokenSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RenewingTokenSource(<redacted>)")
    }
}

fn now() -> u64 {
    super::now_ms() / 1000
}

/// Seconds from now until `cert` is half way through its life, when renewal is due. Zero if it
/// is. Half way is early enough to retry for days with the default 30 day lifetime.
fn due_in(cert: &IdCert, now: u64) -> Duration {
    let v = cert.validity();
    let due = v.not_before + (v.not_after.saturating_sub(v.not_before)) / 2;
    Duration::from_secs(due.saturating_sub(now))
}

impl RenewingTokenSource {
    /// A source for the session of `hsat`, whose certificate is `cert` and key `key`.
    #[must_use]
    pub fn new(
        http: reqwest::Client,
        server_url: &str,
        hsat: Hsat,
        key: SigningKey,
        cert: IdCert,
    ) -> Self {
        Self {
            http,
            server_url: server_url.to_owned(),
            hsat,
            key,
            cert: Mutex::new(cert),
            renewing: tokio::sync::Mutex::new(()),
            retry: Duration::from_secs(60),
            failed_at: Mutex::new(None),
            listeners: Mutex::default(),
        }
    }

    /// How long to wait before trying again after a failed renewal (default one minute).
    #[must_use]
    pub const fn with_retry(mut self, retry: Duration) -> Self {
        self.retry = retry;
        self
    }

    /// Every renewal from now on, whoever causes it (a request that needed a token, or the
    /// task of [`Self::run`]).
    #[must_use]
    pub fn subscribe(&self) -> Renewals {
        let (tx, rx) = mpsc::unbounded_channel();
        self.listeners
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(tx);
        rx
    }

    /// The session's current certificate.
    #[must_use]
    pub fn cert(&self) -> IdCert {
        self.cert
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Signs a persona certificate (chat spec §2.11.4) with this session's key and its current
    /// ID-Cert: presents persona `pid` of `fid` in `scope` (`chat:<id>` or `dm:<id>`).
    ///
    /// # Errors
    ///
    /// For the root persona, an unusable scope or a profile that does not fit.
    pub fn sign_persona(
        &self,
        fid: &harmony_core::fid::Fid,
        session: &harmony_core::session_id::SessionId,
        pid: &harmony_core::persona::PersonaId,
        profile: harmony_core::persona::PersonaProfile,
        scope: &str,
    ) -> Result<harmony_core::persona::PersonaCert, harmony_core::persona::PersonaError> {
        let issued_at = now();
        let statement = harmony_core::persona::PersonaStatement::new(
            fid.clone(),
            pid.clone(),
            session.clone(),
            self.cert().serial(),
            scope,
            profile,
            issued_at,
            issued_at + harmony_core::persona::DEFAULT_LIFETIME_SECS,
        )?;
        harmony_core::persona::PersonaCert::sign(&self.key, statement)
    }

    /// Renews the certificate now if it is past half its life. Returns the new one.
    ///
    /// # Errors
    ///
    /// Why the server did not renew it.
    pub async fn renew_if_due(&self) -> Result<Option<IdCert>, LoginError> {
        if !due_in(&self.cert(), now()).is_zero() {
            return Ok(None);
        }
        let _one = self.renewing.lock().await;
        let current = self.cert();
        if !due_in(&current, now()).is_zero() {
            return Ok(None); // another caller did it while this one waited
        }
        let recently_failed = self
            .failed_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some_and(|t| t.elapsed() < self.retry);
        if recently_failed {
            return Ok(None);
        }
        let renewed = match renew_cert(
            &self.http,
            &self.server_url,
            &self.hsat,
            &self.key,
            &current,
        )
        .await
        {
            Ok(cert) => cert,
            Err(e) => {
                *self
                    .failed_at
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(crate::rt::Instant::now());
                return Err(e);
            }
        };
        *self.cert.lock().unwrap_or_else(PoisonError::into_inner) = renewed.clone();
        self.listeners
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|tx| tx.send(Box::new(renewed.clone())).is_ok());
        Ok(Some(renewed))
    }

    /// Renews on schedule for as long as the session lives, telling `on_event` what happens
    /// (also of renewals that requests caused). Returns after [`RenewEvent::SessionEnded`]. Run
    /// it as a task; dropping it stops it.
    pub async fn run<F>(self: Arc<Self>, on_event: F)
    where
        F: FnMut(RenewEvent) -> BoxFuture<'static, ()> + Send,
    {
        let renewals = self.subscribe();
        self.run_from(renewals, on_event).await;
    }

    /// [`Self::run`] for a subscription made earlier, so that renewals between then and now are
    /// reported too.
    pub async fn run_from<F>(self: Arc<Self>, mut renewals: Renewals, mut on_event: F)
    where
        F: FnMut(RenewEvent) -> BoxFuture<'static, ()> + Send,
    {
        loop {
            while let Ok(cert) = renewals.try_recv() {
                on_event(RenewEvent::Renewed(cert)).await;
            }
            let wait = due_in(&self.cert(), now()).min(MAX_SLEEP);
            if !wait.is_zero() {
                if let Ok(Some(cert)) = crate::rt::timeout(wait, renewals.recv()).await {
                    on_event(RenewEvent::Renewed(cert)).await;
                }
                continue;
            }
            match self.renew_if_due().await {
                // Reported through `renewals`.
                Ok(Some(_)) => {}
                Ok(None) => {
                    // Still due: a renewal failed a moment ago. Wait for the rest of the pause.
                    if due_in(&self.cert(), now()).is_zero() {
                        let since = self
                            .failed_at
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .map(|t| t.elapsed());
                        let rest = self.retry.saturating_sub(since.unwrap_or_default());
                        crate::rt::sleep(rest.max(Duration::from_millis(10))).await;
                    }
                }
                Err(LoginError::Server {
                    status: 401 | 403, ..
                }) => {
                    on_event(RenewEvent::SessionEnded(
                        "the server no longer accepts this session".into(),
                    ))
                    .await;
                    return;
                }
                Err(e) => {
                    on_event(RenewEvent::Failed(e.to_string())).await;
                    crate::rt::sleep(self.retry).await;
                }
            }
        }
    }
}

impl TokenSource for RenewingTokenSource {
    /// The HSAT. A renewal that is due is done first; if it fails the old token is still
    /// returned, because it works until the certificate really expires.
    fn token(&self) -> BoxFuture<'_, ChatResult<String>> {
        Box::pin(async move {
            if let Err(e) = self.renew_if_due().await {
                tracing::warn!(error = %e, "ID-Cert renewal failed");
            }
            Ok(self.hsat.expose().to_owned())
        })
    }

    fn identity(&self) -> ChatResult<(SigningKey, IdCert)> {
        Ok((self.key.clone(), self.cert()))
    }

    fn adopt_cert(&self, cert: &IdCert) {
        let mut current = self.cert.lock().unwrap_or_else(PoisonError::into_inner);
        if cert.validity().not_before >= current.validity().not_before {
            *current = cert.clone();
        }
    }
}
