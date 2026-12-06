// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Device approval (§4.2.7). A new session gets no key material until an approved device of
//! the same actor signs an approval statement for it, or the user opens the vault with the
//! recovery code (or a passkey) on it. The first device of an actor makes the root; devices
//! from before approvals migrate (the root plus the devices of the personal group).
//!
//! Approvals a device makes because it let the new device in itself (device flow, new-device
//! link) need no further confirmation, but only while this client expects one
//! ([`ChatClient::expect_implied_approval`]): the server says how a session signed in, and a
//! server could claim that for a session it made.

use std::time::{Duration, Instant};

use harmony_e2ee::approval::{ApprovalSet, ApprovalStatement};
use harmony_e2ee::{ApprovalStatus, E2eeEngine, E2eeError};
use reqwest::Method;
use serde_json::{Value, json};

use super::client::ChatClient;
use super::error::{ChatError, ChatResult};
use super::events::{Event, SignIn};
use super::http::Api;
use super::inner::{ClientStorage, Inner};

/// How long after the user let a device in (device flow, new-device link) its sign-in is
/// approved without asking.
pub(crate) const IMPLIED_FOR: Duration = Duration::from_mins(20);

fn e2ee(err: E2eeError) -> ChatError {
    ChatError::from(err)
}

/// The approval statements of `fid` at its provider.
pub(crate) async fn statements(api: &Api, fid: &str) -> ChatResult<Vec<ApprovalStatement>> {
    let answer = api.get(&format!("/approvals/{fid}")).await?;
    Ok(answer["items"].as_array().map_or_else(Vec::new, |a| {
        a.iter()
            .filter_map(|v| serde_json::from_value(v.clone()).ok())
            .collect()
    }))
}

pub(crate) async fn publish(
    api: &Api,
    statements: &[ApprovalStatement],
    reset: bool,
) -> ChatResult<Value> {
    api.post(
        "/me/approvals",
        &json!({ "statements": statements, "reset": reset }),
    )
    .await
}

/// Brings this device's approval up to date at start: the first device makes the root, a
/// device from before approvals migrates, an approved device that holds the vault key
/// registers the vault approver. Returns where the device stands.
pub(crate) async fn settle<S: ClientStorage>(
    api: &Api,
    engine: &E2eeEngine<S>,
    resolver: &(dyn harmony_e2ee::CertResolver + Send + Sync),
) -> ChatResult<ApprovalStatus> {
    let fid = engine.device().fid;
    let mut current = statements(api, &fid).await?;
    if engine.own_approval(&current) == ApprovalStatus::NoRoot {
        let mut attempt = 0;
        let migration = loop {
            match engine.migration_statements(resolver) {
                Err(E2eeError::CertPending) if attempt < 40 => {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                other => break other.map_err(e2ee)?,
            }
        };
        if let Err(err) = publish(api, &migration, false).await {
            // Another device of the actor was first.
            tracing::debug!(%err, "publishing the approval root failed");
        }
        current = statements(api, &fid).await?;
    }
    let status = engine.own_approval(&current);
    if status == ApprovalStatus::Approved {
        register_vault(api, engine, &current).await;
    }
    Ok(status)
}

/// Registers the vault approver key (§4.2.7) if this device holds the vault key and the
/// actor's statements do not approve it yet, so that the recovery code can approve a device.
pub(crate) async fn register_vault<S: ClientStorage>(
    api: &Api,
    engine: &E2eeEngine<S>,
    current: &[ApprovalStatement],
) {
    let Ok(Some(approver)) = engine.vault_approver() else {
        return;
    };
    let fid = engine.device().fid;
    if ApprovalSet::evaluate(&fid, current).is_some_and(|s| s.is_approver(&approver)) {
        return;
    }
    let result = match engine.approve_vault_key() {
        Ok(st) => publish(api, &[st], false).await.map(drop),
        Err(err) => Err(e2ee(err)),
    };
    if let Err(err) = result {
        tracing::warn!(%err, "registering the vault approver failed");
    }
}

impl<S: ClientStorage> Inner<S> {
    /// `device.add`: the new-sign-in notice; an approval the user implied by letting the
    /// device in.
    pub(crate) async fn on_device_add(&self, data: &Value) -> ChatResult<()> {
        let Ok(sign_in) = serde_json::from_value::<SignIn>(data.clone()) else {
            return Ok(());
        };
        if sign_in.session_id == self.me.session_id {
            return Ok(());
        }
        let implied = matches!(
            sign_in.sign_in_method.as_str(),
            "device_flow" | "new_device_link"
        ) && sign_in.approver_session.as_deref() == Some(self.me.session_id.as_str())
            && !sign_in.approved
            && self.take_implied();
        self.emit(Event::NewSignIn(sign_in.clone()));
        if implied {
            let st = {
                let engine = self.engine.lock().await;
                approve_when_known(
                    &engine,
                    &sign_in.session_id,
                    &sign_in.sign_in_method,
                    &*self.resolver,
                )
                .await?
            };
            publish(&self.api, &[st], false).await?;
        }
        Ok(())
    }

    /// `device.approved`.
    pub(crate) async fn on_device_approved(&self, data: &Value) -> ChatResult<()> {
        let Some(session) = data["session_id"].as_str() else {
            return Ok(());
        };
        if session == self.me.session_id {
            self.set_waiting(false);
            let current = statements(&self.api, &self.me.fid).await?;
            let engine = self.engine.lock().await;
            register_vault(&self.api, &engine, &current).await;
        }
        self.emit(Event::DeviceApproved {
            session_id: session.to_owned(),
        });
        Ok(())
    }

    fn take_implied(&self) -> bool {
        let mut implied = self
            .implied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let live = implied.is_some_and(|at| at.elapsed() < IMPLIED_FOR);
        *implied = None;
        live
    }

    pub(crate) fn set_waiting(&self, waiting: bool) {
        self.waiting
            .store(waiting, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn is_waiting(&self) -> bool {
        self.waiting.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Signs an approval for `session`, waiting a moment for its certificate.
async fn approve_when_known<S: ClientStorage>(
    engine: &E2eeEngine<S>,
    session: &str,
    via: &str,
    resolver: &(dyn harmony_e2ee::CertResolver + Send + Sync),
) -> ChatResult<ApprovalStatement> {
    let mut attempt = 0;
    loop {
        match engine.approve_session(session, via, resolver) {
            Err(E2eeError::CertPending) if attempt < 50 => {
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            other => return other.map_err(e2ee),
        }
    }
}

impl<S: ClientStorage> ChatClient<S> {
    /// Where this device stands with device approval (§4.2.7), as the provider's statements
    /// say now.
    ///
    /// # Errors
    ///
    /// If the provider cannot be reached.
    pub async fn approval_status(&self) -> ChatResult<ApprovalStatus> {
        let current = statements(self.api(), &self.inner.me.fid).await?;
        let status = self.engine().lock().await.own_approval(&current);
        self.inner.set_waiting(status != ApprovalStatus::Approved);
        Ok(status)
    }

    /// The other sessions of this actor that wait for approval, newest first.
    ///
    /// # Errors
    ///
    /// If the provider cannot be reached.
    pub async fn devices_waiting(&self) -> ChatResult<Vec<SignIn>> {
        let list = self
            .api()
            .get(&format!("/mls/devices/{}", self.inner.me.fid))
            .await?;
        let mut out: Vec<SignIn> = list["items"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|d| d["approved"] == false && d["session_id"] != self.inner.me.session_id)
            .filter_map(|d| serde_json::from_value(d.clone()).ok())
            .collect();
        out.sort_by_key(|s| std::cmp::Reverse(s.signed_in_at));
        Ok(out)
    }

    /// Approves another session of this actor from the prompt ("New sign-in — approve?"). A
    /// sensitive action (core §6.6): the user confirms through `prompt` if the server asks.
    /// The device approves the key of the session's certificate.
    ///
    /// # Errors
    ///
    /// If this device is not approved itself, the session has no valid certificate, or the
    /// user does not confirm.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn approve_device(
        &self,
        session_id: &str,
        prompt: &crate::login::StepUpPrompt,
    ) -> ChatResult<()> {
        let st = {
            let engine = self.engine().lock().await;
            approve_when_known(&engine, session_id, "prompt", &*self.inner.resolver).await?
        };
        self.api()
            .sensitive_with(
                Method::POST,
                "/me/approvals",
                Some(&json!({ "statements": [st] })),
                prompt,
            )
            .await?;
        Ok(())
    }

    /// Opens the vault with the recovery code, approves this device with it (§4.2.7) and
    /// restores the backed-up keys. For a device with no approved device left to ask.
    ///
    /// # Errors
    ///
    /// If there is no vault, the code does not open it, or the actor never registered the
    /// vault for approvals.
    pub async fn approve_with_recovery_code(&self, code: &str) -> ChatResult<()> {
        let info = self
            .vault_info()
            .await?
            .ok_or_else(|| ChatError::protocol("there is no key backup to restore"))?;
        let st = {
            let mut engine = self.engine().lock().await;
            engine
                .vault_unlock_recovery(&info, code)
                .map_err(|e| match e {
                    E2eeError::VaultUnavailable => {
                        ChatError::protocol("that recovery code is not right")
                    }
                    other => e2ee(other),
                })?;
            Inner::save(&engine);
            engine.approve_self_with_vault("recovery").map_err(e2ee)?
        };
        publish(self.api(), &[st], false).await?;
        self.inner.set_waiting(false);
        if let Err(err) = self.vault_download().await {
            tracing::warn!(%err, "restoring the key backup failed");
        }
        Ok(())
    }

    /// Starts fresh when no approved device and no recovery code are left: this device
    /// becomes the actor's new root. Other devices are no longer approved, and contacts see
    /// that the actor reset its devices. A sensitive action (core §6.6).
    ///
    /// # Errors
    ///
    /// If the user does not confirm or the server refuses.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn start_fresh(&self, prompt: &crate::login::StepUpPrompt) -> ChatResult<()> {
        let st = self
            .engine()
            .lock()
            .await
            .approval_root("reset")
            .map_err(e2ee)?;
        self.api()
            .sensitive_with(
                Method::POST,
                "/me/approvals",
                Some(&json!({ "statements": [st], "reset": true })),
                prompt,
            )
            .await?;
        self.inner.set_waiting(false);
        Ok(())
    }

    /// Call when the user lets a new device in from this one (approves a device-flow code,
    /// makes a new-device link): its sign-in in the next 20 minutes is approved without the
    /// prompt, once.
    pub fn expect_implied_approval(&self) {
        *self
            .inner
            .implied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
    }
}
