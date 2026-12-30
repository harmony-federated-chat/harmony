// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Device approval (§4.2.7). A new session gets no key material until an approved device of
//! the same actor signs an approval statement for it, or the user opens the vault with the
//! recovery code (or a passkey) on it. The first device of an actor makes the root; devices
//! from before approvals migrate (the root plus the devices of the personal group).
//!
//! The server labels how each session signed in, but a server can label a session it made
//! itself the same way, so labels only inform. What binds an approval to the device the user
//! means ([`harmony_e2ee::pairing`]): the proof of a new-device link's secret, which only the
//! link carries ([`ChatClient::new_device_link_secret`]), or a code both devices show and the
//! user compares ([`ChatClient::start_verification`]).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use crate::rt::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use harmony_core::keys::VerifyingKey;
use harmony_e2ee::approval::{ApprovalStatement, Statements};
use harmony_e2ee::pairing::{self, MAX_ROUNDS, SECRET_LEN};
use harmony_e2ee::{ApprovalStatus, E2eeEngine, E2eeError};
use reqwest::Method;
use serde_json::{Value, json};

use super::account::VaultSecret;
use super::client::ChatClient;
use super::error::{ChatError, ChatResult};
use super::events::{Event, SignIn};
use super::http::Api;
use super::inner::{ClientStorage, Inner};

/// How long the secret of a new-device link approves the device that proves it.
pub(crate) const LINK_SECRET_FOR: Duration = Duration::from_mins(20);
/// How long the approving device waits for the new device's half of the comparison code.
const CODE_WAIT: Duration = Duration::from_secs(60);

/// Device approval state that binds approvals to devices (§4.2.7).
#[derive(Default)]
pub(crate) struct Pairing {
    /// Waiting device: the nonce it committed to and has not revealed.
    nonce: Option<[u8; SECRET_LEN]>,
    /// Waiting device: comparison rounds answered (at most [`MAX_ROUNDS`] per run).
    answered: u8,
    /// Waiting device: its proof of the link it was given, sent with every commitment.
    link_proof: Option<String>,
    /// Approving device: secrets of the new-device links it made.
    links: Vec<([u8; SECRET_LEN], Instant)>,
    /// Approving device: comparisons by session.
    checks: HashMap<String, Check>,
    /// Approving device: the last request (its commitment) the app was told of, by session.
    told: HashMap<String, String>,
}

/// A comparison an approving device started.
struct Check {
    commitment: [u8; 32],
    nonce: [u8; SECRET_LEN],
    /// The key the code is for, and that the approval names.
    key: VerifyingKey,
    code: Option<String>,
    done: Option<tokio::sync::oneshot::Sender<String>>,
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn unb64<const N: usize>(text: &str) -> Option<[u8; N]> {
    URL_SAFE_NO_PAD.decode(text.trim()).ok()?.try_into().ok()
}

fn e2ee(err: E2eeError) -> ChatError {
    ChatError::from(err)
}

/// The approval statements of `fid` at its provider.
pub(crate) async fn statements(api: &Api, fid: &str) -> ChatResult<Statements> {
    let answer = api.get(&api_path!("/approvals/{}", fid)).await?;
    Ok(answer["items"]
        .as_array()
        .map_or_else(Statements::default, |a| Statements::from_items(a)))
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
    mut current: Statements,
) -> ChatResult<ApprovalStatus> {
    let fid = engine.device().fid;
    if engine.own_approval(&current).map_err(e2ee)? == ApprovalStatus::NoRoot {
        let mut attempt = 0;
        let migration = loop {
            match engine.migration_statements(resolver) {
                Err(E2eeError::CertPending) if attempt < 40 => {
                    attempt += 1;
                    crate::rt::sleep(Duration::from_millis(100)).await;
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
    let status = engine.own_approval(&current).map_err(e2ee)?;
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
    current: &Statements,
) {
    // Nothing to do either for a key that was revoked: it can never count again.
    if !matches!(engine.vault_key_unregistered(current), Ok(true)) {
        return;
    }
    match super::backup::holds_vault_in_use(api, engine).await {
        Ok(true) => {}
        // Nothing may count that opens a frozen or deleted vault.
        Ok(false) => return,
        Err(err) => {
            tracing::warn!(%err, "cannot tell whether the vault approver may be registered");
            return;
        }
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
    fn pairing(&self) -> std::sync::MutexGuard<'_, Pairing> {
        self.pairing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `device.add`: the new-sign-in notice. Its labels (how it signed in, from which session)
    /// come from the server and approve nothing.
    pub(crate) fn on_device_add(&self, data: &Value) {
        if let Ok(sign_in) = serde_json::from_value::<SignIn>(data.clone())
            && sign_in.session_id != self.me.session_id
        {
            self.emit(Event::NewSignIn(sign_in));
        }
    }

    /// Offers this waiting device for approval: a fresh commitment for the comparison code and,
    /// if this device was given a new-device link, the proof of its secret.
    pub(crate) async fn request_approval(&self, link_secret: Option<&str>) -> ChatResult<()> {
        let proof = match link_secret {
            Some(text) => {
                let secret = unb64::<SECRET_LEN>(text)
                    .ok_or_else(|| ChatError::protocol("that is not the secret of a link"))?;
                Some(b64(&self.engine.lock().await.own_link_proof(&secret)))
            }
            None => None,
        };
        let nonce: [u8; SECRET_LEN] = rand::random();
        let link_proof = {
            let mut p = self.pairing();
            if proof.is_some() {
                p.link_proof.clone_from(&proof);
            }
            p.nonce = (p.answered < MAX_ROUNDS).then_some(nonce);
            if p.nonce.is_none() && proof.is_none() {
                return Ok(());
            }
            p.link_proof.clone()
        };
        self.api
            .post(
                "/me/approvals/request",
                &json!({ "commitment": b64(&pairing::commit(&nonce)), "link_proof": link_proof }),
            )
            .await
            .map(drop)
    }

    /// `device.request`: a waiting device of this actor offers itself. If it proves the secret
    /// of a new-device link made here, it is approved now, without a prompt. Otherwise the user
    /// is told of it (again): the prompt may be gone since the device signed in.
    pub(crate) async fn on_device_request(self: &Arc<Self>, data: &Value) -> ChatResult<()> {
        let Some(session) = data["session_id"].as_str() else {
            return Ok(());
        };
        if session == self.me.session_id || self.is_waiting() {
            return Ok(());
        }
        let proof = data["link_proof"].as_str().and_then(unb64::<32>);
        if proof.is_some() && self.approve_by_link(session, proof).await? {
            return Ok(());
        }
        self.tell_waiting_soon(Some(session.to_owned()));
        Ok(())
    }

    /// [`Self::tell_waiting`] in the background: no event waits for the provider's answer.
    pub(crate) fn tell_waiting_soon(self: &Arc<Self>, asking: Option<String>) {
        let this = Arc::clone(self);
        super::life::spawn(&self.life, async move {
            if let Err(err) = this.tell_waiting(asking.as_deref()).await {
                tracing::warn!(%err, "reading the devices that wait for approval failed");
            }
        });
    }

    /// Tells the app of the other sessions of this actor that wait for approval: of `asking`,
    /// which asked just now, or of each that has asked since the app was last told of it.
    async fn tell_waiting(&self, asking: Option<&str>) -> ChatResult<()> {
        for device in self.waiting_devices().await? {
            let Ok(sign_in) = serde_json::from_value::<SignIn>(device.clone()) else {
                continue;
            };
            if asking.is_some_and(|s| s != sign_in.session_id) {
                continue;
            }
            // Every request comes with a commitment of its own.
            let request = device["commitment"].as_str().unwrap_or_default().to_owned();
            let told = self
                .pairing()
                .told
                .insert(sign_in.session_id.clone(), request.clone());
            if asking.is_some() || told.as_ref() != Some(&request) {
                self.emit(Event::NewSignIn(sign_in));
            }
        }
        Ok(())
    }

    /// The other sessions of this actor that wait for approval, as the provider lists them.
    async fn waiting_devices(&self) -> ChatResult<Vec<Value>> {
        let mut list = self
            .api
            .get(&api_path!("/mls/devices/{}", self.me.fid))
            .await?;
        let Value::Array(mut items) = list["items"].take() else {
            return Ok(Vec::new());
        };
        items.retain(|d| d["approved"] == false && d["session_id"] != self.me.session_id);
        Ok(items)
    }

    /// Approves `session` if `proof` proves the secret of a new-device link made here.
    async fn approve_by_link(&self, session: &str, proof: Option<[u8; 32]>) -> ChatResult<bool> {
        let secrets: Vec<[u8; SECRET_LEN]> = {
            let mut p = self.pairing();
            p.links.retain(|(_, at)| at.elapsed() < LINK_SECRET_FOR);
            p.links.iter().map(|(s, _)| *s).collect()
        };
        if secrets.is_empty() {
            return Ok(false);
        }
        let engine = self.engine.lock().await;
        let key = key_when_known(&engine, session, &*self.resolver).await?;
        let Some(secret) = secrets.into_iter().find(|s| {
            proof.is_some_and(|p| pairing::check_link_proof(s, &self.me.fid, session, &key, &p))
        }) else {
            tracing::warn!(%session, "a link proof that matches no link made here");
            return Ok(false);
        };
        self.pairing().links.retain(|(s, _)| *s != secret);
        let st = engine
            .approve_device(session, &key, "new_device_link")
            .map_err(e2ee)?;
        drop(engine);
        publish(&self.api, &[st], false).await.map(|_| true)
    }

    /// `device.verify`: a step of a comparison code. On the waiting device, an approver's
    /// nonce: show the code and reveal the own nonce. On the approving device, that reveal:
    /// check it against the commitment and compute the code.
    pub(crate) async fn on_device_verify(&self, data: &Value) -> ChatResult<()> {
        let (Some(from), Some(to), Some(value)) = (
            data["from"].as_str(),
            data["session_id"].as_str(),
            data["value"].as_str().and_then(unb64::<SECRET_LEN>),
        ) else {
            return Ok(());
        };
        if to != self.me.session_id || from == self.me.session_id {
            return Ok(());
        }
        match data["stage"].as_str() {
            Some("nonce") => {
                let Some(own) = ({
                    let mut p = self.pairing();
                    let own = p.nonce.take();
                    if own.is_some() {
                        p.answered += 1;
                    }
                    own
                }) else {
                    return Ok(());
                };
                let code = self.engine.lock().await.own_verification_code(&own, &value);
                self.emit(Event::VerificationCode {
                    session_id: self.me.session_id.clone(),
                    code,
                });
                self.api
                    .post(
                        "/me/approvals/verify",
                        &json!({ "session_id": from, "stage": "reveal", "value": b64(&own) }),
                    )
                    .await?;
                // Another device may compare next (or this one again, after a restart).
                self.request_approval(None).await
            }
            Some("reveal") => {
                let mut p = self.pairing();
                let Some(check) = p.checks.get_mut(from) else {
                    return Ok(());
                };
                if check.code.is_some() {
                    return Ok(());
                }
                if pairing::commit(&value) != check.commitment {
                    tracing::warn!(session = %from, "a revealed nonce that does not match its commitment");
                    p.checks.remove(from);
                    return Ok(());
                }
                let code = pairing::verification_code(
                    &self.me.fid,
                    from,
                    &check.key,
                    &value,
                    &check.nonce,
                );
                check.code = Some(code.clone());
                if let Some(done) = check.done.take() {
                    let _ = done.send(code);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// `device.approved`.
    pub(crate) async fn on_device_approved(self: &Arc<Self>, data: &Value) -> ChatResult<()> {
        let Some(session) = data["session_id"].as_str() else {
            return Ok(());
        };
        if session == self.me.session_id {
            self.set_waiting(false);
            let current = statements(&self.api, &self.me.fid).await?;
            let engine = self.engine.lock().await;
            register_vault(&self.api, &engine, &current).await;
            drop(engine);
            self.finish_sign_outs_soon();
            self.sign_profile_when_approved();
        }
        self.emit(Event::DeviceApproved {
            session_id: session.to_owned(),
        });
        Ok(())
    }

    pub(crate) fn set_waiting(&self, waiting: bool) {
        self.waiting
            .store(waiting, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn is_waiting(&self) -> bool {
        self.waiting.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// The identity key of `session`'s certificate, waiting a moment for it.
async fn key_when_known<S: ClientStorage>(
    engine: &E2eeEngine<S>,
    session: &str,
    resolver: &(dyn harmony_e2ee::CertResolver + Send + Sync),
) -> ChatResult<VerifyingKey> {
    let mut attempt = 0;
    loop {
        match engine.session_key(session, resolver) {
            Err(E2eeError::CertPending) if attempt < 50 => {
                attempt += 1;
                crate::rt::sleep(Duration::from_millis(100)).await;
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
        let status = self
            .engine()
            .lock()
            .await
            .own_approval(&current)
            .map_err(e2ee)?;
        let waited = self.inner.is_waiting();
        self.inner.set_waiting(status != ApprovalStatus::Approved);
        if waited && status == ApprovalStatus::Approved {
            self.inner.finish_sign_outs_soon();
            self.inner.sign_profile_when_approved();
        }
        Ok(status)
    }

    /// How many other devices of this actor are signed in and approved.
    ///
    /// # Errors
    ///
    /// If the provider cannot be reached.
    pub async fn approved_elsewhere(&self) -> ChatResult<usize> {
        let list = self
            .api()
            .get(&api_path!("/mls/devices/{}", self.inner.me.fid))
            .await?;
        Ok(list["items"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|d| d["approved"] == true && d["session_id"] != self.inner.me.session_id)
            .count())
    }

    /// The other sessions of this actor that wait for approval, newest first.
    ///
    /// # Errors
    ///
    /// If the provider cannot be reached.
    pub async fn devices_waiting(&self) -> ChatResult<Vec<SignIn>> {
        let mut out: Vec<SignIn> = self
            .inner
            .waiting_devices()
            .await?
            .into_iter()
            .filter_map(|d| serde_json::from_value(d).ok())
            .collect();
        out.sort_by_key(|s| std::cmp::Reverse(s.signed_in_at));
        Ok(out)
    }

    /// The waiting session `session_id` as the provider lists it.
    async fn waiting_device(&self, session_id: &str) -> ChatResult<Value> {
        self.inner
            .waiting_devices()
            .await?
            .into_iter()
            .find(|d| d["session_id"] == session_id)
            .ok_or_else(|| ChatError::protocol("that device is not waiting for approval"))
    }

    /// Starts comparing codes with the waiting device `session_id` (§4.2.7) and returns the
    /// code once that device has answered: the prompt shows it, the waiting device shows it
    /// too ([`Event::VerificationCode`]), and the user approves only if they match.
    ///
    /// # Errors
    ///
    /// If the device is not waiting, has offered no commitment, has no valid certificate, or
    /// does not answer within a minute.
    pub async fn start_verification(&self, session_id: &str) -> ChatResult<String> {
        let device = self.waiting_device(session_id).await?;
        let commitment = device["commitment"]
            .as_str()
            .and_then(unb64::<32>)
            .ok_or_else(|| ChatError::protocol("that device has not asked for approval yet"))?;
        let key = {
            let engine = self.engine().lock().await;
            key_when_known(&engine, session_id, &*self.inner.resolver).await?
        };
        let nonce: [u8; SECRET_LEN] = rand::random();
        let (done, answer) = tokio::sync::oneshot::channel();
        self.inner.pairing().checks.insert(
            session_id.to_owned(),
            Check {
                commitment,
                nonce,
                key,
                code: None,
                done: Some(done),
            },
        );
        self.api()
            .post(
                "/me/approvals/verify",
                &json!({ "session_id": session_id, "stage": "nonce", "value": b64(&nonce) }),
            )
            .await?;
        if let Ok(Ok(code)) = crate::rt::timeout(CODE_WAIT, answer).await {
            Ok(code)
        } else {
            self.inner.pairing().checks.remove(session_id);
            Err(ChatError::protocol(
                "the new device did not answer; is it still open?",
            ))
        }
    }

    /// Approves another session of this actor from the prompt ("New sign-in — approve?"),
    /// after [`Self::start_verification`] showed the code and the user saw it match. The
    /// approval names the key the code was for. A sensitive action (core §6.6): the user
    /// confirms through `prompt` if the server asks (it does not when the person let that
    /// device in from this session, by device flow or new-device link).
    ///
    /// # Errors
    ///
    /// If the codes were not compared, or the user does not confirm.
    pub async fn approve_device(
        &self,
        session_id: &str,
        prompt: &crate::login::StepUpPrompt,
    ) -> ChatResult<()> {
        let key = {
            let p = self.inner.pairing();
            match p.checks.get(session_id) {
                Some(Check {
                    code: Some(_), key, ..
                }) => key.clone(),
                _ => {
                    return Err(ChatError::protocol(
                        "compare the codes on both devices first",
                    ));
                }
            }
        };
        let method = self.waiting_device(session_id).await?["sign_in_method"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let via = match method.as_str() {
            "device_flow" | "new_device_link" => method.as_str(),
            _ => "prompt",
        };
        let st = self
            .engine()
            .lock()
            .await
            .approve_device(session_id, &key, via)
            .map_err(e2ee)?;
        self.api()
            .sensitive_with(
                Method::POST,
                "/me/approvals",
                Some(&json!({ "statements": [st] })),
                prompt,
            )
            .await?;
        self.inner.pairing().checks.remove(session_id);
        Ok(())
    }

    /// Opens the vault with the recovery code, approves this device with it (§4.2.7) and
    /// restores the backed-up keys. For a device with no approved device left to ask.
    ///
    /// # Errors
    ///
    /// [`ChatError::NoVault`] without a vault, [`ChatError::VaultKeyWrong`] if the code does
    /// not open it (nothing is kept then), or if the actor never registered the vault for
    /// approvals. [`ChatError::BackupReplaced`] if the code opens only a backup whose key was
    /// replaced after a loss (nothing is kept either): then only a fresh start is left
    /// ([`Self::start_fresh`]), after which it still opens the old history
    /// ([`Self::vault_restore_with_recovery_code`]).
    pub async fn approve_with_recovery_code(&self, code: &str) -> ChatResult<()> {
        self.approve_with_vault(VaultSecret::Recovery(code), "recovery")
            .await
    }

    /// Opens the vault with a passkey, approves this device with it (§4.2.7, `via: passkey`)
    /// and restores the backed-up keys, like [`Self::approve_with_recovery_code`]. `prf_output`
    /// is what the platform's WebAuthn PRF returned for the credential `credential_id` and
    /// [`harmony_e2ee::vault::prf_salt`] (§4.9.2). The spec's new device asks for the passkey
    /// once no other device answered within 10 seconds (§4.9.3).
    ///
    /// # Errors
    ///
    /// As [`Self::approve_with_recovery_code`].
    pub async fn approve_with_passkey(
        &self,
        credential_id: &[u8],
        prf_output: &[u8; 32],
    ) -> ChatResult<()> {
        self.approve_with_vault(
            VaultSecret::Passkey {
                credential_id,
                prf_output,
            },
            "passkey",
        )
        .await
    }

    async fn approve_with_vault(&self, secret: VaultSecret<'_>, via: &str) -> ChatResult<()> {
        self.vault_unlock(&secret, true).await?;
        let st = self
            .engine()
            .lock()
            .await
            .approve_self_with_vault(via)
            .map_err(e2ee)?;
        publish(self.api(), &[st], false).await?;
        self.inner.set_waiting(false);
        if let Err(err) = self.vault_download().await {
            tracing::warn!(%err, "restoring the key backup failed");
        }
        self.inner.settle_backup_soon();
        self.inner.finish_sign_outs_soon();
        self.inner.sign_profile_when_approved();
        Ok(())
    }

    /// Starts fresh when no approved device and no recovery code are left: this device
    /// becomes the actor's new root. Other devices are no longer approved, and contacts see
    /// that the actor reset its devices. A sensitive action (core §6.6).
    ///
    /// # Errors
    ///
    /// If the user does not confirm or the server refuses.
    pub async fn start_fresh(&self, prompt: &crate::login::StepUpPrompt) -> ChatResult<()> {
        let known = statements(self.api(), &self.inner.me.fid).await?;
        let st = self
            .engine()
            .lock()
            .await
            .approval_root("reset", &known)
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
        self.inner.finish_sign_outs_soon();
        self.inner.sign_profile_when_approved();
        Ok(())
    }

    /// A secret for a new-device link this device makes (§4.2.7): put it in the link's
    /// fragment (`#harmony-pair=…`), which browsers do not send and servers never see. The
    /// device that is given the link proves it ([`Self::request_approval`]) and is approved
    /// without a prompt, within 20 minutes, once.
    #[must_use]
    pub fn new_device_link_secret(&self) -> String {
        let secret: [u8; SECRET_LEN] = rand::random();
        let mut p = self.inner.pairing();
        p.links.retain(|(_, at)| at.elapsed() < LINK_SECRET_FOR);
        p.links.push((secret, Instant::now()));
        b64(&secret)
    }

    /// Offers this waiting device for approval again, with the secret of the new-device link
    /// it was given ([`Self::new_device_link_secret`] on the other device), if any. The client
    /// offers it without a secret by itself when it starts.
    ///
    /// # Errors
    ///
    /// If the secret is malformed or the provider cannot be reached.
    pub async fn request_approval(&self, link_secret: Option<&str>) -> ChatResult<()> {
        self.inner.request_approval(link_secret).await
    }
}
