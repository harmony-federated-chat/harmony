// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Account-level calls of the chat client: the key backup (vault, spec §4.9), abuse reports
//! (§5.9.7) and public images for avatars and community icons (§7).

use harmony_e2ee::content::Evidence;
use harmony_e2ee::vault::{Record, Wrapper};
use harmony_e2ee::wire::VaultInfo;
use harmony_e2ee::{E2eeError, VaultImport};
use reqwest::Method;
use serde_json::{Value, json};

use super::client::ChatClient;
use super::error::{ChatError, ChatErrorCode, ChatResult};
use super::inner::ClientStorage;
use super::model::{Community, Paged, Profile, Report, VaultStatus};

/// The reasons a report can give (§5.9.7).
pub const REPORT_REASONS: [&str; 5] = ["spam", "harassment", "illegal", "self_harm", "other"];

fn e2ee(err: E2eeError) -> ChatError {
    ChatError::from(err)
}

/// What opens the vault (spec §4.9.2).
pub(crate) enum VaultSecret<'a> {
    /// A recovery code.
    Recovery(&'a str),
    /// The PRF output of a passkey.
    Passkey {
        credential_id: &'a [u8],
        prf_output: &'a [u8; 32],
    },
}

impl<S: ClientStorage> ChatClient<S> {
    // ---- images ------------------------------------------------------------------

    /// Uploads a public image (PNG, JPEG or WebP, at most 2 MiB) and returns its ID, to use as
    /// an avatar or a community icon.
    ///
    /// # Errors
    ///
    /// If the server refuses the image (too large, not what `content_type` says).
    pub async fn upload_image(&self, bytes: &[u8], content_type: &str) -> ChatResult<String> {
        self.api().post_image(bytes.to_vec(), content_type).await
    }

    /// The bytes of a public image.
    ///
    /// # Errors
    ///
    /// If the image does not exist.
    pub async fn download_image(&self, id: &str) -> ChatResult<Vec<u8>> {
        self.api().get_bytes(&api_path!("/images/{}", id)).await
    }

    /// The bytes of a public image kept by the server that serves `scope` (a community, channel
    /// or DM ID); the home server for anything else. Community icons of other servers live there.
    ///
    /// # Errors
    ///
    /// If the image does not exist.
    pub async fn download_image_for(&self, scope: &str, id: &str) -> ChatResult<Vec<u8>> {
        self.on_id(scope)
            .api
            .get_bytes(&api_path!("/images/{}", id))
            .await
    }

    /// Sets this actor's avatar to an uploaded image, or removes it (`None`).
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn set_avatar(&self, image: Option<&str>) -> ChatResult<Profile> {
        self.api()
            .typed(
                Method::PATCH,
                "/me/profile",
                &[],
                Some(&json!({ "avatar": image })),
            )
            .await
    }

    /// Sets a community's icon to an uploaded image, or removes it (`None`).
    ///
    /// # Errors
    ///
    /// If the caller may not manage the community, or on any API error.
    pub async fn set_community_icon(
        &self,
        community_id: &str,
        image: Option<&str>,
    ) -> ChatResult<Community> {
        self.on_id(community_id)
            .api
            .typed(
                Method::PATCH,
                &api_path!("/communities/{}", community_id),
                &[],
                Some(&json!({ "icon": image })),
            )
            .await
    }

    // ---- reports -----------------------------------------------------------------

    /// Reports a message with the evidence of core and spec §4.11: the stored envelope, its
    /// decrypted content and the author's certificate, which the server verifies before it
    /// accepts the report. `reason` is one of [`REPORT_REASONS`].
    ///
    /// # Errors
    ///
    /// If the message cannot be read by this device (no evidence without the content), or the
    /// server refuses the report.
    pub async fn report_message(
        &self,
        channel_id: &str,
        message_id: &str,
        reason: &str,
        comment: Option<&str>,
    ) -> ChatResult<Report> {
        self.report_message_with(channel_id, message_id, reason, comment, None)
            .await
    }

    /// [`ChatClient::report_message`], optionally naming the content rule (spec §2.15b) whose
    /// match this report is about.
    pub(super) async fn report_message_with(
        &self,
        channel_id: &str,
        message_id: &str,
        reason: &str,
        comment: Option<&str>,
        automod_rule: Option<&str>,
    ) -> ChatResult<Report> {
        let host = self.on_id(channel_id);
        let raw = host
            .api
            .get(&api_path!(
                "/channels/{}/messages/{}",
                channel_id,
                message_id
            ))
            .await?;
        let envelope = serde_json::from_value(raw.clone())
            .map_err(|e| ChatError::protocol(format!("envelope: {e}")))?;
        let evidence: Evidence = {
            let mut engine = host.engine.lock().await;
            let evidence = engine.report_evidence(&envelope, &*host.resolver);
            super::inner::Inner::save(&engine);
            evidence.map_err(|e| match e {
                E2eeError::KeyMissing | E2eeError::CertPending => {
                    ChatError::protocol("this message cannot be read yet, so it cannot be reported")
                }
                other => e2ee(other),
            })?
        };
        let mut body = json!({ "reason": reason, "evidence": [evidence] });
        if let Some(rule) = automod_rule {
            body["automod_rule"] = json!(rule);
        }
        if let Some(c) = comment.filter(|c| !c.trim().is_empty()) {
            body["comment"] = json!(c);
        }
        host.api
            .typed(Method::POST, "/reports", &[], Some(&body))
            .await
    }

    /// The reports of a community, newest last. `status` filters (`open`, `resolved`,
    /// `dismissed`). Needs the permission to moderate reports.
    ///
    /// # Errors
    ///
    /// [`ChatErrorCode::MissingPermission`] without it.
    pub async fn list_reports(
        &self,
        community_id: &str,
        status: Option<&str>,
    ) -> ChatResult<Paged<Report>> {
        let query: Vec<(&str, String)> = status
            .map(|s| ("status", s.to_owned()))
            .into_iter()
            .collect();
        self.on_id(community_id)
            .api
            .typed(
                Method::GET,
                &api_path!("/communities/{}/reports", community_id),
                &query,
                None,
            )
            .await
    }

    /// Closes a report as resolved (`resolved` true) or dismissed, with an optional note.
    ///
    /// # Errors
    ///
    /// Without the permission, or if the report does not exist.
    pub async fn resolve_report(
        &self,
        report_id: &str,
        resolved: bool,
        note: Option<&str>,
    ) -> ChatResult<Report> {
        let mut body = json!({ "status": if resolved { "resolved" } else { "dismissed" } });
        if let Some(n) = note {
            body["note"] = json!(n);
        }
        self.api()
            .typed(
                Method::PATCH,
                &api_path!("/reports/{}", report_id),
                &[],
                Some(&body),
            )
            .await
    }

    // ---- vault -------------------------------------------------------------------

    pub(crate) async fn vault_info(&self) -> ChatResult<Option<VaultInfo>> {
        match self
            .api()
            .typed::<VaultInfo>(Method::GET, "/vault", &[], None)
            .await
        {
            Ok(info) => Ok(Some(info)),
            Err(ChatError::Api {
                code: ChatErrorCode::NotFound,
                ..
            }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The state of this actor's key backup.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn vault_status(&self) -> ChatResult<VaultStatus> {
        let held = self.engine().lock().await.vault_id().map_err(e2ee)?;
        let Some(info) = self.vault_info().await? else {
            return Ok(VaultStatus {
                this_device_holds_key: held.is_some(),
                ..VaultStatus::default()
            });
        };
        let holds = held.is_some_and(|id| id == info.vault_id);
        Ok(VaultStatus {
            exists: true,
            this_device_holds_key: holds,
            has_recovery_code: info
                .wrappers
                .iter()
                .any(|w| w.kind == harmony_e2ee::vault::WrapperKind::Recovery),
            has_passkey: info
                .wrappers
                .iter()
                .any(|w| w.kind == harmony_e2ee::vault::WrapperKind::Prf),
            record_count: info.record_count,
        })
    }

    /// Puts this device's keys into the backup at once, so that a new way to open it opens
    /// something. What fails is tried again in the background.
    async fn fill_vault(&self) {
        if let Err(err) = self.inner.upload_vault_records().await {
            tracing::warn!(%err, "filling the new key backup failed; trying again");
            self.inner.vault_upload_soon().await;
        }
    }

    /// Makes sure this device holds the vault key and the provider has the vault: creates both
    /// on the first device. Fails if the provider has a vault this device cannot open (restore
    /// it with a recovery code or a passkey first).
    async fn ensure_vault(&self) -> ChatResult<()> {
        // No upload may meet a backup that this device has the key of and the provider not yet.
        let _one = self.inner.vault_gate.lock().await;
        let mut held = self.engine().lock().await.vault_id().map_err(e2ee)?;
        let remote = self.vault_info().await?;
        // A key of a vault that was deleted or replaced opens nothing.
        if let Some(id) = &held
            && remote.as_ref().is_none_or(|r| r.vault_id != *id)
        {
            self.inner.forget_vault(Some(id)).await?;
            held = None;
        }
        match (held, remote) {
            (Some(_), Some(_)) => Ok(()),
            (None, Some(_)) => Err(ChatError::protocol(
                "a key backup exists but this device cannot open it; restore it with the recovery code",
            )),
            (_, None) => {
                let info = {
                    let mut engine = self.engine().lock().await;
                    let info = engine.vault_create().map_err(e2ee)?;
                    super::inner::Inner::save(&engine);
                    info
                };
                self.api()
                    .post(
                        "/vault",
                        &json!({ "vault_id": info.vault_id, "wrappers": [] }),
                    )
                    .await?;
                // The vault key can approve devices from now on (§4.2.7).
                let current = super::approval::statements(self.api(), &self.inner.me.fid).await?;
                let engine = self.engine().lock().await;
                super::approval::register_vault(self.api(), &engine, &current).await;
                Ok(())
            }
        }
    }

    /// Creates a recovery code (opt-in, spec Q2) and stores its wrapper with the provider,
    /// making the vault first if there is none. Returns the code, to show once: it is the only
    /// way to open the backup when no other device is left.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn vault_create_recovery_code(&self) -> ChatResult<String> {
        self.ensure_vault().await?;
        let (code, wrapper): (String, Wrapper) = self
            .engine()
            .lock()
            .await
            .vault_recovery_wrapper()
            .map_err(e2ee)?;
        self.api()
            .call(
                Method::PUT,
                &api_path!("/vault/wrappers/{}", wrapper.id),
                &[],
                Some(
                    &serde_json::to_value(&wrapper)
                        .map_err(|e| ChatError::protocol(e.to_string()))?,
                ),
            )
            .await?;
        self.fill_vault().await;
        Ok(code)
    }

    /// Adds a passkey (WebAuthn PRF) wrapper: `prf_output` is what the platform's PRF returned
    /// for [`harmony_e2ee::vault::prf_salt`] (spec §4.9.2). Makes the vault first if there is
    /// none. Returns the wrapper.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn vault_add_passkey(
        &self,
        credential_id: &[u8],
        rp_id: &str,
        prf_output: &[u8; 32],
    ) -> ChatResult<Wrapper> {
        self.ensure_vault().await?;
        let wrapper = self
            .engine()
            .lock()
            .await
            .vault_prf_wrapper(credential_id, rp_id, prf_output)
            .map_err(e2ee)?;
        self.api()
            .call(
                Method::PUT,
                &api_path!("/vault/wrappers/{}", wrapper.id),
                &[],
                Some(
                    &serde_json::to_value(&wrapper)
                        .map_err(|e| ChatError::protocol(e.to_string()))?,
                ),
            )
            .await?;
        self.fill_vault().await;
        Ok(wrapper)
    }

    /// Uploads the keys this device has that the vault does not. Returns how many records
    /// were uploaded; nothing is uploaded without a vault key. The client also does this by
    /// itself (after new keys and at start, at most every five minutes), and
    /// when a recovery code or a passkey is added, so this is only needed to upload at once.
    ///
    /// # Errors
    ///
    /// On any API error. The keys are marked as uploaded only after the server accepted the
    /// records, so the client's own upload (or a later call) sends them again.
    pub async fn vault_upload(&self) -> ChatResult<usize> {
        self.inner.upload_vault_records().await
    }

    /// Downloads every record of the vault and imports its keys. Returns how many keys were
    /// restored.
    ///
    /// # Errors
    ///
    /// If this device has no vault key. Records that do not open are only counted.
    pub async fn vault_download(&self) -> ChatResult<VaultImport> {
        let mut restored = VaultImport::default();
        let mut after: Option<String> = None;
        loop {
            let mut query = vec![("limit", "100".to_owned())];
            if let Some(a) = &after {
                query.push(("after", a.clone()));
            }
            let page: Paged<Record> = self
                .api()
                .typed(Method::GET, "/vault/records", &query, None)
                .await?;
            {
                let mut engine = self.engine().lock().await;
                let done = engine.vault_import_records(&page.items).map_err(e2ee)?;
                restored.keys += done.keys;
                restored.skipped += done.skipped;
                super::inner::Inner::save(&engine);
            }
            match page.next.as_ref().and_then(Value::as_str) {
                Some(next) => after = Some(next.to_owned()),
                None => break,
            }
        }
        self.retry_pending().await;
        Ok(restored)
    }

    /// Opens the vault with a recovery code and imports its keys: this device then reads the
    /// history the other devices backed up. Returns how many keys were restored.
    ///
    /// # Errors
    ///
    /// [`ChatError::NoVault`] without a vault, [`ChatError::VaultKeyWrong`] if the code does
    /// not open it (nothing is kept then).
    pub async fn vault_restore_with_recovery_code(&self, code: &str) -> ChatResult<VaultImport> {
        self.vault_unlock(VaultSecret::Recovery(code)).await?;
        self.vault_download().await
    }

    /// Opens the vault with a passkey and imports its keys, like
    /// [`Self::vault_restore_with_recovery_code`]: `prf_output` is what the platform's WebAuthn
    /// PRF returned for the credential `credential_id` and [`harmony_e2ee::vault::prf_salt`]
    /// (spec §4.9.2).
    ///
    /// # Errors
    ///
    /// [`ChatError::NoVault`] without a vault, [`ChatError::VaultKeyWrong`] if no passkey
    /// wrapper of that credential opens with that output (nothing is kept then).
    pub async fn vault_restore_with_passkey(
        &self,
        credential_id: &[u8],
        prf_output: &[u8; 32],
    ) -> ChatResult<VaultImport> {
        self.vault_unlock(VaultSecret::Passkey {
            credential_id,
            prf_output,
        })
        .await?;
        self.vault_download().await
    }

    /// Opens the vault with `secret` and keeps its key on this device. Nothing is kept if it
    /// does not open.
    pub(crate) async fn vault_unlock(&self, secret: VaultSecret<'_>) -> ChatResult<()> {
        let _one = self.inner.vault_gate.lock().await;
        let info = self.vault_info().await?.ok_or(ChatError::NoVault)?;
        let mut engine = self.engine().lock().await;
        match secret {
            VaultSecret::Recovery(code) => engine.vault_unlock_recovery(&info, code),
            VaultSecret::Passkey {
                credential_id,
                prf_output,
            } => engine.vault_unlock_prf(&info, credential_id, prf_output),
        }
        .map_err(|e| match e {
            E2eeError::VaultUnavailable => ChatError::VaultKeyWrong,
            other => e2ee(other),
        })?;
        super::inner::Inner::save(&engine);
        Ok(())
    }

    /// The wrappers of the vault (spec §4.9.1): each is one way to open it, a passkey (`prf`)
    /// or a recovery code. Empty if there is no vault.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn vault_wrappers(&self) -> ChatResult<Vec<Wrapper>> {
        Ok(self
            .vault_info()
            .await?
            .map_or_else(Vec::new, |info| info.wrappers))
    }

    /// Removes the wrapper `id` from the vault: that passkey or recovery code no longer opens
    /// it. The server keeps the last wrapper while the vault has records.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn vault_remove_wrapper(&self, id: &str) -> ChatResult<()> {
        self.api()
            .call(
                Method::DELETE,
                &api_path!("/vault/wrappers/{}", id),
                &[],
                None,
            )
            .await?;
        Ok(())
    }

    /// Deletes the key backup from the provider. A sensitive action (core §6.6): the user
    /// confirms at the identity provider through `prompt` if the server asks for it. This
    /// device keeps its own keys; other devices lose their way to restore.
    ///
    /// # Errors
    ///
    /// If the user does not confirm or the server refuses.
    pub async fn delete_vault(&self, prompt: &crate::login::StepUpPrompt) -> ChatResult<()> {
        let _one = self.inner.vault_gate.lock().await;
        self.api()
            .sensitive(Method::DELETE, "/vault", prompt)
            .await?;
        Ok(())
    }
}
