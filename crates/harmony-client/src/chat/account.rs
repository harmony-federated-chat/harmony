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
use super::error::{ChatError, ChatResult};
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

    /// The state of this actor's key backup.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn vault_status(&self) -> ChatResult<VaultStatus> {
        self.inner.backup_status().await
    }

    /// Puts this device's keys into the backup at once, so that a new way to open it opens
    /// something. What fails is tried again in the background.
    async fn fill_vault(&self) {
        if let Err(err) = self.inner.upload_vault_records().await {
            tracing::warn!(%err, "filling the new key backup failed; trying again");
            self.inner.vault_upload_soon().await;
        }
        // A new way in was all that was missing to finish an old backup.
        self.inner.settle_backup_soon();
    }

    /// Makes sure this device holds the vault key and the provider has the vault: creates both
    /// on the first device, and the vault alone for a key that took the place of a revoked one.
    /// Fails if the provider has a vault this device cannot open (restore it with a recovery code
    /// or a passkey first), or if the key that counts has not arrived here. Old vaults that this device
    /// cannot open are no reason to fail. The caller holds `vault_gate`: no upload may meet a
    /// backup that this device has the key of and the provider not yet.
    async fn ensure_vault(&self) -> ChatResult<()> {
        let inner = &self.inner;
        let current = super::approval::statements(self.api(), &inner.me.fid).await?;
        let vaults = inner.look_at_backup(&current).await?;
        if let Some(in_use) = vaults.as_ref().and_then(|v| v.in_use()) {
            return match self.engine().lock().await.vault_id()? {
                Some(held) if held == in_use.vault_id => Ok(()),
                Some(_) => Err(ChatError::BackupForeign),
                None => Err(ChatError::protocol(
                    "a key backup exists but this device cannot open it; restore it with the recovery code",
                )),
            };
        }
        let replaced = vaults.is_some_and(|v| !v.replaced.is_empty());
        let saved = {
            let mut engine = self.engine().lock().await;
            // The vault of this key was deleted. It is not made again under the same ID: other
            // devices would take their keys for uploaded.
            if let Some(held) = engine.vault_id()?
                && (!replaced || engine.vault_made()?)
            {
                engine.vault_retire(&held)?;
            }
            let held = engine.vault_id()?.is_some();
            // A key that came from another device may be one that was never registered.
            if replaced
                && engine.backup_key_registered(&current)?
                && (!held || engine.vault_key_unregistered(&current)?)
            {
                return Err(ChatError::BackupKeyMissing);
            }
            if !held {
                engine.vault_create()?;
            }
            super::inner::Inner::save_for_good(&engine)
        };
        saved.await?;
        inner.post_vault().await?;
        // The vault key can approve devices from now on (§4.2.7).
        let engine = self.engine().lock().await;
        super::approval::register_vault(self.api(), &engine, &current).await;
        Ok(())
    }

    /// The vault in use, for a wrapper made with the engine at hand.
    fn vault_in_use(engine: &harmony_e2ee::E2eeEngine<S>) -> ChatResult<String> {
        (engine.vault_id()?).ok_or(ChatError::BackupKeyMissing)
    }

    /// Creates a recovery code (opt-in, spec Q2) and stores its wrapper with the provider,
    /// making the vault first if there is none. Returns the code, to show once: it is the only
    /// way to open the backup when no other device is left.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn vault_create_recovery_code(&self) -> ChatResult<String> {
        let one = self.inner.vault_gate.lock().await;
        self.ensure_vault().await?;
        let (vault_id, (code, wrapper)) = {
            let engine = self.engine().lock().await;
            let made = engine.vault_recovery_wrapper()?;
            (Self::vault_in_use(&engine)?, made)
        };
        self.inner.put_wrapper(&vault_id, &wrapper).await?;
        drop(one);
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
        let one = self.inner.vault_gate.lock().await;
        self.ensure_vault().await?;
        let (vault_id, wrapper) = {
            let engine = self.engine().lock().await;
            let made = engine.vault_prf_wrapper(credential_id, rp_id, prf_output)?;
            (Self::vault_in_use(&engine)?, made)
        };
        self.inner.put_wrapper(&vault_id, &wrapper).await?;
        drop(one);
        self.fill_vault().await;
        Ok(wrapper)
    }

    /// Makes a new backup with a new key and a new recovery code, which it returns to show once.
    /// For when a lost device may know the backup key: when this returns, no other backup key
    /// counts, whatever counted before, and none of them comes back at a later start. Nothing that
    /// this device can open is lost, and it can be called again if it fails at any point. A
    /// sensitive action (core §6.6).
    ///
    /// - At a server that takes revocations ([`Self::takes_revocations`]) the key is replaced as by
    ///   [`Self::replace_backup_key`]: one confirmation, and the backup so far stays readable.
    /// - At an older one this device reads the backup and deletes it, with the old ones whose key
    ///   was replaced. If a backup key counts then, only a new root takes it away: this device
    ///   becomes the root (again), and the user's other devices are to be approved anew. That is a
    ///   second confirmation. A proof ([`crate::login::StepUpPrompt::with_proof`]) is good for one,
    ///   so this then fails with [`ChatError::StepUpRequired`] a second time, and the next call goes
    ///   on from there.
    ///
    /// # Errors
    ///
    /// [`ChatError::BackupKeyMissing`] if this device cannot open the backup in use; nothing is
    /// deleted then, nor if this device is not approved, the backup cannot be read or the user
    /// does not confirm. [`ChatError::RootAlready`] at an older server that has revocations of this
    /// device all the same: signing in again helps.
    pub async fn remake_backup(&self, prompt: &crate::login::StepUpPrompt) -> ChatResult<String> {
        let (current, revocations) = super::revoke::served(self.api(), &self.inner.me.fid).await?;
        let status = (self.engine().lock().await)
            .own_approval(&current)
            .map_err(e2ee)?;
        if status != harmony_e2ee::ApprovalStatus::Approved {
            return Err(ChatError::crypto("this device is not approved yet"));
        }
        if revocations {
            use super::revoke::LostBackup;
            if matches!(
                self.replace_backup_key(prompt).await?,
                LostBackup::Known | LostBackup::Unchecked
            ) {
                return Err(ChatError::BackupKeyMissing);
            }
        } else {
            self.drop_backup(prompt).await?;
        }
        self.make_only_backup().await?;
        self.vault_create_recovery_code().await
    }

    /// Reads the backup and deletes it, and then takes away the backup keys that still count, with
    /// a new root. In this order: the key of a backup in use is registered again.
    async fn drop_backup(&self, prompt: &crate::login::StepUpPrompt) -> ChatResult<()> {
        let inner = &self.inner;
        let status = self.vault_status().await?;
        if status.exists {
            if !status.this_device_holds_key || status.foreign {
                return Err(ChatError::BackupKeyMissing);
            }
            self.vault_download().await?;
        }
        let _one = inner.vault_gate.lock().await;
        if let Some(vaults) = inner.vaults().await? {
            inner.read_old(&vaults).await?;
        }
        // From here on it may be the only copy.
        let saved = super::inner::Inner::save_for_good(&*self.engine().lock().await);
        saved.await?;
        // Also said before the deletion if it cannot be done.
        self.root_against_backup_keys().await?;
        let mut prompt = prompt.clone();
        if status.exists || !status.old.is_empty() {
            self.api()
                .sensitive(Method::DELETE, "/vault", &prompt)
                .await?;
            prompt = prompt.once_more();
        }
        match self.root_against_backup_keys().await? {
            Some(root) => self.publish_root(&root, &prompt).await,
            None => Ok(()),
        }
    }

    /// The root statement that takes away every backup key, if one counts.
    async fn root_against_backup_keys(
        &self,
    ) -> ChatResult<Option<harmony_e2ee::approval::ApprovalStatement>> {
        // The engine first: whoever registers the backup key has it until that is done.
        let engine = self.engine().lock().await;
        let current = super::approval::statements(self.api(), &self.inner.me.fid).await?;
        if !engine.backup_key_registered(&current)? {
            return Ok(None);
        }
        Ok(Some(engine.approval_root_again(&current)?))
    }

    /// Makes the vault of a new key, and makes sure that this key counts and no other.
    async fn make_only_backup(&self) -> ChatResult<()> {
        let _one = self.inner.vault_gate.lock().await;
        self.ensure_vault().await?;
        let engine = self.engine().lock().await;
        let fid = &self.inner.me.fid;
        let mut current = super::approval::statements(self.api(), fid).await?;
        if engine.vault_key_unregistered(&current)? {
            super::approval::register_vault(self.api(), &engine, &current).await;
            current = super::approval::statements(self.api(), fid).await?;
        }
        if engine.holds_the_backup_key(&current)? {
            Ok(())
        } else {
            Err(ChatError::protocol(
                "the new backup key is not the only one that counts; try again",
            ))
        }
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
        let held = self.engine().lock().await.vault_id()?;
        let id = held.ok_or(E2eeError::VaultUnavailable)?;
        loop {
            // By its ID: the server also has those that were replaced.
            let mut query = vec![("limit", "100".to_owned()), ("vault_id", id.clone())];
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
    /// history the other devices backed up. Returns how many keys were restored. A code from before
    /// the backup key was replaced opens the old backup, for its history and nothing else.
    ///
    /// # Errors
    ///
    /// [`ChatError::NoVault`] without a vault, [`ChatError::VaultKeyWrong`] if the code does
    /// not open it (nothing is kept then).
    pub async fn vault_restore_with_recovery_code(&self, code: &str) -> ChatResult<VaultImport> {
        self.vault_restore(&VaultSecret::Recovery(code)).await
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
        self.vault_restore(&VaultSecret::Passkey {
            credential_id,
            prf_output,
        })
        .await
    }

    async fn vault_restore(&self, secret: &VaultSecret<'_>) -> ChatResult<VaultImport> {
        let restored = match self.vault_unlock(secret, false).await? {
            Some(old) => {
                let restored = {
                    let _one = self.inner.vault_gate.lock().await;
                    self.inner.import_old(&old).await?
                };
                self.retry_pending().await;
                restored
            }
            None => self.vault_download().await?,
        };
        self.inner.settle_backup_soon();
        Ok(restored)
    }

    /// Opens the vault with `secret` and keeps its key on this device. If it opens a replaced one,
    /// that is returned; its key is for what is in it and nothing else, so with `to_approve` that
    /// is an error. Nothing is kept if nothing opens or on an error.
    pub(crate) async fn vault_unlock(
        &self,
        secret: &VaultSecret<'_>,
        to_approve: bool,
    ) -> ChatResult<Option<VaultInfo>> {
        type Engine<S> = harmony_e2ee::E2eeEngine<S>;
        let _one = self.inner.vault_gate.lock().await;
        let vaults = self.inner.vaults().await?.ok_or(ChatError::NoVault)?;
        let opens = |info: &VaultInfo| match secret {
            VaultSecret::Recovery(code) => Engine::<S>::opens_with_recovery(info, code),
            VaultSecret::Passkey {
                credential_id,
                prf_output,
            } => Engine::<S>::opens_with_prf(info, credential_id, prf_output),
        };
        let in_use = vaults.in_use().filter(|v| opens(v));
        let old = (vaults.replaced.iter()).map(|f| &f.info).find(|v| opens(v));
        if in_use.is_none() {
            match old {
                None => return Err(ChatError::VaultKeyWrong),
                Some(_) if to_approve => return Err(ChatError::BackupReplaced),
                Some(_) => {}
            }
        } else {
            // A key of another vault that is held here is not written over.
            self.inner.align(Some(&vaults)).await?;
        }
        let saved = {
            let mut engine = self.engine().lock().await;
            match (in_use.or(old), secret) {
                (None, _) => return Err(ChatError::VaultKeyWrong),
                (Some(v), VaultSecret::Recovery(code)) if in_use.is_some() => {
                    engine.vault_unlock_recovery(v, code)?;
                }
                (Some(v), VaultSecret::Recovery(code)) => {
                    engine.old_vault_unlock_recovery(v, code)?;
                }
                (
                    Some(v),
                    VaultSecret::Passkey {
                        credential_id,
                        prf_output,
                    },
                ) if in_use.is_some() => engine.vault_unlock_prf(v, credential_id, prf_output)?,
                (
                    Some(v),
                    VaultSecret::Passkey {
                        credential_id,
                        prf_output,
                    },
                ) => engine.old_vault_unlock_prf(v, credential_id, prf_output)?,
            }
            super::inner::Inner::save_for_good(&engine)
        };
        saved.await?;
        Ok(if in_use.is_some() { None } else { old.cloned() })
    }

    /// The wrappers of the vault (spec §4.9.1): each is one way to open it, a passkey (`prf`)
    /// or a recovery code. Empty if there is no vault, or none with the new key after a loss
    /// ([`VaultStatus::old`] and [`Self::old_vault_wrappers`] for those that were replaced).
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn vault_wrappers(&self) -> ChatResult<Vec<Wrapper>> {
        let vaults = self.inner.vaults().await?;
        let in_use = vaults.as_ref().and_then(|v| v.in_use());
        Ok(in_use.map_or_else(Vec::new, |info| info.wrappers.clone()))
    }

    /// The wrappers of the vaults whose key was replaced: they open the old history
    /// ([`Self::vault_restore_with_recovery_code`], [`Self::vault_restore_with_passkey`]) and
    /// approve nothing.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn old_vault_wrappers(&self) -> ChatResult<Vec<Wrapper>> {
        let vaults = self.inner.vaults().await?;
        Ok((vaults.into_iter().flat_map(|v| v.replaced))
            .flat_map(|f| f.info.wrappers)
            .collect())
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

    /// Deletes the key backup from the provider, and with it every old one whose key was replaced:
    /// history that is only in them is gone. A sensitive action (core §6.6): the user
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
