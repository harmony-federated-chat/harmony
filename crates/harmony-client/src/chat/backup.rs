// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! A new backup key after a device was lost (§4.9.4). The provider keeps the vault of the old key
//! frozen. One job, [`Inner::settle_backup`], does whatever is left to do: it can stop after any
//! step, on any device, and goes on from what the provider and this device have. The provider is
//! told that a frozen vault is finished only when everything in it was read here and is in the
//! vault in use, which the user can open.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use harmony_e2ee::approval::Statements;
use harmony_e2ee::vault::{Record, Wrapper, WrapperKind};
use harmony_e2ee::wire::VaultInfo;
use harmony_e2ee::{B64, E2eeEngine, OldVaultRead, VaultImport};
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};

use super::approval::statements;
use super::error::{ChatError, ChatErrorCode, ChatResult};
use super::events::Event;
use super::http::Api;
use super::inner::{ClientStorage, Inner};
use super::model::{OldBackup, Paged, VaultStatus};

/// Rounds of the job, with a growing pause, before it waits for the next connection.
const ROUNDS: u32 = 5;
/// Recovery codes that were sent to the provider and not shown to the user yet, by wrapper.
const UNSEEN: &str = "vault-code-unseen/";

/// `GET /vault`.
#[derive(Deserialize)]
pub(crate) struct Vaults {
    /// The vault in use, or else the frozen one of last.
    #[serde(flatten)]
    top: VaultInfo,
    /// Whether that one is frozen.
    #[serde(default)]
    frozen: bool,
    /// Those whose key was replaced, the newest first.
    #[serde(default, rename = "frozen_vaults")]
    pub replaced: Vec<Frozen>,
    /// The vault in use has a code that nobody has seen. Another device cannot know that and may
    /// have finished an old vault.
    #[serde(skip)]
    unseen: bool,
}

#[derive(Deserialize)]
pub(crate) struct Frozen {
    #[serde(flatten)]
    pub info: VaultInfo,
    #[serde(default, rename = "frozen_at")]
    since: Option<u64>,
    #[serde(default)]
    finished_at: Option<u64>,
    /// When the server removes it.
    #[serde(default)]
    goes_at: Option<u64>,
}

impl Vaults {
    pub(crate) fn in_use(&self) -> Option<&VaultInfo> {
        (!self.frozen).then_some(&self.top)
    }

    fn is_frozen(&self, id: &str) -> bool {
        self.replaced.iter().any(|f| f.info.vault_id == id)
    }

    /// Whether the user had a way to open the backup and has none to the new one.
    pub(crate) fn needs_new_way(&self) -> bool {
        self.in_use().is_none_or(|v| v.wrappers.is_empty())
            && (self.replaced.iter())
                .any(|f| (f.finished_at.is_none() || self.unseen) && !f.info.wrappers.is_empty())
    }

    /// Whether a new key will need a new way.
    pub(crate) fn has_ways(&self) -> bool {
        self.needs_new_way() || self.in_use().is_some_and(|v| !v.wrappers.is_empty())
    }
}

/// The vaults of this actor; `None` if there is none at all.
async fn read_vaults(api: &Api) -> ChatResult<Option<Vaults>> {
    match api.typed(Method::GET, "/vault", &[], None).await {
        Ok(vaults) => Ok(Some(vaults)),
        Err(err) if err.code() == Some(&ChatErrorCode::NotFound) => Ok(None),
        Err(err) => Err(err),
    }
}

/// Whether the vault in use is the one whose key this device holds, so that the key may be
/// registered. The key of a frozen or deleted one must not be.
pub(crate) async fn holds_vault_in_use<S: ClientStorage>(
    api: &Api,
    engine: &E2eeEngine<S>,
) -> ChatResult<bool> {
    let held = engine.vault_id()?;
    let vaults = read_vaults(api).await?;
    let in_use = vaults.as_ref().and_then(Vaults::in_use);
    Ok(held.is_some() && in_use.map(|v| &v.vault_id) == held.as_ref())
}

fn has(wrappers: &[Wrapper], kind: WrapperKind) -> bool {
    wrappers.iter().any(|w| w.kind == kind)
}

impl<S: ClientStorage> Inner<S> {
    /// The vaults, without the recovery codes that this device made and nobody has seen.
    pub(crate) async fn vaults(&self) -> ChatResult<Option<Vaults>> {
        let mut vaults = read_vaults(&self.api).await?;
        if let Some(v) = &mut vaults
            && !v.frozen
        {
            let unseen = self.unseen_codes().await?;
            v.unseen = v.top.wrappers.iter().any(|w| unseen.contains(&w.id));
            v.top.wrappers.retain(|w| !unseen.contains(&w.id));
        }
        Ok(vaults)
    }

    // ---- codes that nobody has seen ---------------------------------------------

    async fn unseen_codes(&self) -> ChatResult<BTreeSet<String>> {
        let engine = self.engine.lock().await;
        Ok((engine.storage().scan(UNSEEN)?.into_iter())
            .map(|(at, _)| at[UNSEEN.len()..].to_owned())
            .collect())
    }

    /// Notes for good whether the user has not seen the code of the wrapper `id` yet.
    async fn note_unseen(&self, id: &str, unseen: bool) -> ChatResult<()> {
        let saved = {
            let engine = self.engine.lock().await;
            let at = format!("{UNSEEN}{id}");
            if unseen {
                engine.storage().put(&at, b"1")?;
            } else {
                engine.storage().delete(&at)?;
            }
            Self::save_for_good(&engine)
        };
        saved.await
    }

    /// Stores a wrapper of the vault `vault_id`; the caller holds `vault_gate`. If it cannot be told whether the provider has
    /// it, the code in it counts as unseen: the user never got it.
    pub(crate) async fn put_wrapper(&self, vault_id: &str, wrapper: &Wrapper) -> ChatResult<()> {
        let is_code = wrapper.kind == WrapperKind::Recovery;
        if is_code {
            self.note_unseen(&wrapper.id, true).await?;
        }
        let mut body =
            serde_json::to_value(wrapper).map_err(|e| ChatError::protocol(e.to_string()))?;
        body["vault_id"] = json!(vault_id);
        let path = api_path!("/vault/wrappers/{}", wrapper.id);
        let stored = self.api.call(Method::PUT, &path, &[], Some(&body)).await;
        let known = match &stored {
            Ok(_) => true,
            Err(ChatError::Api { status, .. }) => *status < 500,
            Err(_) => false,
        };
        if is_code && known {
            self.note_unseen(&wrapper.id, false).await?;
        }
        stored.map(drop)
    }

    /// Removes the codes nobody has seen. The last wrapper stays while there are records.
    async fn drop_unseen_codes(&self) -> ChatResult<()> {
        for id in self.unseen_codes().await? {
            let path = api_path!("/vault/wrappers/{}", id);
            match self.api.call(Method::DELETE, &path, &[], None).await {
                Ok(_) => {}
                Err(err) if err.code() == Some(&ChatErrorCode::NotFound) => {}
                Err(err) => {
                    tracing::debug!(%err, "a recovery code nobody has seen stays for now");
                    continue;
                }
            }
            self.note_unseen(&id, false).await?;
        }
        Ok(())
    }

    // ---- which key is which --------------------------------------------------

    /// Takes over what the provider says about this actor's keys: which revocations are stored
    /// and which backup key is in use. Always both, or a prepared backup key could be dropped
    /// that the provider has registered. The groups are told of what this device revoked.
    pub(crate) async fn settle_own(&self, current: &Statements) -> ChatResult<()> {
        let (signed, saved) = {
            let mut engine = self.engine.lock().await;
            let signed = engine.has_signed()?;
            engine.own_approval(current)?;
            engine.settle_signed(current)?;
            engine.settle_vault(current)?;
            (signed, Self::save_for_good(&engine))
        };
        saved.await?;
        if signed {
            self.resolver
                .forget_approvals(&self.me.fid.parse().map_err(ChatError::crypto)?);
            if let Some(registry) = self.registry.upgrade() {
                for host in registry.all() {
                    host.tell_revocations_soon();
                }
            }
        }
        Ok(())
    }

    /// Whether the vault in use is another one than that of the backup key that counts, which this
    /// device holds.
    async fn is_foreign(&self, vaults: Option<&Vaults>) -> ChatResult<bool> {
        let Some(in_use) = vaults.and_then(Vaults::in_use) else {
            return Ok(false);
        };
        let held = self.engine.lock().await.vault_id()?;
        if held.is_none_or(|held| held == in_use.vault_id) {
            return Ok(false);
        }
        let current = statements(&self.api, &self.me.fid).await?;
        // Without a valid root nothing counts.
        Ok((self.engine.lock().await)
            .holds_the_backup_key(&current)
            .unwrap_or(false))
    }

    /// Puts the key held here where it belongs by what the provider has. Whose vault is frozen or
    /// was replaced opens what is in it, and is never in use again. The only key that counts stays,
    /// whatever vault the provider has: then something is wrong ([`VaultStatus::foreign`]).
    pub(crate) async fn align(&self, vaults: Option<&Vaults>) -> ChatResult<()> {
        let foreign = self.is_foreign(vaults).await?;
        let saved = {
            let mut engine = self.engine.lock().await;
            let (Some(held), Some(vaults)) = (engine.vault_id()?, vaults) else {
                return Ok(());
            };
            match vaults.in_use() {
                Some(v) if v.vault_id == held => engine.note_vault_made(&held)?,
                Some(_) if foreign => {
                    tracing::warn!("the key backup in use is not that of the registered key");
                }
                Some(_) => engine.vault_retire(&held)?,
                None if vaults.is_frozen(&held) => engine.vault_retire(&held)?,
                None => {}
            }
            Self::save_for_good(&engine)
        };
        saved.await
    }

    /// The vaults, once the keys held here are where they belong by `current` and by them.
    pub(crate) async fn look_at_backup(&self, current: &Statements) -> ChatResult<Option<Vaults>> {
        self.settle_own(current).await?;
        let vaults = self.vaults().await?;
        self.align(vaults.as_ref()).await?;
        Ok(vaults)
    }

    /// Makes the vault of the key held here; the caller holds `vault_gate`. Its approver key is named, so that the provider
    /// freezes the vault when that is revoked.
    pub(crate) async fn post_vault(&self) -> ChatResult<()> {
        let (id, approver) = {
            let engine = self.engine.lock().await;
            (engine.vault_id()?, engine.vault_approver()?)
        };
        let (Some(id), Some(approver)) = (id, approver) else {
            return Err(ChatError::BackupKeyMissing);
        };
        let body = json!({
            "vault_id": id, "wrappers": [], "approver": B64(approver.to_vec()).to_b64u(),
        });
        match self.api.post("/vault", &body).await {
            // This device or another one with the same key made it already.
            Err(err) if err.code() == Some(&ChatErrorCode::AlreadyExists) => {
                let vaults = read_vaults(&self.api).await?;
                if vaults
                    .as_ref()
                    .and_then(Vaults::in_use)
                    .map(|v| &v.vault_id)
                    != Some(&id)
                {
                    return Err(err);
                }
            }
            other => drop(other?),
        }
        self.engine.lock().await.note_vault_made(&id)?;
        Ok(())
    }

    // ---- the job -------------------------------------------------------------

    /// [`Self::settle_backup`] in the background, again with a growing pause if it fails.
    pub(crate) fn settle_backup_soon(self: &Arc<Self>) {
        let Some(home) = self
            .registry
            .upgrade()
            .and_then(|r| r.all().into_iter().find(|h| h.home))
        else {
            return;
        };
        super::life::spawn(&self.life, async move {
            for round in 0..ROUNDS {
                match home.settle_backup().await {
                    Ok(()) => return,
                    Err(err) => tracing::debug!(%err, "the key backup is not settled yet"),
                }
                crate::rt::sleep(Duration::from_secs(1 << round)).await;
            }
        });
    }

    /// Everything that is left to do after the backup key was replaced. The application hears of
    /// what changed, whoever did it.
    pub(crate) async fn settle_backup(self: &Arc<Self>) -> ChatResult<()> {
        if !self.home || self.is_waiting() {
            return Ok(());
        }
        let settled = self.settle_backup_now().await;
        if let Err(err) = self.tell_backup().await {
            tracing::debug!(%err, "cannot see how the key backup stands");
        }
        settled
    }

    async fn settle_backup_now(self: &Arc<Self>) -> ChatResult<()> {
        let _one = self.vault_gate.lock().await;
        let current = statements(&self.api, &self.me.fid).await?;
        let vaults = self.look_at_backup(&current).await?;
        // The other devices first: they may be needed to make a new way in.
        let shared = self.share_vault_key().await;
        let Some(mut vaults) = vaults else {
            return shared;
        };
        self.drop_unseen_codes().await?;
        self.read_old(&vaults).await?;
        if vaults.in_use().is_none() && !vaults.needs_new_way() && !vaults.replaced.is_empty() {
            let counts = {
                let engine = self.engine.lock().await;
                engine.vault_id()?.is_some() && !engine.vault_key_unregistered(&current)?
            };
            // Nobody had a way to open the old one, so the new one needs none.
            if counts {
                self.post_vault().await?;
                vaults = self.vaults().await?.ok_or(ChatError::NoVault)?;
            }
        }
        let held = self.engine.lock().await.vault_id()?;
        if held.is_some() && vaults.in_use().map(|v| &v.vault_id) == held.as_ref() {
            // A key that arrived meanwhile goes there too.
            for _ in 0..3 {
                self.upload_records().await?;
                if self.engine.lock().await.vault_has_all()? {
                    break;
                }
            }
            self.finish_old(&vaults).await?;
        }
        shared
    }

    /// Gives the other devices the new key; nobody while a lost device is still in the group.
    async fn share_vault_key(self: &Arc<Self>) -> ChatResult<()> {
        let messages = {
            let mut engine = self.engine.lock().await;
            let messages = engine.owed_vault_key(&*self.resolver)?;
            Self::save(&engine);
            messages
        };
        let Some(gid) = messages.first().map(|m| m.group_id.clone()) else {
            return Ok(());
        };
        if self.post_owed(&gid, &messages).await {
            return Ok(());
        }
        // The group moved on, or the host was not reached.
        self.catch_up(&gid).await?;
        Err(ChatError::Timeout(
            "the new backup key could not be sent yet".into(),
        ))
    }

    async fn old_read(&self, id: &str) -> ChatResult<Option<OldVaultRead>> {
        let old = self.engine.lock().await.old_vaults()?;
        Ok(old.into_iter().find(|(v, _)| v == id).map(|(_, read)| read))
    }

    /// Reads the frozen vaults whose key this device has, unless it did so before.
    pub(crate) async fn read_old(&self, vaults: &Vaults) -> ChatResult<()> {
        for old in &vaults.replaced {
            if self.old_read(&old.info.vault_id).await? == Some(OldVaultRead::Unread) {
                self.import_old(&old.info).await?;
            }
        }
        Ok(())
    }

    /// Reads a frozen vault whose key this device has. It counts as read when every record of it
    /// was opened and everything in them is stored here.
    pub(crate) async fn import_old(&self, info: &VaultInfo) -> ChatResult<VaultImport> {
        let id = &info.vault_id;
        let mut done = VaultImport::default();
        let mut seen = BTreeSet::new();
        let mut after: Option<String> = None;
        loop {
            let mut query = vec![("limit", "100".to_owned()), ("vault_id", id.clone())];
            query.extend(after.iter().map(|a| ("after", a.clone())));
            let page: Paged<Record> = self
                .api
                .typed(Method::GET, "/vault/records", &query, None)
                .await?;
            seen.extend(page.items.iter().map(|r| r.id.clone()));
            {
                let mut engine = self.engine.lock().await;
                let part = engine.old_vault_import(id, &page.items)?;
                done.keys += part.keys;
                done.skipped += part.skipped;
                Self::save(&engine);
            }
            match page.next.as_ref().and_then(Value::as_str) {
                Some(next) => after = Some(next.to_owned()),
                None => break,
            }
        }
        // Stored first: it is not read again.
        let saved = Self::save_for_good(&*self.engine.lock().await);
        saved.await?;
        if u64::try_from(seen.len()).unwrap_or(u64::MAX) < info.record_count {
            tracing::warn!(vault = %id, "the server left out records of an old key backup");
            return Ok(done);
        }
        let read = if done.skipped == 0 {
            OldVaultRead::Read
        } else {
            tracing::warn!(vault = %id, skipped = done.skipped, "an old key backup stays");
            OldVaultRead::Partly
        };
        let saved = {
            let engine = self.engine.lock().await;
            engine.note_old_vault_read(id, read)?;
            Self::save_for_good(&engine)
        };
        saved.await?;
        Ok(done)
    }

    /// Tells the provider which frozen vaults are not needed any more. Everything was uploaded to
    /// the vault in use a moment ago.
    async fn finish_old(&self, vaults: &Vaults) -> ChatResult<()> {
        if vaults.needs_new_way() || !self.engine.lock().await.vault_has_all()? {
            return Ok(());
        }
        for old in (vaults.replaced.iter()).filter(|f| f.finished_at.is_none()) {
            let id = &old.info.vault_id;
            if self.old_read(id).await? != Some(OldVaultRead::Read) {
                continue;
            }
            match self
                .api
                .post("/vault/finished", &json!({ "vault_id": id }))
                .await
            {
                Err(ChatError::Api { status, code, .. }) if status < 500 => {
                    // It stays, which loses nothing. The next connection tries again.
                    tracing::debug!(vault = %id, ?code, "an old key backup is not finished");
                }
                other => drop(other?),
            }
        }
        Ok(())
    }

    // ---- what the user is told -------------------------------------------------

    async fn tell_backup(&self) -> ChatResult<()> {
        let status = self.backup_status().await?;
        // The number of records grows all the time.
        let seen = VaultStatus {
            record_count: 0,
            ..status.clone()
        };
        let mut told = (self.backup_told.lock()).unwrap_or_else(std::sync::PoisonError::into_inner);
        if *told != seen {
            *told = seen;
            self.emit(Event::BackupChanged(status));
        }
        Ok(())
    }

    pub(crate) async fn backup_status(&self) -> ChatResult<VaultStatus> {
        let vaults = self.vaults().await?;
        // It may be news that the key held here was replaced.
        self.align(vaults.as_ref()).await?;
        let (held, read) = {
            let engine = self.engine.lock().await;
            (engine.vault_id()?, engine.old_vaults()?)
        };
        let Some(vaults) = vaults else {
            return Ok(VaultStatus {
                this_device_holds_key: held.is_some(),
                ..VaultStatus::default()
            });
        };
        let foreign = self.is_foreign(Some(&vaults)).await?;
        let in_use = vaults.in_use();
        let needs_new_way = vaults.needs_new_way();
        let mut waits_for_key = false;
        if in_use.is_none() && held.is_none() && !self.is_waiting() {
            let current = statements(&self.api, &self.me.fid).await?;
            waits_for_key = (self.engine.lock().await)
                .backup_key_registered(&current)
                .unwrap_or(false);
        }
        let old = (vaults.replaced.iter())
            .map(|f| OldBackup {
                vault_id: f.info.vault_id.clone(),
                frozen_at: f.since.unwrap_or_default(),
                record_count: f.info.record_count,
                has_recovery_code: has(&f.info.wrappers, WrapperKind::Recovery),
                has_passkey: has(&f.info.wrappers, WrapperKind::Prf),
                finished: f.finished_at.is_some(),
                goes_at: f.goes_at,
                read: (read.iter())
                    .find(|(id, _)| *id == f.info.vault_id)
                    .map(|(_, read)| *read),
            })
            .collect();
        let wrappers = in_use.map_or(&[][..], |v| &v.wrappers);
        Ok(VaultStatus {
            exists: in_use.is_some(),
            // With "Later" there is a key and no vault yet.
            this_device_holds_key: match in_use {
                Some(v) => held.as_ref() == Some(&v.vault_id),
                None => held.as_ref().is_some_and(|id| !vaults.is_frozen(id)),
            },
            has_recovery_code: has(wrappers, WrapperKind::Recovery),
            has_passkey: has(wrappers, WrapperKind::Prf),
            record_count: in_use.map_or(0, |v| v.record_count),
            needs_new_way,
            waits_for_key,
            foreign,
            old,
        })
    }
}
