// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! A new backup key after a device was lost (§4.9.4). A vault key is in one of four places:
//! *prepared* before the statement that registers it goes out, *in use*, *old* once its approver
//! key was revoked, or *offered* by another device until the served statements approve it. Only
//! the one in use seals and wraps anything, is registered and given to other devices; none that
//! was old is ever in use again.

use std::collections::{BTreeSet, HashSet};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::keys::StoredKey;
use super::{E2eeEngine, Judgement, VAULT_KEY, VaultImport, VaultState, weigh};
use crate::app_message::VaultKeyShare;
use crate::approval::{
    ApprovalKind, ApprovalSet, ApprovalStatement, Statements, vault_approver_key,
};
use crate::history::Key32;
use crate::resolver::CertResolver;
use crate::storage::Storage;
use crate::vault::{Record, open_record};
use crate::wire::{AppMessageRequest, VaultInfo};
use crate::{B64, E2eeError};

const PREPARED: &str = "vault-prepared";
const OLD_PREFIX: &str = "vault-old/";
const OFFERED_PREFIX: &str = "vault-offered/";
/// Offers kept at most: one that no statement approves waits for one that does.
const MAX_OFFERED: usize = 4;

/// The statements of one request bear dates this close together.
const ONE_REQUEST_MS: u64 = 5000;

/// How much of a frozen vault this device has imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OldVaultRead {
    /// Not all records were looked at.
    Unread,
    /// Everything in it is held here.
    Read,
    /// Some records do not open or do not fit: the vault must stay.
    Partly,
}

#[derive(Serialize, Deserialize)]
struct OldVault {
    vault_id: String,
    key: B64,
    read: OldVaultRead,
}

fn key32(key: &B64) -> Result<Key32, E2eeError> {
    (key.as_slice().try_into().map(Zeroizing::new)).map_err(|_| E2eeError::malformed("vault key"))
}

pub(super) fn approver(key: &B64) -> Result<[u8; 32], E2eeError> {
    Ok(vault_approver_key(&*key32(key)?)
        .verifying_key()
        .fingerprint())
}

impl<S: Storage> E2eeEngine<S> {
    fn stored_vault<T: for<'de> Deserialize<'de>>(&self, at: &str) -> Result<Option<T>, E2eeError> {
        let raw = self.storage.get(at)?;
        Ok(raw.map(|raw| serde_json::from_slice(&raw)).transpose()?)
    }

    /// Whether a revocation that is in force for this device names the approver key of `key`.
    pub(super) fn vault_key_revoked(&self, key: &B64) -> Result<bool, E2eeError> {
        let approver = approver(key)?;
        let pin = self.pin_of(&self.device.fid)?;
        Ok(pin.is_some_and(|p| p.revocations.iter().any(|r| r.revokes(&approver))))
    }

    /// The vault in use, if its key may still seal, wrap and be handed on.
    pub(super) fn sealing_vault(&self) -> Result<Option<VaultState>, E2eeError> {
        match self.vault_state()? {
            Some(v) if !self.vault_key_revoked(&v.key)? => Ok(Some(v)),
            _ => Ok(None),
        }
    }

    /// Whether the key of this vault was in use once and must not be again.
    pub(super) fn is_old_vault(&self, id: &str) -> Result<bool, E2eeError> {
        Ok(self.storage.get(&format!("{OLD_PREFIX}{id}"))?.is_some())
    }

    /// The statement for a new vault key, which goes out with the revocation of the old one. The
    /// key is kept until [`Self::settle_vault`] finds out what became of it: store it (and note
    /// the revocation, [`Self::note_signed`]) before the request.
    ///
    /// # Errors
    ///
    /// If signing or storage fails.
    pub fn prepare_vault(&self) -> Result<ApprovalStatement, E2eeError> {
        let v = if let Some(v) = self.stored_vault::<VaultState>(PREPARED)? {
            v
        } else {
            let key = Zeroizing::new(self.random::<32>()?);
            let v = VaultState {
                vault_id: self.new_ulid()?,
                key: B64(key.to_vec()),
                resent: true,
                made: false,
            };
            self.storage.put(PREPARED, &serde_json::to_vec(&v)?)?;
            v
        };
        ApprovalStatement::sign(
            &self.identity,
            &self.device.fid,
            ApprovalKind::Vault,
            None,
            &vault_approver_key(&*key32(&v.key)?).verifying_key(),
            "vault",
            self.now_ms(),
        )
    }

    /// The approver key of the prepared vault key.
    pub(super) fn prepared_approver(&self) -> Result<Option<[u8; 32]>, E2eeError> {
        let prepared = self.stored_vault::<VaultState>(PREPARED)?;
        prepared.map(|v| approver(&v.key)).transpose()
    }

    /// The provider refused the request with the prepared key.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn drop_prepared_vault(&self) -> Result<(), E2eeError> {
        Ok(self.storage.delete(PREPARED)?)
    }

    /// Puts every vault key where it belongs by what the provider serves: one that was revoked
    /// becomes old, a prepared or offered one that is approved comes into use. Whether the one in
    /// use is another now. Call it after [`Self::settle_signed`] with the same statements.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn settle_vault(&mut self, statements: &Statements) -> Result<bool, E2eeError> {
        let fid = self.device.fid.clone();
        let pin = self.pin_of(&fid)?;
        let Judgement::Approvals(set) = weigh(&fid, statements, pin.as_ref(), self.now_ms(), &[])
        else {
            return Ok(false);
        };
        let set: &ApprovalSet = &set;
        let before = self.vault_id()?;
        if let Some(v) = self.vault_state()?
            && set.revoked_by(&approver(&v.key)?).is_some()
        {
            self.vault_retire(&v.vault_id)?;
        }
        if let Some(v) = self.stored_vault::<VaultState>(PREPARED)? {
            let key = approver(&v.key)?;
            if set.is_approver(&key) {
                // It was registered for the one in use, which the same request revoked.
                if let Some(held) = self.vault_id()? {
                    self.vault_retire(&held)?;
                }
                self.save_vault(&v)?;
                self.storage.delete(PREPARED)?;
                self.owe_vault_key()?;
            } else if set.revoked_by(&key).is_some() {
                // Nobody else ever had it.
                self.storage.delete(PREPARED)?;
            } else {
                let named = (statements.approvals.iter())
                    .any(|s| s.subject().is_ok_and(|k| k.fingerprint() == key));
                if !named && !self.has_signed()? {
                    self.storage.delete(PREPARED)?;
                }
            }
        }
        for (at, raw) in self.storage.scan(OFFERED_PREFIX)? {
            let v: VaultKeyShare = serde_json::from_slice(&raw)?;
            let key = approver(&v.key)?;
            if set.revoked_by(&key).is_some() {
                self.keep_old(&v.vault_id, v.key)?;
            } else if set.is_approver(&key) && !self.is_old_vault(&v.vault_id)? {
                let unregistered = match self.vault_state()? {
                    Some(held) => !set.is_approver(&approver(&held.key)?),
                    None => true,
                };
                if !unregistered {
                    continue;
                }
                if let Some(held) = self.vault_id()? {
                    self.vault_retire(&held)?;
                }
                self.save_vault(&VaultState {
                    vault_id: v.vault_id,
                    key: v.key,
                    resent: true,
                    made: false,
                })?;
            } else {
                continue;
            }
            self.storage.delete(&at)?;
        }
        Ok(self.vault_id()? != before)
    }

    fn keep_old(&self, id: &str, key: B64) -> Result<(), E2eeError> {
        if self.is_old_vault(id)? {
            return Ok(());
        }
        let old = OldVault {
            vault_id: id.to_owned(),
            key,
            read: OldVaultRead::Unread,
        };
        let at = format!("{OLD_PREFIX}{id}");
        Ok(self.storage.put(&at, &serde_json::to_vec(&old)?)?)
    }

    /// The vault `id` is frozen or was replaced: its key, if it is the one in use, only opens
    /// what is in it from now on.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn vault_retire(&mut self, id: &str) -> Result<(), E2eeError> {
        if let Some(v) = self.vault_state()?
            && v.vault_id == id
        {
            self.keep_old(id, v.key)?;
            self.storage.delete(VAULT_KEY)?;
        }
        Ok(())
    }

    /// Whether the provider is known to have the vault in use. A key that took the place of a
    /// revoked one has none until the user has a new way to open it.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn vault_made(&self) -> Result<bool, E2eeError> {
        Ok(self.vault_state()?.is_some_and(|v| v.made))
    }

    /// The provider has the vault `id`.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn note_vault_made(&self, id: &str) -> Result<(), E2eeError> {
        if let Some(mut v) = self.vault_state()?
            && v.vault_id == id
            && !v.made
        {
            v.made = true;
            self.storage.put(VAULT_KEY, &serde_json::to_vec(&v)?)?;
        }
        Ok(())
    }

    // ----- old vaults ----------------------------------------------------------

    /// The old vaults this device has the key of.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn old_vaults(&self) -> Result<Vec<(String, OldVaultRead)>, E2eeError> {
        (self.storage.scan(OLD_PREFIX)?.into_iter())
            .map(|(_, raw)| {
                let v: OldVault = serde_json::from_slice(&raw)?;
                Ok((v.vault_id, v.read))
            })
            .collect()
    }

    /// Opens a frozen vault with a PRF output, for what is in it and nothing else.
    ///
    /// # Errors
    ///
    /// [`E2eeError::VaultUnavailable`] if no wrapper opens.
    pub fn old_vault_unlock_prf(
        &mut self,
        info: &VaultInfo,
        credential_id: &[u8],
        prf_output: &[u8; 32],
    ) -> Result<(), E2eeError> {
        let vk = Self::open_prf(info, credential_id, prf_output)?;
        self.unlocked_old(&info.vault_id, &vk)
    }

    /// Opens a frozen vault with its recovery code, for what is in it and nothing else.
    ///
    /// # Errors
    ///
    /// [`E2eeError::VaultUnavailable`] if the code is wrong.
    #[cfg(feature = "recovery-code")]
    pub fn old_vault_unlock_recovery(
        &mut self,
        info: &VaultInfo,
        code: &str,
    ) -> Result<(), E2eeError> {
        let vk = Self::open_recovery(info, code)?;
        self.unlocked_old(&info.vault_id, &vk)
    }

    fn unlocked_old(&mut self, id: &str, vk: &Key32) -> Result<(), E2eeError> {
        self.vault_retire(id)?;
        self.keep_old(id, B64(vk.to_vec()))
    }

    /// Imports records of the old vault `id`. Its keys are not in the vault in use, so they are
    /// uploaded there. `skipped` also counts keys there was no room for.
    ///
    /// # Errors
    ///
    /// [`E2eeError::VaultUnavailable`] without its key.
    pub fn old_vault_import(
        &mut self,
        id: &str,
        records: &[Record],
    ) -> Result<VaultImport, E2eeError> {
        let old: OldVault = (self.stored_vault(&format!("{OLD_PREFIX}{id}"))?)
            .ok_or(E2eeError::VaultUnavailable)?;
        let vk = key32(&old.key)?;
        self.import_records(records, false, |r| open_record(id, &vk, r))
    }

    /// Notes how much of the old vault `id` is held here. Store what was imported first.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn note_old_vault_read(&self, id: &str, read: OldVaultRead) -> Result<(), E2eeError> {
        let at = format!("{OLD_PREFIX}{id}");
        if let Some(mut old) = self.stored_vault::<OldVault>(&at)? {
            old.read = read;
            self.storage.put(&at, &serde_json::to_vec(&old)?)?;
        }
        Ok(())
    }

    /// Whether every key of this actor that is held here is in the vault in use: also one that is
    /// in doubt and therefore not uploaded, which an old vault may have the only copy of. Not
    /// asked of a received key where the own group told the key, or will tell it.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn vault_has_all(&self) -> Result<bool, E2eeError> {
        let mut held = Vec::new();
        for (k, raw) in self.storage.scan("hk/")? {
            // One that cannot be read is not known to be there.
            let Ok(s) = serde_json::from_slice::<StoredKey>(&raw) else {
                return Ok(false);
            };
            held.push((k, s));
        }
        self.drop_early(&mut held)?;
        let told: HashSet<(B64, u64)> = (held.iter())
            .filter(|(_, s)| s.own_live)
            .map(|(_, s)| (s.entry.group_id.clone(), s.entry.epoch))
            .collect();
        Ok(held.iter().all(|(_, s)| {
            let known = told.contains(&(s.entry.group_id.clone(), s.entry.epoch));
            s.in_vault || !s.confirmed || (known && s.is_worthless())
        }))
    }

    /// Whether a backup key counts, held here or not.
    ///
    /// # Errors
    ///
    /// [`E2eeError::NotApproved`] if the statements have no valid root.
    pub fn backup_key_registered(&self, statements: &Statements) -> Result<bool, E2eeError> {
        Ok(!self.own_set(statements)?.vault_keys(statements).is_empty())
    }

    /// Whether the vault key held here is one that counts, and the only one: then a vault in use
    /// that is not its own was not made by the devices of this actor.
    ///
    /// # Errors
    ///
    /// [`E2eeError::NotApproved`] if the statements have no valid root.
    pub fn holds_the_backup_key(&self, statements: &Statements) -> Result<bool, E2eeError> {
        let counting = self.own_set(statements)?.vault_keys(statements);
        let held = self.vault_approver()?;
        Ok(counting.len() == 1 && held.is_some_and(|k| counting.contains(&k)))
    }

    /// Whether the devices `sessions` may know the backup key that counts. Not if their keys were
    /// taken away before it was registered or by the same request: another device was quicker to
    /// replace it. What came first is said by the order of the served list, as the clocks of
    /// different devices differ. In doubt they know it: that costs a new recovery code, no more.
    ///
    /// # Errors
    ///
    /// [`E2eeError::NotApproved`] if the statements have no valid root.
    pub fn may_know_backup(
        &self,
        statements: &Statements,
        sessions: &BTreeSet<String>,
    ) -> Result<bool, E2eeError> {
        let set = self.own_set(statements)?;
        let keys = |wanted: &dyn Fn(&ApprovalStatement) -> bool| -> BTreeSet<[u8; 32]> {
            (statements.approvals.iter().filter(|s| wanted(s)))
                .filter_map(|s| Some(s.subject().ok()?.fingerprint()))
                .collect()
        };
        let mut current = (set.counted(statements)).filter(|s| {
            s.kind == ApprovalKind::Vault
                && s.subject().is_ok_and(|k| set.is_approver(&k.fingerprint()))
        });
        let (Some(new), None) = (current.next(), current.next()) else {
            return Ok(true);
        };
        let revocations: Vec<_> = (statements.revocations.iter())
            .filter(|r| set.applies(r))
            .collect();
        // A later one by the same device may name the key again.
        let first = |key: &[u8; 32]| revocations.iter().position(|r| r.revokes(key));
        // The statements of one request are signed one after the other, the new key's first.
        let until = new.issued_at.saturating_add(ONE_REQUEST_MS);
        let Some(last) = (keys(&|s| s.kind == ApprovalKind::Vault).iter())
            .filter_map(first)
            .filter(|i| {
                let r = revocations[*i];
                r.signer == new.signer && (new.issued_at..=until).contains(&r.issued_at)
            })
            .max()
        else {
            return Ok(true);
        };
        let own = self.identity_key().fingerprint();
        let theirs = keys(&|s| s.session_id.as_ref().is_some_and(|s| sessions.contains(s)));
        Ok((theirs.iter().filter(|key| **key != own))
            .any(|key| first(key).is_none_or(|i| i > last || revocations[i].issued_at > until)))
    }

    /// Whether the recovery code `code` opens the vault. Nothing is kept.
    #[cfg(feature = "recovery-code")]
    #[must_use]
    pub fn opens_with_recovery(info: &VaultInfo, code: &str) -> bool {
        Self::open_recovery(info, code).is_ok()
    }

    /// Whether a PRF output opens the vault. Nothing is kept.
    #[must_use]
    pub fn opens_with_prf(info: &VaultInfo, credential_id: &[u8], prf_output: &[u8; 32]) -> bool {
        Self::open_prf(info, credential_id, prf_output).is_ok()
    }

    // ----- the other devices (§4.6.5) --------------------------------------------

    /// The other devices are to get the key in use.
    fn owe_vault_key(&mut self) -> Result<(), E2eeError> {
        if let Some(gid) = self.device.personal_group.clone()
            && self.active_group(&gid).is_ok()
        {
            let mut record = self.record(&gid)?;
            record.owed_vault_key = true;
            self.save_record(&record)?;
        }
        Ok(())
    }

    /// The `vault_key` messages the other devices in the personal group are owed. None while a
    /// leaf of it is not an approved own device; they stay owed ([`Self::settle_group`]).
    ///
    /// # Errors
    ///
    /// If storage or the personal group fails.
    pub fn owed_vault_key(
        &mut self,
        resolver: &dyn CertResolver,
    ) -> Result<Vec<AppMessageRequest>, E2eeError> {
        let Some(gid) = self.device.personal_group.clone() else {
            return Ok(Vec::new());
        };
        if self.active_group(&gid).is_err() || !self.record(&gid)?.owed_vault_key {
            return Ok(Vec::new());
        }
        self.sync_when_approved(&gid, resolver)
    }

    /// Another own device offers a vault key. Whether it says something new; it comes into use
    /// when the statements approve it ([`Self::settle_vault`]).
    pub(super) fn take_offer(&self, offer: &VaultKeyShare) -> Result<bool, E2eeError> {
        if !crate::ulid::is_ulid(&offer.vault_id) || offer.key.as_slice().len() != 32 {
            return Err(E2eeError::malformed("vault key"));
        }
        if self.vault_id()?.as_ref() == Some(&offer.vault_id)
            || self.is_old_vault(&offer.vault_id)?
        {
            return Ok(false);
        }
        let at = format!("{OFFERED_PREFIX}{}", offer.vault_id);
        self.storage.put(&at, &serde_json::to_vec(offer)?)?;
        // By age: the ids are ULIDs.
        let all = self.storage.scan(OFFERED_PREFIX)?;
        for (at, _) in all.iter().rev().skip(MAX_OFFERED) {
            self.storage.delete(at)?;
        }
        Ok(true)
    }
}
