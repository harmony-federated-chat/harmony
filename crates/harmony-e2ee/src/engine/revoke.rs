// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Taking away the keys of this actor's devices (§4.2.7), and telling the groups of it (§4.6.5).

use std::collections::BTreeSet;

use openmls::prelude::{MlsGroup, StagedCommit};
use serde::{Deserialize, Serialize};

use super::{E2eeEngine, GroupRecord, Judgement, Pin, weigh};
use crate::app_message::AppBody;
use crate::approval::{
    ApprovalKind, ApprovalSet, ApprovalStatement, Claim, MAX_KEEP, MAX_REVOKED, Revocation,
    Statements,
};
use crate::credential::HarmonyCredential;
use crate::storage::Storage;
use crate::wire::{AppMessageRequest, DeviceRef};
use crate::{B64, E2eeError};

const OWED_PREFIX: &str = "approval-owed/";
/// Revocations that went to the provider and are not confirmed yet.
const SIGNED_PREFIX: &str = "approval-signed/";
/// How long the provider may take to show one before it is taken for refused.
const SIGNED_FOR_MS: u64 = 24 * 60 * 60 * 1000;
/// Recipients of a message at most (§4.6.5).
const MAX_RECIPIENTS: usize = 100;

/// What a revocation is to take away.
#[derive(Debug, Clone, Default)]
pub struct Revoke {
    /// The sessions of this actor whose keys are revoked. The own one is a sign-out.
    pub sessions: BTreeSet<String>,
    /// The devices are lost, stolen or somebody else's: also revoke every device that was
    /// approved through them ([`E2eeEngine::approved_through`]) and is not one of these sessions.
    /// `None` for a sign-out, which leaves those devices alone.
    pub lost: Option<BTreeSet<String>>,
    /// Sessions that have ended for good. Their keys are revoked along with the others.
    pub ended: BTreeSet<String>,
    /// The backup key is replaced by the prepared one ([`E2eeEngine::prepare_vault`]): also
    /// revoke every other backup key that counts.
    pub replace_backup: bool,
    /// With `lost`: revoke no backup key, because it is not sure that this device holds the
    /// current one. Otherwise the real one could be revoked for good.
    pub leave_backup: bool,
}

/// A device that was approved through a lost one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApprovedDevice {
    /// Its session.
    pub session_id: String,
    /// When it was approved (ms), as the approval says.
    pub approved_at: u64,
    /// Whether the backup key (recovery code or passkey) approved it. A lost device knows that
    /// key.
    pub by_backup: bool,
    /// Whether it is this device, which always stays.
    pub current: bool,
}

/// Who revoked this device, for its own screen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RevokedHere {
    /// The session that signed it, if it is known.
    pub by_session: Option<String>,
    /// When it was signed (ms).
    pub at: u64,
    /// `signed_out` or `lost`.
    pub reason: String,
}

/// What tells later who revoked this device, without any of its keys: whose it was, the
/// fingerprint of its key, and what it pinned of the actor's statements.
#[derive(Serialize, Deserialize)]
pub struct DeviceTrace {
    fid: String,
    key: B64,
    pin: Option<Pin>,
}

impl std::fmt::Debug for DeviceTrace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceTrace")
            .field("fid", &self.fid)
            .finish_non_exhaustive()
    }
}

impl DeviceTrace {
    /// Whose device it was.
    #[must_use]
    pub fn fid(&self) -> &str {
        &self.fid
    }

    /// As [`E2eeEngine::revoked_here`], at the time `now` (ms).
    ///
    /// # Errors
    ///
    /// If the statements show no valid root.
    pub fn revoked(
        &self,
        statements: &Statements,
        now: u64,
    ) -> Result<Option<RevokedHere>, E2eeError> {
        let set = set_of(&self.fid, statements, self.pin.as_ref(), now)?;
        Ok(<[u8; 32]>::try_from(self.key.as_slice())
            .ok()
            .and_then(|own| who_revoked(&set, statements, &own)))
    }
}

/// What the statements of `fid` come to.
fn set_of(
    fid: &str,
    statements: &Statements,
    pin: Option<&Pin>,
    now: u64,
) -> Result<std::sync::Arc<ApprovalSet>, E2eeError> {
    match weigh(fid, statements, pin, now, &[]) {
        Judgement::Approvals(set) => Ok(set),
        Judgement::NoRoot | Judgement::Older => Err(E2eeError::NotApproved(
            "the server shows no valid root of this actor".into(),
        )),
    }
}

fn who_revoked(set: &ApprovalSet, statements: &Statements, own: &[u8; 32]) -> Option<RevokedHere> {
    // The first one that says so: the same device names the key again when it signs out others.
    let first = (statements.revocations.iter()).find(|r| r.revokes(own) && set.applies(r));
    let r = first.or_else(|| set.revoked_by(own))?;
    let by = (statements.approvals.iter())
        .find(|s| key_of(s).is_some_and(|k| r.signer.as_slice() == k))
        .and_then(|s| s.session_id.clone());
    Some(RevokedHere {
        by_session: by,
        at: r.issued_at,
        reason: r.reason.clone(),
    })
}

/// A group that is still to be told of a revocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwedRevocation {
    /// Which one.
    pub id: String,
    /// The group.
    pub group_id: B64,
}

/// A revocation some groups are still to be told of.
#[derive(Serialize, Deserialize)]
struct Owed {
    claim: Claim,
    /// The groups, with the devices that were told.
    groups: Vec<(B64, Vec<DeviceRef>)>,
}

fn hash_id(r: &Revocation) -> Result<String, E2eeError> {
    Ok(B64(r.hash()?.to_vec()).to_b64u())
}

fn key_of(st: &ApprovalStatement) -> Option<[u8; 32]> {
    Some(st.subject().ok()?.fingerprint())
}

impl<S: Storage> E2eeEngine<S> {
    /// What this actor's statements come to.
    pub(super) fn own_set(
        &self,
        statements: &Statements,
    ) -> Result<std::sync::Arc<ApprovalSet>, E2eeError> {
        let fid = &self.device.fid;
        set_of(fid, statements, self.pin_of(fid)?.as_ref(), self.now_ms())
    }

    /// What is enough to ask who revoked this device once its keys are deleted.
    ///
    /// # Errors
    ///
    /// If the storage fails.
    pub fn trace(&self) -> Result<DeviceTrace, E2eeError> {
        Ok(DeviceTrace {
            fid: self.device.fid.clone(),
            key: B64(self.identity_key().fingerprint().to_vec()),
            pin: self.pin_of(&self.device.fid)?,
        })
    }

    /// Signs what takes away the keys of `what`, given the actor's statements as served: one
    /// statement, or more if there are more keys than fit. It names the keys this device revoked
    /// before again, as far as they fit. Everything the revoked keys signed so
    /// far is kept, including earlier revocations; whom nobody wants is revoked by name. Empty if
    /// none of the sessions has an approved key.
    ///
    /// # Errors
    ///
    /// [`E2eeError::NotApproved`] if this device is not approved itself.
    pub fn revoke(
        &self,
        statements: &Statements,
        what: &Revoke,
    ) -> Result<Vec<Revocation>, E2eeError> {
        let set = self.own_set(statements)?;
        let own = self.identity_key().fingerprint();
        if !set.is_approver(&own) {
            return Err(E2eeError::NotApproved("this device cannot revoke".into()));
        }
        let keys_of = |sessions: &BTreeSet<String>| -> BTreeSet<[u8; 32]> {
            (set.devices().iter())
                .filter(|(session, _)| sessions.contains(session))
                .map(|(_, key)| *key)
                .collect()
        };
        let signs_out = what.sessions.contains(&self.device.session_id);
        let mut keys: Vec<[u8; 32]> = (keys_of(&what.sessions).into_iter())
            .filter(|k| signs_out || *k != own)
            .collect();
        let mut add = |key: [u8; 32]| {
            if key != own && set.is_approver(&key) && !keys.contains(&key) {
                keys.push(key);
            }
        };
        if let Some(stay) = &what.lost {
            let stay = keys_of(stay);
            let backup = self.vault_approver()?;
            for st in set.approved_through(statements, &self.seeds(&set, statements, what)) {
                let Some(key) = key_of(st) else { continue };
                let wanted = match st.kind {
                    // Only this device's backup key is known to be the user's.
                    ApprovalKind::Vault => what.leave_backup || backup.is_none_or(|b| b == key),
                    ApprovalKind::Device | ApprovalKind::Root => stay.contains(&key),
                };
                if !wanted {
                    add(key);
                }
            }
        }
        if what.replace_backup {
            let new = self.prepared_approver()?;
            (set.vault_keys(statements).into_iter())
                .filter(|key| Some(*key) != new)
                .for_each(&mut add);
        }
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        for (_, key) in set.devices() {
            let over = (set.devices().iter())
                .filter(|(_, k)| k == key)
                .all(|(session, _)| what.ended.contains(session));
            if over && *key != own && !keys.contains(key) {
                keys.push(*key);
            }
        }
        let reason = if what.lost.is_some() {
            "lost"
        } else {
            "signed_out"
        };
        let mut lists: Vec<_> = keys.chunks(MAX_REVOKED).map(<[_]>::to_vec).collect();
        if let Some(last) = lists.last_mut() {
            Self::name_again(&set, &own, last);
        }
        (lists.iter())
            .map(|keys| {
                Revocation::sign(
                    &self.identity,
                    &self.device.fid,
                    &set.root,
                    keys,
                    &set.keep_for(keys),
                    reason,
                    self.now_ms(),
                )
            })
            .collect()
    }

    /// Adds the keys of this device's earlier revocations to those of a new one, which makes the
    /// earlier ones superfluous, so that one device can revoke for years without reaching
    /// [`MAX_PER_SIGNER`](crate::approval::MAX_PER_SIGNER). Those with the fewest keys first; the
    /// others stay as they are.
    fn name_again(set: &ApprovalSet, own: &[u8; 32], keys: &mut Vec<[u8; 32]>) {
        let mut earlier: Vec<BTreeSet<[u8; 32]>> = (set.in_force().iter())
            .filter(|r| r.signer.as_slice() == own)
            .map(|r| {
                (r.revoked.iter())
                    .filter_map(|k| k.as_slice().try_into().ok())
                    .collect()
            })
            .collect();
        earlier.sort_by_key(BTreeSet::len);
        for named in earlier {
            let mut all = keys.clone();
            all.extend(named.into_iter().filter(|k| !keys.contains(k)));
            if all.len() <= MAX_REVOKED && set.statements_by(&all).len() <= MAX_KEEP {
                *keys = all;
            }
        }
    }

    /// The keys a lost device can approve with: its own, also if it was signed out before, and
    /// the backup keys, which every device knows.
    fn seeds(
        &self,
        set: &ApprovalSet,
        statements: &Statements,
        what: &Revoke,
    ) -> BTreeSet<[u8; 32]> {
        let own = self.identity_key().fingerprint();
        let mut seeds = set.vault_keys(statements);
        for st in &statements.approvals {
            if let (Some(session), Some(key)) = (&st.session_id, key_of(st))
                && what.sessions.contains(session)
                && key != own
                && (set.is_fingerprint_approved(session, &key) || set.revoked_by(&key).is_some())
            {
                seeds.insert(key);
            }
        }
        seeds
    }

    /// The devices that were approved through the lost devices `sessions`: by them, with a backup
    /// key they know, or by a device let in that way. The user says which are theirs
    /// ([`Revoke::lost`]).
    ///
    /// # Errors
    ///
    /// [`E2eeError::NotApproved`] if the statements have no valid root.
    pub fn approved_through(
        &self,
        statements: &Statements,
        sessions: &BTreeSet<String>,
    ) -> Result<Vec<ApprovedDevice>, E2eeError> {
        let set = self.own_set(statements)?;
        let what = Revoke {
            sessions: sessions.clone(),
            ..Revoke::default()
        };
        let backups = set.vault_keys(statements);
        let mut out: Vec<ApprovedDevice> = Vec::new();
        for st in set.approved_through(statements, &self.seeds(&set, statements, &what)) {
            let Some(session) = &st.session_id else {
                continue;
            };
            if set.has_session(session)
                && !sessions.contains(session)
                && !out.iter().any(|d| d.session_id == *session)
            {
                out.push(ApprovedDevice {
                    session_id: session.clone(),
                    approved_at: st.issued_at,
                    by_backup: backups.iter().any(|k| st.signer.as_slice() == k),
                    current: *session == self.device.session_id,
                });
            }
        }
        Ok(out)
    }

    /// The sessions whose keys count by these statements, this device's own included.
    ///
    /// # Errors
    ///
    /// [`E2eeError::NotApproved`] if the statements have no valid root.
    pub fn approved_sessions(
        &self,
        statements: &Statements,
    ) -> Result<BTreeSet<String>, E2eeError> {
        Ok(self.own_set(statements)?.sessions())
    }

    /// Who took away the key of this device, if somebody did.
    ///
    /// # Errors
    ///
    /// [`E2eeError::NotApproved`] if the statements have no valid root.
    pub fn revoked_here(&self, statements: &Statements) -> Result<Option<RevokedHere>, E2eeError> {
        let set = self.own_set(statements)?;
        Ok(who_revoked(
            &set,
            statements,
            &self.identity_key().fingerprint(),
        ))
    }

    // ----- telling the groups (§4.6.5) ---------------------------------------

    /// Notes that every group this device is in is to be told of its revocation `r`, once.
    /// `statements` are what the provider serves now: it must have `r`, or the others would take
    /// this device for a liar.
    ///
    /// # Errors
    ///
    /// [`E2eeError::NotApproved`] if `r` is not in force by these statements.
    pub fn owe_revocation(
        &mut self,
        statements: &Statements,
        r: &Revocation,
    ) -> Result<(), E2eeError> {
        let key = format!("{OWED_PREFIX}{}", hash_id(r)?);
        if self.storage.get(&key)?.is_some() {
            return Ok(());
        }
        let set = self.own_set(statements)?;
        let own = self.identity_key().fingerprint();
        let chain = (statements.revocations.contains(r) && set.in_force().contains(r))
            .then(|| set.chain_to(statements, &own))
            .flatten()
            .ok_or_else(|| E2eeError::NotApproved("the revocation is not in force".into()))?;
        let mut groups = Vec::new();
        for (_, raw) in self.storage.scan("group/")? {
            let record: GroupRecord = serde_json::from_slice(&raw)?;
            if self.active_group(&record.group_id).is_ok() {
                groups.push((record.group_id, Vec::new()));
            }
        }
        if groups.is_empty() {
            return Ok(());
        }
        let owed = Owed {
            claim: Claim {
                revocation: r.clone(),
                approvals: chain,
            },
            groups,
        };
        Ok(self.storage.put(&key, &serde_json::to_vec(&owed)?)?)
    }

    /// Notes revocations before they go to the provider: if it stores them and this device does
    /// not learn of it, the groups are still told ([`Self::settle_signed`]).
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn note_signed(&self, signed: &[Revocation]) -> Result<(), E2eeError> {
        for r in signed {
            let key = format!("{SIGNED_PREFIX}{}", hash_id(r)?);
            self.storage.put(&key, &serde_json::to_vec(r)?)?;
        }
        Ok(())
    }

    /// Forgets revocations of [`Self::note_signed`] that the provider refused.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn forget_signed(&self, refused: &[Revocation]) -> Result<(), E2eeError> {
        for r in refused {
            (self.storage).delete(&format!("{SIGNED_PREFIX}{}", hash_id(r)?))?;
        }
        Ok(())
    }

    /// Whether there are revocations of which it is not known whether the provider has them.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn has_signed(&self) -> Result<bool, E2eeError> {
        Ok(!self.storage.scan(SIGNED_PREFIX)?.is_empty())
    }

    /// The provider serves `statements`: every group is owed those of the noted revocations that
    /// are in them, each once.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn settle_signed(&mut self, statements: &Statements) -> Result<(), E2eeError> {
        for (key, raw) in self.storage.scan(SIGNED_PREFIX)? {
            let r: Revocation = serde_json::from_slice(&raw)?;
            if statements.revocations.contains(&r) {
                match self.owe_revocation(statements, &r) {
                    // Not in force: another one took its power, so there is nothing to tell.
                    Ok(()) | Err(E2eeError::NotApproved(_)) => {}
                    Err(err) => return Err(err),
                }
            } else if r.issued_at.saturating_add(SIGNED_FOR_MS) > self.now_ms() {
                continue;
            }
            self.storage.delete(&key)?;
        }
        Ok(())
    }

    fn owed(&self, id: &str) -> Result<Option<Owed>, E2eeError> {
        let raw = self.storage.get(&format!("{OWED_PREFIX}{id}"))?;
        Ok(raw.map(|raw| serde_json::from_slice(&raw)).transpose()?)
    }

    fn save_owed(&self, id: &str, owed: &Owed) -> Result<(), E2eeError> {
        let key = format!("{OWED_PREFIX}{id}");
        if owed.groups.is_empty() {
            return Ok(self.storage.delete(&key)?);
        }
        Ok(self.storage.put(&key, &serde_json::to_vec(owed)?)?)
    }

    /// The groups at `host` that are still to be told of a revocation.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn owed_revocations(&self, host: &str) -> Result<Vec<OwedRevocation>, E2eeError> {
        let root = self.pin_of(&self.device.fid)?.map(|p: Pin| p.root);
        let mut out = Vec::new();
        for (key, raw) in self.storage.scan(OWED_PREFIX)? {
            let owed: Owed = serde_json::from_slice(&raw)?;
            // After a fresh start it means nothing any more.
            if root
                .as_ref()
                .is_some_and(|r| *r != owed.claim.revocation.root)
            {
                self.storage.delete(&key)?;
                continue;
            }
            for (gid, _) in owed.groups {
                if self.record(&gid).map_or(true, |r| r.ext.host == host) {
                    out.push(OwedRevocation {
                        id: key[OWED_PREFIX.len()..].to_owned(),
                        group_id: gid,
                    });
                }
            }
        }
        Ok(out)
    }

    /// The message that tells a group of a revocation, for up to 100 members that were not told
    /// yet. `None` if there is nobody left; then it is not owed any more. It is made also while
    /// the group is held: the revoked device is usually why, and what it says is public.
    ///
    /// # Errors
    ///
    /// If the group cannot send now; it stays owed.
    pub fn revocation_message(
        &mut self,
        which: &OwedRevocation,
    ) -> Result<Option<AppMessageRequest>, E2eeError> {
        let Some(mut owed) = self.owed(&which.id)? else {
            return Ok(None);
        };
        let Some(at) = owed.groups.iter().position(|(g, _)| *g == which.group_id) else {
            return Ok(None);
        };
        let group = match self.active_group(&which.group_id) {
            Ok(group) => Some(group),
            Err(E2eeError::UnknownGroup | E2eeError::NotMember) => None,
            Err(err) => return Err(err),
        };
        if let Some(mut group) = group {
            let to = self.to_tell(&group, &owed.groups[at].1)?;
            if !to.is_empty() {
                let body = AppBody::Revocation(Box::new(owed.claim));
                // The only message that does not ask whether the group is held.
                return (self.seal_app(&mut group, &body, to, None, None)).map(Some);
            }
        }
        owed.groups.remove(at);
        self.save_owed(&which.id, &owed)?;
        Ok(None)
    }

    /// The members that were not told, without the actor's own devices that are not approved.
    fn to_tell(&self, group: &MlsGroup, told: &[DeviceRef]) -> Result<Vec<DeviceRef>, E2eeError> {
        let me = self.device();
        let own = self.pin_of(&me.fid)?.and_then(|p| p.devices);
        let mut out = Vec::new();
        for m in group.members() {
            let d = super::device_ref(&HarmonyCredential::from_mls(&m.credential)?.device()?);
            let gone = d.fid == me.fid
                && (own.as_ref()).is_some_and(|own| !own.iter().any(|(s, _)| *s == d.session_id));
            if d != me && !gone && !told.contains(&d) {
                out.push(d);
            }
            if out.len() == MAX_RECIPIENTS {
                break;
            }
        }
        Ok(out)
    }

    /// The host took a message of [`Self::revocation_message`] for `recipients`.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn revocation_sent(
        &mut self,
        which: &OwedRevocation,
        recipients: &[DeviceRef],
    ) -> Result<(), E2eeError> {
        let Some(mut owed) = self.owed(&which.id)? else {
            return Ok(());
        };
        for (_, told) in owed.groups.iter_mut().filter(|(g, _)| *g == which.group_id) {
            told.extend_from_slice(recipients);
        }
        self.save_owed(&which.id, &owed)
    }

    // ----- whose devices were removed ----------------------------------------

    /// The devices that `commit` removes from `group`, before it is merged.
    pub(super) fn leaving(group: &MlsGroup, commit: &StagedCommit) -> Vec<DeviceRef> {
        (commit.remove_proposals())
            .filter_map(|r| group.member(r.remove_proposal().removed()))
            .filter_map(|c| HarmonyCredential::from_mls(c).ok()?.device().ok())
            .map(|d| super::device_ref(&d))
            .collect()
    }

    /// Notes whose devices are gone, now that the commit is merged. One that joined again by
    /// the same commit is not.
    pub(super) fn note_removed(&mut self, group: &MlsGroup, leaving: Vec<DeviceRef>) {
        let me = self.device();
        let still: Vec<_> = (group.members())
            .filter_map(|m| {
                HarmonyCredential::from_mls(&m.credential)
                    .ok()?
                    .device()
                    .ok()
            })
            .map(|d| super::device_ref(&d))
            .collect();
        self.removed_devices
            .extend((leaving.into_iter()).filter(|d| *d != me && !still.contains(d)));
    }

    /// The devices that a commit removed since the last call. The statements of their people are
    /// to be asked for ([`Self::note_statements`]): a device may have been revoked.
    pub fn take_removed_devices(&mut self) -> Vec<DeviceRef> {
        std::mem::take(&mut self.removed_devices)
            .into_iter()
            .collect()
    }

    /// Pins what `fid`'s provider serves now: a revocation in it stays, whatever is served later.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn note_statements(&self, fid: &str, statements: &Statements) -> Result<(), E2eeError> {
        // Of whom nothing is known nothing is to be learned here.
        if self.pin_of(fid)?.is_some() {
            self.judge(fid, statements)?;
        }
        Ok(())
    }
}
