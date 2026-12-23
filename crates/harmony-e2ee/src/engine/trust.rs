// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Who may be in a group (§4.2.7, §4.3.7). A host names the groups and serves their trees, so
//! every way into a group passes here: a Welcome, a `GroupInfo` and a commit.
//!
//! - A commit that adds a device without approval is **refused**: the group stays at its epoch.
//! - A tree that already holds such a device is joined, but the group is **held**: nothing is
//!   sent in it until the device is approved or gone. Joining gives that device nothing, and
//!   it may take this device to commit the removal (a user who started fresh is alone in the
//!   personal group with the old devices).
//! - A personal group is only ever the own one, on the own home server.
//! - A DM's group holds only devices of the DM's participants ([`super::channel`]).
//! - Nothing is sent in a community's group while somebody is in it who is not a member of the
//!   community ([`super::people`]). The commit that adds them is taken all the same: it may come
//!   before the news that they joined, and whoever left has to be removed in the group.
//!
//! A device without approval is accepted in a tree only as long as no root of its actor was
//! ever seen. The first root ends that, also for the groups joined before ([`E2eeEngine::recheck`]).

use std::collections::{BTreeMap, BTreeSet};

use harmony_core::fid::Fid;
use harmony_core::keys::VerifyingKey;
use harmony_core::session_id::SessionId;
use openmls::prelude::{
    Credential, LeafNode, LeafNodeIndex, LeafNodeLifetimePolicy, Member, MlsGroup,
    MlsMessageBodyIn, ProposalStore, PublicGroup,
};
use openmls_memory_storage::MemoryStorage;
use serde::{Deserialize, Serialize};

use super::{E2eeEngine, GroupRecord, Judgement, OWN_ROOT_SEEN, PIN_PREFIX, device_ref, parse_mls};
use crate::app_message::{AppBody, RequestKeyShare, VaultKeyShare};
use crate::approval::Statements;
use crate::credential::{DeviceId, HarmonyCredential};
use crate::group_ext::GroupExt;
use crate::resolver::{CertResolver, Lookup, SessionCerts};
use crate::storage::Storage;
use crate::wire::{AppMessageRequest, DeviceRef, Group, GroupInfoResponse, GroupKind};
use crate::{B64, E2eeError};

/// Set once the own devices from before the approval rules were noted.
pub(super) const KNOWN_NOTED: &str = "approval-known";
const KNOWN_PREFIX: &str = "approval-known/";
/// The actors whose leaves are still to be looked at again: a root or a revocation was new.
const RECHECK: &str = "approval-recheck";
/// Since when that is due, and what is in the way ([`Due`]).
const RECHECK_DUE: &str = "approval-recheck-due";

/// The resolver for a second look at members ([`E2eeEngine::ask_after`]).
struct InTurn<'a> {
    resolver: &'a dyn CertResolver,
    waiting: BTreeSet<String>,
}

impl CertResolver for InTurn<'_> {
    fn session_certs(&self, fid: &Fid, session_id: &SessionId) -> Lookup<SessionCerts> {
        self.resolver.session_certs(fid, session_id)
    }

    fn approvals(&self, fid: &Fid, session_id: &SessionId) -> Lookup<Statements> {
        if self.waiting.contains(&fid.to_string()) {
            return Lookup::Pending;
        }
        self.resolver.approvals(fid, session_id)
    }

    fn known_approvals(&self, fid: &Fid) -> Option<std::sync::Arc<Statements>> {
        self.resolver.known_approvals(fid)
    }

    fn forget_approvals(&self, fid: &Fid) {
        self.resolver.forget_approvals(fid);
    }
}
/// The identity keys of a group's members, as they were when each was accepted.
const LEAF_PREFIX: &str = "approval-leaf/";
/// How long (ms) a member may stay unchecked before the user is told who it is.
const CHECK_MS: u64 = 60_000;
/// How long (ms) a device that lost its approval holds a group before it is something to tell:
/// the host is about to remove it.
const REMOVAL_MS: u64 = 20_000;
/// How many checked keys wait to be noted at most.
const MAX_CHECKED: usize = 4096;
/// The version of the rules here that [`GroupRecord::rules`] names. An older version of the
/// engine drops that field, and with it what it knew about held groups.
pub(super) const RULES: u32 = 1;

/// A member that holds a group this device joined. Its place in the tree and the device say
/// which one it is: its MLS key changes with every update path.
#[derive(Serialize, Deserialize, Clone)]
pub(super) struct HeldLeaf {
    index: u32,
    pub(super) held: Held,
    /// Until then (ms) there is nothing to tell the user.
    #[serde(default)]
    quiet_until: Option<u64>,
}

/// Why nothing is sent in a group: the member, or the device a commit adds, and what is wrong
/// with it.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Held {
    /// The device.
    pub device: DeviceRef,
    /// What is wrong with it.
    pub reason: HoldReason,
}

/// See [`Held`].
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum HoldReason {
    /// Its user did not approve it.
    Unapproved,
    /// Its user is not in the DM.
    NotInDm,
    /// The host says that its user is not a member of the community.
    NotMember,
    /// It has to be looked at again, and its user's server does not give its certificate.
    Unchecked,
}

/// What the messages made last for the personal group carry: it is owed until they are sent.
pub(super) struct Offered {
    synced: Vec<DeviceRef>,
    request_key: Option<String>,
    vault: Option<String>,
}

/// An own device that was a member before the approval rules.
#[derive(Serialize, Deserialize, Clone)]
struct Known {
    session_id: String,
    mls_key: B64,
}

/// A second look at an actor's devices that is not finished.
#[derive(Serialize, Deserialize, Clone)]
struct Due {
    since: u64,
    /// The devices whose certificates are missing, by session; `None` before the first try.
    #[serde(default)]
    missing: Option<BTreeSet<String>>,
}

/// The identity keys noted for a group: FID, session, fingerprint.
type LeafKeys = BTreeSet<(String, String, B64)>;

pub(super) fn leaf_key(gid: &B64) -> String {
    format!("{LEAF_PREFIX}{gid}")
}

pub(super) struct Leaf {
    index: u32,
    credential: Credential,
    key: Vec<u8>,
}

impl From<Member> for Leaf {
    fn from(m: Member) -> Self {
        Self {
            index: m.index.u32(),
            credential: m.credential,
            key: m.signature_key,
        }
    }
}

fn known_key(fid: &str) -> String {
    format!("{KNOWN_PREFIX}{fid}")
}

impl<S: Storage> E2eeEngine<S> {
    /// Whether the checks are on: always, but for the attacker's devices in tests.
    #[cfg(test)]
    pub(super) const fn checks(&self) -> bool {
        !self.lax
    }

    #[cfg(not(test))]
    #[allow(clippy::unused_self)]
    pub(super) const fn checks(&self) -> bool {
        true
    }

    /// Why nothing is sent in the group, if so: the device without approval that a commit
    /// adds (the group stays at the epoch before it) or that is in the group already.
    #[must_use]
    pub fn held_by(&self, gid: &B64) -> Option<Held> {
        let record = self.record(gid).ok()?;
        record.held_by().or_else(|| {
            let group = self.active_group(gid).ok()?;
            (self.stranger(&record.ext, &group).ok().flatten()).or_else(|| self.overdue(&group))
        })
    }

    /// A member that could not be looked at again for a while ([`HoldReason::Unchecked`]).
    fn overdue(&self, group: &MlsGroup) -> Option<Held> {
        let (held, late) = self.unlooked(group).ok()??;
        held.filter(|_| late)
    }

    /// Until when the hold by a device that lost its approval is nothing to tell.
    pub(super) fn quiet_until(&self, gid: &B64) -> Option<u64> {
        let record = self.record(gid).ok()?;
        if record.refused.is_some() {
            return None;
        }
        record.unapproved.first()?.quiet_until
    }

    /// Whether the group is held because a commit was refused.
    #[must_use]
    pub fn commit_refused(&self, gid: &B64) -> bool {
        self.record(gid).is_ok_and(|r| r.refused.is_some())
    }

    /// Whether the group is joined again only once every leaf is approved.
    pub(super) fn stays_out(&self, gid: &B64) -> bool {
        self.record(gid)
            .is_ok_and(|r| r.refused.is_some() && !r.refused_leaves)
    }

    /// The host leases the removal of `leaving`. If a commit was refused for one of them, this
    /// device may join the group again with it inside, to commit the removal: all members may
    /// have refused, and then nobody else can. The group stays held. `true` if so.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn join_to_remove(&mut self, gid: &B64, leaving: &[DeviceRef]) -> Result<bool, E2eeError> {
        let Ok(mut record) = self.record(gid) else {
            return Ok(false);
        };
        if !record
            .refused
            .as_ref()
            .is_some_and(|h| leaving.contains(&h.device))
        {
            return Ok(false);
        }
        record.refused_leaves = true;
        self.save_record(&record)?;
        Ok(true)
    }

    /// Fails if nothing may be sent in the group: it is held, somebody is in it who is not in
    /// the DM or the community, or a member is still to be looked at again.
    pub(super) fn check_not_held(
        &self,
        record: &GroupRecord,
        group: &MlsGroup,
    ) -> Result<(), E2eeError> {
        if let Some(d) = record.held_by() {
            return Err(not_approved(&d.device));
        }
        if !self.checks() {
            return Ok(());
        }
        if let Some(d) = self.stranger(&record.ext, group)? {
            return Err(not_approved(&d.device));
        }
        match self.unlooked(group)? {
            None => Ok(()),
            Some((Some(held), true)) => Err(not_approved(&held.device)),
            Some(_) => Err(E2eeError::CertPending),
        }
    }

    /// A member that is still to be looked at again, and whether that is overdue.
    fn unlooked(&self, group: &MlsGroup) -> Result<Option<(Option<Held>, bool)>, E2eeError> {
        let marked = self.marked()?;
        if marked.is_empty() || !self.checks() {
            return Ok(None);
        }
        let due = self.due()?;
        let mut found = None;
        for m in group
            .members()
            .filter(|m| m.index != group.own_leaf_index())
        {
            let device = HarmonyCredential::from_mls(&m.credential).and_then(|c| c.device());
            let Ok(device) = device.map(|d| device_ref(&d)) else {
                return Ok(Some((None, false)));
            };
            if !marked.contains(&device.fid) {
                continue;
            }
            let late = match due.get(&device.fid) {
                Some(Due {
                    since,
                    missing: Some(missing),
                }) => {
                    if !missing.contains(&device.session_id) {
                        continue;
                    }
                    self.now_ms() >= since + CHECK_MS
                }
                _ => false,
            };
            let held = Held {
                device,
                reason: HoldReason::Unchecked,
            };
            if late {
                return Ok(Some((Some(held), true)));
            }
            found = Some((Some(held), false));
        }
        Ok(found)
    }

    /// Whether the group's members were not all looked at since an older version of the engine
    /// used it. That does not keep anything from being sent; [`Self::settle_group`] tries again.
    #[must_use]
    pub fn unchecked(&self, gid: &B64) -> bool {
        self.record(gid).is_ok_and(|r| r.rules != RULES)
    }

    /// The groups that turned out to be held although nothing happened in them, since the last
    /// call: settle them ([`Self::settle_group`]).
    pub fn take_newly_held(&mut self) -> Vec<B64> {
        std::mem::take(&mut self.newly_held)
    }

    fn marked(&self) -> Result<BTreeSet<String>, E2eeError> {
        Ok(match self.storage.get(RECHECK)? {
            Some(raw) => serde_json::from_slice(&raw)?,
            None => BTreeSet::new(),
        })
    }

    fn due(&self) -> Result<BTreeMap<String, Due>, E2eeError> {
        Ok(match self.storage.get(RECHECK_DUE)? {
            Some(raw) => serde_json::from_slice(&raw)?,
            None => BTreeMap::new(),
        })
    }

    /// A first or newer root of the actor was seen, or a revocation: whoever was accepted
    /// without an approval, or lost it, has to have one now.
    pub(super) fn look_again(&self, fid: &str) -> Result<(), E2eeError> {
        self.storage.delete(&known_key(fid))?;
        let mut marked = self.marked()?;
        marked.insert(fid.to_owned());
        self.storage.put(RECHECK, &serde_json::to_vec(&marked)?)?;
        let mut due = self.due()?;
        let since = due.get(fid).map_or_else(|| self.now_ms(), |d| d.since);
        let missing = None;
        due.insert(fid.to_owned(), Due { since, missing });
        self.storage.put(RECHECK_DUE, &serde_json::to_vec(&due)?)?;
        Ok(())
    }

    /// [`Self::look_again`]; for tests of other crates.
    ///
    /// # Errors
    ///
    /// If storage fails.
    #[doc(hidden)]
    pub fn look_again_for_tests(&self, fid: &str) -> Result<(), E2eeError> {
        self.look_again(fid)
    }

    /// Forgets the identity keys of all members, like a store from before they were noted; for
    /// tests of other crates.
    ///
    /// # Errors
    ///
    /// If storage fails.
    #[doc(hidden)]
    pub fn forget_keys_for_tests(&self) -> Result<(), E2eeError> {
        (self.checked_keys.lock())
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        for (key, _) in self.storage.scan(LEAF_PREFIX)? {
            self.storage.delete(&key)?;
        }
        Ok(())
    }

    /// Remembers the identity key of a leaf whose certificate was checked, for
    /// [`Self::keep_keys`].
    pub(super) fn note_key(&self, mls_key: &[u8], identity: &VerifyingKey) {
        let mut checked = self
            .checked_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if checked.len() >= MAX_CHECKED {
            checked.clear();
        }
        checked.insert(mls_key.to_vec(), identity.fingerprint());
    }

    fn leaf_keys(&self, gid: &B64) -> Result<LeafKeys, E2eeError> {
        Ok(match self.storage.get(&leaf_key(gid))? {
            Some(raw) => serde_json::from_slice(&raw)?,
            None => LeafKeys::new(),
        })
    }

    /// Notes the identity keys of the group's members, so that a second look at them needs no
    /// certificate. [`Self::kept_leaf`] sees to it that a member's key does not change.
    pub(super) fn keep_keys(&self, group: &MlsGroup) -> Result<(), E2eeError> {
        let gid = B64(group.group_id().as_slice().to_vec());
        let old = self.leaf_keys(&gid)?;
        let mut new = LeafKeys::new();
        {
            let checked = self
                .checked_keys
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for m in group.members() {
                let device = HarmonyCredential::from_mls(&m.credential).and_then(|c| c.device());
                let Ok(DeviceRef { fid, session_id }) = device.map(|d| device_ref(&d)) else {
                    continue;
                };
                new.extend(keys_of(&old, &fid, &session_id).cloned());
                if let Some(key) = checked.get(&m.signature_key) {
                    new.insert((fid, session_id, B64(key.to_vec())));
                }
            }
        }
        if new != old {
            self.storage
                .put(&leaf_key(&gid), &serde_json::to_vec(&new)?)?;
        }
        Ok(())
    }

    /// Whether a member that was accepted earlier is approved now. With its noted identity key
    /// this takes only the statements, and if the server does not give those either, the
    /// judgement that made the second look due. Otherwise its certificate is needed.
    fn second_look(
        &self,
        leaf: &Leaf,
        keys: &LeafKeys,
        resolver: &dyn CertResolver,
    ) -> Result<(), E2eeError> {
        let device = HarmonyCredential::from_mls(&leaf.credential)?.device()?;
        let (fid, session) = (device.fid.to_string(), device.session_id.as_ref());
        let noted: Vec<&B64> = keys_of(keys, &fid, session).map(|(.., key)| key).collect();
        let own = self.identity_key().fingerprint();
        if !noted.is_empty() && noted.iter().all(|k| k.as_slice() == own) {
            return Ok(());
        }
        if !noted.is_empty() && self.root_seen(&fid)? {
            let judged = match resolver.approvals(&device.fid, &device.session_id) {
                Lookup::Found(statements) => match self.judge(&fid, &statements)? {
                    Judgement::Approvals(set) => Some(noted.iter().all(|k| {
                        <[u8; 32]>::try_from(k.as_slice())
                            .is_ok_and(|k| set.is_fingerprint_approved(session, &k))
                    })),
                    Judgement::NoRoot | Judgement::Older => None,
                },
                Lookup::Pending | Lookup::NotFound => None,
            };
            let judged = match judged {
                Some(approved) => Some(approved),
                None => match self.pin_of(&fid)?.and_then(|p| p.devices) {
                    Some(devices) => {
                        let mut approved = true;
                        for k in &noted {
                            approved &= devices.contains(&(session.to_owned(), (*k).clone()))
                                && !self.is_doubted(&fid, k.as_slice())?;
                        }
                        Some(approved)
                    }
                    None => None,
                },
            };
            match judged {
                Some(true) => return Ok(()),
                Some(false) => return Err(not_approved(&device_ref(&device))),
                None => {}
            }
        }
        self.approved_leaf(leaf, true, resolver).map(drop)
    }

    /// Nobody asks for the statements of `fid` for the next `wait` ms only to look at the
    /// members of the groups again, so that not all members of a large group ask at once. Until
    /// then those groups are as if the provider did not answer: held, if a device is in doubt.
    /// Whatever else needs the statements asks for them. Forgotten when the app is closed.
    pub fn ask_after(&mut self, fid: &str, wait: u64) {
        let until = self.now_ms().saturating_add(wait);
        self.turns.insert(fid.to_owned(), until);
    }

    /// Ends the wait of [`Self::ask_after`], for all if `fid` is `None`: somebody wants to use a
    /// group, or it is this device's turn. Whether there was one.
    pub fn ask_now(&mut self, fid: Option<&str>) -> bool {
        let before = self.turns.len();
        self.turns
            .retain(|who, _| fid.is_some_and(|fid| fid != who));
        self.turns.len() < before
    }

    /// How long the wait of [`Self::ask_after`] for `fid` still is (ms).
    #[must_use]
    pub fn waits_for_turn(&self, fid: &str) -> u64 {
        (self.turns.get(fid)).map_or(0, |until| until.saturating_sub(self.now_ms()))
    }

    /// `resolver`, but it asks nothing about those whose turn is still to come.
    fn in_turn<'a>(&mut self, resolver: &'a dyn CertResolver) -> InTurn<'a> {
        let now = self.now_ms();
        self.turns.retain(|_, until| *until > now);
        InTurn {
            resolver,
            waiting: self.turns.keys().cloned().collect(),
        }
    }

    /// Looks again at members that were accepted earlier: in all groups those of an actor who is
    /// marked ([`Self::look_again`]), and in `gid` all of them after an older version used the
    /// group. Those without an approval hold the group from now on. What cannot be told yet stays
    /// due.
    pub(super) fn recheck(
        &mut self,
        gid: Option<&B64>,
        resolver: &dyn CertResolver,
    ) -> Result<(), E2eeError> {
        let resolver = &self.in_turn(resolver);
        // A pass may learn something new about somebody it was not looking at.
        for _ in 0..3 {
            if !self.recheck_pass(gid, resolver)? {
                break;
            }
        }
        Ok(())
    }

    /// One pass of [`Self::recheck`]; whether somebody else was marked by it.
    fn recheck_pass(
        &mut self,
        gid: Option<&B64>,
        resolver: &dyn CertResolver,
    ) -> Result<bool, E2eeError> {
        let marked = self.marked()?;
        if !self.checks() || (marked.is_empty() && !gid.is_some_and(|g| self.unchecked(g))) {
            return Ok(false);
        }
        let mut pending: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (_, raw) in self.storage.scan("group/")? {
            let Ok(mut record) = serde_json::from_slice::<GroupRecord>(&raw) else {
                continue;
            };
            let all = record.rules != RULES && gid == Some(&record.group_id);
            // A group that does not load is dealt with where it is used.
            let Ok(group) = self.active_group(&record.group_id) else {
                continue;
            };
            let keys = self.leaf_keys(&record.group_id)?;
            let was_held = record.held_by().is_some();
            let mut open = false;
            let mut found = false;
            for leaf in group.members().map(Leaf::from) {
                let Ok(device) =
                    HarmonyCredential::from_mls(&leaf.credential).and_then(|c| c.device())
                else {
                    continue;
                };
                let fid = device.fid.to_string();
                if !all && !marked.contains(&fid) {
                    continue;
                }
                match self.second_look(&leaf, &keys, resolver) {
                    Ok(()) => {}
                    Err(E2eeError::CertPending) => {
                        open = true;
                        pending
                            .entry(fid)
                            .or_default()
                            .insert(device.session_id.to_string());
                    }
                    // Of an actor without a root nothing better is known.
                    Err(E2eeError::InvalidCredential(_)) if !self.root_seen(&fid)? => {}
                    Err(E2eeError::NotApproved(_) | E2eeError::InvalidCredential(_)) => {
                        found |= record.hold(HeldLeaf {
                            index: leaf.index,
                            held: Held {
                                device: device_ref(&device),
                                reason: HoldReason::Unapproved,
                            },
                            quiet_until: Some(self.now_ms() + REMOVAL_MS),
                        });
                    }
                    Err(err) => return Err(err),
                }
            }
            if all && !open {
                record.rules = RULES;
            }
            if found || (all && !open) {
                self.save_record(&record)?;
            }
            // Whoever had to be looked up by the certificate is noted now.
            self.keep_keys(&group)?;
            if found && !was_held {
                self.newly_held.push(record.group_id);
            }
        }
        // Who was marked before was judged by all there is; who was not is still to be looked at.
        let now = self.marked()?;
        let others = now.iter().any(|fid| !marked.contains(fid));
        let left: BTreeSet<_> = now
            .into_iter()
            .filter(|fid| pending.contains_key(fid) || !marked.contains(fid))
            .collect();
        if left.is_empty() {
            self.storage.delete(RECHECK)?;
            self.storage.delete(RECHECK_DUE)?;
            return Ok(false);
        }
        let mut due = self.due()?;
        due.retain(|fid, _| left.contains(fid));
        for (fid, sessions) in pending {
            if left.contains(&fid) {
                let since = due.get(&fid).map_or_else(|| self.now_ms(), |d| d.since);
                let missing = Some(sessions);
                due.insert(fid, Due { since, missing });
            }
        }
        self.storage.put(RECHECK, &serde_json::to_vec(&left)?)?;
        self.storage.put(RECHECK_DUE, &serde_json::to_vec(&due)?)?;
        Ok(others)
    }

    /// Looks again whether the devices that hold the group are approved now, and makes the
    /// messages that waited for it ([`Self::owed_messages`]).
    ///
    /// # Errors
    ///
    /// [`E2eeError::NotApproved`] while the group is held, [`E2eeError::CertPending`] while
    /// approvals are being fetched, [`E2eeError::MembersUnknown`] while the host is to be asked
    /// about somebody.
    pub fn settle_group(
        &mut self,
        gid: &B64,
        resolver: &dyn CertResolver,
    ) -> Result<Vec<AppMessageRequest>, E2eeError> {
        self.recheck(Some(gid), resolver)?;
        let Ok(group) = self.active_group(gid) else {
            return Ok(Vec::new());
        };
        let mut record = self.record(gid)?;
        if !record.unapproved.is_empty() {
            let resolver = &self.in_turn(resolver);
            let keys = self.leaf_keys(gid)?;
            let mut still = Vec::new();
            let mut pending = false;
            for held in &record.unapproved {
                let Some(leaf) = held.leaf(&group) else {
                    continue;
                };
                match self.second_look(&leaf, &keys, resolver) {
                    Ok(()) => {}
                    Err(E2eeError::CertPending) => {
                        pending = true;
                        still.push(held.clone());
                    }
                    Err(_) => still.push(held.clone()),
                }
            }
            record.unapproved = still;
            self.save_record(&record)?;
            if pending {
                return Err(E2eeError::CertPending);
            }
        }
        self.check_not_held(&record, &group)?;
        self.owed_messages(gid, resolver)
    }

    /// Bookkeeping after a commit was merged: devices that left no longer hold the group.
    pub(super) fn forget_gone(record: &mut GroupRecord, group: &MlsGroup) {
        record.refused = None;
        record.refused_leaves = false;
        record.unapproved.retain(|h| h.leaf(group).is_some());
    }

    /// Checks a leaf that a commit gives the group: its credential, its approval, and in a
    /// personal group its owner. A refusal is remembered for [`Self::note_refused`].
    pub(super) fn gained_leaf(
        &mut self,
        ext: &GroupExt,
        leaf: &LeafNode,
        resolver: &dyn CertResolver,
    ) -> Result<DeviceRef, E2eeError> {
        if !self.checks() {
            return Ok(device_ref(&self.validate_leaf(leaf, resolver)?));
        }
        let device = HarmonyCredential::from_mls(leaf.credential())?.device()?;
        let r = self
            .check_owner(ext, &device)
            .and_then(|()| self.validate_new_leaf(leaf, resolver));
        if matches!(r, Err(E2eeError::NotApproved(_))) {
            self.refused_leaf = Some(self.refusal(ext, &device)?);
        }
        r.map(|d| device_ref(&d))
    }

    /// Checks the new leaf of the member at `index`: it is the same device with the same
    /// identity key, only its MLS key and credential are new. Whether the device is approved
    /// was decided when it came.
    pub(super) fn kept_leaf(
        &mut self,
        ext: &GroupExt,
        group: &MlsGroup,
        index: LeafNodeIndex,
        leaf: &LeafNode,
        resolver: &dyn CertResolver,
    ) -> Result<(), E2eeError> {
        let validate = |credential: &Credential, key: &[u8], allow_revoked| {
            HarmonyCredential::from_mls(credential)?.validate_key(
                key,
                resolver,
                self.now_ms(),
                allow_revoked,
            )
        };
        let (device, key) = validate(leaf.credential(), leaf.signature_key().as_slice(), false)?;
        let old = group
            .member_at(index)
            .ok_or_else(|| E2eeError::Profile("an update of an empty leaf".into()))?;
        self.note_key(leaf.signature_key().as_slice(), &key);
        let same = !self.checks()
            || validate(&old.credential, &old.signature_key, true)? == (device.clone(), key);
        let r = if same {
            self.check_owner(ext, &device)
        } else {
            Err(not_approved(&device_ref(&device)))
        };
        if r.is_err() {
            self.refused_leaf = Some(self.refusal(ext, &device)?);
        }
        r
    }

    /// Marks the group as held at its epoch if the last commit was refused for a leaf.
    pub(super) fn note_refused(&mut self, gid: &B64) -> Result<(), E2eeError> {
        if let Some(refused) = self.refused_leaf.take() {
            let mut record = self.record(gid)?;
            // Another device than before: the removal was not about this one.
            record.refused_leaves &= record.refused.as_ref() == Some(&refused);
            record.refused = Some(refused);
            self.save_record(&record)?;
        }
        Ok(())
    }

    /// Whether the devices of `fid` belong into the group at all, approved or not, and if not,
    /// why: the owner of a personal group, the participants of a DM. Every new leaf, every tree
    /// and every use of a group is asked this ([`Self::check_owner`], [`Self::stranger`]).
    fn misplaced(&self, ext: &GroupExt, fid: &str) -> Result<Option<HoldReason>, E2eeError> {
        if fid == self.device.fid || !self.checks() {
            return Ok(None);
        }
        Ok(match ext.kind {
            GroupKind::Personal => Some(HoldReason::Unapproved),
            GroupKind::Dm if !self.may_be_in(ext, fid)? => Some(HoldReason::NotInDm),
            // Of a community that is only asked at a use of the group ([`Self::stranger`]).
            GroupKind::Dm | GroupKind::Scope => None,
        })
    }

    fn check_owner(&self, ext: &GroupExt, device: &DeviceId) -> Result<(), E2eeError> {
        match self.misplaced(ext, &device.fid.to_string())? {
            None => Ok(()),
            Some(_) => Err(not_approved(&device_ref(device))),
        }
    }

    fn refusal(&self, ext: &GroupExt, device: &DeviceId) -> Result<Held, E2eeError> {
        Ok(Held {
            device: device_ref(device),
            reason: self
                .misplaced(ext, &device.fid.to_string())?
                .unwrap_or(HoldReason::Unapproved),
        })
    }

    /// A member that does not belong into the group. Looked up at every use and not noted, as
    /// who belongs into it may change without a commit. Fails if that cannot be told yet.
    fn stranger(&self, ext: &GroupExt, group: &MlsGroup) -> Result<Option<Held>, E2eeError> {
        if ext.kind == GroupKind::Scope {
            return self.outsider(ext, group);
        }
        for m in group.members() {
            let device = HarmonyCredential::from_mls(&m.credential)?.device()?;
            if let Some(reason) = self.misplaced(ext, &device.fid.to_string())? {
                return Ok(Some(Held {
                    device: device_ref(&device),
                    reason,
                }));
            }
        }
        Ok(None)
    }

    /// A personal group is the own one on the own home server (§4.3.7).
    pub(super) fn check_personal(&self, host: &str, ext: &GroupExt) -> Result<(), E2eeError> {
        let own = || {
            ext.fid.as_ref() == Some(&self.device.fid)
                && self.cert.fid().is_some_and(|f| f.host() == host)
        };
        if ext.kind == GroupKind::Personal && self.checks() && !own() {
            return Err(E2eeError::GroupMismatch);
        }
        Ok(())
    }

    /// Checks a `GroupInfo` before anything is joined or dropped: the extension and every leaf.
    /// Returns the leaves that hold the group.
    pub(super) fn check_group_info(
        &self,
        host: &str,
        expected: &Group,
        info: &GroupInfoResponse,
        resolver: &dyn CertResolver,
    ) -> Result<Vec<HeldLeaf>, E2eeError> {
        let MlsMessageBodyIn::GroupInfo(vgi) = parse_mls(&info.group_info)? else {
            return Err(E2eeError::malformed("not a group info"));
        };
        let tree = vgi
            .extensions()
            .ratchet_tree()
            .ok_or_else(|| E2eeError::Profile("the GroupInfo has no ratchet tree".into()))?
            .ratchet_tree()
            .clone();
        let (group, _) = PublicGroup::from_external_with_lifetime_policy(
            &self.crypto,
            &MemoryStorage::default(),
            tree,
            vgi,
            ProposalStore::new(),
            LeafNodeLifetimePolicy::Skip,
        )
        .map_err(E2eeError::mls)?;
        let ext = GroupExt::from_extensions(group.group_context().extensions())?;
        if !ext.matches(host, expected) {
            return Err(E2eeError::GroupMismatch);
        }
        let leaves = group.members().map(Leaf::from).collect();
        self.check_tree(host, &ext, leaves, false, resolver)
    }

    /// Checks the leaves of a group that this device did not see being built. Those without an
    /// approval are returned: they hold the group. A certificate or an approval that is still
    /// being fetched is [`E2eeError::CertPending`], never skipped.
    pub(super) fn check_tree(
        &self,
        host: &str,
        ext: &GroupExt,
        leaves: Vec<Leaf>,
        allow_revoked: bool,
        resolver: &dyn CertResolver,
    ) -> Result<Vec<HeldLeaf>, E2eeError> {
        self.check_personal(host, ext)?;
        let mut pending = false;
        let mut held = Vec::new();
        // All are asked about before a missing certificate ends the check, so that the
        // resolver fetches them together.
        for leaf in leaves {
            let device = HarmonyCredential::from_mls(&leaf.credential)?.device()?;
            if ext.kind == GroupKind::Personal {
                self.check_owner(ext, &device)?;
            }
            let belongs = self.check_owner(ext, &device).is_ok();
            match self.approved_leaf(&leaf, allow_revoked, resolver) {
                Ok(_) if belongs => {}
                // Somebody who is not in the DM holds the group like a device without
                // approval: it may take this device to remove it.
                Ok(_) | Err(E2eeError::NotApproved(_)) => held.push(HeldLeaf {
                    index: leaf.index,
                    held: self.refusal(ext, &device)?,
                    quiet_until: None,
                }),
                Err(E2eeError::CertPending) => pending = true,
                Err(err) => return Err(err),
            }
        }
        if pending {
            return Err(E2eeError::CertPending);
        }
        Ok(held)
    }

    /// Checks a member's credential and that its device is approved, is this device, or is
    /// exempt ([`Self::exempt`]).
    fn approved_leaf(
        &self,
        leaf: &Leaf,
        allow_revoked: bool,
        resolver: &dyn CertResolver,
    ) -> Result<DeviceId, E2eeError> {
        let (device, identity) = HarmonyCredential::from_mls(&leaf.credential)?.validate_key(
            &leaf.key,
            resolver,
            self.now_ms(),
            allow_revoked,
        )?;
        self.note_key(&leaf.key, &identity);
        if !self.checks() || identity == self.identity_key() {
            return Ok(device);
        }
        match self.check_approved(&device, &identity, resolver) {
            Err(E2eeError::NotApproved(_)) if self.exempt(&device, &leaf.key)? => Ok(device),
            other => other.map(|()| device),
        }
    }

    /// Whether a root of the actor was ever seen.
    fn root_seen(&self, fid: &str) -> Result<bool, E2eeError> {
        Ok(self.storage.get(&format!("{PIN_PREFIX}{fid}"))?.is_some()
            || (fid == self.device.fid && self.storage.get(OWN_ROOT_SEEN)?.is_some()))
    }

    /// Whether a member needs no approval: as long as no root of its actor was ever seen. Their
    /// home server could publish a root for any device then, so refusing gains nothing, and an
    /// actor who has not updated yet would silence every new group. Of the own devices only
    /// those that were members before the approval rules.
    fn exempt(&self, device: &DeviceId, key: &[u8]) -> Result<bool, E2eeError> {
        let fid = device.fid.to_string();
        Ok(!self.root_seen(&fid)?
            && (fid != self.device.fid || self.was_member_before(device, key)?))
    }

    /// Notes the own devices in all groups the first time this version runs with an older
    /// store: they were accepted before approvals were checked, and a migration approves them.
    pub(super) fn note_known_once(&self) -> Result<(), E2eeError> {
        if self.storage.get(KNOWN_NOTED)?.is_some() {
            return Ok(());
        }
        let mut known: Vec<Known> = Vec::new();
        for (_, raw) in self.storage.scan("group/")? {
            let Ok(r) = serde_json::from_slice::<GroupRecord>(&raw) else {
                continue;
            };
            let Ok(group) = self.active_group(&r.group_id) else {
                continue;
            };
            for m in group.members() {
                let Ok(d) = HarmonyCredential::from_mls(&m.credential).and_then(|c| c.device())
                else {
                    continue;
                };
                if d.fid.to_string() == self.device.fid {
                    known.push(Known {
                        session_id: d.session_id.to_string(),
                        mls_key: B64(m.signature_key),
                    });
                }
            }
        }
        self.storage
            .put(&known_key(&self.device.fid), &serde_json::to_vec(&known)?)?;
        self.storage.put(KNOWN_NOTED, b"1")?;
        Ok(())
    }

    /// Whether the own device was noted by [`Self::note_known_once`].
    pub(super) fn was_member_before(
        &self,
        device: &DeviceId,
        key: &[u8],
    ) -> Result<bool, E2eeError> {
        let known: Vec<Known> = match self.storage.get(&known_key(&device.fid.to_string()))? {
            Some(raw) => serde_json::from_slice(&raw)?,
            None => Vec::new(),
        };
        Ok(known
            .iter()
            .any(|k| k.session_id == device.session_id.as_ref() && k.mls_key.as_slice() == key))
    }

    /// The device syncs, the DM request key and the vault key that the personal group's members have not been
    /// sent yet. They go out only when every leaf is an approved device of this actor
    /// (§4.5): until then they stay owed.
    pub(super) fn owed_messages(
        &mut self,
        gid: &B64,
        resolver: &dyn CertResolver,
    ) -> Result<Vec<AppMessageRequest>, E2eeError> {
        let mut record = self.record(gid)?;
        if record.ext.kind != GroupKind::Personal
            || (record.owed_sync.is_empty() && !record.owed_request_key && !record.owed_vault_key)
        {
            return Ok(Vec::new());
        }
        let mut group = self.active_group(gid)?;
        let others = self.own_leaves(&group, resolver)?;
        // Nothing is owed to devices that left.
        record.owed_sync.retain(|d| others.contains(d));
        let to = record.owed_sync.clone();
        let pair = self.request_key()?.filter(|_| !others.is_empty());
        record.owed_request_key &= pair.is_some();
        let pair = pair.filter(|_| record.owed_request_key);
        let vault = self.sealing_vault()?.filter(|_| !others.is_empty());
        record.owed_vault_key &= vault.is_some();
        let vault = vault.filter(|_| record.owed_vault_key);
        self.save_record(&record)?;
        let mut offered = Offered {
            synced: Vec::new(),
            request_key: None,
            vault: None,
        };
        let mut out = Vec::new();
        let make = || {
            if !to.is_empty() {
                out = self.device_sync_messages(&mut group, &to)?;
                offered.synced = to;
            }
            if let Some(v) = vault {
                let body = AppBody::VaultKey {
                    vault: VaultKeyShare {
                        vault_id: v.vault_id.clone(),
                        key: v.key,
                    },
                };
                out.push(self.app_message(&mut group, &body, others.clone(), None, None)?);
                offered.vault = Some(v.vault_id);
            }
            if let Some(pair) = pair {
                let body = AppBody::RequestKey {
                    request_key: RequestKeyShare {
                        key_id: pair.key_id.clone(),
                        public: pair.public.clone(),
                        private: B64(pair.private_bytes().to_vec()),
                    },
                };
                out.push(self.app_message(&mut group, &body, others, None, None)?);
                offered.request_key = Some(pair.key_id);
            }
            Ok(())
        };
        match make() {
            // The rest goes out in the next epoch.
            Ok(()) | Err(E2eeError::Limit(_)) => {}
            Err(err) => return Err(err),
        }
        self.offered = Some(offered);
        Ok(out)
    }

    /// The host took all messages that [`Self::settle_group`], a commit or
    /// [`Self::request_key_share`] made last for the personal group `gid`: they are owed no
    /// more. Without this call they are made again.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn owed_sent(&mut self, gid: &B64) -> Result<(), E2eeError> {
        let Some(offered) = self.offered.take() else {
            return Ok(());
        };
        let Ok(mut record) = self.record(gid) else {
            return Ok(());
        };
        record.owed_sync.retain(|d| !offered.synced.contains(d));
        // A key made meanwhile is still owed.
        if offered.request_key.is_some()
            && offered.request_key == self.request_key()?.map(|k| k.key_id.clone())
        {
            record.owed_request_key = false;
        }
        if offered.vault.is_some() && offered.vault == self.vault_id()? {
            record.owed_vault_key = false;
        }
        self.save_record(&record)
    }

    /// Fails unless `sender` is an approved, unrevoked own device in the personal group. No
    /// exemption counts.
    pub(super) fn check_own_sender(
        &self,
        group: &MlsGroup,
        sender: &DeviceRef,
        resolver: &dyn CertResolver,
    ) -> Result<(), E2eeError> {
        let mut found = false;
        for m in group.members() {
            let credential = HarmonyCredential::from_mls(&m.credential)?;
            if device_ref(&credential.device()?) != *sender {
                continue;
            }
            found = true;
            let (device, identity) =
                credential.validate_key(&m.signature_key, resolver, self.now_ms(), false)?;
            if sender.fid != self.device.fid {
                return Err(not_approved(sender));
            }
            if identity != self.identity_key() {
                self.check_approved(&device, &identity, resolver)?;
            }
        }
        if found {
            Ok(())
        } else {
            Err(E2eeError::Verification("the sender is no member".into()))
        }
    }

    /// The other devices in the personal group, if every leaf is an approved, unrevoked device
    /// of this actor. The exemption for older devices does not count here.
    fn own_leaves(
        &self,
        group: &MlsGroup,
        resolver: &dyn CertResolver,
    ) -> Result<Vec<DeviceRef>, E2eeError> {
        let mut others = Vec::new();
        let mut pending = false;
        for m in group.members() {
            let (device, identity) = match HarmonyCredential::from_mls(&m.credential)?.validate_key(
                &m.signature_key,
                resolver,
                self.now_ms(),
                false,
            ) {
                Ok(found) => found,
                Err(E2eeError::CertPending) => {
                    pending = true;
                    continue;
                }
                // A session that ended, until the host has it removed.
                Err(E2eeError::InvalidCredential(_)) => {
                    let device = HarmonyCredential::from_mls(&m.credential)?.device()?;
                    return Err(not_approved(&device_ref(&device)));
                }
                Err(err) => return Err(err),
            };
            if device.fid.to_string() != self.device.fid {
                return Err(not_approved(&device_ref(&device)));
            }
            if identity == self.identity_key() {
                continue;
            }
            match self.check_approved(&device, &identity, resolver) {
                Ok(()) => others.push(device_ref(&device)),
                Err(E2eeError::CertPending) => pending = true,
                Err(err) => return Err(err),
            }
        }
        if pending {
            return Err(E2eeError::CertPending);
        }
        Ok(others)
    }
}

pub(super) fn not_approved(d: &DeviceRef) -> E2eeError {
    E2eeError::NotApproved(format!("{}/{}", d.fid, d.session_id))
}

/// The noted identity keys of one device: one, but for a device with two leaves.
fn keys_of<'a>(
    keys: &'a LeafKeys,
    fid: &'a str,
    session: &'a str,
) -> impl Iterator<Item = &'a (String, String, B64)> {
    keys.range((fid.to_owned(), session.to_owned(), B64::default())..)
        .take_while(move |(f, s, _)| f == fid && s == session)
}

impl HeldLeaf {
    /// The device's leaf, if it is still in the group.
    fn leaf(&self, group: &MlsGroup) -> Option<Leaf> {
        let leaf = Leaf::from(group.member_at(LeafNodeIndex::new(self.index))?);
        let device = HarmonyCredential::from_mls(&leaf.credential).and_then(|c| c.device());
        (device.ok().map(|d| device_ref(&d)) == Some(self.held.device.clone())).then_some(leaf)
    }
}

impl GroupRecord {
    /// Notes a member that holds the group; whether it is new.
    fn hold(&mut self, leaf: HeldLeaf) -> bool {
        let new = !self
            .unapproved
            .iter()
            .any(|h| h.index == leaf.index && h.held.device == leaf.held.device);
        if new {
            self.unapproved.push(leaf);
        }
        new
    }
}
