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

use std::collections::HashMap;

use openmls::prelude::{
    Credential, LeafNode, LeafNodeLifetimePolicy, MlsGroup, MlsMessageBodyIn, ProposalStore,
    PublicGroup,
};
use openmls_memory_storage::MemoryStorage;
use serde::{Deserialize, Serialize};

use super::{ApprovalSet, E2eeEngine, GroupRecord, PIN_PREFIX, device_ref, parse_mls};
use crate::app_message::{AppBody, RequestKeyShare};
use crate::approval::encode_key;
use crate::credential::{DeviceId, HarmonyCredential};
use crate::group_ext::GroupExt;
use crate::resolver::{CertResolver, Lookup};
use crate::storage::Storage;
use crate::wire::{AppMessageRequest, DeviceRef, Group, GroupInfoResponse, GroupKind};
use crate::{B64, E2eeError};

/// Set once the devices from before the approval rules were noted.
pub(super) const KNOWN_NOTED: &str = "approval-known";
const KNOWN_PREFIX: &str = "approval-known/";

/// A member without approval in a group this device joined.
#[derive(Serialize, Deserialize, Clone)]
pub(super) struct HeldLeaf {
    signature_key: B64,
    pub(super) device: DeviceRef,
}

/// A device accepted without an approval: it was a member before the approval rules, or its
/// actor had no root when this device first met them.
#[derive(Serialize, Deserialize, Clone)]
struct Known {
    session_id: String,
    mls_key: B64,
    /// The session's identity key, if it was looked up.
    #[serde(default)]
    identity: Option<B64>,
}

type Leaf = (Credential, Vec<u8>);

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
    pub fn held_by(&self, gid: &B64) -> Option<DeviceRef> {
        self.record(gid).ok().and_then(|r| r.held_by())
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
        if !record.refused.as_ref().is_some_and(|d| leaving.contains(d)) {
            return Ok(false);
        }
        record.refused_leaves = true;
        self.save_record(&record)?;
        Ok(true)
    }

    /// Fails if nothing may be sent in the group.
    pub(super) fn check_not_held(record: &GroupRecord) -> Result<(), E2eeError> {
        record.held_by().map_or(Ok(()), |d| Err(not_approved(&d)))
    }

    /// Looks again whether the devices that hold the group are approved now, and makes the
    /// messages that waited for it ([`Self::owed_messages`]).
    ///
    /// # Errors
    ///
    /// [`E2eeError::NotApproved`] while the group is held, [`E2eeError::CertPending`] while
    /// approvals are being fetched.
    pub fn settle_group(
        &mut self,
        gid: &B64,
        resolver: &dyn CertResolver,
    ) -> Result<Vec<AppMessageRequest>, E2eeError> {
        let Ok(group) = self.active_group(gid) else {
            return Ok(Vec::new());
        };
        let mut record = self.record(gid)?;
        if !record.unapproved.is_empty() {
            let mut still = Vec::new();
            let mut pending = false;
            for held in &record.unapproved {
                let Some(m) = group
                    .members()
                    .find(|m| m.signature_key == held.signature_key.as_slice())
                else {
                    continue;
                };
                match self.approved_leaf(&m.credential, &m.signature_key, true, resolver) {
                    Ok(_) => {}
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
        Self::check_not_held(&record)?;
        self.owed_messages(gid, resolver)
    }

    /// Bookkeeping after a commit was merged: devices that left no longer hold the group.
    pub(super) fn forget_gone(record: &mut GroupRecord, group: &MlsGroup) {
        record.refused = None;
        record.refused_leaves = false;
        record.unapproved.retain(|h| {
            group
                .members()
                .any(|m| m.signature_key == h.signature_key.as_slice())
        });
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
            self.refused_leaf = Some(device_ref(&device));
        }
        r.map(|d| device_ref(&d))
    }

    /// Checks the new leaf of a device that is a member already.
    pub(super) fn kept_leaf(
        &mut self,
        ext: &GroupExt,
        leaf: &LeafNode,
        resolver: &dyn CertResolver,
    ) -> Result<(), E2eeError> {
        let device = self.validate_leaf(leaf, resolver)?;
        let r = self.check_owner(ext, &device);
        if r.is_err() {
            self.refused_leaf = Some(device_ref(&device));
        }
        r
    }

    /// Marks the group as held at its epoch if the last commit was refused for a leaf.
    pub(super) fn note_refused(&mut self, gid: &B64) -> Result<(), E2eeError> {
        if let Some(device) = self.refused_leaf.take() {
            let mut record = self.record(gid)?;
            // Another device than before: the removal was not about this one.
            record.refused_leaves &= record.refused.as_ref() == Some(&device);
            record.refused = Some(device);
            self.save_record(&record)?;
        }
        Ok(())
    }

    fn check_owner(&self, ext: &GroupExt, device: &DeviceId) -> Result<(), E2eeError> {
        if ext.kind == GroupKind::Personal
            && device.fid.to_string() != self.device.fid
            && self.checks()
        {
            return Err(not_approved(&device_ref(device)));
        }
        Ok(())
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
        let leaves = group
            .members()
            .map(|m| (m.credential, m.signature_key))
            .collect();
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
        let mut first_seen: HashMap<String, Vec<Known>> = HashMap::new();
        // All are asked about before a missing certificate ends the check, so that the
        // resolver fetches them together.
        for (credential, key) in leaves {
            let device = HarmonyCredential::from_mls(&credential)?.device()?;
            match self.approved_leaf(&credential, &key, allow_revoked, resolver) {
                Ok(_) => self.check_owner(ext, &device)?,
                Err(E2eeError::CertPending) => pending = true,
                Err(E2eeError::NotApproved(_)) => {
                    self.check_owner(ext, &device)?;
                    if !self.never_seen(&device, resolver)? {
                        held.push(HeldLeaf {
                            signature_key: B64(key),
                            device: device_ref(&device),
                        });
                        continue;
                    }
                    let (_, identity) = HarmonyCredential::from_mls(&credential)?.validate_key(
                        &key,
                        resolver,
                        self.now_ms(),
                        allow_revoked,
                    )?;
                    first_seen
                        .entry(device.fid.to_string())
                        .or_default()
                        .push(Known {
                            session_id: device.session_id.to_string(),
                            mls_key: B64(key),
                            identity: Some(encode_key(&identity)),
                        });
                }
                Err(err) => return Err(err),
            }
        }
        if pending {
            return Err(E2eeError::CertPending);
        }
        for (fid, known) in first_seen {
            self.storage
                .put(&known_key(&fid), &serde_json::to_vec(&known)?)?;
        }
        Ok(held)
    }

    /// Checks a member's credential and that its device is approved, is this device, or is
    /// known from before the approval rules.
    fn approved_leaf(
        &self,
        credential: &Credential,
        key: &[u8],
        allow_revoked: bool,
        resolver: &dyn CertResolver,
    ) -> Result<DeviceId, E2eeError> {
        let (device, identity) = HarmonyCredential::from_mls(credential)?.validate_key(
            key,
            resolver,
            self.now_ms(),
            allow_revoked,
        )?;
        if !self.checks() || identity == self.identity_key() {
            return Ok(device);
        }
        match self.check_approved(&device, &identity, resolver) {
            Err(E2eeError::NotApproved(_))
                if self
                    .known(&device.fid.to_string())?
                    .unwrap_or_default()
                    .iter()
                    .any(|k| {
                        k.session_id == device.session_id.as_ref()
                            && (k.mls_key.as_slice() == key
                                || k.identity.as_ref() == Some(&encode_key(&identity)))
                    }) =>
            {
                Ok(device)
            }
            other => other.map(|()| device),
        }
    }

    fn known(&self, fid: &str) -> Result<Option<Vec<Known>>, E2eeError> {
        Ok(match self.storage.get(&known_key(fid))? {
            Some(raw) => Some(serde_json::from_slice(&raw)?),
            None => None,
        })
    }

    /// An actor without a root whom this device never met before, with a root or without: their
    /// devices are taken as they are, once, as a first root would be.
    fn never_seen(
        &self,
        device: &DeviceId,
        resolver: &dyn CertResolver,
    ) -> Result<bool, E2eeError> {
        let fid = device.fid.to_string();
        if fid == self.device.fid
            || self.storage.get(&format!("{PIN_PREFIX}{fid}"))?.is_some()
            || self.storage.get(&known_key(&fid))?.is_some()
        {
            return Ok(false);
        }
        Ok(match resolver.approvals(&device.fid, &device.session_id) {
            Lookup::Found(s) => ApprovalSet::evaluate(&fid, &s).is_none(),
            Lookup::NotFound => true,
            Lookup::Pending => return Err(E2eeError::CertPending),
        })
    }

    /// Notes the members of all groups the first time this version runs with an older store:
    /// they were accepted before approvals were checked everywhere. Only these are exempt.
    pub(super) fn note_known_once(&self) -> Result<(), E2eeError> {
        if self.storage.get(KNOWN_NOTED)?.is_some() {
            return Ok(());
        }
        let mut known: HashMap<String, Vec<Known>> = HashMap::new();
        for (_, raw) in self.storage.scan("group/")? {
            let Ok(r) = serde_json::from_slice::<GroupRecord>(&raw) else {
                continue;
            };
            // A group that does not load is dealt with where it is used.
            let Ok(group) = self.active_group(&r.group_id) else {
                continue;
            };
            for m in group.members() {
                let Ok(d) = HarmonyCredential::from_mls(&m.credential).and_then(|c| c.device())
                else {
                    continue;
                };
                let list = known.entry(d.fid.to_string()).or_default();
                if !list.iter().any(|k| {
                    k.session_id == d.session_id.as_ref() && k.mls_key.as_slice() == m.signature_key
                }) {
                    list.push(Known {
                        session_id: d.session_id.to_string(),
                        mls_key: B64(m.signature_key),
                        identity: None,
                    });
                }
            }
        }
        for (fid, list) in known {
            self.storage
                .put(&known_key(&fid), &serde_json::to_vec(&list)?)?;
        }
        self.storage.put(KNOWN_NOTED, b"1")?;
        Ok(())
    }

    /// Whether the member was noted by [`Self::note_known_once`].
    pub(super) fn was_member_before(
        &self,
        device: &DeviceId,
        key: &[u8],
    ) -> Result<bool, E2eeError> {
        Ok(self
            .known(&device.fid.to_string())?
            .unwrap_or_default()
            .iter()
            .any(|k| k.session_id == device.session_id.as_ref() && k.mls_key.as_slice() == key))
    }

    /// The actor started fresh: none of their earlier devices is exempt any more.
    pub(super) fn forget_known(&self, fid: &str) -> Result<(), E2eeError> {
        // An empty list, not a missing one: the actor is no stranger.
        self.storage.put(&known_key(fid), b"[]")?;
        Ok(())
    }

    /// The device syncs and the DM request key that the personal group's members have not been
    /// sent yet. They go out only when every leaf is an approved device of this actor
    /// (§4.5): until then they stay owed.
    pub(super) fn owed_messages(
        &mut self,
        gid: &B64,
        resolver: &dyn CertResolver,
    ) -> Result<Vec<AppMessageRequest>, E2eeError> {
        let mut record = self.record(gid)?;
        if record.ext.kind != GroupKind::Personal
            || (record.owed_sync.is_empty() && !record.owed_request_key)
        {
            return Ok(Vec::new());
        }
        let mut group = self.active_group(gid)?;
        let others = self.own_leaves(&group, resolver)?;
        let to: Vec<DeviceRef> = std::mem::take(&mut record.owed_sync)
            .into_iter()
            .filter(|d| others.contains(d))
            .collect();
        let request_key = std::mem::take(&mut record.owed_request_key);
        self.save_record(&record)?;
        let mut out = Vec::new();
        if !to.is_empty() {
            out = self.device_sync_messages(&mut group, &to)?;
        }
        if request_key
            && !others.is_empty()
            && let Some(pair) = self.request_key()?
        {
            let body = AppBody::RequestKey {
                request_key: RequestKeyShare {
                    key_id: pair.key_id.clone(),
                    public: pair.public.clone(),
                    private: B64(pair.private_bytes().to_vec()),
                },
            };
            out.push(self.app_message(&mut group, &body, others, None, None)?);
        }
        Ok(out)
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
