// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Who is in a community, by what its host said to this device (§4.3.10). Nobody who can read a
//! community's chats may be hidden from its members, so the people with a leaf in its groups are
//! compared with it at every use of a group:
//!
//! - *confirmed*: the host named them as a member. Stored, so that nothing is asked again after
//!   a restart.
//! - *outsider*: the host said that they are no member, and they still have a leaf. That holds
//!   the group ([`HoldReason::NotMember`]). Mostly they just left and are about to be removed.
//! - anybody else was not asked about yet: [`E2eeError::MembersUnknown`]. The caller asks the
//!   host and says what it answered.
//!
//! A channel gets another group when who may see it changes. The old one stays as it is, with
//! everybody who was in it, and nobody is ever removed from it. So who can read the community,
//! and whom to say something about, comes only from the groups its channels name now (`used`).

use std::collections::{BTreeMap, BTreeSet};

use openmls::prelude::MlsGroup;

use super::trust::{Held, HoldReason};
use super::{E2eeEngine, GroupRecord, device_ref};
use crate::credential::HarmonyCredential;
use crate::group_ext::{ChannelGroup, GroupExt};
use crate::storage::Storage;
use crate::wire::{DeviceRef, GroupKind};
use crate::{B64, E2eeError};

/// How long somebody who left may still have a leaf before that is worth a word.
const QUIET_MS: u64 = 10_000;
/// How long an answer about an outsider counts.
const ASK_AGAIN_MS: u64 = 5_000;

fn people_key(host: &str, community: &str) -> String {
    format!("community/people/{host}/{community}")
}

/// Somebody who has a leaf and is no member.
#[derive(Clone, Copy)]
pub(super) struct Outsider {
    /// Since when that is known (ms).
    since: u64,
    /// When the host said so last (ms).
    asked: u64,
    /// Out of every group in use, and that was said ([`E2eeEngine::take_gone`]).
    told: bool,
}

/// By community ([`people_key`]) and FID. Not stored: after a restart the host is asked.
pub(super) type Outsiders = BTreeMap<String, BTreeMap<String, Outsider>>;

impl<S: Storage> E2eeEngine<S> {
    fn confirmed(&self, key: &str) -> Result<BTreeSet<String>, E2eeError> {
        Ok(match self.storage.get(key)? {
            Some(raw) => serde_json::from_slice(&raw)?,
            None => BTreeSet::new(),
        })
    }

    fn put_confirmed(&self, key: &str, people: &BTreeSet<String>) -> Result<(), E2eeError> {
        Ok(self.storage.put(key, &serde_json::to_vec(people)?)?)
    }

    /// The host said that these people are members of the community. `asked_at` is when it was
    /// asked (ms): what was heard about somebody since then counts more. `None` for news that
    /// the host sent by itself.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn note_members(
        &mut self,
        host: &str,
        community: &str,
        people: impl IntoIterator<Item = String>,
        asked_at: Option<u64>,
    ) -> Result<(), E2eeError> {
        let key = people_key(host, community);
        let mut known = self.confirmed(&key)?;
        let before = known.len();
        for fid in people {
            if let Some(outsiders) = self.outsiders.get_mut(&key) {
                if let (Some(o), Some(at)) = (outsiders.get(&fid), asked_at)
                    && o.asked > at
                {
                    continue;
                }
                outsiders.remove(&fid);
            }
            known.insert(fid);
        }
        if known.len() != before {
            self.put_confirmed(&key, &known)?;
        }
        Ok(())
    }

    /// The host said that `fid` is not, or no longer, a member of the community. Whether
    /// somebody of that name can still read it, being in one of the groups `used`. Every group
    /// they are in is held.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn note_no_member(
        &mut self,
        host: &str,
        community: &str,
        fid: &str,
        used: &BTreeSet<B64>,
    ) -> Result<bool, E2eeError> {
        let key = people_key(host, community);
        let mut known = self.confirmed(&key)?;
        if known.remove(fid) {
            self.put_confirmed(&key, &known)?;
        }
        let groups = self.community_groups(host, community)?;
        let has = |(_, people): &&(B64, BTreeSet<String>)| people.contains(fid);
        if !groups.iter().any(|g| has(&g)) {
            return Ok(false);
        }
        let reads = groups.iter().filter(has).any(|(gid, _)| used.contains(gid));
        let now = self.now_ms();
        self.outsiders
            .entry(key)
            .or_default()
            .entry(fid.to_owned())
            .or_insert(Outsider {
                since: now,
                asked: now,
                told: !reads,
            })
            .asked = now;
        Ok(reads)
    }

    /// Forgets who is in the community: this user is no longer in it.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn forget_members(&mut self, host: &str, community: &str) -> Result<(), E2eeError> {
        let key = people_key(host, community);
        self.outsiders.remove(&key);
        Ok(self.storage.delete(&key)?)
    }

    /// The community a group is for, if it is a community's.
    #[must_use]
    pub fn community_of(&self, gid: &B64) -> Option<String> {
        let ext = self.record(gid).ok()?.ext;
        ext.community_id.filter(|_| ext.kind == GroupKind::Scope)
    }

    /// The people with a leaf in the community's group about whom the host is to be asked:
    /// those it has said nothing about, and with `again` also the outsiders, if its last answer
    /// is some seconds old.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn members_to_ask(&self, gid: &B64, again: bool) -> Result<BTreeSet<String>, E2eeError> {
        let (Ok(record), Ok(group)) = (self.record(gid), self.active_group(gid)) else {
            return Ok(BTreeSet::new());
        };
        let Some(community) = record
            .ext
            .community_id
            .filter(|_| record.ext.kind == GroupKind::Scope && self.checks())
        else {
            return Ok(BTreeSet::new());
        };
        let key = people_key(&record.ext.host, &community);
        let known = self.confirmed(&key)?;
        let outsiders = self.outsiders.get(&key);
        let now = self.now_ms();
        let mut people = self.people_of(&group);
        people.retain(|fid| {
            !known.contains(fid)
                && outsiders
                    .and_then(|o| o.get(fid))
                    .is_none_or(|o| again && now.saturating_sub(o.asked) >= ASK_AGAIN_MS)
        });
        Ok(people)
    }

    /// The other people with a leaf in the group.
    #[must_use]
    pub fn people_in(&self, gid: &B64) -> BTreeSet<String> {
        match self.active_group(gid) {
            Ok(group) => self.people_of(&group),
            Err(_) => BTreeSet::new(),
        }
    }

    /// Everybody with a leaf in the group, this actor included, if the group is the one
    /// `expected` describes. `None` if this device cannot tell: it is not in the group, or the
    /// group is another one.
    #[must_use]
    pub fn readers(&self, gid: &B64, expected: &ChannelGroup) -> Option<BTreeSet<String>> {
        let group = self.active_group(gid).ok()?;
        if !expected.fits(&self.record(gid).ok()?.ext) {
            return None;
        }
        let mut people = self.people_of(&group);
        people.insert(self.device.fid.clone());
        Some(people)
    }

    /// Everybody else who can read something in the community, as far as this device can tell:
    /// they have a leaf in one of its groups `used`. An application shows them as members,
    /// whatever the host's list says.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn people_in_groups(
        &self,
        host: &str,
        community: &str,
        used: &BTreeSet<B64>,
    ) -> Result<BTreeSet<String>, E2eeError> {
        let mut people = BTreeSet::new();
        for (gid, here) in self.community_groups(host, community)? {
            if used.contains(&gid) {
                people.extend(here);
            }
        }
        Ok(people)
    }

    /// Those of the groups `used` in which somebody has a leaf who is no member.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn groups_with_outsiders(
        &self,
        host: &str,
        community: &str,
        used: &BTreeSet<B64>,
    ) -> Result<Vec<B64>, E2eeError> {
        let Some(outsiders) = self.outsiders.get(&people_key(host, community)) else {
            return Ok(Vec::new());
        };
        Ok(self
            .community_groups(host, community)?
            .into_iter()
            .filter(|(gid, people)| {
                used.contains(gid) && people.iter().any(|fid| outsiders.contains_key(fid))
            })
            .map(|(gid, _)| gid)
            .collect())
    }

    /// Whether `fid`, somebody else, has a leaf in a group of this device.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn shares_a_group(&self, fid: &str) -> Result<bool, E2eeError> {
        for (_, raw) in self.storage.scan("group/")? {
            if let Ok(record) = serde_json::from_slice::<GroupRecord>(&raw)
                && self.people_in(&record.group_id).contains(fid)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether `device` has a leaf in a group of another host than `host`. That one may not know
    /// yet that the device is gone.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn is_at_another_host(&self, device: &DeviceRef, host: &str) -> Result<bool, E2eeError> {
        for (_, raw) in self.storage.scan("group/")? {
            let Ok(record) = serde_json::from_slice::<GroupRecord>(&raw) else {
                continue;
            };
            if record.ext.host != host
                && let Ok(group) = self.active_group(&record.group_id)
                && group.members().any(|m| {
                    (HarmonyCredential::from_mls(&m.credential).and_then(|c| c.device()))
                        .is_ok_and(|d| device_ref(&d) == *device)
                })
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn community_groups(
        &self,
        host: &str,
        community: &str,
    ) -> Result<Vec<(B64, BTreeSet<String>)>, E2eeError> {
        let mut out = Vec::new();
        for (_, raw) in self.storage.scan("group/")? {
            let Ok(record) = serde_json::from_slice::<GroupRecord>(&raw) else {
                continue;
            };
            if record.ext.kind != GroupKind::Scope
                || record.ext.host != host
                || record.ext.community_id.as_deref() != Some(community)
            {
                continue;
            }
            if let Ok(group) = self.active_group(&record.group_id) {
                out.push((record.group_id, self.people_of(&group)));
            }
        }
        Ok(out)
    }

    /// The outsiders of the host's community that no longer have a leaf in the groups `used`,
    /// since the last call: they are gone.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn take_gone(
        &mut self,
        host: &str,
        community: &str,
        used: &BTreeSet<B64>,
    ) -> Result<Vec<String>, E2eeError> {
        let key = people_key(host, community);
        if self.outsiders.get(&key).is_none_or(BTreeMap::is_empty) {
            return Ok(Vec::new());
        }
        let groups = self.community_groups(host, community)?;
        let mut gone = Vec::new();
        if let Some(outsiders) = self.outsiders.get_mut(&key) {
            outsiders.retain(|fid, o| {
                let has = |(_, people): &&(B64, BTreeSet<String>)| people.contains(fid);
                let reads = groups.iter().filter(has).any(|(gid, _)| used.contains(gid));
                if !reads && !o.told {
                    gone.push(fid.clone());
                }
                o.told = !reads;
                // An old group with them is still not to be used.
                groups.iter().any(|g| has(&g))
            });
        }
        Ok(gone)
    }

    /// How long (ms) the hold of the group is still nothing to tell the user: it is only
    /// because of somebody who left the community or the group DM a moment ago, or of a device
    /// that was revoked, and is about to be removed.
    #[must_use]
    pub fn quiet_for(&self, gid: &B64) -> Option<u64> {
        let held = self.held_by(gid)?;
        let ext = self.record(gid).ok()?.ext;
        let since = match held.reason {
            HoldReason::NotMember => {
                let key = people_key(&ext.host, ext.community_id.as_deref()?);
                self.outsiders.get(&key)?.get(&held.device.fid)?.since
            }
            HoldReason::NotInDm => {
                self.dropped_at(&ext.host, ext.channel_id.as_deref()?, &held.device.fid)?
            }
            HoldReason::Unapproved => {
                let left = self.quiet_until(gid)?.saturating_sub(self.now_ms());
                return (left > 0).then_some(left);
            }
            HoldReason::Unchecked => return None,
        };
        let left = (since + QUIET_MS).saturating_sub(self.now_ms());
        (left > 0).then_some(left)
    }

    /// The FIDs of the other people in the group.
    fn people_of(&self, group: &MlsGroup) -> BTreeSet<String> {
        group
            .members()
            .filter_map(|m| {
                let device = HarmonyCredential::from_mls(&m.credential).and_then(|c| c.device());
                device.ok().map(|d| d.fid.to_string())
            })
            .filter(|fid| *fid != self.device.fid)
            .collect()
    }

    /// Somebody in a community's group who is no member of it. The one known the longest comes
    /// first, so that somebody who leaves does not hide them.
    ///
    /// # Errors
    ///
    /// [`E2eeError::MembersUnknown`] if there is none, but the host was not asked about all.
    pub(super) fn outsider(
        &self,
        ext: &GroupExt,
        group: &MlsGroup,
    ) -> Result<Option<Held>, E2eeError> {
        let Some(community) = ext.community_id.as_ref().filter(|_| self.checks()) else {
            return Ok(None);
        };
        let key = people_key(&ext.host, community);
        let known = self.confirmed(&key)?;
        let outsiders = self.outsiders.get(&key);
        let mut first: Option<(u64, Held)> = None;
        let mut unknown = false;
        for m in group.members() {
            let device = HarmonyCredential::from_mls(&m.credential)?.device()?;
            let fid = device.fid.to_string();
            if fid == self.device.fid || known.contains(&fid) {
                continue;
            }
            match outsiders.and_then(|o| o.get(&fid)) {
                Some(o) if first.as_ref().is_none_or(|(since, _)| o.since < *since) => {
                    let held = Held {
                        device: device_ref(&device),
                        reason: HoldReason::NotMember,
                    };
                    first = Some((o.since, held));
                }
                Some(_) => {}
                None => unknown = true,
            }
        }
        match first {
            None if unknown => Err(E2eeError::MembersUnknown),
            first => Ok(first.map(|(_, held)| held)),
        }
    }
}
