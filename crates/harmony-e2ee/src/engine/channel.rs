// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Which group belongs to which channel (§4.3.9). The host names the group of a channel, so
//! before anything is encrypted for a channel, or its keys are handed on, the group's own
//! `harmony_group` extension is compared with what the caller expects for the channel.
//!
//! Two notes outlast the groups themselves:
//!
//! - the home of a *group*: host and community or DM, from its extension,
//! - the home of a *channel*, set when a group of that home was used for it. A host can claim
//!   later that the same id is something else; then nothing is encrypted for it.
//!
//! A third note says who is in a *DM*. The two people of a one-to-one DM never change; those of
//! a group DM may, and the user is told ([`E2eeEngine::participant_changes`]).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{E2eeEngine, GroupRecord, group_key};
use crate::group_ext::{ChannelGroup, GroupExt, Home};
use crate::storage::Storage;
use crate::{B64, E2eeError};

/// The id of a new group at `host`: `random`, and the start of its hash with the host's
/// domain, so that no other host can pass the group off as its own (spec §4.3.4).
pub(super) fn group_id(host: &str, random: [u8; 8]) -> B64 {
    let mut hash = Sha256::new();
    hash.update(b"harmony group id v1\0");
    hash.update(random);
    hash.update(host.as_bytes());
    B64([&random[..], &hash.finalize()[..8]].concat())
}

/// Whether `gid` was made for `host`. Not for one of an older version, which is all random.
fn names_host(gid: &B64, host: &str) -> bool {
    gid.0
        .first_chunk()
        .is_some_and(|random| group_id(host, *random) == *gid)
}

const GROUP_HOMES: &str = "home/group/";

fn group_home_key(gid: &B64) -> String {
    format!("{GROUP_HOMES}{gid}")
}

/// Where a group lives, as it is stored under [`group_home_key`].
#[derive(Serialize, Deserialize)]
struct Noted {
    #[serde(flatten)]
    home: Home,
    /// When it was noted (ms); 0 in notes from before that was kept.
    #[serde(default)]
    at: u64,
}

/// Set once something was read or sent with a key of the group.
fn group_used_key(gid: &B64) -> String {
    format!("home/used/{gid}")
}

/// How many groups of one host are noted before anything was read or written in them. A
/// person in twenty communities whose 500 channels all have a group of their own, and are all
/// quiet, is within it.
const MAX_UNUSED_GROUPS: usize = 10_000;

const CHANNEL_HOMES: &str = "home/channel/";

fn channel_home_key(channel: &str) -> String {
    format!("{CHANNEL_HOMES}{channel}")
}

const PARTICIPANTS: &str = "dm/people/";
const CHANGES: &str = "dm/changed/";
/// How many changes of a group DM are kept.
const MAX_CHANGES: usize = 100;

fn dm_key(prefix: &str, host: &str, channel: &str) -> String {
    format!("{prefix}{host}/{channel}")
}

/// The people in a DM.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
struct Participants {
    fids: BTreeSet<String>,
    /// A one-to-one DM: nobody is ever added.
    fixed: bool,
}

/// Who came to a group DM and who left it, at one time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParticipantChange {
    /// When this device noticed (ms).
    pub at: u64,
    /// Who can read what is written from now on.
    pub added: BTreeSet<String>,
    /// Who no longer can.
    pub removed: BTreeSet<String>,
}

impl<S: Storage> E2eeEngine<S> {
    fn participants(&self, host: &str, channel: &str) -> Result<Option<Participants>, E2eeError> {
        Ok(
            match self.storage.get(&dm_key(PARTICIPANTS, host, channel))? {
                Some(raw) => Some(serde_json::from_slice(&raw)?),
                None => None,
            },
        )
    }

    /// Takes over who the host says is in the DM `expected` describes. The first answer counts
    /// for good in a one-to-one DM; a change of a group DM is kept for
    /// [`Self::participant_changes`], and the answer is `true`. Nothing for a community's
    /// channel.
    ///
    /// # Errors
    ///
    /// [`E2eeError::GroupMismatch`] if the host puts somebody else into a one-to-one DM.
    pub fn note_participants(&self, expected: &ChannelGroup) -> Result<bool, E2eeError> {
        if expected.scope.is_some() {
            return Ok(false);
        }
        let (host, channel) = (&expected.host, &expected.channel_id);
        let mut fids = expected.participants.clone();
        fids.insert(self.device.fid.clone());
        let new = Participants {
            fids,
            fixed: expected.fixed,
        };
        let known = self.participants(host, channel)?;
        match &known {
            Some(known) if known.fixed => {
                return if new.fids.is_subset(&known.fids) {
                    Ok(false)
                } else {
                    Err(E2eeError::GroupMismatch)
                };
            }
            Some(known) if *known == new => return Ok(false),
            _ if new.fixed && new.fids.len() > 2 => return Err(E2eeError::GroupMismatch),
            _ => {}
        }
        let change = known
            .filter(|k| k.fids != new.fids)
            .map(|known| ParticipantChange {
                at: self.now_ms(),
                added: new.fids.difference(&known.fids).cloned().collect(),
                removed: known.fids.difference(&new.fids).cloned().collect(),
            });
        let changed = change.is_some();
        if let Some(change) = change {
            let mut all = self.participant_changes(host, channel)?;
            all.push(change);
            let from = all.len().saturating_sub(MAX_CHANGES);
            let raw = serde_json::to_vec(&all[from..])?;
            self.storage.put(&dm_key(CHANGES, host, channel), &raw)?;
        }
        self.storage.put(
            &dm_key(PARTICIPANTS, host, channel),
            &serde_json::to_vec(&new)?,
        )?;
        Ok(changed)
    }

    /// How the people of a group DM changed, as this device saw it, the oldest first. The host
    /// alone decides who is in the DM and may not say so, so this is for the chat itself.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn participant_changes(
        &self,
        host: &str,
        channel: &str,
    ) -> Result<Vec<ParticipantChange>, E2eeError> {
        Ok(match self.storage.get(&dm_key(CHANGES, host, channel))? {
            Some(raw) => serde_json::from_slice(&raw)?,
            None => Vec::new(),
        })
    }

    /// When the host last said that `fid` left the group DM (ms). `None` for somebody it never
    /// named, and in a one-to-one DM, which nobody leaves.
    pub(super) fn dropped_at(&self, host: &str, channel: &str, fid: &str) -> Option<u64> {
        if self.participants(host, channel).ok()??.fixed {
            return None;
        }
        let changes = self.participant_changes(host, channel).ok()?;
        let left = changes.iter().rev().find(|c| c.removed.contains(fid))?;
        Some(left.at)
    }

    /// The DM the group is for, if it is a DM's.
    #[must_use]
    pub fn dm_of(&self, gid: &B64) -> Option<String> {
        self.record(gid).ok()?.ext.channel_id
    }

    /// Whether devices of `fid` belong into the DM's group. Anybody's while it is not known who
    /// is in the DM: nothing is sent before it is.
    pub(super) fn may_be_in(&self, ext: &GroupExt, fid: &str) -> Result<bool, E2eeError> {
        let Some(channel) = &ext.channel_id else {
            return Ok(true);
        };
        let known = self.participants(&ext.host, channel)?;
        Ok(known.is_none_or(|p| p.fids.contains(fid)))
    }

    fn home_at(&self, key: &str) -> Result<Option<Home>, E2eeError> {
        Ok(match self.storage.get(key)? {
            Some(raw) => Some(serde_json::from_slice(&raw)?),
            None => None,
        })
    }

    /// Where a group lives, also when its state is gone or it is known from the vault or
    /// another own device only.
    pub(super) fn group_home(&self, gid: &B64) -> Result<Option<Home>, E2eeError> {
        if let Some(home) = self.home_at(&group_home_key(gid))? {
            return Ok(Some(home));
        }
        // A group from before the homes were noted.
        Ok(match self.storage.get(&group_key(gid))? {
            Some(raw) => Some(Home::of(&serde_json::from_slice::<GroupRecord>(&raw)?.ext)),
            None => None,
        })
    }

    /// Whether the group keeps its home for good: something was read or sent with it, or it is
    /// from before that was noted.
    fn home_is_fixed(&self, gid: &B64) -> Result<bool, E2eeError> {
        Ok(self.storage.get(&group_used_key(gid))?.is_some()
            || (self.home_at(&group_home_key(gid))?.is_none() && self.group_home(gid)?.is_some()))
    }

    /// The host of a group that something was read or sent with. Another group's id may have
    /// been taken by a host that is not its own.
    #[must_use]
    pub fn group_host(&self, gid: &B64) -> Option<String> {
        if !self.home_is_fixed(gid).ok()? {
            return None;
        }
        self.group_home(gid).ok().flatten().map(|h| h.host)
    }

    /// Whether the group this device has under `gid` is another host's, so that `host` is still
    /// to be asked for its own.
    #[must_use]
    pub fn is_of_another_host(&self, gid: &B64, host: &str) -> bool {
        self.group_home(gid)
            .is_ok_and(|home| home.is_some_and(|home| home.host != host))
    }

    /// The communities, channels and DMs whose host is known from their encryption, with it:
    /// those that something was read or sent in.
    ///
    /// # Errors
    ///
    /// If storage fails.
    pub fn known_hosts(&self) -> Result<Vec<(String, String)>, E2eeError> {
        let mut out = Vec::new();
        let mut add = |home: Home| {
            for id in [home.community_id, home.channel_id].into_iter().flatten() {
                out.push((id, home.host.clone()));
            }
        };
        for (_, raw) in self.storage.scan("group/")? {
            if let Ok(r) = serde_json::from_slice::<GroupRecord>(&raw)
                && self.home_is_fixed(&r.group_id)?
            {
                add(Home::of(&r.ext));
            }
        }
        for (k, _) in self.storage.scan("home/used/")? {
            if let Some(home) = self.home_at(&k.replacen("used", "group", 1))? {
                add(home);
            }
        }
        for (k, raw) in self.storage.scan(CHANNEL_HOMES)? {
            if let (Some(id), Ok(home)) = (
                k.strip_prefix(CHANNEL_HOMES),
                serde_json::from_slice::<Home>(&raw),
            ) {
                out.push((id.to_owned(), home.host));
            }
        }
        Ok(out)
    }

    /// Notes where a group lives. A group id that was used keeps its home for good: keys of its
    /// epochs are held, and they are not another host's.
    pub(super) fn note_group_home(&self, gid: &B64, home: &Home) -> Result<(), E2eeError> {
        match self.group_home(gid)? {
            Some(known) if known != *home => Err(E2eeError::GroupMismatch),
            _ => {
                self.make_room(gid, home)?;
                self.put_group_home(gid, home)
            }
        }
    }

    fn put_group_home(&self, gid: &B64, home: &Home) -> Result<(), E2eeError> {
        // Before the note is there: it says by its absence that the group is old.
        if self.home_is_fixed(gid)? {
            self.storage.put(&group_used_key(gid), b"1")?;
        }
        let noted = Noted {
            home: home.clone(),
            at: self.now_ms(),
        };
        self.storage
            .put(&group_home_key(gid), &serde_json::to_vec(&noted)?)?;
        Ok(())
    }

    /// Makes sure that the group `gid` of `home` can be noted, before anything is kept of it: at
    /// the limit the oldest notes of the host's groups that this device is not in any more go.
    /// Nothing was read or written in those.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Limit`] if the device is in all of them.
    pub(super) fn make_room(&self, gid: &B64, home: &Home) -> Result<(), E2eeError> {
        if self.group_home(gid)?.is_some_and(|known| known == *home) {
            return Ok(());
        }
        let mut unused = 0;
        let mut gone = Vec::new();
        for (key, raw) in self.storage.scan(GROUP_HOMES)? {
            let noted = serde_json::from_slice::<Noted>(&raw)?;
            let id = &key[GROUP_HOMES.len()..];
            if noted.home.host != home.host
                || self.storage.get(&format!("home/used/{id}"))?.is_some()
            {
                continue;
            }
            unused += 1;
            if self.storage.get(&format!("group/{id}"))?.is_none() {
                gone.push((noted.at, key));
            }
        }
        let over = (unused + 1_usize).saturating_sub(MAX_UNUSED_GROUPS);
        if over > gone.len() {
            return Err(E2eeError::Limit(format!(
                "{} has too many groups that were never used",
                home.host
            )));
        }
        gone.sort_unstable();
        for (_, key) in &gone[..over] {
            self.storage.delete(key)?;
        }
        Ok(())
    }

    /// Takes the home of a group from the vault or another own device, unless one is known.
    /// Without a limit: it comes from the user, and the group was used.
    pub(super) fn take_home(&self, gid: &B64, home: Option<&Home>) -> Result<(), E2eeError> {
        match home {
            Some(home) if self.group_home(gid)?.is_none() => {
                self.storage.put(&group_used_key(gid), b"1")?;
                self.put_group_home(gid, home)
            }
            _ => Ok(()),
        }
    }

    /// Whether the id of the group is known from elsewhere, but was never used there: another
    /// host may have named it first to keep this device out of the real group. Then
    /// [`Self::give_way`] once the new group is checked. An id that was used is refused, and
    /// so is one that names the host it is known at ([`group_id`]): that one is its own.
    pub(super) fn gives_way(&self, gid: &B64, home: &Home) -> Result<bool, E2eeError> {
        match self.group_home(gid)? {
            Some(known) if known != *home => {
                if self.home_is_fixed(gid)?
                    || (known.host != home.host && names_host(gid, &known.host))
                {
                    Err(E2eeError::GroupMismatch)
                } else {
                    Ok(true)
                }
            }
            _ => Ok(false),
        }
    }

    /// Drops everything about the group: its state, its home, and its keys, which are not to be
    /// taken for keys of the group that gets the id.
    pub(super) fn give_way(&self, gid: &B64) -> Result<(), E2eeError> {
        self.forget_group(gid)?;
        self.storage.delete(&group_home_key(gid))?;
        for (key, _) in self.storage.scan(&format!("hk/{gid}/"))? {
            self.storage.delete(&key)?;
        }
        Ok(())
    }

    /// This device wrote in `channel` with a key of `gid`, or read something valid there: the
    /// author checked that the two belong together.
    pub(super) fn channel_used(&self, channel: &str, gid: &B64) -> Result<(), E2eeError> {
        if self.storage.get(&group_used_key(gid))?.is_none() && self.group_home(gid)?.is_some() {
            self.storage.put(&group_used_key(gid), b"1")?;
        }
        let key = channel_home_key(channel);
        if self.storage.get(&key)?.is_none()
            && let Some(home) = self.group_home(gid)?
            && home.may_hold(channel)
        {
            self.storage.put(&key, &serde_json::to_vec(&home)?)?;
        }
        Ok(())
    }

    /// Whether the keys of group `gid` for the channel of `expected` may go to members of the
    /// group `expected` describes. The key itself is bound to the channel's id only, so this
    /// makes sure that it is the same channel: that of the same host, and not a DM's id used
    /// for a channel. A group nobody knows any more counts if the channel is known.
    pub(super) fn keys_belong(
        &self,
        gid: &B64,
        expected: &ChannelGroup,
    ) -> Result<bool, E2eeError> {
        let home = expected.home();
        Ok(match self.group_home(gid)? {
            Some(known) => known == home,
            None => self.home_at(&channel_home_key(&expected.channel_id))? == Some(home),
        })
    }

    /// The record of `gid`, if that group belongs to the channel `expected` describes.
    pub(super) fn channel_group(
        &self,
        gid: &B64,
        channel: &str,
        expected: &ChannelGroup,
    ) -> Result<GroupRecord, E2eeError> {
        let record = self.record(gid)?;
        let home = expected.home();
        let known = self.home_at(&channel_home_key(channel))?;
        if expected.channel_id != channel
            || !expected.fits(&record.ext)
            || known.as_ref().is_some_and(|k| *k != home)
        {
            return Err(E2eeError::GroupMismatch);
        }
        self.note_participants(expected)?;
        Ok(record)
    }
}
