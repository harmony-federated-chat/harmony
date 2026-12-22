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

use super::{E2eeEngine, GroupRecord, group_key};
use crate::group_ext::{ChannelGroup, Home};
use crate::storage::Storage;
use crate::{B64, E2eeError};

fn group_home_key(gid: &B64) -> String {
    format!("home/group/{gid}")
}

const CHANNEL_HOMES: &str = "home/channel/";

fn channel_home_key(channel: &str) -> String {
    format!("{CHANNEL_HOMES}{channel}")
}

impl<S: Storage> E2eeEngine<S> {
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

    /// The host of a group this device was in or has keys of.
    #[must_use]
    pub fn group_host(&self, gid: &B64) -> Option<String> {
        self.group_home(gid).ok().flatten().map(|h| h.host)
    }

    /// The communities, channels and DMs whose host is known from their encryption, with it.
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
            if let Ok(r) = serde_json::from_slice::<GroupRecord>(&raw) {
                add(Home::of(&r.ext));
            }
        }
        for (_, raw) in self.storage.scan("home/group/")? {
            if let Ok(home) = serde_json::from_slice(&raw) {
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

    /// Notes where a group lives. A group id keeps its home for good: keys of its epochs may
    /// be held, and they are not another host's.
    pub(super) fn note_group_home(&self, gid: &B64, home: &Home) -> Result<(), E2eeError> {
        match self.group_home(gid)? {
            Some(known) if known != *home => Err(E2eeError::GroupMismatch),
            _ => {
                let raw = serde_json::to_vec(home)?;
                self.storage.put(&group_home_key(gid), &raw)?;
                Ok(())
            }
        }
    }

    /// Takes the home of a group from the vault or another own device, unless one is known.
    pub(super) fn take_home(&self, gid: &B64, home: Option<&Home>) -> Result<(), E2eeError> {
        match home {
            Some(home) if self.group_home(gid)?.is_none() => self.note_group_home(gid, home),
            _ => Ok(()),
        }
    }

    /// Refuses a group whose id is known from elsewhere.
    pub(super) fn check_group_home(&self, gid: &B64, home: &Home) -> Result<(), E2eeError> {
        match self.group_home(gid)? {
            Some(known) if known != *home => Err(E2eeError::GroupMismatch),
            _ => Ok(()),
        }
    }

    /// This device wrote in `channel` with a key of `gid`, or read something valid there: the
    /// author checked that the two belong together.
    pub(super) fn channel_used(&self, channel: &str, gid: &B64) -> Result<(), E2eeError> {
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
        Ok(record)
    }
}
