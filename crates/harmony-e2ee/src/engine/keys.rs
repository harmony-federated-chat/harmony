// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The history keys of a device (§4.6). Several keys may be held for one channel, group and
//! epoch, because a stored key can be wrong and other members can send false ones:
//!
//! - the key of the *own live group* is right by construction; the only one used to send,
//! - a *proven* key opened a message that passed every check,
//! - a *confirmed* key came from this actor (an old store, the vault, another device),
//! - any other key is a *candidate* from another member.
//!
//! A key from the vault or another device counts only for epochs before the one the own group is
//! in ([`E2eeEngine::is_early`]).
//!
//! Reading tries all of them. No key is removed because another one opened something; only
//! candidates that failed a message make room for new ones.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::{E2eeEngine, GroupRecord, MAX_HISTORY_ENTRIES, hk_key};
use crate::content::{Envelope, open_content};
use crate::history::{HistoryKeyEntry, Key32, KeySource, channel_key};
use crate::storage::Storage;
use crate::wire::{DeviceRef, EpochRef, HistoryRequestBody, KeyEpoch};
use crate::{B64, E2eeError};

/// Candidates kept for one channel and epoch, in all and from one actor.
const MAX_CANDIDATES: usize = 8;
const MAX_CANDIDATES_PER_ACTOR: usize = 2;
/// All keys kept for one channel and epoch.
const MAX_KEYS: usize = 16;
/// Proven keys handed to another member for one epoch.
const MAX_HANDED_ON: usize = 2;
/// The first pause between two requests for a key that failed; it doubles up to the maximum.
const REQUEST_PAUSE_MS: u64 = 60_000;
const MAX_REQUEST_PAUSE_MS: u64 = 3_600_000;
/// Epochs with failed messages, and messages in one of them, that are kept track of.
const MAX_FAILED_EPOCHS: usize = 4096;
const MAX_FAILED_MESSAGES: usize = 1024;

/// Set once the keys of the epochs the groups are in were stored as [`StoredKey::own_live`].
const LIVE_KEYS_STORED: &str = "live-keys-stored";

/// The epoch of the newest own live key of a group: what is older is history, without loading
/// the group.
fn live_epoch_key(gid: &B64) -> String {
    format!("live-epoch/{gid}")
}

#[derive(Serialize, Deserialize, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub(super) struct StoredKey {
    pub entry: HistoryKeyEntry,
    /// From this actor (derived, vault, device sync), or proven.
    pub confirmed: bool,
    pub in_vault: bool,
    pub from: Option<DeviceRef>,
    /// Derived from the own live group (a Welcome, an accepted commit or external join).
    #[serde(default)]
    pub own_live: bool,
    /// Opened a message that passed every check.
    #[serde(default)]
    proven: bool,
    /// No key opened some message of the epoch and this one is not proven: not handed on.
    #[serde(default)]
    suspect: bool,
}

impl StoredKey {
    /// Shared keys were only ever confirmed by a message.
    fn is_proven(&self) -> bool {
        self.own_live || self.proven || (self.confirmed && self.entry.source == KeySource::Shared)
    }

    /// May be given to the actor's own devices and vault.
    pub(super) fn is_trusted(&self) -> bool {
        self.confirmed && !self.suspect
    }

    /// Whether this is a received key for an epoch that only the own group tells the key of, at
    /// the group's epoch `current`. One that opened a message may stay at that epoch: an older
    /// version sent with it.
    fn is_ahead(&self, current: u64) -> bool {
        self.is_received()
            && (self.entry.epoch > current || (self.entry.epoch == current && !self.is_proven()))
    }

    /// Differs from the key the own live group told, and opened nothing.
    pub(super) fn is_worthless(&self) -> bool {
        self.is_received() && self.suspect && !self.is_proven()
    }

    /// From the vault or another device, and not what the own live group says.
    fn is_received(&self) -> bool {
        !self.own_live && matches!(self.entry.source, KeySource::Vault | KeySource::DeviceSync)
    }

    /// The order in which keys are tried and handed on.
    pub(super) fn rank(&self) -> (u8, bool, u64) {
        let class = if self.own_live {
            0
        } else if self.is_proven() {
            1
        } else {
            2 + u8::from(!self.confirmed) + 2 * u8::from(self.suspect)
        };
        (
            class,
            self.entry.source != KeySource::Derived,
            self.entry.added_at,
        )
    }

    /// `CK(channel, g, e)` from this key (§4.6.2).
    fn channel_key(&self, channel: &str) -> Option<Key32> {
        let key = self.entry.key32()?;
        Some(if self.entry.channel_id.is_none() {
            channel_key(&key, channel)
        } else {
            key
        })
    }
}

/// Messages of one channel and epoch that no key opened. Kept in memory only, so that a
/// restart may ask again.
#[derive(Default)]
pub(super) struct FailedKey {
    /// They may be readable with a key this device lacks.
    open: HashSet<[u8; 32]>,
    /// Another device answered with a key they had already failed with.
    settled: HashSet<[u8; 32]>,
    requests: u32,
    last_request: u64,
}

impl FailedKey {
    fn request_due(&self, now: u64) -> bool {
        let pause = match self.requests {
            0 => 0,
            n => (REQUEST_PAUSE_MS << (n - 1).min(16)).min(MAX_REQUEST_PAUSE_MS),
        };
        !self.open.is_empty() && now >= self.last_request.saturating_add(pause)
    }
}

pub(super) type FailedKeys = HashMap<(String, B64, u64), FailedKey>;

/// What a message that no held key opens means.
pub(super) enum Unopened {
    /// The own live group's key was among them, or another device has no other key either.
    Bad,
    /// Another device may have the right key.
    Pending,
}

fn message_digest(env: &Envelope) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(env.nonce.as_slice());
    h.update(env.ciphertext.as_slice());
    h.finalize().into()
}

fn failed_key(channel: &str, gid: &B64, epoch: u64) -> (String, B64, u64) {
    (channel.to_owned(), gid.clone(), epoch)
}

/// Marks an epoch whose channel key was asked for: only those are taken from other members.
fn asked_key(gid: &B64, epoch: u64, channel: &str) -> String {
    format!("hk-asked/{gid}/{epoch:020}/{channel}")
}

/// Channel ids name storage records, so only their real alphabet is let in.
fn is_channel_id(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

impl<S: Storage> E2eeEngine<S> {
    /// The records of one scope key (`None`) or channel key, with their storage keys.
    fn slot(
        &self,
        gid: &B64,
        epoch: u64,
        channel: Option<&str>,
    ) -> Result<Vec<(String, StoredKey)>, E2eeError> {
        let mut out = Vec::new();
        for (k, raw) in self.storage.scan(&hk_key(gid, epoch, channel))? {
            let s: StoredKey = serde_json::from_slice(&raw)?;
            if s.entry.channel_id.as_deref() == channel && s.entry.key32().is_some() {
                out.push((k, s));
            }
        }
        Ok(out)
    }

    /// Whether a received key is for the epoch the device's group is in, or a later one (§4.6.3).
    /// Such a key is kept but not used: a stolen device could send keys for epochs to come. The
    /// group tells the key when it gets there; if it goes past the epoch without that, as after a
    /// resync, the received key is history like any other.
    fn is_early(&self, s: &StoredKey) -> Result<bool, E2eeError> {
        if !s.is_received() {
            return Ok(false);
        }
        let gid = &s.entry.group_id;
        if let Some(raw) = self.storage.get(&live_epoch_key(gid))?
            && s.entry.epoch < serde_json::from_slice::<u64>(&raw)?
        {
            return Ok(false);
        }
        Ok(self.group_epoch(gid).is_some_and(|e| s.is_ahead(e)))
    }

    /// Takes the keys out that are not used yet ([`Self::is_early`]).
    pub(super) fn drop_early(&self, keys: &mut Vec<(String, StoredKey)>) -> Result<(), E2eeError> {
        let mut epochs: HashMap<B64, Option<u64>> = HashMap::new();
        for (_, s) in keys.iter().filter(|(_, s)| s.is_received()) {
            if !epochs.contains_key(&s.entry.group_id) {
                epochs.insert(
                    s.entry.group_id.clone(),
                    self.group_epoch(&s.entry.group_id),
                );
            }
        }
        keys.retain(|(_, s)| {
            !(epochs.get(&s.entry.group_id).copied().flatten()).is_some_and(|e| s.is_ahead(e))
        });
        Ok(())
    }

    /// Every key held for a channel and epoch that may be used, the most trusted first.
    pub(super) fn held_keys(
        &self,
        channel: &str,
        gid: &B64,
        epoch: u64,
    ) -> Result<Vec<(String, StoredKey)>, E2eeError> {
        let mut out = Vec::new();
        for scope in [None, Some(channel)] {
            for (k, s) in self.slot(gid, epoch, scope)? {
                if !self.is_early(&s)? {
                    out.push((k, s));
                }
            }
        }
        out.sort_by_key(|(_, s)| s.rank());
        Ok(out)
    }

    fn put_key(&self, k: &str, s: &StoredKey) -> Result<(), E2eeError> {
        self.storage.put(k, &serde_json::to_vec(s)?)?;
        Ok(())
    }

    /// Stores a key beside the ones that are there.
    fn add_key(&self, s: &StoredKey) -> Result<(), E2eeError> {
        let mut k = hk_key(
            &s.entry.group_id,
            s.entry.epoch,
            s.entry.channel_id.as_deref(),
        );
        if self.storage.get(&k)?.is_some() {
            let digest = Sha256::digest(s.entry.key.as_slice());
            k = format!("{k}#{}", B64::encode(&digest[..12]));
        }
        self.put_key(&k, s)
    }

    /// Stores `SK(g, e)` exported from the own live group. Other keys of the epoch stay (this
    /// device may have sent with one), but are in doubt unless proven.
    pub(super) fn store_live_key(
        &self,
        entry: &HistoryKeyEntry,
        own_live: bool,
    ) -> Result<(), E2eeError> {
        if own_live {
            self.storage.put(
                &live_epoch_key(&entry.group_id),
                &serde_json::to_vec(&entry.epoch)?,
            )?;
        }
        let scope = self.slot(&entry.group_id, entry.epoch, None)?;
        if scope.iter().any(|(_, s)| s.own_live) {
            return Ok(());
        }
        let prefix = format!("hk/{}/{:020}/", entry.group_id, entry.epoch);
        let mut known = false;
        for (k, raw) in self.storage.scan(&prefix)? {
            let mut s: StoredKey = serde_json::from_slice(&raw)?;
            if s.entry.channel_id.is_none() && s.entry.key == entry.key {
                known = true;
                s.own_live = own_live;
                s.entry.source = KeySource::Derived;
                s.confirmed = true;
                s.suspect = false;
            } else if own_live && !s.is_proven() {
                s.suspect = true;
            } else {
                continue;
            }
            self.put_key(&k, &s)?;
        }
        if !known {
            self.add_key(&StoredKey {
                entry: entry.clone(),
                confirmed: true,
                in_vault: false,
                from: None,
                own_live,
                proven: false,
                suspect: false,
            })?;
        }
        let asked = format!("hk-asked/{}/{:020}/", entry.group_id, entry.epoch);
        for (k, _) in self.storage.scan(&asked)? {
            self.storage.delete(&k)?;
        }
        Ok(())
    }

    /// Stores the key of the epoch a group is in, taken from the live group, if this device is
    /// a member whose join is not in doubt. Whether that added a key.
    ///
    /// This is for groups from before an update: the released version saved a join before it
    /// posted it, without a mark, so the group may be one the host never took. The key is
    /// trusted, but not as the own live group's, so that others can still correct it.
    pub(super) fn ensure_live_key(&self, gid: &B64, epoch: u64) -> Result<bool, E2eeError> {
        if self.storage.get(&super::group_key(gid))?.is_none() || self.record(gid)?.unconfirmed_join
        {
            return Ok(false);
        }
        match self.load_group(gid)? {
            Some(g) if g.is_active() && g.epoch().as_u64() == epoch => {
                let usable = || -> Result<usize, E2eeError> {
                    let held = self.slot(gid, epoch, None)?;
                    Ok(held.iter().filter(|(_, s)| !s.is_ahead(epoch)).count())
                };
                let before = usable()?;
                self.store_group_key(&g, false)?;
                Ok(usable()? > before)
            }
            _ => Ok(false),
        }
    }

    /// Once after an update from a version that did not tell the own live group's keys from
    /// others: stores those of the current epochs.
    pub(super) fn store_live_keys_once(&self) -> Result<(), E2eeError> {
        if self.storage.get(LIVE_KEYS_STORED)?.is_some() {
            return Ok(());
        }
        for (_, raw) in self.storage.scan("group/")? {
            if let Ok(r) = serde_json::from_slice::<GroupRecord>(&raw)
                && let Some(epoch) = self.group_epoch(&r.group_id)
            {
                // A group that does not load is dealt with where it is used.
                let _ = self.ensure_live_key(&r.group_id, epoch);
            }
        }
        self.storage.put(LIVE_KEYS_STORED, b"1")?;
        Ok(())
    }

    /// Stores a key from this actor's vault or another device of theirs. One that differs from
    /// what is held is kept too: messages decide. But where the own live group told the key, that
    /// one is right, and another is in doubt. `false` if there is no room for it.
    pub(super) fn store_own_key(
        &self,
        entry: HistoryKeyEntry,
        from: Option<DeviceRef>,
    ) -> Result<bool, E2eeError> {
        let in_vault = entry.source == KeySource::Vault;
        let held = self.slot(&entry.group_id, entry.epoch, entry.channel_id.as_deref())?;
        if let Some((k, mut s)) = held.iter().find(|(_, s)| s.entry.key == entry.key).cloned() {
            if !s.confirmed || (in_vault && !s.in_vault) {
                s.confirmed = true;
                s.in_vault |= in_vault;
                self.put_key(&k, &s)?;
            }
            return Ok(true);
        }
        if held.len() >= MAX_KEYS {
            return Ok(false);
        }
        let scope = self.slot(&entry.group_id, entry.epoch, None)?;
        let suspect = scope.iter().any(|(_, s)| {
            let own = match &entry.channel_id {
                Some(channel) => s.channel_key(channel),
                None => s.entry.key32(),
            };
            s.own_live && own.is_some_and(|k| k.as_slice() != entry.key.as_slice())
        });
        self.add_key(&StoredKey {
            entry,
            confirmed: true,
            in_vault,
            from,
            own_live: false,
            proven: false,
            suspect,
        })?;
        Ok(true)
    }

    /// Takes a channel key from another member. Whether it is held now.
    ///
    /// Only keys that were asked for are taken, at most two from one actor and eight in all for
    /// a channel and epoch; when that is used up, a new one takes the place of one that has
    /// already failed a message. So a member can neither fill the store nor displace a key
    /// nobody has tried yet.
    pub(super) fn store_candidate(
        &mut self,
        entry: HistoryKeyEntry,
        from: &DeviceRef,
    ) -> Result<bool, E2eeError> {
        let Some(channel) = entry.channel_id.clone().filter(|c| is_channel_id(c)) else {
            return Ok(false);
        };
        let Some(key) = entry.key32() else {
            return Ok(false);
        };
        let held = self.held_keys(&channel, &entry.group_id, entry.epoch)?;
        if let Some((k, s)) = held
            .iter()
            .find(|(_, s)| s.channel_key(&channel).is_some_and(|c| *c == *key))
        {
            // A confirmed key again: what failed with it is not worth asking for. A candidate
            // again tells nothing, so the requests go on with their pauses.
            if s.confirmed {
                if s.suspect {
                    let mut s = s.clone();
                    s.suspect = false;
                    self.put_key(k, &s)?;
                }
                if let Some(f) =
                    self.failed_keys
                        .get_mut(&failed_key(&channel, &entry.group_id, entry.epoch))
                {
                    let open = std::mem::take(&mut f.open);
                    f.settled.extend(open);
                }
            }
            return Ok(true);
        }
        let asked = asked_key(&entry.group_id, entry.epoch, &channel);
        if held.iter().any(|(_, s)| s.own_live) || self.storage.get(&asked)?.is_none() {
            return Ok(false);
        }
        let candidates: Vec<_> = held.iter().filter(|(_, s)| !s.confirmed).collect();
        let same_actor: Vec<_> = candidates
            .iter()
            .filter(|(_, s)| s.from.as_ref().is_some_and(|f| f.fid == from.fid))
            .copied()
            .collect();
        let crowd = if same_actor.len() >= MAX_CANDIDATES_PER_ACTOR {
            Some(same_actor)
        } else if candidates.len() >= MAX_CANDIDATES || held.len() >= MAX_KEYS {
            Some(candidates)
        } else {
            None
        };
        if let Some(crowd) = crowd {
            let Some((k, _)) = crowd
                .iter()
                .filter(|(_, s)| s.suspect)
                .min_by_key(|(_, s)| s.entry.added_at)
            else {
                return Ok(false);
            };
            self.storage.delete(k)?;
        }
        self.add_key(&StoredKey {
            entry,
            confirmed: false,
            in_vault: false,
            from: Some(from.clone()),
            own_live: false,
            proven: false,
            suspect: false,
        })?;
        Ok(true)
    }

    /// The channel key of a held record.
    pub(super) fn open_with(env: &Envelope, key: &StoredKey) -> Option<Key32> {
        key.channel_key(&env.channel_id)
    }

    /// `key` opened `env`, and the message passed every check.
    pub(super) fn key_proven(
        &mut self,
        env: &Envelope,
        k: &str,
        key: &StoredKey,
    ) -> Result<(), E2eeError> {
        if !key.own_live && (!key.proven || !key.confirmed || key.suspect) {
            let mut s = key.clone();
            s.proven = true;
            s.confirmed = true;
            s.suspect = false;
            self.put_key(k, &s)?;
            self.key_newly_proven = true;
            self.storage
                .delete(&asked_key(&env.group_id, env.epoch, &env.channel_id))?;
        }
        if let Some(f) =
            self.failed_keys
                .get_mut(&failed_key(&env.channel_id, &env.group_id, env.epoch))
        {
            f.open.remove(&message_digest(env));
        }
        Ok(())
    }

    /// None of the `held` keys (at least one) opened `env`.
    pub(super) fn keys_failed(
        &mut self,
        env: &Envelope,
        held: &[(String, StoredKey)],
    ) -> Result<Unopened, E2eeError> {
        if held.iter().any(|(_, s)| s.own_live) {
            return Ok(Unopened::Bad);
        }
        let slot = failed_key(&env.channel_id, &env.group_id, env.epoch);
        let digest = message_digest(env);
        if self
            .failed_keys
            .get(&slot)
            .is_some_and(|f| f.settled.contains(&digest))
        {
            // With candidates only, the right key may still come from somebody else.
            return Ok(if held.iter().any(|(_, s)| s.is_trusted()) {
                Unopened::Bad
            } else {
                Unopened::Pending
            });
        }
        for (k, s) in held {
            if !s.is_proven() && !s.suspect {
                let mut s = s.clone();
                s.suspect = true;
                self.put_key(k, &s)?;
            }
        }
        if self.failed_keys.len() >= MAX_FAILED_EPOCHS
            && !self.failed_keys.contains_key(&slot)
            && let Some(old) = self.failed_keys.keys().next().cloned()
        {
            self.failed_keys.remove(&old);
        }
        let f = self.failed_keys.entry(slot).or_default();
        if f.open.len() + f.settled.len() < MAX_FAILED_MESSAGES || f.open.is_empty() {
            f.open.insert(digest);
        }
        Ok(Unopened::Pending)
    }

    /// The channel key of `(channel, group, epoch)`, if this device has one that no message
    /// failed with.
    #[must_use]
    pub fn history_key(&self, channel: &str, gid: &B64, epoch: u64) -> Option<[u8; 32]> {
        self.held_keys(channel, gid, epoch)
            .ok()?
            .iter()
            .find(|(_, s)| s.is_proven() || !s.suspect)
            .and_then(|(_, s)| s.channel_key(channel))
            .map(|k| *k)
    }

    /// The key that opens `env`, else the best one held for it.
    pub(super) fn key_of(&self, env: &Envelope) -> Option<Key32> {
        self.held_keys(&env.channel_id, &env.group_id, env.epoch)
            .ok()?
            .iter()
            .filter_map(|(_, s)| s.channel_key(&env.channel_id))
            .find(|k| open_content(env, k).is_ok())
            .or_else(|| {
                self.history_key(&env.channel_id, &env.group_id, env.epoch)
                    .map(Key32::new)
            })
    }

    /// The channel keys to hand to another member who asks for an epoch: the own live group's,
    /// else proven ones, else the only one held if nothing speaks against it.
    pub(super) fn keys_to_hand_on(
        &self,
        channel: &str,
        gid: &B64,
        epoch: u64,
    ) -> Result<Vec<Key32>, E2eeError> {
        let held = self.held_keys(channel, gid, epoch)?;
        let take = |f: &dyn Fn(&StoredKey) -> bool, n: usize| -> Vec<Key32> {
            held.iter()
                .filter(|(_, s)| f(s))
                .filter_map(|(_, s)| s.channel_key(channel))
                .take(n)
                .collect()
        };
        let live = take(&|s| s.own_live, 1);
        if !live.is_empty() {
            return Ok(live);
        }
        let proven = take(&StoredKey::is_proven, MAX_HANDED_ON);
        if !proven.is_empty() {
            return Ok(proven);
        }
        let mut rest = take(&StoredKey::is_trusted, 2);
        if rest.len() > 1 {
            rest.clear();
        }
        Ok(rest)
    }

    /// The `POST /history/requests` body for the key epochs of a channel
    /// (`GET /channels/{cid}/key-epochs`) that this device lacks, newest
    /// first as listed, at most 1000 (§4.6.4). `None` if nothing is missing.
    ///
    /// An epoch whose keys all failed some message is included too, with growing pauses (a
    /// minute to an hour). The epochs in the body count as asked for: call
    /// [`Self::history_request_failed`] if the request does not reach the host.
    pub fn missing_history(
        &mut self,
        channel_id: &str,
        epochs: &[KeyEpoch],
    ) -> Option<HistoryRequestBody> {
        let now = self.now_ms();
        let mut entries = Vec::new();
        for e in epochs {
            if entries.len() >= MAX_HISTORY_ENTRIES {
                break;
            }
            let held = self
                .held_keys(channel_id, &e.group_id, e.epoch)
                .unwrap_or_default();
            if !held.is_empty() {
                let slot = failed_key(channel_id, &e.group_id, e.epoch);
                let Some(f) = self.failed_keys.get_mut(&slot) else {
                    continue;
                };
                if held.iter().any(|(_, s)| s.own_live) || !f.request_due(now) {
                    continue;
                }
                f.requests += 1;
                f.last_request = now;
            }
            // Without the mark the answer would be refused, so there is no use in asking.
            if self
                .storage
                .put(&asked_key(&e.group_id, e.epoch, channel_id), b"1")
                .is_ok()
            {
                entries.push(EpochRef {
                    group_id: e.group_id.clone(),
                    epoch: e.epoch,
                });
            }
        }
        (!entries.is_empty()).then(|| HistoryRequestBody {
            channel_id: channel_id.to_owned(),
            entries,
        })
    }

    /// The request with the body of [`Self::missing_history`] did not reach the host: it does
    /// not count.
    pub fn history_request_failed(&mut self, body: &HistoryRequestBody) {
        for e in &body.entries {
            let slot = failed_key(&body.channel_id, &e.group_id, e.epoch);
            if let Some(f) = self.failed_keys.get_mut(&slot) {
                f.requests = f.requests.saturating_sub(1);
                f.last_request = 0;
            }
        }
    }
}
