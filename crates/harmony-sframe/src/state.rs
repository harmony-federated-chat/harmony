// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The keys of one connection over time: the sender's current key and counter, the receiver's
//! current and past epochs (§6.4), and the source check (§6.5).

use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::{
    Codec, Error, FUTURE_BUFFER_MS, KeySalt, MAX_PAST_EPOCHS, PAST_EPOCH_MS, REPLAY_WINDOW,
    TAG_LEN, base_key, clear_prefix_len, decode_header, decrypt, encrypt, kid, split_kid,
};

/// A device in the media group's ratchet tree at an epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaMember {
    /// Its MLS leaf index.
    pub leaf: u32,
    /// The device's actor.
    pub fid: String,
    /// The device's session.
    pub session_id: String,
}

/// The keys of one epoch of a room's media group, as the chat client pushes them to the media
/// side on joining and after every epoch change. JSON (web worker): the field names, the secret
/// as lowercase hex.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyUpdate {
    /// The room (voice channel or DM), the exporter context.
    pub channel_id: String,
    /// This device's connection in the room.
    pub connection_id: String,
    /// The media group (base64url group id); changes when the channel's scope changes.
    pub group_id: String,
    /// The group's epoch.
    pub epoch: u64,
    /// `MLS-Exporter("harmony-voice.v0 sframe", channel_id, 32)` at `epoch`.
    #[serde(with = "hex32")]
    pub epoch_secret: [u8; 32],
    /// This device's leaf, `None` while it is not in the roster or must not send (then it sends
    /// nothing).
    pub own_leaf: Option<u32>,
    /// The ratchet tree's devices at `epoch`.
    pub members: Vec<MediaMember>,
}

impl std::fmt::Debug for KeyUpdate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyUpdate")
            .field("channel_id", &self.channel_id)
            .field("connection_id", &self.connection_id)
            .field("group_id", &self.group_id)
            .field("epoch", &self.epoch)
            .field("own_leaf", &self.own_leaf)
            .field("members", &self.members.len())
            .finish_non_exhaustive()
    }
}

mod hex32 {
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(64);
        for b in v {
            let _ = write!(out, "{b:02x}");
        }
        s.serialize_str(&out)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(d)?;
        let bad = || D::Error::custom("expected 64 hex digits");
        if s.len() != 64 || !s.is_ascii() {
            return Err(bad());
        }
        let mut out = [0; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
        }
        Ok(out)
    }
}

/// Who sends a received track, as the host's `rtc.tracks` names it (§4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackSource {
    /// The source's connection (`TrackInfo::source`).
    pub connection_id: String,
    /// The source device's actor.
    pub fid: String,
    /// The source device's session.
    pub session_id: String,
}

/// What a sender key is derived from; a counter belongs to exactly one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SendId {
    group_id: String,
    epoch: u64,
    leaf: u32,
    connection_id: String,
}

struct SendKey {
    id: SendId,
    kid: u64,
    ks: KeySalt,
    ctr: u64,
}

/// The sending half: one key and counter per `base_key`, switched at once on a new epoch.
#[derive(Default)]
pub struct Sender {
    key: Option<SendKey>,
    /// Nothing is sent for now; the key and its counter stay, in case it goes on in the epoch.
    stopped: bool,
    /// The newest epoch sent with, per group and connection: a key is never taken up again
    /// (its counter would start over).
    spent: HashMap<(String, String), u64>,
}

impl Sender {
    /// A sender without keys.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Switches to the keys of `update` (an update older than the current epoch of the same
    /// group is ignored).
    pub fn set_keys(&mut self, update: &KeyUpdate) {
        let Some(leaf) = update.own_leaf else {
            // Not in the roster (any more): send nothing.
            self.stopped = true;
            return;
        };
        let id = SendId {
            group_id: update.group_id.clone(),
            epoch: update.epoch,
            leaf,
            connection_id: update.connection_id.clone(),
        };
        if self.key.as_ref().is_some_and(|k| k.id == id) {
            self.stopped = false;
            return;
        }
        let slot = (id.group_id.clone(), id.connection_id.clone());
        if self.spent.get(&slot).is_some_and(|&e| e >= id.epoch) {
            return;
        }
        self.stopped = false;
        self.spent.insert(slot, id.epoch);
        let k = kid(leaf, id.epoch);
        let base = base_key(&update.epoch_secret, leaf, &id.connection_id);
        self.key = Some(SendKey {
            ks: KeySalt::derive(k, &base),
            kid: k,
            ctr: 0,
            id,
        });
    }

    /// The KID frames are sent with, if any.
    #[must_use]
    pub fn kid(&self) -> Option<u64> {
        let key = self.key.as_ref().filter(|_| !self.stopped);
        key.map(|k| k.kid)
    }

    /// `clear_prefix || SFrame header || ciphertext` of an encoded frame.
    ///
    /// # Errors
    ///
    /// [`Error::NoKey`] before the first key (send nothing), [`Error::CounterExhausted`].
    pub fn encrypt_frame(&mut self, codec: Codec, frame: &[u8]) -> Result<Vec<u8>, Error> {
        let key = self
            .key
            .as_mut()
            .filter(|_| !self.stopped)
            .ok_or(Error::NoKey)?;
        if key.ctr == u64::MAX {
            return Err(Error::CounterExhausted);
        }
        let n = clear_prefix_len(codec, frame);
        if frame.len() < n {
            return Err(Error::Malformed);
        }
        let (prefix, rest) = frame.split_at(n);
        let sframe = encrypt(&key.ks, key.kid, key.ctr, prefix, rest);
        key.ctr += 1;
        let mut out = Vec::with_capacity(prefix.len() + sframe.len());
        out.extend_from_slice(prefix);
        out.extend(sframe);
        Ok(out)
    }
}

/// Words of the replay bitmap.
const WINDOW_WORDS: usize = (REPLAY_WINDOW / 64) as usize;

/// The CTR values received from one sender key: the highest, and a bitmap of the
/// [`REPLAY_WINDOW`] values up to it (bit `i` = `highest - i`, word `i / 64`, bit `i % 64`).
struct ReplayWindow {
    highest: Option<u64>,
    seen: [u64; WINDOW_WORDS],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self {
            highest: None,
            seen: [0; WINDOW_WORDS],
        }
    }
}

impl ReplayWindow {
    /// Whether `ctr` is new and not behind the window.
    fn fresh(&self, ctr: u64) -> bool {
        match self.highest {
            None => true,
            Some(h) if ctr > h => true,
            Some(h) => {
                let back = h - ctr;
                back < REPLAY_WINDOW && self.seen[(back / 64) as usize] & (1 << (back % 64)) == 0
            }
        }
    }

    /// Records `ctr`, which [`Self::fresh`] accepted.
    fn mark(&mut self, ctr: u64) {
        match self.highest {
            Some(h) if ctr <= h => {
                let back = h - ctr;
                self.seen[(back / 64) as usize] |= 1 << (back % 64);
            }
            Some(h) => {
                let shift = ctr - h;
                if shift >= REPLAY_WINDOW {
                    self.seen = [0; WINDOW_WORDS];
                } else {
                    // Shift the whole bitmap towards higher bits by `shift` (< the window), a
                    // word at a time, so no shift is ever 64 or more.
                    let words = (shift / 64) as usize;
                    let bits = shift % 64;
                    for i in (0..WINDOW_WORDS).rev() {
                        let mut v = if i >= words {
                            self.seen[i - words] << bits
                        } else {
                            0
                        };
                        if bits > 0 && i > words {
                            v |= self.seen[i - words - 1] >> (64 - bits);
                        }
                        self.seen[i] = v;
                    }
                }
                self.seen[0] |= 1;
                self.highest = Some(ctr);
            }
            None => {
                self.seen[0] = 1;
                self.highest = Some(ctr);
            }
        }
    }
}

/// One epoch of a group, as a receiver holds it.
struct Held {
    group_id: String,
    epoch: u64,
    secret: [u8; 32],
    members: Vec<MediaMember>,
    /// When the receiver moved past it; `None` for a group's current epoch.
    retired_at: Option<u64>,
    /// Keys derived so far, by sender leaf and connection, with the CTRs received under each
    /// (so the window starts empty with every epoch).
    keys: HashMap<(u32, String), (KeySalt, ReplayWindow)>,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// The receiving half: the current epochs and the kept past ones.
#[derive(Default)]
pub struct Receiver {
    /// The group whose keys are tried first.
    current: Option<String>,
    held: Vec<Held>,
}

impl Receiver {
    /// A receiver without keys.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the epoch of `update`. A newer epoch of the current group retires the current one;
    /// another group becomes current and retires all of the old group's (§6.4).
    pub fn set_keys(&mut self, update: &KeyUpdate, now_ms: u64) {
        self.prune(now_ms);
        let group = &update.group_id;
        if self
            .held
            .iter()
            .any(|h| &h.group_id == group && h.epoch >= update.epoch)
        {
            // Known already, or older than what the group is at.
            return;
        }
        for h in &mut self.held {
            // Moved past: the group's current epoch, or every epoch of the old group.
            if h.retired_at.is_none() {
                h.retired_at = Some(now_ms);
            }
        }
        self.current = Some(group.clone());
        self.held.push(Held {
            group_id: group.clone(),
            epoch: update.epoch,
            secret: update.epoch_secret,
            members: update.members.clone(),
            retired_at: None,
            keys: HashMap::new(),
        });
        // At most MAX_PAST_EPOCHS past epochs per group, the oldest go first.
        self.held.sort_by(|a, b| {
            (
                a.group_id != *group,
                &a.group_id,
                std::cmp::Reverse(a.epoch),
            )
                .cmp(&(
                    b.group_id != *group,
                    &b.group_id,
                    std::cmp::Reverse(b.epoch),
                ))
        });
        let mut past: HashMap<String, usize> = HashMap::new();
        self.held.retain(|h| {
            if h.retired_at.is_none() {
                return true;
            }
            let n = past.entry(h.group_id.clone()).or_default();
            *n += 1;
            *n <= MAX_PAST_EPOCHS
        });
    }

    /// Drops past epochs held longer than [`PAST_EPOCH_MS`].
    fn prune(&mut self, now_ms: u64) {
        self.held.retain(|h| {
            h.retired_at
                .is_none_or(|t| now_ms.saturating_sub(t) <= PAST_EPOCH_MS)
        });
    }

    /// The epochs held, `(group_id, epoch)`, the current group first, newest first.
    #[must_use]
    pub fn epochs(&self, now_ms: u64) -> Vec<(String, u64)> {
        self.held
            .iter()
            .filter(|h| {
                h.retired_at
                    .is_none_or(|t| now_ms.saturating_sub(t) <= PAST_EPOCH_MS)
            })
            .map(|h| (h.group_id.clone(), h.epoch))
            .collect()
    }

    /// Decrypts with the clear prefix `frame[..prefix]`.
    fn decrypt_at(
        &mut self,
        prefix: usize,
        frame: &[u8],
        source: &TrackSource,
    ) -> Result<Vec<u8>, Error> {
        let (clear, sframe) = frame.split_at(prefix);
        let (k, ctr, _) = decode_header(sframe)?;
        let (leaf, low) = split_kid(k).ok_or(Error::Malformed)?;
        let mut err = None;
        // Whether a held epoch of the current group has that low byte (else the frame may be
        // from a newer epoch of it, whatever retired epochs of another group say).
        let current_has = self
            .held
            .iter()
            .any(|h| Some(&h.group_id) == self.current.as_ref() && h.epoch.to_be_bytes()[7] == low);
        // `held` is ordered: the current group first, newest epoch first.
        for h in self
            .held
            .iter_mut()
            .filter(|h| h.epoch.to_be_bytes()[7] == low)
        {
            let named = h.members.iter().any(|m| {
                m.leaf == leaf && m.fid == source.fid && m.session_id == source.session_id
            });
            if !named {
                err.get_or_insert(Error::SourceMismatch);
                continue;
            }
            let secret = &h.secret;
            let (ks, window) = h
                .keys
                .entry((leaf, source.connection_id.clone()))
                .or_insert_with(|| {
                    (
                        KeySalt::derive(k, &base_key(secret, leaf, &source.connection_id)),
                        ReplayWindow::default(),
                    )
                });
            match decrypt(ks, clear, sframe) {
                Ok(plain) => {
                    // Only an authenticated CTR is checked and recorded, so forged frames
                    // cannot fill the window.
                    if !window.fresh(ctr) {
                        return Err(Error::Replay);
                    }
                    window.mark(ctr);
                    let mut out = Vec::with_capacity(clear.len() + plain.len());
                    out.extend_from_slice(clear);
                    out.extend(plain);
                    return Ok(out);
                }
                Err(e) => err = Some(e),
            }
        }
        if let (Some(e), true) = (err, current_has) {
            return Err(e);
        }
        // No epoch of the current group with that low byte: ahead of the current one (by less than half the byte's
        // range) or long gone.
        let current = self
            .held
            .iter()
            .find(|h| h.retired_at.is_none() && Some(&h.group_id) == self.current.as_ref())
            .ok_or(Error::NoKey)?;
        let ahead = low.wrapping_sub(current.epoch.to_be_bytes()[7]);
        if (1..128).contains(&ahead) {
            Err(Error::FutureEpoch)
        } else if let Some(e) = err {
            Err(e)
        } else {
            Err(Error::UnknownEpoch)
        }
    }

    /// The encoded frame of a received SFrame frame of the track `source` sends.
    ///
    /// # Errors
    ///
    /// Every error means the frame is dropped; see [`Error`].
    pub fn decrypt_frame(
        &mut self,
        codec: Codec,
        frame: &[u8],
        source: &TrackSource,
        now_ms: u64,
    ) -> Result<Vec<u8>, Error> {
        self.prune(now_ms);
        if self.held.is_empty() {
            return Err(Error::NoKey);
        }
        let n = clear_prefix_len(codec, frame);
        if frame.len() < n + 1 + TAG_LEN {
            return Err(Error::Malformed);
        }
        self.decrypt_at(n, frame, source)
    }
}

/// Both halves of one connection.
#[derive(Default)]
pub struct MediaCrypto {
    /// Encrypts what this device sends.
    pub sender: Sender,
    /// Decrypts what it receives.
    pub receiver: Receiver,
}

impl MediaCrypto {
    /// No keys yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Gives `update` to both halves.
    pub fn set_keys(&mut self, update: &KeyUpdate, now_ms: u64) {
        self.sender.set_keys(update);
        self.receiver.set_keys(update, now_ms);
    }
}

/// Frames of an epoch the receiver does not have yet, held at most [`crate::FUTURE_BUFFER_MS`].
pub struct FutureBuffer<T> {
    items: VecDeque<(u64, T)>,
}

impl<T> Default for FutureBuffer<T> {
    fn default() -> Self {
        Self {
            items: VecDeque::new(),
        }
    }
}

impl<T> FutureBuffer<T> {
    /// An empty buffer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Holds `item`, received at `now_ms`.
    pub fn push(&mut self, item: T, now_ms: u64) {
        self.items.push_back((now_ms, item));
    }

    /// Takes the items still young enough to try again, oldest first; drops the others.
    pub fn take(&mut self, now_ms: u64) -> Vec<T> {
        self.items
            .drain(..)
            .filter(|(at, _)| now_ms.saturating_sub(*at) <= FUTURE_BUFFER_MS)
            .map(|(_, item)| item)
            .collect()
    }

    /// How many items are held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether nothing is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}
