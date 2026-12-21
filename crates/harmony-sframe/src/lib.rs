// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! SFrame media encryption of harmony-voice (spec §6): RFC 9605 with the cipher suite
//! `AES_128_GCM_SHA256_128`, keys from the MLS exporter of the room's media group.
//!
//! The crate is pure: no I/O, no clock (times come in as milliseconds), no MLS. The chat client
//! exports `epoch_secret` from the media group on every epoch and hands it to the media side as a
//! [`KeyUpdate`]; the media side (the desktop's str0m engine, the web client's transform worker
//! through `harmony-sframe-wasm`) keeps a [`MediaCrypto`] per connection and calls
//! [`Sender::encrypt_frame`] on every encoded frame it sends and [`Receiver::decrypt_frame`] on
//! every frame it receives.
//!
//! - Key schedule (§6.2): [`base_key`], [`kid`], [`KeySalt::derive`].
//! - Frames (§6.3): `clear_prefix || SFrame header || ciphertext`, the clear prefix
//!   authenticated as SFrame metadata ([`clear_prefix_len`]).
//! - Epochs (§6.4): the sender switches at once; the receiver keeps past epochs 10 s, at most 3,
//!   and the old group's for 10 s after a scope change. Frames of an epoch it does not have yet
//!   fail with [`Error::FutureEpoch`]; [`FutureBuffer`] holds them up to 500 ms.
//! - Verification (§6.5): the KID's leaf must be the device the host named as the track's source.

mod frame;
mod keys;
mod state;

pub use frame::{Codec, clear_prefix_len, decode_header, decrypt, encode_header, encrypt};
pub use keys::{KeySalt, base_key, kid, split_kid};
pub use state::{FutureBuffer, KeyUpdate, MediaCrypto, MediaMember, Receiver, Sender, TrackSource};

/// SFrame cipher suite `AES_128_GCM_SHA256_128` (RFC 9605 §4.5), the only one of v0.1.
pub const CIPHER_SUITE: u16 = 0x0004;
/// MLS exporter label of a room's epoch secret (§6.7); the context is the channel id.
pub const EXPORTER_LABEL: &str = "harmony-voice.v0 sframe";
/// Length of the exported epoch secret.
pub const EXPORTER_LEN: usize = 32;
/// HKDF info prefix of a sender's base key (§6.7).
pub const SENDER_LABEL: &[u8] = b"harmony-voice.v0 sender";
/// AEAD tag length of the cipher suite.
pub const TAG_LEN: usize = 16;
/// How long a receiver keeps an epoch after it moved past it (§6.4).
pub const PAST_EPOCH_MS: u64 = 10_000;
/// How many past epochs of a group a receiver keeps (chat §4.2.2 `max_past_epochs`).
pub const MAX_PAST_EPOCHS: usize = 3;
/// How many CTR values a receiver remembers per sender key (§6.5): a repeated CTR, or one this
/// far behind the highest seen, is dropped.
pub const REPLAY_WINDOW: u64 = 2048;
/// How long a receiver may hold frames of an epoch it does not have yet (§6.4).
pub const FUTURE_BUFFER_MS: u64 = 500;

/// Why a frame was not encrypted or decrypted. Every error means: drop the frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The frame is too short or its SFrame header is invalid.
    #[error("malformed SFrame")]
    Malformed,
    /// No keys yet (the device waits for its Welcome): send nothing, show "connecting".
    #[error("no media keys yet")]
    NoKey,
    /// The KID names an epoch newer than the receiver's: catch up the group, buffer briefly.
    #[error("frame of a future epoch")]
    FutureEpoch,
    /// The KID names an epoch the receiver no longer (or never) had.
    #[error("frame of an unknown epoch")]
    UnknownEpoch,
    /// The KID's leaf is not the device the host named as the track's source (§6.5).
    #[error("KID leaf is not the track's source")]
    SourceMismatch,
    /// The frame does not authenticate.
    #[error("frame does not authenticate")]
    Auth,
    /// The frame authenticates but its CTR was received before, or is older than the replay
    /// window (§6.6): drop it, not a verification failure.
    #[error("replayed SFrame counter")]
    Replay,
    /// The sender's counter is used up (never in practice; the next epoch resets it).
    #[error("SFrame counter exhausted")]
    CounterExhausted,
}

impl Error {
    /// A short stable code, for the web worker and logs.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::NoKey => "no_key",
            Self::FutureEpoch => "future_epoch",
            Self::UnknownEpoch => "unknown_epoch",
            Self::SourceMismatch => "source_mismatch",
            Self::Auth => "auth_failed",
            Self::Replay => "replay",
            Self::CounterExhausted => "counter_exhausted",
        }
    }
}
