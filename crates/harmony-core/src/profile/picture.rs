// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Picture references with a hash (chat spec §2.11.8): `<image id>.<hash>`, where the hash is the
//! first 27 bytes of the SHA-256 of the image as it is served, in base64url. A reader without
//! this takes the whole for an image ID, and the server answers it like the ID.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};

/// Bytes of the SHA-256 that are kept: with an ID of 26 characters the reference is 63 long, and
/// so fits where an image ID does.
const HASH_BYTES: usize = 27;
/// Their length in base64url.
const HASH_LEN: usize = 36;

/// What the bytes of a picture say about its reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// They are the ones the reference was made for.
    Matches,
    /// The reference has no hash, so nothing can be said.
    NoHash,
    /// They are others: the picture must not be shown.
    Differs,
}

fn hash(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(&Sha256::digest(bytes)[..HASH_BYTES])
}

/// The reference to the image `id` with these `bytes`, as the server serves them.
#[must_use]
pub fn pin(id: &str, bytes: &[u8]) -> String {
    format!("{}.{}", self::id(id), hash(bytes))
}

/// The image ID of a reference, with or without a hash.
#[must_use]
pub fn id(reference: &str) -> &str {
    reference.split_once('.').map_or(reference, |(id, _)| id)
}

/// Whether the reference has a (well-formed) hash.
#[must_use]
pub fn is_pinned(reference: &str) -> bool {
    reference.split_once('.').is_some_and(|(id, hash)| {
        !id.is_empty()
            && hash.len() == HASH_LEN
            && URL_SAFE_NO_PAD
                .decode(hash)
                .is_ok_and(|bytes| bytes.len() == HASH_BYTES)
    })
}

/// Compares the bytes that were served for a reference with its hash.
#[must_use]
pub fn check(reference: &str, bytes: &[u8]) -> Check {
    match reference.split_once('.') {
        None => Check::NoHash,
        Some((_, wanted)) if wanted == hash(bytes) => Check::Matches,
        Some(_) => Check::Differs,
    }
}
