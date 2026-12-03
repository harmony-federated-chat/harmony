// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Identifiers, time and the base64url encoding of the spec (§1.4).

use std::sync::Mutex;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{Rng, RngCore};

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Milliseconds since the UNIX epoch.
#[must_use]
pub fn now_ms() -> i64 {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    i64::try_from(ms).unwrap_or(i64::MAX)
}

static LAST: Mutex<(u64, u128)> = Mutex::new((0, 0));

/// A ULID, strictly increasing within this process (spec §2.9.1: monotonic per channel).
///
/// # Panics
///
/// Never in practice (a poisoned lock is recovered).
#[must_use]
pub fn ulid() -> String {
    let now = u64::try_from(now_ms()).unwrap_or(0);
    let mut last = LAST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (ts, rand) = if now > last.0 {
        let r: u128 = rand::thread_rng().r#gen::<u128>() & ((1u128 << 80) - 1);
        // Keep headroom so a burst within one millisecond can still increment.
        (now, r >> 8)
    } else {
        let next = last.1 + 1;
        if next >= (1u128 << 80) {
            (last.0 + 1, 0)
        } else {
            (last.0, next)
        }
    };
    *last = (ts, rand);
    let value = (u128::from(ts) << 80) | rand;
    let mut out = [0u8; 26];
    for (i, slot) in out.iter_mut().enumerate() {
        let shift = 5 * (25 - i);
        *slot = CROCKFORD[usize::try_from((value >> shift) & 31).unwrap_or(0)];
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Whether `s` looks like a ULID (26 Crockford characters).
#[must_use]
pub fn is_ulid(s: &str) -> bool {
    s.len() == 26
        && s.bytes()
            .all(|b| CROCKFORD.contains(&b.to_ascii_uppercase()))
}

/// Base64url without padding.
#[must_use]
pub fn b64u(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes base64url without padding.
#[must_use]
pub fn unb64u(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text).ok()
}

/// An invite code: 8 characters of `[A-Za-z0-9]` from the OS CSPRNG (spec §2.7).
#[must_use]
pub fn invite_code() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::rngs::OsRng;
    (0..8)
        .map(|_| {
            // Rejection sampling keeps the distribution uniform.
            loop {
                let byte = (rng.next_u32() & 0xff) as u8;
                if usize::from(byte) < ALPHABET.len() * 4 {
                    break char::from(ALPHABET[usize::from(byte) % ALPHABET.len()]);
                }
            }
        })
        .collect()
}

/// A random lease id.
#[must_use]
pub fn lease_id() -> String {
    ulid()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ulids_are_increasing_and_well_formed() {
        let ids: Vec<String> = (0..2000).map(|_| ulid()).collect();
        assert!(ids.iter().all(|id| is_ulid(id)));
        assert!(ids.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn b64u_roundtrip_has_no_padding() {
        let text = b64u(&[1, 2, 3, 4]);
        assert!(!text.contains('='));
        assert_eq!(unb64u(&text).unwrap(), vec![1, 2, 3, 4]);
        assert!(unb64u("not base64!").is_none());
    }

    #[test]
    fn invite_codes_have_eight_alphanumerics() {
        let code = invite_code();
        assert_eq!(code.len(), 8);
        assert!(code.chars().all(|c| c.is_ascii_alphanumeric()));
    }
}
