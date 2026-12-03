// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Client-generated ULIDs (vault ids, record ids, §4.9.1).

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Builds a ULID from a millisecond timestamp and 10 random bytes.
#[must_use]
pub fn ulid(ms: u64, random: [u8; 10]) -> String {
    // 48-bit timestamp followed by 80 random bits = 128 bits, encoded as 26
    // Crockford base32 characters (the first carries only 3 bits).
    let mut value: u128 = u128::from(ms & 0xFFFF_FFFF_FFFF) << 80;
    for (i, b) in random.iter().enumerate() {
        value |= u128::from(*b) << (8 * (9 - i));
    }
    let mut out = [0u8; 26];
    for c in out.iter_mut().rev() {
        *c = ALPHABET[usize::try_from(value & 0x1f).unwrap_or(0)];
        value >>= 5;
    }
    String::from_utf8(out.to_vec()).unwrap_or_default()
}

/// Whether `s` looks like a ULID (26 Crockford base32 characters).
#[must_use]
pub fn is_ulid(s: &str) -> bool {
    s.len() == 26 && s.bytes().all(|b| ALPHABET.contains(&b)) && s.as_bytes()[0] <= b'7'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vector() {
        // Timestamp 0 and zero randomness is all zeros.
        assert_eq!(ulid(0, [0; 10]), "00000000000000000000000000");
        // Max values.
        assert_eq!(
            ulid(0xFFFF_FFFF_FFFF, [0xff; 10]),
            "7ZZZZZZZZZZZZZZZZZZZZZZZZZ"
        );
        // Timestamps sort lexicographically.
        assert!(ulid(1_764_720_000_000, [9; 10]) < ulid(1_764_720_000_001, [0; 10]));
        assert!(is_ulid(&ulid(1_764_720_000_000, [1; 10])));
    }
}
