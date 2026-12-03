// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! PKCE (RFC 7636) with the `S256` method, the only one polyproto allows
//! (core §6.7: `plain` MUST NOT be used). Pure functions, no randomness: the
//! caller generates the verifier from its own random source.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};

/// The only code challenge method.
pub const METHOD_S256: &str = "S256";

/// Minimum and maximum length of a code verifier (RFC 7636 §4.1).
pub const VERIFIER_LEN: std::ops::RangeInclusive<usize> = 43..=128;

/// Length of an S256 challenge: unpadded base64url of a SHA-256 digest.
pub const CHALLENGE_LEN: usize = 43;

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// Whether `verifier` has the shape RFC 7636 §4.1 requires.
#[must_use]
pub fn is_valid_verifier(verifier: &str) -> bool {
    VERIFIER_LEN.contains(&verifier.len()) && verifier.bytes().all(is_unreserved)
}

/// Whether `challenge` looks like an S256 challenge.
#[must_use]
pub fn is_valid_challenge(challenge: &str) -> bool {
    challenge.len() == CHALLENGE_LEN
        && challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Derives the S256 challenge: `BASE64URL(SHA256(verifier))`.
#[must_use]
pub fn challenge_s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Builds a verifier from at least 32 random bytes (43 characters for 32).
///
/// # Panics
///
/// Panics if fewer than 32 bytes are given, which would weaken the verifier.
#[must_use]
pub fn verifier_from_random(random: &[u8]) -> String {
    assert!(random.len() >= 32, "a PKCE verifier needs 32 random bytes");
    URL_SAFE_NO_PAD.encode(&random[..random.len().min(96)])
}

/// Checks a verifier against a stored challenge, comparing in constant time.
#[must_use]
pub fn verify(verifier: &str, challenge: &str) -> bool {
    if !is_valid_verifier(verifier) {
        return false;
    }
    let expected = challenge_s256(verifier);
    let (a, b) = (expected.as_bytes(), challenge.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7636 appendix B.
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    #[test]
    fn rfc_vector() {
        assert_eq!(challenge_s256(VERIFIER), CHALLENGE);
        assert!(verify(VERIFIER, CHALLENGE));
    }

    #[test]
    fn wrong_verifier_fails() {
        assert!(!verify("a".repeat(43).as_str(), CHALLENGE));
        assert!(!verify(VERIFIER, &challenge_s256("b".repeat(43).as_str())));
    }

    #[test]
    fn verifier_shape() {
        assert!(is_valid_verifier(VERIFIER));
        assert!(!is_valid_verifier(&"a".repeat(42)));
        assert!(!is_valid_verifier(&"a".repeat(129)));
        assert!(is_valid_verifier(&"a".repeat(128)));
        assert!(!is_valid_verifier(&format!("{}!", "a".repeat(43))));
        assert!(!verify(&"a".repeat(42), &challenge_s256(&"a".repeat(42))));
    }

    #[test]
    fn challenge_shape() {
        assert!(is_valid_challenge(CHALLENGE));
        assert!(!is_valid_challenge("short"));
        assert!(!is_valid_challenge(&format!("{CHALLENGE}=")));
        assert!(!is_valid_challenge(&"+".repeat(43)));
    }

    #[test]
    fn generated_verifier_is_valid() {
        let verifier = verifier_from_random(&[7; 32]);
        assert_eq!(verifier.len(), 43);
        assert!(is_valid_verifier(&verifier));
    }

    #[test]
    #[should_panic(expected = "32 random bytes")]
    fn short_random_input_panics() {
        let _ = verifier_from_random(&[0; 31]);
    }
}
