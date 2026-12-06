// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! What binds an approval (§4.2.7) to the device the user means, past anything the home server
//! says. The server labels each sign-in (how, approved from which session), but a server that
//! makes a session of its own can label it the same way, so the labels only inform.
//!
//! - **Link proof.** The device that makes a new-device link puts a random secret in the link's
//!   fragment, which browsers do not send and servers never see. The new device, given the link,
//!   proves it holds the secret with a MAC over its own identity key; the approving device checks
//!   the MAC against the key it then approves.
//! - **Comparison code.** Otherwise both devices show a six-digit code the user compares. The
//!   code comes from the new device's identity key and a nonce of each device; the new device
//!   commits to its nonce before it learns the approver's, so neither side, and no server in
//!   between, can choose nonces that make two different keys show the same code.

use harmony_core::keys::VerifyingKey;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::approval::encode_key;

/// Bytes of a link secret and of a nonce.
pub const SECRET_LEN: usize = 32;

/// Comparison rounds a new device answers before it stops (a server cannot try codes until one
/// matches).
pub const MAX_ROUNDS: u8 = 3;

const LINK_LABEL: &[u8] = b"harmony-chat.v0 pairing link";
const COMMIT_LABEL: &[u8] = b"harmony-chat.v0 pairing commit";
const CODE_LABEL: &[u8] = b"harmony-chat.v0 pairing code";

/// Each field with its length first, so that no two inputs encode alike.
fn fields(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(&u32::try_from(p.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(p);
    }
    out
}

fn bound(fid: &str, session_id: &str, key: &VerifyingKey) -> Vec<u8> {
    fields(&[
        fid.as_bytes(),
        session_id.as_bytes(),
        encode_key(key).as_slice(),
    ])
}

fn mac(secret: &[u8]) -> Hmac<Sha256> {
    <Hmac<Sha256> as Mac>::new_from_slice(secret).unwrap_or_else(|_| unreachable!())
}

/// The new device's proof that it was given the link with `secret`: a MAC over the actor, its
/// session and its identity key.
#[must_use]
pub fn link_proof(
    secret: &[u8; SECRET_LEN],
    fid: &str,
    session_id: &str,
    key: &VerifyingKey,
) -> [u8; 32] {
    let mut m = mac(secret);
    m.update(LINK_LABEL);
    m.update(&bound(fid, session_id, key));
    m.finalize().into_bytes().into()
}

/// Whether `proof` is [`link_proof`] for this secret, session and key (constant time).
#[must_use]
pub fn check_link_proof(
    secret: &[u8; SECRET_LEN],
    fid: &str,
    session_id: &str,
    key: &VerifyingKey,
    proof: &[u8],
) -> bool {
    let mut m = mac(secret);
    m.update(LINK_LABEL);
    m.update(&bound(fid, session_id, key));
    m.verify_slice(proof).is_ok()
}

/// The new device's commitment to its nonce, published before it learns the approver's.
#[must_use]
pub fn commit(nonce: &[u8; SECRET_LEN]) -> [u8; 32] {
    Sha256::new()
        .chain_update(COMMIT_LABEL)
        .chain_update(nonce)
        .finalize()
        .into()
}

/// The six-digit code both devices show for the new device's session and key.
#[must_use]
pub fn verification_code(
    fid: &str,
    session_id: &str,
    key: &VerifyingKey,
    device_nonce: &[u8; SECRET_LEN],
    approver_nonce: &[u8; SECRET_LEN],
) -> String {
    let digest = Sha256::new()
        .chain_update(CODE_LABEL)
        .chain_update(bound(fid, session_id, key))
        .chain_update(fields(&[device_nonce, approver_nonce]))
        .finalize();
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    format!("{:06}", u64::from_be_bytes(first) % 1_000_000)
}

#[cfg(test)]
mod tests {
    use harmony_core::keys::SigningKey;

    use super::*;

    const FID: &str = "alice@a.test";

    fn key(n: u8) -> VerifyingKey {
        SigningKey::from_test_seed([n; 32]).verifying_key()
    }

    #[test]
    fn a_link_proof_holds_only_for_its_secret_session_and_key() {
        let secret = [7; SECRET_LEN];
        let proof = link_proof(&secret, FID, "s1", &key(1));
        assert!(check_link_proof(&secret, FID, "s1", &key(1), &proof));
        assert!(!check_link_proof(
            &[8; SECRET_LEN],
            FID,
            "s1",
            &key(1),
            &proof
        ));
        assert!(!check_link_proof(&secret, FID, "s2", &key(1), &proof));
        assert!(!check_link_proof(&secret, FID, "s1", &key(2), &proof));
        assert!(!check_link_proof(
            &secret,
            "bob@a.test",
            "s1",
            &key(1),
            &proof
        ));
        assert!(!check_link_proof(&secret, FID, "s1", &key(1), &proof[..31]));
    }

    #[test]
    fn the_code_is_six_digits_and_the_same_on_both_sides() {
        let (n, a) = ([1; SECRET_LEN], [2; SECRET_LEN]);
        let code = verification_code(FID, "s1", &key(1), &n, &a);
        assert_eq!(code.len(), 6);
        assert!(code.bytes().all(|b| b.is_ascii_digit()), "{code}");
        assert_eq!(code, verification_code(FID, "s1", &key(1), &n, &a));
    }

    #[test]
    fn another_key_session_or_nonce_gives_another_code() {
        let (n, a) = ([1; SECRET_LEN], [2; SECRET_LEN]);
        let code = verification_code(FID, "s1", &key(1), &n, &a);
        assert_ne!(code, verification_code(FID, "s1", &key(2), &n, &a));
        assert_ne!(code, verification_code(FID, "s2", &key(1), &n, &a));
        assert_ne!(
            code,
            verification_code(FID, "s1", &key(1), &[3; SECRET_LEN], &a)
        );
        assert_ne!(
            code,
            verification_code(FID, "s1", &key(1), &n, &[3; SECRET_LEN])
        );
    }

    #[test]
    fn a_commitment_binds_the_nonce() {
        assert_eq!(commit(&[1; SECRET_LEN]), commit(&[1; SECRET_LEN]));
        assert_ne!(commit(&[1; SECRET_LEN]), commit(&[2; SECRET_LEN]));
    }
}
