// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! ML-DSA-87 (FIPS 204, NIST security level 5, CNSA 2.0) on libcrux.
//!
//! This is the only place that touches the ML-DSA implementation, so the
//! parameter set is changed here: the `use` below and the lengths follow it.

use libcrux_ml_dsa::ml_dsa_87 as ml;
use zeroize::Zeroizing;

/// Length of an ML-DSA-87 public key.
pub const PUBLIC_KEY_LEN: usize = 2592;
/// Length of an ML-DSA-87 signature.
pub const SIGNATURE_LEN: usize = 4627;
/// Length of the seed an ML-DSA-87 key pair is made from.
pub const SEED_LEN: usize = 32;
/// FIPS 204 context string of every Harmony signature (domain separation from other uses of
/// the same key).
const CONTEXT: &[u8] = b"harmony-hybrid-sig-v1";

/// The signing half, with the seed it came from.
#[derive(Clone)]
pub struct Signer {
    seed: Zeroizing<[u8; SEED_LEN]>,
    // Boxed: keys are held across `await` points and moved around a lot.
    key: Box<ml::MLDSA87SigningKey>,
    public: Box<[u8; PUBLIC_KEY_LEN]>,
}

impl Signer {
    pub fn from_seed(seed: [u8; SEED_LEN]) -> Self {
        let pair = ml::generate_key_pair(seed);
        Self {
            seed: Zeroizing::new(seed),
            public: Box::new(*pair.verification_key.as_ref()),
            key: Box::new(pair.signing_key),
        }
    }

    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    pub fn public(&self) -> [u8; PUBLIC_KEY_LEN] {
        *self.public
    }

    /// Signs deterministically (FIPS 204 allows an all-zero `rnd`), like Ed25519.
    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        let sig = ml::sign(&self.key, message, CONTEXT, [0; 32])
            .expect("signing with a valid key and a short context cannot fail");
        *sig.as_ref()
    }
}

/// Verifies `signature` over `message` against the raw public key.
pub fn verify(
    public: &[u8; PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> bool {
    let key = ml::MLDSA87VerificationKey::new(*public);
    let sig = ml::MLDSA87Signature::new(*signature);
    ml::verify(&key, message, CONTEXT, &sig).is_ok()
}
