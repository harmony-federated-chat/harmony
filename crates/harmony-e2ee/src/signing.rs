// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Signatures over canonical JSON with a session's identity key (core §4.5,
//! §9.4).
//!
//! TODO(m1c-signing): harmony-core is gaining a message signing module on the
//! `m1c-signing` branch. Once it lands, replace these helpers with it. Until
//! then this is the minimal local version: Ed25519 over the JCS bytes.

use harmony_core::canonical_json;
use harmony_core::certs::Serial;
use harmony_core::keys::{Signature, SigningKey, VerifyingKey};
use serde::Serialize;

use crate::E2eeError;

/// Signs the JCS form of `value` (core §4.5).
///
/// # Errors
///
/// [`E2eeError::Malformed`] if `value` cannot be canonicalised.
pub fn sign_jcs<T: Serialize>(key: &SigningKey, value: &T) -> Result<Vec<u8>, E2eeError> {
    let bytes = canonical_json::to_vec(value)?;
    Ok(key.sign(&bytes).to_bytes())
}

/// Verifies a hybrid (Ed25519 + ML-DSA) signature over the JCS form of `value`.
///
/// # Errors
///
/// [`E2eeError::Verification`] if the signature is malformed or invalid.
pub fn verify_jcs<T: Serialize>(
    key: &VerifyingKey,
    value: &T,
    signature: &[u8],
) -> Result<(), E2eeError> {
    let bytes = canonical_json::to_vec(value)?;
    verify_bytes(key, &bytes, signature)
}

/// Verifies a hybrid (Ed25519 + ML-DSA) signature over raw bytes.
///
/// # Errors
///
/// [`E2eeError::Verification`] if the signature is malformed or invalid.
pub fn verify_bytes(key: &VerifyingKey, bytes: &[u8], signature: &[u8]) -> Result<(), E2eeError> {
    let sig = Signature::from_bytes(signature)
        .map_err(|_| E2eeError::Verification("malformed signature".into()))?;
    key.verify(bytes, &sig)
        .map_err(|_| E2eeError::Verification("bad signature".into()))
}

/// A certificate serial as `uint64s` (§1.4).
///
/// # Errors
///
/// [`E2eeError::Malformed`] if the serial does not fit in 64 bits.
pub fn serial_to_uint64s(serial: &Serial) -> Result<String, E2eeError> {
    let bytes = serial.as_be_bytes();
    if bytes.len() > 8 {
        return Err(E2eeError::malformed("serial does not fit in 64 bits"));
    }
    let mut buf = [0u8; 8];
    buf[8 - bytes.len()..].copy_from_slice(bytes);
    Ok(u64::from_be_bytes(buf).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_canonical_form() {
        let key = SigningKey::from_test_seed([3; 32]);
        let v = serde_json::json!({ "b": 1, "a": "x" });
        let sig = sign_jcs(&key, &v).unwrap();
        // Field order does not matter: JCS sorts.
        let w = serde_json::json!({ "a": "x", "b": 1 });
        verify_jcs(&key.verifying_key(), &w, &sig).unwrap();
        let x = serde_json::json!({ "a": "y", "b": 1 });
        assert!(verify_jcs(&key.verifying_key(), &x, &sig).is_err());
    }

    #[test]
    fn serial_as_decimal() {
        let s = Serial::try_from(1_234_567_890_123).unwrap();
        assert_eq!(serial_to_uint64s(&s).unwrap(), "1234567890123");
    }
}
