// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The vault: key backup on the provider (§4.9).

use harmony_core::canonical_json;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::content::{pad, unpad, xchacha_open, xchacha_seal};
use crate::history::{HistoryKeyEntry, Key32, expand};
use crate::labels::{CTX_VAULT_RECORD, IDENTITY_BACKUP, VAULT_PRF, VAULT_SALT};
use crate::{B64, E2eeError};

/// Record plaintext padding block (§4.9.1).
pub const RECORD_PAD: usize = 1024;
/// Keys per record (§4.9.1).
pub const MAX_KEYS_PER_RECORD: usize = 5000;

/// Wrapper kinds (§4.9.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WrapperKind {
    /// WebAuthn PRF.
    Prf,
    /// Recovery code (deferred, §9.2).
    Recovery,
}

/// A wrapper of the vault key (§4.9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wrapper {
    /// Wrapper id (ULID).
    pub id: String,
    /// Kind.
    pub kind: WrapperKind,
    /// WebAuthn credential id (`prf`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<B64>,
    /// WebAuthn relying party (`prf`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rp_id: Option<String>,
    /// 24-byte nonce.
    pub nonce: B64,
    /// `XChaCha20-Poly1305(WK, nonce, vault_id ":" id, VK)`.
    pub wrapped_key: B64,
    /// Creation time (ms).
    pub created_at: u64,
}

/// An encrypted vault record (§4.9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Record id (ULID, client-generated).
    pub id: String,
    /// 24-byte nonce.
    pub nonce: B64,
    /// The encrypted keys.
    pub ciphertext: B64,
}

#[derive(Serialize, Deserialize)]
struct RecordPlain {
    context: String,
    keys: Vec<HistoryKeyEntry>,
}

/// The PRF salt the platform evaluates: `SHA-256("harmony-chat.v0 vault prf")`
/// (§4.9.2).
#[must_use]
pub fn prf_salt() -> [u8; 32] {
    Sha256::digest(VAULT_PRF).into()
}

fn hkdf_salted(ikm: &[u8], info: &[u8]) -> Key32 {
    let hk = Hkdf::<Sha256>::new(Some(VAULT_SALT), ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, out.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

/// `WK = HKDF-SHA256(salt = "harmony-chat.v0 vault", IKM = prf_out,
/// info = "prf" || 0x00 || credential_id, L = 32)` (§4.9.2).
#[must_use]
pub fn prf_wrapping_key(prf_output: &[u8; 32], credential_id: &[u8]) -> Key32 {
    let mut info = b"prf\x00".to_vec();
    info.extend_from_slice(credential_id);
    hkdf_salted(prf_output, &info)
}

/// Normalises a recovery code: upper case, dashes and spaces removed.
#[cfg(feature = "recovery-code")]
#[must_use]
pub fn normalize_recovery_code(code: &str) -> String {
    code.chars()
        .filter(|c| *c != '-' && !c.is_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Formats 25 Crockford base32 characters from 16 random bytes (125 bits
/// used), in groups of five (§4.9.2).
#[cfg(feature = "recovery-code")]
#[must_use]
pub fn recovery_code(random: [u8; 16]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut v = u128::from_be_bytes(random) >> 3;
    let mut chars = [0u8; 25];
    for c in chars.iter_mut().rev() {
        *c = ALPHABET[usize::try_from(v & 0x1f).unwrap_or(0)];
        v >>= 5;
    }
    chars
        .chunks(5)
        .map(|g| std::str::from_utf8(g).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("-")
}

/// `WK = HKDF-SHA256(salt = "harmony-chat.v0 vault", IKM = ASCII(code),
/// info = "recovery", L = 32)` (§4.9.2).
#[cfg(feature = "recovery-code")]
#[must_use]
pub fn recovery_wrapping_key(code: &str) -> Key32 {
    hkdf_salted(normalize_recovery_code(code).as_bytes(), b"recovery")
}

/// The core §9.8 identity backup key:
/// `HKDF-Expand-SHA256(VK, "harmony-chat.v0 identity backup", 32)` (§4.9.1).
#[must_use]
pub fn identity_backup_key(vault_key: &[u8; 32]) -> Key32 {
    expand(vault_key, IDENTITY_BACKUP)
}

fn aad(vault_id: &str, id: &str) -> Vec<u8> {
    format!("{vault_id}:{id}").into_bytes()
}

/// Wraps `VK` under `WK`.
///
/// # Errors
///
/// [`E2eeError::Verification`] if encryption fails (not expected).
pub fn wrap_key(
    vault_id: &str,
    wrapper_id: &str,
    wrapping_key: &[u8; 32],
    vault_key: &[u8; 32],
    nonce: [u8; 24],
) -> Result<(B64, B64), E2eeError> {
    let ct = xchacha_seal(wrapping_key, &nonce, &aad(vault_id, wrapper_id), vault_key)?;
    Ok((B64(nonce.to_vec()), B64(ct)))
}

/// Unwraps `VK` from a wrapper.
///
/// # Errors
///
/// [`E2eeError::Verification`] if `WK` is wrong.
pub fn unwrap_key(
    vault_id: &str,
    wrapper: &Wrapper,
    wrapping_key: &[u8; 32],
) -> Result<Key32, E2eeError> {
    let vk = xchacha_open(
        wrapping_key,
        wrapper.nonce.as_slice(),
        &aad(vault_id, &wrapper.id),
        wrapper.wrapped_key.as_slice(),
    )?;
    let arr: [u8; 32] = vk
        .as_slice()
        .try_into()
        .map_err(|_| E2eeError::malformed("vault key must be 32 bytes"))?;
    Ok(Zeroizing::new(arr))
}

/// Encrypts history key entries as a record.
///
/// # Errors
///
/// [`E2eeError::Limit`] for more than 5000 keys.
pub fn seal_record(
    vault_id: &str,
    record_id: &str,
    vault_key: &[u8; 32],
    nonce: [u8; 24],
    keys: &[HistoryKeyEntry],
) -> Result<Record, E2eeError> {
    if keys.len() > MAX_KEYS_PER_RECORD {
        return Err(E2eeError::Limit("too many keys per record".into()));
    }
    let plain = canonical_json::to_vec(&RecordPlain {
        context: CTX_VAULT_RECORD.to_owned(),
        keys: keys.to_vec(),
    })?;
    let ct = xchacha_seal(
        vault_key,
        &nonce,
        &aad(vault_id, record_id),
        &pad(plain, RECORD_PAD),
    )?;
    Ok(Record {
        id: record_id.to_owned(),
        nonce: B64(nonce.to_vec()),
        ciphertext: B64(ct),
    })
}

/// Decrypts a record.
///
/// # Errors
///
/// [`E2eeError::Verification`] on a wrong key or tampering,
/// [`E2eeError::Malformed`] on bad content.
pub fn open_record(
    vault_id: &str,
    vault_key: &[u8; 32],
    record: &Record,
) -> Result<Vec<HistoryKeyEntry>, E2eeError> {
    let padded = xchacha_open(
        vault_key,
        record.nonce.as_slice(),
        &aad(vault_id, &record.id),
        record.ciphertext.as_slice(),
    )?;
    let plain = unpad(&padded);
    canonical_json::verify(plain)?;
    let r: RecordPlain = serde_json::from_slice(plain)?;
    if r.context != CTX_VAULT_RECORD {
        return Err(E2eeError::malformed("wrong vault record context"));
    }
    Ok(r.keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::KeySource;

    #[test]
    fn prf_wrap_round_trip_and_wrong_prf_fails() {
        let vk = [7u8; 32];
        let wk = prf_wrapping_key(&[1; 32], b"cred");
        let (nonce, wrapped) = wrap_key("V", "W", &wk, &vk, [3; 24]).unwrap();
        let w = Wrapper {
            id: "W".into(),
            kind: WrapperKind::Prf,
            credential_id: Some(B64(b"cred".to_vec())),
            rp_id: Some("example.org".into()),
            nonce,
            wrapped_key: wrapped,
            created_at: 0,
        };
        assert_eq!(*unwrap_key("V", &w, &wk).unwrap(), vk);
        let other = prf_wrapping_key(&[2; 32], b"cred");
        assert!(unwrap_key("V", &w, &other).is_err());
        // The AAD binds the vault id.
        assert!(unwrap_key("X", &w, &wk).is_err());
    }

    #[test]
    fn record_round_trip_padded() {
        let keys = vec![HistoryKeyEntry {
            group_id: B64(vec![1; 16]),
            epoch: 3,
            channel_id: None,
            key: B64(vec![9; 32]),
            source: KeySource::Derived,
            added_at: 1,
            home: None,
        }];
        let r = seal_record("V", "R", &[5; 32], [6; 24], &keys).unwrap();
        assert_eq!(r.ciphertext.as_slice().len() % RECORD_PAD, 16);
        assert_eq!(open_record("V", &[5; 32], &r).unwrap(), keys);
        assert!(open_record("V", &[4; 32], &r).is_err());
    }

    #[test]
    fn prf_salt_is_sha256_of_label() {
        assert_eq!(
            prf_salt(),
            <[u8; 32]>::from(Sha256::digest(b"harmony-chat.v0 vault prf"))
        );
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // Known answers, computed independently from the §4.9.2 formulas (Python `hmac`/`hashlib`):
    //   prf_salt = SHA-256("harmony-chat.v0 vault prf")
    //   PRK = HMAC-SHA256(key = "harmony-chat.v0 vault", IKM)
    //   WK  = HMAC-SHA256(PRK, info || 0x01)                  (HKDF-Expand, L = 32)
    // with IKM = prf_out, info = "prf" || 0x00 || credential_id for the PRF wrapper, and
    // IKM = the code without dashes, upper case, info = "recovery" for the recovery code.
    #[test]
    fn prf_salt_known_answer() {
        assert_eq!(
            prf_salt().to_vec(),
            hex("bcc842f2ba65de23a947f6058dba476ca4c8f5dbb76d8ce02566d199500bb3f5")
        );
    }

    #[test]
    fn prf_wrapping_key_known_answers() {
        // prf_out = 32 x 0x01, credential_id = "cred".
        assert_eq!(
            prf_wrapping_key(&[1; 32], b"cred").to_vec(),
            hex("2a724a9c53d4aa3c6ca3cb70475833416617e75b9bfa4bac300546c9b1d05fdb")
        );
        // prf_out = 0x00..0x1f, credential_id = 0xcafe.
        let counting: [u8; 32] = std::array::from_fn(|i| u8::try_from(i).unwrap());
        assert_eq!(
            prf_wrapping_key(&counting, &[0xca, 0xfe]).to_vec(),
            hex("22324d843c35e64d587c577b7cc59f037a1968e2abcd8f247836e1f78627e74c")
        );
        // The credential id is part of the key.
        assert_ne!(
            *prf_wrapping_key(&[1; 32], b"cred"),
            *prf_wrapping_key(&[1; 32], b"other")
        );
    }

    #[cfg(feature = "recovery-code")]
    #[test]
    fn recovery_wrapping_key_known_answer() {
        let expected = hex("8fc7087e95a2cdf66a2a3cac5bf27cfd90fabb6a3a63a68162f8a8e0675ca11a");
        assert_eq!(
            recovery_wrapping_key("01234-56789-ABCDE-FGHJK-MNPQR").to_vec(),
            expected
        );
        assert_eq!(
            recovery_wrapping_key("01234 56789 abcde fghjk mnpqr").to_vec(),
            expected
        );
    }

    #[cfg(feature = "recovery-code")]
    #[test]
    fn recovery_wrap_round_trip_and_wrong_code_fails() {
        let vk = [7u8; 32];
        let code = recovery_code([0x5A; 16]);
        let (nonce, wrapped_key) =
            wrap_key("V", "W", &recovery_wrapping_key(&code), &vk, [3; 24]).unwrap();
        let w = Wrapper {
            id: "W".into(),
            kind: WrapperKind::Recovery,
            credential_id: None,
            rp_id: None,
            nonce,
            wrapped_key,
            created_at: 0,
        };
        assert_eq!(
            *unwrap_key("V", &w, &recovery_wrapping_key(&code)).unwrap(),
            vk
        );
        let wrong = recovery_code([0xA5; 16]);
        assert!(unwrap_key("V", &w, &recovery_wrapping_key(&wrong)).is_err());
        // The AAD binds the wrapper id.
        let moved = Wrapper {
            id: "X".into(),
            ..w
        };
        assert!(unwrap_key("V", &moved, &recovery_wrapping_key(&code)).is_err());
    }

    #[cfg(feature = "recovery-code")]
    #[test]
    fn recovery_code_format() {
        let code = recovery_code([0xAB; 16]);
        assert_eq!(code.len(), 29);
        assert_eq!(code.matches('-').count(), 4);
        assert_eq!(
            *recovery_wrapping_key(&code),
            *recovery_wrapping_key(&code.to_lowercase().replace('-', " "))
        );
    }
}
