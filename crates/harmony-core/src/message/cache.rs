// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Cache validity information (core §9.7.1).
//!
//! A home server vouches that a cached ID-Cert is current by signing its
//! serial number and the time window in which caches may use it, and the
//! time of its early invalidation, if any. Everyone caching the certificate
//! passes this information on unchanged.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::certs::{IdCert, Serial};
use crate::encoding::{hex_decode, hex_encode, serial_to_decimal};
use crate::keys::{Signature, SigningKey};

use super::MessageError;

/// The cache validity information of one ID-Cert, as returned by home
/// servers next to the certificate. On the wire the timestamps are decimal
/// strings and the signature is hexadecimal text.
///
/// ```
/// use harmony_core::certs::Serial;
/// use harmony_core::keys::SigningKey;
/// use harmony_core::message::CacheValidity;
///
/// let key = SigningKey::from_ed25519_seed([1; 32]);
/// let serial = Serial::try_from(41)?;
/// let cv = CacheValidity::sign(&serial, 1_761_088_523, 1_824_160_523, None, &key);
/// assert!(cv.covers(1_800_000_000));
/// assert_eq!(
///     CacheValidity::signing_string(&serial, 1_761_088_523, 1_824_160_523, None),
///     "41 1761088523 1824160523"
/// );
/// # Ok::<(), harmony_core::certs::CertError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheValidity {
    /// `cacheNotValidBefore`: from when the entry may be used.
    pub not_valid_before: u64,
    /// `cacheNotValidAfter`: until when the entry may be used.
    pub not_valid_after: u64,
    /// `cacheSignature`: the home server's signature over
    /// [`CacheValidity::signing_string`].
    pub signature: Vec<u8>,
    /// `invalidatedAt`: when the certificate was invalidated early (§9.2).
    pub invalidated_at: Option<u64>,
}

impl CacheValidity {
    /// The text the home server signs: `"{serial} {before} {after}"` with
    /// `" {invalidated_at}"` appended if present, single spaces, no padding.
    #[must_use]
    pub fn signing_string(
        serial: &Serial,
        not_valid_before: u64,
        not_valid_after: u64,
        invalidated_at: Option<u64>,
    ) -> String {
        match invalidated_at {
            Some(t) => format!(
                "{} {not_valid_before} {not_valid_after} {t}",
                serial_to_decimal(serial)
            ),
            None => format!(
                "{} {not_valid_before} {not_valid_after}",
                serial_to_decimal(serial)
            ),
        }
    }

    /// Creates the information for `serial` and signs it with the home
    /// server's identity key.
    #[must_use]
    pub fn sign(
        serial: &Serial,
        not_valid_before: u64,
        not_valid_after: u64,
        invalidated_at: Option<u64>,
        home_server_key: &SigningKey,
    ) -> Self {
        let text = Self::signing_string(serial, not_valid_before, not_valid_after, invalidated_at);
        Self {
            not_valid_before,
            not_valid_after,
            signature: home_server_key.sign(text.as_bytes()).to_bytes(),
            invalidated_at,
        }
    }

    /// Whether `time` lies inside the cache window (both ends inclusive).
    #[must_use]
    pub const fn covers(&self, time: u64) -> bool {
        self.not_valid_before <= time && time <= self.not_valid_after
    }

    /// Checks `cacheSignature` for `cert` against the home server's key.
    /// Clients MUST reject certificates whose information fails this.
    ///
    /// # Errors
    ///
    /// [`MessageError::CacheSignature`].
    pub fn verify(&self, cert: &IdCert, home_server_cert: &IdCert) -> Result<(), MessageError> {
        let text = Self::signing_string(
            cert.serial(),
            self.not_valid_before,
            self.not_valid_after,
            self.invalidated_at,
        );
        let key = home_server_cert.public_key();
        let signature = Signature::from_bytes(key.algorithm(), &self.signature)
            .map_err(MessageError::CacheSignature)?;
        key.verify(text.as_bytes(), &signature)
            .map_err(MessageError::CacheSignature)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Wire {
    cache_not_valid_before: String,
    cache_not_valid_after: String,
    cache_signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    invalidated_at: Option<String>,
}

fn timestamp(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

impl Serialize for CacheValidity {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        Wire {
            cache_not_valid_before: self.not_valid_before.to_string(),
            cache_not_valid_after: self.not_valid_after.to_string(),
            cache_signature: hex_encode(&self.signature),
            invalidated_at: self.invalidated_at.map(|t| t.to_string()),
        }
        .serialize(s)
    }
}

impl<'de> Deserialize<'de> for CacheValidity {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let w = Wire::deserialize(d)?;
        let time = |name: &str, v: &str| {
            timestamp(v).ok_or_else(|| D::Error::custom(format!("invalid timestamp in {name}")))
        };
        Ok(Self {
            not_valid_before: time("cacheNotValidBefore", &w.cache_not_valid_before)?,
            not_valid_after: time("cacheNotValidAfter", &w.cache_not_valid_after)?,
            signature: hex_decode(&w.cache_signature)
                .ok_or_else(|| D::Error::custom("cacheSignature is not hexadecimal"))?,
            invalidated_at: w
                .invalidated_at
                .map(|v| time("invalidatedAt", &v))
                .transpose()?,
        })
    }
}
