// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Challenge strings and key trials (core §4.6).
//!
//! A server proves that an actor holds the private key of an ID-Cert by
//! handing out a [`ChallengeString`]; the actor validates it, signs its
//! canonical JSON bytes and answers with a [`KeyTrialRequest`]. Time is a
//! parameter everywhere: this crate never reads the clock.

use serde::{Deserialize, Serialize};

use crate::canonical_json::CanonicalJsonError;
use crate::certs::{CertError, IdCert, Serial};
use crate::fid::{Fid, FidError};
use crate::keys::{KeyError, Signature, SigningKey};

#[cfg(test)]
mod tests;

/// The `context` value of every challenge string.
pub const CONTEXT: &str = "polyproto.core.v1.keytrial";
/// Shortest allowed nonce, in characters.
pub const NONCE_MIN_LEN: usize = 32;
/// Longest allowed nonce, in characters.
pub const NONCE_MAX_LEN: usize = 256;
/// Length of nonces made by [`ChallengeString::generate`] (the recommended
/// minimum for public-facing implementations).
pub const GENERATED_NONCE_LEN: usize = 64;

/// Reasons a challenge string or key trial is rejected.
#[derive(Debug, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ChallengeError {
    /// The JSON is malformed, has unknown or missing members, or is not in
    /// canonical form (a challenge string is a JCS-encoded object).
    #[error("malformed challenge string: {0}")]
    Malformed(String),
    /// `context` is not [`CONTEXT`]: the scheme is not a key trial, and
    /// signing it could make the actor a signing oracle.
    #[error("challenge string has the wrong context")]
    WrongContext,
    /// `requesting_server` is not a valid domain name.
    #[error("invalid requesting server: {0}")]
    InvalidServer(FidError),
    /// `requesting_server` is not the server the challenge was requested from.
    #[error("challenge string was issued by a different server")]
    WrongServer,
    /// The nonce is not 32 to 256 characters long.
    #[error("nonce must be 32 to 256 characters long")]
    NonceLength,
    /// The nonce contains a space or a character outside printable ASCII.
    #[error("nonce contains the disallowed character {0:?}")]
    NonceChar(char),
    /// The current time is past `expires`.
    #[error("challenge string has expired")]
    Expired,
    /// The signature algorithm, length or value is wrong.
    #[error("signature check failed: {0}")]
    Key(#[from] KeyError),
    /// The ID-Cert does not verify against the home server certificate, or
    /// is not valid at the time of the check.
    #[error("certificate check failed: {0}")]
    Cert(#[from] CertError),
    /// The key trial names a different federation ID or serial than the
    /// certificate presented.
    #[error("key trial does not match the certificate")]
    CertMismatch,
    /// The signature text in a key trial is not hexadecimal.
    #[error("signature is not valid hexadecimal")]
    SignatureEncoding,
}

impl From<CanonicalJsonError> for ChallengeError {
    fn from(e: CanonicalJsonError) -> Self {
        Self::Malformed(e.to_string())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    context: String,
    requesting_server: String,
    nonce: String,
    expires: u64,
}

/// A challenge string (core §4.6): a JCS-encoded JSON object that a server
/// asks an actor to sign.
///
/// ```
/// use harmony_core::challenge::ChallengeString;
///
/// let c = ChallengeString::new("example.org", &"n".repeat(32), 1_800_000_000)?;
/// assert_eq!(ChallengeString::parse(&c.to_canonical_vec())?, c);
/// # Ok::<(), harmony_core::challenge::ChallengeError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Raw", into = "Raw")]
pub struct ChallengeString {
    requesting_server: String,
    nonce: String,
    expires: u64,
}

impl TryFrom<Raw> for ChallengeString {
    type Error = ChallengeError;

    fn try_from(raw: Raw) -> Result<Self, ChallengeError> {
        if raw.context != CONTEXT {
            return Err(ChallengeError::WrongContext);
        }
        Self::new(&raw.requesting_server, &raw.nonce, raw.expires)
    }
}

impl From<ChallengeString> for Raw {
    fn from(c: ChallengeString) -> Self {
        Self {
            context: CONTEXT.to_owned(),
            requesting_server: c.requesting_server,
            nonce: c.nonce,
            expires: c.expires,
        }
    }
}

impl ChallengeString {
    /// Builds a challenge string, checking the scheme.
    ///
    /// # Errors
    ///
    /// [`ChallengeError::InvalidServer`] unless `requesting_server` is a
    /// lowercase domain name with an optional port, and [`ChallengeError::NonceLength`] or
    /// [`ChallengeError::NonceChar`] unless the nonce is 32 to 256 printable
    /// ASCII characters without spaces.
    pub fn new(requesting_server: &str, nonce: &str, expires: u64) -> Result<Self, ChallengeError> {
        crate::fid::validate_host(requesting_server).map_err(ChallengeError::InvalidServer)?;
        if let Some(c) = nonce.chars().find(|c| !c.is_ascii_graphic()) {
            return Err(ChallengeError::NonceChar(c));
        }
        // Every remaining character is ASCII, so bytes are characters.
        if !(NONCE_MIN_LEN..=NONCE_MAX_LEN).contains(&nonce.len()) {
            return Err(ChallengeError::NonceLength);
        }
        Ok(Self {
            requesting_server: requesting_server.to_owned(),
            nonce: nonce.to_owned(),
            expires,
        })
    }

    /// Makes a challenge string with a random 64-character alphanumeric
    /// nonce (at least one lowercase letter, uppercase letter and digit, as
    /// the spec recommends). Uniqueness per actor is up to the server.
    ///
    /// # Errors
    ///
    /// As [`ChallengeString::new`] for `requesting_server`.
    pub fn generate(
        rng: &mut impl rand_core::CryptoRngCore,
        requesting_server: &str,
        expires: u64,
    ) -> Result<Self, ChallengeError> {
        const ALPHABET: &[u8; 62] =
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        loop {
            let mut nonce = String::with_capacity(GENERATED_NONCE_LEN);
            while nonce.len() < GENERATED_NONCE_LEN {
                let mut byte = [0u8; 1];
                rng.fill_bytes(&mut byte);
                // 248 = 4 * 62: rejection keeps the choice unbiased.
                if byte[0] < 248 {
                    nonce.push(char::from(ALPHABET[usize::from(byte[0]) % 62]));
                }
            }
            let has = |f: fn(&u8) -> bool| nonce.bytes().any(|b| f(&b));
            if has(u8::is_ascii_lowercase) && has(u8::is_ascii_uppercase) && has(u8::is_ascii_digit)
            {
                return Self::new(requesting_server, &nonce, expires);
            }
        }
    }

    /// Parses a challenge string as received: strict JSON in canonical form,
    /// valid scheme.
    ///
    /// # Errors
    ///
    /// [`ChallengeError::Malformed`] and the errors of [`ChallengeString::new`];
    /// [`ChallengeError::WrongContext`] for another scheme.
    pub fn parse(json: &[u8]) -> Result<Self, ChallengeError> {
        crate::canonical_json::verify(json)?;
        let raw: Raw =
            serde_json::from_slice(json).map_err(|e| ChallengeError::Malformed(e.to_string()))?;
        raw.try_into()
    }

    /// The checks an actor must make before signing (core §4.6): valid scheme,
    /// requested from `server`, not yet expired at `now`.
    ///
    /// # Errors
    ///
    /// [`ChallengeError::WrongServer`], [`ChallengeError::Expired`] and the
    /// errors of [`ChallengeString::parse`].
    pub fn parse_for_actor(json: &[u8], server: &str, now: u64) -> Result<Self, ChallengeError> {
        let c = Self::parse(json)?;
        if c.requesting_server != server {
            return Err(ChallengeError::WrongServer);
        }
        c.check_unexpired(now)?;
        Ok(c)
    }

    /// The domain of the server that issued this challenge.
    #[must_use]
    pub fn requesting_server(&self) -> &str {
        &self.requesting_server
    }

    /// The nonce.
    #[must_use]
    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    /// The UTC UNIX timestamp after which the challenge fails.
    #[must_use]
    pub const fn expires(&self) -> u64 {
        self.expires
    }

    /// The canonical JSON bytes: what is signed.
    ///
    /// # Panics
    ///
    /// Never: the members are strings and a timestamp.
    #[must_use]
    pub fn to_canonical_vec(&self) -> Vec<u8> {
        crate::canonical_json::to_vec(self).expect("challenge strings are valid I-JSON")
    }

    /// Whether the challenge can still be answered at `now` (the timestamp
    /// `expires` itself is still inside the lifetime).
    ///
    /// # Errors
    ///
    /// [`ChallengeError::Expired`] if `now` is greater than `expires`.
    pub fn check_unexpired(&self, now: u64) -> Result<(), ChallengeError> {
        if now > self.expires {
            Err(ChallengeError::Expired)
        } else {
            Ok(())
        }
    }

    /// Signs the challenge with the session's identity key. Callers validate
    /// first, see [`ChallengeString::parse_for_actor`].
    #[must_use]
    pub fn sign(&self, key: &SigningKey) -> Signature {
        key.sign(&self.to_canonical_vec())
    }

    /// Checks `signature` over this challenge with the key of `cert` (key
    /// possession, core §4.6). The certificate itself is not checked here; see
    /// [`KeyTrialRequest::verify`] for the whole key trial.
    ///
    /// # Errors
    ///
    /// [`ChallengeError::Expired`] if `now` is past `expires`, otherwise
    /// [`ChallengeError::Key`].
    pub fn verify(
        &self,
        signature: &Signature,
        cert: &IdCert,
        now: u64,
    ) -> Result<(), ChallengeError> {
        self.check_unexpired(now)?;
        cert.public_key()
            .verify(&self.to_canonical_vec(), signature)?;
        Ok(())
    }
}

/// The body of a key trial answer (core §6.8): the signed challenge and the
/// certificate that the signature is checked against.
///
/// The spec fixes the member names but not the encodings: the signature is
/// hexadecimal text (as `cacheSignature`, §9.7.1) and the serial number is
/// decimal text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyTrialRequest {
    /// The signature over the challenge string's canonical bytes.
    pub signature: Vec<u8>,
    /// Federation ID of the actor.
    pub federation_id: Fid,
    /// Serial number of the ID-Cert whose key signed.
    pub cert_serial: Serial,
}

impl KeyTrialRequest {
    /// Signs `challenge` for the certificate `cert_serial` of `federation_id`.
    #[must_use]
    pub fn new(
        challenge: &ChallengeString,
        key: &SigningKey,
        federation_id: Fid,
        cert_serial: Serial,
    ) -> Self {
        Self {
            signature: challenge.sign(key).to_bytes(),
            federation_id,
            cert_serial,
        }
    }

    /// The whole server-side check of a key trial: `actor_cert` verifies
    /// against `home_server_cert` at `now`, belongs to the named federation ID
    /// and serial, the challenge has not expired and the signature verifies
    /// with the certificate's key.
    ///
    /// # Errors
    ///
    /// The matching [`ChallengeError`] variant.
    pub fn verify(
        &self,
        challenge: &ChallengeString,
        actor_cert: &IdCert,
        home_server_cert: &IdCert,
        now: u64,
    ) -> Result<(), ChallengeError> {
        actor_cert.verify(home_server_cert, now)?;
        if actor_cert.fid() != Some(&self.federation_id) || *actor_cert.serial() != self.cert_serial
        {
            return Err(ChallengeError::CertMismatch);
        }
        let signature = Signature::from_bytes(&self.signature)?;
        challenge.verify(&signature, actor_cert, now)
    }

    /// Like [`KeyTrialRequest::verify`], but without judging the certificate's validity: the
    /// request names `actor_cert` and the signature is by its key. For sessions of the
    /// continuity profiles (core §11.2.1), where the foreign server holds a copy of the
    /// certificate that it can no longer check with the home server, and which may have
    /// expired. The caller establishes that the copy is genuine.
    ///
    /// # Errors
    ///
    /// [`ChallengeError::CertMismatch`], [`ChallengeError::Expired`] or [`ChallengeError::Key`].
    pub fn verify_key_proof(
        &self,
        challenge: &ChallengeString,
        actor_cert: &IdCert,
        now: u64,
    ) -> Result<(), ChallengeError> {
        if actor_cert.fid() != Some(&self.federation_id) || *actor_cert.serial() != self.cert_serial
        {
            return Err(ChallengeError::CertMismatch);
        }
        let signature = Signature::from_bytes(&self.signature)?;
        challenge.verify(&signature, actor_cert, now)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyTrialWire {
    signature: String,
    federation_id: Fid,
    cert_serial: String,
}

impl Serialize for KeyTrialRequest {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        KeyTrialWire {
            signature: crate::encoding::hex_encode(&self.signature),
            federation_id: self.federation_id.clone(),
            cert_serial: crate::encoding::serial_to_decimal(&self.cert_serial),
        }
        .serialize(s)
    }
}

impl<'de> Deserialize<'de> for KeyTrialRequest {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let w = KeyTrialWire::deserialize(d)?;
        Ok(Self {
            signature: crate::encoding::hex_decode(&w.signature)
                .ok_or_else(|| D::Error::custom(ChallengeError::SignatureEncoding))?,
            federation_id: w.federation_id,
            cert_serial: crate::encoding::serial_from_decimal(&w.cert_serial)
                .ok_or_else(|| D::Error::custom("invalid certificate serial number"))?,
        })
    }
}
