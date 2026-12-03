// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Identity keys and signatures (core §4.2).
//!
//! "All implementations of polyproto MUST use the Ed25519 digital signature
//! algorithm"; alternative algorithms are optional ("MAY"). This module
//! implements Ed25519 only, but the key and signature types are opaque and
//! tagged with an [`Algorithm`], so further algorithms can be added without
//! changing the public API of the types.
//!
//! Encodings follow RFC 8410: private keys are PKCS #8 (`OneAsymmetricKey`),
//! public keys are `SubjectPublicKeyInfo` with the algorithm parameters absent.
//!
//! Nothing here performs I/O. Key generation takes the random number generator
//! from the caller.

use std::fmt;

use der::Encode;
use der::pem::LineEnding;
use ed25519_dalek::Signer;
use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rand_core::CryptoRngCore;
use spki::{AlgorithmIdentifierOwned, ObjectIdentifier, SubjectPublicKeyInfoOwned};
use zeroize::Zeroizing;

/// The Ed25519 algorithm OID, `id-Ed25519` (RFC 8410 §3).
pub const ED25519_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

/// Length of an Ed25519 signature in bytes.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Reasons a key or signature is rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeyError {
    /// The encoding (DER, PEM, PKCS #8 or SPKI) is malformed.
    #[error("malformed key encoding")]
    Malformed,
    /// The algorithm is not supported (only Ed25519 is, core §4.2).
    #[error("unsupported key algorithm")]
    UnsupportedAlgorithm,
    /// The algorithm identifier has parameters, which RFC 8410 §3 forbids.
    #[error("Ed25519 algorithm identifier must not have parameters")]
    UnexpectedParameters,
    /// The key bytes are not a valid public key.
    #[error("invalid public key")]
    InvalidPublicKey,
    /// The signature has the wrong length or format.
    #[error("malformed signature")]
    MalformedSignature,
    /// A signature does not verify.
    #[error("signature verification failed")]
    VerificationFailed,
}

/// A signature algorithm that identity keys can use (core §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algorithm {
    /// Ed25519 (RFC 8032), the mandatory algorithm.
    Ed25519,
}

impl Algorithm {
    /// The algorithm's object identifier.
    #[must_use]
    pub const fn oid(self) -> ObjectIdentifier {
        match self {
            Self::Ed25519 => ED25519_OID,
        }
    }

    /// The `AlgorithmIdentifier` used for keys and signatures (parameters
    /// absent, RFC 8410 §3).
    #[must_use]
    pub fn identifier(self) -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            oid: self.oid(),
            parameters: None,
        }
    }

    /// Looks up an algorithm by `AlgorithmIdentifier`.
    ///
    /// # Errors
    ///
    /// [`KeyError::UnsupportedAlgorithm`] for any algorithm but Ed25519, and
    /// [`KeyError::UnexpectedParameters`] if parameters are present.
    pub fn from_identifier(id: &AlgorithmIdentifierOwned) -> Result<Self, KeyError> {
        if id.oid != ED25519_OID {
            return Err(KeyError::UnsupportedAlgorithm);
        }
        if id.parameters.is_some() {
            return Err(KeyError::UnexpectedParameters);
        }
        Ok(Self::Ed25519)
    }
}

/// A private identity key.
///
/// The key material is zeroized on drop and never shown by `Debug`.
///
/// ```
/// use harmony_core::keys::SigningKey;
///
/// let key = SigningKey::from_ed25519_seed([7; 32]);
/// let sig = key.sign(b"hello");
/// key.verifying_key().verify(b"hello", &sig)?;
/// # Ok::<(), harmony_core::keys::KeyError>(())
/// ```
#[derive(Clone)]
pub struct SigningKey(Inner);

#[derive(Clone)]
enum Inner {
    Ed25519(ed25519_dalek::SigningKey),
}

impl SigningKey {
    /// Generates an Ed25519 key from the caller's cryptographically secure
    /// random number generator.
    pub fn generate_ed25519<R: CryptoRngCore + ?Sized>(rng: &mut R) -> Self {
        Self(Inner::Ed25519(ed25519_dalek::SigningKey::generate(rng)))
    }

    /// Builds an Ed25519 key from its 32-byte seed (RFC 8032 §5.1.5).
    #[must_use]
    pub fn from_ed25519_seed(seed: [u8; 32]) -> Self {
        Self(Inner::Ed25519(ed25519_dalek::SigningKey::from_bytes(&seed)))
    }

    /// The key's algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        match self.0 {
            Inner::Ed25519(_) => Algorithm::Ed25519,
        }
    }

    /// The matching public key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        match &self.0 {
            Inner::Ed25519(k) => VerifyingKey(VInner::Ed25519(k.verifying_key())),
        }
    }

    /// Signs `message`. Ed25519 signatures are deterministic.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Signature {
        match &self.0 {
            Inner::Ed25519(k) => Signature(SInner::Ed25519(k.sign(message))),
        }
    }

    /// Encodes the key as PKCS #8 DER (RFC 8410 §7).
    ///
    /// # Errors
    ///
    /// [`KeyError::Malformed`] if encoding fails (not expected).
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        match &self.0 {
            Inner::Ed25519(k) => k
                .to_pkcs8_der()
                .map(|d| Zeroizing::new(d.as_bytes().to_vec()))
                .map_err(|_| KeyError::Malformed),
        }
    }

    /// Encodes the key as a PKCS #8 PEM (`PRIVATE KEY`).
    ///
    /// # Errors
    ///
    /// [`KeyError::Malformed`] if encoding fails (not expected).
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>, KeyError> {
        match &self.0 {
            Inner::Ed25519(k) => k
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|_| KeyError::Malformed),
        }
    }

    /// Decodes a PKCS #8 DER private key.
    ///
    /// # Errors
    ///
    /// [`KeyError::Malformed`] or [`KeyError::UnsupportedAlgorithm`].
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, KeyError> {
        let info = pkcs8::PrivateKeyInfo::try_from(der).map_err(|_| KeyError::Malformed)?;
        if info.algorithm.oid != ED25519_OID {
            return Err(KeyError::UnsupportedAlgorithm);
        }
        if info.algorithm.parameters.is_some() {
            return Err(KeyError::UnexpectedParameters);
        }
        ed25519_dalek::SigningKey::from_pkcs8_der(der)
            .map(|k| Self(Inner::Ed25519(k)))
            .map_err(|_| KeyError::Malformed)
    }

    /// Decodes a PKCS #8 PEM private key (`PRIVATE KEY`).
    ///
    /// # Errors
    ///
    /// As [`SigningKey::from_pkcs8_der`].
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, KeyError> {
        let (label, der) = der::pem::decode_vec(pem.as_bytes()).map_err(|_| KeyError::Malformed)?;
        if label != "PRIVATE KEY" {
            return Err(KeyError::Malformed);
        }
        Self::from_pkcs8_der(&der)
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("algorithm", &self.algorithm())
            .finish_non_exhaustive()
    }
}

/// A public identity key.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct VerifyingKey(VInner);

#[derive(Clone, PartialEq, Eq, Hash)]
enum VInner {
    Ed25519(ed25519_dalek::VerifyingKey),
}

impl VerifyingKey {
    /// The key's algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        match self.0 {
            VInner::Ed25519(_) => Algorithm::Ed25519,
        }
    }

    /// The raw public key bytes (32 bytes for Ed25519).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match &self.0 {
            VInner::Ed25519(k) => k.as_bytes(),
        }
    }

    /// Verifies a signature over `message`.
    ///
    /// For Ed25519 this is the strict variant: it additionally rejects
    /// small-order public keys and non-canonical signatures.
    ///
    /// # Errors
    ///
    /// [`KeyError::VerificationFailed`] if the signature is not valid for this
    /// key and message, or was made with another algorithm.
    pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<(), KeyError> {
        match (&self.0, &signature.0) {
            (VInner::Ed25519(k), SInner::Ed25519(s)) => k
                .verify_strict(message, s)
                .map_err(|_| KeyError::VerificationFailed),
        }
    }

    /// The key as a `SubjectPublicKeyInfo` (RFC 8410 §4, parameters absent).
    ///
    /// # Panics
    ///
    /// Never: the key bytes always fit a BIT STRING.
    #[must_use]
    pub fn to_spki(&self) -> SubjectPublicKeyInfoOwned {
        SubjectPublicKeyInfoOwned {
            algorithm: self.algorithm().identifier(),
            subject_public_key: der::asn1::BitString::from_bytes(self.as_bytes())
                .expect("a 32-byte key fits a BIT STRING"),
        }
    }

    /// Reads a key from a `SubjectPublicKeyInfo`.
    ///
    /// # Errors
    ///
    /// [`KeyError::UnsupportedAlgorithm`], [`KeyError::UnexpectedParameters`]
    /// or [`KeyError::InvalidPublicKey`].
    pub fn from_spki(spki: &SubjectPublicKeyInfoOwned) -> Result<Self, KeyError> {
        match Algorithm::from_identifier(&spki.algorithm)? {
            Algorithm::Ed25519 => {
                let bytes: [u8; 32] = spki
                    .subject_public_key
                    .as_bytes()
                    .and_then(|b| b.try_into().ok())
                    .ok_or(KeyError::InvalidPublicKey)?;
                ed25519_dalek::VerifyingKey::from_bytes(&bytes)
                    .map(|k| Self(VInner::Ed25519(k)))
                    .map_err(|_| KeyError::InvalidPublicKey)
            }
        }
    }

    /// Encodes the key as `SubjectPublicKeyInfo` DER.
    ///
    /// # Errors
    ///
    /// [`KeyError::Malformed`] if encoding fails (not expected).
    pub fn to_spki_der(&self) -> Result<Vec<u8>, KeyError> {
        self.to_spki().to_der().map_err(|_| KeyError::Malformed)
    }

    /// Encodes the key as a `PUBLIC KEY` PEM.
    ///
    /// # Errors
    ///
    /// [`KeyError::Malformed`] if encoding fails (not expected).
    pub fn to_spki_pem(&self) -> Result<String, KeyError> {
        der::pem::encode_string("PUBLIC KEY", LineEnding::LF, &self.to_spki_der()?)
            .map_err(|_| KeyError::Malformed)
    }

    /// Decodes `SubjectPublicKeyInfo` DER.
    ///
    /// # Errors
    ///
    /// [`KeyError::Malformed`], or as [`VerifyingKey::from_spki`].
    pub fn from_spki_der(der: &[u8]) -> Result<Self, KeyError> {
        use der::Decode;
        let spki = SubjectPublicKeyInfoOwned::from_der(der).map_err(|_| KeyError::Malformed)?;
        Self::from_spki(&spki)
    }

    /// Decodes a `PUBLIC KEY` PEM.
    ///
    /// # Errors
    ///
    /// As [`VerifyingKey::from_spki_der`].
    pub fn from_spki_pem(pem: &str) -> Result<Self, KeyError> {
        let (label, der) = der::pem::decode_vec(pem.as_bytes()).map_err(|_| KeyError::Malformed)?;
        if label != "PUBLIC KEY" {
            return Err(KeyError::Malformed);
        }
        Self::from_spki_der(&der)
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VerifyingKey({:?}, ", self.algorithm())?;
        for b in self.as_bytes() {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

/// A digital signature.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature(SInner);

#[derive(Clone, PartialEq, Eq)]
enum SInner {
    Ed25519(ed25519_dalek::Signature),
}

impl Signature {
    /// Reads a signature of the given algorithm from raw bytes.
    ///
    /// # Errors
    ///
    /// [`KeyError::MalformedSignature`] if the length is wrong.
    pub fn from_bytes(algorithm: Algorithm, bytes: &[u8]) -> Result<Self, KeyError> {
        match algorithm {
            Algorithm::Ed25519 => ed25519_dalek::Signature::from_slice(bytes)
                .map(|s| Self(SInner::Ed25519(s)))
                .map_err(|_| KeyError::MalformedSignature),
        }
    }

    /// The signature's algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        match self.0 {
            SInner::Ed25519(_) => Algorithm::Ed25519,
        }
    }

    /// The raw signature bytes (64 bytes for Ed25519).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        match &self.0 {
            SInner::Ed25519(s) => s.to_bytes().to_vec(),
        }
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Signature({:?}, {} bytes)",
            self.algorithm(),
            self.to_bytes().len()
        )
    }
}

#[cfg(test)]
mod tests;
