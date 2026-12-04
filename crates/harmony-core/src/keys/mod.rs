// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Identity keys and signatures (core §4.2), hybrid Ed25519 + ML-DSA-87.
//!
//! "All implementations of polyproto MUST use the Ed25519 digital signature
//! algorithm"; alternative algorithms are optional ("MAY"). Harmony keeps
//! Ed25519 and adds ML-DSA-87 next to it, because Ed25519 alone may not
//! survive a quantum computer or new cryptanalysis of elliptic curves:
//!
//! - A [`SigningKey`] holds an Ed25519 key and an ML-DSA-87 key, made from
//!   independent seeds.
//! - A [`Signature`] is both signatures over the same message. Its byte form
//!   is the 64-byte Ed25519 signature followed by the 4627-byte ML-DSA-87
//!   signature, so the first 64 bytes are a plain polyproto Ed25519 signature.
//! - [`VerifyingKey::verify`] accepts a signature only if **both** parts
//!   verify. A signature with just one valid part is rejected.
//! - In certificates the Ed25519 key stays the subject key and the ML-DSA key
//!   travels as an X.509 `subjectAltPublicKeyInfo` extension (see
//!   `certs::ext`), so an Ed25519-only reader still verifies the certificate.
//!
//! Encodings follow RFC 8410 for Ed25519 (public keys are
//! `SubjectPublicKeyInfo` with the algorithm parameters absent). The hybrid
//! private key is a PKCS #8 `OneAsymmetricKey` with the Harmony algorithm
//! [`HYBRID_PRIVATE_KEY_OID`] holding both seeds.
//!
//! Nothing here performs I/O. Key generation takes the random number generator
//! from the caller.

use std::fmt;

use der::Encode;
use der::pem::LineEnding;
use der::referenced::OwnedToRef;
use ed25519_dalek::Signer as _;
use rand_core::CryptoRngCore;
use sha2::{Digest, Sha256};
use spki::{AlgorithmIdentifierOwned, ObjectIdentifier, SubjectPublicKeyInfoOwned};
use zeroize::Zeroizing;

pub(crate) mod mldsa;

/// The Ed25519 algorithm OID, `id-Ed25519` (RFC 8410 §3).
pub const ED25519_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
/// The ML-DSA-87 algorithm OID, `id-ml-dsa-87` (FIPS 204, RFC 9881).
pub const MLDSA87_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");
/// The PKCS #8 algorithm of a hybrid private key (Ed25519 seed, then ML-DSA-87
/// seed). Harmony's own identifier, under the IANA "experimental" arc (1.3.6.1.3) until one is
/// registered.
pub const HYBRID_PRIVATE_KEY_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.3.999.1");

/// Length of an Ed25519 signature in bytes.
pub const ED25519_SIGNATURE_LEN: usize = 64;
/// Length of an ML-DSA-87 signature in bytes.
pub const MLDSA_SIGNATURE_LEN: usize = mldsa::SIGNATURE_LEN;
/// Length of an ML-DSA-87 public key in bytes.
pub const MLDSA_PUBLIC_KEY_LEN: usize = mldsa::PUBLIC_KEY_LEN;
/// Length of a hybrid signature: Ed25519 followed by ML-DSA-87.
pub const SIGNATURE_LEN: usize = ED25519_SIGNATURE_LEN + MLDSA_SIGNATURE_LEN;

/// Reasons a key or signature is rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeyError {
    /// The encoding (DER, PEM, PKCS #8 or SPKI) is malformed.
    #[error("malformed key encoding")]
    Malformed,
    /// The algorithm is not supported (Ed25519 and ML-DSA-87 are, core §4.2).
    #[error("unsupported key algorithm")]
    UnsupportedAlgorithm,
    /// The algorithm identifier has parameters, which RFC 8410 §3 forbids.
    #[error("algorithm identifier must not have parameters")]
    UnexpectedParameters,
    /// The key bytes are not a valid public key.
    #[error("invalid public key")]
    InvalidPublicKey,
    /// The signature has the wrong length or format.
    #[error("malformed signature")]
    MalformedSignature,
    /// A signature does not verify: one part, or both, is invalid.
    #[error("signature verification failed")]
    VerificationFailed,
}

/// A signature algorithm that identity keys are made of (core §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algorithm {
    /// Ed25519 (RFC 8032), the mandatory algorithm.
    Ed25519,
    /// ML-DSA-87 (FIPS 204), the post-quantum half of every Harmony key.
    MlDsa87,
}

impl Algorithm {
    /// The algorithm's object identifier.
    #[must_use]
    pub const fn oid(self) -> ObjectIdentifier {
        match self {
            Self::Ed25519 => ED25519_OID,
            Self::MlDsa87 => MLDSA87_OID,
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
    /// [`KeyError::UnsupportedAlgorithm`] for any algorithm but Ed25519 and
    /// ML-DSA-87, and [`KeyError::UnexpectedParameters`] if parameters are
    /// present.
    pub fn from_identifier(id: &AlgorithmIdentifierOwned) -> Result<Self, KeyError> {
        let algorithm = match id.oid {
            ED25519_OID => Self::Ed25519,
            MLDSA87_OID => Self::MlDsa87,
            _ => return Err(KeyError::UnsupportedAlgorithm),
        };
        if id.parameters.is_some() {
            return Err(KeyError::UnexpectedParameters);
        }
        Ok(algorithm)
    }
}

/// A private identity key: Ed25519 and ML-DSA-87 together.
///
/// The key material is zeroized on drop and never shown by `Debug`.
///
/// ```
/// use harmony_core::keys::SigningKey;
///
/// let key = SigningKey::from_test_seed([7; 32]);
/// let sig = key.sign(b"hello");
/// key.verifying_key().verify(b"hello", &sig)?;
/// # Ok::<(), harmony_core::keys::KeyError>(())
/// ```
#[derive(Clone)]
pub struct SigningKey {
    ed: ed25519_dalek::SigningKey,
    ml: mldsa::Signer,
}

impl SigningKey {
    /// Generates a hybrid key from the caller's cryptographically secure
    /// random number generator. The two seeds are independent.
    pub fn generate<R: CryptoRngCore + ?Sized>(rng: &mut R) -> Self {
        let mut ml_seed = [0_u8; mldsa::SEED_LEN];
        rng.fill_bytes(&mut ml_seed);
        Self {
            ed: ed25519_dalek::SigningKey::generate(rng),
            ml: mldsa::Signer::from_seed(ml_seed),
        }
    }

    /// Builds a key from its two independent seeds.
    #[must_use]
    pub fn from_seeds(ed25519: [u8; 32], ml_dsa: [u8; 32]) -> Self {
        Self {
            ed: ed25519_dalek::SigningKey::from_bytes(&ed25519),
            ml: mldsa::Signer::from_seed(ml_dsa),
        }
    }

    /// Builds a key from one seed, deriving the ML-DSA seed from it.
    ///
    /// For tests and fixtures only. A real key needs independent seeds: if
    /// the ML-DSA seed is a function of the Ed25519 one, an attacker who
    /// breaks Ed25519 gets the ML-DSA key too, which defeats the hybrid.
    #[must_use]
    pub fn from_test_seed(seed: [u8; 32]) -> Self {
        let derived: [u8; 32] = Sha256::new()
            .chain_update(b"harmony test ml-dsa seed")
            .chain_update(seed)
            .finalize()
            .into();
        Self::from_seeds(seed, derived)
    }

    /// The matching public key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey {
            ed: self.ed.verifying_key(),
            ml: Box::new(self.ml.public()),
        }
    }

    /// Signs `message` with both keys. Both signatures are deterministic.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Signature {
        Signature {
            ed: self.ed.sign(message),
            ml: Box::new(self.ml.sign(message)),
        }
    }

    /// Signs with the ML-DSA key only, for the `altSignatureValue` extension
    /// of certificates and CSRs (see `certs`).
    #[must_use]
    pub(crate) fn sign_ml_dsa(&self, message: &[u8]) -> Vec<u8> {
        self.ml.sign(message).to_vec()
    }

    /// Signs with the Ed25519 key only (certificates and CSRs).
    #[must_use]
    pub(crate) fn sign_ed25519(&self, message: &[u8]) -> [u8; ED25519_SIGNATURE_LEN] {
        self.ed.sign(message).to_bytes()
    }

    /// Encodes the key as PKCS #8 DER: [`HYBRID_PRIVATE_KEY_OID`] with both seeds.
    ///
    /// # Errors
    ///
    /// [`KeyError::Malformed`] if encoding fails (not expected).
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        let mut seeds = Zeroizing::new(Vec::with_capacity(64));
        seeds.extend_from_slice(&self.ed.to_bytes());
        seeds.extend_from_slice(self.ml.seed());
        let info = pkcs8::PrivateKeyInfo::new(
            AlgorithmIdentifierOwned {
                oid: HYBRID_PRIVATE_KEY_OID,
                parameters: None,
            }
            .owned_to_ref(),
            &seeds,
        );
        info.to_der()
            .map(Zeroizing::new)
            .map_err(|_| KeyError::Malformed)
    }

    /// Encodes the key as a PKCS #8 PEM (`PRIVATE KEY`).
    ///
    /// # Errors
    ///
    /// [`KeyError::Malformed`] if encoding fails (not expected).
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>, KeyError> {
        der::pem::encode_string("PRIVATE KEY", LineEnding::LF, &self.to_pkcs8_der()?)
            .map(Zeroizing::new)
            .map_err(|_| KeyError::Malformed)
    }

    /// Decodes a PKCS #8 DER private key. A plain Ed25519 key (RFC 8410) is
    /// refused: it has no ML-DSA half.
    ///
    /// # Errors
    ///
    /// [`KeyError::Malformed`] or [`KeyError::UnsupportedAlgorithm`].
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, KeyError> {
        let info = pkcs8::PrivateKeyInfo::try_from(der).map_err(|_| KeyError::Malformed)?;
        if info.algorithm.oid != HYBRID_PRIVATE_KEY_OID {
            return Err(KeyError::UnsupportedAlgorithm);
        }
        if info.algorithm.parameters.is_some() {
            return Err(KeyError::UnexpectedParameters);
        }
        let seeds: &[u8; 64] = info
            .private_key
            .try_into()
            .map_err(|_| KeyError::Malformed)?;
        let (ed, ml) = seeds.split_at(32);
        Ok(Self::from_seeds(
            ed.try_into().map_err(|_| KeyError::Malformed)?,
            ml.try_into().map_err(|_| KeyError::Malformed)?,
        ))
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
            .field("algorithm", &"Ed25519+ML-DSA-87")
            .finish_non_exhaustive()
    }
}

/// A plain Ed25519 signing key, for protocols whose cipher suite fixes Ed25519 and has no
/// hybrid signature: the MLS leaf signatures of ciphersuite `0x004F`. Everything that stands on
/// its own signs with a [`SigningKey`] instead; the MLS key is bound to a hybrid identity key by
/// the `harmony_idcert` credential.
#[derive(Clone)]
pub struct Ed25519Key(ed25519_dalek::SigningKey);

impl Ed25519Key {
    /// Builds a key from its 32-byte seed.
    #[must_use]
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(&seed))
    }

    /// The public key (32 bytes).
    #[must_use]
    pub fn public_bytes(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    /// Signs `message` (64 bytes, RFC 8032).
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; ED25519_SIGNATURE_LEN] {
        self.0.sign(message).to_bytes()
    }
}

impl fmt::Debug for Ed25519Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Key").finish_non_exhaustive()
    }
}

/// Verifies a plain Ed25519 signature (RFC 8032) with a bare public key, the way an
/// Ed25519-only polyproto peer would. For reading foreign peers (interop tests, tools); Harmony
/// itself accepts only hybrid signatures, see [`VerifyingKey::verify`]. Uses the strict variant,
/// like the hybrid path.
///
/// # Errors
///
/// [`KeyError::InvalidPublicKey`] or [`KeyError::MalformedSignature`] for wrong lengths or an
/// invalid point, [`KeyError::VerificationFailed`] if the signature does not verify.
pub fn verify_ed25519_only(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), KeyError> {
    let key: [u8; 32] = public_key
        .try_into()
        .map_err(|_| KeyError::InvalidPublicKey)?;
    let key =
        ed25519_dalek::VerifyingKey::from_bytes(&key).map_err(|_| KeyError::InvalidPublicKey)?;
    let sig = ed25519_dalek::Signature::from_slice(signature)
        .map_err(|_| KeyError::MalformedSignature)?;
    key.verify_strict(message, &sig)
        .map_err(|_| KeyError::VerificationFailed)
}

/// A public identity key: Ed25519 and ML-DSA-87 together.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct VerifyingKey {
    ed: ed25519_dalek::VerifyingKey,
    ml: Box<[u8; MLDSA_PUBLIC_KEY_LEN]>,
}

impl VerifyingKey {
    /// Combines an Ed25519 public key and an ML-DSA-87 public key.
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidPublicKey`] if either has the wrong length or the
    /// Ed25519 point is invalid.
    pub fn from_parts(ed25519: &[u8], ml_dsa: &[u8]) -> Result<Self, KeyError> {
        let ed: [u8; 32] = ed25519.try_into().map_err(|_| KeyError::InvalidPublicKey)?;
        let ml: [u8; MLDSA_PUBLIC_KEY_LEN] =
            ml_dsa.try_into().map_err(|_| KeyError::InvalidPublicKey)?;
        Ok(Self {
            ed: ed25519_dalek::VerifyingKey::from_bytes(&ed)
                .map_err(|_| KeyError::InvalidPublicKey)?,
            ml: Box::new(ml),
        })
    }

    /// The Ed25519 public key bytes (32 bytes).
    #[must_use]
    pub fn ed25519_bytes(&self) -> &[u8; 32] {
        self.ed.as_bytes()
    }

    /// The ML-DSA-87 public key bytes.
    #[must_use]
    pub fn ml_dsa_bytes(&self) -> &[u8] {
        &*self.ml
    }

    /// Verifies a signature over `message`: the Ed25519 part (strict variant,
    /// which also rejects small-order keys and non-canonical signatures) and
    /// the ML-DSA part must both be valid.
    ///
    /// # Errors
    ///
    /// [`KeyError::VerificationFailed`] if either part is not valid for this
    /// key and message.
    pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<(), KeyError> {
        // Evaluate both so timing does not tell which part failed.
        let ed = self.ed.verify_strict(message, &signature.ed).is_ok();
        let ml = mldsa::verify(&self.ml, message, &signature.ml);
        if ed && ml {
            Ok(())
        } else {
            Err(KeyError::VerificationFailed)
        }
    }

    /// Verifies the Ed25519 part only. Only for the certificate extension
    /// machinery, which checks the two parts over different bytes.
    pub(crate) fn verify_ed25519(&self, message: &[u8], signature: &[u8]) -> Result<(), KeyError> {
        let sig = ed25519_dalek::Signature::from_slice(signature)
            .map_err(|_| KeyError::MalformedSignature)?;
        self.ed
            .verify_strict(message, &sig)
            .map_err(|_| KeyError::VerificationFailed)
    }

    /// Verifies the ML-DSA part only (certificate extension machinery).
    pub(crate) fn verify_ml_dsa(&self, message: &[u8], signature: &[u8]) -> Result<(), KeyError> {
        let sig: &[u8; MLDSA_SIGNATURE_LEN] = signature
            .try_into()
            .map_err(|_| KeyError::MalformedSignature)?;
        if mldsa::verify(&self.ml, message, sig) {
            Ok(())
        } else {
            Err(KeyError::VerificationFailed)
        }
    }

    /// The Ed25519 key as a `SubjectPublicKeyInfo` (RFC 8410 §4, parameters
    /// absent): the subject key of a certificate.
    ///
    /// # Panics
    ///
    /// Never: the key bytes always fit a BIT STRING.
    #[must_use]
    pub fn to_spki(&self) -> SubjectPublicKeyInfoOwned {
        SubjectPublicKeyInfoOwned {
            algorithm: Algorithm::Ed25519.identifier(),
            subject_public_key: der::asn1::BitString::from_bytes(self.ed.as_bytes())
                .expect("a 32-byte key fits a BIT STRING"),
        }
    }

    /// The ML-DSA key as a `SubjectPublicKeyInfo` (the content of the
    /// `subjectAltPublicKeyInfo` extension).
    ///
    /// # Panics
    ///
    /// Never: the key bytes always fit a BIT STRING.
    #[must_use]
    pub fn to_ml_dsa_spki(&self) -> SubjectPublicKeyInfoOwned {
        SubjectPublicKeyInfoOwned {
            algorithm: Algorithm::MlDsa87.identifier(),
            subject_public_key: der::asn1::BitString::from_bytes(&*self.ml)
                .expect("a public key fits a BIT STRING"),
        }
    }

    /// Reads a hybrid key from the two `SubjectPublicKeyInfo` values of a
    /// certificate: the Ed25519 subject key and the ML-DSA alternative key.
    ///
    /// # Errors
    ///
    /// [`KeyError::UnsupportedAlgorithm`], [`KeyError::UnexpectedParameters`]
    /// or [`KeyError::InvalidPublicKey`].
    pub fn from_spki_pair(
        ed25519: &SubjectPublicKeyInfoOwned,
        ml_dsa: &SubjectPublicKeyInfoOwned,
    ) -> Result<Self, KeyError> {
        if Algorithm::from_identifier(&ed25519.algorithm)? != Algorithm::Ed25519
            || Algorithm::from_identifier(&ml_dsa.algorithm)? != Algorithm::MlDsa87
        {
            return Err(KeyError::UnsupportedAlgorithm);
        }
        let bytes = |s: &SubjectPublicKeyInfoOwned| {
            s.subject_public_key
                .as_bytes()
                .map(<[u8]>::to_vec)
                .ok_or(KeyError::InvalidPublicKey)
        };
        Self::from_parts(&bytes(ed25519)?, &bytes(ml_dsa)?)
    }

    /// A short identifier of the key: SHA-256 over both public keys.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(self.ed.as_bytes())
            .chain_update(*self.ml)
            .finalize()
            .into()
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifyingKey(Ed25519 ")?;
        for b in self.ed.as_bytes() {
            write!(f, "{b:02x}")?;
        }
        f.write_str(" + ML-DSA-87 ")?;
        for b in &self.ml[..8] {
            write!(f, "{b:02x}")?;
        }
        f.write_str("...)")
    }
}

/// A hybrid digital signature: an Ed25519 and an ML-DSA-87 signature over the
/// same message. Valid only if both verify.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature {
    ed: ed25519_dalek::Signature,
    ml: Box<[u8; MLDSA_SIGNATURE_LEN]>,
}

impl Signature {
    /// Reads a signature from its byte form: 64 bytes of Ed25519, then
    /// [`MLDSA_SIGNATURE_LEN`] bytes of ML-DSA-87.
    ///
    /// # Errors
    ///
    /// [`KeyError::MalformedSignature`] if the length is wrong, which includes
    /// a plain 64-byte Ed25519 signature.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        if bytes.len() != SIGNATURE_LEN {
            return Err(KeyError::MalformedSignature);
        }
        let (ed, ml) = bytes.split_at(ED25519_SIGNATURE_LEN);
        Self::from_parts(ed, ml)
    }

    /// Combines the two signatures.
    ///
    /// # Errors
    ///
    /// [`KeyError::MalformedSignature`] if a length is wrong.
    pub fn from_parts(ed25519: &[u8], ml_dsa: &[u8]) -> Result<Self, KeyError> {
        let ml: [u8; MLDSA_SIGNATURE_LEN] = ml_dsa
            .try_into()
            .map_err(|_| KeyError::MalformedSignature)?;
        Ok(Self {
            ed: ed25519_dalek::Signature::from_slice(ed25519)
                .map_err(|_| KeyError::MalformedSignature)?,
            ml: Box::new(ml),
        })
    }

    /// The Ed25519 signature (64 bytes): what an Ed25519-only polyproto peer
    /// verifies.
    #[must_use]
    pub fn ed25519_bytes(&self) -> [u8; ED25519_SIGNATURE_LEN] {
        self.ed.to_bytes()
    }

    /// The ML-DSA-87 signature.
    #[must_use]
    pub fn ml_dsa_bytes(&self) -> &[u8] {
        &*self.ml
    }

    /// The byte form: Ed25519 signature, then ML-DSA-87 signature.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SIGNATURE_LEN);
        out.extend_from_slice(&self.ed.to_bytes());
        out.extend_from_slice(&*self.ml);
        out
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature(Ed25519+ML-DSA-87, {SIGNATURE_LEN} bytes)")
    }
}

#[cfg(test)]
mod tests;
