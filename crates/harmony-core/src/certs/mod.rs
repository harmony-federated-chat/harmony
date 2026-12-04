// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! ID-CSRs and ID-Certs (core §4.1 to §4.4).
//!
//! An ID-Cert is an X.509 v3 certificate (RFC 5280) that a home server issues
//! for the identity key of an entity: an actor session or the home server
//! itself. An ID-CSR is the PKCS #10 request (RFC 2986) for one. Ed25519 keys
//! and signatures use the RFC 8410 encodings.
//!
//! Decoding is strict and validating: an [`IdCsr`] or [`IdCert`] value always
//! satisfies every structural rule of §4.3 and §4.4. What depends on the
//! current time or on other certificates is checked by
//! [`IdCert::verify_self_signed`] and [`IdCert::verify`]. Rules that depend on
//! server state (unique serial numbers, unique session IDs, §3.2 and §4.3) are
//! the caller's job.
//!
//! The fields used, and their ASN.1 mapping, are listed in `docs/spec-notes.md`
//! next to the readings of ambiguous spec text.

mod cert;
mod csr;
mod ext;
mod name;
mod pem;
#[cfg(test)]
mod tests;

use std::fmt;

use crate::dn::DnError;
use crate::keys::KeyError;

pub use cert::IdCert;
pub use csr::IdCsr;
pub use ext::{BasicConstraints, Capabilities, KeyUsageFlags};

/// The kind of entity a certificate or request is for (core §4.1: "EITHER an
/// actor OR a home server").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntityKind {
    /// An actor session; the subject is an actor pDN.
    Actor,
    /// A home server (a CA); the subject is a home server pDN.
    HomeServer,
}

/// Reasons a CSR or certificate is rejected, or cannot be issued.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CertError {
    /// The DER structure is malformed.
    #[error("malformed DER: {0}")]
    Der(der::Error),
    /// The PEM armour is malformed, has the wrong label or contains more than
    /// one object.
    #[error("malformed PEM")]
    Pem,
    /// The DER is valid but not the canonical encoding of its content.
    #[error("encoding is not canonical DER")]
    NotCanonical,
    /// A key or signature is invalid or uses an unsupported algorithm.
    #[error("key error: {0}")]
    Key(#[from] KeyError),
    /// The ML-DSA half is missing: Harmony requires `subjectAltPublicKeyInfo`,
    /// `altSignatureAlgorithm` and `altSignatureValue` next to the Ed25519 parts.
    #[error("the post-quantum key or signature is missing")]
    MissingPostQuantumPart,
    /// The version is not v3 (certificate) or v1 (request), core §4.3.
    #[error("unsupported version")]
    UnsupportedVersion,
    /// The signature algorithm fields disagree.
    #[error("signature algorithm fields differ")]
    SignatureAlgorithmMismatch,
    /// The serial number is not a positive integer of at most 20 octets
    /// (RFC 5280 §4.1.2.2).
    #[error("invalid serial number")]
    InvalidSerial,
    /// The certificate has an issuer or subject unique ID (RFC 5280 §4.1.2.8);
    /// polyproto carries the session ID in the subject name instead.
    #[error("unique identifier fields are not allowed")]
    UniqueIdPresent,
    /// The subject name is not a valid pDN, or its encoding is not accepted.
    #[error("invalid subject: {0}")]
    InvalidSubject(DnError),
    /// The issuer name is not a valid pDN, or its encoding is not accepted.
    #[error("invalid issuer: {0}")]
    InvalidIssuer(DnError),
    /// A name uses an attribute encoding that is not accepted.
    #[error("unsupported name encoding: {0}")]
    UnsupportedName(&'static str),
    /// The issuer of a certificate must be a home server pDN (§4.3).
    #[error("issuer must be a home server pDN")]
    IssuerNotHomeServer,
    /// The `dc` components of issuer and subject differ (§4.3).
    #[error("issuer and subject domain components differ")]
    DomainComponentMismatch,
    /// A home server certificate is not self-signed.
    #[error("home server certificate must be self-signed")]
    NotSelfSigned,
    /// A time is outside the representable range.
    #[error("invalid time")]
    InvalidTime,
    /// `notBefore` is after `notAfter`.
    #[error("validity period is inverted")]
    InvalidValidity,
    /// The certificate is not yet valid at the checked time.
    #[error("certificate is not yet valid")]
    NotYetValid,
    /// The certificate has expired at the checked time.
    #[error("certificate has expired")]
    Expired,
    /// The validity period is not inside the issuer's (§4.3).
    #[error("validity period exceeds the issuer certificate's")]
    ValidityOutsideIssuer,
    /// An extension appears more than once (RFC 5280 §4.2).
    #[error("duplicate extension")]
    DuplicateExtension,
    /// A critical extension that is not understood (RFC 5280 §4.2).
    #[error("unknown critical extension")]
    UnknownCriticalExtension,
    /// basicConstraints or keyUsage is not marked critical (§4.4).
    #[error("{0} must be critical")]
    NotCritical(&'static str),
    /// The certificate has no extensions block.
    #[error("certificate has no extensions")]
    MissingExtensions,
    /// An extension value is malformed.
    #[error("malformed {0} extension")]
    MalformedExtension(&'static str),
    /// The extensions violate the profile for the subject kind (§4.4).
    #[error("profile violation: {0}")]
    Profile(&'static str),
    /// The request carries an attribute other than the extension request.
    #[error("unsupported request attribute")]
    UnsupportedRequestAttribute,
    /// The signature does not verify.
    #[error("signature verification failed")]
    InvalidSignature,
    /// The issuer certificate is not the one that issued this certificate.
    #[error("issuer name or key identifier does not match")]
    IssuerMismatch,
    /// The given private key does not belong to the given public key.
    #[error("private key does not match")]
    KeyMismatch,
    /// This kind of request cannot be issued this way.
    #[error("wrong kind of request for this operation")]
    WrongKind,
}

impl From<der::Error> for CertError {
    fn from(e: der::Error) -> Self {
        Self::Der(e)
    }
}

/// A certificate serial number: a positive integer of at most 20 octets
/// (RFC 5280 §4.1.2.2), unique per home server (§4.3, not checked here).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Serial(Vec<u8>);

impl Serial {
    /// Builds a serial number from big-endian bytes; leading zeros are dropped.
    ///
    /// # Errors
    ///
    /// [`CertError::InvalidSerial`] if the value is zero or its DER encoding is
    /// longer than 20 octets.
    pub fn from_be_bytes(bytes: &[u8]) -> Result<Self, CertError> {
        let start = bytes
            .iter()
            .position(|&b| b != 0)
            .ok_or(CertError::InvalidSerial)?;
        let bytes = &bytes[start..];
        // The DER INTEGER, with a leading zero if the top bit is set, is at most 20 octets.
        if bytes.len() + usize::from(bytes[0] & 0x80 != 0) > 20 {
            return Err(CertError::InvalidSerial);
        }
        Ok(Self(bytes.to_vec()))
    }

    /// The minimal big-endian bytes (no leading zero).
    #[must_use]
    pub fn as_be_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The decimal text of the number, as JSON carries serial numbers
    /// (core §9.7.1).
    #[must_use]
    pub fn to_decimal(&self) -> String {
        crate::encoding::serial_to_decimal(self)
    }

    /// Parses decimal text (no sign, no leading zeros). `None` if it is not a
    /// valid serial number.
    #[must_use]
    pub fn from_decimal(text: &str) -> Option<Self> {
        crate::encoding::serial_from_decimal(text)
    }
}

impl TryFrom<u64> for Serial {
    type Error = CertError;

    /// # Errors
    ///
    /// [`CertError::InvalidSerial`] for zero.
    fn try_from(n: u64) -> Result<Self, CertError> {
        Self::from_be_bytes(&n.to_be_bytes())
    }
}

impl fmt::Debug for Serial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Serial(")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

/// A certificate validity period in seconds since the Unix epoch, both ends
/// inclusive (RFC 5280 §4.1.2.5). Times are passed in by the caller; this
/// crate never reads the clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ValidityPeriod {
    /// `notBefore`.
    pub not_before: u64,
    /// `notAfter`.
    pub not_after: u64,
}

impl ValidityPeriod {
    /// Whether `now` lies inside the period.
    ///
    /// # Errors
    ///
    /// [`CertError::NotYetValid`] or [`CertError::Expired`].
    pub fn check_at(&self, now: u64) -> Result<(), CertError> {
        if now < self.not_before {
            Err(CertError::NotYetValid)
        } else if now > self.not_after {
            Err(CertError::Expired)
        } else {
            Ok(())
        }
    }
}
