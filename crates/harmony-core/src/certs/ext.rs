// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The extensions of ID-CSRs and ID-Certs (core §4.4).
//!
//! polyproto requires `basicConstraints` and `keyUsage`, both critical.
//! Issued certificates also carry `subjectKeyIdentifier` and, when not
//! self-signed, `authorityKeyIdentifier` (RFC 5280 §4.2.1.1 and §4.2.1.2),
//! both non-critical. Any other non-critical extension is ignored; an unknown
//! critical one is rejected (RFC 5280 §4.2).

use const_oid::AssociatedOid;
use der::asn1::OctetString;
use der::flagset::FlagSet;
use der::{Decode, Encode};
use sha2::{Digest, Sha256};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints as X509BasicConstraints, KeyUsage, KeyUsages,
    SubjectKeyIdentifier,
};

use super::{CertError, EntityKind};
use spki::{AlgorithmIdentifierOwned, ObjectIdentifier, SubjectPublicKeyInfoOwned};

use crate::keys::{Algorithm, VerifyingKey};

/// `subjectAltPublicKeyInfo` (ITU-T X.509 §9.8.2): the ML-DSA-87 half of the subject key.
pub const ALT_PUBLIC_KEY_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.72");
/// `altSignatureAlgorithm` (ITU-T X.509 §9.8.3).
pub const ALT_SIGNATURE_ALGORITHM_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.73");
/// `altSignatureValue` (ITU-T X.509 §9.8.4): the ML-DSA-87 signature, made over the
/// `TBSCertificate` (or `CertificationRequestInfo`) without this extension.
pub const ALT_SIGNATURE_VALUE_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.74");

/// The `basicConstraints` extension (RFC 5280 §4.2.1.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BasicConstraints {
    /// The `cA` flag.
    pub ca: bool,
    /// The path length constraint.
    pub path_len: Option<u8>,
}

/// The `keyUsage` bits (RFC 5280 §4.2.1.3). `contentCommitment` is the
/// current name of `nonRepudiation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct KeyUsageFlags(u16);

impl KeyUsageFlags {
    /// `digitalSignature`.
    pub const DIGITAL_SIGNATURE: Self = Self(1);
    /// `contentCommitment` (`nonRepudiation`).
    pub const CONTENT_COMMITMENT: Self = Self(1 << 1);
    /// `keyEncipherment`.
    pub const KEY_ENCIPHERMENT: Self = Self(1 << 2);
    /// `dataEncipherment`.
    pub const DATA_ENCIPHERMENT: Self = Self(1 << 3);
    /// `keyAgreement`.
    pub const KEY_AGREEMENT: Self = Self(1 << 4);
    /// `keyCertSign`.
    pub const KEY_CERT_SIGN: Self = Self(1 << 5);
    /// `cRLSign`.
    pub const CRL_SIGN: Self = Self(1 << 6);

    /// No bits set.
    pub const EMPTY: Self = Self(0);

    /// Whether all bits of `other` are set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The union of both sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether no bit is set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl std::ops::BitOr for KeyUsageFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

/// The capabilities an entity requests (CSR) or is granted (certificate): the
/// polyproto-relevant extensions of §4.4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    /// `basicConstraints`, if present.
    pub basic_constraints: Option<BasicConstraints>,
    /// `keyUsage`, if present.
    pub key_usage: Option<KeyUsageFlags>,
}

impl Capabilities {
    /// The capabilities of an actor session certificate: `cA` false and
    /// `digitalSignature`.
    #[must_use]
    pub const fn actor() -> Self {
        Self {
            basic_constraints: Some(BasicConstraints {
                ca: false,
                path_len: None,
            }),
            key_usage: Some(KeyUsageFlags::DIGITAL_SIGNATURE),
        }
    }

    /// The capabilities of a home server certificate: `cA` true with path
    /// length 0, `keyCertSign` and `digitalSignature` (the server signs key
    /// trial responses and other objects with the same key).
    #[must_use]
    pub const fn home_server() -> Self {
        Self {
            basic_constraints: Some(BasicConstraints {
                ca: true,
                path_len: Some(0),
            }),
            key_usage: Some(KeyUsageFlags::KEY_CERT_SIGN.union(KeyUsageFlags::DIGITAL_SIGNATURE)),
        }
    }

    /// Checks the §4.4 constraints for `kind`.
    ///
    /// # Errors
    ///
    /// [`CertError::Profile`] naming the violated rule.
    pub fn check_profile(&self, kind: EntityKind) -> Result<(), CertError> {
        let ku = self
            .key_usage
            .ok_or(CertError::Profile("keyUsage is required"))?;
        if ku.is_empty() {
            return Err(CertError::Profile("keyUsage has no bit set"));
        }
        match kind {
            EntityKind::HomeServer => {
                let bc = self
                    .basic_constraints
                    .ok_or(CertError::Profile("home server needs basicConstraints"))?;
                if !bc.ca {
                    return Err(CertError::Profile("home server must have the CA flag"));
                }
                if bc.path_len != Some(0) {
                    return Err(CertError::Profile("home server path length must be 0"));
                }
                if !ku.contains(KeyUsageFlags::KEY_CERT_SIGN) {
                    return Err(CertError::Profile("home server needs keyCertSign"));
                }
            }
            EntityKind::Actor => {
                if let Some(bc) = self.basic_constraints
                    && (bc.ca || bc.path_len.is_some())
                {
                    return Err(CertError::Profile("actor must not be a CA"));
                }
                if ku.contains(KeyUsageFlags::KEY_CERT_SIGN) {
                    return Err(CertError::Profile("actor must not have keyCertSign"));
                }
                if !ku.contains(KeyUsageFlags::DIGITAL_SIGNATURE)
                    && !ku.contains(KeyUsageFlags::CONTENT_COMMITMENT)
                {
                    return Err(CertError::Profile(
                        "actor needs digitalSignature or contentCommitment",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// The result of reading an extension list.
pub(super) struct Parsed {
    pub caps: Capabilities,
    pub subject_key_id: Option<Vec<u8>>,
    pub authority_key_id: Option<Vec<u8>>,
    /// The ML-DSA half of the subject key.
    pub alt_key: Option<SubjectPublicKeyInfoOwned>,
    /// The algorithm of the alternative signature.
    pub alt_signature_algorithm: Option<AlgorithmIdentifierOwned>,
    /// The alternative signature bytes.
    pub alt_signature: Option<Vec<u8>>,
}

fn decode_exact<T>(bytes: &[u8], what: &'static str) -> Result<T, CertError>
where
    T: for<'a> Decode<'a> + Encode,
{
    let value = T::from_der(bytes).map_err(|_| CertError::MalformedExtension(what))?;
    if value
        .to_der()
        .map_err(|_| CertError::MalformedExtension(what))?
        != bytes
    {
        return Err(CertError::MalformedExtension(what));
    }
    Ok(value)
}

/// Reads the extension list of a certificate or request.
pub(super) fn parse(exts: &[Extension]) -> Result<Parsed, CertError> {
    let mut seen: Vec<_> = Vec::new();
    let mut p = Parsed {
        caps: Capabilities {
            basic_constraints: None,
            key_usage: None,
        },
        subject_key_id: None,
        authority_key_id: None,
        alt_key: None,
        alt_signature_algorithm: None,
        alt_signature: None,
    };
    for e in exts {
        if seen.contains(&e.extn_id) {
            return Err(CertError::DuplicateExtension);
        }
        seen.push(e.extn_id);
        let bytes = e.extn_value.as_bytes();
        if e.extn_id == X509BasicConstraints::OID {
            if !e.critical {
                return Err(CertError::NotCritical("basicConstraints"));
            }
            let bc: X509BasicConstraints = decode_exact(bytes, "basicConstraints")?;
            p.caps.basic_constraints = Some(BasicConstraints {
                ca: bc.ca,
                path_len: bc.path_len_constraint,
            });
        } else if e.extn_id == KeyUsage::OID {
            if !e.critical {
                return Err(CertError::NotCritical("keyUsage"));
            }
            let ku: KeyUsage = decode_exact(bytes, "keyUsage")?;
            p.caps.key_usage = Some(KeyUsageFlags(ku.0.bits()));
        } else if e.extn_id == SubjectKeyIdentifier::OID {
            let ski: SubjectKeyIdentifier = decode_exact(bytes, "subjectKeyIdentifier")?;
            p.subject_key_id = Some(ski.0.as_bytes().to_vec());
        } else if e.extn_id == AuthorityKeyIdentifier::OID {
            let aki: AuthorityKeyIdentifier = decode_exact(bytes, "authorityKeyIdentifier")?;
            p.authority_key_id = aki.key_identifier.map(|k| k.as_bytes().to_vec());
        } else if e.extn_id == ALT_PUBLIC_KEY_OID {
            if e.critical {
                return Err(CertError::Profile("alternative key must not be critical"));
            }
            p.alt_key = Some(decode_exact(bytes, "subjectAltPublicKeyInfo")?);
        } else if e.extn_id == ALT_SIGNATURE_ALGORITHM_OID {
            if e.critical {
                return Err(CertError::Profile(
                    "alternative signature must not be critical",
                ));
            }
            p.alt_signature_algorithm = Some(decode_exact(bytes, "altSignatureAlgorithm")?);
        } else if e.extn_id == ALT_SIGNATURE_VALUE_OID {
            if e.critical {
                return Err(CertError::Profile(
                    "alternative signature must not be critical",
                ));
            }
            let bits: der::asn1::BitString = decode_exact(bytes, "altSignatureValue")?;
            p.alt_signature = Some(
                bits.as_bytes()
                    .ok_or(CertError::MalformedExtension("altSignatureValue"))?
                    .to_vec(),
            );
        } else if e.critical {
            return Err(CertError::UnknownCriticalExtension);
        }
    }
    Ok(p)
}

fn extension<T: Encode>(
    oid: der::asn1::ObjectIdentifier,
    critical: bool,
    v: &T,
) -> Result<Extension, CertError> {
    Ok(Extension {
        extn_id: oid,
        critical,
        extn_value: OctetString::new(v.to_der()?)?,
    })
}

/// The `basicConstraints` and `keyUsage` extensions for `caps`, both critical (§4.4).
pub(super) fn capability_extensions(caps: Capabilities) -> Result<Vec<Extension>, CertError> {
    let mut out = Vec::new();
    if let Some(bc) = caps.basic_constraints {
        let v = X509BasicConstraints {
            ca: bc.ca,
            path_len_constraint: bc.path_len,
        };
        out.push(extension(X509BasicConstraints::OID, true, &v)?);
    }
    if let Some(ku) = caps.key_usage {
        let flags = FlagSet::<KeyUsages>::new(ku.0)
            .map_err(|_| CertError::MalformedExtension("keyUsage"))?;
        out.push(extension(KeyUsage::OID, true, &KeyUsage(flags))?);
    }
    Ok(out)
}

/// A key identifier: the leftmost 160 bits of the SHA-256 hash of the public
/// key bits (RFC 7093 §2, method 1).
pub(super) fn key_identifier(key: &VerifyingKey) -> Vec<u8> {
    Sha256::digest(key.ed25519_bytes())[..20].to_vec()
}

pub(super) fn subject_key_id_extension(id: &[u8]) -> Result<Extension, CertError> {
    extension(
        SubjectKeyIdentifier::OID,
        false,
        &SubjectKeyIdentifier(OctetString::new(id)?),
    )
}

pub(super) fn authority_key_id_extension(id: &[u8]) -> Result<Extension, CertError> {
    let v = AuthorityKeyIdentifier {
        key_identifier: Some(OctetString::new(id)?),
        authority_cert_issuer: None,
        authority_cert_serial_number: None,
    };
    extension(AuthorityKeyIdentifier::OID, false, &v)
}

/// `subjectAltPublicKeyInfo` and `altSignatureAlgorithm` for `key` (non-critical).
pub(super) fn alt_key_extensions(key: &VerifyingKey) -> Result<Vec<Extension>, CertError> {
    Ok(vec![
        extension(ALT_PUBLIC_KEY_OID, false, &key.to_ml_dsa_spki())?,
        extension(
            ALT_SIGNATURE_ALGORITHM_OID,
            false,
            &Algorithm::MlDsa87.identifier(),
        )?,
    ])
}

/// `altSignatureValue` carrying `signature`.
pub(super) fn alt_signature_extension(signature: &[u8]) -> Result<Extension, CertError> {
    extension(
        ALT_SIGNATURE_VALUE_OID,
        false,
        &der::asn1::BitString::from_bytes(signature)?,
    )
}

/// The extensions without `altSignatureValue`: what the ML-DSA signature covers.
pub(super) fn without_alt_signature(exts: &[Extension]) -> Vec<Extension> {
    exts.iter()
        .filter(|e| e.extn_id != ALT_SIGNATURE_VALUE_OID)
        .cloned()
        .collect()
}

/// The post-quantum half found in an extension list: its key and signature.
/// Checks that all three extensions are there and name ML-DSA-87.
pub(super) fn require_alt(p: &Parsed) -> Result<(&SubjectPublicKeyInfoOwned, &[u8]), CertError> {
    let (Some(key), Some(alg), Some(sig)) =
        (&p.alt_key, &p.alt_signature_algorithm, &p.alt_signature)
    else {
        return Err(CertError::MissingPostQuantumPart);
    };
    if Algorithm::from_identifier(alg)? != Algorithm::MlDsa87 {
        return Err(CertError::Key(crate::keys::KeyError::UnsupportedAlgorithm));
    }
    Ok((key, sig))
}
