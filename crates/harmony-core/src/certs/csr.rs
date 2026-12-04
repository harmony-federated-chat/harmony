// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! ID-CSRs (core §4.1): PKCS #10 requests (RFC 2986) with polyproto's
//! additional requirements.
//!
//! Layout: version v1 (0); `subject` is a pDN; the public key is the entity's
//! Ed25519 identity key; the requested capabilities are carried in one
//! `extensionRequest` attribute (PKCS #9, RFC 2985 §5.4.2) holding
//! `basicConstraints` and `keyUsage`, both critical; the request is signed
//! with the identity key itself, proving possession.

use der::asn1::{BitString, SetOfVec};
use der::{Decode, Encode};
use x509_cert::attr::Attribute;
use x509_cert::ext::Extension;
use x509_cert::name::Name;
use x509_cert::request::{CertReq, CertReqInfo, ExtensionReq, Version};

use super::ext::{self, Capabilities};
use super::{CertError, EntityKind, name, pem};
use crate::dn::Pdn;
use crate::fid::Fid;
use crate::keys::{Algorithm, SigningKey, VerifyingKey};
use crate::session_id::SessionId;

const LABEL: &str = "CERTIFICATE REQUEST";

/// A validated ID-CSR.
///
/// Every value of this type has a valid proof-of-possession signature, a valid
/// pDN subject and capabilities that satisfy the §4.4 constraints for the
/// subject's kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdCsr {
    req: CertReq,
    der: Vec<u8>,
    subject: Pdn,
    key: VerifyingKey,
    caps: Capabilities,
}

impl IdCsr {
    /// Builds and signs an ID-CSR with `key`, requesting `capabilities`.
    ///
    /// # Errors
    ///
    /// [`CertError::Profile`] if the capabilities violate §4.4 for the
    /// subject's kind, or an encoding error.
    pub fn new(
        subject: &Pdn,
        key: &SigningKey,
        capabilities: Capabilities,
    ) -> Result<Self, CertError> {
        capabilities.check_profile(kind_of(subject))?;
        let der = sign(subject, key, capabilities)?;
        Self::from_der(&der)
    }

    /// Builds the ID-CSR of an actor session with the default actor capabilities.
    ///
    /// # Errors
    ///
    /// As [`IdCsr::new`].
    pub fn actor(fid: &Fid, session_id: SessionId, key: &SigningKey) -> Result<Self, CertError> {
        Self::new(&Pdn::actor(fid, session_id), key, Capabilities::actor())
    }

    /// Builds the ID-CSR of a home server (for its self-signed certificate).
    ///
    /// # Errors
    ///
    /// [`CertError::InvalidSubject`] for an invalid domain, or as [`IdCsr::new`].
    pub fn home_server(domain: &str, key: &SigningKey) -> Result<Self, CertError> {
        let pdn = Pdn::home_server(domain).map_err(CertError::InvalidSubject)?;
        Self::new(&pdn, key, Capabilities::home_server())
    }

    /// Decodes and fully validates a DER ID-CSR.
    ///
    /// # Errors
    ///
    /// Any [`CertError`]: malformed or non-canonical DER, version, algorithm,
    /// subject, extension, profile or signature problems.
    pub fn from_der(der: &[u8]) -> Result<Self, CertError> {
        let req = CertReq::from_der(der)?;
        if req.to_der()? != der {
            return Err(CertError::NotCanonical);
        }
        if req.info.version != Version::V1 {
            return Err(CertError::UnsupportedVersion);
        }
        if Algorithm::from_identifier(&req.algorithm)? != Algorithm::Ed25519 {
            return Err(CertError::Key(crate::keys::KeyError::UnsupportedAlgorithm));
        }
        let subject = name::decode(&req.info.subject, CertError::InvalidSubject)?;
        let parsed = parse_attributes(&req.info.attributes)?;
        let (alt_key, alt_signature) = ext::require_alt(&parsed)?;
        let key = VerifyingKey::from_spki_pair(&req.info.public_key, alt_key)?;
        let caps = parsed.caps;
        caps.check_profile(kind_of(&subject))?;
        // Proof of possession of both keys.
        let ed = key.verify_ed25519(
            &req.info.to_der()?,
            req.signature
                .as_bytes()
                .ok_or(CertError::Key(crate::keys::KeyError::MalformedSignature))?,
        );
        let ml = key.verify_ml_dsa(&without_alt_signature(&req.info)?.to_der()?, alt_signature);
        if ed.is_err() || ml.is_err() {
            return Err(CertError::InvalidSignature);
        }
        Ok(Self {
            req,
            der: der.to_vec(),
            subject,
            key,
            caps,
        })
    }

    /// Decodes a PEM (`CERTIFICATE REQUEST`) ID-CSR.
    ///
    /// # Errors
    ///
    /// [`CertError::Pem`] or as [`IdCsr::from_der`].
    pub fn from_pem(pem: &str) -> Result<Self, CertError> {
        Self::from_der(&pem::decode(pem, LABEL)?)
    }

    /// The DER encoding.
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// The PEM encoding.
    #[must_use]
    pub fn to_pem(&self) -> String {
        pem::encode(LABEL, &self.der)
    }

    /// The requested subject.
    #[must_use]
    pub const fn subject(&self) -> &Pdn {
        &self.subject
    }

    /// The raw subject `Name` as requested.
    pub(super) const fn subject_name(&self) -> &Name {
        &self.req.info.subject
    }

    /// The entity's public identity key.
    #[must_use]
    pub const fn public_key(&self) -> &VerifyingKey {
        &self.key
    }

    /// The requested `basicConstraints` and `keyUsage`.
    #[must_use]
    pub const fn capabilities(&self) -> &Capabilities {
        &self.caps
    }

    /// Whether the request is for an actor or a home server.
    #[must_use]
    pub fn kind(&self) -> EntityKind {
        kind_of(&self.subject)
    }

    /// The session ID, for an actor request.
    #[must_use]
    pub fn session_id(&self) -> Option<&SessionId> {
        self.subject.session_id()
    }

    /// The federation ID, for an actor request.
    #[must_use]
    pub fn fid(&self) -> Option<&Fid> {
        self.subject.uid()
    }
}

pub(super) fn kind_of(pdn: &Pdn) -> EntityKind {
    if pdn.is_actor() {
        EntityKind::Actor
    } else {
        EntityKind::HomeServer
    }
}

fn parse_attributes(attrs: &SetOfVec<Attribute>) -> Result<ext::Parsed, CertError> {
    let mut exts: Option<Vec<Extension>> = None;
    for a in attrs.iter() {
        if a.oid != const_oid::db::rfc5912::ID_EXTENSION_REQ {
            return Err(CertError::UnsupportedRequestAttribute);
        }
        let mut values = a.values.iter();
        let (Some(v), None) = (values.next(), values.next()) else {
            return Err(CertError::MalformedExtension("extensionRequest"));
        };
        if exts.is_some() {
            return Err(CertError::UnsupportedRequestAttribute);
        }
        exts = Some(
            v.decode_as::<Vec<Extension>>()
                .map_err(|_| CertError::MalformedExtension("extensionRequest"))?,
        );
    }
    ext::parse(&exts.unwrap_or_default())
}

fn info_with(
    subject: &Pdn,
    key: &VerifyingKey,
    exts: Vec<Extension>,
) -> Result<CertReqInfo, CertError> {
    let mut attributes = SetOfVec::new();
    if !exts.is_empty() {
        attributes
            .insert(Attribute::try_from(ExtensionReq(exts))?)
            .map_err(CertError::Der)?;
    }
    Ok(CertReqInfo {
        version: Version::V1,
        subject: name::encode(subject)?,
        public_key: key.to_spki(),
        attributes,
    })
}

/// The request info without the `altSignatureValue` extension: what the ML-DSA signature covers.
fn without_alt_signature(info: &CertReqInfo) -> Result<CertReqInfo, CertError> {
    let mut attributes = SetOfVec::new();
    for a in info.attributes.iter() {
        let mut a = a.clone();
        if a.oid == const_oid::db::rfc5912::ID_EXTENSION_REQ {
            let exts: Vec<Extension> = a
                .values
                .iter()
                .next()
                .ok_or(CertError::MalformedExtension("extensionRequest"))?
                .decode_as()
                .map_err(|_| CertError::MalformedExtension("extensionRequest"))?;
            a = Attribute::try_from(ExtensionReq(ext::without_alt_signature(&exts)))?;
        }
        attributes.insert(a).map_err(CertError::Der)?;
    }
    Ok(CertReqInfo {
        attributes,
        ..info.clone()
    })
}

/// Builds and signs the DER of a request without validating the capabilities.
pub(super) fn sign(
    subject: &Pdn,
    key: &SigningKey,
    caps: Capabilities,
) -> Result<Vec<u8>, CertError> {
    let vk = key.verifying_key();
    let mut exts = ext::capability_extensions(caps)?;
    exts.extend(ext::alt_key_extensions(&vk)?);
    let alt = key.sign_ml_dsa(&info_with(subject, &vk, exts.clone())?.to_der()?);
    exts.push(ext::alt_signature_extension(&alt)?);
    let info = info_with(subject, &vk, exts)?;
    let sig = key.sign_ed25519(&info.to_der()?);
    let req = CertReq {
        info,
        algorithm: Algorithm::Ed25519.identifier(),
        signature: BitString::from_bytes(&sig)?,
    };
    Ok(req.to_der()?)
}
