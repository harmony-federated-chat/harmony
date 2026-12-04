// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! ID-Certs (core §4.3 and §4.4).
//!
//! An ID-Cert is an X.509 v3 certificate with version `v3`, a positive serial
//! number, an Ed25519 signature (RFC 8410), issuer and subject pDNs, a
//! validity period, the subject's Ed25519 key, and the extensions of
//! [`ext`](super::ext). The issuer is always a home server: a home server's own
//! certificate is self-signed, an actor's certificate is signed by the home
//! server's key.

use der::asn1::{BitString, GeneralizedTime, UtcTime};
use der::{DateTime, Decode, Encode};
use std::time::Duration;
use x509_cert::Certificate;
use x509_cert::TbsCertificate;
use x509_cert::certificate::Version;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::{Time, Validity};

use super::csr::kind_of;
use super::ext::{self, Capabilities};
use super::{CertError, EntityKind, IdCsr, Serial, ValidityPeriod, name, pem};
use crate::dn::Pdn;
use crate::fid::Fid;
use crate::keys::{Algorithm, Signature, SigningKey, VerifyingKey};
use crate::session_id::SessionId;

const LABEL: &str = "CERTIFICATE";

/// A validated ID-Cert.
///
/// Every value satisfies the structural rules of §4.3 and §4.4. Whether it was
/// signed by the right home server and is valid *now* is checked by
/// [`IdCert::verify_self_signed`] and [`IdCert::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdCert {
    cert: Certificate,
    der: Vec<u8>,
    subject: Pdn,
    issuer: Pdn,
    key: VerifyingKey,
    serial: Serial,
    validity: ValidityPeriod,
    caps: Capabilities,
    signature: Signature,
    subject_key_id: Option<Vec<u8>>,
    authority_key_id: Option<Vec<u8>>,
}

fn to_time(secs: u64) -> Result<Time, CertError> {
    let dt = DateTime::from_unix_duration(Duration::from_secs(secs))
        .map_err(|_| CertError::InvalidTime)?;
    // RFC 5280 §4.1.2.5: UTCTime through 2049, GeneralizedTime from 2050.
    Ok(if dt.year() < 2050 {
        Time::UtcTime(UtcTime::from_date_time(dt).map_err(|_| CertError::InvalidTime)?)
    } else {
        Time::GeneralTime(GeneralizedTime::from_date_time(dt))
    })
}

fn from_time(t: Time) -> Result<u64, CertError> {
    // RFC 5280 §4.1.2.5.2: GeneralizedTime only from 2050 on.
    if let Time::GeneralTime(g) = t
        && g.to_date_time().year() < 2050
    {
        return Err(CertError::InvalidTime);
    }
    Ok(t.to_unix_duration().as_secs())
}

impl IdCert {
    /// Issues the self-signed certificate of a home server from its own CSR.
    ///
    /// # Errors
    ///
    /// [`CertError::WrongKind`] if `csr` is not a home server request,
    /// [`CertError::KeyMismatch`] if `key` is not the CSR's key,
    /// [`CertError::InvalidValidity`] for an inverted period.
    #[allow(clippy::needless_pass_by_value)] // consumed conceptually: one serial per certificate
    pub fn self_sign(
        csr: &IdCsr,
        key: &SigningKey,
        serial: Serial,
        validity: ValidityPeriod,
    ) -> Result<Self, CertError> {
        if csr.kind() != EntityKind::HomeServer {
            return Err(CertError::WrongKind);
        }
        if key.verifying_key() != *csr.public_key() {
            return Err(CertError::KeyMismatch);
        }
        let subject = csr.subject_name().clone();
        issue_inner(csr, subject, key, None, &serial, validity)
    }

    /// Issues an actor certificate from a validated CSR, signed by the home
    /// server (§6.7, §9.1).
    ///
    /// Checked here: the CSR is for an actor; `issuer_cert` is a home server
    /// certificate valid at `now` and `issuer_key` is its key; the subject's
    /// `dc` components equal the issuer's (§4.3); the validity period is
    /// inside the issuer's (§4.3, §14.1). The caller must make sure the serial
    /// is unique and the session ID is unused (§3.2, §4.3) and has already
    /// authorised the request (§6.7).
    ///
    /// # Errors
    ///
    /// The matching [`CertError`] variant.
    #[allow(clippy::needless_pass_by_value)] // consumed conceptually: one serial per certificate
    pub fn issue(
        csr: &IdCsr,
        issuer_cert: &Self,
        issuer_key: &SigningKey,
        serial: Serial,
        validity: ValidityPeriod,
        now: u64,
    ) -> Result<Self, CertError> {
        if csr.kind() != EntityKind::Actor || issuer_cert.kind() != EntityKind::HomeServer {
            return Err(CertError::WrongKind);
        }
        if issuer_key.verifying_key() != issuer_cert.key {
            return Err(CertError::KeyMismatch);
        }
        issuer_cert.validity.check_at(now)?;
        if csr.subject().domain_components() != issuer_cert.subject.domain_components() {
            return Err(CertError::DomainComponentMismatch);
        }
        if validity.not_before < issuer_cert.validity.not_before
            || validity.not_after > issuer_cert.validity.not_after
        {
            return Err(CertError::ValidityOutsideIssuer);
        }
        issue_inner(
            csr,
            issuer_cert.cert.tbs_certificate.subject.clone(),
            issuer_key,
            Some(issuer_cert),
            &serial,
            validity,
        )
    }

    /// Decodes and structurally validates a DER ID-Cert (§4.3, §4.4). The
    /// signature is not checked; see [`IdCert::verify`].
    ///
    /// # Errors
    ///
    /// Any [`CertError`].
    pub fn from_der(der: &[u8]) -> Result<Self, CertError> {
        let cert = Certificate::from_der(der)?;
        if cert.to_der()? != der {
            return Err(CertError::NotCanonical);
        }
        let tbs = &cert.tbs_certificate;
        if tbs.version != Version::V3 {
            return Err(CertError::UnsupportedVersion);
        }
        let serial = Serial::from_be_bytes(tbs.serial_number.as_bytes())?;
        if Algorithm::from_identifier(&tbs.signature)? != Algorithm::Ed25519 {
            return Err(CertError::Key(crate::keys::KeyError::UnsupportedAlgorithm));
        }
        if tbs.signature != cert.signature_algorithm {
            return Err(CertError::SignatureAlgorithmMismatch);
        }
        if tbs.issuer_unique_id.is_some() || tbs.subject_unique_id.is_some() {
            return Err(CertError::UniqueIdPresent);
        }
        let subject = name::decode(&tbs.subject, CertError::InvalidSubject)?;
        let issuer = name::decode(&tbs.issuer, CertError::InvalidIssuer)?;
        if issuer.is_actor() {
            return Err(CertError::IssuerNotHomeServer);
        }
        if issuer.domain_components() != subject.domain_components() {
            return Err(CertError::DomainComponentMismatch);
        }
        let validity = ValidityPeriod {
            not_before: from_time(tbs.validity.not_before)?,
            not_after: from_time(tbs.validity.not_after)?,
        };
        if validity.not_before > validity.not_after {
            return Err(CertError::InvalidValidity);
        }
        let exts = tbs
            .extensions
            .as_deref()
            .ok_or(CertError::MissingExtensions)?;
        let parsed = ext::parse(exts)?;
        let (alt_key, alt_signature) = ext::require_alt(&parsed)?;
        let key = VerifyingKey::from_spki_pair(&tbs.subject_public_key_info, alt_key)?;
        let kind = kind_of(&subject);
        parsed.caps.check_profile(kind)?;
        if kind == EntityKind::HomeServer && (tbs.issuer != tbs.subject || issuer != subject) {
            return Err(CertError::NotSelfSigned);
        }
        let signature = Signature::from_parts(
            cert.signature
                .as_bytes()
                .ok_or(CertError::Key(crate::keys::KeyError::MalformedSignature))?,
            alt_signature,
        )?;
        Ok(Self {
            subject,
            issuer,
            key,
            serial,
            validity,
            caps: parsed.caps,
            signature,
            subject_key_id: parsed.subject_key_id,
            authority_key_id: parsed.authority_key_id,
            der: der.to_vec(),
            cert,
        })
    }

    /// Decodes a PEM (`CERTIFICATE`) ID-Cert.
    ///
    /// # Errors
    ///
    /// [`CertError::Pem`] or as [`IdCert::from_der`].
    pub fn from_pem(pem: &str) -> Result<Self, CertError> {
        Self::from_der(&pem::decode(pem, LABEL)?)
    }

    /// Checks a home server certificate: structurally valid (by construction),
    /// valid at `now`, and signed by its own key.
    ///
    /// # Errors
    ///
    /// [`CertError::WrongKind`] for an actor certificate, time errors, or
    /// [`CertError::InvalidSignature`].
    pub fn verify_self_signed(&self, now: u64) -> Result<(), CertError> {
        if self.kind() != EntityKind::HomeServer {
            return Err(CertError::WrongKind);
        }
        self.validity.check_at(now)?;
        self.verify_signature(&self.key)
    }

    /// Checks this certificate against the certificate of its issuer, as
    /// every receiver of an ID-Cert must (§4.1): the issuer is a home server
    /// certificate that itself verifies at `now`, names and key identifiers
    /// match, the signature is valid, this certificate is valid at `now` and
    /// its period lies inside the issuer's.
    ///
    /// # Errors
    ///
    /// The matching [`CertError`] variant.
    pub fn verify(&self, issuer: &Self, now: u64) -> Result<(), CertError> {
        if issuer.kind() != EntityKind::HomeServer {
            return Err(CertError::IssuerNotHomeServer);
        }
        if self.kind() == EntityKind::HomeServer {
            return Err(CertError::NotSelfSigned);
        }
        if self.cert.tbs_certificate.issuer != issuer.cert.tbs_certificate.subject
            || self.issuer != issuer.subject
        {
            return Err(CertError::IssuerMismatch);
        }
        if let (Some(a), Some(s)) = (&self.authority_key_id, &issuer.subject_key_id)
            && a != s
        {
            return Err(CertError::IssuerMismatch);
        }
        issuer.validity.check_at(now)?;
        self.validity.check_at(now)?;
        if self.validity.not_before < issuer.validity.not_before
            || self.validity.not_after > issuer.validity.not_after
        {
            return Err(CertError::ValidityOutsideIssuer);
        }
        self.verify_signature(&issuer.key)
    }

    /// Both signatures must verify: the Ed25519 one over the whole
    /// `TBSCertificate`, the ML-DSA one in `altSignatureValue` over the
    /// `TBSCertificate` without that extension.
    fn verify_signature(&self, key: &VerifyingKey) -> Result<(), CertError> {
        let tbs = &self.cert.tbs_certificate;
        let ed = key.verify_ed25519(&tbs.to_der()?, &self.signature.ed25519_bytes());
        let ml = key.verify_ml_dsa(
            &without_alt_signature(tbs).to_der()?,
            self.signature.ml_dsa_bytes(),
        );
        if ed.is_ok() && ml.is_ok() {
            Ok(())
        } else {
            Err(CertError::InvalidSignature)
        }
    }

    /// Whether `self` renews `old` in the sense of §9.1: same subject (and so
    /// the same session ID) and the same key, with a different serial.
    #[must_use]
    pub fn renews(&self, old: &Self) -> bool {
        self.subject == old.subject && self.key == old.key && self.serial != old.serial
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

    /// The subject pDN.
    #[must_use]
    pub const fn subject(&self) -> &Pdn {
        &self.subject
    }

    /// The issuer pDN (the home server).
    #[must_use]
    pub const fn issuer(&self) -> &Pdn {
        &self.issuer
    }

    /// The subject's public identity key.
    #[must_use]
    pub const fn public_key(&self) -> &VerifyingKey {
        &self.key
    }

    /// The serial number.
    #[must_use]
    pub const fn serial(&self) -> &Serial {
        &self.serial
    }

    /// The validity period.
    #[must_use]
    pub const fn validity(&self) -> ValidityPeriod {
        self.validity
    }

    /// `basicConstraints` and `keyUsage`.
    #[must_use]
    pub const fn capabilities(&self) -> &Capabilities {
        &self.caps
    }

    /// Whether this is an actor or a home server certificate.
    #[must_use]
    pub fn kind(&self) -> EntityKind {
        kind_of(&self.subject)
    }

    /// The session ID, for an actor certificate.
    #[must_use]
    pub fn session_id(&self) -> Option<&SessionId> {
        self.subject.session_id()
    }

    /// The domain the certificate is for: the `dc` components of its subject, most specific
    /// label first, joined by dots (`chat.example.com`).
    #[must_use]
    pub fn domain(&self) -> String {
        self.subject.domain_components().join(".")
    }

    /// The federation ID, for an actor certificate.
    #[must_use]
    pub fn fid(&self) -> Option<&Fid> {
        self.subject.uid()
    }

    /// The raw certificate, for tests that need to tamper with it.
    #[cfg(test)]
    pub(super) const fn raw(&self) -> &Certificate {
        &self.cert
    }
}

fn issue_inner(
    csr: &IdCsr,
    issuer_name: Name,
    issuer_key: &SigningKey,
    issuer_cert: Option<&IdCert>,
    serial: &Serial,
    validity: ValidityPeriod,
) -> Result<IdCert, CertError> {
    if validity.not_before > validity.not_after {
        return Err(CertError::InvalidValidity);
    }
    let mut extensions = ext::capability_extensions(*csr.capabilities())?;
    extensions.push(ext::subject_key_id_extension(&ext::key_identifier(
        csr.public_key(),
    ))?);
    if let Some(issuer) = issuer_cert {
        let id = issuer
            .subject_key_id
            .clone()
            .unwrap_or_else(|| ext::key_identifier(&issuer.key));
        extensions.push(ext::authority_key_id_extension(&id)?);
    }
    extensions.extend(ext::alt_key_extensions(csr.public_key())?);
    let alg = Algorithm::Ed25519.identifier();
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(serial.as_be_bytes())?,
        signature: alg,
        issuer: issuer_name,
        validity: Validity {
            not_before: to_time(validity.not_before)?,
            not_after: to_time(validity.not_after)?,
        },
        subject: csr.subject_name().clone(),
        subject_public_key_info: csr.public_key().to_spki(),
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    };
    IdCert::from_der(&sign_tbs_der(tbs, issuer_key)?)
}

/// The `TBSCertificate` without its `altSignatureValue` extension: what the ML-DSA signature covers.
fn without_alt_signature(tbs: &TbsCertificate) -> TbsCertificate {
    let mut stripped = tbs.clone();
    stripped.extensions = tbs.extensions.as_deref().map(ext::without_alt_signature);
    stripped
}

/// Adds the ML-DSA `altSignatureValue` to `tbs` (replacing an old one), then signs the whole with
/// Ed25519, as the certificate's own signature.
fn sign_tbs_der(mut tbs: TbsCertificate, key: &SigningKey) -> Result<Vec<u8>, CertError> {
    if tbs.extensions.is_some() {
        let mut stripped = without_alt_signature(&tbs);
        let alt = key.sign_ml_dsa(&stripped.to_der()?);
        let mut exts = stripped.extensions.take().unwrap_or_default();
        exts.push(ext::alt_signature_extension(&alt)?);
        tbs.extensions = Some(exts);
    }
    let sig = key.sign_ed25519(&tbs.to_der()?);
    Ok(Certificate {
        signature_algorithm: tbs.signature.clone(),
        tbs_certificate: tbs,
        signature: BitString::from_bytes(&sig)?,
    }
    .to_der()?)
}

#[cfg(test)]
pub(super) fn tests_time(secs: u64) -> Time {
    to_time(secs).unwrap()
}

/// Signs an arbitrary (possibly invalid) TBS certificate; for negative tests.
#[cfg(test)]
pub(super) fn sign_tbs(tbs: TbsCertificate, key: &SigningKey) -> Vec<u8> {
    sign_tbs_der(tbs, key).unwrap()
}
