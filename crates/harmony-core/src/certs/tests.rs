// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

use const_oid::AssociatedOid;
use der::asn1::OctetString;
use der::flagset::FlagSet;
use der::{Decode, Encode, Tagged};
use x509_cert::TbsCertificate;
use x509_cert::certificate::Version;
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::{BasicConstraints as X509Bc, KeyUsage, KeyUsages};
use x509_cert::request::CertReq;

use super::cert::sign_tbs;
use super::*;
use crate::dn::DnError;
use crate::keys::{KeyError, SigningKey};
use crate::test_utils::{self, Actor, HomeServer, NOW};

const DAY: u64 = 24 * 3600;

fn hs_key() -> SigningKey {
    SigningKey::from_test_seed([1; 32])
}

fn hs() -> HomeServer {
    test_utils::home_server_with_key(hs_key(), "example.com")
}

fn actor(hs: &mut HomeServer) -> Actor {
    hs.issue_actor_with_key(
        SigningKey::from_test_seed([2; 32]),
        "xenia@example.com",
        "laptop-1",
    )
}

fn pdn(s: &str) -> Pdn {
    s.parse().unwrap()
}

use crate::dn::Pdn;

/// Re-signs a modified TBS of `base` with `key` and decodes it.
fn tamper(
    base: &IdCert,
    key: &SigningKey,
    f: impl FnOnce(&mut TbsCertificate),
) -> Result<IdCert, CertError> {
    let mut tbs = base.raw().tbs_certificate.clone();
    f(&mut tbs);
    IdCert::from_der(&sign_tbs(tbs, key))
}

fn ext_of(tbs: &mut TbsCertificate, oid: const_oid::ObjectIdentifier) -> &mut Extension {
    tbs.extensions
        .as_mut()
        .unwrap()
        .iter_mut()
        .find(|e| e.extn_id == oid)
        .unwrap()
}

fn set_ku(tbs: &mut TbsCertificate, bits: u16) {
    ext_of(tbs, KeyUsage::OID).extn_value = OctetString::new(
        KeyUsage(FlagSet::<KeyUsages>::new(bits).unwrap())
            .to_der()
            .unwrap(),
    )
    .unwrap();
}

fn set_bc(tbs: &mut TbsCertificate, ca: bool, path_len: Option<u8>) {
    ext_of(tbs, X509Bc::OID).extn_value = OctetString::new(
        X509Bc {
            ca,
            path_len_constraint: path_len,
        }
        .to_der()
        .unwrap(),
    )
    .unwrap();
}

// ---------------------------------------------------------------- keys + CSR

// §4.1: an ID-CSR is a PKCS #10 request signed with the entity's identity key.
#[test]
fn actor_csr_roundtrip() {
    let key = SigningKey::from_test_seed([2; 32]);
    let csr = IdCsr::actor(
        &"xenia@example.com".parse().unwrap(),
        "laptop-1".parse().unwrap(),
        &key,
    )
    .unwrap();
    assert_eq!(csr.kind(), EntityKind::Actor);
    assert_eq!(csr.fid().unwrap().to_string(), "xenia@example.com");
    assert_eq!(csr.session_id().unwrap().as_str(), "laptop-1");
    assert_eq!(csr.public_key(), &key.verifying_key());
    assert_eq!(csr.capabilities(), &Capabilities::actor());
    assert_eq!(IdCsr::from_der(csr.as_der()).unwrap(), csr);
    let pem = csr.to_pem();
    assert!(pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----\n"));
    assert_eq!(IdCsr::from_pem(&pem).unwrap(), csr);
    // RFC 2986: version v1 (0), RFC 8410: Ed25519 without parameters.
    let req = CertReq::from_der(csr.as_der()).unwrap();
    assert_eq!(req.info.version, x509_cert::request::Version::V1);
    assert_eq!(req.algorithm, crate::keys::Algorithm::Ed25519.identifier());
}

#[test]
fn home_server_csr_roundtrip() {
    let csr = IdCsr::home_server("chat.example.com", &hs_key()).unwrap();
    assert_eq!(csr.kind(), EntityKind::HomeServer);
    assert_eq!(csr.subject().to_string(), "dc=chat,dc=example,dc=com");
    assert_eq!(csr.session_id(), None);
    assert_eq!(csr.capabilities(), &Capabilities::home_server());
    assert_eq!(IdCsr::from_der(csr.as_der()).unwrap(), csr);
}

// §4.3: Names are encoded most significant first: dc=com, dc=example, ..., cn last.
#[test]
fn name_encoding_order_and_types() {
    let csr = IdCsr::home_server("chat.example.com", &hs_key()).unwrap();
    let req = CertReq::from_der(csr.as_der()).unwrap();
    let dcs: Vec<String> = req
        .info
        .subject
        .0
        .iter()
        .map(|r| String::from_utf8(r.0.iter().next().unwrap().value.value().to_vec()).unwrap())
        .collect();
    assert_eq!(dcs, ["com", "example", "chat"]);
    let mut h = hs();
    let a = actor(&mut h);
    let rdns = &a.csr.subject_name().0;
    let oids: Vec<String> = rdns
        .iter()
        .map(|r| r.0.iter().next().unwrap().oid.to_string())
        .collect();
    assert_eq!(
        oids,
        [
            "0.9.2342.19200300.100.1.25",
            "0.9.2342.19200300.100.1.25",
            "0.9.2342.19200300.100.1.44",
            "0.9.2342.19200300.100.1.1",
            "2.5.4.3"
        ]
    );
    // §3.2: the session ID is an IA5String.
    let sid = rdns[2].0.iter().next().unwrap();
    assert_eq!(sid.value.tag(), der::Tag::Ia5String);
}

// §4.4 (MUST): actor: CA false or omitted, no keyCertSign, digitalSignature OR contentCommitment.
#[test]
fn csr_actor_capability_rules() {
    let key = SigningKey::from_test_seed([2; 32]);
    let subject = pdn("cn=xenia,UID=xenia@example.com,uniqueIdentifier=s1,dc=example,dc=com");
    let mk = |bc, ku| {
        IdCsr::new(
            &subject,
            &key,
            Capabilities {
                basic_constraints: bc,
                key_usage: ku,
            },
        )
    };
    let not_ca = Some(BasicConstraints {
        ca: false,
        path_len: None,
    });
    let ds = Some(KeyUsageFlags::DIGITAL_SIGNATURE);
    let cc = Some(KeyUsageFlags::CONTENT_COMMITMENT);
    assert!(mk(not_ca, ds).is_ok());
    assert!(mk(None, ds).is_ok(), "basicConstraints may be omitted");
    assert!(mk(not_ca, cc).is_ok(), "contentCommitment alone suffices");
    assert!(
        mk(
            not_ca,
            Some(KeyUsageFlags::DIGITAL_SIGNATURE | KeyUsageFlags::KEY_ENCIPHERMENT)
        )
        .is_ok()
    );
    let ca = Some(BasicConstraints {
        ca: true,
        path_len: None,
    });
    assert!(matches!(mk(ca, ds), Err(CertError::Profile(_))));
    let ca0 = Some(BasicConstraints {
        ca: true,
        path_len: Some(0),
    });
    assert!(matches!(mk(ca0, ds), Err(CertError::Profile(_))));
    assert!(matches!(mk(not_ca, None), Err(CertError::Profile(_))));
    assert!(matches!(
        mk(not_ca, Some(KeyUsageFlags::EMPTY)),
        Err(CertError::Profile(_))
    ));
    assert!(matches!(
        mk(not_ca, Some(KeyUsageFlags::KEY_ENCIPHERMENT)),
        Err(CertError::Profile(_))
    ));
    assert!(matches!(
        mk(
            not_ca,
            Some(KeyUsageFlags::DIGITAL_SIGNATURE | KeyUsageFlags::KEY_CERT_SIGN)
        ),
        Err(CertError::Profile(_))
    ));
}

// §4.4 (MUST): home server: CA true, path length present and 0, keyCertSign.
#[test]
fn csr_home_server_capability_rules() {
    let key = hs_key();
    let subject = pdn("dc=example,dc=com");
    let mk = |bc, ku| {
        IdCsr::new(
            &subject,
            &key,
            Capabilities {
                basic_constraints: bc,
                key_usage: ku,
            },
        )
    };
    let ca0 = Some(BasicConstraints {
        ca: true,
        path_len: Some(0),
    });
    let cert_sign = Some(KeyUsageFlags::KEY_CERT_SIGN);
    assert!(mk(ca0, cert_sign).is_ok());
    assert!(matches!(mk(None, cert_sign), Err(CertError::Profile(_))));
    assert!(matches!(
        mk(
            Some(BasicConstraints {
                ca: false,
                path_len: None
            }),
            cert_sign
        ),
        Err(CertError::Profile(_))
    ));
    assert!(matches!(
        mk(
            Some(BasicConstraints {
                ca: true,
                path_len: None
            }),
            cert_sign
        ),
        Err(CertError::Profile(_))
    ));
    assert!(matches!(
        mk(
            Some(BasicConstraints {
                ca: true,
                path_len: Some(1)
            }),
            cert_sign
        ),
        Err(CertError::Profile(_))
    ));
    assert!(matches!(
        mk(ca0, Some(KeyUsageFlags::DIGITAL_SIGNATURE)),
        Err(CertError::Profile(_))
    ));
    assert!(matches!(mk(ca0, None), Err(CertError::Profile(_))));
}

// §4.4 applies on receipt too: a correctly signed CSR with bad capabilities is refused.
#[test]
fn csr_from_der_enforces_capabilities() {
    let key = SigningKey::from_test_seed([2; 32]);
    let subject = pdn("cn=xenia,UID=xenia@example.com,uniqueIdentifier=s1,dc=example,dc=com");
    let bad = Capabilities {
        basic_constraints: Some(BasicConstraints {
            ca: true,
            path_len: Some(0),
        }),
        key_usage: Some(KeyUsageFlags::KEY_CERT_SIGN),
    };
    let der = super::csr::sign(&subject, &key, bad).unwrap();
    assert!(matches!(IdCsr::from_der(&der), Err(CertError::Profile(_))));
}

// §4.1: the CSR is signed with the entity's private identity key (proof of possession).
#[test]
fn csr_signature_must_verify() {
    let key = SigningKey::from_test_seed([2; 32]);
    let csr = IdCsr::actor(
        &"xenia@example.com".parse().unwrap(),
        "s1".parse().unwrap(),
        &key,
    )
    .unwrap();
    // Flipping a bit of the signature.
    let mut der = csr.as_der().to_vec();
    *der.last_mut().unwrap() ^= 1;
    assert_eq!(IdCsr::from_der(&der), Err(CertError::InvalidSignature));
    // Changing the signed content (the session ID text) breaks the signature.
    let mut der = csr.as_der().to_vec();
    let pos = der.windows(2).position(|w| w == b"s1").unwrap();
    der[pos + 1] = b'2';
    assert_eq!(IdCsr::from_der(&der), Err(CertError::InvalidSignature));
    // Signed by a different key than the one in the request.
    let other = SigningKey::from_test_seed([9; 32]);
    let mut req = CertReq::from_der(csr.as_der()).unwrap();
    let sig = other.sign(&req.info.to_der().unwrap());
    req.signature = der::asn1::BitString::from_bytes(&sig.to_bytes()).unwrap();
    assert_eq!(
        IdCsr::from_der(&req.to_der().unwrap()),
        Err(CertError::InvalidSignature)
    );
}

#[test]
fn csr_rejects_malformed_input() {
    let key = SigningKey::from_test_seed([2; 32]);
    let csr = IdCsr::actor(
        &"xenia@example.com".parse().unwrap(),
        "s1".parse().unwrap(),
        &key,
    )
    .unwrap();
    let mut trailing = csr.as_der().to_vec();
    trailing.push(0);
    assert!(matches!(IdCsr::from_der(&trailing), Err(CertError::Der(_))));
    assert!(matches!(IdCsr::from_der(&[]), Err(CertError::Der(_))));
    assert!(matches!(
        IdCsr::from_der(&csr.as_der()[..20]),
        Err(CertError::Der(_))
    ));
    // A certificate is not a request.
    let mut h = hs();
    let a = actor(&mut h);
    assert!(IdCsr::from_pem(&a.cert.to_pem()).is_err());
    assert_eq!(IdCsr::from_pem("junk"), Err(CertError::Pem));
    let two = format!("{}{}", csr.to_pem(), csr.to_pem());
    assert_eq!(IdCsr::from_pem(&two), Err(CertError::Pem));
}

// ---------------------------------------------------------------- certificates

// §4.3, §4.4: the home server certificate is self-signed, a CA with path length 0.
#[test]
fn home_server_cert_profile() {
    let h = hs();
    let c = &h.cert;
    assert_eq!(c.kind(), EntityKind::HomeServer);
    assert_eq!(c.subject(), c.issuer());
    assert_eq!(c.subject().to_string(), "dc=example,dc=com");
    assert_eq!(c.capabilities(), &Capabilities::home_server());
    assert_eq!(c.serial().as_be_bytes(), [1]);
    assert_eq!(c.session_id(), None);
    assert_eq!(c.fid(), None);
    assert_eq!(c.public_key(), &hs_key().verifying_key());
    c.verify_self_signed(NOW).unwrap();
    // X.509 v3, critical basicConstraints and keyUsage (§4.4).
    let raw = c.raw();
    assert_eq!(raw.tbs_certificate.version, Version::V3);
    for e in raw.tbs_certificate.extensions.as_ref().unwrap() {
        if e.extn_id == X509Bc::OID || e.extn_id == KeyUsage::OID {
            assert!(e.critical);
        }
    }
}

// §4.3: an actor certificate exposes the FID and session ID, and chains to the home server.
#[test]
fn actor_cert_profile_and_chain() {
    let mut h = hs();
    let a = actor(&mut h);
    let c = &a.cert;
    assert_eq!(c.kind(), EntityKind::Actor);
    assert_eq!(c.fid().unwrap().to_string(), "xenia@example.com");
    assert_eq!(c.session_id().unwrap().as_str(), "laptop-1");
    assert_eq!(c.issuer(), h.cert.subject());
    assert_eq!(c.public_key(), &a.key.verifying_key());
    assert_eq!(c.serial().as_be_bytes(), [2]);
    assert_eq!(c.validity().not_after - c.validity().not_before, 30 * DAY);
    assert_eq!(c.capabilities(), &Capabilities::actor());
    c.verify(&h.cert, NOW + 1).unwrap();
    // Subject DN of the cert is the CSR's.
    assert_eq!(c.subject(), a.csr.subject());
    assert_eq!(c.raw().tbs_certificate.subject, *a.csr.subject_name());
}

#[test]
fn der_and_pem_roundtrip() {
    let mut h = hs();
    let a = actor(&mut h);
    for c in [&h.cert, &a.cert] {
        assert_eq!(&IdCert::from_der(c.as_der()).unwrap(), c);
        let pem = c.to_pem();
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert_eq!(&IdCert::from_pem(&pem).unwrap(), c);
    }
    assert_eq!(IdCert::from_pem(&a.csr.to_pem()), Err(CertError::Pem));
    let two = format!("{}{}", a.cert.to_pem(), a.cert.to_pem());
    assert_eq!(IdCert::from_pem(&two), Err(CertError::Pem));
    let mut trailing = a.cert.as_der().to_vec();
    trailing.push(0);
    assert!(IdCert::from_der(&trailing).is_err());
}

// §4.1 (MUST inspect): validity period.
#[test]
fn validity_is_checked_at_the_given_time() {
    let mut h = hs();
    let a = actor(&mut h);
    let v = a.cert.validity();
    a.cert.verify(&h.cert, v.not_before).unwrap();
    a.cert.verify(&h.cert, v.not_after).unwrap();
    assert_eq!(
        a.cert.verify(&h.cert, v.not_before - 1),
        Err(CertError::NotYetValid)
    );
    assert_eq!(
        a.cert.verify(&h.cert, v.not_after + 1),
        Err(CertError::Expired)
    );
    assert_eq!(
        h.cert.verify_self_signed(NOW - 1),
        Err(CertError::NotYetValid)
    );
    assert_eq!(
        h.cert.verify_self_signed(h.cert.validity().not_after + 1),
        Err(CertError::Expired)
    );
}

// §4.1 (MUST inspect): the signature must match the contents.
#[test]
fn signature_must_match() {
    let mut h = hs();
    let a = actor(&mut h);
    let mut der = a.cert.as_der().to_vec();
    *der.last_mut().unwrap() ^= 1;
    let c = IdCert::from_der(&der).unwrap();
    assert_eq!(c.verify(&h.cert, NOW), Err(CertError::InvalidSignature));
    // Altered content, structurally still fine: another session ID of the same length.
    let mut der = a.cert.as_der().to_vec();
    let pos = der.windows(8).position(|w| w == b"laptop-1").unwrap();
    der[pos + 7] = b'2';
    let c = IdCert::from_der(&der).unwrap();
    assert_eq!(c.verify(&h.cert, NOW), Err(CertError::InvalidSignature));
    // Self-signed certificate with a foreign signature.
    let evil = SigningKey::from_test_seed([66; 32]);
    let forged = tamper(&h.cert, &evil, |_| {}).unwrap();
    assert_eq!(
        forged.verify_self_signed(NOW),
        Err(CertError::InvalidSignature)
    );
}

// §4.3: issuer = the home server certificate; wrong issuers are refused.
#[test]
fn wrong_issuer_is_refused() {
    let mut h = hs();
    let a = actor(&mut h);
    // Same domain, different key (a rogue server).
    let rogue =
        test_utils::home_server_with_key(SigningKey::from_test_seed([5; 32]), "example.com");
    assert_eq!(
        a.cert.verify(&rogue.cert, NOW),
        Err(CertError::IssuerMismatch)
    );
    // Another domain.
    let other =
        test_utils::home_server_with_key(SigningKey::from_test_seed([6; 32]), "example.org");
    assert_eq!(
        a.cert.verify(&other.cert, NOW),
        Err(CertError::IssuerMismatch)
    );
    // An actor certificate cannot be an issuer.
    assert_eq!(
        a.cert.verify(&a.cert, NOW),
        Err(CertError::IssuerNotHomeServer)
    );
    // A home server certificate is verified with `verify_self_signed`.
    assert_eq!(h.cert.verify(&h.cert, NOW), Err(CertError::NotSelfSigned));
    assert_eq!(a.cert.verify_self_signed(NOW), Err(CertError::WrongKind));
    // Same names, key identifiers stripped, wrong key: the signature check catches it.
    let rogue_key = SigningKey::from_test_seed([5; 32]);
    let stripped = tamper(&a.cert, &rogue_key, |t| {
        t.extensions
            .as_mut()
            .unwrap()
            .retain(ExtExt::extn_critical_or_basic);
    })
    .unwrap();
    assert_eq!(
        stripped.verify(&h.cert, NOW),
        Err(CertError::InvalidSignature)
    );
}

trait ExtExt {
    fn extn_critical_or_basic(&self) -> bool;
}
impl ExtExt for Extension {
    fn extn_critical_or_basic(&self) -> bool {
        self.critical
            || self.extn_id == ext::ALT_PUBLIC_KEY_OID
            || self.extn_id == ext::ALT_SIGNATURE_ALGORITHM_OID
    }
}

// §4.3: validity "MUST NOT be after expiry of the home server's root certificate"
// and "MUST NOT be before the home server's root certificate was generated".
#[test]
fn issue_bounds_validity_by_issuer() {
    let h = hs();
    let csr = IdCsr::actor(
        &"xenia@example.com".parse().unwrap(),
        "s1".parse().unwrap(),
        &SigningKey::from_test_seed([2; 32]),
    )
    .unwrap();
    let hv = h.cert.validity();
    let go = |nb, na| {
        IdCert::issue(
            &csr,
            &h.cert,
            &h.key,
            Serial::try_from(9).unwrap(),
            ValidityPeriod {
                not_before: nb,
                not_after: na,
            },
            NOW,
        )
    };
    assert!(go(hv.not_before, hv.not_after).is_ok());
    assert_eq!(
        go(hv.not_before, hv.not_after + 1),
        Err(CertError::ValidityOutsideIssuer)
    );
    assert_eq!(
        go(hv.not_before - 1, hv.not_after),
        Err(CertError::ValidityOutsideIssuer)
    );
    assert_eq!(go(NOW + 10, NOW + 5), Err(CertError::InvalidValidity));
    // The issuer itself must be valid when issuing.
    let r = IdCert::issue(
        &csr,
        &h.cert,
        &h.key,
        Serial::try_from(9).unwrap(),
        ValidityPeriod {
            not_before: NOW,
            not_after: NOW + 1,
        },
        hv.not_after + 1,
    );
    assert_eq!(r, Err(CertError::Expired));
    // And receivers check the containment too.
    let a = IdCert::issue(
        &csr,
        &h.cert,
        &h.key,
        Serial::try_from(9).unwrap(),
        ValidityPeriod {
            not_before: NOW,
            not_after: NOW + 1,
        },
        NOW,
    )
    .unwrap();
    let widened = tamper(&a, &h.key, |t| {
        t.validity.not_after = super::cert::tests_time(hv.not_after + DAY);
    })
    .unwrap();
    assert_eq!(
        widened.verify(&h.cert, NOW),
        Err(CertError::ValidityOutsideIssuer)
    );
}

// §4.3: "domain components in issuer and subject MUST be equal and in the same order".
#[test]
fn issue_requires_matching_domain_components() {
    let h = hs();
    let csr = IdCsr::actor(
        &"xenia@example.org".parse().unwrap(),
        "s1".parse().unwrap(),
        &SigningKey::from_test_seed([2; 32]),
    )
    .unwrap();
    let v = ValidityPeriod {
        not_before: NOW,
        not_after: NOW + DAY,
    };
    assert_eq!(
        IdCert::issue(&csr, &h.cert, &h.key, Serial::try_from(9).unwrap(), v, NOW),
        Err(CertError::DomainComponentMismatch)
    );
}

#[test]
fn issue_argument_checks() {
    let h = hs();
    let a_key = SigningKey::from_test_seed([2; 32]);
    let csr = IdCsr::actor(
        &"xenia@example.com".parse().unwrap(),
        "s1".parse().unwrap(),
        &a_key,
    )
    .unwrap();
    let hcsr = IdCsr::home_server("example.com", &hs_key()).unwrap();
    let v = ValidityPeriod {
        not_before: NOW,
        not_after: NOW + DAY,
    };
    let s = || Serial::try_from(9).unwrap();
    // Wrong signing key for the issuer certificate.
    assert_eq!(
        IdCert::issue(&csr, &h.cert, &a_key, s(), v, NOW),
        Err(CertError::KeyMismatch)
    );
    // Home server CSRs are self-signed only; actor CSRs cannot be self-signed.
    assert_eq!(
        IdCert::issue(&hcsr, &h.cert, &h.key, s(), v, NOW),
        Err(CertError::WrongKind)
    );
    assert_eq!(
        IdCert::self_sign(&csr, &a_key, s(), v),
        Err(CertError::WrongKind)
    );
    assert_eq!(
        IdCert::self_sign(&hcsr, &a_key, s(), v),
        Err(CertError::KeyMismatch)
    );
    // An actor certificate cannot issue.
    let mut h2 = hs();
    let a = actor(&mut h2);
    assert_eq!(
        IdCert::issue(&csr, &a.cert, &a.key, s(), v, NOW),
        Err(CertError::WrongKind)
    );
}

// §4.3: serial numbers are positive integers, at most 20 octets (RFC 5280 §4.1.2.2).
#[test]
fn serial_numbers() {
    assert!(Serial::try_from(0).is_err());
    assert_eq!(Serial::try_from(1).unwrap().as_be_bytes(), [1]);
    assert_eq!(Serial::try_from(256).unwrap().as_be_bytes(), [1, 0]);
    assert_eq!(
        Serial::from_be_bytes(&[0, 0, 5]).unwrap().as_be_bytes(),
        [5]
    );
    assert!(Serial::from_be_bytes(&[]).is_err());
    assert!(Serial::from_be_bytes(&[0]).is_err());
    assert!(Serial::from_be_bytes(&[0xff; 19]).is_ok());
    assert!(Serial::from_be_bytes(&[0xff; 20]).is_err());
    assert!(Serial::from_be_bytes(&[0x7f; 20]).is_ok());
    assert!(Serial::from_be_bytes(&[1; 21]).is_err());
    // A large serial survives encoding (high bit set needs a leading zero in DER).
    let h = hs();
    let csr = IdCsr::actor(
        &"xenia@example.com".parse().unwrap(),
        "s1".parse().unwrap(),
        &SigningKey::from_test_seed([2; 32]),
    )
    .unwrap();
    let v = ValidityPeriod {
        not_before: NOW,
        not_after: NOW + DAY,
    };
    let serial = Serial::from_be_bytes(&[0xff; 19]).unwrap();
    let c = IdCert::issue(&csr, &h.cert, &h.key, serial.clone(), v, NOW).unwrap();
    assert_eq!(c.serial(), &serial);
    c.verify(&h.cert, NOW).unwrap();
    // A zero serial in a received certificate is refused.
    let a = tamper(&c, &h.key, |t| {
        t.serial_number = x509_cert::serial_number::SerialNumber::new(&[0]).unwrap();
    });
    assert_eq!(a, Err(CertError::InvalidSerial));
}

// §9.1: renewing keeps session ID and key, with a new serial.
#[test]
fn renewal_detection() {
    let mut h = hs();
    let old = actor(&mut h);
    let renewed = h.issue_actor_with_key(
        SigningKey::from_test_seed([2; 32]),
        "xenia@example.com",
        "laptop-1",
    );
    assert!(renewed.cert.renews(&old.cert));
    assert!(!old.cert.renews(&old.cert), "same serial is not a renewal");
    let other_key = h.issue_actor_with_key(
        SigningKey::from_test_seed([3; 32]),
        "xenia@example.com",
        "laptop-1",
    );
    assert!(!other_key.cert.renews(&old.cert));
    let other_session = h.issue_actor_with_key(
        SigningKey::from_test_seed([2; 32]),
        "xenia@example.com",
        "laptop-2",
    );
    assert!(!other_session.cert.renews(&old.cert));
}

// RFC 5280 §4.1.2.5: UTCTime until 2049, GeneralizedTime from 2050.
#[test]
fn time_encoding() {
    let h = hs();
    let csr = IdCsr::actor(
        &"xenia@example.com".parse().unwrap(),
        "s1".parse().unwrap(),
        &SigningKey::from_test_seed([2; 32]),
    )
    .unwrap();
    // Server certificate valid beyond 2050.
    let far = 2_600_000_000u64; // 2052
    let server = IdCert::self_sign(
        &IdCsr::home_server("example.com", &hs_key()).unwrap(),
        &hs_key(),
        Serial::try_from(1).unwrap(),
        ValidityPeriod {
            not_before: NOW,
            not_after: far,
        },
    )
    .unwrap();
    assert_eq!(server.validity().not_after, far);
    assert!(matches!(
        server.raw().tbs_certificate.validity.not_after,
        x509_cert::time::Time::GeneralTime(_)
    ));
    assert!(matches!(
        server.raw().tbs_certificate.validity.not_before,
        x509_cert::time::Time::UtcTime(_)
    ));
    let v = ValidityPeriod {
        not_before: NOW,
        not_after: NOW + DAY,
    };
    let c = IdCert::issue(
        &csr,
        &server,
        &hs_key(),
        Serial::try_from(2).unwrap(),
        v,
        NOW,
    )
    .unwrap();
    c.verify(&server, NOW).unwrap();
    // GeneralizedTime for a date before 2050 is not DER-conformant for certificates.
    let bad = tamper(&h.cert, &hs_key(), |t| {
        t.validity.not_after = x509_cert::time::Time::GeneralTime(
            der::asn1::GeneralizedTime::from_unix_duration(std::time::Duration::from_secs(
                NOW + DAY,
            ))
            .unwrap(),
        );
    });
    assert_eq!(bad, Err(CertError::InvalidTime));
    // Unrepresentable year.
    let v = ValidityPeriod {
        not_before: NOW,
        not_after: u64::MAX,
    };
    assert_eq!(
        IdCert::self_sign(
            &IdCsr::home_server("example.com", &hs_key()).unwrap(),
            &hs_key(),
            Serial::try_from(1).unwrap(),
            v
        ),
        Err(CertError::InvalidTime)
    );
}

// ------------------------------------------------- structure (§4.3, §4.4, RFC 5280)

#[test]
fn rejects_wrong_version() {
    let mut h = hs();
    let a = actor(&mut h);
    for v in [Version::V1, Version::V2] {
        assert_eq!(
            tamper(&a.cert, &h.key, |t| t.version = v),
            Err(CertError::UnsupportedVersion)
        );
    }
}

#[test]
fn rejects_missing_or_bad_extensions() {
    let mut h = hs();
    let a = actor(&mut h);
    let k = &h.key;
    assert_eq!(
        tamper(&a.cert, k, |t| t.extensions = None),
        Err(CertError::MissingExtensions)
    );
    // §4.4: if present, basicConstraints and keyUsage MUST be critical.
    assert_eq!(
        tamper(&a.cert, k, |t| ext_of(t, X509Bc::OID).critical = false),
        Err(CertError::NotCritical("basicConstraints"))
    );
    assert_eq!(
        tamper(&a.cert, k, |t| ext_of(t, KeyUsage::OID).critical = false),
        Err(CertError::NotCritical("keyUsage"))
    );
    assert_eq!(
        tamper(&h.cert, k, |t| ext_of(t, X509Bc::OID).critical = false),
        Err(CertError::NotCritical("basicConstraints"))
    );
    // RFC 5280 §4.2: no duplicate extensions.
    assert_eq!(
        tamper(&a.cert, k, |t| {
            let e = ext_of(t, KeyUsage::OID).clone();
            t.extensions.as_mut().unwrap().push(e);
        }),
        Err(CertError::DuplicateExtension)
    );
    // §4.4: keyUsage is required (actor needs digitalSignature or contentCommitment).
    assert!(matches!(
        tamper(&a.cert, k, |t| t
            .extensions
            .as_mut()
            .unwrap()
            .retain(|e| e.extn_id != KeyUsage::OID)),
        Err(CertError::Profile(_))
    ));
    // Malformed extension value.
    assert_eq!(
        tamper(&a.cert, k, |t| ext_of(t, KeyUsage::OID).extn_value =
            OctetString::new([1, 2, 3]).unwrap()),
        Err(CertError::MalformedExtension("keyUsage"))
    );
}

// RFC 5280 §4.2: unknown critical extensions are refused, unknown non-critical ones ignored.
#[test]
fn unknown_extensions() {
    let mut h = hs();
    let a = actor(&mut h);
    let unknown = |critical| Extension {
        extn_id: const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.61536.1.1.99"),
        critical,
        extn_value: OctetString::new([5, 0]).unwrap(),
    };
    assert_eq!(
        tamper(&a.cert, &h.key, |t| t
            .extensions
            .as_mut()
            .unwrap()
            .push(unknown(true))),
        Err(CertError::UnknownCriticalExtension)
    );
    assert!(
        tamper(&a.cert, &h.key, |t| t
            .extensions
            .as_mut()
            .unwrap()
            .push(unknown(false)))
        .is_ok()
    );
}

// §4.4 actor rules on received certificates.
#[test]
fn actor_cert_rules() {
    let mut h = hs();
    let a = actor(&mut h);
    let k = &h.key;
    let bad = |f: &dyn Fn(&mut TbsCertificate)| {
        matches!(tamper(&a.cert, k, f), Err(CertError::Profile(_)))
    };
    assert!(bad(&|t| set_bc(t, true, None)));
    assert!(bad(&|t| set_bc(t, true, Some(0))));
    assert!(bad(&|t| set_bc(t, false, Some(0))));
    assert!(bad(&|t| set_ku(t, 1 | 1 << 5)));
    assert!(bad(&|t| set_ku(t, 1 << 2)));
    assert!(bad(&|t| set_ku(t, 1 << 5)));
    // contentCommitment without digitalSignature is fine; so is an omitted basicConstraints.
    assert!(tamper(&a.cert, k, |t| set_ku(t, 1 << 1)).is_ok());
    assert!(
        tamper(&a.cert, k, |t| t
            .extensions
            .as_mut()
            .unwrap()
            .retain(|e| e.extn_id != X509Bc::OID))
        .is_ok()
    );
}

// §4.4 home server rules on received certificates.
#[test]
fn home_server_cert_rules() {
    let h = hs();
    let k = &h.key;
    let bad = |f: &dyn Fn(&mut TbsCertificate)| {
        matches!(tamper(&h.cert, k, f), Err(CertError::Profile(_)))
    };
    assert!(bad(&|t| set_bc(t, false, None)));
    assert!(bad(&|t| set_bc(t, true, None)));
    assert!(bad(&|t| set_bc(t, true, Some(1))));
    assert!(bad(&|t| set_ku(t, 1)));
    assert!(bad(&|t| t
        .extensions
        .as_mut()
        .unwrap()
        .retain(|e| e.extn_id != X509Bc::OID)));
    assert!(bad(&|t| t
        .extensions
        .as_mut()
        .unwrap()
        .retain(|e| e.extn_id != KeyUsage::OID)));
    assert!(tamper(&h.cert, k, |t| set_ku(t, 1 << 5)).is_ok());
}

// RFC 8410 §3 and RFC 5280 §4.1.1.2: algorithm identifiers.
#[test]
fn signature_algorithm_checks() {
    let mut h = hs();
    let a = actor(&mut h);
    let mut cert = a.cert.raw().clone();
    // Outer algorithm differs from the signed one.
    cert.signature_algorithm.oid = const_oid::ObjectIdentifier::new_unwrap("1.3.101.113");
    assert_eq!(
        IdCert::from_der(&cert.to_der().unwrap()),
        Err(CertError::SignatureAlgorithmMismatch)
    );
    // Unsupported algorithm (Ed448) in the signed part.
    assert_eq!(
        tamper(&a.cert, &h.key, |t| t.signature.oid =
            const_oid::ObjectIdentifier::new_unwrap("1.3.101.113")),
        Err(CertError::Key(KeyError::UnsupportedAlgorithm))
    );
    // Parameters present.
    assert_eq!(
        tamper(&a.cert, &h.key, |t| t.signature.parameters =
            Some(der::asn1::Any::from(der::asn1::Null))),
        Err(CertError::Key(KeyError::UnexpectedParameters))
    );
    // Subject key of another algorithm.
    assert_eq!(
        tamper(&a.cert, &h.key, |t| t
            .subject_public_key_info
            .algorithm
            .oid =
            const_oid::ObjectIdentifier::new_unwrap("1.3.101.110")),
        Err(CertError::Key(KeyError::UnsupportedAlgorithm))
    );
}

// RFC 5280 §4.1.2.8: unique identifier fields are not used.
#[test]
fn rejects_unique_id_fields() {
    let mut h = hs();
    let a = actor(&mut h);
    let id = der::asn1::BitString::from_bytes(&[1]).unwrap();
    assert_eq!(
        tamper(&a.cert, &h.key, |t| t.subject_unique_id = Some(id.clone())),
        Err(CertError::UniqueIdPresent)
    );
    assert_eq!(
        tamper(&a.cert, &h.key, |t| t.issuer_unique_id = Some(id.clone())),
        Err(CertError::UniqueIdPresent)
    );
}

// §4.3: issuer and subject names.
#[test]
fn name_rules() {
    let mut h = hs();
    let a = actor(&mut h);
    let k = &h.key;
    let enc = |s: &str| name::encode(&pdn(s)).unwrap();
    // Issuer must be a home server pDN.
    assert_eq!(
        tamper(&a.cert, k, |t| t.issuer = enc(
            "cn=xenia,UID=xenia@example.com,uniqueIdentifier=s1,dc=example,dc=com"
        )),
        Err(CertError::IssuerNotHomeServer)
    );
    // dc of issuer and subject must be equal and in the same order.
    assert_eq!(
        tamper(&a.cert, k, |t| t.issuer = enc("dc=example,dc=org")),
        Err(CertError::DomainComponentMismatch)
    );
    assert_eq!(
        tamper(&a.cert, k, |t| t.issuer = enc("dc=com,dc=example")),
        Err(CertError::DomainComponentMismatch)
    );
    // A home server certificate must be self-signed.
    assert_eq!(
        tamper(&h.cert, k, |t| t.issuer = name::encode(
            &pdn("dc=example,dc=com").with_attribute("o", "x").unwrap()
        )
        .unwrap()),
        Err(CertError::NotSelfSigned)
    );
}

// §3.3: the subject of an actor certificate must be a valid actor pDN.
#[test]
fn subject_must_be_a_valid_pdn() {
    let mut h = hs();
    let a = actor(&mut h);
    let k = &h.key;
    let rdn_count = a.cert.raw().tbs_certificate.subject.0.len();
    assert_eq!(rdn_count, 5);
    let drop = |i: usize| {
        tamper(&a.cert, k, |t| {
            t.subject.0.remove(i);
        })
    };
    assert_eq!(
        drop(4),
        Err(CertError::InvalidSubject(DnError::MissingCommonName))
    );
    assert_eq!(drop(3), Err(CertError::InvalidSubject(DnError::MissingUid)));
    assert_eq!(
        drop(2),
        Err(CertError::InvalidSubject(DnError::MissingUniqueIdentifier))
    );
    // No dc at all.
    assert_eq!(
        tamper(&a.cert, k, |t| {
            t.subject.0.drain(0..2);
        }),
        Err(CertError::InvalidSubject(DnError::MissingDomainComponent))
    );
    let replace = |i: usize, oid: &str, any: der::Any| {
        tamper(&a.cert, k, |t| {
            let mut set = der::asn1::SetOfVec::new();
            set.insert(x509_cert::attr::AttributeTypeAndValue {
                oid: oid.parse().unwrap(),
                value: any,
            })
            .unwrap();
            t.subject.0[i] = set.into();
        })
    };
    let utf8 = |s: &str| der::Any::encode_from(&der::asn1::Utf8StringRef::new(s).unwrap()).unwrap();
    let ia5 = |s: &str| der::Any::encode_from(&der::asn1::Ia5StringRef::new(s).unwrap()).unwrap();
    // cn must be the local name of the UID.
    assert_eq!(
        replace(4, "2.5.4.3", utf8("mallory")),
        Err(CertError::InvalidSubject(DnError::CommonNameMismatch))
    );
    // dc must match the domain of the UID.
    assert_eq!(
        replace(1, "0.9.2342.19200300.100.1.25", ia5("org")),
        Err(CertError::InvalidSubject(DnError::DomainMismatch))
    );
    // Session ID: 1 to 32 characters, IA5String.
    assert!(matches!(
        replace(2, "0.9.2342.19200300.100.1.44", ia5(&"x".repeat(33))),
        Err(CertError::InvalidSubject(DnError::InvalidSessionId(_)))
    ));
    assert!(matches!(
        replace(2, "0.9.2342.19200300.100.1.44", ia5("")),
        Err(CertError::InvalidSubject(DnError::InvalidSessionId(_)))
    ));
    assert!(matches!(
        replace(2, "0.9.2342.19200300.100.1.44", utf8("laptop-1")),
        Err(CertError::UnsupportedName(_))
    ));
    assert!(replace(2, "0.9.2342.19200300.100.1.44", ia5(&"x".repeat(32))).is_ok());
    // UID must be a FID.
    assert!(matches!(
        replace(3, "0.9.2342.19200300.100.1.1", utf8("not a fid")),
        Err(CertError::InvalidSubject(DnError::InvalidUid(_)))
    ));
    // Repeated attributes and multi-valued RDNs are refused.
    assert!(matches!(
        tamper(&a.cert, k, |t| {
            let r = t.subject.0[4].clone();
            t.subject.0.push(r);
        }),
        Err(CertError::UnsupportedName(_))
    ));
    assert!(matches!(
        tamper(&a.cert, k, |t| {
            let extra = t.subject.0[4].0.iter().next().unwrap().clone();
            let mut multi = t.subject.0[3].0.clone();
            multi.insert(extra).unwrap();
            t.subject.0[3] = multi.into();
        }),
        Err(CertError::UnsupportedName(_))
    ));
}

// §3.3: home server pDNs MUST NOT carry actor attributes.
#[test]
fn home_server_subject_with_actor_attribute_is_refused() {
    let h = hs();
    let r = tamper(&h.cert, &h.key, |t| {
        let name = name::encode(&pdn(
            "cn=x,UID=x@example.com,uniqueIdentifier=s,dc=example,dc=com",
        ))
        .unwrap();
        t.subject.0.push(name.0[4].clone());
    });
    assert!(matches!(r, Err(CertError::InvalidSubject(_))));
}

// §3.3 "MAY have other attributes".
#[test]
fn additional_attributes_survive() {
    let key = SigningKey::from_test_seed([2; 32]);
    let subject = pdn("cn=xenia,UID=xenia@example.com,uniqueIdentifier=s1,dc=example,dc=com")
        .with_attribute("o", "Example")
        .unwrap()
        .with_attribute("1.2.3.4", "x")
        .unwrap();
    let csr = IdCsr::new(&subject, &key, Capabilities::actor()).unwrap();
    assert_eq!(csr.subject(), &subject);
    let unknown = pdn("cn=xenia,UID=xenia@example.com,uniqueIdentifier=s1,dc=example,dc=com")
        .with_attribute("nonsense", "x")
        .unwrap();
    assert!(matches!(
        IdCsr::new(&unknown, &key, Capabilities::actor()),
        Err(CertError::UnsupportedName(_))
    ));
}

#[test]
fn validity_must_not_be_inverted() {
    let h = hs();
    let r = tamper(&h.cert, &h.key, |t| {
        std::mem::swap(&mut t.validity.not_before, &mut t.validity.not_after);
    });
    assert_eq!(r, Err(CertError::InvalidValidity));
}

// ------------------------------------------------------------------ golden vectors

mod golden {
    use super::*;

    const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/");

    fn generate() -> Vec<(&'static str, Vec<u8>)> {
        let mut h = hs();
        let a = actor(&mut h);
        vec![
            (
                "home_server.key.pem",
                hs_key().to_pkcs8_pem().unwrap().as_bytes().to_vec(),
            ),
            ("home_server.cert.der", h.cert.as_der().to_vec()),
            ("home_server.cert.pem", h.cert.to_pem().into_bytes()),
            (
                "actor.key.pem",
                a.key.to_pkcs8_pem().unwrap().as_bytes().to_vec(),
            ),
            ("actor.csr.der", a.csr.as_der().to_vec()),
            ("actor.csr.pem", a.csr.to_pem().into_bytes()),
            ("actor.cert.der", a.cert.as_der().to_vec()),
            ("actor.cert.pem", a.cert.to_pem().into_bytes()),
        ]
    }

    // Run with HARMONY_BLESS=1 to rewrite the fixtures after an intended change.
    #[test]
    fn fixtures_are_stable() {
        let bless = std::env::var_os("HARMONY_BLESS").is_some();
        for (name, bytes) in generate() {
            let path = format!("{DIR}{name}");
            if bless {
                std::fs::create_dir_all(DIR).unwrap();
                std::fs::write(&path, &bytes).unwrap();
            }
            let on_disk = std::fs::read(&path).unwrap_or_else(|_| panic!("missing fixture {name}"));
            assert_eq!(
                on_disk, bytes,
                "fixture {name} differs from generated output"
            );
        }
    }

    #[test]
    fn fixtures_parse_and_verify() {
        let read = |n: &str| std::fs::read(format!("{DIR}{n}")).unwrap();
        let server = IdCert::from_der(&read("home_server.cert.der")).unwrap();
        let actor = IdCert::from_der(&read("actor.cert.der")).unwrap();
        let csr = IdCsr::from_der(&read("actor.csr.der")).unwrap();
        assert_eq!(
            IdCert::from_pem(std::str::from_utf8(&read("home_server.cert.pem")).unwrap()).unwrap(),
            server
        );
        assert_eq!(
            IdCert::from_pem(std::str::from_utf8(&read("actor.cert.pem")).unwrap()).unwrap(),
            actor
        );
        assert_eq!(
            IdCsr::from_pem(std::str::from_utf8(&read("actor.csr.pem")).unwrap()).unwrap(),
            csr
        );
        server.verify_self_signed(NOW + 1).unwrap();
        actor.verify(&server, NOW + 1).unwrap();
        assert_eq!(actor.fid().unwrap().to_string(), "xenia@example.com");
        assert_eq!(actor.session_id().unwrap().as_str(), "laptop-1");
        assert_eq!(actor.public_key(), csr.public_key());
        let key = SigningKey::from_pkcs8_pem(std::str::from_utf8(&read("actor.key.pem")).unwrap())
            .unwrap();
        assert_eq!(&key.verifying_key(), actor.public_key());
        // Pin the issued bytes' structure: 5 RDNs, serial 2, 30 days.
        assert_eq!(actor.serial().as_be_bytes(), [2]);
        assert_eq!(
            actor.validity().not_after - actor.validity().not_before,
            30 * DAY
        );
    }
}

// ------------------------------------------------------------------ hybrid signatures

/// Re-encodes `tbs` with a given Ed25519 signature (and nothing else touched).
fn assemble(tbs: TbsCertificate, ed_sig: &[u8]) -> Vec<u8> {
    x509_cert::Certificate {
        signature_algorithm: tbs.signature.clone(),
        tbs_certificate: tbs,
        signature: der::asn1::BitString::from_bytes(ed_sig).unwrap(),
    }
    .to_der()
    .unwrap()
}

fn alt_signature_of(tbs: &TbsCertificate) -> Vec<u8> {
    let e = tbs
        .extensions
        .as_ref()
        .unwrap()
        .iter()
        .find(|e| e.extn_id == ext::ALT_SIGNATURE_VALUE_OID)
        .unwrap();
    let bits: der::asn1::BitString = Decode::from_der(e.extn_value.as_bytes()).unwrap();
    bits.as_bytes().unwrap().to_vec()
}

#[test]
fn a_certificate_carries_the_ml_dsa_key_and_signature_as_extensions() {
    let mut h = hs();
    let a = actor(&mut h);
    let tbs = &a.cert.raw().tbs_certificate;
    // The subject key and the signature stay plain Ed25519 (core §4.2).
    assert_eq!(
        tbs.subject_public_key_info.algorithm.oid,
        crate::keys::ED25519_OID
    );
    assert_eq!(tbs.signature.oid, crate::keys::ED25519_OID);
    assert_eq!(a.cert.raw().signature.as_bytes().unwrap().len(), 64);
    assert_eq!(alt_signature_of(tbs).len(), 4627);
    assert!(a.cert.as_der().len() < 9000, "{}", a.cert.as_der().len());
}

#[test]
fn an_ed25519_only_certificate_is_rejected() {
    let mut h = hs();
    let a = actor(&mut h);
    // Strip all three alternative-signature extensions; the Ed25519 signature is still valid.
    let r = tamper(&a.cert, &h.key, |t| {
        t.extensions.as_mut().unwrap().retain(|e| {
            ![
                ext::ALT_PUBLIC_KEY_OID,
                ext::ALT_SIGNATURE_ALGORITHM_OID,
                ext::ALT_SIGNATURE_VALUE_OID,
            ]
            .contains(&e.extn_id)
        });
    });
    assert_eq!(r, Err(CertError::MissingPostQuantumPart));
}

#[test]
fn a_certificate_with_only_a_valid_ed25519_signature_is_rejected() {
    let mut h = hs();
    let a = actor(&mut h);
    // Corrupt the ML-DSA signature, then sign the whole TBS with the real Ed25519 key.
    let mut tbs = a.cert.raw().tbs_certificate.clone();
    for e in tbs.extensions.as_mut().unwrap() {
        if e.extn_id == ext::ALT_SIGNATURE_VALUE_OID {
            let mut sig = alt_signature_of(&a.cert.raw().tbs_certificate);
            sig[100] ^= 1;
            *e = ext::alt_signature_extension(&sig).unwrap();
        }
    }
    let ed = h.key.sign_ed25519(&tbs.to_der().unwrap());
    let forged = IdCert::from_der(&assemble(tbs, &ed)).unwrap();
    assert_eq!(
        forged.verify(&h.cert, NOW + 1),
        Err(CertError::InvalidSignature)
    );
}

#[test]
fn a_certificate_with_only_a_valid_ml_dsa_signature_is_rejected() {
    let mut h = hs();
    let a = actor(&mut h);
    // Keep the ML-DSA signature, break the Ed25519 one.
    let mut ed = a.cert.raw().signature.as_bytes().unwrap().to_vec();
    ed[3] ^= 1;
    let forged = IdCert::from_der(&assemble(a.cert.raw().tbs_certificate.clone(), &ed)).unwrap();
    assert_eq!(
        forged.verify(&h.cert, NOW + 1),
        Err(CertError::InvalidSignature)
    );
}

#[test]
fn a_certificate_whose_ml_dsa_signature_is_by_another_key_is_rejected() {
    let mut h = hs();
    let a = actor(&mut h);
    // Same Ed25519 key as the home server, other ML-DSA key.
    let rogue = SigningKey::from_test_seed([42; 32]);
    let forged = tamper(&a.cert, &rogue, |_| {}).unwrap();
    assert_eq!(
        forged.verify(&h.cert, NOW + 1),
        Err(CertError::InvalidSignature)
    );
}

#[test]
fn a_csr_needs_both_proofs_of_possession() {
    let key = SigningKey::from_test_seed([2; 32]);
    let csr = IdCsr::actor(
        &"xenia@example.com".parse().unwrap(),
        "laptop-1".parse().unwrap(),
        &key,
    )
    .unwrap();
    let der = csr.as_der().to_vec();
    // Flip a byte inside the ML-DSA signature (last 4 KB of the request is mostly it).
    let mut bad_ml = der.clone();
    let i = der.len() - 200;
    bad_ml[i] ^= 1;
    assert!(IdCsr::from_der(&bad_ml).is_err());
    // Ed25519 signature is the last 64 bytes.
    let mut bad_ed = der.clone();
    let n = der.len();
    bad_ed[n - 5] ^= 1;
    assert!(IdCsr::from_der(&bad_ed).is_err());
}

#[test]
fn a_certificate_names_its_domain() {
    let mut server = hs();
    assert_eq!(server.cert.domain(), "example.com");
    assert_eq!(actor(&mut server).cert.domain(), "example.com");
}
