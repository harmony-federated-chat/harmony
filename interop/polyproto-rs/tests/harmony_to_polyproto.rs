// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Direction 1: what Harmony issues (hybrid Ed25519 + ML-DSA-87 certificates and requests), read
//! by Ed25519-only peers.
//!
//! "Ed25519-only peer" means two things here, and they behave differently:
//!
//! - a generic X.509 reader (RFC 5280: verify the signature over the TBS bytes as received, ignore
//!   unknown non-critical extensions): accepts every Harmony object;
//! - polyproto-rs, which builds typed structs from the certificate and verifies the signature over
//!   a re-encoding of them: parses every Harmony object, but cannot verify any of their
//!   signatures, because the re-encoding differs from the signed bytes.
//!
//! The tests at the bottom isolate why, using only polyproto-rs-made certificates.

mod common;

use common::*;
use der::{Decode, Encode};
use polyproto::{
    certs::{idcert::IdCertBehaviors as _, idcsr::IdCsr},
    key::PublicKey as _,
    signature::Signature as _,
};
use x509_cert::{Certificate, request::CertReq};

fn der_of(x: &Certificate) -> Vec<u8> {
    x.tbs_certificate.to_der().unwrap()
}

#[test]
fn polyproto_rs_parses_harmony_certificates() {
    let mut server = harmony_server();
    let actor = harmony_actor(&mut server);

    let hs = Certificate::from_der(server.cert.as_der()).unwrap();
    let hs = PpHsCert::try_from(hs).expect("home server cert converts");
    assert_eq!(hs.id_cert_tbs.subject.domain_name.to_string(), DOMAIN);
    assert_eq!(
        hs.id_cert_tbs.subject_public_key,
        pp_pub(server.cert.public_key().ed25519_bytes())
    );

    let ac = Certificate::from_der(actor.cert.as_der()).unwrap();
    let ac = PpActorCert::try_from(ac).expect("actor cert converts");
    assert_eq!(ac.id_cert_tbs.subject.federation_id.to_string(), FID);
    assert_eq!(ac.id_cert_tbs.subject.session_id.to_string(), SESSION);
    assert_eq!(
        ac.id_cert_tbs.subject_public_key,
        pp_pub(actor.cert.public_key().ed25519_bytes())
    );
}

#[test]
fn polyproto_rs_parses_harmony_csrs() {
    let mut server = harmony_server();
    let actor = harmony_actor(&mut server);
    let csr = IdCsr::<PpSig, PpPub>::from_der_unchecked(actor.csr.as_der()).expect("actor CSR");
    assert_eq!(
        csr.inner_csr.subject_public_key,
        pp_pub(actor.key.verifying_key().ed25519_bytes())
    );
    let hs_csr = harmony_core::certs::IdCsr::home_server(DOMAIN, &server.key).unwrap();
    IdCsr::<PpSig, PpPub>::from_der_unchecked(hs_csr.as_der()).expect("home server CSR");
}

#[test]
fn generic_x509_reader_verifies_harmony_certificates() {
    let mut server = harmony_server();
    let actor = harmony_actor(&mut server);
    let issuer = server.cert.public_key().ed25519_bytes();
    for cert in [&server.cert, &actor.cert] {
        let x = Certificate::from_der(cert.as_der()).unwrap();
        let sig = x.signature.as_bytes().unwrap();
        // The signature algorithm is plain Ed25519 and the signature is 64 bytes.
        assert_eq!(x.signature_algorithm.oid.to_string(), "1.3.101.112");
        assert_eq!(sig.len(), 64);
        pp_pub(issuer)
            .verify_signature(&PpSig::from_bytes(sig).unwrap(), &der_of(&x))
            .expect("Ed25519 signature over the TBS as received");
        // The subject key is a plain Ed25519 SPKI as well.
        let spki = &x.tbs_certificate.subject_public_key_info;
        assert_eq!(spki.algorithm.oid.to_string(), "1.3.101.112");
        assert_eq!(spki.subject_public_key.raw_bytes().len(), 32);
    }
}

#[test]
fn generic_x509_reader_verifies_harmony_csr() {
    let mut server = harmony_server();
    let actor = harmony_actor(&mut server);
    let req = CertReq::from_der(actor.csr.as_der()).unwrap();
    let info = req.info.to_der().unwrap();
    let sig = req.signature.as_bytes().unwrap();
    pp_pub(actor.key.verifying_key().ed25519_bytes())
        .verify_signature(&PpSig::from_bytes(sig).unwrap(), &info)
        .expect("CSR signature over the request info as received");
}

/// polyproto-rs re-encodes the request/TBS from its own typed structs before verifying. Harmony's
/// objects differ from that re-encoding, so verification fails although the signature is valid.
/// This test documents the incompatibility; if polyproto-rs ever verifies the received bytes it
/// will start failing, and the note in `docs/spec-notes.md` should then be revisited.
#[test]
fn polyproto_rs_cannot_verify_harmony_signatures() {
    let mut server = harmony_server();
    let actor = harmony_actor(&mut server);
    let hs_key = pp_pub(server.cert.public_key().ed25519_bytes());

    assert!(PpHsCert::try_from_der(server.cert.as_der(), DURING, &hs_key).is_err());
    assert!(PpActorCert::try_from_der(actor.cert.as_der(), DURING, &hs_key).is_err());

    let csr = IdCsr::<PpSig, PpPub>::from_der_unchecked(actor.csr.as_der()).unwrap();
    let key = pp_pub(actor.key.verifying_key().ed25519_bytes());
    let data = csr.signature_data().unwrap();
    assert!(key.verify_signature(&csr.signature, &data).is_err());
}

// ---- Why: only polyproto-rs-made inputs below. ----

/// Control: an untouched polyproto-rs certificate passes polyproto-rs validation.
#[test]
fn control_polyproto_rs_validates_its_own_certificates() {
    let (server_key, hs) = pp_server();
    let (_, actor) = pp_actor_cert(&server_key);
    let hs_pub = server_key.pubkey_for_tests();
    PpHsCert::try_from_der(pp_der(hs).as_slice(), DURING, &hs_pub).unwrap();
    PpActorCert::try_from_der(pp_der(actor).as_slice(), DURING, &hs_pub).unwrap();
}

/// Reason 1: an unknown non-critical extension (spec §3.3 allows them) makes polyproto-rs fail,
/// even though the certificate is correct X.509 and the signature covers the bytes sent.
#[test]
fn polyproto_rs_breaks_on_an_extra_non_critical_extension() {
    use x509_cert::ext::Extension;
    let (server_key, _) = pp_server();
    let (_, actor) = pp_actor_cert(&server_key);
    let hs_pub = server_key.pubkey_for_tests();
    let der = resign_with(&actor, &server_key, |tbs| {
        tbs.extensions.as_mut().unwrap().push(Extension {
            extn_id: "1.3.6.1.4.1.99999.1".parse().unwrap(),
            critical: false,
            extn_value: der::asn1::OctetString::new([0x05, 0x00]).unwrap(),
        });
    });
    // The result is valid X.509 signed by the issuer...
    let x = Certificate::from_der(&der).unwrap();
    hs_pub
        .verify_signature(
            &PpSig::from_bytes(x.signature.as_bytes().unwrap()).unwrap(),
            &der_of(&x),
        )
        .unwrap();
    // ...but polyproto-rs drops the extension when re-encoding and so cannot verify it.
    assert!(PpActorCert::try_from_der(der.as_slice(), DURING, &hs_pub).is_err());
}

/// Reason 2: polyproto-rs writes the subject RDNs as `dc..., UID, cn, uniqueIdentifier` and
/// re-encodes in that order. The spec does not fix an order (§3.3), Harmony writes
/// `dc..., uniqueIdentifier, UID, cn`. A certificate in Harmony's order fails in polyproto-rs.
#[test]
fn polyproto_rs_breaks_on_another_rdn_order() {
    let (server_key, _) = pp_server();
    let (_, actor) = pp_actor_cert(&server_key);
    let hs_pub = server_key.pubkey_for_tests();
    let der = resign_with(&actor, &server_key, |tbs| {
        let rdns = &mut tbs.subject.0;
        let unique_identifier = rdns.pop().unwrap();
        rdns.insert(rdns.len() - 2, unique_identifier);
    });
    assert!(PpActorCert::try_from_der(der.as_slice(), DURING, &hs_pub).is_err());
}
