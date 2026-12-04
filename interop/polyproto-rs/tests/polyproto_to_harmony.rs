// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Direction 2: what polyproto-rs issues (Ed25519-only), read by harmony-core.
//!
//! Harmony requires hybrid certificates, so it rejects all of these by design. The tests check
//! that the rejection names the reason (missing post-quantum part) rather than a parse error, and
//! that the Ed25519-only helper agrees with polyproto-rs about the signatures.

mod common;

use common::*;
use der::{Decode, Encode};
use harmony_core::{
    certs::{CertError, IdCert, IdCsr},
    keys::verify_ed25519_only,
};
use polyproto::{
    certs::{idcert::IdCertBehaviors as _, idcsr::IdCsrBehaviors as _},
    key::PrivateKey as _,
};
use x509_cert::Certificate;

#[test]
fn harmony_rejects_polyproto_rs_certificates_for_the_missing_ml_dsa_part() {
    let (server_key, hs) = pp_server();
    let (_, actor) = pp_actor_cert(&server_key);
    for der in [pp_der(hs), pp_der(actor)] {
        assert_eq!(
            IdCert::from_der(&der).unwrap_err(),
            CertError::MissingPostQuantumPart
        );
    }
}

#[test]
fn harmony_rejects_polyproto_rs_csrs_for_the_missing_ml_dsa_part() {
    let key = PpKey::generate(&mut rand::rng());
    for der in [
        pp_actor_csr(&key).to_der().unwrap(),
        pp_hs_csr(&key).to_der().unwrap(),
    ] {
        assert_eq!(
            IdCsr::from_der(&der).unwrap_err(),
            CertError::MissingPostQuantumPart
        );
    }
}

/// The rejection is about the hybrid profile only: the same bytes are well-formed X.509, and
/// polyproto-rs validates them.
#[test]
fn polyproto_rs_certificates_are_valid_for_polyproto_rs() {
    let (server_key, hs) = pp_server();
    let (_, actor) = pp_actor_cert(&server_key);
    let hs_pub = server_key.pubkey();
    PpHsCert::try_from_der(pp_der(hs).as_slice(), DURING, &hs_pub).unwrap();
    PpActorCert::try_from_der(pp_der(actor).as_slice(), DURING, &hs_pub).unwrap();
}

/// The Ed25519-only helper agrees with polyproto-rs on certificate signatures.
#[test]
fn ed25519_only_helper_verifies_polyproto_rs_certificate_signatures() {
    let (server_key, hs) = pp_server();
    let (_, actor) = pp_actor_cert(&server_key);
    let issuer = server_key.pubkey().as_bytes();
    for der in [pp_der(hs), pp_der(actor)] {
        let x = Certificate::from_der(&der).unwrap();
        let tbs = x.tbs_certificate.to_der().unwrap();
        let sig = x.signature.as_bytes().unwrap();
        verify_ed25519_only(&issuer, &tbs, sig).expect("valid signature");

        // And both reject the same tampering.
        let mut bad = tbs.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(verify_ed25519_only(&issuer, &bad, sig).is_err());
    }
}

#[test]
fn ed25519_only_helper_verifies_polyproto_rs_csr_signature() {
    use x509_cert::request::CertReq;
    let key = PpKey::generate(&mut rand::rng());
    let der = pp_actor_csr(&key).to_der().unwrap();
    let req = CertReq::from_der(&der).unwrap();
    verify_ed25519_only(
        &key.pubkey().as_bytes(),
        &req.info.to_der().unwrap(),
        req.signature.as_bytes().unwrap(),
    )
    .expect("CSR signature");
}
