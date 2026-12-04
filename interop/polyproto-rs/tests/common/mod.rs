// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Shared fixtures: a Harmony home server and actor on one side, and the same on the polyproto-rs
//! side, built from the same names so both sides describe equivalent entities.
#![allow(dead_code)]

use std::time::Duration;

use der::asn1::UtcTime;
use harmony_core::test_utils::{self as hf, NOW};
use polyproto::{
    certs::{
        capabilities::{ActorCapabilities, HomeServerCapabilities},
        idcert::{IdCertActor, IdCertBehaviors as _, IdCertHs},
        idcerttbs::{IdCertTbsActor, IdCertTbsHs},
        idcsr::{IdCsrActor, IdCsrHs},
    },
    ed25519::ed25519_dalek::{DalekEd25519Keypair, DalekEd25519PublicKey, DalekEd25519Signature},
    key::PrivateKey as _,
    signature::Signature as _,
    types::{ActorDN, DomainName, FederationId, HomeServerDN, LocalName, SerialNumber, SessionId},
};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use x509_cert::{
    name::RelativeDistinguishedName,
    time::{Time, Validity},
};

pub type PpSig = DalekEd25519Signature;
pub type PpPub = DalekEd25519PublicKey;
pub type PpKey = DalekEd25519Keypair;
pub type PpActorCert = IdCertActor<PpSig, PpPub>;
pub type PpHsCert = IdCertHs<PpSig, PpPub>;

pub const DOMAIN: &str = "example.com";
pub const FID: &str = "alice@example.com";
pub const SESSION: &str = "laptop";

/// Seconds inside every fixture certificate's validity period.
pub const DURING: u64 = NOW + 3600;

pub fn harmony_server() -> hf::HomeServer {
    hf::home_server(&mut ChaCha20Rng::seed_from_u64(1), DOMAIN)
}

pub fn harmony_actor(server: &mut hf::HomeServer) -> hf::Actor {
    server.issue_actor(&mut ChaCha20Rng::seed_from_u64(2), FID, SESSION)
}

/// A polyproto-rs public key from Harmony's Ed25519 key bytes.
pub fn pp_pub(ed25519: &[u8]) -> PpPub {
    PpPub::from_bytes(ed25519).expect("valid Ed25519 key")
}

pub fn pp_validity() -> Validity {
    let t = |s: u64| Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(s)).unwrap());
    Validity {
        not_before: t(NOW),
        not_after: t(NOW + 365 * 24 * 3600),
    }
}

pub fn pp_hs_dn() -> HomeServerDN {
    HomeServerDN {
        domain_name: DomainName::new(DOMAIN).unwrap(),
        additional_fields: RelativeDistinguishedName::default(),
    }
}

pub fn pp_actor_dn() -> ActorDN {
    ActorDN {
        federation_id: FederationId::new(FID).unwrap(),
        local_name: LocalName::new("alice").unwrap(),
        domain_name: DomainName::new(DOMAIN).unwrap(),
        session_id: SessionId::new_validated(SESSION).unwrap(),
        additional_fields: RelativeDistinguishedName::default(),
    }
}

/// A polyproto-rs home server: key and self-signed certificate.
pub fn pp_server() -> (PpKey, PpHsCert) {
    let key = PpKey::generate(&mut rand::rng());
    let tbs = IdCertTbsHs {
        serial_number: SerialNumber::from_bytes_be(&[1]).unwrap(),
        signature_algorithm: PpSig::algorithm_identifier(),
        issuer: pp_hs_dn(),
        validity: pp_validity(),
        subject: pp_hs_dn(),
        subject_public_key: key.pubkey(),
        capabilities: HomeServerCapabilities::default(),
        signature_scheme: Default::default(),
    };
    let cert = PpHsCert::try_from_tbs(
        &tbs,
        &key,
        SerialNumber::from_bytes_be(&[1]).unwrap(),
        pp_hs_dn(),
        pp_validity(),
    )
    .unwrap();
    (key, cert)
}

pub fn pp_hs_csr(key: &PpKey) -> IdCsrHs<PpSig, PpPub> {
    IdCsrHs::new(pp_hs_dn(), key, HomeServerCapabilities::default()).unwrap()
}

pub fn pp_actor_csr(key: &PpKey) -> IdCsrActor<PpSig, PpPub> {
    IdCsrActor::new(pp_actor_dn(), key, ActorCapabilities::default()).unwrap()
}

/// A polyproto-rs actor certificate issued by `server_key`.
pub fn pp_actor_cert(server_key: &PpKey) -> (PpKey, PpActorCert) {
    let key = PpKey::generate(&mut rand::rng());
    let tbs = IdCertTbsActor {
        serial_number: SerialNumber::from_bytes_be(&[2]).unwrap(),
        signature_algorithm: PpSig::algorithm_identifier(),
        issuer: pp_hs_dn(),
        validity: pp_validity(),
        subject: pp_actor_dn(),
        subject_public_key: key.pubkey(),
        capabilities: ActorCapabilities::default(),
        signature_scheme: Default::default(),
    };
    let cert = PpActorCert::try_from_tbs(
        &tbs,
        server_key,
        SerialNumber::from_bytes_be(&[2]).unwrap(),
        pp_hs_dn(),
        pp_validity(),
    )
    .unwrap();
    (key, cert)
}

/// Re-signs a polyproto-rs certificate after `edit` changed its TBS, with `signer`: the bytes are
/// valid X.509 and the signature is valid over exactly those bytes. What a reader sees is then a
/// correct certificate that merely differs from what polyproto-rs itself would have written.
pub fn resign_with(
    cert: &(impl Clone + TryInto<x509_cert::Certificate>),
    signer: &PpKey,
    edit: impl FnOnce(&mut x509_cert::certificate::TbsCertificate),
) -> Vec<u8> {
    use der::Encode;
    use spki::SignatureBitStringEncoding as _;
    let Ok(mut x) = cert.clone().try_into() else {
        panic!("certificate converts to X.509");
    };
    edit(&mut x.tbs_certificate);
    let tbs = x.tbs_certificate.to_der().unwrap();
    x.signature = signer.sign(&tbs).to_bitstring().unwrap();
    x.to_der().unwrap()
}

/// The DER of a polyproto-rs certificate as written by polyproto-rs.
pub fn pp_der(cert: impl TryInto<x509_cert::Certificate>) -> Vec<u8> {
    use der::Encode;
    let Ok(x) = cert.try_into() else {
        panic!("certificate converts to X.509");
    };
    x.to_der().unwrap()
}

/// `pubkey()` through the trait, for call sites that do not import it.
pub trait PubKeyForTests {
    fn pubkey_for_tests(&self) -> PpPub;
}
impl PubKeyForTests for PpKey {
    fn pubkey_for_tests(&self) -> PpPub {
        use polyproto::key::PrivateKey as _;
        self.pubkey()
    }
}
