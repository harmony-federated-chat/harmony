// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Every group uses the hybrid post-quantum suite (profile §4.2.1); engines
//! reject key packages and Welcomes of any other suite.

// Devices are named a, b like in the spec's examples.
#![allow(clippy::many_single_char_names)]

mod common;

use common::{Ev, World};
use harmony_e2ee::openmls::prelude::tls_codec::Deserialize;
use harmony_e2ee::openmls::prelude::{MlsMessageBodyIn, MlsMessageIn};
use harmony_e2ee::wire::GroupKind;
use harmony_e2ee::{B64, CIPHERSUITE, E2eeError};

/// `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`, provisional codepoint
/// of draft-ietf-mls-pq-ciphersuites.
const HYBRID: u16 = 0x004F;

fn parse(b: &B64) -> MlsMessageBodyIn {
    MlsMessageIn::tls_deserialize_exact(b.as_slice())
        .unwrap()
        .extract()
}

#[test]
fn the_profile_suite_is_the_hybrid_one() {
    assert_eq!(u16::from(CIPHERSUITE), HYBRID);
}

#[test]
fn key_packages_and_welcomes_use_the_hybrid_suite() {
    let mut w = World::new();
    let a = w.add_device("alice@a.example", "a1");
    let b = w.add_device("bob@b.example", "b1");
    let kp = w
        .dev(&b)
        .engine
        .key_package_batch(1, false)
        .unwrap()
        .key_packages[0]
        .clone();
    let resolver = w.resolver.clone();
    let kp = w
        .engine(&a)
        .validate_key_package(&kp, &b, &resolver)
        .unwrap();
    assert_eq!(u16::from(kp.ciphersuite()), HYBRID);

    let gid = w.create_group(
        &a,
        GroupKind::Scope,
        Some("01JE7R2V000000000000000000"),
        None,
    );
    w.reconcile(&gid, &a, std::slice::from_ref(&b), &[], false);
    let Some(Ev::Welcome(item)) = w.dev(&b).inbox.pop_back() else {
        panic!("no welcome")
    };
    let MlsMessageBodyIn::Welcome(welcome) = parse(&item.welcome) else {
        panic!("not a welcome")
    };
    assert_eq!(u16::from(welcome.ciphersuite()), HYBRID);
}

/// A legacy (DHKEM X25519) key package and Welcome built with plain openmls.
mod legacy {
    use harmony_e2ee::openmls::prelude::*;
    use openmls_basic_credential::SignatureKeyPair;
    use openmls_libcrux_crypto::Provider as OpenMlsRustCrypto;

    pub const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

    pub fn member(name: &str) -> (OpenMlsRustCrypto, SignatureKeyPair, CredentialWithKey) {
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(SUITE.signature_algorithm()).unwrap();
        let cred = CredentialWithKey {
            credential: BasicCredential::new(name.as_bytes().to_vec()).into(),
            signature_key: signer.public().into(),
        };
        (provider, signer, cred)
    }

    pub fn key_package(
        provider: &OpenMlsRustCrypto,
        signer: &SignatureKeyPair,
        cred: &CredentialWithKey,
    ) -> KeyPackageBundle {
        KeyPackage::builder()
            .build(SUITE, provider, signer, cred.clone())
            .unwrap()
    }
}

#[test]
fn legacy_key_packages_are_rejected() {
    use harmony_e2ee::openmls::prelude::tls_codec::Serialize;
    let mut w = World::new();
    let a = w.add_device("alice@a.example", "a1");
    let (p, s, c) = legacy::member("mallory");
    let bundle = legacy::key_package(&p, &s, &c);
    let bytes = harmony_e2ee::openmls::prelude::MlsMessageOut::from(bundle.key_package().clone())
        .tls_serialize_detached()
        .unwrap();
    let resolver = w.resolver.clone();
    let err = w
        .engine(&a)
        .validate_key_package(&B64(bytes), &a, &resolver)
        .unwrap_err();
    assert!(
        matches!(&err, E2eeError::Profile(m) if m.contains("ciphersuite")),
        "{err:?}"
    );
}

#[test]
fn legacy_welcomes_are_rejected() {
    use harmony_e2ee::openmls::prelude::tls_codec::Serialize;
    use harmony_e2ee::openmls::prelude::{MlsGroup, MlsGroupCreateConfig};
    let mut w = World::new();
    let a = w.add_device("alice@a.example", "a1");
    let gid = w.create_group(
        &a,
        GroupKind::Scope,
        Some("01JE7R2V000000000000000000"),
        None,
    );
    let (pa, sa, ca) = legacy::member("mallory");
    let (pb, sb, cb) = legacy::member("victim");
    let kp_b = legacy::key_package(&pb, &sb, &cb);
    let mut group = MlsGroup::new(
        &pa,
        &sa,
        &MlsGroupCreateConfig::builder()
            .ciphersuite(legacy::SUITE)
            .build(),
        ca,
    )
    .unwrap();
    let (_, welcome, _) = group
        .add_members(&pa, &sa, std::slice::from_ref(kp_b.key_package()))
        .unwrap();
    group.merge_pending_commit(&pa).unwrap();
    let item = harmony_e2ee::wire::WelcomeItem {
        id: "w1".into(),
        group_id: gid.clone(),
        epoch: 99,
        welcome: B64(welcome.tls_serialize_detached().unwrap()),
    };
    let g = w.host.group(&gid).group.clone();
    let resolver = w.resolver.clone();
    let err = w
        .engine(&a)
        .process_welcome("other.example", &item, &g, &resolver)
        .unwrap_err();
    assert!(
        matches!(&err, E2eeError::Profile(m) if m.contains("ciphersuite")),
        "{err:?}"
    );
}
