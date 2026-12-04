// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

use rand_chacha::ChaCha8Rng;
use rand_core::SeedableRng;

use super::*;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// RFC 8032 §7.1, TEST 1 (empty message).
const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const PUB: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const SIG: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

fn key() -> SigningKey {
    SigningKey::from_seeds(hex(SEED).try_into().unwrap(), [5; 32])
}

// §4.2: Ed25519 stays the mandatory algorithm; its half is a plain RFC 8032
// signature. Known-answer test.
#[test]
fn ed25519_half_known_answer() {
    let k = key();
    assert_eq!(k.verifying_key().ed25519_bytes().as_slice(), hex(PUB));
    let sig = k.sign(b"");
    assert_eq!(sig.ed25519_bytes().as_slice(), hex(SIG));
    assert_eq!(&sig.to_bytes()[..64], hex(SIG));
    k.verifying_key().verify(b"", &sig).unwrap();
}

#[test]
fn hybrid_sizes() {
    let k = key();
    assert_eq!(k.verifying_key().ml_dsa_bytes().len(), 2592);
    assert_eq!(k.sign(b"x").to_bytes().len(), 64 + 4627);
}

#[test]
fn rejects_wrong_message_key_and_signature() {
    let k = key();
    let sig = k.sign(b"message");
    let vk = k.verifying_key();
    assert_eq!(vk.verify(b"other", &sig), Err(KeyError::VerificationFailed));
    let other = SigningKey::from_test_seed([1; 32]).verifying_key();
    assert_eq!(
        other.verify(b"message", &sig),
        Err(KeyError::VerificationFailed)
    );
}

// The point of the hybrid: a signature is valid only if both parts are.
#[test]
fn a_signature_with_only_a_valid_ed25519_part_is_rejected() {
    let k = key();
    let vk = k.verifying_key();
    let good = k.sign(b"message");
    // Valid Ed25519 part, ML-DSA part from another key.
    let other = SigningKey::from_seeds(hex(SEED).try_into().unwrap(), [6; 32]);
    let forged =
        Signature::from_parts(&good.ed25519_bytes(), other.sign(b"message").ml_dsa_bytes())
            .unwrap();
    assert_eq!(
        vk.verify(b"message", &forged),
        Err(KeyError::VerificationFailed)
    );
    // Valid Ed25519 part, garbage ML-DSA part.
    let forged = Signature::from_parts(&good.ed25519_bytes(), &[0; 4627]).unwrap();
    assert_eq!(
        vk.verify(b"message", &forged),
        Err(KeyError::VerificationFailed)
    );
}

#[test]
fn a_signature_with_only_a_valid_ml_dsa_part_is_rejected() {
    let k = key();
    let vk = k.verifying_key();
    let good = k.sign(b"message");
    // Valid ML-DSA part, Ed25519 part from another key.
    let other = SigningKey::from_seeds([9; 32], [5; 32]);
    let forged =
        Signature::from_parts(&other.sign(b"message").ed25519_bytes(), good.ml_dsa_bytes())
            .unwrap();
    assert_eq!(
        vk.verify(b"message", &forged),
        Err(KeyError::VerificationFailed)
    );
    // Valid ML-DSA part, garbage Ed25519 part.
    let forged = Signature::from_parts(&[1; 64], good.ml_dsa_bytes()).unwrap();
    assert_eq!(
        vk.verify(b"message", &forged),
        Err(KeyError::VerificationFailed)
    );
}

#[test]
fn a_plain_ed25519_signature_is_not_a_signature() {
    let sig = key().sign(b"m").ed25519_bytes();
    assert_eq!(
        Signature::from_bytes(&sig),
        Err(KeyError::MalformedSignature)
    );
}

#[test]
fn signature_length_is_checked() {
    for len in [0, 63, 64, 65, 4690, 4692] {
        assert_eq!(
            Signature::from_bytes(&vec![0; len]),
            Err(KeyError::MalformedSignature),
            "{len}"
        );
    }
}

#[test]
fn generates_from_caller_rng_deterministically() {
    let a = SigningKey::generate(&mut ChaCha8Rng::seed_from_u64(1));
    let b = SigningKey::generate(&mut ChaCha8Rng::seed_from_u64(1));
    let c = SigningKey::generate(&mut ChaCha8Rng::seed_from_u64(2));
    assert_eq!(a.verifying_key(), b.verifying_key());
    assert_ne!(a.verifying_key(), c.verifying_key());
}

#[test]
fn the_two_seeds_of_a_generated_key_are_independent() {
    let a = SigningKey::generate(&mut ChaCha8Rng::seed_from_u64(1));
    // Same Ed25519 key, different ML-DSA key: nothing derives one from the other.
    let ed_seed = {
        let der = a.to_pkcs8_der().unwrap();
        let info = pkcs8::PrivateKeyInfo::try_from(der.as_slice()).unwrap();
        <[u8; 32]>::try_from(&info.private_key[..32]).unwrap()
    };
    let b = SigningKey::from_seeds(ed_seed, [0; 32]);
    assert_eq!(
        a.verifying_key().ed25519_bytes(),
        b.verifying_key().ed25519_bytes()
    );
    assert_ne!(
        a.verifying_key().ml_dsa_bytes(),
        b.verifying_key().ml_dsa_bytes()
    );
}

#[test]
fn pkcs8_roundtrip() {
    let k = key();
    let der = k.to_pkcs8_der().unwrap();
    assert_eq!(
        SigningKey::from_pkcs8_der(&der).unwrap().verifying_key(),
        k.verifying_key()
    );
    let pem = k.to_pkcs8_pem().unwrap();
    assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
    assert_eq!(
        SigningKey::from_pkcs8_pem(&pem).unwrap().verifying_key(),
        k.verifying_key()
    );
}

#[test]
fn pkcs8_rejects_garbage_other_labels_and_plain_ed25519() {
    assert_eq!(
        SigningKey::from_pkcs8_der(&[1, 2, 3]).unwrap_err(),
        KeyError::Malformed
    );
    let pem = der::pem::encode_string("PUBLIC KEY", LineEnding::LF, &[0x30, 0]).unwrap();
    assert_eq!(
        SigningKey::from_pkcs8_pem(&pem).unwrap_err(),
        KeyError::Malformed
    );
    assert_eq!(
        SigningKey::from_pkcs8_pem("nonsense").unwrap_err(),
        KeyError::Malformed
    );
    // An RFC 8410 Ed25519 key has no ML-DSA half.
    let ed = ed25519_dalek::SigningKey::from_bytes(&[3; 32]);
    let der = ed25519_dalek::pkcs8::EncodePrivateKey::to_pkcs8_der(&ed).unwrap();
    assert_eq!(
        SigningKey::from_pkcs8_der(der.as_bytes()).unwrap_err(),
        KeyError::UnsupportedAlgorithm
    );
}

// RFC 8410 §4: SPKI with id-Ed25519 and absent parameters, plus the ML-DSA SPKI.
#[test]
fn spki_pair_roundtrip_and_encoding() {
    let vk = key().verifying_key();
    let ed = vk.to_spki();
    let der_ed = der::Encode::to_der(&ed).unwrap();
    // 12-byte prefix (SEQUENCE, AlgorithmIdentifier, BIT STRING header) + 32 key bytes.
    assert_eq!(der_ed.len(), 44);
    assert_eq!(&der_ed[..12], hex("302a300506032b6570032100"));
    let ml = vk.to_ml_dsa_spki();
    assert_eq!(ml.algorithm.oid, MLDSA87_OID);
    assert_eq!(VerifyingKey::from_spki_pair(&ed, &ml).unwrap(), vk);
}

#[test]
fn spki_pair_rejects_bad_input() {
    let vk = key().verifying_key();
    // Swapped algorithms.
    assert_eq!(
        VerifyingKey::from_spki_pair(&vk.to_ml_dsa_spki(), &vk.to_spki()),
        Err(KeyError::UnsupportedAlgorithm)
    );
    // Wrong algorithm (X25519, 1.3.101.110).
    let mut s = vk.to_spki();
    s.algorithm.oid = ObjectIdentifier::new_unwrap("1.3.101.110");
    assert_eq!(
        VerifyingKey::from_spki_pair(&s, &vk.to_ml_dsa_spki()),
        Err(KeyError::UnsupportedAlgorithm)
    );
    // Parameters present (RFC 8410 §3: MUST be absent).
    let mut s = vk.to_spki();
    s.algorithm.parameters = Some(der::asn1::Any::from(der::asn1::Null));
    assert_eq!(
        VerifyingKey::from_spki_pair(&s, &vk.to_ml_dsa_spki()),
        Err(KeyError::UnexpectedParameters)
    );
    // Wrong key lengths.
    let mut s = vk.to_spki();
    s.subject_public_key = der::asn1::BitString::from_bytes(&[0; 31]).unwrap();
    assert_eq!(
        VerifyingKey::from_spki_pair(&s, &vk.to_ml_dsa_spki()),
        Err(KeyError::InvalidPublicKey)
    );
    let mut m = vk.to_ml_dsa_spki();
    m.subject_public_key = der::asn1::BitString::from_bytes(&[0; 100]).unwrap();
    assert_eq!(
        VerifyingKey::from_spki_pair(&vk.to_spki(), &m),
        Err(KeyError::InvalidPublicKey)
    );
}

#[test]
fn debug_does_not_leak_secret() {
    let shown = format!("{:?}", key());
    assert!(!shown.contains("9d61"));
    assert!(shown.contains("SigningKey"));
}

// Reading a foreign Ed25519-only peer (polyproto-rs and others): its keys and
// signatures are plain RFC 8032, and Harmony can check them without pretending
// they are hybrid.
#[test]
fn ed25519_only_verification_of_foreign_signatures() {
    let sig = hex(SIG);
    verify_ed25519_only(&hex(PUB), b"", &sig).unwrap();
    assert_eq!(
        verify_ed25519_only(&hex(PUB), b"x", &sig),
        Err(KeyError::VerificationFailed)
    );
    assert_eq!(
        verify_ed25519_only(&hex(PUB), b"", &sig[..63]),
        Err(KeyError::MalformedSignature)
    );
    assert_eq!(
        verify_ed25519_only(&hex(PUB)[..31], b"", &sig),
        Err(KeyError::InvalidPublicKey)
    );
    // A hybrid key does not accept the same plain signature.
    assert_eq!(
        Signature::from_bytes(&sig),
        Err(KeyError::MalformedSignature)
    );
    // Small-order keys are refused, as in the hybrid path.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    assert!(verify_ed25519_only(&identity, b"", &sig).is_err());
}
