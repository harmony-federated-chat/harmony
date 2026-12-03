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
    SigningKey::from_ed25519_seed(hex(SEED).try_into().unwrap())
}

// §4.2: Ed25519 is the mandatory algorithm. Known-answer test (RFC 8032).
#[test]
fn ed25519_known_answer() {
    let k = key();
    assert_eq!(k.algorithm(), Algorithm::Ed25519);
    assert_eq!(k.verifying_key().as_bytes(), hex(PUB));
    let sig = k.sign(b"");
    assert_eq!(sig.to_bytes(), hex(SIG));
    k.verifying_key().verify(b"", &sig).unwrap();
}

#[test]
fn rejects_wrong_message_key_and_signature() {
    let k = key();
    let sig = k.sign(b"message");
    let vk = k.verifying_key();
    assert_eq!(vk.verify(b"other", &sig), Err(KeyError::VerificationFailed));
    let other = SigningKey::from_ed25519_seed([1; 32]).verifying_key();
    assert_eq!(
        other.verify(b"message", &sig),
        Err(KeyError::VerificationFailed)
    );
    let mut bytes = sig.to_bytes();
    bytes[0] ^= 1;
    let bad = Signature::from_bytes(Algorithm::Ed25519, &bytes).unwrap();
    assert_eq!(
        vk.verify(b"message", &bad),
        Err(KeyError::VerificationFailed)
    );
}

#[test]
fn signature_length_is_checked() {
    assert_eq!(
        Signature::from_bytes(Algorithm::Ed25519, &[0; 63]),
        Err(KeyError::MalformedSignature)
    );
    assert_eq!(
        Signature::from_bytes(Algorithm::Ed25519, &[0; 65]),
        Err(KeyError::MalformedSignature)
    );
    assert_eq!(
        Signature::from_bytes(Algorithm::Ed25519, &[]),
        Err(KeyError::MalformedSignature)
    );
}

#[test]
fn generates_from_caller_rng_deterministically() {
    let a = SigningKey::generate_ed25519(&mut ChaCha8Rng::seed_from_u64(1));
    let b = SigningKey::generate_ed25519(&mut ChaCha8Rng::seed_from_u64(1));
    let c = SigningKey::generate_ed25519(&mut ChaCha8Rng::seed_from_u64(2));
    assert_eq!(a.verifying_key(), b.verifying_key());
    assert_ne!(a.verifying_key(), c.verifying_key());
}

// RFC 8410 §7: PKCS #8 private key.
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
fn pkcs8_rejects_garbage_and_other_labels() {
    assert_eq!(
        SigningKey::from_pkcs8_der(&[1, 2, 3]).unwrap_err(),
        KeyError::Malformed
    );
    let pem = key().verifying_key().to_spki_pem().unwrap();
    assert_eq!(
        SigningKey::from_pkcs8_pem(&pem).unwrap_err(),
        KeyError::Malformed
    );
    assert_eq!(
        SigningKey::from_pkcs8_pem("nonsense").unwrap_err(),
        KeyError::Malformed
    );
}

// RFC 8410 §4: SPKI with id-Ed25519 and absent parameters.
#[test]
fn spki_roundtrip_and_encoding() {
    let vk = key().verifying_key();
    let der = vk.to_spki_der().unwrap();
    // 12-byte prefix (SEQUENCE, AlgorithmIdentifier, BIT STRING header) + 32 key bytes.
    assert_eq!(der.len(), 44);
    assert_eq!(&der[..12], hex("302a300506032b6570032100"));
    assert_eq!(VerifyingKey::from_spki_der(&der).unwrap(), vk);
    let pem = vk.to_spki_pem().unwrap();
    assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
    assert_eq!(VerifyingKey::from_spki_pem(&pem).unwrap(), vk);
}

#[test]
fn spki_rejects_bad_input() {
    let vk = key().verifying_key();
    // Wrong algorithm (X25519, 1.3.101.110).
    let mut s = vk.to_spki();
    s.algorithm.oid = ObjectIdentifier::new_unwrap("1.3.101.110");
    assert_eq!(
        VerifyingKey::from_spki(&s),
        Err(KeyError::UnsupportedAlgorithm)
    );
    // Parameters present (RFC 8410 §3: MUST be absent).
    let mut s = vk.to_spki();
    s.algorithm.parameters = Some(der::asn1::Any::from(der::asn1::Null));
    assert_eq!(
        VerifyingKey::from_spki(&s),
        Err(KeyError::UnexpectedParameters)
    );
    // Wrong key length.
    let mut s = vk.to_spki();
    s.subject_public_key = der::asn1::BitString::from_bytes(&[0; 31]).unwrap();
    assert_eq!(VerifyingKey::from_spki(&s), Err(KeyError::InvalidPublicKey));
    // Garbage.
    assert_eq!(
        VerifyingKey::from_spki_der(&[0x30, 0x00]).unwrap_err(),
        KeyError::Malformed
    );
    assert_eq!(
        VerifyingKey::from_spki_pem("x").unwrap_err(),
        KeyError::Malformed
    );
    // A private-key PEM is not a public key.
    let pem = key().to_pkcs8_pem().unwrap();
    assert_eq!(
        VerifyingKey::from_spki_pem(&pem).unwrap_err(),
        KeyError::Malformed
    );
}

#[test]
fn debug_does_not_leak_secret() {
    let shown = format!("{:?}", key());
    assert!(!shown.contains("9d61"));
    assert!(shown.contains("SigningKey"));
}
