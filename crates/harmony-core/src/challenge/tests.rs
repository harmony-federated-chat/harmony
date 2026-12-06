// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

use rand_chacha::ChaCha8Rng;
use rand_core::SeedableRng;
use serde_json::json;

use super::*;
use crate::test_utils::{self, Actor, HomeServer, NOW};

const NONCE: &str = "abcdefghijklmnopqrstuvwxyz012345";

fn challenge() -> ChallengeString {
    ChallengeString::new("example.org", NONCE, NOW + 300).unwrap()
}

fn setup() -> (HomeServer, Actor) {
    let mut hs =
        test_utils::home_server_with_key(SigningKey::from_test_seed([1; 32]), "example.com");
    let actor = hs.issue_actor_with_key(
        SigningKey::from_test_seed([2; 32]),
        "alice@example.com",
        "laptop",
    );
    (hs, actor)
}

fn trial(c: &ChallengeString, actor: &Actor) -> KeyTrialRequest {
    KeyTrialRequest::new(
        c,
        &actor.key,
        "alice@example.com".parse().unwrap(),
        actor.cert.serial().clone(),
    )
}

// §4.6: the challenge string is a JCS-encoded object with exactly these members.
#[test]
fn canonical_form_matches_spec_example() {
    let json = String::from_utf8(challenge().to_canonical_vec()).unwrap();
    assert_eq!(
        json,
        format!(
            r#"{{"context":"polyproto.core.v1.keytrial","expires":{},"nonce":"{NONCE}","requesting_server":"example.org"}}"#,
            NOW + 300
        )
    );
}

#[test]
fn parse_round_trip() {
    let c = challenge();
    assert_eq!(ChallengeString::parse(&c.to_canonical_vec()).unwrap(), c);
    // serde agrees with parse for non-strict input.
    let v: ChallengeString = serde_json::from_slice(&c.to_canonical_vec()).unwrap();
    assert_eq!(v, c);
}

// §4.6: "JCS-encoded": other encodings of the same data are not accepted.
#[test]
fn parse_rejects_non_canonical_and_malformed() {
    let c = challenge();
    let pretty = serde_json::to_vec_pretty(&c).unwrap();
    assert!(matches!(
        ChallengeString::parse(&pretty),
        Err(ChallengeError::Malformed(_))
    ));
    assert!(matches!(
        ChallengeString::parse(b"{"),
        Err(ChallengeError::Malformed(_))
    ));
    let extra = json!({
        "context": CONTEXT, "requesting_server": "example.org", "nonce": NONCE,
        "expires": 5, "extra": 1
    });
    assert!(ChallengeString::parse(&crate::canonical_json::to_vec(&extra).unwrap()).is_err());
    let missing = json!({ "context": CONTEXT, "nonce": NONCE, "expires": 5 });
    assert!(ChallengeString::parse(&crate::canonical_json::to_vec(&missing).unwrap()).is_err());
}

// §4.6: actors verify the scheme (signing oracle defence).
#[test]
fn parse_rejects_wrong_context() {
    let other = json!({
        "context": "polyproto.core.v1.sensitive", "requesting_server": "example.org",
        "nonce": NONCE, "expires": 5
    });
    assert_eq!(
        ChallengeString::parse(&crate::canonical_json::to_vec(&other).unwrap()),
        Err(ChallengeError::WrongContext)
    );
}

// §4.6: nonce is 32 to 256 ASCII printable characters, excluding space.
#[test]
fn nonce_rules() {
    let ok = |n: &str| ChallengeString::new("example.org", n, 1);
    assert!(ok(&"a".repeat(32)).is_ok());
    assert!(ok(&"a".repeat(256)).is_ok());
    assert!(ok(&"!~".repeat(16)).is_ok());
    assert_eq!(ok(&"a".repeat(31)), Err(ChallengeError::NonceLength));
    assert_eq!(ok(&"a".repeat(257)), Err(ChallengeError::NonceLength));
    assert_eq!(
        ok(&format!("{} {}", "a".repeat(20), "b".repeat(20))),
        Err(ChallengeError::NonceChar(' '))
    );
    assert_eq!(
        ok(&format!("{}\n{}", "a".repeat(20), "b".repeat(20))),
        Err(ChallengeError::NonceChar('\n'))
    );
    assert_eq!(
        ok(&format!("{}é{}", "a".repeat(20), "b".repeat(20))),
        Err(ChallengeError::NonceChar('é'))
    );
    assert_eq!(ok(""), Err(ChallengeError::NonceLength));
}

#[test]
fn requesting_server_must_be_a_domain() {
    for bad in [
        "",
        "Example.org",
        "exa mple.org",
        "example.org:",
        "example.org:0",
        "Example.org:8080",
        "-a.org",
    ] {
        assert!(
            matches!(
                ChallengeString::new(bad, NONCE, 1),
                Err(ChallengeError::InvalidServer(_))
            ),
            "{bad:?}"
        );
    }
}

// A server with a port (`example.org:8443`) names itself with it, as in its FIDs.
#[test]
fn requesting_server_may_have_a_port() {
    let c = ChallengeString::new("example.org:8443", NONCE, 1).unwrap();
    assert_eq!(c.requesting_server(), "example.org:8443");
    let back = ChallengeString::parse(&c.to_canonical_vec()).unwrap();
    assert_eq!(back, c);
}

// §4.6 tip: 64 random alphanumeric characters with all three classes.
#[test]
fn generated_nonce_follows_recommendation() {
    let mut rng = ChaCha8Rng::seed_from_u64(1);
    let a = ChallengeString::generate(&mut rng, "example.org", 10).unwrap();
    let b = ChallengeString::generate(&mut rng, "example.org", 10).unwrap();
    assert_ne!(a.nonce(), b.nonce());
    for c in [&a, &b] {
        let n = c.nonce();
        assert_eq!(n.len(), GENERATED_NONCE_LEN);
        assert!(n.bytes().all(|b| b.is_ascii_alphanumeric()));
        assert!(n.bytes().any(|b| b.is_ascii_lowercase()));
        assert!(n.bytes().any(|b| b.is_ascii_uppercase()));
        assert!(n.bytes().any(|b| b.is_ascii_digit()));
    }
    assert!(ChallengeString::generate(&mut rng, "Bad Domain", 10).is_err());
}

// §4.6: expires; "surpasses" means the timestamp itself is still fine.
#[test]
fn expiry_boundary() {
    let c = challenge();
    assert_eq!(c.check_unexpired(NOW), Ok(()));
    assert_eq!(c.check_unexpired(NOW + 300), Ok(()));
    assert_eq!(c.check_unexpired(NOW + 301), Err(ChallengeError::Expired));
}

// §4.6: actors check scheme, requesting_server, and expiry before signing.
#[test]
fn actor_checks_before_signing() {
    let bytes = challenge().to_canonical_vec();
    assert!(ChallengeString::parse_for_actor(&bytes, "example.org", NOW).is_ok());
    assert_eq!(
        ChallengeString::parse_for_actor(&bytes, "evil.example", NOW),
        Err(ChallengeError::WrongServer)
    );
    assert_eq!(
        ChallengeString::parse_for_actor(&bytes, "example.org", NOW + 301),
        Err(ChallengeError::Expired)
    );
    assert!(ChallengeString::parse_for_actor(b"{}", "example.org", NOW).is_err());
}

// §4.6: the actor signs the entire string; the server checks key possession.
#[test]
fn signed_challenge_verifies_with_cert() {
    let (_hs, actor) = setup();
    let c = challenge();
    let sig = c.sign(&actor.key);
    assert_eq!(sig.to_bytes().len(), crate::keys::SIGNATURE_LEN);
    // The signature is over the canonical bytes.
    actor
        .cert
        .public_key()
        .verify(&c.to_canonical_vec(), &sig)
        .unwrap();
    assert_eq!(c.verify(&sig, &actor.cert, NOW), Ok(()));
}

#[test]
fn challenge_verification_negative_cases() {
    let (mut hs, actor) = setup();
    let c = challenge();
    let sig = c.sign(&actor.key);
    // Expired challenge.
    assert_eq!(
        c.verify(&sig, &actor.cert, NOW + 301),
        Err(ChallengeError::Expired)
    );
    // Another challenge (different nonce): a replayed signature fails.
    let other = ChallengeString::new("example.org", &"z".repeat(32), NOW + 300).unwrap();
    assert_eq!(
        other.verify(&sig, &actor.cert, NOW),
        Err(ChallengeError::Key(KeyError::VerificationFailed))
    );
    // Signed with a different session's key.
    let bob = hs.issue_actor_with_key(
        SigningKey::from_test_seed([3; 32]),
        "bob@example.com",
        "phone",
    );
    assert_eq!(
        c.verify(&sig, &bob.cert, NOW),
        Err(ChallengeError::Key(KeyError::VerificationFailed))
    );
    // Tampered signature.
    let mut bytes = sig.to_bytes();
    bytes[10] ^= 0x40;
    let bad = Signature::from_bytes(&bytes).unwrap();
    assert!(c.verify(&bad, &actor.cert, NOW).is_err());
}

#[test]
fn key_trial_verifies_end_to_end() {
    let (hs, actor) = setup();
    let c = challenge();
    let t = trial(&c, &actor);
    assert_eq!(t.verify(&c, &actor.cert, &hs.cert, NOW), Ok(()));
}

#[test]
fn key_trial_negative_cases() {
    let (mut hs, actor) = setup();
    let c = challenge();
    let t = trial(&c, &actor);

    // Wrong FID or serial for the presented certificate.
    let mut wrong = t.clone();
    wrong.federation_id = "bob@example.com".parse().unwrap();
    assert_eq!(
        wrong.verify(&c, &actor.cert, &hs.cert, NOW),
        Err(ChallengeError::CertMismatch)
    );
    let mut wrong = t.clone();
    wrong.cert_serial = Serial::try_from(9999).unwrap();
    assert_eq!(
        wrong.verify(&c, &actor.cert, &hs.cert, NOW),
        Err(ChallengeError::CertMismatch)
    );

    // Signature by another key.
    let bob = hs.issue_actor_with_key(
        SigningKey::from_test_seed([3; 32]),
        "alice@example.com",
        "tablet",
    );
    let forged = KeyTrialRequest::new(
        &c,
        &bob.key,
        "alice@example.com".parse().unwrap(),
        actor.cert.serial().clone(),
    );
    assert_eq!(
        forged.verify(&c, &actor.cert, &hs.cert, NOW),
        Err(ChallengeError::Key(KeyError::VerificationFailed))
    );

    // Expired challenge, expired certificate, certificate of another server.
    assert_eq!(
        t.verify(&c, &actor.cert, &hs.cert, NOW + 301),
        Err(ChallengeError::Expired)
    );
    let long = ChallengeString::new("example.org", NONCE, NOW + 100 * 24 * 3600).unwrap();
    let t_long = trial(&long, &actor);
    assert_eq!(
        t_long.verify(&long, &actor.cert, &hs.cert, NOW + 31 * 24 * 3600),
        Err(ChallengeError::Cert(CertError::Expired))
    );
    let other_hs =
        test_utils::home_server_with_key(SigningKey::from_test_seed([9; 32]), "example.com");
    assert!(matches!(
        t.verify(&c, &actor.cert, &other_hs.cert, NOW),
        Err(ChallengeError::Cert(_))
    ));
}

// §6.8: POST keytrial { signature, federation_id, cert_serial }.
#[test]
fn key_trial_json_round_trip() {
    let (_hs, actor) = setup();
    let t = trial(&challenge(), &actor);
    let v = serde_json::to_value(&t).unwrap();
    assert_eq!(v["federation_id"], "alice@example.com");
    assert_eq!(v["cert_serial"], "2");
    assert_eq!(
        v["signature"].as_str().unwrap().len(),
        2 * crate::keys::SIGNATURE_LEN
    );
    assert_eq!(v.as_object().unwrap().len(), 3);
    let back: KeyTrialRequest = serde_json::from_value(v).unwrap();
    assert_eq!(back, t);
}

#[test]
fn key_trial_json_rejects_malformed() {
    let good = json!({"signature": "00", "federation_id": "a@example.com", "cert_serial": "1"});
    assert!(serde_json::from_value::<KeyTrialRequest>(good.clone()).is_ok());
    for (k, v) in [
        ("signature", json!("zz")),
        ("signature", json!("abc")),
        ("federation_id", json!("nope")),
        ("cert_serial", json!("0")),
        ("cert_serial", json!("12x")),
        ("cert_serial", json!(5)),
        ("extra", json!(1)),
    ] {
        let mut bad = good.clone();
        bad[k] = v;
        assert!(
            serde_json::from_value::<KeyTrialRequest>(bad).is_err(),
            "{k}"
        );
    }
    let mut missing = good;
    missing.as_object_mut().unwrap().remove("cert_serial");
    assert!(serde_json::from_value::<KeyTrialRequest>(missing).is_err());
}

// §4.6 with hybrid keys: the key trial needs both signature parts.
#[test]
fn key_trial_with_only_one_valid_part_is_rejected() {
    let (hs, actor) = setup();
    let c = challenge();
    let good = c.sign(&actor.key);
    let other = c.sign(&SigningKey::from_test_seed([77; 32]));
    let only_ed = Signature::from_parts(&good.ed25519_bytes(), other.ml_dsa_bytes()).unwrap();
    let only_ml = Signature::from_parts(&other.ed25519_bytes(), good.ml_dsa_bytes()).unwrap();
    for bad in [only_ed, only_ml] {
        let mut t = trial(&c, &actor);
        t.signature = bad.to_bytes();
        assert!(t.verify(&c, &actor.cert, &hs.cert, NOW).is_err());
    }
    trial(&c, &actor)
        .verify(&c, &actor.cert, &hs.cert, NOW)
        .unwrap();
}

// §11.2.1: a baseline session proves the key against the cached copy of a certificate that may
// have expired since, so the check is the key and the identity, not the certificate's validity.
#[test]
fn key_proof_checks_the_key_but_not_the_certificate_validity() {
    let (_, actor) = setup();
    let c = challenge();
    let t = trial(&c, &actor);
    let long_after = actor.cert.validity().not_after + 10 * 24 * 3600;
    assert!(t.verify_key_proof(&c, &actor.cert, NOW).is_ok());
    // The challenge itself must not have expired.
    assert!(t.verify_key_proof(&c, &actor.cert, NOW + 301).is_err());
    // Long after the certificate expired, a fresh challenge still proves the key.
    let late = ChallengeString::new("example.org", NONCE, long_after + 300).unwrap();
    assert!(
        trial(&late, &actor)
            .verify_key_proof(&late, &actor.cert, long_after)
            .is_ok()
    );
    // Another certificate's key does not verify.
    let mut hs =
        test_utils::home_server_with_key(SigningKey::from_test_seed([1; 32]), "example.com");
    let other = hs.issue_actor_with_key(
        SigningKey::from_test_seed([7; 32]),
        "alice@example.com",
        "phone",
    );
    assert!(t.verify_key_proof(&c, &other.cert, NOW).is_err());
}
