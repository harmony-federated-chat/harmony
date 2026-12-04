// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Signatures over messages, challenge strings and key trials, in both directions, on the Ed25519
//! part. Harmony signs hybrid: the first 64 bytes of its signature are a plain Ed25519 signature.

mod common;

use common::*;
use harmony_core::{
    certs::Serial,
    challenge::{ChallengeString, KeyTrialRequest},
    fid::Fid,
    keys::{Signature as HSignature, SigningKey, verify_ed25519_only},
    message::{sign_json, signing_bytes},
};
use polyproto::{
    CanonicalJson as _,
    key::{PrivateKey as _, PublicKey as _},
    signature::Signature as _,
    types::{FederationId, KeyTrial, KeyTrialResponse},
};
use serde_json::json;

fn message() -> serde_json::Value {
    json!({"t": "chat.message", "n": "example.com/chat", "d": {"text": "hi \u{20ac}", "z": [1, 2.5]}})
}

fn harmony_key() -> SigningKey {
    SigningKey::from_test_seed([7; 32])
}

// ---- Harmony signs, polyproto-rs verifies ----

#[test]
fn polyproto_rs_verifies_harmony_message_signatures() {
    let key = harmony_key();
    let sig = sign_json(&key, &message()).unwrap();
    let bytes = signing_bytes(&message()).unwrap();
    let pk = pp_pub(key.verifying_key().ed25519_bytes());
    let ed = PpSig::from_bytes(&sig.ed25519_bytes()).unwrap();
    pk.verify_signature(&ed, &bytes)
        .expect("Ed25519 part verifies");
    assert!(pk.verify_signature(&ed, b"other").is_err());
}

#[test]
fn polyproto_rs_verifies_harmony_challenge_and_key_trial_signatures() {
    let key = harmony_key();
    let pk = pp_pub(key.verifying_key().ed25519_bytes());
    let challenge = ChallengeString::new("example.com", &"n".repeat(64), 2_000_000_000).unwrap();
    let sig = challenge.sign(&key);
    let ed = PpSig::from_bytes(&sig.ed25519_bytes()).unwrap();
    pk.verify_signature(&ed, &challenge.to_canonical_vec())
        .expect("Ed25519 part of the signed challenge");

    // polyproto-rs's own key-trial type: `trial` is the signed string, the response carries the
    // signature in hex. The challenge string, being canonical JSON, is a valid `trial`.
    let trial = KeyTrial {
        trial: String::from_utf8(challenge.to_canonical_vec()).unwrap(),
        expires: 2_000_000_000,
    };
    let response = KeyTrialResponse {
        signature: hex(&sig.ed25519_bytes()),
        serial_number: 5u64.into(),
    };
    // polyproto-rs compares `expires > now` and fails; see `polyproto_rs_key_trial_expiry_...`.
    // After expiry it accepts a signature that is valid.
    response
        .verify_response::<PpSig, PpPub>(&trial, 2_000_000_001, &pk)
        .expect("signature matches the trial string");
}

/// The expiry check in polyproto-rs's `KeyTrialResponse::verify_response` is inverted: a response
/// inside the lifetime is refused (`expires > now` is an error), one after it is accepted. The
/// doc comment says the opposite is intended. Not Harmony's problem; recorded so nobody builds on
/// it.
#[test]
fn polyproto_rs_key_trial_expiry_check_is_inverted() {
    let key = PpKey::generate(&mut rand::rng());
    let trial = KeyTrial {
        trial: "t".repeat(40),
        expires: 1000,
    };
    let response = KeyTrialResponse {
        signature: key.sign(trial.trial.as_bytes()).as_hex(),
        serial_number: 1u64.into(),
    };
    let pk = key.pubkey();
    assert!(
        response
            .verify_response::<PpSig, PpPub>(&trial, 999, &pk)
            .is_err(),
        "in time"
    );
    assert!(
        response
            .verify_response::<PpSig, PpPub>(&trial, 1001, &pk)
            .is_ok(),
        "expired"
    );
}

// ---- polyproto-rs signs, Harmony verifies the Ed25519 part ----

#[test]
fn harmony_verifies_polyproto_rs_message_signatures() {
    let key = PpKey::generate(&mut rand::rng());
    let canonical = message().to_json_canonical().unwrap();
    // Both canonical encodings are the same bytes.
    assert_eq!(
        canonical.as_bytes(),
        signing_bytes(&message()).unwrap().as_slice()
    );
    let sig = key.sign(canonical.as_bytes());
    let pub_bytes = key.pubkey().as_bytes();
    verify_ed25519_only(&pub_bytes, canonical.as_bytes(), &sig.as_bytes()).unwrap();
    assert!(verify_ed25519_only(&pub_bytes, b"other", &sig.as_bytes()).is_err());
}

#[test]
fn harmony_verifies_polyproto_rs_challenge_signatures() {
    let key = PpKey::generate(&mut rand::rng());
    let challenge = ChallengeString::new("example.com", &"n".repeat(64), 2_000_000_000).unwrap();
    let sig = key.sign(&challenge.to_canonical_vec());
    verify_ed25519_only(
        &key.pubkey().as_bytes(),
        &challenge.to_canonical_vec(),
        &sig.as_bytes(),
    )
    .unwrap();
    // polyproto-rs signs the `trial` string's bytes the same way.
    let trial = KeyTrial {
        trial: String::from_utf8(challenge.to_canonical_vec()).unwrap(),
        expires: 2_000_000_000,
    };
    let response = trial
        .into_response(key.clone(), &pp_actor_cert_for(&key))
        .unwrap();
    let raw = unhex(&response.signature);
    verify_ed25519_only(
        &key.pubkey().as_bytes(),
        &challenge.to_canonical_vec(),
        &raw,
    )
    .unwrap();
}

/// A bare polyproto-rs signature is not a hybrid signature: Harmony's own verification says so
/// ("malformed", not "invalid"), instead of accepting Ed25519 alone.
#[test]
fn harmony_refuses_a_plain_ed25519_signature_as_hybrid() {
    let key = PpKey::generate(&mut rand::rng());
    let sig = key.sign(b"m");
    let err = HSignature::from_bytes(&sig.as_bytes()).unwrap_err();
    assert_eq!(err, harmony_core::keys::KeyError::MalformedSignature);
}

// ---- wire format of the key trial answer ----

/// §6.8 names the body `{ signature, federation_id, cert_serial }`. Harmony follows that text;
/// polyproto-rs's `KeyTrialCompleted` (taken from its OpenAPI document) uses `fid` and
/// `serialNumber`.
#[test]
fn key_trial_answer_member_names_differ() {
    let fid: Fid = FID.parse().unwrap();
    let req = KeyTrialRequest::new(
        &ChallengeString::new("example.com", &"n".repeat(64), 2_000_000_000).unwrap(),
        &harmony_key(),
        fid,
        Serial::try_from(5).unwrap(),
    );
    let mut h: Vec<String> = serde_json::to_value(&req)
        .unwrap()
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    h.sort();
    assert_eq!(h, ["cert_serial", "federation_id", "signature"]);

    let p = polyproto::types::KeyTrialCompleted {
        signature: "00".into(),
        fid: FederationId::new(FID).unwrap(),
        serial_number: 5,
    };
    let mut p: Vec<String> = serde_json::to_value(&p)
        .unwrap()
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    p.sort();
    assert_eq!(p, ["fid", "serialNumber", "signature"]);
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// An actor certificate for `key`, only because `into_response` wants one for the serial number.
fn pp_actor_cert_for(key: &PpKey) -> PpActorCert {
    use polyproto::certs::{
        capabilities::ActorCapabilities, idcert::IdCertBehaviors as _, idcerttbs::IdCertTbsActor,
    };
    use polyproto::types::SerialNumber;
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
    PpActorCert::try_from_tbs(
        &tbs,
        key,
        SerialNumber::from_bytes_be(&[2]).unwrap(),
        pp_hs_dn(),
        pp_validity(),
    )
    .unwrap()
}
