// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

use serde_json::json;

use super::*;
use crate::test_utils::{self, ACTOR_LIFETIME, Actor, HomeServer, NOW};

const SIGNED_AT: u64 = NOW + 1000;
const LATER: u64 = NOW + 5000;

struct World {
    hs: HomeServer,
    alice: Actor,
    fid: Fid,
}

fn world() -> World {
    let mut hs =
        test_utils::home_server_with_key(SigningKey::from_test_seed([1; 32]), "example.com");
    let alice = hs.issue_actor_with_key(
        SigningKey::from_test_seed([2; 32]),
        "alice@example.com",
        "laptop",
    );
    World {
        hs,
        alice,
        fid: "alice@example.com".parse().unwrap(),
    }
}

impl World {
    fn cache(&self, before: u64, after: u64, invalidated: Option<u64>) -> CacheValidity {
        CacheValidity::sign(
            self.alice.cert.serial(),
            before,
            after,
            invalidated,
            &self.hs.key,
        )
    }

    fn cache_with(&self, key: &SigningKey, before: u64, after: u64) -> CacheValidity {
        CacheValidity::sign(self.alice.cert.serial(), before, after, None, key)
    }

    /// A cache window around both the signing and evaluation times.
    fn good_cache(&self) -> CacheValidity {
        self.cache(NOW, NOW + 3600 * 12, None)
    }

    fn verify(
        &self,
        content: &[u8],
        sig: &Signature,
        cache: Option<&CacheValidity>,
        purpose: Purpose,
        signing_time: u64,
        now: u64,
    ) -> Verification {
        let msg = SignedMessage {
            content,
            signature: sig,
            sender: &self.fid,
            cert_serial: self.alice.cert.serial(),
            signing_time,
        };
        let ev = Evidence {
            actor_cert: &self.alice.cert,
            home_server_cert: &self.hs.cert,
            cache,
        };
        verify_message(&msg, &ev, purpose, now)
    }

    /// Verifies a correctly signed message.
    fn verify_ok_sig(
        &self,
        cache: Option<&CacheValidity>,
        purpose: Purpose,
        signing_time: u64,
        now: u64,
    ) -> Verification {
        let sig = sign_message(&self.alice.key, b"hello");
        self.verify(b"hello", &sig, cache, purpose, signing_time, now)
    }
}

fn state(v: &Verification) -> VerificationState {
    v.state
}

// §9.4: the message contents are signed by the session's identity key.
#[test]
fn sign_and_verify_bytes() {
    let w = world();
    let sig = sign_message(&w.alice.key, b"hello");
    assert_eq!(sig.to_bytes().len(), crate::keys::SIGNATURE_LEN);
    w.alice.cert.public_key().verify(b"hello", &sig).unwrap();
}

// §4.5, §9.4: JSON content is signed in canonical form.
#[test]
fn json_is_signed_canonically() {
    let w = world();
    let a = json!({"b": 1, "a": [true, null], "c": "x"});
    let b = json!({"c": "x", "a": [true, null], "b": 1});
    assert_eq!(
        String::from_utf8(signing_bytes(&a).unwrap()).unwrap(),
        r#"{"a":[true,null],"b":1,"c":"x"}"#
    );
    assert_eq!(signing_bytes(&a).unwrap(), signing_bytes(&b).unwrap());
    let sig = sign_json(&w.alice.key, &a).unwrap();
    assert_eq!(
        sig.to_bytes(),
        sign_json(&w.alice.key, &b).unwrap().to_bytes()
    );
    w.alice
        .cert
        .public_key()
        .verify(&signing_bytes(&a).unwrap(), &sig)
        .unwrap();
}

#[test]
fn json_beyond_ijson_is_refused() {
    let w = world();
    let big = json!({"n": 9_007_199_254_740_993_u64});
    assert!(matches!(
        signing_bytes(&big),
        Err(MessageError::Canonical(_))
    ));
    assert!(sign_json(&w.alice.key, &big).is_err());
}

// §9.5.3: the five states, their names and allowed effects.
#[test]
fn state_names_and_effects() {
    use VerificationState::*;
    for (s, name) in [
        (CurrentVerified, "currentVerified"),
        (HistoricallyVerified, "historicallyVerified"),
        (DegradedContinuity, "degradedContinuity"),
        (Rejected, "rejected"),
        (Revoked, "revoked"),
    ] {
        assert_eq!(s.as_str(), name);
        assert_eq!(serde_json::to_value(s).unwrap(), json!(name));
        assert_eq!(
            serde_json::from_value::<VerificationState>(json!(name)).unwrap(),
            s
        );
        // Only currentVerified authorizes anything new.
        assert_eq!(s.authorizes_new_actions(), s == CurrentVerified);
    }
    assert!(!Rejected.relayable());
    assert!(!DegradedContinuity.relayable());
    assert!(CurrentVerified.relayable() && HistoricallyVerified.relayable());
    assert!(serde_json::from_value::<VerificationState>(json!("extreme caution")).is_err());
}

// §9.5.1, §9.5.3 currentVerified: signature, cert valid, cache covers, not revoked.
#[test]
fn current_verified_for_new_action_and_existing_message() {
    let w = world();
    let cache = w.good_cache();
    for purpose in [Purpose::NewAction, Purpose::ExistingMessage] {
        let v = w.verify_ok_sig(Some(&cache), purpose, SIGNED_AT, LATER);
        assert_eq!(v.state, VerificationState::CurrentVerified, "{purpose:?}");
        assert_eq!(v.reason, Reason::Verified);
    }
}

// §9.5.1: tampered content or foreign signature fails.
#[test]
fn bad_signature_is_rejected() {
    let w = world();
    let cache = w.good_cache();
    let sig = sign_message(&w.alice.key, b"hello");
    let v = w.verify(
        b"hellp",
        &sig,
        Some(&cache),
        Purpose::NewAction,
        SIGNED_AT,
        LATER,
    );
    assert_eq!(
        (v.state, v.reason),
        (VerificationState::Rejected, Reason::BadSignature)
    );
    let other = sign_message(&SigningKey::from_test_seed([9; 32]), b"hello");
    let v = w.verify(
        b"hello",
        &other,
        Some(&cache),
        Purpose::ExistingMessage,
        SIGNED_AT,
        LATER,
    );
    assert_eq!(v.reason, Reason::BadSignature);
    assert_eq!(v.state, VerificationState::Rejected);
}

// §9.5.1: verification must be "strict": malleable signatures are rejected.
#[test]
fn malleable_signature_is_rejected() {
    // Ed25519 group order L, little endian.
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let w = world();
    let cache = w.good_cache();
    let sig = sign_message(&w.alice.key, b"hello");
    let mut bytes = sig.to_bytes();
    let mut carry = 0u16;
    for (b, l) in bytes[32..64].iter_mut().zip(L) {
        let sum = u16::from(*b) + u16::from(l) + carry;
        *b = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    let malleated = Signature::from_bytes(&bytes).unwrap();
    let v = w.verify(
        b"hello",
        &malleated,
        Some(&cache),
        Purpose::NewAction,
        SIGNED_AT,
        LATER,
    );
    assert_eq!(v.state, VerificationState::Rejected);
    assert_eq!(v.reason, Reason::BadSignature);
}

// §9.5.1: the cert attached to the message must match the sender.
#[test]
fn sender_and_serial_must_match_certificate() {
    let mut w = world();
    let cache = w.good_cache();
    let sig = sign_message(&w.alice.key, b"hello");
    let bob: Fid = "bob@example.com".parse().unwrap();
    let wrong_serial = Serial::try_from(777).unwrap();
    let ev = Evidence {
        actor_cert: &w.alice.cert,
        home_server_cert: &w.hs.cert,
        cache: Some(&cache),
    };
    for (sender, serial) in [(&bob, w.alice.cert.serial()), (&w.fid, &wrong_serial)] {
        let msg = SignedMessage {
            content: b"hello",
            signature: &sig,
            sender,
            cert_serial: serial,
            signing_time: SIGNED_AT,
        };
        let v = verify_message(&msg, &ev, Purpose::NewAction, LATER);
        assert_eq!(v.state, VerificationState::Rejected);
        assert_eq!(v.reason, Reason::SenderMismatch);
    }
    // Bob's valid cert does not vouch for a message claiming to be Alice's.
    let bob_actor = w.hs.issue_actor_with_key(
        SigningKey::from_test_seed([4; 32]),
        "bob@example.com",
        "phone",
    );
    let bob_sig = sign_message(&bob_actor.key, b"hello");
    let msg = SignedMessage {
        content: b"hello",
        signature: &bob_sig,
        sender: &w.fid,
        cert_serial: bob_actor.cert.serial(),
        signing_time: SIGNED_AT,
    };
    let ev = Evidence {
        actor_cert: &bob_actor.cert,
        home_server_cert: &w.hs.cert,
        cache: Some(&cache),
    };
    assert_eq!(
        verify_message(&msg, &ev, Purpose::NewAction, LATER).reason,
        Reason::SenderMismatch
    );
}

// §9.5.1: both certificates are checked as of the signing time.
#[test]
fn certificates_must_be_valid_at_signing_time() {
    let w = world();
    let cache = w.cache(0, u64::MAX, None);
    let before = w.verify_ok_sig(Some(&cache), Purpose::ExistingMessage, NOW - 1, LATER);
    assert_eq!(state(&before), VerificationState::Rejected);
    assert_eq!(
        before.reason,
        Reason::HomeServerCert(CertError::NotYetValid)
    );
    let after = NOW + ACTOR_LIFETIME + 1;
    let v = w.verify_ok_sig(Some(&cache), Purpose::ExistingMessage, after, after);
    assert_eq!(v.state, VerificationState::Rejected);
    assert_eq!(v.reason, Reason::ActorCert(CertError::Expired));
}

#[test]
fn home_server_certificate_is_checked() {
    let w = world();
    let cache = w.good_cache();
    // Another server's certificate cannot vouch for the actor.
    let other =
        test_utils::home_server_with_key(SigningKey::from_test_seed([8; 32]), "example.com");
    let sig = sign_message(&w.alice.key, b"hello");
    let msg = SignedMessage {
        content: b"hello",
        signature: &sig,
        sender: &w.fid,
        cert_serial: w.alice.cert.serial(),
        signing_time: SIGNED_AT,
    };
    let ev = Evidence {
        actor_cert: &w.alice.cert,
        home_server_cert: &other.cert,
        cache: Some(&cache),
    };
    let v = verify_message(&msg, &ev, Purpose::NewAction, LATER);
    assert_eq!(v.state, VerificationState::Rejected);
    assert!(matches!(v.reason, Reason::ActorCert(_)));
    // An actor certificate in the home server slot.
    let ev = Evidence {
        actor_cert: &w.alice.cert,
        home_server_cert: &w.alice.cert,
        cache: Some(&cache),
    };
    let v = verify_message(&msg, &ev, Purpose::NewAction, LATER);
    assert!(matches!(v.reason, Reason::HomeServerCert(_)));
    assert_eq!(v.state, VerificationState::Rejected);
}

// §9.5.3 / §9.6: freshness evidence is required for new actions; existing
// messages fall back to historicallyVerified.
#[test]
fn missing_cache_validity() {
    let w = world();
    let new = w.verify_ok_sig(None, Purpose::NewAction, SIGNED_AT, LATER);
    assert_eq!(new.state, VerificationState::Rejected);
    assert_eq!(new.reason, Reason::NoCacheValidity);
    let old = w.verify_ok_sig(None, Purpose::ExistingMessage, SIGNED_AT, LATER);
    assert_eq!(old.state, VerificationState::HistoricallyVerified);
    assert_eq!(old.reason, Reason::NoCacheValidity);
}

// §9.7.1: clients MUST reject cache validity whose signature is wrong.
#[test]
fn forged_cache_validity_is_rejected() {
    let w = world();
    let forged_key = SigningKey::from_test_seed([77; 32]);
    let forged = CacheValidity::sign(w.alice.cert.serial(), NOW, NOW + 3600, None, &forged_key);
    for purpose in [Purpose::NewAction, Purpose::ExistingMessage] {
        let v = w.verify_ok_sig(Some(&forged), purpose, SIGNED_AT, LATER);
        assert_eq!(v.state, VerificationState::Rejected);
        assert_eq!(v.reason, Reason::CacheSignatureInvalid);
    }
    // Information for another certificate does not apply.
    let other = CacheValidity::sign(
        &Serial::try_from(99).unwrap(),
        NOW,
        NOW + 3600,
        None,
        &w.hs.key,
    );
    let v = w.verify_ok_sig(Some(&other), Purpose::NewAction, SIGNED_AT, LATER);
    assert_eq!(v.reason, Reason::CacheSignatureInvalid);
    // A middleman widening the window breaks the signature.
    let mut widened = w.good_cache();
    widened.not_valid_after += 1;
    let v = w.verify_ok_sig(Some(&widened), Purpose::NewAction, SIGNED_AT, LATER);
    assert_eq!(v.reason, Reason::CacheSignatureInvalid);
    // Hiding an invalidation breaks it too.
    let mut hidden = w.cache(NOW, NOW + 3600 * 12, Some(SIGNED_AT));
    hidden.invalidated_at = None;
    let v = w.verify_ok_sig(Some(&hidden), Purpose::NewAction, SIGNED_AT, LATER);
    assert_eq!(v.reason, Reason::CacheSignatureInvalid);
}

// §9.5.3 currentVerified: cache validity covers the evaluation time for new
// actions, the signing time for existing messages.
#[test]
fn cache_window_coverage() {
    let w = world();
    // Covers the signing time but not the evaluation time.
    let old = w.cache(NOW, SIGNED_AT + 10, None);
    let v = w.verify_ok_sig(Some(&old), Purpose::NewAction, SIGNED_AT, LATER);
    assert_eq!(v.state, VerificationState::Rejected);
    assert_eq!(v.reason, Reason::CacheDoesNotCover);
    let v = w.verify_ok_sig(Some(&old), Purpose::ExistingMessage, SIGNED_AT, LATER);
    assert_eq!(v.state, VerificationState::CurrentVerified);
    // Covers the evaluation time but not the signing time.
    let fresh = w.cache(LATER - 10, LATER + 10, None);
    let v = w.verify_ok_sig(Some(&fresh), Purpose::NewAction, LATER, LATER);
    assert_eq!(v.state, VerificationState::CurrentVerified);
    let v = w.verify_ok_sig(Some(&fresh), Purpose::ExistingMessage, SIGNED_AT, LATER);
    assert_eq!(v.state, VerificationState::HistoricallyVerified);
    assert_eq!(v.reason, Reason::CacheDoesNotCover);
    // The window ends are inclusive.
    let edge = w.cache(LATER, LATER, None);
    let v = w.verify_ok_sig(Some(&edge), Purpose::NewAction, LATER, LATER);
    assert_eq!(v.state, VerificationState::CurrentVerified);
    let v = w.verify_ok_sig(Some(&edge), Purpose::NewAction, LATER, LATER + 1);
    assert_eq!(v.state, VerificationState::Rejected);
}

// §9.5.3 revoked: invalidation covering the applicable time.
#[test]
fn revocation_before_signing_time_revokes() {
    let w = world();
    let cache = w.cache(NOW, NOW + 3600 * 12, Some(SIGNED_AT - 1));
    for purpose in [Purpose::NewAction, Purpose::ExistingMessage] {
        let v = w.verify_ok_sig(Some(&cache), purpose, SIGNED_AT, LATER);
        assert_eq!(v.state, VerificationState::Revoked, "{purpose:?}");
        assert_eq!(v.reason, Reason::InvalidatedAt(SIGNED_AT - 1));
    }
    // Invalidation at the signing time itself covers it.
    let at = w.cache(NOW, NOW + 3600 * 12, Some(SIGNED_AT));
    let v = w.verify_ok_sig(Some(&at), Purpose::ExistingMessage, SIGNED_AT, LATER);
    assert_eq!(v.state, VerificationState::Revoked);
}

// §9.5.3 revoked: "Earlier messages retain only the historical status".
#[test]
fn revocation_after_signing_time_keeps_old_messages_historical() {
    let w = world();
    let cache = w.cache(NOW, NOW + 3600 * 12, Some(SIGNED_AT + 100));
    let old = w.verify_ok_sig(Some(&cache), Purpose::ExistingMessage, SIGNED_AT, LATER);
    assert_eq!(old.state, VerificationState::HistoricallyVerified);
    assert_eq!(old.reason, Reason::InvalidatedLater(SIGNED_AT + 100));
    // The same evidence refuses a new action, which is judged at `now`.
    let new = w.verify_ok_sig(Some(&cache), Purpose::NewAction, SIGNED_AT, LATER);
    assert_eq!(new.state, VerificationState::Revoked);
    // An invalidation that has not happened yet at `now` does not matter.
    let future = w.cache(NOW, NOW + 3600 * 12, Some(LATER + 100));
    let v = w.verify_ok_sig(Some(&future), Purpose::NewAction, SIGNED_AT, LATER);
    assert_eq!(v.state, VerificationState::CurrentVerified);
}

// §9.5.3: "historicallyVerified ... even when the actor's certificate has
// since expired"; but never for a new action.
#[test]
fn expired_certificate_is_historical_for_existing_messages_only() {
    let w = world();
    let now = NOW + ACTOR_LIFETIME + 10;
    let cache = w.cache(NOW, now + 100, None);
    let old = w.verify_ok_sig(Some(&cache), Purpose::ExistingMessage, SIGNED_AT, now);
    assert_eq!(old.state, VerificationState::HistoricallyVerified);
    assert_eq!(old.reason, Reason::CertNoLongerValid(CertError::Expired));
    let new = w.verify_ok_sig(Some(&cache), Purpose::NewAction, SIGNED_AT, now);
    assert_eq!(new.state, VerificationState::Rejected);
    assert_eq!(new.reason, Reason::ActorCert(CertError::Expired));
}

// §9.5.3: degradedContinuity is assigned only by an accepting foreign server
// under the availability profile, never by verification.
#[test]
fn verification_never_yields_degraded_continuity() {
    let w = world();
    let caches = [
        None,
        Some(w.good_cache()),
        Some(w.cache(LATER + 1, LATER + 2, None)),
        Some(w.cache(NOW, NOW + 10, Some(NOW + 5))),
    ];
    for cache in &caches {
        for purpose in [Purpose::NewAction, Purpose::ExistingMessage] {
            let v = w.verify_ok_sig(cache.as_ref(), purpose, SIGNED_AT, LATER);
            assert_ne!(v.state, VerificationState::DegradedContinuity);
        }
    }
}

// Harmony chat §4.8.1: an envelope's outer signature is Ed25519 over the JCS
// of an object; verification is the §9.5.1 one.
#[test]
fn chat_style_envelope_signature() {
    let w = world();
    let cache = w.good_cache();
    let envelope = json!({
        "context": "harmony-chat.v0.envelope", "channel_id": "c1", "kind": "message",
        "target_id": null, "author": "alice@example.com", "session_id": "laptop",
        "cert_serial": "2", "group_id": "g", "epoch": 17, "nonce": "n",
        "ciphertext_sha256": "x", "client_ref": "r", "client_ts": 0,
        "attachment_ids": [], "mention_hints": null, "reaction_tag": null
    });
    let sig = sign_json(&w.alice.key, &envelope).unwrap();
    let bytes = signing_bytes(&envelope).unwrap();
    let v = w.verify(
        &bytes,
        &sig,
        Some(&cache),
        Purpose::NewAction,
        SIGNED_AT,
        SIGNED_AT,
    );
    assert_eq!(v.state, VerificationState::CurrentVerified);
    let mut tampered = envelope.clone();
    tampered["epoch"] = json!(18);
    let v = w.verify(
        &signing_bytes(&tampered).unwrap(),
        &sig,
        Some(&cache),
        Purpose::NewAction,
        SIGNED_AT,
        SIGNED_AT,
    );
    assert_eq!(v.state, VerificationState::Rejected);
}

// §9.7.1: the signed string, spec examples.
#[test]
fn cache_signing_string_matches_spec_examples() {
    let s = Serial::try_from(41).unwrap();
    assert_eq!(
        CacheValidity::signing_string(&s, 1_761_088_523, 1_824_160_523, None),
        "41 1761088523 1824160523"
    );
    assert_eq!(
        CacheValidity::signing_string(&s, 1_761_088_523, 1_824_160_523, Some(1_808_172_622)),
        "41 1761088523 1824160523 1808172622"
    );
}

#[test]
fn cache_validity_sign_verify_and_window() {
    let w = world();
    let cv = w.cache(100, 200, None);
    assert_eq!(cv.verify(&w.alice.cert, &w.hs.cert), Ok(()));
    assert!(!cv.covers(99) && cv.covers(100) && cv.covers(200) && !cv.covers(201));
    // Wrong serial, wrong key, tampered fields.
    let bob_serial = CacheValidity::sign(&Serial::try_from(5).unwrap(), 100, 200, None, &w.hs.key);
    assert!(matches!(
        bob_serial.verify(&w.alice.cert, &w.hs.cert),
        Err(MessageError::CacheSignature(_))
    ));
    let mut t = cv.clone();
    t.not_valid_before = 99;
    assert!(t.verify(&w.alice.cert, &w.hs.cert).is_err());
    let mut t = cv;
    t.invalidated_at = Some(150);
    assert!(t.verify(&w.alice.cert, &w.hs.cert).is_err());
    let mut t = w.cache(100, 200, None);
    t.signature.truncate(10);
    assert!(t.verify(&w.alice.cert, &w.hs.cert).is_err());
    // Inverted windows cover nothing.
    assert!(!w.cache(200, 100, None).covers(150));
}

#[test]
fn cache_validity_json_shape() {
    let w = world();
    let cv = w.cache(100, 200, None);
    let v = serde_json::to_value(&cv).unwrap();
    assert_eq!(v["cacheNotValidBefore"], "100");
    assert_eq!(v["cacheNotValidAfter"], "200");
    assert_eq!(
        v["cacheSignature"].as_str().unwrap().len(),
        2 * crate::keys::SIGNATURE_LEN
    );
    assert!(v.get("invalidatedAt").is_none());
    assert_eq!(serde_json::from_value::<CacheValidity>(v).unwrap(), cv);
    let inv = w.cache(100, 200, Some(150));
    let v = serde_json::to_value(&inv).unwrap();
    assert_eq!(v["invalidatedAt"], "150");
    assert_eq!(serde_json::from_value::<CacheValidity>(v).unwrap(), inv);
}

#[test]
fn cache_validity_json_rejects_malformed() {
    let good =
        json!({"cacheNotValidBefore": "1", "cacheNotValidAfter": "2", "cacheSignature": "00"});
    assert!(serde_json::from_value::<CacheValidity>(good.clone()).is_ok());
    for (k, v) in [
        ("cacheNotValidBefore", json!(1)),
        ("cacheNotValidBefore", json!("-1")),
        ("cacheNotValidAfter", json!("01")),
        ("cacheNotValidAfter", json!("")),
        ("cacheNotValidAfter", json!("99999999999999999999999")),
        ("cacheSignature", json!("0g")),
        ("cacheSignature", json!("abc")),
        ("invalidatedAt", json!("x")),
        ("unknown", json!("1")),
    ] {
        let mut bad = good.clone();
        bad[k] = v;
        assert!(serde_json::from_value::<CacheValidity>(bad).is_err(), "{k}");
    }
    let mut missing = good;
    missing.as_object_mut().unwrap().remove("cacheSignature");
    assert!(serde_json::from_value::<CacheValidity>(missing).is_err());
}

// §9.5.1, §9.6: a verifier resolves certificates first; a miss is reported,
// not guessed.
#[test]
fn verification_through_cert_source() {
    let w = world();
    let sig = sign_message(&w.alice.key, b"hello");
    let msg = SignedMessage {
        content: b"hello",
        signature: &sig,
        sender: &w.fid,
        cert_serial: w.alice.cert.serial(),
        signing_time: SIGNED_AT,
    };
    let mut store = CertStore::new();
    assert_eq!(
        verify_message_with(&store, &msg, Purpose::NewAction, LATER),
        Err(MissingEvidence::ActorCert)
    );
    store.insert_actor(
        w.fid.clone(),
        ActorEvidence {
            cert: w.alice.cert.clone(),
            cache: Some(w.good_cache()),
        },
    );
    assert_eq!(
        verify_message_with(&store, &msg, Purpose::NewAction, LATER),
        Err(MissingEvidence::HomeServerCert)
    );
    store.insert_home_server("example.com", w.hs.cert.clone());
    let v = verify_message_with(&store, &msg, Purpose::NewAction, LATER).unwrap();
    assert_eq!(v.state, VerificationState::CurrentVerified);
    // A signing time before the home server's certificate existed finds none.
    let early = SignedMessage {
        signing_time: NOW - 1,
        ..msg
    };
    assert_eq!(
        verify_message_with(&store, &early, Purpose::ExistingMessage, LATER),
        Err(MissingEvidence::HomeServerCert)
    );
    // Another serial of the same actor is not found.
    let other = Serial::try_from(500).unwrap();
    let wrong = SignedMessage {
        cert_serial: &other,
        ..msg
    };
    assert_eq!(
        verify_message_with(&store, &wrong, Purpose::NewAction, LATER),
        Err(MissingEvidence::ActorCert)
    );
}

#[test]
fn cert_store_replaces_by_fid_and_serial() {
    let w = world();
    let mut store = CertStore::new();
    let ev = |cache| ActorEvidence {
        cert: w.alice.cert.clone(),
        cache,
    };
    store.insert_actor(w.fid.clone(), ev(None));
    store.insert_actor(w.fid.clone(), ev(Some(w.good_cache())));
    let got = store.actor_evidence(&w.fid, w.alice.cert.serial()).unwrap();
    assert_eq!(got.cache, Some(w.good_cache()));
    assert_eq!(store.actors.len(), 1);
}

// §9.5.2: external messages.
#[test]
fn external_messages() {
    let mut m = json!({"body": "hi"});
    assert!(!is_external(&m));
    assert_eq!(mark_external(false, &mut m), Err(ExternalError::NotAllowed));
    assert_eq!(m, json!({"body": "hi"}));
    assert_eq!(mark_external(true, &mut m), Ok(()));
    assert!(is_external(&m));
    assert_eq!(m["external"], json!(true));
    // A foreign `external: false` is replaced.
    let mut m = json!({"body": "hi", "external": false});
    mark_external(true, &mut m).unwrap();
    assert!(is_external(&m));
    for mut bad in [json!("text"), json!(null), json!([1])] {
        assert_eq!(
            mark_external(true, &mut bad),
            Err(ExternalError::NotAnObject)
        );
    }
    assert!(!is_external(&json!({"external": "true"})));
    assert!(!is_external(&json!("external")));
}

// ---- certificate_status: the signature-less core of a new action ----

#[test]
fn status_current_when_everything_holds() {
    let w = world();
    let cache = w.good_cache();
    let v = certificate_status(&w.alice.cert, &w.hs.cert, Some(&cache), SIGNED_AT);
    assert_eq!(v.state, VerificationState::CurrentVerified);
}

#[test]
fn status_without_cache_information_is_rejected() {
    let w = world();
    let v = certificate_status(&w.alice.cert, &w.hs.cert, None, SIGNED_AT);
    assert_eq!(
        (v.state, v.reason),
        (VerificationState::Rejected, Reason::NoCacheValidity)
    );
}

#[test]
fn status_with_a_forged_cache_signature_is_rejected() {
    let w = world();
    let forged = CacheValidity::sign(
        w.alice.cert.serial(),
        NOW,
        NOW + 3600,
        None,
        &SigningKey::from_test_seed([9; 32]),
    );
    let v = certificate_status(&w.alice.cert, &w.hs.cert, Some(&forged), SIGNED_AT);
    assert_eq!(
        (v.state, v.reason),
        (VerificationState::Rejected, Reason::CacheSignatureInvalid)
    );
}

#[test]
fn status_outside_the_cache_window_is_rejected() {
    let w = world();
    let cache = w.cache(NOW, NOW + 100, None);
    let v = certificate_status(&w.alice.cert, &w.hs.cert, Some(&cache), NOW + 101);
    assert_eq!(
        (v.state, v.reason),
        (VerificationState::Rejected, Reason::CacheDoesNotCover)
    );
}

#[test]
fn status_after_invalidation_is_revoked() {
    let w = world();
    let cache = w.cache(NOW, NOW + 3600, Some(NOW + 500));
    let v = certificate_status(&w.alice.cert, &w.hs.cert, Some(&cache), NOW + 600);
    assert_eq!(v.state, VerificationState::Revoked);
    assert_eq!(v.reason, Reason::InvalidatedAt(NOW + 500));
}

#[test]
fn status_of_an_expired_cert_is_rejected() {
    let w = world();
    let late = NOW + ACTOR_LIFETIME + 10;
    let cache = w.cache(NOW, late + 3600, None);
    let v = certificate_status(&w.alice.cert, &w.hs.cert, Some(&cache), late);
    assert_eq!(v.state, VerificationState::Rejected);
    assert!(matches!(v.reason, Reason::ActorCert(_)));
}

// Hybrid signatures: a message signature needs both parts (core §9.4 with ML-DSA added).
#[test]
fn a_message_signature_with_only_one_valid_part_is_rejected() {
    let w = world();
    let good = sign_message(&w.alice.key, b"hello");
    let other = sign_message(&SigningKey::from_test_seed([77; 32]), b"hello");
    // Valid Ed25519 part, ML-DSA part of another key.
    let only_ed = Signature::from_parts(&good.ed25519_bytes(), other.ml_dsa_bytes()).unwrap();
    // Valid ML-DSA part, Ed25519 part of another key.
    let only_ml = Signature::from_parts(&other.ed25519_bytes(), good.ml_dsa_bytes()).unwrap();
    for bad in [only_ed, only_ml] {
        let v = w.verify(
            b"hello",
            &bad,
            Some(&w.good_cache()),
            Purpose::NewAction,
            SIGNED_AT,
            SIGNED_AT,
        );
        assert_eq!(v.state, VerificationState::Rejected);
    }
    let v = w.verify(
        b"hello",
        &good,
        Some(&w.good_cache()),
        Purpose::NewAction,
        SIGNED_AT,
        SIGNED_AT,
    );
    assert_eq!(v.state, VerificationState::CurrentVerified);
}

#[test]
fn cache_validity_with_only_one_valid_part_is_rejected() {
    let w = world();
    let cv = w.cache(NOW, NOW + 100, None);
    cv.verify(&w.alice.cert, &w.hs.cert).unwrap();
    let other = SigningKey::from_test_seed([77; 32]);
    let alien = w.cache_with(&other, NOW, NOW + 100).signature;
    let good = Signature::from_bytes(&cv.signature).unwrap();
    let alien = Signature::from_bytes(&alien).unwrap();
    for bad in [
        Signature::from_parts(&good.ed25519_bytes(), alien.ml_dsa_bytes()).unwrap(),
        Signature::from_parts(&alien.ed25519_bytes(), good.ml_dsa_bytes()).unwrap(),
    ] {
        let mut t = cv.clone();
        t.signature = bad.to_bytes();
        assert!(t.verify(&w.alice.cert, &w.hs.cert).is_err());
    }
}
