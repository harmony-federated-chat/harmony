// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

use super::*;
use crate::keys::SigningKey;
use crate::message::{CacheValidity, Evidence, Purpose, VerificationState};
use crate::test_utils::{self, Actor, HomeServer, NOW};

fn pid(s: &str) -> PersonaId {
    s.parse().unwrap()
}

#[test]
fn persona_ids_follow_the_spec_pattern() {
    for ok in ["work", "a", "x.y_z%+-9", "abcdefghij0123456789"] {
        assert_eq!(pid(ok).as_str(), ok);
    }
    assert_eq!("root".parse::<PersonaId>().unwrap(), PersonaId::root());
    assert!(PersonaId::root().is_root());
    assert!(!pid("work").is_root());
    for bad in ["", "has space", "abcdefghij0123456789x", "a@b", "a:b"] {
        assert!(bad.parse::<PersonaId>().is_err(), "{bad:?}");
    }
}

#[test]
fn persona_ids_are_lowercased_not_accepted_in_upper_case() {
    // Like FIDs the text is case-insensitive on input, normalised on parse.
    assert_eq!(pid("Work").as_str(), "work");
}

#[test]
fn references_parse_both_forms() {
    let r: PersonaRef = "@work:xenia@example.com".parse().unwrap();
    assert_eq!(r.pid().as_str(), "work");
    assert_eq!(r.fid().to_string(), "xenia@example.com");
    assert_eq!(r.to_string(), "@work:xenia@example.com");

    let with_port: PersonaRef = "@work:xenia@example.com:8080".parse().unwrap();
    assert_eq!(with_port.fid().port(), Some(8080));
    assert_eq!(with_port.to_string(), "@work:xenia@example.com:8080");

    // Syntactic sugar for the root persona (core §3.4).
    let root: PersonaRef = "@xenia@example.com".parse().unwrap();
    assert!(root.pid().is_root());
    assert_eq!(root, "@root:xenia@example.com".parse().unwrap());
    assert_eq!(root.to_string(), "@xenia@example.com");
    let root_port: PersonaRef = "@xenia@example.com:99".parse().unwrap();
    assert!(root_port.pid().is_root());
}

#[test]
fn bad_references_are_refused() {
    for bad in [
        "work:xenia@example.com",
        "@:xenia@example.com",
        "@work:xenia",
        "@work:",
        "@",
        "@toolongtoolongtoolongx:a@b.c",
        "@work:@example.com",
    ] {
        assert!(bad.parse::<PersonaRef>().is_err(), "{bad:?}");
    }
}

#[test]
fn profiles_are_checked() {
    assert!(PersonaProfile::new(Some("Work me".into()), Some("hi".into()), None, None).is_ok());
    assert!(PersonaProfile::new(None, None, None, None).is_ok());
    assert!(PersonaProfile::new(Some(String::new()), None, None, None).is_err());
    assert!(PersonaProfile::new(Some("x".repeat(33)), None, None, None).is_err());
    assert!(PersonaProfile::new(None, Some("x".repeat(257)), None, None).is_err());
    assert!(PersonaProfile::new(None, None, Some("x".repeat(65)), None).is_err());
    assert!(PersonaProfile::new(None, None, None, Some("x".repeat(65))).is_err());
    let trimmed = PersonaProfile::new(Some("  Alice ".into()), None, None, None).unwrap();
    assert_eq!(trimmed.display_name(), Some("Alice"));
}

#[test]
fn a_profile_carries_a_banner_and_a_bio_with_line_breaks() {
    let p = PersonaProfile::new(
        Some("Alice".into()),
        Some("line one\nline two".into()),
        Some("avatar1".into()),
        Some("banner1".into()),
    )
    .unwrap();
    assert_eq!(p.banner(), Some("banner1"));
    assert_eq!(p.bio(), Some("line one\nline two"));
    let json = serde_json::to_value(&p).unwrap();
    assert_eq!(json["banner"], "banner1");
    let back: PersonaProfile = serde_json::from_value(json).unwrap();
    assert_eq!(back, p);
    // Other control characters are still refused, in the bio and elsewhere.
    assert!(PersonaProfile::new(None, Some("a\u{7}b".into()), None, None).is_err());
    assert!(PersonaProfile::new(Some("a\nb".into()), None, None, None).is_err());
}

#[test]
fn secrets_are_unguessable_and_checked_by_hash() {
    let mut rng = rand_chacha_rng();
    let a = PersonaSecret::generate(&mut rng);
    let b = PersonaSecret::generate(&mut rng);
    assert_ne!(a.expose(), b.expose());
    assert_eq!(a.expose().len(), 43);
    let hash = a.hash();
    assert!(a.matches_hash(&hash));
    assert!(!b.matches_hash(&hash));
    assert!(!a.matches_hash("not a hash"));
    let parsed: PersonaSecret = a.expose().parse().unwrap();
    assert!(parsed.matches_hash(&hash));
    assert!("short".parse::<PersonaSecret>().is_err());
}

fn rand_chacha_rng() -> rand_chacha::ChaCha20Rng {
    use rand_core::SeedableRng;
    rand_chacha::ChaCha20Rng::seed_from_u64(7)
}

struct World {
    hs: HomeServer,
    alice: Actor,
    fid: Fid,
}

fn world(domain: &str, seed: u8) -> World {
    let mut hs = test_utils::home_server_with_key(SigningKey::from_test_seed([seed; 32]), domain);
    let fid = format!("alice@{domain}");
    let alice = hs.issue_actor_with_key(SigningKey::from_test_seed([seed + 1; 32]), &fid, "laptop");
    World {
        hs,
        alice,
        fid: fid.parse().unwrap(),
    }
}

impl World {
    fn statement(&self, scope: &str) -> PersonaStatement {
        PersonaStatement::new(
            self.fid.clone(),
            pid("work"),
            "laptop".parse().unwrap(),
            self.alice.cert.serial(),
            scope,
            PersonaProfile::new(
                Some("Alice at work".into()),
                None,
                Some("img1".into()),
                Some("img2".into()),
            )
            .unwrap(),
            NOW + 10,
            NOW + 10 + DEFAULT_LIFETIME_SECS,
        )
        .unwrap()
    }

    fn cache(&self) -> CacheValidity {
        CacheValidity::sign(
            self.alice.cert.serial(),
            NOW,
            NOW + 3600 * 12,
            None,
            &self.hs.key,
        )
    }
}

#[test]
fn a_persona_cert_verifies_with_the_actors_chain() {
    let w = world("example.com", 1);
    let cert = PersonaCert::sign(&w.alice.key, w.statement("chat:abc")).unwrap();
    let cache = w.cache();
    let ev = Evidence {
        actor_cert: &w.alice.cert,
        home_server_cert: &w.hs.cert,
        cache: Some(&cache),
    };
    let v = cert.verify(&ev, Purpose::NewAction, NOW + 20);
    assert_eq!(v.state, VerificationState::CurrentVerified);
    assert_eq!(cert.statement().scope(), "chat:abc");
    // With just the key, as a host that resolved the key does.
    cert.verify_key(&w.alice.key.verifying_key()).unwrap();
}

#[test]
fn a_persona_cert_verifies_on_another_servers_view_but_not_with_other_keys() {
    let a = world("a.example", 1);
    let b = world("b.example", 50);
    let cert = PersonaCert::sign(&a.alice.key, a.statement("chat:abc")).unwrap();
    // The foreign verifier has fetched a's chain.
    let cache = a.cache();
    let ev = Evidence {
        actor_cert: &a.alice.cert,
        home_server_cert: &a.hs.cert,
        cache: Some(&cache),
    };
    assert_eq!(
        cert.verify(&ev, Purpose::NewAction, NOW + 20).state,
        VerificationState::CurrentVerified
    );
    // A chain of another server, or another actor's key, does not do.
    assert!(cert.verify_key(&b.alice.key.verifying_key()).is_err());
    let cache_b = b.cache();
    let ev_b = Evidence {
        actor_cert: &b.alice.cert,
        home_server_cert: &b.hs.cert,
        cache: Some(&cache_b),
    };
    assert_eq!(
        cert.verify(&ev_b, Purpose::NewAction, NOW + 20).state,
        VerificationState::Rejected
    );
}

#[test]
fn tampering_breaks_the_cert() {
    let w = world("example.com", 1);
    let cert = PersonaCert::sign(&w.alice.key, w.statement("chat:abc")).unwrap();
    let key = w.alice.key.verifying_key();
    let mut json = serde_json::to_value(&cert).unwrap();
    json["statement"]["profile"]["display_name"] = "Eve".into();
    let forged: PersonaCert = serde_json::from_value(json).unwrap();
    assert!(forged.verify_key(&key).is_err());
    let mut json = serde_json::to_value(&cert).unwrap();
    json["statement"]["scope"] = "chat:other".into();
    let moved: PersonaCert = serde_json::from_value(json).unwrap();
    assert!(moved.verify_key(&key).is_err());
}

#[test]
fn the_root_persona_has_no_cert_and_wire_form_roundtrips() {
    let w = world("example.com", 1);
    let root = PersonaStatement::new(
        w.fid.clone(),
        PersonaId::root(),
        "laptop".parse().unwrap(),
        w.alice.cert.serial(),
        "chat:abc",
        PersonaProfile::default(),
        NOW,
        NOW + 60,
    );
    assert!(root.is_err());
    let cert = PersonaCert::sign(&w.alice.key, w.statement("chat:abc")).unwrap();
    let text = serde_json::to_string(&cert).unwrap();
    let back: PersonaCert = serde_json::from_str(&text).unwrap();
    assert_eq!(back, cert);
    back.verify_key(&w.alice.key.verifying_key()).unwrap();
    assert!(serde_json::from_str::<PersonaCert>(&text.replace("\"work\"", "\"root\"")).is_err());
}

#[test]
fn the_lifetime_of_a_cert_is_checked() {
    let w = world("example.com", 1);
    let st = w.statement("chat:abc");
    assert_eq!(st.issued_at(), NOW + 10);
    assert_eq!(st.expires_at(), NOW + 10 + DEFAULT_LIFETIME_SECS);
    // Within its lifetime (and when "now" is a little before issuing: clock skew).
    assert!(st.check_validity(NOW + 20).is_ok());
    assert!(st.check_validity(NOW + 10 - ISSUED_SKEW_SECS).is_ok());
    // Not yet valid, expired, and a lifetime over the limit.
    assert_eq!(
        st.check_validity(NOW + 10 - ISSUED_SKEW_SECS - 1),
        Err(PersonaError::NotYetValid)
    );
    assert_eq!(
        st.check_validity(st.expires_at()),
        Err(PersonaError::Expired)
    );
    let long = PersonaStatement::new(
        w.fid.clone(),
        pid("work"),
        "laptop".parse().unwrap(),
        w.alice.cert.serial(),
        "dm:abc",
        PersonaProfile::default(),
        NOW,
        NOW + MAX_LIFETIME_SECS + 1,
    )
    .unwrap();
    assert_eq!(long.check_validity(NOW), Err(PersonaError::LifetimeTooLong));
    // A certificate that ends before it starts cannot be made.
    assert!(
        PersonaStatement::new(
            w.fid.clone(),
            pid("work"),
            "laptop".parse().unwrap(),
            w.alice.cert.serial(),
            "dm:abc",
            PersonaProfile::default(),
            NOW,
            NOW,
        )
        .is_err()
    );
}

#[test]
fn the_expiry_is_signed_and_required() {
    let w = world("example.com", 1);
    let cert = PersonaCert::sign(&w.alice.key, w.statement("dm:abc")).unwrap();
    let key = w.alice.key.verifying_key();
    let mut json = serde_json::to_value(&cert).unwrap();
    json["statement"]["expires_at"] = (NOW + 999_999_999).into();
    let stretched: PersonaCert = serde_json::from_value(json).unwrap();
    assert!(stretched.verify_key(&key).is_err());
    let mut json = serde_json::to_value(&cert).unwrap();
    json["statement"]
        .as_object_mut()
        .unwrap()
        .remove("expires_at");
    assert!(serde_json::from_value::<PersonaCert>(json).is_err());
}

#[test]
fn a_half_spent_cert_is_due_for_renewal() {
    let w = world("example.com", 1);
    let st = w.statement("chat:abc");
    let (from, to) = (st.issued_at(), st.expires_at());
    assert!(!st.due_for_renewal(from));
    assert!(!st.due_for_renewal(from + (to - from) / 2 - 1));
    assert!(st.due_for_renewal(from + (to - from) / 2));
    assert!(st.due_for_renewal(to + 5));
}
