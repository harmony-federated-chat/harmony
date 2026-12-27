// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

use super::*;
use crate::certs::Serial;
use crate::keys::SigningKey;

const NOW: u64 = 1_766_800_000;
const ID: &str = "01JGABCDEFGHJKMNPQRSTVWXYZ";

fn fields(name: &str) -> PersonaProfile {
    PersonaProfile::new(
        Some(name.into()),
        Some("Rust\nand coffee".into()),
        Some(picture::pin(ID, b"bytes")),
        None,
    )
    .unwrap()
}

fn statement(name: &str, version: u64) -> ProfileStatement {
    ProfileStatement::new(
        &"alice@example.org".parse().unwrap(),
        &"s1".parse().unwrap(),
        &Serial::from_decimal("7").unwrap(),
        version,
        NOW,
        &fields(name),
    )
    .unwrap()
}

#[test]
fn a_signed_profile_survives_the_wire_and_verifies() {
    let key = SigningKey::from_test_seed([1; 32]);
    let signed = SignedProfile::sign(&key, statement("Alice", 5)).unwrap();
    let wire = serde_json::to_value(&signed).unwrap();
    assert_eq!(wire["statement"]["context"], "harmony-chat.v0.profile");
    // All four fields are there, so that a missing one says something.
    assert!(wire["statement"]["profile"]["banner"].is_null());
    assert!(
        wire["statement"]["profile"]
            .as_object()
            .unwrap()
            .contains_key("banner")
    );
    let back = SignedProfile::from_wire(&wire).unwrap();
    assert_eq!(back, signed);
    back.verify_key(&key.verifying_key()).unwrap();
    assert_eq!(back.statement().digest(), signed.statement().digest());
    let other = SigningKey::from_test_seed([2; 32]);
    assert_eq!(
        back.verify_key(&other.verifying_key()),
        Err(ProfileError::BadSignature)
    );
}

#[test]
fn a_changed_field_breaks_the_signature() {
    let key = SigningKey::from_test_seed([1; 32]);
    let wire = serde_json::to_value(SignedProfile::sign(&key, statement("Alice", 5)).unwrap());
    let wire = wire.unwrap();
    for (at, value) in [
        ("/statement/profile/display_name", serde_json::json!("Eve")),
        ("/statement/profile/bio", serde_json::json!(null)),
        (
            "/statement/profile/avatar",
            serde_json::json!(picture::pin(ID, b"other")),
        ),
        ("/statement/fid", serde_json::json!("eve@example.org")),
        ("/statement/version", serde_json::json!(6)),
        ("/statement/issued_at", serde_json::json!(NOW + 1)),
    ] {
        let mut changed = wire.clone();
        *changed.pointer_mut(at).unwrap() = value;
        let changed = SignedProfile::from_wire(&changed).unwrap();
        assert_eq!(
            changed.verify_key(&key.verifying_key()),
            Err(ProfileError::BadSignature),
            "{at}"
        );
    }
}

#[test]
fn malformed_objects_are_refused() {
    let key = SigningKey::from_test_seed([1; 32]);
    let wire = serde_json::to_value(SignedProfile::sign(&key, statement("Alice", 5)).unwrap());
    let wire = wire.unwrap();
    for (at, value) in [
        (
            "/statement/context",
            serde_json::json!("harmony.persona.v0"),
        ),
        // A picture without a hash.
        ("/statement/profile/avatar", serde_json::json!(ID)),
        (
            "/statement/profile/display_name",
            serde_json::json!("x".repeat(33)),
        ),
        ("/statement/version", serde_json::json!(0)),
        ("/statement/version", serde_json::json!((NOW + 301) * 1000)),
        ("/statement/cert_serial", serde_json::json!("x")),
        ("/signature", serde_json::json!("AAAA")),
        ("/signature", serde_json::json!("A".repeat(20_000))),
    ] {
        let mut changed = wire.clone();
        *changed.pointer_mut(at).unwrap() = value;
        assert!(SignedProfile::from_wire(&changed).is_err(), "{at}");
    }
}

#[test]
fn the_future_is_refused() {
    let st = statement("Alice", 5);
    assert!(st.check_time(NOW).is_ok());
    assert!(st.check_time(NOW - ISSUED_SKEW_SECS).is_ok());
    assert_eq!(
        st.check_time(NOW - ISSUED_SKEW_SECS - 1),
        Err(ProfileError::InFuture)
    );
}

#[test]
fn a_statement_dated_back_cannot_have_a_high_version() {
    let build = |version, issued_at| {
        ProfileStatement::new(
            &"alice@example.org".parse().unwrap(),
            &"s1".parse().unwrap(),
            &Serial::from_decimal("7").unwrap(),
            version,
            issued_at,
            &fields("Alice"),
        )
    };
    assert!(build((NOW + 300) * 1000, NOW).is_ok());
    assert!(build((NOW + 300) * 1000 + 1, NOW).is_err());
    assert!(build(NOW * 1000, NOW - 86_400).is_err());
}

#[test]
fn the_next_version_always_rises_and_fits_its_time() {
    let ms = NOW * 1000;
    assert_eq!(next_version(None, ms), (ms, NOW));
    assert_eq!(next_version(Some(5), ms), (ms, NOW));
    assert_eq!(next_version(Some(ms), ms), (ms + 1, NOW));
    // A device whose clock was far ahead, or a profile signed with the highest version: the time
    // is raised as little as needed.
    let highest = (NOW + 300) * 1000;
    assert_eq!(next_version(Some(highest - 1), ms), (highest, NOW));
    assert_eq!(next_version(Some(highest), ms), (highest + 1, NOW + 1));
    for known in [0, ms, highest, highest + 999, highest + 7_777_777] {
        for (version, issued_at) in [
            next_version(Some(known), ms),
            highest_version(Some(known), ms),
        ] {
            assert!(version > known && version <= (issued_at + 300) * 1000);
        }
    }
    // Nothing dated before now can reach it.
    assert_eq!(highest_version(None, ms), (highest, NOW));
}

#[test]
fn unknown_fields_are_signed_kept_and_carried_over() {
    let key = SigningKey::from_test_seed([1; 32]);
    let mut raw = serde_json::to_value(SignedProfile::sign(&key, statement("Alice", 5)).unwrap())
        .unwrap()["statement"]
        .take();
    raw["later"] = serde_json::json!({ "b": 1, "a": [1.5, "x"] });
    raw["profile"]["pronouns"] = serde_json::json!("they");
    let signature = crate::message::sign_json(&key, &raw).unwrap();
    let wire = serde_json::json!({ "statement": raw,
        "signature": URL_SAFE_NO_PAD.encode(signature.to_bytes()) });
    let signed = SignedProfile::from_wire(&wire).unwrap();
    signed.verify_key(&key.verifying_key()).unwrap();
    // Through a server's store and out again nothing is lost.
    let text = serde_json::to_string(&signed).unwrap();
    let again = SignedProfile::from_wire(&serde_json::from_str(&text).unwrap()).unwrap();
    again.verify_key(&key.verifying_key()).unwrap();
    assert_eq!(serde_json::to_value(&again).unwrap(), wire);
    // Taking one out is noticed.
    let mut without = wire.clone();
    without["statement"]["profile"]
        .as_object_mut()
        .unwrap()
        .remove("pronouns");
    assert!(
        SignedProfile::from_wire(&without)
            .unwrap()
            .verify_key(&key.verifying_key())
            .is_err()
    );
    // What a profile says goes on in the next version, what a statement says does not.
    let extra = signed.statement().unknown_fields();
    assert_eq!(extra.len(), 1);
    let next = statement("Alicia", 6).with_unknown_fields(extra);
    let next = SignedProfile::sign(&key, next).unwrap();
    next.verify_key(&key.verifying_key()).unwrap();
    let next = serde_json::to_value(&next).unwrap();
    assert_eq!(next["statement"]["profile"]["pronouns"], "they");
    assert_eq!(next["statement"]["profile"]["display_name"], "Alicia");
    assert!(next["statement"].get("later").is_none());
}

#[test]
fn a_picture_reference_carries_the_hash_of_the_bytes() {
    let pinned = picture::pin(ID, b"bytes");
    assert_eq!(pinned.len(), 63);
    assert_eq!(picture::id(&pinned), ID);
    assert!(picture::is_pinned(&pinned));
    assert_eq!(picture::check(&pinned, b"bytes"), picture::Check::Matches);
    assert_eq!(picture::check(&pinned, b"bytez"), picture::Check::Differs);
    assert_eq!(picture::id(ID), ID);
    assert!(!picture::is_pinned(ID));
    assert_eq!(picture::check(ID, b"bytes"), picture::Check::NoHash);
    // A broken hash fits nothing, and is not taken for a missing one.
    let broken = format!("{ID}.abc");
    assert!(!picture::is_pinned(&broken));
    assert_eq!(picture::check(&broken, b"bytes"), picture::Check::Differs);
    // Pinning again takes the new bytes.
    assert_eq!(picture::pin(&pinned, b"bytes"), pinned);
    // It fits in a persona certificate, where older readers take it for an ID.
    assert!(pinned.len() <= crate::persona::MAX_AVATAR);
}
