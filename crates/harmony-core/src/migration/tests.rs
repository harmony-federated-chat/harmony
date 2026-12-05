// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

use rand_core::SeedableRng;
use serde_json::json;

use super::*;
use crate::{
    keys::SigningKey,
    test_utils::{Actor, home_server},
};

fn rng() -> rand_chacha::ChaCha20Rng {
    rand_chacha::ChaCha20Rng::from_seed([7; 32])
}

fn actors() -> (Actor, Actor) {
    let mut rng = rand_chacha::ChaCha20Rng::from_entropy();
    let mut a = home_server(&mut rng, "a.test");
    let mut b = home_server(&mut rng, "b.test");
    (
        a.issue_actor(&mut rng, "alice@a.test", "old"),
        b.issue_actor(&mut rng, "alice@b.test", "new"),
    )
}

fn batch(old: &Actor) -> MessageBatch {
    let message = |id: &str, text: &str| {
        BatchMessage::sign(
            id,
            json!({ "author": "alice@a.test", "session_id": "old",
                    "cert_serial": old.cert.serial().to_decimal(), "text": text }),
            &old.key,
        )
        .unwrap()
    };
    MessageBatch {
        id_cert: old.cert.to_pem(),
        messages: vec![message("m1", "hello"), message("m2", "again")],
    }
}

#[test]
fn a_batch_verifies_with_its_own_certificate_and_detects_tampering() {
    let (old, _) = actors();
    let mut b = batch(&old);
    assert_eq!(b.verify().unwrap().serial(), old.cert.serial());
    b.messages[1].content["text"] = json!("changed");
    assert!(matches!(
        b.verify(),
        Err(BatchError::BadSignature(id)) if id == "m2"
    ));
}

#[test]
fn the_batch_json_has_the_members_of_the_spec() {
    let (old, _) = actors();
    let value = serde_json::to_value(batch(&old)).unwrap();
    assert!(value["id_cert"].is_string());
    let m = &value["messages"][0];
    assert!(m["signature"].is_string() && m["content"].is_object() && m["id"] == "m1");
}

#[test]
fn resigning_changes_only_ownership_fields_and_the_signature() {
    let (old, new) = actors();
    let old_batch = batch(&old);
    let fresh = resign_batch(&old_batch, &new.cert, "alice@b.test", "new", &new.key).unwrap();
    assert_eq!(fresh.verify().unwrap().serial(), new.cert.serial());
    for (before, after) in old_batch.messages.iter().zip(&fresh.messages) {
        assert_eq!(before.id, after.id);
        assert_ne!(before.signature, after.signature);
        assert!(ownership_only_change(&before.content, &after.content));
        assert_eq!(after.content["author"], "alice@b.test");
        assert_eq!(after.content["text"], before.content["text"]);
    }
}

#[test]
fn a_changed_text_is_not_an_ownership_change() {
    let old = json!({ "author": "a@a.test", "text": "x", "cert_serial": "1" });
    let new = json!({ "author": "b@b.test", "text": "y", "cert_serial": "2" });
    assert!(!ownership_only_change(&old, &new));
    let extra = json!({ "author": "b@b.test", "text": "x", "cert_serial": "2", "more": 1 });
    assert!(!ownership_only_change(&old, &extra));
}

#[test]
fn resigning_keys_are_fingerprints_of_public_keys() {
    let (_, new) = actors();
    let id = ResigningKey::of(new.cert.public_key());
    assert_eq!(id.as_str().len(), 64);
    assert!(id.matches(new.cert.public_key()));
    let other = SigningKey::generate(&mut rng());
    assert!(!id.matches(&other.verifying_key()));
    assert!("zz".parse::<ResigningKey>().is_err());
    assert_eq!(id.as_str().parse::<ResigningKey>().unwrap(), id);
}

#[test]
fn resource_ids_are_unique_per_nonce_and_stable_for_the_same_input() {
    let a = resource_id(b"nonce-1", b"picture");
    assert_eq!(a, resource_id(b"nonce-1", b"picture"));
    assert_ne!(a, resource_id(b"nonce-2", b"picture"));
    assert_ne!(a, resource_id(b"nonce-1", b"other"));
    assert_eq!(a.as_str().len(), 64);
    assert!("../x".parse::<ResourceId>().is_err());
    assert!(format!("{}.jxl", a.as_str()).parse::<ResourceId>().is_ok());
    assert!("x".repeat(200).parse::<ResourceId>().is_err());
}

#[test]
fn access_properties_follow_allow_and_deny_lists() {
    let public = AccessProperties::default();
    assert!(public.allows("bob@b.test", "b.test"));
    let denied = AccessProperties {
        denylist: vec!["bob@b.test".into(), "evil.test".into()],
        ..AccessProperties::default()
    };
    assert!(!denied.allows("bob@b.test", "b.test"));
    assert!(!denied.allows("eve@evil.test", "evil.test"));
    assert!(denied.allows("carol@b.test", "b.test"));
    let private = AccessProperties {
        private: true,
        allowlist: vec!["bob@b.test".into(), "friends.test".into()],
        denylist: vec!["mallory@friends.test".into()],
    };
    assert!(private.allows("bob@b.test", "b.test"));
    assert!(private.allows("x@friends.test", "friends.test"));
    assert!(!private.allows("mallory@friends.test", "friends.test"));
    assert!(!private.allows("carol@b.test", "b.test"));
}

#[test]
fn the_export_archive_round_trips() {
    let (old, _) = actors();
    let export = ExportArchive {
        messages: vec![batch(&old)],
        rawr: vec![RawrFile {
            name: "abc.png".into(),
            data: vec![1, 2, 3],
            access: AccessProperties::default(),
        }],
        certs: vec![old.cert.to_pem()],
        crypt_certs: vec![crate::services::KeyBackup {
            key_data: "AAAA".into(),
            serial_number: "2".into(),
            encryption_algorithms: vec!["XChaCha20-Poly1305".into()],
        }],
    };
    let bytes = export.to_tar_gz().unwrap();
    assert_eq!(&bytes[..2], &[0x1f, 0x8b], "gzip");
    let back = ExportArchive::from_tar_gz(&bytes, 1 << 20).unwrap();
    assert_eq!(back, export);
}

#[test]
fn an_archive_without_messages_or_over_the_limit_is_refused() {
    let empty = ExportArchive::default();
    let bytes = empty.to_tar_gz().unwrap();
    assert_eq!(ExportArchive::from_tar_gz(&bytes, 1 << 20).unwrap(), empty);
    let big = ExportArchive {
        rawr: vec![RawrFile {
            name: "a".into(),
            data: vec![0; 100_000],
            access: AccessProperties::default(),
        }],
        ..ExportArchive::default()
    };
    let bytes = big.to_tar_gz().unwrap();
    assert!(matches!(
        ExportArchive::from_tar_gz(&bytes, 10_000),
        Err(ArchiveError::TooLarge)
    ));
    assert!(ExportArchive::from_tar_gz(b"not gzip", 1 << 20).is_err());
}

#[test]
fn the_archive_name_has_twenty_digits_the_actor_and_the_domain() {
    let name = export_file_name(&"alice@a.test".parse().unwrap(), "12345678901234567890");
    assert_eq!(name, "export12345678901234567890-alice@a.test");
}
