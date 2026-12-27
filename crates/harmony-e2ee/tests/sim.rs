// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Multi-device simulations of the flows in Appendix A.

// Devices are named a, b, c… like in the spec's examples.
#![allow(clippy::many_single_char_names)]

mod common;

use common::{Ev, HOST, World, dref};
use harmony_e2ee::attachment::{AttachmentRef, decrypt_file};
use harmony_e2ee::content::{Emoji, EnvelopeKind, verify_evidence};
use harmony_e2ee::wire::DeviceRef;
use harmony_e2ee::wire::{CommitKind, GroupKind};
use harmony_e2ee::{
    AppMessageOutcome, B64, CommitOutcome, Decrypted, E2eeEngine, EnvelopeDraft, MemoryStore,
    Storage, Verification,
};

const COMMUNITY: &str = "01JE7R2V000000000000000000";
const GENERAL: &str = "01JE7R5C000000000000000000";
const RANDOM: &str = "01JE7R5C000000000000000001";

fn ready_texts(texts: &[Option<String>]) -> Vec<&str> {
    texts.iter().flatten().map(String::as_str).collect()
}

/// Alice (2 devices) creates a community; Bob (1) and Carol (3) join.
fn community() -> (World, [harmony_e2ee::wire::DeviceRef; 6], B64) {
    let mut w = World::new();
    let a1 = w.add_device("alice@a.example", "a1");
    let a2 = w.add_device("alice@a.example", "a2");
    let b1 = w.add_device("bob@b.example", "b1");
    let c1 = w.add_device("carol@a.example", "c1");
    let c2 = w.add_device("carol@a.example", "c2");
    let c3 = w.add_device("carol@a.example", "c3");
    let gid = w.create_group(&a1, GroupKind::Scope, Some(COMMUNITY), None);
    w.bind_channel(GENERAL, &gid);
    w.bind_channel(RANDOM, &gid);
    let epoch = w.reconcile(&gid, &a1, &[a2.clone(), b1.clone()], &[], false);
    assert_eq!(epoch, Some(1));
    w.pump();
    w.reconcile(&gid, &b1, &[c1.clone(), c2.clone(), c3.clone()], &[], false);
    w.pump();
    (w, [a1, a2, b1, c1, c2, c3], gid)
}

#[test]
fn create_community_add_members_and_chat() {
    let (mut w, [a1, a2, b1, c1, c2, c3], gid) = community();
    for d in [&a1, &a2, &b1, &c1, &c2, &c3] {
        assert_eq!(w.engine(d).group_epoch(&gid), Some(2), "{d:?}");
        assert_eq!(w.engine(d).group_members(&gid).unwrap().len(), 6);
    }
    w.send(&a1, GENERAL, "hello from alice");
    w.send(&b1, GENERAL, "hi bob here");
    w.send(&c3, RANDOM, "carol in random");
    for d in [&a1, &a2, &b1, &c1, &c2, &c3] {
        let read = w.read(d, GENERAL);
        assert_eq!(read.len(), 2);
        for r in &read {
            let Decrypted::Ready(r) = r else {
                panic!("{r:?}")
            };
            assert_eq!(r.verification, Verification::CurrentVerified);
        }
        assert_eq!(ready_texts(&w.texts(d, RANDOM)), ["carol in random"]);
    }
}

#[test]
fn wire_formats_and_padding() {
    use harmony_e2ee::openmls::prelude::{MlsMessageBodyIn, MlsMessageIn, tls_codec::Deserialize};
    let mut w = World::new();
    let a = w.add_device("alice@a.example", "a1");
    let b = w.add_device("bob@b.example", "b1");
    let gid = w.create_group(&a, GroupKind::Scope, Some(COMMUNITY), None);
    w.bind_channel(GENERAL, &gid);
    w.reconcile(&gid, &a, std::slice::from_ref(&b), &[], false);
    // Commits are PublicMessages (§4.2.2).
    let commit = w.host.group(&gid).commits[0].commit.clone();
    let parsed = MlsMessageIn::tls_deserialize_exact(commit.as_slice()).unwrap();
    assert!(matches!(
        parsed.extract(),
        MlsMessageBodyIn::PublicMessage(_)
    ));
    w.pump();
    // Application messages are PrivateMessages padded to 256 bytes: a
    // one-key share and a three-key share have the same size class.
    w.send(&a, GENERAL, "x");
    let sizes: Vec<usize> = (1..=2)
        .map(|n| {
            let ev = harmony_e2ee::wire::HistoryRequestEvent {
                request_id: format!("r{n}"),
                requester: b.clone(),
                channel_id: GENERAL.into(),
                group_id: gid.clone(),
                entries: vec![harmony_e2ee::wire::EpochRef {
                    group_id: gid.clone(),
                    epoch: 1,
                }],
            };
            let expected = w.expected(GENERAL, &gid);
            let m = w
                .engine(&a)
                .answer_history_request(&ev, &expected)
                .unwrap()
                .remove(0);
            let parsed = MlsMessageIn::tls_deserialize_exact(m.message.as_slice()).unwrap();
            assert!(matches!(
                parsed.extract(),
                MlsMessageBodyIn::PrivateMessage(_)
            ));
            m.message.as_slice().len()
        })
        .collect();
    assert_eq!(sizes[0], sizes[1]);
}

#[test]
fn new_member_reads_history_through_share() {
    let mut w = World::new();
    let a = w.add_device("alice@a.example", "a1");
    let b = w.add_device("bob@b.example", "b1");
    let gid = w.create_group(&a, GroupKind::Scope, Some(COMMUNITY), None);
    w.bind_channel(GENERAL, &gid);
    w.reconcile(&gid, &a, std::slice::from_ref(&b), &[], false);
    w.pump();
    w.send(&a, GENERAL, "epoch 1");
    w.reconcile(&gid, &b, &[], &[], true);
    w.pump();
    w.send(&b, GENERAL, "epoch 2");
    // Dave joins later.
    let d = w.add_device("dave@d.example", "d1");
    w.reconcile(&gid, &a, std::slice::from_ref(&d), &[], false);
    w.pump();
    w.send(&d, GENERAL, "dave here");
    let before = w.read(&d, GENERAL);
    assert!(matches!(before[0], Decrypted::PendingKey));
    assert!(matches!(before[1], Decrypted::PendingKey));
    assert!(matches!(before[2], Decrypted::Ready(_)));
    w.request_history(&d, GENERAL);
    assert_eq!(
        ready_texts(&w.texts(&d, GENERAL)),
        ["epoch 1", "epoch 2", "dave here"]
    );
    // Shares contain channel keys only: the other channel stays closed.
    w.bind_channel(RANDOM, &gid);
    assert!(w.engine(&d).history_key(RANDOM, &gid, 1).is_none());
    assert!(w.engine(&d).history_key(GENERAL, &gid, 1).is_some());
}

#[test]
fn removal_rotates_keys() {
    let (mut w, [a1, _a2, b1, c1, c2, c3], gid) = community();
    w.send(&a1, GENERAL, "before kick");
    // Kick carol: all three devices removed.
    let epoch = w
        .reconcile(&gid, &a1, &[], &[c1.clone(), c2.clone(), c3.clone()], false)
        .unwrap();
    w.pump();
    for c in [&c1, &c2, &c3] {
        assert_eq!(w.engine(c).group_epoch(&gid), None, "carol is out");
        assert!(w.dev(c).log.iter().any(|l| l.contains("removed: true")));
    }
    assert_eq!(w.engine(&b1).group_members(&gid).unwrap().len(), 3);
    w.send(&b1, GENERAL, "after kick");
    for c in [&c1, &c2, &c3] {
        let texts = w.texts(c, GENERAL);
        assert_eq!(texts[0].as_deref(), Some("before kick"));
        assert_eq!(texts[1], None);
        assert!(w.engine(c).history_key(GENERAL, &gid, epoch).is_none());
    }
    // Even a history request routed to carol's device by mistake yields
    // nothing for the new epoch.
    let ev = harmony_e2ee::wire::HistoryRequestEvent {
        request_id: "x".into(),
        requester: c1.clone(),
        channel_id: GENERAL.into(),
        group_id: gid.clone(),
        entries: vec![harmony_e2ee::wire::EpochRef {
            group_id: gid.clone(),
            epoch,
        }],
    };
    let expected = w.expected(GENERAL, &gid);
    let r = w.engine(&c2).answer_history_request(&ev, &expected);
    assert!(
        matches!(r, Err(harmony_e2ee::E2eeError::NotMember)),
        "{r:?}"
    );
}

#[test]
fn new_device_recovers_history_from_vault_with_prf() {
    let mut w = World::new();
    let a1 = w.add_device("alice@a.example", "a1");
    let b = w.add_device("bob@b.example", "b1");
    let gid = w.create_group(&a1, GroupKind::Scope, Some(COMMUNITY), None);
    w.bind_channel(GENERAL, &gid);
    w.reconcile(&gid, &a1, std::slice::from_ref(&b), &[], false);
    w.pump();
    w.send(&b, GENERAL, "old message");
    // First device: vault with a PRF wrapper (§4.9.3), records uploaded.
    let prf = [0x42u8; 32];
    let mut info = w.engine(&a1).vault_create().unwrap();
    let wrapper = w
        .engine(&a1)
        .vault_prf_wrapper(b"passkey-1", "a.example", &prf)
        .unwrap();
    info.wrappers.push(wrapper);
    let batch = w.engine(&a1).vault_records_to_upload().unwrap();
    let records = batch.records.clone();
    assert_ne!(records.len(), 0);
    // Nothing is marked before the server answered: a failed upload is made again.
    assert_eq!(
        w.engine(&a1)
            .vault_records_to_upload()
            .unwrap()
            .records
            .len(),
        records.len()
    );
    w.engine(&a1).vault_mark_uploaded(&batch).unwrap();
    assert_eq!(
        w.engine(&a1)
            .vault_records_to_upload()
            .unwrap()
            .records
            .len(),
        0
    );
    // Keys marked by an old version before the answer are uploaded once more.
    let mut v: serde_json::Value =
        serde_json::from_slice(&w.engine(&a1).storage().get("vault").unwrap().unwrap()).unwrap();
    v.as_object_mut().unwrap().remove("resent");
    w.engine(&a1)
        .storage()
        .put("vault", &serde_json::to_vec(&v).unwrap())
        .unwrap();
    let again = w.engine(&a1).vault_records_to_upload().unwrap();
    assert_ne!(again.records.len(), 0);
    w.engine(&a1).vault_mark_uploaded(&again).unwrap();
    assert_eq!(
        w.engine(&a1)
            .vault_records_to_upload()
            .unwrap()
            .records
            .len(),
        0
    );
    // New device of alice: external join, then unlock with the passkey.
    let a3 = w.add_device("alice@a.example", "a3");
    w.external_join(&a3, &gid, CommitKind::ExternalJoin);
    w.pump();
    assert_eq!(w.texts(&a3, GENERAL), [None]);
    assert!(
        w.engine(&a3)
            .vault_unlock_prf(&info, b"passkey-1", &[0x41; 32])
            .is_err()
    );
    w.engine(&a3)
        .vault_unlock_prf(&info, b"passkey-1", &prf)
        .unwrap();
    assert!(w.engine(&a3).vault_import_records(&records).unwrap().keys > 0);
    assert_eq!(ready_texts(&w.texts(&a3, GENERAL)), ["old message"]);
    // Everyone sees the new device's messages.
    w.send(&a3, GENERAL, "from a3");
    assert_eq!(
        ready_texts(&w.texts(&b, GENERAL)),
        ["old message", "from a3"]
    );
}

#[test]
fn new_device_recovers_history_by_device_sync() {
    let mut w = World::new();
    let a1 = w.add_device("alice@a.example", "a1");
    let b = w.add_device("bob@b.example", "b1");
    let personal = w.create_group(&a1, GroupKind::Personal, None, None);
    w.engine(&a1).vault_create().unwrap();
    let gid = w.create_group(&a1, GroupKind::Scope, Some(COMMUNITY), None);
    w.bind_channel(GENERAL, &gid);
    w.reconcile(&gid, &a1, std::slice::from_ref(&b), &[], false);
    w.pump();
    w.send(&b, GENERAL, "history");
    // a2 logs in: joins the personal group by external commit; a1 sends
    // device_sync automatically (§4.5).
    let a2 = w.add_device("alice@a.example", "a2");
    w.external_join(&a2, &personal, CommitKind::ExternalJoin);
    w.pump();
    assert!(
        w.dev(&a2)
            .log
            .iter()
            .any(|l| l.contains("DeviceSync") && l.contains("vault_key: true")),
        "{:?}",
        w.dev(&a2).log
    );
    assert_eq!(
        w.engine(&a2).vault_id().unwrap(),
        w.engine(&a1).vault_id().unwrap()
    );
    w.external_join(&a2, &gid, CommitKind::ExternalJoin);
    w.pump();
    assert_eq!(ready_texts(&w.texts(&a2, GENERAL)), ["history"]);
    // A third device added by a reconciling own device also gets synced.
    let a3 = w.add_device("alice@a.example", "a3");
    w.reconcile(&personal, &a2, std::slice::from_ref(&a3), &[], false);
    w.pump();
    w.external_join(&a3, &gid, CommitKind::ExternalJoin);
    w.pump();
    assert_eq!(ready_texts(&w.texts(&a3, GENERAL)), ["history"]);
    // Bob's devices never receive device_sync, and a device_sync from
    // another actor would be refused (§4.6.5).
    assert!(!w.dev(&b).log.iter().any(|l| l.contains("DeviceSync")));
}

#[test]
fn out_of_order_and_duplicate_delivery() {
    let mut w = World::new();
    let a = w.add_device("alice@a.example", "a1");
    let b = w.add_device("bob@b.example", "b1");
    let gid = w.create_group(&a, GroupKind::Scope, Some(COMMUNITY), None);
    w.bind_channel(GENERAL, &gid);
    w.reconcile(&gid, &a, std::slice::from_ref(&b), &[], false);
    w.pump();
    // Three rotations; bob's inbox gets them reversed and duplicated.
    for _ in 0..3 {
        w.reconcile(&gid, &a, &[], &[], true);
    }
    let mut evs: Vec<Ev> = w.dev(&b).inbox.drain(..).collect();
    evs.reverse();
    let dup = evs.clone();
    evs.extend(dup);
    w.dev(&b).inbox.extend(evs);
    w.dev(&a).inbox.clear();
    w.pump();
    assert_eq!(w.engine(&b).group_epoch(&gid), Some(4));
    let log = w.dev(&b).log.join("\n");
    assert!(log.contains("PendingEpoch"), "{log}");
    assert!(log.contains("Duplicate"), "{log}");
    // Envelopes: duplicates decrypt identically, any order works.
    let e1 = w.send(&a, GENERAL, "one");
    let e2 = w.send(&a, GENERAL, "two");
    let resolver = w.resolver.clone();
    for e in [&e2, &e1, &e2, &e1] {
        assert!(matches!(
            w.engine(&b).decrypt(e, &resolver),
            Decrypted::Ready(_)
        ));
    }
    // A history share delivered twice: the second copy is ignored.
    let c = w.add_device("carol@a.example", "c1");
    w.reconcile(&gid, &a, std::slice::from_ref(&c), &[], false);
    w.pump();
    let ev = harmony_e2ee::wire::HistoryRequestEvent {
        request_id: "r".into(),
        requester: c.clone(),
        channel_id: GENERAL.into(),
        group_id: gid.clone(),
        entries: vec![harmony_e2ee::wire::EpochRef {
            group_id: gid.clone(),
            epoch: 4,
        }],
    };
    let epochs = w.host.key_epochs(GENERAL);
    assert!(
        w.engine(&c).missing_history(GENERAL, &epochs).is_some(),
        "only keys that were asked for are taken"
    );
    let expected = w.expected(GENERAL, &gid);
    let m = w
        .engine(&b)
        .answer_history_request(&ev, &expected)
        .unwrap()
        .remove(0);
    w.route_app(&b, &m);
    w.route_app(&b, &m);
    w.pump();
    let log = w.dev(&c).log.join("\n");
    assert!(log.contains("HistoryShare"), "{log}");
    assert!(log.contains("Ignored"), "{log}");
    assert_eq!(ready_texts(&w.texts(&c, GENERAL)), ["one", "two"]);
}

#[test]
fn messages_for_newer_epochs_are_pending_until_caught_up() {
    let mut w = World::new();
    let a = w.add_device("alice@a.example", "a1");
    let b = w.add_device("bob@b.example", "b1");
    let gid = w.create_group(&a, GroupKind::Scope, Some(COMMUNITY), None);
    w.bind_channel(GENERAL, &gid);
    w.reconcile(&gid, &a, std::slice::from_ref(&b), &[], false);
    w.pump();
    w.reconcile(&gid, &a, &[], &[], true);
    w.dev(&b).inbox.clear(); // bob misses the commit
    let e = w.send(&a, GENERAL, "new epoch");
    let resolver = w.resolver.clone();
    assert_eq!(w.engine(&b).decrypt(&e, &resolver), Decrypted::PendingEpoch);
    w.catch_up(&b, &gid);
    assert!(matches!(
        w.engine(&b).decrypt(&e, &resolver),
        Decrypted::Ready(_)
    ));
}

#[test]
fn lost_state_device_resyncs() {
    let mut w = World::new();
    let a1 = w.add_device("alice@a.example", "a1");
    let a2 = w.add_device("alice@a.example", "a2");
    let b = w.add_device("bob@b.example", "b1");
    let personal = w.create_group(&a1, GroupKind::Personal, None, None);
    w.reconcile(&personal, &a1, std::slice::from_ref(&a2), &[], false);
    w.pump();
    let gid = w.create_group(&a1, GroupKind::Scope, Some(COMMUNITY), None);
    w.bind_channel(GENERAL, &gid);
    w.reconcile(&gid, &a1, &[b.clone(), a2.clone()], &[], false);
    w.pump();
    w.send(&b, GENERAL, "before the loss");
    // Bob's MLS state for the group is lost (history keys survive).
    let old_key = w.engine(&b).credential().mls_key.clone();
    w.engine(&b).forget_group(&gid).unwrap();
    assert_eq!(w.engine(&b).group_epoch(&gid), None);
    w.external_join(&b, &gid, CommitKind::Resync);
    w.pump();
    assert_ne!(w.engine(&b).credential().mls_key, old_key, "fresh MLS key");
    // Two leaves for bob until the next lease removes the stale one.
    assert_eq!(w.engine(&a1).group_members(&gid).unwrap().len(), 4);
    w.reconcile(&gid, &a1, &[], &[], false);
    w.pump();
    assert_eq!(w.engine(&a1).group_members(&gid).unwrap().len(), 3);
    assert!(
        w.engine(&b).group_epoch(&gid).is_some(),
        "bob's new leaf stays"
    );
    w.send(&a2, GENERAL, "after resync");
    assert_eq!(
        ready_texts(&w.texts(&b, GENERAL)),
        ["before the loss", "after resync"]
    );
    // Alice's device a2 lost everything: new state, recovers through device
    // sync from a1 after rejoining the personal group.
    w.engine(&a2).forget_group(&personal).unwrap();
    w.external_join(&a2, &personal, CommitKind::Resync);
    w.pump();
    assert!(w.dev(&a2).log.iter().any(|l| l.contains("DeviceSync")));
}

#[test]
fn attachment_round_trip() {
    let (mut w, [a1, _, b1, ..], gid) = community();
    let file: Vec<u8> = (0..200_000u32).map(|i| (i % 253) as u8).collect();
    let (key, blob) = w.engine(&a1).encrypt_attachment(&file).unwrap();
    let att = AttachmentRef {
        id: "01JE7S10000000000000000000".into(),
        name: "photo.jpg".into(),
        mime: "image/jpeg".into(),
        size: file.len() as u64,
        file: key,
        width: Some(1920),
        height: Some(1080),
        duration_ms: None,
        spoiler: false,
        thumbnail: None,
    };
    let mut draft = EnvelopeDraft::message(
        GENERAL,
        &gid,
        serde_json::json!({ "text": "", "format": "markdown", "reply_to": null,
            "attachments": [att], "embeds": [], "silent": false,
            "mentions": { "users": [], "roles": [], "everyone": false } }),
    );
    draft.attachment_ids = vec![att.id.clone()];
    let expected = w.expected(GENERAL, &gid);
    let env = w.engine(&a1).encrypt(draft, &expected).unwrap();
    let env = w.host.accept_envelope(env, w.clock.ms()).unwrap();
    let resolver = w.resolver.clone();
    let Decrypted::Ready(r) = w.engine(&b1).decrypt(&env, &resolver) else {
        panic!()
    };
    let got: AttachmentRef =
        serde_json::from_value(r.payload.body["attachments"][0].clone()).unwrap();
    assert_eq!(decrypt_file(&got.file, &blob).unwrap(), file);
    let mut bad = blob.clone();
    bad[100] ^= 1;
    assert!(decrypt_file(&got.file, &bad).is_err());
}

/// A member may not show another emoji under the tag that others react with (§2.9.3).
#[test]
fn a_reaction_shows_only_what_it_is_tagged_as() {
    let (mut w, [a1, _, b1, ..], gid) = community();
    let msg = w.send(&a1, GENERAL, "react to me");
    w.pump();
    let expected = w.expected(GENERAL, &gid);
    let honest = w
        .engine(&b1)
        .react(&gid, &msg, &Emoji::parse("👍"), &expected)
        .unwrap();
    let mut draft = EnvelopeDraft::message(GENERAL, &gid, serde_json::json!({}));
    draft.kind = EnvelopeKind::Reaction;
    draft.target_id.clone_from(&msg.id);
    draft.reaction_tag.clone_from(&honest.reaction_tag);
    draft.body = serde_json::json!({ "emoji": Emoji::parse("👎") });
    let forged = w.engine(&b1).encrypt(draft, &expected).unwrap();
    for (reaction, shown) in [(honest, Some(Emoji::parse("👍"))), (forged, None)] {
        let resolver = w.resolver.clone();
        let Decrypted::Ready(ready) = w.engine(&a1).decrypt(&reaction, &resolver) else {
            panic!("it can be read");
        };
        let emoji = w
            .engine(&a1)
            .reaction_emoji(&msg, &reaction, &ready.payload);
        assert_eq!(emoji, shown);
    }
}

#[test]
fn reaction_tags_equal_for_equal_emoji() {
    let (mut w, [a1, a2, b1, c1, ..], gid) = community();
    let msg = w.send(&a1, GENERAL, "react to me");
    // A rotation happens before the reactions.
    w.reconcile(&gid, &b1, &[], &[], true);
    w.pump();
    let expected = w.expected(GENERAL, &gid);
    let r1 = w
        .engine(&b1)
        .react(&gid, &msg, &Emoji::parse("👍"), &expected)
        .unwrap();
    let r2 = w
        .engine(&c1)
        .react(&gid, &msg, &Emoji::parse("👍"), &expected)
        .unwrap();
    let r3 = w
        .engine(&a2)
        .react(&gid, &msg, &Emoji::parse("🎉"), &expected)
        .unwrap();
    assert_eq!(r1.reaction_tag, r2.reaction_tag);
    assert_ne!(r1.reaction_tag, r3.reaction_tag);
    assert_eq!(r1.reaction_tag.as_ref().unwrap().as_slice().len(), 16);
    assert_eq!(r1.kind, EnvelopeKind::Reaction);
    assert_eq!(r1.epoch, 3);
    // Readers decrypt the emoji and can recompute the tag.
    let stored = w.host.accept_envelope(r1, w.clock.ms()).unwrap();
    let resolver = w.resolver.clone();
    let Decrypted::Ready(r) = w.engine(&a1).decrypt(&stored, &resolver) else {
        panic!()
    };
    let emoji: Emoji = serde_json::from_value(r.payload.body["emoji"].clone()).unwrap();
    assert_eq!(emoji, Emoji::Unicode("👍".into()));
    let tag = w.engine(&a1).reaction_tag(&msg, &emoji).unwrap();
    assert_eq!(stored.reaction_tag.unwrap().as_slice(), tag);
}

#[test]
fn inner_and_outer_signatures_are_verified() {
    let (mut w, [a1, _, b1, ..], gid) = community();
    let env = w.send(&a1, GENERAL, "authentic");
    let resolver = w.resolver.clone();
    assert!(matches!(
        w.engine(&b1).decrypt(&env, &resolver),
        Decrypted::Ready(_)
    ));
    // Outer field changed: outer signature fails (the AAD does not cover
    // client_ts, so decryption itself succeeds).
    let mut t = env.clone();
    t.mention_hints = Some(harmony_e2ee::content::MentionHints {
        everyone: true,
        ..Default::default()
    });
    assert!(matches!(
        w.engine(&b1).decrypt(&t, &resolver),
        Decrypted::Rejected(_)
    ));
    // Envelope claims another author: AAD mismatch.
    let mut t = env.clone();
    t.author = "bob@b.example".into();
    t.session_id = "b1".into();
    assert!(matches!(
        w.engine(&b1).decrypt(&t, &resolver),
        Decrypted::Rejected(_)
    ));
    // A member (bob) forges content in alice's name: he can encrypt under
    // the channel key, but cannot make alice's signatures.
    let expected = w.expected(GENERAL, &gid);
    let mut forged = w
        .engine(&b1)
        .encrypt(
            EnvelopeDraft::message(GENERAL, &gid, serde_json::json!({ "text": "forged" })),
            &expected,
        )
        .unwrap();
    forged.author = env.author.clone();
    forged.session_id = env.session_id.clone();
    forged.cert_serial = env.cert_serial.clone();
    assert!(matches!(
        w.engine(&a1).decrypt(&forged, &resolver),
        Decrypted::Rejected(_)
    ));
    // Bob re-encrypts alice's real inner content under his own envelope:
    // inner/outer mismatch.
    let Decrypted::Ready(real) = w.engine(&b1).decrypt(&env, &resolver) else {
        panic!()
    };
    let key: [u8; 32] = w.engine(&b1).history_key(GENERAL, &gid, env.epoch).unwrap();
    let mut mine = w
        .engine(&b1)
        .encrypt(
            EnvelopeDraft::message(GENERAL, &gid, serde_json::json!({ "text": "x" })),
            &expected,
        )
        .unwrap();
    let content = harmony_e2ee::content::SignedContent::parse(&real.plaintext).unwrap();
    harmony_e2ee::content::seal_content(&mut mine, &content, &key, [9; 24]).unwrap();
    let bob_key = w.identities[&b1].0.clone();
    mine.sign_outer(&bob_key).unwrap();
    assert!(matches!(
        w.engine(&a1).decrypt(&mine, &resolver),
        Decrypted::Rejected(_)
    ));
    // Unknown session: rejected; revoked session: messages after the
    // revocation are rejected, earlier ones still shown.
    w.resolver.revoke(&a1, env.created_at.unwrap() + 1);
    let Decrypted::Ready(r) = w.engine(&b1).decrypt(&env, &resolver) else {
        panic!()
    };
    assert_eq!(r.verification, Verification::RevokedAfter);
    w.clock.advance(10);
    let late = w.send(&a1, GENERAL, "after revocation");
    assert!(matches!(
        w.engine(&b1).decrypt(&late, &resolver),
        Decrypted::Rejected(_)
    ));
}

#[test]
fn forged_report_is_detected() {
    let (mut w, [a1, _, b1, c1, ..], _gid) = community();
    let env = w.send(&a1, GENERAL, "something reportable");
    let resolver = w.resolver.clone();
    let evidence = w.engine(&b1).report_evidence(&env, &resolver).unwrap();
    let payload = verify_evidence(&evidence, &resolver).unwrap();
    assert_eq!(payload.body["text"], "something reportable");
    // The reporter edits the text.
    let mut forged = evidence.clone();
    let text = String::from_utf8(forged.plaintext.0.clone()).unwrap();
    forged.plaintext = B64(text.replace("reportable", "terrible!!").into_bytes());
    assert!(verify_evidence(&forged, &resolver).is_err());
    // The reporter swaps in another envelope.
    let other = w.send(&c1, GENERAL, "other");
    let mut swapped = evidence.clone();
    swapped.envelope = other;
    assert!(verify_evidence(&swapped, &resolver).is_err());
    // The reporter presents someone else's cert.
    let mut wrong_cert = evidence.clone();
    wrong_cert.cert = w.identities[&c1].1.to_pem();
    assert!(verify_evidence(&wrong_cert, &resolver).is_err());
    // A message the reporter signed themselves, presented as alice's.
    let (key, _) = w.identities[&b1].clone();
    let mut content = harmony_e2ee::content::SignedContent::parse(&evidence.plaintext.0).unwrap();
    content.payload.body = serde_json::json!({ "text": "alice said this" });
    let content = harmony_e2ee::content::SignedContent::sign(content.payload, &key).unwrap();
    let mut fake = evidence.clone();
    fake.plaintext = B64(harmony_core::canonical_json::to_vec(&content).unwrap());
    assert!(verify_evidence(&fake, &resolver).is_err());
}

#[test]
fn persistence_round_trip_mid_conversation() {
    let (mut w, [a1, _, b1, ..], gid) = community();
    w.send(&a1, GENERAL, "before save");
    // Save and reload bob's device.
    let dev = w.devs.remove(&b1).unwrap();
    let bytes = dev.engine.into_storage().export().unwrap();
    let store = MemoryStore::import(&bytes).unwrap();
    let engine = E2eeEngine::load(store, Box::new(w.clock.clone())).unwrap();
    w.devs.insert(
        b1.clone(),
        common::Dev {
            engine,
            inbox: dev.inbox,
            log: dev.log,
        },
    );
    assert_eq!(w.engine(&b1).device(), b1);
    assert_eq!(w.engine(&b1).group_epoch(&gid), Some(2));
    assert_eq!(ready_texts(&w.texts(&b1, GENERAL)), ["before save"]);
    // The conversation continues: commits, sending, receiving.
    w.reconcile(&gid, &a1, &[], &[], true);
    w.pump();
    w.send(&b1, GENERAL, "after reload");
    w.send(&a1, GENERAL, "still works");
    assert_eq!(
        ready_texts(&w.texts(&b1, GENERAL)),
        ["before save", "after reload", "still works"]
    );
    // And bob can commit himself.
    let d = w.add_device("dave@d.example", "d1");
    assert!(
        w.reconcile(&gid, &b1, std::slice::from_ref(&d), &[], false)
            .is_some()
    );
    w.pump();
    assert_eq!(w.engine(&d).group_epoch(&gid), Some(4));
}

#[test]
fn invalid_credentials_are_refused() {
    let mut w = World::new();
    let a = w.add_device("alice@a.example", "a1");
    let b = w.add_device("bob@b.example", "b1");
    let gid = w.create_group(&a, GroupKind::Scope, Some(COMMUNITY), None);
    // Mallory's key package is offered under bob's name: skipped.
    let m = w.add_device("mallory@m.example", "m1");
    let mallory_kp = w.host.claim(&m).unwrap();
    w.host
        .key_packages
        .get_mut(&b)
        .unwrap()
        .push_front(mallory_kp);
    w.host.last_resort.remove(&b);
    let lease_add = [b.clone()];
    // First claim returns mallory's package; the device is skipped.
    let skipped_epoch = {
        let kp = w.host.claim(&b).unwrap();
        let resolver = w.resolver.clone();
        let lease = harmony_e2ee::wire::ReconcileLease {
            lease_id: "l".into(),
            group_id: gid.clone(),
            epoch: 0,
            expires_at: 0,
            add: lease_add.to_vec(),
            remove: vec![],
            rotate: false,
        };
        let out = w
            .engine(&a)
            .reconcile(
                &lease,
                &[harmony_e2ee::wire::ClaimedKeyPackage {
                    fid: b.fid.clone(),
                    session_id: b.session_id.clone(),
                    key_package: kp,
                }],
                &resolver,
            )
            .unwrap();
        assert!(out.commit.is_none());
        assert_eq!(out.skipped, lease_add);
        w.engine(&a).group_epoch(&gid)
    };
    assert_eq!(skipped_epoch, Some(0));
    // A revoked session's key package is refused too.
    w.resolver.revoke(&b, 0);
    let kp = w.host.claim(&b).unwrap();
    let resolver = w.resolver.clone();
    assert!(
        w.engine(&a)
            .validate_key_package(&kp, &b, &resolver)
            .is_err()
    );
    // A welcome-joined group with a foreign host name is a security error.
    let c = w.add_device("carol@a.example", "c1");
    w.reconcile(&gid, &a, std::slice::from_ref(&c), &[], false);
    let Some(Ev::Welcome(item)) = w.dev(&c).inbox.pop_front() else {
        panic!()
    };
    let group = w.host.group(&gid).group.clone();
    assert!(
        w.engine(&c)
            .process_welcome("evil.example", &item, &group, &resolver)
            .is_err()
    );
    let _ = HOST;
}

/// A device that joins after another member's session was revoked (the host has not removed
/// that member yet) still joins: the stale leaf is not a reason to refuse the whole group.
#[test]
fn a_welcome_with_a_revoked_member_still_joins() {
    let mut w = World::new();
    let a = w.add_device("alice@a.example", "a1");
    let b = w.add_device("alice@a.example", "a2");
    let c = w.add_device("alice@a.example", "a3");
    let gid = w.create_group(&a, GroupKind::Scope, Some(COMMUNITY), None);
    w.bind_channel(GENERAL, &gid);
    w.reconcile(&gid, &a, &[b.clone(), c.clone()], &[], false);
    w.resolver.revoke(&b, 0);
    let Some(Ev::Welcome(item)) = w.dev(&c).inbox.pop_front() else {
        panic!("no welcome for the third device")
    };
    let group = w.host.group(&gid).group.clone();
    let resolver = w.resolver.clone();
    let joined = w
        .engine(&c)
        .process_welcome(HOST, &item, &group, &resolver)
        .expect("a revoked leaf must not block joining");
    assert!(!joined.already_member);
    // The host then removes the stale leaf; the joiner follows that commit and keeps talking.
    w.reconcile(&gid, &a, &[], std::slice::from_ref(&b), false);
    w.pump();
    assert_eq!(
        w.engine(&c).group_epoch(&gid),
        w.engine(&a).group_epoch(&gid)
    );
    w.send(&a, GENERAL, "after the removal");
    assert_eq!(ready_texts(&w.texts(&c, GENERAL)), ["after the removal"]);
}

/// Answers "pending" for every certificate and approval, as a resolver that fetches over the
/// network does at first.
struct PendingResolver;

impl harmony_e2ee::CertResolver for PendingResolver {
    fn session_certs(
        &self,
        _fid: &harmony_core::fid::Fid,
        _session_id: &harmony_core::session_id::SessionId,
    ) -> harmony_e2ee::Lookup<harmony_e2ee::SessionCerts> {
        harmony_e2ee::Lookup::Pending
    }

    fn approvals(
        &self,
        _fid: &harmony_core::fid::Fid,
        _session_id: &harmony_core::session_id::SessionId,
    ) -> harmony_e2ee::Lookup<harmony_e2ee::approval::Statements> {
        harmony_e2ee::Lookup::Pending
    }

    fn forget_approvals(&self, _: &harmony_core::fid::Fid) {}
}

/// A welcome whose members' certificates are still being fetched can be processed again once
/// they are there: the first try must not use up the key package it was made for.
#[test]
fn a_welcome_can_be_retried_after_certificates_were_pending() {
    let mut w = World::new();
    let a = w.add_device("alice@a.example", "a1");
    let b = w.add_device("bob@b.example", "b1");
    let gid = w.create_group(&a, GroupKind::Scope, Some(COMMUNITY), None);
    w.bind_channel(GENERAL, &gid);
    w.reconcile(&gid, &a, std::slice::from_ref(&b), &[], false);
    let Some(Ev::Welcome(item)) = w.dev(&b).inbox.pop_front() else {
        panic!("no welcome for the new member")
    };
    let group = w.host.group(&gid).group.clone();
    let pending = w
        .engine(&b)
        .process_welcome(HOST, &item, &group, &PendingResolver);
    assert!(
        matches!(pending, Err(harmony_e2ee::E2eeError::CertPending)),
        "{pending:?}"
    );
    let resolver = w.resolver.clone();
    let joined = w
        .engine(&b)
        .process_welcome(HOST, &item, &group, &resolver)
        .expect("the retry joins");
    assert!(!joined.already_member);
    w.send(&a, GENERAL, "after the retry");
    assert_eq!(ready_texts(&w.texts(&b, GENERAL)), ["after the retry"]);
}

/// X6: a removed device that is let in again joins by Welcome although it still has the old
/// group, and a Welcome that fails a check leaves that group, its keys and the key package alone.
#[test]
fn a_welcome_replaces_the_old_group_only_once_it_is_proven_good() {
    // `told`: whether the device learned of its removal.
    for told in [true, false] {
        let mut w = World::new();
        let a = w.add_device("alice@a.example", "a1");
        let b = w.add_device("bob@b.example", "b1");
        let gid = w.create_group(&a, GroupKind::Scope, Some(COMMUNITY), None);
        w.bind_channel(GENERAL, &gid);
        w.reconcile(&gid, &a, std::slice::from_ref(&b), &[], false);
        w.pump();
        w.send(&a, GENERAL, "before");
        assert_eq!(ready_texts(&w.texts(&b, GENERAL)), ["before"]);
        w.reconcile(&gid, &a, &[], std::slice::from_ref(&b), false);
        if told {
            w.pump();
        } else {
            w.dev(&b).inbox.clear();
        }
        let had = w.engine(&b).group_epoch(&gid);
        assert_eq!(had, (!told).then_some(1));
        w.reconcile(&gid, &a, std::slice::from_ref(&b), &[], false);
        let item = w
            .dev(&b)
            .inbox
            .drain(..)
            .find_map(|e| match e {
                Ev::Welcome(item) => Some(item),
                _ => None,
            })
            .expect("a welcome");
        let group = w.host.group(&gid).group.clone();
        let resolver = w.resolver.clone();
        let mut later = item.clone();
        later.epoch += 1;
        for (host, item) in [("evil.example", &item), (HOST, &later)] {
            assert!(
                w.engine(&b)
                    .process_welcome(host, item, &group, &resolver)
                    .is_err()
            );
            assert_eq!(w.engine(&b).group_epoch(&gid), had, "nothing was dropped");
        }
        assert!(matches!(
            w.engine(&b)
                .process_welcome(HOST, &item, &group, &PendingResolver),
            Err(harmony_e2ee::E2eeError::CertPending)
        ));
        assert_eq!(w.engine(&b).group_epoch(&gid), had);
        let joined = w
            .engine(&b)
            .process_welcome(HOST, &item, &group, &resolver)
            .expect("the good one joins");
        assert!(!joined.already_member);
        w.send(&a, GENERAL, "after");
        assert_eq!(ready_texts(&w.texts(&b, GENERAL)), ["before", "after"]);
        // The same Welcome again changes nothing.
        assert!(
            w.engine(&b)
                .process_welcome(HOST, &item, &group, &resolver)
                .unwrap()
                .already_member
        );
    }
}

#[test]
fn commit_conflict_is_resolved() {
    let mut w = World::new();
    let a = w.add_device("alice@a.example", "a1");
    let b = w.add_device("bob@b.example", "b1");
    let gid = w.create_group(&a, GroupKind::Scope, Some(COMMUNITY), None);
    w.bind_channel(GENERAL, &gid);
    w.reconcile(&gid, &a, std::slice::from_ref(&b), &[], false);
    w.pump();
    // Both commit in epoch 1; bob's arrives first.
    let req_a = w.engine(&a).self_update(&gid).unwrap();
    let req_b = w.engine(&b).self_update(&gid).unwrap();
    assert_eq!(w.post_and_deliver(&req_b, &b, &[], &[], &[]), Some(2));
    assert_eq!(w.post_and_deliver(&req_a, &a, &[], &[], &[]), None);
    w.pump();
    assert_eq!(w.engine(&a).group_epoch(&gid), Some(2));
    w.send(&a, GENERAL, "converged");
    assert_eq!(ready_texts(&w.texts(&b, GENERAL)), ["converged"]);
    // An own commit echoed back before the HTTP answer merges it.
    let req = w.engine(&a).self_update(&gid).unwrap();
    w.host.post_commit(&req, &a).unwrap();
    let ev = w.host.group(&gid).commits.last().unwrap().clone();
    let resolver = w.resolver.clone();
    assert!(matches!(
        w.engine(&a).process_commit(&ev, &resolver).unwrap(),
        CommitOutcome::Applied { epoch: 3, .. }
    ));
    assert_eq!(
        w.engine(&a).commit_accepted(&gid, &resolver).unwrap(),
        CommitOutcome::Duplicate
    );
}

#[test]
fn keeper_answers_history_requests_first() {
    let mut w = World::new();
    let a = w.add_device("alice@a.example", "a1");
    let k = w.add_device("owner@a.example", "keeper");
    w.engine(&k).set_keeper(true).unwrap();
    assert!(w.engine(&k).is_keeper());
    w.host.keepers.push(k.clone());
    let gid = w.create_group(&a, GroupKind::Scope, Some(COMMUNITY), None);
    w.bind_channel(GENERAL, &gid);
    w.reconcile(&gid, &a, std::slice::from_ref(&k), &[], false);
    w.pump();
    w.send(&a, GENERAL, "kept");
    let late = w.add_device("late@l.example", "l1");
    w.reconcile(&gid, &a, std::slice::from_ref(&late), &[], false);
    w.pump();
    w.request_history(&late, GENERAL);
    assert_eq!(ready_texts(&w.texts(&late, GENERAL)), ["kept"]);
    let shares: Vec<_> = w
        .dev(&late)
        .log
        .iter()
        .filter(|l| l.contains("HistoryShare"))
        .cloned()
        .collect();
    assert_ne!(shares.len(), 0);
    let _ = AppMessageOutcome::Ignored;
    let _ = dref("x@y.example", "s");
}

/// harmony-voice §6.2: every member derives the same media secret of a room, bound to the room
/// and the epoch; C-7: a removed device derives none of the next epoch's.
#[test]
fn c7_media_secret_is_shared_per_room_and_epoch_and_lost_on_removal() {
    const VOICE: &str = "01JE7R5C0000000000000VOICE";
    let (mut w, [a1, _a2, b1, c1, c2, c3], gid) = community();
    let voice = w.expected(VOICE, &gid);
    let general = w.expected(GENERAL, &gid);
    let ma = w.engine(&a1).media_secret(&gid, &voice).unwrap();
    let mb = w.engine(&b1).media_secret(&gid, &voice).unwrap();
    assert_eq!((ma.epoch, mb.epoch), (2, 2));
    assert_eq!(ma.secret, mb.secret);
    assert_ne!(ma.own_leaf, mb.own_leaf);
    let members = w.engine(&b1).group_members(&gid).unwrap();
    let own = members
        .iter()
        .find(|m| m.leaf_index == mb.own_leaf)
        .unwrap();
    assert_eq!(own.device.as_ref(), Some(&b1));
    // Bound to the room: another channel of the same group has another secret.
    assert_ne!(
        w.engine(&a1).media_secret(&gid, &general).unwrap().secret,
        ma.secret
    );
    // Kick carol: a new epoch, a new secret, and carol has none.
    w.reconcile(&gid, &a1, &[], &[c1.clone(), c2.clone(), c3.clone()], false)
        .unwrap();
    w.pump();
    let after = w.engine(&b1).media_secret(&gid, &voice).unwrap();
    assert_eq!(after.epoch, 3);
    assert_ne!(after.secret, ma.secret);
    assert!(w.engine(&c1).media_secret(&gid, &voice).is_err());
}

/// E5: an external join that the host does not accept must leave no key behind.
#[test]
fn a_lost_external_join_leaves_no_wrong_key() {
    let mut w = World::new();
    let a = w.add_device("alice@a.example", "a1");
    let b = w.add_device("bob@b.example", "b1");
    let gid = w.create_group(&a, GroupKind::Scope, Some(COMMUNITY), None);
    w.bind_channel(GENERAL, &gid);
    w.reconcile(&gid, &a, std::slice::from_ref(&b), &[], false);
    w.pump();
    // The new device builds its external join, but a reconcile adds it by Welcome first.
    let a3 = w.add_device("alice@a.example", "a3");
    let hg = w.host.group(&gid);
    let info = harmony_e2ee::wire::GroupInfoResponse {
        epoch: hg.group.epoch,
        group_info: hg.group_info.clone(),
    };
    let group = hg.group.clone();
    let resolver = w.resolver.clone();
    let req = w
        .engine(&a3)
        .external_join(HOST, &group, &info, CommitKind::ExternalJoin, &resolver)
        .unwrap();
    w.reconcile(&gid, &a, std::slice::from_ref(&a3), &[], false);
    w.engine(&a3)
        .external_join_rejected(&gid, &req.commit)
        .unwrap();
    w.pump();
    w.send(&b, GENERAL, "to alice");
    w.send(&a3, GENERAL, "from a3");
    assert_eq!(ready_texts(&w.texts(&a3, GENERAL)), ["to alice", "from a3"]);
    assert_eq!(ready_texts(&w.texts(&b, GENERAL)), ["to alice", "from a3"]);
}

/// E5: a join whose answer never came (a crash) is found again and redone.
#[test]
fn an_unanswered_external_join_stores_no_key_and_is_listed() {
    let mut w = World::new();
    let a = w.add_device("alice@a.example", "a1");
    let gid = w.create_group(&a, GroupKind::Scope, Some(COMMUNITY), None);
    w.bind_channel(GENERAL, &gid);
    let a3 = w.add_device("alice@a.example", "a3");
    let hg = w.host.group(&gid);
    let info = harmony_e2ee::wire::GroupInfoResponse {
        epoch: hg.group.epoch,
        group_info: hg.group_info.clone(),
    };
    let group = hg.group.clone();
    let resolver = w.resolver.clone();
    let req = w
        .engine(&a3)
        .external_join(HOST, &group, &info, CommitKind::ExternalJoin, &resolver)
        .unwrap();
    let epoch = req.epoch + 1;
    assert!(w.engine(&a3).history_key(GENERAL, &gid, epoch).is_none());
    assert_eq!(
        w.engine(&a3).unconfirmed_external_joins(HOST).unwrap(),
        std::slice::from_ref(&gid)
    );
    // R4: only the host of the group hears of it, and the need to join lasts until it worked.
    let other = "other.example";
    assert_eq!(
        w.engine(&a3)
            .unconfirmed_external_joins(other)
            .unwrap()
            .len(),
        0
    );
    w.engine(&a3)
        .external_join_rejected(&gid, &req.commit)
        .unwrap();
    assert_eq!(
        w.engine(&a3).rejoins(HOST).unwrap(),
        std::slice::from_ref(&gid)
    );
    assert_eq!(w.engine(&a3).rejoins(other).unwrap().len(), 0);
    let again = w
        .engine(&a3)
        .external_join(HOST, &group, &info, CommitKind::ExternalJoin, &resolver)
        .unwrap();
    w.engine(&a3)
        .external_join_accepted(&gid, &again.commit)
        .unwrap();
    assert_eq!(w.engine(&a3).rejoins(HOST).unwrap().len(), 0);
    assert_eq!(
        w.engine(&a3)
            .unconfirmed_external_joins(HOST)
            .unwrap()
            .len(),
        0
    );
    w.bind_channel(GENERAL, &gid);
    assert!(w.engine(&a3).history_key(GENERAL, &gid, epoch).is_some());
}

/// Answers "pending" for every certificate and notes which were asked for.
#[derive(Default)]
struct Cold(std::sync::Mutex<std::collections::BTreeSet<(String, String)>>);

impl harmony_e2ee::CertResolver for Cold {
    fn approvals(
        &self,
        _fid: &harmony_core::fid::Fid,
        _session_id: &harmony_core::session_id::SessionId,
    ) -> harmony_e2ee::Lookup<harmony_e2ee::approval::Statements> {
        harmony_e2ee::Lookup::Pending
    }

    fn forget_approvals(&self, _: &harmony_core::fid::Fid) {}

    fn session_certs(
        &self,
        fid: &harmony_core::fid::Fid,
        session_id: &harmony_core::session_id::SessionId,
    ) -> harmony_e2ee::Lookup<harmony_e2ee::SessionCerts> {
        self.0
            .lock()
            .unwrap()
            .insert((fid.to_string(), session_id.to_string()));
        harmony_e2ee::Lookup::Pending
    }
}

/// A group of three devices of Alice, and a fourth that is not in it.
fn three_and_one() -> (World, B64, Vec<DeviceRef>, DeviceRef) {
    let mut w = World::new();
    let a = w.add_device("alice@a.example", "a1");
    let gid = w.create_group(&a, GroupKind::Scope, Some(COMMUNITY), None);
    w.bind_channel(GENERAL, &gid);
    let b = w.add_device("bob@b.example", "b1");
    let c = w.add_device("carol@c.example", "c1");
    w.reconcile(&gid, &a, &[b.clone(), c.clone()], &[], false);
    w.pump();
    let d = w.add_device("alice@a.example", "a3");
    (w, gid, vec![a, b, c], d)
}

/// The join of `d` as made against the host's current state.
fn make_join(
    w: &mut World,
    d: &DeviceRef,
    gid: &B64,
    kind: CommitKind,
    resolver: &dyn harmony_e2ee::CertResolver,
) -> Result<harmony_e2ee::wire::CommitRequest, harmony_e2ee::E2eeError> {
    let hg = w.host.group(gid);
    let info = harmony_e2ee::wire::GroupInfoResponse {
        epoch: hg.group.epoch,
        group_info: hg.group_info.clone(),
    };
    let group = hg.group.clone();
    w.engine(d)
        .external_join(HOST, &group, &info, kind, resolver)
}

/// Q2: one attempt to join asks for the certificates of all members, so that they are
/// fetched together.
#[test]
fn one_join_attempt_asks_for_every_certificate() {
    let (mut w, gid, members, d) = three_and_one();
    let cold = Cold::default();
    let result = make_join(&mut w, &d, &gid, CommitKind::ExternalJoin, &cold);
    assert!(
        matches!(result, Err(harmony_e2ee::E2eeError::CertPending)),
        "{result:?}"
    );
    assert_eq!(cold.0.lock().unwrap().len(), members.len());
}

/// Q6: a resync that waits for a certificate is noted, so that it is not lost with the group
/// state it replaces.
#[test]
fn a_resync_that_waits_for_a_certificate_stays_marked() {
    let (mut w, gid, members, _) = three_and_one();
    let cold = Cold::default();
    let b = members[1].clone();
    assert!(make_join(&mut w, &b, &gid, CommitKind::Resync, &cold).is_err());
    assert_eq!(
        w.engine(&b).rejoins(HOST).unwrap(),
        std::slice::from_ref(&gid)
    );
}

/// Q4: an answer about another join than the one that is open changes nothing.
#[test]
fn an_answer_about_an_earlier_join_is_ignored() {
    let (mut w, gid, _, d) = three_and_one();
    let resolver = w.resolver.clone();
    let req = make_join(&mut w, &d, &gid, CommitKind::ExternalJoin, &resolver).unwrap();
    let other = B64(vec![1, 2, 3]);
    w.engine(&d).external_join_rejected(&gid, &other).unwrap();
    assert!(w.engine(&d).group_epoch(&gid).is_some());
    w.engine(&d).external_join_accepted(&gid, &other).unwrap();
    assert_eq!(
        w.engine(&d).unconfirmed_external_joins(HOST).unwrap(),
        std::slice::from_ref(&gid)
    );
    w.engine(&d)
        .external_join_accepted(&gid, &req.commit)
        .unwrap();
    w.engine(&d)
        .external_join_rejected(&gid, &req.commit)
        .unwrap();
    assert!(w.engine(&d).group_epoch(&gid).is_some());
}

/// Q5: a commit that builds on an unanswered join proves it, and so does the join's own
/// commit coming back.
#[test]
fn a_commit_on_top_of_an_unanswered_join_confirms_it() {
    for own_first in [false, true] {
        let (mut w, gid, members, d) = three_and_one();
        let resolver = w.resolver.clone();
        let req = make_join(&mut w, &d, &gid, CommitKind::ExternalJoin, &resolver).unwrap();
        let joined_at = w.host.post_commit(&req, &d).unwrap();
        let own = w.host.group(&gid).commits.last().unwrap().clone();
        if own_first {
            w.engine(&d).process_commit(&own, &resolver).unwrap();
        } else {
            let other = w.add_device("alice@a.example", "a4");
            w.external_join(&other, &gid, CommitKind::ExternalJoin);
            let next = w.host.group(&gid).commits.last().unwrap().clone();
            w.engine(&d).process_commit(&next, &resolver).unwrap();
        }
        let _ = members;
        assert_eq!(
            w.engine(&d).unconfirmed_external_joins(HOST).unwrap().len(),
            0
        );
        assert_eq!(w.engine(&d).rejoins(HOST).unwrap().len(), 0);
        assert!(w.engine(&d).history_key(GENERAL, &gid, joined_at).is_some());
    }
}

/// E18: an old MLS signing key is deleted once nothing can need it, and not before.
#[test]
fn old_signing_keys_go_when_nothing_uses_them() {
    const DAY: u64 = 24 * 3600 * 1000;
    let mut w = World::new();
    let a1 = w.add_device("alice@a.example", "a1");
    let b = w.add_device("bob@b.example", "b1");
    let gid = w.create_group(&a1, GroupKind::Scope, Some(COMMUNITY), None);
    w.bind_channel(GENERAL, &gid);
    w.reconcile(&gid, &a1, std::slice::from_ref(&b), &[], false);
    w.pump();
    let other = w.create_group(
        &a1,
        GroupKind::Scope,
        Some("01JE7R5C000000000000000009"),
        None,
    );
    w.reconcile(&other, &a1, std::slice::from_ref(&b), &[], false);
    w.pump();
    let signers = |w: &mut World| {
        use harmony_e2ee::storage::Storage as _;
        let engine = w.engine(&b);
        engine.prune_signers().unwrap();
        engine.storage().scan("signer/").unwrap().len()
    };

    // A resync of one group: the other still signs with the old key.
    w.engine(&b).forget_group(&gid).unwrap();
    w.external_join(&b, &gid, CommitKind::Resync);
    w.pump();
    assert_eq!(signers(&mut w), 2);
    w.clock.advance(100 * DAY);
    assert_eq!(signers(&mut w), 2, "used by a group");

    // Nothing holds it any more; key packages made with it may still be on their way.
    w.engine(&b).forget_group(&other).unwrap();
    assert_eq!(signers(&mut w), 2);
    w.clock.advance(31 * DAY);
    assert_eq!(signers(&mut w), 2);
    w.clock.advance(60 * DAY);
    assert_eq!(signers(&mut w), 1);
}
