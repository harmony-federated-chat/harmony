// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! History keys that may be wrong (§4.6): keys of old stores, keys from other members, keys
//! from the vault, and messages no key opens.

#![allow(clippy::many_single_char_names)]

mod common;

use common::{World, dref};
use harmony_e2ee::content::{Envelope, SignedContent, seal_content};
use harmony_e2ee::history::channel_key;
use harmony_e2ee::wire::{DeviceRef, EpochRef, GroupKind, HistoryRequestEvent, KeyEpoch};
use harmony_e2ee::{B64, Decrypted, E2eeEngine, EnvelopeDraft, MemoryStore, Storage};
use serde_json::Value;

const COMMUNITY: &str = "01JE7R2V000000000000000000";
const GENERAL: &str = "01JE7R5C000000000000000000";

struct Setup {
    w: World,
    a: DeviceRef,
    b: DeviceRef,
    m: DeviceRef,
    gid: B64,
    /// The epoch all three share.
    epoch: u64,
}

/// Alice, Bob (the victim) and Mallory in one group.
fn setup() -> Setup {
    let mut w = World::new();
    let a = w.add_device("alice@a.example", "a1");
    let b = w.add_device("bob@b.example", "b1");
    let m = w.add_device("mallory@m.example", "m1");
    let gid = w.create_group(&a, GroupKind::Scope, Some(COMMUNITY), None);
    w.bind_channel(GENERAL, &gid);
    w.reconcile(&gid, &a, &[b.clone(), m.clone()], &[], false);
    w.pump();
    let epoch = w.host.group(&gid).group.epoch;
    Setup {
        w,
        a,
        b,
        m,
        gid,
        epoch,
    }
}

impl Setup {
    /// Moves the group to a new epoch, so that `epoch` is an old one.
    fn next_epoch(&mut self) {
        let c = self.w.add_device("carol@c.example", "c1");
        self.w
            .reconcile(&self.gid, &self.a, std::slice::from_ref(&c), &[], false);
        self.w.pump();
    }

    fn slot(&self) -> String {
        format!("hk/{}/{:020}/", self.gid, self.epoch)
    }

    fn records(&mut self, d: &DeviceRef) -> Vec<(String, Value)> {
        let prefix = self.slot();
        self.w
            .engine(d)
            .storage()
            .scan(&prefix)
            .unwrap()
            .into_iter()
            .map(|(k, v)| (k, serde_json::from_slice(&v).unwrap()))
            .collect()
    }

    /// The scope key of `epoch`, as `d` derived it.
    fn scope_key(&mut self, d: &DeviceRef) -> [u8; 32] {
        let v = &self.records(d)[0].1;
        let k: B64 = serde_json::from_value(v["entry"]["key"].clone()).unwrap();
        k.as_slice().try_into().unwrap()
    }

    /// Replaces what `d` holds for `epoch` by one record as the released version wrote it.
    fn old_record(&mut self, d: &DeviceRef, channel: Option<&str>, key: &[u8; 32], source: &str) {
        let slot = self.slot();
        for (k, _) in self.records(d) {
            self.w.engine(d).storage().delete(&k).unwrap();
        }
        let v = serde_json::json!({
            "entry": { "group_id": self.gid, "epoch": self.epoch, "channel_id": channel,
                "key": B64(key.to_vec()), "source": source, "added_at": 1 },
            "confirmed": true, "in_vault": false, "from": null,
        });
        self.w
            .engine(d)
            .storage()
            .put(
                &format!("{slot}{}", channel.unwrap_or("~")),
                &serde_json::to_vec(&v).unwrap(),
            )
            .unwrap();
    }

    /// `from` sends `to` a `history_share` with `key` for the channel and epoch, asked or not.
    fn share(&mut self, from: &DeviceRef, to: &DeviceRef, key: &[u8; 32]) {
        let kept = self.records(from);
        self.old_record(from, Some(GENERAL), key, "derived");
        let ev = self.request(to);
        let expected = self.w.expected(GENERAL, &self.gid);
        let msgs = self
            .w
            .engine(from)
            .answer_history_request(&ev, &expected)
            .unwrap();
        assert_eq!(msgs.len(), 1);
        for (k, _) in self.records(from) {
            self.w.engine(from).storage().delete(&k).unwrap();
        }
        for (k, v) in kept {
            let raw = serde_json::to_vec(&v).unwrap();
            self.w.engine(from).storage().put(&k, &raw).unwrap();
        }
        self.w.route_app(from, &msgs[0]);
        self.w.pump();
    }

    fn request(&self, requester: &DeviceRef) -> HistoryRequestEvent {
        HistoryRequestEvent {
            request_id: "01JE7R5C0000000000000000RQ".into(),
            requester: requester.clone(),
            channel_id: GENERAL.into(),
            group_id: self.gid.clone(),
            entries: vec![EpochRef {
                group_id: self.gid.clone(),
                epoch: self.epoch,
            }],
        }
    }

    /// Whether `d` would ask for the key of `epoch` now (and counts as having asked).
    fn asks(&mut self, d: &DeviceRef) -> bool {
        let e = KeyEpoch {
            group_id: self.gid.clone(),
            epoch: self.epoch,
            ..self.w.host.key_epochs(GENERAL)[0].clone()
        };
        self.w.engine(d).missing_history(GENERAL, &[e]).is_some()
    }

    fn decrypt(&mut self, d: &DeviceRef, env: &Envelope) -> Decrypted {
        let resolver = self.w.resolver.clone();
        self.w.engine(d).decrypt(env, &resolver)
    }

    fn reads(&mut self, d: &DeviceRef, env: &Envelope) -> bool {
        matches!(self.decrypt(d, env), Decrypted::Ready(_))
    }

    /// A correctly signed message of `d` in the current epoch, encrypted with `key`.
    fn message_with_key(&mut self, d: &DeviceRef, key: &[u8; 32], nonce: u8) -> Envelope {
        let gid = self.gid.clone();
        let draft = EnvelopeDraft::message(GENERAL, &gid, serde_json::json!({ "text": "x" }));
        let expected = self.w.expected(GENERAL, &gid);
        let mut env = self.w.engine(d).encrypt(draft, &expected).unwrap();
        let Decrypted::Ready(real) = self.decrypt(d, &env) else {
            panic!("own message")
        };
        let content = SignedContent::parse(&real.plaintext).unwrap();
        seal_content(&mut env, &content, key, [nonce; 24]).unwrap();
        env.sign_outer(&self.w.identities[d].0).unwrap();
        env
    }

    fn restart(&mut self, d: &DeviceRef) {
        let raw = self.w.engine(d).storage().export().unwrap();
        let clock = self.w.clock.clone();
        *self.w.engine(d) =
            E2eeEngine::load(MemoryStore::import(&raw).unwrap(), Box::new(clock)).unwrap();
    }
}

fn garbled(env: &Envelope) -> Envelope {
    let mut bad = env.clone();
    let mut bytes = bad.ciphertext.as_slice().to_vec();
    bytes[0] ^= 1;
    bad.ciphertext = B64(bytes);
    bad
}

/// R1: whatever else is stored, sending uses the key of the own live group.
#[test]
fn encryption_uses_only_the_key_of_the_own_live_group() {
    let mut s = setup();
    let (a, b, m) = (s.a.clone(), s.b.clone(), s.m.clone());
    let good = s.scope_key(&b);
    let hello = s.w.send(&a, GENERAL, "hello");
    // A record of the released version, a garbled message, an unasked share.
    s.old_record(&b, None, &good, "derived");
    assert!(!s.reads(&b, &garbled(&hello)));
    s.share(&m, &b, &[0x66; 32]);
    let sent = s.w.send(&b, GENERAL, "after the share");
    assert!(s.reads(&a, &sent));
    // The wrong key of a lost external join (E5), before any message failed.
    s.old_record(&b, None, &[7; 32], "derived");
    let sent = s.w.send(&b, GENERAL, "with a wrong key stored");
    assert!(s.reads(&a, &sent));
}

/// R2: a key that opened a message does not make another confirmed key go away.
#[test]
fn a_confirmed_key_survives_a_false_one_that_opens_a_message() {
    let mut s = setup();
    let (a, b, m) = (s.a.clone(), s.b.clone(), s.m.clone());
    let real = s.w.send(&a, GENERAL, "real");
    let good = channel_key(&s.scope_key(&b), GENERAL);
    let false_key = [0x66; 32];
    let hostile = s.message_with_key(&m, &false_key, 1);
    s.next_epoch();
    s.old_record(&b, Some(GENERAL), &good, "shared");
    assert!(!s.reads(&b, &hostile));
    assert!(s.asks(&b));
    s.share(&m, &b, &false_key);
    assert!(s.reads(&b, &hostile), "correctly signed, so it is shown");
    assert!(s.reads(&b, &real), "the good key is still there");
    assert!(s.reads(&b, &hostile));
    // The same with a scope key.
    let scope = s.scope_key(&a);
    s.old_record(&b, None, &scope, "derived");
    s.w.clock.advance(3_600_000 * 24);
    s.restart(&b);
    assert!(!s.reads(&b, &hostile));
    assert!(s.asks(&b));
    s.share(&m, &b, &false_key);
    assert!(s.reads(&b, &hostile));
    assert!(s.reads(&b, &real));
}

/// R2: a key is proven by the whole check of a message, not by decryption alone, and keys that
/// are not proven or are in doubt are not handed on.
#[test]
fn an_unproven_or_doubted_key_is_not_handed_on() {
    let mut s = setup();
    let (a, b, m) = (s.a.clone(), s.b.clone(), s.m.clone());
    let false_key = [0x66; 32];
    let good = s.scope_key(&b);
    let real = s.w.send(&a, GENERAL, "real");
    let mut forged = s.message_with_key(&m, &false_key, 1);
    forged.signature = B64(vec![0; 64]);
    s.next_epoch();
    s.w.engine(&b).vault_create().unwrap();
    s.old_record(&b, None, &good, "derived");
    let uploaded = |s: &mut Setup| {
        let batch = s.w.engine(&b).vault_records_to_upload().unwrap();
        let store = MemoryStore::import(&s.w.engine(&b).storage().export().unwrap()).unwrap();
        for (k, _) in store.scan("hk/").unwrap() {
            store.delete(&k).unwrap();
        }
        let mut e = E2eeEngine::load(store, Box::new(s.w.clock.clone())).unwrap();
        e.vault_import_records(&batch.records).unwrap();
        e.storage().scan(&s.slot()).unwrap().len()
    };
    let expected = s.w.expected(GENERAL, &s.gid);
    let answers = |s: &mut Setup, ev: &HistoryRequestEvent| {
        let r = s.w.engine(&b).answer_history_request(ev, &expected);
        r.unwrap().len()
    };
    assert_eq!(uploaded(&mut s), 1);
    // Doubt: a message fails.
    assert!(!s.reads(&b, &forged));
    let ev = s.request(&a);
    assert_eq!(answers(&mut s, &ev), 0);
    assert_eq!(uploaded(&mut s), 0);
    // The false key opens the forged message, whose signatures are wrong.
    assert!(s.asks(&b));
    s.share(&m, &b, &false_key);
    assert!(matches!(s.decrypt(&b, &forged), Decrypted::Rejected(_)));
    assert_eq!(answers(&mut s, &ev), 0);
    assert_eq!(uploaded(&mut s), 0);
    // A real message ends the doubt about the good one.
    assert!(s.reads(&b, &real));
    assert_eq!(answers(&mut s, &ev), 1);
    assert_eq!(uploaded(&mut s), 1);
}

/// R3: many messages with a wrong old key, and a restart before anybody answers.
#[test]
fn a_wrong_key_with_many_messages_is_repaired_after_a_restart() {
    let mut s = setup();
    let (a, b) = (s.a.clone(), s.b.clone());
    let good = channel_key(&s.scope_key(&a), GENERAL);
    let sent: Vec<Envelope> = (0..10)
        .map(|i| s.w.send(&a, GENERAL, &format!("m{i}")))
        .collect();
    s.next_epoch();
    s.old_record(&b, None, &[7; 32], "derived");
    for _ in 0..2 {
        for env in &sent {
            assert!(matches!(s.decrypt(&b, env), Decrypted::PendingKey));
        }
        assert!(s.asks(&b));
        assert!(!s.asks(&b), "not again at once");
        s.restart(&b);
    }
    for env in &sent {
        assert!(matches!(s.decrypt(&b, env), Decrypted::PendingKey));
    }
    s.share(&a, &b, &good);
    for env in &sent {
        assert!(s.reads(&b, env));
    }
}

/// R3: without an answer the request is made again, with growing pauses.
#[test]
fn requests_for_a_failed_key_are_limited_by_time() {
    let mut s = setup();
    let (a, b) = (s.a.clone(), s.b.clone());
    let sent = s.w.send(&a, GENERAL, "hello");
    s.next_epoch();
    s.old_record(&b, None, &[7; 32], "derived");
    let mut asked = 0;
    for _ in 0..(6 * 60) {
        assert!(matches!(s.decrypt(&b, &sent), Decrypted::PendingKey));
        asked += u32::from(s.asks(&b));
        s.w.clock.advance(60_000);
    }
    assert!((8..=13).contains(&asked), "{asked} requests in six hours");
}

/// R12: the vault holds the wrong and the right key of an epoch, the wrong one first.
#[test]
fn a_wrong_key_in_the_vault_does_not_block_the_right_one() {
    let mut s = setup();
    let (a, b) = (s.a.clone(), s.b.clone());
    let good = s.scope_key(&a);
    let sent = s.w.send(&a, GENERAL, "hello");
    s.next_epoch();
    s.w.engine(&b).vault_create().unwrap();
    let mut records = Vec::new();
    for key in [[7; 32], good] {
        s.old_record(&b, None, &key, "derived");
        records.extend(s.w.engine(&b).vault_records_to_upload().unwrap().records);
    }
    for (k, _) in s.records(&b) {
        s.w.engine(&b).storage().delete(&k).unwrap();
    }
    s.w.engine(&b).vault_import_records(&records).unwrap();
    assert!(s.reads(&b, &sent));
}

/// R13: the answer brings the key the message already failed with: the message is bad.
#[test]
fn a_damaged_message_does_not_ask_again_and_again() {
    let mut s = setup();
    let (a, b) = (s.a.clone(), s.b.clone());
    let sent = s.w.send(&a, GENERAL, "hello");
    let bad = garbled(&sent);
    let scope = s.scope_key(&a);
    let good = channel_key(&scope, GENERAL);
    // The own live group's key: rejected at once, no request.
    assert!(matches!(s.decrypt(&b, &bad), Decrypted::Rejected(_)));
    assert!(!s.asks(&b));
    s.next_epoch();
    for (channel, key) in [(None, scope), (Some(GENERAL), *good)] {
        s.old_record(
            &b,
            channel,
            &key,
            if channel.is_some() {
                "shared"
            } else {
                "derived"
            },
        );
        s.restart(&b);
        assert!(matches!(s.decrypt(&b, &bad), Decrypted::PendingKey));
        assert!(s.asks(&b));
        s.share(&a, &b, &good);
        for _ in 0..50 {
            assert!(matches!(s.decrypt(&b, &bad), Decrypted::Rejected(_)));
            assert!(!s.asks(&b));
            s.w.clock.advance(3_600_000);
        }
        assert!(s.reads(&b, &sent));
    }
    // A device that never had the key gets it, and the damaged message is all it has seen.
    for (k, _) in s.records(&b) {
        s.w.engine(&b).storage().delete(&k).unwrap();
    }
    s.restart(&b);
    let mut asked = 0;
    for _ in 0..50 {
        assert!(!s.reads(&b, &bad));
        if s.asks(&b) {
            asked += 1;
            s.share(&a, &b, &good);
        }
        s.w.clock.advance(60_000);
    }
    // One a minute would be 50; the pause doubles up to an hour.
    assert!((2..=8).contains(&asked), "{asked}");
    assert!(s.reads(&b, &sent));
}

/// Q3: a member whose wrong key arrives twice ends nothing: the right one is still asked for.
#[test]
fn a_repeated_wrong_candidate_ends_no_requests() {
    let mut s = setup();
    let (a, b, m) = (s.a.clone(), s.b.clone(), s.m.clone());
    let sent = s.w.send(&a, GENERAL, "hello");
    let good = channel_key(&s.scope_key(&a), GENERAL);
    s.next_epoch();
    for (k, _) in s.records(&b) {
        s.w.engine(&b).storage().delete(&k).unwrap();
    }
    s.restart(&b);
    assert!(matches!(s.decrypt(&b, &sent), Decrypted::PendingKey));
    assert!(s.asks(&b));
    s.share(&m, &b, &[7; 32]);
    assert!(matches!(s.decrypt(&b, &sent), Decrypted::PendingKey));
    s.share(&m, &b, &[7; 32]);
    s.w.clock.advance(3_600_000);
    assert!(
        s.asks(&b),
        "a second copy of a wrong key ended the requests"
    );
    s.share(&a, &b, &good);
    assert!(s.reads(&b, &sent));
}

/// Q7: the engine says once that a message has proven a key, so that it can be backed up.
#[test]
fn a_key_proven_by_reading_is_reported_once() {
    let mut s = setup();
    let (a, b) = (s.a.clone(), s.b.clone());
    let sent = s.w.send(&a, GENERAL, "hello");
    let good = channel_key(&s.scope_key(&a), GENERAL);
    s.next_epoch();
    for (k, _) in s.records(&b) {
        s.w.engine(&b).storage().delete(&k).unwrap();
    }
    s.restart(&b);
    assert!(s.asks(&b));
    s.share(&a, &b, &good);
    assert!(!s.w.engine(&b).take_key_proven());
    assert!(s.reads(&b, &sent));
    assert!(s.w.engine(&b).take_key_proven());
    assert!(s.reads(&b, &sent));
    assert!(!s.w.engine(&b).take_key_proven());
}

/// Q8: what an update takes over from the live groups may come from a join the host never
/// took, so it can still be doubted: others are asked when a message fails with it.
#[test]
fn a_key_taken_over_at_an_update_can_still_be_doubted() {
    let mut s = setup();
    let (a, b) = (s.a.clone(), s.b.clone());
    let sent = s.w.send(&a, GENERAL, "hello");
    // The state of the released version: the live group, no record of its key and no mark.
    for (k, _) in s.records(&b) {
        s.w.engine(&b).storage().delete(&k).unwrap();
    }
    s.w.engine(&b).storage().delete("live-keys-stored").unwrap();
    s.restart(&b);
    assert!(s.reads(&b, &sent));
    assert!(matches!(
        s.decrypt(&b, &garbled(&sent)),
        Decrypted::PendingKey
    ));
    assert!(s.asks(&b));
}

/// Other members cannot fill the store, nor keep an honest answer out.
#[test]
fn keys_from_others_are_bounded_and_an_honest_one_gets_in() {
    let mut s = setup();
    let (a, b, m) = (s.a.clone(), s.b.clone(), s.m.clone());
    let sent = s.w.send(&a, GENERAL, "hello");
    let good = channel_key(&s.scope_key(&a), GENERAL);
    s.next_epoch();
    for (k, _) in s.records(&b) {
        s.w.engine(&b).storage().delete(&k).unwrap();
    }
    // Nobody asked for it.
    s.share(&m, &b, &[1; 32]);
    assert_eq!(s.records(&b).len(), 0);
    assert!(s.asks(&b));
    for i in 0..40 {
        s.share(&m, &b, &[i; 32]);
        if i % 5 == 0 {
            assert!(!s.reads(&b, &sent));
        }
    }
    assert!(s.records(&b).len() <= 2);
    s.share(&a, &b, &good);
    assert!(s.reads(&b, &sent));
    assert!(s.reads(&dref("alice@a.example", "a1"), &sent));
}

/// R7: records of an earlier vault do not end the import, and a batch for one vault does not
/// mark keys for another.
#[test]
fn records_of_another_vault_are_skipped() {
    let mut s = setup();
    let (a, b) = (s.a.clone(), s.b.clone());
    s.w.engine(&a).vault_create().unwrap();
    s.w.engine(&b).vault_create().unwrap();
    let foreign = s.w.engine(&a).vault_records_to_upload().unwrap();
    let own = s.w.engine(&b).vault_records_to_upload().unwrap();
    s.w.engine(&b).vault_mark_uploaded(&foreign).unwrap();
    assert_eq!(
        s.w.engine(&b)
            .vault_records_to_upload()
            .unwrap()
            .records
            .len(),
        1
    );
    let mut records = foreign.records;
    records.extend(own.records.clone());
    let done = s.w.engine(&b).vault_import_records(&records).unwrap();
    assert_eq!((done.skipped, done.keys > 0), (1, true));
    // A new vault gets everything again.
    s.w.engine(&b).vault_mark_uploaded(&own).unwrap();
    assert_eq!(
        s.w.engine(&b)
            .vault_records_to_upload()
            .unwrap()
            .records
            .len(),
        0
    );
    s.w.engine(&b).vault_forget().unwrap();
    s.w.engine(&b).vault_create().unwrap();
    assert_eq!(
        s.w.engine(&b)
            .vault_records_to_upload()
            .unwrap()
            .records
            .len(),
        1
    );
}

/// R5: an older saved certificate does not replace the renewed one.
#[test]
fn an_older_certificate_does_not_replace_a_newer_one() {
    let mut s = setup();
    let b = s.b.clone();
    let old = s.w.identities[&b].1.clone();
    s.w.clock.advance(15 * 24 * 3_600_000);
    let now = s.w.now_s();
    let session = b.session_id.clone();
    let server = s.w.servers.get_mut("b.example").unwrap();
    let (_, new) = server.issue(&mut s.w.rng, &b.fid, &session, now);
    s.w.engine(&b).update_cert(new.clone()).unwrap();
    s.w.engine(&b).update_cert(old).unwrap();
    assert_eq!(s.w.engine(&b).cert().serial(), new.serial());
}
