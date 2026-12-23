// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The backup key is replaced after a loss (§4.9.4): what is sealed with which key, and what
//! becomes of the keys if the app stops at any point.

use std::collections::BTreeSet;

use super::hostile_tests::common::{Ev, World};
use super::hostile_tests::*;
use super::*;

fn known(w: &World) -> Statements {
    w.resolver.statements(ALICE)
}

fn settle(w: &mut World, d: &DeviceRef) -> bool {
    let statements = known(w);
    let e = w.engine(d);
    e.own_approval(&statements).unwrap();
    e.settle_signed(&statements).unwrap();
    e.settle_vault(&statements).unwrap()
}

/// The app was closed and starts again with what it had stored.
fn restart(w: &mut World, d: &DeviceRef) {
    let store = crate::MemoryStore::import(&w.engine(d).storage().export().unwrap()).unwrap();
    let clock = w.clock.clone();
    w.dev(d).engine = E2eeEngine::load(store, Box::new(clock)).unwrap();
}

/// a1 with a registered vault, and more devices in the personal group that have its key.
fn with_vault(w: &mut World, more: &[&str]) -> (Vec<DeviceRef>, B64) {
    let a1 = w.add_device(ALICE, "a1");
    w.engine(&a1).vault_create().unwrap();
    let st = w.engine(&a1).approve_vault_key().unwrap();
    w.resolver.publish(st);
    let gid = w.create_group(&a1, GroupKind::Personal, None, None);
    let mut all = vec![a1];
    for name in more {
        let d = w.add_device(ALICE, name);
        w.external_join(&d, &gid, CommitKind::ExternalJoin);
        w.pump();
        all.push(d);
    }
    let id = w.engine(&all[0]).vault_id().unwrap();
    for d in &all {
        assert_eq!(w.engine(d).vault_id().unwrap(), id);
    }
    (all, gid)
}

/// What `by` sends for the loss of `lost`, noted before it goes out.
fn report(w: &mut World, by: &DeviceRef, lost: &DeviceRef) -> (Vec<Revocation>, ApprovalStatement) {
    let statements = known(w);
    let e = w.engine(by);
    let new = e.prepare_vault().unwrap();
    let what = Revoke {
        sessions: BTreeSet::from([lost.session_id.clone()]),
        lost: Some(BTreeSet::new()),
        replace_backup: true,
        ..Revoke::default()
    };
    let signed = e.revoke(&statements, &what).unwrap();
    e.note_signed(&signed).unwrap();
    (signed, new)
}

fn store(w: &World, (signed, new): (Vec<Revocation>, ApprovalStatement)) {
    for r in signed {
        w.resolver.publish_revocation(r);
    }
    w.resolver.publish(new);
}

#[test]
fn a_new_key_takes_the_place_of_the_old_one_wherever_the_app_stops() {
    let mut w = World::new();
    let (all, gid) = with_vault(&mut w, &["a2", "a3"]);
    let (a1, a2, a3) = (&all[0], &all[1], &all[2]);
    let old = w.engine(a1).vault_id().unwrap().unwrap();
    let request = report(&mut w, a1, a2);
    // It went out and nobody knows yet: the key is kept, and the old one still counts.
    restart(&mut w, a1);
    assert!(!settle(&mut w, a1));
    assert_eq!(w.engine(a1).vault_id().unwrap(), Some(old.clone()));
    // It was stored; the answer was lost, and the app stopped again.
    store(&w, request.clone());
    restart(&mut w, a1);
    assert!(settle(&mut w, a1));
    let new = w.engine(a1).vault_id().unwrap().unwrap();
    assert_ne!(new, old);
    assert_eq!(
        w.engine(a1).vault_approver().unwrap(),
        Some(request.1.subject().unwrap().fingerprint())
    );
    assert!(!w.engine(a1).vault_made().unwrap());
    let olds = |w: &mut World, d: &DeviceRef| w.engine(d).old_vaults().unwrap();
    assert_eq!(olds(&mut w, a1), [(old.clone(), OldVaultRead::Unread)]);
    // The others are owed it, also after a restart, but not while the lost device is there.
    restart(&mut w, a1);
    let resolver = w.resolver.clone();
    assert_eq!(w.engine(a1).owed_vault_key(&resolver).unwrap(), []);
    assert!(w.engine(a1).record(&gid).unwrap().owed_vault_key);
    w.reconcile(&gid, a1, &[], std::slice::from_ref(a2), false)
        .unwrap();
    w.pump();
    assert!(!w.engine(a1).record(&gid).unwrap().owed_vault_key, "sent");
    // a3 hears of the key before it has the statements: it waits for them.
    assert_eq!(w.engine(a3).vault_id().unwrap(), Some(old.clone()));
    restart(&mut w, a3);
    assert!(settle(&mut w, a3));
    assert_eq!(w.engine(a3).vault_id().unwrap(), Some(new));
    assert_eq!(olds(&mut w, a3), [(old, OldVaultRead::Unread)]);
    assert!(!settle(&mut w, a3) && !settle(&mut w, a1), "nothing more");
}

#[test]
fn a_refused_key_is_dropped_and_the_old_one_stays() {
    let mut w = World::new();
    let (all, _) = with_vault(&mut w, &["a2"]);
    let (a1, a2) = (&all[0], &all[1]);
    let old = w.engine(a1).vault_id().unwrap();
    let (signed, new) = report(&mut w, a1, a2);
    // The same key for a request that is made again.
    let again = w.engine(a1).prepare_vault().unwrap();
    assert_eq!(again.subject_key, new.subject_key);
    w.engine(a1).forget_signed(&signed).unwrap();
    settle(&mut w, a1);
    assert_eq!(w.engine(a1).vault_id().unwrap(), old);
    let other = w.engine(a1).prepare_vault().unwrap();
    assert_ne!(other.subject_key, new.subject_key, "that one is gone");
    w.engine(a1).vault_records_to_upload().unwrap();
}

#[test]
fn a_revoked_key_seals_nothing_and_is_given_to_nobody() {
    let mut w = World::new();
    let (all, gid) = with_vault(&mut w, &["a2", "a3"]);
    let (a1, a2, a3) = (&all[0], &all[1], &all[2]);
    let id = w.engine(a3).vault_id().unwrap().unwrap();
    let share = {
        let v = w.engine(a3).vault_state().unwrap().unwrap();
        VaultKeyShare {
            vault_id: v.vault_id,
            key: v.key,
        }
    };
    let request = report(&mut w, a1, a2);
    store(&w, request);
    // a3 knows of the revocation and has not put its keys in order yet.
    let statements = known(&w);
    let e = w.engine(a3);
    e.own_approval(&statements).unwrap();
    assert_eq!(e.vault_id().unwrap(), Some(id));
    let refused = |r: Result<(), E2eeError>| matches!(r, Err(E2eeError::VaultUnavailable));
    assert!(refused(e.vault_records_to_upload().map(drop)));
    assert!(refused(e.vault_prf_wrapper(b"c", "r", &[1; 32]).map(drop)));
    assert!(refused(e.approve_vault_key().map(drop)));
    assert!(!e.vault_key_unregistered(&statements).unwrap());
    w.reconcile(&gid, a1, &[], std::slice::from_ref(a2), false)
        .unwrap();
    w.pump();
    let e = w.engine(a3);
    let mut group = e.active_group(&gid).unwrap();
    let sync = e
        .device_sync_messages(&mut group, std::slice::from_ref(a1))
        .unwrap();
    // The receiver has none, as a new device has: it gets none with it.
    settle(&mut w, a1);
    w.engine(a1).vault_forget().unwrap();
    w.route_app(a3, &sync[0]);
    let Some(Ev::App(msg)) = w.dev(a1).inbox.pop_back() else {
        panic!("no message")
    };
    let resolver = w.resolver.clone();
    let got = w.engine(a1).process_app_message(&msg, &resolver).unwrap();
    assert!(matches!(
        got,
        AppMessageOutcome::DeviceSync {
            vault_key: false,
            ..
        }
    ));
    // Nor from an older client that sends it.
    let body = AppBody::DeviceSync {
        part: 0,
        last: true,
        vault: Some(share.clone()),
        keys: Vec::new(),
        request_key: None,
    };
    let e = w.engine(a3);
    let mut group = e.active_group(&gid).unwrap();
    let to = vec![a1.clone()];
    let message = e.app_message(&mut group, &body, to, None, None).unwrap();
    w.route_app(a3, &message);
    let Some(Ev::App(msg)) = w.dev(a1).inbox.pop_back() else {
        panic!("no message")
    };
    w.engine(a1).process_app_message(&msg, &resolver).unwrap();
    assert_eq!(w.engine(a1).vault_id().unwrap(), None);
    // Nor as an offer.
    assert!(!w.engine(a1).take_offer(&share).unwrap());
}

#[test]
fn an_offer_nobody_approved_is_not_taken() {
    let mut w = World::new();
    let (all, _) = with_vault(&mut w, &["a2"]);
    let a2 = &all[1];
    let id = w.engine(a2).vault_id().unwrap();
    for n in 0..9u8 {
        let offer = VaultKeyShare {
            vault_id: format!("01HZZZZZZZZZZZZZZZZZZZZZZ{n}"),
            key: B64(vec![n; 32]),
        };
        assert!(w.engine(a2).take_offer(&offer).unwrap());
    }
    assert!(!settle(&mut w, a2));
    assert_eq!(w.engine(a2).vault_id().unwrap(), id);
    let kept = w.engine(a2).storage().scan("vault-offered/").unwrap();
    assert_eq!(kept.len(), 4);
}

/// What the old vault had goes into the new one, though a device only has it from the old one.
#[test]
fn keys_of_an_old_vault_are_sealed_again_for_the_new_one() {
    let mut w = World::new();
    let (all, _) = with_vault(&mut w, &["a2"]);
    let (a1, a2) = (&all[0], &all[1]);
    let entry = |n: u8| HistoryKeyEntry {
        group_id: B64(vec![n]),
        epoch: 1,
        channel_id: Some("01JE7R5C0000000000000000GN".to_owned()),
        key: B64(vec![n; 32]),
        source: KeySource::Derived,
        added_at: 1,
        home: None,
    };
    let (old, vk) = w.engine(a1).vault_key32().unwrap();
    let wrapper = w.engine(a1).vault_prf_wrapper(b"c", "r", &[1; 32]).unwrap();
    let seal = |id: &str, n: u8| vault::seal_record(&old, id, &vk, [n; 24], &[entry(n)]).unwrap();
    let records = [seal("r1", 1), seal("r2", 2)];
    let request = report(&mut w, a1, a2);
    store(&w, request);
    assert!(settle(&mut w, a1));
    let none = w.engine(a1).vault_import_records(&records).unwrap();
    assert_eq!((none.keys, none.skipped), (0, 2), "the new key opens none");
    let done = w.engine(a1).old_vault_import(&old, &records).unwrap();
    assert_eq!((done.keys, done.skipped), (2, 0));
    let sealed = |w: &mut World, d: &DeviceRef| -> BTreeSet<Vec<u8>> {
        let e = w.engine(d);
        let batch = e.vault_records_to_upload().unwrap();
        let (id, vk) = e.vault_key32().unwrap();
        assert_eq!(batch.vault_id, id);
        (batch.records.iter())
            .flat_map(|r| vault::open_record(&id, &vk, r).unwrap())
            .map(|k| k.key.0)
            .collect()
    };
    let got = sealed(&mut w, a1);
    assert!(got.contains(&vec![1; 32]) && got.contains(&vec![2; 32]));
    w.engine(a1)
        .note_old_vault_read(&old, OldVaultRead::Read)
        .unwrap();
    restart(&mut w, a1);
    assert_eq!(
        w.engine(a1).old_vaults().unwrap(),
        [(old.clone(), OldVaultRead::Read)]
    );
    assert_eq!(sealed(&mut w, a1), got, "until they are uploaded");

    // The old code opens the old vault on a device that started fresh, and nothing else.
    w.clock.advance(1000);
    let fresh = w.add_unapproved_device(ALICE, "a9");
    let statements = known(&w);
    let root = w
        .engine(&fresh)
        .approval_root("reset", &statements)
        .unwrap();
    w.resolver.publish(root);
    let info = VaultInfo {
        vault_id: old.clone(),
        wrappers: vec![wrapper],
        record_count: 2,
    };
    let e = w.engine(&fresh);
    assert!(e.old_vault_unlock_prf(&info, b"c", &[2; 32]).is_err());
    assert_eq!(e.old_vaults().unwrap(), []);
    e.old_vault_unlock_prf(&info, b"c", &[1; 32]).unwrap();
    assert_eq!(e.vault_id().unwrap(), None);
    assert_eq!(e.vault_approver().unwrap(), None);
    assert_eq!(e.old_vault_import(&old, &records).unwrap().keys, 2);
    assert!(
        e.vault_unlock_prf(&info, b"c", &[1; 32]).is_err(),
        "never in use again"
    );
    e.vault_create().unwrap();
    let got = sealed(&mut w, &fresh);
    assert!(got.contains(&vec![1; 32]) && got.contains(&vec![2; 32]));
}

/// An old vault is only finished when the new one has everything: also a key that is in doubt and
/// one that does not fit count as missing.
#[test]
fn a_key_that_is_not_uploaded_is_missing_in_the_new_vault() {
    let mut w = World::new();
    let (all, _) = with_vault(&mut w, &["a2"]);
    let (a1, a2) = (&all[0], &all[1]);
    let entry = |n: u8, len: usize| HistoryKeyEntry {
        group_id: B64(vec![n]),
        epoch: 1,
        channel_id: Some("01JE7R5C0000000000000000GN".to_owned()),
        key: B64(vec![n; len]),
        source: KeySource::Derived,
        added_at: 1,
        home: None,
    };
    let (old, vk) = w.engine(a1).vault_key32().unwrap();
    let entries = [entry(1, 32), entry(2, 31)];
    let record = vault::seal_record(&old, "r1", &vk, [1; 24], &entries).unwrap();
    let request = report(&mut w, a1, a2);
    store(&w, request);
    settle(&mut w, a1);
    let done = w.engine(a1).old_vault_import(&old, &[record]).unwrap();
    assert_eq!((done.keys, done.skipped), (1, 1), "a key that is none");

    let upload = |w: &mut World| {
        let batch = w.engine(a1).vault_records_to_upload().unwrap();
        w.engine(a1).vault_mark_uploaded(&batch).unwrap();
    };
    assert!(!w.engine(a1).vault_has_all().unwrap());
    upload(&mut w);
    assert!(w.engine(a1).vault_has_all().unwrap());
    let (at, held) = (w.engine(a1).trusted_keys().unwrap().into_iter())
        .find(|(_, s)| s.entry.key.0 == [1; 32])
        .unwrap();
    let mut held = serde_json::to_value(&held).unwrap();
    held["suspect"] = true.into();
    held["in_vault"] = false.into();
    let raw = serde_json::to_vec(&held).unwrap();
    w.engine(a1).storage().put(&at, &raw).unwrap();
    upload(&mut w);
    assert!(!w.engine(a1).vault_has_all().unwrap());
}

/// Who reports the same loss a moment later does not replace the new key again, but a device that
/// was there after it may know it.
#[test]
fn only_devices_that_may_know_the_new_key_make_it_replaced_again() {
    let mut w = World::new();
    let (all, _) = with_vault(&mut w, &["a2", "a3"]);
    let (a1, a2, a3) = (&all[0], &all[1], &all[2]);
    let of = |d: &DeviceRef| BTreeSet::from([d.session_id.clone()]);
    let knows = |w: &mut World, d: &DeviceRef| {
        let statements = known(w);
        w.engine(a1).may_know_backup(&statements, &of(d)).unwrap()
    };
    assert!(knows(&mut w, a2) && knows(&mut w, a3), "the first key");
    let request = report(&mut w, a1, a2);
    store(&w, request);
    settle(&mut w, a1);
    assert!(!knows(&mut w, a2));
    assert!(knows(&mut w, a3));
    // Signed out in peace, later: it had the new key.
    w.clock.advance(60_000);
    let statements = known(&w);
    let what = Revoke {
        sessions: of(a3),
        ..Revoke::default()
    };
    for r in w.engine(a1).revoke(&statements, &what).unwrap() {
        w.resolver.publish_revocation(r);
    }
    assert!(knows(&mut w, a3));
    assert!(!knows(&mut w, a2));
}

/// S2: a clock that is ahead, or a hurry, does not hide that a device had the new key.
#[test]
fn what_was_signed_out_after_the_new_key_may_know_it_whatever_the_clocks_say() {
    let of = |d: &DeviceRef| BTreeSet::from([d.session_id.clone()]);
    // How far the clock of the device that replaces the key is ahead, and who signs out then.
    for (ahead, by) in [(600_000, 1), (0, 1), (0, 0)] {
        let mut w = World::new();
        let (all, _) = with_vault(&mut w, &["a2", "a3", "a4"]);
        let (a1, a3, a4) = (&all[0], &all[2], &all[3]);
        w.clock.advance(ahead);
        let request = report(&mut w, a1, a4);
        store(&w, request);
        settle(&mut w, a1);
        w.clock.back(ahead);
        w.clock.advance(1000);
        let statements = known(&w);
        let what = Revoke {
            sessions: of(a3),
            ..Revoke::default()
        };
        for r in w.engine(&all[by]).revoke(&statements, &what).unwrap() {
            w.resolver.publish_revocation(r);
        }
        let statements = known(&w);
        let mut knows =
            |d: &DeviceRef| (w.engine(a1).may_know_backup(&statements, &of(d))).unwrap();
        assert!(knows(a3), "{ahead} {by}");
        assert!(!knows(a4), "{ahead} {by}");
    }
}
