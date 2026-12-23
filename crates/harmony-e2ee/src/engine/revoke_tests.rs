// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! A device of alice takes away the key of another, or its own (§4.2.7), and tells the groups.

#![allow(clippy::similar_names)]

use std::collections::BTreeSet;

use super::hostile_tests::common::World;
use super::hostile_tests::*;
use super::*;
use crate::approval::MAX_REVOKED;

fn sessions(of: &[&DeviceRef]) -> BTreeSet<String> {
    of.iter().map(|d| d.session_id.clone()).collect()
}

fn known(w: &World) -> Statements {
    w.resolver.statements(ALICE)
}

/// `by` revokes, and the server takes it.
fn revoke(w: &mut World, by: &DeviceRef, what: &Revoke) -> Vec<Revocation> {
    let statements = known(w);
    let out = w.engine(by).revoke(&statements, what).unwrap();
    for r in &out {
        w.resolver.publish_revocation(r.clone());
    }
    out
}

fn sign_out(of: &[&DeviceRef]) -> Revoke {
    Revoke {
        sessions: sessions(of),
        ..Revoke::default()
    }
}

fn fingerprint(w: &mut World, d: &DeviceRef) -> [u8; 32] {
    w.engine(d).identity_key().fingerprint()
}

/// Which of them are approved for somebody who sees the list for the first time.
fn approved(w: &World, of: &[&DeviceRef]) -> Vec<bool> {
    let set = ApprovalSet::evaluate(ALICE, &known(w), &View::at(w.clock.ms())).unwrap();
    of.iter().map(|d| set.has_session(&d.session_id)).collect()
}

/// a1 is the root and approved a2, a2 approved a3, a3 approved a4.
fn row(w: &mut World) -> [DeviceRef; 4] {
    let a1 = w.add_device(ALICE, "a1");
    let a2 = w.add_device(ALICE, "a2");
    let a3 = w.add_unapproved_device(ALICE, "a3");
    approve(w, &a2, &a3);
    let a4 = w.add_unapproved_device(ALICE, "a4");
    approve(w, &a3, &a4);
    [a1, a2, a3, a4]
}

#[test]
fn signing_a_device_out_keeps_whom_it_approved() {
    let mut w = World::new();
    let [a1, a2, a3, a4] = row(&mut w);
    // Also if it was the one that approved the device that signs it out.
    let r = revoke(&mut w, &a3, &sign_out(&[&a2]));
    assert_eq!((r.len(), r[0].reason.as_str()), (1, "signed_out"));
    assert_eq!(
        approved(&w, &[&a1, &a2, &a3, &a4]),
        [true, false, true, true]
    );
    // The root too, and a device by itself.
    revoke(&mut w, &a4, &sign_out(&[&a1]));
    revoke(&mut w, &a3, &sign_out(&[&a3]));
    assert_eq!(
        approved(&w, &[&a1, &a2, &a3, &a4]),
        [false, false, false, true]
    );
}

#[test]
fn a_revocation_keeps_those_the_revoked_device_had_made() {
    let mut w = World::new();
    let [a1, a2, a3, a4] = row(&mut w);
    revoke(&mut w, &a2, &sign_out(&[&a4]));
    revoke(&mut w, &a1, &sign_out(&[&a2]));
    assert_eq!(
        approved(&w, &[&a1, &a2, &a3, &a4]),
        [true, false, true, false]
    );
}

#[test]
fn a_device_without_approval_takes_nothing_away() {
    let mut w = World::new();
    let [_, a2, ..] = row(&mut w);
    let stranger = w.add_unapproved_device(ALICE, "ax");
    let statements = known(&w);
    let r = w.engine(&stranger).revoke(&statements, &sign_out(&[&a2]));
    assert!(matches!(r, Err(E2eeError::NotApproved(_))), "{r:?}");
    // And there is nothing to take from it.
    let r = w.engine(&a2).revoke(&statements, &sign_out(&[&stranger]));
    assert_eq!(r.unwrap(), []);
}

#[test]
fn whom_a_lost_device_let_in_is_listed_and_goes_if_nobody_wants_it() {
    let mut w = World::new();
    let [a1, a2, a3, a4] = row(&mut w);
    let statements = known(&w);
    let list = w
        .engine(&a1)
        .approved_through(&statements, &sessions(&[&a2]));
    let list = list.unwrap();
    let found: Vec<_> = list.iter().map(|d| d.session_id.as_str()).collect();
    assert_eq!(found, ["a3", "a4"]);
    assert!(
        list.iter()
            .all(|d| d.approved_at > 0 && !d.current && !d.by_backup)
    );
    let lost = Revoke {
        sessions: sessions(&[&a2]),
        lost: Some(sessions(&[&a4])),
        ..Revoke::default()
    };
    let r = revoke(&mut w, &a1, &lost);
    assert_eq!((r.len(), r[0].reason.as_str()), (1, "lost"));
    // a4 stays although a3, which approved it, goes.
    assert_eq!(
        approved(&w, &[&a1, &a2, &a3, &a4]),
        [true, false, false, true]
    );
}

#[test]
fn the_device_that_reports_the_loss_stays_whoever_approved_it() {
    let mut w = World::new();
    let [a1, a2, a3, a4] = row(&mut w);
    let statements = known(&w);
    let list = w
        .engine(&a4)
        .approved_through(&statements, &sessions(&[&a2]));
    let current: Vec<_> = list.unwrap().iter().map(|d| d.current).collect();
    assert_eq!(current, [false, true]);
    let lost = Revoke {
        sessions: sessions(&[&a2]),
        lost: Some(BTreeSet::new()),
        ..Revoke::default()
    };
    revoke(&mut w, &a4, &lost);
    assert_eq!(
        approved(&w, &[&a1, &a2, &a3, &a4]),
        [true, false, false, true]
    );
}

/// The lost device knows the backup key, so whom that approved is asked about too. A second
/// vault key it registered is no backup of alice's.
#[test]
fn what_a_lost_device_did_with_backup_keys_is_looked_at() {
    let mut w = World::new();
    let [a1, a2, ..] = row(&mut w);
    for d in [&a1, &a2] {
        w.engine(d).vault_create().unwrap();
    }
    let st = w.engine(&a1).approve_vault_key().unwrap();
    w.resolver.publish(st);
    let strange = w.engine(&a2).approve_vault_key().unwrap();
    w.resolver.publish(strange.clone());
    let by_vault = |w: &mut World, d: &DeviceRef, with: &DeviceRef| {
        let (_, vk) = w.engine(with).vault_key32().unwrap();
        let subject = w.engine(d).identity_key();
        let (via, at) = ("recovery", w.clock.ms());
        let kind = ApprovalKind::Device;
        let key = vault_approver_key(&vk);
        let session = Some(d.session_id.as_str());
        let st = ApprovalStatement::sign(&key, ALICE, kind, session, &subject, via, at).unwrap();
        w.resolver.publish(st);
    };
    let phone = w.add_unapproved_device(ALICE, "phone");
    by_vault(&mut w, &phone, &a1);
    let thief = w.add_unapproved_device(ALICE, "thief");
    by_vault(&mut w, &thief, &a2);
    let statements = known(&w);
    let list = w
        .engine(&a1)
        .approved_through(&statements, &sessions(&[&a2]));
    let list: BTreeSet<_> = (list.unwrap().into_iter())
        .map(|d| (d.session_id, d.by_backup))
        .collect();
    let has = |s: &str, by_backup| list.contains(&(s.to_owned(), by_backup));
    assert!(
        has("phone", true) && has("thief", true) && has("a3", false),
        "{list:?}"
    );
    let lost = Revoke {
        sessions: sessions(&[&a2]),
        lost: Some(sessions(&[&phone])),
        ..Revoke::default()
    };
    // Unless this device cannot tell whether it holds the current backup key.
    let names_backup = |w: &mut World, what: &Revoke| {
        let key = strange.subject().unwrap().fingerprint();
        let signed = w.engine(&a1).revoke(&statements, what).unwrap();
        (signed.iter().flat_map(|r| &r.revoked)).any(|k| k.as_slice() == key)
    };
    let careful = Revoke {
        leave_backup: true,
        ..lost.clone()
    };
    assert!(names_backup(&mut w, &lost) && !names_backup(&mut w, &careful));
    revoke(&mut w, &a1, &lost);
    assert_eq!(
        approved(&w, &[&a1, &a2, &phone, &thief]),
        [true, false, true, false]
    );
    let set = ApprovalSet::evaluate(ALICE, &known(&w), &View::at(w.clock.ms())).unwrap();
    assert!(!set.is_approver(&strange.subject().unwrap().fingerprint()));
    let own = w.engine(&a1).vault_approver().unwrap().unwrap();
    assert!(set.is_approver(&own));
}

/// The old backup key goes with the lost device; whom it had approved stays if alice says so.
#[test]
fn a_replaced_backup_key_is_revoked_in_the_same_statement() {
    let mut w = World::new();
    let [a1, a2, a3, a4] = row(&mut w);
    w.engine(&a1).vault_create().unwrap();
    let st = w.engine(&a1).approve_vault_key().unwrap();
    w.resolver.publish(st);
    let old = w.engine(&a1).vault_approver().unwrap().unwrap();
    let new = w.engine(&a1).prepare_vault().unwrap();
    w.resolver.publish(new.clone());
    let lost = Revoke {
        sessions: sessions(&[&a2]),
        lost: Some(sessions(&[&a3, &a4])),
        replace_backup: true,
        ..Revoke::default()
    };
    let r = revoke(&mut w, &a1, &lost);
    assert!(r.len() == 1 && r[0].revokes(&old));
    let set = ApprovalSet::evaluate(ALICE, &known(&w), &View::at(w.clock.ms())).unwrap();
    assert!(!set.is_approver(&old));
    assert!(set.is_approver(&new.subject().unwrap().fingerprint()));
}

#[test]
fn keys_of_ended_sessions_go_along_but_no_key_with_a_session_left() {
    let mut w = World::new();
    let [a1, a2, a3, a4] = row(&mut w);
    // a4's key is approved for another session as well, which goes on.
    let key = w.engine(&a4).identity_key();
    let st = w
        .engine(&a1)
        .approve_device("other", &key, "prompt")
        .unwrap();
    w.resolver.publish(st);
    let mut what = sign_out(&[&a2]);
    what.ended = sessions(&[&a1, &a3, &a4]);
    // Not the own key either, whoever says that its session is over.
    let r = revoke(&mut w, &a1, &what);
    assert_eq!(r[0].revoked.len(), 2);
    assert_eq!(
        approved(&w, &[&a1, &a2, &a3, &a4]),
        [true, false, false, true]
    );
    // Ended sessions alone are no reason to sign something.
    let statements = known(&w);
    what = sign_out(&[]);
    what.ended = sessions(&[&a4]);
    assert_eq!(w.engine(&a1).revoke(&statements, &what).unwrap(), []);
}

#[test]
fn more_devices_than_fit_take_several_statements() {
    let mut w = World::new();
    let a1 = w.add_device(ALICE, "a1");
    let mut others = Vec::new();
    for i in 0..=MAX_REVOKED {
        others.push(w.add_device(ALICE, &format!("b{i}")));
    }
    let others: Vec<&DeviceRef> = others.iter().collect();
    let r = revoke(&mut w, &a1, &sign_out(&others));
    assert_eq!(r.len(), 2);
    assert!(approved(&w, &others).iter().all(|a| !a));
    assert_eq!(approved(&w, &[&a1]), [true]);
}

/// M1: a device signs out another again and again, and every statement still fits.
#[test]
fn a_device_names_the_keys_it_revoked_before_again() {
    let mut w = World::new();
    let [a1, a2, a3, _] = row(&mut w);
    let set = |w: &World| ApprovalSet::evaluate(ALICE, &known(w), &View::at(w.clock.ms())).unwrap();
    // What another one revoked is no business of a1.
    let x = w.add_device(ALICE, "ax");
    revoke(&mut w, &a2, &sign_out(&[&x]));
    // a3 is signed out, and whom it approved stays, however often a1 says it.
    revoke(&mut w, &a1, &sign_out(&[&a3]));
    for n in 0..MAX_REVOKED {
        let d = w.add_device(ALICE, &format!("d{n}"));
        w.clock.advance(1000);
        let r = revoke(&mut w, &a1, &sign_out(&[&d]));
        assert_eq!(r.len(), 1);
        let more = n + 2 > MAX_REVOKED;
        assert_eq!(r[0].revoked.len(), if more { 1 } else { n + 2 });
        assert_eq!(set(&w).in_force().len(), 2 + usize::from(more), "{n}");
        assert_eq!(
            set(&w).sessions(),
            BTreeSet::from(["a1", "a2", "a4"].map(str::to_owned))
        );
    }
    // Who was signed out long ago still sees when and why.
    let statements = known(&w);
    let first = (statements.revocations.iter()).find(|r| r.revokes(&fingerprint(&mut w, &a3)));
    let here = w.engine(&a3).revoked_here(&statements).unwrap().unwrap();
    assert_eq!(here.at, first.unwrap().issued_at);
    // A device that signs itself out does the same.
    revoke(&mut w, &a1, &sign_out(&[&a1]));
    assert_eq!(set(&w).in_force().len(), 3);
    assert_eq!(
        set(&w).sessions(),
        BTreeSet::from(["a2", "a4"].map(str::to_owned))
    );
}

/// P3: the thief with a2 says once more what a2 said, dated a day ahead. When a2 is taken away,
/// its own word stays for those whose clock is a little behind.
#[test]
fn a_revocation_keeps_the_earlier_one_of_a_thief_dated_ahead() {
    let mut w = World::new();
    let [a1, a2, a3, _] = row(&mut w);
    let earlier = revoke(&mut w, &a2, &sign_out(&[&a3])).remove(0);
    let now = w.clock.ms();
    let root: [u8; 32] = earlier.root.as_slice().try_into().unwrap();
    let mut named: Vec<[u8; 32]> = (earlier.revoked.iter())
        .map(|k| k.as_slice().try_into().unwrap())
        .collect();
    named.push([1; 32]);
    let keep: Vec<[u8; 32]> = (earlier.keep.iter())
        .map(|k| k.as_slice().try_into().unwrap())
        .collect();
    let key = &w.identities[&a2].0;
    let ahead = now + crate::approval::MAX_AHEAD_MS;
    let thief = Revocation::sign(key, ALICE, &root, &named, &keep, "lost", ahead).unwrap();
    w.resolver.publish_revocation(thief);
    let signed = revoke(&mut w, &a1, &sign_out(&[&a2]));
    assert!(
        signed[0]
            .keep
            .contains(&B64(earlier.hash().unwrap().to_vec()))
    );
    let gone = fingerprint(&mut w, &a3);
    for at in [now, now - 1] {
        let set = ApprovalSet::evaluate(ALICE, &known(&w), &View::at(at)).unwrap();
        assert!(!set.is_approver(&gone) && !set.has_disputes(), "{at}");
    }
}

#[test]
fn a_revoked_device_learns_who_did_it() {
    let mut w = World::new();
    let [a1, a2, a3, _] = row(&mut w);
    let statements = known(&w);
    assert_eq!(w.engine(&a3).revoked_here(&statements).unwrap(), None);
    let r = revoke(&mut w, &a2, &sign_out(&[&a3]));
    let statements = known(&w);
    let by = w.engine(&a3).revoked_here(&statements).unwrap().unwrap();
    assert_eq!(by.by_session.as_deref(), Some("a2"));
    assert_eq!((by.at, by.reason.as_str()), (r[0].issued_at, "signed_out"));
    assert_eq!(w.engine(&a1).revoked_here(&statements).unwrap(), None);
}

#[test]
fn a_root_cannot_start_fresh_with_the_same_key() {
    let mut w = World::new();
    let [a1, ..] = row(&mut w);
    let statements = known(&w);
    let r = w.engine(&a1).approval_root("reset", &statements);
    assert!(matches!(r, Err(E2eeError::RootAlready)), "{r:?}");
}

/// a2 is revoked by a1 and still in the group, so a1 holds it.
fn held_by_a2(w: &mut World) -> (DeviceRef, DeviceRef, DeviceRef, B64, Revocation) {
    let (a1, a2, b, one, two) = two_groups(w);
    w.engine(&a1).forget_group(&two).unwrap();
    let r = revoke(w, &a1, &sign_out(&[&a2])).remove(0);
    look(w, &a1, &one).unwrap_err();
    assert_eq!(held(w, &a1, &one), Some(a2.clone()));
    (a1, a2, b, one, r)
}

fn look(w: &mut World, d: &DeviceRef, gid: &B64) -> Result<(), E2eeError> {
    let resolver = w.resolver.clone();
    w.engine(d).look_again_for_tests(ALICE).unwrap();
    w.engine(d).settle_group(gid, &resolver).map(drop)
}

#[test]
fn a_held_group_is_told_of_a_revocation_and_of_nothing_else() {
    let mut w = World::new();
    let (a1, a2, b, one, r) = held_by_a2(&mut w);
    let host = w.engine(&a1).record(&one).unwrap().ext.host;
    let statements = known(&w);
    w.engine(&a1).owe_revocation(&statements, &r).unwrap();
    let owed = w.engine(&a1).owed_revocations(&host).unwrap();
    assert_eq!(owed.len(), 1);
    assert_eq!(
        w.engine(&a1).owed_revocations("elsewhere.example").unwrap(),
        []
    );
    let m = w.engine(&a1).revocation_message(&owed[0]).unwrap().unwrap();
    // The revoked device is not told.
    assert_eq!(m.recipients, std::slice::from_ref(&b));

    // Everything else that goes to a group is refused, also right after that.
    let refused = |r: Result<(), E2eeError>| matches!(r, Err(E2eeError::NotApproved(_)));
    let engine = w.engine(&a1);
    for body in [
        AppBody::HistoryShare {
            request_id: "r".into(),
            keys: Vec::new(),
        },
        AppBody::DeviceSync {
            part: 0,
            last: true,
            vault: None,
            keys: Vec::new(),
            request_key: None,
        },
        AppBody::RequestKey {
            request_key: RequestKeyShare {
                key_id: "k".into(),
                public: B64::default(),
                private: B64::default(),
            },
        },
        AppBody::Unknown,
    ] {
        let mut group = engine.active_group(&one).unwrap();
        let to = vec![b.clone()];
        let r = engine.app_message(&mut group, &body, to, None, None);
        assert!(refused(r.map(drop)));
    }
    assert!(refused(say(&mut w, &a1, &one).map(drop)));

    // Bob takes it, and doubts nothing: his server's list has it already.
    let resolver = w.resolver.clone();
    let msg = AppMessage {
        id: "1".into(),
        group_id: one.clone(),
        epoch: m.epoch,
        sender: a1.clone(),
        message: m.message,
    };
    let got = w.engine(&b).process_app_message(&msg, &resolver).unwrap();
    assert!(matches!(
        got,
        AppMessageOutcome::Revocation { doubted: false, .. }
    ));
    let _ = w.engine(&b).settle_group(&one, &resolver);
    assert_eq!(held(&mut w, &b, &one), Some(a2));
}

#[test]
fn a_revocation_is_owed_until_every_member_was_told() {
    let mut w = World::new();
    let (a1, _, b, one, r) = held_by_a2(&mut w);
    let host = w.engine(&a1).record(&one).unwrap().ext.host;
    let statements = known(&w);
    w.engine(&a1).owe_revocation(&statements, &r).unwrap();
    w.engine(&a1).owe_revocation(&statements, &r).unwrap();
    // Posting it failed, and the client was started again.
    let owed = w.engine(&a1).owed_revocations(&host).unwrap();
    assert!(
        w.engine(&a1)
            .revocation_message(&owed[0])
            .unwrap()
            .is_some()
    );
    restart(&mut w, &a1);
    assert_eq!(w.engine(&a1).owed_revocations(&host).unwrap(), owed);
    w.engine(&a1)
        .revocation_sent(&owed[0], std::slice::from_ref(&b))
        .unwrap();
    // Nobody is left: the group is not told twice.
    assert_eq!(w.engine(&a1).revocation_message(&owed[0]).unwrap(), None);
    assert_eq!(w.engine(&a1).owed_revocations(&host).unwrap(), []);
}

#[test]
fn a_revocation_the_server_does_not_have_is_told_nobody() {
    let mut w = World::new();
    let (a1, a2, _, one, _) = two_groups(&mut w);
    let host = w.engine(&a1).record(&one).unwrap().ext.host;
    let statements = known(&w);
    let r = w
        .engine(&a1)
        .revoke(&statements, &sign_out(&[&a2]))
        .unwrap()
        .remove(0);
    w.engine(&a1).owe_revocation(&statements, &r).unwrap_err();
    assert_eq!(w.engine(&a1).owed_revocations(&host).unwrap(), []);
}

#[test]
fn a_commit_that_removes_a_device_says_which() {
    let mut w = World::new();
    let (a1, a2, b, one, _) = two_groups(&mut w);
    for d in [&a1, &b] {
        assert_eq!(w.engine(d).take_removed_devices(), []);
    }
    w.reconcile(&one, &a1, &[], std::slice::from_ref(&a2), false);
    w.pump();
    // For whoever made it, and the others.
    for d in [&a1, &b] {
        assert_eq!(
            w.engine(d).take_removed_devices(),
            std::slice::from_ref(&a2)
        );
        assert_eq!(w.engine(d).take_removed_devices(), []);
    }
}

#[test]
fn who_has_no_device_left_in_any_group_shares_none() {
    let mut w = World::new();
    let (a1, a2, b, one, two) = two_groups(&mut w);
    let shares = |w: &mut World| w.engine(&b).shares_a_group(ALICE).unwrap();
    assert!(shares(&mut w));
    for gid in [&one, &two] {
        assert!(shares(&mut w));
        w.reconcile(gid, &b, &[], &[a1.clone(), a2.clone()], false);
        w.pump();
    }
    assert!(!shares(&mut w));
}

#[test]
fn a_device_is_at_another_host_while_it_has_a_leaf_there() {
    let mut w = World::new();
    let (a1, a2, b, one, two) = two_groups(&mut w);
    let host = w.engine(&b).record(&one).unwrap().ext.host;
    let there = |w: &mut World, d: &DeviceRef, host: &str| {
        w.engine(&b).is_at_another_host(d, host).unwrap()
    };
    assert!(!there(&mut w, &a2, &host));
    assert!(there(&mut w, &a2, "other.example"));
    for gid in [&one, &two] {
        assert!(there(&mut w, &a2, "other.example"));
        w.reconcile(gid, &a1, &[], std::slice::from_ref(&a2), false);
        w.pump();
    }
    assert!(!there(&mut w, &a2, "other.example"));
    assert!(there(&mut w, &a1, "other.example"));
}

/// What bob's client asked for after such a commit stays, whatever the server says later.
#[test]
fn what_was_asked_for_after_a_removal_is_pinned() {
    let mut w = World::new();
    let (a1, a2, b, one, _) = two_groups(&mut w);
    revoke(&mut w, &a1, &sign_out(&[&a2]));
    let statements = known(&w);
    w.engine(&b).note_statements(ALICE, &statements).unwrap();
    drop_revocations(&w);
    look(&mut w, &b, &one).unwrap_err();
    assert_eq!(held(&mut w, &b, &one), Some(a2));
    // Of somebody nobody has seen nothing is noted.
    let stranger = w.add_device(BOB, "b2");
    w.engine(&stranger)
        .note_statements(ALICE, &statements)
        .unwrap();
    assert!(w.engine(&stranger).pin_of(ALICE).unwrap().is_none());
}

/// At a server that takes no revocations only a new root takes a backup key away, also from the
/// device that is the root. Where something was revoked it would go on, so there it is refused.
#[test]
fn a_root_can_be_made_again_while_nothing_was_revoked() {
    let mut w = World::new();
    let [a1, a2, a3, _] = row(&mut w);
    let statements = known(&w);
    let before = last_root(ALICE, &statements, w.clock.ms()).unwrap();
    let root = w.engine(&a1).approval_root_again(&statements).unwrap();
    assert!(root.issued_at > before.1);
    assert_eq!(root.signer.as_slice(), before.0);
    let only = Statements::from(vec![root]);
    let set = ApprovalSet::evaluate(ALICE, &only, &View::at(w.clock.ms())).unwrap();
    assert_eq!(set.sessions(), sessions(&[&a1]));
    // Another device becomes the root as with a fresh start.
    assert!(w.engine(&a2).approval_root_again(&statements).is_ok());
    revoke(&mut w, &a1, &sign_out(&[&a3]));
    let statements = known(&w);
    let r = w.engine(&a1).approval_root_again(&statements);
    assert!(matches!(r, Err(E2eeError::RootAlready)), "{r:?}");
}
