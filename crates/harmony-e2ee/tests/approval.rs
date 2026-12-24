// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Device approval (§4.2.7) in the simulated world: members add, and accept into a group, only
//! devices with an approval chain back to the actor's first device.

mod common;

use common::{Ev, World};
use harmony_e2ee::approval::Statements;
use harmony_e2ee::wire::{CommitKind, GroupKind};
use harmony_e2ee::{ApprovalStatus, E2eeError};

const COMMUNITY: &str = "01JE7R2V0000000000000000AA";
const GENERAL: &str = "01JE7R5C0000000000000000GN";
const ALICE: &str = "alice@a.example";

fn ready(texts: &[Option<String>]) -> Vec<&str> {
    texts.iter().map(|t| t.as_deref().unwrap_or("?")).collect()
}

#[test]
fn an_unapproved_device_is_not_added_and_members_refuse_its_join() {
    let mut w = World::new();
    let a1 = w.add_device(ALICE, "a1");
    let b = w.add_device("bob@b.example", "b1");
    let gid = w.create_group(&a1, GroupKind::Scope, Some(COMMUNITY), None);
    w.bind_channel(GENERAL, &gid);
    w.reconcile(&gid, &a1, std::slice::from_ref(&b), &[], false);
    w.pump();
    // The home server makes a session for alice that none of her devices approved.
    let x = w.add_unapproved_device(ALICE, "ax");
    assert_eq!(w.status(&x), ApprovalStatus::Waiting);
    // A lease that lists it: the member skips it.
    let epoch = w.engine(&a1).group_epoch(&gid);
    assert_eq!(
        w.reconcile(&gid, &a1, std::slice::from_ref(&x), &[], false),
        None
    );
    assert_eq!(w.engine(&a1).group_epoch(&gid), epoch);
    assert!(w.dev(&x).inbox.is_empty(), "no welcome");
    // It joins by external commit through a host that lets it: members refuse the commit.
    w.external_join(&x, &gid, CommitKind::ExternalJoin);
    let Some(Ev::Commit(commit)) = w.dev(&b).inbox.pop_front() else {
        panic!("bob got no commit")
    };
    let resolver = w.resolver.clone();
    let refused = w.engine(&b).process_commit(&commit, &resolver);
    assert!(
        matches!(refused, Err(E2eeError::NotApproved(_))),
        "{refused:?}"
    );
}

#[test]
fn an_approved_device_is_added_and_synced() {
    let mut w = World::new();
    let a1 = w.add_device(ALICE, "a1");
    let b = w.add_device("bob@b.example", "b1");
    let personal = w.create_group(&a1, GroupKind::Personal, None, None);
    w.engine(&a1).vault_create().unwrap();
    let gid = w.create_group(&a1, GroupKind::Scope, Some(COMMUNITY), None);
    w.bind_channel(GENERAL, &gid);
    w.reconcile(&gid, &a1, std::slice::from_ref(&b), &[], false);
    w.pump();
    w.send(&b, GENERAL, "before");
    let x = w.add_unapproved_device(ALICE, "ax");
    // Not in the personal group: no device sync, no vault key.
    assert_eq!(
        w.reconcile(&personal, &a1, std::slice::from_ref(&x), &[], false),
        None
    );
    w.pump();
    assert_eq!(w.engine(&x).vault_id().unwrap(), None);
    // Alice approves it on her first device.
    let subject = w.engine(&x).identity_key();
    let st = w
        .engine(&a1)
        .approve_device(&x.session_id, &subject, "prompt")
        .unwrap();
    w.resolver.publish(st);
    assert_eq!(w.status(&x), ApprovalStatus::Approved);
    w.reconcile(&personal, &a1, std::slice::from_ref(&x), &[], false)
        .expect("added to the personal group");
    w.pump();
    assert_eq!(
        w.engine(&x).vault_id().unwrap(),
        w.engine(&a1).vault_id().unwrap()
    );
    w.reconcile(&gid, &a1, std::slice::from_ref(&x), &[], false)
        .expect("added to the scope group");
    w.pump();
    assert_eq!(ready(&w.texts(&x, GENERAL)), ["before"]);
    w.send(&b, GENERAL, "after");
    assert_eq!(ready(&w.texts(&x, GENERAL)), ["before", "after"]);
}

#[test]
fn the_vault_key_approves_when_no_device_is_left() {
    let mut w = World::new();
    let a1 = w.add_device(ALICE, "a1");
    let b = w.add_device("bob@b.example", "b1");
    let prf = [0x42u8; 32];
    let mut info = w.engine(&a1).vault_create().unwrap();
    let wrapper = w
        .engine(&a1)
        .vault_prf_wrapper(b"passkey-1", "a.example", &prf)
        .unwrap();
    info.wrappers.push(wrapper);
    // The approved device registers the vault approver key.
    let vault_st = w.engine(&a1).approve_vault_key().unwrap();
    w.resolver.publish(vault_st);
    let gid = w.create_group(&a1, GroupKind::Scope, Some(COMMUNITY), None);
    w.bind_channel(GENERAL, &gid);
    w.reconcile(&gid, &a1, std::slice::from_ref(&b), &[], false);
    w.pump();
    // A new device without the vault key cannot approve itself.
    let x = w.add_unapproved_device(ALICE, "ax");
    assert!(matches!(
        w.engine(&x).approve_self_with_vault("recovery"),
        Err(E2eeError::VaultUnavailable)
    ));
    // With it (recovery code or passkey), it can.
    w.engine(&x)
        .vault_unlock_prf(&info, b"passkey-1", &prf)
        .unwrap();
    let st = w.engine(&x).approve_self_with_vault("recovery").unwrap();
    w.resolver.publish(st);
    assert_eq!(w.status(&x), ApprovalStatus::Approved);
    w.reconcile(&gid, &b, std::slice::from_ref(&x), &[], false)
        .expect("bob adds it");
    w.pump();
    w.send(&b, GENERAL, "hello x");
    assert_eq!(ready(&w.texts(&x, GENERAL)), ["hello x"]);
}

#[test]
fn a_new_root_is_a_reset_and_a_rollback_is_refused() {
    let mut w = World::new();
    let a1 = w.add_device(ALICE, "a1");
    let b = w.add_device("bob@b.example", "b1");
    let old = w.resolver.statements(ALICE);
    let gid = w.create_group(&b, GroupKind::Scope, Some(COMMUNITY), None);
    w.reconcile(&gid, &b, std::slice::from_ref(&a1), &[], false)
        .expect("bob adds alice");
    w.pump();
    assert_eq!(
        w.engine(&b).take_approval_resets().unwrap(),
        Vec::<String>::new()
    );
    // A device that starts fresh (no device, no recovery code) makes a new root.
    w.clock.advance(1000);
    let z = w.add_unapproved_device(ALICE, "az");
    assert_eq!(w.status(&z), ApprovalStatus::Waiting);
    let known = w.resolver.statements(ALICE);
    let root = w.engine(&z).approval_root("reset", &known).unwrap();
    w.resolver.publish(root);
    w.reconcile(&gid, &b, std::slice::from_ref(&z), &[], false)
        .expect("the new root is accepted");
    w.pump();
    // Bob's client records the reset, once.
    assert_eq!(w.engine(&b).take_approval_resets().unwrap(), [ALICE]);
    assert_eq!(
        w.engine(&b).take_approval_resets().unwrap(),
        Vec::<String>::new()
    );
    // The old device is no longer approved.
    assert_eq!(w.status(&a1), ApprovalStatus::Waiting);
    // A server that serves the old tree again cannot roll bob back.
    w.resolver.1.write().unwrap().insert(ALICE.into(), old);
    let a5 = w.add_unapproved_device(ALICE, "a5");
    let subject = w.engine(&a5).identity_key();
    let st = w
        .engine(&a1)
        .approve_device("a5", &subject, "prompt")
        .unwrap();
    w.resolver.publish(st);
    let kp = w.host.claim(&a5).unwrap();
    let resolver = w.resolver.clone();
    let refused = w.engine(&b).validate_key_package(&kp, &a5, &resolver);
    assert!(
        matches!(refused, Err(E2eeError::NotApproved(_))),
        "{refused:?}"
    );
}

#[test]
fn migration_approves_the_devices_of_the_personal_group() {
    let mut w = World::new();
    let a1 = w.add_device(ALICE, "a1");
    let a2 = w.add_device(ALICE, "a2");
    let personal = w.create_group(&a1, GroupKind::Personal, None, None);
    w.reconcile(&personal, &a1, std::slice::from_ref(&a2), &[], false);
    w.pump();
    // Devices from before approvals existed: the provider has no statements.
    w.resolver.1.write().unwrap().clear();
    w.before_approvals(&a1);
    w.before_approvals(&a2);
    assert_eq!(w.status(&a2), ApprovalStatus::NoRoot);
    let resolver = w.resolver.clone();
    let statements = w.engine(&a1).migration_statements(&resolver).unwrap();
    assert_eq!(statements.len(), 2, "the root and a2");
    for st in statements {
        w.resolver.publish(st);
    }
    for d in [&a1, &a2] {
        assert_eq!(w.status(d), ApprovalStatus::Approved);
    }
}

/// T6: everything a server within its limit of 6 MiB of approvals serves is read; of much more
/// the approvals are left out, never a revocation.
#[test]
fn a_persons_approvals_are_kept_up_to_a_bound() {
    let mut w = World::new();
    w.add_device(ALICE, "a1");
    let root = serde_json::to_value(&w.resolver.statements(ALICE).approvals[0]).unwrap();
    let revocation = serde_json::json!({
        "context": "harmony-chat.v0.device-revocation", "fid": ALICE, "root": "", "revoked": [], "keep": [],
        "reason": "signed_out", "signer": "", "issued_at": 1, "signature": "",
    });
    let list = |count: usize, size: usize| {
        let mut item = root.clone();
        item["fid"] = "a".repeat(size).into();
        let mut items = vec![item; count];
        items.push(revocation.clone());
        Statements::from_items(&items)
    };
    let within = list(400, 6 * 1024);
    assert_eq!((within.approvals.len(), within.revocations.len()), (400, 1));
    let beyond = list(400, 30 * 1024);
    assert!(beyond.approvals.len() < 250, "{}", beyond.approvals.len());
    assert!(beyond.approvals.len() > 150);
    assert_eq!(beyond.revocations.len(), 1);
}
