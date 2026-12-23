// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! What somebody with the key of one of alice's devices can try with revocations (§4.2.7), alone
//! and with her server. `a1` is her root, `a2` her other device, `b` is bob's.

#![allow(clippy::many_single_char_names)]

use std::sync::{Arc, Mutex};

use super::hostile_tests::common::{TestResolver, World};
use super::hostile_tests::*;
use super::*;
use crate::ApprovalStatus;
use crate::approval::{Claim, MAX_AHEAD_MS, MAX_CHAIN, MAX_PER_SIGNER};

/// A server whose list is fetched and kept, as over the network: what is new is seen only after
/// [`Self::answer`].
#[derive(Clone)]
struct Fetching {
    server: TestResolver,
    copy: Arc<Mutex<Option<Statements>>>,
    asked: Arc<Mutex<usize>>,
    /// How often somebody wanted alice's statements.
    wanted: Arc<Mutex<usize>>,
}

impl Fetching {
    fn new(w: &World) -> Self {
        let f = Self {
            server: w.resolver.clone(),
            copy: Arc::default(),
            asked: Arc::default(),
            wanted: Arc::default(),
        };
        f.answer();
        f
    }

    fn answer(&self) {
        *self.copy.lock().unwrap() = Some(self.server.statements(ALICE));
    }

    fn asked(&self) -> usize {
        *self.asked.lock().unwrap()
    }
}

impl CertResolver for Fetching {
    fn session_certs(
        &self,
        fid: &harmony_core::fid::Fid,
        session_id: &harmony_core::session_id::SessionId,
    ) -> Lookup<crate::SessionCerts> {
        self.server.session_certs(fid, session_id)
    }

    fn approvals(
        &self,
        fid: &harmony_core::fid::Fid,
        session_id: &harmony_core::session_id::SessionId,
    ) -> Lookup<Statements> {
        if fid.to_string() != ALICE {
            return self.server.approvals(fid, session_id);
        }
        *self.wanted.lock().unwrap() += 1;
        (self.copy.lock().unwrap().clone()).map_or(Lookup::Pending, Lookup::Found)
    }

    fn known_approvals(&self, fid: &harmony_core::fid::Fid) -> Option<Arc<Statements>> {
        if fid.to_string() != ALICE {
            return self.server.known_approvals(fid);
        }
        self.copy.lock().unwrap().clone().map(Arc::new)
    }

    fn forget_approvals(&self, fid: &harmony_core::fid::Fid) {
        if fid.to_string() == ALICE {
            *self.asked.lock().unwrap() += 1;
            *self.copy.lock().unwrap() = None;
        }
    }
}

/// The plaintext of an application message from `from` to `to`.
fn send(w: &mut World, from: &DeviceRef, gid: &B64, plain: &[u8]) -> AppMessage {
    let engine = w.engine(from);
    let mut group = engine.active_group(gid).unwrap();
    let signer = engine.signer(&engine.record(gid).unwrap().mls_key).unwrap();
    let out = group
        .create_message(&engine.provider(), &signer, plain)
        .unwrap();
    AppMessage {
        id: "1".into(),
        group_id: gid.clone(),
        epoch: group.epoch().as_u64(),
        sender: from.clone(),
        message: mls_out_bytes(&out).unwrap(),
    }
}

/// `from` tells `to` of a revocation; whether `to` doubts somebody for it.
fn tell(
    w: &mut World,
    from: &DeviceRef,
    to: &DeviceRef,
    gid: &B64,
    claim: Claim,
    resolver: &dyn CertResolver,
) -> bool {
    let plain = AppBody::Revocation(Box::new(claim)).to_bytes().unwrap();
    let msg = send(w, from, gid, &plain);
    match w.engine(to).process_app_message(&msg, resolver).unwrap() {
        AppMessageOutcome::Revocation { fid, doubted } => {
            assert_eq!(fid, ALICE);
            doubted
        }
        other => panic!("{other:?}"),
    }
}

/// The revocation with the statements of alice that lead to `by`: the root, and its approval.
fn claim(w: &World, revocation: Revocation) -> Claim {
    let all = w.resolver.statements(ALICE).approvals;
    let chain = (all.iter())
        .filter(|s| {
            s.kind == ApprovalKind::Root
                || s.subject().unwrap().fingerprint() == revocation.signer.as_slice()
        })
        .cloned()
        .collect();
    Claim {
        revocation,
        approvals: chain,
    }
}

fn settle(w: &mut World, d: &DeviceRef, gid: &B64, r: &dyn CertResolver) -> Result<(), E2eeError> {
    w.engine(d).settle_group(gid, r).map(drop)
}

fn look(w: &mut World, d: &DeviceRef, gid: &B64) -> Result<(), E2eeError> {
    let resolver = w.resolver.clone();
    w.engine(d).look_again_for_tests(ALICE).unwrap();
    settle(w, d, gid, &resolver)
}

fn pin(w: &mut World, d: &DeviceRef) -> Pin {
    let raw = w.engine(d).storage().get(PINS).unwrap().unwrap();
    serde_json::from_slice(&raw).unwrap()
}

/// `n` revocations by the thief of keys that nobody has.
fn worthless(w: &World, by: &DeviceRef, n: u8) -> Vec<Revocation> {
    let root = w.resolver.statements(ALICE).approvals[0].signer.0.clone();
    let root: [u8; 32] = root.try_into().unwrap();
    (0..n)
        .map(|i| {
            let key = &w.identities[by].0;
            Revocation::sign(key, ALICE, &root, &[[i; 32]], &[], "lost", w.clock.ms()).unwrap()
        })
        .collect()
}

/// L1: the thief and the server fill the list before alice notices the theft.
#[test]
fn a_full_list_of_pins_does_not_keep_a_revocation_out() {
    let mut w = World::new();
    let (a1, a2, b, one, two) = two_groups(&mut w);
    for r in worthless(&w, &a2, 50) {
        w.resolver.publish_revocation(r);
    }
    // Too many of one key: nothing is sent, and alice is named.
    let r = look(&mut w, &b, &one);
    assert!(is_refused(&r), "{r:?}");
    assert_eq!(w.engine(&b).held_by(&one).unwrap().device.fid, ALICE);
    let r = w.revocation(&a1, &[&a2]);
    w.resolver.publish_revocation(r.clone());
    let _ = look(&mut w, &b, &one);
    assert!(pin(&mut w, &b).revocations.contains(&r));
    // The server drops it again.
    drop_revocations(&w);
    let resolver = w.resolver.clone();
    settle(&mut w, &b, &one, &resolver).unwrap_err();
    assert_eq!(held(&mut w, &b, &one), Some(a2.clone()));
    let x = w.add_unapproved_device(ALICE, "ax");
    approve(&mut w, &a2, &x);
    let kp = w.host.claim(&x).unwrap();
    let r = w.engine(&b).validate_key_package(&kp, &x, &resolver);
    assert!(is_refused(&r), "{r:?}");
    // Alice's own device is not held up by it.
    w.reconcile(&two, &a1, &[], std::slice::from_ref(&a2), false);
    w.pump();
    settle(&mut w, &b, &two, &resolver).unwrap();
    say(&mut w, &b, &two).unwrap();
}

/// L1: what did not fit is remembered, and a fresh start ends it.
#[test]
fn a_dispute_by_too_many_revocations_ends_with_a_fresh_start() {
    let mut w = World::new();
    let (_, a2, b, one, _) = two_groups(&mut w);
    for r in worthless(&w, &a2, 50) {
        w.resolver.publish_revocation(r);
    }
    look(&mut w, &b, &one).unwrap_err();
    drop_revocations(&w);
    restart(&mut w, &b);
    let r = look(&mut w, &b, &one);
    assert!(is_refused(&r), "{r:?}");
    assert_eq!(pin(&mut w, &b).revocations.len(), MAX_PER_SIGNER);
    let z = w.add_unapproved_device(ALICE, "az");
    let known = w.resolver.statements(ALICE);
    let root = w.engine(&z).approval_root("reset", &known).unwrap();
    w.resolver.publish(root);
    see_alice_with(&mut w, &b, &z);
    let pin = pin(&mut w, &b);
    assert!(pin.revocations.is_empty() && pin.overfull.is_empty());
}

/// L1: a pin that takes the place of another is news as well.
#[test]
fn a_new_revocation_is_a_reason_to_look_again_whatever_their_number() {
    let mut w = World::new();
    let (a1, a2, b, one, _) = two_groups(&mut w);
    let r = w.revocation(&a1, &[&a2]);
    w.resolver.publish_revocation(r);
    // The store has another one in its place, which the engine ignores by now.
    let mut old = pin(&mut w, &b);
    let far = w.clock.ms() + MAX_AHEAD_MS + 1;
    let key = &w.identities[&a2].0;
    let root: [u8; 32] = old.root.as_slice().try_into().unwrap();
    old.revocations =
        vec![Revocation::sign(key, ALICE, &root, &[[1; 32]], &[], "lost", far).unwrap()];
    let raw = serde_json::to_vec(&old).unwrap();
    w.engine(&b).storage().put(PINS, &raw).unwrap();
    let fid = ALICE.to_owned();
    let statements = w.resolver.statements(ALICE);
    w.engine(&b).judge(&fid, &statements).unwrap();
    let resolver = w.resolver.clone();
    settle(&mut w, &b, &one, &resolver).unwrap_err();
    assert_eq!(held(&mut w, &b, &one), Some(a2));
    assert_eq!(pin(&mut w, &b).revocations.len(), 1);
}

/// N2: a revocation that is dated just under a day ahead says what an earlier one says. Then the
/// clock goes back a little, so that it is ignored, and the server shows neither.
#[test]
fn a_pin_outlives_one_in_its_place_that_is_dated_ahead() {
    let mut w = World::new();
    let (a1, a2, b, _, _) = two_groups(&mut w);
    let earlier = w.revocation(&a1, &[&a2]);
    w.resolver.publish_revocation(earlier.clone());
    let fid = ALICE.to_owned();
    let statements = w.resolver.statements(ALICE);
    w.engine(&b).judge(&fid, &statements).unwrap();
    let mut named: Vec<[u8; 32]> = (earlier.revoked.iter())
        .map(|k| k.as_slice().try_into().unwrap())
        .collect();
    named.push([1; 32]);
    let root: [u8; 32] = earlier.root.as_slice().try_into().unwrap();
    let ahead = w.clock.ms() + MAX_AHEAD_MS;
    let key = &w.identities[&a1].0;
    let later = Revocation::sign(key, ALICE, &root, &named, &[], "lost", ahead).unwrap();
    w.resolver.publish_revocation(later);
    let statements = w.resolver.statements(ALICE);
    w.engine(&b).judge(&fid, &statements).unwrap();
    assert_eq!(pin(&mut w, &b).revocations.len(), 2);

    w.clock.back(1);
    drop_revocations(&w);
    let statements = w.resolver.statements(ALICE);
    let judged = w.engine(&b).judge(&fid, &statements).unwrap();
    let Judgement::Approvals(set) = judged else {
        panic!("alice has a root");
    };
    assert!(!set.has_session(a2.session_id.as_ref()));
    let known = w.engine(&b).pin_of(&fid).unwrap().unwrap();
    assert_eq!(known.revocations, [earlier]);
}

/// P2: for a clock that is behind too many wait for a later date. That holds everybody only until
/// then, with the same list and without a restart.
#[test]
fn too_many_that_wait_for_a_date_hold_nobody_after_it() {
    let mut w = World::new();
    let (a1, a2, b, _, _) = two_groups(&mut w);
    let first = w.revocation(&a1, &[&a2]);
    let root: [u8; 32] = first.root.as_slice().try_into().unwrap();
    let lost: [u8; 32] = first.revoked[0].as_slice().try_into().unwrap();
    let now = w.clock.ms();
    for n in 0..60_u8 {
        let mut named = vec![lost];
        named.extend((n / 30 * 30..=n).map(|i| [i; 32]));
        let key = &w.identities[&a1].0;
        let at = now + 1000 + u64::from(n);
        let r = Revocation::sign(key, ALICE, &root, &named, &[], "lost", at).unwrap();
        w.resolver.publish_revocation(r);
    }
    let statements = w.resolver.statements(ALICE);
    let sessions = |w: &mut World| {
        let Judgement::Approvals(set) = w.engine(&b).judge(ALICE, &statements).unwrap() else {
            panic!("alice has a root");
        };
        set.sessions().len()
    };
    assert_eq!(sessions(&mut w), 0);
    assert_eq!(pin(&mut w, &b).overfull, []);
    assert_eq!(sessions(&mut w), 0);
    w.clock.advance(1059);
    assert_eq!(sessions(&mut w), 1);
    w.clock.advance(7 * 24 * 3600 * 1000);
    assert_eq!(sessions(&mut w), 1);
}

/// L2: the server publishes a root for alice that is dated years ahead.
#[test]
fn a_root_dated_years_ahead_does_not_prevent_a_fresh_start() {
    let mut w = World::new();
    let (a1, _, b, _, _) = two_groups(&mut w);
    let far = (1 << 53) - 1;
    let x = w.add_unapproved_device(ALICE, "ax");
    let key = w.identities[&x].0.clone();
    let vk = key.verifying_key();
    let kind = ApprovalKind::Root;
    let made = ApprovalStatement::sign(&key, ALICE, kind, Some("ax"), &vk, "reset", far).unwrap();
    let honest = w.resolver.statements(ALICE);
    w.resolver.publish(made.clone());
    see_alice_with(&mut w, &b, &a1);
    assert_eq!(w.engine(&b).take_approval_resets().unwrap().len(), 0);
    assert_ne!(pin(&mut w, &b).issued_at, far);

    // An older version of the engine did take it.
    let mut old = pin(&mut w, &b);
    old.root = made.signer.clone();
    old.issued_at = far;
    let raw = serde_json::to_vec(&old).unwrap();
    w.engine(&b).storage().put(PINS, &raw).unwrap();
    restart(&mut w, &b);
    w.resolver.1.write().unwrap().insert(ALICE.into(), honest);
    w.clock.advance(1000);
    let z = w.add_unapproved_device(ALICE, "az");
    let known = w.resolver.statements(ALICE);
    let root = w.engine(&z).approval_root("reset", &known).unwrap();
    w.resolver.publish(root);
    see_alice_with(&mut w, &b, &z);
    assert_eq!(w.engine(&b).take_approval_resets().unwrap(), [ALICE]);
    assert_eq!(w.status(&z), ApprovalStatus::Approved);
}

/// L2: a new root is dated after the last one, which may be a little ahead, but never so far
/// ahead that others ignore it.
#[test]
fn a_fresh_start_is_dated_after_the_known_root() {
    let mut w = World::new();
    let (_, _, b, _, _) = two_groups(&mut w);
    let now = w.clock.ms();
    let made = |w: &mut World, name: &str, at: u64| {
        let x = w.add_unapproved_device(ALICE, name);
        let key = w.identities[&x].0.clone();
        let vk = key.verifying_key();
        let kind = ApprovalKind::Root;
        ApprovalStatement::sign(&key, ALICE, kind, Some(name), &vk, "reset", at).unwrap()
    };
    // From a device whose clock is ahead, and one whose clock is years ahead.
    let hours = made(&mut w, "ax", now + MAX_AHEAD_MS);
    let years = made(&mut w, "ay", now + 1000 * MAX_AHEAD_MS);
    w.resolver.publish(hours.clone());
    w.resolver.publish(years);
    let fid = ALICE.to_owned();
    let known = w.resolver.statements(ALICE);
    w.engine(&b).judge(&fid, &known).unwrap();
    assert_eq!(pin(&mut w, &b).root, hours.signer);
    w.clock.advance(1);
    let z = w.add_unapproved_device(ALICE, "az");
    let root = w.engine(&z).approval_root("reset", &known).unwrap();
    assert_eq!(root.issued_at, now + MAX_AHEAD_MS + 1);
    w.resolver.publish(root);
    assert_eq!(w.status(&z), ApprovalStatus::Approved);
    let known = w.resolver.statements(ALICE);
    w.engine(&b).judge(&fid, &known).unwrap();
    let now_pinned = w.engine(&b).pin_of(ALICE).unwrap().unwrap().root;
    assert_ne!(now_pinned, hours.signer);
    // The key of the known root is no fresh start: what is known of it would go on.
    let again = w.engine(&z).approval_root("reset", &known);
    assert!(matches!(again, Err(E2eeError::RootAlready)), "{again:?}");
    // Unless the server lost it, and nothing was revoked.
    let again = (w.engine(&z)).approval_root("reset", &Statements::default());
    assert!(again.unwrap().issued_at > now + MAX_AHEAD_MS + 1);
}

/// L2: only a root from the future is served: the actor has devices, so none makes a first root.
#[test]
fn a_root_from_the_future_is_not_taken_for_none() {
    let mut w = World::new();
    let z = w.add_unapproved_device(ALICE, "az");
    let x = w.add_unapproved_device(ALICE, "ax");
    w.clock.advance(1000 * MAX_AHEAD_MS);
    let root = w
        .engine(&x)
        .approval_root("first_device", &Statements::default());
    w.clock.back(1000 * MAX_AHEAD_MS);
    let served = Statements::from(vec![root.unwrap()]);
    assert_eq!(
        w.engine(&z).own_approval(&served).unwrap(),
        ApprovalStatus::Waiting
    );
    // It may start fresh.
    let root = w.engine(&z).approval_root("reset", &served).unwrap();
    assert_eq!(root.issued_at, w.clock.ms());
}

/// L4: the stolen device is the root, and dates its root anew.
#[test]
fn a_root_with_a_new_date_does_not_drop_the_other_devices() {
    let mut w = World::new();
    let (a1, a2, b, one, _) = two_groups(&mut w);
    w.clock.advance(1000);
    let key = w.identities[&a1].0.clone();
    let vk = key.verifying_key();
    let kind = ApprovalKind::Root;
    let at = w.clock.ms();
    let root = ApprovalStatement::sign(&key, ALICE, kind, Some("a1"), &vk, "reset", at).unwrap();
    w.resolver.publish(root);
    look(&mut w, &b, &one).unwrap();
    assert!(pin(&mut w, &b).issued_at < at);
    // Alice's phone still revokes it.
    let r = w.revocation_under(&a2, &[&a1], at - 1000);
    w.resolver.publish_revocation(r);
    look(&mut w, &b, &one).unwrap_err();
    assert_eq!(held(&mut w, &b, &one), Some(a1));
}

/// L5: a copy with another content and the real signature comes first.
#[test]
fn an_altered_copy_does_not_block_the_genuine_revocation() {
    let mut w = World::new();
    let (a1, a2, b, one, _) = two_groups(&mut w);
    let real = w.revocation(&a1, &[&a2]);
    let mut altered = real.clone();
    altered.reason = "lost".into();
    w.resolver.publish_revocation(altered);
    look(&mut w, &b, &one).unwrap();
    drop_revocations(&w);
    w.resolver.publish_revocation(real);
    look(&mut w, &b, &one).unwrap_err();
    assert_eq!(held(&mut w, &b, &one), Some(a2));
}

/// N5: after a message a device waits for its turn, whatever happens in its groups meanwhile, and
/// sends nothing. It asks at once when the user writes, or when the time is over.
#[test]
fn the_provider_is_asked_when_it_is_this_devices_turn() {
    for by_time in [false, true] {
        let mut w = World::new();
        let (a1, a2, b, one, two) = two_groups(&mut w);
        let server = Fetching::new(&w);
        let wanted = || std::mem::take(&mut *server.wanted.lock().unwrap());
        let r = w.revocation(&a1, &[&a2]);
        w.resolver.publish_revocation(r.clone());
        let c = claim(&w, r);
        assert!(tell(&mut w, &a1, &b, &one, c, &server));
        w.engine(&b).ask_after(ALICE, 20_000);
        server.answer();
        wanted();
        for gid in [&one, &two, &one] {
            settle(&mut w, &b, gid, &server).unwrap_err();
            say(&mut w, &b, gid).unwrap_err();
            assert_eq!(held(&mut w, &b, gid), Some(a2.clone()));
        }
        assert_eq!(wanted(), 0);
        assert_eq!(pin(&mut w, &b).revocations, []);
        if by_time {
            w.clock.advance(20_000);
        } else {
            assert!(!w.engine(&b).ask_now(Some(BOB)));
            assert!(w.engine(&b).ask_now(None));
        }
        settle(&mut w, &b, &two, &server).unwrap_err();
        assert!(wanted() > 0);
        assert_eq!(pin(&mut w, &b).revocations.len(), 1);
        assert!(!w.engine(&b).ask_now(None));
    }
}

/// P4: without a copy of the list a message starts no question before this device's turn.
#[test]
fn a_message_without_a_copy_of_the_list_asks_nobody() {
    let mut w = World::new();
    let (a1, a2, b, one, two) = two_groups(&mut w);
    let server = Fetching::new(&w);
    let r = w.revocation(&a1, &[&a2]);
    w.resolver.publish_revocation(r.clone());
    let c = claim(&w, r);
    *server.copy.lock().unwrap() = None;
    assert!(tell(&mut w, &a1, &b, &one, c, &server));
    assert_eq!(*server.wanted.lock().unwrap(), 0);
    w.engine(&b).ask_after(ALICE, 20_000);
    for gid in [&one, &two] {
        settle(&mut w, &b, gid, &server).unwrap_err();
        assert_eq!(held(&mut w, &b, gid), Some(a2.clone()));
    }
    assert_eq!(*server.wanted.lock().unwrap(), 0);
    w.clock.advance(20_000);
    server.answer();
    settle(&mut w, &b, &one, &server).unwrap_err();
    assert!(*server.wanted.lock().unwrap() > 0);
    assert_eq!(pin(&mut w, &b).revocations.len(), 1);
}

/// L3 a: with an honest server, the thief alone can cause a pause until it has answered, once.
#[test]
fn a_thief_alone_causes_a_pause_and_no_lockout() {
    let mut w = World::new();
    let (a1, a2, b, one, two) = two_groups(&mut w);
    let server = Fetching::new(&w);
    // `a2` is stolen; alice's phone is the root.
    let lie = w.revocation(&a2, &[&a1]);
    let c = claim(&w, lie);
    assert!(tell(&mut w, &a2, &b, &one, c.clone(), &server));
    assert_eq!(server.asked(), 1);
    let r = settle(&mut w, &b, &one, &server);
    assert!(is_refused(&r), "{r:?}");
    for gid in [&one, &two] {
        assert_eq!(held(&mut w, &b, gid), Some(a1.clone()));
        assert!(is_refused(&say(&mut w, &b, gid)));
    }
    // It is nothing to accept, whatever happens before the answer.
    restart(&mut w, &b);
    settle(&mut w, &b, &one, &server).unwrap_err();
    assert_eq!(pin(&mut w, &b).revocations, []);
    server.answer();
    for gid in [&one, &two] {
        settle(&mut w, &b, gid, &server).unwrap();
        say(&mut w, &b, gid).unwrap();
    }
    // No second time: not the same, not another one, not by a device the thief makes up.
    w.clock.advance(5);
    let other = w.revocation(&a2, &[&a1]);
    let other = claim(&w, other);
    let x = w.add_unapproved_device(ALICE, "ax");
    let subject = w.engine(&x).identity_key();
    let st = w
        .engine(&a2)
        .approve_device("ax", &subject, "prompt")
        .unwrap();
    let by_x = w.revocation(&x, &[&a1]);
    let mut by_x = claim(&w, by_x);
    by_x.approvals = c.approvals.clone();
    by_x.approvals.push(st);
    for c in [c, other, by_x] {
        assert!(!tell(&mut w, &a2, &b, &two, c, &server));
    }
    assert_eq!(server.asked(), 1);
    say(&mut w, &b, &one).unwrap();
    assert_eq!(pin(&mut w, &b).revocations, []);
}

/// L3 b: the message is ahead of the list the device has. The device concerned is held at once,
/// and accepted as revoked only when the server serves it.
#[test]
fn a_true_message_holds_at_once_and_is_pinned_when_it_is_served() {
    let mut w = World::new();
    let (a1, a2, b, one, _) = two_groups(&mut w);
    let server = Fetching::new(&w);
    let r = w.revocation(&a1, &[&a2]);
    let c = claim(&w, r.clone());
    w.resolver.publish_revocation(r.clone());
    assert!(tell(&mut w, &a1, &b, &one, c.clone(), &server));
    settle(&mut w, &b, &one, &server).unwrap_err();
    assert_eq!(held(&mut w, &b, &one), Some(a2.clone()));
    assert_eq!(pin(&mut w, &b).revocations, []);
    server.answer();
    settle(&mut w, &b, &one, &server).unwrap_err();
    assert_eq!(held(&mut w, &b, &one), Some(a2));
    assert_eq!(pin(&mut w, &b).revocations, [r]);
    // Told again, it is no news.
    assert!(!tell(&mut w, &a1, &b, &one, c, &server));
    assert_eq!(server.asked(), 1);
}

/// L3 b: the server hides the revocation, and the approval of the device that signed it.
#[test]
fn a_server_that_hides_the_signers_approval_is_noticed() {
    let mut w = World::new();
    // The thief has the root device `a1`; `a2` is alice's phone.
    let (a1, a2, b, one, _) = two_groups(&mut w);
    let server = Fetching::new(&w);
    let r = w.revocation(&a2, &[&a1]);
    let c = claim(&w, r);
    (w.resolver
        .1
        .write()
        .unwrap()
        .get_mut(ALICE)
        .unwrap()
        .approvals)
        .retain(|s| s.session_id.as_deref() != Some("a2"));
    assert!(tell(&mut w, &a2, &b, &one, c, &server));
    settle(&mut w, &b, &one, &server).unwrap_err();
    assert_eq!(held(&mut w, &b, &one), Some(a1.clone()));
    // An answer without what the server showed before settles nothing.
    server.answer();
    for _ in 0..2 {
        settle(&mut w, &b, &one, &server).unwrap_err();
        w.engine(&b).look_again_for_tests(ALICE).unwrap();
    }
    let k1 = w.engine(&a1).identity_key();
    let statements = w.resolver.statements(ALICE);
    let Judgement::Approvals(set) = w.engine(&b).judge(ALICE, &statements).unwrap() else {
        panic!("there is a root");
    };
    assert!(set.is_disputed(&k1.fingerprint()));
    // A fresh start ends it.
    let z = w.add_unapproved_device(ALICE, "az");
    let known = w.resolver.statements(ALICE);
    w.clock.advance(1000);
    let root = w.engine(&z).approval_root("reset", &known).unwrap();
    w.resolver.publish(root);
    see_alice_with(&mut w, &b, &z);
}

/// L3: alice's message and the thief's, in either order: what is served decides.
#[test]
fn of_two_messages_the_served_one_counts() {
    for thief_first in [true, false] {
        let mut w = World::new();
        let (a1, a2, b, one, _) = two_groups(&mut w);
        let server = Fetching::new(&w);
        let real = w.revocation(&a1, &[&a2]);
        let lie = w.revocation(&a2, &[&a1]);
        w.resolver.publish_revocation(real.clone());
        let mut both = [(a2.clone(), claim(&w, lie)), (a1, claim(&w, real.clone()))];
        if !thief_first {
            both.reverse();
        }
        for (from, c) in both {
            assert!(tell(&mut w, &from, &b, &one, c, &server));
        }
        settle(&mut w, &b, &one, &server).unwrap_err();
        server.answer();
        settle(&mut w, &b, &one, &server).unwrap_err();
        assert_eq!(held(&mut w, &b, &one), Some(a2.clone()));
        assert_eq!(pin(&mut w, &b).revocations, [real]);
        let gid = w.create_group(&b, GroupKind::Scope, Some(COMMUNITY), None);
        assert!(gid != one && w.engine(&b).record(&one).unwrap().unapproved.len() == 1);
    }
}

/// L3: what a message cannot do: be long, name a root bob does not know, or come without a chain.
#[test]
fn a_message_of_another_shape_changes_nothing() {
    let mut w = World::new();
    let (a1, a2, b, one, _) = two_groups(&mut w);
    let server = Fetching::new(&w);
    let r = w.revocation(&a2, &[&a1]);
    let good = claim(&w, r);
    let mut long = good.clone();
    long.approvals = vec![good.approvals[1].clone(); MAX_CHAIN];
    long.approvals.push(good.approvals[0].clone());
    let mut alone = good.clone();
    alone.approvals.truncate(1);
    let mut altered = good.clone();
    altered.revocation.reason = "x".into();
    let mut future = good.clone();
    let key = &w.identities[&a2].0;
    let of: Vec<[u8; 32]> = vec![w.identities[&a1].0.verifying_key().fingerprint()];
    let at = w.clock.ms() + MAX_AHEAD_MS + 1000;
    future.revocation = Revocation::sign(key, ALICE, &of[0], &of, &[], "lost", at).unwrap();
    let mut root = good.clone();
    root.revocation = Revocation::sign(key, ALICE, &[7; 32], &of, &[], "lost", 5).unwrap();
    // Something that takes nothing from anybody.
    let mut nothing = good.clone();
    nothing.revocation = worthless(&w, &a2, 1).remove(0);
    for c in [long, alone, altered, future, root, nothing] {
        assert!(!tell(&mut w, &a2, &b, &one, c, &server));
    }
    assert_eq!(server.asked(), 0);
    say(&mut w, &b, &one).unwrap();
    // Many at a time cause a few questions, not one each.
    for _ in 0..40 {
        w.clock.advance(1);
        let r = w.revocation(&a2, &[&a1]);
        let c = claim(&w, r);
        tell(&mut w, &a2, &b, &one, c, &server);
    }
    assert!((1..=6).contains(&server.asked()), "{}", server.asked());
    settle(&mut w, &b, &one, &server).unwrap_err();
    server.answer();
    settle(&mut w, &b, &one, &server).unwrap();
    say(&mut w, &b, &one).unwrap();
}

/// A message of a later version is no error.
#[test]
fn an_unknown_message_is_ignored() {
    let mut w = World::new();
    let (a1, _, b, one, _) = two_groups(&mut w);
    let resolver = w.resolver.clone();
    let plain = br#"{"context":"harmony-chat.v0.app","more":{"a":[1]},"type":"something_new"}"#;
    let msg = send(&mut w, &a1, &one, plain);
    let r = w.engine(&b).process_app_message(&msg, &resolver).unwrap();
    assert_eq!(r, AppMessageOutcome::Ignored);
}
