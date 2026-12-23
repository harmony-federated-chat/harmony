// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! E10: messages of devices that their author did not approve (§4.8.3).

#![allow(clippy::many_single_char_names)]

use super::hostile_tests::common::{TestResolver, World};
use super::hostile_tests::{ALICE, approve, community, say};
use super::*;
use harmony_core::fid::Fid;
use harmony_core::session_id::SessionId;
use std::sync::Mutex;

const HOUR: u64 = 3_600_000;

/// Resolves as over the network: a question is answered later ([`Self::answer`]), and a copy is
/// kept until somebody asks anew.
struct Remote {
    provider: TestResolver,
    copy: Mutex<Option<Arc<Statements>>>,
    asked: Mutex<u32>,
}

impl Remote {
    fn new(w: &World) -> Self {
        Self {
            provider: w.resolver.clone(),
            copy: Mutex::default(),
            asked: Mutex::default(),
        }
    }

    fn questions(&self) -> u32 {
        *self.asked.lock().unwrap()
    }

    /// The provider answers with what it has now.
    fn answer(&self) {
        *self.copy.lock().unwrap() = Some(Arc::new(self.provider.statements(ALICE)));
    }
}

impl CertResolver for Remote {
    fn session_certs(&self, fid: &Fid, session_id: &SessionId) -> Lookup<crate::SessionCerts> {
        self.provider.session_certs(fid, session_id)
    }

    fn approvals(&self, fid: &Fid, _: &SessionId) -> Lookup<Statements> {
        assert_eq!(fid.to_string(), ALICE);
        if let Some(copy) = self.copy.lock().unwrap().clone() {
            return Lookup::Found((*copy).clone());
        }
        *self.asked.lock().unwrap() += 1;
        Lookup::Pending
    }

    fn known_approvals(&self, _: &Fid) -> Option<Arc<Statements>> {
        self.copy.lock().unwrap().clone()
    }

    fn forget_approvals(&self, _: &Fid) {
        *self.copy.lock().unwrap() = None;
    }
}

/// A message in the channel that `member` can write to, signed by `x`, and taken at `at`.
fn signed_by(w: &mut World, member: &DeviceRef, x: &DeviceRef, gid: &B64, at: u64) -> Envelope {
    let mut env = say(w, member, gid).unwrap();
    let ck = w.engine(member).key_of(&env).unwrap();
    let (_, content) = open_content(&env, &ck).unwrap();
    let (key, cert) = w.identities[x].clone();
    env.author.clone_from(&x.fid);
    env.session_id.clone_from(&x.session_id);
    env.cert_serial = serial_to_uint64s(cert.serial()).unwrap();
    let payload = Payload {
        author: env.author.clone(),
        session_id: env.session_id.clone(),
        cert_serial: env.cert_serial.clone(),
        ..content.payload
    };
    let content = SignedContent::sign(payload, &key).unwrap();
    seal_content(&mut env, &content, &ck, [9; 24]).unwrap();
    env.sign_outer(&key).unwrap();
    env.created_at = Some(at);
    env
}

fn seen(w: &mut World, d: &DeviceRef, env: &Envelope, r: &dyn CertResolver) -> Verification {
    match w.engine(d).decrypt(env, r) {
        Decrypted::Ready(ready) => ready.verification,
        other => panic!("{other:?}"),
    }
}

/// `d`'s device forgets what it knows about approvals, as if it had never met the author.
fn a_stranger(w: &mut World, d: &DeviceRef) {
    w.before_approvals(d);
}

#[test]
fn a_message_of_an_unapproved_device_is_not_verified() {
    let mut w = World::new();
    let (_, b, gid) = community(&mut w);
    let x = w.add_unapproved_device(ALICE, "ax");
    w.clock.advance(1000);
    let now = w.clock.ms();
    let env = signed_by(&mut w, &b, &x, &gid, now);
    let resolver = w.resolver.clone();
    assert_eq!(seen(&mut w, &b, &env, &resolver), Verification::Unapproved);
    // That the session has ended since changes nothing.
    w.resolver.revoke(&x, now + 1);
    assert_eq!(seen(&mut w, &b, &env, &resolver), Verification::Unapproved);
    // Alice approves it after all.
    let a = w.approved_devices[0].clone();
    w.resolver
        .0
        .write()
        .unwrap()
        .values_mut()
        .for_each(|c| c.revoked_at = None);
    approve(&mut w, &a, &x);
    assert_eq!(
        seen(&mut w, &b, &env, &resolver),
        Verification::CurrentVerified
    );
}

/// An approved device needs no question, and one question serves all messages of an author.
#[test]
fn messages_cost_one_question_per_author() {
    let mut w = World::new();
    let (a, b, gid) = community(&mut w);
    let x = w.add_unapproved_device(ALICE, "ax");
    let r = Remote::new(&w);
    let now = w.clock.ms() + 1;
    for _ in 0..20 {
        let env = signed_by(&mut w, &b, &a, &gid, now);
        assert_eq!(seen(&mut w, &b, &env, &r), Verification::CurrentVerified);
    }
    assert_eq!(r.questions(), 0, "the pin says it");
    a_stranger(&mut w, &b);
    for i in 0..20 {
        for d in [&a, &x] {
            let env = signed_by(&mut w, &b, d, &gid, now + i);
            assert_eq!(seen(&mut w, &b, &env, &r), Verification::ApprovalPending);
        }
    }
    assert_eq!(r.questions(), 1);
}

/// A copy from before the device was approved marks nothing: the provider is asked again.
#[test]
fn a_device_approved_just_now_is_not_marked() {
    let mut w = World::new();
    let (a, b, gid) = community(&mut w);
    let r = Remote::new(&w);
    r.answer();
    let a2 = w.add_unapproved_device(ALICE, "a2");
    approve(&mut w, &a, &a2);
    let now = w.clock.ms() + 1;
    let env = signed_by(&mut w, &b, &a2, &gid, now);
    assert_eq!(seen(&mut w, &b, &env, &r), Verification::ApprovalPending);
    assert_eq!(r.questions(), 1);
    r.answer();
    assert_eq!(seen(&mut w, &b, &env, &r), Verification::CurrentVerified);

    // An intruder is marked after the same question; its next message needs another one, as the
    // device may have been approved in between.
    let x = w.add_unapproved_device(ALICE, "ax");
    w.clock.advance(20_000);
    let now = w.clock.ms();
    let first = signed_by(&mut w, &b, &x, &gid, now);
    assert_eq!(seen(&mut w, &b, &first, &r), Verification::ApprovalPending);
    r.answer();
    assert_eq!(seen(&mut w, &b, &first, &r), Verification::Unapproved);
    let next = signed_by(&mut w, &b, &x, &gid, now + 1);
    assert_eq!(seen(&mut w, &b, &next, &r), Verification::ApprovalPending);
    assert_eq!(r.questions(), 2, "not one for each message");
    assert_eq!(seen(&mut w, &b, &first, &r), Verification::Unapproved);
    w.clock.advance(13_000);
    assert_eq!(seen(&mut w, &b, &next, &r), Verification::ApprovalPending);
    r.answer();
    assert_eq!(seen(&mut w, &b, &next, &r), Verification::Unapproved);
    assert_eq!(r.questions(), 3);
}

/// A page of history needs one question, whatever the order it is read in.
#[test]
fn one_answer_marks_all_of_the_history() {
    let mut w = World::new();
    let (_, b, gid) = community(&mut w);
    let x = w.add_unapproved_device(ALICE, "ax");
    let sent = w.clock.ms() + 1;
    let page: Vec<_> = (sent..sent + 10)
        .map(|at| signed_by(&mut w, &b, &x, &gid, at))
        .collect();
    w.clock.advance(HOUR);
    let r = Remote::new(&w);
    for env in &page {
        assert_eq!(seen(&mut w, &b, env, &r), Verification::ApprovalPending);
    }
    r.answer();
    for env in &page {
        assert_eq!(seen(&mut w, &b, env, &r), Verification::Unapproved);
    }
    assert_eq!(r.questions(), 1);
}

/// Signed out later: approved when it sent. The clock of whoever signed it out may be behind.
#[test]
fn a_device_signed_out_later_is_not_marked() {
    let mut w = World::new();
    let (a, b, gid) = community(&mut w);
    let a2 = w.add_device(ALICE, "a2");
    let x = w.add_unapproved_device(ALICE, "ax");
    w.clock.advance(1000);
    let sent = w.clock.ms();
    let mine = signed_by(&mut w, &b, &a2, &gid, sent);
    let bad = signed_by(&mut w, &b, &x, &gid, sent);
    w.clock.back(HOUR / 2);
    // Alice signs out the intruder, too: that does not make it one of hers.
    let gone = w.revocation(&a, &[&a2, &x]);
    w.resolver.publish_revocation(gone);
    w.clock.advance(3 * HOUR);
    w.resolver.revoke(&a2, sent + 1);
    let now = w.clock.ms();
    let after = signed_by(&mut w, &b, &a2, &gid, now);
    let resolver = w.resolver.clone();
    assert_eq!(
        seen(&mut w, &b, &mine, &resolver),
        Verification::RevokedAfter
    );
    assert_eq!(seen(&mut w, &b, &bad, &resolver), Verification::Unapproved);
    // What it signs long after is not hers, whatever the certificate says.
    w.resolver
        .0
        .write()
        .unwrap()
        .values_mut()
        .for_each(|c| c.revoked_at = None);
    w.clock.advance(13_000);
    assert_eq!(
        seen(&mut w, &b, &after, &resolver),
        Verification::Unapproved
    );
}

#[test]
fn messages_from_before_the_approvals_are_not_marked() {
    let mut w = World::new();
    let (_, b, gid) = community(&mut w);
    let x = w.add_unapproved_device(ALICE, "ax");
    let root = w.resolver.statements(ALICE).approvals[0].issued_at;
    let env = signed_by(&mut w, &b, &x, &gid, root - 1);
    let resolver = w.resolver.clone();
    assert_eq!(
        seen(&mut w, &b, &env, &resolver),
        Verification::CurrentVerified
    );
    let r = Remote::new(&w);
    assert_eq!(seen(&mut w, &b, &env, &r), Verification::CurrentVerified);
    assert_eq!(r.questions(), 0);
}

/// An author whose provider knows no approvals: an older server, or a bot.
#[test]
fn an_author_without_approvals_is_not_marked() {
    let mut w = World::new();
    let (_, b, gid) = community(&mut w);
    let bot = w.add_unapproved_device("bot@old.example", "s1");
    let now = w.clock.ms();
    let env = signed_by(&mut w, &b, &bot, &gid, now);
    let resolver = w.resolver.clone();
    assert_eq!(
        seen(&mut w, &b, &env, &resolver),
        Verification::CurrentVerified
    );
}

/// A provider that suddenly has no approvals any more hides them.
#[test]
fn a_provider_that_takes_the_approvals_back_does_not_avoid_the_mark() {
    let mut w = World::new();
    let (a, b, gid) = community(&mut w);
    let x = w.add_unapproved_device(ALICE, "ax");
    w.resolver.1.write().unwrap().remove(ALICE);
    w.clock.advance(1000);
    let now = w.clock.ms();
    let (good, bad) = (
        signed_by(&mut w, &b, &a, &gid, now),
        signed_by(&mut w, &b, &x, &gid, now),
    );
    let resolver = w.resolver.clone();
    assert_eq!(
        seen(&mut w, &b, &good, &resolver),
        Verification::CurrentVerified
    );
    assert_eq!(seen(&mut w, &b, &bad, &resolver), Verification::Unapproved);
}

/// Without an answer nothing is marked and nothing is verified, and the pauses between the
/// questions grow.
#[test]
fn a_silent_provider_is_asked_less_and_less() {
    let mut w = World::new();
    let (_, b, gid) = community(&mut w);
    let x = w.add_unapproved_device(ALICE, "ax");
    let r = Remote::new(&w);
    let now = w.clock.ms() + 1;
    let env = signed_by(&mut w, &b, &x, &gid, now);
    for _ in 0..600 {
        assert_eq!(seen(&mut w, &b, &env, &r), Verification::ApprovalPending);
        w.clock.advance(1000);
    }
    assert!((5..=9).contains(&r.questions()), "{}", r.questions());
}

/// Devices that revoke each other: who is right is not known, so nobody is accused.
#[test]
fn a_disputed_device_is_neither_marked_nor_verified() {
    let mut w = World::new();
    let (a, b, gid) = community(&mut w);
    let a2 = w.add_device(ALICE, "a2");
    let old = w.clock.ms();
    w.clock.advance(3 * HOUR);
    let (r, back) = (w.revocation(&a, &[&a2]), w.revocation(&a2, &[&a]));
    w.resolver.publish_revocation(r);
    w.resolver.publish_revocation(back);
    w.clock.advance(3 * HOUR);
    let now = w.clock.ms();
    let resolver = w.resolver.clone();
    let new = signed_by(&mut w, &b, &a2, &gid, now);
    let old = signed_by(&mut w, &b, &a2, &gid, old);
    assert_eq!(
        seen(&mut w, &b, &new, &resolver),
        Verification::ApprovalPending
    );
    assert_eq!(
        seen(&mut w, &b, &old, &resolver),
        Verification::CurrentVerified
    );
}

/// What was known stays while the provider is asked again: no mark comes or goes meanwhile.
#[test]
fn an_answer_that_is_awaited_again_changes_nothing() {
    let mut w = World::new();
    let (a, b, gid) = community(&mut w);
    let a2 = w.add_device(ALICE, "a2");
    w.clock.advance(1000);
    let sent = w.clock.ms();
    let gone = signed_by(&mut w, &b, &a2, &gid, sent);
    let r = w.revocation(&a, &[&a2]);
    w.resolver.publish_revocation(r);
    let x = w.add_unapproved_device(ALICE, "ax");
    let bad = signed_by(&mut w, &b, &x, &gid, sent);
    let r = Remote::new(&w);
    seen(&mut w, &b, &bad, &r);
    r.answer();
    let both = |w: &mut World| (seen(w, &b, &gone, &r), seen(w, &b, &bad, &r));
    let known = (Verification::CurrentVerified, Verification::Unapproved);
    assert_eq!(both(&mut w), known);
    // The copy has aged out.
    r.forget_approvals(&ALICE.parse().unwrap());
    w.clock.advance(20_000);
    assert_eq!(both(&mut w), known);
    assert_eq!(r.questions(), 2);
    r.answer();
    assert_eq!(both(&mut w), known);
}

#[test]
fn the_worse_of_a_message_and_its_edit_counts() {
    use Verification::{ApprovalPending, CurrentVerified, RevokedAfter, Unapproved};
    assert_eq!(CurrentVerified.with(Unapproved), Unapproved);
    assert_eq!(Unapproved.with(ApprovalPending), Unapproved);
    assert_eq!(ApprovalPending.with(CurrentVerified), ApprovalPending);
    assert_eq!(RevokedAfter.with(CurrentVerified), RevokedAfter);
}

/// Alice starts fresh with the new device `z`, at the time it is.
fn start_fresh(w: &mut World, z: &DeviceRef) {
    let known = w.resolver.statements(ALICE);
    let root = w.engine(z).approval_root("reset", &known).unwrap();
    w.resolver.publish(root);
}

/// Whoever saw the first root knows which devices were approved under it: the others do not become
/// verified by a fresh start, and nobody is accused by one.
#[test]
fn a_fresh_start_clears_no_earlier_forgery() {
    let mut w = World::new();
    let (a, b, gid) = community(&mut w);
    let (a2, gone) = (w.add_device(ALICE, "a2"), w.add_device(ALICE, "a3"));
    let x = w.add_unapproved_device(ALICE, "ax");
    let root = w.resolver.statements(ALICE).approvals[0].issued_at;
    w.clock.advance(HOUR);
    let sent = w.clock.ms();
    let resolver = w.resolver.clone();
    let good: Vec<_> = [(&a, sent), (&a2, sent), (&gone, sent), (&x, root - 1)]
        .map(|(d, at)| signed_by(&mut w, &b, d, &gid, at))
        .into();
    let bad = signed_by(&mut w, &b, &x, &gid, sent);
    let after = signed_by(&mut w, &b, &gone, &gid, sent + 3 * HOUR);
    // Made now, as nobody sends in a group while the devices in it are looked at again.
    let mut later = Vec::new();
    for (session, hours) in [("az", 5), ("ay", 7)] {
        let z = w.add_unapproved_device(ALICE, session);
        let new = signed_by(&mut w, &b, &z, &gid, sent + hours * HOUR);
        let late = signed_by(&mut w, &b, &x, &gid, sent + hours * HOUR);
        later.push((z, new, late));
    }
    let all = |w: &mut World, r: &dyn CertResolver| {
        for env in &good {
            assert_eq!(seen(w, &b, env, r), Verification::CurrentVerified);
        }
    };
    all(&mut w, &resolver);
    assert_eq!(seen(&mut w, &b, &bad, &resolver), Verification::Unapproved);
    let out = w.revocation(&a, &[&gone]);
    w.resolver.publish_revocation(out);
    all(&mut w, &resolver);
    w.clock.advance(3 * HOUR);
    assert_eq!(
        seen(&mut w, &b, &after, &resolver),
        Verification::Unapproved
    );

    // Twice, as the second one must not forget what the first one knew.
    for (z, new, late) in later {
        w.clock.advance(HOUR);
        start_fresh(&mut w, &z);
        w.clock.advance(HOUR);
        assert_eq!(
            seen(&mut w, &b, &new, &resolver),
            Verification::CurrentVerified
        );
        all(&mut w, &resolver);
        for env in [&bad, &after] {
            assert_eq!(
                seen(&mut w, &b, env, &resolver),
                Verification::ApprovalPending
            );
        }
        // What it signs now is not approved by anybody.
        assert_eq!(seen(&mut w, &b, &late, &resolver), Verification::Unapproved);
    }
    // The same while the provider is silent, without a question about them, and if it hides all.
    let r = Remote::new(&w);
    all(&mut w, &r);
    assert_eq!(seen(&mut w, &b, &bad, &r), Verification::ApprovalPending);
    assert_eq!(r.questions(), 0);
    let served = w.resolver.1.write().unwrap().remove(ALICE).unwrap();
    all(&mut w, &resolver);
    assert_eq!(
        seen(&mut w, &b, &bad, &resolver),
        Verification::ApprovalPending
    );
    w.resolver.1.write().unwrap().insert(ALICE.into(), served);
    // Who never saw the earlier roots cannot tell.
    a_stranger(&mut w, &b);
    all(&mut w, &resolver);
    assert_eq!(
        seen(&mut w, &b, &bad, &resolver),
        Verification::CurrentVerified
    );
}

/// What a version from before this one pinned: no date of a first root, no earlier devices.
#[test]
fn a_pin_of_an_older_version_accuses_nobody_after_a_fresh_start() {
    let mut w = World::new();
    let (a, b, gid) = community(&mut w);
    let x = w.add_unapproved_device(ALICE, "ax");
    let root = w.resolver.statements(ALICE).approvals[0].issued_at;
    w.clock.advance(HOUR);
    let sent = w.clock.ms();
    let resolver = w.resolver.clone();
    let old = signed_by(&mut w, &b, &x, &gid, root - 1);
    let mine = signed_by(&mut w, &b, &a, &gid, sent);
    let bad = signed_by(&mut w, &b, &x, &gid, sent);
    seen(&mut w, &b, &bad, &resolver);
    let fresh = ["ay", "az"].map(|s| w.add_unapproved_device(ALICE, s));
    for without_devices in [false, true] {
        let key = format!("{PIN_PREFIX}{ALICE}");
        let raw = w.engine(&b).storage().get(&key).unwrap().unwrap();
        let mut pin: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        let fields = pin.as_object_mut().unwrap();
        fields.remove("first");
        fields.remove("earlier");
        if without_devices {
            fields.remove("devices");
        }
        let raw = serde_json::to_vec(&pin).unwrap();
        w.engine(&b).storage().put(&key, &raw).unwrap();
        w.clock.advance(HOUR);
        start_fresh(&mut w, &fresh[usize::from(without_devices)]);
        let mut see = |env| seen(&mut w, &b, env, &resolver);
        assert_eq!(see(&old), Verification::CurrentVerified);
        if without_devices {
            // Its root was the one after the message: from before the approvals, for all it knows.
            assert_eq!(see(&mine), Verification::CurrentVerified);
        } else {
            assert_eq!(see(&mine), Verification::CurrentVerified);
            assert_eq!(see(&bad), Verification::ApprovalPending);
        }
    }
}

/// S2: the statements are hashed when they come, not for each message.
#[test]
fn many_messages_cost_no_more_than_one() {
    let mut w = World::new();
    let (_, b, gid) = community(&mut w);
    let x = w.add_unapproved_device(ALICE, "ax");
    let r = Remote::new(&w);
    let now = w.clock.ms() + 1;
    let page: Vec<_> = (0..30)
        .map(|i| signed_by(&mut w, &b, &x, &gid, now + i))
        .collect();
    w.clock.advance(HOUR);
    let mut signers = Vec::new();
    for env in page {
        let Decrypted::Ready(ready) = w.engine(&b).decrypt(&env, &r) else {
            panic!()
        };
        signers.push(ready.signer);
    }
    r.answer();
    let before = crate::approval::hashed();
    let states = w.engine(&b).sender_states(&signers, &r);
    assert_eq!(states, vec![SenderState::Unapproved; 30]);
    for signer in &signers {
        assert_eq!(
            w.engine(&b).sender_state(signer, &r),
            SenderState::Unapproved
        );
    }
    assert_eq!(crate::approval::hashed() - before, 1);
}

/// S2: with a sign-out between any two messages each of them would need a look of its own.
#[test]
fn judging_the_past_has_a_limit() {
    let mut w = World::new();
    let (a, b, gid) = community(&mut w);
    let x = w.add_unapproved_device(ALICE, "ax");
    let resolver = w.resolver.clone();
    let mut signers = Vec::new();
    for _ in 0..100 {
        let r = w.revocation(&x, &[&a]);
        w.resolver.publish_revocation(r);
        w.clock.advance(1000);
        let at = w.clock.ms() + HOUR;
        let env = signed_by(&mut w, &b, &x, &gid, at);
        let Decrypted::Ready(ready) = w.engine(&b).decrypt(&env, &resolver) else {
            panic!()
        };
        signers.push(ready.signer);
    }
    w.clock.advance(2 * HOUR);
    let before = crate::approval::evaluated();
    let states = w.engine(&b).sender_states(&signers, &resolver);
    assert!(crate::approval::evaluated() - before < 80);
    assert!(!states.contains(&SenderState::Approved));
    assert!(states.contains(&SenderState::Unapproved));
}
