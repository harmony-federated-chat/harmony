// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! What a hostile host or home server can try with groups (§4.2.7, §4.3.7). The attacker's
//! devices run the same engine with its own checks off (`lax`).

#![allow(clippy::many_single_char_names)]

#[path = "../../tests/common/mod.rs"]
pub(super) mod common;

use super::*;
use crate::{ApprovalStatus, ChannelGroup};
use common::{Ev, World, dref, host_of};

pub(super) const COMMUNITY: &str = "01JE7R2V0000000000000000AA";
const GENERAL: &str = "01JE7R5C0000000000000000GN";
const DM: &str = "01JE7R5C0000000000000000DM";
pub(super) const ALICE: &str = "alice@a.example";
pub(super) const BOB: &str = "bob@b.example";
const MALLORY: &str = "mallory@evil.example";

pub(super) fn is_refused<T: std::fmt::Debug>(r: &Result<T, E2eeError>) -> bool {
    matches!(r, Err(E2eeError::NotApproved(_)))
}

/// The device that holds the group.
pub(super) fn held(w: &mut World, d: &DeviceRef, gid: &B64) -> Option<DeviceRef> {
    w.engine(d).held_by(gid).map(|h| h.device)
}

fn info(w: &World, gid: &B64) -> (Group, GroupInfoResponse) {
    let hg = w.host.group(gid);
    (
        hg.group.clone(),
        GroupInfoResponse {
            epoch: hg.group.epoch,
            group_info: hg.group_info.clone(),
        },
    )
}

fn join(
    w: &mut World,
    d: &DeviceRef,
    gid: &B64,
    host: &str,
    kind: CommitKind,
) -> Result<CommitRequest, E2eeError> {
    let (group, info) = info(w, gid);
    let resolver = w.resolver.clone();
    w.engine(d)
        .external_join(host, &group, &info, kind, &resolver)
}

/// The next commit in the device's inbox.
fn next_commit(w: &mut World, d: &DeviceRef) -> CommitEvent {
    loop {
        match w.dev(d).inbox.pop_front() {
            Some(Ev::Commit(c)) => return c,
            Some(_) => {}
            None => panic!("no commit"),
        }
    }
}

fn process(w: &mut World, d: &DeviceRef, c: &CommitEvent) -> Result<CommitOutcome, E2eeError> {
    let resolver = w.resolver.clone();
    w.engine(d).process_commit(c, &resolver)
}

pub(super) fn say(w: &mut World, d: &DeviceRef, gid: &B64) -> Result<Envelope, E2eeError> {
    let expected = w.expected(GENERAL, gid);
    say_in(w, d, gid, GENERAL, &expected)
}

fn say_in(
    w: &mut World,
    d: &DeviceRef,
    gid: &B64,
    channel: &str,
    expected: &ChannelGroup,
) -> Result<Envelope, E2eeError> {
    w.engine(d).encrypt(
        EnvelopeDraft::message(
            channel,
            gid,
            serde_json::json!({ "text": "hi", "format": "markdown", "reply_to": null,
                "attachments": [], "embeds": [], "silent": false,
                "mentions": { "users": [], "roles": [], "everyone": false } }),
        ),
        expected,
    )
}

pub(super) fn approve(w: &mut World, by: &DeviceRef, d: &DeviceRef) {
    let subject = w.engine(d).identity_key();
    let st = w
        .engine(by)
        .approve_device(&d.session_id, &subject, "prompt")
        .unwrap();
    w.resolver.publish(st);
}

/// Alice's a1 and bob's b1 in a community's group.
pub(super) fn community(w: &mut World) -> (DeviceRef, DeviceRef, B64) {
    let a = w.add_device(ALICE, "a1");
    let b = w.add_device(BOB, "b1");
    let gid = w.create_group(&a, GroupKind::Scope, Some(COMMUNITY), None);
    w.bind_channel(GENERAL, &gid);
    w.reconcile(&gid, &a, std::slice::from_ref(&b), &[], false);
    w.pump();
    (a, b, gid)
}

/// E1: only the own home server has a personal group for the user, and only theirs.
#[test]
fn a_personal_group_of_another_host_or_actor_is_refused() {
    let mut w = World::new();
    let a = w.add_device(ALICE, "a1");
    let m = w.add_device(MALLORY, "m1");
    let evil = w.create_group(&m, GroupKind::Personal, None, None);
    let refused = join(&mut w, &a, &evil, "evil.example", CommitKind::ExternalJoin);
    assert!(
        matches!(refused, Err(E2eeError::GroupMismatch)),
        "{refused:?}"
    );
    assert_eq!(w.engine(&a).group_epoch(&evil), None);
    assert_eq!(w.engine(&a).personal_group(), None);
    // Nor by a Welcome.
    w.engine(&m).lax = true;
    w.reconcile(&evil, &m, std::slice::from_ref(&a), &[], false);
    let Some(Ev::Welcome(item)) = w.dev(&a).inbox.pop_front() else {
        panic!("no welcome")
    };
    let group = w.host.group(&evil).group.clone();
    let resolver = w.resolver.clone();
    let refused = w
        .engine(&a)
        .process_welcome("evil.example", &item, &group, &resolver);
    assert!(
        matches!(refused, Err(E2eeError::GroupMismatch)),
        "{refused:?}"
    );
    assert_eq!(w.engine(&a).group_epoch(&evil), None);
    // Nor does the device make one there.
    let lease = GroupNeeded {
        lease_id: "l".into(),
        kind: GroupKind::Personal,
        community_id: None,
        scope_id: None,
        channel_id: None,
        expires_at: u64::MAX,
    };
    let refused = w.engine(&a).create_group("evil.example", &lease);
    assert!(
        matches!(refused, Err(E2eeError::GroupMismatch)),
        "{refused:?}"
    );
}

/// E1: a leaf of somebody else in the personal group: its commit is refused, nobody joins such
/// a group, and no keys go out.
#[test]
fn a_personal_group_takes_no_leaf_of_another_actor() {
    let mut w = World::new();
    let a1 = w.add_device(ALICE, "a1");
    let a2 = w.add_device(ALICE, "a2");
    let m = w.add_device(MALLORY, "m1");
    w.engine(&a1).vault_create().unwrap();
    let resolver = w.resolver.clone();
    w.engine(&a1).rotate_request_key(&resolver).unwrap();
    let gid = w.create_group(&a1, GroupKind::Personal, None, None);
    w.engine(&m).lax = true;
    w.external_join(&m, &gid, CommitKind::ExternalJoin);
    let c = next_commit(&mut w, &a1);
    let refused = process(&mut w, &a1, &c);
    assert!(is_refused(&refused), "{refused:?}");
    assert_eq!(w.engine(&a1).group_epoch(&gid), Some(0));
    let resolver = w.resolver.clone();
    let shared = w.engine(&a1).request_key_share(&resolver).unwrap();
    assert_eq!(shared, Vec::new());
    let refused = join(&mut w, &a2, &gid, "a.example", CommitKind::ExternalJoin);
    assert!(is_refused(&refused), "{refused:?}");
    assert_eq!(w.engine(&a2).group_epoch(&gid), None);
}

/// E1: the keys wait until every leaf of the personal group is an approved own device. The
/// case is honest: the user started fresh, and the old device is still a member.
#[test]
fn a_device_sync_waits_until_all_leaves_are_approved() {
    let mut w = World::new();
    let old = w.add_device(ALICE, "a1");
    let gid = w.create_group(&old, GroupKind::Personal, None, None);
    w.clock.advance(1000);
    let new = w.add_unapproved_device(ALICE, "a2");
    let known = w.resolver.statements(ALICE);
    let root = w.engine(&new).approval_root("reset", &known).unwrap();
    w.resolver.publish(root);
    w.engine(&new).vault_create().unwrap();
    // Alone in there with the old device, the new one has to join to be able to remove it.
    w.external_join(&new, &gid, CommitKind::ExternalJoin);
    w.dev(&new).inbox.clear();
    assert!(held(&mut w, &new, &gid).is_some());
    let third = w.add_unapproved_device(ALICE, "a3");
    approve(&mut w, &new, &third);
    w.reconcile(&gid, &new, std::slice::from_ref(&third), &[], false)
        .unwrap();
    let synced = |w: &mut World| w.dev(&third).inbox.iter().any(|e| matches!(e, Ev::App(_)));
    assert!(!synced(&mut w), "the old device could read it");
    w.reconcile(&gid, &new, &[], std::slice::from_ref(&old), false)
        .unwrap();
    assert_eq!(held(&mut w, &new, &gid), None);
    assert!(synced(&mut w), "it goes out once the old device is gone");
}

/// E2: after refusing a commit the device stays where it is, sends nothing and does not join
/// the group again while the refused device is in it. An approval ends that.
#[test]
fn a_refused_device_is_not_let_in_by_a_resync() {
    let mut w = World::new();
    let (_, b, gid) = community(&mut w);
    let epoch = w.engine(&b).group_epoch(&gid).unwrap();
    let x = w.add_unapproved_device(ALICE, "ax");
    w.external_join(&x, &gid, CommitKind::ExternalJoin);
    let c = next_commit(&mut w, &b);
    assert!(is_refused(&process(&mut w, &b, &c)));
    let sent = say(&mut w, &b, &gid);
    assert!(is_refused(&sent), "{sent:?}");
    let joined = join(&mut w, &b, &gid, common::HOST, CommitKind::Resync);
    assert!(is_refused(&joined), "{joined:?}");
    assert_eq!(w.engine(&b).group_epoch(&gid), Some(epoch), "it stays");
    assert_eq!(held(&mut w, &b, &gid), Some(x.clone()));
    // Alice approves the device after all.
    approve(&mut w, &dref(ALICE, "a1"), &x);
    process(&mut w, &b, &c).unwrap();
    assert_eq!(held(&mut w, &b, &gid), None);
    say(&mut w, &b, &gid).unwrap();
}

/// E2: once the refused device is out of the group, the group can be joined again.
#[test]
fn a_group_recovers_when_the_refused_device_is_removed() {
    let mut w = World::new();
    let (a, b, gid) = community(&mut w);
    let x = w.add_unapproved_device(ALICE, "ax");
    w.external_join(&x, &gid, CommitKind::ExternalJoin);
    let c = next_commit(&mut w, &b);
    assert!(is_refused(&process(&mut w, &b, &c)));
    // Another member runs an older version, which let the device in.
    w.engine(&a).lax = true;
    let c = next_commit(&mut w, &a);
    process(&mut w, &a, &c).unwrap();
    w.reconcile(&gid, &a, &[], std::slice::from_ref(&x), false)
        .unwrap();
    let req = join(&mut w, &b, &gid, common::HOST, CommitKind::Resync).unwrap();
    w.host.post_commit(&req, &b).unwrap();
    w.engine(&b)
        .external_join_accepted(&gid, &req.commit)
        .unwrap();
    assert_eq!(held(&mut w, &b, &gid), None);
    say(&mut w, &b, &gid).unwrap();
}

/// E2: a tree that holds an unapproved device from the start, by a Welcome and by a
/// `GroupInfo`: nothing is sent in that group until the device is gone.
#[test]
fn nothing_is_sent_in_a_group_that_came_with_an_unapproved_device() {
    for welcome in [true, false] {
        let mut w = World::new();
        let a = w.add_device(ALICE, "a1");
        let b = w.add_device(BOB, "b1");
        let gid = w.create_group(&a, GroupKind::Scope, Some(COMMUNITY), None);
        w.bind_channel(GENERAL, &gid);
        w.engine(&a).lax = true;
        let x = w.add_unapproved_device(ALICE, "ax");
        w.external_join(&x, &gid, CommitKind::ExternalJoin);
        w.pump();
        if welcome {
            w.reconcile(&gid, &a, std::slice::from_ref(&b), &[], false)
                .unwrap();
        } else {
            w.external_join(&b, &gid, CommitKind::ExternalJoin);
        }
        w.pump();
        assert_eq!(held(&mut w, &b, &gid), Some(x.clone()));
        let sent = say(&mut w, &b, &gid);
        assert!(is_refused(&sent), "welcome {welcome}: {sent:?}");
        w.reconcile(&gid, &a, &[], std::slice::from_ref(&x), false)
            .unwrap();
        w.pump();
        say(&mut w, &b, &gid).unwrap();
    }
}

/// E2: a device that has seen its actor's root never migrates again, whatever the server says,
/// and a migration takes only the devices that were there before.
#[test]
fn the_migration_runs_once_and_takes_only_the_old_devices() {
    let mut w = World::new();
    let a1 = w.add_device(ALICE, "a1");
    let a2 = w.add_device(ALICE, "a2");
    let gid = w.create_group(&a1, GroupKind::Personal, None, None);
    w.reconcile(&gid, &a1, std::slice::from_ref(&a2), &[], false);
    w.pump();
    w.resolver.1.write().unwrap().clear();
    w.before_approvals(&a1);
    assert_eq!(w.status(&a1), ApprovalStatus::NoRoot);
    // A device that came after the update is not migrated.
    let x = w.add_unapproved_device(ALICE, "ax");
    w.engine(&a1).lax = true;
    w.external_join(&x, &gid, CommitKind::ExternalJoin);
    let c = next_commit(&mut w, &a1);
    process(&mut w, &a1, &c).unwrap();
    w.engine(&a1).lax = false;
    let resolver = w.resolver.clone();
    let statements = w.engine(&a1).migration_statements(&resolver).unwrap();
    let named: Vec<_> = statements
        .iter()
        .map(|s| s.session_id.clone().unwrap())
        .collect();
    assert_eq!(named, ["a1", "a2"]);
    for st in statements {
        w.resolver.publish(st);
    }
    assert_eq!(w.status(&a1), ApprovalStatus::Approved);
    assert_eq!(w.status(&x), ApprovalStatus::Waiting);
    // The server forgets everything: no second migration, on either device.
    w.resolver.1.write().unwrap().clear();
    assert_eq!(w.status(&a1), ApprovalStatus::Waiting);
    assert_eq!(w.status(&x), ApprovalStatus::Waiting);
    let again = w.engine(&a1).migration_statements(&resolver);
    assert!(is_refused(&again), "{again:?}");
}

/// Existing groups with members from before approvals keep working: for those who are in, after
/// the update, and for somebody who joins and has never seen the actor.
#[test]
fn members_from_before_approvals_stay_accepted() {
    let mut w = World::new();
    let (a, b, gid) = community(&mut w);
    w.resolver.1.write().unwrap().remove(ALICE);
    w.before_approvals(&b);
    // Bob loses his state and joins again: he knows alice's device.
    w.external_join(&b, &gid, CommitKind::Resync);
    assert_eq!(held(&mut w, &b, &gid), None);
    say(&mut w, &b, &gid).unwrap();
    // Carol has never seen alice: trust on first use, as for a root.
    let c = w.add_device("carol@c.example", "c1");
    w.external_join(&c, &gid, CommitKind::ExternalJoin);
    assert_eq!(held(&mut w, &c, &gid), None);
    say(&mut w, &c, &gid).unwrap();
    // Another device of alice that turns up later is not covered.
    let x = w.add_unapproved_device(ALICE, "ax");
    w.external_join(&x, &gid, CommitKind::ExternalJoin);
    w.dev(&c).inbox.retain(|e| matches!(e, Ev::Commit(_)));
    while let Some(Ev::Commit(e)) = w.dev(&c).inbox.pop_front() {
        let r = process(&mut w, &c, &e);
        assert!(r.is_ok() || is_refused(&r), "{r:?}");
    }
    assert_eq!(held(&mut w, &c, &gid), Some(x));
    assert_eq!(host_of(GroupKind::Scope, None), common::HOST);
    let _ = a;
}

/// An actor known with a root who suddenly has none: a rollback, not an old account.
#[test]
fn an_empty_approvals_answer_after_a_root_is_a_rollback() {
    let mut w = World::new();
    let (_, b, gid) = community(&mut w);
    let c = w.add_device("carol@c.example", "c1");
    w.reconcile(&gid, &b, std::slice::from_ref(&c), &[], false);
    w.pump();
    // Bob checked carol when he added her. The next group holds a device of hers and no root.
    w.resolver.1.write().unwrap().remove("carol@c.example");
    let x = w.add_unapproved_device("carol@c.example", "cx");
    let other = w.create_group(&x, GroupKind::Scope, Some(COMMUNITY), None);
    w.external_join(&b, &other, CommitKind::ExternalJoin);
    assert_eq!(held(&mut w, &b, &other), Some(x));
}

fn is_mismatch<T: std::fmt::Debug>(r: &Result<T, E2eeError>) -> bool {
    matches!(r, Err(E2eeError::GroupMismatch))
}

/// Alice's DM with bob, beside their community with mallory in it.
fn dm_and_community(w: &mut World) -> (DeviceRef, DeviceRef, B64, B64) {
    let (a, b, community) = community(w);
    let m = w.add_device(MALLORY, "m1");
    w.reconcile(&community, &a, std::slice::from_ref(&m), &[], false);
    let dm = w.create_group(&a, GroupKind::Dm, None, Some(DM));
    w.bind_channel(DM, &dm);
    w.reconcile(&dm, &a, std::slice::from_ref(&b), &[], false);
    w.pump();
    (a, b, dm, community)
}

fn wants(w: &World, group: &B64, channel: &str, keys: &B64, by: &DeviceRef) -> HistoryRequestEvent {
    HistoryRequestEvent {
        request_id: "r".into(),
        requester: by.clone(),
        channel_id: channel.into(),
        group_id: group.clone(),
        entries: (0..=w.host.group(keys).group.epoch)
            .map(|epoch| crate::wire::EpochRef {
                group_id: keys.clone(),
                epoch,
            })
            .collect(),
    }
}

/// E3: the host names another group for a channel.
#[test]
fn nothing_is_encrypted_for_a_channel_in_a_group_that_is_not_its() {
    let mut w = World::new();
    let (a, _, dm, community) = dm_and_community(&mut w);
    let as_dm = w.expected(DM, &dm);
    // The DM redirected to the community, for messages, reactions and calls.
    let r = say_in(&mut w, &a, &community, DM, &as_dm);
    assert!(is_mismatch(&r), "{r:?}");
    let target = say_in(&mut w, &a, &dm, DM, &as_dm).unwrap();
    let r = w
        .engine(&a)
        .react(&community, &target, &Emoji::parse("x"), &as_dm);
    assert!(is_mismatch(&r), "{r:?}");
    let r = w.engine(&a).media_secret(&community, &as_dm);
    assert!(is_mismatch(&r), "{r:?}");
    // The target of a reaction is of the channel it is made in.
    let general = w.expected(GENERAL, &community);
    let r = w
        .engine(&a)
        .react(&community, &target, &Emoji::parse("x"), &general);
    assert!(is_mismatch(&r), "{r:?}");
    // Another scope, community or host.
    let scope = general.scope.clone().unwrap();
    for wrong in [
        ChannelGroup::scope(&general.host, GENERAL, &scope.0, B64(vec![1; 32])),
        ChannelGroup::scope(&general.host, GENERAL, "01OTHER", scope.1.clone()),
        ChannelGroup::scope("evil.example", GENERAL, &scope.0, scope.1.clone()),
        ChannelGroup::dm(&general.host, GENERAL, [], false),
    ] {
        let r = say_in(&mut w, &a, &community, GENERAL, &wrong);
        assert!(is_mismatch(&r), "{wrong:?}: {r:?}");
    }
    say(&mut w, &a, &community).unwrap();
}

/// G3: who can read a channel is said for its own group only, this actor included.
#[test]
fn the_readers_of_a_channel_come_from_its_own_group_only() {
    let mut w = World::new();
    let (a, _, dm, community) = dm_and_community(&mut w);
    let general = w.expected(GENERAL, &community);
    let readers = w.engine(&a).readers(&community, &general).unwrap();
    assert_eq!(
        readers.into_iter().collect::<Vec<_>>(),
        [ALICE, BOB, MALLORY]
    );
    // The host names a group of something else for the channel, or one this device is not in.
    assert_eq!(w.engine(&a).readers(&dm, &general), None);
    assert_eq!(w.engine(&a).readers(&B64(vec![9; 16]), &general), None);
}

/// E3: the host shows the DM as a channel of the community, now or after a restart.
#[test]
fn a_dm_does_not_become_a_channel() {
    let mut w = World::new();
    let (a, _, dm, community) = dm_and_community(&mut w);
    let as_dm = w.expected(DM, &dm);
    say_in(&mut w, &a, &dm, DM, &as_dm).unwrap();
    let as_channel = w.expected(DM, &community);
    let r = say_in(&mut w, &a, &community, DM, &as_channel);
    assert!(is_mismatch(&r), "{r:?}");
    let store = crate::MemoryStore::import(&w.engine(&a).storage().export().unwrap()).unwrap();
    let clock = w.clock.clone();
    w.dev(&a).engine = E2eeEngine::load(store, Box::new(clock)).unwrap();
    let r = say_in(&mut w, &a, &community, DM, &as_channel);
    assert!(is_mismatch(&r), "{r:?}");
}

/// E4: the host asks for the DM's keys for a member of the community.
#[test]
fn a_dms_keys_are_not_answered_in_another_group() {
    let mut w = World::new();
    let (a, b, dm, community) = dm_and_community(&mut w);
    let m = dref(MALLORY, "m1");
    let as_dm = w.expected(DM, &dm);
    let ev = wants(&w, &community, DM, &dm, &m);
    let r = w.engine(&a).answer_history_request(&ev, &as_dm);
    assert!(is_mismatch(&r), "{r:?}");
    // The DM shown as a channel of the community: neither while the group is there nor when it
    // is forgotten. Alice never wrote in it.
    let as_channel = w.expected(DM, &community);
    let r = w.engine(&a).answer_history_request(&ev, &as_channel);
    assert_eq!(r.unwrap(), Vec::new());
    w.engine(&a).forget_group(&dm).unwrap();
    let r = w.engine(&a).answer_history_request(&ev, &as_channel);
    assert_eq!(r.unwrap(), Vec::new());
    // Nor for somebody who is not in the DM.
    let ev = wants(&w, &dm, DM, &dm, &m);
    let r = w.engine(&b).answer_history_request(&ev, &as_dm);
    assert!(matches!(r, Err(E2eeError::NotMember)), "{r:?}");
}

/// E4: another host has a channel with the same id, or a group with the same id.
#[test]
fn keys_stay_with_their_host() {
    let mut w = World::new();
    let (a, _, gid) = community(&mut w);
    w.send(&a, GENERAL, "secret");
    let lease = scope_lease();
    let evil = w.engine(&a).create_group("evil.example", &lease).unwrap();
    let there = ChannelGroup::scope("evil.example", GENERAL, COMMUNITY, B64(vec![0xAB; 32]));
    let ev = wants(&w, &evil.group_id, GENERAL, &gid, &a);
    let r = w.engine(&a).answer_history_request(&ev, &there);
    assert!(!matches!(&r, Ok(m) if !m.is_empty()), "{r:?}");
    // The host says the group of the other host is its own.
    w.engine(&a).forget_group(&gid).unwrap();
    let refused = join(&mut w, &a, &gid, "evil.example", CommitKind::ExternalJoin);
    assert!(is_mismatch(&refused), "{refused:?}");
}

/// E4, honest: after a permission change the channel has another group. The keys of the old one
/// are still shared, by a device that forgot it and by one that has them from the vault only.
#[test]
fn keys_of_a_channels_older_groups_are_still_shared() {
    let mut w = World::new();
    let (a, b, old) = community(&mut w);
    let first = w.send(&a, GENERAL, "before");
    w.engine(&a).vault_create().unwrap();
    let new = w.create_group(&a, GroupKind::Scope, Some(COMMUNITY), None);
    w.bind_channel(GENERAL, &new);
    let c = w.add_device("carol@c.example", "c1");
    w.reconcile(&new, &a, &[b.clone(), c.clone()], &[], false);
    w.pump();
    let expected = w.expected(GENERAL, &new);
    let mut ev = wants(&w, &new, GENERAL, &old, &c);
    ev.entries.retain(|e| e.epoch == first.epoch);
    w.engine(&a).forget_group(&old).unwrap();
    let r = w.engine(&a).answer_history_request(&ev, &expected);
    assert_eq!(r.unwrap().len(), 1);

    // Bob's keys as an older version put them into the vault: without the group's home.
    w.engine(&b).forget_group(&old).unwrap();
    let homes = w.engine(&b).storage().scan("home/").unwrap();
    for (k, _) in homes {
        w.engine(&b).storage().delete(&k).unwrap();
    }
    // Unknown whose they are, until the channel was used here.
    let r = w.engine(&b).answer_history_request(&ev, &expected);
    assert_eq!(r.unwrap(), Vec::new());
    let env = w.send(&a, GENERAL, "after");
    let resolver = w.resolver.clone();
    assert!(matches!(
        w.engine(&b).decrypt(&env, &resolver),
        Decrypted::Ready(_)
    ));
    let r = w.engine(&b).answer_history_request(&ev, &expected);
    assert_eq!(r.unwrap().len(), 1);

    // A new vault carries the home along.
    let batch = w.engine(&a).vault_records_to_upload().unwrap();
    let (key, record) = (w.engine(&a).vault_key32().unwrap(), &batch.records[0]);
    let keys = crate::vault::open_record(&key.0, &key.1, record).unwrap();
    let home = keys
        .iter()
        .find(|k| k.group_id == old)
        .unwrap()
        .home
        .clone();
    assert_eq!(home.unwrap().community_id.as_deref(), Some(COMMUNITY));
}

/// `b` joins a group whose tree holds alice's unapproved `ax`: it is held.
fn joined_held(w: &mut World) -> (DeviceRef, DeviceRef, DeviceRef, B64) {
    let a = w.add_device(ALICE, "a1");
    let b = w.add_device(BOB, "b1");
    let gid = w.create_group(&a, GroupKind::Scope, Some(COMMUNITY), None);
    w.bind_channel(GENERAL, &gid);
    w.engine(&a).lax = true;
    let x = w.add_unapproved_device(ALICE, "ax");
    w.external_join(&x, &gid, CommitKind::ExternalJoin);
    w.pump();
    w.external_join(&b, &gid, CommitKind::ExternalJoin);
    w.pump();
    assert_eq!(held(w, &b, &gid), Some(x.clone()));
    (a, b, x, gid)
}

/// A commit whose update path gives the device's leaf a new MLS key, with a credential it
/// signed itself.
fn rekey(w: &mut World, d: &DeviceRef, gid: &B64) -> CommitRequest {
    let e = w.engine(d);
    let mut group = e.active_group(gid).unwrap();
    let mut record = e.record(gid).unwrap();
    let old = e.signer(&record.mls_key).unwrap();
    e.rotate_mls_key().unwrap();
    let new = e.signer(&e.device.mls_key).unwrap();
    let bundle = group
        .commit_builder()
        .force_self_update(true)
        .load_psks(e.storage.mls())
        .unwrap()
        .create_group_info(true)
        .use_ratchet_tree_extension(true)
        .build_with_new_signer(
            &e.crypto,
            &e.crypto,
            &old,
            openmls::credentials::NewSignerBundle {
                signer: &new,
                credential_with_key: e.credential_with_key().unwrap(),
            },
            |_| true,
        )
        .unwrap()
        .stage_commit(&e.provider())
        .unwrap();
    let commit = mls_out_bytes(bundle.commit()).unwrap();
    let info = bundle.group_info().cloned().unwrap();
    record.pending_commit = Some(commit.clone());
    e.save_record(&record).unwrap();
    CommitRequest {
        group_id: gid.clone(),
        epoch: group.epoch().as_u64(),
        kind: CommitKind::Update,
        lease_id: None,
        commit,
        group_info: mls_out_bytes(&MlsMessageOut::from(info)).unwrap(),
        welcome: None,
    }
}

/// H2: an update path with a new MLS key does not release the group.
#[test]
fn a_held_device_with_a_new_key_still_holds_the_group() {
    let mut w = World::new();
    let (a, b, x, gid) = joined_held(&mut w);
    let req = rekey(&mut w, &x, &gid);
    w.post_and_deliver(&req, &x, &[], &[], &[]).unwrap();
    w.pump();
    let epoch = w.host.group(&gid).group.epoch;
    assert_eq!(w.engine(&b).group_epoch(&gid), Some(epoch));
    assert_eq!(held(&mut w, &b, &gid), Some(x.clone()));
    let sent = say(&mut w, &b, &gid);
    assert!(is_refused(&sent), "{sent:?}");
    // The honest one may do the same, and the removal frees the group.
    let req = rekey(&mut w, &a, &gid);
    w.post_and_deliver(&req, &a, &[], &[], &[]).unwrap();
    w.pump();
    w.reconcile(&gid, &a, &[], &[x], false).unwrap();
    w.pump();
    say(&mut w, &b, &gid).unwrap();
}

/// H2: an update path that names another device of the same user.
#[test]
fn a_leaf_does_not_become_another_device() {
    let mut w = World::new();
    let (a, b, gid) = community(&mut w);
    let a2 = w.add_device(ALICE, "a2");
    let (identity, cert) = w.identities[&a2].clone();
    let e = w.engine(&a);
    e.identity = identity;
    e.cert = cert;
    let req = rekey(&mut w, &a, &gid);
    w.host.post_commit(&req, &a).unwrap();
    let c = w.host.group(&gid).commits.last().unwrap().clone();
    let r = process(&mut w, &b, &c);
    assert!(is_refused(&r), "{r:?}");
}

/// The device proposes an update of its own leaf, for another device if its identity was changed.
fn propose_update(w: &mut World, d: &DeviceRef, gid: &B64) -> CommitEvent {
    let e = w.engine(d);
    let mut group = e.active_group(gid).unwrap();
    let old = e.signer(&e.record(gid).unwrap().mls_key).unwrap();
    e.rotate_mls_key().unwrap();
    let new = e.signer(&e.device.mls_key).unwrap();
    let epoch = group.epoch().as_u64();
    let (proposal, _) = group
        .propose_self_update_with_new_signer(
            &e.provider(),
            &old,
            openmls::credentials::NewSignerBundle {
                signer: &new,
                credential_with_key: e.credential_with_key().unwrap(),
            },
            LeafNodeParameters::default(),
        )
        .unwrap();
    CommitEvent {
        group_id: gid.clone(),
        epoch: epoch + 1,
        commit: mls_out_bytes(&proposal).unwrap(),
        ..w.host.group(gid).commits.last().unwrap().clone()
    }
}

/// E14: the same with an `Update` proposal instead of an update path. One for the own device is
/// taken.
#[test]
fn a_proposal_does_not_make_a_leaf_another_device() {
    let mut w = World::new();
    let (a, b, gid) = community(&mut w);
    let c = propose_update(&mut w, &a, &gid);
    let r = process(&mut w, &b, &c);
    assert!(matches!(r, Ok(CommitOutcome::ProposalStored)), "{r:?}");

    let mut w = World::new();
    let (a, b, gid) = community(&mut w);
    let a2 = w.add_device(ALICE, "a2");
    let (identity, cert) = w.identities[&a2].clone();
    let e = w.engine(&a);
    e.identity = identity;
    e.cert = cert;
    let c = propose_update(&mut w, &a, &gid);
    let r = process(&mut w, &b, &c);
    assert!(is_refused(&r), "{r:?}");
}

/// Alice's a1 and a2 in her personal group and, with bob, in a community's group.
fn two_devices(w: &mut World) -> (DeviceRef, DeviceRef, DeviceRef, B64, B64) {
    let (a1, b, gid) = community(w);
    let personal = w.create_group(&a1, GroupKind::Personal, None, None);
    let a2 = w.add_device(ALICE, "a2");
    w.external_join(&a2, &personal, CommitKind::ExternalJoin);
    w.external_join(&a2, &gid, CommitKind::ExternalJoin);
    w.pump();
    (a1, a2, b, personal, gid)
}

/// `from` sends `to` a device sync with these keys.
fn plant(w: &mut World, from: &DeviceRef, to: &DeviceRef, personal: &B64, keys: Vec<SyncKey>) {
    let e = w.engine(from);
    let mut group = e.active_group(personal).unwrap();
    let body = AppBody::DeviceSync {
        part: 0,
        last: true,
        vault: None,
        keys,
        request_key: None,
    };
    let sync = e
        .app_message(&mut group, &body, vec![to.clone()], None, None)
        .unwrap();
    w.route_app(from, &sync);
    w.pump();
}

fn sync_key(gid: &B64, epoch: u64, key: [u8; 32]) -> SyncKey {
    SyncKey {
        group_id: gid.clone(),
        epoch,
        channel_id: None,
        key: B64(key.to_vec()),
        home: None,
    }
}

/// A message of `d` as it would be at `epoch`, sealed with `key`.
fn sealed_ahead(w: &mut World, d: &DeviceRef, gid: &B64, epoch: u64, key: [u8; 32]) -> Envelope {
    let mut env = say(w, d, gid).unwrap();
    let ck = w.engine(d).key_of(&env).unwrap();
    let (_, content) = crate::content::open_content(&env, &ck).unwrap();
    env.epoch = epoch;
    let ck = channel_key(&key, GENERAL);
    seal_content(&mut env, &content, &ck, [9; 24]).unwrap();
    env.sign_outer(&w.identities[d].0).unwrap();
    env
}

fn holds(w: &mut World, d: &DeviceRef, key: [u8; 32]) -> bool {
    (w.engine(d).trusted_keys().unwrap().iter()).any(|(_, s)| s.entry.key.as_slice() == key)
}

/// E8: keys for epochs to come, from a device sync or the vault, are not used, neither before nor
/// after the group gets there.
#[test]
fn a_synced_key_for_a_later_epoch_is_not_used() {
    for from_vault in [false, true] {
        let mut w = World::new();
        let (a1, a2, b, personal, gid) = two_devices(&mut w);
        let now = w.host.group(&gid).group.epoch;
        let keys = (now..now + 4).map(|e| sync_key(&gid, e, [7; 32]));
        if from_vault {
            for k in keys {
                let entry = HistoryKeyEntry {
                    group_id: k.group_id,
                    epoch: k.epoch,
                    channel_id: None,
                    key: k.key,
                    source: KeySource::Vault,
                    added_at: 1,
                    home: None,
                };
                w.engine(&a2).store_own_key(entry, None).unwrap();
            }
        } else {
            let keys = keys.collect();
            plant(&mut w, &a1, &a2, &personal, keys);
        }
        let resolver = w.resolver.clone();
        assert!(!holds(&mut w, &a2, [7; 32]), "a planted key is passed on");
        assert_eq!(w.engine(&a2).history_key(GENERAL, &gid, now + 1), None);
        let ahead = sealed_ahead(&mut w, &a1, &gid, now + 1, [7; 32]);
        assert_eq!(
            w.engine(&a2).decrypt(&ahead, &resolver),
            Decrypted::PendingEpoch
        );
        // The group gets there: the derived key is the one that counts.
        w.reconcile(&gid, &b, &[], &[], true).unwrap();
        w.pump();
        assert_eq!(w.engine(&a2).group_epoch(&gid), Some(now + 1));
        let right = w.engine(&b).history_key(GENERAL, &gid, now + 1).unwrap();
        assert_eq!(
            w.engine(&a2).history_key(GENERAL, &gid, now + 1),
            Some(right)
        );
        assert!(!holds(&mut w, &a2, [7; 32]), "a planted key is passed on");
        let sent = say(&mut w, &a2, &gid).unwrap();
        let read = w.engine(&b).decrypt(&sent, &resolver);
        assert!(matches!(read, Decrypted::Ready(_)), "{read:?}");
    }
}

/// E8: what the own group said is not put in doubt by what comes later.
#[test]
fn a_derived_key_wins_over_one_that_comes_later() {
    let mut w = World::new();
    let (a1, a2, b, personal, gid) = two_devices(&mut w);
    let old = w.host.group(&gid).group.epoch;
    let right = w.engine(&a2).history_key(GENERAL, &gid, old);
    w.reconcile(&gid, &b, &[], &[], true).unwrap();
    w.pump();
    plant(
        &mut w,
        &a1,
        &a2,
        &personal,
        vec![sync_key(&gid, old, [7; 32])],
    );
    assert_eq!(w.engine(&a2).history_key(GENERAL, &gid, old), right);
    assert!(!holds(&mut w, &a2, [7; 32]), "the wrong key is passed on");
}

/// E8: an honest key that came early is there when the device skips the epoch, and one that
/// comes before the group is joined works as before.
#[test]
fn a_synced_key_is_used_for_an_epoch_the_device_skipped() {
    let mut w = World::new();
    let (a1, a2, b, personal, gid) = two_devices(&mut w);
    let now = w.host.group(&gid).group.epoch;
    w.reconcile(&gid, &b, &[], &[], true).unwrap();
    w.dev(&a2).inbox.clear();
    w.pump();
    let missed = say(&mut w, &b, &gid).unwrap();
    let e = w.engine(&a1);
    let key = (e.trusted_keys().unwrap().into_iter())
        .find(|(_, s)| s.entry.group_id == gid && s.entry.epoch == now + 1)
        .unwrap();
    let key = key.1.entry.key.as_slice().try_into().unwrap();
    plant(
        &mut w,
        &a1,
        &a2,
        &personal,
        vec![sync_key(&gid, now + 1, key)],
    );
    let resolver = w.resolver.clone();
    let read = w.engine(&a2).decrypt(&missed, &resolver);
    assert_eq!(read, Decrypted::PendingEpoch);
    w.engine(&a2).forget_group(&gid).unwrap();
    w.external_join(&a2, &gid, CommitKind::Resync);
    w.pump();
    let read = w.engine(&a2).decrypt(&missed, &resolver);
    assert!(matches!(read, Decrypted::Ready(_)), "{read:?}");
}

/// H2: what a device without approval sends to the personal group is not taken.
#[test]
fn a_device_without_approval_syncs_nothing() {
    let mut w = World::new();
    let a1 = w.add_device(ALICE, "a1");
    let gid = w.create_group(&a1, GroupKind::Personal, None, None);
    w.engine(&a1).lax = true;
    let x = w.add_unapproved_device(ALICE, "ax");
    w.external_join(&x, &gid, CommitKind::ExternalJoin);
    w.pump();
    let a2 = w.add_device(ALICE, "a2");
    w.external_join(&a2, &gid, CommitKind::ExternalJoin);
    let c = next_commit(&mut w, &x);
    process(&mut w, &x, &c).unwrap();
    let req = rekey(&mut w, &x, &gid);
    w.host.post_commit(&req, &x).unwrap();
    let resolver = w.resolver.clone();
    w.engine(&x).commit_accepted(&gid, &resolver).unwrap();
    let c = w.host.group(&gid).commits.last().unwrap().clone();
    process(&mut w, &a2, &c).unwrap();
    w.engine(&x).lax = true;
    w.engine(&x).vault_create().unwrap();
    let e = w.engine(&x);
    let mut group = e.active_group(&gid).unwrap();
    let to = std::slice::from_ref(&a2);
    let sync = e.device_sync_messages(&mut group, to).unwrap();
    w.route_app(&x, &sync[0]);
    let Some(Ev::App(msg)) = w.dev(&a2).inbox.pop_back() else {
        panic!("no message")
    };
    let r = w.engine(&a2).process_app_message(&msg, &resolver);
    assert!(is_refused(&r), "{r:?}");
    assert_eq!(w.engine(&a2).vault_id().unwrap(), None);
}

/// H3: a call takes no keys from a group with a device without approval.
#[test]
fn a_held_group_gives_no_call_keys() {
    let mut w = World::new();
    let (a, b, x, gid) = joined_held(&mut w);
    let expected = w.expected(GENERAL, &gid);
    let r = w.engine(&b).media_secret(&gid, &expected);
    assert!(is_refused(&r), "{r:?}");
    w.reconcile(&gid, &a, &[], &[x], false).unwrap();
    w.pump();
    w.engine(&b).media_secret(&gid, &expected).unwrap();
}

/// H3: nor while the device is let in to be removed.
#[test]
fn a_group_joined_to_remove_a_device_gives_no_call_keys() {
    let mut w = World::new();
    let (_, b, gid) = community(&mut w);
    let expected = w.expected(GENERAL, &gid);
    w.engine(&b).media_secret(&gid, &expected).unwrap();
    let x = w.add_unapproved_device(ALICE, "ax");
    w.external_join(&x, &gid, CommitKind::ExternalJoin);
    let c = next_commit(&mut w, &b);
    assert!(is_refused(&process(&mut w, &b, &c)));
    let r = w.engine(&b).media_secret(&gid, &expected);
    assert!(is_refused(&r), "{r:?}");
    let leaving = std::slice::from_ref(&x);
    assert!(w.engine(&b).join_to_remove(&gid, leaving).unwrap());
    w.external_join(&b, &gid, CommitKind::Resync);
    let r = w.engine(&b).media_secret(&gid, &expected);
    assert!(is_refused(&r), "{r:?}");
}

/// Carol joins two groups with alice while alice's home server shows no root. The second one
/// holds the slipped in `ax`. Then the server shows the root.
fn without_a_root(w: &mut World) -> (DeviceRef, DeviceRef, DeviceRef, B64, B64) {
    let a = w.add_device(ALICE, "a1");
    let shown = w.resolver.1.write().unwrap().remove(ALICE).unwrap();
    let c = w.add_device("carol@c.example", "c1");
    let clean = w.create_group(&a, GroupKind::Scope, Some(COMMUNITY), None);
    let other = w.create_group(&a, GroupKind::Scope, Some(COMMUNITY), None);
    let x = w.add_unapproved_device(ALICE, "ax");
    w.engine(&a).lax = true;
    w.external_join(&x, &other, CommitKind::ExternalJoin);
    w.pump();
    for gid in [&clean, &other] {
        w.external_join(&c, gid, CommitKind::ExternalJoin);
        assert_eq!(held(w, &c, gid), None);
        say(w, &c, gid).unwrap();
    }
    w.pump();
    w.engine(&a).lax = false;
    w.resolver.1.write().unwrap().insert(ALICE.into(), shown);
    (a, c, x, clean, other)
}

/// H4: when the root shows up, whoever it does not name holds the groups they are in already.
#[test]
fn the_first_root_ends_what_was_accepted_without_one() {
    let mut w = World::new();
    let (a, c, x, clean, other) = without_a_root(&mut w);
    // Seen in another group than the one with the slipped in device.
    let a2 = w.add_device(ALICE, "a2");
    w.reconcile(&clean, &a, &[a2], &[], false).unwrap();
    w.pump();
    assert_eq!(held(&mut w, &c, &clean), None);
    say(&mut w, &c, &clean).unwrap();
    assert_eq!(held(&mut w, &c, &other), Some(x));
    let sent = say(&mut w, &c, &other);
    assert!(is_refused(&sent), "{sent:?}");
    assert_eq!(w.engine(&c).take_newly_held(), [other]);
}

/// A resolver that is still asking for the certificates of one device.
struct Slow {
    inner: common::TestResolver,
    slow: DeviceRef,
}

impl CertResolver for Slow {
    fn session_certs(
        &self,
        fid: &harmony_core::fid::Fid,
        session_id: &harmony_core::session_id::SessionId,
    ) -> Lookup<crate::SessionCerts> {
        if self.slow.session_id == session_id.as_ref() {
            return Lookup::Pending;
        }
        self.inner.session_certs(fid, session_id)
    }

    fn approvals(
        &self,
        fid: &harmony_core::fid::Fid,
        session_id: &harmony_core::session_id::SessionId,
    ) -> Lookup<Statements> {
        self.inner.approvals(fid, session_id)
    }

    fn forget_approvals(&self, fid: &harmony_core::fid::Fid) {
        self.inner.forget_approvals(fid);
    }
}

/// J8: the certificate was seen when the device was accepted, so withholding it now changes
/// nothing: whoever is not approved holds the group, by name, and nobody else does.
#[test]
fn a_member_that_cannot_be_checked_yet_is_not_forgotten() {
    let mut w = World::new();
    let (a, c, x, clean, other) = without_a_root(&mut w);
    let a2 = w.add_device(ALICE, "a2");
    w.reconcile(&clean, &a, &[a2], &[], false).unwrap();
    let e = next_commit(&mut w, &c);
    let slow = Slow {
        inner: w.resolver.clone(),
        slow: x.clone(),
    };
    w.engine(&c).process_commit(&e, &slow).unwrap();
    say(&mut w, &c, &clean).unwrap();
    let sent = say(&mut w, &c, &other);
    assert!(is_refused(&sent), "{sent:?}");
    let r = w.engine(&c).settle_group(&other, &slow);
    assert!(is_refused(&r), "{r:?}");
    assert_eq!(held(&mut w, &c, &other), Some(x));
}

/// H4: a device that got in before the update, of an actor whose root is there.
#[test]
fn the_update_does_not_excuse_a_device_the_root_does_not_name() {
    let mut w = World::new();
    let (_, b, gid) = community(&mut w);
    let x = w.add_unapproved_device(ALICE, "ax");
    w.engine(&b).lax = true;
    w.external_join(&x, &gid, CommitKind::ExternalJoin);
    let c = next_commit(&mut w, &b);
    process(&mut w, &b, &c).unwrap();
    w.before_approvals(&b);
    let resolver = w.resolver.clone();
    let r = w.engine(&b).settle_group(&gid, &resolver);
    assert!(is_refused(&r), "{r:?}");
    assert_eq!(held(&mut w, &b, &gid), Some(x));
}

/// H11: an older version of the engine used the store in between and forgot that the group is
/// held.
#[test]
fn a_downgrade_does_not_release_a_held_group() {
    let mut w = World::new();
    let (_, b, x, gid) = joined_held(&mut w);
    let raw = w.engine(&b).storage().get(&group_key(&gid)).unwrap();
    let mut record: serde_json::Value = serde_json::from_slice(&raw.unwrap()).unwrap();
    for new in ["refused", "refused_leaves", "unapproved", "rules"] {
        record.as_object_mut().unwrap().remove(new);
    }
    let raw = serde_json::to_vec(&record).unwrap();
    w.engine(&b).storage().put(&group_key(&gid), &raw).unwrap();
    let resolver = w.resolver.clone();
    let r = w.engine(&b).settle_group(&gid, &resolver);
    assert!(is_refused(&r), "{r:?}");
    assert_eq!(held(&mut w, &b, &gid), Some(x));
}

/// H7: somebody who has not updated yet, whose device has another MLS key in the next group,
/// and who has a second device there.
#[test]
fn an_actor_without_a_root_silences_no_new_group() {
    let mut w = World::new();
    let (a, b, _) = community(&mut w);
    let b2 = w.add_device(BOB, "b2");
    w.resolver.1.write().unwrap().remove(BOB);
    w.before_approvals(&a);
    let next = w.create_group(&b, GroupKind::Scope, Some(COMMUNITY), None);
    w.engine(&b).lax = true;
    w.engine(&b2).lax = true;
    w.external_join(&b2, &next, CommitKind::ExternalJoin);
    w.pump();
    w.external_join(&b, &next, CommitKind::Resync);
    w.pump();
    w.external_join(&a, &next, CommitKind::ExternalJoin);
    assert_eq!(held(&mut w, &a, &next), None);
    say(&mut w, &a, &next).unwrap();
}

fn nothing_leaves(w: &mut World, d: &DeviceRef, dm: &B64, as_dm: &ChannelGroup, m: &DeviceRef) {
    let r = say_in(w, d, dm, DM, as_dm);
    assert!(is_refused(&r), "{r:?}");
    let r = w.engine(d).media_secret(dm, as_dm);
    assert!(is_refused(&r), "{r:?}");
    let ev = wants(w, dm, DM, dm, m);
    let r = w.engine(d).answer_history_request(&ev, as_dm);
    assert!(!matches!(&r, Ok(sent) if !sent.is_empty()), "{r:?}");
}

/// H1: an approved device of somebody who is not in the DM, by a commit.
#[test]
fn a_dm_takes_no_device_of_a_third_person() {
    for fixed in [true, false] {
        let mut w = World::new();
        let people = vec![ALICE.into(), BOB.into()];
        w.participants.insert(DM.into(), (people, fixed));
        let (a, _, dm, _) = dm_and_community(&mut w);
        let as_dm = w.expected(DM, &dm);
        say_in(&mut w, &a, &dm, DM, &as_dm).unwrap();
        let m = dref(MALLORY, "m1");
        w.engine(&m).lax = true;
        w.external_join(&m, &dm, CommitKind::ExternalJoin);
        let c = next_commit(&mut w, &a);
        let r = process(&mut w, &a, &c);
        assert!(is_refused(&r), "{r:?}");
        let why = w.engine(&a).held_by(&dm).unwrap();
        assert_eq!((why.device, why.reason), (m.clone(), HoldReason::NotInDm));
        nothing_leaves(&mut w, &a, &dm, &as_dm, &m);
    }
}

/// H1: the same by a tree, and by a commit from before it was known who is in the DM.
#[test]
fn nothing_is_sent_in_a_dm_with_a_third_person() {
    for known in [true, false] {
        let mut w = World::new();
        let people = vec![ALICE.into(), BOB.into()];
        w.participants.insert(DM.into(), (people, true));
        let (_, b, dm, _) = dm_and_community(&mut w);
        let as_dm = w.expected(DM, &dm);
        let m = dref(MALLORY, "m1");
        w.external_join(&m, &dm, CommitKind::ExternalJoin);
        w.pump();
        let a2 = w.add_device(ALICE, "a2");
        if known {
            w.engine(&a2).note_participants(&as_dm).unwrap();
        }
        w.external_join(&a2, &dm, CommitKind::ExternalJoin);
        w.pump();
        for d in [&a2, &b] {
            nothing_leaves(&mut w, d, &dm, &as_dm, &m);
            let why = w.engine(d).held_by(&dm).unwrap();
            assert_eq!((why.device, why.reason), (m.clone(), HoldReason::NotInDm));
        }
        w.reconcile(&dm, &b, &[], &[m], false).unwrap();
        w.pump();
        let resolver = w.resolver.clone();
        for d in [&a2, &b] {
            w.engine(d).settle_group(&dm, &resolver).unwrap();
            say_in(&mut w, d, &dm, DM, &as_dm).unwrap();
        }
    }
}

/// H1: the host says later that somebody else is in the DM. A one-to-one DM keeps its people;
/// in a group DM it is told.
#[test]
fn who_is_in_a_dm_does_not_change_silently() {
    let mut w = World::new();
    let people = |more: &[&str]| -> Vec<String> {
        let all = [ALICE, BOB].into_iter().chain(more.iter().copied());
        all.map(String::from).collect()
    };
    w.participants.insert(DM.into(), (people(&[]), true));
    let (a, _, dm, _) = dm_and_community(&mut w);
    let as_dm = w.expected(DM, &dm);
    let host = as_dm.host.clone();
    say_in(&mut w, &a, &dm, DM, &as_dm).unwrap();
    for fixed in [true, false] {
        let other = ChannelGroup::dm(&host, DM, people(&[MALLORY]), fixed);
        let r = say_in(&mut w, &a, &dm, DM, &other);
        assert!(is_mismatch(&r), "{r:?}");
    }
    // The other one deleted their account.
    let alone = ChannelGroup::dm(&host, DM, [ALICE.to_owned()], true);
    say_in(&mut w, &a, &dm, DM, &alone).unwrap();
    assert_eq!(w.engine(&a).participant_changes(&host, DM).unwrap(), []);

    let e = w.engine(&a);
    let group = |more: &[&str]| ChannelGroup::dm(&host, "01GROUPDM", people(more), false);
    assert!(!e.note_participants(&group(&["carol@c.example"])).unwrap());
    assert!(e.note_participants(&group(&[MALLORY])).unwrap());
    assert!(!e.note_participants(&group(&[MALLORY])).unwrap());
    let told = e.participant_changes(&host, "01GROUPDM").unwrap();
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].added, [MALLORY.to_owned()].into());
    assert_eq!(told[0].removed, ["carol@c.example".to_owned()].into());
    // Three people are no one-to-one DM.
    let three = ChannelGroup::dm(&host, "01THREE", people(&[MALLORY]), true);
    let r = e.note_participants(&three);
    assert!(is_mismatch(&r), "{r:?}");
}

/// H8: what could not be sent is made again until the host took it.
#[test]
fn a_device_sync_stays_owed_until_it_is_sent() {
    let mut w = World::new();
    let a1 = w.add_device(ALICE, "a1");
    let resolver = w.resolver.clone();
    w.engine(&a1).rotate_request_key(&resolver).unwrap();
    let gid = w.create_group(&a1, GroupKind::Personal, None, None);
    let a2 = w.add_device(ALICE, "a2");
    let req = join(&mut w, &a2, &gid, "a.example", CommitKind::ExternalJoin).unwrap();
    w.host.post_commit(&req, &a2).unwrap();
    let c = w.host.group(&gid).commits.last().unwrap().clone();
    let CommitOutcome::Applied { outgoing, .. } = process(&mut w, &a1, &c).unwrap() else {
        panic!("not applied")
    };
    assert_eq!(outgoing.len(), 1);
    // The post failed, and the app was started again.
    let store = crate::MemoryStore::import(&w.engine(&a1).storage().export().unwrap()).unwrap();
    let clock = w.clock.clone();
    w.dev(&a1).engine = E2eeEngine::load(store, Box::new(clock)).unwrap();
    let e = w.engine(&a1);
    assert_eq!(e.settle_group(&gid, &resolver).unwrap().len(), 1);
    e.owed_sent(&gid).unwrap();
    assert_eq!(e.settle_group(&gid, &resolver).unwrap(), []);
    // The same for the request key.
    assert_eq!(e.request_key_share(&resolver).unwrap().len(), 1);
    assert_eq!(e.settle_group(&gid, &resolver).unwrap().len(), 1);
    e.owed_sent(&gid).unwrap();
    assert_eq!(e.settle_group(&gid, &resolver).unwrap(), []);
}

/// H9: an own device whose session ended keeps the sync back, and is no error of its own.
#[test]
fn a_revoked_own_device_keeps_the_sync_back() {
    let mut w = World::new();
    let a1 = w.add_device(ALICE, "a1");
    let gid = w.create_group(&a1, GroupKind::Personal, None, None);
    let a2 = w.add_device(ALICE, "a2");
    w.reconcile(&gid, &a1, std::slice::from_ref(&a2), &[], false);
    w.pump();
    w.resolver.revoke(&a2, w.clock.ms());
    let a3 = w.add_device(ALICE, "a3");
    w.reconcile(&gid, &a1, &[a3], &[], false).unwrap();
    let resolver = w.resolver.clone();
    let r = w.engine(&a1).settle_group(&gid, &resolver);
    assert!(is_refused(&r), "{r:?}");
    w.reconcile(&gid, &a1, &[], &[a2], false).unwrap();
    assert_eq!(w.engine(&a1).settle_group(&gid, &resolver).unwrap(), []);
}

/// H6: another server makes a group with the id of a group this device has not joined yet. The
/// real one can still be joined, by a `GroupInfo` and by a Welcome.
#[test]
fn a_group_id_taken_by_another_server_gives_way() {
    for welcome in [true, false] {
        let mut w = World::new();
        let a = w.add_device(ALICE, "a1");
        let b = w.add_device(BOB, "b1");
        let gid = w.create_group(&a, GroupKind::Scope, Some(COMMUNITY), None);
        w.bind_channel(GENERAL, &gid);
        take_id(&mut w, &b, &gid);
        assert_eq!(w.engine(&b).group_host(&gid), None);
        assert_eq!(w.engine(&b).known_hosts().unwrap(), []);
        if welcome {
            w.reconcile(&gid, &a, std::slice::from_ref(&b), &[], false)
                .unwrap();
        } else {
            w.external_join(&b, &gid, CommitKind::ExternalJoin);
        }
        w.pump();
        say(&mut w, &b, &gid).unwrap();
        assert_eq!(w.engine(&b).group_host(&gid).as_deref(), Some(common::HOST));
        // Used now: it never gives way again.
        let home = Home {
            host: "evil.example".into(),
            community_id: Some(COMMUNITY.into()),
            channel_id: None,
        };
        let r = w.engine(&b).gives_way(&gid, &home);
        assert!(is_mismatch(&r), "{r:?}");
    }
}

/// `d` joined a group of evil.example with the id `gid`, as far as its store says.
fn take_id(w: &mut World, d: &DeviceRef, gid: &B64) {
    let lease = scope_lease();
    let e = w.engine(d);
    let evil = e.create_group("evil.example", &lease).unwrap().group_id;
    let mut record = e.record(&evil).unwrap();
    record.group_id = gid.clone();
    e.note_group_home(gid, &Home::of(&record.ext)).unwrap();
    e.save_record(&record).unwrap();
    for (key, raw) in e.storage.scan(&format!("hk/{evil}/")).unwrap() {
        let key = key.replacen(&evil.to_string(), &gid.to_string(), 1);
        e.storage.put(&key, &raw).unwrap();
    }
}

fn is_unknown<T: std::fmt::Debug>(r: &Result<T, E2eeError>) -> bool {
    matches!(r, Err(E2eeError::MembersUnknown))
}

/// Nothing goes out in the community's group: no message, no call key, no history answer.
fn nothing_goes_out(
    w: &mut World,
    d: &DeviceRef,
    gid: &B64,
    m: &DeviceRef,
    why: impl Fn(&E2eeError) -> bool,
) {
    let expected = w.expected(GENERAL, gid);
    let r = say(w, d, gid);
    assert!(r.as_ref().is_err_and(&why), "{r:?}");
    let r = w.engine(d).media_secret(gid, &expected);
    assert!(r.as_ref().is_err_and(&why), "{r:?}");
    let ev = wants(w, gid, GENERAL, gid, m);
    let r = w.engine(d).answer_history_request(&ev, &expected);
    assert!(r.as_ref().is_err_and(&why), "{r:?}");
}

/// Somebody the host does not name as a member is in a community's group, by a commit and by a
/// tree. Before the host was asked and after it said no, nothing goes out; the removal is taken
/// and made in the group as it is.
#[test]
fn nothing_is_sent_with_somebody_who_is_no_member() {
    for by_tree in [false, true] {
        let mut w = World::new();
        w.hidden.insert(MALLORY.into());
        let (a, b, gid) = community(&mut w);
        say(&mut w, &a, &gid).unwrap();
        let m = w.add_device(MALLORY, "m1");
        w.external_join(&m, &gid, CommitKind::ExternalJoin);
        w.pump();
        let d = if by_tree {
            let a2 = w.add_device(ALICE, "a2");
            w.external_join(&a2, &gid, CommitKind::ExternalJoin);
            w.pump();
            a2
        } else {
            a.clone()
        };
        // The commit is taken: whoever joined may be a member the news of which is on its way.
        let epoch = w.host.group(&gid).group.epoch;
        assert_eq!(w.engine(&d).group_epoch(&gid), Some(epoch));
        nothing_goes_out(&mut w, &d, &gid, &m, |e| {
            matches!(e, E2eeError::MembersUnknown)
        });
        assert_eq!(w.engine(&d).held_by(&gid), None);
        let ask = w.engine(&d).members_to_ask(&gid, false).unwrap();
        assert_eq!(ask, [MALLORY.to_owned()].into());

        let used = [gid.clone()].into();
        let e = w.engine(&d);
        assert!(
            e.note_no_member(common::HOST, COMMUNITY, MALLORY, &used)
                .unwrap()
        );
        assert_eq!(e.members_to_ask(&gid, false).unwrap(), [].into());
        let why = e.held_by(&gid).unwrap();
        assert_eq!((why.device, why.reason), (m.clone(), HoldReason::NotMember));
        // Shown all the same.
        let people = e.people_in_groups(common::HOST, COMMUNITY, &used).unwrap();
        assert!(people.contains(MALLORY), "{people:?}");
        nothing_goes_out(&mut w, &d, &gid, &m, |e| {
            matches!(e, E2eeError::NotApproved(_))
        });

        // Removed by this device or by another one.
        let by = if by_tree { &b } else { &d };
        w.reconcile(&gid, by, &[], std::slice::from_ref(&m), false)
            .unwrap();
        w.pump();
        let e = w.engine(&d);
        assert_eq!(e.held_by(&gid), None);
        assert_eq!(
            e.take_gone(common::HOST, COMMUNITY, &used).unwrap(),
            [MALLORY]
        );
        assert_eq!(
            e.take_gone(common::HOST, COMMUNITY, &used).unwrap(),
            [""; 0]
        );
        say(&mut w, &d, &gid).unwrap();
    }
}

/// A member whose commit came before the news, one who left and is still in the group, and what
/// is known after a restart.
#[test]
fn members_come_and_go_in_any_order() {
    let mut w = World::new();
    w.hidden.insert(BOB.into());
    let (a, b, gid) = community(&mut w);
    let r = say(&mut w, &a, &gid);
    assert!(is_unknown(&r), "{r:?}");
    let resolver = w.resolver.clone();
    let r = w.engine(&a).settle_group(&gid, &resolver);
    assert!(is_unknown(&r), "{r:?}");
    w.hidden.clear();
    say(&mut w, &a, &gid).unwrap();

    // Asked before he left, answered after.
    w.hidden.insert(BOB.into());
    let clock = w.clock.clone();
    let asked = clock.ms();
    clock.advance(10);
    let used = [gid.clone()].into();
    let e = w.engine(&a);
    assert!(
        e.note_no_member(common::HOST, COMMUNITY, BOB, &used)
            .unwrap()
    );
    e.note_members(common::HOST, COMMUNITY, [BOB.to_owned()], Some(asked))
        .unwrap();
    assert_eq!(e.held_by(&gid).unwrap().reason, HoldReason::NotMember);
    // Not worth a word for ten seconds, and asked about again after five.
    assert!(e.quiet_for(&gid).is_some());
    assert_eq!(e.members_to_ask(&gid, true).unwrap(), [].into());
    clock.advance(5_000);
    assert_eq!(
        e.members_to_ask(&gid, true).unwrap(),
        [BOB.to_owned()].into()
    );
    assert!(
        e.note_no_member(common::HOST, COMMUNITY, BOB, &used)
            .unwrap()
    );
    clock.advance(5_000);
    assert_eq!(e.quiet_for(&gid), None);
    let r = say(&mut w, &a, &gid);
    assert!(is_refused(&r), "{r:?}");
    // He joins again.
    w.hidden.clear();
    say(&mut w, &a, &gid).unwrap();

    // The confirmed are stored, somebody who is no member is asked about again.
    w.hidden.insert(BOB.into());
    let reload = |w: &mut World| {
        let store = crate::MemoryStore::import(&w.engine(&a).storage().export().unwrap()).unwrap();
        let clock = w.clock.clone();
        w.dev(&a).engine = E2eeEngine::load(store, Box::new(clock)).unwrap();
    };
    reload(&mut w);
    say(&mut w, &a, &gid).unwrap();
    let e = w.engine(&a);
    assert!(
        e.note_no_member(common::HOST, COMMUNITY, BOB, &used)
            .unwrap()
    );
    reload(&mut w);
    let r = say(&mut w, &a, &gid);
    assert!(is_unknown(&r), "{r:?}");
    // Another host's word does not count, nor one about another community.
    for (host, community) in [("evil.example", COMMUNITY), (common::HOST, "other")] {
        let e = w.engine(&a);
        e.note_members(host, community, [BOB.to_owned()], None)
            .unwrap();
        assert!(!e.note_no_member(host, community, BOB, &used).unwrap());
        let r = say(&mut w, &a, &gid);
        assert!(is_unknown(&r), "{r:?}");
    }
    // Without a leaf nobody is an outsider.
    w.reconcile(&gid, &a, &[], &[b], false).unwrap();
    w.pump();
    let e = w.engine(&a);
    assert!(
        !e.note_no_member(common::HOST, COMMUNITY, BOB, &used)
            .unwrap()
    );
    say(&mut w, &a, &gid).unwrap();
}

/// J1: a group no channel names any more keeps whoever was in it. That is not to be said about
/// anybody, but nothing is sent there either.
#[test]
fn an_old_group_accuses_nobody_and_is_still_not_used() {
    let mut w = World::new();
    let (a, _, gid) = community(&mut w);
    say(&mut w, &a, &gid).unwrap();
    w.hidden.insert(BOB.into());
    let used = [gid.clone()].into();
    let (host, none) = (common::HOST, std::collections::BTreeSet::new());
    let e = w.engine(&a);
    assert!(e.note_no_member(host, COMMUNITY, BOB, &used).unwrap());
    // The channel got another group while he was being removed: he is gone, and that is said once.
    assert_eq!(e.take_gone(host, COMMUNITY, &none).unwrap(), [BOB]);
    assert_eq!(e.take_gone(host, COMMUNITY, &none).unwrap(), [""; 0]);
    assert_eq!(
        e.people_in_groups(host, COMMUNITY, &none).unwrap(),
        [].into()
    );
    assert_eq!(e.groups_with_outsiders(host, COMMUNITY, &none).unwrap(), []);
    assert!(!e.note_no_member(host, COMMUNITY, BOB, &none).unwrap());
    let r = say(&mut w, &a, &gid);
    assert!(is_refused(&r), "{r:?}");
    // A channel names it again: he is there.
    let e = w.engine(&a);
    assert_eq!(
        e.groups_with_outsiders(host, COMMUNITY, &used).unwrap(),
        [gid]
    );
    assert_eq!(e.take_gone(host, COMMUNITY, &used).unwrap(), [""; 0]);
    assert_eq!(e.take_gone(host, COMMUNITY, &none).unwrap(), [BOB]);
}

/// J4: whoever left a group DM is not worth a word for ten seconds; somebody the host never
/// named is, and so is anybody else in a one-to-one DM.
#[test]
fn leaving_a_group_dm_is_quiet_for_a_moment() {
    for (fixed, named) in [(false, true), (false, false), (true, false)] {
        let mut w = World::new();
        let people = |more: &[&str]| -> Vec<String> {
            let all = [ALICE, BOB].into_iter().chain(more.iter().copied());
            all.map(String::from).collect()
        };
        let a = w.add_device(ALICE, "a1");
        let m = w.add_device(MALLORY, "m1");
        let gid = w.create_group(&a, GroupKind::Dm, None, Some(DM));
        w.bind_channel(DM, &gid);
        w.external_join(&m, &gid, CommitKind::ExternalJoin);
        w.pump();
        let dm = |more: &[&str]| ChannelGroup::dm(common::HOST, DM, people(more), fixed);
        let clock = w.clock.clone();
        let e = w.engine(&a);
        if named {
            e.note_participants(&dm(&[MALLORY])).unwrap();
        }
        assert_eq!(e.note_participants(&dm(&[])).unwrap(), named);
        assert_eq!(e.held_by(&gid).unwrap().reason, HoldReason::NotInDm);
        assert_eq!(e.quiet_for(&gid).is_some(), named, "{fixed} {named}");
        clock.advance(10_000);
        assert_eq!(e.quiet_for(&gid), None);
    }
}

// ----- revoked devices (§4.2.7) -----

pub(super) const PINS: &str = "approval-pin/alice@a.example";

/// Alice's a1 and a2 and bob's b1 in two groups of a community.
pub(super) fn two_groups(w: &mut World) -> (DeviceRef, DeviceRef, DeviceRef, B64, B64) {
    let a1 = w.add_device(ALICE, "a1");
    let a2 = w.add_device(ALICE, "a2");
    let b = w.add_device(BOB, "b1");
    let make = |w: &mut World| {
        let gid = w.create_group(&a1, GroupKind::Scope, Some(COMMUNITY), None);
        w.reconcile(&gid, &a1, &[a2.clone(), b.clone()], &[], false);
        w.pump();
        gid
    };
    let (one, two) = (make(w), make(w));
    (a1, a2, b, one, two)
}

/// Lets `d` look at alice's statements, as when a device of hers joins somewhere.
pub(super) fn see_alice(w: &mut World, d: &DeviceRef) {
    let gid = w.create_group(d, GroupKind::Scope, Some(COMMUNITY), None);
    let new = w.add_device(ALICE, &format!("a{}", w.clock.ms()));
    w.reconcile(&gid, d, &[new], &[], false).unwrap();
    w.pump();
}

pub(super) fn restart(w: &mut World, d: &DeviceRef) {
    let clock = w.clock.clone();
    let store =
        crate::storage::MemoryStore::import(&w.engine(d).storage().export().unwrap()).unwrap();
    w.dev(d).engine = E2eeEngine::load(store, Box::new(clock)).unwrap();
}

pub(super) fn drop_revocations(w: &World) {
    let mut all = w.resolver.1.write().unwrap();
    all.get_mut(ALICE).unwrap().revocations.clear();
}

/// A device that was revoked holds the groups it is still in; removing it frees them.
#[test]
fn a_revoked_device_holds_its_groups_until_it_is_removed() {
    let mut w = World::new();
    let (a1, a2, b, one, two) = two_groups(&mut w);
    let r = w.revocation(&a1, &[&a2]);
    w.resolver.publish_revocation(r);
    see_alice(&mut w, &b);
    for gid in [&one, &two] {
        assert!(is_refused(&say(&mut w, &b, gid)));
        assert_eq!(held(&mut w, &b, gid), Some(a2.clone()));
    }
    // For a while that is nothing to tell anybody: the host is about to remove it.
    let quiet = w.engine(&b).quiet_for(&one).unwrap();
    assert!((10_000..=20_000).contains(&quiet));
    w.clock.advance(20_000);
    assert_eq!(w.engine(&b).quiet_for(&one), None);
    w.reconcile(&one, &a1, &[], std::slice::from_ref(&a2), false);
    w.pump();
    say(&mut w, &b, &one).unwrap();
    assert!(is_refused(&say(&mut w, &b, &two)));
}

/// What was accepted once counts, whatever the server shows later.
#[test]
fn a_revocation_that_is_not_served_any_more_still_counts() {
    let mut w = World::new();
    let (a1, a2, b, one, _) = two_groups(&mut w);
    let r = w.revocation(&a1, &[&a2]);
    w.resolver.publish_revocation(r);
    see_alice(&mut w, &b);
    drop_revocations(&w);
    // The thief approves a device of theirs.
    let x = w.add_unapproved_device(ALICE, "ax");
    approve(&mut w, &a2, &x);
    w.engine(&a1).lax = true;
    assert!(
        w.reconcile(
            &one,
            &a1,
            std::slice::from_ref(&x),
            std::slice::from_ref(&a2),
            false
        )
        .is_some()
    );
    let c = next_commit(&mut w, &b);
    let r = process(&mut w, &b, &c);
    assert!(is_refused(&r), "{r:?}");
    assert_eq!(held(&mut w, &b, &one), Some(x));
}

/// The thief revokes alice's own device after she revoked theirs.
#[test]
fn a_revoked_device_cannot_revoke_who_revoked_it() {
    let mut w = World::new();
    let (a1, a2, b, one, _) = two_groups(&mut w);
    let r = w.revocation(&a1, &[&a2]);
    let back = w.revocation(&a2, &[&a1]);
    w.resolver.publish_revocation(r);
    see_alice(&mut w, &b);
    w.reconcile(&one, &a1, &[], std::slice::from_ref(&a2), false);
    w.pump();
    w.resolver.publish_revocation(back);
    let resolver = w.resolver.clone();
    w.engine(&b).look_again_for_tests(ALICE).unwrap();
    w.engine(&b).settle_group(&one, &resolver).unwrap();
    say(&mut w, &b, &one).unwrap();
}

/// Who sees both at once cannot tell who is right: nothing is sent, and alice is named.
#[test]
fn devices_that_contradict_each_other_hold_their_groups() {
    let mut w = World::new();
    let (a1, a2, b, one, _) = two_groups(&mut w);
    let (r, back) = (w.revocation(&a1, &[&a2]), w.revocation(&a2, &[&a1]));
    w.resolver.publish_revocation(r);
    w.resolver.publish_revocation(back);
    let gid = w.create_group(&b, GroupKind::Scope, Some(COMMUNITY), None);
    let new = w.add_unapproved_device(ALICE, "ax");
    let resolver = w.resolver.clone();
    let _ = w.reconcile(&gid, &b, &[new], &[], false);
    w.engine(&b).settle_group(&one, &resolver).unwrap_err();
    assert!(is_refused(&say(&mut w, &b, &one)));
    assert_eq!(w.engine(&b).held_by(&one).unwrap().device.fid, ALICE);
}

/// J7: a newer root is a reason to look again too, and it ends the revocations under the old one.
#[test]
fn a_replaced_root_looks_again_and_clears_the_revocations() {
    let mut w = World::new();
    let (a1, a2, b, one, two) = two_groups(&mut w);
    let r = w.revocation(&a1, &[&a2]);
    w.resolver.publish_revocation(r);
    see_alice(&mut w, &b);
    w.clock.advance(1000);
    let known = w.resolver.statements(ALICE);
    let root = w.engine(&a2).approval_root("reset", &known).unwrap();
    w.resolver.publish(root);
    see_alice_with(&mut w, &b, &a2);
    assert_eq!(w.engine(&b).take_approval_resets().unwrap(), [ALICE]);
    for gid in [&one, &two] {
        assert!(is_refused(&say(&mut w, &b, gid)));
        let resolver = w.resolver.clone();
        w.engine(&b).settle_group(gid, &resolver).unwrap_err();
        assert_eq!(held(&mut w, &b, gid), Some(a1.clone()));
        w.reconcile(gid, &b, &[], std::slice::from_ref(&a1), false);
        w.pump();
        say(&mut w, &b, gid).unwrap();
    }
}

/// [`see_alice`] with a device she has.
pub(super) fn see_alice_with(w: &mut World, d: &DeviceRef, a: &DeviceRef) {
    let gid = w.create_group(d, GroupKind::Scope, Some(COMMUNITY), None);
    w.reconcile(&gid, d, std::slice::from_ref(a), &[], false)
        .unwrap();
    w.pump();
}

/// J8: a group from before the keys were noted, and a server that withholds the certificate.
#[test]
fn a_device_that_cannot_be_checked_is_named_after_a_while() {
    let mut w = World::new();
    let (a1, a2, b, one, _) = two_groups(&mut w);
    w.engine(&b).forget_keys_for_tests().unwrap();
    let slow = Slow {
        inner: w.resolver.clone(),
        slow: a2.clone(),
    };
    w.engine(&b).look_again_for_tests(ALICE).unwrap();
    let r = w.engine(&b).settle_group(&one, &slow);
    assert!(matches!(r, Err(E2eeError::CertPending)), "{r:?}");
    assert!(w.engine(&b).held_by(&one).is_none());
    w.clock.advance(60_000);
    let r = w.engine(&b).settle_group(&one, &slow);
    assert!(is_refused(&r), "{r:?}");
    assert!(is_refused(&say(&mut w, &b, &one)));
    let why = w.engine(&b).held_by(&one).unwrap();
    assert_eq!(
        (why.device, why.reason),
        (a2.clone(), HoldReason::Unchecked)
    );
    // Removing the device ends it, and so does the certificate.
    let resolver = w.resolver.clone();
    w.engine(&b).settle_group(&one, &resolver).unwrap();
    say(&mut w, &b, &one).unwrap();
    // From now on the key is noted.
    w.engine(&b).look_again_for_tests(ALICE).unwrap();
    w.engine(&b).settle_group(&one, &slow).unwrap();
    w.reconcile(&one, &a1, &[], &[a2], false);
}

/// The keys that sign DM request keys and the own devices go by the same pins.
#[test]
fn every_use_of_the_statements_goes_by_the_pins() {
    let mut w = World::new();
    let (a1, a2, b, _, _) = two_groups(&mut w);
    let resolver = w.resolver.clone();
    let key = w.engine(&a2).rotate_request_key(&resolver).unwrap();
    w.engine(&b)
        .verify_request_key(&key.statement, ALICE, &resolver)
        .unwrap();
    assert_eq!(w.status(&a1), ApprovalStatus::Approved);
    assert_eq!(w.status(&a2), ApprovalStatus::Approved);
    let r = w.revocation(&a1, &[&a2]);
    w.resolver.publish_revocation(r);
    see_alice(&mut w, &b);
    assert_eq!(w.status(&a1), ApprovalStatus::Approved);
    assert_eq!(w.status(&a2), ApprovalStatus::Waiting);
    drop_revocations(&w);
    assert_eq!(w.status(&a2), ApprovalStatus::Waiting);
    let r = w
        .engine(&b)
        .verify_request_key(&key.statement, ALICE, &resolver);
    assert!(is_refused(&r), "{r:?}");
    let raw = w.engine(&a1).storage().get(PINS).unwrap().unwrap();
    let pin: Pin = serde_json::from_slice(&raw).unwrap();
    assert_eq!(pin.revocations.len(), 1);
}

/// A store from before the revocations: the pin has only the root.
#[test]
fn a_pin_from_before_revocations_still_counts() {
    let mut w = World::new();
    let (a1, a2, b, one, _) = two_groups(&mut w);
    let raw = w.engine(&b).storage().get(PINS).unwrap().unwrap();
    let mut pin: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    pin.as_object_mut()
        .unwrap()
        .retain(|k, _| k == "root" || k == "issued_at");
    let old = serde_json::to_vec(&pin).unwrap();
    w.engine(&b).storage().put(PINS, &old).unwrap();
    restart(&mut w, &b);
    say(&mut w, &b, &one).unwrap();
    // Nobody is looked at again for that alone, and a revocation is taken as before.
    see_alice(&mut w, &b);
    assert_eq!(w.engine(&b).take_approval_resets().unwrap().len(), 0);
    say(&mut w, &b, &one).unwrap();
    let r = w.revocation(&a1, &[&a2]);
    w.resolver.publish_revocation(r);
    w.clock.advance(1);
    see_alice(&mut w, &b);
    assert_eq!(held(&mut w, &b, &one), Some(a2));
}

/// A host has as many groups that nothing was ever read or written in as are kept: `record` says
/// whether the device is still in them.
fn full_host(w: &mut World, d: &DeviceRef, record: bool) {
    let e = w.engine(d);
    for i in 0..10_000 {
        let gid = numbered(i);
        let mut home = serde_json::to_value(unused_home("evil.example")).unwrap();
        home["at"] = (i + 1).into();
        let home = serde_json::to_vec(&home).unwrap();
        e.storage.put(&format!("home/group/{gid}"), &home).unwrap();
        if record {
            e.storage.put(&format!("group/{gid}"), b"{}").unwrap();
        }
    }
}

fn unused_home(host: &str) -> Home {
    Home {
        host: host.into(),
        community_id: Some(COMMUNITY.into()),
        channel_id: None,
    }
}

fn numbered(i: usize) -> B64 {
    B64(i.to_be_bytes().to_vec())
}

/// H10: a host cannot pile up groups that nothing was ever read or written in. Nothing is kept of
/// one too many.
#[test]
fn a_host_can_note_only_so_many_unused_groups() {
    let mut w = World::new();
    let a = w.add_device("alice@a.example", "a1");
    full_host(&mut w, &a, true);
    let e = w.engine(&a);
    let r = e.note_group_home(&numbered(10_001), &unused_home("evil.example"));
    assert!(matches!(r, Err(E2eeError::Limit(_))), "{r:?}");
    let before = e.storage.export().unwrap().len();
    let r = e.create_group("evil.example", &scope_lease());
    assert!(matches!(r, Err(E2eeError::Limit(_))), "{r:?}");
    assert_eq!(e.storage.export().unwrap().len(), before, "a group is left");
    // Those it has already, and other hosts' groups, are not concerned.
    e.note_group_home(&numbered(1), &unused_home("evil.example"))
        .unwrap();
    e.note_group_home(&numbered(10_002), &unused_home("c.example"))
        .unwrap();
}

/// Q5: notes of groups that are long gone make room, the oldest first.
#[test]
fn the_oldest_notes_of_groups_that_are_gone_make_room() {
    let mut w = World::new();
    let a = w.add_device("alice@a.example", "a1");
    full_host(&mut w, &a, false);
    let e = w.engine(&a);
    let noted = |e: &E2eeEngine<_>, i: usize| e.group_home(&numbered(i)).unwrap().is_some();
    // Noted again later than the others.
    e.note_group_home(&numbered(7), &unused_home("evil.example"))
        .unwrap();
    // One that was used, and one the device is still in.
    let used = format!("home/used/{}", numbered(8));
    e.storage.put(&used, b"1").unwrap();
    let here = format!("group/{}", numbered(9));
    e.storage.put(&here, b"{}").unwrap();
    // The first takes the place of the used one.
    for i in 10_000..10_010 {
        e.note_group_home(&numbered(i), &unused_home("evil.example"))
            .unwrap();
        assert!(noted(e, i));
    }
    let gone: Vec<usize> = (0..10_000).filter(|i| !noted(e, *i)).collect();
    assert_eq!(gone, [0, 1, 2, 3, 4, 5, 6, 10, 11]);
    e.create_group("evil.example", &scope_lease()).unwrap();
}

/// Q4: a full host does not stop keys that come from the user's own devices or backup.
#[test]
fn an_import_with_a_group_of_a_full_host_goes_on() {
    let mut w = World::new();
    let a = w.add_device("alice@a.example", "a1");
    full_host(&mut w, &a, true);
    let e = w.engine(&a);
    e.vault_create().unwrap();
    let entry = |i: usize, host: &str| HistoryKeyEntry {
        group_id: numbered(i),
        epoch: 1,
        channel_id: Some(GENERAL.to_owned()),
        key: B64(vec![7; 32]),
        source: crate::history::KeySource::Derived,
        added_at: 1,
        home: Some(unused_home(host)),
    };
    let (key, id) = e.vault_key32().unwrap();
    let entries = [entry(10_001, "evil.example"), entry(10_002, "c.example")];
    let record = crate::vault::seal_record(&key, "r1", &id, [1; 24], &entries).unwrap();
    assert_eq!(e.vault_import_records(&[record]).unwrap().keys, 2);
    let host = |i| e.group_host(&numbered(i));
    assert_eq!(host(10_001).as_deref(), Some("evil.example"));
    assert_eq!(host(10_002).as_deref(), Some("c.example"));
}

fn scope_lease() -> GroupNeeded {
    GroupNeeded {
        lease_id: "l".into(),
        kind: GroupKind::Scope,
        community_id: Some(COMMUNITY.into()),
        scope_id: Some(B64(vec![0xAB; 32])),
        channel_id: None,
        expires_at: u64::MAX,
    }
}

/// J12: a group's id says which host's it is, so another host's claim does not get it, also
/// while nothing was read or written in the group.
#[test]
fn another_host_cannot_take_an_unused_group() {
    let mut w = World::new();
    let a = w.add_device("alice@a.example", "a1");
    let lease = scope_lease();
    let home = |host: &str| Home {
        host: host.into(),
        community_id: Some(COMMUNITY.into()),
        channel_id: None,
    };
    let e = w.engine(&a);
    let gid = e.create_group("c.example", &lease).unwrap().group_id;
    let r = e.gives_way(&gid, &home("evil.example"));
    assert!(matches!(r, Err(E2eeError::GroupMismatch)), "{r:?}");
    // Somebody who named the id first does not keep the device out of the real group.
    let early = gid.clone();
    e.forget_group(&gid).unwrap();
    e.storage
        .put(
            &format!("home/group/{early}"),
            &serde_json::to_vec(&home("evil.example")).unwrap(),
        )
        .unwrap();
    assert!(e.gives_way(&early, &home("c.example")).unwrap());
    // An id of an older version names no host: as before.
    let old = B64(vec![7; 16]);
    e.note_group_home(&old, &home("c.example")).unwrap();
    assert!(e.gives_way(&old, &home("evil.example")).unwrap());
}
