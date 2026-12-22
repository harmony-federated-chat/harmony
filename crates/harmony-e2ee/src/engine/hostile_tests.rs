// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! What a hostile host or home server can try with groups (§4.2.7, §4.3.7). The attacker's
//! devices run the same engine with its own checks off (`lax`).

#![allow(clippy::many_single_char_names)]

#[path = "../../tests/common/mod.rs"]
mod common;

use super::*;
use crate::{ApprovalStatus, ChannelGroup};
use common::{Ev, World, dref, host_of};

const COMMUNITY: &str = "01JE7R2V0000000000000000AA";
const GENERAL: &str = "01JE7R5C0000000000000000GN";
const DM: &str = "01JE7R5C0000000000000000DM";
const ALICE: &str = "alice@a.example";
const BOB: &str = "bob@b.example";
const MALLORY: &str = "mallory@evil.example";

fn is_refused<T: std::fmt::Debug>(r: &Result<T, E2eeError>) -> bool {
    matches!(r, Err(E2eeError::NotApproved(_)))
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

fn say(w: &mut World, d: &DeviceRef, gid: &B64) -> Result<Envelope, E2eeError> {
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

fn approve(w: &mut World, by: &DeviceRef, d: &DeviceRef) {
    let subject = w.engine(d).identity_key();
    let st = w
        .engine(by)
        .approve_device(&d.session_id, &subject, "prompt")
        .unwrap();
    w.resolver.publish(st);
}

/// Alice's a1 and bob's b1 in a community's group.
fn community(w: &mut World) -> (DeviceRef, DeviceRef, B64) {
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
    let root = w.engine(&new).approval_root("reset").unwrap();
    w.resolver.publish(root);
    w.engine(&new).vault_create().unwrap();
    // Alone in there with the old device, the new one has to join to be able to remove it.
    w.external_join(&new, &gid, CommitKind::ExternalJoin);
    w.dev(&new).inbox.clear();
    assert!(w.engine(&new).held_by(&gid).is_some());
    let third = w.add_unapproved_device(ALICE, "a3");
    approve(&mut w, &new, &third);
    w.reconcile(&gid, &new, std::slice::from_ref(&third), &[], false)
        .unwrap();
    let synced = |w: &mut World| w.dev(&third).inbox.iter().any(|e| matches!(e, Ev::App(_)));
    assert!(!synced(&mut w), "the old device could read it");
    w.reconcile(&gid, &new, &[], std::slice::from_ref(&old), false)
        .unwrap();
    assert_eq!(w.engine(&new).held_by(&gid), None);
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
    assert_eq!(w.engine(&b).held_by(&gid), Some(x.clone()));
    // Alice approves the device after all.
    approve(&mut w, &dref(ALICE, "a1"), &x);
    process(&mut w, &b, &c).unwrap();
    assert_eq!(w.engine(&b).held_by(&gid), None);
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
    assert_eq!(w.engine(&b).held_by(&gid), None);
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
        assert_eq!(w.engine(&b).held_by(&gid), Some(x.clone()));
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
    assert_eq!(w.engine(&b).held_by(&gid), None);
    say(&mut w, &b, &gid).unwrap();
    // Carol has never seen alice: trust on first use, as for a root.
    let c = w.add_device("carol@c.example", "c1");
    w.external_join(&c, &gid, CommitKind::ExternalJoin);
    assert_eq!(w.engine(&c).held_by(&gid), None);
    say(&mut w, &c, &gid).unwrap();
    // Another device of alice that turns up later is not covered.
    let x = w.add_unapproved_device(ALICE, "ax");
    w.external_join(&x, &gid, CommitKind::ExternalJoin);
    w.dev(&c).inbox.retain(|e| matches!(e, Ev::Commit(_)));
    while let Some(Ev::Commit(e)) = w.dev(&c).inbox.pop_front() {
        let r = process(&mut w, &c, &e);
        assert!(r.is_ok() || is_refused(&r), "{r:?}");
    }
    assert_eq!(w.engine(&c).held_by(&gid), Some(x));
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
    assert_eq!(w.engine(&b).held_by(&other), Some(x));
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
    let r = w.engine(&a).react(&community, &target, "x", &as_dm);
    assert!(is_mismatch(&r), "{r:?}");
    let r = w.engine(&a).media_secret(&community, &as_dm);
    assert!(is_mismatch(&r), "{r:?}");
    // The target of a reaction is of the channel it is made in.
    let general = w.expected(GENERAL, &community);
    let r = w.engine(&a).react(&community, &target, "x", &general);
    assert!(is_mismatch(&r), "{r:?}");
    // Another scope, community or host.
    let scope = general.scope.clone().unwrap();
    for wrong in [
        ChannelGroup::scope(&general.host, GENERAL, &scope.0, B64(vec![1; 32])),
        ChannelGroup::scope(&general.host, GENERAL, "01OTHER", scope.1.clone()),
        ChannelGroup::scope("evil.example", GENERAL, &scope.0, scope.1.clone()),
        ChannelGroup::dm(&general.host, GENERAL),
    ] {
        let r = say_in(&mut w, &a, &community, GENERAL, &wrong);
        assert!(is_mismatch(&r), "{wrong:?}: {r:?}");
    }
    say(&mut w, &a, &community).unwrap();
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
    let lease = GroupNeeded {
        lease_id: "l".into(),
        kind: GroupKind::Scope,
        community_id: Some(COMMUNITY.into()),
        scope_id: Some(B64(vec![0xAB; 32])),
        channel_id: None,
        expires_at: u64::MAX,
    };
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
