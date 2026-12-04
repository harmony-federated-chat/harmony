// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! 1000 members in one scope group. Run with
//! `cargo test --release -p harmony-e2ee --test bench -- --ignored --nocapture`.

mod common;

use std::time::Instant;

use common::{Ev, World};
use harmony_e2ee::Decrypted;
use harmony_e2ee::wire::GroupKind;

const CHANNEL: &str = "01JE7R5C000000000000000000";

#[test]
#[ignore = "benchmark"]
#[allow(clippy::too_many_lines)]
fn thousand_members_in_one_scope_group() {
    let mut w = World::new();
    let owner = w.add_device("owner@a.example", "o1");
    let gid = w.create_group(
        &owner,
        GroupKind::Scope,
        Some("01JE7R2V000000000000000000"),
        None,
    );
    w.bind_channel(CHANNEL, &gid);

    let t = Instant::now();
    let members: Vec<_> = (0..999)
        .map(|i| w.add_device(&format!("u{i}@b.example"), &format!("s{i}")))
        .collect();
    println!(
        "setup 999 devices (cert + 4 key packages each): {:?}",
        t.elapsed()
    );

    let mut commit_times = Vec::new();
    let t_all = Instant::now();
    for batch in members.chunks(50) {
        let t = Instant::now();
        assert!(w.reconcile(&gid, &owner, batch, &[], false).is_some());
        commit_times.push(t.elapsed());
        // Only the owner processes; the other inboxes are not delivered.
        for d in w.devs.values_mut() {
            d.inbox.clear();
        }
    }
    println!(
        "20 commits adding 50 each (create + merge, incl. key package validation): total {:?}, first {:?}, last {:?}",
        t_all.elapsed(),
        commit_times[0],
        commit_times[commit_times.len() - 1]
    );
    assert_eq!(w.engine(&owner).group_members(&gid).unwrap().len(), 1000);

    // A late joiner: Welcome into a 1000-member group.
    let late = w.add_device("late@c.example", "l1");
    let t = Instant::now();
    w.reconcile(&gid, &owner, std::slice::from_ref(&late), &[], false);
    println!("commit adding 1 to 1000: {:?}", t.elapsed());
    let Some(Ev::Welcome(item)) = w.dev(&late).inbox.pop_back() else {
        panic!("no welcome")
    };
    let group = w.host.group(&gid).group.clone();
    let resolver = w.resolver.clone();
    // Sizes the server limits (spec §7) must fit: with the hybrid ML-KEM suite
    // every leaf carries two 1.2 KB public keys.
    let kp = w
        .engine(&late)
        .key_package_batch(1, false)
        .unwrap()
        .key_packages[0]
        .clone();
    println!("key package: {} bytes", kp.as_slice().len());
    println!(
        "Welcome into 1000 members: {} bytes",
        item.welcome.as_slice().len()
    );
    println!(
        "GroupInfo with ratchet tree (1000 members): {} bytes",
        w.host.group(&gid).group_info.as_slice().len()
    );
    println!(
        "commit adding 1 to 1000: {} bytes",
        w.host
            .group(&gid)
            .commits
            .last()
            .unwrap()
            .commit
            .as_slice()
            .len()
    );
    let t = Instant::now();
    w.engine(&late)
        .process_welcome(common::HOST, &item, &group, &resolver)
        .unwrap();
    println!(
        "process Welcome (validates 1000 leaf credentials): {:?}",
        t.elapsed()
    );

    // An existing member processes a rotation commit.
    let t = Instant::now();
    w.reconcile(&gid, &owner, &[], &[], true);
    println!("rotation commit by owner: {:?}", t.elapsed());
    let ev = w.host.group(&gid).commits.last().unwrap().clone();
    let t = Instant::now();
    w.engine(&late).process_commit(&ev, &resolver).unwrap();
    println!("process rotation commit (member): {:?}", t.elapsed());

    // The host's check of a commit (spec §4.4.4) on a 1000-member group: load the previous
    // GroupInfo's tree, process the commit, load the uploaded GroupInfo and compare.
    let rotate = w.engine(&owner).self_update(&gid).unwrap();
    let hg = w.host.group(&gid);
    let validator = harmony_e2ee::host::HostValidator::new().unwrap();
    let ext = common::expected_ext(&hg.group);
    let t = Instant::now();
    let facts = validator
        .check_commit(
            hg.group_info.as_slice(),
            rotate.commit.as_slice(),
            rotate.group_info.as_slice(),
            None,
            &ext,
            gid.as_slice(),
        )
        .unwrap();
    println!(
        "HOST check_commit (update commit, 1000 members): {:?} ({} leaves after)",
        t.elapsed(),
        facts.after.len()
    );
    let t = Instant::now();
    validator.members(hg.group_info.as_slice()).unwrap();
    println!(
        "HOST load of a 1000-member GroupInfo alone: {:?}",
        t.elapsed()
    );
    let kp = w
        .engine(&late)
        .key_package_batch(1, false)
        .unwrap()
        .key_packages[0]
        .clone();
    let t = Instant::now();
    validator.inspect_key_package(kp.as_slice()).unwrap();
    println!("HOST inspect_key_package: {:?}", t.elapsed());
    w.engine(&owner).commit_rejected(&gid).unwrap();

    let t = Instant::now();
    let env = w.send(&owner, CHANNEL, "hello 1000");
    println!("encrypt + sign one envelope: {:?}", t.elapsed());
    let t = Instant::now();
    assert!(matches!(
        w.engine(&late).decrypt(&env, &resolver),
        Decrypted::Ready(_)
    ));
    println!("decrypt + verify one envelope: {:?}", t.elapsed());
}
