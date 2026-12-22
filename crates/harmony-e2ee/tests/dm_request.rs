// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! DM request keys (§4.3.8) in the simulated world: published statements verify through the
//! certificate resolver, the private key follows the actor's devices, and requests open.

mod common;

use common::World;
use harmony_e2ee::dm_request::seal;
use harmony_e2ee::wire::{CommitKind, GroupKind};

const ALICE: &str = "alice@a.example";
const BOB: &str = "bob@b.example";
const CHANNEL: &str = "01JE7R5C0000000000000000DM";

#[test]
fn a_published_statement_verifies_and_a_request_opens() {
    let mut w = World::new();
    let a1 = w.add_device(ALICE, "a1");
    let b1 = w.add_device(BOB, "b1");
    let resolver = w.resolver.clone();
    let update = w.engine(&b1).rotate_request_key(&resolver).unwrap();
    let resolver = w.resolver.clone();
    let now = w.clock.ms();
    w.engine(&a1)
        .verify_request_key(&update.statement, BOB, &resolver)
        .unwrap();
    // The statement of another actor is not accepted for bob.
    assert!(
        w.engine(&a1)
            .verify_request_key(&update.statement, ALICE, &resolver)
            .is_err()
    );

    let payload = w
        .engine(&a1)
        .sign_request(BOB, "a.example", CHANNEL, "dm", Some("Alice"), "hi Bob")
        .unwrap();
    let sealed = seal(
        &update.statement.key_id,
        update.statement.public.as_slice(),
        BOB,
        ALICE,
        CHANNEL,
        &payload.to_bytes().unwrap(),
    )
    .unwrap();
    let opened = w
        .engine(&b1)
        .open_request(&sealed, BOB, ALICE, CHANNEL)
        .unwrap();
    assert_eq!(opened.text, "hi Bob");
    opened
        .verify(BOB, ALICE, "a.example", CHANNEL, &resolver, now)
        .unwrap();
    // A request replayed into another conversation does not verify.
    assert!(
        opened
            .verify(
                BOB,
                ALICE,
                "a.example",
                "01JE7R5C0000000000000000XX",
                &resolver,
                now
            )
            .is_err()
    );
    // Eve cannot open it.
    let eve = w.add_device("eve@e.example", "e1");
    let resolver = w.resolver.clone();
    w.engine(&eve).rotate_request_key(&resolver).unwrap();
    assert!(
        w.engine(&eve)
            .open_request(&sealed, BOB, ALICE, CHANNEL)
            .is_err()
    );
}

#[test]
fn a_statement_signed_by_an_unapproved_session_does_not_verify() {
    let mut w = World::new();
    let _b1 = w.add_device(BOB, "b1");
    let x = w.add_unapproved_device(BOB, "bx");
    let resolver = w.resolver.clone();
    let update = w.engine(&x).rotate_request_key(&resolver).unwrap();
    let resolver = w.resolver.clone();
    assert!(
        w.engine(&x)
            .verify_request_key(&update.statement, BOB, &resolver)
            .is_err()
    );
}

#[test]
fn the_key_follows_the_actors_devices_and_rotation_reaches_them() {
    let mut w = World::new();
    let b1 = w.add_device(BOB, "b1");
    let personal = w.create_group(&b1, GroupKind::Personal, None, None);
    w.engine(&b1).vault_create().unwrap();
    let resolver = w.resolver.clone();
    let first = w.engine(&b1).rotate_request_key(&resolver).unwrap();
    // A new device joins the personal group and gets the key with device_sync.
    let b2 = w.add_device(BOB, "b2");
    w.external_join(&b2, &personal, CommitKind::ExternalJoin);
    w.pump();
    let got = w.engine(&b2).request_key().unwrap().expect("synced");
    assert_eq!(got.key_id, first.pair.key_id);
    let sealed = seal(
        &got.key_id,
        got.public.as_slice(),
        BOB,
        ALICE,
        CHANNEL,
        b"x",
    )
    .unwrap();
    assert_eq!(
        w.engine(&b2)
            .open_request_bytes(&sealed, BOB, ALICE, CHANNEL)
            .unwrap(),
        b"x"
    );
    // Rotation (a device was removed): the remaining device gets the new key and keeps the old
    // private key for requests already in the inbox.
    w.clock.advance(5);
    let resolver = w.resolver.clone();
    let second = w.engine(&b2).rotate_request_key(&resolver).unwrap();
    assert_ne!(second.pair.key_id, first.pair.key_id);
    assert_eq!(second.messages.len(), 1);
    for m in &second.messages {
        w.route_app(&b2, m);
    }
    w.pump();
    assert_eq!(
        w.engine(&b1).request_key().unwrap().unwrap().key_id,
        second.pair.key_id
    );
    assert_eq!(
        w.engine(&b1)
            .open_request_bytes(&sealed, BOB, ALICE, CHANNEL)
            .unwrap(),
        b"x"
    );
    // Only the last few keys are kept.
    for _ in 0..6 {
        w.clock.advance(5);
        let resolver = w.resolver.clone();
        w.engine(&b2).rotate_request_key(&resolver).unwrap();
    }
    assert!(
        w.engine(&b2)
            .open_request_bytes(&sealed, BOB, ALICE, CHANNEL)
            .is_err()
    );
}
