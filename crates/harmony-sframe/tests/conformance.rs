// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! harmony-voice client conformance cases C-1 to C-6 (§11.1) for the media encryption, and the
//! key derivation vectors of §11.2.

// Test secrets are made of truncated numbers on purpose.
#![allow(clippy::cast_possible_truncation)]

#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::wasm_bindgen_test as test;

use harmony_sframe::{
    Codec, Error, FutureBuffer, KeyUpdate, MediaCrypto, MediaMember, Receiver, Sender, TrackSource,
    base_key, decode_header, kid, split_kid,
};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

const SECRET: [u8; 32] = {
    let mut s = [0; 32];
    let mut i = 0;
    while i < 32 {
        s[i] = i as u8;
        i += 1;
    }
    s
};

const CHANNEL: &str = "01JE7T0C00000000000000CHAN";
const ALICE_CONN: &str = "01JE7T0A0000000000000000AB";
const BOB_CONN: &str = "01JE7T0B0000000000000000CD";

fn members() -> Vec<MediaMember> {
    vec![
        MediaMember {
            leaf: 0,
            fid: "alice@a.example".into(),
            session_id: "sa".into(),
        },
        MediaMember {
            leaf: 1,
            fid: "bob@b.example".into(),
            session_id: "sb".into(),
        },
        MediaMember {
            leaf: 2,
            fid: "carol@a.example".into(),
            session_id: "sc".into(),
        },
    ]
}

/// The keys of `group` at `epoch` (a secret made from both), as the device at `leaf` with the
/// connection `conn` gets them.
fn update(group: &str, epoch: u64, leaf: Option<u32>, conn: &str) -> KeyUpdate {
    let mut secret = SECRET;
    secret[0] = epoch as u8;
    secret[1] = (epoch >> 8) as u8;
    secret[2] = group.len() as u8;
    secret[3] = group.bytes().last().unwrap_or(0);
    KeyUpdate {
        channel_id: CHANNEL.into(),
        connection_id: conn.into(),
        group_id: group.into(),
        epoch,
        epoch_secret: secret,
        own_leaf: leaf,
        members: members(),
    }
}

fn alice_source() -> TrackSource {
    TrackSource {
        connection_id: ALICE_CONN.into(),
        fid: "alice@a.example".into(),
        session_id: "sa".into(),
    }
}

/// A VP8 keyframe (frame tag with P = 0, start code, 640x360) with some payload.
fn vp8_keyframe() -> Vec<u8> {
    let mut f = vec![0x50, 0x2d, 0x00, 0x9d, 0x01, 0x2a, 0x80, 0x02, 0x68, 0x01];
    f.extend((0..200u8).map(|i| i.wrapping_mul(7)));
    f
}

/// A VP8 delta frame (P = 1).
fn vp8_delta() -> Vec<u8> {
    let mut f = vec![0x31, 0x04, 0x00];
    f.extend((0..80u8).map(|i| i.wrapping_mul(3)));
    f
}

fn opus() -> Vec<u8> {
    vec![0xfc, 0xff, 0xfe, 1, 2, 3, 4, 5, 6, 7, 8]
}

#[test]
fn c1_key_derivation_vectors() {
    let vectors: [(u32, &str, u64, &str, u64); 4] = [
        (
            0,
            ALICE_CONN,
            0,
            "d350511ca0f5420c2a13f9ad72eb322dd47cbe285ea4c0958f99338af81a473d",
            0,
        ),
        (
            5,
            ALICE_CONN,
            300,
            "10ce6b43bc375109e525759941df972c69951745c43dce46adc92d99cb29b349",
            1324,
        ),
        (
            5,
            BOB_CONN,
            300,
            "6ee5aa8d2355a5b0ec1dd6ae4bcb609e2ed73cf5c7f4b140709522d0604e61e4",
            1324,
        ),
        (
            70000,
            ALICE_CONN,
            255,
            "4be0e3d0f0ec7ddbcad5cab1882d51fe84f31b15cc1fdcbd6500543eeb2c9835",
            0x0111_70ff,
        ),
    ];
    for (leaf, conn, epoch, key, k) in vectors {
        assert_eq!(
            base_key(&SECRET, leaf, conn).to_vec(),
            hex(key),
            "leaf {leaf}"
        );
        assert_eq!(kid(leaf, epoch), k);
        assert_eq!(split_kid(k), Some((leaf, (epoch % 256) as u8)));
    }
}

#[test]
fn c2_two_connections_of_one_device_have_different_keys() {
    assert_ne!(
        base_key(&SECRET, 5, ALICE_CONN),
        base_key(&SECRET, 5, BOB_CONN)
    );
    // And frames of one cannot be read with the other's connection.
    let mut a = MediaCrypto::new();
    a.set_keys(&update("g", 3, Some(0), ALICE_CONN), 0);
    let frame = a.sender.encrypt_frame(Codec::Opus, &opus()).unwrap();
    let mut rx = Receiver::new();
    rx.set_keys(&update("g", 3, Some(1), BOB_CONN), 0);
    let other = TrackSource {
        connection_id: "01JE7T0A0000000000000000XY".into(),
        ..alice_source()
    };
    assert_eq!(
        rx.decrypt_frame(Codec::Opus, &frame, &other, 0),
        Err(Error::Auth)
    );
    assert_eq!(
        rx.decrypt_frame(Codec::Opus, &frame, &alice_source(), 0),
        Ok(opus())
    );
}

#[test]
fn c3_vp8_clear_prefix_is_plain_and_authenticated() {
    let mut tx = Sender::new();
    tx.set_keys(&update("g", 7, Some(0), ALICE_CONN));
    let mut rx = Receiver::new();
    rx.set_keys(&update("g", 7, Some(1), BOB_CONN), 0);
    for (plain, prefix) in [(vp8_keyframe(), 10), (vp8_delta(), 3)] {
        let sent = tx.encrypt_frame(Codec::Vp8, &plain).unwrap();
        assert_eq!(sent[..prefix], plain[..prefix], "clear prefix");
        let (k, _, hlen) = decode_header(&sent[prefix..]).unwrap();
        assert_eq!(k, kid(0, 7));
        // The rest is SFrame: the payload is not in the clear, and the tag is there.
        assert_eq!(sent.len(), plain.len() + hlen + 16);
        assert_ne!(
            sent[prefix + hlen..prefix + hlen + 8],
            plain[prefix..prefix + 8]
        );
        assert_eq!(
            rx.decrypt_frame(Codec::Vp8, &sent, &alice_source(), 0),
            Ok(plain.clone())
        );
        // Tampering with any clear byte makes decryption fail.
        for i in 0..prefix {
            let mut bad = sent.clone();
            bad[i] ^= 0x40;
            // Bit 0 of the first byte is the keyframe flag; keep it so the prefix length stays.
            assert!(
                rx.decrypt_frame(Codec::Vp8, &bad, &alice_source(), 0)
                    .is_err(),
                "tampered byte {i}"
            );
        }
        let mut bad = sent.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(
            rx.decrypt_frame(Codec::Vp8, &bad, &alice_source(), 0),
            Err(Error::Auth)
        );
    }
    // Opus keeps its TOC byte in the clear.
    let sent = tx.encrypt_frame(Codec::Opus, &opus()).unwrap();
    assert_eq!(sent[0], opus()[0]);
    let mut bad = sent.clone();
    bad[0] ^= 0x08;
    assert!(
        rx.decrypt_frame(Codec::Opus, &bad, &alice_source(), 0)
            .is_err()
    );
    // A frame shorter than its prefix is not a valid VP8/Opus frame (§6.3): the sender drops it.
    let short = vec![0x50, 0x2d, 0x00, 0x9d];
    assert_eq!(tx.encrypt_frame(Codec::Vp8, &short), Err(Error::Malformed));
    assert_eq!(tx.encrypt_frame(Codec::Opus, &[]), Err(Error::Malformed));
    // A received frame too short for its prefix, a header and a tag is dropped, never guessed at.
    let sent = tx.encrypt_frame(Codec::Vp8, &vp8_keyframe()).unwrap();
    assert_eq!(
        rx.decrypt_frame(Codec::Vp8, &sent[..12], &alice_source(), 0),
        Err(Error::Malformed)
    );
}

#[test]
fn c3_counter_runs_across_tracks_and_resets_with_the_key() {
    let mut tx = Sender::new();
    tx.set_keys(&update("g", 1, Some(0), ALICE_CONN));
    let ctr = |f: &[u8], p: usize| decode_header(&f[p..]).unwrap().1;
    assert_eq!(ctr(&tx.encrypt_frame(Codec::Opus, &opus()).unwrap(), 1), 0);
    assert_eq!(
        ctr(&tx.encrypt_frame(Codec::Vp8, &vp8_delta()).unwrap(), 3),
        1
    );
    assert_eq!(ctr(&tx.encrypt_frame(Codec::Opus, &opus()).unwrap(), 1), 2);
    tx.set_keys(&update("g", 2, Some(0), ALICE_CONN));
    assert_eq!(ctr(&tx.encrypt_frame(Codec::Opus, &opus()).unwrap(), 1), 0);
}

#[test]
fn c4_epoch_switch_keeps_past_epochs_10_s_and_at_most_3() {
    let mut tx = Sender::new();
    let mut rx = Receiver::new();
    tx.set_keys(&update("g", 255, Some(0), ALICE_CONN));
    rx.set_keys(&update("g", 255, Some(1), BOB_CONN), 0);
    let old = tx.encrypt_frame(Codec::Opus, &opus()).unwrap();
    let old2 = tx.encrypt_frame(Codec::Opus, &opus()).unwrap();
    let old3 = tx.encrypt_frame(Codec::Opus, &opus()).unwrap();
    assert_eq!(tx.kid(), Some(kid(0, 255)));

    // Commit: the sender switches at once (the low byte wraps).
    tx.set_keys(&update("g", 256, Some(0), ALICE_CONN));
    assert_eq!(tx.kid(), Some(kid(0, 256)));
    let new = tx.encrypt_frame(Codec::Opus, &opus()).unwrap();
    let new2 = tx.encrypt_frame(Codec::Opus, &opus()).unwrap();
    let new3 = tx.encrypt_frame(Codec::Opus, &opus()).unwrap();
    rx.set_keys(&update("g", 256, Some(1), BOB_CONN), 1_000);
    // Both epochs decrypt for 10 s after the receiver moved on.
    // A frame is accepted once, so each round has its own.
    for (now, o, n) in [
        (1_000, old.clone(), new.clone()),
        (6_000, old2, new2),
        (11_000, old3, new3),
    ] {
        assert_eq!(
            rx.decrypt_frame(Codec::Opus, &o, &alice_source(), now),
            Ok(opus())
        );
        assert_eq!(
            rx.decrypt_frame(Codec::Opus, &n, &alice_source(), now),
            Ok(opus())
        );
    }
    assert_eq!(
        rx.decrypt_frame(Codec::Opus, &old, &alice_source(), 11_001),
        Err(Error::UnknownEpoch)
    );
    let fresh = tx.encrypt_frame(Codec::Opus, &opus()).unwrap();
    assert_eq!(
        rx.decrypt_frame(Codec::Opus, &fresh, &alice_source(), 11_001),
        Ok(opus())
    );

    // Four quick commits: only the last 3 past epochs stay.
    let mut frames = vec![(256, new)];
    for e in 257..=260 {
        tx.set_keys(&update("g", e, Some(0), ALICE_CONN));
        rx.set_keys(&update("g", e, Some(1), BOB_CONN), 12_000);
        frames.push((e, tx.encrypt_frame(Codec::Opus, &opus()).unwrap()));
    }
    let held: Vec<u64> = rx.epochs(12_000).into_iter().map(|(_, e)| e).collect();
    assert_eq!(held, [260, 259, 258, 257]);
    for (e, f) in &frames {
        let r = rx.decrypt_frame(Codec::Opus, f, &alice_source(), 12_000);
        if *e == 256 {
            assert_eq!(r, Err(Error::UnknownEpoch), "epoch {e}");
        } else {
            assert_eq!(r, Ok(opus()), "epoch {e}");
        }
    }
    // An update older than the current epoch changes nothing.
    tx.set_keys(&update("g", 258, Some(0), ALICE_CONN));
    assert_eq!(tx.kid(), Some(kid(0, 260)));
}

#[test]
fn c4_scope_change_tries_the_new_group_first_and_the_old_one_10_s() {
    let mut tx = Sender::new();
    let mut rx = Receiver::new();
    tx.set_keys(&update("old", 4, Some(0), ALICE_CONN));
    rx.set_keys(&update("old", 4, Some(1), BOB_CONN), 0);
    let before = tx.encrypt_frame(Codec::Opus, &opus()).unwrap();
    // The new group happens to be at the same epoch: same KID, other key.
    tx.set_keys(&update("new", 4, Some(0), ALICE_CONN));
    let after = tx.encrypt_frame(Codec::Opus, &opus()).unwrap();
    rx.set_keys(&update("new", 4, Some(1), BOB_CONN), 100);
    assert_eq!(
        rx.epochs(100),
        [("new".to_owned(), 4), ("old".to_owned(), 4)]
    );
    assert_eq!(
        rx.decrypt_frame(Codec::Opus, &after, &alice_source(), 200),
        Ok(opus())
    );
    assert_eq!(
        rx.decrypt_frame(Codec::Opus, &before, &alice_source(), 200),
        Ok(opus())
    );
    // After 10 s only the new group's key is left for that KID: the old frame fails.
    assert_eq!(
        rx.decrypt_frame(Codec::Opus, &before, &alice_source(), 10_101),
        Err(Error::Auth)
    );
    assert_eq!(rx.epochs(10_101), [("new".to_owned(), 4)]);
}

#[test]
fn c4_scope_change_with_differing_epochs_still_reports_a_future_epoch() {
    let mut tx = Sender::new();
    let mut rx = Receiver::new();
    // The receiver was in the old group at epoch 6, and is now in the new group at epoch 5.
    rx.set_keys(&update("old", 6, Some(1), BOB_CONN), 0);
    rx.set_keys(&update("new", 5, Some(1), BOB_CONN), 100);
    // A peer already is at epoch 6 of the new group: the low byte matches the retired old 6.
    tx.set_keys(&update("new", 6, Some(0), ALICE_CONN));
    let frame = tx.encrypt_frame(Codec::Opus, &opus()).unwrap();
    assert_eq!(
        rx.decrypt_frame(Codec::Opus, &frame, &alice_source(), 200),
        Err(Error::FutureEpoch)
    );
    // After the catch-up it decrypts.
    rx.set_keys(&update("new", 6, Some(1), BOB_CONN), 300);
    assert_eq!(
        rx.decrypt_frame(Codec::Opus, &frame, &alice_source(), 400),
        Ok(opus())
    );
}

fn replay_pair() -> (Sender, Receiver) {
    let mut tx = Sender::new();
    let mut rx = Receiver::new();
    tx.set_keys(&update("g", 5, Some(0), ALICE_CONN));
    rx.set_keys(&update("g", 5, Some(1), BOB_CONN), 0);
    (tx, rx)
}

#[test]
fn c4_replayed_frame_is_dropped_as_replay() {
    let (mut tx, mut rx) = replay_pair();
    let f = tx.encrypt_frame(Codec::Opus, &opus()).unwrap();
    assert_eq!(
        rx.decrypt_frame(Codec::Opus, &f, &alice_source(), 0),
        Ok(opus())
    );
    assert_eq!(
        rx.decrypt_frame(Codec::Opus, &f, &alice_source(), 1),
        Err(Error::Replay)
    );
    assert_eq!(Error::Replay.code(), "replay");
}

#[test]
fn c4_forged_frame_does_not_poison_the_replay_window() {
    let (mut tx, mut rx) = replay_pair();
    let f = tx.encrypt_frame(Codec::Opus, &opus()).unwrap();
    let mut forged = f.clone();
    *forged.last_mut().unwrap() ^= 1;
    assert_eq!(
        rx.decrypt_frame(Codec::Opus, &forged, &alice_source(), 0),
        Err(Error::Auth)
    );
    assert_eq!(
        rx.decrypt_frame(Codec::Opus, &f, &alice_source(), 1),
        Ok(opus())
    );
}

fn many_frames(tx: &mut Sender, n: usize) -> Vec<Vec<u8>> {
    (0..n)
        .map(|_| tx.encrypt_frame(Codec::Opus, &opus()).unwrap())
        .collect()
}

fn dec(rx: &mut Receiver, f: &[u8]) -> Result<Vec<u8>, Error> {
    rx.decrypt_frame(Codec::Opus, f, &alice_source(), 0)
}

#[test]
fn c4_counter_older_than_the_window_is_dropped() {
    let (mut tx, mut rx) = replay_pair();
    let frames = many_frames(&mut tx, 2300);
    assert_eq!(dec(&mut rx, &frames[2299]), Ok(opus()));
    // The window is 2048 counters: 2299 and the 2047 before it (252..=2299).
    assert_eq!(dec(&mut rx, &frames[251]), Err(Error::Replay));
    assert_eq!(dec(&mut rx, &frames[0]), Err(Error::Replay));
    assert_eq!(dec(&mut rx, &frames[252]), Ok(opus()));
    assert_eq!(dec(&mut rx, &frames[252]), Err(Error::Replay));
}

#[test]
fn c4_a_frame_1000_counters_late_decrypts_once() {
    let (mut tx, mut rx) = replay_pair();
    let frames = many_frames(&mut tx, 1100);
    assert_eq!(dec(&mut rx, &frames[1050]), Ok(opus()));
    assert_eq!(dec(&mut rx, &frames[50]), Ok(opus()));
    assert_eq!(dec(&mut rx, &frames[50]), Err(Error::Replay));
    assert_eq!(dec(&mut rx, &frames[1050]), Err(Error::Replay));
}

#[test]
fn c4_edges_at_word_boundaries() {
    // Highest 2999; the window is 952..=2999. Check each side of the 64-bit word edges.
    let (mut tx, mut rx) = replay_pair();
    let frames = many_frames(&mut tx, 3000);
    assert_eq!(dec(&mut rx, &frames[2999]), Ok(opus()));
    for back in [
        0u64, 1, 62, 63, 64, 65, 127, 128, 129, 1023, 1024, 1984, 2046, 2047,
    ] {
        let i = (2999 - back) as usize;
        let want = if back == 0 {
            Err(Error::Replay)
        } else {
            Ok(opus())
        };
        assert_eq!(dec(&mut rx, &frames[i]), want, "back {back}");
        assert_eq!(dec(&mut rx, &frames[i]), Err(Error::Replay), "again {back}");
    }
    assert_eq!(dec(&mut rx, &frames[2999 - 2048]), Err(Error::Replay));
    assert_eq!(dec(&mut rx, &frames[2999 - 2049]), Err(Error::Replay));
}

#[test]
fn c4_shifts_by_word_sizes_keep_the_marks() {
    for jump in [1usize, 63, 64, 65, 127, 128, 2047, 2048, 2049, 5000] {
        let (mut tx, mut rx) = replay_pair();
        let frames = many_frames(&mut tx, 2 + jump);
        assert_eq!(dec(&mut rx, &frames[0]), Ok(opus()));
        assert_eq!(dec(&mut rx, &frames[jump]), Ok(opus()), "jump {jump}");
        // The first frame is a replay, in the window or behind it.
        assert_eq!(dec(&mut rx, &frames[0]), Err(Error::Replay), "jump {jump}");
        assert_eq!(
            dec(&mut rx, &frames[jump]),
            Err(Error::Replay),
            "jump {jump}"
        );
        // A frame in between: new inside the window, dropped behind it.
        if jump >= 2 {
            let mid = jump - 1;
            assert_eq!(dec(&mut rx, &frames[mid]), Ok(opus()), "mid {jump}");
        }
    }
}

#[test]
fn c4_reordered_frames_within_the_window_are_accepted_once() {
    let (mut tx, mut rx) = replay_pair();
    let frames: Vec<_> = (0..10)
        .map(|_| tx.encrypt_frame(Codec::Opus, &opus()).unwrap())
        .collect();
    for i in [3, 1, 0, 9, 2, 8, 5, 4, 7, 6] {
        assert_eq!(
            rx.decrypt_frame(Codec::Opus, &frames[i], &alice_source(), 0),
            Ok(opus()),
            "frame {i}"
        );
    }
    for f in &frames {
        assert_eq!(
            rx.decrypt_frame(Codec::Opus, f, &alice_source(), 0),
            Err(Error::Replay)
        );
    }
}

#[test]
fn c4_replay_window_is_per_sender_and_resets_with_the_epoch() {
    let (mut tx, mut rx) = replay_pair();
    let old = tx.encrypt_frame(Codec::Opus, &opus()).unwrap();
    assert_eq!(
        rx.decrypt_frame(Codec::Opus, &old, &alice_source(), 0),
        Ok(opus())
    );
    // A second connection of Alice has its own counter (and key): CTR 0 again is fine.
    let other_conn = "01JE7T0A0000000000000000EF";
    let mut tx2 = Sender::new();
    tx2.set_keys(&update("g", 5, Some(0), other_conn));
    rx.set_keys(&update("g", 5, Some(1), BOB_CONN), 0);
    let f2 = tx2.encrypt_frame(Codec::Opus, &opus()).unwrap();
    let src2 = TrackSource {
        connection_id: other_conn.into(),
        ..alice_source()
    };
    assert_eq!(rx.decrypt_frame(Codec::Opus, &f2, &src2, 0), Ok(opus()));
    // New epoch: the counter starts over at 0 and is accepted.
    tx.set_keys(&update("g", 6, Some(0), ALICE_CONN));
    rx.set_keys(&update("g", 6, Some(1), BOB_CONN), 10);
    let new0 = tx.encrypt_frame(Codec::Opus, &opus()).unwrap();
    assert_eq!(
        rx.decrypt_frame(Codec::Opus, &new0, &alice_source(), 20),
        Ok(opus())
    );
    // The replay of the old epoch's frame is still caught while that epoch is held.
    assert_eq!(
        rx.decrypt_frame(Codec::Opus, &old, &alice_source(), 20),
        Err(Error::Replay)
    );
}

#[test]
fn c5_kid_leaf_not_the_track_source_is_dropped() {
    let mut tx = Sender::new();
    tx.set_keys(&update("g", 9, Some(0), ALICE_CONN));
    let frame = tx.encrypt_frame(Codec::Vp8, &vp8_keyframe()).unwrap();
    let mut rx = Receiver::new();
    rx.set_keys(&update("g", 9, Some(1), BOB_CONN), 0);
    // The SFU says the track is Carol's (leaf 2), but the KID names leaf 0.
    let carol = TrackSource {
        connection_id: ALICE_CONN.into(),
        fid: "carol@a.example".into(),
        session_id: "sc".into(),
    };
    assert_eq!(
        rx.decrypt_frame(Codec::Vp8, &frame, &carol, 0),
        Err(Error::SourceMismatch)
    );
    // A device not in the tree at all.
    let stranger = TrackSource {
        fid: "mallory@m.example".into(),
        ..alice_source()
    };
    assert_eq!(
        rx.decrypt_frame(Codec::Vp8, &frame, &stranger, 0),
        Err(Error::SourceMismatch)
    );
}

#[test]
fn c6_future_epoch_is_not_rendered_and_buffered_500_ms() {
    let mut tx = Sender::new();
    let mut rx = Receiver::new();
    // Before any keys: nothing to send, nothing to decrypt (C-8, "connecting").
    assert_eq!(tx.encrypt_frame(Codec::Opus, &opus()), Err(Error::NoKey));
    tx.set_keys(&update("g", 10, None, ALICE_CONN));
    assert_eq!(tx.encrypt_frame(Codec::Opus, &opus()), Err(Error::NoKey));

    tx.set_keys(&update("g", 11, Some(0), ALICE_CONN));
    let early = tx.encrypt_frame(Codec::Opus, &opus()).unwrap();
    assert_eq!(
        rx.decrypt_frame(Codec::Opus, &early, &alice_source(), 0),
        Err(Error::NoKey)
    );
    rx.set_keys(&update("g", 10, Some(1), BOB_CONN), 0);
    // One epoch ahead of the receiver: catch up, never a guessed key.
    assert_eq!(
        rx.decrypt_frame(Codec::Opus, &early, &alice_source(), 100),
        Err(Error::FutureEpoch)
    );
    let mut buffer = FutureBuffer::new();
    buffer.push(early.clone(), 100);
    buffer.push(early.clone(), 450);
    // The commit arrives at 620: the frame from 100 is too old, the one from 450 is kept.
    rx.set_keys(&update("g", 11, Some(1), BOB_CONN), 620);
    let ready = buffer.take(620);
    assert_eq!(ready.len(), 1);
    assert!(buffer.is_empty());
    assert_eq!(
        rx.decrypt_frame(Codec::Opus, &ready[0], &alice_source(), 620),
        Ok(opus())
    );
    // A KID far behind is an old epoch, not a future one.
    let mut old = Sender::new();
    old.set_keys(&update("g", 11 + 200, Some(0), ALICE_CONN));
    let f = old.encrypt_frame(Codec::Opus, &opus()).unwrap();
    assert_eq!(
        rx.decrypt_frame(Codec::Opus, &f, &alice_source(), 620),
        Err(Error::UnknownEpoch)
    );
}

#[test]
fn key_update_json_carries_the_secret_as_hex() {
    let u = update("g", 3, Some(0), ALICE_CONN);
    let json = serde_json::to_value(&u).unwrap();
    assert_eq!(json["epoch_secret"].as_str().unwrap().len(), 64);
    assert_eq!(json["own_leaf"], 0);
    let back: KeyUpdate = serde_json::from_value(json).unwrap();
    assert_eq!(back, u);
    assert!(!format!("{u:?}").contains("epoch_secret"));
}

/// A call whose group is held sends nothing, and goes on in the same epoch, never with a counter
/// used before.
#[test]
fn a_stopped_sender_goes_on_where_it_was() {
    let mut tx = Sender::new();
    let ctr = |f: &[u8]| decode_header(&f[1..]).unwrap().1;
    tx.set_keys(&update("g", 5, Some(0), ALICE_CONN));
    assert_eq!(ctr(&tx.encrypt_frame(Codec::Opus, &opus()).unwrap()), 0);
    tx.set_keys(&update("g", 5, None, ALICE_CONN));
    assert_eq!(tx.kid(), None);
    assert_eq!(tx.encrypt_frame(Codec::Opus, &opus()), Err(Error::NoKey));
    tx.set_keys(&update("g", 5, Some(0), ALICE_CONN));
    assert_eq!(ctr(&tx.encrypt_frame(Codec::Opus, &opus()).unwrap()), 1);
    tx.set_keys(&update("g", 5, None, ALICE_CONN));
    tx.set_keys(&update("g", 6, Some(0), ALICE_CONN));
    assert_eq!(ctr(&tx.encrypt_frame(Codec::Opus, &opus()).unwrap()), 0);
}
