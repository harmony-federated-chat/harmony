// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The worker's SFrame context: keys as the page posts them, a frame through a sender and a
//! receiver context, and the reason codes a transform acts on.

#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::wasm_bindgen_test as test;

use harmony_sframe::TrackSource;
use harmony_sframe_wasm::{Failure, SframeContext};

const ROOM: &str = "01JE7T0C00000000000000CHAN";
const ALICE: &str = "01JE7T0A0000000000000000AB";
const BOB: &str = "01JE7T0B0000000000000000CD";

/// A key update as JSON, the way `PeerMedia.setMediaKeys` gets it.
fn keys(epoch: u64, own_leaf: u32, conn: &str) -> String {
    format!(
        r#"{{"channel_id":"{ROOM}","connection_id":"{conn}","group_id":"g","epoch":{epoch},
        "epoch_secret":"{:02x}{}","own_leaf":{own_leaf},
        "members":[{{"leaf":0,"fid":"alice@a.example","session_id":"sa"}},
                   {{"leaf":1,"fid":"bob@b.example","session_id":"sb"}}]}}"#,
        epoch,
        "11".repeat(31)
    )
}

fn alice() -> TrackSource {
    TrackSource {
        connection_id: ALICE.into(),
        fid: "alice@a.example".into(),
        session_id: "sa".into(),
    }
}

#[test]
fn a_frame_round_trips_between_two_contexts() {
    let mut tx = SframeContext::new();
    let mut rx = SframeContext::new();
    assert!(!tx.ready());
    tx.set_keys_json(&keys(4, 0, ALICE), 0.0).unwrap();
    rx.set_keys_json(&keys(4, 1, BOB), 0.0).unwrap();
    assert!(tx.ready());
    let frame = [0x50, 0x2d, 0, 0x9d, 1, 0x2a, 0x80, 2, 0x68, 1, 9, 9, 9, 9];
    let sent = tx.encrypt("video/VP8", &frame).unwrap();
    assert_eq!(sent[..10], frame[..10]);
    assert_eq!(
        rx.decrypt_from("vp8", &sent, &alice(), 5.0),
        Ok(frame.to_vec())
    );
}

#[test]
fn failures_carry_the_reason_code() {
    let mut tx = SframeContext::new();
    let mut rx = SframeContext::new();
    assert_eq!(rx.set_keys_json("{}", 0.0), Err(Failure("bad_keys")));
    tx.set_keys_json(&keys(5, 0, ALICE), 0.0).unwrap();
    let sent = tx.encrypt("opus", &[0xfc, 1, 2]).unwrap();
    assert_eq!(
        rx.decrypt_from("opus", &sent, &alice(), 0.0),
        Err(Failure("no_key"))
    );
    rx.set_keys_json(&keys(4, 1, BOB), 0.0).unwrap();
    assert_eq!(
        rx.decrypt_from("opus", &sent, &alice(), 0.0),
        Err(Failure("future_epoch"))
    );
    rx.set_keys_json(&keys(5, 1, BOB), 1.0).unwrap();
    let bob = TrackSource {
        fid: "bob@b.example".into(),
        session_id: "sb".into(),
        ..alice()
    };
    assert_eq!(
        rx.decrypt_from("opus", &sent, &bob, 2.0),
        Err(Failure("source_mismatch"))
    );
    assert_eq!(
        rx.decrypt_from("h264", &sent, &alice(), 2.0),
        Err(Failure("unknown_codec"))
    );
    assert_eq!(
        rx.decrypt_from("opus", &sent, &alice(), 2.0),
        Ok(vec![0xfc, 1, 2])
    );
}

/// The JavaScript surface itself (wasm only): keys as an object, errors as `Error`s.
#[cfg(target_arch = "wasm32")]
#[test]
fn the_js_api_takes_objects_and_throws_codes() {
    use wasm_bindgen::{JsCast, JsValue};
    let mut tx = SframeContext::new();
    let mut rx = SframeContext::new();
    let err = tx.encrypt("opus", &[1, 2]).unwrap_err();
    let err: js_sys::Error = err.dyn_into().unwrap();
    assert_eq!(String::from(err.message()), "no_key");
    tx.set_keys(&js_sys::JSON::parse(&keys(9, 0, ALICE)).unwrap(), 0.0)
        .unwrap();
    rx.set_keys(&js_sys::JSON::parse(&keys(9, 1, BOB)).unwrap(), 0.0)
        .unwrap();
    assert!(rx.set_keys(&JsValue::from(3), 0.0).is_err());
    let sent = tx.encrypt("opus", &[0xfc, 7, 7]).unwrap();
    let back = rx
        .decrypt(
            "opus",
            &sent,
            ALICE.into(),
            "alice@a.example".into(),
            "sa".into(),
            1.0,
        )
        .unwrap();
    assert_eq!(back, [0xfc, 7, 7]);
}
