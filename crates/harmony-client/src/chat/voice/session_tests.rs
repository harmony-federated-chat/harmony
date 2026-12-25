// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Unit tests of [`super::VoiceSession`]: the signalling state machine against a scripted media
//! engine and a recording gateway.

#![allow(clippy::assert_is_empty)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

use super::VoiceEvent;
use super::VoiceSession;
use crate::chat::voice::media::{LocalOffer, LocalTrack, MediaState, PeerMedia, SessionIo};
use crate::chat::voice::model::{IceServer, LayerChoice};
use crate::chat::{ChatError, ChatResult};
use crate::gateway::transport::BoxFuture;

#[derive(Default)]
struct FakeMedia {
    log: Mutex<Vec<String>>,
    state: Mutex<Option<MediaState>>,
    fail_answer: Mutex<bool>,
}

impl FakeMedia {
    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
    fn note(&self, s: impl Into<String>) {
        self.log.lock().unwrap().push(s.into());
    }
    fn set_state(&self, s: MediaState) {
        *self.state.lock().unwrap() = Some(s);
    }
}

impl PeerMedia for FakeMedia {
    fn create_offer(&self, ice_restart: bool) -> BoxFuture<'_, ChatResult<LocalOffer>> {
        self.note(format!("create_offer restart={ice_restart}"));
        Box::pin(async move {
            Ok(LocalOffer {
                sdp: "v=0\r\nm=audio 9 X\r\na=mid:0\r\na=msid:rnd-stream rnd-track\r\n".into(),
                tracks: vec![LocalTrack {
                    mid: "0".into(),
                    track: "audio".into(),
                }],
            })
        })
    }
    fn accept_offer(&self, sdp: String) -> BoxFuture<'_, ChatResult<String>> {
        self.note(format!("accept_offer {sdp}"));
        let fail = *self.fail_answer.lock().unwrap();
        Box::pin(async move {
            if fail {
                Err(ChatError::protocol("bad offer"))
            } else {
                Ok("answer-sdp".to_owned())
            }
        })
    }
    fn accept_answer(&self, sdp: String) -> BoxFuture<'_, ChatResult<()>> {
        self.note(format!("accept_answer {sdp}"));
        Box::pin(async { Ok(()) })
    }
    fn rollback(&self) -> BoxFuture<'_, ChatResult<()>> {
        self.note("rollback");
        Box::pin(async { Ok(()) })
    }
    fn add_candidate(
        &self,
        candidate: Option<String>,
        sdp_mid: Option<String>,
    ) -> BoxFuture<'_, ChatResult<()>> {
        self.note(format!("add_candidate {candidate:?} {sdp_mid:?}"));
        Box::pin(async { Ok(()) })
    }
    fn state(&self) -> MediaState {
        self.state.lock().unwrap().unwrap_or(MediaState::New)
    }
    fn set_ice_servers(&self, servers: Vec<IceServer>) {
        self.note(format!("set_ice_servers {}", servers.len()));
    }
    fn set_media_keys(&self, keys: harmony_sframe::KeyUpdate) {
        self.note(format!("set_media_keys {}", keys.epoch));
    }
    fn stop_sending(&self) {
        self.note("stop_sending");
    }
    fn close(&self) {
        self.note("close");
    }
}

#[derive(Default)]
struct RecIo {
    sent: Mutex<Vec<(String, Value)>>,
    events: Mutex<Vec<VoiceEvent>>,
}

impl RecIo {
    fn sent(&self, name: &str) -> Vec<Value> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, d)| d.clone())
            .collect()
    }
    fn events(&self) -> Vec<VoiceEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl SessionIo for RecIo {
    fn send(&self, name: &str, data: Value) {
        self.sent.lock().unwrap().push((name.to_owned(), data));
    }
    fn emit(&self, event: VoiceEvent) {
        self.events.lock().unwrap().push(event);
    }
}

fn session() -> (Arc<VoiceSession>, Arc<FakeMedia>, Arc<RecIo>) {
    let media = Arc::new(FakeMedia::default());
    let io = Arc::new(RecIo::default());
    let s = VoiceSession::new("ch1", "conn1", media.clone(), io.clone())
        .with_retry_after(Duration::from_millis(40));
    (s, media, io)
}

fn host_offer(seq: u64) -> Value {
    json!({ "connection_id": "conn1", "sdp": format!("host-offer-{seq}"), "seq": seq })
}

#[tokio::test]
async fn the_first_offer_is_the_send_tracks_with_the_msid_rewritten() {
    let (s, media, io) = session();
    s.start().await;
    assert_eq!(media.log(), ["create_offer restart=false"]);
    let offers = io.sent("rtc.offer");
    assert_eq!(offers.len(), 1);
    assert_eq!(offers[0]["seq"], 1);
    assert_eq!(offers[0]["connection_id"], "conn1");
    let sdp = offers[0]["sdp"].as_str().unwrap();
    assert!(sdp.contains("a=msid:conn1 audio"), "{sdp}");
    assert!(!sdp.contains("rnd-"), "{sdp}");
}

#[tokio::test]
async fn the_hosts_answer_is_applied_and_a_stale_one_is_not() {
    let (s, media, _io) = session();
    s.start().await;
    s.on_dispatch(
        "rtc.answer",
        &json!({ "connection_id": "conn1", "sdp": "late", "seq": 9 }),
    )
    .await;
    s.on_dispatch(
        "rtc.answer",
        &json!({ "connection_id": "conn1", "sdp": "ans1", "seq": 1 }),
    )
    .await;
    assert_eq!(
        media.log(),
        ["create_offer restart=false", "accept_answer ans1"]
    );
}

#[tokio::test]
async fn every_host_offer_is_answered_with_its_seq() {
    let (s, media, io) = session();
    s.start().await;
    s.on_dispatch(
        "rtc.answer",
        &json!({"connection_id": "conn1", "sdp": "a", "seq": 1}),
    )
    .await;
    s.on_dispatch("rtc.offer", &host_offer(4)).await;
    assert_eq!(media.log().last().unwrap(), "accept_offer host-offer-4");
    let answers = io.sent("rtc.answer");
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0]["seq"], 4);
    assert_eq!(answers[0]["sdp"], "answer-sdp");
    assert_eq!(answers[0]["connection_id"], "conn1");
}

#[tokio::test]
async fn glare_rolls_the_own_offer_back_answers_and_offers_again() {
    let (s, media, io) = session();
    s.start().await;
    s.on_dispatch("rtc.offer", &host_offer(1)).await;
    assert_eq!(
        media.log(),
        [
            "create_offer restart=false",
            "rollback",
            "accept_offer host-offer-1",
            "create_offer restart=false"
        ],
        "polite: roll back, answer the host, then offer again"
    );
    assert_eq!(io.sent("rtc.answer").len(), 1);
    let offers = io.sent("rtc.offer");
    assert_eq!(offers.len(), 2);
    assert_eq!(offers[1]["seq"], 2, "the second offer has the next seq");
    // The host ignored our first offer: no answer comes for seq 1, a late one is dropped.
    s.on_dispatch(
        "rtc.answer",
        &json!({"connection_id": "conn1", "sdp": "x", "seq": 1}),
    )
    .await;
    assert!(!media.log().iter().any(|l| l == "accept_answer x"));
}

/// V1r4 round 3: a host offer the media cannot apply is answered with a refusal naming its
/// `seq` (the host ends the connection, and the client joins again); the same offer sent again
/// gets the same refusal, without a second try.
#[tokio::test]
async fn a_host_offer_the_media_cannot_apply_is_refused_to_the_host() {
    let (s, media, io) = session();
    *media.fail_answer.lock().unwrap() = true;
    s.on_dispatch("rtc.offer", &host_offer(1)).await;
    let refusals = io.sent("rtc.answer");
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert_eq!(refusals[0]["connection_id"], "conn1");
    assert_eq!(refusals[0]["seq"], 1);
    assert!(refusals[0]["error"].as_str().is_some_and(|e| !e.is_empty()));
    assert!(refusals[0].get("sdp").is_none());
    assert!(matches!(
        io.events().last(),
        Some(VoiceEvent::SignalError { command, code, .. }) if command == "rtc.offer" && code == "MEDIA"
    ));
    s.on_dispatch("rtc.offer", &host_offer(1)).await;
    let again = io.sent("rtc.answer");
    assert_eq!(again.len(), 2);
    assert_eq!(again[0], again[1]);
    assert_eq!(
        media
            .log()
            .iter()
            .filter(|l| l.starts_with("accept_offer"))
            .count(),
        1
    );
}

#[tokio::test]
async fn messages_for_another_connection_are_ignored() {
    let (s, media, io) = session();
    s.on_dispatch(
        "rtc.offer",
        &json!({ "connection_id": "other", "sdp": "x", "seq": 1 }),
    )
    .await;
    s.on_dispatch(
        "rtc.candidate",
        &json!({ "connection_id": "other", "candidate": "c" }),
    )
    .await;
    assert!(media.log().is_empty());
    assert!(io.sent("rtc.answer").is_empty());
}

#[tokio::test]
async fn validation_failed_keeps_the_previous_description_and_reports() {
    let (s, media, io) = session();
    s.start().await;
    s.on_command_error(
        "rtc.offer",
        "VALIDATION_FAILED",
        &json!({ "reason": "no VP8" }),
    )
    .await;
    assert_eq!(media.log(), ["create_offer restart=false", "rollback"]);
    assert_eq!(io.sent("rtc.offer").len(), 1, "no automatic retry");
    assert!(matches!(
        io.events().last(),
        Some(VoiceEvent::SignalError { code, reason, .. }) if code == "VALIDATION_FAILED" && reason == "no VP8"
    ));
}

#[tokio::test]
async fn unavailable_retries_after_the_host_offer_was_answered() {
    let (s, media, io) = session();
    s.start().await;
    s.on_command_error("rtc.offer", "UNAVAILABLE", &json!({}))
        .await;
    assert_eq!(io.sent("rtc.offer").len(), 1, "waits for the host's offer");
    s.on_dispatch("rtc.offer", &host_offer(1)).await;
    let offers = io.sent("rtc.offer");
    assert_eq!(
        offers.len(),
        2,
        "offers again once the host offer is answered"
    );
    assert_eq!(media.log().iter().filter(|l| *l == "rollback").count(), 1);
    assert!(
        !io.events()
            .iter()
            .any(|e| matches!(e, VoiceEvent::SignalError { .. })),
        "a retried refusal is not an error"
    );
}

/// The trace of the V1m flake (fed smoke): offer 1 crossed the host's offer and was refused as
/// `UNAVAILABLE`, but the refusal came after the host offer, the rollback and offer 2. The
/// refusal names offer 1: offer 2 stays outstanding and its answer is taken.
#[tokio::test]
async fn a_late_refusal_of_a_rolled_back_offer_leaves_the_next_offer_alone() {
    let (s, media, io) = session();
    s.start().await;
    s.on_dispatch("rtc.offer", &host_offer(1)).await;
    assert_eq!(
        io.sent("rtc.offer").len(),
        2,
        "offer 2 after the host's offer"
    );
    s.on_command_error(
        "rtc.offer",
        "UNAVAILABLE",
        &json!({ "reason": "a host offer is outstanding", "seq": 1 }),
    )
    .await;
    assert_eq!(
        media.log().iter().filter(|l| *l == "rollback").count(),
        1,
        "offer 2 is not rolled back: {:?}",
        media.log()
    );
    s.on_dispatch(
        "rtc.answer",
        &json!({"connection_id": "conn1", "sdp": "ans2", "seq": 2}),
    )
    .await;
    assert_eq!(media.log().last().unwrap(), "accept_answer ans2");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(io.sent("rtc.offer").len(), 2, "no retry of a stale refusal");
}

#[tokio::test]
async fn a_rate_limited_offer_is_sent_again_after_the_delay_more_than_once() {
    let (s, _media, io) = session();
    s.start().await;
    assert_eq!(io.sent("rtc.offer").len(), 1);
    for round in 0..3 {
        s.on_command_error("rtc.offer", "RATE_LIMITED", &json!({ "retry_after": 0.3 }))
            .await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            io.sent("rtc.offer").len(),
            1 + round,
            "not before the delay"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            io.sent("rtc.offer").len(),
            2 + round,
            "offered again, round {round}"
        );
    }
    // A host that names a huge, zero, negative or odd delay neither panics nor stalls the
    // client: 0 and the others count as the floor (40 ms here) or the default.
    s.on_command_error("rtc.offer", "RATE_LIMITED", &json!({ "retry_after": 0 }))
        .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(io.sent("rtc.offer").len(), 5, "0 s is held to the floor");
    s.on_command_error(
        "rtc.offer",
        "RATE_LIMITED",
        &json!({ "retry_after": 1e300 }),
    )
    .await;
    s.on_command_error(
        "rtc.offer",
        "RATE_LIMITED",
        &json!({ "retry_after": "soon" }),
    )
    .await;
    assert!(
        !io.events()
            .iter()
            .any(|e| matches!(e, VoiceEvent::SignalError { .. })),
        "a delay is not an error"
    );
}

#[tokio::test]
async fn unavailable_without_a_host_offer_retries_after_a_pause() {
    let (s, _media, io) = session();
    s.start().await;
    s.on_command_error("rtc.offer", "UNAVAILABLE", &json!({}))
        .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(io.sent("rtc.offer").len(), 2);
}

#[tokio::test]
async fn a_change_while_the_offer_is_outstanding_is_offered_after_its_answer() {
    let (s, media, io) = session();
    s.start().await;
    s.negotiation_needed().await;
    assert_eq!(io.sent("rtc.offer").len(), 1);
    s.on_dispatch(
        "rtc.answer",
        &json!({"connection_id": "conn1", "sdp": "a", "seq": 1}),
    )
    .await;
    assert_eq!(io.sent("rtc.offer").len(), 2);
    assert_eq!(io.sent("rtc.offer")[1]["seq"], 2);
    assert_eq!(
        media
            .log()
            .iter()
            .filter(|l| l.starts_with("create_offer"))
            .count(),
        2
    );
}

#[tokio::test]
async fn ice_failure_restarts_ice_with_a_new_offer() {
    let (s, media, io) = session();
    s.start().await;
    s.on_dispatch(
        "rtc.answer",
        &json!({"connection_id": "conn1", "sdp": "a", "seq": 1}),
    )
    .await;
    s.ice_state_changed(MediaState::Connected).await;
    assert_eq!(
        io.sent("rtc.offer").len(),
        1,
        "a healthy connection is left alone"
    );
    s.ice_state_changed(MediaState::Failed).await;
    assert_eq!(media.log().last().unwrap(), "create_offer restart=true");
    assert_eq!(io.sent("rtc.offer").len(), 2);
}

#[tokio::test]
async fn a_resume_restarts_ice_only_when_the_connection_is_not_connected() {
    let (s, media, io) = session();
    s.start().await;
    s.on_dispatch(
        "rtc.answer",
        &json!({"connection_id": "conn1", "sdp": "a", "seq": 1}),
    )
    .await;
    media.set_state(MediaState::Connected);
    s.resumed().await;
    assert_eq!(io.sent("rtc.offer").len(), 1);
    media.set_state(MediaState::Disconnected);
    s.resumed().await;
    assert_eq!(io.sent("rtc.offer").len(), 2);
    assert_eq!(media.log().last().unwrap(), "create_offer restart=true");
}

#[tokio::test]
async fn an_ice_restart_met_by_a_host_offer_is_rolled_back_and_offered_again_as_a_restart() {
    let (s, media, _io) = session();
    s.start().await;
    s.on_dispatch(
        "rtc.answer",
        &json!({"connection_id": "conn1", "sdp": "a", "seq": 1}),
    )
    .await;
    s.restart_ice().await;
    s.on_dispatch("rtc.offer", &host_offer(2)).await;
    let log = media.log();
    let tail: Vec<_> = log.iter().rev().take(4).rev().cloned().collect();
    assert_eq!(
        tail,
        [
            "create_offer restart=true",
            "rollback",
            "accept_offer host-offer-2",
            "create_offer restart=true"
        ]
    );
}

#[tokio::test]
async fn tracks_layers_and_candidates_reach_the_application_and_the_media() {
    let (s, media, io) = session();
    s.on_dispatch(
        "rtc.tracks",
        &json!({ "connection_id": "conn1", "tracks": [
            { "mid": "3", "source": "x2", "fid": "bob@a", "session_id": "s", "track": "camera" }] }),
    )
    .await;
    assert_eq!(s.tracks().len(), 1);
    assert!(
        matches!(io.events().last(), Some(VoiceEvent::Tracks { tracks, .. }) if tracks[0].mid == "3")
    );
    s.on_dispatch(
        "rtc.layers",
        &json!({ "connection_id": "conn1", "mid": "1", "active": ["q", "h"] }),
    )
    .await;
    assert!(
        matches!(io.events().last(), Some(VoiceEvent::Layers { active, .. }) if active == &["q", "h"])
    );
    s.on_dispatch(
        "rtc.candidate",
        &json!({ "connection_id": "conn1", "candidate": "cand", "sdp_mid": "0" }),
    )
    .await;
    assert_eq!(
        media.log().last().unwrap(),
        "add_candidate Some(\"cand\") Some(\"0\")"
    );
    s.send_candidate(Some("local"), Some("0"));
    s.send_candidate(None, None);
    let sent = io.sent("rtc.candidate");
    assert_eq!(sent[0]["candidate"], "local");
    assert!(sent[1]["candidate"].is_null());
}

#[tokio::test]
async fn subscribe_sends_the_layer_choices_and_close_closes_the_media_once() {
    let (s, media, io) = session();
    s.subscribe(&[LayerChoice {
        mid: "3".into(),
        layer: "h".into(),
    }]);
    let sent = io.sent("rtc.subscribe");
    assert_eq!(sent[0]["connection_id"], "conn1");
    assert_eq!(sent[0]["tracks"][0], json!({"mid": "3", "layer": "h"}));
    s.close();
    s.close();
    assert_eq!(media.log(), ["close"]);
    s.start().await;
    assert_eq!(media.log(), ["close"], "a closed session does nothing");
}

#[tokio::test]
async fn a_brief_disconnect_that_recovers_does_not_restart_ice() {
    let (s, media, io) = session();
    s.start().await;
    s.on_dispatch(
        "rtc.answer",
        &json!({"connection_id": "conn1", "sdp": "a", "seq": 1}),
    )
    .await;
    media.set_state(MediaState::Disconnected);
    s.ice_state_changed(MediaState::Disconnected).await;
    assert_eq!(
        io.sent("rtc.offer").len(),
        1,
        "no restart while it may recover"
    );
    media.set_state(MediaState::Connected);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(io.sent("rtc.offer").len(), 1, "it recovered: no restart");
}

#[tokio::test]
async fn a_disconnect_that_lasts_restarts_ice_after_the_grace() {
    let (s, media, io) = session();
    s.start().await;
    s.on_dispatch(
        "rtc.answer",
        &json!({"connection_id": "conn1", "sdp": "a", "seq": 1}),
    )
    .await;
    media.set_state(MediaState::Disconnected);
    s.ice_state_changed(MediaState::Disconnected).await;
    assert_eq!(io.sent("rtc.offer").len(), 1);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(io.sent("rtc.offer").len(), 2);
    assert_eq!(media.log().last().unwrap(), "create_offer restart=true");
}

/// V1r4 round 2 (v1e 1): an offer whose answer may have been lost with the gateway connection
/// is sent again unchanged after a resume, not rolled back: the host may have applied it.
#[tokio::test]
async fn a_resume_sends_the_outstanding_offer_again_unchanged() {
    let (s, media, io) = session();
    s.start().await;
    media.set_state(MediaState::Connected);
    s.resumed().await;
    let offers = io.sent("rtc.offer");
    assert_eq!(offers.len(), 2, "sent again");
    assert_eq!(offers[0], offers[1], "unchanged");
    assert_eq!(media.log(), ["create_offer restart=false"], "no rollback");
    s.on_dispatch(
        "rtc.answer",
        &json!({"connection_id": "conn1", "sdp": "a", "seq": 1}),
    )
    .await;
    // The answer to the copy, a duplicate, is ignored silently.
    s.on_dispatch(
        "rtc.answer",
        &json!({"connection_id": "conn1", "sdp": "a", "seq": 1}),
    )
    .await;
    assert_eq!(
        media.log(),
        ["create_offer restart=false", "accept_answer a"]
    );
    assert!(io.events().is_empty(), "{:?}", io.events());
}

/// V1r4 round 2 (v1e 1): an offer nobody answers is sent again unchanged after every timeout.
#[tokio::test]
async fn an_unanswered_offer_is_sent_again_unchanged_after_the_timeout() {
    let (s, media, io) = session();
    let s = s.with_offer_timeout(Duration::from_millis(60));
    s.start().await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let offers = io.sent("rtc.offer");
    assert!(offers.len() >= 3, "{offers:?}");
    assert!(offers.iter().all(|o| *o == offers[0]), "{offers:?}");
    assert_eq!(media.log(), ["create_offer restart=false"]);
}

/// V1r4 round 2: a host offer answered already, sent again (our answer was lost), gets the
/// same answer again; it is not applied twice.
#[tokio::test]
async fn a_host_offer_answered_already_gets_the_same_answer_again() {
    let (s, media, io) = session();
    s.on_dispatch("rtc.offer", &host_offer(1)).await;
    s.on_dispatch("rtc.offer", &host_offer(1)).await;
    let answers = io.sent("rtc.answer");
    assert_eq!(answers.len(), 2);
    assert_eq!(answers[0], answers[1]);
    assert_eq!(
        media
            .log()
            .iter()
            .filter(|l| l.starts_with("accept_offer"))
            .count(),
        1
    );
}

/// V1r4 round 2: after the host refused our answer, its offer sent again is answered anew.
#[tokio::test]
async fn a_host_offer_whose_answer_was_refused_is_answered_anew() {
    let (s, media, io) = session();
    s.on_dispatch("rtc.offer", &host_offer(1)).await;
    s.on_command_error("rtc.answer", "VALIDATION_FAILED", &json!({ "seq": 1 }))
        .await;
    s.on_dispatch("rtc.offer", &host_offer(1)).await;
    assert_eq!(io.sent("rtc.answer").len(), 2);
    assert_eq!(
        media
            .log()
            .iter()
            .filter(|l| l.starts_with("accept_offer"))
            .count(),
        2
    );
}

/// V1r4 round 3: a late refusal of an older answer (or one that names no offer) leaves the
/// stored answer to the newer offer alone: that offer sent again gets it, not a second try.
#[tokio::test]
async fn a_refusal_of_an_older_answer_keeps_the_stored_answer() {
    let (s, media, io) = session();
    s.on_dispatch("rtc.offer", &host_offer(1)).await;
    s.on_dispatch("rtc.offer", &host_offer(2)).await;
    s.on_command_error("rtc.answer", "VALIDATION_FAILED", &json!({ "seq": 1 }))
        .await;
    s.on_command_error("rtc.answer", "VALIDATION_FAILED", &json!({}))
        .await;
    s.on_dispatch("rtc.offer", &host_offer(2)).await;
    let answers = io.sent("rtc.answer");
    assert_eq!(answers.len(), 3);
    assert_eq!(answers[1], answers[2]);
    assert_eq!(
        media
            .log()
            .iter()
            .filter(|l| l.starts_with("accept_offer"))
            .count(),
        2
    );
}

#[tokio::test]
async fn an_answered_offer_is_not_made_again_by_its_timer() {
    let (s, media, io) = session();
    let s = s.with_offer_timeout(Duration::from_millis(60));
    s.start().await;
    s.on_dispatch(
        "rtc.answer",
        &json!({"connection_id": "conn1", "sdp": "a", "seq": 1}),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(io.sent("rtc.offer").len(), 1);
    assert!(!media.log().iter().any(|l| l == "rollback"));
}

/// V1r4 (v1e 2): the host's refusals of our answer, candidates and layer choices reach the app.
#[tokio::test]
async fn refusals_of_answers_candidates_and_subscriptions_are_reported() {
    let (s, _media, io) = session();
    for command in ["rtc.answer", "rtc.candidate", "rtc.subscribe"] {
        s.on_command_error(command, "VALIDATION_FAILED", &json!({ "reason": "bad" }))
            .await;
    }
    let errors: Vec<_> = io
        .events()
        .into_iter()
        .filter_map(|e| match e {
            VoiceEvent::SignalError {
                command,
                code,
                reason,
            } => Some((command, code, reason)),
            _ => None,
        })
        .collect();
    assert_eq!(
        errors,
        ["rtc.answer", "rtc.candidate", "rtc.subscribe"].map(|c| (
            c.to_owned(),
            "VALIDATION_FAILED".to_owned(),
            "bad".to_owned()
        ))
    );
}

/// V1r4 (v1e 3): the timer of an earlier refusal does not end the wait after a later one.
#[tokio::test]
async fn the_timer_of_an_earlier_refusal_does_not_end_a_later_wait() {
    let (s, _media, io) = session();
    s.start().await;
    s.on_command_error("rtc.offer", "UNAVAILABLE", &json!({}))
        .await;
    s.on_dispatch("rtc.offer", &host_offer(1)).await;
    assert_eq!(io.sent("rtc.offer").len(), 2);
    tokio::time::sleep(Duration::from_millis(25)).await;
    s.on_command_error("rtc.offer", "UNAVAILABLE", &json!({ "seq": 2 }))
        .await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        io.sent("rtc.offer").len(),
        2,
        "the first timer ended the second wait"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(io.sent("rtc.offer").len(), 3, "the second timer offers");
}
