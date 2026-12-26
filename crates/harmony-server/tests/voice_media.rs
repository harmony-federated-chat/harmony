// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! harmony-voice media and signalling conformance (harmony-voice §11.1, cases S-50 to S-59)
//! against the real SFU ([`MediaSfu`], str0m) on loopback, with str0m-based in-process clients.
//! Test names start with the case id. Needs `HARMONY_TEST_DATABASE_URL`.

#![allow(clippy::too_many_lines, clippy::doc_markdown)]

mod chat_support;
mod rtc_client;

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use axum::http::StatusCode;
use chat_support::{User, World};
use harmony_server::{
    gateway::BoxFuture,
    voice::{
        Enforcement, MediaConfig, MediaSfu, PublicAddress, Refresh, Resolve, Sfu, SfuError,
        SfuParticipant,
    },
};
use rtc_client::{RemoteView, RtcClient, Transport};
use serde_json::{Value, json};

async fn media_world() -> Option<World> {
    media_world_sfu().await.map(|(w, _)| w)
}

async fn media_world_sfu() -> Option<(World, Arc<MediaSfu>)> {
    media_world_timed(MediaConfig::default().offer_timeout).await
}

/// A world whose SFU sends an unanswered host offer again after `offer_timeout`.
async fn media_world_timed(offer_timeout: Duration) -> Option<(World, Arc<MediaSfu>)> {
    media_world_with(MediaConfig {
        bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port: 0,
        public: Vec::new(),
        initial_bitrate: 10_000_000,
        offer_timeout,
    })
    .await
}

async fn media_world_with(config: MediaConfig) -> Option<(World, Arc<MediaSfu>)> {
    let sfu = MediaSfu::start(config).await.expect("the SFU starts");
    World::voice_media(sfu.clone()).await.map(|w| (w, sfu))
}

macro_rules! media_world {
    () => {
        match media_world().await {
            Some(w) => w,
            None => return,
        }
    };
}

/// A community with a voice channel; returns the channel id.
async fn lounge(w: &World, owner: &User, members: &[&User]) -> String {
    let view = w.community(owner, "Media club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    w.make_group(owner).await;
    for m in members {
        w.join(owner, &id, m).await;
    }
    let (status, body) = w
        .post(
            owner,
            &format!("/communities/{id}/channels"),
            json!({ "type": "voice", "name": "Lounge" }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["id"].as_str().unwrap().to_owned()
}

/// A participant with its client.
struct Peer {
    u: User,
    conn: String,
    c: RtcClient,
    /// The last host offer answered.
    answered: u64,
    /// Answer host offers in [`step`].
    auto_answer: bool,
}

fn events(w: &World, u: &User, name: &str) -> Vec<Value> {
    w.voice_events.for_session(&u.fid, &u.session, name)
}

async fn command(w: &World, u: &User, name: &str, data: Value) -> Result<(), String> {
    w.voice
        .as_ref()
        .unwrap()
        .command(&u.fid, &u.session, name, &data)
        .await
        .map_err(|e| {
            eprintln!("{name} refused: {e:?}");
            e.code().as_str().to_owned()
        })
}

/// The host's `rtc.answer` to the client offer `seq`, if it came.
fn answer_for(w: &World, p: &Peer, seq: u64) -> Option<String> {
    events(w, &p.u, "rtc.answer")
        .into_iter()
        .find(|e| e["connection_id"] == p.conn.as_str() && e["seq"] == seq)
        .map(|e| e["sdp"].as_str().unwrap().to_owned())
}

/// The `a=ice-ufrag` and `a=ice-pwd` of the first media section of an SDP.
fn ice_credentials(sdp: &str) -> (String, String) {
    let line = |key: &str| {
        sdp.lines()
            .find_map(|l| l.strip_prefix(key))
            .unwrap_or_else(|| panic!("no {key} in the SDP"))
            .trim()
            .to_owned()
    };
    (line("a=ice-ufrag:"), line("a=ice-pwd:"))
}

/// Subscribes, joins `cid` and sends the first offer; returns the participant and the result
/// of the offer command.
async fn try_join(
    w: &World,
    u: &User,
    cid: &str,
    transport: Transport,
    h264: bool,
    rids: &[&str],
) -> (Peer, Result<(), String>) {
    try_join_seeing(w, u, cid, transport, None, h264, rids).await
}

async fn try_join_seeing(
    w: &World,
    u: &User,
    cid: &str,
    transport: Transport,
    view: Option<RemoteView>,
    h264: bool,
    rids: &[&str],
) -> (Peer, Result<(), String>) {
    w.voice
        .as_ref()
        .unwrap()
        .subscribe(&u.fid, &u.session)
        .await;
    let (status, body) = w
        .voice_call(
            u,
            "POST",
            &format!("/channels/{cid}/voice"),
            Some(json!({ "self_mute": false, "self_deaf": false })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let conn = body["state"]["connection_id"].as_str().unwrap().to_owned();
    let mut c = RtcClient::new(transport, h264).await;
    if let Some(view) = view {
        c = c.with_view(view);
    }
    let (sdp, seq) = c.offer(&conn, true, rids);
    let result = command(
        w,
        u,
        "rtc.offer",
        json!({ "connection_id": conn, "sdp": sdp, "seq": seq }),
    )
    .await;
    let mut peer = Peer {
        u: u.clone(),
        conn,
        c,
        answered: 0,
        auto_answer: true,
    };
    if result.is_ok() {
        let answer = answer_for(w, &peer, seq).expect("an rtc.answer");
        peer.c.accept_answer(&answer).await;
    }
    (peer, result)
}

async fn join(w: &World, u: &User, cid: &str, transport: Transport, rids: &[&str]) -> Peer {
    let (peer, result) = try_join(w, u, cid, transport, false, rids).await;
    result.expect("the offer is accepted");
    peer
}

/// The host offers to `p` not answered yet.
fn host_offers(w: &World, p: &Peer) -> Vec<(u64, String)> {
    events(w, &p.u, "rtc.offer")
        .into_iter()
        .filter(|e| e["connection_id"] == p.conn.as_str())
        .map(|e| {
            (
                e["seq"].as_u64().unwrap(),
                e["sdp"].as_str().unwrap().to_owned(),
            )
        })
        .filter(|(seq, _)| *seq > p.answered)
        .collect()
}

/// Answers the newest unanswered host offer.
async fn answer_host(w: &World, p: &mut Peer) -> bool {
    let Some((seq, sdp)) = host_offers(w, p).pop() else {
        return false;
    };
    let answer = p.c.accept_offer(&sdp).await;
    p.answered = seq;
    command(
        w,
        &p.u,
        "rtc.answer",
        json!({ "connection_id": p.conn, "sdp": answer, "seq": seq }),
    )
    .await
    .expect("the answer is accepted");
    true
}

/// Runs every client for about `ms`, answering host offers.
async fn step(w: &World, peers: &mut [&mut Peer], ms: u64) {
    let share = Duration::from_millis((ms / peers.len() as u64).max(1));
    for p in peers.iter_mut() {
        if p.auto_answer {
            answer_host(w, p).await;
        }
        p.c.pump(share).await;
    }
}

/// Runs the clients until all are connected.
async fn connect(w: &World, peers: &mut [&mut Peer]) {
    let start = Instant::now();
    while !peers.iter().all(|p| p.c.connected) {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "ICE and DTLS did not complete"
        );
        step(w, peers, 20).await;
    }
}

/// The receive-track map of `p`: `(mid, source, track)`.
fn tracks(w: &World, p: &Peer) -> Vec<(String, String, String)> {
    events(w, &p.u, "rtc.tracks")
        .last()
        .map_or_else(Vec::new, |e| {
            e["tracks"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| {
                    (
                        t["mid"].as_str().unwrap().to_owned(),
                        t["source"].as_str().unwrap().to_owned(),
                        t["track"].as_str().unwrap().to_owned(),
                    )
                })
                .collect()
        })
}

/// The mid at `p` of `source`'s `track`.
fn mid_of(w: &World, p: &Peer, source: &Peer, track: &str) -> Option<String> {
    tracks(w, p)
        .into_iter()
        .find(|(_, s, t)| *s == source.conn && t == track)
        .map(|(mid, _, _)| mid)
}

/// Runs until `p` has `source`'s `track` mapped and negotiated; returns its mid.
async fn wait_track(
    w: &World,
    peers: &mut [&mut Peer],
    p: usize,
    source: &str,
    track: &str,
) -> String {
    let start = Instant::now();
    loop {
        let found = tracks(w, peers[p])
            .into_iter()
            .find(|(_, s, t)| s == source && t == track)
            .map(|(mid, _, _)| mid);
        if let Some(mid) = found
            && host_offers(w, peers[p]).is_empty()
            && peers[p].answered > 0
        {
            return mid;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "no {track} of {source}"
        );
        step(w, peers, 20).await;
    }
}

/// Sends media from `sender` every 20 ms for `ms` while running every client.
async fn stream(w: &World, peers: &mut [&mut Peer], sender: usize, ms: u64, video: bool) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(ms) {
        peers[sender].c.send_audio(-30);
        if video {
            peers[sender].c.send_video(&[]);
        }
        step(w, peers, 20).await;
    }
}

async fn subscribe_layer(w: &World, p: &Peer, mid: &str, layer: &str) {
    command(
        w,
        &p.u,
        "rtc.subscribe",
        json!({ "connection_id": p.conn, "tracks": [ { "mid": mid, "layer": layer } ] }),
    )
    .await
    .expect("subscribe");
}

#[tokio::test]
async fn s50_opus_audio_and_simulcast_vp8_camera_are_accepted() {
    let w = media_world!();
    let owner = w.user();
    let cid = lounge(&w, &owner, &[]).await;
    let mut a = join(&w, &owner, &cid, Transport::Udp, &["q", "h", "f"]).await;
    let answer = answer_for(&w, &a, 1).unwrap();
    assert!(answer.contains("opus/48000/2"), "{answer}");
    assert!(answer.contains("VP8/90000"), "{answer}");
    assert!(!answer.contains("H264"), "{answer}");
    assert!(answer.contains("a=simulcast:recv"), "{answer}");
    assert!(answer.contains("a=ice-lite"), "{answer}");
    let (status, body) = w
        .voice_call(&owner, "GET", &format!("/channels/{cid}/voice"), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let me = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["connection_id"] == a.conn.as_str())
        .unwrap()
        .clone();
    assert_eq!(me["camera"], true, "{me}");
    connect(&w, &mut [&mut a]).await;
}

#[tokio::test]
async fn s51_an_h264_only_camera_is_refused() {
    let w = media_world!();
    let owner = w.user();
    let cid = lounge(&w, &owner, &[]).await;
    let (_a, result) = try_join(&w, &owner, &cid, Transport::Udp, true, &["q", "h", "f"]).await;
    assert_eq!(result, Err("VALIDATION_FAILED".to_owned()));
}

#[tokio::test]
async fn s52_tracks_come_before_the_offer_that_adds_them() {
    let w = media_world!();
    let (owner, other) = (w.user(), w.user());
    let cid = lounge(&w, &owner, &[&other]).await;
    let mut a = join(&w, &owner, &cid, Transport::Udp, &["q", "h", "f"]).await;
    connect(&w, &mut [&mut a]).await;
    let mut b = join(&w, &other, &cid, Transport::Udp, &["q", "h", "f"]).await;
    let source = b.conn.clone();
    let audio = wait_track(&w, &mut [&mut a, &mut b], 0, &source, "audio").await;
    let camera = mid_of(&w, &a, &b, "camera").expect("b's camera mapped at a");
    // In a's dispatches: the rtc.tracks naming both comes before the offer adding them.
    let log = w.voice_events.of_session(&owner.fid, &owner.session);
    let tracks_at = log
        .iter()
        .position(|(t, d)| {
            t == "rtc.tracks"
                && d["tracks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|x| x["mid"] == audio.as_str())
                && d["tracks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|x| x["mid"] == camera.as_str())
        })
        .expect("rtc.tracks with b's audio and camera");
    let offer_at = log
        .iter()
        .position(|(t, d)| {
            t == "rtc.offer"
                && d["sdp"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("a=mid:{audio}\r\n"))
                && d["sdp"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("a=mid:{camera}\r\n"))
        })
        .expect("a host offer adding them");
    assert!(
        tracks_at < offer_at,
        "rtc.tracks at {tracks_at}, rtc.offer at {offer_at}"
    );
    // The map names the sender.
    let entry = events(&w, &owner, "rtc.tracks").last().unwrap()["tracks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["mid"] == camera.as_str())
        .unwrap()
        .clone();
    assert_eq!(entry["fid"], other.fid.as_str());
    assert_eq!(entry["session_id"], other.session.as_str());
    // And b receives a's tracks the same way.
    let a_conn = a.conn.clone();
    wait_track(&w, &mut [&mut a, &mut b], 1, &a_conn, "camera").await;
}

#[tokio::test]
async fn s53_a_client_offer_during_a_host_offer_is_ignored() {
    let w = media_world!();
    let (owner, other) = (w.user(), w.user());
    let cid = lounge(&w, &owner, &[&other]).await;
    let mut a = join(&w, &owner, &cid, Transport::Udp, &[]).await;
    connect(&w, &mut [&mut a]).await;
    a.auto_answer = false;
    let mut b = join(&w, &other, &cid, Transport::Udp, &[]).await;
    // Wait for the host's offer to a (b's audio).
    let start = Instant::now();
    while host_offers(&w, &a).is_empty() {
        assert!(start.elapsed() < Duration::from_secs(10), "no host offer");
        step(&w, &mut [&mut a, &mut b], 20).await;
    }
    // a offers its camera meanwhile: ignored, no answer.
    let (sdp, seq) = a.c.offer(&a.conn.clone(), true, &["q", "h", "f"]);
    command(
        &w,
        &owner,
        "rtc.offer",
        json!({ "connection_id": a.conn, "sdp": sdp, "seq": seq }),
    )
    .await
    .expect("ignored, not refused");
    step(&w, &mut [&mut a, &mut b], 300).await;
    assert!(
        answer_for(&w, &a, seq).is_none(),
        "the host answered during its own offer"
    );
    // a (polite) answers the host, then offers again: now it is answered.
    assert!(answer_host(&w, &mut a).await);
    let (sdp, seq) = a.c.offer(&a.conn.clone(), true, &["q", "h", "f"]);
    command(
        &w,
        &owner,
        "rtc.offer",
        json!({ "connection_id": a.conn, "sdp": sdp, "seq": seq }),
    )
    .await
    .expect("accepted");
    let answer = answer_for(&w, &a, seq).expect("answered");
    a.c.accept_answer(&answer).await;
    a.auto_answer = true;
    // b gets a's camera, and media flows both ways.
    let a_conn = a.conn.clone();
    let camera = wait_track(&w, &mut [&mut a, &mut b], 1, &a_conn, "camera").await;
    let mut peers = [&mut a, &mut b];
    stream(&w, &mut peers, 0, 800, true).await;
    assert!(
        !b.c.received_on(&camera).is_empty(),
        "no camera packets at b"
    );
}

/// Two participants: a sends a 3-layer camera, b receives it. Returns them and the camera's
/// mid at b, with media flowing.
async fn camera_pair(w: &World) -> (Peer, Peer, String) {
    let (owner, other) = (w.user(), w.user());
    let cid = lounge(w, &owner, &[&other]).await;
    let mut a = join(w, &owner, &cid, Transport::Udp, &["q", "h", "f"]).await;
    let mut b = join(w, &other, &cid, Transport::Udp, &[]).await;
    connect(w, &mut [&mut a, &mut b]).await;
    let a_conn = a.conn.clone();
    let camera = wait_track(w, &mut [&mut a, &mut b], 1, &a_conn, "camera").await;
    (a, b, camera)
}

#[tokio::test]
async fn s54_a_q_subscription_forwards_only_q() {
    let w = media_world!();
    let (mut a, mut b, camera) = camera_pair(&w).await;
    subscribe_layer(&w, &b, &camera, "q").await;
    stream(&w, &mut [&mut a, &mut b], 0, 1500, true).await;
    let got = b.c.received_on(&camera);
    assert!(got.len() > 10, "only {} camera packets", got.len());
    let layers: Vec<char> = got.iter().filter_map(rtc_client::Received::layer).collect();
    assert!(layers.iter().all(|l| *l == 'q'), "{layers:?}");
    assert!(got[0].keyframe(), "forwarding starts at a keyframe");
}

#[tokio::test]
async fn s55_an_off_subscription_forwards_nothing() {
    let w = media_world!();
    let (mut a, mut b, camera) = camera_pair(&w).await;
    stream(&w, &mut [&mut a, &mut b], 0, 1000, true).await;
    assert!(
        !b.c.received_on(&camera).is_empty(),
        "the default layer flows first"
    );
    subscribe_layer(&w, &b, &camera, "off").await;
    stream(&w, &mut [&mut a, &mut b], 0, 300, true).await;
    let before = b.c.received_on(&camera).len();
    let audio_before = b.c.received.iter().filter(|r| r.is_audio()).count();
    stream(&w, &mut [&mut a, &mut b], 0, 1000, true).await;
    assert_eq!(
        b.c.received_on(&camera).len(),
        before,
        "camera packets while off"
    );
    assert!(
        b.c.received.iter().filter(|r| r.is_audio()).count() > audio_before + 10,
        "audio keeps flowing"
    );
}

#[tokio::test]
async fn s56_switching_up_requests_a_keyframe_and_starts_with_one() {
    let w = media_world!();
    let (mut a, mut b, camera) = camera_pair(&w).await;
    stream(&w, &mut [&mut a, &mut b], 0, 1000, true).await;
    assert!(
        b.c.received_on(&camera)
            .iter()
            .all(|r| r.layer() == Some('q'))
    );
    let requests_before = a.c.keyframe_requests.len();
    let seen = b.c.received_on(&camera).len();
    subscribe_layer(&w, &b, &camera, "f").await;
    stream(&w, &mut [&mut a, &mut b], 0, 1500, true).await;
    let requests: Vec<_> = a.c.keyframe_requests[requests_before..]
        .iter()
        .map(|r| r.as_ref().map(ToString::to_string))
        .collect();
    assert!(requests.contains(&Some("f".to_owned())), "{requests:?}");
    let after: Vec<_> = b.c.received_on(&camera)[seen..].to_vec();
    let first_f = after
        .iter()
        .position(|r| r.layer() == Some('f'))
        .expect("f is forwarded");
    assert!(
        after[first_f].keyframe(),
        "the first f packet is a keyframe"
    );
    assert!(
        after[first_f..].iter().all(|r| r.layer() == Some('f')),
        "only f after the switch"
    );
    // Sequence numbers stay continuous across the switch.
    let seqs: Vec<u64> = after.iter().map(|r| r.seq).collect();
    assert!(seqs.windows(2).all(|p| p[1] > p[0]), "{seqs:?}");
}

/// Sends audio only (a sender whose video stands still, like a screen share of an unchanging
/// screen) for `ms` while running every client.
async fn still(w: &World, peers: &mut [&mut Peer], sender: usize, ms: u64) {
    stream(w, peers, sender, ms, false).await;
}

/// V1n: a video track that pauses (a still screen sends no frames) is still forwarded when it
/// resumes: its next frame goes through as it is, without waiting for a keyframe.
#[tokio::test]
async fn a_video_that_pauses_is_forwarded_again_without_a_keyframe() {
    let w = media_world!();
    let (mut a, mut b, camera) = camera_pair(&w).await;
    stream(&w, &mut [&mut a, &mut b], 0, 1000, true).await;
    assert!(!b.c.received_on(&camera).is_empty(), "q flows");
    still(&w, &mut [&mut a, &mut b], 0, 2000).await;
    let seen = b.c.received_on(&camera).len();
    let requests = a.c.keyframe_requests.len();
    a.c.send_video(&[]);
    step(&w, &mut [&mut a, &mut b], 200).await;
    let after = b.c.received_on(&camera)[seen..].to_vec();
    assert_eq!(after.len(), 1, "the frame after the pause is forwarded");
    assert!(!after[0].keyframe(), "as the delta frame it is");
    assert_eq!(
        a.c.keyframe_requests.len(),
        requests,
        "no keyframe needed after a pause"
    );
}

/// V1n: a receiver that missed the keyframe of a video that then stands still (a share of an
/// unchanging screen) keeps asking the sender for one: the SFU does not give up on a track
/// just because it sends nothing for a while.
#[tokio::test]
async fn keyframe_requests_go_on_while_the_video_stands_still() {
    let w = media_world!();
    let (mut a, mut b, camera) = camera_pair(&w).await;
    // One delta frame (its keyframe was lost), then nothing.
    a.c.send_video(&[]);
    step(&w, &mut [&mut a, &mut b], 1300).await;
    let requests = a.c.keyframe_requests.len();
    still(&w, &mut [&mut a, &mut b], 0, 1500).await;
    assert!(
        a.c.keyframe_requests.len() > requests,
        "the SFU stopped asking for a keyframe while the video stood still"
    );
    a.c.send_video(&["q"]);
    step(&w, &mut [&mut a, &mut b], 200).await;
    let got = b.c.received_on(&camera);
    assert!(
        got.first().is_some_and(rtc_client::Received::keyframe),
        "{}",
        got.len()
    );
}

#[tokio::test]
async fn s57_speaking_follows_the_audio_level() {
    let w = media_world!();
    let (owner, other) = (w.user(), w.user());
    let cid = lounge(&w, &owner, &[&other]).await;
    let mut a = join(&w, &owner, &cid, Transport::Udp, &[]).await;
    let mut b = join(&w, &other, &cid, Transport::Udp, &[]).await;
    connect(&w, &mut [&mut a, &mut b]).await;
    let a_conn = a.conn.clone();
    wait_track(&w, &mut [&mut a, &mut b], 1, &a_conn, "audio").await;
    let speaking = |w: &World| -> Option<bool> {
        events(w, &other, "voice.speaking").last().map(|e| {
            e["speaking"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c == a_conn.as_str())
        })
    };
    let start = Instant::now();
    let mut started = None;
    while start.elapsed() < Duration::from_millis(300) {
        a.c.send_audio(-20);
        step(&w, &mut [&mut a, &mut b], 20).await;
        if started.is_none() && speaking(&w) == Some(true) {
            started = Some(start.elapsed());
        }
    }
    let last_loud = start.elapsed();
    let mut stopped = None;
    while start.elapsed() < Duration::from_millis(2000) {
        a.c.send_audio(-127);
        step(&w, &mut [&mut a, &mut b], 20).await;
        if started.is_none() && speaking(&w) == Some(true) {
            started = Some(start.elapsed());
        }
        if started.is_some() && stopped.is_none() && speaking(&w) == Some(false) {
            stopped = Some(start.elapsed());
        }
    }
    let started = started.expect("a was never speaking");
    let stopped = stopped.expect("a never stopped speaking");
    assert!(started < Duration::from_millis(400), "{started:?}");
    assert!(
        stopped >= last_loud + Duration::from_millis(400),
        "{stopped:?} vs {last_loud:?}"
    );
    let last = events(&w, &other, "voice.speaking").last().unwrap().clone();
    assert_eq!(last["channel_id"], cid.as_str());
}

/// `b` sends its microphone and its screen's sound for 400 ms.
async fn both_sounds(w: &World, a: &mut Peer, b: &mut Peer) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(400) {
        b.c.send_audio(-30);
        b.c.send_screen_audio();
        step(w, &mut [&mut *a, &mut *b], 20).await;
    }
}

/// §2.2: `self_mute` silences only the microphone, the shared screen's sound goes on;
/// `server_mute` silences both.
#[tokio::test]
async fn self_mute_keeps_screen_audio_and_server_mute_cuts_it() {
    let w = media_world!();
    let (owner, other) = (w.user(), w.user());
    let cid = lounge(&w, &owner, &[&other]).await;
    let mut a = join(&w, &owner, &cid, Transport::Udp, &[]).await;
    let mut b = join(&w, &other, &cid, Transport::Udp, &[]).await;
    connect(&w, &mut [&mut a, &mut b]).await;
    let (sdp, seq) = b.c.offer_screen(&b.conn);
    command(
        &w,
        &other,
        "rtc.offer",
        json!({ "connection_id": b.conn, "sdp": sdp, "seq": seq }),
    )
    .await
    .expect("the screen is accepted");
    let answer = answer_for(&w, &b, seq).expect("an rtc.answer");
    b.c.accept_answer(&answer).await;
    let source = b.conn.clone();
    let mic = wait_track(&w, &mut [&mut a, &mut b], 0, &source, "audio").await;
    let screen = wait_track(&w, &mut [&mut a, &mut b], 0, &source, "screen_audio").await;
    let heard = |a: &Peer, mid: &str| a.c.received_on(mid).len();
    both_sounds(&w, &mut a, &mut b).await;
    assert!(heard(&a, &mic) > 5 && heard(&a, &screen) > 5, "both flow");

    let (status, body) = w
        .voice_call(
            &other,
            "PATCH",
            &format!("/channels/{cid}/voice/me"),
            Some(json!({ "self_mute": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    both_sounds(&w, &mut a, &mut b).await;
    let (mic_n, screen_n) = (heard(&a, &mic), heard(&a, &screen));
    both_sounds(&w, &mut a, &mut b).await;
    assert_eq!(heard(&a, &mic), mic_n, "self mute stops the microphone");
    assert!(
        heard(&a, &screen) > screen_n + 5,
        "self mute keeps the screen sound"
    );

    let (status, body) = w
        .voice_call(
            &owner,
            "PATCH",
            &format!("/channels/{cid}/voice/{}", other.fid),
            Some(json!({ "server_mute": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    both_sounds(&w, &mut a, &mut b).await;
    let screen_n = heard(&a, &screen);
    both_sounds(&w, &mut a, &mut b).await;
    assert_eq!(
        heard(&a, &screen),
        screen_n,
        "server mute stops the screen sound"
    );
    assert_eq!(heard(&a, &mic), mic_n, "and the microphone");
}

#[tokio::test]
async fn s58_forwarded_payloads_are_byte_identical() {
    let w = media_world!();
    let (mut a, mut b, camera) = camera_pair(&w).await;
    subscribe_layer(&w, &b, &camera, "f").await;
    stream(&w, &mut [&mut a, &mut b], 0, 1500, true).await;
    let audio = mid_of(&w, &b, &a, "audio").unwrap();
    let sent: std::collections::HashSet<Arc<[u8]>> = a.c.sent.iter().cloned().collect();
    for mid in [&audio, &camera] {
        let got = b.c.received_on(mid);
        assert!(got.len() > 10, "only {} packets on {mid}", got.len());
        for r in got {
            assert!(
                sent.contains(&r.payload),
                "a payload changed: {:?}",
                r.payload
            );
        }
    }
}

#[tokio::test]
async fn s59_ice_over_tcp_only() {
    let w = media_world!();
    let (owner, other) = (w.user(), w.user());
    let cid = lounge(&w, &owner, &[&other]).await;
    let mut a = join(&w, &owner, &cid, Transport::Tcp, &[]).await;
    let mut b = join(&w, &other, &cid, Transport::Tcp, &[]).await;
    connect(&w, &mut [&mut a, &mut b]).await;
    let a_conn = a.conn.clone();
    let audio = wait_track(&w, &mut [&mut a, &mut b], 1, &a_conn, "audio").await;
    stream(&w, &mut [&mut a, &mut b], 0, 1000, false).await;
    assert!(b.c.received_on(&audio).len() > 10, "audio over TCP");
}

/// ICE restart (harmony-voice §5, V1c): a client offer that restarts ICE is answered, the
/// connection comes back and media keeps flowing to the other participant.
#[tokio::test]
async fn an_ice_restart_keeps_the_media_flowing() {
    let w = media_world!();
    let (owner, other) = (w.user(), w.user());
    let cid = lounge(&w, &owner, &[&other]).await;
    let mut a = join(&w, &owner, &cid, Transport::Udp, &[]).await;
    let mut b = join(&w, &other, &cid, Transport::Udp, &[]).await;
    connect(&w, &mut [&mut a, &mut b]).await;
    let a_conn = a.conn.clone();
    let audio = wait_track(&w, &mut [&mut a, &mut b], 1, &a_conn, "audio").await;
    stream(&w, &mut [&mut a, &mut b], 0, 500, false).await;
    let before = b.c.received_on(&audio).len();
    assert!(before > 5, "audio before the restart");

    // The server's ICE credentials before the restart: in every SDP it sent for this connection.
    let sent_before: Vec<(String, String)> = ["rtc.answer", "rtc.offer"]
        .iter()
        .flat_map(|name| events(&w, &a.u, name))
        .filter(|e| e["connection_id"] == a.conn.as_str())
        .map(|e| ice_credentials(e["sdp"].as_str().unwrap()))
        .collect();
    assert!(!sent_before.is_empty(), "the server's earlier SDPs");

    let (sdp, seq) = a.c.renegotiate();
    assert!(
        sdp.contains("a=ice-ufrag:"),
        "the client offer carries ICE credentials"
    );
    command(
        &w,
        &owner,
        "rtc.offer",
        json!({ "connection_id": a.conn, "sdp": sdp, "seq": seq }),
    )
    .await
    .expect("the restart offer is accepted");
    let answer = answer_for(&w, &a, seq).expect("the restart is answered");
    let (ufrag, pwd) = ice_credentials(&answer);
    for (old_ufrag, old_pwd) in &sent_before {
        assert_ne!(
            &ufrag, old_ufrag,
            "the answer has new ICE credentials (ufrag)"
        );
        assert_ne!(&pwd, old_pwd, "the answer has new ICE credentials (pwd)");
    }
    a.c.accept_answer(&answer).await;
    stream(&w, &mut [&mut a, &mut b], 0, 1500, false).await;
    assert!(
        b.c.received_on(&audio).len() > before + 20,
        "no audio after the ICE restart"
    );
}

/// CPU time (user + system) of this process in seconds, from `/proc/self/stat`.
fn cpu_seconds() -> f64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let after = stat.rsplit(')').next().unwrap_or_default();
    let f: Vec<&str> = after.split_whitespace().collect();
    // Fields 14 and 15 of the line are utime and stime (in clock ticks, 100 per second).
    let tick = |i: usize| f.get(i).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
    (tick(11) + tick(12)) / 100.0
}

/// Load check (harmony-voice §10, V1c): a full room of 25 and two more rooms of 8, every
/// participant sending audio, one sending camera; all receive. Records CPU and first-packet
/// latency (printed), with no limit beyond "everyone receives". Run on demand:
/// `cargo test -p harmony-server --test voice_media load_ -- --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load check, run on demand"]
async fn load_a_full_room_and_two_more_rooms_all_receive() {
    let w = media_world!();
    let owner = w.user();
    let big_members: Vec<User> = (0..24).map(|_| w.user()).collect();
    let refs: Vec<&User> = big_members.iter().collect();
    let big = lounge(&w, &owner, &refs).await;
    let mut rooms: Vec<(String, Vec<Peer>)> = Vec::new();
    let mut big_peers = vec![join(&w, &owner, &big, Transport::Udp, &["q", "h", "f"]).await];
    for u in &big_members {
        big_peers.push(join(&w, u, &big, Transport::Udp, &[]).await);
    }
    rooms.push((big, big_peers));
    for _ in 0..2 {
        let o = w.user();
        let ms: Vec<User> = (0..7).map(|_| w.user()).collect();
        let rs: Vec<&User> = ms.iter().collect();
        let cid = lounge(&w, &o, &rs).await;
        let mut peers = vec![join(&w, &o, &cid, Transport::Udp, &[]).await];
        for u in &ms {
            peers.push(join(&w, u, &cid, Transport::Udp, &[]).await);
        }
        rooms.push((cid, peers));
    }
    let total: usize = rooms.iter().map(|(_, p)| p.len()).sum();
    let (cpu0, wall0) = (cpu_seconds(), Instant::now());
    {
        let mut all: Vec<&mut Peer> = rooms.iter_mut().flat_map(|(_, p)| p.iter_mut()).collect();
        let t = Instant::now();
        while !all.iter().all(|p| p.c.connected) {
            assert!(t.elapsed() < Duration::from_secs(60), "not all connected");
            step(&w, &mut all, 20 * total as u64).await;
        }
        eprintln!("load: {total} participants connected in {:?}", t.elapsed());
        // Everybody sends audio for 3 s; the first participant of the big room also video.
        let t = Instant::now();
        let mut first_at: Option<Duration> = None;
        while t.elapsed() < Duration::from_secs(3) {
            for p in &mut all {
                p.c.send_audio(-30);
            }
            all[0].c.send_video(&[]);
            step(&w, &mut all, 20 * total as u64).await;
            if first_at.is_none() && all[1].c.received.iter().any(rtc_client::Received::is_audio) {
                first_at = Some(t.elapsed());
            }
        }
        eprintln!("load: first audio at the second participant after {first_at:?}");
    }
    let wall = wall0.elapsed().as_secs_f64();
    let cpu = cpu_seconds() - cpu0;
    eprintln!(
        "load: {total} participants, wall {wall:.1} s, process CPU {cpu:.1} s (includes the {total} clients)"
    );
    // Every participant receives audio of every other participant of the room, source by source.
    for (_, peers) in &rooms {
        for p in peers {
            let mapped = tracks(&w, p);
            for q in peers.iter().filter(|q| q.conn != p.conn) {
                let (mid, _, _) = mapped
                    .iter()
                    .find(|(_, source, track)| *source == q.conn && track == "audio")
                    .unwrap_or_else(|| panic!("{} has no audio track of {}", p.conn, q.conn));
                assert!(
                    p.c.received_on(mid)
                        .iter()
                        .any(rtc_client::Received::is_audio),
                    "{} received no audio of {}",
                    p.conn,
                    q.conn
                );
            }
        }
    }
}

/// A joined `a` whose first host offer (b's audio) is outstanding because it does not answer.
async fn unanswered_host_offer(w: &World) -> (Peer, Peer, u64) {
    let (owner, other) = (w.user(), w.user());
    let cid = lounge(w, &owner, &[&other]).await;
    let mut a = join(w, &owner, &cid, Transport::Udp, &[]).await;
    connect(w, &mut [&mut a]).await;
    a.auto_answer = false;
    let mut b = join(w, &other, &cid, Transport::Udp, &[]).await;
    let start = Instant::now();
    while host_offers(w, &a).is_empty() {
        assert!(start.elapsed() < Duration::from_secs(10), "no host offer");
        step(w, &mut [&mut a, &mut b], 20).await;
    }
    let seq = host_offers(w, &a)[0].0;
    (a, b, seq)
}

/// `a` applied the host's offer (b's audio), but its answer was lost: returns the offer's seq
/// and SDP and the lost answer. `b` is connected.
async fn applied_host_offer(w: &World) -> (Peer, Peer, u64, String, String) {
    let (mut a, mut b, seq) = unanswered_host_offer(w).await;
    let sdp = host_offers(w, &a)[0].1.clone();
    let answer = a.c.accept_offer(&sdp).await;
    connect(w, &mut [&mut b]).await;
    (a, b, seq, sdp, answer)
}

/// `a`'s `rtc.answer` to the host offer `seq`.
async fn send_answer(w: &World, a: &Peer, seq: u64, sdp: &str) -> Result<(), String> {
    command(
        w,
        &a.u,
        "rtc.answer",
        json!({ "connection_id": a.conn, "sdp": sdp, "seq": seq }),
    )
    .await
}

/// Runs until the host has sent `n` offers to `a` not answered yet, and checks that they are
/// all the same offer, `(seq, sdp)`.
async fn wait_resent(w: &World, a: &mut Peer, b: &mut Peer, n: usize, offer: &(u64, String)) {
    let start = Instant::now();
    while host_offers(w, a).len() < n {
        assert!(start.elapsed() < Duration::from_secs(5), "not sent again");
        step(w, &mut [&mut *a, &mut *b], 100).await;
    }
    let offers = host_offers(w, a);
    assert!(
        offers.iter().all(|o| o == offer),
        "sent again changed: {offers:?}"
    );
}

/// `a` hears `b`: b's audio is negotiated on `a`, and its packets arrive.
async fn hears(w: &World, a: &mut Peer, b: &mut Peer) {
    a.auto_answer = true;
    let source = b.conn.clone();
    let mid = wait_track(w, &mut [&mut *a, &mut *b], 0, &source, "audio").await;
    stream(w, &mut [&mut *a, &mut *b], 1, 600, false).await;
    assert!(!a.c.received_on(&mid).is_empty(), "no audio on {mid}");
}

/// V1r4 (v1a 1): after a gateway resume the host sends its outstanding offer again, unchanged:
/// a client that applied it answers it as it is.
#[tokio::test]
async fn a_resume_sends_the_outstanding_host_offer_again_unchanged() {
    let w = media_world!();
    let (mut a, mut b, seq, sdp, answer) = applied_host_offer(&w).await;
    let voice = w.voice.as_ref().unwrap();
    voice.gateway_closed(&a.u.fid, &a.u.session);
    voice.gateway_resumed(&a.u.fid, &a.u.session).await;
    wait_resent(&w, &mut a, &mut b, 2, &(seq, sdp)).await;
    send_answer(&w, &a, seq, &answer).await.expect("accepted");
    a.answered = seq;
    hears(&w, &mut a, &mut b).await;
}

/// V1r4 round 2: a host offer the client applied but did not answer is sent again unchanged
/// after the timeout, not rolled back (new mids in the old m-lines would break the client);
/// client offers stay ignored meanwhile; a duplicate answer is ignored silently.
#[tokio::test]
async fn an_unanswered_host_offer_is_sent_again_unchanged_after_the_timeout() {
    let Some((w, sfu)) = media_world_timed(Duration::from_secs(1)).await else {
        return;
    };
    let (mut a, mut b, seq, sdp, answer) = applied_host_offer(&w).await;
    wait_resent(&w, &mut a, &mut b, 3, &(seq, sdp)).await;
    let result = harmony_server::voice::Sfu::offer(
        &*sfu,
        &a.conn,
        "v=0\r\n",
        9,
        &[harmony_server::voice::TrackKind::Audio],
    )
    .await;
    assert_eq!(
        result,
        Err(harmony_server::voice::SfuError::HostOfferOutstanding)
    );
    send_answer(&w, &a, seq, &answer).await.expect("accepted");
    send_answer(&w, &a, seq, &answer)
        .await
        .expect("a duplicate is ignored");
    a.answered = seq;
    hears(&w, &mut a, &mut b).await;
}

/// V1r4 round 2 (v1c 1): a refused `rtc.answer` (unreadable, or not matching the offer) keeps
/// the host's offer: it is sent again unchanged, and the right answer to it works.
#[tokio::test]
async fn a_refused_answer_keeps_the_host_offer_and_sends_it_again() {
    let Some((w, _sfu)) = media_world_timed(Duration::from_secs(1)).await else {
        return;
    };
    let (mut a, mut b, seq, sdp, answer) = applied_host_offer(&w).await;
    let refused = send_answer(&w, &a, seq, "v=0\r\n").await;
    assert_eq!(refused, Err("VALIDATION_FAILED".to_owned()));
    // The answer without its last m-line (b's audio) does not match the offer.
    let truncated = &answer[..answer.rfind("m=").unwrap()];
    let refused = send_answer(&w, &a, seq, truncated).await;
    assert_eq!(refused, Err("VALIDATION_FAILED".to_owned()));
    wait_resent(&w, &mut a, &mut b, 2, &(seq, sdp)).await;
    send_answer(&w, &a, seq, &answer).await.expect("accepted");
    a.answered = seq;
    hears(&w, &mut a, &mut b).await;
}

/// V1r4 round 2 (v1c 5): a peer that dies (the client closed DTLS) ends the connection with
/// `media_failed` (round 3: the client joins again). The SFU reports it from its event queue, which `end` waits on: no deadlock.
#[tokio::test]
async fn a_closed_peer_ends_the_connection() {
    let w = media_world!();
    let (owner, other) = (w.user(), w.user());
    let cid = lounge(&w, &owner, &[&other]).await;
    let mut a = join(&w, &owner, &cid, Transport::Udp, &[]).await;
    let mut b = join(&w, &other, &cid, Transport::Udp, &[]).await;
    connect(&w, &mut [&mut a, &mut b]).await;
    a.c.close().await;
    let start = Instant::now();
    while events(&w, &a.u, "voice.disconnect").is_empty() {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "the connection was not ended"
        );
        step(&w, &mut [&mut b], 50).await;
    }
    assert_eq!(
        events(&w, &a.u, "voice.disconnect")[0]["reason"],
        "media_failed"
    );
    // The event queue still runs: b hears that a left.
    while !events(&w, &b.u, "voice_state.remove")
        .iter()
        .any(|e| e["connection_id"] == a.conn.as_str())
    {
        assert!(start.elapsed() < Duration::from_secs(5), "b never heard");
        step(&w, &mut [&mut b], 50).await;
    }
}

/// Runs `a` and `b` until the host ended `a`'s connection; returns the reason.
async fn wait_ended(w: &World, a: &mut Peer, b: &mut Peer) -> Value {
    let start = Instant::now();
    loop {
        if let Some(e) = events(w, &a.u, "voice.disconnect").pop() {
            return e["reason"].clone();
        }
        assert!(start.elapsed() < Duration::from_secs(5), "not ended");
        step(w, &mut [&mut *a, &mut *b], 50).await;
    }
}

/// V1r4 round 3: a host offer still unanswered a timeout after its third resend ends the
/// connection with `media_failed` (the client joins again); it was never changed.
#[tokio::test]
async fn a_host_offer_unanswered_after_three_resends_ends_the_connection() {
    let Some((w, _sfu)) = media_world_timed(Duration::from_millis(400)).await else {
        return;
    };
    let (mut a, mut b, seq, sdp, _answer) = applied_host_offer(&w).await;
    assert_eq!(wait_ended(&w, &mut a, &mut b).await, "media_failed");
    let offers = host_offers(&w, &a);
    assert_eq!(offers.len(), 4, "the offer and 3 resends: {offers:?}");
    assert!(offers.iter().all(|o| *o == (seq, sdp.clone())));
}

/// V1r4 round 4: resends while the device had no gateway connection do not count toward the
/// give-up: a resume starts the count anew, so the client gets the full three resends after it.
#[tokio::test]
async fn a_resume_starts_the_resend_count_anew() {
    let timeout = Duration::from_millis(400);
    let Some((w, _sfu)) = media_world_timed(timeout).await else {
        return;
    };
    let (mut a, mut b, seq, sdp, _answer) = applied_host_offer(&w).await;
    let voice = w.voice.as_ref().unwrap();
    voice.gateway_closed(&a.u.fid, &a.u.session);
    // Two resends go to nobody.
    wait_resent(&w, &mut a, &mut b, 3, &(seq, sdp.clone())).await;
    voice.gateway_resumed(&a.u.fid, &a.u.session).await;
    let resumed = Instant::now();
    // Three more timeouts and resends after the resume before the host gives up.
    while resumed.elapsed() < timeout * 3 + timeout / 2 {
        assert!(
            events(&w, &a.u, "voice.disconnect").is_empty(),
            "ended {:?} after the resume",
            resumed.elapsed()
        );
        step(&w, &mut [&mut a, &mut b], 50).await;
    }
    assert_eq!(wait_ended(&w, &mut a, &mut b).await, "media_failed");
    assert!(host_offers(&w, &a).iter().all(|o| *o == (seq, sdp.clone())));
}

/// V1r4 round 5: resends while the device has no gateway connection are not counted (§4.2
/// rule 4): a device gone after one counted resend is not given up for its offer while away;
/// once back, it gets three more resends.
#[tokio::test]
async fn resends_while_the_device_is_away_are_not_counted() {
    let timeout = Duration::from_millis(400);
    let Some((w, _sfu)) = media_world_timed(timeout).await else {
        return;
    };
    let (mut a, mut b, seq, sdp, _answer) = applied_host_offer(&w).await;
    wait_resent(&w, &mut a, &mut b, 2, &(seq, sdp.clone())).await;
    let voice = w.voice.as_ref().unwrap();
    voice.gateway_closed(&a.u.fid, &a.u.session);
    let away = Instant::now();
    while away.elapsed() < timeout * 5 {
        assert!(
            events(&w, &a.u, "voice.disconnect").is_empty(),
            "ended {:?} into the gap",
            away.elapsed()
        );
        step(&w, &mut [&mut a, &mut b], 50).await;
    }
    voice.gateway_resumed(&a.u.fid, &a.u.session).await;
    assert_eq!(wait_ended(&w, &mut a, &mut b).await, "media_failed");
    assert!(host_offers(&w, &a).iter().all(|o| *o == (seq, sdp.clone())));
}

/// V1r4 round 3: an answer whose m-lines match the offer but that str0m refuses (here: the
/// answer claims ICE lite like the host) ends the connection instead of a new offer with new
/// mids in the old m-lines.
#[tokio::test]
async fn an_answer_the_media_stack_refuses_ends_the_connection() {
    let w = media_world!();
    let (mut a, mut b, seq, _sdp, answer) = applied_host_offer(&w).await;
    let lite = answer.replacen("t=0 0\r\n", "t=0 0\r\na=ice-lite\r\n", 1);
    assert_ne!(lite, answer, "no t= line in {answer}");
    let refused = send_answer(&w, &a, seq, &lite).await;
    assert_eq!(refused, Err("VALIDATION_FAILED".to_owned()));
    assert_eq!(wait_ended(&w, &mut a, &mut b).await, "media_failed");
    assert!(
        host_offers(&w, &a).iter().all(|(s, _)| *s == seq),
        "no new offer"
    );
}

/// V1r4 round 3 (resume glare): the host answered the client's offer N, then offered M, and
/// both were lost with the gateway connection. After the resume the host sends its answer to N
/// before M, so the client completes N instead of rolling it back for M.
#[tokio::test]
async fn a_resume_sends_the_answer_to_the_client_offer_before_the_host_offer() {
    let w = media_world!();
    let (owner, other) = (w.user(), w.user());
    let cid = lounge(&w, &owner, &[&other]).await;
    let mut a = join(&w, &owner, &cid, Transport::Udp, &[]).await;
    connect(&w, &mut [&mut a]).await;
    a.auto_answer = false;
    let (sdp, ours) = a.c.renegotiate();
    command(
        &w,
        &a.u,
        "rtc.offer",
        json!({ "connection_id": a.conn, "sdp": sdp, "seq": ours }),
    )
    .await
    .expect("the offer is accepted");
    let lost = answer_for(&w, &a, ours).expect("answered");
    let mut b = join(&w, &other, &cid, Transport::Udp, &[]).await;
    let start = Instant::now();
    while host_offers(&w, &a).is_empty() {
        assert!(start.elapsed() < Duration::from_secs(10), "no host offer");
        step(&w, &mut [&mut a, &mut b], 20).await;
    }
    let theirs = host_offers(&w, &a)[0].0;
    let mark = w.voice_events.of_session(&a.u.fid, &a.u.session).len();
    let voice = w.voice.as_ref().unwrap();
    voice.gateway_closed(&a.u.fid, &a.u.session);
    voice.gateway_resumed(&a.u.fid, &a.u.session).await;
    let signals = |w: &World| -> Vec<(String, u64)> {
        w.voice_events.of_session(&a.u.fid, &a.u.session)[mark..]
            .iter()
            .filter(|(name, d)| {
                (name == "rtc.answer" || name == "rtc.offer")
                    && d["connection_id"] == a.conn.as_str()
            })
            .map(|(name, d)| (name.clone(), d["seq"].as_u64().unwrap()))
            .collect()
    };
    let start = Instant::now();
    while !signals(&w).contains(&("rtc.offer".to_owned(), theirs)) {
        assert!(start.elapsed() < Duration::from_secs(5), "M not sent again");
        step(&w, &mut [&mut b], 20).await;
    }
    let after = signals(&w);
    let answer_at = after
        .iter()
        .position(|s| *s == ("rtc.answer".to_owned(), ours))
        .unwrap_or_else(|| panic!("no answer to N again: {after:?}"));
    let offer_at = after
        .iter()
        .position(|s| *s == ("rtc.offer".to_owned(), theirs))
        .unwrap();
    assert!(answer_at < offer_at, "{after:?}");
    // The client completes N with the answer sent again, then answers M.
    assert_eq!(answer_for(&w, &a, ours).as_deref(), Some(lost.as_str()));
    a.c.accept_answer(&lost).await;
    hears(&w, &mut a, &mut b).await;
}

/// V1m 2: the real engine reports a client offer that meets its own, and leaves its tracks.
#[tokio::test]
async fn the_engine_reports_a_client_offer_during_a_host_offer() {
    let Some((w, sfu)) = media_world_sfu().await else {
        return;
    };
    let (mut a, mut b, _) = unanswered_host_offer(&w).await;
    let (sdp, seq) = a.c.offer(&a.conn.clone(), true, &["q", "h", "f"]);
    let result = harmony_server::voice::Sfu::offer(
        &*sfu,
        &a.conn,
        &sdp,
        seq,
        &[harmony_server::voice::TrackKind::Audio],
    )
    .await;
    assert_eq!(
        result,
        Err(harmony_server::voice::SfuError::HostOfferOutstanding)
    );
    // Nothing of that offer was applied: the host offer is still answered and media goes on.
    a.auto_answer = true;
    let source = b.conn.clone();
    wait_track(&w, &mut [&mut a, &mut b], 0, &source, "audio").await;
}

/// Two clients that see the host through `view` connect and hear each other.
async fn two_hear_each_other(
    w: &World,
    transport: Transport,
    view: RemoteView,
) -> (RtcClient, RtcClient) {
    let (owner, other) = (w.user(), w.user());
    let cid = lounge(w, &owner, &[&other]).await;
    let mut peers = Vec::new();
    for u in [&owner, &other] {
        let (peer, result) = try_join_seeing(w, u, &cid, transport, Some(view), false, &[]).await;
        result.expect("the offer is accepted");
        peers.push(peer);
    }
    let mut b = peers.pop().unwrap();
    let mut a = peers.pop().unwrap();
    connect(w, &mut [&mut a, &mut b]).await;
    let a_conn = a.conn.clone();
    let audio = wait_track(w, &mut [&mut a, &mut b], 1, &a_conn, "audio").await;
    stream(w, &mut [&mut a, &mut b], 0, 1000, false).await;
    assert!(b.c.received_on(&audio).len() > 10, "audio flows");
    (a.c, b.c)
}

fn literal(ips: &[IpAddr]) -> Vec<PublicAddress> {
    ips.iter().copied().map(PublicAddress::Ip).collect()
}

fn loopbacks() -> Vec<IpAddr> {
    vec!["127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap()]
}

/// V1t3a 4: several public addresses, all local: a client that knows only the second one
/// connects (the packets are answered from the address they came to).
#[tokio::test]
async fn a_client_that_knows_only_the_second_of_two_local_addresses_connects() {
    for transport in [Transport::Udp, Transport::Tcp] {
        let Some((w, sfu)) = media_world_with(MediaConfig {
            bind: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: 0,
            public: literal(&loopbacks()),
            ..MediaConfig::default()
        })
        .await
        else {
            return;
        };
        assert_eq!(sfu.public_ips(), loopbacks());
        let (a, b) = two_hear_each_other(&w, transport, RemoteView::Only(loopbacks()[1])).await;
        if transport == Transport::Udp {
            // Answered from the address the client sent to, not from the first candidate's.
            for c in [&a, &b] {
                assert!(
                    c.heard_from.iter().all(|f| f.ip() == loopbacks()[1]),
                    "{:?}",
                    c.heard_from
                );
            }
        }
    }
}

/// V1t4a 7 (CC11): a bind to one IPv6 address cannot serve an IPv4 public address either.
#[tokio::test]
async fn an_ipv4_address_with_a_specific_ipv6_bind_is_not_advertised() {
    if std::net::UdpSocket::bind("[::1]:0").is_err() {
        return;
    }
    let Some((_w, sfu)) = media_world_with(MediaConfig {
        bind: "::1".parse().unwrap(),
        port: 0,
        public: literal(&["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()]),
        ..MediaConfig::default()
    })
    .await
    else {
        return;
    };
    assert_eq!(sfu.public_ips(), ["::1".parse::<IpAddr>().unwrap()]);
}

/// V1t3a 4: an address the bind cannot serve is not advertised.
#[tokio::test]
async fn an_ipv6_address_with_an_ipv4_bind_is_not_advertised() {
    let Some((w, sfu)) = media_world_with(MediaConfig {
        bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port: 0,
        public: literal(&["::1".parse().unwrap(), "127.0.0.1".parse().unwrap()]),
        ..MediaConfig::default()
    })
    .await
    else {
        return;
    };
    assert_eq!(sfu.public_ips(), ["127.0.0.1".parse::<IpAddr>().unwrap()]);
    let owner = w.user();
    let cid = lounge(&w, &owner, &[]).await;
    let (peer, result) = try_join(&w, &owner, &cid, Transport::Udp, false, &[]).await;
    result.expect("the offer is accepted");
    let _ = peer;
    let sdp = w
        .voice_events
        .for_session(&owner.fid, &owner.session, "rtc.answer")
        .pop()
        .unwrap()["sdp"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(sdp.contains("a=candidate:"), "{sdp}");
    assert!(!sdp.contains("::1"), "{sdp}");
}

/// V1t3a 4: addresses that are not the machine's own (behind NAT or a container) stay on one
/// socket, and a client that reaches them through the container's address connects.
#[tokio::test]
async fn two_addresses_that_are_not_local_fall_back_to_one_socket_and_connect() {
    let public: Vec<IpAddr> = vec!["192.0.2.10".parse().unwrap(), "192.0.2.11".parse().unwrap()];
    for transport in [Transport::Udp, Transport::Tcp] {
        let Some((w, sfu)) = media_world_with(MediaConfig {
            bind: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: 0,
            public: literal(&public),
            ..MediaConfig::default()
        })
        .await
        else {
            return;
        };
        assert_eq!(sfu.public_ips(), public);
        two_hear_each_other(&w, transport, RemoteView::Rewrite(loopbacks()[0])).await;
    }
}

// ---- public addresses given as names ----

/// Answers lookups with what the test set last; an unset name fails.
#[derive(Default)]
struct FakeDns {
    answers: Mutex<HashMap<String, Vec<IpAddr>>>,
    lookups: AtomicUsize,
}

impl FakeDns {
    fn with(name: &str, answer: &[&str]) -> Arc<Self> {
        let dns = Arc::new(Self::default());
        dns.set(name, answer);
        dns
    }

    fn set(&self, name: &str, answer: &[&str]) {
        let answer = answer.iter().map(|a| a.parse().unwrap()).collect();
        self.answers.lock().unwrap().insert(name.to_owned(), answer);
    }

    fn fail(&self, name: &str) {
        self.answers.lock().unwrap().remove(name);
    }

    /// Waits until `n` more lookups were made.
    async fn after(&self, n: usize) {
        let end = self.lookups.load(Ordering::SeqCst) + n;
        let start = Instant::now();
        while self.lookups.load(Ordering::SeqCst) < end {
            assert!(start.elapsed() < Duration::from_secs(5), "no new lookup");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

impl Resolve for FakeDns {
    fn resolve<'a>(&'a self, name: &'a str) -> BoxFuture<'a, std::io::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            self.answers
                .lock()
                .unwrap()
                .get(name)
                .cloned()
                .ok_or_else(|| std::io::Error::other("no such name"))
        })
    }
}

const NAME: &str = "voice.example.org";

async fn named_sfu(bind: &str, public: Vec<PublicAddress>, dns: Arc<FakeDns>) -> Arc<MediaSfu> {
    let config = MediaConfig {
        bind: bind.parse().unwrap(),
        port: 0,
        public,
        initial_bitrate: 10_000_000,
        ..MediaConfig::default()
    };
    let every = Refresh {
        known: Duration::from_millis(30),
        unknown: Duration::from_millis(30),
    };
    MediaSfu::start_with(config, dns, every)
        .await
        .expect("the SFU starts")
}

fn name() -> Vec<PublicAddress> {
    vec![PublicAddress::Name(NAME.to_owned())]
}

fn addresses(list: &[&str]) -> Vec<IpAddr> {
    list.iter().map(|a| a.parse().unwrap()).collect()
}

async fn wait_public(sfu: &MediaSfu, want: &[&str]) {
    let start = Instant::now();
    while sfu.public_ips() != addresses(want) {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "still {:?}, not {want:?}",
            sfu.public_ips()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// The host's candidate addresses in an SDP.
fn candidate_ips(sdp: &str) -> std::collections::BTreeSet<String> {
    sdp.lines()
        .filter(|l| l.starts_with("a=candidate:"))
        .filter_map(|l| l.split_whitespace().nth(4).map(str::to_owned))
        .collect()
}

#[tokio::test]
async fn a_name_that_changes_gives_new_calls_the_new_address_and_keeps_calls_under_way() {
    let dns = FakeDns::with(NAME, &["192.0.2.10"]);
    let sfu = named_sfu("127.0.0.1", name(), dns.clone()).await;
    assert_eq!(sfu.public_ips(), addresses(&["192.0.2.10"]));
    let Some(w) = World::voice_media(sfu.clone()).await else {
        return;
    };
    let (owner, other, third) = (w.user(), w.user(), w.user());
    let cid = lounge(&w, &owner, &[&other, &third]).await;
    let view = Some(RemoteView::Rewrite(loopbacks()[0]));
    let mut peers = Vec::new();
    for u in [&owner, &other] {
        let (peer, result) = try_join_seeing(&w, u, &cid, Transport::Udp, view, false, &[]).await;
        result.expect("the offer is accepted");
        peers.push(peer);
    }
    let mut b = peers.pop().unwrap();
    let mut a = peers.pop().unwrap();
    connect(&w, &mut [&mut a, &mut b]).await;
    let a_conn = a.conn.clone();
    let audio = wait_track(&w, &mut [&mut a, &mut b], 1, &a_conn, "audio").await;

    dns.set(NAME, &["192.0.2.11"]);
    wait_public(&sfu, &["192.0.2.11"]).await;

    // The call under way goes on.
    stream(&w, &mut [&mut a, &mut b], 0, 1000, false).await;
    assert!(b.c.received_on(&audio).len() > 10, "audio flows");

    // A new call gets the new address only.
    let (mut c, result) = try_join_seeing(&w, &third, &cid, Transport::Udp, view, false, &[]).await;
    result.expect("the offer is accepted");
    let answer = events(&w, &third, "rtc.answer").pop().unwrap();
    assert_eq!(
        candidate_ips(answer["sdp"].as_str().unwrap()),
        ["192.0.2.11".to_owned()].into()
    );
    // A new negotiation of an earlier participant has it too.
    let start = Instant::now();
    let offered = loop {
        if let Some((_, sdp)) = host_offers(&w, &a).pop() {
            break sdp;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "no host offer");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert!(candidate_ips(&offered).contains("192.0.2.11"), "{offered}");
    connect(&w, &mut [&mut a, &mut b, &mut c]).await;
    let c_conn = c.conn.clone();
    wait_track(&w, &mut [&mut a, &mut b, &mut c], 0, &c_conn, "audio").await;
}

#[tokio::test]
async fn a_failed_lookup_keeps_the_last_known_address() {
    let dns = FakeDns::with(NAME, &["192.0.2.10"]);
    let sfu = named_sfu("127.0.0.1", name(), dns.clone()).await;
    dns.fail(NAME);
    dns.after(3).await;
    assert_eq!(sfu.public_ips(), addresses(&["192.0.2.10"]));
    // An answer with nothing the bind can serve keeps it too.
    dns.set(NAME, &["2001:db8::1"]);
    dns.after(3).await;
    assert_eq!(sfu.public_ips(), addresses(&["192.0.2.10"]));
}

#[tokio::test]
async fn with_nothing_known_voice_says_why_and_works_once_the_lookup_succeeds() {
    let dns = Arc::new(FakeDns::default());
    let sfu = named_sfu("127.0.0.1", name(), dns.clone()).await;
    assert_eq!(sfu.public_ips(), addresses(&[]));
    let participant = |n: &str| SfuParticipant {
        room: "room".to_owned(),
        connection_id: n.to_owned(),
        fid: "fid".to_owned(),
        session_id: "session".to_owned(),
        enforcement: Enforcement {
            send_audio: true,
            video: true,
            send_screen_audio: true,
            receive_audio: true,
        },
    };
    let refused = sfu.add(participant("one")).await;
    let Err(SfuError::Unavailable(why)) = refused else {
        panic!("{refused:?}");
    };
    assert!(why.contains(NAME), "{why}");
    // Tried again soon.
    dns.set(NAME, &["192.0.2.10"]);
    wait_public(&sfu, &["192.0.2.10"]).await;
    sfu.add(participant("two")).await.expect("joins now");
}

#[tokio::test]
async fn several_answers_keep_the_setting_order_with_ipv4_first_per_name() {
    if std::net::UdpSocket::bind("[::]:0").is_err() {
        return;
    }
    let dns = FakeDns::with(NAME, &["2001:db8::9", "192.0.2.21", "192.0.2.20"]);
    let public = vec![
        PublicAddress::Ip("2001:db8::1".parse().unwrap()),
        PublicAddress::Name(NAME.to_owned()),
        PublicAddress::Ip("192.0.2.20".parse().unwrap()),
    ];
    let sfu = named_sfu("::", public, dns.clone()).await;
    let want = addresses(&["2001:db8::1", "192.0.2.20", "192.0.2.21", "2001:db8::9"]);
    assert_eq!(sfu.public_ips(), want);
    // The same answers in another order are no change.
    dns.set(NAME, &["192.0.2.20", "2001:db8::9", "192.0.2.21"]);
    dns.after(3).await;
    assert_eq!(sfu.public_ips(), want);
}

/// Split DNS at home.
#[tokio::test]
async fn a_private_answer_is_used() {
    let dns = FakeDns::with(NAME, &["10.0.0.5"]);
    let sfu = named_sfu("0.0.0.0", name(), dns).await;
    assert_eq!(sfu.public_ips(), addresses(&["10.0.0.5"]));
}

#[tokio::test]
async fn addresses_alone_are_never_looked_up() {
    let dns = Arc::new(FakeDns::default());
    let sfu = named_sfu("127.0.0.1", literal(&loopbacks()[..1]), dns.clone()).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(sfu.public_ips(), loopbacks()[..1]);
    assert_eq!(dns.lookups.load(Ordering::SeqCst), 0);
}
