// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! harmony-voice server conformance (harmony-voice §11.1, cases S-1 to S-21) and the signalling
//! plumbing to the media server, against the fake SFU. Test names start with the case id.
//! Needs `HARMONY_TEST_DATABASE_URL`.

#![allow(
    clippy::too_many_lines,
    clippy::doc_markdown,
    clippy::assert_is_empty,
    clippy::format_push_string
)]

mod chat_support;

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use chat_support::{User, World, code};
use harmony_core::gateway::ContinuityProfile;
use harmony_server::{
    chat::perms,
    voice::{SfuEvent, TrackKind, TrackMapping, VoiceSettings, testing::FakeCall},
};
use serde_json::{Value, json};

/// A community with an MLS group for its public scope and a voice channel `lounge`.
struct Room {
    id: String,
    general: String,
    group: String,
    lounge: String,
}

async fn voice_channel(w: &World, owner: &User, community: &str, overwrites: Value) -> String {
    let (status, body) = w
        .post(
            owner,
            &format!("/communities/{community}/channels"),
            json!({ "type": "voice", "name": "Lounge", "overwrites": overwrites }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["id"].as_str().unwrap().to_owned()
}

async fn setup(w: &World, owner: &User, members: &[&User]) -> Room {
    let view = w.community(owner, "Voice club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    let general = World::general(&view);
    let group = w.make_group(owner).await;
    for m in members {
        w.join(owner, &id, m).await;
    }
    let lounge = voice_channel(w, owner, &id, json!([])).await;
    Room {
        id,
        general,
        group,
        lounge,
    }
}

async fn subscribe(w: &World, u: &User) {
    w.voice
        .as_ref()
        .unwrap()
        .subscribe(&u.fid, &u.session)
        .await;
}

async fn join(w: &World, u: &User, cid: &str, body: Value) -> (StatusCode, Value) {
    w.voice_call(u, "POST", &format!("/channels/{cid}/voice"), Some(body))
        .await
}

/// Subscribes and joins; returns the connection id.
async fn enter(w: &World, u: &User, cid: &str) -> String {
    subscribe(w, u).await;
    let (status, body) = join(w, u, cid, json!({ "self_mute": false, "self_deaf": false })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["state"]["connection_id"].as_str().unwrap().to_owned()
}

fn events(w: &World, u: &User, name: &str) -> Vec<Value> {
    w.voice_events.for_session(&u.fid, &u.session, name)
}

/// Waits up to `within` for a dispatch `name` to `u` that `pred` accepts.
async fn wait_for(
    w: &World,
    u: &User,
    name: &str,
    within: Duration,
    pred: impl Fn(&Value) -> bool,
) -> Option<Value> {
    let start = Instant::now();
    loop {
        if let Some(found) = events(w, u, name).into_iter().find(|e| pred(e)) {
            return Some(found);
        }
        if start.elapsed() > within {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn set_everyone(w: &World, owner: &User, community: &str, bits: u64) {
    let (status, body) = w
        .patch(
            owner,
            &format!("/roles/{community}"),
            json!({ "permissions": bits.to_string() }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn participants(w: &World, u: &User, cid: &str) -> Vec<Value> {
    let (status, body) = w
        .voice_call(u, "GET", &format!("/channels/{cid}/voice"), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["items"].as_array().unwrap().clone()
}

async fn command(w: &World, u: &User, name: &str, data: Value) -> Result<(), String> {
    w.voice
        .as_ref()
        .unwrap()
        .command(&u.fid, &u.session, name, &data)
        .await
        .map_err(|e| e.code().as_str().to_owned())
}

/// A moderator with `bits` through a role.
async fn moderator(w: &World, owner: &User, room: &Room, bits: u64) -> (User, String) {
    let m = w.user();
    w.join(owner, &room.id, &m).await;
    let role = w.role(owner, &room.id, "Mods", bits).await;
    w.give_role(owner, &room.id, &m, &[&role]).await;
    (m, role)
}

async fn moderate(
    w: &World,
    by: &User,
    cid: &str,
    target: &User,
    body: Value,
) -> (StatusCode, Value) {
    w.voice_call(
        by,
        "PATCH",
        &format!("/channels/{cid}/voice/{}", target.fid),
        Some(body),
    )
    .await
}

const VOICE_BITS: u64 = perms::DEFAULT_EVERYONE | perms::VOICE_EVERYONE;

#[tokio::test]
async fn s1_without_voice_a_voice_channel_is_unsupported() {
    let w = world!(|c: &mut harmony_server::ChatConfig| c.voice = false);
    let owner = w.user();
    let view = w.community(&owner, "No voice").await;
    let id = view["community"]["id"].as_str().unwrap();
    let (status, body) = w
        .post(
            &owner,
            &format!("/communities/{id}/channels"),
            json!({ "type": "voice", "name": "Lounge" }),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{body}");
    assert_eq!(code(&body), "UNSUPPORTED");
    // And the defaults stay the chat ones.
    let everyone = view["roles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == id)
        .unwrap()
        .clone();
    assert_eq!(everyone["permissions"], perms::DEFAULT_EVERYONE.to_string());
}

#[tokio::test]
async fn s2_a_voice_channel_shares_the_public_scope_group() {
    let w = world!();
    let owner = w.user();
    let room = setup(&w, &owner, &[]).await;
    let (status, view) = w.get(&owner, &format!("/communities/{}", room.id)).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let channels = view["channels"].as_array().unwrap();
    let group_of =
        |cid: &str| channels.iter().find(|c| c["id"] == cid).unwrap()["group_id"].clone();
    assert_eq!(group_of(&room.general), json!(room.group));
    assert_eq!(group_of(&room.lounge), json!(room.group));
    let lounge = channels.iter().find(|c| c["id"] == room.lounge).unwrap();
    assert_eq!(lounge["type"], "voice");
    // New communities give @everyone CONNECT | SPEAK | VIDEO.
    let everyone = view["roles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == room.id)
        .unwrap()
        .clone();
    assert_eq!(everyone["permissions"], VOICE_BITS.to_string());
}

#[tokio::test]
async fn s3_joining_without_connect_is_refused() {
    let w = world!();
    let owner = w.user();
    let member = w.user();
    let room = setup(&w, &owner, &[&member]).await;
    set_everyone(&w, &owner, &room.id, perms::DEFAULT_EVERYONE).await;
    subscribe(&w, &member).await;
    let (status, body) = join(
        &w,
        &member,
        &room.lounge,
        json!({ "self_mute": false, "self_deaf": false }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(code(&body), "MISSING_PERMISSION");
    assert_eq!(body["details"]["permission"], "CONNECT");
}

#[tokio::test]
async fn s4_joining_without_a_voice_gateway_subscription_is_refused() {
    let w = world!();
    let owner = w.user();
    let room = setup(&w, &owner, &[]).await;
    let (status, body) = join(
        &w,
        &owner,
        &room.lounge,
        json!({ "self_mute": false, "self_deaf": false }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(code(&body), "GATEWAY_REQUIRED");
    // A closed gateway connection is not a live subscription either.
    subscribe(&w, &owner).await;
    w.voice
        .as_ref()
        .unwrap()
        .gateway_closed(&owner.fid, &owner.session);
    let (status, body) = join(
        &w,
        &owner,
        &room.lounge,
        json!({ "self_mute": false, "self_deaf": false }),
    )
    .await;
    assert_eq!(code(&body), "GATEWAY_REQUIRED", "{status} {body}");
}

#[tokio::test]
async fn s5_an_unapproved_device_cannot_join() {
    let Some(w) = World::approving().await else {
        return;
    };
    let owner = w.user();
    // The first device is approved (as if it had published the approval root, chat §4.2.7).
    w.get(&owner, "/mls/key-packages/count").await;
    sqlx::query("UPDATE chat_devices SET approved = true WHERE fid = $1 AND session_id = $2")
        .bind(&owner.fid)
        .bind(&owner.session)
        .execute(&w.pool)
        .await
        .unwrap();
    let room = setup(&w, &owner, &[]).await;
    let laptop = w.device_of(&owner);
    subscribe(&w, &laptop).await;
    let (status, body) = join(
        &w,
        &laptop,
        &room.lounge,
        json!({ "self_mute": false, "self_deaf": false }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(code(&body), "NOT_ENTITLED");
}

#[tokio::test]
async fn s6_the_26th_participant_is_refused() {
    let w = world!();
    let owner = w.user();
    let members: Vec<User> = (0..25).map(|_| w.user()).collect();
    let refs: Vec<&User> = members.iter().collect();
    let room = setup(&w, &owner, &refs).await;
    enter(&w, &owner, &room.lounge).await;
    for m in &members[..24] {
        enter(&w, m, &room.lounge).await;
    }
    let last = &members[24];
    subscribe(&w, last).await;
    let (status, body) = join(
        &w,
        last,
        &room.lounge,
        json!({ "self_mute": false, "self_deaf": false }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(code(&body), "LIMIT_REACHED");
    assert_eq!(body["details"]["limit"], "room_participants");
}

#[tokio::test]
async fn s7_joining_from_another_device_replaces_the_connection() {
    let w = world!();
    let owner = w.user();
    let alice = w.user();
    let room = setup(&w, &owner, &[&alice]).await;
    let other = voice_channel(&w, &owner, &room.id, json!([])).await;
    subscribe(&w, &owner).await;
    let phone = enter(&w, &alice, &room.lounge).await;
    let laptop = w.device_of(&alice);
    let new = enter(&w, &laptop, &other).await;

    let disconnect = events(&w, &alice, "voice.disconnect");
    assert_eq!(disconnect.len(), 1, "{disconnect:?}");
    assert_eq!(disconnect[0]["reason"], "replaced");
    assert_eq!(disconnect[0]["connection_id"], phone);

    let seen: Vec<(String, Value)> = w
        .voice_events
        .of_session(&owner.fid, &owner.session)
        .into_iter()
        .filter(|(_, d)| d["fid"] == alice.fid)
        .collect();
    let remove = seen
        .iter()
        .position(|(t, d)| t == "voice_state.remove" && d["connection_id"] == phone)
        .expect("a remove for the old connection");
    let update = seen
        .iter()
        .position(|(t, d)| t == "voice_state.update" && d["connection_id"] == new)
        .expect("an update for the new connection");
    assert!(remove < update, "{seen:?}");
    assert_eq!(seen[remove].1["reason"], "replaced");
    assert!(participants(&w, &owner, &room.lounge).await.is_empty());
}

#[tokio::test]
async fn s8_self_deaf_implies_self_mute() {
    let w = world!();
    let owner = w.user();
    let room = setup(&w, &owner, &[]).await;
    subscribe(&w, &owner).await;
    let (status, body) = join(
        &w,
        &owner,
        &room.lounge,
        json!({ "self_mute": false, "self_deaf": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"]["self_deaf"], true);
    assert_eq!(body["state"]["self_mute"], true);
    assert_eq!(body["state"]["community_id"], room.id);
    assert_eq!(body["state"]["verification"], "currentVerified");
    assert_eq!(body["participants"].as_array().unwrap().len(), 1);
    assert!(body["ice_servers"].is_array());
}

#[tokio::test]
async fn s9_without_speak_a_participant_is_suppressed() {
    let w = world!();
    let owner = w.user();
    let member = w.user();
    let room = setup(&w, &owner, &[&member]).await;
    set_everyone(&w, &owner, &room.id, VOICE_BITS & !perms::SPEAK).await;
    let quiet = enter(&w, &member, &room.lounge).await;
    let loud = enter(&w, &owner, &room.lounge).await;
    let state = participants(&w, &owner, &room.lounge)
        .await
        .into_iter()
        .find(|s| s["connection_id"] == quiet)
        .unwrap();
    assert_eq!(state["suppress"], true);
    assert!(
        !w.sfu.forwards_audio(&quiet, &loud),
        "no audio from a suppressed participant"
    );
    assert!(w.sfu.forwards_audio(&loud, &quiet));
}

fn offer(conn: &str, tracks: &[&str]) -> String {
    let mut sdp = "v=0\r\n".to_owned();
    for t in tracks {
        sdp.push_str(&format!(
            "m=x 9 UDP/TLS/RTP/SAVPF 96\r\na=msid:{conn} {t}\r\n"
        ));
    }
    sdp
}

/// V1m (§4.2 rule 4): a client offer that crosses the host's offer before the voice module has
/// relayed it is ignored, not refused: a refusal can reach the client after it rolled that offer
/// back for the host's and made the next one, and then undo that one. Refusals of an offer
/// name it (`details.seq`).
#[tokio::test]
async fn s10b_a_client_offer_crossing_a_host_offer_in_flight_is_ignored() {
    let w = world!();
    let owner = w.user();
    let member = w.user();
    let room = setup(&w, &owner, &[&member]).await;
    set_everyone(&w, &owner, &room.id, VOICE_BITS & !perms::VIDEO).await;
    let conn = enter(&w, &member, &room.lounge).await;
    w.sfu.offer_in_flight(&conn);
    let crossing = command(
        &w,
        &member,
        "rtc.offer",
        json!({ "connection_id": conn, "sdp": offer(&conn, &["audio"]), "seq": 1 }),
    )
    .await;
    assert_eq!(crossing, Ok(()));
    assert!(events(&w, &member, "rtc.answer").is_empty());

    w.sfu
        .emit(SfuEvent::Offer {
            connection_id: conn.clone(),
            sdp: "v=0 host".into(),
            seq: 1,
        })
        .await;
    command(
        &w,
        &member,
        "rtc.answer",
        json!({ "connection_id": conn, "sdp": "v=0 answer", "seq": 1 }),
    )
    .await
    .unwrap();
    let refused = w
        .voice
        .as_ref()
        .unwrap()
        .command(
            &member.fid,
            &member.session,
            "rtc.offer",
            &json!({ "connection_id": conn, "sdp": offer(&conn, &["audio", "camera"]), "seq": 2 }),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.code().as_str(), "VALIDATION_FAILED");
    assert_eq!(refused.details().get("seq"), Some(&json!(2)));
}

#[tokio::test]
async fn s10_a_camera_without_video_is_refused() {
    let w = world!();
    let owner = w.user();
    let member = w.user();
    let room = setup(&w, &owner, &[&member]).await;
    set_everyone(&w, &owner, &room.id, VOICE_BITS & !perms::VIDEO).await;
    let conn = enter(&w, &member, &room.lounge).await;
    let result = command(
        &w,
        &member,
        "rtc.offer",
        json!({ "connection_id": conn, "sdp": offer(&conn, &["audio", "camera"]), "seq": 1 }),
    )
    .await;
    assert_eq!(result, Err("VALIDATION_FAILED".to_owned()));
    let state = &participants(&w, &member, &room.lounge).await[0];
    assert_eq!(state["camera"], false);
    // Audio alone is fine.
    command(
        &w,
        &member,
        "rtc.offer",
        json!({ "connection_id": conn, "sdp": offer(&conn, &["audio"]), "seq": 2 }),
    )
    .await
    .unwrap();
    let answer = events(&w, &member, "rtc.answer");
    assert_eq!(answer.len(), 1);
    assert_eq!(answer[0]["seq"], 2);
}

#[tokio::test]
async fn s11_server_mute_persists_across_rejoin() {
    let w = world!();
    let owner = w.user();
    let target = w.user();
    let room = setup(&w, &owner, &[&target]).await;
    let (moderator, _) = moderator(&w, &owner, &room, perms::MUTE_MEMBERS).await;
    let mod_conn = enter(&w, &moderator, &room.lounge).await;
    enter(&w, &target, &room.lounge).await;
    let (status, body) = moderate(
        &w,
        &moderator,
        &room.lounge,
        &target,
        json!({ "server_mute": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["server_mute"], true);

    let (status, _) = w
        .voice_call(
            &target,
            "DELETE",
            &format!("/channels/{}/voice", room.lounge),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = join(
        &w,
        &target,
        &room.lounge,
        json!({ "self_mute": false, "self_deaf": false }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"]["server_mute"], true);
    let conn = body["state"]["connection_id"].as_str().unwrap();
    assert!(!w.sfu.forwards_audio(conn, &mod_conn));
    assert!(w.sfu.forwards_audio(&mod_conn, conn));
}

#[tokio::test]
async fn s12_a_server_deafened_participant_receives_no_audio() {
    let w = world!();
    let owner = w.user();
    let target = w.user();
    let room = setup(&w, &owner, &[&target]).await;
    let (moderator, _) = moderator(&w, &owner, &room, perms::DEAFEN_MEMBERS).await;
    let mod_conn = enter(&w, &moderator, &room.lounge).await;
    let conn = enter(&w, &target, &room.lounge).await;
    assert!(w.sfu.forwards_audio(&mod_conn, &conn));
    let (status, body) = moderate(
        &w,
        &moderator,
        &room.lounge,
        &target,
        json!({ "server_deaf": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["server_deaf"], true);
    assert!(!w.sfu.forwards_audio(&mod_conn, &conn));
    assert!(!w.sfu.participant(&conn).unwrap().enforcement.receive_audio);
}

#[tokio::test]
async fn s13_muting_a_member_not_below_the_caller_is_refused() {
    let w = world!();
    let owner = w.user();
    let target = w.user();
    let room = setup(&w, &owner, &[&target]).await;
    let (moderator, role) = moderator(&w, &owner, &room, perms::MUTE_MEMBERS).await;
    w.give_role(&owner, &room.id, &target, &[&role]).await;
    enter(&w, &target, &room.lounge).await;
    let (status, body) = moderate(
        &w,
        &moderator,
        &room.lounge,
        &target,
        json!({ "server_mute": true }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(code(&body), "ROLE_HIERARCHY");
}

#[tokio::test]
async fn s14_moving_to_a_channel_the_target_cannot_join_is_refused() {
    let w = world!();
    let owner = w.user();
    let target = w.user();
    let room = setup(&w, &owner, &[&target]).await;
    let closed = voice_channel(
        &w,
        &owner,
        &room.id,
        json!([{ "type": "role", "id": room.id, "allow": "0", "deny": perms::CONNECT.to_string() }]),
    )
    .await;
    let (moderator, _) = moderator(&w, &owner, &room, perms::MOVE_MEMBERS).await;
    enter(&w, &target, &room.lounge).await;
    let (status, body) = moderate(
        &w,
        &moderator,
        &room.lounge,
        &target,
        json!({ "channel_id": closed }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(code(&body), "MISSING_PERMISSION");
    assert_eq!(participants(&w, &owner, &room.lounge).await.len(), 1);
}

#[tokio::test]
async fn s15_a_moved_participant_rejoins_the_target() {
    let w = world!();
    let owner = w.user();
    let target = w.user();
    let room = setup(&w, &owner, &[&target]).await;
    let other = voice_channel(&w, &owner, &room.id, json!([])).await;
    let (moderator, _) = moderator(&w, &owner, &room, perms::MOVE_MEMBERS).await;
    enter(&w, &target, &room.lounge).await;
    let (status, body) = moderate(
        &w,
        &moderator,
        &room.lounge,
        &target,
        json!({ "channel_id": other }),
    )
    .await;
    assert!(status.is_success(), "{status} {body}");
    let disconnect = events(&w, &target, "voice.disconnect");
    assert_eq!(disconnect.len(), 1, "{disconnect:?}");
    assert_eq!(disconnect[0]["reason"], "moved");
    assert_eq!(disconnect[0]["to_channel_id"], other);
    assert_eq!(disconnect[0]["by"], moderator.fid);
    let (status, body) = join(
        &w,
        &target,
        &other,
        json!({ "self_mute": false, "self_deaf": false }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"]["channel_id"], other);
}

#[tokio::test]
async fn s16_losing_view_channel_disconnects_within_5_seconds() {
    let w = world!();
    let owner = w.user();
    let member = w.user();
    let room = setup(&w, &owner, &[&member]).await;
    let conn = enter(&w, &member, &room.lounge).await;
    let (status, body) = w
        .patch(
            &owner,
            &format!("/channels/{}", room.lounge),
            json!({ "overwrites": [{ "type": "role", "id": room.id, "allow": "0", "deny": perms::VIEW_CHANNEL.to_string() }] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let found = wait_for(
        &w,
        &member,
        "voice.disconnect",
        Duration::from_secs(5),
        |e| e["connection_id"] == conn,
    )
    .await
    .expect("voice.disconnect within 5 s");
    assert_eq!(found["reason"], "permission");
    assert!(w.sfu.participant(&conn).is_none(), "the SFU dropped it");
}

/// A server the community blocks during a call loses its members' voice connections.
#[tokio::test]
async fn blocking_a_server_during_a_call_ends_its_members_voice_connections() {
    let w = world!();
    let owner = w.user();
    let member = w.user_on("evil.test");
    let room = setup(&w, &owner, &[&member]).await;
    let conn = enter(&w, &member, &room.lounge).await;
    let (status, body) = w
        .patch(
            &owner,
            &format!("/communities/{}", room.id),
            json!({ "federation_policy": { "mode": "blocklist", "domains": ["evil.test"] } }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let found = wait_for(
        &w,
        &member,
        "voice.disconnect",
        Duration::from_secs(5),
        |e| e["connection_id"] == conn,
    )
    .await
    .expect("voice.disconnect within 5 s of the block");
    assert_eq!(found["reason"], "permission");
    assert!(w.sfu.participant(&conn).is_none(), "the SFU dropped it");
}

/// C-7: a member removed from the community during a call loses their voice connection.
#[tokio::test]
async fn c7_kicking_a_member_during_a_call_ends_their_voice_connection() {
    let w = world!();
    let owner = w.user();
    let member = w.user();
    let room = setup(&w, &owner, &[&member]).await;
    let conn = enter(&w, &member, &room.lounge).await;
    assert!(
        w.sfu.participant(&conn).is_some(),
        "in the call before the kick"
    );
    let (status, body) = w
        .delete(
            &owner,
            &format!("/communities/{}/members/{}", room.id, member.fid),
        )
        .await;
    assert!(status.is_success(), "{status} {body}");
    let found = wait_for(
        &w,
        &member,
        "voice.disconnect",
        Duration::from_secs(5),
        |e| e["connection_id"] == conn,
    )
    .await
    .expect("voice.disconnect within 5 s of the kick");
    assert_eq!(found["reason"], "permission");
    assert!(w.sfu.participant(&conn).is_none(), "the SFU dropped it");
}

#[tokio::test]
async fn s17_deleting_a_voice_channel_disconnects_everyone() {
    let w = world!();
    let owner = w.user();
    let member = w.user();
    let room = setup(&w, &owner, &[&member]).await;
    enter(&w, &owner, &room.lounge).await;
    enter(&w, &member, &room.lounge).await;
    let (status, body) = w
        .delete(&owner, &format!("/channels/{}", room.lounge))
        .await;
    assert!(status.is_success(), "{status} {body}");
    for u in [&owner, &member] {
        let found = wait_for(&w, u, "voice.disconnect", Duration::from_secs(5), |_| true)
            .await
            .expect("voice.disconnect");
        assert_eq!(found["reason"], "channel_deleted");
    }
}

#[tokio::test]
async fn s18_a_closed_gateway_ends_the_connection_after_the_grace() {
    let settings = VoiceSettings {
        gateway_grace: Duration::from_millis(600),
        ..World::voice_settings()
    };
    let Some(w) = World::voice_timed(settings).await else {
        return;
    };
    let owner = w.user();
    let member = w.user();
    let resumer = w.user();
    let room = setup(&w, &owner, &[&member, &resumer]).await;
    subscribe(&w, &owner).await;
    let conn = enter(&w, &member, &room.lounge).await;
    let kept = enter(&w, &resumer, &room.lounge).await;
    let voice = w.voice.as_ref().unwrap();
    voice.gateway_closed(&member.fid, &member.session);
    voice.gateway_closed(&resumer.fid, &resumer.session);
    tokio::time::sleep(Duration::from_millis(200)).await;
    voice.gateway_resumed(&resumer.fid, &resumer.session).await;
    let is_remove = |e: &Value| e["connection_id"] == conn;
    assert!(
        events(&w, &owner, "voice_state.remove")
            .iter()
            .all(|e| !is_remove(e)),
        "not before the grace ends"
    );
    let removed = wait_for(
        &w,
        &owner,
        "voice_state.remove",
        Duration::from_secs(3),
        is_remove,
    )
    .await
    .expect("voice_state.remove after the grace");
    assert_eq!(removed["reason"], "timeout");
    let left: Vec<Value> = participants(&w, &owner, &room.lounge).await;
    assert_eq!(left.len(), 1);
    assert_eq!(
        left[0]["connection_id"], kept,
        "a resumed gateway keeps its connection"
    );
}

#[tokio::test]
async fn s19_a_connection_without_ice_times_out() {
    let settings = VoiceSettings {
        connect_timeout: Duration::from_millis(600),
        ..World::voice_settings()
    };
    let Some(w) = World::voice_timed(settings).await else {
        return;
    };
    let owner = w.user();
    let member = w.user();
    let room = setup(&w, &owner, &[&member]).await;
    let idle = enter(&w, &member, &room.lounge).await;
    let live = enter(&w, &owner, &room.lounge).await;
    w.sfu.connect(&live).await;
    let found = wait_for(
        &w,
        &member,
        "voice.disconnect",
        Duration::from_secs(3),
        |e| e["connection_id"] == idle,
    )
    .await
    .expect("voice.disconnect after the setup timeout");
    assert_eq!(found["reason"], "timeout");
    let left = participants(&w, &owner, &room.lounge).await;
    assert_eq!(left.len(), 1);
    assert_eq!(left[0]["connection_id"], live);
}

#[tokio::test]
async fn s20_a_voice_channel_holds_no_messages() {
    let w = world!();
    let owner = w.user();
    let room = setup(&w, &owner, &[]).await;
    let env = w.envelope(&owner, &room.lounge, &room.group, 0);
    let (status, body) = w.send_envelope(&owner, &room.lounge, &env).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{body}");
    assert_eq!(code(&body), "UNSUPPORTED");
}

#[tokio::test]
async fn s21_each_moderation_action_writes_one_audit_entry() {
    let w = world!();
    let owner = w.user();
    let target = w.user();
    let room = setup(&w, &owner, &[&target]).await;
    enter(&w, &target, &room.lounge).await;
    for body in [
        json!({ "server_mute": true }),
        json!({ "server_deaf": true }),
        json!({ "channel_id": null }),
    ] {
        let (status, reply) = moderate(&w, &owner, &room.lounge, &target, body).await;
        assert!(status.is_success(), "{status} {reply}");
    }
    let (status, log) = w
        .get(
            &owner,
            &format!("/communities/{}/audit-log?limit=100", room.id),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{log}");
    let entries: Vec<&Value> = log["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["action"].as_str().unwrap().starts_with("voice."))
        .collect();
    let of = |action: &str| -> Vec<&&Value> {
        entries.iter().filter(|e| e["action"] == action).collect()
    };
    assert_eq!(of("voice.mute").len(), 1, "{entries:?}");
    assert_eq!(of("voice.deafen").len(), 1);
    assert_eq!(of("voice.disconnect").len(), 1);
    let mute = of("voice.mute")[0];
    assert_eq!(mute["target_type"], "member");
    assert_eq!(mute["target_id"], target.fid);
    assert_eq!(
        mute["changes"]["server_mute"],
        json!({ "old": false, "new": true })
    );
    assert_eq!(
        of("voice.disconnect")[0]["changes"]["channel_id"],
        room.lounge
    );
    assert_eq!(
        events(&w, &target, "voice.disconnect")[0]["reason"],
        "disconnected"
    );
}

// ---- beyond §11.1: ready, self state, stored moderation and the signalling plumbing ----

#[tokio::test]
async fn ready_lists_the_rooms_the_device_can_view() {
    let w = world!();
    let owner = w.user();
    let member = w.user();
    let room = setup(&w, &owner, &[&member]).await;
    let conn = enter(&w, &owner, &room.lounge).await;
    subscribe(&w, &member).await;
    let ready = events(&w, &member, "voice.ready");
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0]["voice_states"][0]["connection_id"], conn);
    assert_eq!(ready[0]["self"], Value::Null);
    assert_eq!(ready[0]["calls"], json!([]));
    let mine = events(&w, &owner, "voice.ready");
    assert_eq!(mine[0]["self"], Value::Null, "subscribed before joining");
}

#[tokio::test]
async fn self_state_changes_reach_viewers() {
    let w = world!();
    let owner = w.user();
    let member = w.user();
    let room = setup(&w, &owner, &[&member]).await;
    subscribe(&w, &owner).await;
    let conn = enter(&w, &member, &room.lounge).await;
    let (status, body) = w
        .voice_call(
            &member,
            "PATCH",
            &format!("/channels/{}/voice/me", room.lounge),
            Some(json!({ "self_deaf": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["self_mute"], true);
    assert!(
        !w.sfu.participant(&conn).unwrap().enforcement.send_audio,
        "self mute is enforced too"
    );
    let updates = events(&w, &owner, "voice_state.update");
    assert_eq!(updates.last().unwrap()["self_deaf"], true);
}

#[tokio::test]
async fn server_mute_can_be_set_for_a_member_who_is_not_connected() {
    let w = world!();
    let owner = w.user();
    let target = w.user();
    let room = setup(&w, &owner, &[&target]).await;
    let (status, body) = w
        .voice_call(
            &owner,
            "PATCH",
            &format!("/communities/{}/members/{}/voice", room.id, target.fid),
            Some(json!({ "server_mute": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({ "server_mute": true, "server_deaf": false }));
    subscribe(&w, &target).await;
    let (_, body) = join(
        &w,
        &target,
        &room.lounge,
        json!({ "self_mute": false, "self_deaf": false }),
    )
    .await;
    assert_eq!(body["state"]["server_mute"], true);
}

#[tokio::test]
async fn signalling_is_routed_between_device_and_sfu() {
    let w = world!();
    let owner = w.user();
    let member = w.user();
    let outsider = w.user();
    let room = setup(&w, &owner, &[&member, &outsider]).await;
    subscribe(&w, &outsider).await;
    let a = enter(&w, &owner, &room.lounge).await;
    let b = enter(&w, &member, &room.lounge).await;

    // Only the device's current connection is accepted.
    let wrong = command(
        &w,
        &member,
        "rtc.candidate",
        json!({ "connection_id": a, "candidate": null }),
    )
    .await;
    assert_eq!(wrong, Err("NOT_FOUND".to_owned()));
    assert_eq!(
        command(&w, &member, "rtc.dance", json!({})).await,
        Err("UNSUPPORTED".to_owned())
    );

    // A client offer with a camera sets `camera` once the SFU accepted it.
    command(
        &w,
        &member,
        "rtc.offer",
        json!({ "connection_id": b, "sdp": offer(&b, &["audio", "camera"]), "seq": 1 }),
    )
    .await
    .unwrap();
    assert_eq!(events(&w, &member, "rtc.answer")[0]["connection_id"], b);
    let updated = events(&w, &owner, "voice_state.update");
    assert_eq!(updated.last().unwrap()["camera"], true);

    // Host events go to the device, with the sender's identity added to the track map.
    w.sfu
        .emit(SfuEvent::Tracks {
            connection_id: a.clone(),
            tracks: vec![TrackMapping {
                mid: "3".into(),
                source: b.clone(),
                track: TrackKind::Camera,
            }],
        })
        .await;
    w.sfu
        .emit(SfuEvent::Offer {
            connection_id: a.clone(),
            sdp: "v=0 host".into(),
            seq: 1,
        })
        .await;
    let tracks = events(&w, &owner, "rtc.tracks");
    assert_eq!(
        tracks[0]["tracks"][0],
        json!({ "mid": "3", "source": b, "fid": member.fid, "session_id": member.session, "track": "camera" })
    );
    assert_eq!(events(&w, &owner, "rtc.offer")[0]["seq"], 1);

    // Glare: while the host's offer is outstanding, a client offer is ignored.
    command(
        &w,
        &owner,
        "rtc.offer",
        json!({ "connection_id": a, "sdp": offer(&a, &["audio"]), "seq": 1 }),
    )
    .await
    .unwrap();
    let offers = |w: &World| {
        w.sfu
            .calls()
            .iter()
            .filter(|c| matches!(c, FakeCall::Offer(id, _, _) if *id == a))
            .count()
    };
    assert_eq!(offers(&w), 0);
    command(
        &w,
        &owner,
        "rtc.answer",
        json!({ "connection_id": a, "sdp": "v=0 answer", "seq": 1 }),
    )
    .await
    .unwrap();
    command(
        &w,
        &owner,
        "rtc.offer",
        json!({ "connection_id": a, "sdp": offer(&a, &["audio"]), "seq": 2 }),
    )
    .await
    .unwrap();
    assert_eq!(offers(&w), 1);

    // Speaking goes to the room only (VQ8).
    w.sfu
        .emit(SfuEvent::Speaking {
            room: room.lounge.clone(),
            speaking: vec![b.clone()],
            active: Some(b.clone()),
        })
        .await;
    assert_eq!(
        events(&w, &owner, "voice.speaking")[0]["speaking"],
        json!([b])
    );
    assert_eq!(events(&w, &member, "voice.speaking").len(), 1);
    assert!(events(&w, &outsider, "voice.speaking").is_empty());
}

fn small_room(limit: usize) -> VoiceSettings {
    VoiceSettings {
        room_limit: limit,
        ..World::voice_settings()
    }
}

#[tokio::test]
async fn a_move_into_a_full_room_is_refused() {
    let Some(w) = World::voice_timed(small_room(2)).await else {
        return;
    };
    let owner = w.user();
    let (a, b, target) = (w.user(), w.user(), w.user());
    let room = setup(&w, &owner, &[&a, &b, &target]).await;
    let other = voice_channel(&w, &owner, &room.id, json!([])).await;
    let (moderator, _) = moderator(&w, &owner, &room, perms::MOVE_MEMBERS).await;
    enter(&w, &a, &other).await;
    enter(&w, &b, &other).await;
    enter(&w, &target, &room.lounge).await;
    let (status, body) = moderate(
        &w,
        &moderator,
        &room.lounge,
        &target,
        json!({ "channel_id": other }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(code(&body), "LIMIT_REACHED");
    assert_eq!(participants(&w, &owner, &room.lounge).await.len(), 1);
}

#[tokio::test]
async fn a_moved_in_participant_who_loses_connect_is_disconnected() {
    let w = world!();
    let owner = w.user();
    let target = w.user();
    let room = setup(&w, &owner, &[&target]).await;
    let other = voice_channel(&w, &owner, &room.id, json!([])).await;
    let (moderator, _) = moderator(&w, &owner, &room, perms::MOVE_MEMBERS).await;
    enter(&w, &target, &room.lounge).await;
    let (status, body) = moderate(
        &w,
        &moderator,
        &room.lounge,
        &target,
        json!({ "channel_id": other }),
    )
    .await;
    assert!(status.is_success(), "{status} {body}");
    let (status, body) = join(&w, &target, &other, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let conn = body["state"]["connection_id"].as_str().unwrap().to_owned();
    let (status, body) = w
        .patch(
            &owner,
            &format!("/channels/{other}"),
            json!({ "overwrites": [{ "type": "role", "id": room.id, "allow": "0", "deny": perms::CONNECT.to_string() }] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let found = wait_for(
        &w,
        &target,
        "voice.disconnect",
        Duration::from_secs(5),
        |e| e["connection_id"] == conn,
    )
    .await
    .expect("voice.disconnect after losing CONNECT");
    assert_eq!(found["reason"], "permission");
}

#[tokio::test]
async fn entering_the_restricted_continuity_profile_ends_the_connection() {
    let w = world!();
    let owner = w.user();
    let (stays, goes) = (w.user(), w.user());
    let room = setup(&w, &owner, &[&stays, &goes]).await;
    let kept = enter(&w, &stays, &room.lounge).await;
    let conn = enter(&w, &goes, &room.lounge).await;
    let voice = w.voice.as_ref().unwrap();
    voice
        .continuity_changed(
            &stays.fid,
            &stays.session,
            Some(ContinuityProfile::Availability),
        )
        .await;
    voice
        .continuity_changed(
            &goes.fid,
            &goes.session,
            Some(ContinuityProfile::Restricted),
        )
        .await;
    let found = events(&w, &goes, "voice.disconnect");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0]["reason"], "permission");
    assert_eq!(found[0]["connection_id"], conn);
    let left = participants(&w, &owner, &room.lounge).await;
    assert_eq!(left.len(), 1);
    assert_eq!(left[0]["connection_id"], kept);
}

#[tokio::test]
async fn a_resumed_device_gets_fresh_tracks_and_speaking() {
    let w = world!();
    let owner = w.user();
    let member = w.user();
    let room = setup(&w, &owner, &[&member]).await;
    enter(&w, &member, &room.lounge).await;
    let voice = w.voice.as_ref().unwrap();
    voice.gateway_closed(&member.fid, &member.session);
    assert!(events(&w, &member, "rtc.tracks").is_empty());
    voice.gateway_resumed(&member.fid, &member.session).await;
    assert_eq!(events(&w, &member, "rtc.tracks").len(), 1);
    let speaking = events(&w, &member, "voice.speaking");
    assert_eq!(speaking.len(), 1, "{speaking:?}");
    assert_eq!(speaking[0]["channel_id"], room.lounge);
}

#[tokio::test]
async fn simultaneous_joins_cannot_exceed_the_room_limit() {
    let Some(w) = World::voice_timed(small_room(3)).await else {
        return;
    };
    let owner = w.user();
    let (a, b, c) = (w.user(), w.user(), w.user());
    let room = setup(&w, &owner, &[&a, &b, &c]).await;
    enter(&w, &owner, &room.lounge).await;
    enter(&w, &a, &room.lounge).await;
    subscribe(&w, &b).await;
    subscribe(&w, &c).await;
    let body = json!({ "self_mute": false, "self_deaf": false });
    let (rb, rc) = tokio::join!(
        join(&w, &b, &room.lounge, body.clone()),
        join(&w, &c, &room.lounge, body.clone()),
    );
    let ok = [&rb, &rc].iter().filter(|r| r.0 == StatusCode::OK).count();
    assert_eq!(ok, 1, "{rb:?} {rc:?}");
    assert_eq!(participants(&w, &owner, &room.lounge).await.len(), 3);
}

fn turn_world_settings(limit: usize) -> VoiceSettings {
    VoiceSettings {
        turn: Some(harmony_server::voice::TurnConfig::new(
            vec![
                "turn:turn.example.org:3478?transport=udp".into(),
                "turns:turn.example.org:5349?transport=tcp".into(),
            ],
            "s3cret".into(),
        )),
        ice_limit: (limit, Duration::from_secs(60)),
        ..World::voice_settings()
    }
}

#[tokio::test]
async fn s60_ice_servers_carry_turn_credentials_when_configured() {
    let Some(w) = World::voice_timed(turn_world_settings(10)).await else {
        return;
    };
    let owner = w.user();
    let room = setup(&w, &owner, &[]).await;
    let (status, body) = w.voice_call(&owner, "GET", "/ice-servers", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let entry = &body["ice_servers"][0];
    assert_eq!(entry["urls"].as_array().unwrap().len(), 2);
    let username = entry["username"].as_str().unwrap();
    let (expiry, id) = username.split_once(':').unwrap();
    let expiry: i64 = expiry.parse().unwrap();
    let now = chrono_free_now_secs();
    assert!(expiry > now && expiry <= now + 24 * 3600, "{username}");
    assert!(
        !username.contains(&owner.fid),
        "the id must not reveal the actor"
    );
    assert!(!id.contains(&owner.fid));
    assert_eq!(
        entry["credential"],
        harmony_server::voice::turn::credential("s3cret", username)
    );
    assert_eq!(body["expires_at"].as_i64().unwrap() / 1000, expiry);

    // The join response carries credentials too (§2.3).
    subscribe(&w, &owner).await;
    let (status, body) = join(&w, &owner, &room.lounge, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ice_servers"][0]["urls"].as_array().unwrap().len(), 2);
    assert!(body["ice_servers"][0]["username"].is_string());
}

#[tokio::test]
async fn s60_ice_servers_are_rate_limited_per_session() {
    let Some(w) = World::voice_timed(turn_world_settings(3)).await else {
        return;
    };
    let owner = w.user();
    let other = w.user();
    for _ in 0..3 {
        let (status, _) = w.voice_call(&owner, "GET", "/ice-servers", None).await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, body) = w.voice_call(&owner, "GET", "/ice-servers", None).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(code(&body), "RATE_LIMITED");
    let (status, _) = w.voice_call(&other, "GET", "/ice-servers", None).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn s60_without_turn_the_list_is_empty() {
    let world = world!();
    let owner = world.user();
    let (status, body) = world.voice_call(&owner, "GET", "/ice-servers", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ice_servers"], json!([]));
}

fn chrono_free_now_secs() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

#[tokio::test]
async fn member_flags_need_the_permission_in_the_targets_current_channel() {
    let w = world!();
    let owner = w.user();
    let target = w.user();
    let room = setup(&w, &owner, &[&target]).await;
    let (moderator, role) = moderator(&w, &owner, &room, perms::MUTE_MEMBERS).await;
    // In "staff" the moderator's role loses MUTE_MEMBERS.
    let staff = voice_channel(
        &w,
        &owner,
        &room.id,
        json!([{ "type": "role", "id": role, "allow": "0", "deny": perms::MUTE_MEMBERS.to_string() }]),
    )
    .await;
    let path = format!("/communities/{}/members/{}/voice", room.id, target.fid);
    enter(&w, &target, &staff).await;
    let (status, body) = w
        .voice_call(
            &moderator,
            "PATCH",
            &path,
            Some(json!({ "server_mute": true })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(code(&body), "MISSING_PERMISSION");
    // Not connected: some voice channel where it holds is enough.
    w.voice
        .as_ref()
        .unwrap()
        .unsubscribe(&target.fid, &target.session)
        .await;
    let (status, body) = w
        .voice_call(
            &moderator,
            "PATCH",
            &path,
            Some(json!({ "server_mute": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_baseline_session_ends_with_permission_and_gets_no_voice_service() {
    let w = world!();
    let owner = w.user();
    let (watcher, goes) = (w.user(), w.user());
    let room = setup(&w, &owner, &[&watcher, &goes]).await;
    enter(&w, &goes, &room.lounge).await;
    subscribe(&w, &watcher).await;
    let voice = w.voice.as_ref().unwrap();
    voice
        .continuity_changed(&goes.fid, &goes.session, Some(ContinuityProfile::Baseline))
        .await;
    let found = events(&w, &goes, "voice.disconnect");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0]["reason"], "permission");
    assert!(participants(&w, &owner, &room.lounge).await.is_empty());
    // The baseline session cannot (re)subscribe: no voice.ready, no join.
    let before = events(&w, &goes, "voice.ready").len();
    subscribe(&w, &goes).await;
    assert_eq!(events(&w, &goes, "voice.ready").len(), before);
    let (status, body) = join(&w, &goes, &room.lounge, json!({})).await;
    assert_eq!(code(&body), "GATEWAY_REQUIRED", "{status} {body}");
}

#[tokio::test]
async fn the_availability_profile_updates_verification_of_a_live_connection() {
    let w = world!();
    let owner = w.user();
    let (watcher, u) = (w.user(), w.user());
    let room = setup(&w, &owner, &[&watcher, &u]).await;
    enter(&w, &u, &room.lounge).await;
    subscribe(&w, &watcher).await;
    let voice = w.voice.as_ref().unwrap();
    voice
        .continuity_changed(&u.fid, &u.session, Some(ContinuityProfile::Availability))
        .await;
    let upd = events(&w, &watcher, "voice_state.update");
    assert_eq!(upd.last().unwrap()["verification"], "degradedContinuity");
    voice.continuity_changed(&u.fid, &u.session, None).await;
    let upd = events(&w, &watcher, "voice_state.update");
    assert_eq!(upd.last().unwrap()["verification"], "currentVerified");
    assert_eq!(upd.len(), 2);
}

#[tokio::test]
async fn a_move_grant_survives_a_join_that_fails_a_later_check() {
    let w = world!();
    let owner = w.user();
    let target = w.user();
    let room = setup(&w, &owner, &[&target]).await;
    let other = voice_channel(&w, &owner, &room.id, json!([])).await;
    let (moderator, _) = moderator(&w, &owner, &room, perms::MOVE_MEMBERS).await;
    enter(&w, &target, &room.lounge).await;
    let (status, body) = moderate(
        &w,
        &moderator,
        &room.lounge,
        &target,
        json!({ "channel_id": other }),
    )
    .await;
    assert!(status.is_success(), "{status} {body}");
    // Without CONNECT for everyone the target only gets in through the grant.
    set_everyone(&w, &owner, &room.id, perms::DEFAULT_EVERYONE).await;
    let voice = w.voice.as_ref().unwrap();
    voice.unsubscribe(&target.fid, &target.session).await;
    let (_, body) = join(&w, &target, &other, json!({})).await;
    assert_eq!(code(&body), "GATEWAY_REQUIRED", "{body}");
    subscribe(&w, &target).await;
    let (status, body) = join(&w, &target, &other, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_join_counts_against_the_ice_limit() {
    let Some(w) = World::voice_timed(turn_world_settings(2)).await else {
        return;
    };
    let owner = w.user();
    let room = setup(&w, &owner, &[]).await;
    subscribe(&w, &owner).await;
    let (status, _) = w.voice_call(&owner, "GET", "/ice-servers", None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = join(&w, &owner, &room.lounge, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = join(&w, &owner, &room.lounge, json!({})).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(code(&body), "RATE_LIMITED");
}

#[tokio::test]
async fn a_restricted_session_gets_no_ice_servers() {
    let Some(w) = World::voice_timed(turn_world_settings(10)).await else {
        return;
    };
    let owner = w.user();
    w.tokens
        .set_profile(&owner.token, Some(ContinuityProfile::Restricted));
    let (status, body) = w.voice_call(&owner, "GET", "/ice-servers", None).await;
    assert_eq!(code(&body), "CONTINUITY_RESTRICTED", "{status} {body}");
}

#[tokio::test]
async fn a_resumed_baseline_session_gets_no_voice_service() {
    let w = world!();
    let owner = w.user();
    let (watcher, b) = (w.user(), w.user());
    let room = setup(&w, &owner, &[&watcher, &b]).await;
    let voice = w.voice.as_ref().unwrap();
    voice
        .continuity_changed(&b.fid, &b.session, Some(ContinuityProfile::Baseline))
        .await;
    voice.gateway_resumed(&b.fid, &b.session).await;
    let (_, body) = join(&w, &b, &room.lounge, json!({})).await;
    assert_eq!(code(&body), "GATEWAY_REQUIRED", "{body}");
}

#[tokio::test]
async fn a_retired_device_is_no_longer_baseline() {
    let w = world!();
    let owner = w.user();
    let b = w.user();
    let room = setup(&w, &owner, &[&b]).await;
    let voice = w.voice.as_ref().unwrap();
    voice
        .continuity_changed(&b.fid, &b.session, Some(ContinuityProfile::Baseline))
        .await;
    voice.device_retired(&b.fid, &b.session).await;
    enter(&w, &b, &room.lounge).await;
}

#[tokio::test]
async fn a_failed_join_does_not_use_an_ice_slot() {
    let Some(w) = World::voice_timed(turn_world_settings(1)).await else {
        return;
    };
    let owner = w.user();
    let room = setup(&w, &owner, &[]).await;
    // No gateway subscription: the join fails before credentials are issued.
    let (_, body) = join(&w, &owner, &room.lounge, json!({})).await;
    assert_eq!(code(&body), "GATEWAY_REQUIRED", "{body}");
    subscribe(&w, &owner).await;
    let (status, body) = join(&w, &owner, &room.lounge, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Runs `rtc.offer` and returns the refusal.
async fn offer_refusal(w: &World, u: &User, data: Value) -> harmony_server::chat::ChatError {
    w.voice
        .as_ref()
        .unwrap()
        .command(&u.fid, &u.session, "rtc.offer", &data)
        .await
        .unwrap_err()
}

/// V1r4 (v1m 1, §4.2 rule 5): every refusal of an `rtc.offer` names the offer, also the ones
/// before the SDP is read (rate limit, unknown connection, a missing field).
#[tokio::test]
async fn every_rtc_offer_refusal_carries_the_seq() {
    let w = world!();
    let owner = w.user();
    let member = w.user();
    let room = setup(&w, &owner, &[&member]).await;
    let conn = enter(&w, &member, &room.lounge).await;
    let unknown = offer_refusal(
        &w,
        &member,
        json!({ "connection_id": "nope", "sdp": offer("nope", &["audio"]), "seq": 4 }),
    )
    .await;
    assert_eq!(unknown.code().as_str(), "NOT_FOUND");
    assert_eq!(unknown.details().get("seq"), Some(&json!(4)));
    let missing = offer_refusal(&w, &member, json!({ "connection_id": conn, "seq": 5 })).await;
    assert_eq!(missing.code().as_str(), "VALIDATION_FAILED");
    assert_eq!(missing.details().get("seq"), Some(&json!(5)), "{missing:?}");
    for _ in 0..50 {
        let _ = command(
            &w,
            &member,
            "rtc.candidate",
            json!({ "connection_id": conn, "candidate": null }),
        )
        .await;
    }
    let limited = offer_refusal(
        &w,
        &member,
        json!({ "connection_id": conn, "sdp": offer(&conn, &["audio"]), "seq": 6 }),
    )
    .await;
    assert_eq!(limited.code().as_str(), "RATE_LIMITED");
    assert_eq!(limited.details().get("seq"), Some(&json!(6)), "{limited:?}");
}

/// V1r4 (v1c 2): the SFU hears that the `rtc.answer` was sent, and only then may it make its
/// own offer; an ignored client offer is not answered.
#[tokio::test]
async fn the_sfu_is_told_when_the_answer_was_sent() {
    let w = world!();
    let owner = w.user();
    let member = w.user();
    let room = setup(&w, &owner, &[&member]).await;
    let conn = enter(&w, &member, &room.lounge).await;
    command(
        &w,
        &member,
        "rtc.offer",
        json!({ "connection_id": conn, "sdp": offer(&conn, &["audio"]), "seq": 1 }),
    )
    .await
    .unwrap();
    assert!(w.sfu.calls().contains(&FakeCall::Answered(conn.clone(), 1)));
    assert_eq!(events(&w, &member, "rtc.answer").len(), 1);
}

/// V1r4 round 2: a client offer sent again after it was answered (the answer was lost) gets
/// the same answer again, without a second SFU offer; also while a host offer is outstanding.
#[tokio::test]
async fn a_client_offer_answered_already_gets_the_same_answer_again() {
    let w = world!();
    let owner = w.user();
    let member = w.user();
    let room = setup(&w, &owner, &[&member]).await;
    let conn = enter(&w, &member, &room.lounge).await;
    let data = json!({ "connection_id": conn, "sdp": offer(&conn, &["audio"]), "seq": 1 });
    command(&w, &member, "rtc.offer", data.clone())
        .await
        .unwrap();
    w.sfu
        .emit(SfuEvent::Offer {
            connection_id: conn.clone(),
            sdp: "v=0 host".into(),
            seq: 1,
        })
        .await;
    command(&w, &member, "rtc.offer", data).await.unwrap();
    let answers = events(&w, &member, "rtc.answer");
    assert_eq!(answers.len(), 2, "{answers:?}");
    assert_eq!(answers[0], answers[1]);
    let offers = w
        .sfu
        .calls()
        .into_iter()
        .filter(|c| matches!(c, FakeCall::Offer(..)))
        .count();
    assert_eq!(offers, 1);
    // A new client offer during the host's is still ignored, however long it waits.
    let next = json!({ "connection_id": conn, "sdp": offer(&conn, &["audio"]), "seq": 2 });
    command(&w, &member, "rtc.offer", next).await.unwrap();
    assert_eq!(events(&w, &member, "rtc.answer").len(), 2, "ignored");
}

/// V1r4 (v1c 5): a peer that died ends the connection at once, so the client joins again.
#[tokio::test]
async fn a_failed_media_connection_is_ended() {
    let w = world!();
    let owner = w.user();
    let member = w.user();
    let room = setup(&w, &owner, &[&member]).await;
    let conn = enter(&w, &member, &room.lounge).await;
    w.sfu
        .emit(SfuEvent::Failed {
            connection_id: conn.clone(),
        })
        .await;
    // Ended off the SFU's event queue (`end` waits for that queue).
    let start = std::time::Instant::now();
    while events(&w, &member, "voice.disconnect").is_empty() {
        assert!(start.elapsed() < Duration::from_secs(2), "not ended");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let disconnect = events(&w, &member, "voice.disconnect");
    assert_eq!(disconnect.len(), 1, "{disconnect:?}");
    assert_eq!(disconnect[0]["reason"], "media_failed");
    assert!(w.sfu.participant(&conn).is_none());
}

/// V1r4 round 3: a client that cannot apply the host's offer says so (`rtc.answer` with
/// `error` and the offer's `seq`); the host ends the connection with `media_failed`, so the
/// client joins again with a fresh peer. A refusal of another offer is ignored.
#[tokio::test]
async fn a_client_that_cannot_apply_the_host_offer_is_ended_with_media_failed() {
    let w = world!();
    let owner = w.user();
    let member = w.user();
    let room = setup(&w, &owner, &[&member]).await;
    let conn = enter(&w, &member, &room.lounge).await;
    let data = json!({ "connection_id": conn, "sdp": offer(&conn, &["audio"]), "seq": 1 });
    command(&w, &member, "rtc.offer", data).await.unwrap();
    w.sfu
        .emit(SfuEvent::Offer {
            connection_id: conn.clone(),
            sdp: "v=0 host".into(),
            seq: 1,
        })
        .await;
    let stale = json!({ "connection_id": conn, "seq": 2, "error": "cannot apply" });
    command(&w, &member, "rtc.answer", stale).await.unwrap();
    assert!(events(&w, &member, "voice.disconnect").is_empty());
    assert!(w.sfu.participant(&conn).is_some());
    let refusal = json!({ "connection_id": conn, "seq": 1, "error": "cannot apply" });
    command(&w, &member, "rtc.answer", refusal).await.unwrap();
    let disconnect = wait_for(
        &w,
        &member,
        "voice.disconnect",
        Duration::from_secs(2),
        |e| e["connection_id"] == conn.as_str(),
    )
    .await
    .expect("the connection is ended");
    assert_eq!(disconnect["reason"], "media_failed");
    assert!(w.sfu.participant(&conn).is_none());
    assert!(
        !w.sfu
            .calls()
            .iter()
            .any(|c| matches!(c, FakeCall::Answer(..))),
        "a refusal is not an answer for the SFU"
    );
}

/// V1r4 round 4: only a string `error` is a refusal; `"error": null` or a non-string is
/// refused by validation and leaves the connection and the host offer as they are.
#[tokio::test]
async fn an_answer_error_that_is_not_a_string_is_refused_by_validation() {
    let w = world!();
    let owner = w.user();
    let member = w.user();
    let room = setup(&w, &owner, &[&member]).await;
    let conn = enter(&w, &member, &room.lounge).await;
    let data = json!({ "connection_id": conn, "sdp": offer(&conn, &["audio"]), "seq": 1 });
    command(&w, &member, "rtc.offer", data).await.unwrap();
    w.sfu
        .emit(SfuEvent::Offer {
            connection_id: conn.clone(),
            sdp: "v=0 host".into(),
            seq: 1,
        })
        .await;
    for error in [Value::Null, json!(7), json!({ "why": "x" })] {
        let data = json!({ "connection_id": conn, "seq": 1, "error": error });
        let refused = command(&w, &member, "rtc.answer", data).await;
        assert!(refused.is_err(), "{error} was taken: {refused:?}");
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(events(&w, &member, "voice.disconnect").is_empty());
    assert!(w.sfu.participant(&conn).is_some());
}

/// V1r4 round 3: an answer the SFU refuses leaves the host offer outstanding in the voice
/// module (client offers stay ignored), and the refusal names the offer (`details.seq`).
#[tokio::test]
async fn a_refused_answer_keeps_the_host_offer_and_names_its_seq() {
    let w = world!();
    let owner = w.user();
    let member = w.user();
    let room = setup(&w, &owner, &[&member]).await;
    let conn = enter(&w, &member, &room.lounge).await;
    let data = json!({ "connection_id": conn, "sdp": offer(&conn, &["audio"]), "seq": 1 });
    command(&w, &member, "rtc.offer", data).await.unwrap();
    w.sfu
        .emit(SfuEvent::Offer {
            connection_id: conn.clone(),
            sdp: "v=0 host".into(),
            seq: 1,
        })
        .await;
    w.sfu.refuse_answers();
    let refused = w
        .voice
        .as_ref()
        .unwrap()
        .command(
            &member.fid,
            &member.session,
            "rtc.answer",
            &json!({ "connection_id": conn, "sdp": "v=0 answer", "seq": 1 }),
        )
        .await
        .expect_err("refused");
    assert_eq!(refused.details().get("seq"), Some(&json!(1)), "{refused:?}");
    let next = json!({ "connection_id": conn, "sdp": offer(&conn, &["audio"]), "seq": 2 });
    command(&w, &member, "rtc.offer", next).await.unwrap();
    assert_eq!(events(&w, &member, "rtc.answer").len(), 1, "ignored");
    let offers = w
        .sfu
        .calls()
        .into_iter()
        .filter(|c| matches!(c, FakeCall::Offer(..)))
        .count();
    assert_eq!(offers, 1);
}

/// V1r4 (v1c 7): a join replaced while its `add` is still pending leaves no peer behind.
#[tokio::test]
async fn a_join_replaced_before_its_add_arrives_leaves_no_ghost_peer() {
    let w = world!();
    let owner = w.user();
    let room = setup(&w, &owner, &[]).await;
    subscribe(&w, &owner).await;
    let gate = w.sfu.gate_add();
    let body = json!({ "self_mute": false, "self_deaf": false });
    let first = join(&w, &owner, &room.lounge, body.clone());
    let second = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let result = join(&w, &owner, &room.lounge, body.clone()).await;
        gate.notify_one();
        result
    };
    let (_first, (status, second)) = tokio::join!(first, second);
    assert_eq!(status, StatusCode::OK, "{second}");
    let kept = second["state"]["connection_id"]
        .as_str()
        .unwrap()
        .to_owned();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(w.sfu.connections(), vec![kept]);
}

/// V1r5 (v1b 3): `voice.ready` is the first voice event a subscription sees, and what happens
/// while it is being built still reaches the device afterwards.
#[tokio::test]
async fn voice_ready_is_the_first_event_of_a_subscription() {
    let w = world!();
    let (owner, bob) = (w.user(), w.user());
    let room = setup(&w, &owner, &[&bob]).await;
    let gate = w.voice_events.gate_next("voice.ready");
    let subscribing = subscribe(&w, &bob);
    let meanwhile = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let id = enter(&w, &owner, &room.lounge).await;
        gate.notify_one();
        id
    };
    let ((), id) = tokio::join!(subscribing, meanwhile);
    let names: Vec<String> = w
        .voice_events
        .of_session(&bob.fid, &bob.session)
        .into_iter()
        .map(|(t, _)| t)
        .collect();
    assert_eq!(
        names.first().map(String::as_str),
        Some("voice.ready"),
        "{names:?}"
    );
    let updates = events(&w, &bob, "voice_state.update");
    assert!(
        updates.iter().any(|u| u["connection_id"] == id),
        "the join is delivered after ready"
    );
}

/// V1r5 (v1b 6): a join whose device unsubscribes before the connection is inserted leaves no
/// connection behind.
#[tokio::test]
async fn a_join_racing_an_unsubscribe_leaves_no_orphan_connection() {
    let w = world!();
    let owner = w.user();
    let room = setup(&w, &owner, &[]).await;
    subscribe(&w, &owner).await;
    // Holds the join at its read of the stored server mute.
    let mut tx = w.pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE voice_member_states IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await
        .unwrap();
    let body = json!({ "self_mute": false, "self_deaf": false });
    let joining = join(&w, &owner, &room.lounge, body);
    let meanwhile = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        w.voice
            .as_ref()
            .unwrap()
            .unsubscribe(&owner.fid, &owner.session)
            .await;
        tx.commit().await.unwrap();
    };
    let ((status, body), ()) = tokio::join!(joining, meanwhile);
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(code(&body), "GATEWAY_REQUIRED", "{body}");
    assert!(w.sfu.connections().is_empty());
    let (_, list) = w
        .voice_call(
            &owner,
            "GET",
            &format!("/channels/{}/voice", room.lounge),
            None,
        )
        .await;
    assert_eq!(list.as_array().map(Vec::len).or(Some(0)), Some(0), "{list}");
}

/// V1r5 (v1b 7): concurrent server mute and deafen of one member both stick.
#[tokio::test]
async fn concurrent_server_mute_and_deafen_do_not_lose_an_update() {
    let w = world!();
    let owner = w.user();
    let targets: Vec<User> = (0..8).map(|_| w.user()).collect();
    let room = setup(&w, &owner, &targets.iter().collect::<Vec<_>>()).await;
    let patch = |t: &User, body: Value| {
        let path = format!("/communities/{}/members/{}/voice", room.id, t.fid);
        let (w, owner) = (&w, &owner);
        async move { w.voice_call(owner, "PATCH", &path, Some(body)).await }
    };
    for t in &targets {
        let (mute, deaf) = tokio::join!(
            patch(t, json!({ "server_mute": true })),
            patch(t, json!({ "server_deaf": true }))
        );
        assert_eq!(mute.0, StatusCode::OK, "{}", mute.1);
        assert_eq!(deaf.0, StatusCode::OK, "{}", deaf.1);
        let (_, body) = patch(t, json!({})).await;
        assert_eq!(
            body,
            json!({ "server_mute": true, "server_deaf": true }),
            "{}",
            t.fid
        );
    }
}

/// A refused signal for the rate limit says when the next one is welcome (`details.retry_after`,
/// seconds): the client offers again then.
#[tokio::test]
async fn a_rate_limited_signal_names_the_retry_after() {
    let w = world!();
    let owner = w.user();
    let member = w.user();
    let room = setup(&w, &owner, &[&member]).await;
    let conn = enter(&w, &member, &room.lounge).await;
    for _ in 0..50 {
        let _ = command(
            &w,
            &member,
            "rtc.candidate",
            json!({ "connection_id": conn, "candidate": null }),
        )
        .await;
    }
    let limited = offer_refusal(
        &w,
        &member,
        json!({ "connection_id": conn, "sdp": offer(&conn, &["audio"]), "seq": 1 }),
    )
    .await;
    assert_eq!(limited.code().as_str(), "RATE_LIMITED");
    let after = limited.details().get("retry_after").and_then(Value::as_f64);
    assert!(
        after.is_some_and(|s| (0.1..=10.0).contains(&s)),
        "{limited:?}"
    );
}

#[tokio::test]
async fn a_drop_after_a_resume_ends_the_call_after_the_grace() {
    let settings = VoiceSettings {
        gateway_grace: Duration::from_millis(600),
        ..World::voice_settings()
    };
    let Some(w) = World::voice_timed(settings).await else {
        return;
    };
    let owner = w.user();
    let member = w.user();
    let room = setup(&w, &owner, &[&member]).await;
    subscribe(&w, &owner).await;
    let conn = enter(&w, &member, &room.lounge).await;
    let voice = w.voice.as_ref().unwrap();
    voice.gateway_closed(&member.fid, &member.session);
    tokio::time::sleep(Duration::from_millis(100)).await;
    voice.gateway_resumed(&member.fid, &member.session).await;
    voice.gateway_closed(&member.fid, &member.session);
    let removed = wait_for(
        &w,
        &owner,
        "voice_state.remove",
        Duration::from_secs(3),
        |e| e["connection_id"] == conn,
    )
    .await
    .expect("voice_state.remove after the second grace");
    assert_eq!(removed["reason"], "timeout");
}

#[tokio::test]
async fn a_baseline_device_that_authenticates_normally_again_gets_voice_ready_and_can_join() {
    let w = world!();
    let owner = w.user();
    let b = w.user();
    let room = setup(&w, &owner, &[&b]).await;
    let voice = w.voice.as_ref().unwrap();
    voice
        .continuity_changed(&b.fid, &b.session, Some(ContinuityProfile::Baseline))
        .await;
    // The gateway announces the profile on every identify and resume, `None` included.
    voice.continuity_changed(&b.fid, &b.session, None).await;
    subscribe(&w, &b).await;
    assert_eq!(events(&w, &b, "voice.ready").len(), 1);
    let (status, body) = join(&w, &b, &room.lounge, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn announcing_normal_rules_to_a_verified_connection_sends_no_update() {
    let w = world!();
    let owner = w.user();
    let (watcher, u) = (w.user(), w.user());
    let room = setup(&w, &owner, &[&watcher, &u]).await;
    enter(&w, &u, &room.lounge).await;
    subscribe(&w, &watcher).await;
    let before = events(&w, &watcher, "voice_state.update").len();
    let voice = w.voice.as_ref().unwrap();
    voice.continuity_changed(&u.fid, &u.session, None).await;
    voice.continuity_changed(&u.fid, &u.session, None).await;
    assert_eq!(events(&w, &watcher, "voice_state.update").len(), before);
}

fn member_voice_path(room: &Room, target: &User) -> String {
    format!("/communities/{}/members/{}/voice", room.id, target.fid)
}

/// V1t3a 2: the live state follows the stored one when two moderators act at once.
#[tokio::test]
async fn two_moderators_changes_at_once_leave_live_equal_to_stored() {
    let w = world!();
    let (owner, target) = (w.user(), w.user());
    let room = setup(&w, &owner, &[&target]).await;
    let (second, _) = moderator(&w, &owner, &room, perms::MUTE_MEMBERS).await;
    enter(&w, &target, &room.lounge).await;
    let gate = w.voice.as_ref().unwrap().gate("flags_committed");
    let path = member_voice_path(&room, &target);
    // The first change stores `mute` and is held before it reaches the live connection; the
    // second one runs meanwhile.
    let first = w.voice_call(&owner, "PATCH", &path, Some(json!({ "server_mute": true })));
    let second_change = async {
        gate.reached().await;
        let call = w.voice_call(
            &second,
            "PATCH",
            &path,
            Some(json!({ "server_mute": false })),
        );
        let release = async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            gate.release();
        };
        tokio::join!(call, release).0
    };
    let ((s1, b1), (s2, b2)) = tokio::join!(first, second_change);
    assert_eq!((s1, s2), (StatusCode::OK, StatusCode::OK), "{b1} {b2}");
    // The second change was stored last: that is what is live.
    assert_eq!(b2["server_mute"], false);
    let live = participants(&w, &owner, &room.lounge).await;
    let live = live.iter().find(|p| p["fid"] == target.fid).unwrap();
    assert_eq!(live["server_mute"], false, "the later change wins: {live}");
}

/// V1t3a 2: a server mute stored between a join's read of the flags and its insert applies.
#[tokio::test]
async fn a_server_mute_stored_while_a_join_is_between_reading_and_inserting_is_applied() {
    let w = world!();
    let (owner, target) = (w.user(), w.user());
    let room = setup(&w, &owner, &[&target]).await;
    let owner_conn = enter(&w, &owner, &room.lounge).await;
    subscribe(&w, &target).await;
    let gate = w.voice.as_ref().unwrap().gate("join_flags_read");
    let joining = join(&w, &target, &room.lounge, json!({}));
    let muting = async {
        gate.reached().await;
        let (status, body) = w
            .voice_call(
                &owner,
                "PATCH",
                &member_voice_path(&room, &target),
                Some(json!({ "server_mute": true })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        gate.release();
    };
    let ((status, body), ()) = tokio::join!(joining, muting);
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"]["server_mute"], true, "{body}");
    let conn = body["state"]["connection_id"].as_str().unwrap();
    assert!(!w.sfu.forwards_audio(conn, &owner_conn));
    let live = participants(&w, &owner, &room.lounge).await;
    let live = live.iter().find(|p| p["connection_id"] == conn).unwrap();
    assert_eq!(live["server_mute"], true);
}

/// V1t3a 3: of two overlapping subscriptions of one device only the newest sends
/// `voice.ready`; what was held meanwhile follows it, and nobody stays a ghost.
#[tokio::test]
async fn overlapping_subscriptions_send_one_ready_and_hold_events_until_it() {
    let w = world!();
    let (owner, bob, other) = (w.user(), w.user(), w.user());
    let room = setup(&w, &owner, &[&bob, &other]).await;
    let leaving = enter(&w, &other, &room.lounge).await;
    let voice = w.voice.as_ref().unwrap();
    // The first run builds a snapshot with `other` in it and is held there.
    let gate = voice.gate("ready_built");
    let first = subscribe(&w, &bob);
    let second = async {
        gate.reached().await;
        let (status, _) = w
            .voice_call(
                &other,
                "DELETE",
                &format!("/channels/{}/voice", room.lounge),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        subscribe(&w, &bob).await;
        gate.release();
        // The held first run ends without sending anything; give it the time to try.
        tokio::time::sleep(Duration::from_millis(300)).await;
    };
    tokio::join!(first, second);
    let log = w.voice_events.of_session(&bob.fid, &bob.session);
    let names: Vec<&str> = log.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names.iter().filter(|n| **n == "voice.ready").count(),
        1,
        "{names:?}"
    );
    let ready = &log.iter().find(|(n, _)| n == "voice.ready").unwrap().1;
    assert!(
        !ready["voice_states"].to_string().contains(&leaving),
        "ghost in {ready}"
    );
    let ready_at = names.iter().position(|n| *n == "voice.ready").unwrap();
    let removed_at = names
        .iter()
        .position(|n| *n == "voice_state.remove")
        .unwrap();
    assert!(ready_at < removed_at, "{names:?}");
    // The flag is set: a later event goes out at once.
    let before = events(&w, &bob, "voice_state.update").len();
    enter(&w, &owner, &room.lounge).await;
    assert!(events(&w, &bob, "voice_state.update").len() > before);
}

/// V1t3a 3: a resume while `voice.ready` is being built does not cost the device its ready.
#[tokio::test]
async fn a_resume_while_ready_is_built_still_gets_voice_ready() {
    let w = world!();
    let (owner, bob) = (w.user(), w.user());
    setup(&w, &owner, &[&bob]).await;
    let voice = w.voice.as_ref().unwrap();
    let gate = voice.gate("ready_built");
    let subscribing = subscribe(&w, &bob);
    let resuming = async {
        gate.reached().await;
        voice.gateway_resumed(&bob.fid, &bob.session).await;
        gate.release();
    };
    tokio::join!(subscribing, resuming);
    assert_eq!(events(&w, &bob, "voice.ready").len(), 1);
}

/// V1t4a 5 (CC5): a join whose client goes away still runs to its end: the connection gets its
/// media watch and ends by the timeout.
#[tokio::test]
async fn a_join_whose_client_goes_away_still_gets_its_media_watch() {
    let settings = VoiceSettings {
        connect_timeout: Duration::from_millis(600),
        ..World::voice_settings()
    };
    let Some(w) = World::voice_timed(settings).await else {
        return;
    };
    let (owner, member) = (w.user(), w.user());
    let room = setup(&w, &owner, &[&member]).await;
    subscribe(&w, &member).await;
    let gate = w.voice.as_ref().unwrap().gate("join_flags_reread");
    let joining = join(
        &w,
        &member,
        &room.lounge,
        json!({ "self_mute": false, "self_deaf": false }),
    );
    tokio::select! {
        _ = joining => panic!("the join must wait at the gate"),
        () = gate.reached() => {}
    }
    // The client is gone: the request future is dropped here.
    gate.release();
    let found = wait_for(
        &w,
        &member,
        "voice.disconnect",
        Duration::from_secs(3),
        |e| e["reason"] == "timeout",
    )
    .await
    .expect("the connection ends by the media timeout");
    assert_eq!(found["reason"], "timeout");
    assert!(participants(&w, &owner, &room.lounge).await.is_empty());
}

/// V1t4a 5 (CC5): a leave whose client goes away still tells the room.
#[tokio::test]
async fn a_leave_whose_client_goes_away_still_tells_the_room() {
    let w = world!();
    let (owner, member) = (w.user(), w.user());
    let room = setup(&w, &owner, &[&member]).await;
    enter(&w, &owner, &room.lounge).await;
    let conn = enter(&w, &member, &room.lounge).await;
    let gate = w.voice.as_ref().unwrap().gate("end_removed");
    let path = format!("/channels/{}/voice", room.lounge);
    let leaving = w.voice_call(&member, "DELETE", &path, None);
    tokio::select! {
        _ = leaving => panic!("the leave must wait at the gate"),
        () = gate.reached() => {}
    }
    gate.release();
    let removed = wait_for(
        &w,
        &owner,
        "voice_state.remove",
        Duration::from_secs(3),
        |e| e["connection_id"] == conn,
    )
    .await;
    assert!(
        removed.is_some(),
        "the room is told although the client left"
    );
}

/// V1t4a 5 (CC5): a server mute whose client goes away is live, not only stored.
#[tokio::test]
async fn a_server_mute_whose_client_goes_away_is_live() {
    let w = world!();
    let (owner, target) = (w.user(), w.user());
    let room = setup(&w, &owner, &[&target]).await;
    enter(&w, &owner, &room.lounge).await;
    let conn = enter(&w, &target, &room.lounge).await;
    let gate = w.voice.as_ref().unwrap().gate("flags_committed");
    let path = member_voice_path(&room, &target);
    let muting = w.voice_call(&owner, "PATCH", &path, Some(json!({ "server_mute": true })));
    tokio::select! {
        _ = muting => panic!("the mute must wait at the gate"),
        () = gate.reached() => {}
    }
    gate.release();
    let start = Instant::now();
    loop {
        let live = participants(&w, &owner, &room.lounge).await;
        if live
            .iter()
            .any(|p| p["connection_id"] == conn && p["server_mute"] == true)
        {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "stored but never live"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// V1t4a 8 (CC12): a join whose connection was replaced while it re-read the flags is answered
/// `NOT_FOUND`, not as a success.
#[tokio::test]
async fn a_join_replaced_while_it_rereads_the_flags_is_not_found() {
    let w = world!();
    let (owner, alice) = (w.user(), w.user());
    let room = setup(&w, &owner, &[&alice]).await;
    subscribe(&w, &alice).await;
    let laptop = w.device_of(&alice);
    let gate = w.voice.as_ref().unwrap().gate("join_flags_reread");
    let joining = join(
        &w,
        &alice,
        &room.lounge,
        json!({ "self_mute": false, "self_deaf": false }),
    );
    let replacing = async {
        gate.reached().await;
        enter(&w, &laptop, &room.lounge).await;
        gate.release();
    };
    let ((status, body), ()) = tokio::join!(joining, replacing);
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
}

/// Who a device was told is in voice by `voice_state.update`: `(channel, connection)`.
fn told(w: &World, u: &User) -> Vec<(String, String)> {
    events(w, u, "voice_state.update")
        .iter()
        .map(|e| {
            (
                e["channel_id"].as_str().unwrap().to_owned(),
                e["connection_id"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

/// Replaces the channel's overwrites, hiding it from everyone but the owner when `hidden`.
async fn set_hidden(w: &World, owner: &User, room: &Room, cid: &str, hidden: bool) {
    let overwrites = if hidden {
        json!([{ "type": "role", "id": room.id, "allow": "0", "deny": perms::VIEW_CHANNEL.to_string() }])
    } else {
        json!([])
    };
    let (status, body) = w
        .patch(
            owner,
            &format!("/channels/{cid}"),
            json!({ "overwrites": overwrites }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn joining_a_community_tells_who_is_in_its_voice_channels() {
    let w = world!();
    let (owner, carol, bob) = (w.user(), w.user(), w.user());
    let room = setup(&w, &owner, &[&carol]).await;
    let hidden = voice_channel(&w, &owner, &room.id, json!([])).await;
    let in_lounge = enter(&w, &carol, &room.lounge).await;
    enter(&w, &owner, &hidden).await;
    set_hidden(&w, &owner, &room, &hidden, true).await;
    subscribe(&w, &bob).await;
    let others_before = (told(&w, &owner), told(&w, &carol));

    w.join(&owner, &room.id, &bob).await;

    assert_eq!(told(&w, &bob), vec![(room.lounge.clone(), in_lounge)]);
    assert_eq!((told(&w, &owner), told(&w, &carol)), others_before);
}

#[tokio::test]
async fn being_let_into_a_voice_channel_tells_who_is_there() {
    let w = world!();
    let (owner, bob) = (w.user(), w.user());
    let room = setup(&w, &owner, &[&bob]).await;
    let conn = enter(&w, &owner, &room.lounge).await;
    set_hidden(&w, &owner, &room, &room.lounge, true).await;
    subscribe(&w, &bob).await;
    assert_eq!(told(&w, &bob), vec![]);

    set_hidden(&w, &owner, &room, &room.lounge, false).await;

    assert_eq!(told(&w, &bob), vec![(room.lounge.clone(), conn)]);
}

/// The update follows the create event, and a leave at the same moment cannot put its
/// remove in front of it, which would leave somebody in the room for good.
#[tokio::test]
async fn a_leave_while_a_newcomer_is_told_leaves_nobody_behind() {
    let w = world!();
    let (owner, carol, bob) = (w.user(), w.user(), w.user());
    let room = setup(&w, &owner, &[&carol]).await;
    enter(&w, &carol, &room.lounge).await;
    subscribe(&w, &bob).await;
    let held = w.voice_events.gate_next("voice_state.update");

    let joining = w.join(&owner, &room.id, &bob);
    tokio::pin!(joining);
    tokio::select! {
        () = &mut joining => panic!("the join must wait to tell who is there"),
        () = tokio::time::sleep(Duration::from_millis(500)) => {}
    }
    assert_eq!(w.events.for_actor(&bob.fid, "community.create").len(), 1);

    let path = format!("/channels/{}/voice", room.lounge);
    let leaving = w.voice_call(&carol, "DELETE", &path, None);
    let release = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(events(&w, &bob, "voice_state.remove").is_empty());
        held.notify_one();
    };
    tokio::join!(joining, leaving, release);

    let order: Vec<String> = w
        .voice_events
        .of_session(&bob.fid, &bob.session)
        .into_iter()
        .map(|(name, _)| name)
        .filter(|name| name.starts_with("voice_state."))
        .collect();
    assert_eq!(order, ["voice_state.update", "voice_state.remove"]);
}
