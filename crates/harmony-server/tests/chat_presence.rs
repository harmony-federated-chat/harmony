// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A connection has no status until its first `presence.set` (spec §2.10): nobody sees an
//! invisible person as online while their device connects.

mod chat_support;

use chat_support::{User, World};
use harmony_server::gateway::{ServiceHooks, SessionKey};
use serde_json::json;

/// Alice and Bob in one community; Bob is connected and focuses it.
async fn club(w: &World, alice: &User, bob: &User) -> String {
    let view = w.community(alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    w.join(alice, &id, bob).await;
    w.online(bob).await;
    w.handle
        .command(
            &bob.fid,
            &bob.session,
            "focus",
            &json!({ "community_id": id }),
        )
        .await
        .unwrap();
    w.events.clear();
    id
}

async fn set(w: &World, u: &User, status: &str) {
    w.handle
        .command(
            &u.fid,
            &u.session,
            "presence.set",
            &json!({ "status": status }),
        )
        .await
        .unwrap();
}

/// Every status of `who` that reached `to`, in order.
fn told(w: &World, to: &User, who: &User) -> Vec<String> {
    w.events
        .for_actor(&to.fid, "presence.update")
        .into_iter()
        .filter(|e| e.data["fid"] == who.fid.as_str())
        .map(|e| e.data["status"].as_str().unwrap().to_owned())
        .collect()
}

fn key(u: &User) -> SessionKey {
    SessionKey::new(u.fid.parse().unwrap(), u.session.parse().unwrap())
}

#[tokio::test]
async fn an_invisible_person_is_never_told_as_online_when_connecting() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    club(&w, &alice, &bob).await;

    w.handle
        .subscribe(&alice.fid, &alice.session)
        .await
        .unwrap();
    set(&w, &alice, "invisible").await;
    // A reload: the old connection ends and a new one subscribes, then sends its status.
    w.handle
        .unsubscribe(&alice.fid, &alice.session)
        .await
        .unwrap();
    w.handle
        .subscribe(&alice.fid, &alice.session)
        .await
        .unwrap();
    set(&w, &alice, "invisible").await;
    assert!(
        told(&w, &bob, &alice).iter().all(|s| s == "offline"),
        "{:?}",
        told(&w, &bob, &alice)
    );
}

#[tokio::test]
async fn a_visible_person_shows_online_once_the_status_is_sent() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let id = club(&w, &alice, &bob).await;

    w.handle
        .subscribe(&alice.fid, &alice.session)
        .await
        .unwrap();
    // Connected, but without a status: nothing to tell, not in `ready`, also when focusing.
    w.handle
        .command(
            &alice.fid,
            &alice.session,
            "focus",
            &json!({ "community_id": id }),
        )
        .await
        .unwrap();
    assert_eq!(told(&w, &bob, &alice), Vec::<String>::new());
    let ready = w.events.for_actor(&alice.fid, "ready").pop().unwrap().data;
    assert!(
        ready["presences"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["fid"] != alice.fid.as_str())
    );
    set(&w, &alice, "online").await;
    assert_eq!(told(&w, &bob, &alice), ["online"]);

    // A second device without a status changes nothing.
    w.events.clear();
    let phone = w.device_of(&alice);
    w.handle
        .subscribe(&phone.fid, &phone.session)
        .await
        .unwrap();
    assert_eq!(told(&w, &bob, &alice), Vec::<String>::new());
}

#[tokio::test]
async fn a_resumed_connection_keeps_its_status() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    club(&w, &alice, &bob).await;
    w.handle
        .subscribe(&alice.fid, &alice.session)
        .await
        .unwrap();
    let services = ["harmony-chat".to_owned()];
    for (status, seen) in [("invisible", "offline"), ("dnd", "dnd")] {
        set(&w, &alice, status).await;
        w.handle.disconnected(&key(&alice)).await;
        w.events.clear();
        w.handle.resumed(&key(&alice), &services).await;
        let heard = told(&w, &bob, &alice);
        assert!(heard.iter().all(|s| s == seen), "{status}: {heard:?}");
        if seen != "offline" {
            assert_eq!(heard, [seen]);
        }
    }

    // A connection that resumed before the old one was seen to end keeps it too.
    set(&w, &alice, "idle").await;
    w.events.clear();
    w.handle.resumed(&key(&alice), &services).await;
    assert_eq!(told(&w, &bob, &alice), Vec::<String>::new());

    // A new connection after a lost one has no status.
    w.handle.disconnected(&key(&alice)).await;
    w.events.clear();
    w.handle
        .subscribe(&alice.fid, &alice.session)
        .await
        .unwrap();
    assert_eq!(told(&w, &bob, &alice), Vec::<String>::new());
}

#[tokio::test]
async fn a_bot_is_online_as_soon_as_it_connects() {
    let w = world!();
    let (alice, bot) = (w.user(), w.user());
    sqlx::query("INSERT INTO chat_profiles (fid, bot) VALUES ($1, true)")
        .bind(&bot.fid)
        .execute(&w.pool)
        .await
        .unwrap();
    club(&w, &bot, &alice).await;
    w.handle.subscribe(&bot.fid, &bot.session).await.unwrap();
    assert_eq!(told(&w, &alice, &bot), ["online"]);
}
