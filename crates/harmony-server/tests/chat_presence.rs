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

async fn resume(w: &World, u: &User) {
    let services = ["harmony-chat".to_owned()];
    w.handle.resumed(&key(u), &services).await;
}

/// Invisible chosen while the line is down must not be preceded by the status from before.
#[tokio::test]
async fn a_resumed_connection_has_no_status_until_it_sends_one() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    club(&w, &alice, &bob).await;
    w.online(&alice).await;

    w.handle.disconnected(&key(&alice)).await;
    w.events.clear();
    resume(&w, &alice).await;
    set(&w, &alice, "invisible").await;
    let heard = told(&w, &bob, &alice);
    assert!(heard.iter().all(|s| s == "offline"), "{heard:?}");

    // A visible person is back as soon as the status is there.
    set(&w, &alice, "online").await;
    w.handle.disconnected(&key(&alice)).await;
    w.events.clear();
    resume(&w, &alice).await;
    assert_eq!(told(&w, &bob, &alice), Vec::<String>::new());
    set(&w, &alice, "online").await;
    assert_eq!(told(&w, &bob, &alice), ["online"]);

    // The same when the old connection was not seen to end.
    w.events.clear();
    resume(&w, &alice).await;
    assert_eq!(told(&w, &bob, &alice), ["offline"]);
}

#[tokio::test]
async fn a_failing_bot_question_still_registers_the_connection() {
    let w = world_exclusive!();
    let (alice, bob) = (w.user(), w.user());
    club(&w, &alice, &bob).await;
    w.online(&alice).await;
    w.handle.disconnected(&key(&alice)).await;

    let rename = |from: &str, to: &str| format!("ALTER TABLE {from} RENAME TO {to}");
    sqlx::query(&rename("chat_profiles", "chat_profiles_away"))
        .execute(&w.pool)
        .await
        .unwrap();
    resume(&w, &alice).await;
    sqlx::query(&rename("chat_profiles_away", "chat_profiles"))
        .execute(&w.pool)
        .await
        .unwrap();

    w.events.clear();
    set(&w, &alice, "online").await;
    assert_eq!(told(&w, &bob, &alice), ["online"]);
}

/// Others are told only when what they see changes; the person's devices always hear it.
#[tokio::test]
async fn an_invisible_person_coming_and_going_tells_others_nothing() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    club(&w, &alice, &bob).await;
    for status in ["invisible", "online"] {
        w.events.clear();
        w.handle
            .subscribe(&alice.fid, &alice.session)
            .await
            .unwrap();
        set(&w, &alice, status).await;
        assert_eq!(told(&w, &alice, &alice).len(), 1, "{status}");
        let (code, _) = w
            .put(
                &alice,
                "/me/status",
                json!({ "custom": { "text": status } }),
            )
            .await;
        assert!(code.is_success(), "{code}");
        w.handle
            .unsubscribe(&alice.fid, &alice.session)
            .await
            .unwrap();
        let heard = told(&w, &bob, &alice);
        if status == "invisible" {
            assert_eq!(heard, Vec::<String>::new());
        } else {
            // Came, changed the custom status, went.
            assert_eq!(heard, ["online", "online", "offline"]);
        }
    }
}

/// A connection that was lost for a while is told what it missed (it stays focused), so nobody
/// stays online on its screen.
#[tokio::test]
async fn a_lost_connection_keeps_its_focus_until_it_resumes_or_expires() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let id = club(&w, &alice, &bob).await;
    w.online(&alice).await;
    w.handle
        .command(
            &alice.fid,
            &alice.session,
            "focus",
            &json!({ "community_id": id }),
        )
        .await
        .unwrap();

    w.handle.disconnected(&key(&alice)).await;
    w.events.clear();
    set(&w, &bob, "invisible").await;
    assert_eq!(told(&w, &alice, &bob), ["offline"]);
    resume(&w, &alice).await;
    w.events.clear();
    set(&w, &bob, "online").await;
    assert_eq!(told(&w, &alice, &bob), ["online"]);

    // Gone for good: expired, or it left the service on purpose.
    for expired in [true, false] {
        w.handle.disconnected(&key(&alice)).await;
        if expired {
            w.handle.expired(&key(&alice)).await;
        } else {
            w.handle
                .unsubscribe(&alice.fid, &alice.session)
                .await
                .unwrap();
        }
        w.events.clear();
        set(&w, &bob, "invisible").await;
        assert_eq!(told(&w, &alice, &bob), Vec::<String>::new(), "{expired}");
        set(&w, &bob, "online").await;
        w.online(&alice).await;
        w.handle
            .command(
                &alice.fid,
                &alice.session,
                "focus",
                &json!({ "community_id": id }),
            )
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn a_bot_account_is_online_as_soon_as_it_connects() {
    let w = world!();
    let (alice, bot) = (w.user(), w.user());
    let localpart = bot.fid.rsplit_once('@').unwrap().0;
    sqlx::query(
        "INSERT INTO bots (id, owner_fid, localpart, name) \
         VALUES (gen_random_uuid(), $1, $2, 'Bot')",
    )
    .bind(&alice.fid)
    .bind(localpart)
    .execute(&w.pool)
    .await
    .unwrap();
    club(&w, &bot, &alice).await;
    w.handle.subscribe(&bot.fid, &bot.session).await.unwrap();
    assert_eq!(told(&w, &alice, &bot), ["online"]);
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

/// Presence is only pushed to those who focus, so who went away while nobody was looking is
/// named as offline in the answer to the next `focus`.
#[tokio::test]
async fn focusing_names_the_members_who_are_offline_too() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let id = club(&w, &alice, &bob).await;
    w.online(&alice).await;
    let focus = async |u: &User, community: Option<&str>| {
        w.handle
            .command(
                &u.fid,
                &u.session,
                "focus",
                &json!({ "community_id": community }),
            )
            .await
            .unwrap();
    };

    focus(&bob, None).await;
    set(&w, &alice, "invisible").await;
    w.events.clear();
    focus(&bob, Some(&id)).await;
    assert_eq!(told(&w, &bob, &alice), ["offline"]);

    // Nothing about oneself while invisible.
    set(&w, &bob, "invisible").await;
    w.events.clear();
    focus(&bob, Some(&id)).await;
    assert_eq!(told(&w, &bob, &bob), Vec::<String>::new());
}

async fn focus(w: &World, u: &User, community: Option<&str>) {
    w.handle
        .command(
            &u.fid,
            &u.session,
            "focus",
            &json!({ "community_id": community }),
        )
        .await
        .unwrap();
}

/// Only who went away during this session is named: nobody else can show as online here, and
/// a large community must not answer every `focus` with all its members.
#[tokio::test]
async fn focusing_names_only_who_went_offline_during_the_session() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let id = club(&w, &alice, &bob).await;
    w.join(&alice, &id, &carol).await;
    // Carol came and left before Bob's session began; Alice never came.
    w.handle.unsubscribe(&bob.fid, &bob.session).await.unwrap();
    w.online(&carol).await;
    w.handle
        .unsubscribe(&carol.fid, &carol.session)
        .await
        .unwrap();
    w.online(&bob).await;

    w.events.clear();
    focus(&w, &bob, Some(&id)).await;
    assert_eq!(told(&w, &bob, &carol), Vec::<String>::new());
    assert_eq!(told(&w, &bob, &alice), Vec::<String>::new());

    // Coming and going invisibly changes nothing that could be noticed.
    focus(&w, &bob, None).await;
    w.handle
        .subscribe(&carol.fid, &carol.session)
        .await
        .unwrap();
    set(&w, &carol, "invisible").await;
    w.events.clear();
    focus(&w, &bob, Some(&id)).await;
    assert_eq!(told(&w, &bob, &carol), Vec::<String>::new());
    w.handle
        .unsubscribe(&carol.fid, &carol.session)
        .await
        .unwrap();
    focus(&w, &bob, Some(&id)).await;
    assert_eq!(told(&w, &bob, &carol), Vec::<String>::new());
}

/// The session starts when the device connects, not when it resumes.
#[tokio::test]
async fn who_left_while_nobody_focused_is_named_offline_also_after_a_resume() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let id = club(&w, &alice, &bob).await;
    focus(&w, &bob, None).await;

    // Each way of going away, with Bob's line up or down meanwhile.
    for (way, lost) in [
        ("unsubscribe", false),
        ("lost", true),
        ("invisible", true),
        ("unsubscribe", true),
    ] {
        w.online(&alice).await;
        if lost {
            w.handle.disconnected(&key(&bob)).await;
        }
        match way {
            "unsubscribe" => w
                .handle
                .unsubscribe(&alice.fid, &alice.session)
                .await
                .unwrap(),
            "lost" => w.handle.disconnected(&key(&alice)).await,
            _ => set(&w, &alice, "invisible").await,
        }
        if lost {
            resume(&w, &bob).await;
        }
        w.events.clear();
        focus(&w, &bob, Some(&id)).await;
        assert_eq!(told(&w, &bob, &alice), ["offline"], "{way} {lost}");
        focus(&w, &bob, None).await;
    }
}

/// What a focus was answered with, or what was heard while focused, is not told again.
#[tokio::test]
async fn focusing_again_does_not_name_who_the_session_heard_of_already() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let id = club(&w, &alice, &bob).await;
    w.join(&alice, &id, &carol).await;
    w.online(&alice).await;
    w.online(&carol).await;
    focus(&w, &bob, None).await;
    w.handle
        .unsubscribe(&alice.fid, &alice.session)
        .await
        .unwrap();
    w.events.clear();
    focus(&w, &bob, Some(&id)).await;
    assert_eq!(told(&w, &bob, &alice), ["offline"]);
    // Carol leaves while Bob looks on, so he hears it then.
    w.events.clear();
    w.handle
        .unsubscribe(&carol.fid, &carol.session)
        .await
        .unwrap();
    assert_eq!(told(&w, &bob, &carol), ["offline"]);

    w.events.clear();
    focus(&w, &bob, Some(&id)).await;
    focus(&w, &bob, None).await;
    focus(&w, &bob, Some(&id)).await;
    w.handle.disconnected(&key(&bob)).await;
    resume(&w, &bob).await;
    focus(&w, &bob, Some(&id)).await;
    assert_eq!(told(&w, &bob, &alice), Vec::<String>::new());
    assert_eq!(told(&w, &bob, &carol), Vec::<String>::new());
}

/// Nothing of a community is heard after leaving it, also when joining again.
#[tokio::test]
async fn who_left_while_out_of_the_community_is_named_offline_on_coming_back() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let id = club(&w, &alice, &bob).await;
    w.join(&alice, &id, &carol).await;
    w.online(&carol).await;
    focus(&w, &bob, Some(&id)).await;
    let (status, body) = w
        .delete(&bob, &format!("/communities/{id}/members/@me"))
        .await;
    assert!(status.is_success(), "{body}");
    w.handle
        .unsubscribe(&carol.fid, &carol.session)
        .await
        .unwrap();
    w.join(&alice, &id, &bob).await;
    w.events.clear();
    focus(&w, &bob, Some(&id)).await;
    assert_eq!(told(&w, &bob, &carol), ["offline"]);
}

/// Somebody who comes back while the answer to a focus is being sent ends up as online.
#[tokio::test]
async fn coming_online_during_the_answer_to_a_focus_is_not_undone_by_it() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let id = club(&w, &alice, &bob).await;
    w.join(&alice, &id, &carol).await;
    focus(&w, &bob, None).await;
    for u in [&alice, &carol] {
        w.online(u).await;
        w.handle.unsubscribe(&u.fid, &u.session).await.unwrap();
        w.handle.subscribe(&u.fid, &u.session).await.unwrap();
    }
    w.events.clear();

    // The first entry of the answer is held back while both come online.
    w.events.hold(Some("presence.update"));
    let release = async {
        let held = async |n: usize| {
            while w.events.waiting() < n {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        held(1).await;
        let both = async { tokio::join!(set(&w, &alice, "online"), set(&w, &carol, "online")) };
        tokio::join!(both, async {
            held(3).await;
            w.events.hold(None);
        });
    };
    tokio::join!(focus(&w, &bob, Some(&id)), release);

    for u in [&alice, &carol] {
        assert_eq!(told(&w, &bob, u).last().unwrap(), "online");
    }
}
