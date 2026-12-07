// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Webhooks and bot commands (chat spec v0.2 §2.20, §5.19). Needs `HARMONY_TEST_DATABASE_URL`.

#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::doc_markdown,
    clippy::many_single_char_names,
    clippy::assert_is_empty
)]

mod chat_support;

use axum::http::StatusCode;
use chat_support::{User, World, code};
use harmony_server::chat::perms;
use serde_json::{Value, json};

struct Club {
    id: String,
    general: String,
}

async fn club(w: &World, owner: &User, members: &[&User]) -> Club {
    let view = w.community(owner, "Club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    let general = World::general(&view);
    for m in members {
        w.join(owner, &id, m).await;
    }
    Club { id, general }
}

async fn make_webhook(w: &World, u: &User, c: &Club, name: &str) -> (StatusCode, Value) {
    w.post(
        u,
        &format!("/communities/{}/webhooks", c.id),
        json!({ "channel_id": c.general, "name": name }),
    )
    .await
}

/// Posts to the execute URL of a webhook, without a session.
async fn execute(w: &World, wh: &Value, body: &Value) -> (StatusCode, Value) {
    let path = format!(
        "/webhooks/{}/{}",
        wh["id"].as_str().unwrap(),
        wh["token"].as_str().unwrap()
    );
    let (s, _, bytes) = w
        .raw(
            None,
            "POST",
            &path,
            Some("application/json"),
            serde_json::to_vec(body).unwrap(),
            &[],
        )
        .await;
    (s, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn webhooks_post_labelled_plaintext_messages() {
    let Some(w) = World::new().await else { return };
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let c = club(&w, &alice, &[&bob, &carol]).await;

    // Only MANAGE_WEBHOOKS creates and lists webhooks.
    let (s, b) = make_webhook(&w, &bob, &c, "CI").await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "MISSING_PERMISSION"));
    assert_eq!(b["details"]["permission"], "MANAGE_WEBHOOKS");
    let (s, _) = w
        .get(&bob, &format!("/communities/{}/webhooks", c.id))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let role = w.role(&alice, &c.id, "Hooks", perms::MANAGE_WEBHOOKS).await;
    w.give_role(&alice, &c.id, &bob, &[&role]).await;

    w.events.clear();
    let (s, wh) = make_webhook(&w, &bob, &c, "CI").await;
    assert_eq!(s, StatusCode::CREATED, "{wh}");
    assert_eq!(wh["name"], "CI");
    assert_eq!(wh["channel_id"], c.general);
    assert_eq!(wh["created_by"], bob.fid);
    assert!(wh["token"].as_str().unwrap().len() >= 40);
    assert!(wh["url"].as_str().unwrap().ends_with(&format!(
        "/webhooks/{}/{}",
        wh["id"].as_str().unwrap(),
        wh["token"].as_str().unwrap()
    )));
    // Managers hear about it, without the token; others do not.
    let got = w.events.for_actor(&alice.fid, "webhook.create");
    assert_eq!(got.len(), 1);
    assert!(got[0].data.get("token").is_none());
    assert!(w.events.for_actor(&carol.fid, "webhook.create").is_empty());

    // The list never shows the token.
    let (s, list) = w
        .get(&bob, &format!("/communities/{}/webhooks", c.id))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert!(list["items"][0].get("token").is_none());

    // A post needs no session; the message is plaintext, of kind `webhook`.
    w.events.clear();
    let (s, m) = execute(&w, &wh, &json!({ "content": "Build **passed**" })).await;
    assert_eq!(s, StatusCode::CREATED, "{m}");
    assert_eq!(m["kind"], "webhook");
    assert_eq!(m["channel_id"], c.general);
    assert_eq!(
        m["author"],
        format!("webhook:{}", wh["id"].as_str().unwrap())
    );
    assert_eq!(m["webhook"]["content"], "Build **passed**");
    assert_eq!(m["webhook"]["name"], "CI");
    assert_eq!(m["ciphertext"], "");
    let mid = m["id"].as_str().unwrap().to_owned();
    for who in [&alice, &bob, &carol] {
        let got = w.events.for_actor(&who.fid, "message.create");
        assert_eq!(got.len(), 1, "{}", who.fid);
        assert_eq!(got[0].data["kind"], "webhook");
        assert_eq!(got[0].data["webhook"]["content"], "Build **passed**");
    }

    // A post may name itself.
    let (s, m2) = execute(
        &w,
        &wh,
        &json!({ "content": "again", "username": "Deploy", "avatar_url": "https://x.example/a.png" }),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{m2}");
    assert_eq!(m2["webhook"]["name"], "Deploy");
    assert_eq!(m2["webhook"]["avatar_url"], "https://x.example/a.png");

    // Members read it in the history, in order.
    let (s, hist) = w
        .get(&carol, &format!("/channels/{}/messages", c.general))
        .await;
    assert_eq!(s, StatusCode::OK, "{hist}");
    let items = hist["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["id"], mid);
    assert_eq!(items[0]["kind"], "webhook");

    // Bad posts.
    for body in [
        json!({ "content": "" }),
        json!({ "content": "x".repeat(4001) }),
        json!({ "content": "x", "username": "" }),
        json!({ "content": "x", "avatar_url": "javascript:alert(1)" }),
        json!({}),
    ] {
        let (s, b) = execute(&w, &wh, &body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body} {b}");
        assert_eq!(code(&b), "VALIDATION_FAILED");
    }
    // A wrong token and an unknown webhook look the same.
    let bad = json!({ "id": wh["id"], "token": "nope" });
    let (s, b) = execute(&w, &bad, &json!({ "content": "x" })).await;
    assert_eq!((s, code(&b)), (StatusCode::NOT_FOUND, "NOT_FOUND"));
    let bad = json!({ "id": "01JE7R4B0000000000000000AA", "token": wh["token"] });
    let (s, _) = execute(&w, &bad, &json!({ "content": "x" })).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Rename, then delete: the token stops at once.
    let (s, r) = w
        .patch(
            &bob,
            &format!(
                "/communities/{}/webhooks/{}",
                c.id,
                wh["id"].as_str().unwrap()
            ),
            json!({ "name": "Pipeline", "avatar_url": "https://x.example/b.png" }),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["name"], "Pipeline");
    let (_, m3) = execute(&w, &wh, &json!({ "content": "renamed" })).await;
    assert_eq!(m3["webhook"]["name"], "Pipeline");
    assert_eq!(m3["webhook"]["avatar_url"], "https://x.example/b.png");
    let (s, _) = w
        .delete(
            &carol,
            &format!(
                "/communities/{}/webhooks/{}",
                c.id,
                wh["id"].as_str().unwrap()
            ),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    w.events.clear();
    let (s, _) = w
        .delete(
            &bob,
            &format!(
                "/communities/{}/webhooks/{}",
                c.id,
                wh["id"].as_str().unwrap()
            ),
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(w.events.for_actor(&alice.fid, "webhook.delete").len(), 1);
    let (s, _) = execute(&w, &wh, &json!({ "content": "late" })).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Earlier messages stay, and the audit log has both entries.
    let (_, hist) = w
        .get(&carol, &format!("/channels/{}/messages", c.general))
        .await;
    assert_eq!(hist["items"].as_array().unwrap().len(), 3);
    let (s, log) = w
        .get(
            &alice,
            &format!("/communities/{}/audit-log?action=webhook.", c.id),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{log}");
    let actions: Vec<&str> = log["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert!(actions.contains(&"webhook.create") && actions.contains(&"webhook.delete"));
}

#[tokio::test]
async fn webhook_validation_limits_and_rate() {
    let Some(w) = World::new().await else { return };
    let (alice, bob) = (w.user(), w.user());
    let c = club(&w, &alice, &[&bob]).await;
    // Not a text channel of this community.
    let (s, b) = w
        .post(
            &alice,
            &format!("/communities/{}/webhooks", c.id),
            json!({ "channel_id": "01JE7R4B0000000000000000AA", "name": "x" }),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    for name in ["", &"n".repeat(81)] {
        let (s, _) = make_webhook(&w, &alice, &c, name).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{name}");
    }
    let (s, wh) = make_webhook(&w, &alice, &c, "Rate").await;
    assert_eq!(s, StatusCode::CREATED);
    // 5 per 5 seconds per channel; the sixth is limited.
    let mut limited = None;
    for i in 0..8 {
        let (s, b) = execute(&w, &wh, &json!({ "content": format!("m{i}") })).await;
        if s == StatusCode::TOO_MANY_REQUESTS {
            limited = Some((i, b));
            break;
        }
        assert_eq!(s, StatusCode::CREATED, "{b}");
    }
    let (i, b) = limited.expect("rate limited");
    assert_eq!(i, 5);
    assert_eq!(code(&b), "RATE_LIMITED");
    // At most 15 per channel.
    for n in 1..15 {
        let (s, b) = make_webhook(&w, &alice, &c, &format!("w{n}")).await;
        assert_eq!(s, StatusCode::CREATED, "{n} {b}");
    }
    let (s, b) = make_webhook(&w, &alice, &c, "one too many").await;
    assert_eq!(
        (s, code(&b)),
        (StatusCode::BAD_REQUEST, "LIMIT_REACHED"),
        "{b}"
    );
}

async fn make_bot(w: &World, u: &User) {
    sqlx::query("INSERT INTO chat_profiles (fid, bot) VALUES ($1, true) ON CONFLICT (fid) DO UPDATE SET bot = true")
        .bind(&u.fid)
        .execute(&w.pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn bots_register_commands_and_members_list_them() {
    let Some(w) = World::new().await else { return };
    let (alice, bob, bot) = (w.user(), w.user(), w.user());
    make_bot(&w, &bot).await;
    let c = club(&w, &alice, &[&bob, &bot]).await;
    let path = format!("/communities/{}/commands", c.id);
    let cmds = json!({ "commands": [
        { "name": "roll", "description": "Roll dice",
          "options": [{ "name": "sides", "description": "Sides", "type": "number" }] },
        { "name": "ping", "description": "Ping" },
    ]});

    // Only a bot registers commands.
    let (s, b) = w.put(&bob, &path, cmds.clone()).await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "MISSING_PERMISSION"));

    w.events.clear();
    let (s, b) = w.put(&bot, &path, cmds).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["commands"].as_array().unwrap().len(), 2);
    for who in [&alice, &bob, &bot] {
        let got = w.events.for_actor(&who.fid, "commands.update");
        assert_eq!(got.len(), 1, "{}", who.fid);
        assert_eq!(got[0].data["bot"], bot.fid);
    }

    // Any member lists them.
    let (s, l) = w.get(&bob, &path).await;
    assert_eq!(s, StatusCode::OK, "{l}");
    let items = l["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["bot"], bot.fid);
    let names: Vec<&str> = items[0]["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["roll", "ping"]);
    assert_eq!(items[0]["commands"][0]["options"][0]["type"], "number");
    assert_eq!(items[0]["commands"][0]["options"][0]["required"], false);

    // A non-member cannot list.
    let stranger = w.user();
    let (s, _) = w.get(&stranger, &path).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Replacing the set replaces everything.
    let (s, _) = w
        .put(
            &bot,
            &path,
            json!({ "commands": [{ "name": "hello", "description": "Hi" }] }),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (_, l) = w.get(&bob, &path).await;
    assert_eq!(l["items"][0]["commands"].as_array().unwrap().len(), 1);

    // Validation.
    for bad in [
        json!({ "commands": [{ "name": "Upper", "description": "x" }] }),
        json!({ "commands": [{ "name": "", "description": "x" }] }),
        json!({ "commands": [{ "name": "a".repeat(33), "description": "x" }] }),
        json!({ "commands": [{ "name": "a", "description": "" }] }),
        json!({ "commands": [{ "name": "a", "description": "x" }, { "name": "a", "description": "y" }] }),
        json!({ "commands": [{ "name": "a", "description": "x",
            "options": [{ "name": "o", "description": "d", "type": "bool" }] }] }),
        json!({ "commands": [{ "name": "a", "description": "x",
            "options": [{ "name": "o", "description": "d", "type": "string" },
                        { "name": "o", "description": "d", "type": "string" }] }] }),
    ] {
        let (s, b) = w.put(&bot, &path, bad.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad} {b}");
    }

    // A bot that leaves takes its commands away.
    w.events.clear();
    let (s, _) = w
        .delete(&bot, &format!("/communities/{}/members/@me", c.id))
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, l) = w.get(&bob, &path).await;
    assert!(l["items"].as_array().unwrap().is_empty());
}
