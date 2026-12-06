// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Custom emoji, stickers and pins (chat spec v0.2 §2.16, §2.17, §5.16). Needs
//! `HARMONY_TEST_DATABASE_URL`.

#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::doc_markdown,
    clippy::many_single_char_names,
    clippy::assert_is_empty
)]

mod chat_support;

use std::io::Cursor;

use axum::http::StatusCode;
use chat_support::{User, World, code};
use harmony_server::chat::perms;
use image::{DynamicImage, ImageFormat, Rgba, RgbaImage};
use serde_json::{Value, json};

fn png(side: u32) -> Vec<u8> {
    let img = DynamicImage::ImageRgba8(RgbaImage::from_pixel(side, side, Rgba([200, 30, 30, 255])));
    let mut out = Vec::new();
    img.write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
        .unwrap();
    out
}

fn gif(frames: u8, side: u32) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut enc = image::codecs::gif::GifEncoder::new(&mut out);
        for i in 0..frames {
            let img = RgbaImage::from_pixel(side, side, Rgba([i * 40, 0, 90, 255]));
            enc.encode_frame(image::Frame::new(img)).unwrap();
        }
    }
    out
}

struct Club {
    id: String,
    general: String,
    group: String,
}

async fn club(w: &World, owner: &User, members: &[&User]) -> Club {
    let view = w.community(owner, "Club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    let general = World::general(&view);
    let group = w.make_group(owner).await;
    for m in members {
        w.join(owner, &id, m).await;
        w.join_roster(&group, m, 0).await;
    }
    Club { id, general, group }
}

async fn say(w: &World, c: &Club, u: &User) -> String {
    let env = w.envelope(u, &c.general, &c.group, 0);
    let (status, body) = w.send_envelope(u, &c.general, &env).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["id"].as_str().unwrap().to_owned()
}

async fn upload(
    w: &World,
    u: &User,
    c: &Club,
    kind: &str,
    query: &str,
    ct: &str,
    body: Vec<u8>,
) -> (StatusCode, Value) {
    let (status, _, bytes) = w
        .raw(
            Some(u),
            "POST",
            &format!("/communities/{}/{kind}?{query}", c.id),
            Some(ct),
            body,
            &[],
        )
        .await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn escaped(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b == b'_' {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

async fn emoji(w: &World, u: &User, c: &Club, name: &str) -> (StatusCode, Value) {
    let query = format!("name={}", escaped(name));
    upload(w, u, c, "emoji", &query, "image/png", png(40)).await
}

#[tokio::test]
async fn emoji_are_made_listed_renamed_and_deleted_by_those_who_may() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let c = club(&w, &alice, &[&bob, &carol]).await;
    let id = &c.id;

    // Only MANAGE_EXPRESSIONS makes emoji; everybody may list them.
    let (s, b) = emoji(&w, &bob, &c, "party").await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "MISSING_PERMISSION"));
    assert_eq!(b["details"]["permission"], "MANAGE_EXPRESSIONS");
    let role = w
        .role(&alice, id, "Artists", perms::MANAGE_EXPRESSIONS)
        .await;
    w.give_role(&alice, id, &bob, &[&role]).await;

    w.events.clear();
    let (s, e) = emoji(&w, &bob, &c, "party").await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    assert_eq!(e["name"], "party");
    assert_eq!(e["animated"], false);
    assert_eq!(e["mime"], "image/webp");
    assert_eq!(e["created_by"], bob.fid);
    assert!(e["size"].as_u64().unwrap() > 0);
    let eid = e["id"].as_str().unwrap().to_owned();
    // Every member hears about it.
    for who in [&alice, &bob, &carol] {
        let got = w.events.for_actor(&who.fid, "emoji.create");
        assert_eq!(got.len(), 1, "{}", who.fid);
        assert_eq!(got[0].data["id"], eid);
    }

    // The image is public, under the emoji's own id.
    let (s, headers, bytes) = w
        .raw(None, "GET", &format!("/images/{eid}"), None, vec![], &[])
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(headers["content-type"], "image/webp");
    assert_eq!(bytes.len() as u64, e["size"].as_u64().unwrap());

    // A plain member lists, and cannot rename or delete.
    let (s, list) = w.get(&carol, &format!("/communities/{id}/emoji")).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    let (s, b) = w
        .patch(
            &carol,
            &format!("/communities/{id}/emoji/{eid}"),
            json!({ "name": "nope" }),
        )
        .await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "MISSING_PERMISSION"));
    let (s, _) = w
        .delete(&carol, &format!("/communities/{id}/emoji/{eid}"))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // A stranger sees nothing of it.
    let eve = w.user();
    let (s, _) = w.get(&eve, &format!("/communities/{id}/emoji")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Rename.
    w.events.clear();
    let (s, r) = w
        .patch(
            &bob,
            &format!("/communities/{id}/emoji/{eid}"),
            json!({ "name": "party_2" }),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["name"], "party_2");
    assert_eq!(w.events.for_actor(&carol.fid, "emoji.update").len(), 1);
    // Names are unique.
    let (s, b) = emoji(&w, &bob, &c, "party_2").await;
    assert_eq!(
        (s, code(&b)),
        (StatusCode::BAD_REQUEST, "VALIDATION_FAILED")
    );
    assert_eq!(b["details"]["field"], "name");

    // Delete: the image goes with it.
    w.events.clear();
    let (s, _) = w
        .delete(&bob, &format!("/communities/{id}/emoji/{eid}"))
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(w.events.for_actor(&carol.fid, "emoji.delete").len(), 1);
    let (s, _, _) = w
        .raw(None, "GET", &format!("/images/{eid}"), None, vec![], &[])
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, list) = w.get(&alice, &format!("/communities/{id}/emoji")).await;
    assert!(list["items"].as_array().unwrap().is_empty());

    // The audit log names what happened.
    let (_, log) = w
        .get(
            &alice,
            &format!("/communities/{id}/audit-log?action=emoji."),
        )
        .await;
    let items = log["items"].as_array().unwrap();
    let actions: Vec<&str> = items
        .iter()
        .map(|i| i["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions, ["emoji.delete", "emoji.update", "emoji.create"]);
    assert_eq!(items[0]["actor"], bob.fid);
    assert_eq!(items[0]["target_type"], "emoji");
    assert_eq!(items[0]["target_id"], eid);
    assert_eq!(items[1]["changes"]["name"]["new"], "party_2");
}

#[tokio::test]
async fn names_images_and_sizes_are_checked() {
    let w = world!();
    let alice = w.user();
    let c = club(&w, &alice, &[]).await;
    for bad in [
        "a",
        "Party",
        "has space",
        "dash-ed",
        "ü",
        &"x".repeat(33),
        "",
    ] {
        let (s, b) = emoji(&w, &alice, &c, bad).await;
        assert_eq!(
            (s, code(&b)),
            (StatusCode::BAD_REQUEST, "VALIDATION_FAILED"),
            "{bad:?}"
        );
    }
    for good in ["ab", "a_1", &"x".repeat(32)] {
        let (s, b) = emoji(&w, &alice, &c, good).await;
        assert_eq!(s, StatusCode::CREATED, "{good}: {b}");
    }
    // The declared type must match the bytes; garbage and unsupported types are refused.
    let (s, b) = upload(&w, &alice, &c, "emoji", "name=lie", "image/gif", png(8)).await;
    assert_eq!(
        (s, code(&b)),
        (StatusCode::BAD_REQUEST, "VALIDATION_FAILED")
    );
    let (s, _) = upload(
        &w,
        &alice,
        &c,
        "emoji",
        "name=junk",
        "image/png",
        vec![1; 64],
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = upload(
        &w,
        &alice,
        &c,
        "emoji",
        "name=svg",
        "image/svg+xml",
        b"<svg/>".to_vec(),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = upload(&w, &alice, &c, "emoji", "", "image/png", png(8)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a name is required");
    // Over 256 KiB.
    let mut big = png(8);
    big.resize(300 * 1024, 0);
    let (s, b) = upload(&w, &alice, &c, "emoji", "name=big", "image/png", big).await;
    assert_eq!(
        (s, code(&b)),
        (StatusCode::PAYLOAD_TOO_LARGE, "PAYLOAD_TOO_LARGE")
    );
    // A big picture is scaled down to fit 256 px.
    let (s, e) = upload(&w, &alice, &c, "emoji", "name=large", "image/png", png(900)).await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    let eid = e["id"].as_str().unwrap();
    let (_, _, bytes) = w
        .raw(None, "GET", &format!("/images/{eid}"), None, vec![], &[])
        .await;
    let decoded = image::load_from_memory(&bytes).unwrap();
    assert!(decoded.width() <= 256 && decoded.height() <= 256);
}

#[tokio::test]
async fn animated_images_are_kept_and_counted_apart_from_static_ones() {
    let w = world!();
    let alice = w.user();
    let c = club(&w, &alice, &[]).await;
    // A GIF with several frames is animated and stays a GIF.
    let (s, e) = upload(
        &w,
        &alice,
        &c,
        "emoji",
        "name=spin",
        "image/gif",
        gif(3, 32),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    assert_eq!(
        (e["animated"].clone(), e["mime"].clone()),
        (json!(true), json!("image/gif"))
    );
    let eid = e["id"].as_str().unwrap();
    let (_, headers, bytes) = w
        .raw(None, "GET", &format!("/images/{eid}"), None, vec![], &[])
        .await;
    assert_eq!(headers["content-type"], "image/gif");
    assert!(bytes.starts_with(b"GIF8"));
    // A one-frame GIF is just a picture.
    let (s, e) = upload(
        &w,
        &alice,
        &c,
        "emoji",
        "name=still",
        "image/gif",
        gif(1, 32),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    assert_eq!(
        (e["animated"].clone(), e["mime"].clone()),
        (json!(false), json!("image/webp"))
    );
    // An animated one must already fit 256 px.
    let (s, _) = upload(
        &w,
        &alice,
        &c,
        "emoji",
        "name=huge",
        "image/gif",
        gif(2, 300),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // 50 static and 50 animated each: fill the table, then one more of each kind fails.
    for (animated, n) in [(false, 49), (true, 49)] {
        for i in 0..n {
            sqlx::query(
                "INSERT INTO chat_emoji (id, community_id, name, animated, mime, size, created_by, created_at) \
                 VALUES ($1, $2, $3, $4, 'image/webp', 1, 'x@y', 0)",
            )
            .bind(harmony_server::chat::ulid())
            .bind(&c.id)
            .bind(format!("fill_{animated}_{i}"))
            .bind(animated)
            .execute(&w.pool)
            .await
            .unwrap();
        }
    }
    // 50 static now (49 + "still"... plus the 32-char/others from before): count them.
    let (s, b) = emoji(&w, &alice, &c, "one_more").await;
    assert_eq!(
        (s, code(&b)),
        (StatusCode::BAD_REQUEST, "LIMIT_REACHED"),
        "{b}"
    );
    let (s, b) = upload(
        &w,
        &alice,
        &c,
        "emoji",
        "name=spin_more",
        "image/gif",
        gif(2, 16),
    )
    .await;
    assert_eq!(
        (s, code(&b)),
        (StatusCode::BAD_REQUEST, "LIMIT_REACHED"),
        "{b}"
    );
}

#[tokio::test]
async fn stickers_work_like_emoji_with_their_own_limits() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let c = club(&w, &alice, &[&bob]).await;
    let id = &c.id;
    let (s, b) = upload(&w, &bob, &c, "stickers", "name=wave", "image/png", png(300)).await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "MISSING_PERMISSION"));
    w.events.clear();
    let (s, st) = upload(
        &w,
        &alice,
        &c,
        "stickers",
        "name=wave&description=A%20friendly%20wave",
        "image/png",
        png(300),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{st}");
    assert_eq!(st["name"], "wave");
    assert_eq!(st["description"], "A friendly wave");
    assert_eq!(w.events.for_actor(&bob.fid, "sticker.create").len(), 1);
    let sid = st["id"].as_str().unwrap();
    // 512 px fit; a 300 px picture is kept as is.
    let (_, _, bytes) = w
        .raw(None, "GET", &format!("/images/{sid}"), None, vec![], &[])
        .await;
    assert_eq!(image::load_from_memory(&bytes).unwrap().width(), 300);
    // Emoji and stickers have separate names.
    let (s, _) = emoji(&w, &alice, &c, "wave").await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, b) = upload(&w, &alice, &c, "stickers", "name=wave", "image/png", png(8)).await;
    assert_eq!(
        (s, code(&b)),
        (StatusCode::BAD_REQUEST, "VALIDATION_FAILED")
    );
    // Rename and describe, list, delete.
    let (s, r) = w
        .patch(
            &alice,
            &format!("/communities/{id}/stickers/{sid}"),
            json!({ "name": "hello", "description": null }),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["name"], "hello");
    assert!(r["description"].is_null());
    let (_, list) = w.get(&bob, &format!("/communities/{id}/stickers")).await;
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    // The limit is 30.
    for i in 0..29 {
        sqlx::query(
            "INSERT INTO chat_stickers (id, community_id, name, animated, mime, size, created_by, created_at) \
             VALUES ($1, $2, $3, false, 'image/webp', 1, 'x@y', 0)",
        )
        .bind(harmony_server::chat::ulid())
        .bind(&c.id)
        .bind(format!("fill_{i}"))
        .execute(&w.pool)
        .await
        .unwrap();
    }
    let (s, b) = upload(
        &w,
        &alice,
        &c,
        "stickers",
        "name=extra",
        "image/png",
        png(8),
    )
    .await;
    assert_eq!(
        (s, code(&b)),
        (StatusCode::BAD_REQUEST, "LIMIT_REACHED"),
        "{b}"
    );
    // Over 512 KiB.
    let mut big = png(8);
    big.resize(600 * 1024, 0);
    let (s, _) = upload(&w, &alice, &c, "stickers", "name=big", "image/png", big).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    let (s, _) = w
        .delete(&alice, &format!("/communities/{id}/stickers/{sid}"))
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, _, _) = w
        .raw(None, "GET", &format!("/images/{sid}"), None, vec![], &[])
        .await;
    let (_, log) = w
        .get(
            &alice,
            &format!("/communities/{id}/audit-log?action=sticker."),
        )
        .await;
    assert_eq!(log["items"].as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn deleting_a_community_deletes_its_images() {
    let w = world!();
    let alice = w.user();
    let c = club(&w, &alice, &[]).await;
    let (_, e) = emoji(&w, &alice, &c, "gone").await;
    let (_, st) = upload(&w, &alice, &c, "stickers", "name=gone", "image/png", png(8)).await;
    let (s, _) = w.delete(&alice, &format!("/communities/{}", c.id)).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    for v in [&e, &st] {
        let (s, _, _) = w
            .raw(
                None,
                "GET",
                &format!("/images/{}", v["id"].as_str().unwrap()),
                None,
                vec![],
                &[],
            )
            .await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn pins_need_permission_have_a_limit_and_send_events() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let c = club(&w, &alice, &[&bob, &carol]).await;
    let cid = &c.general;
    let m1 = say(&w, &c, &bob).await;
    let pin = format!("/channels/{cid}/pins/{m1}");

    // Members cannot pin by default.
    let (s, b) = w.put(&bob, &pin, json!({})).await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "MISSING_PERMISSION"));
    assert_eq!(b["details"]["permission"], "PIN_MESSAGES");
    // PIN_MESSAGES does.
    let role = w.role(&alice, &c.id, "Curators", perms::PIN_MESSAGES).await;
    w.give_role(&alice, &c.id, &carol, &[&role]).await;
    w.events.clear();
    let (s, p) = w.put(&carol, &pin, json!({})).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(p["message_id"], m1);
    assert_eq!(p["pinned_by"], carol.fid);
    assert!(p["pinned_at"].as_i64().unwrap() > 0);
    for who in [&alice, &bob, &carol] {
        let got = w.events.for_actor(&who.fid, "pin.add");
        assert_eq!(got.len(), 1, "{}", who.fid);
        assert_eq!(got[0].data["channel_id"], *cid);
        assert_eq!(got[0].data["message_id"], m1);
    }
    // Pinning again is a no-op and sends nothing.
    w.events.clear();
    let (s, again) = w.put(&carol, &pin, json!({})).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(again["pinned_at"], p["pinned_at"]);
    assert!(w.events.for_actor(&bob.fid, "pin.add").is_empty());

    // Anybody who can view lists the pins with the messages.
    let (s, list) = w.get(&bob, &format!("/channels/{cid}/pins")).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["pinned_by"], carol.fid);
    assert_eq!(items[0]["message"]["id"], m1);
    assert_eq!(items[0]["message"]["author"], bob.fid);
    assert!(items[0]["message"]["reactions"].is_array());

    // MANAGE_MESSAGES (moderators) may pin as well.
    let mods = w.role(&alice, &c.id, "Mods", perms::MANAGE_MESSAGES).await;
    w.give_role(&alice, &c.id, &bob, &[&mods]).await;
    let m2 = say(&w, &c, &carol).await;
    let (s, _) = w
        .put(&bob, &format!("/channels/{cid}/pins/{m2}"), json!({}))
        .await;
    assert_eq!(s, StatusCode::OK);
    // Newest pin first.
    let (_, list) = w.get(&bob, &format!("/channels/{cid}/pins")).await;
    assert_eq!(list["items"][0]["message"]["id"], m2);

    // Not a message of this channel, or not a message at all.
    let (s, b) = w
        .put(
            &carol,
            &format!("/channels/{cid}/pins/{}", harmony_server::chat::ulid()),
            json!({}),
        )
        .await;
    assert_eq!((s, code(&b)), (StatusCode::NOT_FOUND, "NOT_FOUND"));

    // The audit log records pins in communities.
    let (_, log) = w
        .get(
            &alice,
            &format!("/communities/{}/audit-log?action=message.", c.id),
        )
        .await;
    let items = log["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[1]["action"], "message.pin");
    assert_eq!(items[1]["actor"], carol.fid);
    assert_eq!(items[1]["target_id"], m1);
    assert_eq!(items[1]["channel_id"], *cid);
    assert_eq!(items[1]["changes"]["author"], bob.fid);

    // Unpin: events, audit, and unpinning what is not pinned is fine.
    w.events.clear();
    let (s, _) = w.delete(&carol, &pin).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let got = w.events.for_actor(&bob.fid, "pin.remove");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].data["message_id"], m1);
    assert_eq!(got[0].data["by"], carol.fid);
    w.events.clear();
    let (s, _) = w.delete(&carol, &pin).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(w.events.for_actor(&bob.fid, "pin.remove").is_empty());
    let (s, b) = w
        .delete(&alice, &format!("/channels/{cid}/pins/{m1}"))
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "the owner may unpin: {b}");
    // Strangers see nothing.
    let eve = w.user();
    let (s, _) = w.get(&eve, &format!("/channels/{cid}/pins")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = w.put(&eve, &pin, json!({})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_channel_holds_fifty_pins_and_deleting_a_message_unpins_it() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let c = club(&w, &alice, &[&bob]).await;
    let cid = &c.general;
    // Sends are rate limited; the pins are what is under test, so copy one message 50 times.
    let one = say(&w, &c, &bob).await;
    let mut ids = vec![one.clone()];
    for i in 0..50 {
        let id = harmony_server::chat::ulid();
        sqlx::query(
            "INSERT INTO chat_messages (id, channel_id, kind, author, session_id, cert_serial, \
             group_id, epoch, nonce, ciphertext, client_ref, client_ts, signature, created_at) \
             SELECT $1, channel_id, kind, author, session_id, cert_serial, group_id, epoch, nonce, \
             ciphertext, $2, client_ts, signature, created_at FROM chat_messages WHERE id = $3",
        )
        .bind(&id)
        .bind(format!("ref{i}"))
        .bind(&one)
        .execute(&w.pool)
        .await
        .unwrap();
        ids.push(id);
    }
    let first = ids[0].clone();
    for (i, m) in ids.iter().take(50).enumerate() {
        let (s, b) = w
            .put(&alice, &format!("/channels/{cid}/pins/{m}"), json!({}))
            .await;
        assert_eq!(s, StatusCode::OK, "{i}: {b}");
    }
    let extra = ids[50].clone();
    let (s, b) = w
        .put(&alice, &format!("/channels/{cid}/pins/{extra}"), json!({}))
        .await;
    assert_eq!(
        (s, code(&b)),
        (StatusCode::BAD_REQUEST, "LIMIT_REACHED"),
        "{b}"
    );
    // Deleting a pinned message takes its pin away and frees a place.
    let (s, _) = w
        .delete(&bob, &format!("/channels/{cid}/messages/{first}"))
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, list) = w.get(&alice, &format!("/channels/{cid}/pins")).await;
    assert_eq!(list["items"].as_array().unwrap().len(), 49);
    let (s, _) = w
        .put(&alice, &format!("/channels/{cid}/pins/{extra}"), json!({}))
        .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn every_participant_of_a_dm_can_pin_and_nobody_else_sees_them() {
    let w = world!();
    let (alice, bob, eve) = (w.user(), w.user(), w.user());
    let (s, d) = w
        .post(&alice, "/dms", json!({ "recipients": [bob.fid] }))
        .await;
    assert!(s.is_success(), "{d}");
    let cid = d["id"].as_str().unwrap().to_owned();
    let (s, b) = w.post(&bob, &format!("/dms/{cid}/accept"), json!({})).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let group = w.make_group(&alice).await;
    w.join_roster(&group, &bob, 0).await;
    let env = w.envelope(&bob, &cid, &group, 0);
    let (s, m) = w.send_envelope(&bob, &cid, &env).await;
    assert_eq!(s, StatusCode::CREATED, "{m}");
    let mid = m["id"].as_str().unwrap();

    w.events.clear();
    // Alice pins Bob's message, no permission needed beyond being in the DM.
    let (s, p) = w
        .put(&alice, &format!("/channels/{cid}/pins/{mid}"), json!({}))
        .await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(w.events.for_actor(&bob.fid, "pin.add").len(), 1);
    let (_, list) = w.get(&bob, &format!("/channels/{cid}/pins")).await;
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    // A DM has no audit log, and strangers cannot touch it.
    let (s, _) = w.get(&eve, &format!("/channels/{cid}/pins")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = w
        .put(&eve, &format!("/channels/{cid}/pins/{mid}"), json!({}))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = w.delete(&bob, &format!("/channels/{cid}/pins/{mid}")).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, list) = w.get(&alice, &format!("/channels/{cid}/pins")).await;
    assert!(list["items"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn a_member_from_another_server_uses_emoji_and_pins_like_anyone() {
    let w = world!();
    let alice = w.user();
    let (bob, carol) = (w.user_on("other.example"), w.user_on("third.example"));
    let c = club(&w, &alice, &[&bob, &carol]).await;
    let role = w
        .role(
            &alice,
            &c.id,
            "Curators",
            perms::MANAGE_EXPRESSIONS | perms::PIN_MESSAGES,
        )
        .await;
    w.give_role(&alice, &c.id, &bob, &[&role]).await;
    // The foreign curator makes an emoji and a sticker, and pins; it is attributed to their FID.
    let (s, e) = emoji(&w, &bob, &c, "hello").await;
    assert_eq!(s, StatusCode::CREATED, "{e}");
    assert_eq!(e["created_by"], bob.fid);
    let (s, st) = upload(&w, &bob, &c, "stickers", "name=hi", "image/png", png(40)).await;
    assert_eq!(s, StatusCode::CREATED, "{st}");
    let m = say(&w, &c, &carol).await;
    let (s, p) = w
        .put(
            &bob,
            &format!("/channels/{}/pins/{m}", c.general),
            json!({}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(p["pinned_by"], bob.fid);
    // The other foreign member (no rights) reads all of it, and may not change it.
    let (s, list) = w.get(&carol, &format!("/communities/{}/emoji", c.id)).await;
    assert_eq!(
        (s, list["items"].as_array().unwrap().len()),
        (StatusCode::OK, 1)
    );
    let (s, list) = w
        .get(&carol, &format!("/communities/{}/stickers", c.id))
        .await;
    assert_eq!(
        (s, list["items"].as_array().unwrap().len()),
        (StatusCode::OK, 1)
    );
    let (s, list) = w
        .get(&carol, &format!("/channels/{}/pins", c.general))
        .await;
    assert_eq!(
        (s, list["items"].as_array().unwrap().len()),
        (StatusCode::OK, 1)
    );
    let (s, b) = emoji(&w, &carol, &c, "mine").await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "MISSING_PERMISSION"));
    assert_eq!(w.events.for_actor(&carol.fid, "emoji.create").len(), 1);
}
