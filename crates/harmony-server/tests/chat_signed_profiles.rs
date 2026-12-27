// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Signed profiles and picture references with a hash at the provider (harmony-chat §2.11.7,
//! §2.11.8, §5.2). Needs `HARMONY_TEST_DATABASE_URL`.

mod chat_support;

use axum::http::StatusCode;
use chat_support::{User, World, code};
use harmony_core::certs::Serial;
use harmony_core::persona::PersonaProfile;
use harmony_core::profile::{ProfileStatement, SignedProfile, picture};
use harmony_server::chat::CertLookup;
use serde_json::{Value, json};

const BYTES: &[u8] = &[1, 2, 3];

/// Stores a tiny public image directly and returns its ID.
async fn image(w: &World, owner: &str) -> String {
    let id = harmony_server::chat::ulid();
    sqlx::query(
        "INSERT INTO chat_images (id, owner, content_type, data, created_at) \
         VALUES ($1, $2, 'image/webp', $3, 0)",
    )
    .bind(&id)
    .bind(owner)
    .bind(BYTES)
    .execute(&w.pool)
    .await
    .unwrap();
    id
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn signed_at(u: &User, name: &str, avatar: Option<String>, version: u64, at: u64) -> Value {
    let statement = ProfileStatement::new(
        &u.fid.parse().unwrap(),
        &u.session.parse().unwrap(),
        &Serial::from_decimal(&u.serial).unwrap(),
        version,
        at,
        &PersonaProfile::new(Some(name.into()), None, avatar, None).unwrap(),
    )
    .unwrap();
    serde_json::to_value(SignedProfile::sign(&u.key, statement).unwrap()).unwrap()
}

fn signed(u: &User, name: &str, avatar: Option<String>, version: u64) -> Value {
    signed_at(u, name, avatar, version, now())
}

async fn read(w: &World, u: &User) -> Value {
    let path = format!("/actors/{}/profile", u.fid);
    w.call(None, "GET", &path, None).await.1
}

#[tokio::test]
async fn a_signed_profile_is_stored_as_it_is_and_sets_the_plain_fields() {
    let w = world!();
    let alice = w.user();
    let before = read(&w, &alice).await;
    assert!(before.get("signed").is_none(), "{before}");

    let id = image(&w, &alice.fid).await;
    let pinned = picture::pin(&id, BYTES);
    // With a field this server does not know.
    let mut raw = signed(&alice, "Alice", Some(pinned.clone()), 10)["statement"].take();
    raw["profile"]["pronouns"] = json!("she");
    raw["extra"] = json!([1.5, "\u{0}", { "b": 1, "a": 2 }]);
    let signature = harmony_core::message::sign_json(&alice.key, &raw).unwrap();
    let body = json!({ "statement": raw,
        "signature": harmony_server::chat::b64u(&signature.to_bytes()) });
    let (status, p) = w.put(&alice, "/me/profile", body.clone()).await;
    assert_eq!(status, StatusCode::OK, "{p}");
    // Older clients see the plain fields, with the plain image ID.
    assert_eq!(p["display_name"], "Alice");
    assert_eq!(p["avatar"], id.as_str());
    assert_eq!(p["signed"], body);
    let shown = read(&w, &alice).await;
    assert_eq!(shown["signed"], body);
    SignedProfile::from_wire(&shown["signed"])
        .unwrap()
        .verify_key(&alice.key.verifying_key())
        .unwrap();

    // The reference with the hash works like the ID, for readers that do not know it.
    for path in [format!("/images/{id}"), format!("/images/{pinned}")] {
        let (status, _) = w.call(None, "GET", &path, None).await;
        assert_eq!(status, StatusCode::OK, "{path}");
    }
}

#[tokio::test]
async fn the_version_only_rises() {
    let w = world!();
    let alice = w.user();
    let phone = w.device_of(&alice);
    let put = async |u: &User, name: &str, version| {
        let (status, body) = w
            .put(u, "/me/profile", signed(u, name, None, version))
            .await;
        (status, code(&body).to_owned())
    };
    assert_eq!(put(&alice, "One", 10).await.0, StatusCode::OK);
    for version in [9, 10] {
        assert_eq!(
            put(&phone, "Old", version).await,
            (StatusCode::CONFLICT, "STALE_PROFILE".into())
        );
    }
    assert_eq!(read(&w, &alice).await["display_name"], "One");
    assert_eq!(put(&phone, "Two", 11).await.0, StatusCode::OK);

    // A change by an older client: the signature goes, the version stays taken.
    let (_, p) = w
        .patch(&alice, "/me/profile", json!({ "display_name": "Two" }))
        .await;
    assert!(p["signed"].is_object(), "nothing changed: {p}");
    let (_, p) = w
        .patch(&alice, "/me/profile", json!({ "display_name": "Three" }))
        .await;
    assert!(p.get("signed").is_none(), "{p}");
    assert_eq!(p["display_name"], "Three");
    assert_eq!(put(&alice, "Two", 11).await.1, "STALE_PROFILE");
    assert_eq!(put(&alice, "Four", 12).await.0, StatusCode::OK);
}

/// Of many devices at once with the same version, one wins.
#[tokio::test]
async fn devices_that_write_at_once_do_not_overwrite_each_other() {
    let w = world!();
    let alice = w.user();
    let (one, two, three) = (alice.clone(), w.device_of(&alice), w.device_of(&alice));
    let put = |d: &User| {
        let (d, body) = (d.clone(), signed(d, &d.session, None, 7));
        let w = &w;
        async move { w.put(&d, "/me/profile", body).await }
    };
    let (a, b, c) = tokio::join!(put(&one), put(&two), put(&three));
    let answers = [a, b, c];
    let won: Vec<_> = answers.iter().filter(|(s, _)| s.is_success()).collect();
    assert_eq!(won.len(), 1);
    assert_eq!(read(&w, &alice).await["signed"], won[0].1["signed"]);
}

#[tokio::test]
async fn bad_profiles_are_refused() {
    let w = world!();
    let alice = w.user();
    let bob = w.user();
    let good = signed(&alice, "Alice", None, 10);
    let mut name = good.clone();
    name["statement"]["profile"]["display_name"] = json!("Eve");
    let mut no_hash = good.clone();
    no_hash["statement"]["profile"]["avatar"] = json!(image(&w, &alice.fid).await);
    let missing = picture::pin(&harmony_server::chat::ulid(), BYTES);
    let revoked = w.device_of(&alice);
    w.certs.insert(
        &revoked.fid,
        &revoked.session,
        &revoked.serial,
        CertLookup::Rejected,
    );
    for (what, body, want) in [
        ("changed", name, "SIGNATURE_INVALID"),
        ("no hash", no_hash, "VALIDATION_FAILED"),
        (
            "no such image",
            signed(&alice, "Alice", Some(missing), 10),
            "VALIDATION_FAILED",
        ),
        (
            "of another actor",
            signed(&bob, "Bob", None, 10),
            "VALIDATION_FAILED",
        ),
        (
            "of a revoked device",
            signed(&revoked, "Alice", None, 10),
            "SIGNATURE_INVALID",
        ),
        (
            "from the future",
            signed_at(&alice, "Alice", None, 10, now() + 400),
            "VALIDATION_FAILED",
        ),
        (
            "nonsense",
            json!({ "display_name": "A" }),
            "VALIDATION_FAILED",
        ),
    ] {
        let (status, answer) = w.put(&alice, "/me/profile", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{what}: {answer}");
        assert_eq!(code(&answer), want, "{what}");
    }
    let p = read(&w, &alice).await;
    assert!(p["display_name"].is_null() && p.get("signed").is_none());
}

#[tokio::test]
async fn the_name_of_the_account_is_marked() {
    let w = world!();
    let alice = w.user();
    let localpart = alice.fid.split_once('@').unwrap().0.to_owned();
    sqlx::query(
        "INSERT INTO actors (id, external_id, user_name, localpart, display_name) \
         VALUES (gen_random_uuid(), $1, $1, $1, 'Alice Account')",
    )
    .bind(&localpart)
    .execute(&w.pool)
    .await
    .unwrap();
    let p = read(&w, &alice).await;
    assert_eq!(p["display_name"], "Alice Account");
    assert_eq!(p["name_from_account"], true);
    let (_, p) = w
        .put(&alice, "/me/profile", signed(&alice, "Alice", None, 10))
        .await;
    assert_eq!(p["display_name"], "Alice");
    assert!(p.get("name_from_account").is_none());
}
