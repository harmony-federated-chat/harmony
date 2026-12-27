// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The main profile picture goes to the bundled Pocket ID (`idp::picture`), here a fake of the
//! two routes it uses. Needs `HARMONY_TEST_DATABASE_URL`.

mod chat_support;

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
};
use chat_support::{User, World};
use harmony_server::{
    config::{PocketIdConfig, Secret},
    idp::picture::{self, Policy},
};
use serde_json::{Value, json};
use uuid::Uuid;

const KEY: &str = "test-api-key";

#[derive(Default)]
struct Fake {
    /// Pocket ID 3 has the admin routes below `/api/admin`.
    v3: bool,
    down: bool,
    /// Method, user ID and body of the requests that succeeded.
    calls: Vec<(Method, String, Vec<u8>)>,
    /// Requests refused while down.
    refused: usize,
}

type Shared = Arc<Mutex<Fake>>;

async fn handle(
    State(fake): State<Shared>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    if headers.get("x-api-key").and_then(|v| v.to_str().ok()) != Some(KEY) {
        return StatusCode::UNAUTHORIZED;
    }
    let mut fake = fake.lock().unwrap();
    if fake.down {
        fake.refused += 1;
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    let prefix = if fake.v3 {
        "/api/admin/users/"
    } else {
        "/api/users/"
    };
    let Some(user) = uri
        .path()
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_suffix("/profile-picture"))
    else {
        return StatusCode::NOT_FOUND;
    };
    if method == Method::PUT {
        let kind = headers["content-type"].to_str().unwrap();
        assert!(kind.starts_with("multipart/form-data; boundary="), "{kind}");
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("name=\"file\"; filename="), "{text}");
    }
    fake.calls.push((method, user.to_owned(), body.to_vec()));
    StatusCode::NO_CONTENT
}

async fn fake(v3: bool) -> (Shared, String) {
    let state: Shared = Arc::default();
    state.lock().unwrap().v3 = v3;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().fallback(handle).with_state(state.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (state, url)
}

/// A local account that SCIM provisioned: its user and its Pocket ID user ID.
async fn account(w: &World) -> (User, String) {
    let user = w.user();
    let localpart = user.fid.split_once('@').unwrap().0;
    let external = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO actors (id, external_id, user_name, localpart) \
         VALUES (gen_random_uuid(), $1, $2, $2)",
    )
    .bind(&external)
    .bind(localpart)
    .execute(&w.pool)
    .await
    .unwrap();
    (user, external)
}

/// Stores a public image whose bytes are `data` and returns its ID.
async fn image(w: &World, owner: &str, data: &str) -> String {
    let id = harmony_server::chat::ulid();
    sqlx::query(
        "INSERT INTO chat_images (id, owner, content_type, data, created_at) \
         VALUES ($1, $2, 'image/webp', $3, 0)",
    )
    .bind(&id)
    .bind(owner)
    .bind(data.as_bytes())
    .execute(&w.pool)
    .await
    .unwrap();
    id
}

async fn set(w: &World, user: &User, avatar: Value) {
    let (status, body) = w
        .patch(user, "/me/profile", json!({ "avatar": avatar }))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn set_new(w: &World, user: &User, data: &str) {
    let id = image(w, &user.fid, data).await;
    set(w, user, json!(id)).await;
}

fn start(w: &World, url: &str) -> Option<tokio::task::JoinHandle<()>> {
    let mut state = w.state.clone();
    let mut config = (*state.config).clone();
    config.pocket_id = Some(PocketIdConfig {
        url: url.to_owned(),
        public_url: "https://id.example.org".to_owned(),
        api_key: Secret::new(KEY.to_owned()),
        harmony_internal_url: "http://harmony:8080".to_owned(),
        admin_email: None,
        admin_username: None,
        admin_display_name: None,
        require_passkey: true,
    });
    state.config = Arc::new(config);
    let policy = Policy {
        retry: vec![Duration::from_millis(50); 40],
        rescan: Duration::from_secs(3600),
        between: Duration::ZERO,
    };
    picture::spawn(&state, policy)
}

/// What the account's picture calls were: `PUT <data>` or `DELETE`.
fn calls(fake: &Shared, user: &str) -> Vec<String> {
    fake.lock()
        .unwrap()
        .calls
        .iter()
        .filter(|(_, u, _)| u == user)
        .map(|(method, _, body)| {
            if method != Method::PUT {
                return method.to_string();
            }
            let text = String::from_utf8_lossy(body);
            let data = text.split("\r\n\r\n").nth(1).unwrap();
            format!("PUT {}", data.split("\r\n").next().unwrap())
        })
        .collect()
}

async fn wait_for(what: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !what() {
        assert!(Instant::now() < deadline, "timed out");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Waits until the server has noted what it sent, which it does after Pocket ID answered:
/// stopping it before that would send the same again.
async fn noted(w: &World, user: &str, sent: bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let row: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM idp_pictures s JOIN actors a ON a.id = s.actor_id \
             WHERE a.external_id = $1)",
        )
        .bind(user)
        .fetch_one(&w.pool)
        .await
        .unwrap();
        if row == sent {
            return;
        }
        assert!(Instant::now() < deadline, "timed out");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Long enough for a request that should not happen to have happened.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(300)).await;
}

async fn set_change_remove(v3: bool) {
    let w = world_exclusive!();
    let (state, url) = fake(v3).await;
    let worker = start(&w, &url).expect("started");
    let (alice, id) = account(&w).await;

    set_new(&w, &alice, "first").await;
    wait_for(|| calls(&state, &id) == ["PUT first"]).await;
    set_new(&w, &alice, "second").await;
    wait_for(|| calls(&state, &id) == ["PUT first", "PUT second"]).await;
    // Another field: the picture is not sent again.
    let (status, _) = w
        .patch(&alice, "/me/profile", json!({ "display_name": "Alice" }))
        .await;
    assert_eq!(status, StatusCode::OK);
    settle().await;
    set(&w, &alice, Value::Null).await;
    wait_for(|| calls(&state, &id) == ["PUT first", "PUT second", "DELETE"]).await;
    settle().await;
    assert_eq!(calls(&state, &id).len(), 3);
    worker.abort();
}

#[tokio::test]
async fn set_change_and_remove_reach_pocket_id_2() {
    set_change_remove(false).await;
}

#[tokio::test]
async fn set_change_and_remove_reach_pocket_id_3() {
    set_change_remove(true).await;
}

#[tokio::test]
async fn personas_bots_and_accounts_without_a_picture_are_left_alone() {
    let w = world_exclusive!();
    let (state, url) = fake(false).await;
    let (_, plain) = account(&w).await;
    let (bot, bot_id) = account(&w).await;
    let (alice, alice_id) = account(&w).await;
    let persona = image(&w, &alice.fid, "persona").await;
    sqlx::query(
        "INSERT INTO personas (actor_fid, pid, avatar, secret_hash) VALUES ($1, 'p', $2, 'x')",
    )
    .bind(&alice.fid)
    .bind(&persona)
    .execute(&w.pool)
    .await
    .unwrap();
    let robot = image(&w, &bot.fid, "bot").await;
    sqlx::query("INSERT INTO chat_profiles (fid, avatar, bot) VALUES ($1, $2, true)")
        .bind(&bot.fid)
        .bind(&robot)
        .execute(&w.pool)
        .await
        .unwrap();
    let worker = start(&w, &url).expect("started");
    // Something that is sent, so that the pass is known to have run.
    let (carol, carol_id) = account(&w).await;
    set_new(&w, &carol, "carol").await;
    wait_for(|| calls(&state, &carol_id) == ["PUT carol"]).await;
    settle().await;
    for id in [plain, bot_id, alice_id] {
        assert!(calls(&state, &id).is_empty(), "{:?}", calls(&state, &id));
    }
    worker.abort();
}

#[tokio::test]
async fn a_change_made_while_pocket_id_is_down_arrives_later() {
    let w = world_exclusive!();
    let (state, url) = fake(false).await;
    state.lock().unwrap().down = true;
    let worker = start(&w, &url).expect("started");
    let (alice, id) = account(&w).await;
    set_new(&w, &alice, "first").await;
    set_new(&w, &alice, "second").await;
    wait_for(|| state.lock().unwrap().refused >= 2).await;
    state.lock().unwrap().down = false;
    wait_for(|| !calls(&state, &id).is_empty()).await;
    settle().await;
    assert_eq!(calls(&state, &id), ["PUT second"], "the last one wins");
    worker.abort();
}

#[tokio::test]
async fn quick_changes_end_with_the_last_one() {
    let w = world_exclusive!();
    let (state, url) = fake(false).await;
    let worker = start(&w, &url).expect("started");
    let (alice, id) = account(&w).await;
    set_new(&w, &alice, "first").await;
    set_new(&w, &alice, "second").await;
    wait_for(|| calls(&state, &id).last().is_some_and(|c| c == "PUT second")).await;
    settle().await;
    assert_eq!(calls(&state, &id).last().unwrap(), "PUT second");
    worker.abort();
}

#[tokio::test]
async fn the_start_catches_up_on_what_was_missed() {
    let w = world_exclusive!();
    let (state, url) = fake(false).await;
    let (alice, id) = account(&w).await;
    set_new(&w, &alice, "old").await;
    let worker = start(&w, &url).expect("started");
    wait_for(|| calls(&state, &id) == ["PUT old"]).await;
    noted(&w, &id, true).await;
    worker.abort();
    let _ = worker.await;

    set(&w, &alice, Value::Null).await;
    let worker = start(&w, &url).expect("started");
    wait_for(|| calls(&state, &id) == ["PUT old", "DELETE"]).await;
    noted(&w, &id, false).await;
    worker.abort();
    let _ = worker.await;

    // Nothing differs any more.
    let worker = start(&w, &url).expect("started");
    settle().await;
    assert_eq!(calls(&state, &id).len(), 2);
    worker.abort();
}

#[tokio::test]
async fn without_pocket_id_nothing_happens() {
    let w = world!();
    assert!(picture::spawn(&w.state, Policy::default()).is_none());
    let (alice, _) = account(&w).await;
    set_new(&w, &alice, "kept").await;
}
