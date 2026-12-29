// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The head of `/invite/<code>`, which chat services make their link preview cards from.

mod chat_support;
mod common;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Request, StatusCode, header},
};
use chat_support::World;
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

const INDEX: &str = "<!doctype html><html><head><meta charset=\"utf-8\">\
    <title>Harmony</title></head><body><script>start()</script></body></html>";

fn web() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("index.html"), INDEX).unwrap();
    dir
}

fn s(value: &Value, pointer: &str) -> String {
    value.pointer(pointer).unwrap().as_str().unwrap().to_owned()
}

/// The whole server, with a web client, on the database of `w`.
fn site(w: &World, web: &TempDir, extra: &[(&str, &str)]) -> Router {
    let mut vars = vec![("HARMONY_WEB_DIR", web.path().to_str().unwrap())];
    vars.extend_from_slice(extra);
    harmony_server::router(common::state(common::config(&vars), w.pool.clone()))
}

async fn get(site: &Router, path: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
    let response = site
        .clone()
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let (status, headers) = (response.status(), response.headers().clone());
    let body = to_bytes(response.into_body(), 1 << 22).await.unwrap();
    (status, headers, body.to_vec())
}

async fn page(site: &Router, code: &str) -> String {
    let (status, _, body) = get(site, &format!("/invite/{code}")).await;
    assert_eq!(status, StatusCode::OK);
    String::from_utf8(body).unwrap()
}

/// The `content` of the meta tag `name`.
fn meta<'a>(page: &'a str, name: &str) -> Option<&'a str> {
    let at = page
        .find(&format!("property=\"{name}\" content=\""))
        .or_else(|| page.find(&format!("name=\"{name}\" content=\"")))?;
    let rest = &page[at..];
    let rest = &rest[rest.find("content=\"")? + 9..];
    rest.split_once('"').map(|(content, _)| content)
}

/// A community of a new user with an invite; returns its id and the code.
async fn community(w: &World, name: &str, invite: Value) -> (String, String) {
    let owner = w.user();
    let community = w.community(&owner, "Plain").await;
    let id = s(&community, "/community/id");
    let (status, invite) = w
        .post(&owner, &format!("/communities/{id}/invites"), invite)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{invite}");
    sqlx::query("UPDATE chat_communities SET name = $1 WHERE id = $2")
        .bind(name)
        .bind(&id)
        .execute(&w.pool)
        .await
        .unwrap();
    (id, s(&invite, "/code"))
}

/// Stores a square WebP picture as the community's icon.
async fn set_icon(w: &World, community: &str, side: u32, alpha: u8) -> String {
    let picture = image::RgbaImage::from_pixel(side, side, image::Rgba([10, 120, 60, alpha]));
    let mut data = std::io::Cursor::new(Vec::new());
    picture
        .write_to(&mut data, image::ImageFormat::WebP)
        .unwrap();
    let id = format!("icon{}", uuid::Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO chat_images (id, owner, content_type, data, created_at) \
         VALUES ($1, 'o@example.org', 'image/webp', $2, 0)",
    )
    .bind(&id)
    .bind(data.into_inner())
    .execute(&w.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE chat_communities SET icon = $1 WHERE id = $2")
        .bind(&id)
        .bind(community)
        .execute(&w.pool)
        .await
        .unwrap();
    id
}

#[tokio::test]
async fn a_community_invite_has_a_card() {
    let Some(w) = World::new().await else { return };
    let web = web();
    let site = site(&w, &web, &[]);
    let (id, code) = community(&w, "Film club", json!({ "max_uses": 1 })).await;
    sqlx::query("UPDATE chat_communities SET description = $1 WHERE id = $2")
        .bind(format!("We watch\n\n films. {}", "Very long. ".repeat(60)))
        .bind(&id)
        .execute(&w.pool)
        .await
        .unwrap();

    let (status, headers, body) = get(&site, &format!("/invite/{code}")).await;
    let body = String::from_utf8(body).unwrap();
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("<title>Join Film club on Harmony</title>"));
    assert_eq!(body.matches("<title>").count(), 1);
    assert_eq!(meta(&body, "og:title"), Some("Join Film club on Harmony"));
    let description = meta(&body, "og:description").unwrap();
    assert!(description.starts_with("We watch films. Very long."));
    assert!(description.ends_with('\u{2026}'));
    assert!(description.chars().count() <= 200);
    assert_eq!(meta(&body, "og:type"), Some("website"));
    assert_eq!(meta(&body, "og:site_name"), Some("Harmony"));
    let url = format!("https://example.org/invite/{code}");
    assert_eq!(meta(&body, "og:url"), Some(url.as_str()));
    assert_eq!(meta(&body, "twitter:card"), Some("summary"));
    assert_eq!(meta(&body, "og:image"), None, "no icon, no picture");
    assert!(!body.contains("member") && !body.contains("@example.org"));
    assert!(body.ends_with("<script>start()</script></body></html>"));
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    let (_, plain, _) = get(&site, "/").await;
    assert_eq!(
        headers[header::CONTENT_SECURITY_POLICY],
        plain[header::CONTENT_SECURITY_POLICY]
    );

    // Looking used nothing up.
    let uses: i32 = sqlx::query_scalar("SELECT uses FROM chat_invites WHERE code = $1")
        .bind(&code)
        .fetch_one(&w.pool)
        .await
        .unwrap();
    assert_eq!(uses, 0);
}

#[tokio::test]
async fn names_are_escaped_and_cleaned() {
    let Some(w) = World::new().await else { return };
    let web = web();
    let site = site(&w, &web, &[]);
    let name = "A\"'></head><script>x()</script>&\u{202e}b\u{2067}c\td\u{7}";
    let (_, code) = community(&w, name, json!({})).await;
    let body = page(&site, &code).await;
    let shown =
        "Join A&quot;&#39;&gt;&lt;/head&gt;&lt;script&gt;x()&lt;/script&gt;&amp;bc d on Harmony";
    assert_eq!(meta(&body, "og:title"), Some(shown));
    assert!(body.contains(&format!("<title>{shown}</title>")));
    assert_eq!(body.matches("<script>").count(), 1);
    assert!(!body.contains(['\u{202e}', '\u{2067}', '\u{7}']));
    assert_eq!(
        meta(&body, "og:description"),
        Some("You are invited to a community on Harmony.")
    );
}

#[tokio::test]
async fn the_icon_is_served_as_a_small_jpeg_or_png() {
    let Some(w) = World::new().await else { return };
    let web = web();
    let site = site(&w, &web, &[]);
    for (side, alpha, kind, format, shown) in [
        (600, 255, "image/jpeg", image::ImageFormat::Jpeg, 512),
        (64, 100, "image/png", image::ImageFormat::Png, 64),
    ] {
        let (community_id, code) = community(&w, "Pictures", json!({})).await;
        let icon = set_icon(&w, &community_id, side, alpha).await;
        let body = page(&site, &code).await;
        let url = format!("https://example.org/invite-image/{icon}");
        assert_eq!(meta(&body, "og:image"), Some(url.as_str()));
        assert_eq!(meta(&body, "og:image:type"), Some(kind));
        let shown_side = shown.to_string();
        assert_eq!(meta(&body, "og:image:width"), Some(shown_side.as_str()));
        assert_eq!(meta(&body, "og:image:height"), Some(shown_side.as_str()));

        let path = format!("/invite-image/{icon}");
        let (status, headers, data) = get(&site, &path).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::CONTENT_TYPE], kind);
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(image::guess_format(&data).unwrap(), format);
        assert_eq!(image::load_from_memory(&data).unwrap().width(), shown);

        // Only while it is a community's icon.
        sqlx::query("UPDATE chat_communities SET icon = NULL WHERE id = $1")
            .bind(&community_id)
            .execute(&w.pool)
            .await
            .unwrap();
        assert_eq!(get(&site, &path).await.0, StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn other_codes_all_look_the_same() {
    let Some(w) = World::new().await else { return };
    let web = web();
    let site = site(&w, &web, &[]);
    let alice = w.user();
    let (_, dm) = w.post(&alice, "/me/invites", json!({})).await;
    let (_, expired) = community(&w, "Secret expired", json!({})).await;
    let (_, used) = community(&w, "Secret used", json!({ "max_uses": 1 })).await;
    sqlx::query("UPDATE chat_invites SET expires_at = 1 WHERE code = $1")
        .bind(&expired)
        .execute(&w.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE chat_invites SET uses = 1 WHERE code = $1")
        .bind(&used)
        .execute(&w.pool)
        .await
        .unwrap();

    let unknown = page(&site, "nosuchcode").await;
    assert_eq!(meta(&unknown, "og:title"), Some("Invitation to Harmony"));
    assert_eq!(meta(&unknown, "og:image"), None);
    for code in [s(&dm, "/code"), expired, used] {
        let body = page(&site, &code).await;
        assert_eq!(body.replace(&code, "nosuchcode"), unknown, "{code}");
    }
}

#[tokio::test]
async fn a_closed_community_has_no_picture() {
    let Some(w) = World::new().await else { return };
    let web = web();
    let site = site(&w, &web, &[]);
    let (id, _) = community(&w, "Closing", json!({})).await;
    let icon = set_icon(&w, &id, 64, 255).await;
    let path = format!("/invite-image/{icon}");
    assert_eq!(get(&site, &path).await.0, StatusCode::OK);
    // Also one that was converted and kept before.
    sqlx::query("UPDATE chat_communities SET closed_at = 1 WHERE id = $1")
        .bind(&id)
        .execute(&w.pool)
        .await
        .unwrap();
    assert_eq!(get(&site, &path).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn previews_can_be_turned_off() {
    let Some(w) = World::new().await else { return };
    let web = web();
    let site = site(&w, &web, &[("HARMONY_INVITE_PREVIEWS", "false")]);
    let (community_id, code) = community(&w, "Quiet", json!({})).await;
    let icon = set_icon(&w, &community_id, 32, 255).await;
    assert_eq!(page(&site, &code).await, INDEX);
    let (status, _, _) = get(&site, &format!("/invite-image/{icon}")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_failing_lookup_gives_the_ordinary_page() {
    let web = web();
    let site = common::with_web(web.path());
    assert_eq!(page(&site, "abc123").await, INDEX);
}

#[tokio::test]
async fn a_slow_picture_costs_only_the_picture() {
    let Some(w) = World::new().await else { return };
    let web = web();
    let site = site(&w, &web, &[]);
    let (community_id, code) = community(&w, "Slow picture", json!({})).await;
    let icon = set_icon(&w, &community_id, 32, 255).await;

    // Nobody can read the pictures for now.
    let mut lock = w.pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE chat_images IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let body = page(&site, &code).await;
    assert_eq!(
        meta(&body, "og:title"),
        Some("Join Slow picture on Harmony")
    );
    assert_eq!(meta(&body, "og:image"), None);
    lock.commit().await.unwrap();

    // The picture was made all the same, and is kept: it needs no stored one any more.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    sqlx::query("DELETE FROM chat_images WHERE id = $1")
        .bind(&icon)
        .execute(&w.pool)
        .await
        .unwrap();
    let (status, _, _) = get(&site, &format!("/invite-image/{icon}")).await;
    assert_eq!(status, StatusCode::OK);
}
