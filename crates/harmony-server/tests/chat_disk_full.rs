// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! An upload that cannot be written fails. The file size limit set here counts for the whole
//! process, which is why this is a test binary of its own.

#![cfg(unix)]
#![allow(clippy::doc_markdown)]

mod chat_support;

use axum::http::StatusCode;
use chat_support::{BASE, World};
use harmony_server::chat::b64u;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::signal::unix::{SignalKind, signal};

fn limit_file_size(soft: &str) {
    let done = std::process::Command::new("prlimit")
        .arg(format!("--pid={}", std::process::id()))
        .arg(format!("--fsize={soft}:"))
        .status()
        .expect("prlimit runs");
    assert!(done.success());
}

#[tokio::test]
async fn an_upload_that_cannot_be_written_is_not_confirmed() {
    let w = world!();
    let alice = w.user();
    let view = w.community(&alice, "Club").await;
    let general = World::general(&view);
    let blob = vec![7u8; 100];
    let (status, slot) = w
        .post(
            &alice,
            &format!("/channels/{general}/attachments"),
            json!({ "size": blob.len(), "sha256": b64u(&Sha256::digest(&blob)) }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{slot}");
    let id = slot["id"].as_str().unwrap().to_owned();
    let url = format!("/attachments/{id}/content");
    // Without a handler the signal for going over the limit would end the process.
    let _over = signal(SignalKind::from_raw(25)).unwrap();
    limit_file_size("10");
    let (status, _, _) = w
        .raw(
            Some(&alice),
            "PUT",
            &url,
            Some("application/octet-stream"),
            blob.clone(),
            &[],
        )
        .await;
    limit_file_size("unlimited");
    assert!(status.is_server_error(), "{status}");
    let uploaded: bool = sqlx::query_scalar("SELECT uploaded FROM chat_attachments WHERE id = $1")
        .bind(&id)
        .fetch_one(&w.pool)
        .await
        .unwrap();
    assert!(!uploaded);
    let stored = w.dir.path().join("attachments").join(&id);
    assert!(!stored.exists());
    // With room again the same slot takes the content.
    let (status, _, _) = w
        .raw(
            Some(&alice),
            "PUT",
            &url,
            Some("application/octet-stream"),
            blob,
            &[],
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{BASE}{url}");
}
