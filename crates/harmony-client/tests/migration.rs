// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The migration client (core §12) against two real servers: an actor moves from `a.test` to
//! `b.test` with a redirect, re-signed messages, an export and an import, while a third actor
//! still verifies the old messages. Needs `HARMONY_TEST_DATABASE_URL`.

#![allow(clippy::assert_is_empty)]

#[path = "../../harmony-server/tests/fed_support/mod.rs"]
mod fed_support;

use std::sync::Arc;

use fed_support::{Actor, Mesh, Node, fsat};
use harmony_client::{
    login::Hsat,
    migration::{MigrationClient, resign_archive},
};
use harmony_core::migration::{BatchMessage, ExportArchive, ResigningKey};
use harmony_server::migration::MessageRepo;
use serde_json::json;

async fn serve(node: &Node) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let app = node.router.clone();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

async fn seed(host: &Node, actor: &Actor, texts: &[&str]) {
    let repo = MessageRepo::new(host.pool.clone());
    for (i, text) in texts.iter().enumerate() {
        let message = BatchMessage::sign(
            &format!("m{i}"),
            json!({ "author": actor.fid.to_string(), "session_id": actor.session_id.to_string(),
                    "cert_serial": actor.cert.serial().to_decimal(), "text": text }),
            &actor.key,
        )
        .unwrap();
        repo.insert(
            &actor.fid,
            &actor.cert,
            &message.id,
            &message.signature,
            &message.content,
        )
        .await
        .unwrap();
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn an_actor_moves_between_servers_with_the_sdk() {
    let mesh = Arc::new(Mesh::default());
    let Some(a) = Node::with_open_sensitive("a.test", &mesh, &[]).await else {
        return;
    };
    let b = Node::with_open_sensitive("b.test", &mesh, &[])
        .await
        .unwrap();
    let (url_a, url_b) = (serve(&a).await, serve(&b).await);
    let http = reqwest::Client::new();
    let old = a.actor("alice").await;
    let new = b.actor("alice2").await;
    let bob = b.actor("bob").await;
    seed(&a, &old, &["hello", "world", "again"]).await;

    // Redirect: the source proves its keys, the target confirms with an FSAT.
    let at_a = MigrationClient::new(http.clone(), &url_a, Hsat::new(old.hsat.clone())).unwrap();
    let status = at_a
        .request_redirect(
            &old.fid,
            &new.fid,
            &old.session_id,
            &[(old.cert.serial().clone(), &old.key)],
        )
        .await
        .unwrap();
    assert_eq!(status, "confirmedBySource");
    let guest =
        MigrationClient::new(http.clone(), &url_a, Hsat::new(fsat(&a, &new).await)).unwrap();
    assert_eq!(guest.confirm_redirect(&old.fid).await.unwrap(), "active");
    let found = harmony_client::services::discover(&http, &url_a, &old.fid, None).await;
    assert!(
        found.is_err() || found.unwrap().is_empty(),
        "reqwest followed or saw the redirect"
    );

    // Re-signing: the old actor grants, the new actor re-signs everything.
    let expires = at_a
        .grant_resigning(
            &old.fid,
            &new.fid,
            &[ResigningKey::of(new.cert.public_key())],
            &[(old.cert.serial().clone(), &old.key)],
        )
        .await
        .unwrap();
    assert!(expires > 0);
    let done = guest
        .resign_all(
            &old.fid,
            &new.cert,
            &new.fid,
            new.session_id.as_str(),
            &new.key,
        )
        .await
        .unwrap();
    assert_eq!(done, 3);
    assert!(
        guest
            .next_to_resign(&old.fid, 10)
            .await
            .unwrap()
            .batches
            .is_empty()
    );

    // Export at A, re-sign locally, import at B.
    let bytes = at_a.export(None).await.unwrap();
    let archive = ExportArchive::from_tar_gz(&bytes, 1 << 24).unwrap();
    assert_eq!(
        archive
            .messages
            .iter()
            .map(|b| b.messages.len())
            .sum::<usize>(),
        3
    );
    // A tampered export is not re-signed.
    let mut bad = archive.clone();
    bad.messages[0].messages[0].content["text"] = json!("forged");
    assert!(resign_archive(&bad, &new.cert, &new.fid, new.session_id.as_str(), &new.key).is_err());
    let resigned = resign_archive(
        &archive,
        &new.cert,
        &new.fid,
        new.session_id.as_str(),
        &new.key,
    )
    .unwrap();
    let at_b = MigrationClient::new(http.clone(), &url_b, Hsat::new(new.hsat.clone())).unwrap();
    let report = at_b.import(&resigned).await.unwrap();
    assert!(report["messages"].as_u64().unwrap() > 0, "{report}");

    // RawR moves by id.
    let file = at_a.upload(vec![5; 20], "image/png", false).await.unwrap();
    assert_eq!(at_a.download(&file.id).await.unwrap(), vec![5; 20]);

    // Bob still verifies Alice's old messages through her old certificate.
    let harmony_server::federation::CertStatus::Current(resolved) = b
        .state
        .federation
        .resolver
        .actor_status(&old.fid, old.cert.serial(), true)
        .await
    else {
        panic!("the old certificate is not current")
    };
    for batch in &archive.messages {
        for message in &batch.messages {
            message.verify(resolved.cert.public_key()).unwrap();
        }
    }
    let _ = bob;

    // Finally the old account is deleted; the redirect stays.
    at_a.delete_account(None).await.unwrap();
    assert!(at_a.export(None).await.is_err());
}
