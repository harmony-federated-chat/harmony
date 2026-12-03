// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Loading, persisting and renewing the home server's own identity (core
//! §9.3). Needs `HARMONY_TEST_DATABASE_URL`.

mod common;

use harmony_server::identity::{ServerCertRepo, ServerIdentity, now_secs};

const DAY: u64 = 24 * 3600;

#[tokio::test]
async fn the_identity_is_created_once_and_renewed_before_it_expires() {
    let Some(pool) = common::test_pool().await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().to_str().unwrap();
    let config = common::config(&[("HARMONY_DATA_DIR", data_dir)]);
    let repo = ServerCertRepo::new(pool.clone());
    sqlx::query("DELETE FROM server_identity")
        .execute(&pool)
        .await
        .unwrap();
    let now = now_secs();

    // First start: a key file and a self-signed certificate appear.
    let first = ServerIdentity::load(&config, &pool, now).await.unwrap();
    let cert = first.cert();
    cert.verify_self_signed(now).unwrap();
    assert_eq!(cert.subject().to_string(), cert.issuer().to_string());
    assert!(dir.path().join("server-key.pem").exists());
    assert_eq!(repo.get().await.unwrap().unwrap(), cert);

    // Second start: same key, same certificate.
    let second = ServerIdentity::load(&config, &pool, now + DAY)
        .await
        .unwrap();
    assert_eq!(second.cert(), cert);
    assert_eq!(second.verifying_key(), first.verifying_key());

    // Not due yet.
    let repo_clone = repo.clone();
    assert!(
        !second
            .renew_if_due(&repo_clone, now + 2 * DAY)
            .await
            .unwrap()
    );

    // Close to expiry (default: 90 days before): renewed with the same key.
    let late = cert.validity().not_after - 30 * DAY;
    assert!(second.renew_if_due(&repo, late).await.unwrap());
    let renewed = second.cert();
    assert_ne!(renewed.serial(), cert.serial());
    assert_eq!(renewed.public_key(), cert.public_key());
    assert!(renewed.validity().not_after > cert.validity().not_after);
    renewed.verify_self_signed(late).unwrap();
    assert_eq!(repo.get().await.unwrap().unwrap(), renewed);

    // A start close to expiry renews too.
    let third = ServerIdentity::load(&config, &pool, renewed.validity().not_after - DAY)
        .await
        .unwrap();
    assert_ne!(third.cert().serial(), renewed.serial());
    assert_eq!(third.verifying_key(), first.verifying_key());

    // A changed domain gets a new certificate for the new domain.
    let other = common::config(&[
        ("HARMONY_DATA_DIR", data_dir),
        ("HARMONY_DOMAIN", "chat.example.net"),
    ]);
    let moved = ServerIdentity::load(&other, &pool, now).await.unwrap();
    assert!(moved.cert().subject().to_string().contains("net"));
    assert_eq!(moved.verifying_key(), first.verifying_key());

    // Every replacement of the certificate is recorded, so a client that was
    // offline can be told of it when it connects (§9.3).
    let changes = repo.changes_since(0).await.unwrap();
    assert!(changes.len() >= 3, "{} changes", changes.len());
    let newest = changes.last().unwrap();
    assert!(
        harmony_core::certs::IdCert::from_pem(&newest.cert_pem)
            .unwrap()
            .verify_self_signed(now)
            .is_ok()
    );
    assert!(newest.old_invalid_since >= now - 5);
    assert!(
        repo.changes_since(newest.changed_at + 1)
            .await
            .unwrap()
            .is_empty()
    );

    // A new key (here from the environment) gets a new certificate, too.
    let key = harmony_core::keys::SigningKey::from_ed25519_seed([5; 32]);
    let pem = key.to_pkcs8_pem().unwrap();
    let env = common::config(&[
        ("HARMONY_DATA_DIR", data_dir),
        ("HARMONY_SERVER_KEY", pem.as_str()),
    ]);
    let rotated = ServerIdentity::load(&env, &pool, now).await.unwrap();
    assert_eq!(rotated.verifying_key(), key.verifying_key());
    assert_eq!(rotated.cert().public_key(), &key.verifying_key());
}
