// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Session records, codes and challenges against a real database. Runs only
//! when `HARMONY_TEST_DATABASE_URL` points at a disposable Postgres.

use harmony_server::repo::sessions::{CodeOutcome, LoginAttempt, NewCode, NewSession, SessionRepo};
use sqlx::PgPool;
use uuid::Uuid;

async fn pool() -> Option<PgPool> {
    let Ok(url) = std::env::var("HARMONY_TEST_DATABASE_URL") else {
        eprintln!("skipped: HARMONY_TEST_DATABASE_URL not set");
        return None;
    };
    let pool = harmony_server::db::connect(&url, std::time::Duration::from_secs(30), 5)
        .await
        .unwrap();
    harmony_server::db::migrate(&pool).await.unwrap();
    Some(pool)
}

fn uniq() -> String {
    Uuid::new_v4().simple().to_string()
}

fn attempt() -> LoginAttempt {
    LoginAttempt {
        nonce: "n".into(),
        idp_code_verifier: "v".repeat(43),
        redirect_uri: "http://127.0.0.1:4000/callback".into(),
        client_state: Some("cs".into()),
        code_challenge: "c".repeat(43),
        client_hint: Some("Test".into()),
    }
}

/// Creates a pending session and returns (session id, code hash).
async fn pending(repo: &SessionRepo, fid: &str, sub: &str, sid: Option<&str>) -> (Uuid, Vec<u8>) {
    let hash = uniq().into_bytes();
    let id = repo
        .create_pending_session(
            &NewSession {
                actor_fid: fid,
                iss: "https://idp.test",
                sub,
                sid,
                scopes: "openid p2:core:fid:manage",
                client_hint: Some("Laptop"),
            },
            &NewCode {
                code_hash: &hash,
                redirect_uri: "http://127.0.0.1:4000/callback",
                code_challenge: &"c".repeat(43),
                ttl_secs: 60,
            },
        )
        .await
        .unwrap();
    (id, hash)
}

async fn active(repo: &SessionRepo, fid: &str, sub: &str, sid: Option<&str>) -> (Uuid, Vec<u8>) {
    let (id, code) = pending(repo, fid, sub, sid).await;
    assert!(matches!(
        repo.redeem_code(&code).await.unwrap(),
        CodeOutcome::Redeemed(_)
    ));
    let token = uniq().into_bytes();
    repo.set_token(id, &token).await.unwrap().unwrap();
    (id, token)
}

#[tokio::test]
async fn login_attempt_is_single_use() {
    let Some(pool) = pool().await else { return };
    let repo = SessionRepo::new(pool);
    let state = uniq().into_bytes();
    repo.create_login_attempt(&state, &attempt(), 600)
        .await
        .unwrap();
    assert_eq!(
        repo.take_login_attempt(&state).await.unwrap(),
        Some(attempt())
    );
    assert_eq!(repo.take_login_attempt(&state).await.unwrap(), None);
}

#[tokio::test]
async fn expired_login_attempt_is_not_returned() {
    let Some(pool) = pool().await else { return };
    let repo = SessionRepo::new(pool);
    let state = uniq().into_bytes();
    repo.create_login_attempt(&state, &attempt(), -1)
        .await
        .unwrap();
    assert_eq!(repo.take_login_attempt(&state).await.unwrap(), None);
}

#[tokio::test]
async fn code_is_single_use_and_reuse_revokes_the_session() {
    let Some(pool) = pool().await else { return };
    let repo = SessionRepo::new(pool);
    let fid = format!("a{}@example.org", uniq());
    let (id, code) = pending(&repo, &fid, "sub", None).await;
    let CodeOutcome::Redeemed(redeemed) = repo.redeem_code(&code).await.unwrap() else {
        panic!("first use must redeem");
    };
    assert_eq!(redeemed.session, id);
    let token = uniq().into_bytes();
    assert!(repo.set_token(id, &token).await.unwrap().is_some());
    assert!(repo.authenticate(&token).await.unwrap().is_some());
    assert!(matches!(
        repo.redeem_code(&code).await.unwrap(),
        CodeOutcome::Reused(Some(_))
    ));
    assert!(repo.authenticate(&token).await.unwrap().is_none());
    assert_eq!(
        repo.redeem_code(b"unknown").await.unwrap(),
        CodeOutcome::Invalid
    );
}

#[tokio::test]
async fn the_token_is_set_once_and_pending_sessions_have_no_cert() {
    let Some(pool) = pool().await else { return };
    let repo = SessionRepo::new(pool);
    let fid = format!("a{}@example.org", uniq());
    let (id, _) = pending(&repo, &fid, "sub", None).await;
    let first = uniq().into_bytes();
    let record = repo.set_token(id, &first).await.unwrap().unwrap();
    assert_eq!(record.session_id, None);
    assert_eq!(record.id_cert_serial, None);
    assert!(!record.initial_id_cert_issued);
    assert_eq!(record.fid.as_deref(), Some(fid.as_str()));
    assert_eq!(record.client_hint.as_deref(), Some("Laptop"));
    assert!(
        repo.set_token(id, &uniq().into_bytes())
            .await
            .unwrap()
            .is_none()
    );
    let session = repo.authenticate(&first).await.unwrap().unwrap();
    assert_eq!(session.actor_fid, fid);
    assert_eq!(session.scopes, ["openid", "p2:core:fid:manage"]);
    assert!(repo.authenticate(b"nope").await.unwrap().is_none());
}

#[tokio::test]
async fn session_without_a_token_cannot_authenticate() {
    let Some(pool) = pool().await else { return };
    let repo = SessionRepo::new(pool);
    let fid = format!("a{}@example.org", uniq());
    pending(&repo, &fid, "sub", None).await;
    let (me, _) = active(&repo, &fid, "sub", None).await;
    let listed = repo.list(&fid, me).await.unwrap();
    assert_eq!(listed.len(), 1, "the token-less session is not listed");
    assert!(listed[0].current);
}

#[tokio::test]
async fn initial_allowance_is_consumed_once_and_binds_the_cert() {
    let Some(pool) = pool().await else { return };
    let repo = SessionRepo::new(pool);
    let fid = format!("a{}@example.org", uniq());
    let (id, token) = active(&repo, &fid, "sub", None).await;
    let far = 4_000_000_000;
    assert!(
        repo.consume_initial_allowance(id, "s1", 7, far)
            .await
            .unwrap()
    );
    assert!(
        !repo
            .consume_initial_allowance(id, "s2", 8, far)
            .await
            .unwrap()
    );
    let listed = repo.list(&fid, id).await.unwrap();
    assert_eq!(listed[0].session_id.as_deref(), Some("s1"));
    assert_eq!(listed[0].id_cert_serial, Some(7));
    assert!(listed[0].initial_id_cert_issued);
    let session = repo.authenticate(&token).await.unwrap().unwrap();
    assert_eq!(session.session_id.as_deref(), Some("s1"));
}

#[tokio::test]
async fn an_expired_cert_ends_the_session() {
    let Some(pool) = pool().await else { return };
    let repo = SessionRepo::new(pool);
    let fid = format!("a{}@example.org", uniq());
    let (id, token) = active(&repo, &fid, "sub", None).await;
    assert!(
        repo.consume_initial_allowance(id, "s1", 7, 1000)
            .await
            .unwrap()
    );
    assert!(repo.authenticate(&token).await.unwrap().is_none());
    assert_eq!(repo.list(&fid, id).await.unwrap().len(), 0);
}

#[tokio::test]
async fn a_renewed_cert_keeps_the_session_alive_past_the_first_expiry() {
    let Some(pool) = pool().await else { return };
    let repo = SessionRepo::new(pool);
    let fid = format!("a{}@example.org", uniq());
    let (id, token) = active(&repo, &fid, "sub", None).await;
    let soon = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 2;
    assert!(
        repo.consume_initial_allowance(id, "s1", 7, soon)
            .await
            .unwrap()
    );
    assert!(repo.authenticate(&token).await.unwrap().is_some());
    // Renewal: another serial, a later end. Never earlier, and only for this actor's session.
    assert!(
        repo.extend_id_cert(&fid, "s1", 8, 4_000_000_000)
            .await
            .unwrap()
    );
    assert!(
        !repo
            .extend_id_cert("other@example.org", "s1", 9, 4_000_000_000)
            .await
            .unwrap()
    );
    assert!(repo.extend_id_cert(&fid, "s1", 9, 1000).await.unwrap());
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    let session = repo
        .authenticate(&token)
        .await
        .unwrap()
        .expect("still valid");
    assert_eq!(session.session_id.as_deref(), Some("s1"));
    assert_eq!(
        repo.list(&fid, id).await.unwrap()[0].id_cert_serial,
        Some(9)
    );
}

#[tokio::test]
async fn listing_shows_only_the_actors_own_sessions() {
    let Some(pool) = pool().await else { return };
    let repo = SessionRepo::new(pool);
    let (alice, bob) = (
        format!("a{}@example.org", uniq()),
        format!("b{}@example.org", uniq()),
    );
    let (a1, _) = active(&repo, &alice, "sa", None).await;
    let (a2, _) = active(&repo, &alice, "sa", None).await;
    let (b1, _) = active(&repo, &bob, "sb", None).await;
    let listed = repo.list(&alice, a1).await.unwrap();
    let ids: Vec<_> = listed.iter().map(|r| r.id.clone()).collect();
    assert_eq!(listed.len(), 2);
    assert!(ids.contains(&a1.to_string()) && ids.contains(&a2.to_string()));
    assert!(!ids.contains(&b1.to_string()));
    assert_eq!(listed.iter().filter(|r| r.current).count(), 1);
}

#[tokio::test]
async fn revoking_is_scoped_to_the_actor_and_invalidates_the_token() {
    let Some(pool) = pool().await else { return };
    let repo = SessionRepo::new(pool);
    let (alice, bob) = (
        format!("a{}@example.org", uniq()),
        format!("b{}@example.org", uniq()),
    );
    let (a1, t1) = active(&repo, &alice, "sa", None).await;
    let (a2, t2) = active(&repo, &alice, "sa", None).await;
    let (b1, tb) = active(&repo, &bob, "sb", None).await;
    assert!(repo.revoke(&bob, a1).await.unwrap().is_none(), "not Bob's");
    assert!(repo.revoke(&alice, a1).await.unwrap().is_some());
    assert!(
        repo.revoke(&alice, a1).await.unwrap().is_none(),
        "already revoked"
    );
    assert!(repo.authenticate(&t1).await.unwrap().is_none());
    assert!(repo.authenticate(&t2).await.unwrap().is_some());
    let gone = repo.revoke_all(&alice, Some(a2)).await.unwrap();
    assert_eq!(gone.len(), 0);
    let gone = repo.revoke_all(&alice, None).await.unwrap();
    assert_eq!(gone.len(), 1);
    assert!(repo.authenticate(&t2).await.unwrap().is_none());
    assert!(repo.authenticate(&tb).await.unwrap().is_some());
    let _ = b1;
}

#[tokio::test]
async fn backchannel_logout_revokes_by_sid_or_by_subject() {
    let Some(pool) = pool().await else { return };
    let repo = SessionRepo::new(pool);
    let fid = format!("a{}@example.org", uniq());
    let (sub, sid1, sid2) = (uniq(), uniq(), uniq());
    let (_, t1) = active(&repo, &fid, &sub, Some(&sid1)).await;
    let (_, t2) = active(&repo, &fid, &sub, Some(&sid2)).await;
    let gone = repo
        .revoke_by_oidc("https://idp.test", Some(&sub), Some(&sid1))
        .await
        .unwrap();
    assert_eq!(gone.len(), 1);
    assert!(repo.authenticate(&t1).await.unwrap().is_none());
    assert!(repo.authenticate(&t2).await.unwrap().is_some());
    let gone = repo
        .revoke_by_oidc("https://idp.test", Some(&sub), None)
        .await
        .unwrap();
    assert_eq!(gone.len(), 1);
    assert!(repo.authenticate(&t2).await.unwrap().is_none());
    let none = repo
        .revoke_by_oidc("https://other.test", Some(&sub), None)
        .await
        .unwrap();
    assert_eq!(none.len(), 0);
}

#[tokio::test]
async fn challenge_nonce_is_single_use_session_bound_and_never_reissued() {
    let Some(pool) = pool().await else { return };
    let repo = SessionRepo::new(pool);
    let fid = format!("a{}@example.org", uniq());
    let (id, _) = active(&repo, &fid, "s", None).await;
    let (other, _) = active(&repo, &fid, "s", None).await;
    let nonce = uniq() + &uniq();
    repo.create_challenge(&nonce, id, 120).await.unwrap();
    assert!(
        repo.create_challenge(&nonce, id, 120).await.is_err(),
        "a nonce is unique forever"
    );
    assert!(!repo.consume_challenge(&nonce, other).await.unwrap());
    assert!(repo.consume_challenge(&nonce, id).await.unwrap());
    assert!(!repo.consume_challenge(&nonce, id).await.unwrap());
    assert!(repo.create_challenge(&nonce, id, 120).await.is_err());
    let expired = uniq() + &uniq();
    repo.create_challenge(&expired, id, -1).await.unwrap();
    assert!(!repo.consume_challenge(&expired, id).await.unwrap());
}

#[tokio::test]
async fn logout_token_ids_are_remembered() {
    let Some(pool) = pool().await else { return };
    let repo = SessionRepo::new(pool);
    let jti = uniq();
    assert!(
        repo.remember_jti("https://idp.test", &jti, 300)
            .await
            .unwrap()
    );
    assert!(
        !repo
            .remember_jti("https://idp.test", &jti, 300)
            .await
            .unwrap()
    );
    assert!(
        repo.remember_jti("https://other.test", &jti, 300)
            .await
            .unwrap()
    );
}
