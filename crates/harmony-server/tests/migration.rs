// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Migrations (core §12) between two servers in one process: redirects, re-signing with grants
//! and limits, `RawR`, export, import and deletion. Needs `HARMONY_TEST_DATABASE_URL`.

#![allow(clippy::too_many_lines)]

mod fed_support;
mod open_request;

use std::sync::Arc;

use axum::http::StatusCode;
use fed_support::{Actor, BASE, Mesh, Node, fsat};
use harmony_core::{
    challenge::{ChallengeString, KeyTrialRequest},
    fid::Fid,
    keys::SigningKey,
    migration::{
        AccessProperties, BatchMessage, ExportArchive, MessageBatch, ResigningKey, resign_batch,
    },
};
use harmony_e2ee::approval::{ApprovalKind, ApprovalStatement};
use harmony_e2ee::move_statement::MoveStatement;
use harmony_server::{identity::now_secs, migration::MessageRepo};
use serde_json::{Value, json};

const SENSITIVE: (&str, &str) = ("x-sensitive-action", "1");

async fn pair(extra: &[(&str, &str)]) -> Option<(Node, Node)> {
    let mesh = Arc::new(Mesh::default());
    let a = Node::with_header_sensitive("a.test", &mesh, extra).await?;
    let b = Node::with_header_sensitive("b.test", &mesh, extra).await?;
    Some((a, b))
}

/// The trials answering `challenge` as `actor` (one per certificate, here one).
fn trials(actor: &Actor, challenge: &str, server: &str) -> Value {
    let parsed =
        ChallengeString::parse_for_actor(challenge.as_bytes(), server, now_secs()).unwrap();
    json!([KeyTrialRequest::new(
        &parsed,
        &actor.key,
        actor.fid.clone(),
        actor.cert.serial().clone()
    )])
}

/// Stores `texts` as messages of `actor` on `host`, signed by its certificate.
async fn seed(host: &Node, actor: &Actor, texts: &[&str]) -> Vec<BatchMessage> {
    let repo = MessageRepo::new(host.pool.clone());
    let mut out = Vec::new();
    for (i, text) in texts.iter().enumerate() {
        let message = BatchMessage::sign(
            &format!("{}-{i}", actor.fid.local_name()),
            json!({ "author": actor.fid.to_string(), "session_id": actor.session_id.to_string(),
                    "cert_serial": actor.cert.serial().to_decimal(), "text": text }),
            &actor.key,
        )
        .unwrap();
        assert!(
            repo.insert(
                &actor.fid,
                &actor.cert,
                &message.id,
                &message.signature,
                &message.content
            )
            .await
            .unwrap()
        );
        out.push(message);
    }
    out
}

async fn post_json(node: &Node, path: &str, token: &str, body: Value) -> (StatusCode, Value) {
    node.call("POST", &format!("{BASE}{path}"), Some(token), Some(body))
        .await
}

/// Runs the redirect from `old` (on `host`) to `new` and the target's confirmation.
async fn redirect(host: &Node, old: &Actor, new: &Actor, new_token: &str) {
    let (s, body) = post_json(
        host,
        "/redirect",
        &old.hsat,
        json!({ "target": new.fid.to_string() }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let challenge = body["challenge"].as_str().unwrap();
    let (s, body) = host
        .call(
            "PUT",
            &format!("{BASE}/redirect"),
            Some(&old.hsat),
            Some(json!({
            "target": new.fid.to_string(), "challenge": challenge,
            "trials": trials(old, challenge, "a.test") })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let (s, body) = post_json(
        host,
        "/redirect/confirm",
        new_token,
        json!({ "source": old.fid.to_string() }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "active");
}

#[tokio::test]
async fn a_redirect_needs_the_source_and_the_target_and_then_answers_307() {
    let Some((a, b)) = pair(&[]).await else {
        return;
    };
    let old = a.actor("alice").await;
    let new = b.actor("alice2").await;
    let discover = format!("{BASE}/services/discover/{}", old.fid);

    // The source's trial alone does nothing.
    let (s, body) = post_json(
        &a,
        "/redirect",
        &old.hsat,
        json!({ "target": new.fid.to_string() }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["keys"], json!([old.cert.serial().to_decimal()]));
    let challenge = body["challenge"].as_str().unwrap().to_owned();
    let (s, body) = a.call("PUT", &format!("{BASE}/redirect"), Some(&old.hsat), Some(json!({
        "target": new.fid.to_string(), "challenge": challenge, "trials": trials(&old, &challenge, "a.test") }))).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "confirmedBySource");
    let (s, _) = a.call("GET", &discover, None, None).await;
    assert_ne!(s, StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        a.call("GET", &format!("{BASE}/redirect/{}", old.fid), None, None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    // A challenge is single use.
    let (s, _) = a.call("PUT", &format!("{BASE}/redirect"), Some(&old.hsat), Some(json!({
        "target": new.fid.to_string(), "challenge": challenge, "trials": trials(&old, &challenge, "a.test") }))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // The target confirms with an FSAT (§6.8).
    let token = fsat(&a, &new).await;
    let (s, body) = post_json(
        &a,
        "/redirect/confirm",
        &token,
        json!({ "source": old.fid.to_string() }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "active");
    let (s, headers, _) = a.raw("GET", &discover, None, &[], Vec::new()).await;
    assert_eq!(s, StatusCode::TEMPORARY_REDIRECT);
    let location = headers["location"].to_str().unwrap();
    assert!(
        location.contains("b.test") && location.ends_with(&new.fid.to_string()),
        "{location}"
    );
    let (s, body) = a
        .call("GET", &format!("{BASE}/redirect/{}", old.fid), None, None)
        .await;
    assert_eq!(
        (s, body["target"].clone()),
        (StatusCode::OK, json!(new.fid.to_string()))
    );
    // The old certificates stay available, so old messages keep verifying.
    assert_eq!(
        a.call(
            "GET",
            &format!("{BASE}/idcert/actor/{}", old.fid),
            None,
            None
        )
        .await
        .0,
        StatusCode::OK
    );

    // Removing it ends the redirect.
    assert_eq!(
        a.call("DELETE", &format!("{BASE}/redirect"), Some(&old.hsat), None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_ne!(
        a.raw("GET", &discover, None, &[], Vec::new()).await.0,
        StatusCode::TEMPORARY_REDIRECT
    );
}

// Anybody signed in may send a confirmation: it must not disturb what the source asked for.
#[tokio::test]
async fn a_strangers_confirmation_does_not_replace_the_target_the_source_asked_for() {
    let mesh = Arc::new(Mesh::default());
    let Some(a) = Node::with_header_sensitive("a.test", &mesh, &[]).await else {
        return;
    };
    let b = Node::with_header_sensitive("b.test", &mesh, &[])
        .await
        .unwrap();
    let old = a.actor("alice").await;
    let new = b.actor("alice2").await;
    let other = b.actor("mallory").await;
    let (token, stranger) = (fsat(&a, &new).await, fsat(&a, &other).await);
    let (_, body) = post_json(
        &a,
        "/redirect",
        &old.hsat,
        json!({ "target": new.fid.to_string() }),
    )
    .await;
    let challenge = body["challenge"].as_str().unwrap().to_owned();
    let source = json!({ "source": old.fid.to_string() });
    let (s, body) = post_json(&a, "/redirect/confirm", &stranger, source.clone()).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let (s, body) = a
        .call(
            "PUT",
            &format!("{BASE}/redirect"),
            Some(&old.hsat),
            Some(json!({
                "target": new.fid.to_string(), "challenge": challenge,
                "trials": trials(&old, &challenge, "a.test") })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "confirmedBySource");
    let (_, body) = post_json(&a, "/redirect/confirm", &token, source).await;
    assert_eq!(body["status"], "active");
}

/// `PUT /redirect` to `new` by `device`, answering with a trial for its certificate only, signed
/// with `key`.
async fn move_with_one_key(node: &Node, device: &Actor, key: &Actor, new: &Actor) -> StatusCode {
    let target = json!({ "target": new.fid.to_string() });
    let (s, body) = post_json(node, "/redirect", &device.hsat, target).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let challenge = body["challenge"].as_str().unwrap();
    let parsed =
        ChallengeString::parse_for_actor(challenge.as_bytes(), "a.test", now_secs()).unwrap();
    let trial = KeyTrialRequest::new(
        &parsed,
        &key.key,
        device.fid.clone(),
        device.cert.serial().clone(),
    );
    let body = json!({ "target": new.fid.to_string(), "challenge": challenge, "trials": [trial] });
    let (s, _) = node
        .call(
            "PUT",
            &format!("{BASE}/redirect"),
            Some(&device.hsat),
            Some(body),
        )
        .await;
    s
}

/// The passkey confirmation the apps ask for before a move: the export.
async fn confirm_by_export(node: &Node, device: &Actor) {
    let (s, ..) = node
        .raw(
            "POST",
            &format!("{BASE}/export"),
            Some(&device.hsat),
            &[SENSITIVE],
            Vec::new(),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn with_two_devices_a_confirmed_session_moves_the_account_with_its_own_key() {
    let Some((a, b)) = pair(&[]).await else {
        return;
    };
    let laptop = a.actor("alice").await;
    let phone = a.actor("alice").await;
    let new = b.actor("alice2").await;

    // Without a confirmation every certificate has to be proven.
    let s = move_with_one_key(&a, &laptop, &laptop, &new).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // Another session's confirmation does not count.
    confirm_by_export(&a, &phone).await;
    let s = move_with_one_key(&a, &laptop, &laptop, &new).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    confirm_by_export(&a, &laptop).await;
    // Confirmed, but the signature is by another key.
    let s = move_with_one_key(&a, &laptop, &phone, &new).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // An old confirmation does not count.
    sqlx::query("UPDATE sensitive_challenges SET used_at = used_at - interval '11 minutes'")
        .execute(&a.pool)
        .await
        .unwrap();
    let s = move_with_one_key(&a, &laptop, &laptop, &new).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    confirm_by_export(&a, &laptop).await;
    let s = move_with_one_key(&a, &laptop, &laptop, &new).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn the_target_may_confirm_first_and_a_wrong_target_never_redirects() {
    let mesh = Arc::new(Mesh::default());
    let Some(a) = Node::with_header_sensitive("a.test", &mesh, &[]).await else {
        return;
    };
    let b = Node::with_header_sensitive("b.test", &mesh, &[])
        .await
        .unwrap();
    let old = a.actor("alice").await;
    let new = b.actor("alice2").await;
    let other = b.actor("mallory").await;
    let token = fsat(&a, &new).await;
    let (s, body) = post_json(
        &a,
        "/redirect/confirm",
        &token,
        json!({ "source": old.fid.to_string() }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "confirmedByTarget");
    // The source names another target: the earlier confirmation does not carry over.
    let (_, body) = post_json(
        &a,
        "/redirect",
        &old.hsat,
        json!({ "target": other.fid.to_string() }),
    )
    .await;
    let challenge = body["challenge"].as_str().unwrap().to_owned();
    let (_, body) = a.call("PUT", &format!("{BASE}/redirect"), Some(&old.hsat), Some(json!({
        "target": other.fid.to_string(), "challenge": challenge, "trials": trials(&old, &challenge, "a.test") }))).await;
    assert_eq!(body["status"], "confirmedBySource");
    // A wrong key trial is refused.
    let (_, body) = post_json(
        &a,
        "/redirect",
        &old.hsat,
        json!({ "target": new.fid.to_string() }),
    )
    .await;
    let challenge = body["challenge"].as_str().unwrap().to_owned();
    let (s, _) = a.call("PUT", &format!("{BASE}/redirect"), Some(&old.hsat), Some(json!({
        "target": new.fid.to_string(), "challenge": challenge, "trials": trials(&new, &challenge, "a.test") }))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // Targets must exist and be reachable.
    let (s, _) = post_json(
        &a,
        "/redirect",
        &old.hsat,
        json!({ "target": "nobody@nowhere.test" }),
    )
    .await;
    assert!(
        s == StatusCode::SERVICE_UNAVAILABLE || s == StatusCode::UNPROCESSABLE_ENTITY,
        "{s}"
    );
    let (s, _) = post_json(
        &a,
        "/redirect",
        &old.hsat,
        json!({ "target": old.fid.to_string() }),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
}

/// Grants `new` (an actor of `b`) the right to re-sign the messages of `old` on `a`.
async fn grant(a: &Node, old: &Actor, new: &Actor, keys: Vec<ResigningKey>) -> (StatusCode, Value) {
    let (s, body) = post_json(
        a,
        "/resign/grants",
        &old.hsat,
        json!({
        "new": new.fid.to_string(), "allowedResigningKeys": keys }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["keys"], json!([old.cert.serial().to_decimal()]));
    let challenge = body["challenge"].as_str().unwrap().to_owned();
    a.call("PUT", &format!("{BASE}/resign/grants"), Some(&old.hsat), Some(json!({
        "new": new.fid.to_string(), "challenge": challenge, "trials": trials(old, &challenge, "a.test") }))).await
}

async fn fetch(
    a: &Node,
    token: &str,
    old: &Actor,
    query: &str,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let (s, h, bytes) = a
        .raw(
            "GET",
            &format!("{BASE}/resign/{}{query}", old.fid),
            Some(token),
            &[],
            Vec::new(),
        )
        .await;
    (s, h, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn commit(
    a: &Node,
    token: &str,
    old: &Actor,
    batches: &[MessageBatch],
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let body = serde_json::to_vec(&json!({ "batches": batches })).unwrap();
    let (s, h, bytes) = a
        .raw(
            "POST",
            &format!("{BASE}/resign/{}", old.fid),
            Some(token),
            &[("content-type", "application/json")],
            body,
        )
        .await;
    (s, h, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn batches(value: &Value) -> Vec<MessageBatch> {
    serde_json::from_value(value["batches"].clone()).unwrap()
}

#[tokio::test]
async fn messages_move_to_a_new_actor_on_another_server_and_stay_verifiable() {
    let Some((a, b)) = pair(&[]).await else {
        return;
    };
    let old = a.actor("alice").await;
    let new = b.actor("alice2").await;
    let bob = b.actor("bob").await;
    let originals = seed(&a, &old, &["one", "two", "three"]).await;
    let new_token = fsat(&a, &new).await;

    // Without a grant nothing is handed out.
    assert_eq!(
        fetch(&a, &new_token, &old, "").await.0,
        StatusCode::FORBIDDEN
    );
    let key = ResigningKey::of(new.cert.public_key());
    // The grant is only active once the key trial passed.
    let (s, body) = grant(&a, &old, &new, vec![key]).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert!(body["expires"].as_u64().unwrap() > now_secs());

    // The new actor reads a batch (limited), checks the old signatures, re-signs and sends.
    let (s, headers, body) = fetch(&a, &new_token, &old, "?limit=2").await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert!(headers.contains_key("x-p2-return-body-size-limit"));
    let first = batches(&body);
    assert_eq!(first.iter().map(|b| b.messages.len()).sum::<usize>(), 2);
    for batch in &first {
        batch.verify().unwrap();
    }
    let resigned: Vec<MessageBatch> = first
        .iter()
        .map(|b| {
            resign_batch(
                b,
                &new.cert,
                &new.fid.to_string(),
                new.session_id.as_str(),
                &new.key,
            )
            .unwrap()
        })
        .collect();
    let (s, _, body) = commit(&a, &new_token, &old, &resigned).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{body}");
    // The rest follows; the first two are gone from the list.
    let (_, _, body) = fetch(&a, &new_token, &old, "").await;
    let rest = batches(&body);
    assert_eq!(rest.iter().map(|b| b.messages.len()).sum::<usize>(), 1);
    let (s, ..) = commit(
        &a,
        &new_token,
        &old,
        &rest
            .iter()
            .map(|b| {
                resign_batch(
                    b,
                    &new.cert,
                    &new.fid.to_string(),
                    new.session_id.as_str(),
                    &new.key,
                )
                .unwrap()
            })
            .collect::<Vec<_>>(),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(
        fetch(&a, &new_token, &old, "").await.0,
        StatusCode::NO_CONTENT
    );

    // Variants, not overwrites: the old actor's messages are still there, verbatim.
    let stored: Vec<(String, String)> = sqlx::query_as(
        "SELECT owner_fid, signature FROM migration_messages WHERE message_id = $1 ORDER BY row_id",
    )
    .bind(&originals[0].id)
    .fetch_all(&a.pool)
    .await
    .unwrap();
    assert_eq!(stored.len(), 2);
    assert_eq!(
        stored[0],
        (old.fid.to_string(), originals[0].signature.clone())
    );
    assert_eq!(stored[1].0, new.fid.to_string());

    // Another actor still verifies the old messages: their certificate resolves at A's side
    // from B, and the old signature holds.
    let status = b
        .state
        .federation
        .resolver
        .actor_status(&old.fid, old.cert.serial(), true)
        .await;
    let harmony_server::federation::CertStatus::Current(resolved) = status else {
        panic!("the old certificate is no longer current: {status:?}")
    };
    for message in &originals {
        message.verify(resolved.cert.public_key()).unwrap();
    }
    let _ = bob;
}

#[tokio::test]
async fn re_signing_refuses_what_the_grant_does_not_cover() {
    let Some((a, b)) = pair(&[]).await else {
        return;
    };
    let old = a.actor("alice").await;
    let new = b.actor("alice2").await;
    let evil = b.actor("evil").await;
    seed(&a, &old, &["one", "two"]).await;
    let new_token = fsat(&a, &new).await;
    let evil_token = fsat(&a, &evil).await;

    // Only the actor holding the key can grant: a trial by another key fails.
    let (_, body) = post_json(&a, "/resign/grants", &old.hsat, json!({
        "new": new.fid.to_string(), "allowedResigningKeys": [ResigningKey::of(new.cert.public_key())] })).await;
    let challenge = body["challenge"].as_str().unwrap().to_owned();
    let (s, _) = a
        .call(
            "PUT",
            &format!("{BASE}/resign/grants"),
            Some(&old.hsat),
            Some(json!({
        "new": new.fid.to_string(), "challenge": challenge,
        "trials": json!([KeyTrialRequest::new(
            &ChallengeString::parse_for_actor(challenge.as_bytes(), "a.test", now_secs()).unwrap(),
            &evil.key, old.fid.clone(), old.cert.serial().clone())]) })),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(
        fetch(&a, &new_token, &old, "").await.0,
        StatusCode::FORBIDDEN
    );

    let (s, _) = grant(
        &a,
        &old,
        &new,
        vec![ResigningKey::of(new.cert.public_key())],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    // Another actor gets nothing from the grant.
    assert_eq!(
        fetch(&a, &evil_token, &old, "").await.0,
        StatusCode::FORBIDDEN
    );

    let (_, _, body) = fetch(&a, &new_token, &old, "").await;
    let good = batches(&body);
    let sign = |batch: &MessageBatch, actor: &Actor| {
        resign_batch(
            batch,
            &actor.cert,
            &actor.fid.to_string(),
            actor.session_id.as_str(),
            &actor.key,
        )
        .unwrap()
    };
    // A key that is not on the allowed list.
    let (s, ..) = commit(&a, &evil_token, &old, &[sign(&good[0], &evil)]).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // Content changed beyond the ownership fields.
    let mut tampered = sign(&good[0], &new);
    tampered.messages[0].content["text"] = json!("rewritten");
    tampered.messages[0] = BatchMessage::sign(
        &tampered.messages[0].id,
        tampered.messages[0].content.clone(),
        &new.key,
    )
    .unwrap();
    let (s, _, body) = commit(&a, &new_token, &old, &[tampered]).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    // A signature that does not match.
    let mut broken = sign(&good[0], &new);
    broken.messages[1].signature = good[0].messages[1].signature.clone();
    assert_eq!(
        commit(&a, &new_token, &old, &[broken]).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    // An id that is not the old actor's.
    let mut stray = sign(&good[0], &new);
    stray.messages[0].id = "nope".into();
    assert_eq!(
        commit(&a, &new_token, &old, &[stray]).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    // Nothing was applied by the failures.
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM migration_messages WHERE owner_fid = $1")
        .bind(new.fid.to_string())
        .fetch_one(&a.pool)
        .await
        .unwrap();
    assert_eq!(n, 0);

    // After the window the grant is over; the old actor can also abort it.
    sqlx::query("UPDATE resign_grants SET expires_at = 1")
        .execute(&a.pool)
        .await
        .unwrap();
    assert_eq!(
        fetch(&a, &new_token, &old, "").await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        commit(&a, &new_token, &old, &[sign(&good[0], &new)])
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (s, _) = grant(
        &a,
        &old,
        &new,
        vec![ResigningKey::of(new.cert.public_key())],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(fetch(&a, &new_token, &old, "").await.0, StatusCode::OK);
    assert_eq!(
        a.call(
            "DELETE",
            &format!("{BASE}/resign/grants/{}", new.fid),
            Some(&old.hsat),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        fetch(&a, &new_token, &old, "").await.0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn the_server_limits_body_size_and_the_interval_between_batches() {
    let Some((a, b)) = pair(&[
        ("HARMONY_MIGRATION_RESIGN_INTERVAL_SECS", "30"),
        ("HARMONY_MIGRATION_RESIGN_BODY_LIMIT", "20000"),
    ])
    .await
    else {
        return;
    };
    let old = a.actor("alice").await;
    let new = b.actor("alice2").await;
    seed(&a, &old, &["one", "two"]).await;
    let token = fsat(&a, &new).await;
    grant(
        &a,
        &old,
        &new,
        vec![ResigningKey::of(new.cert.public_key())],
    )
    .await;
    let (_, headers, body) = fetch(&a, &token, &old, "?limit=1").await;
    assert_eq!(headers["x-p2-return-body-size-limit"], "20000");
    let one = batches(&body);
    let sign = |b: &MessageBatch| {
        resign_batch(
            b,
            &new.cert,
            &new.fid.to_string(),
            new.session_id.as_str(),
            &new.key,
        )
        .unwrap()
    };
    let (s, headers, _) = commit(&a, &token, &old, &[sign(&one[0])]).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(headers["retry-after"], "30");
    // Too early: refused with the remaining wait.
    let (_, _, body) = fetch(&a, &token, &old, "").await;
    let (s, headers, _) = commit(&a, &token, &old, &[sign(&batches(&body)[0])]).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    let wait: u64 = headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((1..=30).contains(&wait));
    // After the interval it goes through.
    sqlx::query("UPDATE resign_grants SET last_commit_at = 1")
        .execute(&a.pool)
        .await
        .unwrap();
    assert_eq!(
        commit(&a, &token, &old, &[sign(&batches(&body)[0])])
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    // A body over the limit is refused, and the limit is announced.
    let big = json!({ "batches": [{ "id_cert": "x".repeat(30000), "messages": [] }] }).to_string();
    let (s, headers, _) = a
        .raw(
            "POST",
            &format!("{BASE}/resign/{}", old.fid),
            Some(&token),
            &[("content-type", "application/json")],
            big.into_bytes(),
        )
        .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(headers["x-p2-return-body-size-limit"], "20000");
}

#[tokio::test]
async fn rawr_stores_resources_with_access_lists() {
    let Some((a, b)) = pair(&[]).await else {
        return;
    };
    let alice = a.actor("alice").await;
    let bob = b.actor("bob").await;
    let bob_token = fsat(&a, &bob).await;
    let upload = |private: bool| {
        let a = &a;
        let token = alice.hsat.clone();
        async move {
            let mut headers = vec![("content-type", "image/png")];
            if private {
                headers.push(("x-p2-resource-private", "true"));
            }
            let (s, _, body) = a
                .raw(
                    "POST",
                    "/.p2/core/resource",
                    Some(&token),
                    &headers,
                    vec![7; 100],
                )
                .await;
            assert_eq!(s, StatusCode::CREATED);
            serde_json::from_slice::<Value>(&body).unwrap()
        }
    };
    let public = upload(false).await;
    let id = public["id"].as_str().unwrap().to_owned();
    assert_eq!(id.len(), 64);
    assert!(
        public["url"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/.p2/core/resource/{id}"))
    );
    let (s, headers, bytes) = a
        .raw(
            "GET",
            &format!("/.p2/core/resource/{id}"),
            None,
            &[],
            Vec::new(),
        )
        .await;
    assert_eq!((s, bytes.len()), (StatusCode::OK, 100));
    assert_eq!(headers["content-type"], "image/png");
    // The same bytes get a different ID each time.
    assert_ne!(upload(false).await["id"], public["id"]);

    let private = upload(true).await;
    let pid = private["id"].as_str().unwrap();
    let path = format!("/.p2/core/resource/{pid}");
    assert_eq!(
        a.raw("GET", &path, None, &[], Vec::new()).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        a.raw("GET", &path, Some(&bob_token), &[], Vec::new())
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        a.raw("GET", &path, Some(&alice.hsat), &[], Vec::new())
            .await
            .0,
        StatusCode::OK
    );
    // Allow a whole instance, then deny one actor of it.
    let access = |props: AccessProperties| {
        let a = &a;
        let token = alice.hsat.clone();
        let path = format!("{path}/access");
        async move {
            a.raw(
                "PUT",
                &path,
                Some(&token),
                &[("content-type", "application/json")],
                serde_json::to_vec(&props).unwrap(),
            )
            .await
            .0
        }
    };
    assert_eq!(
        access(AccessProperties {
            private: true,
            allowlist: vec!["b.test".into()],
            denylist: vec![]
        })
        .await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        a.raw("GET", &path, Some(&bob_token), &[], Vec::new())
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        access(AccessProperties {
            private: true,
            allowlist: vec!["b.test".into()],
            denylist: vec![bob.fid.to_string()]
        })
        .await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        a.raw("GET", &path, Some(&bob_token), &[], Vec::new())
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    // Only the uploader changes or deletes it.
    assert_eq!(
        a.raw("DELETE", &path, Some(&bob_token), &[], Vec::new())
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        a.raw("DELETE", &path, Some(&alice.hsat), &[], Vec::new())
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        a.raw("GET", &path, Some(&alice.hsat), &[], Vec::new())
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn a_server_without_rawr_answers_404() {
    let Some((a, _b)) = pair(&[("HARMONY_RAWR_ENABLED", "false")]).await else {
        return;
    };
    let alice = a.actor("alice").await;
    assert_eq!(
        a.raw(
            "POST",
            "/.p2/core/resource",
            Some(&alice.hsat),
            &[],
            vec![1]
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        a.raw("GET", "/.p2/core/resource/abc", None, &[], Vec::new())
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn export_import_moves_messages_and_resources_to_a_new_server() {
    let Some((a, b)) = pair(&[]).await else {
        return;
    };
    let old = a.actor("alice").await;
    let new = b.actor("alice2").await;
    let other = b.actor("carol").await;
    seed(&a, &old, &["hello", "again"]).await;
    let (s, _, bytes) = a
        .raw(
            "POST",
            "/.p2/core/resource",
            Some(&old.hsat),
            &[("content-type", "image/png")],
            vec![9; 50],
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let rawr_id = serde_json::from_slice::<Value>(&bytes).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Export is a sensitive action.
    let (s, ..) = a
        .raw(
            "POST",
            &format!("{BASE}/export"),
            Some(&old.hsat),
            &[],
            Vec::new(),
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, headers, bytes) = a
        .raw(
            "POST",
            &format!("{BASE}/export"),
            Some(&old.hsat),
            &[SENSITIVE],
            Vec::new(),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(headers["content-type"], "application/gzip");
    assert!(
        headers["content-disposition"]
            .to_str()
            .unwrap()
            .contains("alice@a.test")
    );
    let archive = ExportArchive::from_tar_gz(&bytes, 1 << 24).unwrap();
    assert_eq!(
        archive
            .messages
            .iter()
            .map(|b| b.messages.len())
            .sum::<usize>(),
        2
    );
    assert_eq!(archive.rawr.len(), 1);
    assert!(archive.rawr[0].name.starts_with(&rawr_id));
    assert_eq!(archive.certs.len(), 1);
    for batch in &archive.messages {
        batch.verify().unwrap();
    }

    // The new actor re-signs on its own and imports into B.
    let resigned = ExportArchive {
        messages: archive
            .messages
            .iter()
            .map(|b| {
                resign_batch(
                    b,
                    &new.cert,
                    &new.fid.to_string(),
                    new.session_id.as_str(),
                    &new.key,
                )
                .unwrap()
            })
            .collect(),
        certs: vec![],
        ..archive.clone()
    };
    let import = |token: String, archive: &ExportArchive| {
        let b = &b;
        let bytes = archive.to_tar_gz().unwrap();
        async move {
            b.raw(
                "POST",
                &format!("{BASE}/import"),
                Some(&token),
                &[("content-type", "application/gzip")],
                bytes,
            )
            .await
        }
    };
    let (s, _, body) = import(new.hsat.clone(), &resigned).await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let report: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        (report["messages"].clone(), report["rawr"].clone()),
        (json!(2), json!(1))
    );
    let have: i64 =
        sqlx::query_scalar("SELECT count(*) FROM migration_messages WHERE owner_fid = $1")
            .bind(new.fid.to_string())
            .fetch_one(&b.pool)
            .await
            .unwrap();
    assert_eq!(have, 2);
    // The resource keeps its ID on the new server.
    let (s, _, data) = b
        .raw(
            "GET",
            &format!("/.p2/core/resource/{rawr_id}"),
            None,
            &[],
            Vec::new(),
        )
        .await;
    assert_eq!((s, data), (StatusCode::OK, vec![9; 50]));
    // Importing again changes nothing (ids collide, so they are skipped).
    let (_, _, body) = import(new.hsat.clone(), &resigned).await;
    let again: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        (again["messages"].clone(), again["rawr"].clone()),
        (json!(0), json!(0))
    );
    assert_eq!(again["skipped"].as_array().unwrap().len(), 3);

    // The new server refuses what it cannot verify: the unchanged export (old certificate),
    // somebody else's certificate and a tampered message.
    assert_eq!(
        import(new.hsat.clone(), &archive).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        import(other.hsat.clone(), &resigned).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let mut tampered = resigned.clone();
    tampered.messages[0].messages[0].content["text"] = json!("forged");
    assert_eq!(
        import(new.hsat.clone(), &tampered).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        b.raw(
            "POST",
            &format!("{BASE}/import"),
            Some(&new.hsat),
            &[],
            b"not an archive".to_vec()
        )
        .await
        .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
}

#[tokio::test]
async fn deleting_an_account_is_sensitive_ends_sessions_and_erases_data() {
    let Some((a, b)) = pair(&[]).await else {
        return;
    };
    let old = a.actor("alice").await;
    let new = b.actor("alice2").await;
    seed(&a, &old, &["bye"]).await;
    let (_, _, bytes) = a
        .raw(
            "POST",
            "/.p2/core/resource",
            Some(&old.hsat),
            &[("content-type", "text/plain")],
            b"x".to_vec(),
        )
        .await;
    let rid = serde_json::from_slice::<Value>(&bytes).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let token = fsat(&a, &new).await;
    redirect(&a, &old, &new, &token).await;

    let path = format!("{BASE}/account");
    assert_eq!(
        a.call("DELETE", &path, Some(&old.hsat), None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (s, ..) = a
        .raw("DELETE", &path, Some(&old.hsat), &[SENSITIVE], Vec::new())
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    // The token is dead, the data gone, the redirect permanent.
    assert_eq!(
        a.call("GET", &format!("{BASE}/sessions"), Some(&old.hsat), None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM migration_messages WHERE owner_fid = $1")
        .bind(old.fid.to_string())
        .fetch_one(&a.pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
    assert_eq!(
        a.raw(
            "GET",
            &format!("/.p2/core/resource/{rid}"),
            None,
            &[],
            Vec::new()
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let (s, headers, _) = a
        .raw(
            "GET",
            &format!("{BASE}/services/discover/{}", old.fid),
            None,
            &[],
            Vec::new(),
        )
        .await;
    assert_eq!(s, StatusCode::PERMANENT_REDIRECT);
    assert!(
        headers["location"]
            .to_str()
            .unwrap()
            .contains("alice2@b.test")
    );
    // Old certificates stay, so what the actor signed elsewhere keeps verifying.
    // (§9.7.2: asked for a time when they were valid, they are still listed.)
    let at = old.cert.validity().not_before;
    let (s, body) = a
        .call(
            "GET",
            &format!("{BASE}/idcert/actor/{}?timestamp={at}", old.fid),
            None,
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{body}");
}

const CHAT: &str = "/.p2/harmony-chat/v0";

#[tokio::test]
async fn chat_memberships_follow_a_confirmed_redirect_and_deleted_accounts_leave() {
    let Some((a, b)) = pair(&[]).await else {
        return;
    };
    let old = a.actor("alice").await;
    let new = b.actor("alice2").await;
    let new_token = fsat(&a, &new).await;
    approve(&a, &old).await;
    let (s, community) = a
        .call(
            "POST",
            &format!("{CHAT}/communities"),
            Some(&old.hsat),
            Some(json!({ "name": "Home" })),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{community}");
    let id = community["community"]["id"].as_str().unwrap().to_owned();
    let signed = statement(&old, &new, now_ms());
    let take = |token: String| {
        let a = &a;
        let body = json!({ "from": old.fid, "statement": signed });
        async move {
            a.call(
                "POST",
                &format!("{CHAT}/migration/memberships"),
                Some(&token),
                Some(body),
            )
            .await
        }
    };
    // Without a confirmed redirect the host refuses.
    assert_eq!(take(new_token.clone()).await.0, StatusCode::FORBIDDEN);
    redirect(&a, &old, &new, &new_token).await;
    let (s, body) = take(new_token.clone()).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["communities"], json!([id]));
    let owner: String = sqlx::query_scalar("SELECT owner FROM chat_communities WHERE id = $1")
        .bind(&id)
        .fetch_one(&a.pool)
        .await
        .unwrap();
    assert_eq!(owner, new.fid.to_string());
    let members: Vec<String> =
        sqlx::query_scalar("SELECT fid FROM chat_members WHERE community_id = $1")
            .bind(&id)
            .fetch_all(&a.pool)
            .await
            .unwrap();
    assert_eq!(
        members,
        vec![new.fid.to_string()],
        "the old actor keeps no membership"
    );
    // Roles moved along (the owner had the default role set).
    let roles: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat_member_roles WHERE community_id = $1 AND fid = $2",
    )
    .bind(&id)
    .bind(old.fid.to_string())
    .fetch_one(&a.pool)
    .await
    .unwrap();
    assert_eq!(roles, 0);
    // Nothing is left to move the second time.
    assert_eq!(take(new_token).await.1["communities"], json!([]));
}

/// A community on `host` with the given members as `(fid, joined_at, admin)`.
async fn seed_community(host: &Node, id: &str, owner: &str, members: &[(&str, i64, bool)]) {
    sqlx::query(
        "INSERT INTO chat_communities (id, name, owner, created_at) VALUES ($1, $1, $2, 1)",
    )
    .bind(id)
    .bind(owner)
    .execute(&host.pool)
    .await
    .unwrap();
    let admin = format!("{id}-admin");
    sqlx::query(
        "INSERT INTO chat_roles (id, community_id, name, position, permissions) \
         VALUES ($1, $2, 'Admin', 1, $3)",
    )
    .bind(&admin)
    .bind(id)
    .bind(1_i64 << 31)
    .execute(&host.pool)
    .await
    .unwrap();
    for (fid, joined, is_admin) in members {
        sqlx::query("INSERT INTO chat_members (community_id, fid, joined_at) VALUES ($1, $2, $3)")
            .bind(id)
            .bind(fid)
            .bind(joined)
            .execute(&host.pool)
            .await
            .unwrap();
        if *is_admin {
            sqlx::query(
                "INSERT INTO chat_member_roles (community_id, fid, role_id) VALUES ($1, $2, $3)",
            )
            .bind(id)
            .bind(fid)
            .bind(&admin)
            .execute(&host.pool)
            .await
            .unwrap();
        }
    }
}

async fn owner_of(host: &Node, id: &str) -> Option<String> {
    sqlx::query_scalar("SELECT owner FROM chat_communities WHERE id = $1")
        .bind(id)
        .fetch_optional(&host.pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn deleting_an_account_hands_owned_communities_to_the_oldest_admin_else_member() {
    let Some((a, _b)) = pair(&[]).await else {
        return;
    };
    let old = a.actor("alice").await;
    let me = old.fid.to_string();
    // Dave is the oldest admin (carol joined later; bob is older but no admin).
    seed_community(
        &a,
        "c-admin",
        &me,
        &[
            (&me, 10, true),
            ("bob@a.test", 20, false),
            ("carol@a.test", 40, true),
            ("dave@a.test", 30, true),
        ],
    )
    .await;
    // No admin besides the owner: the oldest member.
    seed_community(
        &a,
        "c-member",
        &me,
        &[
            (&me, 10, true),
            ("erin@a.test", 50, false),
            ("frank@b.test", 25, false),
        ],
    )
    .await;
    // The oldest admin's server is shut out: the community goes to somebody who is admitted.
    seed_community(
        &a,
        "c-shut",
        &me,
        &[
            (&me, 10, true),
            ("zed@evil.test", 5, true),
            ("hank@a.test", 30, false),
        ],
    )
    .await;
    sqlx::query(
        "UPDATE chat_communities SET federation_policy = \
         '{\"mode\": \"blocklist\", \"domains\": [\"evil.test\"]}' WHERE id = 'c-shut'",
    )
    .execute(&a.pool)
    .await
    .unwrap();
    // Nobody else: the community goes.
    seed_community(&a, "c-alone", &me, &[(&me, 10, true)]).await;
    // Owned by someone else: untouched, the actor only leaves.
    seed_community(
        &a,
        "c-other",
        "gina@a.test",
        &[("gina@a.test", 5, true), (&me, 15, false)],
    )
    .await;

    let (s, ..) = a
        .raw(
            "DELETE",
            &format!("{BASE}/account"),
            Some(&old.hsat),
            &[SENSITIVE],
            Vec::new(),
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(
        owner_of(&a, "c-admin").await.as_deref(),
        Some("dave@a.test")
    );
    assert_eq!(owner_of(&a, "c-shut").await.as_deref(), Some("hank@a.test"));
    assert_eq!(
        owner_of(&a, "c-member").await.as_deref(),
        Some("frank@b.test")
    );
    assert_eq!(owner_of(&a, "c-alone").await, None);
    assert_eq!(
        owner_of(&a, "c-other").await.as_deref(),
        Some("gina@a.test")
    );
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM chat_members WHERE fid = $1")
        .bind(&me)
        .fetch_one(&a.pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn the_host_asks_the_foreign_home_server_for_the_redirect_of_from() {
    // The old actor lives on a.test, the community and the new actor on b.test.
    let mesh = Arc::new(Mesh::default());
    let Some(a) = Node::with_header_sensitive("a.test", &mesh, &[]).await else {
        return;
    };
    let b = Node::with_header_sensitive("b.test", &mesh, &[])
        .await
        .unwrap();
    let old = a.actor("alice").await;
    let new = b.actor("alice2").await;
    let other = b.actor("mallory").await;
    // b.test has seen the old actor, and its provider serves its approvals.
    approve(&a, &old).await;
    fsat(&b, &old).await;
    seed_community(
        &b,
        "c1",
        "boss@b.test",
        &[("boss@b.test", 1, true), (&old.fid.to_string(), 2, false)],
    )
    .await;
    let signed = statement(&old, &new, now_ms());
    let take = |caller: &Actor| {
        let b = &b;
        let body = json!({ "from": old.fid, "statement": signed });
        let hsat = caller.hsat.clone();
        async move {
            b.call(
                "POST",
                &format!("{CHAT}/migration/memberships"),
                Some(&hsat),
                Some(body),
            )
            .await
        }
    };
    // a.test knows of no redirect: refused.
    assert_eq!(take(&new).await.0, StatusCode::FORBIDDEN);
    // a.test redirects to the new actor, but only mallory asks.
    let token = fsat(&a, &new).await;
    redirect(&a, &old, &new, &token).await;
    assert_eq!(take(&other).await.0, StatusCode::FORBIDDEN);
    // Unreachable home server: not a "no".
    mesh.set_down("a.test", true);
    assert_eq!(take(&new).await.0, StatusCode::SERVICE_UNAVAILABLE);
    mesh.set_down("a.test", false);
    let (s, body) = take(&new).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["communities"], json!(["c1"]));
}

#[tokio::test]
async fn the_307_location_of_a_foreign_target_comes_from_its_discovered_api() {
    let mesh = Arc::new(Mesh::default());
    let Some(a) = Node::with_header_sensitive("a.test", &mesh, &[]).await else {
        return;
    };
    let b = Node::with_header_sensitive("b.test", &mesh, &[])
        .await
        .unwrap();
    // b.test publishes its API elsewhere (§5.2).
    mesh.set_api_base("b.test", "https://api.example.net/p2/v1");
    let old = a.actor("alice").await;
    let new = b.actor("alice2").await;
    let token = fsat(&a, &new).await;
    redirect(&a, &old, &new, &token).await;
    let (s, headers, _) = a
        .raw(
            "GET",
            &format!("{BASE}/services/discover/{}/harmony-chat", old.fid),
            None,
            &[],
            Vec::new(),
        )
        .await;
    assert_eq!(s, StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        headers["location"].to_str().unwrap(),
        format!(
            "https://api.example.net/p2/v1/services/discover/{}/harmony-chat",
            new.fid
        )
    );
}

/// A fake Pocket ID that records `DELETE /api/users/{id}`; `status` is what it answers. Its
/// users are `admins`, all administrators; anybody else it is asked about is an ordinary user.
async fn fake_pocket(
    status: u16,
    admins: &'static [&'static str],
) -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
    use axum::{Json, Router, extract::Path, extract::State, routing::get};
    type Log = Arc<std::sync::Mutex<Vec<String>>>;
    let log: Log = Arc::default();
    let user = move |id: &str| json!({ "id": id, "username": id, "isAdmin": admins.contains(&id), "disabled": false });
    let app = Router::new()
        .route(
            "/api/users",
            // Deleted users are gone from the list; it answers slowly, so that two requests
            // that look at it at once both see the same.
            get(move |State(log): State<Log>| async move {
                let left: Vec<_> = {
                    let gone = log.lock().unwrap();
                    admins
                        .iter()
                        .filter(|id| !gone.iter().any(|g| g == *id))
                        .map(|id| user(id))
                        .collect()
                };
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                Json(json!({ "data": left }))
            }),
        )
        .route(
            "/api/users/{id}",
            get(move |Path(id): Path<String>| async move { Json(user(&id)) }).delete(
                move |State(log): State<Log>, Path(id): Path<String>| async move {
                    log.lock().unwrap().push(id);
                    StatusCode::from_u16(status).unwrap()
                },
            ),
        )
        .with_state(log.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, log)
}

#[tokio::test]
async fn two_last_administrators_cannot_delete_their_accounts_at_the_same_moment() {
    let (url, log) = fake_pocket(204, &["carol-id", "dave-id"]).await;
    let Some((a, _b)) = pair(&[
        ("HARMONY_POCKET_ID_URL", &url),
        ("HARMONY_POCKET_ID_PUBLIC_URL", "https://idp.test"),
        ("HARMONY_POCKET_ID_API_KEY", "key"),
    ])
    .await
    else {
        return;
    };
    let carol = a.actor("carol").await;
    let dave = a.actor("dave").await;
    scim_row(&a, "carol").await;
    scim_row(&a, "dave").await;
    let (one, two) = tokio::join!(delete_account(&a, &carol), delete_account(&a, &dave));
    let mut statuses = [one, two];
    statuses.sort_unstable();
    assert_eq!(statuses, [StatusCode::NO_CONTENT, StatusCode::CONFLICT]);
    assert_eq!(log.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn the_last_administrator_cannot_delete_their_account() {
    let (url, log) = fake_pocket(204, &["alice-id"]).await;
    let Some((a, _b)) = pair(&[
        ("HARMONY_POCKET_ID_URL", &url),
        ("HARMONY_POCKET_ID_PUBLIC_URL", "https://idp.test"),
        ("HARMONY_POCKET_ID_API_KEY", "key"),
    ])
    .await
    else {
        return;
    };
    let old = a.actor("alice").await;
    scim_row(&a, "alice").await;
    let (s, ..) = a
        .raw(
            "DELETE",
            &format!("{BASE}/account"),
            Some(&old.hsat),
            &[SENSITIVE],
            Vec::new(),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert!(log.lock().unwrap().is_empty());
}

#[tokio::test]
async fn deleting_an_account_deletes_the_pocket_id_user_too() {
    let (url, log) = fake_pocket(204, &[]).await;
    let Some((a, _b)) = pair(&[
        ("HARMONY_POCKET_ID_URL", &url),
        ("HARMONY_POCKET_ID_PUBLIC_URL", "https://idp.test"),
        ("HARMONY_POCKET_ID_API_KEY", "key"),
    ])
    .await
    else {
        return;
    };
    let old = a.actor("alice").await;
    scim_row(&a, "alice").await;
    harmony_server::repo::sessions::SessionRepo::new(a.pool.clone())
        .create_pending_session(
            &harmony_server::repo::sessions::NewSession {
                actor_fid: &old.fid.to_string(),
                // Somebody who held this name before: their Pocket ID user is not ours.
                iss: "https://idp.test",
                sub: "previous-holder",
                sid: None,
                scopes: "",
                client_hint: None,
            },
            &harmony_server::repo::sessions::NewCode {
                code_hash: b"x",
                redirect_uri: "http://127.0.0.1/cb",
                code_challenge: "x",
                ttl_secs: 60,
            },
        )
        .await
        .unwrap();
    let (s, ..) = a
        .raw(
            "DELETE",
            &format!("{BASE}/account"),
            Some(&old.hsat),
            &[SENSITIVE],
            Vec::new(),
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    // Only the account's own external ID: the subject of an old session under this name may
    // be somebody else's.
    assert_eq!(*log.lock().unwrap(), vec!["alice-id".to_owned()]);
}

/// The SCIM account of `localpart`, whose Pocket ID user ID is `<localpart>-id`.
async fn scim_row(host: &Node, localpart: &str) {
    sqlx::query(
        "INSERT INTO actors (id, external_id, user_name, localpart) VALUES ($1, $2, $3, $3)",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(format!("{localpart}-id"))
    .bind(localpart)
    .execute(&host.pool)
    .await
    .unwrap();
}

async fn delete_account(host: &Node, actor: &Actor) -> StatusCode {
    host.raw(
        "DELETE",
        &format!("{BASE}/account"),
        Some(&actor.hsat),
        &[SENSITIVE],
        Vec::new(),
    )
    .await
    .0
}

#[tokio::test]
async fn a_pocket_id_that_is_down_keeps_the_account_and_one_that_forgot_the_user_does_not_matter() {
    let (url, log) = fake_pocket(503, &[]).await;
    let Some((a, _b)) = pair(&[
        ("HARMONY_POCKET_ID_URL", &url),
        ("HARMONY_POCKET_ID_PUBLIC_URL", "https://idp.test"),
        ("HARMONY_POCKET_ID_API_KEY", "key"),
    ])
    .await
    else {
        return;
    };
    let old = a.actor("alice").await;
    scim_row(&a, "alice").await;
    seed(&a, &old, &["stay"]).await;
    assert_eq!(
        delete_account(&a, &old).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(log.lock().unwrap().len(), 1);
    // Nothing was erased, the session still works.
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM migration_messages WHERE owner_fid = $1")
        .bind(old.fid.to_string())
        .fetch_one(&a.pool)
        .await
        .unwrap();
    assert_eq!(n, 1);
    // A Pocket ID that does not know the user (404) is fine.
    let (url, log) = fake_pocket(404, &[]).await;
    let Some((c, _d)) = pair(&[
        ("HARMONY_POCKET_ID_URL", &url),
        ("HARMONY_POCKET_ID_PUBLIC_URL", "https://idp.test"),
        ("HARMONY_POCKET_ID_API_KEY", "key"),
    ])
    .await
    else {
        return;
    };
    let gone = c.actor("bob").await;
    scim_row(&c, "bob").await;
    let (s, ..) = c
        .raw(
            "DELETE",
            &format!("{BASE}/account"),
            Some(&gone.hsat),
            &[SENSITIVE],
            Vec::new(),
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(*log.lock().unwrap(), vec!["bob-id".to_owned()]);
}

/// The head of an authenticated upload.
fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

#[tokio::test]
async fn large_uploads_are_refused_before_the_body_is_read() {
    let Some((a, _)) = pair(&[]).await else {
        return;
    };
    for path in [
        format!("{BASE}/import"),
        format!("{BASE}/resign/someone@b.test"),
        "/.p2/core/resource".to_owned(),
    ] {
        let mut request = open_request::open(&a.router, "POST", &path, &[]).await;
        assert_eq!(request.status().await, 401, "{path}");
    }
    let alice = a.actor("alice").await;
    let auth = bearer(&alice.hsat);
    let mut request = open_request::open(
        &a.router,
        "POST",
        &format!("{BASE}/import"),
        &[("authorization", &auth), ("content-encoding", "zstd")],
    )
    .await;
    assert_eq!(
        request.status().await,
        415,
        "an archive is compressed already"
    );
}

#[tokio::test]
async fn each_upload_route_stops_at_its_own_limit() {
    let Some((a, _)) = pair(&[
        ("HARMONY_RAWR_MAX_BYTES", "1000"),
        ("HARMONY_MIGRATION_IMPORT_MAX_BYTES", "3000"),
        ("HARMONY_MIGRATION_RESIGN_BODY_LIMIT", "2000"),
    ])
    .await
    else {
        return;
    };
    let alice = a.actor("alice").await;
    let auth = bearer(&alice.hsat);
    for (path, limit) in [
        ("/.p2/core/resource".to_owned(), 1000),
        (format!("{BASE}/import"), 3000),
        (format!("{BASE}/resign/someone@b.test"), 2000),
    ] {
        let mut request =
            open_request::open(&a.router, "POST", &path, &[("authorization", &auth)]).await;
        request.chunk(&vec![0; limit + 1]).await;
        assert_eq!(request.status().await, 413, "{path}");
    }
    // The limit counts what a compressed body unpacks to.
    let small = zstd::encode_all(&vec![0u8; 100_000][..], 3).unwrap();
    let mut request = open_request::open(
        &a.router,
        "POST",
        "/.p2/core/resource",
        &[("authorization", &auth), ("content-encoding", "zstd")],
    )
    .await;
    request.chunk(&small).await;
    assert_eq!(request.status().await, 413);
}

#[tokio::test]
async fn an_actor_runs_one_import_at_a_time() {
    let Some((a, _)) = pair(&[]).await else {
        return;
    };
    let alice = a.actor("alice").await;
    let auth = bearer(&alice.hsat);
    let path = format!("{BASE}/import");
    let headers = [("authorization", auth.as_str())];
    let mut first = open_request::open(&a.router, "POST", &path, &headers).await;
    first.chunk(&[0; 10]).await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let mut second = open_request::open(&a.router, "POST", &path, &headers).await;
    assert_eq!(second.status().await, 429);
    // A dropped upload frees the place.
    drop(first);
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let mut third = open_request::open(&a.router, "POST", &path, &headers).await;
    third.chunk(&[0; 10]).await;
    third.chunk(&[]).await;
    assert_eq!(third.status().await, 422, "not an archive, but it was read");
}

// ----- Moving communities along (harmony-chat §8.4) -----

fn now_ms() -> u64 {
    now_secs() * 1000
}

/// `actor`'s device publishes its approval root at its own server.
async fn approve(home: &Node, actor: &Actor) {
    let root = ApprovalStatement::sign(
        &actor.key,
        &actor.fid.to_string(),
        ApprovalKind::Root,
        Some(actor.session_id.as_str()),
        &actor.key.verifying_key(),
        "first_device",
        now_ms(),
    )
    .unwrap();
    let (s, body) = home
        .call(
            "POST",
            &format!("{CHAT}/me/approvals"),
            Some(&actor.hsat),
            Some(json!({ "statements": [root] })),
        )
        .await;
    assert!(s.is_success(), "{s} {body}");
}

/// The statement of `old`'s device that it moves to `new`.
fn statement(old: &Actor, new: &Actor, at: u64) -> Value {
    signed_by(old, &old.key, &new.fid, at)
}

fn signed_by(old: &Actor, key: &SigningKey, to: &Fid, at: u64) -> Value {
    serde_json::to_value(
        MoveStatement::sign(
            key,
            &old.fid,
            to,
            &old.session_id,
            &old.cert.serial().to_decimal(),
            at,
        )
        .unwrap(),
    )
    .unwrap()
}

async fn take(host: &Node, token: &str, from: &Fid, statement: Value) -> (StatusCode, Value) {
    host.call(
        "POST",
        &format!("{CHAT}/migration/memberships"),
        Some(token),
        Some(json!({ "from": from, "statement": statement })),
    )
    .await
}

fn refused(answer: &(StatusCode, Value)) {
    assert_eq!(answer.0, StatusCode::FORBIDDEN, "{}", answer.1);
    assert_eq!(answer.1["error"]["code"], "MOVE_NOT_PROVEN", "{}", answer.1);
}

/// The old actor on a.test, the new one on b.test, the move confirmed, and on b.test the
/// community `c1` where the old actor is an admin beside its owner.
struct Moved {
    a: Node,
    b: Node,
    mesh: Arc<Mesh>,
    old: Actor,
    new: Actor,
    old_fid: String,
    new_fid: String,
}

async fn moved() -> Option<Moved> {
    let mesh = Arc::new(Mesh::default());
    let a = Node::with_header_sensitive("a.test", &mesh, &[]).await?;
    let b = Node::with_header_sensitive("b.test", &mesh, &[]).await?;
    let old = a.actor("alice").await;
    let new = b.actor("alice2").await;
    approve(&a, &old).await;
    fsat(&b, &old).await;
    let (old_fid, new_fid) = (old.fid.to_string(), new.fid.to_string());
    seed_community(
        &b,
        "c1",
        "boss@b.test",
        &[("boss@b.test", 1, true), (&old_fid, 2, true)],
    )
    .await;
    let token = fsat(&a, &new).await;
    redirect(&a, &old, &new, &token).await;
    Some(Moved {
        a,
        b,
        mesh,
        old,
        new,
        old_fid,
        new_fid,
    })
}

async fn roles_of(host: &Node, fid: &str) -> Vec<String> {
    sqlx::query_scalar("SELECT role_id FROM chat_member_roles WHERE fid = $1 ORDER BY role_id")
        .bind(fid)
        .fetch_all(&host.pool)
        .await
        .unwrap()
}

async fn member(host: &Node, fid: &str) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM chat_members WHERE fid = $1)")
        .bind(fid)
        .fetch_one(&host.pool)
        .await
        .unwrap()
}

async fn sql(host: &Node, query: &str, fid: &str) {
    sqlx::query(query)
        .bind(fid)
        .execute(&host.pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_move_without_the_old_devices_statement_gives_nothing() {
    let Some(w) = moved().await else {
        return;
    };
    let token = w.new.hsat.clone();
    let from = &w.old.fid;
    let good = statement(&w.old, &w.new, now_ms());
    // None: the home server's redirect alone is not enough.
    let answer = take(&w.b, &token, from, Value::Null).await;
    refused(&answer);
    // Signed by a key that is not the device's.
    let stranger = w.b.actor("stranger").await;
    let forged = signed_by(&w.old, &stranger.key, &w.new.fid, now_ms());
    refused(&take(&w.b, &token, from, forged).await);
    // For another target.
    let other = signed_by(&w.old, &w.old.key, &stranger.fid, now_ms());
    refused(&take(&w.b, &token, from, other.clone()).await);
    // ... also with the target's name changed to fit.
    let mut changed = other;
    changed["to"] = json!(w.new_fid);
    refused(&take(&w.b, &token, from, changed).await);
    // A changed time, an old one and one from the future.
    let mut changed = good.clone();
    changed["issued_at"] = json!(now_ms() - 1000);
    refused(&take(&w.b, &token, from, changed).await);
    for at in [now_ms() - 31 * 86_400_000, now_ms() + 3_600_000] {
        refused(&take(&w.b, &token, from, statement(&w.old, &w.new, at)).await);
    }
    // The statement of another account, replayed for this one.
    let bob = w.a.actor("bob").await;
    approve(&w.a, &bob).await;
    refused(&take(&w.b, &token, from, statement(&bob, &w.new, now_ms())).await);
    // Somebody else of the target's server, or nobody, with the real statement.
    let (s, _) = take(&w.b, &stranger.hsat, from, good.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = take(&w.b, "no-token", from, good.clone()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(member(&w.b, &w.old_fid).await && !member(&w.b, &w.new_fid).await);
    // The real one.
    let (s, body) = take(&w.b, &token, from, good).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["communities"], json!(["c1"]));
}

#[tokio::test]
async fn a_session_the_old_home_server_made_itself_cannot_sign_a_move() {
    let Some(w) = moved().await else {
        return;
    };
    // The server gives its user another session with a certificate and a key of its own.
    let made = w.a.actor("alice").await;
    assert_eq!(made.fid, w.old.fid);
    assert_ne!(made.session_id, w.old.session_id);
    fsat(&w.b, &made).await;
    let forged = statement(&made, &w.new, now_ms());
    refused(&take(&w.b, &w.new.hsat, &w.old.fid, forged).await);
    assert!(!member(&w.b, &w.new_fid).await);
    // The home server cannot answer for approvals: not a yes.
    w.mesh.set_down("a.test", true);
    let (s, _) = take(
        &w.b,
        &w.new.hsat,
        &w.old.fid,
        statement(&w.old, &w.new, now_ms()),
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn a_move_gives_the_old_accounts_roles_and_nothing_else() {
    let Some(w) = moved().await else {
        return;
    };
    // c2: the new account is a member already, without the old one's role. c3: a plain member.
    seed_community(
        &w.b,
        "c2",
        "boss@b.test",
        &[
            ("boss@b.test", 1, true),
            (&w.old_fid, 2, true),
            (&w.new_fid, 3, false),
        ],
    )
    .await;
    seed_community(
        &w.b,
        "c3",
        "boss@b.test",
        &[("boss@b.test", 1, true), (&w.old_fid, 2, false)],
    )
    .await;
    sql(&w.b, "INSERT INTO chat_member_timeouts (community_id, fid, until, set_by) VALUES ('c3', $1, 9999999999999, 'boss@b.test')", &w.old_fid).await;
    let good = statement(&w.old, &w.new, now_ms());
    // What the request claims besides is not read.
    let (s, body) =
        w.b.call(
            "POST",
            &format!("{CHAT}/migration/memberships"),
            Some(&w.new.hsat),
            Some(
                json!({ "from": w.old_fid, "statement": good, "roles": ["c3-admin"],
                "communities": ["c2"], "owner": true }),
            ),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["communities"], json!(["c1", "c3"]));
    assert_eq!(roles_of(&w.b, &w.new_fid).await, ["c1-admin"]);
    let timed: i64 = sqlx::query_scalar("SELECT count(*) FROM chat_member_timeouts WHERE fid = $1")
        .bind(&w.new_fid)
        .fetch_one(&w.b.pool)
        .await
        .unwrap();
    assert_eq!(timed, 1, "the timeout follows");
    let owner: String = sqlx::query_scalar("SELECT owner FROM chat_communities WHERE id = 'c1'")
        .fetch_one(&w.b.pool)
        .await
        .unwrap();
    assert_eq!(owner, "boss@b.test");
    // Again, and after what the old account had was given back to it and taken away.
    assert_eq!(
        take(&w.b, &w.new.hsat, &w.old.fid, good.clone()).await.1["communities"],
        json!([])
    );
    sql(
        &w.b,
        "DELETE FROM chat_member_roles WHERE fid = $1",
        &w.new_fid,
    )
    .await;
    assert_eq!(
        take(&w.b, &w.new.hsat, &w.old.fid, good).await.1["communities"],
        json!([])
    );
    assert_eq!(roles_of(&w.b, &w.new_fid).await, Vec::<String>::new());
}

#[tokio::test]
async fn what_is_taken_from_the_old_account_while_it_moves_stays_taken() {
    let Some(w) = moved().await else {
        return;
    };
    seed_community(
        &w.b,
        "c2",
        "boss@b.test",
        &[("boss@b.test", 1, true), (&w.old_fid, 2, false)],
    )
    .await;
    // A role of c1 and the membership of c2 are being removed, not yet committed.
    let mut tx = w.b.pool.begin().await.unwrap();
    for query in [
        "DELETE FROM chat_member_roles WHERE community_id = 'c1' AND fid = $1",
        "DELETE FROM chat_members WHERE community_id = 'c2' AND fid = $1",
    ] {
        sqlx::query(query)
            .bind(&w.old_fid)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    let later = async {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        tx.commit().await.unwrap();
    };
    let signed = statement(&w.old, &w.new, now_ms());
    let (answer, ()) = tokio::join!(take(&w.b, &w.new.hsat, &w.old.fid, signed), later);
    assert_eq!(answer.0, StatusCode::OK, "{}", answer.1);
    assert_eq!(answer.1["communities"], json!(["c1"]));
    assert_eq!(roles_of(&w.b, &w.new_fid).await, Vec::<String>::new());
}

#[tokio::test]
async fn a_community_that_shuts_the_new_server_out_keeps_the_old_membership() {
    let Some(w) = moved().await else {
        return;
    };
    // c1 is on b.test, where the new actor lives: on a.test a community that admits nobody else.
    seed_community(
        &w.a,
        "c9",
        "boss@a.test",
        &[("boss@a.test", 1, true), (&w.old_fid, 2, true)],
    )
    .await;
    sql(
        &w.a,
        "UPDATE chat_communities SET federation_policy = $1::jsonb WHERE id = 'c9'",
        r#"{"mode":"allowlist","servers":[]}"#,
    )
    .await;
    let token = fsat(&w.a, &w.new).await;
    let (s, body) = take(
        &w.a,
        &token,
        &w.old.fid,
        statement(&w.old, &w.new, now_ms()),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["communities"], json!([]));
    assert_eq!(body["refused"], json!(["c9"]));
    assert!(member(&w.a, &w.old_fid).await && !member(&w.a, &w.new_fid).await);
}

#[tokio::test]
async fn only_the_target_of_a_confirmed_move_is_told_where_the_old_actor_is() {
    let Some((a, b)) = pair(&[]).await else {
        return;
    };
    let old = a.actor("alice").await;
    let new = b.actor("alice2").await;
    let other = b.actor("mallory").await;
    let nosy = a.actor("eve").await;
    let token = fsat(&a, &new).await;
    let outsider = fsat(&a, &other).await;
    let old_fid = old.fid.to_string();
    seed_community(
        &a,
        "c1",
        "boss@a.test",
        &[("boss@a.test", 1, true), (&old_fid, 2, false)],
    )
    .await;
    let id = "01JGABCDEFGHJKMNPQRSTVWXYZ";
    for (host, position) in [("b.test", 0), ("a.test", 1)] {
        let id = if host == "a.test" { "c1" } else { id };
        sqlx::query("INSERT INTO chat_spaces (fid, key, host, kind, id, position) VALUES ($1, $2, $3, 'community', $4, $5)")
            .bind(&old_fid)
            .bind(format!("{host}/{id}"))
            .bind(host)
            .bind(id)
            .bind(position)
            .execute(&a.pool)
            .await
            .unwrap();
    }
    let ask = |who: &str, from: &str| {
        let a = &a;
        let path = format!("{CHAT}/migration/spaces?from={from}");
        let who = who.to_owned();
        async move { a.call("GET", &path, Some(&who), None).await }
    };
    // Before: not even the target.
    let before = ask(&token, &old_fid).await;
    assert_eq!(before.0, StatusCode::FORBIDDEN, "{}", before.1);
    assert_eq!(ask(&token, "nobody@a.test").await, before);
    redirect(&a, &old, &new, &token).await;
    let (s, body) = ask(&token, &old_fid).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(
        body["items"],
        json!([{ "host": "a.test", "id": "c1" }, { "host": "b.test", "id": id }])
    );
    assert_eq!(body["statement"], Value::Null, "this redirect has none");
    // Others get exactly what they would get for an account that does not exist.
    for who in [&outsider, &nosy.hsat, &old.hsat] {
        assert_eq!(ask(who, &old_fid).await, before);
        assert_eq!(ask(who, "nobody@a.test").await, before);
    }
    assert_eq!(ask(&token, "alice@b.test").await.0, StatusCode::BAD_REQUEST);
    // The statement goes with the redirect to its target.
    approve(&a, &old).await;
    let signed = statement(&old, &new, now_ms());
    let (s, start) = post_json(&a, "/redirect", &old.hsat, json!({ "target": new.fid })).await;
    assert_eq!(s, StatusCode::OK, "{start}");
    let challenge = start["challenge"].as_str().unwrap();
    let done = |statement: Value| {
        json!({ "target": new.fid, "challenge": challenge,
            "trials": trials(&old, challenge, "a.test"), "statement": statement })
    };
    let wrong = signed_by(&old, &old.key, &other.fid, now_ms());
    let (s, _) = a
        .call(
            "PUT",
            &format!("{BASE}/redirect"),
            Some(&old.hsat),
            Some(done(wrong)),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, body) = a
        .call(
            "PUT",
            &format!("{BASE}/redirect"),
            Some(&old.hsat),
            Some(done(signed.clone())),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(ask(&token, &old_fid).await.1["statement"], signed);
    // Removed: nothing is told any more.
    let (s, _) = a
        .call("DELETE", &format!("{BASE}/redirect"), Some(&old.hsat), None)
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(ask(&token, &old_fid).await, before);
}

async fn count(host: &Node, query: &str, fid: &str) -> i64 {
    sqlx::query_scalar(query)
        .bind(fid)
        .fetch_one(&host.pool)
        .await
        .unwrap()
}

async fn taken(w: &Moved) -> (StatusCode, Value) {
    let signed = statement(&w.old, &w.new, now_ms());
    take(&w.b, &w.new.hsat, &w.old.fid, signed).await
}

#[tokio::test]
async fn a_move_that_leaves_a_membership_behind_leaves_its_timeout() {
    let Some(w) = moved().await else {
        return;
    };
    // c2: the new account is a member already, so the old one stays.
    seed_community(
        &w.b,
        "c2",
        "boss@b.test",
        &[
            ("boss@b.test", 1, true),
            (&w.old_fid, 2, false),
            (&w.new_fid, 3, false),
        ],
    )
    .await;
    for id in ["c1", "c2"] {
        sql(&w.b, &format!("INSERT INTO chat_member_timeouts (community_id, fid, until, set_by) VALUES ('{id}', $1, 9999999999999, 'boss@b.test')"), &w.old_fid).await;
    }
    let (s, body) = taken(&w).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    // The new account gets them; the old one, which may come back, keeps them.
    for id in ["c1", "c2"] {
        let of = format!(
            "SELECT count(*) FROM chat_member_timeouts WHERE fid = $1 AND community_id = '{id}'"
        );
        assert_eq!(count(&w.b, &of, &w.old_fid).await, 1, "{id}");
        assert_eq!(count(&w.b, &of, &w.new_fid).await, 1, "{id}");
    }
    // Lifted where the membership moved: asking again does not bring it back.
    sql(
        &w.b,
        "DELETE FROM chat_member_timeouts WHERE community_id = 'c1' AND fid = $1",
        &w.new_fid,
    )
    .await;
    assert_eq!(taken(&w).await.0, StatusCode::OK);
    let of = "SELECT count(*) FROM chat_member_timeouts WHERE fid = $1 AND community_id = 'c1'";
    assert_eq!(count(&w.b, of, &w.new_fid).await, 0);
}

#[tokio::test]
async fn what_restricts_the_member_personally_moves_along() {
    let Some(w) = moved().await else {
        return;
    };
    let overwrites = json!([
        { "type": "member", "id": w.old_fid, "allow": "0", "deny": "2048" },
        // Left over from an earlier membership of the new account.
        { "type": "member", "id": w.new_fid, "allow": "4096", "deny": "1024" },
    ]);
    sqlx::query("INSERT INTO chat_channels (id, community_id, type, name, overwrites, created_at) VALUES ('ch1', 'c1', 'text', 'x', $1, 1)")
        .bind(&overwrites)
        .execute(&w.b.pool)
        .await
        .unwrap();
    sql(&w.b, "INSERT INTO voice_member_states (community_id, fid, server_mute, server_deaf) VALUES ('c1', $1, true, false)", &w.old_fid).await;
    let (s, body) = taken(&w).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let now: Value = sqlx::query_scalar("SELECT overwrites FROM chat_channels WHERE id = 'ch1'")
        .fetch_one(&w.b.pool)
        .await
        .unwrap();
    assert_eq!(
        now,
        json!([{ "type": "member", "id": w.new_fid, "allow": "0", "deny": "3072" }])
    );
    let muted = "SELECT count(*) FROM voice_member_states WHERE fid = $1 AND server_mute";
    assert_eq!(count(&w.b, muted, &w.new_fid).await, 1);
    assert_eq!(count(&w.b, muted, &w.old_fid).await, 0);
}

/// Holds `c1` as a join, a ban or a removal does, runs `queries` with `fid` and commits after
/// a moment, while `during` runs.
async fn while_held<T>(
    host: &Node,
    queries: &[&str],
    fid: &str,
    during: impl Future<Output = T>,
) -> T {
    let mut tx = host.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM chat_communities WHERE id = 'c1' FOR NO KEY UPDATE")
        .execute(&mut *tx)
        .await
        .unwrap();
    for query in queries {
        sqlx::query(query)
            .bind(fid)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    let later = async {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        tx.commit().await.unwrap();
    };
    tokio::join!(during, later).0
}

#[tokio::test]
async fn a_ban_or_a_join_of_the_new_account_during_a_move_holds() {
    let Some(w) = moved().await else {
        return;
    };
    let ban = "INSERT INTO chat_bans (community_id, fid, banned_by, created_at) VALUES ('c1', $1, 'boss@b.test', 1)";
    let (s, body) = while_held(&w.b, &[ban], &w.new_fid, taken(&w)).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["communities"], json!([]));
    assert!(!member(&w.b, &w.new_fid).await);

    sql(&w.b, "DELETE FROM chat_bans WHERE fid = $1", &w.new_fid).await;
    let join = "INSERT INTO chat_members (community_id, fid, joined_at) VALUES ('c1', $1, 5)";
    let (s, body) = while_held(&w.b, &[join], &w.new_fid, taken(&w)).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["communities"], json!([]));
    assert!(member(&w.b, &w.old_fid).await);
}

#[tokio::test]
async fn a_move_is_written_to_the_audit_log() {
    let Some(w) = moved().await else {
        return;
    };
    sql(
        &w.b,
        "UPDATE chat_communities SET owner = $1 WHERE id = 'c1'",
        &w.old_fid,
    )
    .await;
    let (s, body) = taken(&w).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let (actor, target, changes): (String, String, Value) = sqlx::query_as(
        "SELECT actor, target_id, changes FROM chat_audit_log \
         WHERE community_id = 'c1' AND action = 'member.move'",
    )
    .fetch_one(&w.b.pool)
    .await
    .unwrap();
    assert_eq!((actor, target), (w.new_fid.clone(), w.old_fid.clone()));
    let pair = json!({ "old": w.old_fid, "new": w.new_fid });
    assert_eq!(changes, json!({ "fid": pair, "owner": pair }));
}

#[tokio::test]
async fn removing_a_member_or_a_role_waits_for_the_community() {
    let Some(w) = moved().await else {
        return;
    };
    let boss = w.b.actor("boss").await;
    let kick = format!("{CHAT}/communities/c1/members/{}", w.old_fid);
    let role = format!("{CHAT}/roles/c1-admin");
    for path in [kick, role] {
        let mut tx = w.b.pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM chat_communities WHERE id = 'c1' FOR NO KEY UPDATE")
            .execute(&mut *tx)
            .await
            .unwrap();
        let mut request = std::pin::pin!(w.b.call("DELETE", &path, Some(&boss.hsat), None));
        let early =
            tokio::time::timeout(std::time::Duration::from_millis(800), request.as_mut()).await;
        assert!(early.is_err(), "{path} did not wait: {early:?}");
        tx.commit().await.unwrap();
        let (s, body) = request.await;
        assert_eq!(s, StatusCode::NO_CONTENT, "{path}: {body}");
    }
}

#[tokio::test]
async fn a_kick_or_timeout_that_comes_after_the_move_says_it_hit_nobody() {
    let Some(w) = moved().await else {
        return;
    };
    let boss = w.b.actor("boss").await;
    let gone = "DELETE FROM chat_members WHERE community_id = 'c1' AND fid = $1";
    let member_path = format!("{CHAT}/communities/c1/members/{}", w.old_fid);
    let timeout = format!("{member_path}/timeout");
    for (method, path, body) in [
        (
            "PUT",
            &timeout,
            Some(json!({ "until": now_ms() + 3_600_000 })),
        ),
        ("DELETE", &member_path, None),
    ] {
        sql(&w.b, "INSERT INTO chat_members (community_id, fid, joined_at) VALUES ('c1', $1, 2) ON CONFLICT DO NOTHING", &w.old_fid).await;
        let request = w.b.call(method, path, Some(&boss.hsat), body);
        let (s, answer) = while_held(&w.b, &[gone], &w.old_fid, request).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{method} {path}: {answer}");
    }
}

#[tokio::test]
async fn a_second_move_of_a_membership_takes_its_timeout_along() {
    let Some(w) = moved().await else {
        return;
    };
    let (s, body) = taken(&w).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    // The new account leaves; the old one is let in again and timed out.
    let gone = "DELETE FROM chat_members WHERE community_id = 'c1' AND fid = $1";
    sql(&w.b, gone, &w.new_fid).await;
    sql(
        &w.b,
        "INSERT INTO chat_members (community_id, fid, joined_at) VALUES ('c1', $1, 2)",
        &w.old_fid,
    )
    .await;
    sql(&w.b, "INSERT INTO chat_member_timeouts (community_id, fid, until, set_by, reason) VALUES ('c1', $1, 99999999999999, 'boss@b.test', '')", &w.old_fid).await;
    let (s, body) = taken(&w).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["communities"], json!(["c1"]));
    let followed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat_member_timeouts WHERE fid = $1")
            .bind(&w.new_fid)
            .fetch_one(&w.b.pool)
            .await
            .unwrap();
    assert_eq!(followed, 1);
}

/// What holds today, not what is wanted: the old home server can reset its user to a root of its
/// own, and a host that has pinned none takes a move signed under it (spec §8.4).
#[tokio::test]
async fn today_a_new_root_from_the_old_server_is_taken() {
    let Some(w) = moved().await else {
        return;
    };
    let made = w.a.actor("alice").await;
    let root = ApprovalStatement::sign(
        &made.key,
        &w.old_fid,
        ApprovalKind::Root,
        Some(made.session_id.as_str()),
        &made.key.verifying_key(),
        "first_device",
        now_ms() + 1,
    )
    .unwrap();
    sqlx::query(
        "INSERT INTO chat_device_approvals (fid, kind, session_id, statement, signature_hash, \
         issued_at, created_at) VALUES ($1, 'root', $2, $3, '\\x01', $4, $4)",
    )
    .bind(&w.old_fid)
    .bind(made.session_id.as_str())
    .bind(serde_json::to_string(&root).unwrap())
    .bind(i64::try_from(now_ms()).unwrap())
    .execute(&w.a.pool)
    .await
    .unwrap();
    let signed = statement(&made, &w.new, now_ms());
    let (s, body) = take(&w.b, &w.new.hsat, &w.old.fid, signed).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["communities"], json!(["c1"]));
}

#[tokio::test]
async fn an_allow_the_new_account_left_behind_does_not_add_to_what_moves() {
    let Some(w) = moved().await else {
        return;
    };
    let overwrites =
        json!([{ "type": "member", "id": w.new_fid, "allow": "1024", "deny": "2048" }]);
    sqlx::query("INSERT INTO chat_channels (id, community_id, type, name, overwrites, created_at) VALUES ('ch1', 'c1', 'text', 'x', $1, 1)")
        .bind(&overwrites)
        .execute(&w.b.pool)
        .await
        .unwrap();
    let (s, body) = taken(&w).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let now: Value = sqlx::query_scalar("SELECT overwrites FROM chat_channels WHERE id = 'ch1'")
        .fetch_one(&w.b.pool)
        .await
        .unwrap();
    assert_eq!(
        now,
        json!([{ "type": "member", "id": w.new_fid, "allow": "0", "deny": "2048" }])
    );
}

#[tokio::test]
async fn deleting_a_community_takes_the_community_before_its_channels() {
    let Some(w) = moved().await else {
        return;
    };
    let boss = w.b.actor("boss").await;
    sqlx::query("INSERT INTO chat_channels (id, community_id, type, name, created_at) VALUES ('ch1', 'c1', 'text', 'x', 1)")
        .execute(&w.b.pool)
        .await
        .unwrap();
    let mut tx = w.b.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM chat_communities WHERE id = 'c1' FOR NO KEY UPDATE")
        .execute(&mut *tx)
        .await
        .unwrap();
    let path = format!("{CHAT}/communities/c1");
    let delete =
        w.b.raw("DELETE", &path, Some(&boss.hsat), &[SENSITIVE], Vec::new());
    let mut delete = std::pin::pin!(delete);
    let early = tokio::time::timeout(std::time::Duration::from_millis(800), delete.as_mut()).await;
    assert!(early.is_err(), "did not wait: {:?}", early.map(|r| r.0));
    // As a move does next: it must not find them taken.
    sqlx::query("SELECT id FROM chat_channels WHERE community_id = 'c1' FOR UPDATE NOWAIT")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(delete.await.0, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_move_and_its_audit_entry_are_one() {
    let Some(w) = moved().await else {
        return;
    };
    for query in [
        "CREATE FUNCTION no_audit() RETURNS trigger LANGUAGE plpgsql AS \
         'BEGIN RAISE EXCEPTION ''no''; END'",
        "CREATE TRIGGER no_audit BEFORE INSERT ON chat_audit_log EXECUTE FUNCTION no_audit()",
    ] {
        sqlx::query(query).execute(&w.b.pool).await.unwrap();
    }
    assert_eq!(taken(&w).await.0, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(member(&w.b, &w.old_fid).await && !member(&w.b, &w.new_fid).await);
}

#[tokio::test]
async fn a_move_is_carried_through_when_the_caller_hangs_up() {
    let Some(w) = moved().await else {
        return;
    };
    let mut tx = w.b.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM chat_communities WHERE id = 'c1' FOR NO KEY UPDATE")
        .execute(&mut *tx)
        .await
        .unwrap();
    let hung_up = tokio::time::timeout(std::time::Duration::from_millis(800), taken(&w)).await;
    assert!(hung_up.is_err(), "{hung_up:?}");
    tx.commit().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    assert!(member(&w.b, &w.new_fid).await);
}
