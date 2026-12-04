// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::doc_markdown,
    clippy::assert_is_empty
)]

mod chat_support;

use axum::http::StatusCode;
use chat_support::{World, code};
use harmony_server::chat::{CertLookup, b64u, perms};
use serde_json::json;

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n0000000000";

#[tokio::test]
async fn dms_group_dms_and_blocks() {
    let w = world!();
    let (alice, bob, carol, dave) = (w.user(), w.user(), w.user(), w.user());
    let (status, dm) = w
        .post(&alice, "/dms", json!({ "recipients": [bob.fid] }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{dm}");
    assert_eq!(dm["type"], "dm");
    assert_eq!(dm["recipients"].as_array().unwrap().len(), 2);
    assert!(w.group_lease(&alice).is_some());
    let (status, again) = w
        .post(&alice, "/dms", json!({ "recipients": [bob.fid] }))
        .await;
    assert_eq!((status, &again["id"]), (StatusCode::OK, &dm["id"]));
    let (_, again) = w
        .post(&bob, "/dms", json!({ "recipients": [alice.fid] }))
        .await;
    assert_eq!(
        again["id"], dm["id"],
        "the same DM is found from the other side"
    );
    let (_, list) = w.get(&bob, &format!("/dms?with={}", alice.fid)).await;
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    let (_, none) = w.get(&bob, &format!("/dms?with={}", carol.fid)).await;
    assert!(none["items"].as_array().unwrap().is_empty());
    let (status, _) = w.post(&alice, "/dms", json!({ "recipients": [] })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let many: Vec<String> = (0..10).map(|i| format!("x{i}@example.org")).collect();
    let (status, body) = w.post(&alice, "/dms", json!({ "recipients": many })).await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::BAD_REQUEST, "LIMIT_REACHED")
    );
    let remote = w.user_on("other.example");
    let (status, _) = w
        .post(&remote, "/dms", json!({ "recipients": [alice.fid] }))
        .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "DMs are created on the creator's own provider"
    );

    let (status, group) = w
        .post(
            &alice,
            "/dms",
            json!({ "recipients": [bob.fid, carol.fid], "name": "Trio" }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        (group["type"].as_str(), group["owner"].as_str()),
        (Some("group_dm"), Some(alice.fid.as_str()))
    );
    let gid = group["id"].as_str().unwrap();
    let (status, _) = w
        .patch(&bob, &format!("/dms/{gid}"), json!({ "name": "Mine" }))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = w
        .patch(&alice, &format!("/dms/{gid}"), json!({ "name": "Renamed" }))
        .await;
    assert_eq!(
        (status, body["name"].as_str()),
        (StatusCode::OK, Some("Renamed"))
    );
    let (status, body) = w
        .put(
            &bob,
            &format!("/dms/{gid}/recipients/{}", dave.fid),
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["recipients"].as_array().unwrap().len(), 4);
    let (status, _) = w.get(&dave, "/dms").await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = w
        .delete(&bob, &format!("/dms/{gid}/recipients/{}", carol.fid))
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "only the owner removes others"
    );
    let (status, _) = w
        .delete(&alice, &format!("/dms/{gid}/recipients/{}", carol.fid))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(!w.events.for_actor(&carol.fid, "dm.remove").is_empty());
    let (status, _) = w
        .delete(&bob, &format!("/dms/{gid}/recipients/{}", bob.fid))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = w
        .delete(
            &alice,
            &format!("/dms/{}/recipients/{}", dm["id"].as_str().unwrap(), bob.fid),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "a DM cannot be left");
    let (status, _) = w.get(&carol, &format!("/channels/{gid}/messages")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Blocks live on the provider; inbox items from blocked actors are dropped silently.
    let (status, _) = w
        .put(&bob, &format!("/me/blocks/{}", alice.fid), json!({}))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, blocks) = w.get(&bob, "/me/blocks").await;
    assert_eq!(blocks["items"][0]["fid"], alice.fid);
    let item = json!({ "kind": "dm", "host": "example.org", "channel_id": dm["id"] });
    let (status, _) = w
        .post(&alice, &format!("/inbox/{}", bob.fid), item.clone())
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (_, inbox) = w.get(&bob, "/inbox").await;
    assert!(inbox["items"].as_array().unwrap().is_empty());
    let (status, _) = w.delete(&bob, &format!("/me/blocks/{}", alice.fid)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = w
        .post(&alice, &format!("/inbox/{}", bob.fid), item.clone())
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (_, inbox) = w.get(&bob, "/inbox").await;
    let iid = inbox["items"][0]["id"].as_str().unwrap().to_owned();
    assert_eq!(inbox["items"][0]["from"], alice.fid);
    assert!(!w.events.for_actor(&bob.fid, "inbox.item").is_empty());
    let (status, _) = w.delete(&carol, &format!("/inbox/{iid}")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = w.delete(&bob, &format!("/inbox/{iid}")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = w.post(&alice, "/inbox/someone@other.example", item).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "not this provider's actor");
}

#[tokio::test]
async fn profile_spaces_and_images() {
    let w = world!();
    let alice = w.user();
    let (status, p) = w
        .call(None, "GET", &format!("/actors/{}/profile", alice.fid), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (p["display_name"].is_null(), p["bot"].as_bool()),
        (true, Some(false))
    );
    let (status, _) = w
        .call(None, "GET", "/actors/x@other.example/profile", None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, body) = w
        .raw(
            Some(&alice),
            "POST",
            "/images",
            Some("image/png"),
            PNG.to_vec(),
            &[],
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let image: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let iid = image["id"].as_str().unwrap();
    let (status, _, bytes) = w
        .raw(None, "GET", &format!("/images/{iid}"), None, vec![], &[])
        .await;
    assert_eq!((status, bytes), (StatusCode::OK, PNG.to_vec()));
    let (status, _, _) = w
        .raw(
            Some(&alice),
            "POST",
            "/images",
            Some("image/png"),
            b"not an image".to_vec(),
            &[],
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = w
        .raw(
            Some(&alice),
            "POST",
            "/images",
            Some("image/jpeg"),
            PNG.to_vec(),
            &[],
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "declared type must match the bytes"
    );
    let big = [PNG, &vec![0u8; 3 << 20]].concat();
    let (status, _, _) = w
        .raw(Some(&alice), "POST", "/images", Some("image/png"), big, &[])
        .await;
    assert!(status == StatusCode::PAYLOAD_TOO_LARGE || status == StatusCode::BAD_REQUEST);
    let (status, p) = w
        .patch(
            &alice,
            "/me/profile",
            json!({ "display_name": "Alice", "avatar": iid }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{p}");
    assert_eq!(
        (p["display_name"].as_str(), p["avatar"].as_str()),
        (Some("Alice"), Some(iid))
    );
    let (status, _) = w
        .patch(
            &alice,
            "/me/profile",
            json!({ "display_name": "x".repeat(33) }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let key = format!("example.org/{}", harmony_server::chat::ulid());
    let id = key.split('/').nth(1).unwrap();
    let space =
        json!({ "key": key, "host": "example.org", "kind": "community", "id": id, "position": 1 });
    let encoded = key.replace('/', "%2F");
    let (status, _) = w.put(&alice, &format!("/me/spaces/{encoded}"), space).await;
    assert_eq!(status, StatusCode::OK);
    let (_, spaces) = w.get(&alice, "/me/spaces").await;
    assert_eq!(spaces["items"][0]["key"], key);
    let (status, _) = w.delete(&alice, &format!("/me/spaces/{encoded}")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, spaces) = w.get(&alice, "/me/spaces").await;
    assert!(spaces["items"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn vault_records_wrappers_and_limits() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let (status, _) = w.get(&alice, "/vault").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let wrapper = |id: &str| {
        json!({
            "id": id, "kind": "prf", "credential_id": b64u(b"cred"), "rp_id": "example.org",
            "nonce": b64u(&[1u8; 24]), "wrapped_key": b64u(&[2u8; 48]),
        })
    };
    let vid = harmony_server::chat::ulid();
    let w1 = harmony_server::chat::ulid();
    let (status, body) = w
        .post(
            &alice,
            "/vault",
            json!({ "vault_id": vid, "wrappers": [wrapper(&w1)] }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = w
        .post(&alice, "/vault", json!({ "vault_id": vid, "wrappers": [] }))
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::CONFLICT, "ALREADY_EXISTS")
    );
    let (status, _) = w
        .post(
            &bob,
            "/vault",
            json!({ "vault_id": "nope", "wrappers": [] }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let records: Vec<_> = (0..3)
        .map(|_| json!({ "id": harmony_server::chat::ulid(), "nonce": b64u(&[3u8; 24]), "ciphertext": b64u(&[4u8; 100]) }))
        .collect();
    let (status, _) = w
        .post(&alice, "/vault/records", json!({ "records": records }))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, list) = w.get(&alice, "/vault/records?limit=2").await;
    assert_eq!(list["items"].as_array().unwrap().len(), 2);
    assert!(list["next"].is_string());
    let (_, vault) = w.get(&alice, "/vault").await;
    assert_eq!(vault["record_count"], 3);
    let (status, _) = w.get(&bob, "/vault/records").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "vaults are per actor");
    let (status, _) = w
        .post(
            &alice,
            "/vault/records",
            json!({ "records": [{ "id": "x", "nonce": "y", "ciphertext": "z" }] }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = w.delete(&alice, &format!("/vault/wrappers/{w1}")).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "the last wrapper stays while records exist"
    );
    let w2 = harmony_server::chat::ulid();
    let (status, _) = w
        .put(&alice, &format!("/vault/wrappers/{w2}"), wrapper(&w2))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = w.delete(&alice, &format!("/vault/wrappers/{w1}")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    // Deleting the vault is a sensitive action (core §6.6): without a proof, a challenge.
    let (status, body) = w.delete(&alice, "/vault").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["type"], "sensitive_action_required");
    let (status, _, _) = w
        .raw(
            Some(&alice),
            "DELETE",
            "/vault",
            None,
            Vec::new(),
            &[("X-P2-Sensitive-Solution", "ok")],
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = w.get(&alice, "/vault").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "the vault is gone");
}

/// A report with evidence needs a real certificate chain for the author.
#[tokio::test]
async fn reports_verify_evidence_and_moderators_resolve() {
    let w = world!();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    let general = World::general(&view);
    let gid = w.make_group(&alice).await;
    w.join(&alice, id, &bob).await;
    w.join(&alice, id, &carol).await;
    w.join_roster(&gid, &bob, 0).await;
    // Bob's certificate: a real ID-Cert, issued by a test home server, whose key signs messages.
    let mut server = harmony_core::test_utils::home_server(&mut rand_core::OsRng, "example.org");
    let actor = server.issue_actor(&mut rand_core::OsRng, &bob.fid, &bob.session);
    let serial = actor
        .cert
        .serial()
        .as_be_bytes()
        .iter()
        .fold(0u128, |a, b| (a << 8) | u128::from(*b))
        .to_string();
    w.certs.insert(
        &bob.fid,
        &bob.session,
        &serial,
        CertLookup::Verified(actor.key.verifying_key()),
    );
    let mut env = w.envelope(&bob, &general, &gid, 0);
    env.cert_serial.clone_from(&serial);
    w.sign_with(&actor.key, &general, &mut env);
    let (status, stored) = w.send_envelope(&bob, &general, &env).await;
    assert_eq!(status, StatusCode::CREATED, "{stored}");
    let payload = json!({
        "context": "harmony-chat.v0.content", "channel_id": general, "kind": "message", "target_id": null,
        "author": bob.fid, "session_id": bob.session, "cert_serial": serial,
        "client_ref": env.client_ref, "client_ts": env.client_ts, "body": { "text": "rude" },
    });
    let inner = actor
        .key
        .sign(&harmony_core::canonical_json::to_vec(&payload).unwrap());
    let plaintext =
        serde_json::to_vec(&json!({ "payload": payload, "signature": b64u(&inner.to_bytes()) }))
            .unwrap();
    let evidence = |plain: &[u8]| json!([{ "envelope": stored, "plaintext": b64u(plain), "cert": actor.cert.to_pem() }]);
    let (status, body) = w
        .post(
            &carol,
            "/reports",
            json!({ "reason": "harassment", "evidence": evidence(&plaintext) }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let rid = body["id"].as_str().unwrap().to_owned();
    assert_eq!(body["status"], "open");
    assert!(!w.events.for_actor(&alice.fid, "report.create").is_empty());
    assert!(w.events.for_actor(&bob.fid, "report.create").is_empty());
    // Forged evidence: changed text breaks the inner signature; a mismatching payload is refused.
    let mut tampered = payload.clone();
    tampered["body"] = json!({ "text": "other" });
    let forged =
        serde_json::to_vec(&json!({ "payload": tampered, "signature": b64u(&inner.to_bytes()) }))
            .unwrap();
    let (status, _) = w
        .post(
            &carol,
            "/reports",
            json!({ "reason": "spam", "evidence": evidence(&forged) }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let mut other = stored.clone();
    other["ciphertext"] = json!(b64u(&[1u8; 40]));
    let (status, _) = w.post(&carol, "/reports", json!({ "reason": "spam", "evidence": [{ "envelope": other, "plaintext": b64u(&plaintext), "cert": actor.cert.to_pem() }] })).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "the envelope must equal the stored one"
    );
    let (status, _) = w
        .post(
            &carol,
            "/reports",
            json!({ "reason": "boring", "evidence": evidence(&plaintext) }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Only moderators list and resolve.
    let (status, body) = w.get(&carol, &format!("/communities/{id}/reports")).await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::FORBIDDEN, "MISSING_PERMISSION")
    );
    assert_eq!(body["details"]["permission"], "MODERATE_REPORTS");
    let (status, list) = w
        .get(&alice, &format!("/communities/{id}/reports?status=open"))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["items"][0]["id"], rid);
    let (status, _) = w
        .patch(
            &carol,
            &format!("/reports/{rid}"),
            json!({ "status": "resolved" }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, done) = w
        .patch(
            &alice,
            &format!("/reports/{rid}"),
            json!({ "status": "resolved", "note": "warned" }),
        )
        .await;
    assert_eq!(
        (status, done["status"].as_str()),
        (StatusCode::OK, Some("resolved"))
    );
    let (_, open) = w
        .get(&alice, &format!("/communities/{id}/reports?status=open"))
        .await;
    assert!(open["items"].as_array().unwrap().is_empty());
    let _ = perms::MODERATE_REPORTS;
}
