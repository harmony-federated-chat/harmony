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

/// Two people starting a DM with each other at the same moment get one channel (spec §5.6).
#[tokio::test]
async fn concurrent_dm_creation_yields_one_channel() {
    let w = world!();
    for _ in 0..10 {
        let (alice, bob) = (w.user(), w.user());
        let (a, b, a2, b2) = tokio::join!(
            w.post(&alice, "/dms", json!({ "recipients": [bob.fid] })),
            w.post(&bob, "/dms", json!({ "recipients": [alice.fid] })),
            w.post(&alice, "/dms", json!({ "recipients": [bob.fid] })),
            w.post(&bob, "/dms", json!({ "recipients": [alice.fid] })),
        );
        let results = [&a, &b, &a2, &b2];
        for (status, body) in results {
            assert!(
                *status == StatusCode::CREATED || *status == StatusCode::OK,
                "{status} {body}"
            );
        }
        let created = results
            .iter()
            .filter(|(s, _)| *s == StatusCode::CREATED)
            .count();
        assert_eq!(created, 1, "exactly one request creates the DM");
        assert!(results.iter().all(|(_, body)| body["id"] == a.1["id"]));
        let (_, list) = w.get(&alice, &format!("/dms?with={}", bob.fid)).await;
        assert_eq!(list["items"].as_array().unwrap().len(), 1);
    }
}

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
    // Nobody but the creator is in the group until they accept (spec §3.3.1).
    for u in [&bob, &carol] {
        let (status, _) = w.post(u, &format!("/dms/{gid}/accept"), json!({})).await;
        assert_eq!(status, StatusCode::OK);
    }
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
            small_png(),
            &[],
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let image: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let iid = image["id"].as_str().unwrap();
    let (status, _, bytes) = w
        .raw(None, "GET", &format!("/images/{iid}"), None, vec![], &[])
        .await;
    assert_eq!(status, StatusCode::OK);
    // Served as re-encoded WebP, never as uploaded.
    assert_eq!(
        image::guess_format(&bytes).unwrap(),
        image::ImageFormat::WebP
    );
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
            small_png(),
            &[],
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "declared type must match the bytes"
    );
    let big = [small_png(), vec![0u8; 3 << 20]].concat();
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
async fn space_pinned_channels() {
    let w = world!();
    let alice = w.user();
    let id = harmony_server::chat::ulid();
    let key = format!("example.org/{id}");
    let path = format!("/me/spaces/{}", key.replace('/', "%2F"));
    let (a, b) = (harmony_server::chat::ulid(), harmony_server::chat::ulid());
    let space = |pinned: serde_json::Value| {
        json!({ "key": key, "host": "example.org", "kind": "community", "id": id,
                "position": 0, "pinned": pinned })
    };
    // The order is kept, and the list comes back as it was put.
    let (status, body) = w.put(&alice, &path, space(json!([b, a]))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["pinned"], json!([b, a]));
    let (_, list) = w.get(&alice, "/me/spaces").await;
    assert_eq!(list["items"][0]["pinned"], json!([b, a]));
    // A space without pins has no field; putting it again clears them.
    let (_, body) = w.put(&alice, &path, space(json!([]))).await;
    assert!(body.get("pinned").is_none(), "{body}");
    // Not ULIDs, duplicates, and too many are refused.
    let many: Vec<String> = (0..101).map(|_| harmony_server::chat::ulid()).collect();
    for bad in [json!(["x"]), json!([a, a]), json!(many)] {
        let (status, body) = w.put(&alice, &path, space(bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    // Only communities have pins.
    let fid = harmony_server::chat::ulid();
    let folder = json!({ "key": format!("folder/{fid}"), "host": "", "kind": "folder", "id": fid,
                         "position": 0, "pinned": [a] });
    let (status, _) = w
        .put(&alice, &format!("/me/spaces/folder%2F{fid}"), folder)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn space_folders() {
    let w = world!();
    let (alice, bob) = (w.user(), w.user());
    let community = |position: i64, folder: Option<&str>| {
        let id = harmony_server::chat::ulid();
        let key = format!("example.org/{id}");
        let mut space = json!({
            "key": key, "host": "example.org", "kind": "community", "id": id,
            "position": position,
        });
        if let Some(f) = folder {
            space["folder"] = json!(f);
        }
        (key, space)
    };
    let folder = |name: Option<&str>, color: Option<&str>| {
        let id = harmony_server::chat::ulid();
        let mut space = json!({
            "key": format!("folder/{id}"), "host": "", "kind": "folder", "id": id, "position": 0,
        });
        if let Some(n) = name {
            space["name"] = json!(n);
        }
        if let Some(c) = color {
            space["color"] = json!(c);
        }
        space
    };
    let enc = |key: &str| format!("/me/spaces/{}", key.replace('/', "%2F"));

    // A folder with a name and a colour, and a community in it.
    let f = folder(Some("Games"), Some("#3366ff"));
    let fid = f["id"].as_str().unwrap().to_owned();
    let (status, body) = w
        .put(&alice, &enc(f["key"].as_str().unwrap()), f.clone())
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (
            body["kind"].as_str(),
            body["name"].as_str(),
            body["color"].as_str()
        ),
        (Some("folder"), Some("Games"), Some("#3366ff"))
    );
    let (ckey, c) = community(1, Some(&fid));
    let (status, body) = w.put(&alice, &enc(&ckey), c).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["folder"], fid);
    let (_, list) = w.get(&alice, "/me/spaces").await;
    assert_eq!(list["items"].as_array().unwrap().len(), 2);

    // Validation.
    let bad = [
        // a folder inside a folder
        json!({ "key": format!("folder/{}", harmony_server::chat::ulid()), "host": "", "kind": "folder",
                "id": harmony_server::chat::ulid(), "position": 0, "folder": fid }),
        folder(None, Some("blue")),
        folder(Some(&"n".repeat(33)), None),
        // a community in a folder that does not exist
        community(0, Some(&harmony_server::chat::ulid())).1,
    ];
    for mut space in bad {
        // The key has to match the id for the checks above to be about the folder rules.
        let id = space["id"].as_str().unwrap().to_owned();
        space["key"] = json!(if space["kind"] == "folder" {
            format!("folder/{id}")
        } else {
            format!("example.org/{id}")
        });
        let (status, body) = w
            .put(&alice, &enc(space["key"].as_str().unwrap()), space)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    // A name or colour on a community, and a community in somebody else's folder.
    let (key, mut c) = community(0, None);
    c["name"] = json!("x");
    let (status, _) = w.put(&alice, &enc(&key), c).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (key, c) = community(0, Some(&fid));
    let (status, _) = w.put(&bob, &enc(&key), c).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // At most 50 folders (the one above counts).
    for _ in 0..49 {
        let f = folder(None, None);
        let (status, body) = w.put(&alice, &enc(f["key"].as_str().unwrap()), f).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let f = folder(None, None);
    let (status, body) = w.put(&alice, &enc(f["key"].as_str().unwrap()), f).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "LIMIT_REACHED");

    // Deleting a folder dissolves it: its communities go back to the top level.
    let (status, _) = w.delete(&alice, &enc(&format!("folder/{fid}"))).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, list) = w.get(&alice, "/me/spaces").await;
    let moved = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["key"] == ckey)
        .unwrap();
    assert!(moved["folder"].is_null(), "{moved}");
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
    // R7: records sealed for another vault are refused; the vault named in the request counts.
    let more = |vault: &str| json!({ "vault_id": vault, "records": [{ "id": harmony_server::chat::ulid(), "nonce": b64u(&[3u8; 24]), "ciphertext": b64u(&[4u8; 100]) }] });
    let (status, body) = w
        .post(
            &alice,
            "/vault/records",
            more(&harmony_server::chat::ulid()),
        )
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::CONFLICT, "VAULT_REPLACED")
    );
    let (_, vault) = w.get(&alice, "/vault").await;
    assert_eq!(vault["record_count"], 3, "nothing was stored");
    let (status, _) = w.post(&alice, "/vault/records", more(&vid)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, vault) = w.get(&alice, "/vault").await;
    assert_eq!(vault["record_count"], 4);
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

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A real PNG with a `tEXt` chunk (stand-in for EXIF or GPS metadata) after the header.
fn png_with_text(width: u32, height: u32, secret: &str) -> Vec<u8> {
    let pixels = image::RgbImage::from_fn(width, height, |x, y| {
        image::Rgb([(x / 16 % 251) as u8, (y / 16 % 241) as u8, 7])
    });
    let mut plain = std::io::Cursor::new(Vec::new());
    pixels
        .write_to(&mut plain, image::ImageFormat::Png)
        .unwrap();
    let plain = plain.into_inner();
    let mut chunk = b"tEXt".to_vec();
    chunk.extend_from_slice(b"Comment\0");
    chunk.extend_from_slice(secret.as_bytes());
    let mut text = u32::try_from(chunk.len() - 4)
        .unwrap()
        .to_be_bytes()
        .to_vec();
    text.extend_from_slice(&chunk);
    text.extend_from_slice(&crc32(&chunk).to_be_bytes());
    // 8 signature bytes + 25 for IHDR (length, type, 13 data, crc).
    [&plain[..33], &text, &plain[33..]].concat()
}

fn small_png() -> Vec<u8> {
    png_with_text(8, 8, "x")
}

async fn upload(
    w: &World,
    u: &chat_support::User,
    mime: &str,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let (status, _, resp) = w
        .raw(Some(u), "POST", "/images", Some(mime), body, &[])
        .await;
    if status != StatusCode::CREATED {
        return (status, resp);
    }
    let id = serde_json::from_slice::<serde_json::Value>(&resp).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, headers, bytes) = w
        .raw(None, "GET", &format!("/images/{id}"), None, vec![], &[])
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["content-type"], "image/webp");
    (StatusCode::CREATED, bytes)
}

#[tokio::test]
async fn public_images_are_reencoded_without_metadata_and_capped_at_1024_px() {
    let w = world!();
    let alice = w.user();
    let (status, bytes) = upload(
        &w,
        &alice,
        "image/png",
        png_with_text(40, 30, "SECRET-GPS-1234"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(
        !bytes.windows(15).any(|win| win == b"SECRET-GPS-1234"),
        "metadata is gone"
    );
    let img = image::load_from_memory(&bytes).unwrap();
    assert_eq!((img.width(), img.height()), (40, 30));
    // Larger than 1024 px: scaled to fit, aspect ratio kept.
    let (status, bytes) = upload(&w, &alice, "image/png", png_with_text(3000, 1500, "x")).await;
    assert_eq!(status, StatusCode::CREATED);
    let img = image::load_from_memory(&bytes).unwrap();
    assert_eq!((img.width(), img.height()), (1024, 512));
}

#[tokio::test]
async fn malformed_public_images_are_rejected() {
    let w = world!();
    let alice = w.user();
    // Valid magic bytes, truncated body.
    let mut truncated = png_with_text(64, 64, "x");
    truncated.truncate(truncated.len() / 2);
    let (status, _) = upload(&w, &alice, "image/png", truncated).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // A JPEG header and nothing else.
    let (status, _) = upload(
        &w,
        &alice,
        "image/jpeg",
        vec![0xFF, 0xD8, 0xFF, 0xE0, 0, 0, 0, 0],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// The presence entries of `fid` in the events named `name` that reached `fid`.
fn own_statuses(w: &World, fid: &str, name: &str) -> Vec<String> {
    let mut out = vec![];
    for e in w.events.for_actor(fid, name) {
        let data = e.data;
        let list = data["presences"]
            .as_array()
            .cloned()
            .unwrap_or_else(|| vec![data]);
        for p in list {
            if p["fid"] == fid {
                out.push(p["status"].as_str().unwrap().to_owned());
            }
        }
    }
    out
}

#[tokio::test]
async fn a_device_hears_its_own_presence() {
    let w = world!();
    let alice = w.user();
    // A fresh account with no community or DM: once it sent its status, it hears it, and its
    // next device finds it in `ready`.
    w.online(&alice).await;
    assert_eq!(own_statuses(&w, &alice.fid, "presence.update"), ["online"]);
    let phone = w.device_of(&alice);
    w.events.clear();
    w.handle
        .subscribe(&phone.fid, &phone.session)
        .await
        .unwrap();
    assert_eq!(own_statuses(&w, &alice.fid, "ready"), ["online"]);
    w.handle
        .unsubscribe(&phone.fid, &phone.session)
        .await
        .unwrap();

    // A community created after connecting: focusing it tells the device about itself.
    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap().to_owned();
    w.events.clear();
    w.handle
        .command(
            &alice.fid,
            &alice.session,
            "focus",
            &json!({ "community_id": id }),
        )
        .await
        .unwrap();
    assert_eq!(own_statuses(&w, &alice.fid, "presence.update"), ["online"]);

    // Its own status changes reach it too, `invisible` as `offline`.
    for (set, seen) in [
        ("idle", "idle"),
        ("dnd", "dnd"),
        ("invisible", "offline"),
        ("online", "online"),
    ] {
        w.events.clear();
        w.handle
            .command(
                &alice.fid,
                &alice.session,
                "presence.set",
                &json!({ "status": set }),
            )
            .await
            .unwrap();
        assert_eq!(
            own_statuses(&w, &alice.fid, "presence.update"),
            [seen],
            "{set}"
        );
    }
}

/// Without a chat name, the profile shows the account's display name from the identity
/// provider (the name set in the account settings); a chat name wins, and clearing it shows
/// the account's name again.
#[tokio::test]
async fn a_profile_without_a_chat_name_shows_the_account_name() {
    let w = world!();
    let alice = w.user();
    let localpart = alice.fid.split_once('@').unwrap().0.to_owned();
    sqlx::query(
        "INSERT INTO actors (id, external_id, user_name, localpart, display_name) \
         VALUES (gen_random_uuid(), $1, $1, $1, 'Ada Lovelace')",
    )
    .bind(&localpart)
    .execute(&w.pool)
    .await
    .unwrap();
    let path = format!("/actors/{}/profile", alice.fid);
    let (_, p) = w.call(None, "GET", &path, None).await;
    assert_eq!(p["display_name"], "Ada Lovelace");
    let (status, p) = w
        .call(
            Some(&alice),
            "PATCH",
            "/me/profile",
            Some(json!({ "display_name": "Ada" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{p}");
    assert_eq!(p["display_name"], "Ada");
    let (_, p) = w
        .call(
            Some(&alice),
            "PATCH",
            "/me/profile",
            Some(json!({ "display_name": null })),
        )
        .await;
    assert_eq!(p["display_name"], "Ada Lovelace");
    // Changing only the picture does not copy the account's name into the chat profile.
    sqlx::query("UPDATE actors SET display_name = 'Countess' WHERE localpart = $1")
        .bind(&localpart)
        .execute(&w.pool)
        .await
        .unwrap();
    w.call(
        Some(&alice),
        "PATCH",
        "/me/profile",
        Some(json!({ "avatar": null })),
    )
    .await;
    let (_, p) = w.call(None, "GET", &path, None).await;
    assert_eq!(p["display_name"], "Countess");
}

/// A bot account is flagged in its chat profile the first time the profile is used, so that
/// chat shows it as a bot (§2.11, §2.20.3).
#[tokio::test]
async fn a_bot_account_is_flagged_as_a_bot_in_its_chat_profile() {
    let w = world!();
    let (bot, person) = (w.user(), w.user());
    let localpart = bot.fid.split_once('@').unwrap().0.to_owned();
    sqlx::query(
        "INSERT INTO bots (id, owner_fid, localpart, name) \
         VALUES (gen_random_uuid(), $1, $2, 'Robot')",
    )
    .bind(&person.fid)
    .bind(&localpart)
    .execute(&w.pool)
    .await
    .unwrap();
    let (_, p) = w
        .call(None, "GET", &format!("/actors/{}/profile", bot.fid), None)
        .await;
    assert_eq!(p["bot"], true, "{p}");
    let stored: Option<bool> = sqlx::query_scalar("SELECT bot FROM chat_profiles WHERE fid = $1")
        .bind(&bot.fid)
        .fetch_optional(&w.pool)
        .await
        .unwrap();
    assert_eq!(stored, Some(true));
    let (_, p) = w
        .call(
            None,
            "GET",
            &format!("/actors/{}/profile", person.fid),
            None,
        )
        .await;
    assert_eq!(p["bot"], false, "{p}");
}
