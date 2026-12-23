// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The host validates MLS objects (spec §4.4.4): real engines make key packages, `GroupInfo`s and
//! commits, the host refuses what does not hold up and reads the roster out of the commits.

#![allow(clippy::too_many_lines, clippy::similar_names)]

mod chat_support;

use axum::http::StatusCode;
use chat_support::{User, World, code};
use harmony_core::certs::{IdCert, IdCsr, Serial, ValidityPeriod};
use harmony_core::fid::Fid;
use harmony_core::keys::SigningKey;
use harmony_core::session_id::SessionId;
use harmony_e2ee::signing::serial_to_uint64s;
use harmony_e2ee::wire::{
    ClaimedKeyPackage, CommitRequest, DeviceRef, GroupNeeded, ReconcileLease,
};
use harmony_e2ee::{CertResolver, DeviceIdentity, E2eeEngine, Lookup, MemoryStore, SessionCerts};
use harmony_server::chat::{CertLookup, Target};
use serde_json::{Value, json};

fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct Member {
    user: User,
    engine: E2eeEngine<MemoryStore>,
    cert: IdCert,
}

struct Pki {
    key: SigningKey,
    cert: IdCert,
    next: u64,
}

impl Pki {
    fn new() -> Self {
        let key = SigningKey::generate(&mut rand::rngs::OsRng);
        let csr = IdCsr::home_server("example.org", &key).unwrap();
        let validity = ValidityPeriod {
            not_before: now_s() - 7200,
            not_after: now_s() + 365 * 86400,
        };
        let cert = IdCert::self_sign(&csr, &key, Serial::try_from(1).unwrap(), validity).unwrap();
        Self {
            key,
            cert,
            next: 5000,
        }
    }

    /// An engine for `user` with a real certificate, which the world's certificate store knows.
    fn member(&mut self, w: &World, user: User) -> Member {
        let identity = SigningKey::generate(&mut rand::rngs::OsRng);
        let fid: Fid = user.fid.parse().unwrap();
        let session: SessionId = user.session.parse().unwrap();
        let csr = IdCsr::actor(&fid, session, &identity).unwrap();
        let validity = ValidityPeriod {
            not_before: now_s() - 3600,
            not_after: now_s() + 30 * 86400,
        };
        self.next += 1;
        let cert = IdCert::issue(
            &csr,
            &self.cert,
            &self.key,
            Serial::try_from(self.next).unwrap(),
            validity,
            now_s(),
        )
        .unwrap();
        w.certs.insert(
            &user.fid,
            &user.session,
            &serial_to_uint64s(cert.serial()).unwrap(),
            CertLookup::Verified(cert.public_key().clone()),
        );
        let engine = E2eeEngine::create(
            MemoryStore::new(),
            DeviceIdentity {
                identity_key: identity,
                cert: cert.clone(),
            },
            Box::new(|| now_s() * 1000),
        )
        .unwrap();
        Member { user, engine, cert }
    }
}

impl Member {
    /// The device's root approval statement (§4.2.7): each test actor has one device.
    fn root(&self) -> harmony_e2ee::approval::ApprovalStatement {
        self.engine
            .approval_root(
                "first_device",
                &harmony_e2ee::approval::Statements::default(),
            )
            .unwrap()
    }

    async fn upload(&mut self, w: &World, count: usize) -> (StatusCode, Value) {
        let (status, body) = w
            .post(
                &self.user,
                "/me/approvals",
                json!({ "statements": [self.root()] }),
            )
            .await;
        assert!(
            status == StatusCode::OK || status == StatusCode::CONFLICT,
            "{body}"
        );
        let up = self.engine.key_package_batch(count, true).unwrap();
        w.post(
            &self.user,
            "/mls/key-packages",
            serde_json::to_value(&up).unwrap(),
        )
        .await
    }
}

fn lease_of(w: &World, u: &User, name: &str) -> Value {
    w.events
        .all()
        .into_iter()
        .rev()
        .find_map(|(t, e)| match t {
            Target::Session(f, s) if f == u.fid && s == u.session && e.name == name => Some(e.data),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no {name} lease"))
}

async fn commit(w: &World, u: &User, gid: &str, body: Value) -> (StatusCode, Value) {
    w.post(u, &format!("/mls/groups/{gid}/commits"), body).await
}

fn body_of(req: &CommitRequest) -> Value {
    serde_json::to_value(req).unwrap()
}

#[tokio::test]
async fn key_packages_must_be_valid_and_the_uploaders_own() {
    let Some(w) = World::strict().await else {
        return;
    };
    let mut pki = Pki::new();
    let (alice, bob) = (w.user(), w.user());
    let mut a = pki.member(&w, alice.clone());
    let mut b = pki.member(&w, bob.clone());
    let (status, body) = a.upload(&w, 2).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["count"], 2);
    // Another device's key package.
    let theirs = b.engine.key_package_batch(1, false).unwrap();
    let (status, body) = w
        .post(
            &alice,
            "/mls/key-packages",
            json!({ "key_packages": theirs.key_packages }),
        )
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::BAD_REQUEST, "VALIDATION_FAILED")
    );
    // A flipped byte, a made-up blob, and a last-resort package among the regular ones.
    let mut kp = a.engine.key_package_batch(1, false).unwrap().key_packages[0]
        .as_slice()
        .to_vec();
    let mid = kp.len() / 2;
    kp[mid] ^= 0x40;
    for bad in [
        harmony_server::chat::b64u(&kp),
        harmony_server::chat::b64u(b"kp1"),
    ] {
        let (status, body) = w
            .post(
                &alice,
                "/mls/key-packages",
                json!({ "key_packages": [bad] }),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    let lr = a
        .engine
        .key_package_batch(0, true)
        .unwrap()
        .last_resort
        .unwrap();
    let (status, _) = w
        .post(&alice, "/mls/key-packages", json!({ "key_packages": [lr] }))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // A credential whose certificate the store rejects (revoked session).
    w.certs.insert(
        &alice.fid,
        &alice.session,
        &a.engine.credential().cert_serial,
        CertLookup::Rejected,
    );
    let (status, body) = a.upload(&w, 1).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn commits_are_read_by_the_host_and_forgeries_are_refused() {
    let Some(w) = World::strict().await else {
        return;
    };
    let mut pki = Pki::new();
    let (alice, bob, carol) = (w.user(), w.user(), w.user());
    let mut a = pki.member(&w, alice.clone());
    let mut b = pki.member(&w, bob.clone());
    pki.member(&w, carol.clone());
    let (status, body) = a.upload(&w, 2).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = b.upload(&w, 3).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let view = w.community(&alice, "Club").await;
    let id = view["community"]["id"].as_str().unwrap();
    // The first device creates the group; a GroupInfo that is not one is refused.
    let needed: GroupNeeded =
        serde_json::from_value(lease_of(&w, &alice, "mls.group_needed")).unwrap();
    let create = a.engine.create_group("example.org", &needed).unwrap();
    let (status, body) = w
        .post(
            &alice,
            "/mls/groups",
            json!({ "group_id": create.group_id, "lease_id": needed.lease_id,
                    "group_info": harmony_server::chat::b64u(b"junk") }),
        )
        .await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::BAD_REQUEST, "INVALID_COMMIT")
    );
    let (status, body) = w
        .post(
            &alice,
            "/mls/groups",
            serde_json::to_value(&create).unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let gid = create.group_id.to_b64u();

    w.join(&alice, id, &bob).await;
    w.join(&alice, id, &carol).await;
    let lease = lease_of(&w, &alice, "mls.reconcile");
    // Bob is leased; the host does not lease carol (no device that uploaded) but the lease may
    // list her: the commit adds only who the lease names and who is entitled.
    let lease_id = lease["lease_id"].as_str().unwrap().to_owned();
    let bob_ref = DeviceRef::new(&bob.fid, &bob.session);
    let rl = ReconcileLease {
        lease_id: lease_id.clone(),
        group_id: create.group_id.clone(),
        epoch: 0,
        expires_at: now_s() * 1000 + 30_000,
        add: vec![bob_ref.clone()],
        remove: vec![],
        rotate: false,
    };
    let resolver = Directory::of(&pki, &a, &b);
    let kp = {
        let (status, body) = w
            .post(&alice, "/mls/key-packages/claim", json!({ "fid": bob.fid }))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        serde_json::from_value::<harmony_e2ee::B64>(body["items"][0]["key_package"].clone())
            .unwrap()
    };
    let req = a
        .engine
        .reconcile(
            &rl,
            &[ClaimedKeyPackage {
                fid: bob.fid.clone(),
                session_id: bob.session.clone(),
                key_package: kp,
            }],
            &resolver,
        )
        .unwrap()
        .commit
        .expect("a commit");

    // 1. Claims that disagree with the commit.
    let mut lying = body_of(&req);
    lying["added"] = json!([{ "fid": carol.fid, "session_id": carol.session }]);
    let (status, body) = commit(&w, &alice, &gid, lying).await;
    assert_eq!(
        (status, code(&body)),
        (StatusCode::BAD_REQUEST, "INVALID_COMMIT"),
        "{body}"
    );
    // 2. A commit that is not valid for the group's state: garbage, and bob committing.
    let mut garbage = body_of(&req);
    garbage["commit"] = json!(harmony_server::chat::b64u(b"garbage"));
    let (status, _) = commit(&w, &alice, &gid, garbage).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = commit(&w, &bob, &gid, body_of(&req)).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    // 3. The Welcome of a commit that adds somebody must come with it.
    let mut no_welcome = body_of(&req);
    no_welcome["welcome"] = Value::Null;
    let (status, _) = commit(&w, &alice, &gid, no_welcome).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // 4. The honest commit needs no `added`: the host reads it from the MLS commit.
    let (status, body) = commit(&w, &alice, &gid, body_of(&req)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["epoch"], 1);
    let (_, welcomes) = w.get(&bob, "/mls/welcomes").await;
    assert_eq!(welcomes["items"].as_array().unwrap().len(), 1);
    let members: Vec<(String,)> =
        sqlx::query_as("SELECT fid FROM chat_group_members WHERE group_id = $1 ORDER BY fid")
            .bind(&gid)
            .fetch_all(&w.pool)
            .await
            .unwrap();
    assert_eq!(members.len(), 2, "alice and bob are the roster");

    // Stale-leaf reports: a valid leaf is ignored, a revoked one is removed by the next lease.
    let (status, _) = w
        .post(
            &alice,
            &format!("/mls/groups/{gid}/stale-leaves"),
            json!({ "leaf_indices": [0, 1, 7] }),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let stale: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat_stale_leaves WHERE group_id = $1")
            .bind(&gid)
            .fetch_one(&w.pool)
            .await
            .unwrap();
    assert_eq!(stale, 0, "both leaves still have valid credentials");
    w.certs.insert(
        &bob.fid,
        &bob.session,
        &b.engine.credential().cert_serial,
        CertLookup::Rejected,
    );
    // The lease that adds carol is still pending; a new one waits for it, so spend it first.
    sqlx::query("UPDATE chat_leases SET used = true WHERE group_id = $1")
        .bind(&gid)
        .execute(&w.pool)
        .await
        .unwrap();
    w.events.clear();
    let (status, _) = w
        .post(
            &alice,
            &format!("/mls/groups/{gid}/stale-leaves"),
            json!({ "leaf_indices": [0, 1, 7] }),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let stale: Vec<(Option<String>,)> =
        sqlx::query_as("SELECT fid FROM chat_stale_leaves WHERE group_id = $1")
            .bind(&gid)
            .fetch_all(&w.pool)
            .await
            .unwrap();
    assert_eq!(
        stale,
        [(Some(bob.fid.clone()),)],
        "only bob's leaf was revoked"
    );
    let lease = lease_of(&w, &alice, "mls.reconcile");
    assert_eq!(lease["remove"][0]["session_id"], bob.session);
}

/// The certificates the engine's own checks need, taken from what the test registered.
struct Directory(
    std::collections::HashMap<(String, String), SessionCerts>,
    std::collections::HashMap<String, harmony_e2ee::approval::Statements>,
);

impl Directory {
    fn of(pki: &Pki, a: &Member, b: &Member) -> Self {
        let mut map = std::collections::HashMap::new();
        let mut roots = std::collections::HashMap::new();
        for m in [a, b] {
            roots.insert(m.user.fid.clone(), vec![m.root()].into());
            map.insert(
                (m.user.fid.clone(), m.user.session.clone()),
                SessionCerts {
                    home_server: pki.cert.clone(),
                    certs: vec![m.cert.clone()],
                    revoked_at: None,
                },
            );
        }
        Self(map, roots)
    }
}

impl CertResolver for Directory {
    fn approvals(&self, fid: &Fid, _: &SessionId) -> Lookup<harmony_e2ee::approval::Statements> {
        self.1
            .get(&fid.to_string())
            .cloned()
            .map_or(Lookup::NotFound, Lookup::Found)
    }

    fn forget_approvals(&self, _: &Fid) {}

    fn session_certs(&self, fid: &Fid, session: &SessionId) -> Lookup<SessionCerts> {
        self.0
            .get(&(fid.to_string(), session.to_string()))
            .cloned()
            .map_or(Lookup::NotFound, Lookup::Found)
    }
}
