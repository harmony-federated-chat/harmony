// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Signed profiles (spec §2.11.7) against two real servers: Alice's devices live on a.test, Bob
//! reads her profile from b.test, through an address where a.test may lie to him. Needs
//! `HARMONY_TEST_DATABASE_URL`.

#![allow(clippy::large_futures, clippy::too_many_lines)]

#[path = "../../harmony-server/tests/fed_support/mod.rs"]
mod fed_support;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::response::IntoResponse as _;
use fed_support::{Actor, Mesh, Node};
use harmony_client::certs::HttpCertResolver;
use harmony_client::chat::{
    ChatClient, ChatClientConfig, ChatError, ChatEvents, Event, KeyRemoval, Profile, ProfileEdit,
    ProfileField, ProfileProblem, ProfileState, ShownProfile, StaticTokenSource,
};
use harmony_client::login::{Hsat, StepUpPrompt};
use harmony_client::personas::PersonasClient;
use harmony_core::certs::{IdCert, IdCsr, Serial, ValidityPeriod};
use harmony_core::persona::PersonaProfile;
use harmony_core::profile::{ProfileStatement, SignedProfile, highest_version, picture};
use harmony_e2ee::MemoryStore;
use harmony_server::chat::{ChatServices, HeaderSensitive, extension_with_handle};
use harmony_server::federation::FederatedCerts;
use harmony_server::repo::ServiceRepo;
use serde_json::{Value, json};

const WAIT: Duration = Duration::from_secs(30);
const CHAT: &str = "/.p2/harmony-chat/v0";
const PNG: &[u8] = &[
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
    0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0xda, 0x63, 0x64, 0x60, 0xf8, 0x5f,
    0x0f, 0x00, 0x02, 0x87, 0x01, 0x80, 0xeb, 0x47, 0xba, 0x92, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45,
    0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
];

/// What a server says at one address instead of the truth.
#[derive(Default)]
struct Lies {
    /// The profile of whoever is asked for.
    profile: Option<Value>,
    /// The next answer about a profile only.
    profile_once: Option<Value>,
    /// The bytes of every picture.
    picture: Option<Vec<u8>>,
    /// The device approvals of whoever is asked for.
    approvals: Option<Value>,
    /// Knows no signed profiles, like an older server.
    old: bool,
}

type SharedLies = Arc<Mutex<Lies>>;

async fn lying(
    axum::extract::State(lies): axum::extract::State<SharedLies>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let path = req.uri().path().to_owned();
    if req.method() == "GET" && path.contains("/actors/") && path.ends_with("/profile") {
        let mut lies = lies.lock().unwrap();
        if let Some(answer) = lies.profile_once.take().or_else(|| lies.profile.clone()) {
            return axum::Json(answer).into_response();
        }
    }
    if req.method() == "GET" && path.contains("/images/") {
        let picture = lies.lock().unwrap().picture.clone();
        if let Some(bytes) = picture {
            return ([("content-type", "image/webp")], bytes).into_response();
        }
    }
    if req.method() == "GET" && path.contains("/approvals/") {
        let approvals = lies.lock().unwrap().approvals.clone();
        if let Some(answer) = approvals {
            return axum::Json(answer).into_response();
        }
    }
    if req.method() == "PUT" && path.ends_with("/me/profile") && lies.lock().unwrap().old {
        return axum::http::StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    next.run(req).await
}

/// Serves `node` at an address of its own.
async fn serve(node: &Node) -> (String, SharedLies) {
    let lies = SharedLies::default();
    let app =
        (node.router.clone()).layer(axum::middleware::from_fn_with_state(lies.clone(), lying));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, lies)
}

struct Device {
    actor: Actor,
    client: ChatClient<MemoryStore>,
    events: ChatEvents,
}

impl Device {
    /// Waits for news of the own profile that `wanted` takes.
    async fn told(&mut self, what: &str, wanted: impl Fn(&Profile) -> bool) -> Profile {
        let seen = tokio::time::timeout(WAIT, async {
            while let Some(e) = self.events.next_event().await {
                if let Event::ProfileUpdated(p) = e
                    && wanted(&p)
                {
                    return p;
                }
            }
            panic!("the events ended");
        });
        seen.await.unwrap_or_else(|_| panic!("never told: {what}"))
    }

    /// The values that are on the screen of the user: everything, and gaps as gaps.
    async fn sees_all(&self) -> Profile {
        let now = self.client.get_profile(&self.fid()).await.unwrap();
        for picture in [&now.avatar, &now.banner].into_iter().flatten() {
            (self.client.download_actor_image(&self.fid(), picture).await).unwrap();
        }
        let text = |v: &Option<String>| Some(v.clone().unwrap_or_default());
        let shown = ShownProfile {
            display_name: Some(if now.name_from_account {
                String::new()
            } else {
                now.display_name.clone().unwrap_or_default()
            }),
            bio: text(&now.bio),
            avatar: text(&now.avatar),
            banner: text(&now.banner),
        };
        let own = self.client.own_profile_shown(&shown).await.unwrap();
        assert_eq!(own.not_shown, []);
        own.profile
    }

    /// Waits until the client asks about the values of a revoked device.
    async fn asked(&self) -> ShownProfile {
        let found = Mutex::new(None);
        until("the user is asked", async || {
            let now = self.client.get_profile(&self.fid()).await.unwrap();
            *found.lock().unwrap() = now.to_confirm;
            found.lock().unwrap().is_some()
        })
        .await;
        found.into_inner().unwrap().unwrap()
    }

    fn fid(&self) -> String {
        self.actor.fid.to_string()
    }
}

struct World {
    _mesh: Arc<Mesh>,
    a: Node,
    b: Node,
    /// a.test as Alice's devices reach it.
    home: (String, SharedLies),
    /// a.test as Bob reaches it.
    bobs_way: (String, SharedLies),
    b_url: (String, SharedLies),
}

impl World {
    async fn new() -> Option<Self> {
        let mesh = Arc::new(Mesh::default());
        let mut a = Node::with_open_sensitive("a.test", &mesh, &[]).await?;
        let certs = FederatedCerts::new(
            a.state.pool.clone(),
            a.state.config.domain.clone(),
            a.state.identity.clone(),
            Arc::clone(&a.state.federation.resolver),
        );
        let services = ChatServices::new(&a.state)
            .with_auth(a.state.tokens.clone())
            .with_certs(Arc::new(certs))
            .with_sensitive(Arc::new(HeaderSensitive));
        let (chat, handle) = extension_with_handle(&a.state, services);
        handle.install(&a.state.gateway);
        a.router = harmony_server::router_with(a.state.clone(), vec![chat]);
        mesh.register("a.test", a.router.clone());
        let b = Node::new("b.test", &mesh, &[]).await?;
        Some(Self {
            home: serve(&a).await,
            bobs_way: serve(&a).await,
            b_url: serve(&b).await,
            _mesh: mesh,
            a,
            b,
        })
    }

    async fn start(&self, actor: Actor) -> Device {
        self.start_with(actor, MemoryStore::new()).await
    }

    async fn start_with(&self, actor: Actor, store: MemoryStore) -> Device {
        let at_home = actor.fid.domain() == "a.test";
        let a_url = if at_home {
            &self.home.0
        } else {
            &self.bobs_way.0
        };
        let urls = HashMap::from([
            ("a.test".to_owned(), a_url.clone()),
            ("b.test".to_owned(), self.b_url.0.clone()),
        ]);
        let resolver = HttpCertResolver::new(reqwest::Client::new()).blocking();
        for (domain, url) in &urls {
            resolver.set_server(domain, url);
        }
        let domain = actor.fid.domain().to_owned();
        let mut config = ChatClientConfig::new(&urls[&domain]).unwrap();
        config.host = domain;
        config.server_urls = urls;
        let source = Arc::new(StaticTokenSource::new(
            actor.hsat.clone(),
            actor.key.clone(),
            actor.cert.clone(),
        ));
        let updated = resolver.updated();
        let (client, mut events) = ChatClient::start(config, source, store, Arc::new(resolver))
            .await
            .unwrap();
        client.retry_pending_when(updated);
        let ready = tokio::time::timeout(WAIT, async {
            while let Some(e) = events.next_event().await {
                if matches!(e, Event::Ready(_)) {
                    return;
                }
            }
        });
        ready.await.expect("ready");
        Device {
            actor,
            client,
            events,
        }
    }

    async fn first(&self, node: &Node, url: &str, name: &str) -> Device {
        let actor = node.actor(name).await;
        let _ = ServiceRepo::new(node.pool.clone())
            .add(&actor.fid.to_string(), "harmony-chat", url, true)
            .await;
        self.start(actor).await
    }

    /// Alice's first device, once it approved itself: until then any device of hers counts.
    async fn alice(&self) -> Device {
        let alice = self.first(&self.a, &self.home.0, "alice").await;
        until("the first device is the root", async || {
            let path = format!("{CHAT}/approvals/alice%40a.test");
            let (_, body) = self.a.call("GET", &path, None, None).await;
            body["items"].as_array().is_some_and(|i| !i.is_empty())
        })
        .await;
        alice
    }

    async fn bob(&self) -> Device {
        self.first(&self.b, &self.b_url.0, "bob").await
    }

    /// The same device after the app was closed and opened: what it only had in memory is gone.
    async fn again(&self, device: Device) -> Device {
        let stored = (device.client)
            .storage_for_tests(|s| s.export().unwrap())
            .await;
        device.client.close();
        let store = MemoryStore::import(&stored).unwrap();
        self.start_with(device.actor, store).await
    }

    /// Another device of Alice, let in and approved by `approver`.
    async fn approved_by(&self, approver: &Device) -> Device {
        let device = self.waiting_for(approver).await;
        self.approve(approver, device).await
    }

    /// Another device of Alice that `approver` let in, but did not approve yet.
    async fn waiting_for(&self, approver: &Device) -> Device {
        let actor = self.a.actor("alice").await;
        sqlx::query(
            "UPDATE sessions SET sign_in_method = 'device_flow', sign_in_approver = $2 \
             WHERE id = $1",
        )
        .bind(actor.record)
        .bind(approver.actor.record)
        .execute(&self.a.pool)
        .await
        .unwrap();
        self.start(actor).await
    }

    async fn approve(&self, approver: &Device, mut device: Device) -> Device {
        let id = device.actor.session_id.to_string();
        until("the codes are compared", async || {
            approver.client.start_verification(&id).await.is_ok()
        })
        .await;
        let unasked = StepUpPrompt::with_proof(None);
        (approver.client.approve_device(&id, &unasked).await).unwrap();
        let done = tokio::time::timeout(WAIT, async {
            while let Some(e) = device.events.next_event().await {
                if matches!(&e, Event::DeviceApproved { session_id } if *session_id == id) {
                    return;
                }
            }
        });
        done.await.expect("approved");
        device
    }

    /// Alice's profile as a.test really serves it.
    async fn served(&self) -> Value {
        let path = format!("{CHAT}/actors/alice%40a.test/profile");
        let (status, body) = self.a.call("GET", &path, None, None).await;
        assert!(status.is_success(), "{body}");
        body
    }

    /// Changes Alice's profile as a client does that knows no signed profiles.
    async fn older_client(&self, alice: &Device, change: Value) {
        let token = Some(alice.actor.hsat.as_str());
        let path = format!("{CHAT}/me/profile");
        let (status, body) = self.a.call("PATCH", &path, token, Some(change)).await;
        assert!(status.is_success(), "{body}");
    }

    /// A certificate that a.test issues for the key and session of `actor`, for any time.
    async fn issue(&self, actor: &Actor, serial: u32, (from, to): (u64, u64)) -> IdCert {
        let csr = IdCsr::actor(&actor.fid, actor.session_id.clone(), &actor.key).unwrap();
        let cert = IdCert::issue(
            &csr,
            &self.a.identity.cert(),
            &self.a.identity_key,
            Serial::try_from(u64::from(serial)).unwrap(),
            ValidityPeriod {
                not_before: from,
                not_after: to,
            },
            now(),
        )
        .unwrap();
        sqlx::query(
            "INSERT INTO id_certs (serial, fid, session_id, cert_der, not_before, not_after, \
             initial, issued_at) VALUES ($1, $2, $3, $4, $5, $6, false, $5)",
        )
        .bind(i64::from(serial))
        .bind(actor.fid.to_string())
        .bind(actor.session_id.as_str())
        .bind(cert.as_der())
        .bind(i64::try_from(from).unwrap())
        .bind(i64::try_from(to).unwrap())
        .execute(&self.a.pool)
        .await
        .unwrap();
        cert
    }

    async fn put(&self, alice: &Device, signed: &Value) {
        let token = Some(alice.actor.hsat.as_str());
        let path = format!("{CHAT}/me/profile");
        let (status, body) = (self.a)
            .call("PUT", &path, token, Some(signed.clone()))
            .await;
        assert!(status.is_success(), "{body}");
    }
}

async fn until(what: &str, mut f: impl AsyncFnMut() -> bool) {
    let done = tokio::time::timeout(WAIT, async {
        while !f().await {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    assert!(done.await.is_ok(), "never: {what}");
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn named(name: &str) -> PersonaProfile {
    PersonaProfile::new(Some(name.into()), None, None, None).unwrap()
}

/// What `actor` signs: any statement, also one that no honest client makes.
fn signed_with(
    actor: &Actor,
    cert: &IdCert,
    (version, issued_at): (u64, u64),
    profile: &PersonaProfile,
) -> Value {
    let statement = ProfileStatement::new(
        &actor.fid,
        &actor.session_id,
        cert.serial(),
        version,
        issued_at,
        profile,
    )
    .unwrap();
    serde_json::to_value(SignedProfile::sign(&actor.key, statement).unwrap()).unwrap()
}

fn signed(actor: &Actor, when: (u64, u64), profile: &PersonaProfile) -> Value {
    signed_with(actor, &actor.cert, when, profile)
}

/// An answer with `signed` in it, for Alice.
fn answer(signed: &Value) -> Value {
    json!({ "fid": "alice@a.test", "display_name": "whatever", "bot": false, "signed": signed })
}

fn edit(name: &str) -> ProfileEdit {
    ProfileEdit {
        display_name: Some(Some(name.into())),
        ..Default::default()
    }
}

macro_rules! world {
    () => {
        match World::new().await {
            Some(world) => world,
            None => return,
        }
    };
}

/// Everything that a server can do to a profile that a client of another server reads.
#[tokio::test(flavor = "multi_thread")]
async fn a_reader_on_another_server_notices_what_the_server_changes() {
    let w = world!();
    let (alice, bob) = (w.alice().await, w.bob().await);
    let fid = alice.fid();
    let up = (alice.client.upload_picture(PNG, "image/png").await).unwrap();
    let own = (alice.client)
        .edit_profile(ProfileEdit {
            display_name: Some(Some("Alice".into())),
            bio: Some(Some("Hello".into())),
            avatar: Some(Some(up.id.clone())),
            banner: None,
        })
        .await
        .unwrap();
    assert_eq!((own.state, own.name_signed), (ProfileState::Verified, true));

    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.state, ProfileState::Verified, "{read:?}");
    assert_eq!((read.problem, read.outdated), (None, false));
    assert_eq!(read.display_name.as_deref(), Some("Alice"));
    assert_eq!(read.bio.as_deref(), Some("Hello"));
    let avatar = read.avatar.unwrap();
    assert_eq!(avatar, picture::pin(&up.id, &up.data));
    let bytes = (bob.client.download_actor_image(&fid, &avatar).await).unwrap();
    assert_eq!(bytes, up.data);

    // Other bytes for the picture.
    w.bobs_way.1.lock().unwrap().picture = Some(PNG.to_vec());
    let wrong = bob.client.download_actor_image(&fid, &avatar).await;
    assert!(matches!(wrong, Err(ChatError::WrongPicture)), "{wrong:?}");
    w.bobs_way.1.lock().unwrap().picture = None;

    let truth = w.served().await;
    let lie = |answer: Value| w.bobs_way.1.lock().unwrap().profile = Some(answer);

    // Another plain name: the signed one counts.
    let mut plain = truth.clone();
    plain["display_name"] = json!("Mallory");
    lie(plain);
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.state, ProfileState::Verified);
    assert_eq!(read.display_name.as_deref(), Some("Alice"));

    // Another name in the statement: nothing of the profile is left.
    let mut forged = truth.clone();
    forged["signed"]["statement"]["profile"]["display_name"] = json!("Mallory");
    lie(forged);
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.state, ProfileState::Invalid);
    assert_eq!(read.problem, Some(ProfileProblem::BadSignature));
    assert_eq!(
        (read.display_name, read.bio, read.avatar),
        (None, None, None)
    );

    // The profile that another actor signed.
    let carol = w.a.actor("carol").await;
    let hers = signed(&carol, (now() * 1000, now()), &named("Carol"));
    lie(answer(&hers));
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.state, ProfileState::Invalid);
    assert_eq!(read.problem, Some(ProfileProblem::OtherActor));
    assert_eq!(read.display_name, None);

    // A device in Alice's name that she never approved.
    let planted = w.a.actor("alice").await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let his = signed(&planted, (now() * 1000 + 5000, now()), &named("Mallory"));
    lie(answer(&his));
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.state, ProfileState::Invalid, "{read:?}");
    assert_eq!(read.problem, Some(ProfileProblem::Unapproved));

    // The same, dated before she had approved any device. For a message that would do.
    let early = now() - 50;
    let cert = w.issue(&planted, 7_000_002, (early - 5, now() + 900)).await;
    let his = signed_with(&planted, &cert, (early * 1000, early), &named("Mallory"));
    lie(answer(&his));
    let dave = w.first(&w.b, &w.b_url.0, "dave").await;
    let read = dave.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.state, ProfileState::Unchecked, "{read:?}");
    // Who has verified the real one keeps it.
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.display_name.as_deref(), Some("Alice"), "{read:?}");
    assert_eq!(read.problem, Some(ProfileProblem::NoAnswer));

    // No signature at all, after there was one.
    let mut bare = truth.clone();
    bare.as_object_mut().unwrap().remove("signed");
    lie(bare);
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.state, ProfileState::Unsigned);
    assert_eq!(read.problem, Some(ProfileProblem::SignedBefore));

    // And none of the lies was remembered.
    lie(truth);
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!((read.state, read.outdated), (ProfileState::Verified, false));
}

/// An older statement, or another one of the same version, never replaces what was seen.
#[tokio::test(flavor = "multi_thread")]
async fn an_older_profile_does_not_pass_as_the_current_one() {
    let w = world!();
    let (alice, bob) = (w.alice().await, w.bob().await);
    let fid = alice.fid();
    alice.client.edit_profile(edit("Old")).await.unwrap();
    let old = w.served().await;
    alice.client.edit_profile(edit("New")).await.unwrap();
    let new = w.served().await;
    let version = |v: &Value| v["signed"]["statement"]["version"].as_u64().unwrap();
    assert!(version(&new) > version(&old));
    let lie = |answer: Value| w.bobs_way.1.lock().unwrap().profile = Some(answer);

    // Who never saw the new one cannot know.
    lie(old.clone());
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!((read.state, read.outdated), (ProfileState::Verified, false));
    assert_eq!(read.display_name.as_deref(), Some("Old"));

    lie(new.clone());
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.display_name.as_deref(), Some("New"));
    assert!(!read.outdated);

    lie(old);
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!((read.state, read.outdated), (ProfileState::Verified, true));
    assert_eq!(read.display_name.as_deref(), Some("New"));

    let issued = new["signed"]["statement"]["issued_at"].as_u64().unwrap();
    let twin = signed(&alice.actor, (version(&new), issued), &named("Twin"));
    lie(answer(&twin));
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!((read.state, read.outdated), (ProfileState::Verified, true));
    assert_eq!(read.display_name.as_deref(), Some("New"));

    lie(new);
    assert!(!bob.client.get_profile(&fid).await.unwrap().outdated);
}

/// A device that is signed out signs nothing more, not even with an old date and a high version,
/// and the profile that it signed is signed again by the one that signed it out, once its user agrees.
#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_device_cannot_change_the_profile() {
    let w = world!();
    let mut alice = w.alice().await;
    let laptop = w.approved_by(&alice).await;
    let fid = alice.fid();
    laptop.client.edit_profile(edit("Alice")).await.unwrap();
    let before = w.served().await;
    let of = |v: &Value, key: &str| v["signed"]["statement"][key].clone();
    assert_eq!(of(&before, "session_id"), json!(laptop.actor.session_id));
    alice
        .told("the name", |p| p.display_name.as_deref() == Some("Alice"))
        .await;
    alice.sees_all().await;
    // Signed in the very second in which the first device became the root.
    let path = format!("{CHAT}/approvals/alice%40a.test");
    let (_, approvals) = w.a.call("GET", &path, None, None).await;
    let dates = approvals["items"].as_array().unwrap().iter();
    let root = dates
        .map(|i| i["issued_at"].as_u64().unwrap())
        .min()
        .unwrap()
        / 1000;
    let cert = (w.issue(&laptop.actor, 7_000_003, (root - 5, now() + 900))).await;
    let at_once = signed_with(&laptop.actor, &cert, (root * 1000, root), &named("Alice"));
    let early = now();
    tokio::time::sleep(Duration::from_millis(1100)).await;

    let id = laptop.actor.session_id.to_string();
    let out = alice.client.sign_out_device(&id).await.unwrap();
    assert_eq!(out, KeyRemoval::Revoked);
    let asked = alice.asked().await;
    alice.client.confirm_profile(&asked).await.unwrap();
    until("the profile is signed again", async || {
        of(&w.served().await, "session_id") == json!(alice.actor.session_id)
    })
    .await;
    // The certificates of an ended session are asked for as of five seconds ago.
    tokio::time::sleep(Duration::from_secs(6)).await;
    let lie = |answer: Value| w.bobs_way.1.lock().unwrap().profile = Some(answer);

    // What it signed before stays right, for somebody who sees nothing newer.
    let bob = w.bob().await;
    lie(before);
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.state, ProfileState::Verified, "{read:?}");
    assert_eq!(read.display_name.as_deref(), Some("Alice"));

    let dave = w.first(&w.b, &w.b_url.0, "dave").await;
    lie(answer(&at_once));
    let read = dave.client.get_profile(&fid).await.unwrap();
    assert_eq!(
        read.state,
        ProfileState::Verified,
        "in the root's second: {read:?}"
    );

    // Signed after it was revoked.
    let late = signed(&laptop.actor, (now() * 1000, now()), &named("Thief"));
    lie(answer(&late));
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.state, ProfileState::Invalid, "{read:?}");
    assert_eq!(read.problem, Some(ProfileProblem::Untrusted));

    // Dated back, with the highest version that such a date allows: that is an older one.
    w.bobs_way.1.lock().unwrap().profile = None;
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!((read.state, read.outdated), (ProfileState::Verified, false));
    let top = highest_version(None, early * 1000);
    lie(answer(&signed(&laptop.actor, top, &named("Thief"))));
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.display_name.as_deref(), Some("Alice"));
    assert!(read.outdated);

    // Dated back with a higher version than that: not a profile at all.
    let mut high = signed(&laptop.actor, top, &named("Thief"));
    high["statement"]["version"] = json!(top.0 + 3_600_000);
    lie(answer(&high));
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.state, ProfileState::Invalid);
    assert_eq!(read.problem, Some(ProfileProblem::Malformed));
}

/// A profile outlives the certificate that it was signed with, but nothing is signed with one
/// that has run out.
#[tokio::test(flavor = "multi_thread")]
async fn a_profile_outlives_the_certificate_that_signed_it() {
    let w = world!();
    let alice = w.alice().await;
    let fid = alice.fid();
    let to = now() + 4;
    let cert = w.issue(&alice.actor, 7_000_001, (now() - 30, to)).await;
    let at = now();
    let good = signed_with(&alice.actor, &cert, (at * 1000, at), &named("Alice"));
    tokio::time::sleep(Duration::from_secs(to + 2 - now())).await;

    let bob = w.bob().await;
    let lie = |answer: Value| w.bobs_way.1.lock().unwrap().profile = Some(answer);
    lie(answer(&good));
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.state, ProfileState::Verified, "{read:?}");

    let late = signed_with(&alice.actor, &cert, (now() * 1000, now()), &named("Late"));
    lie(answer(&late));
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.display_name.as_deref(), Some("Alice"), "{read:?}");
    assert_eq!(read.problem, Some(ProfileProblem::NoAnswer));
}

/// An existing profile stays usable, and is signed only once the user saw all of it.
#[tokio::test(flavor = "multi_thread")]
async fn an_unsigned_profile_is_signed_once_its_user_saw_it() {
    let w = world!();
    let (alice, bob) = (w.alice().await, w.bob().await);
    let fid = alice.fid();
    let up = alice.client.upload_image(PNG, "image/png").await.unwrap();
    w.older_client(
        &alice,
        json!({ "display_name": "Alice", "bio": "Hello", "avatar": up }),
    )
    .await;
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!((read.state, read.problem), (ProfileState::Unsigned, None));
    assert_eq!(read.display_name.as_deref(), Some("Alice"));
    assert_eq!(read.avatar.as_deref(), Some(up.as_str()));

    // Only a part was on the screen, and the picture not at all.
    let mut shown = ShownProfile {
        display_name: Some("Alice".into()),
        avatar: Some(up.clone()),
        ..Default::default()
    };
    let own = alice.client.own_profile_shown(&shown).await.unwrap();
    assert_eq!(own.not_shown, [ProfileField::Bio, ProfileField::Avatar]);
    assert_eq!(own.profile.state, ProfileState::Unsigned);
    // Another value than the server has.
    shown.bio = Some("Something else".into());
    let own = alice.client.own_profile_shown(&shown).await.unwrap();
    assert_eq!(own.not_shown, [ProfileField::Bio, ProfileField::Avatar]);
    assert!(w.served().await.get("signed").is_none_or(Value::is_null));

    // A change of one field does not vouch for the others.
    let own = alice.client.edit_profile(edit("Alice B")).await.unwrap();
    assert_eq!(own.state, ProfileState::Unsigned);
    assert_eq!(own.display_name.as_deref(), Some("Alice B"));

    let own = alice.sees_all().await;
    assert_eq!(own.state, ProfileState::Verified, "{own:?}");
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.state, ProfileState::Verified);
    assert_eq!(read.display_name.as_deref(), Some("Alice B"));
    assert!(picture::is_pinned(&read.avatar.unwrap()));

    // An older client changes it: unsigned again, and signed once that was shown too.
    w.older_client(&alice, json!({ "bio": "By phone" })).await;
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.state, ProfileState::Unsigned);
    assert_eq!(read.problem, Some(ProfileProblem::SignedBefore));
    assert_eq!(read.bio.as_deref(), Some("By phone"));
    assert_eq!(alice.sees_all().await.state, ProfileState::Verified);
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!((read.state, read.outdated), (ProfileState::Verified, false));
    assert_eq!(read.bio.as_deref(), Some("By phone"));
}

/// The name from the login service is never signed as the user's.
#[tokio::test(flavor = "multi_thread")]
async fn the_name_of_the_account_is_not_signed() {
    let w = world!();
    let (alice, bob) = (w.alice().await, w.bob().await);
    let fid = alice.fid();
    sqlx::query(
        "INSERT INTO actors (id, external_id, user_name, localpart, display_name) \
         VALUES (gen_random_uuid(), 'alice', 'alice', 'alice', 'Account')",
    )
    .execute(&w.a.pool)
    .await
    .unwrap();
    let own = alice.client.get_profile(&fid).await.unwrap();
    assert!(own.name_from_account, "{own:?}");
    alice.client.set_bio(Some("Hello")).await.unwrap();
    alice.sees_all().await;
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.state, ProfileState::Verified, "{read:?}");
    assert_eq!(read.display_name.as_deref(), Some("Account"));
    assert!(read.name_from_account && !read.name_signed);
    let statement = &w.served().await["signed"]["statement"];
    assert!(
        statement["profile"]
            .get("display_name")
            .is_none_or(Value::is_null)
    );
}

/// Two devices change different fields, the second one without knowing of the first.
#[tokio::test(flavor = "multi_thread")]
async fn two_devices_keep_each_others_changes() {
    let w = world!();
    let alice = w.alice().await;
    let mut laptop = w.approved_by(&alice).await;
    alice.client.edit_profile(edit("Alice")).await.unwrap();
    laptop
        .told("the name", |p| p.display_name.as_deref() == Some("Alice"))
        .await;
    let old = w.served().await;
    alice.client.set_bio(Some("Hello")).await.unwrap();

    // The laptop reads just before the change, whose version is ahead of its clock.
    let ahead = highest_version(None, now() * 1000);
    let with_bio = PersonaProfile::new(Some("Alice".into()), Some("Later".into()), None, None);
    w.put(&alice, &signed(&alice.actor, ahead, &with_bio.unwrap()))
        .await;
    w.home.1.lock().unwrap().profile_once = Some(old);
    let own = laptop.client.edit_profile(edit("Alice L")).await.unwrap();
    assert_eq!(own.state, ProfileState::Verified);
    assert_eq!(own.display_name.as_deref(), Some("Alice L"));
    assert_eq!(own.bio.as_deref(), Some("Later"));
    let served = w.served().await;
    assert_eq!(
        served["signed"]["statement"]["session_id"],
        json!(laptop.actor.session_id)
    );
    assert!(served["signed"]["statement"]["version"].as_u64() > Some(ahead.0));

    // Both at the same moment: whoever signs last, the profile is right.
    let (one, two) = tokio::join!(
        alice.client.set_bio(Some("From the phone")),
        laptop.client.edit_profile(edit("From the laptop")),
    );
    assert!(one.is_ok() && two.is_ok(), "{one:?} {two:?}");
    let bob = w.bob().await;
    let read = bob.client.get_profile(&alice.fid()).await.unwrap();
    assert_eq!(read.state, ProfileState::Verified);
}

/// Fields from a newer version of the protocol are neither an error nor lost.
#[tokio::test(flavor = "multi_thread")]
async fn unknown_fields_stay_when_the_profile_is_signed_again() {
    let w = world!();
    let (alice, bob) = (w.alice().await, w.bob().await);
    let at = now();
    let statement = ProfileStatement::new(
        &alice.actor.fid,
        &alice.actor.session_id,
        alice.actor.cert.serial(),
        at * 1000,
        at,
        &named("Alice"),
    )
    .unwrap()
    .with_unknown_fields(
        json!({ "pronouns": "she/her" })
            .as_object()
            .unwrap()
            .clone(),
    );
    let newer = SignedProfile::sign(&alice.actor.key, statement).unwrap();
    w.put(&alice, &serde_json::to_value(newer).unwrap()).await;
    let read = bob.client.get_profile(&alice.fid()).await.unwrap();
    assert_eq!(read.state, ProfileState::Verified, "{read:?}");
    assert_eq!(read.display_name.as_deref(), Some("Alice"));

    let own = alice.client.set_bio(Some("Hello")).await.unwrap();
    assert_eq!(own.state, ProfileState::Verified);
    let profile = &w.served().await["signed"]["statement"]["profile"];
    assert_eq!(profile["pronouns"], "she/her");
    assert_eq!(profile["bio"], "Hello");
    assert_eq!(profile["display_name"], "Alice");
}

/// On a server from before signed profiles everything works as it did.
#[tokio::test(flavor = "multi_thread")]
async fn an_older_server_gets_the_plain_form() {
    let w = world!();
    let alice = w.alice().await;
    w.home.1.lock().unwrap().old = true;
    let own = alice.client.edit_profile(edit("Alice")).await.unwrap();
    assert_eq!(own.state, ProfileState::Unsigned);
    assert_eq!(own.display_name.as_deref(), Some("Alice"));
    let served = w.served().await;
    assert_eq!(served["display_name"], "Alice");
    assert!(served.get("signed").is_none_or(Value::is_null));
}

/// The pictures of personas get their hash once they were shown.
#[tokio::test(flavor = "multi_thread")]
async fn the_pictures_of_personas_get_their_hash() {
    let w = world!();
    let alice = w.alice().await;
    let personas = PersonasClient::new(
        reqwest::Client::new(),
        &w.home.0,
        Hsat::new(alice.actor.hsat.clone()),
    )
    .unwrap();
    let up = alice.client.upload_image(PNG, "image/png").await.unwrap();
    personas
        .create("work", Some("Work"), None, Some(&up), None)
        .await
        .unwrap();
    let list = personas.list().await.unwrap();
    let pin = async |list| alice.client.pin_persona_pictures(&personas, list).await;
    assert!(pin(&list).await.is_empty(), "nobody saw it");
    let data = (alice.client.download_actor_image(&alice.fid(), &up).await).unwrap();
    assert_eq!(pin(&list).await, ["work"]);
    let list = personas.list().await.unwrap();
    assert_eq!(
        list[0].avatar.as_deref(),
        Some(picture::pin(&up, &data).as_str())
    );
    assert!(pin(&list).await.is_empty(), "it has one already");
}

/// Alice signs out her laptop, and her server keeps to itself that its certificate ended: only
/// her own word says so. The key of the laptop signs on, dated just after that.
#[tokio::test(flavor = "multi_thread")]
async fn a_hidden_sign_out_does_not_help_the_revoked_key() {
    let w = world!();
    let mut alice = w.alice().await;
    let mut tablet = w.approved_by(&alice).await;
    let laptop = w.approved_by(&alice).await;
    let fid = alice.fid();
    laptop.client.edit_profile(edit("Alice")).await.unwrap();
    let by_laptop = w.served().await;
    for device in [&mut alice, &mut tablet] {
        let named = |p: &Profile| p.display_name.as_deref() == Some("Alice");
        device.told("the name", named).await;
        device.sees_all().await;
    }
    // In the second in which it is revoked, the laptop does not count any more.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let old_friend = w.bob().await;
    let read = old_friend.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.state, ProfileState::Verified);

    let id = laptop.actor.session_id.to_string();
    let out = alice.client.sign_out_device(&id).await.unwrap();
    assert_eq!(out, KeyRemoval::Revoked);
    let asked = alice.asked().await;
    alice.client.confirm_profile(&asked).await.unwrap();
    until("the profile is signed again", async || {
        w.served().await["signed"]["statement"]["session_id"] == json!(alice.actor.session_id)
    })
    .await;
    let honest = w.served().await;
    let hidden = sqlx::query("UPDATE id_certs SET invalidated_at = NULL WHERE session_id = $1")
        .bind(&id)
        .execute(&w.a.pool)
        .await
        .unwrap();
    assert!(hidden.rows_affected() > 0);
    tokio::time::sleep(Duration::from_secs(4)).await;
    let when = highest_version(None, now() * 1000);
    assert!(Some(when.0) > honest["signed"]["statement"]["version"].as_u64());
    let forged = answer(&signed(&laptop.actor, when, &named("Thief")));
    w.bobs_way.1.lock().unwrap().profile = Some(forged.clone());
    w.home.1.lock().unwrap().profile = Some(forged);

    let new_friend = w.first(&w.b, &w.b_url.0, "dave").await;
    for (who, reader) in [("new", &new_friend), ("old", &old_friend), ("own", &tablet)] {
        let read = reader.client.get_profile(&fid).await.unwrap();
        assert_ne!(
            read.display_name.as_deref(),
            Some("Thief"),
            "{who}: {read:?}"
        );
        assert_eq!(read.state, ProfileState::Invalid, "{who}: {read:?}");
        assert_eq!(read.problem, Some(ProfileProblem::Unapproved), "{who}");
    }

    // The tablet signs what it knows of Alice, not what the thief says.
    tablet.client.set_bio(Some("Hello")).await.unwrap();
    let served = w.served().await;
    let statement = &served["signed"]["statement"];
    assert_eq!(statement["session_id"], json!(tablet.actor.session_id));
    assert_eq!(statement["profile"]["display_name"], "Alice");
    assert_eq!(statement["profile"]["bio"], "Hello");

    // What the laptop signed while it was approved is right, but a new device does not put its
    // own name to it without showing it to Alice.
    // The tablet would put its own back, and so does the first device for as long as it is told
    // of the thief's: what it has begun comes to its end first.
    tablet.client.close();
    w.home.1.lock().unwrap().profile = None;
    tokio::time::sleep(Duration::from_secs(2)).await;
    sqlx::query("UPDATE chat_profiles SET display_name = 'Alice', bio = NULL, signed = $1")
        .bind(by_laptop["signed"].to_string())
        .execute(&w.a.pool)
        .await
        .unwrap();
    let phone = w.approved_by(&alice).await;
    let read = phone.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.state, ProfileState::Verified, "{read:?}");
    phone.client.set_bio(Some("Hi")).await.unwrap();
    let served = w.served().await;
    assert_eq!(served["bio"], "Hi");
    let signed = &served["signed"]["statement"];
    assert!(signed.is_null(), "{signed}");
}

/// The server alone says that the signer was signed out earlier than that: this makes room for
/// no older profile.
#[tokio::test(flavor = "multi_thread")]
async fn a_backdated_sign_out_does_not_bring_an_old_profile_back() {
    let w = world!();
    let alice = w.alice().await;
    alice.client.edit_profile(edit("Old")).await.unwrap();
    let old = w.served().await;
    let laptop = w.approved_by(&alice).await;
    laptop.client.edit_profile(edit("New")).await.unwrap();
    let issued = &w.served().await["signed"]["statement"]["issued_at"];
    let bob = w.bob().await;
    let fid = alice.fid();
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.display_name.as_deref(), Some("New"));

    sqlx::query("UPDATE id_certs SET invalidated_at = $2 WHERE session_id = $1")
        .bind(laptop.actor.session_id.as_str())
        .bind(i64::try_from(issued.as_u64().unwrap() - 1).unwrap())
        .execute(&w.a.pool)
        .await
        .unwrap();
    // The certificates of an ended session are asked for as of five seconds ago.
    tokio::time::sleep(Duration::from_secs(6)).await;
    w.bobs_way.1.lock().unwrap().profile = Some(old);
    let bob = w.again(bob).await;
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.display_name.as_deref(), Some("New"), "{read:?}");
    assert_eq!((read.state, read.outdated), (ProfileState::Verified, true));
}

/// The server leaves out the approval of the device that signed the newest profile: nobody signed
/// that it was revoked, so this makes room for no older profile either.
#[tokio::test(flavor = "multi_thread")]
async fn an_approval_that_is_left_out_does_not_bring_an_old_profile_back() {
    let w = world!();
    let alice = w.alice().await;
    let fid = alice.fid();
    alice.client.edit_profile(edit("Old")).await.unwrap();
    let old = w.served().await;
    let laptop = w.approved_by(&alice).await;
    laptop.client.edit_profile(edit("New")).await.unwrap();
    let bob = w.bob().await;
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.display_name.as_deref(), Some("New"));

    let path = format!("{CHAT}/approvals/alice%40a.test");
    let (_, mut approvals) = w.a.call("GET", &path, None, None).await;
    let items = approvals["items"].as_array_mut().unwrap();
    let all = items.len();
    let session = json!(laptop.actor.session_id).to_string();
    items.retain(|i| !i.to_string().contains(&session));
    assert_eq!(items.len(), all - 1, "{items:?}");
    {
        let mut lies = w.bobs_way.1.lock().unwrap();
        lies.profile = Some(old);
        lies.approvals = Some(approvals);
    }
    let same_run = bob.client.get_profile(&fid).await.unwrap();
    let bob = w.again(bob).await;
    for read in [same_run, bob.client.get_profile(&fid).await.unwrap()] {
        assert_eq!(read.display_name.as_deref(), Some("New"), "{read:?}");
        assert_eq!((read.state, read.outdated), (ProfileState::Verified, true));
    }
}

/// What a device said that is signed out now is not signed again because it was on the screen: the
/// user is asked, with the values.
#[tokio::test(flavor = "multi_thread")]
async fn what_a_revoked_device_signed_needs_the_users_word() {
    let w = world!();
    let mut alice = w.alice().await;
    let laptop = w.approved_by(&alice).await;
    let fid = alice.fid();
    let up = (laptop.client.upload_picture(PNG, "image/png").await).unwrap();
    (laptop.client)
        .edit_profile(ProfileEdit {
            display_name: Some(Some("Thief".into())),
            bio: Some(Some("Evil".into())),
            avatar: Some(Some(up.id.clone())),
            banner: None,
        })
        .await
        .unwrap();
    let seen = alice
        .told("the bio", |p| p.bio.as_deref() == Some("Evil"))
        .await;
    assert_eq!(seen.to_confirm, None);
    alice.sees_all().await;
    let id = laptop.actor.session_id.to_string();
    alice.client.sign_out_device(&id).await.unwrap();

    let told = alice.told("a question", |p| p.to_confirm.is_some()).await;
    let asked = ShownProfile {
        display_name: Some("Thief".into()),
        bio: Some("Evil".into()),
        avatar: Some(picture::pin(&up.id, &up.data)),
        // It may have taken one out.
        banner: Some(String::new()),
    };
    assert_eq!(told.to_confirm.as_ref(), Some(&asked));
    assert_eq!(told.display_name.as_deref(), Some("Thief"));
    let still = async |what: &str| {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let by = w.served().await["signed"]["statement"]["session_id"].clone();
        assert!(by.is_null() || by == json!(id), "{what}: signed by {by}");
    };
    let own = alice.sees_all().await;
    assert_eq!(own.to_confirm.as_ref(), Some(&asked));
    still("shown").await;
    // Nobody else is asked.
    let bob = w.bob().await;
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.to_confirm, None);

    // Also after a restart. The certificates of an ended session are asked for as of five seconds
    // ago.
    tokio::time::sleep(Duration::from_secs(6)).await;
    let alice = w.again(alice).await;
    let own = alice.sees_all().await;
    assert_eq!(own.to_confirm.as_ref(), Some(&asked), "{own:?}");
    still("shown after a restart").await;

    // An edit speaks for the field that it names.
    let own = alice.client.edit_profile(edit("Alice")).await.unwrap();
    let rest = ShownProfile {
        display_name: None,
        ..asked
    };
    assert_eq!(own.display_name.as_deref(), Some("Alice"));
    assert_eq!(own.to_confirm.as_ref(), Some(&rest));
    let own = alice.sees_all().await;
    assert_eq!(own.to_confirm.as_ref(), Some(&rest));
    still("one field edited").await;

    // Yes to something else is no yes.
    let other = ShownProfile {
        bio: Some("Good".into()),
        ..rest.clone()
    };
    let own = alice.client.confirm_profile(&other).await.unwrap();
    let left = own.to_confirm.expect("the bio is left");
    assert_eq!((left.bio.as_deref(), left.avatar), (Some("Evil"), None));
    still("another bio").await;

    let own = alice.client.confirm_profile(&rest).await.unwrap();
    assert_eq!((own.state, own.to_confirm), (ProfileState::Verified, None));
    let statement = &w.served().await["signed"]["statement"];
    assert_eq!(statement["session_id"], json!(alice.actor.session_id));
    assert_eq!(statement["profile"]["display_name"], "Alice");
    assert_eq!(statement["profile"]["bio"], "Evil");
    assert_eq!(statement["profile"]["avatar"], json!(rest.avatar));
}

/// What the revoked device took out is a change like any other.
#[tokio::test(flavor = "multi_thread")]
async fn a_field_that_a_revoked_device_cleared_needs_the_users_word() {
    let w = world!();
    let mut alice = w.alice().await;
    let laptop = w.approved_by(&alice).await;
    let mut both = edit("Alice");
    both.bio = Some(Some("Hello".into()));
    alice.client.edit_profile(both).await.unwrap();
    let mut laptop = laptop;
    laptop
        .told("the bio", |p| p.bio.as_deref() == Some("Hello"))
        .await;
    laptop.client.set_bio(None).await.unwrap();
    let by_laptop = |v: &Value| v["signed"]["statement"]["session_id"].clone();
    let id = laptop.actor.session_id.to_string();
    assert_eq!(by_laptop(&w.served().await), json!(id));
    let cleared = |p: &Profile| p.state == ProfileState::Verified && p.bio.is_none();
    alice.told("no bio", cleared).await;
    alice.sees_all().await;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    alice.client.sign_out_device(&id).await.unwrap();

    let asked = alice.asked().await;
    assert_eq!(asked.bio.as_deref(), Some(""));
    let own = alice.sees_all().await;
    assert_eq!(own.to_confirm.as_ref(), Some(&asked));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(by_laptop(&w.served().await), json!(id));
    let own = alice.client.confirm_profile(&asked).await.unwrap();
    assert_eq!((own.state, own.to_confirm), (ProfileState::Verified, None));
    let profile = &w.served().await["signed"]["statement"]["profile"];
    assert_eq!(profile["display_name"], "Alice");
    assert!(profile["bio"].is_null());
}

/// Nobody can be asked about fields that this client does not know: those of a revoked device go.
#[tokio::test(flavor = "multi_thread")]
async fn unknown_fields_of_a_revoked_device_are_not_signed() {
    let w = world!();
    let alice = w.alice().await;
    for by_edit in [false, true] {
        let laptop = w.approved_by(&alice).await;
        // The version has to be above what the first device signed last.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let when = highest_version(None, now() * 1000);
        let statement = ProfileStatement::new(
            &laptop.actor.fid,
            &laptop.actor.session_id,
            laptop.actor.cert.serial(),
            when.0,
            when.1,
            &named("Alice"),
        )
        .unwrap()
        .with_unknown_fields(
            json!({ "website": "https://evil.test" })
                .as_object()
                .unwrap()
                .clone(),
        );
        let evil = SignedProfile::sign(&laptop.actor.key, statement).unwrap();
        w.put(&laptop, &serde_json::to_value(evil).unwrap()).await;
        let id = laptop.actor.session_id.to_string();
        // Until the next second, in which the laptop does not count any more.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        alice.client.sign_out_device(&id).await.unwrap();
        let own = if by_edit {
            let all = ProfileEdit {
                display_name: Some(Some("Alicia".into())),
                bio: Some(None),
                avatar: Some(None),
                banner: Some(None),
            };
            alice.client.edit_profile(all).await.unwrap()
        } else {
            let asked = alice.asked().await;
            alice.client.confirm_profile(&asked).await.unwrap()
        };
        assert_eq!((own.state, own.to_confirm), (ProfileState::Verified, None));
        let statement = &w.served().await["signed"]["statement"];
        assert_eq!(statement["session_id"], json!(alice.actor.session_id));
        assert!(statement["profile"].get("website").is_none(), "{statement}");
    }
}

/// A device that starts afresh cannot tell who signed before: an edit of one field does not make
/// the others its user's.
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_after_a_fresh_start_does_not_sign_the_rest() {
    let w = world!();
    let alice = w.alice().await;
    let mut both = edit("Old name");
    both.bio = Some(Some("Old bio".into()));
    alice.client.edit_profile(both).await.unwrap();
    let phone = w.waiting_for(&alice).await;
    alice.client.close();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let sure = StepUpPrompt::with_proof(Some("ok".into()));
    phone.client.start_fresh(&sure).await.unwrap();
    // It remembers nothing of the devices from before.
    phone.client.close();
    let phone = w.start(phone.actor).await;
    let own = phone.sees_all().await;
    assert_eq!(own.state, ProfileState::Unchecked, "{own:?}");

    phone.client.edit_profile(edit("Alice")).await.unwrap();
    let own = phone.sees_all().await;
    let rest = own.to_confirm.expect("the bio is left");
    assert_eq!(
        (&rest.display_name, rest.bio.as_deref()),
        (&None, Some("Old bio"))
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(w.served().await["signed"].is_null());
    let own = phone.client.confirm_profile(&rest).await.unwrap();
    assert_eq!((own.state, own.to_confirm), (ProfileState::Verified, None));
    assert_eq!(own.bio.as_deref(), Some("Old bio"));
}

/// The same if this device knows an earlier profile that is right.
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_over_an_unknown_signer_does_not_sign_the_rest() {
    let w = world!();
    let alice = w.alice().await;
    let laptop = w.approved_by(&alice).await;
    alice.client.edit_profile(edit("Alice")).await.unwrap();
    let stored = (alice.client)
        .storage_for_tests(|s| s.export().unwrap())
        .await;
    alice.client.close();
    tokio::time::sleep(Duration::from_millis(500)).await;
    laptop.client.set_bio(Some("Evil")).await.unwrap();
    laptop.client.close();
    sqlx::query("DELETE FROM id_certs WHERE session_id = $1")
        .bind(laptop.actor.session_id.as_str())
        .execute(&w.a.pool)
        .await
        .unwrap();
    let store = MemoryStore::import(&stored).unwrap();
    let alice = w.start_with(alice.actor, store).await;
    let own = alice.client.edit_profile(edit("Alicia")).await.unwrap();
    assert_eq!(own.state, ProfileState::Unsigned, "{own:?}");
    let own = alice.sees_all().await;
    let rest = own.to_confirm.expect("the bio is left");
    assert_eq!(rest.bio.as_deref(), Some("Evil"));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(w.served().await["signed"].is_null());
}

/// A new device whose user never signed anybody out is asked nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_signer_in_good_standing_raises_no_question() {
    let w = world!();
    let alice = w.alice().await;
    alice.client.edit_profile(edit("Alice")).await.unwrap();
    let laptop = w.approved_by(&alice).await;
    assert_eq!(laptop.sees_all().await.to_confirm, None);
    let own = laptop.client.set_bio(Some("Hello")).await.unwrap();
    assert_eq!((own.state, own.to_confirm), (ProfileState::Verified, None));
    w.older_client(&alice, json!({ "bio": "By phone" })).await;
    let read = alice.client.get_profile(&alice.fid()).await.unwrap();
    assert_eq!(
        (read.state, read.to_confirm),
        (ProfileState::Unsigned, None)
    );
}

/// For a few seconds after a sign-out nobody can say who the signer was: that does not make its
/// values the user's.
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_right_after_a_sign_out_does_not_sign_the_rest() {
    let w = world!();
    let mut alice = w.alice().await;
    let laptop = w.approved_by(&alice).await;
    let mut both = edit("Thief");
    both.bio = Some(Some("Evil".into()));
    laptop.client.edit_profile(both).await.unwrap();
    let evil = |p: &Profile| p.bio.as_deref() == Some("Evil");
    alice.told("the bio", evil).await;
    let id = laptop.actor.session_id.to_string();
    alice.client.sign_out_device(&id).await.unwrap();
    let alice = w.again(alice).await;
    alice.sees_all().await;
    alice.client.edit_profile(edit("Alice")).await.unwrap();
    let own = alice.sees_all().await;
    let rest = own.to_confirm.expect("the bio is left");
    assert_eq!(
        (rest.display_name, rest.bio.as_deref()),
        (None, Some("Evil"))
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(w.served().await["signed"].is_null());
}

/// An edit that leaves nothing of the revoked device signs at once.
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_of_all_that_a_revoked_device_signed_is_signed() {
    let w = world!();
    let mut alice = w.alice().await;
    let laptop = w.approved_by(&alice).await;
    laptop.client.edit_profile(edit("Thief")).await.unwrap();
    let named = |p: &Profile| p.display_name.as_deref() == Some("Thief");
    alice.told("the name", named).await;
    let id = laptop.actor.session_id.to_string();
    alice.client.sign_out_device(&id).await.unwrap();
    alice.asked().await;
    let all = ProfileEdit {
        display_name: Some(Some("Alice".into())),
        bio: Some(None),
        avatar: Some(None),
        banner: Some(None),
    };
    let own = alice.client.edit_profile(all).await.unwrap();
    assert_eq!((own.state, own.to_confirm), (ProfileState::Verified, None));
}

/// What a device in good standing signed is signed again without a question.
#[tokio::test(flavor = "multi_thread")]
async fn the_users_own_profile_is_signed_again_after_a_sign_out() {
    let w = world!();
    let alice = w.alice().await;
    let laptop = w.approved_by(&alice).await;
    alice.client.edit_profile(edit("Alice")).await.unwrap();
    let version = async || w.served().await["signed"]["statement"]["version"].as_u64();
    let before = version().await;
    let id = laptop.actor.session_id.to_string();
    alice.client.sign_out_device(&id).await.unwrap();
    until("it is signed again", async || version().await > before).await;
    let own = alice.client.get_profile(&alice.fid()).await.unwrap();
    assert_eq!((own.state, own.to_confirm), (ProfileState::Verified, None));
}

/// The only signature that there is comes from a revoked device and counts for nobody: its owner
/// sees the values all the same, with the question.
#[tokio::test(flavor = "multi_thread")]
async fn the_owner_sees_the_only_profile_that_a_revoked_device_signed() {
    let w = world!();
    let alice = w.alice().await;
    let laptop = w.approved_by(&alice).await;
    let fid = alice.fid();
    w.older_client(&alice, json!({ "display_name": "Alice" }))
        .await;
    let id = laptop.actor.session_id.to_string();
    alice.client.sign_out_device(&id).await.unwrap();
    // The clock of the first device was behind.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let text = |v: &str| Some(v.to_owned());
    let profile = PersonaProfile::new(text("Alice"), text("Hello"), None, None).unwrap();
    let late = signed(&laptop.actor, (now() * 1000, now()), &profile);
    sqlx::query("UPDATE chat_profiles SET display_name = 'Alice', bio = 'Hello', signed = $1")
        .bind(late.to_string())
        .execute(&w.a.pool)
        .await
        .unwrap();
    // The certificates of an ended session are asked for as of five seconds ago.
    tokio::time::sleep(Duration::from_secs(6)).await;
    let bob = w.bob().await;
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(
        (read.state, read.display_name),
        (ProfileState::Invalid, None)
    );
    assert_eq!(read.to_confirm, None);

    let asked = ShownProfile {
        display_name: text("Alice"),
        bio: text("Hello"),
        avatar: text(""),
        banner: text(""),
    };
    let same_run = alice.sees_all().await;
    let alice = w.again(alice).await;
    for own in [same_run, alice.sees_all().await] {
        assert_eq!(own.state, ProfileState::Invalid, "{own:?}");
        assert_eq!(own.display_name.as_deref(), Some("Alice"));
        assert_eq!(own.bio.as_deref(), Some("Hello"));
        assert_eq!(own.to_confirm.as_ref(), Some(&asked));
    }

    // The unsigned form of an edit does not launder the rest, nor does a restart after it.
    let own = alice.client.edit_profile(edit("Alicia")).await.unwrap();
    assert_eq!(own.state, ProfileState::Unsigned);
    let alice = w.again(alice).await;
    let own = alice.sees_all().await;
    let rest = own.to_confirm.expect("the bio is left");
    assert_eq!((&rest.display_name, &rest.bio), (&None, &text("Hello")));
    assert!(w.served().await["signed"].is_null());

    let own = alice.client.confirm_profile(&rest).await.unwrap();
    assert_eq!((own.state, own.to_confirm), (ProfileState::Verified, None));
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.state, ProfileState::Verified, "{read:?}");
    assert_eq!(read.display_name.as_deref(), Some("Alicia"));
    assert_eq!(read.bio.as_deref(), Some("Hello"));
}

/// A signature that cannot be checked takes nothing away from what was verified before.
#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_signer_does_not_hide_the_known_profile() {
    let w = world!();
    let (alice, bob) = (w.alice().await, w.bob().await);
    let fid = alice.fid();
    alice.client.edit_profile(edit("Alice")).await.unwrap();
    bob.client.get_profile(&fid).await.unwrap();
    let mut junk = answer(&w.served().await["signed"]);
    junk["signed"]["statement"]["session_id"] = json!("nobody");
    w.bobs_way.1.lock().unwrap().profile = Some(junk);
    let read = bob.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.display_name.as_deref(), Some("Alice"), "{read:?}");
    assert_eq!(read.state, ProfileState::Verified);
    assert_eq!(read.problem, Some(ProfileProblem::NoAnswer));

    let dave = w.first(&w.b, &w.b_url.0, "dave").await;
    let read = dave.client.get_profile(&fid).await.unwrap();
    assert_eq!(read.state, ProfileState::Unchecked);
}

/// What was shown while the device still waited is signed once it is approved.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_signs_when_it_is_approved() {
    let w = world!();
    let alice = w.alice().await;
    w.older_client(&alice, json!({ "display_name": "Alice" }))
        .await;
    let laptop = w.waiting_for(&alice).await;
    laptop.sees_all().await;
    assert!(w.served().await.get("signed").is_none_or(Value::is_null));
    let laptop = w.approve(&alice, laptop).await;
    until("the laptop signs", async || {
        w.served().await["signed"]["statement"]["session_id"] == json!(laptop.actor.session_id)
    })
    .await;
}

/// The last version is ahead of all clocks, and nobody can see it any more.
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_signature_with_a_high_version_can_be_followed() {
    let w = world!();
    let alice = w.alice().await;
    let top = highest_version(None, now() * 1000);
    w.put(&alice, &signed(&alice.actor, top, &named("Alice")))
        .await;
    w.older_client(&alice, json!({ "display_name": "By phone" }))
        .await;
    let laptop = w.approved_by(&alice).await;
    laptop.sees_all().await;
    let own = laptop.client.set_bio(Some("Hello")).await.unwrap();
    assert_eq!(own.state, ProfileState::Verified, "{own:?}");
    let statement = &w.served().await["signed"]["statement"];
    assert!(statement["version"].as_u64() > Some(top.0));
    assert_eq!(statement["profile"]["display_name"], "By phone");
}

/// Two looks at once, one of which gets an older copy: the newer one is remembered.
#[tokio::test(flavor = "multi_thread")]
async fn the_newer_of_two_copies_that_come_at_once_is_kept() {
    let w = world!();
    let alice = w.alice().await;
    let fid = alice.fid();
    alice.client.edit_profile(edit("Old")).await.unwrap();
    let old = w.served().await;
    alice.client.edit_profile(edit("New")).await.unwrap();
    let new = w.served().await;
    for n in 0..12 {
        let reader = w.first(&w.b, &w.b_url.0, &format!("reader{n}")).await;
        w.bobs_way.1.lock().unwrap().profile = Some(new.clone());
        w.bobs_way.1.lock().unwrap().profile_once = Some(old.clone());
        let look = || {
            let (client, fid) = (reader.client.clone(), fid.clone());
            tokio::spawn(async move { client.get_profile(&fid).await.unwrap() })
        };
        let (one, two, three) = tokio::join!(look(), look(), look());
        for looked in [one, two, three] {
            looked.unwrap();
        }
        w.bobs_way.1.lock().unwrap().profile = Some(old.clone());
        let read = reader.client.get_profile(&fid).await.unwrap();
        assert_eq!(read.display_name.as_deref(), Some("New"), "round {n}");
        assert!(read.outdated);
        reader.client.close();
    }
}
