// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Signing out devices and reporting them lost, against two real servers: Alice's devices live
//! on a.test, her contact Bob on b.test, which hosts their community. Needs
//! `HARMONY_TEST_DATABASE_URL`.

#![allow(
    clippy::large_futures,
    clippy::struct_excessive_bools,
    clippy::struct_field_names,
    clippy::too_many_lines
)]

#[path = "../../harmony-server/tests/fed_support/mod.rs"]
mod fed_support;

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::response::IntoResponse as _;
use fed_support::{Actor, Mesh, Node};
use harmony_client::certs::HttpCertResolver;
use harmony_client::chat::{
    ChatClient, ChatClientConfig, ChatError, ChatErrorCode, ChatEvents, Event, KeyRemoval,
    LostBackup, NewInvite, SignedOutTrace, StaticTokenSource, set_request_key_wait, signed_out_by,
};
use harmony_client::login::{Hsat, SessionAnswer, SessionsClient, StepUpPrompt};
use harmony_core::certs::IdCsr;
use harmony_core::keys::SigningKey;
use harmony_e2ee::approval::{ApprovalSet, Revocation, Statements, View};
use harmony_e2ee::{MemoryStore, Storage as _};
use harmony_server::chat::{ChatServices, HeaderSensitive, extension_with_handle};
use harmony_server::federation::FederatedCerts;
use harmony_server::repo::ServiceRepo;
use serde_json::Value;
use sqlx::PgPool;

const WAIT: Duration = Duration::from_secs(30);

/// What a server does differently for whoever reaches it at one address.
#[derive(Default)]
struct Knobs {
    /// Leaves revocations out of what it serves.
    withholds: bool,
    /// Does not say that it takes revocations and serves every statement ever stored, also from
    /// before the newest root, as before revocations existed.
    old: bool,
    /// Where the statements are stored.
    pool: Option<PgPool>,
    /// Does not answer who asks for approvals.
    silent: bool,
    /// Fails to store revocations.
    refuses: bool,
    /// How many revocations it says are made from an old list.
    stale: usize,
    /// Never answers who brings a revocation.
    hangs: bool,
    /// Never answers who signs out.
    hangs_at_logout: bool,
    /// How long it takes to answer who brought a revocation, once that is stored.
    late_answer: Duration,
    /// Lets nobody take a device out of its groups.
    keeps_devices: bool,
    /// How often approvals were asked for.
    asked: usize,
    /// How many revocations it was brought.
    brought: usize,
    /// How many times it fails to answer who asks for approvals once it was brought a revocation.
    forgets: usize,
    /// The next request with this method and path fails: before (`false`) or after the server did
    /// what it asks for. A path that ends in `/` stands for all below it.
    fail: Option<(&'static str, &'static str, bool)>,
    /// Leaves out so many of the newest statements until a revocation is brought.
    behind: usize,
    /// Leaves the first record out of what is in a backup.
    short_lists: bool,
    /// Takes no application messages.
    mute: bool,
    /// How long it thinks about each question for the certificates of an actor.
    slow_certs: Duration,
    /// Fails to answer them.
    no_certs: bool,
    /// What was sent to the key backup: the path and the body.
    vault_writes: Vec<(String, Value)>,
    /// How many application messages each group was brought.
    messages: HashMap<String, usize>,
}

/// Stands in [`Knobs::vault_writes`] where a revocation was stored.
const REVOKED: &str = "revoked";

type SharedKnobs = Arc<Mutex<Knobs>>;

async fn turned(
    axum::extract::State(knobs): axum::extract::State<SharedKnobs>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let path = req.uri().path().to_owned();
    let mut req = req;
    let short = path.split_once("/v0").map_or("", |(_, p)| p).to_owned();
    if short.starts_with("/vault") && req.method() != "GET" {
        let (parts, body) = req.into_parts();
        let raw = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        let sent = serde_json::from_slice(&raw).unwrap_or_default();
        (knobs.lock().unwrap().vault_writes).push((short.clone(), sent));
        req = axum::extract::Request::from_parts(parts, raw.into());
    }
    let fails = {
        let mut k = knobs.lock().unwrap();
        let hit = k.fail.filter(|(method, at, _)| {
            req.method() == *method
                && (short == *at || (at.ends_with('/') && short.starts_with(at)))
        });
        if hit.is_some() {
            k.fail = None;
        }
        hit
    };
    if let Some((_, _, after)) = fails {
        if after {
            assert!(next.run(req).await.status().is_success(), "{short}");
        }
        return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if path.ends_with("/auth/logout") && knobs.lock().unwrap().hangs_at_logout {
        tokio::time::sleep(Duration::from_mins(5)).await;
    }
    if path.contains("/idcert/actor/") {
        let pause = knobs.lock().unwrap().slow_certs;
        tokio::time::sleep(pause).await;
        if knobs.lock().unwrap().no_certs {
            return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    }
    if path.ends_with("/messages") && path.contains("/mls/") && knobs.lock().unwrap().mute {
        return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if req.method() == "POST" && path.ends_with("/me/approvals") {
        let mut revokes = false;
        let (parts, body) = req.into_parts();
        let raw = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        if String::from_utf8_lossy(&raw).contains("\"revoked\"") {
            revokes = true;
            let (refuses, hangs, stale) = {
                let mut k = knobs.lock().unwrap();
                k.brought += 1;
                let stale = k.stale > 0;
                k.stale = k.stale.saturating_sub(1);
                (k.refuses, k.hangs, stale)
            };
            if stale {
                let code = serde_json::json!({ "code": "STALE_APPROVALS", "message": "old" });
                let body = axum::Json(serde_json::json!({ "error": code }));
                return (axum::http::StatusCode::CONFLICT, body).into_response();
            }
            if hangs {
                tokio::time::sleep(Duration::from_mins(5)).await;
            }
            if refuses {
                return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
        }
        let answer = next
            .run(axum::extract::Request::from_parts(parts, raw.into()))
            .await;
        if revokes && answer.status().is_success() {
            let late = {
                let mut k = knobs.lock().unwrap();
                k.vault_writes.push((REVOKED.to_owned(), Value::Null));
                k.late_answer
            };
            tokio::time::sleep(late).await;
        }
        return answer;
    }
    if req.method() == "POST"
        && let Some(group) = path
            .split_once("/mls/groups/")
            .and_then(|(_, rest)| rest.strip_suffix("/messages"))
    {
        *(knobs.lock().unwrap().messages)
            .entry(group.to_owned())
            .or_default() += 1;
    }
    if path.ends_with("/retire") && knobs.lock().unwrap().keeps_devices {
        return axum::http::StatusCode::NOT_FOUND.into_response();
    }
    if req.method() == "GET" && short == "/vault/records" && knobs.lock().unwrap().short_lists {
        let answer = next.run(req).await;
        let raw = axum::body::to_bytes(answer.into_body(), usize::MAX).await;
        let mut body: Value = serde_json::from_slice(&raw.unwrap()).unwrap();
        body["items"].as_array_mut().unwrap().remove(0);
        return axum::Json(body).into_response();
    }
    if req.method() != "GET" || !path.contains("/approvals/") {
        return next.run(req).await;
    }
    {
        let mut k = knobs.lock().unwrap();
        k.asked += 1;
        if k.brought > 0 && k.forgets > 0 {
            k.forgets -= 1;
            return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    }
    while knobs.lock().unwrap().silent {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let answer = next.run(req).await;
    let raw = axum::body::to_bytes(answer.into_body(), usize::MAX).await;
    let mut body: Value = serde_json::from_slice(&raw.unwrap()).unwrap();
    let pool = {
        let k = knobs.lock().unwrap();
        k.old.then(|| k.pool.clone().unwrap())
    };
    if let Some(pool) = pool {
        let fid = path.rsplit('/').next().unwrap().replace("%40", "@");
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT statement FROM chat_device_approvals WHERE fid = $1 ORDER BY id",
        )
        .bind(fid)
        .fetch_all(&pool)
        .await
        .unwrap();
        let all = rows.iter().map(|r| serde_json::from_str(r).unwrap());
        body["items"] = Value::Array(all.collect());
    }
    let k = knobs.lock().unwrap();
    if k.withholds
        && let Some(items) = body["items"].as_array_mut()
    {
        items.retain(|st| st.get("revoked").is_none());
    }
    if k.brought == 0
        && let Some(items) = body["items"].as_array_mut()
    {
        items.truncate(items.len().saturating_sub(k.behind));
    }
    if k.old {
        body.as_object_mut().unwrap().remove("revocations");
    }
    axum::Json(body).into_response()
}

/// Serves `node` at an address of its own.
async fn serve(node: &Node) -> (String, SharedKnobs) {
    let knobs = SharedKnobs::default();
    knobs.lock().unwrap().pool = Some(node.pool.clone());
    let app =
        (node.router.clone()).layer(axum::middleware::from_fn_with_state(knobs.clone(), turned));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, knobs)
}

/// No proof from the login page: what needs one fails.
fn unasked() -> StepUpPrompt {
    StepUpPrompt::with_proof(None)
}

/// The proof the test server takes.
fn confirmed() -> StepUpPrompt {
    StepUpPrompt::with_proof(Some("ok".into()))
}

struct World {
    mesh: Arc<Mesh>,
    a: Node,
    b: Node,
    /// a.test as Alice's devices reach it.
    home: (String, SharedKnobs),
    /// a.test as Bob reaches it.
    bobs_way: (String, SharedKnobs),
    b_url: (String, SharedKnobs),
}

struct Device {
    actor: Actor,
    client: ChatClient<MemoryStore>,
    events: ChatEvents,
    store: Vec<u8>,
}

impl Device {
    fn id(&self) -> String {
        self.actor.session_id.to_string()
    }

    /// Waits until this device reads `text`.
    async fn reads(&mut self, text: &str) {
        let id = self.id();
        let seen = tokio::time::timeout(WAIT, async {
            while let Some(e) = self.events.next_event().await {
                if let Event::MessageCreated(m) | Event::MessageDecrypted(m) = &e
                    && m.text() == Some(text)
                {
                    return true;
                }
            }
            false
        });
        assert_eq!(seen.await, Ok(true), "{id} never saw {text:?}");
    }

    /// The events of the next while.
    async fn events_for(&mut self, time: Duration) -> Vec<String> {
        let mut out = Vec::new();
        let _ = tokio::time::timeout(time, async {
            while let Some(e) = self.events.next_event().await {
                out.push(format!("{e:?}"));
            }
        })
        .await;
        out
    }
}

impl World {
    /// `open`: chat takes [`confirmed`] as a proof from the login page. Otherwise it takes none,
    /// so whatever asks for one fails.
    async fn new(open: bool) -> Option<Self> {
        let mesh = Arc::new(Mesh::default());
        let a = if open {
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
            a
        } else {
            Node::new("a.test", &mesh, &[]).await?
        };
        let b = Node::new("b.test", &mesh, &[]).await?;
        let (home, bobs_way) = (serve(&a).await, serve(&a).await);
        let b_url = serve(&b).await;
        Some(Self {
            mesh,
            a,
            b,
            home,
            bobs_way,
            b_url,
        })
    }

    /// Gives back the connections to the database, of which there are 400 for all tests: the
    /// servers go on until the test is over, and one test may need many worlds.
    async fn close(self) {
        self.a.pool.close().await;
        self.b.pool.close().await;
    }

    async fn start(&self, actor: Actor, store: MemoryStore) -> Device {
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
            store: Vec::new(),
        }
    }

    async fn first(&self, node: &Node, name: &str) -> Device {
        let actor = node.actor(name).await;
        let url = if name == "alice" {
            &self.home.0
        } else {
            &self.b_url.0
        };
        let _ = ServiceRepo::new(node.pool.clone())
            .add(&actor.fid.to_string(), "harmony-chat", url, true)
            .await;
        self.start(actor, MemoryStore::new()).await
    }

    /// Alice's first device.
    async fn alice(&self) -> Device {
        self.first(&self.a, "alice").await
    }

    /// Another device of Alice, let in and approved by `approver`.
    async fn approved_by(&self, approver: &Device) -> Device {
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
        let mut device = self.start(actor, MemoryStore::new()).await;
        let id = device.id();
        // It offers itself a moment after it is ready.
        until("the codes are compared", async || {
            approver.client.start_verification(&id).await.is_ok()
        })
        .await;
        (approver.client.approve_device(&id, &unasked()).await).unwrap();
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

    /// Bob and his community on b.test with `devices` of Alice in it: its channel.
    async fn community(&self, devices: &mut [&mut Device]) -> (Device, String) {
        let mut bob = self.first(&self.b, "bob").await;
        let view = bob.client.create_community("Friends").await.unwrap();
        let channel = (view.channels.iter())
            .find(|c| c.name.as_deref() == Some("general"))
            .unwrap()
            .id
            .clone();
        let invite = (bob.client)
            .create_invite(&view.community.id, &NewInvite::default())
            .await
            .unwrap();
        for (n, device) in devices.iter_mut().enumerate() {
            if n == 0 {
                (device.client.accept_invite_on("b.test", &invite.code).await).unwrap();
            } else {
                device.client.connect_host("b.test").await.unwrap();
            }
            let text = format!("welcome {n}");
            // In the group once it can speak there.
            until("a device is in the community", async || {
                device.client.send_text(&channel, &text).await.is_ok()
            })
            .await;
            bob.reads(&text).await;
        }
        (bob, channel)
    }

    /// The sessions of Alice whose keys count, by what a.test has.
    async fn approved(&self) -> BTreeSet<String> {
        let url = format!("{}/.p2/harmony-chat/v0/approvals/alice@a.test", self.home.0);
        let answer = reqwest::get(url).await.unwrap();
        let body: Value = answer.json().await.unwrap();
        let statements = Statements::from_items(body["items"].as_array().unwrap());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis();
        ApprovalSet::evaluate(
            "alice@a.test",
            &statements,
            &View::at(u64::try_from(now).unwrap()),
        )
        .unwrap()
        .sessions()
    }

    async fn ended(&self, device: &Device) -> bool {
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM sessions WHERE id = $1")
            .bind(device.actor.record)
            .fetch_one(&self.a.pool)
            .await
            .unwrap()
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

fn ids(devices: &[&Device]) -> BTreeSet<String> {
    devices.iter().map(|d| d.id()).collect()
}

/// An ordinary sign-out: the device takes its own key away, what it approved stays, nobody has
/// to confirm anything, and a contact on another server is shown nothing.
#[tokio::test(flavor = "multi_thread")]
async fn signing_out_leaves_what_the_device_approved_and_shows_contacts_nothing() {
    let Some(w) = World::new(false).await else {
        return;
    };
    let mut desktop = w.alice().await;
    let mut laptop = w.approved_by(&desktop).await;
    let mut phone = w.approved_by(&laptop).await;
    let (mut bob, channel) = (w.community(&mut [&mut desktop, &mut laptop, &mut phone])).await;

    assert_eq!(laptop.client.sign_out().await.unwrap(), KeyRemoval::Revoked);
    assert_eq!(w.approved().await, ids(&[&desktop, &phone]));
    assert!(w.ended(&laptop).await, "its session ended too");

    let shown = bob.events_for(Duration::from_secs(8)).await;
    for event in &shown {
        for bad in ["Refused", "DevicesReset", "Held"] {
            assert!(!event.contains(bad), "Bob is shown {event}");
        }
    }
    bob.client.send_text(&channel, "still here").await.unwrap();
    phone.reads("still here").await;
    desktop.reads("still here").await;
    phone.client.send_text(&channel, "me too").await.unwrap();
    bob.reads("me too").await;
}

/// How long a member that is online may take to commit what the server asks of it.
const MOMENTS: Duration = Duration::from_secs(10);

/// The same if the server asked a device first whose app was closed a moment ago, which it cannot
/// tell from a lost connection: the lease (30 s) has to expire and the sweep (10 s) to find that.
const LEASE_OVER: Duration = Duration::from_secs(45);

/// In how many groups of the server of `pool` the device `id` is a member.
async fn groups_with(pool: &PgPool, id: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM chat_group_members WHERE session_id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

impl World {
    /// Waits until the device `id` is a member of `a` groups on a.test and `b` on b.test.
    async fn in_groups(&self, id: &str, a: i64, b: i64) {
        until("the device is in its groups", async || {
            (
                groups_with(&self.a.pool, id).await,
                groups_with(&self.b.pool, id).await,
            ) == (a, b)
        })
        .await;
    }

    /// Fails unless the device `id` is out of every group on both servers within `limit`.
    async fn leaves_every_group(&self, id: &str, limit: Duration) {
        let since = std::time::Instant::now();
        loop {
            let left = (
                groups_with(&self.a.pool, id).await,
                groups_with(&self.b.pool, id).await,
            );
            if left == (0, 0) {
                break;
            }
            assert!(since.elapsed() < limit, "still in {left:?} groups");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        eprintln!("out of every group after {:?}", since.elapsed());
    }
}

/// A device that signs out, and one that is signed out from another, is a member of nothing any
/// more: not of the user's own group, a community at home, a DM or a community elsewhere.
#[tokio::test(flavor = "multi_thread")]
async fn a_signed_out_device_leaves_every_group_within_moments() {
    let Some(w) = World::new(false).await else {
        return;
    };
    let mut desktop = w.alice().await;
    let mut laptop = w.approved_by(&desktop).await;
    let mut phone = w.approved_by(&desktop).await;
    desktop.client.create_community("Home").await.unwrap();
    let (_bob, _) = (w.community(&mut [&mut desktop, &mut laptop, &mut phone])).await;
    (desktop.client.create_dm(&["bob@b.test"], None).await).unwrap();
    // The user's own group, the community and the DM on a.test; Bob's community on b.test.
    for device in [&laptop, &phone] {
        w.in_groups(&device.id(), 3, 1).await;
    }

    assert_eq!(laptop.client.sign_out().await.unwrap(), KeyRemoval::Revoked);
    w.leaves_every_group(&laptop.id(), MOMENTS).await;
    desktop.client.sign_out_device(&phone.id()).await.unwrap();
    w.leaves_every_group(&phone.id(), MOMENTS).await;
    w.in_groups(&desktop.id(), 3, 1).await;
}

/// A device that signs out right after it was approved may be in no group yet: it reads the
/// history from the backup before. The lease to add it must not hold up what comes next.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_signs_out_before_it_was_added_holds_nobody_up() {
    let Some(w) = World::new(false).await else {
        return;
    };
    let desktop = w.alice().await;
    let laptop = w.approved_by(&desktop).await;
    desktop.client.create_community("Home").await.unwrap();
    w.in_groups(&laptop.id(), 2, 0).await;
    let code = desktop.client.vault_create_recovery_code().await.unwrap();

    let brief = w.stranger().await;
    brief
        .client
        .approve_with_recovery_code(&code)
        .await
        .unwrap();
    brief.client.sign_out().await.unwrap();
    desktop.client.sign_out_device(&laptop.id()).await.unwrap();
    w.leaves_every_group(&laptop.id(), MOMENTS).await;
    w.leaves_every_group(&brief.id(), MOMENTS).await;
}

/// Nobody can commit when a device signs out: its leaf stays, but the server gives it nothing
/// any more, and the first member to come back removes it.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_signs_out_alone_is_removed_by_the_next_member_that_comes() {
    let Some(w) = World::new(false).await else {
        return;
    };
    let mut desktop = w.alice().await;
    let mut laptop = w.approved_by(&desktop).await;
    let (bob, _) = w.community(&mut [&mut desktop, &mut laptop]).await;
    w.in_groups(&laptop.id(), 1, 1).await;
    desktop.client.close();
    bob.client.close();
    laptop.client.sign_out().await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    w.in_groups(&laptop.id(), 1, 1).await;
    for (node, home) in [(&w.a, &w.home.0), (&w.b, &w.b_url.0)] {
        let answer = reqwest::Client::new()
            .get(format!("{home}/.p2/harmony-chat/v0/mls/welcomes"))
            .bearer_auth(&laptop.actor.hsat)
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), 401);
        let retired: bool =
            sqlx::query_scalar("SELECT retired FROM chat_devices WHERE session_id = $1")
                .bind(laptop.id())
                .fetch_one(&node.pool)
                .await
                .unwrap();
        assert!(retired);
    }

    let desktop = w.restart(desktop).await;
    desktop.client.connect_host("b.test").await.unwrap();
    w.leaves_every_group(&laptop.id(), LEASE_OVER).await;
}

/// The server does not answer: signing out does not hang, and the session ends.
#[tokio::test(flavor = "multi_thread")]
async fn signing_out_waits_three_seconds_for_the_statement() {
    let Some(w) = World::new(false).await else {
        return;
    };
    let desktop = w.alice().await;
    let laptop = w.approved_by(&desktop).await;
    w.home.1.lock().unwrap().hangs = true;
    let since = std::time::Instant::now();
    assert_eq!(laptop.client.sign_out().await.unwrap(), KeyRemoval::Pending);
    let took = since.elapsed();
    assert!(took < Duration::from_secs(6), "{took:?}");
    assert_eq!(w.home.1.lock().unwrap().brought, 1, "it tried");
    assert!(w.ended(&laptop).await);
}

/// Q3: nor when the server accepts every request and answers none.
#[tokio::test(flavor = "multi_thread")]
async fn signing_out_ends_when_the_server_answers_nothing() {
    let Some(w) = World::new(false).await else {
        return;
    };
    let desktop = w.alice().await;
    let laptop = w.approved_by(&desktop).await;
    {
        let mut k = w.home.1.lock().unwrap();
        (k.hangs, k.hangs_at_logout) = (true, true);
    }
    let out = tokio::time::timeout(Duration::from_secs(9), laptop.client.sign_out()).await;
    let out = out.expect("signing out hangs");
    assert!(matches!(out, Err(ChatError::Timeout(_))), "{out:?}");
}

/// Q1, Q2: what the server says of a session that goes on, and of one that was ended.
#[tokio::test(flavor = "multi_thread")]
async fn the_server_says_that_a_session_is_over() {
    let Some(w) = World::new(false).await else {
        return;
    };
    let desktop = w.alice().await;
    let laptop = w.approved_by(&desktop).await;
    let ask = async |device: &Device| {
        let http = harmony_client::tls::http_client().unwrap();
        let hsat = Hsat::new(device.actor.hsat.clone());
        let sessions = SessionsClient::new(http, &w.home.0, hsat).unwrap();
        sessions.ask().await
    };
    assert_eq!(ask(&laptop).await, SessionAnswer::GoesOn);
    desktop.client.sign_out_device(&laptop.id()).await.unwrap();
    assert_eq!(ask(&laptop).await, SessionAnswer::Ended);
    assert_eq!(ask(&desktop).await, SessionAnswer::GoesOn);
}

/// Signing out another device needs no confirmation, and devices that are only offline or whose
/// session has expired keep their keys; one that ended for good loses it with this one.
#[tokio::test(flavor = "multi_thread")]
async fn signing_out_another_device_cuts_off_no_device_that_is_only_away() {
    let Some(w) = World::new(false).await else {
        return;
    };
    let desktop = w.alice().await;
    let laptop = w.approved_by(&desktop).await;
    let offline = w.approved_by(&laptop).await;
    let expired = w.approved_by(&desktop).await;
    let gone = w.approved_by(&desktop).await;
    for device in [&offline, &expired, &gone] {
        device.client.close();
    }
    sqlx::query(
        "UPDATE sessions SET id_cert_expires_at = now() - interval '1 day', \
         last_seen_at = now() - interval '90 days' WHERE id = $1",
    )
    .bind(expired.actor.record)
    .execute(&w.a.pool)
    .await
    .unwrap();
    // As an app from before revocations signs out.
    w.home.1.lock().unwrap().old = true;
    assert_eq!(
        gone.client.sign_out().await.unwrap(),
        KeyRemoval::Unsupported
    );
    w.home.1.lock().unwrap().old = false;
    assert!(w.approved().await.contains(&gone.id()));

    // Longer than the server shows an ended certificate to who asks for the present.
    tokio::time::sleep(Duration::from_secs(8)).await;
    // The session that ended is found in time however long ago that was.
    w.home.1.lock().unwrap().slow_certs = Duration::from_millis(250);
    let key = desktop.client.sign_out_device(&laptop.id()).await.unwrap();
    assert_eq!(key, KeyRemoval::Revoked);
    assert!(w.ended(&laptop).await);
    // At once, unless the two seconds for the certificates were over: then it is looked at again.
    until("the one that ended is gone", async || {
        !w.approved().await.contains(&gone.id())
    })
    .await;
    assert_eq!(w.approved().await, ids(&[&desktop, &offline, &expired]));
}

/// What logging out asks about: whether another approved device would stay.
#[tokio::test(flavor = "multi_thread")]
async fn approved_elsewhere_counts_the_other_approved_devices() {
    let Some(w) = World::new(false).await else {
        return;
    };
    let desktop = w.alice().await;
    assert_eq!(desktop.client.approved_elsewhere().await.unwrap(), 0);
    let laptop = w.approved_by(&desktop).await;
    assert_eq!(desktop.client.approved_elsewhere().await.unwrap(), 1);
    laptop.client.sign_out().await.unwrap();
    assert_eq!(desktop.client.approved_elsewhere().await.unwrap(), 0);
}

/// The statement cannot be stored: the session ends all the same, and the key goes at the next
/// start.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_out_without_its_statement_is_finished_at_the_next_start() {
    let Some(w) = World::new(false).await else {
        return;
    };
    let mut desktop = w.alice().await;
    let laptop = w.approved_by(&desktop).await;
    w.home.1.lock().unwrap().refuses = true;
    let key = desktop.client.sign_out_device(&laptop.id()).await.unwrap();
    assert_eq!(key, KeyRemoval::Pending);
    assert!(w.ended(&laptop).await);
    assert_eq!(w.approved().await, ids(&[&desktop, &laptop]));

    w.home.1.lock().unwrap().refuses = false;
    desktop.store = (desktop.client)
        .storage_for_tests(|s| s.export().unwrap())
        .await;
    desktop.client.close();
    let store = MemoryStore::import(&desktop.store).unwrap();
    let again = w.start(desktop.actor, store).await;
    until("the key of the laptop is taken away", async || {
        w.approved().await == ids(&[&again])
    })
    .await;
}

/// The certificates are not answered in time: which session has ended is asked again by itself,
/// also after a restart, and nobody who is only away loses the key.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_could_not_be_checked_is_looked_at_again() {
    for restarted in [false, true] {
        let Some(w) = World::new(false).await else {
            return;
        };
        let desktop = w.alice().await;
        let laptop = w.approved_by(&desktop).await;
        let offline = w.approved_by(&desktop).await;
        let gone = w.approved_by(&desktop).await;
        offline.client.close();
        gone.client.close();
        w.home.1.lock().unwrap().old = true;
        gone.client.sign_out().await.unwrap();
        w.home.1.lock().unwrap().old = false;
        w.home.1.lock().unwrap().slow_certs = Duration::from_mins(1);
        // The server has a statement before the client knows that it is stored.
        w.home.1.lock().unwrap().late_answer = Duration::from_secs(1);
        let key = desktop.client.sign_out_device(&laptop.id()).await.unwrap();
        assert_eq!(key, KeyRemoval::Revoked);
        assert_eq!(w.approved().await, ids(&[&desktop, &offline, &gone]));
        let desktop = if restarted {
            w.home.1.lock().unwrap().slow_certs = Duration::ZERO;
            w.restart(desktop).await
        } else {
            w.home.1.lock().unwrap().slow_certs = Duration::ZERO;
            desktop
        };
        until("the key of the one that ended is gone", async || {
            w.approved().await == ids(&[&desktop, &offline])
        })
        .await;
        until("nothing is left to look at", async || {
            let left = (desktop.client)
                .storage_for_tests(|s| s.scan("sign-out-unsure/").unwrap().len())
                .await;
            left == 0
        })
        .await;
        until("no sign-out is pending", async || {
            desktop.client.pending_sign_outs().await.unwrap().is_empty()
        })
        .await;
        desktop.client.close();
        w.close().await;
    }
}

/// M1: a loss of which the statement cannot be stored ends the session all the same, says that the
/// key still counts, and takes it away later. Without the confirmation nothing happens.
#[tokio::test(flavor = "multi_thread")]
async fn a_loss_ends_the_session_also_without_its_statement() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let (mut all, _) = w.with_backup(4).await;
    let phone = all.remove(1);
    let [desktop, friend, tablet] = &all[..] else {
        unreachable!()
    };
    let lost = [phone.id()];
    let err = desktop.client.report_lost(&lost, &[], &unasked()).await;
    // This test's server asks without a proper nonce.
    assert!(
        matches!(err, Err(ChatError::Api { status: 401, .. })),
        "{err:?}"
    );
    assert!(!w.ended(&phone).await);

    w.home.1.lock().unwrap().refuses = true;
    let report = (desktop.client)
        .report_lost(&lost, &[friend.id(), tablet.id()], &confirmed())
        .await
        .unwrap();
    assert_eq!(report.key, KeyRemoval::Pending);
    assert_eq!(report.sessions, lost);
    assert_eq!(report.backup, LostBackup::Known);
    assert!(w.ended(&phone).await && !w.ended(friend).await);
    assert!(w.approved().await.contains(&phone.id()));
    assert_eq!(desktop.client.pending_sign_outs().await.unwrap(), lost);

    w.home.1.lock().unwrap().refuses = false;
    let again = w.restart(all.remove(0)).await;
    until("the key of the phone is taken away", async || {
        !w.approved().await.contains(&phone.id())
    })
    .await;
    until("nothing is pending", async || {
        again.client.pending_sign_outs().await.unwrap().is_empty()
    })
    .await;
}

/// M1: a device that revoked as often as it may goes on with the next one, and a loss works.
#[tokio::test(flavor = "multi_thread")]
async fn after_many_sign_outs_a_loss_is_still_taken() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let (all, _) = w.with_backup(3).await;
    let [desktop, laptop, phone] = &all[..] else {
        unreachable!()
    };
    // As this device signed them before it named the earlier keys again.
    let key = &desktop.actor.key;
    let root = key.verifying_key().fingerprint();
    for n in 1..=25_u8 {
        let old = [[n; 32]];
        let st = Revocation::sign(key, "alice@a.test", &root, &old, &[], "signed_out", 1).unwrap();
        sqlx::query(
            "INSERT INTO chat_device_approvals \
             (fid, kind, statement, signature_hash, issued_at, created_at) \
             VALUES ('alice@a.test', 'revoke', $1, sha256($1::bytea), 1, 1)",
        )
        .bind(String::from_utf8(st.to_jcs().unwrap()).unwrap())
        .execute(&w.a.pool)
        .await
        .unwrap();
    }
    let key = desktop.client.sign_out_device(&laptop.id()).await.unwrap();
    assert_eq!(key, KeyRemoval::Revoked);
    let report = (desktop.client)
        .report_lost(&[phone.id()], &[], &confirmed())
        .await
        .unwrap();
    assert_eq!(report.key, KeyRemoval::Revoked);
    assert_eq!(report.backup, LostBackup::NeedsNewWay);
    assert!(w.ended(phone).await);
    assert_eq!(w.approved().await, ids(&[desktop]));
}

/// S4: somebody who leaves a community altogether is no reason to ask about their devices, but a
/// device that goes while another one stays is.
#[tokio::test(flavor = "multi_thread")]
async fn nobody_is_asked_about_who_has_left_altogether() {
    let Some(w) = World::new(false).await else {
        return;
    };
    let mut desktop = w.alice().await;
    let mut laptop = w.approved_by(&desktop).await;
    let (bob, _) = w.community(&mut [&mut desktop, &mut laptop]).await;
    let community = bob.client.list_communities().await.unwrap()[0].id.clone();
    let asked = || w.bobs_way.1.lock().unwrap().asked;
    tokio::time::sleep(Duration::from_secs(4)).await;
    let before = asked();
    laptop.client.sign_out().await.unwrap();
    until("bob asks about the laptop", async || asked() > before).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let before = asked();
    desktop.client.leave_community(&community).await.unwrap();
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(asked(), before);
}

/// What a device signed since the list was read is missing in its statement, so the server wants a
/// confirmation. Nobody is asked for one: the client reads the list again and keeps that, too.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_out_with_an_old_list_is_signed_again() {
    let Some(w) = World::new(false).await else {
        return;
    };
    let desktop = w.alice().await;
    let laptop = w.approved_by(&desktop).await;
    let phone = w.approved_by(&laptop).await;
    w.home.1.lock().unwrap().behind = 1;
    // From the desktop: a device that signs out itself gives up after three seconds, which two
    // rounds can take when all tests run at once.
    let key = desktop.client.sign_out_device(&laptop.id()).await.unwrap();
    // What the desktop does when a device is added may still run, and finishes the sign-out first.
    assert!(
        matches!(key, KeyRemoval::Revoked | KeyRemoval::NoKey),
        "{key:?}"
    );
    assert!(w.home.1.lock().unwrap().brought >= 2);
    assert_eq!(w.approved().await, ids(&[&desktop, &phone]));

    // Without anything new it is not tried again for nothing.
    {
        let mut k = w.home.1.lock().unwrap();
        (k.brought, k.behind) = (0, 0);
    }
    let tablet = w.approved_by(&phone).await;
    let key = phone.client.sign_out().await.unwrap();
    assert_eq!(key, KeyRemoval::Revoked);
    assert_eq!(w.home.1.lock().unwrap().brought, 1);
    assert_eq!(w.approved().await, ids(&[&desktop, &tablet]));
}

/// A server that does not know revocations gets none; the session ends as before.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_server_is_sent_no_revocation() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let desktop = w.alice().await;
    let laptop = w.approved_by(&desktop).await;
    let phone = w.approved_by(&desktop).await;
    w.home.1.lock().unwrap().old = true;
    let key = desktop.client.sign_out_device(&laptop.id()).await.unwrap();
    assert_eq!(key, KeyRemoval::Unsupported);
    let report = (desktop.client)
        .report_lost(&[phone.id()], &[], &unasked())
        .await
        .unwrap();
    assert_eq!(report.key, KeyRemoval::Unsupported);
    assert!(w.ended(&laptop).await && w.ended(&phone).await);
    assert_eq!(w.home.1.lock().unwrap().brought, 0);
}

/// An old server takes no keys away, but whom the lost device let in goes with it all the same.
#[tokio::test(flavor = "multi_thread")]
async fn at_an_old_server_a_loss_ends_what_the_user_does_not_know() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let desktop = w.alice().await;
    let laptop = w.approved_by(&desktop).await;
    let phone = w.approved_by(&laptop).await;
    let stranger = w.approved_by(&laptop).await;
    w.home.1.lock().unwrap().old = true;
    let report = (desktop.client)
        .report_lost(&[laptop.id()], &[phone.id()], &unasked())
        .await
        .unwrap();
    assert_eq!(report.key, KeyRemoval::Unsupported);
    let gone: BTreeSet<_> = report.sessions.into_iter().collect();
    assert_eq!(gone, ids(&[&laptop, &stranger]));
    assert!(w.ended(&laptop).await && w.ended(&stranger).await);
    assert!(!w.ended(&phone).await && !w.ended(&desktop).await);
}

/// A device that nobody has approved ends the session of another one. The key goes as soon as it
/// is approved, also after a restart; until then the sign-out is pending.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_out_from_an_unapproved_device_is_finished_once_it_is_approved() {
    for lost in [false, true] {
        let Some(w) = World::new(true).await else {
            return;
        };
        let desktop = w.alice().await;
        let laptop = w.approved_by(&desktop).await;
        let stranger = w.approved_by(&laptop).await;
        let new = w.stranger().await;
        let key = if lost {
            let report = (new.client)
                .report_lost(&[laptop.id()], &[], &confirmed())
                .await;
            report.unwrap().key
        } else {
            new.client.sign_out_device(&laptop.id()).await.unwrap()
        };
        assert_eq!(key, KeyRemoval::NotApproved);
        assert!(w.ended(&laptop).await);
        assert_eq!(w.ended(&stranger).await, lost);
        let owed: BTreeSet<_> = (new.client.pending_sign_outs().await.unwrap())
            .into_iter()
            .collect();
        let left = if lost {
            assert_eq!(owed, ids(&[&laptop, &stranger]));
            ids(&[&desktop, &new])
        } else {
            assert_eq!(owed, ids(&[&laptop]));
            ids(&[&desktop, &stranger, &new])
        };
        // Nothing is tried while it waits.
        let brought = w.home.1.lock().unwrap().brought;
        let new = w.restart(new).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(w.home.1.lock().unwrap().brought, brought);
        let id = new.id();
        until("the codes are compared", async || {
            desktop.client.start_verification(&id).await.is_ok()
        })
        .await;
        (desktop.client.approve_device(&id, &confirmed()).await).unwrap();
        until("the key is taken away", async || w.approved().await == left).await;
        until("nothing is owed", async || {
            new.client.pending_sign_outs().await.unwrap().is_empty()
        })
        .await;
        w.close().await;
    }
}

/// The device that owed the removal of a key is gone itself: the next one that is approved looks
/// once for sessions that ended while their keys still count. Who is only away stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_newly_approved_device_takes_away_what_was_left() {
    let Some(w) = World::new(false).await else {
        return;
    };
    let desktop = w.alice().await;
    let laptop = w.approved_by(&desktop).await;
    let away = w.approved_by(&desktop).await;
    let second = w.approved_by(&desktop).await;
    away.client.close();
    w.home.1.lock().unwrap().refuses = true;
    let key = second.client.sign_out_device(&laptop.id()).await.unwrap();
    assert_eq!(key, KeyRemoval::Pending);
    second.client.sign_out().await.unwrap();
    second.client.close();
    w.home.1.lock().unwrap().refuses = false;
    assert!(w.approved().await.contains(&laptop.id()));
    let new = w.approved_by(&desktop).await;
    until("the keys that were left are gone", async || {
        w.approved().await == ids(&[&desktop, &away, &new])
    })
    .await;
    // Once: a restart asks nobody to sign anything again.
    let brought = w.home.1.lock().unwrap().brought;
    let _new = w.restart(new).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(w.home.1.lock().unwrap().brought, brought);
}

/// A lost laptop had let in the phone and, in the wrong hands, another device: the user keeps
/// the phone, which goes on working, and the other one goes with the laptop. The laptop can say
/// who did it.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_device_takes_along_what_the_user_does_not_know() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let mut desktop = w.alice().await;
    let mut laptop = w.approved_by(&desktop).await;
    let mut phone = w.approved_by(&laptop).await;
    let stranger = w.approved_by(&laptop).await;
    let (mut bob, channel) = (w.community(&mut [&mut desktop, &mut laptop, &mut phone])).await;
    sqlx::query("UPDATE sessions SET client_hint = 'Desktop' WHERE id = $1")
        .bind(desktop.actor.record)
        .execute(&w.a.pool)
        .await
        .unwrap();
    // The laptop learns the names when it starts.
    let store = (laptop.client)
        .storage_for_tests(|s| s.export().unwrap())
        .await;
    laptop.client.close();
    let laptop = w
        .start(laptop.actor, MemoryStore::import(&store).unwrap())
        .await;
    tokio::time::sleep(Duration::from_secs(2)).await;

    let list = (desktop.client.approved_through(&[laptop.id()]).await).unwrap();
    let listed: BTreeSet<_> = list.iter().map(|d| d.session_id.clone()).collect();
    assert_eq!(listed, ids(&[&phone, &stranger]));

    let unconfirmed = (desktop.client)
        .report_lost(&[laptop.id()], &[phone.id()], &unasked())
        .await;
    assert!(unconfirmed.is_err() && !w.ended(&laptop).await);
    let report = (desktop.client)
        .report_lost(&[laptop.id()], &[phone.id()], &confirmed())
        .await
        .unwrap();
    assert_eq!(report.key, KeyRemoval::Revoked);
    assert_eq!(report.backup, LostBackup::None);
    let gone: BTreeSet<_> = report.sessions.into_iter().collect();
    assert_eq!(gone, ids(&[&laptop, &stranger]));
    assert_eq!(w.approved().await, ids(&[&desktop, &phone]));
    assert!(w.ended(&laptop).await && w.ended(&stranger).await);

    phone
        .client
        .send_text(&channel, "from the phone")
        .await
        .unwrap();
    bob.reads("from the phone").await;
    bob.client.send_text(&channel, "hello phone").await.unwrap();
    phone.reads("hello phone").await;

    let by = laptop.client.signed_out_by().await.unwrap().unwrap();
    assert_eq!(by.session_id, Some(desktop.id()));
    assert_eq!(by.name.as_deref(), Some("Desktop"));
    assert_eq!(by.reason, "lost");
    let store = (laptop.client)
        .storage_for_tests(|s| s.export().unwrap())
        .await;
    let store = MemoryStore::import(&store).unwrap();
    assert_eq!(
        signed_out_by(&w.home.0, store).await.unwrap().as_ref(),
        Some(&by)
    );
    // What it keeps without its keys says the same.
    let trace = laptop.client.signed_out_trace().await.unwrap();
    let kept = serde_json::to_string(&trace).unwrap();
    let trace: SignedOutTrace = serde_json::from_str(&kept).unwrap();
    assert_eq!(trace.signed_out_by().await.unwrap(), Some(by));
    assert_eq!(phone.client.signed_out_by().await.unwrap(), None);
}

/// Bob's server keeps the lost laptop in the group and hears nothing from a.test, and a.test leaves the revocation out when Bob asks.
/// The message in the group reaches him: he stops, asks again, and believes the answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_contact_is_told_of_a_revocation_its_provider_withholds() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let mut desktop = w.alice().await;
    let mut laptop = w.approved_by(&desktop).await;
    let (mut bob, channel) = (w.community(&mut [&mut desktop, &mut laptop])).await;
    let asked = {
        let mut k = w.bobs_way.1.lock().unwrap();
        (k.silent, k.withholds) = (true, true);
        k.asked
    };
    w.b_url.1.lock().unwrap().keeps_devices = true;
    w.mesh.set_down("a.test", true);

    let report = (desktop.client)
        .report_lost(&[laptop.id()], &[], &confirmed())
        .await
        .unwrap();
    assert_eq!(report.key, KeyRemoval::Revoked);
    until("Bob asks again", async || {
        w.bobs_way.1.lock().unwrap().asked > asked
    })
    .await;
    let refused = tokio::time::timeout(
        Duration::from_secs(5),
        bob.client.send_text(&channel, "too early"),
    );
    assert!(
        !matches!(refused.await, Ok(Ok(_))),
        "nothing goes to the laptop while it is in doubt"
    );

    w.bobs_way.1.lock().unwrap().silent = false;
    until("Bob believes the answer", async || {
        bob.client.send_text(&channel, "after").await.is_ok()
    })
    .await;
    desktop.reads("after").await;
    let _ = &mut bob;
}

/// N5: Bob is told of a revocation, and it is not his turn yet. What goes on in his other groups
/// is no reason to ask, but writing is.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_of_a_revocation_lets_everybody_ask_in_turn() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let mut desktop = w.alice().await;
    let mut laptop = w.approved_by(&desktop).await;
    let (bob, channel) = (w.community(&mut [&mut desktop, &mut laptop])).await;
    bob.client.fix_turn_for_tests(Duration::from_secs(40));
    // Bob's server hears nothing and keeps the laptop, so that no commit says anything.
    w.b_url.1.lock().unwrap().keeps_devices = true;
    w.mesh.set_down("a.test", true);
    let asked = || w.bobs_way.1.lock().unwrap().asked;
    let before = asked();
    let sent = |w: &World| w.b_url.1.lock().unwrap().messages.values().sum::<usize>();
    let told = sent(&w);
    let report = (desktop.client)
        .report_lost(&[laptop.id()], &[], &confirmed())
        .await
        .unwrap();
    assert_eq!(report.key, KeyRemoval::Revoked);
    until("the group is told", async || sent(&w) > told).await;
    for name in ["one", "two", "three"] {
        let view = bob.client.create_community(name).await.unwrap();
        let general = (view.channels.iter())
            .find(|c| c.name.as_deref() == Some("general"))
            .unwrap();
        until("a group of his own", async || {
            bob.client.send_text(&general.id, "hello").await.is_ok()
        })
        .await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(asked(), before, "it is not his turn");
    // The laptop is still there, so nothing is sent; but he learns whether that is right.
    let refused = bob.client.send_text(&channel, "too early").await;
    assert!(refused.is_err(), "{refused:?}");
    assert!(asked() > before, "he wants to write");
}

/// N5: a group at a.test loses the laptop. At b.test it is still in one, and nobody told Bob: he
/// does not wait for his turn. If it is in none, he does.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_is_still_at_another_host_is_asked_about_soon() {
    for elsewhere in [true, false] {
        let Some(w) = World::new(true).await else {
            return;
        };
        let mut desktop = w.alice().await;
        let mut laptop = w.approved_by(&desktop).await;
        let bob = if elsewhere {
            (w.community(&mut [&mut desktop, &mut laptop])).await.0
        } else {
            w.first(&w.b, "bob").await
        };
        let view = desktop.client.create_community("Home").await.unwrap();
        let channel = (view.channels.iter())
            .find(|c| c.name.as_deref() == Some("general"))
            .unwrap()
            .id
            .clone();
        let invite = (desktop.client)
            .create_invite(&view.community.id, &NewInvite::default())
            .await
            .unwrap();
        (bob.client.accept_invite_on("a.test", &invite.code).await).unwrap();
        for device in [&bob, &laptop] {
            until("all are in the group at a.test", async || {
                device.client.send_text(&channel, "here").await.is_ok()
            })
            .await;
        }
        bob.client.fix_turn_for_tests(Duration::from_secs(40));
        {
            let mut b = w.b_url.1.lock().unwrap();
            (b.keeps_devices, b.mute) = (true, true);
        }
        w.home.1.lock().unwrap().mute = true;
        w.mesh.set_down("a.test", true);
        // What is left of the start.
        tokio::time::sleep(Duration::from_secs(4)).await;
        let asked = || w.bobs_way.1.lock().unwrap().asked;
        let before = asked();
        laptop.client.sign_out().await.unwrap();
        tokio::time::sleep(Duration::from_secs(12)).await;
        assert_eq!(asked() > before, elsewhere);
        w.close().await;
    }
}

/// Two devices sign out a third at the same moment: both succeed and both stay.
#[tokio::test(flavor = "multi_thread")]
async fn two_devices_sign_out_a_third_at_once() {
    let Some(w) = World::new(false).await else {
        return;
    };
    let desktop = w.alice().await;
    let laptop = w.approved_by(&desktop).await;
    let phone = w.approved_by(&laptop).await;
    let id = phone.id();
    let (one, two) = tokio::join!(
        desktop.client.sign_out_device(&id),
        laptop.client.sign_out_device(&id)
    );
    for key in [one.unwrap(), two.unwrap()] {
        assert!(
            matches!(key, KeyRemoval::Revoked | KeyRemoval::NoKey),
            "{key:?}"
        );
    }
    assert_eq!(w.approved().await, ids(&[&desktop, &laptop]));
}

/// Signing out all others takes one confirmation, for ending the sessions.
#[tokio::test(flavor = "multi_thread")]
async fn signing_out_all_others_takes_their_keys_away() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let desktop = w.alice().await;
    let laptop = w.approved_by(&desktop).await;
    let phone = w.approved_by(&laptop).await;
    let done = phone.client.sign_out_others(&unasked()).await.unwrap();
    assert_eq!(done.count, 2);
    // What the phone does once it is approved may still run, and finishes the sign-out first.
    assert!(
        matches!(done.key, KeyRemoval::Revoked | KeyRemoval::NoKey),
        "{:?}",
        done.key
    );
    assert_eq!(w.approved().await, ids(&[&phone]));
    assert!(w.ended(&desktop).await && w.ended(&laptop).await);
}

/// The server stores a revocation and then does not answer who reads the list, however often, until
/// the next start: every group is told all the same, and only once.
#[tokio::test(flavor = "multi_thread")]
async fn every_group_is_told_once_though_the_list_cannot_be_read() {
    let Some(w) = World::new(false).await else {
        return;
    };
    let mut desktop = w.alice().await;
    let mut laptop = w.approved_by(&desktop).await;
    let (_bob, _) = (w.community(&mut [&mut desktop, &mut laptop])).await;
    // What the new devices are owed goes out first.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let counted = || w.b_url.1.lock().unwrap().messages.clone();
    let before = counted();
    w.home.1.lock().unwrap().forgets = usize::MAX;
    let key = desktop.client.sign_out_device(&laptop.id()).await.unwrap();
    assert_eq!(key, KeyRemoval::Revoked);
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(counted(), before, "nothing is said before the list has it");

    let store = (desktop.client)
        .storage_for_tests(|s| s.export().unwrap())
        .await;
    desktop.client.close();
    w.home.1.lock().unwrap().forgets = 0;
    let again = w
        .start(desktop.actor, MemoryStore::import(&store).unwrap())
        .await;
    again.client.connect_host("b.test").await.unwrap();
    let told = || {
        let now = counted();
        now.iter()
            .map(|(group, n)| n - before.get(group).unwrap_or(&0))
            .filter(|n| *n > 0)
            .collect::<Vec<_>>()
    };
    until("the group is told", async || !told().is_empty()).await;
    // Another start has nothing left to say, once the answer is noted: a crash before that would
    // tell the group again, which does no harm.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let store = (again.client)
        .storage_for_tests(|s| s.export().unwrap())
        .await;
    again.client.close();
    let last = w
        .start(again.actor, MemoryStore::import(&store).unwrap())
        .await;
    last.client.connect_host("b.test").await.unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(told(), [1], "each group once");
}

const REQUEST_KEYS: &str = "reqkey/";

impl World {
    /// The published DM request key of Alice and the session that signed it.
    async fn request_key(&self) -> (String, String) {
        let st: Value = sqlx::query_scalar(
            "SELECT statement FROM chat_request_keys WHERE fid = 'alice@a.test'",
        )
        .fetch_one(&self.a.pool)
        .await
        .unwrap();
        let text = |name: &str| st[name].as_str().unwrap().to_owned();
        (text("key_id"), text("session_id"))
    }

    /// Says that the published key was signed by a session nobody has.
    async fn spoil_request_key(&self) {
        sqlx::query(
            "UPDATE chat_request_keys \
             SET statement = jsonb_set(statement, '{session_id}', '\"sghost\"')",
        )
        .execute(&self.a.pool)
        .await
        .unwrap();
    }

    /// Starts `device` again, without its DM request keys if `without`.
    async fn again(&self, device: Device, without: bool) -> Device {
        let raw = (device.client)
            .storage_for_tests(|s| s.export().unwrap())
            .await;
        device.client.close();
        let store = MemoryStore::import(&raw).unwrap();
        if without {
            for (key, _) in store.scan(REQUEST_KEYS).unwrap() {
                store.delete(&key).unwrap();
            }
        }
        self.start(device.actor, store).await
    }
}

impl Device {
    async fn has_request_key(&self, id: &str) -> bool {
        let key = format!("{REQUEST_KEYS}{id}");
        (self.client)
            .storage_for_tests(move |s| s.get(&key).unwrap().is_some())
            .await
    }
}

/// Two devices lack the private half of the published DM request key: after a while one key takes
/// its place, both have it, and it stays. Within a week no device does it again.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_key_nobody_holds_is_replaced_once() {
    set_request_key_wait(Duration::from_secs(4));
    let Some(w) = World::new(false).await else {
        return;
    };
    let desktop = w.alice().await;
    let laptop = w.approved_by(&desktop).await;
    let (first, _) = w.request_key().await;
    until("both have the key", async || {
        desktop.has_request_key(&first).await && laptop.has_request_key(&first).await
    })
    .await;
    let (desktop, laptop) = tokio::join!(w.again(desktop, true), w.again(laptop, true));
    assert_eq!(w.request_key().await.0, first, "it waits first");
    until("the key is replaced", async || {
        w.request_key().await.0 != first
    })
    .await;
    // Both have looked by then.
    tokio::time::sleep(Duration::from_secs(6)).await;
    let (second, signer) = w.request_key().await;
    until("both have the new key", async || {
        desktop.has_request_key(&second).await && laptop.has_request_key(&second).await
    })
    .await;
    assert_eq!(w.request_key().await.0, second);

    // The device that made it loses it, and the other one is away.
    let (maker, other) = if signer == desktop.id() {
        (desktop, laptop)
    } else {
        (laptop, desktop)
    };
    other.client.close();
    let _maker = w.again(maker, true).await;
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert_eq!(w.request_key().await.0, second, "not twice in a week");
}

/// The published statement does not verify, so nobody can seal a request to it: it is replaced at
/// once, but not again and again if this happens with the same signer.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_key_that_does_not_verify_is_replaced_at_once() {
    let Some(w) = World::new(false).await else {
        return;
    };
    let desktop = w.alice().await;
    let laptop = w.approved_by(&desktop).await;
    let (first, _) = w.request_key().await;
    laptop.client.close();
    w.spoil_request_key().await;
    let desktop = w.again(desktop, false).await;
    until("the key is replaced", async || {
        w.request_key().await.0 != first
    })
    .await;
    let (second, signer) = w.request_key().await;
    assert_eq!(signer, desktop.id());
    let desktop = w.again(desktop, false).await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(
        w.request_key().await,
        (second.clone(), signer),
        "it is fine"
    );

    w.spoil_request_key().await;
    let _desktop = w.again(desktop, false).await;
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert_eq!(w.request_key().await.0, second);
}

/// A session got a certificate for a new key, by a server whose clock is a little ahead, and is
/// offline since: the certificate it had before was given up, the session was not.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_with_a_new_key_is_not_taken_for_ended() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let desktop = w.alice().await;
    let laptop = w.approved_by(&desktop).await;
    let renewed = w.approved_by(&desktop).await;
    renewed.client.close();
    // The approval is from before the new certificate.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let actor = &renewed.actor;
    let csr = IdCsr::actor(&actor.fid, actor.session_id.clone(), &key).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let certs = w.a.state.actor_certs();
    let serial = certs.next_serial().await.unwrap();
    let identity = w.a.state.identity.clone().unwrap();
    let cert = identity.issue_actor(&csr, serial, now).unwrap();
    (certs
        .insert(&cert, &actor.fid, &actor.session_id, false, now)
        .await)
        .unwrap();
    let kept = Some(cert.serial());
    (certs
        .invalidate_session(&actor.fid, &actor.session_id, now + 60, kept)
        .await)
        .unwrap();
    // The list of sessions does not have it, so that only the certificates tell.
    sqlx::query("UPDATE sessions SET id_cert_expires_at = now() - interval '1 day' WHERE id = $1")
        .bind(actor.record)
        .execute(&w.a.pool)
        .await
        .unwrap();
    let report = (desktop.client)
        .report_lost(&[laptop.id()], &[], &confirmed())
        .await
        .unwrap();
    assert_eq!(report.key, KeyRemoval::Revoked);
    assert_eq!(w.approved().await, ids(&[&desktop, &renewed]));
}

// ----- the backup key (§4.9.4) -----------------------------------------------------------

/// A history key that only the backup has.
const OLD: [u8; 32] = [7; 32];

fn b64(bytes: &[u8]) -> String {
    harmony_e2ee::B64(bytes.to_vec()).to_b64u()
}

/// Whether the device has the key that was only in the backup.
async fn has_old(device: &Device) -> bool {
    let keys = (device.client.storage_for_tests(|s| s.scan("hk/").unwrap())).await;
    keys.iter().any(|(_, raw)| {
        let v: Value = serde_json::from_slice(raw).unwrap();
        v["entry"]["key"] == b64(&OLD)
    })
}

/// The vault key in use, as the device stores it.
async fn vault_of(device: &Device) -> Option<(String, String)> {
    let raw = (device.client.storage_for_tests(|s| s.get("vault").unwrap())).await?;
    let v: Value = serde_json::from_slice(&raw).unwrap();
    let text = |at: &str| v[at].as_str().unwrap().to_owned();
    Some((text("vault_id"), text("key")))
}

#[derive(sqlx::FromRow, Debug, Clone)]
struct Vault {
    vault_id: String,
    frozen: bool,
    finished: bool,
    records: i64,
}

impl World {
    /// Alice's devices, all of which have the backup key; what opens the backup; and [`OLD`] in
    /// it, which no device has.
    async fn with_backup(&self, devices: usize) -> (Vec<Device>, String) {
        let first = self.alice().await;
        let mut all = vec![first];
        let client = &all[0].client;
        until("there is a key", async || {
            client
                .storage_for_tests(|s| !s.scan("hk/").unwrap().is_empty())
                .await
                || client.create_community("Notes").await.is_err()
        })
        .await;
        client
            .storage_for_tests(|s| {
                let (_, raw) = s.scan("hk/").unwrap().remove(0);
                let mut v: Value = serde_json::from_slice(&raw).unwrap();
                v["entry"]["key"] = b64(&OLD).into();
                // Of a group no device is in any more: in their own group a key for an epoch to
                // come would not count.
                v["entry"]["group_id"] = b64(b"a group from earlier").into();
                v["confirmed"] = true.into();
                s.put("hk/test", &serde_json::to_vec(&v).unwrap()).unwrap();
            })
            .await;
        let code = client.vault_create_recovery_code().await.unwrap();
        client.vault_upload().await.unwrap();
        (client.storage_for_tests(|s| s.delete("hk/test").unwrap())).await;
        for _ in 1..devices {
            let next = self.approved_by(&all[0]).await;
            until("it has the backup key", async || {
                vault_of(&next).await.is_some()
            })
            .await;
            all.push(next);
        }
        for d in &all {
            assert!(!has_old(d).await);
        }
        (all, code)
    }

    /// The app is closed at once and starts again.
    async fn restart(&self, device: Device) -> Device {
        let store = (device.client.storage_for_tests(|s| s.export().unwrap())).await;
        device.client.close();
        self.start(device.actor, MemoryStore::import(&store).unwrap())
            .await
    }

    /// A new device of Alice that nobody has approved.
    async fn stranger(&self) -> Device {
        self.start(self.a.actor("alice").await, MemoryStore::new())
            .await
    }

    /// The frozen vaults first, by age.
    async fn vaults(&self) -> Vec<Vault> {
        sqlx::query_as(
            "SELECT vault_id, frozen_at IS NOT NULL AS frozen, finished_at IS NOT NULL AS finished, \
             (SELECT count(*) FROM chat_vault_records r WHERE r.fid = v.fid \
              AND r.vault_id = v.vault_id) AS records \
             FROM chat_vaults v WHERE fid = 'alice@a.test' ORDER BY frozen DESC, vault_id",
        )
        .fetch_all(&self.a.pool)
        .await
        .unwrap()
    }

    /// The fingerprints of the backup keys that count.
    /// The statements as Alice's devices get them.
    async fn statements(&self) -> Vec<Value> {
        let url = format!("{}/.p2/harmony-chat/v0/approvals/alice@a.test", self.home.0);
        let body: Value = reqwest::get(url).await.unwrap().json().await.unwrap();
        body["items"].as_array().unwrap().clone()
    }

    async fn backup_keys(&self) -> BTreeSet<[u8; 32]> {
        let url = format!("{}/.p2/harmony-chat/v0/approvals/alice@a.test", self.home.0);
        let body: Value = reqwest::get(url).await.unwrap().json().await.unwrap();
        let statements = Statements::from_items(body["items"].as_array().unwrap());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let view = View::at(u64::try_from(now).unwrap());
        (ApprovalSet::evaluate("alice@a.test", &statements, &view).unwrap()).vault_keys(&statements)
    }

    async fn all_finished(&self) {
        until("every old backup is finished", async || {
            let all = self.vaults().await;
            all.iter().any(|v| !v.frozen) && all.iter().all(|v| v.frozen == v.finished)
        })
        .await;
    }

    /// The 30 days are over: `code` approves a new device, and it has the old history.
    async fn is_safe(&self, code: &str) {
        self.all_finished().await;
        sqlx::query("DELETE FROM chat_vaults WHERE finished_at IS NOT NULL")
            .execute(&self.a.pool)
            .await
            .unwrap();
        let new = self.stranger().await;
        new.client.approve_with_recovery_code(code).await.unwrap();
        assert!(has_old(&new).await, "history was lost");
        new.client.close();
    }

    /// Everything that was sent to the backup since `from` names another vault than `old`.
    fn nothing_for(&self, old: &str, from: usize) {
        for (path, body) in &self.home.1.lock().unwrap().vault_writes[from..] {
            if path != "/vault/finished" && path != REVOKED {
                assert_ne!(body["vault_id"], old, "{path}");
            }
        }
    }

    /// Where the first revocation after `from` was stored. Until then the lost device may still
    /// have filled the backup.
    fn revoked_after(&self, from: usize) -> usize {
        let writes = &self.home.1.lock().unwrap().vault_writes[from..];
        from + (writes.iter().position(|(path, _)| path == REVOKED)).expect("a revocation")
    }

    fn writes(&self) -> usize {
        self.home.1.lock().unwrap().vault_writes.len()
    }
}

async fn needs_new_way(device: &Device) -> bool {
    device.client.vault_status().await.unwrap().needs_new_way
}

/// Nobody had a recovery code: the user sees nothing, and every device has the new key.
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_without_a_way_in_is_replaced_silently() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let (all, _) = w.with_backup(3).await;
    let [desktop, laptop, phone] = &all[..] else {
        unreachable!()
    };
    sqlx::query("DELETE FROM chat_vault_wrappers")
        .execute(&w.a.pool)
        .await
        .unwrap();
    let old = vault_of(desktop).await.unwrap();
    let before = w.backup_keys().await;
    let from = w.writes();
    let report = (desktop.client)
        .report_lost(&[phone.id()], &[laptop.id()], &confirmed())
        .await
        .unwrap();
    assert_eq!(report.backup, LostBackup::Replaced);
    assert!(!needs_new_way(desktop).await);
    w.all_finished().await;
    let status = desktop.client.vault_status().await.unwrap();
    let month = 30 * 86_400_000;
    assert!(status.old[0].finished);
    assert!(
        status.old[0].goes_at >= Some(status.old[0].frozen_at + month),
        "{status:?}"
    );
    let new = vault_of(desktop).await.unwrap();
    assert!(new.0 != old.0 && new.1 != old.1);
    assert!(has_old(desktop).await);
    until("the laptop has the new key", async || {
        vault_of(laptop).await.as_ref() == Some(&new)
    })
    .await;
    assert_eq!(
        vault_of(phone).await,
        Some(old.clone()),
        "the thief has the old one"
    );
    assert!(w.backup_keys().await.is_disjoint(&before));
    laptop.client.vault_upload().await.unwrap();
    w.nothing_for(&old.0, w.revoked_after(from));
    let code = laptop.client.vault_create_recovery_code().await.unwrap();
    w.is_safe(&code).await;
}

/// "Later" is where it stays: over a restart, on every device, also one that was away. Any of them
/// ends it. The old code approves nothing any more.
#[tokio::test(flavor = "multi_thread")]
async fn later_stays_until_any_device_makes_a_new_way() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let (mut all, old_code) = w.with_backup(3).await;
    let (phone, laptop, desktop) = (all.remove(2), all.remove(1), all.remove(0));
    let old = vault_of(&desktop).await.unwrap();
    let store = (laptop.client.storage_for_tests(|s| s.export().unwrap())).await;
    laptop.client.close();
    let from = w.writes();
    let report = (desktop.client)
        .report_lost(&[phone.id()], &[laptop.id()], &confirmed())
        .await
        .unwrap();
    assert_eq!(report.backup, LostBackup::NeedsNewWay);
    let desktop = w.restart(desktop).await;
    assert!(needs_new_way(&desktop).await);
    desktop.client.vault_upload().await.unwrap();
    let vaults = w.vaults().await;
    assert!(
        vaults.len() == 1 && vaults[0].frozen && !vaults[0].finished,
        "{vaults:?}"
    );

    let wrong = w.stranger().await;
    let err = wrong.client.approve_with_recovery_code(&old_code).await;
    assert!(matches!(err, Err(ChatError::BackupReplaced)), "{err:?}");
    assert_eq!(vault_of(&wrong).await, None);
    assert!(!has_old(&wrong).await);

    let laptop = w
        .start(laptop.actor, MemoryStore::import(&store).unwrap())
        .await;
    until("the laptop knows", async || needs_new_way(&laptop).await).await;
    until("the laptop has the new key", async || {
        vault_of(&laptop).await == vault_of(&desktop).await
    })
    .await;
    assert!(!laptop.client.vault_status().await.unwrap().waits_for_key);
    let code = laptop.client.vault_create_recovery_code().await.unwrap();
    assert!(!needs_new_way(&laptop).await && !needs_new_way(&desktop).await);
    w.nothing_for(&old.0, w.revoked_after(from));
    let err = wrong.client.approve_with_recovery_code(&old_code).await;
    assert!(matches!(err, Err(ChatError::BackupReplaced)), "{err:?}");
    w.is_safe(&code).await;
}

/// Each request fails once, before or after the server did what it asks for, and the app is
/// started again each time.
#[tokio::test(flavor = "multi_thread")]
async fn a_failure_between_any_two_steps_loses_nothing() {
    let steps = [
        ("POST", "/me/approvals", false),
        ("POST", "/me/approvals", true),
        ("GET", "/vault", false),
        ("GET", "/vault/records", false),
        ("POST", "/vault", false),
        ("POST", "/vault", true),
        ("PUT", "/vault/wrappers/", false),
        ("PUT", "/vault/wrappers/", true),
        ("POST", "/vault/records", false),
        ("POST", "/vault/records", true),
        ("POST", "/vault/finished", false),
        ("POST", "/vault/finished", true),
    ];
    let all: Vec<_> = (steps.into_iter().flat_map(|s| [(s, true), (s, false)]))
        // Without a way in there is no wrapper to store.
        .filter(|(step, way)| *way || step.0 != "PUT")
        .collect();
    for some in all.chunks(6) {
        let runs = some.iter().map(|(step, way)| fails_once(*step, *way));
        futures_util::future::join_all(runs).await;
    }
}

async fn fails_once(step: (&'static str, &'static str, bool), way: bool) {
    println!("step {step:?}, with a way in: {way}");
    let Some(w) = World::new(true).await else {
        return;
    };
    let (mut all, _) = w.with_backup(2).await;
    let (phone, desktop) = (all.remove(1), all.remove(0));
    if !way {
        sqlx::query("DELETE FROM chat_vault_wrappers")
            .execute(&w.a.pool)
            .await
            .unwrap();
    }
    let old = vault_of(&desktop).await.unwrap().0;
    w.home.1.lock().unwrap().fail = Some(step);
    let first = (desktop.client)
        .report_lost(&[phone.id()], &[], &confirmed())
        .await;
    // From when the provider has the revocation, though the device may not know it.
    let mut from = w.writes();
    let desktop = w.restart(desktop).await;
    // Refused, not answered: that is found out at once.
    let refused = first.unwrap().key == KeyRemoval::Pending;
    assert_eq!(refused, step == ("POST", "/me/approvals", false));
    if refused {
        (desktop.client)
            .report_lost(&[phone.id()], &[], &confirmed())
            .await
            .unwrap();
        from = w.writes();
    }
    let desktop = w.restart(desktop).await;
    until("the key is replaced", async || {
        vault_of(&desktop).await.is_some_and(|v| v.0 != old)
    })
    .await;
    let mut code = desktop.client.vault_create_recovery_code().await;
    let desktop = w.restart(desktop).await;
    if code.is_err() {
        if way {
            // Nobody has seen the code, though the server may have its wrapper.
            assert!(needs_new_way(&desktop).await);
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(w.vaults().await.iter().all(|v| !v.finished));
        }
        code = desktop.client.vault_create_recovery_code().await;
    }
    let code = code.unwrap();
    let desktop = w.restart(desktop).await;
    w.all_finished().await;
    assert!(
        w.home.1.lock().unwrap().fail.is_none(),
        "{step:?} never came"
    );
    w.nothing_for(&old, from);
    assert!(!needs_new_way(&desktop).await);
    w.is_safe(&code).await;
    desktop.client.close();
    w.close().await;
}

/// Two devices report the same loss at once: one key comes out of it, on both.
#[tokio::test(flavor = "multi_thread")]
async fn two_devices_replace_the_key_at_once() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let (all, _) = w.with_backup(3).await;
    let [desktop, laptop, phone] = &all[..] else {
        unreachable!()
    };
    let old = vault_of(desktop).await.unwrap();
    let (lost, keep) = ([phone.id()], [desktop.id(), laptop.id()]);
    let (yes, too) = (confirmed(), confirmed());
    let (one, two) = tokio::join!(
        desktop.client.report_lost(&lost, &keep, &yes),
        laptop.client.report_lost(&lost, &keep, &too),
    );
    assert_eq!(one.unwrap().backup, LostBackup::NeedsNewWay);
    assert_eq!(two.unwrap().backup, LostBackup::NeedsNewWay);
    until("both have the same new key", async || {
        let (a, b) = (vault_of(desktop).await, vault_of(laptop).await);
        a.is_some() && a == b && a.as_ref() != Some(&old)
    })
    .await;
    assert_eq!(w.backup_keys().await.len(), 1);
    let code = laptop.client.vault_create_recovery_code().await.unwrap();
    w.is_safe(&code).await;
}

/// S1: two devices report different losses at once: one key comes out of it, which neither of the
/// lost devices has.
#[tokio::test(flavor = "multi_thread")]
async fn two_different_losses_at_once_leave_one_key() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let (all, _) = w.with_backup(4).await;
    let [desktop, laptop, phone, tablet] = &all[..] else {
        unreachable!()
    };
    let all = [desktop.id(), laptop.id(), phone.id(), tablet.id()];
    let (yes, too) = (confirmed(), confirmed());
    let (first, second) = ([tablet.id()], [phone.id()]);
    let (one, two) = tokio::join!(
        desktop.client.report_lost(&first, &all, &yes),
        laptop.client.report_lost(&second, &all, &too),
    );
    assert_eq!(one.unwrap().key, KeyRemoval::Revoked);
    assert_eq!(two.unwrap().key, KeyRemoval::Revoked);
    assert_eq!(w.approved().await, ids(&[desktop, laptop]));
    assert_eq!(w.backup_keys().await.len(), 1);
    until("both have the same new key", async || {
        let (a, b) = (vault_of(desktop).await, vault_of(laptop).await);
        a.is_some() && a == b
    })
    .await;
    for lost in [phone, tablet] {
        assert_ne!(vault_of(lost).await, vault_of(desktop).await);
    }
    let code = laptop.client.vault_create_recovery_code().await.unwrap();
    w.is_safe(&code).await;
}

/// N4: the first of two losses is done, new backup and all, before its key has reached the device
/// that reports the second one. That lost device may have got the key, so it is replaced again.
#[tokio::test(flavor = "multi_thread")]
async fn a_loss_waits_for_the_key_another_one_has_just_made() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let (all, _) = w.with_backup(4).await;
    let [desktop, laptop, phone, tablet] = &all[..] else {
        unreachable!()
    };
    // Without a way in, the first one makes the new backup by itself.
    sqlx::query("DELETE FROM chat_vault_wrappers")
        .execute(&w.a.pool)
        .await
        .unwrap();
    let all = [desktop.id(), laptop.id(), phone.id(), tablet.id()];
    w.home.1.lock().unwrap().mute = true;
    let yes = confirmed();
    let first = desktop.client.report_lost(&[tablet.id()], &all, &yes).await;
    assert_eq!(first.unwrap().backup, LostBackup::Replaced);
    let between = vault_of(desktop).await;
    assert_ne!(vault_of(laptop).await, between);
    let (yes, lost) = (confirmed(), [phone.id()]);
    let (second, ()) = tokio::join!(laptop.client.report_lost(&lost, &all, &yes), async {
        tokio::time::sleep(Duration::from_millis(700)).await;
        w.home.1.lock().unwrap().mute = false;
    });
    let second = second.unwrap();
    assert_eq!(
        (second.key, second.backup),
        (KeyRemoval::Revoked, LostBackup::Replaced)
    );
    until("both have the same new key", async || {
        let (a, b) = (vault_of(desktop).await, vault_of(laptop).await);
        a.is_some() && a == b && a != between
    })
    .await;
    assert_eq!(w.backup_keys().await.len(), 1);
}

/// P5: while the key is on its way, a device is let in with the new recovery code. It stays.
#[tokio::test(flavor = "multi_thread")]
async fn who_is_let_in_while_a_loss_waits_for_the_key_stays() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let (all, _) = w.with_backup(3).await;
    let [desktop, laptop, tablet] = &all[..] else {
        unreachable!()
    };
    sqlx::query("DELETE FROM chat_vault_wrappers")
        .execute(&w.a.pool)
        .await
        .unwrap();
    let stay = [desktop.id(), laptop.id()];
    w.home.1.lock().unwrap().mute = true;
    let (yes, lost) = (confirmed(), [tablet.id()]);
    let first = desktop.client.report_lost(&lost, &stay, &yes).await;
    assert_eq!(first.unwrap().backup, LostBackup::Replaced);
    let between = vault_of(desktop).await;
    let code = desktop.client.vault_create_recovery_code().await.unwrap();
    let new = w.stranger().await;
    let yes = confirmed();
    let (replaced, ()) = tokio::join!(laptop.client.replace_backup_key(&yes), async {
        tokio::time::sleep(Duration::from_millis(700)).await;
        new.client.approve_with_recovery_code(&code).await.unwrap();
        w.home.1.lock().unwrap().mute = false;
    });
    assert_eq!(replaced.unwrap(), LostBackup::NeedsNewWay);
    assert_ne!(vault_of(laptop).await, between);
    assert_eq!(w.approved().await, ids(&[desktop, laptop, &new]));
}

/// P6: a loss waits for the key once, however often it is signed again.
#[tokio::test(flavor = "multi_thread")]
async fn a_loss_that_is_signed_again_does_not_wait_again() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let (all, _) = w.with_backup(4).await;
    let [desktop, laptop, phone, tablet] = &all[..] else {
        unreachable!()
    };
    let all = [desktop.id(), laptop.id(), phone.id(), tablet.id()];
    w.home.1.lock().unwrap().mute = true;
    let yes = confirmed();
    let first = desktop.client.report_lost(&[tablet.id()], &all, &yes).await;
    assert_eq!(first.unwrap().key, KeyRemoval::Revoked);
    w.home.1.lock().unwrap().stale = 3;
    // The new key has a backup, so that there is something to wait for.
    desktop.client.vault_create_recovery_code().await.unwrap();
    let since = std::time::Instant::now();
    let yes = confirmed();
    let second = (laptop.client.report_lost(&[phone.id()], &all, &yes).await).unwrap();
    let took = since.elapsed();
    assert_eq!(
        (second.key, second.backup),
        (KeyRemoval::Revoked, LostBackup::Unchecked)
    );
    assert_eq!(w.home.1.lock().unwrap().stale, 0);
    // Four times would be 24 seconds; what else a try does also takes time.
    let limits = Duration::from_secs(6)..Duration::from_secs(20);
    assert!(limits.contains(&took), "{took:?}");
}

/// M2: the user chose "Later", and a backup turns up that is not that of the new key: the key is
/// kept, the user is told, and a new backup can be made once that one is deleted.
#[tokio::test(flavor = "multi_thread")]
async fn a_foreign_backup_does_not_push_out_the_key_that_waits() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let (mut all, _) = w.with_backup(2).await;
    let (phone, desktop) = (all.remove(1), all.remove(0));
    (desktop.client)
        .report_lost(&[phone.id()], &[], &confirmed())
        .await
        .unwrap();
    let key = vault_of(&desktop).await.unwrap();
    assert!(!desktop.client.vault_status().await.unwrap().foreign);
    sqlx::query(
        "INSERT INTO chat_vaults (fid, vault_id, created_at, approver) \
         VALUES ('alice@a.test', '01HZZZZZZZZZZZZZZZZZZZZZZ9', 1, sha256('thief'))",
    )
    .execute(&w.a.pool)
    .await
    .unwrap();
    let desktop = w.restart(desktop).await;
    assert!(desktop.client.vault_status().await.unwrap().foreign);
    desktop.client.vault_upload().await.unwrap();
    let err = desktop.client.vault_create_recovery_code().await;
    assert!(matches!(err, Err(ChatError::BackupForeign)), "{err:?}");
    assert_eq!(vault_of(&desktop).await.unwrap(), key, "it is kept");
    assert_eq!(w.vaults().await.last().unwrap().records, 0);

    desktop.client.delete_vault(&confirmed()).await.unwrap();
    let code = desktop.client.vault_create_recovery_code().await.unwrap();
    assert!(!desktop.client.vault_status().await.unwrap().foreign);
    w.is_safe(&code).await;
}

/// S3: a device holds a key that nobody registered, from a device that was lost since. No backup
/// is made with it while another one counts.
#[tokio::test(flavor = "multi_thread")]
async fn no_backup_is_made_with_a_key_that_does_not_count() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let (all, _) = w.with_backup(3).await;
    let [desktop, laptop, phone] = &all[..] else {
        unreachable!()
    };
    let old = vault_of(desktop).await;
    (desktop.client)
        .report_lost(&[phone.id()], &[laptop.id()], &confirmed())
        .await
        .unwrap();
    until("the laptop has the new key", async || {
        let new = vault_of(laptop).await;
        new.is_some() && new != old
    })
    .await;
    let planted = serde_json::json!({
        "vault_id": "01HZZZZZZZZZZZZZZZZZZZZZZ9", "key": b64(&[9; 32]),
        "resent": true, "made": false,
    });
    // The laptop may still be storing what it was sent.
    until("the planted key stays", async || {
        (laptop.client)
            .storage_for_tests(|s| s.put("vault", planted.to_string().as_bytes()).unwrap())
            .await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        vault_of(laptop)
            .await
            .is_some_and(|(_, key)| key == b64(&[9; 32]))
    })
    .await;
    let before = w.writes();
    let err = laptop.client.vault_create_recovery_code().await;
    assert!(matches!(err, Err(ChatError::BackupKeyMissing)), "{err:?}");
    assert_eq!(w.writes(), before, "nothing was sent");
    assert_eq!(w.vaults().await.len(), 1);
}

/// "Later", and then another device is lost, which knows the key that has no backup yet.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_loss_replaces_a_key_without_a_backup() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let (all, _) = w.with_backup(3).await;
    let [desktop, laptop, phone] = &all[..] else {
        unreachable!()
    };
    let old = vault_of(desktop).await.unwrap();
    (desktop
        .client
        .report_lost(&[phone.id()], &[laptop.id()], &confirmed())
        .await)
        .unwrap();
    until("the laptop has the new key", async || {
        vault_of(laptop).await.is_some_and(|v| v != old)
    })
    .await;
    let second = vault_of(laptop).await.unwrap();
    let known = w.backup_keys().await;
    let report = (desktop.client)
        .report_lost(&[laptop.id()], &[], &confirmed())
        .await
        .unwrap();
    assert_eq!(report.backup, LostBackup::NeedsNewWay);
    assert_ne!(vault_of(desktop).await.unwrap(), second);
    assert!(w.backup_keys().await.is_disjoint(&known));
    let code = desktop.client.vault_create_recovery_code().await.unwrap();
    w.is_safe(&code).await;
}

/// "Later", and then every device is gone. The old code opens the old history after a fresh start,
/// and its key never counts again.
#[tokio::test(flavor = "multi_thread")]
async fn the_old_code_opens_the_old_history_after_a_fresh_start() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let (all, old_code) = w.with_backup(2).await;
    let old_id = vault_of(&all[0]).await.unwrap().0;
    let known = w.backup_keys().await;
    (all[0]
        .client
        .report_lost(&[all[1].id()], &[], &confirmed())
        .await)
        .unwrap();
    for d in &all {
        d.client.close();
    }
    let new = w.stranger().await;
    let err = new.client.approve_with_recovery_code(&old_code).await;
    assert!(matches!(err, Err(ChatError::BackupReplaced)), "{err:?}");
    new.client.start_fresh(&confirmed()).await.unwrap();
    let from = w.writes();
    let wrong = (new.client)
        .vault_restore_with_recovery_code("0000-0000-0000-0000-0000-0000-00")
        .await;
    assert!(matches!(wrong, Err(ChatError::VaultKeyWrong)), "{wrong:?}");
    let got = (new.client.vault_restore_with_recovery_code(&old_code).await).unwrap();
    assert!(got.keys > 0 && got.skipped == 0 && has_old(&new).await);
    let new = w.restart(new).await;
    assert_eq!(
        vault_of(&new).await,
        None,
        "it opens the old history and nothing else"
    );
    assert!(needs_new_way(&new).await);
    let code = new.client.vault_create_recovery_code().await.unwrap();
    let new = w.restart(new).await;
    assert!(w.backup_keys().await.is_disjoint(&known));
    w.nothing_for(&old_id, from);
    w.is_safe(&code).await;
    drop(new);
}

/// A server that takes no revocations: nothing is replaced, and the backup goes on.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_server_keeps_the_backup_key() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let (all, code) = w.with_backup(2).await;
    w.home.1.lock().unwrap().old = true;
    let old = vault_of(&all[0]).await;
    let report = (all[0]
        .client
        .report_lost(&[all[1].id()], &[], &confirmed())
        .await)
        .unwrap();
    assert_eq!(
        (report.key, report.backup),
        (KeyRemoval::Unsupported, LostBackup::Known)
    );
    let first = w.restart(all.into_iter().next().unwrap()).await;
    assert_eq!(vault_of(&first).await, old);
    assert!(!needs_new_way(&first).await);
    let new = w.stranger().await;
    new.client.approve_with_recovery_code(&code).await.unwrap();
    assert!(has_old(&new).await);
}

/// At an old server there is no new backup: it could not take the old backup key away. Nothing is
/// read, deleted or asked to be confirmed, also from the root after a fresh start.
#[tokio::test(flavor = "multi_thread")]
async fn at_an_old_server_there_is_no_new_backup() {
    for fresh in [false, true] {
        let Some(w) = World::new(true).await else {
            return;
        };
        let (mut all, code) = w.with_backup(2).await;
        let mut first = all.remove(1);
        w.home.1.lock().unwrap().old = true;
        if fresh {
            first.client.start_fresh(&confirmed()).await.unwrap();
            first = w.restart(first).await;
            until("the key counts", async || w.backup_keys().await.len() == 1).await;
        }
        let before = (
            vault_of(&first).await,
            w.backup_keys().await,
            w.statements().await,
            w.approved().await,
        );
        for prompt in [unasked(), confirmed()] {
            let err = first.client.remake_backup(&prompt).await.unwrap_err();
            assert_eq!(err.code(), Some(&ChatErrorCode::Unsupported), "{err:?}");
        }
        let after = (
            vault_of(&first).await,
            w.backup_keys().await,
            w.statements().await,
            w.approved().await,
        );
        assert_eq!(after, before);
        let new = w.stranger().await;
        new.client.approve_with_recovery_code(&code).await.unwrap();
        assert!(has_old(&new).await);
        w.close().await;
    }
}

/// How the key of the old backup came to count again after the fresh start, if it did.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Again {
    No,
    Restart,
    /// "Start fresh" on the waiting screen: the server says at once that the device is approved.
    Waiting,
}

/// R1: whatever counted before, a new backup leaves its own key and no other, also after more
/// starts.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_backup_leaves_no_other_backup_key() {
    for again in [Again::No, Again::Restart, Again::Waiting] {
        println!("{again:?}");
        let Some(w) = World::new(true).await else {
            return;
        };
        let (mut all, code) = w.with_backup(3).await;
        let (other, mut first) = (all.remove(2), all.remove(1));
        let known = w.backup_keys().await;
        assert_eq!(known.len(), 1);
        if again == Again::Waiting {
            other.client.start_fresh(&confirmed()).await.unwrap();
            first = w.restart(first).await;
            assert_eq!(w.approved().await, ids(&[&other]));
        }
        first.client.start_fresh(&confirmed()).await.unwrap();
        if again == Again::Restart {
            first = w.restart(first).await;
        }
        if again != Again::No {
            until("the old key counts again", async || {
                w.backup_keys().await == known
            })
            .await;
        }
        let new_code = first.client.remake_backup(&confirmed()).await.unwrap();
        let now = w.backup_keys().await;
        assert!(now.len() == 1 && now.is_disjoint(&known));
        for _ in 0..2 {
            first = w.restart(first).await;
            first.client.approval_status().await.unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert_eq!(w.backup_keys().await, now);
        }
        assert_eq!(w.approved().await, ids(&[&first]));
        let new = w.stranger().await;
        assert!(new.client.approve_with_recovery_code(&code).await.is_err());
        (new.client.approve_with_recovery_code(&new_code).await).unwrap();
        assert!(has_old(&new).await);
        w.close().await;
    }
}

/// R1: a new backup that fails at any request can be made with another call, and loses nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_backup_that_was_interrupted_can_be_made_again() {
    let steps = [
        ("POST", "/me/approvals", true),
        ("PUT", "/vault/wrappers/", true),
    ];
    futures_util::future::join_all(steps.map(interrupted)).await;
}

async fn interrupted(step: (&'static str, &'static str, bool)) {
    println!("step {step:?}");
    let Some(w) = World::new(true).await else {
        return;
    };
    let (mut all, _) = w.with_backup(2).await;
    let first = all.remove(1);
    let known = w.backup_keys().await;
    first.client.start_fresh(&confirmed()).await.unwrap();
    let first = w.restart(first).await;
    until("the old key counts again", async || {
        w.backup_keys().await == known
    })
    .await;
    w.home.1.lock().unwrap().fail = Some(step);
    for _ in 0..2 {
        if first.client.remake_backup(&confirmed()).await.is_ok() {
            break;
        }
    }
    assert!(
        w.home.1.lock().unwrap().fail.is_none(),
        "{step:?} never came"
    );
    let first = w.restart(first).await;
    println!("again after {step:?}");
    let code = first.client.remake_backup(&confirmed()).await.unwrap();
    let first = w.restart(first).await;
    let now = w.backup_keys().await;
    assert!(now.len() == 1 && now.is_disjoint(&known), "{step:?}");
    first.client.close();
    let new = w.stranger().await;
    new.client.approve_with_recovery_code(&code).await.unwrap();
    assert!(has_old(&new).await, "{step:?}: history was lost");
    w.close().await;
}

/// R2: a device that is not approved reports a loss. The backup key was not touched, and the answer
/// says so; that stays true once the device is approved and has made up for the rest.
#[tokio::test(flavor = "multi_thread")]
async fn a_loss_from_an_unapproved_device_leaves_the_backup_at_risk() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let (mut all, _) = w.with_backup(2).await;
    let (thief, desktop) = (all.remove(1), all.remove(0));
    let known = w.backup_keys().await;
    thief.client.start_fresh(&confirmed()).await.unwrap();
    let thief = w.restart(thief).await;
    until("its key counts", async || w.backup_keys().await == known).await;
    let desktop = w.restart(desktop).await;
    let report = (desktop.client)
        .report_lost(&[thief.id()], &[], &confirmed())
        .await
        .unwrap();
    assert_eq!(
        (report.key, report.backup),
        (KeyRemoval::NotApproved, LostBackup::Known)
    );
    assert_eq!(w.backup_keys().await, known);
    assert!(desktop.client.remake_backup(&confirmed()).await.is_err());
    assert_eq!(w.backup_keys().await, known, "nothing was touched");
    assert!(desktop.client.vault_status().await.unwrap().exists);

    desktop.client.start_fresh(&confirmed()).await.unwrap();
    until("nothing is owed", async || {
        (desktop.client.pending_sign_outs().await.unwrap()).is_empty()
    })
    .await;
    until("the same key counts", async || {
        w.backup_keys().await == known
    })
    .await;
    let backup = desktop.client.replace_backup_key(&confirmed()).await;
    assert_eq!(backup.unwrap(), LostBackup::NeedsNewWay);
    assert!(w.backup_keys().await.is_disjoint(&known));
}

/// The same, and another device approves it: the owed removal is that of a sign-out and leaves the
/// backup key, which can then be replaced.
#[tokio::test(flavor = "multi_thread")]
async fn an_owed_loss_leaves_the_backup_key_to_be_replaced() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let (mut all, _) = w.with_backup(2).await;
    let (phone, desktop) = (all.remove(1), all.remove(0));
    let known = w.backup_keys().await;
    let new = w.stranger().await;
    let report = (new.client)
        .report_lost(&[phone.id()], &[], &confirmed())
        .await
        .unwrap();
    // It has no backup key, so it cannot tell.
    assert_eq!(
        (report.key, report.backup),
        (KeyRemoval::NotApproved, LostBackup::Unchecked)
    );
    until("the codes are compared", async || {
        desktop.client.start_verification(&new.id()).await.is_ok()
    })
    .await;
    (desktop.client.approve_device(&new.id(), &confirmed()).await).unwrap();
    until("the key is taken away", async || {
        w.approved().await == ids(&[&desktop, &new])
    })
    .await;
    assert_eq!(w.backup_keys().await, known);
    until("it has the backup key", async || {
        vault_of(&new).await.is_some()
    })
    .await;
    new.client.replace_backup_key(&confirmed()).await.unwrap();
    assert!(w.backup_keys().await.is_disjoint(&known));
}

/// A record that does not open, or one the server leaves out: the old backup is never finished,
/// while the new one gets the rest.
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_that_was_not_read_completely_stays() {
    for (sql, read) in [
        (
            "INSERT INTO chat_vault_records (fid, vault_id, id, nonce, ciphertext, created_at) \
             SELECT fid, vault_id, '01JE7R5C0000000000000000GN', nonce, ciphertext, created_at \
             FROM chat_vault_records LIMIT 1",
            harmony_e2ee::OldVaultRead::Partly,
        ),
        ("SELECT 1", harmony_e2ee::OldVaultRead::Unread),
    ] {
        let Some(w) = World::new(true).await else {
            return;
        };
        let (all, _) = w.with_backup(2).await;
        sqlx::query(sql).execute(&w.a.pool).await.unwrap();
        w.home.1.lock().unwrap().short_lists = read == harmony_e2ee::OldVaultRead::Unread;
        (all[0]
            .client
            .report_lost(&[all[1].id()], &[], &confirmed())
            .await)
            .unwrap();
        // Before there is anything that can take its place, the server refuses the mark.
        let old = w.vaults().await.remove(0);
        let code = all[0].client.vault_create_recovery_code().await.unwrap();
        let first = w.restart(all.into_iter().next().unwrap()).await;
        first.client.vault_upload().await.unwrap();
        tokio::time::sleep(Duration::from_secs(3)).await;
        let vaults = w.vaults().await;
        assert_eq!(vaults.len(), 2, "{vaults:?}");
        assert!(
            vaults[0].vault_id == old.vault_id && !vaults[0].finished,
            "{vaults:?}"
        );
        assert!(vaults[1].records > 0, "{vaults:?}");
        let status = first.client.vault_status().await.unwrap();
        assert_eq!(status.old[0].read, Some(read));
        assert!(!status.needs_new_way);
        assert!(
            !w.home
                .1
                .lock()
                .unwrap()
                .vault_writes
                .iter()
                .any(|(p, _)| p == "/vault/finished")
        );
        w.home.1.lock().unwrap().short_lists = false;
        if read == harmony_e2ee::OldVaultRead::Unread {
            // It is read again when the server gives all of it.
            let _first = w.restart(first).await;
            w.is_safe(&code).await;
        }
    }
}

/// The key of a backup that was deleted is registered still, and the lost device knows it.
#[tokio::test(flavor = "multi_thread")]
async fn a_loss_takes_away_the_key_of_a_deleted_backup() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let (all, _) = w.with_backup(2).await;
    all[0].client.delete_vault(&confirmed()).await.unwrap();
    assert_eq!(w.backup_keys().await.len(), 1);
    let report = (all[0]
        .client
        .report_lost(&[all[1].id()], &[], &confirmed())
        .await)
        .unwrap();
    assert_eq!(
        (report.key, report.backup),
        (KeyRemoval::Revoked, LostBackup::None)
    );
    assert_eq!(w.backup_keys().await.len(), 0);
    let code = all[0].client.vault_create_recovery_code().await.unwrap();
    let new = w.stranger().await;
    new.client.approve_with_recovery_code(&code).await.unwrap();
}

/// The only device with the new key signs out before the others have it: they say what is
/// missing, and can replace the key once more.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_key_that_never_arrives_can_be_replaced() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let (all, _) = w.with_backup(3).await;
    let [desktop, laptop, phone] = &all[..] else {
        unreachable!()
    };
    w.home.1.lock().unwrap().mute = true;
    (desktop
        .client
        .report_lost(&[phone.id()], &[laptop.id()], &confirmed())
        .await)
        .unwrap();
    desktop.client.sign_out().await.unwrap();
    w.home.1.lock().unwrap().mute = false;
    until("the laptop waits for the key", async || {
        laptop.client.vault_status().await.unwrap().waits_for_key
    })
    .await;
    let err = laptop.client.vault_create_recovery_code().await;
    assert!(matches!(err, Err(ChatError::BackupKeyMissing)), "{err:?}");
    assert!(laptop.client.replace_backup_key(&unasked()).await.is_err());
    let backup = laptop
        .client
        .replace_backup_key(&confirmed())
        .await
        .unwrap();
    assert_eq!(backup, LostBackup::NeedsNewWay);
    assert_eq!(w.approved().await, ids(&[laptop]));
    let code = laptop.client.vault_create_recovery_code().await.unwrap();
    w.is_safe(&code).await;
}

// ----- what the app is told ----------------------------------------------------------------

impl Device {
    /// The first event of the coming ones that `f` takes.
    async fn hears<T>(&mut self, what: &str, f: impl Fn(&Event) -> Option<T>) -> T {
        let found = tokio::time::timeout(WAIT, async {
            while let Some(e) = self.events.next_event().await {
                if let Some(found) = f(&e) {
                    return found;
                }
            }
            panic!("the events ended before {what}");
        });
        found
            .await
            .unwrap_or_else(|_| panic!("never heard of {what}"))
    }
}

fn pending(event: &Event) -> Option<Vec<String>> {
    match event {
        Event::SignOutsPending { sessions } => Some(sessions.clone()),
        _ => None,
    }
}

/// The app of a device that another one signs out is told by whom, though the statement comes
/// after the end of the session.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_is_told_who_signed_it_out() {
    let Some(w) = World::new(false).await else {
        return;
    };
    let desktop = w.alice().await;
    let mut laptop = w.approved_by(&desktop).await;
    desktop.client.sign_out_device(&laptop.id()).await.unwrap();
    let by = laptop.hears("who did it", |e| match e {
        Event::SignedOut(by) => Some(by.clone()),
        _ => None,
    });
    let by = by.await;
    assert_eq!(by.session_id, Some(desktop.id()));
    assert_eq!(by.reason, "signed_out");
}

/// A key that still counts after a sign-out is shown until it does not any more.
#[tokio::test(flavor = "multi_thread")]
async fn a_pending_sign_out_is_told_until_it_is_done() {
    let Some(w) = World::new(false).await else {
        return;
    };
    let mut desktop = w.alice().await;
    let laptop = w.approved_by(&desktop).await;
    assert_eq!(
        desktop.client.pending_sign_outs().await.unwrap(),
        Vec::<String>::new()
    );
    w.home.1.lock().unwrap().refuses = true;
    let key = desktop.client.sign_out_device(&laptop.id()).await.unwrap();
    assert_eq!(key, KeyRemoval::Pending);
    let owed = vec![laptop.id()];
    assert_eq!(desktop.client.pending_sign_outs().await.unwrap(), owed);
    assert_eq!(desktop.hears("the pending one", pending).await, owed);
    w.home.1.lock().unwrap().refuses = false;
    let mut desktop = w.restart(desktop).await;
    assert_eq!(
        desktop.hears("the end of it", pending).await,
        Vec::<String>::new()
    );
    assert_eq!(
        desktop.client.pending_sign_outs().await.unwrap(),
        Vec::<String>::new()
    );
}

/// Every device's app is told by itself that the backup needs a new way in, and that it has one.
#[tokio::test(flavor = "multi_thread")]
async fn every_device_is_told_that_the_backup_changed() {
    let Some(w) = World::new(true).await else {
        return;
    };
    let (mut all, _) = w.with_backup(3).await;
    let (phone, mut laptop, mut desktop) = (all.remove(2), all.remove(1), all.remove(0));
    (desktop.client)
        .report_lost(&[phone.id()], &[laptop.id()], &confirmed())
        .await
        .unwrap();
    let needs = |e: &Event| match e {
        Event::BackupChanged(s) => s.needs_new_way.then_some(()),
        _ => None,
    };
    desktop.hears("the new way it needs", needs).await;
    // The new key may come after the first word of it. Then the app is told once more.
    laptop
        .hears("the new way it needs, and its key", |e| match e {
            Event::BackupChanged(s) => (s.needs_new_way && s.this_device_holds_key).then_some(()),
            _ => None,
        })
        .await;
    laptop.client.vault_create_recovery_code().await.unwrap();
    laptop
        .hears("the new way", |e| match e {
            Event::BackupChanged(s) => {
                (!s.needs_new_way && s.has_recovery_code && s.this_device_holds_key).then_some(())
            }
            _ => None,
        })
        .await;
}

/// The server of a member is away while somebody is added, longer than the newcomer asks at short
/// intervals: once it is back the newcomer gets into the group by itself, without a restart.
#[tokio::test(flavor = "multi_thread")]
async fn a_newcomer_gets_in_once_the_server_with_the_certificates_is_back() {
    let Some(w) = World::new(false).await else {
        return;
    };
    let alice = w.alice().await;
    let view = alice.client.create_community("Home").await.unwrap();
    let channel = (view.channels.iter())
        .find(|c| c.name.as_deref() == Some("general"))
        .unwrap()
        .id
        .clone();
    let invite = (alice.client)
        .create_invite(&view.community.id, &NewInvite::default())
        .await
        .unwrap();
    let mut bob = w.first(&w.b, "bob").await;
    w.bobs_way.1.lock().unwrap().no_certs = true;
    (bob.client.accept_invite_on("a.test", &invite.code).await).unwrap();
    let id = bob.id();
    let waiting = async || -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM chat_welcomes WHERE session_id = $1")
            .bind(&id)
            .fetch_one(&w.a.pool)
            .await
            .unwrap()
    };
    until("Bob is welcomed", async || waiting().await == 1).await;
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert_eq!(waiting().await, 1, "taken without the certificates");

    w.bobs_way.1.lock().unwrap().no_certs = false;
    until("the welcome is taken", async || waiting().await == 0).await;
    alice.client.send_text(&channel, "hello Bob").await.unwrap();
    bob.reads("hello Bob").await;
}
