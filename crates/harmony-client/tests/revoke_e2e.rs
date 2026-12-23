// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Signing out devices and reporting them lost, against two real servers: Alice's devices live
//! on a.test, her contact Bob on b.test, which hosts their community. Needs
//! `HARMONY_TEST_DATABASE_URL`.

#![allow(clippy::struct_excessive_bools, clippy::too_many_lines)]

#[path = "../../harmony-server/tests/fed_support/mod.rs"]
mod fed_support;

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::response::IntoResponse as _;
use fed_support::{Actor, Mesh, Node};
use harmony_client::certs::HttpCertResolver;
use harmony_client::chat::{
    ChatClient, ChatClientConfig, ChatEvents, Event, KeyRemoval, LostBackup, NewInvite,
    StaticTokenSource, set_request_key_wait, signed_out_by,
};
use harmony_client::login::StepUpPrompt;
use harmony_core::certs::IdCsr;
use harmony_core::keys::SigningKey;
use harmony_e2ee::approval::{ApprovalSet, Statements, View};
use harmony_e2ee::{MemoryStore, Storage as _};
use harmony_server::chat::{ChatServices, HeaderSensitive, extension_with_handle};
use harmony_server::federation::FederatedCerts;
use harmony_server::repo::ServiceRepo;
use serde_json::Value;

const WAIT: Duration = Duration::from_secs(30);

/// What a server does differently for whoever reaches it at one address.
#[derive(Default)]
struct Knobs {
    /// Leaves revocations out of what it serves.
    withholds: bool,
    /// Does not say that it takes revocations, as before they existed.
    old: bool,
    /// Does not answer who asks for approvals.
    silent: bool,
    /// Fails to store revocations.
    refuses: bool,
    /// Never answers who brings a revocation.
    hangs: bool,
    /// Lets nobody take a device out of its groups.
    keeps_devices: bool,
    /// How often approvals were asked for.
    asked: usize,
    /// How many revocations it was brought.
    brought: usize,
    /// How many times it fails to answer who asks for approvals once it was brought a revocation.
    forgets: usize,
    /// How many application messages each group was brought.
    messages: HashMap<String, usize>,
}

type SharedKnobs = Arc<Mutex<Knobs>>;

async fn turned(
    axum::extract::State(knobs): axum::extract::State<SharedKnobs>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let path = req.uri().path().to_owned();
    if req.method() == "POST" && path.ends_with("/me/approvals") {
        let (parts, body) = req.into_parts();
        let raw = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        if String::from_utf8_lossy(&raw).contains("\"revoked\"") {
            let (refuses, hangs) = {
                let mut k = knobs.lock().unwrap();
                k.brought += 1;
                (k.refuses, k.hangs)
            };
            if hangs {
                tokio::time::sleep(Duration::from_mins(5)).await;
            }
            if refuses {
                return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
        }
        return next
            .run(axum::extract::Request::from_parts(parts, raw.into()))
            .await;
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
    let k = knobs.lock().unwrap();
    if k.withholds
        && let Some(items) = body["items"].as_array_mut()
    {
        items.retain(|st| st.get("revoked").is_none());
    }
    if k.old {
        body.as_object_mut().unwrap().remove("revocations");
    }
    axum::Json(body).into_response()
}

/// Serves `node` at an address of its own.
async fn serve(node: &Node) -> (String, SharedKnobs) {
    let knobs = SharedKnobs::default();
    let app =
        (node.router.clone()).layer(axum::middleware::from_fn_with_state(knobs.clone(), turned));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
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
    let key = desktop.client.sign_out_device(&laptop.id()).await.unwrap();
    assert_eq!(key, KeyRemoval::Revoked);
    assert!(w.ended(&laptop).await);
    assert_eq!(w.approved().await, ids(&[&desktop, &offline, &expired]));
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
    assert_eq!(signed_out_by(&w.home.0, store).await.unwrap(), Some(by));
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
    assert_eq!((done.count, done.key), (2, KeyRemoval::Revoked));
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
