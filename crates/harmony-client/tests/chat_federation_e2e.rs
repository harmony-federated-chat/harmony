// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Two servers, two actors, one community on the second server: the actor of the first server
//! joins with an invite, gets an FSAT by key trial, holds a gateway connection to each host,
//! and both read each other's messages. Also direct messages across the two servers (spec §3.3):
//! the inbox, the shared DM host and the tie-break of a race. Needs `HARMONY_TEST_DATABASE_URL`.

#![allow(
    clippy::items_after_statements,
    clippy::too_many_lines,
    clippy::assert_is_empty
)]

#[path = "../../harmony-server/tests/fed_support/mod.rs"]
mod fed_support;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use fed_support::{Actor, Mesh, Node};
use harmony_client::certs::HttpCertResolver;
use harmony_client::chat::{
    Activity, ActivityKind, ChatClient, ChatClientConfig, ChatError, ChatEvents, CustomStatus,
    Event, HostEvent, MessageContent, NewInvite, Space, StaticTokenSource, StatusEmoji,
    StatusUpdate, WebhookPost, post_webhook,
};
use harmony_client::login::Hsat;
use harmony_client::migration::MigrationClient;
use harmony_core::fid::Fid;
use harmony_core::session_id::SessionId;
use harmony_e2ee::approval::Statements;
use harmony_e2ee::{ApprovalStatus, CertResolver, Lookup, MemoryStore, SessionCerts};
use harmony_server::repo::ServiceRepo;

const WAIT: Duration = Duration::from_secs(30);

/// Certificates the test registered; approval statements (§4.2.7) come from the providers.
#[derive(Default, Clone)]
struct Directory(
    Arc<RwLock<HashMap<(String, String), SessionCerts>>>,
    Arc<std::sync::OnceLock<HttpCertResolver>>,
);

impl Directory {
    /// Fetches approvals from the chat servers at `urls` (by domain).
    fn new(urls: &HashMap<String, String>) -> Self {
        let dir = Self::default();
        let resolver = HttpCertResolver::new(reqwest::Client::new());
        for (domain, url) in urls {
            resolver.set_server(domain, url);
        }
        let _ = dir.1.set(resolver);
        dir
    }

    fn add(&self, node: &Node, actor: &Actor) {
        self.0.write().unwrap().insert(
            (actor.fid.to_string(), actor.session_id.to_string()),
            SessionCerts {
                home_server: node.identity.cert(),
                certs: vec![actor.cert.clone()],
                revoked_at: None,
            },
        );
    }
}

impl CertResolver for Directory {
    fn approvals(&self, fid: &Fid, session_id: &SessionId) -> Lookup<Statements> {
        self.1
            .get()
            .map_or(Lookup::NotFound, |r| r.approvals(fid, session_id))
    }

    fn known_approvals(&self, fid: &Fid) -> Option<Arc<Statements>> {
        self.1.get()?.known_approvals(fid)
    }

    fn ask_approvals(&self, fid: &Fid, session_id: &SessionId) -> Lookup<Statements> {
        self.1
            .get()
            .map_or(Lookup::NotFound, |r| r.ask_approvals(fid, session_id))
    }

    fn forget_approvals(&self, fid: &Fid) {
        if let Some(r) = self.1.get() {
            r.forget_approvals(fid);
        }
    }

    fn session_certs(&self, fid: &Fid, session_id: &SessionId) -> Lookup<SessionCerts> {
        match self
            .0
            .read()
            .unwrap()
            .get(&(fid.to_string(), session_id.to_string()))
        {
            Some(c) => Lookup::Found(c.clone()),
            None => Lookup::NotFound,
        }
    }
}

async fn serve(node: &Node) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let app = node.router.clone();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

/// `actor` offers the chat service at `url`.
async fn register_chat(actor: &Actor, url: &str, node: &Node) {
    register_service(actor, "harmony-chat", url, node).await;
}

async fn register_service(actor: &Actor, service: &str, url: &str, node: &Node) {
    ServiceRepo::new(node.pool.clone())
        .add(&actor.fid.to_string(), service, url, true)
        .await
        .unwrap();
}

async fn expect_text(events: &mut ChatEvents, text: &str) {
    let result = tokio::time::timeout(WAIT, async {
        while let Some(e) = events.next_event().await {
            if let Event::MessageCreated(m) | Event::MessageDecrypted(m) = &e
                && m.text() == Some(text)
            {
                return true;
            }
        }
        false
    })
    .await;
    assert_eq!(result, Ok(true), "never saw {text:?}");
}

type Client = (ChatClient<MemoryStore>, ChatEvents);

struct Pair {
    alice: Client,
    bob: Client,
    directory: Directory,
    urls: HashMap<String, String>,
    // The servers stay alive for the test.
    nodes: (Node, Node),
    mesh: Arc<Mesh>,
    /// Alice (a.test) and Bob (b.test) as the servers made them, with their session keys.
    actors: (Actor, Actor),
}

async fn start(
    domain: &str,
    actor: &Actor,
    urls: &HashMap<String, String>,
    dir: &Directory,
) -> Client {
    start_with(domain, actor, urls, dir, MemoryStore::new()).await
}

/// The same with the keys of an earlier run.
async fn start_with(
    domain: &str,
    actor: &Actor,
    urls: &HashMap<String, String>,
    dir: &Directory,
    store: MemoryStore,
) -> Client {
    let mut config = ChatClientConfig::new(&urls[domain]).unwrap();
    config.host = domain.to_owned();
    config.server_urls = urls.clone();
    let source = Arc::new(StaticTokenSource::new(
        actor.hsat.clone(),
        actor.key.clone(),
        actor.cert.clone(),
    ));
    ChatClient::start(config, source, store, Arc::new(dir.clone()))
        .await
        .unwrap()
}

/// Alice on a.test, Bob on b.test, both clients started.
async fn pair() -> Option<Pair> {
    pair_with(&[]).await
}

/// The same, with settings for the first server (a.test).
async fn pair_with(a_settings: &[(&str, &str)]) -> Option<Pair> {
    pair_full(a_settings, &[]).await
}

/// The same, with settings for both servers.
async fn pair_full(a_settings: &[(&str, &str)], b_settings: &[(&str, &str)]) -> Option<Pair> {
    pair_knowing(a_settings, b_settings, &[]).await
}

/// The same, with the addresses of further servers in the clients' address books.
async fn pair_knowing(
    a_settings: &[(&str, &str)],
    b_settings: &[(&str, &str)],
    others: &[(&str, &str)],
) -> Option<Pair> {
    let mesh = Arc::new(Mesh::default());
    let a = Node::new("a.test", &mesh, a_settings).await?;
    let b = Node::new("b.test", &mesh, b_settings).await?;
    let mut urls: HashMap<String, String> = HashMap::from([
        ("a.test".to_owned(), serve(&a).await),
        ("b.test".to_owned(), serve(&b).await),
    ]);
    urls.extend(
        others
            .iter()
            .map(|(domain, url)| ((*domain).to_owned(), (*url).to_owned())),
    );
    let (alice, bob) = (a.actor("alice").await, b.actor("bob").await);
    // Each actor offers chat at its own server (core §7.2). The server does this itself for
    // accounts made through SCIM; these test actors are made without one.
    register_chat(&alice, &urls["a.test"], &a).await;
    register_chat(&bob, &urls["b.test"], &b).await;
    let directory = Directory::new(&urls);
    for (node, actor) in [(&a, &alice), (&b, &bob)] {
        directory.add(node, actor);
    }
    Some(Pair {
        alice: start("a.test", &alice, &urls, &directory).await,
        bob: start("b.test", &bob, &urls, &directory).await,
        directory,
        urls,
        nodes: (a, b),
        mesh,
        actors: (alice, bob),
    })
}

/// Alice (a.test), Bob (b.test) and Carol (c.test), and Dave, a second actor on a.test.
struct Trio {
    alice: Client,
    bob: Client,
    carol: Client,
    dave: Client,
    /// Alice (a.test) as her server made her, to sign her persona certificates.
    me: Actor,
    /// Carol (c.test) as her server made her, and where a.test is served.
    carol_actor: Actor,
    url_a: String,
    nodes: (Node, Node, Node),
}

async fn trio() -> Option<Trio> {
    Box::pin(trio_with(|router| router)).await
}

/// [`trio`], with Bob's server behind `wrap`.
async fn trio_with(wrap: impl FnOnce(axum::Router) -> axum::Router) -> Option<Trio> {
    let mesh = Arc::new(Mesh::default());
    let a = Node::new("a.test", &mesh, &[]).await?;
    let mut b = Node::new("b.test", &mesh, &[]).await?;
    b.router = wrap(b.router.clone());
    let c = Node::new("c.test", &mesh, &[]).await?;
    let urls: HashMap<String, String> = HashMap::from([
        ("a.test".to_owned(), serve(&a).await),
        ("b.test".to_owned(), serve(&b).await),
        ("c.test".to_owned(), serve(&c).await),
    ]);
    let (alice, bob) = (a.actor("alice").await, b.actor("bob").await);
    let (carol, dave) = (c.actor("carol").await, a.actor("dave").await);
    let actors = [(&a, &alice), (&b, &bob), (&c, &carol), (&a, &dave)];
    for (node, actor) in actors {
        register_chat(actor, &urls[&node.domain], node).await;
    }
    let directory = Directory::new(&urls);
    for (node, actor) in actors {
        directory.add(node, actor);
    }
    Some(Trio {
        alice: start("a.test", &alice, &urls, &directory).await,
        bob: start("b.test", &bob, &urls, &directory).await,
        carol: start("c.test", &carol, &urls, &directory).await,
        dave: start("a.test", &dave, &urls, &directory).await,
        me: alice,
        carol_actor: carol,
        url_a: urls["a.test"].clone(),
        nodes: (a, b, c),
    })
}

/// A group DM of a.test with Carol and Dave in it.
async fn group_with_carol(trio: &Trio) -> String {
    let group = trio
        .alice
        .0
        .create_dm(&["carol@c.test", "dave@a.test"], Some("trip"))
        .await
        .unwrap();
    accept_request(&trio.carol.0, &group.id).await;
    expect_dm(&trio.carol.0, &group.id).await;
    group.id
}

/// The request for `dm_id` in the list of `client`, once it is there.
async fn wait_request(
    client: &ChatClient<MemoryStore>,
    dm_id: &str,
) -> harmony_client::chat::DmRequest {
    tokio::time::timeout(WAIT, async {
        loop {
            if let Ok(list) = client.list_dm_requests().await
                && let Some(r) = list.into_iter().find(|r| r.channel_id == dm_id)
            {
                return r;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("the request never arrived")
}

/// A group with somebody who cannot be asked is not made (§3.3): the error says who and why.
/// Somebody of the own server without a registered provider is asked there, and the persona
/// is in the requests from the start.
#[tokio::test(flavor = "multi_thread")]
async fn a_group_is_made_only_when_everyone_has_a_provider() {
    use harmony_client::personas::dm_cert;
    use harmony_core::persona::PersonaProfile;

    let Some(pair) = Box::pin(pair()).await else {
        return;
    };
    let (a, b) = &pair.nodes;
    // Frida and Emil are on b.test, only Frida with a registered provider; Dora (a.test) has
    // signed in, but has none either.
    let frida = b.actor("frida").await;
    register_chat(&frida, &pair.urls["b.test"], b).await;
    pair.directory.add(b, &frida);
    b.actor("emil").await;
    a.actor("dora").await;
    let alice = &pair.alice.0;

    for (who, unreachable) in [
        ("emil@b.test", false),
        ("nobody@a.test", false),
        ("gina@nowhere.invalid", true),
    ] {
        let err = alice
            .create_group(&["frida@b.test", who], Some("lunch"), None)
            .await
            .unwrap_err();
        match err {
            ChatError::PeerUnavailable {
                fid,
                unreachable: u,
                ..
            } => assert_eq!((fid.as_str(), u), (who, unreachable)),
            other => panic!("{who}: {other}"),
        }
    }
    assert!(
        alice.all_dms().await.unwrap().is_empty(),
        "nothing was made"
    );

    let alice_actor = &pair.actors.0;
    let profile = PersonaProfile::new(Some("Alice (work)".into()), None, None, None).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let sign = |scope: &str| {
        let id = scope.strip_prefix("dm:").unwrap_or_default();
        dm_cert(
            &alice_actor.key,
            &alice_actor.fid,
            &alice_actor.session_id,
            alice_actor.cert.serial(),
            &"work".parse().unwrap(),
            profile.clone(),
            id,
            now,
        )
        .map_err(|e| e.to_string())
    };
    let group = alice
        .create_group(&["bob@b.test", "dora@a.test"], Some("lunch"), Some(&sign))
        .await
        .unwrap();
    assert!(group.not_asked.is_empty());
    let request = wait_request(&pair.bob.0, &group.channel.id).await;
    assert_eq!(request.display_name.as_deref(), Some("Alice (work)"));
    pair.alice.0.close();
    pair.bob.0.close();
}

/// A request that cannot be delivered after the group is made: the others are asked, the caller
/// learns who was not, and adding that person again asks them.
#[tokio::test(flavor = "multi_thread")]
async fn a_group_request_that_fails_does_not_stop_the_others() {
    let failing = Arc::new(AtomicBool::new(true));
    let flag = Arc::clone(&failing);
    let wrap = move |router: axum::Router| {
        router.layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let flag = Arc::clone(&flag);
                async move {
                    if flag.load(Ordering::SeqCst)
                        && request.method() == axum::http::Method::POST
                        && request.uri().path().contains("/inbox/")
                    {
                        return axum::response::IntoResponse::into_response(
                            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                        );
                    }
                    next.run(request).await
                }
            },
        ))
    };
    let Some(t) = Box::pin(trio_with(wrap)).await else {
        return;
    };
    let group = t
        .alice
        .0
        .create_group(&["bob@b.test", "carol@c.test"], None, None)
        .await
        .unwrap();
    assert_eq!(group.not_asked, ["bob@b.test"]);
    wait_request(&t.carol.0, &group.channel.id).await;

    failing.store(false, Ordering::SeqCst);
    t.alice
        .0
        .add_dm_recipient(&group.channel.id, "bob@b.test")
        .await
        .unwrap();
    wait_request(&t.bob.0, &group.channel.id).await;
    for c in [t.alice, t.bob, t.carol, t.dave] {
        c.0.close();
    }
}

/// Alice's certificate for a persona called `name` (or without one) in the DM `scope` names.
fn persona_cert(
    me: &Actor,
    persona: &str,
    name: Option<&str>,
    scope: &str,
) -> Result<harmony_core::persona::PersonaCert, String> {
    let profile = harmony_core::persona::PersonaProfile::new(
        name.map(str::to_owned),
        None,
        Some("they".into()),
        None,
    )
    .map_err(|e| e.to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    harmony_client::personas::dm_cert(
        &me.key,
        &me.fid,
        &me.session_id,
        me.cert.serial(),
        &persona.parse().unwrap(),
        profile,
        scope.strip_prefix("dm:").unwrap_or_default(),
        now,
    )
    .map_err(|e| e.to_string())
}

/// Gives the actor a root name and picture, which a persona's requests must not show.
async fn root_profile(client: &ChatClient<MemoryStore>) {
    client.update_profile(Some(Some("Henrik"))).await.unwrap();
    let picture = client.upload_image(PNG, "image/png").await.unwrap();
    client.set_avatar(Some(&picture)).await.unwrap();
}

/// With sender and recipient on one server, the request of a persona shows the persona's name,
/// and nothing of the account: for a group, a request sent again and a one-person one. A
/// persona without a name shows none.
#[tokio::test(flavor = "multi_thread")]
async fn a_persona_request_on_ones_own_server_shows_no_root_profile() {
    let Some(t) = Box::pin(trio()).await else {
        return;
    };
    let (alice, dave) = (&t.alice.0, &t.dave.0);
    root_profile(alice).await;
    let check = async |dm: &str, name: Option<&str>| {
        let request = wait_request(dave, dm).await;
        assert_eq!(request.display_name.as_deref(), name);
        assert_eq!(request.avatar, None);
        let items = dave.list_inbox().await.unwrap();
        let item = items.iter().find(|i| i.channel_id == dm).unwrap();
        assert_eq!(item.from_profile, None, "the server sends no root profile");
    };
    let work = |scope: &str| persona_cert(&t.me, "work", Some("Work"), scope);
    let group = alice
        .create_group(&["dave@a.test", "bob@b.test"], Some("lunch"), Some(&work))
        .await
        .unwrap()
        .channel;
    check(&group.id, Some("Work")).await;
    alice
        .add_dm_recipient(&group.id, "dave@a.test")
        .await
        .unwrap();
    check(&group.id, Some("Work")).await;
    let pair = alice
        .create_dm_with(&["dave@a.test"], None, Some(&work), Some("hi"))
        .await
        .unwrap();
    check(&pair.id, Some("Work")).await;
    let quiet = |scope: &str| persona_cert(&t.me, "quiet", None, scope);
    let unnamed = alice
        .create_group(&["dave@a.test", "carol@c.test"], None, Some(&quiet))
        .await
        .unwrap()
        .channel;
    check(&unnamed.id, None).await;
    for c in [t.alice, t.bob, t.carol, t.dave] {
        c.0.close();
    }
}

/// A group on another server: the recipient's own server does not know the sender's persona
/// there and adds the account's name and picture. The name sealed in the request wins.
#[tokio::test(flavor = "multi_thread")]
async fn a_persona_request_for_a_group_elsewhere_shows_only_the_sealed_name() {
    let Some(t) = Box::pin(trio()).await else {
        return;
    };
    let (alice, dave) = (&t.alice.0, &t.dave.0);
    root_profile(alice).await;
    // A new creator for each: the request of one Alice accepted before would be skipped.
    for (creator, other, persona, name) in [
        (&t.bob.0, "carol@c.test", "work", Some("Work")),
        (&t.carol.0, "bob@b.test", "quiet", None),
    ] {
        let group = creator
            .create_group(&["alice@a.test", other], None, None)
            .await
            .unwrap()
            .channel;
        accept_request(alice, &group.id).await;
        expect_dm(alice, &group.id).await;
        let cert = persona_cert(&t.me, persona, name, &format!("dm:{}", group.id)).unwrap();
        alice.set_dm_persona(&group.id, &cert).await.unwrap();
        alice
            .add_dm_recipient(&group.id, "dave@a.test")
            .await
            .unwrap();
        let request = wait_request(dave, &group.id).await;
        assert_eq!(request.display_name.as_deref(), name);
        assert_eq!(request.avatar, None);
    }
    for c in [t.alice, t.bob, t.carol, t.dave] {
        c.0.close();
    }
}

/// The item for somebody added to a group DM names the server the group is on, not the one of
/// whoever added them.
#[tokio::test(flavor = "multi_thread")]
async fn a_group_dm_on_a_third_server_is_named_to_whoever_is_added() {
    let Some(t) = Box::pin(trio()).await else {
        return;
    };
    let group = group_with_carol(&t).await;
    t.carol
        .0
        .add_dm_recipient(&group, "bob@b.test")
        .await
        .unwrap();
    let request = wait_request(&t.bob.0, &group).await;
    assert_eq!(request.host, "a.test");
    assert_eq!(request.from, "carol@c.test");
    t.bob.0.accept_dm_request(&request.id).await.unwrap();
    expect_dm(&t.bob.0, &group).await;
    for c in [t.alice, t.bob, t.carol, t.dave] {
        c.0.close();
    }
}

/// An item that skips the request but names a third server is shown as a request, and that
/// server is not contacted before the actor accepts.
#[tokio::test(flavor = "multi_thread")]
async fn a_dm_item_naming_a_third_server_waits_to_be_accepted() {
    let Some(t) = Box::pin(trio()).await else {
        return;
    };
    t.bob.0.set_dm_from("anyone").await.unwrap();
    let group = group_with_carol(&t).await;
    t.carol
        .0
        .add_dm_recipient(&group, "bob@b.test")
        .await
        .unwrap();
    let request = wait_request(&t.bob.0, &group).await;
    assert_eq!(request.host, "a.test");
    assert_eq!(t.bob.0.list_inbox().await.unwrap()[0].kind, "dm");
    assert!(t.bob.0.process_inbox().await.unwrap().is_empty());
    assert!(!t.bob.0.connected_hosts().contains(&"a.test".to_owned()));
    t.bob.0.accept_dm_request(&request.id).await.unwrap();
    expect_dm(&t.bob.0, &group).await;
    assert!(t.bob.0.list_inbox().await.unwrap().is_empty());
    for c in [t.alice, t.bob, t.carol, t.dave] {
        c.0.close();
    }
}

/// Items naming a third host cost one reading of the space list for each pass over the inbox;
/// without the list, none of them is shown.
#[tokio::test(flavor = "multi_thread")]
async fn the_space_list_is_read_once_for_a_pass_over_the_inbox() {
    let reads = Arc::new(AtomicUsize::new(0));
    let broken = Arc::new(AtomicBool::new(false));
    let (counted, fail) = (Arc::clone(&reads), Arc::clone(&broken));
    let watch = move |router: axum::Router| {
        router.layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let list =
                    request.method() == "GET" && request.uri().path().ends_with("/me/spaces");
                if list {
                    counted.fetch_add(1, Ordering::SeqCst);
                }
                let fail = list && fail.load(Ordering::SeqCst);
                async move {
                    if fail {
                        axum::response::IntoResponse::into_response(
                            axum::http::StatusCode::BAD_GATEWAY,
                        )
                    } else {
                        next.run(request).await
                    }
                }
            },
        ))
    };
    let Some(t) = Box::pin(trio_with(watch)).await else {
        return;
    };
    t.bob.0.set_dm_from("anyone").await.unwrap();
    for i in 0..3 {
        t.carol
            .0
            .post_inbox(
                "bob@b.test",
                "a.test",
                &format!("01ARZ3NDEKTSV4RRFFQ69G5FA{i}"),
            )
            .await
            .unwrap();
    }
    // The readings that the events started are over.
    tokio::time::sleep(Duration::from_secs(1)).await;

    reads.store(0, Ordering::SeqCst);
    assert!(t.bob.0.process_inbox().await.unwrap().is_empty());
    assert_eq!(reads.load(Ordering::SeqCst), 1, "process_inbox");
    reads.store(0, Ordering::SeqCst);
    assert_eq!(t.bob.0.list_dm_requests().await.unwrap().len(), 3);
    assert_eq!(reads.load(Ordering::SeqCst), 1, "list_dm_requests");

    broken.store(true, Ordering::SeqCst);
    assert!(t.bob.0.list_dm_requests().await.unwrap().is_empty());
    assert!(t.bob.0.process_inbox().await.unwrap().is_empty());
    assert_eq!(t.bob.0.list_inbox().await.unwrap().len(), 3);
    for c in [t.alice, t.bob, t.carol, t.dave] {
        c.0.close();
    }
}

/// A reading of the inbox may follow and delete the item while it is accepted: the last step
/// then has nothing to do.
#[tokio::test(flavor = "multi_thread")]
async fn accepting_a_request_whose_item_just_went_works() {
    let gone = |router: axum::Router| {
        router.layer(axum::middleware::from_fn(
            |request: axum::extract::Request, next: axum::middleware::Next| async move {
                let path = request.uri().path();
                if path.contains("/inbox/") && path.ends_with("/accept") {
                    return axum::response::IntoResponse::into_response((
                        axum::http::StatusCode::NOT_FOUND,
                        r#"{"error":{"code":"NOT_FOUND","message":"not found"}}"#,
                    ));
                }
                next.run(request).await
            },
        ))
    };
    let Some(t) = Box::pin(trio_with(gone)).await else {
        return;
    };
    let group = group_with_carol(&t).await;
    t.carol
        .0
        .add_dm_recipient(&group, "bob@b.test")
        .await
        .unwrap();
    let request = wait_request(&t.bob.0, &group).await;
    assert_eq!(
        t.bob.0.accept_dm_request(&request.id).await.unwrap().id,
        group
    );
    for c in [t.alice, t.bob, t.carol, t.dave] {
        c.0.close();
    }
}

/// Waits until `client` lists a DM with `id`.
async fn expect_dm(client: &ChatClient<MemoryStore>, id: &str) {
    let found = tokio::time::timeout(WAIT, async {
        loop {
            // A DM from a new person arrives as a request: accept it (spec §3.3.1).
            if let Ok(list) = client.list_dm_requests().await
                && let Some(r) = list.into_iter().find(|r| r.channel_id == id)
            {
                let _ = client.accept_dm_request(&r.id).await;
            }
            if let Ok(dms) = client.all_dms().await
                && dms.iter().any(|d| d.id == id)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await;
    assert!(found.is_ok(), "the DM {id} never showed up");
}

/// Accepts the message request for `dm_id` once it arrives in the inbox of `client`.
async fn accept_request(client: &ChatClient<MemoryStore>, dm_id: &str) {
    let request = tokio::time::timeout(WAIT, async {
        loop {
            if let Ok(list) = client.list_dm_requests().await
                && let Some(r) = list.into_iter().find(|r| r.channel_id == dm_id)
            {
                return r;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("the request never arrived");
    client.accept_dm_request(&request.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dm_across_servers_arrives_by_inbox_and_works() {
    let Some(Pair {
        alice: (alice_c, mut alice_ev),
        bob: (bob_c, mut bob_ev),
        ..
    }) = pair().await
    else {
        return;
    };
    let dm = alice_c.start_dm("bob@b.test").await.unwrap();
    assert_eq!(dm.kind, "dm");
    assert_eq!(dm.host, "a.test");
    // Starting again finds the same DM.
    assert_eq!(alice_c.start_dm("bob@b.test").await.unwrap().id, dm.id);
    // Bob learns about it through his inbox as a request, and lists the DM once he accepts it.
    accept_request(&bob_c, &dm.id).await;
    expect_dm(&bob_c, &dm.id).await;
    assert_eq!(bob_c.start_dm("alice@a.test").await.unwrap().id, dm.id);
    assert_eq!(bob_c.list_inbox().await.unwrap().len(), 0);
    alice_c.send_text(&dm.id, "hi bob").await.unwrap();
    expect_text(&mut bob_ev, "hi bob").await;
    bob_c.send_text(&dm.id, "hi alice").await.unwrap();
    expect_text(&mut alice_ev, "hi alice").await;
    alice_c.close();
    bob_c.close();
}

/// Web push (spec §2.21.1, V1l part 3): Bob (b.test) in a DM that a.test hosts registers a push
/// subscription anchored on that DM; it lands at a.test, not at his home server, so a.test can ring
/// him for a call (`voice_calls.rs` `s37b_`).
#[tokio::test]
async fn a_push_subscription_anchored_on_a_dm_of_another_server_lands_at_that_server() {
    let Some(Pair {
        alice: (alice_c, _alice_ev),
        bob: (bob_c, _bob_ev),
        nodes: (a, b),
        ..
    }) = pair_with(&[("HARMONY_CHAT_PUSH_ALLOW_LOCAL_ENDPOINTS", "true")]).await
    else {
        return;
    };
    let dm = alice_c.start_dm("bob@b.test").await.unwrap();
    accept_request(&bob_c, &dm.id).await;
    expect_dm(&bob_c, &dm.id).await;
    let keys = harmony_e2ee::webpush::generate_subscription_keys(&mut rand::rngs::OsRng);
    bob_c
        .register_push_subscription_on(&dm.id, "http://127.0.0.1:9/push", &keys)
        .await
        .unwrap();
    let count = |node: &Node| {
        let pool = node.pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM chat_push_subscriptions WHERE fid LIKE 'bob@%'",
            )
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(count(&a).await, 1, "at the DM host");
    assert_eq!(count(&b).await, 0, "not at the home server");
    alice_c.close();
    bob_c.close();
}

/// A push of another server is read there after a key trial. The app that starts later has a
/// session of its own again, and what was read with then is over.
#[tokio::test(flavor = "multi_thread")]
async fn a_push_of_another_server_is_read_at_that_server() {
    let Some(pair) = pair().await else {
        return;
    };
    let alice_c = &pair.alice.0;
    // Carol's phone at b.test, whose state can be copied.
    let carol = pair.nodes.1.actor("carol").await;
    register_chat(&carol, &pair.urls["b.test"], &pair.nodes.1).await;
    pair.directory.add(&pair.nodes.1, &carol);
    let data = tempfile::tempdir().unwrap();
    let path = data.path().join("state");
    let copy = || MemoryStore::import(&std::fs::read(&path).unwrap()).unwrap();
    let source = Arc::new(StaticTokenSource::new(
        carol.hsat.clone(),
        carol.key.clone(),
        carol.cert.clone(),
    ));
    let open_app = async || {
        let mut config = ChatClientConfig::new(&pair.urls["b.test"]).unwrap();
        config.host = "b.test".to_owned();
        config.server_urls = pair.urls.clone();
        let store = harmony_client::chat::FileStore::open(&path).unwrap();
        let directory = Arc::new(pair.directory.clone());
        ChatClient::start(config, source.clone(), store, directory)
            .await
            .unwrap()
    };
    let (phone, mut events) = open_app().await;
    let dm = alice_c.start_dm("carol@b.test").await.unwrap();
    let request = expect_event(&mut events, |e| match e {
        Event::DmRequest(r) => Some(r.id.clone()),
        _ => None,
    });
    let request = request.await;
    phone.accept_dm_request(&request).await.unwrap();
    alice_c.send_text(&dm.id, "one").await.unwrap();
    expect_text(&mut events, "one").await;
    phone.close();
    drop((phone, events));

    let push = harmony_client::chat::PushPayload {
        v: 1,
        kind: "dm".into(),
        community_id: None,
        channel_id: Some(dm.id.clone()),
    };
    let mut peek = harmony_client::chat::Peek::new(
        &pair.urls["b.test"],
        "b.test",
        source.clone(),
        copy(),
        Arc::new(pair.directory.clone()),
    )
    .unwrap();
    // The home server does not have the conversation.
    assert!(peek.read(&push, None).await.is_err());
    peek.connect_at("a.test", &pair.urls["a.test"])
        .await
        .unwrap();
    let news = peek.read(&push, None).await.unwrap();
    let last = news.lines.last().unwrap();
    assert_eq!((last.by.as_str(), last.text.as_str()), ("alice", "one"));

    // The app that starts later signs in at a.test itself, and the reader's session there is over.
    let (phone, _events) = open_app().await;
    alice_c.send_text(&dm.id, "two").await.unwrap();
    let there = tokio::time::timeout(WAIT, async {
        loop {
            let query = harmony_client::chat::MessageQuery::default();
            // Learns which server the DM is at.
            let _ = phone.all_dms().await;
            let page = phone.list_messages(&dm.id, &query).await;
            if page.is_ok_and(|p| p.items.iter().any(|m| m.text() == Some("two"))) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    there.await.expect("the app reads on");
    assert!(peek.read(&push, None).await.is_err());
    phone.close();
    alice_c.close();
}

/// Read receipts across servers (spec §2.10.1): Bob (b.test) reads in a DM and in a community
/// hosted on a.test; Alice sees his positions, and Bob's opt-out is enforced by a.test.
#[tokio::test(flavor = "multi_thread")]
async fn a_reader_on_another_server_shows_read_receipts() {
    let Some(Pair {
        alice: (alice_c, mut alice_ev),
        bob: (bob_c, mut bob_ev),
        ..
    }) = pair().await
    else {
        return;
    };
    let dm = alice_c.start_dm("bob@b.test").await.unwrap();
    expect_dm(&bob_c, &dm.id).await;
    let msg = alice_c.send_text(&dm.id, "read me").await.unwrap();
    expect_text(&mut bob_ev, "read me").await;
    bob_c.mark_read(&dm.id, &msg.id).await.unwrap();
    let mid = msg.id.clone();
    expect_event(&mut alice_ev, move |e| match e {
        Event::ReadReceipt {
            fid,
            last_read_id: Some(l),
            ..
        } if fid == "bob@b.test" && *l == mid => Some(()),
        _ => None,
    })
    .await;
    let positions = alice_c.read_positions(&dm.id, 100).await.unwrap();
    assert_eq!(positions.len(), 1);
    assert_eq!(positions[0].fid, "bob@b.test");

    // Bob opts out: a.test (the host of the DM) retracts and stops sharing.
    bob_c.set_read_receipts(false).await.unwrap();
    expect_event(&mut alice_ev, |e| match e {
        Event::ReadReceipt {
            fid,
            last_read_id: None,
            ..
        } if fid == "bob@b.test" => Some(()),
        _ => None,
    })
    .await;
    let second = alice_c.send_text(&dm.id, "again").await.unwrap();
    expect_text(&mut bob_ev, "again").await;
    bob_c.mark_read(&dm.id, &second.id).await.unwrap();
    assert!(
        alice_c
            .read_positions(&dm.id, 100)
            .await
            .unwrap()
            .is_empty()
    );
    bob_c.set_read_receipts(true).await.unwrap();
    expect_event(&mut alice_ev, |e| match e {
        Event::ReadReceipt {
            fid,
            last_read_id: Some(_),
            ..
        } if fid == "bob@b.test" => Some(()),
        _ => None,
    })
    .await;

    // A community on a.test: Bob joins from b.test and both focus it.
    let view = alice_c.create_community("Receipts").await.unwrap();
    let general = view
        .channels
        .iter()
        .find(|c| c.name.as_deref() == Some("general"))
        .unwrap()
        .id
        .clone();
    let invite = alice_c
        .create_invite(&view.community.id, &NewInvite::default())
        .await
        .unwrap();
    bob_c
        .accept_invite_on("a.test", &invite.code)
        .await
        .unwrap();
    alice_c.focus(Some(&view.community.id));
    bob_c.focus(Some(&view.community.id));
    expect_event(&mut alice_ev, |e| match e {
        Event::Presence(p) if p.fid == "bob@b.test" && p.status == "online" => Some(()),
        _ => None,
    })
    .await;
    let post = alice_c.send_text(&general, "channel news").await.unwrap();
    expect_text(&mut bob_ev, "channel news").await;
    bob_c.mark_read(&general, &post.id).await.unwrap();
    let pid = post.id.clone();
    expect_event(&mut alice_ev, move |e| match e {
        Event::ReadReceipt {
            channel_id,
            fid,
            last_read_id: Some(l),
            ..
        } if fid == "bob@b.test" && *l == pid && !channel_id.is_empty() => Some(()),
        _ => None,
    })
    .await;
    alice_c.close();
    bob_c.close();
}

/// Bob opted out on his home server before he ever used a.test: when his client opens the
/// connection to a.test it tells that host too, so a.test does not share his reading.
#[tokio::test(flavor = "multi_thread")]
async fn an_opt_out_follows_the_user_to_a_host_used_later() {
    let Some(Pair {
        alice: (alice_c, mut alice_ev),
        bob: (bob_c, mut bob_ev),
        ..
    }) = pair().await
    else {
        return;
    };
    bob_c.set_read_receipts(false).await.unwrap();
    let view = alice_c.create_community("Quiet").await.unwrap();
    let general = view
        .channels
        .iter()
        .find(|c| c.name.as_deref() == Some("general"))
        .unwrap()
        .id
        .clone();
    let invite = alice_c
        .create_invite(&view.community.id, &NewInvite::default())
        .await
        .unwrap();
    bob_c
        .accept_invite_on("a.test", &invite.code)
        .await
        .unwrap();
    bob_c.focus(Some(&view.community.id));
    let post = alice_c.send_text(&general, "hush").await.unwrap();
    expect_text(&mut bob_ev, "hush").await;
    bob_c.mark_read(&general, &post.id).await.unwrap();
    // Alice reads too (shared), so a receipt she sees from Bob would have arrived by now.
    alice_c.mark_read(&general, &post.id).await.unwrap();
    expect_event(&mut bob_ev, |e| match e {
        Event::ReadReceipt { fid, .. } if fid == "alice@a.test" => Some(()),
        _ => None,
    })
    .await;
    let positions = alice_c.read_positions(&general, 100).await.unwrap();
    assert!(
        positions.iter().all(|p| p.fid != "bob@b.test"),
        "{positions:?}"
    );
    let _ = &mut alice_ev;
    alice_c.close();
    bob_c.close();
}

/// Both start a DM on their own host before either sees the other's inbox item: the one with
/// the smaller id (created first) is the DM, and both clients settle on it (spec §3.3).
#[tokio::test(flavor = "multi_thread")]
async fn a_dm_race_converges_on_the_oldest_dm() {
    let Some(Pair {
        alice: (alice_c, _alice_ev),
        bob: (bob_c, mut bob_ev),
        ..
    }) = pair().await
    else {
        return;
    };
    let first = alice_c.create_dm(&["bob@b.test"], None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    let second = bob_c.create_dm(&["alice@a.test"], None).await.unwrap();
    assert!(first.id < second.id);
    alice_c
        .post_inbox("bob@b.test", "a.test", &first.id)
        .await
        .unwrap();
    bob_c
        .post_inbox("alice@a.test", "b.test", &second.id)
        .await
        .unwrap();
    expect_dm(&alice_c, &first.id).await;
    expect_dm(&bob_c, &first.id).await;
    for c in [&alice_c, &bob_c] {
        assert_eq!(
            c.start_dm(if c.device().fid.starts_with("alice") {
                "bob@b.test"
            } else {
                "alice@a.test"
            })
            .await
            .unwrap()
            .id,
            first.id
        );
        let dms = c.all_dms().await.unwrap();
        assert_eq!(
            dms.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
            [first.id.as_str()],
            "the empty duplicate is hidden"
        );
        // `list_dms` asks every host too, so a client cannot list only the home server's.
        let listed = c.list_dms(None).await.unwrap();
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(listed[0].id, first.id);
    }
    // A duplicate that holds messages stays listed.
    bob_c.send_text(&second.id, "still here").await.unwrap();
    let dms = bob_c.all_dms().await.unwrap();
    assert_eq!(dms.len(), 2, "{dms:?}");
    assert_eq!(bob_c.start_dm("alice@a.test").await.unwrap().id, first.id);
    let _ = &mut bob_ev;
    alice_c.close();
    bob_c.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn previewing_an_invite_of_another_server_opens_no_host() {
    let Some(Pair {
        alice: (alice_c, _alice_ev),
        bob: (bob_c, _bob_ev),
        ..
    }) = pair().await
    else {
        return;
    };
    let view = bob_c.create_community("Anonymous preview").await.unwrap();
    let invite = bob_c
        .create_invite(&view.community.id, &NewInvite::default())
        .await
        .unwrap();
    let preview = alice_c
        .preview_invite_on("b.test", &invite.code)
        .await
        .unwrap();
    assert_eq!(preview.host, "b.test");
    // The preview was anonymous: no FSAT, no connection, no gateway to b.test.
    assert!(
        !alice_c.connected_hosts().contains(&"b.test".to_owned()),
        "{:?}",
        alice_c.connected_hosts()
    );
    alice_c
        .accept_invite_on("b.test", &invite.code)
        .await
        .unwrap();
    assert!(alice_c.connected_hosts().contains(&"b.test".to_owned()));
    alice_c.close();
    bob_c.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_actor_of_another_server_joins_and_chats() {
    let Some(Pair {
        alice: (alice_c, mut alice_ev),
        bob: (bob_c, mut bob_ev),
        ..
    }) = pair().await
    else {
        return;
    };

    // Bob hosts a community on b.test and invites Alice, whose home is a.test.
    let view = bob_c.create_community("Federated").await.unwrap();
    let general = view
        .channels
        .iter()
        .find(|c| c.name.as_deref() == Some("general"))
        .unwrap()
        .id
        .clone();
    let invite = bob_c
        .create_invite(&view.community.id, &NewInvite::default())
        .await
        .unwrap();
    let preview = alice_c
        .preview_invite_on("b.test", &invite.code)
        .await
        .unwrap();
    assert_eq!(preview.host, "b.test");
    alice_c
        .accept_invite_on("b.test", &invite.code)
        .await
        .unwrap();
    // b.test greets Alice's device with its own ready. It carries her home session id too (a
    // foreign session reuses it), so only `is_home` tells it from the home server's.
    // Only the home server sends the profile; b.test's ready has none.
    let foreign = expect_event(&mut alice_ev, |e| match e {
        Event::Ready(r) if r.profile.is_none() => Some(r.clone()),
        Event::Ready(r) => {
            assert!(r.is_home, "the ready with the profile is the home server's");
            None
        }
        _ => None,
    })
    .await;
    assert!(
        !foreign.is_home,
        "a ready from b.test is not from the home server"
    );

    // Alice's key packages live on a.test; Bob's device claims them there with its own FSAT.
    bob_c
        .send_text(&general, "welcome from b.test")
        .await
        .unwrap();
    expect_text(&mut alice_ev, "welcome from b.test").await;
    alice_c
        .send_text(&general, "hello from a.test")
        .await
        .unwrap();
    expect_text(&mut bob_ev, "hello from a.test").await;
    alice_c.close();
    bob_c.close();
}

/// K1: attachments of a channel on another server are downloaded from that server.
#[tokio::test(flavor = "multi_thread")]
async fn an_attachment_of_a_channel_on_another_server_opens() {
    let Some(Pair {
        alice: (alice_c, mut alice_ev),
        bob: (bob_c, mut bob_ev),
        ..
    }) = pair().await
    else {
        return;
    };
    let view = bob_c.create_community("Files").await.unwrap();
    let general = view
        .channels
        .iter()
        .find(|c| c.name.as_deref() == Some("general"))
        .unwrap()
        .id
        .clone();
    let invite = bob_c
        .create_invite(&view.community.id, &NewInvite::default())
        .await
        .unwrap();
    alice_c
        .accept_invite_on("b.test", &invite.code)
        .await
        .unwrap();
    bob_c.send_text(&general, "welcome").await.unwrap();
    expect_text(&mut alice_ev, "welcome").await;
    let file: Vec<u8> = (0..50_000u32).map(|i| (i % 241) as u8).collect();
    let att = alice_c
        .upload_attachment(&general, "pic.bin", "application/octet-stream", &file)
        .await
        .unwrap();
    alice_c
        .send_message(
            &general,
            &harmony_client::chat::MessageDraft {
                text: "a file".into(),
                attachments: vec![att.clone()],
                ..harmony_client::chat::MessageDraft::default()
            },
        )
        .await
        .unwrap();
    expect_text(&mut bob_ev, "a file").await;
    // Both the author (home a.test) and the reader (home b.test) open it from b.test.
    assert_eq!(
        alice_c.download_attachment(&general, &att).await.unwrap(),
        file
    );
    assert_eq!(
        bob_c.download_attachment(&general, &att).await.unwrap(),
        file
    );
    alice_c.close();
    bob_c.close();
}

/// A member whose home is another server sets a status: the host of the community shows it
/// to its other members (spec §2.19.3).
#[tokio::test(flavor = "multi_thread")]
async fn a_member_of_another_server_shows_a_status_in_the_community() {
    let Some(Pair {
        alice: (alice_c, mut alice_ev),
        bob: (bob_c, mut bob_ev),
        ..
    }) = pair().await
    else {
        return;
    };
    let view = bob_c.create_community("Federated").await.unwrap();
    let invite = bob_c
        .create_invite(&view.community.id, &NewInvite::default())
        .await
        .unwrap();
    alice_c
        .accept_invite_on("b.test", &invite.code)
        .await
        .unwrap();
    expect_event(&mut alice_ev, |e| match e {
        Event::Ready(r) if r.profile.is_none() => Some(()),
        _ => None,
    })
    .await;
    bob_c.focus(Some(&view.community.id));

    let update = StatusUpdate::default()
        .custom(Some(CustomStatus {
            emoji: None,
            text: Some("From a.test".into()),
            expires_at: None,
        }))
        .activity(Some(Activity {
            kind: ActivityKind::Watching,
            text: "the build".into(),
        }));
    alice_c.set_status(&update).await.unwrap();
    let alice_fid = "alice@a.test".to_owned();
    let seen = expect_event(&mut bob_ev, |e| match e {
        Event::Presence(p) if p.fid == alice_fid && p.activity.is_some() => Some(p.clone()),
        _ => None,
    })
    .await;
    assert_eq!(
        seen.custom_status.unwrap().text.as_deref(),
        Some("From a.test")
    );
    assert_eq!(seen.activity.unwrap().kind, ActivityKind::Watching);
    alice_c.close();
    bob_c.close();
}

/// A host takes only emoji of its own communities (§2.19.2): the others get the status without.
#[tokio::test]
async fn a_status_emoji_goes_to_its_host_and_as_text_to_the_others() {
    let Some(Pair {
        alice: (alice_c, mut alice_ev),
        bob: (bob_c, mut bob_ev),
        directory,
        urls,
        actors: (alice, _),
        ..
    }) = pair().await
    else {
        return;
    };
    let mine = alice_c.create_community("Mine").await.unwrap().community.id;
    let cat = alice_c
        .create_emoji(&mine, "cat", PNG, "image/png")
        .await
        .unwrap();
    let theirs = bob_c.create_community("Theirs").await.unwrap().community.id;
    let dog = bob_c
        .create_emoji(&theirs, "dog", PNG, "image/png")
        .await
        .unwrap();
    let of = |community_id: &str, id: &str, name: &str| StatusEmoji::Custom {
        community_id: community_id.into(),
        id: id.into(),
        name: name.into(),
    };
    let cat = of(&mine, &cat.id, "cat");
    let dog = of(&theirs, &dog.id, "dog");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let expires_at = i64::try_from(now.as_millis()).unwrap() + 3_600_000;
    let update = |emoji: &StatusEmoji, text: Option<&str>| {
        StatusUpdate::default()
            .custom(Some(CustomStatus {
                emoji: Some(emoji.clone()),
                text: text.map(Into::into),
                expires_at: Some(expires_at),
            }))
            .activity(Some(Activity {
                kind: ActivityKind::Playing,
                text: "Chess".into(),
            }))
    };
    let alice_fid = "alice@a.test".to_owned();

    // Set before the other host is in use: it gets the home server's when it is.
    alice_c.set_status(&update(&cat, None)).await.unwrap();
    bob_c.focus(Some(&theirs));
    let invite = bob_c
        .create_invite(&theirs, &NewInvite::default())
        .await
        .unwrap();
    alice_c
        .accept_invite_on("b.test", &invite.code)
        .await
        .unwrap();
    expect_event(&mut alice_ev, |e| match e {
        Event::Ready(r) if r.profile.is_none() => Some(()),
        _ => None,
    })
    .await;
    // As the apps do after a join; those who are there already hear of her then.
    alice_c.focus(Some(&theirs));
    let mut seen = async |text: &str| {
        expect_event(&mut bob_ev, |e| match e {
            Event::Presence(p) if p.fid == alice_fid => p
                .custom_status
                .clone()
                .filter(|c| c.text.as_deref() == Some(text)),
            _ => None,
        })
        .await
    };
    assert_eq!(seen(":cat:").await.emoji, None);

    // Of the other host's community: that host has it, the home server the text. What the
    // person sees of themself keeps the emoji.
    let own = alice_c.set_status(&update(&dog, Some("Woof"))).await;
    let own = own.unwrap();
    let custom = own.custom.clone().unwrap();
    assert_eq!(
        (custom.emoji, custom.text.as_deref()),
        (Some(dog.clone()), Some("Woof"))
    );
    assert_eq!(custom.expires_at, Some(expires_at));
    assert_eq!(own.activity.as_ref().unwrap().text, "Chess");
    assert_eq!(seen("Woof").await.emoji, Some(dog.clone()));

    // Of the home server's: the other host gets `:name:` where there is no text.
    let own = alice_c.set_status(&update(&cat, None)).await.unwrap();
    assert_eq!(own.custom.unwrap().emoji, Some(cat));
    let there = seen(":cat:").await;
    assert_eq!((there.emoji, there.expires_at), (None, Some(expires_at)));

    // Other refusals of the home server are still errors.
    let long = "x".repeat(200);
    let bad = StatusUpdate::default().custom(Some(CustomStatus {
        emoji: None,
        text: Some(long),
        expires_at: None,
    }));
    assert!(alice_c.set_status(&bad).await.is_err());

    // A second client that connects to the emoji's host afterwards does not overwrite its
    // emoji with the home server's copy, and shows it.
    let own = alice_c
        .set_status(&update(&dog, Some("Woof")))
        .await
        .unwrap();
    let (second, mut second_ev) = start("a.test", &alice, &urls, &directory).await;
    second.connect_host("b.test").await.unwrap();
    expect_event(&mut second_ev, |e| match e {
        Event::StatusUpdated(s) => s
            .custom
            .as_ref()
            .filter(|c| c.emoji.as_ref() == Some(&dog))
            .map(|_| ()),
        _ => None,
    })
    .await;
    assert_eq!(second.status().await.unwrap(), own);
    second.close();
    alice_c.close();
    bob_c.close();
}

/// Focus goes only to the server that hosts the community: Alice's home server does not know
/// Bob's community and would answer the focus with "not found".
#[tokio::test(flavor = "multi_thread")]
async fn focusing_a_community_of_another_server_raises_no_error() {
    let Some(Pair {
        alice: (alice_c, mut alice_ev),
        bob: (bob_c, _bob_ev),
        ..
    }) = pair().await
    else {
        return;
    };
    let view = bob_c.create_community("Federated").await.unwrap();
    let invite = bob_c
        .create_invite(&view.community.id, &NewInvite::default())
        .await
        .unwrap();
    alice_c
        .accept_invite_on("b.test", &invite.code)
        .await
        .unwrap();
    alice_c.focus(Some(&view.community.id));
    // b.test answers the focus with who is online there; then give a.test time to answer too.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    let mut presence = false;
    while let Ok(Some(e)) = tokio::time::timeout_at(deadline, alice_ev.next_event()).await {
        match e {
            Event::CommandError {
                command, message, ..
            } => {
                panic!("{command} failed: {message}");
            }
            Event::Presence(_) => presence = true,
            _ => {}
        }
    }
    assert!(presence, "b.test told Alice who is online");
    alice_c.close();
    bob_c.close();
}

/// A profile is asked of the actor's own server: Alice on a.test sees the name Bob set on
/// b.test.
#[tokio::test(flavor = "multi_thread")]
async fn the_profile_of_an_actor_of_another_server_comes_from_its_server() {
    let Some(Pair {
        alice: (alice_c, _alice_ev),
        bob: (bob_c, _bob_ev),
        ..
    }) = pair().await
    else {
        return;
    };
    bob_c.update_profile(Some(Some("Bob B."))).await.unwrap();
    let bob_fid = bob_c.device().fid.clone();
    let profile = alice_c.get_profile(&bob_fid).await.unwrap();
    assert_eq!(profile.display_name.as_deref(), Some("Bob B."));
    alice_c.close();
    bob_c.close();
}

/// Waits for an event `want` accepts.
async fn expect_event<T>(events: &mut ChatEvents, mut want: impl FnMut(&Event) -> Option<T>) -> T {
    tokio::time::timeout(WAIT, async {
        while let Some(e) = events.next_event().await {
            if let Some(found) = want(&e) {
                return Some(found);
            }
        }
        None
    })
    .await
    .expect("the event came in time")
    .expect("the event stream ended")
}

/// The home server of Alice goes down while she is in Bob's community on b.test: b.test tells
/// her client it is read-only for her (core §11.3), she lets it send messages anyway (§11.2.3),
/// Bob sees them as unverified, and when a.test is back the host resolves them (§11.4) and the
/// clients hear of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_home_server_outage_is_reported_and_degraded_messages_resolve() {
    use harmony_client::chat::HostVerification;
    use harmony_core::continuity::ContinuityState;
    use harmony_core::gateway::ContinuityProfile;
    use harmony_server::federation::continuity::{self, ChatApplier};
    let Some(Pair {
        alice: (alice_c, mut alice_ev),
        bob: (bob_c, mut bob_ev),
        mesh,
        nodes: (_a, b),
        ..
    }) = pair_full(
        &[("HARMONY_CACHE_TTL_SECS", "1")],
        &[
            ("HARMONY_CONTINUITY_ATTEMPTS", "5"),
            ("HARMONY_CONTINUITY_ATTEMPT_GAP_SECS", "0"),
        ],
    )
    .await
    else {
        return;
    };
    let view = bob_c.create_community("Outage").await.unwrap();
    let general = view
        .channels
        .iter()
        .find(|c| c.name.as_deref() == Some("general"))
        .unwrap()
        .id
        .clone();
    let invite = bob_c
        .create_invite(&view.community.id, &NewInvite::default())
        .await
        .unwrap();
    alice_c
        .accept_invite_on("b.test", &invite.code)
        .await
        .unwrap();
    bob_c.send_text(&general, "before").await.unwrap();
    expect_text(&mut alice_ev, "before").await;
    alice_c.send_text(&general, "hi").await.unwrap();
    expect_text(&mut bob_ev, "hi").await;

    mesh.set_down("a.test", true);
    tokio::time::sleep(Duration::from_millis(2300)).await;
    for _ in 0..3 {
        continuity::sweep(&b.state).await;
    }
    let restricted = ContinuityState::In(ContinuityProfile::Restricted);
    expect_event(&mut alice_ev, |e| match e {
        Event::ContinuityChanged { host, state } if host == "b.test" && *state == restricted => {
            Some(())
        }
        _ => None,
    })
    .await;
    // Read-only: sending is refused until she asks for the availability profile.
    assert!(alice_c.send_text(&general, "nope").await.is_err());
    alice_c.enable_availability("b.test").await.unwrap();
    alice_c.send_text(&general, "from the dark").await.unwrap();
    let degraded = expect_event(&mut bob_ev, |e| match e {
        Event::MessageCreated(m) | Event::MessageDecrypted(m)
            if m.text() == Some("from the dark") =>
        {
            Some(m.clone())
        }
        _ => None,
    })
    .await;
    assert_eq!(degraded.host_verification, HostVerification::Degraded);

    mesh.set_down("a.test", false);
    let (_ext, handle) = harmony_server::chat::extension_with_handle(
        &b.state,
        harmony_server::chat::ChatServices::new(&b.state),
    );
    assert_eq!(
        continuity::resolve_pending(&b.state, &ChatApplier(handle)).await,
        1
    );
    let id = degraded.id.clone();
    let resolved = expect_event(&mut bob_ev, |e| match e {
        Event::MessageVerified {
            message_id,
            verification,
            ..
        } if *message_id == id => Some(*verification),
        _ => None,
    })
    .await;
    assert_eq!(resolved, HostVerification::Current);
    continuity::sweep(&b.state).await;
    expect_event(&mut alice_ev, |e| match e {
        Event::ContinuityChanged { host, state }
            if host == "b.test" && *state == ContinuityState::Normal =>
        {
            Some(())
        }
        _ => None,
    })
    .await;
    alice_c.close();
    bob_c.close();
}

/// Alice's personal invite link opens a DM with her for Bob of another server: Bob previews it
/// on a.test, accepts it, the DM arrives at Alice, and a blocked or used-up link is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_dm_invite_of_another_server_opens_the_dm() {
    let Some(Pair {
        alice: (alice_c, mut alice_ev),
        bob: (bob_c, mut bob_ev),
        ..
    }) = pair().await
    else {
        return;
    };
    let invite = alice_c
        .create_dm_invite(&NewInvite {
            max_uses: Some(1),
            ..NewInvite::default()
        })
        .await
        .unwrap();
    assert_eq!(invite.kind, "dm");
    assert_eq!(invite.target.as_deref(), Some("alice@a.test"));
    assert_eq!(alice_c.list_dm_invites().await.unwrap().len(), 1);

    let preview = bob_c
        .preview_invite_on("a.test", &invite.code)
        .await
        .unwrap();
    assert!(preview.is_dm());
    assert_eq!(preview.inviter_fid(), "alice@a.test");

    let dm = bob_c
        .accept_dm_invite_on("a.test", &invite.code)
        .await
        .unwrap();
    assert_eq!(dm.kind, "dm");
    expect_dm(&alice_c, &dm.id).await;
    assert_eq!(bob_c.start_dm("alice@a.test").await.unwrap().id, dm.id);
    bob_c.send_text(&dm.id, "via your link").await.unwrap();
    expect_text(&mut alice_ev, "via your link").await;
    alice_c.send_text(&dm.id, "welcome").await.unwrap();
    expect_text(&mut bob_ev, "welcome").await;
    // Same person again: fine, one use. The list no longer shows the used-up link.
    assert_eq!(
        bob_c
            .accept_dm_invite_on("a.test", &invite.code)
            .await
            .unwrap()
            .id,
        dm.id
    );
    assert!(alice_c.list_dm_invites().await.unwrap().is_empty());

    // Revoked links are gone for everybody.
    let second = alice_c
        .create_dm_invite(&NewInvite::default())
        .await
        .unwrap();
    alice_c.revoke_invite(&second.code).await.unwrap();
    assert!(
        bob_c
            .preview_invite_on("a.test", &second.code)
            .await
            .is_err()
    );
    alice_c.close();
    bob_c.close();
}

/// A stand-in for the home server of `node` that answers service discovery and nothing else:
/// everything that needs the chat provider must go where discovery points.
async fn discovery_only(node: &Node) -> String {
    use axum::{Router, body::Body, extract::Request, http::StatusCode, response::IntoResponse};
    use tower::ServiceExt;
    let real = node.router.clone();
    let app = Router::new().fallback(move |request: Request| {
        let real = real.clone();
        async move {
            if request
                .uri()
                .path()
                .starts_with("/.p2/core/v1/services/discover/")
            {
                real.oneshot(request).await.unwrap().into_response()
            } else {
                (StatusCode::NOT_FOUND, Body::empty()).into_response()
            }
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

/// Starting a DM finds the peer's chat provider through service discovery (core §7.2): the
/// address book names a stand-in for b.test that can only answer discovery, so the DM works only
/// if the client connects where the registered provider URL points.
#[tokio::test(flavor = "multi_thread")]
async fn a_dm_finds_the_peers_chat_provider_by_service_discovery() {
    let mesh = Arc::new(Mesh::default());
    let (Some(a), Some(b)) = (
        Node::new("a.test", &mesh, &[]).await,
        Node::new("b.test", &mesh, &[]).await,
    ) else {
        return;
    };
    let (a_url, b_url) = (serve(&a).await, serve(&b).await);
    let urls: HashMap<String, String> = HashMap::from([
        ("a.test".to_owned(), a_url.clone()),
        ("b.test".to_owned(), discovery_only(&b).await),
    ]);
    let (alice, bob) = (a.actor("alice").await, b.actor("bob").await);
    register_chat(&alice, &a_url, &a).await;
    register_chat(&bob, &b_url, &b).await;
    // Dave offers chat nowhere, erin's provider does not answer.
    let (dave, erin) = (b.actor("dave").await, b.actor("erin").await);
    register_service(&erin, "harmony-chat", "http://localhost:1", &b).await;
    register_service(&dave, "voice", &b_url, &b).await;

    let directory = Directory::new(&HashMap::from([
        ("a.test".to_owned(), a_url.clone()),
        ("b.test".to_owned(), b_url.clone()),
    ]));
    for (node, actor) in [(&a, &alice), (&b, &bob)] {
        directory.add(node, actor);
    }
    let (alice_c, _events) = start("a.test", &alice, &urls, &directory).await;
    let (bob_c, _bob_events) = start(
        "b.test",
        &bob,
        &HashMap::from([
            ("a.test".to_owned(), a_url.clone()),
            ("b.test".to_owned(), b_url.clone()),
        ]),
        &directory,
    )
    .await;

    let dm = alice_c.start_dm("bob@b.test").await.unwrap();
    assert_eq!(dm.kind, "dm");
    accept_request(&bob_c, &dm.id).await;
    expect_dm(&bob_c, &dm.id).await;

    for (peer, why) in [
        ("dave@b.test", "no harmony-chat provider is registered"),
        ("erin@b.test", "unreachable"),
        ("nobody@b.test", "no harmony-chat provider is registered"),
    ] {
        let err = alice_c.start_dm(peer).await.unwrap_err().to_string();
        assert!(err.contains("cannot receive DMs"), "{peer}: {err}");
        assert!(err.contains(why), "{peer}: {err}");
    }
}

/// Bob, whose home is b.test, creates a community on a.test (chat spec §3.1).
#[tokio::test(flavor = "multi_thread")]
async fn an_actor_creates_a_community_on_another_server_when_that_server_allows_it() {
    let Some(Pair {
        alice: (alice_c, mut alice_ev),
        bob: (bob_c, mut bob_ev),
        ..
    }) = pair_with(&[
        ("HARMONY_COMMUNITY_CREATION_FOREIGN", "allowlist"),
        ("HARMONY_COMMUNITY_CREATION_FOREIGN_ALLOW", "b.test"),
    ])
    .await
    else {
        return;
    };
    // The host advertises the policy before anybody tries.
    let info = bob_c.server_info_on("a.test").await.unwrap();
    assert_eq!(info.community_creation.foreign, "allowlist");
    assert_eq!(info.community_creation.foreign_allow, ["b.test"]);

    let view = bob_c
        .create_community_on("a.test", "Bob's, on A")
        .await
        .unwrap();
    assert_eq!(view.community.host, "a.test");
    let general = view
        .channels
        .iter()
        .find(|c| c.name.as_deref() == Some("general"))
        .unwrap()
        .id
        .clone();
    // It works like any foreign-hosted community: Alice (a.test's own user) joins and they chat.
    let invite = bob_c
        .create_invite(&view.community.id, &NewInvite::default())
        .await
        .unwrap_or_else(|_| panic!("the owner invites through the host of the community"));
    let _ = (&invite, &general, &mut alice_ev, &mut bob_ev, &alice_c);
    alice_c.close();
    bob_c.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn creating_on_another_server_is_refused_when_it_says_nobody_or_not_you() {
    for settings in [
        vec![],
        vec![("HARMONY_COMMUNITY_CREATION_FOREIGN", "nobody")],
        vec![
            ("HARMONY_COMMUNITY_CREATION_FOREIGN", "allowlist"),
            ("HARMONY_COMMUNITY_CREATION_FOREIGN_ALLOW", "c.test"),
        ],
    ] {
        let Some(Pair {
            alice: (alice_c, _),
            bob: (bob_c, _),
            ..
        }) = pair_with(&settings).await
        else {
            return;
        };
        let err = bob_c
            .create_community_on("a.test", "Nope")
            .await
            .unwrap_err();
        assert_eq!(
            err.code(),
            Some(&harmony_client::chat::ChatErrorCode::CommunityCreationRestricted),
            "{settings:?}: {err}"
        );
        alice_c.close();
        bob_c.close();
    }
}

/// (d) A session the provider a.test made for alice, which none of her devices approved:
/// b.test asks a.test and keeps it out of `D(g)`; and where a host lets it in anyway, bob's
/// device refuses to add it (§4.2.7).
#[tokio::test(flavor = "multi_thread")]
async fn members_on_another_server_refuse_an_unapproved_device() {
    let Some(Pair {
        alice: (alice_c, mut alice_ev),
        bob: (bob_c, mut bob_ev),
        directory,
        urls,
        nodes: (a, b),
        ..
    }) = pair().await
    else {
        return;
    };
    let view = bob_c.create_community("Federated").await.unwrap();
    let general = view
        .channels
        .iter()
        .find(|c| c.name.as_deref() == Some("general"))
        .unwrap()
        .id
        .clone();
    let invite = bob_c
        .create_invite(&view.community.id, &NewInvite::default())
        .await
        .unwrap();
    alice_c
        .accept_invite_on("b.test", &invite.code)
        .await
        .unwrap();
    bob_c.send_text(&general, "welcome").await.unwrap();
    expect_text(&mut alice_ev, "welcome").await;

    // An honest host: b.test asks a.test, which has no approval for the session.
    let honest = a.actor("alice").await;
    directory.add(&a, &honest);
    let (honest_c, _honest_ev) = start("a.test", &honest, &urls, &directory).await;
    assert_eq!(
        honest_c.approval_status().await.unwrap(),
        ApprovalStatus::Waiting
    );
    honest_c.connect_host("b.test").await.unwrap();
    let flag = |session: String| {
        let pool = b.pool.clone();
        async move {
            sqlx::query_scalar::<_, bool>(
                "SELECT approved FROM chat_devices WHERE fid = 'alice@a.test' AND session_id = $1",
            )
            .bind(session)
            .fetch_optional(&pool)
            .await
            .unwrap()
        }
    };
    let deadline = tokio::time::Instant::now() + WAIT;
    while flag(honest.session_id.to_string()).await.is_none() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "b.test never saw the device"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(flag(honest.session_id.to_string()).await, Some(false));

    // A host that skips the check: bob's device still refuses to add the session.
    let forced = a.actor("alice").await;
    directory.add(&a, &forced);
    sqlx::query(
        "INSERT INTO chat_devices (fid, session_id, last_seen, created_at, approved, \
         approval_checked_at) VALUES ('alice@a.test', $1, 0, 0, true, $2)",
    )
    .bind(forced.session_id.to_string())
    .bind(i64::MAX / 2)
    .execute(&b.pool)
    .await
    .unwrap();
    let (forced_c, _forced_ev) = start("a.test", &forced, &urls, &directory).await;
    forced_c.connect_host("b.test").await.unwrap();
    bob_c.send_text(&general, "not for them").await.unwrap();
    expect_text(&mut alice_ev, "not for them").await;
    // Long enough for the lease that lists the device to have been answered.
    tokio::time::sleep(Duration::from_secs(3)).await;
    for session in [&honest.session_id, &forced.session_id] {
        let welcomes: i64 =
            sqlx::query_scalar("SELECT count(*) FROM chat_welcomes WHERE session_id = $1")
                .bind(session.to_string())
                .fetch_one(&b.pool)
                .await
                .unwrap();
        let member: i64 =
            sqlx::query_scalar("SELECT count(*) FROM chat_group_members WHERE session_id = $1")
                .bind(session.to_string())
                .fetch_one(&b.pool)
                .await
                .unwrap();
        assert_eq!((welcomes, member), (0, 0), "{session} got into a group");
    }
    let _ = &mut bob_ev;
    for c in [&alice_c, &bob_c, &honest_c, &forced_c] {
        c.close();
    }
}

const PNG: &[u8] = &[
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
    0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0xda, 0x63, 0x64, 0x60, 0xf8, 0x5f,
    0x0f, 0x00, 0x02, 0x87, 0x01, 0x80, 0xeb, 0x47, 0xba, 0x92, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45,
    0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
];

/// Bob (b.test) has a profile with a bio and a banner and a persona; Alice (a.test) views them:
/// the profile comes from b.test, the persona from the certificate in the member list of her
/// own community and in a DM she hosts, verified against Bob's real ID-Cert (spec §2.11).
#[tokio::test(flavor = "multi_thread")]
async fn a_profile_and_a_persona_of_an_actor_of_another_server_can_be_viewed() {
    use harmony_client::personas::{community_cert, dm_cert};
    use harmony_core::persona::{PersonaId, PersonaProfile};
    let Some(Pair {
        alice: (alice_c, _alice_ev),
        bob: (bob_c, _bob_ev),
        actors: (_, bob),
        ..
    }) = pair().await
    else {
        return;
    };
    let bob_fid = bob_c.device().fid.clone();

    // The profile of an actor of another server, with bio and banner, from its own server.
    let banner = bob_c.upload_image(PNG, "image/png").await.unwrap();
    bob_c.set_bio(Some("Hello\nI am Bob")).await.unwrap();
    bob_c.set_banner(Some(&banner)).await.unwrap();
    let profile = alice_c.get_profile(&bob_fid).await.unwrap();
    assert_eq!(profile.bio.as_deref(), Some("Hello\nI am Bob"));
    assert_eq!(profile.banner.as_deref(), Some(banner.as_str()));
    assert!(!profile.bot);

    // Alice's community on a.test; Bob joins from b.test.
    let view = alice_c.create_community("Home turf").await.unwrap();
    let id = view.community.id.clone();
    let invite = alice_c
        .create_invite(&id, &NewInvite::default())
        .await
        .unwrap();
    bob_c
        .accept_invite_on("a.test", &invite.code)
        .await
        .unwrap();
    // A community has a banner too.
    let community_banner = alice_c.upload_image(PNG, "image/png").await.unwrap();
    let updated = alice_c
        .set_community_banner(&id, Some(&community_banner))
        .await
        .unwrap();
    assert_eq!(updated.banner.as_deref(), Some(community_banner.as_str()));

    // Bob presents a persona with its own profile.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let pid: PersonaId = "work".parse().unwrap();
    let persona = PersonaProfile::new(
        Some("Bob (work)".into()),
        Some("Plans things".into()),
        None,
        Some(banner.clone()),
    )
    .unwrap();
    let cert = community_cert(
        &bob.key,
        &bob.fid,
        &bob.session_id,
        bob.cert.serial(),
        &pid,
        persona.clone(),
        &id,
        now,
    )
    .unwrap();
    bob_c.set_member_persona(&id, &cert).await.unwrap();

    let member = alice_c.get_member(&id, &bob_fid).await.unwrap();
    let shown = member.persona.expect("the member presents a persona");
    let scope = format!("chat:{id}");
    assert_eq!(
        alice_c.verify_persona(&shown, &scope).await.unwrap(),
        persona
    );
    // Not in another community, not when altered.
    assert_eq!(
        alice_c.verify_persona(&shown, "chat:other").await,
        Err(harmony_client::chat::PersonaRejected::WrongScope)
    );
    let mut altered = serde_json::to_value(&shown).unwrap();
    altered["statement"]["profile"]["display_name"] = "Eve".into();
    let altered: harmony_core::persona::PersonaCert = serde_json::from_value(altered).unwrap();
    assert_eq!(
        alice_c.verify_persona(&altered, &scope).await,
        Err(harmony_client::chat::PersonaRejected::BadSignature)
    );

    // In a DM that Alice hosts.
    let dm = alice_c.start_dm(&bob_fid).await.unwrap();
    expect_dm(&bob_c, &dm.id).await;
    let cert = dm_cert(
        &bob.key,
        &bob.fid,
        &bob.session_id,
        bob.cert.serial(),
        &pid,
        persona.clone(),
        &dm.id,
        now,
    )
    .unwrap();
    let channel = bob_c.set_dm_persona(&dm.id, &cert).await.unwrap();
    assert!(channel.personas.contains_key(&bob_fid));
    let seen = alice_c
        .all_dms()
        .await
        .unwrap()
        .into_iter()
        .find(|d| d.id == dm.id)
        .unwrap();
    let shown = seen
        .personas
        .get(&bob_fid)
        .expect("Alice sees Bob's DM persona");
    assert_eq!(
        alice_c
            .verify_persona(shown, &format!("dm:{}", dm.id))
            .await
            .unwrap(),
        persona
    );
    // The DM's certificate does not do in the community.
    assert_eq!(
        alice_c.verify_persona(shown, &scope).await,
        Err(harmony_client::chat::PersonaRejected::WrongScope)
    );
    let cleared = bob_c.clear_dm_persona(&dm.id).await.unwrap();
    assert!(cleared.personas.is_empty());
    alice_c.close();
    bob_c.close();
}

/// Joining or starting a DM as a persona puts the certificate in the request, so the other
/// side never sees the member without it (harmony-chat §2.11.6).
#[tokio::test]
async fn joining_and_starting_a_dm_as_a_persona_shows_no_root_profile_first() {
    use harmony_client::personas::{community_cert, dm_cert};
    use harmony_core::persona::{PersonaId, PersonaProfile};
    let Some(Pair {
        alice: (alice_c, _alice_ev),
        bob: (bob_c, _bob_ev),
        actors: (alice, bob),
        ..
    }) = pair().await
    else {
        return;
    };
    let (alice_fid, bob_fid) = (alice_c.device().fid.clone(), bob_c.device().fid.clone());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let pid: PersonaId = "work".parse().unwrap();
    let profile = PersonaProfile::new(Some("Bob (work)".into()), None, None, None).unwrap();

    let view = alice_c.create_community("Home turf").await.unwrap();
    let id = view.community.id.clone();
    let invite = alice_c
        .create_invite(&id, &NewInvite::default())
        .await
        .unwrap();
    let sign = |scope: &str| {
        let id = scope.strip_prefix("chat:").unwrap_or_default();
        community_cert(
            &bob.key,
            &bob.fid,
            &bob.session_id,
            bob.cert.serial(),
            &pid,
            profile.clone(),
            id,
            now,
        )
        .map_err(|e| e.to_string())
    };
    bob_c
        .accept_invite_as(Some("a.test"), &invite.code, Some(&sign))
        .await
        .unwrap();
    assert!(
        space_keys(&bob_c).await.contains(&format!("a.test/{id}")),
        "a community joined with a persona is found again after a restart"
    );
    // The first time the owner sees Bob, he is the persona.
    let member = alice_c.get_member(&id, &bob_fid).await.unwrap();
    let shown = member.persona.expect("joined with the persona");
    assert_eq!(
        alice_c
            .verify_persona(&shown, &format!("chat:{id}"))
            .await
            .unwrap(),
        profile
    );

    // A DM Alice starts, as a persona of hers.
    let a_profile = PersonaProfile::new(Some("Alice (play)".into()), None, None, None).unwrap();
    let sign_dm = |scope: &str| {
        let id = scope.strip_prefix("dm:").unwrap_or_default();
        dm_cert(
            &alice.key,
            &alice.fid,
            &alice.session_id,
            alice.cert.serial(),
            &"play".parse().unwrap(),
            a_profile.clone(),
            id,
            now,
        )
        .map_err(|e| e.to_string())
    };
    let dm = alice_c
        .start_dm_with(&bob_fid, Some(&sign_dm), Some("hello from my persona"))
        .await
        .unwrap();
    // The request shows the persona's name, not Alice's root profile.
    let request = tokio::time::timeout(WAIT, async {
        loop {
            if let Ok(list) = bob_c.list_dm_requests().await
                && let Some(r) = list.into_iter().find(|r| r.channel_id == dm.id)
            {
                return r;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("the request never arrived");
    assert_eq!(request.display_name.as_deref(), Some("Alice (play)"));
    assert_eq!(
        request.message.as_ref().map(|m| m.text.as_str()),
        Some("hello from my persona")
    );
    bob_c.accept_dm_request(&request.id).await.unwrap();
    expect_dm(&bob_c, &dm.id).await;
    let theirs = bob_c.all_dms().await.unwrap();
    let cert = theirs
        .iter()
        .find(|c| c.id == dm.id)
        .and_then(|c| c.personas.get(&alice_fid))
        .expect("the DM has Alice's persona from the start");
    assert_eq!(
        bob_c
            .verify_persona(cert, &format!("dm:{}", dm.id))
            .await
            .unwrap(),
        a_profile
    );
}

/// A moderator from another server acts in a community hosted here: the host's audit log
/// names her by her own FID (chat spec §2.12), and she reads it live with her FSAT.
#[tokio::test(flavor = "multi_thread")]
async fn a_moderator_of_another_server_acts_and_shows_up_in_the_audit_log() {
    use harmony_client::chat::{AuditQuery, NewRole};
    let Some(Pair {
        alice: (alice_c, mut alice_ev),
        bob: (bob_c, mut bob_ev),
        ..
    }) = pair().await
    else {
        return;
    };
    // Bob (b.test) hosts the community; Alice (a.test) joins and becomes a moderator.
    let view = bob_c.create_community("Federated mods").await.unwrap();
    let id = view.community.id.clone();
    let general = view
        .channels
        .iter()
        .find(|c| c.name.as_deref() == Some("general"))
        .unwrap()
        .id
        .clone();
    let invite = bob_c
        .create_invite(&id, &NewInvite::default())
        .await
        .unwrap();
    alice_c
        .accept_invite_on("b.test", &invite.code)
        .await
        .unwrap();
    // MANAGE_CHANNELS | VIEW_AUDIT_LOG
    let bits: u64 = (1 << 8) | (1 << 17);
    let role = bob_c
        .create_role(
            &id,
            &NewRole {
                name: "Mods".into(),
                permissions: Some(bits.to_string()),
                color: None,
                hoist: None,
                mentionable: None,
            },
        )
        .await
        .unwrap();
    bob_c
        .update_member(
            &id,
            "alice@a.test",
            None,
            Some(std::slice::from_ref(&role.id)),
        )
        .await
        .unwrap();
    // She sets a slow mode, in a community on another server.
    alice_c.set_slowmode(&general, 10).await.unwrap();
    let bob_view = bob_c.audit_log(&id, &AuditQuery::default()).await.unwrap();
    let entry = bob_view
        .items
        .iter()
        .find(|e| e.action == "channel.update")
        .expect("the slow mode change is in the host's log");
    assert_eq!(entry.actor, "alice@a.test");
    assert_eq!(entry.channel_id.as_deref(), Some(general.as_str()));
    assert_eq!(
        entry.changes.as_ref().unwrap()["slowmode_seconds"]["new"],
        10
    );
    // Both hear of it live, and she can read the log herself.
    let live = expect_event(&mut bob_ev, |e| match e {
        Event::AuditEntryCreated(a) if a.action == "channel.update" => Some(a.clone()),
        _ => None,
    })
    .await;
    assert_eq!(live.actor, "alice@a.test");
    let own = alice_c
        .audit_log(&id, &AuditQuery::default())
        .await
        .unwrap();
    assert!(own.items.iter().any(|e| e.actor == "alice@a.test"));
    let _ = &mut alice_ev;
    alice_c.close();
    bob_c.close();
}

/// A request from server A to server B (spec §3.3.1): B's provider applies B's rules, the first
/// message arrives sealed to Bob's request key, nothing is joined before accept, and after
/// accept both read each other.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_across_servers_waits_for_accept_then_both_read() {
    let Some(Pair {
        alice: (alice_c, mut alice_ev),
        bob: (bob_c, mut bob_ev),
        ..
    }) = pair().await
    else {
        return;
    };
    // Bob's client published its request key when it connected.
    bob_c.ensure_request_key().await.unwrap();
    let dm = alice_c
        .start_dm_with("bob@b.test", None, Some("hello from a.test"))
        .await
        .unwrap();
    let request = tokio::time::timeout(WAIT, async {
        loop {
            if let Ok(list) = bob_c.list_dm_requests().await
                && let Some(r) = list.into_iter().find(|r| r.channel_id == dm.id)
            {
                return r;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("the request never arrived");
    assert_eq!(request.from, "alice@a.test");
    assert_eq!(request.host, "a.test");
    let first = request.message.clone().expect("sealed first message");
    assert_eq!(first.text, "hello from a.test");
    assert!(first.signature_checked);
    // Not in Bob's DM list, and nothing readable on a.test for Bob yet.
    assert!(bob_c.all_dms().await.unwrap().is_empty());
    // Alice's side is waiting.
    assert!(alice_c.start_dm("bob@b.test").await.unwrap().is_request());
    // B's rules are B's: Alice's server cannot push the item past them. Bob accepts.
    bob_c.accept_dm_request(&request.id).await.unwrap();
    expect_dm(&bob_c, &dm.id).await;
    // The first message was sent before Bob's devices were in the group: he gets its key as
    // history and reads it.
    let read = tokio::time::timeout(WAIT, async {
        loop {
            if let Ok(page) = bob_c
                .list_messages(&dm.id, &harmony_client::chat::MessageQuery::default())
                .await
                && page
                    .items
                    .iter()
                    .any(|m| m.text() == Some("hello from a.test"))
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    })
    .await;
    assert!(read.is_ok(), "Bob never read the first message");
    bob_c.send_text(&dm.id, "hi alice").await.unwrap();
    expect_text(&mut alice_ev, "hi alice").await;
    alice_c.send_text(&dm.id, "second").await.unwrap();
    expect_text(&mut bob_ev, "second").await;
    alice_c.close();
    bob_c.close();
}

/// The text of an accepted request stays, over a restart too, while the sender's app is closed,
/// and goes once the message itself is readable (spec §3.3.1).
#[tokio::test(flavor = "multi_thread")]
async fn the_text_of_an_accepted_request_stays_until_the_message_is_readable() {
    let Some(pair) = pair().await else {
        return;
    };
    let (alice_c, bob_c) = (&pair.alice.0, &pair.bob.0);
    bob_c.ensure_request_key().await.unwrap();
    let dm = alice_c
        .start_dm_with("bob@b.test", None, Some("are you there"))
        .await
        .unwrap();
    let request = tokio::time::timeout(WAIT, async {
        loop {
            if let Ok(list) = bob_c.list_dm_requests().await
                && let Some(r) = list.into_iter().find(|r| r.channel_id == dm.id)
            {
                return r;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("the request never arrived");
    let alice_state = alice_c.storage_for_tests(|s| s.export().unwrap()).await;
    alice_c.close();

    bob_c.accept_dm_request(&request.id).await.unwrap();
    let texts = bob_c.request_texts(&dm.id).await.unwrap();
    assert_eq!(texts.len(), 1, "{texts:?}");
    assert_eq!(texts[0].text, "are you there");
    assert_eq!(texts[0].from, "alice@a.test");
    assert_eq!(texts[0].request_id, request.id);

    let bob_state = bob_c.storage_for_tests(|s| s.export().unwrap()).await;
    bob_c.close();
    let (bob_c, _bob_ev) = start_with(
        "b.test",
        &pair.actors.1,
        &pair.urls,
        &pair.directory,
        MemoryStore::import(&bob_state).unwrap(),
    )
    .await;
    bob_c.all_dms().await.unwrap();
    assert_eq!(bob_c.request_texts(&dm.id).await.unwrap(), texts);

    let (alice_c, _alice_ev) = start_with(
        "a.test",
        &pair.actors.0,
        &pair.urls,
        &pair.directory,
        MemoryStore::import(&alice_state).unwrap(),
    )
    .await;
    tokio::time::timeout(WAIT, async {
        while !bob_c.request_texts(&dm.id).await.unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    })
    .await
    .expect("the message never became readable");
    let page = bob_c
        .list_messages(&dm.id, &harmony_client::chat::MessageQuery::default())
        .await
        .unwrap();
    assert!(page.items.iter().any(|m| m.text() == Some("are you there")));
    alice_c.close();
    bob_c.close();
}

/// Emoji, stickers and pins across servers (spec §2.16, §2.17): Bob of b.test runs the community,
/// Alice of a.test is a member. She reads the emoji and fetches their images from b.test, reacts
/// and sends a sticker, and a pin made by Bob reaches her.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_of_another_server_uses_emoji_stickers_and_pins() {
    let Some(Pair {
        alice: (alice_c, mut alice_ev),
        bob: (bob_c, mut bob_ev),
        ..
    }) = pair().await
    else {
        return;
    };
    // A valid 1x1 PNG.
    const PNG: &[u8] = &[
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f,
        0x15, 0xc4, 0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0xda, 0x63, 0x64,
        0x60, 0xf8, 0x5f, 0x0f, 0x00, 0x02, 0x87, 0x01, 0x80, 0xeb, 0x47, 0xba, 0x92, 0x00, 0x00,
        0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
    ];
    let view = bob_c.create_community("Expressions").await.unwrap();
    let (community, general) = (
        view.community.id.clone(),
        view.channels
            .iter()
            .find(|c| c.name.as_deref() == Some("general"))
            .unwrap()
            .id
            .clone(),
    );
    let invite = bob_c
        .create_invite(&community, &NewInvite::default())
        .await
        .unwrap();
    alice_c
        .accept_invite_on("b.test", &invite.code)
        .await
        .unwrap();

    let emoji = bob_c
        .create_emoji(&community, "wave", PNG, "image/png")
        .await
        .unwrap();
    let sticker = bob_c
        .create_sticker(&community, "hello", None, PNG, "image/png")
        .await
        .unwrap();
    let wanted = emoji.id.clone();
    expect_event(&mut alice_ev, move |e| {
        matches!(e, Event::EmojiCreated(m) if m.id == wanted).then_some(())
    })
    .await;
    // Alice's home server knows nothing of it: everything comes from the host of the community.
    assert_eq!(
        alice_c.list_emoji(&community).await.unwrap(),
        vec![emoji.clone()]
    );
    assert_eq!(alice_c.list_stickers(&community).await.unwrap().len(), 1);
    let image = alice_c
        .download_image_for(&community, &emoji.id)
        .await
        .unwrap();
    assert_eq!(&image[8..12], b"WEBP");

    // She reacts with the emoji and sends the sticker; Bob reads both.
    let sent = bob_c
        .send_text(&general, &format!("welcome {}", emoji.token()))
        .await
        .unwrap();
    expect_text(&mut alice_ev, &format!("welcome {}", emoji.token())).await;
    alice_c
        .add_reaction(&general, &sent.id, &emoji.token())
        .await
        .unwrap();
    let token = emoji.token();
    expect_event(&mut bob_ev, move |e| match e {
        Event::ReactionAdded {
            emoji: Some(x),
            fid,
            ..
        } if *x == token && fid == "alice@a.test" => Some(()),
        _ => None,
    })
    .await;
    let st = alice_c
        .send_message(
            &general,
            &harmony_client::chat::MessageDraft {
                sticker: Some(sticker.id.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let st_id = st.id.clone();
    let got = expect_event(&mut bob_ev, move |e| match e {
        Event::MessageCreated(m) | Event::MessageDecrypted(m) if m.id == st_id => Some(m.clone()),
        _ => None,
    })
    .await;
    assert!(matches!(
        &got.content,
        harmony_client::chat::MessageContent::Ready(b) if b.sticker.as_deref() == Some(sticker.id.as_str())
    ));

    // A pin by Bob reaches her; she may not pin, and may not make emoji.
    bob_c.pin_message(&general, &sent.id).await.unwrap();
    let mid = sent.id.clone();
    expect_event(&mut alice_ev, move |e| {
        matches!(e, Event::PinAdded(p) if p.message_id == mid && p.pinned_by == "bob@b.test")
            .then_some(())
    })
    .await;
    let pins = alice_c.list_pins(&general).await.unwrap();
    assert_eq!(pins.len(), 1);
    assert!(alice_c.pin_message(&general, &st.id).await.is_err());
    assert!(
        alice_c
            .create_emoji(&community, "mine", PNG, "image/png")
            .await
            .is_err()
    );
    alice_c.close();
    bob_c.close();
}

#[tokio::test]
async fn a_member_of_another_server_posts_in_threads_and_forums() {
    use harmony_client::chat::{MessageDraft, MessageQuery, NewChannel};
    let Some(Pair {
        alice: (alice_c, mut alice_ev),
        bob: (bob_c, mut bob_ev),
        ..
    }) = pair().await
    else {
        return;
    };
    let view = bob_c.create_community("Threads").await.unwrap();
    let (community, general) = (
        view.community.id.clone(),
        view.channels
            .iter()
            .find(|c| c.name.as_deref() == Some("general"))
            .unwrap()
            .id
            .clone(),
    );
    let invite = bob_c
        .create_invite(&community, &NewInvite::default())
        .await
        .unwrap();
    alice_c
        .accept_invite_on("b.test", &invite.code)
        .await
        .unwrap();

    // Bob (the host's own member) writes; Alice (from a.test) starts a thread on it.
    let root = bob_c.send_text(&general, "release notes?").await.unwrap();
    expect_text(&mut alice_ev, "release notes?").await;
    let thread = alice_c
        .start_thread(&general, &root.id, "Notes", None)
        .await
        .unwrap();
    assert_eq!(thread.owner, "alice@a.test");
    let tid = thread.id.clone();
    expect_event(&mut bob_ev, move |e| {
        matches!(e, Event::ThreadCreated(t) if t.id == tid && t.owner == "alice@a.test")
            .then_some(())
    })
    .await;

    // She posts in it; Bob reads it, decrypted, tagged with the thread.
    let sent = alice_c
        .send_thread_message(&general, &thread.id, &MessageDraft::text("draft is up"))
        .await
        .unwrap();
    assert_eq!(sent.thread_id.as_deref(), Some(thread.id.as_str()));
    let got = expect_event(&mut bob_ev, move |e| match e {
        Event::MessageCreated(m) | Event::MessageDecrypted(m)
            if m.text() == Some("draft is up") =>
        {
            Some(m.clone())
        }
        _ => None,
    })
    .await;
    assert_eq!(got.author, "alice@a.test");
    assert_eq!(got.thread_id.as_deref(), Some(thread.id.as_str()));
    let inside = bob_c
        .list_thread_messages(&general, &thread.id, &MessageQuery::default())
        .await
        .unwrap();
    assert_eq!(inside.items.len(), 1);
    // The reply goes the other way too, and Alice's read state is her own, kept on the host.
    bob_c
        .send_thread_message(&general, &thread.id, &MessageDraft::text("thanks"))
        .await
        .unwrap();
    expect_text(&mut alice_ev, "thanks").await;
    alice_c
        .mark_thread_read(&general, &thread.id, &sent.id)
        .await
        .unwrap();
    let mine = alice_c.get_thread(&general, &thread.id).await.unwrap();
    assert_eq!(mine.last_read_id.as_deref(), Some(sent.id.as_str()));
    assert_eq!(mine.message_count, 2);
    assert_eq!(
        bob_c
            .get_thread(&general, &thread.id)
            .await
            .unwrap()
            .last_read_id,
        None
    );

    // A forum post by Alice.
    let forum = bob_c
        .create_channel(
            &community,
            &NewChannel {
                kind: "forum".into(),
                name: "ideas".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let (post, first) = alice_c
        .create_forum_post(&forum.id, "More tests", &MessageDraft::text("please"), None)
        .await
        .unwrap();
    assert_eq!(first.thread_id.as_deref(), Some(post.id.as_str()));
    let posts = bob_c.list_threads(&forum.id, None).await.unwrap();
    assert_eq!(posts.len(), 1);
    assert_eq!(posts[0].owner, "alice@a.test");
    let replies = bob_c
        .list_thread_messages(&forum.id, &post.id, &MessageQuery::default())
        .await
        .unwrap();
    assert_eq!(replies.items[0].text(), Some("please"));
    alice_c.close();
    bob_c.close();
}

/// A webhook of a community on b.test posts; a member whose home is a.test gets the labelled
/// plaintext message (spec §2.20.2, §3.3).
#[tokio::test(flavor = "multi_thread")]
async fn a_member_of_another_server_receives_a_webhook_message() {
    let Some(Pair {
        alice: (alice_c, mut alice_ev),
        bob: (bob_c, _bob_ev),
        urls,
        ..
    }) = pair().await
    else {
        return;
    };
    let view = bob_c.create_community("Hooks").await.unwrap();
    let general = view
        .channels
        .iter()
        .find(|c| c.name.as_deref() == Some("general"))
        .unwrap()
        .id
        .clone();
    let invite = bob_c
        .create_invite(&view.community.id, &NewInvite::default())
        .await
        .unwrap();
    alice_c
        .accept_invite_on("b.test", &invite.code)
        .await
        .unwrap();
    let hook = bob_c
        .create_webhook(&view.community.id, &general, "CI", None)
        .await
        .unwrap();
    // Alice may not manage webhooks.
    assert!(alice_c.list_webhooks(&view.community.id).await.is_err());
    let exec = format!(
        "{}/.p2/harmony-chat/v0/webhooks/{}/{}",
        urls["b.test"], hook.webhook.id, hook.token
    );
    post_webhook(
        &reqwest::Client::new(),
        &exec,
        &WebhookPost {
            content: "from CI".into(),
            ..WebhookPost::default()
        },
    )
    .await
    .unwrap();
    let got = expect_event(&mut alice_ev, |e| match e {
        Event::MessageCreated(m) => match &m.content {
            MessageContent::Ready(b) if b.webhook.is_some() => Some((b.text.clone(), m.clone())),
            _ => None,
        },
        _ => None,
    })
    .await;
    assert_eq!(got.0, "from CI");
    // And in the history she reads from the host.
    let page = alice_c
        .list_messages(&general, &harmony_client::chat::MessageQuery::default())
        .await
        .unwrap();
    assert!(page.items.iter().any(|m| m.text() == Some("from CI")));
    alice_c.close();
    bob_c.close();
}

/// A TCP forwarder in front of `target` that can be switched off: then it drops every
/// connection, open ones included, like a server that went away.
async fn switchable_proxy(target: &str) -> (String, tokio::sync::watch::Sender<bool>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let target = target.trim_start_matches("http://").to_owned();
    let (down, watch) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        loop {
            let Ok((mut inbound, _)) = listener.accept().await else {
                return;
            };
            let mut watch = watch.clone();
            if *watch.borrow() {
                continue;
            }
            let target = target.clone();
            tokio::spawn(async move {
                let Ok(mut outbound) = tokio::net::TcpStream::connect(target).await else {
                    return;
                };
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {}
                    _ = watch.wait_for(|d| *d) => {}
                }
            });
        }
    });
    (url, down)
}

#[tokio::test]
async fn a_host_that_went_away_does_not_break_the_account_wide_lists() {
    let mesh = Arc::new(Mesh::default());
    let (Some(a), Some(b)) = (
        Node::new("a.test", &mesh, &[]).await,
        Node::new("b.test", &mesh, &[]).await,
    ) else {
        return;
    };
    let urls: HashMap<String, String> = HashMap::from([
        ("a.test".to_owned(), serve(&a).await),
        ("b.test".to_owned(), serve(&b).await),
    ]);
    let (alice, bob) = (a.actor("alice").await, b.actor("bob").await);
    register_chat(&alice, &urls["a.test"], &a).await;
    register_chat(&bob, &urls["b.test"], &b).await;
    let directory = Directory::new(&urls);
    for (node, actor) in [(&a, &alice), (&b, &bob)] {
        directory.add(node, actor);
    }
    // Alice reaches b.test through a proxy that she can lose; Bob goes direct.
    let (proxy_url, down) = switchable_proxy(&urls["b.test"]).await;
    let mut alice_urls = urls.clone();
    alice_urls.insert("b.test".to_owned(), proxy_url);
    let (alice_c, _alice_ev) = start("a.test", &alice, &alice_urls, &directory).await;
    let (bob_c, _bob_ev) = start("b.test", &bob, &urls, &directory).await;

    // Bob's DM lives on b.test; Alice learns of it and connects to b.test.
    let dm = bob_c.create_dm(&["alice@a.test"], None).await.unwrap();
    bob_c
        .post_inbox("alice@a.test", "b.test", &dm.id)
        .await
        .unwrap();
    expect_dm(&alice_c, &dm.id).await;
    assert!(
        alice_c
            .list_dms(None)
            .await
            .unwrap()
            .iter()
            .any(|d| d.id == dm.id)
    );

    // b.test goes away: everything of Alice's home server still lists.
    down.send(true).unwrap();
    assert!(
        alice_c
            .list_dms(None)
            .await
            .unwrap()
            .iter()
            .all(|d| d.id != dm.id)
    );
    alice_c.all_dms().await.unwrap();
    alice_c.list_communities().await.unwrap();
    alice_c.list_read_states().await.unwrap();
    alice_c.notification_settings().await.unwrap();
    alice_c.push_subscriptions().await.unwrap();
    alice_c.close();
    bob_c.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_community_listed_from_another_server_opens_there() {
    let Some(Pair {
        alice: (alice_c, _alice_ev),
        bob: (bob_c, _bob_ev),
        directory,
        urls,
        actors: (alice, _),
        ..
    }) = pair().await
    else {
        return;
    };
    let view = bob_c.create_community("Over there").await.unwrap();
    let invite = bob_c
        .create_invite(&view.community.id, &NewInvite::default())
        .await
        .unwrap();
    alice_c
        .accept_invite_on("b.test", &invite.code)
        .await
        .unwrap();
    alice_c.close();

    // A fresh start (a reload of the web app) knows nothing of where the community lives
    // until the list says so; opening it must then ask b.test, not the home server.
    let (fresh, _ev) = start("a.test", &alice, &urls, &directory).await;
    // Something else (in the app a DM there) connects b.test.
    fresh.connect_host("b.test").await.unwrap();
    let listed = fresh.list_communities().await.unwrap();
    assert!(listed.iter().any(|c| c.id == view.community.id));
    let opened = fresh.get_community(&view.community.id).await.unwrap();
    assert_eq!(opened.community.id, view.community.id);
    fresh.close();

    // The desktop app shows it from the space list alone and opens it at once, before anything
    // connected b.test: that connects it, and does not ask the home server.
    let (fresh, _ev) = start("a.test", &alice, &urls, &directory).await;
    let spaces = fresh.list_spaces().await.unwrap();
    assert!(spaces.iter().any(|s| s.id == view.community.id));
    let opened = fresh.get_community(&view.community.id).await.unwrap();
    assert_eq!(opened.community.id, view.community.id);
    let members = fresh.all_members(&view.community.id).await.unwrap();
    assert_eq!(members.len(), 2);
    fresh.close();
    bob_c.close();
}

/// A way to a server that can be cut and restored: what a client sees of a server that is down.
struct Way {
    url: String,
    open: tokio::sync::watch::Sender<bool>,
}

impl Way {
    async fn to(url: &str) -> Self {
        let target = url.trim_start_matches("http://").to_owned();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let way = format!("http://localhost:{}", listener.local_addr().unwrap().port());
        let (open, state) = tokio::sync::watch::channel(true);
        tokio::spawn(async move {
            loop {
                let (mut from, _) = listener.accept().await.unwrap();
                if !*state.borrow() {
                    continue;
                }
                let (target, mut state) = (target.clone(), state.clone());
                tokio::spawn(async move {
                    let mut to = tokio::net::TcpStream::connect(target).await.unwrap();
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut from, &mut to) => {}
                        _ = state.wait_for(|open| !open) => {}
                    }
                });
            }
        });
        Self { url: way, open }
    }

    fn set(&self, open: bool) {
        self.open.send_replace(open);
    }
}

/// Waits until `events` tells `status` of `fid`; it is never told as online on the way.
async fn told_status(events: &mut ChatEvents, fid: &str, status: &str) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let event = tokio::time::timeout_at(deadline, events.next_event())
            .await
            .unwrap_or_else(|_| panic!("{fid} never showed {status}"))
            .expect("the client runs");
        if let Event::Presence(p) = event
            && p.fid == fid
        {
            if p.status == status {
                return;
            }
            assert_ne!(p.status, "online");
        }
    }
}

/// The wished status goes to every host, also one connected later, and again after a lost
/// connection (spec §2.10).
#[tokio::test(flavor = "multi_thread")]
async fn the_status_is_sent_to_every_host_and_again_after_a_lost_connection() {
    let mesh = Arc::new(Mesh::default());
    let (Some(a), Some(b)) = (
        Node::new("a.test", &mesh, &[]).await,
        Node::new("b.test", &mesh, &[]).await,
    ) else {
        return;
    };
    let urls: HashMap<String, String> = HashMap::from([
        ("a.test".to_owned(), serve(&a).await),
        ("b.test".to_owned(), serve(&b).await),
    ]);
    let (alice, bob) = (a.actor("alice").await, b.actor("bob").await);
    register_chat(&alice, &urls["a.test"], &a).await;
    register_chat(&bob, &urls["b.test"], &b).await;
    let directory = Directory::new(&urls);
    for (node, actor) in [(&a, &alice), (&b, &bob)] {
        directory.add(node, actor);
    }
    let way = Way::to(&urls["b.test"]).await;
    let mut alice_urls = urls.clone();
    alice_urls.insert("b.test".to_owned(), way.url.clone());
    let (alice_c, mut alice_ev) = start("a.test", &alice, &alice_urls, &directory).await;
    let (bob_c, mut bob_ev) = start("b.test", &bob, &urls, &directory).await;
    // Set before b.test is connected.
    alice_c.set_presence("dnd");

    let view = bob_c.create_community("Over there").await.unwrap();
    let invite = bob_c
        .create_invite(&view.community.id, &NewInvite::default())
        .await
        .unwrap();
    alice_c
        .accept_invite_on("b.test", &invite.code)
        .await
        .unwrap();
    bob_c.focus(Some(&view.community.id));
    told_status(&mut bob_ev, "alice@a.test", "dnd").await;

    way.set(false);
    told_status(&mut bob_ev, "alice@a.test", "offline").await;
    // Invisible chosen while the line is down: nothing but `offline` from the break on.
    alice_c.set_presence("invisible");
    way.set(true);
    loop {
        let event = alice_ev.next_event().await.expect("the client runs");
        if matches!(&event, Event::Connected { host, resumed: true, .. } if host == "b.test") {
            break;
        }
    }
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    alice_c.set_presence("idle");
    loop {
        let event = tokio::time::timeout(std::time::Duration::from_secs(60), bob_ev.next_event())
            .await
            .expect("alice shows again")
            .expect("the client runs");
        if let Event::Presence(p) = event
            && p.fid == "alice@a.test"
            && p.status != "offline"
        {
            assert_eq!(p.status, "idle");
            break;
        }
    }
    // A visible person is back after a lost connection.
    way.set(false);
    told_status(&mut bob_ev, "alice@a.test", "offline").await;
    way.set(true);
    told_status(&mut bob_ev, "alice@a.test", "idle").await;

    // A focus chosen while the line was down is sent after the resume.
    way.set(false);
    told_status(&mut bob_ev, "alice@a.test", "offline").await;
    let quiet = std::time::Duration::from_secs(1);
    while tokio::time::timeout(quiet, alice_ev.next_event())
        .await
        .is_ok()
    {}
    alice_c.focus(Some(&view.community.id));
    way.set(true);
    told_status(&mut alice_ev, "bob@b.test", "online").await;
    alice_c.close();
    bob_c.close();
}

async fn space_keys(client: &ChatClient<MemoryStore>) -> Vec<String> {
    let spaces = client.list_spaces().await.unwrap();
    spaces.into_iter().map(|s| s.key).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_community_of_another_server_is_listed_and_leaving_takes_it_out() {
    let Some(Pair {
        alice: (alice_c, _alice_ev),
        bob: (bob_c, _bob_ev),
        ..
    }) = pair_with(&[
        ("HARMONY_COMMUNITY_CREATION_FOREIGN", "allowlist"),
        ("HARMONY_COMMUNITY_CREATION_FOREIGN_ALLOW", "b.test"),
    ])
    .await
    else {
        return;
    };
    // Never arranged: the home community keeps its place before the joined one.
    let own = bob_c.create_community("Own").await.unwrap().community;
    let view = alice_c.create_community("Theirs").await.unwrap();
    let invite = alice_c
        .create_invite(&view.community.id, &NewInvite::default())
        .await
        .unwrap();
    bob_c
        .accept_invite_on("a.test", &invite.code)
        .await
        .unwrap();
    let made = bob_c
        .create_community_on("a.test", "Bob's, on A")
        .await
        .unwrap()
        .community;
    assert_eq!(
        space_keys(&bob_c).await,
        [
            format!("b.test/{}", own.id),
            format!("a.test/{}", view.community.id),
            format!("a.test/{}", made.id),
        ]
    );
    bob_c.leave_community(&view.community.id).await.unwrap();
    bob_c.delete_community(&made.id).await.unwrap();
    assert_eq!(space_keys(&bob_c).await, [format!("b.test/{}", own.id)]);
    alice_c.close();
    bob_c.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_closed_community_of_another_server_stays_listed_and_comes_back() {
    let Some(Pair {
        alice: (alice_c, _alice_ev),
        bob: (bob_c, mut bob_ev),
        nodes: (a, _b),
        ..
    }) = pair().await
    else {
        return;
    };
    let view = alice_c.create_community("Theirs").await.unwrap();
    let id = view.community.id.clone();
    let invite = alice_c.create_invite(&id, &NewInvite::default()).await;
    let code = invite.unwrap().code;
    bob_c.accept_invite_on("a.test", &code).await.unwrap();
    let listed = format!("a.test/{id}");
    assert_eq!(space_keys(&bob_c).await, std::slice::from_ref(&listed));

    assert!(
        harmony_server::closing::close(&a.state, &id, "boss", None)
            .await
            .unwrap()
    );
    expect_event(&mut bob_ev, |e| {
        matches!(e, Event::CommunityRemoved { .. }).then_some(())
    })
    .await;
    // Read the list of the server, which no longer names it.
    let found = bob_c.list_communities().await.unwrap();
    assert!(found.iter().all(|c| c.id != id));
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert_eq!(space_keys(&bob_c).await, std::slice::from_ref(&listed));

    assert!(harmony_server::closing::open(&a.state, &id).await.unwrap());
    expect_event(&mut bob_ev, |e| {
        matches!(e, Event::CommunityCreated(_)).then_some(())
    })
    .await;
    let found = bob_c.list_communities().await.unwrap();
    assert!(found.iter().any(|c| c.id == id));
    alice_c.close();
    bob_c.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_does_not_answer_is_named_and_tried_again() {
    let Some(Pair {
        alice: (alice_c, _alice_ev),
        bob: (bob_first, _first_ev),
        directory,
        urls,
        nodes,
        actors: (_, bob),
        ..
    }) = pair().await
    else {
        return;
    };
    let view = alice_c.create_community("Theirs").await.unwrap();
    let id = view.community.id.clone();
    let invite = alice_c
        .create_invite(&id, &NewInvite::default())
        .await
        .unwrap();
    bob_first
        .accept_invite_on("a.test", &invite.code)
        .await
        .unwrap();
    bob_first.close();

    // Down at the start.
    let way = Way::to(&urls["a.test"]).await;
    way.set(false);
    let mut through = urls.clone();
    through.insert("a.test".to_owned(), way.url.clone());
    let (bob_c, mut bob_ev) = start("b.test", &bob, &through, &directory).await;
    assert!(bob_c.list_communities().await.unwrap().is_empty());
    let down = bob_c.unavailable_hosts();
    assert_eq!(down.len(), 1, "{down:?}");
    assert_eq!(down[0].host, "a.test");
    assert_eq!(down[0].community_ids, std::slice::from_ref(&id));
    let wanted = id.clone();
    expect_event(&mut bob_ev, move |e| match e {
        Event::HostUnavailable {
            host,
            community_ids,
        } if host == "a.test" && community_ids == std::slice::from_ref(&wanted) => Some(()),
        _ => None,
    })
    .await;
    way.set(true);
    expect_event(&mut bob_ev, |e| match e {
        Event::HostAvailable { host } if host == "a.test" => Some(()),
        _ => None,
    })
    .await;
    assert!(bob_c.unavailable_hosts().is_empty());
    assert_eq!(bob_c.list_communities().await.unwrap()[0].id, id);
    // Connections name their server.
    expect_event(&mut bob_ev, |e| match e {
        Event::Ready(r) if r.host == "a.test" && !r.is_home => Some(()),
        _ => None,
    })
    .await;

    // Down during use: the list keeps naming it until it answers.
    way.set(false);
    expect_event(&mut bob_ev, |e| match e {
        Event::Disconnected { host, home, .. } if host == "a.test" && !home => Some(()),
        _ => None,
    })
    .await;
    assert!(bob_c.list_communities().await.unwrap().is_empty());
    assert_eq!(bob_c.unavailable_hosts()[0].community_ids, [id]);
    assert_eq!(space_keys(&bob_c).await.len(), 1, "it stays listed");
    way.set(true);
    expect_event(&mut bob_ev, |e| match e {
        Event::HostAvailable { host } if host == "a.test" => Some(()),
        _ => None,
    })
    .await;
    let _ = nodes;
    alice_c.close();
    bob_c.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_space_that_could_not_be_written_is_written_later() {
    let Some(Pair {
        alice: (alice_c, _alice_ev),
        bob: (bob_first, _first_ev),
        directory,
        urls,
        nodes,
        actors: (_, bob),
        ..
    }) = pair().await
    else {
        return;
    };
    bob_first.close();
    let way = Way::to(&urls["b.test"]).await;
    let mut through = urls.clone();
    through.insert("b.test".to_owned(), way.url.clone());
    let (bob_c, _bob_ev) = start("b.test", &bob, &through, &directory).await;
    let view = alice_c.create_community("Theirs").await.unwrap();
    let id = view.community.id.clone();
    let invite = alice_c
        .create_invite(&id, &NewInvite::default())
        .await
        .unwrap();
    way.set(false);
    bob_c
        .accept_invite_on("a.test", &invite.code)
        .await
        .expect("the join does not fail with the write");
    way.set(true);
    tokio::time::timeout(WAIT, async {
        while !space_keys(&bob_c).await.contains(&format!("a.test/{id}")) {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("the space is written");
    let _ = nodes;
    alice_c.close();
    bob_c.close();
}

/// The events of `client` that arrive within `time`.
async fn events_for(events: &mut ChatEvents, time: Duration) -> Vec<Event> {
    let mut seen = Vec::new();
    let _ = tokio::time::timeout(time, async {
        while let Some(event) = events.next_event().await {
            seen.push(event);
        }
    })
    .await;
    seen
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_the_space_list_does_not_name_fails_without_a_word() {
    let Some(Pair {
        alice: (alice_c, _alice_ev),
        bob: (bob_first, _first_ev),
        directory,
        urls,
        nodes,
        actors: (_, bob),
        ..
    }) = pair().await
    else {
        return;
    };
    bob_first.close();
    let way = Way::to(&urls["a.test"]).await;
    let mut through = urls.clone();
    through.insert("a.test".to_owned(), way.url.clone());
    let (bob_c, mut bob_ev) = start("b.test", &bob, &through, &directory).await;
    // Connected, but nothing of it is in the space list.
    bob_c.get_profile(&alice_c.device().fid).await.unwrap();
    way.set(false);
    assert!(bob_c.list_communities().await.unwrap().is_empty());
    let seen = events_for(&mut bob_ev, Duration::from_secs(4)).await;
    assert!(
        !seen.iter().any(|e| matches!(
            e,
            Event::HostUnavailable { .. } | Event::HostAvailable { .. }
        )),
        "{seen:?}"
    );
    assert!(bob_c.unavailable_hosts().is_empty());
    let _ = nodes;
    alice_c.close();
    bob_c.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_space_the_server_refuses_does_not_block_the_others() {
    let Some(Pair {
        alice: (alice_c, _alice_ev),
        bob: (bob_c, _bob_ev),
        nodes,
        ..
    }) = pair().await
    else {
        return;
    };
    let join = async |name: &str| {
        let view = alice_c.create_community(name).await.unwrap();
        let invite = alice_c
            .create_invite(&view.community.id, &NewInvite::default())
            .await
            .unwrap();
        bob_c
            .accept_invite_on("a.test", &invite.code)
            .await
            .unwrap();
        format!("a.test/{}", view.community.id)
    };
    // The list is full (the server takes 1000).
    let fillers: Vec<String> = (0..1000).map(|i| format!("01J{i:023}")).collect();
    for (position, id) in (0..).zip(&fillers) {
        bob_c
            .put_space(&Space {
                key: format!("b.test/{id}"),
                host: "b.test".to_owned(),
                kind: "community".to_owned(),
                id: id.clone(),
                position,
                ..Space::default()
            })
            .await
            .unwrap();
    }
    let refused = join("Refused").await;
    for id in &fillers[..2] {
        bob_c.delete_space(&format!("b.test/{id}")).await.unwrap();
    }
    let later = join("Later").await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let keys = space_keys(&bob_c).await;
    assert!(keys.contains(&later), "the later join is listed");
    assert!(!keys.contains(&refused), "the refused entry was dropped");
    let _ = nodes;
    alice_c.close();
    bob_c.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_space_list_that_cannot_be_read_is_an_error_not_an_empty_list() {
    let Some(Pair {
        alice: (alice_c, _alice_ev),
        bob: (bob_first, _first_ev),
        directory,
        urls,
        nodes,
        actors: (_, bob),
        ..
    }) = pair().await
    else {
        return;
    };
    let view = alice_c.create_community("Theirs").await.unwrap();
    let invite = alice_c
        .create_invite(&view.community.id, &NewInvite::default())
        .await
        .unwrap();
    bob_first
        .accept_invite_on("a.test", &invite.code)
        .await
        .unwrap();
    bob_first.close();

    // Bob's server, failing the space list while `broken`.
    let broken = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let state = Arc::clone(&broken);
    let app = nodes.1.router.clone().layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let fail = state.load(std::sync::atomic::Ordering::SeqCst)
                && request.uri().path().ends_with("/me/spaces");
            async move {
                if fail {
                    axum::response::IntoResponse::into_response(
                        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    )
                } else {
                    next.run(request).await
                }
            }
        },
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut through = urls.clone();
    through.insert(
        "b.test".to_owned(),
        format!("http://localhost:{}", listener.local_addr().unwrap().port()),
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let (bob_c, _bob_ev) = start("b.test", &bob, &through, &directory).await;
    assert!(bob_c.list_communities().await.is_err());
    assert!(bob_c.list_dms(None).await.is_err());
    broken.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        bob_c.list_communities().await.unwrap()[0].id,
        view.community.id
    );
    alice_c.close();
    bob_c.close();
}

/// Takes connections and never answers.
async fn silent_server() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            held.push(listener.accept().await.unwrap());
        }
    });
    url
}

#[tokio::test(flavor = "multi_thread")]
async fn servers_that_hang_are_asked_at_the_same_time() {
    let Some(Pair {
        alice: (alice_c, _alice_ev),
        bob: (bob_first, _first_ev),
        directory,
        urls,
        nodes,
        actors: (_, bob),
        ..
    }) = pair().await
    else {
        return;
    };
    let mut through = urls.clone();
    for (position, domain) in (0..).zip(["c.test", "d.test", "e.test"]) {
        through.insert(domain.to_owned(), silent_server().await);
        let id = format!("01J{position:023}");
        bob_first
            .put_space(&Space {
                key: format!("{domain}/{id}"),
                host: domain.to_owned(),
                kind: "community".to_owned(),
                id,
                position,
                ..Space::default()
            })
            .await
            .unwrap();
    }
    bob_first.close();
    let (bob_c, _bob_ev) = start("b.test", &bob, &through, &directory).await;
    let asked = std::time::Instant::now();
    bob_c.list_communities().await.unwrap();
    assert!(
        asked.elapsed() < Duration::from_secs(17),
        "{:?}",
        asked.elapsed()
    );
    assert_eq!(bob_c.unavailable_hosts().len(), 3);
    let _ = nodes;
    alice_c.close();
    bob_c.close();
}

/// What `node`'s operator can do: any event to the devices of `fid`.
async fn say(node: &Node, fid: &str, name: &str, data: serde_json::Value) {
    let event = harmony_server::gateway::service_event(
        harmony_core::gateway::GatewayNamespace::Extension(
            harmony_server::chat::SERVICE.parse().unwrap(),
        ),
        0,
        serde_json::json!({ "t": name, "data": data }),
    );
    let hub = node.state.gateway.hub();
    let fid: Fid = fid.parse().unwrap();
    let told = hub.publish_to_actor(&fid, None, &event).await;
    assert!(told > 0, "{fid} is not connected to {}", node.domain);
}

/// The events of `client` until each of `hosts` said that `fid` types in one of its channels.
async fn until_typing(events: &mut ChatEvents, hosts: &[&str]) -> Vec<HostEvent> {
    let mut missing: Vec<&str> = hosts.to_vec();
    let mut seen = Vec::new();
    let all = tokio::time::timeout(WAIT, async {
        while !missing.is_empty() {
            let e = events.next_from_host().await.unwrap();
            if matches!(&e.event, Event::Typing { fid, .. } if fid == "marker@a.test") {
                missing.retain(|h| *h != e.host);
            } else {
                seen.push(e);
            }
        }
    });
    all.await.expect("the events after the attack");
    seen
}

/// K5 of the review: two servers with ids of each other's. Neither can touch or take over what
/// is the other's, the home server included, and only the home server speaks about the account.
#[tokio::test(flavor = "multi_thread")]
async fn servers_cannot_touch_each_others_communities() {
    let Some(Pair {
        alice: (alice_c, mut alice_ev),
        bob: (bob_c, _bob_ev),
        nodes: (a, b),
        actors,
        directory,
        urls,
        ..
    }) = pair().await
    else {
        return;
    };
    let general = |view: &harmony_client::chat::CommunityView| {
        let named = |c: &&harmony_client::chat::Channel| c.name.as_deref() == Some("general");
        view.channels.iter().find(named).unwrap().clone()
    };
    let at_home = alice_c.create_community("At home").await.unwrap();
    let away = bob_c.create_community("Away").await.unwrap();
    let (home_room, away_room) = (general(&at_home), general(&away));
    let (home_id, away_id) = (at_home.community.id.clone(), away.community.id.clone());
    let invite = bob_c.create_invite(&away_id, &NewInvite::default()).await;
    let code = invite.unwrap().code;
    alice_c.accept_invite_on("b.test", &code).await.unwrap();
    bob_c.send_text(&away_room.id, "hi alice").await.unwrap();
    expect_text(&mut alice_ev, "hi alice").await;
    let me = actors.0.fid.to_string();

    // Each about the other's: gone, renamed, taken over.
    for (by, room, id) in [(&b, &home_room, &home_id), (&a, &away_room, &away_id)] {
        let mut taken = serde_json::to_value(room).unwrap();
        taken["name"] = "taken".into();
        for (name, data) in [
            (
                "message.delete",
                serde_json::json!({ "channel_id": room.id, "id": "x" }),
            ),
            (
                "typing.start",
                serde_json::json!({ "channel_id": room.id, "fid": me, "until": 0 }),
            ),
            (
                "community.remove",
                serde_json::json!({ "community_id": id, "reason": "" }),
            ),
            (
                "channel.delete",
                serde_json::json!({ "id": room.id, "community_id": id }),
            ),
            ("channel.update", taken),
        ] {
            say(by, &me, name, data).await;
        }
    }
    // About the account, from a server that only has a community of hers.
    let profile = serde_json::json!({ "fid": me, "display_name": "Mallory" });
    let session = serde_json::json!({ "session_id": "s1" });
    for (name, data) in [
        ("spaces.update", serde_json::json!({ "items": [] })),
        ("profile.update", profile),
        ("status.update", serde_json::json!({ "status": "online" })),
        ("device.add", session.clone()),
        ("device.remove", session.clone()),
        (
            "notification_settings.update",
            serde_json::json!({ "scope": "community", "id": home_id, "level": "none", "muted_until": null }),
        ),
    ] {
        say(&b, &me, name, data).await;
    }
    // A setting for its own community counts.
    let own = serde_json::json!({ "scope": "community", "id": away_id, "level": "none", "muted_until": null });
    say(&b, &me, "notification_settings.update", own).await;
    for (node, room) in [(&a, &home_room), (&b, &away_room)] {
        let typing =
            serde_json::json!({ "channel_id": room.id, "fid": "marker@a.test", "until": 1 });
        say(node, &me, "typing.start", typing).await;
    }
    let mut settings = 0;
    for e in until_typing(&mut alice_ev, &["a.test", "b.test"]).await {
        match &e.event {
            Event::NotificationSettingsUpdated(s) => {
                assert_eq!((e.host.as_str(), &s.id), ("b.test", &away_id));
                settings += 1;
            }
            Event::MessageDeleted { .. }
            | Event::Typing { .. }
            | Event::CommunityRemoved { .. }
            | Event::ChannelDeleted { .. }
            | Event::ProfileUpdated(_)
            | Event::StatusUpdated(_)
            | Event::DeviceAdded { .. }
            | Event::DeviceRemoved { .. } => panic!("taken: {e:?}"),
            Event::SpacesUpdated(list) => assert!(!list.is_empty(), "taken: {e:?}"),
            Event::ChannelUpdated(c) => {
                assert_ne!(c.name.as_deref(), Some("taken"), "{e:?}");
            }
            _ => {}
        }
    }
    assert_eq!(settings, 1, "the setting for its own community");
    // Everything still goes to its own server.
    alice_c.send_text(&home_room.id, "home").await.unwrap();
    alice_c.send_text(&away_room.id, "away").await.unwrap();
    for (node, room) in [(&a, &home_room), (&b, &away_room)] {
        let there: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM chat_messages WHERE channel_id = $1 AND author = $2",
        )
        .bind(&room.id)
        .bind(&me)
        .fetch_one(&node.pool)
        .await
        .unwrap();
        assert_eq!(there, 1, "{}", node.domain);
    }
    // After a restart it is known at once whose they are. The home server's ready names the
    // other server's community in its space list, and still counts.
    let kept = alice_c.storage_for_tests(MemoryStore::export).await;
    alice_c.close();
    let store = MemoryStore::import(&kept.unwrap()).unwrap();
    let (alice_c, mut alice_ev) = start_with("a.test", &actors.0, &urls, &directory, store).await;
    let taken = serde_json::to_value(&away_room).unwrap();
    expect_event(&mut alice_ev, |e| {
        matches!(e, Event::Ready(r) if r.is_home && !r.communities.is_empty()).then_some(())
    })
    .await;
    say(&a, &me, "channel.update", taken).await;
    let typing =
        serde_json::json!({ "channel_id": home_room.id, "fid": "marker@a.test", "until": 1 });
    say(&a, &me, "typing.start", typing).await;
    for e in until_typing(&mut alice_ev, &["a.test"]).await {
        let taken = matches!(&e.event, Event::ChannelUpdated(c) if c.id == away_room.id);
        assert!(!taken, "{e:?}");
    }
    alice_c.close();
    bob_c.close();
}

/// K6: a server that accepts and never answers holds up the inbox once, not once for each of its
/// items, and they stay for later.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_server_holds_up_the_inbox_once() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            held.push(stream);
        }
    });
    let Some(Pair {
        alice: (alice_c, mut alice_ev),
        bob: (bob_c, _bob_ev),
        nodes,
        ..
    }) = pair_knowing(&[], &[], &[("silent.test", &silent)]).await
    else {
        return;
    };
    let dm = bob_c.create_dm(&["alice@a.test"], None).await.unwrap();
    let alice_fid = alice_c.device().fid.clone();
    // Alice's client reads the inbox by itself once told of the item. That reading has to be
    // over before the items below are put in, or it takes them.
    expect_event(&mut alice_ev, |e| {
        matches!(e, Event::DmRequest(_)).then_some(())
    })
    .await;
    // Waits for it, as one reading runs at a time.
    alice_c.process_inbox().await.unwrap();
    sqlx::query("DELETE FROM chat_inbox")
        .execute(&nodes.0.pool)
        .await
        .unwrap();
    for (id, from, host, channel) in [
        ("1", "carol@silent.test", "silent.test", "one"),
        ("2", "dave@silent.test", "silent.test", "two"),
        ("3", "bob@b.test", "b.test", dm.id.as_str()),
    ] {
        sqlx::query(
            "INSERT INTO chat_inbox (id, fid, from_fid, kind, host, channel_id, created_at) \
             VALUES ($1, $2, $3, 'dm', $4, $5, 0)",
        )
        .bind(format!("0000000000000000000000000{id}"))
        .bind(&alice_fid)
        .bind(from)
        .bind(host)
        .bind(channel)
        .execute(&nodes.0.pool)
        .await
        .unwrap();
    }
    alice_c.set_request_limit(Duration::from_secs(2));
    let added = tokio::time::timeout(WAIT, alice_c.process_inbox())
        .await
        .expect("the inbox is held")
        .unwrap();
    assert!(added.iter().any(|c| c.id == dm.id), "{added:?}");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    let left = alice_c.list_inbox().await.unwrap();
    assert_eq!(left.len(), 2, "{left:?}");
}

// ---- custom emoji outside their community (spec §2.16.6) ----------------------------------------

/// Two different pictures.
const PARROT: &[u8] = &[
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x02, 0x08, 0x06, 0x00, 0x00, 0x00, 0x9d, 0x74, 0x66,
    0x1a, 0x00, 0x00, 0x00, 0x11, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x38, 0x21, 0x27, 0xf7,
    0x1f, 0x86, 0x19, 0x90, 0x39, 0x00, 0x9b, 0x15, 0x0c, 0x13, 0xb3, 0x99, 0x58, 0x79, 0x00, 0x00,
    0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
];
const WAVE: &[u8] = &[
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
    0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0xda, 0x63, 0x64, 0x60, 0xf8, 0x5f,
    0x0f, 0x00, 0x02, 0x87, 0x01, 0x80, 0xeb, 0x47, 0xba, 0x92, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45,
    0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
];

type Chat = ChatClient<MemoryStore>;

/// A community with one emoji: its ID, its general channel and the emoji.
async fn community_with_emoji(
    owner: &Chat,
    name: &str,
    image: &[u8],
) -> (String, String, harmony_client::chat::CustomEmoji) {
    let view = owner.create_community(name).await.unwrap();
    let general = (view.channels.iter())
        .find(|c| c.name.as_deref() == Some("general"))
        .unwrap()
        .id
        .clone();
    let emoji = owner
        .create_emoji(&view.community.id, &name.to_lowercase(), image, "image/png")
        .await
        .unwrap();
    (view.community.id, general, emoji)
}

/// The next message with this text, and its content.
async fn expect_body(
    events: &mut ChatEvents,
    text: &str,
) -> (String, harmony_client::chat::MessageBody) {
    expect_event(events, |e| match e {
        Event::MessageCreated(m) | Event::MessageDecrypted(m) if m.text() == Some(text) => {
            match &m.content {
                MessageContent::Ready(body) => Some((m.id.clone(), body.clone())),
                _ => None,
            }
        }
        _ => None,
    })
    .await
}

/// Whether the encrypted file of a picture is there, whatever the client has kept.
async fn has_file(
    client: &Chat,
    channel: &str,
    picture: &harmony_e2ee::expression::Picture,
) -> bool {
    let file = harmony_e2ee::attachment::AttachmentRef {
        id: picture.id.clone(),
        name: String::new(),
        mime: String::new(),
        size: 0,
        file: picture.file.clone(),
        width: None,
        height: None,
        duration_ms: None,
        spoiler: false,
        thumbnail: None,
    };
    client.download_attachment(channel, &file).await.is_ok()
}

/// Alice (a.test) uses an emoji of her community in a DM with Bob (b.test), who is not in it. He
/// sees it from the DM's host, in every message for itself, and also once the emoji and the
/// community are gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_community_emoji_is_seen_in_a_dm_by_somebody_outside() {
    let Some(Pair {
        alice: (alice, _alice_ev),
        bob: (bob, mut bob_ev),
        ..
    }) = pair().await
    else {
        return;
    };
    let (birds, birds_general, parrot) = community_with_emoji(&alice, "Parrot", PARROT).await;
    let dm = alice.start_dm("bob@b.test").await.unwrap().id;
    accept_request(&bob, &dm).await;
    expect_dm(&bob, &dm).await;
    let image = alice.download_image_for(&birds, &parrot.id).await.unwrap();

    // She can choose it there, and he cannot.
    let groups = alice.usable_emoji(&dm).await.unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(
        (groups[0].community_id.as_str(), groups[0].own),
        (birds.as_str(), false)
    );
    assert_eq!(groups[0].emoji, std::slice::from_ref(&parrot));
    assert!(bob.usable_emoji(&dm).await.unwrap().is_empty());

    let token = parrot.token();
    alice
        .send_text(&dm, &format!("one {token} {token}"))
        .await
        .unwrap();
    let (first, body) = expect_body(&mut bob_ev, &format!("one {token} {token}")).await;
    assert_eq!(
        body.expressions.len(),
        1,
        "one picture, however often it is used"
    );
    let one = body.expressions[0].clone();
    assert_eq!(
        (one.id.as_str(), one.name.as_str()),
        (parrot.id.as_str(), "parrot")
    );

    // What the sender claims is checked, and an emoji without a picture is a name.
    for change in [
        |p: &mut harmony_e2ee::expression::Picture| p.digest.0[0] ^= 1,
        |p: &mut harmony_e2ee::expression::Picture| p.size -= 1,
        |p: &mut harmony_e2ee::expression::Picture| p.file.sha256.0[0] ^= 1,
    ] {
        let mut bad = one.picture.clone();
        change(&mut bad);
        assert!(
            bob.emoji_image(&dm, &one.id, std::slice::from_ref(&bad))
                .await
                .is_err()
        );
    }
    assert_eq!(bob.emoji_image(&dm, &one.id, &[]).await.unwrap(), None);
    let shown = bob
        .emoji_image(&dm, &one.id, std::slice::from_ref(&one.picture))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((shown.bytes, shown.mime), (image.clone(), "image/webp"));

    // The host sees two files that have nothing in common, and one can go without the other.
    alice.send_text(&dm, &format!("two {token}")).await.unwrap();
    let (second, body) = expect_body(&mut bob_ev, &format!("two {token}")).await;
    let two = body.expressions[0].clone();
    assert_eq!(two.picture.digest, one.picture.digest);
    assert_ne!(two.picture.id, one.picture.id);
    assert_ne!(two.picture.file.sha256, one.picture.file.sha256);
    assert!(has_file(&bob, &dm, &one.picture).await);
    alice.delete_message(&dm, &first).await.unwrap();
    assert!(!has_file(&bob, &dm, &one.picture).await);
    assert!(has_file(&bob, &dm, &two.picture).await);

    // The emoji is deleted, then the community: what was sent stays, also through an edit. New
    // messages say `:parrot:`.
    alice.delete_emoji(&birds, &parrot.id).await.unwrap();
    assert!(alice.usable_emoji(&dm).await.unwrap().is_empty());
    alice.delete_community(&birds).await.unwrap();
    drop(birds_general);
    alice
        .edit_message(&dm, &second, &format!("two, edited {token}"))
        .await
        .unwrap();
    let edit = expect_event(&mut bob_ev, |e| match e {
        Event::MessageUpdated {
            edit: Some(edit), ..
        } => Some(edit.clone()),
        _ => None,
    })
    .await;
    assert_eq!(edit.expressions, std::slice::from_ref(&two));
    let listed = bob.get_message(&dm, &second).await.unwrap();
    assert!(listed.edited);
    assert!(
        matches!(&listed.content, MessageContent::Ready(b) if b.expressions == std::slice::from_ref(&two))
    );
    assert!(has_file(&bob, &dm, &two.picture).await);
    alice
        .send_text(&dm, &format!("three {token}"))
        .await
        .unwrap();
    let (_, body) = expect_body(&mut bob_ev, &format!("three {token}")).await;
    assert!(body.expressions.is_empty());

    // An edit without the emoji has no picture.
    alice.edit_message(&dm, &second, "plain").await.unwrap();
    let edit = expect_event(&mut bob_ev, |e| match e {
        Event::MessageUpdated {
            edit: Some(edit), ..
        } => Some(edit.clone()),
        _ => None,
    })
    .await;
    assert!(edit.expressions.is_empty());
    alice.close();
    bob.close();
}

/// Alice (a.test) uses an emoji of her community in Bob's community on b.test, in text, edits and
/// reactions; Bob, who is not in hers, joins her reaction. Bob's own emoji go without pictures.
#[tokio::test(flavor = "multi_thread")]
async fn a_community_emoji_is_used_in_a_channel_of_another_server() {
    let Some(Pair {
        alice: (alice, mut alice_ev),
        bob: (bob, mut bob_ev),
        ..
    }) = pair().await
    else {
        return;
    };
    let (birds, _, parrot) = community_with_emoji(&alice, "Parrot", PARROT).await;
    let (sea, general, wave) = community_with_emoji(&bob, "Wave", WAVE).await;
    let invite = bob
        .create_invite(&sea, &NewInvite::default())
        .await
        .unwrap();
    alice
        .accept_invite_on("b.test", &invite.code)
        .await
        .unwrap();
    let parrot_image = alice.download_image_for(&birds, &parrot.id).await.unwrap();
    let wave_image = bob.download_image_for(&sea, &wave.id).await.unwrap();
    assert_ne!(parrot_image, wave_image);

    // Everything is on offer, the channel's own first.
    let groups = alice.usable_emoji(&general).await.unwrap();
    let names: Vec<_> = (groups.iter())
        .map(|g| (g.community_name.as_str(), g.host.as_str(), g.own))
        .collect();
    assert_eq!(
        names,
        [("Wave", "b.test", true), ("Parrot", "a.test", false)]
    );

    let hello = bob
        .send_text(&general, &format!("hello {}", wave.token()))
        .await
        .unwrap();
    assert!(
        hello.envelope.attachment_ids.is_empty(),
        "nothing extra is sent"
    );
    let (_, body) = expect_body(&mut alice_ev, &format!("hello {}", wave.token())).await;
    assert!(body.expressions.is_empty());
    let shown = alice
        .emoji_image(&general, &wave.id, &[])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(shown.bytes, wave_image);

    // Both kinds in one text; an edit adds one to a message that had none.
    let both = format!("{} {}", wave.token(), parrot.token());
    let sent = alice.send_text(&general, &both).await.unwrap();
    assert_eq!(sent.envelope.attachment_ids.len(), 1);
    let (_, body) = expect_body(&mut bob_ev, &both).await;
    assert_eq!(body.expressions.len(), 1);
    let picture = body.expressions[0].picture.clone();
    let shown = bob
        .emoji_image(&general, &parrot.id, std::slice::from_ref(&picture))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(shown.bytes, parrot_image);
    // A picture sent under the ID of the community's own emoji does not take its place.
    let shown = bob
        .emoji_image(&general, &wave.id, std::slice::from_ref(&picture))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(shown.bytes, wave_image);
    let plain = alice.send_text(&general, "plain").await.unwrap();
    alice
        .edit_message(&general, &plain.id, &format!("now {}", parrot.token()))
        .await
        .unwrap();
    let edit = expect_event(&mut bob_ev, |e| match e {
        Event::MessageUpdated {
            edit: Some(edit), ..
        } => Some(edit.clone()),
        _ => None,
    })
    .await;
    assert!(has_file(&bob, &general, &edit.expressions[0].picture).await);

    // Her reaction carries the picture; Bob joins it without having the emoji.
    alice
        .add_reaction(&general, &hello.id, &parrot.token())
        .await
        .unwrap();
    let (tag, picture) = expect_event(&mut bob_ev, |e| match e {
        Event::ReactionAdded {
            tag,
            emoji,
            pictures,
            ..
        } => {
            assert_eq!(emoji.as_deref(), Some(parrot.token().as_str()));
            Some((tag.clone(), pictures.first().cloned().unwrap()))
        }
        _ => None,
    })
    .await;
    let shown = bob
        .emoji_image(&general, &parrot.id, std::slice::from_ref(&picture))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(shown.bytes, parrot_image);
    bob.join_reaction(&general, &hello.id, &tag).await.unwrap();
    let reactions = async |client: &Chat| {
        (client
            .get_message(&general, &hello.id)
            .await
            .unwrap()
            .reactions)
            .into_iter()
            .map(|r| {
                (
                    r.tag.clone(),
                    r.count,
                    r.me,
                    r.pictures.first().map(|p| p.id.clone()),
                )
            })
            .collect::<Vec<_>>()
    };
    let id = Some(picture.id.clone());
    assert_eq!(reactions(&bob).await, [(tag.clone(), 2, true, id.clone())]);

    // She takes hers back and the picture stays for his. Choosing the emoji again is the same
    // reaction, and nothing is uploaded for it.
    alice
        .leave_reaction(&general, &hello.id, &tag)
        .await
        .unwrap();
    assert_eq!(reactions(&bob).await, [(tag.clone(), 1, true, id.clone())]);
    assert!(has_file(&bob, &general, &picture).await);
    alice
        .add_reaction(&general, &hello.id, &parrot.token())
        .await
        .unwrap();
    assert_eq!(
        reactions(&alice).await,
        [(tag.clone(), 2, true, id.clone())]
    );
    bob.remove_reaction(&general, &hello.id, &parrot.token())
        .await
        .unwrap();
    assert_eq!(reactions(&alice).await, [(tag.clone(), 1, true, id)]);
    alice
        .remove_reaction(&general, &hello.id, &parrot.token())
        .await
        .unwrap();
    assert!(reactions(&alice).await.is_empty());
    assert!(!has_file(&bob, &general, &picture).await);

    // The community's own emoji as a reaction is as it always was.
    alice
        .add_reaction(&general, &hello.id, &wave.token())
        .await
        .unwrap();
    let own = bob
        .get_message(&general, &hello.id)
        .await
        .unwrap()
        .reactions;
    assert_eq!(own[0].emoji.as_deref(), Some(wave.token().as_str()));
    assert!(own[0].pictures.is_empty());

    // Where she may not attach files, the text still goes.
    let no_files = serde_json::json!({ "inherit_overwrites": false, "overwrites": [
        { "type": "role", "id": sea, "allow": "0", "deny": "16" } ] });
    bob.update_channel(&general, &no_files).await.unwrap();
    let text = format!("no files {}", parrot.token());
    let sent = alice.send_text(&general, &text).await.unwrap();
    assert_eq!(sent.dropped_pictures, std::slice::from_ref(&parrot.id));
    let (_, body) = expect_body(&mut bob_ev, &text).await;
    assert!(body.expressions.is_empty());
    let groups = alice.usable_emoji(&general).await.unwrap();
    let sendable: Vec<_> = groups.iter().map(|g| g.sendable).collect();
    assert_eq!(sendable, [true, false]);
    alice.close();
    bob.close();
}

/// The host rules on attachments are not run into by using an emoji: the client asks what it may
/// send, so nobody is timed out for one.
#[tokio::test(flavor = "multi_thread")]
async fn auto_moderation_is_not_run_into_by_using_an_emoji() {
    let Some(Pair {
        alice: (alice, _alice_ev),
        bob: (bob, mut bob_ev),
        ..
    }) = pair().await
    else {
        return;
    };
    let (_, _, parrot) = community_with_emoji(&alice, "Parrot", PARROT).await;
    let (_, _, owl) = community_with_emoji(&alice, "Owl", WAVE).await;
    let (sea, general, _) = community_with_emoji(&bob, "Wave", WAVE).await;
    let invite = bob
        .create_invite(&sea, &NewInvite::default())
        .await
        .unwrap();
    alice
        .accept_invite_on("b.test", &invite.code)
        .await
        .unwrap();
    let hello = bob.send_text(&general, "hello").await.unwrap();

    let rules = |rules: serde_json::Value| -> harmony_client::chat::HostRules {
        serde_json::from_value(rules).unwrap()
    };
    let strict = rules(serde_json::json!({
        "enabled": true, "actions": ["block", "timeout"], "timeout_seconds": 600,
        "new_member": { "seconds": 3600, "block_attachments": true },
    }));
    bob.set_host_automod(&sea, &strict, None).await.unwrap();

    let text = format!("hi {}", parrot.token());
    let sent = alice.send_text(&general, &text).await.unwrap();
    assert_eq!(sent.dropped_pictures, std::slice::from_ref(&parrot.id));
    let (_, body) = expect_body(&mut bob_ev, &text).await;
    assert!(body.expressions.is_empty());
    let edited = format!("edited {}", parrot.token());
    let dropped = alice.edit_message(&general, &sent.id, &edited).await;
    assert_eq!(dropped.unwrap(), std::slice::from_ref(&parrot.id));
    let dropped = alice
        .add_reaction(&general, &hello.id, &parrot.token())
        .await;
    assert_eq!(dropped.unwrap(), std::slice::from_ref(&parrot.id));
    let groups = alice.usable_emoji(&general).await.unwrap();
    assert!(groups.iter().all(|g| g.sendable == g.own));
    // She is not timed out.
    alice.send_text(&general, "plain").await.unwrap();

    // As many pictures as the rules let through, not one more. (The host takes five messages and
    // edits in five seconds.)
    tokio::time::sleep(Duration::from_secs(6)).await;
    let one = rules(serde_json::json!({
        "enabled": true, "actions": ["block", "timeout"], "timeout_seconds": 600,
        "attachments": { "max_count": 1 },
    }));
    bob.set_host_automod(&sea, &one, None).await.unwrap();
    let both = format!("{} {}", parrot.token(), owl.token());
    let sent = alice.send_text(&general, &both).await.unwrap();
    assert_eq!(sent.envelope.attachment_ids.len(), 1);
    assert_eq!(sent.dropped_pictures, std::slice::from_ref(&owl.id));
    // An edit keeps what the message has, and still adds none.
    let again = format!("again {both}");
    let dropped = alice.edit_message(&general, &sent.id, &again).await;
    assert_eq!(dropped.unwrap(), std::slice::from_ref(&owl.id));
    let listed = bob.get_message(&general, &sent.id).await.unwrap();
    assert!(matches!(&listed.content,
        MessageContent::Ready(b) if b.expressions.len() == 1));
    alice.send_text(&general, "still here").await.unwrap();
    alice.close();
    bob.close();
}

/// Somebody else's picture that does not open is not reused, readers try the next one, and two who
/// react at once are one reaction.
#[tokio::test(flavor = "multi_thread")]
async fn a_broken_picture_does_not_spoil_a_reaction() {
    let storage = std::env::temp_dir().join(format!("harmony-emoji-{}", std::process::id()));
    let settings = [("HARMONY_CHAT_STORAGE_DIR", storage.to_str().unwrap())];
    let Some(Pair {
        alice: (alice, _alice_ev),
        bob: (bob, _bob_ev),
        ..
    }) = pair_full(&[], &settings).await
    else {
        return;
    };
    let (birds, _, parrot) = community_with_emoji(&alice, "Parrot", PARROT).await;
    let (sea, general, _) = community_with_emoji(&bob, "Wave", WAVE).await;
    let invite = bob
        .create_invite(&sea, &NewInvite::default())
        .await
        .unwrap();
    alice
        .accept_invite_on("b.test", &invite.code)
        .await
        .unwrap();
    let invite = alice
        .create_invite(&birds, &NewInvite::default())
        .await
        .unwrap();
    bob.accept_invite_on("a.test", &invite.code).await.unwrap();

    let first = bob.send_text(&general, "first").await.unwrap();
    bob.add_reaction(&general, &first.id, &parrot.token())
        .await
        .unwrap();
    let there = bob.get_message(&general, &first.id).await.unwrap();
    let broken = there.reactions[0].pictures[0].clone();
    let file = storage.join("attachments").join(&broken.id);
    assert!(file.exists(), "{}", file.display());
    std::fs::write(&file, b"garbage").unwrap();

    let dropped = alice
        .add_reaction(&general, &first.id, &parrot.token())
        .await
        .unwrap();
    assert!(dropped.is_empty());
    let there = alice.get_message(&general, &first.id).await.unwrap();
    let reaction = &there.reactions[0];
    assert_eq!(
        (
            there.reactions.len(),
            reaction.count,
            reaction.pictures.len()
        ),
        (1, 2, 2)
    );
    let shown = alice
        .emoji_image(&general, &parrot.id, &reaction.pictures)
        .await
        .unwrap();
    assert!(shown.is_some());
    // Joining by tag takes the good one too.
    alice
        .leave_reaction(&general, &first.id, &reaction.tag)
        .await
        .unwrap();
    alice
        .add_reaction(&general, &first.id, &parrot.token())
        .await
        .unwrap();

    // Two at once.
    let second = bob.send_text(&general, "second").await.unwrap();
    let token = parrot.token();
    let (a, b) = tokio::join!(
        alice.add_reaction(&general, &second.id, &token),
        bob.add_reaction(&general, &second.id, &token),
    );
    assert!(a.unwrap().is_empty() && b.unwrap().is_empty());
    for client in [&alice, &bob] {
        let there = client.get_message(&general, &second.id).await.unwrap();
        assert_eq!((there.reactions.len(), there.reactions[0].count), (1, 2));
        let shown = client
            .emoji_image(&general, &parrot.id, &there.reactions[0].pictures)
            .await
            .unwrap();
        assert!(shown.is_some());
    }
    alice.close();
    bob.close();
    let _ = std::fs::remove_dir_all(storage);
}

/// The host cannot store files: the message and the reaction still go, without the picture.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_that_fails_leaves_the_picture_out() {
    let settings = [("HARMONY_CHAT_STORAGE_DIR", "/dev/null/no-storage")];
    let Some(Pair {
        alice: (alice, _alice_ev),
        bob: (bob, mut bob_ev),
        ..
    }) = pair_with(&settings).await
    else {
        return;
    };
    let (_, _, parrot) = community_with_emoji(&alice, "Parrot", PARROT).await;
    let dm = alice.start_dm("bob@b.test").await.unwrap().id;
    accept_request(&bob, &dm).await;
    expect_dm(&bob, &dm).await;
    let text = format!("still {}", parrot.token());
    let sent = alice.send_text(&dm, &text).await.unwrap();
    assert_eq!(sent.dropped_pictures, std::slice::from_ref(&parrot.id));
    let (_, body) = expect_body(&mut bob_ev, &text).await;
    assert!(body.expressions.is_empty());
    let dropped = alice.add_reaction(&dm, &sent.id, &parrot.token()).await;
    assert_eq!(dropped.unwrap(), std::slice::from_ref(&parrot.id));
    alice.close();
    bob.close();
}

/// Answers `/.well-known/polyproto-core` with the API of the server at `url`, as a domain whose
/// server has another web address does.
async fn well_known(url: &str) -> String {
    let api = format!("{}/.p2/core/", url.trim_start_matches("http://"));
    let app = axum::Router::new().route(
        "/.well-known/polyproto-core",
        axum::routing::get(move || async move { axum::Json(serde_json::json!({ "api": api })) }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    base
}

/// Alice as an app starts her who only knows the web address of her server.
async fn start_by_address(
    actor: &Actor,
    urls: &HashMap<String, String>,
    dir: &Directory,
    store: MemoryStore,
) -> Client {
    let mut config = ChatClientConfig::new(&urls["a.test"]).unwrap();
    config.server_urls = HashMap::from([("b.test".to_owned(), urls["b.test"].clone())]);
    let source = Arc::new(StaticTokenSource::new(
        actor.hsat.clone(),
        actor.key.clone(),
        actor.cert.clone(),
    ));
    ChatClient::start(config, source, store, Arc::new(dir.clone()))
        .await
        .unwrap()
}

/// The server's domain is not its web address: DMs work both ways, by its domain, which the
/// other side finds through the domain's well-known document.
#[tokio::test(flavor = "multi_thread")]
async fn web_address_dms_go_both_ways() {
    let mesh = Arc::new(Mesh::default());
    let (Some(a), Some(b)) = (
        Node::new("a.test", &mesh, &[]).await,
        Node::new("b.test", &mesh, &[]).await,
    ) else {
        return;
    };
    let urls: HashMap<String, String> = HashMap::from([
        ("a.test".to_owned(), serve(&a).await),
        ("b.test".to_owned(), serve(&b).await),
    ]);
    let (alice, bob) = (a.actor("alice").await, b.actor("bob").await);
    let dave = a.actor("dave").await;
    register_chat(&alice, &urls["a.test"], &a).await;
    register_chat(&dave, &urls["a.test"], &a).await;
    register_chat(&bob, &urls["b.test"], &b).await;
    let directory = Directory::new(&urls);
    for (node, actor) in [(&a, &alice), (&a, &dave), (&b, &bob)] {
        directory.add(node, actor);
    }
    let (alice_c, mut alice_ev) =
        start_by_address(&alice, &urls, &directory, MemoryStore::new()).await;
    let (dave_c, mut dave_ev) =
        start_by_address(&dave, &urls, &directory, MemoryStore::new()).await;
    assert_eq!(alice_c.connected_hosts(), ["a.test"]);
    let only_b = HashMap::from([("b.test".to_owned(), urls["b.test"].clone())]);
    let (bob_c, mut bob_ev) = start("b.test", &bob, &only_b, &directory).await;
    bob_c.set_discovery_address("a.test", &well_known(&urls["a.test"]).await);

    let dm = alice_c.start_dm("bob@b.test").await.unwrap();
    assert_eq!(dm.host, "a.test");
    let request = wait_request(&bob_c, &dm.id).await;
    assert_eq!(request.host, "a.test");
    bob_c.accept_dm_request(&request.id).await.unwrap();
    expect_dm(&bob_c, &dm.id).await;
    alice_c.send_text(&dm.id, "hi bob").await.unwrap();
    expect_text(&mut bob_ev, "hi bob").await;
    bob_c.send_text(&dm.id, "hi alice").await.unwrap();
    expect_text(&mut alice_ev, "hi alice").await;

    let other = bob_c.start_dm("dave@a.test").await.unwrap();
    accept_request(&dave_c, &other.id).await;
    expect_dm(&dave_c, &other.id).await;
    bob_c.send_text(&other.id, "hi dave").await.unwrap();
    expect_text(&mut dave_ev, "hi dave").await;
    dave_c.send_text(&other.id, "hi from dave").await.unwrap();
    expect_text(&mut bob_ev, "hi from dave").await;
    for c in [alice_c, dave_c, bob_c] {
        c.close();
    }
}

/// A request that names the server by its web address, as an earlier client sent it, can still
/// be accepted: the address's own certificate names the domain, whose well-known names the
/// address.
#[tokio::test(flavor = "multi_thread")]
async fn web_address_in_a_request_is_followed_to_the_domain() {
    let mesh = Arc::new(Mesh::default());
    let (Some(a), Some(b)) = (
        Node::new("a.test", &mesh, &[]).await,
        Node::new("b.test", &mesh, &[]).await,
    ) else {
        return;
    };
    let urls: HashMap<String, String> = HashMap::from([
        ("a.test".to_owned(), serve(&a).await),
        ("b.test".to_owned(), serve(&b).await),
    ]);
    let (alice, bob) = (a.actor("alice").await, b.actor("bob").await);
    register_chat(&alice, &urls["a.test"], &a).await;
    register_chat(&bob, &urls["b.test"], &b).await;
    let directory = Directory::new(&urls);
    for (node, actor) in [(&a, &alice), (&b, &bob)] {
        directory.add(node, actor);
    }
    // The earlier client took the web address for the server's name.
    let mut old = urls.clone();
    old.insert("chat.a.test".to_owned(), urls["a.test"].clone());
    let (alice_c, _alice_ev) = start("chat.a.test", &alice, &old, &directory).await;
    let only_b = HashMap::from([("b.test".to_owned(), urls["b.test"].clone())]);
    let (bob_c, _bob_ev) = start("b.test", &bob, &only_b, &directory).await;
    bob_c.set_discovery_address("a.test", &well_known(&urls["a.test"]).await);
    bob_c.set_discovery_address("chat.a.test", &urls["a.test"]);

    let dm = alice_c.start_dm("bob@b.test").await.unwrap();
    let request = wait_request(&bob_c, &dm.id).await;
    assert_eq!(request.host, "chat.a.test");
    let accepted = bob_c.accept_dm_request(&request.id).await.unwrap();
    assert_eq!(accepted.host, "a.test");
    expect_dm(&bob_c, &dm.id).await;
    assert!(bob_c.connected_hosts().contains(&"a.test".to_owned()));
    for c in [alice_c, bob_c] {
        c.close();
    }
}

/// A well-known that points at another domain's server gets no signed challenge from us, and a
/// web address is only taken for a domain that names it itself.
#[tokio::test(flavor = "multi_thread")]
async fn web_address_of_a_third_server_gets_nothing_signed() {
    let mesh = Arc::new(Mesh::default());
    let (Some(b), Some(mut c)) = (
        Node::new("b.test", &mesh, &[]).await,
        Node::new("c.test", &mesh, &[]).await,
    ) else {
        return;
    };
    let signed = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&signed);
    c.router = c.router.clone().layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            if request.method() == axum::http::Method::POST
                && request.uri().path().ends_with("/session/auth")
            {
                count.fetch_add(1, Ordering::SeqCst);
            }
            next.run(request)
        },
    ));
    let urls: HashMap<String, String> = HashMap::from([("b.test".to_owned(), serve(&b).await)]);
    let third = serve(&c).await;
    let bob = b.actor("bob").await;
    register_chat(&bob, &urls["b.test"], &b).await;
    let directory = Directory::new(&urls);
    directory.add(&b, &bob);
    let (bob_c, _bob_ev) = start("b.test", &bob, &urls, &directory).await;
    bob_c.set_discovery_address("d.test", &well_known(&third).await);
    let err = bob_c.connect_host("d.test").await.unwrap_err();
    assert!(err.to_string().contains("different server"), "{err}");
    // c.test says it is served elsewhere, so its certificate at this address is not taken.
    bob_c.set_discovery_address("c.test", &well_known(&urls["b.test"]).await);
    bob_c.set_discovery_address("chat.c.test", &third);
    bob_c.connect_host("chat.c.test").await.unwrap_err();
    assert!(!bob_c.connected_hosts().contains(&"c.test".to_owned()));
    assert_eq!(signed.load(Ordering::SeqCst), 0);
    bob_c.close();
}

/// A DM whose first group was refused is asked for again: after both restart, a message goes
/// through both ways. While it has no group, a send there waits; one in a community of the own
/// server does not wait with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_dm_whose_first_group_was_refused_gets_one_later() {
    let refuse = Arc::new(AtomicBool::new(true));
    let flag = Arc::clone(&refuse);
    let mesh = Arc::new(Mesh::default());
    let (Some(a), Some(mut b)) = (
        Node::new("a.test", &mesh, &[]).await,
        Node::new("b.test", &mesh, &[]).await,
    ) else {
        return;
    };
    b.router = b.router.clone().layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let no = flag.load(Ordering::SeqCst)
                && request.method() == axum::http::Method::POST
                && request.uri().path().ends_with("/mls/groups");
            async move {
                if no {
                    axum::response::IntoResponse::into_response(axum::http::StatusCode::FORBIDDEN)
                } else {
                    next.run(request).await
                }
            }
        },
    ));
    let urls: HashMap<String, String> = HashMap::from([
        ("a.test".to_owned(), serve(&a).await),
        ("b.test".to_owned(), serve(&b).await),
    ]);
    let (alice, bob) = (a.actor("alice").await, b.actor("bob").await);
    register_chat(&alice, &urls["a.test"], &a).await;
    register_chat(&bob, &urls["b.test"], &b).await;
    let directory = Directory::new(&urls);
    directory.add(&a, &alice);
    directory.add(&b, &bob);
    let (alice_c, _alice_ev) = start("a.test", &alice, &urls, &directory).await;
    let (bob_c, _bob_ev) = start("b.test", &bob, &urls, &directory).await;
    let view = alice_c.create_community("Home").await.unwrap();
    let general = view
        .channels
        .iter()
        .find(|c| c.name.as_deref() == Some("general"));
    let general = general.expect("a general channel").id.clone();
    alice_c.send_text(&general, "before").await.unwrap();

    let dm = bob_c.start_dm("alice@a.test").await.unwrap();
    accept_request(&alice_c, &dm.id).await;
    let alice_c = Arc::new(alice_c);
    let waiting = {
        let (client, id) = (Arc::clone(&alice_c), dm.id.clone());
        tokio::spawn(async move { client.send_text(&id, "too early").await })
    };
    tokio::time::sleep(Duration::from_secs(1)).await;
    tokio::time::timeout(
        Duration::from_secs(10),
        alice_c.send_text(&general, "at once"),
    )
    .await
    .expect("a send at home waits for the DM without a group")
    .unwrap();
    assert!(!waiting.is_finished(), "the DM has no group");
    waiting.abort();

    let kept_a = alice_c.storage_for_tests(MemoryStore::export).await;
    let kept_b = bob_c.storage_for_tests(MemoryStore::export).await;
    let kept_a = MemoryStore::import(&kept_a.unwrap()).unwrap();
    let kept_b = MemoryStore::import(&kept_b.unwrap()).unwrap();
    Arc::into_inner(alice_c).expect("one owner").close();
    bob_c.close();
    refuse.store(false, Ordering::SeqCst);
    // The leases from before are over.
    for node in [&a, &b] {
        sqlx::query("UPDATE chat_leases SET expires_at = 1 WHERE NOT used")
            .execute(&node.pool)
            .await
            .unwrap();
    }
    let (alice_c, mut alice_ev) = start_with("a.test", &alice, &urls, &directory, kept_a).await;
    let (bob_c, mut bob_ev) = start_with("b.test", &bob, &urls, &directory, kept_b).await;
    // Alice reaches the DM's server, which asks her or finds Bob there.
    alice_c.list_dms(None).await.unwrap();
    expect_dm(&bob_c, &dm.id).await;
    tokio::time::timeout(WAIT, alice_c.send_text(&dm.id, "hi bob"))
        .await
        .expect("the DM gets its group")
        .unwrap();
    expect_text(&mut bob_ev, "hi bob").await;
    bob_c.send_text(&dm.id, "hi alice").await.unwrap();
    expect_text(&mut alice_ev, "hi alice").await;
    alice_c.close();
    bob_c.close();
}

/// A request the server never answers does not keep the keys locked: a message goes meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_never_answers_a_key_count_does_not_stop_sending() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let mesh = Arc::new(Mesh::default());
    let Some(a) = Node::new("a.test", &mesh, &[]).await else {
        return;
    };
    let stall = Arc::new(AtomicBool::new(false));
    let stalled = Arc::new(tokio::sync::Notify::new());
    let (on, hit) = (stall.clone(), stalled.clone());
    let app = a.router.clone().layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let (on, hit) = (on.clone(), hit.clone());
            async move {
                if on.load(Ordering::SeqCst)
                    && request.uri().path().ends_with("/mls/key-packages/count")
                {
                    hit.notify_one();
                    std::future::pending::<()>().await;
                }
                next.run(request).await
            }
        },
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let urls = HashMap::from([("a.test".to_owned(), url)]);
    let alice = a.actor("alice").await;
    register_chat(&alice, &urls["a.test"], &a).await;
    let directory = Directory::new(&urls);
    directory.add(&a, &alice);
    let (alice_c, _events) = start("a.test", &alice, &urls, &directory).await;
    let view = alice_c.create_community("Stalls").await.unwrap();
    let general = view
        .channels
        .iter()
        .find(|c| c.name.as_deref() == Some("general"))
        .unwrap()
        .id
        .clone();
    alice_c.send_text(&general, "before").await.unwrap();

    stall.store(true, Ordering::SeqCst);
    say(
        &a,
        "alice@a.test",
        "mls.key_packages_low",
        serde_json::json!({}),
    )
    .await;
    tokio::time::timeout(WAIT, stalled.notified())
        .await
        .expect("the count was never asked for");
    tokio::time::timeout(
        Duration::from_secs(10),
        alice_c.send_text(&general, "meanwhile"),
    )
    .await
    .expect("the message waits for the key count")
    .unwrap();
    alice_c.close();
}

/// A community of `owner`'s server that `member` joins with an invite.
async fn joined(
    owner: &ChatClient<MemoryStore>,
    member: &ChatClient<MemoryStore>,
    host: &str,
    name: &str,
) -> String {
    let view = owner.create_community(name).await.unwrap();
    let invite = owner
        .create_invite(&view.community.id, &NewInvite::default())
        .await
        .unwrap();
    member.accept_invite_on(host, &invite.code).await.unwrap();
    view.community.id
}

/// Communities come along when an account moves (§8.4): alice (a.test) moves to carol
/// (c.test). Bob's server can be made to fail, or to claim a community of another server.
#[tokio::test(flavor = "multi_thread")]
async fn communities_come_along_when_an_account_moves() {
    use axum::response::IntoResponse;
    // 0: as it is; 1: moving memberships fails; 2: the answer claims `claim`.
    let mode = Arc::new(AtomicUsize::new(0));
    let claim = Arc::new(RwLock::new(String::new()));
    let (m, c) = (Arc::clone(&mode), Arc::clone(&claim));
    let wrap = move |router: axum::Router| {
        router.layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let (mode, claim) = (Arc::clone(&m), Arc::clone(&c));
                async move {
                    let asked = request.uri().path().ends_with("/migration/memberships");
                    match mode.load(Ordering::SeqCst) {
                        1 if asked => axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response(),
                        2 if asked => {
                            let id = claim.read().unwrap().clone();
                            axum::Json(serde_json::json!({ "communities": [id, "../x"] }))
                                .into_response()
                        }
                        _ => next.run(request).await,
                    }
                }
            },
        ))
    };
    let Some(trio) = Box::pin(trio_with(wrap)).await else {
        return;
    };
    let (alice, bob, carol) = (&trio.alice.0, &trio.bob.0, &trio.carol.0);
    let home = alice.create_community("Home").await.unwrap().community.id;
    let away = joined(bob, alice, "b.test", "Away").await;
    let old: Fid = "alice@a.test".parse().unwrap();

    // Without a confirmed move there is nothing to say.
    let early = carol.bring_communities(&old).await;
    assert_eq!((early.moved, early.failed), (0, vec!["a.test".to_owned()]));
    let (a, _, c) = &trio.nodes;
    move_account(a, &trio.url_a, &trio.me, &trio.carol_actor).await;

    // A move started before there were statements.
    sqlx::query("UPDATE redirects SET statement = NULL")
        .execute(&a.pool)
        .await
        .unwrap();
    let unsigned = carol.bring_communities(&old).await;
    assert!(unsigned.restart && unsigned.moved == 0, "{unsigned:?}");
    move_account(a, &trio.url_a, &trio.me, &trio.carol_actor).await;

    mode.store(1, Ordering::SeqCst);
    let part = carol.bring_communities(&old).await;
    assert_eq!(part.moved, 1, "{part:?}");
    assert_eq!(part.failed, ["b.test"]);
    assert!(!part.restart);

    // It claims a community of a.test for itself: not listed under b.test.
    home.clone_into(&mut claim.write().unwrap());
    mode.store(2, Ordering::SeqCst);
    let lied = carol.bring_communities(&old).await;
    assert_eq!(lied.moved, 0, "{lied:?}");
    let spaces = carol.list_spaces().await.unwrap();
    assert!(
        !spaces.iter().any(|s| s.host == "b.test" && s.id == home),
        "{spaces:?}"
    );

    mode.store(0, Ordering::SeqCst);
    let rest = carol.bring_communities(&old).await;
    assert_eq!((rest.moved, rest.failed.len()), (1, 0), "{rest:?}");
    let spaces = carol.list_spaces().await.unwrap();
    for (host, id) in [("a.test", &home), ("b.test", &away)] {
        assert!(
            spaces.iter().any(|s| s.host == host && s.id == *id),
            "{spaces:?}"
        );
    }
    let mine = carol.list_communities().await.unwrap();
    assert!(mine.iter().any(|c| c.id == home) && mine.iter().any(|c| c.id == away));
    let again = carol.bring_communities(&old).await;
    assert_eq!((again.moved, again.failed.len()), (0, 0), "{again:?}");

    // Moved on its host, but never listed: the next call lists it.
    sqlx::query("DELETE FROM chat_spaces WHERE fid = 'carol@c.test'")
        .execute(&c.pool)
        .await
        .unwrap();
    let found = carol.bring_communities(&old).await;
    assert_eq!((found.moved, found.failed.len()), (2, 0), "{found:?}");

    // The old account is no member there any more: leaving drops the entry it kept.
    alice.leave_community(&away).await.unwrap();
    let spaces = alice.list_spaces().await.unwrap();
    assert!(!spaces.iter().any(|s| s.id == away), "{spaces:?}");
}

/// The text channel a new community of `owner` starts with.
async fn general_of(owner: &ChatClient<MemoryStore>, community: &str) -> String {
    let view = owner.get_community(community).await.unwrap();
    let general = view.channels.iter();
    let mut general = general.filter(|c| c.name.as_deref() == Some("general"));
    general.next().unwrap().id.clone()
}

/// How long a device that is alone may take to get into a group and send there.
const ALONE: Duration = Duration::from_secs(15);

async fn writes_alone(client: &ChatClient<MemoryStore>, channel: &str, what: &str) {
    let since = std::time::Instant::now();
    tokio::time::timeout(ALONE, client.send_text(channel, what))
        .await
        .unwrap_or_else(|_| panic!("{what}: not in the group after {ALONE:?}"))
        .unwrap();
    eprintln!("{what}: sent after {:?}", since.elapsed());
}

/// An account that moved writes where no other member is online: where it is the only one, and
/// where the other member's app was closed a moment ago.
#[tokio::test(flavor = "multi_thread")]
async fn a_moved_account_writes_where_nobody_else_is_online() {
    for old_stays in [true, false] {
        let Some(trio) = trio().await else {
            return;
        };
        let (alice, bob, carol) = (&trio.alice.0, &trio.bob.0, &trio.carol.0);
        let solo_id = alice.create_community("Solo").await.unwrap().community.id;
        let solo = general_of(alice, &solo_id).await;
        let shared_id = joined(alice, bob, "a.test", "Shared").await;
        let shared = general_of(alice, &shared_id).await;
        alice.send_text(&solo, "before").await.unwrap();
        alice.send_text(&shared, "before").await.unwrap();
        bob.send_text(&shared, "me too").await.unwrap();
        bob.close();
        if !old_stays {
            alice.close();
        }
        move_account(&trio.nodes.0, &trio.url_a, &trio.me, &trio.carol_actor).await;
        let old: Fid = "alice@a.test".parse().unwrap();
        let brought = carol.bring_communities(&old).await;
        assert_eq!((brought.moved, brought.failed.len()), (2, 0), "{brought:?}");
        // Opened, as in the apps.
        for (id, general) in [(&solo_id, &solo), (&shared_id, &shared)] {
            assert_eq!(general_of(carol, id).await, *general);
        }
        writes_alone(carol, &solo, &format!("solo, old online: {old_stays}")).await;
        writes_alone(carol, &shared, &format!("shared, old online: {old_stays}")).await;
    }
}

/// So does somebody who joins by an invitation while the members' apps are closed.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_member_writes_where_nobody_else_is_online() {
    let Some(trio) = trio().await else {
        return;
    };
    let (alice, carol) = (&trio.alice.0, &trio.carol.0);
    let view = alice.create_community("Quiet").await.unwrap();
    let general = general_of(alice, &view.community.id).await;
    alice.send_text(&general, "before").await.unwrap();
    let invite = alice
        .create_invite(&view.community.id, &NewInvite::default())
        .await
        .unwrap();
    alice.close();
    carol
        .accept_invite_on("a.test", &invite.code)
        .await
        .unwrap();
    writes_alone(carol, &general, "joined by invitation").await;
}

/// The account `old` of `node` moves to `new`: both sides, as the apps do it.
async fn move_account(node: &Node, url: &str, old: &Actor, new: &Actor) {
    let http = reqwest::Client::new();
    let source = MigrationClient::new(http.clone(), url, Hsat::new(old.hsat.clone())).unwrap();
    source
        .request_redirect(
            &old.fid,
            &new.fid,
            &old.session_id,
            &[(old.cert.serial().clone(), &old.key)],
        )
        .await
        .unwrap();
    let guest = Hsat::new(fed_support::fsat(node, new).await);
    MigrationClient::new(http, url, guest)
        .unwrap()
        .confirm_redirect(&old.fid)
        .await
        .unwrap();
}
