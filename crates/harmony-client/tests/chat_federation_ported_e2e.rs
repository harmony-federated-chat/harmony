// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The same as `chat_federation_e2e`, with servers whose names carry a port (core §3.1:
//! `a.test:8443`): FIDs, ID-Certs, key trials, invites, DMs, and finding the foreign
//! community again in a restarted client. Needs `HARMONY_TEST_DATABASE_URL`.

#![allow(
    clippy::items_after_statements,
    clippy::too_many_lines,
    clippy::assert_is_empty
)]

#[path = "../../harmony-server/tests/fed_support/mod.rs"]
mod fed_support;

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use fed_support::{Actor, Mesh, Node};
use harmony_client::certs::HttpCertResolver;
use harmony_client::chat::{
    ChatClient, ChatClientConfig, ChatEvents, Event, NewInvite, StaticTokenSource,
};
use harmony_core::fid::Fid;
use harmony_core::session_id::SessionId;
use harmony_e2ee::{CertResolver, Lookup, MemoryStore, SessionCerts};
use harmony_server::repo::ServiceRepo;

const WAIT: Duration = Duration::from_secs(30);

/// Certificates the test registered; approval statements (harmony-chat §4.2.7) come from the
/// chat servers.
#[derive(Default, Clone)]
struct Directory(
    Arc<RwLock<HashMap<(String, String), SessionCerts>>>,
    Arc<std::sync::OnceLock<HttpCertResolver>>,
);

impl Directory {
    /// Fetches approvals from the chat servers at `urls` (by host).
    fn new(urls: &HashMap<String, String>) -> Self {
        let dir = Self::default();
        let resolver = HttpCertResolver::new(reqwest::Client::new());
        for (host, url) in urls {
            resolver.set_server(host, url);
        }
        let _ = dir.1.set(resolver);
        dir
    }
}

impl CertResolver for Directory {
    fn approvals(
        &self,
        fid: &Fid,
        session_id: &SessionId,
    ) -> Lookup<harmony_e2ee::approval::Statements> {
        self.1
            .get()
            .map_or(Lookup::NotFound, |r| r.approvals(fid, session_id))
    }

    fn known_approvals(&self, fid: &Fid) -> Option<Arc<harmony_e2ee::approval::Statements>> {
        self.1.get()?.known_approvals(fid)
    }

    fn ask_approvals(
        &self,
        fid: &Fid,
        session_id: &SessionId,
    ) -> Lookup<harmony_e2ee::approval::Statements> {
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
    // The servers stay alive for the test.
    _nodes: (Node, Node),
}

async fn start(
    domain: &str,
    actor: &Actor,
    urls: &HashMap<String, String>,
    dir: &Directory,
) -> Client {
    let mut config = ChatClientConfig::new(&urls[domain]).unwrap();
    config.host = domain.to_owned();
    config.server_urls = urls.clone();
    let source = Arc::new(StaticTokenSource::new(
        actor.hsat.clone(),
        actor.key.clone(),
        actor.cert.clone(),
    ));
    ChatClient::start(config, source, MemoryStore::new(), Arc::new(dir.clone()))
        .await
        .unwrap()
}

const A: &str = "a.test:8443";
const B: &str = "b.test:9443";

/// Alice on a.test:8443, Bob on b.test:9443, both clients started.
async fn pair() -> Option<(Pair, Directory, HashMap<String, String>, Actor)> {
    let mesh = Arc::new(Mesh::default());
    let a = Node::new(A, &mesh, &[]).await?;
    let b = Node::new(B, &mesh, &[]).await?;
    let urls: HashMap<String, String> = HashMap::from([
        (A.to_owned(), serve(&a).await),
        (B.to_owned(), serve(&b).await),
    ]);
    let (alice, bob) = (a.actor("alice").await, b.actor("bob").await);
    assert_eq!(alice.fid.to_string(), "alice@a.test:8443");
    register_chat(&alice, &urls[A], &a).await;
    register_chat(&bob, &urls[B], &b).await;
    let directory = Directory::new(&urls);
    for (node, actor) in [(&a, &alice), (&b, &bob)] {
        directory.0.write().unwrap().insert(
            (actor.fid.to_string(), actor.session_id.to_string()),
            SessionCerts {
                home_server: node.identity.cert(),
                certs: vec![actor.cert.clone()],
                revoked_at: None,
            },
        );
    }
    let pair = Pair {
        alice: start(A, &alice, &urls, &directory).await,
        bob: start(B, &bob, &urls, &directory).await,
        _nodes: (a, b),
    };
    Some((pair, directory, urls, alice))
}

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

#[tokio::test(flavor = "multi_thread")]
async fn an_actor_of_a_ported_server_joins_chats_and_finds_the_community_again() {
    let Some((
        Pair {
            alice: (alice_c, mut alice_ev),
            bob: (bob_c, mut bob_ev),
            ..
        },
        directory,
        urls,
        alice,
    )) = pair().await
    else {
        return;
    };
    let view = bob_c.create_community("Federated").await.unwrap();
    assert_eq!(view.community.host, B);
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
    let preview = alice_c.preview_invite_on(B, &invite.code).await.unwrap();
    assert_eq!(preview.host, B);
    alice_c.accept_invite_on(B, &invite.code).await.unwrap();
    // As the desktop does: the home server remembers the space (`<host>/<id>`, with the port).
    alice_c
        .put_space(&harmony_client::chat::Space {
            key: format!("{B}/{}", view.community.id),
            host: B.to_owned(),
            kind: "community".to_owned(),
            id: view.community.id.clone(),
            ..Default::default()
        })
        .await
        .unwrap();

    bob_c.send_text(&general, "welcome from b").await.unwrap();
    expect_text(&mut alice_ev, "welcome from b").await;
    alice_c.send_text(&general, "hello from a").await.unwrap();
    expect_text(&mut bob_ev, "hello from a").await;
    let members = bob_c
        .list_members(&view.community.id, None, None)
        .await
        .unwrap();
    let mut fids: Vec<String> = members.items.iter().map(|m| m.fid.clone()).collect();
    fids.sort();
    assert_eq!(fids, ["alice@a.test:8443", "bob@b.test:9443"]);
    alice_c.close();

    // Alice's app restarts: the home server remembers the foreign community; the client
    // reconnects to its ported host and carries on.
    let (reborn, mut reborn_ev) = start(A, &alice, &urls, &directory).await;
    let spaces = reborn.list_spaces().await.unwrap();
    let space = spaces
        .iter()
        .find(|s| s.kind == "community" && s.id == view.community.id)
        .expect("the foreign community is remembered");
    assert_eq!(space.host, B);
    reborn.connect_host(&space.host).await.unwrap();
    // The host's ready payload tells the client which objects live there.
    let again = tokio::time::timeout(WAIT, async {
        loop {
            match reborn.get_community(&space.id).await {
                Ok(view) => return view,
                Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
            }
        }
    })
    .await
    .expect("the community is found again on its ported host");
    assert_eq!(again.community.host, B);
    // (A fresh in-memory key store has no MLS state, so no sending here; the point is that the
    // ported host is found and routed again.)
    assert_eq!(again.community.id, view.community.id);
    let _ = &mut reborn_ev;
    reborn.close();
    bob_c.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn dms_and_dm_invites_work_between_ported_servers() {
    let Some((
        Pair {
            alice: (alice_c, mut alice_ev),
            bob: (bob_c, mut bob_ev),
            ..
        },
        ..,
    )) = pair().await
    else {
        return;
    };
    let dm = alice_c.start_dm("bob@b.test:9443").await.unwrap();
    assert_eq!(dm.host, A);
    expect_dm(&bob_c, &dm.id).await;
    assert_eq!(bob_c.start_dm("alice@a.test:8443").await.unwrap().id, dm.id);
    alice_c.send_text(&dm.id, "hi bob").await.unwrap();
    expect_text(&mut bob_ev, "hi bob").await;
    bob_c.send_text(&dm.id, "hi alice").await.unwrap();
    expect_text(&mut alice_ev, "hi alice").await;

    let invite = alice_c
        .create_dm_invite(&NewInvite::default())
        .await
        .unwrap();
    assert_eq!(invite.target.as_deref(), Some("alice@a.test:8443"));
    let preview = bob_c.preview_invite_on(A, &invite.code).await.unwrap();
    assert_eq!(preview.inviter_fid(), "alice@a.test:8443");
    assert_eq!(
        bob_c
            .accept_dm_invite_on(A, &invite.code)
            .await
            .unwrap()
            .kind,
        "dm"
    );
    alice_c.close();
    bob_c.close();
}
