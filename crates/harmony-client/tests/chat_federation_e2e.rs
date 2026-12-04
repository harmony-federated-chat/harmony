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
use std::sync::{Arc, RwLock};
use std::time::Duration;

use fed_support::{Actor, Mesh, Node};
use harmony_client::chat::{
    ChatClient, ChatClientConfig, ChatEvents, Event, NewInvite, StaticTokenSource,
};
use harmony_core::fid::Fid;
use harmony_core::session_id::SessionId;
use harmony_e2ee::{CertResolver, Lookup, MemoryStore, SessionCerts};

const WAIT: Duration = Duration::from_secs(30);

#[derive(Default, Clone)]
struct Directory(Arc<RwLock<HashMap<(String, String), SessionCerts>>>);

impl CertResolver for Directory {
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
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = node.router.clone();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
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

/// Alice on a.test, Bob on b.test, both clients started.
async fn pair() -> Option<Pair> {
    let mesh = Arc::new(Mesh::default());
    let a = Node::new("a.test", &mesh, &[]).await?;
    let b = Node::new("b.test", &mesh, &[]).await?;
    let urls: HashMap<String, String> = HashMap::from([
        ("a.test".to_owned(), serve(&a).await),
        ("b.test".to_owned(), serve(&b).await),
    ]);
    let (alice, bob) = (a.actor("alice").await, b.actor("bob").await);
    let directory = Directory::default();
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
    Some(Pair {
        alice: start("a.test", &alice, &urls, &directory).await,
        bob: start("b.test", &bob, &urls, &directory).await,
        _nodes: (a, b),
    })
}

/// Waits until `client` lists a DM with `id`.
async fn expect_dm(client: &ChatClient<MemoryStore>, id: &str) {
    let found = tokio::time::timeout(WAIT, async {
        loop {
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
    // Bob learns about it through his inbox and lists it, hosted on a.test.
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
