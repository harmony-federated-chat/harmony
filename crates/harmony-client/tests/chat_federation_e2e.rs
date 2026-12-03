// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Two servers, two actors, one community on the second server: the actor of the first server
//! joins with an invite, gets an FSAT by key trial, holds a gateway connection to each host,
//! and both read each other's messages. Needs `HARMONY_TEST_DATABASE_URL`.

#![allow(clippy::items_after_statements, clippy::too_many_lines)]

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

#[tokio::test(flavor = "multi_thread")]
async fn an_actor_of_another_server_joins_and_chats() {
    let mesh = Arc::new(Mesh::default());
    let Some(a) = Node::new("a.test", &mesh, &[]).await else {
        return;
    };
    let Some(b) = Node::new("b.test", &mesh, &[]).await else {
        return;
    };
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
    async fn start(
        domain: &str,
        actor: &Actor,
        urls: &HashMap<String, String>,
        dir: &Directory,
    ) -> (ChatClient<MemoryStore>, ChatEvents) {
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
    let (alice_c, mut alice_ev) = start("a.test", &alice, &urls, &directory).await;
    let (bob_c, mut bob_ev) = start("b.test", &bob, &urls, &directory).await;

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
