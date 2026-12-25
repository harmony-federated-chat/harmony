// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Automated actors (core §6.9) and the device authorization flow (§6.10) through the SDK
//! against the real server router and database (`HARMONY_TEST_DATABASE_URL`; the tests skip
//! without it).
//!
//! - A bot logs in with its API key, enrols its session key, joins a community by invite and
//!   exchanges decrypted messages with a person, through `ChatClient` and the real gateway.
//! - A new device shows a code, a signed-in device approves it (with a sensitive-action step-up
//!   at a fake identity provider) and the new device receives a working session.

#![allow(clippy::too_many_lines, clippy::items_after_statements)]

#[path = "../../harmony-server/tests/fed_support/mod.rs"]
mod fed_support;
#[path = "../../harmony-server/tests/fixtures/idp_keys.rs"]
mod idp_keys;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use axum::{
    Json, Router,
    extract::{Query, State},
    response::Redirect,
    routing::{get, post},
};
use fed_support::{Actor, Mesh, Node};
use harmony_client::chat::{
    BotCommand, BotCommands, ChatClient, ChatClientConfig, ChatEvents, CommandOption, CommandUse,
    Event, MessageContent, NewInvite, OptionKind, StaticTokenSource, WebhookPost, post_webhook,
};
use harmony_client::login::{
    DeviceApprover, DeviceLogin, DevicePoll, Hsat, SessionsClient, StepUpPrompt, bot_login, enroll,
};
use harmony_core::fid::Fid;
use harmony_core::session_id::SessionId;
use harmony_e2ee::{CertResolver, Lookup, MemoryStore, SessionCerts};
use harmony_server::auth::{IdpSettings, hash_secret};
use harmony_server::idp::pocket_id::OidcEndpoints;
use harmony_server::repo::{BotRepo, NewKey, ServiceRepo};
use serde_json::{Value, json};

const WAIT: Duration = Duration::from_secs(30);

/// Certificates the test registered; approval statements (§4.2.7) come from the server.
#[derive(Default, Clone)]
struct Directory(
    Arc<RwLock<HashMap<(String, String), SessionCerts>>>,
    Arc<std::sync::OnceLock<harmony_client::certs::HttpCertResolver>>,
);

impl Directory {
    /// Fetches approvals from the chat server of `domain` at `url`.
    fn serve_approvals(&self, domain: &str, url: &str) {
        let _ = self.1.set(
            harmony_client::certs::HttpCertResolver::new(reqwest::Client::new())
                .with_server(domain, url),
        );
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
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    url
}

async fn register_chat(fid: &str, url: &str, node: &Node) {
    ServiceRepo::new(node.pool.clone())
        .add(fid, "harmony-chat", url, true)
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

fn unique() -> String {
    format!("{:x}", rand::random::<u32>())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bot_joins_a_community_and_exchanges_decrypted_messages_with_a_person() {
    harmony_server::tls::install_crypto_provider();
    let mesh = Arc::new(Mesh::default());
    let Some(node) = Node::new("a.test", &mesh, &[]).await else {
        return;
    };
    let url = serve(&node).await;
    let urls = HashMap::from([("a.test".to_owned(), url.clone())]);
    let http = harmony_client::tls::http_client().unwrap();

    // The person, with a session and certificate.
    let alice: Actor = node.actor(&format!("alice{}", unique())).await;
    register_chat(&alice.fid.to_string(), &url, &node).await;

    // The owner made a bot (the owner routes are tested in harmony-server, with the step-up).
    let username = format!("robot{}", unique());
    let secret = harmony_core::device_auth::generate_bot_key(&mut rand::rngs::OsRng);
    BotRepo::new(node.pool.clone())
        .create(
            uuid::Uuid::new_v4(),
            &alice.fid.to_string(),
            &username,
            "Robot",
            &NewKey {
                id: uuid::Uuid::new_v4(),
                name: "default",
                hash: &hash_secret(&secret),
                hint: "test",
            },
        )
        .await
        .unwrap();

    // The bot: key -> session -> ID-Cert, no identity provider anywhere.
    let outcome = bot_login(&http, &url, &secret, Some("test bot"))
        .await
        .unwrap();
    let bot_fid = format!("{username}@a.test");
    assert_eq!(outcome.session.fid.as_deref(), Some(bot_fid.as_str()));
    let enrolled = enroll(&http, &url, &outcome.hsat, &bot_fid).await.unwrap();
    register_chat(&bot_fid, &url, &node).await;
    assert!(bot_login(&http, &url, "bsat_wrong", None).await.is_err());

    let directory = Directory::default();
    directory.serve_approvals("a.test", &url);
    directory.0.write().unwrap().insert(
        (alice.fid.to_string(), alice.session_id.to_string()),
        SessionCerts {
            home_server: node.identity.cert(),
            certs: vec![alice.cert.clone()],
            revoked_at: None,
        },
    );
    directory.0.write().unwrap().insert(
        (bot_fid.clone(), enrolled.session_id.to_string()),
        SessionCerts {
            home_server: node.identity.cert(),
            certs: vec![enrolled.cert.clone()],
            revoked_at: None,
        },
    );
    let start = |source: StaticTokenSource| {
        let (urls, directory) = (urls.clone(), directory.clone());
        async move {
            let mut config = ChatClientConfig::new(&urls["a.test"]).unwrap();
            config.host = "a.test".to_owned();
            config.server_urls = urls;
            ChatClient::start(
                config,
                Arc::new(source),
                MemoryStore::new(),
                Arc::new(directory),
            )
            .await
            .unwrap()
        }
    };
    let (alice_c, mut alice_ev) = start(StaticTokenSource::new(
        alice.hsat.clone(),
        alice.key.clone(),
        alice.cert.clone(),
    ))
    .await;
    let (bot_c, mut bot_ev) = start(StaticTokenSource::new(
        outcome.hsat.expose().to_owned(),
        enrolled.key.clone(),
        enrolled.cert.clone(),
    ))
    .await;

    // Alice's community; the bot joins by invite, like any member.
    let view = alice_c.create_community("Bot room").await.unwrap();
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
    bot_c
        .accept_invite_on("a.test", &invite.code)
        .await
        .unwrap();

    alice_c.send_text(&general, "hello bot").await.unwrap();
    expect_text(&mut bot_ev, "hello bot").await;
    bot_c.send_text(&general, "hello person").await.unwrap();
    expect_text(&mut alice_ev, "hello person").await;
    alice_c.close();
    bot_c.close();
}

// ---------------------------------------------------------------- integrations

/// Alice (owner) and a bot in one community on `a.test`.
struct Room {
    alice: harmony_client::chat::ChatClient<MemoryStore>,
    alice_ev: ChatEvents,
    bot: harmony_client::chat::ChatClient<MemoryStore>,
    bot_ev: ChatEvents,
    alice_fid: String,
    bot_fid: String,
    community: String,
    general: String,
    url: String,
}

async fn room(node: &Node, url: &str) -> Room {
    let urls = HashMap::from([("a.test".to_owned(), url.to_owned())]);
    let http = harmony_client::tls::http_client().unwrap();
    let alice: Actor = node.actor(&format!("alice{}", unique())).await;
    register_chat(&alice.fid.to_string(), url, node).await;
    let username = format!("robot{}", unique());
    let secret = harmony_core::device_auth::generate_bot_key(&mut rand::rngs::OsRng);
    BotRepo::new(node.pool.clone())
        .create(
            uuid::Uuid::new_v4(),
            &alice.fid.to_string(),
            &username,
            "Robot",
            &NewKey {
                id: uuid::Uuid::new_v4(),
                name: "default",
                hash: &hash_secret(&secret),
                hint: "test",
            },
        )
        .await
        .unwrap();
    let outcome = bot_login(&http, url, &secret, Some("test bot"))
        .await
        .unwrap();
    let bot_fid = format!("{username}@a.test");
    let enrolled = enroll(&http, url, &outcome.hsat, &bot_fid).await.unwrap();
    register_chat(&bot_fid, url, node).await;
    let directory = Directory::default();
    directory.serve_approvals("a.test", url);
    for (fid, session, cert) in [
        (
            alice.fid.to_string(),
            alice.session_id.to_string(),
            alice.cert.clone(),
        ),
        (
            bot_fid.clone(),
            enrolled.session_id.to_string(),
            enrolled.cert.clone(),
        ),
    ] {
        directory.0.write().unwrap().insert(
            (fid, session),
            SessionCerts {
                home_server: node.identity.cert(),
                certs: vec![cert],
                revoked_at: None,
            },
        );
    }
    let start = |source: StaticTokenSource| {
        let (urls, directory) = (urls.clone(), directory.clone());
        async move {
            let mut config = ChatClientConfig::new(&urls["a.test"]).unwrap();
            "a.test".clone_into(&mut config.host);
            config.server_urls = urls;
            ChatClient::start(
                config,
                Arc::new(source),
                MemoryStore::new(),
                Arc::new(directory),
            )
            .await
            .unwrap()
        }
    };
    let (alice_c, alice_ev) = start(StaticTokenSource::new(
        alice.hsat.clone(),
        alice.key.clone(),
        alice.cert.clone(),
    ))
    .await;
    let (bot_c, bot_ev) = start(StaticTokenSource::new(
        outcome.hsat.expose().to_owned(),
        enrolled.key.clone(),
        enrolled.cert.clone(),
    ))
    .await;
    let view = alice_c.create_community("Integrations").await.unwrap();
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
    bot_c
        .accept_invite_on("a.test", &invite.code)
        .await
        .unwrap();
    Room {
        alice: alice_c,
        alice_ev,
        bot: bot_c,
        bot_ev,
        alice_fid: alice.fid.to_string(),
        bot_fid,
        community: view.community.id.clone(),
        general,
        url: url.to_owned(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_webhook_posts_a_labelled_plaintext_message_to_members() {
    harmony_server::tls::install_crypto_provider();
    let mesh = Arc::new(Mesh::default());
    let Some(node) = Node::new("a.test", &mesh, &[]).await else {
        return;
    };
    let url = serve(&node).await;
    let mut r = room(&node, &url).await;

    let created = r
        .alice
        .create_webhook(&r.community, &r.general, "CI", None)
        .await
        .unwrap();
    assert!(created.url.contains(&created.token));
    let listed = r.alice.list_webhooks(&r.community).await.unwrap();
    assert_eq!(listed, vec![created.webhook.clone()]);

    // The poster is a plain HTTP client; members get a labelled plaintext message.
    let http = reqwest::Client::new();
    let post = WebhookPost {
        content: "Build **passed**".into(),
        username: Some("Deploy".into()),
        ..WebhookPost::default()
    };
    // The test server answers on its own address, not the public URL the config names.
    let exec = format!(
        "{}/.p2/harmony-chat/v0/webhooks/{}/{}",
        r.url, created.webhook.id, created.token
    );
    post_webhook(&http, &exec, &post).await.unwrap();
    for ev in [&mut r.alice_ev, &mut r.bot_ev] {
        let m = tokio::time::timeout(WAIT, async {
            while let Some(e) = ev.next_event().await {
                if let Event::MessageCreated(m) = e
                    && let MessageContent::Ready(b) = &m.content
                    && b.webhook.is_some()
                {
                    return Some(m);
                }
            }
            None
        })
        .await
        .unwrap()
        .expect("a webhook message");
        let MessageContent::Ready(body) = &m.content else {
            unreachable!()
        };
        assert_eq!(body.text, "Build **passed**");
        let source = body.webhook.as_ref().unwrap();
        assert_eq!(source.name, "Deploy");
        assert_eq!(source.id, created.webhook.id);
    }

    // It is in the history too.
    let page = r
        .bot
        .list_messages(&r.general, &harmony_client::chat::MessageQuery::default())
        .await
        .unwrap();
    assert!(
        page.items
            .iter()
            .any(|m| m.text() == Some("Build **passed**"))
    );

    // Deleting stops the token at once.
    r.alice
        .delete_webhook(&r.community, &created.webhook.id)
        .await
        .unwrap();
    let err = post_webhook(&http, &exec, &post).await.unwrap_err();
    assert!(matches!(
        err.code(),
        Some(harmony_client::chat::ChatErrorCode::NotFound)
    ));
    r.alice.close();
    r.bot.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bot_registers_a_command_and_receives_its_invocation_decrypted() {
    harmony_server::tls::install_crypto_provider();
    let mesh = Arc::new(Mesh::default());
    let Some(node) = Node::new("a.test", &mesh, &[]).await else {
        return;
    };
    let url = serve(&node).await;
    let mut r = room(&node, &url).await;

    let roll = BotCommand {
        name: "roll".into(),
        description: "Roll dice".into(),
        options: vec![CommandOption {
            name: "sides".into(),
            description: "Sides".into(),
            kind: OptionKind::Number,
            required: false,
        }],
    };
    // A person cannot register commands.
    assert!(
        r.alice
            .register_commands(&r.community, std::slice::from_ref(&roll))
            .await
            .is_err()
    );
    r.bot
        .register_commands(&r.community, std::slice::from_ref(&roll))
        .await
        .unwrap();
    let listed = r.alice.list_commands(&r.community).await.unwrap();
    assert_eq!(
        listed,
        vec![BotCommands {
            bot: r.bot_fid.clone(),
            commands: vec![roll]
        }]
    );

    // Alice invokes it: an encrypted message the bot decrypts.
    let mut options = serde_json::Map::new();
    options.insert("sides".into(), json!(20));
    r.alice
        .send_command(
            &r.general,
            CommandUse {
                bot: r.bot_fid.clone(),
                name: "roll".into(),
                options,
            },
        )
        .await
        .unwrap();
    let got = tokio::time::timeout(WAIT, async {
        while let Some(e) = r.bot_ev.next_event().await {
            if let Event::MessageCreated(m) | Event::MessageDecrypted(m) = e
                && let MessageContent::Ready(b) = &m.content
                && let Some(c) = &b.command
            {
                return Some((m.author.clone(), b.text.clone(), c.clone()));
            }
        }
        None
    })
    .await
    .unwrap()
    .expect("the command");
    assert_eq!(got.0, r.alice_fid);
    assert_eq!(got.1, "/roll sides:20");
    assert_eq!(
        (got.2.bot.as_str(), got.2.name.as_str()),
        (r.bot_fid.as_str(), "roll")
    );
    assert_eq!(got.2.options["sides"], 20);
    // The bot answers as a normal message.
    r.bot.send_text(&r.general, "You rolled 7").await.unwrap();
    expect_text(&mut r.alice_ev, "You rolled 7").await;
    r.alice.close();
    r.bot.close();
}

// ---------------------------------------------------------------- device flow

/// A fake identity provider: `/authorize` sends the browser straight back to the server's
/// callback, `/token` answers with an ID token for `sub` bound to the nonce it was given.
#[derive(Clone)]
struct Idp {
    base: String,
    sub: String,
    server: Arc<Mutex<String>>,
    nonces: Arc<Mutex<HashMap<String, String>>>,
}

async fn idp_authorize(
    State(idp): State<Idp>,
    Query(q): Query<HashMap<String, String>>,
) -> Redirect {
    let code = format!("code-{}", unique());
    idp.nonces
        .lock()
        .unwrap()
        .insert(code.clone(), q["nonce"].clone());
    let server = idp.server.lock().unwrap().clone();
    Redirect::to(&format!(
        "{server}/.p2/core/v1/auth/oidc/callback?code={code}&state={}",
        q["state"]
    ))
}

async fn idp_token(
    State(idp): State<Idp>,
    axum::Form(form): axum::Form<HashMap<String, String>>,
) -> Json<Value> {
    let nonce = idp
        .nonces
        .lock()
        .unwrap()
        .get(&form["code"])
        .cloned()
        .unwrap();
    let now = harmony_server::auth::unix_now();
    let id_token = idp_keys::sign(&json!({
        "iss": idp.base, "aud": "harmony", "sub": idp.sub, "nonce": nonce,
        "iat": now, "exp": now + 300, "auth_time": now
    }));
    Json(
        json!({ "access_token": "x", "id_token": id_token, "token_type": "Bearer",
        "scope": "openid" }),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_device_shows_a_code_gets_approved_and_receives_a_session() {
    harmony_server::tls::install_crypto_provider();
    let mesh = Arc::new(Mesh::default());
    let Some(node) = Node::new("a.test", &mesh, &[]).await else {
        return;
    };
    let url = serve(&node).await;
    let http = harmony_client::tls::http_client().unwrap();
    let alice_name = format!("alice{}", unique());
    // The signed-in device's session belongs to the identity `sub` = its localpart; the fake
    // identity provider vouches for that person.
    let alice = node.actor(&alice_name).await;

    let idp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idp = Idp {
        base: format!(
            "http://localhost:{}",
            idp_listener.local_addr().unwrap().port()
        ),
        sub: alice_name.clone(),
        server: Arc::new(Mutex::new(url.clone())),
        nonces: Arc::default(),
    };
    let app = Router::new()
        .route("/authorize", get(idp_authorize))
        .route("/token", post(idp_token))
        .route("/jwks", get(|| async { Json(idp_keys::jwks(&["key-a"])) }))
        .with_state(idp.clone());
    tokio::spawn(async move { axum::serve(idp_listener, app).await.unwrap() });
    assert!(node.state.auth.set_idp(IdpSettings {
        endpoints: OidcEndpoints {
            issuer: idp.base.clone(),
            authorization: format!("{}/authorize", idp.base),
            token: format!("{}/token", idp.base),
            userinfo: String::new(),
            jwks: format!("{}/jwks", idp.base),
            end_session: String::new(),
        },
        client_id: "harmony".into(),
        client_secret: "secret".into(),
    }));
    // Node::actor signs in with another identity provider name; bind the session to ours.
    sqlx::query("UPDATE sessions SET oidc_iss = $1 WHERE id = $2")
        .bind(&idp.base)
        .bind(alice.record)
        .execute(&node.pool)
        .await
        .unwrap();

    // The new device asks for a code.
    let mut device = DeviceLogin::start(&http, &url, Some("Living room TV"))
        .await
        .unwrap();
    assert_eq!(device.codes.user_code.len(), 9);
    assert!(
        device
            .codes
            .verification_uri_complete
            .contains(&device.codes.user_code)
    );
    assert!(matches!(device.poll().await.unwrap(), DevicePoll::Pending));

    // The signed-in device sees what it approves and confirms with the step-up.
    let approver = DeviceApprover::new(http.clone(), &url, Hsat::new(alice.hsat.clone())).unwrap();
    let preview = approver.preview(&device.codes.user_code).await.unwrap();
    assert_eq!(preview.client_hint.as_deref(), Some("Living room TV"));
    // Its own client, as a browser is: the app's refuses the plain-text way back to it.
    let browser = reqwest::Client::new();
    let prompt = StepUpPrompt::new(
        move |authorize_url: &str| {
            // The "browser": follows the identity provider's redirects back to the app.
            let (browser, authorize_url) = (browser.clone(), authorize_url.to_owned());
            tokio::spawn(async move {
                let _ = browser.get(authorize_url).send().await;
            });
        },
        Duration::from_secs(30),
    );
    approver
        .approve(&prompt, &device.codes.user_code.to_lowercase())
        .await
        .unwrap();

    // The new device collects its session (after its polling interval) and uses it.
    let outcome = device.complete(Duration::from_secs(60)).await.unwrap();
    assert_eq!(
        outcome.session.fid.as_deref(),
        Some(alice.fid.to_string().as_str())
    );
    assert_eq!(
        outcome.session.client_hint.as_deref(),
        Some("Living room TV")
    );
    let enrolled = enroll(&http, &url, &outcome.hsat, &alice.fid.to_string())
        .await
        .unwrap();
    assert_ne!(enrolled.session_id, alice.session_id);
    let sessions = SessionsClient::new(http.clone(), &url, outcome.hsat.clone())
        .unwrap()
        .list()
        .await
        .unwrap();
    assert_eq!(sessions.len(), 2, "the TV and the approving device");

    // A refused sign-in tells the device so.
    let mut denied = DeviceLogin::start(&http, &url, None).await.unwrap();
    approver.deny(&denied.codes.user_code).await.unwrap();
    let err = denied.poll().await.unwrap_err();
    assert!(
        matches!(err, harmony_client::login::LoginError::Denied(_)),
        "{err:?}"
    );
}
