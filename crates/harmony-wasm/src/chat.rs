// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The JavaScript API of the chat client: end-to-end encrypted messages in communities and
//! DMs, decrypted events, and device approval.
//!
//! ```js
//! const store = await WebKeyStore.open();
//! const session = await store.load("default");
//! const chat = await ChatClient.start(store, session, (event) => console.log(event));
//! const community = await chat.createCommunity("Friends");
//! await chat.sendText(community.channels[0].id, "hello");
//! const page = await chat.listMessages(community.channels[0].id);
//! ```
//!
//! A sensitive action (core §6.6, e.g. `approveDevice` after comparing codes) the server wants
//! confirmed rejects with an `Error` named `StepUpRequired` that carries the challenge's
//! `nonce`. The app confirms with a [`crate::web::StepUp`] and calls again with its proof:
//!
//! ```js
//! try {
//!   await chat.approveDevice(sessionId);
//! } catch (e) {
//!   if (e.name !== "StepUpRequired") throw e;
//!   const stepUp = await StepUp.start(session, e.nonce, `${origin}/auth/callback`);
//!   // open stepUp.authorizeUrl in a popup; its callback page hands back its URL
//!   await chat.approveDevice(sessionId, stepUp.finish(callbackUrl));
//! }
//! ```

use std::sync::Arc;

use harmony_client::certs::HttpCertResolver;
use harmony_client::chat::{
    ChatClient as Client, ChatClientConfig, ChatError, MessageQuery, NewInvite, StaticTokenSource,
};
use harmony_client::login::{Hsat, SessionsClient, StepUpPrompt};
use serde::Serialize;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::future_to_promise;

use crate::chat_json::{approval_name, chat_event_json, message_json};
use crate::localstore::{EngineStore, Flusher, engine_record};
use crate::web::{Session, WebKeyStore, js_error, to_js};

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &str = r#"
/** A message. `state` says whether it could be decrypted: `ready` has `body`; `pending`
 * (`epoch`, `key` or `verify`) can still become readable, after a `keysUpdated` event;
 * `rejected` must not be shown. */
export interface ChatMessage {
  id: string;
  channel_id: string;
  author: string;
  session_id: string;
  created_at: number;
  edited: boolean;
  thread_id: string | null;
  state: "ready" | "pending" | "rejected";
  body?: {
    text: string;
    format: string;
    reply_to: string | null;
    silent: boolean;
    verification: "currentVerified" | "historicallyVerified" | "revokedAfter";
    attachments: unknown[];
  };
  pending?: "epoch" | "key" | "verify";
  reason?: string;
}

/** A page of messages, oldest first. */
export interface MessagePage {
  items: ChatMessage[];
  has_more_before: boolean;
  has_more_after: boolean;
}

/** Which messages to list: at most one of `before`, `after`, `around` (message IDs). */
export interface MessageQuery {
  before?: string;
  after?: string;
  around?: string;
  /** 1 to 100, default 50. */
  limit?: number;
  thread_id?: string;
}

/** A sign-in of the own account (harmony-chat §4.2.7). Its labels come from the server and
 * approve nothing. */
export interface SignIn {
  session_id: string;
  client_hint: string | null;
  sign_in_method: string;
  approver_session: string | null;
  signed_in_at: number;
  approved: boolean;
}

/** A message request (harmony-chat §3.3.1): a DM from someone new, joined only once accepted.
 * `message` is the sealed first message, unverified text. */
export interface DmRequest {
  id: string;
  from: string;
  host: string;
  channel_id: string;
  channel_type: "dm" | "group_dm";
  created_at: number;
  ignored: boolean;
  display_name: string | null;
  avatar: string | null;
  message: { text: string; sent_at: number; signature_checked: boolean } | null;
}

/** Communities, channels, invites and members are the objects of the harmony-chat API
 * (docs/spec/harmony-chat.md), passed through as the server sends them. */
export type Community = Record<string, unknown> & { id: string; name: string };
export type Channel = Record<string, unknown> & { id: string; type: string };
export type CommunityView = Record<string, unknown> & {
  community: Community;
  channels: Channel[];
};
export type Invite = Record<string, unknown> & { code: string };

/** What the callback of `ChatClient.start` receives. */
export type ChatEvent =
  | { type: "connected"; resumed: boolean }
  | { type: "disconnected"; reason: string }
  | { type: "closed"; reason: string }
  | { type: "messageCreated" | "messageDecrypted"; message: ChatMessage }
  | { type: "messageUpdated"; channel_id: string; message_id: string; body: ChatMessage["body"] | null }
  | { type: "messageDeleted"; channel_id: string; id: string }
  | { type: "communityCreated"; community: CommunityView }
  | { type: "communityUpdated"; community: Community }
  | { type: "communityRemoved"; community_id: string; reason: string }
  | { type: "channelCreated" | "channelUpdated" | "dmCreated" | "dmUpdated"; channel: Channel }
  | { type: "channelDeleted"; id: string; community_id: string }
  | { type: "dmRemoved"; id: string; reason: string }
  | { type: "memberJoined"; member: Record<string, unknown> }
  | { type: "memberRemoved"; community_id: string; fid: string }
  | { type: "keysUpdated" }
  | { type: "approvalNeeded" }
  | { type: "deviceApproved"; session_id: string }
  | { type: "newSignIn"; sign_in: SignIn }
  | { type: "dmRequest"; request: DmRequest }
  | { type: "verificationCode"; session_id: string; code: string }
  | { type: "other"; name: string };
"#;

fn json<T: Serialize>(value: &T) -> Result<JsValue, JsValue> {
    serde_json::to_value(value)
        .map(|v| to_js(&v))
        .map_err(js_error)
}

/// The chat client of one device. It keeps its encryption state in the store it was started
/// with, encrypted with the device's local storage key.
#[wasm_bindgen]
pub struct ChatClient {
    client: Client<EngineStore>,
    flusher: Flusher,
    server_url: String,
    hsat: String,
}

#[wasm_bindgen]
impl ChatClient {
    /// Starts the chat client of `session`: loads its encryption state from `store` (or creates
    /// it), connects the gateway and calls `onEvent` with every event. A device that is not
    /// approved yet asks for approval by itself.
    #[wasm_bindgen(unchecked_return_type = "Promise<ChatClient>")]
    pub fn start(
        store: &WebKeyStore,
        session: &Session,
        #[wasm_bindgen(js_name = onEvent, unchecked_param_type = "(event: ChatEvent) => void")]
        on_event: js_sys::Function,
    ) -> js_sys::Promise {
        let (store, stored) = (store.inner(), session.stored().clone());
        future_to_promise(async move {
            let key = stored.signing_key().map_err(js_error)?;
            let cert = stored.cert().map_err(js_error)?;
            let fid = cert
                .fid()
                .ok_or_else(|| js_error("the certificate names no FID"))?;
            let (engine, writer) =
                EngineStore::open(store, engine_record(&stored.fid, &stored.session_id))
                    .await
                    .map_err(js_error)?;
            wasm_bindgen_futures::spawn_local(writer);
            let flusher = engine.flusher();
            let resolver = HttpCertResolver::new(reqwest::Client::new())
                .with_server(&fid.host(), &stored.server_url);
            let tokens = Arc::new(StaticTokenSource::new(stored.hsat.clone(), key, cert));
            let config = ChatClientConfig::new(&stored.server_url).map_err(js_error)?;
            let updated = resolver.updated();
            let (client, mut events) = Client::start(config, tokens, engine, Arc::new(resolver))
                .await
                .map_err(js_error)?;
            // A certificate that arrived may make readable the messages that waited for it.
            client.retry_pending_when(updated);
            wasm_bindgen_futures::spawn_local(async move {
                while let Some(event) = events.next_event().await {
                    // An exception in the callback is the application's; the next event still
                    // comes.
                    let _ = on_event.call1(&JsValue::NULL, &to_js(&chat_event_json(&event)));
                }
            });
            Ok(Self {
                client,
                flusher,
                server_url: stored.server_url,
                hsat: stored.hsat,
            }
            .into())
        })
    }

    /// The account's FID.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn fid(&self) -> String {
        self.client.device().fid
    }

    /// This device's session ID.
    #[wasm_bindgen(getter, js_name = sessionId)]
    #[must_use]
    pub fn session_id(&self) -> String {
        self.client.device().session_id
    }

    /// Waits until the encryption state is written to the store.
    #[wasm_bindgen(unchecked_return_type = "Promise<void>")]
    pub fn flush(&self) -> js_sys::Promise {
        let flusher = self.flusher.clone();
        future_to_promise(async move {
            flusher.flush().await.map_err(js_error)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Disconnects. The client cannot be used afterwards; a last `closed` event follows.
    pub fn close(&self) {
        self.client.close();
    }

    /// On an approved device: the secret of a new-device link, for the link's fragment
    /// (`#harmony-pair=…`). The device given the link proves it with `requestApproval` and is
    /// approved without a prompt, within 20 minutes, once.
    #[wasm_bindgen(js_name = newDeviceLinkSecret)]
    #[must_use]
    pub fn new_device_link_secret(&self) -> String {
        self.client.new_device_link_secret()
    }

    /// Refuses the waiting device `sessionId`: signs that session out.
    #[wasm_bindgen(js_name = refuseDevice, unchecked_return_type = "Promise<void>")]
    pub fn refuse_device(
        &self,
        #[wasm_bindgen(js_name = sessionId)] session_id: String,
    ) -> js_sys::Promise {
        let (server_url, hsat) = (self.server_url.clone(), self.hsat.clone());
        future_to_promise(async move {
            let sessions =
                SessionsClient::new(reqwest::Client::new(), &server_url, Hsat::new(hsat))
                    .map_err(js_error)?;
            let record = sessions
                .list()
                .await
                .map_err(js_error)?
                .into_iter()
                .find(|s| s.session_id.as_deref() == Some(session_id.as_str()) && !s.current)
                .ok_or_else(|| js_error("there is no such session"))?;
            sessions.revoke(&record.id).await.map_err(js_error)?;
            Ok(JsValue::UNDEFINED)
        })
    }
}

/// The JavaScript method `$js` of [`ChatClient`] for the chat client's method of the same
/// meaning: its arguments are strings or JSON objects ([`arg`]), and `$body` turns the
/// client's answer into a value with [`json`] (anything `Serialize`) or the converters of
/// [`crate::chat_json`]. Every method returns a promise. One line per method keeps the whole
/// chat client (the desktop `Backend`) in reach without a hand-written wrapper each.
macro_rules! chat_methods {
    ($(
        $(#[$doc:meta])*
        $js:literal fn $name:ident($($arg:ident: $ty:ty),*) -> $ts:literal = |$c:ident| $body:expr;
    )*) => {
        #[wasm_bindgen]
        impl ChatClient {
            $(
                $(#[$doc])*
                #[wasm_bindgen(js_name = $js, unchecked_return_type = $ts)]
                pub fn $name(&self, $($arg: $ty),*) -> js_sys::Promise {
                    let $c = self.client.clone();
                    future_to_promise(async move { $body })
                }
            )*
        }
    };
}

/// A chat error as a JavaScript `Error`. A sensitive action the user must confirm is named
/// `StepUpRequired` and has the challenge's `nonce`, for `StepUp.start`.
#[allow(clippy::needless_pass_by_value)] // for `map_err`
fn chat_error(err: ChatError) -> JsValue {
    let js = js_error(&err);
    if let ChatError::StepUpRequired { nonce } = &err {
        let _ = js_sys::Reflect::set(&js, &"name".into(), &"StepUpRequired".into());
        let _ = js_sys::Reflect::set(&js, &"nonce".into(), &nonce.into());
    }
    js
}

/// A JSON object argument (`MessageQuery`, `NewInvite`, ...) as its Rust type; `undefined` and
/// `null` are the type's default.
fn arg<T: serde::de::DeserializeOwned + Default>(value: &JsValue) -> Result<T, JsValue> {
    if value.is_undefined() || value.is_null() {
        return Ok(T::default());
    }
    let text = js_sys::JSON::stringify(value).map_err(|_| js_error("an argument is not JSON"))?;
    serde_json::from_str(&String::from(text)).map_err(js_error)
}

/// A page of messages as `MessagePage`.
fn page_json(page: &harmony_client::chat::MessagePage) -> JsValue {
    let items: Vec<_> = page.items.iter().map(message_json).collect();
    to_js(&serde_json::json!({
        "items": items,
        "has_more_before": page.has_more_before,
        "has_more_after": page.has_more_after,
    }))
}

chat_methods! {
    /// The communities the account is a member of.
    "listCommunities" fn list_communities() -> "Promise<Community[]>" =
        |c| json(&c.list_communities().await.map_err(chat_error)?);

    /// A community with its channels.
    "getCommunity" fn get_community(id: String) -> "Promise<CommunityView>" =
        |c| json(&c.get_community(&id).await.map_err(chat_error)?);

    /// Creates a community on the home server, with its default channels.
    "createCommunity" fn create_community(name: String) -> "Promise<CommunityView>" =
        |c| json(&c.create_community(&name).await.map_err(chat_error)?);

    /// Creates an invite to the community `community` (`NewInvite` fields, all optional).
    "createInvite" fn create_invite(community: String, invite: JsValue) -> "Promise<Invite>" =
        |c| json(&c.create_invite(&community, &arg::<NewInvite>(&invite)?).await.map_err(chat_error)?);

    /// Joins a community of the home server with an invite code.
    "acceptInvite" fn accept_invite(code: String) -> "Promise<Record<string, unknown>>" =
        |c| json(&c.accept_invite(&code).await.map_err(chat_error)?);

    /// The account's DMs.
    "listDms" fn list_dms() -> "Promise<Channel[]>" =
        |c| json(&c.list_dms(None).await.map_err(chat_error)?);

    /// Creates a DM with `recipients` (FIDs).
    "createDm" fn create_dm(recipients: Vec<String>) -> "Promise<Channel>" = |c| {
        let recipients: Vec<&str> = recipients.iter().map(String::as_str).collect();
        json(&c.create_dm(&recipients, None).await.map_err(chat_error)?)
    };

    /// The message requests in the inbox (DMs from someone new).
    "listDmRequests" fn list_dm_requests() -> "Promise<DmRequest[]>" =
        |c| json(&c.list_dm_requests().await.map_err(chat_error)?);

    /// Accepts the message request `request`: this account's devices join the DM.
    "acceptDmRequest" fn accept_dm_request(request: String) -> "Promise<Channel>" =
        |c| json(&c.accept_dm_request(&request).await.map_err(chat_error)?);

    /// Sends a text message (Markdown), encrypted, to the channel or DM `channel`.
    "sendText" fn send_text(channel: String, text: String) -> "Promise<ChatMessage>" =
        |c| Ok(to_js(&message_json(&c.send_text(&channel, &text).await.map_err(chat_error)?)));

    /// Lists messages of the channel or DM `channel` (`query`: a `MessageQuery`), decrypted
    /// where possible.
    "listMessages" fn list_messages(channel: String, query: JsValue) -> "Promise<MessagePage>" = |c| {
        let query: MessageQuery = arg(&query)?;
        Ok(page_json(&c.list_messages(&channel, &query).await.map_err(chat_error)?))
    };

    /// Where this device stands with device approval: `approved`, `waiting` (for another
    /// device) or `noRoot` (no approved device is left).
    "approvalStatus" fn approval_status() -> "Promise<\"approved\" | \"waiting\" | \"noRoot\">" =
        |c| Ok(approval_name(c.approval_status().await.map_err(chat_error)?).into());

    /// The other devices of the account that wait for approval, newest first.
    "devicesWaiting" fn devices_waiting() -> "Promise<SignIn[]>" =
        |c| json(&c.devices_waiting().await.map_err(chat_error)?);

    /// On an approved device: starts comparing codes with the waiting device `session` and
    /// returns the six digits once it answered. The waiting device shows the same code (a
    /// `verificationCode` event); the user approves only if they match.
    "startVerification" fn start_verification(session: String) -> "Promise<string>" =
        |c| Ok(c.start_verification(&session).await.map_err(chat_error)?.into());

    /// On a waiting device: offers itself for approval again, with the secret of the
    /// new-device link it was given, if any.
    "requestApproval" fn request_approval(secret: Option<String>) -> "Promise<void>" = |c| {
        c.request_approval(secret.as_deref()).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// On an approved device: approves the waiting device `session` after the user saw the
    /// codes of `startVerification` match. A sensitive action: without `proof` (from
    /// `StepUp.finish`) it may reject with `StepUpRequired`.
    "approveDevice" fn approve_device(session: String, proof: Option<String>) -> "Promise<void>" = |c| {
        c.approve_device(&session, &StepUpPrompt::with_proof(proof)).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };

    /// With no approved device and no recovery code left: makes this device the account's new
    /// root; other devices are no longer approved. A sensitive action, as `approveDevice`.
    "startFresh" fn start_fresh(proof: Option<String>) -> "Promise<void>" = |c| {
        c.start_fresh(&StepUpPrompt::with_proof(proof)).await.map_err(chat_error)?;
        Ok(JsValue::UNDEFINED)
    };
}
