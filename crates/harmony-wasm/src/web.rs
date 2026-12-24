// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The JavaScript API of sign-in, enrolment and the gateway.
//!
//! ```js
//! const login = Login.start(origin, `${origin}/auth/callback`, "Harmony web");
//! sessionStorage.setItem("login", login.save());
//! location.assign(login.authorizeUrl);
//! // ... back at /auth/callback:
//! const signedIn = await Login.restore(sessionStorage.getItem("login")).finish(location.href);
//! const session = await signedIn.enroll();
//! const store = await WebKeyStore.open();
//! await store.save("default", session);
//! const gateway = Gateway.connect(session, (event) => console.log(event));
//! gateway.subscribe("harmony-chat");
//! ```

use harmony_client::gateway::{
    GatewayClient, GatewayClientConfig, WebSocketConnector, gateway_url,
};
use harmony_client::login::{Hsat, PendingLogin, SessionsClient, StepUpRedirect, enroll};
use harmony_core::auth::SessionRecord;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::future_to_promise;

use crate::events::event_json;
use std::rc::Rc;

use crate::chat::json;
use crate::keystore::{KeyStore, KeyStoreError, StoredSession};
use crate::webstore::{WebStore, open_web_store};

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &str = r#"
/** What the callback of `Gateway.connect` receives. `envelope` is the server's message as sent
 * on the wire (`{n, op, d?, s?}`). */
export type GatewayEvent =
  | { type: "connected"; resumed: boolean }
  | { type: "event"; envelope: { n: string; op: number; d?: unknown; s?: number } }
  | { type: "disconnected"; code: number | null; reason: string }
  | { type: "closed"; code: number | null; reason: string };
"#;

pub(crate) fn js_error(err: impl std::fmt::Display) -> JsValue {
    JsError::new(&err.to_string()).into()
}

pub(crate) fn to_js(value: &serde_json::Value) -> JsValue {
    js_sys::JSON::parse(&value.to_string()).unwrap_or(JsValue::NULL)
}

fn http() -> reqwest::Client {
    reqwest::Client::new()
}

/// A started sign-in: open `authorizeUrl` in the browser, then `finish` with the URL it comes
/// back to.
#[wasm_bindgen]
pub struct Login {
    inner: PendingLogin,
}

#[wasm_bindgen]
impl Login {
    /// Starts a sign-in at the home server `serverUrl` that returns to `redirectUri` (the web
    /// client's `<server>/auth/callback`; the server accepts no other web origin).
    ///
    /// # Errors
    ///
    /// If a URL is unusable or the hint is longer than 128 characters.
    #[allow(clippy::needless_pass_by_value)] // wasm-bindgen has no `Option<&str>` parameters
    pub fn start(
        #[wasm_bindgen(js_name = serverUrl)] server_url: &str,
        #[wasm_bindgen(js_name = redirectUri)] redirect_uri: &str,
        #[wasm_bindgen(js_name = clientHint)] client_hint: Option<String>,
    ) -> Result<Login, JsValue> {
        PendingLogin::new(server_url, redirect_uri, client_hint.as_deref())
            .map(|inner| Self { inner })
            .map_err(js_error)
    }

    /// The URL to send the browser to.
    #[wasm_bindgen(getter, js_name = authorizeUrl)]
    #[must_use]
    pub fn authorize_url(&self) -> String {
        self.inner.authorize_url().to_owned()
    }

    /// The sign-in as text, to keep in `sessionStorage` while the browser is away. It holds the
    /// PKCE verifier.
    #[must_use]
    pub fn save(&self) -> String {
        self.inner.to_saved()
    }

    /// A sign-in kept with `save`.
    ///
    /// # Errors
    ///
    /// If `saved` is not a saved sign-in.
    pub fn restore(saved: &str) -> Result<Login, JsValue> {
        PendingLogin::from_saved(saved)
            .map(|inner| Self { inner })
            .map_err(js_error)
    }

    /// Finishes the sign-in from the URL the browser was sent back to (the redirect URI with
    /// `code` and `state`) and redeems the code for an HSAT.
    #[wasm_bindgen(unchecked_return_type = "Promise<SignedIn>")]
    pub fn finish(
        &self,
        #[wasm_bindgen(js_name = callbackUrl)] callback_url: String,
    ) -> js_sys::Promise {
        let login = self.inner.clone();
        future_to_promise(async move {
            let code = login.parse_callback_url(&callback_url).map_err(js_error)?;
            let outcome = login.exchange(&http(), &code).await.map_err(js_error)?;
            let server_url = login.server_url().to_owned();
            Ok(SignedIn {
                server_url,
                hsat: outcome.hsat,
                record: outcome.session,
            }
            .into())
        })
    }
}

/// A started confirmation of a sensitive action (core §6.6), after a call rejected with
/// `StepUpRequired`: open `authorizeUrl` (a popup keeps the page and its chat client), then
/// `finish` with the URL it comes back to for the proof to call again with.
#[wasm_bindgen]
pub struct StepUp {
    inner: StepUpRedirect,
}

#[wasm_bindgen]
impl StepUp {
    /// Starts the confirmation of the challenge `nonce` for `session`, returning to
    /// `redirectUri` (the web client's `<server>/auth/callback`, as for `Login`).
    #[wasm_bindgen(unchecked_return_type = "Promise<StepUp>")]
    pub fn start(
        session: &Session,
        nonce: String,
        #[wasm_bindgen(js_name = redirectUri)] redirect_uri: String,
    ) -> js_sys::Promise {
        let stored = session.stored().clone();
        future_to_promise(async move {
            let hsat = Hsat::new(stored.hsat.clone());
            StepUpRedirect::start(&http(), &stored.server_url, &hsat, &nonce, &redirect_uri)
                .await
                .map(|inner| Self { inner }.into())
                .map_err(js_error)
        })
    }

    /// The URL to send the browser to.
    #[wasm_bindgen(getter, js_name = authorizeUrl)]
    #[must_use]
    pub fn authorize_url(&self) -> String {
        self.inner.authorize_url().to_owned()
    }

    /// The confirmation as text, to keep in `sessionStorage` if the page may be left.
    #[must_use]
    pub fn save(&self) -> String {
        self.inner.to_saved()
    }

    /// A confirmation kept with `save`.
    ///
    /// # Errors
    ///
    /// If `saved` is not a saved confirmation.
    pub fn restore(saved: &str) -> Result<StepUp, JsValue> {
        StepUpRedirect::from_saved(saved)
            .map(|inner| Self { inner })
            .map_err(js_error)
    }

    /// Whether the callback `query` (without `?`) belongs to this confirmation, so the
    /// callback page can tell it from a sign-in.
    #[wasm_bindgen(js_name = matchesState)]
    #[must_use]
    pub fn matches_state(&self, query: &str) -> bool {
        self.inner.matches_state(query)
    }

    /// The proof from the URL the browser came back to, for the `proof` argument of the
    /// sensitive call.
    ///
    /// # Errors
    ///
    /// If the URL is not this confirmation's callback, or the user cancelled.
    pub fn finish(
        &self,
        #[wasm_bindgen(js_name = callbackUrl)] callback_url: &str,
    ) -> Result<String, JsValue> {
        self.inner
            .parse_callback_url(callback_url)
            .map_err(js_error)
    }
}

/// A finished sign-in: an HSAT for a session that has no key or ID-Cert yet.
#[wasm_bindgen]
pub struct SignedIn {
    server_url: String,
    hsat: Hsat,
    record: SessionRecord,
}

impl SignedIn {
    pub(crate) fn new(server_url: String, outcome: harmony_client::login::LoginOutcome) -> Self {
        Self {
            server_url,
            hsat: outcome.hsat,
            record: outcome.session,
        }
    }
}

#[wasm_bindgen]
impl SignedIn {
    /// The home server's URL.
    #[wasm_bindgen(getter, js_name = serverUrl)]
    #[must_use]
    pub fn server_url(&self) -> String {
        self.server_url.clone()
    }

    /// The home server access token. Secret.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn hsat(&self) -> String {
        self.hsat.expose().to_owned()
    }

    /// The account's FID, if the server named it.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn fid(&self) -> Option<String> {
        self.record.fid.clone()
    }

    /// The session record the server returned with the token (core §6.4.1).
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn record(&self) -> JsValue {
        serde_json::to_value(&self.record).map_or(JsValue::NULL, |v| to_js(&v))
    }

    /// Makes the session's identity key and has the server issue its first ID-Cert.
    #[wasm_bindgen(unchecked_return_type = "Promise<Session>")]
    pub fn enroll(&self) -> js_sys::Promise {
        let (server_url, hsat, fid) = (
            self.server_url.clone(),
            self.hsat.clone(),
            self.record.fid.clone(),
        );
        future_to_promise(async move {
            let fid = fid.ok_or_else(|| js_error("the server did not name the account"))?;
            let enrollment = enroll(&http(), &server_url, &hsat, &fid)
                .await
                .map_err(js_error)?;
            let stored = StoredSession::from_enrollment(&server_url, hsat.expose(), &enrollment)
                .map_err(js_error)?;
            Ok(Session { stored }.into())
        })
    }
}

/// An enrolled session: HSAT, identity key and ID-Cert. Keep it in a `WebKeyStore`.
#[wasm_bindgen]
pub struct Session {
    stored: StoredSession,
}

impl Session {
    pub(crate) const fn stored(&self) -> &StoredSession {
        &self.stored
    }
}

#[wasm_bindgen]
impl Session {
    /// Ends this session on the server: for one that is not going to be used.
    #[wasm_bindgen(unchecked_return_type = "Promise<void>")]
    pub fn end(&self) -> js_sys::Promise {
        let (server_url, hsat) = (self.stored.server_url.clone(), self.stored.hsat.clone());
        future_to_promise(async move {
            SessionsClient::new(http(), &server_url, Hsat::new(hsat))
                .map_err(js_error)?
                .logout()
                .await
                .map_err(js_error)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// The home server's URL.
    #[wasm_bindgen(getter, js_name = serverUrl)]
    #[must_use]
    pub fn server_url(&self) -> String {
        self.stored.server_url.clone()
    }

    /// The account's FID.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn fid(&self) -> String {
        self.stored.fid.clone()
    }

    /// The home server access token. Secret.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn hsat(&self) -> String {
        self.stored.hsat.clone()
    }

    /// The session ID of the ID-Cert.
    #[wasm_bindgen(getter, js_name = sessionId)]
    #[must_use]
    pub fn session_id(&self) -> String {
        self.stored.session_id.clone()
    }

    /// The ID-Cert as PEM.
    #[wasm_bindgen(getter, js_name = certPem)]
    #[must_use]
    pub fn cert_pem(&self) -> String {
        self.stored.cert_pem.clone()
    }
}

/// Keeps sessions, and the chat client's encryption state, in an `IndexedDB` database,
/// encrypted with the device's local storage key: a non-extractable AES-GCM key made when the
/// database is first opened and kept in it (harmony-chat §4.6.2).
#[wasm_bindgen]
pub struct WebKeyStore {
    inner: Rc<WebStore>,
}

impl WebKeyStore {
    pub(crate) fn inner(&self) -> Rc<WebStore> {
        Rc::clone(&self.inner)
    }
}

#[wasm_bindgen]
impl WebKeyStore {
    /// Opens the store in the `IndexedDB` database `database` (default `"harmony"`), creating
    /// it and its key the first time.
    #[wasm_bindgen(unchecked_return_type = "Promise<WebKeyStore>")]
    #[allow(clippy::needless_pass_by_value)] // wasm-bindgen has no `Option<&str>` parameters
    pub fn open(database: Option<String>) -> js_sys::Promise {
        future_to_promise(async move {
            let store = open_web_store(database.as_deref().unwrap_or("harmony"))
                .await
                .map_err(js_error)?;
            Ok(WebKeyStore {
                inner: Rc::new(store),
            }
            .into())
        })
    }

    /// The session saved under `name`, or `undefined`.
    #[wasm_bindgen(unchecked_return_type = "Promise<Session | undefined>")]
    pub fn load(&self, name: String) -> js_sys::Promise {
        let store = Rc::clone(&self.inner);
        future_to_promise(async move {
            let stored = store.load(&name).await.map_err(js_error)?;
            Ok(stored.map_or(JsValue::UNDEFINED, |stored| Session { stored }.into()))
        })
    }

    /// Saves `session` under `name`.
    #[wasm_bindgen(unchecked_return_type = "Promise<void>")]
    pub fn save(&self, name: String, session: &Session) -> js_sys::Promise {
        let (store, stored) = (Rc::clone(&self.inner), session.stored.clone());
        future_to_promise(async move {
            store.save(&name, &stored).await.map_err(js_error)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Puts a renewed certificate (`certRenewed`) into the session saved under `name`. Nothing
    /// happens if there is no such session any more, or if its certificate is as new.
    #[wasm_bindgen(js_name = saveCertificate, unchecked_return_type = "Promise<void>")]
    pub fn save_certificate(
        &self,
        name: String,
        #[wasm_bindgen(js_name = certPem)] cert_pem: String,
    ) -> js_sys::Promise {
        let store = Rc::clone(&self.inner);
        future_to_promise(async move {
            if let Some(stored) = store.load(&name).await.map_err(js_error)?
                && let Some(renewed) = stored.with_renewed_cert(&cert_pem).map_err(js_error)?
            {
                store.save(&name, &renewed).await.map_err(js_error)?;
            }
            Ok(JsValue::UNDEFINED)
        })
    }

    /// The user signs out: deletes the session under `name`, its encryption state, and with
    /// the last session the local storage key. A client still running writes nothing back.
    /// With `sessionId` only if that is the session saved (another tab may have signed in).
    #[wasm_bindgen(unchecked_return_type = "Promise<void>")]
    pub fn remove(
        &self,
        name: String,
        #[wasm_bindgen(js_name = sessionId)] session_id: Option<String>,
    ) -> js_sys::Promise {
        let store = Rc::clone(&self.inner);
        future_to_promise(async move {
            store
                .forget(&name, session_id.as_deref())
                .await
                .map_err(js_error)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// The user did not sign out, but the session `sessionId` saved under `name` may be over (a
    /// refused start, a closed gateway, a certificate that ran out): asks the server. The first
    /// time it says so nothing is deleted, and the answer is `"ended"`: ask again some time
    /// later (30 seconds at least); a later start may do that. The second time what
    /// [`Self::remove`] deletes goes (`"deleted"`, also when it was gone already). An error page
    /// or no answer is `"unknown"`. From the first time on [`Self::ended`] says who did it.
    #[wasm_bindgen(js_name = checkEnded, unchecked_return_type = "Promise<EndCheck>")]
    pub fn check_ended(
        &self,
        name: String,
        #[wasm_bindgen(js_name = sessionId)] session_id: String,
    ) -> js_sys::Promise {
        let store = Rc::clone(&self.inner);
        future_to_promise(async move {
            let client = |s: &StoredSession| {
                let hsat = Hsat::new(s.hsat.clone());
                SessionsClient::new(reqwest::Client::new(), &s.server_url, hsat)
                    .map_err(|e| KeyStoreError(e.to_string()))
            };
            let checked = crate::ended::check(&store, &name, &session_id, client)
                .await
                .map_err(js_error)?;
            Ok(checked.as_str().into())
        })
    }

    /// Of a session that the server ended ([`Self::check_ended`]), until the next sign-in: who signed the device out,
    /// or null if no statement says so. `undefined` if no session was ended.
    #[wasm_bindgen(unchecked_return_type = "Promise<SignedOutBy | null | undefined>")]
    pub fn ended(&self) -> js_sys::Promise {
        let store = Rc::clone(&self.inner);
        future_to_promise(async move {
            match crate::ended::ask(&store).await.map_err(js_error)? {
                Some(by) => json(&by),
                None => Ok(JsValue::UNDEFINED),
            }
        })
    }

    /// At a start: deletes the encryption state that no saved session needs, and the local
    /// storage key if there is no session.
    #[wasm_bindgen(unchecked_return_type = "Promise<void>")]
    pub fn sweep(&self) -> js_sys::Promise {
        let store = Rc::clone(&self.inner);
        future_to_promise(async move {
            store.sweep().await.map_err(js_error)?;
            Ok(JsValue::UNDEFINED)
        })
    }
}

/// A gateway connection (core §10) of a session. It reconnects by itself; `close` ends it.
#[wasm_bindgen]
pub struct Gateway {
    client: GatewayClient,
}

#[wasm_bindgen]
impl Gateway {
    /// Connects `session` to its home server's gateway (or `gatewayUrl`) and calls `onEvent`
    /// with every event.
    #[must_use]
    pub fn connect(
        session: &Session,
        #[wasm_bindgen(js_name = onEvent, unchecked_param_type = "(event: GatewayEvent) => void")]
        on_event: js_sys::Function,
        #[wasm_bindgen(js_name = gatewayUrl)] gateway: Option<String>,
    ) -> Gateway {
        let url = gateway.unwrap_or_else(|| gateway_url(&session.stored.server_url));
        let config = GatewayClientConfig::new(url, session.stored.hsat.clone());
        let (client, mut events) = GatewayClient::connect(WebSocketConnector, config);
        wasm_bindgen_futures::spawn_local(async move {
            while let Some(event) = events.next_event().await {
                // An exception in the callback is the application's; the next event still comes.
                let _ = on_event.call1(&JsValue::NULL, &to_js(&event_json(&event)));
            }
        });
        Self { client }
    }

    /// Subscribes to a service channel (core §10.3), for example `"harmony-chat"`.
    pub fn subscribe(&self, service: String) {
        self.client.subscribe(service);
    }

    /// Unsubscribes from a service channel.
    pub fn unsubscribe(&self, service: String) {
        self.client.unsubscribe(service);
    }

    /// Closes the connection. A last `closed` event follows.
    pub fn close(&self) {
        self.client.close();
    }
}
