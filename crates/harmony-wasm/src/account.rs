// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The signed-in account's own settings for the web client: sessions, the identity provider's
//! account (name, email, passkeys, one-time links), the data export and deletion, approving
//! another device's code, and, for a device that is not signed in yet, the device authorization
//! flow (core §6.10), the one-time code link and a QR code. The chat client's own methods
//! (profile pictures, bio, status) are in [`crate::chat`]. A sensitive action rejects with
//! `StepUpRequired` and the challenge's `nonce` when it has no `proof`, as in `chat`.

use std::cell::RefCell;
use std::rc::Rc;

use harmony_client::address::check_server_url;
use harmony_client::chat::{Activity, CustomStatus, StatusUpdate};
use harmony_client::login::{
    AccountClient, DeviceApprover, DeviceLogin, DevicePoll, Hsat, LoginError, SessionsClient,
    StepUpPrompt, one_time_page, parse_one_time,
};
use harmony_client::migration::{MigrationClient, new_export_name};
use serde::Deserialize;
use serde_json::json;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::future_to_promise;

use crate::chat::{ChatClient, arg, bytes_js, chat_error, json};
use crate::prf::named_error;
use crate::web::{SignedIn, js_error};

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &str = r#"
/** A session of the account on the home server (core §6.4.1). */
export interface SessionRecord {
  id: string;
  session_id: string | null;
  issued_at: number;
  last_seen_at: number;
  client_hint: string | null;
  current: boolean;
}
/** A passkey of the account at the identity provider. */
export interface AccountPasskey { id: string; name: string; created_at: string }
/** The signed-in user's account at the identity provider. */
export interface AccountMe {
  username: string;
  display_name: string;
  email: string | null;
  is_admin: boolean;
  passkeys: AccountPasskey[];
}
/** A one-time login link: `token` is the code inside it; `expires_at` is in UNIX seconds. */
export interface AccessLink { url: string; token: string; expires_at: number }
/** One entry of the account's service table (core §7.2). */
export interface AccountService { service: string; url: string; primary: boolean }
/** What a code of another device would approve. */
export interface SignInPreview { client_hint: string | null; expires_in: number }
/** The activity of a status. */
export interface ActivityStatus { kind: "playing" | "listening" | "watching" | "working_on"; text: string }
/** A custom status; `emoji` is `{unicode: string}` or `{custom: {community_id, id, name}}`. */
export interface CustomStatusValue { emoji?: unknown; text?: string; expires_at?: number }
/** A custom status and an activity, each `null` when none. */
export interface UserStatusValue { custom: CustomStatusValue | null; activity: ActivityStatus | null }
/** A QR code: `size` modules per side, `modules[y * size + x]` is 1 for a dark module. */
export interface QrCode { size: number; modules: Uint8Array }
"#;

/// A sign-in error as a JavaScript `Error`, named `StepUpRequired` (with `nonce`) when the
/// user must confirm at the identity provider first.
#[allow(clippy::needless_pass_by_value)] // for `map_err`
pub(crate) fn login_error(err: LoginError) -> JsValue {
    if let LoginError::StepUpRequired { nonce } = &err {
        let js = named_error("StepUpRequired", &err.to_string());
        let _ = js_sys::Reflect::set(&js, &"nonce".into(), &nonce.into());
        return js;
    }
    // The device flow's two ends, which the app words differently.
    match &err {
        LoginError::Denied(_) => named_error("SignInRefused", &err.to_string()),
        LoginError::Timeout => named_error("SignInExpired", &err.to_string()),
        _ => js_error(&err),
    }
}

#[allow(clippy::unnecessary_wraps)] // the promise bodies return `Result`
pub(crate) fn undefined() -> Result<JsValue, JsValue> {
    Ok(JsValue::UNDEFINED)
}

impl ChatClient {
    pub(crate) fn http() -> reqwest::Client {
        reqwest::Client::new()
    }

    pub(crate) fn token(&self) -> Hsat {
        Hsat::new(self.hsat.clone())
    }

    fn sessions(&self) -> Result<SessionsClient, JsValue> {
        SessionsClient::new(Self::http(), &self.server_url, self.token()).map_err(js_error)
    }

    pub(crate) fn account(&self) -> Result<AccountClient, JsValue> {
        AccountClient::new(Self::http(), &self.server_url, self.token()).map_err(js_error)
    }

    pub(crate) fn migration(&self) -> Result<MigrationClient, JsValue> {
        MigrationClient::new(Self::http(), &self.server_url, self.token()).map_err(js_error)
    }

    fn approver(&self) -> Result<DeviceApprover, JsValue> {
        DeviceApprover::new(Self::http(), &self.server_url, self.token()).map_err(js_error)
    }
}

#[wasm_bindgen]
impl ChatClient {
    /// The account's sessions on the home server (this one has `current`).
    #[wasm_bindgen(js_name = listSessions, unchecked_return_type = "Promise<SessionRecord[]>")]
    pub fn list_sessions(&self) -> js_sys::Promise {
        let sessions = self.sessions();
        future_to_promise(async move { json(&sessions?.list().await.map_err(login_error)?) })
    }

    /// Signs the session `id` (its `id`, not its `session_id`) out.
    #[wasm_bindgen(js_name = revokeSession, unchecked_return_type = "Promise<void>")]
    pub fn revoke_session(&self, id: String) -> js_sys::Promise {
        let sessions = self.sessions();
        future_to_promise(async move {
            sessions?.revoke(&id).await.map_err(login_error)?;
            undefined()
        })
    }

    /// Signs out every other session; returns how many. A sensitive action.
    #[wasm_bindgen(js_name = revokeOtherSessions, unchecked_return_type = "Promise<number>")]
    pub fn revoke_other_sessions(&self, proof: Option<String>) -> js_sys::Promise {
        let sessions = self.sessions();
        future_to_promise(async move {
            let n = sessions?
                .revoke_others(&StepUpPrompt::with_proof(proof))
                .await
                .map_err(login_error)?;
            #[allow(clippy::cast_precision_loss)]
            Ok(JsValue::from_f64(n as f64))
        })
    }

    /// The account at the identity provider: names, email, passkeys.
    #[wasm_bindgen(js_name = accountMe, unchecked_return_type = "Promise<AccountMe>")]
    pub fn account_me(&self) -> js_sys::Promise {
        let account = self.account();
        future_to_promise(async move {
            let me = account?.me().await.map_err(login_error)?;
            json(&json!({
                "username": me.user.username,
                "display_name": me.user.display_name,
                "email": me.user.email,
                "is_admin": me.is_admin,
                "passkeys": me.passkeys.iter().map(|p| json!({
                    "id": p.id, "name": p.name, "created_at": p.created_at,
                })).collect::<Vec<_>>(),
            }))
        })
    }

    /// Changes the display name and email of the account at the identity provider. A new email
    /// is a sensitive action.
    #[wasm_bindgen(js_name = updateAccount, unchecked_return_type = "Promise<void>")]
    pub fn update_account(
        &self,
        name: String,
        email: String,
        proof: Option<String>,
    ) -> js_sys::Promise {
        let account = self.account();
        future_to_promise(async move {
            account?
                .update_profile(&StepUpPrompt::with_proof(proof), Some(&name), Some(&email))
                .await
                .map_err(login_error)?;
            undefined()
        })
    }

    /// Makes a one-time login link valid for `minutes` (the new-device link: append
    /// `#harmony-pair=` and `newDeviceLinkSecret()` to its `url`). A sensitive action.
    #[wasm_bindgen(js_name = loginLink, unchecked_return_type = "Promise<AccessLink>")]
    pub fn login_link(&self, minutes: Option<u32>, proof: Option<String>) -> js_sys::Promise {
        let account = self.account();
        future_to_promise(async move {
            let link = account?
                .login_link(&StepUpPrompt::with_proof(proof), minutes.map(u64::from))
                .await
                .map_err(login_error)?;
            json(&json!({"url": link.url, "token": link.token, "expires_at": link.expires_at}))
        })
    }

    /// Uses a link of `loginLink` up so it cannot be used any more.
    #[wasm_bindgen(js_name = cancelLoginLink, unchecked_return_type = "Promise<void>")]
    pub fn cancel_login_link(&self, token: String) -> js_sys::Promise {
        let account = self.account();
        future_to_promise(async move {
            account?
                .cancel_login_link(&token)
                .await
                .map_err(login_error)?;
            undefined()
        })
    }

    /// Whether this server wants the account to have a passkey and it has none.
    #[wasm_bindgen(js_name = needsPasskey, unchecked_return_type = "Promise<boolean>")]
    pub fn needs_passkey(&self) -> js_sys::Promise {
        let account = self.account();
        future_to_promise(async move {
            let needs = account?.needs_passkey().await.map_err(login_error)?;
            Ok(JsValue::from_bool(needs))
        })
    }

    /// A one-time link to add a first passkey with: open it at once, do not keep or show it.
    #[wasm_bindgen(js_name = passkeyLink, unchecked_return_type = "Promise<string>")]
    pub fn passkey_link(&self) -> js_sys::Promise {
        let account = self.account();
        future_to_promise(async move {
            let link = account?.passkey_link().await.map_err(|err| match &err {
                LoginError::Server {
                    status: 403, code, ..
                } if code == "forbidden" => named_error("PasskeyLinkForAdmin", &err.to_string()),
                LoginError::Server { status: 429, .. } => {
                    named_error("PasskeyLinkLimited", &err.to_string())
                }
                _ => login_error(err),
            })?;
            Ok(JsValue::from_str(&link))
        })
    }

    /// Removes a passkey of the account. A sensitive action.
    #[wasm_bindgen(js_name = removePasskey, unchecked_return_type = "Promise<void>")]
    pub fn remove_passkey(&self, id: String, proof: Option<String>) -> js_sys::Promise {
        let account = self.account();
        future_to_promise(async move {
            account?
                .remove_passkey(&StepUpPrompt::with_proof(proof), &id)
                .await
                .map_err(login_error)?;
            undefined()
        })
    }

    /// The archive of the account's data (core §12.7, a `.tar.gz`). A sensitive action.
    #[wasm_bindgen(js_name = exportData, unchecked_return_type = "Promise<Uint8Array>")]
    pub fn export_data(&self, proof: Option<String>) -> js_sys::Promise {
        let migration = self.migration();
        future_to_promise(async move {
            let bytes = migration?
                .export(Some(&StepUpPrompt::with_proof(proof)))
                .await
                .map_err(login_error)?;
            Ok(bytes_js(&bytes))
        })
    }

    /// Deletes the account. A sensitive action.
    #[wasm_bindgen(js_name = deleteAccount, unchecked_return_type = "Promise<void>")]
    pub fn delete_account(&self, proof: Option<String>) -> js_sys::Promise {
        let migration = self.migration();
        future_to_promise(async move {
            migration?
                .delete_account(Some(&StepUpPrompt::with_proof(proof)))
                .await
                .map_err(login_error)?;
            undefined()
        })
    }

    /// The services the account `fid` offers (core §7.2), the primary provider first.
    #[wasm_bindgen(js_name = listServices, unchecked_return_type = "Promise<AccountService[]>")]
    pub fn list_services(&self, fid: String) -> js_sys::Promise {
        let server_url = self.server_url.clone();
        future_to_promise(async move {
            let fid = fid.parse().map_err(|_| js_error("not an address"))?;
            let list = harmony_client::services::discover(&Self::http(), &server_url, &fid, None)
                .await
                .map_err(login_error)?;
            json(&list
                .iter()
                .map(|s| json!({"service": s.service.to_string(), "url": s.url.to_string(), "primary": s.primary}))
                .collect::<Vec<_>>())
        })
    }

    /// What the code another device shows would approve (who asks, and for how long).
    #[wasm_bindgen(js_name = previewSignIn, unchecked_return_type = "Promise<SignInPreview>")]
    pub fn preview_sign_in(&self, code: String) -> js_sys::Promise {
        let approver = self.approver();
        future_to_promise(async move {
            let p = approver?.preview(&code).await.map_err(login_error)?;
            json(&json!({"client_hint": p.client_hint, "expires_in": p.expires_in}))
        })
    }

    /// Approves the device that shows `code`. A sensitive action.
    #[wasm_bindgen(js_name = approveSignIn, unchecked_return_type = "Promise<void>")]
    pub fn approve_sign_in(&self, code: String, proof: Option<String>) -> js_sys::Promise {
        let approver = self.approver();
        future_to_promise(async move {
            approver?
                .approve(&StepUpPrompt::with_proof(proof), &code)
                .await
                .map_err(login_error)?;
            undefined()
        })
    }

    /// Refuses the device that shows `code`.
    #[wasm_bindgen(js_name = denySignIn, unchecked_return_type = "Promise<void>")]
    pub fn deny_sign_in(&self, code: String) -> js_sys::Promise {
        let approver = self.approver();
        future_to_promise(async move {
            approver?.deny(&code).await.map_err(login_error)?;
            undefined()
        })
    }

    /// Sets this account's custom status and activity (the whole status: a part that is `null`
    /// is cleared). Returns the status the server now has.
    #[wasm_bindgen(js_name = setStatus, unchecked_return_type = "Promise<UserStatusValue>")]
    pub fn set_status(
        &self,
        #[wasm_bindgen(unchecked_param_type = "UserStatusValue")] status: JsValue,
    ) -> js_sys::Promise {
        let c = self.client.clone();
        future_to_promise(async move {
            #[derive(Deserialize, Default)]
            struct Input {
                custom: Option<CustomStatus>,
                activity: Option<Activity>,
            }
            let input: Input = arg(&status)?;
            let update = StatusUpdate::default()
                .custom(input.custom)
                .activity(input.activity);
            json(&c.set_status(&update).await.map_err(chat_error)?)
        })
    }
}

/// The file name for a downloaded export of the account `fid` (core §12.7).
///
/// # Errors
///
/// If `fid` is not an address.
#[wasm_bindgen(js_name = exportFileName)]
pub fn export_file_name(fid: &str) -> Result<String, JsValue> {
    let fid = fid.parse().map_err(|_| js_error("not an address"))?;
    Ok(new_export_name(&fid))
}

/// The link to open to sign in with a one-time code or link the user typed: `input` is a code,
/// or a whole link. It goes to the home server `serverUrl`, which redirects to its identity
/// provider: the browser does not let a web client find that provider itself.
///
/// # Errors
///
/// If `input` is neither, or nothing may be sent to `serverUrl`.
#[wasm_bindgen(js_name = oneTimeLink)]
pub fn one_time_link(
    #[wasm_bindgen(js_name = serverUrl)] server_url: &str,
    input: &str,
) -> Result<String, JsValue> {
    check_server_url(server_url).map_err(js_error)?;
    let input = parse_one_time(input).map_err(js_error)?;
    Ok(one_time_page(server_url, &input))
}

/// The QR code of `text`, or `null` if it does not fit one.
#[wasm_bindgen(js_name = qrCode, unchecked_return_type = "QrCode | null")]
#[must_use]
pub fn qr_code(text: &str) -> JsValue {
    use qrcode::{Color, QrCode};
    let Ok(code) = QrCode::new(text.as_bytes()) else {
        return JsValue::NULL;
    };
    let modules: Vec<u8> = code
        .to_colors()
        .into_iter()
        .map(|c| u8::from(c == Color::Dark))
        .collect();
    let out = js_sys::Object::new();
    #[allow(clippy::cast_possible_truncation)] // a QR code is at most 177 modules wide
    let size = code.width() as u32;
    let _ = js_sys::Reflect::set(&out, &"size".into(), &size.into());
    let _ = js_sys::Reflect::set(
        &out,
        &"modules".into(),
        &js_sys::Uint8Array::from(&modules[..]),
    );
    out.into()
}

/// A started device authorization flow (core §6.10) on a device that is not signed in: show
/// `userCode` (and `verificationUriComplete` as a QR code), and `poll` every `interval` seconds
/// until a signed-in device approves.
#[wasm_bindgen]
pub struct DeviceSignIn {
    server_url: String,
    inner: Rc<RefCell<DeviceLogin>>,
}

#[wasm_bindgen]
impl DeviceSignIn {
    /// Asks the home server for codes; `clientHint` names this device to whoever approves it.
    #[wasm_bindgen(unchecked_return_type = "Promise<DeviceSignIn>")]
    pub fn start(
        #[wasm_bindgen(js_name = serverUrl)] server_url: String,
        #[wasm_bindgen(js_name = clientHint)] client_hint: Option<String>,
    ) -> js_sys::Promise {
        future_to_promise(async move {
            let login =
                DeviceLogin::start(&reqwest::Client::new(), &server_url, client_hint.as_deref())
                    .await
                    .map_err(js_error)?;
            Ok(Self {
                server_url,
                inner: Rc::new(RefCell::new(login)),
            }
            .into())
        })
    }

    /// The code to type on a signed-in device.
    #[wasm_bindgen(getter, js_name = userCode)]
    #[must_use]
    pub fn user_code(&self) -> String {
        self.inner.borrow().codes.user_code.clone()
    }

    /// The page that tells what to do with the code.
    #[wasm_bindgen(getter, js_name = verificationUri)]
    #[must_use]
    pub fn verification_uri(&self) -> String {
        self.inner.borrow().codes.verification_uri.clone()
    }

    /// The same page with the code filled in; shown as a QR code.
    #[wasm_bindgen(getter, js_name = verificationUriComplete)]
    #[must_use]
    pub fn verification_uri_complete(&self) -> String {
        self.inner.borrow().codes.verification_uri_complete.clone()
    }

    /// Seconds until the codes expire.
    #[wasm_bindgen(getter, js_name = expiresIn)]
    #[must_use]
    pub fn expires_in(&self) -> f64 {
        #[allow(clippy::cast_precision_loss)]
        let n = self.inner.borrow().codes.expires_in as f64;
        n
    }

    /// Seconds to wait between polls.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn interval(&self) -> f64 {
        self.inner.borrow().interval().as_secs_f64()
    }

    /// Polls once: `undefined` while nobody answered, the `SignedIn` once approved. Rejects
    /// when the person refused or the codes expired.
    #[wasm_bindgen(unchecked_return_type = "Promise<SignedIn | undefined>")]
    pub fn poll(&self) -> js_sys::Promise {
        let (inner, server_url) = (Rc::clone(&self.inner), self.server_url.clone());
        future_to_promise(async move {
            let mut login = inner.borrow().clone();
            let polled = login.poll().await;
            *inner.borrow_mut() = login;
            match polled.map_err(login_error)? {
                DevicePoll::Pending => undefined(),
                DevicePoll::Approved(outcome) => Ok(SignedIn::new(server_url, outcome).into()),
            }
        })
    }
}
