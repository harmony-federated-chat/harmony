// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Personas, automated actors (bots), the server administration and moving the account, for the
//! web client. They are what `harmony-desktop` does with the same calls of `harmony-client`.
//! A sensitive action rejects with `StepUpRequired` and the challenge's `nonce` when it has no
//! `proof`, as in `account`.

use harmony_client::chat::CreationPolicy;
use harmony_client::chat::PersonaRejected;
use harmony_client::login::{AccountClient, LoginError, StepUpPrompt};
use harmony_client::migration::MigrationClient;
use harmony_client::personas::{self, Persona, PersonasClient};
use harmony_core::fid::Fid;
use harmony_core::persona::{PersonaCert, PersonaId};
use harmony_core::session_id::SessionId;
use serde::Deserialize;
use serde_json::{Value, json};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::future_to_promise;

use crate::account::{login_error, undefined};
use crate::chat::{ChatClient, arg, chat_error, json};
use crate::web::js_error;

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &str = r#"
/** What bringCommunities did (harmony-chat §8.4). */
export interface Brought {
  moved: number;
  /** Servers that could not be asked or refused. */
  failed: string[];
  /** Communities whose federation policy shuts this account's server out. */
  refused: number;
  /** The move has to be started again at the old account. */
  restart: boolean;
}

/** A persona of the account (core §8), without its secret. */
export interface PersonaRecord {
  pid: string;
  display_name: string | null;
  bio: string | null;
  avatar: string | null;
  banner: string | null;
}
/** What a verified persona certificate presents. */
export interface PersonaShown { pid: string; display_name: string | null; bio: string | null; avatar: string | null; banner: string | null }
/** A persona that could not be checked: nothing of the account is to be shown for it. `unknown`:
 * the certificates are not known yet, so another check later may pass. */
export interface PersonaUnchecked { unchecked: true; unknown: boolean }
/** An API key of a bot, without its secret. */
export interface BotKeyRecord { id: string; name: string; hint: string; created_at: number; last_used_at: number | null }
/** An automated actor of the account. */
export interface BotRecord { id: string; username: string; fid: string; name: string; created_at: number; keys: BotKeyRecord[] }
/** A user as the server administration lists them. */
export interface AdminUserRecord {
  id: string; username: string; display_name: string; email: string | null;
  is_admin: boolean; admin_by_config: boolean; disabled: boolean; last_seen_at: number | null;
}
/** One page of the administration's user list. */
export interface AdminUserList { users: AdminUserRecord[]; total: number; page: number; pages: number }
/** A user with their passkeys and sessions. */
export interface AdminUserDetailRecord {
  user: AdminUserRecord; passkeys: AccountPasskey[]; sessions: SessionRecord[];
}
/** A signup link; `expires_at` is as the server writes it. */
export interface SignupLinkRecord { id: string; url: string; expires_at: string; usage_limit: number; usage_count: number }
/** Another server as the administration lists it (times are UNIX seconds). */
export interface ServerRecord {
  domain: string; people: number; members: number; reports: number; last_seen_at: number | null;
  blocked: "no" | "config" | "admin"; subdomains: boolean | null; covered_by: string | null;
  note: string | null; by: string | null; at: number | null;
}
/** One page of the administration's server list. */
export interface ServerList { servers: ServerRecord[]; total: number; page: number; pages: number }
/** A report in the administration's inbox (times are UNIX seconds). `reason` is null for a
 * request, `author` for a server; `community` and `moderators` are left out where there is none. A `deleted` community is
 * gone, `name` is what it was called. */
export interface OperatorReport {
  id: string; kind: "message" | "request" | "server"; reason: string | null; created_at: number;
  reporter: string; author: string | null; domain: string | null;
  community?: { id: string; name: string; deleted?: boolean } | null;
  status: "open" | "resolved" | "dismissed";
  moderators?: "open" | "resolved" | "dismissed" | null;
}
/** One page of the inbox; `open` counts all open reports. */
export interface OperatorReportList { reports: OperatorReport[]; total: number; open: number; page: number; pages: number }
/** An opened report: `comment` is the reporter's, `note` the administrator's. */
export interface OperatorReportDetail extends OperatorReport {
  comment: string | null; note: string | null; by: string | null; at: number | null;
  messages: { author: string | null; at: number | null; text: string; attachments: number }[];
  sealed: boolean;
}
/** A community as the administration lists it; `closed` is null or left out when it is open. */
export interface AdminCommunityRecord {
  id: string; name: string; owner: string; members: number; reports: number; created_at: number;
  closed?: { by: string; at: number; note: string | null } | null;
}
/** One page of the administration's community list. */
export interface AdminCommunityList { communities: AdminCommunityRecord[]; total: number; page: number; pages: number }
/** The server settings of the administration. */
export interface ServerSettingsRecord {
  community_creation: { local: string; foreign: string; foreign_allow: string[] };
  allow_signups: string; email_login_codes: boolean; smtp_configured: boolean;
}
/** A login link an administrator made for this account (UNIX seconds). */
export interface AdminLoginLinkRecord {
  kind: string; created_by: string; created_at: number; expires_at: number; session_record: string | null;
}
"#;

/// The ID and profile of persona `pid` of the account, for a certificate.
async fn own_persona(
    client: &PersonasClient,
    pid: &str,
) -> Result<(PersonaId, harmony_core::persona::PersonaProfile), JsValue> {
    let found = client
        .list()
        .await
        .map_err(login_error)?
        .into_iter()
        .find(|p| p.pid == pid)
        .ok_or_else(|| js_error("That persona does not exist any more."))?;
    let id = pid.parse::<PersonaId>().map_err(js_error)?;
    let profile = found.profile().map_err(js_error)?;
    Ok((id, profile))
}

fn persona_json(p: &Persona) -> Value {
    json!({
        "pid": p.pid, "display_name": p.display_name, "bio": p.bio, "avatar": p.avatar,
        "banner": p.banner,
    })
}

/// Where a persona is presented.
#[derive(Clone)]
enum Place {
    Community(String),
    Dm(String),
}

#[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
fn now_secs() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

impl ChatClient {
    /// A second handle on the same client, for a promise that outlives the call.
    fn clone_handle(&self) -> Self {
        Self {
            client: self.client.clone(),
            flusher: self.flusher.clone(),
            server_url: self.server_url.clone(),
            hsat: self.hsat.clone(),
            key: self.key.clone(),
            tokens: std::sync::Arc::clone(&self.tokens),
        }
    }

    fn personas_client(&self) -> Result<PersonasClient, JsValue> {
        PersonasClient::new(Self::http(), &self.server_url, self.token()).map_err(js_error)
    }

    fn account_client(&self) -> Result<AccountClient, JsValue> {
        self.account()
    }

    fn me(&self) -> Result<(Fid, SessionId), JsValue> {
        let device = self.client.device();
        let fid = device
            .fid
            .parse()
            .map_err(|_| js_error("Your account name is not valid."))?;
        let session = device
            .session_id
            .parse()
            .map_err(|_| js_error("Your session is not valid."))?;
        Ok((fid, session))
    }

    /// Presents `pid` in `place` (the root identity for `None`).
    async fn present(&self, place: &Place, pid: Option<&str>) -> Result<(), JsValue> {
        let Some(pid) = pid else {
            match place {
                Place::Community(id) => {
                    self.client
                        .clear_member_persona(id)
                        .await
                        .map_err(chat_error)?;
                }
                Place::Dm(id) => {
                    self.client.clear_dm_persona(id).await.map_err(chat_error)?;
                }
            }
            return Ok(());
        };
        let (id, profile) = own_persona(&self.personas_client()?, pid).await?;
        self.present_with(place, &id, profile).await
    }

    async fn present_with(
        &self,
        place: &Place,
        id: &PersonaId,
        profile: harmony_core::persona::PersonaProfile,
    ) -> Result<(), JsValue> {
        let (fid, session) = self.me()?;
        let serial = self.cert().serial().clone();
        let (key, now) = (&self.key, now_secs());
        match place {
            Place::Community(c) => {
                let cert =
                    personas::community_cert(key, &fid, &session, &serial, id, profile, c, now)
                        .map_err(js_error)?;
                self.client
                    .set_member_persona(c, &cert)
                    .await
                    .map_err(chat_error)?;
            }
            Place::Dm(d) => {
                let cert = personas::dm_cert(key, &fid, &session, &serial, id, profile, d, now)
                    .map_err(js_error)?;
                self.client
                    .set_dm_persona(d, &cert)
                    .await
                    .map_err(chat_error)?;
            }
        }
        Ok(())
    }

    /// Gives the pictures of the personas their hash where the user has seen them (§2.11.8).
    async fn pin_pictures(&self) {
        let Ok(personas) = self.personas_client() else {
            return;
        };
        let Ok(list) = personas.list().await else {
            return;
        };
        for pid in self.client.pin_persona_pictures(&personas, &list).await {
            self.reissue(Some(&pid), false).await;
        }
    }

    /// Gives every place that shows a persona a fresh certificate: those of `only` (after its
    /// profile changed), or those half spent. With `drop`, the places are cleared instead (the
    /// persona is about to be deleted), and so are those of a persona that is gone.
    async fn reissue(&self, only: Option<&str>, drop: bool) {
        let now = now_secs();
        let me = self.client.device().fid;
        let Ok(list) = (match self.personas_client() {
            Ok(c) => c.list().await,
            Err(_) => return,
        }) else {
            return;
        };
        let wanted = |cert: &PersonaCert| match only {
            Some(p) => cert.statement().pid().as_str() == p,
            None => cert.statement().due_for_renewal(now),
        };
        let mut places: Vec<(Place, PersonaCert)> = Vec::new();
        if let Ok(communities) = self.client.list_communities().await {
            for community in communities {
                if let Ok(m) = self.client.get_member(&community.id, &me).await
                    && let Some(cert) = m.persona
                    && wanted(&cert)
                {
                    places.push((Place::Community(community.id), cert));
                }
            }
        }
        if let Ok(dms) = self.client.all_dms().await {
            for dm in dms {
                if let Some(cert) = dm.personas.get(&me).cloned()
                    && wanted(&cert)
                {
                    places.push((Place::Dm(dm.id), cert));
                }
            }
        }
        for (place, cert) in places {
            let pid = cert.statement().pid().to_string();
            let persona = list.iter().find(|p| p.pid == pid && !drop);
            match persona.and_then(|p| p.profile().ok()) {
                Some(profile) => {
                    let _ = self
                        .present_with(&place, cert.statement().pid(), profile)
                        .await;
                }
                None => {
                    let _ = self.present(&place, None).await;
                }
            }
        }
    }
}

/// The creation policy of the settings form: the allowlist is comma separated domains.
#[derive(Deserialize, Default)]
struct SettingsArg {
    allow_signups: Option<String>,
    email_login_codes: Option<bool>,
    community_creation: Option<CreationPolicy>,
}

#[wasm_bindgen]
impl ChatClient {
    // ------------------------------------------------------------------ personas

    /// The account's personas, besides the root identity.
    #[wasm_bindgen(js_name = personas, unchecked_return_type = "Promise<PersonaRecord[]>")]
    pub fn personas(&self) -> js_sys::Promise {
        let client = self.personas_client();
        future_to_promise(async move {
            let list = client?.list().await.map_err(login_error)?;
            json(&list.iter().map(persona_json).collect::<Vec<_>>())
        })
    }

    /// Makes a persona; returns its secret, which is shown once.
    #[wasm_bindgen(js_name = createPersona, unchecked_return_type = "Promise<string>")]
    pub fn create_persona(&self, pid: String, display_name: String) -> js_sys::Promise {
        let client = self.personas_client();
        future_to_promise(async move {
            let name = (!display_name.is_empty()).then_some(display_name.as_str());
            let made = client?
                .create(&pid, name, None, None, None)
                .await
                .map_err(login_error)?;
            let secret = made
                .secret
                .ok_or_else(|| js_error("The server sent no secret."))?;
            Ok(JsValue::from_str(&secret))
        })
    }

    /// Deletes a persona. The places that show it show the account again first.
    #[wasm_bindgen(js_name = deletePersona, unchecked_return_type = "Promise<void>")]
    pub fn delete_persona(&self, pid: String) -> js_sys::Promise {
        let this = self.clone_handle();
        future_to_promise(async move {
            this.reissue(Some(&pid), true).await;
            this.personas_client()?
                .delete(&pid)
                .await
                .map_err(login_error)?;
            undefined()
        })
    }

    /// Changes a persona's name and bio and gives the places that show it the new profile.
    #[wasm_bindgen(js_name = editPersona, unchecked_return_type = "Promise<void>")]
    pub fn edit_persona(&self, pid: String, display_name: String, bio: String) -> js_sys::Promise {
        let this = self.clone_handle();
        future_to_promise(async move {
            let fields = json!({
                "display_name": Some(display_name.trim()).filter(|n| !n.is_empty()),
                "bio": Some(bio.trim()).filter(|b| !b.is_empty()),
            });
            this.personas_client()?
                .update(&pid, &fields)
                .await
                .map_err(login_error)?;
            this.reissue(Some(&pid), false).await;
            undefined()
        })
    }

    /// Uses the uploaded picture (`uploadPicture`; one of `uploadImage` gets no hash) as a persona's
    /// avatar, or its banner.
    #[wasm_bindgen(js_name = setPersonaPicture, unchecked_return_type = "Promise<void>")]
    pub fn set_persona_picture(&self, pid: String, banner: bool, image: String) -> js_sys::Promise {
        let this = self.clone_handle();
        future_to_promise(async move {
            let field = if banner { "banner" } else { "avatar" };
            let personas = this.personas_client()?;
            let picture = this.client.picture_reference(&image);
            let mut done = personas.update(&pid, &json!({ field: picture })).await;
            if picture != image
                && matches!(
                    done,
                    Err(LoginError::Server {
                        status: 400..500,
                        ..
                    })
                )
            {
                // A server that knows no pictures with a hash.
                done = personas.update(&pid, &json!({ field: image })).await;
            }
            done.map_err(login_error)?;
            this.reissue(Some(&pid), false).await;
            undefined()
        })
    }

    /// Presents persona `pid` in a community (`null`: the account).
    #[wasm_bindgen(js_name = setCommunityPersona, unchecked_return_type = "Promise<void>")]
    pub fn set_community_persona(&self, community: String, pid: Option<String>) -> js_sys::Promise {
        let this = self.clone_handle();
        future_to_promise(async move {
            this.present(&Place::Community(community), pid.as_deref())
                .await?;
            undefined()
        })
    }

    /// Presents persona `pid` in a DM (`null`: the account).
    #[wasm_bindgen(js_name = setDmPersona, unchecked_return_type = "Promise<void>")]
    pub fn set_dm_persona(&self, channel: String, pid: Option<String>) -> js_sys::Promise {
        let this = self.clone_handle();
        future_to_promise(async move {
            this.present(&Place::Dm(channel), pid.as_deref()).await?;
            undefined()
        })
    }

    /// Starts a DM with `peer` whose first message is `first`, presenting persona `pid` from the
    /// first moment (the request the peer reads shows the persona, not the account). A DM that
    /// exists already gets the message too; unless this wrote its request or accepted one, the
    /// caller sets the persona on it.
    #[wasm_bindgen(js_name = startDmAs, unchecked_return_type = "Promise<Channel>")]
    pub fn start_dm_as(&self, peer: String, first: String, pid: String) -> js_sys::Promise {
        let this = self.clone_handle();
        future_to_promise(async move {
            let (fid, session) = this.me()?;
            let serial = this.cert().serial().clone();
            let (id, profile) = own_persona(&this.personas_client()?, &pid).await?;
            let now = now_secs();
            let sign = |scope: &str| {
                let dm = scope
                    .strip_prefix("dm:")
                    .ok_or("unexpected persona scope")?;
                personas::dm_cert(
                    &this.key,
                    &fid,
                    &session,
                    &serial,
                    &id,
                    profile.clone(),
                    dm,
                    now,
                )
                .map_err(|e| e.to_string())
            };
            let channel = this
                .client
                .start_dm_with(&peer, Some(&sign), Some(&first))
                .await
                .map_err(chat_error)?;
            json(&channel)
        })
    }

    /// Starts a group DM with `recipients`, presenting persona `pid` if one is given. Every
    /// recipient's provider is found first (else a `PeerUnavailable` error and nothing is made);
    /// `not_asked` are those whose request failed afterwards.
    #[wasm_bindgen(
        js_name = createGroup,
        unchecked_return_type = "Promise<{ channel: Channel; not_asked: string[] }>"
    )]
    pub fn create_group(
        &self,
        recipients: Vec<String>,
        name: Option<String>,
        pid: Option<String>,
    ) -> js_sys::Promise {
        let this = self.clone_handle();
        future_to_promise(async move {
            let recipients: Vec<&str> = recipients.iter().map(String::as_str).collect();
            let group = match pid {
                None => {
                    this.client
                        .create_group(&recipients, name.as_deref(), None)
                        .await
                }
                Some(pid) => {
                    let (fid, session) = this.me()?;
                    let serial = this.cert().serial().clone();
                    let (id, profile) = own_persona(&this.personas_client()?, &pid).await?;
                    let now = now_secs();
                    let sign = |scope: &str| {
                        let dm = scope
                            .strip_prefix("dm:")
                            .ok_or("unexpected persona scope")?;
                        personas::dm_cert(
                            &this.key,
                            &fid,
                            &session,
                            &serial,
                            &id,
                            profile.clone(),
                            dm,
                            now,
                        )
                        .map_err(|e| e.to_string())
                    };
                    this.client
                        .create_group(&recipients, name.as_deref(), Some(&sign))
                        .await
                }
            }
            .map_err(chat_error)?;
            json(&json!({ "channel": group.channel, "not_asked": group.not_asked }))
        })
    }

    /// Adds `fid` to a group DM. For somebody in it who has not accepted, the request is sent
    /// again.
    #[wasm_bindgen(js_name = addDmRecipient, unchecked_return_type = "Promise<Channel>")]
    pub fn add_dm_recipient(&self, channel: String, fid: String) -> js_sys::Promise {
        let client = self.client.clone();
        future_to_promise(async move {
            let channel = client
                .add_dm_recipient(&channel, &fid)
                .await
                .map_err(chat_error)?;
            json(&channel)
        })
    }

    /// Gives the places whose persona certificate is half spent a fresh one, and those of personas
    /// whose pictures get their hash now, because the user has seen them.
    #[wasm_bindgen(js_name = renewPersonas, unchecked_return_type = "Promise<void>")]
    pub fn renew_personas(&self) -> js_sys::Promise {
        let this = self.clone_handle();
        future_to_promise(async move {
            this.pin_pictures().await;
            this.reissue(None, false).await;
            undefined()
        })
    }

    /// Checks the persona certificate `cert` found in `scope` (`chat:<community>` or `dm:<channel>`)
    /// and returns what it presents. `null` when it is over (expired or too long-lived, so that
    /// the account shows), a `PersonaUnchecked` when it cannot be checked.
    #[wasm_bindgen(
        js_name = verifyPersona,
        unchecked_return_type = "Promise<PersonaShown | PersonaUnchecked | null>"
    )]
    pub fn verify_persona(&self, cert: JsValue, scope: String) -> js_sys::Promise {
        let client = self.client.clone();
        future_to_promise(async move {
            let cert: PersonaCert = {
                let text = js_sys::JSON::stringify(&cert).map_err(|_| js_error("not JSON"))?;
                serde_json::from_str(&String::from(text)).map_err(js_error)?
            };
            match client.verify_persona(&cert, &scope).await {
                Ok(profile) => json(&json!({
                    "pid": cert.statement().pid().as_str(),
                    "display_name": profile.display_name(),
                    "bio": profile.bio(),
                    "avatar": profile.avatar(),
                    "banner": profile.banner(),
                })),
                Err(why) if why.shows_account() => Ok(JsValue::NULL),
                Err(why) => json(&json!({
                    "unchecked": true,
                    "unknown": why == PersonaRejected::Unknown,
                })),
            }
        })
    }

    // ------------------------------------------------------------------ bots

    /// The account's bots.
    #[wasm_bindgen(js_name = bots, unchecked_return_type = "Promise<BotRecord[]>")]
    pub fn bots(&self) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move { json(&account?.bots().await.map_err(login_error)?) })
    }

    /// Makes a bot with its first key: `{bot, secret}`. A sensitive action.
    #[wasm_bindgen(js_name = createBot, unchecked_return_type = "Promise<{ bot: BotRecord; secret: string }>")]
    pub fn create_bot(
        &self,
        username: String,
        name: String,
        proof: Option<String>,
    ) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            let made = account?
                .create_bot(&StepUpPrompt::with_proof(proof), &username, &name)
                .await
                .map_err(login_error)?;
            json(&json!({ "bot": made.bot, "secret": made.secret }))
        })
    }

    /// Deletes a bot, its keys and sessions. A sensitive action.
    #[wasm_bindgen(js_name = deleteBot, unchecked_return_type = "Promise<void>")]
    pub fn delete_bot(&self, id: String, proof: Option<String>) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            account?
                .delete_bot(&StepUpPrompt::with_proof(proof), &id)
                .await
                .map_err(login_error)?;
            undefined()
        })
    }

    /// Adds an API key to a bot: `{key, secret}`. A sensitive action.
    #[wasm_bindgen(js_name = addBotKey, unchecked_return_type = "Promise<{ key: BotKeyRecord; secret: string }>")]
    pub fn add_bot_key(&self, id: String, name: String, proof: Option<String>) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            let made = account?
                .add_bot_key(&StepUpPrompt::with_proof(proof), &id, &name)
                .await
                .map_err(login_error)?;
            json(&json!({ "key": made.key, "secret": made.secret }))
        })
    }

    /// Revokes an API key of a bot. A sensitive action.
    #[wasm_bindgen(js_name = deleteBotKey, unchecked_return_type = "Promise<void>")]
    pub fn delete_bot_key(
        &self,
        id: String,
        key: String,
        proof: Option<String>,
    ) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            account?
                .delete_bot_key(&StepUpPrompt::with_proof(proof), &id, &key)
                .await
                .map_err(login_error)?;
            undefined()
        })
    }

    // ------------------------------------------------------------------ administration

    /// The login links administrators made for this account in the last 30 days.
    #[wasm_bindgen(js_name = adminLoginLinks, unchecked_return_type = "Promise<AdminLoginLinkRecord[]>")]
    pub fn admin_login_links(&self) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(
            async move { json(&account?.admin_login_links().await.map_err(login_error)?) },
        )
    }

    /// One page of the users (administrators only).
    #[wasm_bindgen(js_name = adminUsers, unchecked_return_type = "Promise<AdminUserList>")]
    pub fn admin_users(&self, search: String, page: u32) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            json(
                &account?
                    .users(&search, u64::from(page))
                    .await
                    .map_err(login_error)?,
            )
        })
    }

    /// One page of the servers seen or blocked, most reported first.
    #[wasm_bindgen(js_name = adminServers, unchecked_return_type = "Promise<ServerList>")]
    pub fn admin_servers(&self, search: String, page: u32) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            json(
                &account?
                    .servers(&search, u64::from(page))
                    .await
                    .map_err(login_error)?,
            )
        })
    }

    /// Blocks a server, or changes its block. A sensitive action.
    #[wasm_bindgen(js_name = adminBlockServer, unchecked_return_type = "Promise<ServerRecord>")]
    pub fn admin_block_server(
        &self,
        domain: String,
        subdomains: bool,
        note: Option<String>,
        proof: Option<String>,
    ) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            json(
                &account?
                    .block_server(
                        &StepUpPrompt::with_proof(proof),
                        &domain,
                        subdomains,
                        note.as_deref(),
                    )
                    .await
                    .map_err(login_error)?,
            )
        })
    }

    /// Lifts an administrator's block. A sensitive action.
    #[wasm_bindgen(js_name = adminUnblockServer, unchecked_return_type = "Promise<void>")]
    pub fn admin_unblock_server(&self, domain: String, proof: Option<String>) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            account?
                .unblock_server(&StepUpPrompt::with_proof(proof), &domain)
                .await
                .map_err(login_error)?;
            undefined()
        })
    }

    /// One page of the report inbox. `status`: `open` or `closed`; `kind`: `message`,
    /// `request` or `server`; left out, all of them.
    #[wasm_bindgen(js_name = adminReports, unchecked_return_type = "Promise<OperatorReportList>")]
    pub fn admin_reports(
        &self,
        status: Option<String>,
        kind: Option<String>,
        domain: Option<String>,
        page: u32,
    ) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            json(
                &account?
                    .reports(
                        status.as_deref(),
                        kind.as_deref(),
                        domain.as_deref(),
                        u64::from(page),
                    )
                    .await
                    .map_err(login_error)?,
            )
        })
    }

    /// One report with the reported messages.
    #[wasm_bindgen(js_name = adminReport, unchecked_return_type = "Promise<OperatorReportDetail>")]
    pub fn admin_report(&self, kind: String, id: String) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(
            async move { json(&account?.report(&kind, &id).await.map_err(login_error)?) },
        )
    }

    /// Sets the administrator's status of a report: `resolved`, `dismissed` or `open`.
    #[wasm_bindgen(js_name = adminSetReportStatus, unchecked_return_type = "Promise<OperatorReportDetail>")]
    pub fn admin_set_report_status(
        &self,
        kind: String,
        id: String,
        status: String,
        note: Option<String>,
    ) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            json(
                &account?
                    .set_report_status(&kind, &id, &status, note.as_deref())
                    .await
                    .map_err(login_error)?,
            )
        })
    }

    /// One page of the server's communities, most reported first.
    #[wasm_bindgen(js_name = adminCommunities, unchecked_return_type = "Promise<AdminCommunityList>")]
    pub fn admin_communities(&self, search: String, page: u32) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            json(
                &account?
                    .communities(&search, u64::from(page))
                    .await
                    .map_err(login_error)?,
            )
        })
    }

    /// Closes a community. A sensitive action.
    #[wasm_bindgen(js_name = adminCloseCommunity, unchecked_return_type = "Promise<AdminCommunityRecord>")]
    pub fn admin_close_community(
        &self,
        id: String,
        note: Option<String>,
        proof: Option<String>,
    ) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            json(
                &account?
                    .close_community(&StepUpPrompt::with_proof(proof), &id, note.as_deref())
                    .await
                    .map_err(login_error)?,
            )
        })
    }

    /// Opens a closed community again. A sensitive action.
    #[wasm_bindgen(js_name = adminOpenCommunity, unchecked_return_type = "Promise<void>")]
    pub fn admin_open_community(&self, id: String, proof: Option<String>) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            account?
                .open_community(&StepUpPrompt::with_proof(proof), &id)
                .await
                .map_err(login_error)?;
            undefined()
        })
    }

    /// Deletes a closed community for good. A sensitive action.
    #[wasm_bindgen(js_name = adminDeleteCommunity, unchecked_return_type = "Promise<void>")]
    pub fn admin_delete_community(&self, id: String, proof: Option<String>) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            account?
                .delete_community(&StepUpPrompt::with_proof(proof), &id)
                .await
                .map_err(login_error)?;
            undefined()
        })
    }

    /// A user with their passkeys and sessions.
    #[wasm_bindgen(js_name = adminUser, unchecked_return_type = "Promise<AdminUserDetailRecord>")]
    pub fn admin_user(&self, id: String) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move { json(&account?.user(&id).await.map_err(login_error)?) })
    }

    /// Makes a user.
    #[wasm_bindgen(js_name = adminCreateUser, unchecked_return_type = "Promise<AdminUserRecord>")]
    pub fn admin_create_user(
        &self,
        username: String,
        email: String,
        name: String,
    ) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            json(
                &account?
                    .create_user(&username, &email, &name)
                    .await
                    .map_err(login_error)?,
            )
        })
    }

    /// Changes a user's name and email. A new email is a sensitive action.
    #[wasm_bindgen(js_name = adminUpdateUser, unchecked_return_type = "Promise<AdminUserRecord>")]
    pub fn admin_update_user(
        &self,
        id: String,
        name: String,
        email: String,
        proof: Option<String>,
    ) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            json(
                &account?
                    .update_user(
                        &StepUpPrompt::with_proof(proof),
                        &id,
                        Some(&name),
                        Some(&email),
                    )
                    .await
                    .map_err(login_error)?,
            )
        })
    }

    /// Disables or enables a user. Disabling is a sensitive action.
    #[wasm_bindgen(js_name = adminSetDisabled, unchecked_return_type = "Promise<AdminUserRecord>")]
    pub fn admin_set_disabled(
        &self,
        id: String,
        disabled: bool,
        proof: Option<String>,
    ) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            let account = account?;
            let user = if disabled {
                account
                    .disable_user(&StepUpPrompt::with_proof(proof), &id)
                    .await
            } else {
                account.enable_user(&id).await
            };
            json(&user.map_err(login_error)?)
        })
    }

    /// Makes a user an administrator, or takes that away.
    #[wasm_bindgen(js_name = adminSetAdmin, unchecked_return_type = "Promise<AdminUserRecord>")]
    pub fn admin_set_admin(
        &self,
        id: String,
        admin: bool,
        proof: Option<String>,
    ) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            json(
                &account?
                    .set_user_admin(&StepUpPrompt::with_proof(proof), &id, admin)
                    .await
                    .map_err(login_error)?,
            )
        })
    }

    /// Deletes a user. A sensitive action.
    #[wasm_bindgen(js_name = adminDeleteUser, unchecked_return_type = "Promise<void>")]
    pub fn admin_delete_user(&self, id: String, proof: Option<String>) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            account?
                .delete_user(&StepUpPrompt::with_proof(proof), &id)
                .await
                .map_err(login_error)?;
            undefined()
        })
    }

    /// A one-time login link for a user. A sensitive action.
    #[wasm_bindgen(js_name = adminUserLoginLink, unchecked_return_type = "Promise<AccessLink>")]
    pub fn admin_user_login_link(
        &self,
        id: String,
        minutes: u32,
        proof: Option<String>,
    ) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            json(
                &account?
                    .user_login_link(
                        &StepUpPrompt::with_proof(proof),
                        &id,
                        Some(u64::from(minutes)),
                    )
                    .await
                    .map_err(login_error)?,
            )
        })
    }

    /// Removes a passkey of a user. A sensitive action.
    #[wasm_bindgen(js_name = adminRemovePasskey, unchecked_return_type = "Promise<void>")]
    pub fn admin_remove_passkey(
        &self,
        id: String,
        passkey: String,
        proof: Option<String>,
    ) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            account?
                .remove_user_passkey(&StepUpPrompt::with_proof(proof), &id, &passkey)
                .await
                .map_err(login_error)?;
            undefined()
        })
    }

    /// Signs one session of a user out, or all of them (`session` is `null`). A sensitive action.
    #[wasm_bindgen(js_name = adminRevokeSessions, unchecked_return_type = "Promise<void>")]
    pub fn admin_revoke_sessions(
        &self,
        id: String,
        session: Option<String>,
        proof: Option<String>,
    ) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            let (account, prompt) = (account?, StepUpPrompt::with_proof(proof));
            match session {
                Some(s) => account.revoke_user_session(&prompt, &id, &s).await,
                None => account.revoke_user_sessions(&prompt, &id).await.map(drop),
            }
            .map_err(login_error)?;
            undefined()
        })
    }

    /// The signup links.
    #[wasm_bindgen(js_name = adminSignupLinks, unchecked_return_type = "Promise<SignupLinkRecord[]>")]
    pub fn admin_signup_links(&self) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move { json(&account?.signup_links().await.map_err(login_error)?) })
    }

    /// Makes a signup link valid for `hours` and `uses` uses.
    #[wasm_bindgen(js_name = adminCreateSignupLink, unchecked_return_type = "Promise<SignupLinkRecord>")]
    pub fn admin_create_signup_link(&self, hours: u32, uses: u32) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            json(
                &account?
                    .create_signup_link(u64::from(hours), u64::from(uses))
                    .await
                    .map_err(login_error)?,
            )
        })
    }

    /// Revokes a signup link.
    #[wasm_bindgen(js_name = adminDeleteSignupLink, unchecked_return_type = "Promise<void>")]
    pub fn admin_delete_signup_link(&self, id: String) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            account?
                .delete_signup_link(&id)
                .await
                .map_err(login_error)?;
            undefined()
        })
    }

    /// The server settings.
    #[wasm_bindgen(js_name = adminSettings, unchecked_return_type = "Promise<ServerSettingsRecord>")]
    pub fn admin_settings(&self) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move { json(&account?.settings().await.map_err(login_error)?) })
    }

    /// Changes the server settings (`allow_signups`, `email_login_codes`, `community_creation`,
    /// each optional).
    #[wasm_bindgen(js_name = adminSetSettings, unchecked_return_type = "Promise<ServerSettingsRecord>")]
    pub fn admin_set_settings(&self, settings: JsValue) -> js_sys::Promise {
        let account = self.account_client();
        future_to_promise(async move {
            let s: SettingsArg = arg(&settings)?;
            json(
                &account?
                    .set_settings(
                        s.allow_signups.as_deref(),
                        s.email_login_codes,
                        s.community_creation.as_ref(),
                    )
                    .await
                    .map_err(login_error)?,
            )
        })
    }

    // ------------------------------------------------------------------ moving the account

    /// Source side of a move to `new_account`: asks the home server for a redirect (core
    /// §12.2.1) and returns its status (`active` when the new account has confirmed already).
    /// Call `exportData` first: that is the step-up confirmation, and the copy of the data.
    #[wasm_bindgen(js_name = requestAccountMove, unchecked_return_type = "Promise<string>")]
    pub fn request_account_move(&self, new_account: String) -> js_sys::Promise {
        let (migration, me) = (self.migration(), self.me());
        let (key, serial) = (self.key.clone(), self.cert().serial().clone());
        let session = self.cert().session_id().cloned();
        future_to_promise(async move {
            let target: Fid = new_account
                .trim()
                .parse()
                .map_err(|_| js_error("The new account must look like name@server."))?;
            let (me, _) = me?;
            if target == me {
                return Err(js_error("That is this account. Enter your new one."));
            }
            let session = session.ok_or_else(|| js_error("This sign-in has no session."))?;
            let status = migration?
                .request_redirect(&me, &target, &session, &[(serial, &key)])
                .await
                .map_err(login_error)?;
            Ok(JsValue::from_str(&status))
        })
    }

    /// The page of `new_account`'s web app where the move is finished, with this account filled
    /// in; `null` when its server cannot be looked up.
    #[wasm_bindgen(js_name = finishMoveLink, unchecked_return_type = "Promise<string | null>")]
    pub fn finish_move_link(&self, new_account: String) -> js_sys::Promise {
        let (client, me) = (self.client.clone(), self.me());
        future_to_promise(async move {
            let (me, _) = me?;
            let Ok(new) = new_account.trim().parse::<Fid>() else {
                return Ok(JsValue::NULL);
            };
            let link = client.finish_move_link(&me, &new).await;
            Ok(link.map_or(JsValue::NULL, |l| JsValue::from_str(&l)))
        })
    }

    /// Target side: confirms the redirect from `old_account` (core §12.2.1); returns the status
    /// (`active` when the old account has asked for it already).
    #[wasm_bindgen(js_name = finishAccountMove, unchecked_return_type = "Promise<string>")]
    pub fn finish_account_move(&self, old_account: String) -> js_sys::Promise {
        let (migration, me) = (self.migration(), self.me());
        let (key, serial) = (self.key.clone(), self.cert().serial().clone());
        let client = self.client.clone();
        future_to_promise(async move {
            let source: Fid = old_account
                .trim()
                .parse()
                .map_err(|_| js_error("The old account must look like name@server."))?;
            let (me, _) = me?;
            let status = if source.domain().eq_ignore_ascii_case(me.domain()) {
                migration?.confirm_redirect(&source).await
            } else {
                // The old server knows this account only as a guest: prove the key (core §6.8).
                let host = source.host();
                let url = client.old_server_url(&source).await.map_err(js_error)?;
                let guest = harmony_client::federation::FederationClient::new(ChatClient::http())
                    .acquire_fsat(&url, &host, &me, &serial, &key, now_secs())
                    .await
                    .map_err(js_error)?;
                MigrationClient::new(
                    ChatClient::http(),
                    &url,
                    harmony_client::login::Hsat::new(guest.token.expose().to_owned()),
                )
                .map_err(login_error)?
                .confirm_redirect(&source)
                .await
            }
            .map_err(login_error)?;
            Ok(JsValue::from_str(&status))
        })
    }

    /// After a finished move: the communities, roles and ownership of `old_account` come to
    /// this one (harmony-chat §8.4). Resolves to what came and what did not; calling it again
    /// is harmless.
    #[wasm_bindgen(js_name = bringCommunities, unchecked_return_type = "Promise<Brought>")]
    pub fn bring_communities(&self, old_account: String) -> js_sys::Promise {
        let client = self.client.clone();
        future_to_promise(async move {
            let old: Fid = old_account
                .trim()
                .parse()
                .map_err(|_| js_error("The old account must look like name@server."))?;
            json(&client.bring_communities(&old).await)
        })
    }
}
