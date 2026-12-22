// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! DM message requests (spec §3.3.1, §4.3.8): publishing the DM request key, sealing the first
//! message to someone else's key, the requests list and its actions, and the settings of who may
//! skip it.
//!
//! A request is read from the inbox of the actor's provider only. Until the actor accepts, the
//! client contacts neither the host of the DM nor the sender's server: it shows what the item
//! carries, and the sealed message as unverified text.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use harmony_e2ee::E2eeError;
use harmony_e2ee::dm_request::{RequestKeyStatement, SealedRequest, seal};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::client::ChatClient;
use super::dm::InboxItem;
use super::error::{ChatError, ChatErrorCode, ChatResult};
use super::hosts::Registry;
use super::inner::{ClientStorage, Inner};
use super::model::Channel;

/// How often a certificate or approval lookup that is still being fetched is retried.
const CERT_TRIES: u32 = 25;

/// The first message of a request, as read from its sealed copy (spec §4.3.8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RequestMessage {
    /// The text. Plain; show it as unverified text, load nothing from it.
    pub text: String,
    /// When the sender sent it (ms).
    pub sent_at: u64,
    /// Whether the sender's signature checks against their ID-Cert. A request is shown as
    /// unverified until it is accepted either way.
    pub signature_checked: bool,
}

/// A message request in the inbox (spec §3.3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DmRequest {
    /// The inbox item's ID.
    pub id: String,
    /// The sender.
    pub from: String,
    /// The host of the DM.
    pub host: String,
    /// The DM.
    pub channel_id: String,
    /// `dm` or `group_dm`.
    pub channel_type: String,
    /// When the item arrived (ms).
    pub created_at: u64,
    /// Whether the actor ignored it.
    pub ignored: bool,
    /// The name the sender shows: from their server's profile when it is this server's, else
    /// what the sender wrote in the request (unchecked).
    pub display_name: Option<String>,
    /// The sender's avatar ID, for senders of the actor's own server.
    pub avatar: Option<String>,
    /// The first message, if the sender sealed one to a request key this device holds.
    pub message: Option<RequestMessage>,
}

/// Who may start a DM without a request (spec §5.6).
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
pub struct DmSettings {
    /// `nobody` (everyone sends a request), `community` or `anyone`.
    #[serde(default)]
    pub dm_from: String,
    /// The per-community toggles, by community ID.
    #[serde(default)]
    pub communities: BTreeMap<String, bool>,
}

impl Channel {
    /// The participants of a DM who have not accepted it yet, as far as the server says.
    #[must_use]
    pub fn pending(&self) -> &[String] {
        self.pending_recipients.as_deref().unwrap_or_default()
    }

    /// Whether this DM is still a message request (spec §3.3.1): the actor has not accepted it,
    /// or somebody in it has not. Read receipts, typing and presence do not apply while it is.
    #[must_use]
    pub fn is_request(&self) -> bool {
        self.request || !self.pending().is_empty()
    }
}

fn is_not_found(err: &ChatError) -> bool {
    err.code() == Some(&ChatErrorCode::NotFound)
}

impl<S: ClientStorage> Inner<S> {
    /// Makes sure the actor has a published DM request key and this device uses it (spec
    /// §4.3.8). Called by the home connection when it is ready and after a device of the actor
    /// was removed (the provider then unpublishes the key). With a key published, this device
    /// drops keys of its own that lost to it; the device that made it shares it here. With none,
    /// this device makes one: the first device to publish wins, and only the winner shares its
    /// key. Devices still waiting for approval publish nothing.
    pub(crate) async fn ensure_request_key(self: &Arc<Self>) -> ChatResult<()> {
        if !self.home || self.is_waiting() {
            return Ok(());
        }
        if let Some(published) = self.published_request_key().await? {
            return self.keep_request_key(&published).await;
        }
        let (statement, saved) = {
            let mut engine = self.engine.lock().await;
            let update = engine
                .rotate_request_key(&*self.resolver)
                .map_err(ChatError::crypto)?;
            (update.statement, Self::save_for_good(&engine))
        };
        saved.await?;
        match self.publish_request_key(&statement).await {
            Ok(()) => self.share_request_key().await,
            // Another device published first: its key is the actor's.
            Err(e) if e.code() == Some(&ChatErrorCode::AlreadyExists) => {
                match self.published_request_key().await? {
                    Some(published) => self.keep_request_key(&published).await,
                    None => Ok(()),
                }
            }
            Err(e) => Err(e),
        }
    }

    async fn published_request_key(&self) -> ChatResult<Option<RequestKeyStatement>> {
        match self
            .api
            .get(&api_path!("/actors/{}/request-key", self.me.fid))
            .await
        {
            Ok(v) => Ok(serde_json::from_value(v["statement"].clone()).ok()),
            Err(e) if is_not_found(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Drops this device's keys that are newer than the published one: they were never
    /// published, and the published one is to be the current key here.
    async fn keep_request_key(&self, published: &RequestKeyStatement) -> ChatResult<()> {
        let engine = self.engine.lock().await;
        engine
            .discard_request_keys_after(&published.key_id)
            .map_err(ChatError::crypto)?;
        Self::save(&engine);
        Ok(())
    }

    /// Sends the current DM request key to the actor's other devices in the personal group,
    /// catching up with the group when a commit (such as the removal of a device) moved it on.
    async fn share_request_key(self: &Arc<Self>) -> ChatResult<()> {
        for _ in 0..CERT_TRIES {
            let messages = {
                let mut engine = self.engine.lock().await;
                let messages = engine
                    .request_key_share(&*self.resolver)
                    .map_err(ChatError::crypto)?;
                Self::save(&engine);
                messages
            };
            // None: nobody to send it to, or the group is not free of devices without approval
            // yet and gets it then.
            let mut stale = None;
            for m in &messages {
                match self.post_app(m).await {
                    Err(ChatError::Api {
                        code: ChatErrorCode::StaleEpoch,
                        ..
                    }) => {
                        stale = Some(&m.group_id);
                        break;
                    }
                    other => other?,
                }
            }
            let Some(gid) = stale else {
                if let Some(m) = messages.first() {
                    let mut engine = self.engine.lock().await;
                    engine.owed_sent(&m.group_id).map_err(ChatError::crypto)?;
                    Self::save(&engine);
                }
                return Ok(());
            };
            self.catch_up(gid).await?;
            crate::rt::sleep(Duration::from_millis(150)).await;
        }
        Err(ChatError::Timeout(
            "the request key could not be shared in the current epoch".into(),
        ))
    }

    async fn publish_request_key(&self, statement: &RequestKeyStatement) -> ChatResult<()> {
        let body = json!({ "statement": statement });
        self.api
            .call(Method::PUT, "/me/request-key", &[], Some(&body))
            .await
            .map(|_| ())
    }
}

impl<S: ClientStorage> Registry<S> {
    /// The requests in the inbox, opened.
    pub(crate) async fn list_requests(&self) -> ChatResult<Vec<DmRequest>> {
        let mut out = Vec::new();
        for item in self
            .inbox()
            .await?
            .iter()
            .filter(|i| i.kind == "dm.request")
        {
            out.push(self.read_request(item).await);
        }
        Ok(out)
    }

    /// The inbox item `id` of kind `dm.request`.
    pub(crate) async fn request_item(&self, id: &str) -> ChatResult<InboxItem> {
        self.inbox()
            .await?
            .into_iter()
            .find(|i| i.id == id && i.kind == "dm.request")
            .ok_or_else(|| ChatError::Api {
                status: 404,
                code: ChatErrorCode::NotFound,
                message: "no such request".into(),
                details: Value::Null,
                retry_after: None,
            })
    }

    /// The published request key of `peer`, checked: its signing device's certificate, the
    /// signature and the approval of that device (spec §4.3.8). `None` if the peer has none or
    /// it does not check (the request then carries no preview).
    async fn verified_request_key(
        &self,
        provider: &Arc<Inner<S>>,
        peer: &str,
    ) -> Option<RequestKeyStatement> {
        let v = provider
            .api
            .get(&api_path!("/actors/{}/request-key", peer))
            .await
            .ok()?;
        let statement: RequestKeyStatement = serde_json::from_value(v["statement"].clone()).ok()?;
        for _ in 0..CERT_TRIES {
            let checked =
                self.engine
                    .lock()
                    .await
                    .verify_request_key(&statement, peer, &*self.resolver);
            match checked {
                Ok(()) => return Some(statement),
                Err(E2eeError::CertPending) => {
                    crate::rt::sleep(Duration::from_millis(200)).await;
                }
                Err(err) => {
                    tracing::warn!(%err, %peer, "the request key does not verify");
                    return None;
                }
            }
        }
        None
    }

    /// The sealed first message of a request to `peer` for `channel`, as the inbox item
    /// carries it.
    pub(crate) async fn seal_request(
        &self,
        provider: &Arc<Inner<S>>,
        peer: &str,
        channel: &Channel,
        text: &str,
        persona_name: Option<&str>,
    ) -> Option<Value> {
        let statement = self.verified_request_key(provider, peer).await?;
        // A persona's name, never the root profile's, when the actor presents one.
        let name = match persona_name {
            Some(n) => Some(n.to_owned()),
            None => self
                .home_inner()
                .ok()?
                .api
                .typed::<Value>(
                    Method::GET,
                    &api_path!("/actors/{}/profile", self.me.fid),
                    &[],
                    None,
                )
                .await
                .ok()
                .and_then(|p| p["display_name"].as_str().map(str::to_owned)),
        };
        let payload = {
            let engine = self.engine.lock().await;
            engine
                .sign_request(
                    peer,
                    &self.home_domain,
                    &channel.id,
                    &channel.kind,
                    name.as_deref(),
                    text,
                )
                .ok()?
        };
        let sealed = seal(
            &statement.key_id,
            statement.public.as_slice(),
            peer,
            &self.me.fid,
            &channel.id,
            &payload.to_bytes().ok()?,
        )
        .ok()?;
        serde_json::to_value(sealed).ok()
    }

    /// Reads an inbox item of kind `dm.request` into a [`DmRequest`].
    pub(crate) async fn read_request(&self, item: &InboxItem) -> DmRequest {
        let mut display_name = item
            .from_profile
            .as_ref()
            .and_then(|p| p["display_name"].as_str().map(str::to_owned));
        let avatar = item
            .from_profile
            .as_ref()
            .and_then(|p| p["avatar"].as_str().map(str::to_owned));
        let mut message = None;
        if let Some(sealed) = item
            .request
            .as_ref()
            .and_then(|r| serde_json::from_value::<SealedRequest>(r.clone()).ok())
        {
            let opened = self.engine.lock().await.open_request(
                &sealed,
                &self.me.fid,
                &item.from,
                &item.channel_id,
            );
            if let Err(err) = &opened {
                tracing::warn!(%err, "the first message of a request does not open");
            }
            if let Ok(payload) = opened {
                let mut checked = false;
                for _ in 0..CERT_TRIES {
                    match payload.verify(
                        &self.me.fid,
                        &item.from,
                        &item.host,
                        &item.channel_id,
                        &*self.resolver,
                        super::now_ms(),
                    ) {
                        Ok(()) => {
                            checked = true;
                            break;
                        }
                        Err(E2eeError::CertPending) => {
                            crate::rt::sleep(Duration::from_millis(200)).await;
                        }
                        Err(_) => break,
                    }
                }
                if display_name.is_none() {
                    display_name.clone_from(&payload.display_name);
                }
                message = Some(RequestMessage {
                    text: payload.text,
                    sent_at: payload.sent_at,
                    signature_checked: checked,
                });
            }
        }
        DmRequest {
            id: item.id.clone(),
            from: item.from.clone(),
            host: item.host.clone(),
            channel_id: item.channel_id.clone(),
            channel_type: item.channel_type.clone(),
            created_at: item.created_at,
            ignored: item.ignored,
            display_name,
            avatar,
            message,
        }
    }
}

impl<S: ClientStorage> ChatClient<S> {
    /// Publishes this actor's DM request key now (it also happens when the client connects).
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn ensure_request_key(&self) -> ChatResult<()> {
        self.inner.ensure_request_key().await
    }

    /// The message requests in the inbox, newest last (spec §3.3.1). Reading them contacts
    /// only this actor's own provider.
    ///
    /// # Errors
    ///
    /// If the inbox cannot be read.
    pub async fn list_dm_requests(&self) -> ChatResult<Vec<DmRequest>> {
        self.registry.list_requests().await
    }

    /// Accepts a request: the DM's host adds this actor's devices to its encryption group,
    /// the DM joins the DM list, and the sender is remembered as someone who may write
    /// directly. Returns the DM.
    ///
    /// # Errors
    ///
    /// If the request is unknown, or the host or the provider cannot be reached.
    pub async fn accept_dm_request(&self, request_id: &str) -> ChatResult<Channel> {
        let item = self.registry.request_item(request_id).await?;
        let host = self.registry.host(&item.host).await?;
        let channel: Channel = host
            .api
            .typed(
                Method::POST,
                &api_path!("/dms/{}/accept", item.channel_id),
                &[],
                None,
            )
            .await?;
        self.registry.adopt(&host, &channel).await;
        self.inner
            .api
            .call(
                Method::POST,
                &api_path!("/inbox/{}/accept", request_id),
                &[],
                None,
            )
            .await?;
        host.emit(super::events::Event::DmCreated(channel.clone()));
        Ok(channel)
    }

    /// Ignores a request (or takes that back): it stays in the list and raises no notification.
    /// The sender is not told.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn ignore_dm_request(&self, request_id: &str, ignored: bool) -> ChatResult<()> {
        self.inner
            .api
            .call(
                Method::PATCH,
                &api_path!("/inbox/{}", request_id),
                &[],
                Some(&json!({ "ignored": ignored })),
            )
            .await?;
        Ok(())
    }

    /// Blocks the sender of a request, and reports the request to the operator of this server
    /// if `report` is `Some` (it may be empty). The sender is not told.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn block_dm_request(&self, request_id: &str, report: Option<&str>) -> ChatResult<()> {
        let item = self.registry.request_item(request_id).await?;
        if let Some(note) = report {
            self.inner
                .api
                .call(
                    Method::POST,
                    &api_path!("/inbox/{}/report", request_id),
                    &[],
                    Some(&json!({ "note": note })),
                )
                .await?;
        }
        self.block(&item.from).await
    }

    /// Who may start a DM with this actor without a request.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn dm_settings(&self) -> ChatResult<DmSettings> {
        self.inner
            .api
            .typed(Method::GET, "/me/dm-settings", &[], None)
            .await
    }

    /// Sets who may start a DM without a request: `nobody`, `community` or `anyone`.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn set_dm_from(&self, dm_from: &str) -> ChatResult<DmSettings> {
        self.inner
            .api
            .typed(
                Method::PUT,
                "/me/dm-settings",
                &[],
                Some(&json!({ "dm_from": dm_from })),
            )
            .await
    }

    /// Sets whether members of the community may DM this actor without a request (`None`
    /// goes back to the default, which follows `dm_from`).
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn set_community_dms(
        &self,
        community_id: &str,
        allow: Option<bool>,
    ) -> ChatResult<DmSettings> {
        self.inner
            .api
            .typed(
                Method::PUT,
                &api_path!("/me/dm-settings/communities/{}", community_id),
                &[],
                Some(&json!({ "allow": allow })),
            )
            .await
    }
}
