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
    /// Whether this DM is still a message request (spec §3.3.1): the actor has not accepted it,
    /// or somebody in it has not. Read receipts, typing and presence do not apply while it is.
    #[must_use]
    pub fn is_request(&self) -> bool {
        self.request || !self.pending_recipients.is_empty()
    }
}

fn is_not_found(err: &ChatError) -> bool {
    err.code() == Some(&ChatErrorCode::NotFound)
}

impl<S: ClientStorage> Inner<S> {
    /// Publishes this actor's DM request key if it has none or a newer one than the published
    /// one (spec §4.3.8). Called by the home connection when it is ready. Devices still waiting
    /// for approval publish nothing.
    pub(crate) async fn ensure_request_key(&self) -> ChatResult<()> {
        if !self.home || self.is_waiting() {
            return Ok(());
        }
        let published: Option<RequestKeyStatement> = match self
            .api
            .get(&format!("/actors/{}/request-key", self.me.fid))
            .await
        {
            Ok(v) => serde_json::from_value(v["statement"].clone()).ok(),
            Err(e) if is_not_found(&e) => None,
            Err(e) => return Err(e),
        };
        let mut engine = self.engine.lock().await;
        let mine = engine.request_key().map_err(ChatError::crypto)?;
        let (statement, messages) = match (&mine, &published) {
            (Some(k), Some(p)) if p.key_id >= k.key_id => return Ok(()),
            (Some(_), _) => (
                engine
                    .request_key_statement()
                    .map_err(ChatError::crypto)?
                    .ok_or_else(|| ChatError::protocol("the request key is gone"))?,
                Vec::new(),
            ),
            // Another device made the published key: its device sync brings it here.
            (None, Some(_)) => return Ok(()),
            (None, None) => {
                let update = engine.rotate_request_key().map_err(ChatError::crypto)?;
                (update.statement, update.messages)
            }
        };
        Self::save(&engine);
        drop(engine);
        self.publish_request_key(&statement).await?;
        for m in &messages {
            self.post_app(m).await?;
        }
        Ok(())
    }

    /// Makes a new request key and publishes it, after a device of the actor was removed
    /// (spec §4.3.8).
    pub(crate) async fn rotate_request_key(&self) -> ChatResult<()> {
        if !self.home || self.is_waiting() {
            return Ok(());
        }
        let update = {
            let mut engine = self.engine.lock().await;
            let update = engine.rotate_request_key().map_err(ChatError::crypto)?;
            Self::save(&engine);
            update
        };
        self.publish_request_key(&update.statement).await?;
        for m in &update.messages {
            self.post_app(m).await?;
        }
        Ok(())
    }

    async fn publish_request_key(&self, statement: &RequestKeyStatement) -> ChatResult<()> {
        let body = json!({ "statement": statement });
        match self
            .api
            .call(Method::PUT, "/me/request-key", &[], Some(&body))
            .await
        {
            // A newer key is already published: ours is not the one to use.
            Err(ChatError::Api {
                code: ChatErrorCode::AlreadyExists,
                ..
            }) => Ok(()),
            other => other.map(|_| ()),
        }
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
            .get(&format!("/actors/{peer}/request-key"))
            .await
            .ok()?;
        let statement: RequestKeyStatement = serde_json::from_value(v["statement"].clone()).ok()?;
        for _ in 0..CERT_TRIES {
            match statement.verify(peer, &*self.resolver, super::now_ms()) {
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
                    &format!("/actors/{}/profile", self.me.fid),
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
                &format!("/dms/{}/accept", item.channel_id),
                &[],
                None,
            )
            .await?;
        self.registry.adopt(&host, &channel).await;
        self.inner
            .api
            .call(
                Method::POST,
                &format!("/inbox/{request_id}/accept"),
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
                &format!("/inbox/{request_id}"),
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
                    &format!("/inbox/{request_id}/report"),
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
                &format!("/me/dm-settings/communities/{community_id}"),
                &[],
                Some(&json!({ "allow": allow })),
            )
            .await
    }
}
