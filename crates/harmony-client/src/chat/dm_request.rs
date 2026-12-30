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
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use harmony_e2ee::E2eeError;
use harmony_e2ee::dm_request::{RequestKeyStatement, SealedRequest, seal};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::client::{ChatClient, MessageQuery};
use super::dm::InboxItem;
use super::error::{ChatError, ChatErrorCode, ChatResult};
use super::hosts::Registry;
use super::inner::{ClientStorage, Inner};
use super::message::Message;
use super::model::Channel;

/// How often a certificate or approval lookup that is still being fetched is retried.
const CERT_TRIES: u32 = 25;

/// How long a device that lacks the private half of the published DM request key waits for
/// another one to send it.
static KEY_WAIT_MS: AtomicU64 = AtomicU64::new(600_000);
/// How often a device replaces a published key for the same reason at most.
const REPLACE_EVERY_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// When this device replaced a published key, by reason.
const REPLACED: &str = "request-key-replaced/";

/// Changes how long a device waits for the private half of the DM request key; for tests only.
#[doc(hidden)]
pub fn set_request_key_wait(wait: Duration) {
    let ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
    KEY_WAIT_MS.store(ms, Ordering::Relaxed);
}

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

/// The text of an accepted request, kept on this device until the message itself is readable
/// (spec §3.3.1). Unverified text, like the request's: show it plain and load nothing from it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RequestText {
    /// The inbox item's ID.
    pub request_id: String,
    /// The sender.
    pub from: String,
    /// The text.
    pub text: String,
    /// When the sender sent it (ms).
    pub sent_at: u64,
    /// When the request arrived (ms).
    pub requested_at: u64,
}

/// The store's records of [`RequestText`]s, one per DM.
const TEXTS: &str = "request-text/";

/// How much earlier than the request its message may be.
const TEXT_SLACK_MS: u64 = 60_000;

/// How long after the request an edited message still counts as the one of its text.
const EDITED_WITHIN_MS: u64 = 5 * 60_000;

/// How long a text is kept at most.
const TEXT_KEPT_MS: u64 = 30 * 86_400_000;

/// The text to keep of an accepted request; none if it carries none.
fn text_to_keep(r: DmRequest, now: u64) -> Option<RequestText> {
    // A group DM seals an empty text.
    let m = r.message.filter(|m| !m.text.is_empty())?;
    Some(RequestText {
        request_id: r.id,
        from: r.from,
        text: m.text,
        // The sender chooses it: never later than the request.
        sent_at: m.sent_at.min(r.created_at).min(now),
        requested_at: r.created_at,
    })
}

/// A readable message, as far as the kept texts care.
struct Readable<'a> {
    author: &'a str,
    created_at: u64,
    text: &'a str,
    edited: bool,
}

/// Removes the texts whose message is among `messages`: one with the same text, or one edited
/// since it was sent at about the time of the request. Each message takes one text at most.
/// Says whether any was removed.
fn drop_read(texts: &mut Vec<RequestText>, messages: &[Readable<'_>]) -> bool {
    let before = texts.len();
    let mut taken = vec![false; messages.len()];
    texts.retain(|t| {
        let since = t.requested_at.min(t.sent_at).saturating_sub(TEXT_SLACK_MS);
        let edited_until = t.requested_at.saturating_add(EDITED_WITHIN_MS);
        let found = (messages.iter().zip(&taken)).position(|(m, taken)| {
            !taken
                && m.author == t.from
                && m.created_at >= since
                && (m.text == t.text || (m.edited && m.created_at <= edited_until))
        });
        if let Some(i) = found {
            taken[i] = true;
        }
        found.is_none()
    });
    texts.len() != before
}

/// Whether a kept text is too old: its message may have been deleted before it was read.
fn expired(t: &RequestText, now: u64) -> bool {
    now.saturating_sub(t.requested_at) > TEXT_KEPT_MS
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
    /// key. Devices still waiting for approval publish nothing. A published key that is of no use
    /// is replaced ([`Self::mend_request_key`]).
    pub(crate) async fn ensure_request_key(self: &Arc<Self>) -> ChatResult<()> {
        if !self.home || self.is_waiting() {
            return Ok(());
        }
        if let Some(published) = self.published_request_key().await? {
            self.keep_request_key(&published).await?;
            self.mend_request_key_soon();
            return Ok(());
        }
        let (statement, saved) = {
            let mut engine = self.engine.lock().await;
            // One that could not be published is published again, not replaced.
            let statement = match engine.unpublished_request_key()? {
                Some(statement) => statement,
                None => engine.rotate_request_key(&*self.resolver)?.statement,
            };
            (statement, Self::save_for_good(&engine))
        };
        saved.await?;
        match self.publish_request_key(&statement, None).await {
            Ok(()) => {
                self.note_request_key_published(&statement).await?;
                self.share_request_key().await
            }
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

    /// Looks after the published key in the background. A later call starts the wait anew: after a
    /// time without a connection the key may be among what is delivered now.
    fn mend_request_key_soon(self: &Arc<Self>) {
        let this = Arc::clone(self);
        let turn = this.mended.fetch_add(1, Ordering::SeqCst) + 1;
        super::life::spawn(&self.life, async move {
            if let Err(err) = this.mend_request_key(turn).await {
                tracing::warn!(%err, "replacing the DM request key failed");
            }
        });
    }

    /// Replaces the published key (spec §4.3.8) at once if its statement does not verify, since
    /// nobody can seal a request to it then, and after a while if this device still lacks the
    /// private half. Each at most once a week, the first per signing session: two devices that
    /// each take the other for revoked would go on forever.
    async fn mend_request_key(self: &Arc<Self>, turn: u64) -> ChatResult<()> {
        let lacking = {
            let _one = self.mending.lock().await;
            let Some(published) = self.published_request_key().await? else {
                return Ok(());
            };
            let held = (self.engine.lock().await).holds_request_key(&published.key_id)?;
            if self.request_key_is_broken(&published).await {
                if held && published.session_id == self.me.session_id {
                    // Its certificate is a newer one by now: the key is as good as before.
                    let statement = self.engine.lock().await.request_key_statement()?;
                    if let Some(st) = statement.filter(|st| st.key_id == published.key_id) {
                        return self.publish_request_key(&st, None).await;
                    }
                }
                return (self.replace_request_key(&published, &published.session_id)).await;
            }
            if held {
                return Ok(());
            }
            published.key_id
        };
        crate::rt::sleep(Duration::from_millis(KEY_WAIT_MS.load(Ordering::Relaxed))).await;
        let _one = self.mending.lock().await;
        if self.mended.load(Ordering::SeqCst) != turn || self.is_waiting() {
            return Ok(());
        }
        let Some(published) = self.published_request_key().await? else {
            return Ok(());
        };
        let could_have_it = {
            let engine = self.engine.lock().await;
            engine.in_personal_group() && !engine.holds_request_key(&published.key_id)?
        };
        // Another key than before has its own time to arrive, from the next connection on.
        if could_have_it && published.key_id == lacking {
            self.replace_request_key(&published, "").await?;
        }
        Ok(())
    }

    /// Whether others cannot verify the published key either. Not if that cannot be told.
    async fn request_key_is_broken(&self, published: &RequestKeyStatement) -> bool {
        let mut failed = false;
        for _ in 0..CERT_TRIES {
            let checked = (self.engine.lock().await).verify_request_key(
                published,
                &self.me.fid,
                &*self.resolver,
            );
            match checked {
                Ok(()) => return false,
                Err(E2eeError::CertPending) => {}
                Err(err) if failed => {
                    tracing::warn!(%err, "the published DM request key does not verify");
                    return true;
                }
                // What is remembered may be from before its device was approved.
                Err(_) => {
                    failed = true;
                    if let Ok(fid) = self.me.fid.parse() {
                        self.resolver.forget_approvals(&fid);
                    }
                }
            }
            crate::rt::sleep(Duration::from_millis(200)).await;
        }
        false
    }

    /// Puts a new key in place of `published`, if it is still the published one and this device
    /// did not do so for the same `reason` within a week.
    async fn replace_request_key(
        self: &Arc<Self>,
        published: &RequestKeyStatement,
        reason: &str,
    ) -> ChatResult<()> {
        let note = format!("{REPLACED}{reason}");
        let (statement, saved) = {
            let mut engine = self.engine.lock().await;
            let now = super::now_ms();
            for (key, raw) in engine.storage().scan(REPLACED)? {
                let at = std::str::from_utf8(&raw).ok().and_then(|t| t.parse().ok());
                if at.is_none_or(|at: u64| at > now || now - at >= REPLACE_EVERY_MS) {
                    engine.storage().delete(&key)?;
                }
            }
            if engine.storage().get(&note)?.is_some() {
                return Ok(());
            }
            engine.storage().put(&note, now.to_string().as_bytes())?;
            let update = engine.rotate_request_key(&*self.resolver)?;
            (update.statement, Self::save_for_good(&engine))
        };
        saved.await?;
        let done = self
            .publish_request_key(&statement, Some(&published.key_id))
            .await;
        if let Err(err) = done {
            {
                let engine = self.engine.lock().await;
                engine.storage().delete(&note)?;
                Self::save(&engine);
            }
            // Another device was quicker, or the server does not know `replaces`.
            if err.code() == Some(&ChatErrorCode::AlreadyExists) {
                if let Some(now) = self.published_request_key().await? {
                    self.keep_request_key(&now).await?;
                }
                return Ok(());
            }
            return Err(err);
        }
        self.note_request_key_published(&statement).await?;
        self.share_request_key().await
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

    /// Takes the published key as the current one here. Nothing changes while its statement
    /// does not verify ([`Self::mend_request_key`] replaces such a key).
    async fn keep_request_key(&self, published: &RequestKeyStatement) -> ChatResult<()> {
        for _ in 0..CERT_TRIES {
            {
                let engine = self.engine.lock().await;
                match engine.keep_request_key(published, &*self.resolver) {
                    Ok(()) => {
                        Self::save(&engine);
                        return Ok(());
                    }
                    Err(E2eeError::CertPending) => {}
                    Err(err) => {
                        tracing::warn!(%err, "the published DM request key is not taken");
                        return Ok(());
                    }
                }
            }
            crate::rt::sleep(Duration::from_millis(200)).await;
        }
        Ok(())
    }

    async fn note_request_key_published(&self, statement: &RequestKeyStatement) -> ChatResult<()> {
        let engine = self.engine.lock().await;
        engine.request_key_published(&statement.key_id)?;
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

    /// Publishes a key; `replaces` names the published one whose place it takes.
    async fn publish_request_key(
        &self,
        statement: &RequestKeyStatement,
        replaces: Option<&str>,
    ) -> ChatResult<()> {
        let mut body = json!({ "statement": statement });
        if let Some(id) = replaces {
            body["replaces"] = json!(id);
        }
        self.api
            .call(Method::PUT, "/me/request-key", &[], Some(&body))
            .await
            .map(|_| ())
    }
}

impl<S: ClientStorage> Registry<S> {
    /// The requests in the inbox, opened.
    pub(crate) async fn list_requests(self: &Arc<Self>) -> ChatResult<Vec<DmRequest>> {
        let mut out = Vec::new();
        let mut listed = None;
        for item in &self.inbox().await? {
            // A `dm` item whose host is not followed unasked waits like a request (§3.3).
            if item.kind == "dm.request"
                || (item.kind == "dm"
                    && self.may_connect_for(item, &mut listed).await == Some(false))
            {
                out.push(self.read_request(item).await);
            }
        }
        Ok(out)
    }

    /// The inbox item `id` of a request.
    pub(crate) async fn request_item(&self, id: &str) -> ChatResult<InboxItem> {
        self.inbox()
            .await?
            .into_iter()
            .find(|i| i.id == id && matches!(i.kind.as_str(), "dm.request" | "dm"))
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
        host: &str,
        channel: &Channel,
        text: &str,
        persona: Option<&harmony_core::persona::PersonaProfile>,
    ) -> Option<Value> {
        let statement = self.verified_request_key(provider, peer).await?;
        // A persona's name, or none, never the root profile's, when the actor presents one.
        let name = match persona {
            Some(p) => p.display_name().map(str::to_owned),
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
                    host,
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
        let mut avatar = item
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
                // The sealed name wins: a server that hosts neither the DM nor the persona
                // adds the account's profile. A picture goes only with the same name.
                if payload.display_name.is_none() || payload.display_name != display_name {
                    avatar = None;
                }
                display_name.clone_from(&payload.display_name);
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
    /// The texts of the accepted requests of a DM whose messages are not readable on this
    /// device yet, the oldest first. It looks at the newest messages for them.
    ///
    /// # Errors
    ///
    /// If the local store fails.
    pub async fn request_texts(&self, channel_id: &str) -> ChatResult<Vec<RequestText>> {
        let now = super::now_ms();
        self.drop_request_texts(channel_id, |t| expired(t, now))
            .await;
        let kept = self.stored_request_texts(channel_id).await?;
        if kept.is_empty() {
            return Ok(kept);
        }
        // Listing drops what has become readable. Without the host the texts stay.
        let _ = self
            .list_messages(channel_id, &MessageQuery::default())
            .await;
        self.stored_request_texts(channel_id).await
    }

    async fn stored_request_texts(&self, channel_id: &str) -> ChatResult<Vec<RequestText>> {
        let engine = self.inner.engine.lock().await;
        let raw = engine
            .storage()
            .get(&format!("{TEXTS}{channel_id}"))
            .map_err(ChatError::crypto)?;
        Ok(raw
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default())
    }

    /// Adds the texts of `requests` to the ones kept for their DM. A failure is logged only.
    async fn keep_request_texts(&self, channel_id: &str, requests: Vec<DmRequest>) {
        let mut texts = self
            .stored_request_texts(channel_id)
            .await
            .unwrap_or_default();
        for r in requests {
            if let Some(t) = text_to_keep(r, super::now_ms()) {
                texts.retain(|k| k.request_id != t.request_id);
                texts.push(t);
            }
        }
        if !texts.is_empty() {
            texts.sort_by_key(|t| t.sent_at);
            self.store_request_texts(channel_id, &texts).await;
        }
    }

    async fn store_request_texts(&self, channel_id: &str, texts: &[RequestText]) {
        let key = format!("{TEXTS}{channel_id}");
        let saved = {
            let engine = self.inner.engine.lock().await;
            let done = if texts.is_empty() {
                engine.storage().delete(&key)
            } else {
                match serde_json::to_vec(texts) {
                    Ok(raw) => engine.storage().put(&key, &raw),
                    Err(_) => return,
                }
            };
            if let Err(err) = done {
                tracing::warn!(%err, "cannot keep the text of a request");
                return;
            }
            Inner::save_for_good(&engine)
        };
        let _ = saved.await;
    }

    /// Drops the texts of a DM for which `gone` says so.
    pub(super) async fn drop_request_texts(
        &self,
        channel_id: &str,
        gone: impl Fn(&RequestText) -> bool,
    ) {
        let Ok(mut texts) = self.stored_request_texts(channel_id).await else {
            return;
        };
        let before = texts.len();
        texts.retain(|t| !gone(t));
        if texts.len() != before {
            self.store_request_texts(channel_id, &texts).await;
        }
    }

    /// Drops the texts of requests whose message is among `messages`.
    pub(super) async fn drop_read_request_texts(&self, channel_id: &str, messages: &[Message]) {
        let Ok(mut texts) = self.stored_request_texts(channel_id).await else {
            return;
        };
        let readable: Vec<Readable<'_>> = messages
            .iter()
            .filter_map(|m| {
                Some(Readable {
                    author: &m.author,
                    created_at: m.created_at,
                    text: m.text()?,
                    edited: m.edited,
                })
            })
            .collect();
        if drop_read(&mut texts, &readable) {
            self.store_request_texts(channel_id, &texts).await;
        }
    }

    /// Drops the texts of every request of `from`.
    pub(super) async fn drop_request_texts_from(&self, from: &str) {
        let Ok(keys) = self.inner.engine.lock().await.storage().scan(TEXTS) else {
            return;
        };
        for (key, _) in keys {
            if let Some(channel_id) = key.strip_prefix(TEXTS) {
                self.drop_request_texts(channel_id, |t| t.from == from)
                    .await;
            }
        }
    }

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
        // No reading of the inbox meanwhile: once the DM's host is connected, one would follow
        // the item and delete it before the consent is stored.
        let _inbox = self.registry.inbox_lock.lock().await;
        let item = self.registry.request_item(request_id).await?;
        // Read now: the items, and the sealed texts with them, are deleted below.
        let mut requests = Vec::new();
        for i in self.registry.inbox().await.unwrap_or_default() {
            if i.kind == "dm.request" && i.channel_id == item.channel_id && i.from == item.from {
                requests.push(self.registry.read_request(&i).await);
            }
        }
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
        self.keep_request_texts(&item.channel_id, requests).await;
        // Before the DM is listed: from then on other devices follow the item, too.
        let consent = self
            .inner
            .api
            .call(
                Method::POST,
                &api_path!("/inbox/{}/accept", request_id),
                &[],
                None,
            )
            .await;
        self.registry.adopt(&host, &channel).await;
        // A reading of the inbox that just followed the item has deleted it: the DM is open.
        match consent {
            Err(ChatError::Api { status: 404, .. }) => {}
            other => {
                other?;
            }
        }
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

#[cfg(test)]
mod text_tests {
    use super::*;

    const AT: u64 = 1_000_000_000_000;

    fn request(id: &str, text: &str, sent_at: u64) -> DmRequest {
        DmRequest {
            id: id.into(),
            from: "bob@b.test".into(),
            host: "b.test".into(),
            channel_id: "c".into(),
            channel_type: "dm".into(),
            created_at: AT,
            ignored: false,
            display_name: None,
            avatar: None,
            message: Some(RequestMessage {
                text: text.into(),
                sent_at,
                signature_checked: false,
            }),
        }
    }

    fn message(text: &str, created_at: u64, edited: bool) -> Readable<'_> {
        Readable {
            author: "bob@b.test",
            created_at,
            text,
            edited,
        }
    }

    #[test]
    fn the_time_a_sender_claims_is_bounded() {
        let t = text_to_keep(request("r", "hi", u64::MAX), AT + 5).unwrap();
        assert_eq!(t.sent_at, AT);
        let t = text_to_keep(request("r", "hi", u64::MAX), AT - 5).unwrap();
        assert_eq!(t.sent_at, AT - 5);
    }

    #[test]
    fn an_empty_text_is_not_kept() {
        assert!(text_to_keep(request("r", "", AT), AT).is_none());
    }

    #[test]
    fn only_the_message_itself_takes_a_text_away() {
        let kept = |id, text| text_to_keep(request(id, text, AT), AT).unwrap();
        let mut texts = vec![kept("1", "first"), kept("2", "second")];
        let late = AT + 3_600_000;
        assert!(!drop_read(&mut texts, &[message("another", late, false)]));
        assert!(!drop_read(&mut texts, &[message("changed", late, true)]));
        assert!(drop_read(&mut texts, &[message("second", late, false)]));
        assert_eq!(texts.len(), 1);
        assert_eq!(texts[0].text, "first");
        assert!(drop_read(
            &mut texts,
            &[message("changed", AT + 1000, true)]
        ));
        assert_eq!(texts, []);
    }

    #[test]
    fn one_message_takes_one_text() {
        let kept = |id| text_to_keep(request(id, "hi", AT), AT).unwrap();
        let mut texts = vec![kept("1"), kept("2")];
        assert!(drop_read(&mut texts, &[message("hi", AT, false)]));
        assert_eq!(texts.len(), 1);
    }

    #[test]
    fn a_text_goes_after_thirty_days() {
        let t = text_to_keep(request("r", "hi", AT), AT).unwrap();
        let day = 86_400_000;
        assert!(!expired(&t, AT + 29 * day));
        assert!(expired(&t, AT + 31 * day));
    }
}
