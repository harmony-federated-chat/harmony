// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Finding people and DMs across servers (spec §3.3): the provider's inbox, starting a DM with
//! someone of another server, and picking the one DM of a pair when both hosts made one.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};

use super::client::ChatClient;
use super::error::{ChatError, ChatResult};
use super::events::Event;
use super::hosts::Registry;
use super::inner::{ClientStorage, Inner};
use super::model::{Channel, Paged, Space};

/// An item of the provider's inbox (§5.13): somebody started a DM with this actor.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct InboxItem {
    /// The item's ID, for deleting it.
    pub id: String,
    /// Who started the DM.
    pub from: String,
    /// `dm`, or `dm.request` for a message request (spec §3.3.1).
    pub kind: String,
    /// The domain of the host of the DM.
    pub host: String,
    /// The DM.
    pub channel_id: String,
    /// When the item arrived (ms).
    #[serde(default)]
    pub created_at: u64,
    /// `dm` or `group_dm`.
    #[serde(default = "default_channel_type")]
    pub channel_type: String,
    /// Whether the actor ignored the request.
    #[serde(default)]
    pub ignored: bool,
    /// The sealed first message of a `dm.request` (spec §4.3.8).
    #[serde(default)]
    pub request: Option<Value>,
    /// The sender's profile, for senders of the actor's own server.
    #[serde(default)]
    pub from_profile: Option<Value>,
}

fn default_channel_type() -> String {
    "dm".to_owned()
}

/// Whether the host an inbox item names is its sender's server or one in use.
fn may_connect(item: &InboxItem, in_use: &[String]) -> bool {
    domain_of(&item.from).is_ok_and(|d| d == item.host) || in_use.contains(&item.host)
}

/// Whether `host` is a domain with an optional port: the only thing that is shown or contacted.
fn is_address(host: &str) -> bool {
    host.len() <= 253 && harmony_core::fid::split_host(&host.to_ascii_lowercase()).is_ok()
}

/// The domain of a FID.
fn domain_of(fid: &str) -> ChatResult<&str> {
    fid.rsplit_once('@')
        .map(|(_, d)| d)
        .filter(|d| !d.is_empty())
        .ok_or_else(|| ChatError::protocol(format!("{fid:?} is not a FID")))
}

/// The one DM of each pair of actors (§3.3). When several `dm` channels connect the same two
/// actors, the one with the smallest ID (created first) is canonical; the others are hidden
/// unless they hold messages. Group DMs pass through. The result is sorted by ID.
#[must_use]
pub fn canonical_dms(dms: Vec<Channel>) -> Vec<Channel> {
    let pair = |c: &Channel| {
        let mut who = c.recipients.clone().unwrap_or_default();
        who.sort();
        who.join("|")
    };
    let mut oldest: BTreeMap<String, String> = BTreeMap::new();
    for c in dms.iter().filter(|c| c.kind == "dm") {
        let id = oldest.entry(pair(c)).or_insert_with(|| c.id.clone());
        if c.id < *id {
            c.id.clone_into(id);
        }
    }
    let mut out: Vec<Channel> = dms
        .into_iter()
        .filter(|c| {
            c.kind != "dm" || oldest.get(&pair(c)) == Some(&c.id) || c.last_message_id.is_some()
        })
        .collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out.dedup_by(|a, b| a.id == b.id);
    out
}

/// The `dm` of the pair `me` and `peer`, the canonical one, among `dms`.
fn canonical_with<'a>(dms: &'a [Channel], me: &str, peer: &str) -> Option<&'a Channel> {
    dms.iter()
        .filter(|c| {
            c.kind == "dm"
                && c.recipients.as_ref().is_some_and(|r| {
                    r.len() == 2 && r.iter().any(|f| f == me) && r.iter().any(|f| f == peer)
                })
        })
        .min_by(|a, b| a.id.cmp(&b.id))
}

/// A new group DM, and who in it could not be sent the request.
#[derive(Debug, Clone)]
pub struct NewGroup {
    /// The group.
    pub channel: Channel,
    /// Who was not asked. [`ChatClient::add_dm_recipient`] with one of them asks again.
    pub not_asked: Vec<String>,
}

impl<S: ClientStorage> Registry<S> {
    pub(crate) fn home_inner(&self) -> ChatResult<Arc<Inner<S>>> {
        self.connected(&self.home_domain)
            .ok_or_else(|| ChatError::protocol("the home connection is gone"))
    }

    /// The DMs `host` has for this actor, remembered for routing.
    async fn dms_on(&self, host: &Arc<Inner<S>>, with: Option<&str>) -> ChatResult<Vec<Channel>> {
        let query: Vec<(&str, String)> = with.map(|w| ("with", w.to_owned())).into_iter().collect();
        let mut page: Paged<Channel> = host.api.typed(Method::GET, "/dms", &query, None).await?;
        host.remember_all(&mut page.items);
        host.note_participants(&page.items).await;
        Ok(page.items)
    }

    /// The inbox, all pages.
    pub(crate) async fn inbox(&self) -> ChatResult<Vec<InboxItem>> {
        let home = self.home_inner()?;
        let mut items = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let query: Vec<(&str, String)> = after.iter().map(|a| ("after", a.clone())).collect();
            let page: Paged<InboxItem> =
                home.api.typed(Method::GET, "/inbox", &query, None).await?;
            // An older server takes any text as a host.
            items.extend(page.items.into_iter().filter(|i| is_address(&i.host)));
            match page.next.as_ref().and_then(Value::as_str) {
                Some(next) => after = Some(next.to_owned()),
                None => return Ok(items),
            }
        }
    }

    /// Remembers a DM that lives on another host: the space list keeps it across restarts.
    pub(crate) async fn adopt(&self, host: &Arc<Inner<S>>, channel: &Channel) {
        if let Err(err) = host.remember(channel) {
            tracing::warn!(%err, "not taking a DM");
            return;
        }
        if host.home {
            return;
        }
        let Ok(home) = self.home_inner() else {
            return;
        };
        if !crate::path::plain_id(&channel.id) {
            return;
        }
        let space = Space {
            key: format!("{}/{}", host.host, channel.id),
            host: host.host.clone(),
            kind: "dm".to_owned(),
            id: channel.id.clone(),
            ..Space::default()
        };
        let body = serde_json::to_value(&space).unwrap_or(Value::Null);
        let _ = home
            .api
            .call(
                Method::PUT,
                &api_path!("/me/spaces/{}", space.key),
                &[],
                Some(&body),
            )
            .await;
    }

    /// [`may_connect`], with the hosts in use now. `listed` keeps the hosts of the space list
    /// for a pass over the inbox: it is read once, when first needed. `None` if that failed:
    /// then nothing is known about the item.
    pub(crate) async fn may_connect_for(
        self: &Arc<Self>,
        item: &InboxItem,
        listed: &mut Option<Result<Vec<String>, ()>>,
    ) -> Option<bool> {
        let mut in_use = vec![self.home_domain.clone()];
        if self.connected(&item.host).is_some() {
            in_use.push(item.host.clone());
        }
        if may_connect(item, &in_use) {
            return Some(true);
        }
        if listed.is_none() {
            let read = self.spaces().await;
            *listed = Some(
                read.map(|spaces| spaces.into_iter().map(|s| s.host).collect())
                    .map_err(|err| tracing::warn!(%err, "reading the space list failed")),
            );
        }
        let hosts = listed.as_ref()?.as_ref().ok()?;
        Some(may_connect(item, hosts))
    }

    /// Reads the inbox: for every item, checks the DM on the named host (with an FSAT), adds
    /// it to the DM list and deletes the item (§5.13). An item whose host cannot be reached
    /// stays for the next time. Returns the DMs that were added.
    pub(crate) async fn process_inbox(self: &Arc<Self>) -> ChatResult<Vec<Channel>> {
        let _one_at_a_time = self.inbox_lock.lock().await;
        let home = self.home_inner()?;
        let mut added = Vec::new();
        // Hosts that did not answer in this pass: waited for once, not once for each item.
        let mut silent = HashSet::new();
        let mut listed = None;
        for item in self.inbox().await? {
            // Connecting shows the host our address and account, and an item only claims where
            // its DM is (§3.3): the sender's server, or one already in use. Any other is shown
            // as a request, so the actor decides.
            let ask = item.kind == "dm"
                && match self.may_connect_for(&item, &mut listed).await {
                    Some(follow) => !follow,
                    None => continue,
                };
            if item.kind == "dm.request" || ask {
                // A request waits in the inbox for the actor's answer. Nothing is fetched from
                // the sender's host or server until it is accepted (spec §3.3.1).
                let fresh = self
                    .requests_seen
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(item.id.clone());
                if fresh {
                    let request = self.read_request(&item).await;
                    home.emit(Event::DmRequest(request));
                }
                continue;
            }
            if item.kind == "dm" {
                if silent.contains(&item.host) {
                    continue;
                }
                let Ok(host) = self.host(&item.host).await else {
                    silent.insert(item.host.clone());
                    continue;
                };
                let dms = match self.dms_on(&host, Some(&item.from)).await {
                    Ok(dms) => dms,
                    Err(err) => {
                        if matches!(err, ChatError::Transport(_)) {
                            silent.insert(item.host.clone());
                        }
                        continue;
                    }
                };
                if let Some(mut channel) = dms.into_iter().find(|c| c.id == item.channel_id) {
                    // The provider let this sender skip the request: accept it for the actor.
                    if channel.request {
                        let path = api_path!("/dms/{}/accept", channel.id);
                        let Ok(accepted) = host.api.typed(Method::POST, &path, &[], None).await
                        else {
                            continue;
                        };
                        channel = accepted;
                    }
                    self.adopt(&host, &channel).await;
                    host.emit(Event::DmCreated(channel.clone()));
                    added.push(channel);
                }
            }
            let _ = home
                .api
                .call(Method::DELETE, &api_path!("/inbox/{}", item.id), &[], None)
                .await;
        }
        Ok(added)
    }

    /// Starts the background reading of the inbox, for the `ready` and `inbox.item` events.
    pub(crate) fn process_inbox_soon(self: &Arc<Self>) {
        let registry = Arc::clone(self);
        crate::rt::spawn(async move {
            if let Err(err) = registry.process_inbox().await {
                tracing::warn!(%err, "reading the inbox failed");
            }
        });
    }
}

impl<S: ClientStorage> ChatClient<S> {
    /// Posts an inbox item to the provider of `recipient`: the DM `channel_id` on `host` is
    /// for them (§5.13). The provider decides whether it is shown as a message request
    /// (§3.3.1).
    ///
    /// # Errors
    ///
    /// If the recipient's provider cannot be reached or refuses.
    pub async fn post_inbox(
        &self,
        recipient: &str,
        host: &str,
        channel_id: &str,
    ) -> ChatResult<()> {
        self.post_inbox_item(recipient, host, channel_id, "dm", None, None)
            .await
    }

    async fn post_inbox_item(
        &self,
        recipient: &str,
        host: &str,
        channel_id: &str,
        channel_type: &str,
        request: Option<Value>,
        provider: Option<Arc<Inner<S>>>,
    ) -> ChatResult<()> {
        let provider = match provider {
            Some(p) => p,
            None => self.registry.chat_provider_of(recipient).await?,
        };
        let mut body = json!({
            "kind": if request.is_some() { "dm.request" } else { "dm" },
            "host": host, "channel_id": channel_id, "channel_type": channel_type,
        });
        if let Some(r) = request {
            body["request"] = r;
        }
        provider
            .api
            .call(
                Method::POST,
                &api_path!("/inbox/{}", recipient),
                &[],
                Some(&body),
            )
            .await?;
        Ok(())
    }

    /// Tells the participants of a new or grown DM who have not accepted yet (§3.3.1): an inbox
    /// item to each one's provider, with `first` sealed to their request key if they have one.
    pub(crate) async fn announce_pending(&self, channel: &Channel) -> ChatResult<()> {
        self.announce(channel, None).await
    }

    /// [`Self::announce_pending`] with a first message.
    async fn announce(&self, channel: &Channel, first: Option<&str>) -> ChatResult<()> {
        for peer in channel.pending() {
            // Where discovery knows nothing, an actor of this server has its provider here.
            let provider = match self.registry.chat_provider_of(peer).await {
                Ok(p) => p,
                Err(_) if domain_of(peer)? == self.registry.home_domain => Arc::clone(&self.inner),
                Err(e) => return Err(e),
            };
            self.ask(channel, peer, provider, first).await?;
        }
        Ok(())
    }

    /// Sends `peer` the request for `channel` at their `provider`. The name it shows is the
    /// persona's when the actor presents one in this DM, else the profile's.
    async fn ask(
        &self,
        channel: &Channel,
        peer: &str,
        provider: Arc<Inner<S>>,
        first: Option<&str>,
    ) -> ChatResult<()> {
        let persona_name = channel.personas.get(&self.inner.me.fid).map(|c| {
            c.statement()
                .profile()
                .display_name()
                .map(str::to_owned)
        });
        // Where the DM is, which need not be this actor's server (a group someone else runs).
        let host = self.on(&channel.id).host.clone();
        let request = self
            .registry
            .seal_request(
                &provider,
                peer,
                &host,
                channel,
                first.unwrap_or_default(),
                persona_name.as_ref().map(Option::as_deref),
            )
            .await;
        self.post_inbox_item(
            peer,
            &host,
            &channel.id,
            &channel.kind,
            request,
            Some(provider),
        )
        .await
    }

    /// Where the request for a new DM with `peer` goes. Somebody of this server without a
    /// registered provider has it here; with `signed_in`, only if they signed in once.
    async fn request_provider(&self, peer: &str, signed_in: bool) -> ChatResult<Arc<Inner<S>>> {
        let home = domain_of(peer)? == self.registry.home_domain;
        match self.registry.chat_provider_of(peer).await {
            Ok(p) => Ok(p),
            // Discovery answers the same for any name: only an account has an ID-Cert.
            Err(_) if home && (!signed_in || self.registry.has_idcert(peer).await) => {
                Ok(Arc::clone(&self.inner))
            }
            Err(e) => Err(e),
        }
    }

    /// `POST /dms` with the ID in `body`. If the answer is lost, the DM may have been made all
    /// the same: it is looked up by that ID, so a second one is never made for it.
    pub(crate) async fn post_dm(&self, body: &Value, id: &str) -> ChatResult<Channel> {
        let posted = self
            .inner
            .api
            .typed(Method::POST, "/dms", &[], Some(body))
            .await;
        match posted {
            Ok(c) => Ok(c),
            Err(e) => {
                let listed = self.registry.dms_on(&self.inner, None).await;
                let made = listed.ok().and_then(|l| l.into_iter().find(|c| c.id == id));
                made.ok_or(e)
            }
        }
    }

    /// Remembers, or forgets, that the request for a one-to-one DM did not get out.
    fn owe(&self, channel_id: &str, owed: bool) {
        let mut unasked = self
            .registry
            .unasked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if owed {
            unasked.insert(channel_id.to_owned());
        } else {
            unasked.remove(channel_id);
        }
    }

    fn owes(&self, channel_id: &str) -> bool {
        self.registry
            .unasked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(channel_id)
    }

    /// Before a message in a DM whose request did not get out: sends the request, with the
    /// message in it.
    pub(super) async fn ask_again_if_owed(&self, channel_id: &str, text: &str) -> ChatResult<()> {
        if !self.owes(channel_id) {
            return Ok(());
        }
        let dms = self.registry.dms_on(&self.on(channel_id), None).await?;
        if let Some(channel) = dms.iter().find(|c| c.id == channel_id) {
            for peer in channel.pending() {
                let provider = self.request_provider(peer, false).await?;
                self.ask(channel, peer, provider, Some(text)).await?;
            }
        }
        self.owe(channel_id, false);
        Ok(())
    }

    /// Makes a DM and asks everyone who is not in it yet. Every recipient's provider is found
    /// first, so nothing is made if one cannot be asked. A request that fails afterwards does
    /// not stop the others: those are returned with their errors.
    pub(crate) async fn create_and_ask(
        &self,
        recipients: &[&str],
        name: Option<&str>,
        persona: Option<super::profiles::PersonaSigner<'_>>,
        first: Option<&str>,
        signed_in: bool,
    ) -> ChatResult<(Channel, Vec<(String, ChatError)>)> {
        let mut providers = BTreeMap::new();
        for &peer in recipients {
            if peer != self.inner.me.fid && !providers.contains_key(peer) {
                let provider = self.request_provider(peer, signed_in).await?;
                providers.insert(peer.to_owned(), provider);
            }
        }
        let channel = match persona {
            Some(sign) => self.create_dm_raw_as(recipients, name, sign).await?,
            None => self.create_dm_raw(recipients, name).await?,
        };
        let mut failed = Vec::new();
        for peer in channel.pending() {
            let asked = async {
                let provider = match providers.get(peer) {
                    Some(p) => Arc::clone(p),
                    None => self.request_provider(peer, false).await?,
                };
                self.ask(&channel, peer, provider, first).await
            };
            if let Err(e) = asked.await {
                failed.push((peer.clone(), e));
            }
        }
        if channel.kind == "dm" && !failed.is_empty() {
            self.owe(&channel.id, true);
        }
        Ok((channel, failed))
    }

    /// This actor's inbox, on the home server.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn list_inbox(&self) -> ChatResult<Vec<InboxItem>> {
        self.registry.inbox().await
    }

    /// Deletes an inbox item.
    ///
    /// # Errors
    ///
    /// On any API error.
    pub async fn delete_inbox(&self, id: &str) -> ChatResult<()> {
        self.inner
            .api
            .call(Method::DELETE, &api_path!("/inbox/{}", id), &[], None)
            .await?;
        Ok(())
    }

    /// Reads the inbox now and adds the DMs it names to the DM list. This also happens by
    /// itself when the client connects and when an inbox item arrives. Returns the new DMs.
    ///
    /// # Errors
    ///
    /// If the inbox cannot be read.
    pub async fn process_inbox(&self) -> ChatResult<Vec<Channel>> {
        self.registry.process_inbox().await
    }

    /// Starts a DM with `peer`, who may be on another server (§3.3). Finds the peer's chat
    /// provider by service discovery (core §7.2). Looks for an existing DM
    /// on the own provider and on the peer's provider and reuses the canonical one (smallest
    /// ID); otherwise creates it on the own provider and posts an inbox item to the peer. For
    /// someone who has not agreed to hear from this actor that is a message request (§3.3.1):
    /// the peer's devices join the DM when they accept.
    ///
    /// # Errors
    ///
    /// If the peer offers no chat provider or it cannot be reached (the peer cannot receive
    /// DMs), or on any API error.
    pub async fn start_dm(&self, peer: &str) -> ChatResult<Channel> {
        self.start_dm_with(peer, None, None).await
    }

    /// Like [`Self::start_dm`], with a first message and optionally a persona. A DM that is
    /// created presents `persona` from the first moment (spec §2.11.5). In a DM that exists
    /// already the message is sent too; if the peer has not accepted it, they are asked again,
    /// and if they asked, writing accepts (`persona` is set first in both cases, else the caller
    /// sets it with `set_dm_persona`). The first
    /// message travels twice: sealed to the peer's DM request key inside the request (§4.3.8),
    /// where they read it before they accept, and as the first message of the DM, which they can
    /// read once they have joined. The request shows the persona's name, not the root profile.
    ///
    /// # Errors
    ///
    /// As [`Self::start_dm`], and if the message cannot be sent.
    pub async fn start_dm_with(
        &self,
        peer: &str,
        persona: Option<super::profiles::PersonaSigner<'_>>,
        first: Option<&str>,
    ) -> ChatResult<Channel> {
        let me = self.inner.me.fid.clone();
        domain_of(peer)?;
        // Core §7.2: the peer's chat provider is where their home server says it is.
        let provider = self.registry.chat_provider_of(peer).await?;
        let peer_host = (!provider.home).then_some(Arc::clone(&provider));
        let mut known = self.registry.dms_on(&self.inner, Some(peer)).await?;
        if let Some(host) = &peer_host {
            known.extend(self.registry.dms_on(host, Some(&me)).await?);
        }
        if let Some(found) = canonical_with(&known, &me, peer) {
            let mut found = found.clone();
            let theirs = peer_host.as_ref().filter(|h| found.host == h.host);
            // Ours, and they have not accepted: what is written now goes with a new request.
            let asking = !found.request
                && found.pending().iter().any(|f| f == peer)
                && (first.is_some() || self.owes(&found.id));
            if (asking || found.request)
                && !found.personas.contains_key(&me)
                && let Some(sign) = persona
            {
                let cert = sign(&format!("dm:{}", found.id)).map_err(ChatError::protocol)?;
                let shown = self.set_dm_persona(&found.id, &cert).await?;
                found.personas = shown.personas;
            }
            // They asked first: writing to them is accepting it.
            if found.request && (theirs.is_some() || first.is_some()) {
                let at = theirs.unwrap_or(&self.inner);
                let path = api_path!("/dms/{}/accept", found.id);
                found = at.api.typed(Method::POST, &path, &[], None).await?;
                self.registry.adopt(at, &found).await;
            } else if let Some(host) = theirs {
                self.registry.adopt(host, &found).await;
            }
            if asking {
                self.ask(&found, peer, provider, first).await?;
                self.owe(&found.id, false);
            }
            if let Some(text) = first {
                self.send_text(&found.id, text).await?;
            }
            return Ok(found);
        }
        let created = self.create_dm_with(&[peer], None, persona, first).await?;
        let Some(host) = peer_host else {
            return Ok(created);
        };
        // The peer may have started one at the same time: the older one wins.
        let theirs = self.registry.dms_on(&host, Some(&me)).await?;
        known = vec![created.clone()];
        known.extend(theirs);
        match canonical_with(&known, &me, peer) {
            Some(older) if older.id != created.id => {
                let older = older.clone();
                self.registry.adopt(&host, &older).await;
                Ok(older)
            }
            _ => Ok(created),
        }
    }

    /// The existing one-to-one DM with `peer`, on this actor's server or the peer's, without
    /// creating anything (§3.3). `None` for someone this actor has no DM with yet.
    ///
    /// # Errors
    ///
    /// If the peer offers no chat provider or it cannot be reached, or on any API error.
    pub async fn find_dm(&self, peer: &str) -> ChatResult<Option<Channel>> {
        let me = self.inner.me.fid.clone();
        domain_of(peer)?;
        let provider = self.registry.chat_provider_of(peer).await?;
        let mut known = self.registry.dms_on(&self.inner, Some(peer)).await?;
        if !provider.home {
            known.extend(self.registry.dms_on(&provider, Some(&me)).await?);
        }
        let Some(found) = canonical_with(&known, &me, peer).cloned() else {
            return Ok(None);
        };
        if !provider.home && found.host == provider.host {
            self.registry.adopt(&provider, &found).await;
        }
        Ok(Some(found))
    }

    /// Every DM of this actor on every host, requests included (§3.3.1): those of the home
    /// server, those the space list names on other servers (their hosts are connected first),
    /// and those of any other connected host. A host that cannot be reached is skipped. `with`
    /// keeps only the DMs that include that actor. One DM per pair of actors, see
    /// [`canonical_dms`].
    ///
    /// # Errors
    ///
    /// If the home server's list, or the account's space list, cannot be read.
    pub async fn list_dms(&self, with: Option<&str>) -> ChatResult<Vec<Channel>> {
        let mut all = self.registry.dms_on(&self.inner, with).await?;
        let spaces = self.list_spaces().await?;
        let other_hosts: std::collections::BTreeSet<&str> = spaces
            .iter()
            .filter(|s| s.kind == "dm" && s.host != self.registry.home_domain)
            .map(|s| s.host.as_str())
            .collect();
        futures_util::future::join_all(other_hosts.into_iter().map(async |host| {
            let opened =
                crate::rt::timeout(std::time::Duration::from_secs(10), self.registry.host(host))
                    .await;
            if !matches!(opened, Ok(Ok(_))) {
                self.registry.host_silent(host, &spaces);
            }
        }))
        .await;
        for host in self.registry.all().into_iter().filter(|h| !h.home) {
            if let Ok(dms) = self.registry.dms_on(&host, with).await {
                all.extend(dms);
            }
        }
        Ok(canonical_dms(all))
    }

    /// The DM list of this actor: [`Self::list_dms`] without the requests, which wait in the
    /// requests list (§3.3.1).
    ///
    /// # Errors
    ///
    /// If the home server's list cannot be read.
    pub async fn all_dms(&self) -> ChatResult<Vec<Channel>> {
        let mut all = self.list_dms(None).await?;
        all.retain(|c| !c.request);
        Ok(all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dm(id: &str, who: [&str; 2], last: Option<&str>) -> Channel {
        serde_json::from_value(json!({
            "id": id, "type": "dm", "recipients": who, "last_message_id": last,
        }))
        .unwrap()
    }

    #[test]
    fn an_inbox_item_connects_only_to_the_senders_server_or_one_in_use() {
        let item = |host: &str| -> InboxItem {
            serde_json::from_value(json!({
                "id": "1", "from": "eve@e.test", "kind": "dm", "host": host, "channel_id": "2",
            }))
            .unwrap()
        };
        let in_use = ["a.test".to_owned()];
        assert!(may_connect(&item("e.test"), &in_use));
        assert!(may_connect(&item("a.test"), &in_use));
        assert!(!may_connect(&item("evil.test"), &in_use));
    }

    #[test]
    fn the_host_of_an_item_is_an_address() {
        assert!(is_address("a.test"));
        assert!(is_address("127.0.0.1:8080"));
        assert!(!is_address("a.test, call 123"));
        assert!(!is_address("http://a.test"));
        assert!(!is_address(&format!("{}test", "abcdefg.".repeat(32))));
    }

    #[test]
    fn the_oldest_dm_of_a_pair_wins_and_an_empty_duplicate_is_hidden() {
        let out = canonical_dms(vec![
            dm("02", ["b@y", "a@x"], None),
            dm("01", ["a@x", "b@y"], None),
            dm("03", ["a@x", "c@z"], None),
        ]);
        let ids: Vec<_> = out.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, ["01", "03"]);
    }

    #[test]
    fn a_duplicate_with_messages_stays_listed() {
        let out = canonical_dms(vec![
            dm("02", ["a@x", "b@y"], Some("m1")),
            dm("01", ["a@x", "b@y"], None),
        ]);
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn fids_have_a_domain() {
        assert_eq!(domain_of("bob@b.test").unwrap(), "b.test");
        assert!(domain_of("bob").is_err());
    }
}
