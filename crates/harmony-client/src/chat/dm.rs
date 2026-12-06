// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Finding people and DMs across servers (spec §3.3): the provider's inbox, starting a DM with
//! someone of another server, and picking the one DM of a pair when both hosts made one.

use std::collections::BTreeMap;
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
    /// `dm`.
    pub kind: String,
    /// The domain of the host of the DM.
    pub host: String,
    /// The DM.
    pub channel_id: String,
    /// When the item arrived (ms).
    #[serde(default)]
    pub created_at: u64,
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

impl<S: ClientStorage> Registry<S> {
    fn home_inner(&self) -> ChatResult<Arc<Inner<S>>> {
        self.connected(&self.home_domain)
            .ok_or_else(|| ChatError::protocol("the home connection is gone"))
    }

    /// The DMs `host` has for this actor, remembered for routing.
    async fn dms_on(&self, host: &Arc<Inner<S>>, with: Option<&str>) -> ChatResult<Vec<Channel>> {
        let query: Vec<(&str, String)> = with.map(|w| ("with", w.to_owned())).into_iter().collect();
        let page: Paged<Channel> = host.api.typed(Method::GET, "/dms", &query, None).await?;
        for c in &page.items {
            host.remember(c);
        }
        Ok(page.items)
    }

    /// The inbox, all pages.
    async fn inbox(&self) -> ChatResult<Vec<InboxItem>> {
        let home = self.home_inner()?;
        let mut items = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let query: Vec<(&str, String)> = after.iter().map(|a| ("after", a.clone())).collect();
            let page: Paged<InboxItem> =
                home.api.typed(Method::GET, "/inbox", &query, None).await?;
            items.extend(page.items);
            match page.next.as_ref().and_then(Value::as_str) {
                Some(next) => after = Some(next.to_owned()),
                None => return Ok(items),
            }
        }
    }

    /// Remembers a DM that lives on another host: the space list keeps it across restarts.
    async fn adopt(&self, host: &Arc<Inner<S>>, channel: &Channel) {
        host.remember(channel);
        if host.home {
            return;
        }
        let Ok(home) = self.home_inner() else {
            return;
        };
        let space = Space {
            key: format!("{}/{}", host.host, channel.id),
            host: host.host.clone(),
            kind: "dm".to_owned(),
            id: channel.id.clone(),
            ..Space::default()
        };
        let key = space.key.replace('/', "%2F");
        let body = serde_json::to_value(&space).unwrap_or(Value::Null);
        let _ = home
            .api
            .call(Method::PUT, &format!("/me/spaces/{key}"), &[], Some(&body))
            .await;
    }

    /// Reads the inbox: for every item, checks the DM on the named host (with an FSAT), adds
    /// it to the DM list and deletes the item (§5.13). An item whose host cannot be reached
    /// stays for the next time. Returns the DMs that were added.
    pub(crate) async fn process_inbox(self: &Arc<Self>) -> ChatResult<Vec<Channel>> {
        let _one_at_a_time = self.inbox_lock.lock().await;
        let home = self.home_inner()?;
        let mut added = Vec::new();
        for item in self.inbox().await? {
            if item.kind == "dm" {
                let Ok(host) = self.host(&item.host).await else {
                    continue;
                };
                let Ok(dms) = self.dms_on(&host, Some(&item.from)).await else {
                    continue;
                };
                if let Some(channel) = dms.into_iter().find(|c| c.id == item.channel_id) {
                    self.adopt(&host, &channel).await;
                    host.emit(Event::DmCreated(channel.clone()));
                    added.push(channel);
                }
            }
            let _ = home
                .api
                .call(Method::DELETE, &format!("/inbox/{}", item.id), &[], None)
                .await;
        }
        Ok(added)
    }

    /// Starts the background reading of the inbox, for the `ready` and `inbox.item` events.
    pub(crate) fn process_inbox_soon(self: &Arc<Self>) {
        let registry = Arc::clone(self);
        tokio::spawn(async move {
            if let Err(err) = registry.process_inbox().await {
                tracing::warn!(%err, "reading the inbox failed");
            }
        });
    }
}

impl<S: ClientStorage> ChatClient<S> {
    /// Posts an inbox item to the provider of `recipient`: the DM `channel_id` on `host` is
    /// for them (§5.13).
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
        let provider = self.registry.chat_provider_of(recipient).await?;
        provider
            .api
            .call(
                Method::POST,
                &format!("/inbox/{recipient}"),
                &[],
                Some(&json!({ "kind": "dm", "host": host, "channel_id": channel_id })),
            )
            .await?;
        Ok(())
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
            .call(Method::DELETE, &format!("/inbox/{id}"), &[], None)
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
    /// ID); otherwise creates it on the own provider and posts an inbox item to the peer.
    ///
    /// # Errors
    ///
    /// If the peer offers no chat provider or it cannot be reached (the peer cannot receive
    /// DMs), or on any API error.
    pub async fn start_dm(&self, peer: &str) -> ChatResult<Channel> {
        self.start_dm_with(peer, None).await
    }

    /// Like [`Self::start_dm`], presenting a persona in a DM it creates from the first moment
    /// (spec §2.11.5). A DM that exists already is returned as it is: the caller sets the persona
    /// on it with `set_dm_persona`.
    ///
    /// # Errors
    ///
    /// As [`Self::start_dm`].
    pub async fn start_dm_with(
        &self,
        peer: &str,
        persona: Option<super::profiles::PersonaSigner<'_>>,
    ) -> ChatResult<Channel> {
        let me = self.inner.me.fid.clone();
        domain_of(peer)?;
        // Core §7.2: the peer's chat provider is where their home server says it is.
        let provider = self.registry.chat_provider_of(peer).await?;
        let peer_host = (!provider.home).then_some(provider);
        let mut known = self.registry.dms_on(&self.inner, Some(peer)).await?;
        if let Some(host) = &peer_host {
            known.extend(self.registry.dms_on(host, Some(&me)).await?);
        }
        if let Some(found) = canonical_with(&known, &me, peer) {
            let found = found.clone();
            if let Some(host) = &peer_host
                && found.host == host.host
            {
                self.registry.adopt(host, &found).await;
            }
            return Ok(found);
        }
        let created = match persona {
            Some(sign) => self.create_dm_as(&[peer], None, sign).await?,
            None => self.create_dm(&[peer], None).await?,
        };
        let Some(host) = peer_host else {
            return Ok(created);
        };
        self.post_inbox(peer, &self.registry.home_domain, &created.id)
            .await?;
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

    /// All the DMs of this actor: those of the home server, those the space list names on
    /// other servers (their hosts are connected first), and those of any other connected
    /// host. One DM per pair of actors, see [`canonical_dms`].
    ///
    /// # Errors
    ///
    /// If the home server's list cannot be read.
    pub async fn all_dms(&self) -> ChatResult<Vec<Channel>> {
        let mut all = self.registry.dms_on(&self.inner, None).await?;
        let spaces = self.list_spaces().await.unwrap_or_default();
        for space in spaces
            .iter()
            .filter(|s| s.kind == "dm" && s.host != self.registry.home_domain)
        {
            let _ = self.registry.host(&space.host).await;
        }
        for host in self.registry.all().into_iter().filter(|h| !h.home) {
            if let Ok(dms) = self.registry.dms_on(&host, None).await {
                all.extend(dms);
            }
        }
        Ok(canonical_dms(all))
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
