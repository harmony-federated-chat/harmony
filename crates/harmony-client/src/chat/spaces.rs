// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Communities of other servers: their entries in the account's space list (§5.2), by which a
//! client finds those servers again, and the servers that do not answer.

use std::collections::HashMap;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::error::{ChatError, ChatResult};
use super::events::{Event, HostEvent, ToApp};
use super::hosts::Registry;
use super::inner::{ClientStorage, Inner};
use super::model::{Community, CommunityView, Paged, Space};

/// The first pause before trying again; it doubles up to [`RETRY_MAX`].
const RETRY_FIRST: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(60);
/// How long a server may take to answer before it counts as not answering.
const ANSWER: Duration = Duration::from_secs(10);

/// A server that does not answer, with the communities of it the account is in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnavailableHost {
    /// The server's domain.
    pub host: String,
    /// The communities the space list names on it.
    pub community_ids: Vec<String>,
}

/// What is still to be done about the space list and about servers that do not answer.
#[derive(Default)]
pub(crate) struct SpaceState {
    /// Entries still to be written (`true`) or removed, by key.
    unwritten: std::sync::Mutex<HashMap<String, (String, String, bool)>>,
    /// Whether a task is already trying them again.
    retrying: std::sync::atomic::AtomicBool,
    /// One write at a time: each reads the list, then changes it.
    writing: tokio::sync::Mutex<()>,
    /// The servers that do not answer, with their communities.
    down: std::sync::Mutex<HashMap<String, Vec<String>>>,
}

fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether the server refused a request in a way that asking again does not change.
fn refused_for_good(err: &ChatError) -> bool {
    matches!(
        err,
        ChatError::Api {
            status: 400..=499,
            ..
        }
    ) && !matches!(
        err,
        ChatError::Api {
            status: 401 | 408 | 409 | 429,
            ..
        }
    )
}

/// Whether a server refused because an administrator closed the community.
fn is_closed(err: &ChatError) -> bool {
    matches!(err, ChatError::Api { details, .. } if details["permission"] == "CLOSED")
}

/// The community IDs the space list names on `host`.
fn named_on<'a>(spaces: &'a [Space], host: &'a str) -> impl Iterator<Item = &'a str> {
    spaces
        .iter()
        .filter(move |s| s.kind == "community" && s.host == host)
        .map(|s| s.id.as_str())
}

impl<S: ClientStorage> Registry<S> {
    pub(super) async fn spaces(self: &Arc<Self>) -> ChatResult<Vec<Space>> {
        let mut page: Paged<Space> = self
            .home_inner()?
            .api
            .typed(Method::GET, "/me/spaces", &[], None)
            .await?;
        self.name_spaces(&mut page.items);
        Ok(page.items)
    }

    /// Puts community `id` of `host` into the space list (`add`) or takes it out. A write that
    /// fails is tried again for as long as the client lives; it never fails the caller.
    pub(crate) async fn list_community(self: &Arc<Self>, host: &str, id: &str, add: bool) {
        if !crate::path::plain_id(id) {
            tracing::warn!(%host, "a server names a community by something that is not an ID");
            return;
        }
        lock(&self.space.unwritten).insert(
            format!("{host}/{id}"),
            (host.to_owned(), id.to_owned(), add),
        );
        let written = crate::rt::timeout(ANSWER, self.write_spaces()).await;
        if !matches!(written, Ok(Ok(()))) {
            self.retry_spaces_later();
        }
    }

    /// Writes what is still to be written, removals first (they make room). What the home
    /// server refuses for good is dropped; anything else stays and does not hold up the rest,
    /// unless the server does not answer at all.
    pub(crate) async fn write_spaces(self: &Arc<Self>) -> ChatResult<()> {
        let _one = self.space.writing.lock().await;
        let mut changes: Vec<(String, (String, String, bool))> = lock(&self.space.unwritten)
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        changes.sort_by_key(|(_, (_, _, add))| *add);
        let mut failed = None;
        for (key, change) in changes {
            let (host, id, add) = &change;
            let written = if *add {
                self.add_space(host, id).await
            } else {
                let mut removed = self.remove_space(&key).await;
                // An entry written by the web address is under that key.
                for former in self.former_names(host) {
                    if removed.is_ok() {
                        removed = self.remove_space(&format!("{former}/{id}")).await;
                    }
                }
                removed
            };
            match written {
                Ok(()) => {}
                Err(err) if refused_for_good(&err) => {
                    tracing::warn!(%key, %err, "the space list does not take this change");
                }
                Err(err @ ChatError::Transport(_)) => return Err(err),
                Err(err) => {
                    failed = Some(err);
                    continue;
                }
            }
            let mut unwritten = lock(&self.space.unwritten);
            // Unless it was changed meanwhile.
            if unwritten.get(&key) == Some(&change) {
                unwritten.remove(&key);
            }
        }
        failed.map_or(Ok(()), Err)
    }

    fn retry_spaces_later(self: &Arc<Self>) {
        use std::sync::atomic::Ordering;
        if self.space.retrying.swap(true, Ordering::SeqCst) {
            return;
        }
        let registry = Arc::downgrade(self);
        super::life::spawn(&self.life, async move {
            let mut pause = RETRY_FIRST;
            loop {
                crate::rt::sleep(pause).await;
                pause = (pause * 2).min(RETRY_MAX);
                let Some(registry) = registry.upgrade() else {
                    return;
                };
                if matches!(
                    crate::rt::timeout(ANSWER, registry.write_spaces()).await,
                    Ok(Ok(()))
                ) && lock(&registry.space.unwritten).is_empty()
                {
                    registry.space.retrying.store(false, Ordering::SeqCst);
                    return;
                }
            }
        });
    }

    async fn put(self: &Arc<Self>, space: &Space) -> ChatResult<()> {
        let body = serde_json::to_value(space).unwrap_or(Value::Null);
        self.home_inner()?
            .api
            .call(
                Method::PUT,
                &api_path!("/me/spaces/{}", space.key),
                &[],
                Some(&body),
            )
            .await
            .map(|_| ())
    }

    async fn remove_space(self: &Arc<Self>, key: &str) -> ChatResult<()> {
        let removed = self
            .home_inner()?
            .api
            .call(Method::DELETE, &api_path!("/me/spaces/{}", key), &[], None)
            .await;
        match removed {
            Err(ChatError::Api { status: 404, .. }) => Ok(()),
            other => other.map(|_| ()),
        }
    }

    /// Adds an entry at the end of the list. One that is there stays as it is, with its folder,
    /// place and pins; each entry is written by itself, so another device's are not lost.
    async fn add_space(self: &Arc<Self>, host: &str, id: &str) -> ChatResult<()> {
        // The clients show what is not listed after what is. So the home server's communities
        // that were never arranged are listed first, or the new one would move before them.
        // Asked before the list is read, so that little time lies between reading and writing
        // it, in which another device may arrange one of them.
        let home: Paged<Community> = self
            .home_inner()?
            .api
            .typed(Method::GET, "/communities", &[], None)
            .await?;
        let spaces = self.spaces().await?;
        let key = format!("{host}/{id}");
        let listed = |s: &Space| s.key == key || (s.host == host && s.id == id);
        if spaces.iter().any(listed) {
            return Ok(());
        }
        let entry = |host: &str, id: &str, position: i64| Space {
            key: format!("{host}/{id}"),
            host: host.to_owned(),
            kind: "community".to_owned(),
            id: id.to_owned(),
            position,
            ..Space::default()
        };
        let mut position = spaces
            .iter()
            .filter(|s| s.folder.is_none() && s.kind != "dm")
            .map(|s| s.position + 1)
            .max()
            .unwrap_or(0);
        for c in home.items {
            if c.id != id && named_on(&spaces, &self.home_domain).all(|s| s != c.id) {
                match self.put(&entry(&self.home_domain, &c.id, position)).await {
                    Err(err) if !refused_for_good(&err) => return Err(err),
                    _ => position += 1,
                }
            }
        }
        self.put(&entry(host, id, position)).await
    }

    /// The connection of the server that object `id` is known to live on, opened when there is
    /// none yet: the space list names communities before their servers are connected. `None`
    /// for an ID nobody placed.
    pub(crate) async fn reach(self: &Arc<Self>, id: &str) -> ChatResult<Option<Arc<Inner<S>>>> {
        if let Some(host) = self.for_id(id) {
            return Ok(Some(host));
        }
        let Some(domain) = self.host_of(id) else {
            return Ok(None);
        };
        crate::rt::timeout(ANSWER, self.host(&domain))
            .await
            .unwrap_or_else(|_| Err(ChatError::Transport(format!("{domain} does not answer"))))
            .map(Some)
    }

    /// The communities `domain` says the actor is in, connecting to it first.
    async fn communities_of(self: &Arc<Self>, domain: &str) -> ChatResult<Vec<Community>> {
        let ask = async {
            let host = self.host(domain).await?;
            let mut page: Paged<Community> = host
                .api
                .typed(Method::GET, "/communities", &[], None)
                .await?;
            // Later calls on the community (open, edit, leave) go to this host.
            page.items.retain(|c| host.route(&c.id));
            Ok(page.items)
        };
        crate::rt::timeout(ANSWER, ask)
            .await
            .unwrap_or_else(|_| Err(ChatError::Transport(format!("{domain} does not answer"))))
    }

    /// The communities of another server, for a list. A server that does not answer is noted
    /// and tried again until it does.
    pub(crate) async fn listed_communities(
        self: &Arc<Self>,
        domain: &str,
        spaces: &[Space],
    ) -> Option<Vec<Community>> {
        match self.communities_of(domain).await {
            Ok(found) => {
                self.forget_gone(domain, spaces, &found).await;
                self.host_answers(domain);
                Some(found)
            }
            Err(err) => {
                tracing::warn!(%domain, %err, "a server does not answer");
                self.host_silent(domain, spaces);
                None
            }
        }
    }

    /// Takes out the entries of communities the actor is no longer in: ones the server does not
    /// list and says it does not have. A closed one stays: it may open again.
    async fn forget_gone(self: &Arc<Self>, domain: &str, spaces: &[Space], found: &[Community]) {
        let Some(host) = self.connected(domain) else {
            return;
        };
        for id in named_on(spaces, domain).filter(|id| found.iter().all(|c| c.id != *id)) {
            let asked = host
                .api
                .call(Method::GET, &api_path!("/communities/{}", id), &[], None)
                .await;
            if let Err(
                err @ ChatError::Api {
                    status: 403 | 404, ..
                },
            ) = asked
                && !is_closed(&err)
            {
                self.list_community(domain, id, false).await;
            }
        }
    }

    /// The servers that do not answer.
    pub(crate) fn unavailable(&self) -> Vec<UnavailableHost> {
        lock(&self.space.down)
            .iter()
            .map(|(host, ids)| UnavailableHost {
                host: host.clone(),
                community_ids: ids.clone(),
            })
            .collect()
    }

    fn host_answers(&self, domain: &str) {
        if lock(&self.space.down).remove(domain).is_some() {
            let _ = self.events.send(ToApp::from(HostEvent {
                host: domain.to_owned(),
                event: Event::HostAvailable {
                    host: domain.to_owned(),
                },
            }));
        }
    }

    /// Notes that `domain` does not answer, says so, and starts trying it again. A server the
    /// space list does not name is left alone: the account expects nothing of it, and nothing
    /// is said about it. One that was reported before stays reported until it answers.
    pub(crate) fn host_silent(self: &Arc<Self>, domain: &str, spaces: &[Space]) {
        if spaces.iter().all(|s| s.host != domain) && !lock(&self.space.down).contains_key(domain) {
            return;
        }
        let ids: Vec<String> = named_on(spaces, domain).map(str::to_owned).collect();
        let before = lock(&self.space.down).insert(domain.to_owned(), ids.clone());
        if before.as_ref() != Some(&ids) {
            let _ = self.events.send(ToApp::from(HostEvent {
                host: domain.to_owned(),
                event: Event::HostUnavailable {
                    host: domain.to_owned(),
                    community_ids: ids,
                },
            }));
        }
        if before.is_some() {
            return;
        }
        let (registry, domain) = (Arc::downgrade(self), domain.to_owned());
        super::life::spawn(&self.life, async move {
            let mut pause = RETRY_FIRST;
            loop {
                crate::rt::sleep(pause).await;
                pause = (pause * 2).min(RETRY_MAX);
                let Some(registry) = registry.upgrade() else {
                    return;
                };
                if !lock(&registry.space.down).contains_key(&domain) {
                    return;
                }
                if registry.communities_of(&domain).await.is_ok() {
                    registry.host_answers(&domain);
                    return;
                }
            }
        });
    }
}

impl<S: ClientStorage> Inner<S> {
    /// The actor is in a new community of this host, or no longer in one: the latter leaves
    /// the space list, unless the community was only closed, so that it comes back.
    pub(crate) fn on_community(&self, name: &str, data: &Value) -> ChatResult<()> {
        if name == "community.create" {
            if let Ok(mut view) = serde_json::from_value::<CommunityView>(data.clone()) {
                self.remember_view(&mut view)?;
            }
            return Ok(());
        }
        let Some(id) = data["community_id"].as_str() else {
            return Ok(());
        };
        let Some(registry) = self.registry.upgrade() else {
            return Ok(());
        };
        self.forget_channels_of(id);
        // Closed may open again. A moved one is how the new account finds it (§8.4).
        if data["reason"] == "closed" || data["reason"] == "moved" {
            return Ok(());
        }
        let (host, id) = (self.host.clone(), id.to_owned());
        super::life::spawn(&self.life, async move {
            registry.list_community(&host, &id, false).await;
        });
        Ok(())
    }
}
