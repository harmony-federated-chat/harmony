// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Nobody reads a community's encrypted chats without being shown as a member (§4.3.10). The
//! engine compares the people in a group with those the host named as members, and this asks the
//! host about the others. What the application shows is the host's list and everybody who is in
//! a group one of the community's channels has now, whatever the host says about them.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use reqwest::Method;
use serde_json::Value;
use tokio::sync::Mutex;

use harmony_e2ee::{B64, E2eeError};

use super::error::{ChatError, ChatErrorCode, ChatResult};
use super::events::Event;
use super::inner::{ClientStorage, Inner};
use super::model::{Member, Paged};
use crate::rt::Instant;

/// Up to so many people are asked about one by one; for more the list is read.
const FEW: usize = 5;
/// The most members the list may have in a page.
const PAGE: usize = 100;
/// How many pages are read to find people.
const MAX_PAGES: usize = 100;
/// How long the host has for one answer.
const ANSWER_LIMIT: Duration = Duration::from_secs(10);
/// How many people are asked about at a time.
const AT_ONCE: usize = 8;
/// How much of the host's list an application gets, and in how many pages at most.
const SHOWN: usize = 1000;
const SHOWN_PAGES: usize = 20;
/// Of how many people who are missing in the list the roles are asked for.
const SHOWN_LOOKUPS: usize = 20;

/// What is known about the lists of members, by community.
#[derive(Default)]
pub(crate) struct Lists {
    /// Held by whoever asks the host; when it last did not answer.
    asking: std::sync::Mutex<BTreeMap<String, Arc<Mutex<Option<Failed>>>>>,
    /// Who was in the list the application got last.
    shown: std::sync::Mutex<BTreeMap<String, BTreeSet<String>>>,
}

/// When the host did not answer, and what came instead.
type Failed = (Instant, String);

fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Somebody the host says nothing about.
fn only_named(community: &str, fid: &str) -> Member {
    Member {
        community_id: community.to_owned(),
        fid: fid.to_owned(),
        nick: None,
        roles: Vec::new(),
        joined_at: 0,
        persona: None,
    }
}

/// The error with the name of the person the host was asked about: else nobody could tell why
/// nothing can be written.
fn about(fid: &str, err: ChatError) -> ChatError {
    let named = |what: String| {
        let what = if what.is_empty() {
            "no answer".to_owned()
        } else {
            what
        };
        format!("asking the server whether {fid} is a member: {what}")
    };
    match err {
        ChatError::Api {
            status,
            code,
            message,
            details,
            retry_after,
        } => ChatError::Api {
            status,
            code,
            message: named(message),
            details,
            retry_after,
        },
        ChatError::Transport(m) => ChatError::Transport(named(m)),
        ChatError::Protocol(m) => ChatError::Protocol(named(m)),
        ChatError::Timeout(m) => ChatError::Timeout(named(m)),
        other => other,
    }
}

fn no_answer() -> ChatError {
    ChatError::Timeout("the server does not say who is in the community".into())
}

impl<S: ClientStorage> Inner<S> {
    /// Takes over news about who is in a community. `true`: somebody left who can still read
    /// it. The application hears of it once they are out of the groups ([`Self::tell_people`]).
    pub(crate) async fn on_member(self: &Arc<Self>, name: &str, data: &Value) -> bool {
        let Some(community) = data["community_id"].as_str() else {
            return false;
        };
        let fid = data["fid"].as_str().unwrap_or_default();
        let mut engine = self.engine.lock().await;
        let result = match name {
            "member.add" | "member.update" => {
                let r = engine.note_members(&self.host, community, [fid.to_owned()], None);
                // A group or a call may be waiting for just that.
                self.wake_groups();
                self.resume_call_soon();
                if let Some(shown) = lock(&self.lists.shown).get_mut(community) {
                    shown.insert(fid.to_owned());
                }
                r.map(|()| false)
            }
            "member.remove" => {
                let stays =
                    engine.note_no_member(&self.host, community, fid, &self.groups_in_use());
                if !matches!(stays, Ok(true))
                    && let Some(shown) = lock(&self.lists.shown).get_mut(community)
                {
                    shown.remove(fid);
                }
                stays
            }
            "community.remove" => {
                lock(&self.lists.shown).remove(community);
                engine.forget_members(&self.host, community).map(|()| false)
            }
            _ => return false,
        };
        Self::save(&engine);
        drop(engine);
        match result {
            Ok(stays) => {
                if stays {
                    self.settle_outsiders(community).await;
                }
                stays
            }
            Err(err) => {
                tracing::warn!(%err, "cannot note who is in a community");
                false
            }
        }
    }

    /// Works on the groups that are held by somebody who is no member, until they are out.
    async fn settle_outsiders(self: &Arc<Self>, community: &str) {
        let groups = self
            .engine
            .lock()
            .await
            .groups_with_outsiders(&self.host, community, &self.groups_in_use())
            .unwrap_or_default();
        for gid in groups {
            self.settle_soon(gid, None);
        }
    }

    /// Asks the host about everybody in the community's group it has not named as a member yet,
    /// and with `again` also about those it said are none. Nothing is locked meanwhile, and
    /// whoever comes to ask at the same time gets the same answer.
    ///
    /// # Errors
    ///
    /// If the host does not answer. That says nothing about anybody.
    pub(crate) async fn look_up_members(
        self: &Arc<Self>,
        gid: &B64,
        again: bool,
    ) -> ChatResult<()> {
        let came = Instant::now();
        let to_ask = async || -> ChatResult<_> {
            let engine = self.engine.lock().await;
            let people = engine.members_to_ask(gid, again)?;
            Ok(engine
                .community_of(gid)
                .filter(|_| !people.is_empty())
                .map(|c| (c, people)))
        };
        let Some((community, _)) = to_ask().await? else {
            return Ok(());
        };
        let turn = Arc::clone(lock(&self.lists.asking).entry(community).or_default());
        let mut failed = turn.lock().await;
        if let Some((at, why)) = &*failed
            && at.elapsed() < came.elapsed()
        {
            return Err(ChatError::Timeout(why.clone()));
        }
        let Some((community, people)) = to_ask().await? else {
            return Ok(());
        };
        let result = self.ask_about(&community, people).await;
        *failed = result
            .as_ref()
            .err()
            .map(|e| (Instant::now(), e.to_string()));
        result
    }

    async fn ask_about(
        self: &Arc<Self>,
        community: &str,
        mut people: BTreeSet<String>,
    ) -> ChatResult<()> {
        if people.len() > FEW {
            let mut after = None;
            for _ in 0..MAX_PAGES {
                let page = self
                    .member_page(community, after.as_deref(), Some(PAGE))
                    .await?;
                self.tell_new(community, &page.items);
                for m in &page.items {
                    people.remove(&m.fid);
                }
                after = page.next.and_then(|n| n.as_str().map(str::to_owned));
                if after.is_none() || people.is_empty() {
                    break;
                }
            }
        }
        // Also those who are missing in the list: they may be members all the same, and are
        // shown then.
        let mut answers = futures_util::stream::iter(people)
            .map(|fid| async move { self.ask_about_one(community, &fid).await })
            .buffer_unordered(AT_ONCE);
        while let Some(answer) = answers.next().await {
            answer?;
        }
        Ok(())
    }

    /// A page of the host's list. Everybody in it is a member from now on.
    pub(crate) async fn member_page(
        &self,
        community: &str,
        after: Option<&str>,
        limit: Option<usize>,
    ) -> ChatResult<Paged<Member>> {
        let asked_at = super::now_ms();
        let mut query = Vec::new();
        if let Some(a) = after {
            query.push(("after", a.to_owned()));
        }
        if let Some(l) = limit {
            query.push(("limit", l.to_string()));
        }
        let path = api_path!("/communities/{}/members", community);
        let page: Paged<Member> = crate::rt::timeout(
            ANSWER_LIMIT,
            self.api.typed(Method::GET, &path, &query, None),
        )
        .await
        .map_err(|_| no_answer())??;
        self.note_named(community, &page.items, asked_at).await?;
        Ok(page)
    }

    async fn note_named(
        &self,
        community: &str,
        members: &[Member],
        asked_at: u64,
    ) -> ChatResult<()> {
        let mut engine = self.engine.lock().await;
        let people = members.iter().map(|m| m.fid.clone());
        engine.note_members(&self.host, community, people, Some(asked_at))?;
        Self::save(&engine);
        drop(engine);
        self.wake_groups();
        self.resume_call_soon();
        Ok(())
    }

    /// One member as the host knows them; an answer about somebody else is none.
    pub(crate) async fn member(&self, community: &str, fid: &str) -> ChatResult<Member> {
        let asked_at = super::now_ms();
        let path = api_path!("/communities/{}/members/{}", community, fid);
        let member: Member =
            crate::rt::timeout(ANSWER_LIMIT, self.api.typed(Method::GET, &path, &[], None))
                .await
                .map_err(|_| no_answer())??;
        if member.fid != fid || member.community_id != community {
            return Err(ChatError::protocol("the answer is about another member"));
        }
        self.note_named(community, std::slice::from_ref(&member), asked_at)
            .await?;
        Ok(member)
    }

    /// Asks about one person in a group. `None`: the host says they are no member.
    async fn ask_about_one(
        self: &Arc<Self>,
        community: &str,
        fid: &str,
    ) -> ChatResult<Option<Member>> {
        let member = match self.member(community, fid).await {
            Ok(member) => Some(member),
            Err(ChatError::Api {
                status: 404,
                code: ChatErrorCode::NotFound,
                ..
            }) => {
                let mut engine = self.engine.lock().await;
                let stays =
                    engine.note_no_member(&self.host, community, fid, &self.groups_in_use())?;
                Self::save(&engine);
                drop(engine);
                if !stays {
                    return Ok(None);
                }
                tracing::warn!(%fid, %community, host = %self.host, "somebody in a group is no member");
                self.settle_outsiders(community).await;
                None
            }
            Err(err) => return Err(about(fid, err)),
        };
        let shown = member.clone();
        self.tell_new(
            community,
            &[shown.unwrap_or_else(|| only_named(community, fid))],
        );
        Ok(member)
    }

    /// If the application has a list without these people, it is told, once.
    pub(crate) fn tell_new(&self, community: &str, members: &[Member]) {
        let mut all = lock(&self.lists.shown);
        let Some(shown) = all.get_mut(community) else {
            return;
        };
        for m in members {
            if shown.insert(m.fid.clone()) {
                self.emit(Event::MemberUpdated(m.clone()));
            }
        }
    }

    /// The members as an application shows them: the host's list (the first [`SHOWN`]), and
    /// everybody in a group of one of its channels who is missing there.
    pub(crate) async fn all_members(self: &Arc<Self>, community: &str) -> ChatResult<Vec<Member>> {
        let mut members = BTreeMap::new();
        let mut after = None;
        for _ in 0..SHOWN_PAGES {
            let page = self
                .member_page(community, after.as_deref(), Some(PAGE))
                .await?;
            members.extend(page.items.into_iter().map(|m| (m.fid.clone(), m)));
            after = page.next.and_then(|n| n.as_str().map(str::to_owned));
            if after.is_none() || members.len() >= SHOWN {
                break;
            }
        }
        let mut missing = self.engine.lock().await.people_in_groups(
            &self.host,
            community,
            &self.groups_in_use(),
        )?;
        missing.retain(|fid| !members.contains_key(fid));
        for fid in &missing {
            members.insert(fid.clone(), only_named(community, fid));
        }
        let shown = members.keys().cloned().collect();
        lock(&self.lists.shown).insert(community.to_owned(), shown);
        let mut answers = futures_util::stream::iter(missing.into_iter().take(SHOWN_LOOKUPS))
            .map(|fid| async move { self.ask_about_one(community, &fid).await })
            .buffer_unordered(AT_ONCE);
        while let Some(answer) = answers.next().await {
            match answer {
                Ok(Some(m)) => {
                    members.insert(m.fid.clone(), m);
                }
                Ok(None) => {}
                // They are shown by their name only.
                Err(err) => tracing::debug!(%err, "cannot ask about a member"),
            }
        }
        Ok(members.into_values().collect())
    }

    /// Who has a device in the group the channel names, if that group is the channel's and this
    /// device is in it.
    pub(crate) async fn channel_readers(&self, channel_id: &str) -> Option<Vec<String>> {
        let gid = super::scope::group_of(&self.cached(channel_id)?)?;
        let expected = self.expected_group(channel_id)?;
        let readers = self.engine.lock().await.readers(&gid, &expected)?;
        Some(readers.into_iter().collect())
    }

    /// After a commit: tells the application who left the community, now that they are out of its
    /// groups too, and who came without a word from the host. The host is asked about the
    /// latter, also if it named them long ago.
    pub(crate) async fn tell_people(&self, gid: &B64) {
        let (community, gone, here) = {
            let mut engine = self.engine.lock().await;
            let Some(community) = engine.community_of(gid) else {
                return;
            };
            let used = self.groups_in_use();
            let gone = engine.take_gone(&self.host, &community, &used);
            // Those it never named are asked about before anything is sent.
            let unknown = engine.members_to_ask(gid, true).unwrap_or_default();
            let mut here = engine.people_in(gid);
            here.retain(|fid| used.contains(gid) && !unknown.contains(fid));
            (community, gone.unwrap_or_default(), here)
        };
        let unseen: Vec<String> = match lock(&self.lists.shown).get(&community) {
            Some(shown) => here.difference(shown).cloned().collect(),
            None => Vec::new(),
        };
        if !unseen.is_empty()
            && let Some(this) = self
                .registry
                .upgrade()
                .and_then(|r| r.connected(&self.host))
        {
            let community = community.clone();
            super::life::spawn(&self.life, async move {
                for fid in unseen {
                    if let Err(err) = this.ask_about_one(&community, &fid).await {
                        tracing::debug!(%err, "cannot ask about a member");
                        // They are there whatever the host says.
                        this.tell_new(&community, &[only_named(&community, &fid)]);
                    }
                }
            });
        }
        for fid in gone {
            if let Some(shown) = lock(&self.lists.shown).get_mut(&community) {
                shown.remove(&fid);
            }
            self.emit(Event::MemberRemoved {
                community_id: community.clone(),
                fid,
            });
        }
    }

    /// How long the group is held only by somebody who left a moment ago: nothing is said yet.
    pub(crate) async fn quiet_for(&self, gid: &B64) -> Option<Duration> {
        let ms = self.engine.lock().await.quiet_for(gid)?;
        Some(Duration::from_millis(ms))
    }
}

/// The host was not asked yet about somebody in the group.
pub(crate) fn is_members_unknown(err: &ChatError) -> bool {
    matches!(err, ChatError::Crypto(m) if *m == E2eeError::MembersUnknown.to_string())
}
