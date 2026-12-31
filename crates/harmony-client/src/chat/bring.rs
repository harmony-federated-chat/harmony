// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Communities come along when an account moves (spec §8.4): the old home server says which
//! they are and hands over the statement the old account signed, and every server named is
//! asked to move the membership. All of it comes from other servers: names are checked, how
//! much is taken is bounded, and no server can list a community under another one's name.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use harmony_core::fid::Fid;
use reqwest::Method;
use serde::Serialize;
use serde_json::{Value, json};

use super::client::ChatClient;
use super::error::{ChatError, ChatErrorCode, ChatResult};
use super::inner::{ClientStorage, Inner};

/// How long one server may take.
const PER_SERVER: Duration = Duration::from_secs(20);
/// The most communities taken from one list, and the most servers asked.
const MAX_COMMUNITIES: usize = 200;
const MAX_SERVERS: usize = 50;

/// What [`ChatClient::bring_communities`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Brought {
    /// Communities that came along.
    pub moved: usize,
    /// Servers that could not be asked or refused. Calling again tries them again.
    pub failed: Vec<String>,
    /// Communities whose federation policy shuts this account's server out.
    pub refused: usize,
    /// The move has no statement of the old account that the servers take: it has to be
    /// started again there.
    pub restart: bool,
}

/// A call that gets a new token once if the server dropped the one kept: a later key trial of
/// this session, such as the one that confirmed the move, ends the earlier token.
async fn call<S: ClientStorage>(
    at: &Inner<S>,
    method: Method,
    path: &str,
    query: &[(&str, String)],
    body: Option<&Value>,
) -> ChatResult<Value> {
    let first = at.api.call(method.clone(), path, query, body).await;
    if !matches!(first, Err(ChatError::Api { status: 401, .. })) {
        return first;
    }
    at.api.forget_token().await;
    at.api.call(method, path, query, body).await
}

/// What one server answered.
#[derive(Default)]
struct Answer {
    moved: Vec<String>,
    member: Vec<String>,
    refused: usize,
    failed: bool,
    unproven: bool,
}

fn ids(value: &Value) -> impl Iterator<Item = String> + '_ {
    (value.as_array().into_iter().flatten())
        .filter_map(Value::as_str)
        .filter(|id| crate::path::plain_id(id))
        .take(MAX_COMMUNITIES)
        .map(str::to_owned)
}

impl<S: ClientStorage> ChatClient<S> {
    /// The connection that speaks for this account at `host`.
    async fn at(&self, host: &str) -> ChatResult<Arc<Inner<S>>> {
        if host.eq_ignore_ascii_case(&self.registry.home_domain) {
            return Ok(Arc::clone(&self.inner));
        }
        self.registry.host(host).await
    }

    /// Takes over the memberships, roles and ownership of `old`, whose confirmed redirect points
    /// here, on every server it had communities on, and lists those communities for this
    /// account. A server that does not answer does not stop the others; calling it again
    /// finishes what is left and changes nothing else.
    pub async fn bring_communities(&self, old: &Fid) -> Brought {
        let mut brought = Brought::default();
        let old_host = self.registry.canonical(&old.host().to_ascii_lowercase());
        let listed = crate::rt::timeout(PER_SERVER, async {
            let at = self.at(&old_host).await?;
            let query = [("from", old.to_string())];
            call(&at, Method::GET, "/migration/spaces", &query, None).await
        })
        .await
        .unwrap_or_else(|_| Err(ChatError::Transport("no answer".into())));
        let (list, statement) = match listed {
            Ok(list) => {
                let statement = list["statement"].clone();
                if statement.is_null() {
                    brought.restart = list["items"].as_array().is_some_and(|i| !i.is_empty());
                    return brought;
                }
                (list, statement)
            }
            // A server from before the list: its own communities can still come.
            Err(ChatError::Api { status: 404, .. }) => (Value::Null, Value::Null),
            Err(err) => {
                tracing::warn!(%old_host, %err, "the old server does not say what there is");
                brought.failed.push(old_host);
                return brought;
            }
        };
        // Which server each community is on, by the old server's word: no other one may
        // claim it.
        let mut claimed: HashMap<String, String> = HashMap::new();
        let mut servers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        servers.insert(old_host.clone(), BTreeSet::new());
        for item in (list["items"].as_array().into_iter().flatten()).take(MAX_COMMUNITIES) {
            let (Some(host), Some(id)) = (item["host"].as_str(), item["id"].as_str()) else {
                continue;
            };
            let host = self.registry.canonical(&host.to_ascii_lowercase());
            if harmony_core::fid::split_host(&host).is_err()
                || !crate::path::plain_id(id)
                || (servers.len() >= MAX_SERVERS && !servers.contains_key(&host))
                || claimed.contains_key(id)
            {
                continue;
            }
            claimed.insert(id.to_owned(), host.clone());
            servers.entry(host).or_default().insert(id.to_owned());
        }
        let body = json!({ "from": old, "statement": statement });
        let answers = futures_util::future::join_all(
            servers.keys().map(|host| self.ask_to_move(host, &body)),
        )
        .await;
        let spaces = self.list_spaces().await.unwrap_or_default();
        for ((host, named), answer) in servers.iter().zip(answers) {
            brought.refused += answer.refused;
            brought.restart |= answer.unproven;
            if answer.failed {
                brought.failed.push(host.clone());
            }
            let home = host.eq_ignore_ascii_case(&self.registry.home_domain);
            let moved: BTreeSet<&String> = answer.moved.iter().collect();
            // What this account is in there, as far as it is about the move: at the old server
            // all of it, as that one forgets what has moved.
            let member = (answer.member.iter())
                .filter(|id| !home && (*host == old_host || named.contains(*id)));
            for id in moved.iter().copied().chain(member).collect::<BTreeSet<_>>() {
                if claimed.get(id).is_some_and(|at| at != host)
                    || !self.registry.route_own(id, host)
                {
                    tracing::warn!(%host, "a server names a community of another one");
                    continue;
                }
                let new = !home && !spaces.iter().any(|s| s.id == *id && s.host == *host);
                if new {
                    self.registry.list_community(host, id, true).await;
                }
                brought.moved += usize::from(new || moved.contains(id));
            }
        }
        brought
    }

    /// Asks `host` to move the memberships, then which communities this account is in there.
    async fn ask_to_move(&self, host: &str, body: &Value) -> Answer {
        let mut answer = Answer::default();
        let asked = crate::rt::timeout(PER_SERVER, async {
            let at = self.at(host).await?;
            match call(&at, Method::POST, "/migration/memberships", &[], Some(body)).await {
                Ok(done) => {
                    answer.moved = ids(&done["communities"]).collect();
                    answer.refused = done["refused"].as_array().map_or(0, Vec::len);
                }
                Err(err) if err.code() == Some(&ChatErrorCode::MoveNotProven) => {
                    answer.unproven = true;
                }
                Err(err) => {
                    tracing::warn!(%host, %err, "a server does not move the memberships");
                    answer.failed = true;
                }
            }
            let there = call(&at, Method::GET, "/communities", &[], None).await?;
            answer.member = (there["items"].as_array().into_iter().flatten())
                .filter_map(|c| c["id"].as_str())
                .filter(|id| crate::path::plain_id(id))
                .take(MAX_COMMUNITIES)
                .map(str::to_owned)
                .collect();
            ChatResult::Ok(())
        })
        .await;
        if !matches!(asked, Ok(Ok(()))) {
            answer.failed = true;
        }
        answer.refused = answer.refused.min(MAX_COMMUNITIES);
        answer
    }
}
