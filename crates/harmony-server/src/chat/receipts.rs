// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Visible read receipts (spec §2.10.1, v0.2): who may see whose read position, the one-way
//! opt-out, and delivery of `read.update`. The positions themselves are kept by `readstate`.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    routing::{get, put},
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sqlx::PgPool;

use super::{
    access,
    auth::{Caller, ChatJson},
    error::{ChatError, ChatResult},
    model::ChannelRow,
    state::ChatState,
    util::double_option,
};

/// At most one `read.update` per channel and actor per this long in community channels (§2.10.1).
const WINDOW: Duration = Duration::from_secs(2);
/// Page size of `read-positions`.
const DEFAULT_PAGE: i64 = 50;
const MAX_PAGE: i64 = 100;

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/channels/{cid}/read-positions", get(positions))
        .route("/me/read-receipts", get(prefs).put(set_global))
        .route("/dms/{cid}/read-receipts", put(set_dm))
}

/// Whether read positions may be shared in `dm` at all.
///
/// Not while the DM is still a message request: somebody in it has not accepted (spec §2.10.1,
/// §3.3.1). Nothing is published or returned in either direction until then.
pub(crate) async fn receipts_allowed(state: &ChatState, dm: &ChannelRow) -> ChatResult<bool> {
    Ok(!super::access::dm_is_request(state.pool(), &dm.id).await?)
}

/// Whether `channel` may share positions: community channels always, DMs by
/// [`receipts_allowed`].
async fn channel_allows(state: &ChatState, channel: &ChannelRow) -> ChatResult<bool> {
    if channel.community_id.is_some() {
        return Ok(true);
    }
    receipts_allowed(state, channel).await
}

/// The effective setting of `fid` for `channel_id`: the DM's override, else the actor's setting,
/// else on.
pub(crate) async fn effective(pool: &PgPool, fid: &str, channel_id: &str) -> ChatResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT COALESCE( \
           (SELECT send FROM chat_receipt_prefs WHERE fid = $1 AND channel_id = $2), \
           (SELECT send FROM chat_receipt_prefs WHERE fid = $1 AND channel_id = ''), true)",
    )
    .bind(fid)
    .bind(channel_id)
    .fetch_one(pool)
    .await?)
}

#[derive(Default)]
struct Entry {
    last_sent: Option<Instant>,
    pending: Option<Value>,
    scheduled: bool,
}

/// Coalesces community `read.update` events per channel and actor.
#[derive(Default)]
pub struct ReceiptHub {
    entries: Mutex<HashMap<(String, String), Entry>>,
}

impl ReceiptHub {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<(String, String), Entry>> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl std::fmt::Debug for ReceiptHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceiptHub").finish_non_exhaustive()
    }
}

enum Plan {
    Now,
    After(Duration),
    Merged,
}

impl ChatState {
    /// Publishes the position of `fid` in `channel` (`None` retracts it) if its effective
    /// setting allows (spec §2.10.1): DMs go to the other participants at once, community
    /// channels to focusing devices, coalesced.
    pub(crate) async fn publish_read(
        &self,
        channel: &ChannelRow,
        fid: &str,
        position: Option<(&str, Option<i64>)>,
    ) -> ChatResult<()> {
        if !channel_allows(self, channel).await? {
            return Ok(());
        }
        if position.is_some() && !effective(self.pool(), fid, &channel.id).await? {
            return Ok(());
        }
        let data = json!({
            "channel_id": channel.id, "fid": fid,
            "last_read_id": position.map(|p| p.0), "read_at": position.and_then(|p| p.1),
        });
        let Some(community) = channel.community_id.clone() else {
            let others: Vec<String> = access::channel_viewers(self, channel)
                .await?
                .into_iter()
                .filter(|f| f != fid)
                .collect();
            self.publish(&others, "read.update", data).await;
            return Ok(());
        };
        let key = (channel.id.clone(), fid.to_owned());
        let plan = {
            let mut map = self.receipts().lock();
            if map.len() > 10_000 {
                let now = Instant::now();
                map.retain(|_, e| {
                    e.scheduled || e.last_sent.is_some_and(|t| now.duration_since(t) < WINDOW)
                });
            }
            let entry = map.entry(key.clone()).or_default();
            let since = entry.last_sent.map(|t| t.elapsed());
            if position.is_none() {
                // A retraction is never delayed, and cancels what was waiting.
                entry.pending = None;
                Plan::Now
            } else if let Some(since) = since.filter(|s| *s < WINDOW) {
                entry.pending = Some(data.clone());
                if entry.scheduled {
                    Plan::Merged
                } else {
                    entry.scheduled = true;
                    Plan::After(WINDOW.saturating_sub(since))
                }
            } else {
                entry.last_sent = Some(Instant::now());
                entry.pending = None;
                Plan::Now
            }
        };
        match plan {
            Plan::Now => {
                self.deliver_focused(channel, &community, fid, &data)
                    .await?;
            }
            Plan::Merged => {}
            Plan::After(wait) => {
                let (state, channel, fid) = (self.clone(), channel.clone(), fid.to_owned());
                tokio::spawn(async move {
                    tokio::time::sleep(wait).await;
                    let pending = {
                        let mut map = state.receipts().lock();
                        map.get_mut(&key).and_then(|e| {
                            e.scheduled = false;
                            e.last_sent = Some(Instant::now());
                            e.pending.take()
                        })
                    };
                    if let Some(data) = pending {
                        let community = channel.community_id.clone().unwrap_or_default();
                        let _ = state
                            .deliver_focused(&channel, &community, &fid, &data)
                            .await;
                    }
                });
            }
        }
        Ok(())
    }

    /// Publishes the position of `fid` in a thread (`None` retracts it) to the other viewers of
    /// the channel, if its effective setting allows. Threads are in communities only; they are
    /// not coalesced, because the panel is open only while someone reads.
    pub(crate) async fn publish_thread_read(
        &self,
        channel: &ChannelRow,
        thread_id: &str,
        fid: &str,
        last_read_id: Option<&str>,
    ) -> ChatResult<()> {
        if last_read_id.is_some() && !effective(self.pool(), fid, &channel.id).await? {
            return Ok(());
        }
        let others: Vec<String> = access::channel_viewers(self, channel)
            .await?
            .into_iter()
            .filter(|f| f != fid)
            .collect();
        let data = json!({
            "thread_id": thread_id, "channel_id": channel.id, "fid": fid,
            "last_read_id": last_read_id,
        });
        self.publish(&others, "thread.read.update", data).await;
        Ok(())
    }

    async fn deliver_focused(
        &self,
        channel: &ChannelRow,
        community: &str,
        fid: &str,
        data: &Value,
    ) -> ChatResult<()> {
        let focused = self.presence().focused_on(community);
        if focused.is_empty() {
            return Ok(());
        }
        let viewers = access::channel_viewers(self, channel).await?;
        for (f, s) in focused {
            if f != fid && viewers.contains(&f) {
                self.publish_session(&f, &s, "read.update", data.clone())
                    .await;
            }
        }
        Ok(())
    }

    /// Publishes (or retracts) every stored position of `fid`, after its setting changed.
    /// `only` limits it to one channel.
    async fn republish_positions(&self, fid: &str, only: Option<&str>) -> ChatResult<()> {
        let rows: Vec<(String, Option<String>, Option<i64>)> = sqlx::query_as(
            "SELECT channel_id, last_read_id, read_at FROM chat_read_states \
             WHERE fid = $1 AND last_read_id IS NOT NULL AND ($2::text IS NULL OR channel_id = $2)",
        )
        .bind(fid)
        .bind(only)
        .fetch_all(self.pool())
        .await?;
        for (channel_id, last, read_at) in rows {
            let Some(channel) = access::channel(self.pool(), &channel_id).await? else {
                continue;
            };
            let on = effective(self.pool(), fid, &channel_id).await?;
            let last = last.unwrap_or_default();
            let position = on.then_some((last.as_str(), read_at));
            self.publish_read(&channel, fid, position).await?;
        }
        let threads: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT r.thread_id, t.channel_id, r.last_read_id FROM chat_thread_reads r \
             JOIN chat_threads t ON t.id = r.thread_id \
             WHERE r.fid = $1 AND r.last_read_id IS NOT NULL \
               AND ($2::text IS NULL OR t.channel_id = $2)",
        )
        .bind(fid)
        .bind(only)
        .fetch_all(self.pool())
        .await?;
        for (thread_id, channel_id, last) in threads {
            let Some(channel) = access::channel(self.pool(), &channel_id).await? else {
                continue;
            };
            let on = effective(self.pool(), fid, &channel_id).await?;
            self.publish_thread_read(&channel, &thread_id, fid, on.then_some(last.as_str()))
                .await?;
        }
        Ok(())
    }
}

async fn read_prefs(state: &ChatState, fid: &str) -> ChatResult<Value> {
    let rows: Vec<(String, bool)> =
        sqlx::query_as("SELECT channel_id, send FROM chat_receipt_prefs WHERE fid = $1")
            .bind(fid)
            .fetch_all(state.pool())
            .await?;
    let mut send = true;
    let mut overrides = Map::new();
    for (channel_id, value) in rows {
        if channel_id.is_empty() {
            send = value;
        } else {
            overrides.insert(channel_id, Value::Bool(value));
        }
    }
    Ok(json!({ "send": send, "overrides": overrides }))
}

async fn prefs(State(state): State<ChatState>, caller: Caller) -> ChatResult<Json<Value>> {
    Ok(Json(read_prefs(&state, &caller.fid).await?))
}

#[derive(Deserialize)]
struct GlobalBody {
    send: bool,
}

async fn set_global(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<GlobalBody>,
) -> ChatResult<Json<Value>> {
    let before = read_prefs(&state, &caller.fid).await?["send"] == true;
    sqlx::query(
        "INSERT INTO chat_receipt_prefs (fid, channel_id, send) VALUES ($1, '', $2) \
         ON CONFLICT (fid, channel_id) DO UPDATE SET send = EXCLUDED.send",
    )
    .bind(&caller.fid)
    .bind(body.send)
    .execute(state.pool())
    .await?;
    if before != body.send {
        state.republish_positions(&caller.fid, None).await?;
    }
    Ok(Json(read_prefs(&state, &caller.fid).await?))
}

#[derive(Deserialize)]
struct DmBody {
    #[serde(default, deserialize_with = "double_option")]
    send: Option<Option<bool>>,
}

async fn set_dm(
    State(state): State<ChatState>,
    caller: Caller,
    Path(cid): Path<String>,
    ChatJson(body): ChatJson<DmBody>,
) -> ChatResult<Json<Value>> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    if access.channel.community_id.is_some() {
        return Err(ChatError::not_found());
    }
    let Some(send) = body.send else {
        return Err(ChatError::validation(
            "send",
            "required (true, false or null)",
        ));
    };
    let before = effective(state.pool(), &caller.fid, &cid).await?;
    match send {
        Some(value) => {
            sqlx::query(
                "INSERT INTO chat_receipt_prefs (fid, channel_id, send) VALUES ($1, $2, $3) \
                 ON CONFLICT (fid, channel_id) DO UPDATE SET send = EXCLUDED.send",
            )
            .bind(&caller.fid)
            .bind(&cid)
            .bind(value)
            .execute(state.pool())
            .await?;
        }
        None => {
            sqlx::query("DELETE FROM chat_receipt_prefs WHERE fid = $1 AND channel_id = $2")
                .bind(&caller.fid)
                .bind(&cid)
                .execute(state.pool())
                .await?;
        }
    }
    if before != effective(state.pool(), &caller.fid, &cid).await? {
        state.republish_positions(&caller.fid, Some(&cid)).await?;
    }
    Ok(Json(read_prefs(&state, &caller.fid).await?))
}

#[derive(Deserialize, Default)]
struct PositionsQuery {
    limit: Option<i64>,
    after: Option<String>,
}

/// `GET /channels/{cid}/read-positions`: newest first, paged by `"{read_at}:{fid}"`.
async fn positions(
    State(state): State<ChatState>,
    caller: Caller,
    Path(cid): Path<String>,
    Query(q): Query<PositionsQuery>,
) -> ChatResult<Json<Value>> {
    let access = access::channel_access(&state, &caller.fid, &cid).await?;
    let limit = q.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
    let (after_at, after_fid) = match &q.after {
        None => (i64::MAX, String::new()),
        Some(cursor) => cursor
            .split_once(':')
            .and_then(|(at, fid)| Some((at.parse::<i64>().ok()?, fid.to_owned())))
            .ok_or_else(|| ChatError::validation("after", "not a cursor"))?,
    };
    if !channel_allows(&state, &access.channel).await? {
        return Ok(Json(json!({ "items": [], "next": null })));
    }
    let rows: Vec<(String, String, Option<i64>)> = sqlx::query_as(
        "SELECT s.fid, s.last_read_id, s.read_at FROM chat_read_states s \
         LEFT JOIN chat_receipt_prefs o ON o.fid = s.fid AND o.channel_id = s.channel_id \
         LEFT JOIN chat_receipt_prefs g ON g.fid = s.fid AND g.channel_id = '' \
         WHERE s.channel_id = $1 AND s.last_read_id IS NOT NULL AND COALESCE(o.send, g.send, true) \
           AND (EXISTS (SELECT 1 FROM chat_dm_recipients r WHERE r.channel_id = s.channel_id AND r.fid = s.fid) \
             OR EXISTS (SELECT 1 FROM chat_members m WHERE m.community_id = $2 AND m.fid = s.fid)) \
           AND (COALESCE(s.read_at, 0) < $3 OR (COALESCE(s.read_at, 0) = $3 AND s.fid > $4)) \
         ORDER BY COALESCE(s.read_at, 0) DESC, s.fid LIMIT $5",
    )
    .bind(&cid)
    .bind(&access.channel.community_id)
    .bind(after_at)
    .bind(&after_fid)
    .bind(limit + 1)
    .fetch_all(state.pool())
    .await?;
    let more = i64::try_from(rows.len()).is_ok_and(|n| n > limit);
    let page: Vec<_> = rows
        .into_iter()
        .take(usize::try_from(limit).unwrap_or(1))
        .collect();
    let next = if more {
        page.last()
            .map(|(fid, _, at)| format!("{}:{fid}", at.unwrap_or(0)))
    } else {
        None
    };
    let items: Vec<Value> = page
        .into_iter()
        .map(|(fid, last, at)| json!({ "fid": fid, "last_read_id": last, "read_at": at }))
        .collect();
    Ok(Json(json!({ "items": items, "next": next })))
}
