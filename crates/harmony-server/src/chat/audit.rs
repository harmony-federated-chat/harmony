// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The audit log (spec §2.12, §5.15): what moderators and administrators did in a community.
//! Entries hold ids and plain metadata the host already has, never message content.

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{
    access,
    auth::Caller,
    error::ChatResult,
    ids::{now_ms, ulid},
    perms,
    state::ChatState,
    util,
};

const DAY_MS: i64 = 86_400_000;
/// Longest reason (spec §2.12).
pub const MAX_REASON: usize = 512;
/// The actor of entries the host makes by itself (spec §2.12).
pub const SYSTEM: &str = "system";

pub(crate) fn routes() -> Router<ChatState> {
    Router::new().route("/communities/{id}/audit-log", get(list))
}

/// The optional `?reason=` of a moderation request (spec §5.4, §5.9.5).
#[derive(Deserialize, Default)]
pub(crate) struct ReasonQuery {
    pub reason: Option<String>,
}

impl ReasonQuery {
    /// The checked reason.
    pub fn checked(&self) -> ChatResult<Option<String>> {
        util::optional_text("reason", self.reason.as_deref(), MAX_REASON)
    }
}

/// One entry to record.
#[derive(Default)]
pub(crate) struct Entry<'a> {
    pub actor: &'a str,
    pub action: &'a str,
    pub target_type: &'a str,
    pub target_id: Option<&'a str>,
    pub channel_id: Option<&'a str>,
    pub changes: Option<Value>,
    pub reason: Option<&'a str>,
}

/// Collects `{ field: { "old", "new" } }` for fields that differ.
#[derive(Default)]
pub(crate) struct Diff(Map<String, Value>);

impl Diff {
    pub fn field(&mut self, name: &str, old: impl Into<Value>, new: impl Into<Value>) {
        let (old, new) = (old.into(), new.into());
        if old != new {
            self.0
                .insert(name.to_owned(), json!({ "old": old, "new": new }));
        }
    }

    pub fn into_value(self) -> Option<Value> {
        (!self.0.is_empty()).then_some(Value::Object(self.0))
    }
}

fn entry_json(
    (id, community_id, actor, action, target_type, target_id, channel_id, changes, reason, at): &Row,
) -> Value {
    json!({
        "id": id, "community_id": community_id, "actor": actor, "action": action,
        "target_type": target_type, "target_id": target_id, "channel_id": channel_id,
        "changes": changes.as_ref().map(|c| &c.0), "reason": reason, "created_at": at,
    })
}

type Row = (
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<sqlx::types::Json<Value>>,
    Option<String>,
    i64,
);
const COLS: &str = "id, community_id, actor, action, target_type, target_id, channel_id, changes, reason, created_at";

/// Members of `community_id` whose permissions include `bit`.
pub(crate) async fn members_with(
    state: &ChatState,
    community_id: &str,
    bit: u64,
) -> ChatResult<Vec<String>> {
    let Some(community) = access::community(state.pool(), community_id).await? else {
        return Ok(Vec::new());
    };
    let roles = access::roles(state.pool(), community_id).await?;
    Ok(access::admitted_members(state, &community)
        .await?
        .iter()
        .filter(|m| {
            let base = access::base_permissions(&community, &roles, m);
            perms::is_all(base) || base & bit != 0
        })
        .map(|m| m.fid.clone())
        .collect())
}

/// Records an entry and tells the members who may read the log (`audit.create`).
pub(crate) async fn record(
    state: &ChatState,
    community_id: &str,
    entry: Entry<'_>,
) -> ChatResult<()> {
    let mut db = state.pool().acquire().await?;
    let json = write(&mut db, community_id, entry).await?;
    drop(db);
    tell(state, community_id, json).await
}

/// Records an entry, as part of what `db` does; [`tell`] announces it once that is committed.
pub(crate) async fn write(
    db: &mut sqlx::PgConnection,
    community_id: &str,
    entry: Entry<'_>,
) -> ChatResult<Value> {
    let id = ulid();
    let now = now_ms();
    sqlx::query(&format!(
        "INSERT INTO chat_audit_log ({COLS}) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)"
    ))
    .bind(&id)
    .bind(community_id)
    .bind(entry.actor)
    .bind(entry.action)
    .bind(entry.target_type)
    .bind(entry.target_id)
    .bind(entry.channel_id)
    .bind(entry.changes.as_ref().map(sqlx::types::Json))
    .bind(entry.reason)
    .bind(now)
    .execute(db)
    .await?;
    Ok(json!({
        "id": id, "community_id": community_id, "actor": entry.actor, "action": entry.action,
        "target_type": entry.target_type, "target_id": entry.target_id,
        "channel_id": entry.channel_id, "changes": entry.changes, "reason": entry.reason,
        "created_at": now,
    }))
}

/// Tells the members who may read the log of an entry (`audit.create`).
pub(crate) async fn tell(state: &ChatState, community_id: &str, json: Value) -> ChatResult<()> {
    let readers = members_with(state, community_id, perms::VIEW_AUDIT_LOG).await?;
    state.publish(&readers, "audit.create", json).await;
    Ok(())
}

/// Deletes entries past the retention limit (spec §2.12). Housekeeping, run by the sweeper.
pub(crate) async fn sweep(state: &ChatState) -> ChatResult<()> {
    sqlx::query("DELETE FROM chat_audit_log WHERE created_at < $1")
        .bind(cutoff(state))
        .execute(state.pool())
        .await?;
    Ok(())
}

fn cutoff(state: &ChatState) -> i64 {
    now_ms() - i64::from(state.settings().audit_retention_days) * DAY_MS
}

#[derive(Deserialize)]
struct ListQuery {
    before: Option<String>,
    limit: Option<i64>,
    actor: Option<String>,
    action: Option<String>,
    target_id: Option<String>,
}

async fn list(
    State(state): State<ChatState>,
    caller: Caller,
    Path(id): Path<String>,
    Query(q): Query<ListQuery>,
) -> ChatResult<Json<Value>> {
    let access = access::community_access(&state, &caller.fid, &id).await?;
    access.require(perms::VIEW_AUDIT_LOG)?;
    let limit = util::Page {
        limit: q.limit,
        after: None,
    }
    .limit(50, 100)?;
    // `member.` lists a family, `member.ban` one action.
    let (exact, prefix) = match q.action.as_deref() {
        Some(a) if a.ends_with('.') => (None, Some(a.to_owned())),
        Some(a) => (Some(a.to_owned()), None),
        None => (None, None),
    };
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "SELECT {COLS} FROM chat_audit_log WHERE community_id = $1 AND created_at >= $2 \
         AND ($3::text IS NULL OR id < $3) AND ($4::text IS NULL OR actor = $4) \
         AND ($5::text IS NULL OR action = $5) AND ($6::text IS NULL OR starts_with(action, $6)) \
         AND ($7::text IS NULL OR target_id = $7) ORDER BY id DESC LIMIT $8"
    ))
    .bind(&id)
    .bind(cutoff(&state))
    .bind(&q.before)
    .bind(&q.actor)
    .bind(&exact)
    .bind(&prefix)
    .bind(&q.target_id)
    .bind(limit + 1)
    .fetch_all(state.pool())
    .await?;
    let more = i64::try_from(rows.len()).unwrap_or(0) > limit;
    let items: Vec<Value> = rows
        .iter()
        .take(usize::try_from(limit).unwrap_or(50))
        .map(entry_json)
        .collect();
    let next = if more {
        items.last().map(|i| i["id"].clone())
    } else {
        None
    };
    Ok(Json(json!({ "items": items, "next": next })))
}
