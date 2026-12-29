// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Custom status and activities (spec §2.19, §5.18, v0.2): stored per actor on this host,
//! shown with presence, cleared by housekeeping when the custom status expires.

use axum::{Json, Router, extract::State, routing::get};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{
    access,
    auth::{Caller, ChatJson},
    error::{ChatError, ChatResult},
    ids::now_ms,
    state::ChatState,
    util::{double_option, text},
};

const MAX_TEXT: usize = 128;
const MAX_EMOJI_BYTES: usize = 32;
/// A custom status expires at most this far ahead.
const MAX_AHEAD_MS: i64 = 7 * 86_400_000;
const KINDS: [&str; 4] = ["playing", "listening", "watching", "working_on"];

pub(crate) fn routes() -> Router<ChatState> {
    Router::new().route("/me/status", get(read).put(set))
}

#[derive(Deserialize)]
struct Body {
    #[serde(default, deserialize_with = "double_option")]
    custom: Option<Option<Value>>,
    #[serde(default, deserialize_with = "double_option")]
    activity: Option<Option<Value>>,
}

#[derive(sqlx::FromRow)]
struct Row {
    custom: Option<Value>,
    activity: Option<Value>,
}

/// The `Status` object of a stored row: an expired custom status is left out.
fn status_json(row: &Row, now: i64) -> Value {
    let mut out = Map::new();
    if let Some(custom) = &row.custom {
        let expired = custom["expires_at"].as_i64().is_some_and(|t| t <= now);
        if !expired {
            out.insert("custom".into(), custom.clone());
        }
    }
    if let Some(activity) = &row.activity {
        out.insert("activity".into(), activity.clone());
    }
    Value::Object(out)
}

fn str_field<'a>(v: &'a Value, field: &str) -> Option<&'a str> {
    v.get(field).and_then(Value::as_str)
}

async fn check_emoji(state: &ChatState, fid: &str, emoji: &Value) -> ChatResult<Value> {
    let bad = |m: &str| ChatError::validation("emoji", m.to_owned());
    if let Some(u) = str_field(emoji, "unicode") {
        if u.is_empty() || u.len() > MAX_EMOJI_BYTES {
            return Err(bad("a unicode emoji is 1 to 32 bytes"));
        }
        return Ok(json!({ "unicode": u }));
    }
    let c = emoji
        .get("custom")
        .ok_or_else(|| bad("needs unicode or custom"))?;
    let (Some(community), Some(id), Some(name)) = (
        str_field(c, "community_id"),
        str_field(c, "id"),
        str_field(c, "name"),
    ) else {
        return Err(bad("custom needs community_id, id and name"));
    };
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM chat_emoji e JOIN chat_communities c ON c.id = e.community_id \
         WHERE e.id = $1 AND e.community_id = $2 AND c.closed_at IS NULL)",
    )
    .bind(id)
    .bind(community)
    .fetch_one(state.pool())
    .await?;
    if !exists
        || access::member(state.pool(), community, fid)
            .await?
            .is_none()
    {
        return Err(bad("no such emoji in a community you are in"));
    }
    Ok(json!({ "custom": { "community_id": community, "id": id, "name": name } }))
}

async fn check_custom(state: &ChatState, fid: &str, v: &Value) -> ChatResult<Value> {
    let mut out = Map::new();
    if let Some(e) = v.get("emoji").filter(|e| !e.is_null()) {
        out.insert("emoji".into(), check_emoji(state, fid, e).await?);
    }
    if let Some(t) = v.get("text").filter(|t| !t.is_null()) {
        let t = t
            .as_str()
            .ok_or_else(|| ChatError::validation("text", "must be a string"))?;
        out.insert("text".into(), text("text", t, 1, MAX_TEXT)?.into());
    }
    if out.is_empty() {
        return Err(ChatError::validation("custom", "needs an emoji or text"));
    }
    if let Some(at) = v.get("expires_at").filter(|t| !t.is_null()) {
        let at = at
            .as_i64()
            .ok_or_else(|| ChatError::validation("expires_at", "must be a timestamp"))?;
        let now = now_ms();
        if at <= now || at > now + MAX_AHEAD_MS {
            return Err(ChatError::validation(
                "expires_at",
                "must be in the future, at most 7 days ahead",
            ));
        }
        out.insert("expires_at".into(), at.into());
    }
    Ok(Value::Object(out))
}

fn check_activity(v: &Value) -> ChatResult<Value> {
    let kind = str_field(v, "kind")
        .filter(|k| KINDS.contains(k))
        .ok_or_else(|| ChatError::validation("kind", "unknown activity kind"))?;
    let t =
        str_field(v, "text").ok_or_else(|| ChatError::validation("text", "must be a string"))?;
    Ok(json!({ "kind": kind, "text": text("text", t, 1, MAX_TEXT)? }))
}

async fn load(state: &ChatState, fid: &str) -> ChatResult<Value> {
    let row: Option<Row> =
        sqlx::query_as("SELECT custom, activity FROM chat_user_status WHERE fid = $1")
            .bind(fid)
            .fetch_optional(state.pool())
            .await?;
    Ok(row.map_or_else(|| json!({}), |r| status_json(&r, now_ms())))
}

async fn read(State(state): State<ChatState>, caller: Caller) -> ChatResult<Json<Value>> {
    Ok(Json(load(&state, &caller.fid).await?))
}

async fn set(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<Body>,
) -> ChatResult<Json<Value>> {
    let fid = &caller.fid;
    let custom = match &body.custom {
        Some(Some(v)) => Some(Some(check_custom(&state, fid, v).await?)),
        Some(None) => Some(None),
        None => None,
    };
    let activity = match &body.activity {
        Some(Some(v)) => Some(Some(check_activity(v)?)),
        Some(None) => Some(None),
        None => None,
    };
    let current: Option<Row> =
        sqlx::query_as("SELECT custom, activity FROM chat_user_status WHERE fid = $1")
            .bind(fid)
            .fetch_optional(state.pool())
            .await?;
    let (mut c, mut a) = current.map_or((None, None), |r| (r.custom, r.activity));
    if let Some(v) = custom {
        c = v;
    }
    if let Some(v) = activity {
        a = v;
    }
    let expires = c.as_ref().and_then(|c| c["expires_at"].as_i64());
    if c.is_none() && a.is_none() {
        sqlx::query("DELETE FROM chat_user_status WHERE fid = $1")
            .bind(fid)
            .execute(state.pool())
            .await?;
    } else {
        sqlx::query(
            "INSERT INTO chat_user_status (fid, custom, activity, expires_at) \
             VALUES ($1, $2, $3, $4) ON CONFLICT (fid) DO UPDATE SET \
             custom = EXCLUDED.custom, activity = EXCLUDED.activity, \
             expires_at = EXCLUDED.expires_at",
        )
        .bind(fid)
        .bind(&c)
        .bind(&a)
        .bind(expires)
        .execute(state.pool())
        .await?;
    }
    state.announce_status(fid).await?;
    Ok(Json(load(&state, fid).await?))
}

impl ChatState {
    /// Tells everybody who sees `fid`'s presence, and the actor's own devices, about a change.
    async fn announce_status(&self, fid: &str) -> ChatResult<()> {
        // Somebody who shows as offline has nothing of this to tell others.
        let others = self.presence().effective(fid) != "offline";
        self.broadcast_presence(fid, others).await?;
        let status = load(self, fid).await?;
        self.publish(&[fid.to_owned()], "status.update", status)
            .await;
        Ok(())
    }

    /// Adds `custom_status` and `activity` to the presence entries (`{ fid, status }`) of
    /// actors that are not offline (spec §2.19.3), with one query for all of them.
    pub(crate) async fn decorate_presences(&self, list: &mut [Value]) -> ChatResult<()> {
        let fids: Vec<String> = list
            .iter()
            .filter(|p| p["status"] != "offline")
            .filter_map(|p| p["fid"].as_str().map(str::to_owned))
            .collect();
        if fids.is_empty() {
            return Ok(());
        }
        let rows: Vec<(String, Option<Value>, Option<Value>)> = sqlx::query_as(
            "SELECT fid, custom, activity FROM chat_user_status WHERE fid = ANY($1)",
        )
        .bind(&fids)
        .fetch_all(self.pool())
        .await?;
        let now = now_ms();
        for (fid, custom, activity) in rows {
            let status = status_json(&Row { custom, activity }, now);
            if let Some(p) = list.iter_mut().find(|p| p["fid"] == fid.as_str()) {
                if let Some(c) = status.get("custom") {
                    p["custom_status"] = c.clone();
                }
                if let Some(a) = status.get("activity") {
                    p["activity"] = a.clone();
                }
            }
        }
        Ok(())
    }

    /// Housekeeping: clears expired custom statuses and announces each (spec §2.19.3).
    pub(crate) async fn sweep_status(&self) -> ChatResult<()> {
        let fids: Vec<String> = sqlx::query_scalar(
            "UPDATE chat_user_status SET custom = NULL, expires_at = NULL \
             WHERE expires_at IS NOT NULL AND expires_at <= $1 RETURNING fid",
        )
        .bind(now_ms())
        .fetch_all(self.pool())
        .await?;
        sqlx::query("DELETE FROM chat_user_status WHERE custom IS NULL AND activity IS NULL")
            .execute(self.pool())
            .await?;
        for fid in fids {
            self.announce_status(&fid).await?;
        }
        Ok(())
    }
}
