// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Small helpers shared by the handlers: validation and pagination.

use std::collections::{BTreeMap, BTreeSet};

use harmony_core::fid::Fid;
use serde::{Deserialize, Deserializer};

use super::{
    access,
    error::{ChatError, ChatResult},
    model::ChannelRow,
    perms::{self, Overwrite},
    state::ChatState,
};

/// Distinguishes an absent field (`None`) from `null` (`Some(None)`) in PATCH bodies.
pub fn double_option<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

/// Strips outer whitespace and checks the length in Unicode scalar values (spec §1.4).
pub fn text(field: &str, value: &str, min: usize, max: usize) -> ChatResult<String> {
    let value = value.trim();
    let len = value.chars().count();
    if len < min || len > max {
        return Err(ChatError::validation(
            field,
            format!("must be {min} to {max} characters"),
        ));
    }
    Ok(value.to_owned())
}

/// An optional text field that may be empty (`null` or empty clears it).
pub fn optional_text(field: &str, value: Option<&str>, max: usize) -> ChatResult<Option<String>> {
    match value.map(str::trim) {
        None | Some("") => Ok(None),
        Some(v) => text(field, v, 1, max).map(Some),
    }
}

/// A lower-case channel name with whitespace runs replaced by `-` (spec §2.4).
pub fn channel_name(value: &str) -> ChatResult<String> {
    let name = text("name", value, 1, 100)?;
    Ok(name
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("-")
        .to_lowercase())
}

/// Parses a lower-case FID.
pub fn fid(field: &str, value: &str) -> ChatResult<String> {
    value
        .parse::<Fid>()
        .map(|f| f.to_string())
        .map_err(|_| ChatError::validation(field, "not a valid FID"))
}

/// The domain, without port, of the server of `fid`, if that is another server: what limits
/// per server count by.
pub(crate) fn foreign_domain(state: &ChatState, fid: &str) -> Option<String> {
    let (_, host) = fid.rsplit_once('@')?;
    (!host.eq_ignore_ascii_case(&state.config().domain))
        .then(|| harmony_core::fid::without_port(host).to_ascii_lowercase())
}

/// Parses a `uint64s` permission bitset and rejects reserved bits (spec §2.5.1).
pub fn bitset(field: &str, value: &str) -> ChatResult<u64> {
    let bits: u64 = value
        .parse()
        .map_err(|_| ChatError::validation(field, "must be a decimal uint64 string"))?;
    if perms::is_valid_bitset(bits) {
        Ok(bits)
    } else {
        Err(ChatError::validation(
            field,
            "reserved permission bits are set",
        ))
    }
}

/// Most overwrites of one channel or category: `ready` holds them all.
const MAX_OVERWRITES: usize = 100;

/// Refuses a new list that is over the limit and longer than the `had` entries it replaces.
pub(crate) fn check_overwrite_count(new: usize, had: usize) -> ChatResult<()> {
    if new > MAX_OVERWRITES.max(had) {
        return Err(ChatError::validation(
            "overwrites",
            "a channel has at most 100 overwrites",
        ));
    }
    Ok(())
}

/// Checks a list of overwrites (spec §2.5.3) against the roles of a community.
pub fn overwrites(raw: &[Overwrite], role_ids: &BTreeSet<String>) -> ChatResult<Vec<Overwrite>> {
    let mut out = Vec::with_capacity(raw.len());
    let mut seen = BTreeSet::new();
    for o in raw {
        let id = match o.kind.as_str() {
            "role" if role_ids.contains(&o.id) => o.id.clone(),
            "role" => return Err(ChatError::validation("overwrites", "unknown role")),
            "member" => fid("overwrites", &o.id)?,
            _ => {
                return Err(ChatError::validation(
                    "overwrites",
                    "type must be role or member",
                ));
            }
        };
        let allow = bitset("overwrites", &o.allow)?;
        let deny = bitset("overwrites", &o.deny)?;
        if (allow | deny) & !perms::CHANNEL_SCOPE != 0 {
            return Err(ChatError::validation(
                "overwrites",
                "only channel-scope bits are allowed",
            ));
        }
        if allow & deny != 0 {
            return Err(ChatError::validation(
                "overwrites",
                "allow and deny overlap",
            ));
        }
        if !seen.insert((o.kind.clone(), id.clone())) {
            return Err(ChatError::validation("overwrites", "duplicate overwrite"));
        }
        out.push(Overwrite {
            kind: o.kind.clone(),
            id,
            allow: allow.to_string(),
            deny: deny.to_string(),
        });
    }
    Ok(out)
}

/// Limit and cursor of a list request (spec §5.1): default 50, at most `max`.
#[derive(Debug, Default, Deserialize)]
pub struct Page {
    pub limit: Option<i64>,
    pub after: Option<String>,
}

impl Page {
    /// The effective limit.
    pub fn limit(&self, default: i64, max: i64) -> ChatResult<i64> {
        match self.limit {
            None => Ok(default),
            Some(n) if (1..=max).contains(&n) => Ok(n),
            Some(_) => Err(ChatError::validation(
                "limit",
                format!("must be 1 to {max}"),
            )),
        }
    }
}

/// Who can view which channel of a community, for diffing before and after a change.
pub type Visibility = BTreeMap<String, BTreeSet<String>>;

/// Snapshot of the viewers of every channel and category of a community.
pub async fn visibility(state: &ChatState, community_id: &str) -> ChatResult<Visibility> {
    let mut map = BTreeMap::new();
    let viewing = access::Viewing::load(state, community_id).await?;
    for channel in &viewing.channels {
        let viewers = viewing.viewers(channel);
        map.insert(channel.id.clone(), viewers.into_iter().collect());
    }
    Ok(map)
}

/// Sends `channel.create` to members who gained a channel, `channel.delete` to those who lost
/// it and `channel.update` to those who kept it (spec §6.3.2).
pub async fn emit_visibility_diff(
    state: &ChatState,
    community_id: &str,
    before: &Visibility,
    only_updated: &BTreeSet<String>,
) -> ChatResult<()> {
    let after = visibility(state, community_id).await?;
    let host = state.host().to_owned();
    let empty = BTreeSet::new();
    for channel in access::channels(state.pool(), community_id).await? {
        let was = before.get(&channel.id).unwrap_or(&empty);
        let now = after.get(&channel.id).unwrap_or(&empty);
        let gained: Vec<String> = now.difference(was).cloned().collect();
        let lost: Vec<String> = was.difference(now).cloned().collect();
        let kept: Vec<String> = if only_updated.contains(&channel.id) {
            now.intersection(was).cloned().collect()
        } else {
            Vec::new()
        };
        let json = channel.json(&host, None);
        state.publish(&gained, "channel.create", json.clone()).await;
        state.publish(&kept, "channel.update", json).await;
        state
            .publish(
                &lost,
                "channel.delete",
                serde_json::json!({ "id": channel.id, "community_id": community_id }),
            )
            .await;
    }
    for (id, was) in before {
        if !after.contains_key(id) {
            let all: Vec<String> = was.iter().cloned().collect();
            state
                .publish(
                    &all,
                    "channel.delete",
                    serde_json::json!({ "id": id, "community_id": community_id }),
                )
                .await;
        }
    }
    Ok(())
}

/// The channels of a community that the caller can see, plus categories containing them.
pub async fn visible_channels(
    state: &ChatState,
    access: &access::CommunityAccess,
) -> ChatResult<Vec<ChannelRow>> {
    let all = access::channels(state.pool(), &access.community.id).await?;
    let mut visible = Vec::new();
    let mut parents = BTreeSet::new();
    let mut categories = Vec::new();
    for channel in all {
        if channel.kind == "category" {
            categories.push(channel);
            continue;
        }
        let overwrites = access::effective_overwrites(state.pool(), &channel).await?;
        let p = access::channel_permissions(
            &access.community,
            access.base,
            &access.member,
            &overwrites,
        );
        if perms::is_all(p) || p & perms::VIEW_CHANNEL != 0 {
            if let Some(parent) = &channel.parent_id {
                parents.insert(parent.clone());
            }
            visible.push(channel);
        }
    }
    for category in categories {
        let p = access::channel_permissions(
            &access.community,
            access.base,
            &access.member,
            &category.overwrites.0,
        );
        if parents.contains(&category.id) || perms::is_all(p) || p & perms::VIEW_CHANNEL != 0 {
            visible.push(category);
        }
    }
    visible.sort_by(|a, b| (a.position, &a.id).cmp(&(b.position, &b.id)));
    Ok(visible)
}
