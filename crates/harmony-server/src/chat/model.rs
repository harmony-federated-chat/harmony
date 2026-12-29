// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Database rows and their JSON shapes (spec §2).

use serde_json::{Value, json};
use sqlx::{FromRow, types::Json};

use super::perms::Overwrite;

/// `chat_communities`.
#[derive(Clone, Debug, FromRow)]
pub struct CommunityRow {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub icon: Option<String>,
    pub banner: Option<String>,
    pub owner: String,
    pub created_at: i64,
    pub federation_policy: Json<Value>,
    /// Since when an administrator has had it closed ([`crate::closing`]), in milliseconds.
    pub closed_at: Option<i64>,
}

impl CommunityRow {
    /// Spec §2.2.
    #[must_use]
    pub fn json(&self, host: &str, member_count: i64) -> Value {
        json!({
            "id": self.id, "host": host, "name": self.name, "description": self.description,
            "icon": self.icon, "banner": self.banner, "owner": self.owner,
            "member_count": member_count,
            "created_at": self.created_at, "federation_policy": self.federation_policy.0,
        })
    }
}

/// `chat_roles`.
#[derive(Clone, Debug, FromRow)]
pub struct RoleRow {
    pub id: String,
    pub community_id: String,
    pub name: String,
    pub color: Option<i32>,
    pub position: i32,
    pub permissions: i64,
    pub hoist: bool,
    pub mentionable: bool,
}

impl RoleRow {
    /// Spec §2.3.
    #[must_use]
    pub fn json(&self) -> Value {
        json!({
            "id": self.id, "community_id": self.community_id, "name": self.name,
            "color": self.color, "position": self.position,
            "permissions": self.permissions.to_string(), "hoist": self.hoist,
            "mentionable": self.mentionable,
        })
    }

    /// The permission bits.
    #[must_use]
    pub fn bits(&self) -> u64 {
        u64::try_from(self.permissions).unwrap_or(0)
    }
}

/// A member with the ids of their roles (excluding `@everyone`).
#[derive(Clone, Debug, FromRow)]
pub struct MemberRow {
    pub fid: String,
    pub nick: Option<String>,
    pub joined_at: i64,
    pub roles: Vec<String>,
    /// The persona certificate the member presents here (core §8, spec §2.6), if any.
    pub persona: Option<Json<Value>>,
}

impl MemberRow {
    /// Spec §2.6.
    #[must_use]
    pub fn json(&self, community_id: &str) -> Value {
        json!({
            "community_id": community_id, "fid": self.fid, "nick": self.nick,
            "roles": self.roles, "joined_at": self.joined_at,
            "persona": self.persona.as_ref().and_then(|p| unexpired(&p.0)),
        })
    }
}

/// A persona certificate that has not run out (spec §2.11.4): hosts do not hand out an expired
/// one, so the member shows as the root identity.
#[must_use]
pub fn unexpired(cert: &Value) -> Option<&Value> {
    let now = u64::try_from(super::ids::now_ms() / 1000).unwrap_or(0);
    let expires = cert["statement"]["expires_at"].as_u64()?;
    (expires > now).then_some(cert)
}

/// Selects members with their roles; append a `WHERE` on `m.` columns.
pub const MEMBER_SELECT: &str = "SELECT m.fid, m.nick, m.joined_at, m.persona, \
    COALESCE(array_agg(r.role_id) FILTER (WHERE r.role_id IS NOT NULL), '{}') AS roles \
    FROM chat_members m LEFT JOIN chat_member_roles r \
      ON r.community_id = m.community_id AND r.fid = m.fid";
/// The group-by that goes with [`MEMBER_SELECT`].
pub const MEMBER_GROUP: &str = "GROUP BY m.fid, m.nick, m.joined_at, m.persona";

/// Column list of `chat_channels` as [`ChannelRow`] reads it.
pub const CHANNEL_COLS: &str = "id, community_id, type AS kind, name, topic, parent_id, position, \
    overwrites, inherit_overwrites, group_id, scope_id, last_message_id, owner, icon, created_at, \
    slowmode_seconds";

/// `chat_channels`.
#[derive(Clone, Debug, FromRow)]
pub struct ChannelRow {
    pub id: String,
    pub community_id: Option<String>,
    pub kind: String,
    pub name: Option<String>,
    pub topic: Option<String>,
    pub parent_id: Option<String>,
    pub position: i32,
    pub overwrites: Json<Vec<Overwrite>>,
    pub inherit_overwrites: bool,
    pub group_id: Option<String>,
    #[allow(dead_code)]
    pub scope_id: Option<String>,
    pub last_message_id: Option<String>,
    pub owner: Option<String>,
    pub icon: Option<String>,
    pub created_at: i64,
    pub slowmode_seconds: i32,
}

impl ChannelRow {
    /// Spec §2.4. `recipients` is set for DMs.
    #[must_use]
    pub fn json(&self, host: &str, recipients: Option<&[String]>) -> Value {
        json!({
            "id": self.id, "community_id": self.community_id, "host": host, "type": self.kind,
            "name": self.name, "topic": self.topic, "parent_id": self.parent_id,
            "position": self.position, "overwrites": self.overwrites.0,
            "inherit_overwrites": self.inherit_overwrites, "group_id": self.group_id,
            "last_message_id": self.last_message_id, "recipients": recipients,
            "owner": self.owner, "icon": self.icon, "created_at": self.created_at,
            "slowmode_seconds": self.slowmode_seconds,
        })
    }

    /// Whether this is a DM or group DM.
    #[must_use]
    pub fn is_dm(&self) -> bool {
        self.community_id.is_none()
    }

    /// Whether the channel can hold messages (not a category, not voice).
    #[must_use]
    pub fn is_text(&self) -> bool {
        matches!(
            self.kind.as_str(),
            "text" | "announcement" | "forum" | "dm" | "group_dm"
        )
    }
}
