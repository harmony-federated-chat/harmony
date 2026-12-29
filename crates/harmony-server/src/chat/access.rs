// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Loading communities, members and channels together with what the caller may do
//! (spec §2.5). Handlers call these first; they implement the visibility rule of §5.1:
//! objects the caller cannot see are `NOT_FOUND`, objects they see but may not use are
//! `MISSING_PERMISSION`.

use sqlx::PgPool;

use crate::federation::CommunityPolicy;
use serde_json::Value;

use super::{
    error::{ChatCode, ChatError, ChatResult},
    model::{
        CHANNEL_COLS, ChannelRow, CommunityRow, MEMBER_GROUP, MEMBER_SELECT, MemberRow, RoleRow,
    },
    perms::{self, Overwrite, Subject},
    state::ChatState,
};

pub(crate) async fn community(pool: &PgPool, id: &str) -> ChatResult<Option<CommunityRow>> {
    Ok(sqlx::query_as(
        "SELECT id, name, description, icon, banner, owner, created_at, federation_policy, closed_at FROM chat_communities WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?)
}

pub(crate) async fn roles(pool: &PgPool, community_id: &str) -> ChatResult<Vec<RoleRow>> {
    Ok(sqlx::query_as(
        "SELECT id, community_id, name, color, position, permissions, hoist, mentionable \
         FROM chat_roles WHERE community_id = $1 ORDER BY position, id",
    )
    .bind(community_id)
    .fetch_all(pool)
    .await?)
}

pub(crate) async fn member<'e>(
    db: impl sqlx::PgExecutor<'e>,
    community_id: &str,
    fid: &str,
) -> ChatResult<Option<MemberRow>> {
    Ok(sqlx::query_as(&format!(
        "{MEMBER_SELECT} WHERE m.community_id = $1 AND m.fid = $2 {MEMBER_GROUP}"
    ))
    .bind(community_id)
    .bind(fid)
    .fetch_optional(db)
    .await?)
}

pub(crate) async fn members(pool: &PgPool, community_id: &str) -> ChatResult<Vec<MemberRow>> {
    Ok(sqlx::query_as(&format!(
        "{MEMBER_SELECT} WHERE m.community_id = $1 {MEMBER_GROUP} ORDER BY m.fid"
    ))
    .bind(community_id)
    .fetch_all(pool)
    .await?)
}

/// Up to `limit` members whose FID comes after `after`.
pub(crate) async fn members_after(
    pool: &PgPool,
    community_id: &str,
    after: &str,
    limit: i64,
) -> ChatResult<Vec<MemberRow>> {
    Ok(sqlx::query_as(&format!(
        "{MEMBER_SELECT} WHERE m.community_id = $1 AND m.fid > $2 {MEMBER_GROUP} \
         ORDER BY m.fid LIMIT $3"
    ))
    .bind(community_id)
    .bind(after)
    .bind(limit)
    .fetch_all(pool)
    .await?)
}

pub(crate) async fn member_count<'e>(
    db: impl sqlx::PgExecutor<'e>,
    community_id: &str,
) -> ChatResult<i64> {
    Ok(
        sqlx::query_scalar("SELECT count(*) FROM chat_members WHERE community_id = $1")
            .bind(community_id)
            .fetch_one(db)
            .await?,
    )
}

pub(crate) async fn channel<'e>(
    db: impl sqlx::PgExecutor<'e>,
    id: &str,
) -> ChatResult<Option<ChannelRow>> {
    Ok(sqlx::query_as(&format!(
        "SELECT {CHANNEL_COLS} FROM chat_channels WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(db)
    .await?)
}

/// Loads the channel row with a lock until the transaction ends, so that concurrent edits are
/// applied one after the other on top of each other instead of overwriting each other.
pub(crate) async fn channel_for_update(
    tx: &mut sqlx::PgConnection,
    id: &str,
) -> ChatResult<Option<ChannelRow>> {
    Ok(sqlx::query_as(&format!(
        "SELECT {CHANNEL_COLS} FROM chat_channels WHERE id = $1 FOR UPDATE"
    ))
    .bind(id)
    .fetch_optional(tx)
    .await?)
}

/// Loads the channel row and keeps it from being changed or deleted until the transaction
/// ends.
pub(crate) async fn channel_for_share(
    tx: &mut sqlx::PgConnection,
    id: &str,
) -> ChatResult<Option<ChannelRow>> {
    Ok(sqlx::query_as(&format!(
        "SELECT {CHANNEL_COLS} FROM chat_channels WHERE id = $1 FOR SHARE"
    ))
    .bind(id)
    .fetch_optional(tx)
    .await?)
}

pub(crate) async fn channels(pool: &PgPool, community_id: &str) -> ChatResult<Vec<ChannelRow>> {
    Ok(sqlx::query_as(&format!(
        "SELECT {CHANNEL_COLS} FROM chat_channels WHERE community_id = $1 ORDER BY position, id"
    ))
    .bind(community_id)
    .fetch_all(pool)
    .await?)
}

/// The participants of a DM that have accepted it (spec §3.3.1): those who take part in its
/// MLS group, see its events and may read and write.
pub(crate) async fn dm_recipients(pool: &PgPool, channel_id: &str) -> ChatResult<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT fid FROM chat_dm_recipients WHERE channel_id = $1 AND accepted ORDER BY fid",
    )
    .bind(channel_id)
    .fetch_all(pool)
    .await?)
}

/// All participants of a DM, those that have not accepted yet included.
pub(crate) async fn dm_all_recipients(pool: &PgPool, channel_id: &str) -> ChatResult<Vec<String>> {
    Ok(
        sqlx::query_scalar("SELECT fid FROM chat_dm_recipients WHERE channel_id = $1 ORDER BY fid")
            .bind(channel_id)
            .fetch_all(pool)
            .await?,
    )
}

/// The participants of a DM that have not accepted it yet (spec §3.3.1).
pub(crate) async fn dm_pending(pool: &PgPool, channel_id: &str) -> ChatResult<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT fid FROM chat_dm_recipients WHERE channel_id = $1 AND NOT accepted ORDER BY fid",
    )
    .bind(channel_id)
    .fetch_all(pool)
    .await?)
}

/// Whether anyone in the DM has not accepted yet: the DM is still a message request, so
/// nothing that needs both sides (read receipts, typing, presence) applies (spec §3.3.1).
pub(crate) async fn dm_is_request(pool: &PgPool, channel_id: &str) -> ChatResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM chat_dm_recipients WHERE channel_id = $1 AND NOT accepted)",
    )
    .bind(channel_id)
    .fetch_one(pool)
    .await?)
}

/// What the effective overwrite list of `channel` is (spec §2.5.3): the category's if inherited.
/// A channel that inherits from a category that is not there is hidden from everyone but the
/// owner and administrators: its own list says nothing about who may see it.
pub(crate) async fn effective_overwrites(
    pool: &PgPool,
    channel: &ChannelRow,
) -> ChatResult<Vec<Overwrite>> {
    let parent = match &channel.parent_id {
        Some(parent) if channel.inherit_overwrites => self::channel(pool, parent).await?,
        _ => None,
    };
    Ok(inherited_overwrites(channel, parent.as_ref()))
}

/// [`effective_overwrites`] with the row of the channel's category (`None`: it is not there).
pub(crate) fn inherited_overwrites(
    channel: &ChannelRow,
    parent: Option<&ChannelRow>,
) -> Vec<Overwrite> {
    if !channel.inherit_overwrites || channel.parent_id.is_none() {
        return channel.overwrites.0.clone();
    }
    match parent {
        Some(parent) => parent.overwrites.0.clone(),
        None => vec![Overwrite {
            kind: "role".to_owned(),
            // @everyone has the community's ID.
            id: channel.community_id.clone().unwrap_or_default(),
            allow: "0".to_owned(),
            deny: perms::VIEW_CHANNEL.to_string(),
        }],
    }
}

/// A caller inside a community.
#[derive(Clone, Debug)]
pub struct CommunityAccess {
    pub community: CommunityRow,
    pub roles: Vec<RoleRow>,
    pub member: MemberRow,
    /// Base permissions (§2.5.2); `u64::MAX` for the owner and administrators.
    pub base: u64,
}

impl CommunityAccess {
    /// Whether the caller has the community-scope permission `bit`.
    #[must_use]
    pub fn has(&self, bit: u64) -> bool {
        perms::is_all(self.base) || self.base & bit != 0
    }

    /// Requires a community-scope permission.
    ///
    /// # Errors
    ///
    /// `MISSING_PERMISSION`.
    pub fn require(&self, bit: u64) -> ChatResult<()> {
        if self.has(bit) {
            Ok(())
        } else {
            Err(ChatError::missing_permission(perms::name(bit)))
        }
    }

    /// Whether the caller owns the community.
    #[must_use]
    pub fn is_owner(&self) -> bool {
        self.community.owner == self.member.fid
    }

    /// Position of the caller's highest role (the owner outranks everything).
    #[must_use]
    pub fn position(&self) -> i32 {
        if self.is_owner() {
            return i32::MAX;
        }
        highest_position(&self.roles, &self.member)
    }
}

/// Position of the highest role of `member` (0 = only `@everyone`).
#[must_use]
pub fn highest_position(roles: &[RoleRow], member: &MemberRow) -> i32 {
    roles
        .iter()
        .filter(|r| member.roles.contains(&r.id))
        .map(|r| r.position)
        .max()
        .unwrap_or(0)
}

/// Base permissions of `member` (spec §2.5.2).
#[must_use]
pub fn base_permissions(community: &CommunityRow, roles: &[RoleRow], member: &MemberRow) -> u64 {
    let everyone = roles
        .iter()
        .find(|r| r.id == community.id)
        .map_or(0, RoleRow::bits);
    perms::base(
        community.owner == member.fid,
        everyone,
        roles
            .iter()
            .filter(|r| member.roles.contains(&r.id))
            .map(RoleRow::bits),
    )
}

/// Resolved channel permissions of `member` given the effective overwrites.
#[must_use]
pub fn channel_permissions(
    community: &CommunityRow,
    base: u64,
    member: &MemberRow,
    overwrites: &[Overwrite],
) -> u64 {
    perms::resolve(
        base,
        &Subject {
            fid: &member.fid,
            owner: community.owner == member.fid,
            everyone_role: &community.id,
            roles: &member.roles,
        },
        overwrites,
    )
}

/// Refuses a community policy that shuts out the server of its owner, who could not undo it.
pub(crate) fn check_owner_admitted(
    state: &ChatState,
    field: &str,
    policy: &Value,
    owner: &str,
) -> ChatResult<()> {
    match owner.rsplit_once('@') {
        Some((_, domain))
            if !domain.eq_ignore_ascii_case(state.host())
                && !CommunityPolicy::from_json(policy).permits(state.host(), domain) =>
        {
            Err(ChatError::validation(
                field,
                "the owner's server must be able to take part",
            ))
        }
        _ => Ok(()),
    }
}

/// Whether `community` serves `fid`: nobody while it is closed, else those whom
/// [`policy_allows`]. Everything that serves a community asks here.
///
/// # Errors
///
/// `MISSING_PERMISSION`.
pub(crate) fn federation_allows(
    state: &ChatState,
    community: &CommunityRow,
    fid: &str,
) -> ChatResult<()> {
    if community.closed_at.is_some() {
        return Err(ChatError::missing_permission("CLOSED"));
    }
    policy_allows(state, community, fid)
}

/// Whether the federation policies let `fid` take part in `community` on this host (spec §10.1):
/// the server-wide lists first, then the community's own. Actors of this server always may.
///
/// # Errors
///
/// `MISSING_PERMISSION` for an actor of a server the policies exclude.
pub(crate) fn policy_allows(
    state: &ChatState,
    community: &CommunityRow,
    fid: &str,
) -> ChatResult<()> {
    let Some((_, domain)) = fid.rsplit_once('@') else {
        return Err(ChatError::unauthorized());
    };
    if domain.eq_ignore_ascii_case(state.host()) {
        return Ok(());
    }
    let community_policy = CommunityPolicy::from_json(&community.federation_policy.0);
    if state.federation().policy.permits(domain) && community_policy.permits(state.host(), domain) {
        Ok(())
    } else {
        Err(ChatError::missing_permission("FEDERATION"))
    }
}

/// Whether the server-wide policy admits `fid`. Actors of this server always are.
pub(crate) fn server_admits(state: &ChatState, fid: &str) -> bool {
    fid.rsplit_once('@').is_none_or(|(_, domain)| {
        domain.eq_ignore_ascii_case(state.host()) || state.federation().policy.permits(domain)
    })
}

/// [`dm_recipients`] without those of a blocked server: they stay in the DM, but are served
/// nothing, as blocked members of a community are.
pub(crate) async fn dm_served(state: &ChatState, channel_id: &str) -> ChatResult<Vec<String>> {
    let mut recipients = dm_recipients(state.pool(), channel_id).await?;
    recipients.retain(|fid| server_admits(state, fid));
    Ok(recipients)
}

/// [`federation_allows`] for many actors of the community of a group or channel. Without a
/// community (a DM) the server-wide policy alone decides.
///
/// # Errors
///
/// The database error.
pub(crate) async fn admission<'a>(
    state: &'a ChatState,
    community_id: Option<&str>,
) -> ChatResult<impl Fn(&str) -> bool + 'a> {
    let community = match community_id {
        Some(id) => community(state.pool(), id).await?,
        None => None,
    };
    Ok(move |fid: &str| match &community {
        Some(c) => federation_allows(state, c, fid).is_ok(),
        None => server_admits(state, fid),
    })
}

/// The members of a community whom the federation policies admit: blocked members keep their
/// membership (lifting the block brings them back) but are served nothing (spec §10.1).
pub(crate) async fn admitted_members(
    state: &ChatState,
    community: &CommunityRow,
) -> ChatResult<Vec<MemberRow>> {
    let mut members = members(state.pool(), &community.id).await?;
    members.retain(|m| federation_allows(state, community, &m.fid).is_ok());
    Ok(members)
}

/// Loads a community the caller belongs to.
///
/// # Errors
///
/// `NOT_FOUND` if it does not exist or the caller is not a member.
pub async fn community_access(
    state: &ChatState,
    fid: &str,
    community_id: &str,
) -> ChatResult<CommunityAccess> {
    let pool = state.pool();
    let community = community(pool, community_id)
        .await?
        .ok_or_else(ChatError::not_found)?;
    let member = member(pool, community_id, fid)
        .await?
        .ok_or_else(ChatError::not_found)?;
    federation_allows(state, &community, fid)?;
    let roles = roles(pool, community_id).await?;
    let base = base_permissions(&community, &roles, &member);
    Ok(CommunityAccess {
        community,
        roles,
        member,
        base,
    })
}

/// [`community_access`] for the lists of everything an actor has (`ready`, read states): a
/// community that refuses, or that the actor just left, is left out instead of failing them.
pub(crate) async fn community_if_served(
    state: &ChatState,
    fid: &str,
    community_id: &str,
) -> ChatResult<Option<CommunityAccess>> {
    match community_access(state, fid, community_id).await {
        Ok(access) => Ok(Some(access)),
        Err(err) if matches!(err.code(), ChatCode::NotFound | ChatCode::MissingPermission) => {
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

/// A caller looking at one channel.
#[derive(Clone, Debug)]
pub struct ChannelAccess {
    pub channel: ChannelRow,
    /// `None` for DMs.
    pub community: Option<CommunityAccess>,
    /// Resolved permissions in the channel.
    pub perms: u64,
    /// For DMs: all participants.
    pub recipients: Vec<String>,
}

impl ChannelAccess {
    /// Whether the caller has the channel permission `bit`.
    #[must_use]
    pub fn has(&self, bit: u64) -> bool {
        perms::is_all(self.perms) || self.perms & bit != 0
    }

    /// Requires a permission in the channel.
    ///
    /// # Errors
    ///
    /// `MISSING_PERMISSION`.
    pub fn require(&self, bit: u64) -> ChatResult<()> {
        if self.has(bit) {
            Ok(())
        } else {
            Err(ChatError::missing_permission(perms::name(bit)))
        }
    }

    /// The point in time before which the caller must not be served content (spec §3.4).
    #[must_use]
    pub fn history_floor(&self) -> i64 {
        match &self.community {
            Some(c) if !self.has(perms::READ_MESSAGE_HISTORY) => c.member.joined_at,
            _ => 0,
        }
    }
}

/// Loads a channel the caller can view.
///
/// # Errors
///
/// `NOT_FOUND` if it does not exist or the caller cannot view it.
pub async fn channel_access(
    state: &ChatState,
    fid: &str,
    channel_id: &str,
) -> ChatResult<ChannelAccess> {
    let pool = state.pool();
    let channel = channel(pool, channel_id)
        .await?
        .ok_or_else(ChatError::not_found)?;
    if let Some(community_id) = channel.community_id.clone() {
        let community = community_access(state, fid, &community_id).await?;
        let overwrites = effective_overwrites(pool, &channel).await?;
        let perms = channel_permissions(
            &community.community,
            community.base,
            &community.member,
            &overwrites,
        );
        let access = ChannelAccess {
            channel,
            community: Some(community),
            perms,
            recipients: Vec::new(),
        };
        if !access.has(perms::VIEW_CHANNEL) {
            return Err(ChatError::not_found());
        }
        Ok(access)
    } else {
        let recipients = dm_served(state, channel_id).await?;
        if !recipients.iter().any(|r| r == fid) {
            if !server_admits(state, fid)
                && dm_recipients(pool, channel_id)
                    .await?
                    .iter()
                    .any(|r| r == fid)
            {
                return Err(ChatError::missing_permission("FEDERATION"));
            }
            return Err(ChatError::not_found());
        }
        Ok(ChannelAccess {
            channel,
            community: None,
            perms: perms::DM_PERMISSIONS,
            recipients,
        })
    }
}

/// The FIDs that can view `channel` (admitted members with `VIEW_CHANNEL`, or DM participants).
pub async fn channel_viewers(state: &ChatState, channel: &ChannelRow) -> ChatResult<Vec<String>> {
    let pool = state.pool();
    let Some(community_id) = &channel.community_id else {
        return dm_served(state, &channel.id).await;
    };
    let Some(community) = community(pool, community_id).await? else {
        return Ok(Vec::new());
    };
    let roles = roles(pool, community_id).await?;
    let overwrites = effective_overwrites(pool, channel).await?;
    let members = admitted_members(state, &community).await?;
    Ok(viewers_among(&community, &roles, &members, &overwrites))
}

/// The members with `VIEW_CHANNEL` under `overwrites`.
fn viewers_among(
    community: &CommunityRow,
    roles: &[RoleRow],
    members: &[MemberRow],
    overwrites: &[Overwrite],
) -> Vec<String> {
    members
        .iter()
        .filter(|m| {
            let base = base_permissions(community, roles, m);
            perms::is_all(base)
                || channel_permissions(community, base, m, overwrites) & perms::VIEW_CHANNEL != 0
        })
        .map(|m| m.fid.clone())
        .collect()
}

/// A community loaded once, to compute who views each of its channels: what [`channel_viewers`]
/// answers for one, without loading the members again for every channel.
pub(crate) struct Viewing {
    community: Option<CommunityRow>,
    roles: Vec<RoleRow>,
    members: Vec<MemberRow>,
    pub channels: Vec<ChannelRow>,
}

impl Viewing {
    pub async fn load(state: &ChatState, community_id: &str) -> ChatResult<Self> {
        let pool = state.pool();
        let community = community(pool, community_id).await?;
        let members = match &community {
            Some(community) => admitted_members(state, community).await?,
            None => Vec::new(),
        };
        Ok(Self {
            roles: roles(pool, community_id).await?,
            channels: channels(pool, community_id).await?,
            community,
            members,
        })
    }

    pub fn viewers(&self, channel: &ChannelRow) -> Vec<String> {
        let Some(community) = &self.community else {
            return Vec::new();
        };
        let parent = channel
            .parent_id
            .as_ref()
            .filter(|_| channel.inherit_overwrites)
            .and_then(|parent| self.channels.iter().find(|c| c.id == *parent));
        let overwrites = inherited_overwrites(channel, parent);
        viewers_among(community, &self.roles, &self.members, &overwrites)
    }
}

/// The FIDs of the members of a community whom the federation policies admit.
pub async fn member_fids(state: &ChatState, community_id: &str) -> ChatResult<Vec<String>> {
    let mut fids: Vec<String> =
        sqlx::query_scalar("SELECT fid FROM chat_members WHERE community_id = $1 ORDER BY fid")
            .bind(community_id)
            .fetch_all(state.pool())
            .await?;
    let admitted = admission(state, Some(community_id)).await?;
    fids.retain(|f| admitted(f));
    Ok(fids)
}
