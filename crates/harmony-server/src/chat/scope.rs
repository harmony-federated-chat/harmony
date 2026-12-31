// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Scopes and desired group membership (spec §4.3): which channels share an MLS group, who
//! should be in it, and the leases that ask one device to create a group or to commit changes.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use sqlx::PgConnection;

use super::{
    access,
    auth::Caller,
    error::{ChatCode, ChatResult},
    ids::{lease_id, now_ms},
    model::{CHANNEL_COLS, ChannelRow},
    perms::Overwrite,
    state::ChatState,
};

/// How long a lease is valid (spec §4.4.2, §4.3.4).
pub const LEASE_MS: i64 = 30_000;
/// At most this many adds and removes per lease (spec §4.4.2, §7).
pub const MAX_ADDS: usize = 50;
/// See [`MAX_ADDS`].
pub const MAX_REMOVES: usize = 100;
/// Epoch age after which the host asks for an update commit (spec §4.4.8).
pub const ROTATE_AFTER_MS: i64 = 7 * 24 * 3600 * 1000;

/// A device: `(fid, session_id)`.
pub type Device = (String, String);

/// The scope id of spec §4.3.2.
#[must_use]
pub fn scope_id(community_id: &str, overwrites: &[Overwrite]) -> String {
    harmony_e2ee::scope_id(
        community_id,
        overwrites.iter().map(|o| {
            (
                o.kind.as_str(),
                o.id.as_str(),
                o.allow_bits(),
                o.deny_bits(),
            )
        }),
    )
    .to_b64u()
}

/// One at a time for the scopes of a community and their groups, until the transaction ends:
/// a group that is made meanwhile is seen, and its channels are found by whoever makes it.
/// Taken before any lock on a channel's row.
pub(crate) async fn lock_scopes(db: &mut PgConnection, community_id: &str) -> ChatResult<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("scopes:{community_id}"))
        .execute(db)
        .await?;
    Ok(())
}

/// Whether channels of this type hold messages and so have a scope.
fn has_scope(kind: &str) -> bool {
    matches!(kind, "text" | "announcement" | "forum" | "voice")
}

/// The scope that follows from the overwrites of `channel`, if it differs from the stored one.
/// `all` holds the channels by ID, its category among them.
fn new_scope(channel: &ChannelRow, all: &BTreeMap<&str, &ChannelRow>) -> Option<String> {
    let community = channel.community_id.as_deref()?;
    if !has_scope(&channel.kind) {
        return None;
    }
    let parent = channel
        .parent_id
        .as_deref()
        .filter(|_| channel.inherit_overwrites)
        .and_then(|p| all.get(p).copied());
    let scope = scope_id(community, &access::inherited_overwrites(channel, parent));
    (channel.scope_id.as_ref() != Some(&scope)).then_some(scope)
}

fn by_id(channels: &[ChannelRow]) -> BTreeMap<&str, &ChannelRow> {
    channels.iter().map(|c| (c.id.as_str(), c)).collect()
}

/// Writes the scopes and groups that follow from the overwrites, in the transaction that changes
/// them and holds [`lock_scopes`]: they are never seen apart. A group that does not exist yet is
/// asked for by [`refresh_channel`] afterwards.
pub(crate) async fn rescope(db: &mut PgConnection, community_id: &str) -> ChatResult<()> {
    let channels: Vec<ChannelRow> = sqlx::query_as(&format!(
        "SELECT {CHANNEL_COLS} FROM chat_channels WHERE community_id = $1 ORDER BY id"
    ))
    .bind(community_id)
    .fetch_all(&mut *db)
    .await?;
    let all = by_id(&channels);
    for channel in &channels {
        let Some(scope) = new_scope(channel, &all) else {
            continue;
        };
        sqlx::query(
            "UPDATE chat_channels SET scope_id = $2, group_id = \
               (SELECT group_id FROM chat_groups WHERE kind = 'scope' AND community_id = $3 \
                AND scope_id = $2 AND NOT archived ORDER BY created_at LIMIT 1) \
             WHERE id = $1",
        )
        .bind(&channel.id)
        .bind(&scope)
        .bind(community_id)
        .execute(&mut *db)
        .await?;
    }
    Ok(())
}

/// Repairs what a change that failed half-way left: channels whose scope is not the one of their
/// overwrites, and scope groups no channel uses.
pub(crate) async fn sweep(state: &ChatState) -> ChatResult<()> {
    // One channel of each kind that can differ (the same category or overwrites and the same
    // stored scope give the same answer), and the categories they look up.
    let channels: Vec<ChannelRow> = sqlx::query_as(&format!(
        "(SELECT DISTINCT ON (community_id, scope_id, parent_id, inherit_overwrites, overwrites) \
          {CHANNEL_COLS} FROM chat_channels \
          WHERE community_id IS NOT NULL AND type IN ('text', 'announcement', 'forum', 'voice')) \
         UNION ALL SELECT {CHANNEL_COLS} FROM chat_channels \
          WHERE community_id IS NOT NULL AND type = 'category'"
    ))
    .fetch_all(state.pool())
    .await?;
    let all = by_id(&channels);
    let mut broken: BTreeSet<String> = channels
        .iter()
        .filter(|c| new_scope(c, &all).is_some())
        .filter_map(|c| c.community_id.clone())
        .collect();
    let unused: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT g.community_id FROM chat_groups g WHERE g.kind = 'scope' \
         AND NOT g.archived AND g.community_id IS NOT NULL AND NOT EXISTS \
           (SELECT 1 FROM chat_channels c WHERE c.community_id = g.community_id \
            AND c.scope_id = g.scope_id)",
    )
    .fetch_all(state.pool())
    .await?;
    broken.extend(unused);
    for community in broken {
        let mut tx = state.pool().begin().await?;
        lock_scopes(&mut tx, &community).await?;
        rescope(&mut tx, &community).await?;
        tx.commit().await?;
        refresh_community(state, &community).await?;
        reconcile_community(state, &community).await?;
    }
    Ok(())
}

/// Recomputes the scope of a text channel and points it at the active group of that scope, or
/// asks a device to create one (spec §4.3.4, §4.3.6). `preferred` is the device that made the
/// change.
pub async fn refresh_channel(
    state: &ChatState,
    channel_id: &str,
    preferred: Option<&Caller>,
) -> ChatResult<()> {
    let pool = state.pool();
    let Some(channel) = access::channel(pool, channel_id).await? else {
        return Ok(());
    };
    let Some(community_id) = channel.community_id.clone() else {
        return Ok(());
    };
    if !has_scope(&channel.kind) {
        return Ok(());
    }
    // Everything the scope and the group depend on is read under the locks, on the one
    // connection: what was read before may be over.
    let mut tx = pool.begin().await?;
    lock_scopes(&mut tx, &community_id).await?;
    sqlx::query("SELECT id FROM chat_channels WHERE id = $1 FOR NO KEY UPDATE")
        .bind(channel_id)
        .execute(&mut *tx)
        .await?;
    let Some(channel) = access::channel(&mut *tx, channel_id).await? else {
        return Ok(());
    };
    let parent = match &channel.parent_id {
        Some(parent) if channel.inherit_overwrites => access::channel(&mut *tx, parent).await?,
        _ => None,
    };
    let scope = scope_id(
        &community_id,
        &access::inherited_overwrites(&channel, parent.as_ref()),
    );
    let group: Option<String> = sqlx::query_scalar(
        "SELECT group_id FROM chat_groups \
         WHERE kind = 'scope' AND community_id = $1 AND scope_id = $2 AND NOT archived \
         ORDER BY created_at LIMIT 1",
    )
    .bind(&community_id)
    .bind(&scope)
    .fetch_optional(&mut *tx)
    .await?;
    sqlx::query("UPDATE chat_channels SET scope_id = $2, group_id = $3 WHERE id = $1")
        .bind(channel_id)
        .bind(&scope)
        .bind(&group)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    if group.is_none() {
        request_group(state, &community_id, &scope, Some(channel_id), preferred).await?;
    }
    Ok(())
}

/// Refreshes every text channel of a community.
pub async fn refresh_community(state: &ChatState, community_id: &str) -> ChatResult<()> {
    for channel in access::channels(state.pool(), community_id).await? {
        refresh_channel(state, &channel.id, None).await?;
    }
    archive_unused(state, community_id).await
}

/// Archives scope groups no channel uses any more (spec §4.3.6).
async fn archive_unused(state: &ChatState, community_id: &str) -> ChatResult<()> {
    let mut tx = state.pool().begin().await?;
    lock_scopes(&mut tx, community_id).await?;
    sqlx::query(
        "UPDATE chat_groups g SET archived = true WHERE g.kind = 'scope' AND g.community_id = $1 \
         AND NOT g.archived AND NOT EXISTS \
           (SELECT 1 FROM chat_channels c WHERE c.community_id = $1 AND c.scope_id = g.scope_id)",
    )
    .bind(community_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Candidates for a lease: devices with the preferred one first, then the most recently seen.
/// Those in `let_expire` (they had a lease for this and did nothing with it) come last, the
/// latest of them at the end, so that a device that never commits holds nothing up for good.
async fn candidates(
    state: &ChatState,
    fids: &[String],
    preferred: Option<&Caller>,
    roster_of: Option<&str>,
    let_expire: &[Device],
) -> ChatResult<Vec<Device>> {
    let rows: Vec<(String, String)> = if let Some(group) = roster_of {
        sqlx::query_as(
            "SELECT m.fid, m.session_id FROM chat_group_members m \
             JOIN chat_devices d ON d.fid = m.fid AND d.session_id = m.session_id \
             WHERE m.group_id = $1 AND NOT d.retired \
               AND NOT EXISTS (SELECT 1 FROM chat_welcomes w WHERE w.group_id = m.group_id \
                               AND w.fid = m.fid AND w.session_id = m.session_id) \
             ORDER BY d.keeper DESC, d.last_seen DESC",
        )
        .bind(group)
        .fetch_all(state.pool())
        .await?
    } else {
        sqlx::query_as(
            "SELECT fid, session_id FROM chat_devices \
             WHERE fid = ANY($1) AND NOT retired AND (approved OR NOT $2) \
             ORDER BY keeper DESC, last_seen DESC",
        )
        .bind(fids)
        .bind(state.approvals_enforced())
        .fetch_all(state.pool())
        .await?
    };
    let mut out = rows;
    if let Some(p) = preferred
        && let Some(pos) = out.iter().position(|d| d.0 == p.fid && d.1 == p.session)
    {
        let d = out.remove(pos);
        out.insert(0, d);
    }
    // Stable, and `None` (never let one expire) sorts first.
    out.sort_by_key(|d| let_expire.iter().position(|e| e == d));
    Ok(out)
}

/// The payload of `mls.reconcile`.
fn reconcile_event(
    id: &str,
    group_id: &str,
    epoch: i64,
    expires_at: i64,
    add: &[Value],
    remove: &[Value],
    rotate: bool,
) -> Value {
    json!({
        "lease_id": id, "group_id": group_id, "epoch": epoch, "expires_at": expires_at,
        "add": add, "remove": remove, "rotate": rotate,
    })
}

#[derive(sqlx::FromRow)]
struct LiveLease {
    id: String,
    kind: String,
    group_kind: Option<String>,
    community_id: Option<String>,
    scope_id: Option<String>,
    channel_id: Option<String>,
    group_id: Option<String>,
    epoch: Option<i64>,
    adds: sqlx::types::Json<Vec<Value>>,
    removes: sqlx::types::Json<Vec<Value>>,
    rotate: bool,
    expires_at: i64,
}

/// Sends a device that connects the leases it still holds (spec §4.4.2): it may have lost them
/// with the connection or the page they came on. They keep their id and their time, so a device
/// that got one twice can still only use it once, and the commit or group is checked when it
/// arrives, as always. The lease of a personal group is sent again by
/// [`super::keys::personal_group_on_connect`].
pub(crate) async fn resend_leases(state: &ChatState, caller: &Caller) -> ChatResult<()> {
    let leases: Vec<LiveLease> = sqlx::query_as(
        "SELECT id, kind, group_kind, community_id, scope_id, channel_id, group_id, epoch, adds, \
         removes, rotate, expires_at FROM chat_leases l \
         WHERE device_fid = $1 AND device_session = $2 AND NOT used AND expires_at > $3 \
         AND group_kind IS DISTINCT FROM 'personal' \
         AND NOT EXISTS (SELECT 1 FROM chat_groups g WHERE l.kind = 'group_needed' \
           AND NOT g.archived AND g.kind = l.group_kind AND (g.channel_id = l.channel_id \
             OR (g.community_id = l.community_id AND g.scope_id = l.scope_id))) \
         ORDER BY expires_at, id",
    )
    .bind(&caller.fid)
    .bind(&caller.session)
    .bind(now_ms())
    .fetch_all(state.pool())
    .await?;
    for l in leases {
        let (name, data) = if l.kind == "reconcile" {
            let Some(group) = group(state, l.group_id.as_deref().unwrap_or_default()).await? else {
                continue;
            };
            if group.archived
                || l.epoch != Some(group.epoch)
                || !access::admission(state, group.community_id.as_deref()).await?(&caller.fid)
                || !serves_actor(state, &group, &caller.fid).await?
            {
                continue;
            }
            let data = reconcile_event(
                &l.id,
                &group.group_id,
                group.epoch,
                l.expires_at,
                &l.adds.0,
                &l.removes.0,
                l.rotate,
            );
            ("mls.reconcile", data)
        } else {
            if !super::keys::device_approved(state, caller).await? {
                continue;
            }
            let dm = l.group_kind.as_deref() == Some("dm");
            let data = json!({
                "lease_id": l.id, "kind": l.group_kind, "community_id": l.community_id,
                "scope_id": l.scope_id, "channel_id": l.channel_id.filter(|_| dm),
                "expires_at": l.expires_at,
            });
            ("mls.group_needed", data)
        };
        state
            .publish_session(&caller.fid, &caller.session, name, data)
            .await;
    }
    Ok(())
}

/// Sends `mls.group_needed` to one device of the future group, unless a lease is pending.
async fn request_group(
    state: &ChatState,
    community_id: &str,
    scope: &str,
    channel_id: Option<&str>,
    preferred: Option<&Caller>,
) -> ChatResult<()> {
    let pool = state.pool();
    let now = now_ms();
    let pending: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM chat_leases WHERE kind = 'group_needed' AND community_id = $1 \
         AND scope_id = $2 AND NOT used AND expires_at > $3)",
    )
    .bind(community_id)
    .bind(scope)
    .bind(now)
    .fetch_one(pool)
    .await?;
    if pending {
        return Ok(());
    }
    let Some(channel_id) = channel_id else {
        return Ok(());
    };
    let Some(channel) = access::channel(pool, channel_id).await? else {
        return Ok(());
    };
    let fids = access::channel_viewers(state, &channel).await?;
    sqlx::query(
        "UPDATE chat_leases SET used = true, expired = true WHERE kind = 'group_needed' \
         AND community_id = $1 AND scope_id = $2 AND NOT used AND expires_at <= $3",
    )
    .bind(community_id)
    .bind(scope)
    .bind(now)
    .execute(pool)
    .await?;
    let let_expire: Vec<Device> = sqlx::query_as(
        "SELECT device_fid, device_session FROM chat_leases WHERE kind = 'group_needed' \
         AND community_id = $1 AND scope_id = $2 AND expired \
         GROUP BY device_fid, device_session ORDER BY max(id)",
    )
    .bind(community_id)
    .bind(scope)
    .fetch_all(pool)
    .await?;
    for (fid, session) in candidates(state, &fids, preferred, None, &let_expire).await? {
        let id = lease_id();
        let expires_at = now + LEASE_MS;
        sqlx::query(
            "INSERT INTO chat_leases (id, kind, group_kind, community_id, scope_id, channel_id, \
             device_fid, device_session, expires_at) VALUES ($1, 'group_needed', 'scope', $2, $3, $4, $5, $6, $7)",
        )
        .bind(&id)
        .bind(community_id)
        .bind(scope)
        .bind(channel_id)
        .bind(&fid)
        .bind(&session)
        .bind(expires_at)
        .execute(pool)
        .await?;
        let data = json!({
            "lease_id": id, "kind": "scope", "community_id": community_id, "scope_id": scope,
            "channel_id": null, "expires_at": expires_at,
        });
        if state
            .publish_session(&fid, &session, "mls.group_needed", data)
            .await
        {
            return Ok(());
        }
        sqlx::query("UPDATE chat_leases SET used = true WHERE id = $1")
            .bind(&id)
            .execute(pool)
            .await?;
    }
    Ok(())
}

/// How long a device that let a DM's lease expire is left alone before the sweep asks it again,
/// so that a client that always fails is not asked every 30 s.
const DM_RETRY_PAUSE_MS: i64 = 5 * 60_000;

/// Leases the group of DM `channel_id` to `device`, unless it has a group or somebody is asked
/// already. An event that reaches nobody takes its lease back, unless `keep` says to leave it
/// for when the device connects. False if there was such an event.
pub(crate) async fn lease_dm_group(
    state: &ChatState,
    channel_id: &str,
    device: &Device,
    keep: bool,
) -> ChatResult<bool> {
    let now = now_ms();
    let id = lease_id();
    let expires_at = now + LEASE_MS;
    // One asker at a time, or two would both find nothing pending.
    let mut tx = state.pool().begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("dm-group:{channel_id}"))
        .execute(&mut *tx)
        .await?;
    let stored = sqlx::query(
        "INSERT INTO chat_leases (id, kind, group_kind, channel_id, device_fid, device_session, expires_at) \
         SELECT $1, 'group_needed', 'dm', $2, $3, $4, $5 \
         WHERE NOT EXISTS (SELECT 1 FROM chat_groups WHERE kind = 'dm' AND channel_id = $2 AND NOT archived) \
         AND NOT EXISTS (SELECT 1 FROM chat_leases WHERE kind = 'group_needed' AND group_kind = 'dm' \
                         AND channel_id = $2 AND NOT used AND expires_at > $6)",
    )
    .bind(&id)
    .bind(channel_id)
    .bind(&device.0)
    .bind(&device.1)
    .bind(expires_at)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    if stored.rows_affected() == 0 {
        return Ok(true);
    }
    let data = json!({
        "lease_id": id, "kind": "dm", "community_id": null, "scope_id": null,
        "channel_id": channel_id, "expires_at": expires_at,
    });
    if state
        .publish_session(&device.0, &device.1, "mls.group_needed", data)
        .await
        || keep
    {
        return Ok(true);
    }
    // Deleted, not marked: the sweep would pile up one for every device that is away.
    sqlx::query("DELETE FROM chat_leases WHERE id = $1")
        .bind(&id)
        .execute(state.pool())
        .await?;
    Ok(false)
}

/// Asks a device of the first of `tiers` of actors that has one to hear it to make the group of
/// DM `channel_id`, if it lacks one (spec §4.3.5). Those who let a lease for it expire come
/// last; with `pause` they are not asked again right away.
async fn request_dm_group(
    state: &ChatState,
    channel_id: &str,
    tiers: &[Vec<String>],
    pause: bool,
) -> ChatResult<()> {
    let expired: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT device_fid, device_session, max(expires_at) FROM chat_leases WHERE kind = 'group_needed' \
         AND group_kind = 'dm' AND channel_id = $1 AND expired \
         GROUP BY device_fid, device_session ORDER BY max(expires_at)",
    )
    .bind(channel_id)
    .fetch_all(state.pool())
    .await?;
    let let_expire: Vec<Device> = expired
        .iter()
        .map(|(f, s, _)| (f.clone(), s.clone()))
        .collect();
    let since = now_ms() - DM_RETRY_PAUSE_MS;
    for fids in tiers {
        for device in candidates(state, fids, None, None, &let_expire).await? {
            let lately = expired
                .iter()
                .any(|(f, s, at)| (f, s) == (&device.0, &device.1) && *at > since);
            if !(pause && lately) && lease_dm_group(state, channel_id, &device, false).await? {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// A DM that `caller` takes part in lacks its group: they connected, so they are asked.
pub(crate) async fn dm_groups_on_connect(state: &ChatState, caller: &Caller) -> ChatResult<()> {
    if !super::keys::device_approved(state, caller).await? {
        return Ok(());
    }
    let lacking: Vec<String> = sqlx::query_scalar(
        "SELECT r.channel_id FROM chat_dm_recipients r WHERE r.fid = $1 AND r.accepted \
         AND NOT EXISTS (SELECT 1 FROM chat_groups g WHERE g.kind = 'dm' \
                         AND g.channel_id = r.channel_id AND NOT g.archived)",
    )
    .bind(&caller.fid)
    .fetch_all(state.pool())
    .await?;
    let device = (caller.fid.clone(), caller.session.clone());
    for channel_id in lacking {
        if access::dm_served(state, &channel_id)
            .await?
            .contains(&caller.fid)
        {
            lease_dm_group(state, &channel_id, &device, false).await?;
        }
    }
    Ok(())
}

/// `fid` accepted DM `channel_id`, which may lack its group: the others who accepted (its
/// creator) are asked first, else `fid`.
pub(crate) async fn dm_group_on_accept(
    state: &ChatState,
    channel_id: &str,
    fid: &str,
) -> ChatResult<()> {
    let (own, others): (Vec<String>, Vec<String>) = access::dm_served(state, channel_id)
        .await?
        .into_iter()
        .partition(|f| f == fid);
    request_dm_group(state, channel_id, &[others, own], false).await
}

/// Asks again for the groups of DMs whose lease expired.
pub(crate) async fn retry_dm_groups(state: &ChatState) -> ChatResult<()> {
    let lacking: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT l.channel_id FROM chat_leases l JOIN chat_channels c ON c.id = l.channel_id \
         WHERE l.kind = 'group_needed' AND l.group_kind = 'dm' AND l.expired \
         AND NOT EXISTS (SELECT 1 FROM chat_groups g WHERE g.kind = 'dm' \
                         AND g.channel_id = l.channel_id AND NOT g.archived)",
    )
    .fetch_all(state.pool())
    .await?;
    for channel_id in lacking {
        let fids = access::dm_served(state, &channel_id).await?;
        request_dm_group(state, &channel_id, &[fids], true).await?;
    }
    Ok(())
}

/// A group row as the scope code needs it.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct GroupRow {
    pub group_id: String,
    pub kind: String,
    pub community_id: Option<String>,
    pub scope_id: Option<String>,
    pub channel_id: Option<String>,
    pub fid: Option<String>,
    pub epoch: i64,
    pub archived: bool,
    pub created_at: i64,
    pub last_commit_at: i64,
}

pub(crate) const GROUP_COLS: &str = "group_id, kind, community_id, scope_id, channel_id, fid, epoch, archived, created_at, last_commit_at";

pub(crate) async fn group(state: &ChatState, group_id: &str) -> ChatResult<Option<GroupRow>> {
    Ok(sqlx::query_as(&format!(
        "SELECT {GROUP_COLS} FROM chat_groups WHERE group_id = $1"
    ))
    .bind(group_id)
    .fetch_optional(state.pool())
    .await?)
}

/// D(g): the devices that should be in the group (spec §4.3.3).
pub async fn desired_devices(state: &ChatState, group: &GroupRow) -> ChatResult<BTreeSet<Device>> {
    devices_of(state, &entitled_actors(state, group).await?).await
}

/// The actors whose devices belong in the group.
async fn entitled_actors(state: &ChatState, group: &GroupRow) -> ChatResult<Vec<String>> {
    if group.archived {
        return Ok(Vec::new());
    }
    Ok(match group.kind.as_str() {
        "scope" => {
            let (Some(community), Some(scope)) = (&group.community_id, &group.scope_id) else {
                return Ok(Vec::new());
            };
            let Some(channel_id) = scope_channel(state, community, scope).await? else {
                return Ok(Vec::new());
            };
            let Some(channel) = access::channel(state.pool(), &channel_id).await? else {
                return Ok(Vec::new());
            };
            access::channel_viewers(state, &channel).await?
        }
        "dm" => match &group.channel_id {
            Some(id) => access::dm_served(state, id).await?,
            None => Vec::new(),
        },
        _ => group.fid.iter().cloned().collect(),
    })
}

/// The actors whose devices the host still serves for a group. A removed one keeps its leaf until
/// somebody commits the removal, but gets nothing and may change nothing until then. An archived
/// group has no entitled actors, so there it is whoever is still in the community.
pub(crate) async fn served_actors(
    state: &ChatState,
    group: &GroupRow,
) -> ChatResult<BTreeSet<String>> {
    let fids = match &group.community_id {
        Some(community) if group.archived => access::member_fids(state, community).await?,
        _ => entitled_actors(state, group).await?,
    };
    Ok(fids.into_iter().collect())
}

/// Whether `fid` is one of [`served_actors`], without working out everybody else.
pub(crate) async fn serves_actor(
    state: &ChatState,
    group: &GroupRow,
    fid: &str,
) -> ChatResult<bool> {
    let pool = state.pool();
    if group.archived {
        return Ok(match &group.community_id {
            Some(community) => {
                access::member(pool, community, fid).await?.is_some()
                    && access::admission(state, Some(community)).await?(fid)
            }
            None => false,
        });
    }
    Ok(match group.kind.as_str() {
        "scope" => {
            let (Some(community), Some(scope)) = (&group.community_id, &group.scope_id) else {
                return Ok(false);
            };
            let Some(channel_id) = scope_channel(state, community, scope).await? else {
                return Ok(false);
            };
            match access::channel_access(state, fid, &channel_id).await {
                Ok(_) => true,
                Err(err)
                    if matches!(err.code(), ChatCode::NotFound | ChatCode::MissingPermission) =>
                {
                    false
                }
                Err(err) => return Err(err),
            }
        }
        "dm" => match &group.channel_id {
            Some(id) => access::dm_served(state, id).await?.iter().any(|r| r == fid),
            None => false,
        },
        _ => group.fid.as_deref() == Some(fid),
    })
}

/// One channel of a scope: all of them have the same viewers.
async fn scope_channel(
    state: &ChatState,
    community: &str,
    scope: &str,
) -> ChatResult<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM chat_channels WHERE community_id = $1 AND scope_id = $2 LIMIT 1",
    )
    .bind(community)
    .bind(scope)
    .fetch_optional(state.pool())
    .await?)
}

/// The active devices of some actors that may receive key material: approved ones (spec
/// §4.2.7), or all when approval is not enforced.
pub async fn devices_of(state: &ChatState, fids: &[String]) -> ChatResult<BTreeSet<Device>> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT fid, session_id FROM chat_devices WHERE fid = ANY($1) AND NOT retired \
         AND NOT shut_out AND (approved OR NOT $2)",
    )
    .bind(fids)
    .bind(state.approvals_enforced())
    .fetch_all(state.pool())
    .await?;
    Ok(rows.into_iter().collect())
}

/// Devices that existed before approvals, of actors without an approved device: they keep the
/// leaves they have while their actor belongs in the group, but are added nowhere new (spec
/// §4.2.7, migration). Once the actor has a root, the others wait for approval like new ones:
/// members send nothing in a group with an unapproved device.
async fn legacy_devices(state: &ChatState, fids: &[String]) -> ChatResult<BTreeSet<Device>> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT fid, session_id FROM chat_devices d WHERE fid = ANY($1) AND NOT retired \
         AND NOT shut_out AND legacy AND NOT approved AND NOT EXISTS \
         (SELECT 1 FROM chat_devices o WHERE o.fid = d.fid AND o.approved)",
    )
    .bind(fids)
    .fetch_all(state.pool())
    .await?;
    Ok(rows.into_iter().collect())
}

/// R(g): the devices that are leaves.
pub async fn roster(state: &ChatState, group_id: &str) -> ChatResult<BTreeSet<Device>> {
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT fid, session_id FROM chat_group_members WHERE group_id = $1")
            .bind(group_id)
            .fetch_all(state.pool())
            .await?;
    Ok(rows.into_iter().collect())
}

/// Compares D(g) with R(g) and, if they differ, leases a roster device to commit the change
/// (spec §4.4.2). Devices that are entitled but cannot be added by anyone who is connected are
/// told to join by external commit (`mls.join_needed`).
pub async fn reconcile_group(state: &ChatState, group_id: &str) -> ChatResult<()> {
    // Each further round means that a commit landed meanwhile.
    while !reconcile_once(state, group_id).await? {}
    Ok(())
}

/// One round of [`reconcile_group`]; false if a commit changed the epoch before the lease was
/// stored, so that what was compared no longer holds.
async fn reconcile_once(state: &ChatState, group_id: &str) -> ChatResult<bool> {
    let Some(group) = group(state, group_id).await? else {
        return Ok(true);
    };
    if group.archived {
        return Ok(true);
    }
    let pool = state.pool();
    let now = now_ms();
    let desired = desired_devices(state, &group).await?;
    let current = roster(state, group_id).await?;
    let adds: Vec<&Device> = desired.difference(&current).collect();
    // Devices whose credential a member reported and the host verified as invalid (spec §4.4.6).
    let reported: BTreeSet<Device> = sqlx::query_as::<_, (String, String)>(
        "SELECT DISTINCT fid, session_id FROM chat_stale_leaves \
         WHERE group_id = $1 AND fid IS NOT NULL AND session_id IS NOT NULL",
    )
    .bind(group_id)
    .fetch_all(pool)
    .await?
    .into_iter()
    .filter(|d| current.contains(d))
    .collect();
    let fids: Vec<String> = current.iter().map(|d| d.0.clone()).collect();
    let legacy = legacy_devices(state, &fids).await?;
    let admitted = access::admission(state, group.community_id.as_deref()).await?;
    let entitled: BTreeSet<String> = entitled_actors(state, &group).await?.into_iter().collect();
    let mut removes: Vec<&Device> = current
        .difference(&desired)
        .filter(|d| !legacy.contains(*d) || !entitled.contains(&d.0) || !admitted(&d.0))
        .collect();
    let extra: Vec<&Device> = reported.iter().filter(|d| !removes.contains(d)).collect();
    removes.extend(extra);
    let rotate = adds.is_empty()
        && removes.is_empty()
        && now - group.last_commit_at > ROTATE_AFTER_MS
        && has_content(state, &group).await?;
    if adds.is_empty() && removes.is_empty() && !rotate {
        return Ok(true);
    }
    let pending: Vec<(String, String, String, sqlx::types::Json<Vec<Value>>)> = sqlx::query_as(
        "SELECT id, device_fid, device_session, adds FROM chat_leases WHERE kind = 'reconcile' AND group_id = $1 \
         AND NOT used AND expires_at > $2",
    )
    .bind(group_id)
    .bind(now)
    .fetch_all(pool)
    .await?;
    // A lease to add a device that has left D(g) since (it signed out before it was added) is
    // void: the commit would be refused. Waiting for it would hold up the removal of others.
    let (live, void): (Vec<_>, Vec<_>) = pending.into_iter().partition(|(.., adds)| {
        adds.iter().all(|d| {
            let part = |key: &str| d[key].as_str().unwrap_or_default().to_owned();
            desired.contains(&(part("fid"), part("session_id")))
        })
    });
    if !live.is_empty() {
        for (_, fid, session, _) in &live {
            if state.is_connected(fid, session).await {
                return Ok(true);
            }
        }
        ask_to_join(state, &group, &adds).await;
        return Ok(true);
    }
    if !void.is_empty() {
        let ids: Vec<String> = void.into_iter().map(|(id, ..)| id).collect();
        sqlx::query("UPDATE chat_leases SET used = true WHERE id = ANY($1)")
            .bind(&ids)
            .execute(pool)
            .await?;
    }
    let add_json: Vec<Value> = adds
        .iter()
        .take(MAX_ADDS)
        .map(|(f, s)| json!({ "fid": f, "session_id": s }))
        .collect();
    let remove_json: Vec<Value> = removes
        .iter()
        .take(MAX_REMOVES)
        .map(|(f, s)| json!({ "fid": f, "session_id": s }))
        .collect();
    sqlx::query(
        "UPDATE chat_leases SET used = true, expired = true WHERE kind = 'reconcile' \
         AND group_id = $1 AND NOT used AND expires_at <= $2",
    )
    .bind(group_id)
    .bind(now)
    .execute(pool)
    .await?;
    let let_expire: Vec<Device> = sqlx::query_as(
        "SELECT device_fid, device_session FROM chat_leases WHERE group_id = $1 AND expired \
         GROUP BY device_fid, device_session ORDER BY max(id)",
    )
    .bind(group_id)
    .fetch_all(pool)
    .await?;
    // Those that are connected first: one that lost its connection may never come back.
    let (mut asked, mut away) = (Vec::new(), Vec::new());
    for device in candidates(state, &[], None, Some(group_id), &let_expire).await? {
        // A device cannot commit its own removal; the lease would be wasted until it expires.
        if !admitted(&device.0) || removes.contains(&&device) {
            continue;
        }
        let connected = state.is_connected(&device.0, &device.1).await;
        let turn = if connected { &mut asked } else { &mut away };
        turn.push((device, connected));
    }
    asked.append(&mut away);
    for ((fid, session), connected) in asked {
        let id = lease_id();
        let expires_at = now + LEASE_MS;
        // The lock waits for a commit under way. A lease for an epoch that is over would be
        // ignored by the device and hold up the next one until it expires.
        let stored = sqlx::query(
            "INSERT INTO chat_leases (id, kind, group_id, device_fid, device_session, epoch, adds, \
             removes, rotate, expires_at) SELECT $1, 'reconcile', group_id, $3, $4, epoch, $6::jsonb, \
             $7::jsonb, $8::boolean, $9::bigint FROM chat_groups WHERE group_id = $2 AND epoch = $5 FOR SHARE",
        )
        .bind(&id)
        .bind(group_id)
        .bind(&fid)
        .bind(&session)
        .bind(group.epoch)
        .bind(sqlx::types::Json(&add_json))
        .bind(sqlx::types::Json(&remove_json))
        .bind(rotate)
        .bind(expires_at)
        .execute(pool)
        .await?;
        if stored.rows_affected() == 0 {
            return Ok(false);
        }
        let data = reconcile_event(
            &id,
            group_id,
            group.epoch,
            expires_at,
            &add_json,
            &remove_json,
            rotate,
        );
        if state
            .publish_session(&fid, &session, "mls.reconcile", data)
            .await
        {
            // It is kept for a device that may resume. The added ones do not wait for that; if
            // one joins, the lease is void.
            if !connected {
                ask_to_join(state, &group, &adds).await;
            }
            return Ok(true);
        }
        sqlx::query("UPDATE chat_leases SET used = true WHERE id = $1")
            .bind(&id)
            .execute(pool)
            .await?;
    }
    // Nobody in the roster can commit.
    ask_to_join(state, &group, &adds).await;
    Ok(true)
}

/// Tells entitled devices that nobody connected can add to join by external commit.
async fn ask_to_join(state: &ChatState, group: &GroupRow, adds: &[&Device]) {
    for (fid, session) in adds.iter().take(MAX_ADDS) {
        let data = json!({ "group_id": group.group_id, "epoch": group.epoch });
        state
            .publish_session(fid, session, "mls.join_needed", data)
            .await;
    }
}

async fn has_content(state: &ChatState, group: &GroupRow) -> ChatResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM chat_messages WHERE group_id = $1 AND created_at > $2)",
    )
    .bind(&group.group_id)
    .bind(group.last_commit_at)
    .fetch_one(state.pool())
    .await?)
}

/// Reconciles every active group of a community.
pub async fn reconcile_community(state: &ChatState, community_id: &str) -> ChatResult<()> {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT group_id FROM chat_groups WHERE community_id = $1 AND NOT archived",
    )
    .bind(community_id)
    .fetch_all(state.pool())
    .await?;
    for id in ids {
        reconcile_group(state, &id).await?;
    }
    Ok(())
}

/// Reconciles every group that has devices of `fid` in it or should have. Text channels of its
/// communities that still have no group are asked for again: the first `mls.group_needed` is
/// lost when no device was connected to the gateway then (a client that creates a community right
/// after it started), and nothing else would ever repeat it.
pub async fn reconcile_actor(state: &ChatState, fid: &str) -> ChatResult<()> {
    let lacking: Vec<String> = sqlx::query_scalar(
        "SELECT c.id FROM chat_channels c JOIN chat_members m ON m.community_id = c.community_id \
         WHERE m.fid = $1 AND c.type IN ('text', 'announcement', 'forum', 'voice') AND c.group_id IS NULL",
    )
    .bind(fid)
    .fetch_all(state.pool())
    .await?;
    for id in lacking {
        refresh_channel(state, &id, None).await?;
    }
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT g.group_id FROM chat_groups g WHERE NOT g.archived AND ( \
           EXISTS (SELECT 1 FROM chat_group_members m WHERE m.group_id = g.group_id AND m.fid = $1) \
           OR g.community_id IN (SELECT community_id FROM chat_members WHERE fid = $1) \
           OR g.channel_id IN (SELECT channel_id FROM chat_dm_recipients WHERE fid = $1) \
           OR g.fid = $1)",
    )
    .bind(fid)
    .fetch_all(state.pool())
    .await?;
    for id in ids {
        reconcile_group(state, &id).await?;
    }
    Ok(())
}

/// Convenience for handlers after a channel row changed.
pub async fn after_channel_change(
    state: &ChatState,
    channel: &ChannelRow,
    caller: &Caller,
) -> ChatResult<()> {
    refresh_channel(state, &channel.id, Some(caller)).await?;
    if let Some(community) = &channel.community_id {
        archive_unused(state, community).await?;
        reconcile_community(state, community).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::super::ids::b64u;
    use super::*;

    fn deny_view(kind: &str, id: &str) -> Overwrite {
        Overwrite {
            kind: kind.into(),
            id: id.into(),
            allow: "0".into(),
            deny: "1".into(),
        }
    }

    #[test]
    fn public_channels_share_a_scope_and_view_overwrites_change_it() {
        let a = scope_id("C1", &[]);
        assert_eq!(a, scope_id("C1", &[]));
        assert_ne!(a, scope_id("C2", &[]));
        let b = scope_id("C1", &[deny_view("role", "C1")]);
        assert_ne!(a, b);
        // Overwrites that do not touch VIEW_CHANNEL do not change the scope.
        let send_only = Overwrite {
            kind: "role".into(),
            id: "C1".into(),
            allow: "0".into(),
            deny: "2".into(),
        };
        assert_eq!(a, scope_id("C1", &[send_only]));
    }

    #[test]
    fn scope_id_is_order_independent() {
        let x = deny_view("role", "A");
        let y = deny_view("member", "bob@example.org");
        assert_eq!(
            scope_id("C", &[x.clone(), y.clone()]),
            scope_id("C", &[y, x])
        );
    }

    #[test]
    fn scope_id_has_a_stable_golden_value() {
        // JCS({"community_id":"C","context":"harmony-chat.v0.scope","view":[]}), SHA-256, b64u.
        let bytes = br#"{"community_id":"C","context":"harmony-chat.v0.scope","view":[]}"#;
        assert_eq!(scope_id("C", &[]), b64u(&Sha256::digest(bytes)));
    }
}
