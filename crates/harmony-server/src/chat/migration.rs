// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Chat and core migrations (core §12, harmony-chat §8).
//!
//! - `GET /migration/spaces?from=` (§8.4), asked at the old actor's home server: the new actor
//!   of the confirmed redirect learns which communities and servers to ask, and gets the move
//!   statement the old actor signed.
//! - `POST /migration/memberships` (§8.4): the new actor takes over the old actor's memberships,
//!   roles, ownership and read states on this host. The host requires the confirmed redirect and
//!   the statement, signed by an approved device of the old actor; what is taken over comes from
//!   its own database only.
//! - [`ChatMigration`]: the hooks the core migration routes call. Chat messages are E2EE
//!   envelopes tied to their community, so they are not exported or re-signed (§8.1: "community
//!   messages cannot be imported elsewhere"); deleting an account removes what the account has
//!   here.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Query, State},
    routing::{get, post},
};
use harmony_core::fid::Fid;
use harmony_e2ee::move_statement::MoveStatement;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    access, approvals, audit,
    auth::{Caller, ChatJson},
    certs::CertLookup,
    error::{ChatCode, ChatError, ChatResult},
    handle::ChatHandle,
    ids::now_ms,
    members,
    model::CommunityRow,
    perms::{self, Overwrite},
    scope,
    state::ChatState,
};
use crate::{
    error::ApiError, federation::PeerError, gateway::BoxFuture, migration::MigrationHooks,
    repo::RedirectRepo,
};

pub(crate) fn routes() -> Router<ChatState> {
    Router::new()
        .route("/migration/spaces", get(spaces))
        .route("/migration/memberships", post(memberships))
        // A move that has begun is carried through, also what it tells.
        .layer(axum::middleware::from_fn(super::mls::detached))
}

#[derive(Deserialize)]
struct Body {
    from: String,
    /// The move statement of `from` (§8.4).
    #[serde(default)]
    statement: Option<Value>,
}

#[derive(Deserialize)]
struct SpacesQuery {
    from: String,
}

/// `GET /migration/spaces?from=FID`, for the target of the confirmed redirect from `from`, an
/// actor of this server: `{ "items": [ { "host", "id" } ], "statement": {...} | null }`.
/// Everybody else gets the same answer whatever there is to know about `from`.
async fn spaces(
    State(state): State<ChatState>,
    caller: Caller,
    Query(query): Query<SpacesQuery>,
) -> ChatResult<Json<Value>> {
    let from: Fid = query
        .from
        .parse()
        .map_err(|_| ChatError::validation("from", "not a federation ID"))?;
    if !from.host().eq_ignore_ascii_case(&state.config().domain) {
        return Err(ChatError::validation("from", "not an actor of this server"));
    }
    let from = from.to_string();
    let redirect = RedirectRepo::new(state.pool().clone())
        .get(&from)
        .await?
        .filter(|r| r.active() && r.target == caller.fid);
    if redirect.is_none() || !access::server_admits(&state, &caller.fid) {
        return Err(ChatError::missing_permission("a confirmed redirect"));
    }
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT host, id FROM chat_spaces WHERE fid = $1 AND kind = 'community' \
         UNION SELECT $2, community_id FROM chat_members WHERE fid = $1 ORDER BY 1, 2",
    )
    .bind(&from)
    .bind(&state.config().domain)
    .fetch_all(state.pool())
    .await?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|(host, id)| json!({ "host": host, "id": id }))
        .collect();
    let statement = RedirectRepo::new(state.pool().clone())
        .statement(&from)
        .await?;
    Ok(Json(json!({ "items": items, "statement": statement })))
}

fn not_proven(why: &str) -> ChatError {
    ChatError::new(ChatCode::MoveNotProven, why)
}

/// That `from` itself says it moves to `to`: a statement naming both, recent, and signed by one
/// of its approved devices. A redirect alone is only its home server's word.
async fn prove(
    state: &ChatState,
    from: &Fid,
    to: &str,
    statement: Option<Value>,
) -> ChatResult<()> {
    let statement: MoveStatement = statement
        .and_then(|v| serde_json::from_value(v).ok())
        .ok_or_else(|| not_proven("there is no move statement: start the move again"))?;
    let from = from.to_string();
    let now = u64::try_from(now_ms()).unwrap_or_default();
    if !statement.covers(&from, to, now) {
        return Err(not_proven("the statement is for another move, or too old"));
    }
    let key = match state
        .certs()
        .lookup(&from, &statement.session_id, &statement.serial)
        .await
    {
        CertLookup::Verified(key) => key,
        CertLookup::Unverifiable => {
            return Err(ChatError::new(
                ChatCode::CertUnverifiable,
                "the certificate cannot be verified right now",
            ));
        }
        CertLookup::Rejected => return Err(not_proven("the signer's certificate is not valid")),
    };
    statement
        .verify_by(&key)
        .map_err(|_| not_proven("the statement's signature does not verify"))?;
    let approved = approvals::current(state, &from)
        .await?
        .is_some_and(|set| set.is_device_approved(&statement.session_id, &key));
    if !approved {
        return Err(not_proven(
            "the statement is not signed by an approved device of the old account",
        ));
    }
    Ok(())
}

/// The target of the confirmed redirect from `from`, asked at `from`'s home server.
async fn redirect_target(state: &ChatState, from: &Fid) -> ChatResult<Option<String>> {
    if from.host().eq_ignore_ascii_case(&state.config().domain) {
        return Ok(RedirectRepo::new(state.pool().clone())
            .get(&from.to_string())
            .await?
            .filter(crate::repo::Redirect::active)
            .map(|r| r.target));
    }
    match state.federation().resolver.redirect_of(from).await {
        Ok(target) => Ok(target.map(|t| t.to_string())),
        Err(PeerError::Unreachable(why)) => Err(ChatError::new(
            ChatCode::Unavailable,
            format!("the old actor's home server cannot be asked: {why}"),
        )),
        Err(other) => Err(ChatError::new(ChatCode::Unavailable, other.to_string())),
    }
}

/// `POST /migration/memberships`: `{ "from": FID, "statement": {...} }` answers
/// `{ "communities": [id], "refused": [id] }`, the latter those whose federation policy shuts
/// the caller's server out.
async fn memberships(
    State(state): State<ChatState>,
    caller: Caller,
    ChatJson(body): ChatJson<Body>,
) -> ChatResult<Json<Value>> {
    let from: Fid = body
        .from
        .parse()
        .map_err(|_| ChatError::validation("from", "not a federation ID"))?;
    if from.to_string() == caller.fid {
        return Err(ChatError::validation("from", "must be another actor"));
    }
    if redirect_target(&state, &from).await?.as_deref() != Some(caller.fid.as_str()) {
        return Err(ChatError::missing_permission("a confirmed redirect"));
    }
    prove(&state, &from, &caller.fid, body.statement).await?;
    let (moved, refused) = transfer(&state, &from.to_string(), &caller.fid).await?;
    // The old actor's devices leave the groups, the new actor's join (§8.1).
    scope::reconcile_actor(&state, &from.to_string()).await?;
    scope::reconcile_actor(&state, &caller.fid).await?;
    Ok(Json(json!({ "communities": moved, "refused": refused })))
}

/// Moves memberships, roles, ownership and read states from `old` to `new` in the communities
/// where `new` is not a member yet, not banned and admitted by the federation policy. Returns
/// those communities, and those the policy kept back.
async fn transfer(
    state: &ChatState,
    old: &str,
    new: &str,
) -> ChatResult<(Vec<String>, Vec<String>)> {
    if !access::server_admits(state, new) {
        return Err(ChatError::missing_permission("FEDERATION"));
    }
    let mut tx = state.pool().begin().await?;
    let communities: Vec<String> = sqlx::query_scalar(
        "SELECT community_id FROM chat_members WHERE fid = $1 AND community_id NOT IN \
         (SELECT community_id FROM chat_members WHERE fid = $2 \
          UNION SELECT community_id FROM chat_bans WHERE fid = $2) ORDER BY community_id",
    )
    .bind(old)
    .bind(new)
    .fetch_all(&mut *tx)
    .await?;
    let (mut moving, mut refused) = (Vec::new(), Vec::new());
    for community in communities {
        let row: CommunityRow =
            sqlx::query_as("SELECT * FROM chat_communities WHERE id = $1 FOR NO KEY UPDATE")
                .bind(&community)
                .fetch_one(&mut *tx)
                .await?;
        if access::policy_allows(state, &row, new).is_err() {
            refused.push(community);
            continue;
        }
        // With the community held, joins and bans under way have finished.
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM chat_members WHERE community_id = $1 AND fid = $2) \
             OR EXISTS (SELECT 1 FROM chat_bans WHERE community_id = $1 AND fid = $2)",
        )
        .bind(&community)
        .bind(new)
        .fetch_one(&mut *tx)
        .await?;
        if taken {
            continue;
        }
        // A role or the membership may be taken away at this moment: wait for that, so that
        // what is copied is what is left.
        let member = sqlx::query(
            "SELECT 1 FROM chat_members WHERE community_id = $1 AND fid = $2 FOR UPDATE",
        )
        .bind(&community)
        .bind(old)
        .fetch_optional(&mut *tx)
        .await?;
        sqlx::query(
            "SELECT 1 FROM chat_member_roles WHERE community_id = $1 AND fid = $2 FOR UPDATE",
        )
        .bind(&community)
        .bind(old)
        .execute(&mut *tx)
        .await?;
        if member.is_some() {
            moving.push((community, row.owner == old));
        }
    }
    let mut rewritten = Vec::new();
    for (community, _) in &moving {
        sqlx::query(
            "INSERT INTO chat_members (community_id, fid, nick, joined_at) \
             SELECT community_id, $3, nick, joined_at FROM chat_members \
             WHERE community_id = $1 AND fid = $2",
        )
        .bind(community)
        .bind(old)
        .bind(new)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO chat_member_roles (community_id, fid, role_id) \
             SELECT community_id, $3, role_id FROM chat_member_roles \
             WHERE community_id = $1 AND fid = $2",
        )
        .bind(community)
        .bind(old)
        .bind(new)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM chat_members WHERE community_id = $1 AND fid = $2")
            .bind(community)
            .bind(old)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE chat_communities SET owner = $3 WHERE id = $1 AND owner = $2")
            .bind(community)
            .bind(old)
            .bind(new)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE chat_read_states SET fid = $3 WHERE fid = $2 AND channel_id IN \
             (SELECT id FROM chat_channels WHERE community_id = $1)",
        )
        .bind(community)
        .bind(old)
        .bind(new)
        .execute(&mut *tx)
        .await?;
        rewritten.push(move_restrictions(&mut tx, community, old, new).await?);
    }
    // Timeouts go to the new actor, also those of communities the old one has left, and stay
    // with the old one, which may come back (§2.14). Not again where the membership moved in
    // an earlier call: one lifted since then stays lifted.
    sqlx::query(
        "INSERT INTO chat_member_timeouts (community_id, fid, until, set_by, reason) \
         SELECT community_id, $2, until, set_by, reason FROM chat_member_timeouts t \
         WHERE fid = $1 AND (t.community_id = ANY($3) OR NOT EXISTS (SELECT 1 FROM chat_audit_log a \
             WHERE a.community_id = t.community_id AND a.action = 'member.move' \
             AND a.actor = $2 AND a.target_id = $1)) \
         ON CONFLICT (community_id, fid) DO UPDATE \
         SET until = GREATEST(chat_member_timeouts.until, EXCLUDED.until)",
    )
    .bind(old)
    .bind(new)
    .bind(moving.iter().map(|(c, _)| c.clone()).collect::<Vec<_>>())
    .execute(&mut *tx)
    .await?;
    let mut entries = Vec::new();
    for (community, owned) in &moving {
        entries.push(record_move(&mut tx, community, old, new, *owned).await?);
    }
    tx.commit().await?;
    for (((community, owned), channels), entry) in moving.iter().zip(rewritten).zip(entries) {
        // The move is made: what cannot be told is logged, and the others still are.
        if let Err(err) = announce(state, community, old, new, *owned, &channels, entry).await {
            tracing::warn!(%community, code = err.code().as_str(), "telling of a move failed");
        }
    }
    let communities = moving.into_iter().map(|(community, _)| community).collect();
    Ok((communities, refused))
}

/// Rewrites what restricts or admits `old` personally in `community`: channel overwrites of the
/// member, and server mute and deafen. What `new` had left there from before can only restrict.
/// Returns the channels whose overwrites changed.
async fn move_restrictions(
    tx: &mut sqlx::PgConnection,
    community: &str,
    old: &str,
    new: &str,
) -> ChatResult<Vec<String>> {
    scope::lock_scopes(tx, community).await?;
    let channels: Vec<(String, sqlx::types::Json<Vec<Overwrite>>)> = sqlx::query_as(
        "SELECT id, overwrites FROM chat_channels WHERE community_id = $1 ORDER BY id FOR UPDATE",
    )
    .bind(community)
    .fetch_all(&mut *tx)
    .await?;
    let mut changed = Vec::new();
    for (channel, overwrites) in channels {
        let mut kept = overwrites.0;
        let of = |fid: &str, kept: &[Overwrite]| {
            kept.iter().position(|o| o.kind == "member" && o.id == fid)
        };
        let left = of(new, &kept).map(|at| kept.remove(at));
        match (of(old, &kept), left) {
            (Some(at), left) => {
                new.clone_into(&mut kept[at].id);
                if let Some(left) = left {
                    let deny = kept[at].deny_bits() | left.deny_bits();
                    kept[at].allow = (kept[at].allow_bits() & !deny).to_string();
                    kept[at].deny = deny.to_string();
                }
            }
            // What `new` had left alone would be more than the old actor had.
            (None, Some(mut left)) if left.allow_bits() != 0 => {
                "0".clone_into(&mut left.allow);
                kept.push(left);
            }
            (None, _) => continue,
        }
        sqlx::query("UPDATE chat_channels SET overwrites = $2 WHERE id = $1")
            .bind(&channel)
            .bind(sqlx::types::Json(&kept))
            .execute(&mut *tx)
            .await?;
        changed.push(channel);
    }
    if !changed.is_empty() {
        scope::rescope(tx, community).await?;
    }
    sqlx::query(
        "INSERT INTO voice_member_states (community_id, fid, server_mute, server_deaf) \
         SELECT community_id, $3, server_mute, server_deaf FROM voice_member_states \
         WHERE community_id = $1 AND fid = $2 ON CONFLICT (community_id, fid) DO UPDATE \
         SET server_mute = voice_member_states.server_mute OR EXCLUDED.server_mute, \
         server_deaf = voice_member_states.server_deaf OR EXCLUDED.server_deaf",
    )
    .bind(community)
    .bind(old)
    .bind(new)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM voice_member_states WHERE community_id = $1 AND fid = $2")
        .bind(community)
        .bind(old)
        .execute(&mut *tx)
        .await?;
    Ok(changed)
}

/// The audit entry of one community's move.
async fn record_move(
    db: &mut sqlx::PgConnection,
    community: &str,
    old: &str,
    new: &str,
    owned: bool,
) -> ChatResult<Value> {
    let pair = json!({ "old": old, "new": new });
    let mut changes = json!({ "fid": pair });
    if owned {
        changes["owner"] = pair;
    }
    audit::write(
        db,
        community,
        audit::Entry {
            actor: new,
            action: "member.move",
            target_type: "member",
            target_id: Some(old),
            changes: Some(changes),
            ..audit::Entry::default()
        },
    )
    .await
}

/// Tells the members of `community` that `new` has taken the place of `old`.
async fn announce(
    state: &ChatState,
    community: &str,
    old: &str,
    new: &str,
    owned: bool,
    rewritten: &[String],
    entry: Value,
) -> ChatResult<()> {
    // Not "left": the old account's client keeps its space list entry, by which the new one
    // finds the community again should it not have been listed.
    members::announce_removed(state, community, old, "moved").await?;
    let access = access::community_access(state, new, community).await;
    // A closed community serves nobody.
    if let Ok(access) = access {
        let others: Vec<String> = access::member_fids(state, community)
            .await?
            .into_iter()
            .filter(|f| f != new)
            .collect();
        state
            .publish(&others, "member.add", access.member.json(community))
            .await;
        if owned {
            let count = access::member_count(state.pool(), community).await?;
            let json = access.community.json(state.host(), count);
            state.publish(&others, "community.update", json).await;
        }
    }
    let viewing = access::Viewing::load(state, community).await?;
    for channel in viewing
        .channels
        .iter()
        .filter(|c| rewritten.contains(&c.id))
    {
        let viewers = viewing.viewers(channel);
        let json = channel.json(state.host(), None);
        state.publish(&viewers, "channel.update", json).await;
    }
    audit::tell(state, community, entry).await
}

/// What chat does for core migrations.
pub struct ChatMigration {
    chat: ChatHandle,
    pool: sqlx::PgPool,
}

impl ChatMigration {
    /// The hooks for a chat extension.
    #[must_use]
    pub fn new(chat: ChatHandle, pool: sqlx::PgPool) -> Arc<Self> {
        Arc::new(Self { chat, pool })
    }
}

fn internal(err: &sqlx::Error) -> ApiError {
    tracing::error!(error = %err, "chat erase failed");
    ApiError::new(crate::ErrorCode::Internal)
}

impl ChatMigration {
    /// Gives each community `fid` owns to its oldest administrator, else its oldest member
    /// (§3.5), passing over those whom the federation policy shuts out while there are others.
    /// One with nobody left is deleted afterwards.
    async fn hand_over(&self, db: &mut sqlx::PgConnection, fid: &str) -> Result<(), sqlx::Error> {
        let owned: Vec<CommunityRow> =
            sqlx::query_as("SELECT * FROM chat_communities WHERE owner = $1 FOR NO KEY UPDATE")
                .bind(fid)
                .fetch_all(&mut *db)
                .await?;
        for community in owned {
            let candidates: Vec<String> = sqlx::query_scalar(
                "SELECT m.fid FROM chat_members m \
                 WHERE m.community_id = $1 AND m.fid <> $2 \
                 ORDER BY EXISTS (SELECT 1 FROM chat_member_roles mr \
                     JOIN chat_roles r ON r.id = mr.role_id \
                     WHERE mr.community_id = m.community_id AND mr.fid = m.fid \
                     AND r.permissions & $3 <> 0) DESC, m.joined_at, m.fid",
            )
            .bind(&community.id)
            .bind(fid)
            .bind(i64::try_from(perms::ADMINISTRATOR).unwrap_or(i64::MAX))
            .fetch_all(&mut *db)
            .await?;
            // Never somebody of a blocked server; with nobody else the owner stays as it is.
            let candidates: Vec<String> = candidates
                .into_iter()
                .filter(|c| access::server_admits(self.chat.state(), c))
                .collect();
            let admitted = candidates
                .iter()
                .find(|c| access::policy_allows(self.chat.state(), &community, c).is_ok());
            if let Some(owner) = admitted.or(candidates.first()) {
                sqlx::query("UPDATE chat_communities SET owner = $2 WHERE id = $1")
                    .bind(&community.id)
                    .bind(owner)
                    .execute(&mut *db)
                    .await?;
            }
        }
        Ok(())
    }
}

impl MigrationHooks for ChatMigration {
    /// Account deletion: the actor leaves every community on this host (one it owned goes to
    /// its oldest admin, else its oldest member, and is deleted if nobody is left), and its profile, spaces, blocks, inbox and vault go.
    fn erase<'a>(&'a self, owner: &'a Fid) -> BoxFuture<'a, Result<(), ApiError>> {
        Box::pin(async move {
            let fid = owner.to_string();
            let run = async {
                let mut tx = self.pool.begin().await?;
                self.hand_over(&mut tx, &fid).await?;
                sqlx::query("DELETE FROM chat_members WHERE fid = $1")
                    .bind(&fid)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query(
                    "DELETE FROM chat_communities WHERE owner = $1 AND closed_at IS NULL AND \
                     NOT EXISTS \
                     (SELECT 1 FROM chat_members m WHERE m.community_id = chat_communities.id)",
                )
                .bind(&fid)
                .execute(&mut *tx)
                .await?;
                // A closed one is kept for the administrator, who alone can delete it.
                sqlx::query(
                    "UPDATE chat_communities SET owner = '' WHERE owner = $1 AND \
                     closed_at IS NOT NULL AND NOT EXISTS \
                     (SELECT 1 FROM chat_members m WHERE m.community_id = chat_communities.id)",
                )
                .bind(&fid)
                .execute(&mut *tx)
                .await?;
                for sql in [
                    "DELETE FROM chat_profiles WHERE fid = $1",
                    "DELETE FROM chat_spaces WHERE fid = $1",
                    "DELETE FROM chat_blocks WHERE fid = $1",
                    "DELETE FROM chat_inbox WHERE fid = $1",
                    "DELETE FROM chat_read_states WHERE fid = $1",
                    "DELETE FROM chat_vaults WHERE fid = $1",
                    "DELETE FROM chat_images WHERE owner = $1",
                ] {
                    sqlx::query(sql).bind(&fid).execute(&mut *tx).await?;
                }
                tx.commit().await
            };
            run.await.map_err(|e| internal(&e))?;
            if let Err(err) = self.chat.reconcile_actor(&fid).await {
                tracing::warn!(
                    code = err.code().as_str(),
                    "reconciling after account deletion failed"
                );
            }
            Ok(())
        })
    }
}
