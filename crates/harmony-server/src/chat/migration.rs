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
    access, approvals,
    auth::{Caller, ChatJson},
    certs::CertLookup,
    error::{ChatCode, ChatError, ChatResult},
    handle::ChatHandle,
    ids::now_ms,
    model::CommunityRow,
    perms, scope,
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
        // A role or the membership may be taken away at this moment: wait for that, so that
        // what is copied is what is left. Roles first, as a role change holds those.
        sqlx::query(
            "SELECT 1 FROM chat_member_roles WHERE community_id = $1 AND fid = $2 FOR UPDATE",
        )
        .bind(&community)
        .bind(old)
        .execute(&mut *tx)
        .await?;
        let member = sqlx::query(
            "SELECT 1 FROM chat_members WHERE community_id = $1 AND fid = $2 FOR UPDATE",
        )
        .bind(&community)
        .bind(old)
        .fetch_optional(&mut *tx)
        .await?;
        if member.is_some() {
            moving.push(community);
        }
    }
    let communities = moving;
    for community in &communities {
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
    }
    // Timeouts go with the person, also those of communities it has left (§2.14).
    sqlx::query(
        "INSERT INTO chat_member_timeouts (community_id, fid, until, set_by, reason) \
         SELECT community_id, $2, until, set_by, reason FROM chat_member_timeouts WHERE fid = $1 \
         ON CONFLICT (community_id, fid) DO UPDATE \
         SET until = GREATEST(chat_member_timeouts.until, EXCLUDED.until)",
    )
    .bind(old)
    .bind(new)
    .execute(&mut *tx)
    .await?;
    // Or moving again would bring back one that was lifted meanwhile.
    sqlx::query("DELETE FROM chat_member_timeouts WHERE fid = $1")
        .bind(old)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    for community in &communities {
        state.presence().unfocus(old, community);
    }
    Ok((communities, refused))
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
