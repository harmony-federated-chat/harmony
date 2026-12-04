// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Who may create communities on this server (chat spec §3.1). The configured policy
//! (`HARMONY_COMMUNITY_CREATION_*`) can be overridden at runtime by a server administrator;
//! the override lives in the `server_meta` table and wins.

use std::sync::Arc;

use serde_json::{Value, json};
use sqlx::PgPool;

use super::{
    auth::Caller,
    error::{ChatCode, ChatError, ChatResult},
};
use crate::{
    config::{CreationPolicy, ForeignCreation, LocalCreation},
    gateway::BoxFuture,
    repo::ServerMetaRepo,
};

const META_KEY: &str = "community_creation_policy";

/// Tells whether a local actor is a server administrator (the user administration decides).
pub trait ServerAdmins: Send + Sync + 'static {
    /// Whether the local actor `fid` is a server administrator.
    fn is_admin<'a>(&'a self, fid: &'a str) -> BoxFuture<'a, bool>;
}

/// Nobody is an administrator.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoAdmins;

impl ServerAdmins for NoAdmins {
    fn is_admin<'a>(&'a self, _fid: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async { false })
    }
}

/// The policy as JSON, as `GET /server` and `ready` show it.
#[must_use]
pub fn policy_json(policy: &CreationPolicy) -> Value {
    json!({
        "local": policy.local.as_str(),
        "foreign": policy.foreign.as_str(),
        "foreign_allow": policy.foreign_allow,
    })
}

/// The policy in force: the runtime override if an administrator set one, else `default`.
///
/// # Errors
///
/// The database error.
pub async fn current(
    pool: &PgPool,
    default: &CreationPolicy,
) -> Result<CreationPolicy, sqlx::Error> {
    let Some(raw) = ServerMetaRepo::new(pool.clone()).get(META_KEY).await? else {
        return Ok(default.clone());
    };
    let Ok(value) = serde_json::from_str::<Value>(&raw) else {
        return Ok(default.clone());
    };
    Ok(CreationPolicy {
        local: value["local"]
            .as_str()
            .and_then(LocalCreation::parse)
            .unwrap_or(default.local),
        foreign: value["foreign"]
            .as_str()
            .and_then(ForeignCreation::parse)
            .unwrap_or(default.foreign),
        foreign_allow: value["foreign_allow"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|d| d.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_else(|| default.foreign_allow.clone()),
    })
}

/// Stores a runtime override.
///
/// # Errors
///
/// The database error.
pub async fn store(pool: &PgPool, policy: &CreationPolicy) -> Result<(), sqlx::Error> {
    ServerMetaRepo::new(pool.clone())
        .set(META_KEY, &policy_json(policy).to_string())
        .await
}

/// The domain of an actor's FID.
fn domain_of(fid: &str) -> &str {
    fid.rsplit_once('@').map_or("", |(_, d)| d)
}

/// Whether `caller` may create a community here under `policy`.
pub async fn permits(
    policy: &CreationPolicy,
    admins: &Arc<dyn ServerAdmins>,
    caller: &Caller,
) -> bool {
    let admin =
        caller.local && policy.local == LocalCreation::Admins && admins.is_admin(&caller.fid).await;
    policy.permits(caller.local, admin, domain_of(&caller.fid))
}

/// The error of a refused creation, worded for the policy that refused it.
#[must_use]
pub fn refusal(caller: &Caller) -> ChatError {
    ChatError::new(
        ChatCode::CommunityCreationRestricted,
        if caller.local {
            "only server administrators may create communities on this server"
        } else {
            "this server does not host communities for actors of other servers"
        },
    )
}

/// `GET /server`: what this host says about itself before anybody has a token, so a client
/// knows whether it may create a community here (spec §3.1).
pub async fn server_info(
    axum::extract::State(state): axum::extract::State<super::ChatState>,
) -> ChatResult<axum::Json<Value>> {
    let policy = state.creation_policy().await?;
    Ok(axum::Json(
        json!({ "community_creation": policy_json(&policy) }),
    ))
}
