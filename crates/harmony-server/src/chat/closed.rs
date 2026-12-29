// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What happens when an administrator closes a community, opens it again or deletes it
//! ([`crate::closing`]). That a closed one is served to nobody is [`access::federation_allows`].

use serde_json::json;

use super::{access, communities, error::ChatResult, scope, state::ChatState};

/// Those of its members who were served it before it closed, or are again after.
async fn audience(state: &ChatState, community_id: &str) -> ChatResult<Vec<String>> {
    let Some(community) = access::community(state.pool(), community_id).await? else {
        return Ok(Vec::new());
    };
    let members = access::members(state.pool(), community_id).await?;
    Ok(members
        .into_iter()
        .map(|m| m.fid)
        .filter(|fid| access::policy_allows(state, &community, fid).is_ok())
        .collect())
}

/// Ends what is under way. Voice calls end at the next permission check.
pub(super) async fn closed(state: &ChatState, community_id: &str) -> ChatResult<()> {
    sqlx::query(
        "UPDATE chat_leases SET used = true WHERE NOT used AND (community_id = $1 \
         OR group_id IN (SELECT group_id FROM chat_groups WHERE community_id = $1))",
    )
    .bind(community_id)
    .execute(state.pool())
    .await?;
    // Pushes that wait for another try.
    sqlx::query("DELETE FROM chat_push_jobs WHERE position(convert_to($1, 'UTF8') IN payload) > 0")
        .bind(format!("\"community_id\":\"{community_id}\""))
        .execute(state.pool())
        .await?;
    let members = audience(state, community_id).await?;
    state
        .publish(
            &members,
            "community.remove",
            json!({ "community_id": community_id, "reason": "closed" }),
        )
        .await;
    Ok(())
}

/// Brings the members back, as after a change of the federation policy.
pub(super) async fn opened(state: &ChatState, community_id: &str) -> ChatResult<()> {
    scope::refresh_community(state, community_id).await?;
    scope::reconcile_community(state, community_id).await?;
    let members = audience(state, community_id).await?;
    for fid in &members {
        if let Some(access) = access::community_if_served(state, fid, community_id).await? {
            let view = communities::full_view(state, &access).await?;
            state
                .publish(std::slice::from_ref(fid), "community.create", view)
                .await;
        }
    }
    // Devices that kept their focus on it missed what changed while it was closed.
    state
        .presence_after_policy(community_id, &[], &members)
        .await
}

/// Deletes a closed community: its members were told when it closed, and hear of this too.
pub(super) async fn delete(state: &ChatState, community_id: &str) -> ChatResult<()> {
    let members = audience(state, community_id).await?;
    communities::remove(state, community_id, &members).await
}
