// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Messages accepted under the availability profile (core §11.2.3) and their resolution
//! (§11.4): the host marks them `degradedContinuity`, and when the home server's evidence
//! arrives it reclassifies them and tells the viewers with `message.verification`.

use serde_json::json;

use super::{access, error::ChatResult, state::ChatState};

/// Applies the outcome of a resolution to the stored message and informs the viewers of its
/// channel. `verification` is `currentVerified` or `revoked`. A message that is no longer
/// `degradedContinuity` (already resolved, deleted) is left alone.
pub(crate) async fn reclassify(
    state: &ChatState,
    message_id: &str,
    verification: &str,
) -> ChatResult<()> {
    let channel_id: Option<String> = sqlx::query_scalar(
        "UPDATE chat_messages SET verification = $2 \
         WHERE id = $1 AND verification = 'degradedContinuity' RETURNING channel_id",
    )
    .bind(message_id)
    .bind(verification)
    .fetch_optional(state.pool())
    .await?;
    let Some(channel_id) = channel_id else {
        return Ok(());
    };
    let Some(channel) = access::channel(state.pool(), &channel_id).await? else {
        return Ok(());
    };
    let viewers = access::channel_viewers(state, &channel).await?;
    state
        .publish(
            &viewers,
            "message.verification",
            json!({
                "channel_id": channel_id,
                "message_id": message_id,
                "verification": verification,
            }),
        )
        .await;
    Ok(())
}
