// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the gateway glue calls: subscribing a device to the service channel (spec §6.1),
//! commands (§6.5), sweeping and the `ready` payload (§6.3.1).

use serde_json::{Value, json};

use super::{
    access,
    auth::Caller,
    communities::full_view,
    error::{ChatError, ChatResult},
    mls, profile, readstate, scope,
    state::ChatState,
};

/// A handle on the chat extension for the rest of the server. Cheap to clone.
#[derive(Clone, Debug)]
pub struct ChatHandle {
    state: ChatState,
}

impl ChatHandle {
    pub(crate) const fn new(state: ChatState) -> Self {
        Self { state }
    }

    /// Call when a device subscribes to the `harmony-chat` service channel, after the ACK:
    /// registers its presence, forwards waiting history requests and sends `ready` (§6.3.1).
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn subscribe(&self, fid: &str, session: &str) -> ChatResult<()> {
        let caller = self.caller(fid, session);
        self.state.touch_device(&caller).await?;
        self.state.connect(fid, session).await?;
        let ready = self.ready(&caller).await?;
        self.state.publish_session(fid, session, "ready", ready).await;
        mls::forward_waiting(&self.state, fid, session).await?;
        scope::reconcile_actor(&self.state, fid).await
    }

    /// Call when the device leaves the service channel or its connection expired.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn unsubscribe(&self, fid: &str, session: &str) -> ChatResult<()> {
        self.state.disconnect(fid, session).await
    }

    /// Handles a command (`op` 1) of the service channel: `focus` and `presence.set`. An
    /// error becomes a Command Error (§6.2) with the code of the error.
    ///
    /// # Errors
    ///
    /// The error to report to the client.
    pub async fn command(
        &self,
        fid: &str,
        session: &str,
        name: &str,
        data: &Value,
    ) -> Result<(), ChatError> {
        self.state.command(fid, session, name, data).await
    }

    /// Periodic housekeeping: expired leases, unattached uploads, old welcomes and requests.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn sweep(&self) -> ChatResult<()> {
        mls::sweep(&self.state).await?;
        super::attachments::sweep(&self.state).await?;
        Ok(())
    }

    fn caller(&self, fid: &str, session: &str) -> Caller {
        Caller {
            fid: fid.to_owned(),
            session: session.to_owned(),
            local: fid.ends_with(&format!("@{}", self.state.config().domain)),
        }
    }

    /// The `ready` dispatch payload.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn ready(&self, caller: &Caller) -> ChatResult<Value> {
        let state = &self.state;
        let ids: Vec<String> =
            sqlx::query_scalar("SELECT community_id FROM chat_members WHERE fid = $1 ORDER BY community_id")
                .bind(&caller.fid)
                .fetch_all(state.pool())
                .await?;
        let mut communities = Vec::new();
        let mut presences = Vec::new();
        for id in ids {
            let access = access::community_access(state, &caller.fid, &id).await?;
            communities.push(full_view(state, &access).await?);
            if access::member_count(state.pool(), &id).await? <= 1000 {
                for fid in access::member_fids(state.pool(), &id).await? {
                    let status = state.presence().effective(&fid);
                    if status != "offline" {
                        presences.push(json!({ "fid": fid, "status": status }));
                    }
                }
            }
        }
        let dm_ids: Vec<String> =
            sqlx::query_scalar("SELECT channel_id FROM chat_dm_recipients WHERE fid = $1 ORDER BY channel_id")
                .bind(&caller.fid)
                .fetch_all(state.pool())
                .await?;
        let mut dms = Vec::new();
        for id in dm_ids {
            if let Some(channel) = access::channel(state.pool(), &id).await? {
                let recipients = access::dm_recipients(state.pool(), &id).await?;
                for r in recipients.iter().filter(|r| **r != caller.fid) {
                    let status = state.presence().effective(r);
                    if status != "offline" {
                        presences.push(json!({ "fid": r, "status": status }));
                    }
                }
                dms.push(channel.json(state.host(), Some(&recipients)));
            }
        }
        let mut ready = json!({
            "fid": caller.fid, "session_id": caller.session, "communities": communities,
            "dms": dms, "read_states": readstate::all_read_states(state, &caller.fid).await?,
            "groups": mls::entitled_groups(state, caller, None).await?, "presences": presences,
        });
        if caller.local {
            ready["profile"] = profile::profile_value(state, &caller.fid).await?;
            ready["spaces"] = json!(profile::space_values(state, &caller.fid).await?);
            ready["inbox_count"] = json!(
                sqlx::query_scalar::<_, i64>("SELECT count(*) FROM chat_inbox WHERE fid = $1")
                    .bind(&caller.fid)
                    .fetch_one(state.pool())
                    .await?
            );
        }
        Ok(ready)
    }
}
