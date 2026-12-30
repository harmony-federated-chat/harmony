// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the gateway glue calls: subscribing a device to the service channel (spec §6.1),
//! commands (§6.5), sweeping and the `ready` payload (§6.3.1).

use harmony_core::{
    gateway::{Envelope, GatewayNamespace},
    namespace::Namespace,
};
use serde_json::{Value, json};

use super::{
    access,
    auth::Caller,
    communities::full_view,
    error::{ChatError, ChatResult},
    keys, mls, profile, readstate, scope,
    state::ChatState,
};
use crate::gateway::{BoxFuture, GatewayState, Handled, ServiceHooks, SessionKey};

/// A handle on the chat extension for the rest of the server. Cheap to clone.
#[derive(Clone, Debug)]
pub struct ChatHandle {
    pub(super) state: ChatState,
}

impl ChatHandle {
    pub(crate) const fn new(state: ChatState) -> Self {
        Self { state }
    }

    /// The extension's state, for extensions built on harmony-chat (harmony-voice).
    pub(crate) const fn state(&self) -> &ChatState {
        &self.state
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
        self.state
            .publish_session(fid, session, "ready", ready)
            .await;
        mls::forward_waiting(&self.state, fid, session).await?;
        keys::personal_group_on_connect(&self.state, &caller).await?;
        scope::resend_leases(&self.state, &caller).await?;
        scope::dm_groups_on_connect(&self.state, &caller).await?;
        scope::reconcile_actor(&self.state, fid).await
    }

    /// Whether the DM `channel_id` is still a message request: somebody in it has not accepted
    /// (spec §3.3.1). Features that need both sides to take part (read receipts, typing,
    /// presence) do not apply to such a DM.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn dm_is_request(&self, channel_id: &str) -> ChatResult<bool> {
        access::dm_is_request(self.state.pool(), channel_id).await
    }

    /// Call when the device leaves the service channel or its connection expired.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn unsubscribe(&self, fid: &str, session: &str) -> ChatResult<()> {
        self.state.disconnect(fid, session, false).await
    }

    /// Call when a device was retired (its session ended, or its certificate failed a re-check):
    /// closes its connection and makes the host remove it from its groups right away. The
    /// caller has marked it retired in `chat_devices`.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn device_retired(&self, fid: &str, session: &str) -> ChatResult<()> {
        // The device holds the actor's DM request key: the next device to be ready makes a new
        // one (§4.3.8).
        super::dm_requests::unpublish_request_key(self.state.pool(), fid).await?;
        self.state.device_retired(fid, session).await?;
        // Its key may have been revoked, and with it what it approved.
        super::approvals::ask_after_invalidation(&self.state, fid);
        Ok(())
    }

    /// Records the outcome of resolving a `degradedContinuity` message (core §11.4): the stored
    /// message is reclassified (`currentVerified` or `revoked`) and the viewers of its channel
    /// are sent `message.verification`.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn reclassify_message(&self, message_id: &str, verification: &str) -> ChatResult<()> {
        super::degraded::reclassify(&self.state, message_id, verification).await
    }

    /// Re-evaluates the groups of an actor after its memberships or devices changed.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn reconcile_actor(&self, fid: &str) -> ChatResult<()> {
        super::scope::reconcile_actor(&self.state, fid).await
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

    /// The sweep of unused public images now, not once an hour; for tests.
    #[doc(hidden)]
    pub async fn sweep_images(&self) -> ChatResult<()> {
        super::profile::sweep_images(&self.state).await
    }

    /// Periodic housekeeping: expired leases, unattached uploads, old welcomes and requests.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn sweep(&self) -> ChatResult<()> {
        super::scope::sweep(&self.state).await?;
        mls::sweep(&self.state).await?;
        super::moderation::sweep(&self.state).await?;
        super::dm_requests::sweep(&self.state).await?;
        super::attachments::sweep(&self.state).await?;
        if self.state.images_due() {
            super::profile::sweep_images(&self.state).await?;
        }
        super::audit::sweep(&self.state).await?;
        super::vault::sweep(&self.state).await?;
        self.state.sweep_status().await?;
        self.state.sweep_push();
        self.state.resume_pushes().await?;
        Ok(())
    }

    /// Runs [`ChatHandle::sweep`] every `period` on a background task until the returned
    /// handle is aborted or the runtime ends. A failed sweep is logged and tried again.
    /// Must run inside a Tokio runtime.
    #[must_use]
    pub fn spawn_sweeper(&self, period: std::time::Duration) -> tokio::task::JoinHandle<()> {
        let this = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await; // the first tick is immediate
            loop {
                ticker.tick().await;
                if let Err(err) = this.sweep().await {
                    tracing::warn!(code = err.code().as_str(), "chat housekeeping failed");
                }
            }
        })
    }

    fn caller(&self, fid: &str, session: &str) -> Caller {
        Caller {
            fid: fid.to_owned(),
            session: session.to_owned(),
            local: fid.ends_with(&format!("@{}", self.state.config().domain)),
            continuity: None,
        }
    }

    /// The `ready` dispatch payload.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn ready(&self, caller: &Caller) -> ChatResult<Value> {
        let state = &self.state;
        let ids: Vec<String> = sqlx::query_scalar(
            "SELECT community_id FROM chat_members WHERE fid = $1 ORDER BY community_id",
        )
        .bind(&caller.fid)
        .fetch_all(state.pool())
        .await?;
        let mut communities = Vec::new();
        // The caller's own status first, as its other connections give it: there may be no
        // community or DM yet.
        let mut presences = Vec::new();
        let own = state.presence().effective(&caller.fid);
        if own != "offline" {
            presences.push(json!({ "fid": caller.fid, "status": own }));
        }
        for id in ids {
            let Some(access) = access::community_if_served(state, &caller.fid, &id).await? else {
                continue;
            };
            communities.push(full_view(state, &access).await?);
            if access::member_count(state.pool(), &id).await? <= 1000 {
                for fid in access::member_fids(state, &id)
                    .await?
                    .into_iter()
                    .filter(|f| *f != caller.fid)
                {
                    let status = state.presence().effective(&fid);
                    if status != "offline" {
                        presences.push(json!({ "fid": fid, "status": status }));
                    }
                }
            }
        }
        let dm_ids: Vec<String> = sqlx::query_scalar(
            "SELECT channel_id FROM chat_dm_recipients WHERE fid = $1 AND accepted ORDER BY channel_id",
        )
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
                // With those who have not accepted yet, as everywhere else.
                let (dm, _) = super::dms::dm_json(state, &channel, &caller.fid).await?;
                dms.push(dm);
            }
        }
        state.decorate_presences(&mut presences).await?;
        let policy = state.creation_policy().await?;
        let can_create = super::creation::permits(&policy, state.admins(), caller).await;
        let mut ready = json!({
            "server": {
                "community_creation": super::creation::policy_json(&policy),
                "can_create_community": can_create,
            },
            // What this server takes of the conversations it hosts.
            "limits": { "attachment_bytes": state.settings().max_attachment_bytes },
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

/// Opcode of command errors (spec §6.2).
const OP_COMMAND_ERROR: u16 = 2;
/// Opcode of commands (spec §6.2).
const OP_COMMAND: u16 = 1;

impl ChatHandle {
    /// Wires the extension into the gateway: subscribing to the service channel sends `ready`,
    /// commands are handled and connection ends update presence (spec §6).
    pub fn install(&self, gateway: &GatewayState) {
        gateway.set_hooks(std::sync::Arc::new(self.clone()));
    }

    fn namespace() -> Namespace {
        super::SERVICE
            .parse()
            .expect("the service name is a valid namespace")
    }
}

impl ServiceHooks for ChatHandle {
    fn subscribed<'a>(&'a self, key: &'a SessionKey, service: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if service == super::SERVICE
                && let Err(err) = self
                    .subscribe(&key.fid.to_string(), key.session.as_ref())
                    .await
            {
                tracing::warn!(code = err.code().as_str(), "chat subscribe failed");
            }
        })
    }

    fn unsubscribed<'a>(&'a self, key: &'a SessionKey, service: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if service == super::SERVICE {
                let _ = self
                    .unsubscribe(&key.fid.to_string(), key.session.as_ref())
                    .await;
            }
        })
    }

    fn command<'a>(
        &'a self,
        key: &'a SessionKey,
        envelope: &'a Envelope,
    ) -> BoxFuture<'a, Handled> {
        Box::pin(async move {
            if envelope.n != GatewayNamespace::Extension(Self::namespace())
                || envelope.op != OP_COMMAND
            {
                return Handled::No;
            }
            let d = envelope.d.clone().unwrap_or(Value::Null);
            let name = d.get("t").and_then(Value::as_str).unwrap_or_default();
            let data = d.get("data").cloned().unwrap_or(Value::Null);
            let result = self
                .command(&key.fid.to_string(), key.session.as_ref(), name, &data)
                .await;
            Handled::Yes(result.err().map(|err| {
                Envelope::new(
                    envelope.n.clone(),
                    OP_COMMAND_ERROR,
                    Some(json!({ "t": name, "code": err.code().as_str(), "message": err.to_string() })),
                )
            }))
        })
    }

    fn disconnected<'a>(&'a self, key: &'a SessionKey) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let _ = self
                .state
                .disconnect(&key.fid.to_string(), key.session.as_ref(), true)
                .await;
        })
    }

    fn expired<'a>(&'a self, key: &'a SessionKey) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.state
                .presence()
                .expire(&key.fid.to_string(), key.session.as_ref());
        })
    }

    fn device_retired<'a>(&'a self, key: &'a SessionKey) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if let Err(err) = self
                .device_retired(&key.fid.to_string(), key.session.as_ref())
                .await
            {
                tracing::warn!(
                    code = err.code().as_str(),
                    "reconciling a retired device failed"
                );
            }
        })
    }

    fn device_shut_out<'a>(&'a self, key: &'a SessionKey) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let (fid, session) = (key.fid.to_string(), key.session.as_ref());
            if let Err(err) = self.state.device_shut_out(&fid, session).await {
                tracing::warn!(code = err.code().as_str(), "shutting a device out failed");
            }
        })
    }

    fn group_changed<'a>(&'a self, group_id: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if let Err(err) = super::scope::reconcile_group(&self.state, group_id).await {
                tracing::warn!(
                    code = err.code().as_str(),
                    "reconciling after a block failed"
                );
            }
        })
    }

    fn request_dropped<'a>(&'a self, channel_id: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if let Err(err) = super::dms::drop_request(&self.state, channel_id).await {
                tracing::warn!(code = err.code().as_str(), "dropping a request failed");
            }
        })
    }

    fn community_closed<'a>(&'a self, community_id: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if let Err(err) = super::closed::closed(&self.state, community_id).await {
                tracing::warn!(code = err.code().as_str(), "closing a community failed");
            }
        })
    }

    fn community_opened<'a>(&'a self, community_id: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if let Err(err) = super::closed::opened(&self.state, community_id).await {
                tracing::warn!(code = err.code().as_str(), "opening a community failed");
            }
        })
    }

    fn delete_community<'a>(&'a self, community_id: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let done = super::closed::delete(&self.state, community_id).await;
            if let Err(err) = &done {
                tracing::warn!(code = err.code().as_str(), "deleting a community failed");
            }
            done.is_ok()
        })
    }

    fn resumed<'a>(&'a self, key: &'a SessionKey, services: &'a [String]) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if services.iter().any(|s| s == super::SERVICE)
                && let Err(err) = self
                    .state
                    .resume(&key.fid.to_string(), key.session.as_ref())
                    .await
            {
                tracing::warn!(
                    code = err.code().as_str(),
                    "telling that a connection resumed failed"
                );
            }
        })
    }
}
