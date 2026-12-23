// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Moderation calls of the chat client: the audit log (spec §2.12), slow mode (§2.13), member
//! timeouts (§2.14) and auto-moderation (§2.15): host rules, and content rules stored
//! encrypted in each channel.

use harmony_e2ee::{
    Decrypted, EnvelopeDraft,
    content::{Envelope, EnvelopeKind},
};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::automod::ContentRules;
use super::client::ChatClient;
use super::error::{ChatError, ChatResult};
use super::inner::ClientStorage;
use super::model::{Channel, Paged, Report};

/// Longest slow mode in seconds (spec §2.13).
pub const MAX_SLOWMODE_SECONDS: u32 = 21_600;

/// One entry of the audit log (spec §2.12).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct AuditEntry {
    /// ID; entries sort by it.
    pub id: String,
    /// Community.
    #[serde(default)]
    pub community_id: String,
    /// Who acted: a FID, or `system` for the host's own rules.
    pub actor: String,
    /// What was done, such as `member.ban`.
    pub action: String,
    /// `community`, `channel`, `role`, `member`, `invite`, `message`, `report` or `automod`.
    #[serde(default)]
    pub target_type: String,
    /// The object acted on.
    #[serde(default)]
    pub target_id: Option<String>,
    /// The channel concerned.
    #[serde(default)]
    pub channel_id: Option<String>,
    /// What changed, by action.
    #[serde(default)]
    pub changes: Option<Value>,
    /// The reason the actor gave.
    #[serde(default)]
    pub reason: Option<String>,
    /// Host time (ms).
    #[serde(default)]
    pub created_at: u64,
}

/// Filters and paging of [`ChatClient::audit_log`].
#[derive(Debug, Clone, Default)]
pub struct AuditQuery {
    /// Cursor: only entries older than this ID (the `next` of the previous page).
    pub before: Option<String>,
    /// Page size, 1 to 100.
    pub limit: Option<u32>,
    /// Only this actor's.
    pub actor: Option<String>,
    /// One action, or a family with a trailing dot such as `member.`.
    pub action: Option<String>,
    /// Only entries about this object.
    pub target_id: Option<String>,
}

/// An active member timeout (spec §2.14).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct MemberTimeout {
    /// The member.
    pub fid: String,
    /// When it ends (ms).
    pub until: u64,
    /// Who set it, or `system`.
    #[serde(default)]
    pub set_by: String,
    /// Why.
    #[serde(default)]
    pub reason: Option<String>,
}

/// The host rules of auto-moderation (spec §2.15a).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct HostRules {
    /// Whether the rules apply.
    #[serde(default)]
    pub enabled: bool,
    /// Most mentions in one message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mention_limit: Option<MentionLimit>,
    /// Most messages per member in a window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<RateRule>,
    /// Attachments per message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachments: Option<AttachmentRule>,
    /// What members who just joined may not do.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_member: Option<NewMemberRule>,
    /// `block`, `alert` and `timeout`.
    #[serde(default)]
    pub actions: Vec<String>,
    /// Length of the timeout action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u64>,
    /// Roles that are not subject to the rules.
    #[serde(default)]
    pub exempt_roles: Vec<String>,
    /// Channels the rules do not apply in.
    #[serde(default)]
    pub exempt_channels: Vec<String>,
}

/// See [`HostRules::mention_limit`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct MentionLimit {
    /// Users, roles and `everyone` counted together.
    pub max: u32,
}

/// See [`HostRules::rate`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RateRule {
    /// Messages allowed...
    pub messages: u32,
    /// ...per this many seconds.
    pub seconds: u32,
}

/// See [`HostRules::attachments`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct AttachmentRule {
    /// Files per message.
    pub max_count: u32,
    /// Total ciphertext bytes per message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
}

/// See [`HostRules::new_member`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct NewMemberRule {
    /// How long after joining the limits hold.
    pub seconds: u64,
    /// No files.
    #[serde(default)]
    pub block_attachments: bool,
    /// No `@everyone`.
    #[serde(default)]
    pub block_mention_everyone: bool,
}

impl<S: ClientStorage> ChatClient<S> {
    // ---- audit log ---------------------------------------------------------------------

    /// A page of the audit log of a community, newest first. Needs `VIEW_AUDIT_LOG`; the next
    /// page is `before` = the previous page's `next`.
    ///
    /// # Errors
    ///
    /// [`super::ChatErrorCode::MissingPermission`] without the permission; any API error.
    pub async fn audit_log(
        &self,
        community_id: &str,
        query: &AuditQuery,
    ) -> ChatResult<Paged<AuditEntry>> {
        let mut q: Vec<(&str, String)> = Vec::new();
        if let Some(v) = &query.before {
            q.push(("before", v.clone()));
        }
        if let Some(v) = query.limit {
            q.push(("limit", v.to_string()));
        }
        if let Some(v) = &query.actor {
            q.push(("actor", v.clone()));
        }
        if let Some(v) = &query.action {
            q.push(("action", v.clone()));
        }
        if let Some(v) = &query.target_id {
            q.push(("target_id", v.clone()));
        }
        self.on_id(community_id)
            .api
            .typed(
                Method::GET,
                &api_path!("/communities/{}/audit-log", community_id),
                &q,
                None,
            )
            .await
    }

    // ---- slow mode ---------------------------------------------------------------------

    /// Sets a channel's slow mode in seconds (0 turns it off, at most
    /// [`MAX_SLOWMODE_SECONDS`]). A refused send then fails with
    /// [`super::ChatErrorCode::SlowMode`]; see [`ChatError::retry_after_seconds`].
    ///
    /// # Errors
    ///
    /// Without `MANAGE_CHANNELS`, or a value out of range.
    pub async fn set_slowmode(&self, channel_id: &str, seconds: u32) -> ChatResult<Channel> {
        if seconds > MAX_SLOWMODE_SECONDS {
            return Err(ChatError::protocol("slow mode is at most 21600 seconds"));
        }
        self.update_channel(channel_id, &json!({ "slowmode_seconds": seconds }))
            .await
    }

    // ---- timeouts ----------------------------------------------------------------------

    /// Times a member out until `until_ms` (at most 28 days away): the host refuses their
    /// messages meanwhile. Needs `KICK_MEMBERS`.
    ///
    /// # Errors
    ///
    /// Without the permission or above the member in the hierarchy; a bad time.
    pub async fn timeout_member(
        &self,
        community_id: &str,
        fid: &str,
        until_ms: u64,
        reason: Option<&str>,
    ) -> ChatResult<()> {
        let mut body = json!({ "until": until_ms });
        if let Some(r) = reason.filter(|r| !r.trim().is_empty()) {
            body["reason"] = json!(r);
        }
        self.on_id(community_id)
            .api
            .call(
                Method::PUT,
                &api_path!("/communities/{}/members/{}/timeout", community_id, fid),
                &[],
                Some(&body),
            )
            .await?;
        Ok(())
    }

    /// Ends a member's timeout early.
    ///
    /// # Errors
    ///
    /// As [`ChatClient::timeout_member`].
    pub async fn clear_timeout(&self, community_id: &str, fid: &str) -> ChatResult<()> {
        self.on_id(community_id)
            .api
            .call(
                Method::DELETE,
                &api_path!("/communities/{}/members/{}/timeout", community_id, fid),
                &[],
                None,
            )
            .await?;
        Ok(())
    }

    /// The active timeouts of a community. Needs `KICK_MEMBERS`.
    ///
    /// # Errors
    ///
    /// Without the permission.
    pub async fn list_timeouts(&self, community_id: &str) -> ChatResult<Vec<MemberTimeout>> {
        let page: Paged<MemberTimeout> = self
            .on_id(community_id)
            .api
            .typed(
                Method::GET,
                &api_path!("/communities/{}/timeouts", community_id),
                &[],
                None,
            )
            .await?;
        Ok(page.items)
    }

    // ---- auto-moderation: host rules -----------------------------------------------------

    /// The host rules of a community (spec §2.15a). Needs `MANAGE_COMMUNITY` or
    /// `MODERATE_REPORTS`.
    ///
    /// # Errors
    ///
    /// Without the permission.
    pub async fn host_automod(&self, community_id: &str) -> ChatResult<HostRules> {
        let v = self
            .on_id(community_id)
            .api
            .get(&api_path!("/communities/{}/automod", community_id))
            .await?;
        serde_json::from_value(v["host_rules"].clone())
            .map_err(|e| ChatError::protocol(format!("host_rules: {e}")))
    }

    /// Replaces the host rules. Needs `MANAGE_COMMUNITY`.
    ///
    /// # Errors
    ///
    /// Without the permission, or if the server finds a value out of range.
    pub async fn set_host_automod(
        &self,
        community_id: &str,
        rules: &HostRules,
        reason: Option<&str>,
    ) -> ChatResult<HostRules> {
        let mut body = json!({ "host_rules": rules });
        if let Some(r) = reason.filter(|r| !r.trim().is_empty()) {
            body["reason"] = json!(r);
        }
        let v = self
            .on_id(community_id)
            .api
            .call(
                Method::PUT,
                &api_path!("/communities/{}/automod", community_id),
                &[],
                Some(&body),
            )
            .await?;
        serde_json::from_value(v["host_rules"].clone())
            .map_err(|e| ChatError::protocol(format!("host_rules: {e}")))
    }

    // ---- auto-moderation: content rules ----------------------------------------------------

    /// The content rules of a channel (spec §2.15b), decrypted with the channel's keys.
    /// `None` if there are none, or this device cannot read them (it has no key for the epoch
    /// they were sealed in), in which case it does not enforce them.
    ///
    /// # Errors
    ///
    /// API errors.
    pub async fn content_rules(&self, channel_id: &str) -> ChatResult<Option<ContentRules>> {
        let host = self.on_id(channel_id);
        let v = host
            .api
            .get(&api_path!("/channels/{}/automod-rules", channel_id))
            .await?;
        let Some(raw) = v.get("envelope").filter(|e| !e.is_null()) else {
            return Ok(None);
        };
        let envelope: Envelope = serde_json::from_value(raw.clone())
            .map_err(|e| ChatError::protocol(format!("envelope: {e}")))?;
        // Those of another channel are not the rules of this one.
        if envelope.kind != EnvelopeKind::Message || envelope.channel_id != channel_id {
            tracing::warn!(
                channel_id,
                "the server presents something else as content rules"
            );
            return Ok(None);
        }
        match host.decrypt(&envelope).await {
            Decrypted::Ready(r) => {
                Ok(serde_json::from_value(r.payload.body["automod_rules"].clone()).ok())
            }
            _ => Ok(None),
        }
    }

    /// Stores `rules` as the content rules of each channel in `channel_ids`, sealed with each
    /// channel's current key. Needs `MANAGE_COMMUNITY`. An empty rule list removes them.
    ///
    /// # Errors
    ///
    /// A rule that is invalid ([`ContentRules::validate`]), or API errors; channels done
    /// before the failing one keep the new rules.
    pub async fn set_content_rules(
        &self,
        channel_ids: &[String],
        rules: &ContentRules,
    ) -> ChatResult<()> {
        rules.validate().map_err(ChatError::protocol)?;
        for channel_id in channel_ids {
            let path = api_path!("/channels/{}/automod-rules", channel_id);
            if rules.rules.is_empty() {
                self.on_id(channel_id)
                    .api
                    .call(Method::DELETE, &path, &[], None)
                    .await?;
                continue;
            }
            let body = json!({ "automod_rules": rules });
            self.post_signed(
                channel_id,
                Method::PUT,
                &path,
                |engine, gid, cref, expected| {
                    let mut d = EnvelopeDraft::message(channel_id, gid, body.clone());
                    d.client_ref = cref.cloned();
                    engine.encrypt(d, expected)
                },
            )
            .await?;
        }
        Ok(())
    }

    /// Reports a message a content rule matched, for the moderators, with the rule's name.
    /// The host keeps one open report per message however many moderators' clients file it.
    ///
    /// # Errors
    ///
    /// As [`ChatClient::report_message`].
    pub async fn report_automod_match(
        &self,
        channel_id: &str,
        message_id: &str,
        rule_name: &str,
    ) -> ChatResult<Report> {
        self.report_message_with(channel_id, message_id, "other", None, Some(rule_name))
            .await
    }
}
