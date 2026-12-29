// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The plain objects of the HTTP API (spec §2) as typed values.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Which servers' actors may take part in a community (§10.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct FederationPolicy {
    /// `open`, `blocklist` or `allowlist`.
    pub mode: String,
    /// Server domains, for the two lists.
    #[serde(default)]
    pub domains: Vec<String>,
}

/// A community (§2.2).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Community {
    /// ID.
    pub id: String,
    /// Host domain.
    #[serde(default)]
    pub host: String,
    /// Name.
    pub name: String,
    /// Description.
    #[serde(default)]
    pub description: Option<String>,
    /// Icon image ID.
    #[serde(default)]
    pub icon: Option<String>,
    /// Banner image ID (spec §2.11).
    #[serde(default)]
    pub banner: Option<String>,
    /// Which servers may take part; `None` if the server did not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub federation_policy: Option<FederationPolicy>,
    /// Owner.
    pub owner: String,
    /// Number of members.
    #[serde(default)]
    pub member_count: u64,
    /// Creation time (ms).
    #[serde(default)]
    pub created_at: u64,
}

/// A role (§2.3).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Role {
    /// ID.
    pub id: String,
    /// Community.
    pub community_id: String,
    /// Name.
    pub name: String,
    /// Colour.
    #[serde(default)]
    pub color: Option<u32>,
    /// Position.
    #[serde(default)]
    pub position: i32,
    /// Permission bits as a decimal string.
    pub permissions: String,
    /// Shown separately.
    #[serde(default)]
    pub hoist: bool,
    /// Mentionable.
    #[serde(default)]
    pub mentionable: bool,
}

/// A permission overwrite (§2.5.3).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Overwrite {
    /// `role` or `member`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Role ID or FID.
    pub id: String,
    /// Allowed bits.
    pub allow: String,
    /// Denied bits.
    pub deny: String,
}

/// A channel, category or DM (§2.4).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Channel {
    /// ID.
    pub id: String,
    /// Community, `None` for DMs.
    #[serde(default)]
    pub community_id: Option<String>,
    /// Host domain.
    #[serde(default)]
    pub host: String,
    /// `category`, `text`, `announcement`, `voice`, `dm`, `group_dm`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Name.
    #[serde(default)]
    pub name: Option<String>,
    /// Topic.
    #[serde(default)]
    pub topic: Option<String>,
    /// Parent category.
    #[serde(default)]
    pub parent_id: Option<String>,
    /// Position.
    #[serde(default)]
    pub position: i32,
    /// Overwrites.
    #[serde(default)]
    pub overwrites: Vec<Overwrite>,
    /// Whether the category's overwrites apply.
    #[serde(default)]
    pub inherit_overwrites: bool,
    /// Current MLS group (b64u); `None` while it is being created.
    #[serde(default)]
    pub group_id: Option<String>,
    /// Newest message.
    #[serde(default)]
    pub last_message_id: Option<String>,
    /// DM participants.
    #[serde(default)]
    pub recipients: Option<Vec<String>>,
    /// Owner of a group DM.
    #[serde(default)]
    pub owner: Option<String>,
    /// Icon.
    #[serde(default)]
    pub icon: Option<String>,
    /// DMs: the personas participants present here, by FID (spec §2.11.5). Verify each with
    /// `ChatClient::verify_persona` before showing it.
    #[serde(default)]
    pub personas: std::collections::BTreeMap<String, harmony_core::persona::PersonaCert>,
    /// Creation time (ms).
    #[serde(default)]
    pub created_at: u64,
    /// DMs: the actor has not accepted this DM yet, it is a message request (§3.3.1).
    #[serde(default)]
    pub request: bool,
    /// DMs: the participants who have not accepted yet (§3.3.1). `None`: the server does not
    /// say, and `recipients` may lack them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_recipients: Option<Vec<String>>,
    /// Slow mode in seconds (0 = off, §2.13); missing on hosts that predate v0.2.
    #[serde(default)]
    pub slowmode_seconds: u32,
    /// Hidden from `@everyone`. The client works it out from the same permissions as the
    /// channel's encryption group and never takes it from the host; set in what
    /// [`crate::chat::ChatClient`] returns and in `Ready` and channel events.
    #[serde(default, skip_deserializing)]
    pub private: bool,
}

/// A member (§2.6).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Member {
    /// Community.
    pub community_id: String,
    /// FID.
    pub fid: String,
    /// Nickname.
    #[serde(default)]
    pub nick: Option<String>,
    /// Role IDs.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Join time (ms).
    #[serde(default)]
    pub joined_at: u64,
    /// The persona the member presents here (core §8): a certificate its owner signed for this
    /// community. Verify it before showing its name and avatar.
    #[serde(default)]
    pub persona: Option<harmony_core::persona::PersonaCert>,
}

/// A ban (§2.6).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Ban {
    /// Banned actor.
    pub fid: String,
    /// Reason.
    #[serde(default)]
    pub reason: Option<String>,
    /// Who banned.
    #[serde(default)]
    pub banned_by: Option<String>,
    /// Time (ms).
    #[serde(default)]
    pub created_at: u64,
}

/// A community with its channels and roles (§5.3).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct CommunityView {
    /// The community.
    pub community: Community,
    /// Its channels the caller can view.
    #[serde(default)]
    pub channels: Vec<Channel>,
    /// Its roles.
    #[serde(default)]
    pub roles: Vec<Role>,
    /// The caller's membership.
    #[serde(default)]
    pub me: Option<Member>,
}

/// An invite (§2.7).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Invite {
    /// The code.
    pub code: String,
    /// `community`, or `dm` for a personal invite that opens a DM with its creator.
    #[serde(default = "community_kind")]
    pub kind: String,
    /// Community; empty for a `dm` invite.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub community_id: String,
    /// The actor a `dm` invite opens a DM with.
    #[serde(default)]
    pub target: Option<String>,
    /// Channel opened after joining.
    #[serde(default)]
    pub channel_id: Option<String>,
    /// Inviter.
    #[serde(default)]
    pub inviter: String,
    /// Creation time (ms).
    #[serde(default)]
    pub created_at: u64,
    /// Expiry (ms).
    #[serde(default)]
    pub expires_at: Option<u64>,
    /// Use limit.
    #[serde(default)]
    pub max_uses: Option<u64>,
    /// Uses so far.
    #[serde(default)]
    pub uses: u64,
}

fn community_kind() -> String {
    "community".to_owned()
}

fn null_as_empty<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(d)?.unwrap_or_default())
}

/// What an invite shows before joining (§5.7).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct InvitePreview {
    /// The code.
    pub code: String,
    /// `community`, or `dm` for a personal invite.
    #[serde(default = "community_kind")]
    pub kind: String,
    /// Host domain.
    pub host: String,
    /// The community (`id`, `name`, `description`, `icon`, `member_count`); null for a `dm`
    /// invite.
    #[serde(default)]
    pub community: Value,
    /// The inviter (`fid`, `display_name`, and for a `dm` invite `avatar`).
    pub inviter: Value,
    /// Expiry (ms).
    #[serde(default)]
    pub expires_at: Option<u64>,
    /// Whether a person without an account can create one on this host from the invite.
    #[serde(default)]
    pub signup_available: bool,
}

impl InvitePreview {
    /// Whether this is a personal invite that opens a DM.
    #[must_use]
    pub fn is_dm(&self) -> bool {
        self.kind == "dm"
    }

    /// The inviter's FID.
    #[must_use]
    pub fn inviter_fid(&self) -> &str {
        self.inviter["fid"].as_str().unwrap_or_default()
    }
}

/// The answer to accepting an invite (§5.7).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct JoinedCommunity {
    /// The community.
    pub community: Community,
    /// The new membership.
    pub member: Member,
    /// The channel to open.
    #[serde(default)]
    pub channel_id: Option<String>,
}

/// Read state of a channel (§2.10).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct ReadState {
    /// Channel.
    pub channel_id: String,
    /// Last read message.
    #[serde(default)]
    pub last_read_id: Option<String>,
    /// Unread mentions.
    #[serde(default)]
    pub mention_count: u64,
}

/// Where another actor stopped reading a channel (§2.10.1, v0.2).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ReadPosition {
    /// Who.
    pub fid: String,
    /// Last message they read.
    pub last_read_id: String,
    /// When the position last moved forward (ms), if the host knows.
    #[serde(default)]
    pub read_at: Option<u64>,
}

/// The read receipt settings of this actor on one host (§2.10.1, v0.2).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ReadReceiptPrefs {
    /// Whether this actor's read positions are shared (default on).
    pub send: bool,
    /// Per-DM overrides, by DM id.
    #[serde(default)]
    pub overrides: std::collections::BTreeMap<String, bool>,
}

/// A profile (§2.8).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Profile {
    /// FID.
    pub fid: String,
    /// Display name.
    #[serde(default)]
    pub display_name: Option<String>,
    /// Avatar, for `ChatClient::download_actor_image`: an image ID, with the picture's hash if the
    /// actor signed it (spec §2.11.8).
    #[serde(default)]
    pub avatar: Option<String>,
    /// Automated actor.
    #[serde(default)]
    pub bot: bool,
    /// About text, plain (spec §2.11.1).
    #[serde(default)]
    pub bio: Option<String>,
    /// Banner (spec §2.11.1), like `avatar`.
    #[serde(default)]
    pub banner: Option<String>,
    /// When the account was made on its server (ms), if the server says (spec §2.11.1).
    #[serde(default)]
    pub created_at: Option<u64>,
    /// `display_name` is the name of the account, from the login service or an administrator, not
    /// one that the actor chose.
    #[serde(default)]
    pub name_from_account: bool,
    /// The signed form as the server sent it, before this client checked it. The fields of a
    /// checked profile are what counts.
    #[serde(default, skip_serializing)]
    pub signed: Option<Value>,
    /// Whether the fields are the actor's own word (spec §2.11.7). This client's finding, never
    /// the server's.
    #[serde(skip_deserializing)]
    pub state: super::ProfileState,
    /// Why it is not verified, or what else there is to say.
    #[serde(skip_deserializing)]
    pub problem: Option<super::ProfileProblem>,
    /// Verified, but the server serves an older copy than the one shown here.
    #[serde(skip_deserializing)]
    pub outdated: bool,
    /// Whether `display_name` is signed: not if the state is another than verified, nor for
    /// the name of the account.
    #[serde(skip_deserializing)]
    pub name_signed: bool,
    /// Only of the actor's own profile: the values whose last signature is from a device that is
    /// revoked now, or that cannot be checked any more. An empty
    /// text: it left the field empty, or cleared it. They are shown in the fields, but this client does not sign them by itself:
    /// ask the user, and pass them to [`confirm_profile`](super::ChatClient::confirm_profile) if
    /// they are right, or let the user edit them. `None`: there is nothing to ask.
    #[serde(skip_deserializing)]
    pub to_confirm: Option<super::ShownProfile>,
}

/// A space-list entry (§5.2).
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
pub struct Space {
    /// `<host>/<id>`.
    pub key: String,
    /// Host domain.
    pub host: String,
    /// `community`, `dm` or `folder`.
    pub kind: String,
    /// ID.
    pub id: String,
    /// Sort position: among the top-level entries, or inside the folder.
    #[serde(default)]
    pub position: i64,
    /// A folder's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// A folder's colour, `#rrggbb`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    /// The ID of the folder a community sits in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    /// The IDs of the channels the user pinned in a community, in their order (v0.2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned: Vec<String>,
}

/// A presence value (§2.10).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Presence {
    /// The actor.
    pub fid: String,
    /// `online`, `idle`, `dnd` or `offline`.
    pub status: String,
    /// The custom status, if set and the actor is not offline (§2.19.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_status: Option<super::status::CustomStatus>,
    /// The activity, if set and the actor is not offline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity: Option<super::status::Activity>,
    /// Set by the client library: the host the custom status is from, where a community
    /// emoji's picture is fetched.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
}

/// A page of a cursor-paginated list (§5.1).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Paged<T> {
    /// The items.
    pub items: Vec<T>,
    /// The cursor of the next page.
    #[serde(default)]
    pub next: Option<Value>,
}

/// What a server takes, from the `limits` of its `ready` (§6.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub struct Limits {
    /// The largest attachment, as ciphertext, in bytes.
    pub attachment_bytes: u64,
}

impl Limits {
    /// The limit of a server that names none (§7).
    pub const DEFAULT: u64 = 25 * 1024 * 1024;
    /// The most that is believed, whatever a server says: files are held in memory whole, more
    /// than once, and a browser has little of it.
    pub const CEILING: u64 = 256 * 1024 * 1024;

    /// The largest file that fits, before encryption.
    #[must_use]
    pub const fn max_file_bytes(self) -> u64 {
        harmony_e2ee::attachment::max_plaintext(self.attachment_bytes)
    }

    /// The limit in whole megabytes, rounded down, to name it to a person.
    #[must_use]
    pub const fn megabytes(self) -> u64 {
        self.attachment_bytes / (1024 * 1024)
    }

    /// Reads the `limits` of a `ready`. Nothing in them makes the `ready` unreadable.
    fn lenient<'de, D: serde::Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(from)?;
        Ok(value["attachment_bytes"]
            .as_u64()
            .map_or_else(Self::default, |n| Self {
                attachment_bytes: n.min(Self::CEILING),
            }))
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            attachment_bytes: Self::DEFAULT,
        }
    }
}

/// The `ready` dispatch (§6.3.1).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Ready {
    /// This device's actor.
    pub fid: String,
    /// This device's session.
    pub session_id: String,
    /// Communities with channels and roles.
    #[serde(default)]
    pub communities: Vec<CommunityView>,
    /// DMs.
    #[serde(default)]
    pub dms: Vec<Channel>,
    /// Read states.
    #[serde(default)]
    pub read_states: Vec<ReadState>,
    /// Online presences.
    #[serde(default)]
    pub presences: Vec<Presence>,
    /// Own profile (provider only).
    #[serde(default)]
    pub profile: Option<Profile>,
    /// What this server takes.
    #[serde(default, deserialize_with = "Limits::lenient")]
    pub limits: Limits,
    /// Whether this ready came from the account's home server, not from a community host on
    /// another server. Set by the client: a foreign session carries the home session id, so the
    /// fields above cannot tell them apart.
    #[serde(skip)]
    pub is_home: bool,
    /// The domain of the server this came from. Set by the client.
    #[serde(skip)]
    pub host: String,
}

/// Settings of a new channel.
#[derive(Debug, Clone, Default, Serialize)]
pub struct NewChannel {
    /// `text`, `announcement`, `forum` or `category`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Name.
    pub name: String,
    /// Topic.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    /// Category.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
}

/// Settings of a new role.
#[derive(Debug, Clone, Default, Serialize)]
pub struct NewRole {
    /// Name.
    pub name: String,
    /// Permission bits as a decimal string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permissions: Option<String>,
    /// Colour.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<u32>,
    /// Show separately.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hoist: Option<bool>,
    /// Mentionable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mentionable: Option<bool>,
}

/// Settings of a new invite.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NewInvite {
    /// Channel opened after joining.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
    /// Lifetime; `None` keeps the server default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in_seconds: Option<u64>,
    /// Use limit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_uses: Option<u64>,
}

/// A report of another server to this server's administrators, as its reporter sees it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ServerReport {
    /// ID.
    pub id: String,
    /// The reported server's domain.
    pub domain: String,
    /// One of the reasons of other reports.
    pub reason: String,
    /// The reporter's comment.
    #[serde(default)]
    pub comment: Option<String>,
    /// When, in UNIX milliseconds.
    pub created_at: i64,
}

/// An abuse report (§5.9.7), as the reporter and the moderators see it. The evidence stays on
/// the server; the client lists who reported what and why.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Report {
    /// ID.
    pub id: String,
    /// The community the reported channel belongs to; `None` for a direct message.
    #[serde(default)]
    pub community_id: Option<String>,
    /// The channel of the reported messages.
    pub channel_id: String,
    /// Who reported.
    pub reporter: String,
    /// `spam`, `harassment`, `illegal`, `self_harm` or `other`.
    pub reason: String,
    /// `open`, `resolved` or `dismissed`.
    pub status: String,
    /// The reporter's comment.
    #[serde(default)]
    pub comment: Option<String>,
    /// A moderator's note on the resolution.
    #[serde(default)]
    pub note: Option<String>,
    /// The content rule whose match a moderator's client reported (§2.15b), if automatic.
    #[serde(default)]
    pub automod_rule: Option<String>,
    /// Creation time (ms).
    #[serde(default)]
    pub created_at: u64,
    /// The signed evidence: the reported envelopes with their decrypted content.
    #[serde(default)]
    pub evidence: serde_json::Value,
}

/// The reported message as the evidence of a report shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceView {
    /// The message's ID.
    pub message_id: Option<String>,
    /// Who wrote it.
    pub author: String,
    /// What it said (empty for a message without text).
    pub text: String,
}

impl Report {
    /// The first piece of evidence, read: its author and text come from the signed plaintext
    /// the reporter's client attached. `None` if there is none or it does not parse. The
    /// signatures are not checked here; the host checked them when it took the report.
    #[must_use]
    pub fn evidence_view(&self) -> Option<EvidenceView> {
        let first = self.evidence.as_array()?.first()?;
        let plain = harmony_e2ee::B64::decode(first.get("plaintext")?.as_str()?)?;
        let signed: Value = serde_json::from_slice(&plain).ok()?;
        let payload = signed.get("payload")?;
        Some(EvidenceView {
            message_id: first["envelope"]["id"].as_str().map(str::to_owned),
            author: payload["author"].as_str()?.to_owned(),
            text: payload["body"]["text"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        })
    }
}

/// What this actor's key backup (the vault, §4.9) looks like.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct VaultStatus {
    /// The provider has a vault for this actor.
    pub exists: bool,
    /// This device holds the vault key, so it can back up and restore keys.
    pub this_device_holds_key: bool,
    /// A recovery code wrapper exists.
    pub has_recovery_code: bool,
    /// A passkey (WebAuthn PRF) wrapper exists.
    pub has_passkey: bool,
    /// Number of backup records on the provider.
    pub record_count: u64,
    /// The backup key was replaced after a loss, and nothing the user has opens the new backup:
    /// they need a new recovery code or passkey. Until then new keys are on the devices only.
    pub needs_new_way: bool,
    /// This device has not received the new backup key from the user's other devices. One of
    /// them has to make the new way, or the key is replaced once more
    /// (`ChatClient::replace_backup_key`).
    pub waits_for_key: bool,
    /// Something is wrong: the backup in use is not the one of the backup key that counts, which
    /// this device holds. It did not come from the user's devices, or the server has lost the
    /// right one. Nothing goes into it. The user deletes it and makes a new one.
    pub foreign: bool,
    /// The backups whose key was replaced: readable still, with what opened them before.
    pub old: Vec<OldBackup>,
}

/// A key backup whose key was replaced after a device was lost.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct OldBackup {
    /// Its ID.
    pub vault_id: String,
    /// When its key was replaced (ms).
    pub frozen_at: u64,
    /// Number of its records.
    pub record_count: u64,
    /// A recovery code opens it.
    pub has_recovery_code: bool,
    /// A passkey opens it.
    pub has_passkey: bool,
    /// Everything in it is in the new backup. It is removed 30 days after that.
    pub finished: bool,
    /// When it is removed for good (ms), once it is `finished`: as the server says, 30 days
    /// after that. Until then it can still be read.
    pub goes_at: Option<u64>,
    /// How much of it this device has read; `None` without its key.
    pub read: Option<harmony_e2ee::OldVaultRead>,
}

/// Who may create communities on a host, as `GET /server` advertises it (chat spec §3.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct CreationPolicy {
    /// `everyone` or `admins`: the host's own users.
    #[serde(default)]
    pub local: String,
    /// `nobody`, `allowlist` or `everyone`: actors of other servers.
    #[serde(default)]
    pub foreign: String,
    /// The domains `allowlist` admits.
    #[serde(default)]
    pub foreign_allow: Vec<String>,
}

impl CreationPolicy {
    /// Why an actor of `home_domain` cannot create communities on this host, if the policy says
    /// so. `None` means the policy allows it, or depends on the actor's rights on the host (a
    /// local actor with `local = admins` is decided by the server).
    #[must_use]
    pub fn foreign_refusal(&self, home_domain: &str) -> Option<String> {
        match self.foreign.as_str() {
            "everyone" => None,
            "allowlist"
                if self
                    .foreign_allow
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(home_domain)) =>
            {
                None
            }
            "allowlist" => Some(
                "This server only hosts communities for some other servers, not yours.".to_owned(),
            ),
            _ => Some("This server doesn't host communities for other servers.".to_owned()),
        }
    }
}

/// The answer of `GET /server`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct ServerInfo {
    /// Who may create communities.
    #[serde(default)]
    pub community_creation: CreationPolicy,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limits_of_a_ready() {
        let limit = |limits: serde_json::Value| {
            let mut data = serde_json::json!({ "fid": "a@b", "session_id": "s" });
            if !limits.is_null() {
                data["limits"] = limits;
            }
            serde_json::from_value::<Ready>(data).unwrap().limits
        };
        let n = |bytes: serde_json::Value| limit(serde_json::json!({ "attachment_bytes": bytes }));
        // An older server says nothing: the default of the spec.
        assert_eq!(limit(serde_json::Value::Null).attachment_bytes, 25 << 20);
        assert_eq!(limit(serde_json::json!({})).attachment_bytes, 25 << 20);
        assert_eq!(limit(serde_json::json!("lots")).attachment_bytes, 25 << 20);
        for broken in [
            serde_json::json!(-1),
            serde_json::json!("50"),
            serde_json::json!(1.5),
        ] {
            assert_eq!(n(broken).attachment_bytes, 25 << 20);
        }
        assert_eq!(n(52_494_336.into()).attachment_bytes, 52_494_336);
        assert_eq!(n(52_494_336.into()).megabytes(), 50);
        assert_eq!(limit(serde_json::Value::Null).megabytes(), 25);
        assert_eq!(n(u64::MAX.into()).attachment_bytes, Limits::CEILING);
    }
}
