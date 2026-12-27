// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! High-level events of the chat client. MLS housekeeping (welcomes, commits, leases, history
//! requests) is consumed by the client and never shows up here.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::expressions::{CustomEmoji, PinRef, Sticker};
use super::message::Message;
use super::model::{
    Channel, Community, CommunityView, Member, Presence, Profile, ReadState, Ready, Report, Role,
    Space,
};
use super::moderation::AuditEntry;
use super::threads::{Thread, ThreadReadState};

/// Something that happened.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Event {
    /// The gateway connected (`resumed` after a short outage, no state was lost).
    Connected {
        /// The domain of the server.
        host: String,
        /// Whether it is the actor's home server.
        home: bool,
        /// Whether the earlier session was resumed.
        resumed: bool,
    },
    /// The connection was lost; the client reconnects on its own.
    Disconnected {
        /// The domain of the server.
        host: String,
        /// Whether it is the actor's home server.
        home: bool,
        /// The close reason.
        reason: String,
    },
    /// The client stopped for good (refused token or closed).
    Closed {
        /// The close reason.
        reason: String,
    },
    /// Another server does not answer. It is tried again until it does.
    HostUnavailable {
        /// The domain of the server.
        host: String,
        /// The communities of it the account is in.
        community_ids: Vec<String>,
    },
    /// A server reported with [`Event::HostUnavailable`] answers again.
    HostAvailable {
        /// The domain of the server.
        host: String,
    },
    /// The initial state after (re)subscribing. Rebuild everything from it.
    Ready(Box<Ready>),
    /// Something happened in voice on `host` (harmony-voice).
    Voice {
        /// The host's domain.
        host: String,
        /// What happened.
        event: super::VoiceEvent,
    },
    /// A host's continuity mode changed (core §11.3): the actor's home server cannot be reached
    /// from `host`, which therefore limits this session. `Normal` means everything works again.
    ContinuityChanged {
        /// The host's domain.
        host: String,
        /// The state now.
        state: harmony_core::continuity::ContinuityState,
    },
    /// The host reclassified a message it had accepted as degraded (core §11.4).
    MessageVerified {
        /// Channel.
        channel_id: String,
        /// Message.
        message_id: String,
        /// The final state.
        verification: super::message::HostVerification,
    },
    /// A community was created or joined.
    CommunityCreated(CommunityView),
    /// A community changed.
    CommunityUpdated(Community),
    /// This actor left or lost a community.
    CommunityRemoved {
        /// Community.
        community_id: String,
        /// `left`, `kicked`, `banned` or `deleted`.
        reason: String,
    },
    /// A channel appeared.
    ChannelCreated(Channel),
    /// A channel changed.
    ChannelUpdated(Channel),
    /// A channel went away.
    ChannelDeleted {
        /// Channel.
        id: String,
        /// Community.
        community_id: String,
    },
    /// A role appeared.
    RoleCreated(Role),
    /// A role changed.
    RoleUpdated(Role),
    /// A role went away.
    RoleDeleted {
        /// Role.
        id: String,
        /// Community.
        community_id: String,
    },
    /// Someone joined a community.
    MemberJoined(Member),
    /// A membership changed.
    MemberUpdated(Member),
    /// Someone left a community.
    MemberRemoved {
        /// Community.
        community_id: String,
        /// Actor.
        fid: String,
    },
    /// A DM was created.
    DmCreated(Channel),
    /// Somebody asked to message this actor (spec §3.3.1). It stays in the requests list until
    /// accepted, ignored or blocked.
    DmRequest(super::dm_request::DmRequest),
    /// A DM changed.
    DmUpdated(Channel),
    /// This actor was removed from a DM.
    DmRemoved {
        /// Channel.
        id: String,
        /// `left` or `removed`.
        reason: String,
    },
    /// A new message, decrypted if possible.
    MessageCreated(Message),
    /// A message announced as pending by [`Event::MessageCreated`] became readable.
    MessageDecrypted(Message),
    /// A message was edited. `edit` is the edit itself, decrypted, and verified to come from
    /// the author the server names for the message.
    MessageUpdated {
        /// Channel.
        channel_id: String,
        /// The edited message.
        message_id: String,
        /// Who signed the edit. It is not an edit of a message shown with another author.
        author: String,
        /// The new text and mentions, if readable.
        edit: Option<super::message::MessageBody>,
    },
    /// Whether the device of a message was approved by its author is known now, or was asked about
    /// in vain for a minute (§4.8.3). Not a new message: only its mark changes.
    SenderChecked {
        /// Channel.
        channel_id: String,
        /// Message.
        message_id: String,
        /// What [`super::message::MessageBody::verification`] is now.
        verification: harmony_e2ee::Verification,
    },
    /// A message was deleted.
    MessageDeleted {
        /// Channel.
        channel_id: String,
        /// Message.
        id: String,
    },
    /// Someone reacted.
    ReactionAdded {
        /// Channel.
        channel_id: String,
        /// Message.
        message_id: String,
        /// Opaque tag.
        tag: String,
        /// The emoji, if readable.
        emoji: Option<String>,
        /// Its picture, if this one came with one: add it to those of the reaction
        /// ([`crate::chat::Reaction::pictures`]).
        pictures: Vec<harmony_e2ee::expression::Picture>,
        /// Who.
        fid: String,
        /// Count after the change.
        count: u64,
    },
    /// Someone removed a reaction.
    ReactionRemoved {
        /// Channel.
        channel_id: String,
        /// Message.
        message_id: String,
        /// Opaque tag.
        tag: String,
        /// Who.
        fid: String,
        /// Count after the change.
        count: u64,
    },
    /// Someone is typing.
    Typing {
        /// Channel.
        channel_id: String,
        /// Who.
        fid: String,
        /// Until when (ms).
        until: u64,
    },
    /// Someone's presence changed.
    Presence(Presence),
    /// This actor's own custom status or activity changed, possibly on another device or by
    /// expiry (§2.19.3).
    StatusUpdated(super::status::UserStatus),
    /// A notification setting changed, possibly on another device (§2.21.3).
    NotificationSettingsUpdated(super::push::NotificationSettingChange),
    /// A read state changed on another device.
    ReadStateUpdated(ReadState),
    /// Someone else read up to a message (a read receipt, §2.10.1); `last_read_id` is `None`
    /// when they stopped sharing and the position must be dropped.
    ReadReceipt {
        /// Channel.
        channel_id: String,
        /// Who.
        fid: String,
        /// Their last read message.
        last_read_id: Option<String>,
        /// When (ms).
        read_at: Option<u64>,
    },
    /// This actor was mentioned.
    Mention {
        /// Channel.
        channel_id: String,
        /// Community, `None` in DMs.
        community_id: Option<String>,
        /// Message.
        message_id: String,
    },
    /// New keys arrived (a welcome, a history share or a device sync): messages shown as
    /// pending may be readable now, so list them again.
    KeysUpdated,
    /// A device that does not belong there is in an encrypted group, or a commit wants to add it
    /// (spec §4.2.7): `reason` says whether its user did not approve it or is not in the DM.
    /// Nothing is sent in that group until the device is approved or gone, which the client
    /// notices by itself. A sign of a server that lets a device in on its own.
    DeviceRefused {
        /// The host of the group.
        host: String,
        /// The group.
        group_id: String,
        /// The device's user.
        fid: String,
        /// The device.
        session_id: String,
        /// What is wrong with it.
        reason: harmony_e2ee::HoldReason,
        /// The room of the running call that sends nothing any more because of it.
        call: Option<String>,
        /// The channels and DMs this client knows that use the group, for naming the chat;
        /// none for the personal group.
        channel_ids: Vec<String>,
    },
    /// The people of a group DM changed: `ChatClient::participant_changes` has the change for
    /// the chat. The library notices it itself, whatever the server says about it.
    ParticipantsChanged {
        /// The DM.
        channel_id: String,
    },
    /// This device was removed from an encrypted group (kicked, banned, left).
    GroupLeft {
        /// The group (b64u).
        group_id: String,
    },
    /// This device waits for approval (§4.2.7): it gets no keys until an approved device of
    /// the actor approves it, or the user enters the recovery code or starts fresh.
    ApprovalNeeded,
    /// A device of this actor was approved (this device, or another one).
    DeviceApproved {
        /// Its session.
        session_id: String,
    },
    /// Another session of this actor signed in: the new-sign-in notice and, if it is not
    /// approved, the approval prompt.
    NewSignIn(SignIn),
    /// The comparison code for a device waiting for approval (§4.2.7). On the waiting device
    /// itself (`session_id` is this session): the code to show while an approved device
    /// compares it. The approving device gets the same code from
    /// [`ChatClient::start_verification`](super::ChatClient::start_verification).
    VerificationCode {
        /// The waiting device's session.
        session_id: String,
        /// Six digits.
        code: String,
    },
    /// An actor started fresh (a new approval root): devices it had before are no longer
    /// approved. For this actor, another device did it.
    DevicesReset {
        /// The actor.
        fid: String,
    },
    /// A device of this actor appeared on the provider.
    DeviceAdded {
        /// Its session.
        session_id: String,
    },
    /// A device of this actor was removed.
    DeviceRemoved {
        /// Its session.
        session_id: String,
    },
    /// Another device of this actor took this one's key away, so its session has ended: after
    /// [`Event::Closed`] the client looks for the statement for some seconds, unless the
    /// application calls [`ChatClient::close`](super::ChatClient::close) first. Without a
    /// statement the session just ended, and this does not come.
    SignedOut(super::revoke::SignedOutBy),
    /// The devices that are signed out but whose keys still count changed: the statement could
    /// not be stored, or was stored at a later connection. The same as
    /// [`ChatClient::pending_sign_outs`](super::ChatClient::pending_sign_outs); empty when
    /// nothing is left to do.
    SignOutsPending {
        /// Their sessions.
        sessions: Vec<String>,
    },
    /// The key backup changed, here or through another device: its key was replaced, arrived or is
    /// missing, a way to open it came or went, or an old backup was read. Not sent for its number
    /// of records alone.
    BackupChanged(super::model::VaultStatus),
    /// A command of this client was refused.
    CommandError {
        /// The command.
        command: String,
        /// The error code.
        code: String,
        /// The message.
        message: String,
    },
    /// The actor's space list changed (a folder was made, a community moved), perhaps on
    /// another device (provider only).
    SpacesUpdated(Vec<Space>),
    /// The actor's profile changed, perhaps on another device (provider only).
    ProfileUpdated(Profile),
    /// A moderation action was recorded in the audit log (members with `VIEW_AUDIT_LOG`).
    AuditEntryCreated(AuditEntry),
    /// A member was timed out, or the timeout ended early (`until` is `None`).
    MemberTimedOut {
        /// Community.
        community_id: String,
        /// The member.
        fid: String,
        /// When it ends (ms).
        until: Option<u64>,
    },
    /// A host auto-moderation rule matched a message (moderators only).
    AutomodAlert {
        /// Community.
        community_id: String,
        /// Channel.
        channel_id: String,
        /// The sender.
        fid: String,
        /// The rule that matched.
        rule: String,
    },
    /// A channel's encrypted content rules changed: read them again with
    /// [`ChatClient::content_rules`](super::ChatClient::content_rules).
    ContentRulesChanged {
        /// Channel.
        channel_id: String,
    },
    /// A report was filed (members who moderate reports).
    ReportCreated(Report),
    /// A report changed (resolved or dismissed).
    ReportUpdated(Report),
    /// A custom emoji was added to a community (§2.16).
    EmojiCreated(CustomEmoji),
    /// A custom emoji was renamed.
    EmojiUpdated(CustomEmoji),
    /// A custom emoji was deleted.
    EmojiDeleted {
        /// Community.
        community_id: String,
        /// The emoji.
        id: String,
    },
    /// A sticker was added to a community (§2.16).
    StickerCreated(Sticker),
    /// A sticker was renamed or described anew.
    StickerUpdated(Sticker),
    /// A sticker was deleted.
    StickerDeleted {
        /// Community.
        community_id: String,
        /// The sticker.
        id: String,
    },
    /// A webhook was created, or renamed (§2.20.1). Only for members who manage webhooks.
    WebhookUpdated(super::integrations::Webhook),
    /// A webhook was deleted.
    WebhookDeleted {
        /// Community.
        community_id: String,
        /// The webhook.
        id: String,
    },
    /// A bot's commands in a community changed (§2.20.3).
    CommandsUpdated {
        /// Community.
        community_id: String,
        /// The bot.
        bot: String,
        /// All its commands there now.
        commands: Vec<super::integrations::BotCommand>,
    },
    /// A message was pinned (§2.17).
    PinAdded(PinRef),
    /// A message was unpinned.
    PinRemoved {
        /// Channel.
        channel_id: String,
        /// Message.
        message_id: String,
        /// Who unpinned it.
        by: String,
    },
    /// A thread or forum post was started (§2.18).
    ThreadCreated(Thread),
    /// A thread was renamed, archived, unarchived, locked or unlocked.
    ThreadUpdated(Thread),
    /// A thread was deleted with its messages.
    ThreadDeleted {
        /// The thread's channel.
        channel_id: String,
        /// The thread.
        thread_id: String,
        /// The community.
        community_id: Option<String>,
    },
    /// This member's read position in a thread changed, on any of their devices.
    ThreadReadStateUpdated(ThreadReadState),
    /// Someone else read up to a message of a thread (§2.18.7, §2.10.1); `last_read_id` is `None`
    /// when they stopped sharing and the position must be dropped.
    ThreadReadReceipt {
        /// Thread.
        thread_id: String,
        /// Its channel.
        channel_id: String,
        /// Who.
        fid: String,
        /// Their last read message.
        last_read_id: Option<String>,
    },
    /// An event this client version does not know.
    Unknown {
        /// Its name.
        name: String,
        /// Its data.
        data: Value,
    },
}

/// An [`Event`] with the server it came from. IDs in the event are that server's.
#[derive(Debug, Clone)]
pub struct HostEvent {
    /// The server's domain.
    pub host: String,
    /// The event.
    pub event: Event,
}

/// What goes to the application's event stream.
#[derive(Debug)]
pub(crate) enum ToApp {
    /// Boxed: events are large.
    Event(Box<HostEvent>),
    /// Answered once the application has taken all events before it and asks for the next.
    Told(tokio::sync::oneshot::Sender<()>),
}

impl From<HostEvent> for ToApp {
    fn from(event: HostEvent) -> Self {
        Self::Event(Box::new(event))
    }
}

fn de<T: serde::de::DeserializeOwned>(data: &Value) -> Option<T> {
    serde_json::from_value(data.clone()).ok()
}

fn s(data: &Value, key: &str) -> Option<String> {
    data.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn n(data: &Value, key: &str) -> u64 {
    data.get(key).and_then(Value::as_u64).unwrap_or(0)
}

/// Translates a dispatch that needs no decryption and no MLS handling. `None` for events the
/// client handles itself (messages, MLS) and for malformed data.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn translate_plain(name: &str, data: &Value) -> Option<Event> {
    Some(match name {
        "community.create" => Event::CommunityCreated(de(data)?),
        "community.update" => Event::CommunityUpdated(de(data)?),
        "community.remove" => Event::CommunityRemoved {
            community_id: s(data, "community_id")?,
            reason: s(data, "reason").unwrap_or_default(),
        },
        "channel.create" => Event::ChannelCreated(de(data)?),
        "channel.update" => Event::ChannelUpdated(de(data)?),
        "channel.delete" => Event::ChannelDeleted {
            id: s(data, "id")?,
            community_id: s(data, "community_id")?,
        },
        "role.create" => Event::RoleCreated(de(data)?),
        "role.update" => Event::RoleUpdated(de(data)?),
        "role.delete" => Event::RoleDeleted {
            id: s(data, "id")?,
            community_id: s(data, "community_id")?,
        },
        "member.add" => Event::MemberJoined(de(data)?),
        "member.update" => Event::MemberUpdated(de(data)?),
        "member.remove" => Event::MemberRemoved {
            community_id: s(data, "community_id")?,
            fid: s(data, "fid")?,
        },
        "dm.create" => Event::DmCreated(de(data)?),
        "dm.update" => Event::DmUpdated(de(data)?),
        "dm.remove" => Event::DmRemoved {
            id: s(data, "id")?,
            reason: s(data, "reason").unwrap_or_default(),
        },
        "message.delete" => Event::MessageDeleted {
            channel_id: s(data, "channel_id")?,
            id: s(data, "id")?,
        },
        "reaction.remove" => Event::ReactionRemoved {
            channel_id: s(data, "channel_id")?,
            message_id: s(data, "message_id")?,
            tag: s(data, "tag")?,
            fid: s(data, "fid")?,
            count: n(data, "count"),
        },
        "typing.start" => Event::Typing {
            channel_id: s(data, "channel_id")?,
            fid: s(data, "fid")?,
            until: n(data, "until"),
        },
        "presence.update" => Event::Presence(de(data)?),
        "status.update" => Event::StatusUpdated(de(data)?),
        "notification_settings.update" => Event::NotificationSettingsUpdated(de(data)?),
        "spaces.update" => Event::SpacesUpdated(de(&data["items"])?),
        "profile.update" => Event::ProfileUpdated(de(data)?),
        "read_state.update" => Event::ReadStateUpdated(de(data)?),
        "read.update" => Event::ReadReceipt {
            channel_id: s(data, "channel_id")?,
            fid: s(data, "fid")?,
            last_read_id: s(data, "last_read_id"),
            read_at: data.get("read_at").and_then(Value::as_u64),
        },
        "mention" => Event::Mention {
            channel_id: s(data, "channel_id")?,
            community_id: s(data, "community_id"),
            message_id: s(data, "message_id")?,
        },
        "audit.create" => Event::AuditEntryCreated(de(data)?),
        "member.timeout" => Event::MemberTimedOut {
            community_id: s(data, "community_id")?,
            fid: s(data, "fid")?,
            until: data.get("until").and_then(Value::as_u64),
        },
        "automod.alert" => Event::AutomodAlert {
            community_id: s(data, "community_id")?,
            channel_id: s(data, "channel_id")?,
            fid: s(data, "fid")?,
            rule: s(data, "rule").unwrap_or_default(),
        },
        "automod.rules_update" => Event::ContentRulesChanged {
            channel_id: s(data, "channel_id")?,
        },
        "emoji.create" => Event::EmojiCreated(de(data)?),
        "emoji.update" => Event::EmojiUpdated(de(data)?),
        "emoji.delete" => Event::EmojiDeleted {
            community_id: s(data, "community_id")?,
            id: s(data, "id")?,
        },
        "sticker.create" => Event::StickerCreated(de(data)?),
        "sticker.update" => Event::StickerUpdated(de(data)?),
        "sticker.delete" => Event::StickerDeleted {
            community_id: s(data, "community_id")?,
            id: s(data, "id")?,
        },
        "webhook.create" | "webhook.update" => Event::WebhookUpdated(de(data)?),
        "webhook.delete" => Event::WebhookDeleted {
            community_id: s(data, "community_id")?,
            id: s(data, "id")?,
        },
        "commands.update" => Event::CommandsUpdated {
            community_id: s(data, "community_id")?,
            bot: s(data, "bot")?,
            commands: serde_json::from_value(data.get("commands")?.clone()).ok()?,
        },
        "pin.add" => Event::PinAdded(de(data)?),
        "pin.remove" => Event::PinRemoved {
            channel_id: s(data, "channel_id")?,
            message_id: s(data, "message_id")?,
            by: s(data, "by").unwrap_or_default(),
        },
        "thread.create" => Event::ThreadCreated(de(data)?),
        "thread.update" => Event::ThreadUpdated(de(data)?),
        "thread.delete" => Event::ThreadDeleted {
            channel_id: s(data, "channel_id")?,
            thread_id: s(data, "id")?,
            community_id: s(data, "community_id"),
        },
        "thread.read.update" => Event::ThreadReadReceipt {
            thread_id: s(data, "thread_id")?,
            channel_id: s(data, "channel_id")?,
            fid: s(data, "fid")?,
            last_read_id: s(data, "last_read_id"),
        },
        "thread.read_state.update" => Event::ThreadReadStateUpdated(de(data)?),
        "report.create" => Event::ReportCreated(de(data)?),
        "report.update" => Event::ReportUpdated(de(data)?),
        "device.add" => Event::DeviceAdded {
            session_id: s(data, "session_id")?,
        },
        "device.remove" => Event::DeviceRemoved {
            session_id: s(data, "session_id")?,
        },
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn read_receipts_become_events_and_retractions_have_no_position() {
        let e = translate_plain(
            "read.update",
            &json!({ "channel_id": "c", "fid": "a@x.org", "last_read_id": "m", "read_at": 7 }),
        );
        assert_eq!(
            e,
            Some(Event::ReadReceipt {
                channel_id: "c".into(),
                fid: "a@x.org".into(),
                last_read_id: Some("m".into()),
                read_at: Some(7)
            })
        );
        let e = translate_plain(
            "read.update",
            &json!({ "channel_id": "c", "fid": "a@x.org", "last_read_id": null, "read_at": null }),
        );
        assert!(matches!(
            e,
            Some(Event::ReadReceipt {
                last_read_id: None,
                read_at: None,
                ..
            })
        ));
    }

    #[test]
    fn emoji_sticker_and_pin_events_become_typed_events() {
        let e = translate_plain(
            "emoji.create",
            &json!({ "id": "E1", "community_id": "C1", "name": "party", "animated": false,
                     "mime": "image/webp", "size": 10, "created_by": "a@x.org", "created_at": 1 }),
        );
        assert!(matches!(&e, Some(Event::EmojiCreated(m)) if m.name == "party" && m.id == "E1"));
        assert_eq!(
            translate_plain("emoji.delete", &json!({ "community_id": "C1", "id": "E1" })),
            Some(Event::EmojiDeleted {
                community_id: "C1".into(),
                id: "E1".into()
            })
        );
        let e = translate_plain(
            "sticker.update",
            &json!({ "id": "S1", "community_id": "C1", "name": "wave", "description": "Hi",
                     "animated": true, "mime": "image/gif", "size": 10, "created_by": "a@x.org", "created_at": 1 }),
        );
        assert!(
            matches!(&e, Some(Event::StickerUpdated(s)) if s.description.as_deref() == Some("Hi") && s.animated)
        );
        let e = translate_plain(
            "pin.add",
            &json!({ "channel_id": "c", "message_id": "m", "pinned_by": "a@x.org", "pinned_at": 5 }),
        );
        assert_eq!(
            e,
            Some(Event::PinAdded(PinRef {
                channel_id: "c".into(),
                message_id: "m".into(),
                pinned_by: "a@x.org".into(),
                pinned_at: 5
            }))
        );
        let e = translate_plain(
            "thread.create",
            &json!({ "id": "T1", "channel_id": "c", "community_id": "C", "name": "Plans",
                     "owner": "a@x.org", "archived": false, "locked": false,
                     "auto_archive_minutes": 1440, "message_count": 0 }),
        );
        assert!(matches!(&e, Some(Event::ThreadCreated(t)) if t.id == "T1" && t.name == "Plans"));
        let e = translate_plain(
            "thread.update",
            &json!({ "id": "T1", "channel_id": "c", "name": "Plans", "owner": "a@x.org",
                     "archived": true, "locked": true }),
        );
        assert!(matches!(&e, Some(Event::ThreadUpdated(t)) if t.archived && t.locked));
        assert_eq!(
            translate_plain(
                "thread.delete",
                &json!({ "id": "T1", "channel_id": "c", "community_id": "C" })
            ),
            Some(Event::ThreadDeleted {
                channel_id: "c".into(),
                thread_id: "T1".into(),
                community_id: Some("C".into())
            })
        );
        assert_eq!(
            translate_plain(
                "thread.read_state.update",
                &json!({ "thread_id": "T1", "channel_id": "c", "last_read_id": "m", "mention_count": 2 })
            ),
            Some(Event::ThreadReadStateUpdated(ThreadReadState {
                thread_id: "T1".into(),
                channel_id: "c".into(),
                last_read_id: Some("m".into()),
                mention_count: 2
            }))
        );
        assert_eq!(
            translate_plain(
                "thread.read.update",
                &json!({ "thread_id": "T1", "channel_id": "c", "fid": "a@x.org", "last_read_id": null })
            ),
            Some(Event::ThreadReadReceipt {
                thread_id: "T1".into(),
                channel_id: "c".into(),
                fid: "a@x.org".into(),
                last_read_id: None
            })
        );
        assert_eq!(
            translate_plain(
                "pin.remove",
                &json!({ "channel_id": "c", "message_id": "m", "by": "b@x.org" })
            ),
            Some(Event::PinRemoved {
                channel_id: "c".into(),
                message_id: "m".into(),
                by: "b@x.org".into()
            })
        );
    }

    #[test]
    fn plain_events_become_typed_events() {
        let e = translate_plain(
            "typing.start",
            &json!({ "channel_id": "c", "fid": "a@x.org", "until": 5 }),
        );
        assert_eq!(
            e,
            Some(Event::Typing {
                channel_id: "c".into(),
                fid: "a@x.org".into(),
                until: 5
            })
        );
        let e = translate_plain(
            "member.add",
            &json!({ "community_id": "c", "fid": "b@x.org", "roles": [], "joined_at": 1 }),
        );
        assert!(matches!(e, Some(Event::MemberJoined(m)) if m.fid == "b@x.org"));
        let e = translate_plain("channel.delete", &json!({ "id": "1", "community_id": "2" }));
        assert_eq!(
            e,
            Some(Event::ChannelDeleted {
                id: "1".into(),
                community_id: "2".into()
            })
        );
    }

    #[test]
    fn moderation_events_are_typed() {
        let e = translate_plain(
            "audit.create",
            &json!({ "id": "1", "community_id": "c", "actor": "a@x.org", "action": "member.ban",
                     "target_type": "member", "target_id": "b@x.org", "reason": "spam",
                     "created_at": 5 }),
        );
        assert!(matches!(e, Some(Event::AuditEntryCreated(a)) if a.action == "member.ban"));
        assert_eq!(
            translate_plain(
                "member.timeout",
                &json!({ "community_id": "c", "fid": "b@x.org", "until": 9 })
            ),
            Some(Event::MemberTimedOut {
                community_id: "c".into(),
                fid: "b@x.org".into(),
                until: Some(9)
            })
        );
        assert!(matches!(
            translate_plain(
                "member.timeout",
                &json!({ "community_id": "c", "fid": "b@x.org", "until": null })
            ),
            Some(Event::MemberTimedOut { until: None, .. })
        ));
        assert!(matches!(
            translate_plain("automod.rules_update", &json!({ "channel_id": "ch", "envelope": null })),
            Some(Event::ContentRulesChanged { channel_id }) if channel_id == "ch"
        ));
        assert!(matches!(
            translate_plain(
                "automod.alert",
                &json!({ "community_id": "c", "channel_id": "ch", "fid": "f@x.org", "rule": "rate" })
            ),
            Some(Event::AutomodAlert { rule, .. }) if rule == "rate"
        ));
        let report = json!({ "id": "r", "channel_id": "ch", "reporter": "a@x.org",
                             "reason": "spam", "status": "open" });
        assert!(matches!(
            translate_plain("report.create", &report),
            Some(Event::ReportCreated(_))
        ));
        assert!(matches!(
            translate_plain("report.update", &report),
            Some(Event::ReportUpdated(_))
        ));
    }

    #[test]
    fn space_and_profile_updates_are_typed() {
        let e = translate_plain(
            "spaces.update",
            &json!({ "items": [
                { "key": "folder/f1", "host": "", "kind": "folder", "id": "f1", "position": 0,
                  "name": "Games", "color": "#3366ff" },
                { "key": "a.org/c1", "host": "a.org", "kind": "community", "id": "c1",
                  "position": 2, "folder": "f1" },
            ] }),
        );
        let Some(Event::SpacesUpdated(items)) = e else {
            panic!("not a spaces update: {e:?}");
        };
        assert_eq!(items[0].name.as_deref(), Some("Games"));
        assert_eq!(items[1].folder.as_deref(), Some("f1"));
        let e = translate_plain(
            "profile.update",
            &json!({ "fid": "a@x.org", "display_name": "A", "avatar": "img1", "bot": false }),
        );
        assert!(matches!(e, Some(Event::ProfileUpdated(p)) if p.avatar.as_deref() == Some("img1")));
    }

    #[test]
    fn webhook_and_command_events_become_typed_events() {
        let hook = json!({ "id": "w", "community_id": "c", "channel_id": "ch", "name": "CI",
            "avatar_url": null, "created_by": "a@x.org", "created_at": 1 });
        assert!(
            matches!(translate_plain("webhook.create", &hook), Some(Event::WebhookUpdated(h)) if h.name == "CI")
        );
        assert!(matches!(
            translate_plain("webhook.delete", &json!({ "community_id": "c", "id": "w" })),
            Some(Event::WebhookDeleted { id, .. }) if id == "w"
        ));
        let e = translate_plain(
            "commands.update",
            &json!({ "community_id": "c", "bot": "b@x.org",
                "commands": [{ "name": "roll", "description": "d" }] }),
        );
        assert!(
            matches!(e, Some(Event::CommandsUpdated { commands, .. }) if commands[0].name == "roll")
        );
    }

    #[test]
    fn messages_and_mls_are_not_plain_and_garbage_is_dropped() {
        assert_eq!(translate_plain("message.create", &json!({})), None);
        assert_eq!(translate_plain("mls.commit", &json!({})), None);
        assert_eq!(translate_plain("typing.start", &json!({ "x": 1 })), None);
    }
}

/// A session of this actor, as the new-sign-in notice shows it (§4.2.7).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct SignIn {
    /// The session.
    pub session_id: String,
    /// What the device called itself at sign-in.
    #[serde(default)]
    pub client_hint: Option<String>,
    /// How it signed in: `browser`, `device_flow`, `new_device_link`, `admin_link`, `bot`.
    #[serde(default = "browser")]
    pub sign_in_method: String,
    /// The session that let it in (device flow, new-device link), if any.
    #[serde(default)]
    pub approver_session: Option<String>,
    /// When it signed in (ms).
    #[serde(default)]
    pub signed_in_at: u64,
    /// Whether it is approved.
    #[serde(default)]
    pub approved: bool,
}

fn browser() -> String {
    "browser".to_owned()
}
