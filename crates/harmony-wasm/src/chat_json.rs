// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Chat messages and events as the JSON objects JavaScript receives. Members are named as on
//! the wire of harmony-chat (`channel_id`, `created_at`), like the community and channel
//! objects the client passes through unchanged.

use harmony_client::chat::{
    ChatErrorCode, Event, HostEvent, Member, Message, MessageBody, MessageContent, Pending, Role,
    SubscriptionKeys, Webhook,
};
use harmony_e2ee::{ApprovalStatus, Verification};
use serde_json::{Value, json};

fn to_value(value: &impl serde::Serialize) -> Value {
    serde_json::to_value(value).unwrap_or(Value::Null)
}

/// `{text, format, reply_to, silent, verification, attachments, sticker}` of a decrypted body,
/// and `webhook` (`{id, name}`) for a message a webhook posted.
#[must_use]
pub fn body_json(body: &MessageBody) -> Value {
    let verification = verification_name(body.verification);
    let mut out = json!({
        "text": body.text,
        "format": body.format,
        "reply_to": body.reply_to,
        "silent": body.silent,
        "verification": verification,
        "attachments": to_value(&body.attachments),
        "sticker": body.sticker,
    });
    // The picture's address is left out: the app fetches nothing from strangers' servers.
    if let Some(hook) = &body.webhook {
        out["webhook"] = json!({"id": hook.id, "name": hook.name});
    }
    out
}

/// `expressionsChanged`: an emoji or sticker of the community was added, renamed or deleted.
fn expressions_changed(event: &Event) -> Value {
    let community_id = match event {
        Event::EmojiCreated(e) | Event::EmojiUpdated(e) => &e.community_id,
        Event::StickerCreated(s) | Event::StickerUpdated(s) => &s.community_id,
        Event::EmojiDeleted { community_id, .. } | Event::StickerDeleted { community_id, .. } => {
            community_id
        }
        _ => unreachable!("only emoji and sticker events come here"),
    };
    json!({"type": "expressionsChanged", "community_id": community_id})
}

/// A message: `state` is `ready` (with `body`), `pending` (with `pending`: `epoch`, `key` or
/// `verify`; try again after a `keysUpdated` event) or `rejected` (with `reason`; never show).
#[must_use]
pub fn message_json(message: &Message) -> Value {
    let mut out = json!({
        "id": message.id,
        "channel_id": message.channel_id,
        "author": message.author,
        "session_id": message.session_id,
        "created_at": message.created_at,
        "edited": message.edited,
        "thread_id": message.thread_id,
        "reactions": message.reactions.iter().map(|r| json!({
            "tag": r.tag, "emoji": r.emoji, "count": r.count, "me": r.me,
        })).collect::<Vec<_>>(),
    });
    if let Some(client_ref) = message.client_ref() {
        out["client_ref"] = json!(client_ref);
    }
    let extra = match &message.content {
        MessageContent::Ready(body) => json!({"state": "ready", "body": body_json(body)}),
        MessageContent::Pending(why) => {
            let why = match why {
                Pending::Epoch => "epoch",
                Pending::Key => "key",
                Pending::Verify => "verify",
            };
            json!({"state": "pending", "pending": why})
        }
        MessageContent::Rejected(reason) => json!({"state": "rejected", "reason": reason}),
    };
    if let (Some(out), Value::Object(extra)) = (out.as_object_mut(), extra) {
        out.extend(extra);
    }
    out
}

/// What the server refused, as a sentence to show (not the code and the status).
#[must_use]
pub fn api_error_text(code: &ChatErrorCode, message: &str, retry_after: Option<u64>) -> String {
    let again = || match retry_after {
        Some(1) => "Try again in 1 second.".to_owned(),
        Some(n) => format!("Try again in {n} seconds."),
        None => "Try again in a moment.".to_owned(),
    };
    match code {
        ChatErrorCode::RateLimited => return format!("Too many requests. {}", again()),
        ChatErrorCode::SlowMode => return format!("Slow mode is on. {}", again()),
        _ => {}
    }
    let words = |name: &str| name.to_lowercase().replace('_', " ");
    if let Some(limit) = message.strip_prefix("limit reached: ") {
        return format!("A limit was reached ({}).", words(limit));
    }
    if let Some(bit) = message.strip_prefix("missing permission ") {
        return format!("You do not have the permission for this ({}).", words(bit));
    }
    if message.is_empty() {
        return format!("The server refused this ({code:?}).");
    }
    // A name of a field stays as it is.
    let first = message.split([' ', ':']).next().unwrap_or_default();
    let mut text = message.to_owned();
    if !first.contains('_')
        && let Some(c) = text.get_mut(..1)
    {
        c.make_ascii_uppercase();
    }
    if !text.ends_with(['.', '!', '?']) {
        text.push('.');
    }
    text
}

/// How a message was judged. Of `approvalPending`, `approvalUnanswered` and `unapproved` none is
/// verified; the last two are to be shown (§4.8.3).
#[must_use]
pub const fn verification_name(verification: Verification) -> &'static str {
    match verification {
        Verification::CurrentVerified => "currentVerified",
        Verification::HistoricallyVerified => "historicallyVerified",
        Verification::RevokedAfter => "revokedAfter",
        Verification::ApprovalPending => "approvalPending",
        Verification::ApprovalUnanswered => "approvalUnanswered",
        Verification::Unapproved => "unapproved",
    }
}

/// `approved`, `waiting` or `noRoot`.
#[must_use]
pub const fn approval_name(status: ApprovalStatus) -> &'static str {
    match status {
        ApprovalStatus::Approved => "approved",
        ApprovalStatus::Waiting => "waiting",
        ApprovalStatus::NoRoot => "noRoot",
    }
}

/// The name of an event variant from its debug output (`MessageCreated(..)` → `MessageCreated`).
fn variant_name(event: &Event) -> String {
    let debug = format!("{event:?}");
    let name: String = debug
        .chars()
        .take_while(char::is_ascii_alphanumeric)
        .collect();
    let mut chars = name.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_ascii_lowercase().to_string() + chars.as_str()
    })
}

/// [`chat_event_json`] with the `host` the event came from.
#[must_use]
pub fn host_event_json(event: &HostEvent) -> Value {
    let mut json = chat_event_json(&event.event);
    if let Value::Object(fields) = &mut json {
        fields
            .entry("host")
            .or_insert_with(|| Value::String(event.host.clone()));
    }
    json
}

/// The object for a chat event: `{type, ...}`. The events of messages, communities, channels,
/// DMs, members and device approval have their fields; any other is `{type: "other", name}`.
#[must_use]
#[allow(clippy::too_many_lines)] // one arm per event
pub fn chat_event_json(event: &Event) -> Value {
    match event {
        Event::Connected {
            host,
            home,
            resumed,
        } => json!({"type": "connected", "host": host, "home": home, "resumed": resumed}),
        Event::Disconnected { host, home, reason } => {
            json!({"type": "disconnected", "host": host, "home": home, "reason": reason})
        }
        Event::HostUnavailable {
            host,
            community_ids,
        } => json!({"type": "hostUnavailable", "host": host, "communityIds": community_ids}),
        Event::HostAvailable { host } => json!({"type": "hostAvailable", "host": host}),
        Event::Closed { reason } => json!({"type": "closed", "reason": reason}),
        Event::MessageCreated(m) => json!({"type": "messageCreated", "message": message_json(m)}),
        Event::MessageDecrypted(m) => {
            json!({"type": "messageDecrypted", "message": message_json(m)})
        }
        Event::MessageUpdated {
            channel_id,
            message_id,
            author,
            edit,
        } => json!({
            "type": "messageUpdated",
            "channel_id": channel_id,
            "message_id": message_id,
            "author": author,
            "body": edit.as_ref().map(body_json),
        }),
        Event::SenderChecked {
            channel_id,
            message_id,
            verification,
        } => json!({
            "type": "senderChecked",
            "channel_id": channel_id,
            "message_id": message_id,
            "verification": verification_name(*verification),
        }),
        Event::MessageDeleted { channel_id, id } => {
            json!({"type": "messageDeleted", "channel_id": channel_id, "id": id})
        }
        Event::CommunityCreated(c) => json!({"type": "communityCreated", "community": to_value(c)}),
        Event::CommunityUpdated(c) => json!({"type": "communityUpdated", "community": to_value(c)}),
        Event::CommunityRemoved {
            community_id,
            reason,
        } => json!({"type": "communityRemoved", "community_id": community_id, "reason": reason}),
        Event::ChannelCreated(c) => json!({"type": "channelCreated", "channel": to_value(c)}),
        Event::ChannelUpdated(c) => json!({"type": "channelUpdated", "channel": to_value(c)}),
        Event::ChannelDeleted { id, community_id } => {
            json!({"type": "channelDeleted", "id": id, "community_id": community_id})
        }
        Event::DmCreated(c) => json!({"type": "dmCreated", "channel": to_value(c)}),
        Event::DmUpdated(c) => json!({"type": "dmUpdated", "channel": to_value(c)}),
        Event::DmRemoved { id, reason } => json!({"type": "dmRemoved", "id": id, "reason": reason}),
        Event::MemberJoined(m) => json!({"type": "memberJoined", "member": to_value(m)}),
        Event::MemberRemoved { community_id, fid } => {
            json!({"type": "memberRemoved", "community_id": community_id, "fid": fid})
        }
        // Roles and a member's roles changed: the community's structure and permissions load again.
        Event::MemberUpdated(Member { community_id, .. })
        | Event::RoleCreated(Role { community_id, .. })
        | Event::RoleUpdated(Role { community_id, .. })
        | Event::RoleDeleted { community_id, .. } => {
            json!({"type": "communityChanged", "community_id": community_id})
        }
        // A webhook was created, renamed or deleted: the list loads again.
        Event::WebhookUpdated(Webhook { community_id, .. })
        | Event::WebhookDeleted { community_id, .. } => {
            json!({"type": "webhooksChanged", "community_id": community_id})
        }
        Event::CommandsUpdated {
            community_id,
            bot,
            commands,
        } => json!({
            "type": "commandsUpdated", "community_id": community_id, "bot": bot,
            "commands": commands,
        }),
        Event::KeysUpdated => json!({"type": "keysUpdated"}),
        Event::ApprovalNeeded => json!({"type": "approvalNeeded"}),
        Event::DeviceRefused {
            host,
            group_id,
            fid,
            session_id,
            reason,
            call,
            channel_ids,
        } => json!({
            "type": "deviceRefused", "host": host, "group_id": group_id, "fid": fid,
            "session_id": session_id, "reason": reason, "call": call, "channel_ids": channel_ids,
        }),
        Event::ParticipantsChanged { channel_id } => {
            json!({"type": "participantsChanged", "channel_id": channel_id})
        }
        Event::DeviceApproved { session_id } => {
            json!({"type": "deviceApproved", "session_id": session_id})
        }
        Event::SignedOut(by) => json!({"type": "signedOut", "by": to_value(by)}),
        Event::SignOutsPending { sessions } => {
            json!({"type": "signOutsPending", "sessions": sessions})
        }
        Event::BackupChanged(status) => {
            json!({"type": "backupChanged", "status": to_value(status)})
        }
        Event::NewSignIn(sign_in) => json!({"type": "newSignIn", "sign_in": to_value(sign_in)}),
        Event::VerificationCode { session_id, code } => {
            json!({"type": "verificationCode", "session_id": session_id, "code": code})
        }
        Event::DmRequest(request) => json!({"type": "dmRequest", "request": to_value(request)}),
        Event::ReactionAdded {
            channel_id,
            message_id,
            tag,
            emoji,
            fid,
            count,
        } => json!({"type": "reactionAdded", "channel_id": channel_id, "message_id": message_id,
            "tag": tag, "emoji": emoji, "fid": fid, "count": count}),
        Event::ReactionRemoved {
            channel_id,
            message_id,
            tag,
            fid,
            count,
        } => json!({"type": "reactionRemoved", "channel_id": channel_id, "message_id": message_id,
            "tag": tag, "fid": fid, "count": count}),
        Event::Typing {
            channel_id,
            fid,
            until,
        } => json!({"type": "typing", "channel_id": channel_id, "fid": fid, "until": until}),
        Event::Presence(p) => json!({
            "type": "presence", "fid": p.fid, "status": p.status,
            "custom_status": p.custom_status, "activity": p.activity,
        }),
        Event::StatusUpdated(status) => {
            json!({"type": "statusUpdated", "status": to_value(status)})
        }
        Event::ReadStateUpdated(state) => {
            json!({"type": "readStateUpdated", "state": to_value(state)})
        }
        Event::SpacesUpdated(items) => json!({"type": "spacesUpdated", "items": to_value(items)}),
        Event::NotificationSettingsUpdated(change) => json!({
            "type": "notificationSettingsUpdated", "scope": change.scope, "id": change.id,
            "community_id": change.community_id, "level": change.level,
            "muted_until": change.muted_until,
        }),
        Event::ReadReceipt {
            channel_id,
            fid,
            last_read_id,
            read_at,
        } => json!({
            "type": "readReceipt", "channel_id": channel_id, "fid": fid,
            "last_read_id": last_read_id, "read_at": read_at,
        }),
        Event::PinAdded(pin) => json!({"type": "pinsChanged", "channel_id": pin.channel_id}),
        Event::PinRemoved { channel_id, .. } => {
            json!({"type": "pinsChanged", "channel_id": channel_id})
        }
        Event::ThreadCreated(thread) | Event::ThreadUpdated(thread) => {
            json!({"type": "threadChanged", "thread": to_value(thread)})
        }
        Event::ThreadDeleted {
            channel_id,
            thread_id,
            ..
        } => json!({"type": "threadRemoved", "channel_id": channel_id, "thread_id": thread_id}),
        Event::ThreadReadStateUpdated(state) => json!({
            "type": "threadReadState", "thread_id": state.thread_id,
            "channel_id": state.channel_id, "last_read_id": state.last_read_id,
            "mention_count": state.mention_count,
        }),
        Event::ThreadReadReceipt {
            thread_id,
            channel_id,
            fid,
            last_read_id,
        } => json!({
            "type": "threadReadReceipt", "thread_id": thread_id, "channel_id": channel_id,
            "fid": fid, "last_read_id": last_read_id,
        }),
        Event::EmojiCreated(_)
        | Event::EmojiUpdated(_)
        | Event::EmojiDeleted { .. }
        | Event::StickerCreated(_)
        | Event::StickerUpdated(_)
        | Event::StickerDeleted { .. } => expressions_changed(event),
        Event::Ready(ready) => {
            let presences: Vec<Value> = ready
                .presences
                .iter()
                .map(|p| {
                    json!({
                        "fid": p.fid, "status": p.status,
                        "custom_status": p.custom_status, "activity": p.activity,
                    })
                })
                .collect();
            // A ready follows only a connection that was not resumed.
            json!({
                "type": "ready", "host": ready.host, "home": ready.is_home, "resumed": false,
                "presences": presences,
            })
        }
        Event::Voice { host, event } => crate::voice_json::voice_event_json(host, event),
        other => json!({"type": "other", "name": variant_name(other)}),
    }
}

/// The keys of a browser `PushSubscription` (`p256dh` and `auth`, base64url as `toJSON()` gives
/// them) for registering it; the private key stays in the browser.
///
/// # Errors
///
/// A message for a key that is not base64url or has the wrong length.
pub fn push_keys(p256dh: &str, auth: &str) -> Result<SubscriptionKeys, String> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    let decode = |name: &str, value: &str| {
        B64.decode(value.trim_end_matches('='))
            .map_err(|_| format!("{name}: not base64url"))
    };
    let public = decode("p256dh", p256dh)?;
    let auth = decode("auth", auth)?;
    if public.len() != 65 {
        return Err("p256dh: not a 65-byte P-256 key".into());
    }
    if auth.len() != 16 {
        return Err("auth: not 16 bytes".into());
    }
    Ok(SubscriptionKeys {
        secret: Vec::new(),
        public,
        auth,
    })
}

#[cfg(test)]
mod tests {
    use harmony_e2ee::content::Envelope;

    use super::*;

    fn message(content: MessageContent) -> Message {
        let envelope: Envelope = serde_json::from_value(json!({
            "id": "m1", "channel_id": "c1", "kind": "message", "target_id": null,
            "author": "alice@example.org", "session_id": "s1", "cert_serial": "0",
            "group_id": "", "epoch": 0, "nonce": "", "ciphertext": "", "client_ref": "",
            "client_ts": 0, "attachment_ids": [], "mention_hints": null, "reaction_tag": null,
            "signature": "", "created_at": 5,
        }))
        .unwrap();
        Message {
            id: "m1".into(),
            channel_id: "c1".into(),
            author: "alice@example.org".into(),
            session_id: "s1".into(),
            created_at: 5,
            content,
            edited: false,
            reactions: Vec::new(),
            host_verification: harmony_client::chat::HostVerification::Current,
            thread_id: None,
            envelope,
        }
    }

    #[test]
    fn a_webhook_message_says_who_posted_it_and_names_no_picture_address() {
        let body = MessageBody {
            text: "built".into(),
            format: "markdown".into(),
            reply_to: None,
            attachments: Vec::new(),
            mentions: harmony_client::chat::Mentions::default(),
            silent: true,
            verification: Verification::CurrentVerified,
            sticker: None,
            command: None,
            webhook: Some(harmony_client::chat::WebhookSource {
                id: "w1".into(),
                name: "Builds".into(),
                avatar_url: Some("https://elsewhere.example/a.png".into()),
            }),
        };
        let json = body_json(&body);
        assert_eq!(json["webhook"], json!({"id": "w1", "name": "Builds"}));
        assert!(!json.to_string().contains("elsewhere.example"));
    }

    #[test]
    fn a_refusal_of_the_server_is_a_sentence() {
        use harmony_client::chat::ChatErrorCode as Code;
        let full = "your attachment storage on this server is full (1024 of 1024 MiB used)";
        for (code, message, retry, want) in [
            (
                Code::QuotaExceeded,
                full,
                None,
                "Your attachment storage on this server is full (1024 of 1024 MiB used).",
            ),
            (
                Code::LimitReached,
                "limit reached: pinned_messages",
                None,
                "A limit was reached (pinned messages).",
            ),
            (
                Code::RateLimited,
                "rate limited",
                Some(7),
                "Too many requests. Try again in 7 seconds.",
            ),
            (
                Code::RateLimited,
                "rate limited",
                None,
                "Too many requests. Try again in a moment.",
            ),
            (
                Code::SlowMode,
                "slow mode: wait before sending again",
                Some(1),
                "Slow mode is on. Try again in 1 second.",
            ),
            (
                Code::MissingPermission,
                "missing permission MANAGE_ROLES",
                None,
                "You do not have the permission for this (manage roles).",
            ),
            (Code::NotFound, "not found", None, "Not found."),
            (
                Code::ValidationFailed,
                "attachment_ids: unattached blob",
                None,
                "attachment_ids: unattached blob.",
            ),
            (Code::Banned, "", None, "The server refused this (Banned)."),
        ] {
            assert_eq!(api_error_text(&code, message, retry), want);
        }
    }

    #[test]
    fn messages_show_their_state() {
        let pending = message_json(&message(MessageContent::Pending(Pending::Key)));
        assert_eq!(pending["state"], "pending");
        assert_eq!(pending["pending"], "key");
        assert_eq!(pending["channel_id"], "c1");
        assert!(pending.get("body").is_none());
        assert_eq!(
            chat_event_json(&Event::SenderChecked {
                channel_id: "c1".into(),
                message_id: "m1".into(),
                verification: Verification::Unapproved,
            }),
            json!({"type": "senderChecked", "channel_id": "c1", "message_id": "m1", "verification": "unapproved"})
        );
        let rejected = message_json(&message(MessageContent::Rejected("bad".into())));
        assert_eq!(rejected["state"], "rejected");
        assert_eq!(rejected["reason"], "bad");
    }

    #[test]
    fn events_are_tagged_and_unknown_ones_named() {
        assert_eq!(
            chat_event_json(&Event::VerificationCode {
                session_id: "s2".into(),
                code: "123456".into()
            }),
            json!({"type": "verificationCode", "session_id": "s2", "code": "123456"})
        );
        assert_eq!(
            chat_event_json(&Event::SignOutsPending {
                sessions: vec!["s2".into()]
            }),
            json!({"type": "signOutsPending", "sessions": ["s2"]})
        );
        assert_eq!(
            chat_event_json(&Event::SignedOut(harmony_client::chat::SignedOutBy {
                session_id: Some("s1".into()),
                name: None,
                at: 7,
                reason: "lost".into(),
            })),
            json!({"type": "signedOut", "by": {
                "session_id": "s1", "name": null, "at": 7, "reason": "lost"
            }})
        );
        let status = harmony_client::chat::VaultStatus {
            needs_new_way: true,
            old: vec![harmony_client::chat::OldBackup {
                vault_id: "v1".into(),
                frozen_at: 5,
                record_count: 2,
                has_recovery_code: true,
                has_passkey: false,
                finished: true,
                goes_at: Some(7),
                read: Some(harmony_e2ee::OldVaultRead::Partly),
            }],
            ..Default::default()
        };
        assert_eq!(
            chat_event_json(&Event::BackupChanged(status)),
            json!({"type": "backupChanged", "status": {
                "exists": false, "this_device_holds_key": false, "has_recovery_code": false,
                "has_passkey": false, "record_count": 0, "needs_new_way": true,
                "waits_for_key": false, "foreign": false, "old": [{
                    "vault_id": "v1", "frozen_at": 5, "record_count": 2,
                    "has_recovery_code": true, "has_passkey": false, "finished": true,
                    "goes_at": 7, "read": "partly"
                }]
            }})
        );
        assert_eq!(
            chat_event_json(&Event::KeysUpdated),
            json!({"type": "keysUpdated"})
        );
        assert_eq!(
            chat_event_json(&Event::StatusUpdated(
                harmony_client::chat::UserStatus::default()
            )),
            json!({"type": "statusUpdated", "status": {"custom": null, "activity": null}})
        );
    }

    #[test]
    fn thread_events_carry_the_thread_and_its_channel() {
        let removed = Event::ThreadDeleted {
            channel_id: "c".into(),
            thread_id: "t".into(),
            community_id: None,
        };
        assert_eq!(
            chat_event_json(&removed),
            json!({"type": "threadRemoved", "channel_id": "c", "thread_id": "t"})
        );
        let receipt = Event::ThreadReadReceipt {
            thread_id: "t".into(),
            channel_id: "c".into(),
            fid: "f".into(),
            last_read_id: None,
        };
        assert_eq!(
            chat_event_json(&receipt)["type"],
            json!("threadReadReceipt")
        );
        let thread: harmony_client::chat::Thread = serde_json::from_value(
            json!({"id": "t", "channel_id": "c", "name": "Plans", "owner": "f"}),
        )
        .unwrap();
        let e = chat_event_json(&Event::ThreadCreated(thread));
        assert_eq!(e["type"], json!("threadChanged"));
        assert_eq!(e["thread"]["name"], json!("Plans"));
    }

    #[test]
    fn pins_changing_names_the_channel() {
        let removed = Event::PinRemoved {
            channel_id: "c".into(),
            message_id: "m".into(),
            by: "f".into(),
        };
        assert_eq!(
            chat_event_json(&removed),
            json!({"type": "pinsChanged", "channel_id": "c"})
        );
    }

    #[test]
    fn emoji_and_sticker_changes_name_the_community() {
        let emoji: harmony_client::chat::CustomEmoji =
            serde_json::from_value(json!({"id": "e", "community_id": "g", "name": "party"}))
                .unwrap();
        let want = json!({"type": "expressionsChanged", "community_id": "g"});
        assert_eq!(chat_event_json(&Event::EmojiCreated(emoji.clone())), want);
        assert_eq!(chat_event_json(&Event::EmojiUpdated(emoji)), want);
        let gone = Event::StickerDeleted {
            community_id: "g".into(),
            id: "s".into(),
        };
        assert_eq!(chat_event_json(&gone), want);
    }

    #[test]
    fn a_bots_new_commands_come_with_their_bot_and_community() {
        let event = Event::CommandsUpdated {
            community_id: "g".into(),
            bot: "b@x".into(),
            commands: serde_json::from_value(
                json!([{"name": "roll", "description": "Roll", "options": []}]),
            )
            .unwrap(),
        };
        let got = chat_event_json(&event);
        assert_eq!(got["type"], "commandsUpdated");
        assert_eq!(got["bot"], "b@x");
        assert_eq!(got["commands"][0]["name"], "roll");
    }

    #[test]
    fn webhook_changes_name_the_community() {
        let hook: Webhook = serde_json::from_value(
            json!({"id": "w", "community_id": "g", "channel_id": "c", "name": "CI", "created_by": "a@x", "created_at": 1}),
        )
        .unwrap();
        let want = json!({"type": "webhooksChanged", "community_id": "g"});
        assert_eq!(chat_event_json(&Event::WebhookUpdated(hook)), want);
        let gone = Event::WebhookDeleted {
            community_id: "g".into(),
            id: "w".into(),
        };
        assert_eq!(chat_event_json(&gone), want);
    }

    #[test]
    fn ready_carries_the_presences() {
        let ready: harmony_client::chat::Ready = serde_json::from_value(json!({
            "fid": "a@x", "session_id": "s",
            "presences": [{"fid": "b@x", "status": "online"}]
        }))
        .unwrap();
        assert_eq!(
            chat_event_json(&Event::Ready(Box::new(ready))),
            json!({"type": "ready", "host": "", "home": false, "resumed": false, "presences": [
                {"fid": "b@x", "status": "online", "custom_status": null, "activity": null}
            ]})
        );
    }

    #[test]
    fn typing_presence_reactions_and_read_state_have_their_fields() {
        assert_eq!(
            chat_event_json(&Event::Typing {
                channel_id: "c".into(),
                fid: "f".into(),
                until: 9,
            }),
            json!({"type": "typing", "channel_id": "c", "fid": "f", "until": 9})
        );
        let presence = harmony_client::chat::Presence {
            fid: "f".into(),
            status: "idle".into(),
            custom_status: None,
            activity: None,
        };
        assert_eq!(
            chat_event_json(&Event::Presence(presence)),
            json!({
                "type": "presence", "fid": "f", "status": "idle",
                "custom_status": null, "activity": null,
            })
        );
        assert_eq!(
            chat_event_json(&Event::ReactionAdded {
                channel_id: "c".into(),
                message_id: "m".into(),
                tag: "t".into(),
                emoji: Some("x".into()),
                fid: "f".into(),
                count: 2,
            }),
            json!({"type": "reactionAdded", "channel_id": "c", "message_id": "m", "tag": "t",
                "emoji": "x", "fid": "f", "count": 2})
        );
        assert_eq!(
            chat_event_json(&Event::ReactionRemoved {
                channel_id: "c".into(),
                message_id: "m".into(),
                tag: "t".into(),
                fid: "f".into(),
                count: 1,
            }),
            json!({"type": "reactionRemoved", "channel_id": "c", "message_id": "m", "tag": "t",
                "fid": "f", "count": 1})
        );
        assert_eq!(
            chat_event_json(&Event::ReadStateUpdated(harmony_client::chat::ReadState {
                channel_id: "c".into(),
                last_read_id: Some("m".into()),
                mention_count: 1,
            })),
            json!({"type": "readStateUpdated", "state":
                {"channel_id": "c", "last_read_id": "m", "mention_count": 1}})
        );
    }

    #[test]
    fn a_message_lists_its_reactions() {
        let mut m = message(MessageContent::Rejected("x".into()));
        m.reactions = vec![harmony_client::chat::Reaction {
            tag: "t".into(),
            emoji: Some("x".into()),
            count: 2,
            me: true,
        }];
        assert_eq!(
            message_json(&m)["reactions"],
            json!([{"tag": "t", "emoji": "x", "count": 2, "me": true}])
        );
    }

    #[test]
    fn a_dm_request_event_carries_the_request() {
        let request = harmony_client::chat::DmRequest {
            id: "r1".into(),
            from: "alice@example.org".into(),
            host: "example.org".into(),
            channel_id: "d1".into(),
            channel_type: "dm".into(),
            created_at: 7,
            ignored: false,
            display_name: None,
            avatar: None,
            message: Some(harmony_client::chat::RequestMessage {
                text: "hi".into(),
                sent_at: 6,
                signature_checked: true,
            }),
        };
        assert_eq!(
            chat_event_json(&Event::DmRequest(request)),
            json!({"type": "dmRequest", "request": {
                "id": "r1", "from": "alice@example.org", "host": "example.org",
                "channel_id": "d1", "channel_type": "dm", "created_at": 7, "ignored": false,
                "display_name": null, "avatar": null,
                "message": {"text": "hi", "sent_at": 6, "signature_checked": true},
            }})
        );
    }

    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};

    #[test]
    fn push_keys_decode_a_browser_subscription() {
        let keys = harmony_client::chat::generate_push_keys();
        let got = push_keys(&B64.encode(&keys.public), &B64.encode(&keys.auth)).unwrap();
        assert_eq!(got.public, keys.public);
        assert_eq!(got.auth, keys.auth);
    }

    #[test]
    fn push_keys_refuse_damaged_input() {
        let keys = harmony_client::chat::generate_push_keys();
        let (p, a) = (B64.encode(&keys.public), B64.encode(&keys.auth));
        assert!(push_keys("!!", &a).is_err());
        assert!(push_keys(&p, "!!").is_err());
        assert!(push_keys(&B64.encode([1u8; 10]), &a).is_err());
        assert!(push_keys(&p, &B64.encode([1u8; 3])).is_err());
    }
}
