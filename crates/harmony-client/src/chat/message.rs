// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Decrypted messages: what the application sees instead of envelopes.

use harmony_e2ee::attachment::AttachmentRef;
use harmony_e2ee::content::Envelope;
use harmony_e2ee::expression::{Expression, Picture};
use harmony_e2ee::{Decrypted, Verification};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::integrations::{CommandUse, WebhookSource};

/// Who a message mentions (§2.9.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct Mentions {
    /// Actors.
    #[serde(default)]
    pub users: Vec<String>,
    /// Role IDs.
    #[serde(default)]
    pub roles: Vec<String>,
    /// `@everyone`.
    #[serde(default)]
    pub everyone: bool,
}

/// What to send.
#[derive(Debug, Clone, Default)]
pub struct MessageDraft {
    /// The text (Markdown).
    pub text: String,
    /// The message this replies to.
    pub reply_to: Option<String>,
    /// Attachments from [`crate::chat::ChatClient::upload_attachment`].
    pub attachments: Vec<AttachmentRef>,
    /// Mentions.
    pub mentions: Mentions,
    /// Send without notifying mentioned members.
    pub silent: bool,
    /// A sticker of the community to send (§2.16); the message is shown as the sticker.
    pub sticker: Option<String>,
    /// A bot command to invoke (§2.20.4); [`CommandUse::draft`] makes the whole draft.
    pub command: Option<CommandUse>,
    /// Names this message (16 random bytes, unpadded base64url), so that sending it again after
    /// a lost answer does not post it twice (§2.9.1), and so that an app can tell its own
    /// message among the events ([`Message::client_ref`]). `None`: the library picks one.
    pub client_ref: Option<String>,
}

impl MessageDraft {
    /// A plain text message.
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            ..Self::default()
        }
    }
}

/// Why a message cannot be shown yet (§4.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pending {
    /// This device has not reached the message's epoch yet.
    Epoch,
    /// The history key is missing; the client asks other devices for it.
    Key,
    /// The author's certificate is not available yet.
    Verify,
}

/// The decrypted content of a message.
#[derive(Debug, Clone, PartialEq)]
pub struct MessageBody {
    /// The text.
    pub text: String,
    /// The text format, normally `markdown`.
    pub format: String,
    /// Replied-to message.
    pub reply_to: Option<String>,
    /// Attachments with their keys.
    pub attachments: Vec<AttachmentRef>,
    /// Mentions.
    pub mentions: Mentions,
    /// Whether the author asked not to notify.
    pub silent: bool,
    /// How the signatures were judged.
    pub verification: Verification,
    /// The sticker this message is (§2.16), by id.
    pub sticker: Option<String>,
    /// The pictures of custom emoji in `text` that are not of the community the message is in
    /// (§2.16.6), by the emoji's `id`: for [`crate::chat::ChatClient::emoji_image`].
    pub expressions: Vec<Expression>,
    /// Set when this is a command invocation (§2.20.4): render "/name used by …".
    pub command: Option<CommandUse>,
    /// Set when a webhook posted this message (§2.20.2). The message is **not encrypted**: label
    /// it as such. `verification` means nothing for it.
    pub webhook: Option<WebhookSource>,
}

/// The state of a message on this device.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)] // boxing `Ready` would break every reader of messages
pub enum MessageContent {
    /// Decrypted and verified.
    Ready(MessageBody),
    /// Not readable yet; try again after [`crate::chat::Event::KeysUpdated`].
    Pending(Pending),
    /// Invalid; never show.
    Rejected(String),
}

/// A reaction summary.
#[derive(Debug, Clone, PartialEq)]
pub struct Reaction {
    /// The opaque tag (§4.7.4).
    pub tag: String,
    /// The emoji, if the sample envelope could be decrypted.
    pub emoji: Option<String>,
    /// The pictures of a custom emoji from outside the community (§2.16.6), for
    /// [`crate::chat::ChatClient::emoji_image`]: the same picture as members uploaded it, ten
    /// at most. Two reactions with the same `emoji` and other pictures are two: tell them apart
    /// by `tag`.
    pub pictures: Vec<Picture>,
    /// How many actors reacted.
    pub count: u64,
    /// Whether this actor did.
    pub me: bool,
}

/// How the host that stores a message vouches for its author (core §9.5.3, §11.4). Not the same
/// as the signature checks this device does itself ([`MessageBody::verification`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HostVerification {
    /// The host verified the author's certificate against the home server (`currentVerified`).
    #[default]
    Current,
    /// The host accepted it while the author's home server was unreachable
    /// (`degradedContinuity`); it resolves by itself once the home server is back (§11.4).
    Degraded,
    /// The home server says the certificate was revoked when the message was sent.
    Revoked,
}

impl HostVerification {
    /// The state named by the host's `verification` member; anything unknown or missing counts
    /// as `Current`, as hosts that predate continuity do not send it.
    #[must_use]
    pub fn from_wire(name: Option<&str>) -> Self {
        match name {
            Some("degradedContinuity") => Self::Degraded,
            Some("revoked") => Self::Revoked,
            _ => Self::Current,
        }
    }
}

/// A message as the application sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    /// ID.
    pub id: String,
    /// Channel.
    pub channel_id: String,
    /// Author.
    pub author: String,
    /// Author's session.
    pub session_id: String,
    /// Host time of acceptance (ms).
    pub created_at: u64,
    /// The content.
    pub content: MessageContent,
    /// Whether an edit was applied.
    pub edited: bool,
    /// Reactions.
    pub reactions: Vec<Reaction>,
    /// Set only on what [`crate::chat::ChatClient::send_message`] returns: the ids of the emoji
    /// from outside the community whose picture was not sent along. Readers see `:name:`.
    pub dropped_pictures: Vec<String>,
    /// What the host says about the author's certificate; `Degraded` messages resolve later.
    pub host_verification: HostVerification,
    /// The thread the message is in (§2.18.2), if any.
    pub thread_id: Option<String>,
    /// The stored envelope, for reports and retries.
    pub envelope: Envelope,
}

impl Message {
    /// The name its sender gave it (see [`MessageDraft::client_ref`]); none for a webhook's.
    #[must_use]
    pub fn client_ref(&self) -> Option<String> {
        let r = &self.envelope.client_ref;
        (!r.0.is_empty()).then(|| r.to_b64u())
    }

    /// The text, if the message is readable.
    #[must_use]
    pub fn text(&self) -> Option<&str> {
        match &self.content {
            MessageContent::Ready(b) => Some(&b.text),
            _ => None,
        }
    }
}

/// Parses a decrypted message body (§2.9.2).
pub(crate) fn body_from(body: &Value, verification: Verification) -> MessageBody {
    MessageBody {
        text: body["text"].as_str().unwrap_or_default().to_owned(),
        format: body["format"].as_str().unwrap_or("markdown").to_owned(),
        reply_to: body["reply_to"].as_str().map(str::to_owned),
        attachments: body["attachments"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| serde_json::from_value(v.clone()).ok())
            .collect(),
        mentions: serde_json::from_value(body["mentions"].clone()).unwrap_or_default(),
        silent: body["silent"].as_bool().unwrap_or(false),
        verification,
        sticker: body["sticker"].as_str().map(str::to_owned),
        expressions: Expression::emoji_of(body),
        command: body
            .get("command")
            .filter(|v| v.is_object())
            .and_then(|v| serde_json::from_value(v.clone()).ok()),
        webhook: None,
    }
}

/// A webhook message (§2.20.2) as the application sees it: plaintext from the host, no
/// signature to check.
pub(crate) fn webhook_message(raw: &Value) -> Option<Message> {
    let hook = raw.get("webhook")?;
    let id = raw["id"].as_str()?.to_owned();
    let channel_id = raw["channel_id"].as_str()?.to_owned();
    let author = raw["author"].as_str()?.to_owned();
    let created_at = raw["created_at"].as_u64().unwrap_or(0);
    let envelope: Envelope = serde_json::from_value(serde_json::json!({
        "id": id, "channel_id": channel_id, "kind": "message", "target_id": null,
        "author": author, "session_id": "", "cert_serial": "0", "group_id": "", "epoch": 0,
        "nonce": "", "ciphertext": "", "client_ref": "", "client_ts": raw["client_ts"],
        "attachment_ids": [], "mention_hints": null, "reaction_tag": null, "signature": "",
        "created_at": created_at,
    }))
    .ok()?;
    let body = MessageBody {
        text: hook["content"].as_str().unwrap_or_default().to_owned(),
        format: "markdown".to_owned(),
        reply_to: None,
        attachments: Vec::new(),
        mentions: Mentions::default(),
        silent: true,
        verification: Verification::CurrentVerified,
        sticker: None,
        expressions: Vec::new(),
        command: None,
        webhook: Some(WebhookSource {
            id: hook["id"].as_str().unwrap_or_default().to_owned(),
            name: hook["name"].as_str().unwrap_or_default().to_owned(),
            avatar_url: hook["avatar_url"].as_str().map(str::to_owned),
        }),
    };
    Some(Message {
        id,
        channel_id,
        author,
        session_id: String::new(),
        created_at,
        content: MessageContent::Ready(body),
        edited: false,
        reactions: Vec::new(),
        dropped_pictures: Vec::new(),
        host_verification: HostVerification::Current,
        thread_id: raw["thread_id"].as_str().map(str::to_owned),
        envelope,
    })
}

/// Leaves out of a body what names a file that its envelope does not have (§5.11.2): it could
/// be that of anybody. A file of the message is then shown as a deleted one.
pub(crate) fn only_attached(body: &mut MessageBody, env: &Envelope) {
    let has = |id: &String| env.attachment_ids.contains(id);
    body.expressions.retain(|e| has(&e.picture.id));
    for file in &mut body.attachments {
        file.thumbnail = file.thumbnail.take().filter(|t| has(&t.id));
        if !has(&file.id) {
            file.id.clear();
        }
    }
}

/// The content state of an engine result.
pub(crate) fn content_from(decrypted: &Decrypted) -> MessageContent {
    match decrypted {
        Decrypted::Ready(r) => MessageContent::Ready(body_from(&r.payload.body, r.verification)),
        Decrypted::PendingEpoch => MessageContent::Pending(Pending::Epoch),
        Decrypted::PendingKey => MessageContent::Pending(Pending::Key),
        Decrypted::PendingVerify => MessageContent::Pending(Pending::Verify),
        Decrypted::Rejected(why) => MessageContent::Rejected(why.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_envelope_does_not_attach_is_not_read() {
        let file = |id: &str| {
            serde_json::json!({ "id": id, "name": "n", "mime": "image/png", "size": 1,
                "key": "AQ", "nonce_prefix": "Ag", "chunk_size": 65536, "sha256": "Aw" })
        };
        let entry = |id: &str| {
            let mut picture = file(id);
            picture["digest"] = "BA".into();
            serde_json::json!({ "kind": "emoji", "id": id, "name": "ab", "picture": picture })
        };
        let mut body = body_from(
            &serde_json::json!({ "attachments": [file("A"), file("B")],
                "expressions": [entry("C"), entry("D")] }),
            Verification::CurrentVerified,
        );
        let env: Envelope = serde_json::from_value(serde_json::json!({
            "channel_id": "c", "kind": "message", "author": "a", "session_id": "s",
            "cert_serial": "1", "group_id": "AQ", "epoch": 0, "nonce": "AQ", "ciphertext": "AQ",
            "client_ref": "AQ", "client_ts": 0, "signature": "AQ", "attachment_ids": ["A", "C"],
        }))
        .unwrap();
        only_attached(&mut body, &env);
        let files: Vec<_> = body.attachments.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(files, ["A", ""]);
        let pictures: Vec<_> = body.expressions.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(pictures, ["C"]);
    }

    #[test]
    fn a_sticker_is_part_of_the_body() {
        let body = body_from(
            &serde_json::json!({ "text": "", "sticker": "01JE9B10" }),
            Verification::CurrentVerified,
        );
        assert_eq!(body.sticker.as_deref(), Some("01JE9B10"));
        let plain = body_from(
            &serde_json::json!({ "text": "x", "sticker": null }),
            Verification::CurrentVerified,
        );
        assert_eq!(plain.sticker, None);
    }

    #[test]
    fn bodies_parse_with_defaults() {
        let body = body_from(
            &serde_json::json!({ "text": "hi", "mentions": { "users": ["b@x.org"] } }),
            Verification::CurrentVerified,
        );
        assert_eq!(body.text, "hi");
        assert_eq!(body.format, "markdown");
        assert_eq!(body.mentions.users, ["b@x.org"]);
        assert!(!body.silent && body.attachments.is_empty());
    }

    #[test]
    fn engine_states_map_to_content_states() {
        assert_eq!(
            content_from(&Decrypted::PendingKey),
            MessageContent::Pending(Pending::Key)
        );
        assert_eq!(
            content_from(&Decrypted::Rejected("x".into())),
            MessageContent::Rejected("x".into())
        );
    }
}
