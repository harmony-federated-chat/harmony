// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Webhooks and bot commands (chat spec §2.20, §5.19).
//!
//! A webhook message is plaintext to the host: the SDK shows it as a [`Message`] whose
//! [`MessageBody::webhook`](super::MessageBody) is set, and an application MUST label it as not
//! encrypted. A command is an ordinary encrypted message with
//! [`MessageBody::command`](super::MessageBody) set; the bot reads it like any other message.

use crate::address::check_server_url;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::client::ChatClient;
use super::error::{ChatError, ChatResult};
use super::inner::ClientStorage;
use super::message::{Message, MessageDraft};
use super::model::Paged;

/// A webhook of a community (§2.20.1). The token is only in [`CreatedWebhook`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Webhook {
    /// ID.
    pub id: String,
    /// Community.
    pub community_id: String,
    /// The channel it posts into.
    pub channel_id: String,
    /// The name shown as the author of its messages.
    pub name: String,
    /// The picture shown (an `https` URL).
    #[serde(default)]
    pub avatar_url: Option<String>,
    /// Who made it.
    pub created_by: String,
    /// When (ms).
    pub created_at: u64,
}

/// A webhook just created: the only time its secret is shown.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CreatedWebhook {
    /// The webhook.
    #[serde(flatten)]
    pub webhook: Webhook,
    /// The secret token.
    pub token: String,
    /// The URL to POST messages to (§5.19.1).
    pub url: String,
}

/// Who a webhook message is from, as shown (§2.20.2). Present on every webhook message: such a
/// message is not encrypted and the application MUST say so.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WebhookSource {
    /// The webhook.
    pub id: String,
    /// The name to show.
    pub name: String,
    /// The picture to show, an `https` URL.
    pub avatar_url: Option<String>,
}

/// What a webhook post may carry (§5.19.1).
#[derive(Debug, Clone, Default, Serialize)]
pub struct WebhookPost {
    /// Markdown text, 1 to 4000 characters.
    pub content: String,
    /// A name for this post instead of the webhook's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// A picture URL for this post instead of the webhook's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
}

/// POSTs to the execute URL of a webhook (the `url` of [`CreatedWebhook`]). No chat session is
/// involved: the URL is the credential. Returns the stored message as the host sent it.
///
/// # Errors
///
/// On a bad body, a wrong or deleted webhook (`NOT_FOUND`) or the rate limit.
pub async fn post_webhook(
    http: &reqwest::Client,
    url: &str,
    post: &WebhookPost,
) -> ChatResult<Value> {
    check_server_url(url)?;
    let response = http
        .post(url)
        .json(post)
        .timeout(crate::rt::REQUEST_LIMIT)
        .send()
        .await?;
    let status = response.status().as_u16();
    let retry = response
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok());
    let bytes = response.bytes().await?;
    if status >= 400 {
        return Err(ChatError::from_response(status, retry, &bytes));
    }
    serde_json::from_slice(&bytes).map_err(|e| ChatError::protocol(e.to_string()))
}

/// The type of a command option (§2.20.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OptionKind {
    /// Text.
    String,
    /// A number.
    Number,
    /// An actor (FID).
    User,
    /// A channel (id).
    Channel,
}

/// An option of a command.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct CommandOption {
    /// 1 to 32 characters of `a-z`, `0-9`, `_` and `-`.
    pub name: String,
    /// 1 to 100 characters.
    pub description: String,
    /// The type.
    #[serde(rename = "type")]
    pub kind: OptionKind,
    /// Whether it must be given.
    #[serde(default)]
    pub required: bool,
}

/// A slash command a bot offers (§2.20.3).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct BotCommand {
    /// 1 to 32 characters of `a-z`, `0-9`, `_` and `-`.
    pub name: String,
    /// 1 to 100 characters.
    pub description: String,
    /// At most 10.
    #[serde(default)]
    pub options: Vec<CommandOption>,
}

/// The commands of one bot in a community.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct BotCommands {
    /// The bot.
    pub bot: String,
    /// Its commands.
    pub commands: Vec<BotCommand>,
}

/// A command invocation inside a message (§2.20.4).
#[derive(Debug, Clone, PartialEq, Default, Deserialize, Serialize)]
pub struct CommandUse {
    /// The bot that should answer.
    pub bot: String,
    /// The command.
    pub name: String,
    /// Option name to value (string, number, FID or channel id).
    #[serde(default)]
    pub options: Map<String, Value>,
}

impl CommandUse {
    /// The `/name key:value …` fallback text of the message.
    #[must_use]
    pub fn text(&self) -> String {
        let mut parts = vec![format!("/{}", self.name)];
        for (key, value) in &self.options {
            let shown = value
                .as_str()
                .map_or_else(|| value.to_string(), str::to_owned);
            parts.push(format!("{key}:{shown}"));
        }
        parts.join(" ")
    }

    /// The draft that sends this command.
    #[must_use]
    pub fn draft(self) -> MessageDraft {
        MessageDraft {
            text: self.text(),
            command: Some(self),
            ..MessageDraft::default()
        }
    }
}

impl<S: ClientStorage> ChatClient<S> {
    /// The webhooks of a community. Needs `MANAGE_WEBHOOKS`.
    ///
    /// # Errors
    ///
    /// Without the permission.
    pub async fn list_webhooks(&self, community_id: &str) -> ChatResult<Vec<Webhook>> {
        let page: Paged<Webhook> = self
            .on_id(community_id)
            .api
            .typed(
                Method::GET,
                &api_path!("/communities/{}/webhooks", community_id),
                &[],
                None,
            )
            .await?;
        Ok(page.items)
    }

    /// Makes a webhook for a text channel. The host keeps only a hash of the token, so the
    /// returned [`CreatedWebhook`] is the only place it can be read. Messages posted through it
    /// are plaintext to the host (§2.20.2). Needs `MANAGE_WEBHOOKS`.
    ///
    /// # Errors
    ///
    /// Without the permission, with a bad name, avatar or channel, or at the limit.
    pub async fn create_webhook(
        &self,
        community_id: &str,
        channel_id: &str,
        name: &str,
        avatar_url: Option<&str>,
    ) -> ChatResult<CreatedWebhook> {
        self.on_id(community_id)
            .api
            .typed(
                Method::POST,
                &api_path!("/communities/{}/webhooks", community_id),
                &[],
                Some(&json!({ "channel_id": channel_id, "name": name, "avatar_url": avatar_url })),
            )
            .await
    }

    /// Renames a webhook or changes its picture (`Some(None)` clears it).
    ///
    /// # Errors
    ///
    /// Without the permission.
    pub async fn update_webhook(
        &self,
        community_id: &str,
        webhook_id: &str,
        name: Option<&str>,
        avatar_url: Option<Option<&str>>,
    ) -> ChatResult<Webhook> {
        let mut body = Map::new();
        if let Some(name) = name {
            body.insert("name".into(), json!(name));
        }
        if let Some(avatar) = avatar_url {
            body.insert("avatar_url".into(), json!(avatar));
        }
        self.on_id(community_id)
            .api
            .typed(
                Method::PATCH,
                &api_path!("/communities/{}/webhooks/{}", community_id, webhook_id),
                &[],
                Some(&Value::Object(body)),
            )
            .await
    }

    /// Deletes a webhook; its token stops working at once. Earlier messages stay.
    ///
    /// # Errors
    ///
    /// Without the permission.
    pub async fn delete_webhook(&self, community_id: &str, webhook_id: &str) -> ChatResult<()> {
        self.on_id(community_id)
            .api
            .call(
                Method::DELETE,
                &api_path!("/communities/{}/webhooks/{}", community_id, webhook_id),
                &[],
                None,
            )
            .await
            .map(|_| ())
    }

    /// A bot registers the commands it answers in a community, replacing its earlier ones.
    ///
    /// # Errors
    ///
    /// If the caller is not a bot, or a command is invalid.
    pub async fn register_commands(
        &self,
        community_id: &str,
        commands: &[BotCommand],
    ) -> ChatResult<Vec<BotCommand>> {
        let reply: BotCommandsReply = self
            .on_id(community_id)
            .api
            .typed(
                Method::PUT,
                &api_path!("/communities/{}/commands", community_id),
                &[],
                Some(&json!({ "commands": commands })),
            )
            .await?;
        Ok(reply.commands)
    }

    /// The commands of the bots in a community.
    ///
    /// # Errors
    ///
    /// If the caller is not a member.
    pub async fn list_commands(&self, community_id: &str) -> ChatResult<Vec<BotCommands>> {
        let page: Paged<BotCommands> = self
            .on_id(community_id)
            .api
            .typed(
                Method::GET,
                &api_path!("/communities/{}/commands", community_id),
                &[],
                None,
            )
            .await?;
        Ok(page.items)
    }

    /// Sends a command as an ordinary encrypted message, which the bot decrypts and answers.
    ///
    /// # Errors
    ///
    /// As for [`ChatClient::send_message`].
    pub async fn send_command(&self, channel_id: &str, command: CommandUse) -> ChatResult<Message> {
        self.send_message(channel_id, &command.draft()).await
    }
}

#[derive(Deserialize)]
struct BotCommandsReply {
    commands: Vec<BotCommand>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_has_a_text_fallback() {
        let mut options = Map::new();
        options.insert("sides".into(), json!(20));
        options.insert("who".into(), json!("bob@x.org"));
        let c = CommandUse {
            bot: "dice@x.org".into(),
            name: "roll".into(),
            options,
        };
        assert_eq!(c.text(), "/roll sides:20 who:bob@x.org");
        let d = c.draft();
        assert_eq!(d.command.as_ref().unwrap().name, "roll");
        assert_eq!(
            CommandUse {
                name: "ping".into(),
                ..CommandUse::default()
            }
            .text(),
            "/ping"
        );
    }

    #[test]
    fn a_created_webhook_reads_flattened() {
        let c: CreatedWebhook = serde_json::from_value(json!({
            "id": "w", "community_id": "c", "channel_id": "ch", "name": "CI",
            "avatar_url": null, "created_by": "a@x.org", "created_at": 5,
            "token": "tok", "url": "https://x/webhooks/w/tok"
        }))
        .unwrap();
        assert_eq!(c.webhook.name, "CI");
        assert_eq!(c.token, "tok");
    }
}
