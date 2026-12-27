// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Custom emoji, stickers and pins (chat spec §2.16, §2.17, §5.16). Emoji and stickers are
//! community assets with public images: [`ChatClient::download_image_for`] fetches one from the
//! host of its community. Pins are listed with their messages, decrypted like any message.

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::client::ChatClient;
use super::error::ChatResult;
use super::inner::ClientStorage;
use super::message::Message;
use super::model::Paged;

/// A custom emoji of a community (§2.16.1). Its `id` is also the id of its image.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct CustomEmoji {
    /// ID; the image is `GET /images/{id}` on the community's host.
    pub id: String,
    /// The community.
    #[serde(default)]
    pub community_id: String,
    /// `a-z0-9_`, 2 to 32 characters; written `:name:`.
    pub name: String,
    /// Whether the image is animated.
    #[serde(default)]
    pub animated: bool,
    /// `image/webp`, `image/gif` or `image/png`.
    #[serde(default)]
    pub mime: String,
    /// Bytes as stored.
    #[serde(default)]
    pub size: u64,
    /// Who made it.
    #[serde(default)]
    pub created_by: String,
    /// When (ms).
    #[serde(default)]
    pub created_at: u64,
}

impl CustomEmoji {
    /// The text form that goes into a message or a reaction: `<:name:id>`.
    #[must_use]
    pub fn token(&self) -> String {
        format!("<:{}:{}>", self.name, self.id)
    }
}

/// A sticker of a community (§2.16.2).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Sticker {
    /// ID; also the id of its image.
    pub id: String,
    /// The community.
    #[serde(default)]
    pub community_id: String,
    /// `a-z0-9_`, 2 to 32 characters.
    pub name: String,
    /// What it shows, for accessibility.
    #[serde(default)]
    pub description: Option<String>,
    /// Whether the image is animated.
    #[serde(default)]
    pub animated: bool,
    /// The image type.
    #[serde(default)]
    pub mime: String,
    /// Bytes as stored.
    #[serde(default)]
    pub size: u64,
    /// Who made it.
    #[serde(default)]
    pub created_by: String,
    /// When (ms).
    #[serde(default)]
    pub created_at: u64,
}

/// The fact that a message is pinned (§2.17).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PinRef {
    /// Channel.
    pub channel_id: String,
    /// Message.
    pub message_id: String,
    /// Who pinned it.
    pub pinned_by: String,
    /// When (ms).
    pub pinned_at: u64,
}

/// A pinned message, with the pin.
#[derive(Debug, Clone, PartialEq)]
pub struct Pin {
    /// Who pinned it.
    pub pinned_by: String,
    /// When (ms).
    pub pinned_at: u64,
    /// The message, decrypted if possible.
    pub message: Message,
}

impl<S: ClientStorage> ChatClient<S> {
    // ---- emoji -------------------------------------------------------------------------

    /// The custom emoji of a community, by name.
    ///
    /// # Errors
    ///
    /// If the caller is not a member.
    pub async fn list_emoji(&self, community_id: &str) -> ChatResult<Vec<CustomEmoji>> {
        let changes = self.registry.emoji.changes();
        let page: Paged<CustomEmoji> = self
            .on_id(community_id)
            .api
            .typed(
                Method::GET,
                &api_path!("/communities/{}/emoji", community_id),
                &[],
                None,
            )
            .await?;
        (self.registry.emoji).note_list(community_id, &page.items, changes);
        Ok(page.items)
    }

    /// Adds an emoji from a PNG, GIF or WebP of at most 512 KiB. Needs `MANAGE_EXPRESSIONS`.
    /// The image becomes public: everyone who can see the community, and its server, can see it.
    ///
    /// # Errors
    ///
    /// Without the permission, with a bad or taken name or a bad image, or when the community
    /// has all the emoji it may have.
    pub async fn create_emoji(
        &self,
        community_id: &str,
        name: &str,
        image: &[u8],
        content_type: &str,
    ) -> ChatResult<CustomEmoji> {
        let v = self
            .on_id(community_id)
            .api
            .post_bytes(
                &api_path!("/communities/{}/emoji", community_id),
                &[("name", name.to_owned())],
                image.to_vec(),
                content_type,
            )
            .await?;
        self.registry.emoji.forget(community_id);
        serde_json::from_value(v).map_err(|e| super::error::ChatError::protocol(e.to_string()))
    }

    /// Renames an emoji. Needs `MANAGE_EXPRESSIONS`.
    ///
    /// # Errors
    ///
    /// Without the permission, or with a bad or taken name.
    pub async fn rename_emoji(
        &self,
        community_id: &str,
        emoji_id: &str,
        name: &str,
    ) -> ChatResult<CustomEmoji> {
        let renamed = self
            .on_id(community_id)
            .api
            .typed(
                Method::PATCH,
                &api_path!("/communities/{}/emoji/{}", community_id, emoji_id),
                &[],
                Some(&json!({ "name": name })),
            )
            .await;
        self.registry.emoji.forget(community_id);
        renamed
    }

    /// Deletes an emoji. Needs `MANAGE_EXPRESSIONS`.
    ///
    /// # Errors
    ///
    /// Without the permission.
    pub async fn delete_emoji(&self, community_id: &str, emoji_id: &str) -> ChatResult<()> {
        self.on_id(community_id)
            .api
            .call(
                Method::DELETE,
                &api_path!("/communities/{}/emoji/{}", community_id, emoji_id),
                &[],
                None,
            )
            .await?;
        self.registry.emoji.forget(community_id);
        Ok(())
    }

    // ---- stickers ----------------------------------------------------------------------

    /// The stickers of a community, by name.
    ///
    /// # Errors
    ///
    /// If the caller is not a member.
    pub async fn list_stickers(&self, community_id: &str) -> ChatResult<Vec<Sticker>> {
        let page: Paged<Sticker> = self
            .on_id(community_id)
            .api
            .typed(
                Method::GET,
                &api_path!("/communities/{}/stickers", community_id),
                &[],
                None,
            )
            .await?;
        Ok(page.items)
    }

    /// Adds a sticker from a PNG, GIF or WebP of at most 512 KiB. Needs `MANAGE_EXPRESSIONS`.
    ///
    /// # Errors
    ///
    /// As [`ChatClient::create_emoji`].
    pub async fn create_sticker(
        &self,
        community_id: &str,
        name: &str,
        description: Option<&str>,
        image: &[u8],
        content_type: &str,
    ) -> ChatResult<Sticker> {
        let mut query = vec![("name", name.to_owned())];
        if let Some(d) = description {
            query.push(("description", d.to_owned()));
        }
        let v = self
            .on_id(community_id)
            .api
            .post_bytes(
                &api_path!("/communities/{}/stickers", community_id),
                &query,
                image.to_vec(),
                content_type,
            )
            .await?;
        serde_json::from_value(v).map_err(|e| super::error::ChatError::protocol(e.to_string()))
    }

    /// Renames a sticker or changes its description (`Some(None)` removes it). Needs
    /// `MANAGE_EXPRESSIONS`.
    ///
    /// # Errors
    ///
    /// Without the permission, or with a bad or taken name.
    pub async fn update_sticker(
        &self,
        community_id: &str,
        sticker_id: &str,
        name: Option<&str>,
        description: Option<Option<&str>>,
    ) -> ChatResult<Sticker> {
        let mut body = serde_json::Map::new();
        if let Some(n) = name {
            body.insert("name".into(), json!(n));
        }
        if let Some(d) = description {
            body.insert("description".into(), json!(d));
        }
        self.on_id(community_id)
            .api
            .typed(
                Method::PATCH,
                &api_path!("/communities/{}/stickers/{}", community_id, sticker_id),
                &[],
                Some(&Value::Object(body)),
            )
            .await
    }

    /// Deletes a sticker. Needs `MANAGE_EXPRESSIONS`.
    ///
    /// # Errors
    ///
    /// Without the permission.
    pub async fn delete_sticker(&self, community_id: &str, sticker_id: &str) -> ChatResult<()> {
        self.on_id(community_id)
            .api
            .call(
                Method::DELETE,
                &api_path!("/communities/{}/stickers/{}", community_id, sticker_id),
                &[],
                None,
            )
            .await?;
        Ok(())
    }

    // ---- pins --------------------------------------------------------------------------

    /// The pinned messages of a channel or DM, newest pin first, decrypted where possible.
    ///
    /// # Errors
    ///
    /// If the channel is not visible to the caller.
    pub async fn list_pins(&self, channel_id: &str) -> ChatResult<Vec<Pin>> {
        let host = self.on_id(channel_id);
        let v = host
            .api
            .get(&api_path!("/channels/{}/pins", channel_id))
            .await?;
        let mut out = Vec::new();
        for item in v["items"].as_array().into_iter().flatten() {
            if !super::inner::Inner::<S>::is_message_of(channel_id, &item["message"]) {
                continue;
            }
            out.push(Pin {
                pinned_by: item["pinned_by"].as_str().unwrap_or_default().to_owned(),
                pinned_at: item["pinned_at"].as_u64().unwrap_or(0),
                message: host.readable_message(&item["message"]).await?,
            });
        }
        Ok(out)
    }

    /// Pins a message. Needs `PIN_MESSAGES` (or `MANAGE_MESSAGES`); every participant of a DM
    /// may. At most 50 pins per channel.
    ///
    /// # Errors
    ///
    /// Without the permission, when the channel has its 50 pins, or if the message is not there.
    pub async fn pin_message(&self, channel_id: &str, message_id: &str) -> ChatResult<PinRef> {
        self.on_id(channel_id)
            .api
            .typed(
                Method::PUT,
                &api_path!("/channels/{}/pins/{}", channel_id, message_id),
                &[],
                Some(&json!({})),
            )
            .await
    }

    /// Unpins a message.
    ///
    /// # Errors
    ///
    /// Without the permission.
    pub async fn unpin_message(&self, channel_id: &str, message_id: &str) -> ChatResult<()> {
        self.on_id(channel_id)
            .api
            .call(
                Method::DELETE,
                &api_path!("/channels/{}/pins/{}", channel_id, message_id),
                &[],
                None,
            )
            .await?;
        Ok(())
    }
}
