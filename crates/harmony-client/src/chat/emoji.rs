// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Custom emoji outside their community (chat spec §2.16.6): what can be used in a channel, the
//! pictures that travel with messages and reactions, and the images to show.

use std::collections::HashMap;
use std::sync::{Mutex as StdMutex, MutexGuard, PoisonError};

use harmony_e2ee::content::{Emoji, Envelope};
use harmony_e2ee::expression::{
    Expression, MAX_EXPRESSIONS, MAX_PICTURE, MAX_PICTURE_BLOB, Picture, PictureKind,
    check_picture, pad_picture,
};
use harmony_e2ee::{B64, Decrypted};
use serde::Serialize;
use serde_json::Value;

use super::client::ChatClient;
use super::error::{ChatError, ChatErrorCode, ChatResult};
use super::expressions::CustomEmoji;
use super::inner::{ClientStorage, Inner};
use super::message::{MessageContent, Reaction};
use super::model::Community;

/// The images kept in memory, in bytes.
const MAX_KEPT: usize = 16 * 1024 * 1024;

/// The emoji of one community, for choosing one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EmojiGroup {
    /// The community; the images are [`ChatClient::download_image_for`] with this ID.
    pub community_id: String,
    /// Its name.
    pub community_name: String,
    /// The server it is on.
    pub host: String,
    /// Its icon's image ID.
    pub community_icon: Option<String>,
    /// Whether the channel is in this community. The emoji of the others are sent as pictures,
    /// which needs `ATTACH_FILES` in a community's channel (§2.16.6).
    pub own: bool,
    /// The emoji, by name.
    pub emoji: Vec<CustomEmoji>,
}

/// The image of an emoji, checked: a PNG, GIF or WebP of at most 512 KiB and 256 x 256 px.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmojiImage {
    /// The file.
    pub bytes: Vec<u8>,
    /// Its media type, by the bytes.
    pub mime: &'static str,
}

impl EmojiImage {
    fn new(bytes: Vec<u8>, kind: PictureKind) -> Self {
        Self {
            bytes,
            mime: kind.mime(),
        }
    }
}

/// What is known of the emoji of the account's communities, and images that were fetched.
#[derive(Default)]
pub(crate) struct EmojiStore(StdMutex<Known>);

#[derive(Default)]
struct Known {
    /// Counts what made something here out of date: an answer from before is not kept.
    changes: u64,
    communities: Option<Vec<Community>>,
    lists: HashMap<String, Vec<CustomEmoji>>,
    /// By `<community>/<emoji>`, and by the digest of a picture.
    images: HashMap<String, EmojiImage>,
    kept: usize,
}

impl Known {
    fn has(&self, community_id: &str, id: &str) -> bool {
        (self.lists.get(community_id)).is_some_and(|list| list.iter().any(|e| e.id == id))
    }
}

impl EmojiStore {
    fn lock(&self) -> MutexGuard<'_, Known> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// To be read before a list is fetched, for [`Self::note_list`].
    pub(crate) fn changes(&self) -> u64 {
        self.lock().changes
    }

    /// Keeps the emoji of a community, unless something changed since `changes`.
    pub(crate) fn note_list(&self, community_id: &str, list: &[CustomEmoji], changes: u64) {
        let mut known = self.lock();
        if known.changes == changes {
            known.lists.insert(community_id.to_owned(), list.to_vec());
        }
    }

    /// The emoji of a community changed.
    pub(crate) fn forget(&self, community_id: &str) {
        let mut known = self.lock();
        known.changes += 1;
        known.lists.remove(community_id);
    }

    /// The communities, and anything about them, may have changed.
    pub(crate) fn forget_all(&self) {
        let mut known = self.lock();
        known.changes += 1;
        known.communities = None;
        known.lists.clear();
    }

    /// An event of a host may say that something here is out of date.
    pub(crate) fn heard(&self, name: &str, data: &Value, me: &str) {
        if name.starts_with("emoji.") {
            self.forget(data["community_id"].as_str().unwrap_or_default());
        } else if name.starts_with("community.")
            || name == "spaces.update"
            || (name == "member.remove" && data["fid"] == me)
        {
            self.forget_all();
        }
    }

    /// The image of an emoji that its community still has.
    pub(crate) fn image(&self, community_id: &str, id: &str) -> Option<EmojiImage> {
        let known = self.lock();
        known
            .has(community_id, id)
            .then(|| known.images.get(&image_key(community_id, id)).cloned())
            .flatten()
    }

    /// Whether `id` is an emoji of the community, as far as is known.
    pub(crate) fn has(&self, community_id: &str, id: &str) -> bool {
        self.lock().has(community_id, id)
    }

    fn picture(&self, digest: &B64) -> Option<EmojiImage> {
        self.lock().images.get(&digest.to_b64u()).cloned()
    }

    fn keep(&self, key: String, image: &EmojiImage) {
        let mut known = self.lock();
        if known.kept + image.bytes.len() > MAX_KEPT {
            known.images.clear();
            known.kept = 0;
        }
        known.kept += image.bytes.len();
        if let Some(old) = known.images.insert(key, image.clone()) {
            known.kept -= old.bytes.len();
        }
    }
}

fn image_key(community_id: &str, id: &str) -> String {
    format!("{community_id}/{id}")
}

/// The custom emoji `text` may have, as `(name, id)`, each `id` once. What stands in code is taken
/// along: it does no harm.
fn custom_emoji_in(text: &str) -> Vec<(&str, &str)> {
    let mut out: Vec<(&str, &str)> = Vec::new();
    for part in text.split("<:").skip(1) {
        if let Some((name, id)) = part.split_once('>').and_then(|(t, _)| t.split_once(':'))
            && (2..=32).contains(&name.len())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && (1..=64).contains(&id.len())
            && id.bytes().all(|b| b.is_ascii_alphanumeric())
            && out.iter().all(|(_, known)| *known != id)
        {
            out.push((name, id));
        }
    }
    out
}

impl<S: ClientStorage> Inner<S> {
    /// The emoji of a reaction to `target`, if it can be read.
    pub(super) async fn reaction_emoji(
        &self,
        target: &Envelope,
        reaction: &Envelope,
    ) -> Option<Emoji> {
        let Decrypted::Ready(ready) = self.decrypt(reaction).await else {
            return None;
        };
        let engine = self.engine.lock().await;
        engine.reaction_emoji(target, reaction, &ready.payload)
    }
}

impl<S: ClientStorage> ChatClient<S> {
    /// All custom emoji this account can use in a channel or DM, by community: first those of the
    /// channel's own community, then those of the others, on whatever server. A community without
    /// emoji, or whose server does not answer, is left out. Cheap to call again: it is read again
    /// only after a change (`EmojiCreated` and so on, or another list of communities).
    ///
    /// Put [`CustomEmoji::token`] into a message's text, or give it to
    /// [`ChatClient::add_reaction`]; pictures are sent along by themselves where they are needed.
    ///
    /// # Errors
    ///
    /// If the communities cannot be listed.
    pub async fn usable_emoji(&self, channel_id: &str) -> ChatResult<Vec<EmojiGroup>> {
        let own = self.community_of_channel(channel_id).await;
        let mut communities = self.known_communities().await?;
        communities.sort_by_key(|c| Some(&c.id) != own.as_ref());
        let lists =
            futures_util::future::join_all(communities.iter().map(|c| self.known_emoji(&c.id)))
                .await;
        let mut seen = std::collections::HashSet::new();
        let mut groups = Vec::new();
        for (community, list) in communities.into_iter().zip(lists) {
            // The first to have an ID is the one it stands for here.
            let emoji: Vec<_> = list
                .unwrap_or_default()
                .into_iter()
                .filter(|e| seen.insert(e.id.clone()))
                .collect();
            if !emoji.is_empty() {
                groups.push(EmojiGroup {
                    own: own.as_ref() == Some(&community.id),
                    community_id: community.id,
                    community_name: community.name,
                    host: community.host,
                    community_icon: community.icon,
                    emoji,
                });
            }
        }
        Ok(groups)
    }

    /// The image to show for the custom emoji `id` in a message or reaction of a channel:
    /// `picture` is what came with it ([`crate::chat::MessageBody::expressions`],
    /// [`Reaction::picture`]). `None`: show `:name:`.
    ///
    /// An emoji of the channel's community comes from there, whatever was sent. Nothing is asked
    /// of any other server than the channel's. An app may keep the result by the picture's
    /// `digest`, or by the `id` if it was called without one.
    ///
    /// # Errors
    ///
    /// If the image cannot be fetched, or is not what an emoji may be. Show `:name:` then too.
    pub async fn emoji_image(
        &self,
        channel_id: &str,
        id: &str,
        picture: Option<&Picture>,
    ) -> ChatResult<Option<EmojiImage>> {
        if let Some(own) = self.community_of_channel(channel_id).await
            && self.known_emoji(&own).await?.iter().any(|e| e.id == id)
        {
            return self.community_emoji_image(&own, id).await.map(Some);
        }
        let Some(picture) = picture else {
            return Ok(None);
        };
        if let Some(kept) = self.registry.emoji.picture(&picture.digest) {
            return Ok(Some(kept));
        }
        let path = api_path!("/attachments/{}/content", picture.id);
        let blob = self
            .on(channel_id)
            .api
            .get_bytes_up_to(&path, MAX_PICTURE_BLOB)
            .await?;
        let (bytes, kind) = picture.open(&blob)?;
        let image = EmojiImage::new(bytes, kind);
        self.registry.emoji.keep(picture.digest.to_b64u(), &image);
        Ok(Some(image))
    }

    /// The community a channel is in; `None` for a DM.
    async fn community_of_channel(&self, channel_id: &str) -> Option<String> {
        let host = self.on(channel_id);
        if host.cached(channel_id).is_none()
            && let Err(err) = host.refresh_channel(channel_id).await
        {
            tracing::debug!(%err, "cannot look up the channel");
        }
        host.cached(channel_id)?.community_id
    }

    async fn known_communities(&self) -> ChatResult<Vec<Community>> {
        let store = &self.registry.emoji;
        let changes = {
            let known = store.lock();
            if let Some(list) = &known.communities {
                return Ok(list.clone());
            }
            known.changes
        };
        let list = self.list_communities().await?;
        // Those of a server that did not answer are missing.
        if self.unavailable_hosts().is_empty() {
            let mut known = store.lock();
            if known.changes == changes {
                known.communities = Some(list.clone());
            }
        }
        Ok(list)
    }

    async fn known_emoji(&self, community_id: &str) -> ChatResult<Vec<CustomEmoji>> {
        let kept = self.registry.emoji.lock().lists.get(community_id).cloned();
        match kept {
            Some(list) => Ok(list),
            None => self.list_emoji(community_id).await,
        }
    }

    /// The image of an emoji, from its community.
    async fn community_emoji_image(&self, community: &str, id: &str) -> ChatResult<EmojiImage> {
        if let Some(kept) = self.registry.emoji.image(community, id) {
            return Ok(kept);
        }
        let bytes = self
            .on(community)
            .api
            .get_bytes_up_to(&api_path!("/images/{}", id), MAX_PICTURE)
            .await?;
        let image = EmojiImage::new(bytes.clone(), check_picture(&bytes)?);
        self.registry.emoji.keep(image_key(community, id), &image);
        Ok(image)
    }

    /// Keeps an image that was fetched to be shown, so that sending the emoji does not fetch it
    /// again: its server would see when it is used (§4.13).
    pub(super) fn keep_emoji_image(&self, community_id: &str, id: &str, bytes: &[u8]) {
        if let Ok(kind) = check_picture(bytes) {
            let image = EmojiImage::new(bytes.to_vec(), kind);
            (self.registry.emoji).keep(image_key(community_id, id), &image);
        }
    }

    /// The emoji `id` as this account can use it in the channel, with its community.
    async fn find_emoji(&self, channel_id: &str, id: &str) -> Option<(EmojiGroup, CustomEmoji)> {
        let groups = self.usable_emoji(channel_id).await.unwrap_or_default();
        groups.into_iter().find_map(|g| {
            let e = g.emoji.iter().find(|e| e.id == id)?.clone();
            Some((g, e))
        })
    }

    /// Uploads `image` for one message of the channel.
    async fn upload_picture(
        &self,
        channel_id: &str,
        image: &EmojiImage,
        animated: bool,
    ) -> ChatResult<Picture> {
        let padded = pad_picture(&image.bytes)?;
        let (id, file) = self.upload_blob(channel_id, &padded).await?;
        Ok(Picture::new(id, &image.bytes, animated, file))
    }

    /// The pictures `text` needs in this channel, and the attachments made for them. An edit
    /// uses those that message `edited` has.
    ///
    /// What cannot be sent is left out: the text is worth more than the picture, and shows
    /// `:name:`.
    pub(super) async fn pictures_for(
        &self,
        channel_id: &str,
        text: &str,
        edited: Option<&str>,
    ) -> ChatResult<(Vec<Expression>, Vec<String>)> {
        let mut wanted = custom_emoji_in(text);
        if wanted.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        if let Some(own) = self.community_of_channel(channel_id).await {
            let own = self.known_emoji(&own).await.unwrap_or_default();
            wanted.retain(|(_, id)| own.iter().all(|e| e.id != *id));
        }
        let mut had = Vec::new();
        if let Some(message_id) = edited
            && !wanted.is_empty()
            && let MessageContent::Ready(body) =
                self.get_message(channel_id, message_id).await?.content
        {
            had = body.expressions;
        }
        let (mut out, mut new) = (Vec::new(), Vec::new());
        for (name, id) in wanted {
            if out.len() == MAX_EXPRESSIONS {
                break;
            }
            if let Some(e) = had.iter().find(|e| e.id == id) {
                out.push(Expression::emoji(id, name, e.picture.clone()));
                continue;
            }
            let Some((group, emoji)) =
                (self.find_emoji(channel_id, id).await).filter(|(group, _)| !group.own)
            else {
                continue;
            };
            let image = match self.community_emoji_image(&group.community_id, id).await {
                Ok(image) => image,
                Err(err) => {
                    tracing::warn!(%err, "sending an emoji without its picture");
                    continue;
                }
            };
            match self
                .upload_picture(channel_id, &image, emoji.animated)
                .await
            {
                Ok(picture) => {
                    new.push(picture.id.clone());
                    out.push(Expression::emoji(id, name, picture));
                }
                Err(err) if may_not_attach(&err) => {
                    tracing::warn!(%err, "sending emoji without their pictures");
                    break;
                }
                Err(err) => return Err(err),
            }
        }
        Ok((out, new))
    }

    /// The emoji to react with when the user chose `emoji`: with a picture if it is from outside,
    /// the one of the same reaction if somebody made it before. `raw` is the message.
    pub(super) async fn chosen_reaction(
        &self,
        channel_id: &str,
        raw: &Value,
        emoji: &str,
    ) -> ChatResult<Emoji> {
        let Emoji::Custom(mut custom) = Emoji::parse(emoji) else {
            return Ok(Emoji::parse(emoji));
        };
        let found = self.find_emoji(channel_id, &custom.id).await;
        if found.as_ref().is_some_and(|(group, _)| group.own) {
            return Ok(Emoji::Custom(custom));
        }
        let there = self.reactions_with(channel_id, raw, &custom.id).await?;
        let mut there = there.into_iter().filter_map(|r| r.picture);
        custom.picture = if let Some((group, known)) = found {
            let image = self
                .community_emoji_image(&group.community_id, &custom.id)
                .await?;
            let digest = Picture::digest_of(&image.bytes);
            match there.find(|p| p.digest == digest) {
                Some(same) => Some(same),
                None => Some(
                    self.upload_picture(channel_id, &image, known.animated)
                        .await?,
                ),
            }
        } else {
            there.next()
        };
        Ok(Emoji::Custom(custom))
    }

    /// The reactions of a message with the custom emoji `id`.
    pub(super) async fn reactions_with(
        &self,
        channel_id: &str,
        raw: &Value,
        id: &str,
    ) -> ChatResult<Vec<Reaction>> {
        let mut reactions = self.on(channel_id).message_from(raw).await?.reactions;
        reactions.retain(|r| {
            matches!(r.emoji.as_deref().map(Emoji::parse), Some(Emoji::Custom(c)) if c.id == id)
        });
        Ok(reactions)
    }
}

/// The host does not take files from this account, or no more of them.
fn may_not_attach(err: &ChatError) -> bool {
    matches!(
        err.code(),
        Some(ChatErrorCode::MissingPermission | ChatErrorCode::QuotaExceeded)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_emoji_are_found_in_a_text() {
        assert_eq!(
            custom_emoji_in("a <:ab:X1> <:ab:X1><:other_1:Y2>, 1 <: 2"),
            [("ab", "X1"), ("other_1", "Y2")]
        );
        for none in [
            "",
            "<@a@b.c>",
            "<:a:X1>",
            "<:ab:X-1>",
            "<:ab:>",
            "<:ab:X1",
            "<:a b:X1>",
        ] {
            assert!(custom_emoji_in(none).is_empty(), "{none}");
        }
    }

    #[test]
    fn a_deleted_emoji_has_no_image_and_images_do_not_pile_up() {
        let store = EmojiStore::default();
        let image = EmojiImage::new(vec![0; MAX_PICTURE], PictureKind::Png);
        let emoji: CustomEmoji =
            serde_json::from_value(serde_json::json!({ "id": "E1", "name": "ab" })).unwrap();
        store.lock().lists.insert("C1".into(), vec![emoji]);
        store.keep(image_key("C1", "E1"), &image);
        assert!(store.image("C1", "E1").is_some());
        assert!(store.image("C2", "E1").is_none());
        store.heard(
            "emoji.delete",
            &serde_json::json!({ "community_id": "C1" }),
            "me",
        );
        assert!(store.image("C1", "E1").is_none());
        for i in 0..100 {
            store.keep(format!("{i}"), &image);
            let known = store.lock();
            assert!(known.kept <= MAX_KEPT);
            assert_eq!(known.kept, known.images.len() * MAX_PICTURE);
        }
    }
}
