// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Custom emoji outside their community (chat spec §2.16.6): what can be used in a channel, the
//! pictures that travel with messages and reactions, and the images to show.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Mutex as StdMutex, MutexGuard, PoisonError};

use harmony_e2ee::attachment::{AttachmentRef, CHUNK_SIZE};
use harmony_e2ee::content::{CustomEmoji as ReactionEmoji, Emoji, Envelope};
use harmony_e2ee::expression::{
    Expression, MAX_EXPRESSIONS, MAX_PICTURE, MAX_PICTURE_BLOB, Picture, PictureKind,
    check_picture, pad_picture,
};
use harmony_e2ee::{B64, Decrypted};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::client::ChatClient;
use super::error::ChatResult;
use super::expressions::CustomEmoji;
use super::inner::{ClientStorage, Inner};
use super::message::MessageContent;
use super::model::Community;

/// The images kept in memory, in bytes.
const MAX_KEPT: usize = 16 * 1024 * 1024;
/// The smallest file a picture is uploaded as: the padded picture with its tag.
const MIN_BLOB: u64 = 16 * 1024 + 16;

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
    /// Whether the channel is in this community. The emoji of the others are sent as pictures.
    pub own: bool,
    /// Whether these can be used here: always the channel's own; the others only if the host
    /// lets this account attach their pictures now (§5.11.4).
    pub sendable: bool,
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
    /// The keys of `images`, oldest first.
    order: VecDeque<String>,
    kept: usize,
    /// The pictures of messages and reactions that were opened: their files are good.
    opened: HashSet<String>,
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
        if let Some(old) = known.images.remove(&key) {
            known.kept -= old.bytes.len();
            known.order.retain(|k| *k != key);
        }
        // The oldest go, not all: what is fetched again when it is sent shows when (§4.13).
        while known.kept + image.bytes.len() > MAX_KEPT {
            let Some(oldest) = known.order.pop_front() else {
                break;
            };
            if let Some(old) = known.images.remove(&oldest) {
                known.kept -= old.bytes.len();
            }
        }
        known.kept += image.bytes.len();
        known.order.push_back(key.clone());
        known.images.insert(key, image.clone());
    }
}

fn image_key(community_id: &str, id: &str) -> String {
    format!("{community_id}/{id}")
}

/// What names a picture's file: two entries with the same one open the same way.
fn file_key(picture: &Picture) -> String {
    serde_json::to_string(picture).unwrap_or_default()
}

/// What the host says may still be attached to a message (§5.11.4). By default nothing.
#[derive(Debug, Default, Deserialize)]
struct Allowance {
    allowed: bool,
    #[serde(default)]
    max_count: Option<u64>,
    #[serde(default)]
    max_bytes: Option<u64>,
}

impl Allowance {
    /// Counts files of `bytes` in all as attached.
    fn used(&mut self, count: u64, bytes: u64) {
        self.max_count = self.max_count.map(|m| m.saturating_sub(count));
        self.max_bytes = self.max_bytes.map(|m| m.saturating_sub(bytes));
    }

    fn has_room(&self, bytes: u64) -> bool {
        self.allowed && self.max_count != Some(0) && self.max_bytes.is_none_or(|m| bytes <= m)
    }

    /// Counts one file, if there is room for it.
    fn take(&mut self, bytes: u64) -> bool {
        let room = self.has_room(bytes);
        if room {
            self.used(1, bytes);
        }
        room
    }
}

/// The bytes of the encrypted file of `len` bytes (§4.7.3).
fn blob_size(len: u64) -> u64 {
    len + 16 * len.div_ceil(CHUNK_SIZE as u64).max(1)
}

/// What a message needs besides its text.
#[derive(Debug, Default)]
pub(super) struct Pictures {
    /// The body's `expressions`.
    pub expressions: Vec<Expression>,
    /// The attachments of the envelope that they name.
    pub attachment_ids: Vec<String>,
    /// The ids of the emoji whose picture is not sent along.
    pub dropped: Vec<String>,
}

/// The custom emoji `text` may have, as `(name, id)`, each `id` once. What stands in code is taken
/// along: it does no harm.
fn custom_emoji_in(text: &str) -> Vec<(&str, &str)> {
    let mut out: Vec<(&str, &str)> = Vec::new();
    for part in text.split("<:").skip(1) {
        if let Some((name, id)) = part.split_once('>').and_then(|(t, _)| t.split_once(':'))
            && ReactionEmoji::is_plain(name, id)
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
        let mut groups = self.emoji_groups(channel_id).await?;
        if groups.iter().any(|g| !g.own)
            && (self.allowance(channel_id, None).await).has_room(MIN_BLOB)
        {
            for group in &mut groups {
                group.sendable = true;
            }
        }
        Ok(groups)
    }

    /// [`ChatClient::usable_emoji`], without asking the host what may be sent.
    async fn emoji_groups(&self, channel_id: &str) -> ChatResult<Vec<EmojiGroup>> {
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
                    sendable: own.as_ref() == Some(&community.id),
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

    /// What may be attached to a message of the channel, or to `edited`. Nothing if the host
    /// does not say: one that is too old would not keep the pictures of reactions.
    async fn allowance(&self, channel_id: &str, edited: Option<&str>) -> Allowance {
        let path = api_path!("/channels/{}/attachment-limits", channel_id);
        let query: Vec<_> = edited
            .map(|m| ("message", m.to_owned()))
            .into_iter()
            .collect();
        let api = &self.on(channel_id).api;
        api.typed(Method::GET, &path, &query, None)
            .await
            .unwrap_or_else(|err| {
                tracing::warn!(%err, "cannot ask what may be attached");
                Allowance::default()
            })
    }

    /// The image to show for the custom emoji `id` in a message or reaction of a channel:
    /// `pictures` are what came with it ([`crate::chat::MessageBody::expressions`],
    /// [`crate::chat::Reaction::pictures`]), tried in turn. `None`: show `:name:`.
    ///
    /// An emoji of the channel's community comes from there, whatever was sent. Nothing is asked
    /// of any other server than the channel's. An app may keep the result by the picture's
    /// `digest`, or by the `id` if it was called without one.
    ///
    /// # Errors
    ///
    /// If no image can be fetched, or none is what an emoji may be. Show `:name:` then too.
    pub async fn emoji_image(
        &self,
        channel_id: &str,
        id: &str,
        pictures: &[Picture],
    ) -> ChatResult<Option<EmojiImage>> {
        if let Some(own) = self.community_of_channel(channel_id).await
            && self.known_emoji(&own).await?.iter().any(|e| e.id == id)
        {
            return self.community_emoji_image(&own, id).await.map(Some);
        }
        let mut kept = pictures.iter();
        if let Some(kept) = kept.find_map(|p| self.registry.emoji.picture(&p.digest)) {
            return Ok(Some(kept));
        }
        let mut failed = Ok(None);
        for picture in pictures {
            match self.fetch_picture(channel_id, picture).await {
                Ok(image) => return Ok(Some(image)),
                Err(err) => failed = Err(err),
            }
        }
        failed
    }

    /// Fetches and checks a picture from the channel's host.
    async fn fetch_picture(&self, channel_id: &str, picture: &Picture) -> ChatResult<EmojiImage> {
        let path = api_path!("/attachments/{}/content", picture.id);
        let blob = self
            .on(channel_id)
            .api
            .get_bytes_up_to(&path, MAX_PICTURE_BLOB)
            .await?;
        let (bytes, kind) = picture.open(&blob)?;
        let image = EmojiImage::new(bytes, kind);
        let store = &self.registry.emoji;
        store.keep(picture.digest.to_b64u(), &image);
        store.lock().opened.insert(file_key(picture));
        Ok(image)
    }

    /// The first of `pictures` whose file is there and is what it says.
    pub(super) async fn first_opening<'a>(
        &self,
        channel_id: &str,
        pictures: impl IntoIterator<Item = &'a Picture>,
    ) -> Option<Picture> {
        for picture in pictures {
            let opened = self
                .registry
                .emoji
                .lock()
                .opened
                .contains(&file_key(picture));
            if opened || self.fetch_picture(channel_id, picture).await.is_ok() {
                return Some(picture.clone());
            }
        }
        None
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

    /// Uploads `image` for one message of the channel.
    async fn upload_emoji_picture(
        &self,
        channel_id: &str,
        image: &EmojiImage,
        animated: bool,
    ) -> ChatResult<Picture> {
        let padded = pad_picture(&image.bytes)?;
        let (id, file) = self.upload_blob(channel_id, &padded).await?;
        Ok(Picture::new(id, &image.bytes, animated, file))
    }

    /// The pictures `text` needs in this channel, and the attachments made for them. `files`
    /// go into the same message. An edit uses the pictures that message `edited` has.
    ///
    /// What cannot be sent is left out: the text is worth more than the picture, and shows
    /// `:name:`. What the host would refuse is not tried, so the auto-moderation does not
    /// count it against the sender.
    pub(super) async fn pictures_for(
        &self,
        channel_id: &str,
        text: &str,
        files: &[AttachmentRef],
        edited: Option<&str>,
    ) -> ChatResult<Pictures> {
        let mut out = Pictures::default();
        let mut wanted = custom_emoji_in(text);
        if wanted.is_empty() {
            return Ok(out);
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
        let new = |id: &str| had.iter().all(|e| e.id != id);
        // Read once for the message: a server that does not answer is not asked again for each.
        let groups = if wanted.iter().any(|(_, id)| new(id)) {
            self.emoji_groups(channel_id).await.unwrap_or_default()
        } else {
            Vec::new()
        };
        let (mut allowance, mut stopped) = (None, false);
        for (name, id) in wanted {
            let full = out.expressions.len() == MAX_EXPRESSIONS;
            if let Some(e) = had.iter().find(|e| e.id == id) {
                if full {
                    out.dropped.push(id.to_owned());
                } else {
                    out.attachment_ids.push(e.picture.id.clone());
                    (out.expressions).push(Expression::emoji(id, name, e.picture.clone()));
                }
                continue;
            }
            // Not one of this account's: there is no picture of it to send.
            let Some((community, emoji)) = find(&groups, id) else {
                continue;
            };
            if full || stopped {
                out.dropped.push(id.to_owned());
                continue;
            }
            let image = match self.community_emoji_image(community, id).await {
                Ok(image) => image,
                Err(err) => {
                    tracing::warn!(%err, "sending an emoji without its picture");
                    out.dropped.push(id.to_owned());
                    continue;
                }
            };
            if allowance.is_none() {
                let mut told = self.allowance(channel_id, edited).await;
                for file in files {
                    told.used(1, blob_size(file.size));
                    if let Some(thumbnail) = &file.thumbnail {
                        told.used(1, blob_size(thumbnail.size));
                    }
                }
                allowance = Some(told);
            }
            let size = blob_size(pad_picture(&image.bytes)?.len() as u64);
            if !allowance.as_mut().is_some_and(|a| a.take(size)) {
                out.dropped.push(id.to_owned());
                continue;
            }
            match self
                .upload_emoji_picture(channel_id, &image, emoji.animated)
                .await
            {
                Ok(picture) => {
                    out.attachment_ids.push(picture.id.clone());
                    out.expressions.push(Expression::emoji(id, name, picture));
                }
                // The message goes without; no more uploads are tried for it.
                Err(err) => {
                    tracing::warn!(%err, "sending emoji without their pictures");
                    out.dropped.push(id.to_owned());
                    stopped = true;
                }
            }
        }
        Ok(out)
    }

    /// Uploads a picture for a reaction, if the host takes it now.
    pub(super) async fn picture_of_a_reaction(
        &self,
        channel_id: &str,
        image: &EmojiImage,
        animated: bool,
    ) -> Option<Picture> {
        let size = blob_size(pad_picture(&image.bytes).ok()?.len() as u64);
        if !self.allowance(channel_id, None).await.has_room(size) {
            return None;
        }
        self.upload_emoji_picture(channel_id, image, animated)
            .await
            .inspect_err(|err| tracing::warn!(%err, "reacting without the picture"))
            .ok()
    }

    /// The picture `digest` of the emoji `id`, uploaded anew, if this account has it.
    pub(super) async fn same_picture(
        &self,
        channel_id: &str,
        id: &str,
        digest: &B64,
    ) -> Option<Picture> {
        let groups = self.emoji_groups(channel_id).await.ok()?;
        let (community, emoji) = find(&groups, id)?;
        let image = self.community_emoji_image(community, id).await.ok()?;
        if Picture::digest_of(&image.bytes) != *digest {
            return None;
        }
        self.picture_of_a_reaction(channel_id, &image, emoji.animated)
            .await
    }

    /// The emoji to react with when the user chose `emoji`: with a picture if it is from outside,
    /// the one of the same reaction if somebody made it before and it opens. `raw` is the
    /// message. The second value is the emoji's id if its picture is not sent along.
    pub(super) async fn chosen_reaction(
        &self,
        channel_id: &str,
        raw: &Value,
        emoji: &str,
    ) -> ChatResult<(Emoji, Vec<String>)> {
        let Emoji::Custom(mut custom) = Emoji::parse(emoji) else {
            return Ok((Emoji::parse(emoji), Vec::new()));
        };
        let groups = self.emoji_groups(channel_id).await.unwrap_or_default();
        let found = find(&groups, &custom.id);
        if found.is_none() && groups.iter().any(|g| g.own && has(g, &custom.id)) {
            return Ok((Emoji::Custom(custom), Vec::new()));
        }
        let there = self.reactions_with(channel_id, raw, &custom.id).await?;
        let mut there = there.iter().flat_map(|r| &r.pictures);
        let mut dropped = Vec::new();
        if let Some((community, known)) = found {
            match self.community_emoji_image(community, &custom.id).await {
                Ok(image) => {
                    let digest = Picture::digest_of(&image.bytes);
                    let same = there.filter(|p| p.digest == digest);
                    custom.picture = match self.first_opening(channel_id, same).await {
                        Some(same) => Some(same),
                        None => {
                            self.picture_of_a_reaction(channel_id, &image, known.animated)
                                .await
                        }
                    };
                }
                Err(err) => tracing::warn!(%err, "reacting without the picture"),
            }
            if custom.picture.is_none() {
                dropped.push(custom.id.clone());
            }
        } else {
            custom.picture = self.first_opening(channel_id, &mut there).await;
        }
        Ok((Emoji::Custom(custom), dropped))
    }

    /// The reactions of a message with the custom emoji `id`.
    pub(super) async fn reactions_with(
        &self,
        channel_id: &str,
        raw: &Value,
        id: &str,
    ) -> ChatResult<Vec<super::message::Reaction>> {
        let mut reactions = self.on(channel_id).message_from(raw).await?.reactions;
        reactions.retain(|r| {
            matches!(r.emoji.as_deref().map(Emoji::parse), Some(Emoji::Custom(c)) if c.id == id)
        });
        Ok(reactions)
    }
}

fn has(group: &EmojiGroup, id: &str) -> bool {
    group.emoji.iter().any(|e| e.id == id)
}

/// The emoji `id` if it is from outside the channel's community: with its community.
fn find<'a>(groups: &'a [EmojiGroup], id: &str) -> Option<(&'a str, &'a CustomEmoji)> {
    let group = groups.iter().find(|g| has(g, id)).filter(|g| !g.own)?;
    let emoji = group.emoji.iter().find(|e| e.id == id)?;
    Some((&group.community_id, emoji))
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
    fn only_what_the_host_takes_is_uploaded() {
        let mut none = Allowance::default();
        assert!(!none.take(1));
        let mut any: Allowance =
            serde_json::from_value(serde_json::json!({ "allowed": true, "max_count": null }))
                .unwrap();
        assert!(any.take(1 << 30));
        let mut two = Allowance {
            allowed: true,
            max_count: Some(2),
            max_bytes: Some(100),
        };
        assert!(!two.take(101));
        assert!(two.take(60));
        assert!(!two.take(60));
        assert!(two.take(40));
        assert!(!two.take(0));
        assert_eq!(
            (blob_size(0), blob_size(65536), blob_size(65537)),
            (16, 65552, 65569)
        );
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
            store.keep(format!("{i}"), &image);
            let known = store.lock();
            assert!(known.kept <= MAX_KEPT);
            assert_eq!(known.kept, known.images.len() * MAX_PICTURE);
            assert_eq!(known.order.len(), known.images.len());
        }
        // Full, it lost only the oldest.
        let known = store.lock();
        assert_eq!(known.images.len(), MAX_KEPT / MAX_PICTURE);
        assert!(known.images.contains_key("99") && known.images.contains_key("68"));
        assert!(!known.images.contains_key("67"));
    }
}
