// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Threads, forum posts and announcement channels (chat spec §2.18, §5.17). A thread is a field
//! of the messages of its channel: its messages are ordinary encrypted messages of the channel's
//! MLS group, sent and listed with the thread's id. The host sees a thread's name and state.
//!
//! Every function takes the channel id besides the thread id: it finds the host that serves
//! the thread, which matters for members whose home is another server.

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::client::{ChatClient, MessagePage, MessageQuery};
use super::error::{ChatError, ChatResult};
use super::inner::ClientStorage;
use super::message::{Message, MessageDraft};
use super::model::Paged;

/// A thread, or a forum post (§2.18.1).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Thread {
    /// ID.
    pub id: String,
    /// The parent channel: `text`, `announcement` or `forum`.
    pub channel_id: String,
    /// The community.
    #[serde(default)]
    pub community_id: Option<String>,
    /// The name; the title of a forum post. Plaintext to the host.
    pub name: String,
    /// Who started it.
    pub owner: String,
    /// The channel message it started from.
    #[serde(default)]
    pub origin_message_id: Option<String>,
    /// Forum posts: the first message.
    #[serde(default)]
    pub first_message_id: Option<String>,
    /// Archived by a member or by inactivity.
    #[serde(default)]
    pub archived: bool,
    /// Only moderators can send to a locked thread.
    #[serde(default)]
    pub locked: bool,
    /// Inactivity before it counts as archived: 60, 1440, 4320 or 10080.
    #[serde(default)]
    pub auto_archive_minutes: u32,
    /// Creation, or the last message (ms).
    #[serde(default)]
    pub last_activity_at: u64,
    /// The newest message.
    #[serde(default)]
    pub last_message_id: Option<String>,
    /// Messages in the thread.
    #[serde(default)]
    pub message_count: u64,
    /// Creation (ms).
    #[serde(default)]
    pub created_at: u64,
    /// The caller's read position; only in HTTP answers (§2.18.7).
    #[serde(default)]
    pub last_read_id: Option<String>,
    /// Mentions of the caller after `last_read_id`; only in HTTP answers.
    #[serde(default)]
    pub mention_count: u64,
}

/// The caller's read position in a thread (§2.18.7).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ThreadReadState {
    /// The thread.
    pub thread_id: String,
    /// Its channel.
    pub channel_id: String,
    /// The newest message read.
    #[serde(default)]
    pub last_read_id: Option<String>,
    /// Mentions after it.
    #[serde(default)]
    pub mention_count: u64,
}

/// Where another member stopped reading a thread (§2.18.7, §2.10.1).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ThreadReadPosition {
    /// Who.
    pub fid: String,
    /// Last message they read.
    pub last_read_id: String,
}

/// What to change of a thread (§5.17.1). `locked` needs `MANAGE_THREADS`.
#[derive(Debug, Clone, Default)]
pub struct ThreadPatch {
    /// A new name.
    pub name: Option<String>,
    /// Archive or unarchive.
    pub archived: Option<bool>,
    /// Lock or unlock.
    pub locked: Option<bool>,
    /// A new inactivity window.
    pub auto_archive_minutes: Option<u32>,
}

/// Where a message goes.
pub(super) enum SendTarget<'a> {
    /// The channel's own timeline.
    Channel,
    /// A thread of the channel.
    Thread(&'a str),
    /// A new forum post with this title.
    Post {
        name: &'a str,
        auto_archive_minutes: Option<u32>,
    },
}

impl<S: ClientStorage> ChatClient<S> {
    /// The threads of a channel, newest activity first. `archived` filters by the effective
    /// state.
    ///
    /// # Errors
    ///
    /// If the channel is not visible or has no threads (a DM).
    pub async fn list_threads(
        &self,
        channel_id: &str,
        archived: Option<bool>,
    ) -> ChatResult<Vec<Thread>> {
        self.list_threads_before(channel_id, archived, None).await
    }

    /// One page (50) of [`list_threads`](Self::list_threads), older than `before`, a
    /// `last_activity_at` in milliseconds.
    ///
    /// # Errors
    ///
    /// As [`list_threads`](Self::list_threads).
    pub async fn list_threads_before(
        &self,
        channel_id: &str,
        archived: Option<bool>,
        before: Option<i64>,
    ) -> ChatResult<Vec<Thread>> {
        let mut query: Vec<(&str, String)> = archived
            .map(|a| ("archived", a.to_string()))
            .into_iter()
            .collect();
        if let Some(b) = before {
            query.push(("before", b.to_string()));
        }
        let v = self
            .on_id(channel_id)
            .api
            .call(
                Method::GET,
                &api_path!("/channels/{}/threads", channel_id),
                &query,
                None,
            )
            .await?;
        serde_json::from_value(v["items"].clone())
            .map_err(|e| ChatError::protocol(format!("threads: {e}")))
    }

    /// One thread, with the caller's read state.
    ///
    /// # Errors
    ///
    /// If it does not exist or is not visible.
    pub async fn get_thread(&self, channel_id: &str, thread_id: &str) -> ChatResult<Thread> {
        self.on_id(channel_id)
            .api
            .typed(Method::GET, &api_path!("/threads/{}", thread_id), &[], None)
            .await
    }

    /// Starts a thread from a message of the channel. Needs `CREATE_THREADS`.
    ///
    /// # Errors
    ///
    /// Without the permission, if the message already has a thread or is in one, or if
    /// `name` is not 1 to 100 characters.
    pub async fn start_thread(
        &self,
        channel_id: &str,
        message_id: &str,
        name: &str,
        auto_archive_minutes: Option<u32>,
    ) -> ChatResult<Thread> {
        let v = self
            .on_id(channel_id)
            .api
            .call(
                Method::POST,
                &api_path!("/channels/{}/threads", channel_id),
                &[],
                Some(&json!({
                    "name": name, "message_id": message_id,
                    "auto_archive_minutes": auto_archive_minutes,
                })),
            )
            .await?;
        serde_json::from_value(v["thread"].clone())
            .map_err(|e| ChatError::protocol(format!("thread: {e}")))
    }

    /// Posts into a forum channel: a new thread titled `name` whose first message is `draft`.
    /// Needs `CREATE_THREADS`. Returns the thread and its first message.
    ///
    /// # Errors
    ///
    /// Without the permission, or if the channel is not a forum.
    pub async fn create_forum_post(
        &self,
        channel_id: &str,
        name: &str,
        draft: &MessageDraft,
        auto_archive_minutes: Option<u32>,
    ) -> ChatResult<(Thread, Message)> {
        let (message, thread) = self
            .send_message_in(
                channel_id,
                &SendTarget::Post {
                    name,
                    auto_archive_minutes,
                },
                draft,
            )
            .await?;
        let thread = serde_json::from_value(thread)
            .map_err(|e| ChatError::protocol(format!("thread: {e}")))?;
        Ok((thread, message))
    }

    /// Sends a message into a thread. Needs `SEND_MESSAGES_IN_THREADS`; sending to an archived
    /// thread unarchives it.
    ///
    /// # Errors
    ///
    /// Without the permission, or if the thread is locked and the caller cannot manage threads.
    pub async fn send_thread_message(
        &self,
        channel_id: &str,
        thread_id: &str,
        draft: &MessageDraft,
    ) -> ChatResult<Message> {
        self.send_message_in(channel_id, &SendTarget::Thread(thread_id), draft)
            .await
            .map(|(m, _)| m)
    }

    /// The messages of a thread, decrypted where possible. `query.thread_id` is set for you.
    ///
    /// # Errors
    ///
    /// If the thread is not in the channel.
    pub async fn list_thread_messages(
        &self,
        channel_id: &str,
        thread_id: &str,
        query: &MessageQuery,
    ) -> ChatResult<MessagePage> {
        let mut query = query.clone();
        query.thread_id = Some(thread_id.to_owned());
        self.list_messages(channel_id, &query).await
    }

    /// Renames, archives, locks or retimes a thread. The owner may rename and archive; locking
    /// and anything on a locked thread needs `MANAGE_THREADS`.
    ///
    /// # Errors
    ///
    /// Without the permission.
    pub async fn update_thread(
        &self,
        channel_id: &str,
        thread_id: &str,
        patch: &ThreadPatch,
    ) -> ChatResult<Thread> {
        let mut body = serde_json::Map::new();
        if let Some(v) = &patch.name {
            body.insert("name".into(), json!(v));
        }
        if let Some(v) = patch.archived {
            body.insert("archived".into(), json!(v));
        }
        if let Some(v) = patch.locked {
            body.insert("locked".into(), json!(v));
        }
        if let Some(v) = patch.auto_archive_minutes {
            body.insert("auto_archive_minutes".into(), json!(v));
        }
        self.on_id(channel_id)
            .api
            .typed(
                Method::PATCH,
                &api_path!("/threads/{}", thread_id),
                &[],
                Some(&Value::Object(body)),
            )
            .await
    }

    /// Deletes a thread with its messages. The owner may, or `MANAGE_THREADS`.
    ///
    /// # Errors
    ///
    /// Without the permission.
    pub async fn delete_thread(&self, channel_id: &str, thread_id: &str) -> ChatResult<()> {
        self.on_id(channel_id)
            .api
            .call(
                Method::DELETE,
                &api_path!("/threads/{}", thread_id),
                &[],
                None,
            )
            .await?;
        Ok(())
    }

    /// Marks a thread read up to `message_id` (the position only moves forward).
    ///
    /// # Errors
    ///
    /// If the thread is not visible.
    pub async fn mark_thread_read(
        &self,
        channel_id: &str,
        thread_id: &str,
        message_id: &str,
    ) -> ChatResult<ThreadReadState> {
        self.on_id(channel_id)
            .api
            .typed(
                Method::PUT,
                &api_path!("/threads/{}/read", thread_id),
                &[],
                Some(&json!({ "message_id": message_id })),
            )
            .await
    }

    /// The shared read positions of other members in a thread, newest first (§2.18.7). The host
    /// leaves out members who turned receipts off. Includes this actor's own, if shared.
    ///
    /// # Errors
    ///
    /// If the thread is not visible.
    pub async fn thread_read_positions(
        &self,
        channel_id: &str,
        thread_id: &str,
    ) -> ChatResult<Vec<ThreadReadPosition>> {
        let page: Paged<ThreadReadPosition> = self
            .on_id(channel_id)
            .api
            .typed(
                Method::GET,
                &api_path!("/threads/{}/read-positions", thread_id),
                &[],
                None,
            )
            .await?;
        Ok(page.items)
    }
}
