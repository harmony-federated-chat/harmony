// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The chat client SDK: one API for the desktop app and the web client to talk to a Harmony
//! server's harmony-chat extension (docs/spec/harmony-chat.md).
//!
//! [`ChatClient::start`] gets a [`TokenSource`], a key storage and a certificate resolver, and
//! connects the gateway. Encryption is invisible: leases, welcomes, commits, history shares
//! and device sync are handled as their events arrive, and the application only sees plain
//! chat operations and decrypted [`Message`]s. Everything that happens arrives on
//! [`ChatEvents`] as an [`Event`].

#![allow(
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::similar_names
)]

mod account;
mod auth;
mod client;
mod dm;
mod error;
mod events;
mod hosts;
mod http;
mod inner;
mod message;
mod model;
mod renew;
mod storage;

pub use account::REPORT_REASONS;
pub use auth::{StaticTokenSource, TokenSource};
pub use client::{ChatClient, ChatClientConfig, ChatEvents, MessagePage, MessageQuery};
pub use dm::{InboxItem, canonical_dms};
pub use error::{ChatError, ChatErrorCode, ChatResult};
pub use events::{Event, translate_plain};
pub use http::BASE_PATH;
pub use inner::ClientStorage;
pub use message::{
    Mentions, Message, MessageBody, MessageContent, MessageDraft, Pending, Reaction,
};
pub use model::{
    Ban, Channel, Community, CommunityView, CreationPolicy, Invite, InvitePreview, JoinedCommunity,
    Member, NewChannel, NewInvite, NewRole, Overwrite, Paged, Presence, Profile, ReadState, Ready,
    Report, Role, ServerInfo, Space, VaultStatus,
};
pub use renew::{RenewEvent, RenewingTokenSource};
#[cfg(not(target_arch = "wasm32"))]
pub use storage::FileStore;
pub use storage::Persist;

/// The gateway service name of the extension (spec §6.1).
pub const SERVICE: &str = "harmony-chat";

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
