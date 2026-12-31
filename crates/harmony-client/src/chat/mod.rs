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
mod approval;
mod auth;
mod automod;
mod backup;
mod bring;
mod client;
mod dm;
mod dm_request;
mod emoji;
mod error;
mod events;
mod expressions;
mod hosts;
mod http;
mod inner;
mod integrations;
mod life;
mod members;
mod message;
mod model;
mod moderation;
mod peek;
mod profiles;
mod push;
mod renew;
mod revoke;
mod scope;
mod senders;
mod sends;
mod signed_profiles;
mod spaces;
mod status;
mod storage;
mod threads;
mod voice;

pub use account::REPORT_REASONS;
pub use auth::{StaticTokenSource, TokenSource};
pub use automod::{
    CompiledRules, ContentRule, ContentRules, MAX_PATTERN_CHARS, MAX_PATTERNS, MAX_RULES,
    RuleAction, RuleKind,
};
pub use bring::Brought;
pub use client::{
    ChatClient, ChatClientConfig, ChatEvents, MessagePage, MessageQuery, SessionEvent,
};
pub use dm::{InboxItem, NewGroup, canonical_dms};
pub use dm_request::{DmRequest, DmSettings, RequestMessage, RequestText, set_request_key_wait};
pub use emoji::{EmojiGroup, EmojiImage};
pub use error::{ChatError, ChatErrorCode, ChatResult, api_error_text};
pub use events::{Event, HostEvent, SignIn, translate_plain};
pub use expressions::{CustomEmoji, Pin, PinRef, Sticker};
pub use http::BASE_PATH;
pub use inner::{ClientStorage, set_retry_pause, set_vault_upload_interval};
pub use integrations::{
    BotCommand, BotCommands, CommandOption, CommandUse, CreatedWebhook, OptionKind, Webhook,
    WebhookPost, WebhookSource, post_webhook,
};
pub use message::{
    HostVerification, Mentions, Message, MessageBody, MessageContent, MessageDraft, Pending,
    Reaction,
};
pub use model::EvidenceView;
pub use model::{
    Ban, Channel, Community, CommunityView, CreationPolicy, FederationPolicy, Invite,
    InvitePreview, JoinedCommunity, Limits, Member, NewChannel, NewInvite, NewRole, OldBackup,
    Overwrite, Paged, Presence, Profile, ReadPosition, ReadReceiptPrefs, ReadState, Ready, Report,
    Role, ServerInfo, ServerReport, Space, VaultStatus,
};
pub use moderation::{
    AttachmentRule, AuditEntry, AuditQuery, HostRules, MAX_SLOWMODE_SECONDS, MemberTimeout,
    MentionLimit, NewMemberRule, RateRule,
};
pub use peek::{NoPreview, Peek, PeekLine, PeekNews};
pub use profiles::{PersonaRejected, PersonaSigner};
pub use push::{
    NotificationLevel, NotificationSetting, NotificationSettingChange, NotificationSettings,
    NotificationUpdate, PushPayload, PushSubscription, SubscriptionKeys, WebPushError,
    decrypt_push, generate_push_keys,
};
pub use renew::{RenewEvent, Renewals, RenewingTokenSource};
pub use revoke::{
    KeyRemoval, LostBackup, LostReport, OthersSignedOut, SignedOutBy, SignedOutTrace,
    signed_out_by, signed_out_trace,
};
pub use senders::{set_max_marks, set_sender_wait};
pub use sends::WaitingSend;
pub use signed_profiles::{
    OwnProfile, ProfileEdit, ProfileField, ProfileProblem, ProfileState, ShownProfile,
    UploadedPicture,
};
pub use spaces::UnavailableHost;
pub use status::{Activity, ActivityKind, CustomStatus, StatusEmoji, StatusUpdate, UserStatus};
#[cfg(not(target_arch = "wasm32"))]
pub use storage::{FileStore, FileStoreStop, no_locks};
pub use storage::{Persist, Saved};
pub use threads::{Thread, ThreadPatch, ThreadReadPosition, ThreadReadState};
pub use voice::{
    Call, CallPage, IceServer, IceServers, JoinInfo, JoinOptions, KeyUpdate, LayerChoice,
    LocalOffer, LocalTrack, MediaFactory, MediaMaker, MediaMember, MediaState, ModerationPatch,
    PeerMedia, Speaking, TrackInfo, VoiceCallState, VoiceEvent, VoiceState, rewrite_msid,
};

/// The gateway service name of harmony-voice (spec §8.1).
pub const VOICE_SERVICE: &str = "harmony-voice";

/// The versions of harmony-voice this client speaks (core §13.4 syntax).
pub const VOICE_SUPPORTED_VERSIONS: &str = "0.1";

/// The gateway service name of the extension (spec §6.1).
pub const SERVICE: &str = "harmony-chat";

/// The versions of the extension this client speaks (core §13.4 syntax). Below major 1 the
/// minor version is breaking too, so this is `0.1`.
pub const SUPPORTED_VERSIONS: &str = "0.1";

/// Checks that the server at `server_url` offers a `harmony-chat` this client speaks, and
/// returns the version to use.
///
/// # Errors
///
/// [`ChatError::Extension`] if it does not, [`ChatError::Transport`] or
/// [`ChatError::Protocol`] if its capabilities cannot be read.
pub async fn check_server(
    http: &reqwest::Client,
    server_url: &str,
) -> ChatResult<harmony_core::extension::Version> {
    let found = crate::extensions::fetch(http, server_url)
        .await
        .map_err(|e| match e {
            crate::login::LoginError::Protocol(m) => ChatError::protocol(m),
            crate::login::LoginError::Address(a) => ChatError::Address(a),
            other => ChatError::Transport(other.to_string()),
        })?;
    let wanted = SUPPORTED_VERSIONS.parse()?;
    Ok(found.negotiate(SERVICE, &wanted)?)
}

pub(crate) fn now_ms() -> u64 {
    crate::rt::unix_ms()
}

/// The HTTP client of the chat client: natively with the roots of `HARMONY_EXTRA_CA_FILE`
/// (`tls`), in the browser its `fetch`.
#[cfg_attr(target_arch = "wasm32", allow(clippy::unnecessary_wraps))]
pub(crate) fn http_client() -> Result<reqwest::Client, String> {
    #[cfg(not(target_arch = "wasm32"))]
    return crate::tls::http_client();
    #[cfg(target_arch = "wasm32")]
    Ok(reqwest::Client::new())
}

/// Connects a gateway on the platform's WebSocket: the native transport, or the browser's.
pub(crate) fn connect_gateway(
    config: crate::gateway::GatewayClientConfig,
) -> (crate::gateway::GatewayClient, crate::gateway::GatewayEvents) {
    #[cfg(not(target_arch = "wasm32"))]
    return crate::gateway::GatewayClient::connect_native(config);
    #[cfg(target_arch = "wasm32")]
    crate::gateway::GatewayClient::connect(crate::gateway::WebSocketConnector, config)
}
