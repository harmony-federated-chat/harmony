// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The harmony-chat extension (docs/spec/harmony-chat.md): the host and provider side of a
//! Discord-style, end-to-end encrypted chat. Mounted at `/.p2/harmony-chat/v0/`.
//!
//! The server never sees message content, keys or attachments in the clear. It stores
//! envelopes and opaque MLS objects, enforces permissions, orders MLS commits and relays events.
//!
//! Seams to the rest of the server:
//! - [`ChatAuth\] (any gateway `SessionAuthenticator`) says which device a token belongs to.
//! - [`ChatEvents\] delivers gateway events; the default publishes through the gateway hub.
//! - [`ChatCerts\] says which key a device's certificate carries (core §9.5).
//! - [`ChatHandle\] is for the gateway glue: subscribe, commands, presence and sweeping.

#![allow(
    clippy::option_option,
    clippy::too_many_lines,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::doc_markdown,
    clippy::type_complexity
)]

pub(crate) mod access;
mod approvals;
mod attachments;
pub(crate) mod audit;
pub(crate) mod auth;
mod certs;
mod channels;
mod closed;
mod communities;
pub mod creation;
mod degraded;
mod dm_requests;
mod dms;
pub mod envelope;
mod error;
mod events;
mod expressions;
mod handle;
pub(crate) mod ids;
mod integrations;
mod invites;
mod keys;
pub(crate) mod members;
mod messages;
pub mod migration;
mod mls;
mod mls_check;
pub(crate) use mls::COMMIT_BODY_LIMIT;
pub(crate) use profile::use_image;
pub(crate) mod model;
pub(crate) mod moderation;
pub mod perms;
mod pins;
mod presence;
mod profile;
mod push;
mod readstate;
mod receipts;
mod reports;
mod roles;
pub(crate) mod scope;
mod sensitive;
mod server_reports;
mod state;
mod status;
pub mod testing;
mod threads;
pub(crate) mod util;
mod vault;

use axum::Router;

pub use auth::{Caller, ChatAuth};
pub use certs::{CertLookup, ChatCerts, StaticCerts, UnverifiableCerts};
pub use creation::{NoAdmins, ServerAdmins};
pub use error::{ChatCode, ChatError};
pub use events::{
    ChatEvent, ChatEvents, GatewayChatEvents, NoEvents, RecordingEvents, SERVICE, Target,
};
pub use handle::ChatHandle;
pub use ids::{b64u, now_ms, ulid};
pub use mls_check::MlsPolicy;
pub use scope::scope_id;
pub use sensitive::{ChatSensitive, CoreSensitive, HeaderSensitive};
pub(crate) use state::ViewHooks;
pub use state::{ChatServices, ChatState, RateLimiter};

use crate::{
    AppState,
    capabilities::{Endpoint, Extension},
};

/// Base path of the extension (spec §1.2).
pub const BASE_PATH: &str = "/.p2/harmony-chat/v0";
/// The extension's version (spec §1.2).
pub const VERSION: &str = "0.1.0";

/// Every route: method and path relative to [`BASE_PATH`]. Listed in the capabilities response.
pub const ROUTES: &[(&str, &str)] = &[
    ("GET", "/server"),
    ("GET", "/migration/spaces"),
    ("POST", "/migration/memberships"),
    ("GET", "/actors/{fid}/profile"),
    ("PATCH", "/me/profile"),
    ("PUT", "/me/profile"),
    ("GET", "/me/spaces"),
    ("PUT", "/me/spaces/{key}"),
    ("DELETE", "/me/spaces/{key}"),
    ("POST", "/communities"),
    ("GET", "/communities"),
    ("GET", "/communities/{id}"),
    ("PATCH", "/communities/{id}"),
    ("DELETE", "/communities/{id}"),
    ("POST", "/communities/{id}/owner"),
    ("GET", "/communities/{id}/members"),
    ("GET", "/communities/{id}/members/{fid}"),
    ("PATCH", "/communities/{id}/members/{fid}"),
    ("DELETE", "/communities/{id}/members/{fid}"),
    ("DELETE", "/communities/{id}/members/@me"),
    ("GET", "/communities/{id}/bans"),
    ("PUT", "/communities/{id}/bans/{fid}"),
    ("DELETE", "/communities/{id}/bans/{fid}"),
    ("POST", "/communities/{id}/channels"),
    ("PATCH", "/channels/{cid}"),
    ("DELETE", "/channels/{cid}"),
    ("PUT", "/communities/{id}/channels/positions"),
    ("GET", "/communities/{id}/roles"),
    ("POST", "/communities/{id}/roles"),
    ("PATCH", "/roles/{rid}"),
    ("DELETE", "/roles/{rid}"),
    ("PUT", "/communities/{id}/roles/positions"),
    ("POST", "/dms"),
    ("GET", "/dms"),
    ("PATCH", "/dms/{cid}"),
    ("PUT", "/dms/{cid}/recipients/{fid}"),
    ("DELETE", "/dms/{cid}/recipients/{fid}"),
    ("POST", "/dms/{cid}/accept"),
    ("PUT", "/me/request-key"),
    ("GET", "/actors/{fid}/request-key"),
    ("GET", "/me/dm-settings"),
    ("PUT", "/me/dm-settings"),
    ("PUT", "/me/dm-settings/communities/{id}"),
    ("PATCH", "/inbox/{id}"),
    ("POST", "/inbox/{id}/accept"),
    ("POST", "/inbox/{id}/report"),
    ("GET", "/me/blocks"),
    ("PUT", "/me/blocks/{fid}"),
    ("DELETE", "/me/blocks/{fid}"),
    ("POST", "/communities/{id}/invites"),
    ("GET", "/communities/{id}/invites"),
    ("GET", "/invites/{code}"),
    ("POST", "/invites/{code}/accept"),
    ("DELETE", "/invites/{code}"),
    ("GET", "/me/read-states"),
    ("PUT", "/channels/{cid}/read"),
    ("POST", "/channels/{cid}/typing"),
    ("GET", "/channels/{cid}/read-positions"),
    ("GET", "/me/read-receipts"),
    ("PUT", "/me/read-receipts"),
    ("PUT", "/dms/{cid}/read-receipts"),
    ("GET", "/me/status"),
    ("PUT", "/me/status"),
    ("GET", "/push/vapid-key"),
    ("PUT", "/me/push-subscription"),
    ("GET", "/me/push-subscriptions"),
    ("DELETE", "/me/push-subscriptions/{id}"),
    ("GET", "/me/notification-settings"),
    ("PUT", "/communities/{id}/notification-settings"),
    ("PUT", "/channels/{cid}/notification-settings"),
    ("GET", "/channels/{cid}/messages"),
    ("POST", "/channels/{cid}/messages"),
    ("GET", "/channels/{cid}/messages/{mid}"),
    ("DELETE", "/channels/{cid}/messages/{mid}"),
    ("GET", "/channels/{cid}/messages/{mid}/edits"),
    ("POST", "/channels/{cid}/messages/{mid}/edits"),
    ("GET", "/channels/{cid}/messages/{mid}/reactions/{tag}"),
    ("PUT", "/channels/{cid}/messages/{mid}/reactions"),
    (
        "DELETE",
        "/channels/{cid}/messages/{mid}/reactions/{tag}/@me",
    ),
    (
        "DELETE",
        "/channels/{cid}/messages/{mid}/reactions/{tag}/{fid}",
    ),
    ("GET", "/channels/{cid}/key-epochs"),
    ("POST", "/reports"),
    ("POST", "/server-reports"),
    ("GET", "/communities/{id}/reports"),
    ("PATCH", "/reports/{rid}"),
    ("GET", "/communities/{id}/audit-log"),
    ("PUT", "/communities/{id}/members/{fid}/timeout"),
    ("DELETE", "/communities/{id}/members/{fid}/timeout"),
    ("GET", "/communities/{id}/timeouts"),
    ("GET", "/communities/{id}/automod"),
    ("PUT", "/communities/{id}/automod"),
    ("GET", "/channels/{cid}/automod-rules"),
    ("PUT", "/channels/{cid}/automod-rules"),
    ("DELETE", "/channels/{cid}/automod-rules"),
    ("POST", "/mls/key-packages"),
    ("GET", "/mls/key-packages/count"),
    ("POST", "/mls/key-packages/claim"),
    ("GET", "/mls/devices/{fid}"),
    ("GET", "/approvals/{fid}"),
    ("POST", "/me/approvals"),
    ("POST", "/me/approvals/request"),
    ("POST", "/me/approvals/verify"),
    ("PATCH", "/me/devices/{session_id}"),
    ("POST", "/me/devices/{session_id}/retire"),
    ("GET", "/mls/groups"),
    ("POST", "/mls/groups"),
    ("GET", "/mls/groups/{gid}"),
    ("GET", "/mls/groups/{gid}/group-info"),
    ("POST", "/mls/groups/{gid}/commits"),
    ("GET", "/mls/groups/{gid}/commits"),
    ("POST", "/mls/groups/{gid}/stale-leaves"),
    ("GET", "/mls/welcomes"),
    ("DELETE", "/mls/welcomes/{id}"),
    ("POST", "/mls/groups/{gid}/messages"),
    ("GET", "/mls/messages"),
    ("DELETE", "/mls/messages/{id}"),
    ("POST", "/history/requests"),
    ("GET", "/history/requests/{id}"),
    ("POST", "/channels/{cid}/attachments"),
    ("PUT", "/attachments/{id}/content"),
    ("GET", "/attachments/{id}/content"),
    ("POST", "/images"),
    ("GET", "/images/{id}"),
    ("POST", "/inbox/{fid}"),
    ("GET", "/inbox"),
    ("DELETE", "/inbox/{id}"),
    ("GET", "/vault"),
    ("POST", "/vault"),
    ("PUT", "/vault/wrappers/{id}"),
    ("DELETE", "/vault/wrappers/{id}"),
    ("POST", "/vault/records"),
    ("GET", "/vault/records"),
    ("DELETE", "/vault"),
    ("GET", "/communities/{id}/emoji"),
    ("POST", "/communities/{id}/emoji"),
    ("PATCH", "/communities/{id}/emoji/{eid}"),
    ("DELETE", "/communities/{id}/emoji/{eid}"),
    ("GET", "/communities/{id}/stickers"),
    ("POST", "/communities/{id}/stickers"),
    ("PATCH", "/communities/{id}/stickers/{sid}"),
    ("DELETE", "/communities/{id}/stickers/{sid}"),
    ("GET", "/channels/{cid}/pins"),
    ("PUT", "/channels/{cid}/pins/{mid}"),
    ("DELETE", "/channels/{cid}/pins/{mid}"),
    ("GET", "/communities/{id}/webhooks"),
    ("POST", "/communities/{id}/webhooks"),
    ("PATCH", "/communities/{id}/webhooks/{wid}"),
    ("DELETE", "/communities/{id}/webhooks/{wid}"),
    ("POST", "/webhooks/{wid}/{token}"),
    ("GET", "/communities/{id}/commands"),
    ("PUT", "/communities/{id}/commands"),
];

fn routes() -> Router<ChatState> {
    Router::new()
        .route("/server", axum::routing::get(creation::server_info))
        .merge(communities::routes())
        .merge(roles::routes())
        .merge(channels::routes())
        .merge(members::routes())
        .merge(invites::routes())
        .merge(dms::routes())
        .merge(dm_requests::routes())
        .merge(profile::routes())
        .merge(messages::routes())
        .merge(attachments::routes())
        .merge(readstate::routes())
        .merge(receipts::routes())
        .merge(status::routes())
        .merge(push::routes())
        .merge(migration::routes())
        .merge(keys::routes())
        .merge(approvals::routes())
        .merge(mls::routes())
        .merge(vault::routes())
        .merge(reports::routes())
        .merge(server_reports::routes())
        .merge(audit::routes())
        .merge(moderation::routes())
        .merge(expressions::routes())
        .merge(pins::routes())
        .merge(threads::routes())
        .merge(integrations::routes())
}

/// The extension and the handle the gateway glue needs.
#[must_use]
pub fn extension_with_handle(state: &AppState, services: ChatServices) -> (Extension, ChatHandle) {
    let chat = ChatState::new(state, services);
    let mut extension = Extension::versioned(
        SERVICE,
        VERSION,
        BASE_PATH,
        routes().with_state(chat.clone()),
    );
    for (method, path) in ROUTES {
        let method = axum::http::Method::from_bytes(method.as_bytes()).expect("a valid method");
        extension = extension.endpoint(Endpoint::new(&method, format!("{BASE_PATH}{path}")));
    }
    (extension, ChatHandle::new(chat))
}

/// The extension, mounted with [`ChatServices::new`] defaults unless `services` says otherwise.
#[must_use]
pub fn extension(state: &AppState, services: ChatServices) -> Extension {
    extension_with_handle(state, services).0
}
