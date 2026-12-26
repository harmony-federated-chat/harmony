// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Route layout.
//!
//! - `/healthz`, `/readyz`: operations.
//! - `/.well-known/`: discovery (§5.2), see [`discovery`].
//! - `/.p2/core/v1/`: core routes, see [`core`].
//! - `/download`: the desktop app, see [`download`].
//! - `/invite/<code>`: the web client, with tags for link previews, see [`link_preview`].
//! - `/.p2/<extension>/...`: extensions, mounted from [`builtin_extensions`].
//! - everything else: the static web client, see [`web`].
//!
//! `/.p2/`, `/.well-known/` and `/download/` never fall back to the web client.

mod auth;
mod bot_token;
mod core;
mod device;
mod discovery;
mod download;
mod federation;
mod health;
mod idcert;
mod invite_page;
pub(crate) use invite_page::client_key_private;
mod keymaterial;
mod link_preview;
mod migration;
mod personas;
mod rawr;
mod services;
mod web;

use std::sync::Arc;

use axum::{Extension as AxumExtension, Router, routing::get};

use crate::{
    AppState,
    capabilities::{CORE_BASE_PATH, Capabilities, Extension},
    extensions::ExtensionRegistry,
    gateway, http,
};

/// How often the chat extension's housekeeping runs.
const CHAT_SWEEP_PERIOD: std::time::Duration = std::time::Duration::from_secs(10);

/// The extensions this server ships. Later milestones add theirs here.
#[must_use]
pub fn builtin_extensions() -> Vec<Extension> {
    Vec::new()
}

/// Builds the HTTP router with the built-in extensions.
pub fn router(state: AppState) -> Router {
    let mut extensions = builtin_extensions();
    // HSATs and FSATs authenticate chat requests; they never match a BSAT. Signed writes are
    // checked against the ID-Certs of local actors (database) and foreign actors (cache).
    let certs = std::sync::Arc::new(crate::federation::FederatedCerts::new(
        state.pool.clone(),
        state.config.domain.clone(),
        state.identity.clone(),
        std::sync::Arc::clone(&state.federation.resolver),
    ));
    let (chat, handle) = crate::chat::extension_with_handle(
        &state,
        crate::chat::ChatServices::new(&state)
            .with_auth(state.tokens.clone())
            .with_certs(certs),
    );
    handle.install(&state.gateway);
    state
        .migration
        .register(crate::chat::migration::ChatMigration::new(
            handle.clone(),
            state.pool.clone(),
        ));
    // Expired leases, unattached uploads and stale requests are swept every few seconds. Some
    // tests build the router outside a runtime; they need no housekeeping.
    if tokio::runtime::Handle::try_current().is_ok() {
        drop(handle.spawn_sweeper(CHAT_SWEEP_PERIOD));
        // Expired sign-ins and challenges.
        drop(crate::repo::spawn_sweeper(state.pool.clone()));
        // Continuity (core §11): sessions of actors whose home server is down, and the messages
        // accepted meanwhile.
        drop(crate::federation::continuity::spawn(
            &state,
            std::sync::Arc::new(crate::federation::continuity::ChatApplier(handle.clone())),
        ));
    }
    extensions.push(chat);
    // harmony-voice (rooms, voice state, signalling) on top of chat, with the media server the
    // binary started (none: signalling answers UNAVAILABLE).
    if state.config.chat.voice {
        let mut services = crate::voice::VoiceServices::new(&state);
        if let Some(sfu) = state.voice_sfu.clone() {
            services = services.with_sfu(sfu);
        }
        let (voice, voice_handle) = crate::voice::extension_with_handle(&handle, services);
        voice_handle.install(&state.gateway);
        extensions.push(voice);
    }
    extensions.push(crate::admin::extension());
    router_with(state, extensions)
}

/// Builds the HTTP router with an explicit list of extensions.
///
/// # Panics
///
/// If the extensions do not form a valid set (see [`ExtensionRegistry::new`]), because that is
/// a programming error found at startup.
pub fn router_with(state: AppState, extensions: Vec<Extension>) -> Router {
    let mut capabilities = Capabilities::default();
    core::register(&mut capabilities);
    if state.config.migration.rawr_enabled {
        rawr::register(&mut capabilities);
    }
    gateway::register(&mut capabilities);

    let web = web::service(&state.config.web_dir);
    let mut app = Router::new()
        .route("/healthz", get(health::healthz))
        .route("/readyz", get(health::readyz))
        .route(
            "/.well-known/polyproto-core",
            get(discovery::polyproto_core),
        )
        // The server's invite page, for people without an account: what the invite is for and,
        // where allowed, a new account. The web client sends them here.
        .route(
            "/invite/{code}/signup",
            get(invite_page::page).post(invite_page::signup),
        )
        // What the device flow's verification URI shows (core §6.10).
        .route("/device", get(device::page))
        .nest(CORE_BASE_PATH, core::routes(&state))
        // RawR lives beside the versioned API: `<server_url>/.p2/core/resource/<id>` (§12.6).
        .nest(harmony_core::migration::RESOURCE_PATH, rawr::routes())
        // GATEWAY-MOUNT: the WebSocket gateway (core §10), at /.p2/core/v1/gateway.
        .merge(gateway::gateway_router(state.gateway.clone()))
        // The desktop app, open to anyone like the web client.
        .merge(download::routes(
            &state.config.downloads_dir,
            &state.config.domain,
            web.is_some(),
        ));
    // An invite link in a browser opens the web client, which joins for a signed-in person. A
    // server without one (API only) shows its own page there.
    app = match &web {
        Some(web) => app.merge(link_preview::routes(web.clone())),
        None => app.route("/invite/{code}", get(invite_page::page)),
    };
    // Extensions are checked and mounted through the registry (core §13).
    let registry =
        ExtensionRegistry::new(extensions).unwrap_or_else(|e| panic!("invalid extension set: {e}"));
    let app = registry.mount(app, &mut capabilities);

    let config = Arc::clone(&state.config);
    let app = app
        .fallback(move |request| web::fallback(web.clone(), request))
        .layer(AxumExtension(Arc::new(capabilities)))
        .with_state(state);
    http::apply(app, &config)
}
