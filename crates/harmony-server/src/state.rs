// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared application state.

use std::sync::Arc;

use sqlx::PgPool;

use crate::{
    Config,
    gateway::GatewayState,
    identity::{ActorCertRepo, RejectAll, ServerIdentity, SharedAuthorizer},
    repo::{ActorRepo, GroupRepo, ServerMetaRepo},
};

/// State shared by all handlers. Cheap to clone.
#[derive(Clone)]
pub struct AppState {
    /// The validated configuration.
    pub config: Arc<Config>,
    /// The database pool. Handlers reach the database through repositories.
    pub pool: PgPool,
    /// The gateway: its hub is how features push events to clients.
    pub gateway: GatewayState,
    /// The home server's key and certificate. `None` until it is loaded with
    /// [`AppState::with_identity`]; the ID-Cert routes answer 503 meanwhile.
    pub identity: Option<Arc<ServerIdentity>>,
    /// Decides who may be issued an ID-Cert (core §6.7).
    // HOOK(m3-auth): replace with the authorizer that checks HSATs and session
    // records (`AppState::with_issuance_authorizer`).
    pub issuance: SharedAuthorizer,
}

impl AppState {
    /// Creates the state.
    #[must_use]
    pub fn new(config: Config, pool: PgPool) -> Self {
        // HOOK(m3-auth): replace with a gateway that validates HSATs and FSATs
        // (`AppState::with_gateway`). Until then every token is rejected.
        let gateway = GatewayState::new(
            config.gateway.clone(),
            Arc::new(crate::gateway::RejectAll),
            Arc::new(crate::gateway::StaticServices::new([crate::chat::SERVICE])),
        );
        Self {
            config: Arc::new(config),
            pool,
            gateway,
            identity: None,
            issuance: Arc::new(RejectAll),
        }
    }

    /// Sets the home server identity.
    #[must_use]
    pub fn with_identity(mut self, identity: Arc<ServerIdentity>) -> Self {
        self.identity = Some(identity);
        self
    }

    /// Replaces the issuance authorizer.
    #[must_use]
    pub fn with_issuance_authorizer(mut self, authorizer: SharedAuthorizer) -> Self {
        self.issuance = authorizer;
        self
    }

    /// The actor ID-Cert repository.
    #[must_use]
    pub fn actor_certs(&self) -> ActorCertRepo {
        ActorCertRepo::new(self.pool.clone())
    }

    /// Replaces the gateway, for example with one that has a real authenticator.
    #[must_use]
    pub fn with_gateway(mut self, gateway: GatewayState) -> Self {
        self.gateway = gateway;
        self
    }

    /// The `server_meta` repository.
    #[must_use]
    pub fn server_meta(&self) -> ServerMetaRepo {
        ServerMetaRepo::new(self.pool.clone())
    }

    /// The actor account repository.
    #[must_use]
    pub fn actors(&self) -> ActorRepo {
        ActorRepo::new(self.pool.clone())
    }

    /// The SCIM group repository.
    #[must_use]
    pub fn groups(&self) -> GroupRepo {
        GroupRepo::new(self.pool.clone())
    }
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("config", &self.config)
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}
