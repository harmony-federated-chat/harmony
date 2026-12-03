// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared application state.

use std::sync::Arc;

use sqlx::PgPool;

use crate::{
    Config,
    auth::{AuthRuntime, HsatAuthenticator, ScimActorLookup},
    gateway::{GatewayState, StaticServices},
    repo::{ActorRepo, GroupRepo, ServerMetaRepo},
};

/// State shared by all handlers. Cheap to clone.
#[derive(Clone, Debug)]
pub struct AppState {
    /// The validated configuration.
    pub config: Arc<Config>,
    /// The database pool. Handlers reach the database through repositories.
    pub pool: PgPool,
    /// The gateway: its hub is how features push events to clients.
    pub gateway: GatewayState,
    /// Runtime parts of the OIDC login: `IdP` client and actor lookup.
    pub auth: Arc<AuthRuntime>,
}

impl AppState {
    /// Creates the state.
    #[must_use]
    pub fn new(config: Config, pool: PgPool) -> Self {
        // HSATs authenticate gateway connections. HOOK(m3-fsat): FSATs and
        // BSATs of foreign actors join this authenticator with their milestone.
        let gateway = GatewayState::new(
            config.gateway.clone(),
            Arc::new(HsatAuthenticator::new(pool.clone())),
            Arc::new(StaticServices::default()),
        );
        let auth = AuthRuntime::default();
        auth.set_actor_lookup(Arc::new(ScimActorLookup::new(
            pool.clone(),
            config.domain.clone(),
        )));
        Self {
            config: Arc::new(config),
            pool,
            gateway,
            auth: Arc::new(auth),
        }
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
