// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared application state.

use std::sync::Arc;

use sqlx::PgPool;

use crate::{Config, gateway::GatewayState, repo::ServerMetaRepo};

/// State shared by all handlers. Cheap to clone.
#[derive(Clone, Debug)]
pub struct AppState {
    /// The validated configuration.
    pub config: Arc<Config>,
    /// The database pool. Handlers reach the database through repositories.
    pub pool: PgPool,
    /// The gateway: its hub is how features push events to clients.
    pub gateway: GatewayState,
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
}
