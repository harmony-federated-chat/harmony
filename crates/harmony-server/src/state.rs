// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared application state.

use std::sync::Arc;

use sqlx::PgPool;

use crate::{
    Config,
    auth::{AuthRuntime, HsatAuthenticator, ScimActorLookup, SessionIssuance},
    federation::{Federation, Peers, TokenAuthenticator},
    gateway::{GatewayState, StaticServices},
    identity::{ActorCertRepo, CertChangeGreeter, ServerIdentity, SharedAuthorizer},
    idp::pocket_id::{PocketSignup, PocketSync, SyncPolicy},
    repo::{ActorRepo, GroupRepo, ServerMetaRepo},
    signup::SignupIssuer,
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
    /// Runtime parts of the OIDC login: `IdP` client and actor lookup.
    pub auth: Arc<AuthRuntime>,
    /// The home server's key and certificate. `None` until it is loaded with
    /// [`AppState::with_identity`]; the ID-Cert routes answer 503 meanwhile.
    pub identity: Option<Arc<ServerIdentity>>,
    /// Decides who may be issued an ID-Cert (core §6.7).
    pub issuance: SharedAuthorizer,
    /// Foreign sessions, the certificate cache and the federation policy.
    pub federation: Arc<Federation>,
    /// The authenticator for HSATs and FSATs: what the gateway and the chat
    /// routes use.
    pub tokens: Arc<TokenAuthenticator>,
    /// Makes signup tokens for invite links. `None` without a bundled identity provider.
    pub signup: Option<Arc<dyn SignupIssuer>>,
    /// Rate limits of the signup start.
    pub signup_limits: Arc<crate::chat::RateLimiter>,
    /// Rate limits of the requests that store a row for anyone who asks.
    pub(crate) start_limits: Arc<crate::chat::RateLimiter>,
    /// Whether the log already said that one private address stands for many clients.
    pub(crate) warned_shared_address: Arc<std::sync::atomic::AtomicBool>,
    /// Held from the check that another administrator remains until one is removed.
    pub(crate) admin_removal: Arc<tokio::sync::Mutex<()>>,
    /// Where the last logins were sent on to.
    pub(crate) login_answers: Arc<crate::auth::LoginAnswers>,
    /// Told when a main profile picture changed ([`crate::idp::picture`]).
    pub(crate) picture_changed: Arc<tokio::sync::Notify>,
    /// The extensions that store messages, for migrations (core §12).
    pub migration: Arc<crate::migration::Migration>,
    /// The voice media server, when one is running (started by the binary from
    /// [`Config::voice_media`]); without one, voice signalling answers `UNAVAILABLE`.
    pub voice_sfu: Option<Arc<dyn crate::voice::Sfu>>,
}

impl AppState {
    /// Creates the state.
    #[must_use]
    pub fn new(config: Config, pool: PgPool) -> Self {
        let auth = AuthRuntime::default();
        auth.set_actor_lookup(Arc::new(ScimActorLookup::new(
            pool.clone(),
            config.domain.clone(),
        )));
        if let Some(pocket) = &config.pocket_id {
            auth.set_idp_sync(Arc::new(PocketSync::new(
                &pocket.url,
                pocket.api_key.expose(),
                SyncPolicy::default(),
            )));
        }
        let signup: Option<Arc<dyn SignupIssuer>> = config.pocket_id.as_ref().map(|pocket| {
            Arc::new(PocketSignup::new(
                &pocket.url,
                &pocket.public_url,
                pocket.api_key.expose(),
            )) as Arc<dyn SignupIssuer>
        });
        let auth = Arc::new(auth);
        let federation = Arc::new(Federation::new(&config.federation, pool.clone()));
        let tokens = Arc::new(TokenAuthenticator::new(
            Arc::new(HsatAuthenticator::new(pool.clone(), Arc::clone(&auth))),
            federation.fsat.clone(),
        ));
        // The gateway also accepts baseline tokens, so that a baseline session hears of continuity
        // mode changes (core §6.4); no other route does.
        let gateway_tokens = Arc::new(
            TokenAuthenticator::new(
                Arc::new(HsatAuthenticator::new(pool.clone(), Arc::clone(&auth))),
                federation.fsat.clone(),
            )
            .with_baseline(federation.bsat.clone()),
        );
        let gateway = GatewayState::new(
            config.gateway.clone(),
            gateway_tokens,
            Arc::new(StaticServices::new(
                std::iter::once(crate::chat::SERVICE)
                    .chain(config.chat.voice.then_some(crate::voice::SERVICE)),
            )),
        )
        .with_greeter(Arc::new(
            crate::federation::continuity::ContinuityGreeter::new(
                Arc::new(CertChangeGreeter::new(pool.clone())),
                federation.sessions.clone(),
                Arc::clone(&federation.resolver),
            ),
        ));
        let config = Arc::new(config);
        // HSATs and session records decide who may be issued an ID-Cert.
        let issuance = SessionIssuance::new(Arc::clone(&config), pool.clone(), Arc::clone(&auth));
        let migration = Arc::new(crate::migration::Migration::default());
        migration.register(Arc::new(crate::migration::MessageStore::new(pool.clone())));
        Self {
            config,
            pool,
            gateway,
            auth,
            identity: None,
            issuance: Arc::new(issuance),
            federation,
            tokens,
            signup,
            signup_limits: Arc::new(crate::chat::RateLimiter::default()),
            start_limits: Arc::new(crate::chat::RateLimiter::default()),
            warned_shared_address: Arc::default(),
            admin_removal: Arc::default(),
            login_answers: Arc::default(),
            picture_changed: Arc::default(),
            voice_sfu: None,
            migration,
        }
    }

    /// Uses `sfu` as the voice media server.
    #[must_use]
    pub fn with_voice_sfu(mut self, sfu: Arc<dyn crate::voice::Sfu>) -> Self {
        self.voice_sfu = Some(sfu);
        self
    }

    /// Replaces who makes signup tokens, for example with a fake in tests.
    #[must_use]
    pub fn with_signup_issuer(mut self, issuer: Arc<dyn SignupIssuer>) -> Self {
        self.signup = Some(issuer);
        self
    }

    /// Replaces how other servers are reached, for example with in-process
    /// servers in tests.
    #[must_use]
    pub fn with_peers(self, peers: Arc<dyn Peers>) -> Self {
        self.federation.set_peers(peers);
        self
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
