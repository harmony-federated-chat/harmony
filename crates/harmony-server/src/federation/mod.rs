// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Federation (core §6.8, §9.1 to §9.3, §9.6, §9.7; harmony-chat §3, §10.1).
//!
//! Harmony has no server-to-server chat protocol: clients talk to each host
//! directly. What servers do ask each other is the status of ID-Certs, and this
//! module is that and what hangs off it:
//!
//! - [`peers`]: fetching other servers' certificates over HTTPS, by the domain
//!   of a FID.
//! - [`resolver`]: the certificate cache and the freshness rules (§9.6, §9.7).
//! - [`fsat`]: foreign-server sessions. A foreign actor passes a key trial
//!   (`routes::session`) and gets an FSAT, which the gateway and the chat
//!   routes accept like an HSAT.
//! - [`certs`]: the real `ChatCerts` that makes signed chat writes work.
//! - [`policy`]: the server-wide and per-community allow/blocklists.
//! - [`blocks`]: the servers an administrator blocks while this one runs.
//! - [`continuity`]: continuity mode (core §11): restricted, availability and baseline sessions,
//!   mode change events, and resolving degraded messages.
//! - [`lifecycle`]: what happens when a certificate is invalidated, and the
//!   periodic re-check of every foreign device.

/// Makes room for `key` in a cache of at most `cap` entries: the stale ones go first, then any,
/// down to nine tenths so that it is not done at every insert.
fn make_room<K, V>(map: &mut HashMap<K, V>, key: &K, cap: usize, stale: impl Fn(&V) -> bool)
where
    K: Clone + Eq + Hash,
{
    if map.len() < cap || map.contains_key(key) {
        return;
    }
    map.retain(|_, v| !stale(v));
    let over = map.len().saturating_sub(cap - cap / 10);
    for key in map.keys().take(over).cloned().collect::<Vec<_>>() {
        map.remove(&key);
    }
}

pub mod blocks;
pub mod certs;
pub mod continuity;
pub mod fsat;
pub mod lifecycle;
pub mod peers;
pub mod policy;
pub mod resolver;

use std::{collections::HashMap, hash::Hash};

use std::sync::Arc;

use sqlx::PgPool;

pub use certs::FederatedCerts;
pub use fsat::{
    BSAT_PREFIX, BsatAuthenticator, FSAT_PREFIX, FsatAuthenticator, FsatRepo, TokenAuthenticator,
    TokenKind,
};
pub use peers::{CertBundle, HttpPeers, NoPeers, PeerError, Peers};
pub use policy::{CommunityPolicy, ServerPolicy};
pub use resolver::{CertResolver, CertStatus, Resolved};

use crate::config::FederationConfig;

/// Everything federation needs at runtime. Cheap to share.
#[derive(Debug)]
pub struct Federation {
    /// The settings.
    pub config: FederationConfig,
    /// The server-wide allow and blocklist.
    pub policy: ServerPolicy,
    /// Held while the stored blocks are changed and read into the policy.
    pub(crate) blocking: tokio::sync::Mutex<()>,
    /// The certificate cache.
    pub resolver: Arc<CertResolver>,
    /// Foreign sessions and key trial challenges.
    pub sessions: FsatRepo,
    /// The FSAT authenticator.
    pub fsat: Arc<FsatAuthenticator>,
    /// The BSAT authenticator (the gateway accepts it, no other route does).
    pub bsat: Arc<BsatAuthenticator>,
}

impl Federation {
    /// Federation for a server with `config`, reaching other servers over
    /// HTTPS. If the HTTP client cannot be built (for example the CA file is
    /// unreadable), other servers stay unreachable and the error is logged;
    /// `main` checks this at startup and refuses to start.
    #[must_use]
    pub fn new(config: &FederationConfig, pool: PgPool) -> Self {
        let peers: Arc<dyn Peers> = match HttpPeers::new(config) {
            Ok(peers) => Arc::new(peers),
            Err(err) => {
                tracing::error!("federation is disabled: {err}");
                Arc::new(NoPeers)
            }
        };
        let policy = ServerPolicy::from_config(config);
        let resolver = Arc::new(CertResolver::new(peers, policy.clone()).with_store(pool.clone()));
        resolver.set_unreachable_rule(
            config.continuity.attempts,
            config.continuity.attempt_gap.as_secs(),
        );
        let sessions = FsatRepo::new(pool);
        let fsat = Arc::new(FsatAuthenticator::new(
            sessions.clone(),
            Arc::clone(&resolver),
            policy.clone(),
        ));
        let bsat = Arc::new(BsatAuthenticator::new(sessions.clone(), policy.clone()));
        Self {
            config: config.clone(),
            policy,
            blocking: tokio::sync::Mutex::default(),
            resolver,
            sessions,
            fsat,
            bsat,
        }
    }

    /// Keeps fetch places for every server this one holds sessions or a saved certificate of,
    /// so that they are known again after a start.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn keep_known_servers(&self) -> Result<(), sqlx::Error> {
        for server in self.sessions.known_servers().await? {
            self.resolver.keep_places_for(&server);
        }
        Ok(())
    }

    /// Replaces how other servers are reached (tests).
    pub fn set_peers(&self, peers: Arc<dyn Peers>) {
        self.resolver.set_peers(peers);
    }
}
