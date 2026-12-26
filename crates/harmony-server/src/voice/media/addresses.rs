// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The public addresses when some are given as names (a home connection with a changing
//! address): looked up at the start and then again and again, without a restart.

use std::{
    collections::{HashMap, HashSet},
    io,
    net::IpAddr,
    sync::Arc,
    time::Duration,
};

use super::net::serves;
use crate::gateway::BoxFuture;

/// How long one lookup may take.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);

/// One entry of the public addresses setting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicAddress {
    /// An address, advertised as it is.
    Ip(IpAddr),
    /// A host name, advertised as what it resolves to.
    Name(String),
}

/// Looks up host names.
pub trait Resolve: Send + Sync + 'static {
    /// The addresses of `name`.
    fn resolve<'a>(&'a self, name: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>>;
}

/// The system's resolver.
pub(super) struct Dns;

impl Resolve for Dns {
    fn resolve<'a>(&'a self, name: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            let found = tokio::net::lookup_host((name, 0)).await?;
            Ok(found.map(|a| a.ip()).collect())
        })
    }
}

/// How often names are looked up again.
#[derive(Clone, Copy, Debug)]
pub struct Refresh {
    /// While every name has an answer. Default 5 minutes.
    pub known: Duration,
    /// While some name has none yet. Default 15 seconds.
    pub unknown: Duration,
}

impl Default for Refresh {
    fn default() -> Self {
        Self {
            known: Duration::from_secs(300),
            unknown: Duration::from_secs(15),
        }
    }
}

/// The setting and the last known answer of each name in it.
pub(super) struct Names {
    setting: Vec<PublicAddress>,
    bind: IpAddr,
    resolver: Arc<dyn Resolve>,
    /// Never emptied: a failed lookup keeps the last answer.
    known: HashMap<String, Vec<IpAddr>>,
    /// Names whose last lookup failed, so that each failure is logged once.
    failing: HashSet<String>,
}

impl Names {
    /// `None` when the setting holds no name.
    pub fn new(
        setting: &[PublicAddress],
        bind: IpAddr,
        resolver: Arc<dyn Resolve>,
    ) -> Option<Self> {
        if !setting.iter().any(|a| matches!(a, PublicAddress::Name(_))) {
            return None;
        }
        if setting
            .iter()
            .any(|a| matches!(a, PublicAddress::Ip(ip) if !serves(bind, *ip)))
        {
            tracing::warn!(
                %bind,
                "voice media public IPs of a family the bind address cannot serve are not advertised"
            );
        }
        Some(Self {
            setting: setting.to_vec(),
            bind,
            resolver,
            known: HashMap::new(),
            failing: HashSet::new(),
        })
    }

    fn names(&self) -> impl Iterator<Item = &str> {
        self.setting.iter().filter_map(|a| match a {
            PublicAddress::Name(name) => Some(name.as_str()),
            PublicAddress::Ip(_) => None,
        })
    }

    /// Whether some name has no answer yet.
    pub fn unknown(&self) -> bool {
        self.names().any(|n| !self.known.contains_key(n))
    }

    /// Why there may be no address at all, for the people who try to join.
    pub fn why_none(&self) -> String {
        format!(
            "voice does not work yet: the server has not found its public address \
             (looking up {}); try again shortly",
            self.names().collect::<Vec<_>>().join(", ")
        )
    }

    /// Looks every name up once.
    pub async fn look_up(&mut self) {
        let names: Vec<String> = self.names().map(str::to_owned).collect();
        for name in names {
            let found = tokio::time::timeout(LOOKUP_TIMEOUT, self.resolver.resolve(&name))
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
                .and_then(|mut ips| {
                    ips.retain(|ip| serves(self.bind, *ip));
                    // The resolver may rotate its answers: that is no change.
                    ips.sort_by_key(|ip| (ip.is_ipv6(), *ip));
                    ips.dedup();
                    if ips.is_empty() {
                        return Err(io::Error::other("no address the bind address can serve"));
                    }
                    Ok(ips)
                });
            match found {
                Ok(ips) => {
                    self.failing.remove(&name);
                    self.known.insert(name, ips);
                }
                Err(error) => {
                    if self.failing.insert(name.clone()) {
                        tracing::warn!(
                            %name,
                            %error,
                            last_known = ?self.known.get(&name),
                            "cannot look up the voice media public address; trying again"
                        );
                    }
                }
            }
        }
    }

    /// The addresses to advertise, in the order of the setting.
    pub fn list(&self) -> Vec<IpAddr> {
        let mut seen = HashSet::new();
        self.setting
            .iter()
            .flat_map(|a| match a {
                PublicAddress::Ip(ip) => vec![*ip],
                PublicAddress::Name(name) => self.known.get(name).cloned().unwrap_or_default(),
            })
            .filter(|ip| serves(self.bind, *ip) && seen.insert(*ip))
            .collect()
    }

    /// Logs the addresses now advertised; `changed` is false for the first ones.
    pub fn report(&self, now: &[IpAddr], changed: bool) {
        let private = self
            .known
            .values()
            .flatten()
            .any(|ip| !crate::net::public_ip(*ip));
        if private {
            tracing::warn!(
                public = ?now,
                "a voice media public name resolves to a private or loopback address: \
                 people outside this network cannot reach it"
            );
        } else if changed {
            tracing::info!(public = ?now, "voice media public address changed");
        }
    }
}
