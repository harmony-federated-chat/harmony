// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Federation controls (harmony-chat spec §10.1): which servers' actors may
//! take part.
//!
//! Two layers decide, and the server-wide one wins:
//! - [`ServerPolicy`]: the operator's allow and blocklist of server domains
//!   (`HARMONY_FEDERATION_ALLOW`, `HARMONY_FEDERATION_BLOCK`), and the blocks an
//!   administrator added while the server runs ([`super::blocks`]). A server
//!   blocked here is refused everywhere, whatever a community says.
//! - [`CommunityPolicy`]: a community's own `federation_policy`
//!   (`open`, `blocklist` or `allowlist` of domains).
//!
//! The host's own domain is never restricted: a policy limits foreign servers.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, PoisonError, RwLock},
};

use serde_json::Value;

use crate::config::FederationConfig;

/// The operator's server-wide policy. Clones share the administrator's blocks, so that a
/// change reaches everybody who holds one.
#[derive(Clone, Debug, Default)]
pub struct ServerPolicy {
    allow: Option<HashSet<String>>,
    block: HashSet<String>,
    /// Domain without port, and whether everything below it is covered too.
    added: Arc<RwLock<HashMap<String, bool>>>,
}

impl ServerPolicy {
    /// The policy of the configuration: an allowlist applies when it is not
    /// empty, the blocklist always.
    #[must_use]
    pub fn from_config(config: &FederationConfig) -> Self {
        Self {
            allow: (!config.allow.is_empty()).then(|| config.allow.iter().cloned().collect()),
            block: config.block.iter().cloned().collect(),
            added: Arc::default(),
        }
    }

    /// Replaces the blocks added by administrators: `(domain, subdomains)`.
    pub fn set_added(&self, blocks: impl IntoIterator<Item = (String, bool)>) {
        let blocks = blocks.into_iter().collect();
        *self.added.write().unwrap_or_else(PoisonError::into_inner) = blocks;
    }

    /// The added block that covers `host`: its own domain, else the closest one above it that
    /// covers subdomains.
    #[must_use]
    pub fn added_block(&self, host: &str) -> Option<String> {
        let host = host.to_ascii_lowercase();
        let added = self.added.read().unwrap_or_else(PoisonError::into_inner);
        let mut domain = harmony_core::fid::without_port(&host);
        if added.contains_key(domain) {
            return Some(domain.to_owned());
        }
        while let Some((_, parent)) = domain.split_once('.') {
            if added.get(parent) == Some(&true) {
                return Some(parent.to_owned());
            }
            domain = parent;
        }
        None
    }

    /// Whether actors and servers of `domain` may federate with this server.
    /// Blocking wins over allowing. A `domain` without a port is also refused if only one of its
    /// ports is blocked: the caller may not know the port.
    #[must_use]
    pub fn permits(&self, domain: &str) -> bool {
        self.configured(domain) && self.added_block(domain).is_none()
    }

    /// [`Self::permits`] by the configuration alone.
    #[must_use]
    pub fn configured(&self, domain: &str) -> bool {
        let domain = domain.to_ascii_lowercase();
        if listed(&self.block, &domain)
            || self
                .block
                .iter()
                .any(|entry| harmony_core::fid::without_port(entry) == domain)
        {
            return false;
        }
        self.allow
            .as_ref()
            .is_none_or(|allow| listed(allow, &domain))
    }
}

/// Whether `host` (`domain` or `domain:port`, lowercase) is in a list of domains: an entry
/// covers the host itself and, written without a port, every port of that domain.
fn listed(list: &HashSet<String>, host: &str) -> bool {
    list.contains(host) || list.contains(harmony_core::fid::without_port(host))
}

/// A community's federation policy (spec §10.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommunityPolicy {
    /// Every server's actors may join.
    Open,
    /// Every server's actors may join, except these domains.
    Blocklist(HashSet<String>),
    /// Only actors of these domains (and of the host) may join.
    Allowlist(HashSet<String>),
}

impl CommunityPolicy {
    /// Reads the stored `{"mode": ..., "domains": [...]}` object. Anything
    /// unreadable is treated as the most restrictive reading that still lets
    /// the host's own actors in: an allowlist of nothing.
    #[must_use]
    pub fn from_json(value: &Value) -> Self {
        let domains = || -> HashSet<String> {
            value["domains"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_ascii_lowercase)
                .collect()
        };
        match value["mode"].as_str() {
            Some("open") => Self::Open,
            Some("blocklist") => Self::Blocklist(domains()),
            _ => Self::Allowlist(domains()),
        }
    }

    /// Whether an actor of `domain` may join and act in the community on
    /// `host`.
    #[must_use]
    pub fn permits(&self, host: &str, domain: &str) -> bool {
        let domain = domain.to_ascii_lowercase();
        if domain.eq_ignore_ascii_case(host) {
            return true;
        }
        match self {
            Self::Open => true,
            Self::Blocklist(blocked) => !listed(blocked, &domain),
            Self::Allowlist(allowed) => listed(allowed, &domain),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn policy(allow: &[&str], block: &[&str]) -> ServerPolicy {
        ServerPolicy::from_config(&FederationConfig {
            allow: allow.iter().map(|d| (*d).to_owned()).collect(),
            block: block.iter().map(|d| (*d).to_owned()).collect(),
            ..FederationConfig::default()
        })
    }

    // A ported server (`b.example:8443`) is covered by a list entry for its domain, and an
    // entry with the port covers only that port.
    #[test]
    fn lists_match_the_domain_of_a_ported_host() {
        let p = policy(&["a.example", "c.example:9000"], &[]);
        assert!(p.permits("a.example:8443"));
        assert!(p.permits("c.example:9000"));
        assert!(!p.permits("c.example:9001"));
        assert!(!p.permits("c.example"));
        let b = policy(&[], &["evil.example"]);
        assert!(!b.permits("evil.example:8443"));
        let community =
            CommunityPolicy::from_json(&json!({"mode":"blocklist","domains":["evil.example"]}));
        assert!(!community.permits("h.example", "evil.example:8443"));
        assert!(community.permits("h.example", "good.example:8443"));
        let allow =
            CommunityPolicy::from_json(&json!({"mode":"allowlist","domains":["ok.example"]}));
        assert!(allow.permits("h.example", "ok.example:8443"));
        assert!(!allow.permits("h.example", "no.example:8443"));
    }

    // Whoever asks about a domain without a port may not know it: the block holds.
    #[test]
    fn a_block_of_one_port_holds_where_no_port_is_known() {
        let p = policy(&[], &["evil.example:8443"]);
        assert!(!p.permits("evil.example:8443"));
        assert!(!p.permits("evil.example"));
        assert!(p.permits("evil.example:9443"));
        assert!(p.permits("good.example"));
    }

    #[test]
    fn the_default_server_policy_is_open() {
        assert!(ServerPolicy::default().permits("anything.example"));
        assert!(policy(&[], &[]).permits("anything.example"));
    }

    #[test]
    fn a_server_blocklist_refuses_only_the_listed_domains() {
        let p = policy(&[], &["evil.example"]);
        assert!(!p.permits("evil.example"));
        assert!(!p.permits("EVIL.example"));
        assert!(p.permits("good.example"));
        assert!(p.permits("sub.evil.example"));
    }

    #[test]
    fn a_server_allowlist_admits_only_the_listed_domains() {
        let p = policy(&["a.example"], &[]);
        assert!(p.permits("a.example"));
        assert!(!p.permits("b.example"));
    }

    #[test]
    fn a_server_block_wins_over_the_allowlist() {
        let p = policy(&["a.example"], &["a.example"]);
        assert!(!p.permits("a.example"));
    }

    #[test]
    fn a_community_policy_reads_the_stored_object() {
        assert_eq!(
            CommunityPolicy::from_json(&json!({"mode": "open", "domains": []})),
            CommunityPolicy::Open
        );
        let block =
            CommunityPolicy::from_json(&json!({"mode": "blocklist", "domains": ["X.example"]}));
        assert!(!block.permits("host.example", "x.example"));
        assert!(block.permits("host.example", "y.example"));
        let allow =
            CommunityPolicy::from_json(&json!({"mode": "allowlist", "domains": ["y.example"]}));
        assert!(allow.permits("host.example", "y.example"));
        assert!(!allow.permits("host.example", "x.example"));
    }

    #[test]
    fn the_host_s_own_actors_are_never_restricted() {
        let allow = CommunityPolicy::from_json(&json!({"mode": "allowlist", "domains": []}));
        assert!(allow.permits("host.example", "host.example"));
        assert!(allow.permits("host.example", "HOST.example"));
        let block =
            CommunityPolicy::from_json(&json!({"mode": "blocklist", "domains": ["host.example"]}));
        assert!(block.permits("host.example", "host.example"));
    }

    #[test]
    fn an_unreadable_community_policy_fails_closed_for_foreign_servers() {
        let p = CommunityPolicy::from_json(&json!({"nonsense": true}));
        assert!(!p.permits("host.example", "other.example"));
        assert!(p.permits("host.example", "host.example"));
    }

    // An added block covers every port of the domain and, unless told otherwise, all below
    // it, on a label boundary; clones see it at once, and blocking wins over allowing.
    #[test]
    fn added_blocks_cover_subdomains_and_reach_every_clone() {
        let p = policy(&["evil.example", "good.example", "sub.one.example"], &[]);
        let held = p.clone();
        assert!(held.permits("evil.example"));
        p.set_added([
            ("evil.example".to_owned(), true),
            ("one.example".to_owned(), false),
        ]);
        for host in ["evil.example", "evil.example:8443", "x.y.EVIL.example"] {
            assert!(!held.permits(host), "{host}");
        }
        assert_eq!(
            held.added_block("x.evil.example").as_deref(),
            Some("evil.example")
        );
        assert_eq!(held.added_block("notevil.example"), None);
        assert!(!held.permits("one.example"));
        assert!(held.permits("sub.one.example"));
        assert!(held.permits("good.example"));
        assert!(held.configured("evil.example"));
        p.set_added([]);
        assert!(held.permits("evil.example"));
    }
}
