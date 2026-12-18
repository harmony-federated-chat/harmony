// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! TURN credentials by the TURN REST convention (harmony-voice §5.2, §5.3).
//!
//! The server never talks to the TURN server: it and coturn (`use-auth-secret`) share a secret,
//! and a credential is `base64(HMAC-SHA1(secret, "<expiry>:<random id>"))`.

use std::{
    collections::{HashMap, VecDeque},
    fmt::Write as _,
    sync::Mutex,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha1::Sha1;

/// Longest lifetime of a credential (§5.3).
pub const MAX_TTL: Duration = Duration::from_hours(24);

/// The TURN server this host hands to its clients.
#[derive(Clone)]
pub struct TurnConfig {
    /// `turn:` and `turns:` URLs of the TURN server, as ICE servers take them.
    pub urls: Vec<String>,
    /// The `static-auth-secret` of the TURN server.
    pub secret: String,
    /// How long issued credentials stay valid. Default 1 hour, at most 24 hours.
    pub ttl: Duration,
}

impl std::fmt::Debug for TurnConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TurnConfig")
            .field("urls", &self.urls)
            .field("ttl", &self.ttl)
            .finish_non_exhaustive()
    }
}

/// `base64(HMAC-SHA1(secret, username))`.
#[must_use]
pub fn credential(secret: &str, username: &str) -> String {
    let mut mac =
        Hmac::<Sha1>::new_from_slice(secret.as_bytes()).expect("HMAC takes any key length");
    mac.update(username.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

impl TurnConfig {
    /// A configuration with the default lifetime of one hour.
    #[must_use]
    pub fn new(urls: Vec<String>, secret: String) -> Self {
        Self {
            urls,
            secret,
            ttl: Duration::from_hours(1),
        }
    }

    /// The `ice_servers` entries and `expires_at` (UNIX ms) for credentials issued at
    /// `now_ms`, with a random opaque id.
    #[must_use]
    pub fn issue(&self, now_ms: i64) -> (Vec<Value>, i64) {
        let ttl_ms = i64::try_from(self.ttl.min(MAX_TTL).as_millis()).unwrap_or(i64::MAX);
        // Whole seconds, rounded down: coturn takes the username's seconds as the expiry, so
        // the client is never told a later time than coturn accepts.
        let expires_ms = now_ms.saturating_add(ttl_ms) / 1000 * 1000;
        let id: [u8; 8] = rand::random();
        let id = id.iter().fold(String::new(), |mut acc, b| {
            let _ = write!(acc, "{b:02x}");
            acc
        });
        let username = format!("{}:{id}", expires_ms / 1000);
        let entry = json!({
            "urls": self.urls,
            "credential": credential(&self.secret, &username),
            "username": username,
        });
        (vec![entry], expires_ms)
    }
}

/// `GET /ice-servers` rate limit: so many requests per window per session (§5.3, §10).
#[derive(Debug)]
pub(crate) struct IceLimiter {
    limit: usize,
    window: Duration,
    seen: Mutex<Seen>,
}

#[derive(Debug, Default)]
struct Seen {
    queues: HashMap<String, VecDeque<Instant>>,
    last_sweep: Option<Instant>,
}

impl IceLimiter {
    pub(crate) fn new(limit: usize, window: Duration) -> Self {
        Self {
            limit,
            window,
            seen: Mutex::default(),
        }
    }

    /// Records a request of `session`; false when it is over the limit. Prunes only the caller's
    /// queue; sessions that went quiet are swept out at most every two windows, so the map does
    /// not grow without bound and a request costs O(its own queue).
    pub(crate) fn allow(&self, session: &str, now: Instant) -> bool {
        let mut seen = self.seen.lock().expect("limiter lock");
        let window = self.window;
        let last = *seen.last_sweep.get_or_insert(now);
        if now.duration_since(last) >= window * 2 {
            seen.queues
                .retain(|_, q| q.back().is_some_and(|t| now.duration_since(*t) < window));
            seen.last_sweep = Some(now);
        }
        let q = seen.queues.entry(session.to_owned()).or_default();
        while q.front().is_some_and(|t| now.duration_since(*t) >= window) {
            q.pop_front();
        }
        if q.len() >= self.limit {
            return false;
        }
        q.push_back(now);
        true
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.seen.lock().expect("limiter lock").queues.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> TurnConfig {
        TurnConfig::new(
            vec![
                "turn:turn.example.org:3478?transport=udp".into(),
                "turns:turn.example.org:5349?transport=tcp".into(),
            ],
            "s3cret".into(),
        )
    }

    #[test]
    fn the_username_never_expires_after_expires_at() {
        let (servers, expires_at) = config().issue(1_000_000_123);
        let username = servers[0]["username"].as_str().unwrap();
        let secs: i64 = username.split_once(':').unwrap().0.parse().unwrap();
        // coturn rejects from second `secs` on; the client is told no later than that.
        assert!(expires_at <= secs * 1000, "{expires_at} vs {secs}");
        assert_eq!(expires_at % 1000, 0);
    }

    #[test]
    fn credential_is_the_rfc_2202_hmac_sha1_in_base64() {
        // RFC 2202 test case 2: key "Jefe", data "what do ya want for nothing?".
        let hex = "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79";
        let raw: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(
            credential("Jefe", "what do ya want for nothing?"),
            STANDARD.encode(raw)
        );
    }

    #[test]
    fn issued_entry_has_username_expiry_id_and_a_verifiable_credential() {
        let now_ms = 1_764_723_600_000;
        let (servers, expires_at) = config().issue(now_ms);
        assert_eq!(expires_at, now_ms + 3_600_000);
        assert_eq!(servers.len(), 1);
        let entry = &servers[0];
        assert_eq!(entry["urls"].as_array().unwrap().len(), 2);
        let username = entry["username"].as_str().unwrap();
        let (expiry, id) = username.split_once(':').unwrap();
        assert_eq!(expiry, "1764727200");
        assert_eq!(id.len(), 16);
        assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(entry["credential"], credential("s3cret", username));
    }

    #[test]
    fn every_issue_has_a_fresh_id() {
        let c = config();
        let a = c.issue(0).0[0]["username"].clone();
        let b = c.issue(0).0[0]["username"].clone();
        assert_ne!(a, b);
    }

    #[test]
    fn ttl_is_capped_at_24_hours() {
        let mut c = config();
        c.ttl = Duration::from_hours(48);
        let (servers, expires_at) = c.issue(0);
        assert_eq!(expires_at, 24 * 3600 * 1000);
        assert!(
            servers[0]["username"]
                .as_str()
                .unwrap()
                .starts_with("86400:")
        );
    }

    #[test]
    fn limiter_allows_ten_per_session_per_minute() {
        let l = IceLimiter::new(10, Duration::from_secs(60));
        let t0 = Instant::now();
        for _ in 0..10 {
            assert!(l.allow("a", t0));
        }
        assert!(!l.allow("a", t0 + Duration::from_secs(30)));
        assert!(l.allow("b", t0), "another session has its own budget");
        assert!(
            l.allow("a", t0 + Duration::from_secs(61)),
            "the window slides"
        );
    }

    #[test]
    fn limiter_touches_only_the_callers_queue_and_sweeps_rarely() {
        let l = IceLimiter::new(10, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(l.allow("quiet", t0));
        assert!(l.allow("a", t0 + Duration::from_secs(61)));
        assert_eq!(l.tracked(), 2, "a request of `a` does not prune `quiet`");
        assert!(l.allow("a", t0 + Duration::from_secs(125)));
        assert_eq!(l.tracked(), 1, "the periodic sweep forgets quiet sessions");
        // The quiet session's old entry never counts against it.
        for _ in 0..10 {
            assert!(l.allow("quiet", t0 + Duration::from_secs(130)));
        }
        assert!(!l.allow("quiet", t0 + Duration::from_secs(131)));
    }
}
