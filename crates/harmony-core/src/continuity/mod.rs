// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Continuity (core §11): what a foreign server and its clients do while an actor's home server
//! cannot be reached.
//!
//! Everything here is pure. The three profiles are look-up tables of operations ([`Operation`],
//! [`ContinuityProfile::allows`]). [`Reachability`] decides when a home server counts as
//! unreachable (§11.2.2: three attempts, a minute apart). [`ContinuityState::next`] is the
//! state machine of §11.2.2 and §11.2.3, [`ContinuityState::event`] turns a transition into the
//! mode change event of §11.3, and [`resolve_degraded`] is the reclassification of §11.4.
//! Time is always a parameter.

use crate::certs::IdCert;
use crate::gateway::{ContinuityModeChange, ContinuityProfile, LeftReason};
use crate::message::CacheValidity;

#[cfg(test)]
mod tests;

/// Something an actor's session may try to do on a foreign server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// Request the re-signing of messages signed with the session's ID-Cert (§11.2.1).
    ResignMessages,
    /// Complete the key challenges that re-signing needs (§11.2.1).
    CompleteKeyChallenge,
    /// Read service data the server already stored (§11.2.2).
    ReadStoredData,
    /// Receive service events (§11.2.2).
    ReceiveEvents,
    /// Send a message to an existing service relationship (§11.2.3).
    SendMessage,
    /// Another non-sensitive write the service specification permits (§11.2.3).
    NonSensitiveWrite,
    /// Issue or renew an FSAT: never, in any profile (§11.2.3).
    IssueOrRenewFsat,
    /// Extend the session's authorization: never.
    ExtendSession,
    /// Create a service relationship or change the primary service provider: never.
    NewServiceRelationship,
    /// Issue an ID-Cert or replace the home server or FID authority: never.
    IssueIdCert,
}

impl ContinuityProfile {
    /// Whether the profile permits `op`. Profiles only grow: restricted includes baseline, and
    /// availability includes both. Extensions may add operations of their own, never remove these.
    #[must_use]
    pub const fn allows(self, op: Operation) -> bool {
        use Operation::{
            CompleteKeyChallenge, NonSensitiveWrite, ReadStoredData, ReceiveEvents, ResignMessages,
            SendMessage,
        };
        match op {
            ResignMessages | CompleteKeyChallenge => true,
            ReadStoredData | ReceiveEvents => !matches!(self, Self::Baseline),
            SendMessage | NonSensitiveWrite => matches!(self, Self::Availability),
            _ => false,
        }
    }
}

/// The number of attempts and the gap between them after which a home server counts as
/// unreachable: three, at least a minute apart (§11.2.2).
pub const UNREACHABLE_ATTEMPTS: u32 = 3;
/// See [`UNREACHABLE_ATTEMPTS`].
pub const ATTEMPT_GAP_SECS: u64 = 60;
/// A reasonable interval for re-checking reachability while in continuity mode (§11.2.2).
pub const RECHECK_SECS: u64 = 300;

/// Counts failed attempts to reach one home server (§11.2.2).
///
/// An attempt that follows the last counted one by less than the gap does not count, so a burst
/// of failing requests is one attempt. A single answer resets everything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reachability {
    required: u32,
    gap: u64,
    attempts: u32,
    last: Option<u64>,
}

impl Reachability {
    /// A tracker that deems the server unreachable after `required` attempts at least `gap_secs`
    /// seconds apart.
    #[must_use]
    pub const fn new(required: u32, gap_secs: u64) -> Self {
        Self {
            required,
            gap: gap_secs,
            attempts: 0,
            last: None,
        }
    }

    /// A request at `now` failed.
    pub fn failed(&mut self, now: u64) {
        if self
            .last
            .is_none_or(|last| now >= last.saturating_add(self.gap))
        {
            self.attempts = self.attempts.saturating_add(1);
            self.last = Some(now);
        }
    }

    /// The home server answered.
    pub fn reached(&mut self) {
        self.attempts = 0;
        self.last = None;
    }

    /// How many attempts have counted so far.
    #[must_use]
    pub const fn attempts(&self) -> u32 {
        self.attempts
    }

    /// Whether the server is deemed unreachable.
    #[must_use]
    pub const fn is_unreachable(&self) -> bool {
        self.attempts >= self.required
    }

    /// When the last counted attempt was made.
    #[must_use]
    pub const fn last_attempt(&self) -> Option<u64> {
        self.last
    }
}

/// What the foreign server knows about one session's ID-Cert right now.
// The fields are independent observations that §11.2.2 combines in its table; folding them into
// an enum would only invent states the spec does not have.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Facts {
    /// Valid cache information for the ID-Cert is at hand (or was just fetched).
    pub cache_valid: bool,
    /// The home server is deemed unreachable ([`Reachability::is_unreachable`]).
    pub home_unreachable: bool,
    /// The ID-Cert's `notValidAfter` has been reached.
    pub cert_expired: bool,
    /// The server has information that the ID-Cert is revoked.
    pub cert_revoked: bool,
    /// Local session rules consider the session valid (the FSAT has not expired).
    pub session_valid: bool,
}

/// Whether a session is in continuity mode, and under which profile (§11.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContinuityState {
    /// Normal verification rules apply.
    Normal,
    /// The session is in continuity mode under this profile.
    In(ContinuityProfile),
}

impl ContinuityState {
    /// The state after re-evaluating the session under `facts` (§11.2.2, §11.2.3).
    ///
    /// A session in continuity mode:
    /// - is downgraded to baseline when its certificate expired or was revoked or its session
    ///   ended, and stays there until the certificate validates normally again;
    /// - leaves continuity mode when valid cache information is available;
    /// - otherwise keeps its profile (availability is never downgraded to restricted).
    ///
    /// A normal session enters restricted when the cache information ran out and the home server
    /// is deemed unreachable and nothing else is wrong (a certificate that is wrong is not
    /// continuity's business: the session simply ends).
    #[must_use]
    pub const fn next(self, facts: &Facts) -> Self {
        let usable = !facts.cert_expired && !facts.cert_revoked;
        match self {
            Self::Normal => {
                if !facts.cache_valid && facts.home_unreachable && usable && facts.session_valid {
                    Self::In(ContinuityProfile::Restricted)
                } else {
                    Self::Normal
                }
            }
            Self::In(ContinuityProfile::Baseline) => {
                if facts.cache_valid && usable {
                    Self::Normal
                } else {
                    self
                }
            }
            Self::In(_) => {
                if !usable || !facts.session_valid {
                    Self::In(ContinuityProfile::Baseline)
                } else if facts.cache_valid {
                    Self::Normal
                } else {
                    self
                }
            }
        }
    }

    /// The state after the actor passed an upgrade key trial: only restricted upgrades, to
    /// availability (§11.2.3).
    #[must_use]
    pub const fn upgraded(self) -> Option<Self> {
        match self {
            Self::In(ContinuityProfile::Restricted) => {
                Some(Self::In(ContinuityProfile::Availability))
            }
            _ => None,
        }
    }

    /// The event that announces the transition from `before` to `after`, if any (§11.3).
    /// Consecutive `entered` events replace the profile; `left` only follows continuity mode.
    #[must_use]
    pub const fn event(before: Self, after: Self) -> Option<ContinuityModeChange> {
        match (before, after) {
            (Self::Normal, Self::Normal) => None,
            (_, Self::In(profile)) => {
                if matches!(before, Self::In(p) if p as u8 == profile as u8) {
                    None
                } else {
                    Some(ContinuityModeChange::Entered { profile })
                }
            }
            (Self::In(_), Self::Normal) => Some(ContinuityModeChange::Left { reason: None }),
        }
    }

    /// The event for leaving a baseline session because the certificate validates again
    /// (§11.2.1: `reason` is `recovered`).
    #[must_use]
    pub const fn recovered() -> ContinuityModeChange {
        ContinuityModeChange::Left {
            reason: Some(LeftReason::Recovered),
        }
    }

    /// A client applies a mode change event it received (§11.3): `entered` replaces the
    /// profile, `left` means normal verification rules again.
    pub fn apply(&mut self, event: &ContinuityModeChange) {
        *self = match event {
            ContinuityModeChange::Entered { profile } => Self::In(*profile),
            ContinuityModeChange::Left { .. } => Self::Normal,
        };
    }

    /// Whether the session is in continuity mode.
    #[must_use]
    pub const fn is_continuity(self) -> bool {
        matches!(self, Self::In(_))
    }

    /// The profile, if in continuity mode.
    #[must_use]
    pub const fn profile(self) -> Option<ContinuityProfile> {
        match self {
            Self::Normal => None,
            Self::In(p) => Some(p),
        }
    }
}

/// The final classification of a message accepted as `degradedContinuity` (§11.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    /// Evidence covers the send time and the certificate was not revoked then.
    CurrentVerified,
    /// Evidence covers the send time and the certificate was invalidated at or before it.
    Revoked,
    /// No usable evidence: a valid terminal state. Never `historicallyVerified`.
    Degraded,
}

/// Reclassifies a message sent at `sent_at` from `evidence`: the cache validity information a
/// point-in-time request returned (§9.7.2). The information counts only if its `cacheSignature`
/// verifies against `home_cert` (§9.7.1) and its window covers `sent_at`.
#[must_use]
pub fn resolve_degraded(
    sent_at: u64,
    evidence: Option<&CacheValidity>,
    cert: &IdCert,
    home_cert: &IdCert,
) -> Resolution {
    let Some(info) = evidence else {
        return Resolution::Degraded;
    };
    if info.verify(cert, home_cert).is_err() || !info.covers(sent_at) {
        return Resolution::Degraded;
    }
    match info.invalidated_at {
        Some(t) if t <= sent_at => Resolution::Revoked,
        _ => Resolution::CurrentVerified,
    }
}

/// The send times in `times` that `evidence` does not cover, newest first: the requests still to
/// make, so one wide window serves many records (§11.4: minimise the number of requests).
#[must_use]
pub fn uncovered(times: &[u64], evidence: Option<&CacheValidity>) -> Vec<u64> {
    let mut rest: Vec<u64> = times
        .iter()
        .copied()
        .filter(|t| evidence.is_none_or(|e| !e.covers(*t)))
        .collect();
    rest.sort_unstable_by(|a, b| b.cmp(a));
    rest.dedup();
    rest
}
