// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! What the engine needs from outside: certificates and the time.

use harmony_core::certs::IdCert;
use harmony_core::fid::Fid;
use harmony_core::session_id::SessionId;

/// The result of a lookup that may need network I/O first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup<T> {
    /// The value is known.
    Found(T),
    /// Not known yet; the network layer is fetching it. Retry later
    /// (core §9.6).
    Pending,
    /// Definitely does not exist.
    NotFound,
}

/// Everything known about one session's certificates (core §9.6, §9.7).
#[derive(Debug, Clone)]
pub struct SessionCerts {
    /// The home server certificate of the session's FID, the trust anchor
    /// (core §9.5.1).
    pub home_server: IdCert,
    /// All actor ID-Certs issued for this session (renewals included).
    pub certs: Vec<IdCert>,
    /// When the session was revoked (ms), if it was (core §9.2).
    pub revoked_at: Option<u64>,
}

impl SessionCerts {
    /// The certificate with the given serial (`uint64s`), if known.
    #[must_use]
    pub fn by_serial(&self, serial: &str) -> Option<&IdCert> {
        self.certs
            .iter()
            .find(|c| crate::signing::serial_to_uint64s(c.serial()).is_ok_and(|s| s == serial))
    }
}

/// Resolves FID + session to certificates. Implemented by the network layer
/// on top of its certificate cache (core §9.6).
pub trait CertResolver {
    /// The certificates of `(fid, session_id)`.
    fn session_certs(&self, fid: &Fid, session_id: &SessionId) -> Lookup<SessionCerts>;

    /// The certificates that `(fid, session_id)` had at `at` (seconds), for what was signed with
    /// one that has run out since. A resolver that knows only the present answers with that.
    fn session_certs_at(&self, fid: &Fid, session_id: &SessionId, at: u64) -> Lookup<SessionCerts> {
        let _ = at;
        self.session_certs(fid, session_id)
    }

    /// The device approval statements of `fid` (§4.2.7), from the actor's provider. Asked
    /// when `session_id` must be approved; an implementation that caches fetches again when
    /// its copy does not name `session_id` and is more than a few seconds old, so that a
    /// device approved a moment ago is seen. The engine verifies the statements itself.
    fn approvals(&self, fid: &Fid, session_id: &SessionId) -> Lookup<crate::approval::Statements>;

    /// The statements of `fid` if there is a copy that [`Self::approvals`] could answer with. This
    /// asks nobody, and starts no question. `None` where no copy is kept; a resolver that answers
    /// [`Lookup::Pending`] must have it, or the devices of messages stay unchecked (§4.8.3).
    /// It is asked for each message: the same copy should come as the same [`Arc`](std::sync::Arc),
    /// or it is hashed each time.
    fn known_approvals(&self, _fid: &Fid) -> Option<std::sync::Arc<crate::approval::Statements>> {
        None
    }

    /// Asks the provider of `fid` anew, whatever copy there is, for the mark of a message (§4.8.3).
    /// It must not wait for the answer: [`Lookup::Pending`], and [`Self::known_approvals`] has it
    /// later.
    fn ask_approvals(
        &self,
        fid: &Fid,
        session_id: &SessionId,
    ) -> Lookup<crate::approval::Statements> {
        self.forget_approvals(fid);
        self.approvals(fid, session_id)
    }

    /// From now on [`Self::approvals`] answers for `fid` only with what the provider was asked
    /// after this call: a copy, and the answer to a question under way, are dropped. Where no
    /// copy is kept there is nothing to do.
    fn forget_approvals(&self, fid: &Fid);
}

/// The current time, injected so the engine never reads a clock itself.
pub trait Clock {
    /// UNIX time in milliseconds.
    fn now_ms(&self) -> u64;
}

impl<F: Fn() -> u64> Clock for F {
    fn now_ms(&self) -> u64 {
        self()
    }
}
