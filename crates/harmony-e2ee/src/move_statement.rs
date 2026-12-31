// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The statement by which an account says that it moves (harmony-chat §8.4), signed by one of
//! its approved devices when the move is started. A home server can make a session and a
//! certificate for its user, but not an approval, so a host takes it as the account's word.

use harmony_core::fid::Fid;
use harmony_core::keys::{SigningKey, VerifyingKey};
use harmony_core::session_id::SessionId;
use serde::{Deserialize, Serialize};

use crate::signing::{sign_jcs, verify_jcs};
use crate::{B64, E2eeError};

/// The `context` value of a move statement.
pub const CTX_MOVE: &str = "harmony-chat.v0.account-move";
/// The version of the format.
pub const MOVE_VERSION: u8 = 1;
/// How long a statement can be used.
pub const MOVE_VALID_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// How far ahead of the checker's clock it may be dated.
pub const MOVE_AHEAD_MS: u64 = 5 * 60 * 1000;

/// `from` says that it moves to `to`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MoveStatement {
    pub context: String,
    pub version: u8,
    pub from: String,
    pub to: String,
    /// The signing device of `from`.
    pub session_id: String,
    /// The serial of its ID-Cert.
    pub serial: String,
    /// UNIX milliseconds.
    pub issued_at: u64,
    pub signature: B64,
}

#[derive(Serialize)]
struct Unsigned<'a> {
    context: &'a str,
    version: u8,
    from: &'a str,
    to: &'a str,
    session_id: &'a str,
    serial: &'a str,
    issued_at: u64,
}

impl MoveStatement {
    /// Signs the move of `from` to `to` with the key of the device `session_id`.
    ///
    /// # Errors
    ///
    /// If it cannot be canonicalised.
    pub fn sign(
        key: &SigningKey,
        from: &Fid,
        to: &Fid,
        session_id: &SessionId,
        serial: &str,
        issued_at: u64,
    ) -> Result<Self, E2eeError> {
        let mut st = Self {
            context: CTX_MOVE.to_owned(),
            version: MOVE_VERSION,
            from: from.to_string(),
            to: to.to_string(),
            session_id: session_id.to_string(),
            serial: serial.to_owned(),
            issued_at,
            signature: B64(Vec::new()),
        };
        st.signature = B64(sign_jcs(key, &st.unsigned())?);
        Ok(st)
    }

    fn unsigned(&self) -> Unsigned<'_> {
        Unsigned {
            context: &self.context,
            version: self.version,
            from: &self.from,
            to: &self.to,
            session_id: &self.session_id,
            serial: &self.serial,
            issued_at: self.issued_at,
        }
    }

    /// Whether it is the statement of `from` moving to `to`, usable at `now` (ms). The
    /// signature is checked by [`Self::verify_by`].
    #[must_use]
    pub fn covers(&self, from: &str, to: &str, now: u64) -> bool {
        self.context == CTX_MOVE
            && self.version == MOVE_VERSION
            && self.from == from
            && self.to == to
            && self.issued_at <= now.saturating_add(MOVE_AHEAD_MS)
            && now <= self.issued_at.saturating_add(MOVE_VALID_MS)
    }

    /// Checks the signature by `key`.
    ///
    /// # Errors
    ///
    /// [`E2eeError::Verification`].
    pub fn verify_by(&self, key: &VerifyingKey) -> Result<(), E2eeError> {
        verify_jcs(key, &self.unsigned(), &self.signature.0)
    }
}
