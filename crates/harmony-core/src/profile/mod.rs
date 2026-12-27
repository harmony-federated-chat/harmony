// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Signed profiles (chat spec §2.11.7): an actor's display name, bio, avatar and banner, signed
//! with the identity key of one of its sessions, so that a reader need not believe the server
//! that hands them out. Like a persona certificate ([`crate::persona`]) it is judged through the
//! ID-Cert it names; unlike one it has no end, but a version that only rises.
//!
//! A statement is kept as it was received, with the fields this version does not know: the
//! signature is over all of them.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::certs::Serial;
use crate::fid::Fid;
use crate::keys::{KeyError, Signature, SigningKey, VerifyingKey};
use crate::message;
pub use crate::persona::ISSUED_SKEW_SECS;
use crate::persona::PersonaProfile;
use crate::session_id::SessionId;

pub mod picture;
#[cfg(test)]
mod tests;

/// The `context` value of a profile statement.
pub const STATEMENT_CONTEXT: &str = "harmony-chat.v0.profile";
/// The largest signed profile, in bytes of JSON.
pub const MAX_SIGNED_BYTES: usize = 16 * 1024;
/// How far ahead of `issued_at` a version may be, in seconds.
pub const VERSION_AHEAD_SECS: u64 = 300;
/// The members of `profile` that this version knows.
const KNOWN_FIELDS: [&str; 4] = ["display_name", "bio", "avatar", "banner"];

/// Why a signed profile is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProfileError {
    /// It does not have the form of the specification.
    #[error("malformed signed profile: {0}")]
    Malformed(String),
    /// Its time is in the future.
    #[error("the profile was signed in the future")]
    InFuture,
    /// The signature does not verify.
    #[error("the profile's signature does not verify")]
    BadSignature,
}

fn malformed(why: impl std::fmt::Display) -> ProfileError {
    ProfileError::Malformed(why.to_string())
}

/// The highest version for a statement of `issued_at`.
const fn highest_at(issued_at: u64) -> u64 {
    issued_at
        .saturating_add(VERSION_AHEAD_SECS)
        .saturating_mul(1000)
}

/// `version` with the time to sign it: `now_ms`, or the first at which the version is allowed.
const fn dated(version: u64, now_ms: u64) -> (u64, u64) {
    let least = version.div_ceil(1000).saturating_sub(VERSION_AHEAD_SECS);
    let now = now_ms / 1000;
    (version, if least > now { least } else { now })
}

/// The version and `issued_at` (seconds) for a change made at `now_ms`, where `known` is the
/// highest version known so far.
#[must_use]
pub const fn next_version(known: Option<u64>, now_ms: u64) -> (u64, u64) {
    match known {
        Some(v) if v >= now_ms => dated(v + 1, now_ms),
        _ => dated(now_ms, now_ms),
    }
}

/// [`next_version`] with the highest version there can be now: after a device was revoked,
/// nothing that its key dates before the revocation can outrank it.
#[must_use]
pub const fn highest_version(known: Option<u64>, now_ms: u64) -> (u64, u64) {
    let highest = highest_at(now_ms / 1000);
    match known {
        Some(v) if v >= highest => dated(v + 1, now_ms),
        _ => dated(highest, now_ms),
    }
}

/// What the actor `fid` says of itself, as of `issued_at` (UTC UNIX seconds).
#[derive(Debug, Clone, PartialEq)]
pub struct ProfileStatement {
    /// All of it, as it was received.
    raw: Value,
    fid: Fid,
    session_id: SessionId,
    cert_serial: String,
    version: u64,
    issued_at: u64,
    profile: PersonaProfile,
}

#[derive(Deserialize)]
struct Known {
    context: String,
    fid: Fid,
    session_id: SessionId,
    cert_serial: String,
    version: u64,
    issued_at: u64,
    profile: PersonaProfile,
}

impl ProfileStatement {
    /// Builds a statement for the ID-Cert `cert_serial` of `session_id`; [`next_version`] has
    /// the version and the time.
    ///
    /// # Errors
    ///
    /// [`ProfileError::Malformed`] for a picture without a hash ([`picture::pin`]) or a version
    /// that is 0 or too high for `issued_at`.
    pub fn new(
        fid: &Fid,
        session_id: &SessionId,
        cert_serial: &Serial,
        version: u64,
        issued_at: u64,
        profile: &PersonaProfile,
    ) -> Result<Self, ProfileError> {
        Self::from_value(json!({
            "context": STATEMENT_CONTEXT,
            "fid": fid,
            "session_id": session_id,
            "cert_serial": cert_serial.to_decimal(),
            "version": version,
            "issued_at": issued_at,
            "profile": profile,
        }))
    }

    /// Reads a statement and keeps it as it is.
    ///
    /// # Errors
    ///
    /// [`ProfileError::Malformed`].
    pub fn from_value(raw: Value) -> Result<Self, ProfileError> {
        let known = Known::deserialize(&raw).map_err(malformed)?;
        if known.context != STATEMENT_CONTEXT {
            return Err(malformed("wrong context"));
        }
        if Serial::from_decimal(&known.cert_serial).is_none() {
            return Err(malformed("cert_serial"));
        }
        if known.version == 0 || known.version > highest_at(known.issued_at) {
            return Err(malformed("the version does not fit the time"));
        }
        let pictures = [known.profile.avatar(), known.profile.banner()];
        if !pictures.into_iter().flatten().all(picture::is_pinned) {
            return Err(malformed("a picture without its hash"));
        }
        Ok(Self {
            raw,
            fid: known.fid,
            session_id: known.session_id,
            cert_serial: known.cert_serial,
            version: known.version,
            issued_at: known.issued_at,
            profile: known.profile,
        })
    }

    /// The statement as it was received.
    #[must_use]
    pub const fn as_value(&self) -> &Value {
        &self.raw
    }

    /// The actor.
    #[must_use]
    pub const fn fid(&self) -> &Fid {
        &self.fid
    }

    /// The session whose key signs.
    #[must_use]
    pub const fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// The signing ID-Cert's serial number, in decimal.
    #[must_use]
    pub fn cert_serial(&self) -> &str {
        &self.cert_serial
    }

    /// The version; a later profile has a higher one.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// When it was made (UTC UNIX seconds).
    #[must_use]
    pub const fn issued_at(&self) -> u64 {
        self.issued_at
    }

    /// The fields. The pictures are references with a hash ([`picture`]).
    #[must_use]
    pub const fn profile(&self) -> &PersonaProfile {
        &self.profile
    }

    /// What the profile says besides, in fields that this version does not know.
    #[must_use]
    pub fn unknown_fields(&self) -> Map<String, Value> {
        let fields = self.raw["profile"].as_object().into_iter().flatten();
        fields
            .filter(|(name, _)| !KNOWN_FIELDS.contains(&name.as_str()))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect()
    }

    /// Takes over the [`Self::unknown_fields`] of the version before, so that they are not lost.
    #[must_use]
    pub fn with_unknown_fields(mut self, fields: Map<String, Value>) -> Self {
        if let Some(profile) = self.raw["profile"].as_object_mut() {
            for (name, value) in fields {
                profile.entry(name).or_insert(value);
            }
        }
        self
    }

    /// Checks that it was not issued in the future at `now` (seconds), beyond a few minutes of
    /// clock difference.
    ///
    /// # Errors
    ///
    /// [`ProfileError::InFuture`].
    pub const fn check_time(&self, now: u64) -> Result<(), ProfileError> {
        if self.issued_at > now.saturating_add(ISSUED_SKEW_SECS) {
            return Err(ProfileError::InFuture);
        }
        Ok(())
    }

    /// The SHA-256 of the signed bytes, in hex: tells two statements of one version apart.
    #[must_use]
    pub fn digest(&self) -> String {
        crate::encoding::hex_encode(&Sha256::digest(self.bytes().unwrap_or_default()))
    }

    fn bytes(&self) -> Result<Vec<u8>, ProfileError> {
        message::signing_bytes(&self.raw).map_err(malformed)
    }
}

/// A profile statement signed with the actor's identity key.
#[derive(Debug, Clone, PartialEq)]
pub struct SignedProfile {
    statement: ProfileStatement,
    signature: Signature,
}

#[derive(Serialize, Deserialize)]
struct Wire {
    statement: Value,
    signature: String,
}

impl SignedProfile {
    /// Signs `statement` with the session key named by it.
    ///
    /// # Errors
    ///
    /// [`ProfileError::Malformed`] if the statement cannot be canonicalised.
    pub fn sign(key: &SigningKey, statement: ProfileStatement) -> Result<Self, ProfileError> {
        let signature = message::sign_message(key, &statement.bytes()?);
        Ok(Self {
            statement,
            signature,
        })
    }

    /// Reads one from its JSON form. The signature is not checked.
    ///
    /// # Errors
    ///
    /// [`ProfileError::Malformed`], also for one over [`MAX_SIGNED_BYTES`].
    pub fn from_wire(value: &Value) -> Result<Self, ProfileError> {
        if value.to_string().len() > MAX_SIGNED_BYTES {
            return Err(malformed("too large"));
        }
        let wire = Wire::deserialize(value).map_err(malformed)?;
        let signature = URL_SAFE_NO_PAD.decode(&wire.signature).map_err(malformed)?;
        let read = Self {
            statement: ProfileStatement::from_value(wire.statement)?,
            signature: Signature::from_bytes(&signature).map_err(malformed)?,
        };
        read.statement.bytes()?;
        Ok(read)
    }

    /// The signed statement.
    #[must_use]
    pub const fn statement(&self) -> &ProfileStatement {
        &self.statement
    }

    /// Checks the signature against the key that was resolved for the statement's
    /// `(fid, session_id, cert_serial)`.
    ///
    /// # Errors
    ///
    /// [`ProfileError::BadSignature`].
    pub fn verify_key(&self, key: &VerifyingKey) -> Result<(), ProfileError> {
        let bytes = self.statement.bytes()?;
        key.verify(&bytes, &self.signature)
            .map_err(|_: KeyError| ProfileError::BadSignature)
    }
}

impl Serialize for SignedProfile {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        Wire {
            statement: self.statement.raw.clone(),
            signature: URL_SAFE_NO_PAD.encode(self.signature.to_bytes()),
        }
        .serialize(s)
    }
}
