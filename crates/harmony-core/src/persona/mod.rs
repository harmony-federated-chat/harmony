// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Personas (core §3.4 persona identifiers, §8 personas).
//!
//! A persona is a named view of an actor. The root persona (`root`) is the actor itself and is
//! present in every ID-Cert; the others (level 1 of the tree, §8.1) carry their own profile data
//! (§8.2) and have no keys of their own: the actor's session key signs for all of them.
//!
//! The pinned spec leaves four things open, and Harmony reads them as follows (see
//! `docs/spec-notes.md`):
//!
//! - **Persona data** is a [`PersonaProfile`] (display name, bio, avatar) that the actor's home
//!   server stores. It hands it out only to someone who holds the persona's [`PersonaSecret`]
//!   (§8.2), and answers "not found" for a wrong secret and for a persona that does not exist.
//! - **Persona certificate**: a [`PersonaCert`] is a statement "this key's actor presents itself
//!   as persona `pid` here, with this profile", signed with the actor's identity key
//!   (Ed25519 + ML-DSA-87) and judged through the actor's ID-Cert chain (§9.5) like any
//!   message. A persona has no ID-Cert of its own, because the root identity cannot be hidden
//!   (§8.1). The statement names a `scope`, so a certificate given to one community cannot be
//!   replayed in another, and it carries the profile data, so a verifier needs nothing from the
//!   home server and learns nothing about other personas.

use std::fmt;
use std::str::FromStr;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::certs::Serial;
use crate::fid::Fid;
use crate::keys::{KeyError, Signature, SigningKey, VerifyingKey};
use crate::message::{
    self, Evidence, MessageError, Purpose, SignedMessage, Verification, VerificationState,
};
use crate::session_id::SessionId;

#[cfg(test)]
mod tests;

/// Longest persona ID (core §3.4).
pub const MAX_PERSONA_ID_LEN: usize = 20;
/// Longest display name, in characters: the same as a chat display name.
pub const MAX_DISPLAY_NAME: usize = 32;
/// Longest biography, in characters.
pub const MAX_BIO: usize = 256;
/// Longest avatar reference, in characters.
pub const MAX_AVATAR: usize = 64;
/// Longest banner reference, in characters.
pub const MAX_BANNER: usize = 64;
/// How long a persona certificate lasts at most, in seconds (chat spec §2.11.4): 30 days.
pub const MAX_LIFETIME_SECS: u64 = 30 * 24 * 3600;
/// The lifetime clients give new persona certificates, in seconds: 14 days.
pub const DEFAULT_LIFETIME_SECS: u64 = 14 * 24 * 3600;
/// How far in the future an `issued_at` may lie, in seconds, to allow for clock differences.
pub const ISSUED_SKEW_SECS: u64 = 5 * 60;
/// Most personas one actor has besides the root.
pub const MAX_PERSONAS: usize = 20;
/// The `context` value of a persona statement.
pub const STATEMENT_CONTEXT: &str = "harmony.persona.v0";

/// Reasons text is not a persona ID, reference, profile or secret.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PersonaError {
    /// The persona ID is empty or longer than 20 characters.
    #[error("a persona ID has 1 to 20 characters")]
    BadLength,
    /// The persona ID has a character outside `[a-z0-9._%+-]`.
    #[error("invalid character {0:?} in persona ID")]
    BadChar(char),
    /// The text is not `@<pid>:<fid>` or `@<fid>`.
    #[error("not a persona reference: {0}")]
    BadReference(String),
    /// A profile field is empty, too long or has the wrong shape.
    #[error("invalid {0}")]
    BadProfile(&'static str),
    /// The root persona cannot have a certificate.
    #[error("the root persona has no certificate")]
    RootCert,
    /// A persona secret is malformed.
    #[error("malformed persona secret")]
    BadSecret,
    /// The statement cannot be canonicalised.
    #[error("cannot encode the statement: {0}")]
    Encode(String),
    /// The signature does not verify.
    #[error("the persona certificate's signature does not verify")]
    BadSignature,
    /// The certificate's `expires_at` has passed.
    #[error("the persona certificate has expired")]
    Expired,
    /// The certificate's `issued_at` is in the future.
    #[error("the persona certificate is not valid yet")]
    NotYetValid,
    /// The certificate lasts longer than 30 days.
    #[error("the persona certificate's lifetime is too long")]
    LifetimeTooLong,
}

/// A persona ID: 1 to 20 characters of `[a-z0-9._%+-]` (core §3.4). Case-insensitive on input,
/// stored in lower case.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PersonaId(String);

impl PersonaId {
    /// The ID of the root identity, `root`.
    #[must_use]
    pub fn root() -> Self {
        Self("root".to_owned())
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this is `root`, which identifies the actor itself and cannot be created or deleted.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.0 == "root"
    }
}

impl FromStr for PersonaId {
    type Err = PersonaError;

    fn from_str(s: &str) -> Result<Self, PersonaError> {
        let lower = s.to_ascii_lowercase();
        if lower.is_empty() || lower.chars().count() > MAX_PERSONA_ID_LEN {
            return Err(PersonaError::BadLength);
        }
        if let Some(c) = lower.chars().find(|c| {
            !(c.is_ascii_lowercase()
                || c.is_ascii_digit()
                || matches!(c, '.' | '_' | '%' | '+' | '-'))
        }) {
            return Err(PersonaError::BadChar(c));
        }
        Ok(Self(lower))
    }
}

impl fmt::Display for PersonaId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for PersonaId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for PersonaId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// A persona of an actor: `@<pid>:<fid>`. `@<fid>` is the same as `@root:<fid>` (core §3.4).
///
/// ```
/// let r: harmony_core::persona::PersonaRef = "@work:xenia@example.com".parse()?;
/// assert_eq!(r.pid().as_str(), "work");
/// assert_eq!("@xenia@example.com".parse::<harmony_core::persona::PersonaRef>()?.pid().as_str(), "root");
/// # Ok::<(), harmony_core::persona::PersonaError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PersonaRef {
    pid: PersonaId,
    fid: Fid,
}

impl PersonaRef {
    /// Builds a reference.
    #[must_use]
    pub const fn new(pid: PersonaId, fid: Fid) -> Self {
        Self { pid, fid }
    }

    /// The persona ID.
    #[must_use]
    pub const fn pid(&self) -> &PersonaId {
        &self.pid
    }

    /// The actor.
    #[must_use]
    pub const fn fid(&self) -> &Fid {
        &self.fid
    }
}

impl FromStr for PersonaRef {
    type Err = PersonaError;

    fn from_str(s: &str) -> Result<Self, PersonaError> {
        let bad = || PersonaError::BadReference(s.to_owned());
        let rest = s.strip_prefix('@').ok_or_else(bad)?;
        // A persona ID has no '@', so an '@' before the first ':' means the sugar form
        // `@local@domain[:port]`; the ':' of a port comes after the domain's '@'.
        let (pid, fid) = match (rest.find('@'), rest.find(':')) {
            (Some(at), Some(colon)) if colon < at => {
                (rest[..colon].parse()?, rest[colon + 1..].parse())
            }
            (Some(_), _) => (PersonaId::root(), rest.parse()),
            _ => return Err(bad()),
        };
        Ok(Self {
            pid,
            fid: fid.map_err(|_| bad())?,
        })
    }
}

impl fmt::Display for PersonaRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.pid.is_root() {
            write!(f, "@{}", self.fid)
        } else {
            write!(f, "@{}:{}", self.pid, self.fid)
        }
    }
}

/// Persona data (core §8.2) as Harmony's chat shows it: display name, bio, avatar and banner.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawProfile")]
pub struct PersonaProfile {
    display_name: Option<String>,
    bio: Option<String>,
    avatar: Option<String>,
    banner: Option<String>,
}

#[derive(Deserialize)]
struct RawProfile {
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    bio: Option<String>,
    #[serde(default)]
    avatar: Option<String>,
    #[serde(default)]
    banner: Option<String>,
}

impl TryFrom<RawProfile> for PersonaProfile {
    type Error = PersonaError;

    fn try_from(raw: RawProfile) -> Result<Self, PersonaError> {
        Self::new(raw.display_name, raw.bio, raw.avatar, raw.banner)
    }
}

fn field(
    name: &'static str,
    value: Option<String>,
    max: usize,
    newlines: bool,
) -> Result<Option<String>, PersonaError> {
    let Some(value) = value else { return Ok(None) };
    let value = value.trim();
    if value.is_empty()
        || value.chars().count() > max
        || value
            .chars()
            .any(|c| c.is_control() && !(newlines && c == '\n'))
    {
        return Err(PersonaError::BadProfile(name));
    }
    Ok(Some(value.to_owned()))
}

impl PersonaProfile {
    /// Checks and trims the fields: the display name has 1 to 32 characters, the bio 1 to 256
    /// (line breaks allowed), the avatar and the banner (image references of the provider) 1 to
    /// 64; `None` leaves a field unset.
    ///
    /// # Errors
    ///
    /// [`PersonaError::BadProfile`] naming the field.
    pub fn new(
        display_name: Option<String>,
        bio: Option<String>,
        avatar: Option<String>,
        banner: Option<String>,
    ) -> Result<Self, PersonaError> {
        Ok(Self {
            display_name: field("display_name", display_name, MAX_DISPLAY_NAME, false)?,
            bio: field("bio", bio, MAX_BIO, true)?,
            avatar: field("avatar", avatar, MAX_AVATAR, false)?,
            banner: field("banner", banner, MAX_BANNER, false)?,
        })
    }

    /// The display name.
    #[must_use]
    pub fn display_name(&self) -> Option<&str> {
        self.display_name.as_deref()
    }

    /// The biography.
    #[must_use]
    pub fn bio(&self) -> Option<&str> {
        self.bio.as_deref()
    }

    /// The avatar reference.
    #[must_use]
    pub fn avatar(&self) -> Option<&str> {
        self.avatar.as_deref()
    }

    /// The banner reference.
    #[must_use]
    pub fn banner(&self) -> Option<&str> {
        self.banner.as_deref()
    }
}

/// The secret that proves a requester may know a persona (core §8.2). It only makes personas
/// impossible to guess ("not quite fully public"), so the server keeps a SHA-256 hash of it.
#[derive(Clone, PartialEq, Eq)]
pub struct PersonaSecret(String);

impl PersonaSecret {
    /// 32 random bytes, as 43 characters of unpadded base64url.
    pub fn generate(rng: &mut (impl CryptoRngCore + ?Sized)) -> Self {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        Self(URL_SAFE_NO_PAD.encode(bytes))
    }

    /// The text to hand to the people who may see the persona.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// The hash the server stores: lowercase hex SHA-256.
    #[must_use]
    pub fn hash(&self) -> String {
        crate::encoding::hex_encode(&Sha256::digest(self.0.as_bytes()))
    }

    /// Whether this secret has the stored hash (constant time).
    #[must_use]
    pub fn matches_hash(&self, stored: &str) -> bool {
        let ours = self.hash();
        let (a, b) = (ours.as_bytes(), stored.as_bytes());
        a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
}

impl FromStr for PersonaSecret {
    type Err = PersonaError;

    fn from_str(s: &str) -> Result<Self, PersonaError> {
        match URL_SAFE_NO_PAD.decode(s) {
            Ok(bytes) if bytes.len() == 32 && s.len() == 43 => Ok(Self(s.to_owned())),
            _ => Err(PersonaError::BadSecret),
        }
    }
}

impl fmt::Debug for PersonaSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PersonaSecret(..)")
    }
}

/// What a [`PersonaCert`] says: the actor's session presents itself as `pid` in `scope`, with
/// this profile, as of `issued_at` and until `expires_at` (UTC UNIX seconds).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawStatement")]
pub struct PersonaStatement {
    context: String,
    fid: Fid,
    pid: PersonaId,
    session_id: SessionId,
    cert_serial: String,
    scope: String,
    profile: PersonaProfile,
    issued_at: u64,
    expires_at: u64,
}

#[derive(Deserialize)]
struct RawStatement {
    context: String,
    fid: Fid,
    pid: PersonaId,
    session_id: SessionId,
    cert_serial: String,
    scope: String,
    profile: PersonaProfile,
    issued_at: u64,
    expires_at: u64,
}

impl TryFrom<RawStatement> for PersonaStatement {
    type Error = String;

    fn try_from(raw: RawStatement) -> Result<Self, String> {
        if raw.context != STATEMENT_CONTEXT {
            return Err("wrong context".to_owned());
        }
        if raw.pid.is_root() {
            return Err(PersonaError::RootCert.to_string());
        }
        if Serial::from_decimal(&raw.cert_serial).is_none() {
            return Err("malformed cert_serial".to_owned());
        }
        if raw.scope.is_empty() || raw.scope.len() > 128 {
            return Err("malformed scope".to_owned());
        }
        if raw.expires_at <= raw.issued_at {
            return Err("expires_at is not after issued_at".to_owned());
        }
        Ok(Self {
            context: raw.context,
            fid: raw.fid,
            pid: raw.pid,
            session_id: raw.session_id,
            cert_serial: raw.cert_serial,
            scope: raw.scope,
            profile: raw.profile,
            issued_at: raw.issued_at,
            expires_at: raw.expires_at,
        })
    }
}

impl PersonaStatement {
    /// Builds a statement for the ID-Cert `cert_serial` of `session_id`.
    ///
    /// # Errors
    ///
    /// [`PersonaError::RootCert`] for the root persona, and [`PersonaError::BadProfile`] for an
    /// empty or oversized `scope` (1 to 128 characters) or an `expires_at` that is not after
    /// `issued_at`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        fid: Fid,
        pid: PersonaId,
        session_id: SessionId,
        cert_serial: &Serial,
        scope: &str,
        profile: PersonaProfile,
        issued_at: u64,
        expires_at: u64,
    ) -> Result<Self, PersonaError> {
        if pid.is_root() {
            return Err(PersonaError::RootCert);
        }
        if scope.is_empty() || scope.len() > 128 {
            return Err(PersonaError::BadProfile("scope"));
        }
        if expires_at <= issued_at {
            return Err(PersonaError::BadProfile("expires_at"));
        }
        Ok(Self {
            context: STATEMENT_CONTEXT.to_owned(),
            fid,
            pid,
            session_id,
            cert_serial: cert_serial.to_decimal(),
            scope: scope.to_owned(),
            profile,
            issued_at,
            expires_at,
        })
    }

    /// The actor.
    #[must_use]
    pub const fn fid(&self) -> &Fid {
        &self.fid
    }

    /// The persona.
    #[must_use]
    pub const fn pid(&self) -> &PersonaId {
        &self.pid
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

    /// Where the statement applies, for example `chat:<community id>`.
    #[must_use]
    pub fn scope(&self) -> &str {
        &self.scope
    }

    /// The persona's profile data in that scope.
    #[must_use]
    pub const fn profile(&self) -> &PersonaProfile {
        &self.profile
    }

    /// When it was made.
    #[must_use]
    pub const fn issued_at(&self) -> u64 {
        self.issued_at
    }

    /// When it ends (UTC UNIX seconds).
    #[must_use]
    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Checks the time rules of chat spec §2.11.4 at `now`: not issued in the future (beyond a
    /// few minutes of clock difference), not expired, and not longer-lived than 30 days.
    ///
    /// # Errors
    ///
    /// [`PersonaError::NotYetValid`], [`PersonaError::Expired`] or
    /// [`PersonaError::LifetimeTooLong`].
    pub const fn check_validity(&self, now: u64) -> Result<(), PersonaError> {
        if self.issued_at > now.saturating_add(ISSUED_SKEW_SECS) {
            Err(PersonaError::NotYetValid)
        } else if self.expires_at - self.issued_at > MAX_LIFETIME_SECS {
            Err(PersonaError::LifetimeTooLong)
        } else if self.expires_at <= now {
            Err(PersonaError::Expired)
        } else {
            Ok(())
        }
    }

    /// Whether half of the lifetime is spent (or all of it): time for a client to issue a new
    /// certificate (§2.11.4).
    #[must_use]
    pub const fn due_for_renewal(&self, now: u64) -> bool {
        now >= self.issued_at + (self.expires_at - self.issued_at) / 2
    }

    fn bytes(&self) -> Result<Vec<u8>, PersonaError> {
        message::signing_bytes(self).map_err(|e: MessageError| PersonaError::Encode(e.to_string()))
    }
}

/// A persona statement signed with the actor's identity key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonaCert {
    statement: PersonaStatement,
    signature: Signature,
}

impl PersonaCert {
    /// Signs `statement` with the session key named by it.
    ///
    /// # Errors
    ///
    /// [`PersonaError::Encode`] if the statement cannot be canonicalised.
    pub fn sign(key: &SigningKey, statement: PersonaStatement) -> Result<Self, PersonaError> {
        let signature = message::sign_message(key, &statement.bytes()?);
        Ok(Self {
            statement,
            signature,
        })
    }

    /// The signed statement.
    #[must_use]
    pub const fn statement(&self) -> &PersonaStatement {
        &self.statement
    }

    /// The signature.
    #[must_use]
    pub const fn signature(&self) -> &Signature {
        &self.signature
    }

    /// Checks the signature against a key a verifier resolved for the statement's
    /// `(fid, session_id, cert_serial)`, as a host does through its certificate store.
    ///
    /// # Errors
    ///
    /// [`PersonaError::BadSignature`].
    pub fn verify_key(&self, key: &VerifyingKey) -> Result<(), PersonaError> {
        let bytes = self.statement.bytes()?;
        key.verify(&bytes, &self.signature)
            .map_err(|_: KeyError| PersonaError::BadSignature)
    }

    /// Judges the certificate through the actor's certificate chain like a message signed at
    /// `issued_at` (core §9.5.3): any state but `currentVerified` (or `historicallyVerified`
    /// for an old one) means it must not be trusted.
    #[must_use]
    pub fn verify(&self, evidence: &Evidence<'_>, purpose: Purpose, now: u64) -> Verification {
        let Ok(bytes) = self.statement.bytes() else {
            return Verification {
                state: VerificationState::Rejected,
                reason: message::Reason::BadSignature,
            };
        };
        let Some(serial) = Serial::from_decimal(&self.statement.cert_serial) else {
            return Verification {
                state: VerificationState::Rejected,
                reason: message::Reason::SenderMismatch,
            };
        };
        message::verify_message(
            &SignedMessage {
                content: &bytes,
                signature: &self.signature,
                sender: &self.statement.fid,
                cert_serial: &serial,
                signing_time: self.statement.issued_at,
            },
            evidence,
            purpose,
            now,
        )
    }
}

#[derive(Serialize, Deserialize)]
struct WireCert {
    statement: PersonaStatement,
    signature: String,
}

impl Serialize for PersonaCert {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        WireCert {
            statement: self.statement.clone(),
            signature: URL_SAFE_NO_PAD.encode(self.signature.to_bytes()),
        }
        .serialize(s)
    }
}

impl<'de> Deserialize<'de> for PersonaCert {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let wire = WireCert::deserialize(d)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(&wire.signature)
            .map_err(serde::de::Error::custom)?;
        Ok(Self {
            statement: wire.statement,
            signature: Signature::from_bytes(&bytes).map_err(serde::de::Error::custom)?,
        })
    }
}
