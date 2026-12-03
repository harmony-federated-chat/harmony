// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Message signing, verification and verification states (core §9.4, §9.5).
//!
//! polyproto only requires that every message carries a signature by the
//! sending session's identity key; the message format is up to extensions.
//! This module therefore signs and verifies *bytes* (use [`signing_bytes`] for
//! JSON), and judges them against the sender's certificate chain: the actor's
//! ID-Cert, the home server's ID-Cert and, for current verification, the
//! cache validity information of §9.7.1.
//!
//! The functions here are pure. Fetching certificates, caching them and the
//! retry sequence of §9.6 are the caller's job: [`CertSource`] is the
//! synchronous interface through which a caller hands over what it resolved.

use serde::Serialize;

use crate::canonical_json::CanonicalJsonError;
use crate::certs::{CertError, IdCert, Serial};
use crate::fid::Fid;
use crate::keys::{KeyError, Signature, SigningKey};

mod cache;
#[cfg(test)]
mod tests;

pub use cache::CacheValidity;

/// Errors from signing messages and checking cache validity information.
#[derive(Debug, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum MessageError {
    /// The content cannot be serialised as canonical JSON.
    #[error("cannot canonicalize message: {0}")]
    Canonical(#[from] CanonicalJsonError),
    /// `cacheSignature` is not valid for the certificate.
    #[error("cache validity signature does not verify")]
    CacheSignature(#[source] KeyError),
}

/// The canonical bytes of a JSON message: its JCS encoding (core §4.5). Sign
/// and verify these, never a different encoding of the same data.
///
/// # Errors
///
/// [`MessageError::Canonical`] if `content` is not valid I-JSON.
pub fn signing_bytes<T: Serialize>(content: &T) -> Result<Vec<u8>, MessageError> {
    Ok(crate::canonical_json::to_vec(content)?)
}

/// Signs message bytes with the session's identity key (core §9.4).
#[must_use]
pub fn sign_message(key: &SigningKey, content: &[u8]) -> Signature {
    key.sign(content)
}

/// Signs the canonical JSON encoding of `content`; the bytes to send are
/// [`signing_bytes`].
///
/// # Errors
///
/// As [`signing_bytes`].
pub fn sign_json<T: Serialize>(key: &SigningKey, content: &T) -> Result<Signature, MessageError> {
    Ok(key.sign(&signing_bytes(content)?))
}

/// The verification states of core §9.5.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum VerificationState {
    /// Signature, certificates and freshness all check out; normal
    /// authorization rules apply.
    CurrentVerified,
    /// The message verifies for its signing time, but current freshness or
    /// revocation status could not be established. Display only.
    HistoricallyVerified,
    /// Accepted by a foreign server under the availability profile while
    /// evidence was missing. [`verify_message`] never returns it: only the
    /// accepting server assigns it, at acceptance (§11.4).
    DegradedContinuity,
    /// Required evidence is absent, malformed, expired for the action or
    /// does not verify.
    Rejected,
    /// A valid revocation covers the certificate at the applicable time.
    Revoked,
}

impl VerificationState {
    /// The state's name as the spec writes it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CurrentVerified => "currentVerified",
            Self::HistoricallyVerified => "historicallyVerified",
            Self::DegradedContinuity => "degradedContinuity",
            Self::Rejected => "rejected",
            Self::Revoked => "revoked",
        }
    }

    /// Whether content in this state may authorize a new message, token,
    /// membership or sensitive action: only `currentVerified`.
    #[must_use]
    pub const fn authorizes_new_actions(self) -> bool {
        matches!(self, Self::CurrentVerified)
    }

    /// Whether a server may relay content in this state to actors or other
    /// servers. `rejected` is never relayed; relaying `degradedContinuity`
    /// depends on the p2 extension (§9.5.3), so it is not allowed here.
    #[must_use]
    pub const fn relayable(self) -> bool {
        matches!(self, Self::CurrentVerified | Self::HistoricallyVerified)
    }
}

/// Why a message got its state.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reason {
    /// Everything verified.
    Verified,
    /// The home server's certificate is not valid at the checked time.
    HomeServerCert(CertError),
    /// The actor's certificate does not verify against the home server's
    /// certificate at the checked time.
    ActorCert(CertError),
    /// The certificate does not belong to the claimed sender or serial.
    SenderMismatch,
    /// The message signature does not verify with the certificate's key.
    BadSignature,
    /// No cache validity information is available.
    NoCacheValidity,
    /// The cache validity information is not signed by the home server.
    CacheSignatureInvalid,
    /// The cache window does not cover the time that matters.
    CacheDoesNotCover,
    /// The certificate was invalidated at this time, which covers the
    /// applicable time.
    InvalidatedAt(u64),
    /// The certificate was invalidated at this time, after the message was
    /// signed.
    InvalidatedLater(u64),
    /// The certificate verified at the signing time but no longer does.
    CertNoLongerValid(CertError),
}

/// A state and the reason for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    /// The verification state (§9.5.3).
    pub state: VerificationState,
    /// Why.
    pub reason: Reason,
}

/// What is being judged: a new action or an existing message (§9.5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// Accepting a message now (for example a host receiving an envelope).
    /// Certificates and cache validity must hold at the evaluation time.
    NewAction,
    /// Displaying a message that was accepted before. Evidence is judged at
    /// the signing time; failing freshness only downgrades it to
    /// `historicallyVerified`.
    ExistingMessage,
}

/// A signed message and the claims made about it.
#[derive(Debug, Clone, Copy)]
pub struct SignedMessage<'a> {
    /// The signed bytes.
    pub content: &'a [u8],
    /// The signature.
    pub signature: &'a Signature,
    /// The federation ID of the sender.
    pub sender: &'a Fid,
    /// The serial number of the sender's ID-Cert that signed.
    pub cert_serial: &'a Serial,
    /// When the message was signed, as UTC UNIX seconds. The caller
    /// establishes this (for example from the message's timestamp).
    pub signing_time: u64,
}

/// The certificates and information a verifier resolved.
#[derive(Debug, Clone, Copy)]
pub struct Evidence<'a> {
    /// The actor's ID-Cert.
    pub actor_cert: &'a IdCert,
    /// The actor's home server's ID-Cert, valid at the signing time.
    pub home_server_cert: &'a IdCert,
    /// The home server's cache validity information for the actor's cert.
    pub cache: Option<&'a CacheValidity>,
}

/// Verifies a message and assigns its §9.5.3 state. `now` is the evaluation
/// time.
///
/// Whatever the purpose, the signature must verify with the actor's key; the
/// actor's cert must verify against the home server's at the signing time
/// and belong to the claimed sender; otherwise the state is `rejected`.
/// After that, with `A` the applicable time (`now` for
/// [`Purpose::NewAction`], the signing time for
/// [`Purpose::ExistingMessage`]):
///
/// 1. Cache validity information whose signature fails is `rejected`.
/// 2. If it records an invalidation at or before `A`: `revoked`.
/// 3. If the evidence is missing, does not cover `A`, the certificates no
///    longer verify at `now`, or the certificate was invalidated between the
///    signing time and `now`: `rejected` for a new action,
///    `historicallyVerified` for an existing message.
/// 4. Otherwise `currentVerified`.
#[must_use]
pub fn verify_message(
    message: &SignedMessage<'_>,
    evidence: &Evidence<'_>,
    purpose: Purpose,
    now: u64,
) -> Verification {
    let at = message.signing_time;
    let home = evidence.home_server_cert;
    let actor = evidence.actor_cert;
    let reject = |reason| Verification {
        state: VerificationState::Rejected,
        reason,
    };

    // What the message needs to be a message at all: certificates valid
    // when it was signed, belonging to the sender, and a good signature.
    if let Err(e) = home.verify_self_signed(at) {
        return reject(Reason::HomeServerCert(e));
    }
    if let Err(e) = actor.verify(home, at) {
        return reject(Reason::ActorCert(e));
    }
    if actor.fid() != Some(message.sender) || actor.serial() != message.cert_serial {
        return reject(Reason::SenderMismatch);
    }
    if actor
        .public_key()
        .verify(message.content, message.signature)
        .is_err()
    {
        return reject(Reason::BadSignature);
    }

    // What is lacking for the message to be current: a new action cannot
    // go on, an old message is still shown as historical.
    let lacking = |reason| match purpose {
        Purpose::NewAction => reject(reason),
        Purpose::ExistingMessage => Verification {
            state: VerificationState::HistoricallyVerified,
            reason,
        },
    };
    let applicable = match purpose {
        Purpose::NewAction => now,
        Purpose::ExistingMessage => at,
    };
    let Some(cache) = evidence.cache else {
        return lacking(Reason::NoCacheValidity);
    };
    if cache.verify(actor, home).is_err() {
        return reject(Reason::CacheSignatureInvalid);
    }
    if let Some(t) = cache.invalidated_at {
        if t <= applicable {
            return Verification {
                state: VerificationState::Revoked,
                reason: Reason::InvalidatedAt(t),
            };
        }
        if t <= now {
            return lacking(Reason::InvalidatedLater(t));
        }
    }
    let still_valid = home
        .verify_self_signed(now)
        .map_err(Reason::HomeServerCert)
        .and_then(|()| actor.verify(home, now).map_err(Reason::ActorCert));
    if let Err(reason) = still_valid {
        return match (purpose, reason) {
            (Purpose::NewAction, reason) => reject(reason),
            (Purpose::ExistingMessage, Reason::HomeServerCert(e) | Reason::ActorCert(e)) => {
                lacking(Reason::CertNoLongerValid(e))
            }
            (Purpose::ExistingMessage, reason) => lacking(reason),
        };
    }
    if !cache.covers(applicable) {
        return lacking(Reason::CacheDoesNotCover);
    }
    Verification {
        state: VerificationState::CurrentVerified,
        reason: Reason::Verified,
    }
}

/// The §9.5.3 state of an actor certificate right now, without a message: what
/// a host asks before it lets a device act (a key trial, a signed write). It is
/// [`verify_message`] for a new action minus the signature, so the checks
/// and their order are the same: the cache validity information must be
/// signed by the home server, must not record an invalidation at or before
/// `now`, must cover `now`, and both certificates must verify at `now`.
/// Anything short of that is `rejected`, and an invalidation is `revoked`.
#[must_use]
pub fn certificate_status(
    actor_cert: &IdCert,
    home_server_cert: &IdCert,
    cache: Option<&CacheValidity>,
    now: u64,
) -> Verification {
    let reject = |reason| Verification {
        state: VerificationState::Rejected,
        reason,
    };
    let Some(cache) = cache else {
        return reject(Reason::NoCacheValidity);
    };
    if cache.verify(actor_cert, home_server_cert).is_err() {
        return reject(Reason::CacheSignatureInvalid);
    }
    if let Some(t) = cache.invalidated_at
        && t <= now
    {
        return Verification {
            state: VerificationState::Revoked,
            reason: Reason::InvalidatedAt(t),
        };
    }
    if let Err(e) = home_server_cert.verify_self_signed(now) {
        return reject(Reason::HomeServerCert(e));
    }
    if let Err(e) = actor_cert.verify(home_server_cert, now) {
        return reject(Reason::ActorCert(e));
    }
    if !cache.covers(now) {
        return reject(Reason::CacheDoesNotCover);
    }
    Verification {
        state: VerificationState::CurrentVerified,
        reason: Reason::Verified,
    }
}

/// The evidence a [`CertSource`] has for one actor certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActorEvidence {
    /// The ID-Cert.
    pub cert: IdCert,
    /// Its cache validity information, if known.
    pub cache: Option<CacheValidity>,
}

/// Where a verifier gets certificates from: its cache, filled by the caller
/// after resolving them over the network (§9.6). Implementations do no I/O
/// here, so a miss means "not resolved yet".
pub trait CertSource {
    /// The ID-Cert with `serial` of `fid`, and its cache validity
    /// information.
    fn actor_evidence(&self, fid: &Fid, serial: &Serial) -> Option<ActorEvidence>;

    /// The ID-Cert of the home server for `domain` that was valid at `time`.
    fn home_server_cert(&self, domain: &str, time: u64) -> Option<IdCert>;
}

/// What a [`CertSource`] could not provide. The caller fetches it (§9.6:
/// Server B first, then the home server) and tries again; once retries are
/// exhausted the message is `rejected` for new actions and may be shown as
/// historical if it verifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MissingEvidence {
    /// The sender's ID-Cert is not known.
    #[error("the sender's ID-Cert is not available")]
    ActorCert,
    /// The home server's ID-Cert is not known.
    #[error("the home server's ID-Cert is not available")]
    HomeServerCert,
}

/// Resolves the evidence for `message` from `source` and runs
/// [`verify_message`].
///
/// # Errors
///
/// [`MissingEvidence`] if the source lacks a certificate.
pub fn verify_message_with(
    source: &impl CertSource,
    message: &SignedMessage<'_>,
    purpose: Purpose,
    now: u64,
) -> Result<Verification, MissingEvidence> {
    let actor = source
        .actor_evidence(message.sender, message.cert_serial)
        .ok_or(MissingEvidence::ActorCert)?;
    let home = source
        .home_server_cert(message.sender.domain(), message.signing_time)
        .ok_or(MissingEvidence::HomeServerCert)?;
    let evidence = Evidence {
        actor_cert: &actor.cert,
        home_server_cert: &home,
        cache: actor.cache.as_ref(),
    };
    Ok(verify_message(message, &evidence, purpose, now))
}

/// An in-memory [`CertSource`], for caches and tests.
#[derive(Debug, Clone, Default)]
pub struct CertStore {
    actors: Vec<(Fid, ActorEvidence)>,
    servers: Vec<(String, IdCert)>,
}

impl CertStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or replaces an actor certificate (matched by FID and serial).
    pub fn insert_actor(&mut self, fid: Fid, evidence: ActorEvidence) {
        let serial = evidence.cert.serial().clone();
        self.actors
            .retain(|(f, e)| !(f == &fid && e.cert.serial() == &serial));
        self.actors.push((fid, evidence));
    }

    /// Adds a home server certificate for `domain`; several can be held for
    /// key changes (§9.3).
    pub fn insert_home_server(&mut self, domain: &str, cert: IdCert) {
        self.servers.push((domain.to_ascii_lowercase(), cert));
    }
}

impl CertSource for CertStore {
    fn actor_evidence(&self, fid: &Fid, serial: &Serial) -> Option<ActorEvidence> {
        self.actors
            .iter()
            .find(|(f, e)| f == fid && e.cert.serial() == serial)
            .map(|(_, e)| e.clone())
    }

    fn home_server_cert(&self, domain: &str, time: u64) -> Option<IdCert> {
        let domain = domain.to_ascii_lowercase();
        self.servers
            .iter()
            .find(|(d, c)| *d == domain && c.validity().check_at(time).is_ok())
            .map(|(_, c)| c.clone())
    }
}

/// Reasons an unsigned message is not admitted (core §9.5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ExternalError {
    /// The p2 extension does not explicitly allow unsigned messages, so
    /// servers and clients MUST reject them.
    #[error("the extension does not allow external messages")]
    NotAllowed,
    /// The message is not a JSON object, so it cannot carry `external`.
    #[error("an external message must be a JSON object")]
    NotAnObject,
}

/// Prepares an unsigned message from another federation protocol for
/// forwarding to clients: sets `external` to `true` (core §9.5.2), replacing
/// any value the foreign side put there.
///
/// # Errors
///
/// [`ExternalError::NotAllowed`] unless `extension_allows_external`, and
/// [`ExternalError::NotAnObject`] for anything but a JSON object.
pub fn mark_external(
    extension_allows_external: bool,
    message: &mut serde_json::Value,
) -> Result<(), ExternalError> {
    if !extension_allows_external {
        return Err(ExternalError::NotAllowed);
    }
    message
        .as_object_mut()
        .ok_or(ExternalError::NotAnObject)?
        .insert("external".to_owned(), serde_json::Value::Bool(true));
    Ok(())
}

/// Whether a message object carries `"external": true`. Clients show such
/// messages as unsigned, distinguishable at first glance.
#[must_use]
pub fn is_external(message: &serde_json::Value) -> bool {
    message.get("external") == Some(&serde_json::Value::Bool(true))
}
