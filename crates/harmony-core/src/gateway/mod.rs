// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Gateway payloads, opcodes and close codes (core §5.3 and §10).
//!
//! Every gateway message is an [`Envelope`] (`n`, `op`, `d`, `s`, core §10.7.1).
//! [`ClientPayload`] and [`ServerPayload`] give the messages of the `core`
//! namespace one strictly typed variant per opcode of §10.7; messages of other
//! namespaces stay untyped envelopes ([`ClientPayload::Extension`]), because
//! their opcodes are defined by the extension.
//!
//! The transport is WebSocket text frames holding one JSON envelope each. This
//! module has no I/O.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::DeserializeOwned};
use serde_json::Value;

use crate::{
    certs::{IdCert, Serial},
    keys::{Signature, SigningKey},
    namespace::Namespace,
};

/// The ASCII-PEM encoding of an ID-Cert, as carried by gateway events.
///
/// TODO(m1b-certs): replace by `IdCert` once the certificate types are merged.
/// Until then the PEM text is carried unparsed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CertPem(pub String);

/// The namespace context `n` of a payload (core §10.7.1.1).
///
/// The `core` namespace is written as the bare string `core` on the wire;
/// other namespaces are URIs (core §3.5).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum GatewayNamespace {
    /// The `core` namespace.
    Core,
    /// An extension namespace.
    Extension(Namespace),
}

impl GatewayNamespace {
    /// The wire form of the namespace.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Core => "core",
            Self::Extension(ns) => ns.as_str(),
        }
    }
}

impl fmt::Display for GatewayNamespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for GatewayNamespace {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for GatewayNamespace {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        if s == "core" {
            return Ok(Self::Core);
        }
        s.parse()
            .map(Self::Extension)
            .map_err(serde::de::Error::custom)
    }
}

/// Keeps a present `d: null` distinct from an absent `d`.
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

/// The common structure of every gateway payload (core §10.7.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    /// Namespace context.
    pub n: GatewayNamespace,
    /// Opcode, defined by the namespace.
    pub op: u16,
    /// Event data. Absent for some events (heartbeat ACK).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub d: Option<Value>,
    /// Sequence number, present on events sent by the server (never sent to it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s: Option<u64>,
}

impl Envelope {
    /// An envelope without a sequence number.
    #[must_use]
    pub fn new(n: GatewayNamespace, op: u16, d: Option<Value>) -> Self {
        Self { n, op, d, s: None }
    }

    /// An extension-namespace envelope carrying `d`.
    ///
    /// # Panics
    ///
    /// Panics if `d` cannot be represented as JSON.
    #[must_use]
    pub fn extension<T: Serialize>(n: Namespace, op: u16, d: &T) -> Self {
        let d = serde_json::to_value(d).expect("payload is representable as JSON");
        Self::new(GatewayNamespace::Extension(n), op, Some(d))
    }
}

/// The opcodes of the `core` namespace (core §10.7.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum Opcode {
    /// Keep alive (actor send).
    Heartbeat = 0,
    /// Received upon establishing a connection.
    Hello = 1,
    /// Identify to the server.
    Identify = 2,
    /// A new session was created.
    NewSession = 3,
    /// An actor certificate was invalidated.
    ActorCertificateInvalidation = 4,
    /// Request replay after reconnecting.
    Resume = 5,
    /// The server certificate changed.
    ServerCertificateChange = 6,
    /// Acknowledgement of a heartbeat.
    HeartbeatAck = 7,
    /// Open or close a service channel.
    ServiceChannel = 8,
    /// Acknowledgement of a service channel event.
    ServiceChannelAck = 9,
    /// Replayed events.
    Resumed = 10,
    /// The server requests a heartbeat.
    HeartbeatRequest = 11,
    /// Acknowledgement of a successful identification.
    IdentifyAck = 12,
    /// The session entered or left continuity mode.
    ContinuityModeChange = 13,
}

impl Opcode {
    /// The opcode for a wire number, if the `core` namespace defines it.
    #[must_use]
    pub const fn from_u16(n: u16) -> Option<Self> {
        Some(match n {
            0 => Self::Heartbeat,
            1 => Self::Hello,
            2 => Self::Identify,
            3 => Self::NewSession,
            4 => Self::ActorCertificateInvalidation,
            5 => Self::Resume,
            6 => Self::ServerCertificateChange,
            7 => Self::HeartbeatAck,
            8 => Self::ServiceChannel,
            9 => Self::ServiceChannelAck,
            10 => Self::Resumed,
            11 => Self::HeartbeatRequest,
            12 => Self::IdentifyAck,
            13 => Self::ContinuityModeChange,
            _ => return None,
        })
    }
}

impl From<Opcode> for u16 {
    fn from(op: Opcode) -> Self {
        op as Self
    }
}

/// WebSocket close codes of polyproto (core §10.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum CloseCode {
    /// An unknown error occurred (4000).
    UnknownError = 4000,
    /// The client sent an unknown opcode (4001).
    UnknownOpcode = 4001,
    /// The client sent an invalid payload (4002).
    InvalidPayload = 4002,
    /// A message arrived before identifying, or the session was invalidated (4003).
    NotAuthenticated = 4003,
    /// The token of the identify payload is invalid (4004).
    InvalidAuthentication = 4004,
    /// The client identified twice (4005).
    AlreadyAuthenticated = 4005,
    /// Reserved, no function in v1.0 (4006).
    Reserved = 4006,
    /// A heartbeat carried an invalid sequence number (4007).
    InvalidSequenceNumber = 4007,
    /// The client sent payloads too quickly (4008).
    RateLimited = 4008,
    /// A heartbeat or heartbeat ACK was not sent in due time (4009).
    Timeout = 4009,
    /// The session cannot be resumed (4010).
    Unresumeable = 4010,
}

impl CloseCode {
    /// The close code for a wire number, if core §10.6 defines it.
    #[must_use]
    pub const fn from_u16(n: u16) -> Option<Self> {
        Some(match n {
            4000 => Self::UnknownError,
            4001 => Self::UnknownOpcode,
            4002 => Self::InvalidPayload,
            4003 => Self::NotAuthenticated,
            4004 => Self::InvalidAuthentication,
            4005 => Self::AlreadyAuthenticated,
            4006 => Self::Reserved,
            4007 => Self::InvalidSequenceNumber,
            4008 => Self::RateLimited,
            4009 => Self::Timeout,
            4010 => Self::Unresumeable,
            _ => return None,
        })
    }

    /// Whether a client may try to resume after the connection closed with
    /// this code. Timeout (4009) counts as eligible when sent by the server.
    #[must_use]
    pub const fn eligible_for_resume(self) -> bool {
        matches!(
            self,
            Self::UnknownError
                | Self::UnknownOpcode
                | Self::InvalidPayload
                | Self::InvalidSequenceNumber
                | Self::Timeout
        )
    }
}

impl From<CloseCode> for u16 {
    fn from(code: CloseCode) -> Self {
        code as Self
    }
}

/// Why an envelope is not a valid message of the `core` namespace.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DecodeError {
    /// The opcode is unknown, or is not valid in this direction.
    #[error("unknown opcode {0}")]
    UnknownOpcode(u16),
    /// The `d` field does not have the structure the opcode requires.
    #[error("invalid payload: {0}")]
    InvalidPayload(String),
}

impl DecodeError {
    /// The close code a server uses for this error (core §10.6).
    #[must_use]
    pub const fn close_code(&self) -> CloseCode {
        match self {
            Self::UnknownOpcode(_) => CloseCode::UnknownOpcode,
            Self::InvalidPayload(_) => CloseCode::InvalidPayload,
        }
    }
}

fn data<T: DeserializeOwned>(env: &Envelope) -> Result<T, DecodeError> {
    let d = env.d.clone().unwrap_or(Value::Null);
    serde_json::from_value(d).map_err(|e| DecodeError::InvalidPayload(e.to_string()))
}

fn encode<T: Serialize>(payload: &T) -> Value {
    serde_json::to_value(payload).expect("payload is representable as JSON")
}

/// Accepts a number or a decimal string. The spec example for opcode 4 quotes
/// numbers the field table types as `uint64`.
fn u64_lenient<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum NumOrStr {
        Num(u64),
        Str(String),
    }
    match NumOrStr::deserialize(d)? {
        NumOrStr::Num(n) => Ok(n),
        NumOrStr::Str(s) => s.parse().map_err(serde::de::Error::custom),
    }
}

/// "Hello" (core §10.7.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    /// Interval in milliseconds at which the client SHOULD send heartbeats.
    pub heartbeat_interval: u32,
}

/// "Identify" (core §10.7.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identify {
    /// The session token (HSAT or FSAT, core §6.4).
    pub token: String,
}

/// "Identify ACK" (core §10.7.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentifyAck {
    /// The session token, as in the spec example.
    pub token: String,
}

/// Action of a service channel event (core §10.7.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChannelAction {
    /// Subscribe to a service channel.
    Subscribe,
    /// Unsubscribe from a service channel.
    Unsubscribe,
}

/// "Service Channel" (core §10.7.4), sent by clients to subscribe or
/// unsubscribe, and by servers to announce that a channel was closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceChannel {
    /// What to do.
    pub action: ChannelAction,
    /// The name of a polyproto service.
    pub service: String,
}

/// "Service Channel ACK" (core §10.7.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceChannelAck {
    /// The action of the request.
    pub action: ChannelAction,
    /// The service of the request.
    pub service: String,
    /// Whether the action succeeded.
    pub success: bool,
    /// Why the action failed. Only present if `success` is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// "New Session" (core §10.7.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewSession {
    /// The ID-Cert of the new session.
    pub cert: CertPem,
}

/// "Actor Certificate Invalidation" (core §10.7.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorCertificateInvalidation {
    /// Serial number of the invalidated ID-Cert.
    #[serde(deserialize_with = "u64_lenient")]
    pub serial: u64,
    /// UNIX timestamp of the moment the ID-Cert became invalid.
    #[serde(rename = "invalidSince", deserialize_with = "u64_lenient")]
    pub invalid_since: u64,
    /// Signature over `invalidSince` followed by `serial`, made with the key of
    /// the revoked certificate. Clients MUST verify it.
    pub signature: String,
}

impl ActorCertificateInvalidation {
    /// The text the revoked key signs: `invalidSince` followed by `serial`, as
    /// decimal numbers with nothing in between (core §10.7.6 says "a string
    /// concatenation ... in that order").
    #[must_use]
    pub fn signing_string(invalid_since: u64, serial: u64) -> String {
        format!("{invalid_since}{serial}")
    }

    /// The event for the certificate `serial`, signed with its own key.
    #[must_use]
    pub fn sign(key: &SigningKey, serial: u64, invalid_since: u64) -> Self {
        let text = Self::signing_string(invalid_since, serial);
        Self {
            serial,
            invalid_since,
            signature: crate::encoding::hex_encode(&key.sign(text.as_bytes()).to_bytes()),
        }
    }

    /// Checks that the signature was made by the key of `cert`, and that the
    /// event names `cert`'s serial number (clients MUST verify this).
    ///
    /// # Errors
    ///
    /// [`InvalidationError`] if the serial or the signature does not match.
    pub fn verify(&self, cert: &IdCert) -> Result<(), InvalidationError> {
        let serial = Serial::try_from(self.serial).map_err(|_| InvalidationError::Serial)?;
        if cert.serial() != &serial {
            return Err(InvalidationError::Serial);
        }
        let bytes = crate::encoding::hex_decode(&self.signature)
            .ok_or(InvalidationError::SignatureEncoding)?;
        let key = cert.public_key();
        let signature = Signature::from_bytes(&bytes).map_err(|_| InvalidationError::Signature)?;
        key.verify(
            Self::signing_string(self.invalid_since, self.serial).as_bytes(),
            &signature,
        )
        .map_err(|_| InvalidationError::Signature)
    }
}

/// Why an [`ActorCertificateInvalidation`] was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidationError {
    /// The serial number is not the certificate's.
    #[error("the serial number is not the certificate's")]
    Serial,
    /// The signature is not hexadecimal.
    #[error("the signature is not hexadecimal")]
    SignatureEncoding,
    /// The signature was not made by the certificate's key.
    #[error("the signature does not verify with the certificate's key")]
    Signature,
}

/// "Resume" (core §10.7.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resume {
    /// Sequence number of the last event the client received.
    pub s: u64,
    /// The session token.
    pub token: String,
}

/// "Server Certificate Change" (core §10.7.8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerCertificateChange {
    /// The new, self-signed server ID-Cert.
    pub cert: CertPem,
    /// UNIX timestamp of the moment the old certificate became invalid.
    #[serde(rename = "oldInvalidSince")]
    pub old_invalid_since: u64,
}

/// The continuity profile of a session (core §10.7.10, §11.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContinuityProfile {
    /// The restricted profile.
    Restricted,
    /// The availability profile.
    Availability,
    /// The baseline profile.
    Baseline,
}

impl ContinuityProfile {
    /// The wire name (`restricted`, `availability`, `baseline`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Restricted => "restricted",
            Self::Availability => "availability",
            Self::Baseline => "baseline",
        }
    }

    /// The profile named by `s`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "restricted" => Self::Restricted,
            "availability" => Self::Availability,
            "baseline" => Self::Baseline,
            _ => return None,
        })
    }
}

/// Why a session left continuity mode. §11.2.1 names `recovered` for the end of a baseline
/// session; the payload table of §10.7.10 has no such member, so Harmony sends it as an
/// optional extra `reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LeftReason {
    /// The ID-Cert can be validated against the home server again.
    Recovered,
}

/// "Continuity Mode Change" (core §10.7.10), sent by the server when a session enters, leaves or
/// changes its continuity profile (§11.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum ContinuityModeChange {
    /// The session operates under `profile`.
    Entered {
        /// The profile of the session.
        profile: ContinuityProfile,
    },
    /// The session left continuity mode.
    Left {
        /// Why, if the server says.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<LeftReason>,
    },
}

/// A message sent by a client.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum ClientPayload {
    /// Heartbeat (opcode 0) with the last sequence number received.
    Heartbeat(Option<u64>),
    /// Identify (opcode 2).
    Identify(Identify),
    /// Actor Certificate Invalidation (opcode 4).
    ActorCertificateInvalidation(ActorCertificateInvalidation),
    /// Resume (opcode 5).
    Resume(Resume),
    /// Service Channel (opcode 8).
    ServiceChannel(ServiceChannel),
    /// A message of another namespace.
    Extension(Envelope),
}

impl ClientPayload {
    /// Decodes a received envelope.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] for unknown opcodes and malformed payloads.
    pub fn from_envelope(env: Envelope) -> Result<Self, DecodeError> {
        if env.n != GatewayNamespace::Core {
            return Ok(Self::Extension(env));
        }
        Ok(match Opcode::from_u16(env.op) {
            Some(Opcode::Heartbeat) => Self::Heartbeat(match &env.d {
                None | Some(Value::Null) => None,
                Some(Value::Number(n)) => Some(n.as_u64().ok_or_else(|| {
                    DecodeError::InvalidPayload("heartbeat is not an unsigned integer".into())
                })?),
                Some(_) => {
                    return Err(DecodeError::InvalidPayload(
                        "heartbeat must be a number or null".into(),
                    ));
                }
            }),
            Some(Opcode::Identify) => Self::Identify(data(&env)?),
            Some(Opcode::ActorCertificateInvalidation) => {
                Self::ActorCertificateInvalidation(data(&env)?)
            }
            Some(Opcode::Resume) => Self::Resume(data(&env)?),
            Some(Opcode::ServiceChannel) => Self::ServiceChannel(data(&env)?),
            _ => return Err(DecodeError::UnknownOpcode(env.op)),
        })
    }

    /// The envelope to send. Clients never send `s` (core §10.7.1).
    #[must_use]
    pub fn to_envelope(&self) -> Envelope {
        let core = |op: Opcode, d| Envelope::new(GatewayNamespace::Core, op.into(), d);
        match self {
            Self::Heartbeat(seq) => core(
                Opcode::Heartbeat,
                Some(seq.map_or(Value::Null, Value::from)),
            ),
            Self::Identify(p) => core(Opcode::Identify, Some(encode(p))),
            Self::ActorCertificateInvalidation(p) => {
                core(Opcode::ActorCertificateInvalidation, Some(encode(p)))
            }
            Self::Resume(p) => core(Opcode::Resume, Some(encode(p))),
            Self::ServiceChannel(p) => core(Opcode::ServiceChannel, Some(encode(p))),
            Self::Extension(env) => env.clone(),
        }
    }
}

/// A message sent by a server.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum ServerPayload {
    /// Hello (opcode 1).
    Hello(Hello),
    /// New Session (opcode 3).
    NewSession(NewSession),
    /// Actor Certificate Invalidation (opcode 4).
    ActorCertificateInvalidation(ActorCertificateInvalidation),
    /// Server Certificate Change (opcode 6).
    ServerCertificateChange(ServerCertificateChange),
    /// Heartbeat ACK (opcode 7).
    HeartbeatAck,
    /// Service Channel (opcode 8): a channel was closed by the server.
    ServiceChannel(ServiceChannel),
    /// Service Channel ACK (opcode 9).
    ServiceChannelAck(ServiceChannelAck),
    /// Resumed (opcode 10) with the replayed events.
    Resumed(Vec<Envelope>),
    /// Heartbeat Request (opcode 11).
    HeartbeatRequest,
    /// Identify ACK (opcode 12).
    IdentifyAck(IdentifyAck),
    /// Continuity Mode Change (opcode 13).
    ContinuityModeChange(ContinuityModeChange),
    /// A message of another namespace.
    Extension(Envelope),
}

impl ServerPayload {
    /// Decodes a received envelope.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] for unknown opcodes and malformed payloads.
    pub fn from_envelope(env: Envelope) -> Result<Self, DecodeError> {
        if env.n != GatewayNamespace::Core {
            return Ok(Self::Extension(env));
        }
        Ok(match Opcode::from_u16(env.op) {
            Some(Opcode::Hello) => Self::Hello(data(&env)?),
            Some(Opcode::NewSession) => Self::NewSession(data(&env)?),
            Some(Opcode::ActorCertificateInvalidation) => {
                Self::ActorCertificateInvalidation(data(&env)?)
            }
            Some(Opcode::ServerCertificateChange) => Self::ServerCertificateChange(data(&env)?),
            Some(Opcode::HeartbeatAck) => Self::HeartbeatAck,
            Some(Opcode::ServiceChannel) => Self::ServiceChannel(data(&env)?),
            Some(Opcode::ServiceChannelAck) => Self::ServiceChannelAck(data(&env)?),
            Some(Opcode::Resumed) => Self::Resumed(data(&env)?),
            Some(Opcode::HeartbeatRequest) => Self::HeartbeatRequest,
            Some(Opcode::IdentifyAck) => Self::IdentifyAck(data(&env)?),
            Some(Opcode::ContinuityModeChange) => Self::ContinuityModeChange(data(&env)?),
            _ => return Err(DecodeError::UnknownOpcode(env.op)),
        })
    }

    /// The envelope to send, with sequence number `s` if the event is sequenced.
    #[must_use]
    pub fn to_envelope(&self, s: Option<u64>) -> Envelope {
        let core = |op: Opcode, d| Envelope {
            n: GatewayNamespace::Core,
            op: op.into(),
            d,
            s,
        };
        match self {
            Self::Hello(p) => core(Opcode::Hello, Some(encode(p))),
            Self::NewSession(p) => core(Opcode::NewSession, Some(encode(p))),
            Self::ActorCertificateInvalidation(p) => {
                core(Opcode::ActorCertificateInvalidation, Some(encode(p)))
            }
            Self::ServerCertificateChange(p) => {
                core(Opcode::ServerCertificateChange, Some(encode(p)))
            }
            Self::HeartbeatAck => core(Opcode::HeartbeatAck, None),
            Self::ServiceChannel(p) => core(Opcode::ServiceChannel, Some(encode(p))),
            Self::ServiceChannelAck(p) => core(Opcode::ServiceChannelAck, Some(encode(p))),
            Self::Resumed(events) => core(Opcode::Resumed, Some(encode(events))),
            Self::HeartbeatRequest => core(
                Opcode::HeartbeatRequest,
                Some(Value::Object(serde_json::Map::new())),
            ),
            Self::IdentifyAck(p) => core(Opcode::IdentifyAck, Some(encode(p))),
            Self::ContinuityModeChange(p) => core(Opcode::ContinuityModeChange, Some(encode(p))),
            Self::Extension(env) => Envelope {
                s: s.or(env.s),
                ..env.clone()
            },
        }
    }
}

#[cfg(test)]
mod tests;
