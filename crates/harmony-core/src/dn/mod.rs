// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! polyproto Distinguished Names (core §3.3).
//!
//! A [`Pdn`] is the subset of an X.509 distinguished name that polyproto
//! allows. It either describes an actor (`cn`, `UID` and `uniqueIdentifier`
//! plus `dc` components) or a home server (`dc` components only). Both kinds
//! may carry additional attributes.
//!
//! The text form is the RFC 4514 string representation, most specific RDN
//! first, for example
//! `cn=xenia,UID=xenia@example.com,uniqueIdentifier=laptop,dc=example,dc=com`.
//! Multi-valued RDNs (`+`), quoted values and `#`-hex values are not supported
//! and are rejected.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::fid::{Fid, FidError, validate_label};
use crate::session_id::{SessionId, SessionIdError};

/// Reasons a string or set of attributes is not a valid pDN (core §3.3).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DnError {
    /// The DN string is malformed (RFC 4514 syntax, or an unsupported form).
    #[error("malformed distinguished name: {0}")]
    Syntax(&'static str),
    /// An attribute type is neither a name nor a numeric OID.
    #[error("invalid attribute type")]
    InvalidAttributeType,
    /// The pDN has no `dc` component (at least one is required).
    #[error("pDN has no dc component")]
    MissingDomainComponent,
    /// A `dc` value is not a valid domain label.
    #[error("invalid dc component: {0}")]
    InvalidDomainComponent(FidError),
    /// An actor pDN has no `cn` attribute.
    #[error("actor pDN has no cn attribute")]
    MissingCommonName,
    /// An actor pDN has no `UID` attribute.
    #[error("actor pDN has no UID attribute")]
    MissingUid,
    /// An actor pDN has no `uniqueIdentifier` attribute.
    #[error("actor pDN has no uniqueIdentifier attribute")]
    MissingUniqueIdentifier,
    /// `cn`, `UID` or `uniqueIdentifier` appears more than once.
    #[error("attribute {0} appears more than once")]
    DuplicateAttribute(&'static str),
    /// The `UID` attribute is not a valid federation ID.
    #[error("invalid UID: {0}")]
    InvalidUid(FidError),
    /// The `uniqueIdentifier` attribute is not a valid session ID.
    #[error("invalid uniqueIdentifier: {0}")]
    InvalidSessionId(SessionIdError),
    /// The common name is not the local name of the UID.
    #[error("cn is not the local name of UID")]
    CommonNameMismatch,
    /// The `dc` components are not the domain name of the UID.
    #[error("dc components do not match the domain of UID")]
    DomainMismatch,
    /// A home server pDN has `cn`, `UID` or `uniqueIdentifier` attributes.
    #[error("home server pDN must not have cn, UID or uniqueIdentifier")]
    UnexpectedActorAttribute,
    /// An additional attribute uses a type that pDNs define themselves.
    #[error("attribute type is reserved for pDN fields")]
    ReservedAttribute,
}

/// An additional attribute of a pDN that polyproto does not define (core §3.3).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Attribute {
    name: String,
    value: String,
}

impl Attribute {
    /// The attribute type as written (a name like `O` or a numeric OID).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The unescaped attribute value.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ActorAttributes {
    common_name: String,
    uid: Fid,
    session_id: SessionId,
}

/// A polyproto Distinguished Name (core §3.3).
///
/// ```
/// use harmony_core::dn::Pdn;
///
/// let pdn: Pdn = "cn=xenia,UID=xenia@example.com,uniqueIdentifier=s1,dc=example,dc=com".parse()?;
/// assert!(pdn.is_actor());
/// assert_eq!(pdn.common_name(), Some("xenia"));
/// # Ok::<(), harmony_core::dn::DnError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Pdn {
    domain_components: Vec<String>,
    actor: Option<ActorAttributes>,
    other: Vec<Attribute>,
}

/// Which kind of pDN the caller requires.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Any,
    Actor,
    HomeServer,
}

impl Pdn {
    /// Builds the pDN of a home server from its domain name, such as
    /// `chat.example.com` (one `dc` per label). A port (`chat.example.com:8443`) is accepted
    /// and left out: `dc` holds the domain name only (core §3.3), the port stays in the
    /// `UID` of actors.
    ///
    /// # Errors
    ///
    /// Returns [`DnError::InvalidDomainComponent`] if the domain is invalid.
    pub fn home_server(domain: &str) -> Result<Self, DnError> {
        // A port is part of the address, not of the domain name: no `dc` for it.
        let (domain, _port) =
            crate::fid::split_host(domain).map_err(DnError::InvalidDomainComponent)?;
        Ok(Self {
            domain_components: domain.split('.').map(str::to_owned).collect(),
            actor: None,
            other: Vec::new(),
        })
    }

    /// Builds the pDN of an actor's session certificate: `cn` is the local
    /// name, `UID` the full federation ID, `uniqueIdentifier` the session ID
    /// and the `dc` components are the labels of the FID's domain.
    #[must_use]
    pub fn actor(fid: &Fid, session_id: SessionId) -> Self {
        Self {
            domain_components: fid.domain_labels().map(str::to_owned).collect(),
            actor: Some(ActorAttributes {
                common_name: fid.local_name().to_owned(),
                uid: fid.clone(),
                session_id,
            }),
            other: Vec::new(),
        }
    }

    /// Adds an additional attribute (core §3.3: "MAY have other attributes").
    ///
    /// # Errors
    ///
    /// Fails if `name` is not a valid attribute type, or is `dc`, `cn`, `UID`
    /// or `uniqueIdentifier`, which would conflict with the required fields.
    pub fn with_attribute(mut self, name: &str, value: &str) -> Result<Self, DnError> {
        validate_attribute_type(name)?;
        if reserved(name).is_some() {
            return Err(DnError::ReservedAttribute);
        }
        self.other.push(Attribute {
            name: name.to_owned(),
            value: value.to_owned(),
        });
        Ok(self)
    }

    /// Parses a pDN that must describe an actor.
    ///
    /// # Errors
    ///
    /// As [`FromStr`], and the `Missing*` errors if an actor attribute is absent.
    pub fn parse_actor(s: &str) -> Result<Self, DnError> {
        Self::parse(s, Kind::Actor)
    }

    /// Parses a pDN that must describe a home server.
    ///
    /// # Errors
    ///
    /// As [`FromStr`], and [`DnError::UnexpectedActorAttribute`] if `cn`,
    /// `UID` or `uniqueIdentifier` is present (core §3.3 MUST NOT).
    pub fn parse_home_server(s: &str) -> Result<Self, DnError> {
        Self::parse(s, Kind::HomeServer)
    }

    /// Whether this pDN describes an actor (as opposed to a home server).
    #[must_use]
    pub const fn is_actor(&self) -> bool {
        self.actor.is_some()
    }

    /// The `dc` components, most specific label first (`["chat", "example", "com"]`).
    #[must_use]
    pub fn domain_components(&self) -> &[String] {
        &self.domain_components
    }

    /// The common name (the actor's local name), if this is an actor pDN.
    #[must_use]
    pub fn common_name(&self) -> Option<&str> {
        self.actor.as_ref().map(|a| a.common_name.as_str())
    }

    /// The `UID` (the actor's full federation ID), if this is an actor pDN.
    #[must_use]
    pub fn uid(&self) -> Option<&Fid> {
        self.actor.as_ref().map(|a| &a.uid)
    }

    /// The `uniqueIdentifier` (the session ID), if this is an actor pDN.
    #[must_use]
    pub fn session_id(&self) -> Option<&SessionId> {
        self.actor.as_ref().map(|a| &a.session_id)
    }

    /// The additional attributes, in order.
    #[must_use]
    pub fn other_attributes(&self) -> &[Attribute] {
        &self.other
    }

    fn parse(s: &str, kind: Kind) -> Result<Self, DnError> {
        let mut dcs = Vec::new();
        let (mut cn, mut uid, mut sid): (Option<String>, Option<String>, Option<String>) =
            (None, None, None);
        let mut other = Vec::new();
        for (name, value) in split_rdns(s)? {
            match reserved(&name) {
                Some(Reserved::Dc) => {
                    let label = value.to_ascii_lowercase();
                    validate_label(&label).map_err(DnError::InvalidDomainComponent)?;
                    dcs.push(label);
                }
                Some(Reserved::Cn) => set_once(&mut cn, value, "cn")?,
                Some(Reserved::Uid) => set_once(&mut uid, value, "UID")?,
                Some(Reserved::UniqueIdentifier) => set_once(&mut sid, value, "uniqueIdentifier")?,
                None => other.push(Attribute { name, value }),
            }
        }
        if dcs.is_empty() {
            return Err(DnError::MissingDomainComponent);
        }
        let any_actor = cn.is_some() || uid.is_some() || sid.is_some();
        if kind == Kind::HomeServer && any_actor {
            return Err(DnError::UnexpectedActorAttribute);
        }
        let actor = if any_actor || kind == Kind::Actor {
            let cn = cn.ok_or(DnError::MissingCommonName)?;
            let uid = uid.ok_or(DnError::MissingUid)?;
            let sid = sid.ok_or(DnError::MissingUniqueIdentifier)?;
            let uid: Fid = uid.parse().map_err(DnError::InvalidUid)?;
            let session_id: SessionId = sid.parse().map_err(DnError::InvalidSessionId)?;
            if cn.to_ascii_lowercase() != uid.local_name() {
                return Err(DnError::CommonNameMismatch);
            }
            if !uid.domain_labels().eq(dcs.iter().map(String::as_str)) {
                return Err(DnError::DomainMismatch);
            }
            Some(ActorAttributes {
                common_name: uid.local_name().to_owned(),
                uid,
                session_id,
            })
        } else {
            None
        };
        Ok(Self {
            domain_components: dcs,
            actor,
            other,
        })
    }
}

fn set_once(slot: &mut Option<String>, value: String, name: &'static str) -> Result<(), DnError> {
    if slot.replace(value).is_some() {
        return Err(DnError::DuplicateAttribute(name));
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Reserved {
    Dc,
    Cn,
    Uid,
    UniqueIdentifier,
}

fn reserved(name: &str) -> Option<Reserved> {
    match name.to_ascii_lowercase().as_str() {
        "dc" => Some(Reserved::Dc),
        "cn" => Some(Reserved::Cn),
        "uid" => Some(Reserved::Uid),
        "uniqueidentifier" => Some(Reserved::UniqueIdentifier),
        _ => None,
    }
}

/// An attribute type is a descriptor (`ALPHA *(ALPHA / DIGIT / "-")`) or a
/// numeric OID (RFC 4514 §3).
fn validate_attribute_type(t: &str) -> Result<(), DnError> {
    let descr = t.starts_with(|c: char| c.is_ascii_alphabetic())
        && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    let oid = !t.is_empty()
        && t.split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    if descr || oid {
        Ok(())
    } else {
        Err(DnError::InvalidAttributeType)
    }
}

/// Splits an RFC 4514 string into `(type, unescaped value)` pairs.
fn split_rdns(s: &str) -> Result<Vec<(String, String)>, DnError> {
    if s.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut raw = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                raw.push(c);
                raw.push(chars.next().ok_or(DnError::Syntax("dangling escape"))?);
            }
            ',' => out.push(parse_rdn(std::mem::take(&mut raw).as_str())?),
            _ => raw.push(c),
        }
    }
    out.push(parse_rdn(&raw)?);
    Ok(out)
}

fn parse_rdn(raw: &str) -> Result<(String, String), DnError> {
    let (name, value) = raw
        .split_once('=')
        .ok_or(DnError::Syntax("RDN without '='"))?;
    validate_attribute_type(name)?;
    Ok((name.to_owned(), unescape(value)?))
}

fn unescape(raw: &str) -> Result<String, DnError> {
    let mut bytes = Vec::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    let mut first = true;
    let mut trailing_space = false;
    while let Some(c) = chars.next() {
        trailing_space = false;
        match c {
            '\\' => {
                let n = chars.next().ok_or(DnError::Syntax("dangling escape"))?;
                if let Some(hi) = n.to_digit(16) {
                    let lo = chars
                        .next()
                        .and_then(|l| l.to_digit(16))
                        .ok_or(DnError::Syntax("bad hex escape"))?;
                    // Both digits are below 16, so the value fits in a byte.
                    bytes.push(u8::try_from(hi * 16 + lo).unwrap_or(0));
                } else if matches!(
                    n,
                    '"' | '+' | ',' | ';' | '<' | '>' | '\\' | ' ' | '#' | '='
                ) {
                    push_char(&mut bytes, n);
                } else {
                    return Err(DnError::Syntax("bad escape"));
                }
            }
            '"' | '+' | ';' | '<' | '>' => {
                return Err(DnError::Syntax(
                    "unescaped special character (multi-valued RDNs and quoting are unsupported)",
                ));
            }
            ' ' if first => return Err(DnError::Syntax("unescaped leading space")),
            '#' if first => return Err(DnError::Syntax("hex-encoded values are unsupported")),
            ' ' => {
                trailing_space = true;
                bytes.push(b' ');
            }
            _ => push_char(&mut bytes, c),
        }
        first = false;
    }
    if trailing_space {
        return Err(DnError::Syntax("unescaped trailing space"));
    }
    String::from_utf8(bytes).map_err(|_| DnError::Syntax("value is not valid UTF-8"))
}

fn push_char(bytes: &mut Vec<u8>, c: char) {
    let mut buf = [0u8; 4];
    bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
}

fn escape(value: &str, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let last = value.chars().count().saturating_sub(1);
    for (i, c) in value.chars().enumerate() {
        match c {
            '"' | '+' | ',' | ';' | '<' | '>' | '\\' => write!(f, "\\{c}")?,
            ' ' | '#' if i == 0 => write!(f, "\\{c}")?,
            ' ' if i == last => f.write_str("\\ ")?,
            c if c.is_ascii_control() => write!(f, "\\{:02x}", c as u8)?,
            c => write!(f, "{c}")?,
        }
    }
    Ok(())
}

fn write_rdn(f: &mut fmt::Formatter<'_>, first: &mut bool, name: &str, value: &str) -> fmt::Result {
    if !std::mem::take(first) {
        f.write_str(",")?;
    }
    write!(f, "{name}=")?;
    escape(value, f)
}

impl FromStr for Pdn {
    type Err = DnError;

    /// Parses either kind of pDN; see [`Pdn::parse_actor`] and
    /// [`Pdn::parse_home_server`] to require one.
    fn from_str(s: &str) -> Result<Self, DnError> {
        Self::parse(s, Kind::Any)
    }
}

impl TryFrom<&str> for Pdn {
    type Error = DnError;

    fn try_from(s: &str) -> Result<Self, DnError> {
        s.parse()
    }
}

impl fmt::Display for Pdn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        if let Some(a) = &self.actor {
            write_rdn(f, &mut first, "cn", &a.common_name)?;
            write_rdn(f, &mut first, "UID", &a.uid.to_string())?;
            write_rdn(f, &mut first, "uniqueIdentifier", a.session_id.as_str())?;
        }
        for o in &self.other {
            write_rdn(f, &mut first, &o.name, &o.value)?;
        }
        for dc in &self.domain_components {
            write_rdn(f, &mut first, "dc", dc)?;
        }
        Ok(())
    }
}

impl Serialize for Pdn {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Pdn {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests;
