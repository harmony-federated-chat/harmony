// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Federation IDs (core §3.1).
//!
//! A federation ID (FID) has the form `local@domain[:port]` and is
//! case-insensitive. Parsing normalises it to lowercase, so equal IDs compare
//! equal and print identically.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Maximum length of a local name (core §3.1).
const MAX_LOCAL_NAME: usize = 160;
/// Maximum length of a DNS label (RFC 1035).
const MAX_LABEL: usize = 63;
/// Maximum length of a domain name in text form (RFC 1035).
const MAX_DOMAIN: usize = 253;

/// Reasons a string is not a valid federation ID or domain name (core §3.1).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FidError {
    /// There is no `@` separating local name and domain.
    #[error("federation ID has no '@' separator")]
    MissingSeparator,
    /// The local name is empty (it must be 1 to 160 characters).
    #[error("local name is empty")]
    EmptyLocalName,
    /// The local name is longer than 160 characters.
    #[error("local name is longer than 160 characters")]
    LocalNameTooLong,
    /// The local name contains a character outside `[a-z0-9._%+-]`.
    #[error("invalid character {0:?} in local name")]
    InvalidLocalNameChar(char),
    /// The domain name is empty.
    #[error("domain name is empty")]
    EmptyDomain,
    /// The domain name is longer than 253 characters.
    #[error("domain name is longer than 253 characters")]
    DomainTooLong,
    /// A domain label is empty (leading, trailing or doubled dot).
    #[error("domain name has an empty label")]
    EmptyLabel,
    /// A domain label is longer than 63 characters.
    #[error("domain label is longer than 63 characters")]
    LabelTooLong,
    /// A domain label starts or ends with a hyphen.
    #[error("domain label starts or ends with '-'")]
    LabelHyphen,
    /// The domain name contains a character outside `[a-z0-9.-]`.
    #[error("invalid character {0:?} in domain name")]
    InvalidDomainChar(char),
    /// The port is not a number from 1 to 65535.
    #[error("invalid port")]
    InvalidPort,
}

/// Splits a server address `domain[:port]` (the part of a FID after the `@`) and validates it.
/// The domain is lowercased.
///
/// # Errors
///
/// A [`FidError`] if the domain or the port is invalid.
pub fn split_host(host: &str) -> Result<(String, Option<u16>), FidError> {
    let fid: Fid = format!("x@{host}").parse()?;
    Ok((fid.domain, fid.port))
}

/// The domain of a server address `domain[:port]`.
#[must_use]
pub fn without_port(host: &str) -> &str {
    match host.rsplit_once(':') {
        Some((domain, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            domain
        }
        _ => host,
    }
}

/// Validates a lowercase server address `domain[:port]`.
pub(crate) fn validate_host(host: &str) -> Result<(), FidError> {
    if host.bytes().any(|b| b.is_ascii_uppercase()) {
        let bad = host.chars().find(char::is_ascii_uppercase).unwrap_or('A');
        return Err(FidError::InvalidDomainChar(bad));
    }
    split_host(host).map(|_| ())
}

/// Validates a lowercase domain name (without port) and returns it.
pub(crate) fn validate_domain(domain: &str) -> Result<(), FidError> {
    if domain.is_empty() {
        return Err(FidError::EmptyDomain);
    }
    if domain.len() > MAX_DOMAIN {
        return Err(FidError::DomainTooLong);
    }
    for label in domain.split('.') {
        validate_label(label)?;
    }
    Ok(())
}

/// Validates a single lowercase domain label.
pub(crate) fn validate_label(label: &str) -> Result<(), FidError> {
    if label.is_empty() {
        return Err(FidError::EmptyLabel);
    }
    if let Some(c) = label
        .chars()
        .find(|c| !(c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-'))
    {
        return Err(FidError::InvalidDomainChar(c));
    }
    if label.len() > MAX_LABEL {
        return Err(FidError::LabelTooLong);
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err(FidError::LabelHyphen);
    }
    Ok(())
}

/// Validates a lowercase local name (core §3.1).
pub(crate) fn validate_local_name(local: &str) -> Result<(), FidError> {
    if local.is_empty() {
        return Err(FidError::EmptyLocalName);
    }
    if let Some(c) = local.chars().find(|c| {
        !(c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '%' | '+' | '-'))
    }) {
        return Err(FidError::InvalidLocalNameChar(c));
    }
    if local.len() > MAX_LOCAL_NAME {
        return Err(FidError::LocalNameTooLong);
    }
    Ok(())
}

/// A federation ID: a local name, the home server's domain name and an
/// optional port (core §3.1).
///
/// ```
/// let fid: harmony_core::fid::Fid = "Xenia@Example.com:8080".parse()?;
/// assert_eq!(fid.to_string(), "xenia@example.com:8080");
/// assert_eq!(fid.local_name(), "xenia");
/// assert_eq!(fid.port(), Some(8080));
/// # Ok::<(), harmony_core::fid::FidError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Fid {
    local: String,
    domain: String,
    port: Option<u16>,
}

impl Fid {
    /// The local name (also called localpart or common name), 1 to 160
    /// characters of `[a-z0-9._%+-]` (core §3.1).
    #[must_use]
    pub fn local_name(&self) -> &str {
        &self.local
    }

    /// The domain name of the actor's home server, without port.
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// The address of the home server, `domain` or `domain:port`: what a client connects to
    /// (as `https://<host>`) and what keys per-server data such as certificate caches.
    #[must_use]
    pub fn host(&self) -> String {
        match self.port {
            Some(p) => format!("{}:{p}", self.domain),
            None => self.domain.clone(),
        }
    }

    /// The domain name split into its dot-separated labels.
    pub fn domain_labels(&self) -> impl Iterator<Item = &str> {
        self.domain.split('.')
    }

    /// The optional port.
    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        self.port
    }
}

impl FromStr for Fid {
    type Err = FidError;

    fn from_str(s: &str) -> Result<Self, FidError> {
        let lower = s.to_ascii_lowercase();
        let (local, host) = lower.split_once('@').ok_or(FidError::MissingSeparator)?;
        validate_local_name(local)?;
        let (domain, port) = match host.split_once(':') {
            Some((d, p)) => {
                let valid = !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit());
                let port = p
                    .parse::<u16>()
                    .ok()
                    .filter(|&n| valid && n != 0)
                    .ok_or(FidError::InvalidPort)?;
                (d, Some(port))
            }
            None => (host, None),
        };
        validate_domain(domain)?;
        Ok(Self {
            local: local.to_owned(),
            domain: domain.to_owned(),
            port,
        })
    }
}

impl TryFrom<&str> for Fid {
    type Error = FidError;

    fn try_from(s: &str) -> Result<Self, FidError> {
        s.parse()
    }
}

impl fmt::Display for Fid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.local, self.domain)?;
        if let Some(p) = self.port {
            write!(f, ":{p}")?;
        }
        Ok(())
    }
}

impl Serialize for Fid {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Fid {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(s: &str) -> Fid {
        s.parse()
            .unwrap_or_else(|e| panic!("{s:?} should parse: {e}"))
    }
    fn err(s: &str) -> FidError {
        s.parse::<Fid>().expect_err(s)
    }

    // §3.1: format `actor@optionalsubdomain.domain.tld`.
    #[test]
    fn parses_basic() {
        let f = ok("xenia@example.com");
        assert_eq!(f.local_name(), "xenia");
        assert_eq!(f.domain(), "example.com");
        assert_eq!(f.port(), None);
        assert_eq!(f.to_string(), "xenia@example.com");
    }

    #[test]
    fn parses_subdomain_and_single_label() {
        assert_eq!(
            ok("a@chat.sub.example.org").domain(),
            "chat.sub.example.org"
        );
        assert_eq!(ok("a@localhost").domain(), "localhost");
    }

    // §3.1 table: optional port.
    #[test]
    fn parses_port() {
        let f = ok("a@example.com:8080");
        assert_eq!(f.port(), Some(8080));
        assert_eq!(f.domain(), "example.com");
        assert_eq!(f.to_string(), "a@example.com:8080");
        assert_eq!(ok("a@example.com:65535").port(), Some(65535));
    }

    // A server's address is `domain[:port]`: the FID's part after the '@'.
    #[test]
    fn host_is_domain_and_port() {
        assert_eq!(ok("a@b.localhost:8443").host(), "b.localhost:8443");
        assert_eq!(ok("A@B.Localhost").host(), "b.localhost");
        assert_eq!(
            split_host("A.localhost:8443"),
            Ok(("a.localhost".to_owned(), Some(8443)))
        );
        assert_eq!(
            split_host("a.localhost"),
            Ok(("a.localhost".to_owned(), None))
        );
        for bad in [
            "",
            ":8443",
            "a.localhost:",
            "a.localhost:0",
            "a b",
            "a@b",
            "a.localhost:80:80",
        ] {
            assert!(split_host(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn rejects_bad_ports() {
        for s in [
            "a@example.com:",
            "a@example.com:65536",
            "a@example.com:0",
            "a@example.com:123456",
            "a@example.com:80a",
            "a@example.com:-1",
            "a@example.com:8080:1",
        ] {
            err(s);
        }
    }

    // §3.1: "case-insensitive": parsing normalises to lowercase.
    #[test]
    fn case_insensitive() {
        let f = ok("XeNia@Example.COM:80");
        assert_eq!(f, ok("xenia@example.com:80"));
        assert_eq!(f.to_string(), "xenia@example.com:80");
    }

    // §3.1 table: allowed local name characters `[a-z0-9._%+-]`.
    #[test]
    fn local_name_charset() {
        ok("a.b_c%d+e-f0@example.com");
        for s in [
            "a b@example.com",
            "a/b@example.com",
            "ä@example.com",
            "a!@example.com",
            "a\n@example.com",
            "a:b@example.com",
            "a@b@example.com",
        ] {
            err(s);
        }
    }

    // §3.1 table: local name length MUST be <= 160 and > 0.
    #[test]
    fn local_name_length() {
        assert_eq!(err("@example.com"), FidError::EmptyLocalName);
        ok(&format!("{}@example.com", "a".repeat(160)));
        assert_eq!(
            err(&format!("{}@example.com", "a".repeat(161))),
            FidError::LocalNameTooLong
        );
    }

    #[test]
    fn requires_separator_and_domain() {
        assert_eq!(err("example.com"), FidError::MissingSeparator);
        assert_eq!(err(""), FidError::MissingSeparator);
        assert_eq!(err("a@"), FidError::EmptyDomain);
        assert_eq!(err("a@:80"), FidError::EmptyDomain);
    }

    // §3.1 regex `[a-z0-9-]+(\.[a-z0-9-]+)*`: dot-separated non-empty labels.
    #[test]
    fn domain_labels() {
        for s in [
            "a@.example.com",
            "a@example..com",
            "a@example.com.",
            "a@exa_mple.com",
            "a@exämple.com",
            "a@exa mple.com",
            "a@example.com/path",
        ] {
            err(s);
        }
    }

    // Stricter reading (docs/spec-notes.md): DNS label rules.
    #[test]
    fn domain_dns_rules() {
        err("a@-example.com");
        err("a@example-.com");
        err(&format!("a@{}.com", "a".repeat(64)));
        ok(&format!("a@{}.com", "a".repeat(63)));
        let long = vec!["a".repeat(63); 4].join(".");
        err(&format!("a@{long}"));
    }

    // Regex is anchored on both ends: no surrounding text.
    #[test]
    fn rejects_surrounding_text() {
        err(" a@example.com");
        err("a@example.com ");
        err("x a@example.com");
        err("a@example.com\n");
    }

    #[test]
    fn round_trip_and_serde() {
        let f = ok("a@example.com:81");
        assert_eq!(Fid::try_from(f.to_string().as_str()).unwrap(), f);
        let j = serde_json::to_string(&f).unwrap();
        assert_eq!(j, "\"a@example.com:81\"");
        assert_eq!(serde_json::from_str::<Fid>(&j).unwrap(), f);
        assert!(serde_json::from_str::<Fid>("\"nope\"").is_err());
        assert!(serde_json::from_str::<Fid>("5").is_err());
    }

    #[test]
    fn domain_labels_accessor() {
        let f = ok("a@chat.example.com:1");
        assert_eq!(
            f.domain_labels().collect::<Vec<_>>(),
            ["chat", "example", "com"]
        );
    }

    #[test]
    fn never_panics_on_junk() {
        for s in [
            "@",
            "@@",
            "a@@b",
            "\u{0}",
            "é@é",
            "a@b:\u{663}",
            &"@".repeat(1000),
        ] {
            let _ = s.parse::<Fid>();
        }
    }
}
