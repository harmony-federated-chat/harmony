// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Extension namespaces (core §3.5).
//!
//! A namespace is a URI ([RFC 3986]) that identifies a p2 extension, for
//! example `https://polyproto.org/chat` or `urn:oid:1.3.6.1.4.1.61536.1.1`.
//! Input without a scheme is read as HTTPS: `polyproto.org/chat` becomes
//! `https://polyproto.org/chat` before anything else is parsed.
//!
//! Scheme and host are lowercased, as RFC 3986 §6.2.2.1 makes them
//! case-insensitive. Everything else is kept byte for byte.
//!
//! [RFC 3986]: https://www.rfc-editor.org/rfc/rfc3986

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Reasons a string is not a valid namespace URI (core §3.5, RFC 3986).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NamespaceError {
    /// The namespace is empty.
    #[error("namespace is empty")]
    Empty,
    /// The namespace contains a character that is not allowed in a URI.
    #[error("character {0:?} is not allowed in a URI")]
    InvalidChar(char),
    /// A `%` is not followed by two hexadecimal digits.
    #[error("invalid percent-encoding")]
    InvalidPercentEncoding,
    /// The URI has a scheme but nothing after it.
    #[error("URI has no content after the scheme")]
    EmptyBody,
    /// An `http` or `https` URI has no `//authority` part.
    #[error("http(s) URI has no authority")]
    MissingAuthority,
    /// The authority has no host.
    #[error("URI has no host")]
    MissingHost,
    /// The host is malformed.
    #[error("invalid host")]
    InvalidHost,
    /// The port is not a number from 0 to 65535.
    #[error("invalid port")]
    InvalidPort,
}

/// A p2 extension namespace (core §3.5).
///
/// ```
/// use harmony_core::namespace::Namespace;
///
/// let ns: Namespace = "polyproto.org/chat".parse()?;
/// assert_eq!(ns.as_str(), "https://polyproto.org/chat");
/// assert_eq!(ns.scheme(), "https");
/// # Ok::<(), harmony_core::namespace::NamespaceError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Namespace {
    /// The normalised URI.
    uri: String,
    /// Length of the scheme within `uri`.
    scheme_len: usize,
}

impl Namespace {
    /// The normalised namespace URI, always with a scheme.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.uri
    }

    /// The lowercase URI scheme, `https` if the input had none.
    #[must_use]
    pub fn scheme(&self) -> &str {
        &self.uri[..self.scheme_len]
    }

    /// Whether the scheme is `https`.
    #[must_use]
    pub fn is_https(&self) -> bool {
        self.scheme() == "https"
    }
}

/// RFC 3986 characters: unreserved, reserved and `%`.
fn is_uri_char(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            '-' | '.'
                | '_'
                | '~'
                | ':'
                | '/'
                | '?'
                | '#'
                | '['
                | ']'
                | '@'
                | '!'
                | '$'
                | '&'
                | '\''
                | '('
                | ')'
                | '*'
                | '+'
                | ','
                | ';'
                | '='
                | '%'
        )
}

/// Splits `scheme:rest` if the input has a scheme. A prefix followed only by
/// a port number (`example.com:8443/x`) is a host, not a scheme.
fn split_scheme(s: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = s.split_once(':')?;
    let mut chars = scheme.chars();
    let valid = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let port_like =
        digits > 0 && matches!(rest.as_bytes().get(digits), None | Some(b'/' | b'?' | b'#'));
    (valid && !port_like).then_some((scheme, rest))
}

/// Validates the authority and returns it with the host lowercased.
fn normalise_authority(authority: &str) -> Result<String, NamespaceError> {
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let (host, port) = if let Some(inner) = hostport.strip_prefix('[') {
        let (ip, after) = inner.split_once(']').ok_or(NamespaceError::InvalidHost)?;
        if ip.is_empty()
            || !ip
                .chars()
                .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.'))
        {
            return Err(NamespaceError::InvalidHost);
        }
        let port = match after {
            "" => None,
            _ => Some(after.strip_prefix(':').ok_or(NamespaceError::InvalidHost)?),
        };
        (hostport[..ip.len() + 2].to_ascii_lowercase(), port)
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_ascii_lowercase(), Some(p)),
            None => (hostport.to_ascii_lowercase(), None),
        }
    };
    if host.is_empty() {
        return Err(NamespaceError::MissingHost);
    }
    if !host.starts_with('[') && host.contains(['[', ']', ':', '@']) {
        return Err(NamespaceError::InvalidHost);
    }
    if let Some(p) = port {
        if p.is_empty()
            || p.len() > 5
            || !p.bytes().all(|b| b.is_ascii_digit())
            || p.parse::<u16>().is_err()
        {
            return Err(NamespaceError::InvalidPort);
        }
    }
    let mut out = String::new();
    if let Some(u) = userinfo {
        out.push_str(u);
        out.push('@');
    }
    out.push_str(&host);
    if let Some(p) = port {
        out.push(':');
        out.push_str(p);
    }
    Ok(out)
}

fn check_percent(s: &str) -> Result<(), NamespaceError> {
    let b = s.as_bytes();
    for (i, &c) in b.iter().enumerate() {
        if c == b'%'
            && !(b.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                && b.get(i + 2).is_some_and(u8::is_ascii_hexdigit))
        {
            return Err(NamespaceError::InvalidPercentEncoding);
        }
    }
    Ok(())
}

impl FromStr for Namespace {
    type Err = NamespaceError;

    fn from_str(s: &str) -> Result<Self, NamespaceError> {
        if s.is_empty() {
            return Err(NamespaceError::Empty);
        }
        if let Some(c) = s.chars().find(|&c| !is_uri_char(c)) {
            return Err(NamespaceError::InvalidChar(c));
        }
        check_percent(s)?;
        // Core §3.5: without a scheme, transform to https:// first.
        let (scheme, rest) = split_scheme(s).map_or_else(
            || ("https".to_owned(), format!("//{s}")),
            |(sc, r)| (sc.to_ascii_lowercase(), r.to_owned()),
        );
        if rest.is_empty() {
            return Err(NamespaceError::EmptyBody);
        }
        let body = if let Some(after) = rest.strip_prefix("//") {
            let end = after.find(['/', '?', '#']).unwrap_or(after.len());
            let (authority, tail) = after.split_at(end);
            format!("//{}{tail}", normalise_authority(authority)?)
        } else if matches!(scheme.as_str(), "http" | "https") {
            return Err(NamespaceError::MissingAuthority);
        } else {
            rest
        };
        let scheme_len = scheme.len();
        Ok(Self {
            uri: format!("{scheme}:{body}"),
            scheme_len,
        })
    }
}

impl TryFrom<&str> for Namespace {
    type Error = NamespaceError;

    fn try_from(s: &str) -> Result<Self, NamespaceError> {
        s.parse()
    }
}

impl AsRef<str> for Namespace {
    fn as_ref(&self) -> &str {
        &self.uri
    }
}

impl fmt::Display for Namespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.uri)
    }
}

impl Serialize for Namespace {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.uri)
    }
}

impl<'de> Deserialize<'de> for Namespace {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests;
