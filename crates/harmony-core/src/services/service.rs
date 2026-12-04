// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The longest service name.
pub const MAX_SERVICE_NAME_LEN: usize = 64;
/// The longest service provider URL.
pub const MAX_SERVICE_URL_LEN: usize = 512;

/// Why a string is not a service name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ServiceError {
    /// The name is empty.
    #[error("service name is empty")]
    Empty,
    /// The name is longer than [`MAX_SERVICE_NAME_LEN`].
    #[error("service name is longer than {MAX_SERVICE_NAME_LEN} characters")]
    TooLong,
    /// The name has a character other than `a-z`, `0-9`, `-` and `_`.
    #[error("invalid character {0:?} in service name")]
    InvalidChar(char),
}

/// The name of a service, which is the name of the p2 extension that defines it (core §7.1), for
/// example `harmony-chat`: lowercase letters, digits, `-` and `_`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServiceName(String);

impl ServiceName {
    /// The name as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for ServiceName {
    type Err = ServiceError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Err(ServiceError::Empty);
        }
        if s.len() > MAX_SERVICE_NAME_LEN {
            return Err(ServiceError::TooLong);
        }
        if let Some(c) = s
            .chars()
            .find(|c| !(c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_')))
        {
            return Err(ServiceError::InvalidChar(c));
        }
        Ok(Self(s.to_owned()))
    }
}

impl fmt::Display for ServiceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for ServiceName {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ServiceName {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Why a string is not a service provider URL.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ServiceUrlError {
    /// The URL is longer than [`MAX_SERVICE_URL_LEN`].
    #[error("service URL is longer than {MAX_SERVICE_URL_LEN} characters")]
    TooLong,
    /// The URL is not `http://` or `https://` with a host.
    #[error("service URL must be an http(s) URL with a host")]
    NotHttp,
    /// The URL has userinfo, a query or a fragment, which a base URL must not have.
    #[error("service URL must not have userinfo, a query or a fragment")]
    NotBase,
    /// The URL has whitespace or control characters.
    #[error("service URL has invalid characters")]
    InvalidChar,
}

/// The base URL of a service provider (core §7.2): `https://host[:port][/path]`, normalized to
/// have no trailing slash, so that the same server is always the same string. Routes of the
/// service are below `<url>/.p2/<service>/`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServiceUrl(String);

impl ServiceUrl {
    /// The URL as text, without a trailing slash.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for ServiceUrl {
    type Err = ServiceUrlError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() > MAX_SERVICE_URL_LEN {
            return Err(ServiceUrlError::TooLong);
        }
        if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(ServiceUrlError::InvalidChar);
        }
        let lower = s.to_ascii_lowercase();
        let (scheme, rest) = if lower.starts_with("https://") {
            ("https", &s[8..])
        } else if lower.starts_with("http://") {
            ("http", &s[7..])
        } else {
            return Err(ServiceUrlError::NotHttp);
        };
        if rest.contains(['?', '#']) {
            return Err(ServiceUrlError::NotBase);
        }
        let (authority, path) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
        if authority.contains('@') {
            return Err(ServiceUrlError::NotBase);
        }
        let host = authority.rsplit_once(':').map_or(authority, |(h, port)| {
            if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() {
                h
            } else {
                authority
            }
        });
        if host.is_empty() || host.starts_with(':') {
            return Err(ServiceUrlError::NotHttp);
        }
        let path = path.trim_end_matches('/');
        Ok(Self(format!(
            "{scheme}://{}{path}",
            authority.to_ascii_lowercase()
        )))
    }
}

impl fmt::Display for ServiceUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for ServiceUrl {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ServiceUrl {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// One entry of an actor's service table (core §7.2, §7.3): `service` is provided by the server
/// at `url`. At most one provider per service is the `primary` one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Service {
    /// The service.
    pub service: ServiceName,
    /// The provider's base URL.
    pub url: ServiceUrl,
    /// Whether this is the primary provider of the service for the actor.
    pub primary: bool,
}
