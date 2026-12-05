// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Versions of p2 extensions (core §13.3, §13.4).
//!
//! Extension versions follow Semantic Versioning 2.0.0 ([`Version`]). A dependency names the
//! versions it accepts with the short syntax of §13.4 ([`VersionReq`]): `1.0.0`, `1.0` or `1`.
//! [`negotiate`] picks the highest version that fits and says why none does, which is what a
//! client needs before it uses an extension a server advertises.
//!
//! Pre-release versions order below their release (Semantic Versioning §11) but never satisfy a
//! requirement, because the §13.4 syntax cannot ask for one. Build metadata is accepted and
//! dropped.

use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Why an extension cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ExtensionError {
    /// A version or requirement is not well-formed.
    #[error("invalid version: {0}")]
    Invalid(String),
    /// The server does not offer the extension at all.
    #[error("the server does not support the extension {namespace}")]
    Missing {
        /// The extension's namespace.
        namespace: String,
    },
    /// The server offers the extension, but no version fits the requirement.
    #[error("the extension {namespace} needs version {wanted}, the server offers {available:?}")]
    IncompatibleVersion {
        /// The extension's namespace.
        namespace: String,
        /// The requirement, as written.
        wanted: String,
        /// The versions on offer (yanked ones excluded).
        available: Vec<String>,
    },
    /// Only yanked versions (§13.3.1) fit the requirement.
    #[error("the extension {namespace} version {wanted} is only offered as a yanked version")]
    Yanked {
        /// The extension's namespace.
        namespace: String,
        /// The requirement, as written.
        wanted: String,
    },
}

/// A Semantic Versioning 2.0.0 version.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Version {
    /// Major.
    pub major: u64,
    /// Minor.
    pub minor: u64,
    /// Patch.
    pub patch: u64,
    /// Pre-release identifiers, empty for a release.
    pub pre: Vec<String>,
}

impl Version {
    /// A release version.
    #[must_use]
    pub const fn new(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            major,
            minor,
            patch,
            pre: Vec::new(),
        }
    }

    /// Whether this is a pre-release.
    #[must_use]
    pub fn is_prerelease(&self) -> bool {
        !self.pre.is_empty()
    }
}

fn invalid(s: &str) -> ExtensionError {
    ExtensionError::Invalid(s.to_owned())
}

/// A number without leading zeros.
fn number(s: &str) -> Option<u64> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    s.parse().ok()
}

fn identifier_ok(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && (!s.bytes().all(|b| b.is_ascii_digit()) || number(s).is_some())
}

impl FromStr for Version {
    type Err = ExtensionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (core_and_pre, build) = match s.split_once('+') {
            Some((left, build)) => (left, Some(build)),
            None => (s, None),
        };
        let build_ok = |b: &str| {
            b.split('.')
                .all(|i| !i.is_empty() && i.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'))
        };
        if build.is_some_and(|b| !build_ok(b)) {
            return Err(invalid(s));
        }
        let (core, pre) = match core_and_pre.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (core_and_pre, None),
        };
        let mut parts = core.split('.');
        let (Some(major), Some(minor), Some(patch), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(invalid(s));
        };
        let (Some(major), Some(minor), Some(patch)) = (number(major), number(minor), number(patch))
        else {
            return Err(invalid(s));
        };
        let pre = match pre {
            None => Vec::new(),
            Some(pre) => {
                let ids: Vec<String> = pre.split('.').map(str::to_owned).collect();
                if !ids.iter().all(|i| identifier_ok(i)) {
                    return Err(invalid(s));
                }
                ids
            }
        };
        Ok(Self {
            major,
            minor,
            patch,
            pre,
        })
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.pre.is_empty() {
            write!(f, "-{}", self.pre.join("."))?;
        }
        Ok(())
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => cmp_pre(&self.pre, &other.pre),
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Semantic Versioning §11: numeric identifiers compare as numbers and sort below alphanumeric ones; a
/// longer list wins when all shared identifiers are equal.
fn cmp_pre(a: &[String], b: &[String]) -> Ordering {
    for (x, y) in a.iter().zip(b) {
        let ordering = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(x), Ok(y)) => x.cmp(&y),
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            (Err(_), Err(_)) => x.cmp(y),
        };
        if ordering != Ordering::Equal {
            return ordering;
        }
    }
    a.len().cmp(&b.len())
}

impl Serialize for Version {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Version {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// A dependency's version requirement (§13.4): `1.0.0`, `1.0` or `1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VersionReq {
    major: u64,
    minor: Option<u64>,
    patch: Option<u64>,
}

impl VersionReq {
    /// Whether `version` satisfies the requirement.
    ///
    /// - `1`: major 1.
    /// - `1.0`: major 1 and minor 0.
    /// - `1.0.0`: major 1, minor 0 and patch 0 or greater.
    #[must_use]
    pub fn matches(&self, version: &Version) -> bool {
        !version.is_prerelease()
            && version.major == self.major
            && self.minor.is_none_or(|m| version.minor == m)
            && self.patch.is_none_or(|p| version.patch >= p)
    }

    /// The highest version among `versions` that satisfies the requirement (§13.4: "the highest
    /// possible version number that fulfills the requirements SHOULD be selected").
    pub fn select<'a>(
        &self,
        versions: impl IntoIterator<Item = &'a Version>,
    ) -> Option<&'a Version> {
        versions.into_iter().filter(|v| self.matches(v)).max()
    }
}

impl FromStr for VersionReq {
    type Err = ExtensionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut parts = s.split('.');
        let major = parts.next().and_then(number).ok_or_else(|| invalid(s))?;
        let minor = parts
            .next()
            .map(|p| number(p).ok_or_else(|| invalid(s)))
            .transpose()?;
        let patch = parts
            .next()
            .map(|p| number(p).ok_or_else(|| invalid(s)))
            .transpose()?;
        if parts.next().is_some() {
            return Err(invalid(s));
        }
        Ok(Self {
            major,
            minor,
            patch,
        })
    }
}

impl fmt::Display for VersionReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.major)?;
        if let Some(minor) = self.minor {
            write!(f, ".{minor}")?;
            if let Some(patch) = self.patch {
                write!(f, ".{patch}")?;
            }
        }
        Ok(())
    }
}

impl Serialize for VersionReq {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for VersionReq {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Picks the version of extension `namespace` to use: the highest of `offered` that satisfies
/// `wanted`. `yanked` versions (§13.3.1) are never picked; they only change the error.
///
/// # Errors
///
/// [`ExtensionError::Yanked`] if only a yanked version fits, otherwise
/// [`ExtensionError::IncompatibleVersion`] listing what is on offer.
pub fn negotiate(
    namespace: &str,
    wanted: &VersionReq,
    offered: impl IntoIterator<Item = Version>,
    yanked: impl IntoIterator<Item = Version>,
) -> Result<Version, ExtensionError> {
    let mut offered: Vec<Version> = offered.into_iter().collect();
    if let Some(version) = wanted.select(&offered) {
        return Ok(version.clone());
    }
    if yanked.into_iter().any(|v| wanted.matches(&v)) {
        return Err(ExtensionError::Yanked {
            namespace: namespace.to_owned(),
            wanted: wanted.to_string(),
        });
    }
    offered.sort();
    Err(ExtensionError::IncompatibleVersion {
        namespace: namespace.to_owned(),
        wanted: wanted.to_string(),
        available: offered.iter().map(ToString::to_string).collect(),
    })
}

#[cfg(test)]
mod tests;
