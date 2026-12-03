// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Session IDs (core §3.2).
//!
//! A session ID is an ASN.1 `IA5String` of 1 to 32 characters, chosen by the
//! actor requesting an ID-Cert. `IA5String` is the 7-bit ASCII repertoire
//! (U+0000 to U+007F), including control characters.
//!
//! The uniqueness rules of §3.2 (one ID per certificate, no silent override,
//! reuse only after the session became invalid) depend on server state and are
//! not enforced by this type.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Maximum length of a session ID in characters (core §3.2).
pub const MAX_LEN: usize = 32;

/// Reasons a string is not a valid session ID (core §3.2).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SessionIdError {
    /// The session ID is empty (it must be 1 to 32 characters).
    #[error("session ID is empty")]
    Empty,
    /// The session ID is longer than 32 characters.
    #[error("session ID is longer than 32 characters")]
    TooLong,
    /// The session ID contains a character that is not in `IA5String`.
    #[error("character {0:?} is not allowed in an IA5String")]
    NotIa5(char),
}

/// A session ID (core §3.2).
///
/// ```
/// let id: harmony_core::session_id::SessionId = "laptop-1".parse()?;
/// assert_eq!(id.as_str(), "laptop-1");
/// assert!("naïve".parse::<harmony_core::session_id::SessionId>().is_err());
/// # Ok::<(), harmony_core::session_id::SessionIdError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(String);

impl SessionId {
    /// The session ID as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for SessionId {
    type Err = SessionIdError;

    fn from_str(s: &str) -> Result<Self, SessionIdError> {
        if let Some(c) = s.chars().find(|c| !c.is_ascii()) {
            return Err(SessionIdError::NotIa5(c));
        }
        if s.is_empty() {
            return Err(SessionIdError::Empty);
        }
        if s.len() > MAX_LEN {
            return Err(SessionIdError::TooLong);
        }
        Ok(Self(s.to_owned()))
    }
}

impl TryFrom<&str> for SessionId {
    type Error = SessionIdError;

    fn try_from(s: &str) -> Result<Self, SessionIdError> {
        s.parse()
    }
}

impl AsRef<str> for SessionId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for SessionId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SessionId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // §3.2: "Session IDs are 1-32 characters long".
    #[test]
    fn length_bounds() {
        assert_eq!("a".parse::<SessionId>().unwrap().as_str(), "a");
        assert!("a".repeat(32).parse::<SessionId>().is_ok());
        assert_eq!("".parse::<SessionId>(), Err(SessionIdError::Empty));
        assert_eq!(
            "a".repeat(33).parse::<SessionId>(),
            Err(SessionIdError::TooLong)
        );
    }

    // §3.2: "any character permitted by the ASN.1 IA5String type" (U+0000..=U+007F).
    #[test]
    fn accepts_all_ia5() {
        let all: String = (0u8..=0x7f).map(char::from).collect();
        for c in all.chars() {
            assert!(c.to_string().parse::<SessionId>().is_ok(), "{c:?}");
        }
        assert!("a b!\"#$%&'()*+,-./\t\0~\x7f".parse::<SessionId>().is_ok());
    }

    #[test]
    fn rejects_non_ia5() {
        for s in ["é", "日本", "a\u{80}", "x😀", "\u{a0}"] {
            assert!(
                matches!(s.parse::<SessionId>(), Err(SessionIdError::NotIa5(_))),
                "{s:?}"
            );
        }
        // Length counts characters, not bytes, but non-ASCII is rejected before.
        assert!("é".repeat(20).parse::<SessionId>().is_err());
    }

    #[test]
    fn round_trip_and_serde() {
        let id = SessionId::try_from("phone #2").unwrap();
        assert_eq!(id.to_string(), "phone #2");
        assert_eq!(id.to_string().parse::<SessionId>().unwrap(), id);
        let j = serde_json::to_string(&id).unwrap();
        assert_eq!(j, "\"phone #2\"");
        assert_eq!(serde_json::from_str::<SessionId>(&j).unwrap(), id);
        assert!(serde_json::from_str::<SessionId>("\"\"").is_err());
        assert!(serde_json::from_str::<SessionId>("1").is_err());
    }
}
