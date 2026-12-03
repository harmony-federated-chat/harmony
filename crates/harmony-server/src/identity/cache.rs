// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Cache validity information for ID-Certs (core §9.7.1).

use harmony_core::certs::Serial;
use serde::Serialize;

/// The cache validity information a home server attaches to an ID-Cert it
/// serves, signed with its identity key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheInfo {
    /// `cacheNotValidBefore`: the entry may be treated as valid from here.
    pub not_valid_before: u64,
    /// `cacheNotValidAfter`: and until here.
    pub not_valid_after: u64,
    /// `cacheSignature`: signature bytes of the server over
    /// [`signing_string`].
    pub signature: Vec<u8>,
    /// `invalidatedAt`, if the certificate was invalidated early (§9.2).
    pub invalidated_at: Option<u64>,
}

/// The wire form of [`CacheInfo`]: timestamps as decimal strings and the
/// signature in lower-case hexadecimal, as the table of §9.7.1 says.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CacheInfoJson {
    /// `cacheNotValidBefore`.
    #[serde(rename = "cacheNotValidBefore")]
    pub not_valid_before: String,
    /// `cacheNotValidAfter`.
    #[serde(rename = "cacheNotValidAfter")]
    pub not_valid_after: String,
    /// `cacheSignature`.
    #[serde(rename = "cacheSignature")]
    pub signature: String,
    /// `invalidatedAt`; absent when the certificate is not invalidated.
    #[serde(rename = "invalidatedAt", skip_serializing_if = "Option::is_none")]
    pub invalidated_at: Option<String>,
}

impl From<&CacheInfo> for CacheInfoJson {
    fn from(info: &CacheInfo) -> Self {
        Self {
            not_valid_before: info.not_valid_before.to_string(),
            not_valid_after: info.not_valid_after.to_string(),
            signature: hex(&info.signature),
            invalidated_at: info.invalidated_at.map(|t| t.to_string()),
        }
    }
}

/// The string the server signs (§9.7.1): the serial number in decimal, the two
/// cache timestamps and `invalidatedAt` if present, separated by one space.
#[must_use]
pub fn signing_string(
    serial: &Serial,
    not_valid_before: u64,
    not_valid_after: u64,
    invalidated_at: Option<u64>,
) -> String {
    let mut text = format!("{} {not_valid_before} {not_valid_after}", decimal(serial));
    if let Some(at) = invalidated_at {
        text.push(' ');
        text.push_str(&at.to_string());
    }
    text
}

/// The serial number as a decimal string. Serials can be up to 20 octets, so
/// this does not go through an integer type.
#[must_use]
pub fn decimal(serial: &Serial) -> String {
    let mut number: Vec<u8> = serial.as_be_bytes().to_vec();
    let mut digits = Vec::new();
    while number.iter().any(|&b| b != 0) {
        let mut remainder = 0u32;
        for byte in &mut number {
            let value = (remainder << 8) | u32::from(*byte);
            *byte = u8::try_from(value / 10).unwrap_or(0);
            remainder = value % 10;
        }
        digits.push(b'0' + u8::try_from(remainder).unwrap_or(0));
    }
    if digits.is_empty() {
        digits.push(b'0');
    }
    digits.reverse();
    String::from_utf8(digits).unwrap_or_default()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn serial(n: u64) -> Serial {
        Serial::try_from(n).unwrap()
    }

    #[test]
    fn the_signing_string_matches_the_spec_examples() {
        assert_eq!(
            signing_string(&serial(41), 1_761_088_523, 1_824_160_523, None),
            "41 1761088523 1824160523"
        );
        assert_eq!(
            signing_string(
                &serial(41),
                1_761_088_523,
                1_824_160_523,
                Some(1_808_172_622)
            ),
            "41 1761088523 1824160523 1808172622"
        );
    }

    #[test]
    fn decimal_handles_big_serials() {
        assert_eq!(decimal(&serial(1)), "1");
        assert_eq!(decimal(&serial(256)), "256");
        assert_eq!(decimal(&serial(u64::MAX)), "18446744073709551615");
        let big =
            Serial::from_be_bytes(&[0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        // 2^128
        assert_eq!(decimal(&big), "340282366920938463463374607431768211456");
    }

    #[test]
    fn json_uses_the_field_names_of_the_spec() {
        let info = CacheInfo {
            not_valid_before: 10,
            not_valid_after: 20,
            signature: vec![0xab, 0x01],
            invalidated_at: None,
        };
        let json = serde_json::to_value(CacheInfoJson::from(&info)).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "cacheNotValidBefore": "10",
                "cacheNotValidAfter": "20",
                "cacheSignature": "ab01"
            })
        );
        let info = CacheInfo {
            invalidated_at: Some(15),
            ..info
        };
        let json = serde_json::to_value(CacheInfoJson::from(&info)).unwrap();
        assert_eq!(json["invalidatedAt"], "15");
    }
}
