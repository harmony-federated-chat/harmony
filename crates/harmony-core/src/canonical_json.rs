// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! JSON canonicalization (core §4.5).
//!
//! Any JSON that is signed, or whose integrity is verified by a signature,
//! must be in the canonical form of the JSON Canonicalization Scheme
//! ([RFC 8785]) first: members sorted by UTF-16 code units, no insignificant
//! whitespace, ECMAScript number formatting and minimal string escaping.
//! Canonicalization happens on the sender's side; a receiver must treat a
//! signature over anything else as invalid, even if the data is logically
//! equal ([`verify`]).
//!
//! Following RFC 8785 §3.1, input must be I-JSON: duplicate member names are
//! rejected, and integers beyond ±2^53 (which a double cannot hold exactly)
//! are rejected rather than silently rounded.
//!
//! The serialisation itself is done by the `serde_json_canonicalizer` crate.
//!
//! [RFC 8785]: https://www.rfc-editor.org/rfc/rfc8785

use std::fmt;

use serde::Serialize;
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

/// The largest integer magnitude a double represents exactly (2^53).
const MAX_SAFE_INTEGER: u64 = 1 << 53;

/// Why JSON could not be canonicalized or verified (core §4.5).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CanonicalJsonError {
    /// The input is not valid I-JSON (syntax error, duplicate member name,
    /// number out of range, non-UTF-8 data, nesting too deep, ...).
    #[error("invalid JSON: {0}")]
    Invalid(#[source] serde_json::Error),
    /// The value cannot be serialised as canonical JSON (for example NaN or
    /// an integer beyond ±2^53).
    #[error("cannot serialise as canonical JSON: {0}")]
    Serialize(#[source] serde_json::Error),
    /// The input is valid JSON but not byte-for-byte in canonical form.
    #[error("JSON is not in canonical (RFC 8785) form")]
    NotCanonical,
}

impl PartialEq for CanonicalJsonError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Invalid(a), Self::Invalid(b)) | (Self::Serialize(a), Self::Serialize(b)) => {
                a.to_string() == b.to_string()
            }
            (Self::NotCanonical, Self::NotCanonical) => true,
            _ => false,
        }
    }
}

/// A JSON value parsed as I-JSON: rejects duplicate names and unsafe integers.
struct Strict(Value);

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Strict;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Strict, E> {
        Ok(Strict(Value::Bool(v)))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Strict, E> {
        if v.unsigned_abs() > MAX_SAFE_INTEGER {
            return Err(E::custom("integer is outside the exact range of a double"));
        }
        Ok(Strict(Value::Number(v.into())))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Strict, E> {
        if v > MAX_SAFE_INTEGER {
            return Err(E::custom("integer is outside the exact range of a double"));
        }
        Ok(Strict(Value::Number(v.into())))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Strict, E> {
        Number::from_f64(v)
            .map(|n| Strict(Value::Number(n)))
            .ok_or_else(|| E::custom("number is not finite"))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Strict, E> {
        Ok(Strict(Value::String(v.to_owned())))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Strict, E> {
        Ok(Strict(Value::String(v)))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Strict, E> {
        Ok(Strict(Value::Null))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Strict, A::Error> {
        let mut items = Vec::new();
        while let Some(Strict(v)) = seq.next_element()? {
            items.push(v);
        }
        Ok(Strict(Value::Array(items)))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Strict, A::Error> {
        let mut out = Map::new();
        while let Some((k, Strict(v))) = map.next_entry::<String, Strict>()? {
            if out.contains_key(&k) {
                return Err(de::Error::custom(format!("duplicate member name {k:?}")));
            }
            out.insert(k, v);
        }
        Ok(Strict(Value::Object(out)))
    }
}

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor)
    }
}

fn parse_strict(json: &[u8]) -> Result<Value, CanonicalJsonError> {
    serde_json::from_slice::<Strict>(json)
        .map(|s| s.0)
        .map_err(CanonicalJsonError::Invalid)
}

/// Serialises `value` as canonical JSON bytes (core §4.5, RFC 8785).
///
/// # Errors
///
/// Fails if `value` cannot be serialised as I-JSON: for example NaN or
/// infinite floats, or integers beyond ±2^53.
pub fn to_vec<T: Serialize>(value: &T) -> Result<Vec<u8>, CanonicalJsonError> {
    // The canonicalizer rounds big integers to doubles, so enforce the I-JSON
    // rules (duplicate names, unsafe integers) on a plain serialisation first.
    let plain = serde_json::to_vec(value).map_err(CanonicalJsonError::Serialize)?;
    serde_json::from_slice::<Strict>(&plain).map_err(CanonicalJsonError::Serialize)?;
    serde_json_canonicalizer::to_vec(value).map_err(CanonicalJsonError::Serialize)
}

/// Like [`to_vec`], returning a `String` (canonical JSON is always UTF-8).
///
/// # Errors
///
/// Same as [`to_vec`].
pub fn to_string<T: Serialize>(value: &T) -> Result<String, CanonicalJsonError> {
    let bytes = to_vec(value)?;
    String::from_utf8(bytes).map_err(|e| CanonicalJsonError::Serialize(de::Error::custom(e)))
}

/// Parses `json` and returns its canonical form (core §4.5, RFC 8785).
///
/// # Errors
///
/// [`CanonicalJsonError::Invalid`] if `json` is not valid I-JSON.
pub fn canonicalize(json: &[u8]) -> Result<Vec<u8>, CanonicalJsonError> {
    let value = parse_strict(json)?;
    serde_json_canonicalizer::to_vec(&value).map_err(CanonicalJsonError::Serialize)
}

/// Checks that `json` is byte-for-byte in canonical form, as required before
/// accepting a signature over it (core §4.5).
///
/// # Errors
///
/// [`CanonicalJsonError::NotCanonical`] if the data is valid JSON but not
/// canonical, [`CanonicalJsonError::Invalid`] if it is not valid I-JSON.
pub fn verify(json: &[u8]) -> Result<(), CanonicalJsonError> {
    if canonicalize(json)? == json {
        Ok(())
    } else {
        Err(CanonicalJsonError::NotCanonical)
    }
}

/// Whether `json` is valid I-JSON in canonical form; see [`verify`].
#[must_use]
pub fn is_canonical(json: &[u8]) -> bool {
    verify(json).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canon(s: &str) -> String {
        String::from_utf8(canonicalize(s.as_bytes()).unwrap()).unwrap()
    }

    // §4.5 / RFC 8785 §3.2.3: members sorted by UTF-16 code units; no whitespace.
    #[test]
    fn sorts_keys_and_strips_whitespace() {
        assert_eq!(
            canon(r#"{ "b" : 1, "a" : [ 1 , 2 ] , "c": { "z":1, "y":2 } }"#),
            r#"{"a":[1,2],"b":1,"c":{"y":2,"z":1}}"#
        );
        assert_eq!(canon(" [ ] "), "[]");
        assert_eq!(canon("{}"), "{}");
    }

    // RFC 8785 §3.2.3 sorting example (surrogate pairs sort before U+FB33).
    #[test]
    fn utf16_key_order() {
        let input = r#"{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}"#;
        let out = canon(input);
        let keys: Vec<String> =
            serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&out)
                .unwrap()
                .keys()
                .cloned()
                .collect();
        // serde_json's map sorts, so check the raw text order instead.
        let _ = keys;
        let pos = |needle: &str| out.find(needle).unwrap();
        let order = [
            "\"Carriage Return\"",
            "\"One\"",
            "\"Control\"",
            "\"Latin Small",
            "\"Euro Sign\"",
            "\"Emoji",
            "\"Hebrew",
        ];
        let p: Vec<usize> = order.iter().map(|n| pos(n)).collect();
        assert!(p.windows(2).all(|w| w[0] < w[1]), "{out}");
    }

    // RFC 8785 §3.2.1-ish "Arrays / Literals / numbers / strings" example.
    #[test]
    fn rfc_example() {
        let input = "{\n  \"numbers\": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],\n  \"string\": \"\\u20ac$\\u000F\\u000aA'\\u0042\\u0022\\u005c\\\\\\\"\\/\",\n  \"literals\": [null, true, false]\n}";
        assert_eq!(
            canon(input),
            "{\"literals\":[null,true,false],\"numbers\":[333333333.3333333,1e+30,4.5,0.002,1e-27],\"string\":\"€$\\u000f\\nA'B\\\"\\\\\\\\\\\"/\"}"
        );
    }

    // RFC 8785 Appendix B: ES6 number serialisation of IEEE 754 doubles.
    #[test]
    fn rfc_number_vectors() {
        let cases: &[(u64, &str)] = &[
            (0x0000_0000_0000_0000, "0"),
            (0x8000_0000_0000_0000, "0"),
            (0x0000_0000_0000_0001, "5e-324"),
            (0x8000_0000_0000_0001, "-5e-324"),
            (0x7fef_ffff_ffff_ffff, "1.7976931348623157e+308"),
            (0xffef_ffff_ffff_ffff, "-1.7976931348623157e+308"),
            (0x4340_0000_0000_0000, "9007199254740992"),
            (0xc340_0000_0000_0000, "-9007199254740992"),
            (0x4430_0000_0000_0000, "295147905179352830000"),
            (0x44b5_2d02_c7e1_4af5, "9.999999999999997e+22"),
            (0x44b5_2d02_c7e1_4af6, "1e+23"),
            (0x44b5_2d02_c7e1_4af7, "1.0000000000000001e+23"),
            (0x444b_1ae4_d6e2_ef4e, "999999999999999700000"),
            (0x444b_1ae4_d6e2_ef4f, "999999999999999900000"),
            (0x444b_1ae4_d6e2_ef50, "1e+21"),
            (0x3eb0_c6f7_a0b5_ed8c, "9.999999999999997e-7"),
            (0x3eb0_c6f7_a0b5_ed8d, "0.000001"),
            (0x41b3_de43_5555_5553, "333333333.3333332"),
            (0x41b3_de43_5555_5554, "333333333.33333325"),
            (0x41b3_de43_5555_5555, "333333333.3333333"),
            (0x41b3_de43_5555_5556, "333333333.3333334"),
            (0x41b3_de43_5555_5557, "333333333.33333343"),
            (0xbecb_f647_612f_3696, "-0.0000033333333333333333"),
            (0x4314_3ff3_c1cb_0959, "1424953923781206.2"),
        ];
        for &(bits, expected) in cases {
            let f = f64::from_bits(bits);
            let out = String::from_utf8(to_vec(&f).unwrap()).unwrap();
            assert_eq!(out, expected, "{bits:#018x}");
        }
        // The same through the parser (the textual input form).
        assert_eq!(
            canon("[1E30, 4.50, -0, 0.0, 1e0, 100e-2]"),
            "[1e+30,4.5,0,0,1,1]"
        );
    }

    // RFC 8785 §3.2.2.2: string escaping; non-ASCII emitted as UTF-8 literally.
    #[test]
    fn string_escaping() {
        assert_eq!(
            canon(r#"["\u0000\u001f\u007f\b\t\n\f\r\"\\\/ \u00e9\u20ac"]"#),
            "[\"\\u0000\\u001f\u{7f}\\b\\t\\n\\f\\r\\\"\\\\/ \u{e9}\u{20ac}\"]"
        );
        assert_eq!(canon(r#"["\ud83d\ude00"]"#), "[\"\u{1f600}\"]");
    }

    #[test]
    fn serializes_structs() {
        #[derive(serde::Serialize)]
        struct S {
            z: u8,
            a: &'static str,
            n: Option<u8>,
        }
        assert_eq!(
            to_string(&S {
                z: 1,
                a: "x",
                n: None
            })
            .unwrap(),
            r#"{"a":"x","n":null,"z":1}"#
        );
    }

    // §4.5: non-canonical received serialisation MUST fail verification.
    #[test]
    fn verify_rejects_non_canonical() {
        assert!(verify(br#"{"a":1,"b":2}"#).is_ok());
        for bad in [
            &br#"{"b":2,"a":1}"#[..],
            br#"{"a": 1}"#,
            br#" {"a":1}"#,
            b"{\"a\":1}\n",
            br#"{"a":1.0}"#,
            br#"{"a":1e0}"#,
            br#"{"a":"\u00e9"}"#,
            br#"{"a":"\/"}"#,
            br#"{"a":1E5}"#,
            br#"[1.50]"#,
            br#"[-0]"#,
        ] {
            assert_eq!(
                verify(bad),
                Err(CanonicalJsonError::NotCanonical),
                "{}",
                String::from_utf8_lossy(bad)
            );
            assert!(!is_canonical(bad));
        }
        assert!(is_canonical(br#"{"a":[1,2.5,"x",null,true,false]}"#));
        assert!(is_canonical("[\"é\"]".as_bytes()));
    }

    #[test]
    fn invalid_json_is_an_error() {
        for bad in [
            &b""[..],
            b"{",
            b"{'a':1}",
            b"[1,]",
            b"nul",
            b"\xff",
            b"{\"a\":1} x",
            b"[NaN]",
            b"[Infinity]",
            b"01",
            b"\"\\ud800\"",
        ] {
            assert!(
                matches!(canonicalize(bad), Err(CanonicalJsonError::Invalid(_))),
                "{}",
                String::from_utf8_lossy(bad)
            );
            assert!(verify(bad).is_err());
        }
    }

    // RFC 8785 §3.1: I-JSON, so duplicate member names are not allowed.
    #[test]
    fn duplicate_keys_rejected() {
        for bad in [
            &br#"{"a":1,"a":2}"#[..],
            br#"{"x":{"a":1,"a":1}}"#,
            br#"[{"\u0061":1,"a":1}]"#,
        ] {
            assert!(
                matches!(canonicalize(bad), Err(CanonicalJsonError::Invalid(_))),
                "{}",
                String::from_utf8_lossy(bad)
            );
            assert!(verify(bad).is_err());
        }
    }

    #[test]
    fn non_finite_numbers_cannot_be_serialised() {
        assert!(to_vec(&f64::NAN).is_err());
        assert!(to_vec(&f64::INFINITY).is_err());
    }

    // Integers outside the double range are not safely representable (I-JSON).
    #[test]
    fn unsafe_integers() {
        assert_eq!(canon("[9007199254740992]"), "[9007199254740992]");
        assert!(to_vec(&9_007_199_254_740_993_u64).is_err());
        assert!(canonicalize(b"[9007199254740993]").is_err());
        assert!(canonicalize(b"[-9007199254740993]").is_err());
        assert!(canonicalize(b"[1e999]").is_err());
        assert!(to_vec(&9_007_199_254_740_992_u64).is_ok());
    }

    #[test]
    fn deep_nesting_does_not_overflow() {
        let s = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
        assert!(canonicalize(s.as_bytes()).is_err());
    }

    #[test]
    fn idempotent() {
        let once = canon(r#"{"b":[3,2,1],"a":{"d":1.50,"c":"x"}}"#);
        assert_eq!(canon(&once), once);
        assert!(is_canonical(once.as_bytes()));
    }
}
