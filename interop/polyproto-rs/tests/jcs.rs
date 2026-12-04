// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC 8785 canonical JSON: shared vectors through both implementations.

use harmony_core::canonical_json;
use polyproto::canonicalize_to_jcs;

fn harmony(input: &str) -> Option<String> {
    canonical_json::canonicalize(input.as_bytes())
        .ok()
        .map(|b| String::from_utf8(b).unwrap())
}

fn polyproto_rs(input: &str) -> Option<String> {
    use polyproto::Canonicalized::{Changed, Unchanged};
    match canonicalize_to_jcs(input).ok()? {
        Changed(j) | Unchanged(j) => Some(j.as_str().to_owned()),
    }
}

/// (input, canonical form). RFC 8785 section 3.2.2 and appendix B, plus common message shapes.
const VECTORS: &[(&str, &str)] = &[
    // Sorting by UTF-16 code units, section 3.2.3.
    (
        r#"{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}"#,
        "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u{80}\":\"Control\",\"\u{f6}\":\"Latin Small Letter O With Diaeresis\",\"\u{20ac}\":\"Euro Sign\",\"\u{1f600}\":\"Emoji: Grinning Face\",\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}",
    ),
    // Structure and whitespace, section 3.2.2.
    (
        "{\n  \"numbers\": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],\n  \"string\": \"\\u20ac$\\u000F\\u000aA'\\u0042\\u0022\\u005c\\\\\\\"\\/\",\n  \"literals\": [null, true, false]\n}",
        "{\"literals\":[null,true,false],\"numbers\":[333333333.3333333,1e+30,4.5,0.002,1e-27],\"string\":\"\u{20ac}$\\u000f\\nA'B\\\"\\\\\\\\\\\"/\"}",
    ),
    // Appendix B number serialisation.
    (
        "[0.0, -0.0, 1.0, 1e21, 1e-7, 123456789012345680000, 5e-324, 1.7976931348623157e308]",
        "[0,0,1,1e+21,1e-7,123456789012345680000,5e-324,1.7976931348623157e+308]",
    ),
    (
        "[9007199254740992, -9007199254740992]",
        "[9007199254740992,-9007199254740992]",
    ),
    // Escapes.
    (
        r#"{"s":"\u0000\u001f\u007f\u2028\ud834\udd1e"}"#,
        "{\"s\":\"\\u0000\\u001f\u{7f}\u{2028}\u{1d11e}\"}",
    ),
    // Message-shaped objects.
    (
        r#"{ "t": 1, "n": "p2.chat", "d": { "z": [], "a": {} } }"#,
        r#"{"d":{"a":{},"z":[]},"n":"p2.chat","t":1}"#,
    ),
    ("{}", "{}"),
    ("[]", "[]"),
    ("\"x\"", "\"x\""),
];

#[test]
fn shared_vectors_canonicalize_the_same() {
    for (input, expected) in VECTORS {
        assert_eq!(
            harmony(input).as_deref(),
            Some(*expected),
            "harmony: {input}"
        );
        assert_eq!(
            polyproto_rs(input).as_deref(),
            Some(*expected),
            "polyproto-rs: {input}"
        );
    }
}

#[test]
fn canonical_output_is_a_fixed_point_on_both_sides() {
    for (_, expected) in VECTORS {
        assert_eq!(harmony(expected).as_deref(), Some(*expected));
        assert!(canonical_json::is_canonical(expected.as_bytes()));
        assert_eq!(polyproto_rs(expected).as_deref(), Some(*expected));
    }
}

/// Inputs that RFC 8785 says are not I-JSON (section 3.1: unique names, numbers within double
/// precision). Harmony rejects them; polyproto-rs (through the same canonicalizer crate) rounds or
/// lets the last duplicate win. A signature over such a document would not be verifiable by both
/// sides.
#[test]
fn non_ijson_inputs_are_rejected_by_harmony_only() {
    for input in [
        r#"{"a":1,"a":2}"#,
        "[9007199254740993]",
        "[18446744073709551615]",
    ] {
        assert_eq!(harmony(input), None, "harmony: {input}");
        assert!(polyproto_rs(input).is_some(), "polyproto-rs: {input}");
    }
}

#[test]
fn malformed_json_is_rejected_by_both() {
    for input in ["{", "[1,]", "{'a':1}", "nul", ""] {
        assert_eq!(harmony(input), None, "{input:?}");
        // `canonicalize_to_jcs(&str)` would treat the text as a string value, so use the strict
        // entry point, which parses the text as JSON.
        assert!(
            polyproto::JcsJson::strict_from_str(input).is_err(),
            "{input:?}"
        );
    }
}
