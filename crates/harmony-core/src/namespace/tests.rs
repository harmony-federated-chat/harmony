// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

use super::*;

fn ns(s: &str) -> Namespace {
    s.parse().unwrap_or_else(|e| panic!("{s:?}: {e}"))
}

// §3.5: "When no scheme is given, HTTPS MUST be assumed", and the namespace
// MUST be transformed to `https://...` before parsing.
#[test]
fn schemeless_becomes_https() {
    let n = ns("polyproto.org/chat");
    assert_eq!(n.as_str(), "https://polyproto.org/chat");
    assert_eq!(n.scheme(), "https");
    assert!(n.is_https());
    assert_eq!(ns("polyproto.org/core"), ns("https://polyproto.org/core"));
    assert_eq!(ns("example.com").as_str(), "https://example.com");
}

// A bare `host:port` is not a scheme.
#[test]
fn host_with_port_is_schemeless() {
    assert_eq!(
        ns("example.com:8443/x").as_str(),
        "https://example.com:8443/x"
    );
    assert_eq!(ns("example.com:8443").scheme(), "https");
    assert_eq!(ns("localhost:80?q=1").as_str(), "https://localhost:80?q=1");
}

// §3.5: namespace "could be a https:// URL or an OID URI, among others".
#[test]
fn explicit_schemes() {
    assert_eq!(ns("https://example.com/ext").scheme(), "https");
    let oid = ns("urn:oid:1.3.6.1.4.1.61536.1.1");
    assert_eq!(oid.scheme(), "urn");
    assert!(!oid.is_https());
    assert_eq!(oid.as_str(), "urn:oid:1.3.6.1.4.1.61536.1.1");
    assert_eq!(ns("http://example.com/x").scheme(), "http");
    assert_eq!(ns("custom+x.y-z:something").scheme(), "custom+x.y-z");
}

// RFC 3986 §6.2.2.1: scheme and host are case-insensitive.
#[test]
fn normalises_case_of_scheme_and_host() {
    assert_eq!(
        ns("HTTPS://Example.COM/Path").as_str(),
        "https://example.com/Path"
    );
    assert_eq!(
        ns("Polyproto.ORG/Chat").as_str(),
        "https://polyproto.org/Chat"
    );
    assert_eq!(ns("URN:OID:1.2.3").scheme(), "urn");
}

// RFC 3986 §3: syntax.
#[test]
fn rejects_malformed_uris() {
    for s in [
        "",
        " ",
        "https://",
        "https:///path",
        "//example.com/x",
        "/just/a/path",
        "?query",
        "#frag",
        "https://exa mple.com",
        "https://example.com/a b",
        "https://example.com/\u{e9}",
        "https://example.com/%zz",
        "https://example.com/%4",
        "https://example.com/\n",
        "https://example.com/<>",
        "https://example.com/\"",
        "https://example.com/\\",
        "https://example.com/{}",
        "https://example.com:port/x",
        "https://example.com:99999/x",
        "https://[::1/x",
        "urn:",
        "a:",
        "1http://example.com",
        ":foo",
    ] {
        assert!(s.parse::<Namespace>().is_err(), "{s:?} should be rejected");
    }
}

#[test]
fn accepts_valid_uri_characters() {
    ns("https://example.com/a/b-c_d.e~f%20g?x=1&y=2#frag");
    ns("https://user@example.com:8080/x");
    ns("https://[::1]:8080/x");
    ns("urn:isbn:0451450523");
    ns("mailto:a@example.com");
}

#[test]
fn round_trip_and_serde() {
    let n = ns("polyproto.org/chat");
    assert_eq!(n.to_string(), "https://polyproto.org/chat");
    assert_eq!(Namespace::try_from(n.to_string().as_str()).unwrap(), n);
    let j = serde_json::to_string(&n).unwrap();
    assert_eq!(j, "\"https://polyproto.org/chat\"");
    assert_eq!(serde_json::from_str::<Namespace>(&j).unwrap(), n);
    // Deserialisation applies the same HTTPS default.
    assert_eq!(
        serde_json::from_str::<Namespace>("\"polyproto.org/chat\"").unwrap(),
        n
    );
    assert!(serde_json::from_str::<Namespace>("\"\"").is_err());
}

#[test]
fn never_panics_on_junk() {
    for s in [
        "%",
        "[",
        "]",
        "::::",
        "a:b:c",
        "\0",
        "é",
        "https://[",
        "https://%",
        "@",
        "https://@",
    ] {
        let _ = s.parse::<Namespace>();
    }
}
