// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Federation IDs, session IDs and pDNs: both sides on the same edge cases. Each row states what
//! each side does today; a row that changes means one side changed behaviour. Rows where the two
//! differ are recorded in `docs/spec-notes.md` ("Interop with polyproto-rs").

use std::str::FromStr;

use harmony_core::{dn::Pdn, fid::Fid, session_id::SessionId as HSessionId};
use polyproto::types::{ActorDN, FederationId, HomeServerDN, SessionId};
use x509_cert::name::RdnSequence;

fn fid_cases() -> Vec<(String, bool, bool)> {
    let a = |n: usize| "a".repeat(n);
    let dom = |last: usize| format!("{}.{}.{}.{}", a(63), a(63), a(63), a(last));
    let mut rows: Vec<(String, bool, bool)> = [
        // input, harmony accepts, polyproto-rs accepts
        ("alice@example.com", true, true),
        ("a@b", true, true),
        ("alice@example.com:8080", true, true),
        ("alice@example.com:65535", true, true),
        ("alice@example.com:65536", false, false),
        ("alice@example.com:99999", false, false),
        ("alice@example.com:", false, false),
        ("alice@example.com:80a", false, false),
        ("@example.com", false, false),
        ("alice@", false, false),
        ("al ice@example.com", false, false),
        ("foo bar alice@example.com", false, false),
        ("alice@@example.com", false, false),
        ("alice@example.com.", false, false),
        ("alice@exa_mple.com", false, false),
        ("alice@exa..mple.com", false, false),
        ("!alice@example.com", false, false),
        ("alice+tag@example.com", true, true),
        ("alice%x@example.com", true, true),
        ("\u{f1}@example.com", false, false),
        ("alice@127.0.0.1", true, true),
        ("alice@localhost", true, true),
        ("alice@example.com\n", false, false),
        ("alice@example.com/x", false, false),
        // Disagreements.
        // Spec: FIDs "are case-insensitive". Harmony lowercases, polyproto-rs rejects.
        ("Alice@example.com", true, false),
        ("alice@Example.COM", true, false),
        ("ALICE@EXAMPLE.COM", true, false),
        // The regex admits port 0; Harmony requires 1 to 65535.
        ("alice@example.com:0", false, true),
        // DNS label and length rules, which the regex does not state.
        ("alice@-example.com", false, true),
        ("alice@example-.com", false, true),
    ]
    .into_iter()
    .map(|(s, h, p)| (s.to_owned(), h, p))
    .collect();
    rows.push((format!("{}@example.com", a(160)), true, true));
    rows.push((format!("{}@example.com", a(161)), false, false));
    rows.push((format!("alice@{}.com", a(63)), true, true));
    rows.push((format!("alice@{}.com", a(64)), false, true));
    rows.push((format!("alice@{}", dom(61)), true, true));
    rows.push((format!("alice@{}", dom(62)), false, true));
    rows
}

#[test]
fn federation_ids_on_edge_cases() {
    let mut wrong = Vec::new();
    for (input, harmony, polyproto) in fid_cases() {
        let h = Fid::from_str(&input).is_ok();
        let p = FederationId::new(&input).is_ok();
        if (h, p) != (harmony, polyproto) {
            let short: String = input.chars().take(30).collect();
            wrong.push(format!(
                "{short:?} ({}): harmony {h}, polyproto-rs {p}",
                input.len()
            ));
        }
    }
    assert!(wrong.is_empty(), "behaviour changed:\n{}", wrong.join("\n"));
}

#[test]
fn accepted_federation_ids_mean_the_same() {
    for s in [
        "alice@example.com",
        "alice@example.com:8080",
        "a.b_c%d+e-f@sub.example.org",
    ] {
        assert_eq!(Fid::from_str(s).unwrap().to_string(), s);
        assert_eq!(FederationId::new(s).unwrap().to_string(), s);
    }
}

#[test]
fn session_ids_agree() {
    let long = "x".repeat(32);
    let too_long = "x".repeat(33);
    // Every ASCII character is an IA5String character; non-ASCII is not.
    for (s, ok) in [
        ("", false),
        ("a", true),
        (long.as_str(), true),
        (too_long.as_str(), false),
        ("laptop 1", true),
        ("\u{1}\u{2}", true),
        ("tab\t", true),
        ("\u{7f}", true),
        ("\0", true),
        ("\u{e9}", false),
    ] {
        assert_eq!(s.parse::<HSessionId>().is_ok(), ok, "harmony {s:?}");
        assert_eq!(
            SessionId::new_validated(s).is_ok(),
            ok,
            "polyproto-rs {s:?}"
        );
    }
}

#[test]
fn pdns_agree_on_the_structure() {
    const UNIQUE: &str = "uniqueIdentifier=laptop";
    let cases: Vec<(&str, String, bool, bool)> = vec![
        // name, RFC 4514 text, harmony accepts, polyproto-rs accepts (actor pDN)
        (
            "valid",
            format!("cn=alice,UID=alice@example.com,{UNIQUE},dc=example,dc=com"),
            true,
            true,
        ),
        (
            "polyproto-rs order",
            format!("{UNIQUE},cn=alice,UID=alice@example.com,dc=example,dc=com"),
            true,
            true,
        ),
        (
            "no cn",
            format!("UID=alice@example.com,{UNIQUE},dc=example,dc=com"),
            false,
            false,
        ),
        (
            "no session id",
            "cn=alice,UID=alice@example.com,dc=example,dc=com".into(),
            false,
            false,
        ),
        (
            "no UID",
            format!("cn=alice,{UNIQUE},dc=example,dc=com"),
            false,
            false,
        ),
        (
            "duplicate cn",
            format!("cn=alice,cn=bob,UID=alice@example.com,{UNIQUE},dc=example,dc=com"),
            false,
            false,
        ),
        (
            "no dc",
            format!("cn=alice,UID=alice@example.com,{UNIQUE}"),
            false,
            false,
        ),
        (
            "cn differs from UID local name",
            format!("cn=bob,UID=alice@example.com,{UNIQUE},dc=example,dc=com"),
            false,
            false,
        ),
        (
            "extra ou",
            format!("ou=staff,cn=alice,UID=alice@example.com,{UNIQUE},dc=example,dc=com"),
            true,
            true,
        ),
        (
            "session id of 33",
            format!(
                "cn=alice,UID=alice@example.com,uniqueIdentifier={},dc=example,dc=com",
                "x".repeat(33)
            ),
            false,
            false,
        ),
        // Disagreements: polyproto-rs never compares `dc` with the UID's domain.
        (
            "dc differs from UID domain",
            format!("cn=alice,UID=alice@example.com,{UNIQUE},dc=other,dc=com"),
            false,
            true,
        ),
        (
            "dc in the wrong order",
            format!("cn=alice,UID=alice@example.com,{UNIQUE},dc=com,dc=example"),
            false,
            true,
        ),
    ];
    for (name, s, harmony, polyproto) in cases {
        let h = Pdn::parse_actor(&s).is_ok();
        let p = RdnSequence::from_str(&s)
            .ok()
            .and_then(|r| ActorDN::try_from(r).ok())
            .is_some();
        assert_eq!((h, p), (harmony, polyproto), "{name}: {s}");
    }
}

#[test]
fn home_server_pdns_agree() {
    for (name, s, ok) in [
        ("valid", "dc=example,dc=com", true),
        ("with cn", "cn=alice,dc=example,dc=com", false),
        ("with UID", "UID=alice@example.com,dc=example,dc=com", false),
        (
            "with session id",
            "uniqueIdentifier=x,dc=example,dc=com",
            false,
        ),
        ("no dc", "ou=x", false),
        ("extra ou", "ou=x,dc=example,dc=com", true),
    ] {
        assert_eq!(Pdn::parse_home_server(s).is_ok(), ok, "harmony {name}");
        let p = RdnSequence::from_str(s)
            .ok()
            .and_then(|r| HomeServerDN::try_from(r).ok())
            .is_some();
        assert_eq!(p, ok, "polyproto-rs {name}");
    }
}
