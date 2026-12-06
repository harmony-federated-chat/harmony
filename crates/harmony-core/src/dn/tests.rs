// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

use super::*;

const ACTOR: &str = "cn=xenia,UID=xenia@example.com,uniqueIdentifier=laptop-1,dc=example,dc=com";

fn actor() -> Pdn {
    ACTOR.parse().unwrap()
}

// §3.3: pDN describing an actor: common name = local name, UID = full FID,
// uniqueIdentifier = session ID, at least one dc.
#[test]
fn parses_actor() {
    let p = actor();
    assert!(p.is_actor());
    assert_eq!(p.common_name(), Some("xenia"));
    assert_eq!(p.uid().unwrap().to_string(), "xenia@example.com");
    assert_eq!(p.session_id().unwrap().as_str(), "laptop-1");
    assert_eq!(p.domain_components(), ["example", "com"]);
    assert_eq!(p.to_string(), ACTOR);
}

// §3.3: pDN describing a home server: only dc attributes.
#[test]
fn parses_home_server() {
    let p: Pdn = "dc=chat,dc=example,dc=com".parse().unwrap();
    assert!(!p.is_actor());
    assert_eq!(p.common_name(), None);
    assert_eq!(p.uid(), None);
    assert_eq!(p.session_id(), None);
    assert_eq!(p.to_string(), "dc=chat,dc=example,dc=com");
    assert_eq!(Pdn::home_server("chat.example.com").unwrap(), p);
}

// A home server with a port (`a.localhost:8443`): the `dc` components are the labels of the
// domain name; the port is not part of a domain name and stays in the UID of actors.
#[test]
fn ported_hosts_keep_the_port_out_of_dc() {
    let p = Pdn::home_server("A.localhost:8443").unwrap();
    assert_eq!(p.to_string(), "dc=a,dc=localhost");
    assert_eq!(p, Pdn::home_server("a.localhost").unwrap());
    let fid: Fid = "xenia@a.localhost:8443".parse().unwrap();
    let a = Pdn::actor(&fid, "s1".parse().unwrap());
    assert_eq!(
        a.to_string(),
        "cn=xenia,UID=xenia@a.localhost:8443,uniqueIdentifier=s1,dc=a,dc=localhost"
    );
    assert_eq!(a.to_string().parse::<Pdn>().unwrap(), a);
    assert!(Pdn::home_server("a.localhost:0").is_err());
}

// §3.3: "MUST have at least one dc".
#[test]
fn requires_domain_component() {
    assert_eq!(
        "cn=xenia,UID=xenia@example.com,uniqueIdentifier=s"
            .parse::<Pdn>()
            .unwrap_err(),
        DnError::MissingDomainComponent
    );
    assert_eq!(
        "".parse::<Pdn>().unwrap_err(),
        DnError::MissingDomainComponent
    );
    assert_eq!(
        Pdn::home_server("").unwrap_err(),
        DnError::InvalidDomainComponent(FidError::EmptyDomain)
    );
}

// §3.3: actor MUST have common name, UID and uniqueIdentifier.
#[test]
fn actor_requires_all_attributes() {
    assert_eq!(
        "UID=xenia@example.com,uniqueIdentifier=s,dc=example,dc=com"
            .parse::<Pdn>()
            .unwrap_err(),
        DnError::MissingCommonName
    );
    assert_eq!(
        "cn=xenia,uniqueIdentifier=s,dc=example,dc=com"
            .parse::<Pdn>()
            .unwrap_err(),
        DnError::MissingUid
    );
    assert_eq!(
        "cn=xenia,UID=xenia@example.com,dc=example,dc=com"
            .parse::<Pdn>()
            .unwrap_err(),
        DnError::MissingUniqueIdentifier
    );
}

// §3.3: common name MUST be the local name; UID MUST equal the full FID.
#[test]
fn actor_consistency() {
    assert!(matches!(
        "cn=other,UID=xenia@example.com,uniqueIdentifier=s,dc=example,dc=com".parse::<Pdn>(),
        Err(DnError::CommonNameMismatch)
    ));
    // Stricter reading: the dc sequence is the FID's domain (docs/spec-notes.md).
    assert!(matches!(
        "cn=xenia,UID=xenia@example.com,uniqueIdentifier=s,dc=example,dc=org".parse::<Pdn>(),
        Err(DnError::DomainMismatch)
    ));
    assert!(matches!(
        "cn=xenia,UID=xenia@example.com,uniqueIdentifier=s,dc=com,dc=example".parse::<Pdn>(),
        Err(DnError::DomainMismatch)
    ));
    // The port is part of the FID but not of the dc sequence.
    let p: Pdn = "cn=a,UID=a@example.com:8080,uniqueIdentifier=s,dc=example,dc=com"
        .parse()
        .unwrap();
    assert_eq!(p.uid().unwrap().port(), Some(8080));
}

#[test]
fn invalid_uid_and_session_id() {
    assert!(matches!(
        "cn=a,UID=nonsense,uniqueIdentifier=s,dc=example,dc=com".parse::<Pdn>(),
        Err(DnError::InvalidUid(_))
    ));
    assert!(matches!(
        format!(
            "cn=a,UID=a@example.com,uniqueIdentifier={},dc=example,dc=com",
            "x".repeat(33)
        )
        .parse::<Pdn>(),
        Err(DnError::InvalidSessionId(_))
    ));
    assert!(matches!(
        "cn=a,UID=a@example.com,uniqueIdentifier=,dc=example,dc=com".parse::<Pdn>(),
        Err(DnError::InvalidSessionId(_))
    ));
    assert!(matches!(
        "dc=exa mple,dc=com".parse::<Pdn>(),
        Err(DnError::InvalidDomainComponent(_))
    ));
}

// §3.3: home server pDN MUST NOT have cn, UID or uniqueIdentifier.
#[test]
fn home_server_must_not_have_actor_attributes() {
    assert!(Pdn::parse_home_server("dc=example,dc=com").is_ok());
    for s in [
        "cn=x,dc=example,dc=com",
        "UID=x@example.com,dc=example,dc=com",
        "uniqueIdentifier=s,dc=example,dc=com",
        ACTOR,
    ] {
        assert_eq!(
            Pdn::parse_home_server(s).unwrap_err(),
            DnError::UnexpectedActorAttribute,
            "{s}"
        );
    }
    assert!(Pdn::parse_actor(ACTOR).is_ok());
    assert_eq!(
        Pdn::parse_actor("dc=example,dc=com").unwrap_err(),
        DnError::MissingCommonName
    );
}

#[test]
fn duplicate_attributes_rejected() {
    for s in [
        "cn=a,cn=a,UID=a@example.com,uniqueIdentifier=s,dc=example,dc=com",
        "cn=a,UID=a@example.com,UID=a@example.com,uniqueIdentifier=s,dc=example,dc=com",
        "cn=a,UID=a@example.com,uniqueIdentifier=s,uniqueIdentifier=t,dc=example,dc=com",
    ] {
        assert!(
            matches!(s.parse::<Pdn>(), Err(DnError::DuplicateAttribute(_))),
            "{s}"
        );
    }
}

// §3.3: "MAY have other attributes" that don't conflict with the above.
#[test]
fn other_attributes_allowed() {
    let p: Pdn = "O=Example Org,cn=a,UID=a@example.com,uniqueIdentifier=s,dc=example,dc=com"
        .parse()
        .unwrap();
    assert_eq!(p.other_attributes().len(), 1);
    assert_eq!(p.other_attributes()[0].name(), "O");
    assert_eq!(p.other_attributes()[0].value(), "Example Org");
    assert_eq!(p.to_string().parse::<Pdn>().unwrap(), p);
    let s = Pdn::home_server("example.com")
        .unwrap()
        .with_attribute("2.5.4.10", "Org")
        .unwrap();
    assert_eq!(s.to_string(), "2.5.4.10=Org,dc=example,dc=com");
    // Attributes that would conflict cannot be added as "other".
    for name in [
        "cn",
        "CN",
        "uid",
        "uniqueIdentifier",
        "UNIQUEIDENTIFIER",
        "dc",
    ] {
        assert_eq!(
            Pdn::home_server("example.com")
                .unwrap()
                .with_attribute(name, "x")
                .unwrap_err(),
            DnError::ReservedAttribute,
            "{name}"
        );
    }
    assert!(
        Pdn::home_server("example.com")
            .unwrap()
            .with_attribute("bad name", "x")
            .is_err()
    );
}

// Attribute type names are case-insensitive; dc and cn compare lowercase.
#[test]
fn case_handling() {
    let p: Pdn = "CN=Xenia,uid=XENIA@EXAMPLE.COM,UNIQUEIDENTIFIER=Sess,DC=Example,DC=COM"
        .parse()
        .unwrap();
    assert_eq!(
        p.to_string(),
        "cn=xenia,UID=xenia@example.com,uniqueIdentifier=Sess,dc=example,dc=com"
    );
    // Session IDs are case-sensitive.
    assert_eq!(p.session_id().unwrap().as_str(), "Sess");
}

// RFC 4514 escaping of session IDs, which may contain any IA5 character.
#[test]
fn escaping_round_trip() {
    for sid in [
        "a,b", "a+b", "a\"b", "a;b", "a<b>c", "a\\b", " lead", "trail ", "#hash", "a=b", "tab\tx",
        "nul\0x", "del\x7f", "x",
    ] {
        let p = Pdn::actor(
            &"a@example.com".parse().unwrap(),
            SessionId::try_from(sid).unwrap(),
        );
        let s = p.to_string();
        let back: Pdn = s.parse().unwrap_or_else(|e| panic!("{s}: {e}"));
        assert_eq!(back, p, "{s}");
        assert_eq!(back.session_id().unwrap().as_str(), sid);
    }
    let p: Pdn = r"cn=a,UID=a@example.com,uniqueIdentifier=a\,b\2cc,dc=example,dc=com"
        .parse()
        .unwrap();
    assert_eq!(p.session_id().unwrap().as_str(), "a,b,c");
}

#[test]
fn syntax_errors() {
    for s in [
        "dc=example,,dc=com",
        "dc=example,dc=com,",
        ",dc=com",
        "dc",
        "=x,dc=com",
        "dc=a+dc=b",
        "dc=example, dc=com",
        "dc=example;dc=com",
        "dc=\"example\",dc=com",
        "dc=#0c01,dc=com",
        r"dc=ex\zample,dc=com",
        r"dc=ex\2,dc=com",
        r"dc=\ff,dc=com",
        "dc=ex ample,dc=com",
        "1bad=x,dc=com",
        "a b=x,dc=com",
    ] {
        assert!(s.parse::<Pdn>().is_err(), "{s:?} should be rejected");
    }
}

#[test]
fn builders() {
    let fid: Fid = "xenia@chat.example.com:81".parse().unwrap();
    let p = Pdn::actor(&fid, SessionId::try_from("s1").unwrap());
    assert_eq!(
        p.to_string(),
        "cn=xenia,UID=xenia@chat.example.com:81,uniqueIdentifier=s1,dc=chat,dc=example,dc=com"
    );
    assert_eq!(p.to_string().parse::<Pdn>().unwrap(), p);
    assert!(Pdn::home_server("-bad.com").is_err());
}

#[test]
fn serde_as_string() {
    let p = actor();
    let j = serde_json::to_string(&p).unwrap();
    assert_eq!(serde_json::from_str::<Pdn>(&j).unwrap(), p);
    assert!(serde_json::from_str::<Pdn>("\"cn=x\"").is_err());
}

#[test]
fn never_panics_on_junk() {
    for s in [
        "\\",
        "=",
        ",",
        "\\\\\\",
        "dc=\\",
        "dc=\\0",
        "dc=é",
        "dc=\\c3",
        "dc=\\c3\\28",
        "\0",
    ] {
        let _ = s.parse::<Pdn>();
    }
}
