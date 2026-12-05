// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

use super::{ExtensionError, Version, VersionReq};

fn v(s: &str) -> Version {
    s.parse().unwrap()
}

fn req(s: &str) -> VersionReq {
    s.parse().unwrap()
}

#[test]
fn parses_and_prints_semver() {
    assert_eq!(v("1.2.3").to_string(), "1.2.3");
    assert_eq!(v("0.1.0").to_string(), "0.1.0");
    assert_eq!(v("1.0.0-rc.1").to_string(), "1.0.0-rc.1");
    // Build metadata is accepted and dropped.
    assert_eq!(v("1.0.0+build5").to_string(), "1.0.0");
}

#[test]
fn rejects_malformed_versions() {
    for bad in [
        "", "1", "1.2", "1.2.3.4", "01.2.3", "1.2.x", "-1.0.0", "1.0.0-", "1.0.0-01", " 1.0.0",
    ] {
        assert!(bad.parse::<Version>().is_err(), "{bad:?} must not parse");
    }
}

#[test]
fn orders_by_semver_precedence() {
    let ordered = [
        "0.9.0",
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
        "1.0.1",
        "1.1.0",
        "2.0.0",
    ];
    for pair in ordered.windows(2) {
        assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
    }
}

#[test]
fn requirement_syntax_of_section_13_4() {
    // `1.0.0`: major 1, minor 0, patch 0 or greater.
    let r = req("1.0.0");
    assert!(r.matches(&v("1.0.0")));
    assert!(r.matches(&v("1.0.7")));
    assert!(!r.matches(&v("1.1.0")));
    assert!(!r.matches(&v("2.0.0")));
    assert!(!r.matches(&v("0.9.9")));
    // `1.2.3` needs at least patch 3.
    assert!(!req("1.2.3").matches(&v("1.2.2")));
    assert!(req("1.2.3").matches(&v("1.2.3")));
    // `1.0`: patch unimportant.
    let r = req("1.0");
    assert!(r.matches(&v("1.0.0")) && r.matches(&v("1.0.9")));
    assert!(!r.matches(&v("1.1.0")));
    // `1`: any 1.x.y.
    let r = req("1");
    assert!(r.matches(&v("1.0.0")) && r.matches(&v("1.9.9")));
    assert!(!r.matches(&v("2.0.0")) && !r.matches(&v("0.1.0")));
}

#[test]
fn prereleases_never_satisfy_a_requirement() {
    assert!(!req("1").matches(&v("1.0.0-rc.1")));
}

#[test]
fn requirement_roundtrips_and_rejects_garbage() {
    for s in ["1", "1.0", "1.0.0", "0.1"] {
        assert_eq!(req(s).to_string(), s);
    }
    for bad in ["", "x", "1.x", "1.0.0.0", "^1", ">=1", "1.0.0-rc"] {
        assert!(bad.parse::<VersionReq>().is_err(), "{bad:?} must not parse");
    }
}

#[test]
fn selects_the_highest_matching_version() {
    let all = [
        v("1.0.0"),
        v("1.2.0"),
        v("1.1.5"),
        v("2.0.0"),
        v("1.3.0-rc.1"),
    ];
    assert_eq!(req("1").select(all.iter()), Some(&v("1.2.0")));
    assert_eq!(req("1.1").select(all.iter()), Some(&v("1.1.5")));
    assert_eq!(req("3").select(all.iter()), None);
}

#[test]
fn negotiation_explains_failures() {
    let offer = ["1.0.0", "1.1.0"];
    let yanked = ["1.2.0"];
    let ok = super::negotiate(
        "x",
        &req("1"),
        offer.iter().map(|s| v(s)),
        yanked.iter().map(|s| v(s)),
    );
    assert_eq!(ok.unwrap(), v("1.1.0"));
    // Only a yanked version fits.
    let err = super::negotiate(
        "x",
        &req("1.2"),
        offer.iter().map(|s| v(s)),
        yanked.iter().map(|s| v(s)),
    );
    assert!(matches!(err, Err(ExtensionError::Yanked { .. })), "{err:?}");
    // Nothing fits: the major differs.
    let err = super::negotiate(
        "x",
        &req("2"),
        offer.iter().map(|s| v(s)),
        yanked.iter().map(|s| v(s)),
    );
    match err {
        Err(ExtensionError::IncompatibleVersion { available, .. }) => {
            assert_eq!(available, ["1.0.0", "1.1.0"]);
        }
        other => panic!("{other:?}"),
    }
}
