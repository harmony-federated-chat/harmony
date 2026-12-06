// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

use super::*;
use crate::keys::SigningKey;
use crate::message::CacheValidity;
use crate::test_utils::{self, NOW};

use ContinuityProfile::{Availability, Baseline, Restricted};

fn facts() -> Facts {
    Facts {
        cache_valid: true,
        home_unreachable: false,
        cert_expired: false,
        cert_revoked: false,
        session_valid: true,
    }
}

// ---- profiles (§11.2) ----

#[test]
fn profiles_are_look_up_tables_that_only_grow() {
    use Operation::*;
    for op in [ResignMessages, CompleteKeyChallenge] {
        assert!(Baseline.allows(op) && Restricted.allows(op) && Availability.allows(op));
    }
    for op in [ReadStoredData, ReceiveEvents] {
        assert!(!Baseline.allows(op));
        assert!(Restricted.allows(op) && Availability.allows(op));
    }
    for op in [SendMessage, NonSensitiveWrite] {
        assert!(!Baseline.allows(op) && !Restricted.allows(op));
        assert!(Availability.allows(op));
    }
    // Never, in any profile.
    for op in [
        IssueOrRenewFsat,
        ExtendSession,
        NewServiceRelationship,
        IssueIdCert,
    ] {
        assert!(!Baseline.allows(op) && !Restricted.allows(op) && !Availability.allows(op));
    }
}

// ---- reachability (§11.2.2) ----

#[test]
fn a_home_server_is_unreachable_after_three_attempts_a_minute_apart() {
    let mut r = Reachability::new(3, 60);
    r.failed(1000);
    r.failed(1060);
    assert!(!r.is_unreachable());
    r.failed(1120);
    assert!(r.is_unreachable());
    assert_eq!(r.attempts(), 3);
}

#[test]
fn attempts_closer_than_the_gap_count_once() {
    let mut r = Reachability::new(3, 60);
    for t in [1000, 1001, 1030, 1059] {
        r.failed(t);
    }
    assert_eq!(r.attempts(), 1);
    assert!(!r.is_unreachable());
}

#[test]
fn one_answer_resets_the_count() {
    let mut r = Reachability::new(3, 60);
    r.failed(1000);
    r.failed(1060);
    r.failed(1120);
    r.reached();
    assert!(!r.is_unreachable());
    assert_eq!(r.attempts(), 0);
    r.failed(1180);
    assert!(!r.is_unreachable());
}

#[test]
fn a_zero_gap_counts_every_attempt() {
    let mut r = Reachability::new(2, 0);
    r.failed(5);
    r.failed(5);
    assert!(r.is_unreachable());
}

// ---- mode changes (§11.2.2, §11.2.3, §11.3) ----

#[test]
fn a_session_enters_restricted_when_cache_expired_and_home_unreachable() {
    let f = Facts {
        cache_valid: false,
        home_unreachable: true,
        ..facts()
    };
    assert_eq!(
        ContinuityState::Normal.next(&f),
        ContinuityState::In(Restricted)
    );
}

#[test]
fn a_session_stays_normal_while_the_home_server_has_not_been_deemed_unreachable() {
    let f = Facts {
        cache_valid: false,
        home_unreachable: false,
        ..facts()
    };
    assert_eq!(ContinuityState::Normal.next(&f), ContinuityState::Normal);
}

#[test]
fn restricted_and_availability_leave_continuity_when_the_cache_is_valid_again() {
    for profile in [Restricted, Availability] {
        assert_eq!(
            ContinuityState::In(profile).next(&facts()),
            ContinuityState::Normal
        );
    }
}

#[test]
fn availability_is_never_downgraded_to_restricted() {
    let down = Facts {
        cache_valid: false,
        home_unreachable: true,
        ..facts()
    };
    assert_eq!(
        ContinuityState::In(Availability).next(&down),
        ContinuityState::In(Availability)
    );
}

#[test]
fn expiry_revocation_or_an_invalid_session_downgrade_to_baseline() {
    let base = Facts {
        cache_valid: false,
        home_unreachable: true,
        ..facts()
    };
    for f in [
        Facts {
            cert_expired: true,
            ..base
        },
        Facts {
            cert_revoked: true,
            ..base
        },
        Facts {
            session_valid: false,
            ..base
        },
    ] {
        for profile in [Restricted, Availability] {
            assert_eq!(
                ContinuityState::In(profile).next(&f),
                ContinuityState::In(Baseline)
            );
        }
    }
}

#[test]
fn baseline_ends_only_when_the_certificate_validates_again() {
    let down = Facts {
        cache_valid: false,
        home_unreachable: true,
        cert_expired: true,
        ..facts()
    };
    assert_eq!(
        ContinuityState::In(Baseline).next(&down),
        ContinuityState::In(Baseline)
    );
    // Recovered, but the certificate is revoked or expired: still baseline.
    let revoked = Facts {
        cert_revoked: true,
        ..facts()
    };
    assert_eq!(
        ContinuityState::In(Baseline).next(&revoked),
        ContinuityState::In(Baseline)
    );
    assert_eq!(
        ContinuityState::In(Baseline).next(&facts()),
        ContinuityState::Normal
    );
}

#[test]
fn only_restricted_upgrades_to_availability() {
    assert_eq!(
        ContinuityState::In(Restricted).upgraded(),
        Some(ContinuityState::In(Availability))
    );
    assert_eq!(ContinuityState::Normal.upgraded(), None);
    assert_eq!(ContinuityState::In(Baseline).upgraded(), None);
    assert_eq!(ContinuityState::In(Availability).upgraded(), None);
}

#[test]
fn transitions_become_events() {
    use ContinuityState::{In, Normal};
    let ev = |a, b| ContinuityState::event(a, b);
    assert_eq!(
        ev(Normal, In(Restricted)),
        Some(ContinuityModeChange::Entered {
            profile: Restricted
        })
    );
    assert_eq!(
        ev(In(Restricted), In(Availability)),
        Some(ContinuityModeChange::Entered {
            profile: Availability
        })
    );
    assert_eq!(
        ev(In(Restricted), Normal),
        Some(ContinuityModeChange::Left { reason: None })
    );
    assert_eq!(ev(In(Restricted), In(Restricted)), None);
    assert_eq!(ev(Normal, Normal), None);
}

#[test]
fn a_client_follows_the_events() {
    let mut state = ContinuityState::Normal;
    state.apply(&ContinuityModeChange::Entered {
        profile: Restricted,
    });
    assert_eq!(state, ContinuityState::In(Restricted));
    state.apply(&ContinuityModeChange::Entered {
        profile: Availability,
    });
    assert_eq!(state, ContinuityState::In(Availability));
    state.apply(&ContinuityModeChange::Left {
        reason: Some(LeftReason::Recovered),
    });
    assert_eq!(state, ContinuityState::Normal);
    assert!(!state.is_continuity());
}

// ---- resolving degraded messages (§11.4) ----

struct World {
    hs: test_utils::HomeServer,
    cert: crate::certs::IdCert,
}

fn world() -> World {
    let mut hs =
        test_utils::home_server_with_key(SigningKey::from_test_seed([1; 32]), "example.com");
    let alice = hs.issue_actor_with_key(
        SigningKey::from_test_seed([2; 32]),
        "alice@example.com",
        "laptop",
    );
    World {
        hs,
        cert: alice.cert,
    }
}

impl World {
    fn info(&self, before: u64, after: u64, invalidated: Option<u64>) -> CacheValidity {
        CacheValidity::sign(self.cert.serial(), before, after, invalidated, &self.hs.key)
    }

    fn resolve(&self, sent: u64, info: Option<&CacheValidity>) -> Resolution {
        resolve_degraded(sent, info, &self.cert, &self.hs.cert)
    }
}

#[test]
fn covering_evidence_makes_a_message_current_verified() {
    let w = world();
    let info = w.info(NOW, NOW + 3600, None);
    assert_eq!(
        w.resolve(NOW + 10, Some(&info)),
        Resolution::CurrentVerified
    );
}

#[test]
fn an_invalidation_before_the_send_time_revokes_the_message() {
    let w = world();
    let info = w.info(NOW, NOW + 3600, Some(NOW + 100));
    assert_eq!(w.resolve(NOW + 100, Some(&info)), Resolution::Revoked);
    assert_eq!(w.resolve(NOW + 500, Some(&info)), Resolution::Revoked);
    // Invalidated only after the message was sent: it was valid then.
    assert_eq!(
        w.resolve(NOW + 99, Some(&info)),
        Resolution::CurrentVerified
    );
}

#[test]
fn missing_uncovering_or_unsigned_evidence_keeps_the_message_degraded() {
    let w = world();
    assert_eq!(w.resolve(NOW + 10, None), Resolution::Degraded);
    let late = w.info(NOW + 20, NOW + 3600, None);
    assert_eq!(w.resolve(NOW + 10, Some(&late)), Resolution::Degraded);
    let forged = CacheValidity::sign(
        w.cert.serial(),
        NOW,
        NOW + 3600,
        None,
        &SigningKey::from_test_seed([9; 32]),
    );
    assert_eq!(w.resolve(NOW + 10, Some(&forged)), Resolution::Degraded);
    // Evidence for another serial does not verify.
    let mut other = w.hs.clone();
    let bob =
        other.issue_actor_with_key(SigningKey::from_test_seed([3; 32]), "bob@example.com", "x");
    assert_ne!(bob.cert.serial(), w.cert.serial());
    let for_bob = CacheValidity::sign(bob.cert.serial(), NOW, NOW + 3600, None, &w.hs.key);
    assert_eq!(w.resolve(NOW + 10, Some(&for_bob)), Resolution::Degraded);
}

#[test]
fn requests_cover_every_timestamp_with_few_windows() {
    let w = world();
    let wide = w.info(NOW, NOW + 3600, None);
    let times = [NOW + 5, NOW + 50, NOW + 100, NOW + 7200];
    // The newest timestamp is asked first.
    assert_eq!(
        uncovered(&times, None),
        vec![NOW + 7200, NOW + 100, NOW + 50, NOW + 5]
    );
    assert_eq!(uncovered(&times, Some(&wide)), vec![NOW + 7200]);
    assert_eq!(uncovered(&[], None), Vec::<u64>::new());
}
