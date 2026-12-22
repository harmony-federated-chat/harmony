// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The offer/answer bookkeeping of one voice connection (harmony-voice §4.2): perfect
//! negotiation with the client polite and the host impolite. It holds no I/O: the
//! [`super::VoiceSession`] asks it what to do and does it.

use std::time::Duration;

/// What the next offer must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Want {
    Nothing,
    Offer,
    /// An offer with new ICE credentials (§4.7).
    Restart,
}

/// How many times in a row the host may refuse our offer as `UNAVAILABLE` before the client
/// gives up and reports it.
const UNAVAILABLE_LIMIT: u32 = 5;
/// How long a `RATE_LIMITED` refusal without a `details.retry_after` holds the next offer.
const RATE_LIMITED_RETRY: Duration = Duration::from_secs(10);

/// The longest a host's `details.retry_after` may hold the next offer.
const RATE_LIMITED_MAX: Duration = Duration::from_secs(60);

/// The delay a `RATE_LIMITED` refusal asks for: `details.retry_after` seconds, held between
/// `floor` (1 s in a client) and 60 s so a host can neither make the client loop nor stop it
/// offering. `None` for a missing, negative or non-numeric value (the default delay applies).
/// Never panics on host input.
pub(crate) fn rate_limit_delay(details: &serde_json::Value, floor: Duration) -> Option<Duration> {
    let seconds = details["retry_after"].as_f64().filter(|s| *s >= 0.0)?;
    let clamped = seconds
        .min(RATE_LIMITED_MAX.as_secs_f64())
        .max(floor.as_secs_f64());
    Some(Duration::from_secs_f64(clamped))
}

/// What to do after the host refused our offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The refusal named no offer of ours (late, or the offer was rolled back already).
    Stale,
    /// Roll back; the host was busy offering: offer again after its offer was answered, or
    /// when `retry_timeout` is called if it never comes.
    RetryAfterHostOffer,
    /// Roll back; offer again once this long has passed (`retry_timeout`): the host limited
    /// our signalling (`RATE_LIMITED`).
    RetryAfter(Duration),
    /// Roll back and report; the previous local description stays (`VALIDATION_FAILED`, ...).
    GiveUp,
}

/// The state of the offer/answer exchange.
#[derive(Debug)]
pub(crate) struct Negotiator {
    next_seq: u64,
    /// Our offer the host has not answered: its seq and whether it restarts ICE.
    outstanding: Option<(u64, bool)>,
    want: Want,
    /// The host refused our offer as busy: wait for its offer before offering again.
    wait_for_host: bool,
    unavailable_streak: u32,
    /// Counts the waits for the host's offer, so the timer of an earlier one does not end a
    /// later one.
    wait_gen: u64,
}

impl Negotiator {
    pub(crate) const fn new() -> Self {
        Self {
            next_seq: 1,
            outstanding: None,
            want: Want::Nothing,
            wait_for_host: false,
            unavailable_streak: 0,
            wait_gen: 0,
        }
    }

    /// The media's tracks changed (or this is the first offer): an offer is due.
    pub(crate) fn want_offer(&mut self) {
        self.want = self.want.max(Want::Offer);
    }

    /// ICE must restart: an offer with new credentials is due.
    pub(crate) fn want_restart(&mut self) {
        self.want = Want::Restart;
    }

    /// Whether an offer is due and may be made now. Returns whether it restarts ICE. The want
    /// is cleared; [`Negotiator::offer_failed`] puts it back.
    pub(crate) fn take_offer(&mut self) -> Option<bool> {
        if self.outstanding.is_some() || self.wait_for_host {
            return None;
        }
        match std::mem::replace(&mut self.want, Want::Nothing) {
            Want::Nothing => None,
            Want::Offer => Some(false),
            Want::Restart => Some(true),
        }
    }

    /// The offer taken could not be made.
    pub(crate) fn offer_failed(&mut self, restart: bool) {
        self.want = self
            .want
            .max(if restart { Want::Restart } else { Want::Offer });
    }

    /// The offer was sent: its `seq`.
    pub(crate) fn offer_sent(&mut self, restart: bool) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.outstanding = Some((seq, restart));
        seq
    }

    /// The host's answer to `seq`. `false` for one that answers nothing outstanding (stale, or
    /// our offer was rolled back): ignore it.
    pub(crate) fn host_answer(&mut self, seq: u64) -> bool {
        if self.outstanding.map(|(s, _)| s) == Some(seq) {
            self.outstanding = None;
            self.unavailable_streak = 0;
            true
        } else {
            false
        }
    }

    /// The host offers. Returns whether our own outstanding offer must be rolled back first
    /// (glare, §4.2 rule 4: the client is polite); that offer is made again afterwards.
    pub(crate) fn host_offer(&mut self) -> bool {
        self.unavailable_streak = 0;
        match self.outstanding.take() {
            Some((_, restart)) => {
                self.offer_failed(restart);
                true
            }
            None => false,
        }
    }

    /// The host's offer was answered (or failed): offers of ours may follow.
    pub(crate) fn host_offer_done(&mut self) {
        self.wait_for_host = false;
    }

    /// The host refused our offer `seq` (`details.seq`; `None` from a host that does not name
    /// it: the outstanding one) with Command Error `code`. A refusal of an offer rolled back
    /// already is stale: it must not undo the offer made after it.
    ///
    /// `RATE_LIMITED` is a delay, not a refusal: the change is offered again after
    /// `retry_after` (10 s when the host names none), as often as the host keeps limiting, and
    /// it does not count towards the `UNAVAILABLE` limit.
    pub(crate) fn offer_refused(
        &mut self,
        code: &str,
        seq: Option<u64>,
        retry_after: Option<Duration>,
    ) -> Refusal {
        let Some((_, restart)) = self
            .outstanding
            .take_if(|(s, _)| seq.is_none_or(|seq| seq == *s))
        else {
            return Refusal::Stale;
        };
        if code == "RATE_LIMITED" {
            self.offer_failed(restart);
            self.wait_for_host = true;
            self.wait_gen += 1;
            return Refusal::RetryAfter(retry_after.unwrap_or(RATE_LIMITED_RETRY));
        }
        if code == "UNAVAILABLE" && self.unavailable_streak < UNAVAILABLE_LIMIT {
            self.unavailable_streak += 1;
            self.offer_failed(restart);
            self.wait_for_host = true;
            self.wait_gen += 1;
            Refusal::RetryAfterHostOffer
        } else {
            if code == "UNAVAILABLE" {
                // Giving up must not lose the change: it is offered at the next chance.
                self.offer_failed(restart);
            }
            self.unavailable_streak = 0;
            Refusal::GiveUp
        }
    }

    /// The host's offer did not come after an `UNAVAILABLE`: offer again anyway.
    pub(crate) fn retry_timeout(&mut self, token: u64) {
        if token == self.wait_gen {
            self.wait_for_host = false;
        }
    }

    /// Identifies the current wait for the host's offer, for [`Negotiator::retry_timeout`].
    pub(crate) const fn wait_token(&self) -> u64 {
        self.wait_gen
    }

    /// The `seq` of our offer the host has not answered yet.
    pub(crate) fn outstanding(&self) -> Option<u64> {
        self.outstanding.map(|(seq, _)| seq)
    }

    #[cfg(test)]
    pub(crate) const fn waiting_for_host(&self) -> bool {
        self.wait_for_host
    }

    #[cfg(test)]
    pub(crate) const fn has_outstanding(&self) -> bool {
        self.outstanding.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_offer_has_seq_1_and_each_next_one_counts_up() {
        let mut n = Negotiator::new();
        assert_eq!(n.take_offer(), None, "nothing is due before the media asks");
        n.want_offer();
        assert_eq!(n.take_offer(), Some(false));
        assert_eq!(n.offer_sent(false), 1);
        assert_eq!(n.take_offer(), None);
        assert!(n.host_answer(1));
        n.want_offer();
        assert_eq!(n.take_offer(), Some(false));
        assert_eq!(n.offer_sent(false), 2);
    }

    #[test]
    fn a_change_while_an_offer_is_outstanding_waits_for_its_answer() {
        let mut n = Negotiator::new();
        n.want_offer();
        n.take_offer();
        n.offer_sent(false);
        n.want_offer();
        assert_eq!(n.take_offer(), None, "one outstanding offer at a time");
        assert!(n.host_answer(1));
        assert_eq!(n.take_offer(), Some(false), "now the change is offered");
    }

    #[test]
    fn glare_rolls_the_own_offer_back_and_offers_again_afterwards() {
        let mut n = Negotiator::new();
        n.want_offer();
        n.take_offer();
        n.offer_sent(false);
        assert!(n.host_offer(), "the outstanding offer is rolled back");
        assert!(
            !n.host_answer(1),
            "no answer will come for the offer rolled back"
        );
        assert_eq!(
            n.take_offer(),
            Some(false),
            "the own change is offered again"
        );
        assert!(!n.host_offer(), "nothing outstanding, nothing to roll back");
    }

    #[test]
    fn a_rolled_back_ice_restart_stays_a_restart() {
        let mut n = Negotiator::new();
        n.want_restart();
        assert_eq!(n.take_offer(), Some(true));
        n.offer_sent(true);
        assert!(n.host_offer());
        assert_eq!(n.take_offer(), Some(true));
    }

    #[test]
    fn a_restart_beats_a_plain_offer_and_is_not_downgraded() {
        let mut n = Negotiator::new();
        n.want_restart();
        n.want_offer();
        assert_eq!(n.take_offer(), Some(true));
        n.offer_failed(true);
        n.want_offer();
        assert_eq!(n.take_offer(), Some(true));
    }

    #[test]
    fn a_failed_offer_is_due_again() {
        let mut n = Negotiator::new();
        n.want_offer();
        let restart = n.take_offer().unwrap();
        n.offer_failed(restart);
        assert_eq!(n.take_offer(), Some(false));
    }

    #[test]
    fn the_delay_of_a_host_is_held_between_the_bounds_and_never_panics() {
        use serde_json::json;
        let floor = Duration::from_secs(1);
        let delay = |v: serde_json::Value| rate_limit_delay(&json!({ "retry_after": v }), floor);
        assert_eq!(delay(json!(1e300)), Some(Duration::from_secs(60)));
        assert_eq!(delay(json!(1e15)), Some(Duration::from_secs(60)));
        assert_eq!(delay(json!(0)), Some(Duration::from_secs(1)));
        assert_eq!(delay(json!(0.2)), Some(Duration::from_secs(1)));
        assert_eq!(delay(json!(7)), Some(Duration::from_secs(7)));
        assert_eq!(delay(json!(-3)), None);
        assert_eq!(delay(json!("5")), None);
        assert_eq!(rate_limit_delay(&json!({}), floor), None);
    }

    #[test]
    fn rate_limited_is_a_delay_offered_again_after_it_and_never_counts() {
        let mut n = Negotiator::new();
        n.want_offer();
        n.take_offer();
        n.offer_sent(false);
        let named = Some(Duration::from_secs(3));
        for round in 0..(UNAVAILABLE_LIMIT + 5) {
            assert_eq!(
                n.offer_refused("RATE_LIMITED", None, named),
                Refusal::RetryAfter(Duration::from_secs(3)),
                "round {round}"
            );
            assert!(n.waiting_for_host());
            assert_eq!(n.take_offer(), None, "not before the delay");
            n.retry_timeout(n.wait_token());
            assert_eq!(n.take_offer(), Some(false), "the change was put back");
            n.offer_sent(false);
        }
        assert_eq!(
            n.offer_refused("RATE_LIMITED", None, None),
            Refusal::RetryAfter(Duration::from_secs(10)),
            "10 s without a retry_after"
        );
        // The UNAVAILABLE limit is untouched by all of that.
        n.retry_timeout(n.wait_token());
        n.take_offer();
        n.offer_sent(false);
        assert_eq!(
            n.offer_refused("UNAVAILABLE", None, None),
            Refusal::RetryAfterHostOffer
        );
    }

    #[test]
    fn a_validation_error_gives_up_and_wants_nothing_more() {
        let mut n = Negotiator::new();
        n.want_offer();
        n.take_offer();
        n.offer_sent(false);
        assert_eq!(
            n.offer_refused("VALIDATION_FAILED", None, None),
            Refusal::GiveUp
        );
        assert_eq!(n.take_offer(), None, "the previous description stays");
        assert_eq!(
            n.offer_refused("VALIDATION_FAILED", None, None),
            Refusal::Stale
        );
    }

    #[test]
    fn unavailable_waits_for_the_host_offer_then_offers_again() {
        let mut n = Negotiator::new();
        n.want_offer();
        n.take_offer();
        n.offer_sent(false);
        assert_eq!(
            n.offer_refused("UNAVAILABLE", None, None),
            Refusal::RetryAfterHostOffer
        );
        assert!(n.waiting_for_host());
        assert_eq!(n.take_offer(), None, "not before the host offer");
        assert!(!n.host_offer(), "nothing of ours is outstanding any more");
        assert_eq!(n.take_offer(), None, "not before it is answered");
        n.host_offer_done();
        assert_eq!(n.take_offer(), Some(false));
    }

    #[test]
    fn unavailable_without_a_host_offer_retries_on_the_timeout_and_then_gives_up() {
        let mut n = Negotiator::new();
        n.want_offer();
        for _ in 0..UNAVAILABLE_LIMIT {
            assert!(n.take_offer().is_some());
            n.offer_sent(false);
            assert_eq!(
                n.offer_refused("UNAVAILABLE", None, None),
                Refusal::RetryAfterHostOffer
            );
            n.retry_timeout(n.wait_token());
        }
        assert!(n.take_offer().is_some());
        n.offer_sent(false);
        assert_eq!(n.offer_refused("UNAVAILABLE", None, None), Refusal::GiveUp);
    }

    #[test]
    fn a_stale_answer_is_ignored() {
        let mut n = Negotiator::new();
        n.want_offer();
        n.take_offer();
        n.offer_sent(false);
        assert!(!n.host_answer(7));
        assert!(n.has_outstanding());
    }

    #[test]
    fn a_stale_retry_timer_does_not_end_a_later_wait() {
        let mut n = Negotiator::new();
        n.want_offer();
        n.take_offer();
        n.offer_sent(false);
        n.offer_refused("UNAVAILABLE", None, None);
        let first = n.wait_token();
        // The host offer arrives and is answered, our offer is made and refused again.
        n.host_offer_done();
        n.take_offer();
        n.offer_sent(false);
        n.offer_refused("UNAVAILABLE", None, None);
        assert!(n.waiting_for_host());
        n.retry_timeout(first);
        assert!(n.waiting_for_host(), "the first timer is stale");
        n.retry_timeout(n.wait_token());
        assert!(!n.waiting_for_host());
    }

    #[test]
    fn giving_up_on_unavailable_keeps_the_pending_change() {
        let mut n = Negotiator::new();
        n.want_restart();
        for _ in 0..UNAVAILABLE_LIMIT {
            n.take_offer();
            n.offer_sent(true);
            n.offer_refused("UNAVAILABLE", None, None);
            n.retry_timeout(n.wait_token());
        }
        n.take_offer();
        n.offer_sent(true);
        assert_eq!(n.offer_refused("UNAVAILABLE", None, None), Refusal::GiveUp);
        assert_eq!(n.take_offer(), Some(true), "offered at the next chance");
    }
}
