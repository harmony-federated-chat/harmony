// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Whether a message was signed by a device that its author approved (§4.8.3).
//!
//! Nothing waits for the answer: a message is shown, and marked once it is sure. What is known
//! already is used first (the copy of the statements, the pin), and an actor's provider gets one
//! question at a time.

use super::told::Told;
use super::*;

/// The first pause before a provider is asked again, longer than a question takes. It doubles while
/// there is no answer.
const PAUSE_MS: u64 = 12_000;
/// The shortest time between two questions that were answered.
const NEXT_MS: u64 = 3000;
const MAX_PAUSE_MS: u64 = 120_000;
/// How long an answer counts as a copy, for a resolver that keeps none.
const FRESH_MS: u64 = 300_000;
/// How far the clock of whoever signs out a device may be behind the host's.
const CLOCKS_MS: u64 = 3_600_000;
/// How far the clocks of this device and the host may be apart: with more, nobody can send (§2.9.1).
const SKEW_MS: u64 = 300_000;
/// How often the statements of one actor are evaluated as they were at some time in the past, in
/// [`FRESH_MS`]. More than 50 revocations are not in force, so an honest list does with less; one
/// with a sign-out between any two messages would keep the engine busy.
const MAX_LOOKS_BACK: u32 = 64;
const MAX_ACTORS: usize = 4096;
const MAX_SESSIONS: usize = 256;
/// Most bytes of statements that are kept of all authors together.
const MAX_KEPT_BYTES: usize = 64 * 1024 * 1024;

/// Who signed an envelope, and when: what [`E2eeEngine::sender_state`] judges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    pub(super) device: DeviceId,
    /// Fingerprint of the identity key.
    pub(super) key: [u8; 32],
    /// When the host took it, else the sender's date (ms).
    pub(super) sent_ms: u64,
    /// Only an approval counts. Messages may be from before their author had approvals; a signed
    /// profile is not, and its date is the signer's word: an early one says nothing, there is no
    /// grace after a revocation, and an approval counts only if it was asked for since.
    pub(super) strict: bool,
}

impl Signer {
    /// Who signed something that is no envelope, such as a profile, with the key of `cert`. It is
    /// [`SenderState::Pending`] for as long as no approval of the device is known.
    #[must_use]
    pub fn new(
        fid: harmony_core::fid::Fid,
        session_id: harmony_core::session_id::SessionId,
        cert: &harmony_core::certs::IdCert,
        signed_ms: u64,
    ) -> Self {
        Self {
            device: DeviceId { fid, session_id },
            key: cert.public_key().fingerprint(),
            sent_ms: signed_ms,
            strict: true,
        }
    }

    /// How long after a revocation the device still counts.
    const fn grace(&self) -> u64 {
        if self.strict { 0 } else { CLOCKS_MS }
    }

    /// Who signed it.
    #[must_use]
    pub fn author(&self) -> String {
        self.device.fid.to_string()
    }
}

/// Whether the device that signed an envelope was approved when it did (§4.8.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SenderState {
    /// Yes, or its author had no approvals then.
    Approved,
    /// Not known yet: the author's provider has not answered, or its devices contradict each other.
    Pending,
    /// No.
    Unapproved,
}

/// The authors of messages.
#[derive(Default)]
pub(super) struct Actors {
    known: HashMap<String, Actor>,
    /// Counts the calls: what was read from the store is good for all signers of one call.
    call: u64,
}

/// The statements seen last.
struct Last {
    statements: Arc<Statements>,
    /// Their [`hash_of`]: they may be many, so they are hashed once.
    hash: [u8; 32],
    size: usize,
    /// Until when they count as a copy.
    until: u64,
}

/// What is known of an actor for its messages, until the app is closed.
#[derive(Default)]
struct Actor {
    last: Option<Last>,
    /// When the question was put that has no answer yet.
    asked: Option<u64>,
    /// What is older than this was sent before the last answered question.
    answered: u64,
    /// When the next question may be put, and the pause after it.
    next: u64,
    pause: u64,
    sessions: HashMap<(String, [u8; 32]), Seen>,
    basis: Option<Basis>,
    /// How often it was looked back since when ([`MAX_LOOKS_BACK`]).
    looks_back: (u64, u32),
    /// The call that looked at this actor last.
    used: u64,
}

/// Up to which date an answer covers a session's messages: it must have been asked for after a
/// message came, else a device approved a moment ago would be marked. History is covered by
/// [`Actor::answered`].
#[derive(Default)]
struct Seen {
    newest: u64,
    asked: u64,
    answered: Option<u64>,
}

/// What the messages of an actor are judged by: the statements seen last, the pin and what was
/// told, evaluated.
struct Basis {
    /// The [`hash_of`] the statements.
    hash: Option<[u8; 32]>,
    raw_pin: Option<Vec<u8>>,
    raw_told: Option<Vec<u8>>,
    /// The call that compared the two above with the store last.
    call: u64,
    /// The statements were a current copy, and are pinned.
    pinned: bool,
    /// When a statement that is dated ahead may begin to count.
    until: u64,
    pin: Option<Pin>,
    told: Told,
    /// `None` without statements.
    judgement: Option<Judgement>,
    /// The same without the later revocations, by the number of those that are left.
    then: HashMap<usize, Judgement>,
}

impl Basis {
    /// Whether what was pinned is enough: the device was approved when the statements were last
    /// looked at, or when it sent. `None`: it does not say. From before the root it does.
    fn pin_says(&self, signer: &Signer) -> Option<SenderState> {
        let pin = self.pin.as_ref()?;
        if pin
            .devices
            .as_ref()
            .is_some_and(|d| d.contains(&signer.pinned()))
            && !self.told.doubts(&signer.key)
        {
            return Some(SenderState::Approved);
        }
        (signer.sent_ms < pin.issued_at).then(|| pin.said_before(signer))
    }

    /// Whether the device is approved now, by what is known.
    fn counts_now(&self, signer: &Signer) -> bool {
        let approved = match &self.judgement {
            Some(Judgement::Approvals(set)) => {
                set.is_fingerprint_approved(signer.device.session_id.as_ref(), &signer.key)
            }
            _ => (self.pin.as_ref().and_then(|p| p.devices.as_ref()))
                .is_some_and(|d| d.contains(&signer.pinned())),
        };
        approved && !self.told.doubts(&signer.key)
    }
}

impl Signer {
    /// The device as it is pinned.
    fn pinned(&self) -> (String, B64) {
        (self.device.session_id.to_string(), B64(self.key.to_vec()))
    }
}

impl Pin {
    /// Of a message that was sent before the pinned root. Before the first root the author had no
    /// approvals. Between two of them a device counts that was approved then. The others are not
    /// accused: this device may not have known the author at that time.
    fn said_before(&self, signer: &Signer) -> SenderState {
        let ((session, key), sent_ms) = (&signer.pinned(), signer.sent_ms);
        let known = |e: &EarlierDevice| {
            let until = e.until.saturating_add(signer.grace());
            e.session == *session && e.key == *key && sent_ms < until
        };
        let before_all = !signer.strict && sent_ms < self.first.unwrap_or(self.issued_at);
        if before_all || self.earlier.iter().any(known) {
            SenderState::Approved
        } else {
            SenderState::Pending
        }
    }
}

impl Actor {
    /// Takes the statements a resolver has. The same ones are not hashed again.
    fn take(&mut self, statements: Arc<Statements>, until: u64) {
        match &mut self.last {
            Some(last) if Arc::ptr_eq(&last.statements, &statements) => last.until = until,
            last => {
                let hash = hash_of(&statements);
                let statements_size = statements.size();
                *last = Some(Last {
                    statements,
                    hash,
                    size: statements_size,
                    until,
                });
            }
        }
    }

    fn take_answer(&mut self) {
        let Some(at) = self.asked.take() else {
            return;
        };
        self.next = self.next.min(at.saturating_add(NEXT_MS));
        self.answered = at.saturating_sub(SKEW_MS);
        for seen in self.sessions.values_mut() {
            seen.answered = Some(seen.asked);
        }
    }

    /// Whether `state` may change with an answer from after the signer's date.
    fn is_open(&self, state: SenderState, id: &(String, [u8; 32]), signer: &Signer) -> bool {
        let settled = match state {
            SenderState::Unapproved => false,
            SenderState::Approved => !signer.strict,
            SenderState::Pending => true,
        };
        !settled && !self.covers(id, signer.sent_ms)
    }

    fn covers(&self, id: &(String, [u8; 32]), sent_ms: u64) -> bool {
        sent_ms < self.answered
            || (self.sessions.get(id)).is_some_and(|s| s.answered.is_some_and(|to| sent_ms <= to))
    }
}

impl Actors {
    /// Forgets the statements of the actors looked at longest ago, but not of `keep`, until
    /// those of all are within `budget`. The pins stay, and nothing is told of their messages
    /// until their provider was asked again.
    fn shed(&mut self, budget: usize, keep: &str) {
        let size = |a: &Actor| a.last.as_ref().map_or(0, |l| l.size);
        let mut total: usize = self.known.values().map(size).sum();
        if total <= budget {
            return;
        }
        let mut others: Vec<(&String, &mut Actor)> = (self.known.iter_mut())
            .filter(|(fid, a)| *fid != keep && a.last.is_some())
            .collect();
        others.sort_by_key(|(_, a)| a.used);
        for (_, actor) in others {
            if total <= budget {
                break;
            }
            total -= size(actor);
            actor.last = None;
            actor.basis = None;
            actor.answered = 0;
            for seen in actor.sessions.values_mut() {
                seen.answered = None;
            }
        }
    }
}

impl<S: Storage> E2eeEngine<S> {
    /// Whether the signer's device was approved when it signed. Asks the author's provider if
    /// that is needed, without waiting for it: ask again later while it is
    /// [`SenderState::Pending`].
    pub fn sender_state(&self, signer: &Signer, resolver: &dyn CertResolver) -> SenderState {
        (self
            .sender_states(std::slice::from_ref(signer), resolver)
            .pop())
        .unwrap_or(SenderState::Pending)
    }

    /// Whether the device of a signer that [`Self::sender_state`] just judged is approved now, not
    /// only when it signed. It asks nobody.
    #[must_use]
    pub fn is_approved_now(&self, signer: &Signer) -> bool {
        if !self.checks() || signer.key == self.identity_key().fingerprint() {
            return true;
        }
        let actors = (self.senders.lock()).unwrap_or_else(std::sync::PoisonError::into_inner);
        (actors.known.get(&signer.author()))
            .and_then(|actor| actor.basis.as_ref())
            .is_some_and(|basis| basis.counts_now(signer))
    }

    /// Whether a revocation in force, which the actor's devices signed, took the key of a signer that
    /// [`Self::sender_state`] just judged by the date it signed at. A lacking approval is no such
    /// thing: the provider can leave one out. It asks nobody.
    #[must_use]
    pub fn was_revoked(&self, signer: &Signer) -> bool {
        let actors = (self.senders.lock()).unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(actor) = actors.known.get(&signer.author()) else {
            return false;
        };
        let Some(basis) = &actor.basis else {
            return false;
        };
        let names = |r: &Revocation| r.revokes(&signer.key) && r.issued_at < signer.sent_ms;
        if let Some(Judgement::Approvals(set)) = &basis.judgement {
            // Also those that a later one makes superfluous: their date is the one that counts.
            let served = actor.last.iter().flat_map(|l| &l.statements.revocations);
            set.pins().iter().any(names) || served.into_iter().any(|r| names(r) && set.applies(r))
        } else {
            let pins = basis.pin.iter().flat_map(|p| &p.revocations);
            pins.into_iter().any(names)
        }
    }

    /// [`Self::sender_state`] of many, in the same order. It costs less if those of one author
    /// come together.
    pub fn sender_states(
        &self,
        signers: &[Signer],
        resolver: &dyn CertResolver,
    ) -> Vec<SenderState> {
        let mut actors = (self.senders.lock()).unwrap_or_else(std::sync::PoisonError::into_inner);
        actors.call += 1;
        let current = actors.call;
        let Actors { known, call } = &mut *actors;
        let own = self.identity_key().fingerprint();
        let states = (signers.iter())
            .map(|signer| {
                if !self.checks() || signer.key == own {
                    return SenderState::Approved;
                }
                let fid = signer.author();
                if known.len() >= MAX_ACTORS
                    && !known.contains_key(&fid)
                    && let Some(any) = known.keys().next().cloned()
                {
                    known.remove(&any);
                }
                let actor = known.entry(fid.clone()).or_default();
                actor.used = current;
                // What cannot be read from the store says nothing about the message.
                self.look_at_sender(signer, &fid, actor, *call, resolver)
                    .unwrap_or(SenderState::Pending)
            })
            .collect();
        let last = signers.last().map_or_default(Signer::author);
        actors.shed(MAX_KEPT_BYTES, &last);
        states
    }

    fn look_at_sender(
        &self,
        signer: &Signer,
        fid: &str,
        actor: &mut Actor,
        call: u64,
        resolver: &dyn CertResolver,
    ) -> Result<SenderState, E2eeError> {
        let now = self.now_ms();
        if let Some(copy) = resolver.known_approvals(&signer.device.fid) {
            actor.take_answer();
            actor.take(copy, u64::MAX);
        } else if let Some(last) = &mut actor.last
            && last.until == u64::MAX
        {
            last.until = 0;
        }
        let fresh = actor.last.as_ref().is_some_and(|last| now < last.until);
        let basis = self.basis(fid, actor, fresh, call)?;
        let says = (!fresh).then(|| basis.pin_says(signer)).flatten();
        let id = (signer.device.session_id.to_string(), signer.key);
        if let Some(state) = says
            && !(signer.strict && actor.is_open(state, &id, signer))
        {
            return Ok(state);
        }
        if actor.sessions.len() >= MAX_SESSIONS && !actor.sessions.contains_key(&id) {
            actor.sessions.clear();
        }
        let seen = actor.sessions.entry(id.clone()).or_default();
        seen.newest = seen.newest.max(signer.sent_ms);
        let mut state = self.weigh_sender(signer, fid, actor);
        let uncovered = state != SenderState::Pending && actor.is_open(state, &id, signer);
        if (!fresh || uncovered) && now >= actor.next && self.waits_for_turn(fid) == 0 {
            for seen in actor.sessions.values_mut() {
                seen.asked = seen.newest;
            }
            actor.pause = if actor.asked.is_some() {
                (actor.pause * 2).min(MAX_PAUSE_MS)
            } else {
                PAUSE_MS
            };
            actor.next = now.saturating_add(actor.pause);
            actor.asked = Some(now);
            let answer = match resolver.ask_approvals(&signer.device.fid, &signer.device.session_id)
            {
                Lookup::Found(statements) => Some(statements),
                Lookup::NotFound => Some(Statements::default()),
                Lookup::Pending => None,
            };
            if let Some(statements) = answer {
                actor.take_answer();
                actor.take(Arc::new(statements), now.saturating_add(FRESH_MS));
                self.basis(fid, actor, true, call)?;
                state = self.weigh_sender(signer, fid, actor);
            }
        }
        if actor.is_open(state, &id, signer) {
            state = SenderState::Pending;
        }
        Ok(state)
    }

    /// Evaluates the statements seen last, if that was not done or something has changed since.
    /// Only a current copy (`fresh`) changes the pin.
    fn basis<'a>(
        &self,
        fid: &str,
        actor: &'a mut Actor,
        fresh: bool,
        call: u64,
    ) -> Result<&'a mut Basis, E2eeError> {
        let now = self.now_ms();
        let hash = actor.last.as_ref().map(|last| last.hash);
        let good = |b: &Basis| b.hash == hash && now < b.until && (b.pinned || !fresh);
        let raw_pin = || self.storage.get(&format!("{PIN_PREFIX}{fid}"));
        let old = match actor.basis.take() {
            Some(b) if good(&b) && b.call == call => Some(b),
            Some(b)
                if good(&b) && b.raw_pin == raw_pin()? && b.raw_told == self.told_raw(fid)? =>
            {
                Some(Basis { call, ..b })
            }
            _ => None,
        };
        let basis = if let Some(old) = old {
            old
        } else {
            let judgement = match &actor.last {
                None => None,
                Some(last) if fresh => {
                    Some(self.judge_hashed(fid, &last.statements, &last.hash)?)
                }
                Some(last) => Some(self.weigh_answer(fid, &last.statements, false)?),
            };
            let mut until = now.saturating_add(FRESH_MS);
            if let (Some(last), Some(judgement)) = (&actor.last, &judgement) {
                until = until
                    .min(ignored_until(&last.statements, now))
                    .min(crowded_until(judgement, &last.statements, now));
            }
            Basis {
                hash,
                raw_pin: raw_pin()?,
                raw_told: self.told_raw(fid)?,
                call,
                pinned: fresh,
                until,
                pin: self.pin_of(fid)?,
                told: self.told(fid)?,
                judgement,
                then: HashMap::new(),
            }
        };
        Ok(actor.basis.insert(basis))
    }

    /// Judges by the statements seen last.
    fn weigh_sender(&self, signer: &Signer, fid: &str, actor: &mut Actor) -> SenderState {
        let (Some(last), Some(basis)) = (&actor.last, &mut actor.basis) else {
            return SenderState::Pending;
        };
        let set = match &basis.judgement {
            None => return SenderState::Pending,
            Some(Judgement::Approvals(set)) => Arc::clone(set),
            Some(Judgement::NoRoot | Judgement::Older) => {
                // A pin that is not used because of its date says that there was a root.
                let Some(pin) = &basis.pin else {
                    return if basis.raw_pin.is_some() || signer.strict {
                        SenderState::Pending
                    } else {
                        SenderState::Approved
                    };
                };
                // The provider hides what it served before.
                let signed_out = pin.revocations.iter().any(|r| r.revokes(&signer.key));
                return if let Some(state) = basis.pin_says(signer) {
                    state
                } else if pin.devices.is_none() || signed_out {
                    SenderState::Pending
                } else {
                    SenderState::Unapproved
                };
            }
        };
        let session = signer.device.session_id.as_ref();
        if set.is_fingerprint_approved(session, &signer.key) {
            return SenderState::Approved;
        }
        if signer.sent_ms < set.root_issued_at {
            return match &basis.pin {
                None if signer.strict => SenderState::Pending,
                None => SenderState::Approved,
                Some(pin) if signer.sent_ms < pin.issued_at => pin.said_before(signer),
                // The statements have a newer root than was pinned.
                Some(pin) => {
                    if (pin.devices.as_ref()).is_some_and(|d| d.contains(&signer.pinned())) {
                        SenderState::Approved
                    } else {
                        pin.said_before(signer)
                    }
                }
            };
        }
        // Signed out later: as it was then.
        let before = signer.sent_ms.saturating_sub(signer.grace());
        let looks_back = &mut actor.looks_back;
        let Some(then) = self.look_back(fid, &last.statements, before, basis, looks_back) else {
            return SenderState::Pending;
        };
        let then = match &then {
            Judgement::Approvals(then) => Some(then),
            Judgement::NoRoot | Judgement::Older => None,
        };
        if then.is_some_and(|t| t.is_fingerprint_approved(session, &signer.key)) {
            SenderState::Approved
        } else if set.is_disputed(&signer.key) {
            SenderState::Pending
        } else if then.is_some_and(|t| t.is_disputed(&signer.key)) {
            SenderState::Approved
        } else {
            SenderState::Unapproved
        }
    }

    /// Evaluates the statements without the revocations dated `before` or later. It changes
    /// nothing. `None` if that was done too often.
    fn look_back(
        &self,
        fid: &str,
        statements: &Statements,
        before: u64,
        basis: &mut Basis,
        looks_back: &mut (u64, u32),
    ) -> Option<Judgement> {
        let pinned = basis.pin.as_ref().map_or(&[][..], |p| &p.revocations);
        let left = (statements.revocations.iter().chain(pinned))
            .filter(|r| r.issued_at < before)
            .count();
        if let Some(known) = basis.then.get(&left) {
            return Some(known.clone());
        }
        let now = self.now_ms();
        let (since, looks) = looks_back;
        if now >= since.saturating_add(FRESH_MS) {
            (*since, *looks) = (now, 0);
        }
        if *looks >= MAX_LOOKS_BACK {
            return None;
        }
        *looks += 1;
        let statements = Statements {
            approvals: statements.approvals.clone(),
            revocations: (statements.revocations.iter())
                .filter(|r| r.issued_at < before)
                .cloned()
                .collect(),
        };
        let mut pin = basis.pin.clone();
        if let Some(pin) = &mut pin {
            pin.revocations.retain(|r| r.issued_at < before);
        }
        let judgement = weigh(fid, &statements, pin.as_ref(), now, &[]);
        basis.then.insert(left, judgement.clone());
        Some(judgement)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T6: the statements kept of authors stay within a budget, those used longest ago go.
    #[test]
    fn statements_of_authors_stay_within_a_budget() {
        let mut actors = Actors::default();
        for (call, fid) in [(1, "old"), (2, "mid"), (3, "new")] {
            let actor = actors.known.entry(fid.to_owned()).or_default();
            actor.used = call;
            actor.take(Arc::new(Statements::default()), u64::MAX);
            actor.last.as_mut().unwrap().size = 40;
            actor.answered = 7;
        }
        actors.shed(100, "new");
        assert!(actors.known["old"].last.is_none());
        // Without them nothing counts as answered: a message is not marked for the lack.
        assert_eq!(actors.known["old"].answered, 0);
        assert!(actors.known["mid"].last.is_some() && actors.known["new"].last.is_some());
        actors.shed(10, "new");
        assert!(actors.known["mid"].last.is_none() && actors.known["new"].last.is_some());
    }
}
