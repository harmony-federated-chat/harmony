// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Whether a message was signed by a device that its author approved (§4.8.3).
//!
//! Nothing waits for the answer: a message is shown, and marked once it is sure. What is known
//! already is used first (the copy of the statements, the pin), and an actor's provider gets one
//! question at a time.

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
const MAX_ACTORS: usize = 4096;
const MAX_SESSIONS: usize = 256;

/// Who signed an envelope, and when: what [`E2eeEngine::sender_state`] judges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    pub(super) device: DeviceId,
    /// Fingerprint of the identity key.
    pub(super) key: [u8; 32],
    /// When the host took it, else the sender's date (ms).
    pub(super) sent_ms: u64,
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

/// What is known of an actor for its messages, until the app is closed.
#[derive(Default)]
pub(super) struct Actor {
    /// The statements seen last, and until when they count as a copy.
    last: Option<(Statements, u64)>,
    /// When the question was put that has no answer yet.
    asked: Option<u64>,
    /// What is older than this was sent before the last answered question.
    answered: u64,
    /// When the next question may be put, and the pause after it.
    next: u64,
    pause: u64,
    sessions: HashMap<(String, [u8; 32]), Seen>,
    weighed: Weighed,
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

/// Judgements of the same statements, by the number of revocations that were left.
#[derive(Default)]
struct Weighed {
    digest: [u8; 32],
    until: u64,
    by: HashMap<Option<usize>, Judgement>,
}

impl Actor {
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

    fn covers(&self, id: &(String, [u8; 32]), sent_ms: u64) -> bool {
        sent_ms < self.answered
            || (self.sessions.get(id)).is_some_and(|s| s.answered.is_some_and(|to| sent_ms <= to))
    }
}

impl<S: Storage> E2eeEngine<S> {
    /// Whether the signer's device was approved when it signed. Asks the author's provider if
    /// that is needed, without waiting for it: ask again later while it is
    /// [`SenderState::Pending`].
    pub fn sender_state(&self, signer: &Signer, resolver: &dyn CertResolver) -> SenderState {
        if !self.checks() || signer.key == self.identity_key().fingerprint() {
            return SenderState::Approved;
        }
        let fid = signer.device.fid.to_string();
        let mut actors = (self.senders.lock()).unwrap_or_else(std::sync::PoisonError::into_inner);
        if actors.len() >= MAX_ACTORS
            && !actors.contains_key(&fid)
            && let Some(any) = actors.keys().next().cloned()
        {
            actors.remove(&any);
        }
        let actor = actors.entry(fid.clone()).or_default();
        // What cannot be read from the store says nothing about the message.
        self.look_at_sender(signer, &fid, actor, resolver)
            .unwrap_or(SenderState::Pending)
    }

    fn look_at_sender(
        &self,
        signer: &Signer,
        fid: &str,
        actor: &mut Actor,
        resolver: &dyn CertResolver,
    ) -> Result<SenderState, E2eeError> {
        let now = self.now_ms();
        let pin = self.pin_of(fid)?;
        if let Some(copy) = resolver.known_approvals(&signer.device.fid) {
            actor.take_answer();
            actor.last = Some((copy, u64::MAX));
        } else if let Some((_, until)) = &mut actor.last
            && *until == u64::MAX
        {
            *until = 0;
        }
        let mut fresh = actor.last.as_ref().is_some_and(|(_, until)| now < *until);
        if !fresh && self.pin_approves(signer, fid, pin.as_ref())? {
            return Ok(SenderState::Approved);
        }
        let id = (signer.device.session_id.to_string(), signer.key);
        if actor.sessions.len() >= MAX_SESSIONS && !actor.sessions.contains_key(&id) {
            actor.sessions.clear();
        }
        let seen = actor.sessions.entry(id.clone()).or_default();
        seen.newest = seen.newest.max(signer.sent_ms);
        let mut state = self.weigh_sender(signer, fid, actor, fresh)?;
        let uncovered = state == SenderState::Unapproved && !actor.covers(&id, signer.sent_ms);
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
                actor.last = Some((statements, now.saturating_add(FRESH_MS)));
                fresh = true;
                state = self.weigh_sender(signer, fid, actor, fresh)?;
            }
        }
        if state == SenderState::Unapproved && !actor.covers(&id, signer.sent_ms) {
            state = SenderState::Pending;
        }
        Ok(state)
    }

    /// Whether what was pinned of the actor is enough: the device was approved when the statements
    /// were last looked at, or the message is from before the root.
    fn pin_approves(
        &self,
        signer: &Signer,
        fid: &str,
        pin: Option<&Pin>,
    ) -> Result<bool, E2eeError> {
        let Some(pin) = pin else {
            return Ok(false);
        };
        if signer.sent_ms < pin.issued_at {
            return Ok(true);
        }
        let device = (
            signer.device.session_id.to_string(),
            B64(signer.key.to_vec()),
        );
        Ok(pin.devices.as_ref().is_some_and(|d| d.contains(&device))
            && !self.is_doubted(fid, &signer.key)?)
    }

    /// Judges by the statements seen last. Only a current copy may change the pin.
    fn weigh_sender(
        &self,
        signer: &Signer,
        fid: &str,
        actor: &mut Actor,
        fresh: bool,
    ) -> Result<SenderState, E2eeError> {
        let Some((statements, _)) = &actor.last else {
            return Ok(SenderState::Pending);
        };
        let weighed = &mut actor.weighed;
        let judgement = if fresh {
            self.judge(fid, statements)?
        } else {
            self.weigh_again(fid, statements, None, weighed)?
        };
        let pin = self.pin_of(fid)?;
        let set = match (judgement, &pin) {
            (Judgement::Approvals(set), _) => set,
            (Judgement::NoRoot | Judgement::Older, None) => return Ok(SenderState::Approved),
            (Judgement::NoRoot | Judgement::Older, Some(pin)) => {
                // The provider hides what it served before.
                let signed_out = pin.revocations.iter().any(|r| r.revokes(&signer.key));
                return Ok(if self.pin_approves(signer, fid, Some(pin))? {
                    SenderState::Approved
                } else if pin.devices.is_none() || signed_out {
                    SenderState::Pending
                } else {
                    SenderState::Unapproved
                });
            }
        };
        let session = signer.device.session_id.as_ref();
        if set.is_fingerprint_approved(session, &signer.key) || signer.sent_ms < set.root_issued_at
        {
            return Ok(SenderState::Approved);
        }
        // Signed out later: as it was then.
        let before = signer.sent_ms.saturating_sub(CLOCKS_MS);
        let then = self.weigh_again(fid, statements, Some(before), weighed)?;
        let then = match &then {
            Judgement::Approvals(then) => Some(then),
            Judgement::NoRoot | Judgement::Older => None,
        };
        Ok(
            if then.is_some_and(|t| t.is_fingerprint_approved(session, &signer.key)) {
                SenderState::Approved
            } else if set.is_disputed(&signer.key) {
                SenderState::Pending
            } else if then.is_some_and(|t| t.is_disputed(&signer.key)) {
                SenderState::Approved
            } else {
                SenderState::Unapproved
            },
        )
    }

    /// Evaluates the statements without changing what is known of the actor: all of them, or
    /// without the revocations dated `before` or later.
    fn weigh_again(
        &self,
        fid: &str,
        statements: &Statements,
        before: Option<u64>,
        weighed: &mut Weighed,
    ) -> Result<Judgement, E2eeError> {
        let now = self.now_ms();
        let raw = self.storage.get(&format!("{PIN_PREFIX}{fid}"))?;
        let digest = digest_of(statements, raw.as_deref(), self.told_raw(fid)?.as_deref());
        if weighed.digest != digest || now >= weighed.until {
            *weighed = Weighed {
                digest,
                // Statements that are dated ahead begin to count.
                until: now.saturating_add(FRESH_MS),
                by: HashMap::new(),
            };
        }
        let pin = self.pin_of(fid)?;
        let pinned = pin.as_ref().map_or(&[][..], |p| &p.revocations);
        let dates = || (statements.revocations.iter().chain(pinned)).map(|r| r.issued_at);
        let left = before.map(|before| dates().filter(|at| *at < before).count());
        if let Some(known) = weighed.by.get(&left) {
            return Ok(known.clone());
        }
        let judgement = match before {
            None => self.weigh_answer(fid, statements, false)?,
            Some(before) => {
                let mut statements = statements.clone();
                statements.revocations.retain(|r| r.issued_at < before);
                let pin = pin.map(|mut p| {
                    p.revocations.retain(|r| r.issued_at < before);
                    p
                });
                weigh(fid, &statements, pin.as_ref(), now, &[])
            }
        };
        weighed.by.insert(left, judgement.clone());
        Ok(judgement)
    }
}
