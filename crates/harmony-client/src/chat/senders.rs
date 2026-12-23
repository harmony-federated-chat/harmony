// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The marks of messages whose device was not approved by its author, or could not be checked
//! yet (spec §4.8.3). The engine judges; this keeps the messages it was not sure about and tells
//! the application when that changes.

use std::collections::{HashMap, HashSet};
use std::hash::BuildHasher as _;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError};
use std::time::Duration;

use harmony_e2ee::{SenderState, Signer, Verification};

use super::events::Event;
use super::inner::{ClientStorage, Inner};
use super::message::{Message, MessageContent};
use crate::rt::Instant;

/// How long nothing is said while the author's provider does not answer: a minute.
static SENDER_WAIT_MS: AtomicU64 = AtomicU64::new(60_000);
/// The messages that are kept: marked ones, and those without an answer.
static MAX_MESSAGES: AtomicUsize = AtomicUsize::new(2000);
/// The dropped ones that are remembered. After that no mark goes until its message is read again.
const MAX_DROPPED: usize = 20_000;
/// The signers that are kept of one message.
const MAX_SIGNERS: usize = 8;
/// The messages that are judged while the engine is held.
const MAX_AT_ONCE: usize = 200;
/// The pauses between two looks at whether an answer came. They cost no request.
const FIRST_PAUSE: Duration = Duration::from_millis(300);
const LAST_PAUSE: Duration = Duration::from_secs(5);

/// Changes how long the client waits before it says that a device could not be checked; for
/// tests only.
#[doc(hidden)]
pub fn set_sender_wait(wait: Duration) {
    SENDER_WAIT_MS.store(
        u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
        Ordering::Relaxed,
    );
}

/// Changes how many messages with a mark are kept; for tests only.
#[doc(hidden)]
pub fn set_max_marks(messages: usize) {
    MAX_MESSAGES.store(messages, Ordering::Relaxed);
}

/// Whether the message says something about its device.
const fn is_mark(v: Verification) -> bool {
    matches!(
        v,
        Verification::Unapproved | Verification::ApprovalUnanswered | Verification::ApprovalPending
    )
}

/// Who signed an edit, and the date it gives itself.
pub(super) type EditSigner = (u64, Signer);

/// A message by its channel, which is signed, and its ID, which is not.
type Id = (String, String);

fn id_of(channel_id: &str, message_id: &str) -> Id {
    (channel_id.to_owned(), message_id.to_owned())
}

/// A message that is marked, or was not judged yet.
#[derive(Clone)]
pub(super) struct Unsure {
    /// Who signed it; nobody if only an edit came. More than one if the host shows different
    /// messages under one ID: which of them the application shows is not known, so the mark goes
    /// when all of them are approved.
    messages: Vec<Signer>,
    /// There were more than are kept: the mark stays.
    crowded: bool,
    /// Its last edit.
    edit: Option<EditSigner>,
    /// What the certificates say, for when all are approved.
    certificate: Verification,
    since: Instant,
    /// What the application knows.
    told: Verification,
}

impl Unsure {
    fn signers(&self) -> impl Iterator<Item = &Signer> {
        self.messages.iter().chain(self.edit.iter().map(|(_, s)| s))
    }

    /// Somebody else signed something under this ID, too.
    fn also(&mut self, signer: &Signer) {
        if self.messages.contains(signer) {
            return;
        }
        if self.messages.len() < MAX_SIGNERS {
            self.messages.push(signer.clone());
        } else {
            self.crowded = true;
        }
    }

    /// What the engine says of all signers (`states`), as the application is to see it.
    fn judge(&self, states: &[SenderState]) -> Verification {
        let mut state = (states.iter())
            .map(|state| match state {
                SenderState::Approved => self.certificate,
                SenderState::Pending => Verification::ApprovalPending,
                SenderState::Unapproved => Verification::Unapproved,
            })
            .fold(self.certificate, Verification::with);
        if self.crowded {
            state = state.with(Verification::ApprovalUnanswered);
        }
        self.after_a_while(state)
    }

    /// A mark does not go because the question is open again.
    fn after_a_while(&self, state: Verification) -> Verification {
        let wait = Duration::from_millis(SENDER_WAIT_MS.load(Ordering::Relaxed));
        let marked = self.told != Verification::ApprovalPending && is_mark(self.told);
        if state == Verification::ApprovalPending && (marked || self.since.elapsed() >= wait) {
            return Verification::ApprovalUnanswered;
        }
        state
    }
}

#[derive(Default)]
struct Kept {
    unsure: HashMap<Id, Unsure>,
    /// Hashes of the messages that were dropped with a mark, as there were too many. Nothing that
    /// is learned later takes their mark away: it may be about another message with the same ID.
    dropped: HashSet<u64>,
    hasher: std::hash::RandomState,
}

impl Kept {
    /// Whether a mark that the application shows may go because of what is known here.
    fn may_clear(&self, id: &Id) -> bool {
        self.dropped.len() < MAX_DROPPED && !self.dropped.contains(&self.hasher.hash_one(id))
    }
}

#[derive(Default)]
pub(super) struct Senders {
    kept: StdMutex<Kept>,
    /// A task looks for answers.
    looking: AtomicBool,
    /// Something was added: look soon.
    added: AtomicBool,
}

impl Senders {
    fn kept(&self) -> MutexGuard<'_, Kept> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The message was deleted.
    pub(super) fn forget(&self, channel_id: &str, message_id: &str) {
        self.kept().unsure.remove(&id_of(channel_id, message_id));
    }

    fn waits(&self) -> bool {
        (self.kept().unsure.values()).any(|u| u.told != Verification::Unapproved)
    }

    /// What is kept of the message, for [`Inner::refresh`].
    pub(super) fn of(&self, message: &Message) -> Option<Unsure> {
        let id = id_of(&message.channel_id, &message.id);
        self.kept().unsure.get(&id).cloned()
    }
}

/// The mark of a message, unless there is none.
fn mark_of(message: &mut Message) -> Option<&mut Verification> {
    match &mut message.content {
        MessageContent::Ready(body) if body.webhook.is_none() && is_mark(body.verification) => {
            Some(&mut body.verification)
        }
        _ => None,
    }
}

impl<S: ClientStorage> Inner<S> {
    /// The message was read from the host with `state` as the worse of its own and its edit's:
    /// what to show, and what is kept of it.
    pub(super) fn note_sender(
        &self,
        channel_id: &str,
        message_id: &str,
        message: Signer,
        edit: Option<EditSigner>,
        certificate: Verification,
        state: Verification,
    ) -> (Verification, Option<Unsure>) {
        let id = id_of(channel_id, message_id);
        let mut kept = self.senders.kept();
        let known = kept.unsure.remove(&id);
        if known.is_none() && !is_mark(state) {
            return (state, None);
        }
        let mut now = Unsure {
            messages: vec![message],
            crowded: false,
            edit,
            certificate,
            since: Instant::now(),
            told: Verification::ApprovalPending,
        };
        let mut state = state;
        if let Some(known) = &known {
            now.told = known.told;
            if known.told != Verification::Unapproved {
                now.since = known.since;
            }
            now.crowded = known.crowded;
            let mut others = known.crowded;
            for signer in &known.messages {
                if *signer == now.messages[0] {
                    continue;
                }
                others = true;
                now.also(signer);
            }
            if let Some((at, signer)) = &known.edit {
                if signer.author() != now.messages[0].author() {
                    others = true;
                    now.also(signer);
                } else if now.edit.as_ref().is_none_or(|(new, _)| new < at) {
                    // An older edit, or none, is not the one the application shows.
                    others = true;
                    now.edit = Some((*at, signer.clone()));
                }
            }
            if others {
                state = state.with(known.told);
            }
        }
        let told = now.after_a_while(state);
        now.told = told;
        // Whoever shows the message already may not be who asked for it now.
        let before = known.map(|k| k.told);
        if before.is_some_and(|before| before != told) {
            self.sender_checked(&kept, &id, told);
        }
        if !is_mark(told) {
            return (told, None);
        }
        let snapshot = now.clone();
        self.keep_unsure(&mut kept, id, now);
        (told, Some(snapshot))
    }

    /// An edit by `edit`, who was judged `state`, takes the place of the one before: what the
    /// message says now. What the application shows of the message itself stays; if a mark goes
    /// with the edit before, [`Event::SenderChecked`] says so.
    pub(super) async fn note_edit_sender(
        &self,
        channel_id: &str,
        message_id: &str,
        edit: EditSigner,
        certificate: Verification,
        state: Verification,
    ) -> Verification {
        let engine = self.engine.lock().await;
        let id = id_of(channel_id, message_id);
        let mut kept = self.senders.kept();
        let Some(known) = kept.unsure.get(&id).cloned() else {
            if is_mark(state) {
                let new = Unsure {
                    messages: Vec::new(),
                    crowded: false,
                    edit: Some(edit),
                    certificate,
                    since: Instant::now(),
                    told: state,
                };
                self.keep_unsure(&mut kept, id, new);
            }
            return state;
        };
        let mut now = known;
        if let Some((at, before)) = now.edit.take() {
            if before.author() != edit.1.author() {
                // The host says who wrote the message, so it can have the edits of two people
                // taken: which of them the application shows is not known.
                now.also(&before);
            } else if at > edit.0 {
                return state.with(now.told);
            }
        }
        now.edit = Some(edit);
        now.certificate = now.certificate.with(certificate);
        now.since = Instant::now();
        let signers: Vec<Signer> = now.signers().cloned().collect();
        let told = now.judge(&engine.sender_states(&signers, &*self.resolver));
        if told != now.told {
            self.sender_checked(&kept, &id, told);
        }
        now.told = told;
        if is_mark(told) {
            self.keep_unsure(&mut kept, id, now);
        } else {
            kept.unsure.remove(&id);
        }
        told
    }

    fn keep_unsure(&self, kept: &mut Kept, id: Id, new: Unsure) {
        if kept.unsure.len() >= MAX_MESSAGES.load(Ordering::Relaxed)
            && !kept.unsure.contains_key(&id)
            // Those that are marked for good first: they lose nothing but a later approval.
            && let Some(oldest) = (kept.unsure.iter())
                .min_by_key(|(_, u)| (u.told != Verification::Unapproved, u.since))
                .map(|(id, _)| id.clone())
            && let Some(dropped) = kept.unsure.remove(&oldest)
        {
            if dropped.told == Verification::ApprovalPending {
                // Nobody will look for its answer any more.
                self.sender_checked(kept, &oldest, Verification::ApprovalUnanswered);
            }
            if kept.dropped.len() < MAX_DROPPED {
                let hash = kept.hasher.hash_one(&oldest);
                kept.dropped.insert(hash);
            }
        }
        kept.unsure.insert(id, new);
        self.senders.added.store(true, Ordering::SeqCst);
    }

    fn sender_checked(&self, kept: &Kept, id: &Id, verification: Verification) {
        if !is_mark(verification) && !kept.may_clear(id) {
            return;
        }
        self.emit(Event::SenderChecked {
            channel_id: id.0.clone(),
            message_id: id.1.clone(),
            verification,
        });
    }

    /// What is known by now of messages that took a while to read, with what was kept of each
    /// when it was read. That nothing is kept any more does not mean that a message is verified.
    pub(super) async fn refresh<'a>(
        &self,
        messages: impl Iterator<Item = (&'a mut Message, Option<Unsure>)>,
    ) {
        let marked: Vec<_> = messages
            .filter_map(|(m, was)| {
                let id = id_of(&m.channel_id, &m.id);
                Some((id, mark_of(m)?, was))
            })
            .collect();
        if marked.is_empty() {
            return;
        }
        let engine = self.engine.lock().await;
        for (id, verification, was) in marked {
            if let Some(known) = self.senders.kept().unsure.get(&id) {
                *verification = known.told;
                continue;
            }
            if let Some(was) = was {
                let signers: Vec<Signer> = was.signers().cloned().collect();
                *verification = was.judge(&engine.sender_states(&signers, &*self.resolver));
            }
            if *verification == Verification::ApprovalPending {
                // It was dropped: no answer will change it.
                *verification = Verification::ApprovalUnanswered;
            }
        }
    }

    /// Announces a message, with its mark as it is at this moment: [`Event::SenderChecked`] comes
    /// after it.
    pub(super) fn emit_message(&self, mut message: Message, event: fn(Message) -> Event) {
        let kept = self.senders.kept();
        if let Some(known) = (kept.unsure).get(&id_of(&message.channel_id, &message.id))
            && let Some(verification) = mark_of(&mut message)
        {
            *verification = known.told;
        }
        self.emit(event(message));
    }

    /// Looks again at the messages that were not sure, and tells the application what changed.
    pub(super) async fn check_senders(&self) {
        let mut before: Vec<(Id, Unsure)> = {
            let kept = self.senders.kept();
            (kept.unsure.iter())
                .map(|(id, u)| (id.clone(), u.clone()))
                .collect()
        };
        // The engine judges those of one author together.
        before.sort_by_cached_key(|(_, u)| u.signers().next().map(Signer::author));
        // Not in one go: with many messages the engine is needed in between.
        for some in before.chunks(MAX_AT_ONCE) {
            let engine = self.engine.lock().await;
            let signers: Vec<Signer> = (some.iter())
                .flat_map(|(_, was)| was.signers().cloned())
                .collect();
            let states = engine.sender_states(&signers, &*self.resolver);
            let mut states = states.as_slice();
            let mut kept = self.senders.kept();
            for (id, was) in some {
                let (own, rest) = states.split_at(was.signers().count());
                states = rest;
                let state = was.judge(own);
                let Some(now) = (kept.unsure.get_mut(id))
                    .filter(|now| now.messages == was.messages && now.edit == was.edit)
                else {
                    continue; // deleted, or read again meanwhile
                };
                if now.told == state {
                    continue;
                }
                now.told = state;
                if !is_mark(state) {
                    kept.unsure.remove(id);
                }
                self.sender_checked(&kept, id, state);
            }
        }
    }

    /// Starts the task that waits for the answers about messages, if there are any without one.
    pub(super) fn check_senders_soon(self: &Arc<Self>) {
        if !self.senders.waits() || self.senders.looking.swap(true, Ordering::SeqCst) {
            return;
        }
        let this = Arc::clone(self);
        super::life::spawn(&self.life, async move {
            let mut pause = FIRST_PAUSE;
            while this.senders.waits() {
                crate::rt::sleep(pause).await;
                pause = if this.senders.added.swap(false, Ordering::SeqCst) {
                    FIRST_PAUSE
                } else {
                    (pause * 2).min(LAST_PAUSE)
                };
                this.check_senders().await;
            }
            this.senders.looking.store(false, Ordering::SeqCst);
            // One that was added after the last look found the task still running.
            this.check_senders_soon();
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unsure(certificate: Verification, told: Verification) -> Unsure {
        Unsure {
            messages: Vec::new(),
            crowded: false,
            edit: None,
            certificate,
            since: Instant::now(),
            told,
        }
    }

    /// K2: a mark that goes leaves what the certificate says.
    #[test]
    fn without_its_mark_a_message_is_what_its_certificate_says() {
        for certificate in [
            Verification::CurrentVerified,
            Verification::HistoricallyVerified,
            Verification::RevokedAfter,
        ] {
            let was = unsure(certificate, Verification::Unapproved);
            let approved = [SenderState::Approved, SenderState::Approved];
            assert_eq!(was.judge(&approved), certificate);
            let one_not = [SenderState::Approved, SenderState::Unapproved];
            assert_eq!(was.judge(&one_not), Verification::Unapproved);
        }
    }

    #[test]
    fn a_mark_does_not_go_because_nobody_answers() {
        for told in [Verification::Unapproved, Verification::ApprovalUnanswered] {
            let was = unsure(Verification::CurrentVerified, told);
            let state = was.judge(&[SenderState::Pending]);
            assert_eq!(state, Verification::ApprovalUnanswered);
        }
        let mut was = unsure(Verification::CurrentVerified, Verification::ApprovalPending);
        assert_eq!(
            was.judge(&[SenderState::Pending]),
            Verification::ApprovalPending
        );
        was.crowded = true;
        assert_eq!(
            was.judge(&[SenderState::Approved]),
            Verification::ApprovalUnanswered
        );
    }
}
