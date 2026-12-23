// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The marks of messages whose device was not approved by its author, or could not be checked
//! yet (spec §4.8.3). The engine judges; this keeps the messages it was not sure about and tells
//! the application when that changes.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError};
use std::time::Duration;

use harmony_e2ee::{E2eeEngine, SenderState, Signer, Verification};

use super::events::Event;
use super::inner::{ClientStorage, Inner};
use super::message::{Message, MessageContent};
use crate::rt::Instant;

/// How long nothing is said while the author's provider does not answer: a minute.
static SENDER_WAIT_MS: AtomicU64 = AtomicU64::new(60_000);
/// The messages that are kept: marked ones, and those without an answer.
const MAX_MESSAGES: usize = 2000;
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

/// Whether the message says something about its device.
const fn is_mark(v: Verification) -> bool {
    matches!(
        v,
        Verification::Unapproved | Verification::ApprovalUnanswered | Verification::ApprovalPending
    )
}

#[derive(Clone)]
struct Unsure {
    channel_id: String,
    /// Who signed the message, and its last edit, if that is known.
    message: Option<Signer>,
    edit: Option<Signer>,
    since: Instant,
    /// What the application knows.
    told: Verification,
}

impl Unsure {
    /// What the engine says of both signers, as the application is to see it.
    fn judge<S: ClientStorage>(&self, inner: &Inner<S>, engine: &E2eeEngine<S>) -> Verification {
        let state = (self.message.iter().chain(&self.edit))
            .map(|s| match engine.sender_state(s, &*inner.resolver) {
                SenderState::Approved => Verification::CurrentVerified,
                SenderState::Pending => Verification::ApprovalPending,
                SenderState::Unapproved => Verification::Unapproved,
            })
            .fold(Verification::CurrentVerified, Verification::with);
        self.after_a_while(state)
    }

    fn after_a_while(&self, state: Verification) -> Verification {
        let wait = Duration::from_millis(SENDER_WAIT_MS.load(Ordering::Relaxed));
        if state == Verification::ApprovalPending && self.since.elapsed() >= wait {
            return Verification::ApprovalUnanswered;
        }
        state
    }
}

#[derive(Default)]
pub(super) struct Senders {
    unsure: StdMutex<HashMap<String, Unsure>>,
    /// A task looks for answers.
    looking: AtomicBool,
    /// Something was added: look soon.
    added: AtomicBool,
}

impl Senders {
    fn unsure(&self) -> MutexGuard<'_, HashMap<String, Unsure>> {
        self.unsure.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The message was deleted.
    pub(super) fn forget(&self, message_id: &str) {
        self.unsure().remove(message_id);
    }

    fn waits(&self) -> bool {
        (self.unsure().values()).any(|u| u.told != Verification::Unapproved)
    }

    /// What is known by now of a message that took a while to read.
    pub(super) fn refresh(&self, message: &mut Message) {
        if let MessageContent::Ready(body) = &mut message.content
            && body.webhook.is_none()
            && is_mark(body.verification)
        {
            body.verification =
                (self.unsure().get(&message.id)).map_or(Verification::CurrentVerified, |u| u.told);
        }
    }
}

impl<S: ClientStorage> Inner<S> {
    /// The message was read from the host with `state` as the worse of its own and its edit's:
    /// what to show.
    pub(super) fn note_sender(
        &self,
        channel_id: &str,
        message_id: &str,
        message: Signer,
        edit: Option<Signer>,
        state: Verification,
    ) -> Verification {
        let mut unsure = self.senders.unsure();
        if !is_mark(state) {
            if let Some(known) = unsure.remove(message_id)
                && known.told != Verification::ApprovalPending
            {
                self.sender_checked(channel_id, message_id, state);
            }
            return state;
        }
        let known = unsure.remove(message_id);
        let mut now = Unsure {
            channel_id: channel_id.to_owned(),
            message: Some(message),
            edit,
            since: (known.as_ref())
                .filter(|k| k.told != Verification::Unapproved)
                .map_or_else(Instant::now, |k| k.since),
            told: state,
        };
        now.told = now.after_a_while(state);
        let told = now.told;
        // Whoever shows the message already may not be who asked for it now.
        if known.is_some_and(|k| k.told != told) {
            self.sender_checked(channel_id, message_id, told);
        }
        self.keep_unsure(&mut unsure, message_id, now);
        told
    }

    /// An edit by `edit`, who was judged `state`, takes the place of the one before: what the
    /// message says now.
    pub(super) async fn note_edit_sender(
        &self,
        channel_id: &str,
        message_id: &str,
        edit: Signer,
        state: Verification,
    ) -> Verification {
        let engine = self.engine.lock().await;
        let mut unsure = self.senders.unsure();
        let message = unsure.get(message_id).and_then(|u| u.message.clone());
        let mut now = Unsure {
            channel_id: channel_id.to_owned(),
            message,
            edit: Some(edit),
            since: Instant::now(),
            told: state,
        };
        now.told = state.with(now.judge(self, &engine));
        let told = now.told;
        if is_mark(told) {
            self.keep_unsure(&mut unsure, message_id, now);
        } else {
            unsure.remove(message_id);
        }
        told
    }

    fn keep_unsure(&self, unsure: &mut HashMap<String, Unsure>, message_id: &str, new: Unsure) {
        if unsure.len() >= MAX_MESSAGES
            && !unsure.contains_key(message_id)
            && let Some(oldest) = (unsure.iter())
                .min_by_key(|(_, u)| u.since)
                .map(|(id, _)| id.clone())
        {
            unsure.remove(&oldest);
        }
        unsure.insert(message_id.to_owned(), new);
        self.senders.added.store(true, Ordering::SeqCst);
    }

    fn sender_checked(&self, channel_id: &str, message_id: &str, verification: Verification) {
        self.emit(Event::SenderChecked {
            channel_id: channel_id.to_owned(),
            message_id: message_id.to_owned(),
            verification,
        });
    }

    /// Looks again at the messages that were not sure, and tells the application what changed.
    pub(super) async fn check_senders(&self) {
        let before = self.senders.unsure().clone();
        if before.is_empty() {
            return;
        }
        // Not in one go: with many messages the engine is needed in between.
        for (message_id, was) in before {
            let engine = self.engine.lock().await;
            let state = was.judge(self, &engine);
            let mut unsure = self.senders.unsure();
            let Some(now) = unsure
                .get_mut(&message_id)
                .filter(|now| now.message == was.message && now.edit == was.edit)
            else {
                continue; // deleted, or read again meanwhile
            };
            if now.told == state {
                continue;
            }
            now.told = state;
            if !is_mark(state) {
                unsure.remove(&message_id);
            }
            self.sender_checked(&was.channel_id, &message_id, state);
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
