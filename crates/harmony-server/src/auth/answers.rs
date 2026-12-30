// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the login callback answered, for a browser that asks twice.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

/// How long the same callback address gets the same answer.
const ANSWER_TTL: Duration = Duration::from_secs(60);

/// Where one callback address was sent on to; locked while the first request works it out.
type Slot = Arc<tokio::sync::Mutex<Option<String>>>;

/// The answers of the last minute, by the hash of the callback's parameters. Only in memory: they
/// carry a login's code or a step-up's proof.
#[derive(Default)]
pub(crate) struct LoginAnswers(Mutex<HashMap<Vec<u8>, (Instant, Slot)>>);

impl LoginAnswers {
    /// The slot of `key`, a new one if there was none in the last minute.
    pub(crate) fn slot(&self, key: &[u8], now: Instant) -> Slot {
        let mut slots = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        slots.retain(|_, (made, _)| now.duration_since(*made) < ANSWER_TTL);
        let (_, slot) = slots
            .entry(key.to_vec())
            .or_insert_with(|| (now, Slot::default()));
        Arc::clone(slot)
    }

    /// Drops the slot of `key`: there is no answer to repeat.
    pub(crate) fn forget(&self, key: &[u8]) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_is_kept_for_a_minute_and_only_for_its_own_address() {
        let answers = LoginAnswers::default();
        let now = Instant::now();
        *answers.slot(b"a", now).try_lock().unwrap() = Some("there".to_owned());
        let at = |key: &[u8], secs| {
            let slot = answers.slot(key, now + Duration::from_secs(secs));
            slot.try_lock().unwrap().clone()
        };
        assert_eq!(at(b"a", 59).as_deref(), Some("there"));
        assert_eq!(at(b"b", 59), None);
        assert_eq!(at(b"a", 60), None);
    }

    #[test]
    fn a_forgotten_answer_is_gone() {
        let answers = LoginAnswers::default();
        let now = Instant::now();
        *answers.slot(b"a", now).try_lock().unwrap() = Some("there".to_owned());
        answers.forget(b"a");
        assert!(answers.slot(b"a", now).try_lock().unwrap().is_none());
    }
}
