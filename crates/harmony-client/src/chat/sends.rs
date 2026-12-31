// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! What the sends under way wait for, to tell in a report of one that hangs. Neither content
//! nor ids.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::rt::Instant;

/// The key storage, held by something else.
pub(super) const KEYS: &str = "keys";
/// The server's word on which group the channel has.
pub(super) const GROUP: &str = "group";
/// The write of the keys.
pub(super) const STORE: &str = "store";
/// The server's answer to the message.
pub(super) const POST: &str = "post";
/// The commits of the group.
pub(super) const COMMITS: &str = "commits";

/// A send under way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingSend {
    /// How long ago it began.
    pub since: Duration,
    /// What it waits for: `keys`, `group`, `store`, `post`, `commits` or the name of the error
    /// that it tries again after.
    pub at: &'static str,
}

#[derive(Debug, Default)]
pub(super) struct Sends(Mutex<(u64, BTreeMap<u64, (Instant, &'static str)>)>);

impl Sends {
    fn lock(&self) -> MutexGuard<'_, (u64, BTreeMap<u64, (Instant, &'static str)>)> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Notes a send until what this returns is dropped.
    pub(super) fn begin(&self) -> Sending<'_> {
        let mut all = self.lock();
        all.0 += 1;
        let id = all.0;
        all.1.insert(id, (Instant::now(), GROUP));
        Sending { all: self, id }
    }

    pub(super) fn waiting(&self) -> Vec<WaitingSend> {
        let waiting = |(since, at): &(Instant, &'static str)| WaitingSend {
            since: since.elapsed(),
            at,
        };
        self.lock().1.values().map(waiting).collect()
    }
}

pub(super) struct Sending<'a> {
    all: &'a Sends,
    id: u64,
}

impl Sending<'_> {
    pub(super) fn waits_for(&self, at: &'static str) {
        if let Some(send) = self.all.lock().1.get_mut(&self.id) {
            send.1 = at;
        }
    }
}

impl Drop for Sending<'_> {
    fn drop(&mut self) {
        self.all.lock().1.remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_send_is_told_with_what_it_waits_for_until_it_ends() {
        let sends = Sends::default();
        let (first, second) = (sends.begin(), sends.begin());
        second.waits_for(KEYS);
        let at = || sends.waiting().iter().map(|s| s.at).collect::<Vec<_>>();
        assert_eq!(at(), [GROUP, KEYS]);
        drop(first);
        assert_eq!(at(), [KEYS]);
        drop(second);
        assert_eq!(at(), [""; 0]);
    }
}
