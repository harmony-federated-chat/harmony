// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! How long the client's background work goes on: until [`super::ChatClient::close`], or until
//! the client is dropped.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::Notify;

use crate::gateway::MaybeSend;

#[derive(Debug, Default)]
pub(crate) struct Life {
    ended: AtomicBool,
    end: Notify,
}

impl Life {
    pub(crate) fn end(&self) {
        self.ended.store(true, Ordering::SeqCst);
        self.end.notify_waiters();
    }

    pub(crate) fn ended(&self) -> bool {
        self.ended.load(Ordering::SeqCst)
    }

    /// Runs `future` until it is done or the client ends, which drops it: its timers and
    /// requests stop with it.
    pub(crate) async fn guard<F: Future>(&self, future: F) -> Option<F::Output> {
        let mut end = std::pin::pin!(self.end.notified());
        end.as_mut().enable();
        if self.ended() {
            return None;
        }
        tokio::select! {
            biased;
            () = end => None,
            output = future => Some(output),
        }
    }
}

/// Runs `task` in the background for as long as the client lives.
pub(crate) fn spawn(life: &Arc<Life>, task: impl Future<Output = ()> + MaybeSend + 'static) {
    let life = Arc::clone(life);
    crate::rt::spawn(async move {
        life.guard(task).await;
    });
}
