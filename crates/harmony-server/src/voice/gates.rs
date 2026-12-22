// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Test gates: a test arms a named point of the voice state, and the code that reaches it
//! waits there until the test lets it go. Compiled only with the `test-hooks` feature, which
//! the crate's own tests enable.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
};

use tokio::sync::Semaphore;

/// One armed point; it holds the first code that reaches it.
#[derive(Debug)]
pub struct Gate {
    arrived: Semaphore,
    open: Semaphore,
}

impl Gate {
    /// Waits until some code is held at the point.
    pub async fn reached(&self) {
        self.arrived
            .acquire()
            .await
            .expect("gate semaphores stay open")
            .forget();
    }

    /// Lets every code held at the point, and every later arrival, pass.
    pub fn release(&self) {
        self.open.add_permits(Semaphore::MAX_PERMITS / 2);
    }
}

/// The armed points of one voice state.
#[derive(Debug, Default)]
pub(crate) struct Gates(Mutex<HashMap<&'static str, Arc<Gate>>>);

impl Gates {
    pub(crate) fn arm(&self, point: &'static str) -> Arc<Gate> {
        let gate = Arc::new(Gate {
            arrived: Semaphore::new(0),
            open: Semaphore::new(0),
        });
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(point, Arc::clone(&gate));
        gate
    }

    pub(crate) async fn pass(&self, point: &'static str) {
        let gate = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(point);
        if let Some(gate) = gate {
            gate.arrived.add_permits(1);
            let _ = gate.open.acquire().await;
        }
    }
}
