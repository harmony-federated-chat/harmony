// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A small sliding-window limiter for link creation, per signed-in actor.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use crate::error::{ApiError, ErrorCode};

/// Links one actor may create per [`WINDOW`].
const MAX_LINKS: usize = 10;
const WINDOW: Duration = Duration::from_secs(60);

#[derive(Default)]
pub struct Limiter {
    seen: Mutex<HashMap<String, Vec<Instant>>>,
}

impl Limiter {
    /// Counts one link for `actor`; fails with 429 once the window is full.
    pub fn check(&self, actor: &str) -> Result<(), ApiError> {
        let mut seen = self
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        seen.retain(|_, times| {
            times.retain(|at| now.duration_since(*at) < WINDOW);
            !times.is_empty()
        });
        let times = seen.entry(actor.to_owned()).or_default();
        if times.len() >= MAX_LINKS {
            return Err(ApiError::new(ErrorCode::RateLimited)
                .detail("too many links were made; wait a minute"));
        }
        times.push(now);
        Ok(())
    }
}
