// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pure timing rules of a connection: heartbeat deadlines (core §10.2) and
//! the client message rate limit (close code 4008).

use std::time::Duration;

use tokio::time::Instant;

/// What the connection has to do after a deadline passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeartbeatAction {
    /// Nothing is due.
    None,
    /// The heartbeat is late: send a heartbeat request.
    SendRequest,
    /// The request went unanswered: close with 4009.
    Timeout,
}

/// Tracks when the next client heartbeat is due. A heartbeat is due one
/// interval after the previous one, plus a grace period for the time it takes
/// to arrive. If it is late, the server first requests one and gives the
/// client `request_timeout` to answer.
#[derive(Debug)]
pub struct HeartbeatTracker {
    interval: Duration,
    grace: Duration,
    request_timeout: Duration,
    last_beat: Instant,
    request_sent: Option<Instant>,
}

impl HeartbeatTracker {
    /// Starts tracking at `now`, as when the connection opened.
    #[must_use]
    pub const fn new(
        interval: Duration,
        grace: Duration,
        request_timeout: Duration,
        now: Instant,
    ) -> Self {
        Self {
            interval,
            grace,
            request_timeout,
            last_beat: now,
            request_sent: None,
        }
    }

    /// When [`poll`](Self::poll) needs to be called next.
    #[must_use]
    pub fn deadline(&self) -> Instant {
        match self.request_sent {
            Some(sent) => sent + self.request_timeout,
            None => self.last_beat + self.interval + self.grace,
        }
    }

    /// Records a received heartbeat (also an answer to a request).
    pub const fn beat(&mut self, now: Instant) {
        self.last_beat = now;
        self.request_sent = None;
    }

    /// Decides what is due at `now`.
    pub fn poll(&mut self, now: Instant) -> HeartbeatAction {
        if now < self.deadline() {
            return HeartbeatAction::None;
        }
        if self.request_sent.is_some() {
            HeartbeatAction::Timeout
        } else {
            self.request_sent = Some(now);
            HeartbeatAction::SendRequest
        }
    }
}

/// A fixed-window limit on messages from one client.
#[derive(Debug)]
pub struct RateLimiter {
    max: u32,
    window: Duration,
    window_start: Instant,
    count: u32,
}

impl RateLimiter {
    /// Allows `max` messages per `window`.
    #[must_use]
    pub const fn new(max: u32, window: Duration, now: Instant) -> Self {
        Self {
            max,
            window,
            window_start: now,
            count: 0,
        }
    }

    /// Counts a message at `now`; false if the limit is exceeded.
    pub fn allow(&mut self, now: Instant) -> bool {
        if now.duration_since(self.window_start) >= self.window {
            self.window_start = now;
            self.count = 0;
        }
        self.count += 1;
        self.count <= self.max
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    #[test]
    fn heartbeat_flow_request_then_timeout() {
        let t0 = Instant::now();
        let mut hb = HeartbeatTracker::new(10 * S, 2 * S, 3 * S, t0);
        assert_eq!(hb.deadline(), t0 + 12 * S);
        assert_eq!(hb.poll(t0 + 11 * S), HeartbeatAction::None);
        assert_eq!(hb.poll(t0 + 12 * S), HeartbeatAction::SendRequest);
        assert_eq!(hb.deadline(), t0 + 15 * S);
        assert_eq!(hb.poll(t0 + 14 * S), HeartbeatAction::None);
        assert_eq!(hb.poll(t0 + 15 * S), HeartbeatAction::Timeout);
    }

    #[test]
    fn a_heartbeat_resets_the_deadline_and_cancels_the_request() {
        let t0 = Instant::now();
        let mut hb = HeartbeatTracker::new(10 * S, 2 * S, 3 * S, t0);
        assert_eq!(hb.poll(t0 + 12 * S), HeartbeatAction::SendRequest);
        hb.beat(t0 + 13 * S);
        assert_eq!(hb.deadline(), t0 + 25 * S);
        assert_eq!(hb.poll(t0 + 20 * S), HeartbeatAction::None);
    }

    #[test]
    fn rate_limit_counts_per_window() {
        let t0 = Instant::now();
        let mut limit = RateLimiter::new(3, 10 * S, t0);
        assert!(limit.allow(t0));
        assert!(limit.allow(t0 + S));
        assert!(limit.allow(t0 + 2 * S));
        assert!(!limit.allow(t0 + 3 * S));
        assert!(limit.allow(t0 + 10 * S));
    }
}
