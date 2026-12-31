// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The few runtime services the portable modules need: spawning a task, sleeping and timeouts.
//! Natively they are Tokio's; on wasm32 there is no Tokio runtime, so tasks run on the
//! JavaScript event loop (`spawn_local`) and timers are `setTimeout`.

use std::future::Future;
use std::time::Duration;

use crate::gateway::MaybeSend;

/// The longest a small request may take. Without a limit one whose answer was lost, as when a
/// phone stops the app, would hang for ever in a browser.
pub(crate) const REQUEST_LIMIT: Duration = Duration::from_secs(60);

/// The time ran out before the future finished.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Elapsed;

/// Runs `task` in the background.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn spawn(task: impl Future<Output = ()> + MaybeSend + 'static) {
    tokio::spawn(task);
}

/// Runs `task` in the background.
#[cfg(target_arch = "wasm32")]
pub(crate) fn spawn(task: impl Future<Output = ()> + MaybeSend + 'static) {
    wasm_bindgen_futures::spawn_local(task);
}

/// Waits for `duration`.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn sleep(duration: Duration) {
    tokio::time::sleep(duration).await;
}

/// Waits for `duration`.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn sleep(duration: Duration) {
    use wasm_bindgen::prelude::*;

    #[wasm_bindgen]
    extern "C" {
        // The global `setTimeout` of browsers and Node.
        #[wasm_bindgen(js_name = setTimeout)]
        fn set_timeout(handler: &js_sys::Function, ms: i32) -> JsValue;
    }

    let ms = i32::try_from(duration.as_millis()).unwrap_or(i32::MAX);
    let promise = js_sys::Promise::new(&mut |resolve, _| {
        set_timeout(&resolve, ms);
    });
    let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
}

/// Lets others run during long work. Natively that work has threads of its own.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn breathe() {
    std::future::ready(()).await;
}

/// Lets the page draw, answer the user and store the keys during long work: goes back to the
/// event loop if that was not done for `BREATH` ms. Not with `setTimeout`, which waits at least
/// 4 ms, and up to a minute while the page is not shown.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn breathe() {
    const BREATH: u64 = 10;
    thread_local! {
        static LAST: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }
    if unix_ms().abs_diff(LAST.get()) < BREATH {
        return;
    }
    if let Ok(channel) = web_sys::MessageChannel::new() {
        let port = channel.port1();
        let promise = js_sys::Promise::new(&mut |resolve, _| port.set_onmessage(Some(&resolve)));
        if channel
            .port2()
            .post_message(&wasm_bindgen::JsValue::NULL)
            .is_ok()
        {
            let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
        }
        port.close();
    }
    LAST.set(unix_ms());
}

/// Runs `future` for at most `duration`.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn timeout<F: Future>(
    duration: Duration,
    future: F,
) -> Result<F::Output, Elapsed> {
    tokio::time::timeout(duration, future)
        .await
        .map_err(|_| Elapsed)
}

/// Runs `future` for at most `duration`.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn timeout<F: Future>(
    duration: Duration,
    future: F,
) -> Result<F::Output, Elapsed> {
    tokio::select! {
        output = future => Ok(output),
        () = sleep(duration) => Err(Elapsed),
    }
}

/// [`sleep`] as a future that may be sent to another thread.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn sleep_send(duration: Duration) {
    sleep(duration).await;
}

/// [`sleep`] as a future that may be sent to another thread: the timer itself stays on the
/// event loop.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn sleep_send(duration: Duration) {
    let (done, waited) = tokio::sync::oneshot::channel();
    wasm_bindgen_futures::spawn_local(async move {
        sleep(duration).await;
        let _ = done.send(());
    });
    let _ = waited.await;
}

/// The current time in milliseconds since the Unix epoch.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The current time in milliseconds since the Unix epoch. `std::time::SystemTime::now` panics
/// on wasm32, so this asks JavaScript's `Date`.
#[cfg(target_arch = "wasm32")]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub(crate) fn unix_ms() -> u64 {
    js_sys::Date::now() as u64
}

/// A point in time for measuring intervals: `std::time::Instant` natively.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use std::time::Instant;

/// A point in time for measuring intervals. `std::time::Instant::now` panics on wasm32, so this
/// one counts milliseconds of JavaScript's `Date`.
#[cfg(target_arch = "wasm32")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Instant(u64);

#[cfg(target_arch = "wasm32")]
impl Instant {
    pub(crate) fn now() -> Self {
        Self(unix_ms())
    }

    pub(crate) fn elapsed(&self) -> Duration {
        Self::now().saturating_duration_since(*self)
    }

    pub(crate) fn saturating_duration_since(&self, earlier: Self) -> Duration {
        Duration::from_millis(self.0.saturating_sub(earlier.0))
    }
}

#[cfg(target_arch = "wasm32")]
impl std::ops::Add<Duration> for Instant {
    type Output = Self;

    fn add(self, rhs: Duration) -> Self {
        Self(
            self.0
                .saturating_add(u64::try_from(rhs.as_millis()).unwrap_or(u64::MAX)),
        )
    }
}
