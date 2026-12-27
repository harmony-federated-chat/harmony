// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! A small `tracing` subscriber that hands each event, as one line, to a sink: the browser
//! console in the WebAssembly build. The client library reports background failures (a
//! gateway event it could not handle, a group it could not create) only through `tracing`;
//! without a subscriber they would be lost in the browser.
//!
//! Spans are not tracked; only events are written, as `LEVEL target: message key=value ...`.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

/// Where formatted lines go: the level of the event and the line.
pub type Sink = fn(Level, &str);

/// Writes events at or above a level to a [`Sink`].
pub struct ConsoleSubscriber {
    sink: Sink,
}

/// The most verbose level written: 0 error, 1 warn, 2 info, 3 debug, 4 trace. Shared by all
/// subscribers, so JavaScript can change it after the subscriber is installed.
static MAX_LEVEL: AtomicUsize = AtomicUsize::new(1);

const fn rank(level: Level) -> usize {
    match level {
        Level::ERROR => 0,
        Level::WARN => 1,
        Level::INFO => 2,
        Level::DEBUG => 3,
        Level::TRACE => 4,
    }
}

/// Sets the most verbose level written (`error`, `warn`, `info`, `debug` or `trace`). Returns
/// false, and changes nothing, for any other name.
pub fn set_level(name: &str) -> bool {
    let level = match name.to_ascii_lowercase().as_str() {
        "error" => Level::ERROR,
        "warn" => Level::WARN,
        "info" => Level::INFO,
        "debug" => Level::DEBUG,
        "trace" => Level::TRACE,
        _ => return false,
    };
    MAX_LEVEL.store(rank(level), Ordering::Relaxed);
    true
}

impl ConsoleSubscriber {
    #[must_use]
    pub const fn new(sink: Sink) -> Self {
        Self { sink }
    }
}

/// Collects the message and the other fields of an event.
#[derive(Default)]
struct Line {
    message: String,
    fields: String,
}

impl Visit for Line {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message.push_str(value);
        } else {
            let _ = write!(self.fields, " {}={value}", field.name());
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        } else {
            let _ = write!(self.fields, " {}={value:?}", field.name());
        }
    }
}

impl Subscriber for ConsoleSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        rank(*metadata.level()) <= MAX_LEVEL.load(Ordering::Relaxed)
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let meta = event.metadata();
        let mut line = Line::default();
        event.record(&mut line);
        let text = format!(
            "{} {}: {}{}",
            meta.level(),
            meta.target(),
            line.message,
            line.fields
        );
        (self.sink)(*meta.level(), &text);
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

/// The browser console as sink, and the JavaScript `setLogLevel`.
#[cfg(all(target_arch = "wasm32", feature = "app"))]
mod js {
    use tracing::Level;
    use wasm_bindgen::prelude::wasm_bindgen;

    #[wasm_bindgen]
    extern "C" {
        #[wasm_bindgen(js_namespace = console, js_name = error)]
        fn console_error(line: &str);
        #[wasm_bindgen(js_namespace = console, js_name = warn)]
        fn console_warn(line: &str);
        #[wasm_bindgen(js_namespace = console, js_name = info)]
        fn console_info(line: &str);
        #[wasm_bindgen(js_namespace = console, js_name = debug)]
        fn console_debug(line: &str);
    }

    fn console(level: Level, line: &str) {
        match level {
            Level::ERROR => console_error(line),
            Level::WARN => console_warn(line),
            Level::INFO => console_info(line),
            _ => console_debug(line),
        }
    }

    /// Installs the console subscriber when the module loads. Warnings and errors are written
    /// by default.
    #[wasm_bindgen(start)]
    fn install() {
        let _ = tracing::subscriber::set_global_default(super::ConsoleSubscriber::new(console));
    }

    /// Sets how much the library writes to the console: `error`, `warn` (the default), `info`,
    /// `debug` or `trace`. Throws for any other name.
    #[wasm_bindgen(js_name = setLogLevel)]
    pub fn set_log_level(level: &str) -> Result<(), wasm_bindgen::JsError> {
        if super::set_level(level) {
            Ok(())
        } else {
            Err(wasm_bindgen::JsError::new(&format!(
                "unknown log level {level:?}"
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use tracing::Level;

    use super::{ConsoleSubscriber, set_level};

    static LINES: Mutex<Vec<(Level, String)>> = Mutex::new(Vec::new());

    fn capture(level: Level, line: &str) {
        LINES.lock().unwrap().push((level, line.to_owned()));
    }

    #[test]
    fn events_at_or_above_the_level_become_one_line_each() {
        let subscriber = ConsoleSubscriber::new(capture);
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(event = %"mls.group_needed", err = %"no key package", "event handling failed");
            tracing::info!("not written at the default level");
            assert!(set_level("debug"));
            tracing::debug!(n = 3, "now written");
            assert!(!set_level("loud"));
            assert!(set_level("warn"));
        });
        let lines = LINES.lock().unwrap().clone();
        assert_eq!(
            lines,
            vec![
                (
                    Level::WARN,
                    "WARN harmony_wasm::logger::tests: event handling failed \
                     event=mls.group_needed err=no key package"
                        .to_owned()
                ),
                (
                    Level::DEBUG,
                    "DEBUG harmony_wasm::logger::tests: now written n=3".to_owned()
                ),
            ]
        );
    }
}
