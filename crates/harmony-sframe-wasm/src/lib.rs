// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! SFrame (harmony-voice §6) for the web client's `RTCRtpScriptTransform` worker (encoded
//! insertable streams where only those exist).
//!
//! The page gets the room's keys from the chat client (`PeerMedia.setMediaKeys`) and posts them
//! to the worker, which keeps one [`SframeContext`] per connection:
//!
//! ```js
//! const ctx = new SframeContext();
//! ctx.setKeys(update, performance.now());               // on every key update
//! frame.data = ctx.encrypt("opus", new Uint8Array(frame.data)).buffer;   // sender transform
//! frame.data = ctx.decrypt("vp8", data, source.connection_id, source.fid,
//!                          source.session_id, performance.now()).buffer; // receiver transform
//! ```
//!
//! `encrypt` and `decrypt` throw an `Error` whose message is the reason code of
//! [`harmony_sframe::Error::code`]; the frame is dropped then. `future_epoch` means: hold the
//! frame up to 500 ms and ask the page to call `voiceMediaCatchUp`; `no_key`: nothing to send
//! yet, the room is still connecting; `source_mismatch` repeatedly: show the participant's media
//! as not verified.

use harmony_sframe::{Codec, KeyUpdate, MediaCrypto, TrackSource};
use wasm_bindgen::prelude::*;

/// The SFrame state of one connection in a worker.
#[wasm_bindgen]
#[derive(Default)]
pub struct SframeContext {
    inner: MediaCrypto,
}

/// A failure as its reason code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure(pub &'static str);

impl From<harmony_sframe::Error> for Failure {
    fn from(e: harmony_sframe::Error) -> Self {
        Self(e.code())
    }
}

impl From<Failure> for JsValue {
    fn from(f: Failure) -> Self {
        js_sys::Error::new(f.0).into()
    }
}

fn codec(name: &str) -> Result<Codec, Failure> {
    Codec::parse(name).ok_or(Failure("unknown_codec"))
}

/// Milliseconds from JavaScript (`performance.now()` or `Date.now()`, one clock throughout).
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn ms(now: f64) -> u64 {
    now.max(0.0) as u64
}

impl SframeContext {
    /// [`Self::set_keys`] with the update as JSON.
    ///
    /// # Errors
    ///
    /// `bad_keys` if the JSON is not a key update.
    pub fn set_keys_json(&mut self, json: &str, now_ms: f64) -> Result<(), Failure> {
        let update: KeyUpdate = serde_json::from_str(json).map_err(|_| Failure("bad_keys"))?;
        self.inner.set_keys(&update, ms(now_ms));
        Ok(())
    }

    /// [`Self::decrypt`] with the source as a struct.
    ///
    /// # Errors
    ///
    /// The reason the frame is dropped.
    pub fn decrypt_from(
        &mut self,
        codec_name: &str,
        frame: &[u8],
        source: &TrackSource,
        now_ms: f64,
    ) -> Result<Vec<u8>, Failure> {
        Ok(self
            .inner
            .receiver
            .decrypt_frame(codec(codec_name)?, frame, source, ms(now_ms))?)
    }
}

#[wasm_bindgen]
impl SframeContext {
    /// No keys yet.
    #[wasm_bindgen(constructor)]
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes the key update the page posted (the object `PeerMedia.setMediaKeys` got).
    ///
    /// # Errors
    ///
    /// `bad_keys` if `update` is not a key update.
    #[wasm_bindgen(js_name = "setKeys")]
    pub fn set_keys(&mut self, update: &JsValue, now_ms: f64) -> Result<(), JsValue> {
        let json = js_sys::JSON::stringify(update)
            .ok()
            .and_then(|s| s.as_string())
            .ok_or(Failure("bad_keys"))?;
        Ok(self.set_keys_json(&json, now_ms)?)
    }

    /// Whether there is a key to send with; until then send nothing.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn ready(&self) -> bool {
        self.inner.sender.kid().is_some()
    }

    /// The SFrame frame of an encoded frame of `codec` (`opus` or `vp8`).
    ///
    /// # Errors
    ///
    /// `no_key`, `unknown_codec`, `counter_exhausted`: drop the frame.
    pub fn encrypt(&mut self, codec_name: &str, frame: &[u8]) -> Result<Vec<u8>, JsValue> {
        let out = self
            .inner
            .sender
            .encrypt_frame(codec(codec_name)?, frame)
            .map_err(Failure::from)?;
        Ok(out)
    }

    /// The encoded frame of a received SFrame frame, from the track whose source `rtc.tracks`
    /// named (`TrackInfo.source`, `fid`, `session_id`).
    ///
    /// # Errors
    ///
    /// The reason code: drop the frame.
    pub fn decrypt(
        &mut self,
        codec_name: &str,
        frame: &[u8],
        connection_id: String,
        fid: String,
        session_id: String,
        now_ms: f64,
    ) -> Result<Vec<u8>, JsValue> {
        let source = TrackSource {
            connection_id,
            fid,
            session_id,
        };
        Ok(self.decrypt_from(codec_name, frame, &source, now_ms)?)
    }
}
