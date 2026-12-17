// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The signalling driver of one voice connection (harmony-voice §4.2, §4.7): it turns the
//! host's `rtc.*` dispatches and the media engine's reports into offers, answers and
//! rollbacks, with the client polite.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::Mutex;

use harmony_sframe::KeyUpdate;

use super::media::{LocalOffer, MediaState, PeerMedia, SessionIo};
use super::model::{IceServer, LayerChoice, TrackInfo};
use super::negotiate::{Negotiator, Refusal};
use super::{VoiceEvent, sdp};
use crate::gateway::transport::BoxFuture;

/// How long to wait for the host's own offer after it refused ours as busy, before offering
/// again anyway.
const RETRY_AFTER: Duration = Duration::from_secs(2);
/// How long a `disconnected` path may recover by itself before ICE is restarted (§4.7: the host
/// waits 30 s, browsers often recover a brief loss on their own).
const DISCONNECT_GRACE: Duration = Duration::from_secs(2);
/// An offer the host does not answer within this is given up and made again (V1r4).
const OFFER_TIMEOUT: Duration = Duration::from_secs(10);

/// One voice connection's negotiation with the host's SFU.
pub(crate) struct VoiceSession {
    pub(crate) channel_id: String,
    pub(crate) connection_id: String,
    media: Arc<dyn PeerMedia>,
    io: Arc<dyn SessionIo>,
    /// Serialises the SDP operations of the media engine.
    op: Mutex<()>,
    neg: StdMutex<Negotiator>,
    tracks: StdMutex<Vec<TrackInfo>>,
    closed: AtomicBool,
    /// The media group and epoch of the keys the media has last been given.
    keys: StdMutex<Option<(String, u64)>>,
    retry_after: Duration,
    disconnect_grace: Duration,
    offer_timeout: Duration,
}

impl VoiceSession {
    // On wasm32 the media engine is the page's object, which is not `Send`.
    #[allow(clippy::arc_with_non_send_sync)]
    pub(crate) fn new(
        channel_id: &str,
        connection_id: &str,
        media: Arc<dyn PeerMedia>,
        io: Arc<dyn SessionIo>,
    ) -> Arc<Self> {
        Arc::new(Self {
            channel_id: channel_id.to_owned(),
            connection_id: connection_id.to_owned(),
            media,
            io,
            op: Mutex::new(()),
            neg: StdMutex::new(Negotiator::new()),
            tracks: StdMutex::default(),
            closed: AtomicBool::new(false),
            keys: StdMutex::default(),
            retry_after: RETRY_AFTER,
            disconnect_grace: DISCONNECT_GRACE,
            offer_timeout: OFFER_TIMEOUT,
        })
    }

    /// Hands the media the room's keys of an epoch, unless it has them already (§6.4).
    pub(crate) fn set_media_keys(&self, update: KeyUpdate) {
        if self.closed.load(Ordering::SeqCst) {
            return;
        }
        let id = (update.group_id.clone(), update.epoch);
        {
            let mut last = self
                .keys
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if last.as_ref() == Some(&id) {
                return;
            }
            *last = Some(id);
        }
        self.media.set_media_keys(update);
    }

    #[cfg(test)]
    pub(crate) fn with_retry_after(self: Arc<Self>, d: Duration) -> Arc<Self> {
        let mut this = Arc::try_unwrap(self).unwrap_or_else(|_| unreachable!());
        this.retry_after = d;
        this.disconnect_grace = d;
        Arc::new(this)
    }

    #[cfg(test)]
    pub(crate) fn with_offer_timeout(self: Arc<Self>, d: Duration) -> Arc<Self> {
        let mut this = Arc::try_unwrap(self).unwrap_or_else(|_| unreachable!());
        this.offer_timeout = d;
        Arc::new(this)
    }

    fn neg(&self) -> std::sync::MutexGuard<'_, Negotiator> {
        self.neg
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Sends the first offer (§4.2 rule 1).
    pub(crate) async fn start(self: &Arc<Self>) {
        self.neg().want_offer();
        self.pump().await;
    }

    /// The media's set of send tracks changed (add or remove a camera or screen share).
    pub(crate) async fn negotiation_needed(self: &Arc<Self>) {
        self.neg().want_offer();
        self.pump().await;
    }

    /// Offers with new ICE credentials (§4.7).
    pub(crate) async fn restart_ice(self: &Arc<Self>) {
        self.neg().want_restart();
        self.pump().await;
    }

    /// The `PeerConnection`'s state changed: a failed path restarts ICE at once; a disconnected
    /// one only if it has not recovered by itself after [`DISCONNECT_GRACE`].
    pub(crate) async fn ice_state_changed(self: &Arc<Self>, state: MediaState) {
        match state {
            MediaState::Failed => self.restart_ice().await,
            MediaState::Disconnected => {
                let this = Arc::clone(self);
                crate::rt::spawn(async move {
                    crate::rt::sleep(this.disconnect_grace).await;
                    if !this.closed()
                        && matches!(
                            this.media.state(),
                            MediaState::Disconnected | MediaState::Failed
                        )
                    {
                        this.restart_ice().await;
                    }
                });
            }
            _ => {}
        }
    }

    /// The gateway resumed: `rtc.*` may have been dropped from the replay (§8.4), so restart ICE
    /// unless the media still flows.
    pub(crate) async fn resumed(self: &Arc<Self>) {
        // Our outstanding offer, or the answer to it, may have been dropped with the old
        // gateway connection: give it up and offer again (V1r4).
        self.give_up_outstanding(None).await;
        if matches!(
            self.media.state(),
            MediaState::Connected | MediaState::New | MediaState::Connecting
        ) {
            self.pump().await;
        } else {
            self.restart_ice().await;
        }
    }

    /// Gives up offer `seq` if the host has not answered it after the timeout. Boxed: `pump`
    /// starts it and it calls `pump`.
    fn expire_offer(self: Arc<Self>, seq: u64) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            crate::rt::sleep(self.offer_timeout).await;
            if !self.closed() {
                self.give_up_outstanding(Some(seq)).await;
            }
        })
    }

    /// Rolls back our outstanding offer (`seq`: only that one) so it is made again.
    async fn give_up_outstanding(self: &Arc<Self>, seq: Option<u64>) {
        {
            let _op = self.op.lock().await;
            let dropped = match seq {
                Some(seq) => self.neg().offer_timed_out(seq),
                None => self.neg().drop_outstanding(),
            };
            if dropped && let Err(err) = self.media.rollback().await {
                self.media_error("rtc.offer", &err.to_string());
            }
        }
        if seq.is_some() {
            self.pump().await;
        }
    }

    /// Makes the offer that is due, if one is and none is outstanding. One offer is made at a
    /// time and sent before the media engine is used for anything else, so a host offer that
    /// arrives meanwhile finds our offer outstanding and rolls it back.
    async fn pump(self: &Arc<Self>) {
        if self.closed() {
            return;
        }
        let _op = self.op.lock().await;
        let Some(restart) = self.neg().take_offer() else {
            return;
        };
        match self.media.create_offer(restart).await {
            Ok(LocalOffer { sdp, tracks }) => {
                let sdp = sdp::rewrite_msid(&sdp, &self.connection_id, &tracks);
                let seq = self.neg().offer_sent(restart);
                self.io.send(
                    "rtc.offer",
                    json!({ "connection_id": self.connection_id, "sdp": sdp, "seq": seq }),
                );
                // Nothing stays outstanding forever: no answer in time, offer again.
                crate::rt::spawn(Arc::clone(self).expire_offer(seq));
            }
            Err(err) => {
                self.neg().offer_failed(restart);
                self.media_error("rtc.offer", &err.to_string());
            }
        }
    }

    fn media_error(&self, command: &str, reason: &str) {
        self.io.emit(VoiceEvent::SignalError {
            command: command.to_owned(),
            code: "MEDIA".to_owned(),
            reason: reason.to_owned(),
        });
    }

    /// A `rtc.*` dispatch of the host.
    pub(crate) async fn on_dispatch(self: &Arc<Self>, name: &str, data: &Value) {
        if self.closed() || data["connection_id"].as_str() != Some(&self.connection_id) {
            return;
        }
        let text = |key: &str| data[key].as_str().map(str::to_owned);
        match name {
            "rtc.offer" => {
                self.on_offer(&text("sdp").unwrap_or_default(), data["seq"].as_u64())
                    .await;
            }
            "rtc.answer" => {
                let op = self.op.lock().await;
                if self.neg().host_answer(data["seq"].as_u64().unwrap_or(0))
                    && let Err(err) = self
                        .media
                        .accept_answer(text("sdp").unwrap_or_default())
                        .await
                {
                    self.media_error("rtc.answer", &err.to_string());
                }
                drop(op);
                self.pump().await;
            }
            "rtc.candidate" => {
                if let Err(err) = self
                    .media
                    .add_candidate(text("candidate"), text("sdp_mid"))
                    .await
                {
                    tracing::debug!(%err, "remote candidate refused");
                }
            }
            "rtc.tracks" => {
                let tracks: Vec<TrackInfo> =
                    serde_json::from_value(data["tracks"].clone()).unwrap_or_default();
                self.tracks
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone_from(&tracks);
                self.io.emit(VoiceEvent::Tracks {
                    connection_id: self.connection_id.clone(),
                    tracks,
                });
            }
            "rtc.layers" => self.io.emit(VoiceEvent::Layers {
                mid: text("mid").unwrap_or_default(),
                active: serde_json::from_value(data["active"].clone()).unwrap_or_default(),
            }),
            _ => {}
        }
    }

    async fn on_offer(self: &Arc<Self>, sdp: &str, seq: Option<u64>) {
        let Some(seq) = seq else { return };
        {
            let _op = self.op.lock().await;
            // Perfect negotiation, client polite (§4.2 rule 4): our own offer, if outstanding,
            // yields and is made again after the answer.
            if self.neg().host_offer()
                && let Err(err) = self.media.rollback().await
            {
                self.media_error("rtc.offer", &err.to_string());
            }
            match self.media.accept_offer(sdp.to_owned()).await {
                Ok(answer) => self.io.send(
                    "rtc.answer",
                    json!({ "connection_id": self.connection_id, "sdp": answer, "seq": seq }),
                ),
                Err(err) => self.media_error("rtc.offer", &err.to_string()),
            }
            self.neg().host_offer_done();
        }
        self.pump().await;
    }

    /// The host refused a command of ours (Command Error `code`, with `details`).
    pub(crate) async fn on_command_error(
        self: &Arc<Self>,
        command: &str,
        code: &str,
        details: &Value,
    ) {
        if self.closed() {
            return;
        }
        if command != "rtc.offer" {
            // A refused answer, candidate or layer choice: the app hears of it, like of any
            // other voice error.
            self.io.emit(VoiceEvent::SignalError {
                command: command.to_owned(),
                code: code.to_owned(),
                reason: details["reason"].as_str().unwrap_or_default().to_owned(),
            });
            return;
        }
        let refusal = {
            let _op = self.op.lock().await;
            let refusal = self.neg().offer_refused(code, details["seq"].as_u64());
            if refusal != Refusal::Stale
                && let Err(err) = self.media.rollback().await
            {
                self.media_error("rtc.offer", &err.to_string());
            }
            refusal
        };
        match refusal {
            Refusal::Stale => {}
            Refusal::GiveUp => self.io.emit(VoiceEvent::SignalError {
                command: command.to_owned(),
                code: code.to_owned(),
                reason: details["reason"].as_str().unwrap_or_default().to_owned(),
            }),
            Refusal::RetryAfterHostOffer => {
                // The host's offer normally follows at once; if it does not, offer anyway.
                let this = Arc::clone(self);
                let token = this.neg().wait_token();
                crate::rt::spawn(async move {
                    crate::rt::sleep(this.retry_after).await;
                    this.neg().retry_timeout(token);
                    this.pump().await;
                });
            }
        }
    }

    /// A local ICE candidate (`None`: end of candidates), trickled to the host.
    pub(crate) fn send_candidate(&self, candidate: Option<&str>, sdp_mid: Option<&str>) {
        if !self.closed() {
            self.io.send(
                "rtc.candidate",
                json!({ "connection_id": self.connection_id, "candidate": candidate, "sdp_mid": sdp_mid }),
            );
        }
    }

    /// Chooses the simulcast layer of received video tracks (§4.5).
    pub(crate) fn subscribe(&self, choices: &[LayerChoice]) {
        if !self.closed() {
            self.io.send(
                "rtc.subscribe",
                json!({ "connection_id": self.connection_id, "tracks": choices }),
            );
        }
    }

    pub(crate) fn tracks(&self) -> Vec<TrackInfo> {
        self.tracks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn set_ice_servers(&self, servers: Vec<IceServer>) {
        self.media.set_ice_servers(servers);
    }

    /// Ends the session and closes the media. Idempotent.
    pub(crate) fn close(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.media.close();
        }
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
