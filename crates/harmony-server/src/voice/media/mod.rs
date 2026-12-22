// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The media server of harmony-voice (§4, §5.1): an SFU built on str0m, a sans-IO WebRTC
//! library. One UDP and one TCP port serve every room; the SFU is an ICE-lite agent that offers
//! host candidates for both (passive ICE-TCP with RFC 4571 framing) at the configured public
//! addresses.
//!
//! Each participant has one str0m `Rtc` (one PeerConnection) in RTP mode: packets are forwarded
//! as they arrive, with their payload untouched (SFrame, §6); only SSRCs, sequence numbers and
//! timestamps are rewritten per receiver. Simulcast layers are chosen per receiver and track
//! from `rtc.subscribe` and the receiver's bandwidth estimate (TWCC), switched at VP8 keyframes.
//!
//! All `Rtc`s live in one task, the engine; the [`Sfu`] methods send it commands. Network tasks
//! feed it packets. Events for the voice module go through one ordered queue, so `rtc.tracks`
//! always reaches a client before the offer that adds its tracks.

mod engine;
mod layers;
mod net;
mod offer;
mod speaking;

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, OnceLock},
    time::Duration,
};

use serde_json::Value;
use tokio::sync::{mpsc, oneshot};

pub use layers::Layer;

use super::sfu::{Enforcement, Sfu, SfuError, SfuParticipant, SfuSink, TrackKind};
use crate::gateway::BoxFuture;

/// Where the SFU listens and what it advertises (§5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaConfig {
    /// The address both ports bind to. Default `0.0.0.0`.
    pub bind: IpAddr,
    /// The UDP and TCP port. 0 picks free ports (tests); UDP and TCP may then differ.
    pub port: u16,
    /// The addresses offered as host candidates: the server's public addresses when it runs
    /// behind NAT or in a container. Empty: the bind address, or when that is unspecified the
    /// address of the interface with the default route. An address of a family the bind
    /// cannot serve is dropped with a warning. With the unspecified bind and several
    /// addresses of one family that are all the machine's own, each gets its own UDP and TCP
    /// socket (the port setting then applies to each); otherwise there is one socket.
    pub public_ips: Vec<IpAddr>,
    /// The bandwidth estimate a receiver starts with, in bit/s (TWCC raises or lowers it).
    pub initial_bitrate: u64,
    /// A host offer the client has not answered within this is sent again, unchanged (§4.2
    /// rule 4). Default 10 s.
    pub offer_timeout: Duration,
}

impl Default for MediaConfig {
    fn default() -> Self {
        Self {
            bind: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: 7882,
            public_ips: Vec::new(),
            initial_bitrate: 1_000_000,
            offer_timeout: Duration::from_secs(10),
        }
    }
}

/// The str0m SFU.
pub struct MediaSfu {
    commands: mpsc::UnboundedSender<engine::Command>,
    sink: Arc<OnceLock<SfuSink>>,
    udp: SocketAddr,
    tcp: SocketAddr,
    public: Vec<IpAddr>,
}

impl std::fmt::Debug for MediaSfu {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaSfu")
            .field("udp", &self.udp)
            .field("tcp", &self.tcp)
            .finish_non_exhaustive()
    }
}

impl MediaSfu {
    /// Binds the ports and starts the engine. Must run inside a Tokio runtime.
    ///
    /// # Errors
    ///
    /// When a port cannot be bound or no address to advertise is found.
    pub async fn start(config: MediaConfig) -> std::io::Result<Arc<Self>> {
        let sockets = net::bind(&config).await?;
        let (udp, tcp, public) = (
            sockets.listeners[0].udp_addr,
            sockets.listeners[0].tcp_addr,
            sockets.public.clone(),
        );
        let sink = Arc::new(OnceLock::new());
        let commands = engine::spawn(&config, sockets, sink.clone());
        Ok(Arc::new(Self {
            commands,
            sink,
            udp,
            tcp,
            public,
        }))
    }

    /// The bound UDP address.
    #[must_use]
    pub const fn udp_addr(&self) -> SocketAddr {
        self.udp
    }

    /// The bound TCP address.
    #[must_use]
    pub const fn tcp_addr(&self) -> SocketAddr {
        self.tcp
    }

    /// The addresses offered as candidates.
    #[must_use]
    pub fn public_ips(&self) -> &[IpAddr] {
        &self.public
    }

    /// Runs `command` in the engine and waits for its reply.
    async fn ask<T>(
        &self,
        command: impl FnOnce(oneshot::Sender<T>) -> engine::Command,
    ) -> Result<T, SfuError> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(command(tx))
            .map_err(|_| SfuError::Unavailable("the media server stopped".into()))?;
        rx.await
            .map_err(|_| SfuError::Unavailable("the media server stopped".into()))
    }

    /// Waits until every event queued so far reached the voice module.
    async fn flush(&self) {
        let _ = self.ask(engine::Command::Flush).await;
    }
}

impl Sfu for MediaSfu {
    fn attach(&self, sink: SfuSink) {
        let _ = self.sink.set(sink);
    }

    fn add(&self, participant: SfuParticipant) -> BoxFuture<'_, Result<(), SfuError>> {
        Box::pin(async move {
            self.ask(|tx| engine::Command::Add(participant, tx))
                .await??;
            self.flush().await;
            Ok(())
        })
    }

    fn enforce(&self, connection_id: &str, enforcement: Enforcement) -> BoxFuture<'_, ()> {
        let id = connection_id.to_owned();
        Box::pin(async move {
            let _ = self
                .ask(|tx| engine::Command::Enforce(id, enforcement, tx))
                .await;
            self.flush().await;
        })
    }

    fn remove(&self, connection_id: &str) -> BoxFuture<'_, ()> {
        let id = connection_id.to_owned();
        Box::pin(async move {
            let _ = self.ask(|tx| engine::Command::Remove(id, tx)).await;
            self.flush().await;
        })
    }

    fn offer(
        &self,
        connection_id: &str,
        sdp: &str,
        seq: u64,
        tracks: &[TrackKind],
    ) -> BoxFuture<'_, Result<String, SfuError>> {
        // The voice module checked the declared tracks; the engine reads them again with the
        // mids and simulcast layers it needs.
        let _ = (seq, tracks);
        let (id, sdp) = (connection_id.to_owned(), sdp.to_owned());
        Box::pin(async move {
            let answer = self
                .ask(|tx| engine::Command::Offer { id, sdp, reply: tx })
                .await??;
            self.flush().await;
            Ok(answer)
        })
    }

    fn answer(
        &self,
        connection_id: &str,
        sdp: &str,
        seq: u64,
    ) -> BoxFuture<'_, Result<(), SfuError>> {
        let (id, sdp) = (connection_id.to_owned(), sdp.to_owned());
        Box::pin(async move {
            self.ask(|tx| engine::Command::Answer {
                id,
                sdp,
                seq,
                reply: tx,
            })
            .await??;
            self.flush().await;
            Ok(())
        })
    }

    fn answered(&self, connection_id: &str, _seq: u64) -> BoxFuture<'_, ()> {
        let id = connection_id.to_owned();
        Box::pin(async move {
            let _ = self.ask(|tx| engine::Command::Answered(id, tx)).await;
        })
    }

    fn candidate(
        &self,
        connection_id: &str,
        candidate: Option<&str>,
        _sdp_mid: Option<&str>,
    ) -> BoxFuture<'_, Result<(), SfuError>> {
        let (id, candidate) = (connection_id.to_owned(), candidate.map(str::to_owned));
        Box::pin(async move {
            self.ask(|tx| engine::Command::Candidate(id, candidate, tx))
                .await?
        })
    }

    fn subscribe(&self, connection_id: &str, data: &Value) -> BoxFuture<'_, Result<(), SfuError>> {
        let (id, data) = (connection_id.to_owned(), data.clone());
        Box::pin(async move {
            self.ask(|tx| engine::Command::Subscribe(id, data, tx))
                .await?
        })
    }

    fn detached(&self, connection_id: &str) {
        let _ = self
            .commands
            .send(engine::Command::Detached(connection_id.to_owned()));
    }

    fn resync(&self, connection_id: &str) -> BoxFuture<'_, ()> {
        let id = connection_id.to_owned();
        Box::pin(async move {
            let _ = self.ask(|tx| engine::Command::Resync(id, tx)).await;
            self.flush().await;
        })
    }
}
