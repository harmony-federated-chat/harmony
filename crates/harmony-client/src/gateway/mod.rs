// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! A client for the polyproto gateway (core §10).
//!
//! [`GatewayClient::connect`] starts a background task that connects, answers
//! the Hello, identifies, heartbeats, subscribes to service channels, tracks
//! sequence numbers and, when the connection drops, reconnects with
//! exponential backoff and resumes (core §10.5) if the server allows it.
//! Everything the application needs to see arrives on [`GatewayEvents`].
//!
//! The transport is behind [`Connector`] and [`Connection`], see [`transport`].

mod driver;
pub mod transport;

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::Stream;
use harmony_core::gateway::ServerPayload;
use std::fmt;
use tokio::sync::mpsc;

pub use transport::{Connection, Connector, Frame, MaybeSend, MaybeSync, TransportError};
#[cfg(not(target_arch = "wasm32"))]
pub use transport::{RootedConnector, TungsteniteConnection, TungsteniteConnector};
#[cfg(target_arch = "wasm32")]
pub use transport::{WebSocketConnection, WebSocketConnector};

/// The gateway URL of the home server at `server_url` (`https://` becomes `wss://`).
#[must_use]
pub fn gateway_url(server_url: &str) -> String {
    let base = match url::Url::parse(server_url) {
        Ok(mut url) => {
            // Between these schemes `set_scheme` cannot fail; any other is left as it is, and
            // refused when connecting.
            let _ = match url.scheme() {
                "https" => url.set_scheme("wss"),
                "http" => url.set_scheme("ws"),
                _ => Ok(()),
            };
            url.to_string()
        }
        Err(_) => server_url.to_owned(),
    };
    format!("{}/.p2/core/v1/gateway", base.trim_end_matches('/'))
}

/// Supplies the token for each new connection, so a reconnect after the token was renewed
/// (an FSAT that expired, a rotated HSAT) uses the current one. Returns `None` if no token is
/// available at the moment; the last known one is then used.
#[derive(Clone)]
pub struct TokenProvider(std::sync::Arc<ProviderFn>);

#[cfg(not(target_arch = "wasm32"))]
type ProviderFn = dyn Fn() -> transport::BoxFuture<'static, Option<String>> + Send + Sync;
#[cfg(target_arch = "wasm32")]
type ProviderFn = dyn Fn() -> transport::BoxFuture<'static, Option<String>>;

impl TokenProvider {
    /// A provider from an async function.
    pub fn new(
        f: impl Fn() -> transport::BoxFuture<'static, Option<String>>
        + transport::MaybeSend
        + transport::MaybeSync
        + 'static,
    ) -> Self {
        Self(std::sync::Arc::new(f))
    }

    pub(crate) async fn get(&self) -> Option<String> {
        (self.0)().await
    }
}

impl fmt::Debug for TokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenProvider(..)")
    }
}

/// Settings of a [`GatewayClient`].
#[derive(Debug, Clone)]
pub struct GatewayClientConfig {
    /// The `ws://` or `wss://` URL of the gateway.
    pub url: String,
    /// The session token (core §6.4).
    pub token: String,
    /// Asked for the token before every connection attempt, if set; `token` is then only the
    /// first one and the fallback.
    pub token_provider: Option<TokenProvider>,
    /// Service channels to subscribe to after every fresh identification.
    pub services: Vec<String>,
    /// First reconnect delay; it doubles with every failed attempt.
    pub backoff_initial: Duration,
    /// Largest reconnect delay.
    pub backoff_max: Duration,
    /// How long to wait for the server's Hello.
    pub hello_timeout: Duration,
}

impl GatewayClientConfig {
    /// A configuration with default timings.
    #[must_use]
    pub fn new(url: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            token: token.into(),
            token_provider: None,
            services: Vec::new(),
            backoff_initial: Duration::from_millis(500),
            backoff_max: Duration::from_secs(30),
            hello_timeout: Duration::from_secs(10),
        }
    }
}

/// What a [`GatewayClient`] reports.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum GatewayEvent {
    /// The session is established. With `resumed` false this is a fresh
    /// session: any state built from earlier events may be stale and should be
    /// loaded again. With `resumed` true, the missed events follow.
    Connected {
        /// Whether an earlier session was resumed.
        resumed: bool,
    },
    /// A sequenced event of the server, in order and without duplicates.
    Event(ServerPayload),
    /// The connection was lost. The client reconnects on its own.
    Disconnected {
        /// The WebSocket close code, if the server sent one.
        code: Option<u16>,
        /// The close reason or error description.
        reason: String,
    },
    /// The client gave up: the server refused the token, or the client was
    /// closed. No further events follow.
    Closed {
        /// The WebSocket close code, if there was one.
        code: Option<u16>,
        /// The close reason.
        reason: String,
    },
}

/// Receives the events of a [`GatewayClient`].
#[derive(Debug)]
pub struct GatewayEvents {
    rx: mpsc::Receiver<GatewayEvent>,
}

impl GatewayEvents {
    /// The next event, or `None` after the client ended.
    pub async fn next_event(&mut self) -> Option<GatewayEvent> {
        self.rx.recv().await
    }
}

impl Stream for GatewayEvents {
    type Item = GatewayEvent;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<GatewayEvent>> {
        self.rx.poll_recv(cx)
    }
}

pub(crate) enum Command {
    Subscribe(String),
    Unsubscribe(String),
    Send(harmony_core::gateway::Envelope),
    Close,
}

/// A handle to a running gateway connection. Dropping it closes the connection.
#[derive(Debug, Clone)]
pub struct GatewayClient {
    commands: mpsc::UnboundedSender<Command>,
}

impl GatewayClient {
    /// A client without a connection, for a reader that needs none: commands go nowhere.
    pub(crate) fn nowhere() -> Self {
        Self {
            commands: mpsc::unbounded_channel().0,
        }
    }

    /// Starts a client on `connector`. Natively it must run inside a Tokio runtime; on wasm32
    /// it runs on the browser's event loop.
    pub fn connect<C: Connector>(
        connector: C,
        config: GatewayClientConfig,
    ) -> (Self, GatewayEvents) {
        let (commands, command_rx) = mpsc::unbounded_channel();
        let (event_tx, rx) = mpsc::channel(256);
        crate::rt::spawn(driver::run(connector, config, command_rx, event_tx));
        (Self { commands }, GatewayEvents { rx })
    }

    /// Starts a client on the native WebSocket transport.
    #[cfg(not(target_arch = "wasm32"))]
    #[must_use]
    pub fn connect_native(config: GatewayClientConfig) -> (Self, GatewayEvents) {
        // `wss://` trusts the roots of `HARMONY_EXTRA_CA_FILE` as the HTTP client does; an
        // unusable file is reported by the HTTP client first, so fall back to the defaults.
        match RootedConnector::from_env() {
            Ok(connector) => Self::connect(connector, config),
            Err(_) => Self::connect(TungsteniteConnector, config),
        }
    }

    /// Subscribes to a service channel (core §10.3). The server's answer
    /// arrives as a `ServiceChannelAck` event. The subscription is renewed
    /// after a fresh identification.
    pub fn subscribe(&self, service: impl Into<String>) {
        let _ = self.commands.send(Command::Subscribe(service.into()));
    }

    /// Unsubscribes from a service channel.
    pub fn unsubscribe(&self, service: impl Into<String>) {
        let _ = self.commands.send(Command::Unsubscribe(service.into()));
    }

    /// Sends a message of an extension namespace (for example a command of a service) on the
    /// established session. Dropped silently while the client is not connected: send state such
    /// as presence again after [`GatewayEvent::Connected`].
    pub fn send(&self, envelope: harmony_core::gateway::Envelope) {
        let _ = self.commands.send(Command::Send(envelope));
    }

    /// Closes the connection and stops the client.
    pub fn close(&self) {
        let _ = self.commands.send(Command::Close);
    }
}
