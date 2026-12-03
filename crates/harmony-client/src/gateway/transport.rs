// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The transport the gateway client runs on. The client logic only knows
//! these traits, so a browser WebSocket can implement them for the WASM build.

use std::future::Future;
use std::pin::Pin;

/// A boxed future.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A transport failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("transport error: {0}")]
pub struct TransportError(pub String);

/// What a connection delivers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// A text message.
    Text(String),
    /// The connection ended. `code` is the WebSocket close code, if the peer
    /// sent one.
    Closed {
        /// The close code.
        code: Option<u16>,
        /// The close reason, or a description of the failure.
        reason: String,
    },
}

/// An open WebSocket connection.
pub trait Connection: Send + 'static {
    /// Sends a text message.
    fn send_text(&mut self, text: String) -> BoxFuture<'_, Result<(), TransportError>>;
    /// Waits for the next frame. Must be cancel-safe. After a
    /// [`Frame::Closed`] it keeps returning `Closed`.
    fn recv(&mut self) -> BoxFuture<'_, Frame>;
    /// Sends a close frame and shuts the connection down.
    fn close(&mut self, code: u16, reason: &str) -> BoxFuture<'_, ()>;
}

/// Opens connections.
pub trait Connector: Send + Sync + 'static {
    /// The connection type.
    type Conn: Connection;
    /// Opens a WebSocket connection to `url`.
    fn connect<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<Self::Conn, TransportError>>;
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::{TungsteniteConnection, TungsteniteConnector};

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use futures_util::{SinkExt, StreamExt};
    use tokio::net::TcpStream;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::protocol::CloseFrame;
    use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

    use super::{BoxFuture, Connection, Connector, Frame, TransportError};

    /// Connects with `tokio-tungstenite`; `wss://` URLs use rustls.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct TungsteniteConnector;

    /// A native WebSocket connection.
    pub struct TungsteniteConnection {
        socket: WebSocketStream<MaybeTlsStream<TcpStream>>,
        closed: Option<Frame>,
    }

    impl Connector for TungsteniteConnector {
        type Conn = TungsteniteConnection;

        fn connect<'a>(
            &'a self,
            url: &'a str,
        ) -> BoxFuture<'a, Result<Self::Conn, TransportError>> {
            Box::pin(async move {
                let (socket, _) = tokio_tungstenite::connect_async(url)
                    .await
                    .map_err(|e| TransportError(e.to_string()))?;
                Ok(TungsteniteConnection {
                    socket,
                    closed: None,
                })
            })
        }
    }

    impl Connection for TungsteniteConnection {
        fn send_text(&mut self, text: String) -> BoxFuture<'_, Result<(), TransportError>> {
            Box::pin(async move {
                self.socket
                    .send(Message::Text(text.into()))
                    .await
                    .map_err(|e| TransportError(e.to_string()))
            })
        }

        fn recv(&mut self) -> BoxFuture<'_, Frame> {
            Box::pin(async move {
                loop {
                    if let Some(closed) = &self.closed {
                        return closed.clone();
                    }
                    let closed = match self.socket.next().await {
                        Some(Ok(Message::Text(text))) => {
                            return Frame::Text(text.as_str().to_owned());
                        }
                        Some(Ok(Message::Close(frame))) => Frame::Closed {
                            code: frame.as_ref().map(|f| u16::from(f.code)),
                            reason: frame
                                .map_or_else(String::new, |f| f.reason.as_str().to_owned()),
                        },
                        Some(Ok(_)) => continue, // ping, pong and binary frames
                        Some(Err(e)) => Frame::Closed {
                            code: None,
                            reason: e.to_string(),
                        },
                        None => Frame::Closed {
                            code: None,
                            reason: "connection closed".into(),
                        },
                    };
                    self.closed = Some(closed);
                }
            })
        }

        fn close(&mut self, code: u16, reason: &str) -> BoxFuture<'_, ()> {
            let frame = CloseFrame {
                code: code.into(),
                reason: reason.to_owned().into(),
            };
            Box::pin(async move {
                let _ = self.socket.close(Some(frame)).await;
            })
        }
    }
}
