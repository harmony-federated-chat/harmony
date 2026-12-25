// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The transport the gateway client runs on. The client logic only knows
//! these traits, so a browser WebSocket can implement them for the WASM build.
//!
//! Native transports and futures are `Send`, because the client runs on a multi-threaded Tokio
//! runtime. In the browser everything runs on one thread and JavaScript values are not `Send`,
//! so on wasm32 the bounds are dropped: [`MaybeSend`], [`MaybeSync`] and [`BoxFuture`] mean
//! `Send`, `Sync` and a `Send` future natively and nothing on wasm32 (docs/architecture.md).

use std::future::Future;
use std::pin::Pin;

/// A boxed future. `Send` except on wasm32.
#[cfg(not(target_arch = "wasm32"))]
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
/// A boxed future. `Send` except on wasm32.
#[cfg(target_arch = "wasm32")]
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// `Send`, except on wasm32 where it holds for every type.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSend: Send {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + ?Sized> MaybeSend for T {}
/// `Send`, except on wasm32 where it holds for every type.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSend {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSend for T {}

/// `Sync`, except on wasm32 where it holds for every type.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSync: Sync {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Sync + ?Sized> MaybeSync for T {}
/// `Sync`, except on wasm32 where it holds for every type.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSync {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSync for T {}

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
pub trait Connection: MaybeSend + 'static {
    /// Sends a text message.
    fn send_text(&mut self, text: String) -> BoxFuture<'_, Result<(), TransportError>>;
    /// Waits for the next frame. Must be cancel-safe. After a
    /// [`Frame::Closed`] it keeps returning `Closed`.
    fn recv(&mut self) -> BoxFuture<'_, Frame>;
    /// Sends a close frame and shuts the connection down.
    fn close(&mut self, code: u16, reason: &str) -> BoxFuture<'_, ()>;
}

/// Opens connections.
pub trait Connector: MaybeSend + MaybeSync + 'static {
    /// The connection type.
    type Conn: Connection;
    /// Opens a WebSocket connection to `url`.
    fn connect<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<Self::Conn, TransportError>>;
}

/// The frame for a browser `CloseEvent`. Browsers report 1005 when the peer sent no code and
/// 1006 when the connection dropped without a close frame; neither is a code the peer sent.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) fn close_event_frame(code: u16, reason: &str) -> Frame {
    match code {
        1005 => Frame::Closed {
            code: None,
            reason: if reason.is_empty() {
                "connection closed".into()
            } else {
                reason.into()
            },
        },
        1006 => Frame::Closed {
            code: None,
            reason: if reason.is_empty() {
                "connection lost".into()
            } else {
                reason.into()
            },
        },
        _ => Frame::Closed {
            code: Some(code),
            reason: reason.into(),
        },
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::{RootedConnector, TungsteniteConnection, TungsteniteConnector};

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use crate::address::check_gateway_url;
    use futures_util::{SinkExt, StreamExt};
    use tokio::net::TcpStream;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::protocol::CloseFrame;
    use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

    use super::{BoxFuture, Connection, Connector, Frame, TransportError};

    /// Connects with `tokio-tungstenite`; `wss://` URLs use rustls.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct TungsteniteConnector;

    /// The DER bytes of every `CERTIFICATE` block of a PEM bundle.
    fn pem_certificates(pem: &str) -> Vec<Vec<u8>> {
        use base64::Engine as _;
        let mut out = Vec::new();
        let mut rest = pem;
        while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
            let body = &rest[start + "-----BEGIN CERTIFICATE-----".len()..];
            let Some(end) = body.find("-----END CERTIFICATE-----") else {
                break;
            };
            let b64: String = body[..end].split_whitespace().collect();
            if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(b64) {
                out.push(der);
            }
            rest = &body[end..];
        }
        out
    }

    /// Connects like [`TungsteniteConnector`] and also trusts the root certificates of the PEM
    /// file named by `HARMONY_EXTRA_CA_FILE` (see [`crate::tls`]), for `wss://` servers behind
    /// a private certificate authority.
    #[derive(Clone)]
    pub struct RootedConnector {
        config: std::sync::Arc<rustls::ClientConfig>,
    }

    impl std::fmt::Debug for RootedConnector {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("RootedConnector")
                .field("kx_groups", &"X25519MLKEM768 first")
                .finish()
        }
    }

    impl RootedConnector {
        /// Trusts the built-in roots and the certificates in `ca_file`, if given.
        ///
        /// # Errors
        ///
        /// A description of the problem if the file cannot be read or holds no certificate.
        pub fn new(ca_file: Option<&std::path::Path>) -> Result<Self, String> {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            if let Some(path) = ca_file {
                let pem = std::fs::read(path)
                    .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
                let certs = pem_certificates(&String::from_utf8_lossy(&pem));
                if certs.is_empty() {
                    return Err(format!("{} holds no certificate", path.display()));
                }
                for der in certs {
                    roots
                        .add(rustls::pki_types::CertificateDer::from(der))
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                }
            }
            // aws-lc-rs offers X25519MLKEM768 first (see `crate::tls`).
            let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())?
                .with_root_certificates(roots)
                .with_no_client_auth();
            Ok(Self {
                config: std::sync::Arc::new(config),
            })
        }

        /// The connector the process should use: the roots of `HARMONY_EXTRA_CA_FILE` if it
        /// is set.
        ///
        /// # Errors
        ///
        /// As [`RootedConnector::new`].
        pub fn from_env() -> Result<Self, String> {
            let file = std::env::var_os(crate::tls::EXTRA_CA_ENV).filter(|v| !v.is_empty());
            Self::new(file.as_deref().map(std::path::Path::new))
        }
    }

    impl Connector for RootedConnector {
        type Conn = TungsteniteConnection;

        fn connect<'a>(
            &'a self,
            url: &'a str,
        ) -> BoxFuture<'a, Result<Self::Conn, TransportError>> {
            Box::pin(async move {
                check_gateway_url(url).map_err(|e| TransportError(e.to_string()))?;
                let tls = Some(tokio_tungstenite::Connector::Rustls(self.config.clone()));
                let (socket, _) =
                    tokio_tungstenite::connect_async_tls_with_config(url, None, false, tls)
                        .await
                        .map_err(|e| TransportError(e.to_string()))?;
                Ok(TungsteniteConnection {
                    socket,
                    closed: None,
                })
            })
        }
    }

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
                check_gateway_url(url).map_err(|e| TransportError(e.to_string()))?;
                crate::tls::install_crypto_provider();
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

#[cfg(all(test, not(target_arch = "wasm32")))]
mod pem_tests {
    #[test]
    fn a_missing_or_empty_ca_file_is_reported() {
        let dir = std::env::temp_dir().join(format!("harmony-ws-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let err = super::RootedConnector::new(Some(&dir.join("nope.pem"))).unwrap_err();
        assert!(err.contains("cannot read"), "{err}");
        std::fs::write(dir.join("e.pem"), "nothing").unwrap();
        let err = super::RootedConnector::new(Some(&dir.join("e.pem"))).unwrap_err();
        assert!(err.contains("no certificate"), "{err}");
        assert!(super::RootedConnector::new(None).is_ok());
    }

    #[test]
    fn a_certificate_bundle_is_accepted() {
        let key = harmony_core::keys::SigningKey::from_test_seed([3; 32]);
        let csr = harmony_core::certs::IdCsr::home_server("example.org", &key).unwrap();
        let cert = harmony_core::certs::IdCert::self_sign(
            &csr,
            &key,
            harmony_core::certs::Serial::try_from(1).unwrap(),
            harmony_core::certs::ValidityPeriod {
                not_before: 0,
                not_after: 4_000_000_000,
            },
        )
        .unwrap();
        let dir = std::env::temp_dir().join(format!("harmony-ws-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ca.pem"), cert.to_pem()).unwrap();
        // An Ed25519 root may be unusable for TLS verification, but the bundle itself parses.
        let r = super::RootedConnector::new(Some(&dir.join("ca.pem")));
        assert!(r.is_ok(), "{r:?}");
    }
}

#[cfg(target_arch = "wasm32")]
pub use web::{WebSocketConnection, WebSocketConnector};

/// The browser's `WebSocket` (also Node's global one), through `web-sys`.
#[cfg(target_arch = "wasm32")]
mod web {
    use crate::address::check_gateway_url;
    use tokio::sync::{mpsc, oneshot};
    use wasm_bindgen::JsCast;
    use wasm_bindgen::closure::Closure;
    use web_sys::{CloseEvent, Event, MessageEvent, WebSocket};

    use super::{BoxFuture, Connection, Connector, Frame, TransportError, close_event_frame};

    /// Connects with the JavaScript `WebSocket`. The browser does TLS and picks the roots.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct WebSocketConnector;

    /// An open browser WebSocket. Dropping it closes the socket.
    pub struct WebSocketConnection {
        socket: WebSocket,
        frames: mpsc::UnboundedReceiver<Frame>,
        /// The `Closed` frame once it arrived, repeated by every later `recv`.
        closed: Option<Frame>,
        // The handlers stay alive as long as the socket may call them.
        _on_message: Closure<dyn FnMut(MessageEvent)>,
        _on_close: Closure<dyn FnMut(CloseEvent)>,
    }

    impl std::fmt::Debug for WebSocketConnection {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("WebSocketConnection")
                .field("url", &self.socket.url())
                .finish_non_exhaustive()
        }
    }

    fn js_error(value: &wasm_bindgen::JsValue) -> TransportError {
        TransportError(
            value
                .dyn_ref::<js_sys::Error>()
                .map_or_else(|| format!("{value:?}"), |e| String::from(e.message())),
        )
    }

    impl Connector for WebSocketConnector {
        type Conn = WebSocketConnection;

        fn connect<'a>(
            &'a self,
            url: &'a str,
        ) -> BoxFuture<'a, Result<WebSocketConnection, TransportError>> {
            Box::pin(async move {
                check_gateway_url(url).map_err(|e| TransportError(e.to_string()))?;
                let socket = WebSocket::new(url).map_err(|e| js_error(&e))?;
                let (tx, frames) = mpsc::unbounded_channel();
                let on_message = {
                    let tx = tx.clone();
                    Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
                        // Binary messages are not part of the gateway protocol.
                        if let Some(text) = event.data().as_string() {
                            let _ = tx.send(Frame::Text(text));
                        }
                    })
                };
                let (opened_tx, opened) = oneshot::channel::<bool>();
                let opened_tx = std::rc::Rc::new(std::cell::Cell::new(Some(opened_tx)));
                let on_close = {
                    let opened_tx = std::rc::Rc::clone(&opened_tx);
                    Closure::<dyn FnMut(CloseEvent)>::new(move |event: CloseEvent| {
                        if let Some(o) = opened_tx.take() {
                            let _ = o.send(false);
                        }
                        let _ = tx.send(close_event_frame(event.code(), &event.reason()));
                    })
                };
                let on_open = Closure::<dyn FnMut(Event)>::new(move |_: Event| {
                    if let Some(o) = opened_tx.take() {
                        let _ = o.send(true);
                    }
                });
                socket.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
                socket.set_onclose(Some(on_close.as_ref().unchecked_ref()));
                socket.set_onopen(Some(on_open.as_ref().unchecked_ref()));
                let mut conn = WebSocketConnection {
                    socket,
                    frames,
                    closed: None,
                    _on_message: on_message,
                    _on_close: on_close,
                };
                // An error event is always followed by a close event, which reports it.
                let open = opened.await.unwrap_or(false);
                conn.socket.set_onopen(None);
                drop(on_open);
                if open {
                    Ok(conn)
                } else {
                    let reason = match conn.recv().await {
                        Frame::Closed { reason, .. } => reason,
                        Frame::Text(_) => "closed before it opened".into(),
                    };
                    Err(TransportError(format!("cannot connect to {url}: {reason}")))
                }
            })
        }
    }

    impl Connection for WebSocketConnection {
        fn send_text(&mut self, text: String) -> BoxFuture<'_, Result<(), TransportError>> {
            Box::pin(async move { self.socket.send_with_str(&text).map_err(|e| js_error(&e)) })
        }

        fn recv(&mut self) -> BoxFuture<'_, Frame> {
            Box::pin(async move {
                if let Some(closed) = &self.closed {
                    return closed.clone();
                }
                let frame = self.frames.recv().await.unwrap_or(Frame::Closed {
                    code: None,
                    reason: "connection closed".into(),
                });
                if matches!(frame, Frame::Closed { .. }) {
                    self.closed = Some(frame.clone());
                }
                frame
            })
        }

        fn close(&mut self, code: u16, reason: &str) -> BoxFuture<'_, ()> {
            let reason = reason.to_owned();
            Box::pin(async move {
                let _ = self.socket.close_with_code_and_reason(code, &reason);
            })
        }
    }

    impl Drop for WebSocketConnection {
        fn drop(&mut self) {
            // The closures go away with the connection: the socket must not call them after.
            self.socket.set_onmessage(None);
            self.socket.set_onclose(None);
            let _ = self.socket.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Frame, close_event_frame};

    #[test]
    fn browser_close_events_become_frames() {
        assert_eq!(
            close_event_frame(4004, "authentication failed"),
            Frame::Closed {
                code: Some(4004),
                reason: "authentication failed".into()
            }
        );
        assert_eq!(
            close_event_frame(1000, ""),
            Frame::Closed {
                code: Some(1000),
                reason: String::new()
            }
        );
        // No status and abnormal closure are the browser's, not the peer's.
        assert_eq!(
            close_event_frame(1005, ""),
            Frame::Closed {
                code: None,
                reason: "connection closed".into()
            }
        );
        assert_eq!(
            close_event_frame(1006, ""),
            Frame::Closed {
                code: None,
                reason: "connection lost".into()
            }
        );
    }
}
