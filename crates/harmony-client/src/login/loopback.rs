// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC 8252 §7.3 loopback redirect for native apps: a one-shot HTTP listener
//! on `127.0.0.1` with a random port. No client secret is involved.

use std::time::Duration;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{Instant, timeout_at},
};

use super::{LoginError, LoginOutcome, PendingLogin};

/// The path the server accepts for loopback redirects.
pub(super) const CALLBACK_PATH: &str = "/callback";
const MAX_REQUEST: usize = 16 * 1024;
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// A native login: listener plus [`PendingLogin`].
#[derive(Debug)]
pub struct LoopbackLogin {
    listener: TcpListener,
    pending: PendingLogin,
}

impl LoopbackLogin {
    /// Binds `127.0.0.1:<random port>` and prepares the login.
    ///
    /// # Errors
    ///
    /// Fails if the listener cannot be bound or a URL is unusable.
    pub async fn start(server_url: &str, client_hint: Option<&str>) -> Result<Self, LoginError> {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| LoginError::Listener(e.to_string()))?;
        let port = listener
            .local_addr()
            .map_err(|e| LoginError::Listener(e.to_string()))?
            .port();
        let pending = PendingLogin::new(
            server_url,
            &format!("http://127.0.0.1:{port}{CALLBACK_PATH}"),
            client_hint,
        )?;
        Ok(Self { listener, pending })
    }

    /// The URL to show to the user: open it in the system browser.
    #[must_use]
    pub fn authorize_url(&self) -> &str {
        self.pending.authorize_url()
    }

    /// Waits for the browser to come back, then redeems the code. Requests
    /// that do not carry this login's `state` are answered and ignored, so a
    /// stray local request cannot abort the login.
    ///
    /// # Errors
    ///
    /// [`LoginError::Timeout`] if nobody completes the login within `wait`,
    /// [`LoginError::Denied`] if the server reports a refusal, or the error of
    /// the token exchange.
    pub async fn complete(
        self,
        http: &reqwest::Client,
        wait: Duration,
    ) -> Result<LoginOutcome, LoginError> {
        let deadline = Instant::now() + wait;
        let code = loop {
            let (mut stream, _) = timeout_at(deadline, self.listener.accept())
                .await
                .map_err(|_| LoginError::Timeout)?
                .map_err(|e| LoginError::Listener(e.to_string()))?;
            let Some(target) = read_target(&mut stream).await else {
                respond(&mut stream, "400 Bad Request", "Bad request.").await;
                continue;
            };
            let Some(query) = target
                .strip_prefix(CALLBACK_PATH)
                .and_then(|rest| rest.strip_prefix('?'))
            else {
                respond(&mut stream, "404 Not Found", "Not found.").await;
                continue;
            };
            if !self.pending.matches_state(query) {
                respond(
                    &mut stream,
                    "400 Bad Request",
                    "This request does not belong to the login.",
                )
                .await;
                continue;
            }
            match self.pending.parse_callback(query) {
                Ok(code) => {
                    respond(
                        &mut stream,
                        "200 OK",
                        "Login complete. You can close this window and return to the app.",
                    )
                    .await;
                    break code;
                }
                Err(err) => {
                    respond(
                        &mut stream,
                        "200 OK",
                        "Login was not completed. You can close this window.",
                    )
                    .await;
                    return Err(err);
                }
            }
        };
        self.pending.exchange(http, &code).await
    }
}

/// Reads the request line of a `GET` and returns its target.
pub(super) async fn read_target(stream: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let read = async {
        while buf.len() < MAX_REQUEST && !buf.windows(2).any(|w| w == b"\r\n") {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        Some(())
    };
    tokio::time::timeout(REQUEST_READ_TIMEOUT, read)
        .await
        .ok()??;
    let line = std::str::from_utf8(&buf).ok()?.lines().next()?;
    let mut parts = line.split(' ');
    (parts.next()? == "GET").then(|| parts.next().map(str::to_owned))?
}

pub(super) async fn respond(stream: &mut TcpStream, status: &str, text: &str) {
    let body = format!("<!doctype html><meta charset=utf-8><title>Harmony</title><p>{text}</p>");
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

#[cfg(test)]
mod tests {
    use url::Url;

    use super::*;

    /// Sends a raw request to the login's listener and returns the status line.
    async fn hit(login_url: &str, target: &str, port: u16) -> String {
        let _ = login_url;
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(format!("GET {target} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out.lines().next().unwrap().to_owned()
    }

    fn port_of(login: &LoopbackLogin) -> u16 {
        login.listener.local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn redirect_uri_is_a_loopback_address_with_a_random_port() {
        let a = LoopbackLogin::start("https://x.test", None).await.unwrap();
        let b = LoopbackLogin::start("https://x.test", None).await.unwrap();
        let url = Url::parse(a.authorize_url()).unwrap();
        let redirect = url
            .query_pairs()
            .find(|(k, _)| k == "redirect_uri")
            .unwrap()
            .1;
        assert_eq!(
            redirect,
            format!("http://127.0.0.1:{}/callback", port_of(&a))
        );
        assert_ne!(port_of(&a), port_of(&b));
    }

    #[tokio::test]
    async fn strays_are_ignored_and_the_right_callback_ends_the_wait() {
        let login = LoopbackLogin::start("http://127.0.0.1:1", None)
            .await
            .unwrap();
        let port = port_of(&login);
        let state = login.pending.state.clone();
        let task = tokio::spawn(async move {
            login
                .complete(&crate::tls::http_client().unwrap(), Duration::from_secs(10))
                .await
        });
        assert!(hit("", "/other", port).await.contains("404"));
        assert!(
            hit("", "/callback?code=x&state=wrong", port)
                .await
                .contains("400")
        );
        assert!(
            hit(
                "",
                &format!("/callback?error=access_denied&state={state}"),
                port
            )
            .await
            .contains("200")
        );
        let result = task.await.unwrap();
        assert!(matches!(result, Err(LoginError::Denied(e)) if e == "access_denied"));
    }

    #[tokio::test]
    async fn times_out_without_a_callback() {
        let login = LoopbackLogin::start("https://x.test", None).await.unwrap();
        let err = login
            .complete(
                &crate::tls::http_client().unwrap(),
                Duration::from_millis(100),
            )
            .await;
        assert!(matches!(err, Err(LoginError::Timeout)));
    }
}
