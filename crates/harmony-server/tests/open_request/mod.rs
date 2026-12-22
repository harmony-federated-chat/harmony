// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A request over a real connection whose chunked body is sent piece by piece and never has to
//! end, to see what the server answers before (or without) reading all of it.

use std::{fmt::Write as _, time::Duration};

use axum::Router;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

pub struct OpenRequest(TcpStream);

/// Serves `router` on a free port and sends the head of a request with a chunked body.
pub async fn open(
    router: &Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> OpenRequest {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = router.clone();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let mut stream = TcpStream::connect(address).await.unwrap();
    let mut head =
        format!("{method} {path} HTTP/1.1\r\nhost: test\r\ntransfer-encoding: chunked\r\n");
    for (name, value) in headers {
        let _ = write!(head, "{name}: {value}\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await.unwrap();
    OpenRequest(stream)
}

impl OpenRequest {
    /// Sends one chunk. A server that already answered may have closed the connection.
    pub async fn chunk(&mut self, data: &[u8]) {
        let mut chunk = format!("{:x}\r\n", data.len()).into_bytes();
        chunk.extend_from_slice(data);
        chunk.extend_from_slice(b"\r\n");
        let _ = self.0.write_all(&chunk).await;
    }

    /// The status of the answer, which has to come while the body is still unfinished.
    pub async fn status(&mut self) -> u16 {
        let mut answer = Vec::new();
        let mut buffer = [0u8; 1024];
        while !answer.windows(2).any(|w| w == b"\r\n") {
            let read = tokio::time::timeout(Duration::from_secs(5), self.0.read(&mut buffer))
                .await
                .expect("the server waited for the body")
                .unwrap();
            assert!(read > 0, "closed without an answer");
            answer.extend_from_slice(&buffer[..read]);
        }
        String::from_utf8_lossy(&answer[9..12]).parse().unwrap()
    }
}
