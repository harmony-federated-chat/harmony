// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The SFU's sockets (§5.1): one UDP socket and one TCP listener for every room. TCP carries
//! ICE-TCP with RFC 4571 framing (a 16-bit length before each packet). The tasks here only move
//! bytes; the engine decides which participant a packet belongs to.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use str0m::net::Protocol;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
};

use super::MediaConfig;

/// At most this many ICE-TCP connections at once.
const MAX_TCP: usize = 1024;
/// A TCP connection that sends nothing for this long is closed. Media and ICE consent checks
/// (every few seconds) keep live ones busy.
const TCP_IDLE: Duration = Duration::from_secs(30);

/// The bound sockets and the addresses to advertise.
pub(super) struct Sockets {
    pub udp: Arc<UdpSocket>,
    pub tcp: TcpListener,
    pub udp_addr: SocketAddr,
    pub tcp_addr: SocketAddr,
    /// The candidate addresses: each public IP with the UDP resp. TCP port.
    pub public: Vec<IpAddr>,
}

/// What the network tasks tell the engine.
pub(super) enum NetIn {
    /// A packet (for TCP: one de-framed packet).
    Packet {
        proto: Protocol,
        source: SocketAddr,
        data: Vec<u8>,
    },
    /// A new ICE-TCP connection: frames for `peer` go to `writer`.
    TcpOpen {
        peer: SocketAddr,
        writer: mpsc::Sender<Vec<u8>>,
    },
    /// The ICE-TCP connection from `peer` closed.
    TcpClosed { peer: SocketAddr },
}

/// Binds the UDP socket and the TCP listener, on the same port when possible.
pub(super) async fn bind(config: &MediaConfig) -> io::Result<Sockets> {
    let udp = UdpSocket::bind(SocketAddr::new(config.bind, config.port)).await?;
    let udp_addr = udp.local_addr()?;
    let tcp = match TcpListener::bind(SocketAddr::new(config.bind, udp_addr.port())).await {
        Ok(tcp) => tcp,
        Err(e) if config.port != 0 => return Err(e),
        Err(_) => TcpListener::bind(SocketAddr::new(config.bind, 0)).await?,
    };
    let tcp_addr = tcp.local_addr()?;
    let public = if !config.public_ips.is_empty() {
        config.public_ips.clone()
    } else if !config.bind.is_unspecified() {
        vec![config.bind]
    } else {
        vec![default_route_ip(config.bind)?]
    };
    Ok(Sockets {
        udp: Arc::new(udp),
        tcp,
        udp_addr,
        tcp_addr,
        public,
    })
}

/// The local address the system would use to reach the internet (no packet is sent).
fn default_route_ip(bind: IpAddr) -> io::Result<IpAddr> {
    let (local, probe): (IpAddr, SocketAddr) = match bind {
        IpAddr::V4(_) => (
            Ipv4Addr::UNSPECIFIED.into(),
            "192.0.2.1:9".parse().expect("an address"),
        ),
        IpAddr::V6(_) => (
            Ipv6Addr::UNSPECIFIED.into(),
            "[2001:db8::1]:9".parse().expect("an address"),
        ),
    };
    let socket = StdUdpSocket::bind(SocketAddr::new(local, 0))?;
    socket.connect(probe)?;
    let ip = socket.local_addr()?.ip();
    if ip.is_unspecified() {
        return Err(io::Error::other(
            "no address to advertise: set the voice media public IPs",
        ));
    }
    Ok(ip)
}

/// Starts the UDP reader and the TCP acceptor; they stop when the engine is gone.
pub(super) fn spawn(udp: Arc<UdpSocket>, tcp: TcpListener, to_engine: mpsc::Sender<NetIn>) {
    let tx = to_engine.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            let (n, source) = match udp.recv_from(&mut buf).await {
                Ok(r) => r,
                // ICMP errors of earlier sends (Windows, Linux with IP_RECVERR) end up here.
                Err(_) => continue,
            };
            let packet = NetIn::Packet {
                proto: Protocol::Udp,
                source,
                data: buf[..n].to_vec(),
            };
            if tx.send(packet).await.is_err() {
                return;
            }
        }
    });
    let open = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = tcp.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            if to_engine.is_closed() {
                return;
            }
            if open.load(Ordering::Relaxed) >= MAX_TCP {
                continue;
            }
            let _ = stream.set_nodelay(true);
            open.fetch_add(1, Ordering::Relaxed);
            let (tx, open) = (to_engine.clone(), open.clone());
            tokio::spawn(async move {
                serve_tcp(stream, peer, tx).await;
                open.fetch_sub(1, Ordering::Relaxed);
            });
        }
    });
}

/// One ICE-TCP connection: RFC 4571 frames in both directions.
async fn serve_tcp(stream: TcpStream, peer: SocketAddr, to_engine: mpsc::Sender<NetIn>) {
    let (mut read, mut write) = stream.into_split();
    let (writer, mut frames) = mpsc::channel::<Vec<u8>>(256);
    if to_engine
        .send(NetIn::TcpOpen { peer, writer })
        .await
        .is_err()
    {
        return;
    }
    let sender = tokio::spawn(async move {
        while let Some(frame) = frames.recv().await {
            let Ok(len) = u16::try_from(frame.len()) else {
                continue;
            };
            let mut out = Vec::with_capacity(frame.len() + 2);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&frame);
            if write.write_all(&out).await.is_err() {
                return;
            }
        }
    });
    loop {
        let frame = tokio::time::timeout(TCP_IDLE, async {
            let len = read.read_u16().await?;
            let mut data = vec![0u8; usize::from(len)];
            read.read_exact(&mut data).await?;
            Ok::<_, io::Error>(data)
        })
        .await;
        let Ok(Ok(data)) = frame else { break };
        let packet = NetIn::Packet {
            proto: Protocol::Tcp,
            source: peer,
            data,
        };
        if to_engine.send(packet).await.is_err() {
            break;
        }
    }
    sender.abort();
    let _ = to_engine.send(NetIn::TcpClosed { peer }).await;
}
