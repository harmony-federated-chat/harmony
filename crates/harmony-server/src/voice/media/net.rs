// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The SFU's sockets (§5.1): one UDP socket and one TCP listener for every room, or, with
//! several public addresses that are all local to the machine, one pair per address (the
//! engine then knows which address a packet came to). TCP carries
//! ICE-TCP with RFC 4571 framing (a 16-bit length before each packet). The tasks here only move
//! bytes; the engine decides which participant a packet belongs to.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use str0m::net::Protocol;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
};

use super::{MediaConfig, PublicAddress};

/// At most this many ICE-TCP connections at once.
const MAX_TCP: usize = 1024;
/// At most this many from one source address, so one host cannot fill every slot.
const MAX_TCP_PER_IP: usize = 16;
/// A TCP connection that sends nothing for this long is closed. Media and ICE consent checks
/// (every few seconds) keep live ones busy.
const TCP_IDLE: Duration = Duration::from_secs(30);
/// A TCP connection the engine has not answered by now (no valid STUN for a known ufrag) is
/// closed, whatever it sends.
const TCP_HANDSHAKE: Duration = Duration::from_secs(5);

/// The open ICE-TCP connections: in total and per source address.
#[derive(Clone, Default)]
struct TcpSlots(Arc<std::sync::Mutex<std::collections::HashMap<IpAddr, usize>>>);

/// A held slot; dropping it frees it.
struct TcpSlot {
    slots: TcpSlots,
    ip: IpAddr,
}

impl TcpSlots {
    fn map(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<IpAddr, usize>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A slot for `ip`, unless its share or the total is used up. IPv6 sources share by /64
    /// (one subscriber holds a whole /64), IPv4 by address.
    fn acquire(&self, ip: IpAddr) -> Option<TcpSlot> {
        let ip = match ip {
            IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64))),
            v4 @ IpAddr::V4(_) => v4,
        };
        let mut map = self.map();
        if map.values().sum::<usize>() >= MAX_TCP
            || map.get(&ip).copied().unwrap_or(0) >= MAX_TCP_PER_IP
        {
            return None;
        }
        *map.entry(ip).or_default() += 1;
        Some(TcpSlot {
            slots: self.clone(),
            ip,
        })
    }
}

impl Drop for TcpSlot {
    fn drop(&mut self) {
        let mut map = self.slots.map();
        if let Some(n) = map.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                map.remove(&self.ip);
            }
        }
    }
}

/// One UDP socket and TCP listener, with the public addresses advertised for them.
pub(super) struct Listener {
    pub udp: Arc<UdpSocket>,
    pub tcp: TcpListener,
    pub udp_addr: SocketAddr,
    pub tcp_addr: SocketAddr,
    /// The candidate addresses served: each IP with the UDP resp. TCP port.
    pub ips: Vec<IpAddr>,
}

/// The bound sockets and the addresses to advertise.
pub(super) struct Sockets {
    /// One, unless the public addresses are all local and one family has several: then one
    /// per address.
    pub listeners: Vec<Listener>,
    /// Every advertised address.
    pub public: Vec<IpAddr>,
}

/// What the network tasks tell the engine.
pub(super) enum NetIn {
    /// A packet (for TCP: one de-framed packet).
    Packet {
        proto: Protocol,
        source: SocketAddr,
        /// The local address it came to: the socket's, or the accepted connection's.
        local: SocketAddr,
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

/// Binds the UDP socket and the TCP listener, on the same port when possible: one pair, or
/// one per public address (see [`Sockets::listeners`]).
///
/// `named` is the list found when the setting holds names: it is taken as it is, even empty,
/// and served by one socket pair, since it may change.
pub(super) async fn bind(config: &MediaConfig, named: Option<Vec<IpAddr>>) -> io::Result<Sockets> {
    if let Some(public) = named {
        let (udp, tcp) = bind_pair(config.bind, config.port).await?;
        let listeners = vec![listener(udp, tcp, public.clone())?];
        return Ok(Sockets { listeners, public });
    }
    let literal: Vec<IpAddr> = config
        .public
        .iter()
        .filter_map(|a| match a {
            PublicAddress::Ip(ip) => Some(*ip),
            PublicAddress::Name(_) => None,
        })
        .collect();
    let mut public = if !literal.is_empty() {
        let mut ips = literal;
        let mut seen = std::collections::HashSet::new();
        ips.retain(|ip| seen.insert(*ip));
        ips
    } else if !config.bind.is_unspecified() {
        vec![config.bind]
    } else {
        vec![default_route_ip(config.bind)?]
    };
    // An address of a family the bind cannot serve would be a candidate nobody can reach.
    let before = public.len();
    public.retain(|ip| serves(config.bind, *ip));
    if public.len() != before {
        tracing::warn!(
            bind = %config.bind,
            "voice media public IPs of a family the bind address cannot serve are not advertised"
        );
    }
    if public.is_empty() {
        public = vec![if config.bind.is_unspecified() {
            default_route_ip(config.bind)?
        } else {
            config.bind
        }];
    }
    let several = |v4: bool| public.iter().filter(|ip| ip.is_ipv4() == v4).count() > 1;
    let per_address = config.bind.is_unspecified()
        && (several(true) || several(false))
        && public.iter().all(|ip| is_local(*ip));
    let mut listeners = Vec::new();
    if per_address {
        for ip in &public {
            let (udp, tcp) = bind_pair(*ip, config.port).await?;
            listeners.push(listener(udp, tcp, vec![*ip])?);
        }
    } else {
        let (udp, tcp) = bind_pair(config.bind, config.port).await?;
        listeners.push(listener(udp, tcp, public.clone())?);
    }
    Ok(Sockets { listeners, public })
}

/// Whether a socket bound to `bind` can be reached at an address of `ip`'s family. An IPv4
/// address needs an IPv4 bind or the dual-stack `[::]`, not a specific IPv6 address.
pub(super) fn serves(bind: IpAddr, ip: IpAddr) -> bool {
    ip.is_ipv6() == bind.is_ipv6() || (ip.is_ipv4() && bind.is_unspecified())
}

fn listener(udp: UdpSocket, tcp: TcpListener, ips: Vec<IpAddr>) -> io::Result<Listener> {
    Ok(Listener {
        udp_addr: udp.local_addr()?,
        tcp_addr: tcp.local_addr()?,
        udp: Arc::new(udp),
        tcp,
        ips,
    })
}

async fn bind_pair(ip: IpAddr, port: u16) -> io::Result<(UdpSocket, TcpListener)> {
    let udp = UdpSocket::bind(SocketAddr::new(ip, port)).await?;
    let udp_port = udp.local_addr()?.port();
    let tcp = match TcpListener::bind(SocketAddr::new(ip, udp_port)).await {
        Ok(tcp) => tcp,
        Err(e) if port != 0 => return Err(e),
        Err(_) => TcpListener::bind(SocketAddr::new(ip, 0)).await?,
    };
    Ok((udp, tcp))
}

/// Whether `ip` is an address of this machine (a socket can be bound to it).
fn is_local(ip: IpAddr) -> bool {
    StdUdpSocket::bind(SocketAddr::new(ip, 0)).is_ok()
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

/// Starts the UDP readers and the TCP acceptors; they stop when the engine is gone.
pub(super) fn spawn(sockets: Vec<(Arc<UdpSocket>, TcpListener)>, to_engine: &mpsc::Sender<NetIn>) {
    let slots = TcpSlots::default();
    for (udp, tcp) in sockets {
        spawn_pair(udp, tcp, to_engine.clone(), slots.clone());
    }
}

fn spawn_pair(
    udp: Arc<UdpSocket>,
    tcp: TcpListener,
    to_engine: mpsc::Sender<NetIn>,
    slots: TcpSlots,
) {
    let tx = to_engine.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        // For a wildcard-bound socket this is unspecified: it names no candidate, and the
        // engine picks one by the packet's family.
        let Ok(local) = udp.local_addr() else {
            return;
        };
        loop {
            // Errors are ICMP reports of earlier sends (Windows, Linux with IP_RECVERR).
            let Ok((n, source)) = udp.recv_from(&mut buf).await else {
                continue;
            };
            let packet = NetIn::Packet {
                proto: Protocol::Udp,
                source,
                local,
                data: buf[..n].to_vec(),
            };
            if tx.send(packet).await.is_err() {
                return;
            }
        }
    });
    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = tcp.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            if to_engine.is_closed() {
                return;
            }
            let Some(slot) = slots.acquire(peer.ip()) else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            let tx = to_engine.clone();
            tokio::spawn(async move {
                serve_tcp(stream, peer, tx, TCP_IDLE, TCP_HANDSHAKE).await;
                drop(slot);
            });
        }
    });
}

/// One ICE-TCP connection: RFC 4571 frames in both directions.
///
/// The idle timer restarts only on a frame with content, so empty frames cannot hold a slot.
async fn serve_tcp(
    stream: TcpStream,
    peer: SocketAddr,
    to_engine: mpsc::Sender<NetIn>,
    idle: Duration,
    handshake: Duration,
) {
    // The address the connection came to: of the candidates, or the wildcard's own.
    let local = stream.local_addr().unwrap_or(peer);
    let (mut read, mut write) = stream.into_split();
    let (writer, mut frames) = mpsc::channel::<Vec<u8>>(256);
    if to_engine
        .send(NetIn::TcpOpen { peer, writer })
        .await
        .is_err()
    {
        return;
    }
    // Set when the engine first writes to the connection: it matched the peer.
    let routed = Arc::new(AtomicBool::new(false));
    let marked = routed.clone();
    let sender = tokio::spawn(async move {
        while let Some(frame) = frames.recv().await {
            marked.store(true, Ordering::Relaxed);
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
    let mut deadline = tokio::time::Instant::now() + idle;
    let unrouted = async {
        tokio::time::sleep(handshake).await;
        if routed.load(Ordering::Relaxed) {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(unrouted);
    loop {
        let frame = tokio::select! {
            frame = tokio::time::timeout_at(deadline, async {
                let len = read.read_u16().await?;
                let mut data = vec![0u8; usize::from(len)];
                read.read_exact(&mut data).await?;
                Ok::<_, io::Error>(data)
            }) => frame,
            () = &mut unrouted => break,
        };
        let Ok(Ok(data)) = frame else { break };
        if data.is_empty() {
            continue;
        }
        deadline = tokio::time::Instant::now() + idle;
        let packet = NetIn::Packet {
            proto: Protocol::Tcp,
            source: peer,
            local,
            data,
        };
        if to_engine.send(packet).await.is_err() {
            break;
        }
    }
    sender.abort();
    let _ = to_engine.send(NetIn::TcpClosed { peer }).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_ip_holds_at_most_its_share_of_the_slots() {
        let slots = TcpSlots::default();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let held: Vec<_> = (0..MAX_TCP_PER_IP)
            .map(|_| slots.acquire(ip).expect("within the cap"))
            .collect();
        assert!(slots.acquire(ip).is_none());
        // Another address is unaffected, and a released slot is free again.
        assert!(slots.acquire("192.0.2.2".parse().unwrap()).is_some());
        drop(held);
        assert!(slots.acquire(ip).is_some());
    }

    #[tokio::test]
    async fn empty_frames_do_not_keep_a_connection_alive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, mut rx) = mpsc::channel(16);
        tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            serve_tcp(
                stream,
                peer,
                tx,
                Duration::from_millis(150),
                Duration::from_secs(5),
            )
            .await;
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        let ping = tokio::spawn(async move {
            for _ in 0..50 {
                if client.write_all(&[0, 0]).await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        let closed = tokio::time::timeout(Duration::from_millis(800), async {
            while let Some(m) = rx.recv().await {
                if matches!(m, NetIn::TcpClosed { .. }) {
                    return true;
                }
            }
            false
        })
        .await;
        ping.abort();
        assert_eq!(closed, Ok(true), "the connection must idle out");
    }

    #[test]
    fn an_ipv6_slot_is_shared_by_the_whole_64() {
        let slots = TcpSlots::default();
        let held: Vec<_> = (0..MAX_TCP_PER_IP)
            .map(|i| slots.acquire(format!("2001:db8:1:2::{i:x}").parse().unwrap()))
            .collect();
        assert!(held.iter().all(Option::is_some));
        assert!(
            slots
                .acquire("2001:db8:1:2:ffff::1".parse().unwrap())
                .is_none()
        );
        assert!(slots.acquire("2001:db8:1:3::1".parse().unwrap()).is_some());
    }

    async fn serve_pair(idle: Duration, handshake: Duration) -> (TcpStream, mpsc::Receiver<NetIn>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            serve_tcp(stream, peer, tx, idle, handshake).await;
        });
        (TcpStream::connect(addr).await.unwrap(), rx)
    }

    /// Frames with content every 20 ms; true when the server closed within `within`.
    async fn closes_despite_frames(
        mut client: TcpStream,
        mut rx: mpsc::Receiver<NetIn>,
        answer: bool,
        within: Duration,
    ) -> bool {
        let ping = tokio::spawn(async move {
            for _ in 0..100 {
                if client.write_all(&[0, 1, 7]).await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        let closed = tokio::time::timeout(within, async {
            while let Some(m) = rx.recv().await {
                match m {
                    NetIn::TcpClosed { .. } => return true,
                    NetIn::TcpOpen { writer, .. } if answer => {
                        writer.send(vec![1]).await.unwrap();
                        std::mem::forget(writer);
                    }
                    _ => {}
                }
            }
            false
        })
        .await;
        ping.abort();
        closed == Ok(true)
    }

    #[tokio::test]
    async fn a_connection_the_engine_never_answers_is_closed_despite_frames() {
        let (client, rx) = serve_pair(Duration::from_secs(5), Duration::from_millis(150)).await;
        assert!(closes_despite_frames(client, rx, false, Duration::from_millis(800)).await);
    }

    #[tokio::test]
    async fn a_connection_the_engine_answered_stays_open() {
        let (client, rx) = serve_pair(Duration::from_secs(5), Duration::from_millis(150)).await;
        assert!(!closes_despite_frames(client, rx, true, Duration::from_millis(500)).await);
    }
}
