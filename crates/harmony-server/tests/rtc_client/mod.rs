// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A WebRTC client for the SFU tests, built on str0m like the SFU: a full ICE agent (the
//! controlling side), RTP mode, Opus and VP8 (or H.264 only, to be refused). It sends
//! synthetic packets whose payloads say what they are, and records what it receives.

#![allow(dead_code, clippy::missing_panics_doc)]

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use str0m::{
    Candidate, Event, IceConnectionState, Input, Output, Rtc,
    change::{SdpAnswer, SdpOffer, SdpPendingOffer},
    format::Codec,
    media::{Direction, MediaKind, Mid, Pt, Rid, Simulcast, SimulcastLayer},
    net::{Protocol, Receive, TcpType},
    rtp::{ExtensionValues, RtpWrite, SeqNo},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::mpsc,
};

/// Which network the client may use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Udp,
    /// ICE-TCP only, as if UDP were blocked.
    Tcp,
}

/// What the client knows of the host's candidate addresses (for deployments with several
/// public addresses, or addresses that are not the server's own).
#[derive(Clone, Copy, Debug)]
pub enum RemoteView {
    /// Only the candidates with this address.
    Only(std::net::IpAddr),
    /// Every candidate, reached at this address instead.
    Rewrite(std::net::IpAddr),
}

/// The first payload byte of the synthetic packets: what they carry.
pub const AUDIO: u8 = b'A';

/// One received RTP packet.
#[derive(Clone, Debug)]
pub struct Received {
    pub mid: Mid,
    pub seq: u64,
    pub payload: Arc<[u8]>,
    pub at: Instant,
}

impl Received {
    /// The layer of a synthetic video packet (`q`, `h` or `f`), if it is one.
    pub fn layer(&self) -> Option<char> {
        video_parts(&self.payload).map(|(layer, _)| layer)
    }

    /// Whether a synthetic video packet is a keyframe.
    pub fn keyframe(&self) -> bool {
        video_parts(&self.payload).is_some_and(|(_, key)| key)
    }

    pub fn is_audio(&self) -> bool {
        self.payload.get(1) == Some(&AUDIO)
    }
}

/// Synthetic VP8 payloads: descriptor `0x10` (S=1, PID 0), the frame tag byte (bit 0 clear on
/// keyframes), then `V`, the layer, and a counter.
fn video_parts(p: &[u8]) -> Option<(char, bool)> {
    (p.len() >= 4 && p[0] == 0x10 && p[2] == b'V').then(|| (char::from(p[3]), p[1] & 1 == 0))
}

pub struct RtcClient {
    rtc: Box<Rtc>,
    transport: Transport,
    view: Option<RemoteView>,
    udp: Option<Arc<UdpSocket>>,
    /// The local candidate address packets are reported to.
    local: SocketAddr,
    tcp: Option<mpsc::UnboundedSender<Vec<u8>>>,
    tcp_in: Option<mpsc::UnboundedReceiver<(SocketAddr, Vec<u8>)>>,
    pending: Option<SdpPendingOffer>,
    /// The client's own offer counter.
    pub seq: u64,
    pub connected: bool,
    /// The addresses UDP packets arrived from.
    pub heard_from: std::collections::BTreeSet<SocketAddr>,
    pub received: Vec<Received>,
    /// Keyframe requests for the client's own streams: the `rid`.
    pub keyframe_requests: Vec<Option<Rid>>,
    pub audio_mid: Option<Mid>,
    pub camera_mid: Option<Mid>,
    /// The `screen_audio` track (with its `screen`), once `offer_screen` added them.
    pub screen_audio_mid: Option<Mid>,
    camera_rids: Vec<Rid>,
    seqs: HashMap<(Mid, Option<Rid>), u64>,
    counter: u16,
    /// Every payload sent, to compare with what arrives.
    pub sent: Vec<Arc<[u8]>>,
    /// Layers whose next frame must be a keyframe (answering a keyframe request).
    want_key: Vec<Rid>,
}

impl RtcClient {
    /// A client offering Opus and VP8 (`h264`: H.264 instead of VP8).
    pub async fn new(transport: Transport, h264: bool) -> Self {
        let mut builder = Rtc::builder().set_rtp_mode(true).clear_codecs();
        builder = builder.enable_opus(true, false);
        builder = if h264 {
            builder.enable_h264(true)
        } else {
            builder.enable_vp8(true)
        };
        let mut rtc = Box::new(builder.build(Instant::now()));
        let (udp, local) = match transport {
            Transport::Udp => {
                let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let local = socket.local_addr().unwrap();
                rtc.add_local_candidate(Candidate::host(local, "udp").unwrap())
                    .unwrap();
                (Some(Arc::new(socket)), local)
            }
            Transport::Tcp => {
                let local: SocketAddr = "127.0.0.1:9".parse().unwrap();
                let candidate = Candidate::builder()
                    .tcp()
                    .host(local)
                    .tcptype(TcpType::Active)
                    .build()
                    .unwrap();
                rtc.add_local_candidate(candidate).unwrap();
                (None, local)
            }
        };
        Self {
            rtc,
            transport,
            view: None,
            udp,
            local,
            tcp: None,
            tcp_in: None,
            pending: None,
            seq: 0,
            connected: false,
            heard_from: std::collections::BTreeSet::new(),
            received: Vec::new(),
            keyframe_requests: Vec::new(),
            audio_mid: None,
            screen_audio_mid: None,
            camera_mid: None,
            camera_rids: Vec::new(),
            seqs: HashMap::new(),
            counter: 0,
            sent: Vec::new(),
            want_key: Vec::new(),
        }
    }

    /// The client sees the host's candidates through `view`.
    #[must_use]
    pub const fn with_view(mut self, view: RemoteView) -> Self {
        self.view = Some(view);
        self
    }

    fn seen(&self, sdp: &str) -> String {
        let Some(view) = self.view else {
            return sdp.to_owned();
        };
        let mut out = Vec::new();
        for line in sdp.lines() {
            if !line.starts_with("a=candidate:") {
                out.push(line.to_owned());
                continue;
            }
            let mut f: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
            match view {
                RemoteView::Only(ip) if f.get(4).map(String::as_str) != Some(&ip.to_string()) => {}
                RemoteView::Only(_) => out.push(line.to_owned()),
                RemoteView::Rewrite(ip) => {
                    f[4] = ip.to_string();
                    out.push(f.join(" "));
                }
            }
        }
        out.join("\r\n") + "\r\n"
    }

    /// An offer adding `audio` and a simulcast `camera` with `rids` (none: no camera), with
    /// `a=msid:<connection_id> <track>`. Returns the SDP and its `seq`.
    pub fn offer(&mut self, connection_id: &str, audio: bool, rids: &[&str]) -> (String, u64) {
        let mut api = self.rtc.sdp_api();
        if audio && self.audio_mid.is_none() {
            let mid = api.add_media(
                MediaKind::Audio,
                Direction::SendOnly,
                Some(connection_id.to_owned()),
                Some("audio".to_owned()),
                None,
            );
            self.audio_mid = Some(mid);
        }
        if !rids.is_empty() && self.camera_mid.is_none() {
            let mut simulcast = Simulcast::new();
            for rid in rids {
                simulcast.add_send_layer(SimulcastLayer::new(rid));
            }
            let mid = api.add_media(
                MediaKind::Video,
                Direction::SendOnly,
                Some(connection_id.to_owned()),
                Some("camera".to_owned()),
                Some(simulcast),
            );
            self.camera_mid = Some(mid);
            self.camera_rids = rids.iter().map(|r| Rid::from(*r)).collect();
        }
        if !api.has_changes() {
            api.ice_restart(true);
        }
        let (offer, pending) = api.apply().expect("changes to offer");
        self.pending = Some(pending);
        self.seq += 1;
        (offer.to_sdp_string(), self.seq)
    }

    /// An offer adding a `screen` (one layer) and its `screen_audio`. Returns the SDP and its
    /// `seq`.
    pub fn offer_screen(&mut self, connection_id: &str) -> (String, u64) {
        let mut api = self.rtc.sdp_api();
        api.add_media(
            MediaKind::Video,
            Direction::SendOnly,
            Some(connection_id.to_owned()),
            Some("screen".to_owned()),
            None,
        );
        let mid = api.add_media(
            MediaKind::Audio,
            Direction::SendOnly,
            Some(connection_id.to_owned()),
            Some("screen_audio".to_owned()),
            None,
        );
        self.screen_audio_mid = Some(mid);
        let (offer, pending) = api.apply().expect("changes to offer");
        self.pending = Some(pending);
        self.seq += 1;
        (offer.to_sdp_string(), self.seq)
    }

    /// A new offer of the current state (e.g. an ICE restart or a re-offer after glare).
    pub fn renegotiate(&mut self) -> (String, u64) {
        let mut api = self.rtc.sdp_api();
        if !api.has_changes() {
            // Force an offer: an ICE restart keeps the candidates.
            api.ice_restart(true);
        }
        let (offer, pending) = api.apply().expect("changes to offer");
        self.pending = Some(pending);
        self.seq += 1;
        (offer.to_sdp_string(), self.seq)
    }

    /// Applies the host's answer to the outstanding offer.
    pub async fn accept_answer(&mut self, sdp: &str) {
        let sdp = &self.seen(sdp);
        let answer = SdpAnswer::from_sdp_string(sdp).expect("an SDP answer");
        let pending = self.pending.take().expect("an outstanding offer");
        self.rtc
            .sdp_api()
            .accept_answer(pending, answer)
            .expect("the answer applies");
        self.connect_tcp(sdp).await;
    }

    /// Answers a host offer (polite: an outstanding own offer is rolled back).
    pub async fn accept_offer(&mut self, sdp: &str) -> String {
        let sdp = &self.seen(sdp);
        self.pending = None;
        let offer = SdpOffer::from_sdp_string(sdp).expect("an SDP offer");
        let answer = self
            .rtc
            .sdp_api()
            .accept_offer(offer)
            .expect("the offer is accepted");
        // Tracks of a rolled-back own offer are gone.
        if self.audio_mid.is_some_and(|m| self.rtc.media(m).is_none()) {
            self.audio_mid = None;
        }
        if self.camera_mid.is_some_and(|m| self.rtc.media(m).is_none()) {
            self.camera_mid = None;
        }
        self.connect_tcp(sdp).await;
        answer.to_sdp_string()
    }

    /// For ICE-TCP: connects to the host's passive candidate once.
    async fn connect_tcp(&mut self, sdp: &str) {
        if self.transport != Transport::Tcp || self.tcp.is_some() {
            return;
        }
        let target = sdp
            .lines()
            .filter(|l| {
                l.starts_with("a=candidate:") && (l.contains(" tcp ") || l.contains(" TCP "))
            })
            .find_map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                format!("{}:{}", f.get(4)?, f.get(5)?)
                    .parse::<SocketAddr>()
                    .ok()
            })
            .expect("a TCP candidate in the host's SDP");
        let stream = TcpStream::connect(target).await.unwrap();
        stream.set_nodelay(true).unwrap();
        let (mut read, mut write) = stream.into_split();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            while let Some(frame) = out_rx.recv().await {
                let mut buf = u16::try_from(frame.len()).unwrap().to_be_bytes().to_vec();
                buf.extend_from_slice(&frame);
                if write.write_all(&buf).await.is_err() {
                    return;
                }
            }
        });
        let (in_tx, in_rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let Ok(len) = read.read_u16().await else {
                    return;
                };
                let mut data = vec![0u8; usize::from(len)];
                if read.read_exact(&mut data).await.is_err() {
                    return;
                }
                if in_tx.send((target, data)).is_err() {
                    return;
                }
            }
        });
        self.tcp = Some(out_tx);
        self.tcp_in = Some(in_rx);
    }

    /// Closes the connection (DTLS close_notify): the host's peer ends.
    pub async fn close(&mut self) {
        self.rtc.close().expect("the connection closes");
        self.pump(Duration::from_millis(50)).await;
    }

    /// Runs the client for `dur`: network in and out, timers, events.
    pub async fn pump(&mut self, dur: Duration) {
        let end = tokio::time::Instant::now() + dur;
        let mut buf = vec![0u8; 2048];
        loop {
            let next = self.drain();
            let wake = tokio::time::Instant::from_std(next).min(end);
            if tokio::time::Instant::now() >= end {
                return;
            }
            let udp = self.udp.clone();
            let input: Option<(Protocol, SocketAddr, Vec<u8>)> = tokio::select! {
                r = async { udp.as_ref().unwrap().recv_from(&mut buf).await }, if udp.is_some() => {
                    r.ok().map(|(n, from)| (Protocol::Udp, from, buf[..n].to_vec()))
                }
                r = async { self.tcp_in.as_mut().unwrap().recv().await }, if self.tcp_in.is_some() => {
                    r.map(|(from, data)| (Protocol::Tcp, from, data))
                }
                () = tokio::time::sleep_until(wake) => None,
            };
            let now = Instant::now();
            match input {
                Some((proto, from, data)) => {
                    if proto == Protocol::Udp {
                        self.heard_from.insert(from);
                    }
                    if let Ok(receive) = Receive::new(proto, from, self.local, &data) {
                        let _ = self.rtc.handle_input(Input::Receive(now, receive));
                    }
                }
                None => {
                    let _ = self.rtc.handle_input(Input::Timeout(now));
                }
            }
        }
    }

    /// Polls str0m until it wants a timeout; returns when.
    fn drain(&mut self) -> Instant {
        loop {
            match self.rtc.poll_output() {
                Ok(Output::Timeout(t)) => return t,
                Ok(Output::Transmit(t)) => match t.proto {
                    Protocol::Udp => {
                        if let Some(udp) = &self.udp {
                            let _ = udp.try_send_to(&t.contents, t.destination);
                        }
                    }
                    _ => {
                        if let Some(tcp) = &self.tcp {
                            let _ = tcp.send(t.contents.to_vec());
                        }
                    }
                },
                Ok(Output::Event(e)) => self.event(e),
                Err(e) => panic!("client rtc failed: {e:?}"),
            }
        }
    }

    fn event(&mut self, e: Event) {
        match e {
            Event::Connected => self.connected = true,
            Event::IceConnectionStateChange(IceConnectionState::Disconnected) => {
                self.connected = false;
            }
            Event::RtpPacket(p) => {
                let mid = self
                    .rtc
                    .direct_api()
                    .stream_rx(&p.header.ssrc)
                    .map(|s| s.mid());
                if let Some(mid) = mid {
                    self.received.push(Received {
                        mid,
                        seq: *p.seq_no,
                        payload: p.payload,
                        at: Instant::now(),
                    });
                }
            }
            Event::KeyframeRequest(r) => {
                if let Some(rid) = r.rid
                    && !self.want_key.contains(&rid)
                {
                    self.want_key.push(rid);
                }
                self.keyframe_requests.push(r.rid);
            }
            _ => {}
        }
    }

    fn pt(&self, codec: Codec) -> Pt {
        self.rtc
            .codec_config()
            .find(|p| p.spec().codec == codec)
            .expect("a negotiated codec")
            .pt()
    }

    #[allow(clippy::too_many_arguments)]
    fn write(
        &mut self,
        mid: Mid,
        rid: Option<Rid>,
        pt: Pt,
        clock: u32,
        payload: Vec<u8>,
        ext: ExtensionValues,
        marker: bool,
    ) {
        let seq = self.seqs.entry((mid, rid)).or_insert(1000);
        *seq += 1;
        let n = *seq;
        let time = u32::try_from(n * u64::from(clock / 50) % (1 << 32)).unwrap();
        let payload: Arc<[u8]> = payload.into();
        self.sent.push(payload.clone());
        let mut api = self.rtc.direct_api();
        let Some(stream) = api.stream_tx_by_mid(mid, rid) else {
            panic!("no send stream for {mid:?} {rid:?}");
        };
        stream.write_rtp(
            RtpWrite::new(pt, SeqNo::from(n), time, Instant::now(), payload)
                .marker(marker)
                .ext_vals(ext)
                .nackable(true),
        );
    }

    /// Sends one Opus packet with `level` (dBov).
    pub fn send_audio(&mut self, level: i8) {
        let mid = self.audio_mid.expect("an audio track");
        self.send_opus(mid, level);
    }

    /// Sends one Opus packet on the `screen_audio` track.
    pub fn send_screen_audio(&mut self) {
        let mid = self.screen_audio_mid.expect("a screen_audio track");
        self.send_opus(mid, -30);
    }

    fn send_opus(&mut self, mid: Mid, level: i8) {
        self.counter = self.counter.wrapping_add(1);
        let [a, b] = self.counter.to_be_bytes();
        let ext = ExtensionValues {
            audio_level: Some(level),
            voice_activity: Some(level > -50),
            ..ExtensionValues::default()
        };
        let pt = self.pt(Codec::Opus);
        self.write(
            mid,
            None,
            pt,
            48_000,
            vec![0xfc, AUDIO, a, b, 7, 7, 7, 7],
            ext,
            false,
        );
    }

    /// Sends one frame (one packet) on each camera layer; a keyframe on `key` layers and on
    /// layers the host asked a keyframe for.
    pub fn send_video(&mut self, key: &[&str]) {
        let mid = self.camera_mid.expect("a camera track");
        let pt = self.pt(Codec::Vp8);
        for rid in self.camera_rids.clone() {
            let wanted = self.want_key.contains(&rid);
            let keyframe = wanted || key.contains(&&*rid);
            self.want_key.retain(|r| *r != rid);
            self.counter = self.counter.wrapping_add(1);
            let [a, b] = self.counter.to_be_bytes();
            let layer = rid.as_bytes()[0];
            let mut payload = vec![0x10, u8::from(!keyframe), b'V', layer, a, b];
            payload.resize(120, 0x55);
            self.write(
                mid,
                Some(rid),
                pt,
                90_000,
                payload,
                ExtensionValues::default(),
                true,
            );
        }
    }

    /// The packets received on `mid`.
    pub fn received_on(&self, mid: &str) -> Vec<Received> {
        self.received
            .iter()
            .filter(|r| &*r.mid == mid)
            .cloned()
            .collect()
    }
}
