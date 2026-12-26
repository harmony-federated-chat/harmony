// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The SFU engine: one task that owns every participant's `Rtc`, the rooms and the routing of
//! packets between them. Everything here is synchronous; the task loop only waits for commands,
//! packets and timers.
//!
//! Negotiation per participant (§4.2): its first offer carries only its send tracks; the host
//! then offers the other participants' tracks, announcing them with `rtc.tracks` first. The
//! host never has two offers outstanding: changes wait until the client answered (and, right
//! after a client offer, until that answer reached the client).

use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use serde_json::Value;
use str0m::{
    Candidate, Event, IceConnectionState, Input, Output, Rtc,
    bwe::{Bitrate, BweKind},
    change::{SdpAnswer, SdpOffer, SdpPendingOffer},
    format::Codec,
    media::{Direction, KeyframeRequestKind, MediaKind, Mid},
    net::{Protocol, Receive, TcpType},
    rtp::{ExtensionValues, RtpPacket, RtpWrite, SeqNo},
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot},
};

use super::{
    MediaConfig,
    layers::{self, Layer, PliLimiter, Rewriter},
    net::{self, NetIn, Sockets},
    offer,
    speaking::SpeakingRoom,
};
use crate::voice::sfu::{
    Enforcement, SfuError, SfuEvent, SfuParticipant, SfuSink, TrackKind, TrackMapping,
};

/// After a client offer, the host holds its own offer to the same client until the voice module
/// says the `rtc.answer` was sent ([`Command::Answered`]), so the client has it first (§4.2
/// rule 4). This is the longest it waits, should that message never come.
const HOLD_AFTER_CLIENT_OFFER: Duration = Duration::from_secs(2);
/// Resends of one unanswered host offer before the connection is given up (§4.2 rule 4).
const OFFER_RESENDS: u32 = 3;
/// How often speaking sets are checked.
const TICK: Duration = Duration::from_millis(50);
/// How often forwarded layers are re-chosen.
const RELAYER_EVERY: Duration = Duration::from_millis(200);
/// A layer the sender sent nothing on for this long is not being sent.
const LAYER_IDLE: Duration = Duration::from_secs(1);

/// A request from the [`super::MediaSfu`] methods.
pub(super) enum Command {
    Add(SfuParticipant, oneshot::Sender<Result<(), SfuError>>),
    Enforce(String, Enforcement, oneshot::Sender<()>),
    Remove(String, oneshot::Sender<()>),
    Offer {
        id: String,
        sdp: String,
        reply: oneshot::Sender<Result<String, SfuError>>,
    },
    Answer {
        id: String,
        sdp: String,
        seq: u64,
        reply: oneshot::Sender<Result<(), SfuError>>,
    },
    Candidate(
        String,
        Option<String>,
        oneshot::Sender<Result<(), SfuError>>,
    ),
    Subscribe(String, Value, oneshot::Sender<Result<(), SfuError>>),
    Resync(String, oneshot::Sender<()>),
    /// The device lost its gateway connection: resends are not counted until `Resync`.
    Detached(String),
    /// The `rtc.answer` to the client's offer was sent: the host's offer may follow.
    Answered(String, oneshot::Sender<()>),
    Flush(oneshot::Sender<()>),
    /// The public addresses changed.
    Addresses(Vec<IpAddr>),
}

/// An item of the ordered queue to the voice module.
pub(super) enum Emit {
    Event(SfuEvent),
    Flush(oneshot::Sender<()>),
}

/// Starts the engine, the network tasks and the event queue.
pub(super) fn spawn(
    config: &MediaConfig,
    sockets: Sockets,
    why_none: Option<String>,
    sink: Arc<OnceLock<SfuSink>>,
) -> mpsc::UnboundedSender<Command> {
    let (commands, command_rx) = mpsc::unbounded_channel();
    let (net_tx, net_rx) = mpsc::channel(4096);
    let (emit, emit_rx) = mpsc::unbounded_channel();
    let Sockets { listeners, .. } = sockets;
    let mut served = Vec::new();
    let mut ends = Vec::new();
    for l in listeners {
        served.push((l.udp.clone(), l.tcp));
        ends.push((l.udp, l.udp_addr.port(), l.tcp_addr.port(), l.ips));
    }
    net::spawn(served, &net_tx);
    tokio::spawn(emit_all(sink, emit_rx));
    let engine = Engine::new(config, ends, why_none, emit);
    tokio::spawn(engine.run(command_rx, net_rx));
    commands
}

/// Hands queued events to the voice module one by one, in order.
async fn emit_all(sink: Arc<OnceLock<SfuSink>>, mut queue: mpsc::UnboundedReceiver<Emit>) {
    while let Some(item) = queue.recv().await {
        match item {
            Emit::Event(event) => {
                if let Some(sink) = sink.get() {
                    sink.emit(event).await;
                }
            }
            Emit::Flush(done) => {
                let _ = done.send(());
            }
        }
    }
}

/// Bytes received on one layer over the last second.
#[derive(Debug, Default)]
struct Rate {
    samples: VecDeque<(Instant, usize)>,
}

impl Rate {
    fn add(&mut self, now: Instant, bytes: usize) {
        self.samples.push_back((now, bytes));
        self.trim(now);
    }

    fn trim(&mut self, now: Instant) {
        while self
            .samples
            .front()
            .is_some_and(|(t, _)| now.saturating_duration_since(*t) > LAYER_IDLE)
        {
            self.samples.pop_front();
        }
    }

    /// Bits per second over the window; `None` when nothing arrived in it.
    fn bps(&mut self, now: Instant) -> Option<u64> {
        self.trim(now);
        if self.samples.is_empty() {
            return None;
        }
        let bytes: usize = self.samples.iter().map(|(_, b)| b).sum();
        Some(u64::try_from(bytes).unwrap_or(u64::MAX).saturating_mul(8))
    }
}

/// A send track of a participant.
#[derive(Debug)]
struct Source {
    mid: Mid,
    kind: TrackKind,
    /// Simulcast layers; empty: one layer, treated as [`Layer::F`].
    layers: Vec<Layer>,
    rates: HashMap<Layer, Rate>,
    pli: PliLimiter,
}

/// Where a receive transceiver is in the negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutState {
    /// In the outstanding host offer.
    Offered,
    /// Negotiated; media is forwarded.
    Live,
    /// The source track is gone; the transceiver still has to be stopped.
    Gone,
    /// Stopped in the outstanding host offer.
    Stopping,
}

/// A receive track of a participant: another participant's send track.
#[derive(Debug)]
struct Out {
    source: String,
    kind: TrackKind,
    mid: Mid,
    state: OutState,
    /// What the receiver asked for (`rtc.subscribe`); `None` is `off`.
    requested: Option<Layer>,
    /// The layer being forwarded.
    current: Option<Layer>,
    /// The layer to switch to at its next keyframe.
    target: Option<Layer>,
    rewriter: Rewriter,
}

impl Out {
    fn mapped(&self) -> bool {
        matches!(self.state, OutState::Offered | OutState::Live)
    }
}

/// A host offer waiting for the client's answer.
struct Outstanding {
    seq: u64,
    pending: SdpPendingOffer,
    /// The offer's SDP: sent again, unchanged, until it is answered (§4.2 rule 4).
    sdp: String,
    /// When it was last sent.
    at: Instant,
    /// Times it was sent again because it went unanswered.
    resent: u32,
}

/// One participant: its PeerConnection and what flows through it.
struct Peer {
    room: String,
    enforcement: Enforcement,
    rtc: Rtc,
    /// The host candidates `rtc` has: those of when it was added, and later ones from its
    /// negotiations since.
    candidates: Vec<Candidate>,
    next: Instant,
    /// Whether ICE and DTLS are up, as last reported to the voice module.
    connected: bool,
    /// DTLS completed once.
    dtls: bool,
    /// The client's first offer was accepted, so the host may offer.
    ready: bool,
    sends: Vec<Source>,
    outs: Vec<Out>,
    offer: Option<Outstanding>,
    seq: u64,
    hold_until: Option<Instant>,
    needs_offer: bool,
    /// The receiver's bandwidth estimate (TWCC), bit/s.
    bwe: Option<u64>,
    dead: bool,
    /// The device has no gateway connection: offer resends are not counted (§4.2 rule 4).
    away: bool,
    /// [`SfuEvent::Failed`] was sent for this peer.
    failed: bool,
}

/// A media packet on its way to the receivers.
struct Packet {
    source: String,
    kind: TrackKind,
    layer: Layer,
    keyframe: bool,
    seq: u64,
    time: u32,
    marker: bool,
    arrival: Instant,
    ext: ExtensionValues,
    payload: Arc<[u8]>,
}

struct Engine {
    /// The socket that sends, unless `udps` has one for the packet's source address.
    udp: Arc<UdpSocket>,
    /// With one socket per public address: the socket of each (see [`net::bind`]).
    udps: HashMap<IpAddr, Arc<UdpSocket>>,
    /// The host candidates a PeerConnection offers from now on.
    candidates: Vec<Candidate>,
    /// The UDP and TCP port of the first socket.
    ports: (u16, u16),
    /// What a join is told while there is no candidate (public names not found yet).
    why_none: Option<String>,
    initial_bitrate: u64,
    /// [`MediaConfig::offer_timeout`].
    offer_timeout: Duration,
    peers: HashMap<String, Peer>,
    rooms: HashMap<String, (BTreeSet<String>, SpeakingRoom)>,
    /// Remote addresses already tied to a participant.
    routes: HashMap<(Protocol, SocketAddr), String>,
    tcp: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>,
    emit: mpsc::UnboundedSender<Emit>,
    /// Participants with output to poll.
    dirty: BTreeSet<String>,
    last_relayer: Instant,
}

impl Engine {
    fn new(
        config: &MediaConfig,
        listeners: Vec<(Arc<UdpSocket>, u16, u16, Vec<IpAddr>)>,
        why_none: Option<String>,
        emit: mpsc::UnboundedSender<Emit>,
    ) -> Self {
        let mut candidates = Vec::new();
        let mut udps = HashMap::new();
        let several = listeners.len() > 1;
        for (udp, udp_port, tcp_port, ips) in &listeners {
            for ip in ips {
                if several {
                    udps.insert(*ip, udp.clone());
                }
                candidates.extend(host_candidates(*ip, *udp_port, *tcp_port));
            }
        }
        let ports = (listeners[0].1, listeners[0].2);
        let udp = listeners
            .into_iter()
            .next()
            .map(|(udp, ..)| udp)
            .expect("one listener at least");
        Self {
            udp,
            udps,
            candidates,
            ports,
            why_none,
            initial_bitrate: config.initial_bitrate,
            offer_timeout: config.offer_timeout,
            peers: HashMap::new(),
            rooms: HashMap::new(),
            routes: HashMap::new(),
            tcp: HashMap::new(),
            emit,
            dirty: BTreeSet::new(),
            last_relayer: Instant::now(),
        }
    }

    async fn run(
        mut self,
        mut commands: mpsc::UnboundedReceiver<Command>,
        mut net: mpsc::Receiver<NetIn>,
    ) {
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let wake = self
                .peers
                .values()
                .filter(|p| !p.dead)
                .map(|p| p.next)
                .min()
                .unwrap_or_else(|| Instant::now() + Duration::from_secs(1));
            tokio::select! {
                command = commands.recv() => match command {
                    Some(command) => self.command(command),
                    None => return,
                },
                input = net.recv() => match input {
                    Some(input) => self.net(input),
                    None => return,
                },
                _ = tick.tick() => self.tick(),
                () = tokio::time::sleep_until(tokio::time::Instant::from_std(wake)) => {
                    self.timeouts();
                }
            }
            self.settle();
        }
    }

    fn send(&self, event: SfuEvent) {
        let _ = self.emit.send(Emit::Event(event));
    }

    // ---- commands ----

    fn command(&mut self, command: Command) {
        match command {
            Command::Add(participant, reply) => {
                let result = match &self.why_none {
                    Some(why) if self.candidates.is_empty() => {
                        Err(SfuError::Unavailable(why.clone()))
                    }
                    _ => {
                        self.add(participant);
                        Ok(())
                    }
                };
                let _ = reply.send(result);
            }
            Command::Enforce(id, enforcement, reply) => {
                self.enforce(&id, enforcement);
                let _ = reply.send(());
            }
            Command::Remove(id, reply) => {
                self.remove(&id);
                let _ = reply.send(());
            }
            Command::Offer { id, sdp, reply } => {
                let _ = reply.send(self.client_offer(&id, &sdp));
            }
            Command::Answer {
                id,
                sdp,
                seq,
                reply,
            } => {
                let _ = reply.send(self.client_answer(&id, &sdp, seq));
            }
            Command::Candidate(id, candidate, reply) => {
                let _ = reply.send(self.candidate(&id, candidate.as_deref()));
            }
            Command::Subscribe(id, data, reply) => {
                let _ = reply.send(self.subscribe(&id, &data));
            }
            Command::Resync(id, reply) => {
                self.resync(&id);
                let _ = reply.send(());
            }
            Command::Detached(id) => {
                if let Some(peer) = self.peers.get_mut(&id) {
                    peer.away = true;
                }
            }
            Command::Answered(id, reply) => {
                if let Some(peer) = self.peers.get_mut(&id) {
                    peer.hold_until = None;
                }
                let _ = reply.send(());
            }
            Command::Flush(reply) => {
                let _ = self.emit.send(Emit::Flush(reply));
            }
            // With names there is one socket pair, so its ports serve every address.
            Command::Addresses(ips) => {
                let (udp, tcp) = self.ports;
                self.candidates = ips
                    .into_iter()
                    .flat_map(|ip| host_candidates(ip, udp, tcp))
                    .collect();
            }
        }
    }

    fn add(&mut self, p: SfuParticipant) {
        if self.peers.contains_key(&p.connection_id) {
            return;
        }
        let now = Instant::now();
        let mut rtc = Rtc::builder()
            .set_ice_lite(true)
            .set_rtp_mode(true)
            .clear_codecs()
            .enable_opus(true, false)
            .enable_vp8(true)
            .enable_bwe(Some(Bitrate::bps(self.initial_bitrate)))
            .build(now);
        for candidate in &self.candidates {
            rtc.add_local_candidate(candidate.clone());
        }
        let candidates = self.candidates.clone();
        self.rooms
            .entry(p.room.clone())
            .or_default()
            .0
            .insert(p.connection_id.clone());
        self.peers.insert(
            p.connection_id,
            Peer {
                room: p.room,
                enforcement: p.enforcement,
                rtc,
                candidates,
                next: now,
                connected: false,
                dtls: false,
                ready: false,
                sends: Vec::new(),
                outs: Vec::new(),
                offer: None,
                seq: 0,
                hold_until: None,
                needs_offer: false,
                bwe: None,
                dead: false,
                away: false,
                failed: false,
            },
        );
    }

    fn enforce(&mut self, id: &str, enforcement: Enforcement) {
        let Some(peer) = self.peers.get_mut(id) else {
            return;
        };
        peer.enforcement = enforcement;
        if !enforcement.send_audio
            && let Some((_, speaking)) = self.rooms.get_mut(&peer.room)
        {
            speaking.silence(id);
        }
    }

    fn remove(&mut self, id: &str) {
        let Some(mut peer) = self.peers.remove(id) else {
            return;
        };
        peer.rtc.disconnect();
        self.routes.retain(|_, owner| owner != id);
        self.dirty.remove(id);
        if let Some((members, speaking)) = self.rooms.get_mut(&peer.room) {
            members.remove(id);
            speaking.remove(id);
            if members.is_empty() {
                self.rooms.remove(&peer.room);
            }
        }
        // Its tracks leave every other participant's map now (before its voice_state.remove).
        let receivers: Vec<String> = self.room_members(&peer.room);
        for receiver in receivers {
            let Some(r) = self.peers.get_mut(&receiver) else {
                continue;
            };
            let mut changed = false;
            for out in r.outs.iter_mut().filter(|o| o.source == id && o.mapped()) {
                // Stopped in the next host offer (after the outstanding one, if any).
                out.state = OutState::Gone;
                changed = true;
            }
            if changed {
                r.needs_offer = true;
                let tracks = Self::mapping(r);
                self.send(SfuEvent::Tracks {
                    connection_id: receiver,
                    tracks,
                });
            }
        }
    }

    fn client_offer(&mut self, id: &str, sdp: &str) -> Result<String, SfuError> {
        let peer = self.peers.get_mut(id).ok_or(SfuError::UnknownConnection)?;
        // A dead peer never carries media again: the voice module ends the connection, so the
        // client joins anew instead of getting answers for nothing.
        if peer.dead {
            return Err(SfuError::UnknownConnection);
        }
        if peer.offer.is_some() {
            // The voice module ignores client offers during a host offer (§4.2 rule 4); one
            // that slips through before it saw the host offer is reported, and ignored there.
            return Err(SfuError::HostOfferOutstanding);
        }
        let tracks =
            offer::send_tracks(sdp, id, peer.enforcement.video).map_err(SfuError::Invalid)?;
        let parsed = SdpOffer::from_sdp_string(sdp)
            .map_err(|e| SfuError::Invalid(format!("the SDP cannot be read: {e}")))?;
        offer_candidates(peer, &self.candidates);
        let answer = peer
            .rtc
            .sdp_api()
            .accept_offer(parsed)
            .map_err(|e| SfuError::Invalid(format!("the offer cannot be accepted: {e}")))?;
        let before: Vec<(Mid, TrackKind)> = peer.sends.iter().map(|s| (s.mid, s.kind)).collect();
        let mut old: Vec<Source> = std::mem::take(&mut peer.sends);
        for t in tracks {
            let mid = Mid::from(t.mid.as_str());
            let source = match old.iter().position(|s| s.mid == mid && s.kind == t.kind) {
                Some(i) => {
                    let mut s = old.swap_remove(i);
                    s.layers = t.layers;
                    s
                }
                None => Source {
                    mid,
                    kind: t.kind,
                    layers: t.layers,
                    rates: HashMap::new(),
                    pli: PliLimiter::default(),
                },
            };
            peer.sends.push(source);
        }
        let after: Vec<(Mid, TrackKind)> = peer.sends.iter().map(|s| (s.mid, s.kind)).collect();
        peer.ready = true;
        peer.needs_offer = true;
        peer.hold_until = Some(Instant::now() + HOLD_AFTER_CLIENT_OFFER);
        let room = peer.room.clone();
        self.dirty.insert(id.to_owned());
        if before != after {
            let kinds: Vec<TrackKind> = after.iter().map(|(_, k)| *k).collect();
            for receiver in self.room_members(&room) {
                if receiver == id {
                    continue;
                }
                if let Some(r) = self.peers.get_mut(&receiver) {
                    let mut changed = false;
                    for out in r.outs.iter_mut().filter(|o| o.source == id && o.mapped()) {
                        if !kinds.contains(&out.kind) {
                            out.state = OutState::Gone;
                            changed = true;
                        }
                    }
                    r.needs_offer = true;
                    if changed {
                        let tracks = Self::mapping(r);
                        self.send(SfuEvent::Tracks {
                            connection_id: receiver,
                            tracks,
                        });
                    }
                }
            }
        }
        Ok(answer.to_sdp_string())
    }

    fn client_answer(&mut self, id: &str, sdp: &str, seq: u64) -> Result<(), SfuError> {
        let peer = self.peers.get_mut(id).ok_or(SfuError::UnknownConnection)?;
        if peer.offer.as_ref().is_none_or(|o| o.seq != seq) {
            // A duplicate (the client answered a re-sent offer twice) of an offer settled
            // already is ignored (§4.2 rule 4).
            if seq <= peer.seq {
                return Ok(());
            }
            return Err(SfuError::Invalid(format!(
                "seq {seq} is not the outstanding host offer"
            )));
        }
        // A refused answer keeps the offer, sent again after the timeout: the client may
        // have applied it, so a new one would not fit its m-lines (§4.2 rule 4).
        let answer = SdpAnswer::from_sdp_string(sdp)
            .map_err(|e| SfuError::Invalid(format!("the SDP cannot be read: {e}")))?;
        let offered = peer.offer.as_ref().map_or_else(Vec::new, |o| mids(&o.sdp));
        if mids(sdp) != offered {
            return Err(SfuError::Invalid(
                "the answer's m-lines do not match the offer".into(),
            ));
        }
        let Some(outstanding) = peer.offer.take() else {
            return Ok(());
        };
        if let Err(e) = peer
            .rtc
            .sdp_api()
            .accept_answer(outstanding.pending, answer)
        {
            // str0m used the offer up, and a new one would put new mids in m-lines the client
            // may have applied: the connection ends, and the client joins anew (§4.2 rule 4).
            self.died(id);
            return Err(SfuError::Invalid(format!(
                "the answer cannot be accepted: {e}"
            )));
        }
        peer.outs.retain(|o| o.state != OutState::Stopping);
        for out in &mut peer.outs {
            if out.state == OutState::Offered {
                out.state = OutState::Live;
            }
        }
        self.dirty.insert(id.to_owned());
        self.relayer(id, Instant::now());
        Ok(())
    }

    fn candidate(&mut self, id: &str, candidate: Option<&str>) -> Result<(), SfuError> {
        let peer = self.peers.get_mut(id).ok_or(SfuError::UnknownConnection)?;
        let Some(line) = candidate else {
            return Ok(());
        };
        let line = line.strip_prefix("a=").unwrap_or(line);
        if line.is_empty() {
            return Ok(());
        }
        let c = Candidate::from_sdp_string(line)
            .map_err(|e| SfuError::Invalid(format!("the candidate cannot be read: {e}")))?;
        peer.rtc.add_remote_candidate(c);
        self.dirty.insert(id.to_owned());
        Ok(())
    }

    fn subscribe(&mut self, id: &str, data: &Value) -> Result<(), SfuError> {
        let peer = self.peers.get_mut(id).ok_or(SfuError::UnknownConnection)?;
        let list = data
            .get("tracks")
            .and_then(Value::as_array)
            .ok_or_else(|| SfuError::Invalid("tracks must be a list".into()))?;
        let mut wanted = Vec::new();
        for item in list {
            let mid = item.get("mid").and_then(Value::as_str);
            let layer = item
                .get("layer")
                .and_then(Value::as_str)
                .and_then(Layer::parse_request);
            let (Some(mid), Some(layer)) = (mid, layer) else {
                return Err(SfuError::Invalid(
                    "each track needs a mid and a layer (q, h, f or off)".into(),
                ));
            };
            let Some(index) = peer
                .outs
                .iter()
                .position(|o| *o.mid == *mid && o.mapped() && o.kind.is_video())
            else {
                return Err(SfuError::Invalid(format!("no received video track {mid}")));
            };
            wanted.push((index, layer));
        }
        for (index, layer) in wanted {
            peer.outs[index].requested = layer;
        }
        self.relayer(id, Instant::now());
        Ok(())
    }

    fn resync(&mut self, id: &str) {
        let Some(peer) = self.peers.get_mut(id) else {
            return;
        };
        let tracks = Self::mapping(peer);
        let room = peer.room.clone();
        peer.away = false;
        let offer = peer.offer.as_mut().map(|o| {
            o.at = Instant::now();
            // Resends while the device had no gateway connection reached nobody: the count
            // starts anew, so the §4.7 keep is not cut short (§4.2 rule 4).
            o.resent = 0;
            (o.sdp.clone(), o.seq)
        });
        self.send(SfuEvent::Tracks {
            connection_id: id.to_owned(),
            tracks,
        });
        // The outstanding host offer may have been dropped with the old gateway connection.
        if let Some((sdp, seq)) = offer {
            self.send(SfuEvent::Offer {
                connection_id: id.to_owned(),
                sdp,
                seq,
            });
        }
        if let Some((_, speaking)) = self.rooms.get(&room) {
            let (speaking, active) = speaking.current();
            self.send(SfuEvent::Speaking {
                room,
                speaking,
                active,
            });
        }
    }

    // ---- network ----

    fn net(&mut self, input: NetIn) {
        match input {
            NetIn::Packet {
                proto,
                source,
                local,
                data,
            } => self.packet(proto, source, local, &data),
            NetIn::TcpOpen { peer, writer } => {
                self.tcp.insert(peer, writer);
            }
            NetIn::TcpClosed { peer } => {
                self.tcp.remove(&peer);
                self.routes.remove(&(Protocol::Tcp, peer));
            }
        }
    }

    /// The local address str0m sees a packet arrive on: the host candidate it came to when
    /// that is known (`local` is a candidate), else the first matching one.
    fn packet(&mut self, proto: Protocol, source: SocketAddr, local: SocketAddr, data: &[u8]) {
        let now = Instant::now();
        let input_for = |peer: &Peer| {
            let destination = destination(&peer.candidates, proto, source, local)?;
            let receive = Receive::new(proto, source, destination, data).ok()?;
            let input = Input::Receive(now, receive);
            peer.rtc.accepts(&input).then_some(destination)
        };
        let known = self.routes.get(&(proto, source)).and_then(|id| {
            let destination = input_for(self.peers.get(id)?)?;
            Some((id.clone(), destination))
        });
        let found = known.or_else(|| {
            self.peers
                .iter()
                .filter(|(_, p)| !p.dead)
                .find_map(|(id, p)| Some((id.clone(), input_for(p)?)))
        });
        let Some((id, destination)) = found else {
            return;
        };
        let Ok(receive) = Receive::new(proto, source, destination, data) else {
            return;
        };
        let input = Input::Receive(now, receive);
        self.routes.insert((proto, source), id.clone());
        if let Some(peer) = self.peers.get_mut(&id) {
            if peer.rtc.handle_input(input).is_err() {
                peer.dead = true;
            }
            self.dirty.insert(id);
        }
    }

    fn transmit(
        &self,
        proto: Protocol,
        source: SocketAddr,
        destination: SocketAddr,
        contents: &[u8],
    ) {
        match proto {
            Protocol::Udp => {
                // From the address the peer knows: the one its candidate pair was made with.
                let udp = self.udps.get(&source.ip()).unwrap_or(&self.udp);
                let _ = udp.try_send_to(contents, destination);
            }
            _ => {
                if let Some(writer) = self.tcp.get(&destination) {
                    let _ = writer.try_send(contents.to_vec());
                }
            }
        }
    }

    // ---- timers ----

    fn timeouts(&mut self) {
        let now = Instant::now();
        let due: Vec<String> = self
            .peers
            .iter()
            .filter(|(_, p)| !p.dead && p.next <= now)
            .map(|(id, _)| id.clone())
            .collect();
        for id in due {
            if let Some(peer) = self.peers.get_mut(&id)
                && peer.rtc.handle_input(Input::Timeout(now)).is_err()
            {
                peer.dead = true;
            }
            self.dirty.insert(id);
        }
    }

    fn tick(&mut self) {
        let now = Instant::now();
        // A host offer nobody answers is sent again, unchanged, until it is answered; still
        // unanswered after its last resend, the connection is given up and the client joins
        // anew (§4.2 rule 4).
        let mut resend = Vec::new();
        let mut give_up = Vec::new();
        for (id, peer) in self.peers.iter_mut().filter(|(_, p)| !p.dead) {
            if let Some(o) = peer
                .offer
                .as_mut()
                .filter(|o| now.duration_since(o.at) >= self.offer_timeout)
            {
                // Resends to a device without gateway connection reach nobody: not counted.
                if o.resent >= OFFER_RESENDS && !peer.away {
                    give_up.push(id.clone());
                    continue;
                }
                o.at = now;
                if !peer.away {
                    o.resent += 1;
                }
                resend.push(SfuEvent::Offer {
                    connection_id: id.clone(),
                    sdp: o.sdp.clone(),
                    seq: o.seq,
                });
            }
        }
        for event in resend {
            self.send(event);
        }
        for id in give_up {
            self.died(&id);
        }
        let changes: Vec<(String, Vec<String>, Option<String>)> = self
            .rooms
            .iter_mut()
            .filter_map(|(room, (_, speaking))| {
                speaking
                    .poll(now)
                    .map(|(set, active)| (room.clone(), set, active))
            })
            .collect();
        for (room, speaking, active) in changes {
            self.send(SfuEvent::Speaking {
                room,
                speaking,
                active,
            });
        }
        if now.saturating_duration_since(self.last_relayer) >= RELAYER_EVERY {
            self.last_relayer = now;
            let ids: Vec<String> = self.peers.keys().cloned().collect();
            for id in ids {
                self.relayer(&id, now);
            }
        }
        self.timeouts();
    }

    // ---- polling and events ----

    /// Polls every participant with pending work, forwards what they produced, and sends the
    /// host offers that are due.
    fn settle(&mut self) {
        self.poll_dirty();
        let due: Vec<String> = self
            .peers
            .iter()
            .filter(|(_, p)| {
                p.needs_offer
                    && p.ready
                    && p.offer.is_none()
                    && !p.dead
                    && p.hold_until.is_none_or(|t| Instant::now() >= t)
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in due {
            self.negotiate(&id);
        }
        self.poll_dirty();
    }

    fn poll_dirty(&mut self) {
        while let Some(id) = self.dirty.pop_first() {
            let events = self.poll(&id);
            for event in events {
                self.event(&id, event);
            }
        }
    }

    /// Drains one participant's output: sends its packets, returns its events.
    fn poll(&mut self, id: &str) -> Vec<Event> {
        let mut events = Vec::new();
        let mut transmits = Vec::new();
        let Some(peer) = self.peers.get_mut(id) else {
            return events;
        };
        if peer.dead {
            // Set dead outside of `poll` (a timeout): reported here.
            self.died(id);
            return events;
        }
        loop {
            match peer.rtc.poll_output() {
                Ok(Output::Timeout(t)) => {
                    peer.next = t;
                    break;
                }
                Ok(Output::Transmit(t)) => {
                    transmits.push((t.proto, t.source, t.destination, t.contents.to_vec()));
                }
                Ok(Output::Event(e)) => events.push(e),
                Err(_) => {
                    peer.dead = true;
                    break;
                }
            }
        }
        let dead = peer.dead || !peer.rtc.is_alive();
        for (proto, source, destination, contents) in transmits {
            self.transmit(proto, source, destination, &contents);
        }
        if dead {
            self.died(id);
        }
        events
    }

    fn died(&mut self, id: &str) {
        let Some(peer) = self.peers.get_mut(id) else {
            return;
        };
        peer.dead = true;
        let failed = !std::mem::replace(&mut peer.failed, true);
        if peer.connected {
            peer.connected = false;
            self.send(SfuEvent::Disconnected {
                connection_id: id.to_owned(),
            });
        }
        // A dead peer never recovers: the connection ends, and the client joins again.
        if failed {
            self.send(SfuEvent::Failed {
                connection_id: id.to_owned(),
            });
        }
    }

    fn event(&mut self, id: &str, event: Event) {
        match event {
            Event::Connected => {
                if let Some(peer) = self.peers.get_mut(id) {
                    peer.dtls = true;
                    self.up(id, true);
                }
            }
            Event::IceConnectionStateChange(state) => match state {
                IceConnectionState::Disconnected => self.up(id, false),
                IceConnectionState::Connected | IceConnectionState::Completed
                    if self.peers.get(id).is_some_and(|p| p.dtls) =>
                {
                    self.up(id, true);
                }
                _ => {}
            },
            Event::Closed => self.died(id),
            Event::RtpPacket(packet) => self.forward(id, packet),
            Event::KeyframeRequest(request) => {
                let found = self.peers.get(id).and_then(|p| {
                    p.outs
                        .iter()
                        .find(|o| o.mid == request.mid && o.state == OutState::Live)
                        .map(|o| (o.source.clone(), o.kind, o.current.or(o.target)))
                });
                if let Some((source, kind, Some(layer))) = found {
                    self.request_keyframe(&source, kind, layer, Instant::now());
                }
            }
            Event::EgressBitrateEstimate(BweKind::Twcc { estimate, .. }) => {
                if let Some(peer) = self.peers.get_mut(id) {
                    peer.bwe = Some(estimate.as_u64());
                }
            }
            _ => {}
        }
    }

    fn up(&mut self, id: &str, up: bool) {
        let Some(peer) = self.peers.get_mut(id) else {
            return;
        };
        if peer.connected == up {
            return;
        }
        peer.connected = up;
        let connection_id = id.to_owned();
        self.send(if up {
            SfuEvent::Connected { connection_id }
        } else {
            SfuEvent::Disconnected { connection_id }
        });
    }

    // ---- forwarding ----

    fn forward(&mut self, id: &str, packet: RtpPacket) {
        let now = Instant::now();
        let Some(peer) = self.peers.get_mut(id) else {
            return;
        };
        let stream = peer
            .rtc
            .direct_api()
            .stream_rx(&packet.header.ssrc)
            .map(|s| (s.mid(), s.rid()));
        let Some((mid, rid)) = stream else {
            return;
        };
        let Some(source) = peer.sends.iter_mut().find(|s| s.mid == mid) else {
            return;
        };
        let kind = source.kind;
        let allowed = match kind {
            TrackKind::Audio => peer.enforcement.send_audio,
            TrackKind::ScreenAudio => peer.enforcement.send_screen_audio,
            TrackKind::Camera | TrackKind::Screen => peer.enforcement.video,
        };
        if !allowed {
            return;
        }
        let layer = rid.and_then(|r| Layer::from_rid(&r)).unwrap_or(Layer::F);
        source
            .rates
            .entry(layer)
            .or_default()
            .add(now, packet.payload.len());
        let room = peer.room.clone();
        if kind == TrackKind::Audio
            && let (Some(level), Some((_, speaking))) = (
                packet.header.ext_vals.audio_level,
                self.rooms.get_mut(&room),
            )
        {
            speaking.packet(id, level, now);
        }
        let ext = ExtensionValues {
            audio_level: packet.header.ext_vals.audio_level,
            voice_activity: packet.header.ext_vals.voice_activity,
            video_orientation: packet.header.ext_vals.video_orientation,
            ..ExtensionValues::default()
        };
        let p = Packet {
            source: id.to_owned(),
            kind,
            layer,
            keyframe: kind.is_video() && layers::is_vp8_keyframe(&packet.payload),
            seq: *packet.seq_no,
            time: packet.header.timestamp,
            marker: packet.header.marker,
            arrival: packet.timestamp,
            ext,
            payload: packet.payload,
        };
        for receiver in self.room_members(&room) {
            if receiver == id {
                continue;
            }
            if let Some(r) = self.peers.get_mut(&receiver)
                && Self::deliver(r, &p)
            {
                self.dirty.insert(receiver);
            }
        }
    }

    /// Writes `p` to the receiver's transceiver for it, if it should get it now.
    fn deliver(r: &mut Peer, p: &Packet) -> bool {
        if !r.connected {
            return false;
        }
        if !p.kind.is_video() && !r.enforcement.receive_audio {
            return false;
        }
        let codec = if p.kind.is_video() {
            Codec::Vp8
        } else {
            Codec::Opus
        };
        let Some(pt) = r
            .rtc
            .codec_config()
            .find(|c| c.spec().codec == codec)
            .map(str0m::format::PayloadParams::pt)
        else {
            return false;
        };
        let Some(out) = r
            .outs
            .iter_mut()
            .find(|o| o.source == p.source && o.kind == p.kind && o.state == OutState::Live)
        else {
            return false;
        };
        if p.kind.is_video() && out.current != Some(p.layer) {
            // Switch layers only at a keyframe of the target (§4.5).
            if out.target != Some(p.layer) || !p.keyframe {
                return false;
            }
            out.current = Some(p.layer);
            out.rewriter.switch(p.seq, p.time);
        }
        let (seq, time) = out.rewriter.map(p.seq, p.time);
        let mid = out.mid;
        let mut api = r.rtc.direct_api();
        let Some(stream) = api.stream_tx_by_mid(mid, None) else {
            return false;
        };
        stream.write_rtp(
            RtpWrite::new(pt, SeqNo::from(seq), time, p.arrival, p.payload.clone())
                .marker(p.marker)
                .ext_vals(p.ext.clone())
                .nackable(p.kind.is_video()),
        );
        true
    }

    /// Re-chooses the forwarded layer of each of `id`'s received video tracks (§4.5) and asks
    /// senders for the keyframes a switch needs.
    fn relayer(&mut self, id: &str, now: Instant) {
        let Some(r) = self.peers.get(id) else {
            return;
        };
        let active = r
            .outs
            .iter()
            .filter(|o| o.state == OutState::Live && o.kind.is_video() && o.requested.is_some())
            .count()
            .max(1);
        let budget = r.bwe.map(|b| b / active as u64);
        let mut plans = Vec::new();
        for (i, out) in r.outs.iter().enumerate() {
            if out.state != OutState::Live || !out.kind.is_video() {
                continue;
            }
            plans.push((i, out.source.clone(), out.kind, out.requested, out.current));
        }
        let mut requests = Vec::new();
        for (i, source, kind, requested, current) in plans {
            let sending = self.sending(&source, kind, now);
            let target = if requested.is_some() && sending.is_empty() {
                // The sender sends nothing just now (a screen that stands still sends no
                // frames): keep the layer, or start with one it declared and ask for a keyframe.
                current.or_else(|| layers::choose(requested, &self.declared(&source, kind), budget))
            } else {
                layers::choose(requested, &sending, budget)
            };
            let Some(r) = self.peers.get_mut(id) else {
                return;
            };
            let out = &mut r.outs[i];
            out.target = target;
            if target.is_none() {
                out.current = None;
            } else if target != out.current {
                requests.push((source, kind, target.unwrap_or(Layer::F)));
            }
        }
        for (source, kind, layer) in requests {
            self.request_keyframe(&source, kind, layer, now);
        }
    }

    /// The layers `source` currently sends on its `kind` track, with their bit rates.
    fn sending(&mut self, source: &str, kind: TrackKind, now: Instant) -> Vec<(Layer, u64)> {
        let Some(peer) = self.peers.get_mut(source) else {
            return Vec::new();
        };
        let Some(track) = peer.sends.iter_mut().find(|s| s.kind == kind) else {
            return Vec::new();
        };
        track
            .rates
            .iter_mut()
            .filter_map(|(layer, rate)| rate.bps(now).map(|bps| (*layer, bps)))
            .collect()
    }

    /// The layers `source` declared for its `kind` track (rate unknown: 0).
    fn declared(&self, source: &str, kind: TrackKind) -> Vec<(Layer, u64)> {
        let Some(track) = self
            .peers
            .get(source)
            .and_then(|p| p.sends.iter().find(|s| s.kind == kind))
        else {
            return Vec::new();
        };
        if track.layers.is_empty() {
            vec![(Layer::F, 0)]
        } else {
            track.layers.iter().map(|l| (*l, 0)).collect()
        }
    }

    /// Sends a PLI for `layer` of `source`'s `kind` track, at most one per layer per second.
    fn request_keyframe(&mut self, source: &str, kind: TrackKind, layer: Layer, now: Instant) {
        let Some(peer) = self.peers.get_mut(source) else {
            return;
        };
        let Some(track) = peer.sends.iter_mut().find(|s| s.kind == kind) else {
            return;
        };
        let rid = (!track.layers.is_empty()).then(|| str0m::media::Rid::from(layer.rid()));
        let mid = track.mid;
        // No stream yet (the layer never sent a packet): nothing to ask, and the next request
        // must not wait for the limit.
        let mut api = peer.rtc.direct_api();
        let Some(stream) = api.stream_rx_by_mid(mid, rid) else {
            return;
        };
        if !track.pli.allow(layer, now) {
            return;
        }
        stream.request_keyframe(KeyframeRequestKind::Pli);
        self.dirty.insert(source.to_owned());
    }

    // ---- negotiation ----

    fn room_members(&self, room: &str) -> Vec<String> {
        self.rooms
            .get(room)
            .map_or_else(Vec::new, |(members, _)| members.iter().cloned().collect())
    }

    /// The receive-track map of a participant (`rtc.tracks`).
    fn mapping(peer: &Peer) -> Vec<TrackMapping> {
        peer.outs
            .iter()
            .filter(|o| o.mapped())
            .map(|o| TrackMapping {
                mid: o.mid.to_string(),
                source: o.source.clone(),
                track: o.kind,
            })
            .collect()
    }

    /// Sends a host offer that brings `id`'s receive tracks in line with the room, announcing
    /// added tracks with `rtc.tracks` first (§4.2 rule 2).
    fn negotiate(&mut self, id: &str) {
        let Some(room) = self.peers.get(id).map(|p| p.room.clone()) else {
            return;
        };
        // What the participant should receive: every other participant's send tracks.
        let mut want: Vec<(String, TrackKind)> = Vec::new();
        for other in self.room_members(&room) {
            if other == id {
                continue;
            }
            if let Some(p) = self.peers.get(&other) {
                want.extend(p.sends.iter().map(|s| (other.clone(), s.kind)));
            }
        }
        let Some(peer) = self.peers.get_mut(id) else {
            return;
        };
        peer.needs_offer = false;
        for out in &mut peer.outs {
            if out.mapped() && !want.contains(&(out.source.clone(), out.kind)) {
                out.state = OutState::Gone;
            }
        }
        let adds: Vec<(String, TrackKind)> = want
            .into_iter()
            .filter(|(s, k)| {
                !peer
                    .outs
                    .iter()
                    .any(|o| o.mapped() && o.source == *s && o.kind == *k)
            })
            .collect();
        let stops: Vec<usize> = peer
            .outs
            .iter()
            .enumerate()
            .filter(|(_, o)| o.state == OutState::Gone)
            .map(|(i, _)| i)
            .collect();
        if adds.is_empty() && stops.is_empty() {
            return;
        }
        offer_candidates(peer, &self.candidates);
        let mut api = peer.rtc.sdp_api();
        for &i in &stops {
            api.stop_media(peer.outs[i].mid);
        }
        let mut added = Vec::new();
        for (source, kind) in adds {
            let media = if kind.is_video() {
                MediaKind::Video
            } else {
                MediaKind::Audio
            };
            let mid = api.add_media(
                media,
                Direction::SendOnly,
                Some(source.clone()),
                Some(kind.as_str().to_owned()),
                None,
            );
            added.push(Out {
                source,
                kind,
                mid,
                state: OutState::Offered,
                requested: match kind {
                    TrackKind::Camera => Some(Layer::Q),
                    _ => Some(Layer::F),
                },
                current: None,
                target: None,
                rewriter: Rewriter::default(),
            });
        }
        let Some((offer, pending)) = api.apply() else {
            return;
        };
        for &i in &stops {
            peer.outs[i].state = OutState::Stopping;
        }
        peer.outs.extend(added);
        peer.seq += 1;
        let seq = peer.seq;
        let sdp = offer.to_sdp_string();
        peer.offer = Some(Outstanding {
            seq,
            pending,
            sdp: sdp.clone(),
            at: Instant::now(),
            resent: 0,
        });
        let tracks = Self::mapping(peer);
        self.dirty.insert(id.to_owned());
        self.send(SfuEvent::Tracks {
            connection_id: id.to_owned(),
            tracks,
        });
        self.send(SfuEvent::Offer {
            connection_id: id.to_owned(),
            sdp,
            seq,
        });
    }
}

/// The UDP and passive TCP host candidate of `ip`.
fn host_candidates(ip: IpAddr, udp_port: u16, tcp_port: u16) -> impl Iterator<Item = Candidate> {
    let udp = Candidate::host(SocketAddr::new(ip, udp_port), "udp");
    let tcp = Candidate::builder()
        .tcp()
        .host(SocketAddr::new(ip, tcp_port))
        .tcptype(TcpType::Passive)
        .build();
    udp.into_iter().chain(tcp)
}

/// Gives `peer` the candidates that came after it joined, before an SDP is made for it. The
/// ones it has stay, so a connection under way is not disturbed.
fn offer_candidates(peer: &mut Peer, current: &[Candidate]) {
    for c in current {
        let has = |old: &Candidate| old.proto() == c.proto() && old.addr() == c.addr();
        if !peer.candidates.iter().any(has) {
            peer.rtc.add_local_candidate(c.clone());
            peer.candidates.push(c.clone());
        }
    }
}

/// Which of a participant's candidates a packet was sent to.
fn destination(
    candidates: &[Candidate],
    proto: Protocol,
    source: SocketAddr,
    local: SocketAddr,
) -> Option<SocketAddr> {
    if let Some(c) = candidates
        .iter()
        .find(|c| c.proto() == proto && c.addr() == local)
    {
        return Some(c.addr());
    }
    let same_family = |c: &&Candidate| c.addr().is_ipv4() == source.is_ipv4();
    let matching = |c: &&Candidate| c.proto() == proto;
    candidates
        .iter()
        .filter(matching)
        .find(same_family)
        .or_else(|| candidates.iter().find(matching))
        .map(Candidate::addr)
}

/// The `a=mid` of each m-line of an SDP, in order.
fn mids(sdp: &str) -> Vec<&str> {
    sdp.lines()
        .filter_map(|l| l.trim_end().strip_prefix("a=mid:"))
        .collect()
}
