use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use bincore_acl::{AclAction, Direction, PacketInfo};
use bincore_crypto::{
    PeerIdentity, SecureChannel, SignedRevocationList,
    VerifiedRevocationList, DATA_HEADER_LEN, TAG_LEN,
};
use bincore_l2::{
    parse_ethernet, EthernetFrame, FdbConfig, ForwardingDb,
    ETHER_TYPE_IPV4, ETHER_TYPE_IPV6,
};
use bincore_path::{PathConfig, PathId, PathKind, PathManager, PathSample};
use bincore_proto::{
    msg_type, BufferPool, Capabilities, E2eEnvelope, E2eHeader, E2eKind,
    Frame, Hello, Negotiated, NodeId, FRAME_HEADER_LEN, HELLO_MAGIC,
    MAX_FRAME_PAYLOAD,
};
use bincore_punch::{punch_ack, Candidate, CandidateKind, PROBE_MAGIC};
use bincore_route::{
    InsertOutcome, IpPrefix, Link, LinkStateAnnouncement, LinkStateDb,
    PrefixV4, PrefixV6, RouteTable, SignedLsa,
};
use bincore_signal::{
    PeerQuicRecord, PeerRecord, RelayEnvelope, SignedPeerQuicRecord,
    SignedPeerRecord, MAX_CANDIDATES_PER_RECORD,
    MAX_QUIC_ENDPOINTS_PER_RECORD, RELAY_HEADER_LEN, RELAY_MAGIC,
};
use bincore_traffic::{
    kbps_to_bytes_per_sec, ShaperPush, ShaperQueue, ShaperQueueConfig,
};
use bincore_transport::{
    Established, HandshakeConfig, Initiator, MachineOutput, Responder, DATA_MAGIC, HANDSHAKE_MAGIC,
};
use bincore_wg::WireGuardSnapshot;
use rand::RngCore;

use crate::config::{
    NodeConfig, NodeRole, RendezvousEndpoint, RendezvousTransport,
};
use crate::control::{
    NodeSnapshot, PathTrafficSnapshot, RouteSnapshot, SessionSnapshot,
    TrafficSnapshot,
};
use crate::discovery::{
    DiscoveryEffect, DiscoveryOutput, DiscoveryState,
};
use crate::ip;
use crate::nat_diagnostics::{NatDiagnostics, NatSend};

const LINK_COST: u32 = 10;
const PING_INTERVAL: Duration = Duration::from_secs(2);
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const E2E_QUEUE_PACKETS: usize = 16;
const E2E_QUEUE_BYTES: usize = 64 * 1024;
const E2E_QUEUE_TTL: Duration = Duration::from_secs(10);
const E2E_INITIAL_TTL: u8 = 64;
const MAX_PENDING_LINK_HANDSHAKES: usize = 256;
const RECV_BUFFER_POOL: usize = 128;
const MAX_PENDING_E2E_HANDSHAKES: usize = 128;
const REKEY_RETRY_INTERVAL: Duration = Duration::from_secs(30);
const RELAY_SHAPER_QUEUE_PACKETS: usize = 512;
const RELAY_SHAPER_QUEUE_BYTES: usize = 2 * 1024 * 1024;
const RELAY_SHAPER_QUEUE_DELAY: Duration = Duration::from_secs(2);
const FLOOD_HEADER_LEN: usize = 16 + 8 + 1 + 1;
const FLOOD_SEEN_TTL: Duration = Duration::from_secs(30);
const MAX_FLOOD_SEEN: usize = 4_096;
const MAX_L2_SEEN: usize = 8_192;
const LAN_BEACON_MAGIC: [u8; 4] = *b"BCDN";
const LAN_BEACON_VERSION: u8 = 1;
const QUIC_LAN_BEACON_MAGIC: [u8; 4] = *b"BCQX";
const QUIC_LAN_BEACON_VERSION: u8 = 1;
const LAN_BEACON_MAC_LEN: usize = 16;
const LAN_MULTICAST: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MAX_PEER_RECORDS: usize = 256;
const MAX_PEER_QUIC_ROUTES: usize = 256;
const MAX_PEER_EXCHANGE_RECORDS: usize = 8;
const MAX_PEER_RECORD_WIRE_LEN: usize = 2_048;
const MAX_PEER_QUIC_RECORD_WIRE_LEN: usize = 512;
const MAX_CANDIDATES_TO_DIAL: usize = 4;
const MAX_TCP_PUNCH_TARGETS: usize = 128;
const PEER_EXCHANGE_MIN_GAP: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub enum Action {
    Send { to: SocketAddr, data: Vec<u8> },
    /// 经 TCP 打洞建立的直连帧流发送一条已编码的 BinCore 链路消息。
    SendTcpDirect { to: SocketAddr, data: Vec<u8> },
    /// 已建立会话的直连加密数据帧，可由节点间 QUIC 接管。
    SendData {
        node_id: NodeId,
        to: SocketAddr,
        data: Vec<u8>,
    },
    SendTlsSignal { server: SocketAddr, data: Vec<u8> },
    SendTlsRelay { server: SocketAddr, data: Vec<u8> },
    SendWssSignal { server: SocketAddr, data: Vec<u8> },
    SendWssRelay { server: SocketAddr, data: Vec<u8> },
    SendPollSignal { server: SocketAddr, data: Vec<u8> },
    SendPollRelay { server: SocketAddr, data: Vec<u8> },
    DeliverToTun { packet: Vec<u8> },
    DeliverEthernetFrame { frame: Vec<u8> },
    DeliverOverlayDatagram {
        source: SocketAddr,
        destination_port: u16,
        payload: Vec<u8>,
    },
    /// 交给独立 WireGuard UDP 运行时加密并发送的标准 IP 包。
    WireGuardPacket { peer: usize, packet: Vec<u8> },
}

/// 逻辑链路端点。中继路径的多个对端共享同一个服务器 UDP 地址，因此必须按 peer 区分。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LinkEndpoint {
    Direct(SocketAddr),
    TcpDirect(SocketAddr),
    Relay { server: SocketAddr, peer: NodeId },
    TlsRelay { server: SocketAddr, peer: NodeId },
    WssRelay { server: SocketAddr, peer: NodeId },
    PollRelay { server: SocketAddr, peer: NodeId },
}

impl LinkEndpoint {
    pub fn send_addr(self) -> SocketAddr {
        match self {
            Self::Direct(addr) | Self::TcpDirect(addr) => addr,
            Self::Relay { server, .. }
            | Self::TlsRelay { server, .. }
            | Self::WssRelay { server, .. }
            | Self::PollRelay { server, .. } => server,
        }
    }

    pub fn kind(self) -> PathKind {
        match self {
            Self::Direct(_) | Self::TcpDirect(_) => PathKind::Direct,
            Self::Relay { .. }
            | Self::TlsRelay { .. }
            | Self::WssRelay { .. }
            | Self::PollRelay { .. } => PathKind::Relay,
        }
    }

    pub fn is_direct(self) -> bool {
        matches!(self, Self::Direct(_) | Self::TcpDirect(_))
    }

    fn path_id(self) -> PathId {
        let mut hasher = DefaultHasher::new();
        self.hash(&mut hasher);
        PathId(hasher.finish())
    }
}

fn endpoint_server(endpoint: LinkEndpoint) -> Option<RendezvousEndpoint> {
    match endpoint {
        LinkEndpoint::Direct(_) | LinkEndpoint::TcpDirect(_) => None,
        LinkEndpoint::Relay { server, .. } => {
            Some(RendezvousEndpoint::udp(server))
        }
        LinkEndpoint::TlsRelay { server, .. } => {
            Some(RendezvousEndpoint::tls(server))
        }
        LinkEndpoint::WssRelay { server, .. } => {
            Some(RendezvousEndpoint::wss(server))
        }
        LinkEndpoint::PollRelay { server, .. } => {
            Some(RendezvousEndpoint::poll(server))
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionPath {
    pub id: PathId,
    pub endpoint: LinkEndpoint,
    pub kind: PathKind,
}

pub struct PeerSession {
    pub peer: PeerIdentity,
    pub negotiated: Negotiated,
    pub initiator: bool,
    pub network_key_index: u8,
    channel: SecureChannel,
    pub last_rx: Instant,
    pub rtt_ms: Option<f64>,
    paths: Vec<SessionPath>,
    path_manager: PathManager,
    current: Option<PathId>,
    pending_pings: HashMap<[u8; 8], (PathId, Instant)>,
    tx: TrafficCounter,
    rx: TrafficCounter,
    relay_tx: TrafficCounter,
    relay_rx: TrafficCounter,
    path_tx: HashMap<PathId, TrafficCounter>,
    rekey_due: Option<Instant>,
}

struct E2eSession {
    channel: SecureChannel,
    initiator: bool,
    rekey_due: Option<Instant>,
    retry_due: Option<Instant>,
}

impl E2eSession {
    fn new(
        channel: SecureChannel,
        initiator: bool,
        negotiated: bincore_proto::Negotiated,
        rekey_interval: Duration,
        now: Instant,
    ) -> Self {
        let rekey_due = (
            initiator
                && !rekey_interval.is_zero()
                && negotiated
                    .capabilities
                    .contains(Capabilities::SESSION_REKEY)
        )
        .then(|| now + rekey_interval);
        Self {
            channel,
            initiator,
            rekey_due,
            retry_due: None,
        }
    }

    fn session_id(&self) -> [u8; 8] {
        self.channel.session_id()
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct TrafficCounter {
    packets: u64,
    bytes: u64,
}

impl TrafficCounter {
    fn record(&mut self, bytes: usize) {
        self.packets = self.packets.saturating_add(1);
        self.bytes = self.bytes.saturating_add(bytes as u64);
    }
}

impl PeerSession {
    fn new(
        peer: PeerIdentity,
        negotiated: Negotiated,
        initiator: bool,
        network_key_index: u8,
        channel: SecureChannel,
        now: Instant,
        rekey_interval: Duration,
        path_config: PathConfig,
    ) -> Self {
        let rekey_due = Self::rekey_deadline(
            initiator,
            negotiated,
            rekey_interval,
            now,
        );
        Self {
            peer,
            negotiated,
            initiator,
            network_key_index,
            channel,
            last_rx: now,
            rtt_ms: None,
            paths: Vec::new(),
            path_manager: PathManager::new(path_config),
            current: None,
            pending_pings: HashMap::new(),
            tx: TrafficCounter::default(),
            rx: TrafficCounter::default(),
            relay_tx: TrafficCounter::default(),
            relay_rx: TrafficCounter::default(),
            path_tx: HashMap::new(),
            rekey_due,
        }
    }

    fn rekey_deadline(
        initiator: bool,
        negotiated: Negotiated,
        rekey_interval: Duration,
        now: Instant,
    ) -> Option<Instant> {
        (initiator
            && !rekey_interval.is_zero()
            && negotiated
                .capabilities
                .contains(Capabilities::SESSION_REKEY))
        .then(|| now + rekey_interval)
    }

    pub fn session_id(&self) -> [u8; 8] {
        self.channel.session_id()
    }

    pub fn paths(&self) -> &[SessionPath] {
        &self.paths
    }

    pub fn path_count(&self) -> usize {
        self.paths.len()
    }

    pub fn current_endpoint(&self) -> Option<LinkEndpoint> {
        let current = self.current?;
        self.paths
            .iter()
            .find(|path| path.id == current)
            .map(|path| path.endpoint)
    }

    pub fn current_kind(&self) -> Option<PathKind> {
        self.current_endpoint().map(LinkEndpoint::kind)
    }

    fn endpoint_for_flow(
        &self,
        now_ms: u64,
        flow_hash: Option<u64>,
    ) -> Option<LinkEndpoint> {
        let path_id = match (self.path_manager.config().multipath, flow_hash) {
            (true, Some(flow_hash)) => self
                .path_manager
                .select_path(now_ms, flow_hash)
                .or(self.current)?,
            _ => self.current?,
        };
        self.paths
            .iter()
            .find(|path| path.id == path_id)
            .map(|path| path.endpoint)
    }

    fn ensure_path(
        &mut self,
        endpoint: LinkEndpoint,
        now_ms: u64,
        sample: PathSample,
    ) -> PathId {
        let (id, _) = self.add_unverified_path(endpoint, now_ms);
        let _ = self.path_manager.record_sample(id, now_ms, sample);
        self.rebalance(now_ms);
        id
    }

    fn add_unverified_path(
        &mut self,
        endpoint: LinkEndpoint,
        now_ms: u64,
    ) -> (PathId, bool) {
        let id = endpoint.path_id();
        let mut added = false;
        if !self.paths.iter().any(|path| path.id == id) {
            self.paths.push(SessionPath {
                id,
                endpoint,
                kind: endpoint.kind(),
            });
            self.path_manager.add_path(id, endpoint.kind());
            added = true;
        }
        self.rebalance(now_ms);
        (id, added)
    }

    fn rebalance(&mut self, now_ms: u64) {
        if let Some(selected) = self.path_manager.rebalance(now_ms) {
            self.current = Some(selected);
        }
    }

    fn has_usable_path(&self, now_ms: u64) -> bool {
        self.path_manager.has_usable_path(now_ms)
    }

    fn path_for_endpoint(&self, endpoint: LinkEndpoint) -> Option<SessionPath> {
        self.paths
            .iter()
            .find(|path| path.endpoint == endpoint)
            .copied()
    }

    fn direct_endpoint(&self) -> Option<SocketAddr> {
        if let Some(LinkEndpoint::Direct(address)) = self.current_endpoint() {
            return Some(address);
        }
        self.paths.iter().find_map(|path| match path.endpoint {
            LinkEndpoint::Direct(address) => Some(address),
            _ => None,
        })
    }
}

struct PendingRelayTx {
    node_id: NodeId,
    endpoint: LinkEndpoint,
    frame: Frame,
}

struct PendingRelayRx {
    node_id: NodeId,
    endpoint: LinkEndpoint,
    frame: Frame,
    wire_len: usize,
}

/// 客户端内核的同步状态机：所有网络/TUN 输入转成 `Action`，便于确定性测试。
pub struct NodeState {
    config: NodeConfig,
    handshake_cfg: HandshakeConfig,
    overlay_handshake_cfg: HandshakeConfig,
    local_id: NodeId,
    network_id: [u8; 16],
    started: Instant,
    sessions: HashMap<NodeId, PeerSession>,
    recv_pool: Arc<BufferPool>,
    session_by_id: HashMap<[u8; 8], NodeId>,
    endpoint_to_node: HashMap<LinkEndpoint, NodeId>,
    pending_out: HashMap<LinkEndpoint, Initiator>,
    pending_in: HashMap<LinkEndpoint, Responder>,
    lsdb: LinkStateDb,
    routes: RouteTable,
    lsa_seq: u64,
    next_keepalive: Instant,
    discovery: DiscoveryState,
    nat: NatDiagnostics,
    overlay_ports: HashSet<u16>,
    overlay_peers: HashSet<(u16, SocketAddr)>,
    acl_dropped_inbound: u64,
    acl_dropped_outbound: u64,
    handshake_dropped: u64,
    e2e_out: HashMap<NodeId, Initiator>,
    e2e_in: HashMap<NodeId, Responder>,
    e2e_channels: HashMap<NodeId, E2eSession>,
    e2e_queue: HashMap<NodeId, E2eQueue>,
    e2e_forwarded: u64,
    e2e_dropped: u64,
    e2e_recv_buffer: Vec<u8>,
    traffic: TrafficSnapshot,
    relay_tx_shaper: ShaperQueue<PendingRelayTx>,
    relay_rx_shaper: ShaperQueue<PendingRelayRx>,
    flood_seen: HashMap<(NodeId, [u8; 8]), Instant>,
    l2_fdb: ForwardingDb,
    l2_seen: HashMap<(NodeId, [u8; 8]), Instant>,
    known_peers: HashMap<NodeId, KnownPeer>,
    peer_exchange_seen: HashMap<NodeId, Instant>,
    known_quic_endpoints: HashMap<NodeId, KnownQuicEndpoint>,
    peer_quic_exchange_seen: HashMap<NodeId, Instant>,
    peer_directory_generation: u64,
    tcp_direct_connections: HashSet<SocketAddr>,
    tcp_direct_rx_frames: u64,
    tcp_direct_tx_frames: u64,
    revocation: Option<VerifiedRevocationList>,
    revoked: HashSet<NodeId>,
    revocation_generation: u64,
    local_lan_addr: Option<SocketAddr>,
    extra_local_addrs: Vec<SocketAddr>,
    bound_port: u16,
    local_record_seq: u64,
    local_quic_record_seq: u64,
    next_lan_beacon: Option<Instant>,
    next_peer_exchange: Option<Instant>,
    next_peer_quic_exchange: Option<Instant>,
    wireguard_snapshot: Option<WireGuardSnapshot>,
    upnp_snapshot: Option<crate::upnp::UpnpSnapshot>,
    upnp_mapping: Option<SocketAddr>,
}

#[derive(Clone)]
struct KnownPeer {
    record: SignedPeerRecord,
    learned_at: Instant,
    observed: Vec<SocketAddr>,
}

#[derive(Clone)]
struct KnownQuicEndpoint {
    record: SignedPeerQuicRecord,
    learned_at: Instant,
}

#[derive(Default)]
struct E2eQueue {
    packets: VecDeque<(IpAddr, Vec<u8>, Instant)>,
    bytes: usize,
}

impl E2eQueue {
    fn prune(&mut self, now: Instant) {
        while self
            .packets
            .front()
            .is_some_and(|(_, _, queued)| {
                now.saturating_duration_since(*queued) > E2E_QUEUE_TTL
            })
        {
            if let Some((_, packet, _)) = self.packets.pop_front() {
                self.bytes = self.bytes.saturating_sub(packet.len());
            }
        }
    }

    fn push(
        &mut self,
        now: Instant,
        destination: IpAddr,
        packet: Vec<u8>,
    ) -> bool {
        self.prune(now);
        if packet.len() > E2E_QUEUE_BYTES {
            return false;
        }
        while self.packets.len() >= E2E_QUEUE_PACKETS
            || self.bytes.saturating_add(packet.len()) > E2E_QUEUE_BYTES
        {
            let Some((_, old, _)) = self.packets.pop_front() else {
                break;
            };
            self.bytes = self.bytes.saturating_sub(old.len());
        }
        self.bytes += packet.len();
        self.packets.push_back((destination, packet, now));
        true
    }
}

fn random_nonce8() -> [u8; 8] {
    let mut nonce = [0u8; 8];
    let mut rng = rand::rngs::OsRng;
    rng.fill_bytes(&mut nonce);
    nonce
}

fn nat_actions(sends: Vec<NatSend>) -> Vec<Action> {
    sends
        .into_iter()
        .map(|send| Action::Send {
            to: send.to,
            data: send.data,
        })
        .collect()
}

fn is_overlay_data_frame(msg_type: u8, payload: &[u8]) -> bool {
    match msg_type {
        msg_type::DATA | msg_type::FLOOD | msg_type::ETH_FRAME => true,
        msg_type::E2E => E2eEnvelope::decode_header(payload)
            .is_ok_and(|header| header.kind == E2eKind::Data),
        _ => false,
    }
}

fn encode_flood(
    origin: NodeId,
    message_id: [u8; 8],
    ttl: u8,
    packet: &[u8],
) -> Option<Vec<u8>> {
    let total = FLOOD_HEADER_LEN.checked_add(packet.len())?;
    if ttl == 0 || total > MAX_FRAME_PAYLOAD {
        return None;
    }
    let mut payload = Vec::with_capacity(total);
    payload.extend_from_slice(origin.as_bytes());
    payload.extend_from_slice(&message_id);
    payload.push(ttl);
    payload.push(0);
    payload.extend_from_slice(packet);
    Some(payload)
}

fn decode_flood(
    payload: &[u8],
) -> Option<(NodeId, [u8; 8], u8, &[u8])> {
    if payload.len() <= FLOOD_HEADER_LEN {
        return None;
    }
    let mut origin = [0u8; 16];
    origin.copy_from_slice(&payload[..16]);
    let mut message_id = [0u8; 8];
    message_id.copy_from_slice(&payload[16..24]);
    Some((
        NodeId(origin),
        message_id,
        payload[24],
        &payload[FLOOD_HEADER_LEN..],
    ))
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

fn encode_keyed_beacon(
    key: &[u8; 32],
    magic: [u8; 4],
    version: u8,
    payload: &[u8],
    max_payload: usize,
) -> Option<Vec<u8>> {
    if payload.len() > max_payload {
        return None;
    }
    let mut authenticated = Vec::with_capacity(5 + payload.len());
    authenticated.extend_from_slice(&magic);
    authenticated.push(version);
    authenticated.extend_from_slice(payload);
    let mac = blake3::keyed_hash(key, &authenticated);
    let mut out =
        Vec::with_capacity(4 + 1 + LAN_BEACON_MAC_LEN + payload.len());
    out.extend_from_slice(&authenticated[..5]);
    out.extend_from_slice(&mac.as_bytes()[..LAN_BEACON_MAC_LEN]);
    out.extend_from_slice(&authenticated[5..]);
    Some(out)
}

fn decode_keyed_beacon<'a>(
    key: &[u8; 32],
    magic: [u8; 4],
    version: u8,
    data: &'a [u8],
    max_payload: usize,
) -> Option<&'a [u8]> {
    let header = 4 + 1 + LAN_BEACON_MAC_LEN;
    if data.len() <= header
        || data.len() - header > max_payload
        || data[..4] != magic
        || data[4] != version
    {
        return None;
    }
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(&data[..5]);
    hasher.update(&data[header..]);
    let expected = hasher.finalize();
    if !constant_time_eq(
        &data[5..header],
        &expected.as_bytes()[..LAN_BEACON_MAC_LEN],
    ) {
        return None;
    }
    Some(&data[header..])
}

fn encode_lan_beacon(
    key: &[u8; 32],
    record: &SignedPeerRecord,
) -> Option<Vec<u8>> {
    encode_keyed_beacon(
        key,
        LAN_BEACON_MAGIC,
        LAN_BEACON_VERSION,
        &record.encode(),
        MAX_PEER_RECORD_WIRE_LEN,
    )
}

fn decode_lan_beacon(
    key: &[u8; 32],
    data: &[u8],
) -> Option<SignedPeerRecord> {
    let payload = decode_keyed_beacon(
        key,
        LAN_BEACON_MAGIC,
        LAN_BEACON_VERSION,
        data,
        MAX_PEER_RECORD_WIRE_LEN,
    )?;
    SignedPeerRecord::decode(payload).ok()
}

fn encode_quic_lan_beacon(
    key: &[u8; 32],
    record: &SignedPeerQuicRecord,
) -> Option<Vec<u8>> {
    encode_keyed_beacon(
        key,
        QUIC_LAN_BEACON_MAGIC,
        QUIC_LAN_BEACON_VERSION,
        &record.encode(),
        MAX_PEER_QUIC_RECORD_WIRE_LEN,
    )
}

fn decode_quic_lan_beacon(
    key: &[u8; 32],
    data: &[u8],
) -> Option<SignedPeerQuicRecord> {
    let payload = decode_keyed_beacon(
        key,
        QUIC_LAN_BEACON_MAGIC,
        QUIC_LAN_BEACON_VERSION,
        data,
        MAX_PEER_QUIC_RECORD_WIRE_LEN,
    )?;
    SignedPeerQuicRecord::decode(payload).ok()
}

fn encode_peer_exchange(records: &[SignedPeerRecord]) -> Option<Vec<u8>> {
    if records.is_empty() || records.len() > MAX_PEER_EXCHANGE_RECORDS {
        return None;
    }
    let mut out = Vec::new();
    out.extend_from_slice(&(records.len() as u16).to_be_bytes());
    for record in records {
        let encoded = record.encode();
        if encoded.len() > MAX_PEER_RECORD_WIRE_LEN {
            return None;
        }
        out.extend_from_slice(&(encoded.len() as u16).to_be_bytes());
        out.extend_from_slice(&encoded);
    }
    (out.len() <= MAX_FRAME_PAYLOAD).then_some(out)
}

fn decode_peer_exchange(
    payload: &[u8],
) -> Option<(Vec<SignedPeerRecord>, usize)> {
    if payload.len() < 2 {
        return None;
    }
    let count = usize::from(u16::from_be_bytes([payload[0], payload[1]]));
    if count == 0 || count > MAX_PEER_EXCHANGE_RECORDS {
        return None;
    }
    let mut offset = 2usize;
    let mut records = Vec::with_capacity(count);
    let mut bytes = 0usize;
    for _ in 0..count {
        if payload.len().saturating_sub(offset) < 2 {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([
            payload[offset],
            payload[offset + 1],
        ]));
        offset += 2;
        if len == 0
            || len > MAX_PEER_RECORD_WIRE_LEN
            || payload.len().saturating_sub(offset) < len
        {
            return None;
        }
        let record = SignedPeerRecord::decode(&payload[offset..offset + len])
            .ok()?;
        offset += len;
        bytes += len;
        records.push(record);
    }
    (offset == payload.len()).then_some((records, bytes))
}

fn encode_peer_quic_exchange(
    records: &[SignedPeerQuicRecord],
) -> Option<Vec<u8>> {
    if records.is_empty() || records.len() > MAX_PEER_EXCHANGE_RECORDS {
        return None;
    }
    let mut out = Vec::new();
    out.extend_from_slice(&(records.len() as u16).to_be_bytes());
    for record in records {
        let encoded = record.encode();
        if encoded.len() > MAX_PEER_QUIC_RECORD_WIRE_LEN {
            return None;
        }
        out.extend_from_slice(&(encoded.len() as u16).to_be_bytes());
        out.extend_from_slice(&encoded);
    }
    (out.len() <= MAX_FRAME_PAYLOAD).then_some(out)
}

fn decode_peer_quic_exchange(
    payload: &[u8],
) -> Option<(Vec<SignedPeerQuicRecord>, usize)> {
    if payload.len() < 2 {
        return None;
    }
    let count = usize::from(u16::from_be_bytes([payload[0], payload[1]]));
    if count == 0 || count > MAX_PEER_EXCHANGE_RECORDS {
        return None;
    }
    let mut offset = 2usize;
    let mut records = Vec::with_capacity(count);
    let mut bytes = 0usize;
    for _ in 0..count {
        if payload.len().saturating_sub(offset) < 2 {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([
            payload[offset],
            payload[offset + 1],
        ]));
        offset += 2;
        if len == 0
            || len > MAX_PEER_QUIC_RECORD_WIRE_LEN
            || payload.len().saturating_sub(offset) < len
        {
            return None;
        }
        let record = SignedPeerQuicRecord::decode(&payload[offset..offset + len])
            .ok()?;
        offset += len;
        bytes += len;
        records.push(record);
    }
    (offset == payload.len()).then_some((records, bytes))
}

fn e2e_flow_hash(envelope: &E2eHeader) -> u64 {
    let mut hasher = DefaultHasher::new();
    envelope.src.hash(&mut hasher);
    envelope.dst.hash(&mut hasher);
    envelope.destination.hash(&mut hasher);
    hasher.finish()
}

fn initial_lsa_sequence() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_micros() as u64)
        .unwrap_or(1)
        .max(1)
}

impl NodeState {
    pub fn new(config: NodeConfig, now: Instant) -> Self {
        let handshake_cfg = config.handshake_config();
        let overlay_handshake_cfg = config.overlay_handshake_config();
        let local_id = config.identity.node_id();
        let network_id = config.network_id();
        let discovery = DiscoveryState::new(&config, now);
        let nat = NatDiagnostics::new(&config, now);
        let shaping_enabled = !config.p2p;
        let relay_tx_kbps = if shaping_enabled {
            config.relay_tx_rate_kbps
        } else {
            0
        };
        let relay_rx_kbps = if shaping_enabled {
            config.relay_rx_rate_kbps
        } else {
            0
        };
        let minimum_burst = (config.mtu as u64).saturating_mul(2);
        let relay_tx_rate = kbps_to_bytes_per_sec(relay_tx_kbps);
        let relay_rx_rate = kbps_to_bytes_per_sec(relay_rx_kbps);
        let traffic = TrafficSnapshot {
            p2p: config.p2p,
            relay_tx_rate_kbps: relay_tx_kbps,
            relay_rx_rate_kbps: relay_rx_kbps,
            ..TrafficSnapshot::default()
        };
        let shaper_queue = ShaperQueueConfig {
            max_packets: RELAY_SHAPER_QUEUE_PACKETS,
            max_bytes: RELAY_SHAPER_QUEUE_BYTES,
            max_delay: RELAY_SHAPER_QUEUE_DELAY,
        };
        let next_lan_beacon =
            (config.discovery.lan_discovery && config.p2p).then_some(now);
        let next_peer_exchange = (config.discovery.peer_exchange
            && !config.discovery.peer_exchange_interval.is_zero())
        .then(|| now + config.discovery.peer_exchange_interval);
        let next_peer_quic_exchange = (config.p2p
            && config.peer_quic.enabled()
            && !config.discovery.peer_exchange_interval.is_zero())
        .then(|| now + config.discovery.peer_exchange_interval);
        let revocation = config.revocation.clone();
        let revoked = revocation
            .as_ref()
            .map(|list| list.revoked().iter().copied().collect())
            .unwrap_or_default();
        let upnp_snapshot =
            Some(crate::upnp::UpnpSnapshot::pending(
                config.p2p && config.upnp,
                0,
            ));
        let mut state = Self {
            config,
            handshake_cfg,
            overlay_handshake_cfg,
            local_id,
            network_id,
            started: now,
            sessions: HashMap::new(),
            recv_pool: BufferPool::new(RECV_BUFFER_POOL),
            session_by_id: HashMap::new(),
            endpoint_to_node: HashMap::new(),
            pending_out: HashMap::new(),
            pending_in: HashMap::new(),
            lsdb: LinkStateDb::new(),
            routes: RouteTable::default(),
            lsa_seq: initial_lsa_sequence(),
            next_keepalive: now + PING_INTERVAL,
            discovery,
            nat,
            overlay_ports: HashSet::new(),
            overlay_peers: HashSet::new(),
            acl_dropped_inbound: 0,
            acl_dropped_outbound: 0,
            handshake_dropped: 0,
            e2e_out: HashMap::new(),
            e2e_in: HashMap::new(),
            e2e_channels: HashMap::new(),
            e2e_queue: HashMap::new(),
            e2e_forwarded: 0,
            e2e_dropped: 0,
            e2e_recv_buffer: Vec::new(),
            traffic,
            relay_tx_shaper: ShaperQueue::new(
                relay_tx_rate,
                relay_tx_rate.max(minimum_burst),
                now,
                shaper_queue,
            ),
            relay_rx_shaper: ShaperQueue::new(
                relay_rx_rate,
                relay_rx_rate.max(minimum_burst),
                now,
                shaper_queue,
            ),
            flood_seen: HashMap::new(),
            l2_fdb: ForwardingDb::new(FdbConfig::default()),
            l2_seen: HashMap::new(),
            known_peers: HashMap::new(),
            peer_exchange_seen: HashMap::new(),
            known_quic_endpoints: HashMap::new(),
            peer_quic_exchange_seen: HashMap::new(),
            peer_directory_generation: 0,
            tcp_direct_connections: HashSet::new(),
            tcp_direct_rx_frames: 0,
            tcp_direct_tx_frames: 0,
            revocation,
            revoked,
            revocation_generation: 0,
            local_lan_addr: None,
            extra_local_addrs: Vec::new(),
            bound_port: 0,
            local_record_seq: initial_lsa_sequence(),
            local_quic_record_seq: initial_lsa_sequence(),
            next_lan_beacon,
            next_peer_exchange,
            next_peer_quic_exchange,
            wireguard_snapshot: None,
            upnp_snapshot,
            upnp_mapping: None,
        };
        state.rebuild_local_lsa(now, false);
        state
    }

    pub fn set_bound_port(&mut self, port: u16, now: Instant) {
        self.bound_port = port;
        self.nat.set_bound_port(port, now);
        if let Some(snapshot) = &mut self.upnp_snapshot {
            snapshot.internal_port = port;
        }
    }

    pub fn set_local_lan_addr(&mut self, address: Option<SocketAddr>) {
        self.local_lan_addr = address;
    }

    pub fn set_local_extra_addrs(&mut self, addresses: Vec<SocketAddr>) {
        self.extra_local_addrs = addresses;
    }

    pub fn set_wireguard_snapshot(&mut self, snapshot: WireGuardSnapshot) {
        self.wireguard_snapshot = Some(snapshot);
    }

    pub fn set_upnp_snapshot(&mut self, snapshot: crate::upnp::UpnpSnapshot) {
        self.upnp_snapshot = Some(snapshot);
    }

    pub fn set_upnp_mapping(&mut self, mapping: Option<SocketAddr>) {
        self.upnp_mapping = mapping;
    }

    pub fn upnp_enabled(&self) -> bool {
        self.config.p2p && self.config.upnp
    }

    pub fn upnp_gateway(&self) -> Option<Ipv4Addr> {
        self.config.upnp_gateway
    }

    pub fn local_lan_addr(&self) -> Option<SocketAddr> {
        self.local_lan_addr
    }

    pub fn bound_port(&self) -> u16 {
        self.bound_port
    }

    pub fn tcp_punch_enabled(&self) -> bool {
        self.config.p2p
            && self.config.tcp_punch
            && self.config.role != NodeRole::Service
    }

    pub fn known_peer_count(&self) -> usize {
        self.known_peers.len()
    }

    pub fn known_peer_candidates(&self, node_id: NodeId) -> Vec<SocketAddr> {
        self.known_peers
            .get(&node_id)
            .map(|peer| Self::peer_addresses(&peer.record, &peer.observed))
            .unwrap_or_default()
    }

    fn usable_candidate(addr: SocketAddr) -> bool {
        !addr.ip().is_unspecified()
            && !addr.ip().is_multicast()
            && addr.port() != 0
    }

    fn peer_addresses(
        record: &SignedPeerRecord,
        observed: &[SocketAddr],
    ) -> Vec<SocketAddr> {
        let mut addresses = Vec::new();
        for addr in observed {
            if Self::usable_candidate(*addr) && !addresses.contains(addr) {
                addresses.push(*addr);
            }
        }
        let mut candidates: Vec<Candidate> = record
            .record
            .candidates
            .iter()
            .filter(|candidate| {
                matches!(
                    candidate.kind,
                    CandidateKind::Host
                        | CandidateKind::ServerReflexive
                        | CandidateKind::PeerReflexive
                ) && Self::usable_candidate(candidate.addr)
            })
            .cloned()
            .collect();
        candidates.sort_by_key(|candidate| std::cmp::Reverse(candidate.priority()));
        for candidate in candidates {
            if !addresses.contains(&candidate.addr) {
                addresses.push(candidate.addr);
            }
        }
        addresses
    }

    fn local_signed_record(&mut self, _now: Instant) -> Option<SignedPeerRecord> {
        if !self.config.discovery.peer_exchange
            && !self.config.discovery.lan_discovery
        {
            return None;
        }
        let mut candidates = Vec::new();
        {
            let mut push = |kind: CandidateKind, addr: SocketAddr| {
                if candidates.len() < MAX_CANDIDATES_PER_RECORD
                    && Self::usable_candidate(addr)
                    && !candidates.iter().any(|existing: &Candidate| {
                        existing.addr == addr
                    })
                {
                    candidates.push(Candidate::new(kind, addr));
                }
            };
            for addr in &self.config.advertised_addrs {
                push(CandidateKind::Host, *addr);
            }
            if let Some(addr) = self.local_lan_addr {
                push(CandidateKind::Host, addr);
            }
            for addr in &self.extra_local_addrs {
                push(CandidateKind::Host, *addr);
            }
            let port = if self.bound_port != 0 {
                self.bound_port
            } else {
                self.config.listen.port()
            };
            if port != 0 && !self.config.listen.ip().is_unspecified() {
                push(
                    CandidateKind::Host,
                    SocketAddr::new(self.config.listen.ip(), port),
                );
            }
            for address in [
                self.upnp_mapping,
                self.nat.external_mapping(),
            ]
            .into_iter()
            .flatten()
            {
                push(CandidateKind::ServerReflexive, address);
            }
        }
        self.local_record_seq = self.local_record_seq.saturating_add(1);
        PeerRecord {
            network_id: self.network_id,
            node_id: self.local_id,
            ed25519_public: self.config.identity.ed25519_public(),
            seq: self.local_record_seq,
            ttl_secs: self
                .config
                .discovery
                .record_ttl_secs
                .clamp(5, 600),
            candidates,
        }
        .sign(&self.config.identity)
        .ok()
    }

    fn local_quic_endpoints(&self) -> Vec<SocketAddr> {
        let Some(listen) = self.config.peer_quic.listen.filter(|listen| {
            self.config.peer_quic.server_identity.is_some()
                && listen.port() != 0
        }) else {
            return Vec::new();
        };
        let mut endpoints = Vec::new();
        let mut push = |addr: SocketAddr| {
            if endpoints.len() < MAX_QUIC_ENDPOINTS_PER_RECORD
                && Self::usable_candidate(addr)
                && !endpoints.contains(&addr)
            {
                endpoints.push(addr);
            }
        };
        if listen.ip().is_unspecified() {
            for addr in &self.config.advertised_addrs {
                push(SocketAddr::new(addr.ip(), listen.port()));
            }
            if let Some(addr) = self.local_lan_addr {
                push(SocketAddr::new(addr.ip(), listen.port()));
            }
            for addr in &self.extra_local_addrs {
                push(SocketAddr::new(addr.ip(), listen.port()));
            }
            let port = if self.bound_port != 0 {
                self.bound_port
            } else {
                self.config.listen.port()
            };
            if port != 0 && !self.config.listen.ip().is_unspecified() {
                push(SocketAddr::new(
                    self.config.listen.ip(),
                    listen.port(),
                ));
            }
        } else {
            push(listen);
        }
        endpoints
    }

    fn local_signed_quic_record(
        &mut self,
    ) -> Option<SignedPeerQuicRecord> {
        let endpoints = self.local_quic_endpoints();
        if endpoints.is_empty() {
            return None;
        }
        self.local_quic_record_seq =
            self.local_quic_record_seq.saturating_add(1);
        PeerQuicRecord {
            network_id: self.network_id,
            node_id: self.local_id,
            ed25519_public: self.config.identity.ed25519_public(),
            seq: self.local_quic_record_seq,
            ttl_secs: self
                .config
                .discovery
                .record_ttl_secs
                .clamp(5, 600),
            endpoints,
        }
        .sign(&self.config.identity)
        .ok()
    }

    fn ingest_quic_record(
        &mut self,
        now: Instant,
        record: SignedPeerQuicRecord,
    ) -> bool {
        if record.verify().is_err()
            || record.record.network_id != self.network_id
            || record.record.node_id == self.local_id
            || record.record.ttl_secs == 0
        {
            return false;
        }
        let node_id = record.record.node_id;
        if self.revoked.contains(&node_id) {
            return false;
        }
        if let Some(existing) = self.known_quic_endpoints.get(&node_id) {
            if record.record.seq <= existing.record.record.seq {
                return false;
            }
        }
        self.known_quic_endpoints.retain(|_, peer| {
            now.saturating_duration_since(peer.learned_at)
                < Duration::from_secs(u64::from(peer.record.record.ttl_secs))
        });
        if !self.known_quic_endpoints.contains_key(&node_id)
            && self.known_quic_endpoints.len()
                >= self.config.discovery.max_peers.min(MAX_PEER_RECORDS)
        {
            return false;
        }
        self.known_quic_endpoints.insert(
            node_id,
            KnownQuicEndpoint {
                record,
                learned_at: now,
            },
        );
        self.peer_directory_generation =
            self.peer_directory_generation.saturating_add(1);
        true
    }

    fn ingest_known_peer(
        &mut self,
        now: Instant,
        record: SignedPeerRecord,
        observed: Vec<SocketAddr>,
    ) -> Vec<SocketAddr> {
        if record.verify().is_err()
            || record.record.network_id != self.network_id
            || record.record.node_id == self.local_id
            || record.record.ttl_secs == 0
        {
            return Vec::new();
        }
        let node_id = record.record.node_id;
        if self.revoked.contains(&node_id) {
            return Vec::new();
        }
        if let Some(existing) = self.known_peers.get_mut(&node_id) {
            if record.record.seq < existing.record.record.seq {
                return Vec::new();
            }
            if record.record.seq == existing.record.record.seq {
                for addr in observed {
                    if Self::usable_candidate(addr)
                        && !existing.observed.contains(&addr)
                    {
                        existing.observed.push(addr);
                    }
                }
                return Vec::new();
            }
        } else if self.known_peers.len() >= self.config.discovery.max_peers.min(MAX_PEER_RECORDS)
        {
            return Vec::new();
        }
        self.peer_directory_generation =
            self.peer_directory_generation.saturating_add(1);
        let mut merged = Vec::new();
        if let Some(previous) = self.known_peers.remove(&node_id) {
            merged.extend(previous.observed);
        }
        for addr in observed {
            if Self::usable_candidate(addr) && !merged.contains(&addr) {
                merged.push(addr);
            }
        }
        let addresses = Self::peer_addresses(&record, &merged);
        self.known_peers.insert(
            node_id,
            KnownPeer {
                record,
                learned_at: now,
                observed: merged,
            },
        );
        addresses
    }

    pub fn peer_directory_generation(&self) -> u64 {
        self.peer_directory_generation
    }

    pub fn peer_quic_mappings(
        &self,
        now: Instant,
    ) -> Vec<(NodeId, Vec<SocketAddr>, Instant)> {
        let mut peers: Vec<_> = self.known_quic_endpoints.iter().collect();
        peers.sort_by_key(|(node_id, _)| **node_id);
        let mut mappings = Vec::new();
        let mut tracked = 0usize;
        for (node_id, peer) in peers {
            if peer.record.record.ttl_secs == 0 {
                continue;
            }
            let ttl =
                Duration::from_secs(u64::from(peer.record.record.ttl_secs));
            if now.saturating_duration_since(peer.learned_at) >= ttl {
                continue;
            }
            let mut addresses: Vec<SocketAddr> = peer
                .record
                .record
                .endpoints
                .iter()
                .copied()
                .filter(|address| Self::usable_candidate(*address))
                .collect();
            addresses.sort();
            addresses.dedup();
            if addresses.is_empty() {
                continue;
            }
            let remaining = MAX_PEER_QUIC_ROUTES.saturating_sub(tracked);
            if remaining == 0 {
                break;
            }
            addresses.truncate(remaining);
            tracked += addresses.len();
            mappings.push((
                *node_id,
                addresses,
                peer.learned_at + ttl,
            ));
        }
        mappings
    }

    fn dial_peer_candidates(
        &mut self,
        now: Instant,
        node_id: NodeId,
        mut addresses: Vec<SocketAddr>,
    ) -> Vec<Action> {
        if !self.config.p2p || self.revoked.contains(&node_id) {
            return Vec::new();
        }
        addresses.retain(|addr| *addr != self.config.listen);
        addresses.truncate(MAX_CANDIDATES_TO_DIAL);
        let mut actions = Vec::new();
        for addr in addresses {
            let endpoint = LinkEndpoint::Direct(addr);
            if self.sessions.contains_key(&node_id) {
                if self
                    .sessions
                    .get(&node_id)
                    .is_some_and(|session| {
                        session.path_for_endpoint(endpoint).is_none()
                    })
                {
                    actions.extend(self.add_session_path(
                        node_id, endpoint, now,
                    ));
                }
            } else {
                actions.extend(self.start_handshake(endpoint, now));
            }
        }
        actions
    }

    fn handle_lan_beacon(
        &mut self,
        now: Instant,
        data: &[u8],
        from: SocketAddr,
    ) -> Vec<Action> {
        if !self.config.p2p || !self.config.discovery.lan_discovery {
            return Vec::new();
        }
        let Some(record) = self
            .config
            .network_keys()
            .iter()
            .find_map(|key| decode_lan_beacon(key, data))
        else {
            return Vec::new();
        };
        if record.verify().is_err()
            || record.record.network_id != self.network_id
            || record.record.node_id == self.local_id
        {
            return Vec::new();
        }
        let node_id = record.record.node_id;
        let addresses = self.ingest_known_peer(
            now,
            record,
            Self::usable_candidate(from).then_some(from).into_iter().collect(),
        );
        self.dial_peer_candidates(now, node_id, addresses)
    }

    fn handle_quic_lan_beacon(
        &mut self,
        now: Instant,
        data: &[u8],
        _from: SocketAddr,
    ) -> Vec<Action> {
        if !self.config.p2p
            || !self.config.discovery.lan_discovery
            || !self.config.peer_quic.enabled()
        {
            return Vec::new();
        }
        let Some(record) = self
            .config
            .network_keys()
            .iter()
            .find_map(|key| decode_quic_lan_beacon(key, data))
        else {
            return Vec::new();
        };
        self.ingest_quic_record(now, record);
        Vec::new()
    }

    fn handle_peer_exchange(
        &mut self,
        now: Instant,
        from_node: NodeId,
        payload: &[u8],
    ) -> Vec<Action> {
        if !self.config.p2p || !self.config.discovery.peer_exchange {
            return Vec::new();
        }
        let capable = self.sessions.get(&from_node).is_some_and(|session| {
            session
                .negotiated
                .capabilities
                .contains(Capabilities::PEER_EXCHANGE)
        });
        if !capable {
            return Vec::new();
        }
        if self
            .peer_exchange_seen
            .get(&from_node)
            .is_some_and(|seen| {
                now.saturating_duration_since(*seen) < PEER_EXCHANGE_MIN_GAP
            })
        {
            return Vec::new();
        }
        if self.peer_exchange_seen.len() >= MAX_PEER_RECORDS {
            self.peer_exchange_seen.retain(|_, seen| {
                now.saturating_duration_since(*seen) < PEER_EXCHANGE_MIN_GAP
            });
        }
        self.peer_exchange_seen.insert(from_node, now);
        let Some((records, _bytes)) = decode_peer_exchange(payload) else {
            return Vec::new();
        };
        let mut actions = Vec::new();
        for record in records {
            if record.verify().is_err()
                || record.record.network_id != self.network_id
                || record.record.ttl_secs == 0
            {
                continue;
            }
            let node_id = record.record.node_id;
            let addresses = self.ingest_known_peer(now, record, Vec::new());
            actions.extend(self.dial_peer_candidates(
                now,
                node_id,
                addresses,
            ));
        }
        actions
    }

    fn handle_peer_quic_exchange(
        &mut self,
        now: Instant,
        from_node: NodeId,
        payload: &[u8],
    ) -> Vec<Action> {
        if !self.config.p2p || !self.config.peer_quic.enabled() {
            return Vec::new();
        }
        let capable = self.sessions.get(&from_node).is_some_and(|session| {
            session
                .negotiated
                .capabilities
                .contains(Capabilities::PEER_QUIC_EXCHANGE)
        });
        if !capable {
            return Vec::new();
        }
        if self
            .peer_quic_exchange_seen
            .get(&from_node)
            .is_some_and(|seen| {
                now.saturating_duration_since(*seen) < PEER_EXCHANGE_MIN_GAP
            })
        {
            return Vec::new();
        }
        if self.peer_quic_exchange_seen.len() >= MAX_PEER_RECORDS {
            self.peer_quic_exchange_seen.retain(|_, seen| {
                now.saturating_duration_since(*seen) < PEER_EXCHANGE_MIN_GAP
            });
        }
        self.peer_quic_exchange_seen.insert(from_node, now);
        let Some((records, _bytes)) =
            decode_peer_quic_exchange(payload)
        else {
            return Vec::new();
        };
        for record in records {
            self.ingest_quic_record(now, record);
        }
        Vec::new()
    }

    fn directory_records(&mut self, now: Instant) -> Vec<SignedPeerRecord> {
        let mut records = Vec::new();
        if let Some(local) = self.local_signed_record(now) {
            records.push(local);
        }
        let mut peers: Vec<(NodeId, SignedPeerRecord)> = self
            .known_peers
            .iter()
            .filter_map(|(node_id, peer)| {
                if self.revoked.contains(node_id) {
                    return None;
                }
                let ttl = Duration::from_secs(u64::from(
                    peer.record.record.ttl_secs,
                ));
                (now.saturating_duration_since(peer.learned_at) < ttl)
                    .then(|| (*node_id, peer.record.clone()))
            })
            .collect();
        peers.sort_by_key(|(node_id, _)| *node_id);
        for (_, record) in peers {
            records.push(record);
            if records.len() >= MAX_PEER_EXCHANGE_RECORDS {
                break;
            }
        }
        records
    }

    fn send_peer_exchange_to(
        &mut self,
        now: Instant,
        peer: NodeId,
        records: &[SignedPeerRecord],
    ) -> Vec<Action> {
        if records.is_empty()
            || !self.config.discovery.peer_exchange
            || !self.sessions.get(&peer).is_some_and(|session| {
                session
                    .negotiated
                    .capabilities
                    .contains(Capabilities::PEER_EXCHANGE)
            })
        {
            return Vec::new();
        }
        let filtered: Vec<SignedPeerRecord> = records
            .iter()
            .filter(|record| record.record.node_id != peer)
            .take(MAX_PEER_EXCHANGE_RECORDS)
            .cloned()
            .collect();
        let Some(payload) = encode_peer_exchange(&filtered) else {
            return Vec::new();
        };
        self.send_frame_to(
            now,
            peer,
            &Frame::new(msg_type::PEER_EXCHANGE, payload),
        )
        .into_iter()
        .collect()
    }

    fn directory_quic_records(
        &mut self,
        now: Instant,
    ) -> Vec<SignedPeerQuicRecord> {
        let mut records = Vec::new();
        if let Some(local) = self.local_signed_quic_record() {
            records.push(local);
        }
        let mut peers: Vec<(NodeId, SignedPeerQuicRecord)> = self
            .known_quic_endpoints
            .iter()
            .filter_map(|(node_id, peer)| {
                if self.revoked.contains(node_id) {
                    return None;
                }
                let ttl = Duration::from_secs(u64::from(
                    peer.record.record.ttl_secs,
                ));
                (now.saturating_duration_since(peer.learned_at) < ttl)
                    .then(|| (*node_id, peer.record.clone()))
            })
            .collect();
        peers.sort_by_key(|(node_id, _)| *node_id);
        for (_, record) in peers {
            records.push(record);
            if records.len() >= MAX_PEER_EXCHANGE_RECORDS {
                break;
            }
        }
        records
    }

    fn send_peer_quic_exchange_to(
        &mut self,
        now: Instant,
        peer: NodeId,
        records: &[SignedPeerQuicRecord],
    ) -> Vec<Action> {
        if records.is_empty()
            || !self.config.p2p
            || !self.config.peer_quic.enabled()
            || !self.sessions.get(&peer).is_some_and(|session| {
                session
                    .negotiated
                    .capabilities
                    .contains(Capabilities::PEER_QUIC_EXCHANGE)
            })
        {
            return Vec::new();
        }
        let filtered: Vec<SignedPeerQuicRecord> = records
            .iter()
            .filter(|record| record.record.node_id != peer)
            .take(MAX_PEER_EXCHANGE_RECORDS)
            .cloned()
            .collect();
        let Some(payload) = encode_peer_quic_exchange(&filtered) else {
            return Vec::new();
        };
        self.send_frame_to(
            now,
            peer,
            &Frame::new(msg_type::PEER_QUIC_EXCHANGE, payload),
        )
        .into_iter()
        .collect()
    }

    fn drive_peer_quic_exchange(&mut self, now: Instant) -> Vec<Action> {
        if !self.config.p2p
            || !self.config.peer_quic.enabled()
            || self.config.discovery.peer_exchange_interval.is_zero()
        {
            return Vec::new();
        }
        let Some(due) = self.next_peer_quic_exchange else {
            return Vec::new();
        };
        if now < due {
            return Vec::new();
        }
        self.next_peer_quic_exchange = Some(
            now + self.config.discovery.peer_exchange_interval,
        );
        let records = self.directory_quic_records(now);
        if records.is_empty() {
            return Vec::new();
        }
        let peers: Vec<NodeId> = self
            .sessions
            .iter()
            .filter(|(_, session)| {
                session
                    .negotiated
                    .capabilities
                    .contains(Capabilities::PEER_QUIC_EXCHANGE)
            })
            .map(|(node_id, _)| *node_id)
            .collect();
        let mut actions = Vec::new();
        for peer in peers {
            actions.extend(self.send_peer_quic_exchange_to(
                now, peer, &records,
            ));
        }
        actions
    }

    fn drive_lan_beacon(&mut self, now: Instant) -> Vec<Action> {
        if !self.config.p2p
            || !self.config.discovery.lan_discovery
            || self.config.discovery.lan_beacon_interval.is_zero()
        {
            return Vec::new();
        }
        let Some(due) = self.next_lan_beacon else {
            return Vec::new();
        };
        if now < due {
            return Vec::new();
        }
        self.next_lan_beacon =
            Some(now + self.config.discovery.lan_beacon_interval);
        let Some(record) = self.local_signed_record(now) else {
            return Vec::new();
        };
        let quic_record = self
            .config
            .peer_quic
            .enabled()
            .then(|| self.local_signed_quic_record())
            .flatten();
        let mut payloads = Vec::new();
        for key in self.config.network_keys() {
            if let Some(payload) = encode_lan_beacon(&key, &record) {
                payloads.push(payload);
            }
            if let Some(record) = &quic_record {
                if let Some(payload) =
                    encode_quic_lan_beacon(&key, record)
                {
                    payloads.push(payload);
                }
            }
        }
        if payloads.is_empty() {
            return Vec::new();
        }
        let port = if self.bound_port != 0 {
            self.bound_port
        } else {
            self.config.listen.port()
        };
        if port == 0 {
            return Vec::new();
        }
        let targets = [
            SocketAddr::new(IpAddr::V4(LAN_MULTICAST), port),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), port),
        ];
        let mut actions = Vec::with_capacity(targets.len() * payloads.len());
        for to in targets {
            for payload in &payloads {
                actions.push(Action::Send {
                    to,
                    data: payload.clone(),
                });
            }
        }
        actions
    }

    fn drive_peer_exchange(&mut self, now: Instant) -> Vec<Action> {
        if !self.config.discovery.peer_exchange
            || self.config.discovery.peer_exchange_interval.is_zero()
        {
            return Vec::new();
        }
        let Some(due) = self.next_peer_exchange else {
            return Vec::new();
        };
        if now < due {
            return Vec::new();
        }
        self.next_peer_exchange =
            Some(now + self.config.discovery.peer_exchange_interval);
        let records = self.directory_records(now);
        if records.is_empty() {
            return Vec::new();
        }
        let peers: Vec<NodeId> = self
            .sessions
            .iter()
            .filter(|(_, session)| {
                session
                    .negotiated
                    .capabilities
                    .contains(Capabilities::PEER_EXCHANGE)
            })
            .map(|(node_id, _)| *node_id)
            .collect();
        let mut actions = Vec::new();
        for peer in peers {
            actions.extend(self.send_peer_exchange_to(
                now, peer, &records,
            ));
        }
        actions
    }

    fn ingest_discovery_records(&mut self, now: Instant) {
        let records = self.discovery.signed_records();
        for record in records {
            let _ = self.ingest_known_peer(now, record, Vec::new());
        }
    }

    pub fn local_id(&self) -> NodeId {
        self.local_id
    }

    pub fn network_id(&self) -> [u8; 16] {
        self.network_id
    }

    pub fn virtual_ip(&self) -> Ipv4Addr {
        self.config.virtual_ip
    }

    pub fn virtual_ipv6(&self) -> Option<Ipv6Addr> {
        self.config.virtual_ipv6
    }

    pub fn routes(&self) -> &RouteTable {
        &self.routes
    }

    pub fn route_next_hop(
        &self,
        ip: impl Into<IpAddr>,
    ) -> Option<Option<NodeId>> {
        self.routes.next_hop(ip.into())
    }

    pub fn session(&self, node_id: NodeId) -> Option<&PeerSession> {
        self.sessions.get(&node_id)
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn discovered_peer_count(&self) -> usize {
        self.discovery.peer_count()
    }

    pub fn active_punch_count(&self) -> usize {
        self.discovery.active_punch_count()
    }

    pub fn register_overlay_port(&mut self, port: u16) -> bool {
        port != 0 && self.overlay_ports.insert(port)
    }

    pub fn unregister_overlay_port(&mut self, port: u16) {
        self.overlay_ports.remove(&port);
        self.overlay_peers.retain(|(overlay_port, _)| *overlay_port != port);
    }

    /// 在本地虚拟 IP 上发送 UDP 载荷，经现有 LSDB 路由与会话加密转发。
    pub fn handle_overlay_datagram(
        &mut self,
        now: Instant,
        source_port: u16,
        destination: SocketAddr,
        payload: &[u8],
    ) -> Vec<Action> {
        let destination_ip = destination.ip();
        if self.is_local_ip(destination_ip) {
            return Vec::new();
        }
        let header_len = match destination_ip {
            IpAddr::V4(_) => 28,
            IpAddr::V6(_) => 48,
        };
        if source_port == 0 || payload.len() + header_len > self.config.mtu {
            return Vec::new();
        }
        if self.config.role == NodeRole::Service
            && (!self.overlay_ports.contains(&source_port)
                || !self
                    .overlay_peers
                    .contains(&(source_port, destination)))
        {
            return Vec::new();
        }
        let packet = match destination_ip {
            IpAddr::V4(destination_ip) => ip::build_udp_packet(
                self.config.virtual_ip,
                source_port,
                destination_ip,
                destination.port(),
                payload,
            ),
            IpAddr::V6(destination_ip) => {
                let Some(source) = self.config.virtual_ipv6 else {
                    return Vec::new();
                };
                ip::build_udp_packet_v6(
                    source,
                    source_port,
                    destination_ip,
                    destination.port(),
                    payload,
                )
            }
        };
        let Some(packet) = packet else {
            return Vec::new();
        };
        self.handle_ip_packet(now, &packet)
    }

    fn is_local_ip(&self, ip: IpAddr) -> bool {
        ip == IpAddr::V4(self.config.virtual_ip)
            || self
                .config
                .virtual_ipv6
                .is_some_and(|address| ip == IpAddr::V6(address))
    }

    fn is_flood_destination(&self, destination: IpAddr) -> bool {
        match destination {
            IpAddr::V4(address) => {
                let mask = u32::from(self.config.virtual_netmask);
                let subnet_broadcast = Ipv4Addr::from(
                    u32::from(self.config.virtual_ip) | !mask,
                );
                (self.config.broadcast
                    && (address.is_broadcast()
                        || address == subnet_broadcast))
                    || (self.config.multicast && address.is_multicast())
            }
            IpAddr::V6(address) => {
                self.config.multicast && address.is_multicast()
            }
        }
    }

    fn remember_flood(
        &mut self,
        now: Instant,
        key: (NodeId, [u8; 8]),
    ) -> bool {
        if let Some(seen) = self.flood_seen.get(&key).copied() {
            if now.saturating_duration_since(seen) < FLOOD_SEEN_TTL {
                return false;
            }
            self.flood_seen.remove(&key);
        }
        if self.flood_seen.len() >= MAX_FLOOD_SEEN {
            self.flood_seen.retain(|_, seen| {
                now.saturating_duration_since(*seen) < FLOOD_SEEN_TTL
            });
        }
        if self.flood_seen.len() >= MAX_FLOOD_SEEN {
            if let Some(oldest) = self
                .flood_seen
                .iter()
                .min_by_key(|(_, seen)| **seen)
                .map(|(key, _)| *key)
            {
                self.flood_seen.remove(&oldest);
            }
        }
        self.flood_seen.insert(key, now);
        true
    }

    fn originate_flood(&mut self, now: Instant, packet: &[u8]) -> Vec<Action> {
        if self.config.overlay_e2e
            || self.config.role == NodeRole::Service
            || packet.len() > self.config.mtu
        {
            self.traffic.flood_dropped_packets = self
                .traffic
                .flood_dropped_packets
                .saturating_add(1);
            return Vec::new();
        }
        let message_id = random_nonce8();
        let Some(payload) = encode_flood(
            self.local_id,
            message_id,
            self.config.flood_ttl,
            packet,
        ) else {
            self.traffic.flood_dropped_packets = self
                .traffic
                .flood_dropped_packets
                .saturating_add(1);
            return Vec::new();
        };
        self.remember_flood(now, (self.local_id, message_id));
        self.traffic.flood_tx_packets =
            self.traffic.flood_tx_packets.saturating_add(1);
        self.traffic.flood_tx_bytes = self
            .traffic
            .flood_tx_bytes
            .saturating_add(packet.len() as u64);
        let mut peers = self.sessions.keys().copied().collect::<Vec<_>>();
        peers.sort();
        let mut actions = Vec::new();
        for peer in peers {
            if !self.enforce_acl(packet, Direction::Outbound, peer) {
                continue;
            }
            if let Some(action) = self.send_payload_to(
                now,
                peer,
                msg_type::FLOOD,
                &payload,
            ) {
                actions.push(action);
            }
        }
        actions
    }

    fn handle_flood(
        &mut self,
        now: Instant,
        from_node: NodeId,
        payload: &[u8],
    ) -> Vec<Action> {
        let Some((origin, message_id, ttl, packet)) = decode_flood(payload)
        else {
            self.traffic.flood_dropped_packets = self
                .traffic
                .flood_dropped_packets
                .saturating_add(1);
            return Vec::new();
        };
        if self.revoked.contains(&origin) {
            return Vec::new();
        }
        if self.config.overlay_e2e
            || ttl == 0
            || !ip::destination(packet).is_some_and(|destination| {
                self.is_flood_destination(destination)
            })
        {
            self.traffic.flood_dropped_packets = self
                .traffic
                .flood_dropped_packets
                .saturating_add(1);
            return Vec::new();
        }
        if !self.remember_flood(now, (origin, message_id)) {
            self.traffic.flood_duplicate_packets = self
                .traffic
                .flood_duplicate_packets
                .saturating_add(1);
            return Vec::new();
        }
        self.traffic.flood_rx_packets =
            self.traffic.flood_rx_packets.saturating_add(1);
        self.traffic.flood_rx_bytes = self
            .traffic
            .flood_rx_bytes
            .saturating_add(packet.len() as u64);
        if !self.enforce_acl(packet, Direction::Inbound, from_node) {
            self.traffic.flood_dropped_packets = self
                .traffic
                .flood_dropped_packets
                .saturating_add(1);
            return Vec::new();
        }
        let mut actions = Vec::new();
        if self.config.role == NodeRole::Core {
            actions.push(Action::DeliverToTun {
                packet: packet.to_vec(),
            });
        }
        if ttl <= 1 {
            return actions;
        }
        let next_ttl = ttl - 1;
        let Some(forwarded_payload) =
            encode_flood(origin, message_id, next_ttl, packet)
        else {
            self.traffic.flood_dropped_packets = self
                .traffic
                .flood_dropped_packets
                .saturating_add(1);
            return actions;
        };
        let mut targets: Vec<NodeId> = self
            .sessions
            .keys()
            .copied()
            .filter(|peer| {
                *peer != from_node
                    && *peer != self.local_id
                    && *peer != origin
            })
            .collect();
        targets.sort();
        for peer in targets {
            if !self.enforce_acl(packet, Direction::Outbound, peer) {
                continue;
            }
            self.traffic.flood_forwarded_packets = self
                .traffic
                .flood_forwarded_packets
                .saturating_add(1);
            self.traffic.flood_forwarded_bytes = self
                .traffic
                .flood_forwarded_bytes
                .saturating_add(packet.len() as u64);
            if let Some(action) = self.send_payload_to(
                now,
                peer,
                msg_type::FLOOD,
                &forwarded_payload,
            ) {
                actions.push(action);
            }
        }
        actions
    }

    fn l2_frame_limit(&self) -> usize {
        self.config.mtu.saturating_sub(22).max(576)
    }

    fn remember_l2(&mut self, now: Instant, key: (NodeId, [u8; 8])) -> bool {
        if let Some(seen) = self.l2_seen.get(&key).copied() {
            if now.saturating_duration_since(seen) < FLOOD_SEEN_TTL {
                return false;
            }
            self.l2_seen.remove(&key);
        }
        if self.l2_seen.len() >= MAX_L2_SEEN {
            self.l2_seen.retain(|_, seen| {
                now.saturating_duration_since(*seen) < FLOOD_SEEN_TTL
            });
        }
        if self.l2_seen.len() >= MAX_L2_SEEN {
            if let Some(oldest) = self
                .l2_seen
                .iter()
                .min_by_key(|(_, seen)| **seen)
                .map(|(key, _)| *key)
            {
                self.l2_seen.remove(&oldest);
            }
        }
        self.l2_seen.insert(key, now);
        true
    }

    fn l2_acl_allows(
        &mut self,
        frame: &EthernetFrame<'_>,
        direction: Direction,
        peer: NodeId,
    ) -> bool {
        let allowed = match frame.ether_type {
            ETHER_TYPE_IPV4 | ETHER_TYPE_IPV6 => {
                self.enforce_acl(frame.payload, direction, peer)
            }
            _ => {
                if self.config.access_policy.default == AclAction::Allow {
                    true
                } else {
                    match direction {
                        Direction::Inbound => {
                            self.acl_dropped_inbound =
                                self.acl_dropped_inbound.saturating_add(1)
                        }
                        Direction::Outbound => {
                            self.acl_dropped_outbound =
                                self.acl_dropped_outbound.saturating_add(1)
                        }
                    }
                    false
                }
            }
        };
        allowed
    }

    fn l2_flow_hash(frame: &EthernetFrame<'_>) -> u64 {
        let mut hasher = DefaultHasher::new();
        frame.source_key().hash(&mut hasher);
        frame.ether_type.hash(&mut hasher);
        hasher.finish()
    }

    fn l2_capable_session(&self, peer: NodeId) -> bool {
        self.sessions.get(&peer).is_some_and(|session| {
            session
                .negotiated
                .capabilities
                .contains(Capabilities::L2_BRIDGE)
        })
    }

    fn send_l2_to(
        &mut self,
        now: Instant,
        peer: NodeId,
        origin: NodeId,
        message_id: [u8; 8],
        ttl: u8,
        frame: &[u8],
        flow_hash: Option<u64>,
    ) -> Option<Action> {
        if !self.l2_capable_session(peer) {
            return None;
        }
        let payload = encode_flood(origin, message_id, ttl, frame)?;
        self.send_frame_with_flow(
            now,
            peer,
            &Frame::new(msg_type::ETH_FRAME, payload),
            flow_hash,
        )
    }

    /// 本机 TAP/以太网接口发往 BinCore 的完整 Ethernet 帧。
    pub fn handle_ethernet_frame(
        &mut self,
        now: Instant,
        frame_bytes: &[u8],
    ) -> Vec<Action> {
        if !self.config.l2_bridge
            || self.config.overlay_e2e
            || self.config.role == NodeRole::Service
            || frame_bytes.len() > self.l2_frame_limit()
        {
            return Vec::new();
        }
        let Some(frame) = parse_ethernet(frame_bytes) else {
            return Vec::new();
        };
        self.l2_fdb.learn(
            frame.source_key(),
            self.local_id,
            self.local_id,
            now,
        );
        let message_id = random_nonce8();
        let destination = if frame.is_multicast_destination() {
            None
        } else {
            self.l2_fdb.lookup(frame.destination_key(), now)
        };
        if destination == Some(self.local_id) {
            return Vec::new();
        }
        if let Some(peer) = destination {
            if !self.l2_acl_allows(&frame, Direction::Outbound, peer) {
                return Vec::new();
            }
            return self
                .send_l2_to(
                    now,
                    peer,
                    self.local_id,
                    message_id,
                    self.config.flood_ttl,
                    frame_bytes,
                    Some(Self::l2_flow_hash(&frame)),
                )
                .into_iter()
                .collect();
        }
        self.remember_l2(now, (self.local_id, message_id));
        let peers = self.session_ids();
        let mut actions = Vec::new();
        for peer in peers {
            if !self.l2_acl_allows(&frame, Direction::Outbound, peer) {
                continue;
            }
            if let Some(action) = self.send_l2_to(
                now,
                peer,
                self.local_id,
                message_id,
                self.config.flood_ttl,
                frame_bytes,
                None,
            ) {
                actions.push(action);
            }
        }
        actions
    }

    fn handle_ethernet_frame_remote(
        &mut self,
        now: Instant,
        from_node: NodeId,
        payload: &[u8],
    ) -> Vec<Action> {
        if !self.config.l2_bridge
            || self.config.overlay_e2e
            || self.config.role == NodeRole::Service
        {
            return Vec::new();
        }
        let Some((origin, message_id, ttl, frame_bytes)) =
            decode_flood(payload)
        else {
            return Vec::new();
        };
        if self.revoked.contains(&origin) {
            return Vec::new();
        }
        if ttl == 0
            || frame_bytes.len() > self.l2_frame_limit()
            || !self.remember_l2(now, (origin, message_id))
        {
            return Vec::new();
        }
        let Some(frame) = parse_ethernet(frame_bytes) else {
            return Vec::new();
        };
        if self.l2_fdb.lookup(frame.source_key(), now) == Some(self.local_id)
        {
            return Vec::new();
        }
        if !self.l2_acl_allows(&frame, Direction::Inbound, from_node) {
            return Vec::new();
        }
        let learned = self.l2_fdb.learn(
            frame.source_key(),
            from_node,
            self.local_id,
            now,
        );
        if matches!(
            learned,
            bincore_l2::LearnOutcome::RejectedMove
                | bincore_l2::LearnOutcome::RejectedLocalOverride
        ) {
            return Vec::new();
        }
        let destination = if frame.is_multicast_destination() {
            None
        } else {
            self.l2_fdb.lookup(frame.destination_key(), now)
        };
        let mut actions = Vec::new();
        if let Some(peer) = destination {
            if peer != self.local_id {
                if peer != from_node && ttl > 1 {
                    if self.l2_acl_allows(
                        &frame,
                        Direction::Outbound,
                        peer,
                    ) {
                        if let Some(action) = self.send_l2_to(
                            now,
                            peer,
                            origin,
                            message_id,
                            ttl - 1,
                            frame_bytes,
                            Some(Self::l2_flow_hash(&frame)),
                        ) {
                            actions.push(action);
                        }
                    }
                }
                return actions;
            }
            actions.push(Action::DeliverEthernetFrame {
                frame: frame_bytes.to_vec(),
            });
            return actions;
        }
        actions.push(Action::DeliverEthernetFrame {
            frame: frame_bytes.to_vec(),
        });
        if ttl <= 1 {
            return actions;
        }
        let mut targets = self.session_ids();
        targets.retain(|peer| {
            *peer != from_node && *peer != origin && *peer != self.local_id
        });
        for peer in targets {
            if !self.l2_acl_allows(&frame, Direction::Outbound, peer) {
                continue;
            }
            if let Some(action) = self.send_l2_to(
                now,
                peer,
                origin,
                message_id,
                ttl - 1,
                frame_bytes,
                None,
            ) {
                actions.push(action);
            }
        }
        actions
    }

    pub fn session_ids(&self) -> Vec<NodeId> {
        let mut ids: Vec<NodeId> = self.sessions.keys().copied().collect();
        ids.sort();
        ids
    }

    pub fn revoked_nodes(&self) -> Vec<NodeId> {
        let mut ids: Vec<NodeId> = self.revoked.iter().copied().collect();
        ids.sort();
        ids
    }

    pub fn revocation_generation(&self) -> u64 {
        self.revocation_generation
    }

    pub fn revocation_list(&self) -> Option<&VerifiedRevocationList> {
        self.revocation.as_ref()
    }

    /// 验证并应用管理员签名的新名单。同序列或旧序列不会回滚当前状态。
    ///
    /// 更新会立即撤销相关会话、端到端通道、发现/路由/L2 状态与整形队列，
    /// 然后把完整名单传播给所有剩余的已认证对端。
    pub fn apply_revocation_list(
        &mut self,
        now: Instant,
        signed: &SignedRevocationList,
    ) -> Result<(bool, Vec<Action>), String> {
        if self.config.revocation_authorities.is_empty() {
            return Err("node has no configured revocation authority".to_string());
        }
        let verified = signed
            .verify_trusted(
                &self.config.revocation_authorities,
                &self.network_id,
            )
            .map_err(|error| error.to_string())?;
        if self
            .revocation
            .as_ref()
            .is_some_and(|current| !verified.supersedes(current))
        {
            return Ok((false, Vec::new()));
        }
        self.revocation = Some(verified);
        self.revocation_generation =
            self.revocation_generation.saturating_add(1);
        self.revoked.clear();
        self.revoked.extend(
            self.revocation
                .as_ref()
                .into_iter()
                .flat_map(|list| list.revoked().iter().copied()),
        );
        self.pending_out.clear();
        self.pending_in.clear();
        for node_id in self.revoked_nodes() {
            self.purge_node(node_id);
        }
        let mut actions = self.rebuild_local_lsa(now, true);
        let peers = self.session_ids();
        actions.extend(self.send_revocation_to_peers(now, &peers));
        Ok((true, actions))
    }

    pub fn e2e_session_id(&self, peer: NodeId) -> Option<[u8; 8]> {
        self.e2e_channels
            .get(&peer)
            .map(E2eSession::session_id)
    }

    pub fn snapshot(&self) -> NodeSnapshot {
        let mut sessions: Vec<_> = self
            .sessions
            .values()
            .map(|session| SessionSnapshot {
                node_id: session.peer.node_id,
                version: session.negotiated.version.to_string(),
                capabilities: session.negotiated.capabilities.bits(),
                paths: session.path_count(),
                current_path: session
                    .current_kind()
                    .map(|kind| format!("{kind:?}").to_ascii_lowercase())
                    .unwrap_or_else(|| "none".to_string()),
                endpoint: session
                    .current_endpoint()
                    .map(|endpoint| format!("{endpoint:?}"))
                    .unwrap_or_else(|| "none".to_string()),
                rtt_ms: session.rtt_ms.map(|value| value.round() as u64),
                initiator: session.initiator,
                network_key_index: session.network_key_index,
                tx_bytes: session.tx.bytes,
                rx_bytes: session.rx.bytes,
                relay_tx_bytes: session.relay_tx.bytes,
                relay_rx_bytes: session.relay_rx.bytes,
                multipath: self.config.multipath,
                path_tx: session
                    .paths
                    .iter()
                    .filter_map(|path| {
                        let counter = session.path_tx.get(&path.id)?;
                        Some(PathTrafficSnapshot {
                            path: path.id.0,
                            kind: format!("{:?}", path.kind)
                                .to_ascii_lowercase(),
                            tx_packets: counter.packets,
                            tx_bytes: counter.bytes,
                        })
                    })
                    .collect(),
            })
            .collect();
        sessions.sort_by_key(|session| session.node_id);
        let routes = self
            .routes
            .entries()
            .iter()
            .map(|route| RouteSnapshot {
                prefix: route.prefix.to_string(),
                origin: route.origin,
                next_hop: route.next_hop,
                cost: route.cost,
                hops: route.hops,
            })
            .collect();
        let mut overlay_ports: Vec<u16> =
            self.overlay_ports.iter().copied().collect();
        overlay_ports.sort_unstable();
        NodeSnapshot {
            version: bincore_proto::VERSION,
            role: self.config.role,
            virtual_ip: self.config.virtual_ip,
            virtual_ipv6: self.config.virtual_ipv6,
            network_id: self.network_id,
            network_key_count: self.config.network_keys().len(),
            discovered_peers: self.discovery.peer_count(),
            active_punches: self.discovery.active_punch_count(),
            tcp_direct_connections: self.tcp_direct_connections.len(),
            tcp_direct_rx_frames: self.tcp_direct_rx_frames,
            tcp_direct_tx_frames: self.tcp_direct_tx_frames,
            rendezvous_active: self.discovery.active_server(),
            rendezvous_failovers: self.discovery.failovers(),
            rendezvous_switches: self.discovery.switches(),
            rendezvous_rtt_ms: self.discovery.active_rtt_ms(),
            rendezvous_servers: self.discovery.server_snapshots(),
            overlay_ports,
            sessions,
            routes,
            revocation_authority_epoch: self
                .revocation
                .as_ref()
                .map(VerifiedRevocationList::authority_epoch),
            revocation_sequence: self
                .revocation
                .as_ref()
                .map(VerifiedRevocationList::sequence),
            revoked_nodes: self.revoked_nodes(),
            acl_dropped_inbound: self.acl_dropped_inbound,
            acl_dropped_outbound: self.acl_dropped_outbound,
            handshake_dropped: self.handshake_dropped,
            overlay_e2e: self.config.overlay_e2e,
            e2e_channels: self.e2e_channels.len(),
            e2e_forwarded: self.e2e_forwarded,
            e2e_dropped: self.e2e_dropped,
            traffic: self.traffic,
            nat: {
                let mut nat = self.nat.snapshot(Instant::now());
                if let Some(upnp) = &self.upnp_snapshot {
                    nat.upnp = upnp.clone();
                }
                nat
            },
            wireguard: self.wireguard_snapshot.clone(),
        }
    }

    pub fn begin_shutdown(&mut self, now: Instant) -> Vec<Action> {
        nat_actions(self.nat.begin_shutdown(now))
    }

    pub fn shutdown_complete(&self, now: Instant) -> bool {
        self.nat.shutdown_complete(now)
    }

    fn millis(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.started).as_millis() as u64
    }

    fn wrap_action(&self, endpoint: LinkEndpoint, data: Vec<u8>) -> Action {
        match endpoint {
            LinkEndpoint::Direct(addr) => Action::Send { to: addr, data },
            LinkEndpoint::TcpDirect(addr) => {
                Action::SendTcpDirect { to: addr, data }
            }
            LinkEndpoint::Relay { server, peer } => {
                Action::Send {
                    to: server,
                    data: self.relay_envelope(peer, data),
                }
            }
            LinkEndpoint::TlsRelay { server, peer } => Action::SendTlsRelay {
                server,
                data: self.relay_envelope(peer, data),
            },
            LinkEndpoint::WssRelay { server, peer } => Action::SendWssRelay {
                server,
                data: self.relay_envelope(peer, data),
            },
            LinkEndpoint::PollRelay { server, peer } => Action::SendPollRelay {
                server,
                data: self.relay_envelope(peer, data),
            },
        }
    }

    fn relay_envelope(&self, peer: NodeId, payload: Vec<u8>) -> Vec<u8> {
        RelayEnvelope {
            src: self.local_id,
            dst: peer,
            payload,
        }
        .encode()
    }

    fn relay_endpoint(
        server: RendezvousEndpoint,
        peer: NodeId,
    ) -> LinkEndpoint {
        match server.transport {
            RendezvousTransport::Udp => LinkEndpoint::Relay {
                server: server.address,
                peer,
            },
            RendezvousTransport::Tls => LinkEndpoint::TlsRelay {
                server: server.address,
                peer,
            },
            RendezvousTransport::Wss => LinkEndpoint::WssRelay {
                server: server.address,
                peer,
            },
            RendezvousTransport::Poll => LinkEndpoint::PollRelay {
                server: server.address,
                peer,
            },
        }
    }

    /// 对静态配置的 peer 发起握手；已有会话或进行中的握手则跳过。
    pub fn start_initiations(&mut self, now: Instant) -> Vec<Action> {
        if !self.config.p2p {
            return Vec::new();
        }
        let peers = self.config.peers.clone();
        peers
            .into_iter()
            .flat_map(|addr| self.start_handshake(LinkEndpoint::Direct(addr), now))
            .collect()
    }

    fn send_revocation_to_peers(
        &mut self,
        now: Instant,
        peers: &[NodeId],
    ) -> Vec<Action> {
        let Some(list) = &self.revocation else {
            return Vec::new();
        };
        let frame = Frame::new(
            msg_type::REVOCATION,
            list.signed().as_bytes().to_vec(),
        );
        let mut actions = Vec::new();
        for peer in peers {
            if self.revoked.contains(peer) {
                continue;
            }
            let capable = self.sessions.get(peer).is_some_and(|session| {
                session
                    .negotiated
                    .capabilities
                    .contains(Capabilities::REVOCATION)
            });
            if capable {
                actions.extend(self.send_frame_to(now, *peer, &frame));
            }
        }
        actions
    }

    /// 在指定直连或中继端点上发起握手。
    pub fn start_handshake(&mut self, endpoint: LinkEndpoint, now: Instant) -> Vec<Action> {
        self.begin_handshake(endpoint, now, false)
    }

    fn begin_handshake(
        &mut self,
        endpoint: LinkEndpoint,
        now: Instant,
        allow_existing_session: bool,
    ) -> Vec<Action> {
        if !self.config.p2p && endpoint.is_direct() {
            return Vec::new();
        }
        if (!allow_existing_session
            && self.endpoint_to_node.contains_key(&endpoint))
            || self.pending_out.contains_key(&endpoint)
            || self.pending_in.contains_key(&endpoint)
        {
            return Vec::new();
        }
        if self.pending_out.len().saturating_add(self.pending_in.len())
            >= MAX_PENDING_LINK_HANDSHAKES
        {
            self.handshake_dropped =
                self.handshake_dropped.saturating_add(1);
            return Vec::new();
        }
        let (machine, hello) = Initiator::new(
            endpoint.send_addr(),
            &self.config.identity,
            &self.handshake_cfg,
            now,
        );
        self.pending_out.insert(endpoint, machine);
        vec![self.wrap_action(endpoint, hello)]
    }

    /// 为已有加密会话添加尚未验证的候选路径，并立即发送加密 PING。
    ///
    /// 路径收到任何可解密报文后才会获得样本并参与切换；若探测超时，则保持
    /// 原路径不变。返回本次需要发送的探测动作。
    pub fn add_session_path(
        &mut self,
        node_id: NodeId,
        endpoint: LinkEndpoint,
        now: Instant,
    ) -> Vec<Action> {
        if !self.config.p2p && endpoint.is_direct() {
            return Vec::new();
        }
        let now_ms = self.millis(now);
        let Some(session) = self.sessions.get_mut(&node_id) else {
            return Vec::new();
        };
        let (path_id, _) = session.add_unverified_path(endpoint, now_ms);
        if session.path_manager.is_usable(path_id, now_ms) == Some(true) {
            return Vec::new();
        }
        self.endpoint_to_node.insert(endpoint, node_id);
        let nonce = random_nonce8();
        if let Some(session) = self.sessions.get_mut(&node_id) {
            session
                .pending_pings
                .retain(|_, (pending_path, _)| *pending_path != path_id);
            session.pending_pings.insert(nonce, (path_id, now));
        }
        self.send_frame_on_path(
            now,
            node_id,
            endpoint,
            &Frame::new(msg_type::PING, nonce.to_vec()),
        )
        .into_iter()
        .collect()
    }

    pub fn handle_datagram(&mut self, now: Instant, data: &[u8], from: SocketAddr) -> Vec<Action> {
        if data.starts_with(&QUIC_LAN_BEACON_MAGIC) {
            return self.handle_quic_lan_beacon(now, data, from);
        }
        if data.starts_with(&LAN_BEACON_MAGIC) {
            return self.handle_lan_beacon(now, data, from);
        }
        if let Some(sends) = self.nat.handle_datagram(now, data, from) {
            return nat_actions(sends);
        }
        if data.starts_with(&PROBE_MAGIC)
            && self.discovery.enabled()
            && self.config.p2p
        {
            let mut actions = Vec::new();
            if let Some(ack) = punch_ack(data) {
                actions.push(Action::Send {
                    to: from,
                    data: ack,
                });
            }
            let output = self.discovery.handle_punch_datagram(now, data, from);
            actions.extend(self.apply_discovery(now, output));
            return actions;
        }
        if data.starts_with(&RELAY_MAGIC) {
            if !self.config.is_rendezvous(from) {
                return Vec::new();
            }
            return self.handle_relay_payload(
                now,
                data,
                LinkEndpoint::Relay {
                    server: from,
                    peer: self.local_id,
                },
            );
        }
        if let Some(output) = self.discovery.handle_datagram(
            now,
            data,
            from,
            RendezvousTransport::Udp,
        ) {
            return self.apply_discovery(now, output);
        }
        if !self.config.p2p {
            return Vec::new();
        }
        self.handle_link_datagram(now, data, LinkEndpoint::Direct(from))
    }

    /// 可交给 TCP 同时打开运行时的远端候选地址。
    pub fn tcp_punch_targets(&self, now: Instant) -> Vec<SocketAddr> {
        if !self.tcp_punch_enabled() || self.bound_port == 0 {
            return Vec::new();
        }
        let mut local_addresses = vec![self.config.listen];
        local_addresses.extend(self.local_lan_addr);
        local_addresses.extend(self.extra_local_addrs.iter().copied());
        let mut addresses = Vec::new();
        let mut push = |address: SocketAddr| {
            if addresses.len() >= MAX_TCP_PUNCH_TARGETS
                || !Self::usable_candidate(address)
                || local_addresses.contains(&address)
                || addresses.contains(&address)
            {
                return;
            }
            addresses.push(address);
        };
        for address in &self.config.peers {
            push(*address);
        }
        let mut known: Vec<(NodeId, &KnownPeer)> =
            self.known_peers.iter().map(|(id, peer)| (*id, peer)).collect();
        known.sort_by_key(|(node_id, _)| *node_id);
        for (node_id, peer) in known {
            if self.revoked.contains(&node_id) {
                continue;
            }
            let ttl =
                Duration::from_secs(u64::from(peer.record.record.ttl_secs));
            if peer.record.record.ttl_secs == 0
                || now.saturating_duration_since(peer.learned_at) >= ttl
            {
                continue;
            }
            for address in
                Self::peer_addresses(&peer.record, &peer.observed)
            {
                push(address);
            }
        }
        let mut session_addresses: Vec<(NodeId, Vec<SocketAddr>)> = self
            .sessions
            .iter()
            .map(|(node_id, session)| {
                (
                    *node_id,
                    session
                        .paths
                        .iter()
                        .filter_map(|path| match path.endpoint {
                            LinkEndpoint::Direct(address)
                            | LinkEndpoint::TcpDirect(address) => {
                                Some(address)
                            }
                            _ => None,
                        })
                        .collect(),
                )
            })
            .collect();
        session_addresses.sort_by_key(|(node_id, _)| *node_id);
        for (_, session_addresses) in session_addresses {
            for address in session_addresses {
                push(address);
            }
        }
        addresses
    }

    /// TCP 同时打开成功后触发握手；已有会话时直接添加或重新激活 TCP 路径。
    pub fn handle_tcp_direct_connected(
        &mut self,
        now: Instant,
        from: SocketAddr,
    ) -> Vec<Action> {
        if !self.tcp_punch_enabled() {
            return Vec::new();
        }
        self.tcp_direct_connections.insert(from);
        let endpoint = LinkEndpoint::TcpDirect(from);
        if self.endpoint_to_node.contains_key(&endpoint)
            || self.pending_out.contains_key(&endpoint)
            || self.pending_in.contains_key(&endpoint)
        {
            return Vec::new();
        }
        let existing = self.sessions.iter().find_map(|(node_id, session)| {
            let has_direct = session
                .path_for_endpoint(LinkEndpoint::Direct(from))
                .is_some();
            let has_tcp_direct = session
                .path_for_endpoint(endpoint)
                .is_some();
            (has_direct || has_tcp_direct).then_some(*node_id)
        });
        match existing {
            Some(node_id) => {
                self.add_session_path(node_id, endpoint, now)
            }
            None => self.start_handshake(endpoint, now),
        }
    }

    /// TCP 帧流中收到一条完整 BinCore 链路消息。
    pub fn handle_tcp_direct_datagram(
        &mut self,
        now: Instant,
        data: &[u8],
        from: SocketAddr,
    ) -> Vec<Action> {
        if !self.tcp_punch_enabled() {
            return Vec::new();
        }
        self.tcp_direct_rx_frames =
            self.tcp_direct_rx_frames.saturating_add(1);
        self.handle_link_datagram(
            now,
            data,
            LinkEndpoint::TcpDirect(from),
        )
    }

    /// TCP 帧流断开后清理该地址的待握手状态，并将对应路径标记为失败。
    pub fn handle_tcp_direct_closed(
        &mut self,
        now: Instant,
        from: SocketAddr,
    ) -> Vec<Action> {
        let endpoint = LinkEndpoint::TcpDirect(from);
        self.tcp_direct_connections.remove(&from);
        self.pending_out.remove(&endpoint);
        self.pending_in.remove(&endpoint);
        self.endpoint_to_node.remove(&endpoint);
        let now_ms = self.millis(now);
        let mut dead = Vec::new();
        for (node_id, session) in &mut self.sessions {
            let failed: Vec<PathId> = session
                .paths
                .iter()
                .filter(|path| path.endpoint == endpoint)
                .map(|path| path.id)
                .collect();
            if failed.is_empty() {
                continue;
            }
            session.pending_pings.retain(|_, (pending_path, _)| {
                !failed.contains(pending_path)
            });
            for path_id in failed {
                let _ = session.path_manager.mark_failed(path_id, now_ms);
            }
            session.rebalance(now_ms);
            if !session.has_usable_path(now_ms) {
                dead.push(*node_id);
            }
        }
        if dead.is_empty() {
            return Vec::new();
        }
        for node_id in dead {
            self.remove_session(node_id);
        }
        self.rebuild_local_lsa(now, true)
    }

    /// 节点间 QUIC 只承载已由 Noise 会话加密的 DATA；按会话找回主 UDP 直连端点，
    /// 避免把 QUIC 临时源端口误学成新的链路路径。
    pub fn handle_peer_quic_datagram(
        &mut self,
        now: Instant,
        data: &[u8],
    ) -> (Vec<Action>, Option<NodeId>) {
        let Some((node_id, peer_addr)) =
            self.peer_quic_direct_address(data)
        else {
            return (Vec::new(), None);
        };
        let (actions, authenticated) = self.handle_encrypted_checked(
            now,
            &data[4..],
            LinkEndpoint::Direct(peer_addr),
        );
        (actions, authenticated.then_some(node_id))
    }

    fn peer_quic_direct_address(
        &self,
        data: &[u8],
    ) -> Option<(NodeId, SocketAddr)> {
        if !self.config.p2p || data.len() < 12 || !data.starts_with(&DATA_MAGIC) {
            return None;
        }
        let mut session_id = [0u8; 8];
        session_id.copy_from_slice(&data[4..12]);
        let node_id = self.session_by_id.get(&session_id).copied()?;
        let session = self.sessions.get(&node_id)?;
        if !session
            .negotiated
            .capabilities
            .contains(Capabilities::PEER_QUIC)
        {
            return None;
        }
        session.direct_endpoint().map(|address| (node_id, address))
    }

    pub fn handle_tls_signal(
        &mut self,
        now: Instant,
        server: SocketAddr,
        data: &[u8],
    ) -> Vec<Action> {
        self.handle_secure_signal(
            now,
            RendezvousEndpoint::tls(server),
            data,
        )
    }

    pub fn handle_wss_signal(
        &mut self,
        now: Instant,
        server: SocketAddr,
        data: &[u8],
    ) -> Vec<Action> {
        self.handle_secure_signal(
            now,
            RendezvousEndpoint::wss(server),
            data,
        )
    }

    pub fn handle_secure_signal(
        &mut self,
        now: Instant,
        server: RendezvousEndpoint,
        data: &[u8],
    ) -> Vec<Action> {
        if !self.accepts_relay_endpoint(server) {
            return Vec::new();
        }
        let Some(output) = self.discovery.handle_datagram(
            now,
            data,
            server.address,
            server.transport,
        ) else {
            return Vec::new();
        };
        self.apply_discovery(now, output)
    }

    pub fn handle_tls_relay(
        &mut self,
        now: Instant,
        server: SocketAddr,
        data: &[u8],
    ) -> Vec<Action> {
        self.handle_secure_relay(
            now,
            RendezvousEndpoint::tls(server),
            data,
        )
    }

    pub fn handle_wss_relay(
        &mut self,
        now: Instant,
        server: SocketAddr,
        data: &[u8],
    ) -> Vec<Action> {
        self.handle_secure_relay(
            now,
            RendezvousEndpoint::wss(server),
            data,
        )
    }

    pub fn handle_secure_relay(
        &mut self,
        now: Instant,
        server: RendezvousEndpoint,
        data: &[u8],
    ) -> Vec<Action> {
        if !self.accepts_relay_endpoint(server) {
            return Vec::new();
        }
        self.handle_relay_payload(
            now,
            data,
            Self::relay_endpoint(server, self.local_id),
        )
    }

    fn handle_relay_payload(
        &mut self,
        now: Instant,
        data: &[u8],
        endpoint_template: LinkEndpoint,
    ) -> Vec<Action> {
        let Ok(envelope) = RelayEnvelope::decode(data) else {
            return Vec::new();
        };
        if envelope.dst != self.local_id || envelope.src == self.local_id {
            return Vec::new();
        }
        let endpoint = match endpoint_template {
            LinkEndpoint::Relay { server, .. } => LinkEndpoint::Relay {
                server,
                peer: envelope.src,
            },
            LinkEndpoint::TlsRelay { server, .. } => {
                LinkEndpoint::TlsRelay {
                    server,
                    peer: envelope.src,
                }
            }
            LinkEndpoint::WssRelay { server, .. } => {
                LinkEndpoint::WssRelay {
                    server,
                    peer: envelope.src,
                }
            }
            LinkEndpoint::PollRelay { server, .. } => {
                LinkEndpoint::PollRelay {
                    server,
                    peer: envelope.src,
                }
            }
            LinkEndpoint::Direct(_) | LinkEndpoint::TcpDirect(_) => {
                return Vec::new()
            }
        };
        self.handle_link_datagram(now, &envelope.payload, endpoint)
    }

    pub fn handle_tls_connected(
        &mut self,
        now: Instant,
        server: SocketAddr,
    ) -> Vec<Action> {
        self.handle_secure_connected_with_rtt(
            now,
            RendezvousEndpoint::tls(server),
            Duration::ZERO,
        )
    }

    pub fn handle_tls_connected_with_rtt(
        &mut self,
        now: Instant,
        server: SocketAddr,
        handshake: Duration,
    ) -> Vec<Action> {
        self.handle_secure_connected_with_rtt(
            now,
            RendezvousEndpoint::tls(server),
            handshake,
        )
    }

    pub fn handle_wss_connected(
        &mut self,
        now: Instant,
        server: SocketAddr,
    ) -> Vec<Action> {
        self.handle_secure_connected_with_rtt(
            now,
            RendezvousEndpoint::wss(server),
            Duration::ZERO,
        )
    }

    pub fn handle_wss_connected_with_rtt(
        &mut self,
        now: Instant,
        server: SocketAddr,
        handshake: Duration,
    ) -> Vec<Action> {
        self.handle_secure_connected_with_rtt(
            now,
            RendezvousEndpoint::wss(server),
            handshake,
        )
    }

    pub fn handle_secure_connected(
        &mut self,
        now: Instant,
        server: RendezvousEndpoint,
    ) -> Vec<Action> {
        self.handle_secure_connected_with_rtt(
            now,
            server,
            Duration::ZERO,
        )
    }

    pub fn handle_secure_connected_with_rtt(
        &mut self,
        now: Instant,
        server: RendezvousEndpoint,
        handshake: Duration,
    ) -> Vec<Action> {
        if !self.accepts_relay_endpoint(server) {
            return Vec::new();
        }
        self.discovery
            .on_relay_connected(now, server, handshake);
        let peers = self.discovery.known_peer_ids();
        peers
            .into_iter()
            .flat_map(|peer| {
                self.start_handshake(
                    Self::relay_endpoint(server, peer),
                    now,
                )
            })
            .collect()
    }

    pub fn handle_tls_disconnected(
        &mut self,
        now: Instant,
        server: SocketAddr,
    ) -> Vec<Action> {
        self.handle_secure_disconnected(
            now,
            RendezvousEndpoint::tls(server),
        )
    }

    pub fn handle_wss_disconnected(
        &mut self,
        now: Instant,
        server: SocketAddr,
    ) -> Vec<Action> {
        self.handle_secure_disconnected(
            now,
            RendezvousEndpoint::wss(server),
        )
    }

    pub fn handle_secure_disconnected(
        &mut self,
        now: Instant,
        server: RendezvousEndpoint,
    ) -> Vec<Action> {
        if !self.accepts_relay_endpoint(server) {
            return Vec::new();
        }
        let failure = self.discovery.on_relay_failed(now, server);
        let actions = self.apply_discovery(now, failure);
        let pending_out: Vec<_> = self
            .pending_out
            .keys()
            .filter(|endpoint| {
                endpoint_server(**endpoint) == Some(server)
            })
            .copied()
            .collect();
        for endpoint in pending_out {
            self.pending_out.remove(&endpoint);
        }
        let pending_in: Vec<_> = self
            .pending_in
            .keys()
            .filter(|endpoint| {
                endpoint_server(**endpoint) == Some(server)
            })
            .copied()
            .collect();
        for endpoint in pending_in {
            self.pending_in.remove(&endpoint);
        }
        self.mark_server_unavailable(server, self.millis(now));
        actions
    }

    fn accepts_relay_endpoint(&self, server: RendezvousEndpoint) -> bool {
        match server.transport {
            RendezvousTransport::Tls => {
                self.config.is_tls_relay(server.address)
            }
            RendezvousTransport::Wss => {
                self.config.is_wss_relay(server.address)
            }
            RendezvousTransport::Poll => {
                self.config.is_poll_relay(server.address)
            }
            RendezvousTransport::Udp => false,
        }
    }

    fn mark_server_unavailable(
        &mut self,
        unavailable: RendezvousEndpoint,
        now_ms: u64,
    ) {
        let mut failed_endpoints = Vec::new();
        for session in self.sessions.values_mut() {
            let failed: Vec<_> = session
                .paths
                .iter()
                .filter(|path| {
                    endpoint_server(path.endpoint) == Some(unavailable)
                })
                .map(|path| (path.id, path.endpoint))
                .collect();
            if failed.is_empty() {
                continue;
            }
            for (path_id, endpoint) in failed {
                let _ = session.path_manager.mark_failed(path_id, now_ms);
                failed_endpoints.push(endpoint);
            }
            session.rebalance(now_ms);
        }
        for endpoint in failed_endpoints {
            self.endpoint_to_node.remove(&endpoint);
        }
    }

    fn apply_discovery(
        &mut self,
        now: Instant,
        output: DiscoveryOutput,
    ) -> Vec<Action> {
        let mut actions: Vec<Action> = output
            .sends
            .into_iter()
            .map(|send| match send.target.transport {
                RendezvousTransport::Udp => Action::Send {
                    to: send.target.address,
                    data: send.data,
                },
                RendezvousTransport::Tls => Action::SendTlsSignal {
                    server: send.target.address,
                    data: send.data,
                },
                RendezvousTransport::Wss => Action::SendWssSignal {
                    server: send.target.address,
                    data: send.data,
                },
                RendezvousTransport::Poll => Action::SendPollSignal {
                    server: send.target.address,
                    data: send.data,
                },
            })
            .collect();
        self.ingest_discovery_records(now);
        for effect in output.effects {
            match effect {
                DiscoveryEffect::EnsureRelay { peer, server } => {
                    let endpoint = Self::relay_endpoint(server, peer);
                    let now_ms = self.millis(now);
                    let usable = self
                        .sessions
                        .get(&peer)
                        .and_then(|session| {
                            session
                                .path_for_endpoint(endpoint)
                                .and_then(|path| {
                                    session
                                        .path_manager
                                        .is_usable(path.id, now_ms)
                                })
                        });
                    if usable == Some(false) {
                        self.endpoint_to_node.remove(&endpoint);
                    }
                    if usable != Some(true) {
                        actions.extend(self.start_handshake(endpoint, now));
                    }
                }
                DiscoveryEffect::ServerUnavailable { server } => {
                    self.mark_server_unavailable(server, self.millis(now));
                }
                DiscoveryEffect::DirectReachable { peer, addr } => {
                    if !self.config.p2p {
                        continue;
                    }
                    if self.sessions.contains_key(&peer) {
                        let endpoint = LinkEndpoint::Direct(addr);
                        if self
                            .sessions
                            .get(&peer)
                            .is_some_and(|session| {
                                session.path_for_endpoint(endpoint).is_none()
                            })
                        {
                            actions.extend(
                                self.add_session_path(peer, endpoint, now),
                            );
                        }
                    } else {
                        actions.extend(
                            self.start_handshake(
                                LinkEndpoint::Direct(addr),
                                now,
                            ),
                        );
                    }
                }
            }
        }
        actions
    }

    fn handle_link_datagram(
        &mut self,
        now: Instant,
        data: &[u8],
        endpoint: LinkEndpoint,
    ) -> Vec<Action> {
        if data.starts_with(&HELLO_MAGIC) {
            return self.handle_hello(now, data, endpoint);
        }
        if data.starts_with(&HANDSHAKE_MAGIC) {
            return self.handle_noise(now, data, endpoint);
        }
        if data.starts_with(&DATA_MAGIC) {
            if self.pending_out.contains_key(&endpoint) {
                let actions =
                    self.drive_initiator(now, endpoint, Some(data));
                if !actions.is_empty()
                    || !self.endpoint_to_node.contains_key(&endpoint)
                {
                    return actions;
                }
                return self.handle_encrypted(now, &data[4..], endpoint);
            }
            if self.pending_in.contains_key(&endpoint) {
                let actions =
                    self.drive_responder(now, endpoint, Some(data));
                if !actions.is_empty()
                    || !self.endpoint_to_node.contains_key(&endpoint)
                {
                    return actions;
                }
                return self.handle_encrypted(now, &data[4..], endpoint);
            }
            return self.handle_encrypted(now, &data[4..], endpoint);
        }
        Vec::new()
    }

    /// 系统协议栈发往虚拟网卡的 IP 包。
    pub fn handle_ip_packet(&mut self, now: Instant, packet: &[u8]) -> Vec<Action> {
        let Some(dest) = ip::destination(packet) else {
            return Vec::new();
        };
        if self.is_local_ip(dest) {
            return Vec::new();
        }
        if self.config.role == NodeRole::Core
            && self.config.wireguard.enabled()
        {
            if let Some(peer) = self.wireguard_peer_for(dest) {
                if !self.enforce_wireguard_acl(packet, Direction::Outbound) {
                    return Vec::new();
                }
                return vec![Action::WireGuardPacket {
                    peer,
                    packet: packet.to_vec(),
                }];
            }
        }
        if self.is_flood_destination(dest) {
            return self.originate_flood(now, packet);
        }
        let Some(route) = self.routes.lookup(dest).cloned() else {
            return Vec::new();
        };
        let Some(next_hop) = route.next_hop else {
            return Vec::new();
        };
        if next_hop == self.local_id || route.origin == self.local_id {
            return Vec::new();
        }
        if !self.enforce_acl(packet, Direction::Outbound, next_hop) {
            return Vec::new();
        }
        if self.config.overlay_e2e {
            return self.send_e2e_packet(
                now,
                route.origin,
                dest,
                packet,
            );
        }
        self.send_frame_with_flow(
            now,
            next_hop,
            &Frame::new(msg_type::DATA, packet.to_vec()),
            ip::flow_hash(packet),
        )
            .into_iter()
            .collect()
    }

    pub fn on_timer(&mut self, now: Instant) -> Vec<Action> {
        let nat = nat_actions(self.nat.on_timer(now));
        self.discovery.set_external_mapping(
            self.nat.external_mapping().or(self.upnp_mapping),
            now,
        );
        let discovery = self.discovery.on_timer(now);
        let mut actions = nat;
        actions.extend(self.apply_discovery(now, discovery));
        actions.extend(self.drive_lan_beacon(now));
        actions.extend(self.drive_peer_exchange(now));
        actions.extend(self.drive_peer_quic_exchange(now));
        actions.extend(self.drive_relay_queues(now));
        actions.extend(self.drive_e2e_timers(now));
        let out_endpoints: Vec<LinkEndpoint> = self.pending_out.keys().copied().collect();
        for endpoint in out_endpoints {
            actions.extend(self.drive_initiator(now, endpoint, None));
        }
        let in_endpoints: Vec<LinkEndpoint> = self.pending_in.keys().copied().collect();
        for endpoint in in_endpoints {
            actions.extend(self.drive_responder(now, endpoint, None));
        }
        actions.extend(self.start_due_rekeys(now));
        actions.extend(self.start_initiations(now));

        let now_ms = self.millis(now);
        let session_ids: Vec<NodeId> = self.sessions.keys().copied().collect();
        let mut timed_out_sessions = HashSet::new();
        for node_id in &session_ids {
            let Some(session) = self.sessions.get_mut(node_id) else {
                continue;
            };
            let expired: Vec<[u8; 8]> = session
                .pending_pings
                .iter()
                .filter(|(_, (_, sent))| {
                    now.saturating_duration_since(*sent) > PROBE_TIMEOUT
                })
                .map(|(nonce, _)| *nonce)
                .collect();
            if expired.is_empty() {
                continue;
            }
            timed_out_sessions.insert(*node_id);
            let mut affected = HashSet::new();
            for nonce in expired {
                if let Some((path_id, _)) = session.pending_pings.remove(&nonce) {
                    affected.insert(path_id);
                }
            }
            for path_id in affected {
                let has_pending = session
                    .pending_pings
                    .values()
                    .any(|(pending, _)| *pending == path_id);
                if !has_pending {
                    let _ = session.path_manager.mark_failed(path_id, now_ms);
                }
            }
            session.rebalance(now_ms);
        }

        let dead: Vec<NodeId> = timed_out_sessions
            .into_iter()
            .filter(|node_id| {
                self.sessions
                    .get(node_id)
                    .is_some_and(|session| !session.has_usable_path(now_ms))
            })
            .collect();
        for node_id in dead {
            self.remove_session(node_id);
            actions.extend(self.rebuild_local_lsa(now, true));
        }

        if now >= self.next_keepalive {
            self.next_keepalive = now + PING_INTERVAL;
            let mut probes = Vec::new();
            for (node_id, session) in &mut self.sessions {
                for path in &session.paths {
                    let nonce = random_nonce8();
                    session.pending_pings.insert(nonce, (path.id, now));
                    probes.push((*node_id, path.endpoint, nonce));
                }
            }
            for (node_id, endpoint, nonce) in probes {
                if let Some(action) = self.send_frame_on_path(
                    now,
                    node_id,
                    endpoint,
                    &Frame::new(msg_type::PING, nonce.to_vec()),
                ) {
                    actions.push(action);
                }
            }
        }
        actions
    }

    fn drive_relay_queues(&mut self, now: Instant) -> Vec<Action> {
        let mut ready_rx = Vec::new();
        self.relay_rx_shaper
            .drain_ready(now, |item, _| ready_rx.push(item));
        let mut ready_tx = Vec::new();
        self.relay_tx_shaper
            .drain_ready(now, |item, _| ready_tx.push(item));
        self.update_shaper_traffic();

        let mut actions = Vec::new();
        for item in ready_rx {
            if !self.sessions.contains_key(&item.node_id) {
                continue;
            }
            actions.extend(self.deliver_encrypted_data(
                now,
                item.node_id,
                item.endpoint,
                item.frame,
                item.wire_len,
                true,
            ));
        }
        for item in ready_tx {
            if let Some(action) = self.send_payload_on_path_ready(
                item.node_id,
                item.endpoint,
                item.frame.msg_type,
                item.frame.flags,
                &item.frame.payload,
            ) {
                actions.push(action);
            }
        }
        self.update_shaper_traffic();
        actions
    }

    fn update_shaper_traffic(&mut self) {
        let tx = self.relay_tx_shaper.stats();
        let rx = self.relay_rx_shaper.stats();
        self.traffic.relay_tx_rate_limited_packets = tx.dropped_packets;
        self.traffic.relay_tx_rate_limited_bytes = tx.dropped_bytes;
        self.traffic.relay_rx_rate_limited_packets = rx.dropped_packets;
        self.traffic.relay_rx_rate_limited_bytes = rx.dropped_bytes;
        self.traffic.relay_tx_deferred_packets = tx.deferred_packets;
        self.traffic.relay_tx_deferred_bytes = tx.deferred_bytes;
        self.traffic.relay_rx_deferred_packets = rx.deferred_packets;
        self.traffic.relay_rx_deferred_bytes = rx.deferred_bytes;
        self.traffic.relay_tx_queued_packets = tx.queued_packets;
        self.traffic.relay_tx_queued_bytes = tx.queued_bytes;
        self.traffic.relay_rx_queued_packets = rx.queued_packets;
        self.traffic.relay_rx_queued_bytes = rx.queued_bytes;
    }

    fn handle_hello(
        &mut self,
        now: Instant,
        data: &[u8],
        endpoint: LinkEndpoint,
    ) -> Vec<Action> {
        let Ok(hello) = Hello::decode(data) else {
            return Vec::new();
        };
        if self.revoked.contains(&hello.node_id) {
            self.handshake_dropped = self.handshake_dropped.saturating_add(1);
            return Vec::new();
        }
        if hello.echo != [0u8; 16] {
            if self.pending_out.contains_key(&endpoint) {
                return self.drive_initiator(now, endpoint, Some(data));
            }
            if self.pending_in.contains_key(&endpoint) {
                return self.drive_responder(now, endpoint, Some(data));
            }
            if self.endpoint_to_node.get(&endpoint) != Some(&hello.node_id) {
                return Vec::new();
            }
        }
        // 双方同时向对方发起：节点 ID 小的一方保持发起，另一方改为响应，避免重复会话。
        if self.pending_out.contains_key(&endpoint) {
            if self.local_id < hello.node_id {
                return Vec::new();
            }
            self.pending_out.remove(&endpoint);
        }
        if !self.pending_in.contains_key(&endpoint) {
            if self.pending_out.len().saturating_add(self.pending_in.len())
                >= MAX_PENDING_LINK_HANDSHAKES
            {
                self.handshake_dropped =
                    self.handshake_dropped.saturating_add(1);
                return Vec::new();
            }
            return match Responder::new(
                endpoint.send_addr(),
                &self.config.identity,
                &self.handshake_cfg,
                data,
                now,
            ) {
                Ok((machine, hello_b)) => {
                    self.pending_in.insert(endpoint, machine);
                    vec![self.wrap_action(endpoint, hello_b)]
                }
                Err(_) => Vec::new(),
            };
        }
        self.drive_responder(now, endpoint, Some(data))
    }

    fn handle_noise(
        &mut self,
        now: Instant,
        data: &[u8],
        endpoint: LinkEndpoint,
    ) -> Vec<Action> {
        if self.pending_out.contains_key(&endpoint) {
            return self.drive_initiator(now, endpoint, Some(data));
        }
        if self.pending_in.contains_key(&endpoint) {
            return self.drive_responder(now, endpoint, Some(data));
        }
        Vec::new()
    }

    fn drive_initiator(
        &mut self,
        now: Instant,
        endpoint: LinkEndpoint,
        data: Option<&[u8]>,
    ) -> Vec<Action> {
        let Some(mut machine) = self.pending_out.remove(&endpoint) else {
            return Vec::new();
        };
        let result = match data {
            Some(data) => {
                machine.on_datagram(now, &self.config.identity, &self.handshake_cfg, data)
            }
            None => machine.on_timer(now),
        };
        match result {
            Ok(output) => {
                let done = machine.is_done();
                let expired = machine.is_expired(now);
                if !done && !expired {
                    self.pending_out.insert(endpoint, machine);
                }
                if expired {
                    self.schedule_rekey_retry(endpoint, now);
                }
                self.apply_machine_output(now, endpoint, output, true)
            }
            Err(_) => {
                self.schedule_rekey_retry(endpoint, now);
                Vec::new()
            }
        }
    }

    fn schedule_rekey_retry(&mut self, endpoint: LinkEndpoint, now: Instant) {
        let Some(node_id) = self.endpoint_to_node.get(&endpoint).copied()
        else {
            return;
        };
        let retry = self
            .config
            .rekey_interval
            .min(REKEY_RETRY_INTERVAL);
        if retry.is_zero() {
            return;
        }
        if let Some(session) = self.sessions.get_mut(&node_id) {
            if session.initiator
                && session
                    .negotiated
                    .capabilities
                    .contains(Capabilities::SESSION_REKEY)
            {
                session.rekey_due = Some(now + retry);
            }
        }
    }

    fn start_due_rekeys(&mut self, now: Instant) -> Vec<Action> {
        let due: Vec<(NodeId, LinkEndpoint)> = self
            .sessions
            .iter()
            .filter_map(|(node_id, session)| {
                session
                    .rekey_due
                    .filter(|due| now >= *due)
                    .and_then(|_| session.current_endpoint())
                    .map(|endpoint| (*node_id, endpoint))
            })
            .collect();
        let mut actions = Vec::new();
        for (node_id, endpoint) in due {
            if self.pending_out.contains_key(&endpoint)
                || self.pending_in.contains_key(&endpoint)
            {
                continue;
            }
            if let Some(session) = self.sessions.get_mut(&node_id) {
                session.rekey_due = None;
            }
            actions.extend(self.begin_handshake(endpoint, now, true));
            if !self.pending_out.contains_key(&endpoint) {
                self.schedule_rekey_retry(endpoint, now);
            }
        }
        actions
    }

    fn drive_responder(
        &mut self,
        now: Instant,
        endpoint: LinkEndpoint,
        data: Option<&[u8]>,
    ) -> Vec<Action> {
        let Some(mut machine) = self.pending_in.remove(&endpoint) else {
            return Vec::new();
        };
        let result = match data {
            Some(data) => {
                machine.on_datagram(now, &self.config.identity, &self.handshake_cfg, data)
            }
            None => Ok(machine.on_timer(now)),
        };
        match result {
            Ok(output) => {
                if !machine.is_done() && !machine.is_expired(now) {
                    self.pending_in.insert(endpoint, machine);
                }
                self.apply_machine_output(now, endpoint, output, false)
            }
            Err(_) => Vec::new(),
        }
    }

    fn apply_machine_output(
        &mut self,
        now: Instant,
        endpoint: LinkEndpoint,
        output: MachineOutput,
        initiator: bool,
    ) -> Vec<Action> {
        if let Some(established) = output.established {
            let peer = established.peer.node_id;
            let revocation_capable = established
                .negotiated
                .capabilities
                .contains(Capabilities::REVOCATION);
            if self.revoked.contains(&peer)
                || (!self.config.revocation_authorities.is_empty()
                    && !revocation_capable)
            {
                self.pending_out.remove(&endpoint);
                self.pending_in.remove(&endpoint);
                self.handshake_dropped = self.handshake_dropped.saturating_add(1);
                return Vec::new();
            }
            let mut actions: Vec<Action> = output
                .sends
                .into_iter()
                .map(|data| self.wrap_action(endpoint, data))
                .collect();
            self.pending_out.remove(&endpoint);
            self.pending_in.remove(&endpoint);
            self.install_session(established, endpoint, now, initiator);
            actions.extend(self.send_known_lsas_to(now, peer));
            actions.extend(self.rebuild_local_lsa(now, true));
            let records = self.directory_records(now);
            actions.extend(self.send_peer_exchange_to(now, peer, &records));
            let quic_records = self.directory_quic_records(now);
            actions.extend(self.send_peer_quic_exchange_to(now, peer, &quic_records));
            actions.extend(self.send_revocation_to_peers(now, &[peer]));
            return actions;
        }
        let actions: Vec<Action> = output
            .sends
            .into_iter()
            .map(|data| self.wrap_action(endpoint, data))
            .collect();
        actions
    }

    fn install_session(
        &mut self,
        established: Established,
        endpoint: LinkEndpoint,
        now: Instant,
        initiator: bool,
    ) {
        let node_id = established.peer.node_id;
        let now_ms = self.millis(now);
        let rekey_due = PeerSession::rekey_deadline(
            initiator,
            established.negotiated,
            self.config.rekey_interval,
            now,
        );
        if let Some(existing) = self.sessions.get_mut(&node_id) {
            let old_session_id = existing.session_id();
            existing.peer = established.peer;
            existing.negotiated = established.negotiated;
            existing.initiator = initiator;
            existing.network_key_index =
                established.network_key_index;
            existing.channel = established.channel;
            existing.last_rx = now;
            existing.rtt_ms = None;
            existing.pending_pings.clear();
            existing.rekey_due = rekey_due;
            existing.ensure_path(endpoint, now_ms, PathSample::good(0.0));
            self.session_by_id.remove(&old_session_id);
            self.session_by_id
                .insert(existing.session_id(), node_id);
            self.endpoint_to_node.insert(endpoint, node_id);
            return;
        }
        let mut session = PeerSession::new(
            established.peer,
            established.negotiated,
            initiator,
            established.network_key_index,
            established.channel,
            now,
            self.config.rekey_interval,
            PathConfig {
                multipath: self.config.multipath,
                max_active_paths: self.config.multipath_max_paths,
                ..PathConfig::default()
            },
        );
        session.ensure_path(endpoint, now_ms, PathSample::good(0.0));
        self.session_by_id.insert(session.session_id(), node_id);
        self.endpoint_to_node.insert(endpoint, node_id);
        self.sessions.insert(node_id, session);
    }

    fn handle_encrypted(
        &mut self,
        now: Instant,
        sealed: &[u8],
        endpoint: LinkEndpoint,
    ) -> Vec<Action> {
        self.handle_encrypted_checked(now, sealed, endpoint).0
    }

    fn handle_encrypted_checked(
        &mut self,
        now: Instant,
        sealed: &[u8],
        endpoint: LinkEndpoint,
    ) -> (Vec<Action>, bool) {
        if sealed.len() < 8 {
            return (Vec::new(), false);
        }
        let mut session_id = [0u8; 8];
        session_id.copy_from_slice(&sealed[..8]);
        let Some(node_id) = self.session_by_id.get(&session_id).copied() else {
            return (Vec::new(), false);
        };
        if self.revoked.contains(&node_id) {
            return (Vec::new(), false);
        }
        if matches!(
            endpoint,
            LinkEndpoint::Relay { peer, .. }
                | LinkEndpoint::TlsRelay { peer, .. }
                | LinkEndpoint::WssRelay { peer, .. }
                | LinkEndpoint::PollRelay { peer, .. }
                if peer != node_id
        ) {
            return (Vec::new(), false);
        }
        let mut plaintext = self.recv_pool.take();
        let Some(session) = self.sessions.get_mut(&node_id) else {
            self.recv_pool.recycle(plaintext);
            return (Vec::new(), false);
        };
        if session
            .channel
            .open_into(sealed, &mut plaintext)
            .is_err()
        {
            self.recv_pool.recycle(plaintext);
            return (Vec::new(), false);
        }
        session.last_rx = now;
        let frame = match Frame::decode_bytes(
            self.recv_pool.freeze(plaintext),
        ) {
            Ok(frame) => frame,
            Err(_) => return (Vec::new(), false),
        };
        let relay = !endpoint.is_direct();
        if is_overlay_data_frame(frame.msg_type, &frame.payload) {
            let wire_len = 4usize
                .saturating_add(sealed.len())
                .saturating_add(if relay {
                    RELAY_HEADER_LEN
                } else if matches!(endpoint, LinkEndpoint::TcpDirect(_)) {
                    4
                } else {
                    0
                });
            if relay && !self.config.p2p && self.relay_rx_shaper.is_enabled() {
                let outcome = self.relay_rx_shaper.push_lazy(
                    now,
                    || PendingRelayRx {
                        node_id,
                        endpoint,
                        frame: frame.clone(),
                        wire_len,
                    },
                    wire_len,
                );
                match outcome {
                    ShaperPush::Ready => {}
                    ShaperPush::Queued | ShaperPush::Dropped => {
                        self.update_shaper_traffic();
                        return (Vec::new(), true);
                    }
                }
                self.update_shaper_traffic();
            }
            return (
                self.deliver_encrypted_data(
                    now, node_id, endpoint, frame, wire_len, relay,
                ),
                true,
            );
        }
        self.touch_session_path(node_id, endpoint, now);
        (
            self.handle_frame(now, node_id, frame, endpoint),
            true,
        )
    }

    fn deliver_encrypted_data(
        &mut self,
        now: Instant,
        node_id: NodeId,
        endpoint: LinkEndpoint,
        frame: Frame,
        wire_len: usize,
        relay: bool,
    ) -> Vec<Action> {
        self.record_rx_traffic(node_id, relay, wire_len);
        self.touch_session_path(node_id, endpoint, now);
        self.handle_frame(now, node_id, frame, endpoint)
    }

    fn touch_session_path(&mut self, node_id: NodeId, endpoint: LinkEndpoint, now: Instant) {
        let now_ms = self.millis(now);
        if let Some(session) = self.sessions.get_mut(&node_id) {
            let sample = PathSample::good(session.rtt_ms.unwrap_or(0.0).max(1.0));
            session.ensure_path(endpoint, now_ms, sample);
        }
        self.endpoint_to_node.insert(endpoint, node_id);
    }

    fn handle_frame(
        &mut self,
        now: Instant,
        from_node: NodeId,
        frame: Frame,
        endpoint: LinkEndpoint,
    ) -> Vec<Action> {
        match frame.msg_type {
            msg_type::PING if frame.payload.len() == 8 => self
                .send_frame_on_path(
                    now,
                    from_node,
                    endpoint,
                    &Frame::new(msg_type::PONG, frame.payload),
                )
                .into_iter()
                .collect(),
            msg_type::PONG if frame.payload.len() == 8 => {
                let now_ms = self.millis(now);
                let mut nonce = [0u8; 8];
                nonce.copy_from_slice(&frame.payload);
                if let Some(session) = self.sessions.get_mut(&from_node) {
                    if let Some((path_id, sent)) = session.pending_pings.remove(&nonce) {
                        let rtt = now
                            .saturating_duration_since(sent)
                            .as_secs_f64()
                            .mul_add(1000.0, 0.0);
                        let _ = session
                            .path_manager
                            .record_sample(path_id, now_ms, PathSample::good(rtt));
                        session.rebalance(now_ms);
                        if session.current == Some(path_id) {
                            session.rtt_ms = Some(rtt);
                        }
                    }
                }
                Vec::new()
            }
            msg_type::ROUTE_ANNOUNCE => {
                self.handle_route_announce(now, from_node, &frame.payload)
            }
            msg_type::DATA => {
                self.handle_inbound_ip(now, from_node, &frame.payload)
            }
            msg_type::E2E => {
                self.handle_e2e_frame(now, from_node, frame.payload)
            }
            msg_type::FLOOD => {
                self.handle_flood(now, from_node, &frame.payload)
            }
            msg_type::ETH_FRAME => self.handle_ethernet_frame_remote(
                now,
                from_node,
                &frame.payload,
            ),
            msg_type::PEER_EXCHANGE => self.handle_peer_exchange(
                now,
                from_node,
                &frame.payload,
            ),
            msg_type::PEER_QUIC_EXCHANGE => {
                self.handle_peer_quic_exchange(
                    now,
                    from_node,
                    &frame.payload,
                )
            }
            msg_type::REVOCATION => self.handle_revocation_frame(
                now,
                from_node,
                &frame.payload,
            ),
            _ => Vec::new(),
        }
    }

    fn handle_revocation_frame(
        &mut self,
        now: Instant,
        from_node: NodeId,
        payload: &[u8],
    ) -> Vec<Action> {
        let capable = self.sessions.get(&from_node).is_some_and(|session| {
            session
                .negotiated
                .capabilities
                .contains(Capabilities::REVOCATION)
        });
        if !capable {
            return Vec::new();
        }
        let Ok(signed) = SignedRevocationList::decode(payload) else {
            return Vec::new();
        };
        match self.apply_revocation_list(now, &signed) {
            Ok((true, actions)) => actions,
            _ => Vec::new(),
        }
    }

    fn handle_route_announce(
        &mut self,
        now: Instant,
        from_node: NodeId,
        payload: &[u8],
    ) -> Vec<Action> {
        if !self.sessions.contains_key(&from_node) {
            return Vec::new();
        }
        let Ok(signed) = SignedLsa::decode(payload) else {
            return Vec::new();
        };
        if self.revoked.contains(&signed.announcement.origin) {
            return Vec::new();
        }
        let updated = matches!(
            self.lsdb.insert_self_signed(signed),
            Ok(InsertOutcome::Updated)
        );
        if !updated {
            return Vec::new();
        }
        self.routes = self
            .lsdb
            .compute_routes_excluding(self.local_id, &self.revoked);
        let frame = Frame::new(msg_type::ROUTE_ANNOUNCE, payload.to_vec());
        let others: Vec<NodeId> = self
            .sessions
            .keys()
            .copied()
            .filter(|id| *id != from_node)
            .collect();
        others
            .into_iter()
            .filter_map(|id| self.send_frame_to(now, id, &frame))
            .collect()
    }

    fn send_known_lsas_to(
        &mut self,
        now: Instant,
        peer: NodeId,
    ) -> Vec<Action> {
        let encoded: Vec<Vec<u8>> = self
            .lsdb
            .iter()
            .filter(|lsa| lsa.announcement.origin != self.local_id)
            .filter_map(|lsa| lsa.encode().ok())
            .collect();
        encoded
            .into_iter()
            .filter_map(|payload| {
                self.send_frame_to(
                    now,
                    peer,
                    &Frame::new(msg_type::ROUTE_ANNOUNCE, payload),
                )
            })
            .collect()
    }

    fn handle_inbound_ip(
        &mut self,
        now: Instant,
        from_node: NodeId,
        packet: &[u8],
    ) -> Vec<Action> {
        if !self.enforce_acl(packet, Direction::Inbound, from_node) {
            return Vec::new();
        }
        let Some(dest) = ip::destination(packet) else {
            return Vec::new();
        };
        if self.is_local_ip(dest) {
            if let Some(datagram) = ip::udp_datagram(packet) {
                if self.overlay_ports.contains(&datagram.destination_port) {
                    let source = SocketAddr::new(
                        datagram.source,
                        datagram.source_port,
                    );
                    if self.config.role == NodeRole::Service {
                        if self.overlay_peers.len() >= 4_096 {
                            self.overlay_peers.clear();
                        }
                        self.overlay_peers.insert(
                            (datagram.destination_port, source),
                        );
                    }
                    return vec![Action::DeliverOverlayDatagram {
                        source,
                        destination_port: datagram.destination_port,
                        payload: datagram.payload.to_vec(),
                    }];
                }
            }
            if self.config.role == NodeRole::Service {
                return Vec::new();
            }
            return vec![Action::DeliverToTun {
                packet: packet.to_vec(),
            }];
        }
        if self.config.role == NodeRole::Core
            && self.config.wireguard.enabled()
        {
            if let Some(peer) = self.wireguard_peer_for(dest) {
                return vec![Action::WireGuardPacket {
                    peer,
                    packet: packet.to_vec(),
                }];
            }
        }
        if self.config.role == NodeRole::Service {
            return Vec::new();
        }
        let is_proxied_subnet = match dest {
            IpAddr::V4(ip) => self
                .config
                .subnet_proxy
                .is_some_and(|prefix| prefix.contains(ip)),
            IpAddr::V6(ip) => self
                .config
                .subnet_proxy_v6
                .is_some_and(|prefix| prefix.contains(ip)),
        };
        if is_proxied_subnet {
            return vec![Action::DeliverToTun {
                packet: packet.to_vec(),
            }];
        }
        let Some(next_hop) = self.routes.lookup(dest).and_then(|route| route.next_hop) else {
            return Vec::new();
        };
        if next_hop == from_node || !self.sessions.contains_key(&next_hop) {
            return Vec::new();
        }
        let mut forwarded = packet.to_vec();
        if !ip::decrement_ttl(&mut forwarded) {
            return Vec::new();
        }
        self.send_frame_with_flow(
            now,
            next_hop,
            &Frame::new(msg_type::DATA, forwarded),
            ip::flow_hash(packet),
        )
            .into_iter()
            .collect()
    }

    fn origin_ip(&self, node_id: NodeId) -> Option<IpAddr> {
        let mut addresses: Vec<IpAddr> = self
            .routes
            .entries()
            .iter()
            .filter(|route| route.origin == node_id && route.prefix.is_host())
            .map(|route| route.prefix.addr())
            .collect();
        addresses.sort_unstable();
        addresses.into_iter().next()
    }

    fn send_e2e_wrapped(
        &mut self,
        now: Instant,
        destination: NodeId,
        route_ip: IpAddr,
        kind: E2eKind,
        ttl: u8,
        flow_hash: Option<u64>,
        body: Vec<u8>,
    ) -> Option<Action> {
        if destination == self.local_id || ttl == 0 {
            return None;
        }
        let route = self.routes.lookup(route_ip)?.clone();
        if route.origin != destination {
            return None;
        }
        let next_hop = route.next_hop?;
        if next_hop == self.local_id {
            return None;
        }
        let envelope = E2eEnvelope {
            kind,
            ttl,
            src: self.local_id,
            dst: destination,
            destination: route_ip,
            body,
        }
        .encode()
        .ok()?;
        self.send_frame_with_flow(
            now,
            next_hop,
            &Frame::new(msg_type::E2E, envelope),
            flow_hash,
        )
    }

    fn send_e2e_packet(
        &mut self,
        now: Instant,
        origin: NodeId,
        destination: IpAddr,
        packet: &[u8],
    ) -> Vec<Action> {
        let ttl = ip::packet_ttl(packet).unwrap_or(E2E_INITIAL_TTL);
        if ttl == 0 {
            self.e2e_dropped += 1;
            return Vec::new();
        }
        let sealed = self
            .e2e_channels
            .get_mut(&origin)
            .and_then(|session| session.channel.seal(packet).ok());
        if let Some(body) = sealed {
            return self
                .send_e2e_wrapped(
                    now,
                    origin,
                    destination,
                    E2eKind::Data,
                    ttl,
                    ip::flow_hash(packet),
                    body,
                )
                .into_iter()
                .collect();
        }
        let queued = self
            .e2e_queue
            .entry(origin)
            .or_default()
            .push(now, destination, packet.to_vec());
        if !queued {
            self.e2e_dropped += 1;
            return Vec::new();
        }
        if self.e2e_out.contains_key(&origin)
            || self.e2e_in.contains_key(&origin)
            || self.e2e_channels.contains_key(&origin)
        {
            return Vec::new();
        }
        self.start_e2e_handshake(now, origin)
    }

    fn start_e2e_handshake(
        &mut self,
        now: Instant,
        peer: NodeId,
    ) -> Vec<Action> {
        if self.e2e_channels.contains_key(&peer)
            || self.e2e_out.contains_key(&peer)
            || self.e2e_in.contains_key(&peer)
        {
            return Vec::new();
        }
        self.begin_e2e_handshake(now, peer)
    }

    fn begin_e2e_handshake(
        &mut self,
        now: Instant,
        peer: NodeId,
    ) -> Vec<Action> {
        let Some(peer_ip) = self.origin_ip(peer) else {
            return Vec::new();
        };
        if self.e2e_out.len().saturating_add(self.e2e_in.len())
            >= MAX_PENDING_E2E_HANDSHAKES
        {
            self.handshake_dropped =
                self.handshake_dropped.saturating_add(1);
            return Vec::new();
        }
        let (machine, hello) = Initiator::new(
            SocketAddr::from(([0, 0, 0, 0], 0)),
            &self.config.identity,
            &self.overlay_handshake_cfg,
            now,
        );
        self.e2e_out.insert(peer, machine);
        self.send_e2e_wrapped(
            now,
            peer,
            peer_ip,
            E2eKind::Handshake,
            E2E_INITIAL_TTL,
            None,
            hello,
        )
        .into_iter()
        .collect()
    }

    fn flush_e2e_queue(
        &mut self,
        now: Instant,
        origin: NodeId,
    ) -> Vec<Action> {
        let Some(mut queue) = self.e2e_queue.remove(&origin) else {
            return Vec::new();
        };
        queue.prune(now);
        let mut actions = Vec::new();
        for (destination, packet, _) in queue.packets {
            let ttl = ip::packet_ttl(&packet).unwrap_or(E2E_INITIAL_TTL);
            let sealed = self
                .e2e_channels
                .get_mut(&origin)
                .and_then(|session| session.channel.seal(&packet).ok());
            match sealed {
                Some(body) => {
                    if let Some(action) = self.send_e2e_wrapped(
                        now,
                        origin,
                        destination,
                        E2eKind::Data,
                        ttl,
                        ip::flow_hash(&packet),
                        body,
                    ) {
                        actions.push(action);
                    } else {
                        self.e2e_dropped += 1;
                    }
                }
                None => self.e2e_dropped += 1,
            }
        }
        actions
    }

    fn route_e2e_output(
        &mut self,
        now: Instant,
        peer: NodeId,
        mut output: MachineOutput,
        initiator: bool,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        if let Some(peer_ip) = self.origin_ip(peer) {
            for send in output.sends.drain(..) {
                if let Some(action) = self.send_e2e_wrapped(
                    now,
                    peer,
                    peer_ip,
                    E2eKind::Handshake,
                    E2E_INITIAL_TTL,
                    None,
                    send,
                ) {
                    actions.push(action);
                }
            }
        }
        if let Some(established) = output.established {
            let accepted = established.peer.node_id == peer
                && established
                    .negotiated
                    .capabilities
                    .contains(Capabilities::OVERLAY_E2E);
            if accepted {
                self.e2e_out.remove(&peer);
                self.e2e_in.remove(&peer);
                self.e2e_channels.insert(
                    peer,
                    E2eSession::new(
                        established.channel,
                        initiator,
                        established.negotiated,
                        self.config.rekey_interval,
                        now,
                    ),
                );
                actions.extend(self.flush_e2e_queue(now, peer));
            } else {
                self.e2e_dropped += 1;
            }
        }
        actions
    }

    fn drive_e2e_out(
        &mut self,
        now: Instant,
        peer: NodeId,
        data: Option<&[u8]>,
    ) -> Vec<Action> {
        let Some(mut machine) = self.e2e_out.remove(&peer) else {
            return Vec::new();
        };
        let existing_session =
            self.e2e_channels.get(&peer).map(E2eSession::session_id);
        let result = match data {
            Some(data) => machine.on_datagram(
                now,
                &self.config.identity,
                &self.overlay_handshake_cfg,
                data,
            ),
            None => machine.on_timer(now),
        };
        match result {
            Ok(output) => {
                if !machine.is_done() && !machine.is_expired(now) {
                    self.e2e_out.insert(peer, machine);
                }
                let actions =
                    self.route_e2e_output(now, peer, output, true);
                self.schedule_e2e_rekey_retry_if_needed(
                    now,
                    peer,
                    existing_session,
                );
                actions
            }
            Err(_) => {
                self.e2e_dropped += 1;
                self.schedule_e2e_rekey_retry_if_needed(
                    now,
                    peer,
                    existing_session,
                );
                Vec::new()
            }
        }
    }

    fn schedule_e2e_rekey_retry_if_needed(
        &mut self,
        now: Instant,
        peer: NodeId,
        previous_session: Option<[u8; 8]>,
    ) {
        let Some(previous_session) = previous_session else {
            return;
        };
        if self.e2e_out.contains_key(&peer)
            || self.e2e_in.contains_key(&peer)
        {
            return;
        }
        let Some(session) = self.e2e_channels.get_mut(&peer) else {
            return;
        };
        if session.session_id() == previous_session {
            session.rekey_due = None;
            session.retry_due = Some(now + REKEY_RETRY_INTERVAL);
        }
    }

    fn drive_e2e_in(
        &mut self,
        now: Instant,
        peer: NodeId,
        data: Option<&[u8]>,
    ) -> Vec<Action> {
        let Some(mut machine) = self.e2e_in.remove(&peer) else {
            return Vec::new();
        };
        let result = match data {
            Some(data) => machine.on_datagram(
                now,
                &self.config.identity,
                &self.overlay_handshake_cfg,
                data,
            ),
            None => Ok(machine.on_timer(now)),
        };
        match result {
            Ok(output) => {
                if !machine.is_done() && !machine.is_expired(now) {
                    self.e2e_in.insert(peer, machine);
                }
                self.route_e2e_output(now, peer, output, false)
            }
            Err(_) => {
                self.e2e_dropped += 1;
                Vec::new()
            }
        }
    }

    fn handle_e2e_handshake(
        &mut self,
        now: Instant,
        peer: NodeId,
        peer_ip: IpAddr,
        body: &[u8],
    ) -> Vec<Action> {
        if !self.config.overlay_e2e {
            self.e2e_dropped += 1;
            return Vec::new();
        }
        if body.starts_with(&HELLO_MAGIC) {
            let Ok(hello) = Hello::decode(body) else {
                self.e2e_dropped += 1;
                return Vec::new();
            };
            if hello.echo == [0u8; 16] {
                if self.e2e_out.contains_key(&peer) {
                    if self.local_id < hello.node_id {
                        return Vec::new();
                    }
                    self.e2e_out.remove(&peer);
                }
                if self.e2e_in.get(&peer).is_some_and(|machine| {
                    !machine.matches_remote_hello(body)
                }) {
                    self.e2e_in.remove(&peer);
                }
                if !self.e2e_in.contains_key(&peer) {
                    if self.e2e_out.len().saturating_add(self.e2e_in.len())
                        >= MAX_PENDING_E2E_HANDSHAKES
                    {
                        self.handshake_dropped =
                            self.handshake_dropped.saturating_add(1);
                        return Vec::new();
                    }
                    let peer_addr =
                        SocketAddr::new(peer_ip, 0);
                    return match Responder::new(
                        peer_addr,
                        &self.config.identity,
                        &self.overlay_handshake_cfg,
                        body,
                        now,
                    ) {
                        Ok((machine, hello_b)) => {
                            self.e2e_in.insert(peer, machine);
                            self.send_e2e_wrapped(
                                now,
                                peer,
                                peer_ip,
                                E2eKind::Handshake,
                                E2E_INITIAL_TTL,
                                None,
                                hello_b,
                            )
                            .into_iter()
                            .collect()
                        }
                        Err(_) => {
                            self.e2e_dropped += 1;
                            Vec::new()
                        }
                    };
                }
                return self.drive_e2e_in(now, peer, Some(body));
            }
            if self.e2e_out.contains_key(&peer) {
                return self.drive_e2e_out(now, peer, Some(body));
            }
            if self.e2e_in.contains_key(&peer) {
                return self.drive_e2e_in(now, peer, Some(body));
            }
            self.e2e_dropped += 1;
            return Vec::new();
        }
        if self.e2e_out.contains_key(&peer) {
            self.drive_e2e_out(now, peer, Some(body))
        } else if self.e2e_in.contains_key(&peer) {
            self.drive_e2e_in(now, peer, Some(body))
        } else {
            self.answer_e2e_rekey_retry(
                now, peer, peer_ip, body,
            )
            .into_iter()
            .collect()
        }
    }

    fn answer_e2e_rekey_retry(
        &mut self,
        now: Instant,
        peer: NodeId,
        peer_ip: IpAddr,
        body: &[u8],
    ) -> Option<Action> {
        let session = self.e2e_channels.get_mut(&peer)?;
        let sealed = body.strip_prefix(DATA_MAGIC.as_slice())?;
        let mut plaintext =
            std::mem::take(&mut self.e2e_recv_buffer);
        if session.channel.open_into(sealed, &mut plaintext).is_err() {
            self.e2e_recv_buffer = plaintext;
            return None;
        }
        let Some(frame) = Frame::decode(&plaintext).ok() else {
            self.e2e_recv_buffer = plaintext;
            return None;
        };
        self.e2e_recv_buffer = plaintext;
        if frame.msg_type != msg_type::PING
            || frame.payload.len() != 8
        {
            return None;
        }
        let pong = Frame::new(msg_type::PONG, frame.payload);
        let header = pong.encode_header().ok()?;
        let body = session
            .channel
            .seal_prefixed_parts(
                &DATA_MAGIC,
                &[&header, pong.payload.as_ref()],
            )
            .ok()?;
        self.send_e2e_wrapped(
            now,
            peer,
            peer_ip,
            E2eKind::Handshake,
            E2E_INITIAL_TTL,
            None,
            body,
        )
    }

    fn handle_e2e_frame(
        &mut self,
        now: Instant,
        from_node: NodeId,
        payload: Bytes,
    ) -> Vec<Action> {
        let Ok(header) = E2eEnvelope::decode_header(&payload) else {
            self.e2e_dropped += 1;
            return Vec::new();
        };
        if self.revoked.contains(&header.src)
            || self.revoked.contains(&header.dst)
        {
            self.e2e_dropped += 1;
            return Vec::new();
        }
        if header.src == self.local_id {
            self.e2e_dropped += 1;
            return Vec::new();
        }
        if header.dst != self.local_id {
            if header.ttl <= 1 {
                self.e2e_dropped += 1;
                return Vec::new();
            }
            let Some(route) = self.routes.lookup(header.destination) else {
                self.e2e_dropped += 1;
                return Vec::new();
            };
            if route.origin != header.dst {
                self.e2e_dropped += 1;
                return Vec::new();
            }
            let Some(next_hop) = route.next_hop else {
                self.e2e_dropped += 1;
                return Vec::new();
            };
            if next_hop == self.local_id || next_hop == from_node {
                self.e2e_dropped += 1;
                return Vec::new();
            }
            let flow_hash = e2e_flow_hash(&header);
            let mut forwarded = payload.to_vec();
            forwarded[2] -= 1;
            let Some(action) = self.send_payload_with_flow(
                now,
                next_hop,
                msg_type::E2E,
                0,
                &forwarded,
                Some(flow_hash),
            ) else {
                self.e2e_dropped += 1;
                return Vec::new();
            };
            self.e2e_forwarded += 1;
            return vec![action];
        }
        let Some(route) = self.routes.lookup(header.destination) else {
            self.e2e_dropped += 1;
            return Vec::new();
        };
        if route.origin != self.local_id || !self.config.overlay_e2e {
            self.e2e_dropped += 1;
            return Vec::new();
        }
        let body = payload.slice(header.header_len..);
        match header.kind {
            E2eKind::Handshake => {
                let Some(peer_ip) = self.origin_ip(header.src) else {
                    self.e2e_dropped += 1;
                    return Vec::new();
                };
                self.handle_e2e_handshake(
                    now,
                    header.src,
                    peer_ip,
                    &body,
                )
            }
            E2eKind::Data => {
                if !self.e2e_channels.contains_key(&header.src) {
                    self.e2e_dropped += 1;
                    return self.start_e2e_handshake(now, header.src);
                }
                let mut packet =
                    std::mem::take(&mut self.e2e_recv_buffer);
                let opened = self
                    .e2e_channels
                    .get_mut(&header.src)
                    .map(|session| {
                        session.channel.open_into(&body, &mut packet)
                    })
                    .unwrap_or(Err(
                        bincore_crypto::CryptoError::WrongSession,
                    ));
                if opened.is_err() {
                    self.e2e_recv_buffer = packet;
                    self.e2e_dropped += 1;
                    return Vec::new();
                }
                if ip::destination(&packet) != Some(header.destination)
                    || !ip::set_packet_ttl(&mut packet, header.ttl)
                {
                    self.e2e_recv_buffer = packet;
                    self.e2e_dropped += 1;
                    return Vec::new();
                }
                let actions =
                    self.handle_inbound_ip(now, header.src, &packet);
                self.e2e_recv_buffer = packet;
                actions
            }
        }
    }

    fn drive_e2e_timers(&mut self, now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();
        let out_peers: Vec<NodeId> =
            self.e2e_out.keys().copied().collect();
        for peer in out_peers {
            actions.extend(self.drive_e2e_out(now, peer, None));
        }
        let in_peers: Vec<NodeId> =
            self.e2e_in.keys().copied().collect();
        for peer in in_peers {
            actions.extend(self.drive_e2e_in(now, peer, None));
        }
        let rekey_peers: Vec<NodeId> = self
            .e2e_channels
            .iter()
            .filter(|(_, session)| {
                session.initiator
                    && (session.rekey_due.is_some_and(|due| now >= due)
                        || session
                            .retry_due
                            .is_some_and(|due| now >= due))
            })
            .map(|(peer, _)| *peer)
            .collect();
        for peer in rekey_peers {
            if self.e2e_out.contains_key(&peer)
                || self.e2e_in.contains_key(&peer)
            {
                continue;
            }
            if let Some(session) = self.e2e_channels.get_mut(&peer) {
                session.rekey_due = None;
                session.retry_due = None;
            }
            actions.extend(self.begin_e2e_handshake(now, peer));
            if !self.e2e_out.contains_key(&peer) {
                if let Some(session) = self.e2e_channels.get_mut(&peer) {
                    session.retry_due =
                        Some(now + REKEY_RETRY_INTERVAL);
                }
            }
        }
        let mut expired = Vec::new();
        for (peer, queue) in &mut self.e2e_queue {
            queue.prune(now);
            if queue.packets.is_empty() {
                expired.push(*peer);
            }
        }
        for peer in expired {
            self.e2e_queue.remove(&peer);
        }
        let retry: Vec<NodeId> = self
            .e2e_queue
            .keys()
            .copied()
            .filter(|peer| {
                !self.e2e_channels.contains_key(peer)
                    && !self.e2e_out.contains_key(peer)
                    && !self.e2e_in.contains_key(peer)
            })
            .collect();
        for peer in retry {
            actions.extend(self.start_e2e_handshake(now, peer));
        }
        actions
    }

    fn enforce_acl(
        &mut self,
        packet: &[u8],
        direction: Direction,
        peer: NodeId,
    ) -> bool {
        let allowed = PacketInfo::parse(packet).is_some_and(|info| {
            self.config
                .access_policy
                .is_allowed(&info, Some(peer), direction)
        });
        if !allowed {
            match direction {
                Direction::Inbound => self.acl_dropped_inbound += 1,
                Direction::Outbound => self.acl_dropped_outbound += 1,
            }
        }
        allowed
    }

    fn enforce_wireguard_acl(
        &mut self,
        packet: &[u8],
        direction: Direction,
    ) -> bool {
        let allowed = PacketInfo::parse(packet).is_some_and(|info| {
            self.config
                .access_policy
                .is_allowed(&info, None, direction)
        });
        if !allowed {
            match direction {
                Direction::Inbound => self.acl_dropped_inbound += 1,
                Direction::Outbound => self.acl_dropped_outbound += 1,
            }
        }
        allowed
    }

    fn wireguard_peer_for(&self, destination: IpAddr) -> Option<usize> {
        if self.config.role != NodeRole::Core {
            return None;
        }
        self.config
            .wireguard
            .peers
            .iter()
            .position(|peer| {
                peer.allowed_ips
                    .iter()
                    .any(|prefix| prefix.contains(destination))
            })
    }

    /// 线程无关的 WireGuard 边缘入口；调用方已通过标准握手认证 peer。
    pub fn handle_wireguard_packet(
        &mut self,
        now: Instant,
        peer: usize,
        packet: &[u8],
    ) -> Vec<Action> {
        if self.config.role != NodeRole::Core {
            return Vec::new();
        }
        let Some(peer_config) = self.config.wireguard.peers.get(peer)
        else {
            return Vec::new();
        };
        let Some(source) = ip::source(packet) else {
            return Vec::new();
        };
        let Some(destination) = ip::destination(packet) else {
            return Vec::new();
        };
        if !peer_config
            .allowed_ips
            .iter()
            .any(|prefix| prefix.contains(source))
            || packet.len() > self.config.mtu
            || !self.enforce_wireguard_acl(packet, Direction::Inbound)
        {
            return Vec::new();
        }
        if self.is_local_ip(destination) {
            if let Some(datagram) = ip::udp_datagram(packet) {
                if self
                    .overlay_ports
                    .contains(&datagram.destination_port)
                {
                    let source = SocketAddr::new(
                        datagram.source,
                        datagram.source_port,
                    );
                    self.overlay_peers
                        .insert((datagram.destination_port, source));
                    return vec![Action::DeliverOverlayDatagram {
                        source,
                        destination_port: datagram.destination_port,
                        payload: datagram.payload.to_vec(),
                    }];
                }
            }
            return vec![Action::DeliverToTun {
                packet: packet.to_vec(),
            }];
        }
        if let Some(target) = self.wireguard_peer_for(destination) {
            let mut forwarded = packet.to_vec();
            if !ip::decrement_ttl(&mut forwarded) {
                return Vec::new();
            }
            return vec![Action::WireGuardPacket {
                peer: target,
                packet: forwarded,
            }];
        }
        let is_proxied_subnet = match destination {
            IpAddr::V4(ip) => self
                .config
                .subnet_proxy
                .is_some_and(|prefix| prefix.contains(ip)),
            IpAddr::V6(ip) => self
                .config
                .subnet_proxy_v6
                .is_some_and(|prefix| prefix.contains(ip)),
        };
        if is_proxied_subnet {
            return vec![Action::DeliverToTun {
                packet: packet.to_vec(),
            }];
        }
        let Some(route) = self.routes.lookup(destination).cloned() else {
            return Vec::new();
        };
        let Some(next_hop) = route.next_hop else {
            return Vec::new();
        };
        if next_hop == self.local_id
            || !self.sessions.contains_key(&next_hop)
        {
            return Vec::new();
        }
        let mut forwarded = packet.to_vec();
        if !ip::decrement_ttl(&mut forwarded) {
            return Vec::new();
        }
        if self.config.overlay_e2e {
            return self.send_e2e_packet(
                now,
                route.origin,
                destination,
                &forwarded,
            );
        }
        self.send_frame_with_flow(
            now,
            next_hop,
            &Frame::new(msg_type::DATA, forwarded),
            ip::flow_hash(packet),
        )
        .into_iter()
        .collect()
    }

    fn send_frame_to(
        &mut self,
        now: Instant,
        node_id: NodeId,
        frame: &Frame,
    ) -> Option<Action> {
        self.send_frame_with_flow(now, node_id, frame, None)
    }

    fn send_payload_to(
        &mut self,
        now: Instant,
        node_id: NodeId,
        msg_type: u8,
        payload: &[u8],
    ) -> Option<Action> {
        self.send_payload_with_flow(
            now,
            node_id,
            msg_type,
            0,
            payload,
            None,
        )
    }

    fn send_frame_with_flow(
        &mut self,
        now: Instant,
        node_id: NodeId,
        frame: &Frame,
        flow_hash: Option<u64>,
    ) -> Option<Action> {
        self.send_payload_with_flow(
            now,
            node_id,
            frame.msg_type,
            frame.flags,
            &frame.payload,
            flow_hash,
        )
    }

    fn send_payload_with_flow(
        &mut self,
        now: Instant,
        node_id: NodeId,
        msg_type: u8,
        flags: u8,
        payload: &[u8],
        flow_hash: Option<u64>,
    ) -> Option<Action> {
        let now_ms = self.millis(now);
        let endpoint = self
            .sessions
            .get(&node_id)?
            .endpoint_for_flow(now_ms, flow_hash)?;
        self.send_payload_on_path(
            now,
            node_id,
            endpoint,
            msg_type,
            flags,
            payload,
        )
    }

    fn send_frame_on_path(
        &mut self,
        now: Instant,
        node_id: NodeId,
        endpoint: LinkEndpoint,
        frame: &Frame,
    ) -> Option<Action> {
        self.send_payload_on_path(
            now,
            node_id,
            endpoint,
            frame.msg_type,
            frame.flags,
            &frame.payload,
        )
    }

    fn send_payload_on_path(
        &mut self,
        now: Instant,
        node_id: NodeId,
        endpoint: LinkEndpoint,
        msg_type: u8,
        flags: u8,
        payload: &[u8],
    ) -> Option<Action> {
        if self.should_shape_tx(node_id, endpoint, msg_type, payload) {
            let wire_len = self.data_wire_len(endpoint, payload.len())?;
            let outcome = self.relay_tx_shaper.push_lazy(
                now,
                || PendingRelayTx {
                    node_id,
                    endpoint,
                    frame: Frame {
                        msg_type,
                        flags,
                        payload: Bytes::copy_from_slice(payload),
                    },
                },
                wire_len,
            );
            self.update_shaper_traffic();
            return match outcome {
                ShaperPush::Ready => self.send_payload_on_path_ready(
                    node_id, endpoint, msg_type, flags, payload,
                ),
                ShaperPush::Queued | ShaperPush::Dropped => None,
            };
        }
        self.send_payload_on_path_ready(
            node_id, endpoint, msg_type, flags, payload,
        )
    }

    fn should_shape_tx(
        &self,
        node_id: NodeId,
        endpoint: LinkEndpoint,
        msg_type: u8,
        payload: &[u8],
    ) -> bool {
        self.sessions.contains_key(&node_id)
            && !self.config.p2p
            && !endpoint.is_direct()
            && is_overlay_data_frame(msg_type, payload)
            && self.relay_tx_shaper.is_enabled()
    }

    fn data_wire_len(
        &self,
        endpoint: LinkEndpoint,
        payload_len: usize,
    ) -> Option<usize> {
        if payload_len > MAX_FRAME_PAYLOAD {
            return None;
        }
        let plaintext_len =
            FRAME_HEADER_LEN.saturating_add(payload_len);
        Some(
            plaintext_len
                .saturating_add(4 + DATA_HEADER_LEN + TAG_LEN)
                .saturating_add(if endpoint.is_direct() {
                    if matches!(endpoint, LinkEndpoint::TcpDirect(_)) {
                        4
                    } else {
                        0
                    }
                } else {
                    RELAY_HEADER_LEN
                }),
        )
    }

    fn send_payload_on_path_ready(
        &mut self,
        node_id: NodeId,
        endpoint: LinkEndpoint,
        msg_type: u8,
        flags: u8,
        payload: &[u8],
    ) -> Option<Action> {
        if !self.sessions.contains_key(&node_id) {
            return None;
        }
        if payload.len() > MAX_FRAME_PAYLOAD {
            return None;
        }
        let relay = !endpoint.is_direct();
        let data_frame = is_overlay_data_frame(msg_type, payload);
        let wire_len = self.data_wire_len(endpoint, payload.len())?;
        let mut header = [0u8; FRAME_HEADER_LEN];
        header[0] = msg_type;
        header[1] = flags;
        header[2..].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        let data = self
            .sessions
            .get_mut(&node_id)?
            .channel
            .seal_prefixed_parts(&DATA_MAGIC, &[&header, payload])
            .ok()?;
        if data_frame {
            self.record_tx_traffic(node_id, relay, wire_len);
            self.record_path_tx(node_id, endpoint, wire_len);
        }
        let action = self.wrap_action(endpoint, data);
        if matches!(endpoint, LinkEndpoint::TcpDirect(_)) {
            self.tcp_direct_tx_frames =
                self.tcp_direct_tx_frames.saturating_add(1);
        }
        Some(match action {
            Action::Send { to, data }
                if data_frame && matches!(endpoint, LinkEndpoint::Direct(_)) =>
            {
                Action::SendData {
                    node_id,
                    to,
                    data,
                }
            }
            action => action,
        })
    }

    fn record_tx_traffic(
        &mut self,
        node_id: NodeId,
        relay: bool,
        wire_len: usize,
    ) {
        if relay {
            self.traffic.relay_tx_packets =
                self.traffic.relay_tx_packets.saturating_add(1);
            self.traffic.relay_tx_bytes = self
                .traffic
                .relay_tx_bytes
                .saturating_add(wire_len as u64);
        } else {
            self.traffic.direct_tx_packets =
                self.traffic.direct_tx_packets.saturating_add(1);
            self.traffic.direct_tx_bytes = self
                .traffic
                .direct_tx_bytes
                .saturating_add(wire_len as u64);
        }
        if let Some(session) = self.sessions.get_mut(&node_id) {
            session.tx.record(wire_len);
            if relay {
                session.relay_tx.record(wire_len);
            }
        }
    }

    fn record_path_tx(
        &mut self,
        node_id: NodeId,
        endpoint: LinkEndpoint,
        wire_len: usize,
    ) {
        if let Some(session) = self.sessions.get_mut(&node_id) {
            session
                .path_tx
                .entry(endpoint.path_id())
                .or_default()
                .record(wire_len);
        }
    }

    fn record_rx_traffic(
        &mut self,
        node_id: NodeId,
        relay: bool,
        wire_len: usize,
    ) {
        if relay {
            self.traffic.relay_rx_packets =
                self.traffic.relay_rx_packets.saturating_add(1);
            self.traffic.relay_rx_bytes = self
                .traffic
                .relay_rx_bytes
                .saturating_add(wire_len as u64);
        } else {
            self.traffic.direct_rx_packets =
                self.traffic.direct_rx_packets.saturating_add(1);
            self.traffic.direct_rx_bytes = self
                .traffic
                .direct_rx_bytes
                .saturating_add(wire_len as u64);
        }
        if let Some(session) = self.sessions.get_mut(&node_id) {
            session.rx.record(wire_len);
            if relay {
                session.relay_rx.record(wire_len);
            }
        }
    }

    fn remove_session(&mut self, node_id: NodeId) {
        let Some(session) = self.sessions.remove(&node_id) else {
            return;
        };
        self.session_by_id.remove(&session.session_id());
        for path in &session.paths {
            if self.endpoint_to_node.get(&path.endpoint) == Some(&node_id) {
                self.endpoint_to_node.remove(&path.endpoint);
            }
        }
        self.l2_fdb.forget_node(node_id);
    }

    fn purge_node(&mut self, node_id: NodeId) {
        self.remove_session(node_id);
        self.endpoint_to_node
            .retain(|_, mapped| *mapped != node_id);
        self.e2e_out.remove(&node_id);
        self.e2e_in.remove(&node_id);
        self.e2e_channels.remove(&node_id);
        self.e2e_queue.remove(&node_id);
        self.known_peers.remove(&node_id);
        self.known_quic_endpoints.remove(&node_id);
        self.peer_exchange_seen.remove(&node_id);
        self.peer_quic_exchange_seen.remove(&node_id);
        self.peer_directory_generation =
            self.peer_directory_generation.saturating_add(1);
        self.lsdb.remove(&node_id);
        self.routes = self
            .lsdb
            .compute_routes_excluding(self.local_id, &self.revoked);
        self.l2_fdb.forget_node(node_id);
        self.flood_seen.retain(|(origin, _), _| *origin != node_id);
        self.l2_seen.retain(|(origin, _), _| *origin != node_id);
        self.relay_tx_shaper
            .retain(|item| item.node_id != node_id);
        self.relay_rx_shaper
            .retain(|item| item.node_id != node_id);
        self.update_shaper_traffic();
    }

    /// 根据当前邻居与本地前缀重建 LSA；序列号递增，可选向所有会话洪泛。
    fn rebuild_local_lsa(&mut self, now: Instant, send: bool) -> Vec<Action> {
        self.lsa_seq = self.lsa_seq.wrapping_add(1).max(1);
        let mut links: Vec<Link> = self
            .sessions
            .keys()
            .map(|neighbor| Link {
                neighbor: *neighbor,
                cost: LINK_COST,
            })
            .collect();
        links.sort_by_key(|link| link.neighbor);
        let mut prefixes =
            vec![IpPrefix::V4(PrefixV4::host(self.config.virtual_ip))];
        if let Some(subnet) = self.config.subnet_proxy {
            prefixes.push(IpPrefix::V4(subnet));
        }
        if let Some(address) = self.config.virtual_ipv6 {
            prefixes.push(IpPrefix::V6(PrefixV6::host(address)));
        }
        if let Some(subnet) = self.config.subnet_proxy_v6 {
            prefixes.push(IpPrefix::V6(subnet));
        }
        for peer in &self.config.wireguard.peers {
            for prefix in &peer.allowed_ips {
                if !prefixes.contains(prefix) {
                    prefixes.push(*prefix);
                }
            }
        }
        let announcement = LinkStateAnnouncement {
            origin: self.local_id,
            seq: self.lsa_seq,
            links,
            prefixes,
        };
        let Ok(signed) = SignedLsa::sign(announcement, &self.config.identity) else {
            return Vec::new();
        };
        let _ = self.lsdb.insert_self_signed(signed.clone());
        self.routes = self
            .lsdb
            .compute_routes_excluding(self.local_id, &self.revoked);
        if !send {
            return Vec::new();
        }
        let Ok(bytes) = signed.encode() else {
            return Vec::new();
        };
        let frame = Frame::new(msg_type::ROUTE_ANNOUNCE, bytes);
        let ids: Vec<NodeId> = self.sessions.keys().copied().collect();
        ids.into_iter()
            .filter_map(|id| self.send_frame_to(now, id, &frame))
            .collect()
    }
}

#[cfg(test)]
mod wireguard_tests {
    use super::*;
    use bincore_wg::{
        PresharedKey, PrivateKey, WireGuardConfig, WireGuardPeer,
    };

    fn prefix(address: Ipv4Addr, len: u8) -> IpPrefix {
        IpPrefix::new(IpAddr::V4(address), len).unwrap()
    }

    fn packet(
        source: Ipv4Addr,
        destination: Ipv4Addr,
    ) -> Vec<u8> {
        let mut packet = vec![0u8; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source.octets());
        packet[16..20].copy_from_slice(&destination.octets());
        packet[20..22].copy_from_slice(&1000u16.to_be_bytes());
        packet[22..24].copy_from_slice(&2000u16.to_be_bytes());
        packet[24..26].copy_from_slice(&8u16.to_be_bytes());
        packet
    }

    fn gateway() -> NodeState {
        let server =
            PrivateKey::from_bytes([31u8; 32]).unwrap();
        let client_a =
            PrivateKey::from_bytes([32u8; 32]).unwrap();
        let client_b =
            PrivateKey::from_bytes([33u8; 32]).unwrap();
        let mut config = NodeConfig::new(
            bincore_crypto::Identity::from_seed([34u8; 32]),
            [35u8; 32],
            Ipv4Addr::new(10, 144, 0, 1),
        );
        config.discovery.lan_discovery = false;
        config.discovery.peer_exchange = false;
        config.wireguard = WireGuardConfig {
            listen: Some("127.0.0.1:51821".parse().unwrap()),
            private_key: Some(server),
            peers: vec![
                WireGuardPeer {
                    public_key: client_a.public_key(),
                    preshared_key: None::<PresharedKey>,
                    allowed_ips: vec![
                        prefix(Ipv4Addr::new(10, 200, 0, 2), 32),
                        prefix(Ipv4Addr::new(192, 168, 50, 0), 24),
                    ],
                    endpoint: None,
                    keepalive_secs: 0,
                },
                WireGuardPeer {
                    public_key: client_b.public_key(),
                    preshared_key: None,
                    allowed_ips: vec![prefix(
                        Ipv4Addr::new(10, 201, 0, 2),
                        32,
                    )],
                    endpoint: None,
                    keepalive_secs: 0,
                },
            ],
        };
        NodeState::new(config, Instant::now())
    }

    #[test]
    fn wireguard_packets_validate_source_and_route_between_boundaries() {
        let mut state = gateway();
        let now = Instant::now();
        let virtual_ip = Ipv4Addr::new(10, 144, 0, 1);
        let client = Ipv4Addr::new(10, 200, 0, 2);
        let other = Ipv4Addr::new(10, 201, 0, 2);

        let actions = state.handle_ip_packet(now, &packet(virtual_ip, client));
        assert!(matches!(
            actions.as_slice(),
            [Action::WireGuardPacket { peer: 0, .. }]
        ));

        let actions =
            state.handle_wireguard_packet(now, 0, &packet(client, virtual_ip));
        assert!(matches!(
            actions.as_slice(),
            [Action::DeliverToTun { .. }]
        ));

        let spoofed = packet(Ipv4Addr::new(10, 200, 0, 99), virtual_ip);
        assert!(state.handle_wireguard_packet(now, 0, &spoofed).is_empty());

        let actions =
            state.handle_wireguard_packet(now, 0, &packet(client, other));
        assert!(matches!(
            actions.as_slice(),
            [Action::WireGuardPacket { peer: 1, packet }]
                if packet[8] == 63
        ));
        let mut expired = packet(client, other);
        expired[8] = 1;
        assert!(state
            .handle_wireguard_packet(now, 0, &expired)
            .is_empty());

        let actions = state.handle_inbound_ip(
            now,
            NodeId([7u8; 16]),
            &packet(virtual_ip, client),
        );
        assert!(matches!(
            actions.as_slice(),
            [Action::WireGuardPacket { peer: 0, .. }]
        ));

        let mut malformed = packet(client, virtual_ip);
        malformed.pop();
        assert!(state
            .handle_wireguard_packet(now, 0, &malformed)
            .is_empty());
    }

    #[test]
    fn wireguard_allowed_ips_are_published_in_the_gateway_lsa() {
        let state = gateway();
        let lsa = state
            .lsdb
            .get(&state.local_id)
            .expect("local LSA");
        assert!(lsa.announcement.prefixes.contains(
            &prefix(Ipv4Addr::new(10, 200, 0, 2), 32)
        ));
        assert!(lsa.announcement.prefixes.contains(
            &prefix(Ipv4Addr::new(192, 168, 50, 0), 24)
        ));
        assert!(lsa.announcement.prefixes.contains(
            &prefix(Ipv4Addr::new(10, 201, 0, 2), 32)
        ));
    }
}

#[cfg(test)]
mod tcp_direct_tests {
    use super::*;

    fn config(
        seed: u8,
        ip: Ipv4Addr,
        listen: SocketAddr,
        peers: Vec<SocketAddr>,
    ) -> NodeConfig {
        let mut config = NodeConfig::new(
            bincore_crypto::Identity::from_seed([seed; 32]),
            [0x55; 32],
            ip,
        );
        config.listen = listen;
        config.peers = peers;
        config.discovery.lan_discovery = false;
        config.discovery.peer_exchange = false;
        config.tcp_punch = true;
        config.handshake_retransmit = Duration::from_millis(20);
        config
    }

    fn deliver(
        states: &mut [NodeState],
        addresses: &[SocketAddr],
        now: Instant,
        initial: Vec<(usize, Vec<Action>)>,
    ) {
        let mut queue = VecDeque::new();
        for (sender, actions) in initial {
            for action in actions {
                queue.push_back((sender, action));
            }
        }
        let mut guard = 0usize;
        while let Some((sender, action)) = queue.pop_front() {
            guard += 1;
            assert!(guard < 100_000, "TCP direct message storm");
            let (target, actions) = match action {
                Action::SendTcpDirect { to, data } => {
                    let target = addresses
                        .iter()
                        .position(|address| *address == to)
                        .expect("TCP direct target");
                    let actions =
                        states[target].handle_tcp_direct_datagram(
                            now,
                            &data,
                            addresses[sender],
                        );
                    (target, actions)
                }
                Action::Send { to, data } => {
                    let Some(target) = addresses
                        .iter()
                        .position(|address| *address == to)
                    else {
                        continue;
                    };
                    let actions = states[target].handle_datagram(
                        now,
                        &data,
                        addresses[sender],
                    );
                    (target, actions)
                }
                _ => continue,
            };
            for action in actions {
                queue.push_back((target, action));
            }
        }
    }

    #[test]
    fn tcp_direct_handshake_installs_path_and_close_removes_it() {
        let now = Instant::now();
        let addr_a: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let addr_b: SocketAddr = "127.0.0.1:41002".parse().unwrap();
        let state_a = NodeState::new(
            config(
                1,
                Ipv4Addr::new(10, 190, 0, 1),
                addr_a,
                vec![addr_b],
            ),
            now,
        );
        let state_b = NodeState::new(
            config(
                2,
                Ipv4Addr::new(10, 190, 0, 2),
                addr_b,
                vec![addr_a],
            ),
            now,
        );
        let mut states = vec![state_a, state_b];
        let addresses = [addr_a, addr_b];
        states[0].set_bound_port(addr_a.port(), now);
        states[1].set_bound_port(addr_b.port(), now);
        let initial = vec![
            (0, states[0].handle_tcp_direct_connected(now, addr_b)),
            (1, states[1].handle_tcp_direct_connected(now, addr_a)),
        ];
        deliver(&mut states, &addresses, now, initial);
        for (state, remote) in
            states.iter().zip([addr_b, addr_a])
        {
            let session = state
                .sessions
                .values()
                .next()
                .expect("TCP direct session");
            assert!(session.paths.iter().any(|path| {
                path.endpoint == LinkEndpoint::TcpDirect(remote)
            }));
            assert!(state.snapshot().tcp_direct_connections == 1);
            assert!(state.snapshot().tcp_direct_tx_frames > 0);
            assert!(state.snapshot().tcp_direct_rx_frames > 0);
            assert!(state.traffic.relay_tx_bytes == 0);
        }
        let mut packet = vec![0u8; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 190, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 190, 0, 2]);
        packet[20..22].copy_from_slice(&1000u16.to_be_bytes());
        packet[22..24].copy_from_slice(&2000u16.to_be_bytes());
        packet[24..26].copy_from_slice(&8u16.to_be_bytes());
        let send = states[0]
            .handle_ip_packet(now, &packet)
            .into_iter()
            .find_map(|action| match action {
                Action::SendTcpDirect { to, data } if to == addr_b => {
                    Some(data)
                }
                _ => None,
            })
            .expect("overlay packet should use the TCP direct path");
        assert!(send.starts_with(&DATA_MAGIC));
        let delivered = states[1].handle_tcp_direct_datagram(
            now,
            &send,
            addr_a,
        );
        assert!(delivered.iter().any(|action| matches!(
            action,
            Action::DeliverToTun { packet: received }
                if received == &packet
        )));
        assert!(states[0].traffic.relay_tx_bytes == 0);
        let saved_peers = std::mem::take(&mut states[0].config.peers);
        assert!(states[0].tcp_punch_targets(now).contains(&addr_b));
        states[0].config.peers = saved_peers;
        states[0].handle_tcp_direct_closed(now, addr_b);
        assert!(states[0].sessions.is_empty());
        assert_eq!(states[0].snapshot().tcp_direct_connections, 0);
        assert!(states[0].tcp_punch_targets(now).contains(&addr_b));
        assert!(states[1].tcp_punch_targets(now).contains(&addr_a));
    }

    #[test]
    fn tcp_direct_reconnect_reactivates_existing_session() {
        let now = Instant::now();
        let addr_a: SocketAddr = "127.0.0.1:41003".parse().unwrap();
        let addr_b: SocketAddr = "127.0.0.1:41004".parse().unwrap();
        let relay: SocketAddr = "127.0.0.1:42000".parse().unwrap();
        let mut states = vec![
            NodeState::new(
                config(
                    4,
                    Ipv4Addr::new(10, 190, 0, 4),
                    addr_a,
                    vec![addr_b],
                ),
                now,
            ),
            NodeState::new(
                config(
                    5,
                    Ipv4Addr::new(10, 190, 0, 5),
                    addr_b,
                    vec![addr_a],
                ),
                now,
            ),
        ];
        let addresses = [addr_a, addr_b];
        states[0].set_bound_port(addr_a.port(), now);
        states[1].set_bound_port(addr_b.port(), now);
        let initial = vec![
            (
                0,
                states[0].handle_tcp_direct_connected(now, addr_b),
            ),
            (
                1,
                states[1].handle_tcp_direct_connected(now, addr_a),
            ),
        ];
        deliver(&mut states, &addresses, now, initial);
        let id_a = states[0].local_id;
        let id_b = states[1].local_id;
        let session_id = states[0].sessions[&id_b].session_id();
        assert_eq!(states[1].sessions[&id_a].session_id(), session_id);
        let now_ms = states[0].millis(now);
        states[0]
            .sessions
            .get_mut(&id_b)
            .unwrap()
            .ensure_path(
                LinkEndpoint::Relay {
                    server: relay,
                    peer: id_a,
                },
                now_ms,
                PathSample::good(1.0),
            );
        states[1]
            .sessions
            .get_mut(&id_a)
            .unwrap()
            .ensure_path(
                LinkEndpoint::Relay {
                    server: relay,
                    peer: id_b,
                },
                now_ms,
                PathSample::good(1.0),
            );
        let tcp_path_id = states[0].sessions[&id_b]
            .path_for_endpoint(LinkEndpoint::TcpDirect(addr_b))
            .unwrap()
            .id;
        states[0]
            .sessions
            .get_mut(&id_b)
            .unwrap()
            .pending_pings
            .insert([0xaa; 8], (tcp_path_id, now));

        let _ = states[0].handle_tcp_direct_closed(now, addr_b);
        let _ = states[1].handle_tcp_direct_closed(now, addr_a);
        assert!(states[0].sessions.contains_key(&id_b));
        assert!(states[1].sessions.contains_key(&id_a));
        assert!(states[0].sessions[&id_b]
            .pending_pings
            .values()
            .all(|(path_id, _)| *path_id != tcp_path_id));

        let actions_a = states[0].handle_tcp_direct_connected(now, addr_b);
        let actions_b = states[1].handle_tcp_direct_connected(now, addr_a);
        for actions in [&actions_a, &actions_b] {
            assert_eq!(actions.len(), 1);
            match &actions[0] {
                Action::SendTcpDirect { data, .. } => {
                    assert!(data.starts_with(&DATA_MAGIC));
                }
                other => panic!("expected encrypted TCP path probe, got {other:?}"),
            }
        }
        deliver(
            &mut states,
            &addresses,
            now,
            vec![(0, actions_a), (1, actions_b)],
        );
        assert_eq!(states[0].sessions[&id_b].session_id(), session_id);
        assert_eq!(states[1].sessions[&id_a].session_id(), session_id);
        let session = &states[0].sessions[&id_b];
        let tcp_path = session
            .path_for_endpoint(LinkEndpoint::TcpDirect(addr_b))
            .expect("retained TCP direct path");
        assert_eq!(
            session.path_manager.is_usable(tcp_path.id, now_ms),
            Some(true)
        );
        assert!(session.paths.len() == 2);
        assert_eq!(
            states[0].endpoint_to_node.get(&LinkEndpoint::TcpDirect(addr_b)),
            Some(&id_b)
        );
    }

    #[test]
    fn non_p2p_mode_disables_tcp_punch_and_direct_frames() {
        let now = Instant::now();
        let local: SocketAddr = "127.0.0.1:41010".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:41011".parse().unwrap();
        let mut config = config(
            3,
            Ipv4Addr::new(10, 190, 0, 3),
            local,
            vec![remote],
        );
        config.p2p = false;
        config.upnp = true;
        let mut state = NodeState::new(config, now);
        state.set_bound_port(local.port(), now);
        assert!(!state.upnp_enabled());
        assert_eq!(
            state.upnp_snapshot.as_ref().unwrap().state,
            crate::upnp::UpnpState::Disabled
        );
        assert!(state.tcp_punch_targets(now).is_empty());
        assert!(state.handle_tcp_direct_connected(now, remote).is_empty());
        assert!(state
            .start_handshake(LinkEndpoint::TcpDirect(remote), now)
            .is_empty());
        assert!(state
            .handle_tcp_direct_datagram(now, b"frame", remote)
            .is_empty());
        assert_eq!(state.snapshot().tcp_direct_connections, 0);
    }

    #[test]
    fn upnp_mapping_is_published_in_signed_peer_record() {
        let now = Instant::now();
        let local: SocketAddr = "127.0.0.1:41020".parse().unwrap();
        let mapped: SocketAddr =
            "203.0.113.20:51820".parse().unwrap();
        let mut config = config(
            6,
            Ipv4Addr::new(10, 190, 0, 6),
            local,
            Vec::new(),
        );
        config.discovery.peer_exchange = true;
        let mut state = NodeState::new(config, now);
        state.set_bound_port(local.port(), now);
        state.set_upnp_mapping(Some(mapped));
        let record = state
            .local_signed_record(now)
            .expect("signed peer record");
        assert!(record.record.candidates.iter().any(|candidate| {
            candidate.kind == CandidateKind::ServerReflexive
                && candidate.addr == mapped
        }));
    }
}
