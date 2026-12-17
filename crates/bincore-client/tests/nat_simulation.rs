use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use bincore_client::{
    Action, DiscoveryConfig, LinkEndpoint, NodeConfig, NodeState,
};
use bincore_crypto::Identity;
use bincore_punch::{
    encode_binding_success, parse_binding_request, PunchConfig,
};
use bincore_server::{Registry, ServerConfig};
use bincore_signal::{
    RelayEnvelope, SignalMessage, RELAY_MAGIC, SIGNAL_MAGIC,
};

fn addr(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddr {
    SocketAddr::from(([a, b, c, d], port))
}

fn server_addr() -> SocketAddr {
    addr(198, 51, 100, 1, 51820)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NatPolicy {
    FullCone,
    RestrictedCone,
    PortRestrictedCone,
    Symmetric,
}

struct Nat {
    public_ip: Ipv4Addr,
    base_port: u16,
    next_port: u16,
    policy: NatPolicy,
    cone_ports: HashMap<SocketAddr, u16>,
    symmetric_ports: HashMap<(SocketAddr, SocketAddr), u16>,
    upstream: HashMap<SocketAddr, HashSet<SocketAddr>>,
}

impl Nat {
    fn new(policy: NatPolicy, public_ip: Ipv4Addr, base_port: u16) -> Self {
        Self {
            public_ip,
            base_port,
            next_port: base_port,
            policy,
            cone_ports: HashMap::new(),
            symmetric_ports: HashMap::new(),
            upstream: HashMap::new(),
        }
    }

    fn translate_out(&mut self, internal: SocketAddr, remote: SocketAddr) -> SocketAddr {
        let port = match self.policy {
            NatPolicy::Symmetric => {
                let next_port = self.next_port;
                *self
                    .symmetric_ports
                    .entry((internal, remote))
                    .or_insert_with(|| {
                        self.next_port = next_port.saturating_add(1);
                        next_port
                    })
            }
            _ => self
                .cone_ports
                .entry(internal)
                .or_insert(self.base_port)
                .to_owned(),
        };
        if matches!(
            self.policy,
            NatPolicy::RestrictedCone | NatPolicy::PortRestrictedCone
        ) {
            self.upstream.entry(internal).or_default().insert(remote);
        }
        SocketAddr::new(IpAddr::V4(self.public_ip), port)
    }

    fn translate_in(
        &self,
        public_destination: SocketAddr,
        source: SocketAddr,
    ) -> Option<(SocketAddr, SocketAddr)> {
        match self.policy {
            NatPolicy::Symmetric => self
                .symmetric_ports
                .iter()
                .find(|((_, remote), port)| {
                    **port == public_destination.port() && *remote == source
                })
                .map(|((internal, _), _)| (*internal, source)),
            NatPolicy::FullCone
            | NatPolicy::RestrictedCone
            | NatPolicy::PortRestrictedCone => {
                let (internal, _) = self
                    .cone_ports
                    .iter()
                    .find(|(_, port)| **port == public_destination.port())?;
                let allowed = match self.policy {
                    NatPolicy::FullCone => true,
                    NatPolicy::RestrictedCone => self
                        .upstream
                        .get(internal)
                        .is_some_and(|remotes| remotes.iter().any(|remote| remote.ip() == source.ip())),
                    NatPolicy::PortRestrictedCone => self
                        .upstream
                        .get(internal)
                        .is_some_and(|remotes| remotes.contains(&source)),
                    NatPolicy::Symmetric => unreachable!(),
                };
                allowed.then_some((*internal, source))
            }
        }
    }
}

struct SimServer {
    registry: Registry,
}

impl SimServer {
    fn new() -> Self {
        Self {
            registry: Registry::new(ServerConfig::default()),
        }
    }

    fn receive(
        &mut self,
        source: SocketAddr,
        data: &[u8],
        now_secs: u64,
    ) -> Vec<(SocketAddr, Vec<u8>)> {
        if let Ok(transaction_id) = parse_binding_request(data) {
            return vec![(
                source,
                encode_binding_success(transaction_id, source),
            )];
        }
        if data.starts_with(&SIGNAL_MAGIC) {
            let Ok(message) = SignalMessage::decode(data) else {
                return Vec::new();
            };
            return match message {
                SignalMessage::Register(signed) => {
                    let accepted = matches!(
                        self.registry.register(signed, source, now_secs),
                        Ok(true)
                    );
                    vec![(
                        source,
                        SignalMessage::RegisterAck { accepted }.encode(),
                    )]
                }
                SignalMessage::Lookup { network_id, target } => {
                    let record = self.registry.lookup(&network_id, target, now_secs);
                    vec![(
                        source,
                        SignalMessage::LookupResponse { record }.encode(),
                    )]
                }
                SignalMessage::ListPeers {
                    network_id,
                    after,
                    limit,
                } => {
                    let (records, next) = self.registry.list_page(
                        &network_id,
                        after,
                        usize::from(limit),
                        now_secs,
                    );
                    vec![(
                        source,
                        SignalMessage::ListPeersResponse { records, next }.encode(),
                    )]
                }
                _ => Vec::new(),
            };
        }
        if data.starts_with(&RELAY_MAGIC) {
            let Ok(envelope) = RelayEnvelope::decode(data) else {
                return Vec::new();
            };
            if let Some(destination) = self.registry.resolve_relay(
                source,
                envelope.src,
                envelope.dst,
                now_secs,
            ) {
                return vec![(destination, data.to_vec())];
            }
        }
        Vec::new()
    }
}

struct SimNode {
    state: NodeState,
    internal: SocketAddr,
    delivered: Vec<Vec<u8>>,
}

struct SimNetwork {
    nodes: Vec<SimNode>,
    nats: Vec<Nat>,
    server: SimServer,
    started: Instant,
    now: Instant,
    drop_every: Option<u64>,
    drop_relay: bool,
    transmitted: u64,
}

impl SimNetwork {
    fn two_nodes(
        policy_a: NatPolicy,
        policy_b: NatPolicy,
        overlay_e2e: bool,
        drop_every: Option<u64>,
    ) -> Self {
        Self::two_nodes_with_config(
            policy_a,
            policy_b,
            overlay_e2e,
            drop_every,
            |_, _| {},
        )
    }

    fn two_nodes_with_config(
        policy_a: NatPolicy,
        policy_b: NatPolicy,
        overlay_e2e: bool,
        drop_every: Option<u64>,
        configure: impl FnOnce(&mut NodeConfig, &mut NodeConfig),
    ) -> Self {
        let now = Instant::now();
        let key = [0x5au8; 32];
        let internal_a = addr(10, 0, 0, 1, 5000);
        let internal_b = addr(10, 0, 0, 2, 5000);
        let ip_a = Ipv4Addr::new(10, 200, 7, 1);
        let ip_b = Ipv4Addr::new(10, 200, 7, 2);
        let mut config_a = sim_config(101, key, ip_a, internal_a, overlay_e2e);
        config_a.listen = internal_a;
        let mut config_b = sim_config(102, key, ip_b, internal_b, overlay_e2e);
        config_b.listen = internal_b;
        configure(&mut config_a, &mut config_b);
        Self {
            nodes: vec![
                SimNode {
                    state: NodeState::new(config_a, now),
                    internal: internal_a,
                    delivered: Vec::new(),
                },
                SimNode {
                    state: NodeState::new(config_b, now),
                    internal: internal_b,
                    delivered: Vec::new(),
                },
            ],
            nats: vec![
                Nat::new(policy_a, Ipv4Addr::new(203, 0, 113, 10), 40000),
                Nat::new(policy_b, Ipv4Addr::new(203, 0, 113, 20), 40000),
            ],
            server: SimServer::new(),
            started: now,
            now,
            drop_every,
            drop_relay: false,
            transmitted: 0,
        }
    }

    fn pump(&mut self, initial: Vec<(usize, Vec<Action>)>) {
        let mut queue = VecDeque::new();
        for (sender, actions) in initial {
            for action in actions {
                queue.push_back((sender, action));
            }
        }
        let mut guard = 0usize;
        while let Some((sender, action)) = queue.pop_front() {
            guard += 1;
            assert!(guard < 500_000, "simulation message storm");
            match action {
                Action::Send { to, data }
                | Action::SendData { to, data, .. } => {
                    for (target, from, data) in self.send_through_nat(sender, to, data) {
                        let actions =
                            self.nodes[target].state.handle_datagram(self.now, &data, from);
                        for action in actions {
                            queue.push_back((target, action));
                        }
                    }
                }
                Action::DeliverToTun { packet } => {
                    self.nodes[sender].delivered.push(packet);
                }
                Action::DeliverOverlayDatagram { .. } => {}
        Action::DeliverEthernetFrame { .. } => {}
                Action::SendTlsSignal { .. }
                | Action::SendTlsRelay { .. }
                | Action::SendWssSignal { .. }
                | Action::SendWssRelay { .. }
                | Action::SendPollSignal { .. }
                | Action::SendPollRelay { .. }
                | Action::SendTcpDirect { .. } => {}
                Action::WireGuardPacket { .. } => {}
            }
        }
    }

    fn send_through_nat(
        &mut self,
        sender: usize,
        destination: SocketAddr,
        data: Vec<u8>,
    ) -> Vec<(usize, SocketAddr, Vec<u8>)> {
        let internal = self.nodes[sender].internal;
        let source = self.nats[sender].translate_out(internal, destination);
        self.transmit(source, destination, data)
    }

    fn transmit(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        data: Vec<u8>,
    ) -> Vec<(usize, SocketAddr, Vec<u8>)> {
        self.transmitted += 1;
        if self
            .drop_every
            .is_some_and(|every| self.transmitted % every == 0)
        {
            return Vec::new();
        }
        if self.drop_relay && data.starts_with(&RELAY_MAGIC) {
            return Vec::new();
        }
        if destination == server_addr() {
            let elapsed = self.now.saturating_duration_since(self.started).as_secs();
            let responses = self.server.receive(source, &data, 1_000 + elapsed);
            let mut deliveries = Vec::new();
            for (public_destination, reply) in responses {
                let Some(index) = self
                    .nats
                    .iter()
                    .position(|nat| IpAddr::V4(nat.public_ip) == public_destination.ip())
                else {
                    continue;
                };
                if let Some((_, from)) =
                    self.nats[index].translate_in(public_destination, server_addr())
                {
                    deliveries.push((index, from, reply));
                }
            }
            return deliveries;
        }
        let Some(index) = self
            .nats
            .iter()
            .position(|nat| IpAddr::V4(nat.public_ip) == destination.ip())
        else {
            return Vec::new();
        };
        if let Some((_, from)) = self.nats[index].translate_in(destination, source) {
            vec![(index, from, data)]
        } else {
            Vec::new()
        }
    }

    fn tick(&mut self, step: Duration) {
        self.now += step;
        let now = self.now;
        let mut actions = Vec::with_capacity(self.nodes.len());
        for index in 0..self.nodes.len() {
            actions.push((index, self.nodes[index].state.on_timer(now)));
        }
        self.pump(actions);
    }

    fn advance(&mut self, duration: Duration) {
        let step = Duration::from_millis(20);
        let mut elapsed = Duration::ZERO;
        while elapsed < duration {
            self.tick(step);
            elapsed += step;
        }
    }

    fn wait_for_direct(&mut self) -> bool {
        for _ in 0..400 {
            self.advance(Duration::from_millis(20));
            let snapshot = self.nodes[0].state.snapshot();
            if snapshot.sessions.len() == 1
                && snapshot.sessions[0].current_path == "direct"
            {
                return true;
            }
        }
        false
    }
}

fn sim_config(
    seed: u8,
    network_key: [u8; 32],
    virtual_ip: Ipv4Addr,
    internal: SocketAddr,
    overlay_e2e: bool,
) -> NodeConfig {
    let mut config =
        NodeConfig::new(Identity::from_seed([seed; 32]), network_key, virtual_ip);
    config.listen = internal;
    config.rendezvous = Some(server_addr());
    config.discovery = DiscoveryConfig {
        refresh_interval: Duration::from_secs(1),
        retry_interval: Duration::from_millis(80),
        stun_timeout: Duration::from_millis(500),
        stun_retry_interval: Duration::from_millis(40),
        request_timeout: Duration::from_millis(600),
        request_retry_interval: Duration::from_millis(40),
        lan_discovery: false,
        peer_exchange: false,
        punch: PunchConfig {
            timeout: Duration::from_secs(2),
            interval: Duration::from_millis(50),
        },
        ..DiscoveryConfig::default()
    };
    config.handshake_timeout = Duration::from_secs(4);
    config.handshake_retransmit = Duration::from_millis(80);
    config.overlay_e2e = overlay_e2e;
    config
}

fn build_ipv4(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut packet = vec![0u8; 20 + payload.len()];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&total_len.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&src.octets());
    packet[16..20].copy_from_slice(&dst.octets());
    packet[20..].copy_from_slice(payload);
    let mut sum = 0u32;
    for chunk in packet[..20].chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    packet
}

fn deliver_from_a_to_b(sim: &mut SimNetwork, payload: &[u8]) {
    let packet = build_ipv4(
        Ipv4Addr::new(10, 200, 7, 1),
        Ipv4Addr::new(10, 200, 7, 2),
        payload,
    );
    let actions = sim.nodes[0]
        .state
        .handle_ip_packet(sim.now, &packet);
    sim.pump(vec![(0, actions)]);
    for _ in 0..200 {
        if !sim.nodes[1].delivered.is_empty() {
            break;
        }
        sim.tick(Duration::from_millis(20));
    }
    assert_eq!(
        sim.nodes[1].delivered.len(),
        1,
        "packet was not delivered; a={:?} b={:?}",
        sim.nodes[0].state.snapshot(),
        sim.nodes[1].state.snapshot()
    );
    assert_eq!(sim.nodes[1].delivered[0], packet);
}

fn build_udp_ipv4(
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut transport = Vec::with_capacity(8 + payload.len());
    transport.extend_from_slice(&src_port.to_be_bytes());
    transport.extend_from_slice(&dst_port.to_be_bytes());
    transport.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    transport.extend_from_slice(&[0, 0]);
    transport.extend_from_slice(payload);
    build_ipv4(src, dst, &transport)
}

#[test]
fn cone_nats_punch_direct_and_carry_end_to_end_traffic() {
    for policy in [
        NatPolicy::FullCone,
        NatPolicy::RestrictedCone,
        NatPolicy::PortRestrictedCone,
    ] {
        let mut sim =
            SimNetwork::two_nodes(policy, policy, true, None);
        assert!(
            sim.wait_for_direct(),
            "{policy:?} NAT pair should establish a direct path: {}",
            sim.nodes[0].state.snapshot().sessions[0].endpoint
        );
        let snapshot = sim.nodes[0].state.snapshot();
        assert_eq!(snapshot.sessions[0].current_path, "direct");
        assert_eq!(sim.nodes[1].state.snapshot().sessions[0].current_path, "direct");
        deliver_from_a_to_b(&mut sim, b"nat-direct-e2e");
    }
}

#[test]
fn symmetric_nats_fall_back_to_relay_and_still_deliver() {
    let mut sim = SimNetwork::two_nodes(
        NatPolicy::Symmetric,
        NatPolicy::Symmetric,
        true,
        None,
    );
    sim.advance(Duration::from_secs(4));
    let snapshot = sim.nodes[0].state.snapshot();
    assert_eq!(snapshot.sessions.len(), 1);
    assert_eq!(snapshot.sessions[0].current_path, "relay");
    assert_eq!(sim.nodes[1].state.snapshot().sessions[0].current_path, "relay");
    deliver_from_a_to_b(&mut sim, b"symmetric-nat-relay-e2e");
}

#[test]
fn packet_loss_still_converges_to_a_direct_encrypted_session() {
    let mut sim = SimNetwork::two_nodes(
        NatPolicy::PortRestrictedCone,
        NatPolicy::PortRestrictedCone,
        true,
        Some(7),
    );
    assert!(
        sim.wait_for_direct(),
        "retransmissions should recover the lost setup packets"
    );
    sim.drop_every = None;
    deliver_from_a_to_b(&mut sim, b"lossy-direct-e2e");
}

#[test]
fn forced_relay_tx_shaping_queues_and_smoothly_releases_excess() {
    let mut sim = SimNetwork::two_nodes_with_config(
        NatPolicy::Symmetric,
        NatPolicy::Symmetric,
        true,
        None,
        |config_a, config_b| {
            config_a.p2p = false;
            config_b.p2p = false;
            config_a.relay_tx_rate_kbps = 32;
            config_b.relay_rx_rate_kbps = 0;
        },
    );
    sim.advance(Duration::from_secs(4));
    assert_eq!(
        sim.nodes[0].state.snapshot().sessions[0].current_path,
        "relay"
    );
    let before = sim.nodes[0].state.snapshot().traffic;
    assert_eq!(before.relay_tx_rate_kbps, 32);
    let payload = vec![0x5au8; 1000];
    for _ in 0..5 {
        let packet = build_ipv4(
            Ipv4Addr::new(10, 200, 7, 1),
            Ipv4Addr::new(10, 200, 7, 2),
            &payload,
        );
        let actions = sim.nodes[0]
            .state
            .handle_ip_packet(sim.now, &packet);
        sim.pump(vec![(0, actions)]);
    }

    let queued = sim.nodes[0].state.snapshot().traffic;
    assert_eq!(queued.relay_tx_deferred_packets, 2);
    assert!(queued.relay_tx_queued_packets > 0);
    assert_eq!(queued.relay_tx_rate_limited_packets, 0);

    sim.advance(Duration::from_millis(1_500));
    let after = sim.nodes[0].state.snapshot().traffic;
    assert_eq!(sim.nodes[1].delivered.len(), 5);
    assert_eq!(after.relay_tx_packets - before.relay_tx_packets, 5);
    assert_eq!(after.relay_tx_queued_packets, 0);
    assert_eq!(after.relay_tx_rate_limited_packets, 0);
    assert!(after.relay_tx_bytes > before.relay_tx_bytes);
    let receiver = sim.nodes[1].state.snapshot().traffic;
    assert_eq!(receiver.relay_rx_bytes, after.relay_tx_bytes);
    assert_eq!(receiver.relay_rx_packets, 5);
}

#[test]
fn forced_relay_rx_shaping_queues_excess_on_receiver() {
    let mut sim = SimNetwork::two_nodes_with_config(
        NatPolicy::Symmetric,
        NatPolicy::Symmetric,
        false,
        None,
        |config_a, config_b| {
            config_a.p2p = false;
            config_b.p2p = false;
            config_a.relay_tx_rate_kbps = 0;
            config_b.relay_rx_rate_kbps = 32;
        },
    );
    sim.advance(Duration::from_secs(4));
    assert_eq!(
        sim.nodes[0].state.snapshot().sessions[0].current_path,
        "relay"
    );
    let payload = vec![0x3cu8; 1000];
    for _ in 0..5 {
        let packet = build_ipv4(
            Ipv4Addr::new(10, 200, 7, 1),
            Ipv4Addr::new(10, 200, 7, 2),
            &payload,
        );
        let actions = sim.nodes[0]
            .state
            .handle_ip_packet(sim.now, &packet);
        sim.pump(vec![(0, actions)]);
    }

    let sender = sim.nodes[0].state.snapshot().traffic;
    assert_eq!(sender.relay_tx_packets, 5);
    assert_eq!(sender.relay_tx_rate_limited_packets, 0);
    let queued = sim.nodes[1].state.snapshot().traffic;
    assert_eq!(queued.relay_rx_rate_kbps, 32);
    assert_eq!(queued.relay_rx_deferred_packets, 2);
    assert!(queued.relay_rx_queued_packets > 0);
    assert_eq!(queued.relay_rx_rate_limited_packets, 0);

    sim.advance(Duration::from_millis(1_500));
    assert_eq!(sim.nodes[1].delivered.len(), 5);
    let receiver = sim.nodes[1].state.snapshot().traffic;
    assert_eq!(receiver.relay_rx_packets, 5);
    assert_eq!(receiver.relay_rx_queued_packets, 0);
    assert_eq!(receiver.relay_rx_rate_limited_packets, 0);
}

#[test]
fn p2p_direct_traffic_ignores_relay_rate_limits() {
    let mut sim = SimNetwork::two_nodes_with_config(
        NatPolicy::FullCone,
        NatPolicy::FullCone,
        true,
        None,
        |config_a, config_b| {
            config_a.p2p = true;
            config_b.p2p = true;
            config_a.relay_tx_rate_kbps = 1;
            config_a.relay_rx_rate_kbps = 1;
            config_b.relay_tx_rate_kbps = 1;
            config_b.relay_rx_rate_kbps = 1;
        },
    );
    assert!(sim.wait_for_direct());
    let snapshot = sim.nodes[0].state.snapshot();
    assert_eq!(snapshot.traffic.relay_tx_rate_kbps, 0);
    assert_eq!(snapshot.traffic.relay_rx_rate_kbps, 0);
    sim.drop_every = None;
    let payload = vec![0xa5u8; 1000];
    for _ in 0..20 {
        let packet = build_ipv4(
            Ipv4Addr::new(10, 200, 7, 1),
            Ipv4Addr::new(10, 200, 7, 2),
            &payload,
        );
        let actions = sim.nodes[0]
            .state
            .handle_ip_packet(sim.now, &packet);
        sim.pump(vec![(0, actions)]);
    }
    assert_eq!(sim.nodes[1].delivered.len(), 20);
    let after = sim.nodes[0].state.snapshot().traffic;
    assert_eq!(after.direct_tx_packets, 20);
    assert_eq!(after.relay_tx_packets, 0);
    assert_eq!(after.relay_tx_deferred_packets, 0);
    assert_eq!(after.relay_rx_deferred_packets, 0);
    assert_eq!(after.relay_tx_rate_limited_packets, 0);
    assert_eq!(after.relay_rx_rate_limited_packets, 0);
}

fn path_tx_by_kind(
    snapshot: &bincore_client::NodeSnapshot,
    kind: &str,
) -> (u64, u64) {
    snapshot.sessions[0]
        .path_tx
        .iter()
        .filter(|path| path.kind == kind)
        .fold((0, 0), |(packets, bytes), path| {
            (packets + path.tx_packets, bytes + path.tx_bytes)
        })
}

fn send_flow(sim: &mut SimNetwork, src_port: u16, payload: &[u8]) -> usize {
    let before = sim.nodes[1].delivered.len();
    let packet = build_udp_ipv4(
        Ipv4Addr::new(10, 200, 7, 1),
        src_port,
        Ipv4Addr::new(10, 200, 7, 2),
        9_000,
        payload,
    );
    let actions = sim
        .nodes[0]
        .state
        .handle_ip_packet(sim.now, &packet);
    sim.pump(vec![(0, actions)]);
    sim.advance(Duration::from_millis(10));
    sim.nodes[1].delivered.len() - before
}

#[test]
fn multipath_spreads_flows_across_direct_and_relay_and_fails_over() {
    let mut sim = SimNetwork::two_nodes_with_config(
        NatPolicy::FullCone,
        NatPolicy::FullCone,
        false,
        None,
        |config_a, config_b| {
            config_a.multipath = true;
            config_b.multipath = true;
        },
    );
    assert!(sim.wait_for_direct());
    let peer = sim.nodes[0].state.snapshot().sessions[0].node_id;
    let relay = LinkEndpoint::Relay {
        server: server_addr(),
        peer,
    };
    let actions = sim
        .nodes[0]
        .state
        .add_session_path(peer, relay, sim.now);
    sim.pump(vec![(0, actions)]);
    sim.advance(Duration::from_millis(200));

    let snapshot = sim.nodes[0].state.snapshot();
    assert!(
        snapshot.sessions[0].multipath,
        "multipath should be reported in snapshot"
    );
    assert_eq!(
        snapshot.sessions[0].paths,
        2,
        "direct and relay paths should coexist: {:?}",
        snapshot.sessions[0]
    );

    let mut delivered = 0usize;
    let mut saw_direct = false;
    let mut saw_relay = false;
    for port in 10_000..10_064u16 {
        delivered += send_flow(&mut sim, port, b"multipath-flow");
        let snapshot = sim.nodes[0].state.snapshot();
        saw_direct = path_tx_by_kind(&snapshot, "direct").0 > 0;
        saw_relay = path_tx_by_kind(&snapshot, "relay").0 > 0;
        if saw_direct && saw_relay {
            break;
        }
    }
    assert!(
        saw_direct && saw_relay,
        "flows should be distributed across both healthy paths: {:?}",
        sim.nodes[0].state.snapshot().sessions[0].path_tx
    );
    assert!(
        delivered > 0,
        "multipath packets should still be delivered"
    );

    let before = sim.nodes[0].state.snapshot();
    for _ in 0..5 {
        assert_eq!(send_flow(&mut sim, 20_000, b"sticky-flow"), 1);
    }
    let after = sim.nodes[0].state.snapshot();
    let direct_delta = path_tx_by_kind(&after, "direct").0
        - path_tx_by_kind(&before, "direct").0;
    let relay_delta = path_tx_by_kind(&after, "relay").0
        - path_tx_by_kind(&before, "relay").0;
    assert_eq!(
        direct_delta + relay_delta,
        5,
        "all packets of one flow should be accounted on a path"
    );
    assert!(
        direct_delta == 5 || relay_delta == 5,
        "one flow must stay sticky to one path: direct={direct_delta} relay={relay_delta}"
    );

    // 阻断中继，等待健康探测超时后，原本走中继的流应自动切到直连。
    sim.drop_relay = true;
    sim.advance(Duration::from_millis(6_500));
    let before = sim.nodes[0].state.snapshot();
    let relay_before = path_tx_by_kind(&before, "relay").0;
    let direct_before = path_tx_by_kind(&before, "direct").0;
    let mut failover_delivered = 0usize;
    for port in 21_000..21_020u16 {
        failover_delivered += send_flow(&mut sim, port, b"failover-flow");
    }
    assert_eq!(failover_delivered, 20);
    let after = sim.nodes[0].state.snapshot();
    assert_eq!(path_tx_by_kind(&after, "relay").0, relay_before);
    assert_eq!(
        path_tx_by_kind(&after, "direct").0,
        direct_before + 20,
        "all flows should move to the remaining healthy direct path"
    );

    // 恢复中继后，健康探测成功会让该路径重新参与分流。
    sim.drop_relay = false;
    sim.advance(Duration::from_millis(6_000));
    let mut recovered_relay = false;
    for port in 22_000..22_064u16 {
        assert_eq!(send_flow(&mut sim, port, b"recovered-flow"), 1);
        if path_tx_by_kind(&sim.nodes[0].state.snapshot(), "relay").0 > relay_before
        {
            recovered_relay = true;
            break;
        }
    }
    assert!(
        recovered_relay,
        "relay path should recover and carry flows again after health probes succeed"
    );
}
