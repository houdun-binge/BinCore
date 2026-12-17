use std::collections::VecDeque;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use bincore_client::{
    derive_network_id, AccessPolicy, AclAction, AclRule, Action, Direction,
    NodeConfig, NodeState, PeerQuicConfig, PortRange, Protocol,
};
use bincore_crypto::{Identity, RevocationAuthority};
use bincore_proto::NodeId;
use bincore_route::{IpPrefix, PrefixV4, PrefixV6};
use zeroize::Zeroizing;

struct TestNode {
    state: NodeState,
    addr: SocketAddr,
    delivered: Vec<Vec<u8>>,
}

fn enqueue(
    nodes: &mut [TestNode],
    sender: usize,
    action: Action,
    queue: &mut VecDeque<(usize, usize, Vec<u8>)>,
) {
    match action {
        Action::Send { to, data } | Action::SendData { to, data, .. } => {
            if let Some(target) = nodes.iter().position(|node| node.addr == to) {
                queue.push_back((sender, target, data));
            }
        }
        Action::DeliverToTun { packet } => nodes[sender].delivered.push(packet),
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

fn deliver(nodes: &mut [TestNode], now: Instant, batch: Vec<(usize, Vec<Action>)>) {
    let mut queue = VecDeque::new();
    for (sender, actions) in batch {
        for action in actions {
            enqueue(nodes, sender, action, &mut queue);
        }
    }
    let mut guard = 0usize;
    while let Some((sender, target, data)) = queue.pop_front() {
        guard += 1;
        assert!(guard < 200_000, "message storm in test harness");
        let from = nodes[sender].addr;
        let actions = nodes[target].state.handle_datagram(now, &data, from);
        for action in actions {
            enqueue(nodes, target, action, &mut queue);
        }
    }
}

fn build_ipv4(src: Ipv4Addr, dst: Ipv4Addr, ttl: u8, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut packet = vec![0u8; 20 + payload.len()];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&total_len.to_be_bytes());
    packet[8] = ttl;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&src.octets());
    packet[16..20].copy_from_slice(&dst.octets());
    packet[20..].copy_from_slice(payload);
    let mut sum: u32 = 0;
    for chunk in packet[..20].chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    packet
}

fn build_ipv6(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    hop_limit: u8,
    next_header: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut packet = vec![0u8; 40 + payload.len()];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    packet[6] = next_header;
    packet[7] = hop_limit;
    packet[8..24].copy_from_slice(&src.octets());
    packet[24..40].copy_from_slice(&dst.octets());
    packet[40..].copy_from_slice(payload);
    packet
}

fn udp_v6(
    src: Ipv6Addr,
    src_port: u16,
    dst: Ipv6Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut udp = vec![0u8; 8 + payload.len()];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    build_ipv6(src, dst, 64, 17, &udp)
}

fn config(
    seed: u8,
    key: [u8; 32],
    ip: Ipv4Addr,
    listen: SocketAddr,
    peers: Vec<SocketAddr>,
) -> NodeConfig {
    config_with_policy(
        seed,
        key,
        ip,
        listen,
        peers,
        AccessPolicy::default(),
    )
}

fn config_with_policy(
    seed: u8,
    key: [u8; 32],
    ip: Ipv4Addr,
    listen: SocketAddr,
    peers: Vec<SocketAddr>,
    access_policy: AccessPolicy,
) -> NodeConfig {
    let mut config = NodeConfig::new(
        Identity::from_seed([seed; 32]),
        key,
        ip,
    );
    config.listen = listen;
    config.peers = peers;
    config.handshake_timeout = Duration::from_secs(5);
    config.handshake_retransmit = Duration::from_millis(20);
    config.access_policy = access_policy;
    config.discovery.lan_discovery = false;
    config.discovery.peer_exchange = false;
    config
}

fn tcp_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut transport = vec![0u8; 20 + payload.len()];
    transport[0..2].copy_from_slice(&source_port.to_be_bytes());
    transport[2..4].copy_from_slice(&destination_port.to_be_bytes());
    transport[12] = 0x50;
    transport[20..].copy_from_slice(payload);
    build_ipv4(src, dst, 64, &transport)
}

fn tcp_rule(
    action: AclAction,
    direction: Direction,
    port: u16,
) -> AclRule {
    AclRule {
        action,
        direction: Some(direction),
        source: None,
        destination: None,
        protocol: Protocol::Tcp,
        ports: Some(PortRange::new(port, port).unwrap()),
        peer: None,
    }
}

fn two_nodes(
    policy_a: AccessPolicy,
    policy_b: AccessPolicy,
) -> (Vec<TestNode>, Instant) {
    two_nodes_with_e2e(policy_a, policy_b, false)
}

fn two_nodes_with_e2e(
    policy_a: AccessPolicy,
    policy_b: AccessPolicy,
    overlay_e2e: bool,
) -> (Vec<TestNode>, Instant) {
    let now = Instant::now();
    let key = [45u8; 32];
    let addr_a: SocketAddr = "127.0.0.1:21001".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:21002".parse().unwrap();
    let ip_a = Ipv4Addr::new(10, 145, 0, 1);
    let ip_b = Ipv4Addr::new(10, 145, 0, 2);
    let mut config_a = config_with_policy(
        4,
        key,
        ip_a,
        addr_a,
        vec![addr_b],
        policy_a,
    );
    config_a.overlay_e2e = overlay_e2e;
    let mut config_b = config_with_policy(
        5,
        key,
        ip_b,
        addr_b,
        vec![addr_a],
        policy_b,
    );
    config_b.overlay_e2e = overlay_e2e;
    let nodes = vec![
        TestNode {
            state: NodeState::new(config_a, now),
            addr: addr_a,
            delivered: Vec::new(),
        },
        TestNode {
            state: NodeState::new(config_b, now),
            addr: addr_b,
            delivered: Vec::new(),
        },
    ];
    (nodes, now)
}

#[test]
fn peer_quic_requires_authenticated_session_data_before_delivery() {
    let now = Instant::now();
    let key = [46u8; 32];
    let address_a: SocketAddr = "127.0.0.1:21901".parse().unwrap();
    let address_b: SocketAddr = "127.0.0.1:21902".parse().unwrap();
    let quic_a: SocketAddr = "127.0.0.1:21911".parse().unwrap();
    let quic_b: SocketAddr = "127.0.0.1:21912".parse().unwrap();
    let ip_a = Ipv4Addr::new(10, 215, 0, 1);
    let ip_b = Ipv4Addr::new(10, 215, 0, 2);
    let mut config_a =
        config(81, key, ip_a, address_a, vec![address_b]);
    let mut config_b =
        config(82, key, ip_b, address_b, vec![address_a]);
    config_a.peer_quic = PeerQuicConfig {
        mappings: vec![(address_b, quic_b)],
        ..PeerQuicConfig::default()
    };
    config_b.peer_quic = PeerQuicConfig {
        mappings: vec![(address_a, quic_a)],
        ..PeerQuicConfig::default()
    };
    let mut nodes = vec![
        TestNode {
            state: NodeState::new(config_a, now),
            addr: address_a,
            delivered: Vec::new(),
        },
        TestNode {
            state: NodeState::new(config_b, now),
            addr: address_b,
            delivered: Vec::new(),
        },
    ];
    let initial = vec![
        (0, nodes[0].state.start_initiations(now)),
        (1, nodes[1].state.start_initiations(now)),
    ];
    deliver(&mut nodes, now, initial);
    assert_eq!(nodes[0].state.session_count(), 1);
    assert_eq!(nodes[1].state.session_count(), 1);

    let packet =
        build_ipv4(ip_a, ip_b, 64, b"authenticated-quic-data");
    let data = nodes[0]
        .state
        .handle_ip_packet(now, &packet)
        .into_iter()
        .find_map(|action| match action {
            Action::SendData { data, .. } => Some(data),
            _ => None,
        })
        .expect("established overlay data should be QUIC-eligible");
    let mut tampered = data.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x80;

    let (actions, accepted) =
        nodes[1].state.handle_peer_quic_datagram(now, &tampered);
    assert!(accepted.is_none());
    assert!(actions.is_empty());
    assert!(nodes[1].delivered.is_empty());

    let (actions, accepted) =
        nodes[1].state.handle_peer_quic_datagram(now, &data);
    assert!(accepted.is_some());
    deliver(&mut nodes, now, vec![(1, actions)]);
    assert_eq!(nodes[1].delivered, vec![packet]);
}

fn line_network() -> (Vec<TestNode>, Instant) {
    line_network_with_e2e([false; 3])
}

fn line_network_with_e2e(enabled: [bool; 3]) -> (Vec<TestNode>, Instant) {
    line_network_with_options(enabled, None)
}

fn line_network_with_options(
    enabled: [bool; 3],
    c_subnet: Option<PrefixV4>,
) -> (Vec<TestNode>, Instant) {
    let now = Instant::now();
    let key = [42u8; 32];
    let addr_a: SocketAddr = "127.0.0.1:20001".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:20002".parse().unwrap();
    let addr_c: SocketAddr = "127.0.0.1:20003".parse().unwrap();
    let ip_a = Ipv4Addr::new(10, 144, 0, 1);
    let ip_b = Ipv4Addr::new(10, 144, 0, 2);
    let ip_c = Ipv4Addr::new(10, 144, 0, 3);
    let mut configs = vec![
        config(1, key, ip_a, addr_a, vec![addr_b]),
        config(2, key, ip_b, addr_b, vec![addr_a, addr_c]),
        config(3, key, ip_c, addr_c, vec![addr_b]),
    ];
    for (config, enabled) in configs.iter_mut().zip(enabled) {
        config.overlay_e2e = enabled;
    }
    configs[2].subnet_proxy = c_subnet;
    let nodes = vec![
        TestNode {
            state: NodeState::new(configs.remove(0), now),
            addr: addr_a,
            delivered: Vec::new(),
        },
        TestNode {
            state: NodeState::new(configs.remove(0), now),
            addr: addr_b,
            delivered: Vec::new(),
        },
        TestNode {
            state: NodeState::new(configs.remove(0), now),
            addr: addr_c,
            delivered: Vec::new(),
        },
    ];
    (nodes, now)
}

fn ipv6_line_network(
    enabled: [bool; 3],
    subnet: Option<PrefixV6>,
    port_base: u16,
    seed_base: u8,
) -> (Vec<TestNode>, Instant, [Ipv6Addr; 3]) {
    let now = Instant::now();
    let key = [seed_base; 32];
    let addresses: [SocketAddr; 3] = [
        format!("127.0.0.1:{port_base}").parse().unwrap(),
        format!("127.0.0.1:{}", port_base + 1).parse().unwrap(),
        format!("127.0.0.1:{}", port_base + 2).parse().unwrap(),
    ];
    let ipv6 = [
        "fd00:144::1".parse::<Ipv6Addr>().unwrap(),
        "fd00:144::2".parse::<Ipv6Addr>().unwrap(),
        "fd00:144::3".parse::<Ipv6Addr>().unwrap(),
    ];
    let mut configs = vec![
        config(
            seed_base.wrapping_add(1),
            key,
            Ipv4Addr::new(10, 151, 0, 1),
            addresses[0],
            vec![addresses[1]],
        ),
        config(
            seed_base.wrapping_add(2),
            key,
            Ipv4Addr::new(10, 151, 0, 2),
            addresses[1],
            vec![addresses[0], addresses[2]],
        ),
        config(
            seed_base.wrapping_add(3),
            key,
            Ipv4Addr::new(10, 151, 0, 3),
            addresses[2],
            vec![addresses[1]],
        ),
    ];
    for (config, (address, e2e)) in
        configs.iter_mut().zip(ipv6.into_iter().zip(enabled))
    {
        config.virtual_ipv6 = Some(address);
        config.overlay_e2e = e2e;
    }
    configs[2].subnet_proxy_v6 = subnet;
    let nodes = configs
        .into_iter()
        .zip(addresses)
        .map(|(config, addr)| TestNode {
            state: NodeState::new(config, now),
            addr,
            delivered: Vec::new(),
        })
        .collect();
    (nodes, now, ipv6)
}

#[test]
fn overlay_e2e_subnet_traffic_is_delivered_only_after_endpoint_decryption() {
    let subnet = PrefixV4::new(Ipv4Addr::new(192, 168, 50, 99), 24).unwrap();
    let (mut nodes, now) =
        line_network_with_options([true, false, true], Some(subnet));
    let initial: Vec<(usize, Vec<Action>)> = (0..3)
        .map(|index| (index, nodes[index].state.start_initiations(now)))
        .collect();
    deliver(&mut nodes, now, initial);

    let packet = build_ipv4(
        Ipv4Addr::new(10, 144, 0, 1),
        Ipv4Addr::new(192, 168, 50, 10),
        64,
        b"lan-service",
    );
    let actions = nodes[0].state.handle_ip_packet(now, &packet);
    deliver(&mut nodes, now, vec![(0, actions)]);

    assert_eq!(nodes[2].delivered.len(), 1);
    assert_eq!(&nodes[2].delivered[0][16..20], &[192, 168, 50, 10]);
    assert_eq!(nodes[2].delivered[0][8], 63);
    assert_eq!(&nodes[2].delivered[0][20..], b"lan-service");
    assert!(nodes[1].state.snapshot().e2e_forwarded > 0);
}

#[test]
fn overlay_e2e_still_enforces_endpoint_acl() {
    let policy_b = AccessPolicy {
        default: AclAction::Deny,
        rules: vec![tcp_rule(
            AclAction::Allow,
            Direction::Inbound,
            22,
        )],
    };
    let (mut nodes, now) =
        two_nodes_with_e2e(AccessPolicy::default(), policy_b, true);
    let initial = (0..2)
        .map(|index| (index, nodes[index].state.start_initiations(now)))
        .collect();
    deliver(&mut nodes, now, initial);

    let source = Ipv4Addr::new(10, 145, 0, 1);
    let destination = Ipv4Addr::new(10, 145, 0, 2);
    let denied = tcp_packet(source, destination, 50000, 80, b"blocked");
    let actions = nodes[0].state.handle_ip_packet(now, &denied);
    deliver(&mut nodes, now, vec![(0, actions)]);
    assert!(nodes[1].delivered.is_empty());
    assert_eq!(nodes[1].state.snapshot().acl_dropped_inbound, 1);

    let allowed = tcp_packet(source, destination, 50000, 22, b"allowed");
    let actions = nodes[0].state.handle_ip_packet(now, &allowed);
    deliver(&mut nodes, now, vec![(0, actions)]);
    assert_eq!(nodes[1].delivered.len(), 1);
    assert_eq!(&nodes[1].delivered[0][40..], b"allowed");
}

#[test]
fn overlay_e2e_is_established_across_an_untrusted_relay_core() {
    let (mut nodes, now) = line_network_with_e2e([true, false, true]);
    let initial: Vec<(usize, Vec<Action>)> = (0..3)
        .map(|index| (index, nodes[index].state.start_initiations(now)))
        .collect();
    deliver(&mut nodes, now, initial);

    let packet = build_ipv4(
        Ipv4Addr::new(10, 144, 0, 1),
        Ipv4Addr::new(10, 144, 0, 3),
        64,
        b"sealed-through-relay",
    );
    let actions = nodes[0].state.handle_ip_packet(now, &packet);
    assert!(
        !actions.is_empty(),
        "packet should queue and start the e2e handshake"
    );
    deliver(&mut nodes, now, vec![(0, actions)]);

    assert_eq!(nodes[0].state.snapshot().e2e_channels, 1);
    assert_eq!(nodes[1].state.snapshot().e2e_channels, 0);
    assert_eq!(nodes[2].state.snapshot().e2e_channels, 1);
    assert!(nodes[1].state.snapshot().e2e_forwarded > 0);
    assert_eq!(nodes[2].delivered.len(), 1);
    assert_eq!(&nodes[2].delivered[0][12..16], &[10, 144, 0, 1]);
    assert_eq!(&nodes[2].delivered[0][16..20], &[10, 144, 0, 3]);
    assert_eq!(nodes[2].delivered[0][8], 63);
    assert_eq!(&nodes[2].delivered[0][20..], b"sealed-through-relay");

    let reply = build_ipv4(
        Ipv4Addr::new(10, 144, 0, 3),
        Ipv4Addr::new(10, 144, 0, 1),
        32,
        b"sealed-reply",
    );
    let actions = nodes[2].state.handle_ip_packet(now, &reply);
    deliver(&mut nodes, now, vec![(2, actions)]);
    assert_eq!(nodes[0].delivered.len(), 1);
    assert_eq!(nodes[0].delivered[0][8], 31);
    assert_eq!(&nodes[0].delivered[0][20..], b"sealed-reply");
}

#[test]
fn overlay_e2e_fails_closed_when_destination_disables_it() {
    let (mut nodes, now) = line_network_with_e2e([true, false, false]);
    let initial: Vec<(usize, Vec<Action>)> = (0..3)
        .map(|index| (index, nodes[index].state.start_initiations(now)))
        .collect();
    deliver(&mut nodes, now, initial);

    let packet = build_ipv4(
        Ipv4Addr::new(10, 144, 0, 1),
        Ipv4Addr::new(10, 144, 0, 3),
        64,
        b"must-not-downgrade",
    );
    let actions = nodes[0].state.handle_ip_packet(now, &packet);
    deliver(&mut nodes, now, vec![(0, actions)]);

    assert!(nodes[2].delivered.is_empty());
    assert_eq!(nodes[0].state.snapshot().e2e_channels, 0);
    assert_eq!(nodes[2].state.snapshot().e2e_channels, 0);
    assert!(nodes[2].state.snapshot().e2e_dropped > 0);
}

#[test]
fn overlay_e2e_simultaneous_initiation_converges_to_one_channel() {
    let (mut nodes, now) = line_network_with_e2e([true, false, true]);
    let initial: Vec<(usize, Vec<Action>)> = (0..3)
        .map(|index| (index, nodes[index].state.start_initiations(now)))
        .collect();
    deliver(&mut nodes, now, initial);

    let from_a = build_ipv4(
        Ipv4Addr::new(10, 144, 0, 1),
        Ipv4Addr::new(10, 144, 0, 3),
        64,
        b"from-a",
    );
    let from_c = build_ipv4(
        Ipv4Addr::new(10, 144, 0, 3),
        Ipv4Addr::new(10, 144, 0, 1),
        64,
        b"from-c",
    );
    let actions_a = nodes[0].state.handle_ip_packet(now, &from_a);
    let actions_c = nodes[2].state.handle_ip_packet(now, &from_c);
    deliver(
        &mut nodes,
        now,
        vec![(0, actions_a), (2, actions_c)],
    );

    assert_eq!(nodes[0].state.snapshot().e2e_channels, 1);
    assert_eq!(nodes[2].state.snapshot().e2e_channels, 1);
    assert_eq!(nodes[2].delivered.len(), 1);
    assert_eq!(&nodes[2].delivered[0][20..], b"from-a");
    assert_eq!(nodes[0].delivered.len(), 1);
    assert_eq!(&nodes[0].delivered[0][20..], b"from-c");
}

#[test]
fn restarted_node_replaces_link_and_e2e_channels_and_publishes_fresh_lsa() {
    let (mut nodes, now) = line_network_with_e2e([true, false, true]);
    let initial: Vec<(usize, Vec<Action>)> = (0..3)
        .map(|index| (index, nodes[index].state.start_initiations(now)))
        .collect();
    deliver(&mut nodes, now, initial);

    let first = build_ipv4(
        Ipv4Addr::new(10, 144, 0, 1),
        Ipv4Addr::new(10, 144, 0, 3),
        64,
        b"before-restart",
    );
    let actions = nodes[0].state.handle_ip_packet(now, &first);
    deliver(&mut nodes, now, vec![(0, actions)]);
    assert_eq!(nodes[2].delivered.len(), 1);
    assert_eq!(nodes[0].state.snapshot().e2e_channels, 1);
    assert_eq!(nodes[2].state.snapshot().e2e_channels, 1);

    std::thread::sleep(Duration::from_millis(1));
    let restart_at = Instant::now();
    let addr_a: SocketAddr = "127.0.0.1:20001".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:20002".parse().unwrap();
    let mut restarted = config(
        1,
        [42u8; 32],
        Ipv4Addr::new(10, 144, 0, 1),
        addr_a,
        vec![addr_b],
    );
    restarted.overlay_e2e = true;
    nodes[0].state = NodeState::new(restarted, restart_at);
    nodes[0].delivered.clear();

    let actions = nodes[0].state.start_initiations(restart_at);
    deliver(&mut nodes, restart_at, vec![(0, actions)]);
    assert_eq!(nodes[0].state.session_count(), 1);
    assert_eq!(nodes[1].state.session_count(), 2);
    assert_eq!(
        nodes[2]
            .state
            .route_next_hop(Ipv4Addr::new(10, 144, 0, 1)),
        Some(Some(nodes[1].state.local_id()))
    );

    let first_after_restart = build_ipv4(
        Ipv4Addr::new(10, 144, 0, 3),
        Ipv4Addr::new(10, 144, 0, 1),
        64,
        b"rekey-trigger",
    );
    let actions = nodes[2]
        .state
        .handle_ip_packet(restart_at, &first_after_restart);
    deliver(&mut nodes, restart_at, vec![(2, actions)]);
    assert_eq!(nodes[0].state.snapshot().e2e_channels, 1);
    assert_eq!(nodes[2].state.snapshot().e2e_channels, 1);

    let after_restart = build_ipv4(
        Ipv4Addr::new(10, 144, 0, 3),
        Ipv4Addr::new(10, 144, 0, 1),
        64,
        b"after-restart",
    );
    let actions = nodes[2]
        .state
        .handle_ip_packet(restart_at, &after_restart);
    deliver(&mut nodes, restart_at, vec![(2, actions)]);
    assert_eq!(nodes[0].delivered.len(), 1);
    assert_eq!(&nodes[0].delivered[0][20..], b"after-restart");
}

#[test]
fn three_node_line_forms_sessions_learns_routes_and_forwards_ip_packets() {
    let (mut nodes, now) = line_network();
    let ids: Vec<_> = nodes.iter().map(|node| node.state.local_id()).collect();

    let initial: Vec<(usize, Vec<Action>)> = (0..3)
        .map(|index| (index, nodes[index].state.start_initiations(now)))
        .collect();
    deliver(&mut nodes, now, initial);

    assert_eq!(nodes[0].state.session_count(), 1);
    assert_eq!(nodes[1].state.session_count(), 2);
    assert_eq!(nodes[2].state.session_count(), 1);
    assert!(nodes[0].state.session(ids[1]).is_some());
    assert!(nodes[1].state.session(ids[0]).is_some());
    assert!(nodes[1].state.session(ids[2]).is_some());
    assert!(nodes[2].state.session(ids[1]).is_some());

    // 多跳路由：A -> B -> C，C -> B -> A。
    assert_eq!(
        nodes[0].state.route_next_hop(Ipv4Addr::new(10, 144, 0, 3)),
        Some(Some(ids[1]))
    );
    assert_eq!(
        nodes[2].state.route_next_hop(Ipv4Addr::new(10, 144, 0, 1)),
        Some(Some(ids[1]))
    );
    assert_eq!(
        nodes[1].state.route_next_hop(Ipv4Addr::new(10, 144, 0, 1)),
        Some(Some(ids[0]))
    );
    // 自己的虚拟 IP 为本地路由。
    assert_eq!(
        nodes[0].state.route_next_hop(Ipv4Addr::new(10, 144, 0, 1)),
        Some(None)
    );

    // A 发出到 C 的 IP 包，经 B 转发，TTL 递减一次后到达 C 的 TUN。
    let packet = build_ipv4(
        Ipv4Addr::new(10, 144, 0, 1),
        Ipv4Addr::new(10, 144, 0, 3),
        64,
        b"hello-c",
    );
    let actions = nodes[0].state.handle_ip_packet(now, &packet);
    deliver(&mut nodes, now, vec![(0, actions)]);
    assert_eq!(nodes[2].delivered.len(), 1);
    let received = &nodes[2].delivered[0];
    assert_eq!(&received[12..16], &[10, 144, 0, 1]);
    assert_eq!(&received[16..20], &[10, 144, 0, 3]);
    assert_eq!(received[8], 63, "TTL decremented by forwarding node B");
    assert_eq!(&received[20..], b"hello-c");

    // 反向 C -> A。
    let reply = build_ipv4(
        Ipv4Addr::new(10, 144, 0, 3),
        Ipv4Addr::new(10, 144, 0, 1),
        10,
        b"hello-a",
    );
    let actions = nodes[2].state.handle_ip_packet(now, &reply);
    deliver(&mut nodes, now, vec![(2, actions)]);
    assert_eq!(nodes[0].delivered.len(), 1);
    assert_eq!(&nodes[0].delivered[0][20..], b"hello-a");

    // 未知目的地直接丢弃，不产生动作。
    let unknown = build_ipv4(
        Ipv4Addr::new(10, 144, 0, 1),
        Ipv4Addr::new(10, 144, 0, 99),
        64,
        b"nowhere",
    );
    assert!(nodes[0].state.handle_ip_packet(now, &unknown).is_empty());
}

#[test]
fn three_node_line_forwards_ipv6_and_delivers_ipv6_subnet_proxy() {
    let subnet = PrefixV6::new("fd00:144:50::99".parse().unwrap(), 64)
        .unwrap();
    let (mut nodes, now, _) =
        ipv6_line_network([false; 3], Some(subnet), 22001, 61);
    let initial: Vec<(usize, Vec<Action>)> = (0..3)
        .map(|index| (index, nodes[index].state.start_initiations(now)))
        .collect();
    deliver(&mut nodes, now, initial);
    let ids: Vec<_> = nodes.iter().map(|node| node.state.local_id()).collect();
    let target = "fd00:144:50::10".parse::<Ipv6Addr>().unwrap();
    assert_eq!(
        nodes[0].state.route_next_hop(target),
        Some(Some(ids[1]))
    );

    let packet = udp_v6(
        "fd00:144::1".parse().unwrap(),
        41000,
        target,
        8080,
        b"ipv6-subnet",
    );
    let actions = nodes[0].state.handle_ip_packet(now, &packet);
    deliver(&mut nodes, now, vec![(0, actions)]);
    assert_eq!(nodes[2].delivered.len(), 1);
    assert_eq!(&nodes[2].delivered[0][24..40], &target.octets());
    assert_eq!(nodes[2].delivered[0][7], 63);
    assert_eq!(&nodes[2].delivered[0][48..], b"ipv6-subnet");

    let reply = udp_v6(
        target,
        8080,
        "fd00:144::1".parse().unwrap(),
        41000,
        b"ipv6-reply",
    );
    let actions = nodes[2].state.handle_ip_packet(now, &reply);
    deliver(&mut nodes, now, vec![(2, actions)]);
    assert_eq!(nodes[0].delivered.len(), 1);
    assert_eq!(nodes[0].delivered[0][7], 63);
    assert_eq!(&nodes[0].delivered[0][48..], b"ipv6-reply");
}

#[test]
fn three_node_ipv6_overlay_e2e_keeps_subnet_traffic_encrypted_across_middle_hop() {
    let subnet = PrefixV6::new("fd00:144:51::99".parse().unwrap(), 64)
        .unwrap();
    let (mut nodes, now, _) =
        ipv6_line_network([true, false, true], Some(subnet), 22101, 71);
    let initial: Vec<(usize, Vec<Action>)> = (0..3)
        .map(|index| (index, nodes[index].state.start_initiations(now)))
        .collect();
    deliver(&mut nodes, now, initial);

    let target = "fd00:144:51::10".parse::<Ipv6Addr>().unwrap();
    let packet = udp_v6(
        "fd00:144::1".parse().unwrap(),
        42000,
        target,
        8443,
        b"ipv6-e2e",
    );
    let actions = nodes[0].state.handle_ip_packet(now, &packet);
    deliver(&mut nodes, now, vec![(0, actions)]);
    assert_eq!(nodes[0].state.snapshot().e2e_channels, 1);
    assert_eq!(nodes[1].state.snapshot().e2e_channels, 0);
    assert_eq!(nodes[2].state.snapshot().e2e_channels, 1);
    assert!(nodes[1].state.snapshot().e2e_forwarded > 0);
    assert_eq!(nodes[2].delivered.len(), 1);
    assert_eq!(nodes[2].delivered[0][7], 63);
    assert_eq!(&nodes[2].delivered[0][48..], b"ipv6-e2e");

    let reply = udp_v6(
        target,
        8443,
        "fd00:144::1".parse().unwrap(),
        42000,
        b"ipv6-e2e-reply",
    );
    let actions = nodes[2].state.handle_ip_packet(now, &reply);
    deliver(&mut nodes, now, vec![(2, actions)]);
    assert_eq!(nodes[0].delivered.len(), 1);
    assert_eq!(&nodes[0].delivered[0][48..], b"ipv6-e2e-reply");
}

#[test]
fn ipv6_acl_matches_source_destination_prefix_and_udp_port() {
    let now = Instant::now();
    let key = [82u8; 32];
    let addr_a: SocketAddr = "127.0.0.1:22201".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:22202".parse().unwrap();
    let ip_a: Ipv6Addr = "fd00:145::1".parse().unwrap();
    let ip_b: Ipv6Addr = "fd00:145::2".parse().unwrap();
    let policy_b = AccessPolicy {
        default: AclAction::Deny,
        rules: vec![AclRule {
            action: AclAction::Allow,
            direction: Some(Direction::Inbound),
            source: Some(IpPrefix::V6(
                PrefixV6::new("fd00:145::99".parse().unwrap(), 64).unwrap(),
            )),
            destination: Some(IpPrefix::V6(PrefixV6::host(ip_b))),
            protocol: Protocol::Udp,
            ports: Some(PortRange::new(53, 53).unwrap()),
            peer: None,
        }],
    };
    let mut config_a = config(83, key, Ipv4Addr::new(10, 152, 0, 1), addr_a, vec![addr_b]);
    let mut config_b = config(84, key, Ipv4Addr::new(10, 152, 0, 2), addr_b, vec![addr_a]);
    config_a.virtual_ipv6 = Some(ip_a);
    config_b.virtual_ipv6 = Some(ip_b);
    config_b.access_policy = policy_b;
    let mut nodes = vec![
        TestNode {
            state: NodeState::new(config_a, now),
            addr: addr_a,
            delivered: Vec::new(),
        },
        TestNode {
            state: NodeState::new(config_b, now),
            addr: addr_b,
            delivered: Vec::new(),
        },
    ];
    let initial = vec![
        (0, nodes[0].state.start_initiations(now)),
        (1, nodes[1].state.start_initiations(now)),
    ];
    deliver(&mut nodes, now, initial);

    let allowed = udp_v6(ip_a, 50000, ip_b, 53, b"dns");
    let actions = nodes[0].state.handle_ip_packet(now, &allowed);
    deliver(&mut nodes, now, vec![(0, actions)]);
    assert_eq!(nodes[1].delivered.len(), 1);

    let denied = udp_v6(ip_a, 50000, ip_b, 80, b"web");
    let actions = nodes[0].state.handle_ip_packet(now, &denied);
    deliver(&mut nodes, now, vec![(0, actions)]);
    assert_eq!(nodes[1].delivered.len(), 1);
    assert_eq!(nodes[1].state.snapshot().acl_dropped_inbound, 1);
}

#[test]
fn different_network_key_cannot_establish_session() {
    let (mut nodes, now) = line_network();
    let addr_d: SocketAddr = "127.0.0.1:20004".parse().unwrap();
    let addr_b = nodes[1].addr;
    nodes.push(TestNode {
        state: NodeState::new(
            config(
                9,
                [99u8; 32],
                Ipv4Addr::new(10, 144, 0, 4),
                addr_d,
                vec![addr_b],
            ),
            now,
        ),
        addr: addr_d,
        delivered: Vec::new(),
    });
    let ids: Vec<_> = nodes.iter().map(|node| node.state.local_id()).collect();
    let initial: Vec<(usize, Vec<Action>)> = (0..4)
        .map(|index| (index, nodes[index].state.start_initiations(now)))
        .collect();
    deliver(&mut nodes, now, initial);

    assert_eq!(nodes[3].state.session_count(), 0);
    assert!(nodes[1].state.session(ids[3]).is_none());
    assert_eq!(nodes[1].state.session_count(), 2);
    assert!(nodes[1].state.session(ids[0]).is_some());
    assert!(nodes[1].state.session(ids[2]).is_some());
}

#[test]
fn rolling_network_key_connects_legacy_peer_with_stable_network_id() {
    let now = Instant::now();
    let old_key = [93u8; 32];
    let new_key = [94u8; 32];
    let addr_a: SocketAddr = "127.0.0.1:21111".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:21112".parse().unwrap();
    let ip_a = Ipv4Addr::new(10, 144, 1, 1);
    let ip_b = Ipv4Addr::new(10, 144, 1, 2);
    let stable_network_id = derive_network_id(&old_key);
    let config_a =
        config(31, old_key, ip_a, addr_a, vec![addr_b]);
    let mut config_b =
        config(32, new_key, ip_b, addr_b, Vec::new());
    config_b.previous_network_key =
        Some(Zeroizing::new(old_key));
    config_b.network_id = Some(stable_network_id);
    let mut nodes = vec![
        TestNode {
            state: NodeState::new(config_a, now),
            addr: addr_a,
            delivered: Vec::new(),
        },
        TestNode {
            state: NodeState::new(config_b, now),
            addr: addr_b,
            delivered: Vec::new(),
        },
    ];
    let ids = [
        nodes[0].state.local_id(),
        nodes[1].state.local_id(),
    ];
    let initial = nodes[0].state.start_initiations(now);
    deliver(&mut nodes, now, vec![(0, initial)]);
    assert_eq!(nodes[0].state.network_id(), stable_network_id);
    assert_eq!(nodes[1].state.network_id(), stable_network_id);
    assert_eq!(
        nodes[0]
            .state
            .session(ids[1])
            .unwrap()
            .network_key_index,
        0
    );
    assert_eq!(
        nodes[1]
            .state
            .session(ids[0])
            .unwrap()
            .network_key_index,
        1
    );

    let packet =
        build_ipv4(ip_a, ip_b, 64, b"rolling-network-key");
    let actions = nodes[0].state.handle_ip_packet(now, &packet);
    deliver(&mut nodes, now, vec![(0, actions)]);
    assert_eq!(nodes[1].delivered, vec![packet]);
}

#[test]
fn rolling_network_key_pair_prefers_current_key() {
    let now = Instant::now();
    let old_key = [95u8; 32];
    let new_key = [96u8; 32];
    let stable_network_id = derive_network_id(&old_key);
    let addr_a: SocketAddr = "127.0.0.1:21113".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:21114".parse().unwrap();
    let mut config_a = config(
        33,
        new_key,
        Ipv4Addr::new(10, 144, 1, 3),
        addr_a,
        vec![addr_b],
    );
    config_a.previous_network_key =
        Some(Zeroizing::new(old_key));
    config_a.network_id = Some(stable_network_id);
    let mut config_b = config(
        34,
        new_key,
        Ipv4Addr::new(10, 144, 1, 4),
        addr_b,
        Vec::new(),
    );
    config_b.previous_network_key =
        Some(Zeroizing::new(old_key));
    config_b.network_id = Some(stable_network_id);
    let mut nodes = vec![
        TestNode {
            state: NodeState::new(config_a, now),
            addr: addr_a,
            delivered: Vec::new(),
        },
        TestNode {
            state: NodeState::new(config_b, now),
            addr: addr_b,
            delivered: Vec::new(),
        },
    ];
    let ids = [
        nodes[0].state.local_id(),
        nodes[1].state.local_id(),
    ];
    let initial = nodes[0].state.start_initiations(now);
    deliver(&mut nodes, now, vec![(0, initial)]);
    assert_eq!(
        nodes[0]
            .state
            .session(ids[1])
            .unwrap()
            .network_key_index,
        0
    );
    assert_eq!(
        nodes[1]
            .state
            .session(ids[0])
            .unwrap()
            .network_key_index,
        0
    );
}

#[test]
fn established_sessions_periodically_rekey_without_reconnecting() {
    let now = Instant::now();
    let key = [46u8; 32];
    let addr_a: SocketAddr = "127.0.0.1:21101".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:21102".parse().unwrap();
    let ip_a = Ipv4Addr::new(10, 146, 0, 1);
    let ip_b = Ipv4Addr::new(10, 146, 0, 2);
    let mut config_a = config(
        14,
        key,
        ip_a,
        addr_a,
        vec![addr_b],
    );
    let mut config_b = config(
        15,
        key,
        ip_b,
        addr_b,
        vec![addr_a],
    );
    config_a.rekey_interval = Duration::from_secs(10);
    config_b.rekey_interval = Duration::from_secs(10);
    let mut nodes = vec![
        TestNode {
            state: NodeState::new(config_a, now),
            addr: addr_a,
            delivered: Vec::new(),
        },
        TestNode {
            state: NodeState::new(config_b, now),
            addr: addr_b,
            delivered: Vec::new(),
        },
    ];
    let ids = [
        nodes[0].state.local_id(),
        nodes[1].state.local_id(),
    ];
    let initial = vec![
        (0, nodes[0].state.start_initiations(now)),
        (1, nodes[1].state.start_initiations(now)),
    ];
    deliver(&mut nodes, now, initial);
    let old_a = nodes[0].state.session(ids[1]).unwrap().session_id();
    let old_b = nodes[1].state.session(ids[0]).unwrap().session_id();
    assert_eq!(old_a, old_b);

    let rekey_at = now + Duration::from_secs(11);
    let actions = vec![
        (0, nodes[0].state.on_timer(rekey_at)),
        (1, nodes[1].state.on_timer(rekey_at)),
    ];
    deliver(&mut nodes, rekey_at, actions);
    let new_a = nodes[0].state.session(ids[1]).unwrap().session_id();
    let new_b = nodes[1].state.session(ids[0]).unwrap().session_id();
    assert_eq!(new_a, new_b);
    assert_ne!(old_a, new_a, "rekey must replace the session keys");

    let packet = build_ipv4(
        ip_a,
        ip_b,
        64,
        b"encrypted-after-rekey",
    );
    let actions = nodes[0]
        .state
        .handle_ip_packet(rekey_at, &packet);
    deliver(&mut nodes, rekey_at, vec![(0, actions)]);
    assert_eq!(nodes[1].delivered.len(), 1);
    assert_eq!(
        &nodes[1].delivered[0][20..],
        b"encrypted-after-rekey"
    );
}

fn two_e2e_nodes_with_rekey(
    seed_base: u8,
    port_base: u16,
) -> (Vec<TestNode>, Instant, [NodeId; 2]) {
    let now = Instant::now();
    let key = [seed_base; 32];
    let addr_a: SocketAddr =
        format!("127.0.0.1:{port_base}").parse().unwrap();
    let addr_b: SocketAddr =
        format!("127.0.0.1:{}", port_base + 1).parse().unwrap();
    let ip_a = Ipv4Addr::new(10, 150, 0, 1);
    let ip_b = Ipv4Addr::new(10, 150, 0, 2);
    let mut config_a = config(
        seed_base.wrapping_add(1),
        key,
        ip_a,
        addr_a,
        vec![addr_b],
    );
    let mut config_b = config(
        seed_base.wrapping_add(2),
        key,
        ip_b,
        addr_b,
        vec![addr_a],
    );
    config_a.overlay_e2e = true;
    config_b.overlay_e2e = true;
    config_a.rekey_interval = Duration::from_secs(10);
    config_b.rekey_interval = Duration::from_secs(10);
    let mut nodes = vec![
        TestNode {
            state: NodeState::new(config_a, now),
            addr: addr_a,
            delivered: Vec::new(),
        },
        TestNode {
            state: NodeState::new(config_b, now),
            addr: addr_b,
            delivered: Vec::new(),
        },
    ];
    let ids = [
        nodes[0].state.local_id(),
        nodes[1].state.local_id(),
    ];
    let initial = vec![
        (0, nodes[0].state.start_initiations(now)),
        (1, nodes[1].state.start_initiations(now)),
    ];
    deliver(&mut nodes, now, initial);
    let packet = build_ipv4(ip_a, ip_b, 64, b"establish-e2e");
    let actions = nodes[0].state.handle_ip_packet(now, &packet);
    deliver(&mut nodes, now, vec![(0, actions)]);
    assert_eq!(nodes[0].state.snapshot().e2e_channels, 1);
    assert_eq!(nodes[1].state.snapshot().e2e_channels, 1);
    (nodes, now, ids)
}

#[test]
fn e2e_rekey_keeps_old_channel_until_handshake_switches() {
    let (mut nodes, now, ids) =
        two_e2e_nodes_with_rekey(50, 21201);
    let old_a = nodes[0].state.e2e_session_id(ids[1]).unwrap();
    let old_b = nodes[1].state.e2e_session_id(ids[0]).unwrap();
    assert_eq!(old_a, old_b);

    let rekey_at = now + Duration::from_secs(11);
    let held = nodes[0].state.on_timer(rekey_at);
    assert!(!held.is_empty());
    let packet = build_ipv4(
        Ipv4Addr::new(10, 150, 0, 1),
        Ipv4Addr::new(10, 150, 0, 2),
        64,
        b"old-channel-during-rekey",
    );
    let actions = nodes[0]
        .state
        .handle_ip_packet(rekey_at, &packet);
    deliver(&mut nodes, rekey_at, vec![(0, actions)]);
    assert_eq!(nodes[1].delivered.len(), 2);
    assert_eq!(
        &nodes[1].delivered[1][20..],
        b"old-channel-during-rekey"
    );
    assert_eq!(nodes[0].state.e2e_session_id(ids[1]), Some(old_a));
    assert_eq!(nodes[1].state.e2e_session_id(ids[0]), Some(old_b));

    deliver(&mut nodes, rekey_at, vec![(0, held)]);
    let new_a = nodes[0].state.e2e_session_id(ids[1]).unwrap();
    let new_b = nodes[1].state.e2e_session_id(ids[0]).unwrap();
    assert_eq!(new_a, new_b);
    assert_ne!(old_a, new_a);

    let after = build_ipv4(
        Ipv4Addr::new(10, 150, 0, 1),
        Ipv4Addr::new(10, 150, 0, 2),
        64,
        b"new-channel-after-rekey",
    );
    let actions = nodes[0]
        .state
        .handle_ip_packet(rekey_at, &after);
    deliver(&mut nodes, rekey_at, vec![(0, actions)]);
    assert_eq!(nodes[1].delivered.len(), 3);
    assert_eq!(
        &nodes[1].delivered[2][20..],
        b"new-channel-after-rekey"
    );
}

#[test]
fn e2e_rekey_failure_preserves_old_channel_and_retries() {
    let (mut nodes, now, ids) =
        two_e2e_nodes_with_rekey(60, 21301);
    let old = nodes[0].state.e2e_session_id(ids[1]).unwrap();
    let rekey_at = now + Duration::from_secs(11);
    let actions = nodes[0].state.on_timer(rekey_at);
    let (handshakes, other): (Vec<_>, Vec<_>) = actions
        .into_iter()
        .partition(|action| {
            matches!(
                action,
                Action::Send { data, .. }
                    if data.starts_with(b"BCDA") && data.len() > 120
            )
        });
    assert!(!handshakes.is_empty());
    deliver(&mut nodes, rekey_at, vec![(0, other)]);
    let failed_at = rekey_at + Duration::from_secs(7);
    let actions = nodes[0].state.on_timer(failed_at);
    let other_actions = nodes[1].state.on_timer(failed_at);
    deliver(
        &mut nodes,
        failed_at,
        vec![(0, actions), (1, other_actions)],
    );
    assert_eq!(nodes[0].state.e2e_session_id(ids[1]), Some(old));

    let during_failure = build_ipv4(
        Ipv4Addr::new(10, 150, 0, 1),
        Ipv4Addr::new(10, 150, 0, 2),
        64,
        b"old-channel-after-failed-rekey",
    );
    let actions = nodes[0]
        .state
        .handle_ip_packet(failed_at, &during_failure);
    deliver(&mut nodes, failed_at, vec![(0, actions)]);
    assert_eq!(nodes[1].delivered.len(), 2);
    assert_eq!(nodes[0].state.e2e_session_id(ids[1]), Some(old));

    for seconds in (2..=31u64).step_by(2) {
        let at = failed_at + Duration::from_secs(seconds);
        let actions = vec![
            (0, nodes[0].state.on_timer(at)),
            (1, nodes[1].state.on_timer(at)),
        ];
        deliver(&mut nodes, at, actions);
    }
    for millis in (30..=150u64).step_by(30) {
        let at = failed_at + Duration::from_secs(31)
            + Duration::from_millis(millis);
        let actions = vec![
            (0, nodes[0].state.on_timer(at)),
            (1, nodes[1].state.on_timer(at)),
        ];
        deliver(&mut nodes, at, actions);
    }
    let new = nodes[0].state.e2e_session_id(ids[1]).unwrap();
    assert_ne!(old, new);
    assert_eq!(nodes[1].state.e2e_session_id(ids[0]), Some(new));
}

#[test]
fn simultaneous_e2e_rekey_converges_to_one_new_session() {
    let (mut nodes, now, ids) =
        two_e2e_nodes_with_rekey(70, 21401);
    let old = nodes[0].state.e2e_session_id(ids[1]).unwrap();
    let rekey_at = now + Duration::from_secs(11);
    let actions = vec![
        (0, nodes[0].state.on_timer(rekey_at)),
        (1, nodes[1].state.on_timer(rekey_at)),
    ];
    deliver(&mut nodes, rekey_at, actions);
    let mut retry_at = rekey_at;
    for _ in 0..4 {
        if nodes[0].state.e2e_session_id(ids[1]).is_some()
            && nodes[0].state.e2e_session_id(ids[1])
                == nodes[1].state.e2e_session_id(ids[0])
        {
            break;
        }
        retry_at += Duration::from_millis(30);
        let actions = vec![
            (0, nodes[0].state.on_timer(retry_at)),
            (1, nodes[1].state.on_timer(retry_at)),
        ];
        deliver(&mut nodes, retry_at, actions);
    }
    let new_a = nodes[0].state.e2e_session_id(ids[1]).unwrap();
    let new_b = nodes[1].state.e2e_session_id(ids[0]).unwrap();
    assert_eq!(new_a, new_b);
    assert_ne!(old, new_a);
    assert_eq!(nodes[0].state.snapshot().e2e_channels, 1);
    assert_eq!(nodes[1].state.snapshot().e2e_channels, 1);
}

#[test]
fn session_timeout_removes_peer_and_updates_routes() {
    let (mut nodes, now) = line_network();
    let ids: Vec<_> = nodes.iter().map(|node| node.state.local_id()).collect();
    let initial: Vec<(usize, Vec<Action>)> = (0..3)
        .map(|index| (index, nodes[index].state.start_initiations(now)))
        .collect();
    deliver(&mut nodes, now, initial);
    assert_eq!(nodes[0].state.session_count(), 1);

    // B 发起保活探测；模拟到 A 的单向路径持续丢包，C 仍能正常响应。
    let probe_at = now + Duration::from_secs(9);
    let addr_a = nodes[0].addr;
    let addr_b = nodes[1].addr;
    let actions_a: Vec<Action> = nodes[0]
        .state
        .on_timer(probe_at)
        .into_iter()
        .filter(|action| !matches!(action, Action::Send { to, .. } if *to == addr_b))
        .collect();
    let actions_b: Vec<Action> = nodes[1]
        .state
        .on_timer(probe_at)
        .into_iter()
        .filter(|action| !matches!(action, Action::Send { to, .. } if *to == addr_a))
        .collect();
    deliver(&mut nodes, probe_at, vec![(0, actions_a), (1, actions_b)]);
    assert!(nodes[1].state.session(ids[0]).is_some());
    assert!(nodes[1].state.session(ids[2]).is_some());

    let expire_at = probe_at + Duration::from_secs(4);
    let actions_a: Vec<Action> = nodes[0]
        .state
        .on_timer(expire_at)
        .into_iter()
        .filter(|action| !matches!(action, Action::Send { to, .. } if *to == addr_b))
        .collect();
    let actions_b: Vec<Action> = nodes[1]
        .state
        .on_timer(expire_at)
        .into_iter()
        .filter(|action| !matches!(action, Action::Send { to, .. } if *to == addr_a))
        .collect();
    deliver(
        &mut nodes,
        expire_at,
        vec![(0, actions_a), (1, actions_b)],
    );
    assert!(nodes[1].state.session(ids[0]).is_none());
    assert!(nodes[1].state.session(ids[2]).is_some());
    assert_ne!(
        nodes[0].state.route_next_hop(Ipv4Addr::new(10, 144, 0, 3)),
        Some(Some(ids[1]))
    );
}

fn revocable_line(
    overlay_e2e: bool,
) -> (
    Vec<TestNode>,
    Instant,
    RevocationAuthority,
    NodeConfig,
) {
    let authority = RevocationAuthority::from_seed([91u8; 32]);
    let now = Instant::now();
    let key = [92u8; 32];
    let addresses: [SocketAddr; 3] = [
        "127.0.0.1:23001".parse().unwrap(),
        "127.0.0.1:23002".parse().unwrap(),
        "127.0.0.1:23003".parse().unwrap(),
    ];
    let mut configs: Vec<NodeConfig> = (0..3)
        .map(|index| {
            let peers = match index {
                0 => vec![addresses[1]],
                1 => vec![addresses[0], addresses[2]],
                _ => vec![addresses[1]],
            };
            let mut config = config(
                101 + index as u8,
                key,
                Ipv4Addr::new(10, 146, 0, 1 + index as u8),
                addresses[index],
                peers,
            );
            config.revocation_authorities =
                vec![authority.trust(1)];
            config.overlay_e2e = overlay_e2e && index != 1;
            config
        })
        .collect();
    let fresh_third = configs[2].clone();
    let nodes = configs
        .drain(..)
        .zip(addresses)
        .map(|(config, addr)| TestNode {
            state: NodeState::new(config, now),
            addr,
            delivered: Vec::new(),
        })
        .collect();
    (nodes, now, authority, fresh_third)
}

#[test]
fn signed_revocation_propagates_purges_state_and_blocks_reentry() {
    let (mut nodes, now, authority, fresh_third) = revocable_line(true);
    let ids: Vec<_> = nodes.iter().map(|node| node.state.local_id()).collect();
    let initial: Vec<(usize, Vec<Action>)> = (0..3)
        .map(|index| (index, nodes[index].state.start_initiations(now)))
        .collect();
    deliver(&mut nodes, now, initial);
    let e2e_packet = build_ipv4(
        Ipv4Addr::new(10, 146, 0, 1),
        Ipv4Addr::new(10, 146, 0, 3),
        64,
        b"before-revocation",
    );
    let actions = nodes[0].state.handle_ip_packet(now, &e2e_packet);
    deliver(&mut nodes, now, vec![(0, actions)]);
    assert_eq!(nodes[0].state.snapshot().e2e_channels, 1);
    let signed = authority
        .sign(
            nodes[0].state.network_id(),
            1,
            1,
            1_800_000_000,
            vec![ids[2]],
        )
        .unwrap();
    let (changed, actions) = nodes[0]
        .state
        .apply_revocation_list(now, &signed)
        .unwrap();
    assert!(changed);
    deliver(&mut nodes, now, vec![(0, actions)]);

    for index in [0, 1] {
        assert_eq!(nodes[index].state.revoked_nodes(), vec![ids[2]]);
        assert!(nodes[index].state.session(ids[2]).is_none());
        assert!(nodes[index]
            .state
            .route_next_hop(Ipv4Addr::new(10, 146, 0, 3))
            .is_none());
    }
    assert!(nodes[0].state.session(ids[1]).is_some());
    assert_eq!(nodes[0].state.snapshot().e2e_channels, 0);
    assert!(nodes[0].state.e2e_session_id(ids[2]).is_none());

    let before = nodes[0].delivered.len();
    let blocked = build_ipv4(
        Ipv4Addr::new(10, 146, 0, 3),
        Ipv4Addr::new(10, 146, 0, 1),
        64,
        b"after-revocation",
    );
    let actions = nodes[2].state.handle_ip_packet(now, &blocked);
    deliver(&mut nodes, now, vec![(2, actions)]);
    assert_eq!(nodes[0].delivered.len(), before);
    assert_eq!(nodes[2].state.session_count(), 1);

    nodes[2].state = NodeState::new(fresh_third.clone(), now);
    let actions = nodes[2].state.start_initiations(now);
    deliver(&mut nodes, now, vec![(2, actions)]);
    assert!(nodes[1].state.session(ids[2]).is_none());
    assert_eq!(nodes[2].state.session_count(), 0);
    assert!(nodes[1].state.snapshot().handshake_dropped >= 1);

    assert_eq!(
        nodes[0]
            .state
            .route_next_hop(Ipv4Addr::new(10, 146, 0, 2)),
        Some(Some(ids[1]))
    );

    let wrong = RevocationAuthority::from_seed([93u8; 32])
        .sign(
            nodes[0].state.network_id(),
            99,
            1,
            1_800_000_009,
            vec![ids[1]],
        )
        .unwrap();
    assert!(nodes[0].state.apply_revocation_list(now, &wrong).is_err());
    assert_eq!(nodes[0].state.revoked_nodes(), vec![ids[2]]);
    let stale = authority
        .sign(
            nodes[0].state.network_id(),
            1,
            1,
            1_800_000_010,
            vec![ids[1]],
        )
        .unwrap();
    assert_eq!(
        nodes[0].state.apply_revocation_list(now, &stale).unwrap().0,
        false
    );
    assert_eq!(nodes[0].state.revoked_nodes(), vec![ids[2]]);

    let restored = authority
        .sign(
            nodes[0].state.network_id(),
            1,
            3,
            1_800_000_011,
            Vec::new(),
        )
        .unwrap();
    let (changed, actions) = nodes[0]
        .state
        .apply_revocation_list(now, &restored)
        .unwrap();
    assert!(changed);
    deliver(&mut nodes, now, vec![(0, actions)]);
    assert!(nodes[0].state.revoked_nodes().is_empty());
    assert!(nodes[1].state.revoked_nodes().is_empty());
    nodes[2].state = NodeState::new(fresh_third, now);
    let actions = nodes[2].state.start_initiations(now);
    deliver(&mut nodes, now, vec![(2, actions)]);
    assert!(nodes[1].state.session(ids[2]).is_some());
    assert!(nodes[2].state.session(ids[1]).is_some());
}

#[test]
fn revocation_authority_rotation_is_monotonic_by_epoch() {
    let now = Instant::now();
    let old = RevocationAuthority::from_seed([111u8; 32]);
    let new = RevocationAuthority::from_seed([112u8; 32]);
    let mut cfg = config(
        113,
        [114u8; 32],
        Ipv4Addr::new(10, 146, 1, 1),
        "127.0.0.1:23011".parse().unwrap(),
        Vec::new(),
    );
    cfg.revocation_authorities = vec![old.trust(1), new.trust(2)];
    let mut state = NodeState::new(cfg, now);
    let network = state.network_id();
    let revoked = NodeId([0xcd; 16]);
    let second_epoch = new
        .sign(network, 2, 1, 1_800_000_020, vec![revoked])
        .unwrap();
    let (changed, _) = state
        .apply_revocation_list(now, &second_epoch)
        .unwrap();
    assert!(changed);
    assert_eq!(state.revoked_nodes(), vec![revoked]);
    assert_eq!(state.snapshot().revocation_authority_epoch, Some(2));

    let old_key_at_maximum_sequence = old
        .sign(network, 1, u64::MAX, 1_800_000_021, Vec::new())
        .unwrap();
    let (changed, _) = state
        .apply_revocation_list(now, &old_key_at_maximum_sequence)
        .unwrap();
    assert!(!changed);
    assert_eq!(state.revoked_nodes(), vec![revoked]);

    let unpinned_epoch = new
        .sign(network, 3, 1, 1_800_000_022, Vec::new())
        .unwrap();
    assert!(state
        .apply_revocation_list(now, &unpinned_epoch)
        .is_err());
    assert_eq!(state.snapshot().revocation_authority_epoch, Some(2));
}

#[test]
fn acl_enforces_outbound_allowlist_before_encryption() {
    let policy_a = AccessPolicy {
        default: AclAction::Deny,
        rules: vec![tcp_rule(
            AclAction::Allow,
            Direction::Outbound,
            22,
        )],
    };
    let policy_b = AccessPolicy {
        default: AclAction::Deny,
        rules: vec![tcp_rule(
            AclAction::Allow,
            Direction::Inbound,
            22,
        )],
    };
    let (mut nodes, now) = two_nodes(policy_a, policy_b);
    let initial = (0..2)
        .map(|index| (index, nodes[index].state.start_initiations(now)))
        .collect();
    deliver(&mut nodes, now, initial);
    assert_eq!(nodes[0].state.session_count(), 1);

    let source = Ipv4Addr::new(10, 145, 0, 1);
    let destination = Ipv4Addr::new(10, 145, 0, 2);
    let denied = tcp_packet(source, destination, 50000, 80, b"blocked");
    assert!(nodes[0].state.handle_ip_packet(now, &denied).is_empty());
    assert!(nodes[1].delivered.is_empty());
    let snapshot = nodes[0].state.snapshot();
    assert_eq!(snapshot.acl_dropped_outbound, 1);
    assert_eq!(snapshot.acl_dropped_inbound, 0);

    let allowed = tcp_packet(source, destination, 50000, 22, b"allowed");
    let actions = nodes[0].state.handle_ip_packet(now, &allowed);
    deliver(&mut nodes, now, vec![(0, actions)]);
    assert_eq!(nodes[1].delivered, vec![allowed]);
    assert_eq!(nodes[0].state.snapshot().acl_dropped_outbound, 1);
}

#[test]
fn acl_enforces_inbound_filter_before_delivery() {
    let policy_a = AccessPolicy::default();
    let policy_b = AccessPolicy {
        default: AclAction::Deny,
        rules: vec![tcp_rule(
            AclAction::Allow,
            Direction::Inbound,
            22,
        )],
    };
    let (mut nodes, now) = two_nodes(policy_a, policy_b);
    let initial = (0..2)
        .map(|index| (index, nodes[index].state.start_initiations(now)))
        .collect();
    deliver(&mut nodes, now, initial);

    let source = Ipv4Addr::new(10, 145, 0, 1);
    let destination = Ipv4Addr::new(10, 145, 0, 2);
    let allowed = tcp_packet(source, destination, 50000, 22, b"allowed");
    let actions = nodes[0].state.handle_ip_packet(now, &allowed);
    deliver(&mut nodes, now, vec![(0, actions)]);
    assert_eq!(nodes[1].delivered, vec![allowed]);

    let denied = tcp_packet(source, destination, 50000, 80, b"blocked");
    let actions = nodes[0].state.handle_ip_packet(now, &denied);
    assert!(!actions.is_empty(), "sender allows it; receiver must filter it");
    deliver(&mut nodes, now, vec![(0, actions)]);
    assert_eq!(nodes[1].delivered.len(), 1);
    let snapshot = nodes[1].state.snapshot();
    assert_eq!(snapshot.acl_dropped_inbound, 1);
    assert_eq!(snapshot.acl_dropped_outbound, 0);
}

fn flood_network(full_mesh: bool, ttl: u8) -> (Vec<TestNode>, Instant) {
    flood_network_with_flags(full_mesh, ttl, [true; 3])
}

fn flood_network_with_flags(
    full_mesh: bool,
    ttl: u8,
    enabled: [bool; 3],
) -> (Vec<TestNode>, Instant) {
    let now = Instant::now();
    let key = [0x66u8; 32];
    let addresses: [SocketAddr; 3] = [
        "127.0.0.1:22101".parse().unwrap(),
        "127.0.0.1:22102".parse().unwrap(),
        "127.0.0.1:22103".parse().unwrap(),
    ];
    let addresses_list = |index: usize| {
        if full_mesh {
            (0..3)
                .filter(|other| *other != index)
                .map(|other| addresses[other])
                .collect()
        } else if index == 1 {
            vec![addresses[0], addresses[2]]
        } else if index == 0 {
            vec![addresses[1]]
        } else {
            vec![addresses[1]]
        }
    };
    let ips = [
        Ipv4Addr::new(10, 161, 0, 1),
        Ipv4Addr::new(10, 161, 0, 2),
        Ipv4Addr::new(10, 161, 0, 3),
    ];
    let mut configs: Vec<NodeConfig> = (0..3)
        .map(|index| {
            let mut config = config(
                20 + index as u8,
                key,
                ips[index],
                addresses[index],
                addresses_list(index),
            );
            config.broadcast = enabled[index];
            config.multicast = enabled[index];
            config.flood_ttl = ttl;
            config
        })
        .collect();
    let nodes = (0..3)
        .map(|index| TestNode {
            state: NodeState::new(configs.remove(0), now),
            addr: addresses[index],
            delivered: Vec::new(),
        })
        .collect();
    (nodes, now)
}

#[test]
fn flood_proxy_delivers_broadcast_and_multicast_without_duplicate_delivery() {
    let (mut nodes, now) = flood_network(true, 4);
    let initial = (0..3)
        .map(|index| (index, nodes[index].state.start_initiations(now)))
        .collect();
    deliver(&mut nodes, now, initial);

    let broadcast = build_ipv4(
        Ipv4Addr::new(10, 161, 0, 1),
        Ipv4Addr::new(10, 161, 0, 255),
        64,
        b"lan-discovery",
    );
    let actions = nodes[0].state.handle_ip_packet(now, &broadcast);
    deliver(&mut nodes, now, vec![(0, actions)]);
    assert!(nodes[0].delivered.is_empty());
    assert_eq!(nodes[1].delivered, vec![broadcast.clone()]);
    assert_eq!(nodes[2].delivered, vec![broadcast.clone()]);
    assert!(nodes[1].state.snapshot().traffic.flood_duplicate_packets > 0);
    assert!(nodes[2].state.snapshot().traffic.flood_duplicate_packets > 0);

    let multicast = build_ipv6(
        "fd00:161::1".parse().unwrap(),
        "ff02::fb".parse().unwrap(),
        1,
        17,
        &[0u8; 8],
    );
    let actions = nodes[0].state.handle_ip_packet(now, &multicast);
    deliver(&mut nodes, now, vec![(0, actions)]);
    assert_eq!(nodes[1].delivered.len(), 2);
    assert_eq!(nodes[2].delivered.len(), 2);
    assert_eq!(nodes[2].delivered[1], multicast);
}

#[test]
fn flood_ttl_bounds_forwarding_and_disabled_proxy_does_not_flood() {
    let (mut nodes, now) = flood_network(false, 1);
    let initial = (0..3)
        .map(|index| (index, nodes[index].state.start_initiations(now)))
        .collect();
    deliver(&mut nodes, now, initial);
    let packet = build_ipv4(
        Ipv4Addr::new(10, 161, 0, 1),
        Ipv4Addr::new(255, 255, 255, 255),
        64,
        b"ttl-limited",
    );
    let actions = nodes[0].state.handle_ip_packet(now, &packet);
    deliver(&mut nodes, now, vec![(0, actions)]);
    assert_eq!(nodes[1].delivered.len(), 1);
    assert!(nodes[2].delivered.is_empty());

    let (mut nodes, now) =
        flood_network_with_flags(false, 4, [true, false, true]);
    let initial = (0..3)
        .map(|index| (index, nodes[index].state.start_initiations(now)))
        .collect();
    deliver(&mut nodes, now, initial);
    let actions = nodes[0].state.handle_ip_packet(now, &packet);
    deliver(&mut nodes, now, vec![(0, actions)]);
    assert!(nodes[2].delivered.is_empty());
}
