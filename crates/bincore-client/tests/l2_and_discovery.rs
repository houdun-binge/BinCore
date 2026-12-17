use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use bincore_client::{
    derive_network_id, Action, NodeConfig, NodeState, PeerQuicConfig,
};
use bincore_crypto::{Identity, RevocationAuthority};
use zeroize::Zeroizing;

struct SimNode {
    state: NodeState,
    addr: SocketAddr,
    ethernet: Vec<Vec<u8>>,
}

fn enqueue(
    nodes: &mut [SimNode],
    sender: usize,
    action: Action,
    queue: &mut VecDeque<(usize, usize, Vec<u8>)>,
) {
    match action {
        Action::Send { to, data } | Action::SendData { to, data, .. } => {
            if let Some(target) =
                nodes.iter().position(|node| node.addr == to)
            {
                queue.push_back((sender, target, data));
            }
        }
        Action::DeliverEthernetFrame { frame } => {
            nodes[sender].ethernet.push(frame)
        }
        Action::DeliverToTun { .. }
        | Action::DeliverOverlayDatagram { .. }
        | Action::SendTlsSignal { .. }
        | Action::SendTlsRelay { .. }
        | Action::SendWssSignal { .. }
        | Action::SendWssRelay { .. }
        | Action::SendPollSignal { .. }
        | Action::SendPollRelay { .. }
        | Action::SendTcpDirect { .. } => {}
        Action::WireGuardPacket { .. } => {}
    }
}

fn flush(
    nodes: &mut [SimNode],
    now: Instant,
    batch: Vec<(usize, Vec<Action>)>,
) {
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

fn tick_all(nodes: &mut [SimNode], now: Instant) {
    let batch = nodes
        .iter_mut()
        .enumerate()
        .map(|(index, node)| (index, node.state.on_timer(now)))
        .collect();
    flush(nodes, now, batch);
}

fn establish(nodes: &mut [SimNode], now: &mut Instant, ticks: usize) {
    for _ in 0..ticks {
        *now += Duration::from_millis(100);
        tick_all(nodes, *now);
    }
}

fn node_config(
    seed: u8,
    key: [u8; 32],
    ip: Ipv4Addr,
    addr: SocketAddr,
    peers: Vec<SocketAddr>,
) -> NodeConfig {
    let mut config =
        NodeConfig::new(Identity::from_seed([seed; 32]), key, ip);
    config.listen = addr;
    config.peers = peers;
    config.mtu = 1536;
    config.l2_bridge = true;
    config.discovery.lan_discovery = false;
    config.discovery.peer_exchange = false;
    config.handshake_timeout = Duration::from_secs(5);
    config.handshake_retransmit = Duration::from_millis(20);
    config
}

fn quic_identity() -> bincore_quic::QuicServerIdentity {
    let fixtures =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    bincore_quic::QuicServerIdentity::from_files(
        &fixtures.join("tls-test-cert.pem"),
        &fixtures.join("tls-test-key.pem"),
    )
    .unwrap()
}

fn eth(
    destination: [u8; 6],
    source: [u8; 6],
    vlan: Option<u16>,
    ether_type: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&destination);
    frame.extend_from_slice(&source);
    if let Some(vid) = vlan {
        frame.extend_from_slice(&0x8100u16.to_be_bytes());
        frame.extend_from_slice(&vid.to_be_bytes());
    }
    frame.extend_from_slice(&ether_type.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn line_nodes() -> (Vec<SimNode>, Instant) {
    let now = Instant::now();
    let key = [31u8; 32];
    let addr_a: SocketAddr = "127.0.0.1:22001".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:22002".parse().unwrap();
    let addr_c: SocketAddr = "127.0.0.1:22003".parse().unwrap();
    let nodes = vec![
        SimNode {
            state: NodeState::new(
                node_config(
                    1,
                    key,
                    Ipv4Addr::new(10, 200, 0, 1),
                    addr_a,
                    vec![addr_b],
                ),
                now,
            ),
            addr: addr_a,
            ethernet: Vec::new(),
        },
        SimNode {
            state: NodeState::new(
                node_config(
                    2,
                    key,
                    Ipv4Addr::new(10, 200, 0, 2),
                    addr_b,
                    vec![addr_a, addr_c],
                ),
                now,
            ),
            addr: addr_b,
            ethernet: Vec::new(),
        },
        SimNode {
            state: NodeState::new(
                node_config(
                    3,
                    key,
                    Ipv4Addr::new(10, 200, 0, 3),
                    addr_c,
                    vec![addr_b],
                ),
                now,
            ),
            addr: addr_c,
            ethernet: Vec::new(),
        },
    ];
    (nodes, now)
}

#[test]
fn l2_bridge_floods_arp_and_forwards_unicast_reply() {
    let (mut nodes, mut now) = line_nodes();
    establish(&mut nodes, &mut now, 8);
    assert_eq!(nodes[0].state.session_count(), 1);
    assert_eq!(nodes[1].state.session_count(), 2);
    assert_eq!(nodes[2].state.session_count(), 1);

    let mac_a = [2, 0, 0, 0, 0, 1];
    let mac_c = [2, 0, 0, 0, 0, 3];
    let arp_request = eth([0xff; 6], mac_a, None, 0x0806, &[0u8; 28]);
    let actions = nodes[0]
        .state
        .handle_ethernet_frame(now, &arp_request);
    flush(&mut nodes, now, vec![(0, actions)]);
    assert!(nodes[0].ethernet.is_empty());
    assert_eq!(nodes[1].ethernet, vec![arp_request.clone()]);
    assert_eq!(nodes[2].ethernet, vec![arp_request]);

    let arp_reply = eth(mac_a, mac_c, None, 0x0806, &[1u8; 28]);
    let actions = nodes[2]
        .state
        .handle_ethernet_frame(now, &arp_reply);
    flush(&mut nodes, now, vec![(2, actions)]);
    assert_eq!(nodes[0].ethernet, vec![arp_reply.clone()]);
    assert_eq!(nodes[1].ethernet.len(), 1);
}

#[test]
fn l2_bridge_learns_unicast_paths_and_isolates_vlans() {
    let (mut nodes, mut now) = line_nodes();
    establish(&mut nodes, &mut now, 8);
    let mac_a = [2, 0, 0, 0, 0, 1];
    let mac_other = [2, 0, 0, 0, 0, 9];
    let mac_b = [2, 0, 0, 0, 0, 2];

    let request = eth(mac_b, mac_a, None, 0x0806, &[0x45; 28]);
    let actions = nodes[0]
        .state
        .handle_ethernet_frame(now, &request);
    flush(&mut nodes, now, vec![(0, actions)]);
    assert_eq!(nodes[1].ethernet.len(), 1);
    assert_eq!(nodes[2].ethernet.len(), 1);

    let reply = eth(mac_a, mac_b, None, 0x0806, &[0x45; 28]);
    let actions = nodes[1]
        .state
        .handle_ethernet_frame(now, &reply);
    flush(&mut nodes, now, vec![(1, actions)]);
    assert_eq!(nodes[0].ethernet, vec![reply]);
    assert_eq!(nodes[2].ethernet.len(), 1);

    let known = eth(mac_b, mac_a, None, 0x0806, &[0x60; 28]);
    let actions = nodes[0]
        .state
        .handle_ethernet_frame(now, &known);
    flush(&mut nodes, now, vec![(0, actions)]);
    assert_eq!(nodes[1].ethernet.len(), 2);
    assert_eq!(nodes[2].ethernet.len(), 1);

    let tagged = eth(mac_b, mac_other, Some(10), 0x0806, &[0x45; 28]);
    let actions = nodes[0]
        .state
        .handle_ethernet_frame(now, &tagged);
    flush(&mut nodes, now, vec![(0, actions)]);
    assert_eq!(nodes[1].ethernet.len(), 3);
    assert_eq!(nodes[2].ethernet.len(), 2);
    assert_eq!(nodes[2].ethernet[1], tagged);
}

#[test]
fn l2_bridge_floods_ethernet_multicast_with_vlan() {
    let (mut nodes, mut now) = line_nodes();
    establish(&mut nodes, &mut now, 8);
    let source = [2, 0, 0, 0, 0, 1];
    let multicast = [0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb];
    let mut packet = vec![
        0x45, 0, 0, 32, 0, 0, 0, 0, 64, 17, 0, 0, 224, 0, 0, 251, 10,
        200, 0, 1, 0x14, 0xe9, 0x14, 0xe9, 0, 12, 0, 0,
    ];
    packet.extend_from_slice(&[0; 4]);
    let frame = eth(multicast, source, Some(40), 0x0800, &packet);
    let actions = nodes[0]
        .state
        .handle_ethernet_frame(now, &frame);
    flush(&mut nodes, now, vec![(0, actions)]);
    assert!(nodes[0].ethernet.is_empty());
    assert_eq!(nodes[1].ethernet, vec![frame.clone()]);
    assert_eq!(nodes[2].ethernet, vec![frame]);
}

#[test]
fn l2_session_loss_invalidates_stale_mac_paths_and_recovers() {
    let (mut nodes, mut now) = line_nodes();
    establish(&mut nodes, &mut now, 8);
    let node_a = nodes[0].state.local_id();
    let mac_a = [2, 0, 0, 0, 0, 1];
    let mac_c = [2, 0, 0, 0, 0, 3];
    let learned = eth([0xff; 6], mac_a, None, 0x0806, &[0; 28]);
    let actions = nodes[0]
        .state
        .handle_ethernet_frame(now, &learned);
    flush(&mut nodes, now, vec![(0, actions)]);
    for node in &mut nodes {
        node.ethernet.clear();
    }

    now += Duration::from_secs(2);
    let actions = nodes[1].state.on_timer(now);
    let c_addr = nodes[2].addr;
    let to_c: Vec<Action> = actions
        .into_iter()
        .filter(|action| {
            matches!(
                action,
                Action::Send { to, .. }
                    | Action::SendData { to, .. }
                    if *to == c_addr
            )
        })
        .collect();
    flush(&mut nodes, now, vec![(1, to_c)]);
    now += Duration::from_secs(4);
    nodes[1].state.on_timer(now);
    assert!(nodes[1].state.session(node_a).is_none());

    let while_down = eth(mac_a, mac_c, None, 0x0806, &[4; 28]);
    let actions = nodes[2]
        .state
        .handle_ethernet_frame(now, &while_down);
    flush(&mut nodes, now, vec![(2, actions)]);
    assert_eq!(nodes[1].ethernet, vec![while_down.clone()]);
    assert!(nodes[0].ethernet.is_empty());

    establish(&mut nodes, &mut now, 80);
    assert!(nodes[1].state.session(node_a).is_some());
    assert_eq!(nodes[1].state.session_count(), 2);
    assert_eq!(nodes[2].state.session_count(), 1);
    for node in &mut nodes {
        node.ethernet.clear();
    }
    let refreshed = eth([0xff; 6], mac_a, None, 0x0806, &[5; 28]);
    let actions = nodes[0]
        .state
        .handle_ethernet_frame(now, &refreshed);
    flush(&mut nodes, now, vec![(0, actions)]);
    nodes[1].ethernet.clear();
    let reply = eth(mac_a, mac_c, None, 0x0806, &[6; 28]);
    let actions = nodes[1]
        .state
        .handle_ethernet_frame(now, &reply);
    flush(&mut nodes, now, vec![(1, actions)]);
    assert_eq!(nodes[0].ethernet, vec![reply]);
}

#[test]
fn l2_flood_deduplicates_in_a_mesh() {
    let now = Instant::now();
    let key = [32u8; 32];
    let addrs: Vec<SocketAddr> = (1..=3)
        .map(|port| {
            format!("127.0.0.1:{}", 22100 + port).parse().unwrap()
        })
        .collect();
    let mut nodes: Vec<SimNode> = addrs
        .iter()
        .enumerate()
        .map(|(index, addr)| {
            let peers = addrs
                .iter()
                .copied()
                .filter(|peer| peer != addr)
                .collect();
            SimNode {
                state: NodeState::new(
                    node_config(
                        (index + 1) as u8,
                        key,
                        Ipv4Addr::new(10, 201, 0, (index + 1) as u8),
                        *addr,
                        peers,
                    ),
                    now,
                ),
                addr: *addr,
                ethernet: Vec::new(),
            }
        })
        .collect();
    let mut now = now;
    establish(&mut nodes, &mut now, 8);
    assert!(nodes.iter().all(|node| node.state.session_count() == 2));
    let broadcast = eth(
        [0xff; 6],
        [2, 0, 0, 0, 0, 1],
        None,
        0x0806,
        &[0u8; 28],
    );
    let actions = nodes[0]
        .state
        .handle_ethernet_frame(now, &broadcast);
    flush(&mut nodes, now, vec![(0, actions)]);
    assert!(nodes[0].ethernet.is_empty());
    assert_eq!(nodes[1].ethernet, vec![broadcast.clone()]);
    assert_eq!(nodes[2].ethernet, vec![broadcast]);
}

#[test]
fn peer_exchange_forms_a_direct_session_without_coordinator() {
    let now = Instant::now();
    let key = [41u8; 32];
    let addr_a: SocketAddr = "127.0.0.1:22201".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:22202".parse().unwrap();
    let addr_c: SocketAddr = "127.0.0.1:22203".parse().unwrap();
    let quic_a: SocketAddr = "127.0.0.1:22211".parse().unwrap();
    let quic_b: SocketAddr = "127.0.0.1:22212".parse().unwrap();
    let quic_c: SocketAddr = "127.0.0.1:22213".parse().unwrap();
    let mut config_a = node_config(
        1,
        key,
        Ipv4Addr::new(10, 202, 0, 1),
        addr_a,
        vec![addr_b],
    );
    let mut config_b = node_config(
        2,
        key,
        Ipv4Addr::new(10, 202, 0, 2),
        addr_b,
        vec![addr_a, addr_c],
    );
    let mut config_c = node_config(
        3,
        key,
        Ipv4Addr::new(10, 202, 0, 3),
        addr_c,
        vec![addr_b],
    );
    for config in [&mut config_a, &mut config_b, &mut config_c] {
        config.discovery.peer_exchange = true;
        config.discovery.peer_exchange_interval =
            Duration::from_millis(100);
    }
    config_c.peer_quic = PeerQuicConfig {
        listen: Some(quic_c),
        server_identity: Some(quic_identity()),
        ..PeerQuicConfig::default()
    };
    config_a.peer_quic = PeerQuicConfig {
        listen: Some(quic_a),
        server_identity: Some(quic_identity()),
        ..PeerQuicConfig::default()
    };
    config_b.peer_quic = PeerQuicConfig {
        listen: Some(quic_b),
        server_identity: Some(quic_identity()),
        ..PeerQuicConfig::default()
    };
    let mut nodes = vec![
        SimNode {
            state: NodeState::new(config_a, now),
            addr: addr_a,
            ethernet: Vec::new(),
        },
        SimNode {
            state: NodeState::new(config_b, now),
            addr: addr_b,
            ethernet: Vec::new(),
        },
        SimNode {
            state: NodeState::new(config_c, now),
            addr: addr_c,
            ethernet: Vec::new(),
        },
    ];
    let mut now = now;
    establish(&mut nodes, &mut now, 25);
    let node_c = nodes[2].state.local_id();
    assert!(
        nodes[0].state.session(node_c).is_some(),
        "node A should dial node C after peer exchange"
    );
    assert!(nodes[0].state.known_peer_count() >= 1);
    let mappings = nodes[0].state.peer_quic_mappings(now);
    assert!(mappings.iter().any(|(node_id, addresses, _)| {
        *node_id == node_c && addresses.contains(&quic_c)
    }));
}

#[test]
fn lan_beacon_bootstraps_without_peers_or_coordinator() {
    let now = Instant::now();
    let key = [51u8; 32];
    let addr_a: SocketAddr = "127.0.0.1:22301".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:22302".parse().unwrap();
    let mut config_a = node_config(
        1,
        key,
        Ipv4Addr::new(10, 203, 0, 1),
        addr_a,
        Vec::new(),
    );
    let mut config_b = node_config(
        2,
        key,
        Ipv4Addr::new(10, 203, 0, 2),
        addr_b,
        Vec::new(),
    );
    for config in [&mut config_a, &mut config_b] {
        config.discovery.lan_discovery = true;
        config.discovery.lan_beacon_interval =
            Duration::from_millis(100);
    }
    let mut nodes = vec![
        SimNode {
            state: NodeState::new(config_a, now),
            addr: addr_a,
            ethernet: Vec::new(),
        },
        SimNode {
            state: NodeState::new(config_b, now),
            addr: addr_b,
            ethernet: Vec::new(),
        },
    ];
    let timer = nodes[0].state.on_timer(now);
    let beacon = timer
        .into_iter()
        .find_map(|action| match action {
            Action::Send { data, .. } if data.starts_with(b"BCDN") => {
                Some(data)
            }
            _ => None,
        })
        .expect("LAN beacon should be emitted");

    let mut tampered = beacon.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x55;
    assert!(nodes[1]
        .state
        .handle_datagram(now, &tampered, addr_a)
        .is_empty());
    assert_eq!(nodes[1].state.known_peer_count(), 0);

    let actions =
        nodes[1].state.handle_datagram(now, &beacon, addr_a);
    assert!(!actions.is_empty());
    assert_eq!(nodes[1].state.known_peer_count(), 1);
    flush(&mut nodes, now, vec![(1, actions)]);
    let mut now = now;
    establish(&mut nodes, &mut now, 10);
    assert_eq!(nodes[0].state.session_count(), 1);
    assert_eq!(nodes[1].state.session_count(), 1);
}

#[test]
fn rolling_network_key_lan_beacons_bootstrap_legacy_peer() {
    let now = Instant::now();
    let old_key = [52u8; 32];
    let new_key = [53u8; 32];
    let addr_a: SocketAddr = "127.0.0.1:22311".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:22312".parse().unwrap();
    let mut config_a = node_config(
        3,
        new_key,
        Ipv4Addr::new(10, 203, 1, 1),
        addr_a,
        Vec::new(),
    );
    config_a.previous_network_key = Some(Zeroizing::new(old_key));
    config_a.network_id = Some(derive_network_id(&old_key));
    let mut config_b = node_config(
        4,
        old_key,
        Ipv4Addr::new(10, 203, 1, 2),
        addr_b,
        Vec::new(),
    );
    for config in [&mut config_a, &mut config_b] {
        config.discovery.lan_discovery = true;
        config.discovery.lan_beacon_interval =
            Duration::from_millis(100);
    }
    let mut nodes = vec![
        SimNode {
            state: NodeState::new(config_a, now),
            addr: addr_a,
            ethernet: Vec::new(),
        },
        SimNode {
            state: NodeState::new(config_b, now),
            addr: addr_b,
            ethernet: Vec::new(),
        },
    ];
    let timer = nodes[0].state.on_timer(now);
    let mut rolling_beacons = timer.into_iter().filter_map(|action| {
        match action {
            Action::Send { to, data }
                if to.ip() == Ipv4Addr::new(224, 0, 0, 251)
                    && data.starts_with(b"BCDN") =>
            {
                Some(data)
            }
            _ => None,
        }
    });
    let primary_beacon = rolling_beacons
        .next()
        .expect("rolling node should emit the current-key beacon");
    let previous_beacon = rolling_beacons
        .next()
        .expect("rolling node should emit the previous-key beacon");
    assert_ne!(primary_beacon, previous_beacon);
    assert!(nodes[1]
        .state
        .handle_datagram(now, &primary_beacon, addr_a)
        .is_empty());
    assert_eq!(nodes[1].state.known_peer_count(), 0);

    let timer = nodes[1].state.on_timer(now);
    let legacy_beacon = timer
        .into_iter()
        .find_map(|action| match action {
            Action::Send { data, .. } if data.starts_with(b"BCDN") => {
                Some(data)
            }
            _ => None,
        })
        .expect("legacy node should emit a LAN beacon");
    let actions =
        nodes[0].state.handle_datagram(now, &legacy_beacon, addr_b);
    assert!(!actions.is_empty());
    assert_eq!(nodes[0].state.known_peer_count(), 1);
    flush(&mut nodes, now, vec![(0, actions)]);
    let mut now = now;
    establish(&mut nodes, &mut now, 10);
    assert_eq!(nodes[0].state.session_count(), 1);
    assert_eq!(nodes[1].state.session_count(), 1);
}

#[test]
fn revoked_l2_peer_is_purged_and_no_longer_receives_frames() {
    let now = Instant::now();
    let authority = RevocationAuthority::from_seed([71u8; 32]);
    let key = [72u8; 32];
    let addrs: [SocketAddr; 3] = [
        "127.0.0.1:22401".parse().unwrap(),
        "127.0.0.1:22402".parse().unwrap(),
        "127.0.0.1:22403".parse().unwrap(),
    ];
    let configs = [
        node_config(
            81,
            key,
            Ipv4Addr::new(10, 204, 0, 1),
            addrs[0],
            vec![addrs[1]],
        ),
        node_config(
            82,
            key,
            Ipv4Addr::new(10, 204, 0, 2),
            addrs[1],
            vec![addrs[0], addrs[2]],
        ),
        node_config(
            83,
            key,
            Ipv4Addr::new(10, 204, 0, 3),
            addrs[2],
            vec![addrs[1]],
        ),
    ];
    let mut nodes: Vec<SimNode> = configs
        .into_iter()
        .zip(addrs)
        .map(|(mut config, addr)| {
            config.revocation_authorities =
                vec![authority.trust(1)];
            SimNode {
                state: NodeState::new(config, now),
                addr,
                ethernet: Vec::new(),
            }
        })
        .collect();
    let mut now = now;
    establish(&mut nodes, &mut now, 8);
    let revoked = nodes[2].state.local_id();
    let mac_b = [2, 0, 0, 0, 0, 2];
    let mac_c = [2, 0, 0, 0, 0, 3];
    let request = eth([0xff; 6], mac_c, None, 0x0806, &[1; 28]);
    let actions = nodes[2]
        .state
        .handle_ethernet_frame(now, &request);
    flush(&mut nodes, now, vec![(2, actions)]);
    assert_eq!(nodes[0].ethernet.len(), 1);
    assert_eq!(nodes[1].ethernet.len(), 1);
    for node in &mut nodes {
        node.ethernet.clear();
    }
    let signed = authority
        .sign(
            nodes[1].state.network_id(),
            1,
            1,
            1_800_000_000,
            vec![revoked],
        )
        .unwrap();
    let (changed, actions) = nodes[1]
        .state
        .apply_revocation_list(now, &signed)
        .unwrap();
    assert!(changed);
    flush(&mut nodes, now, vec![(1, actions)]);
    assert!(nodes[1].state.session(revoked).is_none());

    let known_unicast = eth(mac_c, mac_b, None, 0x0806, &[2; 28]);
    let actions = nodes[1]
        .state
        .handle_ethernet_frame(now, &known_unicast);
    flush(&mut nodes, now, vec![(1, actions)]);
    assert!(nodes[2].ethernet.is_empty());
    let broadcast = eth([0xff; 6], mac_b, None, 0x0806, &[3; 28]);
    let actions = nodes[1]
        .state
        .handle_ethernet_frame(now, &broadcast);
    flush(&mut nodes, now, vec![(1, actions)]);
    assert_eq!(nodes[0].ethernet, vec![broadcast]);
    assert!(nodes[2].ethernet.is_empty());
}
