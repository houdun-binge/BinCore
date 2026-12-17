use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bincore_client::{Node, NodeConfig, PeerQuicConfig};
use bincore_crypto::Identity;
use bincore_transport::DATA_MAGIC;
use bincore_tun::memory_tun;
use tokio::net::UdpSocket;

mod support;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn quic_identity() -> bincore_quic::QuicServerIdentity {
    bincore_quic::QuicServerIdentity::from_files(
        &fixture("tls-test-cert.pem"),
        &fixture("tls-test-key.pem"),
    )
    .unwrap()
}

fn quic_trust() -> bincore_quic::QuicTrust {
    bincore_quic::QuicTrust::Ca(
        bincore_quic::load_certificates(&fixture("tls-test-ca.pem"))
            .unwrap(),
    )
}

fn reserved_udp_addrs() -> (SocketAddr, SocketAddr) {
    let first = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let second = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addresses = (
        first.local_addr().unwrap(),
        second.local_addr().unwrap(),
    );
    drop((first, second));
    addresses
}

fn build_ipv4(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut packet = vec![0u8; 20 + payload.len()];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&total_len.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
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

fn config(
    seed: u8,
    key: [u8; 32],
    ip: Ipv4Addr,
    listen: SocketAddr,
    peer: SocketAddr,
) -> NodeConfig {
    let mut config =
        NodeConfig::new(Identity::from_seed([seed; 32]), key, ip);
    config.listen = listen;
    config.peers = vec![peer];
    config.mtu = 1_300;
    config.discovery.lan_discovery = false;
    config.discovery.peer_exchange = false;
    config.handshake_timeout = Duration::from_secs(5);
    config.handshake_retransmit = Duration::from_millis(20);
    config
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_quic_carries_encrypted_overlay_data_in_both_directions() {
    let socket_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address_a = socket_a.local_addr().unwrap();
    let address_b = socket_b.local_addr().unwrap();
    let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let proxy_address = proxy.local_addr().unwrap();
    let block_data = Arc::new(AtomicBool::new(false));
    let proxy_block = block_data.clone();
    let forwarder = tokio::spawn(async move {
        let mut buffer = vec![0u8; 65_535];
        loop {
            let Ok((length, source)) = proxy.recv_from(&mut buffer).await
            else {
                break;
            };
            let target = if source == address_a {
                address_b
            } else if source == address_b {
                address_a
            } else {
                continue;
            };
            let packet = &buffer[..length];
            if proxy_block.load(Ordering::SeqCst)
                && packet.starts_with(&DATA_MAGIC)
            {
                continue;
            }
            if proxy.send_to(packet, target).await.is_err() {
                break;
            }
        }
    });
    let (quic_a, quic_b) = reserved_udp_addrs();
    let key = [61u8; 32];
    let ip_a = Ipv4Addr::new(10, 211, 0, 1);
    let ip_b = Ipv4Addr::new(10, 211, 0, 2);
    let mut config_a =
        config(71, key, ip_a, address_a, proxy_address);
    let mut config_b =
        config(72, key, ip_b, address_b, proxy_address);
    config_b.peers.clear();
    config_a.peer_quic = PeerQuicConfig {
        listen: Some(quic_a),
        server_identity: Some(quic_identity()),
        trust: Some(quic_trust()),
        server_name: "127.0.0.1".to_string(),
        mappings: vec![(proxy_address, quic_b)],
    };
    config_b.peer_quic = PeerQuicConfig {
        listen: Some(quic_b),
        server_identity: Some(quic_identity()),
        trust: Some(quic_trust()),
        server_name: "127.0.0.1".to_string(),
        mappings: vec![(proxy_address, quic_a)],
    };

    let (tun_a, port_a) = memory_tun("peer-quic-a", 1_300);
    let (tun_b, port_b) = memory_tun("peer-quic-b", 1_300);
    let node_a =
        Node::from_socket(socket_a, config_a, Arc::new(tun_a)).unwrap();
    let node_b =
        Node::from_socket(socket_b, config_b, Arc::new(tun_b)).unwrap();
    let task_a = tokio::spawn(node_a.run());
    let task_b = tokio::spawn(node_b.run());

    tokio::time::sleep(Duration::from_millis(600)).await;
    block_data.store(true, Ordering::SeqCst);

    let forward =
        build_ipv4(ip_a, ip_b, b"peer-quic-forward");
    let received = support::deliver_with_retry(
        &port_a,
        &port_b,
        &forward,
        Duration::from_secs(4),
    )
    .await;
    assert_eq!(received, forward);

    let reverse =
        build_ipv4(ip_b, ip_a, b"peer-quic-reverse");
    let received = support::deliver_with_retry(
        &port_b,
        &port_a,
        &reverse,
        Duration::from_secs(4),
    )
    .await;
    assert_eq!(received, reverse);

    task_a.abort();
    task_b.abort();
    forwarder.abort();
    drop(port_a);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_exchange_enables_quic_without_static_quic_mappings() {
    let socket_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address_a = socket_a.local_addr().unwrap();
    let address_b = socket_b.local_addr().unwrap();
    let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let proxy_address = proxy.local_addr().unwrap();
    let block_data = Arc::new(AtomicBool::new(false));
    let proxy_block = block_data.clone();
    let forwarder = tokio::spawn(async move {
        let mut buffer = vec![0u8; 65_535];
        loop {
            let Ok((length, source)) = proxy.recv_from(&mut buffer).await
            else {
                break;
            };
            let target = if source == address_a {
                address_b
            } else if source == address_b {
                address_a
            } else {
                continue;
            };
            let packet = &buffer[..length];
            if proxy_block.load(Ordering::SeqCst)
                && packet.starts_with(&DATA_MAGIC)
            {
                continue;
            }
            if proxy.send_to(packet, target).await.is_err() {
                break;
            }
        }
    });
    let (quic_a, quic_b) = reserved_udp_addrs();
    let key = [63u8; 32];
    let ip_a = Ipv4Addr::new(10, 213, 0, 1);
    let ip_b = Ipv4Addr::new(10, 213, 0, 2);
    let mut config_a =
        config(75, key, ip_a, address_a, proxy_address);
    let mut config_b =
        config(76, key, ip_b, address_b, proxy_address);
    config_b.peers.clear();
    for config in [&mut config_a, &mut config_b] {
        config.discovery.peer_exchange = true;
        config.discovery.peer_exchange_interval =
            Duration::from_millis(100);
    }
    config_a.peer_quic = PeerQuicConfig {
        listen: Some(quic_a),
        server_identity: Some(quic_identity()),
        trust: Some(quic_trust()),
        server_name: "127.0.0.1".to_string(),
        mappings: Vec::new(),
    };
    config_b.peer_quic = PeerQuicConfig {
        listen: Some(quic_b),
        server_identity: Some(quic_identity()),
        trust: Some(quic_trust()),
        server_name: "127.0.0.1".to_string(),
        mappings: Vec::new(),
    };

    let (tun_a, port_a) = memory_tun("peer-quic-discovered-a", 1_300);
    let (tun_b, port_b) = memory_tun("peer-quic-discovered-b", 1_300);
    let node_a =
        Node::from_socket(socket_a, config_a, Arc::new(tun_a)).unwrap();
    let node_b =
        Node::from_socket(socket_b, config_b, Arc::new(tun_b)).unwrap();
    let task_a = tokio::spawn(node_a.run());
    let task_b = tokio::spawn(node_b.run());

    tokio::time::sleep(Duration::from_millis(800)).await;
    block_data.store(true, Ordering::SeqCst);

    let forward = build_ipv4(ip_a, ip_b, b"peer-quic-discovered-forward");
    let received = support::deliver_with_retry(
        &port_a,
        &port_b,
        &forward,
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(received, forward);

    let reverse = build_ipv4(ip_b, ip_a, b"peer-quic-discovered-reverse");
    let received = support::deliver_with_retry(
        &port_b,
        &port_a,
        &reverse,
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(received, reverse);

    task_a.abort();
    task_b.abort();
    forwarder.abort();
    drop(port_a);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_quic_failure_falls_back_to_main_udp() {
    let socket_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address_a = socket_a.local_addr().unwrap();
    let address_b = socket_b.local_addr().unwrap();
    let (quic_a, unavailable_quic) = reserved_udp_addrs();
    let key = [62u8; 32];
    let ip_a = Ipv4Addr::new(10, 212, 0, 1);
    let ip_b = Ipv4Addr::new(10, 212, 0, 2);
    let mut config_a =
        config(73, key, ip_a, address_a, address_b);
    let mut config_b =
        config(74, key, ip_b, address_b, address_a);
    config_b.peers.clear();
    config_a.peer_quic = PeerQuicConfig {
        listen: Some(quic_a),
        server_identity: Some(quic_identity()),
        trust: Some(quic_trust()),
        server_name: "127.0.0.1".to_string(),
        mappings: vec![(address_b, unavailable_quic)],
    };

    let (tun_a, port_a) = memory_tun("peer-quic-fallback-a", 1_300);
    let (tun_b, port_b) = memory_tun("peer-quic-fallback-b", 1_300);
    let node_a =
        Node::from_socket(socket_a, config_a, Arc::new(tun_a)).unwrap();
    let node_b =
        Node::from_socket(socket_b, config_b, Arc::new(tun_b)).unwrap();
    let task_a = tokio::spawn(node_a.run());
    let task_b = tokio::spawn(node_b.run());

    tokio::time::sleep(Duration::from_millis(350)).await;
    let packet = build_ipv4(ip_a, ip_b, b"udp-fallback");
    let received = support::deliver_with_retry(
        &port_a,
        &port_b,
        &packet,
        Duration::from_secs(8),
    )
    .await;
    assert_eq!(received, packet);

    task_a.abort();
    task_b.abort();
    drop(port_a);
}
