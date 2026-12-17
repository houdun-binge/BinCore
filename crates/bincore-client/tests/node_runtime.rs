use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use bincore_client::{Node, NodeConfig};
use bincore_crypto::Identity;
use bincore_tun::memory_tun;
use tokio::net::UdpSocket;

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

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += u32::from(last) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_ipv6_udp(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut packet = vec![0u8; 40 + usize::from(udp_len)];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&udp_len.to_be_bytes());
    packet[6] = 17;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&src.octets());
    packet[24..40].copy_from_slice(&dst.octets());
    packet[40..42].copy_from_slice(&41000u16.to_be_bytes());
    packet[42..44].copy_from_slice(&8080u16.to_be_bytes());
    packet[44..46].copy_from_slice(&udp_len.to_be_bytes());
    packet[48..].copy_from_slice(payload);
    let mut pseudo = Vec::with_capacity(packet.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&u32::from(udp_len).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 17]);
    pseudo.extend_from_slice(&packet[40..]);
    packet[46..48].copy_from_slice(&checksum(&pseudo).to_be_bytes());
    packet
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_nodes_exchange_ip_packets_over_real_udp_and_memory_tun() {
    run_two_node_exchange(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_nodes_exchange_e2e_packets_over_real_udp_and_memory_tun() {
    run_two_node_exchange(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_nodes_exchange_ipv6_e2e_packets_over_real_udp_and_memory_tun() {
    let socket_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = socket_a.local_addr().unwrap();
    let addr_b = socket_b.local_addr().unwrap();
    let key = [17u8; 32];
    let ipv6_a: Ipv6Addr = "fd00:177::1".parse().unwrap();
    let ipv6_b: Ipv6Addr = "fd00:177::2".parse().unwrap();

    let mut cfg_a = NodeConfig::new(
        Identity::from_seed([21u8; 32]),
        key,
        Ipv4Addr::new(10, 177, 0, 1),
    );
    cfg_a.listen = addr_a;
    cfg_a.peers = vec![addr_b];
    cfg_a.virtual_ipv6 = Some(ipv6_a);
    cfg_a.handshake_retransmit = Duration::from_millis(30);
    cfg_a.overlay_e2e = true;
    let mut cfg_b = NodeConfig::new(
        Identity::from_seed([22u8; 32]),
        key,
        Ipv4Addr::new(10, 177, 0, 2),
    );
    cfg_b.listen = addr_b;
    cfg_b.peers = vec![addr_a];
    cfg_b.virtual_ipv6 = Some(ipv6_b);
    cfg_b.handshake_retransmit = Duration::from_millis(30);
    cfg_b.overlay_e2e = true;

    let (tun_a, port_a) = memory_tun("a-v6", 1280);
    let (tun_b, port_b) = memory_tun("b-v6", 1280);
    let node_a =
        Node::from_socket(socket_a, cfg_a, Arc::new(tun_a)).unwrap();
    let node_b =
        Node::from_socket(socket_b, cfg_b, Arc::new(tun_b)).unwrap();
    let task_a = tokio::spawn(node_a.run());
    let task_b = tokio::spawn(node_b.run());

    tokio::time::sleep(Duration::from_millis(400)).await;
    let packet =
        build_ipv6_udp(ipv6_a, ipv6_b, b"runtime-ipv6-e2e");
    port_a.inject(&packet).unwrap();
    let received = tokio::task::spawn_blocking(move || {
        port_b.take_written(Duration::from_secs(3))
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&received[8..24], &ipv6_a.octets());
    assert_eq!(&received[24..40], &ipv6_b.octets());
    assert_eq!(received[48..], packet[48..]);
    assert_eq!(received[7], packet[7]);

    task_a.abort();
    task_b.abort();
    drop(port_a);
}

async fn run_two_node_exchange(overlay_e2e: bool) {
    let socket_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = socket_a.local_addr().unwrap();
    let addr_b = socket_b.local_addr().unwrap();
    let key = [7u8; 32];
    let ip_a = Ipv4Addr::new(10, 144, 0, 1);
    let ip_b = Ipv4Addr::new(10, 144, 0, 2);

    let mut cfg_a = NodeConfig::new(Identity::from_seed([1u8; 32]), key, ip_a);
    cfg_a.listen = addr_a;
    cfg_a.peers = vec![addr_b];
    cfg_a.handshake_retransmit = Duration::from_millis(30);
    cfg_a.overlay_e2e = overlay_e2e;
    let mut cfg_b = NodeConfig::new(Identity::from_seed([2u8; 32]), key, ip_b);
    cfg_b.listen = addr_b;
    cfg_b.peers = vec![addr_a];
    cfg_b.handshake_retransmit = Duration::from_millis(30);
    cfg_b.overlay_e2e = overlay_e2e;

    let (tun_a, port_a) = memory_tun("a", 1280);
    let (tun_b, port_b) = memory_tun("b", 1280);
    let node_a = Node::from_socket(socket_a, cfg_a, Arc::new(tun_a)).unwrap();
    let node_b = Node::from_socket(socket_b, cfg_b, Arc::new(tun_b)).unwrap();
    let task_a = tokio::spawn(node_a.run());
    let task_b = tokio::spawn(node_b.run());

    tokio::time::sleep(Duration::from_millis(400)).await;
    let packet = build_ipv4(ip_a, ip_b, b"runtime-hello");
    port_a.inject(&packet).unwrap();
    let received = tokio::task::spawn_blocking(move || {
        port_b.take_written(Duration::from_secs(3))
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(received.len(), packet.len());
    assert_eq!(&received[20..], b"runtime-hello");
    assert_eq!(received, packet);

    task_a.abort();
    task_b.abort();
    drop(port_a);
}
