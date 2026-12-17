use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use bincore_client::{DiscoveryConfig, Node, NodeConfig};
use bincore_crypto::Identity;
use bincore_punch::PunchConfig;
use bincore_server::{run_udp_kernel, ServerConfig};
use bincore_tun::{memory_tun, MemoryTunPort};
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

async fn exchange_without_static_peers(
    punch_timeout: Duration,
    payload: &'static [u8],
    overlay_e2e: bool,
) {
    let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_socket.local_addr().unwrap();
    let server_task =
        tokio::spawn(run_udp_kernel(server_socket, ServerConfig::default()));

    let socket_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = socket_a.local_addr().unwrap();
    let addr_b = socket_b.local_addr().unwrap();
    let key = [73u8; 32];
    let ip_a = Ipv4Addr::new(10, 144, 7, 1);
    let ip_b = Ipv4Addr::new(10, 144, 7, 2);
    let discovery = DiscoveryConfig {
        retry_interval: Duration::from_millis(50),
        stun_timeout: Duration::from_millis(500),
        stun_retry_interval: Duration::from_millis(30),
        request_timeout: Duration::from_millis(500),
        request_retry_interval: Duration::from_millis(30),
        punch: PunchConfig {
            timeout: punch_timeout,
            interval: Duration::from_millis(20),
        },
        ..DiscoveryConfig::default()
    };

    let mut cfg_a =
        NodeConfig::new(Identity::from_seed([31u8; 32]), key, ip_a);
    cfg_a.listen = addr_a;
    cfg_a.rendezvous = Some(server_addr);
    cfg_a.discovery = discovery;
    cfg_a.handshake_retransmit = Duration::from_millis(20);
    cfg_a.overlay_e2e = overlay_e2e;
    let mut cfg_b =
        NodeConfig::new(Identity::from_seed([32u8; 32]), key, ip_b);
    cfg_b.listen = addr_b;
    cfg_b.rendezvous = Some(server_addr);
    cfg_b.discovery = discovery;
    cfg_b.handshake_retransmit = Duration::from_millis(20);
    cfg_b.overlay_e2e = overlay_e2e;

    let (tun_a, port_a) = memory_tun("rendezvous-a", 1280);
    let (tun_b, port_b) = memory_tun("rendezvous-b", 1280);
    let node_a =
        Node::from_socket(socket_a, cfg_a, Arc::new(tun_a)).unwrap();
    let node_b =
        Node::from_socket(socket_b, cfg_b, Arc::new(tun_b)).unwrap();
    let task_a = tokio::spawn(node_a.run());
    let task_b = tokio::spawn(node_b.run());

    tokio::time::sleep(Duration::from_millis(800)).await;
    let packet = build_ipv4(ip_a, ip_b, payload);
    port_a.inject(&packet).unwrap();
    let received = tokio::task::spawn_blocking(move || {
        port_b.take_written(Duration::from_secs(4))
    })
    .await
    .unwrap()
    .expect("packet should traverse the automatically discovered route");
    assert_eq!(received, packet);

    task_a.abort();
    task_b.abort();
    server_task.abort();
    drop(port_a);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn two_nodes_discover_punch_and_route_without_static_peers() {
    exchange_without_static_peers(
        Duration::from_millis(800),
        b"auto-discovery",
        false,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn relay_fallback_carries_traffic_when_punch_is_disabled() {
    exchange_without_static_peers(Duration::ZERO, b"relay-fallback", false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn relay_fallback_carries_e2e_traffic_without_server_keys() {
    exchange_without_static_peers(Duration::ZERO, b"relay-e2e", true).await;
}

fn failover_discovery(punch_timeout: Duration, refresh_interval: Duration) -> DiscoveryConfig {
    DiscoveryConfig {
        refresh_interval,
        retry_interval: Duration::from_millis(50),
        stun_timeout: Duration::from_millis(120),
        stun_retry_interval: Duration::from_millis(30),
        request_timeout: Duration::from_millis(250),
        request_retry_interval: Duration::from_millis(30),
        punch: PunchConfig {
            timeout: punch_timeout,
            interval: Duration::from_millis(20),
        },
        ..DiscoveryConfig::default()
    }
}

fn failover_nodes(
    socket_a: UdpSocket,
    socket_b: UdpSocket,
    primary: std::net::SocketAddr,
    secondary: std::net::SocketAddr,
) -> (
    Node,
    MemoryTunPort,
    Node,
    MemoryTunPort,
) {
    let key = [171u8; 32];
    let ip_a = Ipv4Addr::new(10, 144, 8, 1);
    let ip_b = Ipv4Addr::new(10, 144, 8, 2);
    let addr_a = socket_a.local_addr().unwrap();
    let addr_b = socket_b.local_addr().unwrap();
    let mut cfg_a =
        NodeConfig::new(Identity::from_seed([151u8; 32]), key, ip_a);
    cfg_a.listen = addr_a;
    cfg_a.rendezvous = Some(primary);
    cfg_a.rendezvous_servers = vec![secondary];
    cfg_a.discovery = failover_discovery(
        Duration::ZERO,
        Duration::from_millis(250),
    );
    cfg_a.handshake_retransmit = Duration::from_millis(30);
    let mut cfg_b =
        NodeConfig::new(Identity::from_seed([152u8; 32]), key, ip_b);
    cfg_b.listen = addr_b;
    cfg_b.rendezvous = Some(primary);
    cfg_b.rendezvous_servers = vec![secondary];
    cfg_b.discovery = failover_discovery(
        Duration::ZERO,
        Duration::from_millis(250),
    );
    cfg_b.handshake_retransmit = Duration::from_millis(30);
    let (tun_a, port_a) = memory_tun("failover-a", 1280);
    let (tun_b, port_b) = memory_tun("failover-b", 1280);
    let node_a =
        Node::from_socket(socket_a, cfg_a, Arc::new(tun_a)).unwrap();
    let node_b =
        Node::from_socket(socket_b, cfg_b, Arc::new(tun_b)).unwrap();
    (node_a, port_a, node_b, port_b)
}

async fn send_and_receive(
    port_a: &MemoryTunPort,
    port_b: &MemoryTunPort,
    payload: &[u8],
) {
    let ip_a = Ipv4Addr::new(10, 144, 8, 1);
    let ip_b = Ipv4Addr::new(10, 144, 8, 2);
    let packet = build_ipv4(ip_a, ip_b, payload);
    port_a.inject(&packet).unwrap();
    let received = port_b
        .take_written(Duration::from_secs(4))
        .expect("packet should arrive after rendezvous failover");
    assert_eq!(received, packet);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn silent_primary_fails_over_to_secondary_rendezvous() {
    let primary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let primary_addr = primary.local_addr().unwrap();

    let secondary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let secondary_addr = secondary.local_addr().unwrap();
    let secondary_task = tokio::spawn(run_udp_kernel(
        secondary,
        ServerConfig::default(),
    ));

    let socket_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (node_a, port_a, node_b, port_b) =
        failover_nodes(socket_a, socket_b, primary_addr, secondary_addr);
    let task_a = tokio::spawn(node_a.run());
    let task_b = tokio::spawn(node_b.run());

    tokio::time::sleep(Duration::from_millis(900)).await;
    send_and_receive(&port_a, &port_b, b"secondary-rendezvous").await;

    task_a.abort();
    task_b.abort();
    secondary_task.abort();
    drop(primary);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn active_primary_failure_moves_relay_traffic_to_secondary() {
    let primary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let primary_addr = primary.local_addr().unwrap();
    let secondary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let secondary_addr = secondary.local_addr().unwrap();
    let primary_task = tokio::spawn(run_udp_kernel(
        primary,
        ServerConfig::default(),
    ));
    let secondary_task = tokio::spawn(run_udp_kernel(
        secondary,
        ServerConfig::default(),
    ));

    let socket_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (node_a, port_a, node_b, port_b) =
        failover_nodes(socket_a, socket_b, primary_addr, secondary_addr);
    let task_a = tokio::spawn(node_a.run());
    let task_b = tokio::spawn(node_b.run());

    tokio::time::sleep(Duration::from_millis(700)).await;
    send_and_receive(&port_a, &port_b, b"before-primary-failure").await;

    primary_task.abort();
    let _ = primary_task.await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    send_and_receive(&port_a, &port_b, b"after-primary-failure").await;

    task_a.abort();
    task_b.abort();
    secondary_task.abort();
}
