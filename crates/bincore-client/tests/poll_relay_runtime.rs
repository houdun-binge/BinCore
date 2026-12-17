use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bincore_client::{
    DiscoveryConfig, Node, NodeConfig, PollRelayConfig,
};
use bincore_crypto::Identity;
use bincore_punch::PunchConfig;
use bincore_relay::{certificate_sha256, load_certificates};
use bincore_server::{
    run_server_with_runtime_state, PollServerEndpoint, ServerConfig,
    ServerRevocationStore,
};
use bincore_tun::memory_tun;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

mod support;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn poll_relay_carries_discovery_handshake_and_overlay_data() {
    let certificate_path = fixture("tls-test-cert.pem");
    let private_key_path = fixture("tls-test-key.pem");
    let certificate = load_certificates(&certificate_path).unwrap();
    let pin = certificate_sha256(&certificate[0]);
    let path = "/bincore-poll";

    let poll_endpoint = PollServerEndpoint::bind(
        "127.0.0.1:0".parse().unwrap(),
        &certificate_path,
        &private_key_path,
        path,
    )
    .await
    .unwrap();
    let poll_addr = poll_endpoint.local_addr().unwrap();
    let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (_control_tx, control_rx) = mpsc::channel(8);
    let server_task = tokio::spawn(run_server_with_runtime_state(
        server_socket,
        ServerConfig::default(),
        None,
        None,
        None,
        Some(poll_endpoint),
        None,
        ServerRevocationStore::disabled(),
        None,
        None,
        control_rx,
    ));

    let socket_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let key = [0x83u8; 32];
    let ip_a = Ipv4Addr::new(10, 144, 33, 1);
    let ip_b = Ipv4Addr::new(10, 144, 33, 2);
    let discovery = DiscoveryConfig {
        retry_interval: Duration::from_millis(50),
        request_timeout: Duration::from_millis(1_500),
        request_retry_interval: Duration::from_millis(80),
        punch: PunchConfig {
            timeout: Duration::ZERO,
            interval: Duration::from_millis(20),
        },
        ..DiscoveryConfig::default()
    };
    let make_config = |seed, ip, listen| {
        let mut config =
            NodeConfig::new(Identity::from_seed([seed; 32]), key, ip);
        config.listen = listen;
        config.p2p = false;
        config.poll_relay = PollRelayConfig {
            servers: vec![poll_addr],
            path: path.to_string(),
            server_name: None,
            ca_certificates: Vec::new(),
            server_pin: Some(pin),
        };
        config.discovery = discovery;
        config.handshake_retransmit = Duration::from_millis(30);
        config.overlay_e2e = true;
        config
    };
    let config_a = make_config(171, ip_a, socket_a.local_addr().unwrap());
    let config_b = make_config(172, ip_b, socket_b.local_addr().unwrap());
    let (tun_a, port_a) = memory_tun("poll-a", 1280);
    let (tun_b, port_b) = memory_tun("poll-b", 1280);
    let node_a = Node::from_socket(socket_a, config_a, Arc::new(tun_a)).unwrap();
    let node_b = Node::from_socket(socket_b, config_b, Arc::new(tun_b)).unwrap();
    let task_a = tokio::spawn(node_a.run());
    let task_b = tokio::spawn(node_b.run());

    let packet = build_ipv4(ip_a, ip_b, b"discovery-and-data-over-poll");
    let received = support::deliver_with_retry(
        &port_a,
        &port_b,
        &packet,
        Duration::from_secs(15),
    )
    .await;
    assert_eq!(received, packet);

    task_a.abort();
    task_b.abort();
    server_task.abort();
    drop(port_a);
}
