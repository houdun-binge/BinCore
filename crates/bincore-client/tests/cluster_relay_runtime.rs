use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bincore_client::{
    DiscoveryConfig, Node, NodeConfig, TlsRelayConfig, WssRelayConfig,
};
use bincore_crypto::Identity;
use bincore_punch::PunchConfig;
use bincore_relay::{certificate_sha256, load_certificates};
use bincore_server::{
    run_server_with_relays_and_cluster, ClusterEndpoint, ClusterSettings,
    ServerConfig, ServerControl, ServerSnapshot, TlsServerEndpoint,
};
use bincore_tun::memory_tun;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout, Instant};

mod support;

#[derive(Clone, Copy)]
enum EdgeFraming {
    Tls,
    Wss,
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

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

async fn snapshot(
    control: &mpsc::Sender<ServerControl>,
) -> ServerSnapshot {
    let (reply, response) = oneshot::channel();
    control
        .send(ServerControl::Snapshot(reply))
        .await
        .unwrap();
    timeout(Duration::from_secs(2), response)
        .await
        .unwrap()
        .unwrap()
}

async fn wait_for_cluster_acks(
    control: &mpsc::Sender<ServerControl>,
    expected: u64,
) -> ServerSnapshot {
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let current = snapshot(control).await;
        if current.cluster_relay_acknowledged_packets >= expected {
            return current;
        }
        assert!(
            Instant::now() < deadline,
            "cluster relay acknowledgement did not arrive: {current:?}"
        );
        sleep(Duration::from_millis(30)).await;
    }
}

async fn relay_through_cluster(edge: EdgeFraming) {
    let certificate_path = fixture("tls-test-cert.pem");
    let private_key_path = fixture("tls-test-key.pem");
    let certificate = load_certificates(&certificate_path).unwrap();
    let pin = certificate_sha256(&certificate[0]);
    let path = "/bincore-cluster";

    let server_a_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_b_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_b_addr = server_b_socket.local_addr().unwrap();
    let cluster_key = [0x5au8; 32];

    let reserve = || {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
    };
    let cluster_addr_a = reserve();
    let cluster_addr_b = reserve();
    let cluster_b = ClusterEndpoint::bind(ClusterSettings {
        listen: Some(cluster_addr_b),
        peers: vec![cluster_addr_a],
        key: cluster_key,
        sync_interval: Duration::from_millis(30),
        batch_records: 8,
        relay_hop_limit: 3,
    })
    .await
    .unwrap();
    let cluster_a = ClusterEndpoint::bind(ClusterSettings {
        listen: Some(cluster_addr_a),
        peers: vec![cluster_addr_b],
        key: cluster_key,
        sync_interval: Duration::from_millis(30),
        batch_records: 8,
        relay_hop_limit: 3,
    })
    .await
    .unwrap();

    let (tls_a, wss_a) = match edge {
        EdgeFraming::Tls => (
            Some(
                TlsServerEndpoint::bind(
                    "127.0.0.1:0".parse().unwrap(),
                    &certificate_path,
                    &private_key_path,
                )
                .await
                .unwrap(),
            ),
            None,
        ),
        EdgeFraming::Wss => (
            None,
            Some(
                TlsServerEndpoint::bind_websocket(
                    "127.0.0.1:0".parse().unwrap(),
                    &certificate_path,
                    &private_key_path,
                    path,
                )
                .await
                .unwrap(),
            ),
        ),
    };
    let edge_addr = match edge {
        EdgeFraming::Tls => tls_a.as_ref().unwrap().local_addr().unwrap(),
        EdgeFraming::Wss => wss_a.as_ref().unwrap().local_addr().unwrap(),
    };

    let (control_a, control_rx_a) = mpsc::channel(16);
    let (control_b, control_rx_b) = mpsc::channel(16);
    let task_a = tokio::spawn(run_server_with_relays_and_cluster(
        server_a_socket,
        ServerConfig::default(),
        tls_a,
        wss_a,
        Some(cluster_a),
        control_rx_a,
    ));
    let task_b = tokio::spawn(run_server_with_relays_and_cluster(
        server_b_socket,
        ServerConfig::default(),
        None,
        None,
        Some(cluster_b),
        control_rx_b,
    ));

    let socket_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let key = [0x92u8; 32];
    let ip_a = Ipv4Addr::new(10, 144, 31, 1);
    let ip_b = Ipv4Addr::new(10, 144, 31, 2);
    let discovery = DiscoveryConfig {
        retry_interval: Duration::from_millis(50),
        refresh_interval: Duration::from_millis(100),
        stun_timeout: Duration::from_millis(120),
        stun_retry_interval: Duration::from_millis(30),
        request_timeout: Duration::from_millis(1_500),
        request_retry_interval: Duration::from_millis(80),
        punch: PunchConfig {
            timeout: Duration::ZERO,
            interval: Duration::from_millis(20),
        },
        ..DiscoveryConfig::default()
    };

    let mut config_a =
        NodeConfig::new(Identity::from_seed([151u8; 32]), key, ip_a);
    config_a.listen = socket_a.local_addr().unwrap();
    config_a.rendezvous = None;
    config_a.p2p = false;
    config_a.overlay_e2e = true;
    config_a.discovery = discovery.clone();
    config_a.handshake_retransmit = Duration::from_millis(30);
    match edge {
        EdgeFraming::Tls => {
            config_a.tls_relay = TlsRelayConfig {
                servers: vec![edge_addr],
                ca_certificates: Vec::new(),
                server_pin: Some(pin),
            };
        }
        EdgeFraming::Wss => {
            config_a.wss_relay = WssRelayConfig {
                servers: vec![edge_addr],
                path: path.to_string(),
                server_name: None,
                ca_certificates: Vec::new(),
                server_pin: Some(pin),
            };
        }
    }

    let mut config_b =
        NodeConfig::new(Identity::from_seed([152u8; 32]), key, ip_b);
    config_b.listen = socket_b.local_addr().unwrap();
    config_b.rendezvous = Some(server_b_addr);
    config_b.p2p = false;
    config_b.overlay_e2e = true;
    config_b.discovery = discovery;
    config_b.handshake_retransmit = Duration::from_millis(30);

    let (tun_a, port_a) = memory_tun("cluster-relay-a", 1280);
    let (tun_b, port_b) = memory_tun("cluster-relay-b", 1280);
    let node_a = Node::from_socket(socket_a, config_a, Arc::new(tun_a)).unwrap();
    let node_b = Node::from_socket(socket_b, config_b, Arc::new(tun_b)).unwrap();
    let task_node_a = tokio::spawn(node_a.run());
    let task_node_b = tokio::spawn(node_b.run());

    // Alice only has an edge relay path; Bob is owned by server B.
    let packet_a_to_b = build_ipv4(ip_a, ip_b, b"edge-to-owner-over-cluster");
    let received = support::deliver_with_retry(
        &port_a,
        &port_b,
        &packet_a_to_b,
        Duration::from_secs(15),
    )
    .await;
    assert_eq!(received, packet_a_to_b);

    let edge_snapshot = wait_for_cluster_acks(&control_a, 1).await;
    assert!(edge_snapshot.cluster_relay_acknowledged_packets >= 1);
    let owner_snapshot = snapshot(&control_b).await;
    assert!(owner_snapshot.cluster_relay_delivered_packets >= 1);

    // Reverse direction: Bob's UDP relay envelope crosses the cluster to
    // server A, which delivers it to Alice on the TLS/WSS connection.
    let packet_b_to_a = build_ipv4(ip_b, ip_a, b"owner-to-edge-over-cluster");
    let received = support::deliver_with_retry(
        &port_b,
        &port_a,
        &packet_b_to_a,
        Duration::from_secs(15),
    )
    .await;
    assert_eq!(received, packet_b_to_a);

    task_node_a.abort();
    task_node_b.abort();
    task_a.abort();
    task_b.abort();
    drop(control_a);
    drop(control_b);
    drop(port_a);
    drop(port_b);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_edge_relays_overlay_through_cluster_to_udp_owner() {
    relay_through_cluster(EdgeFraming::Tls).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wss_edge_relays_overlay_through_cluster_to_udp_owner() {
    relay_through_cluster(EdgeFraming::Wss).await;
}
