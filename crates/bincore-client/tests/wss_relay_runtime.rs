use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bincore_client::{
    DiscoveryConfig, Node, NodeConfig, RendezvousEndpoint,
    RendezvousTransport, TlsRelayConfig, WssRelayConfig,
};
use bincore_crypto::Identity;
use bincore_punch::PunchConfig;
use bincore_relay::{
    certificate_sha256, load_certificates,
    load_server_websocket_tls_config,
};
use bincore_server::{
    run_server_with_all_relays_and_cluster, run_server_with_relays,
    PlainWebSocketEndpoint, ServerConfig, TlsServerEndpoint,
};
use bincore_tun::memory_tun;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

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
async fn wss_relay_carries_discovery_handshake_and_overlay_data() {
    let certificate_path = fixture("tls-test-cert.pem");
    let private_key_path = fixture("tls-test-key.pem");
    let certificate = load_certificates(&certificate_path).unwrap();
    let pin = certificate_sha256(&certificate[0]);
    let path = "/bincore-edge";

    let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let wss_endpoint = TlsServerEndpoint::bind_websocket(
        "127.0.0.1:0".parse().unwrap(),
        &certificate_path,
        &private_key_path,
        path,
    )
    .await
    .unwrap();
    let wss_addr = wss_endpoint.local_addr().unwrap();
    let (_control_tx, control_rx) = mpsc::channel(8);
    let server_task = tokio::spawn(run_server_with_relays(
        server_socket,
        ServerConfig::default(),
        None,
        Some(wss_endpoint),
        control_rx,
    ));

    let socket_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let key = [0x73u8; 32];
    let ip_a = Ipv4Addr::new(10, 144, 29, 1);
    let ip_b = Ipv4Addr::new(10, 144, 29, 2);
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
        config.wss_relay = WssRelayConfig {
            servers: vec![wss_addr],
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
    let config_a = make_config(141, ip_a, socket_a.local_addr().unwrap());
    let config_b = make_config(142, ip_b, socket_b.local_addr().unwrap());
    let (tun_a, port_a) = memory_tun("wss-a", 1280);
    let (tun_b, port_b) = memory_tun("wss-b", 1280);
    let node_a = Node::from_socket(socket_a, config_a, Arc::new(tun_a)).unwrap();
    let node_b = Node::from_socket(socket_b, config_b, Arc::new(tun_b)).unwrap();
    let task_a = tokio::spawn(node_a.run());
    let task_b = tokio::spawn(node_b.run());

    let packet = build_ipv4(ip_a, ip_b, b"discovery-and-data-over-wss");
    let received = support::deliver_with_retry(
        &port_a,
        &port_b,
        &packet,
        Duration::from_secs(10),
    )
    .await;
    assert_eq!(received, packet);

    task_a.abort();
    task_b.abort();
    server_task.abort();
    drop(port_a);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unified_tls_wss_port_dispatches_by_alpn_and_relays_between_clients() {
    let certificate_path = fixture("tls-test-cert.pem");
    let private_key_path = fixture("tls-test-key.pem");
    let certificate = load_certificates(&certificate_path).unwrap();
    let pin = certificate_sha256(&certificate[0]);
    let path = "/bincore-unified";

    let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let unified_endpoint = TlsServerEndpoint::bind_unified(
        "127.0.0.1:0".parse().unwrap(),
        &certificate_path,
        &private_key_path,
        path,
    )
    .await
    .unwrap();
    let relay_addr = unified_endpoint.local_addr().unwrap();
    let (_control_tx, control_rx) = mpsc::channel(8);
    let server_task = tokio::spawn(run_server_with_relays(
        server_socket,
        ServerConfig::default(),
        Some(unified_endpoint),
        None,
        control_rx,
    ));

    let socket_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let key = [0x74u8; 32];
    let ip_a = Ipv4Addr::new(10, 144, 30, 1);
    let ip_b = Ipv4Addr::new(10, 144, 30, 2);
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
    let mut config_a =
        NodeConfig::new(Identity::from_seed([151; 32]), key, ip_a);
    config_a.listen = socket_a.local_addr().unwrap();
    config_a.tls_relay = TlsRelayConfig {
        servers: vec![relay_addr],
        ca_certificates: Vec::new(),
        server_pin: Some(pin),
    };
    config_a.discovery = discovery;
    config_a.handshake_retransmit = Duration::from_millis(30);
    config_a.overlay_e2e = true;

    let mut config_b =
        NodeConfig::new(Identity::from_seed([152; 32]), key, ip_b);
    config_b.listen = socket_b.local_addr().unwrap();
    config_b.wss_relay = WssRelayConfig {
        servers: vec![relay_addr],
        path: path.to_string(),
        server_name: None,
        ca_certificates: Vec::new(),
        server_pin: Some(pin),
    };
    config_b.discovery = discovery;
    config_b.handshake_retransmit = Duration::from_millis(30);
    config_b.overlay_e2e = true;

    let (tun_a, port_a) = memory_tun("unified-tls-a", 1280);
    let (tun_b, port_b) = memory_tun("unified-wss-b", 1280);
    let node_a = Node::from_socket(socket_a, config_a, Arc::new(tun_a)).unwrap();
    let node_b = Node::from_socket(socket_b, config_b, Arc::new(tun_b)).unwrap();
    let task_a = tokio::spawn(node_a.run());
    let task_b = tokio::spawn(node_b.run());

    let packet = build_ipv4(ip_a, ip_b, b"unified-alpn-interop");
    let received = support::deliver_with_retry(
        &port_a,
        &port_b,
        &packet,
        Duration::from_secs(10),
    )
    .await;
    assert_eq!(received, packet);

    task_a.abort();
    task_b.abort();
    server_task.abort();
    drop(port_a);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 5)]
async fn wss_reverse_proxy_terminates_tls_and_forwards_to_ws_origin() {
    let certificate_path = fixture("tls-test-cert.pem");
    let private_key_path = fixture("tls-test-key.pem");
    let certificate = load_certificates(&certificate_path).unwrap();
    let pin = certificate_sha256(&certificate[0]);
    let path = "/proxy-bincore";

    let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let origin = PlainWebSocketEndpoint::bind(
        "127.0.0.1:0".parse().unwrap(),
        path,
    )
    .await
    .unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let (_control_tx, control_rx) = mpsc::channel(8);
    let server_task = tokio::spawn(run_server_with_all_relays_and_cluster(
        server_socket,
        ServerConfig::default(),
        None,
        None,
        Some(origin),
        None,
        control_rx,
    ));

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let tls = TlsAcceptor::from(
        load_server_websocket_tls_config(
            &certificate_path,
            &private_key_path,
        )
        .unwrap(),
    );
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = proxy_listener.accept().await else {
                break;
            };
            let tls = tls.clone();
            tokio::spawn(async move {
                let Ok(mut client) = tls.accept(stream).await else {
                    return;
                };
                let Ok(mut origin) = TcpStream::connect(origin_addr).await
                else {
                    return;
                };
                let _ = copy_bidirectional(&mut client, &mut origin).await;
            });
        }
    });

    let socket_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let key = [0x75u8; 32];
    let ip_a = Ipv4Addr::new(10, 144, 31, 1);
    let ip_b = Ipv4Addr::new(10, 144, 31, 2);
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
        config.wss_relay = WssRelayConfig {
            servers: vec![proxy_addr],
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
    let config_a = make_config(161, ip_a, socket_a.local_addr().unwrap());
    let config_b = make_config(162, ip_b, socket_b.local_addr().unwrap());
    let (tun_a, port_a) = memory_tun("proxy-wss-a", 1280);
    let (tun_b, port_b) = memory_tun("proxy-wss-b", 1280);
    let node_a = Node::from_socket(socket_a, config_a, Arc::new(tun_a)).unwrap();
    let node_b = Node::from_socket(socket_b, config_b, Arc::new(tun_b)).unwrap();
    let task_a = tokio::spawn(node_a.run());
    let task_b = tokio::spawn(node_b.run());

    let packet = build_ipv4(ip_a, ip_b, b"wss-through-tls-proxy");
    let received = support::deliver_with_retry(
        &port_a,
        &port_b,
        &packet,
        Duration::from_secs(10),
    )
    .await;
    assert_eq!(received, packet);

    task_a.abort();
    task_b.abort();
    proxy_task.abort();
    server_task.abort();
    drop(port_a);
}

#[test]
fn wss_endpoint_display_identifies_transport() {
    let endpoint = RendezvousEndpoint {
        transport: RendezvousTransport::Wss,
        address: "127.0.0.1:443".parse().unwrap(),
    };
    assert_eq!(endpoint.to_string(), "wss://127.0.0.1:443");
}
