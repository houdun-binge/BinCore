use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bincore_client::{
    DiscoveryConfig, Node, NodeConfig, RendezvousEndpoint,
    RendezvousTransport,
};
use bincore_crypto::Identity;
use bincore_punch::PunchConfig;
use bincore_relay::{
    certificate_sha256, client_tls_config, load_certificates, TlsTrust,
};
use bincore_server::{
    run_server_with_control, ServerConfig, TlsServerEndpoint,
};
use bincore_tun::memory_tun;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;

mod support;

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

async fn exchange_over_tls(
    overlay_e2e: bool,
    silent_udp_primary: bool,
    trust_ca: bool,
) {
    let certificate_path = fixture("tls-test-cert.pem");
    let private_key_path = fixture("tls-test-key.pem");
    let certificate = load_certificates(&certificate_path).unwrap();
    let ca_certificate =
        load_certificates(&fixture("tls-test-ca.pem")).unwrap();
    let pin = certificate_sha256(&certificate[0]);

    let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tls_endpoint = TlsServerEndpoint::bind(
        "127.0.0.1:0".parse().unwrap(),
        &certificate_path,
        &private_key_path,
    )
    .await
    .unwrap();
    let tls_addr = tls_endpoint.local_addr().unwrap();
    let (_control_tx, control_rx) = mpsc::channel(8);
    let server_task = tokio::spawn(run_server_with_control(
        server_socket,
        ServerConfig::default(),
        Some(tls_endpoint),
        control_rx,
    ));

    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_addr = silent.local_addr().unwrap();
    let socket_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let key = [91u8; 32];
    let ip_a = Ipv4Addr::new(10, 144, 19, 1);
    let ip_b = Ipv4Addr::new(10, 144, 19, 2);
    let discovery = DiscoveryConfig {
        retry_interval: Duration::from_millis(50),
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
    let make_config = |seed, ip, listen| {
        let mut config = NodeConfig::new(Identity::from_seed([seed; 32]), key, ip);
        config.listen = listen;
        config.rendezvous = silent_udp_primary.then_some(silent_addr);
        config.tls_relay.servers = vec![tls_addr];
        if trust_ca {
            config.tls_relay.ca_certificates = ca_certificate.clone();
        } else {
            config.tls_relay.server_pin = Some(pin);
        }
        config.discovery = discovery;
        config.handshake_retransmit = Duration::from_millis(30);
        config.overlay_e2e = overlay_e2e;
        config
    };
    let config_a = make_config(
        111,
        ip_a,
        socket_a.local_addr().unwrap(),
    );
    let config_b = make_config(
        112,
        ip_b,
        socket_b.local_addr().unwrap(),
    );
    let (tun_a, port_a) = memory_tun("tls-a", 1280);
    let (tun_b, port_b) = memory_tun("tls-b", 1280);
    let node_a = Node::from_socket(socket_a, config_a, Arc::new(tun_a)).unwrap();
    let node_b = Node::from_socket(socket_b, config_b, Arc::new(tun_b)).unwrap();
    let task_a = tokio::spawn(node_a.run());
    let task_b = tokio::spawn(node_b.run());

    let packet = build_ipv4(ip_a, ip_b, b"tls-only-relay");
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
    drop(silent);
    drop(port_a);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_blocked_nodes_fall_back_to_tls_relay_for_discovery_and_data() {
    exchange_over_tls(false, true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_only_discovery_carries_end_to_end_encrypted_overlay() {
    exchange_over_tls(true, false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_relay_accepts_explicit_private_ca_trust() {
    exchange_over_tls(false, false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_client_rejects_wrong_server_pin() {
    let certificate_path = fixture("tls-test-cert.pem");
    let certificate = load_certificates(&certificate_path).unwrap();
    let mut wrong_pin = certificate_sha256(&certificate[0]);
    wrong_pin[0] ^= 0xff;
    let client_config =
        client_tls_config(&TlsTrust::ServerPin(wrong_pin)).unwrap();
    let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tls_endpoint = TlsServerEndpoint::bind(
        "127.0.0.1:0".parse().unwrap(),
        &certificate_path,
        &fixture("tls-test-key.pem"),
    )
    .await
    .unwrap();
    let tls_addr = tls_endpoint.local_addr().unwrap();
    let (_control_tx, control_rx) = mpsc::channel(8);
    let server_task = tokio::spawn(run_server_with_control(
        server_socket,
        ServerConfig::default(),
        Some(tls_endpoint),
        control_rx,
    ));
    let stream = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
    let result = TlsConnector::from(client_config)
        .connect(
            ServerName::IpAddress(Ipv4Addr::LOCALHOST.into()),
            stream,
        )
        .await;
    assert!(result.is_err());
    server_task.abort();
}

#[test]
fn tls_endpoint_display_identifies_transport() {
    let endpoint = RendezvousEndpoint {
        transport: RendezvousTransport::Tls,
        address: "127.0.0.1:443".parse().unwrap(),
    };
    assert_eq!(endpoint.to_string(), "tls://127.0.0.1:443");
}
