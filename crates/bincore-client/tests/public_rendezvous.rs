use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bincore_client::{
    DiscoveryConfig, Node, NodeConfig, TlsRelayConfig, WssRelayConfig,
};
use bincore_crypto::Identity;
use bincore_proxy::{
    EntryConfig as ProxyEntryConfig, ExitConfig as ProxyExitConfig,
    ProxyProtocol,
};
use bincore_punch::PunchConfig;
use bincore_tun::memory_tun;
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

mod support;

const LIVE_TIMEOUT: Duration = Duration::from_secs(10);

fn live_rendezvous() -> SocketAddr {
    live_socket("BINCORE_TEST_RENDEZVOUS")
}

fn live_socket(variable: &str) -> SocketAddr {
    std::env::var(variable)
        .unwrap_or_else(|_| {
            panic!("set {variable} to a running bincored address")
        })
        .parse()
        .unwrap_or_else(|_| {
            panic!("{variable} must be an IP:port socket address")
        })
}

fn live_relay_ca() -> Vec<Vec<u8>> {
    let path = std::env::var("BINCORE_TEST_RELAY_CA").expect(
        "set BINCORE_TEST_RELAY_CA to the test server CA certificate",
    );
    bincore_relay::load_certificates(std::path::Path::new(&path))
        .unwrap_or_else(|error| panic!("cannot load CA file {path}: {error}"))
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn quic_identity() -> bincore_quic::QuicServerIdentity {
    bincore_quic::QuicServerIdentity::from_files(
        &fixture("tls-test-cert.pem"),
        &fixture("tls-test-key.pem"),
    )
    .unwrap()
}

fn quic_ca_trust() -> bincore_quic::QuicTrust {
    bincore_quic::QuicTrust::Ca(
        bincore_quic::load_certificates(&fixture("tls-test-ca.pem"))
            .unwrap(),
    )
}

fn random_secret() -> [u8; 32] {
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    secret
}

fn live_discovery() -> DiscoveryConfig {
    DiscoveryConfig {
        retry_interval: Duration::from_millis(300),
        stun_timeout: Duration::from_secs(2),
        stun_retry_interval: Duration::from_millis(300),
        request_timeout: Duration::from_secs(2),
        request_retry_interval: Duration::from_millis(300),
        punch: PunchConfig {
            timeout: Duration::ZERO,
            interval: Duration::from_millis(20),
        },
        ..DiscoveryConfig::default()
    }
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

async fn exchange_via_public_relay(payload: &'static [u8], overlay_e2e: bool) {
    let rendezvous = live_rendezvous();

    let socket_a = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let socket_b = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let addr_a = socket_a.local_addr().unwrap();
    let addr_b = socket_b.local_addr().unwrap();
    let key = random_secret();
    let seed_a = random_secret();
    let seed_b = random_secret();
    let ip_a = Ipv4Addr::new(10, 197, 7, 1);
    let ip_b = Ipv4Addr::new(10, 197, 7, 2);
    let discovery = live_discovery();

    let mut cfg_a = NodeConfig::new(Identity::from_seed(seed_a), key, ip_a);
    cfg_a.listen = addr_a;
    cfg_a.rendezvous = Some(rendezvous);
    cfg_a.discovery = discovery;
    cfg_a.handshake_retransmit = Duration::from_millis(80);
    cfg_a.overlay_e2e = overlay_e2e;
    let mut cfg_b = NodeConfig::new(Identity::from_seed(seed_b), key, ip_b);
    cfg_b.listen = addr_b;
    cfg_b.rendezvous = Some(rendezvous);
    cfg_b.discovery = discovery;
    cfg_b.handshake_retransmit = Duration::from_millis(80);
    cfg_b.overlay_e2e = overlay_e2e;

    let (tun_a, port_a) = memory_tun("public-rendezvous-a", 1280);
    let (tun_b, port_b) = memory_tun("public-rendezvous-b", 1280);
    let node_a =
        Node::from_socket(socket_a, cfg_a, Arc::new(tun_a)).unwrap();
    let node_b =
        Node::from_socket(socket_b, cfg_b, Arc::new(tun_b)).unwrap();
    let task_a = tokio::spawn(node_a.run());
    let task_b = tokio::spawn(node_b.run());

    tokio::time::sleep(Duration::from_secs(3)).await;
    let packet = build_ipv4(ip_a, ip_b, payload);
    let received = support::deliver_with_retry(
        &port_a,
        &port_b,
        &packet,
        LIVE_TIMEOUT,
    )
    .await;
    assert_eq!(received, packet);

    task_a.abort();
    task_b.abort();
    drop(port_a);
}

#[derive(Clone, Copy)]
enum PublicSecureRelay {
    Tls,
    Wss,
}

async fn exchange_via_public_secure_relay(
    kind: PublicSecureRelay,
    payload: &'static [u8],
) {
    let address = live_socket(match kind {
        PublicSecureRelay::Tls => "BINCORE_TEST_TLS_RELAY",
        PublicSecureRelay::Wss => "BINCORE_TEST_WSS_RELAY",
    });
    let ca_certificate = live_relay_ca();
    let socket_a = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let socket_b = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let addr_a = socket_a.local_addr().unwrap();
    let addr_b = socket_b.local_addr().unwrap();
    let key = random_secret();
    let ip_a = Ipv4Addr::new(10, 197, 8, 1);
    let ip_b = Ipv4Addr::new(10, 197, 8, 2);
    let discovery = live_discovery();

    let mut cfg_a = NodeConfig::new(
        Identity::from_seed(random_secret()),
        key,
        ip_a,
    );
    let mut cfg_b = NodeConfig::new(
        Identity::from_seed(random_secret()),
        key,
        ip_b,
    );
    for (config, listen) in [(&mut cfg_a, addr_a), (&mut cfg_b, addr_b)] {
        config.listen = listen;
        config.rendezvous = None;
        config.discovery = discovery;
        config.handshake_retransmit = Duration::from_millis(80);
        config.overlay_e2e = true;
        match kind {
            PublicSecureRelay::Tls => {
                config.tls_relay = TlsRelayConfig {
                    servers: vec![address],
                    ca_certificates: ca_certificate.clone(),
                    server_pin: None,
                };
            }
            PublicSecureRelay::Wss => {
                config.wss_relay = WssRelayConfig {
                    servers: vec![address],
                    path: "/bincore".to_string(),
                    server_name: None,
                    ca_certificates: ca_certificate.clone(),
                    server_pin: None,
                };
            }
        }
    }

    let (tun_a, port_a) = memory_tun("public-secure-a", 1280);
    let (tun_b, port_b) = memory_tun("public-secure-b", 1280);
    let node_a =
        Node::from_socket(socket_a, cfg_a, Arc::new(tun_a)).unwrap();
    let node_b =
        Node::from_socket(socket_b, cfg_b, Arc::new(tun_b)).unwrap();
    let task_a = tokio::spawn(node_a.run());
    let task_b = tokio::spawn(node_b.run());

    tokio::time::sleep(Duration::from_secs(3)).await;
    if task_a.is_finished() {
        let result = task_a.await.unwrap();
        panic!("secure relay node A exited early: {result:?}");
    }
    if task_b.is_finished() {
        let result = task_b.await.unwrap();
        panic!("secure relay node B exited early: {result:?}");
    }
    let packet = build_ipv4(ip_a, ip_b, payload);
    let received = support::deliver_with_retry(
        &port_a,
        &port_b,
        &packet,
        LIVE_TIMEOUT,
    )
    .await;
    assert_eq!(received, packet);

    task_a.abort();
    task_b.abort();
    drop(port_a);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires BINCORE_TEST_RENDEZVOUS=<ip:port> and a public bincored"]
async fn public_relay_carries_per_hop_encrypted_traffic() {
    exchange_via_public_relay(b"public-relay-per-hop", false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires BINCORE_TEST_RENDEZVOUS=<ip:port> and a public bincored"]
async fn public_relay_carries_end_to_end_encrypted_traffic() {
    exchange_via_public_relay(b"public-relay-e2e", true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires BINCORE_TEST_RENDEZVOUS=<ip:port> and a public bincored"]
async fn public_relay_carries_tcp_proxy_with_end_to_end_encryption() {
    public_tcp_proxy_roundtrip(ProxyProtocol::Arq).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires BINCORE_TEST_RENDEZVOUS=<ip:port> and a public bincored"]
async fn public_relay_carries_standard_kcp_proxy() {
    public_tcp_proxy_roundtrip(ProxyProtocol::Kcp).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires BINCORE_TEST_RENDEZVOUS=<ip:port> and a public bincored"]
async fn public_relay_carries_quic_proxy() {
    public_tcp_proxy_roundtrip(ProxyProtocol::Quic).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires BINCORE_TEST_TLS_RELAY and BINCORE_TEST_RELAY_CA with a public bincored"]
async fn public_tls_relay_carries_end_to_end_encrypted_traffic() {
    exchange_via_public_secure_relay(
        PublicSecureRelay::Tls,
        b"public-tls-e2e",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires BINCORE_TEST_WSS_RELAY and BINCORE_TEST_RELAY_CA with a public bincored"]
async fn public_wss_relay_carries_end_to_end_encrypted_traffic() {
    exchange_via_public_secure_relay(
        PublicSecureRelay::Wss,
        b"public-wss-e2e",
    )
    .await;
}

async fn public_tcp_proxy_roundtrip(protocol: ProxyProtocol) {
    let rendezvous = live_rendezvous();
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_target = echo_listener.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut stream, _) = echo_listener.accept().await.unwrap();
        let (mut reader, mut writer) = stream.split();
        let _ = tokio::io::copy(&mut reader, &mut writer).await;
    });
    let entry_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let entry_addr = entry_probe.local_addr().unwrap();
    drop(entry_probe);

    let socket_core = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let socket_service = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let addr_core = socket_core.local_addr().unwrap();
    let addr_service = socket_service.local_addr().unwrap();
    let key = random_secret();
    let ip_core = Ipv4Addr::new(10, 199, 7, 1);
    let ip_service = Ipv4Addr::new(10, 199, 7, 2);

    let mut cfg_core =
        NodeConfig::new(Identity::from_seed(random_secret()), key, ip_core);
    cfg_core.listen = addr_core;
    cfg_core.rendezvous = Some(rendezvous);
    cfg_core.discovery = live_discovery();
    cfg_core.handshake_retransmit = Duration::from_millis(80);
    cfg_core.overlay_e2e = true;
    let mut cfg_service =
        NodeConfig::new(Identity::from_seed(random_secret()), key, ip_service);
    cfg_service.listen = addr_service;
    cfg_service.rendezvous = Some(rendezvous);
    cfg_service.discovery = live_discovery();
    cfg_service.handshake_retransmit = Duration::from_millis(80);
    cfg_service.overlay_e2e = true;

    let (tun, _port) = memory_tun("public-proxy-core", 1280);
    let mut core =
        Node::from_socket(socket_core, cfg_core, Arc::new(tun)).unwrap();
    let (remote_port, kcp_listen, quic_listen, quic_tls) =
        match protocol {
            ProxyProtocol::Arq => (41_000, None, None, None),
            ProxyProtocol::Kcp => (
                41_001,
                Some(SocketAddr::from((ip_service, 41_001))),
                None,
                None,
            ),
            ProxyProtocol::Quic => (
                41_002,
                None,
                Some(SocketAddr::from((ip_service, 41_002))),
                Some(quic_identity()),
            ),
        };
    let (quic_trust, quic_server_name) = match protocol {
        ProxyProtocol::Quic => {
            (Some(quic_ca_trust()), Some("127.0.0.1".to_string()))
        }
        _ => (None, None),
    };
    core.with_proxy_entry(ProxyEntryConfig {
        listen: entry_addr,
        remote: SocketAddr::from((ip_service, remote_port)),
        target: echo_target,
        client_bind: "0.0.0.0:0".parse().unwrap(),
        protocol,
        quic_trust,
        quic_server_name,
        overlay_mtu: 1280,
    });
    let mut service =
        Node::from_socket_service(socket_service, cfg_service).unwrap();
    service.with_proxy_exit(ProxyExitConfig {
        listen: (protocol == ProxyProtocol::Arq)
            .then(|| SocketAddr::from((ip_service, remote_port))),
        kcp_listen,
        quic_listen,
        quic_tls,
        allowed_targets: vec![echo_target],
        overlay_mtu: 1280,
    });
    let core_task = tokio::spawn(core.run());
    let service_task = tokio::spawn(service.run());

    tokio::time::sleep(Duration::from_secs(3)).await;
    let client = TcpStream::connect(entry_addr).await.unwrap();
    let (mut reader, mut writer) = client.into_split();
    let payload: Vec<u8> = (0..64 * 1024)
        .map(|index| ((index * 31 + 7) % 251) as u8)
        .collect();
    let expected = payload.clone();
    let sender = tokio::spawn(async move {
        writer.write_all(&payload).await.unwrap();
        writer.shutdown().await.unwrap();
    });
    let mut received = Vec::new();
    tokio::time::timeout(LIVE_TIMEOUT, reader.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    sender.await.unwrap();
    assert_eq!(received, expected);

    echo.abort();
    core_task.abort();
    service_task.abort();
}
