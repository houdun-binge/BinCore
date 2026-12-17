use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bincore_client::{Node, NodeConfig};
use bincore_crypto::Identity;
use bincore_proxy::{
    EntryConfig as ProxyEntryConfig, ExitConfig as ProxyExitConfig,
    ProxyProtocol,
};
use bincore_tun::memory_tun;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

fn free_tcp_addr() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

fn quic_fixture(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn quic_identity() -> bincore_quic::QuicServerIdentity {
    bincore_quic::QuicServerIdentity::from_files(
        &quic_fixture("tls-test-cert.pem"),
        &quic_fixture("tls-test-key.pem"),
    )
    .unwrap()
}

fn quic_ca_trust() -> bincore_quic::QuicTrust {
    bincore_quic::QuicTrust::Ca(
        bincore_quic::load_certificates(&quic_fixture("tls-test-ca.pem"))
            .unwrap(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nonprivileged_service_node_exposes_tcp_without_tun() {
    service_node_proxy_roundtrip(ProxyProtocol::Arq).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nonprivileged_service_node_exposes_standard_kcp_tcp_without_tun() {
    service_node_proxy_roundtrip(ProxyProtocol::Kcp).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nonprivileged_service_node_exposes_quic_tcp_without_tun() {
    service_node_proxy_roundtrip(ProxyProtocol::Quic).await;
}

async fn service_node_proxy_roundtrip(protocol: ProxyProtocol) {
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_target = echo_listener.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut stream, _) = echo_listener.accept().await.unwrap();
        let (mut reader, mut writer) = stream.split();
        let _ = tokio::io::copy(&mut reader, &mut writer).await;
    });

    let socket_core = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket_service = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_core = socket_core.local_addr().unwrap();
    let addr_service = socket_service.local_addr().unwrap();
    let key = [91u8; 32];
    let ip_core = Ipv4Addr::new(10, 144, 9, 1);
    let ip_service = Ipv4Addr::new(10, 144, 9, 2);

    let mut cfg_core =
        NodeConfig::new(Identity::from_seed([51u8; 32]), key, ip_core);
    cfg_core.listen = addr_core;
    cfg_core.peers = vec![addr_service];
    cfg_core.handshake_retransmit = Duration::from_millis(20);
    let mut cfg_service =
        NodeConfig::new(Identity::from_seed([52u8; 32]), key, ip_service);
    cfg_service.listen = addr_service;
    cfg_service.peers = vec![addr_core];
    cfg_service.handshake_retransmit = Duration::from_millis(20);

    let entry_addr = free_tcp_addr();
    let (tun, _port) = memory_tun("service-core", 1280);
    let mut core = Node::from_socket(socket_core, cfg_core, Arc::new(tun)).unwrap();
    let (remote_port, exit_config) = match protocol {
        ProxyProtocol::Arq => (
            41_000,
            ProxyExitConfig {
                listen: Some(SocketAddr::from((ip_service, 41_000))),
                kcp_listen: None,
                quic_listen: None,
                quic_tls: None,
                allowed_targets: vec![echo_target],
                overlay_mtu: 1280,
            },
        ),
        ProxyProtocol::Kcp => (
            41_001,
            ProxyExitConfig {
                listen: None,
                kcp_listen: Some(SocketAddr::from((ip_service, 41_001))),
                quic_listen: None,
                quic_tls: None,
                allowed_targets: vec![echo_target],
                overlay_mtu: 1280,
            },
        ),
        ProxyProtocol::Quic => (
            41_002,
            ProxyExitConfig {
                listen: None,
                kcp_listen: None,
                quic_listen: Some(SocketAddr::from((ip_service, 41_002))),
                quic_tls: Some(quic_identity()),
                allowed_targets: vec![echo_target],
                overlay_mtu: 1280,
            },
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
    service.with_proxy_exit(exit_config);
    let core_task = tokio::spawn(core.run());
    let service_task = tokio::spawn(service.run());

    tokio::time::sleep(Duration::from_millis(350)).await;
    let client = TcpStream::connect(entry_addr).await.unwrap();
    let (mut reader, mut writer) = client.into_split();
    let payload: Vec<u8> = (0..80_000)
        .map(|index| ((index * 17 + 3) % 251) as u8)
        .collect();
    let expected = payload.clone();
    let sender = tokio::spawn(async move {
        writer.write_all(&payload).await.unwrap();
        writer.shutdown().await.unwrap();
    });
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(8), reader.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    sender.await.unwrap();
    assert_eq!(received, expected);

    echo.abort();
    core_task.abort();
    service_task.abort();
}
