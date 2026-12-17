use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bincore_client::{
    DiscoveryConfig, H2RelayConfig, H3RelayConfig, Node, NodeConfig,
    PollRelayConfig,
};
use bincore_crypto::Identity;
use bincore_punch::PunchConfig;
use bincore_tun::memory_tun;
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::net::UdpSocket;

mod support;

const LIVE_TIMEOUT: Duration = Duration::from_secs(20);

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

fn relay_path(variable: &str, default: &str) -> String {
    std::env::var(variable).unwrap_or_else(|_| default.to_string())
}

fn relay_server_name() -> Option<String> {
    std::env::var("BINCORE_TEST_RELAY_SERVER_NAME")
        .ok()
        .filter(|name| !name.is_empty())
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
        request_timeout: Duration::from_secs(3),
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

#[derive(Clone, Copy)]
enum RestrictedRelay {
    H2,
    H3,
    Poll,
}

impl RestrictedRelay {
    fn label(self) -> &'static str {
        match self {
            Self::H2 => "h2",
            Self::H3 => "h3",
            Self::Poll => "poll",
        }
    }
}

async fn exchange_via_restricted_relay(
    kind: RestrictedRelay,
    payload: &'static [u8],
) {
    let (address_variable, path_variable, default_path) = match kind {
        RestrictedRelay::H2 => (
            "BINCORE_TEST_H2_RELAY",
            "BINCORE_TEST_H2_PATH",
            "/bincore",
        ),
        RestrictedRelay::H3 => (
            "BINCORE_TEST_H3_RELAY",
            "BINCORE_TEST_H3_PATH",
            "/bincore",
        ),
        RestrictedRelay::Poll => (
            "BINCORE_TEST_POLL_RELAY",
            "BINCORE_TEST_POLL_PATH",
            "/bincore/poll",
        ),
    };
    let address = live_socket(address_variable);
    let path = relay_path(path_variable, default_path);
    let ca_certificates = live_relay_ca();
    let server_name = relay_server_name();
    let socket_a = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let socket_b = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let key = random_secret();
    let ip_a = match kind {
        RestrictedRelay::H2 => Ipv4Addr::new(10, 198, 42, 1),
        RestrictedRelay::H3 => Ipv4Addr::new(10, 198, 43, 1),
        RestrictedRelay::Poll => Ipv4Addr::new(10, 198, 44, 1),
    };
    let ip_b = Ipv4Addr::new(ip_a.octets()[0], ip_a.octets()[1], ip_a.octets()[2], 2);
    let discovery = live_discovery();

    let make_config = |ip, listen| {
        let mut config =
            NodeConfig::new(Identity::from_seed(random_secret()), key, ip);
        config.listen = listen;
        config.p2p = false;
        config.discovery = discovery;
        config.handshake_retransmit = Duration::from_millis(80);
        config.overlay_e2e = true;
        match kind {
            RestrictedRelay::H2 => {
                config.h2_relay = H2RelayConfig {
                    servers: vec![address],
                    path: path.clone(),
                    server_name: server_name.clone(),
                    ca_certificates: ca_certificates.clone(),
                    server_pin: None,
                };
            }
            RestrictedRelay::H3 => {
                config.h3_relay = H3RelayConfig {
                    servers: vec![address],
                    path: path.clone(),
                    server_name: server_name.clone(),
                    ca_certificates: ca_certificates.clone(),
                    server_pin: None,
                };
            }
            RestrictedRelay::Poll => {
                config.poll_relay = PollRelayConfig {
                    servers: vec![address],
                    path: path.clone(),
                    server_name: server_name.clone(),
                    ca_certificates: ca_certificates.clone(),
                    server_pin: None,
                };
            }
        }
        config
    };
    let config_a = make_config(ip_a, socket_a.local_addr().unwrap());
    let config_b = make_config(ip_b, socket_b.local_addr().unwrap());
    let (tun_a, port_a) = memory_tun("public-restricted-a", 1280);
    let (tun_b, port_b) = memory_tun("public-restricted-b", 1280);
    let node_a =
        Node::from_socket(socket_a, config_a, Arc::new(tun_a)).unwrap();
    let node_b =
        Node::from_socket(socket_b, config_b, Arc::new(tun_b)).unwrap();
    let task_a = tokio::spawn(node_a.run());
    let task_b = tokio::spawn(node_b.run());

    tokio::time::sleep(Duration::from_secs(1)).await;
    if task_a.is_finished() {
        let result = task_a.await.unwrap();
        panic!("{} relay node A exited early: {result:?}", kind.label());
    }
    if task_b.is_finished() {
        let result = task_b.await.unwrap();
        panic!("{} relay node B exited early: {result:?}", kind.label());
    }
    let packet = build_ipv4(ip_a, ip_b, payload);
    let received =
        support::deliver_with_retry(&port_a, &port_b, &packet, LIVE_TIMEOUT)
            .await;
    assert_eq!(received, packet);

    task_a.abort();
    task_b.abort();
    drop(port_a);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires BINCORE_TEST_H2_RELAY and BINCORE_TEST_RELAY_CA with a public bincored"]
async fn public_h2_relay_carries_discovery_and_overlay_data() {
    exchange_via_restricted_relay(
        RestrictedRelay::H2,
        b"public-h2-overlay-data",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires BINCORE_TEST_H3_RELAY and BINCORE_TEST_RELAY_CA with a public bincored"]
async fn public_h3_relay_carries_discovery_and_overlay_data() {
    exchange_via_restricted_relay(
        RestrictedRelay::H3,
        b"public-h3-overlay-data",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires BINCORE_TEST_POLL_RELAY and BINCORE_TEST_RELAY_CA with a public bincored"]
async fn public_poll_relay_carries_discovery_and_overlay_data() {
    exchange_via_restricted_relay(
        RestrictedRelay::Poll,
        b"public-poll-overlay-data",
    )
    .await;
}
