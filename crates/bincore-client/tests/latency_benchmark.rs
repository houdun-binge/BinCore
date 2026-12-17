use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bincore_client::{DiscoveryConfig, Node, NodeConfig};
use bincore_crypto::Identity;
use bincore_punch::PunchConfig;
use bincore_tun::{memory_tun, MemoryTunPort, TunError};
use tokio::net::UdpSocket;

const DIRECT_SAMPLES: usize = 1_000;
const RELAY_SAMPLES: usize = 200;
const READY_TIMEOUT: Duration = Duration::from_secs(15);
const SAMPLE_TIMEOUT: Duration = Duration::from_millis(2_000);

struct Measurement {
    roundtrips: Vec<Duration>,
    attempted: usize,
}

fn build_ipv4(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    payload: &[u8],
) -> Vec<u8> {
    let total = (20 + payload.len()) as u16;
    let mut packet = vec![0u8; 20 + payload.len()];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&total.to_be_bytes());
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

fn reply_matches(packet: &[u8], sequence: u64) -> bool {
    packet.len() == 28
        && packet[20..28] == sequence.to_be_bytes()
}

fn spawn_echo(
    port: MemoryTunPort,
    source: Ipv4Addr,
    destination: Ipv4Addr,
) -> (Arc<AtomicBool>, JoinHandle<()>) {
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        while !thread_stop.load(Ordering::Relaxed) {
            match port.take_written(Duration::from_millis(50)) {
                Ok(request) if request.len() == 28 => {
                    let reply = build_ipv4(
                        destination,
                        source,
                        &request[20..28],
                    );
                    if port.inject(&reply).is_err() {
                        break;
                    }
                }
                Ok(_) => {}
                Err(_) => continue,
            }
        }
    });
    (stop, handle)
}

async fn wait_ready(
    port: &MemoryTunPort,
    source: Ipv4Addr,
    destination: Ipv4Addr,
) {
    let marker = u64::MAX;
    let packet = build_ipv4(source, destination, &marker.to_be_bytes());
    let deadline = Instant::now() + READY_TIMEOUT;
    let mut next_send = Instant::now();
    while Instant::now() < deadline {
        if Instant::now() >= next_send {
            port.inject(&packet).unwrap();
            next_send = Instant::now() + Duration::from_millis(100);
        }
        while let Some(reply) = port.try_take_written().unwrap() {
            if reply_matches(&reply, marker) {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("overlay session did not become ready within {READY_TIMEOUT:?}");
}

fn measure_roundtrips(
    port: MemoryTunPort,
    source: Ipv4Addr,
    destination: Ipv4Addr,
    samples: usize,
) -> Measurement {
    let mut results = Vec::with_capacity(samples);
    let mut attempted = 0usize;
    for sequence in 0..samples {
        let sequence = sequence as u64;
        let packet =
            build_ipv4(source, destination, &sequence.to_be_bytes());
        let deadline = Instant::now() + SAMPLE_TIMEOUT;
        let started = Instant::now();
        attempted += 1;
        port.inject(&packet).unwrap();
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match port.take_written(remaining) {
                Ok(reply) if reply_matches(&reply, sequence) => {
                    results.push(started.elapsed());
                    break;
                }
                Ok(_) => continue,
                Err(TunError::Backend(_)) => break,
                Err(error) => {
                    panic!(
                        "latency sample {sequence} failed with {error}"
                    );
                }
            }
        }
    }
    Measurement {
        roundtrips: results,
        attempted,
    }
}

fn percentile(sorted: &[Duration], fraction: f64) -> Duration {
    let rank = (sorted.len() as f64 * fraction).ceil() as usize;
    sorted[rank.saturating_sub(1).min(sorted.len() - 1)]
}

fn report(label: &str, measurement: &mut Measurement) {
    let samples = &mut measurement.roundtrips;
    assert!(
        !samples.is_empty(),
        "{label} received no round trips out of {}",
        measurement.attempted
    );
    samples.sort_unstable();
    let to_ms = |value: &Duration| value.as_secs_f64() * 1_000.0;
    let average_us = samples
        .iter()
        .map(|sample| sample.as_micros())
        .sum::<u128>() as f64
        / samples.len() as f64;
    let lost = measurement.attempted - samples.len();
    eprintln!(
        "{label} attempted={} received={} lost={} min={:.3}ms avg={:.3}ms p50={:.3}ms p95={:.3}ms p99={:.3}ms max={:.3}ms",
        measurement.attempted,
        samples.len(),
        lost,
        to_ms(&samples[0]),
        average_us / 1_000.0,
        to_ms(&percentile(samples, 0.50)),
        to_ms(&percentile(samples, 0.95)),
        to_ms(&percentile(samples, 0.99)),
        to_ms(samples.last().unwrap()),
    );
}

async fn run_direct_case(label: &str, overlay_e2e: bool) {
    let socket_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = socket_a.local_addr().unwrap();
    let addr_b = socket_b.local_addr().unwrap();
    let network_key = [if overlay_e2e { 0x71 } else { 0x72 }; 32];
    let seed_a = [if overlay_e2e { 0x73 } else { 0x75 }; 32];
    let seed_b = [if overlay_e2e { 0x74 } else { 0x76 }; 32];
    let ip_a = if overlay_e2e {
        Ipv4Addr::new(10, 230, 2, 1)
    } else {
        Ipv4Addr::new(10, 230, 1, 1)
    };
    let ip_b = Ipv4Addr::new(ip_a.octets()[0], ip_a.octets()[1], ip_a.octets()[2], 2);

    let mut config_a =
        NodeConfig::new(Identity::from_seed(seed_a), network_key, ip_a);
    config_a.listen = addr_a;
    config_a.peers = vec![addr_b];
    config_a.discovery.lan_discovery = false;
    config_a.discovery.peer_exchange = false;
    config_a.handshake_retransmit = Duration::from_millis(20);
    config_a.overlay_e2e = overlay_e2e;

    let mut config_b =
        NodeConfig::new(Identity::from_seed(seed_b), network_key, ip_b);
    config_b.listen = addr_b;
    config_b.peers = vec![addr_a];
    config_b.discovery.lan_discovery = false;
    config_b.discovery.peer_exchange = false;
    config_b.handshake_retransmit = Duration::from_millis(20);
    config_b.overlay_e2e = overlay_e2e;

    let (tun_a, port_a) = memory_tun("latency-direct-a", 1280);
    let (tun_b, port_b) = memory_tun("latency-direct-b", 1280);
    let node_a =
        Node::from_socket(socket_a, config_a, Arc::new(tun_a)).unwrap();
    let node_b =
        Node::from_socket(socket_b, config_b, Arc::new(tun_b)).unwrap();
    let task_a = tokio::spawn(node_a.run());
    let task_b = tokio::spawn(node_b.run());

    let (stop, echo) = spawn_echo(port_b, ip_a, ip_b);
    wait_ready(&port_a, ip_a, ip_b).await;
    let mut measurement = tokio::task::spawn_blocking(move || {
        measure_roundtrips(port_a, ip_a, ip_b, DIRECT_SAMPLES)
    })
    .await
    .unwrap();
    report(label, &mut measurement);

    stop.store(true, Ordering::Relaxed);
    echo.join().unwrap();
    task_a.abort();
    task_b.abort();
    let _ = task_a.await;
    let _ = task_b.await;
}

fn live_rendezvous() -> SocketAddr {
    std::env::var("BINCORE_TEST_RENDEZVOUS")
        .expect("set BINCORE_TEST_RENDEZVOUS=<ip:port>")
        .parse()
        .expect("BINCORE_TEST_RENDEZVOUS must be an IP:port address")
}

fn relay_discovery() -> DiscoveryConfig {
    DiscoveryConfig {
        retry_interval: Duration::from_millis(300),
        stun_timeout: Duration::from_secs(2),
        stun_retry_interval: Duration::from_millis(300),
        request_timeout: Duration::from_secs(2),
        request_retry_interval: Duration::from_millis(300),
        lan_discovery: false,
        peer_exchange: false,
        punch: PunchConfig {
            timeout: Duration::ZERO,
            interval: Duration::from_millis(20),
        },
        ..DiscoveryConfig::default()
    }
}

async fn run_public_relay_case(label: &str, overlay_e2e: bool) {
    let rendezvous = live_rendezvous();
    let socket_a = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let socket_b = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let addr_a = socket_a.local_addr().unwrap();
    let addr_b = socket_b.local_addr().unwrap();
    let network_key = [if overlay_e2e { 0x81 } else { 0x82 }; 32];
    let seed_a = [if overlay_e2e { 0x83 } else { 0x85 }; 32];
    let seed_b = [if overlay_e2e { 0x84 } else { 0x86 }; 32];
    let ip_a = if overlay_e2e {
        Ipv4Addr::new(10, 231, 2, 1)
    } else {
        Ipv4Addr::new(10, 231, 1, 1)
    };
    let ip_b = Ipv4Addr::new(ip_a.octets()[0], ip_a.octets()[1], ip_a.octets()[2], 2);
    let discovery = relay_discovery();

    let mut config_a =
        NodeConfig::new(Identity::from_seed(seed_a), network_key, ip_a);
    config_a.listen = addr_a;
    config_a.rendezvous = Some(rendezvous);
    config_a.p2p = false;
    config_a.discovery = discovery;
    config_a.handshake_retransmit = Duration::from_millis(80);
    config_a.overlay_e2e = overlay_e2e;

    let mut config_b =
        NodeConfig::new(Identity::from_seed(seed_b), network_key, ip_b);
    config_b.listen = addr_b;
    config_b.rendezvous = Some(rendezvous);
    config_b.p2p = false;
    config_b.discovery = discovery;
    config_b.handshake_retransmit = Duration::from_millis(80);
    config_b.overlay_e2e = overlay_e2e;

    let (tun_a, port_a) = memory_tun("latency-relay-a", 1280);
    let (tun_b, port_b) = memory_tun("latency-relay-b", 1280);
    let node_a =
        Node::from_socket(socket_a, config_a, Arc::new(tun_a)).unwrap();
    let node_b =
        Node::from_socket(socket_b, config_b, Arc::new(tun_b)).unwrap();
    let task_a = tokio::spawn(node_a.run());
    let task_b = tokio::spawn(node_b.run());

    let (stop, echo) = spawn_echo(port_b, ip_a, ip_b);
    wait_ready(&port_a, ip_a, ip_b).await;
    let mut measurement = tokio::task::spawn_blocking(move || {
        measure_roundtrips(port_a, ip_a, ip_b, RELAY_SAMPLES)
    })
    .await
    .unwrap();
    report(label, &mut measurement);

    stop.store(true, Ordering::Relaxed);
    echo.join().unwrap();
    task_a.abort();
    task_b.abort();
    let _ = task_a.await;
    let _ = task_b.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "latency benchmark; run explicitly with --ignored --nocapture"]
async fn latency_direct_loopback_per_hop() {
    run_direct_case("direct-loopback per-hop", false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "latency benchmark; run explicitly with --ignored --nocapture"]
async fn latency_direct_loopback_overlay_e2e() {
    run_direct_case("direct-loopback overlay-e2e", true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires BINCORE_TEST_RENDEZVOUS=<ip:port>; run with --ignored --nocapture"]
async fn latency_public_relay_per_hop() {
    run_public_relay_case("public-relay per-hop", false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires BINCORE_TEST_RENDEZVOUS=<ip:port>; run with --ignored --nocapture"]
async fn latency_public_relay_overlay_e2e() {
    run_public_relay_case("public-relay overlay-e2e", true).await;
}
