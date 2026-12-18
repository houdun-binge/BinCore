mod support;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bincore_client::{Node, NodeConfig};
use bincore_crypto::Identity;
use bincore_tun::memory_tun;
use socket2::{Domain, Protocol, Socket, Type};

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

fn bind_probe(
    address: SocketAddr,
    only_v6: bool,
) -> std::io::Result<std::net::UdpSocket> {
    let domain = if address.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if address.is_ipv6() {
        socket.set_only_v6(only_v6)?;
    }
    socket.bind(&address.into())?;
    Ok(socket.into())
}

async fn reserve_dual_port() -> u16 {
    loop {
        let Ok(ipv6) = bind_probe(
            SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
            true,
        ) else {
            continue;
        };
        let port = ipv6.local_addr().unwrap().port();
        let Ok(ipv4) = bind_probe(
            SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port),
            false,
        )
        else {
            continue;
        };
        drop(ipv6);
        drop(ipv4);
        return port;
    }
}

async fn run_case(
    port_a: u16,
    port_b: u16,
    listen_a: IpAddr,
    listen_b: IpAddr,
    peer_ip: IpAddr,
    seed: u8,
) {
    let addr_a = SocketAddr::new(listen_a, port_a);
    let addr_b = SocketAddr::new(listen_b, port_b);
    let key = [71u8; 32];
    let ip_a = Ipv4Addr::new(10, 171, seed, 1);
    let ip_b = Ipv4Addr::new(10, 171, seed, 2);

    let mut config_a =
        NodeConfig::new(Identity::from_seed([seed; 32]), key, ip_a);
    config_a.listen = addr_a;
    config_a.peers = vec![SocketAddr::new(peer_ip, port_b)];
    config_a.discovery.lan_discovery = false;
    config_a.discovery.peer_exchange = false;
    config_a.handshake_retransmit = Duration::from_millis(30);

    let mut config_b =
        NodeConfig::new(Identity::from_seed([seed + 1; 32]), key, ip_b);
    config_b.listen = addr_b;
    config_b.peers = vec![SocketAddr::new(peer_ip, port_a)];
    config_b.discovery.lan_discovery = false;
    config_b.discovery.peer_exchange = false;
    config_b.handshake_retransmit = Duration::from_millis(30);

    let (tun_a, port_tun_a) =
        memory_tun(&format!("dual-a-{seed}"), 1280);
    let (tun_b, port_tun_b) =
        memory_tun(&format!("dual-b-{seed}"), 1280);
    let node_a =
        Node::start(config_a, Arc::new(tun_a)).await.unwrap();
    let node_b =
        Node::start(config_b, Arc::new(tun_b)).await.unwrap();
    assert_eq!(node_a.local_addr().unwrap().port(), port_a);
    assert_eq!(node_b.local_addr().unwrap().port(), port_b);
    let task_a = tokio::spawn(node_a.run());
    let task_b = tokio::spawn(node_b.run());

    let packet =
        build_ipv4(ip_a, ip_b, format!("dual-{seed}").as_bytes());
    let received = support::deliver_with_retry(
        &port_tun_a,
        &port_tun_b,
        &packet,
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(received, packet);

    task_a.abort();
    task_b.abort();
    let _ = task_a.await;
    let _ = task_b.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unspecified_listeners_interoperate_with_shared_ipv4_and_ipv6() {
    let port_a = reserve_dual_port().await;
    let port_b = reserve_dual_port().await;
    run_case(
        port_a,
        port_b,
        Ipv6Addr::UNSPECIFIED.into(),
        Ipv4Addr::UNSPECIFIED.into(),
        Ipv4Addr::LOCALHOST.into(),
        1,
    )
    .await;

    let port_a = reserve_dual_port().await;
    let port_b = reserve_dual_port().await;
    run_case(
        port_a,
        port_b,
        Ipv6Addr::UNSPECIFIED.into(),
        Ipv4Addr::UNSPECIFIED.into(),
        Ipv6Addr::LOCALHOST.into(),
        2,
    )
    .await;
}
