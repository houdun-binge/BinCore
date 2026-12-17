#![cfg(windows)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bincore_client::{
    request_control, ControlRequest, Node, NodeConfig,
};
use bincore_crypto::Identity;
use bincore_tun::memory_tun;
use tokio::net::UdpSocket;

fn unique_pipe(label: &str) -> String {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("bincore-{label}-{}-{nonce}", std::process::id())
}

fn reserve_tcp_udp_port(loopback: IpAddr) -> u16 {
    for _ in 0..32 {
        let listener = std::net::TcpListener::bind(SocketAddr::new(
            loopback, 0,
        ))
        .unwrap();
        let port = listener.local_addr().unwrap().port();
        let udp =
            std::net::UdpSocket::bind(SocketAddr::new(loopback, port));
        if udp.is_ok() {
            drop(udp);
            drop(listener);
            return port;
        }
    }
    panic!("could not reserve a port for both TCP and UDP");
}

async fn wait_for_status(pipe: &str, expected: &str) -> String {
    for _ in 0..200 {
        if let Ok(status) =
            request_control(pipe, ControlRequest::Status).await
        {
            if status.contains(expected) {
                return status;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("control status did not contain {expected:?}");
}

async fn wait_for_two_paths(pipe: &str) -> String {
    for _ in 0..200 {
        if let Ok(peers) =
            request_control(pipe, ControlRequest::Peers).await
        {
            if peers.contains("paths=2") {
                return peers;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("TCP direct path did not join the existing session");
}

async fn run_case(loopback: IpAddr, seed: u8, label: &str) {
    let port_a = reserve_tcp_udp_port(loopback);
    let port_b = reserve_tcp_udp_port(loopback);
    let addr_a = SocketAddr::new(loopback, port_a);
    let addr_b = SocketAddr::new(loopback, port_b);
    let socket_a = UdpSocket::bind(addr_a).await.unwrap();
    let socket_b = UdpSocket::bind(addr_b).await.unwrap();
    let key = [81u8; 32];
    let pipe_a = unique_pipe(&format!("{label}-a"));
    let pipe_b = unique_pipe(&format!("{label}-b"));

    let mut config_a = NodeConfig::new(
        Identity::from_seed([seed; 32]),
        key,
        Ipv4Addr::new(10, 172, 0, 1),
    );
    config_a.listen = addr_a;
    config_a.peers = vec![addr_b];
    config_a.discovery.lan_discovery = false;
    config_a.discovery.peer_exchange = false;
    config_a.tcp_punch = true;
    config_a.control_pipe = Some(pipe_a.clone());
    config_a.handshake_retransmit = Duration::from_millis(30);

    let mut config_b = NodeConfig::new(
        Identity::from_seed([seed + 1; 32]),
        key,
        Ipv4Addr::new(10, 172, 0, 2),
    );
    config_b.listen = addr_b;
    config_b.peers = vec![addr_a];
    config_b.discovery.lan_discovery = false;
    config_b.discovery.peer_exchange = false;
    config_b.tcp_punch = true;
    config_b.control_pipe = Some(pipe_b.clone());
    config_b.handshake_retransmit = Duration::from_millis(30);

    let (tun_a, _) = memory_tun("tcp-a", 1280);
    let (tun_b, _) = memory_tun("tcp-b", 1280);
    let node_a =
        Node::from_socket(socket_a, config_a, Arc::new(tun_a)).unwrap();
    let node_b =
        Node::from_socket(socket_b, config_b, Arc::new(tun_b)).unwrap();
    let task_a = tokio::spawn(node_a.run());
    let task_b = tokio::spawn(node_b.run());

    wait_for_status(&pipe_a, "tcp-direct-connections: 1").await;
    wait_for_status(&pipe_b, "tcp-direct-connections: 1").await;
    wait_for_two_paths(&pipe_a).await;
    wait_for_two_paths(&pipe_b).await;

    task_a.abort();
    task_b.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_nodes_establish_a_tcp_direct_path() {
    run_case(Ipv4Addr::LOCALHOST.into(), 82, "tcp4").await;
    if UdpSocket::bind("[::1]:0").await.is_ok() {
        run_case(Ipv6Addr::LOCALHOST.into(), 84, "tcp6").await;
    }
}
