use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use bincore_client::{DiscoveryConfig, Node, NodeConfig};
use bincore_crypto::Identity;
use bincore_tun::memory_tun;
use tokio::net::UdpSocket;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unreachable_datagram_destination_does_not_terminate_node() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let mut config = NodeConfig::new(
        Identity::from_seed([91u8; 32]),
        [92u8; 32],
        Ipv4Addr::new(10, 198, 7, 1),
    );
    config.listen = address;
    config.rendezvous = Some("[::1]:51820".parse().unwrap());
    config.discovery = DiscoveryConfig {
        retry_interval: Duration::from_millis(20),
        stun_timeout: Duration::from_millis(50),
        stun_retry_interval: Duration::from_millis(20),
        ..DiscoveryConfig::default()
    };
    let (tun, _port) = memory_tun("resilience", 1280);
    let node = Node::from_socket(socket, config, Arc::new(tun)).unwrap();
    let task = tokio::spawn(node.run());

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !task.is_finished(),
        "a failed UDP datagram send must not stop the node"
    );
    task.abort();
    let _ = task.await;
}
