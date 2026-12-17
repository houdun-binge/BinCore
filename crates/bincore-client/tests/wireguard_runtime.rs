use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bincore_client::{
    Node, NodeConfig, WireGuardConfig, WireGuardPeer,
    WireGuardPrivateKey, WireGuardPublicKey,
};
use bincore_crypto::Identity;
use bincore_route::IpPrefix;
use bincore_tun::memory_tun;
use bincore_wg::{WireGuardDevice, WireGuardOutput};
use tokio::net::UdpSocket;

fn packet(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    payload: &[u8],
) -> Vec<u8> {
    let total = 28 + payload.len();
    let mut packet = vec![0u8; total];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    packet[20..22].copy_from_slice(&40000u16.to_be_bytes());
    packet[22..24].copy_from_slice(&50000u16.to_be_bytes());
    packet[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    packet[28..].copy_from_slice(payload);
    packet
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(last) = chunks.remainder().first() {
        sum += u32::from(*last) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn free_udp_addr() -> SocketAddr {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.local_addr().unwrap()
}

async fn establish_wireguard_session(
    client: &mut WireGuardDevice,
    client_socket: &UdpSocket,
    server: SocketAddr,
    trigger: &[u8],
) {
    let mut output = WireGuardOutput::default();
    let egress =
        client.encrypt_packet(Instant::now(), 0, trigger, &mut output);
    assert!(egress.queued_for_handshake);
    let initiation = egress
        .datagram
        .expect("initiation must be emitted")
        .data;
    client_socket.send_to(&initiation, server).await.unwrap();

    let mut buffer = vec![0u8; 65_536];
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let (length, from) =
                client_socket.recv_from(&mut buffer).await.unwrap();
            let mut response =
                client.handle_datagram(Instant::now(), &buffer[..length], from);
            for send in response.sends.drain(..) {
                client_socket
                    .send_to(&send.data, send.endpoint)
                    .await
                    .unwrap();
            }
            if !response.established.is_empty() {
                break;
            }
        }
    })
    .await
    .expect("WireGuard handshake timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standard_protocol_client_round_trips_ip_packets_through_bincore() {
    let gateway_ip = Ipv4Addr::new(10, 144, 0, 1);
    let client_ip = Ipv4Addr::new(10, 200, 0, 2);
    let server_key = WireGuardPrivateKey::from_bytes([41u8; 32]).unwrap();
    let client_key = WireGuardPrivateKey::from_bytes([42u8; 32]).unwrap();
    let wg_listen = free_udp_addr();
    let main_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut config = NodeConfig::new(
        Identity::from_seed([43u8; 32]),
        [44u8; 32],
        gateway_ip,
    );
    config.discovery.lan_discovery = false;
    config.discovery.peer_exchange = false;
    config.wireguard = WireGuardConfig {
        listen: Some(wg_listen),
        private_key: Some(server_key.clone()),
        peers: vec![WireGuardPeer {
            public_key: client_key.public_key(),
            preshared_key: None,
            allowed_ips: vec![IpPrefix::new(
                std::net::IpAddr::V4(client_ip),
                32,
            )
            .unwrap()],
            endpoint: None,
            keepalive_secs: 0,
        }],
    };
    let (tun, tun_port) = memory_tun("wireguard-test", 1280);
    let node = Node::from_socket(
        main_socket,
        config,
        Arc::new(tun),
    )
    .unwrap();
    let node_task = tokio::spawn(node.run());
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut client = WireGuardDevice::new(&WireGuardConfig {
        listen: Some(free_udp_addr()),
        private_key: Some(client_key.clone()),
        peers: vec![WireGuardPeer {
            public_key: server_key.public_key(),
            preshared_key: None,
            allowed_ips: vec![IpPrefix::new(
                std::net::IpAddr::V4(gateway_ip),
                32,
            )
            .unwrap()],
            endpoint: Some(wg_listen),
            keepalive_secs: 0,
        }],
    })
    .unwrap();
    let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let outbound = packet(client_ip, gateway_ip, b"hello-wireguard");
    establish_wireguard_session(
        &mut client,
        &client_socket,
        wg_listen,
        &outbound,
    )
    .await;
    let mut buffer = vec![0u8; 65_536];

    let mut output = WireGuardOutput::default();
    let egress =
        client.encrypt_packet(Instant::now(), 0, &outbound, &mut output);
    assert!(egress.packet_sent);
    let transport = egress.datagram.unwrap().data;
    client_socket.send_to(&transport, wg_listen).await.unwrap();
    let received = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(packet) = tun_port.try_take_written().unwrap() {
                break packet;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("BinCore did not deliver the WireGuard packet");
    assert_eq!(received, outbound);

    let reply = packet(gateway_ip, client_ip, b"reply-from-bincore");
    tun_port.inject(&reply).unwrap();
    let decrypted = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let (length, from) =
                client_socket.recv_from(&mut buffer).await.unwrap();
            let output =
                client.handle_datagram(Instant::now(), &buffer[..length], from);
            if let Some(packet) = output.packets.into_iter().next() {
                break packet.packet;
            }
        }
    })
    .await
    .expect("BinCore did not return the WireGuard packet");
    assert_eq!(decrypted, reply);

    let spoofed = packet(
        Ipv4Addr::new(10, 200, 0, 99),
        gateway_ip,
        b"spoofed",
    );
    let mut output = WireGuardOutput::default();
    let egress =
        client.encrypt_packet(Instant::now(), 0, &spoofed, &mut output);
    client_socket
        .send_to(&egress.datagram.unwrap().data, wg_listen)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(tun_port.try_take_written().unwrap().is_none());

    assert_eq!(
        server_key.public_key().encode(),
        WireGuardPublicKey::decode(&server_key.public_key().encode())
            .unwrap()
            .encode()
    );
    node_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wireguard_peer_routes_through_gateway_to_second_bincore_node() {
    let gateway_ip = Ipv4Addr::new(10, 144, 0, 1);
    let remote_ip = Ipv4Addr::new(10, 144, 0, 2);
    let client_ip = Ipv4Addr::new(10, 200, 0, 2);
    let network_key = [61u8; 32];
    let server_key = WireGuardPrivateKey::from_bytes([62u8; 32]).unwrap();
    let client_key = WireGuardPrivateKey::from_bytes([63u8; 32]).unwrap();
    let wg_listen = free_udp_addr();
    let gateway_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let gateway_addr = gateway_socket.local_addr().unwrap();
    let remote_addr = remote_socket.local_addr().unwrap();

    let mut gateway_config = NodeConfig::new(
        Identity::from_seed([64u8; 32]),
        network_key,
        gateway_ip,
    );
    gateway_config.discovery.lan_discovery = false;
    gateway_config.discovery.peer_exchange = false;
    gateway_config.handshake_retransmit = Duration::from_millis(30);
    gateway_config.overlay_e2e = true;
    gateway_config.peers = vec![remote_addr];
    gateway_config.wireguard = WireGuardConfig {
        listen: Some(wg_listen),
        private_key: Some(server_key.clone()),
        peers: vec![WireGuardPeer {
            public_key: client_key.public_key(),
            preshared_key: None,
            allowed_ips: vec![IpPrefix::new(
                std::net::IpAddr::V4(client_ip),
                32,
            )
            .unwrap()],
            endpoint: None,
            keepalive_secs: 0,
        }],
    };
    let mut remote_config = NodeConfig::new(
        Identity::from_seed([65u8; 32]),
        network_key,
        remote_ip,
    );
    remote_config.discovery.lan_discovery = false;
    remote_config.discovery.peer_exchange = false;
    remote_config.handshake_retransmit = Duration::from_millis(30);
    remote_config.overlay_e2e = true;
    remote_config.peers = vec![gateway_addr];

    let (gateway_tun, _gateway_port) =
        memory_tun("wireguard-gateway", 1280);
    let (remote_tun, remote_port) =
        memory_tun("wireguard-remote", 1280);
    let gateway = Node::from_socket(
        gateway_socket,
        gateway_config,
        Arc::new(gateway_tun),
    )
    .unwrap();
    let remote =
        Node::from_socket(remote_socket, remote_config, Arc::new(remote_tun))
            .unwrap();
    let gateway_task = tokio::spawn(gateway.run());
    let remote_task = tokio::spawn(remote.run());
    tokio::time::sleep(Duration::from_millis(500)).await;

    let mut client = WireGuardDevice::new(&WireGuardConfig {
        listen: Some(free_udp_addr()),
        private_key: Some(client_key),
        peers: vec![WireGuardPeer {
            public_key: server_key.public_key(),
            preshared_key: None,
            allowed_ips: vec![IpPrefix::new(
                std::net::IpAddr::V4(Ipv4Addr::new(10, 144, 0, 0)),
                16,
            )
            .unwrap()],
            endpoint: Some(wg_listen),
            keepalive_secs: 0,
        }],
    })
    .unwrap();
    let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let outbound = packet(client_ip, remote_ip, b"wireguard-to-mesh");
    establish_wireguard_session(
        &mut client,
        &client_socket,
        wg_listen,
        &outbound,
    )
    .await;
    let mut output = WireGuardOutput::default();
    let transport = client
        .encrypt_packet(Instant::now(), 0, &outbound, &mut output)
        .datagram
        .unwrap()
        .data;
    client_socket.send_to(&transport, wg_listen).await.unwrap();

    let received = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(packet) = remote_port.try_take_written().unwrap() {
                break packet;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("remote BinCore node did not receive the WireGuard packet");
    assert_eq!(received.len(), outbound.len());
    assert_eq!(&received[..8], &outbound[..8]);
    assert_eq!(received[8], outbound[8] - 1);
    assert_eq!(checksum(&received[..20]), 0);
    assert_eq!(&received[12..], &outbound[12..]);

    let reply = packet(remote_ip, client_ip, b"mesh-to-wireguard");
    remote_port.inject(&reply).unwrap();
    let mut buffer = vec![0u8; 65_536];
    let decrypted = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let (length, from) =
                client_socket.recv_from(&mut buffer).await.unwrap();
            let output = client.handle_datagram(
                Instant::now(),
                &buffer[..length],
                from,
            );
            if let Some(packet) = output.packets.into_iter().next() {
                break packet.packet;
            }
        }
    })
    .await
    .expect("WireGuard client did not receive the remote-node reply");
    assert_eq!(decrypted.len(), reply.len());
    assert_eq!(&decrypted[..10], &reply[..10]);
    assert_eq!(checksum(&decrypted[..20]), 0);
    assert_eq!(&decrypted[12..], &reply[12..]);

    gateway_task.abort();
    remote_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gateway_initiates_handshake_and_flushes_queued_packet() {
    let gateway_ip = Ipv4Addr::new(10, 144, 0, 1);
    let client_ip = Ipv4Addr::new(10, 200, 0, 2);
    let server_key = WireGuardPrivateKey::from_bytes([81u8; 32]).unwrap();
    let client_key = WireGuardPrivateKey::from_bytes([82u8; 32]).unwrap();
    let wg_listen = free_udp_addr();
    let main_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client_socket.local_addr().unwrap();

    let mut config = NodeConfig::new(
        Identity::from_seed([83u8; 32]),
        [84u8; 32],
        gateway_ip,
    );
    config.discovery.lan_discovery = false;
    config.discovery.peer_exchange = false;
    config.wireguard = WireGuardConfig {
        listen: Some(wg_listen),
        private_key: Some(server_key.clone()),
        peers: vec![WireGuardPeer {
            public_key: client_key.public_key(),
            preshared_key: None,
            allowed_ips: vec![IpPrefix::new(
                std::net::IpAddr::V4(client_ip),
                32,
            )
            .unwrap()],
            endpoint: Some(client_addr),
            keepalive_secs: 0,
        }],
    };
    let (tun, tun_port) = memory_tun("wireguard-outbound", 1280);
    let node = Node::from_socket(main_socket, config, Arc::new(tun)).unwrap();
    let node_task = tokio::spawn(node.run());
    tokio::time::sleep(Duration::from_millis(100)).await;

    let queued = packet(
        gateway_ip,
        client_ip,
        b"queued-bincore-to-wireguard",
    );
    tun_port.inject(&queued).unwrap();
    let mut client = WireGuardDevice::new(&WireGuardConfig {
        listen: Some(free_udp_addr()),
        private_key: Some(client_key),
        peers: vec![WireGuardPeer {
            public_key: server_key.public_key(),
            preshared_key: None,
            allowed_ips: vec![IpPrefix::new(
                std::net::IpAddr::V4(gateway_ip),
                32,
            )
            .unwrap()],
            endpoint: None,
            keepalive_secs: 0,
        }],
    })
    .unwrap();
    let mut buffer = vec![0u8; 65_536];
    let received = tokio::time::timeout(Duration::from_secs(3), async {
        let mut response_sent = false;
        loop {
            let (length, from) =
                client_socket.recv_from(&mut buffer).await.unwrap();
            let output = client.handle_datagram(
                Instant::now(),
                &buffer[..length],
                from,
            );
            if let Some(send) = output.sends.into_iter().next() {
                client_socket
                    .send_to(&send.data, send.endpoint)
                    .await
                    .unwrap();
                response_sent = true;
            }
            if let Some(packet) = output.packets.into_iter().next() {
                assert!(response_sent);
                break packet.packet;
            }
        }
    })
    .await
    .expect("gateway did not flush the packet after the WireGuard handshake");
    assert_eq!(received, queued);
    node_task.abort();
}
