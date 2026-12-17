use std::time::Duration;

use bincore_crypto::Identity;
use bincore_proto::NodeId;
use bincore_punch::{
    encode_binding_request, parse_binding_success, Candidate, CandidateKind,
};
use bincore_server::{Registry, ServerConfig, ServerKernel};
use bincore_server::{run_udp_kernel_with_control, ServerControl};
use bincore_signal::{
    PeerRecord, RelayEnvelope, SignalMessage, SignedPeerRecord,
};
use tokio::net::UdpSocket;

fn record(
    identity: &Identity,
    network_id: [u8; 16],
    seq: u64,
    ttl_secs: u32,
    candidates: Vec<Candidate>,
) -> SignedPeerRecord {
    PeerRecord {
        network_id,
        node_id: identity.node_id(),
        ed25519_public: identity.ed25519_public(),
        seq,
        ttl_secs,
        candidates,
    }
    .sign(identity)
    .unwrap()
}

async fn register(
    kernel: &mut ServerKernel,
    server: &UdpSocket,
    client: &UdpSocket,
    signed: SignedPeerRecord,
    now: u64,
) -> bool {
    let message = SignalMessage::Register(signed).encode();
    kernel
        .handle(server, &message, client.local_addr().unwrap(), now)
        .await
        .unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = client.recv_from(&mut buf).await.unwrap();
    match SignalMessage::decode(&buf[..n]).unwrap() {
        SignalMessage::RegisterAck { accepted } => accepted,
        other => panic!("unexpected message: {other:?}"),
    }
}

async fn list_page(
    kernel: &mut ServerKernel,
    server: &UdpSocket,
    client: &UdpSocket,
    network_id: [u8; 16],
    after: Option<NodeId>,
    limit: u16,
    now: u64,
) -> (Vec<SignedPeerRecord>, Option<NodeId>) {
    let message = SignalMessage::ListPeers {
        network_id,
        after,
        limit,
    }
    .encode();
    kernel
        .handle(server, &message, client.local_addr().unwrap(), now)
        .await
        .unwrap();
    let mut buf = vec![0u8; 65_000];
    let (n, _) = client.recv_from(&mut buf).await.unwrap();
    match SignalMessage::decode(&buf[..n]).unwrap() {
        SignalMessage::ListPeersResponse { records, next } => (records, next),
        other => panic!("unexpected message: {other:?}"),
    }
}

#[tokio::test]
async fn stun_binding_returns_reflected_source_address() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut kernel = ServerKernel::new(ServerConfig::default());
    let transaction_id = [0x42u8; 12];
    let request = encode_binding_request(transaction_id);
    kernel
        .handle(&server, &request, client.local_addr().unwrap(), 1_000)
        .await
        .unwrap();
    let mut buf = [0u8; 256];
    let (n, from) = client.recv_from(&mut buf).await.unwrap();
    assert_eq!(from, server.local_addr().unwrap());
    assert_eq!(
        parse_binding_success(&buf[..n], &transaction_id).unwrap(),
        client.local_addr().unwrap()
    );
}

#[tokio::test]
async fn register_then_lookup_returns_verified_signed_record() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let alice_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bob_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut kernel = ServerKernel::new(ServerConfig::default());
    let bob = Identity::from_seed([2u8; 32]);
    let network = [7u8; 16];
    let bob_record = record(
        &bob,
        network,
        1,
        60,
        vec![Candidate::new(
            CandidateKind::Host,
            "192.168.1.20:51820".parse().unwrap(),
        )],
    );
    assert!(
        register(&mut kernel, &server, &bob_socket, bob_record.clone(), 1_000).await
    );

    let lookup = SignalMessage::Lookup {
        network_id: network,
        target: bob.node_id(),
    }
    .encode();
    kernel
        .handle(
            &server,
            &lookup,
            alice_socket.local_addr().unwrap(),
            1_000,
        )
        .await
        .unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = alice_socket.recv_from(&mut buf).await.unwrap();
    match SignalMessage::decode(&buf[..n]).unwrap() {
        SignalMessage::LookupResponse { record: Some(found) } => {
            assert_eq!(found, bob_record);
            found.verify().unwrap();
        }
        other => panic!("unexpected message: {other:?}"),
    }

    // 其它网络或未知节点查不到。
    let other_network = SignalMessage::Lookup {
        network_id: [8u8; 16],
        target: bob.node_id(),
    }
    .encode();
    kernel
        .handle(
            &server,
            &other_network,
            alice_socket.local_addr().unwrap(),
            1_000,
        )
        .await
        .unwrap();
    let (n, _) = alice_socket.recv_from(&mut buf).await.unwrap();
    assert_eq!(
        SignalMessage::decode(&buf[..n]).unwrap(),
        SignalMessage::LookupResponse { record: None }
    );
    assert_eq!(kernel.registry().len(), 1);
}

#[tokio::test]
async fn invalid_signature_stale_sequence_and_expiry_are_rejected() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut kernel = ServerKernel::new(ServerConfig::default());
    let identity = Identity::from_seed([3u8; 32]);
    let network = [1u8; 16];

    let mut tampered = record(&identity, network, 5, 10, vec![]);
    tampered.record.ttl_secs = 999;
    assert!(!register(&mut kernel, &server, &client, tampered, 1_000).await);

    let good = record(&identity, network, 5, 10, vec![]);
    assert!(register(&mut kernel, &server, &client, good.clone(), 1_000).await);
    let stale = record(&identity, network, 4, 10, vec![]);
    assert!(!register(&mut kernel, &server, &client, stale, 1_000).await);
    let conflicting = record(
        &identity,
        network,
        5,
        10,
        vec![Candidate::new(
            CandidateKind::Host,
            "10.0.0.1:1".parse().unwrap(),
        )],
    );
    assert!(!register(&mut kernel, &server, &client, conflicting, 1_000).await);
    assert_eq!(kernel.registry().len(), 1);

    let lookup = SignalMessage::Lookup {
        network_id: network,
        target: identity.node_id(),
    }
    .encode();
    kernel
        .handle(&server, &lookup, client.local_addr().unwrap(), 1_009)
        .await
        .unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = client.recv_from(&mut buf).await.unwrap();
    match SignalMessage::decode(&buf[..n]).unwrap() {
        SignalMessage::LookupResponse { record: Some(found) } => assert_eq!(found, good),
        other => panic!("unexpected message: {other:?}"),
    }

    // 过期后查不到。
    kernel
        .handle(&server, &lookup, client.local_addr().unwrap(), 1_010)
        .await
        .unwrap();
    let (n, _) = client.recv_from(&mut buf).await.unwrap();
    assert_eq!(
        SignalMessage::decode(&buf[..n]).unwrap(),
        SignalMessage::LookupResponse { record: None }
    );
}

#[tokio::test]
async fn peer_list_is_sorted_paginated_isolated_and_expires() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut kernel = ServerKernel::new(ServerConfig::default());
    let network = [5u8; 16];
    let identities: Vec<_> = (21u8..25)
        .map(|seed| Identity::from_seed([seed; 32]))
        .collect();
    let mut expected = Vec::new();
    for identity in &identities {
        expected.push(identity.node_id());
        assert!(
            register(
                &mut kernel,
                &server,
                &client,
                record(identity, network, 1, 10, vec![]),
                1_000,
            )
            .await
        );
    }
    expected.sort();

    let (first, cursor) =
        list_page(&mut kernel, &server, &client, network, None, 2, 1_000).await;
    assert_eq!(first.len(), 2);
    assert_eq!(
        first
            .iter()
            .map(|entry| entry.record.node_id)
            .collect::<Vec<_>>(),
        expected[..2]
    );
    assert_eq!(cursor, Some(expected[1]));

    let (second, cursor) = list_page(
        &mut kernel,
        &server,
        &client,
        network,
        cursor,
        2,
        1_000,
    )
    .await;
    assert_eq!(
        second
            .iter()
            .map(|entry| entry.record.node_id)
            .collect::<Vec<_>>(),
        expected[2..]
    );
    assert_eq!(cursor, None);
    for entry in first.iter().chain(second.iter()) {
        entry.verify().unwrap();
    }

    let (other_network, cursor) =
        list_page(&mut kernel, &server, &client, [6u8; 16], None, 2, 1_000).await;
    assert!(other_network.is_empty());
    assert_eq!(cursor, None);

    let (expired, cursor) =
        list_page(&mut kernel, &server, &client, network, None, 2, 1_010).await;
    assert!(expired.is_empty());
    assert_eq!(cursor, None);
}

#[tokio::test]
async fn relay_forwards_only_from_registered_source_to_registered_destination() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let alice_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bob_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let attacker_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut kernel = ServerKernel::new(ServerConfig::default());
    let alice_id = Identity::from_seed([11u8; 32]);
    let bob_id = Identity::from_seed([12u8; 32]);
    let network = [3u8; 16];
    assert!(
        register(
            &mut kernel,
            &server,
            &alice_socket,
            record(&alice_id, network, 1, 60, vec![]),
            1_000
        )
        .await
    );
    assert!(
        register(
            &mut kernel,
            &server,
            &bob_socket,
            record(&bob_id, network, 1, 60, vec![]),
            1_000
        )
        .await
    );

    let envelope = RelayEnvelope {
        src: alice_id.node_id(),
        dst: bob_id.node_id(),
        payload: b"opaque-end-to-end-ciphertext".to_vec(),
    };
    let datagram = envelope.encode();
    kernel
        .handle(&server, &datagram, alice_socket.local_addr().unwrap(), 1_000)
        .await
        .unwrap();
    let mut buf = [0u8; 2048];
    let (n, from) = bob_socket.recv_from(&mut buf).await.unwrap();
    assert_eq!(from, server.local_addr().unwrap());
    assert_eq!(RelayEnvelope::decode(&buf[..n]).unwrap(), envelope);

    // 冒充 alice 的源地址：不转发。
    kernel
        .handle(
            &server,
            &datagram,
            attacker_socket.local_addr().unwrap(),
            1_000,
        )
        .await
        .unwrap();
    let no_forward = tokio::time::timeout(
        Duration::from_millis(120),
        bob_socket.recv_from(&mut buf),
    )
    .await;
    assert!(no_forward.is_err());

    // 未注册的目的节点（另一身份）不转发。
    let unknown_dst = RelayEnvelope {
        src: alice_id.node_id(),
        dst: NodeId([9u8; 16]),
        payload: vec![1, 2, 3],
    }
    .encode();
    kernel
        .handle(
            &server,
            &unknown_dst,
            alice_socket.local_addr().unwrap(),
            1_000,
        )
        .await
        .unwrap();
    let no_forward = tokio::time::timeout(
        Duration::from_millis(120),
        bob_socket.recv_from(&mut buf),
    )
    .await;
    assert!(no_forward.is_err());

    let traffic = kernel.snapshot(1_000, 1_000).relay_traffic;
    assert_eq!(traffic.forwarded_packets, 1);
    assert_eq!(traffic.forwarded_bytes, datagram.len() as u64);
    let source = traffic
        .sources
        .iter()
        .find(|entry| entry.node_id == alice_id.node_id())
        .expect("successful relay should attribute traffic to its source");
    assert_eq!(source.forwarded_packets, 1);
    assert_eq!(source.forwarded_bytes, datagram.len() as u64);
    assert_eq!(source.rate_limited_packets, 0);
    let network_traffic = traffic
        .networks
        .iter()
        .find(|entry| entry.network_id == network)
        .expect("successful relay should attribute traffic to its network");
    assert_eq!(network_traffic.forwarded_packets, 1);
    assert_eq!(network_traffic.forwarded_bytes, datagram.len() as u64);
}

#[tokio::test]
async fn relay_rate_limit_drops_excess_and_reports_traffic_statistics() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let alice_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bob_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut kernel = ServerKernel::new(ServerConfig {
        relay_rate_limit_per_node_kbps: 8,
        ..ServerConfig::default()
    });
    let alice_id = Identity::from_seed([41u8; 32]);
    let bob_id = Identity::from_seed([42u8; 32]);
    let network = [14u8; 16];
    assert!(
        register(
            &mut kernel,
            &server,
            &alice_socket,
            record(&alice_id, network, 1, 60, vec![]),
            1_000,
        )
        .await
    );
    assert!(
        register(
            &mut kernel,
            &server,
            &bob_socket,
            record(&bob_id, network, 1, 60, vec![]),
            1_000,
        )
        .await
    );

    let envelope = RelayEnvelope {
        src: alice_id.node_id(),
        dst: bob_id.node_id(),
        payload: vec![0x7au8; 60_000],
    }
    .encode();
    let packet_len = envelope.len() as u64;
    let mut buf = vec![0u8; 65_000];
    for index in 0..5 {
        kernel
            .handle(
                &server,
                &envelope,
                alice_socket.local_addr().unwrap(),
                1_000,
            )
            .await
            .unwrap();
        if index < 4 {
            let (n, _) = tokio::time::timeout(
                Duration::from_millis(200),
                bob_socket.recv_from(&mut buf),
            )
            .await
            .expect("allowed relay packet should arrive")
            .unwrap();
            assert_eq!(n as u64, packet_len);
        }
    }
    assert!(
        tokio::time::timeout(
            Duration::from_millis(80),
            bob_socket.recv_from(&mut buf),
        )
        .await
        .is_err(),
        "the fifth packet should be dropped by the per-node bucket"
    );

    let relay = kernel.snapshot(1_000, 1_000).relay_traffic;
    assert_eq!(relay.rate_limit_kbps, 0);
    assert_eq!(relay.rate_limit_per_node_kbps, 8);
    assert_eq!(relay.forwarded_packets, 4);
    assert_eq!(relay.forwarded_bytes, packet_len * 4);
    assert_eq!(relay.rate_limited_packets, 1);
    assert_eq!(relay.rate_limited_bytes, packet_len);
    let source = relay
        .sources
        .iter()
        .find(|entry| entry.node_id == alice_id.node_id())
        .expect("limited relay should retain per-source counters");
    assert_eq!(source.forwarded_packets, 4);
    assert_eq!(source.rate_limited_packets, 1);
    assert_eq!(source.rate_limited_bytes, packet_len);
    let network_traffic = relay
        .networks
        .iter()
        .find(|entry| entry.network_id == network)
        .expect("limited relay should retain per-network counters");
    assert_eq!(network_traffic.forwarded_packets, 4);
    assert_eq!(network_traffic.rate_limited_packets, 1);
}

#[tokio::test]
async fn relay_queue_shape_releases_excess_without_dropping() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();
    let config = ServerConfig {
        relay_rate_limit_per_node_kbps: 250,
        relay_queue: true,
        ..ServerConfig::default()
    };
    let (control_tx, control_rx) = tokio::sync::mpsc::channel(4);
    let server_task = tokio::spawn(run_udp_kernel_with_control(
        server,
        config,
        control_rx,
    ));
    let alice_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bob_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let alice = Identity::from_seed([51u8; 32]);
    let bob = Identity::from_seed([52u8; 32]);
    let network = [24u8; 16];
    for (socket, identity) in [(&alice_socket, &alice), (&bob_socket, &bob)] {
        let message =
            SignalMessage::Register(record(identity, network, 1, 60, vec![]))
                .encode();
        socket.send_to(&message, server_addr).await.unwrap();
        let mut reply = [0u8; 512];
        let (length, _) = tokio::time::timeout(
            Duration::from_secs(2),
            socket.recv_from(&mut reply),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(matches!(
            SignalMessage::decode(&reply[..length]).unwrap(),
            SignalMessage::RegisterAck { accepted: true }
        ));
    }

    let packet = RelayEnvelope {
        src: alice.node_id(),
        dst: bob.node_id(),
        payload: vec![0x5au8; 10_000],
    }
    .encode();
    let expected_len = packet.len();
    let receiver = tokio::spawn(async move {
        let mut received = vec![0u8; 65_000];
        let mut delivered = 0usize;
        for _ in 0..30 {
            let result = tokio::time::timeout(
                Duration::from_secs(5),
                bob_socket.recv_from(&mut received),
            )
            .await;
            let Ok(Ok((length, _))) = result else {
                break;
            };
            assert_eq!(length, expected_len);
            delivered += 1;
        }
        (bob_socket, delivered)
    });
    for _ in 0..30 {
        alice_socket.send_to(&packet, server_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let (_bob_socket, delivered) = receiver.await.unwrap();
    assert_eq!(
        delivered,
        30,
        "all relay packets should be released: {:?}",
        {
            let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
            control_tx
                .send(ServerControl::Snapshot(reply_tx))
                .await
                .unwrap();
            reply_rx.await.unwrap().relay_traffic
        }
    );
    server_task.abort();
}

#[tokio::test]
async fn registry_capacity_rejects_new_nodes_but_refreshes_existing_ones() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let alice_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bob_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut kernel = ServerKernel::new(ServerConfig {
        max_records: 1,
        ..ServerConfig::default()
    });
    let alice = Identity::from_seed([21u8; 32]);
    let bob = Identity::from_seed([22u8; 32]);
    let network = [8u8; 16];

    assert!(
        register(
            &mut kernel,
            &server,
            &alice_socket,
            record(&alice, network, 1, 60, vec![]),
            1_000,
        )
        .await
    );
    assert!(
        register(
            &mut kernel,
            &server,
            &alice_socket,
            record(&alice, network, 1, 60, vec![]),
            1_001,
        )
        .await,
        "an existing node must still be able to refresh at capacity"
    );
    assert!(
        !register(
            &mut kernel,
            &server,
            &bob_socket,
            record(&bob, network, 1, 60, vec![]),
            1_002,
        )
        .await
    );
    assert_eq!(kernel.registry().len(), 1);

    assert!(
        register(
            &mut kernel,
            &server,
            &bob_socket,
            record(&bob, network, 1, 60, vec![]),
            1_062,
        )
        .await,
        "expired records must release capacity"
    );
    assert_eq!(kernel.registry().len(), 1);
}

#[test]
fn registry_per_source_ip_quota_rejects_new_nodes_but_refreshes_existing_ones() {
    let mut registry = Registry::new(ServerConfig {
        max_records_per_ip: 1,
        ..ServerConfig::default()
    });
    let network = [13u8; 16];
    let first = Identity::from_seed([31u8; 32]);
    let second = Identity::from_seed([32u8; 32]);
    let first_record = record(&first, network, 1, 60, vec![]);
    let source_a = "198.51.100.10:5000".parse().unwrap();
    let source_a_other_port = "198.51.100.10:5001".parse().unwrap();
    let source_b = "198.51.100.20:5000".parse().unwrap();

    assert!(registry.register(first_record.clone(), source_a, 1_000).unwrap());
    assert!(
        !registry
            .register(
                record(&second, network, 1, 60, vec![]),
                source_a_other_port,
                1_000,
            )
            .unwrap()
    );
    assert!(
        registry
            .register(first_record, source_a_other_port, 1_001)
            .unwrap(),
        "an existing node must still refresh when its source IP is at quota"
    );
    assert!(
        registry
            .register(
                record(&second, network, 1, 60, vec![]),
                source_b,
                1_001,
            )
            .unwrap()
    );
    assert_eq!(registry.len(), 2);
}

#[test]
fn registry_rejects_replayed_record_from_different_source_ip() {
    let mut registry = Registry::new(ServerConfig::default());
    let network = [15u8; 16];
    let alice = Identity::from_seed([51u8; 32]);
    let original = "198.51.100.10:5000".parse().unwrap();
    let same_ip_new_port = "198.51.100.10:5001".parse().unwrap();
    let attacker = "198.51.100.20:5000".parse().unwrap();
    let first = record(&alice, network, 1, 60, vec![]);

    assert!(registry.register(first.clone(), original, 1_000).unwrap());
    assert!(
        !registry.register(first.clone(), attacker, 1_001).unwrap(),
        "an identical replayed record must not move the source to a new IP"
    );
    assert!(
        registry
            .register(first, same_ip_new_port, 1_002)
            .unwrap(),
        "NAT port changes on the same IP stay refreshable"
    );
    let newer = record(&alice, network, 2, 60, vec![]);
    assert!(
        registry.register(newer, attacker, 1_003).unwrap(),
        "a freshly signed higher sequence may move the source IP"
    );
}
