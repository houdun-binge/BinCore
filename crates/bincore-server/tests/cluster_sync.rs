use std::time::Duration;

use bincore_crypto::Identity;
use bincore_punch::{Candidate, CandidateKind};
use bincore_server::{
    run_server_with_relays_and_cluster, ClusterEndpoint, ClusterSettings,
    ServerConfig, ServerControl, ServerSnapshot,
};
use bincore_signal::{
    PeerRecord, RelayEnvelope, SignalMessage, SignedPeerRecord,
};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout, Instant};

fn reserved_cluster_addr() -> std::net::SocketAddr {
    let listener =
        std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

fn signed_record(
    identity: &Identity,
    network_id: [u8; 16],
    seq: u64,
) -> SignedPeerRecord {
    PeerRecord {
        network_id,
        node_id: identity.node_id(),
        ed25519_public: identity.ed25519_public(),
        seq,
        ttl_secs: 120,
        candidates: vec![Candidate::new(
            CandidateKind::ServerReflexive,
            "203.0.113.44:51820".parse().unwrap(),
        )],
    }
    .sign(identity)
    .unwrap()
}

async fn register_via_udp(
    client: &UdpSocket,
    server: std::net::SocketAddr,
    record: SignedPeerRecord,
) {
    let message = SignalMessage::Register(record).encode();
    client.send_to(&message, server).await.unwrap();
    let mut buffer = [0u8; 2048];
    let (length, _) = timeout(
        Duration::from_secs(2),
        client.recv_from(&mut buffer),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        SignalMessage::decode(&buffer[..length]).unwrap(),
        SignalMessage::RegisterAck { accepted: true }
    );
}

async fn snapshot(
    control: &mpsc::Sender<ServerControl>,
) -> ServerSnapshot {
    let (reply, response) = oneshot::channel();
    control
        .send(ServerControl::Snapshot(reply))
        .await
        .unwrap();
    timeout(Duration::from_secs(2), response)
        .await
        .unwrap()
        .unwrap()
}

async fn wait_for_synced_records(
    control: &mpsc::Sender<ServerControl>,
    expected: usize,
) -> ServerSnapshot {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let current = snapshot(control).await;
        if current.registered_nodes == expected
            && current.cluster_imported_records >= expected as u64
        {
            return current;
        }
        assert!(
            Instant::now() < deadline,
            "cluster did not synchronize {expected} records: {current:?}"
        );
        sleep(Duration::from_millis(30)).await;
    }
}

async fn wait_for_node_count(
    control: &mpsc::Sender<ServerControl>,
    expected: usize,
) -> ServerSnapshot {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let current = snapshot(control).await;
        if current.registered_nodes == expected {
            return current;
        }
        assert!(
            Instant::now() < deadline,
            "cluster did not converge to {expected} records: {current:?}"
        );
        sleep(Duration::from_millis(30)).await;
    }
}

async fn wait_for_cluster_acks(
    control: &mpsc::Sender<ServerControl>,
    expected: u64,
) -> ServerSnapshot {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let current = snapshot(control).await;
        if current.cluster_relay_acknowledged_packets >= expected {
            return current;
        }
        assert!(
            Instant::now() < deadline,
            "cluster relay acknowledgement did not arrive: {current:?}"
        );
        sleep(Duration::from_millis(30)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn synchronized_records_keep_source_addresses_and_survive_primary_failure() {
    let server_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_a_addr = server_a.local_addr().unwrap();
    let server_b_addr = server_b.local_addr().unwrap();
    let key = [0x6au8; 32];

    let cluster_b = ClusterEndpoint::bind(ClusterSettings {
        listen: Some("127.0.0.1:0".parse().unwrap()),
        peers: Vec::new(),
        key,
        sync_interval: Duration::from_millis(40),
        batch_records: 1,
        relay_hop_limit: 3,
    })
    .await
    .unwrap();
    let cluster_b_addr = cluster_b.local_addr().unwrap();
    let cluster_a = ClusterEndpoint::bind(ClusterSettings {
        listen: None,
        peers: vec![cluster_b_addr],
        key,
        sync_interval: Duration::from_millis(40),
        batch_records: 1,
        relay_hop_limit: 3,
    })
    .await
    .unwrap();

    let (control_a, control_rx_a) = mpsc::channel(16);
    let (control_b, control_rx_b) = mpsc::channel(16);
    let task_a = tokio::spawn(run_server_with_relays_and_cluster(
        server_a,
        ServerConfig::default(),
        None,
        None,
        Some(cluster_a),
        control_rx_a,
    ));
    let task_b = tokio::spawn(run_server_with_relays_and_cluster(
        server_b,
        ServerConfig::default(),
        None,
        None,
        Some(cluster_b),
        control_rx_b,
    ));

    let alice_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bob_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let alice = Identity::from_seed([51u8; 32]);
    let bob = Identity::from_seed([52u8; 32]);
    let network = [0x17u8; 16];
    register_via_udp(
        &alice_socket,
        server_a_addr,
        signed_record(&alice, network, 1),
    )
    .await;
    register_via_udp(
        &bob_socket,
        server_a_addr,
        signed_record(&bob, network, 1),
    )
    .await;

    let primary = snapshot(&control_a).await;
    assert_eq!(primary.registered_nodes, 2);
    let backup =
        wait_for_synced_records(&control_b, 2).await;
    assert!(backup.cluster_enabled);
    assert!(backup.cluster_imported_records >= 2);

    // Stop the primary. All records, including Alice's original UDP source,
    // must already be usable by the synchronized standby.
    task_a.abort();
    let _ = task_a.await;

    // Clients notice the failed primary and register with the standby;
    // those local registrations reclaim record ownership for server B.
    register_via_udp(
        &alice_socket,
        server_b_addr,
        signed_record(&alice, network, 1),
    )
    .await;
    register_via_udp(
        &bob_socket,
        server_b_addr,
        signed_record(&bob, network, 1),
    )
    .await;

    let lookup = SignalMessage::Lookup {
        network_id: network,
        target: bob.node_id(),
    }
    .encode();
    let lookup_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    lookup_socket
        .send_to(&lookup, server_b_addr)
        .await
        .unwrap();
    let mut buffer = [0u8; 4096];
    let (length, from) = timeout(
        Duration::from_secs(2),
        lookup_socket.recv_from(&mut buffer),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(from, server_b_addr);
    let SignalMessage::LookupResponse {
        record: Some(found),
    } = SignalMessage::decode(&buffer[..length]).unwrap()
    else {
        panic!("backup did not return the synchronized record");
    };
    found.verify().unwrap();
    assert_eq!(found.record.node_id, bob.node_id());

    let envelope = RelayEnvelope {
        src: alice.node_id(),
        dst: bob.node_id(),
        payload: b"synced-backup-relay".to_vec(),
    };
    alice_socket
        .send_to(&envelope.encode(), server_b_addr)
        .await
        .unwrap();
    let (length, from) = timeout(
        Duration::from_secs(2),
        bob_socket.recv_from(&mut buffer),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(from, server_b_addr);
    assert_eq!(
        RelayEnvelope::decode(&buffer[..length]).unwrap(),
        envelope
    );

    drop(control_a);
    drop(control_b);
    task_b.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_server_relay_is_delivered_only_by_the_owner_server() {
    let server_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_a_addr = server_a.local_addr().unwrap();
    let server_b_addr = server_b.local_addr().unwrap();
    let key = [0x3du8; 32];

    let cluster_b = ClusterEndpoint::bind(ClusterSettings {
        listen: Some("127.0.0.1:0".parse().unwrap()),
        peers: Vec::new(),
        key,
        sync_interval: Duration::from_millis(40),
        batch_records: 8,
        relay_hop_limit: 3,
    })
    .await
    .unwrap();
    let cluster_b_addr = cluster_b.local_addr().unwrap();
    let cluster_a = ClusterEndpoint::bind(ClusterSettings {
        listen: None,
        peers: vec![cluster_b_addr],
        key,
        sync_interval: Duration::from_millis(40),
        batch_records: 8,
        relay_hop_limit: 3,
    })
    .await
    .unwrap();

    let (control_a, control_rx_a) = mpsc::channel(16);
    let (control_b, control_rx_b) = mpsc::channel(16);
    let task_a = tokio::spawn(run_server_with_relays_and_cluster(
        server_a,
        ServerConfig::default(),
        None,
        None,
        Some(cluster_a),
        control_rx_a,
    ));
    let task_b = tokio::spawn(run_server_with_relays_and_cluster(
        server_b,
        ServerConfig::default(),
        None,
        None,
        Some(cluster_b),
        control_rx_b,
    ));

    let alice_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bob_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let alice = Identity::from_seed([61u8; 32]);
    let bob = Identity::from_seed([62u8; 32]);
    let network = [0x27u8; 16];
    register_via_udp(
        &alice_socket,
        server_a_addr,
        signed_record(&alice, network, 1),
    )
    .await;
    register_via_udp(
        &bob_socket,
        server_b_addr,
        signed_record(&bob, network, 1),
    )
    .await;

    wait_for_node_count(&control_a, 2).await;
    wait_for_node_count(&control_b, 2).await;
    let snapshot_a = snapshot(&control_a).await;
    let snapshot_b = snapshot(&control_b).await;
    let alice_at_a = snapshot_a
        .clients
        .iter()
        .find(|client| client.node_id == alice.node_id())
        .unwrap();
    let alice_at_b = snapshot_b
        .clients
        .iter()
        .find(|client| client.node_id == alice.node_id())
        .unwrap();
    let bob_at_a = snapshot_a
        .clients
        .iter()
        .find(|client| client.node_id == bob.node_id())
        .unwrap();
    let bob_at_b = snapshot_b
        .clients
        .iter()
        .find(|client| client.node_id == bob.node_id())
        .unwrap();
    let owner_a = alice_at_a.owner.expect("server A owner must be recorded");
    let owner_b = bob_at_b.owner.expect("server B owner must be recorded");
    assert_ne!(owner_a, owner_b);
    assert_eq!(bob_at_a.owner, Some(owner_b));
    assert_eq!(alice_at_b.owner, Some(owner_a));

    let envelope = RelayEnvelope {
        src: alice.node_id(),
        dst: bob.node_id(),
        payload: b"cross-server-owned-relay".to_vec(),
    };
    alice_socket
        .send_to(&envelope.encode(), server_a_addr)
        .await
        .unwrap();
    let mut buffer = [0u8; 4096];
    let (length, from) = timeout(
        Duration::from_secs(2),
        bob_socket.recv_from(&mut buffer),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(from, server_b_addr);
    assert_eq!(
        RelayEnvelope::decode(&buffer[..length]).unwrap(),
        envelope
    );
    assert!(
        timeout(
            Duration::from_millis(150),
            bob_socket.recv_from(&mut buffer),
        )
        .await
        .is_err(),
        "relay was delivered more than once"
    );

    let delivered_a = wait_for_cluster_acks(&control_a, 1).await;
    let delivered_b = snapshot(&control_b).await;
    assert_eq!(delivered_a.cluster_relay_delivered_packets, 0);
    assert!(delivered_b.cluster_relay_delivered_packets >= 1);
    assert!(delivered_b.relay_traffic.forwarded_packets >= 1);
    assert!(delivered_a.cluster_relay_acknowledged_packets >= 1);

    drop(control_a);
    drop(control_b);
    task_a.abort();
    task_b.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_server_line_forwards_relay_with_ack_and_single_delivery() {
    let cluster_addr_a = reserved_cluster_addr();
    let cluster_addr_b = reserved_cluster_addr();
    let cluster_addr_c = reserved_cluster_addr();
    let key = [0x77u8; 32];
    let cluster_c = ClusterEndpoint::bind(ClusterSettings {
        listen: Some(cluster_addr_c),
        peers: Vec::new(),
        key,
        sync_interval: Duration::from_millis(40),
        batch_records: 8,
        relay_hop_limit: 3,
    })
    .await
    .unwrap();
    let cluster_b = ClusterEndpoint::bind(ClusterSettings {
        listen: Some(cluster_addr_b),
        peers: vec![cluster_addr_a, cluster_addr_c],
        key,
        sync_interval: Duration::from_millis(40),
        batch_records: 8,
        relay_hop_limit: 3,
    })
    .await
    .unwrap();
    let cluster_a = ClusterEndpoint::bind(ClusterSettings {
        listen: Some(cluster_addr_a),
        peers: vec![cluster_addr_b],
        key,
        sync_interval: Duration::from_millis(40),
        batch_records: 8,
        relay_hop_limit: 3,
    })
    .await
    .unwrap();

    let server_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_a_addr = server_a.local_addr().unwrap();
    let _server_b_addr = server_b.local_addr().unwrap();
    let server_c_addr = server_c.local_addr().unwrap();
    let (control_a, control_rx_a) = mpsc::channel(16);
    let (control_b, control_rx_b) = mpsc::channel(16);
    let (control_c, control_rx_c) = mpsc::channel(16);
    let task_a = tokio::spawn(run_server_with_relays_and_cluster(
        server_a,
        ServerConfig::default(),
        None,
        None,
        Some(cluster_a),
        control_rx_a,
    ));
    let task_b = tokio::spawn(run_server_with_relays_and_cluster(
        server_b,
        ServerConfig::default(),
        None,
        None,
        Some(cluster_b),
        control_rx_b,
    ));
    let task_c = tokio::spawn(run_server_with_relays_and_cluster(
        server_c,
        ServerConfig::default(),
        None,
        None,
        Some(cluster_c),
        control_rx_c,
    ));

    let alice_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bob_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let alice = Identity::from_seed([71u8; 32]);
    let bob = Identity::from_seed([72u8; 32]);
    let network = [0x37u8; 16];
    register_via_udp(
        &alice_socket,
        server_a_addr,
        signed_record(&alice, network, 1),
    )
    .await;
    register_via_udp(
        &bob_socket,
        server_c_addr,
        signed_record(&bob, network, 1),
    )
    .await;
    wait_for_node_count(&control_a, 2).await;
    wait_for_node_count(&control_b, 2).await;
    wait_for_node_count(&control_c, 2).await;

    let envelope = RelayEnvelope {
        src: alice.node_id(),
        dst: bob.node_id(),
        payload: b"three-server-line-ack".to_vec(),
    };
    alice_socket
        .send_to(&envelope.encode(), server_a_addr)
        .await
        .unwrap();
    let mut buffer = [0u8; 4096];
    let (length, from) = timeout(
        Duration::from_secs(3),
        bob_socket.recv_from(&mut buffer),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(from, server_c_addr);
    assert_eq!(
        RelayEnvelope::decode(&buffer[..length]).unwrap(),
        envelope
    );
    assert!(
        timeout(
            Duration::from_millis(180),
            bob_socket.recv_from(&mut buffer),
        )
        .await
        .is_err(),
        "three-server forwarding delivered a duplicate"
    );

    let acknowledged_a =
        wait_for_cluster_acks(&control_a, 1).await;
    let snapshot_b = snapshot(&control_b).await;
    let snapshot_c = snapshot(&control_c).await;
    assert_eq!(snapshot_b.cluster_relay_delivered_packets, 0);
    assert!(snapshot_b.cluster_relay_received_packets >= 1);
    assert_eq!(snapshot_c.cluster_relay_delivered_packets, 1);
    assert!(snapshot_c.relay_traffic.forwarded_packets >= 1);
    assert_eq!(acknowledged_a.cluster_relay_acknowledged_packets, 1);
    assert_eq!(snapshot_b.cluster_relay_acknowledged_packets, 0);

    drop(control_a);
    drop(control_b);
    drop(control_c);
    task_a.abort();
    task_b.abort();
    task_c.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cluster_relay_uses_standby_owner_path_after_primary_failure() {
    let cluster_addr_a = reserved_cluster_addr();
    let cluster_addr_b = reserved_cluster_addr();
    let cluster_addr_c = reserved_cluster_addr();
    let key = [0x78u8; 32];
    let cluster_b = ClusterEndpoint::bind(ClusterSettings {
        listen: Some(cluster_addr_b),
        peers: Vec::new(),
        key,
        sync_interval: Duration::from_millis(40),
        batch_records: 8,
        relay_hop_limit: 3,
    })
    .await
    .unwrap();
    let cluster_c = ClusterEndpoint::bind(ClusterSettings {
        listen: Some(cluster_addr_c),
        peers: Vec::new(),
        key,
        sync_interval: Duration::from_millis(40),
        batch_records: 8,
        relay_hop_limit: 3,
    })
    .await
    .unwrap();
    let cluster_a = ClusterEndpoint::bind(ClusterSettings {
        listen: Some(cluster_addr_a),
        peers: vec![cluster_addr_b, cluster_addr_c],
        key,
        sync_interval: Duration::from_millis(40),
        batch_records: 8,
        relay_hop_limit: 3,
    })
    .await
    .unwrap();

    let server_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_a_addr = server_a.local_addr().unwrap();
    let server_b_addr = server_b.local_addr().unwrap();
    let server_c_addr = server_c.local_addr().unwrap();
    let (control_a, control_rx_a) = mpsc::channel(16);
    let (control_b, control_rx_b) = mpsc::channel(16);
    let (control_c, control_rx_c) = mpsc::channel(16);
    let task_a = tokio::spawn(run_server_with_relays_and_cluster(
        server_a,
        ServerConfig::default(),
        None,
        None,
        Some(cluster_a),
        control_rx_a,
    ));
    let task_b = tokio::spawn(run_server_with_relays_and_cluster(
        server_b,
        ServerConfig::default(),
        None,
        None,
        Some(cluster_b),
        control_rx_b,
    ));
    let task_c = tokio::spawn(run_server_with_relays_and_cluster(
        server_c,
        ServerConfig::default(),
        None,
        None,
        Some(cluster_c),
        control_rx_c,
    ));

    let alice_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bob_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let alice = Identity::from_seed([81u8; 32]);
    let bob = Identity::from_seed([82u8; 32]);
    let network = [0x38u8; 16];
    register_via_udp(
        &alice_socket,
        server_a_addr,
        signed_record(&alice, network, 1),
    )
    .await;
    register_via_udp(
        &bob_socket,
        server_b_addr,
        signed_record(&bob, network, 1),
    )
    .await;
    wait_for_node_count(&control_a, 2).await;
    wait_for_node_count(&control_c, 2).await;

    let first = RelayEnvelope {
        src: alice.node_id(),
        dst: bob.node_id(),
        payload: b"primary-owner".to_vec(),
    };
    alice_socket
        .send_to(&first.encode(), server_a_addr)
        .await
        .unwrap();
    let mut buffer = [0u8; 4096];
    let (_, from) = timeout(
        Duration::from_secs(2),
        bob_socket.recv_from(&mut buffer),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(from, server_b_addr);
    wait_for_cluster_acks(&control_a, 1).await;

    task_b.abort();
    let _ = task_b.await;
    register_via_udp(
        &bob_socket,
        server_c_addr,
        signed_record(&bob, network, 2),
    )
    .await;
    let fallback_deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let standby = snapshot(&control_c).await;
        if standby.clients.iter().any(|client| {
            client.node_id == bob.node_id()
                && client.owner.is_some()
                && client.sequence == 2
        }) {
            break;
        }
        assert!(
            Instant::now() < fallback_deadline,
            "standby did not reclaim Bob ownership"
        );
        sleep(Duration::from_millis(30)).await;
    }

    let second = RelayEnvelope {
        src: alice.node_id(),
        dst: bob.node_id(),
        payload: b"standby-owner".to_vec(),
    };
    alice_socket
        .send_to(&second.encode(), server_a_addr)
        .await
        .unwrap();
    let (length, from) = timeout(
        Duration::from_secs(3),
        bob_socket.recv_from(&mut buffer),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(from, server_c_addr);
    assert_eq!(
        RelayEnvelope::decode(&buffer[..length]).unwrap(),
        second
    );
    let acknowledged =
        wait_for_cluster_acks(&control_a, 2).await;
    assert!(acknowledged.cluster_relay_acknowledged_packets >= 2);
    assert!(snapshot(&control_c)
        .await
        .cluster_relay_delivered_packets
        >= 1);

    drop(control_a);
    drop(control_b);
    drop(control_c);
    task_a.abort();
    task_c.abort();
}
