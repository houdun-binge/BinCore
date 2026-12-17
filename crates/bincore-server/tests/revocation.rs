use std::time::Duration;

use bincore_crypto::{Identity, RevocationAuthority};
use bincore_proto::NodeId;
use bincore_server::{
    run_server_with_revocations_and_registry_state, ClusterEndpoint,
    ClusterSettings, ServerConfig, ServerControl, ServerKernel,
    ServerRevocationStore, ServerSnapshot,
};
use bincore_signal::{
    PeerRecord, RelayEnvelope, SignalMessage, SignedPeerRecord,
};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout, Instant};

fn signed_record(
    identity: &Identity,
    network_id: [u8; 16],
    sequence: u64,
) -> SignedPeerRecord {
    PeerRecord {
        network_id,
        node_id: identity.node_id(),
        ed25519_public: identity.ed25519_public(),
        seq: sequence,
        ttl_secs: 120,
        candidates: Vec::new(),
    }
    .sign(identity)
    .unwrap()
}

async fn register_kernel(
    kernel: &mut ServerKernel,
    server: &UdpSocket,
    client: &UdpSocket,
    signed: SignedPeerRecord,
    now_secs: u64,
) -> bool {
    let message = SignalMessage::Register(signed).encode();
    kernel
        .handle(
            server,
            &message,
            client.local_addr().unwrap(),
            now_secs,
        )
        .await
        .unwrap();
    let mut buffer = [0u8; 2_048];
    let (length, _) = client.recv_from(&mut buffer).await.unwrap();
    match SignalMessage::decode(&buffer[..length]).unwrap() {
        SignalMessage::RegisterAck { accepted } => accepted,
        other => panic!("unexpected signal response: {other:?}"),
    }
}

async fn lookup_kernel(
    kernel: &mut ServerKernel,
    server: &UdpSocket,
    client: &UdpSocket,
    network_id: [u8; 16],
    target: NodeId,
    now_secs: u64,
) -> Option<SignedPeerRecord> {
    let message = SignalMessage::Lookup {
        network_id,
        target,
    }
    .encode();
    kernel
        .handle(
            server,
            &message,
            client.local_addr().unwrap(),
            now_secs,
        )
        .await
        .unwrap();
    let mut buffer = [0u8; 4_096];
    let (length, _) = client.recv_from(&mut buffer).await.unwrap();
    match SignalMessage::decode(&buffer[..length]).unwrap() {
        SignalMessage::LookupResponse { record } => record,
        other => panic!("unexpected lookup response: {other:?}"),
    }
}

async fn list_kernel(
    kernel: &mut ServerKernel,
    server: &UdpSocket,
    client: &UdpSocket,
    network_id: [u8; 16],
    now_secs: u64,
) -> Vec<NodeId> {
    let message = SignalMessage::ListPeers {
        network_id,
        after: None,
        limit: 32,
    }
    .encode();
    kernel
        .handle(
            server,
            &message,
            client.local_addr().unwrap(),
            now_secs,
        )
        .await
        .unwrap();
    let mut buffer = vec![0u8; 65_000];
    let (length, _) = client.recv_from(&mut buffer).await.unwrap();
    match SignalMessage::decode(&buffer[..length]).unwrap() {
        SignalMessage::ListPeersResponse { records, .. } => {
            records.into_iter().map(|record| record.record.node_id).collect()
        }
        other => panic!("unexpected list response: {other:?}"),
    }
}

async fn register_remote(
    client: &UdpSocket,
    server: std::net::SocketAddr,
    signed: SignedPeerRecord,
) -> bool {
    let message = SignalMessage::Register(signed).encode();
    client.send_to(&message, server).await.unwrap();
    let mut buffer = [0u8; 2_048];
    let (length, _) = timeout(
        Duration::from_secs(2),
        client.recv_from(&mut buffer),
    )
    .await
    .unwrap()
    .unwrap();
    match SignalMessage::decode(&buffer[..length]).unwrap() {
        SignalMessage::RegisterAck { accepted } => accepted,
        other => panic!("unexpected signal response: {other:?}"),
    }
}

async fn lookup_remote(
    client: &UdpSocket,
    server: std::net::SocketAddr,
    network_id: [u8; 16],
    target: NodeId,
) -> Option<SignedPeerRecord> {
    let message = SignalMessage::Lookup {
        network_id,
        target,
    }
    .encode();
    client.send_to(&message, server).await.unwrap();
    let mut buffer = [0u8; 4_096];
    let (length, _) = timeout(
        Duration::from_secs(2),
        client.recv_from(&mut buffer),
    )
    .await
    .unwrap()
    .unwrap();
    match SignalMessage::decode(&buffer[..length]).unwrap() {
        SignalMessage::LookupResponse { record } => record,
        other => panic!("unexpected lookup response: {other:?}"),
    }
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

#[tokio::test]
async fn udp_registration_lookup_listing_and_relay_reject_revoked_nodes() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let alice_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bob_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let query_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let authority = RevocationAuthority::from_seed([71u8; 32]);
    let store = ServerRevocationStore::new(vec![authority.trust(1)]);
    let mut kernel =
        ServerKernel::with_revocations(ServerConfig::default(), store.clone());
    let alice = Identity::from_seed([72u8; 32]);
    let bob = Identity::from_seed([73u8; 32]);
    let network = [0x41u8; 16];

    assert!(register_kernel(
        &mut kernel,
        &server,
        &alice_socket,
        signed_record(&alice, network, 1),
        1_000,
    )
    .await);
    assert!(register_kernel(
        &mut kernel,
        &server,
        &bob_socket,
        signed_record(&bob, network, 1),
        1_000,
    )
    .await);

    let revocations = authority
        .sign(network, 1, 1, 1_700_000_000, vec![alice.node_id()])
        .unwrap();
    assert!(store.apply_signed(&revocations).unwrap());

    assert!(!register_kernel(
        &mut kernel,
        &server,
        &alice_socket,
        signed_record(&alice, network, 2),
        1_001,
    )
    .await);
    assert!(lookup_kernel(
        &mut kernel,
        &server,
        &query_socket,
        network,
        alice.node_id(),
        1_001,
    )
    .await
    .is_none());
    assert!(lookup_kernel(
        &mut kernel,
        &server,
        &query_socket,
        network,
        bob.node_id(),
        1_001,
    )
    .await
    .is_some());
    assert_eq!(
        list_kernel(
            &mut kernel,
            &server,
            &query_socket,
            network,
            1_001,
        )
        .await,
        vec![bob.node_id()]
    );

    let from_revoked_source = RelayEnvelope {
        src: alice.node_id(),
        dst: bob.node_id(),
        payload: b"opaque-ciphertext".to_vec(),
    }
    .encode();
    kernel
        .handle(
            &server,
            &from_revoked_source,
            alice_socket.local_addr().unwrap(),
            1_001,
        )
        .await
        .unwrap();
    let mut buffer = [0u8; 2_048];
    assert!(timeout(
        Duration::from_millis(120),
        bob_socket.recv_from(&mut buffer),
    )
    .await
    .is_err());

    let to_revoked_destination = RelayEnvelope {
        src: bob.node_id(),
        dst: alice.node_id(),
        payload: b"opaque-ciphertext".to_vec(),
    }
    .encode();
    kernel
        .handle(
            &server,
            &to_revoked_destination,
            bob_socket.local_addr().unwrap(),
            1_001,
        )
        .await
        .unwrap();
    assert!(timeout(
        Duration::from_millis(120),
        alice_socket.recv_from(&mut buffer),
    )
    .await
    .is_err());
    let traffic = kernel.snapshot(1_001, 1_000).relay_traffic;
    assert_eq!(traffic.forwarded_packets, 0);
    assert_eq!(kernel.snapshot(1_001, 1_000).registered_nodes, 1);
}

#[tokio::test]
async fn control_plane_hot_apply_removes_records_and_blocks_registration() {
    let authority = RevocationAuthority::from_seed([81u8; 32]);
    let store = ServerRevocationStore::new(vec![authority.trust(1)]);
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();
    let (control_tx, control_rx) = mpsc::channel(8);
    let task = tokio::spawn(run_server_with_revocations_and_registry_state(
        server,
        ServerConfig::default(),
        None,
        None,
        None,
        None,
        store,
        None,
        control_rx,
    ));
    let alice_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bob_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let query_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let alice = Identity::from_seed([82u8; 32]);
    let bob = Identity::from_seed([83u8; 32]);
    let network = [0x42u8; 16];

    assert!(register_remote(
        &alice_socket,
        server_addr,
        signed_record(&alice, network, 1),
    )
    .await);
    assert!(register_remote(
        &bob_socket,
        server_addr,
        signed_record(&bob, network, 1),
    )
    .await);
    assert_eq!(snapshot(&control_tx).await.registered_nodes, 2);

    let signed = authority
        .sign(network, 1, 1, 1_700_000_100, vec![alice.node_id()])
        .unwrap();
    let (reply, response) = oneshot::channel();
    control_tx
        .send(ServerControl::ApplyRevocations {
            lists: vec![signed],
            reply,
        })
        .await
        .unwrap();
    assert_eq!(
        timeout(Duration::from_secs(2), response)
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        1
    );

    let current = snapshot(&control_tx).await;
    assert_eq!(current.registered_nodes, 1);
    assert_eq!(current.clients.len(), 1);
    assert_eq!(current.clients[0].node_id, bob.node_id());
    assert!(current.revocations.enabled);
    assert_eq!(current.revocations.lists.len(), 1);
    assert_eq!(current.revocations.lists[0].sequence, 1);

    assert!(!register_remote(
        &alice_socket,
        server_addr,
        signed_record(&alice, network, 2),
    )
    .await);
    assert!(lookup_remote(
        &query_socket,
        server_addr,
        network,
        alice.node_id(),
    )
    .await
    .is_none());
    assert!(lookup_remote(
        &query_socket,
        server_addr,
        network,
        bob.node_id(),
    )
    .await
    .is_some());

    task.abort();
    let _ = task.await;
}

async fn wait_for_cluster_revocation(
    control: &mpsc::Sender<ServerControl>,
    sequence: u64,
) -> ServerSnapshot {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let current = snapshot(control).await;
        if current.revocations.lists.iter().any(|list| {
            list.network_id == [0x43u8; 16] && list.sequence == sequence
        }) {
            return current;
        }
        assert!(
            Instant::now() < deadline,
            "cluster revocation did not synchronize: {current:?}"
        );
        sleep(Duration::from_millis(30)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v3_cluster_sync_propagates_signed_revocation_and_cleans_standby() {
    let authority = RevocationAuthority::from_seed([91u8; 32]);
    let network = [0x43u8; 16];
    let alice = Identity::from_seed([92u8; 32]);
    let bob = Identity::from_seed([93u8; 32]);
    let signed = authority
        .sign(network, 1, 1, 1_700_000_200, vec![alice.node_id()])
        .unwrap();

    let server_b_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_b_addr = server_b_socket.local_addr().unwrap();
    let cluster_b = ClusterEndpoint::bind(ClusterSettings {
        listen: Some("127.0.0.1:0".parse().unwrap()),
        peers: Vec::new(),
        key: [0x6bu8; 32],
        sync_interval: Duration::from_millis(40),
        batch_records: 32,
        relay_hop_limit: 3,
    })
    .await
    .unwrap();
    let cluster_b_addr = cluster_b.local_addr().unwrap();
    let (control_b_tx, control_b_rx) = mpsc::channel(8);
    let task_b = tokio::spawn(run_server_with_revocations_and_registry_state(
        server_b_socket,
        ServerConfig::default(),
        None,
        None,
        None,
        Some(cluster_b),
        ServerRevocationStore::new(vec![authority.trust(1)]),
        None,
        control_b_rx,
    ));

    let alice_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bob_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    assert!(register_remote(
        &alice_socket,
        server_b_addr,
        signed_record(&alice, network, 1),
    )
    .await);
    assert!(register_remote(
        &bob_socket,
        server_b_addr,
        signed_record(&bob, network, 1),
    )
    .await);
    assert_eq!(snapshot(&control_b_tx).await.registered_nodes, 2);

    let store_a = ServerRevocationStore::new(vec![authority.trust(1)]);
    assert!(store_a.apply_signed(&signed).unwrap());
    let server_a_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let cluster_a = ClusterEndpoint::bind(ClusterSettings {
        listen: None,
        peers: vec![cluster_b_addr],
        key: [0x6bu8; 32],
        sync_interval: Duration::from_millis(40),
        batch_records: 32,
        relay_hop_limit: 3,
    })
    .await
    .unwrap();
    let (control_a_tx, control_a_rx) = mpsc::channel(8);
    let task_a = tokio::spawn(run_server_with_revocations_and_registry_state(
        server_a_socket,
        ServerConfig::default(),
        None,
        None,
        None,
        Some(cluster_a),
        store_a,
        None,
        control_a_rx,
    ));

    let current_b =
        wait_for_cluster_revocation(&control_b_tx, 1).await;
    assert_eq!(current_b.registered_nodes, 1);
    assert_eq!(current_b.clients.len(), 1);
    assert_eq!(current_b.clients[0].node_id, bob.node_id());
    assert!(!register_remote(
        &alice_socket,
        server_b_addr,
        signed_record(&alice, network, 2),
    )
    .await);
    assert!(lookup_remote(
        &bob_socket,
        server_b_addr,
        network,
        alice.node_id(),
    )
    .await
    .is_none());
    assert_eq!(
        snapshot(&control_a_tx).await.revocations.lists.len(),
        1
    );

    task_a.abort();
    task_b.abort();
    let _ = task_a.await;
    let _ = task_b.await;
}
