use std::sync::Arc;
use std::time::Duration;

use bincore_crypto::{CryptoError, Identity};
use bincore_proto::{
    msg_type, Capabilities, Frame, Hello, NodeId, ProtoError, Version, VersionRange,
};
use bincore_transport::{accept, connect, HandshakeConfig, Session, TransportError};
use tokio::net::UdpSocket;

fn fast_config() -> HandshakeConfig {
    HandshakeConfig::default()
        .with_timeout(Duration::from_secs(3))
        .with_retransmit(Duration::from_millis(30))
}

async fn handshake_pair(
    config_a: HandshakeConfig,
    config_b: HandshakeConfig,
) -> (UdpSocket, UdpSocket, Session, Session) {
    let socket_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr_b = socket_b.local_addr().unwrap();
    let identity_a = Identity::from_seed([1u8; 32]);
    let identity_b = Identity::from_seed([2u8; 32]);
    let socket_b_for_task = socket_b.clone();
    let accept_task = tokio::spawn(async move {
        accept(&socket_b_for_task, &identity_b, config_b).await
    });
    let session_a = connect(&socket_a, addr_b, &identity_a, config_a)
        .await
        .unwrap();
    let session_b = accept_task.await.unwrap().unwrap();
    let socket_b = Arc::try_unwrap(socket_b).ok().unwrap();
    (socket_a, socket_b, session_a, session_b)
}

#[tokio::test]
async fn handshake_and_encrypted_frames() {
    let (socket_a, socket_b, mut session_a, mut session_b) = handshake_pair(
        fast_config(),
        fast_config(),
    )
    .await;
    let identity_a = Identity::from_seed([1u8; 32]);
    let identity_b = Identity::from_seed([2u8; 32]);

    assert_eq!(session_a.peer().node_id, identity_b.node_id());
    assert_eq!(session_b.peer().node_id, identity_a.node_id());
    assert_eq!(session_a.peer().dh_public, identity_b.dh_public());
    assert_eq!(session_b.peer().dh_public, identity_a.dh_public());
    assert_eq!(session_a.session_id(), session_b.session_id());
    assert_eq!(session_a.negotiated().version, Version::new(0, 2));
    assert_eq!(session_b.negotiated().version, Version::new(0, 2));
    assert_eq!(
        session_a.peer_addr(),
        socket_b.local_addr().unwrap()
    );
    assert_eq!(
        session_b.peer_addr(),
        socket_a.local_addr().unwrap()
    );

    let ping = Frame::new(msg_type::PING, vec![1, 2, 3, 4, 5, 6, 7, 8]);
    session_a.send(&socket_a, &ping).await.unwrap();
    assert_eq!(session_b.recv(&socket_b).await.unwrap(), ping);

    let big_payload: Vec<u8> = (0..1200).map(|i| (i % 251) as u8).collect();
    let data = Frame::new(msg_type::DATA, big_payload);
    session_b.send(&socket_b, &data).await.unwrap();
    assert_eq!(session_a.recv(&socket_a).await.unwrap(), data);
}

#[tokio::test]
async fn rolling_network_key_accepts_legacy_peers_in_both_directions() {
    let current = [0x41u8; 32];
    let previous = [0x42u8; 32];
    let rolling = fast_config()
        .with_network_key(current)
        .with_previous_network_key(previous);
    let legacy = fast_config().with_network_key(previous);

    let (socket_a, socket_b, mut session_a, mut session_b) =
        handshake_pair(rolling.clone(), legacy.clone()).await;
    assert_eq!(session_a.network_key_index(), 1);
    assert_eq!(session_b.network_key_index(), 0);
    assert_eq!(session_a.session_id(), session_b.session_id());
    let frame = Frame::new(msg_type::PING, vec![1, 2, 3, 4, 5, 6, 7, 8]);
    session_a.send(&socket_a, &frame).await.unwrap();
    assert_eq!(session_b.recv(&socket_b).await.unwrap(), frame);

    let (socket_a, socket_b, mut session_a, mut session_b) =
        handshake_pair(legacy, rolling.clone()).await;
    assert_eq!(session_a.network_key_index(), 0);
    assert_eq!(session_b.network_key_index(), 1);
    assert_eq!(session_a.session_id(), session_b.session_id());
    session_a.send(&socket_a, &frame).await.unwrap();
    assert_eq!(session_b.recv(&socket_b).await.unwrap(), frame);

    let (_socket_a, _socket_b, session_a, session_b) =
        handshake_pair(rolling.clone(), rolling).await;
    assert_eq!(session_a.network_key_index(), 0);
    assert_eq!(session_b.network_key_index(), 0);
    let rendered = format!(
        "{:?}",
        fast_config()
            .with_network_key([0xab; 32])
            .with_previous_network_key([0xcd; 32])
    );
    assert!(rendered.contains("network_key_count: 2"));
    assert!(!rendered.contains("171"));
    assert!(!rendered.contains("205"));
}

#[tokio::test]
async fn different_compatible_versions_negotiate() {
    let config_a = fast_config().with_versions(VersionRange::new(
        Version::new(0, 1),
        Version::new(0, 2),
    ));
    let config_b = fast_config().with_versions(VersionRange::new(
        Version::new(0, 2),
        Version::new(0, 3),
    ));
    let (socket_a, socket_b, mut session_a, mut session_b) =
        handshake_pair(config_a, config_b).await;
    assert_eq!(session_a.negotiated().version, Version::new(0, 2));
    assert_eq!(session_b.negotiated().version, Version::new(0, 2));

    let ping = Frame::new(msg_type::PING, vec![9; 8]);
    session_a.send(&socket_a, &ping).await.unwrap();
    assert_eq!(session_b.recv(&socket_b).await.unwrap(), ping);
}

#[tokio::test]
async fn disjoint_versions_are_rejected_by_both_sides() {
    let socket_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr_b = socket_b.local_addr().unwrap();
    let identity_a = Identity::from_seed([3u8; 32]);
    let identity_b = Identity::from_seed([4u8; 32]);
    let config_a = fast_config().with_versions(VersionRange::single(Version::new(0, 1)));
    let config_b = fast_config().with_versions(VersionRange::single(Version::new(0, 2)));
    let socket_b_for_task = socket_b.clone();
    let accept_task = tokio::spawn(async move {
        accept(&socket_b_for_task, &identity_b, config_b).await
    });

    let connect_err = connect(&socket_a, addr_b, &identity_a, config_a)
        .await
        .err()
        .unwrap();
    assert!(matches!(
        connect_err,
        TransportError::Proto(ProtoError::NoCommonVersion { .. })
    ));

    let accept_result = tokio::time::timeout(Duration::from_secs(2), accept_task)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        accept_result,
        Err(TransportError::Proto(ProtoError::NoCommonVersion { .. }))
    ));
}

#[tokio::test]
async fn different_kernel_family_is_rejected() {
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fake_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fake_addr = fake_server.local_addr().unwrap();
    let identity = Identity::from_seed([5u8; 32]);

    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        let (n, from) = fake_server.recv_from(&mut buf).await.unwrap();
        let initiator = Hello::decode(&buf[..n]).unwrap();
        let mut reply = Hello::new_local(
            VersionRange::single(Version::new(0, 2)),
            Capabilities::EMPTY,
            NodeId([9u8; 16]),
            [0x55; 16],
        );
        reply.family = *b"EVIL";
        reply.echo = initiator.nonce;
        fake_server.send_to(&reply.encode(), from).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    });

    let err = connect(&client, fake_addr, &identity, fast_config())
        .await
        .err()
        .unwrap();
    assert!(matches!(
        err,
        TransportError::Proto(ProtoError::FamilyMismatch { .. })
    ));
    server_task.await.unwrap();
}

#[tokio::test]
async fn tampered_and_replayed_datagrams_are_rejected() {
    let (_socket_a, _socket_b, mut session_a, mut session_b) =
        handshake_pair(fast_config(), fast_config()).await;
    let frame = Frame::new(msg_type::DATA, vec![7u8; 64]);
    let datagram = session_a.seal_frame(&frame).unwrap();

    let mut tampered = datagram.clone();
    *tampered.last_mut().unwrap() ^= 0xff;
    assert!(matches!(
        session_b.open_frame(&tampered),
        Err(TransportError::Crypto(CryptoError::Aead))
    ));

    assert_eq!(session_b.open_frame(&datagram).unwrap(), frame);
    assert!(matches!(
        session_b.open_frame(&datagram),
        Err(TransportError::Crypto(CryptoError::Replay))
    ));
}
