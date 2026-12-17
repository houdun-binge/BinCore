#![cfg(windows)]

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bincore_client::{
    request_control, ControlRequest, Node, NodeConfig,
};
use bincore_crypto::{Identity, RevocationAuthority};
use bincore_proto::NodeId;
use tokio::net::UdpSocket;

fn unique_pipe(label: &str) -> String {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("bincore-{label}-{}-{nonce}", std::process::id())
}

async fn wait_for_control(pipe: &str) -> String {
    for _ in 0..100 {
        match request_control(pipe, ControlRequest::Status).await {
            Ok(response) => return response,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(error) => panic!("control pipe failed before becoming ready: {error}"),
        }
    }
    panic!("control pipe did not become ready");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_pipe_reports_node_state_and_shuts_down_cleanly() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut config = NodeConfig::new(
        Identity::from_seed([91u8; 32]),
        [92u8; 32],
        Ipv4Addr::new(10, 144, 9, 1),
    );
    config.listen = socket.local_addr().unwrap();
    config.handshake_retransmit = Duration::from_millis(30);
    let pipe = unique_pipe("runtime");
    config.control_pipe = Some(pipe.clone());

    let node = Node::from_socket_service(socket, config).unwrap();
    let task = tokio::spawn(node.run());

    let status = wait_for_control(&pipe).await;
    assert!(status.contains("role: service\n"), "{status}");
    assert!(status.contains("virtual-ip: 10.144.9.1\n"), "{status}");
    assert!(status.contains("sessions: 0\n"), "{status}");
    assert!(
        status.contains("overlay-encryption: per-hop\n"),
        "{status}"
    );
    assert!(status.contains("e2e-channels: 0\n"), "{status}");

    let status_again =
        request_control(&pipe, ControlRequest::Status).await.unwrap();
    assert_eq!(status_again, status);
    assert_eq!(
        request_control(&pipe, ControlRequest::Peers)
            .await
            .unwrap(),
        "no active sessions\n"
    );
    let routes = request_control(&pipe, ControlRequest::Routes)
        .await
        .unwrap();
    assert!(routes.contains("via local"), "{routes}");
    assert!(routes.contains("10.144.9.1/32"), "{routes}");

    let reply = request_control(&pipe, ControlRequest::Shutdown)
        .await
        .unwrap();
    assert_eq!(reply, "shutdown accepted\n");
    let result = tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .expect("node should stop after the control reply")
        .unwrap();
    assert!(result.is_ok(), "{result:?}");

    for _ in 0..50 {
        match request_control(&pipe, ControlRequest::Status).await {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            Ok(response) => panic!("control pipe stayed open: {response}"),
        }
    }
    panic!("control pipe stayed open after shutdown");
}

#[tokio::test]
async fn invalid_control_pipe_is_rejected_before_start() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let config = NodeConfig::new(
        Identity::from_seed([93u8; 32]),
        [94u8; 32],
        Ipv4Addr::new(10, 144, 9, 2),
    );
    let mut node =
        Node::from_socket_service(socket, config).unwrap();
    let error = match node.with_control_pipe(r"\\.\pipe\foreign") {
        Ok(_) => panic!("foreign control pipe should be rejected"),
        Err(error) => error,
    };
    assert!(matches!(
        error,
        bincore_client::ClientError::Io(ref error)
            if error.kind() == std::io::ErrorKind::InvalidInput
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_pipe_loads_signed_revocation_without_restart() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let authority = RevocationAuthority::from_seed([95u8; 32]);
    let mut config = NodeConfig::new(
        Identity::from_seed([96u8; 32]),
        [97u8; 32],
        Ipv4Addr::new(10, 144, 9, 3),
    );
    let network_id = config.network_id();
    config.listen = socket.local_addr().unwrap();
    config.revocation_authorities = vec![authority.trust(1)];
    let nonce = format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let state_file = std::env::temp_dir()
        .join(format!("bincore-revocation-state-{nonce}.txt"));
    config.revocation_state_file = Some(state_file.clone());
    let pipe = unique_pipe("revocation");
    config.control_pipe = Some(pipe.clone());
    let revoked = NodeId([0xab; 16]);
    let signed = authority
        .sign(network_id, 1, 1, 1_800_000_000, vec![revoked])
        .unwrap();
    let file = std::env::temp_dir().join(format!(
        "bincore-revocation-control-{}-{}.txt",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(&file, format!("{}\n", signed.encode_hex())).unwrap();

    let node = Node::from_socket_service(socket, config).unwrap();
    let task = tokio::spawn(node.run());
    wait_for_control(&pipe).await;
    let response = request_control(
        &pipe,
        ControlRequest::ApplyRevocation(PathBuf::from(&file)),
    )
    .await
    .unwrap();
    assert_eq!(
        response,
        "revocation list applied and distributed\n"
    );
    let listed =
        request_control(&pipe, ControlRequest::Revocations).await.unwrap();
    assert!(listed.contains("authority-epoch: 1\n"), "{listed}");
    assert!(listed.contains("sequence: 1\n"), "{listed}");
    assert!(listed.contains(&format!("{revoked}\n")), "{listed}");
    assert_eq!(
        std::fs::read_to_string(&state_file).unwrap(),
        format!("{}\n", signed.encode_hex())
    );
    let second_revoked = NodeId([0xcd; 16]);
    let second = authority
        .sign(
            network_id,
            1,
            2,
            1_800_000_001,
            vec![second_revoked],
        )
        .unwrap();
    let second_file = std::env::temp_dir().join(format!(
        "bincore-revocation-control-second-{nonce}.txt"
    ));
    std::fs::write(
        &second_file,
        format!("{}\n", second.encode_hex()),
    )
    .unwrap();
    let response = request_control(
        &pipe,
        ControlRequest::ApplyRevocation(second_file.clone()),
    )
    .await
    .unwrap();
    assert_eq!(response, "revocation list applied and distributed\n");
    assert_eq!(
        std::fs::read_to_string(&state_file).unwrap(),
        format!("{}\n", second.encode_hex())
    );
    let duplicate = request_control(
        &pipe,
        ControlRequest::ApplyRevocation(file.clone()),
    )
    .await
    .unwrap();
    assert!(duplicate.contains("sequence is not newer"), "{duplicate}");
    let _ = request_control(&pipe, ControlRequest::Shutdown).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
    let _ = std::fs::remove_file(file);
    let _ = std::fs::remove_file(second_file);
    let _ = std::fs::remove_file(state_file);
}
