#![cfg(windows)]

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bincore_ipc::PipeListener;
use bincore_server::{
    request_server_control, run_control_server,
    run_udp_kernel_with_control, RelayTrafficPolicy, ServerConfig,
    ServerControl, ServerControlRequest,
};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

fn unique_pipe() -> String {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!(
        r"\\.\pipe\bincore-server-test-{}-{nonce}",
        std::process::id()
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_control_pipe_reports_stats_and_shuts_down_cleanly() {
    let pipe = unique_pipe();
    let listener = PipeListener::bind(&pipe).unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (control_tx, control_rx) = mpsc::channel::<ServerControl>(16);
    let control_task =
        tokio::spawn(run_control_server(listener, control_tx));
    let server_task = tokio::spawn(run_udp_kernel_with_control(
        socket,
        ServerConfig {
            max_ttl_secs: 120,
            max_records: 100,
            max_records_per_ip: 32,
            relay_rate_limit_kbps: 0,
            relay_rate_limit_per_node_kbps: 0,
            relay_rate_limit_per_network_kbps: 0,
            relay_queue: false,
            preauth_udp_packets_per_sec_per_ip: 0,
            preauth_connections_per_sec_per_ip: 0,
        },
        control_rx,
    ));

    let status =
        request_server_control(&pipe, ServerControlRequest::Status)
            .await
            .unwrap();
    assert!(status.starts_with("bincored "), "{status}");
    assert!(status.contains("registered-nodes: 0\n"), "{status}");
    assert!(status.contains("networks: 0\n"), "{status}");
    assert!(status.contains("max-ttl-secs: 120\n"), "{status}");
    assert!(status.contains("max-records: 100\n"), "{status}");
    assert!(
        status.contains("max-records-per-ip: 32\n"),
        "{status}"
    );
    let second =
        request_server_control(&pipe, ServerControlRequest::Status)
            .await
            .unwrap();
    assert!(second.contains("registered-nodes: 0\n"));
    let updated = request_server_control(
        &pipe,
        ServerControlRequest::SetRelayPolicy(RelayTrafficPolicy {
            rate_limit_kbps: 4_000,
            rate_limit_per_node_kbps: 800,
            rate_limit_per_network_kbps: 1_600,
            queue_enabled: true,
        }),
    )
    .await
    .unwrap();
    assert_eq!(updated, "relay policy updated\n");
    let traffic = request_server_control(
        &pipe,
        ServerControlRequest::Traffic,
    )
    .await
    .unwrap();
    assert!(traffic.contains("relay-rate-limit-kbps: 4000\n"), "{traffic}");
    assert!(
        traffic.contains("relay-rate-limit-per-node-kbps: 800\n"),
        "{traffic}"
    );
    assert!(
        traffic
            .contains("relay-rate-limit-per-network-kbps: 1600\n"),
        "{traffic}"
    );
    assert!(traffic.contains("relay-queue-enabled: true\n"), "{traffic}");
    assert!(traffic.contains("relay-policy-revision: 1\n"), "{traffic}");

    let reply =
        request_server_control(&pipe, ServerControlRequest::Shutdown)
            .await
            .unwrap();
    assert_eq!(reply, "shutdown accepted\n");
    tokio::time::timeout(Duration::from_secs(3), server_task)
        .await
        .expect("server should stop after the control reply")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), control_task)
        .await
        .expect("control server should stop")
        .unwrap()
        .unwrap();
    assert_eq!(
        request_server_control(&pipe, ServerControlRequest::Status)
            .await
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::NotFound
    );
}
