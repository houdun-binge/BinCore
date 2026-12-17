use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bincore_server::{
    run_server_with_runtime_state, RelayPolicyState, RelayTrafficPolicy,
    ServerConfig, ServerControl, ServerRevocationStore, ServerSnapshot,
};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};

fn temp_dir(name: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "bincore-relay-policy-runtime-{name}-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn server_config() -> ServerConfig {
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
    }
}

async fn snapshot(control: &mpsc::Sender<ServerControl>) -> ServerSnapshot {
    let (reply, response) = oneshot::channel();
    control.send(ServerControl::Snapshot(reply)).await.unwrap();
    response.await.unwrap()
}

async fn shutdown(
    control: mpsc::Sender<ServerControl>,
    task: tokio::task::JoinHandle<()>,
) {
    let (proceed, wait) = oneshot::channel();
    control
        .send(ServerControl::Shutdown { proceed: wait })
        .await
        .unwrap();
    proceed.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .expect("server should stop")
        .unwrap();
}

async fn start_server(
    state: RelayPolicyState,
) -> (
    mpsc::Sender<ServerControl>,
    tokio::task::JoinHandle<()>,
) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (control, commands) = mpsc::channel(16);
    let task = tokio::spawn(run_server_with_runtime_state(
        socket,
        server_config(),
        None,
        None,
        None,
        None,
        None,
        ServerRevocationStore::disabled(),
        None,
        Some(state),
        commands,
    ));
    (control, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_policy_persists_and_overrides_restart_defaults() {
    let dir = temp_dir("persist");
    let path = dir.join("relay-policy.state");
    let state = RelayPolicyState::open(&path).unwrap();
    let (control, task) = start_server(state).await;
    let policy = RelayTrafficPolicy {
        rate_limit_kbps: 4_000,
        rate_limit_per_node_kbps: 800,
        rate_limit_per_network_kbps: 1_600,
        queue_enabled: true,
    };
    let (reply, response) = oneshot::channel();
    control
        .send(ServerControl::UpdateRelayPolicy {
            policy,
            reply,
        })
        .await
        .unwrap();
    response.await.unwrap().unwrap();
    let current = snapshot(&control).await;
    assert_eq!(current.relay_traffic.rate_limit_kbps, 4_000);
    assert_eq!(current.relay_traffic.rate_limit_per_node_kbps, 800);
    assert_eq!(current.relay_traffic.rate_limit_per_network_kbps, 1_600);
    assert!(current.relay_traffic.queue_enabled);
    assert_eq!(current.relay_traffic.policy_revision, 1);
    shutdown(control, task).await;

    let restored = RelayPolicyState::open(&path).unwrap();
    assert_eq!(restored.policy(), Some(policy));
    let (control, task) = start_server(restored).await;
    let current = snapshot(&control).await;
    assert_eq!(current.relay_traffic.rate_limit_kbps, 4_000);
    assert_eq!(current.relay_traffic.rate_limit_per_node_kbps, 800);
    assert_eq!(current.relay_traffic.rate_limit_per_network_kbps, 1_600);
    assert!(current.relay_traffic.queue_enabled);
    assert_eq!(current.relay_traffic.policy_revision, 0);
    shutdown(control, task).await;
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_policy_persistence_keeps_the_live_policy_unchanged() {
    let dir = temp_dir("failure");
    let path = dir.join("missing").join("relay-policy.state");
    let state = RelayPolicyState::open(&path).unwrap();
    let (control, task) = start_server(state).await;
    let policy = RelayTrafficPolicy {
        rate_limit_kbps: 4_000,
        rate_limit_per_node_kbps: 800,
        rate_limit_per_network_kbps: 1_600,
        queue_enabled: true,
    };
    let (reply, response) = oneshot::channel();
    control
        .send(ServerControl::UpdateRelayPolicy {
            policy,
            reply,
        })
        .await
        .unwrap();
    let error = response.await.unwrap().unwrap_err();
    assert!(
        error.contains("cannot write relay policy state file"),
        "{error}"
    );
    let current = snapshot(&control).await;
    assert_eq!(current.relay_traffic.rate_limit_kbps, 0);
    assert_eq!(current.relay_traffic.rate_limit_per_node_kbps, 0);
    assert_eq!(current.relay_traffic.rate_limit_per_network_kbps, 0);
    assert!(!current.relay_traffic.queue_enabled);
    assert_eq!(current.relay_traffic.policy_revision, 0);
    assert!(!path.exists());
    shutdown(control, task).await;
    std::fs::remove_dir_all(dir).unwrap();
}
