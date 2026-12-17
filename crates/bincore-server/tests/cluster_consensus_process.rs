#![cfg(windows)]

use std::collections::HashSet;
use std::fs;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bincore_server::{request_server_control, ServerControlRequest};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{
    TcpListener as AsyncTcpListener, TcpStream as AsyncTcpStream,
};
use tokio::sync::watch;
use tokio::time::{sleep, timeout, Instant};

const KEY_HEX: &str =
    "8d0f6a56b0e8f1564dcbc7a0ae5e82dd59c98c37a5975755cf8b902c9d918f64";

struct TempCluster {
    root: PathBuf,
}

impl TempCluster {
    fn new(name: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "bincore-cluster-process-{}-{name}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }
}

impl Drop for TempCluster {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct ProcessNode {
    child: Option<Child>,
    config: PathBuf,
    pipe: String,
    state_file: PathBuf,
}

impl ProcessNode {
    fn spawn(
        root: &Path,
        name: &str,
        listen: SocketAddr,
        peers: &[SocketAddr],
    ) -> Self {
        Self::spawn_routed(root, name, listen, listen, peers)
    }

    fn spawn_routed(
        root: &Path,
        name: &str,
        listen: SocketAddr,
        advertise: SocketAddr,
        peers: &[SocketAddr],
    ) -> Self {
        let config = root.join(format!("{name}.conf"));
        let key_file = root.join("cluster.key");
        let state_file = root.join(format!("{name}.consensus"));
        if !key_file.exists() {
            fs::write(&key_file, format!("{KEY_HEX}\n")).unwrap();
        }
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let pipe = format!(
            r"\\.\pipe\bincore-cluster-test-{}-{name}-{nonce}",
            std::process::id()
        );
        let udp = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let peer_list = peers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        fs::write(
            &config,
            format!(
                "[server]\n\
                 listen = {udp}\n\
                 \n\
                 [control]\n\
                 pipe = {pipe}\n\
                 \n\
                 [cluster]\n\
                 listen = {listen}\n\
                 advertise = {advertise}\n\
                 peers = {peer_list}\n\
                 key-file = {}\n\
                 consensus-state-file = {}\n\
                 sync-interval-secs = 1\n\
                 election-timeout-min-ms = 180\n\
                 election-timeout-max-ms = 360\n\
                 heartbeat-interval-ms = 50\n",
                key_file.display(),
                state_file.display(),
            ),
        )
        .unwrap();
        let log = fs::File::create(root.join(format!("{name}.log"))).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_bincored"))
            .arg("--config")
            .arg(&config)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap();
        Self {
            child: Some(child),
            config,
            pipe,
            state_file,
        }
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn restart(&mut self) {
        self.stop();
        let log_path = self
            .config
            .with_extension("restart.log");
        let log = fs::File::create(&log_path).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_bincored"))
            .arg("--config")
            .arg(&self.config)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap();
        self.child = Some(child);
    }
}

impl Drop for ProcessNode {
    fn drop(&mut self) {
        self.stop();
    }
}

struct PartitionState {
    blocked: RwLock<HashSet<[u8; 16]>>,
    changes: watch::Sender<u64>,
}

impl PartitionState {
    fn new() -> Self {
        let (changes, _) = watch::channel(0);
        Self {
            blocked: RwLock::new(HashSet::new()),
            changes,
        }
    }

    fn set(&self, node_id: [u8; 16], blocked: bool) {
        let mut guard = self
            .blocked
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if blocked {
            guard.insert(node_id);
        } else {
            guard.remove(&node_id);
        }
        let generation = self.changes.borrow().wrapping_add(1);
        let _ = self.changes.send(generation);
    }

    fn is_blocked(&self, source: [u8; 16], destination: [u8; 16]) -> bool {
        let guard = self
            .blocked
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.contains(&source) || guard.contains(&destination)
    }
}

struct FaultProxy {
    address: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl FaultProxy {
    async fn start(
        backend: SocketAddr,
        key: &[u8; 32],
        state: Arc<PartitionState>,
    ) -> Self {
        let listener =
            AsyncTcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let destination_id = derive_node_id(key, address);
        let task = tokio::spawn(async move {
            loop {
                let Ok((client, _)) = listener.accept().await else {
                    return;
                };
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    proxy_cluster_connection(
                        client,
                        backend,
                        destination_id,
                        state,
                    )
                    .await;
                });
            }
        });
        Self { address, task }
    }
}

impl Drop for FaultProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn proxy_cluster_connection(
    mut client: AsyncTcpStream,
    backend: SocketAddr,
    destination_id: [u8; 16],
    state: Arc<PartitionState>,
) {
    let Ok(mut server) = AsyncTcpStream::connect(backend).await else {
        return;
    };
    let mut challenge = [0u8; 37];
    if timeout(
        Duration::from_secs(2),
        server.read_exact(&mut challenge),
    )
    .await
    .is_err()
    {
        return;
    }
    if client.write_all(&challenge).await.is_err() {
        return;
    }
    let mut hello_header = [0u8; 21];
    if timeout(
        Duration::from_secs(2),
        client.read_exact(&mut hello_header),
    )
    .await
    .is_err()
    {
        return;
    }
    if hello_header[..4] != *b"BCCH" || hello_header[4] < 2 {
        return;
    }
    let mut source_id = [0u8; 16];
    source_id.copy_from_slice(&hello_header[5..21]);
    let mut changes = state.changes.subscribe();
    if state.is_blocked(source_id, destination_id) {
        return;
    }
    if server.write_all(&hello_header).await.is_err() {
        return;
    }
    let (mut client_read, mut client_write) = client.into_split();
    let (mut server_read, mut server_write) = server.into_split();
    let mut client_buffer = [0u8; 16 * 1024];
    let mut server_buffer = [0u8; 16 * 1024];
    loop {
        if state.is_blocked(source_id, destination_id) {
            return;
        }
        tokio::select! {
            changed = changes.changed() => {
                if changed.is_err()
                    || state.is_blocked(source_id, destination_id)
                {
                    return;
                }
            }
            read = client_read.read(&mut client_buffer) => {
                match read {
                    Ok(0) | Err(_) => return,
                    Ok(count) => {
                        if server_write
                            .write_all(&client_buffer[..count])
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            }
            read = server_read.read(&mut server_buffer) => {
                match read {
                    Ok(0) | Err(_) => return,
                    Ok(count) => {
                        if client_write
                            .write_all(&server_buffer[..count])
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            }
        }
    }
}

fn reserve_cluster_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

fn cluster_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(
            &KEY_HEX[index * 2..index * 2 + 2],
            16,
        )
        .unwrap();
    }
    key
}

fn derive_node_id(key: &[u8; 32], advertise: SocketAddr) -> [u8; 16] {
    let mut encoded = Vec::with_capacity(7);
    let SocketAddr::V4(address) = advertise else {
        panic!("test cluster uses IPv4 addresses");
    };
    encoded.push(4);
    encoded.extend_from_slice(&address.ip().octets());
    encoded.extend_from_slice(&address.port().to_be_bytes());
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(b"bincore-cluster-node-id-v1");
    hasher.update(&encoded);
    let hash = hasher.finalize();
    let mut node_id = [0u8; 16];
    node_id.copy_from_slice(&hash.as_bytes()[..16]);
    node_id
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}

fn status_field(status: &str, key: &str) -> String {
    status
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            (name == key).then(|| value.trim().to_string())
        })
        .unwrap_or_else(|| panic!("missing {key} in status:\n{status}"))
}

async fn node_status(node: &ProcessNode) -> Option<String> {
    timeout(
        Duration::from_secs(1),
        request_server_control(&node.pipe, ServerControlRequest::Status),
    )
    .await
    .ok()
    .and_then(Result::ok)
}

async fn wait_for_leader(nodes: &[&ProcessNode]) -> (String, u64, Vec<String>) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let mut statuses = Vec::with_capacity(nodes.len());
        for node in nodes {
            if let Some(status) = node_status(node).await {
                statuses.push(status);
            }
        }
        if statuses.len() == nodes.len() {
            let leaders: Vec<&String> = statuses
                .iter()
                .filter(|status| {
                    status_field(status, "cluster-consensus-role") == "leader"
                })
                .collect();
            if leaders.len() == 1 {
                let leader_id = status_field(
                    leaders[0],
                    "cluster-consensus-node-id",
                );
                let converged = statuses.iter().all(|status| {
                    status_field(status, "cluster-consensus-leader")
                        == leader_id
                        && status_field(
                            status,
                            "cluster-consensus-role",
                        ) == if std::ptr::eq(status, leaders[0]) {
                            "leader"
                        } else {
                            "follower"
                        }
                });
                if converged {
                    let term = status_field(
                        leaders[0],
                        "cluster-consensus-term",
                    )
                    .parse()
                    .unwrap();
                    let node_ids = statuses
                        .iter()
                        .map(|status| {
                            status_field(
                                status,
                                "cluster-consensus-node-id",
                            )
                        })
                        .collect();
                    return (leader_id, term, node_ids);
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "cluster processes did not elect one leader"
        );
        sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bincored_processes_fail_over_leader_and_resume_persisted_raft_state() {
    let temp = TempCluster::new("failover");
    let addresses = [
        reserve_cluster_addr(),
        reserve_cluster_addr(),
        reserve_cluster_addr(),
    ];
    let mut nodes = Vec::new();
    for (index, address) in addresses.iter().copied().enumerate() {
        let peers = addresses
            .iter()
            .copied()
            .filter(|peer| *peer != address)
            .collect::<Vec<_>>();
        nodes.push(ProcessNode::spawn(
            &temp.root,
            &format!("node-{index}"),
            address,
            &peers,
        ));
    }
    let (first_leader, first_term, persistent_ids) = {
        let refs = nodes.iter().collect::<Vec<_>>();
        wait_for_leader(&refs).await
    };
    let leader_index = persistent_ids
        .iter()
        .position(|node_id| node_id == &first_leader)
        .unwrap();
    let state_before = fs::read(&nodes[leader_index].state_file).unwrap();
    assert!(!state_before.is_empty());

    nodes[leader_index].stop();
    let survivors = nodes
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != leader_index)
        .map(|(_, node)| node)
        .collect::<Vec<_>>();
    let (second_leader, second_term, _) =
        wait_for_leader(&survivors).await;
    assert_ne!(second_leader, first_leader);
    assert!(second_term > first_term);

    nodes[leader_index].restart();
    let all = nodes.iter().collect::<Vec<_>>();
    let (leader_after_rejoin, _, rejoined_ids) =
        wait_for_leader(&all).await;
    assert_eq!(leader_after_rejoin, second_leader);
    assert_eq!(rejoined_ids, persistent_ids);
    let status = node_status(&nodes[leader_index]).await.unwrap();
    assert_eq!(
        status_field(&status, "cluster-consensus-node-id"),
        first_leader
    );
    let replayed = fs::read(&nodes[leader_index].state_file).unwrap();
    assert!(!replayed.is_empty());
    for node in &mut nodes {
        node.stop();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn partitioned_follower_stays_behind_and_catches_up_after_network_heals() {
    let temp = TempCluster::new("partition");
    let key = cluster_key();
    let backends = [
        reserve_cluster_addr(),
        reserve_cluster_addr(),
        reserve_cluster_addr(),
    ];
    let partition = Arc::new(PartitionState::new());
    let mut proxies = Vec::new();
    for backend in backends {
        proxies.push(
            FaultProxy::start(backend, &key, Arc::clone(&partition))
                .await,
        );
    }
    let addresses = proxies
        .iter()
        .map(|proxy| proxy.address)
        .collect::<Vec<_>>();
    let expected_ids = addresses
        .iter()
        .map(|address| derive_node_id(&key, *address))
        .collect::<Vec<_>>();
    let expected_id_text = expected_ids
        .iter()
        .map(|node_id| hex(node_id))
        .collect::<Vec<_>>();
    let mut nodes = Vec::new();
    for (index, backend) in backends.iter().copied().enumerate() {
        let peers = addresses
            .iter()
            .copied()
            .enumerate()
            .filter(|(other, _)| *other != index)
            .map(|(_, address)| address)
            .collect::<Vec<_>>();
        nodes.push(ProcessNode::spawn_routed(
            &temp.root,
            &format!("partition-{index}"),
            backend,
            addresses[index],
            &peers,
        ));
    }
    let (first_leader, _, persistent_ids) = {
        let refs = nodes.iter().collect::<Vec<_>>();
        wait_for_leader(&refs).await
    };
    assert_eq!(persistent_ids, expected_id_text);
    let isolated_index = expected_id_text
        .iter()
        .position(|node_id| node_id != &first_leader)
        .unwrap();
    let isolated_id = persistent_ids[isolated_index].clone();
    let active_indices = (0..3)
        .filter(|index| *index != isolated_index)
        .collect::<Vec<_>>();

    partition.set(expected_ids[isolated_index], true);
    let active = [
        &nodes[active_indices[0]],
        &nodes[active_indices[1]],
    ];
    let (active_leader, _, _) = wait_for_leader(&active).await;
    sleep(Duration::from_millis(200)).await;
    let leader_before = node_status(&nodes[active_leader_index(
        &persistent_ids,
        &active_leader,
    )])
    .await
    .unwrap();
    let isolated_before =
        node_status(&nodes[isolated_index]).await.unwrap();
    assert_ne!(
        status_field(&isolated_before, "cluster-consensus-role"),
        "leader"
    );
    let baseline_commit = status_field(
        &leader_before,
        "cluster-consensus-commit-index",
    )
    .parse::<u64>()
    .unwrap();
    let isolated_commit = status_field(
        &isolated_before,
        "cluster-consensus-commit-index",
    )
    .parse::<u64>()
    .unwrap();

    let new_backend = reserve_cluster_addr();
    let new_proxy =
        FaultProxy::start(new_backend, &key, Arc::clone(&partition)).await;
    let peer = proxies[active_leader_index(
        &persistent_ids,
        &active_leader,
    )]
    .address;
    let mut new_node = ProcessNode::spawn_routed(
        &temp.root,
        "partition-joined",
        new_backend,
        new_proxy.address,
        &[peer],
    );

    let active_with_join =
        [active[0], active[1], &new_node];
    let deadline = Instant::now() + Duration::from_secs(15);
    let (committed_leader, committed_index) = loop {
        let mut snapshots = Vec::new();
        for node in active_with_join {
            snapshots.push(node_status(node).await);
        }
        if snapshots.iter().any(Option::is_none) {
            assert!(
                Instant::now() < deadline,
                "joining node control endpoint did not become ready"
            );
            sleep(Duration::from_millis(50)).await;
            continue;
        }
        let snapshots = snapshots
            .into_iter()
            .map(Option::unwrap)
            .collect::<Vec<_>>();
        let leaders = snapshots
            .iter()
            .filter(|status| {
                status_field(status, "cluster-consensus-role") == "leader"
            })
            .collect::<Vec<_>>();
        if leaders.len() == 1 {
            let leader_id = status_field(
                leaders[0],
                "cluster-consensus-node-id",
            );
            let converged = snapshots.iter().all(|status| {
                status_field(status, "cluster-consensus-leader")
                    == leader_id
            });
            let commit = status_field(
                leaders[0],
                "cluster-consensus-commit-index",
            )
            .parse::<u64>()
            .unwrap();
            let members = status_field(
                leaders[0],
                "cluster-consensus-members",
            )
            .parse::<usize>()
            .unwrap();
            if converged && commit > baseline_commit && members == 4 {
                break (leader_id, commit);
            }
        }
        assert!(
            Instant::now() < deadline,
            "joining node was not committed while follower was partitioned"
        );
        sleep(Duration::from_millis(50)).await;
    };
    let isolated_during_partition =
        node_status(&nodes[isolated_index]).await.unwrap();
    assert_ne!(
        status_field(
            &isolated_during_partition,
            "cluster-consensus-role"
        ),
        "leader"
    );
    assert_eq!(
        status_field(
            &isolated_during_partition,
            "cluster-consensus-commit-index"
        )
        .parse::<u64>()
        .unwrap(),
        isolated_commit,
        "partitioned follower observed a majority commit"
    );
    assert_ne!(committed_leader, isolated_id);

    partition.set(expected_ids[isolated_index], false);
    let all = [
        &nodes[0], &nodes[1], &nodes[2], &new_node,
    ];
    let (_, _, all_ids) = wait_for_leader(&all).await;
    assert_eq!(all_ids[..3], expected_id_text);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mut statuses = Vec::new();
        for node in all {
            statuses.push(node_status(node).await);
        }
        if statuses.iter().any(Option::is_none) {
            assert!(
                Instant::now() < deadline,
                "node control endpoint unavailable after heal"
            );
            sleep(Duration::from_millis(50)).await;
            continue;
        }
        let statuses = statuses
            .into_iter()
            .map(Option::unwrap)
            .collect::<Vec<_>>();
        let leader_id = status_field(
            statuses
                .iter()
                .find(|status| {
                    status_field(status, "cluster-consensus-role")
                        == "leader"
                })
                .expect("one leader after heal"),
            "cluster-consensus-node-id",
        );
        let converged = statuses.iter().all(|status| {
            status_field(status, "cluster-consensus-leader")
                == leader_id
                && status_field(
                    status,
                    "cluster-consensus-commit-index",
                )
                .parse::<u64>()
                .unwrap()
                    >= committed_index
                && status_field(
                    status,
                    "cluster-consensus-members",
                ) == "4"
        });
        if converged {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "partitioned follower did not catch up after heal: {statuses:?}"
        );
        sleep(Duration::from_millis(50)).await;
    }

    new_node.stop();
    for node in &mut nodes {
        node.stop();
    }
}

fn active_leader_index(
    persistent_ids: &[String],
    leader_id: &str,
) -> usize {
    persistent_ids
        .iter()
        .position(|node_id| node_id == leader_id)
        .unwrap()
}
