use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bincore_server::{
    run_server_with_relays_and_cluster, ClusterConsensusSettings,
    ClusterEndpoint, ClusterSettings, ServerConfig, ServerControl,
    ServerSnapshot,
};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout, Instant};

fn reserve_addr() -> SocketAddr {
    let listener =
        std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

fn state_file(name: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "bincore-cluster-consensus-{}-{name}-{nonce}.state",
        std::process::id()
    ))
}

async fn spawn_node(
    addr: SocketAddr,
    peers: Vec<SocketAddr>,
    key: [u8; 32],
    path: PathBuf,
) -> (mpsc::Sender<ServerControl>, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let cluster = ClusterEndpoint::bind_with_consensus(
        ClusterSettings {
            listen: Some(addr),
            peers,
            key,
            sync_interval: Duration::from_millis(250),
            batch_records: 16,
            relay_hop_limit: 3,
        },
        Some(ClusterConsensusSettings {
            advertise: addr,
            state_file: path,
            election_timeout_min_ms: 180,
            election_timeout_max_ms: 360,
            heartbeat_interval_ms: 50,
        }),
    )
    .await
    .unwrap();
    let (control_tx, control_rx) = mpsc::channel(16);
    let task = tokio::spawn(run_server_with_relays_and_cluster(
        socket,
        ServerConfig::default(),
        None,
        None,
        Some(cluster),
        control_rx,
    ));
    (control_tx, task)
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

async fn wait_for_leader(
    controls: &[&mpsc::Sender<ServerControl>],
) -> (Vec<ServerSnapshot>, String) {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let mut snapshots = Vec::with_capacity(controls.len());
        for control in controls {
            snapshots.push(snapshot(control).await);
        }
        let leaders: Vec<&ServerSnapshot> = snapshots
            .iter()
            .filter(|snapshot| {
                snapshot.cluster_consensus_enabled
                    && snapshot.cluster_consensus_role == "leader"
            })
            .collect();
        if leaders.len() == 1 {
            let leader = leaders[0];
            if snapshots.iter().all(|snapshot| {
                snapshot.cluster_consensus_role != "leader"
                    || snapshot.cluster_consensus_node_id
                        == leader.cluster_consensus_node_id
            }) && snapshots.iter().all(|snapshot| {
                snapshot.cluster_consensus_leader_id
                    == leader.cluster_consensus_node_id
            }) {
                let leader_id =
                    leader.cluster_consensus_node_id.clone();
                return (
                    snapshots,
                    leader_id,
                );
            }
        }
        assert!(
            Instant::now() < deadline,
            "cluster consensus did not converge: {snapshots:?}"
        );
        sleep(Duration::from_millis(30)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_nodes_elect_leader_and_fail_over_when_leader_stops() {
    let addresses = [reserve_addr(), reserve_addr(), reserve_addr()];
    let key = [0x5cu8; 32];
    let mut controls = Vec::new();
    let mut tasks = Vec::new();
    for (index, address) in addresses.iter().copied().enumerate() {
        let peers = addresses
            .iter()
            .copied()
            .enumerate()
            .filter(|(other, _)| *other != index)
            .map(|(_, address)| address)
            .collect();
        let (control, task) = spawn_node(
            address,
            peers,
            key,
            state_file(&format!("node-{index}")),
        )
        .await;
        controls.push(control);
        tasks.push(task);
    }
    let control_refs: Vec<&mpsc::Sender<ServerControl>> =
        controls.iter().collect();
    let (snapshots, first_leader) =
        wait_for_leader(&control_refs).await;
    let leader_index = snapshots
        .iter()
        .position(|snapshot| {
            snapshot.cluster_consensus_node_id == first_leader
        })
        .unwrap();
    let first_term = snapshots[leader_index].cluster_consensus_term;
    assert!(first_term >= 1);
    assert_eq!(
        snapshots[0].cluster_consensus_members,
        3,
        "all nodes should start with three voting members"
    );

    tasks[leader_index].abort();
    let remaining: Vec<&mpsc::Sender<ServerControl>> = controls
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != leader_index)
        .map(|(_, control)| control)
        .collect();
    let (snapshots, second_leader) =
        wait_for_leader(&remaining).await;
    assert_ne!(second_leader, first_leader);
    assert!(snapshots
        .iter()
        .all(|snapshot| snapshot.cluster_consensus_term > first_term));
    for (index, task) in tasks.iter().enumerate() {
        if index != leader_index {
            task.abort();
        }
    };
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discovered_member_joins_raft_and_preserves_quorum() {
    let addresses = [reserve_addr(), reserve_addr(), reserve_addr()];
    let key = [0x6du8; 32];
    let (control_a, task_a) = spawn_node(
        addresses[0],
        vec![addresses[1]],
        key,
        state_file("discover-a"),
    )
    .await;
    let (control_b, task_b) = spawn_node(
        addresses[1],
        vec![addresses[0]],
        key,
        state_file("discover-b"),
    )
    .await;
    let (control_c, task_c) = spawn_node(
        addresses[2],
        vec![addresses[0]],
        key,
        state_file("discover-c"),
    )
    .await;
    let controls = [control_a, control_b, control_c];
    let control_refs: Vec<&mpsc::Sender<ServerControl>> =
        controls.iter().collect();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mut snapshots = Vec::new();
        for control in &control_refs {
            snapshots.push(snapshot(control).await);
        }
        if snapshots.iter().all(|snapshot| {
            snapshot.cluster_consensus_members == 3
                && snapshot.cluster_consensus_discovered >= 3
        }) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "member discovery did not converge: {snapshots:?}"
        );
        sleep(Duration::from_millis(40)).await;
    }
    let (snapshots, leader_id) =
        wait_for_leader(&control_refs).await;
    let leader_index = snapshots
        .iter()
        .position(|snapshot| {
            snapshot.cluster_consensus_node_id == leader_id
        })
        .unwrap();
    let tasks = [task_a, task_b, task_c];
    tasks[leader_index].abort();
    let remaining: Vec<&mpsc::Sender<ServerControl>> = controls
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != leader_index)
        .map(|(_, control)| control)
        .collect();
    let (snapshots, new_leader) =
        wait_for_leader(&remaining).await;
    assert_ne!(new_leader, leader_id);
    assert!(snapshots
        .iter()
        .all(|snapshot| snapshot.cluster_consensus_members == 3));
    for (index, task) in tasks.iter().enumerate() {
        if index != leader_index {
            task.abort();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn isolated_node_rejoins_and_catches_up_after_recovery() {
    let addresses = [reserve_addr(), reserve_addr(), reserve_addr()];
    let key = [0x7eu8; 32];
    let paths = [
        state_file("rejoin-a"),
        state_file("rejoin-b"),
        state_file("rejoin-c"),
    ];
    let mut controls = Vec::new();
    let mut tasks = Vec::new();
    for (index, address) in addresses.iter().copied().enumerate() {
        let peers = addresses
            .iter()
            .copied()
            .enumerate()
            .filter(|(other, _)| *other != index)
            .map(|(_, address)| address)
            .collect();
        let (control, task) = spawn_node(
            address,
            peers,
            key,
            paths[index].clone(),
        )
        .await;
        controls.push(control);
        tasks.push(task);
    }
    let control_refs: Vec<&mpsc::Sender<ServerControl>> =
        controls.iter().collect();
    let (snapshots, first_leader) =
        wait_for_leader(&control_refs).await;
    let leader_index = snapshots
        .iter()
        .position(|snapshot| {
            snapshot.cluster_consensus_node_id == first_leader
        })
        .unwrap();
    let first_term = snapshots[leader_index].cluster_consensus_term;
    tasks[leader_index].abort();
    let remaining: Vec<&mpsc::Sender<ServerControl>> = controls
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != leader_index)
        .map(|(_, control)| control)
        .collect();
    let (snapshots, second_leader) =
        wait_for_leader(&remaining).await;
    let second_committed = snapshots[0].cluster_consensus_commit_index;
    assert!(snapshots
        .iter()
        .all(|snapshot| snapshot.cluster_consensus_term > first_term));

    let deadline = Instant::now() + Duration::from_secs(3);
    let (restarted_control, restarted_task) = loop {
        let peers = addresses
            .iter()
            .copied()
            .enumerate()
            .filter(|(other, _)| *other != leader_index)
            .map(|(_, address)| address)
            .collect();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cluster = ClusterEndpoint::bind_with_consensus(
            ClusterSettings {
                listen: Some(addresses[leader_index]),
                peers,
                key,
                sync_interval: Duration::from_millis(250),
                batch_records: 16,
                relay_hop_limit: 3,
            },
            Some(ClusterConsensusSettings {
                advertise: addresses[leader_index],
                state_file: paths[leader_index].clone(),
                election_timeout_min_ms: 180,
                election_timeout_max_ms: 360,
                heartbeat_interval_ms: 50,
            }),
        )
        .await;
        match cluster {
            Ok(cluster) => {
                let (control_tx, control_rx) = mpsc::channel(16);
                let task = tokio::spawn(
                    run_server_with_relays_and_cluster(
                        socket,
                        ServerConfig::default(),
                        None,
                        None,
                        Some(cluster),
                        control_rx,
                    ),
                );
                break (control_tx, task);
            }
            Err(_) if Instant::now() < deadline => {
                sleep(Duration::from_millis(50)).await;
            }
            Err(error) => panic!("cannot restart node: {error}"),
        }
    };
    let all_controls = [&controls[0], &controls[1], &controls[2]];
    let mut final_controls: Vec<&mpsc::Sender<ServerControl>> =
        Vec::with_capacity(3);
    for (index, control) in all_controls.iter().enumerate() {
        if index == leader_index {
            final_controls.push(&restarted_control);
        } else {
            final_controls.push(control);
        }
    }
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let mut snapshots = Vec::new();
        for control in &final_controls {
            snapshots.push(snapshot(control).await);
        }
        let leader_committed = snapshots
            .iter()
            .find(|snapshot| {
                snapshot.cluster_consensus_role == "leader"
            })
            .map(|snapshot| snapshot.cluster_consensus_commit_index)
            .unwrap_or(0);
        if snapshots.iter().all(|snapshot| {
            snapshot.cluster_consensus_leader_id == second_leader
        }) && snapshots.iter().all(|snapshot| {
            snapshot.cluster_consensus_commit_index
                >= second_committed.max(leader_committed)
        }) && snapshots
            .iter()
            .all(|snapshot| {
                snapshot.cluster_consensus_term > first_term
            })
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "restarted node did not rejoin: {snapshots:?}"
        );
        sleep(Duration::from_millis(40)).await;
    }
    restarted_task.abort();
    for (index, task) in tasks.iter().enumerate() {
        if index != leader_index {
            task.abort();
        }
    }
}
