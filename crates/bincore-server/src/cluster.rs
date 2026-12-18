use std::collections::{BTreeSet, HashMap};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant as StdInstant;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use blake3::Hasher;
use bytes::Bytes;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
#[cfg(test)]
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use bincore_consensus::{
    ConsensusConfig, FileRaftStorage, RaftAction, RaftMessage, RaftNode,
    RaftStorage, Role, ServerId as ConsensusServerId, MAX_RAFT_MEMBERS,
};
use rand::RngCore;
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{broadcast, mpsc, oneshot, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use zeroize::{Zeroize, Zeroizing};

use crate::registry::{
    ReplicaRecord, RegistryCursor, MAX_REPLICA_PAGE,
};
use crate::AdmissionLimiter;
use crate::ServerError;

const CLUSTER_HANDSHAKE_MAGIC: [u8; 4] = *b"BCCH";
const CLUSTER_FRAME_MAGIC: [u8; 4] = *b"BCSY";
const CLUSTER_WIRE_VERSION_V1: u8 = 1;
const CLUSTER_WIRE_VERSION_V2: u8 = 2;
const CLUSTER_WIRE_VERSION_V3: u8 = 3;
const CLUSTER_WIRE_VERSION_V4: u8 = 4;
const CLUSTER_WIRE_VERSION: u8 = CLUSTER_WIRE_VERSION_V4;
const CLUSTER_HELLO_DOMAIN_V1: &[u8] =
    b"bincore-cluster-client-hello-v1";
const CLUSTER_SERVER_DOMAIN_V1: &[u8] =
    b"bincore-cluster-server-hello-v1";
const CLUSTER_C2S_DOMAIN_V1: &[u8] =
    b"bincore-cluster-c2s-key-v1";
const CLUSTER_S2C_DOMAIN_V1: &[u8] =
    b"bincore-cluster-s2c-key-v1";
const CLUSTER_FRAME_AAD_V1: &[u8] = b"bincore-cluster-frame-v1";
const CLUSTER_HELLO_DOMAIN_V2: &[u8] =
    b"bincore-cluster-client-hello-v2";
const CLUSTER_SERVER_DOMAIN_V2: &[u8] =
    b"bincore-cluster-server-hello-v2";
const CLUSTER_C2S_DOMAIN_V2: &[u8] =
    b"bincore-cluster-c2s-key-v2";
const CLUSTER_S2C_DOMAIN_V2: &[u8] =
    b"bincore-cluster-s2c-key-v2";
const CLUSTER_FRAME_AAD_V2: &[u8] = b"bincore-cluster-frame-v2";
const CLUSTER_TIMESTAMP_WINDOW_SECS: u64 = 300;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(6);
const MESSAGE_TIMEOUT: Duration = Duration::from_secs(20);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CLUSTER_FRAME_LEN: usize = 4 * 1024 * 1024;
const CLUSTER_FRAME_TAG_LEN: usize = 16;
const MAX_CLUSTER_BATCH_RECORDS: usize = MAX_REPLICA_PAGE;
const MAX_CLUSTER_PEERS: usize = 64;
const MAX_CLUSTER_CONNECTIONS: usize = 64;
const MAX_SYNC_PAGES: usize = 8_192;
const MAX_CLUSTER_RELAY_ENVELOPE: usize = 256 * 1024;
const MAX_CLUSTER_REVOCATION_LISTS: usize = 256;
const MAX_CLUSTER_REVOCATION_BYTES: usize = 2 * 1024 * 1024;
const MAX_CLUSTER_RELAY_TTL: u8 = 8;
const CLUSTER_RELAY_BUS_CAPACITY: usize = 1_024;
const CLUSTER_RELAY_DEDUP_TTL: Duration = Duration::from_secs(30);
const MAX_CLUSTER_RELAY_DEDUP: usize = 65_536;
const CLUSTER_PEER_REACHABLE_TTL: Duration = Duration::from_secs(30);
const CLUSTER_RELAY_RETRY_INTERVAL: Duration = Duration::from_millis(250);
const CLUSTER_RELAY_ACK_TIMEOUT: Duration = Duration::from_millis(1_500);
const CLUSTER_RELAY_MAX_RETRIES: u8 = 2;
const CLUSTER_NODE_ID_DOMAIN: &[u8] =
    b"bincore-cluster-node-id-v1";
const CONSENSUS_TICK_INTERVAL: Duration = Duration::from_millis(20);
const CONSENSUS_OUTBOUND_CAPACITY: usize = 256;
const CONSENSUS_RECONNECT_INTERVAL: Duration = Duration::from_millis(100);
const CONSENSUS_DIRECTORY_SYNC_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Clone, Debug)]
pub struct ClusterConsensusSettings {
    pub advertise: SocketAddr,
    pub state_file: PathBuf,
    pub election_timeout_min_ms: u64,
    pub election_timeout_max_ms: u64,
    pub heartbeat_interval_ms: u64,
}

#[derive(Debug, Error)]
pub enum ClusterError {
    #[error("cluster io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid cluster protocol message: {0}")]
    Protocol(&'static str),
    #[error("cluster authentication failed")]
    Authentication,
    #[error("cluster peer clock is outside the allowed skew window")]
    TimestampSkew,
    #[error("cluster frame exceeds the size limit")]
    FrameTooLarge,
    #[error("cluster registry operation failed: {0}")]
    Registry(#[from] ServerError),
    #[error("cluster revocation operation failed: {0}")]
    Revocation(String),
    #[error("cluster kernel request channel is closed")]
    KernelClosed,
}

#[derive(Clone)]
pub struct ClusterSettings {
    pub listen: Option<SocketAddr>,
    pub peers: Vec<SocketAddr>,
    pub key: [u8; 32],
    pub sync_interval: Duration,
    pub batch_records: usize,
    pub relay_hop_limit: u8,
}

impl Drop for ClusterSettings {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ClusterForwardPacket {
    pub origin: [u8; 16],
    pub id: u64,
    pub ttl: u8,
    pub target: Option<[u8; 16]>,
    pub exclude: Option<[u8; 16]>,
    pub network_id: [u8; 16],
    pub envelope: Bytes,
}

#[derive(Clone, Debug)]
struct ClusterForwardAck {
    origin: [u8; 16],
    id: u64,
    delivered: bool,
    exclude: Option<[u8; 16]>,
}

#[derive(Clone, Debug)]
enum ClusterRelayEvent {
    Packet(ClusterForwardPacket),
    Ack(ClusterForwardAck),
}

#[derive(Clone)]
struct PendingRelay {
    network_id: [u8; 16],
    envelope: Bytes,
    target: Option<[u8; 16]>,
    current_id: u64,
    retries: u8,
    next_retry: StdInstant,
    deadline: StdInstant,
}

#[derive(Clone)]
pub(crate) struct ClusterRelayBus {
    sender: broadcast::Sender<ClusterRelayEvent>,
    server_id: [u8; 16],
    next_id: Arc<AtomicU64>,
    hop_limit: u8,
    metrics: Arc<ClusterMetrics>,
    reachable_peers: Arc<Mutex<HashMap<[u8; 16], StdInstant>>>,
    pending: Arc<Mutex<HashMap<u64, PendingRelay>>>,
}

impl ClusterRelayBus {
    fn new(hop_limit: u8, server_id: [u8; 16]) -> Self {
        let (sender, _) =
            broadcast::channel(CLUSTER_RELAY_BUS_CAPACITY);
        Self {
            sender,
            server_id,
            next_id: Arc::new(AtomicU64::new(1)),
            hop_limit: hop_limit.clamp(1, MAX_CLUSTER_RELAY_TTL),
            metrics: Arc::new(ClusterMetrics::default()),
            reachable_peers: Arc::new(Mutex::new(HashMap::new())),
            pending: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub(crate) fn forward(
        &self,
        network_id: [u8; 16],
        envelope: Bytes,
        target: Option<[u8; 16]>,
    ) -> bool {
        if !(16..=MAX_CLUSTER_RELAY_ENVELOPE).contains(&envelope.len()) {
            return false;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let packet = ClusterForwardPacket {
            origin: self.server_id,
            id,
            ttl: self.hop_limit,
            target,
            exclude: None,
            network_id,
            envelope,
        };
        let now = StdInstant::now();
        self.pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(
                id,
                PendingRelay {
                    network_id: packet.network_id,
                    envelope: packet.envelope.clone(),
                    target,
                    current_id: id,
                    retries: 0,
                    next_retry: now + CLUSTER_RELAY_RETRY_INTERVAL,
                    deadline: now + CLUSTER_RELAY_ACK_TIMEOUT,
                },
            );
        if self.publish_event(ClusterRelayEvent::Packet(packet)) {
            true
        } else {
            self.pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&id);
            false
        }
    }

    pub(crate) fn server_id(&self) -> [u8; 16] {
        self.server_id
    }

    fn observe_peer(&self, peer: [u8; 16]) {
        self.reachable_peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(peer, StdInstant::now());
    }

    fn forget_peer(&self, peer: [u8; 16]) {
        self.reachable_peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&peer);
    }

    fn peer_reachable(&self, peer: [u8; 16]) -> bool {
        let mut peers = self
            .reachable_peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = StdInstant::now();
        peers.retain(|_, seen| {
            now.saturating_duration_since(*seen)
                <= CLUSTER_PEER_REACHABLE_TTL
        });
        peers.contains_key(&peer)
    }

    fn publish_event(&self, event: ClusterRelayEvent) -> bool {
        let receivers = self.sender.receiver_count();
        if receivers == 0 {
            self.metrics
                .relay_failed_packets
                .fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if self.sender.send(event).is_err() {
            self.metrics
                .relay_failed_packets
                .fetch_add(1, Ordering::Relaxed);
            return false;
        }
        true
    }

    fn publish_ack(&self, ack: ClusterForwardAck) -> bool {
        self.publish_event(ClusterRelayEvent::Ack(ack))
    }

    fn complete_ack(&self, origin: [u8; 16], id: u64, delivered: bool) -> bool {
        if origin != self.server_id {
            return false;
        }
        let removed = {
            let mut pending = self
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let job = pending.iter().find_map(|(job, relay)| {
                (relay.current_id == id).then_some(*job)
            });
            job.and_then(|job| pending.remove(&job))
        };
        if let Some(relay) = removed {
            if delivered {
                self.metrics
                    .relay_acknowledged_packets
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                self.metrics
                    .relay_failed_packets
                    .fetch_add(1, Ordering::Relaxed);
            }
            drop(relay);
            true
        } else {
            false
        }
    }

    fn drive_pending_relays(&self) {
        self.drive_pending_relays_at(StdInstant::now());
    }

    fn drive_pending_relays_at(&self, now: StdInstant) {
        let mut retries = Vec::new();
        {
            let mut pending = self
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let expired: Vec<u64> = pending
                .iter()
                .filter(|(_, relay)| now >= relay.deadline)
                .map(|(job, _)| *job)
                .collect();
            for job in expired {
                pending.remove(&job);
                self.metrics
                    .relay_failed_packets
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .relay_ack_timeouts
                    .fetch_add(1, Ordering::Relaxed);
            }
            for relay in pending.values_mut() {
                if now < relay.next_retry
                    || relay.retries >= CLUSTER_RELAY_MAX_RETRIES
                {
                    continue;
                }
                let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                relay.current_id = id;
                relay.retries = relay.retries.saturating_add(1);
                relay.next_retry =
                    now + CLUSTER_RELAY_RETRY_INTERVAL;
                retries.push(ClusterForwardPacket {
                    origin: self.server_id,
                    id,
                    ttl: self.hop_limit,
                    target: relay.target,
                    exclude: None,
                    network_id: relay.network_id,
                    envelope: relay.envelope.clone(),
                });
                self.metrics
                    .relay_retried_packets
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        for packet in retries {
            self.publish_event(ClusterRelayEvent::Packet(packet));
        }
    }

    fn subscribe(&self) -> broadcast::Receiver<ClusterRelayEvent> {
        self.sender.subscribe()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClusterRuntimeStats {
    pub enabled: bool,
    pub peers: usize,
    pub sync_successes: u64,
    pub sync_failures: u64,
    pub imported_records: u64,
    pub exported_records: u64,
    pub relay_forwarded_packets: u64,
    pub relay_received_packets: u64,
    pub relay_delivered_packets: u64,
    pub relay_failed_packets: u64,
    pub relay_acknowledged_packets: u64,
    pub relay_retried_packets: u64,
    pub relay_ack_timeouts: u64,
    pub consensus_enabled: bool,
    pub consensus_term: u64,
    pub consensus_role: &'static str,
    pub consensus_node_id: [u8; 16],
    pub consensus_leader_id: [u8; 16],
    pub consensus_commit_index: u64,
    pub consensus_members: usize,
    pub consensus_discovered: usize,
}

#[derive(Clone, Copy, Debug)]
struct ConsensusView {
    enabled: bool,
    term: u64,
    role: &'static str,
    node_id: [u8; 16],
    leader_id: [u8; 16],
    commit_index: u64,
    members: usize,
    discovered: usize,
}

impl Default for ConsensusView {
    fn default() -> Self {
        Self {
            enabled: false,
            term: 0,
            role: "",
            node_id: [0u8; 16],
            leader_id: [0u8; 16],
            commit_index: 0,
            members: 0,
            discovered: 0,
        }
    }
}

type SharedConsensusView = Arc<Mutex<ConsensusView>>;

#[derive(Clone, Debug)]
enum ConsensusInboundEvent {
    Message {
        from: Option<[u8; 16]>,
        payload: Vec<u8>,
    },
    Announce {
        server_id: [u8; 16],
        advertise: SocketAddr,
    },
}

#[derive(Clone)]
struct ConsensusInbound {
    events: mpsc::Sender<ConsensusInboundEvent>,
    view: SharedConsensusView,
}

#[derive(Clone)]
struct ConsensusRoutes {
    routes: Arc<Mutex<HashMap<[u8; 16], mpsc::Sender<ClusterMessage>>>>,
}

impl ConsensusRoutes {
    fn new() -> Self {
        Self {
            routes: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn register(&self, server_id: [u8; 16], sender: mpsc::Sender<ClusterMessage>) {
        self.routes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(server_id, sender);
    }

    fn send_to(&self, server_id: [u8; 16], message: ClusterMessage) -> bool {
        let sender = self
            .routes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&server_id)
            .cloned();
        match sender {
            Some(sender) => sender.try_send(message).is_ok(),
            None => false,
        }
    }

    fn broadcast(&self, message: ClusterMessage) {
        let senders: Vec<mpsc::Sender<ClusterMessage>> = self
            .routes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .cloned()
            .collect();
        for sender in senders {
            let _ = sender.try_send(message.clone());
        }
    }
}

pub(crate) enum ClusterCommand {
    ExportPage {
        after: Option<RegistryCursor>,
        limit: usize,
        reply: oneshot::Sender<
            Result<(Vec<ReplicaRecord>, Option<RegistryCursor>), ServerError>,
        >,
    },
    ImportBatch {
        records: Vec<ReplicaRecord>,
        reply: oneshot::Sender<Result<u16, ServerError>>,
    },
    DeliverRelay {
        network_id: [u8; 16],
        envelope: Bytes,
        reply: oneshot::Sender<bool>,
    },
    ImportRevocations {
        lists: Vec<Vec<u8>>,
        reply: oneshot::Sender<Result<u16, String>>,
    },
    ExportRevocations {
        reply: oneshot::Sender<Vec<Vec<u8>>>,
    },
}

pub struct ClusterEndpoint {
    listener: Option<TcpListener>,
    settings: ClusterSettings,
    server_id: [u8; 16],
    consensus: Option<ClusterConsensusSettings>,
}

impl ClusterEndpoint {
    pub async fn bind(settings: ClusterSettings) -> Result<Self, String> {
        Self::bind_with_consensus(settings, None).await
    }

    pub async fn bind_with_consensus(
        mut settings: ClusterSettings,
        consensus: Option<ClusterConsensusSettings>,
    ) -> Result<Self, String> {
        if settings.sync_interval.is_zero() {
            return Err(
                "cluster sync interval must be greater than zero".to_string(),
            );
        }
        settings.batch_records =
            settings.batch_records.clamp(1, MAX_CLUSTER_BATCH_RECORDS);
        settings.peers.sort_unstable();
        settings.peers.dedup();
        if settings.peers.len() > MAX_CLUSTER_PEERS {
            return Err(format!(
                "at most {MAX_CLUSTER_PEERS} cluster peers are supported"
            ));
        }
        if settings.peers.iter().any(|peer| peer.port() == 0) {
            return Err(
                "cluster peer port must not be zero".to_string(),
            );
        }
        if settings.listen.is_none() && settings.peers.is_empty() {
            return Err(
                "cluster requires a listen address or at least one peer"
                    .to_string(),
            );
        }
        if !(1..=MAX_CLUSTER_RELAY_TTL).contains(&settings.relay_hop_limit) {
            return Err(format!(
                "cluster relay hop limit must be in 1..={MAX_CLUSTER_RELAY_TTL}"
            ));
        }
        let listener = match settings.listen {
            Some(listen) => Some(
                TcpListener::bind(listen)
                    .await
                    .map_err(|error| {
                        format!(
                            "cannot bind cluster sync listener {listen}: {error}"
                        )
                    })?,
            ),
            None => None,
        };
        let server_id = if let Some(consensus) = &consensus {
            validate_consensus_settings(consensus, &settings)?;
            let server_id = derive_cluster_node_id(
                &settings.key,
                consensus.advertise,
            );
            let mut storage =
                FileRaftStorage::new(&consensus.state_file);
            storage.load().map_err(|error| {
                format!(
                    "cannot load cluster consensus state {}: {error}",
                    consensus.state_file.display()
                )
            })?;
            server_id
        } else {
            let mut server_id = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut server_id);
            server_id
        };
        Ok(Self {
            listener,
            settings,
            server_id,
            consensus,
        })
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.listener
            .as_ref()
            .and_then(|listener| listener.local_addr().ok())
    }

    pub(crate) fn relay_bus(&self) -> ClusterRelayBus {
        ClusterRelayBus::new(
            self.settings.relay_hop_limit,
            self.server_id,
        )
    }

    pub(crate) fn start(
        self,
        commands: mpsc::Sender<ClusterCommand>,
        relay_bus: ClusterRelayBus,
        admission: Arc<AdmissionLimiter>,
    ) -> ClusterRuntime {
        let metrics = Arc::clone(&relay_bus.metrics);
        let relay_seen = Arc::new(Mutex::new(RelayDedup::default()));
        let mut tasks = Vec::new();
        let pending_bus = relay_bus.clone();
        tasks.push(tokio::spawn(async move {
            let mut ticker =
                tokio::time::interval(Duration::from_millis(100));
            ticker.set_missed_tick_behavior(
                tokio::time::MissedTickBehavior::Delay,
            );
            loop {
                ticker.tick().await;
                pending_bus.drive_pending_relays();
            }
        }));
        let consensus_inbound = self.consensus.as_ref().map(|consensus| {
            spawn_consensus_runtime(
                &self.settings,
                consensus,
                self.server_id,
                &mut tasks,
            )
        });
        let consensus_view = consensus_inbound
            .as_ref()
            .map(|inbound| Arc::clone(&inbound.view));
        if let Some(listener) = self.listener {
            let key = Zeroizing::new(self.settings.key);
            let metrics = Arc::clone(&metrics);
            let commands = commands.clone();
            let incoming_relay_bus = relay_bus.clone();
            let incoming_consensus = consensus_inbound.clone();
            tasks.push(tokio::spawn(async move {
                let permits = Arc::new(Semaphore::new(
                    MAX_CLUSTER_CONNECTIONS,
                ));
                loop {
                    let (stream, peer) = match listener.accept().await {
                        Ok(accepted) => accepted,
                        Err(_) => {
                            tokio::task::yield_now().await;
                            continue;
                        }
                    };
                    if !admission.allow_connection(peer.ip()) {
                        drop(stream);
                        continue;
                    }
                    let Ok(permit) = permits.clone().try_acquire_owned()
                    else {
                        drop(stream);
                        continue;
                    };
                    let key = key.clone();
                    let metrics = Arc::clone(&metrics);
                    let commands = commands.clone();
                    let relay_bus = incoming_relay_bus.clone();
                    let relay_seen = Arc::clone(&relay_seen);
                    let consensus = incoming_consensus.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = handle_inbound(
                            stream,
                            &key,
                            commands,
                            metrics,
                            relay_bus,
                            relay_seen,
                            consensus,
                        )
                        .await;
                    });
                }
            }));
        }
        for peer in &self.settings.peers {
            let peer = *peer;
            let key = Zeroizing::new(self.settings.key);
            let local_server_id = self.server_id;
            let interval = self.settings.sync_interval;
            let batch = self.settings.batch_records;
            let commands = commands.clone();
            let sync_metrics = Arc::clone(&metrics);
            let sync_bus = relay_bus.clone();
            let sync_key = key.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    match sync_with_peer(
                        peer,
                        &sync_key,
                        local_server_id,
                        batch,
                        commands.clone(),
                        sync_bus.clone(),
                    )
                    .await
                    {
                        Ok((imported, exported)) => {
                            sync_metrics
                                .sync_successes
                                .fetch_add(1, Ordering::Relaxed);
                            sync_metrics
                                .imported_records
                                .fetch_add(imported, Ordering::Relaxed);
                            sync_metrics
                                .exported_records
                                .fetch_add(exported, Ordering::Relaxed);
                        }
                        Err(_) => {
                            sync_metrics
                                .sync_failures
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    tokio::time::sleep(interval).await;
                }
            }));
            let relay_receiver = relay_bus.subscribe();
            let worker_metrics = Arc::clone(&metrics);
            let worker_bus = relay_bus.clone();
            tasks.push(tokio::spawn(async move {
                relay_worker(
                    peer,
                    &key,
                    local_server_id,
                    relay_receiver,
                    worker_metrics,
                    worker_bus,
                )
                .await;
            }));
        }
        ClusterRuntime {
            tasks,
            metrics,
            peer_count: self.settings.peers.len(),
            consensus_view,
        }
    }
}

pub(crate) struct ClusterRuntime {
    pub tasks: Vec<JoinHandle<()>>,
    metrics: Arc<ClusterMetrics>,
    peer_count: usize,
    consensus_view: Option<SharedConsensusView>,
}

impl ClusterRuntime {
    pub(crate) fn stats(&self) -> ClusterRuntimeStats {
        let consensus = self
            .consensus_view
            .as_ref()
            .map(|view| {
                *view
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
            })
            .unwrap_or_default();
        ClusterRuntimeStats {
            enabled: true,
            peers: self.peer_count,
            sync_successes: self
                .metrics
                .sync_successes
                .load(Ordering::Relaxed),
            sync_failures: self
                .metrics
                .sync_failures
                .load(Ordering::Relaxed),
            imported_records: self
                .metrics
                .imported_records
                .load(Ordering::Relaxed),
            exported_records: self
                .metrics
                .exported_records
                .load(Ordering::Relaxed),
            relay_forwarded_packets: self
                .metrics
                .relay_forwarded_packets
                .load(Ordering::Relaxed),
            relay_received_packets: self
                .metrics
                .relay_received_packets
                .load(Ordering::Relaxed),
            relay_delivered_packets: self
                .metrics
                .relay_delivered_packets
                .load(Ordering::Relaxed),
            relay_failed_packets: self
                .metrics
                .relay_failed_packets
                .load(Ordering::Relaxed),
            relay_acknowledged_packets: self
                .metrics
                .relay_acknowledged_packets
                .load(Ordering::Relaxed),
            relay_retried_packets: self
                .metrics
                .relay_retried_packets
                .load(Ordering::Relaxed),
            relay_ack_timeouts: self
                .metrics
                .relay_ack_timeouts
                .load(Ordering::Relaxed),
            consensus_enabled: consensus.enabled,
            consensus_term: consensus.term,
            consensus_role: consensus.role,
            consensus_node_id: consensus.node_id,
            consensus_leader_id: consensus.leader_id,
            consensus_commit_index: consensus.commit_index,
            consensus_members: consensus.members,
            consensus_discovered: consensus.discovered,
        }
    }
}

impl Drop for ClusterRuntime {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

fn spawn_consensus_runtime(
    settings: &ClusterSettings,
    consensus: &ClusterConsensusSettings,
    server_id: [u8; 16],
    tasks: &mut Vec<JoinHandle<()>>,
) -> ConsensusInbound {
    let view: SharedConsensusView =
        Arc::new(Mutex::new(ConsensusView::default()));
    let (events_tx, mut events_rx) =
        mpsc::channel(CONSENSUS_OUTBOUND_CAPACITY);
    let inbound = ConsensusInbound {
        events: events_tx.clone(),
        view: Arc::clone(&view),
    };
    let local_id = ConsensusServerId(server_id);
    let mut members = vec![local_id];
    let mut directory: HashMap<ConsensusServerId, SocketAddr> = HashMap::new();
    directory.insert(local_id, consensus.advertise);
    let mut initial_peers: Vec<([u8; 16], SocketAddr)> = Vec::new();
    for peer in &settings.peers {
        let peer_id = derive_cluster_node_id(&settings.key, *peer);
        let consensus_id = ConsensusServerId(peer_id);
        if !members.contains(&consensus_id) {
            members.push(consensus_id);
        }
        directory.insert(consensus_id, *peer);
        if !initial_peers.iter().any(|(id, _)| *id == peer_id) {
            initial_peers.push((peer_id, *peer));
        }
    }
    let mut config = ConsensusConfig::new(local_id, members);
    config.election_timeout_min = consensus.election_timeout_min_ms;
    config.election_timeout_max = consensus.election_timeout_max_ms;
    config.heartbeat_interval = consensus.heartbeat_interval_ms;
    let mut seed = Hasher::new_keyed(&settings.key);
    seed.update(b"bincore-cluster-raft-seed-v1");
    seed.update(&server_id);
    let digest = seed.finalize();
    let mut seed_bytes = [0u8; 8];
    seed_bytes.copy_from_slice(&digest.as_bytes()[..8]);
    config.seed = u64::from_be_bytes(seed_bytes).max(1);
    let storage = FileRaftStorage::new(&consensus.state_file);
    let node = match RaftNode::new(config, storage) {
        Ok(node) => node,
        Err(error) => {
            eprintln!(
                "bincored cluster consensus is disabled after initialization failure: {error}"
            );
            return inbound;
        }
    };
    let routes = ConsensusRoutes::new();
    let key = Zeroizing::new(settings.key);
    let local_advertise = consensus.advertise;
    let local_server_id = server_id;
    let actor_view = Arc::clone(&view);
    let actor_routes = routes.clone();
    let actor_events = events_tx.clone();
    tasks.push(tokio::spawn(async move {
        let mut node = node;
        let mut directory = directory;
        let mut desired: BTreeSet<ConsensusServerId> =
            node.members().into_iter().collect();
        let mut workers = tokio::task::JoinSet::new();
        let mut spawned_addresses: BTreeSet<SocketAddr> = BTreeSet::new();
        for (peer_id, address) in initial_peers {
            spawned_addresses.insert(address);
            workers.spawn(consensus_peer_worker(
                address,
                peer_id,
                server_id,
                local_advertise,
                key.clone(),
                actor_routes.clone(),
                actor_events.clone(),
            ));
        }
        update_consensus_view(&actor_view, &node, directory.len());
        let started = StdInstant::now();
        let mut last_directory_sync = started;
        let mut ticker = tokio::time::interval(CONSENSUS_TICK_INTERVAL);
        ticker
            .set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let now = started.elapsed().as_millis() as u64;
                    if let Ok(actions) = node.tick(now) {
                        dispatch_raft_actions(actions, &actor_routes);
                    }
                    maybe_propose_membership(
                        &mut node,
                        &desired,
                        &actor_routes,
                    );
                    if last_directory_sync.elapsed()
                        >= CONSENSUS_DIRECTORY_SYNC_INTERVAL
                    {
                        broadcast_directory(&directory, &actor_routes);
                        last_directory_sync = StdInstant::now();
                    }
                    update_consensus_view(
                        &actor_view,
                        &node,
                        directory.len(),
                    );
                }
                event = events_rx.recv() => {
                    let Some(event) = event else {
                        break;
                    };
                    let now = started.elapsed().as_millis() as u64;
                    match event {
                        ConsensusInboundEvent::Message {
                            from: Some(from),
                            payload,
                        } => {
                            if let Ok(message) = RaftMessage::decode(&payload) {
                                if let Ok(actions) = node.step(
                                    now,
                                    ConsensusServerId(from),
                                    message,
                                ) {
                                    dispatch_raft_actions(actions, &actor_routes);
                                }
                            }
                            update_consensus_view(
                                &actor_view,
                                &node,
                                directory.len(),
                            );
                        }
                        ConsensusInboundEvent::Message { from: None, .. } => {}
                        ConsensusInboundEvent::Announce {
                            server_id,
                            advertise,
                        } => {
                            if derive_cluster_node_id(&key, advertise) != server_id {
                                continue;
                            }
                            if server_id == node.id().0 {
                                continue;
                            }
                            let id = ConsensusServerId(server_id);
                            let mut changed = false;
                            if directory.get(&id).copied() != Some(advertise) {
                                directory.insert(id, advertise);
                                changed = true;
                            }
                            if !desired.contains(&id)
                                && desired.len() < MAX_RAFT_MEMBERS
                            {
                                desired.insert(id);
                                changed = true;
                            }
                            if changed {
                                if advertise != local_advertise
                                    && spawned_addresses.insert(advertise)
                                {
                                    workers.spawn(consensus_peer_worker(
                                        advertise,
                                        server_id,
                                        local_server_id,
                                        local_advertise,
                                        key.clone(),
                                        actor_routes.clone(),
                                        actor_events.clone(),
                                    ));
                                }
                                broadcast_directory(&directory, &actor_routes);
                                maybe_propose_membership(
                                    &mut node,
                                    &desired,
                                    &actor_routes,
                                );
                            }
                            update_consensus_view(
                                &actor_view,
                                &node,
                                directory.len(),
                            );
                        }
                    }
                }
            }
        }
    }));
    inbound
}

fn update_consensus_view(
    view: &SharedConsensusView,
    node: &RaftNode<FileRaftStorage>,
    discovered: usize,
) {
    let mut guard = view
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *guard = ConsensusView {
        enabled: true,
        term: node.term(),
        role: node.role().as_str(),
        node_id: node.id().0,
        leader_id: node.leader_id().map(|id| id.0).unwrap_or([0u8; 16]),
        commit_index: node.commit_index(),
        members: node.members().len(),
        discovered,
    };
}

fn dispatch_raft_actions(
    actions: Vec<RaftAction>,
    routes: &ConsensusRoutes,
) {
    for action in actions {
        match action {
            RaftAction::Send { to, message } => {
                let payload = message.encode();
                let _ = routes.send_to(
                    to.0,
                    ClusterMessage::Consensus { payload },
                );
            }
            RaftAction::Applied { .. } => {}
        }
    }
}

fn maybe_propose_membership(
    node: &mut RaftNode<FileRaftStorage>,
    desired: &BTreeSet<ConsensusServerId>,
    routes: &ConsensusRoutes,
) {
    if node.role() != Role::Leader || node.membership_change_in_progress() {
        return;
    }
    let current: BTreeSet<ConsensusServerId> =
        node.members().into_iter().collect();
    if current == *desired {
        return;
    }
    let mut next = current.clone();
    if let Some(add) = desired.difference(&current).next() {
        next.insert(*add);
    } else {
        return;
    }
    if let Ok(actions) =
        node.propose_membership(next.into_iter().collect())
    {
        dispatch_raft_actions(actions, routes);
    }
}

fn broadcast_directory(
    directory: &HashMap<ConsensusServerId, SocketAddr>,
    routes: &ConsensusRoutes,
) {
    for (server_id, advertise) in directory {
        routes.broadcast(ClusterMessage::MemberAnnounce {
            server_id: server_id.0,
            advertise: *advertise,
        });
    }
}

async fn consensus_peer_worker(
    address: SocketAddr,
    expected_id: [u8; 16],
    local_id: [u8; 16],
    local_advertise: SocketAddr,
    key: Zeroizing<[u8; 32]>,
    routes: ConsensusRoutes,
    events: mpsc::Sender<ConsensusInboundEvent>,
) {
    let (sender, mut receiver) =
        mpsc::channel::<ClusterMessage>(CONSENSUS_OUTBOUND_CAPACITY);
    routes.register(expected_id, sender);
    loop {
        let connected =
            connect_cluster_session_with_fallback(address, &key, local_id)
                .await;
        let Ok(session) = connected else {
            tokio::time::sleep(CONSENSUS_RECONNECT_INTERVAL).await;
            continue;
        };
        if session.wire_version < CLUSTER_WIRE_VERSION_V4
            || session.peer_server_id != Some(expected_id)
        {
            tokio::time::sleep(CONSENSUS_RECONNECT_INTERVAL).await;
            continue;
        }
        while receiver.try_recv().is_ok() {}
        let (mut writer, mut reader) = session.into_split();
        let announce = ClusterMessage::MemberAnnounce {
            server_id: local_id,
            advertise: local_advertise,
        };
        if writer.send(&announce).await.is_err() {
            tokio::time::sleep(CONSENSUS_RECONNECT_INTERVAL).await;
            continue;
        }
        let mut announce_tick = tokio::time::interval(Duration::from_secs(5));
        announce_tick.set_missed_tick_behavior(
            tokio::time::MissedTickBehavior::Delay,
        );
        let connected = loop {
            tokio::select! {
                incoming = timeout(MESSAGE_TIMEOUT, reader.receive()) => {
                    let message = match incoming {
                        Ok(Ok(message)) => message,
                        _ => break false,
                    };
                    match message {
                        ClusterMessage::Consensus { payload } => {
                            if events
                                .send(ConsensusInboundEvent::Message {
                                    from: Some(expected_id),
                                    payload,
                                })
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        ClusterMessage::MemberAnnounce {
                            server_id,
                            advertise,
                        } => {
                            if events
                                .send(ConsensusInboundEvent::Announce {
                                    server_id,
                                    advertise,
                                })
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        _ => {}
                    }
                }
                outgoing = receiver.recv() => {
                    let Some(message) = outgoing else {
                        return;
                    };
                    if writer.send(&message).await.is_err() {
                        break false;
                    }
                }
                _ = announce_tick.tick() => {
                    if writer.send(&announce).await.is_err() {
                        break false;
                    }
                }
            }
        };
        let _ = connected;
        tokio::time::sleep(CONSENSUS_RECONNECT_INTERVAL).await;
    }
}

#[derive(Default)]
struct ClusterMetrics {
    sync_successes: AtomicU64,
    sync_failures: AtomicU64,
    imported_records: AtomicU64,
    exported_records: AtomicU64,
    relay_forwarded_packets: AtomicU64,
    relay_received_packets: AtomicU64,
    relay_delivered_packets: AtomicU64,
    relay_failed_packets: AtomicU64,
    relay_acknowledged_packets: AtomicU64,
    relay_retried_packets: AtomicU64,
    relay_ack_timeouts: AtomicU64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ClusterMessage {
    PullPage {
        after: Option<RegistryCursor>,
        limit: u16,
    },
    PullPageResponse {
        records: Vec<ReplicaRecord>,
        next: Option<RegistryCursor>,
    },
    PushBatch {
        records: Vec<ReplicaRecord>,
    },
    PushAck {
        accepted: u16,
    },
    ForwardRelay {
        origin: [u8; 16],
        id: u64,
        ttl: u8,
        target: Option<[u8; 16]>,
        network_id: [u8; 16],
        envelope: Bytes,
    },
    ForwardAck {
        origin: [u8; 16],
        id: u64,
        delivered: bool,
    },
    PullRevocations,
    RevocationSnapshot {
        lists: Vec<Vec<u8>>,
    },
    PushRevocations {
        lists: Vec<Vec<u8>>,
    },
    RevocationAck {
        applied: u16,
    },
    Consensus {
        payload: Vec<u8>,
    },
    MemberAnnounce {
        server_id: [u8; 16],
        advertise: SocketAddr,
    },
}

impl ClusterMessage {
    #[cfg(test)]
    fn encode(&self) -> Vec<u8> {
        self.encode_with_version(CLUSTER_WIRE_VERSION)
    }

    #[cfg(test)]
    fn encode_with_version(&self, version: u8) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_with_version_into(version, &mut out);
        out
    }

    fn encode_with_version_into(&self, version: u8, out: &mut Vec<u8>) {
        let version_two = version >= CLUSTER_WIRE_VERSION_V2;
        let version_three = version >= CLUSTER_WIRE_VERSION_V3;
        let version_four = version >= CLUSTER_WIRE_VERSION_V4;
        match self {
            Self::PullPage { after, limit } => {
                out.push(1);
                encode_cursor(out, *after);
                out.extend_from_slice(&limit.to_be_bytes());
            }
            Self::PullPageResponse { records, next } => {
                out.push(2);
                encode_records(out, records, version_two);
                encode_cursor(out, *next);
            }
            Self::PushBatch { records } => {
                out.push(3);
                encode_records(out, records, version_two);
            }
            Self::PushAck { accepted } => {
                out.push(4);
                out.extend_from_slice(&accepted.to_be_bytes());
            }
            Self::ForwardRelay {
                origin,
                id,
                ttl,
                target,
                network_id,
                envelope,
            } => {
                out.push(5);
                out.extend_from_slice(origin);
                out.extend_from_slice(&id.to_be_bytes());
                out.push(*ttl);
                if version_two {
                    encode_optional_server_id(out, *target);
                }
                out.extend_from_slice(network_id);
                out.extend_from_slice(&(envelope.len() as u32).to_be_bytes());
                out.extend_from_slice(envelope.as_ref());
            }
            Self::ForwardAck {
                origin,
                id,
                delivered,
            } => {
                out.push(6);
                out.extend_from_slice(origin);
                out.extend_from_slice(&id.to_be_bytes());
                out.push(u8::from(*delivered));
            }
            Self::PullRevocations => out.push(7),
            Self::RevocationSnapshot { lists } => {
                debug_assert!(version_three);
                out.push(8);
                encode_revocation_lists(out, lists);
            }
            Self::PushRevocations { lists } => {
                debug_assert!(version_three);
                out.push(9);
                encode_revocation_lists(out, lists);
            }
            Self::RevocationAck { applied } => {
                debug_assert!(version_three);
                out.push(10);
                out.extend_from_slice(&applied.to_be_bytes());
            }
            Self::Consensus { payload } => {
                debug_assert!(version_four);
                out.push(11);
                let length = u32::try_from(payload.len())
                    .expect("consensus payload fits in u32");
                out.extend_from_slice(&length.to_be_bytes());
                out.extend_from_slice(payload);
            }
            Self::MemberAnnounce {
                server_id,
                advertise,
            } => {
                debug_assert!(version_four);
                out.push(12);
                out.extend_from_slice(server_id);
                encode_socket_addr(out, *advertise);
            }
        }
    }

    #[cfg(test)]
    fn decode(bytes: &[u8]) -> Result<Self, ClusterError> {
        Self::decode_with_version(bytes, CLUSTER_WIRE_VERSION)
    }

    fn decode_with_version(
        bytes: &[u8],
        version: u8,
    ) -> Result<Self, ClusterError> {
        if !(CLUSTER_WIRE_VERSION_V1..=CLUSTER_WIRE_VERSION)
            .contains(&version)
        {
            return Err(ClusterError::Protocol(
                "unsupported cluster wire version",
            ));
        }
        let version_two = version >= CLUSTER_WIRE_VERSION_V2;
        let version_three = version >= CLUSTER_WIRE_VERSION_V3;
        let version_four = version >= CLUSTER_WIRE_VERSION_V4;
        let mut input = WireReader::new(bytes);
        let message = match input.u8()? {
            1 => Self::PullPage {
                after: decode_cursor(&mut input)?,
                limit: input.u16()?,
            },
            2 => Self::PullPageResponse {
                records: decode_records(&mut input, version_two)?,
                next: decode_cursor(&mut input)?,
            },
            3 => Self::PushBatch {
                records: decode_records(&mut input, version_two)?,
            },
            4 => Self::PushAck {
                accepted: input.u16()?,
            },
            5 => {
                if !version_two {
                    return Err(ClusterError::Protocol(
                        "cluster relay forwarding requires wire version 2",
                    ));
                }
                let mut origin = [0u8; 16];
                origin.copy_from_slice(input.take(16)?);
                let id = input.u64()?;
                let ttl = input.u8()?;
                let target = decode_optional_server_id(&mut input)?;
                let mut network_id = [0u8; 16];
                network_id.copy_from_slice(input.take(16)?);
                let length = input.u32()? as usize;
                if length > MAX_CLUSTER_RELAY_ENVELOPE {
                    return Err(ClusterError::Protocol(
                        "cluster relay envelope is too large",
                    ));
                }
                let envelope = Bytes::copy_from_slice(input.take(length)?);
                Self::ForwardRelay {
                    origin,
                    id,
                    ttl,
                    target,
                    network_id,
                    envelope,
                }
            }
            6 => {
                if !version_two {
                    return Err(ClusterError::Protocol(
                        "cluster relay acknowledgement requires wire version 2",
                    ));
                }
                let mut origin = [0u8; 16];
                origin.copy_from_slice(input.take(16)?);
                let id = input.u64()?;
                let delivered = match input.u8()? {
                    0 => false,
                    1 => true,
                    _ => {
                        return Err(ClusterError::Protocol(
                            "invalid forward acknowledgement status",
                        ))
                    }
                };
                Self::ForwardAck {
                    origin,
                    id,
                    delivered,
                }
            }
            7 => {
                require_cluster_v3(version_three)?;
                Self::PullRevocations
            }
            8 => {
                require_cluster_v3(version_three)?;
                Self::RevocationSnapshot {
                    lists: decode_revocation_lists(&mut input)?,
                }
            }
            9 => {
                require_cluster_v3(version_three)?;
                Self::PushRevocations {
                    lists: decode_revocation_lists(&mut input)?,
                }
            }
            10 => {
                require_cluster_v3(version_three)?;
                Self::RevocationAck {
                    applied: input.u16()?,
                }
            }
            11 => {
                require_cluster_v4(version_four)?;
                let length = input.u32()? as usize;
                if length > MAX_CLUSTER_FRAME_LEN {
                    return Err(ClusterError::Protocol(
                        "consensus payload is too large",
                    ));
                }
                let payload = input.take(length)?.to_vec();
                if payload.is_empty() {
                    return Err(ClusterError::Protocol(
                        "consensus payload must not be empty",
                    ));
                }
                Self::Consensus { payload }
            }
            12 => {
                require_cluster_v4(version_four)?;
                let mut server_id = [0u8; 16];
                server_id.copy_from_slice(input.take(16)?);
                let advertise = decode_socket_addr(&mut input)?;
                if advertise.port() == 0
                    || advertise.ip().is_unspecified()
                {
                    return Err(ClusterError::Protocol(
                        "invalid announced cluster address",
                    ));
                }
                Self::MemberAnnounce {
                    server_id,
                    advertise,
                }
            }
            _ => {
                return Err(ClusterError::Protocol(
                    "unknown cluster message kind",
                ))
            }
        };
        input.finish()?;
        Ok(message)
    }
}

struct ClusterSession<S> {
    stream: S,
    send_cipher: ChaCha20Poly1305,
    receive_cipher: ChaCha20Poly1305,
    send_counter: u64,
    receive_counter: u64,
    peer_server_id: Option<[u8; 16]>,
    wire_version: u8,
    send_buffer: Vec<u8>,
    receive_buffer: Vec<u8>,
}

impl<S> ClusterSession<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    async fn send(
        &mut self,
        message: &ClusterMessage,
    ) -> Result<(), ClusterError> {
        validate_cluster_message_version(self.wire_version, message)?;
        let nonce = counter_nonce(self.send_counter)?;
        encode_cluster_frame(
            &self.send_cipher,
            &nonce,
            self.wire_version,
            message,
            &mut self.send_buffer,
        )?;
        self.send_counter = self
            .send_counter
            .checked_add(1)
            .ok_or(ClusterError::Protocol(
                "cluster send counter overflow",
            ))?;
        self.stream.write_all(&self.send_buffer).await?;
        self.stream.flush().await?;
        Ok(())
    }

    async fn receive(&mut self) -> Result<ClusterMessage, ClusterError> {
        let mut header = [0u8; 8];
        self.stream.read_exact(&mut header).await?;
        if header[..4] != CLUSTER_FRAME_MAGIC {
            return Err(ClusterError::Protocol(
                "bad cluster frame magic",
            ));
        }
        let length = u32::from_be_bytes(
            header[4..8].try_into().unwrap(),
        ) as usize;
        if !(17..=MAX_CLUSTER_FRAME_LEN + 16).contains(&length) {
            return Err(if length > MAX_CLUSTER_FRAME_LEN + 16 {
                ClusterError::FrameTooLarge
            } else {
                ClusterError::Protocol(
                    "cluster frame length is invalid",
                )
            });
        }
        self.receive_buffer.resize(length, 0);
        self.stream
            .read_exact(&mut self.receive_buffer)
            .await?;
        let nonce = counter_nonce(self.receive_counter)?;
        self.receive_counter = self
            .receive_counter
            .checked_add(1)
            .ok_or(ClusterError::Protocol(
                "cluster receive counter overflow",
            ))?;
        decrypt_cluster_frame(
            &self.receive_cipher,
            &nonce,
            self.wire_version,
            &mut self.receive_buffer,
            length,
        )
    }
}

struct ClusterSessionWriter {
    stream: OwnedWriteHalf,
    send_cipher: ChaCha20Poly1305,
    send_counter: u64,
    wire_version: u8,
    send_buffer: Vec<u8>,
}

struct ClusterSessionReader {
    stream: OwnedReadHalf,
    receive_cipher: ChaCha20Poly1305,
    receive_counter: u64,
    wire_version: u8,
    receive_buffer: Vec<u8>,
}

impl ClusterSession<TcpStream> {
    fn into_split(self) -> (ClusterSessionWriter, ClusterSessionReader) {
        let (reader, writer) = self.stream.into_split();
        (
            ClusterSessionWriter {
                stream: writer,
                send_cipher: self.send_cipher,
                send_counter: self.send_counter,
                wire_version: self.wire_version,
                send_buffer: self.send_buffer,
            },
            ClusterSessionReader {
                stream: reader,
                receive_cipher: self.receive_cipher,
                receive_counter: self.receive_counter,
                wire_version: self.wire_version,
                receive_buffer: self.receive_buffer,
            },
        )
    }
}

impl ClusterSessionWriter {
    async fn send(
        &mut self,
        message: &ClusterMessage,
    ) -> Result<(), ClusterError> {
        validate_cluster_message_version(self.wire_version, message)?;
        let nonce = counter_nonce(self.send_counter)?;
        encode_cluster_frame(
            &self.send_cipher,
            &nonce,
            self.wire_version,
            message,
            &mut self.send_buffer,
        )?;
        self.send_counter = self
            .send_counter
            .checked_add(1)
            .ok_or(ClusterError::Protocol(
                "cluster send counter overflow",
            ))?;
        self.stream.write_all(&self.send_buffer).await?;
        self.stream.flush().await?;
        Ok(())
    }
}

impl ClusterSessionReader {
    async fn receive(&mut self) -> Result<ClusterMessage, ClusterError> {
        let mut header = [0u8; 8];
        self.stream.read_exact(&mut header).await?;
        if header[..4] != CLUSTER_FRAME_MAGIC {
            return Err(ClusterError::Protocol(
                "bad cluster frame magic",
            ));
        }
        let length = u32::from_be_bytes(
            header[4..8].try_into().unwrap(),
        ) as usize;
        if !(17..=MAX_CLUSTER_FRAME_LEN + 16).contains(&length) {
            return Err(if length > MAX_CLUSTER_FRAME_LEN + 16 {
                ClusterError::FrameTooLarge
            } else {
                ClusterError::Protocol(
                    "cluster frame length is invalid",
                )
            });
        }
        self.receive_buffer.resize(length, 0);
        self.stream
            .read_exact(&mut self.receive_buffer)
            .await?;
        let nonce = counter_nonce(self.receive_counter)?;
        self.receive_counter = self
            .receive_counter
            .checked_add(1)
            .ok_or(ClusterError::Protocol(
                "cluster receive counter overflow",
            ))?;
        decrypt_cluster_frame(
            &self.receive_cipher,
            &nonce,
            self.wire_version,
            &mut self.receive_buffer,
            length,
        )
    }
}

async fn accept_cluster_session(
    mut stream: TcpStream,
    key: &[u8; 32],
    local_server_id: [u8; 16],
) -> Result<ClusterSession<TcpStream>, ClusterError> {
    let mut server_nonce = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut server_nonce);
    // The server always speaks first with the legacy 37-byte challenge so
    // that a binary which only understands v1 can still parse it. Clients
    // that support v2 announce it in their Hello; all other clients keep
    // the exact v1 transcript.
    let mut challenge = Vec::with_capacity(37);
    challenge.extend_from_slice(&CLUSTER_HANDSHAKE_MAGIC);
    challenge.push(CLUSTER_WIRE_VERSION_V1);
    challenge.extend_from_slice(&server_nonce);
    stream.write_all(&challenge).await?;
    stream.flush().await?;

    let mut hello_header = [0u8; 5];
    stream.read_exact(&mut hello_header).await?;
    if hello_header[..4] != CLUSTER_HANDSHAKE_MAGIC {
        return Err(ClusterError::Protocol(
            "bad cluster client hello",
        ));
    }
    match hello_header[4] {
        CLUSTER_WIRE_VERSION_V1 => {
            let mut hello = [0u8; 72];
            stream.read_exact(&mut hello).await?;
            let mut client_nonce = [0u8; 32];
            client_nonce.copy_from_slice(&hello[..32]);
            let timestamp = u64::from_be_bytes(
                hello[32..40].try_into().unwrap(),
            );
            verify_timestamp(timestamp, unix_now_secs())?;
            let expected = handshake_mac_v1(
                key,
                CLUSTER_HELLO_DOMAIN_V1,
                &server_nonce,
                &client_nonce,
                timestamp,
            );
            if !bool::from(expected.ct_eq(&hello[40..72])) {
                return Err(ClusterError::Authentication);
            }
            let server_mac = handshake_mac_v1(
                key,
                CLUSTER_SERVER_DOMAIN_V1,
                &server_nonce,
                &client_nonce,
                timestamp,
            );
            let mut response = Vec::with_capacity(37);
            response.extend_from_slice(&CLUSTER_HANDSHAKE_MAGIC);
            response.push(CLUSTER_WIRE_VERSION_V1);
            response.extend_from_slice(&server_mac);
            stream.write_all(&response).await?;
            stream.flush().await?;
            Ok(build_session_v1(
                stream,
                key,
                &server_nonce,
                &client_nonce,
                timestamp,
                false,
            ))
        }
        version @ (CLUSTER_WIRE_VERSION_V2..=CLUSTER_WIRE_VERSION) => {
            let mut hello = [0u8; 88];
            stream.read_exact(&mut hello).await?;
            let mut client_server_id = [0u8; 16];
            client_server_id.copy_from_slice(&hello[..16]);
            let mut client_nonce = [0u8; 32];
            client_nonce.copy_from_slice(&hello[16..48]);
            let timestamp = u64::from_be_bytes(
                hello[48..56].try_into().unwrap(),
            );
            verify_timestamp(timestamp, unix_now_secs())?;
            let expected = client_hello_mac_v2(
                key,
                &client_server_id,
                &server_nonce,
                &client_nonce,
                timestamp,
            );
            if !bool::from(expected.ct_eq(&hello[56..88])) {
                return Err(ClusterError::Authentication);
            }
            let server_mac = server_hello_mac_v2(
                key,
                &local_server_id,
                &client_server_id,
                &server_nonce,
                &client_nonce,
                timestamp,
            );
            let mut response = Vec::with_capacity(53);
            response.extend_from_slice(&CLUSTER_HANDSHAKE_MAGIC);
            response.push(version);
            response.extend_from_slice(&local_server_id);
            response.extend_from_slice(&server_mac);
            stream.write_all(&response).await?;
            stream.flush().await?;
            Ok(build_session_v2(
                stream,
                key,
                &local_server_id,
                &client_server_id,
                &server_nonce,
                &client_nonce,
                timestamp,
                false,
                version,
            ))
        }
        _ => Err(ClusterError::Protocol(
            "unsupported cluster client version",
        )),
    }
}

#[cfg(test)]
async fn connect_cluster_session(
    stream: TcpStream,
    key: &[u8; 32],
    local_server_id: [u8; 16],
) -> Result<ClusterSession<TcpStream>, ClusterError> {
    connect_cluster_session_with_max_version(
        stream,
        key,
        local_server_id,
        CLUSTER_WIRE_VERSION,
    )
    .await
}

async fn connect_cluster_session_with_max_version(
    mut stream: TcpStream,
    key: &[u8; 32],
    local_server_id: [u8; 16],
    max_version: u8,
) -> Result<ClusterSession<TcpStream>, ClusterError> {
    if !(CLUSTER_WIRE_VERSION_V1..=CLUSTER_WIRE_VERSION)
        .contains(&max_version)
    {
        return Err(ClusterError::Protocol(
            "no common cluster wire version",
        ));
    }
    let mut challenge = [0u8; 37];
    stream.read_exact(&mut challenge).await?;
    if challenge[..4] != CLUSTER_HANDSHAKE_MAGIC
        || challenge[4] != CLUSTER_WIRE_VERSION_V1
    {
        return Err(ClusterError::Protocol(
            "bad cluster server challenge",
        ));
    }
    let mut server_nonce = [0u8; 32];
    server_nonce.copy_from_slice(&challenge[5..37]);
    let mut client_nonce = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut client_nonce);
    let timestamp = unix_now_secs();
    if max_version >= CLUSTER_WIRE_VERSION_V2 {
        let negotiated_version = max_version;
        let client_mac = client_hello_mac_v2(
            key,
            &local_server_id,
            &server_nonce,
            &client_nonce,
            timestamp,
        );
        let mut hello = Vec::with_capacity(93);
        hello.extend_from_slice(&CLUSTER_HANDSHAKE_MAGIC);
        hello.push(negotiated_version);
        hello.extend_from_slice(&local_server_id);
        hello.extend_from_slice(&client_nonce);
        hello.extend_from_slice(&timestamp.to_be_bytes());
        hello.extend_from_slice(&client_mac);
        stream.write_all(&hello).await?;
        stream.flush().await?;

        let mut response_header = [0u8; 5];
        stream.read_exact(&mut response_header).await?;
        if response_header[..4] != CLUSTER_HANDSHAKE_MAGIC
            || response_header[4] != negotiated_version
        {
            return Err(ClusterError::Protocol(
                "cluster server rejected the proposed wire version",
            ));
        }
        let mut rest = [0u8; 48];
        stream.read_exact(&mut rest).await?;
        let mut server_server_id = [0u8; 16];
        server_server_id.copy_from_slice(&rest[..16]);
        let expected = server_hello_mac_v2(
            key,
            &server_server_id,
            &local_server_id,
            &server_nonce,
            &client_nonce,
            timestamp,
        );
        if !bool::from(expected.ct_eq(&rest[16..48])) {
            return Err(ClusterError::Authentication);
        }
        Ok(build_session_v2(
            stream,
            key,
            &server_server_id,
            &local_server_id,
            &server_nonce,
            &client_nonce,
            timestamp,
            true,
            negotiated_version,
        ))
    } else {
        let client_mac = handshake_mac_v1(
            key,
            CLUSTER_HELLO_DOMAIN_V1,
            &server_nonce,
            &client_nonce,
            timestamp,
        );
        let mut hello = Vec::with_capacity(77);
        hello.extend_from_slice(&CLUSTER_HANDSHAKE_MAGIC);
        hello.push(CLUSTER_WIRE_VERSION_V1);
        hello.extend_from_slice(&client_nonce);
        hello.extend_from_slice(&timestamp.to_be_bytes());
        hello.extend_from_slice(&client_mac);
        stream.write_all(&hello).await?;
        stream.flush().await?;

        let mut response = [0u8; 37];
        stream.read_exact(&mut response).await?;
        if response[..4] != CLUSTER_HANDSHAKE_MAGIC
            || response[4] != CLUSTER_WIRE_VERSION_V1
        {
            return Err(ClusterError::Protocol(
                "bad cluster server response",
            ));
        }
        let expected = handshake_mac_v1(
            key,
            CLUSTER_SERVER_DOMAIN_V1,
            &server_nonce,
            &client_nonce,
            timestamp,
        );
        if !bool::from(expected.ct_eq(&response[5..37])) {
            return Err(ClusterError::Authentication);
        }
        Ok(build_session_v1(
            stream,
            key,
            &server_nonce,
            &client_nonce,
            timestamp,
            true,
        ))
    }
}

async fn dial_cluster_peer(
    peer: SocketAddr,
) -> Result<TcpStream, ClusterError> {
    let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(peer))
        .await
        .map_err(|_| {
            ClusterError::Protocol("cluster connect timed out")
        })??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// 连接对端并从高到低协商线版本；每次失败都重新建立连接，以兼容只接受
/// 77 字节 v1 Hello 或 v2 Hello 的旧版 `bincored`。
async fn connect_cluster_session_with_fallback(
    peer: SocketAddr,
    key: &[u8; 32],
    local_server_id: [u8; 16],
) -> Result<ClusterSession<TcpStream>, ClusterError> {
    let mut last_error = None;
    for version in
        (CLUSTER_WIRE_VERSION_V1..=CLUSTER_WIRE_VERSION).rev()
    {
        let stream = dial_cluster_peer(peer).await?;
        match timeout(
            HANDSHAKE_TIMEOUT,
            connect_cluster_session_with_max_version(
                stream,
                key,
                local_server_id,
                version,
            ),
        )
        .await
        {
            Ok(Ok(session)) => return Ok(session),
            Ok(Err(error)) => last_error = Some(error),
            Err(_) => {
                last_error = Some(ClusterError::Protocol(
                    "cluster handshake timed out",
                ))
            }
        }
    }
    Err(last_error.unwrap_or(ClusterError::Protocol(
        "no common cluster wire version",
    )))
}

fn build_session_v1<S>(
    stream: S,
    key: &[u8; 32],
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    timestamp: u64,
    client: bool,
) -> ClusterSession<S> {
    let c2s = Zeroizing::new(handshake_mac_v1(
        key,
        CLUSTER_C2S_DOMAIN_V1,
        server_nonce,
        client_nonce,
        timestamp,
    ));
    let s2c = Zeroizing::new(handshake_mac_v1(
        key,
        CLUSTER_S2C_DOMAIN_V1,
        server_nonce,
        client_nonce,
        timestamp,
    ));
    let (send_key, receive_key) = if client {
        (c2s, s2c)
    } else {
        (s2c, c2s)
    };
    ClusterSession {
        stream,
        send_cipher: ChaCha20Poly1305::new(Key::from_slice(
            send_key.as_slice(),
        )),
        receive_cipher: ChaCha20Poly1305::new(Key::from_slice(
            receive_key.as_slice(),
        )),
        send_counter: 0,
        receive_counter: 0,
        peer_server_id: None,
        wire_version: CLUSTER_WIRE_VERSION_V1,
        send_buffer: Vec::new(),
        receive_buffer: Vec::new(),
    }
}

fn build_session_v2<S>(
    stream: S,
    key: &[u8; 32],
    server_id: &[u8; 16],
    client_id: &[u8; 16],
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    timestamp: u64,
    client: bool,
    wire_version: u8,
) -> ClusterSession<S> {
    let c2s = Zeroizing::new(derive_key_v2(
        key,
        CLUSTER_C2S_DOMAIN_V2,
        server_id,
        client_id,
        server_nonce,
        client_nonce,
        timestamp,
    ));
    let s2c = Zeroizing::new(derive_key_v2(
        key,
        CLUSTER_S2C_DOMAIN_V2,
        server_id,
        client_id,
        server_nonce,
        client_nonce,
        timestamp,
    ));
    let (send_key, receive_key) = if client {
        (c2s, s2c)
    } else {
        (s2c, c2s)
    };
    ClusterSession {
        stream,
        send_cipher: ChaCha20Poly1305::new(Key::from_slice(
            send_key.as_slice(),
        )),
        receive_cipher: ChaCha20Poly1305::new(Key::from_slice(
            receive_key.as_slice(),
        )),
        send_counter: 0,
        receive_counter: 0,
        peer_server_id: Some(if client {
            *server_id
        } else {
            *client_id
        }),
        wire_version,
        send_buffer: Vec::new(),
        receive_buffer: Vec::new(),
    }
}

fn validate_cluster_message_version(
    wire_version: u8,
    message: &ClusterMessage,
) -> Result<(), ClusterError> {
    if wire_version < CLUSTER_WIRE_VERSION_V2
        && matches!(
            message,
            ClusterMessage::ForwardRelay { .. }
                | ClusterMessage::ForwardAck { .. }
        )
    {
        return Err(ClusterError::Protocol(
            "cluster relay forwarding requires wire version 2",
        ));
    }
    if wire_version < CLUSTER_WIRE_VERSION_V3
        && matches!(
            message,
            ClusterMessage::PullRevocations
                | ClusterMessage::RevocationSnapshot { .. }
                | ClusterMessage::PushRevocations { .. }
                | ClusterMessage::RevocationAck { .. }
        )
    {
        return Err(ClusterError::Protocol(
            "cluster revocation sync requires wire version 3",
        ));
    }
    if wire_version < CLUSTER_WIRE_VERSION_V4
        && matches!(
            message,
            ClusterMessage::Consensus { .. }
                | ClusterMessage::MemberAnnounce { .. }
        )
    {
        return Err(ClusterError::Protocol(
            "cluster consensus requires wire version 4",
        ));
    }
    Ok(())
}

fn encode_cluster_frame(
    cipher: &ChaCha20Poly1305,
    nonce: &[u8; 12],
    wire_version: u8,
    message: &ClusterMessage,
    out: &mut Vec<u8>,
) -> Result<(), ClusterError> {
    out.clear();
    out.extend_from_slice(&[0u8; 8]);
    message.encode_with_version_into(wire_version, out);
    let plaintext_len = out.len() - 8;
    if plaintext_len > MAX_CLUSTER_FRAME_LEN {
        return Err(ClusterError::FrameTooLarge);
    }
    let tag = cipher
        .encrypt_in_place_detached(
            Nonce::from_slice(nonce),
            frame_aad(wire_version),
            &mut out[8..],
        )
        .map_err(|_| {
            ClusterError::Protocol("cluster encryption failed")
        })?;
    out.extend_from_slice(tag.as_slice());
    let ciphertext_len = plaintext_len + CLUSTER_FRAME_TAG_LEN;
    out[..4].copy_from_slice(&CLUSTER_FRAME_MAGIC);
    out[4..8].copy_from_slice(
        &(ciphertext_len as u32).to_be_bytes(),
    );
    Ok(())
}

fn decrypt_cluster_frame(
    cipher: &ChaCha20Poly1305,
    nonce: &[u8; 12],
    wire_version: u8,
    buffer: &mut Vec<u8>,
    length: usize,
) -> Result<ClusterMessage, ClusterError> {
    let ciphertext_len = length
        .checked_sub(CLUSTER_FRAME_TAG_LEN)
        .ok_or(ClusterError::Protocol(
            "cluster frame length is invalid",
        ))?;
    let (ciphertext, tag) = buffer[..length].split_at_mut(ciphertext_len);
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(nonce),
            frame_aad(wire_version),
            ciphertext,
            Tag::from_slice(tag),
        )
        .map_err(|_| ClusterError::Authentication)?;
    ClusterMessage::decode_with_version(
        &ciphertext[..ciphertext_len],
        wire_version,
    )
}

fn frame_aad(wire_version: u8) -> &'static [u8] {
    if wire_version >= CLUSTER_WIRE_VERSION_V2 {
        CLUSTER_FRAME_AAD_V2
    } else {
        CLUSTER_FRAME_AAD_V1
    }
}

fn handshake_mac_v1(
    key: &[u8; 32],
    domain: &[u8],
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    timestamp: u64,
) -> [u8; 32] {
    let mut digest = Hasher::new_keyed(key);
    digest.update(domain);
    digest.update(server_nonce);
    digest.update(client_nonce);
    digest.update(&timestamp.to_be_bytes());
    *digest.finalize().as_bytes()
}

fn client_hello_mac_v2(
    key: &[u8; 32],
    client_id: &[u8; 16],
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    timestamp: u64,
) -> [u8; 32] {
    let mut digest = Hasher::new_keyed(key);
    digest.update(CLUSTER_HELLO_DOMAIN_V2);
    digest.update(client_id);
    digest.update(server_nonce);
    digest.update(client_nonce);
    digest.update(&timestamp.to_be_bytes());
    *digest.finalize().as_bytes()
}

fn server_hello_mac_v2(
    key: &[u8; 32],
    server_id: &[u8; 16],
    client_id: &[u8; 16],
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    timestamp: u64,
) -> [u8; 32] {
    let mut digest = Hasher::new_keyed(key);
    digest.update(CLUSTER_SERVER_DOMAIN_V2);
    digest.update(server_id);
    digest.update(client_id);
    digest.update(server_nonce);
    digest.update(client_nonce);
    digest.update(&timestamp.to_be_bytes());
    *digest.finalize().as_bytes()
}

fn derive_key_v2(
    key: &[u8; 32],
    domain: &[u8],
    server_id: &[u8; 16],
    client_id: &[u8; 16],
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    timestamp: u64,
) -> [u8; 32] {
    let mut digest = Hasher::new_keyed(key);
    digest.update(domain);
    digest.update(server_id);
    digest.update(client_id);
    digest.update(server_nonce);
    digest.update(client_nonce);
    digest.update(&timestamp.to_be_bytes());
    *digest.finalize().as_bytes()
}

fn counter_nonce(counter: u64) -> Result<[u8; 12], ClusterError> {
    if counter == u64::MAX {
        return Err(ClusterError::Protocol(
            "cluster nonce counter exhausted",
        ));
    }
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    Ok(nonce)
}

fn verify_timestamp(timestamp: u64, now: u64) -> Result<(), ClusterError> {
    let difference = if timestamp >= now {
        timestamp - now
    } else {
        now - timestamp
    };
    if difference > CLUSTER_TIMESTAMP_WINDOW_SECS {
        Err(ClusterError::TimestampSkew)
    } else {
        Ok(())
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

async fn handle_inbound(
    stream: TcpStream,
    key: &[u8; 32],
    commands: mpsc::Sender<ClusterCommand>,
    metrics: Arc<ClusterMetrics>,
    relay_bus: ClusterRelayBus,
    relay_seen: Arc<Mutex<RelayDedup>>,
    consensus: Option<ConsensusInbound>,
) -> Result<(), ClusterError> {
    let _ = stream.set_nodelay(true);
    let mut session = timeout(
        HANDSHAKE_TIMEOUT,
        accept_cluster_session(stream, key, relay_bus.server_id()),
    )
    .await
    .map_err(|_| {
        ClusterError::Protocol("cluster handshake timed out")
    })??;
    if let Some(peer_id) = session.peer_server_id {
        relay_bus.observe_peer(peer_id);
    }
    loop {
        let message = match timeout(MESSAGE_TIMEOUT, session.receive())
            .await
        {
            Ok(Ok(message)) => message,
            Ok(Err(ClusterError::Io(error)))
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionReset
                ) =>
            {
                return Ok(())
            }
            Ok(Err(error)) => return Err(error),
            Err(_) => {
                return Err(ClusterError::Protocol(
                    "cluster message timed out",
                ))
            }
        };
        match message {
            ClusterMessage::PullPage { after, limit } => {
                let limit = usize::from(limit);
                if limit == 0 || limit > MAX_REPLICA_PAGE {
                    return Err(ClusterError::Protocol(
                        "invalid replica page limit",
                    ));
                }
                let (records, next) =
                    request_export(&commands, after, limit).await?;
                metrics.exported_records.fetch_add(
                    records.len() as u64,
                    Ordering::Relaxed,
                );
                let response = ClusterMessage::PullPageResponse {
                    records,
                    next,
                };
                timeout(MESSAGE_TIMEOUT, session.send(&response))
                    .await
                    .map_err(|_| {
                        ClusterError::Protocol(
                            "cluster response timed out",
                        )
                    })??;
            }
            ClusterMessage::PushBatch { records } => {
                let accepted =
                    request_import(&commands, records).await?;
                metrics
                    .imported_records
                    .fetch_add(u64::from(accepted), Ordering::Relaxed);
                timeout(
                    MESSAGE_TIMEOUT,
                    session.send(&ClusterMessage::PushAck { accepted }),
                )
                .await
                .map_err(|_| {
                    ClusterError::Protocol(
                        "cluster acknowledgement timed out",
                    )
                })??;
            }
            ClusterMessage::PullRevocations => {
                let lists =
                    request_export_revocations(&commands).await?;
                timeout(
                    MESSAGE_TIMEOUT,
                    session.send(&ClusterMessage::RevocationSnapshot {
                        lists,
                    }),
                )
                .await
                .map_err(|_| {
                    ClusterError::Protocol(
                        "cluster revocation response timed out",
                    )
                })??;
            }
            ClusterMessage::PushRevocations { lists } => {
                let applied =
                    request_import_revocations(&commands, lists).await?;
                timeout(
                    MESSAGE_TIMEOUT,
                    session.send(&ClusterMessage::RevocationAck { applied }),
                )
                .await
                .map_err(|_| {
                    ClusterError::Protocol(
                        "cluster revocation acknowledgement timed out",
                    )
                })??;
            }
            ClusterMessage::ForwardRelay {
                origin,
                id,
                ttl,
                target,
                network_id,
                envelope,
            } => {
                if origin == relay_bus.server_id
                    || ttl == 0
                    || ttl > MAX_CLUSTER_RELAY_TTL
                    || !(16..=MAX_CLUSTER_RELAY_ENVELOPE)
                        .contains(&envelope.len())
                {
                    return Err(ClusterError::Protocol(
                        "invalid forwarded relay metadata",
                    ));
                }
                if !relay_seen.lock().unwrap_or_else(
                    |poisoned| poisoned.into_inner(),
                ).accept(origin, id, std::time::Instant::now()) {
                    continue;
                }
                metrics
                    .relay_received_packets
                    .fetch_add(1, Ordering::Relaxed);
                let local_delivery =
                    request_deliver_relay(
                        &commands,
                        network_id,
                        envelope.clone(),
                    )
                    .await?;
                let mut acknowledgement = None;
                if local_delivery {
                    metrics
                        .relay_delivered_packets
                        .fetch_add(1, Ordering::Relaxed);
                    acknowledgement = Some(true);
                } else if ttl > 1 {
                    let forwarded = ClusterForwardPacket {
                        origin,
                        id,
                        ttl: ttl - 1,
                        target,
                        exclude: session.peer_server_id,
                        network_id,
                        envelope,
                    };
                    if !relay_bus.publish_event(
                        ClusterRelayEvent::Packet(forwarded),
                    ) {
                        metrics
                            .relay_failed_packets
                            .fetch_add(1, Ordering::Relaxed);
                        acknowledgement = Some(false);
                    }
                } else {
                    metrics
                        .relay_failed_packets
                        .fetch_add(1, Ordering::Relaxed);
                    acknowledgement = Some(false);
                }
                if let Some(delivered) = acknowledgement {
                    if session.wire_version >= CLUSTER_WIRE_VERSION_V2 {
                        timeout(
                            MESSAGE_TIMEOUT,
                            session.send(&ClusterMessage::ForwardAck {
                                origin,
                                id,
                                delivered,
                            }),
                        )
                        .await
                        .map_err(|_| {
                            ClusterError::Protocol(
                                "cluster forward acknowledgement timed out",
                            )
                        })??;
                    }
                }
            }
            ClusterMessage::ForwardAck {
                origin,
                id,
                delivered,
            } => {
                if origin == [0u8; 16] || id == 0 {
                    return Err(ClusterError::Protocol(
                        "invalid forward acknowledgement metadata",
                    ));
                }
                let _ =
                    relay_bus.complete_ack(origin, id, delivered);
                if origin != relay_bus.server_id() {
                    let _ = relay_bus.publish_ack(ClusterForwardAck {
                        origin,
                        id,
                        delivered,
                        exclude: session.peer_server_id,
                    });
                }
            }
            ClusterMessage::Consensus { payload } => {
                if let Some(consensus) = &consensus {
                    consensus
                        .events
                        .send(ConsensusInboundEvent::Message {
                            from: session.peer_server_id,
                            payload,
                        })
                        .await
                        .map_err(|_| ClusterError::KernelClosed)?;
                }
            }
            ClusterMessage::MemberAnnounce {
                server_id,
                advertise,
            } => {
                if let Some(consensus) = &consensus {
                    consensus
                        .events
                        .send(ConsensusInboundEvent::Announce {
                            server_id,
                            advertise,
                        })
                        .await
                        .map_err(|_| ClusterError::KernelClosed)?;
                }
            }
            ClusterMessage::PullPageResponse { .. }
            | ClusterMessage::PushAck { .. }
            | ClusterMessage::RevocationSnapshot { .. }
            | ClusterMessage::RevocationAck { .. } => {
                return Err(ClusterError::Protocol(
                    "received a cluster server-only message",
                ))
            }
        }
    }
}

async fn sync_with_peer(
    peer: SocketAddr,
    key: &[u8; 32],
    local_server_id: [u8; 16],
    batch: usize,
    commands: mpsc::Sender<ClusterCommand>,
    relay_bus: ClusterRelayBus,
) -> Result<(u64, u64), ClusterError> {
    let mut session =
        connect_cluster_session_with_fallback(peer, key, local_server_id)
            .await?;
    if let Some(peer_id) = session.peer_server_id {
        relay_bus.observe_peer(peer_id);
    }
    if session.wire_version >= CLUSTER_WIRE_VERSION_V3 {
        timeout(
            MESSAGE_TIMEOUT,
            session.send(&ClusterMessage::PullRevocations),
        )
        .await
        .map_err(|_| {
            ClusterError::Protocol("cluster revocation pull timed out")
        })??;
        let response =
            timeout(MESSAGE_TIMEOUT, session.receive())
                .await
                .map_err(|_| {
                    ClusterError::Protocol(
                        "cluster revocation pull response timed out",
                    )
                })??;
        let ClusterMessage::RevocationSnapshot { lists } = response else {
            return Err(ClusterError::Protocol(
                "unexpected response to cluster revocation pull",
            ));
        };
        request_import_revocations(&commands, lists).await?;

        let lists = request_export_revocations(&commands).await?;
        timeout(
            MESSAGE_TIMEOUT,
            session.send(&ClusterMessage::PushRevocations { lists }),
        )
        .await
        .map_err(|_| {
            ClusterError::Protocol("cluster revocation push timed out")
        })??;
        let acknowledgement =
            timeout(MESSAGE_TIMEOUT, session.receive())
                .await
                .map_err(|_| {
                    ClusterError::Protocol(
                        "cluster revocation acknowledgement timed out",
                    )
                })??;
        if !matches!(
            acknowledgement,
            ClusterMessage::RevocationAck { .. }
        ) {
            return Err(ClusterError::Protocol(
                "cluster revocation push was not acknowledged",
            ));
        }
    }
    let limit = batch as u16;
    let mut imported = 0u64;
    let mut after = None;
    for _ in 0..MAX_SYNC_PAGES {
        let request = ClusterMessage::PullPage { after, limit };
        timeout(MESSAGE_TIMEOUT, session.send(&request))
            .await
            .map_err(|_| {
                ClusterError::Protocol("cluster pull timed out")
            })??;
        let response =
            timeout(MESSAGE_TIMEOUT, session.receive())
                .await
                .map_err(|_| {
                    ClusterError::Protocol(
                        "cluster pull response timed out",
                    )
                })??;
        let ClusterMessage::PullPageResponse { records, next } =
            response
        else {
            return Err(ClusterError::Protocol(
                "unexpected response to cluster pull",
            ));
        };
        if let Some(cursor) = next {
            if after.is_some_and(|previous| cursor <= previous) {
                return Err(ClusterError::Protocol(
                    "cluster pull cursor did not advance",
                ));
            }
        }
        let accepted = request_import(&commands, records).await?;
        imported = imported.saturating_add(u64::from(accepted));
        match next {
            Some(cursor) => after = Some(cursor),
            None => {
                after = None;
                break;
            }
        }
        if after.is_none() {
            return Err(ClusterError::Protocol(
                "cluster pull ended without a cursor",
            ));
        }
    }
    if after.is_some() {
        return Err(ClusterError::Protocol(
            "cluster pull exceeded the page limit",
        ));
    }

    let mut exported = 0u64;
    let mut after = None;
    for _ in 0..MAX_SYNC_PAGES {
        let (records, next) =
            request_export(&commands, after, batch).await?;
        if records.is_empty() {
            if next.is_some() {
                return Err(ClusterError::Protocol(
                    "empty cluster export page returned a cursor",
                ));
            }
            break;
        }
        if let Some(cursor) = next {
            if after.is_some_and(|previous| cursor <= previous) {
                return Err(ClusterError::Protocol(
                    "cluster export cursor did not advance",
                ));
            }
        }
        exported =
            exported.saturating_add(records.len() as u64);
        let batch_message =
            ClusterMessage::PushBatch { records };
        timeout(MESSAGE_TIMEOUT, session.send(&batch_message))
            .await
            .map_err(|_| {
                ClusterError::Protocol("cluster push timed out")
            })??;
        let acknowledgement =
            timeout(MESSAGE_TIMEOUT, session.receive())
                .await
                .map_err(|_| {
                    ClusterError::Protocol(
                        "cluster push acknowledgement timed out",
                    )
                })??;
        if !matches!(
            acknowledgement,
            ClusterMessage::PushAck { .. }
        ) {
            return Err(ClusterError::Protocol(
                "cluster push was not acknowledged",
            ));
        }
        match next {
            Some(cursor) => after = Some(cursor),
            None => {
                after = None;
                break;
            }
        }
    }
    if after.is_some() {
        return Err(ClusterError::Protocol(
            "cluster push exceeded the page limit",
        ));
    }
    Ok((imported, exported))
}

#[derive(Default)]
struct RelayDedup {
    seen: HashMap<([u8; 16], u64), std::time::Instant>,
    last_prune: Option<std::time::Instant>,
}

impl RelayDedup {
    fn accept(
        &mut self,
        origin: [u8; 16],
        id: u64,
        now: std::time::Instant,
    ) -> bool {
        if self.last_prune.is_none_or(|last| {
            now.saturating_duration_since(last) >= Duration::from_secs(2)
        }) || self.seen.len() >= MAX_CLUSTER_RELAY_DEDUP
        {
            self.seen.retain(|_, seen| {
                now.saturating_duration_since(*seen)
                    <= CLUSTER_RELAY_DEDUP_TTL
            });
            self.last_prune = Some(now);
        }
        if self.seen.len() >= MAX_CLUSTER_RELAY_DEDUP {
            return false;
        }
        self.seen.insert((origin, id), now).is_none()
    }
}

async fn relay_worker(
    peer: SocketAddr,
    key: &[u8; 32],
    local_server_id: [u8; 16],
    mut receiver: broadcast::Receiver<ClusterRelayEvent>,
    metrics: Arc<ClusterMetrics>,
    relay_bus: ClusterRelayBus,
) {
    loop {
        let connected =
            connect_cluster_session_with_fallback(peer, key, local_server_id)
                .await;
        let Ok(session) = connected else {
            tokio::time::sleep(Duration::from_millis(250)).await;
            continue;
        };
        let peer_id = session.peer_server_id;
        let wire_version = session.wire_version;
        if let Some(peer_id) = peer_id {
            relay_bus.observe_peer(peer_id);
        }
        let (mut writer, mut reader) = session.into_split();
        let (incoming_tx, mut incoming_rx) =
            mpsc::channel::<Result<ClusterMessage, ClusterError>>(32);
        let reader_task = tokio::spawn(async move {
            loop {
                let message = reader.receive().await;
                let failed = message.is_err();
                if incoming_tx.send(message).await.is_err() || failed {
                    break;
                }
            }
        });
        loop {
            let message = tokio::select! {
                event = receiver.recv() => {
                    let event = match event {
                        Ok(event) => event,
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            metrics
                                .relay_failed_packets
                                .fetch_add(skipped, Ordering::Relaxed);
                            continue;
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            reader_task.abort();
                            return;
                        }
                    };
                    match event {
                        ClusterRelayEvent::Packet(packet) => {
                            if wire_version < CLUSTER_WIRE_VERSION_V2
                                || packet.exclude == peer_id
                            {
                                continue;
                            }
                            if let Some(target) = packet.target {
                                if Some(target) != peer_id
                                    && relay_bus.peer_reachable(target)
                                {
                                    continue;
                                }
                            }
                            ClusterMessage::ForwardRelay {
                                origin: packet.origin,
                                id: packet.id,
                                ttl: packet.ttl,
                                target: packet.target,
                                network_id: packet.network_id,
                                envelope: packet.envelope,
                            }
                        }
                        ClusterRelayEvent::Ack(ack) => {
                            if wire_version < CLUSTER_WIRE_VERSION_V2
                                || ack.exclude == peer_id
                            {
                                continue;
                            }
                            if Some(ack.origin) != peer_id
                                && relay_bus.peer_reachable(ack.origin)
                            {
                                continue;
                            }
                            ClusterMessage::ForwardAck {
                                origin: ack.origin,
                                id: ack.id,
                                delivered: ack.delivered,
                            }
                        }
                    }
                }
                incoming = incoming_rx.recv() => {
                    match incoming {
                        Some(Ok(ClusterMessage::ForwardAck {
                            origin,
                            id,
                            delivered,
                        })) => {
                            let _ = relay_bus.complete_ack(
                                origin,
                                id,
                                delivered,
                            );
                            if origin != local_server_id {
                                let _ = relay_bus.publish_ack(
                                    ClusterForwardAck {
                                        origin,
                                        id,
                                        delivered,
                                        exclude: peer_id,
                                    },
                                );
                            }
                            continue;
                        }
                        _ => break,
                    }
                }
            };
            let is_relay = matches!(message, ClusterMessage::ForwardRelay { .. });
            if !matches!(
                timeout(MESSAGE_TIMEOUT, writer.send(&message)).await,
                Ok(Ok(()))
            ) {
                metrics
                    .relay_failed_packets
                    .fetch_add(1, Ordering::Relaxed);
                break;
            }
            if is_relay {
                metrics
                    .relay_forwarded_packets
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        reader_task.abort();
        if let Some(peer_id) = peer_id {
            relay_bus.forget_peer(peer_id);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn request_deliver_relay(
    commands: &mpsc::Sender<ClusterCommand>,
    network_id: [u8; 16],
    envelope: Bytes,
) -> Result<bool, ClusterError> {
    let (reply, response) = oneshot::channel();
    commands
        .send(ClusterCommand::DeliverRelay {
            network_id,
            envelope,
            reply,
        })
        .await
        .map_err(|_| ClusterError::KernelClosed)?;
    response
        .await
        .map_err(|_| ClusterError::KernelClosed)
}

async fn request_export(
    commands: &mpsc::Sender<ClusterCommand>,
    after: Option<RegistryCursor>,
    limit: usize,
) -> Result<(Vec<ReplicaRecord>, Option<RegistryCursor>), ClusterError> {
    let (reply, response) = oneshot::channel();
    commands
        .send(ClusterCommand::ExportPage {
            after,
            limit,
            reply,
        })
        .await
        .map_err(|_| ClusterError::KernelClosed)?;
    response
        .await
        .map_err(|_| ClusterError::KernelClosed)?
        .map_err(ClusterError::Registry)
}

async fn request_import(
    commands: &mpsc::Sender<ClusterCommand>,
    records: Vec<ReplicaRecord>,
) -> Result<u16, ClusterError> {
    if records.is_empty() {
        return Ok(0);
    }
    if records.len() > MAX_CLUSTER_BATCH_RECORDS {
        return Err(ClusterError::Protocol(
            "invalid cluster record batch size",
        ));
    }
    let (reply, response) = oneshot::channel();
    commands
        .send(ClusterCommand::ImportBatch { records, reply })
        .await
        .map_err(|_| ClusterError::KernelClosed)?;
    response
        .await
        .map_err(|_| ClusterError::KernelClosed)?
        .map_err(ClusterError::Registry)
}

async fn request_export_revocations(
    commands: &mpsc::Sender<ClusterCommand>,
) -> Result<Vec<Vec<u8>>, ClusterError> {
    let (reply, response) = oneshot::channel();
    commands
        .send(ClusterCommand::ExportRevocations { reply })
        .await
        .map_err(|_| ClusterError::KernelClosed)?;
    response.await.map_err(|_| ClusterError::KernelClosed)
}

async fn request_import_revocations(
    commands: &mpsc::Sender<ClusterCommand>,
    lists: Vec<Vec<u8>>,
) -> Result<u16, ClusterError> {
    if lists.len() > MAX_CLUSTER_REVOCATION_LISTS
        || lists
            .iter()
            .try_fold(0usize, |total, list| {
                total.checked_add(list.len())
            })
            .is_none_or(|total| total > MAX_CLUSTER_REVOCATION_BYTES)
    {
        return Err(ClusterError::Protocol(
            "invalid cluster revocation list batch size",
        ));
    }
    let (reply, response) = oneshot::channel();
    commands
        .send(ClusterCommand::ImportRevocations { lists, reply })
        .await
        .map_err(|_| ClusterError::KernelClosed)?;
    response
        .await
        .map_err(|_| ClusterError::KernelClosed)?
        .map_err(ClusterError::Revocation)
}

fn require_cluster_v3(version_three: bool) -> Result<(), ClusterError> {
    if version_three {
        Ok(())
    } else {
        Err(ClusterError::Protocol(
            "cluster revocation sync requires wire version 3",
        ))
    }
}

fn require_cluster_v4(version_four: bool) -> Result<(), ClusterError> {
    if version_four {
        Ok(())
    } else {
        Err(ClusterError::Protocol(
            "cluster consensus requires wire version 4",
        ))
    }
}

fn validate_consensus_settings(
    consensus: &ClusterConsensusSettings,
    settings: &ClusterSettings,
) -> Result<(), String> {
    if settings.listen.is_none() {
        return Err(
            "cluster consensus requires a cluster listen address".to_string(),
        );
    }
    if consensus.advertise.port() == 0
        || consensus.advertise.ip().is_unspecified()
    {
        return Err(
            "cluster consensus advertise address must be dialable".to_string(),
        );
    }
    if consensus.state_file.as_os_str().is_empty() {
        return Err(
            "cluster consensus state file must not be empty".to_string(),
        );
    }
    if consensus.election_timeout_min_ms < 100
        || consensus.election_timeout_max_ms > 60_000
        || consensus.election_timeout_max_ms
            < consensus.election_timeout_min_ms
    {
        return Err(
            "cluster consensus election timeouts are invalid".to_string(),
        );
    }
    if consensus.heartbeat_interval_ms < 25
        || consensus.heartbeat_interval_ms >= consensus.election_timeout_min_ms
    {
        return Err(
            "cluster consensus heartbeat interval is invalid".to_string(),
        );
    }
    if settings.peers.len() + 1 > MAX_RAFT_MEMBERS {
        return Err(format!(
            "cluster consensus supports at most {MAX_RAFT_MEMBERS} initial members"
        ));
    }
    if settings.peers.contains(&consensus.advertise) {
        return Err(
            "cluster consensus peers must not contain the local advertise address"
                .to_string(),
        );
    }
    Ok(())
}

fn derive_cluster_node_id(
    key: &[u8; 32],
    advertise: SocketAddr,
) -> [u8; 16] {
    let mut encoded = Vec::with_capacity(32);
    encode_socket_addr(&mut encoded, advertise);
    let mut digest = Hasher::new_keyed(key);
    digest.update(CLUSTER_NODE_ID_DOMAIN);
    digest.update(&encoded);
    let hash = digest.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&hash.as_bytes()[..16]);
    id
}

fn encode_revocation_lists(out: &mut Vec<u8>, lists: &[Vec<u8>]) {
    debug_assert!(lists.len() <= MAX_CLUSTER_REVOCATION_LISTS);
    out.extend_from_slice(&(lists.len() as u16).to_be_bytes());
    for list in lists {
        let length = u16::try_from(list.len())
            .expect("signed revocation list fits in u16");
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(list);
    }
}

fn decode_revocation_lists(
    input: &mut WireReader<'_>,
) -> Result<Vec<Vec<u8>>, ClusterError> {
    let count = usize::from(input.u16()?);
    if count > MAX_CLUSTER_REVOCATION_LISTS {
        return Err(ClusterError::Protocol(
            "too many revocation lists in cluster message",
        ));
    }
    let mut total = 0usize;
    let mut lists = Vec::with_capacity(count);
    for _ in 0..count {
        let length = usize::from(input.u16()?);
        total = total.checked_add(length).ok_or(
            ClusterError::Protocol(
                "cluster revocation list size overflow",
            ),
        )?;
        if total > MAX_CLUSTER_REVOCATION_BYTES {
            return Err(ClusterError::Protocol(
                "cluster revocation lists are too large",
            ));
        }
        lists.push(input.take(length)?.to_vec());
    }
    Ok(lists)
}

fn encode_records(
    out: &mut Vec<u8>,
    records: &[ReplicaRecord],
    include_owner: bool,
) {
    out.extend_from_slice(&(records.len() as u16).to_be_bytes());
    for replica in records {
        let signed = replica.signed.encode();
        out.extend_from_slice(&(signed.len() as u32).to_be_bytes());
        out.extend_from_slice(&signed);
        encode_socket_addr(out, replica.source);
        out.extend_from_slice(
            &replica.remaining_ttl_secs.to_be_bytes(),
        );
        if include_owner {
            match replica.owner {
                Some(owner) => {
                    out.push(1);
                    out.extend_from_slice(&owner);
                }
                None => out.push(0),
            }
        }
    }
}

fn decode_records(
    input: &mut WireReader<'_>,
    include_owner: bool,
) -> Result<Vec<ReplicaRecord>, ClusterError> {
    let count = usize::from(input.u16()?);
    if count > MAX_CLUSTER_BATCH_RECORDS {
        return Err(ClusterError::Protocol(
            "too many replica records in cluster message",
        ));
    }
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        let length = input.u32()? as usize;
        let bytes = input.take(length)?;
        let signed = bincore_signal::SignedPeerRecord::decode(bytes)
            .map_err(|_| {
                ClusterError::Protocol("invalid signed peer record")
            })?;
        let source = decode_socket_addr(input)?;
        let remaining_ttl_secs = input.u32()?;
        if remaining_ttl_secs > signed.record.ttl_secs {
            return Err(ClusterError::Protocol(
                "replica TTL exceeds signed record TTL",
            ));
        }
        let owner = if include_owner {
            match input.u8()? {
                0 => None,
                1 => {
                    let mut owner = [0u8; 16];
                    owner.copy_from_slice(input.take(16)?);
                    Some(owner)
                }
                _ => {
                    return Err(ClusterError::Protocol(
                        "invalid replica owner marker",
                    ))
                }
            }
        } else {
            None
        };
        records.push(ReplicaRecord {
            signed,
            source,
            remaining_ttl_secs,
            owner,
        });
    }
    Ok(records)
}

fn encode_cursor(out: &mut Vec<u8>, cursor: Option<RegistryCursor>) {
    match cursor {
        Some(cursor) => {
            out.push(1);
            out.extend_from_slice(&cursor.network_id);
            out.extend_from_slice(cursor.node_id.as_bytes());
        }
        None => out.push(0),
    }
}

fn encode_optional_server_id(
    out: &mut Vec<u8>,
    server_id: Option<[u8; 16]>,
) {
    match server_id {
        Some(server_id) => {
            out.push(1);
            out.extend_from_slice(&server_id);
        }
        None => out.push(0),
    }
}

fn decode_optional_server_id(
    input: &mut WireReader<'_>,
) -> Result<Option<[u8; 16]>, ClusterError> {
    match input.u8()? {
        0 => Ok(None),
        1 => {
            let mut server_id = [0u8; 16];
            server_id.copy_from_slice(input.take(16)?);
            Ok(Some(server_id))
        }
        _ => Err(ClusterError::Protocol(
            "invalid optional server id",
        )),
    }
}

fn decode_cursor(
    input: &mut WireReader<'_>,
) -> Result<Option<RegistryCursor>, ClusterError> {
    match input.u8()? {
        0 => Ok(None),
        1 => {
            let mut network_id = [0u8; 16];
            network_id.copy_from_slice(input.take(16)?);
            let mut node_id = [0u8; 16];
            node_id.copy_from_slice(input.take(16)?);
            Ok(Some(RegistryCursor {
                network_id,
                node_id: bincore_proto::NodeId(node_id),
            }))
        }
        _ => Err(ClusterError::Protocol("invalid registry cursor")),
    }
}

fn encode_socket_addr(out: &mut Vec<u8>, address: SocketAddr) {
    match address {
        SocketAddr::V4(address) => {
            out.push(4);
            out.extend_from_slice(&address.ip().octets());
            out.extend_from_slice(&address.port().to_be_bytes());
        }
        SocketAddr::V6(address) => {
            out.push(6);
            out.extend_from_slice(&address.ip().octets());
            out.extend_from_slice(&address.port().to_be_bytes());
        }
    }
}

fn decode_socket_addr(
    input: &mut WireReader<'_>,
) -> Result<SocketAddr, ClusterError> {
    let ip = match input.u8()? {
        4 => {
            let mut bytes = [0u8; 4];
            bytes.copy_from_slice(input.take(4)?);
            IpAddr::V4(Ipv4Addr::from(bytes))
        }
        6 => {
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(input.take(16)?);
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => {
            return Err(ClusterError::Protocol(
                "invalid replica source address family",
            ))
        }
    };
    let port = input.u16()?;
    Ok(SocketAddr::new(ip, port))
}

struct WireReader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> WireReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], ClusterError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(ClusterError::Protocol(
                "cluster message length overflow",
            ))?;
        if end > self.bytes.len() {
            return Err(ClusterError::Protocol(
                "cluster message is truncated",
            ));
        }
        let value = &self.bytes[self.position..end];
        self.position = end;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, ClusterError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ClusterError> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().unwrap(),
        ))
    }

    fn u32(&mut self) -> Result<u32, ClusterError> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().unwrap(),
        ))
    }

    fn u64(&mut self) -> Result<u64, ClusterError> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().unwrap(),
        ))
    }

    fn finish(&self) -> Result<(), ClusterError> {
        if self.position == self.bytes.len() {
            Ok(())
        } else {
            Err(ClusterError::Protocol(
                "cluster message has trailing bytes",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bincore_crypto::Identity;
    use bincore_proto::NodeId;
    use bincore_punch::{Candidate, CandidateKind};
    use bincore_signal::PeerRecord;

    fn replica(seed: u8) -> ReplicaRecord {
        let identity = Identity::from_seed([seed; 32]);
        let signed = PeerRecord {
            network_id: [9u8; 16],
            node_id: identity.node_id(),
            ed25519_public: identity.ed25519_public(),
            seq: 7,
            ttl_secs: 120,
            candidates: vec![Candidate::new(
                CandidateKind::ServerReflexive,
                "203.0.113.10:4444".parse().unwrap(),
            )],
        }
        .sign(&identity)
        .unwrap();
        ReplicaRecord {
            signed,
            source: "198.51.100.8:51820".parse().unwrap(),
            remaining_ttl_secs: 91,
            owner: Some([5u8; 16]),
        }
    }

    #[test]
    fn cluster_message_roundtrips_records_and_cursors() {
        let record = replica(11);
        let cursor = RegistryCursor {
            network_id: [9u8; 16],
            node_id: NodeId([7u8; 16]),
        };
        let messages = [
            ClusterMessage::PullPage {
                after: Some(cursor),
                limit: 64,
            },
            ClusterMessage::PullPageResponse {
                records: vec![record.clone()],
                next: Some(cursor),
            },
            ClusterMessage::PushBatch {
                records: vec![record],
            },
            ClusterMessage::PushAck { accepted: 1 },
            ClusterMessage::ForwardRelay {
                origin: [3u8; 16],
                id: 99,
                ttl: 2,
                target: Some([8u8; 16]),
                network_id: [9u8; 16],
                envelope: Bytes::from(vec![0x5au8; 32]),
            },
            ClusterMessage::PullRevocations,
            ClusterMessage::RevocationSnapshot {
                lists: vec![vec![1, 2, 3], vec![4, 5, 6]],
            },
            ClusterMessage::PushRevocations {
                lists: vec![vec![7, 8, 9]],
            },
            ClusterMessage::RevocationAck { applied: 2 },
        ];
        for message in messages {
            let encoded = message.encode();
            assert_eq!(ClusterMessage::decode(&encoded).unwrap(), message);
        }
    }

    #[tokio::test]
    async fn authenticated_session_encrypts_both_directions() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let key = [44u8; 32];
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let server_id = [21u8; 16];
            let mut session =
                accept_cluster_session(stream, &key, server_id).await.unwrap();
            let message = session.receive().await.unwrap();
            assert!(matches!(message, ClusterMessage::PullPage { .. }));
            assert_eq!(session.peer_server_id, Some([22u8; 16]));
            assert_eq!(session.wire_version, CLUSTER_WIRE_VERSION);
            session
                .send(&ClusterMessage::PushAck { accepted: 3 })
                .await
                .unwrap();
        });
        let stream = TcpStream::connect(address).await.unwrap();
        let mut client =
            connect_cluster_session(stream, &key, [22u8; 16]).await.unwrap();
        assert_eq!(client.peer_server_id, Some([21u8; 16]));
        assert_eq!(client.wire_version, CLUSTER_WIRE_VERSION);
        client
            .send(&ClusterMessage::PullPage {
                after: None,
                limit: 32,
            })
            .await
            .unwrap();
        assert!(matches!(
            client.receive().await.unwrap(),
            ClusterMessage::PushAck { accepted: 3 }
        ));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_wrong_cluster_key_is_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            accept_cluster_session(stream, &[1u8; 32], [1u8; 16]).await
        });
        let stream = TcpStream::connect(address).await.unwrap();
        assert!(connect_cluster_session(stream, &[2u8; 32], [2u8; 16])
            .await
            .is_err());
        assert!(server.await.unwrap().is_err());
    }

    #[test]
    fn malformed_messages_and_ttl_inflation_are_rejected() {
        assert!(ClusterMessage::decode(&[1]).is_err());
        let record = replica(33);
        let mut bad = record.clone();
        bad.remaining_ttl_secs = 121;
        let encoded = ClusterMessage::PushBatch {
            records: vec![bad],
        }
        .encode();
        assert!(ClusterMessage::decode(&encoded).is_err());
    }

    #[test]
    fn v1_codec_matches_legacy_layout_and_rejects_relay_extensions() {
        let record = replica(44);
        let push = ClusterMessage::PushBatch {
            records: vec![record.clone()],
        };
        let signed = record.signed.encode();
        let mut legacy = vec![3u8];
        legacy.extend_from_slice(&1u16.to_be_bytes());
        legacy.extend_from_slice(&(signed.len() as u32).to_be_bytes());
        legacy.extend_from_slice(&signed);
        legacy.push(4);
        legacy.extend_from_slice(&[198, 51, 100, 8]);
        legacy.extend_from_slice(&51820u16.to_be_bytes());
        legacy.extend_from_slice(&91u32.to_be_bytes());
        assert_eq!(push.encode_with_version(1), legacy);
        let ClusterMessage::PushBatch {
            records: v1_records,
        } = ClusterMessage::decode_with_version(&legacy, 1).unwrap()
        else {
            panic!("expected PushBatch");
        };
        assert_eq!(v1_records[0].owner, None);
        let ClusterMessage::PushBatch {
            records: v2_records,
        } = ClusterMessage::decode(&push.encode_with_version(2)).unwrap()
        else {
            panic!("expected PushBatch");
        };
        assert_eq!(v2_records[0].owner, Some([5u8; 16]));

        let cursor = RegistryCursor {
            network_id: [9u8; 16],
            node_id: NodeId([7u8; 16]),
        };
        let pull = ClusterMessage::PullPage {
            after: Some(cursor),
            limit: 64,
        };
        let mut legacy_pull = vec![1u8, 1];
        legacy_pull.extend_from_slice(&[9u8; 16]);
        legacy_pull.extend_from_slice(&[7u8; 16]);
        legacy_pull.extend_from_slice(&64u16.to_be_bytes());
        assert_eq!(pull.encode_with_version(1), legacy_pull);
        assert!(ClusterMessage::decode_with_version(&[5u8], 1).is_err());
        assert!(ClusterMessage::decode_with_version(&[6u8], 1).is_err());

        let forwarded = ClusterMessage::ForwardRelay {
            origin: [3u8; 16],
            id: 7,
            ttl: 2,
            target: Some([8u8; 16]),
            network_id: [9u8; 16],
            envelope: Bytes::from(vec![0x5au8; 32]),
        };
        assert_eq!(
            ClusterMessage::decode_with_version(
                &forwarded.encode_with_version(2),
                2,
            )
            .unwrap(),
            forwarded
        );
        assert!(ClusterMessage::decode_with_version(
            &[7u8],
            2,
        )
        .is_err());
        assert!(ClusterMessage::decode_with_version(
            &[10u8, 0, 1],
            2,
        )
        .is_err());
        assert_eq!(
            ClusterMessage::decode_with_version(
                &ClusterMessage::PushRevocations {
                    lists: vec![vec![1, 2, 3]],
                }
                .encode_with_version(3),
                3,
            )
            .unwrap(),
            ClusterMessage::PushRevocations {
                lists: vec![vec![1, 2, 3]],
            }
        );
    }

    #[tokio::test]
    async fn server_accepts_a_v1_client_and_negotiates_down() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let key = [55u8; 32];
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut session =
                accept_cluster_session(stream, &key, [12u8; 16])
                    .await
                    .unwrap();
            assert_eq!(session.wire_version, 1);
            assert!(matches!(
                session.receive().await.unwrap(),
                ClusterMessage::PullPage { .. }
            ));
            session
                .send(&ClusterMessage::PushAck { accepted: 0 })
                .await
                .unwrap();
        });
        let stream = TcpStream::connect(address).await.unwrap();
        let mut client = connect_cluster_session_with_max_version(
            stream,
            &key,
            [21u8; 16],
            1,
        )
        .await
        .unwrap();
        assert_eq!(client.wire_version, 1);
        assert_eq!(client.peer_server_id, None);
        client
            .send(&ClusterMessage::PullPage {
                after: None,
                limit: 8,
            })
            .await
            .unwrap();
        assert_eq!(
            client.receive().await.unwrap(),
            ClusterMessage::PushAck { accepted: 0 }
        );
        server.await.unwrap();
    }

    fn legacy_v1_mac(
        key: &[u8; 32],
        domain: &[u8],
        server_nonce: &[u8; 32],
        client_nonce: &[u8; 32],
        timestamp: u64,
    ) -> [u8; 32] {
        let mut digest = blake3::Hasher::new_keyed(key);
        digest.update(domain);
        digest.update(server_nonce);
        digest.update(client_nonce);
        digest.update(&timestamp.to_be_bytes());
        *digest.finalize().as_bytes()
    }

    fn legacy_v1_frame(
        key: &[u8; 32],
        counter: u64,
        plaintext: &[u8],
    ) -> Vec<u8> {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_be_bytes());
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: CLUSTER_FRAME_AAD_V1,
                },
            )
            .unwrap();
        let mut frame = Vec::new();
        frame.extend_from_slice(&CLUSTER_FRAME_MAGIC);
        frame.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
        frame.extend_from_slice(&ciphertext);
        frame
    }

    async fn read_legacy_v1_frame(
        stream: &mut TcpStream,
        key: &[u8; 32],
        counter: u64,
    ) -> Vec<u8> {
        let mut header = [0u8; 8];
        stream.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[..4], &CLUSTER_FRAME_MAGIC);
        let length =
            u32::from_be_bytes(header[4..8].try_into().unwrap()) as usize;
        let mut ciphertext = vec![0u8; length];
        stream.read_exact(&mut ciphertext).await.unwrap();
        let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_be_bytes());
        cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: CLUSTER_FRAME_AAD_V1,
                },
            )
            .unwrap()
    }

    #[tokio::test]
    async fn new_server_interoperates_with_raw_legacy_v1_client_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let key = [77u8; 32];
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut session =
                accept_cluster_session(stream, &key, [9u8; 16])
                    .await
                    .unwrap();
            assert_eq!(session.wire_version, 1);
            assert_eq!(session.peer_server_id, None);
            assert_eq!(
                session.receive().await.unwrap(),
                ClusterMessage::PullPage {
                    after: None,
                    limit: 8,
                }
            );
            session
                .send(&ClusterMessage::PushAck { accepted: 0 })
                .await
                .unwrap();
        });

        let mut raw = TcpStream::connect(address).await.unwrap();
        let mut challenge = [0u8; 37];
        raw.read_exact(&mut challenge).await.unwrap();
        assert_eq!(&challenge[..4], &CLUSTER_HANDSHAKE_MAGIC);
        assert_eq!(challenge[4], 1);
        let mut server_nonce = [0u8; 32];
        server_nonce.copy_from_slice(&challenge[5..37]);
        let client_nonce = [7u8; 32];
        let timestamp = unix_now_secs();
        let hello_mac = legacy_v1_mac(
            &key,
            b"bincore-cluster-client-hello-v1",
            &server_nonce,
            &client_nonce,
            timestamp,
        );
        let mut hello = Vec::with_capacity(77);
        hello.extend_from_slice(&CLUSTER_HANDSHAKE_MAGIC);
        hello.push(1);
        hello.extend_from_slice(&client_nonce);
        hello.extend_from_slice(&timestamp.to_be_bytes());
        hello.extend_from_slice(&hello_mac);
        assert_eq!(hello.len(), 77);
        raw.write_all(&hello).await.unwrap();
        raw.flush().await.unwrap();

        let mut response = [0u8; 37];
        raw.read_exact(&mut response).await.unwrap();
        assert_eq!(&response[..4], &CLUSTER_HANDSHAKE_MAGIC);
        assert_eq!(response[4], 1);
        let expected_server_mac = legacy_v1_mac(
            &key,
            b"bincore-cluster-server-hello-v1",
            &server_nonce,
            &client_nonce,
            timestamp,
        );
        assert_eq!(&response[5..37], &expected_server_mac);

        let c2s = legacy_v1_mac(
            &key,
            b"bincore-cluster-c2s-key-v1",
            &server_nonce,
            &client_nonce,
            timestamp,
        );
        let s2c = legacy_v1_mac(
            &key,
            b"bincore-cluster-s2c-key-v1",
            &server_nonce,
            &client_nonce,
            timestamp,
        );
        raw.write_all(&legacy_v1_frame(&c2s, 0, &[1, 0, 0, 8]))
            .await
            .unwrap();
        raw.flush().await.unwrap();
        assert_eq!(
            read_legacy_v1_frame(&mut raw, &s2c, 0).await,
            vec![4, 0, 0]
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn new_client_reconnects_and_falls_back_to_legacy_v1_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let key = [88u8; 32];
        let server = tokio::spawn(async move {
            // A legacy server only knows the 77-byte v1 Hello. The new
            // client probes v4, v3 and v2 before falling back.
            let (mut first, _) = listener.accept().await.unwrap();
            let mut challenge = Vec::with_capacity(37);
            challenge.extend_from_slice(&CLUSTER_HANDSHAKE_MAGIC);
            challenge.push(1);
            challenge.extend_from_slice(&[11u8; 32]);
            first.write_all(&challenge).await.unwrap();
            first.flush().await.unwrap();
            let mut header = [0u8; 5];
            first.read_exact(&mut header).await.unwrap();
            assert_eq!(&header[..4], &CLUSTER_HANDSHAKE_MAGIC);
            assert_eq!(header[4], 4);
            drop(first);

            let (mut probe_v3, _) = listener.accept().await.unwrap();
            let mut challenge = Vec::with_capacity(37);
            challenge.extend_from_slice(&CLUSTER_HANDSHAKE_MAGIC);
            challenge.push(1);
            challenge.extend_from_slice(&[11u8; 32]);
            probe_v3.write_all(&challenge).await.unwrap();
            probe_v3.flush().await.unwrap();
            let mut header = [0u8; 5];
            probe_v3.read_exact(&mut header).await.unwrap();
            assert_eq!(header[4], 3);
            drop(probe_v3);

            let (mut probe_v2, _) = listener.accept().await.unwrap();
            let mut challenge = Vec::with_capacity(37);
            challenge.extend_from_slice(&CLUSTER_HANDSHAKE_MAGIC);
            challenge.push(1);
            challenge.extend_from_slice(&[11u8; 32]);
            probe_v2.write_all(&challenge).await.unwrap();
            probe_v2.flush().await.unwrap();
            let mut header = [0u8; 5];
            probe_v2.read_exact(&mut header).await.unwrap();
            assert_eq!(&header[..4], &CLUSTER_HANDSHAKE_MAGIC);
            assert_eq!(header[4], 2);
            drop(probe_v2);

            // Third connection: complete the exact v1 handshake.
            let (mut second, _) = listener.accept().await.unwrap();
            let server_nonce = [12u8; 32];
            let mut challenge = Vec::with_capacity(37);
            challenge.extend_from_slice(&CLUSTER_HANDSHAKE_MAGIC);
            challenge.push(1);
            challenge.extend_from_slice(&server_nonce);
            second.write_all(&challenge).await.unwrap();
            second.flush().await.unwrap();
            let mut hello = [0u8; 77];
            second.read_exact(&mut hello).await.unwrap();
            assert_eq!(&hello[..4], &CLUSTER_HANDSHAKE_MAGIC);
            assert_eq!(hello[4], 1);
            let mut client_nonce = [0u8; 32];
            client_nonce.copy_from_slice(&hello[5..37]);
            let timestamp =
                u64::from_be_bytes(hello[37..45].try_into().unwrap());
            let expected = legacy_v1_mac(
                &key,
                b"bincore-cluster-client-hello-v1",
                &server_nonce,
                &client_nonce,
                timestamp,
            );
            assert_eq!(&hello[45..77], &expected);
            let server_mac = legacy_v1_mac(
                &key,
                b"bincore-cluster-server-hello-v1",
                &server_nonce,
                &client_nonce,
                timestamp,
            );
            let mut response = Vec::with_capacity(37);
            response.extend_from_slice(&CLUSTER_HANDSHAKE_MAGIC);
            response.push(1);
            response.extend_from_slice(&server_mac);
            second.write_all(&response).await.unwrap();
            second.flush().await.unwrap();
            let c2s = legacy_v1_mac(
                &key,
                b"bincore-cluster-c2s-key-v1",
                &server_nonce,
                &client_nonce,
                timestamp,
            );
            let s2c = legacy_v1_mac(
                &key,
                b"bincore-cluster-s2c-key-v1",
                &server_nonce,
                &client_nonce,
                timestamp,
            );
            assert_eq!(
                read_legacy_v1_frame(&mut second, &c2s, 0).await,
                vec![1, 0, 0, 8]
            );
            second
                .write_all(&legacy_v1_frame(&s2c, 0, &[4, 0, 0]))
                .await
                .unwrap();
            second.flush().await.unwrap();
        });

        let mut client = connect_cluster_session_with_fallback(
            address,
            &key,
            [21u8; 16],
        )
        .await
        .unwrap();
        assert_eq!(client.wire_version, 1);
        assert_eq!(client.peer_server_id, None);
        client
            .send(&ClusterMessage::PullPage {
                after: None,
                limit: 8,
            })
            .await
            .unwrap();
        assert_eq!(
            client.receive().await.unwrap(),
            ClusterMessage::PushAck { accepted: 0 }
        );
        server.await.unwrap();
    }

    #[test]
    fn pending_relay_retries_then_times_out_and_ack_removes_job() {
        let bus = ClusterRelayBus::new(3, [41u8; 16]);
        let mut receiver = bus.subscribe();
        assert!(bus.forward(
            [9u8; 16],
            Bytes::from(vec![7u8; 32]),
            None,
        ));
        let initial = match receiver.try_recv().unwrap() {
            ClusterRelayEvent::Packet(packet) => packet,
            ClusterRelayEvent::Ack(_) => panic!("expected relay packet"),
        };
        let started = StdInstant::now();
        bus.drive_pending_relays_at(
            started + CLUSTER_RELAY_RETRY_INTERVAL + Duration::from_millis(1),
        );
        let retried = match receiver.try_recv().unwrap() {
            ClusterRelayEvent::Packet(packet) => packet,
            ClusterRelayEvent::Ack(_) => panic!("expected retry packet"),
        };
        assert_eq!(
            initial.envelope.as_ptr(),
            retried.envelope.as_ptr()
        );
        assert_eq!(retried.origin, bus.server_id());
        assert_ne!(retried.id, initial.id);
        bus.drive_pending_relays_at(
            started + CLUSTER_RELAY_ACK_TIMEOUT + Duration::from_millis(1),
        );
        assert_eq!(
            bus.metrics.relay_retried_packets.load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            bus.metrics.relay_ack_timeouts.load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            bus.metrics.relay_failed_packets.load(Ordering::Relaxed),
            1
        );

        assert!(bus.forward(
            [9u8; 16],
            Bytes::from(vec![8u8; 32]),
            None,
        ));
        let packet = match receiver.try_recv().unwrap() {
            ClusterRelayEvent::Packet(packet) => packet,
            ClusterRelayEvent::Ack(_) => panic!("expected relay packet"),
        };
        assert!(bus.complete_ack(packet.origin, packet.id, true));
        assert_eq!(
            bus.metrics
                .relay_acknowledged_packets
                .load(Ordering::Relaxed),
            1
        );
        assert!(bus
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_empty());
    }

    #[tokio::test]
    async fn v3_client_reconnects_and_falls_back_to_a_v2_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let key = [89u8; 32];
        let server_id = [31u8; 16];
        let client_id = [32u8; 16];
        let server = tokio::spawn(async move {
            let (mut probe_v4, _) = listener.accept().await.unwrap();
            let mut challenge = Vec::with_capacity(37);
            challenge.extend_from_slice(&CLUSTER_HANDSHAKE_MAGIC);
            challenge.push(1);
            challenge.extend_from_slice(&[13u8; 32]);
            probe_v4.write_all(&challenge).await.unwrap();
            probe_v4.flush().await.unwrap();
            let mut header = [0u8; 5];
            probe_v4.read_exact(&mut header).await.unwrap();
            assert_eq!(&header[..4], &CLUSTER_HANDSHAKE_MAGIC);
            assert_eq!(header[4], 4);
            drop(probe_v4);

            let (mut probe_v3, _) = listener.accept().await.unwrap();
            let mut challenge = Vec::with_capacity(37);
            challenge.extend_from_slice(&CLUSTER_HANDSHAKE_MAGIC);
            challenge.push(1);
            challenge.extend_from_slice(&[13u8; 32]);
            probe_v3.write_all(&challenge).await.unwrap();
            probe_v3.flush().await.unwrap();
            let mut header = [0u8; 5];
            probe_v3.read_exact(&mut header).await.unwrap();
            assert_eq!(&header[..4], &CLUSTER_HANDSHAKE_MAGIC);
            assert_eq!(header[4], 3);
            drop(probe_v3);

            let (mut v2, _) = listener.accept().await.unwrap();
            let server_nonce = [14u8; 32];
            let mut challenge = Vec::with_capacity(37);
            challenge.extend_from_slice(&CLUSTER_HANDSHAKE_MAGIC);
            challenge.push(1);
            challenge.extend_from_slice(&server_nonce);
            v2.write_all(&challenge).await.unwrap();
            v2.flush().await.unwrap();
            let mut hello = [0u8; 93];
            v2.read_exact(&mut hello).await.unwrap();
            assert_eq!(&hello[..4], &CLUSTER_HANDSHAKE_MAGIC);
            assert_eq!(hello[4], 2);
            assert_eq!(&hello[5..21], &client_id);
            let mut client_nonce = [0u8; 32];
            client_nonce.copy_from_slice(&hello[21..53]);
            let timestamp =
                u64::from_be_bytes(hello[53..61].try_into().unwrap());
            let expected = client_hello_mac_v2(
                &key,
                &client_id,
                &server_nonce,
                &client_nonce,
                timestamp,
            );
            assert_eq!(&hello[61..93], &expected);
            let server_mac = server_hello_mac_v2(
                &key,
                &server_id,
                &client_id,
                &server_nonce,
                &client_nonce,
                timestamp,
            );
            let mut response = Vec::with_capacity(53);
            response.extend_from_slice(&CLUSTER_HANDSHAKE_MAGIC);
            response.push(2);
            response.extend_from_slice(&server_id);
            response.extend_from_slice(&server_mac);
            v2.write_all(&response).await.unwrap();
            v2.flush().await.unwrap();
        });

        let client = connect_cluster_session_with_fallback(
            address,
            &key,
            client_id,
        )
        .await
        .unwrap();
        assert_eq!(client.wire_version, 2);
        assert_eq!(client.peer_server_id, Some(server_id));
        server.await.unwrap();
    }

    #[test]
    fn timestamp_window_is_bounded() {
        assert!(verify_timestamp(1_000, 1_000).is_ok());
        assert!(verify_timestamp(1_300, 1_000).is_ok());
        assert!(verify_timestamp(1_301, 1_000).is_err());
    }
}
