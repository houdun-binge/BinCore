use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bincore_crypto::SignedRevocationList;
use bincore_punch::{
    encode_binding_success, parse_binding_request, STUN_MAGIC_COOKIE,
};
use bincore_proto::NodeId;
use bincore_relay::{RelayWireMessage, TlsFrame};
use bincore_signal::{RelayEnvelope, SignalMessage, RELAY_MAGIC, SIGNAL_MAGIC};
use bytes::Bytes;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::admission::{AdmissionLimiter, PreAuthConfig};
use crate::cluster::{
    ClusterCommand, ClusterEndpoint, ClusterRelayBus,
    ClusterRuntimeStats,
};
use crate::poll::PollServerEndpoint;
use crate::relay_policy::{
    RelayImmediateSubmit, RelayJob, RelaySubmit, RelayTraffic,
};
use crate::revocation::ServerRevocationStore;
use crate::tls::{
    event_channel, PlainWebSocketEndpoint, TlsHub, TlsServerEndpoint,
    RelayForwardOutcome, TlsServerEvent,
};
use crate::{
    Registry, RegistryState, RelayConnectionSnapshot, RelayPolicyState,
    RegisteredClientSnapshot, ServerConfig, ServerControl, ServerError,
    ServerSnapshot,
};

const REGISTRY_STATE_FLUSH_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Clone)]
pub struct UdpSockets {
    primary: Arc<UdpSocket>,
    secondary: Option<Arc<UdpSocket>>,
    primary_is_v6: bool,
}

impl UdpSockets {
    pub fn single(socket: UdpSocket) -> Self {
        let primary_is_v6 = socket
            .local_addr()
            .map(|address| address.is_ipv6())
            .unwrap_or(false);
        Self {
            primary: Arc::new(socket),
            secondary: None,
            primary_is_v6,
        }
    }

    pub async fn bind(listen: SocketAddr) -> std::io::Result<Self> {
        if !listen.ip().is_unspecified() {
            return Ok(Self::single(UdpSocket::bind(listen).await?));
        }
        let primary = bind_udp_socket(listen, listen.is_ipv6())?;
        let port = primary.local_addr()?.port();
        let other = if listen.is_ipv6() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)
        };
        let secondary = bind_udp_socket(other, other.is_ipv6())
            .ok()
            .map(Arc::new);
        let primary_is_v6 = primary.local_addr()?.is_ipv6();
        Ok(Self {
            primary: Arc::new(primary),
            secondary,
            primary_is_v6,
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.primary.local_addr()
    }

    pub fn secondary(&self) -> Option<&UdpSocket> {
        self.secondary.as_deref()
    }

    fn socket_for(&self, to: SocketAddr) -> &UdpSocket {
        if to.is_ipv6() == self.primary_is_v6 {
            &self.primary
        } else {
            self.secondary
                .as_deref()
                .unwrap_or(&self.primary)
        }
    }

    pub async fn send_to(
        &self,
        data: &[u8],
        to: SocketAddr,
    ) -> std::io::Result<usize> {
        self.socket_for(to).send_to(data, to).await
    }

    pub fn try_send_to(
        &self,
        data: &[u8],
        to: SocketAddr,
    ) -> std::io::Result<usize> {
        self.socket_for(to).try_send_to(data, to)
    }
}

impl From<UdpSocket> for UdpSockets {
    fn from(socket: UdpSocket) -> Self {
        Self::single(socket)
    }
}

fn bind_udp_socket(
    address: SocketAddr,
    only_v6: bool,
) -> std::io::Result<UdpSocket> {
    let domain = if address.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if address.is_ipv6() {
        socket.set_only_v6(only_v6)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    let socket: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(socket)
}

enum UdpSender<'a> {
    Single(&'a UdpSocket),
    Dual(&'a UdpSockets),
}

impl UdpSender<'_> {
    async fn send_to(
        &self,
        data: &[u8],
        to: SocketAddr,
    ) -> std::io::Result<usize> {
        match self {
            Self::Single(socket) => socket.send_to(data, to).await,
            Self::Dual(socket) => socket.send_to(data, to).await,
        }
    }
}

/// 服务器端内核：在同一个 UDP socket 上同时处理 STUN、信令与中继。
pub struct ServerKernel {
    registry: Registry,
    revocations: ServerRevocationStore,
    relay_traffic: Arc<RelayTraffic>,
    admission: Arc<AdmissionLimiter>,
    cluster_relay: Option<ClusterRelayBus>,
}

impl ServerKernel {
    pub fn new(config: ServerConfig) -> Self {
        Self::with_revocations(config, ServerRevocationStore::disabled())
    }

    pub fn with_revocations(
        config: ServerConfig,
        revocations: ServerRevocationStore,
    ) -> Self {
        Self {
            registry: Registry::with_revocations(
                config,
                revocations.clone(),
            ),
            revocations,
            relay_traffic: Arc::new(RelayTraffic::with_policy(
                Instant::now(),
                config.relay_rate_limit_kbps,
                config.relay_rate_limit_per_node_kbps,
                config.relay_rate_limit_per_network_kbps,
                config.relay_queue,
            )),
            admission: Arc::new(AdmissionLimiter::new(
                PreAuthConfig {
                    udp_packets_per_sec_per_ip: config
                        .preauth_udp_packets_per_sec_per_ip,
                    connections_per_sec_per_ip: config
                        .preauth_connections_per_sec_per_ip,
                },
                Instant::now(),
            )),
            cluster_relay: None,
        }
    }

    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    pub fn revocations(&self) -> &ServerRevocationStore {
        &self.revocations
    }

    pub(crate) fn relay_traffic(&self) -> Arc<RelayTraffic> {
        Arc::clone(&self.relay_traffic)
    }

    fn drive_relay_queue(&self) {
        for job in self.relay_traffic.drain_ready(Instant::now()) {
            let _ = job();
        }
    }

    pub(crate) fn admission(&self) -> Arc<AdmissionLimiter> {
        Arc::clone(&self.admission)
    }

    pub(crate) fn attach_cluster_relay(
        &mut self,
        relay: ClusterRelayBus,
    ) {
        self.cluster_relay = Some(relay);
    }

    fn local_server_id(&self) -> Option<[u8; 16]> {
        self.cluster_relay.as_ref().map(ClusterRelayBus::server_id)
    }

    pub(crate) fn relay_owner(
        &mut self,
        network_id: [u8; 16],
        target: NodeId,
        now_secs: u64,
    ) -> Option<Option<[u8; 16]>> {
        self.registry.lookup_owner(&network_id, target, now_secs)
    }

    fn owns_relay_destination(&self, owner: Option<[u8; 16]>) -> bool {
        owner.is_none_or(|owner| self.local_server_id() == Some(owner))
    }

    pub fn snapshot(
        &mut self,
        now_secs: u64,
        started_secs: u64,
    ) -> ServerSnapshot {
        self.snapshot_with_services(
            now_secs,
            started_secs,
            Vec::new(),
            ClusterRuntimeStats::default(),
        )
    }

    pub(crate) fn snapshot_with_services(
        &mut self,
        now_secs: u64,
        started_secs: u64,
        connections: Vec<RelayConnectionSnapshot>,
        cluster: ClusterRuntimeStats,
    ) -> ServerSnapshot {
        let stats = self.registry.stats(now_secs);
        let clients = self
            .registry
            .registered_nodes(now_secs)
            .into_iter()
            .map(|node| RegisteredClientSnapshot {
                network_id: node.network_id,
                node_id: node.node_id,
                source: node.source,
                sequence: node.sequence,
                remaining_ttl_secs: node.remaining_ttl_secs,
                candidates: node.candidates,
                owner: node.owner,
            })
            .collect();
        let hex_id = |id: [u8; 16]| -> String {
            if id == [0u8; 16] {
                String::new()
            } else {
                id.iter().map(|byte| format!("{byte:02x}")).collect()
            }
        };
        let consensus_node_id = hex_id(cluster.consensus_node_id);
        let consensus_leader_id = hex_id(cluster.consensus_leader_id);
        ServerSnapshot {
            version: bincore_proto::VERSION,
            registered_nodes: stats.registered_nodes,
            networks: stats.networks,
            max_ttl_secs: self.registry.config().max_ttl_secs,
            max_records: self.registry.config().max_records,
            max_records_per_ip: self.registry.config().max_records_per_ip,
            uptime_secs: now_secs.saturating_sub(started_secs),
            connections,
            clients,
            cluster_enabled: cluster.enabled,
            cluster_peers: cluster.peers,
            cluster_sync_successes: cluster.sync_successes,
            cluster_sync_failures: cluster.sync_failures,
            cluster_imported_records: cluster.imported_records,
            cluster_exported_records: cluster.exported_records,
            cluster_relay_forwarded_packets: cluster
                .relay_forwarded_packets,
            cluster_relay_received_packets: cluster
                .relay_received_packets,
            cluster_relay_delivered_packets: cluster
                .relay_delivered_packets,
            cluster_relay_failed_packets: cluster
                .relay_failed_packets,
            cluster_relay_acknowledged_packets: cluster
                .relay_acknowledged_packets,
            cluster_relay_retried_packets: cluster
                .relay_retried_packets,
            cluster_relay_ack_timeouts: cluster.relay_ack_timeouts,
            cluster_consensus_enabled: cluster.consensus_enabled,
            cluster_consensus_term: cluster.consensus_term,
            cluster_consensus_role: cluster.consensus_role,
            cluster_consensus_node_id: consensus_node_id,
            cluster_consensus_leader_id: consensus_leader_id,
            cluster_consensus_commit_index: cluster.consensus_commit_index,
            cluster_consensus_members: cluster.consensus_members,
            cluster_consensus_discovered: cluster.consensus_discovered,
            relay_traffic: self.relay_traffic.snapshot(),
            preauth: self.admission.snapshot(),
            revocations: self.revocations.snapshot(),
        }
    }

    /// 处理单个数据报。`now_secs` 由调用方传入便于确定性测试。
    pub async fn handle(
        &mut self,
        socket: &UdpSocket,
        data: &[u8],
        from: SocketAddr,
        now_secs: u64,
    ) -> Result<(), ServerError> {
        let sender = UdpSender::Single(socket);
        self.handle_inner(&sender, None, data, from, now_secs).await
    }

    async fn handle_shared(
        &mut self,
        sockets: &UdpSockets,
        data: &[u8],
        from: SocketAddr,
        now_secs: u64,
    ) -> Result<(), ServerError> {
        let sender = UdpSender::Dual(sockets);
        self.handle_inner(
            &sender,
            Some(sockets),
            data,
            from,
            now_secs,
        )
        .await
    }

    async fn handle_inner(
        &mut self,
        socket: &UdpSender<'_>,
        shared_socket: Option<&UdpSockets>,
        data: &[u8],
        from: SocketAddr,
        now_secs: u64,
    ) -> Result<(), ServerError> {
        if is_stun_request(data) {
            if !self.admission.allow_udp(from.ip()) {
                return Ok(());
            }
            let transaction_id = parse_binding_request(data)?;
            let response = encode_binding_success(transaction_id, from);
            socket.send_to(&response, from).await?;
            return Ok(());
        }
        if data.starts_with(&SIGNAL_MAGIC) {
            if !self.admission.allow_udp(from.ip()) {
                return Ok(());
            }
            return self.handle_signal(socket, data, from, now_secs).await;
        }
        if data.starts_with(&RELAY_MAGIC) {
            let (source, destination_id) =
                match RelayEnvelope::decode_endpoints(data) {
                    Ok(endpoints) => endpoints,
                    Err(error) => {
                        let _ = self.admission.allow_udp(from.ip());
                        return Err(error.into());
                    }
                };
            let network_id =
                self.registry.relay_network(from, source, now_secs);
            let destination = self
                .registry
                .resolve_relay_destination(
                    from,
                    source,
                    destination_id,
                    now_secs,
                );
            if let Some(destination) = destination
                .filter(|destination| {
                    self.owns_relay_destination(destination.owner)
                })
            {
                if let Some(shared_socket) = shared_socket {
                    submit_udp_relay_borrowed(
                        &self.relay_traffic,
                        &self.revocations,
                        shared_socket,
                        source,
                        destination_id,
                        network_id,
                        data,
                        destination.source,
                    );
                } else if network_id.is_some_and(|network_id| {
                    !self.revocations.is_revoked(
                        network_id,
                        source,
                    ) && !self.revocations.is_revoked(
                        network_id,
                        destination_id,
                    )
                }) && self.relay_traffic.allow_scoped_at(
                    Instant::now(),
                    source,
                    network_id,
                    data.len(),
                )
                {
                    socket.send_to(data, destination.source).await?;
                    self.relay_traffic.record_forwarded_scoped(
                        Instant::now(),
                        source,
                        network_id,
                        data.len(),
                    );
                }
            } else {
                let target = destination.and_then(|destination| destination.owner);
                if let Some(network_id) = network_id {
                    if let Some(cluster) = &self.cluster_relay {
                        let _ = cluster.forward(
                            network_id,
                            Bytes::from(data.to_vec()),
                            target,
                        );
                    } else {
                        let _ = self.admission.allow_udp(from.ip());
                    }
                } else {
                    let _ = self.admission.allow_udp(from.ip());
                }
            }
            return Ok(());
        }
        let _ = self.admission.allow_udp(from.ip());
        Ok(())
    }

    async fn handle_signal(
        &mut self,
        socket: &UdpSender<'_>,
        data: &[u8],
        from: SocketAddr,
        now_secs: u64,
    ) -> Result<(), ServerError> {
        let message = SignalMessage::decode(data)?;
        if let Some(response) =
            self.respond_signal(message, from, now_secs)?
        {
            socket.send_to(&response.encode(), from).await?;
        }
        Ok(())
    }

    pub(crate) fn respond_signal(
        &mut self,
        message: SignalMessage,
        from: SocketAddr,
        now_secs: u64,
    ) -> Result<Option<SignalMessage>, ServerError> {
        let response = match message {
            SignalMessage::Register(signed) => {
                let owner = self.local_server_id();
                let accepted = matches!(
                    self.registry.register_with_owner(
                        signed,
                        from,
                        now_secs,
                        owner,
                    ),
                    Ok(true)
                );
                Some(SignalMessage::RegisterAck { accepted })
            }
            SignalMessage::Lookup { network_id, target } => {
                let record = self.registry.lookup(&network_id, target, now_secs);
                Some(SignalMessage::LookupResponse { record })
            }
            SignalMessage::ListPeers {
                network_id,
                after,
                limit,
            } => {
                let (records, next) = self.registry.list_page(
                    &network_id,
                    after,
                    usize::from(limit),
                    now_secs,
                );
                Some(SignalMessage::ListPeersResponse { records, next })
            }
            SignalMessage::RegisterAck { .. }
            | SignalMessage::LookupResponse { .. }
            | SignalMessage::ListPeersResponse { .. } => {
                return Err(ServerError::UnexpectedMessage);
            }
        };
        Ok(response)
    }
}

fn is_stun_request(data: &[u8]) -> bool {
    data.len() == 20
        && data[0] == 0x00
        && data[1] == 0x01
        && data[4..8] == STUN_MAGIC_COOKIE.to_be_bytes()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

async fn recv_optional_socket(
    socket: Option<&UdpSocket>,
    buffer: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    match socket {
        Some(socket) => socket.recv_from(buffer).await,
        None => std::future::pending().await,
    }
}

/// 常驻事件循环：单数据报错误不会终止服务。
pub async fn run_udp_kernel(socket: UdpSocket, config: ServerConfig) {
    let (_control_tx, control_rx) = mpsc::channel(1);
    run_udp_kernel_with_control(socket, config, control_rx).await;
}

/// 带本地控制面的常驻循环；`shutdown` 在确认应答写完后才返回。
pub async fn run_udp_kernel_with_control(
    socket: UdpSocket,
    config: ServerConfig,
    control_rx: mpsc::Receiver<ServerControl>,
) {
    run_server_with_control(socket, config, None, control_rx).await;
}

/// 同时运行 UDP 与可选 TLS 中继，并共享同一注册表和控制面。
pub async fn run_server_with_control(
    socket: UdpSocket,
    config: ServerConfig,
    tls: Option<TlsServerEndpoint>,
    control_rx: mpsc::Receiver<ServerControl>,
) {
    run_server_with_relays(
        socket,
        config,
        tls,
        None,
        control_rx,
    )
    .await;
}

/// 同时运行 UDP、原始 TLS 与可选 WSS 中继，所有入口共享注册表与控制面。
pub async fn run_server_with_relays(
    socket: UdpSocket,
    config: ServerConfig,
    tls: Option<TlsServerEndpoint>,
    wss: Option<TlsServerEndpoint>,
    control_rx: mpsc::Receiver<ServerControl>,
) {
    run_server_with_relays_and_cluster(
        socket,
        config,
        tls,
        wss,
        None,
        control_rx,
    )
    .await;
}

/// 同时运行 UDP、TLS、WSS 与可选服务器间复制服务。
pub async fn run_server_with_relays_and_cluster(
    socket: UdpSocket,
    config: ServerConfig,
    tls: Option<TlsServerEndpoint>,
    wss: Option<TlsServerEndpoint>,
    cluster: Option<ClusterEndpoint>,
    control_rx: mpsc::Receiver<ServerControl>,
) {
    run_server_with_all_relays_and_cluster(
        socket,
        config,
        tls,
        wss,
        None,
        cluster,
        control_rx,
    )
    .await;
}

/// 同时运行 UDP、TLS、WSS、反向代理回源 WS 与集群复制服务。
pub async fn run_server_with_all_relays_and_cluster(
    socket: UdpSocket,
    config: ServerConfig,
    tls: Option<TlsServerEndpoint>,
    wss: Option<TlsServerEndpoint>,
    plain_ws: Option<PlainWebSocketEndpoint>,
    cluster: Option<ClusterEndpoint>,
    control_rx: mpsc::Receiver<ServerControl>,
) {
    run_server_with_registry_state(
        socket,
        config,
        tls,
        wss,
        plain_ws,
        cluster,
        None,
        control_rx,
    )
    .await;
}

/// 同时运行全部中继入口、集群复制与可选的本地注册表快照。
pub async fn run_server_with_registry_state(
    socket: UdpSocket,
    config: ServerConfig,
    tls: Option<TlsServerEndpoint>,
    wss: Option<TlsServerEndpoint>,
    plain_ws: Option<PlainWebSocketEndpoint>,
    cluster: Option<ClusterEndpoint>,
    registry_state: Option<RegistryState>,
    control_rx: mpsc::Receiver<ServerControl>,
) {
    run_server_with_revocations_and_registry_state(
        socket,
        config,
        tls,
        wss,
        plain_ws,
        cluster,
        ServerRevocationStore::disabled(),
        registry_state,
        control_rx,
    )
    .await;
}

/// 同时运行全部服务器入口，并使用配置或集群更新的撤销名单执行准入。
pub async fn run_server_with_revocations_and_registry_state(
    socket: UdpSocket,
    config: ServerConfig,
    tls: Option<TlsServerEndpoint>,
    wss: Option<TlsServerEndpoint>,
    plain_ws: Option<PlainWebSocketEndpoint>,
    cluster: Option<ClusterEndpoint>,
    revocations: ServerRevocationStore,
    registry_state: Option<RegistryState>,
    control_rx: mpsc::Receiver<ServerControl>,
) {
    run_server_with_runtime_state(
        socket,
        config,
        tls,
        wss,
        plain_ws,
        None,
        cluster,
        revocations,
        registry_state,
        None,
        control_rx,
    )
    .await;
}

/// 运行全部服务器入口，并持久化控制面修改的中继策略。
///
/// 持久状态存在时覆盖 `ServerConfig` 中的初始速率与队列设置；未配置状态
/// 文件时保持仅在内存中应用策略。策略保存成功后才切换运行时状态。
pub async fn run_server_with_runtime_state(
    socket: UdpSocket,
    config: ServerConfig,
    tls: Option<TlsServerEndpoint>,
    wss: Option<TlsServerEndpoint>,
    plain_ws: Option<PlainWebSocketEndpoint>,
    poll: Option<PollServerEndpoint>,
    cluster: Option<ClusterEndpoint>,
    revocations: ServerRevocationStore,
    registry_state: Option<RegistryState>,
    relay_policy_state: Option<RelayPolicyState>,
    control_rx: mpsc::Receiver<ServerControl>,
) {
    run_server_with_extended_relays(
        socket,
        config,
        tls,
        wss,
        plain_ws,
        poll,
        None,
        cluster,
        revocations,
        registry_state,
        relay_policy_state,
        control_rx,
    )
    .await;
}

/// 在现有入口基础上同时运行 HTTP/3 WebSocket 入口。
pub async fn run_server_with_extended_relays(
    socket: impl Into<UdpSockets>,
    mut config: ServerConfig,
    tls: Option<TlsServerEndpoint>,
    wss: Option<TlsServerEndpoint>,
    plain_ws: Option<PlainWebSocketEndpoint>,
    poll: Option<PollServerEndpoint>,
    h3: Option<crate::h3::H3WebSocketEndpoint>,
    cluster: Option<ClusterEndpoint>,
    revocations: ServerRevocationStore,
    registry_state: Option<RegistryState>,
    relay_policy_state: Option<RelayPolicyState>,
    mut control_rx: mpsc::Receiver<ServerControl>,
) {
    if let Some(policy) = relay_policy_state
        .as_ref()
        .and_then(RelayPolicyState::policy)
    {
        config.relay_rate_limit_kbps = policy.rate_limit_kbps;
        config.relay_rate_limit_per_node_kbps =
            policy.rate_limit_per_node_kbps;
        config.relay_rate_limit_per_network_kbps =
            policy.rate_limit_per_network_kbps;
        config.relay_queue = policy.queue_enabled;
    }
    let sockets: UdpSockets = socket.into();
    let started_secs = unix_now();
    let mut kernel =
        ServerKernel::with_revocations(config, revocations.clone());
    if let Some(state) = registry_state.as_ref() {
        match state.restore(&mut kernel.registry, unix_now()) {
            Ok(_) => {}
            Err(error) => {
                eprintln!(
                    "bincored registry state restore failed for {}: {error}",
                    state.path().display()
                );
            }
        }
    }
    let mut persisted_revision = kernel.registry.revision();
    let mut reported_failure_revision = None;
    let mut state_tick =
        tokio::time::interval(REGISTRY_STATE_FLUSH_INTERVAL);
    state_tick.set_missed_tick_behavior(
        tokio::time::MissedTickBehavior::Delay,
    );
    state_tick.tick().await;
    let mut relay_tick = tokio::time::interval(Duration::from_millis(20));
    relay_tick.set_missed_tick_behavior(
        tokio::time::MissedTickBehavior::Delay,
    );
    relay_tick.tick().await;
    let cluster = cluster.map(|endpoint| {
        let relay_bus = endpoint.relay_bus();
        (endpoint, relay_bus)
    });
    let cluster_relay_bus = cluster
        .as_ref()
        .map(|(_, relay_bus)| relay_bus.clone());
    if let Some(relay) = cluster_relay_bus.clone() {
        kernel.attach_cluster_relay(relay);
    }
    let (owner_lookup_tx, mut owner_lookup_rx) =
        mpsc::channel(64);
    let hub = TlsHub::new(
        kernel.relay_traffic(),
        revocations,
        kernel.admission(),
        cluster_relay_bus.clone(),
        Some(owner_lookup_tx),
    );
    let (signal_tx, mut signal_rx) = event_channel();
    let mut relay_tasks = Vec::new();
    if let Some(endpoint) = tls {
        relay_tasks.push(endpoint.start(
            1,
            hub.clone(),
            signal_tx.clone(),
        ));
    }
    if let Some(endpoint) = wss {
        relay_tasks.push(endpoint.start(
            2,
            hub.clone(),
            signal_tx.clone(),
        ));
    }
    if let Some(endpoint) = plain_ws {
        relay_tasks.push(endpoint.start(
            3,
            hub.clone(),
            signal_tx.clone(),
        ));
    }
    if let Some(endpoint) = poll {
        relay_tasks.push(endpoint.start(
            hub.clone(),
            signal_tx.clone(),
        ));
    }
    if let Some(endpoint) = h3 {
        relay_tasks.push(endpoint.start(
            5,
            hub.clone(),
            signal_tx.clone(),
        ));
    }
    drop(signal_tx);
    let (cluster_tx, mut cluster_rx) =
        mpsc::channel::<ClusterCommand>(64);
    let cluster_runtime = cluster.map(|(endpoint, relay_bus)| {
        endpoint.start(
            cluster_tx.clone(),
            relay_bus,
            kernel.admission(),
        )
    });
    let _cluster_keeper = cluster_tx;
    let mut buffer = vec![0u8; 65_535];
    let mut secondary_buffer = vec![0u8; 65_535];
    let secondary = sockets.secondary();
    loop {
        tokio::select! {
            result = sockets.primary.recv_from(&mut buffer) => {
                if let Ok((n, from)) = result {
                    let _ = kernel
                        .handle_shared(&sockets, &buffer[..n], from, unix_now())
                        .await;
                } else {
                    tokio::task::yield_now().await;
                }
            }
            result = recv_optional_socket(secondary, &mut secondary_buffer) => {
                if let Ok((n, from)) = result {
                    let _ = kernel
                        .handle_shared(
                            &sockets,
                            &secondary_buffer[..n],
                            from,
                            unix_now(),
                        )
                        .await;
                } else {
                    tokio::task::yield_now().await;
                }
            }
            Some(event) = signal_rx.recv() => {
                handle_tls_signal(&mut kernel, event, unix_now());
            }
            Some(query) = owner_lookup_rx.recv() => {
                let owner = kernel.relay_owner(
                    query.network_id,
                    query.target,
                    unix_now(),
                );
                let _ = query.reply.send(owner);
            }
            Some(command) = cluster_rx.recv() => {
                handle_cluster_command(
                    &mut kernel,
                    &hub,
                    &sockets,
                    command,
                    unix_now(),
                ).await;
            }
            _ = relay_tick.tick() => {
                kernel.drive_relay_queue();
            }
            _ = state_tick.tick(), if registry_state.is_some() => {
                let current_revision = kernel.registry.revision();
                if current_revision != persisted_revision {
                    if let Some(state) = registry_state.as_ref() {
                        match state.save(&mut kernel.registry, unix_now()) {
                            Ok(()) => {
                                persisted_revision = current_revision;
                                reported_failure_revision = None;
                            }
                            Err(error) => {
                                if reported_failure_revision
                                    != Some(current_revision)
                                {
                                    eprintln!(
                                        "bincored registry state save failed: {error}"
                                    );
                                    reported_failure_revision =
                                        Some(current_revision);
                                }
                            }
                        }
                    }
                }
            }
            Some(command) = control_rx.recv() => {
                match command {
                    ServerControl::Snapshot(reply) => {
                        let now_secs = unix_now();
                        let connections =
                            hub.connections(now_secs).await;
                        let cluster = cluster_runtime
                            .as_ref()
                            .map(|runtime| runtime.stats())
                            .unwrap_or_default();
                        let _ = reply.send(
                            kernel.snapshot_with_services(
                                now_secs,
                                started_secs,
                                connections,
                                cluster,
                            ),
                        );
                    }
                    ServerControl::UpdateRelayPolicy { policy, reply } => {
                        let now = Instant::now();
                        let result = if let Some(state) =
                            relay_policy_state.as_ref()
                        {
                            state
                                .save(policy)
                                .map_err(|error| error.to_string())
                                .and_then(|()| {
                                    kernel.relay_traffic.update_policy_at(
                                        now, policy,
                                    )
                                })
                        } else {
                            kernel
                                .relay_traffic
                                .update_policy_at(now, policy)
                        };
                        let _ = reply.send(result);
                    }
                    ServerControl::ApplyRevocations { lists, reply } => {
                        let result = apply_revocation_lists(
                            &mut kernel,
                            &hub,
                            &lists,
                        )
                        .await;
                        let _ = reply.send(result);
                    }
                    ServerControl::Shutdown { proceed } => {
                        let _ = proceed.await;
                        let current_revision = kernel.registry.revision();
                        if current_revision != persisted_revision {
                            if let Some(state) = registry_state.as_ref() {
                                if let Err(error) = state.save(
                                    &mut kernel.registry,
                                    unix_now(),
                                ) {
                                    eprintln!(
                                        "bincored registry state final save failed: {error}"
                                    );
                                }
                            }
                        }
                        break;
                    }
                }
            }
        }
    }
    for task in relay_tasks {
        task.abort();
    }
    drop(cluster_runtime);
}

fn handle_tls_signal(
    kernel: &mut ServerKernel,
    event: TlsServerEvent,
    now_secs: u64,
) {
    let Ok(message) = SignalMessage::decode(&event.payload) else {
        return;
    };
    let Ok(Some(response)) =
        kernel.respond_signal(message, event.source, now_secs)
    else {
        return;
    };
    let _ = event.reply.try_send(RelayWireMessage::Frame(
        TlsFrame::Signal(response.encode().into()),
    ));
}

async fn handle_cluster_command(
    kernel: &mut ServerKernel,
    hub: &TlsHub,
    socket: &UdpSockets,
    command: ClusterCommand,
    now_secs: u64,
) {
    match command {
        ClusterCommand::ExportPage {
            after,
            limit,
            reply,
        } => {
            let _ = reply.send(Ok(
                kernel.registry.export_replica_page(
                    after,
                    limit,
                    now_secs,
                ),
            ));
        }
        ClusterCommand::ImportBatch { records, reply } => {
            let mut accepted = 0u16;
            for replica in records {
                if matches!(
                    kernel.registry.import_replica(replica, now_secs),
                    Ok(true)
                ) {
                    accepted = accepted.saturating_add(1);
                }
            }
            let _ = reply.send(Ok(accepted));
        }
        ClusterCommand::DeliverRelay {
            network_id,
            envelope,
            reply,
        } => {
            let handled = deliver_cluster_relay(
                kernel,
                hub,
                socket,
                network_id,
                envelope,
                now_secs,
            )
            .await;
            let _ = reply.send(handled);
        }
        ClusterCommand::ExportRevocations { reply } => {
            let lists = kernel
                .revocations
                .signed_lists()
                .into_iter()
                .map(|list| list.as_bytes().to_vec())
                .collect();
            let _ = reply.send(lists);
        }
        ClusterCommand::ImportRevocations { lists, reply } => {
            let mut signed = Vec::with_capacity(lists.len());
            let mut invalid = None;
            for bytes in lists {
                match SignedRevocationList::decode(&bytes) {
                    Ok(list) => signed.push(list),
                    Err(error) => {
                        invalid = Some(error.to_string());
                        break;
                    }
                }
            }
            let result = match invalid {
                Some(error) => Err(error),
                None => apply_revocation_lists(
                    kernel, hub, &signed,
                )
                .await
                .map(|changed| changed as u16),
            };
            let _ = reply.send(result);
        }
    }
}

async fn apply_revocation_lists(
    kernel: &mut ServerKernel,
    hub: &TlsHub,
    lists: &[SignedRevocationList],
) -> Result<usize, String> {
    let changes = kernel.revocations.apply_many(lists)?;
    let changed_networks = changes.len();
    for change in changes {
        kernel.registry.purge_revoked_network(
            change.network_id,
            &change.revoked_nodes,
        );
        hub.disconnect_revoked(
            change.network_id,
            &change.revoked_nodes,
        )
        .await;
    }
    Ok(changed_networks)
}

async fn deliver_cluster_relay(
    kernel: &mut ServerKernel,
    hub: &TlsHub,
    socket: &UdpSockets,
    network_id: [u8; 16],
    envelope: Bytes,
    now_secs: u64,
) -> bool {
    let Ok((source, destination_id)) =
        RelayEnvelope::decode_endpoints(&envelope)
    else {
        return true;
    };
    if source == destination_id {
        return true;
    }
    let local_server = kernel.local_server_id();
    let destination = kernel.registry.resolve_cluster_relay_destination(
        &network_id,
        source,
        destination_id,
        now_secs,
    );
    if destination.is_some_and(|destination| {
        destination
            .owner
            .is_some_and(|owner| Some(owner) != local_server)
    }) {
        return false;
    }
    match hub
        .forward_shared(
            network_id,
            source,
            destination_id,
            envelope.clone(),
        )
        .await
    {
        RelayForwardOutcome::Delivered
        | RelayForwardOutcome::Rejected => true,
        RelayForwardOutcome::NoDestination => {
            let Some(destination) = destination
                .filter(|destination| {
                    destination.owner.is_none_or(|owner| {
                        Some(owner) == local_server
                    })
                })
            else {
                return false;
            };
            submit_udp_relay(
                &kernel.relay_traffic,
                &kernel.revocations,
                socket,
                source,
                destination_id,
                Some(network_id),
                envelope,
                destination.source,
            );
            true
        }
    }
}

trait RelayBuffer: Send + 'static {
    fn as_slice(&self) -> &[u8];
}

impl RelayBuffer for Vec<u8> {
    fn as_slice(&self) -> &[u8] {
        self
    }
}

impl RelayBuffer for Bytes {
    fn as_slice(&self) -> &[u8] {
        self.as_ref()
    }
}

fn submit_udp_relay<P>(
    traffic: &Arc<RelayTraffic>,
    revocations: &ServerRevocationStore,
    socket: &UdpSockets,
    source: NodeId,
    destination_id: NodeId,
    network: Option<[u8; 16]>,
    data: P,
    destination: SocketAddr,
) where
    P: RelayBuffer,
{
    let bytes = data.as_slice().len();
    match traffic.try_submit_immediate_at(
        Instant::now(),
        source,
        network,
        bytes,
    ) {
        RelayImmediateSubmit::Ready => {
            if udp_relay_revoked(
                revocations,
                network,
                source,
                destination_id,
            ) {
                return;
            }
            match socket.try_send_to(data.as_slice(), destination) {
                Ok(_) => record_udp_relay_forwarded(
                    traffic, source, network, bytes,
                ),
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock =>
                {
                    spawn_blocked_udp_relay(
                        Arc::clone(traffic),
                        revocations.clone(),
                        socket.clone(),
                        source,
                        destination_id,
                        network,
                        data,
                        destination,
                        bytes,
                    );
                }
                Err(_) => {}
            }
        }
        RelayImmediateSubmit::Queue => enqueue_udp_relay(
            traffic,
            revocations,
            socket,
            source,
            destination_id,
            network,
            data,
            destination,
            bytes,
        ),
        RelayImmediateSubmit::Rejected => {}
    }
}

fn submit_udp_relay_borrowed(
    traffic: &Arc<RelayTraffic>,
    revocations: &ServerRevocationStore,
    socket: &UdpSockets,
    source: NodeId,
    destination_id: NodeId,
    network: Option<[u8; 16]>,
    data: &[u8],
    destination: SocketAddr,
) {
    let bytes = data.len();
    match traffic.try_submit_immediate_at(
        Instant::now(),
        source,
        network,
        bytes,
    ) {
        RelayImmediateSubmit::Ready => {
            if udp_relay_revoked(
                revocations,
                network,
                source,
                destination_id,
            ) {
                return;
            }
            match socket.try_send_to(data, destination) {
                Ok(_) => record_udp_relay_forwarded(
                    traffic, source, network, bytes,
                ),
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock =>
                {
                    spawn_blocked_udp_relay(
                        Arc::clone(traffic),
                        revocations.clone(),
                        socket.clone(),
                        source,
                        destination_id,
                        network,
                        data.to_vec(),
                        destination,
                        bytes,
                    );
                }
                Err(_) => {}
            }
        }
        RelayImmediateSubmit::Queue => enqueue_udp_relay(
            traffic,
            revocations,
            socket,
            source,
            destination_id,
            network,
            data.to_vec(),
            destination,
            bytes,
        ),
        RelayImmediateSubmit::Rejected => {}
    }
}

fn enqueue_udp_relay<P>(
    traffic: &Arc<RelayTraffic>,
    revocations: &ServerRevocationStore,
    socket: &UdpSockets,
    source: NodeId,
    destination_id: NodeId,
    network: Option<[u8; 16]>,
    data: P,
    destination: SocketAddr,
    bytes: usize,
) where
    P: RelayBuffer,
{
    let traffic_for_job = Arc::clone(traffic);
    let socket_for_job = socket.clone();
    let revocations_for_job = revocations.clone();
    let job: RelayJob = Box::new(move || {
        if udp_relay_revoked(
            &revocations_for_job,
            network,
            source,
            destination_id,
        ) {
            return false;
        }
        match socket_for_job.try_send_to(data.as_slice(), destination) {
            Ok(_) => {
                record_udp_relay_forwarded(
                    &traffic_for_job,
                    source,
                    network,
                    bytes,
                );
                true
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock =>
            {
                spawn_blocked_udp_relay(
                    traffic_for_job,
                    revocations_for_job,
                    socket_for_job,
                    source,
                    destination_id,
                    network,
                    data,
                    destination,
                    bytes,
                );
                true
            }
            Err(_) => false,
        }
    });
    match traffic.submit_at(
        Instant::now(),
        source,
        network,
        bytes,
        job,
    ) {
        RelaySubmit::Ready(job) => {
            let _ = job();
        }
        RelaySubmit::Queued | RelaySubmit::Rejected => {}
    }
}

fn spawn_blocked_udp_relay<P>(
    traffic: Arc<RelayTraffic>,
    revocations: ServerRevocationStore,
    socket: UdpSockets,
    source: NodeId,
    destination_id: NodeId,
    network: Option<[u8; 16]>,
    data: P,
    destination: SocketAddr,
    bytes: usize,
) where
    P: RelayBuffer,
{
    tokio::spawn(async move {
        if udp_relay_revoked(
            &revocations,
            network,
            source,
            destination_id,
        ) {
            return;
        }
        if socket
            .send_to(data.as_slice(), destination)
            .await
            .is_ok()
        {
            record_udp_relay_forwarded(
                &traffic, source, network, bytes,
            );
        }
    });
}

fn udp_relay_revoked(
    revocations: &ServerRevocationStore,
    network: Option<[u8; 16]>,
    source: NodeId,
    destination: NodeId,
) -> bool {
    network.is_some_and(|network| {
        revocations.is_revoked(network, source)
            || revocations.is_revoked(network, destination)
    })
}

fn record_udp_relay_forwarded(
    traffic: &RelayTraffic,
    source: NodeId,
    network: Option<[u8; 16]>,
    bytes: usize,
) {
    traffic.record_forwarded_scoped(
        Instant::now(),
        source,
        network,
        bytes,
    );
}

#[cfg(test)]
mod dual_stack_tests {
    use super::*;

    async fn verify_dual_stack_stun(listen: &str) {
        let sockets = match UdpSockets::bind(listen.parse().unwrap()).await {
            Ok(sockets) => sockets,
            Err(error)
                if error.kind() == std::io::ErrorKind::AddrNotAvailable =>
            {
                return;
            }
            Err(error) => panic!("dual-stack bind failed: {error}"),
        };
        let primary = sockets.local_addr().unwrap();
        assert_ne!(primary.port(), 0);
        let secondary = sockets
            .secondary()
            .expect("unspecified listen address should bind both families");
        let secondary_addr = secondary.local_addr().unwrap();
        assert_eq!(secondary_addr.port(), primary.port());
        assert_ne!(primary.is_ipv6(), secondary_addr.is_ipv6());

        let mut kernel = ServerKernel::new(ServerConfig::default());
        let transaction = [0x5au8; 12];
        let request = bincore_punch::encode_binding_request(transaction);

        for ipv6 in [false, true] {
            let (client, destination) = if ipv6 {
                match UdpSocket::bind("[::1]:0").await {
                    Ok(client) => {
                        (
                            client,
                            SocketAddr::new(
                                IpAddr::V6(Ipv6Addr::LOCALHOST),
                                primary.port(),
                            ),
                        )
                    }
                    Err(error)
                        if error.kind()
                            == std::io::ErrorKind::AddrNotAvailable =>
                    {
                        continue;
                    }
                    Err(error) => panic!("IPv6 loopback bind failed: {error}"),
                }
            } else {
                let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                (
                    client,
                    SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                        primary.port(),
                    ),
                )
            };
            client.send_to(&request, destination).await.unwrap();
            let mut buffer = [0u8; 256];
            let server_socket = if primary.is_ipv6() == ipv6 {
                sockets.primary.as_ref()
            } else {
                sockets.secondary.as_ref().unwrap().as_ref()
            };
            let (length, from) = tokio::time::timeout(
                Duration::from_secs(2),
                server_socket.recv_from(&mut buffer),
            )
            .await
            .expect("STUN request timeout")
            .unwrap();
            kernel
                .handle_shared(
                    &sockets,
                    &buffer[..length],
                    from,
                    1_000,
                )
                .await
                .unwrap();
            let (response_len, response_from) = tokio::time::timeout(
                Duration::from_secs(2),
                client.recv_from(&mut buffer),
            )
            .await
            .expect("STUN response timeout")
            .unwrap();
            assert_eq!(response_from.port(), primary.port());
            assert_eq!(
                bincore_punch::parse_binding_success(
                    &buffer[..response_len],
                    &transaction,
                )
                .unwrap(),
                client.local_addr().unwrap()
            );
        }
    }

    #[tokio::test]
    async fn unspecified_listeners_bind_both_families_and_answer_stun() {
        if UdpSocket::bind("[::1]:0").await.is_err() {
            return;
        }
        verify_dual_stack_stun("[::]:0").await;
        verify_dual_stack_stun("0.0.0.0:0").await;
    }
}
