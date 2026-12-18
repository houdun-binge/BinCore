use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bincore_proto::NodeId;
use bincore_quic::{
    endpoint_config, peer_client_config_with_mtu, QuicError,
};
use bincore_transport::DATA_MAGIC;
use bytes::Bytes;
use quinn::{Connection, Endpoint, RecvStream, SendStream, TokioRuntime};
use tokio::sync::mpsc;

use crate::config::PeerQuicConfig;
use crate::error::ClientError;

const COMMAND_QUEUE: usize = 2_048;
const EVENT_QUEUE: usize = 2_048;
const CONNECTION_QUEUE: usize = 1_024;
const PENDING_PER_PEER: usize = 64;
const MAX_PEER_FRAME: usize = 65_535;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const FAILURE_RETRY: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_DISCOVERED_ROUTES: usize = 256;
const MAX_VERIFIED_ROUTES: usize = 512;
const RECEIVE_BUFFER_POOL: usize = 128;

type ReceiveBufferPool = Arc<Mutex<Vec<Vec<u8>>>>;

#[derive(Debug)]
pub(crate) enum PeerQuicEvent {
    Datagram {
        from: SocketAddr,
        data: Vec<u8>,
    },
}

struct DiscoveredRoute {
    addresses: Vec<SocketAddr>,
    expires_at: Instant,
}

#[derive(Default)]
struct SharedRoutes {
    configured: HashMap<SocketAddr, SocketAddr>,
    discovered: HashMap<NodeId, DiscoveredRoute>,
    verified: HashMap<NodeId, SocketAddr>,
    sessions: HashMap<[u8; 8], SocketAddr>,
    active: HashSet<SocketAddr>,
    unavailable: HashMap<SocketAddr, Instant>,
}

#[derive(Clone)]
pub(crate) struct PeerQuicHandle {
    commands: mpsc::Sender<Command>,
    routes: Arc<Mutex<SharedRoutes>>,
    receive_buffers: ReceiveBufferPool,
    outbound_enabled: bool,
}

pub(crate) struct PeerQuicLink {
    pub handle: PeerQuicHandle,
    pub events: mpsc::Receiver<PeerQuicEvent>,
}

enum Command {
    Send {
        destination: SocketAddr,
        session_id: [u8; 8],
        data: Vec<u8>,
    },
}

enum ActorEvent {
    Connection {
        connection: Connection,
        outbound: bool,
    },
    Closed {
        remote: SocketAddr,
        stable_id: usize,
    },
    Failed(SocketAddr),
}

#[derive(Clone)]
struct ConnectionWriter {
    stable_id: usize,
    sender: mpsc::Sender<Vec<u8>>,
}

fn data_session_id(data: &[u8]) -> Option<[u8; 8]> {
    if data.len() < 12 || data[..4] != DATA_MAGIC {
        return None;
    }
    let mut session = [0u8; 8];
    session.copy_from_slice(&data[4..12]);
    Some(session)
}

impl PeerQuicHandle {
    /// 移除节点到 QUIC 端点的认证映射。已有连接即使仍存活，其数据也会因
    /// 主会话 ID 已被删除而无法再通过 BinCore 身份校验。
    pub(crate) fn purge_node(&self, node_id: NodeId) {
        let mut routes = self
            .routes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        routes.discovered.remove(&node_id);
        if let Some(remote) = routes.verified.remove(&node_id) {
            routes.sessions.retain(|_, address| *address != remote);
        }
    }

    pub(crate) fn set_discovered_routes(
        &self,
        routes: Vec<(NodeId, Vec<SocketAddr>, Instant)>,
    ) {
        if !self.outbound_enabled {
            return;
        }
        let mut discovered = HashMap::new();
        let mut total = 0usize;
        for (node_id, mut addresses, expires_at) in routes {
            if total >= MAX_DISCOVERED_ROUTES {
                break;
            }
            addresses.retain(|address| usable_route(*address));
            addresses.sort();
            addresses.dedup();
            let remaining = MAX_DISCOVERED_ROUTES.saturating_sub(total);
            addresses.truncate(remaining);
            if addresses.is_empty() {
                continue;
            }
            total += addresses.len();
            discovered.insert(
                node_id,
                DiscoveredRoute {
                    addresses,
                    expires_at,
                },
            );
        }
        lock_routes(&self.routes).discovered = discovered;
    }

    pub(crate) fn bind_session(
        &self,
        session_id: [u8; 8],
        node_id: NodeId,
        remote: SocketAddr,
    ) {
        let mut routes = self
            .routes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if routes.active.contains(&remote) {
            routes.sessions.insert(session_id, remote);
            if routes.verified.len() >= MAX_VERIFIED_ROUTES
                && !routes.verified.contains_key(&node_id)
            {
                if let Some(oldest) = routes.verified.keys().next().copied() {
                    routes.verified.remove(&oldest);
                }
            }
            routes.verified.insert(node_id, remote);
        }
    }

    pub(crate) fn release_receive_buffer(&self, mut buffer: Vec<u8>) {
        buffer.clear();
        return_receive_buffer(&self.receive_buffers, buffer);
    }

    /// 仅当目标已配置或会话已有 QUIC 连接时接管报文；否则返回 false，调用方回退 UDP。
    pub(crate) fn try_send(
        &self,
        node_id: NodeId,
        to: SocketAddr,
        data: Vec<u8>,
    ) -> Result<(), Vec<u8>> {
        let Some(session_id) = data_session_id(&data) else {
            return Err(data);
        };
        if data.len() > MAX_PEER_FRAME {
            return Err(data);
        }
        let destination = {
            let mut routes = self
                .routes
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let now = Instant::now();
            if let Some(addr) = routes.sessions.get(&session_id).copied() {
                if routes.active.contains(&addr) {
                    Some(addr)
                } else {
                    routes.sessions.remove(&session_id);
                    None
                }
            } else {
                None
            }
            .or_else(|| {
                let target = routes.configured.get(&to).copied()?;
                route_available(&routes, target, now).then_some(target)
            })
            .or_else(|| {
                if !self.outbound_enabled {
                    return None;
                }
                routes
                    .verified
                    .get(&node_id)
                    .copied()
                    .filter(|target| route_available(&routes, *target, now))
            })
            .or_else(|| {
                if !self.outbound_enabled {
                    return None;
                }
                let candidates = routes.discovered.get(&node_id)?;
                if now >= candidates.expires_at {
                    routes.discovered.remove(&node_id);
                    return None;
                }
                candidates
                    .addresses
                    .iter()
                    .copied()
                    .filter(|target| route_available(&routes, *target, now))
                    .min_by_key(|target| u8::from(target.ip() != to.ip()))
            })
        };
        let Some(destination) = destination else {
            return Err(data);
        };
        match self.commands.try_send(Command::Send {
            destination,
            session_id,
            data,
        }) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(Command::Send {
                data,
                ..
            }))
            | Err(mpsc::error::TrySendError::Closed(Command::Send {
                data,
                ..
            })) => Err(data),
        }
    }
}

pub(crate) fn start(
    config: &PeerQuicConfig,
    mtu: usize,
) -> Result<Option<PeerQuicLink>, ClientError> {
    if !config.enabled() {
        return Ok(None);
    }
    let socket = std::net::UdpSocket::bind(
        config.listen.unwrap_or_else(|| "0.0.0.0:0".parse().unwrap()),
    )?;
    socket.set_nonblocking(true)?;
    let server_config = match (&config.listen, &config.server_identity) {
        (Some(_), Some(identity)) => Some(
            identity
                .peer_server_config_with_mtu(mtu.max(1280))
                .map_err(peer_quic_error)?,
        ),
        (Some(_), None) => {
            return Err(ClientError::PeerQuic(
                "peer QUIC listener requires a TLS certificate and private key"
                    .to_string(),
            ))
        }
        (None, _) => None,
    };
    let mut endpoint = Endpoint::new(
        endpoint_config(),
        server_config,
        socket,
        Arc::new(TokioRuntime),
    )
    .map_err(|error| {
        ClientError::PeerQuic(format!(
            "cannot create peer QUIC endpoint: {error}"
        ))
    })?;
    if let Some(trust) = &config.trust {
        endpoint.set_default_client_config(
            peer_client_config_with_mtu(trust.clone(), mtu.max(1280))
                .map_err(peer_quic_error)?,
        );
    }
    let configured = config.mappings.iter().copied().collect();
    let routes = Arc::new(Mutex::new(SharedRoutes {
        configured,
        ..SharedRoutes::default()
    }));
    let (commands_tx, commands_rx) = mpsc::channel(COMMAND_QUEUE);
    let (events_tx, events_rx) = mpsc::channel(EVENT_QUEUE);
    let (actor_tx, actor_rx) = mpsc::channel(256);
    let receive_buffers: ReceiveBufferPool =
        Arc::new(Mutex::new(Vec::new()));
    let server_name = config.server_name.clone();
    tokio::spawn(run_actor(
        endpoint.clone(),
        server_name,
        routes.clone(),
        receive_buffers.clone(),
        events_tx,
        actor_tx.clone(),
        commands_rx,
        actor_rx,
    ));
    if config.listen.is_some() {
        tokio::spawn(accept_loop(endpoint, actor_tx));
    }
    Ok(Some(PeerQuicLink {
        handle: PeerQuicHandle {
            commands: commands_tx,
            routes,
            receive_buffers,
            outbound_enabled: config.trust.is_some(),
        },
        events: events_rx,
    }))
}

fn peer_quic_error(error: QuicError) -> ClientError {
    ClientError::PeerQuic(error.to_string())
}

async fn accept_loop(
    endpoint: Endpoint,
    actor: mpsc::Sender<ActorEvent>,
) {
    while let Some(incoming) = endpoint.accept().await {
        let actor = actor.clone();
        tokio::spawn(async move {
            let Ok(connecting) = incoming.accept() else {
                return;
            };
            let Ok(connection) = connecting.await else {
                return;
            };
            let _ = actor
                .send(ActorEvent::Connection {
                    connection,
                    outbound: false,
                })
                .await;
        });
    }
}

async fn run_actor(
    endpoint: Endpoint,
    server_name: String,
    routes: Arc<Mutex<SharedRoutes>>,
    receive_buffers: ReceiveBufferPool,
    events: mpsc::Sender<PeerQuicEvent>,
    actor_tx: mpsc::Sender<ActorEvent>,
    mut commands: mpsc::Receiver<Command>,
    mut actor_events: mpsc::Receiver<ActorEvent>,
) {
    let mut connections: HashMap<SocketAddr, ConnectionWriter> = HashMap::new();
    let mut connecting: HashSet<SocketAddr> = HashSet::new();
    let mut pending: HashMap<SocketAddr, VecDeque<Vec<u8>>> = HashMap::new();
    loop {
        tokio::select! {
            Some(command) = commands.recv() => {
                let Command::Send {
                    destination,
                    session_id,
                    data,
                } = command;
                if let Some(writer) = connections.get(&destination) {
                    if writer.sender.try_send(data).is_ok() {
                        let mut shared = lock_routes(&routes);
                        shared.sessions.insert(session_id, destination);
                    }
                    continue;
                }
                {
                    let shared = lock_routes(&routes);
                    if shared
                        .unavailable
                        .get(&destination)
                        .is_some_and(|until| Instant::now() < *until)
                    {
                        continue;
                    }
                }
                let queue = pending.entry(destination).or_default();
                if queue.len() >= PENDING_PER_PEER {
                    queue.pop_front();
                }
                queue.push_back(data);
                if connecting.contains(&destination) {
                    continue;
                }
                if !routes_configured(&routes, destination) {
                    continue;
                }
                connecting.insert(destination);
                let endpoint = endpoint.clone();
                let server_name = server_name.clone();
                let actor = actor_tx.clone();
                tokio::spawn(async move {
                    let result = endpoint
                        .connect(destination, &server_name)
                        .map_err(|error| error.to_string());
                    let connection = match result {
                        Ok(connecting) => tokio::time::timeout(
                            CONNECT_TIMEOUT,
                            connecting,
                        )
                        .await
                        .map_err(|_| "QUIC handshake timed out".to_string())
                        .and_then(|result| {
                            result.map_err(|error| error.to_string())
                        }),
                        Err(error) => Err(error),
                    };
                    match connection {
                        Ok(connection) => {
                            let _ = actor
                                .send(ActorEvent::Connection {
                                    connection,
                                    outbound: true,
                                })
                                .await;
                        }
                        Err(_) => {
                            let _ = actor
                                .send(ActorEvent::Failed(destination))
                                .await;
                        }
                    }
                });
            }
            Some(event) = actor_events.recv() => {
                match event {
                    ActorEvent::Connection {
                        connection,
                        outbound,
                    } => {
                        let remote = connection.remote_address();
                        if outbound {
                            connecting.remove(&remote);
                        }
                        let queue = pending.remove(&remote).unwrap_or_default();
                        match register_connection(
                            connection,
                            routes.clone(),
                            receive_buffers.clone(),
                            events.clone(),
                            actor_tx.clone(),
                        ).await {
                            Ok(writer) => {
                                let mut shared = lock_routes(&routes);
                                shared.active.insert(remote);
                                shared.unavailable.remove(&remote);
                                drop(shared);
                                connections.insert(remote, writer.clone());
                                for data in queue {
                                    let session = data_session_id(&data);
                                    if writer.sender.try_send(data).is_ok() {
                                        if let Some(session) = session {
                                            lock_routes(&routes)
                                                .sessions
                                                .insert(session, remote);
                                        }
                                    }
                                }
                            }
                            Err(_) => {
                                lock_routes(&routes)
                                    .unavailable
                                    .insert(remote, Instant::now() + FAILURE_RETRY);
                            }
                        }
                    }
                    ActorEvent::Failed(remote) => {
                        connecting.remove(&remote);
                        pending.remove(&remote);
                        lock_routes(&routes)
                            .unavailable
                            .insert(remote, Instant::now() + FAILURE_RETRY);
                    }
                    ActorEvent::Closed { remote, stable_id } => {
                        if connections
                            .get(&remote)
                            .is_some_and(|writer| writer.stable_id == stable_id)
                        {
                            connections.remove(&remote);
                            let mut shared = lock_routes(&routes);
                            shared.active.remove(&remote);
                            shared.sessions.retain(|_, addr| *addr != remote);
                        }
                    }
                }
            }
            else => break,
        }
    }
}

fn lock_routes(
    routes: &Arc<Mutex<SharedRoutes>>,
) -> std::sync::MutexGuard<'_, SharedRoutes> {
    routes
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn routes_configured(
    routes: &Arc<Mutex<SharedRoutes>>,
    destination: SocketAddr,
) -> bool {
    let routes = lock_routes(routes);
    routes
        .configured
        .values()
        .chain(routes.verified.values())
        .chain(
            routes
                .discovered
                .values()
                .flat_map(|entry| entry.addresses.iter()),
        )
        .any(|target| *target == destination)
}

fn usable_route(address: SocketAddr) -> bool {
    !address.ip().is_unspecified()
        && !address.ip().is_multicast()
        && address.port() != 0
}

fn route_available(
    routes: &SharedRoutes,
    address: SocketAddr,
    now: Instant,
) -> bool {
    !routes
        .unavailable
        .get(&address)
        .is_some_and(|until| now < *until)
}

async fn register_connection(
    connection: Connection,
    routes: Arc<Mutex<SharedRoutes>>,
    receive_buffers: ReceiveBufferPool,
    events: mpsc::Sender<PeerQuicEvent>,
    actor: mpsc::Sender<ActorEvent>,
) -> Result<ConnectionWriter, ()> {
    let send = tokio::time::timeout(
        IO_TIMEOUT,
        connection.open_uni(),
    )
    .await
    .map_err(|_| ())?
    .map_err(|_| ())?;
    let remote = connection.remote_address();
    let stable_id = connection.stable_id();
    lock_routes(&routes).active.insert(remote);
    let (writer_tx, writer_rx) = mpsc::channel(CONNECTION_QUEUE);
    tokio::spawn(write_loop(
        send,
        writer_rx,
        remote,
        stable_id,
        actor.clone(),
    ));
    tokio::spawn(read_connection(
        connection,
        remote,
        stable_id,
        events,
        actor,
        receive_buffers,
    ));
    Ok(ConnectionWriter {
        stable_id,
        sender: writer_tx,
    })
}

async fn write_loop(
    mut send: SendStream,
    mut frames: mpsc::Receiver<Vec<u8>>,
    remote: SocketAddr,
    stable_id: usize,
    actor: mpsc::Sender<ActorEvent>,
) {
    while let Some(data) = frames.recv().await {
        let length = (data.len() as u32).to_be_bytes();
        let mut chunks = [
            Bytes::copy_from_slice(&length),
            Bytes::from(data),
        ];
        let write = async {
            send.write_all_chunks(&mut chunks).await
        };
        if !matches!(
            tokio::time::timeout(IO_TIMEOUT, write).await,
            Ok(Ok(()))
        ) {
            break;
        }
    }
    let _ = actor
        .try_send(ActorEvent::Closed { remote, stable_id });
}

async fn read_connection(
    connection: Connection,
    remote: SocketAddr,
    stable_id: usize,
    events: mpsc::Sender<PeerQuicEvent>,
    actor: mpsc::Sender<ActorEvent>,
    receive_buffers: ReceiveBufferPool,
) {
    loop {
        let Ok(recv) = connection.accept_uni().await else {
            break;
        };
        let events = events.clone();
        let receive_buffers = receive_buffers.clone();
        tokio::spawn(async move {
            read_stream(recv, remote, events, receive_buffers).await;
        });
    }
    let _ = actor
        .try_send(ActorEvent::Closed { remote, stable_id });
}

async fn read_stream(
    mut recv: RecvStream,
    remote: SocketAddr,
    events: mpsc::Sender<PeerQuicEvent>,
    receive_buffers: ReceiveBufferPool,
) {
    loop {
        let mut header = [0u8; 4];
        if !matches!(
            tokio::time::timeout(IO_TIMEOUT, recv.read_exact(&mut header))
                .await,
            Ok(Ok(_))
        ) {
            break;
        }
        let len = u32::from_be_bytes(header) as usize;
        if !(12..=MAX_PEER_FRAME).contains(&len) {
            break;
        }
        let mut data = take_receive_buffer(&receive_buffers, len);
        if !matches!(
            tokio::time::timeout(IO_TIMEOUT, recv.read_exact(&mut data))
                .await,
            Ok(Ok(_))
        ) {
            return_receive_buffer(&receive_buffers, data);
            break;
        }
        if data.len() < 12 || data[..4] != DATA_MAGIC {
            return_receive_buffer(&receive_buffers, data);
            continue;
        }
        if data_session_id(&data).is_none() {
            return_receive_buffer(&receive_buffers, data);
            continue;
        }
        if let Err(error) =
            events.try_send(PeerQuicEvent::Datagram { from: remote, data })
        {
            let data = match error {
                mpsc::error::TrySendError::Full(
                    PeerQuicEvent::Datagram { data, .. },
                )
                | mpsc::error::TrySendError::Closed(
                    PeerQuicEvent::Datagram { data, .. },
                ) => data,
            };
            return_receive_buffer(&receive_buffers, data);
        }
    }
}

fn take_receive_buffer(pool: &ReceiveBufferPool, len: usize) -> Vec<u8> {
    let mut buffer = pool
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .pop()
        .unwrap_or_default();
    buffer.clear();
    buffer.resize(len, 0);
    buffer
}

fn return_receive_buffer(pool: &ReceiveBufferPool, mut buffer: Vec<u8>) {
    buffer.clear();
    let mut pool = pool
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if pool.len() < RECEIVE_BUFFER_POOL {
        pool.push(buffer);
    }
}
