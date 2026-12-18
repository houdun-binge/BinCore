use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bincore_proto::NodeId;
use bincore_relay::{
    accept_h2_websocket, accept_websocket, load_server_tls_config,
    load_server_unified_tls_config, load_server_websocket_tls_config,
    read_wire_message, validate_websocket_path, write_wire_message,
    RelayError, RelayFraming, RelayWireMessage, RelayWireReader, TlsFrame,
    WebSocketRole, TLS_ALPN, TLS_H2_ALPN, TLS_WEB_ALPN,
};
use bincore_signal::RelayEnvelope;
use bytes::Bytes;
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::relay_policy::{RelaySubmit, RelayTraffic};
use crate::cluster::ClusterRelayBus;
use crate::revocation::ServerRevocationStore;
use crate::{AdmissionLimiter, RelayConnectionSnapshot};

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const TLS_WRITE_TIMEOUT: Duration = Duration::from_secs(8);
const TLS_CONNECTION_CAPACITY: usize = 4_096;
const TLS_OUTBOUND_CAPACITY: usize = 256;
const TLS_SIGNAL_CAPACITY: usize = 1_024;
const TLS_KEEPALIVE: Duration = Duration::from_secs(15);

pub struct TlsServerEndpoint {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    mode: TlsEndpointMode,
}

#[derive(Clone, Debug)]
enum TlsEndpointMode {
    Raw,
    WebSocket(String),
    Unified(String),
}

impl TlsServerEndpoint {
    pub async fn bind(
        listen: SocketAddr,
        certificate_path: &Path,
        private_key_path: &Path,
    ) -> Result<Self, String> {
        let listener = TcpListener::bind(listen)
            .await
            .map_err(|error| format!("cannot bind TLS {listen}: {error}"))?;
        let config = load_server_tls_config(certificate_path, private_key_path)
            .map_err(|error| {
                format!(
                    "cannot load TLS certificate or key for {listen}: {error}"
                )
            })?;
        Ok(Self {
            listener,
            acceptor: TlsAcceptor::from(config),
            mode: TlsEndpointMode::Raw,
        })
    }

    pub async fn bind_websocket(
        listen: SocketAddr,
        certificate_path: &Path,
        private_key_path: &Path,
        path: &str,
    ) -> Result<Self, String> {
        validate_websocket_path(path)?;
        let listener = TcpListener::bind(listen)
            .await
            .map_err(|error| format!("cannot bind WSS {listen}: {error}"))?;
        let config = load_server_websocket_tls_config(
            certificate_path,
            private_key_path,
        )
        .map_err(|error| {
            format!(
                "cannot load WSS certificate or key for {listen}: {error}"
            )
        })?;
        Ok(Self {
            listener,
            acceptor: TlsAcceptor::from(config),
            mode: TlsEndpointMode::WebSocket(path.to_string()),
        })
    }

    pub async fn bind_unified(
        listen: SocketAddr,
        certificate_path: &Path,
        private_key_path: &Path,
        path: &str,
    ) -> Result<Self, String> {
        validate_websocket_path(path)?;
        let listener = TcpListener::bind(listen)
            .await
            .map_err(|error| format!("cannot bind TLS/WSS {listen}: {error}"))?;
        let config = load_server_unified_tls_config(
            certificate_path,
            private_key_path,
        )
        .map_err(|error| {
            format!(
                "cannot load TLS/WSS certificate or key for {listen}: {error}"
            )
        })?;
        Ok(Self {
            listener,
            acceptor: TlsAcceptor::from(config),
            mode: TlsEndpointMode::Unified(path.to_string()),
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub(crate) fn start(
        self,
        listener_id: u64,
        hub: TlsHub,
        signals: mpsc::Sender<TlsServerEvent>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                let (stream, peer) = match self.listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(_) => {
                        tokio::task::yield_now().await;
                        continue;
                    }
                };
                if !hub.allow_connection(peer.ip())
                    || hub.active().await >= TLS_CONNECTION_CAPACITY
                {
                    drop(stream);
                    continue;
                }
                let acceptor = self.acceptor.clone();
                let mode = self.mode.clone();
                let hub = hub.clone();
                let signals = signals.clone();
                tokio::spawn(async move {
                    let _ = serve_connection(
                        acceptor,
                        stream,
                        peer,
                        mode,
                        listener_id,
                        hub,
                        signals,
                    )
                    .await;
                });
            }
        })
    }
}

pub fn validate_tls_server_identity(
    certificate_path: &Path,
    private_key_path: &Path,
    websocket: bool,
) -> Result<(), String> {
    let result = if websocket {
        load_server_websocket_tls_config(certificate_path, private_key_path)
    } else {
        load_server_tls_config(certificate_path, private_key_path)
    };
    result.map(|_| ()).map_err(|error| error.to_string())
}

pub fn validate_unified_tls_server_identity(
    certificate_path: &Path,
    private_key_path: &Path,
) -> Result<(), String> {
    load_server_unified_tls_config(certificate_path, private_key_path)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// 仅用于可信 TLS 终止反向代理回源的明文 WebSocket 入口。
pub struct PlainWebSocketEndpoint {
    listener: TcpListener,
    websocket_path: String,
}

impl PlainWebSocketEndpoint {
    pub async fn bind(
        listen: SocketAddr,
        path: &str,
    ) -> Result<Self, String> {
        validate_websocket_path(path)?;
        if !is_private_or_loopback(listen.ip()) {
            return Err(format!(
                "plaintext WebSocket {listen} must bind a loopback or private address"
            ));
        }
        let listener = TcpListener::bind(listen)
            .await
            .map_err(|error| format!("cannot bind WS {listen}: {error}"))?;
        Ok(Self {
            listener,
            websocket_path: path.to_string(),
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub(crate) fn start(
        self,
        listener_id: u64,
        hub: TlsHub,
        signals: mpsc::Sender<TlsServerEvent>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                let (mut stream, peer) =
                    match self.listener.accept().await {
                        Ok(accepted) => accepted,
                        Err(_) => {
                            tokio::task::yield_now().await;
                            continue;
                        }
                    };
                if !hub.allow_connection(peer.ip())
                    || hub.active().await >= TLS_CONNECTION_CAPACITY
                {
                    drop(stream);
                    continue;
                }
                let path = self.websocket_path.clone();
                let hub = hub.clone();
                let signals = signals.clone();
                tokio::spawn(async move {
                    if stream.set_nodelay(true).is_err() {
                        return;
                    }
                    let upgraded = timeout(
                        TLS_HANDSHAKE_TIMEOUT,
                        accept_websocket(&mut stream, &path),
                    )
                    .await
                    .map_err(|_| ())
                    .and_then(|result| result.map_err(|_| ()));
                    if upgraded.is_err() {
                        return;
                    }
                    let _ = serve_relay(
                        stream,
                        peer,
                        RelayFraming::WebSocket,
                        RelayTransport::Ws,
                        listener_id,
                        hub,
                        signals,
                    )
                    .await;
                });
            }
        })
    }
}

fn is_private_or_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_loopback() || ip.is_private() || ip.is_link_local()
        }
        IpAddr::V6(ip) => {
            ip.is_loopback() || ip.segments()[0] & 0xfe00 == 0xfc00
        }
    }
}

pub(crate) struct TlsServerEvent {
    pub payload: Bytes,
    pub source: SocketAddr,
    pub reply: mpsc::Sender<RelayWireMessage>,
}

pub(crate) fn event_channel(
) -> (mpsc::Sender<TlsServerEvent>, mpsc::Receiver<TlsServerEvent>) {
    mpsc::channel(TLS_SIGNAL_CAPACITY)
}

#[derive(Clone)]
pub(crate) struct TlsHub {
    peers: Arc<
        Mutex<
            HashMap<
                ([u8; 16], NodeId),
                HashMap<u64, PeerEntry>,
            >,
        >,
    >,
    next_id: Arc<AtomicU64>,
    traffic: Arc<RelayTraffic>,
    revocations: ServerRevocationStore,
    admission: Arc<AdmissionLimiter>,
    cluster_relay: Option<ClusterRelayBus>,
    owner_lookup: Option<mpsc::Sender<RelayOwnerQuery>>,
}

pub(crate) struct RelayOwnerQuery {
    pub network_id: [u8; 16],
    pub target: NodeId,
    pub reply: oneshot::Sender<Option<Option<[u8; 16]>>>,
}

struct PeerEntry {
    connection_id: u64,
    listener_id: u64,
    transport: RelayTransport,
    source: SocketAddr,
    connected_at_secs: u64,
    sender: mpsc::Sender<RelayWireMessage>,
    revoke: Option<oneshot::Sender<()>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RelayTransport {
    Tls,
    Wss,
    H2,
    H3,
    Ws,
    Poll,
}

impl RelayTransport {
    fn as_str(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Wss => "wss",
            Self::H2 => "h2",
            Self::H3 => "h3",
            Self::Ws => "ws",
            Self::Poll => "poll",
        }
    }
}

impl TlsHub {
    pub(crate) fn new(
        traffic: Arc<RelayTraffic>,
        revocations: ServerRevocationStore,
        admission: Arc<AdmissionLimiter>,
        cluster_relay: Option<ClusterRelayBus>,
        owner_lookup: Option<mpsc::Sender<RelayOwnerQuery>>,
    ) -> Self {
        Self {
            peers: Arc::new(Mutex::new(HashMap::new())),
            next_id: Arc::new(AtomicU64::new(1)),
            traffic,
            revocations,
            admission,
            cluster_relay,
            owner_lookup,
        }
    }

    pub(crate) async fn relay_owner(
        &self,
        network_id: [u8; 16],
        target: NodeId,
    ) -> Option<Option<[u8; 16]>> {
        let sender = self.owner_lookup.as_ref()?;
        let (reply, response) = oneshot::channel();
        sender
            .send(RelayOwnerQuery {
                network_id,
                target,
                reply,
            })
            .await
            .ok()?;
        timeout(TLS_HANDSHAKE_TIMEOUT, response)
            .await
            .ok()?
            .ok()?
    }

    pub(crate) fn allow_connection(&self, source: IpAddr) -> bool {
        self.admission.allow_connection(source)
    }

    pub(crate) fn is_revoked(
        &self,
        network_id: [u8; 16],
        node_id: NodeId,
    ) -> bool {
        self.revocations.is_revoked(network_id, node_id)
    }

    pub(crate) async fn active(&self) -> usize {
        self.peers
            .lock()
            .await
            .values()
            .map(HashMap::len)
            .sum()
    }

    pub(crate) async fn connections(
        &self,
        now_secs: u64,
    ) -> Vec<RelayConnectionSnapshot> {
        let peers = self.peers.lock().await;
        let mut connections = Vec::new();
        for ((network_id, node_id), entries) in peers.iter() {
            if self.revocations.is_revoked(*network_id, *node_id) {
                continue;
            }
            for entry in entries.values() {
                connections.push(RelayConnectionSnapshot {
                    connection_id: entry.connection_id,
                    listener_id: entry.listener_id,
                    transport: entry.transport.as_str(),
                    network_id: *network_id,
                    node_id: *node_id,
                    source: entry.source,
                    connected_secs: now_secs
                        .saturating_sub(entry.connected_at_secs),
                });
            }
        }
        connections.sort_by_key(|connection| connection.connection_id);
        connections
    }

    pub(crate) async fn register(
        &self,
        network_id: [u8; 16],
        node_id: NodeId,
        listener_id: u64,
        transport: RelayTransport,
        source: SocketAddr,
        sender: mpsc::Sender<RelayWireMessage>,
    ) -> Option<(u64, oneshot::Receiver<()>)> {
        if self.is_revoked(network_id, node_id) {
            return None;
        }
        let connection_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (revoke_tx, revoke_rx) = oneshot::channel();
        let connected_at_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        let previous = self
            .peers
            .lock()
            .await
            .entry((network_id, node_id))
            .or_default()
            .insert(
                listener_id,
                PeerEntry {
                    connection_id,
                    listener_id,
                    transport,
                    source,
                    connected_at_secs,
                    sender,
                    revoke: Some(revoke_tx),
                },
            );
        if let Some(mut previous) = previous {
            if let Some(revoke) = previous.revoke.take() {
                let _ = revoke.send(());
            }
        }
        if self.is_revoked(network_id, node_id) {
            let mut peers = self.peers.lock().await;
            let mut remove_group = false;
            if let Some(entries) = peers.get_mut(&(network_id, node_id)) {
                if entries
                    .get(&listener_id)
                    .is_some_and(|entry| entry.connection_id == connection_id)
                {
                    entries.remove(&listener_id);
                }
                remove_group = entries.is_empty();
            }
            if remove_group {
                peers.remove(&(network_id, node_id));
            }
            return None;
        }
        Some((connection_id, revoke_rx))
    }

    pub(crate) async fn unregister(
        &self,
        key: ([u8; 16], NodeId),
        listener_id: u64,
        connection_id: u64,
    ) {
        let mut peers = self.peers.lock().await;
        let remove_key = if let Some(entries) = peers.get_mut(&key) {
            if entries
                .get(&listener_id)
                .is_some_and(|entry| entry.connection_id == connection_id)
            {
                entries.remove(&listener_id);
            }
            entries.is_empty()
        } else {
            false
        };
        if remove_key {
            peers.remove(&key);
        }
    }

    #[cfg(test)]
    pub(crate) async fn forward(
        &self,
        network_id: [u8; 16],
        envelope: &RelayEnvelope,
    ) -> RelayForwardOutcome {
        let relay = Bytes::from(envelope.encode());
        self.forward_shared(
            network_id,
            envelope.src,
            envelope.dst,
            relay,
        )
        .await
    }

    pub(crate) async fn forward_shared(
        &self,
        network_id: [u8; 16],
        source: NodeId,
        destination: NodeId,
        relay: Bytes,
    ) -> RelayForwardOutcome {
        if self.is_revoked(network_id, source)
            || self.is_revoked(network_id, destination)
        {
            return RelayForwardOutcome::Rejected;
        }
        let peers = self.peers.lock().await;
        let Some(entries) = peers.get(&(network_id, destination)) else {
            return RelayForwardOutcome::NoDestination;
        };
        let senders: Vec<_> =
            entries.values().map(|entry| entry.sender.clone()).collect();
        let bytes = relay.len();
        let traffic = Arc::clone(&self.traffic);
        let revocations = self.revocations.clone();
        let job: crate::relay_policy::RelayJob = Box::new(move || {
            if revocations.is_revoked(network_id, source)
                || revocations.is_revoked(network_id, destination)
            {
                return false;
            }
            for sender in senders {
                if sender
                    .try_send(RelayWireMessage::Frame(TlsFrame::Relay(
                        relay.clone(),
                    )))
                    .is_ok()
                {
                    traffic.record_forwarded_scoped(
                        std::time::Instant::now(),
                        source,
                        Some(network_id),
                        bytes,
                    );
                    return true;
                }
            }
            false
        });
        match self.traffic.submit_at(
            std::time::Instant::now(),
            source,
            Some(network_id),
            bytes,
            job,
        ) {
            RelaySubmit::Ready(job) => {
                if job() {
                    RelayForwardOutcome::Delivered
                } else {
                    RelayForwardOutcome::Rejected
                }
            }
            RelaySubmit::Queued => RelayForwardOutcome::Delivered,
            RelaySubmit::Rejected => RelayForwardOutcome::Rejected,
        }
    }

    pub(crate) async fn forward_relay_payload(
        &self,
        network_id: [u8; 16],
        node_id: NodeId,
        payload: Bytes,
    ) {
        let Ok((source, destination)) =
            RelayEnvelope::decode_endpoints(&payload)
        else {
            return;
        };
        if source != node_id || source == destination {
            return;
        }
        let relay = payload;
        match self
            .forward_shared(
                network_id,
                source,
                destination,
                relay.clone(),
            )
            .await
        {
            RelayForwardOutcome::NoDestination => {
                if let Some(cluster) = &self.cluster_relay {
                    if self.is_revoked(network_id, source)
                        || self.is_revoked(network_id, destination)
                    {
                        return;
                    }
                    let owner = self
                        .relay_owner(network_id, destination)
                        .await
                        .flatten();
                    if owner != Some(cluster.server_id()) {
                        let _ = cluster.forward(
                            network_id,
                            relay,
                            owner,
                        );
                    }
                }
            }
            RelayForwardOutcome::Delivered
            | RelayForwardOutcome::Rejected => {}
        }
    }

    pub(crate) async fn disconnect_revoked(
        &self,
        network_id: [u8; 16],
        revoked_nodes: &[NodeId],
    ) {
        let mut peers = self.peers.lock().await;
        peers.retain(|(network, node_id), entries| {
            if *network != network_id
                || revoked_nodes.binary_search(node_id).is_err()
            {
                return true;
            }
            for (_, mut entry) in entries.drain() {
                if let Some(revoke) = entry.revoke.take() {
                    let _ = revoke.send(());
                }
            }
            false
        });
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RelayForwardOutcome {
    Delivered,
    NoDestination,
    Rejected,
}

async fn serve_connection(
    acceptor: TlsAcceptor,
    stream: TcpStream,
    peer: SocketAddr,
    mode: TlsEndpointMode,
    listener_id: u64,
    hub: TlsHub,
    signals: mpsc::Sender<TlsServerEvent>,
) -> Result<(), ()> {
    stream.set_nodelay(true).map_err(|_| ())?;
    let mut stream = timeout(
        TLS_HANDSHAKE_TIMEOUT,
        acceptor.accept(stream),
    )
    .await
    .map_err(|_| ())?
    .map_err(|_| ())?;
    let alpn = stream
        .get_ref()
        .1
        .alpn_protocol()
        .map(ToOwned::to_owned);
    let (framing, websocket_path, transport) = match mode {
        TlsEndpointMode::Raw => {
            (RelayFraming::Raw, None, RelayTransport::Tls)
        }
        TlsEndpointMode::WebSocket(path) => {
            if alpn.as_deref() == Some(TLS_H2_ALPN) {
                return serve_h2_websocket_connection(
                    stream,
                    peer,
                    &path,
                    listener_id,
                    hub,
                    signals,
                )
                .await;
            }
            (RelayFraming::WebSocket, Some(path), RelayTransport::Wss)
        }
        TlsEndpointMode::Unified(path) => {
            if alpn.as_deref() == Some(TLS_H2_ALPN) {
                return serve_h2_websocket_connection(
                    stream,
                    peer,
                    &path,
                    listener_id,
                    hub,
                    signals,
                )
                .await;
            }
            match alpn.as_deref() {
                Some(TLS_WEB_ALPN) => (
                    RelayFraming::WebSocket,
                    Some(path),
                    RelayTransport::Wss,
                ),
                Some(TLS_ALPN) | None => (
                    RelayFraming::Raw,
                    None,
                    RelayTransport::Tls,
                ),
                Some(_) => return Err(()),
            }
        }
    };
    if framing == RelayFraming::WebSocket {
        let path = websocket_path.as_deref().ok_or(())?;
        timeout(
            TLS_HANDSHAKE_TIMEOUT,
            accept_websocket(&mut stream, path),
        )
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
    }
    serve_relay(
        stream,
        peer,
        framing,
        transport,
        listener_id,
        hub,
        signals,
    )
    .await
}

async fn serve_h2_websocket_connection(
    stream: tokio_rustls::server::TlsStream<TcpStream>,
    peer: SocketAddr,
    path: &str,
    listener_id: u64,
    hub: TlsHub,
    signals: mpsc::Sender<TlsServerEvent>,
) -> Result<(), ()> {
    let mut acceptor = timeout(
        TLS_HANDSHAKE_TIMEOUT,
        accept_h2_websocket(stream, path),
    )
    .await
    .map_err(|_| ())?
    .map_err(|_| ())?;
    loop {
        let Some(stream) = acceptor.accept().await.map_err(|_| ())? else {
            return Ok(());
        };
        let hub = hub.clone();
        let signals = signals.clone();
        tokio::spawn(async move {
            let _ = serve_relay(
                stream,
                peer,
                RelayFraming::WebSocket,
                RelayTransport::H2,
                listener_id,
                hub,
                signals,
            )
            .await;
        });
    }
}

pub(crate) async fn serve_relay<S>(
    mut stream: S,
    peer: SocketAddr,
    framing: RelayFraming,
    transport: RelayTransport,
    listener_id: u64,
    hub: TlsHub,
    signals: mpsc::Sender<TlsServerEvent>,
) -> Result<(), ()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut wire_reader =
        RelayWireReader::new(framing, WebSocketRole::Server);

    let mut challenge = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut challenge);
    let challenge_message = RelayWireMessage::Frame(TlsFrame::Challenge(challenge));
    write_server_message(
        &mut stream,
        framing,
        &challenge_message,
    )
        .await
        .map_err(|_| ())?;
    let authentication = timeout(TLS_HANDSHAKE_TIMEOUT, async {
        loop {
            match read_wire_message(&mut stream, &mut wire_reader).await? {
                RelayWireMessage::Frame(frame) => return Ok(frame),
                RelayWireMessage::WebSocketPing(payload) => {
                    write_server_message(
                        &mut stream,
                        framing,
                        &RelayWireMessage::WebSocketPong(payload),
                    )
                    .await?;
                }
                RelayWireMessage::WebSocketPong(_) => {}
                RelayWireMessage::WebSocketClose(_) => {
                    return Err(bincore_relay::RelayError::WebSocket(
                        "client closed during authentication".to_string(),
                    ));
                }
            }
        }
    })
    .await
    .map_err(|_| ())?
    .map_err(|_| ())?;
    let TlsFrame::Authenticate(authentication) = authentication else {
        return Err(());
    };
    authentication.verify(&challenge).map_err(|_| ())?;

    let network_id = authentication.network_id;
    let node_id = authentication.node_id;
    let key = (network_id, node_id);
    if hub.is_revoked(network_id, node_id) {
        return Err(());
    }
    let (outbound_tx, mut outbound_rx) =
        mpsc::channel::<RelayWireMessage>(TLS_OUTBOUND_CAPACITY);
    let Some((connection_id, mut revoked)) = hub.register(
            network_id,
            node_id,
            listener_id,
            transport,
            peer,
            outbound_tx.clone(),
        )
            .await
    else {
        return Err(());
    };
    let ready_message = RelayWireMessage::Frame(TlsFrame::Ready);
    if write_server_message(
        &mut stream,
        framing,
        &ready_message,
    )
    .await
    .is_err()
    {
        hub.unregister(key, listener_id, connection_id).await;
        return Err(());
    }
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut keepalive = tokio::time::interval(TLS_KEEPALIVE);
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    'connection: loop {
        let incoming =
            read_wire_message(&mut reader, &mut wire_reader);
        tokio::pin!(incoming);
        let message = loop {
            tokio::select! {
                _ = &mut revoked => break 'connection,
                result = &mut incoming => break result,
                outgoing = outbound_rx.recv() => {
                    let Some(message) = outgoing else {
                        break 'connection;
                    };
                    if hub.is_revoked(network_id, node_id) {
                        break 'connection;
                    }
                    if write_server_message(
                        &mut writer,
                        framing,
                        &message,
                    )
                    .await
                    .is_err()
                    {
                        break 'connection;
                    }
                }
                _ = keepalive.tick() => {
                    let mut nonce = [0u8; 8];
                    rand::rngs::OsRng.fill_bytes(&mut nonce);
                    if outbound_tx
                        .try_send(RelayWireMessage::Frame(
                            TlsFrame::Ping(nonce),
                        ))
                        .is_err()
                    {
                        break 'connection;
                    }
                }
            }
        };
        let Ok(message) = message else { break };
        if hub.is_revoked(network_id, node_id) {
            break;
        }
        let frame = match message {
            RelayWireMessage::Frame(frame) => frame,
            RelayWireMessage::WebSocketPing(payload) => {
                if outbound_tx
                    .try_send(RelayWireMessage::WebSocketPong(payload))
                    .is_err()
                {
                    break;
                }
                continue;
            }
            RelayWireMessage::WebSocketPong(_) => continue,
            RelayWireMessage::WebSocketClose(payload) => {
                let _ = write_server_message(
                    &mut writer,
                    framing,
                    &RelayWireMessage::WebSocketClose(payload),
                )
                .await;
                break;
            }
        };
        match frame {
            TlsFrame::Signal(payload) => {
                let event = TlsServerEvent {
                    payload,
                    source: peer,
                    reply: outbound_tx.clone(),
                };
                if signals.try_send(event).is_err() {
                    break;
                }
            }
            TlsFrame::Relay(payload) => {
                hub.forward_relay_payload(
                    network_id,
                    node_id,
                    payload,
                )
                .await;
            }
            TlsFrame::Ping(nonce) => {
                if outbound_tx
                    .try_send(RelayWireMessage::Frame(
                        TlsFrame::Pong(nonce),
                    ))
                    .is_err()
                {
                    break;
                }
            }
            TlsFrame::Pong(_) => {}
            _ => break,
        }
    }
    hub.unregister(key, listener_id, connection_id).await;
    Ok(())
}

async fn write_server_message<S>(
    stream: &mut S,
    framing: RelayFraming,
    message: &RelayWireMessage,
) -> Result<(), RelayError>
where
    S: AsyncWrite + Unpin,
{
    match timeout(
        TLS_WRITE_TIMEOUT,
        write_wire_message(stream, framing, WebSocketRole::Server, message),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(RelayError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "relay write timed out",
        ))),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use bincore_crypto::RevocationAuthority;

    use super::*;
    use crate::admission::PreAuthConfig;

    fn hub_with_revocations(
        revocations: ServerRevocationStore,
    ) -> TlsHub {
        TlsHub::new(
            Arc::new(RelayTraffic::with_policy(
                Instant::now(),
                0,
                0,
                0,
                false,
            )),
            revocations,
            Arc::new(AdmissionLimiter::new(
                PreAuthConfig::default(),
                Instant::now(),
            )),
            None,
            None,
        )
    }

    #[tokio::test]
    async fn revoked_tls_nodes_are_rejected_and_active_relays_disconnect() {
        let authority = RevocationAuthority::from_seed([101u8; 32]);
        let revocations =
            ServerRevocationStore::new(vec![authority.trust(1)]);
        let hub = hub_with_revocations(revocations.clone());
        let network = [0x51u8; 16];
        let source = NodeId([1u8; 16]);
        let destination = NodeId([2u8; 16]);
        let (source_tx, _source_rx) = mpsc::channel(4);
        let (destination_tx, _destination_rx) =
            mpsc::channel(4);
        let (_, mut source_revoked) = hub
            .register(
                network,
                source,
                1,
                RelayTransport::Tls,
                "198.51.100.1:40000".parse().unwrap(),
                source_tx,
            )
            .await
            .unwrap();
        let (_, mut destination_revoked) = hub
            .register(
                network,
                destination,
                1,
                RelayTransport::Wss,
                "198.51.100.2:40000".parse().unwrap(),
                destination_tx,
            )
            .await
            .unwrap();
        assert_eq!(hub.active().await, 2);

        let envelope = RelayEnvelope {
            src: source,
            dst: destination,
            payload: vec![1, 2, 3],
        };
        assert_eq!(
            hub.forward(network, &envelope).await,
            RelayForwardOutcome::Delivered
        );

        let signed = authority
            .sign(
                network,
                1,
                1,
                1_700_000_000,
                vec![source, destination],
            )
            .unwrap();
        let verified = signed
            .verify_trusted(&[authority.trust(1)], &network)
            .unwrap();
        revocations.apply_signed(&signed).unwrap();
        hub.disconnect_revoked(network, verified.revoked()).await;
        assert!(timeout(
            Duration::from_millis(100),
            &mut source_revoked,
        )
        .await
        .unwrap()
        .is_ok());
        assert!(timeout(
            Duration::from_millis(100),
            &mut destination_revoked,
        )
        .await
        .unwrap()
        .is_ok());
        assert_eq!(hub.active().await, 0);

        assert_eq!(
            hub.forward(
                network,
                &RelayEnvelope {
                    src: source,
                    dst: destination,
                    payload: vec![4, 5, 6],
                },
            )
            .await,
            RelayForwardOutcome::Rejected
        );
        let (source_tx, _source_rx) = mpsc::channel(4);
        assert!(hub
            .register(
                network,
                source,
                2,
                RelayTransport::Tls,
                "198.51.100.1:40001".parse().unwrap(),
                source_tx,
            )
            .await
            .is_none());
    }
}
