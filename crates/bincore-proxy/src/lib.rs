//! 经 BinCore 虚拟网承载的 KCP 风格 TCP 代理。
//!
//! 入口监听本机 TCP，将字节流封装到自研 ARQ 会话中发往出口节点的虚拟 IP；
//! 出口只拨号配置白名单内的目标。数据报在 BinCore 内层已经过 Noise/AEAD
//! 加密与身份认证，本层负责多流复用、可靠传输、重传与背压。

mod cc;
mod fec;
mod kcp_transport;
mod quic_transport;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bincore_arq::{
    ArqConfig, ArqSession, Packet, PacketKind,
};
use rand::RngCore;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, Mutex};

pub use kcp_transport::{StandardKcpEntry, StandardKcpExit};
pub use quic_transport::{QuicEntry, QuicExit};

const HANDSHAKE_RETRY: Duration = Duration::from_millis(150);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const TICK: Duration = Duration::from_millis(15);
const KEEPALIVE: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_CONVERSATIONS: usize = 256;
pub(crate) const MAX_TARGET_LEN: usize = 256;
const INBOUND_QUEUE: usize = 256;
const TCP_READ_QUEUE: usize = 64;
const TCP_WRITE_QUEUE: usize = 128;
const TCP_READ_SIZE: usize = 8 * 1024;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("proxy io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("proxy transport error: {0}")]
    Transport(String),
    #[error("proxy QUIC error: {0}")]
    Quic(#[from] bincore_quic::QuicError),
    #[error("target is not allowed: {0}")]
    TargetNotAllowed(SocketAddr),
    #[error("proxy endpoint is closed")]
    Closed,
    #[error("missing proxy listen address for {0}")]
    MissingListen(&'static str),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProxyProtocol {
    /// BinCore 自研 KCP 风格 ARQ（向后兼容默认值）。
    #[default]
    Arq,
    /// 标准 KCP 线协议（含自适应拥塞控制、pacing、FEC、PMTU 探测）。
    Kcp,
    /// 标准 QUIC v1（内置拥塞控制、丢包恢复与 DPLPMTUD）。
    Quic,
}

#[derive(Clone, Debug)]
pub struct ExitConfig {
    /// 自研 ARQ 出口监听；应绑定到 BinCore 虚拟 IP，测试可绑定回环地址。
    pub listen: Option<SocketAddr>,
    /// 标准 KCP 出口监听地址。
    pub kcp_listen: Option<SocketAddr>,
    /// QUIC 出口监听地址。
    pub quic_listen: Option<SocketAddr>,
    /// QUIC 出口的 TLS 身份（证书链与私钥）。
    pub quic_tls: Option<bincore_quic::QuicServerIdentity>,
    /// 出口节点允许拨号的精确 TCP 目标集合。
    pub allowed_targets: Vec<SocketAddr>,
    /// 虚拟 overlay MTU（非 overlay 绑定可填 1500）。
    pub overlay_mtu: usize,
}

#[derive(Clone, Debug)]
pub struct EntryConfig {
    /// 本机 TCP 监听地址。
    pub listen: SocketAddr,
    /// 出口节点在 BinCore 虚拟网中的 UDP 地址。
    pub remote: SocketAddr,
    /// 请求出口节点拨号的目标 TCP 地址。
    pub target: SocketAddr,
    /// 代理 UDP 客户端绑定地址；通常为 `0.0.0.0:0`。
    pub client_bind: SocketAddr,
    /// 入口到出口采用的可靠传输协议。
    pub protocol: ProxyProtocol,
    /// QUIC 入口信任配置（CA 证书链或证书 SHA-256 pin）。
    pub quic_trust: Option<bincore_quic::QuicTrust>,
    /// QUIC TLS 校验使用的服务器名称；缺省时使用 `remote` 的 IP 文本。
    pub quic_server_name: Option<String>,
    /// 虚拟 overlay MTU（非 overlay 绑定可填 1500）。
    pub overlay_mtu: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayDatagram {
    pub source_port: u16,
    pub destination: SocketAddr,
    pub payload: Vec<u8>,
}

pub struct OverlaySocket {
    local_port: u16,
    inbound_rx: Mutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
    outbound_tx: mpsc::Sender<OverlayDatagram>,
}

impl OverlaySocket {
    pub fn new(
        local_port: u16,
        inbound_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
        outbound_tx: mpsc::Sender<OverlayDatagram>,
    ) -> Self {
        Self {
            local_port,
            inbound_rx: Mutex::new(inbound_rx),
            outbound_tx,
        }
    }

    pub fn local_port(&self) -> u16 {
        self.local_port
    }
}

enum PacketSocket {
    Udp(UdpSocket),
    Overlay {
        local_port: u16,
        inbound_rx: Mutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
        outbound_tx: mpsc::Sender<OverlayDatagram>,
    },
}

impl PacketSocket {
    async fn recv_from(
        &self,
        buffer: &mut [u8],
    ) -> std::io::Result<(usize, SocketAddr)> {
        match self {
            Self::Udp(socket) => socket.recv_from(buffer).await,
            Self::Overlay { inbound_rx, .. } => {
                let mut receiver = inbound_rx.lock().await;
                let (from, payload) = receiver.recv().await.ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "overlay socket closed",
                    )
                })?;
                if payload.len() > buffer.len() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "overlay datagram exceeds buffer",
                    ));
                }
                buffer[..payload.len()].copy_from_slice(&payload);
                Ok((payload.len(), from))
            }
        }
    }

    async fn send_to(
        &self,
        data: &[u8],
        destination: SocketAddr,
    ) -> std::io::Result<usize> {
        match self {
            Self::Udp(socket) => socket.send_to(data, destination).await,
            Self::Overlay {
                local_port,
                outbound_tx,
                ..
            } => {
                outbound_tx
                    .send(OverlayDatagram {
                        source_port: *local_port,
                        destination,
                        payload: data.to_vec(),
                    })
                    .await
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::BrokenPipe,
                            "overlay router closed",
                        )
                    })?;
                Ok(data.len())
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        match self {
            Self::Udp(socket) => socket.local_addr(),
            Self::Overlay { local_port, .. } => Ok(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                *local_port,
            )),
        }
    }
}

pub struct KcpExit {
    socket: PacketSocket,
    allowed_targets: Arc<Vec<SocketAddr>>,
}

impl KcpExit {
    pub async fn bind(config: &ExitConfig) -> Result<Self, ProxyError> {
        let listen = config
            .listen
            .ok_or(ProxyError::MissingListen("arq"))?;
        let socket = UdpSocket::bind(listen).await?;
        Ok(Self {
            socket: PacketSocket::Udp(socket),
            allowed_targets: Arc::new(config.allowed_targets.clone()),
        })
    }

    pub fn bind_overlay(
        socket: OverlaySocket,
        allowed_targets: Vec<SocketAddr>,
    ) -> Self {
        Self {
            socket: PacketSocket::Overlay {
                local_port: socket.local_port,
                inbound_rx: socket.inbound_rx,
                outbound_tx: socket.outbound_tx,
            },
            allowed_targets: Arc::new(allowed_targets),
        }
    }

    pub fn local_addr(&self) -> Result<SocketAddr, ProxyError> {
        Ok(self.socket.local_addr()?)
    }

    pub async fn run(self) -> Result<(), ProxyError> {
        let (commands_tx, commands_rx) = mpsc::channel(512);
        let (outbound_tx, outbound_rx) = mpsc::channel(1_024);
        let mode = EngineMode::Exit(self.allowed_targets.clone());
        run_engine(
            self.socket,
            mode,
            commands_tx,
            commands_rx,
            outbound_tx,
            outbound_rx,
        )
        .await
    }
}

pub struct KcpEntry {
    listener: TcpListener,
    remote: SocketAddr,
    target: SocketAddr,
    socket: PacketSocket,
}

impl KcpEntry {
    pub async fn bind(config: &EntryConfig) -> Result<Self, ProxyError> {
        let listener = TcpListener::bind(config.listen).await?;
        let socket = UdpSocket::bind(config.client_bind).await?;
        Ok(Self {
            listener,
            remote: config.remote,
            target: config.target,
            socket: PacketSocket::Udp(socket),
        })
    }

    pub async fn bind_overlay(
        config: &EntryConfig,
        socket: OverlaySocket,
    ) -> Result<Self, ProxyError> {
        let listener = TcpListener::bind(config.listen).await?;
        Ok(Self {
            listener,
            remote: config.remote,
            target: config.target,
            socket: PacketSocket::Overlay {
                local_port: socket.local_port,
                inbound_rx: socket.inbound_rx,
                outbound_tx: socket.outbound_tx,
            },
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, ProxyError> {
        Ok(self.listener.local_addr()?)
    }

    pub async fn run(self) -> Result<(), ProxyError> {
        let KcpEntry {
            listener,
            remote,
            target,
            socket,
        } = self;
        let (commands_tx, commands_rx) = mpsc::channel(512);
        let (outbound_tx, outbound_rx) = mpsc::channel(1_024);
        tokio::spawn(run_engine(
            socket,
            EngineMode::Entry,
            commands_tx.clone(),
            commands_rx,
            outbound_tx.clone(),
            outbound_rx,
        ));
        loop {
            let (tcp, _) = listener.accept().await?;
            let commands = commands_tx.clone();
            let outbound = outbound_tx.clone();
            tokio::spawn(async move {
                let _ =
                    start_outgoing(tcp, remote, target, commands, outbound).await;
            });
        }
    }
}

struct EngineHandle {
    commands: mpsc::Sender<EngineCommand>,
    outbound: mpsc::Sender<(SocketAddr, Vec<u8>)>,
}

enum EngineCommand {
    Register {
        conv: u32,
        inbound: mpsc::Sender<Packet>,
        reply: oneshot::Sender<bool>,
    },
    Unregister {
        conv: u32,
    },
}

#[derive(Clone)]
enum EngineMode {
    Entry,
    Exit(Arc<Vec<SocketAddr>>),
}

async fn run_engine(
    socket: PacketSocket,
    mode: EngineMode,
    commands: mpsc::Sender<EngineCommand>,
    mut commands_rx: mpsc::Receiver<EngineCommand>,
    outbound: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    mut outbound_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
) -> Result<(), ProxyError> {
    let mut routes: HashMap<u32, mpsc::Sender<Packet>> = HashMap::new();
    let mut buffer = vec![0u8; 2_048];
    loop {
        tokio::select! {
            command = commands_rx.recv() => {
                match command {
                    Some(EngineCommand::Register { conv, inbound, reply }) => {
                        let accepted = if routes.contains_key(&conv) {
                            false
                        } else {
                            routes.insert(conv, inbound);
                            true
                        };
                        let _ = reply.send(accepted);
                    }
                    Some(EngineCommand::Unregister { conv }) => {
                        routes.remove(&conv);
                    }
                    None => return Err(ProxyError::Closed),
                }
            }
            outgoing = outbound_rx.recv() => {
                let Some((to, data)) = outgoing else {
                    return Err(ProxyError::Closed);
                };
                let _ = socket.send_to(&data, to).await;
            }
            received = socket.recv_from(&mut buffer) => {
                let Ok((len, from)) = received else {
                    continue;
                };
                let Ok(packet) = Packet::decode(&buffer[..len]) else {
                    continue;
                };
                let conv = packet.conv;
                if let Some(route) = routes.get(&conv) {
                    if route.try_send(packet).is_err() {
                        continue;
                    }
                    continue;
                }
                let EngineMode::Exit(allowed) = &mode else {
                    continue;
                };
                if packet.kind != PacketKind::Syn {
                    continue;
                }
                if routes.len() >= MAX_CONVERSATIONS {
                    let reset = Packet::control(PacketKind::Rst, conv, Vec::new());
                    if let Ok(bytes) = reset.encode() {
                        let _ = socket.send_to(&bytes, from).await;
                    }
                    continue;
                }
                let Some((target, token)) = parse_syn(&packet.payload) else {
                    continue;
                };
                if !allowed.contains(&target) {
                    let reset = Packet::control(PacketKind::Rst, conv, Vec::new());
                    if let Ok(bytes) = reset.encode() {
                        let _ = socket.send_to(&bytes, from).await;
                    }
                    continue;
                }
                let (inbound_tx, inbound_rx) = mpsc::channel(INBOUND_QUEUE);
                if inbound_tx.try_send(packet).is_err() {
                    continue;
                }
                routes.insert(conv, inbound_tx);
                let handle = EngineHandle {
                    commands: commands.clone(),
                    outbound: outbound.clone(),
                };
                tokio::spawn(async move {
                    run_incoming(conv, target, token, from, inbound_rx, handle).await;
                });
            }
        }
    }
}

async fn start_outgoing(
    tcp: TcpStream,
    remote: SocketAddr,
    target: SocketAddr,
    commands: mpsc::Sender<EngineCommand>,
    outbound: mpsc::Sender<(SocketAddr, Vec<u8>)>,
) -> Result<(), ProxyError> {
    // Reserve the conversation in the engine before sending the first SYN.
    let mut rng = rand::rngs::OsRng;
    loop {
        let value = rng.next_u32();
        if value == 0 {
            continue;
        }
        let (inbound_tx, inbound_rx) = mpsc::channel(INBOUND_QUEUE);
        let (reply_tx, reply_rx) = oneshot::channel();
        commands
            .send(EngineCommand::Register {
                conv: value,
                inbound: inbound_tx.clone(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| ProxyError::Closed)?;
        if reply_rx.await.unwrap_or(false) {
            let mut token = [0u8; 16];
            rng.fill_bytes(&mut token);
            let handle = EngineHandle {
                commands: commands.clone(),
                outbound,
            };
            run_session(
                value,
                tcp,
                remote,
                token,
                Direction::Outgoing { target },
                inbound_rx,
                handle,
            )
            .await;
            return Ok(());
        }
    }
}

async fn run_incoming(
    conv: u32,
    target: SocketAddr,
    token: [u8; 16],
    peer: SocketAddr,
    inbound_rx: mpsc::Receiver<Packet>,
    handle: EngineHandle,
) {
    let tcp = match tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        TcpStream::connect(target),
    )
    .await
    {
        Ok(Ok(tcp)) => tcp,
        _ => {
            send_control(&handle.outbound, peer, &Packet::control(
                PacketKind::Rst,
                conv,
                Vec::new(),
            ));
            let _ = handle
                .commands
                .send(EngineCommand::Unregister { conv })
                .await;
            return;
        }
    };
    run_session(
        conv,
        tcp,
        peer,
        token,
        Direction::Incoming,
        inbound_rx,
        handle,
    )
    .await;
}

enum Direction {
    Outgoing { target: SocketAddr },
    Incoming,
}

enum TcpOutput {
    Data(Vec<u8>),
    Shutdown,
}

async fn run_session(
    conv: u32,
    tcp: TcpStream,
    remote: SocketAddr,
    token: [u8; 16],
    direction: Direction,
    mut inbound_rx: mpsc::Receiver<Packet>,
    handle: EngineHandle,
) {
    let _ = run_session_inner(
        conv,
        tcp,
        remote,
        token,
        direction,
        &mut inbound_rx,
        &handle,
    )
    .await;
    let _ = handle
        .commands
        .send(EngineCommand::Unregister { conv })
        .await;
}

async fn run_session_inner(
    conv: u32,
    tcp: TcpStream,
    remote: SocketAddr,
    token: [u8; 16],
    direction: Direction,
    inbound_rx: &mut mpsc::Receiver<Packet>,
    handle: &EngineHandle,
) -> Result<(), ProxyError> {
    let mut session = ArqSession::new(conv, ArqConfig::default());
    let (mut tcp_reader, mut tcp_writer) = tcp.into_split();
    let (read_tx, mut read_rx) =
        mpsc::channel::<Option<Vec<u8>>>(TCP_READ_QUEUE);
    let reader_task = tokio::spawn(async move {
        let mut buffer = vec![0u8; TCP_READ_SIZE];
        loop {
            match tcp_reader.read(&mut buffer).await {
                Ok(0) | Err(_) => {
                    let _ = read_tx.send(None).await;
                    break;
                }
                Ok(len) => {
                    if read_tx.send(Some(buffer[..len].to_vec())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    let (write_tx, mut write_rx) =
        mpsc::channel::<TcpOutput>(TCP_WRITE_QUEUE);
    let writer_task = tokio::spawn(async move {
        while let Some(output) = write_rx.recv().await {
            match output {
                TcpOutput::Data(chunk) => {
                    if tcp_writer.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                TcpOutput::Shutdown => break,
            }
        }
        let _ = tcp_writer.shutdown().await;
    });

    let outgoing = matches!(direction, Direction::Outgoing { .. });
    let initial_control = match direction {
        Direction::Outgoing { target } => Packet::control(
            PacketKind::Syn,
            conv,
            encode_syn(target, &token),
        ),
        Direction::Incoming => {
            Packet::control(PacketKind::SynAck, conv, token.to_vec())
        }
    };
    send_control(&handle.outbound, remote, &initial_control);
    let started = Instant::now();
    let mut last_control = started;
    let mut last_received = started;
    let mut last_keepalive = started;
    let mut established = false;
    let mut local_eof = false;
    let mut remote_shutdown_sent = false;
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let outcome = loop {
        tokio::select! {
            packet = inbound_rx.recv() => {
                let Some(packet) = packet else { break Ok(()) };
                last_received = Instant::now();
                match packet.kind {
                    PacketKind::Rst => break Ok(()),
                    PacketKind::SynAck if !outgoing => {}
                    PacketKind::Syn | PacketKind::SynAck if !established => {
                        if outgoing && packet.kind == PacketKind::SynAck
                            && packet.payload.as_slice() == token.as_slice()
                        {
                            established = true;
                            send_control(
                                &handle.outbound,
                                remote,
                                &session.ack_packet(),
                            );
                        } else if !outgoing
                            && packet.kind == PacketKind::Syn
                            && packet.payload.as_slice() == token.as_slice()
                        {
                            send_control(
                                &handle.outbound,
                                remote,
                                &Packet::control(
                                    PacketKind::SynAck,
                                    conv,
                                    token.to_vec(),
                                ),
                            );
                        }
                    }
                    PacketKind::Ack | PacketKind::Data | PacketKind::Fin
                        if !established =>
                    {
                        if !outgoing {
                            established = true;
                            if session.handle_packet(Instant::now(), &packet).is_err() {
                                break Ok(());
                            }
                        }
                    }
                    PacketKind::SynAck if established && outgoing => {
                        send_control(
                            &handle.outbound,
                            remote,
                            &session.ack_packet(),
                        );
                    }
                    PacketKind::Ack | PacketKind::Data | PacketKind::Fin => {
                        if session.handle_packet(Instant::now(), &packet).is_err() {
                            break Ok(());
                        }
                    }
                    _ => {}
                }
            }
            item = read_rx.recv(), if !local_eof && session.queued_tx_len() < 192 => {
                match item {
                    Some(Some(bytes)) => {
                        let _ = session.queue_data(&bytes);
                    }
                    Some(None) | None => {
                        local_eof = true;
                        session.queue_fin();
                    }
                }
            }
            _ = ticker.tick() => {}
        }
        let now = Instant::now();
        if !established && now.duration_since(started) >= HANDSHAKE_TIMEOUT {
            send_control(
                &handle.outbound,
                remote,
                &Packet::control(PacketKind::Rst, conv, Vec::new()),
            );
            break Ok(());
        }
        if !established && now.duration_since(last_control) >= HANDSHAKE_RETRY {
            last_control = now;
            send_control(&handle.outbound, remote, &initial_control);
        }
        if established {
            for packet in session.poll_transmit(now, 32) {
                send_control(&handle.outbound, remote, &packet);
            }
            while let Some(bytes) = session.read_chunk() {
                if write_tx.send(TcpOutput::Data(bytes)).await.is_err() {
                    break;
                }
            }
            if session.remote_eof() && !remote_shutdown_sent {
                remote_shutdown_sent = true;
                let _ = write_tx.send(TcpOutput::Shutdown).await;
            }
            if now.duration_since(last_keepalive) >= KEEPALIVE {
                last_keepalive = now;
                send_control(&handle.outbound, remote, &session.ack_packet());
            }
            if local_eof && remote_shutdown_sent && session.tx_idle()
            {
                send_control(&handle.outbound, remote, &session.ack_packet());
                break Ok(());
            }
        }
        if now.duration_since(last_received) >= IDLE_TIMEOUT {
            break Ok(());
        }
    };
    reader_task.abort();
    drop(write_tx);
    worker_wait_briefly(writer_task).await;
    outcome
}

async fn worker_wait_briefly(mut task: tokio::task::JoinHandle<()>) {
    if tokio::time::timeout(Duration::from_millis(100), &mut task)
        .await
        .is_err()
    {
        task.abort();
    }
}

fn send_control(
    outbound: &mpsc::Sender<(SocketAddr, Vec<u8>)>,
    to: SocketAddr,
    packet: &Packet,
) {
    if let Ok(bytes) = packet.encode() {
        let _ = outbound.try_send((to, bytes));
    }
}

pub(crate) fn encode_syn(target: SocketAddr, token: &[u8; 16]) -> Vec<u8> {
    let text = target.to_string();
    let mut out = Vec::with_capacity(2 + text.len() + token.len());
    out.extend_from_slice(&(text.len() as u16).to_be_bytes());
    out.extend_from_slice(text.as_bytes());
    out.extend_from_slice(token);
    out
}

pub(crate) fn parse_syn(payload: &[u8]) -> Option<(SocketAddr, [u8; 16])> {
    if payload.len() < 18 {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([payload[0], payload[1]]));
    if len == 0 || len > MAX_TARGET_LEN || payload.len() != 2 + len + 16 {
        return None;
    }
    let target = std::str::from_utf8(&payload[2..2 + len])
        .ok()?
        .parse()
        .ok()?;
    let mut token = [0u8; 16];
    token.copy_from_slice(&payload[2 + len..]);
    Some((target, token))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Clone, Copy, Debug)]
    struct WeakNetwork {
        one_way_latency: Duration,
        jitter: Duration,
        loss_every: u64,
        reorder_every: u64,
        bytes_per_second: u64,
    }

    #[derive(Default)]
    struct WeakNetworkStats {
        forwarded: AtomicU64,
        dropped: AtomicU64,
        reordered: AtomicU64,
    }

    impl WeakNetworkStats {
        fn forwarded(&self) -> u64 {
            self.forwarded.load(Ordering::Relaxed)
        }

        fn dropped(&self) -> u64 {
            self.dropped.load(Ordering::Relaxed)
        }

        fn reordered(&self) -> u64 {
            self.reordered.load(Ordering::Relaxed)
        }
    }

    async fn bind_weak_network(
        exit: SocketAddr,
        impairment: WeakNetwork,
    ) -> (SocketAddr, Arc<WeakNetworkStats>, tokio::task::JoinHandle<()>) {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let address = socket.local_addr().unwrap();
        let stats = Arc::new(WeakNetworkStats::default());
        let task_stats = Arc::clone(&stats);
        let join = tokio::spawn(async move {
            let mut buffer = vec![0u8; 65_535];
            let mut last_client = None;
            let mut sequence = [0u64; 2];
            let next_slot = [
                Arc::new(tokio::sync::Mutex::new(Instant::now())),
                Arc::new(tokio::sync::Mutex::new(Instant::now())),
            ];
            loop {
                let Ok((length, source)) = socket.recv_from(&mut buffer).await
                else {
                    break;
                };
                let direction = usize::from(source == exit);
                let destination = if direction == 0 {
                    last_client = Some(source);
                    exit
                } else {
                    let Some(client) = last_client else {
                        task_stats.dropped.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    client
                };
                sequence[direction] = sequence[direction].saturating_add(1);
                let packet_number = sequence[direction];
                if impairment.loss_every != 0
                    && packet_number % impairment.loss_every == 0
                {
                    task_stats.dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let jitter_ms =
                    (packet_number.wrapping_mul(17)
                        + direction as u64 * 31)
                        % (impairment.jitter.as_millis() as u64 + 1);
                let mut delay =
                    impairment.one_way_latency + Duration::from_millis(jitter_ms);
                if impairment.reorder_every != 0
                    && packet_number % impairment.reorder_every == 0
                {
                    delay += impairment.one_way_latency
                        + Duration::from_millis(35);
                    task_stats.reordered.fetch_add(1, Ordering::Relaxed);
                }
                let data = buffer[..length].to_vec();
                let socket = Arc::clone(&socket);
                let stats = Arc::clone(&task_stats);
                let slot = Arc::clone(&next_slot[direction]);
                tokio::spawn(async move {
                    if impairment.bytes_per_second != 0 {
                        let serialization = Duration::from_secs_f64(
                            data.len() as f64
                                / impairment.bytes_per_second as f64,
                        );
                        let mut next = slot.lock().await;
                        let now = Instant::now();
                        let start = (*next).max(now);
                        *next = start + serialization;
                        delay += start.saturating_duration_since(now);
                    }
                    tokio::time::sleep(delay).await;
                    if socket.send_to(&data, destination).await.is_ok() {
                        stats.forwarded.fetch_add(1, Ordering::Relaxed);
                    }
                });
            }
        });
        (address, stats, join)
    }

    async fn exchange_weak_network(
        entry: SocketAddr,
        size: usize,
        seed: usize,
        timeout: Duration,
    ) -> Duration {
        let started = Instant::now();
        let stream = TcpStream::connect(entry).await.unwrap();
        let payload: Vec<u8> = (0..size)
            .map(|index| ((index * seed + 11) % 251) as u8)
            .collect();
        let (mut reader, mut writer) = stream.into_split();
        let expected = payload.clone();
        let sender = tokio::spawn(async move {
            writer.write_all(&payload).await.unwrap();
            writer.shutdown().await.unwrap();
        });
        let mut received = Vec::new();
        tokio::time::timeout(timeout, reader.read_to_end(&mut received))
            .await
            .expect("weak-network transfer timed out")
            .unwrap();
        sender.await.unwrap();
        assert!(received == expected, "weak-network payload was corrupted");
        started.elapsed()
    }

    #[test]
    fn syn_codec_roundtrip_and_bounds() {
        let target: SocketAddr = "10.0.0.2:8080".parse().unwrap();
        let token = [7u8; 16];
        let encoded = encode_syn(target, &token);
        assert_eq!(parse_syn(&encoded), Some((target, token)));
        assert!(parse_syn(&encoded[..encoded.len() - 1]).is_none());
        assert!(parse_syn(&[]).is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn kcp_proxy_carries_large_bidirectional_tcp_stream() {
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = target_listener.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let (mut stream, _) = target_listener.accept().await.unwrap();
            let (mut reader, mut writer) = stream.split();
            let _ = tokio::io::copy(&mut reader, &mut writer).await;
        });

        let exit = KcpExit::bind(&ExitConfig {
            listen: Some("127.0.0.1:0".parse().unwrap()),
            kcp_listen: None,
            quic_listen: None,
            quic_tls: None,
            allowed_targets: vec![target],
            overlay_mtu: 1500,
        })
        .await
        .unwrap();
        let exit_addr = exit.local_addr().unwrap();
        let exit_task = tokio::spawn(exit.run());

        let entry = KcpEntry::bind(&EntryConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            remote: exit_addr,
            target,
            client_bind: "127.0.0.1:0".parse().unwrap(),
            protocol: ProxyProtocol::Arq,
            quic_trust: None,
            quic_server_name: None,
            overlay_mtu: 1500,
        })
        .await
        .unwrap();
        let entry_addr = entry.local_addr().unwrap();
        let entry_task = tokio::spawn(entry.run());

        let client = TcpStream::connect(entry_addr).await.unwrap();
        let payload: Vec<u8> = (0..100_000)
            .map(|index| ((index * 31 + 7) % 251) as u8)
            .collect();
        let (mut read_half, mut write_half) = client.into_split();
        let send_payload = payload.clone();
        let sender = tokio::spawn(async move {
            write_half.write_all(&send_payload).await.unwrap();
            write_half.shutdown().await.unwrap();
        });
        let mut received = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(8),
            read_half.read_to_end(&mut received),
        )
        .await
        .unwrap()
        .unwrap();
        sender.await.unwrap();
        assert_eq!(received, payload);

        echo.abort();
        entry_task.abort();
        exit_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn exit_rejects_targets_outside_allowlist() {
        let allowed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let allowed = allowed_listener.local_addr().unwrap();
        let blocked_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let blocked = blocked_listener.local_addr().unwrap();
        let exit = KcpExit::bind(&ExitConfig {
            listen: Some("127.0.0.1:0".parse().unwrap()),
            kcp_listen: None,
            quic_listen: None,
            quic_tls: None,
            allowed_targets: vec![allowed],
            overlay_mtu: 1500,
        })
        .await
        .unwrap();
        let exit_addr = exit.local_addr().unwrap();
        let exit_task = tokio::spawn(exit.run());
        let entry = KcpEntry::bind(&EntryConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            remote: exit_addr,
            target: blocked,
            client_bind: "127.0.0.1:0".parse().unwrap(),
            protocol: ProxyProtocol::Arq,
            quic_trust: None,
            quic_server_name: None,
            overlay_mtu: 1500,
        })
        .await
        .unwrap();
        let entry_addr = entry.local_addr().unwrap();
        let entry_task = tokio::spawn(entry.run());

        let mut client = TcpStream::connect(entry_addr).await.unwrap();
        client.write_all(b"must-not-arrive").await.unwrap();
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(
            Duration::from_secs(3),
            client.read(&mut byte),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(read, 0);
        assert!(
            tokio::time::timeout(
                Duration::from_millis(150),
                blocked_listener.accept(),
            )
            .await
            .is_err()
        );
        drop(allowed_listener);
        entry_task.abort();
        exit_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn standard_kcp_proxy_carries_large_bidirectional_stream() {
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = target_listener.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let (mut stream, _) = target_listener.accept().await.unwrap();
            let (mut reader, mut writer) = stream.split();
            let _ = tokio::io::copy(&mut reader, &mut writer).await;
        });

        let exit = StandardKcpExit::bind(&ExitConfig {
            listen: None,
            kcp_listen: Some("127.0.0.1:0".parse().unwrap()),
            quic_listen: None,
            quic_tls: None,
            allowed_targets: vec![target],
            overlay_mtu: 1500,
        })
        .await
        .unwrap();
        let exit_addr = exit.local_addr().unwrap();
        let exit_task = tokio::spawn(exit.run());

        let entry = StandardKcpEntry::bind(&EntryConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            remote: exit_addr,
            target,
            client_bind: "127.0.0.1:0".parse().unwrap(),
            protocol: ProxyProtocol::Kcp,
            quic_trust: None,
            quic_server_name: None,
            overlay_mtu: 1500,
        })
        .await
        .unwrap();
        let entry_addr = entry.local_addr().unwrap();
        let entry_task = tokio::spawn(entry.run());

        let client = TcpStream::connect(entry_addr).await.unwrap();
        let payload: Vec<u8> = (0..300_000)
            .map(|index| ((index * 17 + 3) % 251) as u8)
            .collect();
        let (mut read_half, mut write_half) = client.into_split();
        let send_payload = payload.clone();
        let sender = tokio::spawn(async move {
            write_half.write_all(&send_payload).await.unwrap();
            write_half.shutdown().await.unwrap();
        });
        let mut received = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(20),
            read_half.read_to_end(&mut received),
        )
        .await
        .unwrap()
        .unwrap();
        sender.await.unwrap();
        assert_eq!(received.len(), payload.len());
        assert!(received == payload);

        echo.abort();
        entry_task.abort();
        exit_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn standard_kcp_exit_rejects_targets_outside_allowlist() {
        let allowed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let allowed = allowed_listener.local_addr().unwrap();
        let blocked_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let blocked = blocked_listener.local_addr().unwrap();
        let exit = StandardKcpExit::bind(&ExitConfig {
            listen: None,
            kcp_listen: Some("127.0.0.1:0".parse().unwrap()),
            quic_listen: None,
            quic_tls: None,
            allowed_targets: vec![allowed],
            overlay_mtu: 1500,
        })
        .await
        .unwrap();
        let exit_addr = exit.local_addr().unwrap();
        let exit_task = tokio::spawn(exit.run());
        let entry = StandardKcpEntry::bind(&EntryConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            remote: exit_addr,
            target: blocked,
            client_bind: "127.0.0.1:0".parse().unwrap(),
            protocol: ProxyProtocol::Kcp,
            quic_trust: None,
            quic_server_name: None,
            overlay_mtu: 1500,
        })
        .await
        .unwrap();
        let entry_addr = entry.local_addr().unwrap();
        let entry_task = tokio::spawn(entry.run());
        let mut client = TcpStream::connect(entry_addr).await.unwrap();
        client.write_all(b"must-not-arrive").await.unwrap();
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(
            Duration::from_secs(4),
            client.read(&mut byte),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(read, 0);
        assert!(
            tokio::time::timeout(
                Duration::from_millis(150),
                blocked_listener.accept(),
            )
            .await
            .is_err()
        );
        drop(allowed_listener);
        entry_task.abort();
        exit_task.abort();
    }

    fn quic_fixture(name: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../bincore-client/tests/fixtures")
            .join(name)
    }

    fn quic_identity() -> bincore_quic::QuicServerIdentity {
        bincore_quic::QuicServerIdentity::from_files(
            &quic_fixture("tls-test-cert.pem"),
            &quic_fixture("tls-test-key.pem"),
        )
        .unwrap()
    }

    fn quic_ca_trust() -> bincore_quic::QuicTrust {
        bincore_quic::QuicTrust::Ca(
            bincore_quic::load_certificates(&quic_fixture(
                "tls-test-ca.pem",
            ))
            .unwrap(),
        )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn quic_proxy_carries_large_bidirectional_stream() {
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = target_listener.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let (mut stream, _) = target_listener.accept().await.unwrap();
            let (mut reader, mut writer) = stream.split();
            let _ = tokio::io::copy(&mut reader, &mut writer).await;
        });

        let exit = QuicExit::bind(&ExitConfig {
            listen: None,
            kcp_listen: None,
            quic_listen: Some("127.0.0.1:0".parse().unwrap()),
            quic_tls: Some(quic_identity()),
            allowed_targets: vec![target],
            overlay_mtu: 1500,
        })
        .await
        .unwrap();
        let exit_addr = exit.local_addr().unwrap();
        let exit_task = tokio::spawn(exit.run());

        let entry = QuicEntry::bind(&EntryConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            remote: exit_addr,
            target,
            client_bind: "127.0.0.1:0".parse().unwrap(),
            protocol: ProxyProtocol::Quic,
            quic_trust: Some(quic_ca_trust()),
            quic_server_name: Some("127.0.0.1".to_string()),
            overlay_mtu: 1500,
        })
        .await
        .unwrap();
        let entry_addr = entry.local_addr().unwrap();
        let entry_task = tokio::spawn(entry.run());

        let client = TcpStream::connect(entry_addr).await.unwrap();
        let payload: Vec<u8> = (0..300_000)
            .map(|index| ((index * 23 + 9) % 251) as u8)
            .collect();
        let (mut read_half, mut write_half) = client.into_split();
        let send_payload = payload.clone();
        let sender = tokio::spawn(async move {
            write_half.write_all(&send_payload).await.unwrap();
            write_half.shutdown().await.unwrap();
        });
        let mut received = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(20),
            read_half.read_to_end(&mut received),
        )
        .await
        .unwrap()
        .unwrap();
        sender.await.unwrap();
        assert_eq!(received.len(), payload.len());
        assert!(received == payload);

        echo.abort();
        entry_task.abort();
        exit_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn quic_proxy_multiplexes_concurrent_tcp_sessions() {
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = target_listener.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = target_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let (mut reader, mut writer) = stream.split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });

        let exit = QuicExit::bind(&ExitConfig {
            listen: None,
            kcp_listen: None,
            quic_listen: Some("127.0.0.1:0".parse().unwrap()),
            quic_tls: Some(quic_identity()),
            allowed_targets: vec![target],
            overlay_mtu: 1500,
        })
        .await
        .unwrap();
        let exit_addr = exit.local_addr().unwrap();
        let exit_task = tokio::spawn(exit.run());
        let entry = QuicEntry::bind(&EntryConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            remote: exit_addr,
            target,
            client_bind: "127.0.0.1:0".parse().unwrap(),
            protocol: ProxyProtocol::Quic,
            quic_trust: Some(quic_ca_trust()),
            quic_server_name: Some("127.0.0.1".to_string()),
            overlay_mtu: 1500,
        })
        .await
        .unwrap();
        let entry_addr = entry.local_addr().unwrap();
        let entry_task = tokio::spawn(entry.run());

        let mut sessions = Vec::new();
        for session in 0..4u8 {
            sessions.push(tokio::spawn(async move {
                let stream = TcpStream::connect(entry_addr).await.unwrap();
                let payload: Vec<u8> = (0..64_000)
                    .map(|index| {
                        ((index * 13 + usize::from(session) * 7) % 251)
                            as u8
                    })
                    .collect();
                let (mut read_half, mut write_half) = stream.into_split();
                let expected = payload.clone();
                let sender = tokio::spawn(async move {
                    write_half.write_all(&payload).await.unwrap();
                    write_half.shutdown().await.unwrap();
                });
                let mut received = Vec::new();
                tokio::time::timeout(
                    Duration::from_secs(20),
                    read_half.read_to_end(&mut received),
                )
                .await
                .unwrap()
                .unwrap();
                sender.await.unwrap();
                assert!(received == expected);
            }));
        }
        for session in sessions {
            session.await.unwrap();
        }

        echo.abort();
        entry_task.abort();
        exit_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn quic_exit_rejects_targets_outside_allowlist() {
        let allowed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let allowed = allowed_listener.local_addr().unwrap();
        let blocked_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let blocked = blocked_listener.local_addr().unwrap();
        let exit = QuicExit::bind(&ExitConfig {
            listen: None,
            kcp_listen: None,
            quic_listen: Some("127.0.0.1:0".parse().unwrap()),
            quic_tls: Some(quic_identity()),
            allowed_targets: vec![allowed],
            overlay_mtu: 1500,
        })
        .await
        .unwrap();
        let exit_addr = exit.local_addr().unwrap();
        let exit_task = tokio::spawn(exit.run());
        let entry = QuicEntry::bind(&EntryConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            remote: exit_addr,
            target: blocked,
            client_bind: "127.0.0.1:0".parse().unwrap(),
            protocol: ProxyProtocol::Quic,
            quic_trust: Some(quic_ca_trust()),
            quic_server_name: Some("127.0.0.1".to_string()),
            overlay_mtu: 1500,
        })
        .await
        .unwrap();
        let entry_addr = entry.local_addr().unwrap();
        let entry_task = tokio::spawn(entry.run());

        let mut client = TcpStream::connect(entry_addr).await.unwrap();
        client.write_all(b"must-not-arrive").await.unwrap();
        let mut byte = [0u8; 1];
        let closed = tokio::time::timeout(
            Duration::from_secs(5),
            client.read(&mut byte),
        )
        .await
        .unwrap();
        assert!(
            matches!(closed, Ok(0))
                || matches!(
                    &closed,
                    Err(error)
                        if error.kind()
                            == std::io::ErrorKind::ConnectionReset
                ),
            "expected closed connection, got {closed:?}"
        );
        assert!(
            tokio::time::timeout(
                Duration::from_millis(150),
                blocked_listener.accept(),
            )
            .await
            .is_err()
        );
        drop(allowed_listener);
        entry_task.abort();
        exit_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn quic_entry_rejects_mismatched_certificate_pin() {
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = target_listener.local_addr().unwrap();
        let exit = QuicExit::bind(&ExitConfig {
            listen: None,
            kcp_listen: None,
            quic_listen: Some("127.0.0.1:0".parse().unwrap()),
            quic_tls: Some(quic_identity()),
            allowed_targets: vec![target],
            overlay_mtu: 1500,
        })
        .await
        .unwrap();
        let exit_addr = exit.local_addr().unwrap();
        let exit_task = tokio::spawn(exit.run());
        let entry = QuicEntry::bind(&EntryConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            remote: exit_addr,
            target,
            client_bind: "127.0.0.1:0".parse().unwrap(),
            protocol: ProxyProtocol::Quic,
            quic_trust: Some(bincore_quic::QuicTrust::Pin([0x5a; 32])),
            quic_server_name: Some("127.0.0.1".to_string()),
            overlay_mtu: 1500,
        })
        .await
        .unwrap();
        let entry_addr = entry.local_addr().unwrap();
        let entry_task = tokio::spawn(entry.run());

        let mut client = TcpStream::connect(entry_addr).await.unwrap();
        client.write_all(b"blocked").await.unwrap();
        let mut byte = [0u8; 1];
        let closed = tokio::time::timeout(
            Duration::from_secs(5),
            client.read(&mut byte),
        )
        .await
        .unwrap();
        assert!(
            matches!(closed, Ok(0))
                || matches!(
                    &closed,
                    Err(error)
                        if error.kind()
                            == std::io::ErrorKind::ConnectionReset
                ),
            "expected closed connection, got {closed:?}"
        );
        assert!(
            tokio::time::timeout(
                Duration::from_millis(150),
                target_listener.accept(),
            )
            .await
            .is_err()
        );
        entry_task.abort();
        exit_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "weak-network benchmark; run explicitly with --ignored"]
    async fn weak_network_standard_kcp_completes_with_verified_payload() {
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = target_listener.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let (mut stream, _) = target_listener.accept().await.unwrap();
            let (mut reader, mut writer) = stream.split();
            let _ = tokio::io::copy(&mut reader, &mut writer).await;
        });
        let exit = StandardKcpExit::bind(&ExitConfig {
            listen: None,
            kcp_listen: Some("127.0.0.1:0".parse().unwrap()),
            quic_listen: None,
            quic_tls: None,
            allowed_targets: vec![target],
            overlay_mtu: 1500,
        })
        .await
        .unwrap();
        let exit_addr = exit.local_addr().unwrap();
        let exit_task = tokio::spawn(exit.run());
        let impairment = WeakNetwork {
            one_way_latency: Duration::from_millis(100),
            jitter: Duration::from_millis(30),
            loss_every: 10,
            reorder_every: 29,
            bytes_per_second: 32 * 1024,
        };
        let (remote, stats, relay_task) =
            bind_weak_network(exit_addr, impairment).await;
        let entry = StandardKcpEntry::bind(&EntryConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            remote,
            target,
            client_bind: "127.0.0.1:0".parse().unwrap(),
            protocol: ProxyProtocol::Kcp,
            quic_trust: None,
            quic_server_name: None,
            overlay_mtu: 1500,
        })
        .await
        .unwrap();
        let entry_addr = entry.local_addr().unwrap();
        let entry_task = tokio::spawn(entry.run());
        let elapsed = exchange_weak_network(
            entry_addr,
            64 * 1024,
            17,
            Duration::from_secs(45),
        )
        .await;
        eprintln!(
            "weak-network standard KCP: elapsed={}ms forwarded={} dropped={} reordered={}",
            elapsed.as_millis(),
            stats.forwarded(),
            stats.dropped(),
            stats.reordered(),
        );
        assert!(stats.forwarded() > 0);
        assert!(stats.dropped() > 0);
        assert!(stats.reordered() > 0);
        echo.abort();
        entry_task.abort();
        exit_task.abort();
        relay_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "weak-network benchmark; run explicitly with --ignored"]
    async fn weak_network_quic_completes_with_verified_payload() {
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = target_listener.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let (mut stream, _) = target_listener.accept().await.unwrap();
            let (mut reader, mut writer) = stream.split();
            let _ = tokio::io::copy(&mut reader, &mut writer).await;
        });
        let exit = QuicExit::bind(&ExitConfig {
            listen: None,
            kcp_listen: None,
            quic_listen: Some("127.0.0.1:0".parse().unwrap()),
            quic_tls: Some(quic_identity()),
            allowed_targets: vec![target],
            overlay_mtu: 1500,
        })
        .await
        .unwrap();
        let exit_addr = exit.local_addr().unwrap();
        let exit_task = tokio::spawn(exit.run());
        let impairment = WeakNetwork {
            one_way_latency: Duration::from_millis(100),
            jitter: Duration::from_millis(30),
            loss_every: 20,
            reorder_every: 31,
            bytes_per_second: 40 * 1024,
        };
        let (remote, stats, relay_task) =
            bind_weak_network(exit_addr, impairment).await;
        let entry = QuicEntry::bind(&EntryConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            remote,
            target,
            client_bind: "127.0.0.1:0".parse().unwrap(),
            protocol: ProxyProtocol::Quic,
            quic_trust: Some(quic_ca_trust()),
            quic_server_name: Some("127.0.0.1".to_string()),
            overlay_mtu: 1500,
        })
        .await
        .unwrap();
        let entry_addr = entry.local_addr().unwrap();
        let entry_task = tokio::spawn(entry.run());
        let elapsed = exchange_weak_network(
            entry_addr,
            64 * 1024,
            23,
            Duration::from_secs(45),
        )
        .await;
        eprintln!(
            "weak-network QUIC: elapsed={}ms forwarded={} dropped={} reordered={}",
            elapsed.as_millis(),
            stats.forwarded(),
            stats.dropped(),
            stats.reordered(),
        );
        assert!(stats.forwarded() > 0);
        assert!(stats.dropped() > 0);
        assert!(stats.reordered() > 0);
        echo.abort();
        entry_task.abort();
        exit_task.abort();
        relay_task.abort();
    }
}
