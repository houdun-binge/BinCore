//! 标准 QUIC v1 承载的 TCP 代理。
//!
//! 入口与出口各自维护一个共享 QUIC endpoint，每条本地 TCP 会话映射到
//! 一条双向 QUIC stream；TLS 1.3 使用 `bincore-quic` 的纯 Rust 加密提供者，
//! 传输层内置 BBR 拥塞控制、丢包恢复、流控与 DPLPMTUD。

use std::collections::VecDeque;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bincore_quic::{
    client_config_with_mtu, endpoint_config, QuicServerIdentity,
    MIN_OVERLAY_MTU,
};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{
    AsyncUdpSocket, Connection, Endpoint, RecvStream, SendStream, TokioRuntime,
    UdpPoller, VarInt,
};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex as AsyncMutex, Semaphore};

use crate::{
    encode_syn, EntryConfig, ExitConfig, OverlaySocket, PacketSocket,
    ProxyError, MAX_TARGET_LEN,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_QUIC_STREAMS: usize = 512;
const RESPONSE_LEN: usize = 17;
const STATUS_OK: u8 = 0;
const STATUS_REJECTED: u8 = 1;
const ADAPTER_QUEUE_CAPACITY: usize = 2_048;
const ADAPTER_BATCH: usize = 64;
const ADAPTER_BUFFER: usize = 65_535;

fn validate_overlay_mtu(overlay_mtu: usize) -> Result<(), ProxyError> {
    if overlay_mtu < MIN_OVERLAY_MTU {
        return Err(ProxyError::Transport(format!(
            "overlay MTU {overlay_mtu} is too small for QUIC (minimum {MIN_OVERLAY_MTU})"
        )));
    }
    Ok(())
}

pub struct QuicExit {
    endpoint: Endpoint,
    local_addr: SocketAddr,
    allowed_targets: Arc<Vec<SocketAddr>>,
    streams: Arc<Semaphore>,
}

impl QuicExit {
    pub async fn bind(config: &ExitConfig) -> Result<Self, ProxyError> {
        let listen = config
            .quic_listen
            .ok_or(ProxyError::MissingListen("quic"))?;
        validate_overlay_mtu(config.overlay_mtu)?;
        let identity = config.quic_tls.clone().ok_or_else(|| {
            ProxyError::Transport(
                "QUIC exit requires a TLS certificate and private key".to_string(),
            )
        })?;
        let server_config =
            identity.server_config_with_mtu(config.overlay_mtu)?;
        let socket = std::net::UdpSocket::bind(listen)?;
        socket.set_nonblocking(true)?;
        let local_addr = socket.local_addr()?;
        let endpoint = Endpoint::new(
            endpoint_config(),
            Some(server_config),
            socket,
            Arc::new(TokioRuntime),
        )
        .map_err(|error| {
            ProxyError::Transport(format!("QUIC exit endpoint failed: {error}"))
        })?;
        Ok(Self::from_endpoint(
            endpoint,
            local_addr,
            config.allowed_targets.clone(),
        ))
    }

    pub fn bind_overlay(
        socket: OverlaySocket,
        allowed_targets: Vec<SocketAddr>,
        overlay_mtu: usize,
        identity: QuicServerIdentity,
    ) -> Result<Self, ProxyError> {
        validate_overlay_mtu(overlay_mtu)?;
        let server_config = identity.server_config_with_mtu(overlay_mtu)?;
        let adapter = OverlayQuinnSocket::new(socket)?;
        let local_addr = adapter.local_addr()?;
        let endpoint = Endpoint::new_with_abstract_socket(
            endpoint_config(),
            Some(server_config),
            adapter,
            Arc::new(TokioRuntime),
        )
        .map_err(|error| {
            ProxyError::Transport(format!(
                "overlay QUIC exit endpoint failed: {error}"
            ))
        })?;
        Ok(Self::from_endpoint(endpoint, local_addr, allowed_targets))
    }

    fn from_endpoint(
        endpoint: Endpoint,
        local_addr: SocketAddr,
        allowed_targets: Vec<SocketAddr>,
    ) -> Self {
        Self {
            endpoint,
            local_addr,
            allowed_targets: Arc::new(allowed_targets),
            streams: Arc::new(Semaphore::new(MAX_QUIC_STREAMS)),
        }
    }

    pub fn local_addr(&self) -> Result<SocketAddr, ProxyError> {
        Ok(self.local_addr)
    }

    pub async fn run(self) -> Result<(), ProxyError> {
        let QuicExit {
            endpoint,
            allowed_targets,
            streams,
            ..
        } = self;
        while let Some(incoming) = endpoint.accept().await {
            let allowed = allowed_targets.clone();
            let streams = streams.clone();
            tokio::spawn(async move {
                let connecting = match incoming.accept() {
                    Ok(connecting) => connecting,
                    Err(_) => return,
                };
                let Ok(connection) = connecting.await else {
                    return;
                };
                serve_connection(connection, allowed, streams).await;
            });
        }
        Ok(())
    }
}

async fn serve_connection(
    connection: Connection,
    allowed: Arc<Vec<SocketAddr>>,
    streams: Arc<Semaphore>,
) {
    loop {
        let Ok((mut send, recv)) = connection.accept_bi().await else {
            break;
        };
        let Ok(permit) = streams.clone().try_acquire_owned() else {
            let _ = send.reset(VarInt::from_u32(1));
            continue;
        };
        let allowed = allowed.clone();
        tokio::spawn(async move {
            let _permit = permit;
            handle_exit_stream(send, recv, allowed).await;
        });
    }
}

async fn handle_exit_stream(
    mut send: SendStream,
    mut recv: RecvStream,
    allowed: Arc<Vec<SocketAddr>>,
) {
    let request = match tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        read_request(&mut recv),
    )
    .await
    {
        Ok(Ok(request)) => request,
        _ => {
            let _ = send.reset(VarInt::from_u32(1));
            return;
        }
    };
    let (target, token) = request;
    if !allowed.contains(&target) {
        let _ =
            write_response(&mut send, &token, STATUS_REJECTED).await;
        let _ = send.finish();
        return;
    }
    let mut tcp = match tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        TcpStream::connect(target),
    )
    .await
    {
        Ok(Ok(tcp)) => tcp,
        _ => {
            let _ =
                write_response(&mut send, &token, STATUS_REJECTED).await;
            let _ = send.finish();
            return;
        }
    };
    if write_response(&mut send, &token, STATUS_OK)
        .await
        .is_err()
    {
        return;
    }
    let mut duplex = QuicDuplex::new(send, recv);
    let result = tokio::time::timeout(
        IDLE_TIMEOUT,
        tokio::io::copy_bidirectional(&mut tcp, &mut duplex),
    )
    .await;
    if !matches!(result, Ok(Ok(_))) {
        duplex.reset(VarInt::from_u32(1));
    }
}

async fn read_request(
    recv: &mut RecvStream,
) -> Result<(SocketAddr, [u8; 16]), ProxyError> {
    let mut len_buf = [0u8; 2];
    recv.read_exact(&mut len_buf).await.map_err(|error| {
        ProxyError::Transport(format!(
            "QUIC proxy request header read failed: {error}"
        ))
    })?;
    let len = usize::from(u16::from_be_bytes(len_buf));
    if len == 0 || len > MAX_TARGET_LEN {
        return Err(ProxyError::Transport(
            "invalid QUIC proxy target length".to_string(),
        ));
    }
    let mut payload = vec![0u8; len + 16];
    recv.read_exact(&mut payload).await.map_err(|error| {
        ProxyError::Transport(format!(
            "QUIC proxy request body read failed: {error}"
        ))
    })?;
    let target = std::str::from_utf8(&payload[..len])
        .map_err(|_| {
            ProxyError::Transport(
                "QUIC proxy target is not UTF-8".to_string(),
            )
        })?
        .parse::<SocketAddr>()
        .map_err(|_| {
            ProxyError::Transport(
                "QUIC proxy target is not a socket address".to_string(),
            )
        })?;
    let mut token = [0u8; 16];
    token.copy_from_slice(&payload[len..]);
    Ok((target, token))
}

async fn write_response(
    send: &mut SendStream,
    token: &[u8; 16],
    status: u8,
) -> Result<(), ProxyError> {
    let mut response = [0u8; RESPONSE_LEN];
    response[..16].copy_from_slice(token);
    response[16] = status;
    send.write_all(&response).await.map_err(|error| {
        ProxyError::Transport(format!(
            "QUIC proxy response write failed: {error}"
        ))
    })
}

pub struct QuicEntry {
    listener: TcpListener,
    connector: Arc<ClientConnector>,
}

impl QuicEntry {
    pub async fn bind(config: &EntryConfig) -> Result<Self, ProxyError> {
        validate_overlay_mtu(config.overlay_mtu)?;
        let listener = TcpListener::bind(config.listen).await?;
        let socket = std::net::UdpSocket::bind(config.client_bind)?;
        socket.set_nonblocking(true)?;
        let endpoint = Endpoint::new(
            endpoint_config(),
            None,
            socket,
            Arc::new(TokioRuntime),
        )
        .map_err(|error| {
            ProxyError::Transport(format!("QUIC entry endpoint failed: {error}"))
        })?;
        Self::from_parts(listener, endpoint, config)
    }

    pub async fn bind_overlay(
        config: &EntryConfig,
        socket: OverlaySocket,
    ) -> Result<Self, ProxyError> {
        validate_overlay_mtu(config.overlay_mtu)?;
        let listener = TcpListener::bind(config.listen).await?;
        let adapter = OverlayQuinnSocket::new(socket)?;
        let endpoint = Endpoint::new_with_abstract_socket(
            endpoint_config(),
            None,
            adapter,
            Arc::new(TokioRuntime),
        )
        .map_err(|error| {
            ProxyError::Transport(format!(
                "overlay QUIC entry endpoint failed: {error}"
            ))
        })?;
        Self::from_parts(listener, endpoint, config)
    }

    fn from_parts(
        listener: TcpListener,
        mut endpoint: Endpoint,
        config: &EntryConfig,
    ) -> Result<Self, ProxyError> {
        let trust = config.quic_trust.clone().ok_or_else(|| {
            ProxyError::Transport(
                "QUIC entry requires a CA certificate or server pin"
                    .to_string(),
            )
        })?;
        let client_config =
            client_config_with_mtu(trust, config.overlay_mtu)?;
        endpoint.set_default_client_config(client_config);
        let server_name = config.quic_server_name.clone().unwrap_or_else(|| {
            config.remote.ip().to_string()
        });
        Ok(Self {
            listener,
            connector: Arc::new(ClientConnector {
                endpoint,
                remote: config.remote,
                server_name,
                target: config.target,
                connection: AsyncMutex::new(None),
            }),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, ProxyError> {
        Ok(self.listener.local_addr()?)
    }

    pub async fn run(self) -> Result<(), ProxyError> {
        loop {
            let (tcp, _) = self.listener.accept().await?;
            let connector = self.connector.clone();
            tokio::spawn(async move {
                let _ = handle_entry_tcp(tcp, connector).await;
            });
        }
    }
}

struct ClientConnector {
    endpoint: Endpoint,
    remote: SocketAddr,
    server_name: String,
    target: SocketAddr,
    connection: AsyncMutex<Option<Connection>>,
}

impl ClientConnector {
    async fn open_stream(
        &self,
    ) -> Result<(SendStream, RecvStream), ProxyError> {
        let mut last_error = None;
        for _ in 0..2 {
            let connection = self.connection().await?;
            match self.try_open(&connection).await {
                Ok(Some(stream)) => return Ok(stream),
                Ok(None) => {
                    return Err(ProxyError::TargetNotAllowed(self.target))
                }
                Err(error) => {
                    self.invalidate(&connection).await;
                    last_error = Some(error);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| {
            ProxyError::Transport("QUIC proxy session failed".to_string())
        }))
    }

    async fn connection(&self) -> Result<Connection, ProxyError> {
        let mut cached = self.connection.lock().await;
        if let Some(connection) = cached.as_ref() {
            if connection.close_reason().is_none() {
                return Ok(connection.clone());
            }
            *cached = None;
        }
        let connecting = self
            .endpoint
            .connect(self.remote, &self.server_name)
            .map_err(|error| {
                ProxyError::Transport(format!(
                    "QUIC connect error: {error}"
                ))
            })?;
        let connection = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            connecting,
        )
        .await
        .map_err(|_| {
            ProxyError::Transport("QUIC handshake timed out".to_string())
        })?
        .map_err(|error| {
            ProxyError::Transport(format!("QUIC handshake failed: {error}"))
        })?;
        *cached = Some(connection.clone());
        Ok(connection)
    }

    async fn invalidate(&self, connection: &Connection) {
        let mut cached = self.connection.lock().await;
        if cached.as_ref().is_some_and(|current| {
            current.stable_id() == connection.stable_id()
        }) {
            *cached = None;
        }
        connection.close(VarInt::from_u32(1), b"session handshake failed");
    }

    async fn try_open(
        &self,
        connection: &Connection,
    ) -> Result<Option<(SendStream, RecvStream)>, ProxyError> {
        let (mut send, mut recv) = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            connection.open_bi(),
        )
        .await
        .map_err(|_| {
            ProxyError::Transport("QUIC stream open timed out".to_string())
        })?
        .map_err(|error| {
            ProxyError::Transport(format!(
                "QUIC stream open failed: {error}"
            ))
        })?;
        let mut token = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut token);
        let request = encode_syn(self.target, &token);
        send.write_all(&request).await.map_err(|error| {
            ProxyError::Transport(format!(
                "QUIC proxy request write failed: {error}"
            ))
        })?;
        let mut response = [0u8; RESPONSE_LEN];
        tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            recv.read_exact(&mut response),
        )
        .await
        .map_err(|_| {
            ProxyError::Transport(
                "QUIC proxy handshake timed out".to_string(),
            )
        })?
        .map_err(|error| {
            ProxyError::Transport(format!(
                "QUIC proxy response read failed: {error}"
            ))
        })?;
        if response[..16] != token[..] || response[16] != STATUS_OK {
            return Ok(None);
        }
        Ok(Some((send, recv)))
    }
}

async fn handle_entry_tcp(
    mut tcp: TcpStream,
    connector: Arc<ClientConnector>,
) -> Result<(), ProxyError> {
    let (send, recv) = connector.open_stream().await?;
    let mut duplex = QuicDuplex::new(send, recv);
    let result = tokio::time::timeout(
        IDLE_TIMEOUT,
        tokio::io::copy_bidirectional(&mut tcp, &mut duplex),
    )
    .await;
    if !matches!(result, Ok(Ok(_))) {
        duplex.reset(VarInt::from_u32(1));
    }
    Ok(())
}

struct QuicDuplex {
    send: SendStream,
    recv: RecvStream,
}

impl QuicDuplex {
    fn new(send: SendStream, recv: RecvStream) -> Self {
        Self { send, recv }
    }

    fn reset(&mut self, code: VarInt) {
        let _ = self.send.reset(code);
        let _ = self.recv.stop(code);
    }
}

impl AsyncRead for QuicDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicDuplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

fn closed_error() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "overlay socket closed")
}

struct AdapterQueues {
    inbound: VecDeque<(SocketAddr, Vec<u8>)>,
    recv_waker: Option<Waker>,
    outbound: VecDeque<(SocketAddr, Vec<u8>)>,
    send_wakers: Vec<Waker>,
    closed: bool,
}

struct AdapterState {
    socket: Arc<PacketSocket>,
    queues: Mutex<AdapterQueues>,
    send_notify: tokio::sync::Notify,
    local_addr: SocketAddr,
}

struct TaskGuard {
    handles: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        for handle in &self.handles {
            handle.abort();
        }
    }
}

struct OverlayQuinnSocket {
    state: Arc<AdapterState>,
    _tasks: Arc<TaskGuard>,
}

impl std::fmt::Debug for OverlayQuinnSocket {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OverlayQuinnSocket")
            .field("local_addr", &self.state.local_addr)
            .finish_non_exhaustive()
    }
}

impl OverlayQuinnSocket {
    fn new(socket: OverlaySocket) -> Result<Arc<Self>, ProxyError> {
        let local_addr =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), socket.local_port);
        let packet_socket = Arc::new(PacketSocket::Overlay {
            local_port: socket.local_port,
            inbound_rx: socket.inbound_rx,
            outbound_tx: socket.outbound_tx,
        });
        let state = Arc::new(AdapterState {
            socket: packet_socket,
            queues: Mutex::new(AdapterQueues {
                inbound: VecDeque::new(),
                recv_waker: None,
                outbound: VecDeque::new(),
                send_wakers: Vec::new(),
                closed: false,
            }),
            send_notify: tokio::sync::Notify::new(),
            local_addr,
        });
        let recv_task = tokio::spawn(recv_pump(state.clone()));
        let send_task = tokio::spawn(send_pump(state.clone()));
        Ok(Arc::new(Self {
            state,
            _tasks: Arc::new(TaskGuard {
                handles: vec![recv_task, send_task],
            }),
        }))
    }
}

async fn recv_pump(state: Arc<AdapterState>) {
    let mut buffer = vec![0u8; ADAPTER_BUFFER];
    loop {
        match state.socket.recv_from(&mut buffer).await {
            Ok((len, from)) => {
                if len == 0 {
                    continue;
                }
                let payload = buffer[..len].to_vec();
                let waker = {
                    let mut queues = state
                        .queues
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if queues.closed {
                        break;
                    }
                    if queues.inbound.len() < ADAPTER_QUEUE_CAPACITY {
                        queues.inbound.push_back((from, payload));
                        queues.recv_waker.take()
                    } else {
                        None
                    }
                };
                if let Some(waker) = waker {
                    waker.wake();
                }
            }
            Err(_) => {
                let (wakers, recv_waker) = {
                    let mut queues = state
                        .queues
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    queues.closed = true;
                    (
                        std::mem::take(&mut queues.send_wakers),
                        queues.recv_waker.take(),
                    )
                };
                for waker in wakers {
                    waker.wake();
                }
                if let Some(waker) = recv_waker {
                    waker.wake();
                }
                break;
            }
        }
    }
}

async fn send_pump(state: Arc<AdapterState>) {
    loop {
        let (batch, wakers) = {
            let mut queues = state
                .queues
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut batch = Vec::with_capacity(ADAPTER_BATCH);
            while batch.len() < ADAPTER_BATCH {
                match queues.outbound.pop_front() {
                    Some(item) => batch.push(item),
                    None => break,
                }
            }
            let wakers = if batch.is_empty() {
                Vec::new()
            } else {
                std::mem::take(&mut queues.send_wakers)
            };
            (batch, wakers)
        };
        for waker in wakers {
            waker.wake();
        }
        if batch.is_empty() {
            if state
                .queues
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .closed
            {
                break;
            }
            state.send_notify.notified().await;
            continue;
        }
        let mut failed = false;
        for (destination, payload) in batch {
            if state
                .socket
                .send_to(&payload, destination)
                .await
                .is_err()
            {
                failed = true;
                break;
            }
        }
        if failed {
            let (wakers, recv_waker) = {
                let mut queues = state
                    .queues
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                queues.closed = true;
                (
                    std::mem::take(&mut queues.send_wakers),
                    queues.recv_waker.take(),
                )
            };
            for waker in wakers {
                waker.wake();
            }
            if let Some(waker) = recv_waker {
                waker.wake();
            }
            break;
        }
    }
}

struct AdapterPoller {
    state: Arc<AdapterState>,
}

impl std::fmt::Debug for AdapterPoller {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AdapterPoller")
            .field("local_addr", &self.state.local_addr)
            .finish_non_exhaustive()
    }
}

impl UdpPoller for AdapterPoller {
    fn poll_writable(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let mut queues = self
            .state
            .queues
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if queues.closed {
            return Poll::Ready(Err(closed_error()));
        }
        if queues.outbound.len() < ADAPTER_QUEUE_CAPACITY {
            return Poll::Ready(Ok(()));
        }
        if !queues
            .send_wakers
            .iter()
            .any(|waker| waker.will_wake(cx.waker()))
        {
            queues.send_wakers.push(cx.waker().clone());
        }
        Poll::Pending
    }
}

impl AsyncUdpSocket for OverlayQuinnSocket {
    fn create_io_poller(
        self: Arc<Self>,
    ) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(AdapterPoller {
            state: self.state.clone(),
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let mut chunks: Vec<&[u8]> = Vec::new();
        match transmit.segment_size {
            Some(size) if size > 0 => {
                for chunk in transmit.contents.chunks(size) {
                    chunks.push(chunk);
                }
            }
            _ => chunks.push(transmit.contents),
        }
        if chunks.is_empty() {
            return Ok(());
        }
        let mut queues = self
            .state
            .queues
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if queues.closed {
            return Err(closed_error());
        }
        if queues.outbound.len() + chunks.len() > ADAPTER_QUEUE_CAPACITY {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "overlay send queue is full",
            ));
        }
        for chunk in chunks {
            queues
                .outbound
                .push_back((transmit.destination, chunk.to_vec()));
        }
        drop(queues);
        self.state.send_notify.notify_one();
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut queues = self
            .state
            .queues
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((addr, payload)) = queues.inbound.pop_front() {
            let len = payload.len().min(bufs[0].len());
            bufs[0][..len].copy_from_slice(&payload[..len]);
            meta[0] = RecvMeta {
                addr,
                len,
                stride: len,
                ecn: None,
                dst_ip: None,
            };
            return Poll::Ready(Ok(1));
        }
        if queues.closed {
            return Poll::Ready(Err(closed_error()));
        }
        queues.recv_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.state.local_addr)
    }

    fn may_fragment(&self) -> bool {
        false
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }
}
