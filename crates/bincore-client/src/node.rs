use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bincore_config::normalize_control_endpoint;
use bincore_crypto::Identity;
use bincore_ipc::PipeListener;
use bincore_proxy::{
    EntryConfig as ProxyEntryConfig, ExitConfig as ProxyExitConfig,
    KcpEntry, KcpExit, OverlayDatagram, OverlaySocket, ProxyProtocol,
    QuicEntry, QuicExit, StandardKcpEntry, StandardKcpExit,
};
use bincore_tun::{L2Interface, Tun};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};

use crate::config::{
    H2RelayConfig, H3RelayConfig, NodeConfig, NodeRole, PeerQuicConfig,
    PollRelayConfig, RendezvousEndpoint, TlsRelayConfig, WssRelayConfig,
};
use crate::control::{run_control_server, NodeControl};
use crate::error::ClientError;
use crate::relay::{SecureRelayEvent, SecureRelayPool};
use crate::peer_quic::{self, PeerQuicEvent, PeerQuicHandle};
use crate::state::{Action, NodeState};
use crate::wireguard::{
    self, WireGuardEvent, WireGuardHandle,
};

const TICK: Duration = Duration::from_millis(100);

/// 异步客户端内核：绑定单个 UDP socket，驱动 TUN 读线程与定时器。
pub struct Node {
    socket: UdpSocket,
    socket_extra: Option<Arc<UdpSocket>>,
    primary_is_v6: bool,
    tun: Option<Arc<dyn Tun>>,
    l2: Option<Arc<dyn L2Interface>>,
    peer_quic_config: PeerQuicConfig,
    peer_quic_handle: Option<PeerQuicHandle>,
    peer_quic_generation: u64,
    tcp_direct_handle: Option<crate::tcp_direct::TcpDirectHandle>,
    wireguard_config: bincore_wg::WireGuardConfig,
    wireguard_handle: Option<WireGuardHandle>,
    revocation_generation: u64,
    revocation_persisted_generation: u64,
    revocation_state_file: Option<PathBuf>,
    state: NodeState,
    proxy_exit: Option<ProxyExitConfig>,
    proxy_entries: Vec<ProxyEntryConfig>,
    overlay_mtu: usize,
    control_pipe: Option<String>,
    tls_relay: TlsRelayConfig,
    wss_relay: WssRelayConfig,
    h2_relay: H2RelayConfig,
    h3_relay: H3RelayConfig,
    poll_relay: PollRelayConfig,
    identity: Identity,
    network_id: [u8; 16],
    local_ipv4: Option<Ipv4Addr>,
}

impl Node {
    pub async fn start(config: NodeConfig, tun: Arc<dyn Tun>) -> Result<Self, ClientError> {
        let (socket, socket_extra) =
            bind_node_sockets(config.listen).await?;
        Self::from_sockets(socket, socket_extra, config, Some(tun))
    }

    pub fn from_socket(
        socket: UdpSocket,
        config: NodeConfig,
        tun: Arc<dyn Tun>,
    ) -> Result<Self, ClientError> {
        Self::from_sockets(socket, None, config, Some(tun))
    }

    fn from_sockets(
        socket: UdpSocket,
        socket_extra: Option<Arc<UdpSocket>>,
        config: NodeConfig,
        tun: Option<Arc<dyn Tun>>,
    ) -> Result<Self, ClientError> {
        let control_pipe = config.control_pipe.clone();
        let revocation_state_file = config.revocation_state_file.clone();
        let tls_relay = config.tls_relay.clone();
        let wss_relay = config.wss_relay.clone();
        let h2_relay = config.h2_relay.clone();
        let h3_relay = config.h3_relay.clone();
        let poll_relay = config.poll_relay.clone();
        let identity = config.identity.clone();
        let network_id = config.network_id();
        let overlay_mtu = config.mtu;
        let peer_quic_config = config.peer_quic.clone();
        let wireguard_config = config.wireguard.clone();
        let now = Instant::now();
        let primary_is_v6 = socket
            .local_addr()
            .map(|address| address.is_ipv6())
            .unwrap_or(false);
        let (lan_addr, extra_local_addrs) =
            configure_lan_sockets(&socket, socket_extra.as_deref(), &config);
        let local_ipv4 = lan_addr
            .into_iter()
            .chain(extra_local_addrs.iter().copied())
            .find_map(|address| match address.ip() {
                IpAddr::V4(ip) => Some(ip),
                IpAddr::V6(_) => None,
            });
        let mut state = NodeState::new(config, now);
        state.set_local_lan_addr(lan_addr);
        state.set_local_extra_addrs(extra_local_addrs);
        if let Ok(local) = socket.local_addr() {
            state.set_bound_port(local.port(), now);
        }
        let mut node = Self {
            socket,
            socket_extra,
            primary_is_v6,
            tun,
            l2: None,
            peer_quic_config,
            peer_quic_handle: None,
            peer_quic_generation: 0,
            tcp_direct_handle: None,
            wireguard_config,
            wireguard_handle: None,
            revocation_generation: 0,
            revocation_persisted_generation: u64::MAX,
            revocation_state_file,
            state,
            proxy_exit: None,
            proxy_entries: Vec::new(),
            overlay_mtu,
            control_pipe,
            tls_relay,
            wss_relay,
            h2_relay,
            h3_relay,
            poll_relay,
            identity,
            network_id,
            local_ipv4,
        };
        node.persist_revocation()?;
        Ok(node)
    }

    pub async fn start_l2(
        config: NodeConfig,
        l2: Arc<dyn L2Interface>,
    ) -> Result<Self, ClientError> {
        let (socket, socket_extra) =
            bind_node_sockets(config.listen).await?;
        let mut node =
            Self::from_sockets(socket, socket_extra, config, None)?;
        node.l2 = Some(l2);
        Ok(node)
    }

    pub fn from_socket_l2(
        socket: UdpSocket,
        config: NodeConfig,
        l2: Arc<dyn L2Interface>,
    ) -> Result<Self, ClientError> {
        let mut node = Self::from_sockets(socket, None, config, None)?;
        node.l2 = Some(l2);
        Ok(node)
    }

    pub async fn start_service(
        mut config: NodeConfig,
    ) -> Result<Self, ClientError> {
        config.role = NodeRole::Service;
        if config.wireguard.enabled() {
            return Err(ClientError::WireGuard(
                "service nodes cannot accept WireGuard peers".to_string(),
            ));
        }
        let (socket, socket_extra) =
            bind_node_sockets(config.listen).await?;
        Self::from_sockets(socket, socket_extra, config, None)
    }

    pub fn from_socket_service(
        socket: UdpSocket,
        mut config: NodeConfig,
    ) -> Result<Self, ClientError> {
        config.role = NodeRole::Service;
        if config.wireguard.enabled() {
            return Err(ClientError::WireGuard(
                "service nodes cannot accept WireGuard peers".to_string(),
            ));
        }
        Self::from_sockets(socket, None, config, None)
    }

    pub fn with_proxy_exit(&mut self, config: ProxyExitConfig) -> &mut Self {
        self.proxy_exit = Some(config);
        self
    }

    pub fn with_proxy_entry(
        &mut self,
        config: ProxyEntryConfig,
    ) -> &mut Self {
        self.proxy_entries.push(config);
        self
    }

    pub fn with_control_pipe(
        &mut self,
        pipe_name: &str,
    ) -> Result<&mut Self, ClientError> {
        let pipe_name = normalize_control_endpoint(pipe_name).map_err(|message| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, message)
        })?;
        self.control_pipe = Some(pipe_name);
        Ok(self)
    }

    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.socket.local_addr()
    }

    pub fn state(&self) -> &NodeState {
        &self.state
    }

    pub async fn run(mut self) -> Result<(), ClientError> {
        let control_listener = match self.control_pipe.take() {
            Some(pipe_name) => {
                let pipe_name = normalize_control_endpoint(&pipe_name).map_err(|message| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, message)
                })?;
                Some(PipeListener::bind(&pipe_name)?)
            }
            None => None,
        };
        let mut relay_pool = SecureRelayPool::start(
            &self.tls_relay,
            &self.wss_relay,
            &self.h2_relay,
            &self.h3_relay,
            &self.poll_relay,
            &self.identity,
            self.network_id,
        )?;
        let (peer_quic_handle, mut peer_quic_rx) =
            match peer_quic::start(&self.peer_quic_config, self.overlay_mtu)? {
                Some(link) => (Some(link.handle), Some(link.events)),
                None => (None, None),
            };
        self.peer_quic_handle = peer_quic_handle;
        let (wireguard_handle, mut wireguard_rx) =
            match wireguard::start(&self.wireguard_config)? {
                Some(link) => {
                    (Some(link.handle), Some(link.events))
                }
                None => (None, None),
            };
        self.wireguard_handle = wireguard_handle;
        let mut tun_rx = if let Some(tun_reader) = self.tun.clone() {
            let (tun_tx, tun_rx) =
                mpsc::unbounded_channel::<Vec<u8>>();
            std::thread::Builder::new()
                .name("bincore-tun-read".to_string())
                .spawn(move || loop {
                    match tun_reader.read_packet() {
                        Ok(packet) => {
                            if tun_tx.send(packet).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                })?;
            Some(tun_rx)
        } else {
            None
        };
        let mut l2_rx = if let Some(l2_reader) = self.l2.clone() {
            let (l2_tx, l2_rx) =
                mpsc::unbounded_channel::<Vec<u8>>();
            std::thread::Builder::new()
                .name("bincore-l2-read".to_string())
                .spawn(move || loop {
                    match l2_reader.read_frame() {
                        Ok(frame) => {
                            if l2_tx.send(frame).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                })?;
            Some(l2_rx)
        } else {
            None
        };

        let exit_spec = self.proxy_exit.take();
        let entry_specs = std::mem::take(&mut self.proxy_entries);
        let (overlay_out_tx, mut overlay_out_rx) = mpsc::channel(1_024);
        let mut overlay_router = OverlayRouter::new(overlay_out_tx);
        if let Some(exit) = exit_spec {
            if let Some(listen) = exit.listen {
                let port = listen.port();
                let socket = overlay_router.allocate(Some(port))?;
                if !self.state.register_overlay_port(port) {
                    return Err(ClientError::Proxy(format!(
                        "duplicate overlay service port {port}"
                    )));
                }
                let proxy = KcpExit::bind_overlay(
                    socket,
                    exit.allowed_targets.clone(),
                );
                tokio::spawn(async move {
                    if let Err(error) = proxy.run().await {
                        eprintln!("overlay ARQ proxy exit stopped: {error}");
                    }
                });
            }
            if let Some(listen) = exit.kcp_listen {
                let port = listen.port();
                let socket = overlay_router.allocate(Some(port))?;
                if !self.state.register_overlay_port(port) {
                    return Err(ClientError::Proxy(format!(
                        "duplicate overlay service port {port}"
                    )));
                }
                let proxy = StandardKcpExit::bind_overlay(
                    socket,
                    exit.allowed_targets.clone(),
                    self.overlay_mtu,
                );
                tokio::spawn(async move {
                    if let Err(error) = proxy.run().await {
                        eprintln!("overlay KCP proxy exit stopped: {error}");
                    }
                });
            }
            if let Some(listen) = exit.quic_listen {
                let port = listen.port();
                let identity = exit.quic_tls.clone().ok_or_else(|| {
                    ClientError::Proxy(
                        "QUIC exit requires a TLS certificate and private key"
                            .to_string(),
                    )
                })?;
                let socket = overlay_router.allocate(Some(port))?;
                if !self.state.register_overlay_port(port) {
                    return Err(ClientError::Proxy(format!(
                        "duplicate overlay service port {port}"
                    )));
                }
                let proxy = QuicExit::bind_overlay(
                    socket,
                    exit.allowed_targets.clone(),
                    self.overlay_mtu,
                    identity,
                )
                .map_err(|error| ClientError::Proxy(error.to_string()))?;
                tokio::spawn(async move {
                    if let Err(error) = proxy.run().await {
                        eprintln!(
                            "overlay QUIC proxy exit stopped: {error}"
                        );
                    }
                });
            }
        }
        for entry in entry_specs {
            let hint = (entry.client_bind.port() != 0)
                .then_some(entry.client_bind.port());
            let socket = overlay_router.allocate(hint)?;
            let port = socket.local_port();
            if !self.state.register_overlay_port(port) {
                return Err(ClientError::Proxy(format!(
                    "duplicate overlay client port {port}"
                )));
            }
            match entry.protocol {
                ProxyProtocol::Arq => {
                    let proxy = KcpEntry::bind_overlay(&entry, socket)
                        .await
                        .map_err(|error| {
                            ClientError::Proxy(error.to_string())
                        })?;
                    tokio::spawn(async move {
                        if let Err(error) = proxy.run().await {
                            eprintln!(
                                "overlay ARQ proxy entry stopped: {error}"
                            );
                        }
                    });
                }
                ProxyProtocol::Kcp => {
                    let proxy =
                        StandardKcpEntry::bind_overlay(&entry, socket)
                            .await
                            .map_err(|error| {
                                ClientError::Proxy(error.to_string())
                            })?;
                    tokio::spawn(async move {
                        if let Err(error) = proxy.run().await {
                            eprintln!(
                                "overlay KCP proxy entry stopped: {error}"
                            );
                        }
                    });
                }
                ProxyProtocol::Quic => {
                    let proxy =
                        QuicEntry::bind_overlay(&entry, socket)
                            .await
                            .map_err(|error| {
                                ClientError::Proxy(error.to_string())
                            })?;
                    tokio::spawn(async move {
                        if let Err(error) = proxy.run().await {
                            eprintln!(
                                "overlay QUIC proxy entry stopped: {error}"
                            );
                        }
                    });
                }
            }
        }

        let (control_tx, mut control_rx) = mpsc::channel(16);
        let control_task = control_listener.map(|listener| {
            tokio::spawn(run_control_server(listener, control_tx))
        });
        let mut shutdown: Option<oneshot::Receiver<()>> = None;
        let mut upnp_shutdown = None;
        let mut upnp_rx = match crate::upnp::start(
            self.state.upnp_enabled(),
            self.state.upnp_gateway(),
            self.local_ipv4,
            self.state.bound_port(),
            self.state.tcp_punch_enabled(),
        ) {
            Some((events, shutdown)) => {
                upnp_shutdown = Some(shutdown);
                Some(events)
            }
            None => None,
        };
        let mut tcp_direct_shutdown = None;
        let mut tcp_direct_rx = match crate::tcp_direct::start(
            self.state.tcp_punch_enabled(),
            self.state.bound_port(),
        ) {
            Some((events, handle, shutdown)) => {
                tcp_direct_shutdown = Some(shutdown);
                self.tcp_direct_handle = Some(handle);
                Some(events)
            }
            None => None,
        };
        let mut next_tcp_targets = Instant::now();
        if let Some(handle) = &self.tcp_direct_handle {
            handle
                .update_targets(
                    self.state.tcp_punch_targets(next_tcp_targets),
                )
                .await;
        }
        let mut extra_rx = self.socket_extra.clone().map(|socket| {
            let (sender, receiver) =
                mpsc::channel::<(Vec<u8>, SocketAddr)>(256);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 65_536];
                loop {
                    match socket.recv_from(&mut buffer).await {
                        Ok((length, from)) => {
                            if sender
                                .send((buffer[..length].to_vec(), from))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(50))
                                .await;
                        }
                    }
                }
            });
            receiver
        });
        let mut buffer = vec![0u8; 65_536];
        let mut ticker = tokio::time::interval(TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let run_result: Result<(), ClientError> = async {
            let initial = self.state.on_timer(Instant::now());
            self.execute(initial, &mut overlay_router, &relay_pool).await?;

            loop {
                tokio::select! {
                    result = self.socket.recv_from(&mut buffer) => {
                        if let Ok((n, from)) = result {
                            let data = buffer[..n].to_vec();
                            let actions = self.state.handle_datagram(Instant::now(), &data, from);
                            self.execute(actions, &mut overlay_router, &relay_pool).await?;
                        }
                    }
                    Some((data, from)) = recv_optional_bounded(&mut extra_rx) => {
                        let actions = self.state.handle_datagram(
                            Instant::now(),
                            &data,
                            from,
                        );
                        self.execute(
                            actions,
                            &mut overlay_router,
                            &relay_pool,
                        ).await?;
                    }
                    packet = recv_optional(&mut tun_rx) => {
                        let Some(packet) = packet else {
                            tun_rx = None;
                            continue;
                        };
                        let actions = self.state.handle_ip_packet(Instant::now(), &packet);
                        self.execute(actions, &mut overlay_router, &relay_pool).await?;
                    }
                    frame = recv_optional(&mut l2_rx) => {
                        let Some(frame) = frame else {
                            l2_rx = None;
                            continue;
                        };
                        let actions = self.state.handle_ethernet_frame(
                            Instant::now(),
                            &frame,
                        );
                        self.execute(actions, &mut overlay_router, &relay_pool).await?;
                    }
                    event = recv_optional_bounded(&mut peer_quic_rx) => {
                        let Some(PeerQuicEvent::Datagram { from, data }) = event else {
                            peer_quic_rx = None;
                            continue;
                        };
                        let (actions, authenticated_peer) =
                            self.state.handle_peer_quic_datagram(
                                Instant::now(),
                                &data,
                            );
                        if let Some(node_id) = authenticated_peer {
                            if let Some(session_id) = data
                                .get(4..12)
                                .and_then(|bytes| bytes.try_into().ok())
                            {
                                if let Some(handle) = &self.peer_quic_handle {
                                    handle.bind_session(
                                        session_id,
                                        node_id,
                                        from,
                                    );
                                }
                            }
                        }
                        self.execute(actions, &mut overlay_router, &relay_pool).await?;
                    }
                    event = recv_optional_bounded(&mut wireguard_rx) => {
                        let Some(event) = event else {
                            wireguard_rx = None;
                            continue;
                        };
                        match event {
                            WireGuardEvent::Packet { peer, packet } => {
                                let actions = self.state.handle_wireguard_packet(
                                    Instant::now(),
                                    peer,
                                    &packet,
                                );
                                self.execute(
                                    actions,
                                    &mut overlay_router,
                                    &relay_pool,
                                ).await?;
                            }
                            WireGuardEvent::Snapshot(snapshot) => {
                                self.state.set_wireguard_snapshot(snapshot);
                            }
                        }
                    }
                    event = recv_optional_bounded(&mut upnp_rx) => {
                        let Some(event) = event else {
                            upnp_rx = None;
                            continue;
                        };
                        match event {
                            crate::upnp::UpnpEvent::Snapshot(snapshot) => {
                                self.state.set_upnp_snapshot(snapshot);
                            }
                            crate::upnp::UpnpEvent::Mapping(mapping) => {
                                self.state.set_upnp_mapping(mapping);
                            }
                        }
                    }
                    event = recv_optional_bounded(&mut tcp_direct_rx) => {
                        let Some(event) = event else {
                            tcp_direct_rx = None;
                            continue;
                        };
                        let now = Instant::now();
                        let actions = match event {
                            crate::tcp_direct::TcpDirectEvent::Connected {
                                from,
                            } => self.state.handle_tcp_direct_connected(
                                now, from,
                            ),
                            crate::tcp_direct::TcpDirectEvent::Frame {
                                from,
                                data,
                            } => self.state.handle_tcp_direct_datagram(
                                now, &data, from,
                            ),
                            crate::tcp_direct::TcpDirectEvent::Closed {
                                from,
                            } => self.state.handle_tcp_direct_closed(
                                now, from,
                            ),
                        };
                        self.execute(
                            actions,
                            &mut overlay_router,
                            &relay_pool,
                        ).await?;
                    }
                    Some(outbound) = overlay_out_rx.recv() => {
                        let actions = self.state.handle_overlay_datagram(
                            Instant::now(),
                            outbound.source_port,
                            outbound.destination,
                            &outbound.payload,
                        );
                        self.execute(actions, &mut overlay_router, &relay_pool).await?;
                    }
                    _ = ticker.tick() => {
                        let now = Instant::now();
                        let actions = self.state.on_timer(now);
                        self.execute(actions, &mut overlay_router, &relay_pool).await?;
                        if let Some(handle) = &self.tcp_direct_handle {
                            if now >= next_tcp_targets {
                                next_tcp_targets =
                                    now + Duration::from_secs(1);
                                handle
                                    .update_targets(
                                        self.state.tcp_punch_targets(now),
                                    )
                                    .await;
                            }
                        }
                    }
                    event = relay_pool.recv() => {
                        let now = Instant::now();
                        let actions = match event {
                            SecureRelayEvent::Connected {
                                server,
                                handshake,
                            } => {
                                self.state.handle_secure_connected_with_rtt(
                                    now,
                                    server,
                                    handshake,
                                )
                            }
                            SecureRelayEvent::ConnectFailed { server } => {
                                self.state.handle_secure_disconnected(now, server)
                            }
                            SecureRelayEvent::Disconnected { server } => {
                                self.state.handle_secure_disconnected(now, server)
                            }
                            SecureRelayEvent::Signal { server, payload } => {
                                self.state.handle_secure_signal(now, server, &payload)
                            }
                            SecureRelayEvent::Relay { server, payload } => {
                                self.state.handle_secure_relay(now, server, &payload)
                            }
                        };
                        self.execute(actions, &mut overlay_router, &relay_pool).await?;
                    }
                    Some(command) = control_rx.recv() => {
                        match command {
                            NodeControl::Snapshot(reply) => {
                                let mut snapshot = self.state.snapshot();
                                if let Some(handle) = &self.wireguard_handle {
                                    snapshot.wireguard = Some(handle.snapshot());
                                }
                                let _ = reply.send(snapshot);
                            }
                            NodeControl::ApplyRevocation { signed, reply } => {
                                let result = match self.state.apply_revocation_list(
                                    Instant::now(),
                                    &signed,
                                ) {
                                    Ok((changed, actions)) => {
                                        match self
                                            .execute(
                                                actions,
                                                &mut overlay_router,
                                                &relay_pool,
                                            )
                                            .await
                                        {
                                            Ok(()) => Ok(changed),
                                            Err(error) => Err(error.to_string()),
                                        }
                                    }
                                    Err(error) => Err(error),
                                };
                                let _ = reply.send(result);
                            }
                            NodeControl::Shutdown { proceed } => {
                                shutdown = Some(proceed);
                                break;
                            }
                        }
                    }
                }
            }
            Ok(())
        }
        .await;

        let cleanup_actions =
            self.state.begin_shutdown(Instant::now());
        let mut cleanup_result = self
            .execute(cleanup_actions, &mut overlay_router, &relay_pool)
            .await;
        if cleanup_result.is_ok() {
            let cleanup_deadline =
                Instant::now() + Duration::from_millis(700);
            while !self.state.shutdown_complete(Instant::now())
                && Instant::now() < cleanup_deadline
            {
                let remaining =
                    cleanup_deadline.saturating_duration_since(Instant::now());
                match tokio::time::timeout(
                    remaining.min(Duration::from_millis(100)),
                    self.socket.recv_from(&mut buffer),
                )
                .await
                {
                    Ok(Ok((length, from))) => {
                        let actions = self.state.handle_datagram(
                            Instant::now(),
                            &buffer[..length],
                            from,
                        );
                        if let Err(error) = self
                            .execute(
                                actions,
                                &mut overlay_router,
                                &relay_pool,
                            )
                            .await
                        {
                            cleanup_result = Err(error);
                            break;
                        }
                    }
                    Ok(Err(error)) => {
                        cleanup_result = Err(error.into());
                        break;
                    }
                    Err(_) => {}
                }
            }
        }
        if let Some(proceed) = shutdown {
            let _ = tokio::time::timeout(
                Duration::from_secs(6),
                proceed,
            )
            .await;
        }
        if let Some(upnp) = upnp_shutdown.take() {
            upnp.shutdown().await;
        }
        if let Some(tcp_direct) = tcp_direct_shutdown.take() {
            tcp_direct.shutdown().await;
        }
        if let Some(task) = control_task {
            task.abort();
        }
        run_result?;
        cleanup_result
    }

    async fn execute(
        &mut self,
        actions: Vec<Action>,
        overlay_router: &mut OverlayRouter,
        relay_pool: &SecureRelayPool,
    ) -> Result<(), ClientError> {
        let revocation_generation = self.state.revocation_generation();
        if revocation_generation != self.revocation_generation {
            if let Some(handle) = &self.peer_quic_handle {
                for node_id in self.state.revoked_nodes() {
                    handle.purge_node(node_id);
                }
            }
            self.revocation_generation = revocation_generation;
        }
        let persistence_result = self.persist_revocation();
        if self.peer_quic_handle.is_some() {
            let generation = self.state.peer_directory_generation();
            if generation != self.peer_quic_generation {
                let routes =
                    self.state.peer_quic_mappings(Instant::now());
                if let Some(handle) = &self.peer_quic_handle {
                    handle.set_discovered_routes(routes);
                }
                self.peer_quic_generation = generation;
            }
        }
        for action in actions {
            match action {
                Action::Send { to, data } => {
                    self.send_udp(&data, to).await;
                }
                Action::SendTcpDirect { to, data } => {
                    if let Some(handle) = &self.tcp_direct_handle {
                        let _ = handle.send(to, data).await;
                    }
                }
                Action::SendData {
                    node_id,
                    to,
                    data,
                } => {
                    let handled = self
                        .peer_quic_handle
                        .as_ref()
                        .is_some_and(|handle| {
                            handle.try_send(node_id, to, &data)
                        });
                    if !handled {
                        self.send_udp(&data, to).await;
                    }
                }
                Action::SendTlsSignal { server, data } => {
                    relay_pool.send_signal(
                        RendezvousEndpoint::tls(server),
                        data,
                    );
                }
                Action::SendTlsRelay { server, data } => {
                    relay_pool.send_relay(
                        RendezvousEndpoint::tls(server),
                        data,
                    );
                }
                Action::SendWssSignal { server, data } => {
                    relay_pool.send_signal(
                        RendezvousEndpoint::wss(server),
                        data,
                    );
                }
                Action::SendWssRelay { server, data } => {
                    relay_pool.send_relay(
                        RendezvousEndpoint::wss(server),
                        data,
                    );
                }
                Action::SendPollSignal { server, data } => {
                    relay_pool.send_signal(
                        RendezvousEndpoint::poll(server),
                        data,
                    );
                }
                Action::SendPollRelay { server, data } => {
                    relay_pool.send_relay(
                        RendezvousEndpoint::poll(server),
                        data,
                    );
                }
                Action::DeliverToTun { packet } => {
                    if let Some(tun) = &self.tun {
                        tun.write_packet(&packet)?;
                    }
                }
                Action::DeliverEthernetFrame { frame } => {
                    if let Some(l2) = &self.l2 {
                        l2.write_frame(&frame)?;
                    }
                }
                Action::DeliverOverlayDatagram {
                    source,
                    destination_port,
                    payload,
                } => {
                    overlay_router.deliver(
                        destination_port,
                        source,
                        payload,
                    );
                }
                Action::WireGuardPacket { peer, packet } => {
                    if let Some(handle) = &self.wireguard_handle {
                        let sent = handle.try_send_packet(peer, packet);
                        if !sent {
                            eprintln!("wireguard command queue rejected packet");
                        }
                    }
                }
            }
        }
        persistence_result?;
        Ok(())
    }

    async fn send_udp(&self, data: &[u8], to: SocketAddr) {
        if let Some(extra) = &self.socket_extra {
            if to.is_ipv6() != self.primary_is_v6 {
                let _ = extra.send_to(data, to).await;
                return;
            }
        }
        let _ = self.socket.send_to(data, to).await;
    }

    fn persist_revocation(&mut self) -> Result<(), ClientError> {
        let generation = self.state.revocation_generation();
        if generation == self.revocation_persisted_generation {
            return Ok(());
        }
        let Some(path) = &self.revocation_state_file else {
            self.revocation_persisted_generation = generation;
            return Ok(());
        };
        let Some(list) = self.state.revocation_list() else {
            self.revocation_persisted_generation = generation;
            return Ok(());
        };
        let mut encoded = list.signed().encode_hex().into_bytes();
        encoded.push(b'\n');
        write_atomic(path, &encoded)?;
        self.revocation_persisted_generation = generation;
        Ok(())
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    path.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "revocation state path has no file name",
        )
    })?;
    let temp_path = parent.join(format!(
        ".bincore-revocation-{}-{:016x}.tmp",
        std::process::id(),
        rand::random::<u64>()
    ));
    let result = (|| -> std::io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp_path, path)?;
        #[cfg(unix)]
        {
            fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

async fn recv_optional<T>(
    receiver: &mut Option<mpsc::UnboundedReceiver<T>>,
) -> Option<T> {
    match receiver {
        Some(receiver) => receiver.recv().await,
        None => std::future::pending().await,
    }
}

async fn recv_optional_bounded<T>(
    receiver: &mut Option<mpsc::Receiver<T>>,
) -> Option<T> {
    match receiver {
        Some(receiver) => receiver.recv().await,
        None => std::future::pending().await,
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

async fn bind_node_sockets(
    listen: SocketAddr,
) -> std::io::Result<(UdpSocket, Option<Arc<UdpSocket>>)> {
    if !listen.ip().is_unspecified() {
        return Ok((bind_udp_socket(listen, listen.is_ipv6())?, None));
    }
    let primary = bind_udp_socket(listen, listen.is_ipv6())?;
    let port = primary.local_addr()?.port();
    let other = if listen.is_ipv6() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)
    };
    let extra = bind_udp_socket(other, other.is_ipv6())
        .ok()
        .map(Arc::new);
    Ok((primary, extra))
}

fn local_socket_address(
    socket: &UdpSocket,
    config: &NodeConfig,
) -> Option<SocketAddr> {
    let bound = socket.local_addr().ok()?;
    if bound.is_ipv4()
        && config.discovery.lan_discovery
        && config.p2p
    {
        let sock = socket2::SockRef::from(socket);
        let _ = sock.set_broadcast(true);
        let _ = sock.set_multicast_loop_v4(true);
        let _ = sock.join_multicast_v4(
            &Ipv4Addr::new(224, 0, 0, 251),
            &Ipv4Addr::UNSPECIFIED,
        );
    }
    if !bound.ip().is_unspecified() {
        return Some(bound);
    }
    let local_ip: IpAddr = if bound.is_ipv4() {
        let probe = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
        probe.connect("224.0.0.251:51820").ok()?;
        probe.local_addr().ok()?.ip()
    } else {
        let probe =
            std::net::UdpSocket::bind("[::]:0").ok()?;
        probe
            .connect("[2001:4860:4860::8888]:53")
            .ok()?;
        probe.local_addr().ok()?.ip()
    };
    if local_ip.is_unspecified()
        || matches!(local_ip, IpAddr::V6(ip) if ip.is_unicast_link_local())
    {
        return None;
    }
    Some(SocketAddr::new(local_ip, bound.port()))
}

fn configure_lan_sockets(
    primary: &UdpSocket,
    extra: Option<&UdpSocket>,
    config: &NodeConfig,
) -> (Option<SocketAddr>, Vec<SocketAddr>) {
    let mut addresses = Vec::new();
    for address in [
        local_socket_address(primary, config),
        extra.and_then(|socket| local_socket_address(socket, config)),
    ]
    .into_iter()
    .flatten()
    {
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    let lan = addresses
        .iter()
        .copied()
        .find(|address| address.is_ipv4())
        .or_else(|| addresses.first().copied());
    let extra_addresses = addresses
        .into_iter()
        .filter(|address| Some(*address) != lan)
        .collect();
    (lan, extra_addresses)
}

struct OverlayRouter {
    ports: HashMap<u16, mpsc::Sender<(SocketAddr, Vec<u8>)>>,
    outbound: mpsc::Sender<OverlayDatagram>,
    next_port: u16,
}

impl OverlayRouter {
    fn new(outbound: mpsc::Sender<OverlayDatagram>) -> Self {
        Self {
            ports: HashMap::new(),
            outbound,
            next_port: 41_000,
        }
    }

    fn allocate(&mut self, hint: Option<u16>) -> Result<OverlaySocket, ClientError> {
        let port = match hint {
            Some(port) => {
                if port == 0 || self.ports.contains_key(&port) {
                    return Err(ClientError::Proxy(format!(
                        "overlay port {port} is unavailable"
                    )));
                }
                port
            }
            None => {
                let start = self.next_port;
                let mut selected = None;
                for offset in 0..19_000u16 {
                    let candidate = start.wrapping_add(offset);
                    if candidate >= 41_000
                        && candidate <= 60_000
                        && !self.ports.contains_key(&candidate)
                    {
                        selected = Some(candidate);
                        break;
                    }
                }
                let port = selected.ok_or_else(|| {
                    ClientError::Proxy(
                        "no free overlay UDP ports".to_string(),
                    )
                })?;
                self.next_port = if port == 60_000 {
                    41_000
                } else {
                    port + 1
                };
                port
            }
        };
        let (inbound_tx, inbound_rx) = mpsc::channel(256);
        self.ports.insert(port, inbound_tx);
        Ok(OverlaySocket::new(
            port,
            inbound_rx,
            self.outbound.clone(),
        ))
    }

    fn deliver(
        &mut self,
        destination_port: u16,
        source: SocketAddr,
        payload: Vec<u8>,
    ) {
        let closed = if let Some(sender) = self.ports.get(&destination_port) {
            sender
                .try_send((source, payload))
                .is_err_and(|error| {
                    matches!(
                        error,
                        mpsc::error::TrySendError::Closed(_)
                    )
                })
        } else {
            false
        };
        if closed {
            self.ports.remove(&destination_port);
        }
    }
}
