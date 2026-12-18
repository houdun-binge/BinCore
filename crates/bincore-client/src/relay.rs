use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bincore_crypto::Identity;
use bincore_relay::{
    client_h2_tls_config, client_tls_config, client_websocket_tls_config,
    connect_h2_websocket, connect_h3_websocket, connect_websocket,
    decode_poll_tls_frames_owned, read_poll_http_response, read_wire_message,
    write_poll_http_request, write_wire_message, H2WebSocketStream,
    PollMessage, PollOutbox, RelayFraming, RelayWireMessage,
    RelayWireReader, TlsAuthentication, TlsFrame, TlsTrust,
    WebSocketRole,
};
use bytes::Bytes;
use rand::RngCore;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::config::{
    H2RelayConfig, H3RelayConfig, PollRelayConfig, RendezvousEndpoint,
    TlsRelayConfig, WssRelayConfig,
};
use crate::error::ClientError;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const RELAY_WRITE_TIMEOUT: Duration = Duration::from_secs(8);
const TLS_KEEPALIVE: Duration = Duration::from_secs(15);
const OUTBOUND_CAPACITY: usize = 512;
const INITIAL_RETRY: Duration = Duration::from_millis(100);
const MAX_RETRY: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(200);
const POLL_REQUEST_ATTEMPTS: usize = 3;
const POLL_RETRY_DELAY: Duration = Duration::from_millis(120);

pub(crate) enum SecureRelayEvent {
    Connected {
        server: RendezvousEndpoint,
        handshake: Duration,
    },
    ConnectFailed {
        server: RendezvousEndpoint,
    },
    Disconnected {
        server: RendezvousEndpoint,
    },
    Signal {
        server: RendezvousEndpoint,
        payload: Bytes,
    },
    Relay {
        server: RendezvousEndpoint,
        payload: Bytes,
    },
}

pub(crate) struct SecureRelayPool {
    senders: HashMap<RendezvousEndpoint, mpsc::Sender<RelayWireMessage>>,
    events: mpsc::UnboundedReceiver<SecureRelayEvent>,
    tasks: Vec<JoinHandle<()>>,
}

#[derive(Clone)]
struct ConnectionSpec {
    endpoint: RendezvousEndpoint,
    framing: RelayFraming,
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
    host_header: String,
    path: String,
    h2: bool,
    h3_trust: Option<TlsTrust>,
    quinn_server_name: String,
}

impl SecureRelayPool {
    pub(crate) fn start(
        tls: &TlsRelayConfig,
        wss: &WssRelayConfig,
        h2: &H2RelayConfig,
        h3: &H3RelayConfig,
        poll: &PollRelayConfig,
        identity: &Identity,
        network_id: [u8; 16],
    ) -> Result<Self, ClientError> {
        let (events_tx, events) = mpsc::unbounded_channel();
        let mut specs = Vec::new();
        if !tls.servers.is_empty() {
            let trust = relay_trust(
                &tls.ca_certificates,
                tls.server_pin,
            );
            let config = client_tls_config(&trust)
                .map_err(|error| ClientError::Tls(error.to_string()))?;
            for server in &tls.servers {
                specs.push(ConnectionSpec {
                    endpoint: RendezvousEndpoint::tls(*server),
                    framing: RelayFraming::Raw,
                    config: config.clone(),
                    server_name: ip_server_name(server.ip()),
                    host_header: server.ip().to_string(),
                    path: String::new(),
                    h2: false,
                    h3_trust: None,
                    quinn_server_name: String::new(),
                });
            }
        }
        if !wss.servers.is_empty() {
            bincore_relay::validate_websocket_path(&wss.path)
                .map_err(ClientError::Tls)?;
            let trust = relay_trust(
                &wss.ca_certificates,
                wss.server_pin,
            );
            let config = client_websocket_tls_config(&trust)
                .map_err(|error| ClientError::Tls(error.to_string()))?;
            for server in &wss.servers {
                let server_name = match wss.server_name.as_deref() {
                    Some(name) => ServerName::try_from(name.to_string())
                        .map_err(|_| {
                            ClientError::Tls(format!(
                                "invalid WSS server name {name:?}"
                            ))
                        })?,
                    None => ip_server_name(server.ip()),
                };
                specs.push(ConnectionSpec {
                    endpoint: RendezvousEndpoint::wss(*server),
                    framing: RelayFraming::WebSocket,
                    config: config.clone(),
                    server_name,
                    host_header: websocket_host_header(
                        server,
                        wss.server_name.as_deref(),
                    ),
                    path: wss.path.clone(),
                    h2: false,
                    h3_trust: None,
                    quinn_server_name: String::new(),
                });
            }
        }
        if !h2.servers.is_empty() {
            bincore_relay::validate_websocket_path(&h2.path)
                .map_err(ClientError::Tls)?;
            let trust =
                relay_trust(&h2.ca_certificates, h2.server_pin);
            let config = client_h2_tls_config(&trust)
                .map_err(|error| ClientError::Tls(error.to_string()))?;
            for server in &h2.servers {
                let server_name = match h2.server_name.as_deref() {
                    Some(name) => ServerName::try_from(name.to_string())
                        .map_err(|_| {
                            ClientError::Tls(format!(
                                "invalid HTTP/2 relay server name {name:?}"
                            ))
                        })?,
                    None => ip_server_name(server.ip()),
                };
                specs.push(ConnectionSpec {
                    endpoint: RendezvousEndpoint::wss(*server),
                    framing: RelayFraming::WebSocket,
                    config: config.clone(),
                    server_name,
                    host_header: websocket_host_header(
                        server,
                        h2.server_name.as_deref(),
                    ),
                    path: h2.path.clone(),
                    h2: true,
                    h3_trust: None,
                    quinn_server_name: String::new(),
                });
            }
        }
        if !h3.servers.is_empty() {
            bincore_relay::validate_websocket_path(&h3.path)
                .map_err(ClientError::Tls)?;
            let trust =
                relay_trust(&h3.ca_certificates, h3.server_pin);
            let config = client_tls_config(&trust)
                .map_err(|error| ClientError::Tls(error.to_string()))?;
            for server in &h3.servers {
                let quinn_server_name = h3
                    .server_name
                    .clone()
                    .unwrap_or_else(|| server.ip().to_string());
                specs.push(ConnectionSpec {
                    endpoint: RendezvousEndpoint::wss(*server),
                    framing: RelayFraming::WebSocket,
                    config: config.clone(),
                    server_name: ip_server_name(server.ip()),
                    host_header: websocket_host_header(
                        server,
                        h3.server_name.as_deref(),
                    ),
                    path: h3.path.clone(),
                    h2: false,
                    h3_trust: Some(trust.clone()),
                    quinn_server_name,
                });
            }
        }
        if !poll.servers.is_empty() {
            bincore_relay::validate_poll_path(&poll.path)
                .map_err(ClientError::Tls)?;
            let trust =
                relay_trust(&poll.ca_certificates, poll.server_pin);
            let config = client_websocket_tls_config(&trust)
                .map_err(|error| ClientError::Tls(error.to_string()))?;
            for server in &poll.servers {
                let server_name = match poll.server_name.as_deref() {
                    Some(name) => ServerName::try_from(name.to_string())
                        .map_err(|_| {
                            ClientError::Tls(format!(
                                "invalid poll relay server name {name:?}"
                            ))
                        })?,
                    None => ip_server_name(server.ip()),
                };
                specs.push(ConnectionSpec {
                    endpoint: RendezvousEndpoint::poll(*server),
                    framing: RelayFraming::Raw,
                    config: config.clone(),
                    server_name,
                    host_header: websocket_host_header(
                        server,
                        poll.server_name.as_deref(),
                    ),
                    path: poll.path.clone(),
                    h2: false,
                    h3_trust: None,
                    quinn_server_name: String::new(),
                });
            }
        }
        let mut senders = HashMap::new();
        let mut tasks = Vec::new();
        for spec in specs {
            let (outbound, outgoing) =
                mpsc::channel(OUTBOUND_CAPACITY);
            senders.insert(spec.endpoint, outbound);
            if spec.endpoint.transport
                == crate::config::RendezvousTransport::Poll
            {
                tasks.push(tokio::spawn(run_poll_connection(
                    spec,
                    identity.clone(),
                    network_id,
                    events_tx.clone(),
                    outgoing,
                )));
            } else if spec.h3_trust.is_some() {
                tasks.push(tokio::spawn(run_h3_connection(
                    spec,
                    identity.clone(),
                    network_id,
                    events_tx.clone(),
                    outgoing,
                )));
            } else if spec.h2 {
                tasks.push(tokio::spawn(run_h2_connection(
                    spec,
                    identity.clone(),
                    network_id,
                    events_tx.clone(),
                    outgoing,
                )));
            } else {
                tasks.push(tokio::spawn(run_connection(
                    spec,
                    identity.clone(),
                    network_id,
                    events_tx.clone(),
                    outgoing,
                )));
            }
        }
        Ok(Self {
            senders,
            events,
            tasks,
        })
    }

    pub(crate) fn send_signal(
        &self,
        server: RendezvousEndpoint,
        payload: Vec<u8>,
    ) {
        self.send(
            server,
            RelayWireMessage::Frame(TlsFrame::Signal(payload.into())),
        );
    }

    pub(crate) fn send_relay(
        &self,
        server: RendezvousEndpoint,
        payload: Vec<u8>,
    ) {
        self.send(
            server,
            RelayWireMessage::Frame(TlsFrame::Relay(payload.into())),
        );
    }

    fn send(
        &self,
        server: RendezvousEndpoint,
        frame: RelayWireMessage,
    ) {
        if let Some(sender) = self.senders.get(&server) {
            let _ = sender.try_send(frame);
        }
    }

    pub(crate) async fn recv(&mut self) -> SecureRelayEvent {
        if self.senders.is_empty() {
            return std::future::pending().await;
        }
        match self.events.recv().await {
            Some(event) => event,
            None => std::future::pending().await,
        }
    }
}

impl Drop for SecureRelayPool {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

fn relay_trust(
    ca_certificates: &[Vec<u8>],
    server_pin: Option<[u8; 32]>,
) -> TlsTrust {
    if let Some(pin) = server_pin {
        TlsTrust::ServerPin(pin)
    } else if !ca_certificates.is_empty() {
        TlsTrust::CaDer(ca_certificates.to_vec())
    } else {
        TlsTrust::SystemRoots
    }
}

fn ip_server_name(ip: IpAddr) -> ServerName<'static> {
    match ip {
        IpAddr::V4(ip) => ServerName::IpAddress(ip.into()),
        IpAddr::V6(ip) => ServerName::IpAddress(ip.into()),
    }
}

fn websocket_host_header(
    address: &SocketAddr,
    server_name: Option<&str>,
) -> String {
    let mut host = server_name
        .map(ToString::to_string)
        .unwrap_or_else(|| match address.ip() {
            IpAddr::V4(ip) => ip.to_string(),
            IpAddr::V6(ip) => format!("[{ip}]"),
        });
    if !host.starts_with('[') && host.parse::<Ipv6Addr>().is_ok() {
        host = format!("[{host}]");
    }
    if address.port() == 443 {
        host
    } else {
        format!("{host}:{}", address.port())
    }
}

async fn run_connection(
    spec: ConnectionSpec,
    identity: Identity,
    network_id: [u8; 16],
    events: mpsc::UnboundedSender<SecureRelayEvent>,
    mut outgoing: mpsc::Receiver<RelayWireMessage>,
) {
    let connector = TlsConnector::from(spec.config.clone());
    let mut retry = INITIAL_RETRY;
    loop {
        let started = Instant::now();
        match connect_and_authenticate(
            &spec,
            &connector,
            &identity,
            network_id,
        )
        .await
        {
            Ok((stream, wire_reader)) => {
                retry = INITIAL_RETRY;
                drive_connected(
                    &spec,
                    started,
                    stream,
                    wire_reader,
                    &events,
                    &mut outgoing,
                )
                .await;
            }
            Err(_) => {
                let _ = events.send(SecureRelayEvent::ConnectFailed {
                    server: spec.endpoint,
                });
                tokio::time::sleep(retry).await;
                retry = (retry * 2).min(MAX_RETRY);
            }
        }
    }
}

async fn run_h2_connection(
    spec: ConnectionSpec,
    identity: Identity,
    network_id: [u8; 16],
    events: mpsc::UnboundedSender<SecureRelayEvent>,
    mut outgoing: mpsc::Receiver<RelayWireMessage>,
) {
    let connector = TlsConnector::from(spec.config.clone());
    let mut retry = INITIAL_RETRY;
    loop {
        let started = Instant::now();
        match connect_h2_and_authenticate(
            &spec,
            &connector,
            &identity,
            network_id,
        )
        .await
        {
            Ok((stream, wire_reader)) => {
                retry = INITIAL_RETRY;
                drive_connected(
                    &spec,
                    started,
                    stream,
                    wire_reader,
                    &events,
                    &mut outgoing,
                )
                .await;
            }
            Err(_) => {
                let _ = events.send(SecureRelayEvent::ConnectFailed {
                    server: spec.endpoint,
                });
                tokio::time::sleep(retry).await;
                retry = (retry * 2).min(MAX_RETRY);
            }
        }
    }
}

async fn run_h3_connection(
    spec: ConnectionSpec,
    identity: Identity,
    network_id: [u8; 16],
    events: mpsc::UnboundedSender<SecureRelayEvent>,
    mut outgoing: mpsc::Receiver<RelayWireMessage>,
) {
    let mut retry = INITIAL_RETRY;
    loop {
        let started = Instant::now();
        match connect_h3_and_authenticate(
            &spec,
            &identity,
            network_id,
        )
        .await
        {
            Ok((stream, wire_reader)) => {
                retry = INITIAL_RETRY;
                drive_connected(
                    &spec,
                    started,
                    stream,
                    wire_reader,
                    &events,
                    &mut outgoing,
                )
                .await;
            }
            Err(_) => {
                let _ = events.send(SecureRelayEvent::ConnectFailed {
                    server: spec.endpoint,
                });
                tokio::time::sleep(retry).await;
                retry = (retry * 2).min(MAX_RETRY);
            }
        }
    }
}

async fn drive_connected<S>(
    spec: &ConnectionSpec,
    started: Instant,
    stream: S,
    wire_reader: RelayWireReader,
    events: &mpsc::UnboundedSender<SecureRelayEvent>,
    outgoing: &mut mpsc::Receiver<RelayWireMessage>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
        let _ = events.send(SecureRelayEvent::Connected {
            server: spec.endpoint,
            handshake: started.elapsed(),
        });
        let _ = run_ready(
            spec.endpoint,
            spec.framing,
            stream,
            wire_reader,
            events,
            outgoing,
        )
        .await;
        let _ = events.send(SecureRelayEvent::Disconnected {
            server: spec.endpoint,
        });
        tokio::time::sleep(INITIAL_RETRY).await;
}

async fn connect_and_authenticate(
    spec: &ConnectionSpec,
    connector: &TlsConnector,
    identity: &Identity,
    network_id: [u8; 16],
) -> Result<
    (
        tokio_rustls::client::TlsStream<TcpStream>,
        RelayWireReader,
    ),
    String,
> {
    let server = spec.endpoint.address;
    let mut stream =
        connect_tls(server, spec, connector).await?;
    if spec.framing == RelayFraming::WebSocket {
        timeout(
            HANDSHAKE_TIMEOUT,
            connect_websocket(
                &mut stream,
                &spec.host_header,
                &spec.path,
            ),
        )
        .await
        .map_err(|_| "WebSocket handshake timed out".to_string())?
        .map_err(|error| {
            format!("WebSocket handshake failed: {error}")
        })?;
    }
    authenticate_stream(
        stream,
        spec.framing,
        identity,
        network_id,
        "challenge",
        "readiness",
    )
    .await
}

async fn connect_h2_and_authenticate(
    spec: &ConnectionSpec,
    connector: &TlsConnector,
    identity: &Identity,
    network_id: [u8; 16],
) -> Result<(H2WebSocketStream, RelayWireReader), String> {
    let tls =
        connect_tls(spec.endpoint.address, spec, connector).await?;
    let stream = timeout(
        HANDSHAKE_TIMEOUT,
        connect_h2_websocket(
            tls,
            &spec.host_header,
            &spec.path,
        ),
    )
    .await
    .map_err(|_| "HTTP/2 WebSocket handshake timed out".to_string())?
    .map_err(|error| {
        format!("HTTP/2 WebSocket handshake failed: {error}")
    })?;
    authenticate_stream(
        stream,
        RelayFraming::WebSocket,
        identity,
        network_id,
        "challenge",
        "readiness",
    )
    .await
}

async fn connect_h3_and_authenticate(
    spec: &ConnectionSpec,
    identity: &Identity,
    network_id: [u8; 16],
) -> Result<(bincore_relay::H3WebSocketStream, RelayWireReader), String>
{
    let trust = spec
        .h3_trust
        .as_ref()
        .ok_or_else(|| "HTTP/3 trust is unavailable".to_string())?;
    let stream = connect_h3_websocket(
        spec.endpoint.address,
        &spec.quinn_server_name,
        trust,
        &spec.host_header,
        &spec.path,
    )
    .await
    .map_err(|error| {
        format!("HTTP/3 WebSocket handshake failed: {error}")
    })?;
    authenticate_stream(
        stream,
        RelayFraming::WebSocket,
        identity,
        network_id,
        "challenge",
        "readiness",
    )
    .await
}

async fn connect_tls(
    server: SocketAddr,
    spec: &ConnectionSpec,
    connector: &TlsConnector,
) -> Result<TlsStream<TcpStream>, String> {
    let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect(server))
        .await
        .map_err(|_| "TCP connect timed out".to_string())?
        .map_err(|error| format!("TCP connect failed: {error}"))?;
    tcp.set_nodelay(true)
        .map_err(|error| format!("cannot set TCP_NODELAY: {error}"))?;
    timeout(
        HANDSHAKE_TIMEOUT,
        connector.connect(spec.server_name.clone(), tcp),
    )
    .await
    .map_err(|_| "TLS handshake timed out".to_string())?
    .map_err(|error| format!("TLS handshake failed: {error}"))
}

async fn authenticate_stream<S>(
    mut stream: S,
    framing: RelayFraming,
    identity: &Identity,
    network_id: [u8; 16],
    challenge_phase: &str,
    ready_phase: &str,
) -> Result<(S, RelayWireReader), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut wire_reader =
        RelayWireReader::new(framing, WebSocketRole::Client);
    let challenge = timeout(
        HANDSHAKE_TIMEOUT,
        read_authentication_frame(
            &mut stream,
            &mut wire_reader,
            framing,
            challenge_phase,
        ),
    )
    .await
    .map_err(|_| "relay challenge timed out".to_string())??;
    let TlsFrame::Challenge(challenge) = challenge else {
        return Err(
            "server did not send an authentication challenge"
                .to_string(),
        );
    };
    let authentication =
        TlsAuthentication::sign(identity, &challenge, network_id);
    timeout(
        HANDSHAKE_TIMEOUT,
        write_wire_message(
            &mut stream,
            framing,
            WebSocketRole::Client,
            &RelayWireMessage::Frame(TlsFrame::Authenticate(
                authentication,
            )),
        ),
    )
    .await
    .map_err(|_| "relay authentication timed out".to_string())?
    .map_err(|error| format!("relay authentication failed: {error}"))?;
    let ready = timeout(
        HANDSHAKE_TIMEOUT,
        read_authentication_frame(
            &mut stream,
            &mut wire_reader,
            framing,
            ready_phase,
        ),
    )
    .await
    .map_err(|_| "relay readiness timed out".to_string())??;
    if ready != TlsFrame::Ready {
        return Err("server rejected relay authentication".to_string());
    }
    Ok((stream, wire_reader))
}

async fn read_authentication_frame<S>(
    stream: &mut S,
    wire_reader: &mut RelayWireReader,
    framing: RelayFraming,
    phase: &str,
) -> Result<TlsFrame, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    loop {
        match read_wire_message(stream, wire_reader)
            .await
            .map_err(|error| {
                format!("relay {phase} failed: {error}")
            })?
        {
            RelayWireMessage::Frame(frame) => return Ok(frame),
            RelayWireMessage::WebSocketPing(payload) => {
                write_wire_message(
                    stream,
                    framing,
                    WebSocketRole::Client,
                    &RelayWireMessage::WebSocketPong(payload),
                )
                .await
                .map_err(|error| {
                    format!("relay {phase} pong failed: {error}")
                })?;
            }
            RelayWireMessage::WebSocketPong(_) => {}
            RelayWireMessage::WebSocketClose(_) => {
                return Err(format!(
                    "server closed the relay during {phase}"
                ));
            }
        }
    }
}

async fn run_ready(
    server: RendezvousEndpoint,
    framing: RelayFraming,
    stream: impl AsyncRead + AsyncWrite + Unpin,
    mut wire_reader: RelayWireReader,
    events: &mpsc::UnboundedSender<SecureRelayEvent>,
    outgoing: &mut mpsc::Receiver<RelayWireMessage>,
) -> Result<(), String> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut keepalive = tokio::time::interval(TLS_KEEPALIVE);
    keepalive.set_missed_tick_behavior(
        tokio::time::MissedTickBehavior::Delay,
    );
    loop {
        let incoming = read_wire_message(&mut reader, &mut wire_reader);
        tokio::pin!(incoming);
        let message = loop {
            tokio::select! {
                result = &mut incoming => break result,
                frame = outgoing.recv() => {
                    let Some(frame) = frame else { return Ok(()) };
                    write_client_message(
                        &mut writer,
                        framing,
                        &frame,
                    )
                    .await?;
                }
                _ = keepalive.tick() => {
                    let mut nonce = [0u8; 8];
                    rand::rngs::OsRng.fill_bytes(&mut nonce);
                    write_client_message(
                        &mut writer,
                        framing,
                        &RelayWireMessage::Frame(TlsFrame::Ping(nonce)),
                    )
                    .await?;
                }
            }
        };
        let message = match message {
            Ok(message) => message,
            Err(error) => {
                return Err(format!("relay read failed: {error}"))
            }
        };
        match message {
            RelayWireMessage::Frame(frame) => match frame {
                TlsFrame::Signal(payload) => {
                    let _ = events.send(
                        SecureRelayEvent::Signal { server, payload },
                    );
                }
                TlsFrame::Relay(payload) => {
                    let _ = events.send(
                        SecureRelayEvent::Relay { server, payload },
                    );
                }
                TlsFrame::Ping(nonce) => {
                    write_client_message(
                        &mut writer,
                        framing,
                        &RelayWireMessage::Frame(
                            TlsFrame::Pong(nonce),
                        ),
                    )
                    .await?;
                }
                TlsFrame::Pong(_) => {}
                _ => {
                    return Err(format!(
                        "unexpected relay frame {frame:?}"
                    ))
                }
            },
            RelayWireMessage::WebSocketPing(payload) => {
                write_client_message(
                    &mut writer,
                    framing,
                    &RelayWireMessage::WebSocketPong(payload),
                )
                .await?;
            }
            RelayWireMessage::WebSocketPong(_) => {}
            RelayWireMessage::WebSocketClose(payload) => {
                let _ = write_client_message(
                    &mut writer,
                    framing,
                    &RelayWireMessage::WebSocketClose(payload),
                )
                .await;
                return Err("server closed WebSocket".to_string());
            }
        }
    }
}

async fn write_client_message<S>(
    stream: &mut S,
    framing: RelayFraming,
    message: &RelayWireMessage,
) -> Result<(), String>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    timeout(
        RELAY_WRITE_TIMEOUT,
        write_wire_message(
            stream,
            framing,
            WebSocketRole::Client,
            message,
        ),
    )
    .await
    .map_err(|_| "relay write timed out".to_string())?
    .map_err(|error| error.to_string())
}

async fn run_poll_connection(
    spec: ConnectionSpec,
    identity: Identity,
    network_id: [u8; 16],
    events: mpsc::UnboundedSender<SecureRelayEvent>,
    mut outgoing: mpsc::Receiver<RelayWireMessage>,
) {
    let connector = TlsConnector::from(spec.config.clone());
    let endpoint = spec.endpoint;
    let mut connection =
        PollHttpConnection::new(spec, connector);
    let mut retry = INITIAL_RETRY;
    loop {
        let started = Instant::now();
        let session =
            connect_poll_session(&mut connection, &identity, network_id)
                .await;
        let session_id = match session {
            Ok(session_id) => session_id,
            Err(_) => {
                let _ = events.send(SecureRelayEvent::ConnectFailed {
                    server: endpoint,
                });
                tokio::time::sleep(retry).await;
                retry = (retry * 2).min(MAX_RETRY);
                continue;
            }
        };
        retry = INITIAL_RETRY;
        let _ = events.send(SecureRelayEvent::Connected {
            server: endpoint,
            handshake: started.elapsed(),
        });
        if let Err(error) = run_poll_ready(
            &mut connection,
            endpoint,
            session_id,
            &events,
            &mut outgoing,
        )
        .await
        {
            let _ = error;
        }
        let _ = events.send(SecureRelayEvent::Disconnected {
            server: endpoint,
        });
        tokio::time::sleep(INITIAL_RETRY).await;
    }
}

async fn connect_poll_session(
    connection: &mut PollHttpConnection,
    identity: &Identity,
    network_id: [u8; 16],
) -> Result<[u8; 16], String> {
    let response = connection.request(&PollMessage::Open).await?;
    let PollMessage::Challenge {
        session_id,
        challenge,
    } = response
    else {
        return Err("poll server did not send a challenge".to_string());
    };
    let authentication =
        TlsAuthentication::sign(identity, &challenge, network_id);
    let response = connection
        .request(&PollMessage::Authenticate {
            session_id,
            authentication,
        })
        .await?;
    match response {
        PollMessage::AuthResult {
            session_id: response_session,
            accepted: true,
        } if response_session == session_id => Ok(session_id),
        PollMessage::AuthResult {
            accepted: false, ..
        } => Err("poll server rejected authentication".to_string()),
        other => Err(format!(
            "unexpected poll authentication response {other:?}"
        )),
    }
}

async fn run_poll_ready(
    connection: &mut PollHttpConnection,
    endpoint: RendezvousEndpoint,
    session_id: [u8; 16],
    events: &mpsc::UnboundedSender<SecureRelayEvent>,
    outgoing: &mut mpsc::Receiver<RelayWireMessage>,
) -> Result<(), String> {
    let mut outbox = PollOutbox::new();
    let mut acknowledged_send = 0u64;
    let mut acknowledged_poll = 0u64;
    let mut poll_tick = tokio::time::interval(POLL_INTERVAL);
    poll_tick
        .set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    poll_tick.tick().await;
    let mut keepalive = tokio::time::interval(TLS_KEEPALIVE);
    keepalive
        .set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive.tick().await;
    loop {
        tokio::select! {
            message = outgoing.recv() => {
                let Some(message) = message else {
                    let _ = connection
                        .request(&PollMessage::Close { session_id })
                        .await;
                    return Ok(());
                };
                if let RelayWireMessage::Frame(frame) = message {
                    outbox
                        .push(frame)
                        .map_err(|error| error.to_string())?;
                }
            }
            _ = keepalive.tick() => {
                let mut nonce = [0u8; 8];
                rand::rngs::OsRng.fill_bytes(&mut nonce);
                outbox
                    .push(TlsFrame::Ping(nonce))
                    .map_err(|error| error.to_string())?;
            }
            _ = poll_tick.tick() => {
                let batch = outbox.poll(acknowledged_send);
                if !batch.frames.is_empty() {
                    let response = connection
                        .request(&PollMessage::Send {
                            session_id,
                            sequence: batch.sequence,
                            frames: batch.frames,
                        })
                        .await?;
                    match response {
                        PollMessage::SendAck {
                            session_id: response_session,
                            sequence,
                            accepted: true,
                        } if response_session == session_id
                            && sequence == batch.sequence =>
                        {
                            acknowledged_send = sequence;
                            outbox.acknowledge(sequence);
                        }
                        PollMessage::SendAck {
                            accepted: false, ..
                        } => {
                            return Err(
                                "poll server rejected relay frames"
                                    .to_string(),
                            )
                        }
                        PollMessage::Error { code } => {
                            return Err(format!(
                                "poll send failed: {code:?}"
                            ))
                        }
                        other => {
                            return Err(format!(
                                "unexpected poll send response {other:?}"
                            ))
                        }
                    }
                }
                let response = connection
                    .request(&PollMessage::Poll {
                        session_id,
                        acknowledged_sequence: acknowledged_poll,
                    })
                    .await?;
                match response {
                    PollMessage::PollData {
                        session_id: response_session,
                        sequence,
                        frames,
                    } if response_session == session_id => {
                        if !frames.is_empty() {
                            let decoded =
                                decode_poll_tls_frames_owned(Bytes::from(
                                    frames,
                                ))
                                .map_err(|error| error.to_string())?;
                            for frame in decoded {
                                match frame {
                                    TlsFrame::Signal(payload) => {
                                        let _ = events.send(
                                            SecureRelayEvent::Signal {
                                                server: endpoint,
                                                payload,
                                            },
                                        );
                                    }
                                    TlsFrame::Relay(payload) => {
                                        let _ = events.send(
                                            SecureRelayEvent::Relay {
                                                server: endpoint,
                                                payload,
                                            },
                                        );
                                    }
                                    TlsFrame::Ping(nonce) => {
                                        outbox
                                            .push(TlsFrame::Pong(nonce))
                                            .map_err(|error| {
                                                error.to_string()
                                            })?;
                                    }
                                    TlsFrame::Pong(_) => {}
                                    _ => {}
                                }
                            }
                            acknowledged_poll = sequence;
                        }
                    }
                    PollMessage::Error { code } => {
                        return Err(format!(
                            "poll failed: {code:?}"
                        ))
                    }
                    other => {
                        return Err(format!(
                            "unexpected poll response {other:?}"
                        ))
                    }
                }
            }
        }
    }
}

struct PollHttpConnection {
    spec: ConnectionSpec,
    connector: TlsConnector,
    stream: Option<TlsStream<TcpStream>>,
}

impl PollHttpConnection {
    fn new(spec: ConnectionSpec, connector: TlsConnector) -> Self {
        Self {
            spec,
            connector,
            stream: None,
        }
    }

    async fn request(
        &mut self,
        message: &PollMessage,
    ) -> Result<PollMessage, String> {
        let mut last_error = None;
        for attempt in 0..POLL_REQUEST_ATTEMPTS {
            match self.request_once(message).await {
                Ok(response) => return Ok(response),
                Err(error) => {
                    last_error = Some(error);
                    if attempt + 1 < POLL_REQUEST_ATTEMPTS {
                        let delay = POLL_RETRY_DELAY
                            .saturating_mul(1u32 << attempt);
                        tokio::time::sleep(delay).await;
                    }
                }
            }
        }
        Err(last_error.unwrap_or_else(|| {
            "poll request failed without an error".to_string()
        }))
    }

    async fn request_once(
        &mut self,
        message: &PollMessage,
    ) -> Result<PollMessage, String> {
        let body = message.encode().map_err(|error| error.to_string())?;
        if self.stream.is_none() {
            self.stream = Some(self.connect().await?);
        }
        let mut stream = self
            .stream
            .take()
            .ok_or_else(|| "poll connection is unavailable".to_string())?;
        timeout(
            HANDSHAKE_TIMEOUT,
            write_poll_http_request(
                &mut stream,
                &self.spec.host_header,
                &self.spec.path,
                &body,
            ),
        )
        .await
        .map_err(|_| "poll request write timed out".to_string())?
        .map_err(|error| format!("poll request write failed: {error}"))?;
        let response = timeout(
            HANDSHAKE_TIMEOUT,
            read_poll_http_response(&mut stream),
        )
        .await
        .map_err(|_| "poll response read timed out".to_string())?
        .map_err(|error| format!("poll response read failed: {error}"))?;
        if response.status != 200 {
            return Err(format!(
                "poll server returned HTTP {}",
                response.status
            ));
        }
        let message = PollMessage::decode(&response.body)
            .map_err(|error| format!("invalid poll response: {error}"))?;
        let close = response
            .header("connection")
            .is_some_and(|value| value.eq_ignore_ascii_case("close"));
        if !close {
            self.stream = Some(stream);
        }
        Ok(message)
    }

    async fn connect(&self) -> Result<TlsStream<TcpStream>, String> {
        let spec = &self.spec;
        let tcp = timeout(
            CONNECT_TIMEOUT,
            TcpStream::connect(spec.endpoint.address),
        )
        .await
        .map_err(|_| "poll TCP connect timed out".to_string())?
        .map_err(|error| format!("poll TCP connect failed: {error}"))?;
        tcp.set_nodelay(true)
            .map_err(|error| format!("cannot set TCP_NODELAY: {error}"))?;
        timeout(
            HANDSHAKE_TIMEOUT,
            self.connector.connect(spec.server_name.clone(), tcp),
        )
        .await
        .map_err(|_| "poll TLS handshake timed out".to_string())?
        .map_err(|error| format!("poll TLS handshake failed: {error}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bincore_relay::{
        certificate_sha256, client_websocket_tls_config,
        load_certificates, load_server_websocket_tls_config,
        read_poll_http_request, write_poll_http_response, TlsTrust,
    };
    use std::path::PathBuf;
    use tokio::net::TcpListener;
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::TlsAcceptor;

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join(name)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn poll_request_reconnects_and_retries_the_same_sequence() {
        let certificate_path = fixture("tls-test-cert.pem");
        let private_key_path = fixture("tls-test-key.pem");
        let certificate =
            load_certificates(&certificate_path).unwrap();
        let pin = certificate_sha256(&certificate[0]);
        let server_config: Arc<ServerConfig> =
            load_server_websocket_tls_config(
                &certificate_path,
                &private_key_path,
            )
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(server_config);
        let server = tokio::spawn(async move {
            let mut received = Vec::new();
            for attempt in 0..2 {
                let (tcp, _) =
                    listener.accept().await.unwrap();
                let mut stream =
                    acceptor.accept(tcp).await.unwrap();
                let request =
                    read_poll_http_request(&mut stream).await.unwrap();
                assert_eq!(request.method, "POST");
                assert_eq!(request.path, "/bincore-poll");
                received.push(request.body.clone());
                if attempt == 0 {
                    drop(stream);
                    continue;
                }
                let message =
                    PollMessage::decode(&request.body).unwrap();
                let PollMessage::Send {
                    session_id,
                    sequence,
                    ..
                } = message
                else {
                    panic!("expected a Send request");
                };
                let response = PollMessage::SendAck {
                    session_id,
                    sequence,
                    accepted: true,
                }
                .encode()
                .unwrap();
                write_poll_http_response(&mut stream, 200, &response)
                    .await
                    .unwrap();
            }
            received
        });

        let trust = TlsTrust::ServerPin(pin);
        let config = client_websocket_tls_config(&trust).unwrap();
        let spec = ConnectionSpec {
            endpoint: RendezvousEndpoint::poll(address),
            framing: RelayFraming::Raw,
            config,
            server_name: ip_server_name(address.ip()),
            host_header: address.ip().to_string(),
            path: "/bincore-poll".to_string(),
            h2: false,
            h3_trust: None,
            quinn_server_name: String::new(),
        };
        let connector = TlsConnector::from(client_websocket_tls_config(
            &trust,
        )
        .unwrap());
        let mut connection = PollHttpConnection::new(spec, connector);
        let frames = TlsFrame::Signal(vec![1, 2, 3, 4].into())
            .encode()
            .unwrap();
        let message = PollMessage::Send {
            session_id: [0x5au8; 16],
            sequence: 19,
            frames,
        };
        let response = connection.request(&message).await.unwrap();
        assert_eq!(
            response,
            PollMessage::SendAck {
                session_id: [0x5au8; 16],
                sequence: 19,
                accepted: true,
            }
        );
        let received =
            timeout(Duration::from_secs(2), server)
                .await
                .unwrap()
                .unwrap();
        assert_eq!(received.len(), 2);
        assert_eq!(received[0], received[1]);
        assert_eq!(
            PollMessage::decode(&received[1]).unwrap(),
            message
        );
    }
}

