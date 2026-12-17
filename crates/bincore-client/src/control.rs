use std::fmt::Write;
use std::io::{self, Read};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use bincore_config::normalize_control_endpoint;
use bincore_ipc::{PipeListener, PipeReply};
use bincore_crypto::SignedRevocationList;
use bincore_proto::NodeId;
use bincore_wg::WireGuardSnapshot;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

use crate::config::{NodeRole, RendezvousEndpoint};
use crate::discovery::RendezvousServerSnapshot;
use crate::nat_diagnostics::NatDiagnosticsSnapshot;

const CONTROL_REPLY_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_REVOCATION_FILE_BYTES: usize = 128 * 1024;

pub enum NodeControl {
    Snapshot(oneshot::Sender<NodeSnapshot>),
    ApplyRevocation {
        signed: SignedRevocationList,
        reply: oneshot::Sender<Result<bool, String>>,
    },
    /// 控制端写完应答后通过 `proceed` 放行节点退出，避免应答被进程退出截断。
    Shutdown {
        proceed: oneshot::Receiver<()>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlRequest {
    Status,
    Peers,
    Routes,
    Traffic,
    Revocations,
    ApplyRevocation(PathBuf),
    Shutdown,
}

impl ControlRequest {
    pub fn parse(input: &str) -> Result<Self, String> {
        let input = input.trim();
        if let Some(path) = input.strip_prefix("apply-revocation ") {
            let path = path.trim();
            if path.is_empty() {
                return Err("apply-revocation requires a file path".to_string());
            }
            return Ok(Self::ApplyRevocation(PathBuf::from(path)));
        }
        match input {
            "status" => Ok(Self::Status),
            "peers" => Ok(Self::Peers),
            "routes" => Ok(Self::Routes),
            "traffic" => Ok(Self::Traffic),
            "revocations" => Ok(Self::Revocations),
            "shutdown" => Ok(Self::Shutdown),
            _ => Err("unsupported control command".to_string()),
        }
    }

    fn wire(self) -> String {
        match self {
            Self::Status => "status".to_string(),
            Self::Peers => "peers".to_string(),
            Self::Routes => "routes".to_string(),
            Self::Traffic => "traffic".to_string(),
            Self::Revocations => "revocations".to_string(),
            Self::ApplyRevocation(path) => {
                format!("apply-revocation {}", path.display())
            }
            Self::Shutdown => "shutdown".to_string(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct NodeSnapshot {
    pub version: &'static str,
    pub role: NodeRole,
    pub virtual_ip: Ipv4Addr,
    pub virtual_ipv6: Option<Ipv6Addr>,
    pub network_id: [u8; 16],
    pub network_key_count: usize,
    pub discovered_peers: usize,
    pub active_punches: usize,
    pub tcp_direct_connections: usize,
    pub tcp_direct_rx_frames: u64,
    pub tcp_direct_tx_frames: u64,
    pub rendezvous_active: Option<RendezvousEndpoint>,
    pub rendezvous_failovers: u64,
    pub rendezvous_switches: u64,
    pub rendezvous_rtt_ms: Option<u64>,
    pub rendezvous_servers: Vec<RendezvousServerSnapshot>,
    pub nat: NatDiagnosticsSnapshot,
    pub overlay_ports: Vec<u16>,
    pub acl_dropped_inbound: u64,
    pub acl_dropped_outbound: u64,
    pub handshake_dropped: u64,
    pub overlay_e2e: bool,
    pub e2e_channels: usize,
    pub e2e_forwarded: u64,
    pub e2e_dropped: u64,
    pub traffic: TrafficSnapshot,
    pub sessions: Vec<SessionSnapshot>,
    pub routes: Vec<RouteSnapshot>,
    pub revocation_authority_epoch: Option<u64>,
    pub revocation_sequence: Option<u64>,
    pub revoked_nodes: Vec<NodeId>,
    pub wireguard: Option<WireGuardSnapshot>,
}

#[derive(Clone, Debug)]
pub struct SessionSnapshot {
    pub node_id: NodeId,
    pub version: String,
    pub capabilities: u64,
    pub paths: usize,
    pub current_path: String,
    pub endpoint: String,
    pub rtt_ms: Option<u64>,
    pub initiator: bool,
    pub network_key_index: u8,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub relay_tx_bytes: u64,
    pub relay_rx_bytes: u64,
    pub multipath: bool,
    pub path_tx: Vec<PathTrafficSnapshot>,
}

#[derive(Clone, Debug)]
pub struct PathTrafficSnapshot {
    pub path: u64,
    pub kind: String,
    pub tx_packets: u64,
    pub tx_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrafficSnapshot {
    pub p2p: bool,
    pub direct_tx_packets: u64,
    pub direct_tx_bytes: u64,
    pub direct_rx_packets: u64,
    pub direct_rx_bytes: u64,
    pub relay_tx_packets: u64,
    pub relay_tx_bytes: u64,
    pub relay_rx_packets: u64,
    pub relay_rx_bytes: u64,
    pub relay_tx_rate_limited_packets: u64,
    pub relay_tx_rate_limited_bytes: u64,
    pub relay_rx_rate_limited_packets: u64,
    pub relay_rx_rate_limited_bytes: u64,
    pub relay_tx_deferred_packets: u64,
    pub relay_tx_deferred_bytes: u64,
    pub relay_rx_deferred_packets: u64,
    pub relay_rx_deferred_bytes: u64,
    pub relay_tx_queued_packets: usize,
    pub relay_tx_queued_bytes: usize,
    pub relay_rx_queued_packets: usize,
    pub relay_rx_queued_bytes: usize,
    pub flood_tx_packets: u64,
    pub flood_tx_bytes: u64,
    pub flood_rx_packets: u64,
    pub flood_rx_bytes: u64,
    pub flood_forwarded_packets: u64,
    pub flood_forwarded_bytes: u64,
    pub flood_duplicate_packets: u64,
    pub flood_dropped_packets: u64,
    pub relay_tx_rate_kbps: u64,
    pub relay_rx_rate_kbps: u64,
}

#[derive(Clone, Debug)]
pub struct RouteSnapshot {
    pub prefix: String,
    pub origin: NodeId,
    pub next_hop: Option<NodeId>,
    pub cost: u32,
    pub hops: u16,
}

impl NodeSnapshot {
    pub fn render_status(&self) -> String {
        let mut out = String::new();
        let mut network_id = String::with_capacity(32);
        for byte in &self.network_id {
            let _ = write!(network_id, "{byte:02x}");
        }
        let _ = writeln!(out, "bincore {}", self.version);
        let _ = writeln!(
            out,
            "role: {}",
            match self.role {
                NodeRole::Core => "core",
                NodeRole::Service => "service",
            }
        );
        let _ = writeln!(out, "virtual-ip: {}", self.virtual_ip);
        let _ = writeln!(out, "network-id: {network_id}");
        let _ = writeln!(
            out,
            "network-key-count: {}",
            self.network_key_count
        );
        let _ = writeln!(
            out,
            "virtual-ipv6: {}",
            self.virtual_ipv6
                .map(|address| address.to_string())
                .unwrap_or_else(|| "disabled".to_string())
        );
        let _ = writeln!(out, "sessions: {}", self.sessions.len());
        let _ = writeln!(out, "discovered-peers: {}", self.discovered_peers);
        let _ = writeln!(out, "active-punches: {}", self.active_punches);
        let _ = writeln!(
            out,
            "tcp-direct-connections: {}",
            self.tcp_direct_connections
        );
        let _ = writeln!(
            out,
            "tcp-direct-rx-frames: {}",
            self.tcp_direct_rx_frames
        );
        let _ = writeln!(
            out,
            "tcp-direct-tx-frames: {}",
            self.tcp_direct_tx_frames
        );
        let _ = writeln!(
            out,
            "rendezvous-active: {}",
            self.rendezvous_active
                .map(|server| server.to_string())
                .unwrap_or_else(|| "disabled".to_string())
        );
        let _ = writeln!(
            out,
            "rendezvous-failovers: {}",
            self.rendezvous_failovers
        );
        let _ = writeln!(
            out,
            "rendezvous-switches: {}",
            self.rendezvous_switches
        );
        let _ = writeln!(
            out,
            "rendezvous-rtt-ms: {}",
            self.rendezvous_rtt_ms
                .map(|rtt| rtt.to_string())
                .unwrap_or_else(|| "-".to_string())
        );
        for server in &self.rendezvous_servers {
            let _ = writeln!(
                out,
                "rendezvous-server: {} active={} region={} rtt-ms={} failures={}",
                server.endpoint,
                if server.active { "yes" } else { "no" },
                server.region.as_deref().unwrap_or("-"),
                server
                    .rtt_ms
                    .map(|rtt| rtt.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                server.failures,
            );
        }
        let _ = writeln!(out, "udp-local-port: {}", self.nat.bound_port);
        let _ = writeln!(
            out,
            "nat-mapping-behavior: {}",
            self.nat.mapping_behavior
        );
        for server in &self.nat.stun_servers {
            let _ = writeln!(
                out,
                "nat-stun: server={} mapped={} rtt-ms={} failures={}",
                server.server,
                server
                    .mapped
                    .map(|mapped| mapped.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                server
                    .rtt_ms
                    .map(|rtt| rtt.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                server.failures,
            );
        }
        let pmp = &self.nat.pmp;
        let _ = writeln!(
            out,
            "nat-pmp: state={} gateway={} internal-port={} external={} lifetime-secs={} renewals={} failures={}",
            pmp.state,
            pmp.gateway
                .map(|gateway| gateway.to_string())
                .unwrap_or_else(|| "-".to_string()),
            pmp.internal_port,
            match (pmp.external_address, pmp.external_port) {
                (Some(address), Some(port)) => {
                    SocketAddr::new(address.into(), port).to_string()
                }
                _ => "-".to_string(),
            },
            pmp.lifetime_secs,
            pmp.renewals,
            pmp.failures,
        );
        let upnp = &self.nat.upnp;
        let _ = writeln!(
            out,
            "nat-upnp: state={} gateway={} internal={} external={} udp={} tcp={} lifetime-secs={} renewals={} failures={}",
            upnp.state,
            upnp.gateway
                .map(|gateway| gateway.to_string())
                .unwrap_or_else(|| "-".to_string()),
            match (upnp.internal_address, upnp.internal_port) {
                (Some(address), port) if port != 0 => {
                    SocketAddr::new(address.into(), port).to_string()
                }
                _ => "-".to_string(),
            },
            match (upnp.external_address, upnp.external_port) {
                (Some(address), Some(port)) => {
                    SocketAddr::new(address.into(), port).to_string()
                }
                _ => "-".to_string(),
            },
            if upnp.udp_mapped { "mapped" } else { "none" },
            if upnp.tcp_mapped { "mapped" } else { "none" },
            upnp.lifetime_secs,
            upnp.renewals,
            upnp.failures,
        );
        let ports = self
            .overlay_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let _ = writeln!(out, "overlay-ports: {ports}");
        let _ = writeln!(out, "acl-dropped-inbound: {}", self.acl_dropped_inbound);
        let _ = writeln!(out, "acl-dropped-outbound: {}", self.acl_dropped_outbound);
        let _ = writeln!(out, "handshake-dropped: {}", self.handshake_dropped);
        if let Some(wireguard) = &self.wireguard {
            out.push_str(&wireguard.render());
        }
        let _ = writeln!(
            out,
            "overlay-encryption: {}",
            if self.overlay_e2e {
                "end-to-end"
            } else {
                "per-hop"
            }
        );
        let _ = writeln!(out, "e2e-channels: {}", self.e2e_channels);
        let _ = writeln!(out, "e2e-forwarded: {}", self.e2e_forwarded);
        let _ = writeln!(out, "e2e-dropped: {}", self.e2e_dropped);
        let traffic = &self.traffic;
        let _ = writeln!(
            out,
            "p2p: {}",
            if traffic.p2p { "enabled" } else { "disabled" }
        );
        let _ = writeln!(
            out,
            "traffic-direct-tx-bytes: {}",
            traffic.direct_tx_bytes
        );
        let _ = writeln!(
            out,
            "traffic-direct-rx-bytes: {}",
            traffic.direct_rx_bytes
        );
        let _ = writeln!(
            out,
            "traffic-relay-tx-bytes: {}",
            traffic.relay_tx_bytes
        );
        let _ = writeln!(
            out,
            "traffic-relay-rx-bytes: {}",
            traffic.relay_rx_bytes
        );
        let _ = writeln!(
            out,
            "relay-tx-rate-limit-kbps: {}",
            traffic.relay_tx_rate_kbps
        );
        let _ = writeln!(
            out,
            "relay-rx-rate-limit-kbps: {}",
            traffic.relay_rx_rate_kbps
        );
        let _ = writeln!(
            out,
            "relay-rate-limited-tx-packets: {}",
            traffic.relay_tx_rate_limited_packets
        );
        let _ = writeln!(
            out,
            "relay-rate-limited-tx-bytes: {}",
            traffic.relay_tx_rate_limited_bytes
        );
        let _ = writeln!(
            out,
            "relay-rate-limited-rx-packets: {}",
            traffic.relay_rx_rate_limited_packets
        );
        let _ = writeln!(
            out,
            "relay-rate-limited-rx-bytes: {}",
            traffic.relay_rx_rate_limited_bytes
        );
        let _ = writeln!(
            out,
            "relay-queued-tx-packets: {}",
            traffic.relay_tx_queued_packets
        );
        let _ = writeln!(
            out,
            "relay-queued-tx-bytes: {}",
            traffic.relay_tx_queued_bytes
        );
        let _ = writeln!(
            out,
            "relay-queued-rx-packets: {}",
            traffic.relay_rx_queued_packets
        );
        let _ = writeln!(
            out,
            "relay-queued-rx-bytes: {}",
            traffic.relay_rx_queued_bytes
        );
        let _ = writeln!(
            out,
            "relay-deferred-tx-packets: {}",
            traffic.relay_tx_deferred_packets
        );
        let _ = writeln!(
            out,
            "relay-deferred-rx-packets: {}",
            traffic.relay_rx_deferred_packets
        );
        let _ = writeln!(
            out,
            "flood-tx-packets: {}",
            traffic.flood_tx_packets
        );
        let _ = writeln!(
            out,
            "flood-rx-packets: {}",
            traffic.flood_rx_packets
        );
        let _ = writeln!(
            out,
            "flood-forwarded-packets: {}",
            traffic.flood_forwarded_packets
        );
        let _ = writeln!(
            out,
            "flood-duplicate-packets: {}",
            traffic.flood_duplicate_packets
        );
        let _ = writeln!(
            out,
            "flood-dropped-packets: {}",
            traffic.flood_dropped_packets
        );
        out
    }

    pub fn render_peers(&self) -> String {
        if self.sessions.is_empty() {
            return "no active sessions\n".to_string();
        }
        let mut out = String::new();
        for session in &self.sessions {
            let rtt = session
                .rtt_ms
                .map(|rtt| format!("{rtt}ms"))
                .unwrap_or_else(|| "-".to_string());
            let path_tx = session
                .path_tx
                .iter()
                .map(|path| {
                    format!(
                        "{}:{}:{}",
                        path.path, path.kind, path.tx_bytes
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            let _ = writeln!(
                out,
                "{} version={} caps=0x{:x} paths={} path={} multipath={} rtt={} dir={} key={} endpoint={} tx-bytes={} rx-bytes={} relay-tx-bytes={} relay-rx-bytes={} path-tx={}",
                session.node_id,
                session.version,
                session.capabilities,
                session.paths,
                session.current_path,
                session.multipath,
                rtt,
                if session.initiator { "out" } else { "in" },
                match session.network_key_index {
                    0 => "current".to_string(),
                    1 => "previous".to_string(),
                    index => format!("candidate-{index}"),
                },
                session.endpoint,
                session.tx_bytes,
                session.rx_bytes,
                session.relay_tx_bytes,
                session.relay_rx_bytes,
                path_tx,
            );
        }
        out
    }

    pub fn render_routes(&self) -> String {
        if self.routes.is_empty() {
            return "no routes\n".to_string();
        }
        let mut out = String::new();
        for route in &self.routes {
            let _ = writeln!(
                out,
                "{} via {} origin={} cost={} hops={}",
                route.prefix,
                route
                    .next_hop
                    .map(|hop| hop.to_string())
                    .unwrap_or_else(|| "local".to_string()),
                route.origin,
                route.cost,
                route.hops,
            );
        }
        out
    }

    pub fn render_traffic(&self) -> String {
        let traffic = &self.traffic;
        let mut out = String::new();
        let _ = writeln!(
            out,
            "mode: {}",
            if traffic.p2p { "p2p" } else { "relay-only" }
        );
        let _ = writeln!(
            out,
            "relay-tx-rate-limit-kbps: {}",
            traffic.relay_tx_rate_kbps
        );
        let _ = writeln!(
            out,
            "relay-rx-rate-limit-kbps: {}",
            traffic.relay_rx_rate_kbps
        );
        let _ = writeln!(
            out,
            "direct: tx-packets={} tx-bytes={} rx-packets={} rx-bytes={}",
            traffic.direct_tx_packets,
            traffic.direct_tx_bytes,
            traffic.direct_rx_packets,
            traffic.direct_rx_bytes
        );
        let _ = writeln!(
            out,
            "relay: tx-packets={} tx-bytes={} rx-packets={} rx-bytes={}",
            traffic.relay_tx_packets,
            traffic.relay_tx_bytes,
            traffic.relay_rx_packets,
            traffic.relay_rx_bytes
        );
        let _ = writeln!(
            out,
            "relay-rate-limited: tx-packets={} tx-bytes={} rx-packets={} rx-bytes={}",
            traffic.relay_tx_rate_limited_packets,
            traffic.relay_tx_rate_limited_bytes,
            traffic.relay_rx_rate_limited_packets,
            traffic.relay_rx_rate_limited_bytes
        );
        let _ = writeln!(
            out,
            "relay-queued: tx-packets={} tx-bytes={} rx-packets={} rx-bytes={}",
            traffic.relay_tx_queued_packets,
            traffic.relay_tx_queued_bytes,
            traffic.relay_rx_queued_packets,
            traffic.relay_rx_queued_bytes
        );
        let _ = writeln!(
            out,
            "relay-deferred: tx-packets={} tx-bytes={} rx-packets={} rx-bytes={}",
            traffic.relay_tx_deferred_packets,
            traffic.relay_tx_deferred_bytes,
            traffic.relay_rx_deferred_packets,
            traffic.relay_rx_deferred_bytes
        );
        let _ = writeln!(
            out,
            "flood: tx-packets={} tx-bytes={} rx-packets={} rx-bytes={} forwarded-packets={} forwarded-bytes={} duplicate-packets={} dropped-packets={}",
            traffic.flood_tx_packets,
            traffic.flood_tx_bytes,
            traffic.flood_rx_packets,
            traffic.flood_rx_bytes,
            traffic.flood_forwarded_packets,
            traffic.flood_forwarded_bytes,
            traffic.flood_duplicate_packets,
            traffic.flood_dropped_packets
        );
        let mut sessions: Vec<&SessionSnapshot> = self.sessions.iter().collect();
        sessions.sort_by_key(|session| session.node_id);
        for session in sessions {
            let _ = writeln!(
                out,
                "peer {} path={} tx-bytes={} rx-bytes={} relay-tx-bytes={} relay-rx-bytes={}",
                session.node_id,
                session.current_path,
                session.tx_bytes,
                session.rx_bytes,
                session.relay_tx_bytes,
                session.relay_rx_bytes
            );
        }
        out
    }

    pub fn render_revocations(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "authority-epoch: {}",
            self.revocation_authority_epoch
                .map(|epoch| epoch.to_string())
                .unwrap_or_else(|| "none".to_string())
        );
        let _ = writeln!(
            out,
            "sequence: {}",
            self.revocation_sequence
                .map(|sequence| sequence.to_string())
                .unwrap_or_else(|| "none".to_string())
        );
        let _ = writeln!(out, "revoked: {}", self.revoked_nodes.len());
        for node_id in &self.revoked_nodes {
            let _ = writeln!(out, "{node_id}");
        }
        out
    }

    fn render(&self, request: ControlRequest) -> String {
        match request {
            ControlRequest::Status => self.render_status(),
            ControlRequest::Peers => self.render_peers(),
            ControlRequest::Routes => self.render_routes(),
            ControlRequest::Traffic => self.render_traffic(),
            ControlRequest::Revocations => self.render_revocations(),
            ControlRequest::ApplyRevocation(_) => {
                "apply-revocation is not a snapshot command\n".to_string()
            }
            ControlRequest::Shutdown => "shutdown accepted\n".to_string(),
        }
    }
}

pub async fn request_control(
    pipe_name: &str,
    request: ControlRequest,
) -> io::Result<String> {
    let pipe_name = normalize_control_endpoint(pipe_name)
        .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
    bincore_ipc::request(&pipe_name, &request.wire()).await
}

pub(crate) async fn run_control_server(
    listener: PipeListener,
    commands: mpsc::Sender<NodeControl>,
) -> io::Result<()> {
    bincore_ipc::serve(listener, move |line| {
        let commands = commands.clone();
        async move { handle_control_line(line, commands).await }
    })
    .await
}

async fn handle_control_line(
    line: String,
    commands: mpsc::Sender<NodeControl>,
) -> io::Result<PipeReply> {
    let request = ControlRequest::parse(&line)
        .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
    if request == ControlRequest::Shutdown {
        let (proceed_tx, proceed_rx) = oneshot::channel();
        commands
            .send(NodeControl::Shutdown {
                proceed: proceed_rx,
            })
            .await
            .map_err(|_| broken_pipe())?;
        return Ok(PipeReply::close("shutdown accepted\n", move || {
            let _ = proceed_tx.send(());
        }));
    }
    if let ControlRequest::ApplyRevocation(path) = &request {
        let text = read_revocation_file(path)?;
        let signed = SignedRevocationList::decode_hex(&text).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid revocation file {}: {error}", path.display()),
            )
        })?;
        let (reply_tx, reply_rx) = oneshot::channel();
        commands
            .send(NodeControl::ApplyRevocation {
                signed,
                reply: reply_tx,
            })
            .await
            .map_err(|_| broken_pipe())?;
        let changed = match timeout(CONTROL_REPLY_TIMEOUT, reply_rx).await {
            Ok(Ok(Ok(changed))) => changed,
            Ok(Ok(Err(message))) => {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, message))
            }
            Ok(Err(_)) => return Err(broken_pipe()),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "node did not answer in time",
                ))
            }
        };
        let reply = if changed {
            "revocation list applied and distributed\n"
        } else {
            "revocation list ignored: sequence is not newer\n"
        };
        return Ok(PipeReply::ok(reply.as_bytes().to_vec()));
    }

    let (reply_tx, reply_rx) = oneshot::channel();
    commands
        .send(NodeControl::Snapshot(reply_tx))
        .await
        .map_err(|_| broken_pipe())?;
    let snapshot = match timeout(CONTROL_REPLY_TIMEOUT, reply_rx).await {
        Ok(Ok(snapshot)) => snapshot,
        Ok(Err(_)) => {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "node stopped before answering",
            ))
        }
        Err(_) => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "node did not answer in time",
            ))
        }
    };
    Ok(PipeReply::ok(snapshot.render(request).into_bytes()))
}

fn read_revocation_file(path: &Path) -> io::Result<String> {
    let file = std::fs::File::open(path).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("cannot read revocation file {}: {error}", path.display()),
        )
    })?;
    let mut bytes = Vec::new();
    file.take((MAX_REVOCATION_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("cannot read revocation file {}: {error}", path.display()),
            )
        })?;
    if bytes.len() > MAX_REVOCATION_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "revocation file {} exceeds the size limit",
                path.display()
            ),
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("revocation file {} is not valid UTF-8", path.display()),
        )
    })
}

fn broken_pipe() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "node control receiver is closed",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_only_known_single_command_requests() {
        assert_eq!(
            ControlRequest::parse(" status\r\n").unwrap(),
            ControlRequest::Status
        );
        assert_eq!(
            ControlRequest::parse("peers").unwrap(),
            ControlRequest::Peers
        );
        assert_eq!(
            ControlRequest::parse("traffic").unwrap(),
            ControlRequest::Traffic
        );
        assert_eq!(
            ControlRequest::parse("revocations").unwrap(),
            ControlRequest::Revocations
        );
        assert_eq!(
            ControlRequest::parse("apply-revocation C:\\keys\\list.txt").unwrap(),
            ControlRequest::ApplyRevocation(PathBuf::from("C:\\keys\\list.txt"))
        );
        assert!(ControlRequest::parse("apply-revocation").is_err());
        assert!(ControlRequest::parse("apply-revocation   ").is_err());
        assert!(ControlRequest::parse("routes extra").is_err());
        assert!(ControlRequest::parse("").is_err());
    }

    #[test]
    fn revocation_file_reader_is_bounded() {
        let path = std::env::temp_dir().join(format!(
            "bincore-control-revocation-{}-{:016x}.txt",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::write(
            &path,
            vec![b'0'; MAX_REVOCATION_FILE_BYTES + 1],
        )
        .unwrap();
        let error = read_revocation_file(&path).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn status_renders_rendezvous_health_and_switch_metrics() {
        let snapshot = NodeSnapshot {
            version: "test",
            role: NodeRole::Core,
            virtual_ip: Ipv4Addr::new(10, 144, 0, 2),
            virtual_ipv6: None,
            network_id: [0x11; 16],
            network_key_count: 1,
            discovered_peers: 2,
            active_punches: 1,
            tcp_direct_connections: 1,
            tcp_direct_rx_frames: 12,
            tcp_direct_tx_frames: 11,
            rendezvous_active: Some(RendezvousEndpoint::wss(
                "203.0.113.10:443".parse().unwrap(),
            )),
            rendezvous_failovers: 2,
            rendezvous_switches: 3,
            rendezvous_rtt_ms: Some(37),
            rendezvous_servers: vec![
                RendezvousServerSnapshot {
                    endpoint: RendezvousEndpoint::wss(
                        "203.0.113.10:443".parse().unwrap(),
                    ),
                    region: Some("cn-east".to_string()),
                    rtt_ms: Some(37),
                    failures: 1,
                    active: true,
                },
                RendezvousServerSnapshot {
                    endpoint: RendezvousEndpoint::udp(
                        "203.0.113.11:51820".parse().unwrap(),
                    ),
                    region: None,
                    rtt_ms: None,
                    failures: 0,
                    active: false,
                },
            ],
            nat: NatDiagnosticsSnapshot {
                bound_port: 51820,
                mapping_behavior:
                    bincore_punch::NatMappingBehavior::EndpointIndependent,
                stun_servers: vec![
                    crate::nat_diagnostics::StunServerSnapshot {
                        server: "192.0.2.1:3478".parse().unwrap(),
                        mapped: Some(
                            "203.0.113.20:51820".parse().unwrap(),
                        ),
                        rtt_ms: Some(18),
                        failures: 0,
                    },
                ],
                pmp: crate::nat_diagnostics::NatPmpSnapshot {
                    enabled: true,
                    state: crate::nat_diagnostics::NatPmpState::Active,
                    gateway: Some("192.168.1.1:5351".parse().unwrap()),
                    internal_port: 51820,
                    external_address: Some(Ipv4Addr::new(203, 0, 113, 20)),
                    external_port: Some(51820),
                    lifetime_secs: 3600,
                    renewals: 1,
                    failures: 0,
                },
                upnp: crate::upnp::UpnpSnapshot::disabled(),
            },
            overlay_ports: Vec::new(),
            acl_dropped_inbound: 0,
            acl_dropped_outbound: 0,
            handshake_dropped: 0,
            overlay_e2e: false,
            e2e_channels: 0,
            e2e_forwarded: 0,
            e2e_dropped: 0,
            traffic: TrafficSnapshot {
                p2p: false,
                relay_tx_rate_kbps: 128,
                relay_rx_rate_kbps: 256,
                ..TrafficSnapshot::default()
            },
            sessions: Vec::new(),
            routes: Vec::new(),
            revocation_authority_epoch: None,
            revocation_sequence: None,
            revoked_nodes: Vec::new(),
            wireguard: None,
        };
        let status = snapshot.render_status();
        assert!(
            status.contains(
                "network-id: 11111111111111111111111111111111\n"
            ),
            "{status}"
        );
        assert!(
            status.contains("rendezvous-active: wss://203.0.113.10:443\n"),
            "{status}"
        );
        assert!(
            status.contains("rendezvous-switches: 3\n"),
            "{status}"
        );
        assert!(status.contains("rendezvous-rtt-ms: 37\n"), "{status}");
        assert!(
            status.contains(
                "rendezvous-server: wss://203.0.113.10:443 active=yes region=cn-east rtt-ms=37 failures=1\n"
            ),
            "{status}"
        );
        assert!(
            status.contains(
                "rendezvous-server: udp://203.0.113.11:51820 active=no region=- rtt-ms=- failures=0\n"
            ),
            "{status}"
        );
        assert!(status.contains("p2p: disabled\n"), "{status}");
        assert!(
            status.contains("relay-tx-rate-limit-kbps: 128\n"),
            "{status}"
        );
        let traffic = snapshot.render_traffic();
        assert!(traffic.contains("mode: relay-only\n"), "{traffic}");
        assert!(
            traffic.contains("relay-tx-rate-limit-kbps: 128\n"),
            "{traffic}"
        );
    }
}
