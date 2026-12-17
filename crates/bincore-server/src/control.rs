use std::fmt::Write;
use std::io;
use std::path::PathBuf;
use std::time::Duration;

use bincore_crypto::SignedRevocationList;
use bincore_config::normalize_control_endpoint;
use bincore_ipc::{PipeListener, PipeReply};
use bincore_proto::NodeId;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

use crate::{
    PreAuthSnapshot, RelayTrafficPolicy, RelayTrafficSnapshot,
    ServerRevocationSnapshot,
};

const CONTROL_REPLY_TIMEOUT: Duration = Duration::from_secs(5);

pub enum ServerControl {
    Snapshot(oneshot::Sender<ServerSnapshot>),
    UpdateRelayPolicy {
        policy: RelayTrafficPolicy,
        reply: oneshot::Sender<Result<(), String>>,
    },
    ApplyRevocations {
        lists: Vec<SignedRevocationList>,
        reply: oneshot::Sender<Result<usize, String>>,
    },
    Shutdown {
        proceed: oneshot::Receiver<()>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerControlRequest {
    Status,
    Clients,
    Connections,
    Traffic,
    TrafficNodes,
    TrafficNetworks,
    Revocations,
    ApplyRevocations(PathBuf),
    SetRelayPolicy(RelayTrafficPolicy),
    Shutdown,
}

impl ServerControlRequest {
    pub fn parse(input: &str) -> Result<Self, String> {
        let input = input.trim();
        if let Some(path) = input.strip_prefix("apply-revocation ") {
            let path = path.trim();
            if path.is_empty() {
                return Err(
                    "apply-revocation requires a file path".to_string()
                );
            }
            return Ok(Self::ApplyRevocations(PathBuf::from(path)));
        }
        let mut words = input.split_whitespace();
        let Some(command) = words.next() else {
            return Err("unsupported control command".to_string());
        };
        match command {
            "status" => Self::without_arguments(words, Self::Status),
            "clients" => Self::without_arguments(words, Self::Clients),
            "connections" => {
                Self::without_arguments(words, Self::Connections)
            }
            "traffic" => Self::without_arguments(words, Self::Traffic),
            "traffic-nodes" => {
                Self::without_arguments(words, Self::TrafficNodes)
            }
            "traffic-networks" => {
                Self::without_arguments(words, Self::TrafficNetworks)
            }
            "revocations" => {
                Self::without_arguments(words, Self::Revocations)
            }
            "set-relay-policy" => {
                let rates = words.by_ref().take(4).collect::<Vec<_>>();
                if rates.len() != 4 || words.next().is_some() {
                    return Err(
                        "set-relay-policy requires global-kbps, per-node-kbps, per-network-kbps and on|off"
                            .to_string(),
                    );
                }
                let rate_limit_kbps = parse_rate("global", rates[0])?;
                let rate_limit_per_node_kbps =
                    parse_rate("per-node", rates[1])?;
                let rate_limit_per_network_kbps =
                    parse_rate("per-network", rates[2])?;
                let queue_enabled = match rates[3] {
                    "on" | "true" => true,
                    "off" | "false" => false,
                    _ => {
                        return Err(
                            "relay queue mode must be on or off".to_string()
                        )
                    }
                };
                let policy = RelayTrafficPolicy {
                    rate_limit_kbps,
                    rate_limit_per_node_kbps,
                    rate_limit_per_network_kbps,
                    queue_enabled,
                };
                policy.validate()?;
                Ok(Self::SetRelayPolicy(policy))
            }
            "shutdown" => Self::without_arguments(words, Self::Shutdown),
            _ => Err("unsupported control command".to_string()),
        }
    }

    fn without_arguments<'a>(
        mut words: impl Iterator<Item = &'a str>,
        request: Self,
    ) -> Result<Self, String> {
        if words.next().is_some() {
            Err("control command does not accept arguments".to_string())
        } else {
            Ok(request)
        }
    }

    fn wire(&self) -> String {
        match self {
            Self::Status => "status".to_string(),
            Self::Clients => "clients".to_string(),
            Self::Connections => "connections".to_string(),
            Self::Traffic => "traffic".to_string(),
            Self::TrafficNodes => "traffic-nodes".to_string(),
            Self::TrafficNetworks => "traffic-networks".to_string(),
            Self::Revocations => "revocations".to_string(),
            Self::ApplyRevocations(path) => {
                format!("apply-revocation {}", path.display())
            }
            Self::SetRelayPolicy(policy) => format!(
                "set-relay-policy {} {} {} {}",
                policy.rate_limit_kbps,
                policy.rate_limit_per_node_kbps,
                policy.rate_limit_per_network_kbps,
                if policy.queue_enabled { "on" } else { "off" },
            ),
            Self::Shutdown => "shutdown".to_string(),
        }
    }
}

fn parse_rate(name: &str, value: &str) -> Result<u64, String> {
    value
        .parse::<u64>()
        .map_err(|_| format!("invalid {name} relay rate limit {value:?}"))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredClientSnapshot {
    pub network_id: [u8; 16],
    pub node_id: NodeId,
    pub source: std::net::SocketAddr,
    pub sequence: u64,
    pub remaining_ttl_secs: u64,
    pub candidates: usize,
    pub owner: Option<[u8; 16]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayConnectionSnapshot {
    pub connection_id: u64,
    pub listener_id: u64,
    pub transport: &'static str,
    pub network_id: [u8; 16],
    pub node_id: NodeId,
    pub source: std::net::SocketAddr,
    pub connected_secs: u64,
}

#[derive(Clone, Debug)]
pub struct ServerSnapshot {
    pub version: &'static str,
    pub registered_nodes: usize,
    pub networks: usize,
    pub max_ttl_secs: u64,
    pub max_records: usize,
    pub max_records_per_ip: usize,
    pub uptime_secs: u64,
    pub connections: Vec<RelayConnectionSnapshot>,
    pub clients: Vec<RegisteredClientSnapshot>,
    pub cluster_enabled: bool,
    pub cluster_peers: usize,
    pub cluster_sync_successes: u64,
    pub cluster_sync_failures: u64,
    pub cluster_imported_records: u64,
    pub cluster_exported_records: u64,
    pub cluster_relay_forwarded_packets: u64,
    pub cluster_relay_received_packets: u64,
    pub cluster_relay_delivered_packets: u64,
    pub cluster_relay_failed_packets: u64,
    pub cluster_relay_acknowledged_packets: u64,
    pub cluster_relay_retried_packets: u64,
    pub cluster_relay_ack_timeouts: u64,
    pub cluster_consensus_enabled: bool,
    pub cluster_consensus_term: u64,
    pub cluster_consensus_role: &'static str,
    pub cluster_consensus_node_id: String,
    pub cluster_consensus_leader_id: String,
    pub cluster_consensus_commit_index: u64,
    pub cluster_consensus_members: usize,
    pub cluster_consensus_discovered: usize,
    pub relay_traffic: RelayTrafficSnapshot,
    pub preauth: PreAuthSnapshot,
    pub revocations: ServerRevocationSnapshot,
}

impl ServerSnapshot {
    pub fn render_status(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "bincored {}", self.version);
        let _ = writeln!(out, "registered-nodes: {}", self.registered_nodes);
        let _ = writeln!(out, "networks: {}", self.networks);
        let _ = writeln!(out, "max-ttl-secs: {}", self.max_ttl_secs);
        let _ = writeln!(out, "max-records: {}", self.max_records);
        let _ = writeln!(
            out,
            "max-records-per-ip: {}",
            self.max_records_per_ip
        );
        let _ = writeln!(out, "uptime-secs: {}", self.uptime_secs);
        let _ = writeln!(
            out,
            "relay-connections: {}",
            self.connections.len()
        );
        let _ = writeln!(
            out,
            "cluster-sync: {}",
            if self.cluster_enabled {
                "enabled"
            } else {
                "disabled"
            }
        );
        let _ = writeln!(out, "cluster-peers: {}", self.cluster_peers);
        let _ = writeln!(
            out,
            "cluster-sync-successes: {}",
            self.cluster_sync_successes
        );
        let _ = writeln!(
            out,
            "cluster-sync-failures: {}",
            self.cluster_sync_failures
        );
        let _ = writeln!(
            out,
            "cluster-imported-records: {}",
            self.cluster_imported_records
        );
        let _ = writeln!(
            out,
            "cluster-exported-records: {}",
            self.cluster_exported_records
        );
        let _ = writeln!(
            out,
            "cluster-relay-forwarded-packets: {}",
            self.cluster_relay_forwarded_packets
        );
        let _ = writeln!(
            out,
            "cluster-relay-received-packets: {}",
            self.cluster_relay_received_packets
        );
        let _ = writeln!(
            out,
            "cluster-relay-delivered-packets: {}",
            self.cluster_relay_delivered_packets
        );
        let _ = writeln!(
            out,
            "cluster-relay-failed-packets: {}",
            self.cluster_relay_failed_packets
        );
        let _ = writeln!(
            out,
            "cluster-relay-acknowledged-packets: {}",
            self.cluster_relay_acknowledged_packets
        );
        let _ = writeln!(
            out,
            "cluster-relay-retried-packets: {}",
            self.cluster_relay_retried_packets
        );
        let _ = writeln!(
            out,
            "cluster-relay-ack-timeouts: {}",
            self.cluster_relay_ack_timeouts
        );
        let _ = writeln!(
            out,
            "cluster-consensus: {}",
            if self.cluster_consensus_enabled {
                "enabled"
            } else {
                "disabled"
            }
        );
        if self.cluster_consensus_enabled {
            let _ = writeln!(
                out,
                "cluster-consensus-role: {}",
                self.cluster_consensus_role
            );
            let _ = writeln!(
                out,
                "cluster-consensus-node-id: {}",
                self.cluster_consensus_node_id
            );
            let _ = writeln!(
                out,
                "cluster-consensus-term: {}",
                self.cluster_consensus_term
            );
            let _ = writeln!(
                out,
                "cluster-consensus-leader: {}",
                if self.cluster_consensus_leader_id.is_empty() {
                    "unknown"
                } else {
                    self.cluster_consensus_leader_id.as_str()
                }
            );
            let _ = writeln!(
                out,
                "cluster-consensus-commit-index: {}",
                self.cluster_consensus_commit_index
            );
            let _ = writeln!(
                out,
                "cluster-consensus-members: {}",
                self.cluster_consensus_members
            );
            let _ = writeln!(
                out,
                "cluster-consensus-discovered: {}",
                self.cluster_consensus_discovered
            );
        }
        let relay = &self.relay_traffic;
        let _ = writeln!(
            out,
            "relay-rate-limit-kbps: {}",
            relay.rate_limit_kbps
        );
        let _ = writeln!(
            out,
            "relay-rate-limit-per-node-kbps: {}",
            relay.rate_limit_per_node_kbps
        );
        let _ = writeln!(
            out,
            "relay-rate-limit-per-network-kbps: {}",
            relay.rate_limit_per_network_kbps
        );
        let _ = writeln!(
            out,
            "relay-queue-enabled: {}",
            relay.queue_enabled
        );
        let _ = writeln!(
            out,
            "relay-forwarded-packets: {}",
            relay.forwarded_packets
        );
        let _ = writeln!(
            out,
            "relay-forwarded-bytes: {}",
            relay.forwarded_bytes
        );
        let _ = writeln!(
            out,
            "relay-rate-limited-packets: {}",
            relay.rate_limited_packets
        );
        let _ = writeln!(
            out,
            "relay-rate-limited-bytes: {}",
            relay.rate_limited_bytes
        );
        let _ = writeln!(
            out,
            "relay-deferred-packets: {}",
            relay.deferred_packets
        );
        let _ = writeln!(
            out,
            "relay-deferred-bytes: {}",
            relay.deferred_bytes
        );
        let _ = writeln!(
            out,
            "relay-expired-packets: {}",
            relay.expired_packets
        );
        let _ = writeln!(
            out,
            "relay-expired-bytes: {}",
            relay.expired_bytes
        );
        let _ = writeln!(
            out,
            "relay-queued-packets: {}",
            relay.queued_packets
        );
        let _ = writeln!(
            out,
            "relay-queued-bytes: {}",
            relay.queued_bytes
        );
        let _ = writeln!(
            out,
            "preauth-udp-rate-limit-pps: {}",
            self.preauth.udp_packets_per_sec_per_ip
        );
        let _ = writeln!(
            out,
            "preauth-connection-rate-limit-per-ip: {}",
            self.preauth.connections_per_sec_per_ip
        );
        let _ = writeln!(
            out,
            "preauth-dropped-udp-packets: {}",
            self.preauth.dropped_udp_packets
        );
        let _ = writeln!(
            out,
            "preauth-dropped-connections: {}",
            self.preauth.dropped_connections
        );
        let _ = writeln!(
            out,
            "revocation-enforcement: {}",
            if self.revocations.enabled {
                "enabled"
            } else {
                "disabled"
            }
        );
        let _ = writeln!(
            out,
            "revocation-lists: {}",
            self.revocations.lists.len()
        );
        let _ = writeln!(
            out,
            "revocation-generation: {}",
            self.revocations.generation
        );
        out
    }

    pub fn render_clients(&self) -> String {
        if self.clients.is_empty() {
            return "no registered clients\n".to_string();
        }
        let mut out = String::new();
        for client in &self.clients {
            let _ = writeln!(
                out,
                "network={} node={} source={} sequence={} remaining-ttl-secs={} candidates={} owner={}",
                hex(&client.network_id),
                client.node_id,
                client.source,
                client.sequence,
                client.remaining_ttl_secs,
                client.candidates,
                client
                    .owner
                    .as_ref()
                    .map(|owner| hex(owner))
                    .unwrap_or_else(|| "-".to_string()),
            );
        }
        out
    }

    pub fn render_connections(&self) -> String {
        if self.connections.is_empty() {
            return "no active relay connections\n".to_string();
        }
        let mut out = String::new();
        for connection in &self.connections {
            let _ = writeln!(
                out,
                "connection={} listener={} transport={} network={} node={} source={} connected-secs={}",
                connection.connection_id,
                connection.listener_id,
                connection.transport,
                hex(&connection.network_id),
                connection.node_id,
                connection.source,
                connection.connected_secs,
            );
        }
        out
    }

    pub fn render_traffic(&self) -> String {
        let relay = &self.relay_traffic;
        format!(
            "relay-rate-limit-kbps: {}\n\
             relay-rate-limit-per-node-kbps: {}\n\
             relay-rate-limit-per-network-kbps: {}\n\
             relay-queue-enabled: {}\n\
             relay-policy-revision: {}\n\
             relay-tracked-sources: {}\n\
             relay-tracked-networks: {}\n\
             relay-forwarded-packets: {}\n\
             relay-forwarded-bytes: {}\n\
             relay-rate-limited-packets: {}\n\
             relay-rate-limited-bytes: {}\n\
             relay-deferred-packets: {}\n\
             relay-deferred-bytes: {}\n\
             relay-expired-packets: {}\n\
             relay-expired-bytes: {}\n\
             relay-queued-packets: {}\n\
             relay-queued-bytes: {}\n",
            relay.rate_limit_kbps,
            relay.rate_limit_per_node_kbps,
            relay.rate_limit_per_network_kbps,
            relay.queue_enabled,
            relay.policy_revision,
            relay.sources.len(),
            relay.networks.len(),
            relay.forwarded_packets,
            relay.forwarded_bytes,
            relay.rate_limited_packets,
            relay.rate_limited_bytes,
            relay.deferred_packets,
            relay.deferred_bytes,
            relay.expired_packets,
            relay.expired_bytes,
            relay.queued_packets,
            relay.queued_bytes,
        )
    }

    pub fn render_traffic_nodes(&self) -> String {
        if self.relay_traffic.sources.is_empty() {
            return "no relay traffic by node\n".to_string();
        }
        let mut out = String::new();
        for source in &self.relay_traffic.sources {
            let _ = writeln!(
                out,
                "node={} rate-limit-kbps={} forwarded-packets={} forwarded-bytes={} rate-limited-packets={} rate-limited-bytes={} deferred-packets={} deferred-bytes={} expired-packets={} expired-bytes={} queued-packets={} queued-bytes={}",
                source.node_id,
                source.rate_limit_kbps,
                source.forwarded_packets,
                source.forwarded_bytes,
                source.rate_limited_packets,
                source.rate_limited_bytes,
                source.deferred_packets,
                source.deferred_bytes,
                source.expired_packets,
                source.expired_bytes,
                source.queued_packets,
                source.queued_bytes,
            );
        }
        out
    }

    pub fn render_traffic_networks(&self) -> String {
        if self.relay_traffic.networks.is_empty() {
            return "no relay traffic by network\n".to_string();
        }
        let mut out = String::new();
        for network in &self.relay_traffic.networks {
            let _ = writeln!(
                out,
                "network={} rate-limit-kbps={} forwarded-packets={} forwarded-bytes={} rate-limited-packets={} rate-limited-bytes={} deferred-packets={} deferred-bytes={} expired-packets={} expired-bytes={}",
                hex(&network.network_id),
                network.rate_limit_kbps,
                network.forwarded_packets,
                network.forwarded_bytes,
                network.rate_limited_packets,
                network.rate_limited_bytes,
                network.deferred_packets,
                network.deferred_bytes,
                network.expired_packets,
                network.expired_bytes,
            );
        }
        out
    }

    pub fn render_revocations(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "revocation-enforcement: {}",
            if self.revocations.enabled {
                "enabled"
            } else {
                "disabled"
            }
        );
        let _ = writeln!(
            out,
            "revocation-lists: {}",
            self.revocations.lists.len()
        );
        let _ = writeln!(
            out,
            "revocation-generation: {}",
            self.revocations.generation
        );
        for list in &self.revocations.lists {
            let _ = writeln!(
                out,
                "network={} authority-epoch={} sequence={} issued-at={} revoked={}",
                hex(&list.network_id),
                list.authority_epoch,
                list.sequence,
                list.issued_at,
                list.revoked_nodes.len(),
            );
            for node_id in &list.revoked_nodes {
                let _ = writeln!(out, "  {node_id}");
            }
        }
        out
    }

    fn render(&self, request: ServerControlRequest) -> String {
        match request {
            ServerControlRequest::Status => self.render_status(),
            ServerControlRequest::Clients => self.render_clients(),
            ServerControlRequest::Connections => self.render_connections(),
            ServerControlRequest::Traffic => self.render_traffic(),
            ServerControlRequest::TrafficNodes => {
                self.render_traffic_nodes()
            }
            ServerControlRequest::TrafficNetworks => {
                self.render_traffic_networks()
            }
            ServerControlRequest::Revocations => {
                self.render_revocations()
            }
            ServerControlRequest::ApplyRevocations(_) => {
                "apply-revocation is not a snapshot command\n".to_string()
            }
            ServerControlRequest::SetRelayPolicy(_) => {
                "relay policy updated\n".to_string()
            }
            ServerControlRequest::Shutdown => "shutdown accepted\n".to_string(),
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub async fn request_server_control(
    pipe_name: &str,
    request: ServerControlRequest,
) -> io::Result<String> {
    let pipe_name = normalize_control_endpoint(pipe_name)
        .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
    let wire = request.wire();
    bincore_ipc::request(&pipe_name, &wire).await
}

pub async fn run_control_server(
    listener: PipeListener,
    commands: mpsc::Sender<ServerControl>,
) -> io::Result<()> {
    bincore_ipc::serve(listener, move |line| {
        let commands = commands.clone();
        async move { handle_control_line(line, commands).await }
    })
    .await
}

async fn handle_control_line(
    line: String,
    commands: mpsc::Sender<ServerControl>,
) -> io::Result<PipeReply> {
    let request = ServerControlRequest::parse(&line)
        .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
    if matches!(&request, ServerControlRequest::Shutdown) {
        let (proceed_tx, proceed_rx) = oneshot::channel();
        commands
            .send(ServerControl::Shutdown {
                proceed: proceed_rx,
            })
            .await
            .map_err(|_| broken_pipe())?;
        return Ok(PipeReply::close("shutdown accepted\n", move || {
            let _ = proceed_tx.send(());
        }));
    }
    if let ServerControlRequest::SetRelayPolicy(policy) = &request {
        let (reply_tx, reply_rx) = oneshot::channel();
        commands
            .send(ServerControl::UpdateRelayPolicy {
                policy: *policy,
                reply: reply_tx,
            })
            .await
            .map_err(|_| broken_pipe())?;
        match timeout(CONTROL_REPLY_TIMEOUT, reply_rx).await {
            Ok(Ok(Ok(()))) => {
                return Ok(PipeReply::ok(
                    b"relay policy updated\n".to_vec(),
                ))
            }
            Ok(Ok(Err(message))) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    message,
                ))
            }
            Ok(Err(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "server stopped before answering",
                ))
            }
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "server did not answer in time",
                ))
            }
        }
    }
    if let ServerControlRequest::ApplyRevocations(path) = &request {
        let lists = crate::revocation::load_revocation_lists_file(path)
            .map_err(|message| {
                io::Error::new(io::ErrorKind::InvalidInput, message)
            })?;
        let (reply_tx, reply_rx) = oneshot::channel();
        commands
            .send(ServerControl::ApplyRevocations {
                lists,
                reply: reply_tx,
            })
            .await
            .map_err(|_| broken_pipe())?;
        match timeout(CONTROL_REPLY_TIMEOUT, reply_rx).await {
            Ok(Ok(Ok(changed))) => {
                return Ok(PipeReply::ok(
                    format!(
                        "revocation lists processed; changed-networks={changed}\n"
                    )
                    .into_bytes(),
                ))
            }
            Ok(Ok(Err(message))) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    message,
                ))
            }
            Ok(Err(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "server stopped before answering",
                ))
            }
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "server did not answer in time",
                ))
            }
        }
    }

    let (reply_tx, reply_rx) = oneshot::channel();
    commands
        .send(ServerControl::Snapshot(reply_tx))
        .await
        .map_err(|_| broken_pipe())?;
    let snapshot = match timeout(CONTROL_REPLY_TIMEOUT, reply_rx).await {
        Ok(Ok(snapshot)) => snapshot,
        Ok(Err(_)) => {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "server stopped before answering",
            ))
        }
        Err(_) => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "server did not answer in time",
            ))
        }
    };
    Ok(PipeReply::ok(snapshot.render(request).into_bytes()))
}

fn broken_pipe() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "server control receiver is closed",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_server_control_requests() {
        assert_eq!(
            ServerControlRequest::parse(" status ").unwrap(),
            ServerControlRequest::Status
        );
        assert_eq!(
            ServerControlRequest::parse("shutdown").unwrap(),
            ServerControlRequest::Shutdown
        );
        assert_eq!(
            ServerControlRequest::parse("clients").unwrap(),
            ServerControlRequest::Clients
        );
        assert_eq!(
            ServerControlRequest::parse("connections").unwrap(),
            ServerControlRequest::Connections
        );
        assert_eq!(
            ServerControlRequest::parse("traffic").unwrap(),
            ServerControlRequest::Traffic
        );
        assert_eq!(
            ServerControlRequest::parse("traffic-nodes").unwrap(),
            ServerControlRequest::TrafficNodes
        );
        assert_eq!(
            ServerControlRequest::parse("traffic-networks").unwrap(),
            ServerControlRequest::TrafficNetworks
        );
        assert_eq!(
            ServerControlRequest::parse("revocations").unwrap(),
            ServerControlRequest::Revocations
        );
        assert_eq!(
            ServerControlRequest::parse(
                "apply-revocation C:\\keys\\revocations.txt"
            )
            .unwrap(),
            ServerControlRequest::ApplyRevocations(PathBuf::from(
                "C:\\keys\\revocations.txt"
            ))
        );
        assert!(ServerControlRequest::parse("apply-revocation").is_err());
        let policy = ServerControlRequest::parse(
            "set-relay-policy 100000 20000 50000 on",
        )
        .unwrap();
        assert_eq!(
            policy,
            ServerControlRequest::SetRelayPolicy(
                RelayTrafficPolicy {
                    rate_limit_kbps: 100_000,
                    rate_limit_per_node_kbps: 20_000,
                    rate_limit_per_network_kbps: 50_000,
                    queue_enabled: true,
                }
            )
        );
        assert_eq!(
            ServerControlRequest::parse(&policy.wire()).unwrap(),
            policy
        );
        assert!(ServerControlRequest::parse(
            "set-relay-policy 1 2 3 maybe"
        )
        .is_err());
        assert!(ServerControlRequest::parse(
            "set-relay-policy 1 2 3 on extra"
        )
        .is_err());
        assert!(ServerControlRequest::parse(
            "set-relay-policy 10000001 2 3 on"
        )
        .is_err());
        assert!(ServerControlRequest::parse("traffic extra").is_err());
        assert!(ServerControlRequest::parse("peers").is_err());
    }

    #[test]
    fn status_renders_relay_and_cluster_metrics() {
        let snapshot = ServerSnapshot {
            version: "test",
            registered_nodes: 4,
            networks: 2,
            max_ttl_secs: 3600,
            max_records: 10000,
            max_records_per_ip: 128,
            uptime_secs: 42,
            connections: vec![RelayConnectionSnapshot {
                connection_id: 1,
                listener_id: 2,
                transport: "wss",
                network_id: [0x22; 16],
                node_id: NodeId([0x33; 16]),
                source: "203.0.113.8:43000".parse().unwrap(),
                connected_secs: 9,
            }],
            clients: vec![RegisteredClientSnapshot {
                network_id: [0x11; 16],
                node_id: NodeId([0x44; 16]),
                source: "198.51.100.7:51820".parse().unwrap(),
                sequence: 5,
                remaining_ttl_secs: 90,
                candidates: 2,
                owner: Some([0x55; 16]),
            }],
            cluster_enabled: true,
            cluster_peers: 2,
            cluster_sync_successes: 7,
            cluster_sync_failures: 1,
            cluster_imported_records: 11,
            cluster_exported_records: 13,
            cluster_relay_forwarded_packets: 17,
            cluster_relay_received_packets: 19,
            cluster_relay_delivered_packets: 15,
            cluster_relay_failed_packets: 1,
            cluster_relay_acknowledged_packets: 14,
            cluster_relay_retried_packets: 2,
            cluster_relay_ack_timeouts: 1,
            cluster_consensus_enabled: true,
            cluster_consensus_term: 9,
            cluster_consensus_role: "leader",
            cluster_consensus_node_id:
                "1112131415161718191a1b1c1d1e1f20".to_string(),
            cluster_consensus_leader_id: "0102030405060708090a0b0c0d0e0f10".to_string(),
            cluster_consensus_commit_index: 21,
            cluster_consensus_members: 3,
            cluster_consensus_discovered: 4,
            relay_traffic: RelayTrafficSnapshot {
                forwarded_packets: 5,
                forwarded_bytes: 4096,
                rate_limited_packets: 2,
                rate_limited_bytes: 512,
                deferred_packets: 4,
                deferred_bytes: 1024,
                expired_packets: 1,
                expired_bytes: 128,
                queued_packets: 1,
                queued_bytes: 256,
                rate_limit_kbps: 8000,
                rate_limit_per_node_kbps: 800,
                rate_limit_per_network_kbps: 1200,
                queue_enabled: true,
                policy_revision: 2,
                sources: vec![crate::RelaySourceTrafficSnapshot {
                    node_id: NodeId([0x44; 16]),
                    rate_limit_kbps: 800,
                    forwarded_packets: 5,
                    forwarded_bytes: 4096,
                    rate_limited_packets: 2,
                    rate_limited_bytes: 512,
                    deferred_packets: 4,
                    deferred_bytes: 1024,
                    expired_packets: 1,
                    expired_bytes: 128,
                    queued_packets: 1,
                    queued_bytes: 256,
                }],
                networks: vec![crate::RelayNetworkTrafficSnapshot {
                    network_id: [0x11; 16],
                    rate_limit_kbps: 1200,
                    forwarded_packets: 5,
                    forwarded_bytes: 4096,
                    rate_limited_packets: 2,
                    rate_limited_bytes: 512,
                    deferred_packets: 4,
                    deferred_bytes: 1024,
                    expired_packets: 1,
                    expired_bytes: 128,
                }],
            },
            preauth: PreAuthSnapshot {
                udp_packets_per_sec_per_ip: 200,
                connections_per_sec_per_ip: 5,
                dropped_udp_packets: 3,
                dropped_connections: 1,
                tracked_ips: 7,
            },
            revocations: ServerRevocationSnapshot {
                enabled: true,
                generation: 2,
                lists: vec![crate::RevocationListSnapshot {
                    network_id: [0x11; 16],
                    authority_epoch: 1,
                    sequence: 7,
                    issued_at: 1_700_000_000,
                    revoked_nodes: vec![NodeId([0x44; 16])],
                }],
            },
        };
        let status = snapshot.render_status();
        assert!(status.contains("relay-connections: 1\n"), "{status}");
        assert!(status.contains("cluster-sync: enabled\n"), "{status}");
        assert!(status.contains("cluster-peers: 2\n"), "{status}");
        assert!(
            status.contains("cluster-sync-successes: 7\n"),
            "{status}"
        );
        assert!(
            status.contains("cluster-sync-failures: 1\n"),
            "{status}"
        );
        assert!(
            status.contains("cluster-imported-records: 11\n"),
            "{status}"
        );
        assert!(
            status.contains("cluster-exported-records: 13\n"),
            "{status}"
        );
        assert!(
            status.contains("relay-rate-limit-kbps: 8000\n"),
            "{status}"
        );
        assert!(
            status.contains("relay-rate-limit-per-node-kbps: 800\n"),
            "{status}"
        );
        assert!(
            status.contains("relay-forwarded-packets: 5\n"),
            "{status}"
        );
        assert!(
            status.contains("relay-forwarded-bytes: 4096\n"),
            "{status}"
        );
        assert!(
            status.contains("relay-rate-limited-packets: 2\n"),
            "{status}"
        );
        assert!(
            status.contains("relay-rate-limited-bytes: 512\n"),
            "{status}"
        );
        let clients = snapshot.render_clients();
        assert!(
            clients.contains("source=198.51.100.7:51820"),
            "{clients}"
        );
        assert!(clients.contains("remaining-ttl-secs=90"), "{clients}");
        let connections = snapshot.render_connections();
        assert!(
            connections.contains("transport=wss"),
            "{connections}"
        );
        assert!(
            connections.contains("source=203.0.113.8:43000"),
            "{connections}"
        );
        let traffic = snapshot.render_traffic();
        assert!(
            traffic.contains("relay-forwarded-bytes: 4096\n"),
            "{traffic}"
        );
        assert!(traffic.contains("relay-policy-revision: 2\n"));
        assert!(traffic.contains("relay-tracked-sources: 1\n"));
        assert!(traffic.contains("relay-tracked-networks: 1\n"));
        let nodes = snapshot.render_traffic_nodes();
        assert!(
            nodes.contains("node=44444444444444444444444444444444"),
            "{nodes}"
        );
        assert!(nodes.contains("forwarded-bytes=4096"), "{nodes}");
        let networks = snapshot.render_traffic_networks();
        assert!(
            networks.contains("network=11111111111111111111111111111111"),
            "{networks}"
        );
        assert!(networks.contains("rate-limit-kbps=1200"), "{networks}");
        assert!(
            status.contains("preauth-dropped-udp-packets: 3\n"),
            "{status}"
        );
        assert!(
            status.contains("preauth-dropped-connections: 1\n"),
            "{status}"
        );
        assert!(
            status.contains("revocation-enforcement: enabled\n"),
            "{status}"
        );
        let revocations = snapshot.render_revocations();
        assert!(
            revocations.contains("sequence=7"),
            "{revocations}"
        );
        assert!(
            revocations.contains(
                "44444444444444444444444444444444"
            ),
            "{revocations}"
        );
    }
}
