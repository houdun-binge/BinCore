use std::collections::HashSet;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant};

use bincore_punch::{
    discover_default_gateway, encode_binding_request, encode_request,
    gateway_socket, parse_binding_success, parse_deletion_response,
    parse_mapping_response, NatMappingBehavior, StunObservation,
};
use rand::RngCore;

use crate::config::NodeConfig;
use crate::upnp::UpnpSnapshot;

const STUN_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const MAX_DIAGNOSTIC_STUN_SERVERS: usize = 16;
const NAT_PMP_LIFETIME_SECS: u32 = 3_600;
const NAT_PMP_RETRY_INTERVAL: Duration = Duration::from_secs(1);
const NAT_PMP_REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
const NAT_PMP_DELETE_TIMEOUT: Duration = Duration::from_millis(600);
const NAT_PMP_DELETE_RETRY: Duration = Duration::from_millis(200);
const GATEWAY_DISCOVERY_INTERVAL: Duration = Duration::from_secs(30);
const GATEWAY_DISCOVERY_POLL_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StunServerSnapshot {
    pub server: SocketAddr,
    pub mapped: Option<SocketAddr>,
    pub rtt_ms: Option<u64>,
    pub failures: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NatPmpState {
    Disabled,
    NoGateway,
    Requesting,
    Active,
    Retrying,
    Deleting,
    Closed,
}

impl fmt::Display for NatPmpState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Disabled => "disabled",
            Self::NoGateway => "no-gateway",
            Self::Requesting => "requesting",
            Self::Active => "active",
            Self::Retrying => "retrying",
            Self::Deleting => "deleting",
            Self::Closed => "closed",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NatPmpSnapshot {
    pub enabled: bool,
    pub state: NatPmpState,
    pub gateway: Option<SocketAddr>,
    pub internal_port: u16,
    pub external_address: Option<Ipv4Addr>,
    pub external_port: Option<u16>,
    pub lifetime_secs: u32,
    pub renewals: u64,
    pub failures: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NatDiagnosticsSnapshot {
    pub bound_port: u16,
    pub mapping_behavior: NatMappingBehavior,
    pub stun_servers: Vec<StunServerSnapshot>,
    pub pmp: NatPmpSnapshot,
    pub upnp: UpnpSnapshot,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NatSend {
    pub to: SocketAddr,
    pub data: Vec<u8>,
}

struct StunServerHealth {
    server: SocketAddr,
    mapped: Option<SocketAddr>,
    rtt_ms: Option<u64>,
    failures: u32,
}

struct StunProbe {
    server: SocketAddr,
    transaction_id: [u8; 12],
    started: Instant,
    deadline: Instant,
    last_sent: Instant,
}

struct ActiveMapping {
    external_address: Ipv4Addr,
    external_port: u16,
    lifetime_secs: u32,
    expires_at: Instant,
}

struct AwaitingResponse {
    deadline: Instant,
    last_sent: Instant,
    deleting: bool,
}

pub struct NatDiagnostics {
    stun_servers: Vec<StunServerHealth>,
    stun_probes: Vec<StunProbe>,
    next_stun_cycle: Option<Instant>,
    stun_timeout: Duration,
    stun_retry_interval: Duration,
    bound_port: u16,
    pmp_enabled: bool,
    gateway: Option<SocketAddr>,
    gateway_configured: bool,
    next_gateway_discovery: Option<Instant>,
    pending_gateway_discovery:
        Mutex<Option<mpsc::Receiver<Option<Ipv4Addr>>>>,
    mapping: Option<ActiveMapping>,
    awaiting: Option<AwaitingResponse>,
    next_action: Option<Instant>,
    shutdown_requested: bool,
    pmp_closed: bool,
    last_pmp_failed: bool,
    pmp_renewals: u64,
    pmp_failures: u64,
}

impl NatDiagnostics {
    pub fn new(config: &NodeConfig, now: Instant) -> Self {
        let mut seen = HashSet::new();
        let stun_servers = config
            .stun_servers
            .iter()
            .copied()
            .filter(|server| seen.insert(*server))
            .take(MAX_DIAGNOSTIC_STUN_SERVERS)
            .map(|server| StunServerHealth {
                server,
                mapped: None,
                rtt_ms: None,
                failures: 0,
            })
            .collect::<Vec<_>>();
        let gateway = config.nat_pmp_gateway.map(gateway_socket);
        Self {
            next_stun_cycle: (!stun_servers.is_empty()).then_some(now),
            stun_servers,
            stun_probes: Vec::new(),
            stun_timeout: config.discovery.stun_timeout,
            stun_retry_interval: config.discovery.stun_retry_interval,
            bound_port: 0,
            pmp_enabled: config.nat_pmp,
            gateway,
            gateway_configured: config.nat_pmp_gateway.is_some(),
            next_gateway_discovery: (!config.nat_pmp
                || config.nat_pmp_gateway.is_some())
            .then_some(now),
            pending_gateway_discovery: Mutex::new(None),
            mapping: None,
            awaiting: None,
            next_action: (config.nat_pmp
                && config.nat_pmp_gateway.is_some())
            .then_some(now),
            shutdown_requested: false,
            pmp_closed: false,
            last_pmp_failed: false,
            pmp_renewals: 0,
            pmp_failures: 0,
        }
    }

    pub fn set_bound_port(&mut self, port: u16, now: Instant) {
        if self.bound_port == port {
            return;
        }
        self.bound_port = port;
        if port != 0 {
            if self.stun_servers.len() >= 2 && self.next_stun_cycle.is_none() {
                self.next_stun_cycle = Some(now);
            }
            if self.pmp_enabled && self.next_action.is_none() {
                self.next_action = Some(now);
            }
        }
    }

    pub fn external_mapping(&self) -> Option<SocketAddr> {
        self.mapping.as_ref().map(|mapping| {
            SocketAddr::new(mapping.external_address.into(), mapping.external_port)
        })
    }

    pub fn snapshot(&self, now: Instant) -> NatDiagnosticsSnapshot {
        let observations = self
            .stun_servers
            .iter()
            .filter_map(|server| {
                server.mapped.map(|mapped| StunObservation {
                    server: server.server,
                    mapped,
                })
            })
            .collect::<Vec<_>>();
        let pmp_state = if !self.pmp_enabled {
            NatPmpState::Disabled
        } else if self.pmp_closed {
            NatPmpState::Closed
        } else if self
            .awaiting
            .as_ref()
            .is_some_and(|awaiting| awaiting.deleting)
        {
            NatPmpState::Deleting
        } else if self.gateway.is_none() {
            NatPmpState::NoGateway
        } else if self.mapping.is_some() {
            NatPmpState::Active
        } else if self.last_pmp_failed
            || self
                .awaiting
                .as_ref()
                .is_some_and(|awaiting| now < awaiting.deadline)
        {
            NatPmpState::Retrying
        } else {
            NatPmpState::Requesting
        };
        let mapping = self.mapping.as_ref().filter(|mapping| {
            mapping.expires_at > now || self.shutdown_requested
        });
        NatDiagnosticsSnapshot {
            bound_port: self.bound_port,
            mapping_behavior: bincore_punch::classify_nat_mapping(&observations),
            stun_servers: self
                .stun_servers
                .iter()
                .map(|server| StunServerSnapshot {
                    server: server.server,
                    mapped: server.mapped,
                    rtt_ms: server.rtt_ms,
                    failures: server.failures,
                })
                .collect(),
            pmp: NatPmpSnapshot {
                enabled: self.pmp_enabled,
                state: pmp_state,
                gateway: self.gateway,
                internal_port: self.bound_port,
                external_address: mapping.map(|mapping| mapping.external_address),
                external_port: mapping.map(|mapping| mapping.external_port),
                lifetime_secs: mapping
                    .map(|mapping| mapping.lifetime_secs)
                    .unwrap_or(0),
                renewals: self.pmp_renewals,
                failures: self.pmp_failures,
            },
            upnp: UpnpSnapshot::disabled(),
        }
    }

    pub fn on_timer(&mut self, now: Instant) -> Vec<NatSend> {
        let mut sends = Vec::new();
        self.drive_stun(now, &mut sends);
        self.drive_nat_pmp(now, &mut sends);
        sends
    }

    /// 返回 `Some` 表示报文已被 STUN/NAT-PMP 运行时消费。
    pub fn handle_datagram(
        &mut self,
        now: Instant,
        data: &[u8],
        from: SocketAddr,
    ) -> Option<Vec<NatSend>> {
        if self.handle_stun_response(now, data, from).is_some() {
            return Some(Vec::new());
        }
        self.handle_pmp_response(now, data, from).map(|_| Vec::new())
    }

    pub fn begin_shutdown(&mut self, now: Instant) -> Vec<NatSend> {
        self.shutdown_requested = true;
        if !self.pmp_enabled
            || self.pmp_closed
            || self.gateway.is_none()
            || self.bound_port == 0
        {
            self.pmp_closed = true;
            return Vec::new();
        }
        self.awaiting = Some(AwaitingResponse {
            deadline: now + NAT_PMP_DELETE_TIMEOUT,
            last_sent: now,
            deleting: true,
        });
        let mut sends = Vec::new();
        self.send_pmp_delete(now, &mut sends);
        sends
    }

    pub fn shutdown_complete(&self, now: Instant) -> bool {
        !self.pmp_enabled
            || self.pmp_closed
            || self
                .awaiting
                .as_ref()
                .is_some_and(|awaiting| now >= awaiting.deadline)
    }

    fn drive_stun(&mut self, now: Instant, sends: &mut Vec<NatSend>) {
        if self.stun_servers.is_empty() {
            return;
        }
        if self.stun_probes.is_empty() {
            let due = self
                .next_stun_cycle
                .is_some_and(|deadline| now >= deadline);
            if due {
                self.next_stun_cycle = None;
                for server in &self.stun_servers {
                    let mut transaction_id = [0u8; 12];
                    rand::rngs::OsRng.fill_bytes(&mut transaction_id);
                    self.stun_probes.push(StunProbe {
                        server: server.server,
                        transaction_id,
                        started: now,
                        deadline: now + self.stun_timeout,
                        last_sent: now,
                    });
                    sends.push(NatSend {
                        to: server.server,
                        data: encode_binding_request(transaction_id).to_vec(),
                    });
                }
            }
            return;
        }

        let mut expired = Vec::new();
        for (index, probe) in self.stun_probes.iter_mut().enumerate() {
            if now >= probe.deadline {
                expired.push((index, probe.server));
            } else if now.saturating_duration_since(probe.last_sent)
                >= self.stun_retry_interval
            {
                probe.last_sent = now;
                sends.push(NatSend {
                    to: probe.server,
                    data: encode_binding_request(probe.transaction_id).to_vec(),
                });
            }
        }
        for (index, server) in expired.into_iter().rev() {
            self.stun_probes.remove(index);
            if let Some(health) = self
                .stun_servers
                .iter_mut()
                .find(|health| health.server == server)
            {
                health.failures = health.failures.saturating_add(1);
            }
        }
        if self.stun_probes.is_empty() {
            self.next_stun_cycle = Some(now + STUN_REFRESH_INTERVAL);
        }
    }

    fn handle_stun_response(
        &mut self,
        now: Instant,
        data: &[u8],
        from: SocketAddr,
    ) -> Option<()> {
        let index = self.stun_probes.iter().position(|probe| {
            probe.server == from
                && parse_binding_success(data, &probe.transaction_id).is_ok()
        })?;
        let probe = self.stun_probes.remove(index);
        let mapped = parse_binding_success(data, &probe.transaction_id).ok()?;
        let rtt_ms = now
            .saturating_duration_since(probe.started)
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        if let Some(health) = self
            .stun_servers
            .iter_mut()
            .find(|health| health.server == from)
        {
            health.mapped = Some(mapped);
            health.rtt_ms = Some(rtt_ms);
            health.failures = 0;
        }
        if self.stun_probes.is_empty() {
            self.next_stun_cycle = Some(now + STUN_REFRESH_INTERVAL);
        }
        Some(())
    }

    fn drive_nat_pmp(&mut self, now: Instant, sends: &mut Vec<NatSend>) {
        if !self.pmp_enabled || self.pmp_closed {
            return;
        }
        self.drive_gateway_discovery(now);
        if self.bound_port == 0 || self.gateway.is_none() {
            return;
        }
        if self.shutdown_requested {
            self.drive_pmp_shutdown(now, sends);
            return;
        }

        if self
            .mapping
            .as_ref()
            .is_some_and(|mapping| mapping.expires_at <= now)
        {
            self.mapping = None;
            self.last_pmp_failed = true;
            self.next_action = Some(now);
        }

        if let Some(awaiting) = &self.awaiting {
            if now < awaiting.deadline {
                return;
            }
            self.awaiting = None;
            self.pmp_failures = self.pmp_failures.saturating_add(1);
            self.last_pmp_failed = true;
            self.next_action =
                Some(now + NAT_PMP_RETRY_INTERVAL);
        }
        if self
            .next_action
            .is_some_and(|deadline| now >= deadline)
            && self.awaiting.is_none()
        {
            let renewing = self.mapping.is_some();
            self.send_pmp_mapping(now, sends);
            if renewing {
                self.pmp_renewals = self.pmp_renewals.saturating_add(1);
            }
        }
    }

    fn drive_gateway_discovery(&mut self, now: Instant) {
        if self.gateway.is_some() || self.gateway_configured {
            *self.pending_gateway_discovery_mut() = None;
            return;
        }
        let polled = self
            .pending_gateway_discovery_mut()
            .as_ref()
            .map(|receiver| receiver.try_recv());
        if let Some(result) = polled {
            match result {
                Ok(Some(gateway)) => {
                    self.gateway = Some(gateway_socket(gateway));
                    *self.pending_gateway_discovery_mut() = None;
                    self.next_gateway_discovery = None;
                    self.next_action.get_or_insert(now);
                }
                Ok(None) | Err(mpsc::TryRecvError::Disconnected) => {
                    *self.pending_gateway_discovery_mut() = None;
                    self.next_gateway_discovery =
                        Some(now + GATEWAY_DISCOVERY_INTERVAL);
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.next_gateway_discovery =
                        Some(now + GATEWAY_DISCOVERY_POLL_INTERVAL);
                }
            }
            return;
        }
        if !self
            .next_gateway_discovery
            .is_some_and(|deadline| now >= deadline)
        {
            return;
        }
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(discover_default_gateway());
        });
        *self.pending_gateway_discovery_mut() = Some(receiver);
        self.next_gateway_discovery =
            Some(now + GATEWAY_DISCOVERY_POLL_INTERVAL);
    }

    fn pending_gateway_discovery_mut(
        &mut self,
    ) -> &mut Option<mpsc::Receiver<Option<Ipv4Addr>>> {
        self.pending_gateway_discovery
            .get_mut()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn drive_pmp_shutdown(&mut self, now: Instant, sends: &mut Vec<NatSend>) {
        let Some(awaiting) = &mut self.awaiting else {
            self.pmp_closed = true;
            return;
        };
        if !awaiting.deleting {
            awaiting.deleting = true;
            awaiting.deadline = now + NAT_PMP_DELETE_TIMEOUT;
            awaiting.last_sent = now;
            self.send_pmp_delete(now, sends);
        } else if now >= awaiting.deadline {
            self.awaiting = None;
            self.pmp_closed = true;
        } else if now.saturating_duration_since(awaiting.last_sent)
            >= NAT_PMP_DELETE_RETRY
        {
            awaiting.last_sent = now;
            self.send_pmp_delete(now, sends);
        }
    }

    fn send_pmp_mapping(&mut self, now: Instant, sends: &mut Vec<NatSend>) {
        let Some(gateway) = self.gateway else {
            return;
        };
        sends.push(NatSend {
            to: gateway,
            data: encode_request(
                self.bound_port,
                self.bound_port,
                NAT_PMP_LIFETIME_SECS,
            )
            .to_vec(),
        });
        self.awaiting = Some(AwaitingResponse {
            deadline: now + NAT_PMP_REQUEST_TIMEOUT,
            last_sent: now,
            deleting: false,
        });
    }

    fn send_pmp_delete(&self, _now: Instant, sends: &mut Vec<NatSend>) {
        let Some(gateway) = self.gateway else {
            return;
        };
        sends.push(NatSend {
            to: gateway,
            data: encode_request(self.bound_port, 0, 0).to_vec(),
        });
    }

    fn handle_pmp_response(
        &mut self,
        now: Instant,
        data: &[u8],
        from: SocketAddr,
    ) -> Option<()> {
        let gateway = self.gateway?;
        if from != gateway
            || data.len() != 16
            || data[0] != 0
            || data[1] != 128
        {
            return None;
        }
        let awaiting = self.awaiting.as_ref()?;
        if awaiting.deleting {
            if data[2..4] != [0, 0] {
                self.awaiting = None;
                self.pmp_closed = true;
                self.pmp_failures = self.pmp_failures.saturating_add(1);
                return Some(());
            }
            let result =
                parse_deletion_response(data, self.bound_port);
            if result.is_err() {
                return None;
            }
            self.awaiting = None;
            self.mapping = None;
            self.pmp_closed = true;
            return Some(());
        }
        let result =
            parse_mapping_response(data);
        let Ok((external_address, internal_port, external_port, lifetime)) =
            result
        else {
            if data[2..4] != [0, 0] {
                self.awaiting = None;
                self.pmp_failures = self.pmp_failures.saturating_add(1);
                self.last_pmp_failed = true;
                self.next_action = Some(now + NAT_PMP_RETRY_INTERVAL);
                return Some(());
            }
            return None;
        };
        if internal_port != self.bound_port {
            return None;
        }
        self.awaiting = None;
        self.last_pmp_failed = false;
        if lifetime == 0 {
            self.mapping = None;
            self.next_action = Some(now + NAT_PMP_RETRY_INTERVAL);
            return Some(());
        }
        let lifetime = Duration::from_secs(u64::from(lifetime));
        self.mapping = Some(ActiveMapping {
            external_address,
            external_port,
            lifetime_secs: lifetime.as_secs().min(u64::from(u32::MAX)) as u32,
            expires_at: now + lifetime,
        });
        let renew_after = (lifetime / 2).max(Duration::from_secs(1));
        self.next_action = Some(now + renew_after);
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bincore_crypto::Identity;

    fn config() -> NodeConfig {
        NodeConfig::new(
            Identity::from_seed([7u8; 32]),
            [9u8; 32],
            Ipv4Addr::new(10, 70, 0, 1),
        )
    }

    fn success(txid: &[u8], mapped: &str) -> Vec<u8> {
        let transaction_id: [u8; 12] = txid.try_into().unwrap();
        bincore_punch::encode_binding_success(
            transaction_id,
            mapped.parse().unwrap(),
        )
    }

    #[test]
    fn two_stun_probes_classify_endpoint_independent_mapping() {
        let now = Instant::now();
        let mut config = config();
        config.stun_servers = vec![
            "192.0.2.1:3478".parse().unwrap(),
            "198.51.100.2:3478".parse().unwrap(),
        ];
        let mut diagnostics = NatDiagnostics::new(&config, now);
        diagnostics.set_bound_port(51820, now);
        let sends = diagnostics.on_timer(now);
        assert_eq!(sends.len(), 2);
        let first_id = &sends[0].data[8..20];
        let second_id = &sends[1].data[8..20];
        assert!(diagnostics
            .handle_datagram(
                now + Duration::from_millis(20),
                &success(first_id, "203.0.113.9:41000"),
                sends[0].to,
            )
            .is_some());
        assert!(diagnostics
            .handle_datagram(
                now + Duration::from_millis(30),
                &success(second_id, "203.0.113.9:41000"),
                sends[1].to,
            )
            .is_some());
        let snapshot = diagnostics.snapshot(now + Duration::from_millis(30));
        assert_eq!(
            snapshot.mapping_behavior,
            NatMappingBehavior::EndpointIndependent
        );
        assert_eq!(snapshot.stun_servers[0].rtt_ms, Some(20));
        assert_eq!(snapshot.stun_servers[1].rtt_ms, Some(30));
    }

    #[test]
    fn nat_pmp_mapping_renews_and_is_removed_on_shutdown() {
        let now = Instant::now();
        let mut config = config();
        config.nat_pmp = true;
        config.nat_pmp_gateway = Some(Ipv4Addr::new(192, 0, 2, 1));
        let gateway = gateway_socket(Ipv4Addr::new(192, 0, 2, 1));
        let mut diagnostics = NatDiagnostics::new(&config, now);
        diagnostics.set_bound_port(51820, now);
        let sends = diagnostics.on_timer(now);
        assert_eq!(sends.len(), 1);
        assert_eq!(sends[0].to, gateway);
        assert_eq!(&sends[0].data[4..6], &51820u16.to_be_bytes());

        let mut response = [0u8; 16];
        response[1] = 128;
        response[4..8].copy_from_slice(&[198, 51, 100, 9]);
        response[8..10].copy_from_slice(&51820u16.to_be_bytes());
        response[10..12].copy_from_slice(&40000u16.to_be_bytes());
        response[12..16].copy_from_slice(&4u32.to_be_bytes());
        assert!(diagnostics
            .handle_datagram(now + Duration::from_millis(10), &response, gateway)
            .is_some());
        assert_eq!(
            diagnostics.external_mapping(),
            Some("198.51.100.9:40000".parse().unwrap())
        );
        assert_eq!(diagnostics.snapshot(now + Duration::from_secs(1)).pmp.state, NatPmpState::Active);

        let renewal =
            diagnostics.on_timer(now + Duration::from_millis(2_100));
        assert_eq!(renewal.len(), 1);
        assert_eq!(renewal[0].to, gateway);
        assert_eq!(
            diagnostics
                .snapshot(now + Duration::from_millis(2_100))
                .pmp
                .renewals,
            1
        );

        let delete = diagnostics.begin_shutdown(now + Duration::from_secs(3));
        assert_eq!(delete.len(), 1);
        assert_eq!(&delete[0].data[8..12], &0u32.to_be_bytes());
        response[3] = 0;
        response[8..10].copy_from_slice(&51820u16.to_be_bytes());
        response[10..12].fill(0);
        response[12..16].fill(0);
        diagnostics
            .handle_datagram(now + Duration::from_secs(4), &response, gateway)
            .unwrap();
        assert!(diagnostics.shutdown_complete(now + Duration::from_secs(4)));
        assert_eq!(
            diagnostics.snapshot(now + Duration::from_secs(4)).pmp.state,
            NatPmpState::Closed
        );
    }

    #[test]
    fn pending_gateway_discovery_is_polled_without_blocking() {
        let now = Instant::now();
        let mut config = config();
        config.nat_pmp = true;
        let mut diagnostics = NatDiagnostics::new(&config, now);
        diagnostics.set_bound_port(51820, now);
        let (sender, receiver) = mpsc::channel();
        *diagnostics.pending_gateway_discovery_mut() = Some(receiver);
        diagnostics.next_gateway_discovery =
            Some(now + GATEWAY_DISCOVERY_POLL_INTERVAL);

        assert!(diagnostics.on_timer(now).is_empty());
        assert!(diagnostics.gateway.is_none());

        let gateway = Ipv4Addr::new(192, 0, 2, 1);
        sender.send(Some(gateway)).unwrap();
        let later = now + GATEWAY_DISCOVERY_POLL_INTERVAL;
        let sends = diagnostics.on_timer(later);
        assert_eq!(diagnostics.gateway, Some(gateway_socket(gateway)));
        assert!(diagnostics.pending_gateway_discovery_mut().is_none());
        assert_eq!(sends.len(), 1);
        assert_eq!(sends[0].to, gateway_socket(gateway));
        assert_eq!(&sends[0].data[4..6], &51820u16.to_be_bytes());
    }
}
