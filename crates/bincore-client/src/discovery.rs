use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use bincore_crypto::Identity;
use bincore_proto::NodeId;
use bincore_punch::{
    encode_binding_request, parse_binding_success, Candidate, CandidateKind,
    PunchInitiator, PunchOutcome, STUN_MAGIC_COOKIE,
};
use bincore_signal::{
    PeerRecord, SignalMessage, SignedPeerRecord, MAX_PEERS_PER_PAGE, SIGNAL_MAGIC,
};
use rand::RngCore;

use crate::config::{
    DiscoveryConfig, NodeConfig, RendezvousEndpoint, RendezvousTransport,
};

const MAX_REGISTER_ATTEMPTS: u32 = 3;
const MAX_LIST_ATTEMPTS: u32 = 4;
const MAX_LIST_PAGES: u16 = 64;
const MAX_PUNCH_CANDIDATES: usize = 32;
const RTT_EWMA_ALPHA: f64 = 0.25;
const SWITCH_HYSTERESIS_MS: f64 = 25.0;
const SWITCH_COOLDOWN: Duration = Duration::from_secs(3);
const FAILURE_MEMORY: Duration = Duration::from_secs(10);
const FAILURE_PENALTY_MS: f64 = 400.0;
const RECENT_FAILURE_PENALTY_MS: f64 = 5_000.0;
const REGION_PENALTY_MS: f64 = 300.0;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoverySend {
    pub target: RendezvousEndpoint,
    pub data: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoveryEffect {
    EnsureRelay {
        peer: NodeId,
        server: RendezvousEndpoint,
    },
    DirectReachable { peer: NodeId, addr: SocketAddr },
    ServerUnavailable { server: RendezvousEndpoint },
}

#[derive(Clone, Debug, Default)]
pub struct DiscoveryOutput {
    pub sends: Vec<DiscoverySend>,
    pub effects: Vec<DiscoveryEffect>,
}

struct StunAttempt {
    transaction_id: [u8; 12],
    started: Instant,
    deadline: Instant,
    last_sent: Instant,
}

struct PendingRegister {
    record: SignedPeerRecord,
    started: Instant,
    last_sent: Instant,
    attempts: u32,
}

struct PendingList {
    after: Option<NodeId>,
    seen_cursors: Vec<NodeId>,
    pages: u16,
    last_sent: Instant,
    deadline: Instant,
    attempts: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RendezvousServerSnapshot {
    pub endpoint: RendezvousEndpoint,
    pub region: Option<String>,
    pub rtt_ms: Option<u64>,
    pub failures: u32,
    pub active: bool,
}

#[derive(Clone, Debug)]
struct ServerHealth {
    endpoint: RendezvousEndpoint,
    region: Option<String>,
    rtt_ms: Option<f64>,
    failures: u32,
    last_failure: Option<Instant>,
}

impl ServerHealth {
    fn new(
        endpoint: RendezvousEndpoint,
        region: Option<String>,
    ) -> Self {
        Self {
            endpoint,
            region,
            rtt_ms: None,
            failures: 0,
            last_failure: None,
        }
    }

    fn base_rtt_ms(&self) -> f64 {
        self.rtt_ms.unwrap_or(match self.endpoint.transport {
            RendezvousTransport::Udp => 80.0,
            RendezvousTransport::Tls => 120.0,
            RendezvousTransport::Wss => 140.0,
            RendezvousTransport::Poll => 160.0,
        })
    }
}

/// 协调服务器发现状态机。它只产生网络动作与“连接/打洞成功”效果，不直接
/// 持有 socket，因此可以在客户端单一 UDP 事件循环中无阻塞运行。
pub struct DiscoveryState {
    servers: Vec<RendezvousEndpoint>,
    health: Vec<ServerHealth>,
    preferred_regions: Vec<String>,
    active_server: usize,
    failovers: u64,
    switches: u64,
    last_switch: Option<Instant>,
    identity: Identity,
    network_id: [u8; 16],
    local_id: NodeId,
    config: DiscoveryConfig,
    p2p: bool,
    advertised_addrs: Vec<SocketAddr>,
    external_mapping: Option<SocketAddr>,
    seq: u64,
    next_cycle: Option<Instant>,
    stun: Option<StunAttempt>,
    pending_register: Option<PendingRegister>,
    next_refresh: Option<Instant>,
    pending_list: Option<PendingList>,
    next_list: Option<Instant>,
    peers: HashMap<NodeId, SignedPeerRecord>,
    punches: HashMap<NodeId, PunchInitiator>,
}

impl DiscoveryState {
    pub fn new(config: &NodeConfig, now: Instant) -> Self {
        let servers = config.rendezvous_candidates();
        let health = servers
            .iter()
            .map(|endpoint| {
                let region = config
                    .rendezvous_regions
                    .iter()
                    .find(|(address, _)| *address == endpoint.address)
                    .map(|(_, region)| region.to_ascii_lowercase());
                ServerHealth::new(*endpoint, region)
            })
            .collect();
        let preferred_regions = config
            .preferred_regions
            .iter()
            .map(|region| region.to_ascii_lowercase())
            .collect();
        Self {
            active_server: 0,
            servers,
            health,
            preferred_regions,
            failovers: 0,
            switches: 0,
            last_switch: None,
            identity: config.identity.clone(),
            network_id: config.network_id(),
            local_id: config.identity.node_id(),
            config: config.discovery,
            p2p: config.p2p,
            advertised_addrs: config.advertised_addrs.clone(),
            external_mapping: None,
            seq: 0,
            next_cycle: None,
            stun: None,
            pending_register: None,
            next_refresh: None,
            pending_list: None,
            next_list: None,
            peers: HashMap::new(),
            punches: HashMap::new(),
        }
        .with_initial_cycle(now)
    }

    pub fn enabled(&self) -> bool {
        !self.servers.is_empty()
    }

    pub fn active_server(&self) -> Option<RendezvousEndpoint> {
        self.servers.get(self.active_server).copied()
    }

    pub fn failovers(&self) -> u64 {
        self.failovers
    }

    pub fn switches(&self) -> u64 {
        self.switches
    }

    pub fn server_snapshots(&self) -> Vec<RendezvousServerSnapshot> {
        self.health
            .iter()
            .enumerate()
            .map(|(index, health)| RendezvousServerSnapshot {
                endpoint: health.endpoint,
                region: health.region.clone(),
                rtt_ms: health.rtt_ms.map(|rtt| rtt.round() as u64),
                failures: health.failures,
                active: index == self.active_server,
            })
            .collect()
    }

    pub fn active_rtt_ms(&self) -> Option<u64> {
        self.health
            .get(self.active_server)
            .and_then(|health| health.rtt_ms)
            .map(|rtt| rtt.round() as u64)
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    pub fn known_peer_ids(&self) -> Vec<NodeId> {
        self.peers.keys().copied().collect()
    }

    pub fn signed_records(&self) -> Vec<SignedPeerRecord> {
        self.peers.values().cloned().collect()
    }

    pub fn active_punch_count(&self) -> usize {
        self.punches.len()
    }

    pub fn set_external_mapping(
        &mut self,
        mapped: Option<SocketAddr>,
        now: Instant,
    ) {
        if self.external_mapping == mapped {
            return;
        }
        self.external_mapping = mapped;
        if self.active_server().is_some() {
            self.next_cycle.get_or_insert(now);
        }
    }

    fn with_initial_cycle(mut self, now: Instant) -> Self {
        if !self.servers.is_empty() {
            self.next_cycle = Some(now);
        }
        self
    }

    fn server_score(&self, index: usize, now: Instant) -> f64 {
        let health = &self.health[index];
        let mut score = health.base_rtt_ms()
            + FAILURE_PENALTY_MS * f64::from(health.failures.min(8));
        if health.last_failure.is_some_and(|failed| {
            now.saturating_duration_since(failed) < FAILURE_MEMORY
        }) {
            score += RECENT_FAILURE_PENALTY_MS;
        }
        if !self.preferred_regions.is_empty() {
            match health.region.as_deref() {
                Some(region) => {
                    if let Some(position) = self
                        .preferred_regions
                        .iter()
                        .position(|preferred| preferred == region)
                    {
                        score += position as f64 * 10.0;
                    } else {
                        score += REGION_PENALTY_MS
                            + self.preferred_regions.len() as f64 * 10.0;
                    }
                }
                None => {
                    score += REGION_PENALTY_MS / 2.0;
                }
            }
        }
        score
    }

    fn record_success(
        &mut self,
        server: RendezvousEndpoint,
        sample: Duration,
        now: Instant,
    ) {
        let sample_ms = (sample.as_secs_f64() * 1_000.0)
            .clamp(0.1, 60_000.0);
        if let Some(health) = self
            .health
            .iter_mut()
            .find(|health| health.endpoint == server)
        {
            health.rtt_ms = Some(match health.rtt_ms {
                Some(previous) => {
                    previous * (1.0 - RTT_EWMA_ALPHA)
                        + sample_ms * RTT_EWMA_ALPHA
                }
                None => sample_ms,
            });
            health.failures = 0;
            health.last_failure = None;
            let _ = now;
        }
    }

    fn record_failure(
        &mut self,
        server: RendezvousEndpoint,
        now: Instant,
    ) {
        if let Some(health) = self
            .health
            .iter_mut()
            .find(|health| health.endpoint == server)
        {
            health.failures = health.failures.saturating_add(1).min(16);
            health.last_failure = Some(now);
        }
    }

    fn best_server(
        &self,
        exclude: Option<usize>,
        now: Instant,
    ) -> Option<usize> {
        (0..self.servers.len())
            .filter(|index| Some(*index) != exclude)
            .min_by(|left, right| {
                self.server_score(*left, now)
                    .total_cmp(&self.server_score(*right, now))
                    .then_with(|| left.cmp(right))
            })
    }

    fn switch_to(
        &mut self,
        index: usize,
        now: Instant,
        failover: bool,
    ) -> Option<RendezvousEndpoint> {
        if index == self.active_server || index >= self.servers.len() {
            return None;
        }
        let previous = self.servers[self.active_server];
        self.active_server = index;
        if failover {
            self.failovers = self.failovers.saturating_add(1);
        } else {
            self.switches = self.switches.saturating_add(1);
        }
        self.last_switch = Some(now);
        self.stun = None;
        self.pending_register = None;
        self.pending_list = None;
        self.next_refresh = None;
        self.next_list = None;
        self.next_cycle = Some(now);
        Some(previous)
    }

    fn failover_active(
        &mut self,
        now: Instant,
        failed: RendezvousEndpoint,
        count_failure: bool,
    ) -> Option<RendezvousEndpoint> {
        if count_failure {
            self.record_failure(failed, now);
        }
        if self.servers.len() <= 1
            || self.active_server() != Some(failed)
        {
            return None;
        }
        let target = self.best_server(Some(self.active_server), now)?;
        self.switch_to(target, now, true)
    }

    fn consider_switch(&mut self, now: Instant) -> bool {
        if self.servers.len() <= 1
            || self.last_switch.is_some_and(|switched| {
                now.saturating_duration_since(switched) < SWITCH_COOLDOWN
            })
        {
            return false;
        }
        let Some(target) = self.best_server(None, now) else {
            return false;
        };
        if target == self.active_server {
            return false;
        }
        let current_score = self.server_score(self.active_server, now);
        let target_score = self.server_score(target, now);
        if target_score + SWITCH_HYSTERESIS_MS < current_score {
            self.switch_to(target, now, false).is_some()
        } else {
            false
        }
    }

    pub fn on_relay_connected(
        &mut self,
        now: Instant,
        server: RendezvousEndpoint,
        handshake: Duration,
    ) {
        self.record_success(server, handshake, now);
    }

    pub fn on_relay_failed(
        &mut self,
        now: Instant,
        server: RendezvousEndpoint,
    ) -> DiscoveryOutput {
        self.record_failure(server, now);
        let mut output = DiscoveryOutput::default();
        if let Some(previous) =
            self.failover_active(now, server, false)
        {
            output
                .effects
                .push(DiscoveryEffect::ServerUnavailable {
                    server: previous,
                });
        }
        output
    }

    pub fn on_timer(&mut self, now: Instant) -> DiscoveryOutput {
        let mut output = DiscoveryOutput::default();
        if self.stun.is_none()
            && self.pending_register.is_none()
            && self.pending_list.is_none()
        {
            self.consider_switch(now);
        }
        let Some(server) = self.active_server() else {
            return DiscoveryOutput::default();
        };

        let refresh_due = self.next_refresh.is_some_and(|at| now >= at);
        if refresh_due
            && self.stun.is_none()
            && self.pending_register.is_none()
            && self.pending_list.is_none()
        {
            self.next_refresh = None;
            self.next_cycle = Some(now);
        }
        let cycle_due = self.next_cycle.is_some_and(|at| now >= at);
        if cycle_due && self.stun.is_none() && self.pending_register.is_none() {
            self.next_cycle = None;
            match server.transport {
                RendezvousTransport::Udp => {
                    self.start_stun(now, server.address, &mut output)
                }
                RendezvousTransport::Tls
                | RendezvousTransport::Wss
                | RendezvousTransport::Poll => {
                    self.begin_registration(now, None, &mut output)
                }
            }
        }

        let stun_timed_out = self
            .stun
            .as_ref()
            .is_some_and(|attempt| now >= attempt.deadline);
        if stun_timed_out {
            self.stun = None;
            if let Some(server) =
                self.failover_active(now, server, true)
            {
                output
                    .effects
                    .push(DiscoveryEffect::ServerUnavailable { server });
                self.drive_punches(now, &mut output);
                return output;
            }
            self.begin_registration(now, None, &mut output);
        } else if let Some(attempt) = self.stun.as_mut() {
            if now.saturating_duration_since(attempt.last_sent)
                >= self.config.stun_retry_interval
            {
                attempt.last_sent = now;
                output.sends.push(DiscoverySend {
                    target: server,
                    data: encode_binding_request(attempt.transaction_id).to_vec(),
                });
            }
        }

        let register_action = self.pending_register.as_ref().and_then(|pending| {
            if now.saturating_duration_since(pending.last_sent)
                < self.config.request_retry_interval
            {
                None
            } else if pending.attempts >= MAX_REGISTER_ATTEMPTS {
                Some(None)
            } else {
                Some(Some(SignalMessage::Register(pending.record.clone()).encode()))
            }
        });
        match register_action {
            Some(Some(message)) => {
                if let Some(pending) = self.pending_register.as_mut() {
                    pending.last_sent = now;
                    pending.attempts = pending.attempts.saturating_add(1);
                }
                output.sends.push(DiscoverySend {
                    target: server,
                    data: message,
                });
            }
            Some(None) => {
                self.pending_register = None;
                if let Some(server) =
                    self.failover_active(now, server, true)
                {
                    output
                        .effects
                        .push(DiscoveryEffect::ServerUnavailable { server });
                    self.drive_punches(now, &mut output);
                    return output;
                }
                self.next_cycle = Some(now + self.config.retry_interval);
            }
            None => {}
        }

        if self.pending_list.is_none()
            && self.next_list.is_some_and(|at| now >= at)
        {
            self.next_list = None;
            self.start_list_page(now, None, Vec::new(), 1, &mut output);
        }
        self.drive_pending_list(now, &mut output);
        self.drive_punches(now, &mut output);
        output
    }

    /// 处理来自协调服务器的 STUN/信令响应。返回 `Some` 表示该数据报属于
    /// 发现协议并已被消费；无效消息只会被忽略。
    pub fn handle_datagram(
        &mut self,
        now: Instant,
        data: &[u8],
        from: SocketAddr,
        transport: RendezvousTransport,
    ) -> Option<DiscoveryOutput> {
        let server = self.active_server()?;
        if from != server.address || transport != server.transport {
            return None;
        }
        if data.starts_with(&SIGNAL_MAGIC) {
            let mut output = DiscoveryOutput::default();
            if let Ok(message) = SignalMessage::decode(data) {
                self.handle_signal(now, message, &mut output);
            }
            return Some(output);
        }
        if transport == RendezvousTransport::Udp
            && looks_like_stun_success(data)
        {
            let mut output = DiscoveryOutput::default();
            let Some((transaction_id, started)) = self
                .stun
                .as_ref()
                .map(|attempt| (attempt.transaction_id, attempt.started))
            else {
                return Some(output);
            };
            if let Ok(mapped) =
                parse_binding_success(data, &transaction_id)
            {
                self.stun = None;
                self.record_success(
                    server,
                    now.saturating_duration_since(started),
                    now,
                );
                self.begin_registration(now, Some(mapped), &mut output);
            }
            return Some(output);
        }
        None
    }

    /// 公开的 `BCPR` ACK 分派入口；合法 ACK 只会匹配一个随机 nonce。
    pub fn handle_punch_datagram(
        &mut self,
        now: Instant,
        data: &[u8],
        from: SocketAddr,
    ) -> DiscoveryOutput {
        let mut output = DiscoveryOutput::default();
        let matched = self
            .punches
            .iter_mut()
            .find_map(|(peer, punch)| {
                punch
                    .handle_datagram(now, data, from)
                    .map(|result| (*peer, result))
            });
        if let Some((peer, result)) = matched {
            self.punches.remove(&peer);
            output.effects.push(DiscoveryEffect::DirectReachable {
                peer,
                addr: result.peer_addr,
            });
        }
        output
    }

    fn start_stun(
        &mut self,
        now: Instant,
        server: SocketAddr,
        output: &mut DiscoveryOutput,
    ) {
        let mut transaction_id = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut transaction_id);
        let request = encode_binding_request(transaction_id);
        self.stun = Some(StunAttempt {
            transaction_id,
            started: now,
            deadline: now + self.config.stun_timeout,
            last_sent: now,
        });
        output.sends.push(DiscoverySend {
            target: RendezvousEndpoint::udp(server),
            data: request.to_vec(),
        });
    }

    fn begin_registration(
        &mut self,
        now: Instant,
        mapped: Option<SocketAddr>,
        output: &mut DiscoveryOutput,
    ) {
        let Some(server) = self.active_server() else {
            return;
        };
        self.seq = self.seq.wrapping_add(1).max(1);
        let mut candidates = Vec::new();
        let mut push = |candidate: Candidate| {
            if candidates.len() < MAX_PUNCH_CANDIDATES
                && !candidates.contains(&candidate)
            {
                candidates.push(candidate);
            }
        };
        if self.config.record_ttl_secs == 0 {
            self.next_cycle = Some(now + self.config.retry_interval);
            return;
        }
        if self.p2p {
            for addr in &self.advertised_addrs {
                push(Candidate::new(CandidateKind::Host, *addr));
            }
            if let Some(mapped) = mapped {
                push(Candidate::new(CandidateKind::ServerReflexive, mapped));
            }
            if let Some(mapped) = self.external_mapping {
                push(Candidate::new(CandidateKind::ServerReflexive, mapped));
            }
        }
        push(Candidate::new(CandidateKind::Relay, server.address));
        let Some(record) = self.peer_record(candidates) else {
            self.next_cycle = Some(now + self.config.retry_interval);
            return;
        };
        let Ok(signed) = record.sign(&self.identity) else {
            self.next_cycle = Some(now + self.config.retry_interval);
            return;
        };
        let message = SignalMessage::Register(signed.clone()).encode();
        self.pending_register = Some(PendingRegister {
            record: signed,
            started: now,
            last_sent: now,
            attempts: 1,
        });
        output.sends.push(DiscoverySend {
            target: server,
            data: message,
        });
    }

    fn peer_record(&self, candidates: Vec<Candidate>) -> Option<PeerRecord> {
        Some(PeerRecord {
            network_id: self.network_id,
            node_id: self.local_id,
            ed25519_public: self.identity.ed25519_public(),
            seq: self.seq,
            ttl_secs: self.config.record_ttl_secs,
            candidates,
        })
    }

    fn handle_signal(
        &mut self,
        now: Instant,
        message: SignalMessage,
        output: &mut DiscoveryOutput,
    ) {
        match message {
            SignalMessage::RegisterAck { accepted } => {
                let Some(pending) = self.pending_register.take()
                else {
                    return;
                };
                if accepted {
                    if let Some(server) = self.active_server() {
                        self.record_success(
                            server,
                            now.saturating_duration_since(pending.started),
                            now,
                        );
                    }
                    self.next_refresh =
                        Some(now + self.config.refresh_interval);
                    self.start_list_page(now, None, Vec::new(), 1, output);
                } else {
                    let Some(server) = self.active_server() else {
                        return;
                    };
                    if self
                        .failover_active(now, server, true)
                        .is_none()
                    {
                        self.next_cycle =
                            Some(now + self.config.retry_interval);
                    }
                }
            }
            SignalMessage::ListPeersResponse { records, next } => {
                self.handle_list_response(now, records, next, output);
            }
            _ => {}
        }
    }

    fn start_list_page(
        &mut self,
        now: Instant,
        after: Option<NodeId>,
        mut seen_cursors: Vec<NodeId>,
        pages: u16,
        output: &mut DiscoveryOutput,
    ) {
        let Some(server) = self.active_server() else {
            return;
        };
        if let Some(cursor) = after {
            seen_cursors.push(cursor);
        }
        let limit = self
            .config
            .list_page_size
            .clamp(1, MAX_PEERS_PER_PAGE as u16);
        let message = SignalMessage::ListPeers {
            network_id: self.network_id,
            after,
            limit,
        }
        .encode();
        self.pending_list = Some(PendingList {
            after,
            seen_cursors,
            pages,
            last_sent: now,
            deadline: now + self.config.request_timeout,
            attempts: 1,
        });
        output.sends.push(DiscoverySend {
            target: server,
            data: message,
        });
    }

    fn handle_list_response(
        &mut self,
        now: Instant,
        records: Vec<SignedPeerRecord>,
        next: Option<NodeId>,
        output: &mut DiscoveryOutput,
    ) {
        let Some(pending) = self.pending_list.as_ref() else {
            return;
        };
        if now >= pending.deadline {
            self.pending_list = None;
            self.next_list = Some(now + self.config.retry_interval);
            return;
        }
        let cursor_is_valid = match next {
            None => true,
            Some(cursor) => {
                pending.after.is_none_or(|previous| cursor > previous)
                    && !pending.seen_cursors.contains(&cursor)
                    && pending.pages < MAX_LIST_PAGES
            }
        };
        if !cursor_is_valid {
            self.pending_list = None;
            self.next_list = Some(now + self.config.retry_interval);
            return;
        }

        for record in records {
            self.accept_peer(record, now, output);
        }

        match next {
            Some(cursor) => {
                let (seen, pages) = self
                    .pending_list
                    .as_ref()
                    .map(|pending| {
                        (pending.seen_cursors.clone(), pending.pages + 1)
                    })
                    .unwrap_or_default();
                self.start_list_page(
                    now,
                    Some(cursor),
                    seen,
                    pages,
                    output,
                );
            }
            None => {
                self.pending_list = None;
                self.next_list = Some(now + self.config.refresh_interval);
            }
        }
    }

    fn accept_peer(
        &mut self,
        signed: SignedPeerRecord,
        now: Instant,
        output: &mut DiscoveryOutput,
    ) {
        if signed.verify().is_err()
            || signed.record.network_id != self.network_id
            || signed.record.node_id == self.local_id
            || signed.record.ttl_secs == 0
        {
            return;
        }
        if let Some(existing) = self.peers.get(&signed.record.node_id) {
            if signed.record.seq < existing.record.seq
                || (signed.record.seq == existing.record.seq
                    && existing != &signed)
            {
                return;
            }
        } else if self.peers.len() >= self.config.max_peers {
            return;
        }
        let node_id = signed.record.node_id;
        let has_relay = !self.p2p
            || signed
                .record
                .candidates
                .iter()
                .any(|candidate| candidate.kind == CandidateKind::Relay);
        let mut direct_candidates = Vec::new();
        if self.p2p {
            for candidate in &signed.record.candidates {
                if matches!(
                    candidate.kind,
                    CandidateKind::Host
                        | CandidateKind::ServerReflexive
                        | CandidateKind::PeerReflexive
                ) && direct_candidates.len() < MAX_PUNCH_CANDIDATES
                    && !direct_candidates.contains(&candidate.addr)
                {
                    direct_candidates.push(candidate.addr);
                }
            }
        }
        self.peers.insert(node_id, signed);
        if has_relay {
            if let Some(server) = self.active_server() {
                output.effects.push(DiscoveryEffect::EnsureRelay {
                    peer: node_id,
                    server,
                });
            }
        }
        if !direct_candidates.is_empty() && !self.punches.contains_key(&node_id)
        {
            if let Ok(mut punch) =
                PunchInitiator::new(&direct_candidates, now, self.config.punch)
            {
                let tick = punch.on_timer(now);
                output.sends.extend(tick.sends.into_iter().map(
                    |(to, data)| DiscoverySend {
                        target: RendezvousEndpoint::udp(to),
                        data,
                    },
                ));
                self.punches.insert(node_id, punch);
            }
        }
    }

    fn drive_pending_list(
        &mut self,
        now: Instant,
        output: &mut DiscoveryOutput,
    ) {
        let Some(server) = self.active_server() else {
            return;
        };
        let action = self.pending_list.as_ref().and_then(|pending| {
            if now >= pending.deadline {
                Some(None)
            } else if now.saturating_duration_since(pending.last_sent)
                >= self.config.request_retry_interval
            {
                if pending.attempts >= MAX_LIST_ATTEMPTS {
                    Some(None)
                } else {
                    Some(Some(SignalMessage::ListPeers {
                        network_id: self.network_id,
                        after: pending.after,
                        limit: self
                            .config
                            .list_page_size
                            .clamp(1, MAX_PEERS_PER_PAGE as u16),
                    }
                    .encode()))
                }
            } else {
                None
            }
        });
        match action {
            Some(Some(message)) => {
                if let Some(pending) = self.pending_list.as_mut() {
                    pending.last_sent = now;
                    pending.attempts = pending.attempts.saturating_add(1);
                }
                output.sends.push(DiscoverySend {
                    target: server,
                    data: message,
                });
            }
            Some(None) => {
                self.pending_list = None;
                if let Some(server) =
                    self.failover_active(now, server, true)
                {
                    output
                        .effects
                        .push(DiscoveryEffect::ServerUnavailable { server });
                } else {
                    self.next_list = Some(now + self.config.retry_interval);
                }
            }
            None => {}
        }
    }

    fn drive_punches(
        &mut self,
        now: Instant,
        output: &mut DiscoveryOutput,
    ) {
        let ids: Vec<NodeId> = self.punches.keys().copied().collect();
        for node_id in ids {
            let Some(punch) = self.punches.get_mut(&node_id) else {
                continue;
            };
            let tick = punch.on_timer(now);
            output.sends.extend(
                tick.sends
                    .into_iter()
                    .map(|(to, data)| DiscoverySend {
                        target: RendezvousEndpoint::udp(to),
                        data,
                    }),
            );
            match tick.outcome {
                Some(PunchOutcome::Established(result)) => {
                    self.punches.remove(&node_id);
                    output.effects.push(DiscoveryEffect::DirectReachable {
                        peer: node_id,
                        addr: result.peer_addr,
                    });
                }
                Some(PunchOutcome::TimedOut { .. }) => {
                    self.punches.remove(&node_id);
                }
                None => {}
            }
        }
    }
}

fn looks_like_stun_success(data: &[u8]) -> bool {
    data.len() >= 20
        && data[0] == 0x01
        && data[1] == 0x01
        && u32::from_be_bytes([data[4], data[5], data[6], data[7]])
            == STUN_MAGIC_COOKIE
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    use bincore_crypto::Identity;
    use bincore_punch::{
        encode_binding_success, parse_binding_request,
    };

    fn config() -> NodeConfig {
        let mut config = NodeConfig::new(
            Identity::from_seed([77u8; 32]),
            [88u8; 32],
            Ipv4Addr::new(10, 144, 0, 2),
        );
        config.rendezvous =
            Some("203.0.113.1:51820".parse().unwrap());
        config.rendezvous_servers =
            vec!["203.0.113.2:51820".parse().unwrap()];
        config
    }

    #[test]
    fn lower_measured_rtt_switches_only_after_hysteresis() {
        let now = Instant::now();
        let config = config();
        let first = RendezvousEndpoint::udp(config.rendezvous.unwrap());
        let second = RendezvousEndpoint::udp(
            config.rendezvous_servers[0],
        );

        let mut tiny_difference = DiscoveryState::new(&config, now);
        tiny_difference.on_relay_connected(
            now,
            first,
            Duration::from_millis(20),
        );
        tiny_difference.on_relay_connected(
            now,
            second,
            Duration::from_millis(10),
        );
        tiny_difference.on_timer(now + Duration::from_secs(1));
        assert_eq!(tiny_difference.active_server(), Some(first));
        assert_eq!(tiny_difference.switches(), 0);

        let mut clear_difference = DiscoveryState::new(&config, now);
        clear_difference.on_relay_connected(
            now,
            first,
            Duration::from_millis(90),
        );
        clear_difference.on_relay_connected(
            now,
            second,
            Duration::from_millis(15),
        );
        clear_difference.on_timer(now + Duration::from_secs(1));
        assert_eq!(clear_difference.active_server(), Some(second));
        assert_eq!(clear_difference.switches(), 1);
        assert_eq!(clear_difference.active_rtt_ms(), Some(15));
    }

    #[test]
    fn preferred_region_breaks_an_rtt_tie() {
        let now = Instant::now();
        let mut config = config();
        let west = config.rendezvous.unwrap();
        let east = config.rendezvous_servers[0];
        config.rendezvous_regions = vec![
            (west, "us-west".to_string()),
            (east, "cn-east".to_string()),
        ];
        config.preferred_regions = vec!["cn-east".to_string()];
        let mut state = DiscoveryState::new(&config, now);
        state.on_relay_connected(
            now,
            RendezvousEndpoint::udp(west),
            Duration::from_millis(18),
        );
        state.on_relay_connected(
            now,
            RendezvousEndpoint::udp(east),
            Duration::from_millis(18),
        );
        state.on_timer(now + Duration::from_secs(1));
        assert_eq!(
            state.active_server(),
            Some(RendezvousEndpoint::udp(east))
        );
        let snapshots = state.server_snapshots();
        assert_eq!(snapshots[1].region.as_deref(), Some("cn-east"));
        assert!(snapshots[1].active);
    }

    #[test]
    fn failed_active_server_immediately_uses_best_healthy_backup() {
        let now = Instant::now();
        let config = config();
        let first = RendezvousEndpoint::udp(config.rendezvous.unwrap());
        let second = RendezvousEndpoint::udp(
            config.rendezvous_servers[0],
        );
        let mut state = DiscoveryState::new(&config, now);
        state.on_relay_connected(
            now,
            second,
            Duration::from_millis(12),
        );
        let output = state.on_relay_failed(now, first);
        assert_eq!(state.active_server(), Some(second));
        assert_eq!(state.failovers(), 1);
        assert_eq!(
            output.effects,
            vec![DiscoveryEffect::ServerUnavailable {
                server: first
            }]
        );
        assert_eq!(state.server_snapshots()[0].failures, 1);
    }

    #[test]
    fn stun_response_records_rtt_before_registration() {
        let now = Instant::now();
        let config = config();
        let server = config.rendezvous.unwrap();
        let mut state = DiscoveryState::new(&config, now);
        let output = state.on_timer(now);
        let transaction_id =
            parse_binding_request(&output.sends[0].data).unwrap();
        let mapped: SocketAddr = "198.51.100.20:40000".parse().unwrap();
        let response = encode_binding_success(transaction_id, mapped);
        let later = now + Duration::from_millis(27);
        state
            .handle_datagram(
                later,
                &response,
                server,
                RendezvousTransport::Udp,
            )
            .unwrap();
        assert_eq!(state.active_rtt_ms(), Some(27));
    }

    #[test]
    fn wss_candidates_are_added_after_raw_tls_relays() {
        let mut config = config();
        config.tls_relay.servers =
            vec!["203.0.113.3:443".parse().unwrap()];
        config.wss_relay.servers =
            vec!["203.0.113.4:443".parse().unwrap()];
        let candidates = config.rendezvous_candidates();
        assert!(candidates.contains(&RendezvousEndpoint::tls(
            "203.0.113.3:443".parse().unwrap()
        )));
        assert!(candidates.contains(&RendezvousEndpoint::wss(
            "203.0.113.4:443".parse().unwrap()
        )));
    }
}
