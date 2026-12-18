use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bincore_proto::NodeId;
use bincore_traffic::{
    kbps_to_bytes_per_sec, TokenBucket, MAX_RATE_KBPS,
};

/// 中继单包可能达到 TLS 帧上限（256 KiB），令牌桶容量至少覆盖一个完整帧。
pub const MIN_RELAY_BURST_BYTES: u64 = 256 * 1024;
const MAX_TRACKED_SOURCES: usize = 4_096;
const MAX_TRACKED_NETWORKS: usize = 4_096;
const SOURCE_IDLE: Duration = Duration::from_secs(120);
const MAX_QUEUED_PACKETS: usize = 512;
const MAX_QUEUED_BYTES: usize = 2 * 1024 * 1024;
const MAX_QUEUE_DELAY: Duration = Duration::from_secs(2);

pub type RelayJob = Box<dyn FnOnce() -> bool + Send + 'static>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayTrafficPolicy {
    pub rate_limit_kbps: u64,
    pub rate_limit_per_node_kbps: u64,
    pub rate_limit_per_network_kbps: u64,
    pub queue_enabled: bool,
}

impl RelayTrafficPolicy {
    pub fn validate(&self) -> Result<(), String> {
        for (name, value) in [
            ("global", self.rate_limit_kbps),
            ("per-node", self.rate_limit_per_node_kbps),
            ("per-network", self.rate_limit_per_network_kbps),
        ] {
            if value > MAX_RATE_KBPS {
                return Err(format!(
                    "{name} relay rate limit must be in 0..={MAX_RATE_KBPS}"
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelaySourceTrafficSnapshot {
    pub node_id: NodeId,
    pub rate_limit_kbps: u64,
    pub forwarded_packets: u64,
    pub forwarded_bytes: u64,
    pub rate_limited_packets: u64,
    pub rate_limited_bytes: u64,
    pub deferred_packets: u64,
    pub deferred_bytes: u64,
    pub expired_packets: u64,
    pub expired_bytes: u64,
    pub queued_packets: usize,
    pub queued_bytes: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayNetworkTrafficSnapshot {
    pub network_id: [u8; 16],
    pub rate_limit_kbps: u64,
    pub forwarded_packets: u64,
    pub forwarded_bytes: u64,
    pub rate_limited_packets: u64,
    pub rate_limited_bytes: u64,
    pub deferred_packets: u64,
    pub deferred_bytes: u64,
    pub expired_packets: u64,
    pub expired_bytes: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayTrafficSnapshot {
    pub forwarded_packets: u64,
    pub forwarded_bytes: u64,
    pub rate_limited_packets: u64,
    pub rate_limited_bytes: u64,
    pub deferred_packets: u64,
    pub deferred_bytes: u64,
    pub expired_packets: u64,
    pub expired_bytes: u64,
    pub queued_packets: usize,
    pub queued_bytes: usize,
    pub rate_limit_kbps: u64,
    pub rate_limit_per_node_kbps: u64,
    pub rate_limit_per_network_kbps: u64,
    pub queue_enabled: bool,
    pub policy_revision: u64,
    pub sources: Vec<RelaySourceTrafficSnapshot>,
    pub networks: Vec<RelayNetworkTrafficSnapshot>,
}

pub enum RelaySubmit {
    /// 令牌充足；调用方应立即执行任务并按其返回值处理转发结果。
    Ready(RelayJob),
    /// 任务已进入有界队列，由周期驱动执行。
    Queued,
    /// 禁用队列且令牌不足，或整形队列已满/超过排队时限。
    Rejected,
}

pub enum RelayImmediateSubmit {
    /// 令牌已扣减，调用方可直接发送，无需构造异步任务。
    Ready,
    /// 当前无法立即发送且允许排队，调用方应创建任务并调用 `submit_at`。
    Queue,
    /// 禁用队列且令牌不足，或队列已满；拒绝统计已累计。
    Rejected,
}

struct QueuedJob {
    network: Option<[u8; 16]>,
    bytes: usize,
    enqueued_at: Instant,
    job: RelayJob,
}

#[derive(Default)]
struct ScopeCounters {
    forwarded_packets: u64,
    forwarded_bytes: u64,
    rate_limited_packets: u64,
    rate_limited_bytes: u64,
    deferred_packets: u64,
    deferred_bytes: u64,
    expired_packets: u64,
    expired_bytes: u64,
}

impl ScopeCounters {
    fn forwarded(&mut self, bytes: usize) {
        self.forwarded_packets = self.forwarded_packets.saturating_add(1);
        self.forwarded_bytes =
            self.forwarded_bytes.saturating_add(bytes_u64(bytes));
    }

    fn rate_limited(&mut self, bytes: usize) {
        self.rate_limited_packets =
            self.rate_limited_packets.saturating_add(1);
        self.rate_limited_bytes =
            self.rate_limited_bytes.saturating_add(bytes_u64(bytes));
    }

    fn deferred(&mut self, bytes: usize) {
        self.deferred_packets = self.deferred_packets.saturating_add(1);
        self.deferred_bytes =
            self.deferred_bytes.saturating_add(bytes_u64(bytes));
    }

    fn expired(&mut self, bytes: usize) {
        self.expired_packets = self.expired_packets.saturating_add(1);
        self.expired_bytes =
            self.expired_bytes.saturating_add(bytes_u64(bytes));
    }
}

struct SourceBucket {
    bucket: TokenBucket,
    last_seen: Instant,
    queue: VecDeque<QueuedJob>,
    queued_bytes: usize,
    counters: ScopeCounters,
}

struct NetworkBucket {
    bucket: TokenBucket,
    last_seen: Instant,
    counters: ScopeCounters,
}

struct RelayState {
    global: TokenBucket,
    policy: RelayTrafficPolicy,
    policy_revision: u64,
    sources: HashMap<NodeId, SourceBucket>,
    networks: HashMap<[u8; 16], NetworkBucket>,
    round_robin: VecDeque<NodeId>,
    forwarded_packets: u64,
    forwarded_bytes: u64,
    rate_limited_packets: u64,
    rate_limited_bytes: u64,
    deferred_packets: u64,
    deferred_bytes: u64,
    expired_packets: u64,
    expired_bytes: u64,
    queued_packets: usize,
    queued_bytes: usize,
}

/// 服务端中继流量的统一统计、配额与可选整形。
///
/// 全局、单源节点与单网络桶同时生效。默认模式保持令牌不足立即丢弃；启用
/// 队列后，令牌不足的数据进入有界公平队列，按源节点轮转并保持同源 FIFO。
/// `*_kbps == 0` 表示对应维度不限速，但仍统计转发流量。
pub struct RelayTraffic {
    state: Mutex<RelayState>,
}

impl RelayTraffic {
    #[cfg(test)]
    pub fn new(now: Instant, limit_kbps: u64, per_node_kbps: u64) -> Self {
        Self::with_policy(now, limit_kbps, per_node_kbps, 0, false)
    }

    pub fn with_policy(
        now: Instant,
        limit_kbps: u64,
        per_node_kbps: u64,
        per_network_kbps: u64,
        queue_enabled: bool,
    ) -> Self {
        Self::with_policy_config(
            now,
            RelayTrafficPolicy {
                rate_limit_kbps: limit_kbps,
                rate_limit_per_node_kbps: per_node_kbps,
                rate_limit_per_network_kbps: per_network_kbps,
                queue_enabled,
            },
        )
    }

    pub fn with_policy_config(
        now: Instant,
        policy: RelayTrafficPolicy,
    ) -> Self {
        let global_rate =
            kbps_to_bytes_per_sec(policy.rate_limit_kbps);
        let state = RelayState {
            global: TokenBucket::new(
                global_rate,
                global_rate.max(MIN_RELAY_BURST_BYTES),
                now,
            ),
            policy,
            policy_revision: 0,
            sources: HashMap::new(),
            networks: HashMap::new(),
            round_robin: VecDeque::new(),
            forwarded_packets: 0,
            forwarded_bytes: 0,
            rate_limited_packets: 0,
            rate_limited_bytes: 0,
            deferred_packets: 0,
            deferred_bytes: 0,
            expired_packets: 0,
            expired_bytes: 0,
            queued_packets: 0,
            queued_bytes: 0,
        };
        Self {
            state: Mutex::new(state),
        }
    }

    /// 原子替换全局、逐节点、逐网络限额与队列模式。
    ///
    /// 累计统计和已排队任务会保留；现有令牌桶在不补发免费突发的前提下
    /// 切换速率。关闭队列时，未转发任务立即丢弃并计入限流统计。
    pub fn update_policy_at(
        &self,
        now: Instant,
        policy: RelayTrafficPolicy,
    ) -> Result<(), String> {
        policy.validate()?;
        let mut state = self.lock();
        if state.policy == policy {
            return Ok(());
        }
        let previous = state.policy;
        state.policy = policy;
        reconfigure_bucket(
            &mut state.global,
            now,
            policy.rate_limit_kbps,
        );
        for entry in state.sources.values_mut() {
            reconfigure_bucket(
                &mut entry.bucket,
                now,
                policy.rate_limit_per_node_kbps,
            );
        }
        for entry in state.networks.values_mut() {
            reconfigure_bucket(
                &mut entry.bucket,
                now,
                policy.rate_limit_per_network_kbps,
            );
        }
        if previous.queue_enabled
            && !policy.queue_enabled
            && state.queued_packets > 0
        {
            let mut discarded_packets = 0u64;
            let mut discarded_bytes = 0u64;
            let mut by_network = BTreeMap::new();
            for entry in state.sources.values_mut() {
                while let Some(item) = entry.queue.pop_front() {
                    entry.queued_bytes = entry
                        .queued_bytes
                        .saturating_sub(item.bytes);
                    entry.counters.rate_limited(item.bytes);
                    discarded_packets =
                        discarded_packets.saturating_add(1);
                    discarded_bytes = discarded_bytes
                        .saturating_add(bytes_u64(item.bytes));
                    if let Some(network) = item.network {
                        let totals: &mut (u64, u64) =
                            by_network.entry(network).or_insert((0, 0));
                        totals.0 = totals.0.saturating_add(1);
                        totals.1 = totals.1
                            .saturating_add(bytes_u64(item.bytes));
                    }
                }
            }
            state.queued_packets = 0;
            state.queued_bytes = 0;
            state.rate_limited_packets = state
                .rate_limited_packets
                .saturating_add(discarded_packets);
            state.rate_limited_bytes = state
                .rate_limited_bytes
                .saturating_add(discarded_bytes);
            state.round_robin.clear();
            for (network, (packets, bytes)) in by_network {
                if let Some(entry) = ensure_network(
                    &mut state.networks,
                    now,
                    network,
                    policy.rate_limit_per_network_kbps,
                ) {
                    entry.counters.rate_limited_packets = entry
                        .counters
                        .rate_limited_packets
                        .saturating_add(packets);
                    entry.counters.rate_limited_bytes = entry
                        .counters
                        .rate_limited_bytes
                        .saturating_add(bytes);
                }
            }
        }
        state.policy_revision = state.policy_revision.saturating_add(1);
        Ok(())
    }

    /// 尝试立即准入，或在启用队列时延迟转发。
    pub fn try_submit_immediate_at(
        &self,
        now: Instant,
        source: NodeId,
        network: Option<[u8; 16]>,
        bytes: usize,
    ) -> RelayImmediateSubmit {
        let mut state = self.lock();
        let policy = state.policy;
        if !policy.queue_enabled {
            if self.admit_locked(&mut state, now, source, network, bytes) {
                return RelayImmediateSubmit::Ready;
            }
            reject(&mut state, now, source, network, bytes);
            return RelayImmediateSubmit::Rejected;
        }
        prune_expired(&mut state, now);
        let source_idle = state
            .sources
            .get(&source)
            .is_none_or(|entry| entry.queue.is_empty());
        if state.queued_packets == 0
            && source_idle
            && self.admit_locked(&mut state, now, source, network, bytes)
        {
            return RelayImmediateSubmit::Ready;
        }
        if state.queued_packets >= MAX_QUEUED_PACKETS
            || state.queued_bytes.saturating_add(bytes) > MAX_QUEUED_BYTES
        {
            reject(&mut state, now, source, network, bytes);
            return RelayImmediateSubmit::Rejected;
        }
        RelayImmediateSubmit::Queue
    }

    /// 尝试立即准入，或在启用队列时延迟转发。
    pub fn submit_at(
        &self,
        now: Instant,
        source: NodeId,
        network: Option<[u8; 16]>,
        bytes: usize,
        job: RelayJob,
    ) -> RelaySubmit {
        let mut state = self.lock();
        let policy = state.policy;
        if !policy.queue_enabled {
            if self.admit_locked(&mut state, now, source, network, bytes) {
                return RelaySubmit::Ready(job);
            }
            reject(&mut state, now, source, network, bytes);
            return RelaySubmit::Rejected;
        }

        prune_expired(&mut state, now);
        let source_idle = state
            .sources
            .get(&source)
            .is_none_or(|entry| entry.queue.is_empty());
        if state.queued_packets == 0
            && source_idle
            && self.admit_locked(&mut state, now, source, network, bytes)
        {
            return RelaySubmit::Ready(job);
        }
        if state.queued_packets >= MAX_QUEUED_PACKETS
            || state.queued_bytes.saturating_add(bytes) > MAX_QUEUED_BYTES
        {
            reject(&mut state, now, source, network, bytes);
            return RelaySubmit::Rejected;
        }
        let Some(entry) = ensure_source(
            &mut state.sources,
            now,
            source,
            policy.rate_limit_per_node_kbps,
        )
        else {
            reject(&mut state, now, source, network, bytes);
            return RelaySubmit::Rejected;
        };
        let was_empty = entry.queue.is_empty();
        entry.queue.push_back(QueuedJob {
            network,
            bytes,
            enqueued_at: now,
            job,
        });
        entry.queued_bytes = entry.queued_bytes.saturating_add(bytes);
        entry.counters.deferred(bytes);
        state.queued_packets = state.queued_packets.saturating_add(1);
        state.queued_bytes = state.queued_bytes.saturating_add(bytes);
        state.deferred_packets = state.deferred_packets.saturating_add(1);
        state.deferred_bytes = state
            .deferred_bytes
            .saturating_add(bytes_u64(bytes));
        if let Some(network) = network {
            if let Some(entry) = ensure_network(
                &mut state.networks,
                now,
                network,
                policy.rate_limit_per_network_kbps,
            ) {
                entry.counters.deferred(bytes);
            }
        }
        if was_empty {
            state.round_robin.push_back(source);
        }
        RelaySubmit::Queued
    }

    /// 释放当前允许的所有队首任务。返回的任务须由调用方在锁外执行。
    pub fn drain_ready(&self, now: Instant) -> Vec<RelayJob> {
        let mut state = self.lock();
        prune_expired(&mut state, now);
        let mut ready = Vec::new();
        loop {
            let attempts = state.round_robin.len();
            let mut progress = false;
            for _ in 0..attempts {
                let Some(source) = state.round_robin.pop_front() else {
                    break;
                };
                let Some((network, bytes)) = state
                    .sources
                    .get(&source)
                    .and_then(|entry| entry.queue.front())
                    .map(|item| (item.network, item.bytes))
                else {
                    continue;
                };
                if !self.admit_locked(&mut state, now, source, network, bytes)
                {
                    if state
                        .sources
                        .get(&source)
                        .is_some_and(|entry| !entry.queue.is_empty())
                    {
                        state.round_robin.push_back(source);
                    }
                    continue;
                }
                let Some(item) = state
                    .sources
                    .get_mut(&source)
                    .and_then(|entry| {
                        let item = entry.queue.pop_front()?;
                        entry.queued_bytes = entry
                            .queued_bytes
                            .saturating_sub(item.bytes);
                        Some(item)
                    })
                else {
                    continue;
                };
                state.queued_packets = state.queued_packets.saturating_sub(1);
                state.queued_bytes = state.queued_bytes.saturating_sub(item.bytes);
                ready.push(item.job);
                if state
                    .sources
                    .get(&source)
                    .is_some_and(|entry| !entry.queue.is_empty())
                {
                    state.round_robin.push_back(source);
                }
                progress = true;
            }
            if !progress {
                break;
            }
        }
        ready
    }

    #[cfg(test)]
    fn drive_at(&self, now: Instant) -> usize {
        let ready = self.drain_ready(now);
        let count = ready.len();
        for job in ready {
            let _ = job();
        }
        count
    }

    /// 判断并扣减令牌。被拒绝的包不消耗任何令牌，只累计限流统计。
    #[cfg(test)]
    pub fn allow_at(
        &self,
        now: Instant,
        source: NodeId,
        bytes: usize,
    ) -> bool {
        self.allow_scoped_at(now, source, None, bytes)
    }

    pub fn allow_scoped_at(
        &self,
        now: Instant,
        source: NodeId,
        network: Option<[u8; 16]>,
        bytes: usize,
    ) -> bool {
        let mut state = self.lock();
        if self.admit_locked(&mut state, now, source, network, bytes) {
            true
        } else {
            reject(&mut state, now, source, network, bytes);
            false
        }
    }

    #[cfg(test)]
    pub fn record_forwarded(&self, bytes: usize) {
        let mut state = self.lock();
        state.forwarded_packets = state.forwarded_packets.saturating_add(1);
        state.forwarded_bytes = state
            .forwarded_bytes
            .saturating_add(bytes_u64(bytes));
    }

    pub fn record_forwarded_scoped(
        &self,
        now: Instant,
        source: NodeId,
        network: Option<[u8; 16]>,
        bytes: usize,
    ) {
        let mut state = self.lock();
        let policy = state.policy;
        state.forwarded_packets = state.forwarded_packets.saturating_add(1);
        state.forwarded_bytes = state
            .forwarded_bytes
            .saturating_add(bytes_u64(bytes));
        if let Some(entry) = ensure_source(
            &mut state.sources,
            now,
            source,
            policy.rate_limit_per_node_kbps,
        ) {
            entry.counters.forwarded(bytes);
        }
        if let Some(network) = network {
            if let Some(entry) = ensure_network(
                &mut state.networks,
                now,
                network,
                policy.rate_limit_per_network_kbps,
            ) {
                entry.counters.forwarded(bytes);
            }
        }
    }

    pub fn snapshot(&self) -> RelayTrafficSnapshot {
        let state = self.lock();
        let mut sources: Vec<_> = state
            .sources
            .iter()
            .map(|(node_id, entry)| RelaySourceTrafficSnapshot {
                node_id: *node_id,
                rate_limit_kbps: state.policy.rate_limit_per_node_kbps,
                forwarded_packets: entry.counters.forwarded_packets,
                forwarded_bytes: entry.counters.forwarded_bytes,
                rate_limited_packets: entry
                    .counters
                    .rate_limited_packets,
                rate_limited_bytes: entry.counters.rate_limited_bytes,
                deferred_packets: entry.counters.deferred_packets,
                deferred_bytes: entry.counters.deferred_bytes,
                expired_packets: entry.counters.expired_packets,
                expired_bytes: entry.counters.expired_bytes,
                queued_packets: entry.queue.len(),
                queued_bytes: entry.queued_bytes,
            })
            .collect();
        sources.sort_unstable_by_key(|entry| entry.node_id);
        let mut networks: Vec<_> = state
            .networks
            .iter()
            .map(|(network_id, entry)| RelayNetworkTrafficSnapshot {
                network_id: *network_id,
                rate_limit_kbps: state
                    .policy
                    .rate_limit_per_network_kbps,
                forwarded_packets: entry.counters.forwarded_packets,
                forwarded_bytes: entry.counters.forwarded_bytes,
                rate_limited_packets: entry
                    .counters
                    .rate_limited_packets,
                rate_limited_bytes: entry.counters.rate_limited_bytes,
                deferred_packets: entry.counters.deferred_packets,
                deferred_bytes: entry.counters.deferred_bytes,
                expired_packets: entry.counters.expired_packets,
                expired_bytes: entry.counters.expired_bytes,
            })
            .collect();
        networks.sort_unstable_by_key(|entry| entry.network_id);
        RelayTrafficSnapshot {
            forwarded_packets: state.forwarded_packets,
            forwarded_bytes: state.forwarded_bytes,
            rate_limited_packets: state.rate_limited_packets,
            rate_limited_bytes: state.rate_limited_bytes,
            deferred_packets: state.deferred_packets,
            deferred_bytes: state.deferred_bytes,
            expired_packets: state.expired_packets,
            expired_bytes: state.expired_bytes,
            queued_packets: state.queued_packets,
            queued_bytes: state.queued_bytes,
            rate_limit_kbps: state.policy.rate_limit_kbps,
            rate_limit_per_node_kbps: state
                .policy
                .rate_limit_per_node_kbps,
            rate_limit_per_network_kbps: state
                .policy
                .rate_limit_per_network_kbps,
            queue_enabled: state.policy.queue_enabled,
            policy_revision: state.policy_revision,
            sources,
            networks,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, RelayState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn admit_locked(
        &self,
        state: &mut RelayState,
        now: Instant,
        source: NodeId,
        network: Option<[u8; 16]>,
        bytes: usize,
    ) -> bool {
        let policy = state.policy;
        if policy.rate_limit_kbps > 0
            && !state.global.check(now, bytes)
        {
            return false;
        }
        if policy.rate_limit_per_node_kbps > 0 {
            let Some(entry) = ensure_source(
                &mut state.sources,
                now,
                source,
                policy.rate_limit_per_node_kbps,
            ) else {
                return false;
            };
            if !entry.bucket.check(now, bytes) {
                return false;
            }
        }
        if policy.rate_limit_per_network_kbps > 0 {
            let Some(network) = network else {
                return false;
            };
            let Some(entry) = ensure_network(
                &mut state.networks,
                now,
                network,
                policy.rate_limit_per_network_kbps,
            ) else {
                return false;
            };
            if !entry.bucket.check(now, bytes) {
                return false;
            }
        }
        if state.global.is_enabled() {
            let _ = state.global.charge(now, bytes);
        }
        if policy.rate_limit_per_node_kbps > 0 {
            if let Some(entry) = state.sources.get_mut(&source) {
                let _ = entry.bucket.charge(now, bytes);
            }
        }
        if policy.rate_limit_per_network_kbps > 0 {
            if let Some(network) = network {
                if let Some(entry) = state.networks.get_mut(&network) {
                    let _ = entry.bucket.charge(now, bytes);
                }
            }
        }
        true
    }

    #[cfg(test)]
    fn tracked_sources(&self) -> usize {
        self.lock().sources.len()
    }
}

fn bytes_u64(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

fn reconfigure_bucket(bucket: &mut TokenBucket, now: Instant, kbps: u64) {
    let rate = kbps_to_bytes_per_sec(kbps);
    bucket.reconfigure(now, rate, rate.max(MIN_RELAY_BURST_BYTES));
}

fn reject(
    state: &mut RelayState,
    now: Instant,
    source: NodeId,
    network: Option<[u8; 16]>,
    bytes: usize,
) {
    state.rate_limited_packets =
        state.rate_limited_packets.saturating_add(1);
    state.rate_limited_bytes = state
        .rate_limited_bytes
        .saturating_add(bytes_u64(bytes));
    let policy = state.policy;
    if let Some(entry) = ensure_source(
        &mut state.sources,
        now,
        source,
        policy.rate_limit_per_node_kbps,
    ) {
        entry.counters.rate_limited(bytes);
    }
    if let Some(network) = network {
        if let Some(entry) = ensure_network(
            &mut state.networks,
            now,
            network,
            policy.rate_limit_per_network_kbps,
        ) {
            entry.counters.rate_limited(bytes);
        }
    }
}

fn prune_expired(state: &mut RelayState, now: Instant) {
    if state.queued_packets == 0 {
        return;
    }
    let mut expired_packets = 0usize;
    let mut expired_bytes = 0usize;
    let mut by_network: BTreeMap<[u8; 16], (u64, u64)> =
        BTreeMap::new();
    for entry in state.sources.values_mut() {
        while entry.queue.front().is_some_and(|item| {
            now.saturating_duration_since(item.enqueued_at) >= MAX_QUEUE_DELAY
        }) {
            let Some(item) = entry.queue.pop_front() else {
                break;
            };
            entry.queued_bytes = entry
                .queued_bytes
                .saturating_sub(item.bytes);
            entry.counters.expired(item.bytes);
            entry.counters.rate_limited(item.bytes);
            expired_packets += 1;
            expired_bytes = expired_bytes.saturating_add(item.bytes);
            if let Some(network) = item.network {
                let totals: &mut (u64, u64) =
                    by_network.entry(network).or_insert((0, 0));
                totals.0 = totals.0.saturating_add(1);
                totals.1 =
                    totals.1.saturating_add(bytes_u64(item.bytes));
            }
        }
    }
    let expired_packets_u64 = u64::try_from(expired_packets)
        .unwrap_or(u64::MAX);
    let expired_bytes_u64 =
        u64::try_from(expired_bytes).unwrap_or(u64::MAX);
    if expired_packets == 0 {
        return;
    }
    state.queued_packets = state.queued_packets.saturating_sub(expired_packets);
    state.queued_bytes = state.queued_bytes.saturating_sub(expired_bytes);
    state.expired_packets = state
        .expired_packets
        .saturating_add(expired_packets_u64);
    state.expired_bytes = state.expired_bytes.saturating_add(expired_bytes_u64);
    state.rate_limited_packets = state
        .rate_limited_packets
        .saturating_add(expired_packets_u64);
    state.rate_limited_bytes = state
        .rate_limited_bytes
        .saturating_add(expired_bytes_u64);
    let network_rate = state.policy.rate_limit_per_network_kbps;
    for (network, (packets, bytes)) in by_network {
        if let Some(entry) = ensure_network(
            &mut state.networks,
            now,
            network,
            network_rate,
        ) {
            entry.counters.expired_packets = entry
                .counters
                .expired_packets
                .saturating_add(packets);
            entry.counters.expired_bytes = entry
                .counters
                .expired_bytes
                .saturating_add(bytes);
            entry.counters.rate_limited_packets = entry
                .counters
                .rate_limited_packets
                .saturating_add(packets);
            entry.counters.rate_limited_bytes = entry
                .counters
                .rate_limited_bytes
                .saturating_add(bytes);
        }
    }
    state.round_robin.retain(|source| {
        state
            .sources
            .get(source)
            .is_some_and(|entry| !entry.queue.is_empty())
    });
}

fn ensure_source(
    sources: &mut HashMap<NodeId, SourceBucket>,
    now: Instant,
    source: NodeId,
    rate_kbps: u64,
) -> Option<&mut SourceBucket> {
    if !sources.contains_key(&source) {
        if sources.len() >= MAX_TRACKED_SOURCES {
            sources.retain(|_, entry| {
                entry.queue.is_empty()
                    && now.saturating_duration_since(entry.last_seen) <= SOURCE_IDLE
            });
            if sources.len() >= MAX_TRACKED_SOURCES {
                let oldest = sources
                    .iter()
                    .filter(|(_, entry)| entry.queue.is_empty())
                    .min_by_key(|(_, entry)| entry.last_seen)
                    .map(|(id, _)| *id);
                let Some(oldest) = oldest else {
                    return None;
                };
                sources.remove(&oldest);
            }
        }
        let rate = kbps_to_bytes_per_sec(rate_kbps);
        sources.insert(
            source,
            SourceBucket {
                bucket: TokenBucket::new(
                    rate,
                    rate.max(MIN_RELAY_BURST_BYTES),
                    now,
                ),
                last_seen: now,
                queue: VecDeque::new(),
                queued_bytes: 0,
                counters: ScopeCounters::default(),
            },
        );
    }
    let entry = sources.get_mut(&source)?;
    entry.last_seen = now;
    Some(entry)
}

fn ensure_network(
    networks: &mut HashMap<[u8; 16], NetworkBucket>,
    now: Instant,
    network: [u8; 16],
    rate_kbps: u64,
) -> Option<&mut NetworkBucket> {
    if !networks.contains_key(&network) {
        if networks.len() >= MAX_TRACKED_NETWORKS {
            networks.retain(|_, entry| {
                now.saturating_duration_since(entry.last_seen) <= SOURCE_IDLE
            });
            if networks.len() >= MAX_TRACKED_NETWORKS {
                let oldest = networks
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_seen)
                    .map(|(id, _)| *id)?;
                networks.remove(&oldest);
            }
        }
        let rate = kbps_to_bytes_per_sec(rate_kbps);
        networks.insert(
            network,
            NetworkBucket {
                bucket: TokenBucket::new(
                    rate,
                    rate.max(MIN_RELAY_BURST_BYTES),
                    now,
                ),
                last_seen: now,
                counters: ScopeCounters::default(),
            },
        );
    }
    let entry = networks.get_mut(&network)?;
    entry.last_seen = now;
    Some(entry)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use super::*;

    fn node(byte: u8) -> NodeId {
        NodeId([byte; 16])
    }

    fn counted_job(counter: Arc<AtomicUsize>) -> RelayJob {
        Box::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            true
        })
    }

    #[test]
    fn unlimited_mode_only_counts_forwarded_traffic() {
        let start = Instant::now();
        let traffic = RelayTraffic::new(start, 0, 0);
        for _ in 0..10 {
            assert!(traffic.allow_at(start, node(1), 200_000));
            traffic.record_forwarded(200_000);
        }
        let snapshot = traffic.snapshot();
        assert_eq!(snapshot.forwarded_packets, 10);
        assert_eq!(snapshot.forwarded_bytes, 2_000_000);
        assert_eq!(snapshot.rate_limited_packets, 0);
        assert_eq!(snapshot.rate_limited_bytes, 0);
        assert_eq!(traffic.tracked_sources(), 0);
    }

    #[test]
    fn global_limit_rejects_after_burst_and_refills() {
        let start = Instant::now();
        let traffic = RelayTraffic::new(start, 800, 0);
        let burst = usize::try_from(MIN_RELAY_BURST_BYTES).unwrap();
        assert!(traffic.allow_at(start, node(1), burst));
        assert!(!traffic.allow_at(start, node(2), 1_000));
        let snapshot = traffic.snapshot();
        assert_eq!(snapshot.rate_limited_packets, 1);
        assert_eq!(snapshot.rate_limited_bytes, 1_000);
        assert!(traffic.allow_at(
            start + Duration::from_millis(100),
            node(2),
            1_000
        ));
    }

    #[test]
    fn immediate_submit_reports_queue_without_allocating_or_counting() {
        let start = Instant::now();
        let burst = usize::try_from(MIN_RELAY_BURST_BYTES).unwrap();
        let queued = RelayTraffic::with_policy(start, 10, 0, 0, true);
        assert!(matches!(
            queued.try_submit_immediate_at(start, node(1), None, burst),
            RelayImmediateSubmit::Ready
        ));
        assert!(matches!(
            queued.try_submit_immediate_at(start, node(1), None, 1_000),
            RelayImmediateSubmit::Queue
        ));
        let snapshot = queued.snapshot();
        assert_eq!(snapshot.deferred_packets, 0);
        assert_eq!(snapshot.queued_packets, 0);
        assert_eq!(snapshot.rate_limited_packets, 0);

        let rejecting = RelayTraffic::new(start, 10, 0);
        assert!(matches!(
            rejecting.try_submit_immediate_at(start, node(1), None, burst),
            RelayImmediateSubmit::Ready
        ));
        assert!(matches!(
            rejecting.try_submit_immediate_at(start, node(1), None, 1_000),
            RelayImmediateSubmit::Rejected
        ));
        assert_eq!(rejecting.snapshot().rate_limited_packets, 1);
    }

    #[test]
    fn per_node_limit_is_independent_and_rejected_packet_keeps_global_tokens() {
        let start = Instant::now();
        let traffic = RelayTraffic::new(start, 8_000, 800);
        let burst = usize::try_from(MIN_RELAY_BURST_BYTES).unwrap();
        assert!(traffic.allow_at(start, node(1), burst));
        assert!(!traffic.allow_at(start, node(1), 1_000));
        assert_eq!(traffic.snapshot().rate_limited_packets, 1);
        assert!(traffic.allow_at(start, node(2), 1_000));
        assert_eq!(traffic.snapshot().rate_limited_packets, 1);
        assert!(traffic.allow_at(
            start + Duration::from_millis(100),
            node(1),
            1_000
        ));
    }

    #[test]
    fn per_network_limit_is_independent() {
        let start = Instant::now();
        let traffic = RelayTraffic::with_policy(start, 0, 0, 800, false);
        let burst = usize::try_from(MIN_RELAY_BURST_BYTES).unwrap();
        assert!(traffic.allow_scoped_for_test(
            start,
            node(1),
            [1u8; 16],
            burst
        ));
        assert!(!traffic.allow_scoped_for_test(
            start,
            node(2),
            [1u8; 16],
            1_000
        ));
        assert!(traffic.allow_scoped_for_test(
            start,
            node(2),
            [2u8; 16],
            1_000
        ));
    }

    #[test]
    fn source_table_is_bounded() {
        let start = Instant::now();
        let traffic = RelayTraffic::new(start, 0, 80_000);
        for id in 0..=(MAX_TRACKED_SOURCES as u32 + 100) {
            let mut raw = [0u8; 16];
            raw[..4].copy_from_slice(&id.to_be_bytes());
            assert!(traffic.allow_at(start, NodeId(raw), 1));
        }
        assert_eq!(traffic.tracked_sources(), MAX_TRACKED_SOURCES);
    }

    #[test]
    fn queue_mode_releases_fifo_after_refill_without_dropping() {
        let start = Instant::now();
        let traffic = RelayTraffic::with_policy(start, 800, 0, 0, true);
        let counter = Arc::new(AtomicUsize::new(0));
        let burst = usize::try_from(MIN_RELAY_BURST_BYTES).unwrap();
        match traffic.submit_at(
            start,
            node(1),
            None,
            burst,
            counted_job(Arc::clone(&counter)),
        ) {
            RelaySubmit::Ready(job) => {
                assert!(job());
            }
            _ => panic!("initial burst should be ready"),
        }
        assert!(matches!(
            traffic.submit_at(
                start,
                node(1),
                None,
                1_000,
                counted_job(Arc::clone(&counter))
            ),
            RelaySubmit::Queued
        ));
        assert_eq!(traffic.snapshot().queued_packets, 1);
        assert_eq!(traffic.drive_at(start + Duration::from_millis(100)), 1);
        assert_eq!(counter.load(Ordering::SeqCst), 2);
        assert_eq!(traffic.snapshot().rate_limited_packets, 0);
        assert_eq!(traffic.snapshot().deferred_packets, 1);
    }

    #[test]
    fn queue_mode_expires_packets_older_than_delay() {
        let start = Instant::now();
        let traffic = RelayTraffic::with_policy(start, 800, 0, 0, true);
        let burst = usize::try_from(MIN_RELAY_BURST_BYTES).unwrap();
        match traffic.submit_at(
            start,
            node(1),
            None,
            burst,
            Box::new(|| true),
        ) {
            RelaySubmit::Ready(job) => {
                assert!(job());
            }
            _ => panic!("initial burst should be ready"),
        }
        assert!(matches!(
            traffic.submit_at(
                start,
                node(1),
                None,
                1_000,
                Box::new(|| true)
            ),
            RelaySubmit::Queued
        ));
        assert_eq!(traffic.drive_at(start + MAX_QUEUE_DELAY), 0);
        let snapshot = traffic.snapshot();
        assert_eq!(snapshot.expired_packets, 1);
        assert_eq!(snapshot.rate_limited_packets, 1);
        assert_eq!(snapshot.queued_packets, 0);
    }

    #[test]
    fn policy_update_is_atomic_and_changes_enforcement() {
        let start = Instant::now();
        let traffic = RelayTraffic::with_policy(start, 0, 0, 0, false);
        let burst = usize::try_from(MIN_RELAY_BURST_BYTES).unwrap();
        assert!(traffic.allow_scoped_at(
            start,
            node(1),
            Some([9u8; 16]),
            burst,
        ));
        traffic.record_forwarded_scoped(
            start,
            node(1),
            Some([9u8; 16]),
            burst,
        );

        let invalid = RelayTrafficPolicy {
            rate_limit_kbps: MAX_RATE_KBPS + 1,
            ..RelayTrafficPolicy::default()
        };
        assert!(traffic.update_policy_at(start, invalid).is_err());
        let before = traffic.snapshot();
        assert_eq!(before.policy_revision, 0);
        assert_eq!(before.rate_limit_kbps, 0);

        let limited = RelayTrafficPolicy {
            rate_limit_kbps: 800,
            ..RelayTrafficPolicy::default()
        };
        traffic.update_policy_at(start, limited).unwrap();
        assert!(traffic.allow_scoped_at(
            start,
            node(1),
            Some([9u8; 16]),
            burst,
        ));
        assert!(!traffic.allow_scoped_at(
            start,
            node(1),
            Some([9u8; 16]),
            1_000,
        ));

        traffic
            .update_policy_at(
                start + Duration::from_millis(10),
                RelayTrafficPolicy::default(),
            )
            .unwrap();
        assert!(traffic.allow_scoped_at(
            start + Duration::from_millis(10),
            node(1),
            Some([9u8; 16]),
            1_000_000,
        ));
        let snapshot = traffic.snapshot();
        assert_eq!(snapshot.policy_revision, 2);
        assert_eq!(snapshot.rate_limit_kbps, 0);
        assert_eq!(snapshot.forwarded_packets, 1);
        assert_eq!(snapshot.forwarded_bytes, bytes_u64(burst));
        assert_eq!(snapshot.rate_limit_kbps, 0);
        assert!(snapshot.rate_limited_packets >= 1);
    }

    #[test]
    fn disabling_queue_discards_pending_work_and_attributes_limits() {
        let start = Instant::now();
        let traffic = RelayTraffic::with_policy(start, 800, 0, 0, true);
        let burst = usize::try_from(MIN_RELAY_BURST_BYTES).unwrap();
        match traffic.submit_at(
            start,
            node(1),
            Some([7u8; 16]),
            burst,
            Box::new(|| true),
        ) {
            RelaySubmit::Ready(job) => assert!(job()),
            _ => panic!("initial burst should be ready"),
        }
        assert!(matches!(
            traffic.submit_at(
                start,
                node(1),
                Some([7u8; 16]),
                1_000,
                Box::new(|| true),
            ),
            RelaySubmit::Queued
        ));
        traffic
            .update_policy_at(
                start,
                RelayTrafficPolicy {
                    rate_limit_kbps: 800,
                    queue_enabled: false,
                    ..RelayTrafficPolicy::default()
                },
            )
            .unwrap();
        let snapshot = traffic.snapshot();
        assert_eq!(snapshot.queued_packets, 0);
        assert_eq!(snapshot.rate_limited_packets, 1);
        assert_eq!(snapshot.rate_limited_bytes, 1_000);
        let source = snapshot
            .sources
            .iter()
            .find(|entry| entry.node_id == node(1))
            .unwrap();
        assert_eq!(source.deferred_packets, 1);
        assert_eq!(source.rate_limited_packets, 1);
        assert_eq!(source.queued_packets, 0);
        let network = snapshot
            .networks
            .iter()
            .find(|entry| entry.network_id == [7u8; 16])
            .unwrap();
        assert_eq!(network.deferred_packets, 1);
        assert_eq!(network.rate_limited_packets, 1);
    }

    #[test]
    fn rate_update_keeps_queued_jobs_and_releases_under_new_rate() {
        let start = Instant::now();
        let traffic = RelayTraffic::with_policy(start, 800, 0, 0, true);
        let burst = usize::try_from(MIN_RELAY_BURST_BYTES).unwrap();
        match traffic.submit_at(
            start,
            node(1),
            Some([7u8; 16]),
            burst,
            Box::new(|| true),
        ) {
            RelaySubmit::Ready(job) => assert!(job()),
            _ => panic!("initial burst should be ready"),
        }
        assert!(matches!(
            traffic.submit_at(
                start,
                node(1),
                Some([7u8; 16]),
                1_000,
                Box::new(|| true),
            ),
            RelaySubmit::Queued
        ));
        traffic
            .update_policy_at(
                start,
                RelayTrafficPolicy {
                    rate_limit_kbps: 1_600,
                    queue_enabled: true,
                    ..RelayTrafficPolicy::default()
                },
            )
            .unwrap();
        assert_eq!(
            traffic.drive_at(start + Duration::from_millis(100)),
            1
        );
        let snapshot = traffic.snapshot();
        assert_eq!(snapshot.queued_packets, 0);
        assert_eq!(snapshot.deferred_packets, 1);
        assert_eq!(snapshot.expired_packets, 0);
        assert_eq!(snapshot.policy_revision, 1);
    }

    #[test]
    fn forwarded_and_rejected_packets_have_per_node_and_network_counters() {
        let start = Instant::now();
        let traffic = RelayTraffic::with_policy(start, 0, 800, 0, false);
        let burst = usize::try_from(MIN_RELAY_BURST_BYTES).unwrap();
        assert!(traffic.allow_scoped_at(
            start,
            node(1),
            Some([1u8; 16]),
            burst,
        ));
        traffic.record_forwarded_scoped(
            start,
            node(1),
            Some([1u8; 16]),
            burst,
        );
        assert!(!traffic.allow_scoped_at(
            start,
            node(1),
            Some([1u8; 16]),
            1_000,
        ));
        assert!(traffic.allow_scoped_at(
            start,
            node(2),
            Some([2u8; 16]),
            1_000,
        ));
        traffic.record_forwarded_scoped(
            start,
            node(2),
            Some([2u8; 16]),
            1_000,
        );
        let snapshot = traffic.snapshot();
        assert_eq!(snapshot.sources.len(), 2);
        assert_eq!(snapshot.networks.len(), 2);
        let first = snapshot
            .sources
            .iter()
            .find(|entry| entry.node_id == node(1))
            .unwrap();
        assert_eq!(first.forwarded_packets, 1);
        assert_eq!(first.forwarded_bytes, bytes_u64(burst));
        assert_eq!(first.rate_limited_packets, 1);
        assert_eq!(first.rate_limited_bytes, 1_000);
        let second = snapshot
            .sources
            .iter()
            .find(|entry| entry.node_id == node(2))
            .unwrap();
        assert_eq!(second.forwarded_packets, 1);
        assert_eq!(second.rate_limited_packets, 0);
        let first_network = snapshot
            .networks
            .iter()
            .find(|entry| entry.network_id == [1u8; 16])
            .unwrap();
        assert_eq!(first_network.forwarded_packets, 1);
        assert_eq!(first_network.rate_limited_packets, 1);
    }

    #[test]
    fn expiry_updates_per_network_counters() {
        let start = Instant::now();
        let traffic = RelayTraffic::with_policy(start, 800, 0, 0, true);
        let burst = usize::try_from(MIN_RELAY_BURST_BYTES).unwrap();
        match traffic.submit_at(
            start,
            node(1),
            Some([5u8; 16]),
            burst,
            Box::new(|| true),
        ) {
            RelaySubmit::Ready(job) => assert!(job()),
            _ => panic!("initial burst should be ready"),
        }
        assert!(matches!(
            traffic.submit_at(
                start,
                node(1),
                Some([5u8; 16]),
                1_000,
                Box::new(|| true),
            ),
            RelaySubmit::Queued
        ));
        assert_eq!(traffic.drive_at(start + MAX_QUEUE_DELAY), 0);
        let snapshot = traffic.snapshot();
        let network = snapshot
            .networks
            .iter()
            .find(|entry| entry.network_id == [5u8; 16])
            .unwrap();
        assert_eq!(network.expired_packets, 1);
        assert_eq!(network.expired_bytes, 1_000);
        assert_eq!(network.rate_limited_packets, 1);
    }

    #[cfg(test)]
    impl RelayTraffic {
        fn allow_scoped_for_test(
            &self,
            now: Instant,
            source: NodeId,
            network: [u8; 16],
            bytes: usize,
        ) -> bool {
            let mut state = self.lock();
            if self.admit_locked(&mut state, now, source, Some(network), bytes)
            {
                true
            } else {
                reject(
                    &mut state,
                    now,
                    source,
                    Some(network),
                    bytes,
                );
                false
            }
        }
    }
}
