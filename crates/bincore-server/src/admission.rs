use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bincore_traffic::TokenBucket;

const MAX_TRACKED_IPS: usize = 16_384;
const IP_IDLE: Duration = Duration::from_secs(120);
const PRUNE_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreAuthConfig {
    pub udp_packets_per_sec_per_ip: u64,
    pub connections_per_sec_per_ip: u64,
}

impl Default for PreAuthConfig {
    fn default() -> Self {
        Self {
            udp_packets_per_sec_per_ip: 200,
            connections_per_sec_per_ip: 5,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PreAuthSnapshot {
    pub udp_packets_per_sec_per_ip: u64,
    pub connections_per_sec_per_ip: u64,
    pub dropped_udp_packets: u64,
    pub dropped_connections: u64,
    pub tracked_ips: usize,
}

struct IpState {
    udp: TokenBucket,
    connections: TokenBucket,
    last_seen: Instant,
}

struct State {
    ips: HashMap<IpAddr, IpState>,
    last_prune: Instant,
}

/// 服务端在任何密码学解析或 TLS 握手前执行的来源 IP 准入限制。
///
/// 已登记节点的有效盲中继与非中继预认证流量分开计量，避免共享 NAT 出口下
/// 正常的组网数据耗尽信令预算。0 表示对应维度禁用。
pub struct AdmissionLimiter {
    config: PreAuthConfig,
    state: Mutex<State>,
    dropped_udp_packets: AtomicU64,
    dropped_connections: AtomicU64,
}

impl AdmissionLimiter {
    pub fn new(config: PreAuthConfig, now: Instant) -> Self {
        Self {
            config,
            state: Mutex::new(State {
                ips: HashMap::new(),
                last_prune: now,
            }),
            dropped_udp_packets: AtomicU64::new(0),
            dropped_connections: AtomicU64::new(0),
        }
    }

    pub fn config(&self) -> PreAuthConfig {
        self.config
    }

    pub fn allow_udp(&self, source: IpAddr) -> bool {
        self.allow_udp_at(Instant::now(), source)
    }

    pub fn allow_udp_at(&self, now: Instant, source: IpAddr) -> bool {
        if self.config.udp_packets_per_sec_per_ip == 0 {
            return true;
        }
        let allowed = self.with_ip(now, source, |state| {
            let burst = self
                .config
                .udp_packets_per_sec_per_ip
                .saturating_mul(2)
                .max(1);
            if !state.udp.is_enabled() {
                state.udp = TokenBucket::new(
                    self.config.udp_packets_per_sec_per_ip,
                    burst,
                    now,
                );
            }
            state.udp.allow(now, 1)
        });
        if !allowed {
            self.dropped_udp_packets
                .fetch_add(1, Ordering::Relaxed);
        }
        allowed
    }

    pub fn allow_connection(&self, source: IpAddr) -> bool {
        self.allow_connection_at(Instant::now(), source)
    }

    pub fn allow_connection_at(&self, now: Instant, source: IpAddr) -> bool {
        if self.config.connections_per_sec_per_ip == 0 {
            return true;
        }
        let allowed = self.with_ip(now, source, |state| {
            let burst = self
                .config
                .connections_per_sec_per_ip
                .saturating_mul(2)
                .max(1);
            if !state.connections.is_enabled() {
                state.connections = TokenBucket::new(
                    self.config.connections_per_sec_per_ip,
                    burst,
                    now,
                );
            }
            state.connections.allow(now, 1)
        });
        if !allowed {
            self.dropped_connections.fetch_add(1, Ordering::Relaxed);
        }
        allowed
    }

    fn with_ip(
        &self,
        now: Instant,
        source: IpAddr,
        action: impl FnOnce(&mut IpState) -> bool,
    ) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !state.ips.contains_key(&source) {
            if now.saturating_duration_since(state.last_prune) >= PRUNE_INTERVAL
            {
                state.ips.retain(|_, entry| {
                    now.saturating_duration_since(entry.last_seen) <= IP_IDLE
                });
                state.last_prune = now;
            }
            if state.ips.len() >= MAX_TRACKED_IPS {
                return false;
            }
            state.ips.insert(
                source,
                IpState {
                    udp: TokenBucket::unlimited(now),
                    connections: TokenBucket::unlimited(now),
                    last_seen: now,
                },
            );
        }
        let Some(entry) = state.ips.get_mut(&source) else {
            return false;
        };
        entry.last_seen = now;
        action(entry)
    }

    pub fn snapshot(&self) -> PreAuthSnapshot {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        PreAuthSnapshot {
            udp_packets_per_sec_per_ip: self
                .config
                .udp_packets_per_sec_per_ip,
            connections_per_sec_per_ip: self
                .config
                .connections_per_sec_per_ip,
            dropped_udp_packets: self
                .dropped_udp_packets
                .load(Ordering::Relaxed),
            dropped_connections: self
                .dropped_connections
                .load(Ordering::Relaxed),
            tracked_ips: state.ips.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_each_source_ip_and_refills_independently() {
        let start = Instant::now();
        let limiter = AdmissionLimiter::new(
            PreAuthConfig {
                udp_packets_per_sec_per_ip: 2,
                connections_per_sec_per_ip: 1,
            },
            start,
        );
        let a: IpAddr = "198.51.100.1".parse().unwrap();
        let b: IpAddr = "198.51.100.2".parse().unwrap();
        for _ in 0..4 {
            assert!(limiter.allow_udp_at(start, a));
        }
        assert!(!limiter.allow_udp_at(start, a));
        assert!(limiter.allow_udp_at(start, b));
        assert!(limiter.allow_udp_at(
            start + Duration::from_millis(500),
            a
        ));
        assert!(limiter.allow_connection_at(start, a));
        assert!(limiter.allow_connection_at(start, a));
        assert!(!limiter.allow_connection_at(start, a));
        let snapshot = limiter.snapshot();
        assert_eq!(snapshot.dropped_udp_packets, 1);
        assert_eq!(snapshot.dropped_connections, 1);
        assert_eq!(snapshot.tracked_ips, 2);
    }

    #[test]
    fn zero_disables_without_tracking_addresses() {
        let start = Instant::now();
        let limiter = AdmissionLimiter::new(
            PreAuthConfig {
                udp_packets_per_sec_per_ip: 0,
                connections_per_sec_per_ip: 0,
            },
            start,
        );
        let source: IpAddr = "203.0.113.9".parse().unwrap();
        for _ in 0..100 {
            assert!(limiter.allow_udp_at(start, source));
            assert!(limiter.allow_connection_at(start, source));
        }
        assert_eq!(limiter.snapshot().tracked_ips, 0);
    }
}
