//! 数据面流量整形基础组件：无阻塞令牌桶、有界公平队列与 kbps 换算。

use std::collections::VecDeque;
use std::time::Duration;
use std::time::Instant;

pub const MAX_RATE_KBPS: u64 = 10_000_000;
pub const DEFAULT_QUEUE_PACKETS: usize = 256;
pub const DEFAULT_QUEUE_BYTES: usize = 1024 * 1024;
pub const DEFAULT_QUEUE_DELAY: Duration = Duration::from_secs(2);

pub fn kbps_to_bytes_per_sec(kbps: u64) -> u64 {
    kbps.saturating_mul(1000) / 8
}

/// 无阻塞令牌桶。`rate_bytes_per_sec == 0` 表示不限速。
#[derive(Clone, Debug)]
pub struct TokenBucket {
    rate_bytes_per_sec: u64,
    capacity_bytes: u64,
    tokens_micro: u128,
    last_refill: Instant,
}

impl TokenBucket {
    pub fn new(
        rate_bytes_per_sec: u64,
        burst_bytes: u64,
        now: Instant,
    ) -> Self {
        let capacity_bytes = if rate_bytes_per_sec == 0 {
            0
        } else {
            burst_bytes.max(1)
        };
        Self {
            rate_bytes_per_sec,
            capacity_bytes,
            tokens_micro: u128::from(capacity_bytes) * 1_000_000,
            last_refill: now,
        }
    }

    pub fn unlimited(now: Instant) -> Self {
        Self::new(0, 0, now)
    }

    pub fn is_enabled(&self) -> bool {
        self.rate_bytes_per_sec > 0
    }

    pub fn rate_bytes_per_sec(&self) -> u64 {
        self.rate_bytes_per_sec
    }

    pub fn burst_bytes(&self) -> u64 {
        self.capacity_bytes
    }

    /// 在保持时间连续性的前提下切换速率与突发容量。
    ///
    /// 已累计的令牌不会因提高容量而免费补满；从关闭切换为开启时则从全新
    /// 突发容量开始。关闭时清空令牌。
    pub fn reconfigure(
        &mut self,
        now: Instant,
        rate_bytes_per_sec: u64,
        burst_bytes: u64,
    ) {
        self.refill(now);
        let was_enabled = self.is_enabled();
        let capacity_bytes = if rate_bytes_per_sec == 0 {
            0
        } else {
            burst_bytes.max(1)
        };
        self.rate_bytes_per_sec = rate_bytes_per_sec;
        self.capacity_bytes = capacity_bytes;
        let capacity_micro =
            u128::from(capacity_bytes) * 1_000_000;
        if rate_bytes_per_sec == 0 {
            self.tokens_micro = 0;
        } else if !was_enabled {
            self.tokens_micro = capacity_micro;
        } else {
            self.tokens_micro =
                self.tokens_micro.min(capacity_micro);
        }
        self.last_refill = now;
    }

    /// 判断当前是否有足够令牌，但不扣除令牌。
    pub fn check(&mut self, now: Instant, bytes: usize) -> bool {
        if self.rate_bytes_per_sec == 0 {
            return true;
        }
        self.refill(now);
        let Ok(cost) = u64::try_from(bytes) else {
            return false;
        };
        if cost == 0 {
            return true;
        }
        if cost > self.capacity_bytes {
            return false;
        }
        let cost_micro = u128::from(cost) * 1_000_000;
        self.tokens_micro >= cost_micro
    }

    /// 在令牌足够时扣除令牌并返回 `true`；不足时保持令牌不变。
    pub fn charge(&mut self, now: Instant, bytes: usize) -> bool {
        if !self.check(now, bytes) {
            return false;
        }
        if self.rate_bytes_per_sec != 0 {
            let Ok(cost) = u64::try_from(bytes) else {
                return false;
            };
            let cost_micro = u128::from(cost) * 1_000_000;
            self.tokens_micro -= cost_micro;
        }
        true
    }

    pub fn allow(&mut self, now: Instant, bytes: usize) -> bool {
        self.charge(now, bytes)
    }

    /// 当前令牌不足以发送 `bytes` 时，返回至少需要等待的时间。
    ///
    /// 不限速或令牌充足时返回 `Some(Duration::ZERO)`；数据包大于桶容量时
    /// 永远无法通过，返回 `None`。计算不修改令牌，调用方仍需使用
    /// [`TokenBucket::charge`] 真正扣除令牌。
    pub fn time_until_tokens(
        &mut self,
        now: Instant,
        bytes: usize,
    ) -> Option<Duration> {
        if self.rate_bytes_per_sec == 0 {
            return Some(Duration::ZERO);
        }
        self.refill(now);
        let cost = u64::try_from(bytes).ok()?;
        if cost == 0 {
            return Some(Duration::ZERO);
        }
        if cost > self.capacity_bytes {
            return None;
        }
        let cost_micro = u128::from(cost) * 1_000_000;
        if self.tokens_micro >= cost_micro {
            return Some(Duration::ZERO);
        }
        let deficit_micro = cost_micro - self.tokens_micro;
        let nanos = deficit_micro
            .saturating_mul(1_000)
            .div_ceil(u128::from(self.rate_bytes_per_sec));
        Some(Duration::from_nanos(
            u64::try_from(nanos).unwrap_or(u64::MAX),
        ))
    }

    fn refill(&mut self, now: Instant) {
        let Some(elapsed) = now.checked_duration_since(self.last_refill) else {
            return;
        };
        self.last_refill = now;
        let added_micro = elapsed
            .as_nanos()
            .saturating_mul(u128::from(self.rate_bytes_per_sec))
            / 1_000;
        let capacity_micro =
            u128::from(self.capacity_bytes) * 1_000_000;
        self.tokens_micro =
            self.tokens_micro.saturating_add(added_micro).min(capacity_micro);
    }
}

/// 整形队列边界。队列只保存非 P2P 中继数据，P2P 数据不应进入此队列。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShaperQueueConfig {
    pub max_packets: usize,
    pub max_bytes: usize,
    pub max_delay: Duration,
}

impl Default for ShaperQueueConfig {
    fn default() -> Self {
        Self {
            max_packets: DEFAULT_QUEUE_PACKETS,
            max_bytes: DEFAULT_QUEUE_BYTES,
            max_delay: DEFAULT_QUEUE_DELAY,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShaperQueueStats {
    pub queued_packets: usize,
    pub queued_bytes: usize,
    pub deferred_packets: u64,
    pub deferred_bytes: u64,
    pub released_packets: u64,
    pub released_bytes: u64,
    pub dropped_packets: u64,
    pub dropped_bytes: u64,
    pub expired_packets: u64,
    pub expired_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShaperPush {
    /// 队列为空且已有足够令牌，调用方应立刻发送。
    Ready,
    /// 数据已进入有界队列，待后续 [`ShaperQueue::drain_ready`] 释放。
    Queued,
    /// 超出队列容量、排队时限或单包突发上限，调用方应丢弃。
    Dropped,
}

struct QueuedItem<T> {
    payload: T,
    bytes: usize,
    enqueued_at: Instant,
}

/// 基于令牌桶的有界 FIFO 整形队列。
///
/// 队首没有令牌时不会让后续小包插队，避免同一会话的加密计数器出现不必要
/// 乱序。队列溢出采用尾丢弃，超过排队时限的包在下次入队或排空时清理。
pub struct ShaperQueue<T> {
    bucket: TokenBucket,
    limits: ShaperQueueConfig,
    queue: VecDeque<QueuedItem<T>>,
    queued_bytes: usize,
    deferred_packets: u64,
    deferred_bytes: u64,
    released_packets: u64,
    released_bytes: u64,
    dropped_packets: u64,
    dropped_bytes: u64,
    expired_packets: u64,
    expired_bytes: u64,
}

impl<T> ShaperQueue<T> {
    pub fn new(
        rate_bytes_per_sec: u64,
        burst_bytes: u64,
        now: Instant,
        limits: ShaperQueueConfig,
    ) -> Self {
        Self {
            bucket: TokenBucket::new(rate_bytes_per_sec, burst_bytes, now),
            limits,
            queue: VecDeque::new(),
            queued_bytes: 0,
            deferred_packets: 0,
            deferred_bytes: 0,
            released_packets: 0,
            released_bytes: 0,
            dropped_packets: 0,
            dropped_bytes: 0,
            expired_packets: 0,
            expired_bytes: 0,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.bucket.is_enabled()
    }

    pub fn push(
        &mut self,
        now: Instant,
        payload: T,
        bytes: usize,
    ) -> ShaperPush {
        self.push_lazy(now, || payload, bytes)
    }

    /// 仅在确实需要入队时才构造 payload，避免 Ready/Dropped 路径上的克隆。
    pub fn push_lazy<F>(
        &mut self,
        now: Instant,
        make_payload: F,
        bytes: usize,
    ) -> ShaperPush
    where
        F: FnOnce() -> T,
    {
        if !self.bucket.is_enabled() {
            return ShaperPush::Ready;
        }
        self.prune_expired(now);
        if self.queue.is_empty() && self.bucket.allow(now, bytes) {
            return ShaperPush::Ready;
        }
        if self.bucket.time_until_tokens(now, bytes).is_none() {
            self.record_drop(bytes);
            return ShaperPush::Dropped;
        }
        if self.limits.max_packets == 0
            || self.queue.len() >= self.limits.max_packets
            || self.limits.max_bytes == 0
            || self.queued_bytes.saturating_add(bytes) > self.limits.max_bytes
            || self.limits.max_delay.is_zero()
        {
            self.record_drop(bytes);
            return ShaperPush::Dropped;
        }
        self.queued_bytes += bytes;
        self.deferred_packets = self.deferred_packets.saturating_add(1);
        self.deferred_bytes = self
            .deferred_bytes
            .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
        self.queue.push_back(QueuedItem {
            payload: make_payload(),
            bytes,
            enqueued_at: now,
        });
        ShaperPush::Queued
    }

    /// 释放当前令牌允许发送的所有队首数据。回调顺序与入队顺序一致。
    pub fn drain_ready<F>(&mut self, now: Instant, mut ready: F)
    where
        F: FnMut(T, usize),
    {
        self.prune_expired(now);
        loop {
            let Some(front) = self.queue.front() else {
                break;
            };
            if !self.bucket.allow(now, front.bytes) {
                break;
            }
            let Some(item) = self.queue.pop_front() else {
                break;
            };
            self.queued_bytes = self.queued_bytes.saturating_sub(item.bytes);
            self.released_packets = self.released_packets.saturating_add(1);
            self.released_bytes = self
                .released_bytes
                .saturating_add(u64::try_from(item.bytes).unwrap_or(u64::MAX));
            ready(item.payload, item.bytes);
        }
    }

    /// 返回下一件需要处理的事件时间：队首获得令牌的时间或过期时间。
    pub fn next_deadline(&mut self, now: Instant) -> Option<Instant> {
        if self.queue.is_empty() || !self.bucket.is_enabled() {
            return None;
        }
        let front = self.queue.front()?;
        let delay = self
            .bucket
            .time_until_tokens(now, front.bytes)
            .unwrap_or_else(|| self.limits.max_delay);
        let ready_at = now.checked_add(delay)?;
        let expire_at = front
            .enqueued_at
            .checked_add(self.limits.max_delay)?;
        Some(ready_at.min(expire_at))
    }

    pub fn stats(&self) -> ShaperQueueStats {
        ShaperQueueStats {
            queued_packets: self.queue.len(),
            queued_bytes: self.queued_bytes,
            deferred_packets: self.deferred_packets,
            deferred_bytes: self.deferred_bytes,
            released_packets: self.released_packets,
            released_bytes: self.released_bytes,
            dropped_packets: self.dropped_packets,
            dropped_bytes: self.dropped_bytes,
            expired_packets: self.expired_packets,
            expired_bytes: self.expired_bytes,
        }
    }

    /// 丢弃不再允许传输的任务并修正排队字节数；不计作限流丢包。
    pub fn retain<F>(&mut self, mut keep: F) -> usize
    where
        F: FnMut(&T) -> bool,
    {
        let before = self.queue.len();
        let mut queued_bytes = 0usize;
        self.queue.retain(|item| {
            let retained = keep(&item.payload);
            if retained {
                queued_bytes = queued_bytes.saturating_add(item.bytes);
            }
            retained
        });
        self.queued_bytes = queued_bytes;
        before.saturating_sub(self.queue.len())
    }

    fn prune_expired(&mut self, now: Instant) {
        while self.queue.front().is_some_and(|item| {
            now.saturating_duration_since(item.enqueued_at)
                >= self.limits.max_delay
        }) {
            let Some(item) = self.queue.pop_front() else {
                break;
            };
            self.queued_bytes = self.queued_bytes.saturating_sub(item.bytes);
            let bytes = u64::try_from(item.bytes).unwrap_or(u64::MAX);
            self.dropped_packets = self.dropped_packets.saturating_add(1);
            self.dropped_bytes = self.dropped_bytes.saturating_add(bytes);
            self.expired_packets = self.expired_packets.saturating_add(1);
            self.expired_bytes = self.expired_bytes.saturating_add(bytes);
        }
    }

    fn record_drop(&mut self, bytes: usize) {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        self.dropped_packets = self.dropped_packets.saturating_add(1);
        self.dropped_bytes = self.dropped_bytes.saturating_add(bytes);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn kbps_conversion_saturates_without_overflow() {
        assert_eq!(kbps_to_bytes_per_sec(0), 0);
        assert_eq!(kbps_to_bytes_per_sec(8), 1000);
        assert_eq!(kbps_to_bytes_per_sec(1), 125);
        assert_eq!(kbps_to_bytes_per_sec(u64::MAX), u64::MAX / 8);
    }

    #[test]
    fn bucket_enforces_rate_and_refills_over_time() {
        let start = Instant::now();
        let mut bucket = TokenBucket::new(1_000, 1_000, start);
        assert!(bucket.allow(start, 1_000));
        assert!(!bucket.allow(start, 1));
        assert!(bucket.allow(start + Duration::from_millis(500), 500));
        assert!(!bucket.allow(start + Duration::from_millis(500), 1));
        assert!(bucket.allow(start + Duration::from_millis(1_500), 1_000));
    }

    #[test]
    fn bucket_rejects_packets_larger_than_burst_and_unlimited_always_allows() {
        let start = Instant::now();
        let mut bucket = TokenBucket::new(100, 500, start);
        assert!(!bucket.allow(start, 501));
        let mut unlimited = TokenBucket::unlimited(start);
        assert!(unlimited.allow(start, 1_000_000));
        assert!(!unlimited.is_enabled());
    }

    #[test]
    fn bucket_reconfigure_preserves_tokens_and_never_adds_free_burst() {
        let start = Instant::now();
        let mut bucket = TokenBucket::new(1_000, 1_000, start);
        assert!(bucket.charge(start, 900));
        bucket.reconfigure(start, 2_000, 4_000);
        assert_eq!(bucket.rate_bytes_per_sec(), 2_000);
        assert_eq!(bucket.burst_bytes(), 4_000);
        assert!(!bucket.allow(start, 101));
        assert!(bucket.allow(start, 100));

        bucket.reconfigure(start, 2_000, 500);
        assert_eq!(bucket.burst_bytes(), 500);
        assert!(!bucket.allow(start, 501));

        bucket.reconfigure(start, 0, 1_000);
        assert!(!bucket.is_enabled());
        assert!(bucket.allow(start, 1_000_000));

        bucket.reconfigure(start, 1_000, 600);
        assert!(bucket.allow(start, 600));
        assert!(!bucket.allow(start, 1));
    }

    #[test]
    fn time_until_tokens_reports_deficit_and_impossible_cost() {
        let start = Instant::now();
        let mut bucket = TokenBucket::new(1_000, 1_000, start);
        assert_eq!(
            bucket.time_until_tokens(start, 1_000),
            Some(Duration::ZERO)
        );
        assert!(bucket.allow(start, 1_000));
        assert_eq!(
            bucket.time_until_tokens(start, 250),
            Some(Duration::from_millis(250))
        );
        assert_eq!(bucket.time_until_tokens(start, 1_001), None);
    }

    #[test]
    fn shaper_queues_in_fifo_order_and_releases_without_reordering() {
        let start = Instant::now();
        let mut queue =
            ShaperQueue::new(1_000, 1_000, start, ShaperQueueConfig::default());
        assert_eq!(queue.push(start, 1, 1_000), ShaperPush::Ready);
        assert_eq!(queue.push(start, 2, 500), ShaperPush::Queued);
        assert_eq!(queue.push(start, 3, 100), ShaperPush::Queued);

        let mut released = Vec::new();
        queue.drain_ready(start, |item, _| released.push(item));
        assert!(released.is_empty());
        queue.drain_ready(
            start + Duration::from_millis(500),
            |item, _| released.push(item),
        );
        assert_eq!(released, vec![2]);
        queue.drain_ready(
            start + Duration::from_millis(600),
            |item, _| released.push(item),
        );
        assert_eq!(released, vec![2, 3]);
    }

    #[test]
    fn shaper_drops_new_work_when_bounded_queue_is_full() {
        let start = Instant::now();
        let limits = ShaperQueueConfig {
            max_packets: 1,
            max_bytes: 500,
            max_delay: Duration::from_millis(100),
        };
        let mut queue = ShaperQueue::new(1_000, 1_000, start, limits);
        assert_eq!(queue.push(start, 1, 1_000), ShaperPush::Ready);
        assert_eq!(queue.push(start, 2, 400), ShaperPush::Queued);
        assert_eq!(queue.push(start, 3, 100), ShaperPush::Dropped);
        assert_eq!(queue.stats().dropped_packets, 1);
        assert_eq!(queue.stats().queued_packets, 1);
    }

    #[test]
    fn shaper_expires_delayed_packets_and_reports_them() {
        let start = Instant::now();
        let limits = ShaperQueueConfig {
            max_packets: 4,
            max_bytes: 2_000,
            max_delay: Duration::from_millis(100),
        };
        let mut queue = ShaperQueue::new(1_000, 1_000, start, limits);
        assert_eq!(queue.push(start, 1, 1_000), ShaperPush::Ready);
        assert_eq!(queue.push(start, 2, 1_000), ShaperPush::Queued);
        let mut released = Vec::new();
        queue.drain_ready(
            start + Duration::from_millis(100),
            |item, _| released.push(item),
        );
        assert!(released.is_empty());
        let stats = queue.stats();
        assert_eq!(stats.expired_packets, 1);
        assert_eq!(stats.dropped_packets, 1);
        assert_eq!(stats.queued_packets, 0);
    }

    #[test]
    fn disabled_shaper_never_queues() {
        let start = Instant::now();
        let mut queue =
            ShaperQueue::new(0, 0, start, ShaperQueueConfig::default());
        assert_eq!(queue.push(start, 1, 1_000_000), ShaperPush::Ready);
        assert_eq!(queue.stats().deferred_packets, 0);
        assert!(!queue.is_enabled());
    }

    #[test]
    fn shaper_retain_purges_tasks_and_keeps_byte_accounting_exact() {
        let start = Instant::now();
        let limits = ShaperQueueConfig {
            max_packets: 4,
            max_bytes: 1_000,
            max_delay: Duration::from_secs(10),
        };
        let mut queue = ShaperQueue::new(100, 100, start, limits);
        assert_eq!(queue.push(start, 1, 100), ShaperPush::Ready);
        assert_eq!(queue.push(start, 2, 70), ShaperPush::Queued);
        assert_eq!(queue.push(start, 3, 40), ShaperPush::Queued);
        assert_eq!(queue.retain(|item| *item != 2), 1);
        let stats = queue.stats();
        assert_eq!(stats.queued_packets, 1);
        assert_eq!(stats.queued_bytes, 40);
        let mut released = Vec::new();
        queue.drain_ready(start + Duration::from_secs(1), |item, _| {
            released.push(item);
        });
        assert_eq!(released, vec![3]);
        assert_eq!(queue.stats().queued_bytes, 0);
    }
}
