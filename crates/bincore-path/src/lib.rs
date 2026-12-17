//! 每对节点的多路径管理：质量评分、健康判定、滞回切换与热备。
//!
//! 所有时间均由调用方传入（单调毫秒），模块本身不读时钟，便于确定性测试。

use thiserror::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PathId(pub u64);

/// 路径类型决定了基础代价：局域网 < 公网直连 < 中继。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PathKind {
    Lan,
    Direct,
    Relay,
}

impl PathKind {
    pub fn base_penalty_ms(self) -> f64 {
        match self {
            PathKind::Lan => 0.0,
            PathKind::Direct => 5.0,
            PathKind::Relay => 60.0,
        }
    }

    pub fn is_direct(self) -> bool {
        matches!(self, PathKind::Lan | PathKind::Direct)
    }
}

/// 单次探测样本；`loss` 为 0.0..=1.0。
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PathSample {
    pub rtt_ms: f64,
    pub jitter_ms: f64,
    pub loss: f64,
}

impl PathSample {
    pub fn new(rtt_ms: f64, jitter_ms: f64, loss: f64) -> Self {
        Self {
            rtt_ms,
            jitter_ms,
            loss,
        }
    }

    pub fn good(rtt_ms: f64) -> Self {
        Self::new(rtt_ms, 0.0, 0.0)
    }

    fn sanitized(self) -> Self {
        Self {
            rtt_ms: self.rtt_ms.max(0.0),
            jitter_ms: self.jitter_ms.max(0.0),
            loss: self.loss.clamp(0.0, 1.0),
        }
    }
}

/// EWMA 平滑后的链路质量。
#[derive(Clone, Copy, Debug, PartialEq, Default)]
pub struct Quality {
    pub rtt_ms: f64,
    pub jitter_ms: f64,
    pub loss: f64,
    pub samples: u32,
}

impl Quality {
    pub fn update(&mut self, sample: &PathSample, alpha: f64) {
        let sample = sample.sanitized();
        let alpha = alpha.clamp(0.0, 1.0);
        if self.samples == 0 {
            self.rtt_ms = sample.rtt_ms;
            self.jitter_ms = sample.jitter_ms;
            self.loss = sample.loss;
        } else {
            self.rtt_ms = self.rtt_ms * (1.0 - alpha) + sample.rtt_ms * alpha;
            self.jitter_ms = self.jitter_ms * (1.0 - alpha) + sample.jitter_ms * alpha;
            self.loss = self.loss * (1.0 - alpha) + sample.loss * alpha;
        }
        self.samples += 1;
    }

    /// 越小越好：基础类型代价 + RTT + 0.5*抖动 + 300ms*丢包率。
    pub fn score(&self, kind: PathKind) -> f64 {
        kind.base_penalty_ms() + self.rtt_ms + 0.5 * self.jitter_ms + 300.0 * self.loss
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PathConfig {
    pub ewma_alpha: f64,
    /// 连续失败达到该次数即判定路径不可用。
    pub failure_threshold: u32,
    /// 超过该时间没有有效样本则判定路径过期。
    pub dead_after_ms: u64,
    /// 新路径必须比当前路径好至少该比例才切换（防抖）。
    pub hysteresis_ratio: f64,
    /// 正常切换的最小间隔；当前路径失效时不受限制。
    pub min_switch_interval_ms: u64,
    /// 按流稳定分配到多条健康路径，而不是只使用当前最佳路径。
    pub multipath: bool,
    /// 参与流量分担的健康路径上限。
    pub max_active_paths: usize,
}

impl Default for PathConfig {
    fn default() -> Self {
        Self {
            ewma_alpha: 0.2,
            failure_threshold: 3,
            dead_after_ms: 5_000,
            hysteresis_ratio: 0.15,
            min_switch_interval_ms: 2_000,
            multipath: false,
            max_active_paths: 4,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PathError {
    #[error("unknown path {0:?}")]
    UnknownPath(PathId),
}

#[derive(Clone, Copy, Debug)]
struct PathEntry {
    id: PathId,
    kind: PathKind,
    quality: Option<Quality>,
    last_sample_ms: Option<u64>,
    consecutive_failures: u32,
}

impl PathEntry {
    fn usable(&self, now_ms: u64, config: &PathConfig) -> bool {
        if self.consecutive_failures >= config.failure_threshold {
            return false;
        }
        let Some(last) = self.last_sample_ms else {
            return false;
        };
        now_ms.saturating_sub(last) <= config.dead_after_ms && self.quality.is_some()
    }

    fn score(&self) -> Option<f64> {
        self.quality.map(|quality| quality.score(self.kind))
    }
}

/// 一个 peer 的多路径管理器。
#[derive(Clone, Debug)]
pub struct PathManager {
    config: PathConfig,
    paths: Vec<PathEntry>,
    current: Option<PathId>,
    last_switch_ms: Option<u64>,
}

impl PathManager {
    pub fn new(config: PathConfig) -> Self {
        Self {
            config,
            paths: Vec::new(),
            current: None,
            last_switch_ms: None,
        }
    }

    pub fn config(&self) -> &PathConfig {
        &self.config
    }

    pub fn add_path(&mut self, id: PathId, kind: PathKind) {
        if !self.paths.iter().any(|path| path.id == id) {
            self.paths.push(PathEntry {
                id,
                kind,
                quality: None,
                last_sample_ms: None,
                consecutive_failures: 0,
            });
        }
    }

    pub fn record_sample(
        &mut self,
        id: PathId,
        now_ms: u64,
        sample: PathSample,
    ) -> Result<(), PathError> {
        let entry = self
            .paths
            .iter_mut()
            .find(|path| path.id == id)
            .ok_or(PathError::UnknownPath(id))?;
        entry
            .quality
            .get_or_insert_with(Quality::default)
            .update(&sample, self.config.ewma_alpha);
        entry.last_sample_ms = Some(now_ms);
        entry.consecutive_failures = 0;
        Ok(())
    }

    pub fn record_failure(&mut self, id: PathId, _now_ms: u64) -> Result<(), PathError> {
        let entry = self
            .paths
            .iter_mut()
            .find(|path| path.id == id)
            .ok_or(PathError::UnknownPath(id))?;
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        Ok(())
    }

    /// 将路径立即标记为不可用，例如当前路径探测超时，用于绕过切换冷却。
    pub fn mark_failed(&mut self, id: PathId, _now_ms: u64) -> Result<(), PathError> {
        let entry = self
            .paths
            .iter_mut()
            .find(|path| path.id == id)
            .ok_or(PathError::UnknownPath(id))?;
        entry.consecutive_failures = self.config.failure_threshold.max(1);
        Ok(())
    }

    pub fn has_usable_path(&self, now_ms: u64) -> bool {
        self.best_usable(now_ms).is_some()
    }

    pub fn current(&self) -> Option<PathId> {
        self.current
    }

    pub fn current_kind(&self) -> Option<PathKind> {
        let current = self.current?;
        self.paths
            .iter()
            .find(|path| path.id == current)
            .map(|path| path.kind)
    }

    pub fn is_usable(&self, id: PathId, now_ms: u64) -> Option<bool> {
        self.paths
            .iter()
            .find(|path| path.id == id)
            .map(|path| path.usable(now_ms, &self.config))
    }

    pub fn score(&self, id: PathId) -> Option<f64> {
        self.paths
            .iter()
            .find(|path| path.id == id)
            .and_then(PathEntry::score)
    }

    /// 当前参与聚合的路径，按质量从好到坏排序。
    pub fn active_paths(&self, now_ms: u64) -> Vec<PathId> {
        let mut paths: Vec<&PathEntry> = self
            .paths
            .iter()
            .filter(|path| path.usable(now_ms, &self.config))
            .collect();
        paths.sort_by(|left, right| {
            left.score()
                .unwrap_or(f64::INFINITY)
                .total_cmp(&right.score().unwrap_or(f64::INFINITY))
                .then_with(|| left.kind.cmp(&right.kind))
                .then_with(|| left.id.cmp(&right.id))
        });
        if !self.config.multipath {
            let selected = self
                .current
                .filter(|id| {
                    self.paths.iter().any(|path| {
                        path.id == *id
                            && path.usable(now_ms, &self.config)
                    })
                })
                .or_else(|| paths.first().map(|path| path.id));
            return selected.into_iter().collect();
        }
        paths
            .into_iter()
            .take(self.config.max_active_paths.max(1))
            .map(|path| path.id)
            .collect()
    }

    /// 为一条流选择路径。相同 `flow_hash` 在同组健康路径中保持稳定，并按照
    /// 质量权重分配；某条路径失效时，仅受影响的流重新选择。
    pub fn select_path(
        &self,
        now_ms: u64,
        flow_hash: u64,
    ) -> Option<PathId> {
        let active = self.active_paths(now_ms);
        if !self.config.multipath || active.len() <= 1 {
            return active.first().copied();
        }
        active.into_iter().max_by(|left, right| {
            let left_weight = self
                .score(*left)
                .map(path_weight)
                .unwrap_or(f64::MIN_POSITIVE);
            let right_weight = self
                .score(*right)
                .map(path_weight)
                .unwrap_or(f64::MIN_POSITIVE);
            path_affinity(flow_hash, *left)
                .powf(1.0 / left_weight)
                .total_cmp(
                    &path_affinity(flow_hash, *right)
                        .powf(1.0 / right_weight),
                )
                .then_with(|| right.cmp(left))
        })
    }

    fn best_usable(&self, now_ms: u64) -> Option<PathId> {
        self.paths
            .iter()
            .filter(|path| path.usable(now_ms, &self.config))
            .min_by(|left, right| {
                let left_score = left.score().unwrap_or(f64::INFINITY);
                let right_score = right.score().unwrap_or(f64::INFINITY);
                left_score
                    .total_cmp(&right_score)
                    .then_with(|| left.kind.cmp(&right.kind))
                    .then_with(|| left.id.cmp(&right.id))
            })
            .map(|path| path.id)
    }

    /// 重新评估并切换；返回发生切换后的新路径。
    pub fn rebalance(&mut self, now_ms: u64) -> Option<PathId> {
        let best = self.best_usable(now_ms);
        match self.current {
            None => {
                if let Some(best) = best {
                    self.switch_to(best, now_ms);
                }
                best
            }
            Some(current) => {
                let current_usable = self
                    .paths
                    .iter()
                    .find(|path| path.id == current)
                    .is_some_and(|path| path.usable(now_ms, &self.config));
                let Some(best) = best else {
                    return None;
                };
                if best == current {
                    return None;
                }
                if !current_usable {
                    self.switch_to(best, now_ms);
                    return Some(best);
                }
                let cooldown_elapsed = self
                    .last_switch_ms
                    .map(|last| now_ms.saturating_sub(last) >= self.config.min_switch_interval_ms)
                    .unwrap_or(true);
                if !cooldown_elapsed {
                    return None;
                }
                let current_score = self
                    .paths
                    .iter()
                    .find(|path| path.id == current)
                    .and_then(PathEntry::score)
                    .unwrap_or(f64::INFINITY);
                let best_score = self.score(best).unwrap_or(f64::INFINITY);
                let threshold = current_score * (1.0 - self.config.hysteresis_ratio);
                if best_score < threshold {
                    self.switch_to(best, now_ms);
                    Some(best)
                } else {
                    None
                }
            }
        }
    }

    fn switch_to(&mut self, id: PathId, now_ms: u64) {
        self.current = Some(id);
        self.last_switch_ms = Some(now_ms);
    }
}

fn path_weight(score: f64) -> f64 {
    (1_000.0 / (score.max(0.0) + 20.0)).max(1.0)
}

fn path_affinity(flow_hash: u64, path: PathId) -> f64 {
    let mixed = mix64(flow_hash ^ mix64(path.0));
    let numerator = (mixed >> 11) as f64 + 1.0;
    let denominator = ((1u64 << 53) as f64) + 1.0;
    numerator / denominator
}

fn mix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manager_with_direct_and_relay() -> (PathManager, PathId, PathId) {
        let mut manager = PathManager::new(PathConfig::default());
        let relay = PathId(1);
        let direct = PathId(2);
        manager.add_path(relay, PathKind::Relay);
        manager.add_path(direct, PathKind::Direct);
        (manager, direct, relay)
    }

    #[test]
    fn prefers_direct_path_when_scores_are_similar() {
        let (mut manager, direct, relay) = manager_with_direct_and_relay();
        manager.record_sample(relay, 0, PathSample::good(10.0)).unwrap();
        manager.record_sample(direct, 0, PathSample::good(20.0)).unwrap();
        assert_eq!(manager.rebalance(0), Some(direct));
        assert_eq!(manager.current_kind(), Some(PathKind::Direct));
    }

    #[test]
    fn switches_to_relay_after_sustained_degradation_and_cooldown() {
        let (mut manager, direct, relay) = manager_with_direct_and_relay();
        manager.record_sample(relay, 0, PathSample::good(20.0)).unwrap();
        manager.record_sample(direct, 0, PathSample::good(20.0)).unwrap();
        assert_eq!(manager.rebalance(0), Some(direct));

        for step in 1..=10 {
            manager
                .record_sample(direct, step * 100, PathSample::new(400.0, 30.0, 0.1))
                .unwrap();
            manager.record_sample(relay, step * 100, PathSample::good(20.0)).unwrap();
        }
        // 还在切换冷却期内，不切。
        assert_eq!(manager.rebalance(1_500), None);
        assert_eq!(manager.current(), Some(direct));
        // 冷却结束且 relay 明显更好。
        assert_eq!(manager.rebalance(2_500), Some(relay));
        assert_eq!(manager.current_kind(), Some(PathKind::Relay));
    }

    #[test]
    fn hysteresis_blocks_marginal_switches() {
        let (mut manager, direct, relay) = manager_with_direct_and_relay();
        manager.record_sample(relay, 0, PathSample::good(20.0)).unwrap();
        manager.record_sample(direct, 0, PathSample::good(100.0)).unwrap();
        assert_eq!(manager.rebalance(0), Some(relay));

        // relay 目前 80 分；direct 105 分。让 relay 主动变好，需要击败 15% 滞回。
        manager.record_sample(relay, 3_000, PathSample::good(30.0)).unwrap();
        assert_eq!(manager.rebalance(3_000), None);

        let mut switched = None;
        for step in 1..=30 {
            let now = 3_000 + step * 100;
            manager.record_sample(relay, now, PathSample::good(100.0)).unwrap();
            manager.record_sample(direct, now, PathSample::good(5.0)).unwrap();
            if let Some(new_path) = manager.rebalance(now) {
                switched = Some((now, new_path));
                break;
            }
        }
        // 持续采样后 direct 分数显著优于 relay，越过滞回阈值后切回。
        let (_switched_at, new_path) = switched.expect("direct should eventually win");
        assert_eq!(new_path, direct);
        assert_eq!(manager.current(), Some(direct));
    }

    #[test]
    fn failed_current_path_switches_immediately_bypassing_cooldown() {
        let (mut manager, direct, relay) = manager_with_direct_and_relay();
        manager.record_sample(relay, 0, PathSample::good(20.0)).unwrap();
        manager.record_sample(direct, 0, PathSample::good(20.0)).unwrap();
        assert_eq!(manager.rebalance(0), Some(direct));

        for _ in 0..3 {
            manager.record_failure(direct, 100).unwrap();
        }
        assert_eq!(manager.is_usable(direct, 100), Some(false));
        assert_eq!(manager.rebalance(100), Some(relay));
        assert_eq!(manager.current_kind(), Some(PathKind::Relay));

        // 直连恢复：样本清零失败计数，但需要冷却并明显更好才切回。
        for step in 1..=20 {
            manager.record_sample(direct, 200 + step * 50, PathSample::good(5.0)).unwrap();
        }
        assert_eq!(manager.rebalance(1_500), None);
        assert_eq!(manager.rebalance(2_200), Some(direct));
    }

    #[test]
    fn stale_path_is_not_usable() {
        let (mut manager, direct, relay) = manager_with_direct_and_relay();
        manager.record_sample(relay, 0, PathSample::good(20.0)).unwrap();
        manager.record_sample(direct, 0, PathSample::good(5.0)).unwrap();
        assert_eq!(manager.rebalance(0), Some(direct));
        manager.record_sample(relay, 6_000, PathSample::good(20.0)).unwrap();
        assert_eq!(manager.is_usable(direct, 6_000), Some(false));
        assert_eq!(manager.rebalance(6_000), Some(relay));
    }

    #[test]
    fn unknown_path_is_reported() {
        let mut manager = PathManager::new(PathConfig::default());
        assert_eq!(
            manager.record_sample(PathId(9), 0, PathSample::good(1.0)),
            Err(PathError::UnknownPath(PathId(9)))
        );
    }

    #[test]
    fn mark_failed_switches_to_backup_immediately() {
        let (mut manager, direct, relay) = manager_with_direct_and_relay();
        manager.record_sample(direct, 0, PathSample::good(10.0)).unwrap();
        manager.record_sample(relay, 0, PathSample::good(30.0)).unwrap();
        assert_eq!(manager.rebalance(0), Some(direct));
        manager.mark_failed(direct, 100).unwrap();
        assert!(!manager.is_usable(direct, 100).unwrap());
        assert_eq!(manager.rebalance(100), Some(relay));
        assert_eq!(manager.current(), Some(relay));
    }

    #[test]
    fn multipath_is_disabled_by_default() {
        let (manager, direct, _) = manager_with_direct_and_relay();
        assert!(!manager.config().multipath);
        assert!(manager.active_paths(0).is_empty());
        assert_eq!(manager.select_path(0, 7), None);
        assert_ne!(direct, PathId(0));
    }

    #[test]
    fn multipath_keeps_a_flow_sticky_and_distributes_other_flows() {
        let config = PathConfig {
            multipath: true,
            ..PathConfig::default()
        };
        let mut manager = PathManager::new(config);
        let relay = PathId(1);
        let direct = PathId(2);
        manager.add_path(relay, PathKind::Relay);
        manager.add_path(direct, PathKind::Direct);
        manager.record_sample(relay, 0, PathSample::good(20.0)).unwrap();
        manager.record_sample(direct, 0, PathSample::good(20.0)).unwrap();
        assert_eq!(manager.rebalance(0), Some(direct));

        let first = manager.select_path(0, 42);
        assert!(first.is_some());
        for _ in 0..20 {
            assert_eq!(manager.select_path(0, 42), first);
        }
        let mut selected = std::collections::HashSet::new();
        for flow in 0..2_000 {
            selected.insert(manager.select_path(0, flow).unwrap());
        }
        assert_eq!(selected.len(), 2);
    }

    #[test]
    fn failed_multipath_choice_moves_to_remaining_healthy_path() {
        let config = PathConfig {
            multipath: true,
            ..PathConfig::default()
        };
        let mut manager = PathManager::new(config);
        let relay = PathId(1);
        let direct = PathId(2);
        manager.add_path(relay, PathKind::Relay);
        manager.add_path(direct, PathKind::Direct);
        manager.record_sample(relay, 0, PathSample::good(20.0)).unwrap();
        manager.record_sample(direct, 0, PathSample::good(20.0)).unwrap();
        manager.rebalance(0);
        let relay_flow = (0..10_000)
            .find(|flow| manager.select_path(0, *flow) == Some(relay))
            .expect("some flow should use the healthy relay");
        manager.mark_failed(relay, 100).unwrap();
        assert_eq!(manager.select_path(100, relay_flow), Some(direct));
        assert_eq!(manager.active_paths(100), vec![direct]);
    }
}
