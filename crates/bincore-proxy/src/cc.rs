//! 面向标准 KCP 代理的自适应拥塞控制、带宽估计与 pacing。
//!
//! KCP 自身提供可靠传输与滑动窗口，但缺少现代拥塞控制、带宽估计与发送节奏控制。
//! 这里在 KCP `send()` 之前控制进入网络的字节数与发送节奏，不改变 KCP 线格式。

use std::time::{Duration, Instant};

const MIN_RATE_SAMPLE_WINDOW: Duration = Duration::from_millis(100);

#[derive(Clone, Debug)]
pub struct CongestionConfig {
    pub mss: usize,
    pub initial_window: usize,
    pub min_window: usize,
    pub max_window: usize,
    /// bytes per second
    pub initial_rate: f64,
    pub min_rate: f64,
    pub max_rate: f64,
    pub pacing_gain: f64,
}

impl Default for CongestionConfig {
    fn default() -> Self {
        let mss = 1200;
        Self {
            mss,
            initial_window: 8 * mss,
            min_window: 4 * mss,
            max_window: 512 * mss,
            initial_rate: 256.0 * 1024.0,
            min_rate: 16.0 * 1024.0,
            max_rate: 32.0 * 1024.0 * 1024.0,
            pacing_gain: 1.25,
        }
    }
}

impl CongestionConfig {
    pub fn with_mss(mss: usize) -> Self {
        let mut config = Self::default();
        config.mss = mss.max(256);
        config.initial_window = 8 * config.mss;
        config.min_window = 4 * config.mss;
        config.max_window = 512 * config.mss;
        config
    }
}

#[derive(Debug)]
pub struct CongestionController {
    config: CongestionConfig,
    cwnd: f64,
    ssthresh: f64,
    srtt: Option<Duration>,
    rttvar: Duration,
    min_rtt: Option<Duration>,
    delivery_rate: f64,
    delivered_accumulator: u64,
    delivery_window_start: Option<Instant>,
    pacing_rate: f64,
    tokens: f64,
    last_refill: Instant,
    last_loss_at: Option<Instant>,
    loss_events: u64,
    ack_events: u64,
    paced_bytes: u64,
}

impl CongestionController {
    pub fn new(config: CongestionConfig, now: Instant) -> Self {
        let pacing_rate = config.initial_rate;
        Self {
            cwnd: config.initial_window as f64,
            ssthresh: config.max_window as f64,
            srtt: None,
            rttvar: Duration::ZERO,
            min_rtt: None,
            delivery_rate: pacing_rate,
            delivered_accumulator: 0,
            delivery_window_start: None,
            pacing_rate,
            tokens: 2.0 * config.mss as f64,
            last_refill: now,
            last_loss_at: None,
            loss_events: 0,
            ack_events: 0,
            paced_bytes: 0,
            config,
        }
    }

    pub fn update_mss(&mut self, mss: usize) {
        let mss = mss.max(256);
        let old_mss = self.config.mss;
        if mss == old_mss {
            return;
        }
        let scale = mss as f64 / old_mss as f64;
        self.config.mss = mss;
        self.config.initial_window = 8 * mss;
        self.config.min_window = 4 * mss;
        self.config.max_window = 512 * mss;
        self.cwnd = (self.cwnd * scale)
            .clamp(self.config.min_window as f64, self.config.max_window as f64);
        self.ssthresh = (self.ssthresh * scale).max(self.config.min_window as f64);
        self.tokens = self.tokens.min(2.0 * mss as f64);
    }

    pub fn cwnd(&self) -> usize {
        self.cwnd as usize
    }

    pub fn pacing_rate(&self) -> f64 {
        self.pacing_rate
    }

    pub fn delivery_rate(&self) -> f64 {
        self.delivery_rate
    }

    pub fn srtt(&self) -> Option<Duration> {
        self.srtt
    }

    pub fn rttvar(&self) -> Duration {
        self.rttvar
    }

    pub fn loss_events(&self) -> u64 {
        self.loss_events
    }

    pub fn ack_events(&self) -> u64 {
        self.ack_events
    }

    pub fn paced_bytes(&self) -> u64 {
        self.paced_bytes
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last_refill);
        self.last_refill = now;
        if elapsed.is_zero() {
            return;
        }
        let capacity = 2.0 * self.config.mss as f64;
        let added = self.pacing_rate * elapsed.as_secs_f64();
        self.tokens = (self.tokens + added).min(capacity);
    }

    pub fn on_ack(&mut self, now: Instant, acked_bytes: usize, rtt: Duration) {
        if acked_bytes == 0 {
            return;
        }
        self.ack_events += 1;
        self.refill(now);

        if rtt > Duration::ZERO && rtt < Duration::from_secs(10) {
            self.min_rtt = Some(match self.min_rtt {
                Some(current) => current.min(rtt),
                None => rtt,
            });
            match self.srtt {
                None => {
                    self.srtt = Some(rtt);
                    self.rttvar = rtt / 2;
                }
                Some(srtt) => {
                    let diff = if rtt > srtt {
                        rtt - srtt
                    } else {
                        srtt - rtt
                    };
                    self.rttvar = (self.rttvar * 3 + diff) / 4;
                    self.srtt = Some((srtt * 7 + rtt) / 8);
                }
            }
        }

        let acked = acked_bytes as f64;
        if self.cwnd < self.ssthresh {
            self.cwnd += acked;
        } else {
            self.cwnd += (self.config.mss as f64) * acked / self.cwnd.max(1.0);
        }
        self.cwnd = self
            .cwnd
            .clamp(self.config.min_window as f64, self.config.max_window as f64);

        self.delivered_accumulator += acked_bytes as u64;
        let window = self
            .srtt
            .unwrap_or(MIN_RATE_SAMPLE_WINDOW)
            .max(MIN_RATE_SAMPLE_WINDOW);
        let start = self.delivery_window_start.get_or_insert(now);
        let elapsed = now.saturating_duration_since(*start);
        if elapsed >= window && elapsed > Duration::ZERO {
            let sample =
                self.delivered_accumulator as f64 / elapsed.as_secs_f64();
            self.delivery_rate = self.delivery_rate * 0.6 + sample * 0.4;
            self.delivered_accumulator = 0;
            self.delivery_window_start = Some(now);
            self.refresh_pacing_rate();
        }
    }

    fn refresh_pacing_rate(&mut self) {
        let target = (self.delivery_rate * self.config.pacing_gain)
            .clamp(self.config.min_rate, self.config.max_rate);
        self.pacing_rate = target;
    }

    /// 记录一次丢包/重传信号。一个 RTT 内只收缩一次，避免同一拥塞事件反复减窗。
    pub fn on_loss(&mut self, now: Instant) {
        self.refill(now);
        if let Some(last) = self.last_loss_at {
            let guard = self.srtt.unwrap_or(Duration::from_millis(80));
            if now.saturating_duration_since(last) < guard {
                return;
            }
        }
        self.last_loss_at = Some(now);
        self.loss_events += 1;
        let floor = self.config.min_window as f64;
        self.ssthresh = (self.cwnd * 0.5).max(floor);
        self.cwnd = self.ssthresh;
        self.pacing_rate =
            (self.pacing_rate * 0.85).max(self.config.min_rate);
        self.tokens = self.tokens.min(self.config.mss as f64);
    }

    /// 根据当前在途字节与 pacing 令牌计算本 tick 可注入 KCP 的字节数。
    pub fn take_allowance(
        &mut self,
        now: Instant,
        in_flight: usize,
        desired: usize,
    ) -> usize {
        self.refill(now);
        if desired == 0 {
            return 0;
        }
        let cwnd_room = (self.cwnd as usize).saturating_sub(in_flight);
        if cwnd_room == 0 {
            return 0;
        }
        let token_allowance = self.tokens.floor() as usize;
        let allowed = desired.min(cwnd_room).min(token_allowance);
        if allowed == 0 {
            return 0;
        }
        self.tokens -= allowed as f64;
        self.paced_bytes += allowed as u64;
        allowed
    }

    /// 下一次 pacing 令牌足够发送至少 `needed` 字节的等待时间。
    pub fn time_until_tokens(&self, now: Instant, needed: usize) -> Duration {
        let needed = needed.min(self.config.mss.max(1)) as f64;
        let mut tokens = self.tokens;
        let elapsed = now.saturating_duration_since(self.last_refill);
        tokens = (tokens + self.pacing_rate * elapsed.as_secs_f64())
            .min(2.0 * self.config.mss as f64);
        if tokens >= needed {
            return Duration::ZERO;
        }
        let missing = needed - tokens;
        Duration::from_secs_f64((missing / self.pacing_rate).clamp(0.0, 1.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slow_start_then_congestion_avoidance_and_loss_reduction() {
        let start = Instant::now();
        let config = CongestionConfig::with_mss(1200);
        let mut cc = CongestionController::new(config, start);
        let initial = cc.cwnd();
        for step in 1..=6 {
            cc.on_ack(
                start + Duration::from_millis(20 * step),
                1200,
                Duration::from_millis(20),
            );
        }
        assert!(cc.cwnd() > initial);
        let grown = cc.cwnd();
        cc.on_loss(start + Duration::from_millis(200));
        assert!(cc.cwnd() <= grown / 2 + 1200);
        let after_loss = cc.cwnd();
        cc.on_loss(start + Duration::from_millis(205));
        assert_eq!(cc.cwnd(), after_loss);
        cc.on_loss(start + Duration::from_millis(400));
        assert!(cc.cwnd() < after_loss);
    }

    #[test]
    fn pacing_limits_burst_and_recovers_tokens_over_time() {
        let start = Instant::now();
        let mut cc = CongestionController::new(
            CongestionConfig::with_mss(1000),
            start,
        );
        let first = cc.take_allowance(start, 0, 100_000);
        assert!(first <= 2000);
        assert_eq!(cc.take_allowance(start, 0, 100_000), 0);
        let later = start + Duration::from_millis(50);
        let second = cc.take_allowance(later, 0, 100_000);
        assert!(second > 0);
        assert!(second <= 2000);
    }

    #[test]
    fn cwnd_limits_inflight_bytes() {
        let start = Instant::now();
        let mut cc = CongestionController::new(
            CongestionConfig::with_mss(1000),
            start,
        );
        let cwnd = cc.cwnd();
        assert_eq!(cc.take_allowance(start, cwnd, 10_000), 0);
        assert!(cc.take_allowance(start, cwnd - 500, 10_000) <= 500);
    }
}
