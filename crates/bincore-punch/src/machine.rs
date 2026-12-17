use std::net::SocketAddr;
use std::time::Instant;

use rand::RngCore;

use crate::probe::{decode_probe, encode_probe};
use crate::{PunchConfig, PunchError, PunchResult};

pub const MAX_PUNCH_CANDIDATES: usize = 32;
const KIND_PROBE: u8 = 0;
const KIND_ACK: u8 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PunchOutcome {
    Established(PunchResult),
    TimedOut { probes_sent: u32 },
}

#[derive(Clone, Debug, Default)]
pub struct PunchOutput {
    pub sends: Vec<(SocketAddr, Vec<u8>)>,
    pub outcome: Option<PunchOutcome>,
}

/// 不持有 socket 的同步打洞状态机，适合接入客户端的单 socket 事件循环。
///
/// 调用方负责发送 `PunchOutput::sends`。收到合法 `BCPR` PROBE 时，可用
/// [`punch_ack`] 生成应答；收到的 ACK 再交给每个活动状态机的
/// [`PunchInitiator::handle_datagram`]。
pub struct PunchInitiator {
    config: PunchConfig,
    nonce: [u8; 16],
    candidates: Vec<SocketAddr>,
    started: Instant,
    next_send: Instant,
    probes_sent: u32,
    finished: bool,
}

impl PunchInitiator {
    pub fn new(
        remote_candidates: &[SocketAddr],
        now: Instant,
        config: PunchConfig,
    ) -> Result<Self, PunchError> {
        let mut candidates = Vec::with_capacity(remote_candidates.len().min(MAX_PUNCH_CANDIDATES));
        for candidate in remote_candidates {
            if !candidates.contains(candidate) {
                candidates.push(*candidate);
                if candidates.len() > MAX_PUNCH_CANDIDATES {
                    return Err(PunchError::TooManyCandidates(candidates.len()));
                }
            }
        }
        if candidates.is_empty() {
            return Err(PunchError::NoCandidates);
        }
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        Ok(Self {
            config,
            nonce,
            candidates,
            started: now,
            next_send: now,
            probes_sent: 0,
            finished: false,
        })
    }

    pub fn nonce(&self) -> &[u8; 16] {
        &self.nonce
    }

    pub fn is_finished(&self) -> bool {
        self.finished
    }

    pub fn probes_sent(&self) -> u32 {
        self.probes_sent
    }

    pub fn remote_candidates(&self) -> &[SocketAddr] {
        &self.candidates
    }

    /// 到期后按固定间隔向全部候选发送 PROBE；超过总时限则返回超时。
    pub fn on_timer(&mut self, now: Instant) -> PunchOutput {
        if self.finished {
            return PunchOutput::default();
        }
        let deadline = self.started + self.config.timeout;
        if now >= deadline {
            self.finished = true;
            return PunchOutput {
                sends: Vec::new(),
                outcome: Some(PunchOutcome::TimedOut {
                    probes_sent: self.probes_sent,
                }),
            };
        }
        if now < self.next_send {
            return PunchOutput::default();
        }
        let probe = encode_probe(KIND_PROBE, &self.nonce).to_vec();
        let sends = self
            .candidates
            .iter()
            .map(|candidate| (*candidate, probe.clone()))
            .collect();
        self.probes_sent = self
            .probes_sent
            .saturating_add(self.candidates.len() as u32);
        self.next_send = now + self.config.interval;
        PunchOutput {
            sends,
            outcome: None,
        }
    }

    /// 只处理匹配本次 nonce 的 ACK；其他探测包由 [`punch_ack`] 或其他
    /// 状态机处理。任意来源发回的正确 nonce ACK 都可发现 peer-reflexive 地址。
    pub fn handle_datagram(
        &mut self,
        now: Instant,
        data: &[u8],
        from: SocketAddr,
    ) -> Option<PunchResult> {
        if self.finished || self.probes_sent == 0 {
            return None;
        }
        let (kind, nonce) = decode_probe(data)?;
        if kind != KIND_ACK || nonce != self.nonce {
            return None;
        }
        self.finished = true;
        Some(PunchResult {
            peer_addr: from,
            rtt: now.saturating_duration_since(self.started),
            probes_sent: self.probes_sent,
        })
    }
}

/// 对合法的 PROBE 生成同 nonce ACK；ACK 与其它报文返回 `None`。
pub fn punch_ack(data: &[u8]) -> Option<Vec<u8>> {
    let (kind, nonce) = decode_probe(data)?;
    (kind == KIND_PROBE).then(|| encode_probe(KIND_ACK, &nonce).to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn config() -> PunchConfig {
        PunchConfig {
            timeout: Duration::from_secs(1),
            interval: Duration::from_millis(100),
        }
    }

    fn candidate(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    #[test]
    fn probes_follow_interval_and_ack_establishes_with_reflexive_source() {
        let now = Instant::now();
        let mut machine =
            PunchInitiator::new(&[candidate(10), candidate(20), candidate(10)], now, config())
                .unwrap();
        assert_eq!(machine.remote_candidates().len(), 2);

        let first = machine.on_timer(now);
        assert_eq!(first.sends.len(), 2);
        assert!(first.outcome.is_none());
        assert!(machine.on_timer(now + Duration::from_millis(50)).sends.is_empty());

        let nonce = *machine.nonce();
        let ack = encode_probe(KIND_ACK, &nonce);
        let reflexive = candidate(30);
        let result = machine
            .handle_datagram(now + Duration::from_millis(60), &ack, reflexive)
            .unwrap();
        assert_eq!(result.peer_addr, reflexive);
        assert_eq!(result.probes_sent, 2);
        assert!(machine.is_finished());
        assert!(machine
            .handle_datagram(now + Duration::from_millis(70), &ack, reflexive)
            .is_none());
        assert!(machine.on_timer(now + Duration::from_millis(200)).sends.is_empty());
    }

    #[test]
    fn wrong_nonce_or_ack_before_probe_is_ignored() {
        let now = Instant::now();
        let mut machine =
            PunchInitiator::new(&[candidate(10)], now, config()).unwrap();
        let nonce = *machine.nonce();
        let ack = encode_probe(KIND_ACK, &nonce);
        assert!(machine.handle_datagram(now, &ack, candidate(20)).is_none());
        machine.on_timer(now);
        let mut wrong = ack;
        wrong[5] ^= 0xff;
        assert!(machine.handle_datagram(now, &wrong, candidate(20)).is_none());
        assert!(!machine.is_finished());
    }

    #[test]
    fn probe_is_answered_but_ack_is_not_reflected() {
        let nonce = [9u8; 16];
        let probe = encode_probe(KIND_PROBE, &nonce);
        let ack = punch_ack(&probe).unwrap();
        assert_eq!(decode_probe(&ack), Some((KIND_ACK, nonce)));
        assert!(punch_ack(&ack).is_none());
        assert!(punch_ack(b"not-a-probe").is_none());
    }

    #[test]
    fn empty_excessive_and_expired_attempts_are_reported() {
        let now = Instant::now();
        assert!(matches!(
            PunchInitiator::new(&[], now, config()),
            Err(PunchError::NoCandidates)
        ));
        let too_many: Vec<_> = (0..=MAX_PUNCH_CANDIDATES as u16)
            .map(|port| candidate(port + 1))
            .collect();
        assert!(matches!(
            PunchInitiator::new(&too_many, now, config()),
            Err(PunchError::TooManyCandidates(_))
        ));
        let mut machine =
            PunchInitiator::new(&[candidate(10)], now, config()).unwrap();
        machine.on_timer(now);
        let output = machine.on_timer(now + Duration::from_secs(1));
        assert!(output.sends.is_empty());
        assert_eq!(
            output.outcome,
            Some(PunchOutcome::TimedOut { probes_sent: 1 })
        );
        assert!(machine.is_finished());
    }
}
