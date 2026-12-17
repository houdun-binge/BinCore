use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout_at};

use crate::PunchError;

/// 打洞探测包魔数：`BCPR || kind(1) || nonce(16)`。
pub const PROBE_MAGIC: [u8; 4] = *b"BCPR";
const PROBE_PACKET_LEN: usize = 4 + 1 + 16;
const KIND_PROBE: u8 = 0;
const KIND_ACK: u8 = 1;

#[derive(Clone, Copy, Debug)]
pub struct PunchConfig {
    pub timeout: Duration,
    pub interval: Duration,
}

impl Default for PunchConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(5),
            interval: Duration::from_millis(100),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PunchResult {
    pub peer_addr: SocketAddr,
    pub rtt: Duration,
    pub probes_sent: u32,
}

fn random_nonce() -> [u8; 16] {
    use rand::RngCore;
    let mut nonce = [0u8; 16];
    let mut rng = rand::rngs::OsRng;
    rng.fill_bytes(&mut nonce);
    nonce
}

pub(crate) fn encode_probe(kind: u8, nonce: &[u8; 16]) -> [u8; PROBE_PACKET_LEN] {
    let mut out = [0u8; PROBE_PACKET_LEN];
    out[0..4].copy_from_slice(&PROBE_MAGIC);
    out[4] = kind;
    out[5..21].copy_from_slice(nonce);
    out
}

pub(crate) fn decode_probe(bytes: &[u8]) -> Option<(u8, [u8; 16])> {
    if bytes.len() != PROBE_PACKET_LEN || bytes[0..4] != PROBE_MAGIC {
        return None;
    }
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&bytes[5..21]);
    Some((bytes[4], nonce))
}

/// 双方同时向对方候选地址发探测包：
/// - 收到 PROBE 立即回 ACK（同一 nonce）；
/// - 收到与本次 nonce 匹配的 ACK 即确认双向可达，返回对端地址与耗时。
///
/// 该函数只确认 UDP 路径可达，不认证对端；身份认证由后续 Noise 握手完成。
pub async fn punch(
    socket: &UdpSocket,
    remote_candidates: &[SocketAddr],
    config: PunchConfig,
) -> Result<PunchResult, PunchError> {
    if remote_candidates.is_empty() {
        return Err(PunchError::NoCandidates);
    }
    let deadline = Instant::now() + config.timeout;
    let started = Instant::now();
    let nonce = random_nonce();
    let probe = encode_probe(KIND_PROBE, &nonce);
    let mut probes_sent: u32 = 0;
    let mut buf = vec![0u8; 1500];

    loop {
        if Instant::now() >= deadline {
            return Err(PunchError::PunchTimeout { probes_sent });
        }
        for candidate in remote_candidates {
            socket.send_to(&probe, *candidate).await?;
            probes_sent = probes_sent.saturating_add(1);
        }
        let attempt_until = (Instant::now() + config.interval).min(deadline);
        while Instant::now() < attempt_until {
            match timeout_at(attempt_until, socket.recv_from(&mut buf)).await {
                Ok(Ok((n, from))) => {
                    if !remote_candidates.contains(&from) {
                        continue;
                    }
                    let Some((kind, remote_nonce)) = decode_probe(&buf[..n]) else {
                        continue;
                    };
                    match kind {
                        KIND_PROBE => {
                            let ack = encode_probe(KIND_ACK, &remote_nonce);
                            socket.send_to(&ack, from).await?;
                        }
                        KIND_ACK if remote_nonce == nonce => {
                            return Ok(PunchResult {
                                peer_addr: from,
                                rtt: started.elapsed(),
                                probes_sent,
                            });
                        }
                        _ => {}
                    }
                }
                Ok(Err(err)) => return Err(err.into()),
                Err(_) => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn simultaneous_punch_establishes_both_directions() {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = a.local_addr().unwrap();
        let addr_b = b.local_addr().unwrap();
        let config = PunchConfig {
            timeout: Duration::from_secs(2),
            interval: Duration::from_millis(20),
        };
        let candidates_a = [addr_b];
        let candidates_b = [addr_a];
        let (result_a, result_b) = tokio::join!(
            punch(&a, &candidates_a, config),
            punch(&b, &candidates_b, config)
        );
        let result_a = result_a.unwrap();
        let result_b = result_b.unwrap();
        assert_eq!(result_a.peer_addr, addr_b);
        assert_eq!(result_b.peer_addr, addr_a);
        assert!(result_a.probes_sent >= 1);
    }

    #[tokio::test]
    async fn punch_succeeds_when_only_one_candidate_answers() {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_b = b.local_addr().unwrap();
        let config = PunchConfig {
            timeout: Duration::from_secs(2),
            interval: Duration::from_millis(20),
        };
        let candidates_a = [silent.local_addr().unwrap(), addr_b];
        let candidates_b = [a.local_addr().unwrap()];
        let a_task = punch(&a, &candidates_a, config);
        let b_task = punch(&b, &candidates_b, config);
        let (result_a, result_b) = tokio::join!(a_task, b_task);
        assert_eq!(result_a.unwrap().peer_addr, addr_b);
        assert_eq!(result_b.unwrap().peer_addr, a.local_addr().unwrap());
    }

    #[tokio::test]
    async fn punch_times_out_without_an_answer() {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let config = PunchConfig {
            timeout: Duration::from_millis(150),
            interval: Duration::from_millis(30),
        };
        let err = punch(&a, &[silent.local_addr().unwrap()], config)
            .await
            .unwrap_err();
        assert!(matches!(err, PunchError::PunchTimeout { .. }));
    }

    #[tokio::test]
    async fn punch_without_candidates_fails_fast() {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert!(matches!(
            punch(&a, &[], PunchConfig::default()).await,
            Err(PunchError::NoCandidates)
        ));
    }
}
