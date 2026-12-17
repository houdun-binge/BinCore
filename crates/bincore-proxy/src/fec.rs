//! 标准 KCP 代理的可选块级 XOR FEC 扩展。
//!
//! 基础载荷仍是标准 KCP 数据报；FEC 仅在双方通过应用握手确认后，以额外封装帧与
//! 冗余校验帧发送，不改变 KCP 24 字节头部与语义。每组最多 4 个数据帧加 1 个校验帧，
//! 可恢复组内任意单个丢失帧。

use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

pub const FEC_DATA_MAGIC: [u8; 4] = *b"BKF1";
pub const FEC_PARITY_MAGIC: [u8; 4] = *b"BKF2";
pub const FEC_DATA_OVERHEAD: usize = 12;
pub const FEC_MAX_GROUP: usize = 4;
/// 校验帧比数据帧多出的最大字节数：base(4)+count(1)+lengths(2*4)=13，去掉与数据帧共有的
/// conv 字段后，较数据帧净增 17 字节；这里统一预留 24 字节。
pub const FEC_WIRE_RESERVE: usize = 24;
pub const FEC_GROUP_DELAY: Duration = Duration::from_millis(5);

const RECOVERY_WINDOW: u32 = 1024;
const MAX_PENDING_PARITIES: usize = 64;

#[derive(Debug)]
pub struct FecEncoder {
    conv: u32,
    next_seq: u32,
    group_base: u32,
    members: Vec<Vec<u8>>,
    group_started: Option<Instant>,
}

impl FecEncoder {
    pub fn new(conv: u32) -> Self {
        Self {
            conv,
            next_seq: 0,
            group_base: 0,
            members: Vec::with_capacity(FEC_MAX_GROUP),
            group_started: None,
        }
    }

    pub fn push(&mut self, datagram: &[u8], now: Instant) -> Vec<Vec<u8>> {
        let mut outputs = Vec::with_capacity(2);
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        if self.members.is_empty() {
            self.group_base = seq;
            self.group_started = Some(now);
        }
        let mut frame =
            Vec::with_capacity(FEC_DATA_OVERHEAD + datagram.len());
        frame.extend_from_slice(&FEC_DATA_MAGIC);
        frame.extend_from_slice(&self.conv.to_le_bytes());
        frame.extend_from_slice(&seq.to_le_bytes());
        frame.extend_from_slice(datagram);
        outputs.push(frame);
        self.members.push(datagram.to_vec());
        if self.members.len() >= FEC_MAX_GROUP {
            if let Some(parity) = self.flush_group() {
                outputs.push(parity);
            }
        }
        outputs
    }

    /// 输出等待时间超过阈值的未满组校验帧，避免小流量下冗余帧迟迟不发。
    pub fn poll_flush(
        &mut self,
        now: Instant,
        delay: Duration,
    ) -> Option<Vec<u8>> {
        let started = self.group_started?;
        if self.members.len() < 2
            || now.saturating_duration_since(started) < delay
        {
            return None;
        }
        self.flush_group()
    }

    pub fn flush_now(&mut self) -> Option<Vec<u8>> {
        if self.members.len() < 2 {
            self.members.clear();
            self.group_started = None;
            return None;
        }
        self.flush_group()
    }

    fn flush_group(&mut self) -> Option<Vec<u8>> {
        if self.members.is_empty() {
            return None;
        }
        let count = self.members.len() as u8;
        let max_len = self.members.iter().map(Vec::len).max().unwrap_or(0);
        let mut parity = vec![0u8; max_len];
        for member in &self.members {
            for (slot, byte) in parity.iter_mut().zip(member.iter()) {
                *slot ^= *byte;
            }
        }
        let base = self.group_base;
        let mut frame =
            Vec::with_capacity(17 + 2 * self.members.len() + max_len);
        frame.extend_from_slice(&FEC_PARITY_MAGIC);
        frame.extend_from_slice(&self.conv.to_le_bytes());
        frame.extend_from_slice(&base.to_le_bytes());
        frame.push(count);
        for member in &self.members {
            frame.extend_from_slice(&(member.len() as u16).to_le_bytes());
        }
        frame.extend_from_slice(&parity);
        self.members.clear();
        self.group_started = None;
        Some(frame)
    }
}

#[derive(Debug)]
struct PendingParity {
    base: u32,
    lengths: Vec<usize>,
    parity: Vec<u8>,
}

#[derive(Debug)]
pub struct FecDecoder {
    conv: u32,
    highest_seq: Option<u32>,
    seen: HashSet<u32>,
    frames: BTreeMap<u32, Vec<u8>>,
    parities: Vec<PendingParity>,
    recovered: u64,
    duplicates: u64,
}

impl FecDecoder {
    pub fn new(conv: u32) -> Self {
        Self {
            conv,
            highest_seq: None,
            seen: HashSet::new(),
            frames: BTreeMap::new(),
            parities: Vec::new(),
            recovered: 0,
            duplicates: 0,
        }
    }

    pub fn recovered(&self) -> u64 {
        self.recovered
    }

    pub fn duplicates(&self) -> u64 {
        self.duplicates
    }

    /// 输入一个 FEC 数据帧或校验帧，返回立即可交付给 KCP 的原始数据报列表。
    pub fn push(&mut self, frame: &[u8]) -> Vec<Vec<u8>> {
        if frame.len() >= 12 && frame[..4] == FEC_DATA_MAGIC {
            let conv = u32::from_le_bytes(frame[4..8].try_into().unwrap());
            if conv != self.conv {
                return Vec::new();
            }
            let seq = u32::from_le_bytes(frame[8..12].try_into().unwrap());
            let payload = frame[12..].to_vec();
            return self.on_data(seq, payload);
        }
        if frame.len() >= 17 && frame[..4] == FEC_PARITY_MAGIC {
            let conv = u32::from_le_bytes(frame[4..8].try_into().unwrap());
            if conv != self.conv {
                return Vec::new();
            }
            match parse_parity(frame) {
                Some(parity) => return self.on_parity(parity),
                None => return Vec::new(),
            }
        }
        Vec::new()
    }

    fn on_data(&mut self, seq: u32, payload: Vec<u8>) -> Vec<Vec<u8>> {
        if !self.mark_seen(seq) {
            self.duplicates += 1;
            return Vec::new();
        }
        self.frames.insert(seq, payload.clone());
        let mut outputs = vec![payload];
        outputs.extend(self.recover_ready());
        self.gc();
        outputs
    }

    fn mark_seen(&mut self, seq: u32) -> bool {
        if let Some(highest) = self.highest_seq {
            if let Some(cutoff) = highest.checked_sub(RECOVERY_WINDOW) {
                if seq <= cutoff {
                    return false;
                }
            }
            if seq <= highest && self.seen.contains(&seq) {
                return false;
            }
        }
        match self.highest_seq {
            Some(highest) if seq <= highest => {}
            _ => self.highest_seq = Some(seq),
        }
        self.seen.insert(seq);
        true
    }

    fn on_parity(&mut self, parity: PendingParity) -> Vec<Vec<u8>> {
        if let Some(highest) = self.highest_seq {
            if let Some(cutoff) = highest.checked_sub(RECOVERY_WINDOW) {
                if (parity.base + parity.lengths.len() as u32) < cutoff {
                    return Vec::new();
                }
            }
        }
        self.parities.push(parity);
        if self.parities.len() > MAX_PENDING_PARITIES {
            let overflow = self.parities.len() - MAX_PENDING_PARITIES;
            self.parities.drain(..overflow);
        }
        let outputs = self.recover_ready();
        self.gc();
        outputs
    }

    fn recover_ready(&mut self) -> Vec<Vec<u8>> {
        let mut outputs = Vec::new();
        loop {
            let mut progress = false;
            let mut index = 0;
            while index < self.parities.len() {
                let parity = &self.parities[index];
                let mut missing: Option<usize> = None;
                let mut missing_count = 0usize;
                for member in 0..parity.lengths.len() {
                    let seq = parity.base.wrapping_add(member as u32);
                    if !self.frames.contains_key(&seq) {
                        missing = Some(member);
                        missing_count += 1;
                    }
                }
                if missing_count == 0 {
                    self.parities.swap_remove(index);
                    continue;
                }
                if missing_count > 1 {
                    index += 1;
                    continue;
                }
                let missing_index = missing.unwrap();
                let seq = parity.base.wrapping_add(missing_index as u32);
                if let Some(highest) = self.highest_seq {
                    if let Some(cutoff) = highest.checked_sub(RECOVERY_WINDOW) {
                        if seq < cutoff {
                            self.parities.swap_remove(index);
                            continue;
                        }
                    }
                }
                let mut recovered = parity.parity.clone();
                for member in 0..parity.lengths.len() {
                    if member == missing_index {
                        continue;
                    }
                    let member_seq = parity.base.wrapping_add(member as u32);
                    if let Some(payload) = self.frames.get(&member_seq) {
                        for (slot, byte) in
                            recovered.iter_mut().zip(payload.iter())
                        {
                            *slot ^= *byte;
                        }
                    }
                }
                recovered.truncate(parity.lengths[missing_index]);
                self.parities.swap_remove(index);
                if self.mark_seen(seq) {
                    self.frames.insert(seq, recovered.clone());
                    self.recovered += 1;
                    outputs.push(recovered);
                    progress = true;
                }
            }
            if !progress {
                break;
            }
        }
        outputs
    }

    fn gc(&mut self) {
        let Some(highest) = self.highest_seq else {
            return;
        };
        let Some(cutoff) = highest.checked_sub(RECOVERY_WINDOW) else {
            return;
        };
        self.seen.retain(|seq| *seq >= cutoff);
        self.frames.retain(|seq, _| *seq >= cutoff);
        if let Some(max_age) = highest.checked_sub(2 * RECOVERY_WINDOW) {
            self.parities.retain(|parity| parity.base >= max_age);
        }
    }
}

fn parse_parity(frame: &[u8]) -> Option<PendingParity> {
    let base = u32::from_le_bytes(frame[8..12].try_into().ok()?);
    let count = usize::from(*frame.get(12)?);
    if count == 0 || count > FEC_MAX_GROUP {
        return None;
    }
    let lengths_end = 13 + 2 * count;
    if frame.len() < lengths_end {
        return None;
    }
    let mut lengths = Vec::with_capacity(count);
    let mut max_len = 0usize;
    for index in 0..count {
        let offset = 13 + 2 * index;
        let len = usize::from(u16::from_le_bytes([
            frame[offset],
            frame[offset + 1],
        ]));
        if len == 0 || len > 65_535 {
            return None;
        }
        max_len = max_len.max(len);
        lengths.push(len);
    }
    let parity = &frame[lengths_end..];
    if parity.len() != max_len {
        return None;
    }
    Some(PendingParity {
        base,
        lengths,
        parity: parity.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_datagrams() -> Vec<Vec<u8>> {
        vec![
            vec![1u8; 100],
            vec![2u8; 140],
            vec![3u8; 80],
            vec![4u8; 120],
        ]
    }

    #[test]
    fn encoder_decoder_roundtrip_and_single_loss_recovery() {
        let now = Instant::now();
        let conv = 0x1234_5678;
        let mut encoder = FecEncoder::new(conv);
        let inputs = sample_datagrams();
        let mut frames: Vec<Vec<u8>> = Vec::new();
        for datagram in &inputs {
            frames.extend(encoder.push(datagram, now));
        }
        assert_eq!(frames.len(), 5);
        // 丢弃第 2 个数据帧，校验帧应能恢复原数据报。
        let mut decoder = FecDecoder::new(conv);
        let mut delivered = Vec::new();
        for (index, frame) in frames.iter().enumerate() {
            if index == 1 {
                continue;
            }
            delivered.extend(decoder.push(frame));
        }
        for expected in &inputs {
            assert!(delivered.contains(expected));
        }
        assert_eq!(decoder.recovered(), 1);
        assert_eq!(delivered.len(), 4);
    }

    #[test]
    fn double_loss_in_group_is_not_recoverable_but_other_frames_deliver() {
        let now = Instant::now();
        let conv = 7;
        let mut encoder = FecEncoder::new(conv);
        let inputs = sample_datagrams();
        let mut frames = Vec::new();
        for datagram in &inputs {
            frames.extend(encoder.push(datagram, now));
        }
        let mut decoder = FecDecoder::new(conv);
        let mut delivered = Vec::new();
        for (index, frame) in frames.iter().enumerate() {
            if index == 0 || index == 3 {
                continue;
            }
            delivered.extend(decoder.push(frame));
        }
        assert_eq!(delivered.len(), 2);
        assert_eq!(decoder.recovered(), 0);
    }

    #[test]
    fn parity_before_data_and_duplicates_are_handled() {
        let now = Instant::now();
        let conv = 99;
        let mut encoder = FecEncoder::new(conv);
        let inputs = sample_datagrams();
        let mut frames = Vec::new();
        for datagram in &inputs {
            frames.extend(encoder.push(datagram, now));
        }
        let mut decoder = FecDecoder::new(conv);
        let mut delivered = Vec::new();
        // 先到校验帧，随后到达其余三帧，最后一帧从校验帧恢复。
        delivered.extend(decoder.push(&frames[4]));
        delivered.extend(decoder.push(&frames[2]));
        delivered.extend(decoder.push(&frames[1]));
        delivered.extend(decoder.push(&frames[2]));
        delivered.extend(decoder.push(&frames[3]));
        assert_eq!(decoder.recovered(), 1);
        for expected in &inputs {
            assert!(delivered.contains(expected));
        }
    }

    #[test]
    fn partial_group_flushes_after_delay() {
        let now = Instant::now();
        let mut encoder = FecEncoder::new(3);
        encoder.push(b"first", now);
        encoder.push(b"second", now);
        assert!(encoder.poll_flush(now, FEC_GROUP_DELAY).is_none());
        let parity = encoder
            .poll_flush(now + FEC_GROUP_DELAY, FEC_GROUP_DELAY)
            .unwrap();
        assert_eq!(&parity[..4], &FEC_PARITY_MAGIC);
    }
}
