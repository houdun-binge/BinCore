//! KCP 风格的自研可靠 UDP 状态机。
//!
//! 提供滑动发送窗口、累计 ACK + 64 位 SACK、超时重传、快速重传、
//! 保序重组和半关闭。它只处理一个 `conv` 会话，不绑定 socket，便于在
//! 代理事件循环中复用并由确定性测试注入丢包与乱序。

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use thiserror::Error;

pub const ARQ_MAGIC: [u8; 4] = *b"BCAR";
pub const ARQ_VERSION: u8 = 1;
pub const ARQ_HEADER_LEN: usize = 34;
pub const ARQ_MAX_PAYLOAD: usize = 1_100;
pub const ARQ_MAX_WINDOW: u16 = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PacketKind {
    Syn = 1,
    SynAck = 2,
    Data = 3,
    Ack = 4,
    Fin = 5,
    Rst = 6,
}

impl PacketKind {
    fn from_u8(value: u8) -> Result<Self, ArqError> {
        match value {
            1 => Ok(Self::Syn),
            2 => Ok(Self::SynAck),
            3 => Ok(Self::Data),
            4 => Ok(Self::Ack),
            5 => Ok(Self::Fin),
            6 => Ok(Self::Rst),
            _ => Err(ArqError::Invalid("unknown packet kind")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub kind: PacketKind,
    pub conv: u32,
    pub seq: u32,
    pub ack: u32,
    pub sack_base: u32,
    pub sack_mask: u64,
    pub window: u16,
    pub payload: Vec<u8>,
}

impl Packet {
    pub fn control(kind: PacketKind, conv: u32, payload: Vec<u8>) -> Self {
        Self {
            kind,
            conv,
            seq: 0,
            ack: 0,
            sack_base: 0,
            sack_mask: 0,
            window: ARQ_MAX_WINDOW,
            payload,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, ArqError> {
        if self.payload.len() > ARQ_MAX_PAYLOAD {
            return Err(ArqError::Invalid("packet payload too large"));
        }
        let mut out = Vec::with_capacity(ARQ_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&ARQ_MAGIC);
        out.push(ARQ_VERSION);
        out.push(self.kind as u8);
        out.extend_from_slice(&self.conv.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.ack.to_be_bytes());
        out.extend_from_slice(&self.sack_base.to_be_bytes());
        out.extend_from_slice(&self.sack_mask.to_be_bytes());
        out.extend_from_slice(&self.window.to_be_bytes());
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ArqError> {
        if bytes.len() < ARQ_HEADER_LEN {
            return Err(ArqError::TooShort);
        }
        if bytes[..4] != ARQ_MAGIC {
            return Err(ArqError::Invalid("bad magic"));
        }
        if bytes[4] != ARQ_VERSION {
            return Err(ArqError::Invalid("unsupported version"));
        }
        let kind = PacketKind::from_u8(bytes[5])?;
        let conv = u32::from_be_bytes(bytes[6..10].try_into().unwrap());
        let seq = u32::from_be_bytes(bytes[10..14].try_into().unwrap());
        let ack = u32::from_be_bytes(bytes[14..18].try_into().unwrap());
        let sack_base = u32::from_be_bytes(bytes[18..22].try_into().unwrap());
        let sack_mask = u64::from_be_bytes(bytes[22..30].try_into().unwrap());
        let window = u16::from_be_bytes(bytes[30..32].try_into().unwrap());
        let len = usize::from(u16::from_be_bytes([bytes[32], bytes[33]]));
        if len > ARQ_MAX_PAYLOAD || bytes.len() != ARQ_HEADER_LEN + len {
            return Err(ArqError::Invalid("payload length mismatch"));
        }
        if !matches!(kind, PacketKind::Syn | PacketKind::SynAck)
            && len > ARQ_MAX_PAYLOAD
        {
            return Err(ArqError::Invalid("payload too large"));
        }
        Ok(Self {
            kind,
            conv,
            seq,
            ack,
            sack_base,
            sack_mask,
            window,
            payload: bytes[ARQ_HEADER_LEN..].to_vec(),
        })
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ArqError {
    #[error("ARQ packet too short")]
    TooShort,
    #[error("invalid ARQ packet: {0}")]
    Invalid(&'static str),
    #[error("ARQ conversation mismatch")]
    ConversationMismatch,
    #[error("ARQ connection was reset")]
    Reset,
}

#[derive(Clone, Debug)]
enum TxItem {
    Data(Vec<u8>),
    Fin,
}

#[derive(Clone, Debug)]
enum RxItem {
    Data(Vec<u8>),
    Fin,
}

struct TxSegment {
    item: TxItem,
    sent_at: Instant,
    retries: u32,
    misses: u8,
}

#[derive(Clone, Copy, Debug)]
pub struct ArqConfig {
    pub initial_rto: Duration,
    pub min_rto: Duration,
    pub max_rto: Duration,
    pub max_window: u16,
}

impl Default for ArqConfig {
    fn default() -> Self {
        Self {
            initial_rto: Duration::from_millis(180),
            min_rto: Duration::from_millis(80),
            max_rto: Duration::from_secs(2),
            max_window: ARQ_MAX_WINDOW,
        }
    }
}

pub struct ArqSession {
    conv: u32,
    config: ArqConfig,
    rto: Duration,
    srtt: Option<Duration>,
    rttvar: Duration,
    next_seq: u32,
    peer_window: u16,
    tx: BTreeMap<u32, TxSegment>,
    send_queue: VecDeque<TxItem>,
    recv_next: u32,
    rx: BTreeMap<u32, RxItem>,
    deliver: VecDeque<Vec<u8>>,
    remote_eof: bool,
    local_eof_queued: bool,
    ack_needed: bool,
    last_activity: Option<Instant>,
    last_ack_sent: Option<Instant>,
    reset: bool,
}

impl ArqSession {
    pub fn new(conv: u32, config: ArqConfig) -> Self {
        Self {
            conv,
            config,
            rto: config.initial_rto,
            srtt: None,
            rttvar: Duration::ZERO,
            next_seq: 0,
            peer_window: config.max_window,
            tx: BTreeMap::new(),
            send_queue: VecDeque::new(),
            recv_next: 0,
            rx: BTreeMap::new(),
            deliver: VecDeque::new(),
            remote_eof: false,
            local_eof_queued: false,
            ack_needed: false,
            last_activity: None,
            last_ack_sent: None,
            reset: false,
        }
    }

    pub fn conv(&self) -> u32 {
        self.conv
    }

    pub fn queue_data(&mut self, bytes: &[u8]) -> usize {
        if self.local_eof_queued {
            return 0;
        }
        let mut queued = 0;
        for chunk in bytes.chunks(ARQ_MAX_PAYLOAD) {
            self.send_queue.push_back(TxItem::Data(chunk.to_vec()));
            queued += chunk.len();
        }
        queued
    }

    pub fn queue_fin(&mut self) {
        if !self.local_eof_queued {
            self.send_queue.push_back(TxItem::Fin);
            self.local_eof_queued = true;
        }
    }

    pub fn remote_eof(&self) -> bool {
        self.remote_eof
    }

    pub fn is_reset(&self) -> bool {
        self.reset
    }

    pub fn tx_idle(&self) -> bool {
        self.tx.is_empty() && self.send_queue.is_empty()
    }

    pub fn queued_tx_len(&self) -> usize {
        self.tx.len() + self.send_queue.len()
    }

    pub fn read_chunk(&mut self) -> Option<Vec<u8>> {
        self.deliver.pop_front()
    }

    pub fn has_readable(&self) -> bool {
        !self.deliver.is_empty()
    }

    pub fn handle_packet(
        &mut self,
        now: Instant,
        packet: &Packet,
    ) -> Result<(), ArqError> {
        if packet.conv != self.conv {
            return Err(ArqError::ConversationMismatch);
        }
        if self.reset {
            return Ok(());
        }
        match packet.kind {
            PacketKind::Rst => {
                self.reset = true;
                return Err(ArqError::Reset);
            }
            PacketKind::Data | PacketKind::Fin | PacketKind::Ack => {}
            PacketKind::Syn | PacketKind::SynAck => return Ok(()),
        }
        self.last_activity = Some(now);
        self.peer_window = packet
            .window
            .min(self.config.max_window)
            .max(1);
        self.process_ack(now, packet);
        if packet.kind != PacketKind::Ack {
            self.process_receive(packet)?;
        }
        Ok(())
    }

    fn process_ack(&mut self, now: Instant, packet: &Packet) {
        if let Some(acked_seq) = packet.ack.checked_sub(1) {
            if let Some(segment) = self.tx.get(&acked_seq) {
                if segment.retries == 0 {
                    let sample = now.saturating_duration_since(segment.sent_at);
                    if let Some(srtt) = self.srtt {
                        let diff = srtt.abs_diff(sample);
                        self.rttvar = (self.rttvar * 3 + diff) / 4;
                        self.srtt = Some((srtt * 7 + sample) / 8);
                    } else {
                        self.srtt = Some(sample);
                        self.rttvar = sample / 2;
                    }
                    if let Some(srtt) = self.srtt {
                        self.rto = (srtt + self.rttvar * 4)
                            .clamp(self.config.min_rto, self.config.max_rto);
                    }
                }
            }
        }
        self.tx.retain(|seq, _| *seq >= packet.ack);
        if packet.sack_mask != 0 {
            let base = packet.sack_base.max(packet.ack);
            for bit in 0..64u32 {
                if packet.sack_mask & (1u64 << bit) == 0 {
                    continue;
                }
                if let Some(sacked_seq) = base.checked_add(bit) {
                    self.tx.remove(&sacked_seq);
                }
            }
        }
        let highest_sacked = (0..64u32)
            .rev()
            .find(|bit| packet.sack_mask & (1u64 << bit) != 0)
            .and_then(|bit| packet.sack_base.max(packet.ack).checked_add(bit))
            .unwrap_or(packet.ack);
        let rto = self.rto;
        for (&seq, segment) in &mut self.tx {
            if seq < highest_sacked {
                segment.misses = segment.misses.saturating_add(1);
                if segment.misses >= 3 {
                    segment.sent_at = now.checked_sub(rto).unwrap_or(now);
                    segment.misses = 0;
                }
            }
        }
    }

    fn process_receive(&mut self, packet: &Packet) -> Result<(), ArqError> {
        if packet.seq < self.recv_next
            || packet
                .seq
                .checked_sub(self.recv_next)
                .is_none_or(|distance| distance >= u32::from(ARQ_MAX_WINDOW) * 4)
        {
            self.ack_needed = true;
            return Ok(());
        }
        if packet.seq > self.recv_next {
            let backlog = self
                .rx
                .len()
                .saturating_add(self.deliver.len())
                + 1;
            if backlog > usize::from(self.config.max_window) * 2 {
                return Err(ArqError::Invalid("receive window exceeded"));
            }
        }
        let item = match packet.kind {
            PacketKind::Data => RxItem::Data(packet.payload.clone()),
            PacketKind::Fin => RxItem::Fin,
            _ => return Ok(()),
        };
        self.rx.entry(packet.seq).or_insert(item);
        while let Some(item) = self.rx.remove(&self.recv_next) {
            match item {
                RxItem::Data(bytes) => {
                    if !bytes.is_empty() {
                        self.deliver.push_back(bytes);
                    }
                }
                RxItem::Fin => self.remote_eof = true,
            }
            self.recv_next = self.recv_next.wrapping_add(1);
        }
        self.ack_needed = true;
        Ok(())
    }

    /// 生成待发送数据包、超时重传、快速重传以及必要时的纯 ACK。
    pub fn poll_transmit(
        &mut self,
        now: Instant,
        max_packets: usize,
    ) -> Vec<Packet> {
        if self.reset || max_packets == 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let due: Vec<u32> = self
            .tx
            .iter()
            .filter_map(|(&seq, segment)| {
                let backoff = self
                    .rto
                    .saturating_mul(1u32 << segment.retries.min(5));
                (now.saturating_duration_since(segment.sent_at) >= backoff)
                    .then_some(seq)
            })
            .collect();
        for seq in due {
            if out.len() >= max_packets {
                break;
            }
            let packet = self.tx.get(&seq).map(|segment| {
                let kind = match segment.item {
                    TxItem::Data(_) => PacketKind::Data,
                    TxItem::Fin => PacketKind::Fin,
                };
                self.packet_for(seq, &segment.item, kind)
            });
            if let (Some(packet), Some(segment)) =
                (packet, self.tx.get_mut(&seq))
            {
                segment.sent_at = now;
                segment.retries = segment.retries.saturating_add(1);
                segment.misses = 0;
                out.push(packet);
            }
        }
        while out.len() < max_packets
            && self.tx.len() < usize::from(self.peer_window.min(self.config.max_window))
        {
            let Some(item) = self.send_queue.pop_front() else {
                break;
            };
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            let kind = match item {
                TxItem::Data(_) => PacketKind::Data,
                TxItem::Fin => PacketKind::Fin,
            };
            let packet = self.packet_for(seq, &item, kind);
            self.tx.insert(
                seq,
                TxSegment {
                    item,
                    sent_at: now,
                    retries: 0,
                    misses: 0,
                },
            );
            out.push(packet);
        }
        let ack_delayed = self.last_activity.is_some_and(|at| {
            now.saturating_duration_since(at) >= Duration::from_millis(20)
                && self
                    .last_ack_sent
                    .is_none_or(|sent| now.saturating_duration_since(sent) >= Duration::from_millis(20))
        });
        if out.is_empty() && (self.ack_needed || ack_delayed) {
            out.push(self.ack_packet());
        } else if !out.is_empty() {
            self.ack_needed = false;
            self.last_ack_sent = Some(now);
        }
        out
    }

    pub fn ack_packet(&self) -> Packet {
        let (sack_base, sack_mask) = self.sack();
        Packet {
            kind: PacketKind::Ack,
            conv: self.conv,
            seq: self.next_seq,
            ack: self.recv_next,
            sack_base,
            sack_mask,
            window: self.advertised_window(),
            payload: Vec::new(),
        }
    }

    fn packet_for(
        &self,
        seq: u32,
        item: &TxItem,
        kind: PacketKind,
    ) -> Packet {
        let (sack_base, sack_mask) = self.sack();
        Packet {
            kind,
            conv: self.conv,
            seq,
            ack: self.recv_next,
            sack_base,
            sack_mask,
            window: self.advertised_window(),
            payload: match item {
                TxItem::Data(bytes) => bytes.clone(),
                TxItem::Fin => Vec::new(),
            },
        }
    }

    fn sack(&self) -> (u32, u64) {
        let mut mask = 0u64;
        for &seq in self.rx.keys() {
            let Some(offset) = seq.checked_sub(self.recv_next) else {
                continue;
            };
            if offset < 64 {
                mask |= 1u64 << offset;
            }
        }
        (self.recv_next, mask)
    }

    fn advertised_window(&self) -> u16 {
        let used = self
            .rx
            .len()
            .saturating_add(self.deliver.len())
            .min(usize::from(self.config.max_window)) as u16;
        self.config.max_window.saturating_sub(used).max(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn deliver(
        from: &mut ArqSession,
        to: &mut ArqSession,
        now: Instant,
        drop_every: Option<usize>,
        reverse: bool,
        dropped: &mut HashSet<(u32, u32, u8)>,
    ) {
        let mut packets = from.poll_transmit(now, 64);
        if reverse {
            packets.reverse();
        }
        for (index, packet) in packets.iter().enumerate() {
            let key = (packet.conv, packet.seq, packet.kind as u8);
            if drop_every.is_some_and(|every| index % every == every - 1)
                && dropped.insert(key)
            {
                continue;
            }
            let _ = to.handle_packet(now, packet);
        }
    }

    fn pump_email(
        a: &mut ArqSession,
        b: &mut ArqSession,
        now: &mut Instant,
        drop_every: Option<usize>,
    ) {
        let mut dropped = HashSet::new();
        for round in 0..500 {
            *now += Duration::from_millis(25);
            deliver(a, b, *now, drop_every, round % 2 == 0, &mut dropped);
            deliver(b, a, *now, drop_every, round % 2 == 1, &mut dropped);
            if a.tx_idle() && b.tx_idle() && a.remote_eof() && b.remote_eof() {
                return;
            }
        }
        panic!(
            "ARQ did not converge: a tx={:?} queue={} recv={} rx={:?} deliver={} eof={} reset={}; b tx={} queue={} recv={} rx={:?} deliver={} eof={} reset={}",
            a.tx.keys().map(|seq| (*seq, a.tx[seq].retries)).collect::<Vec<_>>(),
            a.send_queue.len(),
            a.recv_next,
            a.rx.keys().collect::<Vec<_>>(),
            a.deliver.len(),
            a.remote_eof,
            a.reset,
            b.tx.len(),
            b.send_queue.len(),
            b.recv_next,
            b.rx.keys().collect::<Vec<_>>(),
            b.deliver.len(),
            b.remote_eof,
            b.reset,
        );
    }

    #[test]
    fn packet_codec_roundtrip_and_bounds() {
        let packet = Packet {
            kind: PacketKind::Data,
            conv: 0x1234_5678,
            seq: 9,
            ack: 4,
            sack_base: 4,
            sack_mask: 0b101,
            window: 32,
            payload: vec![1, 2, 3],
        };
        let bytes = packet.encode().unwrap();
        assert_eq!(Packet::decode(&bytes).unwrap(), packet);
        assert_eq!(Packet::decode(&bytes[..10]), Err(ArqError::TooShort));
        let mut corrupt = bytes.clone();
        corrupt[4] = 99;
        assert!(Packet::decode(&corrupt).is_err());
        assert!(corrupt.len() < ARQ_HEADER_LEN + ARQ_MAX_PAYLOAD + 10);
    }

    #[test]
    fn stream_survives_reordering_and_periodic_loss_with_retransmit() {
        let now = Instant::now();
        let mut a = ArqSession::new(7, ArqConfig::default());
        let mut b = ArqSession::new(7, ArqConfig::default());
        let message: Vec<u8> = (0..40_000).map(|index| (index % 251) as u8).collect();
        assert_eq!(a.queue_data(&message), message.len());
        a.queue_fin();
        assert_eq!(b.queue_data(b"reply"), 5);
        b.queue_fin();

        let mut clock = now;
        pump_email(&mut a, &mut b, &mut clock, Some(5));
        let mut received = Vec::new();
        let mut reply = Vec::new();
        while let Some(chunk) = b.read_chunk() {
            received.extend_from_slice(&chunk);
        }
        while let Some(chunk) = a.read_chunk() {
            reply.extend_from_slice(&chunk);
        }
        assert_eq!(received, message);
        assert_eq!(reply, b"reply");
        assert!(b.remote_eof() && a.remote_eof());
    }

    #[test]
    fn cumulative_and_selective_ack_clear_only_received_segments() {
        let now = Instant::now();
        let mut sender = ArqSession::new(9, ArqConfig::default());
        let mut receiver = ArqSession::new(9, ArqConfig::default());
        sender.queue_data(&vec![1u8; ARQ_MAX_PAYLOAD * 3]);
        let packets = sender.poll_transmit(now, 8);
        assert_eq!(packets.len(), 3);
        receiver.handle_packet(now, &packets[0]).unwrap();
        receiver.handle_packet(now, &packets[2]).unwrap();
        let ack = receiver.ack_packet();
        assert_eq!(ack.ack, 1);
        assert_eq!(ack.sack_mask & 0b10, 0b10);
        sender.handle_packet(now, &ack).unwrap();
        assert_eq!(sender.tx.len(), 1);
        assert!(sender.tx.contains_key(&1));
    }

    #[test]
    fn reset_is_terminal() {
        let now = Instant::now();
        let mut session = ArqSession::new(1, ArqConfig::default());
        let reset = Packet::control(PacketKind::Rst, 1, Vec::new());
        assert_eq!(
            session.handle_packet(now, &reset),
            Err(ArqError::Reset)
        );
        assert!(session.is_reset());
        assert!(session.poll_transmit(now, 8).is_empty());
    }
}
