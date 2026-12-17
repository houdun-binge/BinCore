//! 标准 KCP 线协议承载的 TCP 代理。
//!
//! 载荷使用 `kcp` crate 的原生 KCP 24 字节小端头部（`conv/cmd/frg/wnd/ts/sn/una/len`），
//! 可与标准 KCP stream 模式实现互通；在此之上使用应用层握手携带目标地址与令牌，
//! 并叠加可选 FEC、PMTU 探测以及自适应拥塞控制与 pacing。

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kcp::Kcp;
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot};

use crate::cc::{CongestionConfig, CongestionController};
use crate::fec::{
    FecDecoder, FecEncoder, FEC_DATA_MAGIC, FEC_GROUP_DELAY, FEC_PARITY_MAGIC,
    FEC_WIRE_RESERVE,
};
use crate::{ExitConfig, EntryConfig, OverlaySocket, PacketSocket, ProxyError};

const TICK: Duration = Duration::from_millis(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const MAX_CONVERSATIONS: usize = 256;
const MAX_TARGET_LEN: usize = 256;
const INBOUND_QUEUE: usize = 512;
const OUTBOUND_QUEUE: usize = 2_048;
const TCP_READ_QUEUE: usize = 64;
const TCP_WRITE_QUEUE: usize = 256;
const TCP_READ_SIZE: usize = 8 * 1024;
const MAX_PENDING_TCP_BYTES: usize = 512 * 1024;
const MAX_STREAM_CHUNK: usize = 16 * 1024;
const KEEPALIVE_MAGIC: [u8; 4] = *b"BCKA";
const PMTU_REQ_MAGIC: [u8; 4] = *b"BCPM";
const PMTU_ACK_MAGIC: [u8; 4] = *b"BCPA";
const EOF_MAGIC: [u8; 4] = *b"BCEO";
const EOF_ACK_MAGIC: [u8; 4] = *b"BCEA";
const RST_MAGIC: [u8; 4] = *b"BCRS";
const PMTU_PROBE_MIN: usize = 1200;
const PMTU_PROBE_STEP: usize = 32;
const PMTU_PROBE_RETRY: Duration = Duration::from_millis(60);
const PMTU_PROBE_TIMEOUT: Duration = Duration::from_millis(250);
const HANDSHAKE_FLAG_FEC: u8 = 0x01;
const HANDSHAKE_FLAG_PMTU: u8 = 0x02;
const KCP_OVERHEAD: usize = 24;
const KCP_CMD_PUSH: u8 = 81;
const KCP_CMD_ACK: u8 = 82;
const KCP_CMD_WASK: u8 = 83;
const KCP_CMD_WINS: u8 = 84;

#[derive(Clone)]
struct KcpSink(Arc<Mutex<Vec<Vec<u8>>>>);

impl KcpSink {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Vec::new())))
    }

    fn take(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

impl Write for KcpSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if !buf.is_empty() {
            self.0.lock().unwrap().push(buf.to_vec());
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
struct SentSegment {
    wire_len: usize,
    first_sent: Instant,
    last_seen: Instant,
}

#[derive(Default)]
struct KcpSniffer {
    sent: HashMap<u32, SentSegment>,
    inflight_bytes: usize,
}

impl KcpSniffer {
    fn inflight_bytes(&self) -> usize {
        self.inflight_bytes
    }

    fn observe_outbound(&mut self, now: Instant, datagram: &[u8]) -> bool {
        let mut retransmit = false;
        for segment in parse_kcp_segments(datagram) {
            if segment.cmd != KCP_CMD_PUSH {
                continue;
            }
            let wire_len = segment.data.len() + KCP_OVERHEAD;
            match self.sent.get_mut(&segment.sn) {
                Some(existing) => {
                    if now.saturating_duration_since(existing.last_seen)
                        >= Duration::from_millis(2)
                    {
                        retransmit = true;
                        existing.last_seen = now;
                    }
                }
                None => {
                    self.sent.insert(
                        segment.sn,
                        SentSegment {
                            wire_len,
                            first_sent: now,
                            last_seen: now,
                        },
                    );
                    self.inflight_bytes += wire_len;
                }
            }
        }
        retransmit
    }

    fn observe_inbound(
        &mut self,
        now: Instant,
        datagram: &[u8],
    ) -> Option<(usize, Duration)> {
        let mut saw_segment = false;
        let mut max_una = 0u32;
        let mut acks = HashSet::new();
        for segment in parse_kcp_segments(datagram) {
            saw_segment = true;
            max_una = max_una.max(segment.una);
            if segment.cmd == KCP_CMD_ACK {
                acks.insert(segment.sn);
            }
        }
        if !saw_segment {
            return None;
        }
        let newly_acked: Vec<u32> = self
            .sent
            .keys()
            .copied()
            .filter(|sn| *sn < max_una || acks.contains(sn))
            .collect();
        if newly_acked.is_empty() {
            return None;
        }
        let mut acked_bytes = 0usize;
        let mut newest_sn = 0u32;
        let mut newest_sent = now;
        let mut first = true;
        for sn in newly_acked {
            if let Some(segment) = self.sent.remove(&sn) {
                acked_bytes += segment.wire_len;
                self.inflight_bytes =
                    self.inflight_bytes.saturating_sub(segment.wire_len);
                if first || sn > newest_sn {
                    newest_sn = sn;
                    newest_sent = segment.first_sent;
                    first = false;
                }
            }
        }
        let rtt = now.saturating_duration_since(newest_sent);
        Some((acked_bytes, rtt))
    }
}

#[derive(Debug, Clone)]
struct ParsedSegment<'a> {
    conv: u32,
    cmd: u8,
    sn: u32,
    una: u32,
    data: &'a [u8],
}

fn parse_kcp_segments(datagram: &[u8]) -> Vec<ParsedSegment<'_>> {
    let mut segments = Vec::new();
    let mut offset = 0usize;
    while datagram.len().saturating_sub(offset) >= KCP_OVERHEAD {
        let header = &datagram[offset..offset + KCP_OVERHEAD];
        let conv = u32::from_le_bytes(header[0..4].try_into().unwrap());
        let cmd = header[4];
        if !matches!(
            cmd,
            KCP_CMD_PUSH | KCP_CMD_ACK | KCP_CMD_WASK | KCP_CMD_WINS
        ) {
            break;
        }
        let sn = u32::from_le_bytes(header[12..16].try_into().unwrap());
        let una = u32::from_le_bytes(header[16..20].try_into().unwrap());
        let len =
            u32::from_le_bytes(header[20..24].try_into().unwrap()) as usize;
        let start = offset + KCP_OVERHEAD;
        let Some(end) = start.checked_add(len) else {
            break;
        };
        if end > datagram.len() {
            break;
        }
        segments.push(ParsedSegment {
            conv,
            cmd,
            sn,
            una,
            data: &datagram[start..end],
        });
        offset = end;
    }
    segments
}

fn valid_raw_kcp(datagram: &[u8]) -> Option<u32> {
    let segments = parse_kcp_segments(datagram);
    let first = segments.first()?;
    if segments.iter().all(|segment| segment.conv == first.conv) {
        Some(first.conv)
    } else {
        None
    }
}

fn magic_conflicts(conv: u32) -> bool {
    let bytes = conv.to_le_bytes();
    [
        FEC_DATA_MAGIC,
        FEC_PARITY_MAGIC,
        PMTU_REQ_MAGIC,
        PMTU_ACK_MAGIC,
        EOF_MAGIC,
        EOF_ACK_MAGIC,
        RST_MAGIC,
        KEEPALIVE_MAGIC,
    ]
    .contains(&bytes)
}

fn random_conv(rng: &mut impl RngCore) -> u32 {
    loop {
        let value = rng.next_u32();
        if value != 0 && !magic_conflicts(value) {
            return value;
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct PmtuProbe {
    token: u32,
    size: usize,
    started: Instant,
    last_tx: Instant,
}

struct PmtuTracker {
    enabled: bool,
    started: bool,
    overlay_payload: usize,
    candidates: Vec<usize>,
    next_index: usize,
    active: Option<PmtuProbe>,
    next_token: u32,
    done: bool,
}

impl PmtuTracker {
    fn new(overlay_payload: usize) -> Self {
        let mut candidates = Vec::new();
        let ceiling = overlay_payload.min(1400);
        let mut size = PMTU_PROBE_MIN;
        while size <= ceiling {
            candidates.push(size);
            size += PMTU_PROBE_STEP;
        }
        if ceiling >= PMTU_PROBE_MIN
            && candidates.last().copied() != Some(ceiling)
        {
            candidates.push(ceiling);
        }
        Self {
            enabled: false,
            started: false,
            overlay_payload,
            candidates,
            next_index: 0,
            active: None,
            next_token: 0x9e37_79b9,
            done: false,
        }
    }

    fn begin(&mut self) {
        if self.enabled && !self.started {
            self.started = true;
            self.next_index = 0;
        }
    }
}

struct KcpCore {
    conv: u32,
    overlay_payload: usize,
    kcp: Kcp<KcpSink>,
    sink: KcpSink,
    sniffer: KcpSniffer,
    cc: CongestionController,
    fec_encoder: Option<FecEncoder>,
    fec_decoder: Option<FecDecoder>,
    fec_peer_active: bool,
    pmtu: PmtuTracker,
    started: Instant,
    last_activity: Instant,
    rx_stream: Vec<u8>,
    fed_bytes: u64,
    tuning: AdaptiveKcpTuning,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KcpTuningMode {
    #[default]
    Balanced,
    LowLatency,
    HighLoss,
    LongFat,
}

impl KcpTuningMode {
    #[cfg(test)]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Balanced => "balanced",
            Self::LowLatency => "low-latency",
            Self::HighLoss => "high-loss",
            Self::LongFat => "long-fat",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(test)]
pub struct KcpTuningSnapshot {
    pub mode: KcpTuningMode,
    pub interval_ms: i32,
    pub fast_resend: i32,
    pub window: u16,
    pub max_resend: u32,
    pub reconfigurations: u64,
    pub last_srtt_ms: Option<u64>,
    pub last_loss_rate_ppm: u32,
}

struct AdaptiveKcpTuning {
    mode: KcpTuningMode,
    interval_ms: i32,
    fast_resend: i32,
    window: u16,
    max_resend: u32,
    last_update: Instant,
    last_loss_events: u64,
    last_ack_events: u64,
    reconfigurations: u64,
    last_srtt_ms: Option<u64>,
    last_loss_rate_ppm: u32,
}

impl AdaptiveKcpTuning {
    fn new(now: Instant) -> Self {
        Self {
            mode: KcpTuningMode::Balanced,
            interval_ms: 10,
            fast_resend: 2,
            window: 256,
            max_resend: 20,
            last_update: now,
            last_loss_events: 0,
            last_ack_events: 0,
            reconfigurations: 0,
            last_srtt_ms: None,
            last_loss_rate_ppm: 0,
        }
    }

    #[cfg(test)]
    fn snapshot(&self) -> KcpTuningSnapshot {
        KcpTuningSnapshot {
            mode: self.mode,
            interval_ms: self.interval_ms,
            fast_resend: self.fast_resend,
            window: self.window,
            max_resend: self.max_resend,
            reconfigurations: self.reconfigurations,
            last_srtt_ms: self.last_srtt_ms,
            last_loss_rate_ppm: self.last_loss_rate_ppm,
        }
    }

    fn update(
        &mut self,
        now: Instant,
        cc: &CongestionController,
        kcp: &mut Kcp<KcpSink>,
    ) {
        if now.saturating_duration_since(self.last_update)
            < Duration::from_millis(200)
        {
            return;
        }
        let loss_delta =
            cc.loss_events().saturating_sub(self.last_loss_events);
        let ack_delta = cc.ack_events().saturating_sub(self.last_ack_events);
        let events = loss_delta.saturating_add(ack_delta).max(1);
        let loss_rate_ppm =
            ((loss_delta as f64 / events as f64) * 1_000_000.0) as u32;
        let srtt = cc.srtt();
        let rttvar = cc.rttvar();
        let (mode, interval, fast_resend, window, max_resend) =
            if loss_delta >= 2 || loss_rate_ppm >= 50_000 {
                (KcpTuningMode::HighLoss, 20, 1, 512, 32)
            } else if srtt.is_some_and(|rtt| rtt >= Duration::from_millis(180))
                || rttvar >= Duration::from_millis(80)
            {
                (KcpTuningMode::LongFat, 15, 2, 512, 32)
            } else if loss_delta == 0
                && srtt.is_some_and(|rtt| rtt <= Duration::from_millis(60))
            {
                (KcpTuningMode::LowLatency, 5, 2, 256, 20)
            } else {
                (KcpTuningMode::Balanced, 10, 2, 256, 20)
            };
        self.last_update = now;
        self.last_loss_events = cc.loss_events();
        self.last_ack_events = cc.ack_events();
        self.last_srtt_ms = srtt.map(|rtt| rtt.as_millis() as u64);
        self.last_loss_rate_ppm = loss_rate_ppm;
        if (
            mode,
            interval,
            fast_resend,
            window,
            max_resend,
        ) != (
            self.mode,
            self.interval_ms,
            self.fast_resend,
            self.window,
            self.max_resend,
        ) {
            kcp.set_nodelay(true, interval, fast_resend, true);
            kcp.set_wndsize(window, window);
            kcp.set_maximum_resend_times(max_resend);
            self.mode = mode;
            self.interval_ms = interval;
            self.fast_resend = fast_resend;
            self.window = window;
            self.max_resend = max_resend;
            self.reconfigurations = self.reconfigurations.saturating_add(1);
        }
    }
}

impl KcpCore {
    fn new(conv: u32, overlay_mtu: usize, want_pmtu: bool) -> Self {
        let overlay_payload = overlay_mtu.saturating_sub(28).max(576);
        let initial_frame = overlay_payload.min(1200);
        let initial_mtu = initial_frame.saturating_sub(FEC_WIRE_RESERVE).max(576);
        let sink = KcpSink::new();
        let mut kcp = Kcp::new_stream(conv, sink.clone());
        let _ = kcp.set_mtu(initial_mtu);
        kcp.set_nodelay(true, 10, 2, true);
        kcp.set_wndsize(256, 256);
        kcp.set_maximum_resend_times(20);
        let now = Instant::now();
        let cc = CongestionController::new(
            CongestionConfig::with_mss(kcp.mss()),
            now,
        );
        let mut pmtu = PmtuTracker::new(overlay_payload);
        pmtu.enabled = want_pmtu;
        Self {
            conv,
            overlay_payload,
            kcp,
            sink,
            sniffer: KcpSniffer::default(),
            cc,
            fec_encoder: None,
            fec_decoder: None,
            fec_peer_active: false,
            pmtu,
            started: now,
            last_activity: now,
            rx_stream: Vec::new(),
            fed_bytes: 0,
            tuning: AdaptiveKcpTuning::new(now),
        }
    }

    fn now_ms(&self, now: Instant) -> u32 {
        now.saturating_duration_since(self.started).as_millis() as u32
    }

    fn enable_fec(&mut self) {
        self.fec_peer_active = true;
        if self.fec_decoder.is_none() {
            self.fec_decoder = Some(FecDecoder::new(self.conv));
        }
        if self.fec_encoder.is_none() {
            self.fec_encoder = Some(FecEncoder::new(self.conv));
        }
    }

    fn apply_pmtu(&mut self, frame_size: usize) {
        let allowed = frame_size.min(self.overlay_payload);
        let kcp_mtu = allowed.saturating_sub(FEC_WIRE_RESERVE).max(576);
        if kcp_mtu > self.kcp.mtu() {
            let _ = self.kcp.set_mtu(kcp_mtu);
            self.cc.update_mss(self.kcp.mss());
        }
    }

    fn tick_kcp(&mut self, now: Instant) {
        let current = self.now_ms(now);
        let _ = self.kcp.update(current);
        self.tuning.update(now, &self.cc, &mut self.kcp);
    }

    fn drain_output(
        &mut self,
        now: Instant,
        peer: SocketAddr,
        outgoing: &mpsc::Sender<(SocketAddr, Vec<u8>)>,
    ) {
        let raw = self.sink.take();
        for datagram in raw {
            if self.sniffer.observe_outbound(now, &datagram) {
                self.cc.on_loss(now);
            }
            if self.fec_peer_active {
                if let Some(encoder) = self.fec_encoder.as_mut() {
                    for frame in encoder.push(&datagram, now) {
                        let _ = outgoing.try_send((peer, frame));
                    }
                    continue;
                }
            }
            let _ = outgoing.try_send((peer, datagram));
        }
        if let Some(encoder) = self.fec_encoder.as_mut() {
            if let Some(parity) = encoder.poll_flush(now, FEC_GROUP_DELAY) {
                let _ = outgoing.try_send((peer, parity));
            }
        }
    }

    fn send_control(
        &self,
        magic: [u8; 4],
        peer: SocketAddr,
        outgoing: &mpsc::Sender<(SocketAddr, Vec<u8>)>,
    ) {
        let mut frame = Vec::with_capacity(8);
        frame.extend_from_slice(&magic);
        frame.extend_from_slice(&self.conv.to_le_bytes());
        let _ = outgoing.try_send((peer, frame));
    }

    fn queue_stream(&mut self, bytes: &[u8]) {
        let _ = self.kcp.send(bytes);
    }

    fn feed_from_pending(
        &mut self,
        now: Instant,
        pending: &mut VecDeque<u8>,
        peer: SocketAddr,
        outgoing: &mpsc::Sender<(SocketAddr, Vec<u8>)>,
    ) {
        if pending.is_empty() {
            return;
        }
        let desired = pending.len().min(32 * 1024);
        let queued = self.kcp.wait_snd().saturating_mul(self.kcp.mss().max(1));
        let in_flight = self.sniffer.inflight_bytes().saturating_add(queued);
        let allowance = self.cc.take_allowance(now, in_flight, desired);
        if allowance == 0 {
            return;
        }
        let mut chunk = Vec::with_capacity(allowance);
        for _ in 0..allowance {
            if let Some(byte) = pending.pop_front() {
                chunk.push(byte);
            }
        }
        if let Ok(written) = self.kcp.send(&chunk) {
            self.fed_bytes += written as u64;
            self.last_activity = now;
            let _ = self.kcp.flush();
        }
        self.drain_output(now, peer, outgoing);
    }

    fn read_stream_bytes(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buffer = [0u8; MAX_STREAM_CHUNK];
        loop {
            match self.kcp.recv(&mut buffer) {
                Ok(len) if len > 0 => out.extend_from_slice(&buffer[..len]),
                _ => break,
            }
        }
        out
    }

    fn feed_kcp_datagram(&mut self, now: Instant, datagram: &[u8]) {
        let _ = self.kcp.input(datagram);
        if let Some((acked_bytes, rtt)) = self.sniffer.observe_inbound(now, datagram)
        {
            self.cc.on_ack(now, acked_bytes, rtt);
        }
        self.last_activity = now;
    }

    fn handle_pmtu_request(&mut self, frame: &[u8], now: Instant) {
        if frame.len() < 14 {
            return;
        }
        let size = usize::from(u16::from_le_bytes([frame[12], frame[13]]));
        if size == frame.len() && size >= PMTU_PROBE_MIN {
            self.apply_pmtu(size);
            self.last_activity = now;
        }
    }

    fn handle_pmtu_ack(&mut self, frame: &[u8], now: Instant) {
        if frame.len() < 14 {
            return;
        }
        let token = u32::from_le_bytes(frame[8..12].try_into().unwrap());
        let size = usize::from(u16::from_le_bytes([frame[12], frame[13]]));
        if let Some(active) = self.pmtu.active {
            if active.token == token && active.size == size {
                self.apply_pmtu(size);
                self.pmtu.active = None;
                self.pmtu.next_index += 1;
                self.last_activity = now;
            }
        }
    }

    fn tick_pmtu(
        &mut self,
        now: Instant,
        peer: SocketAddr,
        outgoing: &mpsc::Sender<(SocketAddr, Vec<u8>)>,
    ) {
        if !self.pmtu.enabled || self.pmtu.done {
            return;
        }
        if !self.pmtu.started {
            self.pmtu.begin();
        }
        match self.pmtu.active {
            None => {
                let Some(size) =
                    self.pmtu.candidates.get(self.pmtu.next_index).copied()
                else {
                    self.pmtu.done = true;
                    return;
                };
                let token = self.pmtu.next_token;
                self.pmtu.next_token = self.pmtu.next_token.wrapping_add(1);
                let probe = PmtuProbe {
                    token,
                    size,
                    started: now,
                    last_tx: now,
                };
                self.send_pmtu_probe(probe, peer, outgoing);
                self.pmtu.active = Some(probe);
            }
            Some(mut probe) => {
                if now.saturating_duration_since(probe.started)
                    >= PMTU_PROBE_TIMEOUT
                {
                    self.pmtu.active = None;
                    self.pmtu.done = true;
                    return;
                }
                if now.saturating_duration_since(probe.last_tx)
                    >= PMTU_PROBE_RETRY
                {
                    probe.last_tx = now;
                    self.send_pmtu_probe(probe, peer, outgoing);
                    self.pmtu.active = Some(probe);
                }
            }
        }
    }

    fn send_pmtu_probe(
        &self,
        probe: PmtuProbe,
        peer: SocketAddr,
        outgoing: &mpsc::Sender<(SocketAddr, Vec<u8>)>,
    ) {
        if probe.size < 14 {
            return;
        }
        let mut frame = vec![0u8; probe.size];
        frame[..4].copy_from_slice(&PMTU_REQ_MAGIC);
        frame[4..8].copy_from_slice(&self.conv.to_le_bytes());
        frame[8..12].copy_from_slice(&probe.token.to_le_bytes());
        frame[12..14].copy_from_slice(&(probe.size as u16).to_le_bytes());
        let _ = outgoing.try_send((peer, frame));
    }
}

#[derive(Debug)]
enum SessionEvent {
    RemoteEof,
    EofAck,
    Reset,
}

fn process_incoming_frame(
    core: &mut KcpCore,
    now: Instant,
    frame: &[u8],
    peer: SocketAddr,
    outgoing: &mpsc::Sender<(SocketAddr, Vec<u8>)>,
) -> Vec<SessionEvent> {
    let mut events = Vec::new();
    if frame.len() >= 8 && is_control_magic(frame) {
        let conv = u32::from_le_bytes(frame[4..8].try_into().unwrap());
        if conv != core.conv {
            return events;
        }
        let magic: [u8; 4] = frame[..4].try_into().unwrap();
        match magic {
            EOF_MAGIC => {
                core.send_control(EOF_ACK_MAGIC, peer, outgoing);
                core.last_activity = now;
                events.push(SessionEvent::RemoteEof);
            }
            EOF_ACK_MAGIC => {
                core.last_activity = now;
                events.push(SessionEvent::EofAck);
            }
            RST_MAGIC => events.push(SessionEvent::Reset),
            KEEPALIVE_MAGIC => core.last_activity = now,
            _ => {}
        }
        return events;
    }
    if frame.len() >= 4
        && (frame[..4] == FEC_DATA_MAGIC || frame[..4] == FEC_PARITY_MAGIC)
    {
        if core.fec_decoder.is_none() {
            core.fec_decoder = Some(FecDecoder::new(core.conv));
        }
        if !core.fec_peer_active && frame[..4] == FEC_DATA_MAGIC {
            core.enable_fec();
        }
        let datagrams = match core.fec_decoder.as_mut() {
            Some(decoder) => decoder.push(frame),
            None => Vec::new(),
        };
        for datagram in datagrams {
            core.feed_kcp_datagram(now, &datagram);
        }
        return events;
    }
    core.feed_kcp_datagram(now, frame);
    events
}

fn parse_handshake_request(
    bytes: &[u8],
) -> Result<Option<(SocketAddr, [u8; 16], u8, usize)>, ()> {
    if bytes.len() < 2 {
        return Ok(None);
    }
    let len = usize::from(u16::from_le_bytes([bytes[0], bytes[1]]));
    if len == 0 || len > MAX_TARGET_LEN {
        return Err(());
    }
    let total = 2 + len + 16 + 1;
    if bytes.len() < total {
        return Ok(None);
    }
    let target = std::str::from_utf8(&bytes[2..2 + len])
        .map_err(|_| ())?
        .parse::<SocketAddr>()
        .map_err(|_| ())?;
    let mut token = [0u8; 16];
    token.copy_from_slice(&bytes[2 + len..2 + len + 16]);
    Ok(Some((target, token, bytes[total - 1], total)))
}

fn encode_handshake_request(
    target: SocketAddr,
    token: &[u8; 16],
    flags: u8,
) -> Vec<u8> {
    let text = target.to_string();
    let mut out = Vec::with_capacity(2 + text.len() + 17);
    out.extend_from_slice(&(text.len() as u16).to_le_bytes());
    out.extend_from_slice(text.as_bytes());
    out.extend_from_slice(token);
    out.push(flags);
    out
}

enum TcpOutput {
    Data(Vec<u8>),
    Shutdown,
}

async fn spawn_tcp_pipe(
    tcp: TcpStream,
) -> (
    mpsc::Receiver<Option<Vec<u8>>>,
    mpsc::Sender<TcpOutput>,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
) {
    let (mut reader, mut writer) = tcp.into_split();
    let (read_tx, read_rx) = mpsc::channel::<Option<Vec<u8>>>(TCP_READ_QUEUE);
    let reader_task = tokio::spawn(async move {
        let mut buffer = vec![0u8; TCP_READ_SIZE];
        loop {
            match reader.read(&mut buffer).await {
                Ok(0) | Err(_) => {
                    let _ = read_tx.send(None).await;
                    break;
                }
                Ok(len) => {
                    if read_tx.send(Some(buffer[..len].to_vec())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    let (write_tx, mut write_rx) =
        mpsc::channel::<TcpOutput>(TCP_WRITE_QUEUE);
    let writer_task = tokio::spawn(async move {
        while let Some(output) = write_rx.recv().await {
            match output {
                TcpOutput::Data(chunk) => {
                    if writer.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                TcpOutput::Shutdown => break,
            }
        }
        let _ = writer.shutdown().await;
    });
    (read_rx, write_tx, reader_task, writer_task)
}

async fn worker_wait_briefly(mut task: tokio::task::JoinHandle<()>) {
    if tokio::time::timeout(Duration::from_millis(100), &mut task)
        .await
        .is_err()
    {
        task.abort();
    }
}

async fn recv_optional<T>(rx: &mut Option<mpsc::Receiver<T>>) -> Option<T> {
    match rx {
        Some(receiver) => receiver.recv().await,
        None => std::future::pending().await,
    }
}

struct ExitSessionParams {
    conv: u32,
    allowed_targets: Arc<Vec<SocketAddr>>,
    overlay_mtu: usize,
    inbound_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    outgoing: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    commands: mpsc::Sender<KcpEngineCommand>,
}

fn build_handshake_response(token: &[u8; 16], flags: u8, status: u8) -> Vec<u8> {
    let mut response = Vec::with_capacity(18);
    response.extend_from_slice(token);
    response.push(flags);
    response.push(status);
    response
}

async fn run_exit_kcp_session(params: ExitSessionParams) {
    let ExitSessionParams {
        conv,
        allowed_targets,
        overlay_mtu,
        mut inbound_rx,
        outgoing,
        commands,
    } = params;
    let mut core = KcpCore::new(conv, overlay_mtu, false);
    let mut established = false;
    let mut pending_target_open = true;
    let mut peer: Option<SocketAddr> = None;
    let mut tcp_read_rx: Option<mpsc::Receiver<Option<Vec<u8>>>> = None;
    let mut tcp_write_tx: Option<mpsc::Sender<TcpOutput>> = None;
    let mut reader_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut writer_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut pending: VecDeque<u8> = VecDeque::new();
    let mut remote_eof = false;
    let mut local_eof = false;
    let mut eof_sent = false;
    let mut eof_acked = false;
    let mut eof_last_sent: Option<Instant> = None;
    let mut eof_attempts = 0u8;
    let mut last_keepalive = Instant::now();
    let started = Instant::now();
    let mut linger: Option<Instant> = None;
    let mut session_ticker = tokio::time::interval(TICK);
    session_ticker
        .set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let now = Instant::now();
        core.tick_kcp(now);
        if let Some(from) = peer {
            core.drain_output(now, from, &outgoing);
        }
        tokio::select! {
            frame = inbound_rx.recv() => {
                let Some((from, frame)) = frame else { break; };
                peer = Some(from);
                core.last_activity = now;
                if frame.len() >= 4 && frame[..4] == PMTU_REQ_MAGIC {
                    core.handle_pmtu_request(&frame, now);
                    continue;
                }
                let events = process_incoming_frame(
                    &mut core, now, &frame, from, &outgoing,
                );
                if events.iter().any(|e| matches!(e, SessionEvent::Reset)) {
                    break;
                }
                let stream = core.read_stream_bytes();
                if !stream.is_empty() {
                    core.rx_stream.extend_from_slice(&stream);
                }
                if pending_target_open {
                    match parse_handshake_request(&core.rx_stream) {
                        Err(()) => break,
                        Ok(Some((target, token, flags, consumed))) => {
                            pending_target_open = false;
                            core.rx_stream.drain(..consumed);
                            let negotiated =
                                flags & (HANDSHAKE_FLAG_FEC | HANDSHAKE_FLAG_PMTU);
                            if !allowed_targets.contains(&target) {
                                core.queue_stream(&build_handshake_response(
                                    &token, negotiated, 1,
                                ));
                                let _ = core.kcp.flush();
                                core.drain_output(now, from, &outgoing);
                                linger = Some(now);
                            } else {
                                match tokio::time::timeout(
                                    HANDSHAKE_TIMEOUT,
                                    TcpStream::connect(target),
                                ).await {
                                    Ok(Ok(tcp)) => {
                                        core.queue_stream(&build_handshake_response(
                                            &token, negotiated, 0,
                                        ));
                                        let _ = core.kcp.flush();
                                        core.drain_output(now, from, &outgoing);
                                        let (read_rx, write_tx, rtask, wtask) =
                                            spawn_tcp_pipe(tcp).await;
                                        tcp_read_rx = Some(read_rx);
                                        tcp_write_tx = Some(write_tx);
                                        reader_task = Some(rtask);
                                        writer_task = Some(wtask);
                                        established = true;
                                    }
                                    _ => {
                                        core.queue_stream(&build_handshake_response(
                                            &token, negotiated, 2,
                                        ));
                                        let _ = core.kcp.flush();
                                        core.drain_output(now, from, &outgoing);
                                        linger = Some(now);
                                    }
                                }
                            }
                        }
                        Ok(None) => {}
                    }
                }
                if !core.rx_stream.is_empty() {
                    if let Some(writer) = tcp_write_tx.as_ref() {
                        let chunk = std::mem::take(&mut core.rx_stream);
                        if writer.send(TcpOutput::Data(chunk)).await.is_err() {
                            break;
                        }
                    }
                }
                if events.iter().any(|e| matches!(e, SessionEvent::RemoteEof)) {
                    remote_eof = true;
                    if let Some(writer) = tcp_write_tx.as_ref() {
                        let _ = writer.send(TcpOutput::Shutdown).await;
                    }
                }
                if events.iter().any(|e| matches!(e, SessionEvent::EofAck)) {
                    eof_acked = true;
                }
            }
            item = recv_optional(&mut tcp_read_rx), if tcp_read_rx.is_some() => {
                match item {
                    Some(Some(bytes)) => {
                        core.last_activity = now;
                        if pending.len() + bytes.len() > MAX_PENDING_TCP_BYTES {
                            break;
                        }
                        pending.extend(bytes);
                    }
                    Some(None) | None => {
                        tcp_read_rx = None;
                        local_eof = true;
                    }
                }
            }
            _ = session_ticker.tick() => {}
        }
        let now = Instant::now();
        if let Some(from) = peer {
            if established {
                core.feed_from_pending(now, &mut pending, from, &outgoing);
            }
            core.drain_output(now, from, &outgoing);
            if local_eof && pending.is_empty() && core.kcp.wait_snd() == 0 && !eof_sent {
                core.send_control(EOF_MAGIC, from, &outgoing);
                eof_sent = true;
                eof_last_sent = Some(now);
                eof_attempts = 1;
            } else if local_eof && pending.is_empty() && core.kcp.wait_snd() == 0
                && eof_sent && !eof_acked
            {
                if let Some(last) = eof_last_sent {
                    if now.saturating_duration_since(last) >= Duration::from_millis(150) {
                        core.send_control(EOF_MAGIC, from, &outgoing);
                        eof_last_sent = Some(now);
                        eof_attempts = eof_attempts.saturating_add(1);
                        if eof_attempts >= 8 {
                            eof_acked = true;
                        }
                    }
                }
            }
            if remote_eof && eof_sent && eof_acked {
                break;
            }
            if now.saturating_duration_since(last_keepalive) >= KEEPALIVE_INTERVAL {
                last_keepalive = now;
                core.send_control(KEEPALIVE_MAGIC, from, &outgoing);
            }
        }
        if let Some(since) = linger {
            if now.saturating_duration_since(since) >= Duration::from_millis(300) {
                break;
            }
        }
        if pending_target_open
            && now.saturating_duration_since(started) >= HANDSHAKE_TIMEOUT
        {
            break;
        }
        if core.kcp.is_dead_link()
            || now.saturating_duration_since(core.last_activity) >= IDLE_TIMEOUT
        {
            break;
        }
    }
    if let Some(task) = reader_task.take() {
        task.abort();
    }
    if let Some(writer) = tcp_write_tx.take() {
        drop(writer);
    }
    if let Some(task) = writer_task.take() {
        worker_wait_briefly(task).await;
    }
    let _ = commands.send(KcpEngineCommand::Unregister { conv }).await;
}

async fn run_entry_kcp_session(
    conv: u32,
    tcp: TcpStream,
    remote: SocketAddr,
    target: SocketAddr,
    overlay_mtu: usize,
    mut inbound_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    outgoing: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    commands: mpsc::Sender<KcpEngineCommand>,
) {
    let mut core = KcpCore::new(conv, overlay_mtu, true);
    let mut rng = rand::rngs::OsRng;
    let mut token = [0u8; 16];
    rng.fill_bytes(&mut token);
    let flags = HANDSHAKE_FLAG_FEC | HANDSHAKE_FLAG_PMTU;
    let request = encode_handshake_request(target, &token, flags);
    core.queue_stream(&request);
    let _ = core.kcp.flush();
    core.drain_output(Instant::now(), remote, &outgoing);
    let (mut read_rx, write_tx, reader_task, writer_task) =
        spawn_tcp_pipe(tcp).await;
    let mut established = false;
    let started = Instant::now();
    let mut pending: VecDeque<u8> = VecDeque::new();
    let mut tcp_input_open = true;
    let mut remote_eof = false;
    let mut local_eof = false;
    let mut eof_sent = false;
    let mut eof_acked = false;
    let mut eof_last_sent: Option<Instant> = None;
    let mut eof_attempts = 0u8;
    let mut last_keepalive = started;
    let mut session_ticker = tokio::time::interval(TICK);
    session_ticker
        .set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let now = Instant::now();
        core.tick_kcp(now);
        core.drain_output(now, remote, &outgoing);
        if established {
            core.tick_pmtu(now, remote, &outgoing);
        }
        tokio::select! {
            frame = inbound_rx.recv() => {
                let Some((from, frame)) = frame else { break; };
                core.last_activity = now;
                if frame.len() >= 4 && frame[..4] == PMTU_ACK_MAGIC {
                    core.handle_pmtu_ack(&frame, now);
                    continue;
                }
                let events = process_incoming_frame(
                    &mut core, now, &frame, from, &outgoing,
                );
                if events.iter().any(|e| matches!(e, SessionEvent::Reset)) {
                    break;
                }
                let stream = core.read_stream_bytes();
                if !stream.is_empty() {
                    core.rx_stream.extend_from_slice(&stream);
                }
                if !established && core.rx_stream.len() >= 18 {
                    let mut resp_token = [0u8; 16];
                    resp_token.copy_from_slice(&core.rx_stream[..16]);
                    let negotiated = core.rx_stream[16];
                    let status = core.rx_stream[17];
                    if resp_token != token || status != 0 {
                        break;
                    }
                    core.rx_stream.drain(..18);
                    if negotiated & HANDSHAKE_FLAG_FEC != 0 {
                        core.enable_fec();
                    }
                    if negotiated & HANDSHAKE_FLAG_PMTU != 0 {
                        core.pmtu.enabled = true;
                    }
                    established = true;
                }
                if !core.rx_stream.is_empty() {
                    let chunk = std::mem::take(&mut core.rx_stream);
                    if write_tx.send(TcpOutput::Data(chunk)).await.is_err() {
                        break;
                    }
                }
                if events.iter().any(|e| matches!(e, SessionEvent::RemoteEof)) {
                    remote_eof = true;
                    let _ = write_tx.send(TcpOutput::Shutdown).await;
                }
                if events.iter().any(|e| matches!(e, SessionEvent::EofAck)) {
                    eof_acked = true;
                }
            }
            item = read_rx.recv(), if tcp_input_open => {
                match item {
                    Some(Some(bytes)) => {
                        core.last_activity = now;
                        if pending.len() + bytes.len() > MAX_PENDING_TCP_BYTES {
                            break;
                        }
                        pending.extend(bytes);
                    }
                    Some(None) | None => {
                        tcp_input_open = false;
                        local_eof = true;
                    }
                }
            }
            _ = session_ticker.tick() => {}
        }
        let now = Instant::now();
        if established {
            core.feed_from_pending(now, &mut pending, remote, &outgoing);
        }
        core.drain_output(now, remote, &outgoing);
        if local_eof && pending.is_empty() && core.kcp.wait_snd() == 0 && !eof_sent {
            core.send_control(EOF_MAGIC, remote, &outgoing);
            eof_sent = true;
            eof_last_sent = Some(now);
            eof_attempts = 1;
        } else if local_eof && pending.is_empty() && core.kcp.wait_snd() == 0
            && eof_sent && !eof_acked
        {
            if let Some(last) = eof_last_sent {
                if now.saturating_duration_since(last) >= Duration::from_millis(150) {
                    core.send_control(EOF_MAGIC, remote, &outgoing);
                    eof_last_sent = Some(now);
                    eof_attempts = eof_attempts.saturating_add(1);
                    if eof_attempts >= 8 {
                        eof_acked = true;
                    }
                }
            }
        }
        if remote_eof && eof_sent && eof_acked {
            break;
        }
        if now.saturating_duration_since(last_keepalive) >= KEEPALIVE_INTERVAL {
            last_keepalive = now;
            core.send_control(KEEPALIVE_MAGIC, remote, &outgoing);
        }
        if !established
            && now.saturating_duration_since(started) >= HANDSHAKE_TIMEOUT
        {
            break;
        }
        if core.kcp.is_dead_link()
            || now.saturating_duration_since(core.last_activity) >= IDLE_TIMEOUT
        {
            break;
        }
    }
    core.send_control(RST_MAGIC, remote, &outgoing);
    reader_task.abort();
    drop(write_tx);
    worker_wait_briefly(writer_task).await;
    let _ = commands.send(KcpEngineCommand::Unregister { conv }).await;
}

enum KcpEngineCommand {
    Register {
        conv: u32,
        inbound: mpsc::Sender<(SocketAddr, Vec<u8>)>,
        reply: oneshot::Sender<bool>,
    },
    Unregister {
        conv: u32,
    },
}

enum KcpEngineMode {
    Entry,
    Exit(Arc<Vec<SocketAddr>>),
}

fn frame_conv(frame: &[u8]) -> Option<(u32, bool)> {
    if frame.len() >= 12
        && (frame[..4] == FEC_DATA_MAGIC || frame[..4] == FEC_PARITY_MAGIC)
    {
        return Some((
            u32::from_le_bytes(frame[4..8].try_into().unwrap()),
            frame[..4] == FEC_DATA_MAGIC,
        ));
    }
    if frame.len() >= 8 && is_control_magic(frame) {
        return Some((
            u32::from_le_bytes(frame[4..8].try_into().unwrap()),
            false,
        ));
    }
    valid_raw_kcp(frame).map(|conv| (conv, true))
}

fn is_control_magic(frame: &[u8]) -> bool {
    if frame.len() < 4 {
        return false;
    }
    let magic: [u8; 4] = frame[..4].try_into().unwrap();
    matches!(
        magic,
        EOF_MAGIC | EOF_ACK_MAGIC | RST_MAGIC | KEEPALIVE_MAGIC
    )
}

async fn run_kcp_engine(
    socket: PacketSocket,
    mode: KcpEngineMode,
    overlay_mtu: usize,
    commands_tx: mpsc::Sender<KcpEngineCommand>,
    mut commands_rx: mpsc::Receiver<KcpEngineCommand>,
    outbound_tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    mut outbound_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
) -> Result<(), ProxyError> {
    let mut routes: HashMap<u32, mpsc::Sender<(SocketAddr, Vec<u8>)>> =
        HashMap::new();
    let mut buffer = vec![0u8; 65_536];
    loop {
        tokio::select! {
            command = commands_rx.recv() => {
                match command {
                    Some(KcpEngineCommand::Register { conv, inbound, reply }) => {
                        let accepted = if routes.contains_key(&conv) {
                            false
                        } else {
                            routes.insert(conv, inbound);
                            true
                        };
                        let _ = reply.send(accepted);
                    }
                    Some(KcpEngineCommand::Unregister { conv }) => {
                        routes.remove(&conv);
                    }
                    None => return Err(ProxyError::Closed),
                }
            }
            outgoing = outbound_rx.recv() => {
                let Some((to, data)) = outgoing else {
                    return Err(ProxyError::Closed);
                };
                let _ = socket.send_to(&data, to).await;
            }
            received = socket.recv_from(&mut buffer) => {
                let Ok((len, from)) = received else { continue; };
                let data = buffer[..len].to_vec();
                if data.len() >= 14 && data[..4] == PMTU_REQ_MAGIC {
                    let size = usize::from(u16::from_le_bytes([data[12], data[13]]));
                    if size == data.len() && size >= PMTU_PROBE_MIN {
                        let mut reply = Vec::with_capacity(14);
                        reply.extend_from_slice(&PMTU_ACK_MAGIC);
                        reply.extend_from_slice(&data[4..12]);
                        reply.extend_from_slice(&data[12..14]);
                        let _ = outbound_tx.try_send((from, reply));
                        let conv = u32::from_le_bytes(data[4..8].try_into().unwrap());
                        if let Some(route) = routes.get(&conv) {
                            let _ = route.try_send((from, data));
                        }
                    }
                    continue;
                }
                if data.len() >= 14 && data[..4] == PMTU_ACK_MAGIC {
                    let conv = u32::from_le_bytes(data[4..8].try_into().unwrap());
                    if let Some(route) = routes.get(&conv) {
                        let _ = route.try_send((from, data));
                    }
                    continue;
                }
                let Some((conv, is_data)) = frame_conv(&data) else {
                    continue;
                };
                if let Some(route) = routes.get(&conv) {
                    let _ = route.try_send((from, data));
                    continue;
                }
                let KcpEngineMode::Exit(allowed) = &mode else {
                    continue;
                };
                if !is_data || routes.len() >= MAX_CONVERSATIONS {
                    continue;
                }
                let (inbound_tx, inbound_rx) = mpsc::channel(INBOUND_QUEUE);
                if inbound_tx.try_send((from, data)).is_err() {
                    continue;
                }
                routes.insert(conv, inbound_tx);
                let params = ExitSessionParams {
                    conv,
                    allowed_targets: allowed.clone(),
                    overlay_mtu,
                    inbound_rx,
                    outgoing: outbound_tx.clone(),
                    commands: commands_tx.clone(),
                };
                tokio::spawn(run_exit_kcp_session(params));
            }
        }
    }
}

pub struct StandardKcpExit {
    socket: PacketSocket,
    allowed_targets: Arc<Vec<SocketAddr>>,
    overlay_mtu: usize,
}

impl StandardKcpExit {
    pub async fn bind(config: &ExitConfig) -> Result<Self, ProxyError> {
        let listen = config
            .kcp_listen
            .ok_or(ProxyError::MissingListen("kcp"))?;
        let socket = UdpSocket::bind(listen).await?;
        Ok(Self {
            socket: PacketSocket::Udp(socket),
            allowed_targets: Arc::new(config.allowed_targets.clone()),
            overlay_mtu: config.overlay_mtu,
        })
    }

    pub fn bind_overlay(
        socket: OverlaySocket,
        allowed_targets: Vec<SocketAddr>,
        overlay_mtu: usize,
    ) -> Self {
        Self {
            socket: PacketSocket::Overlay {
                local_port: socket.local_port,
                inbound_rx: socket.inbound_rx,
                outbound_tx: socket.outbound_tx,
            },
            allowed_targets: Arc::new(allowed_targets),
            overlay_mtu,
        }
    }

    pub fn local_addr(&self) -> Result<SocketAddr, ProxyError> {
        Ok(self.socket.local_addr()?)
    }

    pub async fn run(self) -> Result<(), ProxyError> {
        let (commands_tx, commands_rx) =
            mpsc::channel::<KcpEngineCommand>(1024);
        let (outbound_tx, outbound_rx) =
            mpsc::channel::<(SocketAddr, Vec<u8>)>(OUTBOUND_QUEUE);
        run_kcp_engine(
            self.socket,
            KcpEngineMode::Exit(self.allowed_targets),
            self.overlay_mtu,
            commands_tx,
            commands_rx,
            outbound_tx,
            outbound_rx,
        )
        .await
    }
}

pub struct StandardKcpEntry {
    listener: TcpListener,
    remote: SocketAddr,
    target: SocketAddr,
    socket: PacketSocket,
    overlay_mtu: usize,
}

impl StandardKcpEntry {
    pub async fn bind(config: &EntryConfig) -> Result<Self, ProxyError> {
        let listener = TcpListener::bind(config.listen).await?;
        let socket = UdpSocket::bind(config.client_bind).await?;
        Ok(Self {
            listener,
            remote: config.remote,
            target: config.target,
            socket: PacketSocket::Udp(socket),
            overlay_mtu: config.overlay_mtu,
        })
    }

    pub async fn bind_overlay(
        config: &EntryConfig,
        socket: OverlaySocket,
    ) -> Result<Self, ProxyError> {
        let listener = TcpListener::bind(config.listen).await?;
        Ok(Self {
            listener,
            remote: config.remote,
            target: config.target,
            socket: PacketSocket::Overlay {
                local_port: socket.local_port,
                inbound_rx: socket.inbound_rx,
                outbound_tx: socket.outbound_tx,
            },
            overlay_mtu: config.overlay_mtu,
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, ProxyError> {
        Ok(self.listener.local_addr()?)
    }

    pub async fn run(self) -> Result<(), ProxyError> {
        let StandardKcpEntry {
            listener,
            remote,
            target,
            socket,
            overlay_mtu,
        } = self;
        let (commands_tx, commands_rx) =
            mpsc::channel::<KcpEngineCommand>(1024);
        let (outbound_tx, outbound_rx) =
            mpsc::channel::<(SocketAddr, Vec<u8>)>(OUTBOUND_QUEUE);
        let entry_commands = commands_tx.clone();
        let entry_outbound = outbound_tx.clone();
        tokio::spawn(async move {
            let _ = run_kcp_engine(
                socket,
                KcpEngineMode::Entry,
                overlay_mtu,
                commands_tx,
                commands_rx,
                outbound_tx,
                outbound_rx,
            )
            .await;
        });
        let mut rng = rand::rngs::OsRng;
        loop {
            let (tcp, _) = listener.accept().await?;
            let commands = entry_commands.clone();
            let outgoing = entry_outbound.clone();
            tokio::spawn(async move {
                let conv = random_conv(&mut rng);
                let (inbound_tx, inbound_rx) = mpsc::channel(INBOUND_QUEUE);
                let (reply_tx, reply_rx) = oneshot::channel();
                if commands
                    .send(KcpEngineCommand::Register {
                        conv,
                        inbound: inbound_tx,
                        reply: reply_tx,
                    })
                    .await
                    .is_err()
                {
                    return;
                }
                if !reply_rx.await.unwrap_or(false) {
                    return;
                }
                run_entry_kcp_session(
                    conv,
                    tcp,
                    remote,
                    target,
                    overlay_mtu,
                    inbound_rx,
                    outgoing,
                    commands.clone(),
                )
                .await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_kcp_tuning_tracks_latency_loss_and_long_rtt() {
        let start = Instant::now();
        let mut kcp = Kcp::new_stream(7, KcpSink::new());
        let mut tuning = AdaptiveKcpTuning::new(start);

        let mut low_cc = CongestionController::new(
            CongestionConfig::with_mss(1200),
            start,
        );
        low_cc.on_ack(start, 1200, Duration::from_millis(20));
        let at = start + Duration::from_millis(250);
        tuning.update(at, &low_cc, &mut kcp);
        assert_eq!(tuning.snapshot().mode, KcpTuningMode::LowLatency);
        assert_eq!(tuning.snapshot().interval_ms, 5);

        let mut loss_cc = CongestionController::new(
            CongestionConfig::with_mss(1200),
            start,
        );
        loss_cc.on_ack(start, 1200, Duration::from_millis(100));
        loss_cc.on_loss(start + Duration::from_millis(150));
        loss_cc.on_loss(start + Duration::from_millis(300));
        let mut loss_tuning = AdaptiveKcpTuning::new(start);
        loss_tuning.update(
            start + Duration::from_millis(350),
            &loss_cc,
            &mut kcp,
        );
        assert_eq!(loss_tuning.snapshot().mode, KcpTuningMode::HighLoss);
        assert_eq!(KcpTuningMode::HighLoss.as_str(), "high-loss");
        assert_eq!(loss_tuning.snapshot().window, 512);
        assert!(loss_tuning.snapshot().reconfigurations >= 1);

        let mut far_cc = CongestionController::new(
            CongestionConfig::with_mss(1200),
            start,
        );
        far_cc.on_ack(start, 1200, Duration::from_millis(250));
        let mut far_tuning = AdaptiveKcpTuning::new(start);
        far_tuning.update(
            start + Duration::from_millis(250),
            &far_cc,
            &mut kcp,
        );
        assert_eq!(far_tuning.snapshot().mode, KcpTuningMode::LongFat);
        assert_eq!(far_tuning.snapshot().window, 512);
    }

    #[test]
    fn standard_kcp_wire_format_interoperates_in_both_directions() {
        let conv = 0x1234_5678;
        let payload: Vec<u8> = (0..3_600)
            .map(|index| ((index * 29 + 11) % 251) as u8)
            .collect();

        let sender_sink = KcpSink::new();
        let mut native_sender = Kcp::new_stream(conv, sender_sink.clone());
        native_sender.set_nodelay(true, 10, 2, true);
        native_sender.update(0).unwrap();
        assert_eq!(native_sender.send(&payload).unwrap(), payload.len());
        native_sender.flush().unwrap();
        native_sender.update(10).unwrap();
        let native_datagrams = sender_sink.take();
        assert!(!native_datagrams.is_empty());

        let first = &native_datagrams[0];
        assert!(first.len() >= KCP_OVERHEAD);
        assert_eq!(
            u32::from_le_bytes(first[0..4].try_into().unwrap()),
            conv
        );
        assert!(matches!(
            first[4],
            KCP_CMD_PUSH | KCP_CMD_ACK | KCP_CMD_WASK | KCP_CMD_WINS
        ));
        let first_data_len =
            u32::from_le_bytes(first[20..24].try_into().unwrap()) as usize;
        assert!(first_data_len > 0);
        assert_eq!(
            &first[KCP_OVERHEAD..KCP_OVERHEAD + first_data_len],
            &payload[..first_data_len]
        );

        let now = Instant::now();
        let mut bincore_receiver = KcpCore::new(conv, 1500, false);
        for datagram in &native_datagrams {
            bincore_receiver.feed_kcp_datagram(now, datagram);
        }
        assert_eq!(bincore_receiver.read_stream_bytes(), payload);

        let mut bincore_sender = KcpCore::new(conv, 1500, false);
        bincore_sender.queue_stream(&payload);
        bincore_sender.tick_kcp(now);
        let (outgoing_tx, mut outgoing_rx) = mpsc::channel(64);
        bincore_sender.drain_output(
            now,
            "127.0.0.1:41000".parse().unwrap(),
            &outgoing_tx,
        );

        let receiver_sink = KcpSink::new();
        let mut native_receiver = Kcp::new_stream(conv, receiver_sink);
        native_receiver.update(0).unwrap();
        let mut sent = 0usize;
        while let Ok((_, datagram)) = outgoing_rx.try_recv() {
            sent += 1;
            assert_eq!(valid_raw_kcp(&datagram), Some(conv));
            native_receiver.input(&datagram).unwrap();
        }
        assert!(sent >= 2, "payload should be split into KCP fragments");
        native_receiver.update(20).unwrap();
        let mut received = vec![0u8; payload.len() + 16];
        let mut total = 0usize;
        loop {
            match native_receiver.recv(&mut received[total..]) {
                Ok(len) if len > 0 => total += len,
                _ => break,
            }
        }
        assert_eq!(&received[..total], payload.as_slice());
    }

    #[test]
    fn standard_kcp_accepts_native_fragmented_stream_input() {
        let conv = 0x0fed_cba9;
        let payload: Vec<u8> = (0..5_000)
            .map(|index| ((index * 7 + 19) % 251) as u8)
            .collect();
        let sink = KcpSink::new();
        let mut native = Kcp::new_stream(conv, sink.clone());
        native.set_nodelay(true, 10, 2, true);
        native.update(0).unwrap();
        let mut offset = 0usize;
        while offset < payload.len() {
            let written = native.send(&payload[offset..]).unwrap();
            assert!(written > 0);
            offset += written;
        }
        native.flush().unwrap();
        native.update(10).unwrap();
        let datagrams = sink.take();
        assert!(datagrams.len() >= 2);

        let now = Instant::now();
        let mut core = KcpCore::new(conv, 1280, false);
        for datagram in &datagrams {
            core.feed_kcp_datagram(now, datagram);
        }
        assert_eq!(core.read_stream_bytes(), payload);
    }
}
