use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use bincore_route::IpPrefix;
use rand::RngCore;

use crate::key::{PresharedKey, PrivateKey, PublicKey};
use crate::noise::{
    consume_cookie_reply, consume_initiation,
    cookie_for, cookie_source, create_cookie_reply, create_response,
    timestamp_after, timestamp_now, verify_mac1, verify_mac2,
    InitiatorHandshake, COOKIE_REPLY_LEN, INITIATION_LEN, RESPONSE_LEN,
};
use crate::transport::{
    random_index, TransportSession, TRANSPORT_HEADER_LEN, TAG_LEN,
};

const MAX_PEERS: usize = 256;
const MAX_ALLOWED_IPS_PER_PEER: usize = 256;
const HANDSHAKE_RETRY: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(90);
const REKEY_AFTER: Duration = Duration::from_secs(120);
const REJECT_AFTER: Duration = Duration::from_secs(180);
const COOKIE_VALIDITY: Duration = Duration::from_secs(120);
const COOKIE_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(1);
const COOKIE_LOAD_THRESHOLD: usize = 64;
const MAX_TRANSPORT_LEN: usize = u16::MAX as usize;
const PADDING_MULTIPLE: usize = 16;

#[derive(Clone, Debug)]
pub struct WireGuardPeer {
    pub public_key: PublicKey,
    pub preshared_key: Option<PresharedKey>,
    pub allowed_ips: Vec<IpPrefix>,
    pub endpoint: Option<SocketAddr>,
    pub keepalive_secs: u16,
}

#[derive(Clone, Default)]
pub struct WireGuardConfig {
    pub listen: Option<SocketAddr>,
    pub private_key: Option<PrivateKey>,
    pub peers: Vec<WireGuardPeer>,
}

impl WireGuardConfig {
    pub fn enabled(&self) -> bool {
        self.listen.is_some() || self.private_key.is_some() || !self.peers.is_empty()
    }

    pub fn validate(&self) -> Result<(), String> {
        if !self.enabled() {
            return Ok(());
        }
        let private = self
            .private_key
            .as_ref()
            .ok_or_else(|| "WireGuard requires private-key-file".to_string())?;
        let listen = self
            .listen
            .ok_or_else(|| "WireGuard requires listen".to_string())?;
        if listen.port() == 0 {
            return Err("WireGuard listen port must not be zero".to_string());
        }
        if self.peers.is_empty() {
            return Err("WireGuard requires at least one [wireguard.peer.NAME]".to_string());
        }
        if self.peers.len() > MAX_PEERS {
            return Err(format!(
                "WireGuard supports at most {MAX_PEERS} peers"
            ));
        }
        let own_public = private.public_key();
        let mut public_keys = std::collections::HashSet::new();
        for (index, peer) in self.peers.iter().enumerate() {
            let number = index + 1;
            if peer.public_key == own_public {
                return Err(format!(
                    "WireGuard peer #{number} uses the local public key"
                ));
            }
            if !public_keys.insert(peer.public_key) {
                return Err(format!(
                    "WireGuard peer #{number} has a duplicate public key"
                ));
            }
            if peer.allowed_ips.is_empty() {
                return Err(format!(
                    "WireGuard peer #{number} requires allowed-ips"
                ));
            }
            if peer
                .allowed_ips
                .iter()
                .any(|prefix| prefix.len() == 0)
            {
                return Err(format!(
                    "WireGuard peer #{number} cannot use a default route as allowed-ips; configure the peer's owned prefixes"
                ));
            }
            if peer.allowed_ips.len() > MAX_ALLOWED_IPS_PER_PEER {
                return Err(format!(
                    "WireGuard peer #{number} exceeds {MAX_ALLOWED_IPS_PER_PEER} allowed-ips"
                ));
            }
            if let Some(endpoint) = peer.endpoint {
                if endpoint.port() == 0
                    || endpoint.ip().is_unspecified()
                    || endpoint.ip().is_multicast()
                {
                    return Err(format!(
                        "WireGuard peer #{number} has an unusable endpoint"
                    ));
                }
            }
            for (other_index, other) in self.peers.iter().enumerate().skip(index) {
                if index == other_index {
                    for (left_index, left) in
                        peer.allowed_ips.iter().enumerate()
                    {
                        for right in peer.allowed_ips.iter().skip(left_index + 1) {
                            if prefixes_overlap(left, right) {
                                return Err(format!(
                                    "WireGuard peer #{number} has overlapping allowed-ips {left} and {right}"
                                ));
                            }
                        }
                    }
                } else {
                    for left in &peer.allowed_ips {
                        for right in &other.allowed_ips {
                            if prefixes_overlap(left, right) {
                                return Err(format!(
                                    "WireGuard peers #{number} and #{} have overlapping allowed-ips {left} and {right}",
                                    other_index + 1
                                ));
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

fn prefixes_overlap(left: &IpPrefix, right: &IpPrefix) -> bool {
    left.contains(right.addr()) || right.contains(left.addr())
}

fn unpadded_packet_len(packet: &[u8]) -> Option<usize> {
    match packet.first().copied().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 20 => {
            let header = usize::from(packet[0] & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes([
                packet[2], packet[3],
            ]));
            (header >= 20 && total >= header && total <= packet.len())
                .then_some(total)
        }
        Some(6) if packet.len() >= 40 => {
            let payload = usize::from(u16::from_be_bytes([
                packet[4], packet[5],
            ]));
            40usize
                .checked_add(payload)
                .filter(|total| *total <= packet.len())
        }
        _ => None,
    }
}

fn padded_packet_len(packet_len: usize) -> Option<usize> {
    let padding = (PADDING_MULTIPLE - packet_len % PADDING_MULTIPLE)
        % PADDING_MULTIPLE;
    packet_len.checked_add(padding)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireGuardSend {
    pub endpoint: SocketAddr,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireGuardPacket {
    pub peer: usize,
    pub packet: Vec<u8>,
}

#[derive(Default, Debug)]
pub struct WireGuardOutput {
    pub sends: Vec<WireGuardSend>,
    pub packets: Vec<WireGuardPacket>,
    pub established: Vec<usize>,
}

#[derive(Default, Debug)]
pub struct WireGuardEgress {
    pub datagram: Option<WireGuardSend>,
    pub queued_for_handshake: bool,
    pub packet_sent: bool,
}

struct PeerState {
    config: WireGuardPeer,
    endpoint: Option<SocketAddr>,
    last_timestamp: [u8; 12],
    current_session: Option<u32>,
    previous_session: Option<u32>,
    last_rx: Option<Instant>,
    last_tx: Option<Instant>,
    last_handshake: Option<Instant>,
    cookie: Option<( [u8; 16], Instant )>,
    handshake_attempts: u64,
    handshake_failures: u64,
    tx_packets: u64,
    rx_packets: u64,
    tx_bytes: u64,
    rx_bytes: u64,
}

struct SessionState {
    peer: usize,
    transport: TransportSession,
    created: Instant,
}

struct PendingInitiator {
    peer: usize,
    handshake: InitiatorHandshake,
    created: Instant,
    last_sent: Instant,
}

pub struct WireGuardDevice {
    private_key: PrivateKey,
    public_key: PublicKey,
    peers: Vec<PeerState>,
    pending: HashMap<u32, PendingInitiator>,
    sessions: HashMap<u32, SessionState>,
    cookie_secret: Option<([u8; 32], Instant)>,
    handshake_times: VecDeque<Instant>,
}

impl WireGuardDevice {
    pub fn new(config: &WireGuardConfig) -> Result<Self, String> {
        config.validate()?;
        let private_key = config
            .private_key
            .clone()
            .ok_or_else(|| "WireGuard private key is missing".to_string())?;
        let public_key = private_key.public_key();
        let peers = config
            .peers
            .iter()
            .cloned()
            .map(|config| PeerState {
                endpoint: config.endpoint,
                config,
                last_timestamp: [0u8; 12],
                current_session: None,
                previous_session: None,
                last_rx: None,
                last_tx: None,
                last_handshake: None,
                cookie: None,
                handshake_attempts: 0,
                handshake_failures: 0,
                tx_packets: 0,
                rx_packets: 0,
                tx_bytes: 0,
                rx_bytes: 0,
            })
            .collect();
        Ok(Self {
            private_key,
            public_key,
            peers,
            pending: HashMap::new(),
            sessions: HashMap::new(),
            cookie_secret: None,
            handshake_times: VecDeque::new(),
        })
    }

    pub fn public_key(&self) -> PublicKey {
        self.public_key
    }

    pub fn peer_public_key(&self, peer: usize) -> Option<PublicKey> {
        self.peers.get(peer).map(|peer| peer.config.public_key)
    }

    pub fn peer_allowed_ips(&self, peer: usize) -> Option<&[IpPrefix]> {
        self.peers
            .get(peer)
            .map(|peer| peer.config.allowed_ips.as_slice())
    }

    fn next_index(&self) -> u32 {
        loop {
            let index = random_index();
            if !self.pending.contains_key(&index)
                && !self.sessions.contains_key(&index)
            {
                return index;
            }
        }
    }

    fn pending_for_peer(&self, peer: usize) -> bool {
        self.pending.values().any(|pending| pending.peer == peer)
    }

    fn handshake_message(
        &self,
        peer: usize,
        now: Instant,
    ) -> Option<(u32, InitiatorHandshake)> {
        let peer_state = self.peers.get(peer)?;
        let endpoint = peer_state.endpoint?;
        let _ = endpoint;
        let local_index = self.next_index();
        let mut handshake = InitiatorHandshake::create(
            &self.private_key,
            &peer_state.config.public_key,
            peer_state
                .config
                .preshared_key
                .as_ref()
                .map(PresharedKey::as_bytes),
            local_index,
            timestamp_now(),
        )
        .ok()?;
        let cookie = peer_state.cookie.as_ref().and_then(|(cookie, set)| {
            (now.saturating_duration_since(*set) <= COOKIE_VALIDITY)
                .then_some(cookie)
        });
        if !handshake.apply_cookie(cookie) {
            return None;
        }
        Some((local_index, handshake))
    }

    fn initiate(
        &mut self,
        peer: usize,
        now: Instant,
        output: &mut WireGuardOutput,
    ) -> bool {
        if self.pending_for_peer(peer) {
            return false;
        }
        let Some(endpoint) = self.peers.get(peer).and_then(|peer| peer.endpoint)
        else {
            return false;
        };
        let Some((local_index, handshake)) =
            self.handshake_message(peer, now)
        else {
            if let Some(peer_state) = self.peers.get_mut(peer) {
                peer_state.handshake_failures =
                    peer_state.handshake_failures.saturating_add(1);
            }
            return false;
        };
        if let Some(peer_state) = self.peers.get_mut(peer) {
            peer_state.handshake_attempts =
                peer_state.handshake_attempts.saturating_add(1);
        }
        output.sends.push(WireGuardSend {
            endpoint,
            data: handshake.message.clone(),
        });
        self.pending.insert(
            local_index,
            PendingInitiator {
                peer,
                handshake,
                created: now,
                last_sent: now,
            },
        );
        true
    }

    fn install_session(
        &mut self,
        peer: usize,
        local_index: u32,
        remote_index: u32,
        keys: crate::transport::TransportKeys,
        now: Instant,
    ) {
        let session = SessionState {
            peer,
            transport: TransportSession::new(
                local_index,
                remote_index,
                keys,
            ),
            created: now,
        };
        let previous = self.peers[peer].current_session;
        let old_previous = self.peers[peer].previous_session;
        if let Some(old_previous) = old_previous {
            self.sessions.remove(&old_previous);
        }
        self.peers[peer].previous_session = previous;
        self.peers[peer].current_session = Some(local_index);
        self.sessions.insert(local_index, session);
    }

    fn ensure_cookie_secret(&mut self, now: Instant) -> [u8; 32] {
        if let Some((secret, created)) = self.cookie_secret {
            if now.saturating_duration_since(created) < COOKIE_VALIDITY {
                return secret;
            }
        }
        let mut secret = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut secret);
        self.cookie_secret = Some((secret, now));
        secret
    }

    fn under_handshake_load(&mut self, now: Instant) -> bool {
        while self.handshake_times.front().is_some_and(|time| {
            now.saturating_duration_since(*time)
                > COOKIE_RATE_LIMIT_WINDOW
        }) {
            self.handshake_times.pop_front();
        }
        self.handshake_times.push_back(now);
        self.handshake_times.len() > COOKIE_LOAD_THRESHOLD
    }

    pub fn handle_datagram(
        &mut self,
        now: Instant,
        data: &[u8],
        from: SocketAddr,
    ) -> WireGuardOutput {
        let mut output = WireGuardOutput::default();
        if data.len() < 4 {
            return output;
        }
        let message_type =
            u32::from_le_bytes(data[..4].try_into().unwrap());
        match message_type {
            crate::noise::INITIATION_TYPE => {
                self.handle_initiation(now, data, from, &mut output);
            }
            crate::noise::RESPONSE_TYPE => {
                self.handle_response(now, data, from, &mut output);
            }
            crate::noise::COOKIE_REPLY_TYPE => {
                self.handle_cookie_reply(now, data, from, &mut output);
            }
            crate::noise::TRANSPORT_TYPE => {
                self.handle_transport(now, data, from, &mut output);
            }
            _ => {}
        }
        output
    }

    fn handle_initiation(
        &mut self,
        now: Instant,
        data: &[u8],
        from: SocketAddr,
        output: &mut WireGuardOutput,
    ) {
        if data.len() != INITIATION_LEN
            || !verify_mac1(data, &self.public_key)
        {
            return;
        }
        let under_load = self.under_handshake_load(now);
        if under_load {
            let secret = self.ensure_cookie_secret(now);
            if !verify_mac2(data, &cookie_source(from), &secret) {
                let mac1 = &data[data.len() - 32..data.len() - 16];
                let receiver =
                    u32::from_le_bytes(data[4..8].try_into().unwrap());
                let cookie = cookie_for(&secret, &cookie_source(from));
                if let Some(reply) = create_cookie_reply(
                    &self.public_key,
                    receiver,
                    &cookie,
                    mac1,
                ) {
                    output.sends.push(WireGuardSend {
                        endpoint: from,
                        data: reply.to_vec(),
                    });
                }
                return;
            }
        }
        let consumed = match consume_initiation(&self.private_key, data) {
            Ok(consumed) => consumed,
            Err(_) => return,
        };
        let Some(peer) = self.peers.iter().position(|peer| {
            peer.config.public_key == consumed.peer_static
        }) else {
            return;
        };
        if !timestamp_after(
            &consumed.timestamp,
            &self.peers[peer].last_timestamp,
        ) {
            return;
        }
        let local_index = self.next_index();
        let peer_public = self.peers[peer].config.public_key;
        let preshared = self.peers[peer]
            .config
            .preshared_key
            .as_ref()
            .map(PresharedKey::as_bytes);
        let (response, keys) = match create_response(
            &self.private_key,
            &peer_public,
            preshared,
            &consumed,
            local_index,
        ) {
            Ok(response) => response,
            Err(_) => {
                self.peers[peer].handshake_failures = self.peers[peer]
                    .handshake_failures
                    .saturating_add(1);
                return;
            }
        };
        self.peers[peer].last_timestamp = consumed.timestamp;
        self.peers[peer].endpoint = Some(from);
        self.peers[peer].last_handshake = Some(now);
        self.install_session(
            peer,
            local_index,
            consumed.remote_index,
            keys,
            now,
        );
        output.established.push(peer);
        self.peers[peer].handshake_attempts =
            self.peers[peer].handshake_attempts.saturating_add(1);
        output.sends.push(WireGuardSend {
            endpoint: from,
            data: response,
        });
    }

    fn handle_response(
        &mut self,
        now: Instant,
        data: &[u8],
        from: SocketAddr,
        output: &mut WireGuardOutput,
    ) {
        if data.len() != RESPONSE_LEN
            || !verify_mac1(data, &self.public_key)
        {
            return;
        }
        let receiver = u32::from_le_bytes(data[8..12].try_into().unwrap());
        let sender = u32::from_le_bytes(data[4..8].try_into().unwrap());
        let (peer, keys) = {
            let Some(pending) = self.pending.get_mut(&receiver) else {
                return;
            };
            let peer = pending.peer;
            let keys = match pending
                .handshake
                .consume_response(&self.private_key, data)
            {
                Ok(keys) => keys,
                Err(_) => {
                    if let Some(peer_state) = self.peers.get_mut(peer) {
                        peer_state.handshake_failures =
                            peer_state.handshake_failures.saturating_add(1);
                    }
                    return;
                }
            };
            (peer, keys)
        };
        self.pending.remove(&receiver);
        if sender == 0 {
            return;
        }
        if matches!(
            peer,
            peer_index if peer_index >= self.peers.len()
        ) {
            return;
        }
        self.peers[peer].endpoint = Some(from);
        self.peers[peer].last_handshake = Some(now);
        self.install_session(peer, receiver, sender, keys, now);
        output.established.push(peer);
        self.send_keepalive(now, peer, output);
    }

    fn handle_cookie_reply(
        &mut self,
        now: Instant,
        data: &[u8],
        from: SocketAddr,
        output: &mut WireGuardOutput,
    ) {
        if data.len() != COOKIE_REPLY_LEN {
            return;
        }
        let receiver = u32::from_le_bytes(data[4..8].try_into().unwrap());
        let Some(pending) = self.pending.get_mut(&receiver) else {
            return;
        };
        let peer = pending.peer;
        let peer_public = match self.peers.get(peer) {
            Some(peer) => peer.config.public_key,
            None => return,
        };
        let mac1 = pending.handshake.last_mac1().to_vec();
        let Some(cookie) =
            consume_cookie_reply(&peer_public, receiver, &mac1, data)
        else {
            return;
        };
        if !pending.handshake.apply_cookie(Some(&cookie)) {
            return;
        }
        pending.last_sent = now;
        self.peers[peer].cookie = Some((cookie, now));
        let endpoint = self.peers[peer].endpoint.unwrap_or(from);
        output.sends.push(WireGuardSend {
            endpoint,
            data: pending.handshake.message.clone(),
        });
    }

    fn handle_transport(
        &mut self,
        now: Instant,
        data: &[u8],
        from: SocketAddr,
        output: &mut WireGuardOutput,
    ) {
        if data.len() < TRANSPORT_HEADER_LEN + TAG_LEN {
            return;
        }
        let receiver = u32::from_le_bytes(data[4..8].try_into().unwrap());
        let Some(session) = self.sessions.get_mut(&receiver) else {
            return;
        };
        if now.saturating_duration_since(session.created) >= REJECT_AFTER {
            return;
        }
        let peer = session.peer;
        let Some(packet) = session.transport.open(data) else {
            return;
        };
        if packet.is_empty() {
            return;
        }
        let Some(packet_len) = unpadded_packet_len(&packet) else {
            return;
        };
        let mut packet = packet;
        packet.truncate(packet_len);
        let Some(peer_state) = self.peers.get_mut(peer) else {
            return;
        };
        peer_state.endpoint = Some(from);
        peer_state.last_rx = Some(now);
        peer_state.rx_packets = peer_state.rx_packets.saturating_add(1);
        peer_state.rx_bytes = peer_state
            .rx_bytes
            .saturating_add(packet.len() as u64);
        output.packets.push(WireGuardPacket { peer, packet });
    }

    pub fn encrypt_packet(
        &mut self,
        now: Instant,
        peer: usize,
        packet: &[u8],
        output: &mut WireGuardOutput,
    ) -> WireGuardEgress {
        if peer >= self.peers.len()
            || unpadded_packet_len(packet) != Some(packet.len())
        {
            return WireGuardEgress::default();
        }
        let current = self.peers[peer].current_session;
        let usable = current.filter(|index| {
            self.sessions.get(index).is_some_and(|session| {
                now.saturating_duration_since(session.created)
                    < REJECT_AFTER
            })
        });
        let Some(index) = usable else {
            self.initiate(peer, now, output);
            return WireGuardEgress {
                datagram: output.sends.pop(),
                queued_for_handshake: true,
                packet_sent: false,
            };
        };
        let Some(endpoint) = self.peers[peer].endpoint else {
            return WireGuardEgress {
                datagram: None,
                queued_for_handshake: true,
                packet_sent: false,
            };
        };
        let Some(packet_len) = padded_packet_len(packet.len()) else {
            return WireGuardEgress::default();
        };
        if packet_len + TRANSPORT_HEADER_LEN + TAG_LEN > MAX_TRANSPORT_LEN {
            return WireGuardEgress::default();
        }
        let mut padded = Vec::with_capacity(packet_len);
        padded.extend_from_slice(packet);
        padded.resize(packet_len, 0);
        let sealed = self
            .sessions
            .get_mut(&index)
            .and_then(|session| session.transport.seal(&padded));
        let Some(data) = sealed else {
            return WireGuardEgress {
                datagram: None,
                queued_for_handshake: false,
                packet_sent: false,
            };
        };
        self.peers[peer].last_tx = Some(now);
        self.peers[peer].tx_packets =
            self.peers[peer].tx_packets.saturating_add(1);
        self.peers[peer].tx_bytes = self.peers[peer]
            .tx_bytes
            .saturating_add(packet.len() as u64);
        WireGuardEgress {
            datagram: Some(WireGuardSend { endpoint, data }),
            queued_for_handshake: false,
            packet_sent: true,
        }
    }

    pub fn send_keepalive(
        &mut self,
        now: Instant,
        peer: usize,
        output: &mut WireGuardOutput,
    ) -> bool {
        let Some(index) = self.peers.get(peer).and_then(|peer| peer.current_session)
        else {
            return false;
        };
        let Some(endpoint) = self.peers[peer].endpoint else {
            return false;
        };
        let Some(data) = self
            .sessions
            .get_mut(&index)
            .and_then(|session| session.transport.seal(&[]))
        else {
            return false;
        };
        self.peers[peer].last_tx = Some(now);
        output.sends.push(WireGuardSend { endpoint, data });
        true
    }

    pub fn on_timer(
        &mut self,
        now: Instant,
    ) -> WireGuardOutput {
        let mut output = WireGuardOutput::default();
        let mut remove_pending = Vec::new();
        let mut renew_pending = Vec::new();
        let pending_indexes: Vec<u32> =
            self.pending.keys().copied().collect();
        for index in pending_indexes {
            let (peer, created, expired, retry) = {
                let Some(pending) = self.pending.get(&index) else {
                    continue;
                };
                let expired =
                    now.saturating_duration_since(pending.created)
                        >= HANDSHAKE_TIMEOUT;
                let retry = !expired
                    && now.saturating_duration_since(pending.last_sent)
                        >= HANDSHAKE_RETRY;
                (pending.peer, pending.created, expired, retry)
            };
            if expired {
                remove_pending.push(index);
                if let Some(peer_state) = self.peers.get_mut(peer) {
                    peer_state.handshake_failures =
                        peer_state.handshake_failures.saturating_add(1);
                }
            } else if retry {
                renew_pending.push((index, peer, created));
            }
        }
        for index in remove_pending {
            self.pending.remove(&index);
        }
        for (index, peer, created) in renew_pending {
            self.pending.remove(&index);
            let Some(endpoint) =
                self.peers.get(peer).and_then(|peer| peer.endpoint)
            else {
                continue;
            };
            let Some((local_index, handshake)) =
                self.handshake_message(peer, now)
            else {
                if let Some(peer_state) = self.peers.get_mut(peer) {
                    peer_state.handshake_failures =
                        peer_state.handshake_failures.saturating_add(1);
                }
                continue;
            };
            if let Some(peer_state) = self.peers.get_mut(peer) {
                peer_state.handshake_attempts =
                    peer_state.handshake_attempts.saturating_add(1);
            }
            output.sends.push(WireGuardSend {
                endpoint,
                data: handshake.message.clone(),
            });
            self.pending.insert(
                local_index,
                PendingInitiator {
                    peer,
                    handshake,
                    created,
                    last_sent: now,
                },
            );
        }

        let expired_sessions: Vec<u32> = self
            .sessions
            .iter()
            .filter(|(_, session)| {
                now.saturating_duration_since(session.created) >= REJECT_AFTER
            })
            .map(|(index, _)| *index)
            .collect();
        for index in expired_sessions {
            if let Some(session) = self.sessions.remove(&index) {
                let peer = &mut self.peers[session.peer];
                if peer.current_session == Some(index) {
                    peer.current_session = None;
                }
                if peer.previous_session == Some(index) {
                    peer.previous_session = None;
                }
            }
        }

        let peer_count = self.peers.len();
        for peer in 0..peer_count {
            let endpoint = self.peers[peer].endpoint;
            let keepalive = self.peers[peer].config.keepalive_secs;
            let current = self.peers[peer].current_session.and_then(|index| {
                self.sessions.get(&index).map(|session| {
                    now.saturating_duration_since(session.created)
                })
            });
            let last_tx = self.peers[peer].last_tx;
            if keepalive > 0 && endpoint.is_some() {
                if let Some(age) = current {
                    if age >= REKEY_AFTER
                        && !self.pending_for_peer(peer)
                        && self.initiate(peer, now, &mut output)
                    {
                        continue;
                    }
                    let due = last_tx.is_none_or(|sent| {
                        now.saturating_duration_since(sent)
                            >= Duration::from_secs(u64::from(keepalive))
                    });
                    if due {
                        self.send_keepalive(now, peer, &mut output);
                    }
                } else if !self.pending_for_peer(peer) {
                    self.initiate(peer, now, &mut output);
                }
            } else if let Some(age) = current {
                if age >= REKEY_AFTER
                    && !self.pending_for_peer(peer)
                    && endpoint.is_some()
                {
                    self.initiate(peer, now, &mut output);
                }
            }
            if let Some((_, set)) = self.peers[peer].cookie {
                if now.saturating_duration_since(set) > COOKIE_VALIDITY {
                    self.peers[peer].cookie = None;
                }
            }
        }
        output
    }

    pub fn snapshot(&self, now: Instant) -> WireGuardSnapshot {
        let peers = self
            .peers
            .iter()
            .enumerate()
            .map(|(index, peer)| {
                let session_age = peer.current_session.and_then(|local| {
                    self.sessions.get(&local).map(|session| {
                        now.saturating_duration_since(session.created)
                    })
                });
                WireGuardPeerSnapshot {
                    public_key: peer.config.public_key,
                    endpoint: peer.endpoint,
                    established: session_age.is_some(),
                    session_age_secs: session_age.map(|age| age.as_secs()),
                    last_rx_age_secs: peer.last_rx.map(|time| {
                        now.saturating_duration_since(time).as_secs()
                    }),
                    handshake_attempts: peer.handshake_attempts,
                    handshake_failures: peer.handshake_failures,
                    tx_packets: peer.tx_packets,
                    rx_packets: peer.rx_packets,
                    tx_bytes: peer.tx_bytes,
                    rx_bytes: peer.rx_bytes,
                    allowed_ips: peer.config.allowed_ips.clone(),
                    peer_index: index,
                }
            })
            .collect();
        WireGuardSnapshot {
            public_key: self.public_key,
            peers,
        }
    }
}

#[derive(Clone, Debug)]
pub struct WireGuardSnapshot {
    pub public_key: PublicKey,
    pub peers: Vec<WireGuardPeerSnapshot>,
}

#[derive(Clone, Debug)]
pub struct WireGuardPeerSnapshot {
    pub peer_index: usize,
    pub public_key: PublicKey,
    pub endpoint: Option<SocketAddr>,
    pub established: bool,
    pub session_age_secs: Option<u64>,
    pub last_rx_age_secs: Option<u64>,
    pub handshake_attempts: u64,
    pub handshake_failures: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub allowed_ips: Vec<IpPrefix>,
}

impl WireGuardSnapshot {
    pub fn render(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        let _ = writeln!(out, "wireguard-public-key: {}", self.public_key.encode());
        for peer in &self.peers {
            let allowed = peer
                .allowed_ips
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let _ = writeln!(
                out,
                "wireguard-peer: index={} public-key={} endpoint={} established={} handshake-attempts={} handshake-failures={} tx-packets={} rx-packets={} tx-bytes={} rx-bytes={} allowed-ips={}",
                peer.peer_index,
                peer.public_key.encode(),
                peer.endpoint
                    .map(|endpoint| endpoint.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                if peer.established { "yes" } else { "no" },
                peer.handshake_attempts,
                peer.handshake_failures,
                peer.tx_packets,
                peer.rx_packets,
                peer.tx_bytes,
                peer.rx_bytes,
                allowed,
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::noise::timestamp_from_unix;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn prefix_v4(address: Ipv4Addr, len: u8) -> IpPrefix {
        IpPrefix::new(IpAddr::V4(address), len).unwrap()
    }

    fn prefix_v6(address: Ipv6Addr, len: u8) -> IpPrefix {
        IpPrefix::new(IpAddr::V6(address), len).unwrap()
    }

    fn peer(
        public_key: PublicKey,
        allowed_ip: IpPrefix,
        endpoint: Option<SocketAddr>,
    ) -> WireGuardPeer {
        WireGuardPeer {
            public_key,
            preshared_key: None,
            allowed_ips: vec![allowed_ip],
            endpoint,
            keepalive_secs: 0,
        }
    }

    fn config(private: PrivateKey, peers: Vec<WireGuardPeer>) -> WireGuardConfig {
        WireGuardConfig {
            listen: Some("127.0.0.1:51821".parse().unwrap()),
            private_key: Some(private),
            peers,
        }
    }

    fn ipv4_packet() -> Vec<u8> {
        let mut packet = vec![0u8; 21];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&21u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 20, 0, 2]);
        packet[16..20].copy_from_slice(&[10, 20, 0, 1]);
        packet
    }

    #[test]
    fn ipv6_packet_padding_lengths_are_bounded_by_the_ip_header() {
        let mut packet = vec![0u8; 48];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&6u16.to_be_bytes());
        assert_eq!(unpadded_packet_len(&packet), Some(46));
        assert_eq!(padded_packet_len(46), Some(48));
        packet[5] = 20;
        assert_eq!(unpadded_packet_len(&packet), None);
        assert_eq!(unpadded_packet_len(&[0x45; 19]), None);
    }

    #[test]
    fn validation_rejects_overlap_duplicate_and_bad_keys() {
        let server = PrivateKey::from_bytes([1u8; 32]).unwrap();
        let client = PrivateKey::from_bytes([2u8; 32]).unwrap().public_key();
        let other = PrivateKey::from_bytes([3u8; 32]).unwrap().public_key();
        let valid = config(
            server.clone(),
            vec![peer(
                client,
                prefix_v4(Ipv4Addr::new(10, 20, 0, 1), 32),
                None,
            )],
        );
        assert!(valid.validate().is_ok());
        let overlap = config(
            server.clone(),
            vec![
                peer(
                    client,
                    prefix_v4(Ipv4Addr::new(10, 20, 0, 0), 24),
                    None,
                ),
                peer(
                    other,
                    prefix_v4(Ipv4Addr::new(10, 20, 0, 5), 32),
                    None,
                ),
            ],
        );
        assert!(overlap.validate().is_err());
        let own = config(
            server.clone(),
            vec![peer(
                server.public_key(),
                prefix_v4(Ipv4Addr::new(10, 0, 0, 2), 32),
                None,
            )],
        );
        assert!(own.validate().is_err());
        assert!(config(server, vec![]).validate().is_err());
        let any = prefix_v4(Ipv4Addr::UNSPECIFIED, 0);
        let v6 = prefix_v6("fd00::".parse().unwrap(), 64);
        assert!(any.contains(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!v6.contains(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!v6.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn responder_handshake_emits_decrypted_packet_and_rejects_replay() {
        let server_private = PrivateKey::from_bytes([11u8; 32]).unwrap();
        let client_private = PrivateKey::from_bytes([12u8; 32]).unwrap();
        let from: SocketAddr = "192.0.2.10:40000".parse().unwrap();
        let mut device = WireGuardDevice::new(&config(
            server_private.clone(),
            vec![peer(
                client_private.public_key(),
                prefix_v4(Ipv4Addr::new(10, 20, 0, 2), 32),
                None,
            )],
        ))
        .unwrap();
        let mut initiator = InitiatorHandshake::create(
            &client_private,
            &device.public_key(),
            None,
            123,
            timestamp_from_unix(1_700_000_000, 0),
        )
        .unwrap();
        let now = Instant::now();
        let output = device.handle_datagram(now, &initiator.message, from);
        assert_eq!(output.sends.len(), 1);
        let response = &output.sends[0].data;
        let remote_index =
            u32::from_le_bytes(response[4..8].try_into().unwrap());
        let keys = initiator
            .consume_response(&client_private, response)
            .unwrap();
        let mut session = TransportSession::new(123, remote_index, keys);
        let packet = ipv4_packet();
        let mut padded = packet.clone();
        padded.resize(32, 0);
        let sealed = session.seal(&padded).unwrap();
        let output = device.handle_datagram(now, &sealed, from);
        assert_eq!(output.packets.len(), 1);
        assert_eq!(output.packets[0].packet, packet);
        assert!(device.handle_datagram(now, &sealed, from).packets.is_empty());

        let invalid = session.seal(b"not-an-ip-packet").unwrap();
        assert!(
            device
                .handle_datagram(now, &invalid, from)
                .packets
                .is_empty()
        );

        let mut reply = WireGuardOutput::default();
        let egress = device.encrypt_packet(now, 0, &packet, &mut reply);
        assert!(egress.packet_sent);
        let decrypted = session
            .open(&egress.datagram.unwrap().data)
            .unwrap();
        assert_eq!(decrypted.len(), 32);
        assert_eq!(&decrypted[..packet.len()], packet);
        assert!(decrypted[packet.len()..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn initiator_rotates_handshake_after_lost_response() {
        let server_private = PrivateKey::from_bytes([21u8; 32]).unwrap();
        let client_private = PrivateKey::from_bytes([22u8; 32]).unwrap();
        let server_addr: SocketAddr = "192.0.2.20:51821".parse().unwrap();
        let client_addr: SocketAddr =
            "192.0.2.10:40000".parse().unwrap();
        let mut server = WireGuardDevice::new(&config(
            server_private,
            vec![peer(
                client_private.public_key(),
                prefix_v4(Ipv4Addr::new(10, 20, 0, 2), 32),
                None,
            )],
        ))
        .unwrap();
        let mut client = WireGuardDevice::new(&config(
            client_private,
            vec![peer(
                server.public_key(),
                prefix_v4(Ipv4Addr::new(10, 20, 0, 1), 32),
                Some(server_addr),
            )],
        ))
        .unwrap();
        let packet = ipv4_packet();
        let now = Instant::now();
        let mut output = WireGuardOutput::default();
        let first =
            client.encrypt_packet(now, 0, &packet, &mut output);
        assert!(first.queued_for_handshake);
        let first_initiation = first.datagram.unwrap().data;
        let first_index =
            u32::from_le_bytes(first_initiation[4..8].try_into().unwrap());
        assert_eq!(
            server
                .handle_datagram(now, &first_initiation, client_addr)
                .sends
                .len(),
            1
        );

        std::thread::sleep(Duration::from_millis(2));
        let retry_at = now + HANDSHAKE_RETRY;
        let retried = client.on_timer(retry_at);
        assert_eq!(retried.sends.len(), 1);
        let second_initiation = &retried.sends[0].data;
        assert_ne!(
            u32::from_le_bytes(second_initiation[4..8].try_into().unwrap()),
            first_index
        );
        let response = server.handle_datagram(
            retry_at,
            second_initiation,
            client_addr,
        );
        assert_eq!(response.sends.len(), 1);
        let established = client.handle_datagram(
            retry_at,
            &response.sends[0].data,
            server_addr,
        );
        assert_eq!(established.established, vec![0]);

        let mut output = WireGuardOutput::default();
        let egress =
            client.encrypt_packet(retry_at, 0, &packet, &mut output);
        assert!(egress.packet_sent);
    }

    #[test]
    fn cookie_reply_under_load_is_retried_and_authenticated() {
        let server_private = PrivateKey::from_bytes([31u8; 32]).unwrap();
        let client_private = PrivateKey::from_bytes([32u8; 32]).unwrap();
        let dummy_private = PrivateKey::from_bytes([33u8; 32]).unwrap();
        let server_addr: SocketAddr = "192.0.2.20:51821".parse().unwrap();
        let client_addr: SocketAddr =
            "192.0.2.10:40000".parse().unwrap();
        let mut server = WireGuardDevice::new(&config(
            server_private,
            vec![peer(
                client_private.public_key(),
                prefix_v4(Ipv4Addr::new(10, 20, 0, 2), 32),
                None,
            )],
        ))
        .unwrap();
        let mut client = WireGuardDevice::new(&config(
            client_private,
            vec![peer(
                server.public_key(),
                prefix_v4(Ipv4Addr::new(10, 20, 0, 1), 32),
                Some(server_addr),
            )],
        ))
        .unwrap();
        let now = Instant::now();
        let dummy = InitiatorHandshake::create(
            &dummy_private,
            &server.public_key(),
            None,
            500,
            timestamp_from_unix(1_700_000_000, 0),
        )
        .unwrap();
        for _ in 0..COOKIE_LOAD_THRESHOLD {
            assert!(
                server
                    .handle_datagram(now, &dummy.message, client_addr)
                    .sends
                    .is_empty()
            );
        }

        let packet = ipv4_packet();
        let mut output = WireGuardOutput::default();
        let first =
            client.encrypt_packet(now, 0, &packet, &mut output);
        let initiation = first.datagram.unwrap().data;
        let cookie_reply =
            server.handle_datagram(now, &initiation, client_addr);
        assert_eq!(cookie_reply.sends.len(), 1);
        assert_eq!(
            u32::from_le_bytes(
                cookie_reply.sends[0].data[..4].try_into().unwrap()
            ),
            crate::noise::COOKIE_REPLY_TYPE
        );
        let retried = client.handle_datagram(
            now,
            &cookie_reply.sends[0].data,
            server_addr,
        );
        assert_eq!(retried.sends.len(), 1);
        assert!(retried.sends[0].data[132..148]
            .iter()
            .any(|byte| *byte != 0));

        let response =
            server.handle_datagram(now, &retried.sends[0].data, client_addr);
        assert_eq!(response.sends.len(), 1);
        let established = client.handle_datagram(
            now,
            &response.sends[0].data,
            server_addr,
        );
        assert_eq!(established.established, vec![0]);
    }

    #[test]
    fn tampered_response_does_not_discard_pending_handshake() {
        let server_private = PrivateKey::from_bytes([41u8; 32]).unwrap();
        let client_private = PrivateKey::from_bytes([42u8; 32]).unwrap();
        let server_addr: SocketAddr = "192.0.2.20:51821".parse().unwrap();
        let client_addr: SocketAddr =
            "192.0.2.10:40000".parse().unwrap();
        let mut server = WireGuardDevice::new(&config(
            server_private,
            vec![peer(
                client_private.public_key(),
                prefix_v4(Ipv4Addr::new(10, 20, 0, 2), 32),
                None,
            )],
        ))
        .unwrap();
        let mut client = WireGuardDevice::new(&config(
            client_private,
            vec![peer(
                server.public_key(),
                prefix_v4(Ipv4Addr::new(10, 20, 0, 1), 32),
                Some(server_addr),
            )],
        ))
        .unwrap();
        let now = Instant::now();
        let packet = ipv4_packet();
        let mut output = WireGuardOutput::default();
        let initiation =
            client.encrypt_packet(now, 0, &packet, &mut output);
        let response = server.handle_datagram(
            now,
            &initiation.datagram.unwrap().data,
            client_addr,
        );
        let valid_response = response.sends[0].data.clone();
        let mut tampered = valid_response.clone();
        tampered[44] ^= 1;
        assert!(
            client
                .handle_datagram(now, &tampered, server_addr)
                .established
                .is_empty()
        );
        assert_eq!(
            client
                .handle_datagram(now, &valid_response, server_addr)
                .established,
            vec![0]
        );
    }

    #[test]
    fn active_session_rekeys_before_reject_after() {
        let server_private = PrivateKey::from_bytes([51u8; 32]).unwrap();
        let client_private = PrivateKey::from_bytes([52u8; 32]).unwrap();
        let server_addr: SocketAddr = "192.0.2.20:51821".parse().unwrap();
        let client_addr: SocketAddr =
            "192.0.2.10:40000".parse().unwrap();
        let mut server = WireGuardDevice::new(&config(
            server_private,
            vec![peer(
                client_private.public_key(),
                prefix_v4(Ipv4Addr::new(10, 20, 0, 2), 32),
                None,
            )],
        ))
        .unwrap();
        let mut client = WireGuardDevice::new(&config(
            client_private,
            vec![peer(
                server.public_key(),
                prefix_v4(Ipv4Addr::new(10, 20, 0, 1), 32),
                Some(server_addr),
            )],
        ))
        .unwrap();
        let packet = ipv4_packet();
        let now = Instant::now();
        let mut output = WireGuardOutput::default();
        let initiation =
            client.encrypt_packet(now, 0, &packet, &mut output);
        let response = server.handle_datagram(
            now,
            &initiation.datagram.unwrap().data,
            client_addr,
        );
        assert_eq!(
            client
                .handle_datagram(
                    now,
                    &response.sends[0].data,
                    server_addr,
                )
                .established,
            vec![0]
        );

        let rekey_at = now + REKEY_AFTER + Duration::from_secs(1);
        let rekey = client.on_timer(rekey_at);
        assert_eq!(rekey.sends.len(), 1);
        let response = server.handle_datagram(
            rekey_at,
            &rekey.sends[0].data,
            client_addr,
        );
        assert_eq!(response.sends.len(), 1);
        assert_eq!(
            client
                .handle_datagram(
                    rekey_at,
                    &response.sends[0].data,
                    server_addr,
                )
                .established,
            vec![0]
        );
        let mut output = WireGuardOutput::default();
        let egress =
            client.encrypt_packet(rekey_at, 0, &packet, &mut output);
        let datagram = egress.datagram.unwrap().data;
        let delivered = server.handle_datagram(
            rekey_at,
            &datagram,
            client_addr,
        );
        assert_eq!(delivered.packets.len(), 1);
        assert_eq!(delivered.packets[0].packet, packet);
    }
}
