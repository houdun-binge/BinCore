//! 可在单 UDP socket 上多 peer 并发使用的事件驱动握手状态机。

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use bincore_crypto::{CryptoError, Identity, NoiseHandshake, PeerIdentity, SecureChannel};
use bincore_proto::{build_prologue, msg_type, negotiate, Frame, Hello, Negotiated};

use crate::session::{
    random_array, seal_control_frame, strip_magic, with_magic,
};
use crate::{HandshakeConfig, TransportError, DATA_MAGIC, HANDSHAKE_MAGIC};

pub struct Established {
    pub channel: SecureChannel,
    pub peer: PeerIdentity,
    pub negotiated: Negotiated,
    pub local_hello: Hello,
    pub remote_hello: Hello,
    /// 本次会话命中的候选网络密钥下标（0 为主密钥，1 为上一代密钥）。
    pub network_key_index: u8,
}

#[derive(Default)]
pub struct MachineOutput {
    pub sends: Vec<Vec<u8>>,
    pub established: Option<Established>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InitiatorPhase {
    AwaitHello,
    AwaitMsg2,
    AwaitPong,
    Done,
}

/// 发起方状态机：Hello -> msg1 -> msg2 -> msg3 + 加密 PING -> 加密 PONG。
pub struct Initiator {
    peer_addr: SocketAddr,
    phase: InitiatorPhase,
    deadline: Instant,
    next_retransmit: Instant,
    retransmit: Duration,
    local_hello: Hello,
    local_hello_bytes: Vec<u8>,
    remote_hello: Option<Hello>,
    negotiated: Option<Negotiated>,
    handshake: Option<NoiseHandshake>,
    msg1_env: Option<Vec<u8>>,
    msg3_env: Option<Vec<u8>>,
    channels: Vec<SecureChannel>,
    peer: Option<PeerIdentity>,
    ping_nonce: Option<[u8; 8]>,
}

impl Initiator {
    pub fn new(
        peer_addr: SocketAddr,
        identity: &Identity,
        config: &HandshakeConfig,
        now: Instant,
    ) -> (Self, Vec<u8>) {
        let local_hello = Hello::new_local(
            config.versions,
            config.capabilities,
            identity.node_id(),
            random_array::<16>(),
        );
        let local_hello_bytes = local_hello.encode().to_vec();
        (
            Self {
                peer_addr,
                phase: InitiatorPhase::AwaitHello,
                deadline: now + config.timeout,
                next_retransmit: now + config.retransmit,
                retransmit: config.retransmit,
                local_hello,
                local_hello_bytes: local_hello_bytes.clone(),
                remote_hello: None,
                negotiated: None,
                handshake: None,
                msg1_env: None,
                msg3_env: None,
                channels: Vec::new(),
                peer: None,
                ping_nonce: None,
            },
            local_hello_bytes,
        )
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    pub fn is_done(&self) -> bool {
        self.phase == InitiatorPhase::Done
    }

    pub fn is_expired(&self, now: Instant) -> bool {
        now >= self.deadline
    }

    pub fn on_datagram(
        &mut self,
        now: Instant,
        identity: &Identity,
        config: &HandshakeConfig,
        data: &[u8],
    ) -> Result<MachineOutput, TransportError> {
        let mut out = MachineOutput::default();
        match self.phase {
            InitiatorPhase::AwaitHello => {
                let Ok(hello) = Hello::decode(data) else {
                    return Ok(out);
                };
                if hello.echo != self.local_hello.nonce || hello.nonce == self.local_hello.nonce {
                    return Ok(out);
                }
                let negotiated = negotiate(&self.local_hello, &hello)?;
                let prologue = build_prologue(&self.local_hello, &hello, &negotiated)?;
                let (handshake, msg1) = NoiseHandshake::start_initiator(identity, &prologue)?;
                let msg1_env = with_magic(HANDSHAKE_MAGIC, &msg1);
                self.remote_hello = Some(hello);
                self.negotiated = Some(negotiated);
                self.handshake = Some(handshake);
                self.msg1_env = Some(msg1_env.clone());
                self.phase = InitiatorPhase::AwaitMsg2;
                self.next_retransmit = now + self.retransmit;
                out.sends.push(msg1_env);
            }
            InitiatorPhase::AwaitMsg2 => {
                let Some(msg2) = strip_magic(data, HANDSHAKE_MAGIC) else {
                    return Ok(out);
                };
                let handshake = self
                    .handshake
                    .as_mut()
                    .ok_or(TransportError::UnexpectedDatagram("initiator msg2"))?;
                let peer = handshake.initiator_read_msg2(msg2)?;
                let msg3 = handshake.initiator_write_msg3(identity)?;
                let msg3_env = with_magic(HANDSHAKE_MAGIC, &msg3);
                let handshake = self
                    .handshake
                    .take()
                    .ok_or(TransportError::UnexpectedDatagram("initiator msg3"))?;
                let keys = handshake.finalize_keys(&config.network_keys)?;
                let mut channels: Vec<SecureChannel> = keys
                    .into_iter()
                    .map(bincore_crypto::SessionKeys::initiator_channel)
                    .collect();
                let ping_nonce = random_array::<8>();
                let ping = Frame::new(msg_type::PING, ping_nonce.to_vec());
                self.peer = Some(peer);
                self.msg3_env = Some(msg3_env.clone());
                self.ping_nonce = Some(ping_nonce);
                self.phase = InitiatorPhase::AwaitPong;
                self.next_retransmit = now + self.retransmit;
                out.sends.push(msg3_env);
                for channel in &mut channels {
                    out.sends.push(seal_control_frame(channel, &ping)?);
                }
                self.channels = channels;
            }
            InitiatorPhase::AwaitPong => {
                let Some(sealed) = strip_magic(data, DATA_MAGIC) else {
                    return Ok(out);
                };
                if self.channels.is_empty() {
                    return Err(TransportError::UnexpectedDatagram(
                        "initiator pong",
                    ));
                }
                let mut matched = None;
                for (index, channel) in self.channels.iter_mut().enumerate() {
                    match channel.open(sealed) {
                        Ok(plaintext) => {
                            let frame = Frame::decode_owned(plaintext)?;
                            if frame.msg_type == msg_type::PONG
                                && self
                                    .ping_nonce
                                    .is_some_and(|nonce| {
                                        frame.payload.as_ref()
                                            == nonce.as_slice()
                                    })
                            {
                                matched = Some(index);
                            }
                            break;
                        }
                        Err(
                            CryptoError::Aead
                            | CryptoError::Replay
                            | CryptoError::WrongSession,
                        ) => {}
                        Err(err) => return Err(err.into()),
                    }
                }
                if let Some(index) = matched {
                    let channel = self.channels.remove(index);
                    self.phase = InitiatorPhase::Done;
                    out.established = Some(Established {
                        channel,
                        peer: self
                            .peer
                            .take()
                            .ok_or(TransportError::UnexpectedDatagram("initiator peer"))?,
                        negotiated: self
                            .negotiated
                            .take()
                            .ok_or(TransportError::UnexpectedDatagram("initiator negotiated"))?,
                        local_hello: self.local_hello,
                        remote_hello: self
                            .remote_hello
                            .take()
                            .ok_or(TransportError::UnexpectedDatagram("initiator hello"))?,
                        network_key_index: index as u8,
                    });
                }
            }
            InitiatorPhase::Done => {}
        }
        Ok(out)
    }

    pub fn on_timer(&mut self, now: Instant) -> Result<MachineOutput, TransportError> {
        let mut out = MachineOutput::default();
        if now < self.next_retransmit || self.phase == InitiatorPhase::Done {
            return Ok(out);
        }
        self.next_retransmit = now + self.retransmit;
        match self.phase {
            InitiatorPhase::AwaitHello => out.sends.push(self.local_hello_bytes.clone()),
            InitiatorPhase::AwaitMsg2 => {
                if let Some(msg1) = &self.msg1_env {
                    out.sends.push(msg1.clone());
                }
            }
            InitiatorPhase::AwaitPong => {
                if let Some(msg3) = &self.msg3_env {
                    out.sends.push(msg3.clone());
                }
                if let Some(nonce) = self.ping_nonce {
                    let ping = Frame::new(msg_type::PING, nonce.to_vec());
                    for channel in &mut self.channels {
                        out.sends.push(seal_control_frame(channel, &ping)?);
                    }
                }
            }
            InitiatorPhase::Done => {}
        }
        Ok(out)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ResponderPhase {
    AwaitMsg1,
    AwaitMsg3,
    AwaitPing,
    Done,
}

/// 响应方状态机：与 `Initiator` 对称。
pub struct Responder {
    peer_addr: SocketAddr,
    phase: ResponderPhase,
    deadline: Instant,
    next_retransmit: Instant,
    retransmit: Duration,
    local_hello: Hello,
    remote_hello: Hello,
    local_hello_bytes: Vec<u8>,
    remote_hello_bytes: Vec<u8>,
    negotiated: Negotiated,
    prologue: Vec<u8>,
    handshake: Option<NoiseHandshake>,
    msg1: Option<Vec<u8>>,
    msg2_env: Option<Vec<u8>>,
    channels: Vec<SecureChannel>,
    peer: Option<PeerIdentity>,
}

impl Responder {
    pub fn new(
        peer_addr: SocketAddr,
        identity: &Identity,
        config: &HandshakeConfig,
        remote_hello_bytes: &[u8],
        now: Instant,
    ) -> Result<(Self, Vec<u8>), TransportError> {
        let remote_hello = Hello::decode(remote_hello_bytes)?;
        let mut local_hello = Hello::new_local(
            config.versions,
            config.capabilities,
            identity.node_id(),
            random_array::<16>(),
        );
        local_hello.echo = remote_hello.nonce;
        let local_hello_bytes = local_hello.encode().to_vec();
        let negotiated = negotiate(&local_hello, &remote_hello)?;
        let prologue = build_prologue(&remote_hello, &local_hello, &negotiated)?;
        let responder = Self {
            peer_addr,
            phase: ResponderPhase::AwaitMsg1,
            deadline: now + config.timeout,
            next_retransmit: now + config.retransmit,
            retransmit: config.retransmit,
            local_hello,
            remote_hello,
            local_hello_bytes: local_hello_bytes.clone(),
            remote_hello_bytes: remote_hello_bytes.to_vec(),
            negotiated,
            prologue,
            handshake: None,
            msg1: None,
            msg2_env: None,
            channels: Vec::new(),
            peer: None,
        };
        Ok((responder, local_hello_bytes))
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    pub fn is_done(&self) -> bool {
        self.phase == ResponderPhase::Done
    }

    pub fn is_expired(&self, now: Instant) -> bool {
        now >= self.deadline
    }

    pub fn matches_remote_hello(&self, bytes: &[u8]) -> bool {
        bytes == self.remote_hello_bytes.as_slice()
    }

    pub fn on_datagram(
        &mut self,
        now: Instant,
        identity: &Identity,
        config: &HandshakeConfig,
        data: &[u8],
    ) -> Result<MachineOutput, TransportError> {
        let mut out = MachineOutput::default();
        match self.phase {
            ResponderPhase::AwaitMsg1 => {
                if data == self.remote_hello_bytes.as_slice() {
                    out.sends.push(self.local_hello_bytes.clone());
                    return Ok(out);
                }
                let Some(msg1) = strip_magic(data, HANDSHAKE_MAGIC) else {
                    return Ok(out);
                };
                let (handshake, msg2) =
                    NoiseHandshake::start_responder(identity, &self.prologue, msg1)?;
                let msg2_env = with_magic(HANDSHAKE_MAGIC, &msg2);
                self.handshake = Some(handshake);
                self.msg1 = Some(msg1.to_vec());
                self.msg2_env = Some(msg2_env.clone());
                self.phase = ResponderPhase::AwaitMsg3;
                self.next_retransmit = now + self.retransmit;
                out.sends.push(msg2_env);
            }
            ResponderPhase::AwaitMsg3 => {
                if data == self.remote_hello_bytes.as_slice() {
                    out.sends.push(self.local_hello_bytes.clone());
                    return Ok(out);
                }
                let Some(payload) = strip_magic(data, HANDSHAKE_MAGIC) else {
                    return Ok(out);
                };
                if self.msg1.as_deref() == Some(payload) {
                    if let Some(msg2) = &self.msg2_env {
                        out.sends.push(msg2.clone());
                    }
                    return Ok(out);
                }
                let handshake = self
                    .handshake
                    .as_mut()
                    .ok_or(TransportError::UnexpectedDatagram("responder msg3"))?;
                let peer = handshake.responder_read_msg3(payload)?;
                let handshake = self
                    .handshake
                    .take()
                    .ok_or(TransportError::UnexpectedDatagram("responder finalize"))?;
                let keys = handshake.finalize_keys(&config.network_keys)?;
                self.channels = keys
                    .into_iter()
                    .map(bincore_crypto::SessionKeys::responder_channel)
                    .collect();
                self.peer = Some(peer);
                self.phase = ResponderPhase::AwaitPing;
                self.next_retransmit = now + self.retransmit;
            }
            ResponderPhase::AwaitPing => {
                let Some(sealed) = strip_magic(data, DATA_MAGIC) else {
                    return Ok(out);
                };
                if self.channels.is_empty() {
                    return Err(TransportError::UnexpectedDatagram(
                        "responder ping",
                    ));
                }
                let mut matched = None;
                for (index, channel) in self.channels.iter_mut().enumerate() {
                    match channel.open(sealed) {
                        Ok(plaintext) => {
                            let frame = Frame::decode_owned(plaintext)?;
                            if frame.msg_type == msg_type::PING
                                && frame.payload.len() == 8
                            {
                                matched = Some((index, frame.payload));
                            }
                            break;
                        }
                        Err(
                            CryptoError::Aead
                            | CryptoError::Replay
                            | CryptoError::WrongSession,
                        ) => {}
                        Err(err) => return Err(err.into()),
                    }
                }
                if let Some((index, payload)) = matched {
                    let mut channel = self.channels.remove(index);
                    let pong = Frame::new(msg_type::PONG, payload);
                    out.sends.push(seal_control_frame(&mut channel, &pong)?);
                    self.phase = ResponderPhase::Done;
                    out.established = Some(Established {
                        channel,
                        peer: self
                            .peer
                            .take()
                            .ok_or(TransportError::UnexpectedDatagram("responder peer"))?,
                        negotiated: self.negotiated,
                        local_hello: self.local_hello,
                        remote_hello: self.remote_hello,
                        network_key_index: index as u8,
                    });
                }
            }
            ResponderPhase::Done => {}
        }
        Ok(out)
    }

    pub fn on_timer(&mut self, now: Instant) -> MachineOutput {
        let mut out = MachineOutput::default();
        if now < self.next_retransmit || self.phase == ResponderPhase::Done {
            return out;
        }
        self.next_retransmit = now + self.retransmit;
        match self.phase {
            ResponderPhase::AwaitMsg1 => out.sends.push(self.local_hello_bytes.clone()),
            ResponderPhase::AwaitMsg3 => {
                if let Some(msg2) = &self.msg2_env {
                    out.sends.push(msg2.clone());
                }
            }
            ResponderPhase::AwaitPing | ResponderPhase::Done => {}
        }
        out
    }
}
