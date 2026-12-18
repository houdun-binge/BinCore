use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bincore_crypto::{
    CryptoError, Identity, NoiseHandshake, PeerIdentity, SecureChannel,
    SessionKeys,
};
use bincore_proto::{
    build_prologue, msg_type, negotiate, BufferPool, Capabilities, Frame,
    Hello, Negotiated, VersionRange, CURRENT_VERSION, HELLO_LEN,
    MIN_SUPPORTED_VERSION,
};
use rand::RngCore;
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout_at};

use crate::TransportError;

pub const HANDSHAKE_MAGIC: [u8; 4] = *b"BCSH";
pub const DATA_MAGIC: [u8; 4] = *b"BCDA";
const MAX_DATAGRAM: usize = 65_535;
const PING_LEN: usize = 8;
const PLAINTEXT_BUFFER_POOL: usize = 64;

/// 握手参数与超时设置。
#[derive(Clone)]
pub struct HandshakeConfig {
    pub versions: VersionRange,
    pub capabilities: Capabilities,
    /// 候选网络密钥，首项为主密钥，后续项用于滚动轮换兼容。
    pub network_keys: Vec<[u8; 32]>,
    pub timeout: Duration,
    pub retransmit: Duration,
}

impl fmt::Debug for HandshakeConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HandshakeConfig")
            .field("versions", &self.versions)
            .field("capabilities", &self.capabilities)
            .field("network_key_count", &self.network_keys.len())
            .field("timeout", &self.timeout)
            .field("retransmit", &self.retransmit)
            .finish()
    }
}

impl Default for HandshakeConfig {
    fn default() -> Self {
        Self {
            versions: VersionRange::new(MIN_SUPPORTED_VERSION, CURRENT_VERSION),
            capabilities: Capabilities::current_defaults(),
            network_keys: vec![[0u8; 32]],
            timeout: Duration::from_secs(5),
            retransmit: Duration::from_millis(150),
        }
    }
}

impl HandshakeConfig {
    pub fn with_versions(mut self, versions: VersionRange) -> Self {
        self.versions = versions;
        self
    }

    pub fn with_capabilities(mut self, capabilities: Capabilities) -> Self {
        self.capabilities = capabilities;
        self
    }

    pub fn with_network_key(mut self, network_key: [u8; 32]) -> Self {
        self.network_keys = vec![network_key];
        self
    }

    pub fn with_previous_network_key(
        mut self,
        previous_network_key: [u8; 32],
    ) -> Self {
        if !self.network_keys.contains(&previous_network_key) {
            self.network_keys.push(previous_network_key);
        }
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_retransmit(mut self, retransmit: Duration) -> Self {
        self.retransmit = retransmit;
        self
    }
}

/// 已建立的端到端加密会话。
///
/// 会话密钥与底层路径无关：后续直连/中继切换只需更换发送目标，不需要重新握手。
pub struct Session {
    channel: SecureChannel,
    peer: PeerIdentity,
    peer_addr: SocketAddr,
    negotiated: Negotiated,
    local_hello: Hello,
    remote_hello: Hello,
    network_key_index: u8,
    recv_buffer: Vec<u8>,
    plaintext_pool: Arc<BufferPool>,
}

impl Session {
    pub fn peer(&self) -> &PeerIdentity {
        &self.peer
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    pub fn negotiated(&self) -> &Negotiated {
        &self.negotiated
    }

    pub fn session_id(&self) -> [u8; 8] {
        self.channel.session_id()
    }

    pub fn local_hello(&self) -> &Hello {
        &self.local_hello
    }

    pub fn remote_hello(&self) -> &Hello {
        &self.remote_hello
    }

    /// 命中的候选网络密钥下标；0 表示当前主密钥，1 表示上一代密钥。
    pub fn network_key_index(&self) -> u8 {
        self.network_key_index
    }

    /// 明文帧 -> `BCDA || sealed_frame`。
    pub fn seal_frame(&mut self, frame: &Frame) -> Result<Vec<u8>, TransportError> {
        let header = frame.encode_header()?;
        Ok(self.channel.seal_prefixed_parts(
            &DATA_MAGIC,
            &[&header, frame.payload.as_ref()],
        )?)
    }

    /// `BCDA || sealed_frame` -> 明文帧。
    pub fn open_frame(&mut self, datagram: &[u8]) -> Result<Frame, TransportError> {
        let sealed = strip_magic(datagram, DATA_MAGIC)
            .ok_or(TransportError::UnexpectedDatagram("data"))?;
        let mut plaintext = self.plaintext_pool.take();
        if let Err(error) =
            self.channel.open_into(sealed, &mut plaintext)
        {
            self.plaintext_pool.recycle(plaintext);
            return Err(error.into());
        }
        Ok(Frame::decode_bytes(
            self.plaintext_pool.freeze(plaintext),
        )?)
    }

    pub async fn send(
        &mut self,
        socket: &UdpSocket,
        frame: &Frame,
    ) -> Result<(), TransportError> {
        let datagram = self.seal_frame(frame)?;
        socket.send_to(&datagram, self.peer_addr).await?;
        Ok(())
    }

    /// 读取下一个可解密且属于本会话的数据帧；无关/重放/损坏包被忽略。
    pub async fn recv(&mut self, socket: &UdpSocket) -> Result<Frame, TransportError> {
        let mut buf = std::mem::take(&mut self.recv_buffer);
        if buf.len() < MAX_DATAGRAM {
            buf.resize(MAX_DATAGRAM, 0);
        }
        loop {
            let (n, from) = match socket.recv_from(&mut buf).await {
                Ok(received) => received,
                Err(error) => {
                    self.recv_buffer = buf;
                    return Err(error.into());
                }
            };
            if from != self.peer_addr {
                continue;
            }
            if !buf[..n].starts_with(&DATA_MAGIC) {
                continue;
            }
            match self.open_frame(&buf[..n]) {
                Ok(frame) => {
                    self.recv_buffer = buf;
                    return Ok(frame);
                }
                Err(TransportError::Crypto(
                    CryptoError::Aead | CryptoError::Replay | CryptoError::WrongSession,
                )) => continue,
                Err(err) => {
                    self.recv_buffer = buf;
                    return Err(err);
                }
            }
        }
    }
}

pub(crate) fn random_array<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    let mut rng = rand::rngs::OsRng;
    rng.fill_bytes(&mut out);
    out
}

pub(crate) fn with_magic(magic: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&magic);
    out.extend_from_slice(payload);
    out
}

pub(crate) fn strip_magic<'a>(data: &'a [u8], magic: [u8; 4]) -> Option<&'a [u8]> {
    if data.len() >= 4 && data[..4] == magic {
        Some(&data[4..])
    } else {
        None
    }
}

async fn recv_until(
    socket: &UdpSocket,
    deadline: Instant,
    buffer: &mut [u8],
) -> Option<std::io::Result<(usize, SocketAddr)>> {
    match timeout_at(deadline, socket.recv_from(buffer)).await {
        Ok(Ok((n, from))) => Some(Ok((n, from))),
        Ok(Err(err)) => Some(Err(err)),
        Err(_) => None,
    }
}

pub(crate) fn seal_control_frame(
    channel: &mut SecureChannel,
    frame: &Frame,
) -> Result<Vec<u8>, TransportError> {
    let header = frame.encode_header()?;
    Ok(channel.seal_prefixed_parts(
        &DATA_MAGIC,
        &[&header, frame.payload.as_ref()],
    )?)
}

/// 发起方：Hello 交换 -> Noise XX -> 身份校验 -> 加密 PING/PONG 确认。
pub async fn connect(
    socket: &UdpSocket,
    peer_addr: SocketAddr,
    identity: &Identity,
    config: HandshakeConfig,
) -> Result<Session, TransportError> {
    let deadline = Instant::now() + config.timeout;
    let nonce_a = random_array::<16>();
    let local_hello = Hello::new_local(
        config.versions,
        config.capabilities,
        identity.node_id(),
        nonce_a,
    );
    let hello_a_bytes = local_hello.encode();
    let mut recv_buf = vec![0u8; MAX_DATAGRAM];
    let plaintext_pool = BufferPool::new(PLAINTEXT_BUFFER_POOL);

    // 阶段 1：发送 Hello_A，等待 echo 匹配的 Hello_B。
    let hello_b = loop {
        if Instant::now() >= deadline {
            return Err(TransportError::Timeout("hello"));
        }
        socket.send_to(&hello_a_bytes, peer_addr).await?;
        let attempt_until = (Instant::now() + config.retransmit).min(deadline);
        let mut received = None;
        while Instant::now() < attempt_until {
            let Some(result) =
                recv_until(socket, attempt_until, &mut recv_buf).await
            else {
                break;
            };
            let (n, from) = result?;
            if from != peer_addr {
                continue;
            }
            if let Ok(hello) = Hello::decode(&recv_buf[..n]) {
                if hello.echo == nonce_a && hello.nonce != nonce_a {
                    received = Some(hello);
                    break;
                }
            }
        }
        if let Some(hello) = received {
            break hello;
        }
    };

    let negotiated = negotiate(&local_hello, &hello_b)?;
    let prologue = build_prologue(&local_hello, &hello_b, &negotiated)?;
    let (mut handshake, msg1) = NoiseHandshake::start_initiator(identity, &prologue)?;
    let msg1_env = with_magic(HANDSHAKE_MAGIC, &msg1);

    // 阶段 2：发送 msg1，等待 msg2。
    let msg2 = loop {
        if Instant::now() >= deadline {
            return Err(TransportError::Timeout("noise msg2"));
        }
        socket.send_to(&msg1_env, peer_addr).await?;
        let attempt_until = (Instant::now() + config.retransmit).min(deadline);
        let mut found = None;
        while Instant::now() < attempt_until {
            let Some(result) =
                recv_until(socket, attempt_until, &mut recv_buf).await
            else {
                break;
            };
            let (n, from) = result?;
            if from != peer_addr {
                continue;
            }
            if let Some(payload) =
                strip_magic(&recv_buf[..n], HANDSHAKE_MAGIC)
            {
                found = Some(payload.to_vec());
                break;
            }
        }
        if let Some(payload) = found {
            break payload;
        }
    };

    let responder_peer = handshake.initiator_read_msg2(&msg2)?;
    let msg3 = handshake.initiator_write_msg3(identity)?;
    let msg3_env = with_magic(HANDSHAKE_MAGIC, &msg3);
    let keys = handshake.finalize_keys(&config.network_keys)?;
    let mut channels: Vec<SecureChannel> =
        keys.into_iter().map(SessionKeys::initiator_channel).collect();

    // 阶段 3：msg3 可能丢失，重发直到拿到响应方的加密 PONG。
    let ping_nonce = random_array::<PING_LEN>();
    loop {
        if Instant::now() >= deadline {
            return Err(TransportError::Timeout("session confirm"));
        }
        socket.send_to(&msg3_env, peer_addr).await?;
        let ping = Frame::new(msg_type::PING, ping_nonce.to_vec());
        for channel in &mut channels {
            let ping_datagram = seal_control_frame(channel, &ping)?;
            socket.send_to(&ping_datagram, peer_addr).await?;
        }
        let attempt_until = (Instant::now() + config.retransmit).min(deadline);
        while Instant::now() < attempt_until {
            let Some(result) =
                recv_until(socket, attempt_until, &mut recv_buf).await
            else {
                break;
            };
            let (n, from) = result?;
            if from != peer_addr {
                continue;
            }
            let Some(sealed) =
                strip_magic(&recv_buf[..n], DATA_MAGIC)
            else {
                continue;
            };
            let mut plaintext = plaintext_pool.take();
            let mut matched = None;
            for (index, channel) in channels.iter_mut().enumerate() {
                match channel.open_into(sealed, &mut plaintext) {
                    Ok(()) => {
                        let frame = Frame::decode_bytes(
                            plaintext_pool.freeze(std::mem::take(
                                &mut plaintext,
                            )),
                        )?;
                        if frame.msg_type == msg_type::PONG
                            && frame.payload.as_ref()
                                == ping_nonce.as_slice()
                        {
                            matched = Some(index);
                        }
                        break;
                    }
                    Err(
                        CryptoError::Aead
                        | CryptoError::Replay
                        | CryptoError::WrongSession,
                    ) => continue,
                    Err(err) => return Err(err.into()),
                }
            }
            plaintext_pool.recycle(plaintext);
            if let Some(index) = matched {
                let channel = channels.remove(index);
                return Ok(Session {
                    channel,
                    peer: responder_peer,
                    peer_addr,
                    negotiated,
                    local_hello,
                    remote_hello: hello_b,
                    network_key_index: index as u8,
                    recv_buffer: recv_buf,
                    plaintext_pool,
                });
            }
        }
    }
}

/// 响应方：等待首个 Hello，完成与 `connect` 对称的握手流程。
pub async fn accept(
    socket: &UdpSocket,
    identity: &Identity,
    config: HandshakeConfig,
) -> Result<Session, TransportError> {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    let plaintext_pool = BufferPool::new(PLAINTEXT_BUFFER_POOL);
    let (hello_a_bytes, peer_addr) = loop {
        let (n, from) = socket.recv_from(&mut buf).await?;
        if n == HELLO_LEN {
            if Hello::decode(&buf[..n]).is_ok() {
                break (buf[..n].to_vec(), from);
            }
        }
    };
    let hello_a = Hello::decode(&hello_a_bytes)?;
    let deadline = Instant::now() + config.timeout;

    let mut local_hello = Hello::new_local(
        config.versions,
        config.capabilities,
        identity.node_id(),
        random_array::<16>(),
    );
    local_hello.echo = hello_a.nonce;
    let hello_b_bytes = local_hello.encode();
    // 先回 Hello，再协商：这样版本/内核不匹配时发起方能立即得到明确错误而不是超时。
    socket.send_to(&hello_b_bytes, peer_addr).await?;
    let negotiated = negotiate(&local_hello, &hello_a)?;
    let prologue = build_prologue(&hello_a, &local_hello, &negotiated)?;

    // 等待 msg1；期间收到重复 Hello 则重发 Hello_B。
    let msg1 = loop {
        if Instant::now() >= deadline {
            return Err(TransportError::Timeout("noise msg1"));
        }
        let attempt_until = (Instant::now() + config.retransmit).min(deadline);
        let Some(result) =
            recv_until(socket, attempt_until, &mut buf).await
        else {
            socket.send_to(&hello_b_bytes, peer_addr).await?;
            continue;
        };
        let (n, from) = result?;
        if from != peer_addr {
            continue;
        }
        let data = &buf[..n];
        if data == hello_a_bytes.as_slice() {
            socket.send_to(&hello_b_bytes, peer_addr).await?;
            continue;
        }
        if let Some(payload) = strip_magic(data, HANDSHAKE_MAGIC) {
            break payload.to_vec();
        }
    };

    let (mut handshake, msg2) = NoiseHandshake::start_responder(identity, &prologue, &msg1)?;
    let msg2_env = with_magic(HANDSHAKE_MAGIC, &msg2);
    socket.send_to(&msg2_env, peer_addr).await?;

    // 等待 msg3；收到重传的 msg1 说明 msg2 丢失，原样重发 msg2。
    let msg3 = loop {
        if Instant::now() >= deadline {
            return Err(TransportError::Timeout("noise msg3"));
        }
        let attempt_until = (Instant::now() + config.retransmit).min(deadline);
        let Some(result) =
            recv_until(socket, attempt_until, &mut buf).await
        else {
            socket.send_to(&msg2_env, peer_addr).await?;
            continue;
        };
        let (n, from) = result?;
        if from != peer_addr {
            continue;
        }
        let data = &buf[..n];
        if data == hello_a_bytes.as_slice() {
            socket.send_to(&hello_b_bytes, peer_addr).await?;
            continue;
        }
        if let Some(payload) = strip_magic(data, HANDSHAKE_MAGIC) {
            if payload == msg1.as_slice() {
                socket.send_to(&msg2_env, peer_addr).await?;
                continue;
            }
            break payload.to_vec();
        }
    };

    let initiator_peer = handshake.responder_read_msg3(&msg3)?;
    let keys = handshake.finalize_keys(&config.network_keys)?;
    let mut channels: Vec<SecureChannel> =
        keys.into_iter().map(SessionKeys::responder_channel).collect();

    // 等待加密 PING 并回 PONG；收到重复 msg3（客户端没收到 PONG）时忽略，继续等它重发的 PING。
    loop {
        if Instant::now() >= deadline {
            return Err(TransportError::Timeout("session confirm wait ping"));
        }
        let attempt_until = (Instant::now() + config.retransmit).min(deadline);
        let Some(result) =
            recv_until(socket, attempt_until, &mut buf).await
        else {
            continue;
        };
        let (n, from) = result?;
        if from != peer_addr {
            continue;
        }
        let Some(sealed) = strip_magic(&buf[..n], DATA_MAGIC) else {
            continue;
        };
        let mut plaintext = plaintext_pool.take();
        let mut matched = None;
        for (index, channel) in channels.iter_mut().enumerate() {
            match channel.open_into(sealed, &mut plaintext) {
                Ok(()) => {
                    let frame = Frame::decode_bytes(
                        plaintext_pool.freeze(std::mem::take(
                            &mut plaintext,
                        )),
                    )?;
                    if frame.msg_type == msg_type::PING
                        && frame.payload.len() == PING_LEN
                    {
                        matched = Some((index, frame.payload));
                    }
                    break;
                }
                Err(
                    CryptoError::Aead
                    | CryptoError::Replay
                    | CryptoError::WrongSession,
                ) => continue,
                Err(err) => return Err(err.into()),
            }
        }
        plaintext_pool.recycle(plaintext);
        if let Some((index, payload)) = matched {
            let mut channel = channels.remove(index);
            let pong = Frame::new(msg_type::PONG, payload);
            let pong_datagram = seal_control_frame(&mut channel, &pong)?;
            socket.send_to(&pong_datagram, peer_addr).await?;
            return Ok(Session {
                channel,
                peer: initiator_peer,
                peer_addr,
                negotiated,
                local_hello,
                remote_hello: hello_a,
                network_key_index: index as u8,
                recv_buffer: buf,
                plaintext_pool,
            });
        }
    }
}
