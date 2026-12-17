use bincore_proto::NodeId;
use zeroize::Zeroizing;

use crate::identity::AuthPayload;
use crate::session::SessionKeys;
use crate::{CryptoError, Identity, PeerIdentity};

pub const NOISE_PARAMS: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
const MAX_HANDSHAKE_MESSAGE: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

/// Noise XX 握手状态机：msg1 -> msg2(+AuthPayload_B) -> msg3(+AuthPayload_A)。
pub struct NoiseHandshake {
    state: snow::HandshakeState,
    role: Role,
    prologue_hash: [u8; 32],
    finished: bool,
}

fn hash_prologue(prologue: &[u8]) -> [u8; 32] {
    *blake3::hash(prologue).as_bytes()
}

fn build_state(
    identity: &Identity,
    prologue: &[u8],
    initiator: bool,
) -> Result<snow::HandshakeState, CryptoError> {
    let params = NOISE_PARAMS
        .parse()
        .map_err(|_| CryptoError::InvalidNoiseParams)?;
    let dh_secret = identity.dh_secret_bytes();
    let builder = snow::Builder::new(params)
        .local_private_key(dh_secret.as_ref())
        .prologue(prologue);
    if initiator {
        Ok(builder.build_initiator()?)
    } else {
        Ok(builder.build_responder()?)
    }
}

fn write_message(
    state: &mut snow::HandshakeState,
    payload: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut buffer = vec![0u8; MAX_HANDSHAKE_MESSAGE];
    let len = state.write_message(payload, &mut buffer)?;
    buffer.truncate(len);
    Ok(buffer)
}

fn read_message(
    state: &mut snow::HandshakeState,
    message: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut buffer = vec![0u8; MAX_HANDSHAKE_MESSAGE];
    let len = state.read_message(message, &mut buffer)?;
    buffer.truncate(len);
    Ok(buffer)
}

fn verify_peer_payload(
    state: &snow::HandshakeState,
    payload: &[u8],
    prologue_hash: &[u8; 32],
) -> Result<PeerIdentity, CryptoError> {
    let auth = AuthPayload::decode(payload)?;
    let remote_static = state
        .get_remote_static()
        .ok_or(CryptoError::MissingRemoteStatic)?;
    auth.verify(prologue_hash, remote_static)
}

impl NoiseHandshake {
    pub fn start_initiator(
        identity: &Identity,
        prologue: &[u8],
    ) -> Result<(Self, Vec<u8>), CryptoError> {
        let mut state = build_state(identity, prologue, true)?;
        let msg1 = write_message(&mut state, &[])?;
        Ok((
            Self {
                state,
                role: Role::Initiator,
                prologue_hash: hash_prologue(prologue),
                finished: false,
            },
            msg1,
        ))
    }

    pub fn start_responder(
        identity: &Identity,
        prologue: &[u8],
        msg1: &[u8],
    ) -> Result<(Self, Vec<u8>), CryptoError> {
        let prologue_hash = hash_prologue(prologue);
        let mut state = build_state(identity, prologue, false)?;
        let payload = read_message(&mut state, msg1)?;
        if !payload.is_empty() {
            return Err(CryptoError::UnexpectedPayload);
        }
        let auth = identity.sign_auth(&prologue_hash).encode();
        let msg2 = write_message(&mut state, &auth)?;
        Ok((
            Self {
                state,
                role: Role::Responder,
                prologue_hash,
                finished: false,
            },
            msg2,
        ))
    }

    /// 发起方读取响应方 msg2，并验证响应方身份。
    pub fn initiator_read_msg2(&mut self, msg2: &[u8]) -> Result<PeerIdentity, CryptoError> {
        if self.role != Role::Initiator || self.finished {
            return Err(CryptoError::UnexpectedStep);
        }
        let payload = read_message(&mut self.state, msg2)?;
        verify_peer_payload(&self.state, &payload, &self.prologue_hash)
    }

    /// 发起方写出 msg3（携带自身认证载荷）。
    pub fn initiator_write_msg3(&mut self, identity: &Identity) -> Result<Vec<u8>, CryptoError> {
        if self.role != Role::Initiator || self.finished {
            return Err(CryptoError::UnexpectedStep);
        }
        let auth = identity.sign_auth(&self.prologue_hash).encode();
        let msg3 = write_message(&mut self.state, &auth)?;
        self.finished = true;
        Ok(msg3)
    }

    /// 响应方读取 msg3 并验证发起方身份。
    pub fn responder_read_msg3(&mut self, msg3: &[u8]) -> Result<PeerIdentity, CryptoError> {
        if self.role != Role::Responder || self.finished {
            return Err(CryptoError::UnexpectedStep);
        }
        let payload = read_message(&mut self.state, msg3)?;
        let peer = verify_peer_payload(&self.state, &payload, &self.prologue_hash)?;
        self.finished = true;
        Ok(peer)
    }

    /// 握手结束后派生方向会话密钥；`network_key` 不一致的两端无法建立可用会话。
    pub fn finalize(self, network_key: &[u8; 32]) -> Result<SessionKeys, CryptoError> {
        let mut keys = self.finalize_keys(&[*network_key])?;
        keys.pop().ok_or(CryptoError::UnexpectedStep)
    }

    /// 从同一握手哈希派生多组候选会话密钥，供共享网络密钥滚动轮换时探测。
    ///
    /// 返回顺序与传入密钥一致；握手确认帧的 AEAD 认证仍确保双方只接受共同持有
    /// 的那一组密钥，未匹配的候选在会话建立后被丢弃。
    pub fn finalize_keys(
        self,
        network_keys: &[[u8; 32]],
    ) -> Result<Vec<SessionKeys>, CryptoError> {
        if !self.finished {
            return Err(CryptoError::UnexpectedStep);
        }
        if network_keys.is_empty() {
            return Err(CryptoError::UnexpectedStep);
        }
        let hash = self.state.get_handshake_hash();
        let handshake_hash = Zeroizing::new(
            hash.try_into()
                .map_err(|_| CryptoError::UnexpectedStep)?,
        );
        Ok(network_keys
            .iter()
            .map(|network_key| {
                SessionKeys::derive(&handshake_hash, network_key)
            })
            .collect())
    }
}

/// 节点 ID 便捷取用。
pub fn node_id(identity: &Identity) -> NodeId {
    identity.node_id()
}
