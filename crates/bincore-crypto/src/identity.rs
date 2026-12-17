use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use bincore_proto::NodeId;
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::CryptoError;

pub const AUTH_PAYLOAD_LEN: usize = 16 + 32 + 64;
const AUTH_LABEL: &[u8] = b"bincore-auth-v1";
const NODE_ID_CONTEXT: &str = "bincore node id v1";
const DH_SEED_CONTEXT: &str = "bincore dh seed v1";

/// 节点长期身份：Ed25519 签名密钥 + 独立 X25519 静态 DH 密钥。
#[derive(Clone)]
pub struct Identity {
    signing: SigningKey,
    dh_secret: StaticSecret,
    dh_public: [u8; 32],
}

impl Identity {
    pub fn generate() -> Self {
        let signing = SigningKey::generate(&mut OsRng);
        let dh_bytes =
            blake3::derive_key(DH_SEED_CONTEXT, signing.as_bytes());
        Self::from_parts(signing, dh_bytes)
    }

    /// 从 32 字节种子确定性派生（测试与配置文件恢复用）。
    pub fn from_seed(mut seed: [u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(&seed);
        let dh_bytes = blake3::derive_key(DH_SEED_CONTEXT, signing.as_bytes());
        seed.zeroize();
        Self::from_parts(signing, dh_bytes)
    }

    fn from_parts(signing: SigningKey, mut dh_bytes: [u8; 32]) -> Self {
        let dh_secret = StaticSecret::from(dh_bytes);
        dh_bytes.zeroize();
        let dh_public = X25519PublicKey::from(&dh_secret).to_bytes();
        Self {
            signing,
            dh_secret,
            dh_public,
        }
    }

    pub fn node_id(&self) -> NodeId {
        node_id_from_public(self.signing.verifying_key().as_bytes())
    }

    pub fn ed25519_public(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    pub fn dh_public(&self) -> [u8; 32] {
        self.dh_public
    }

    pub(crate) fn dh_secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.dh_secret.to_bytes())
    }

    pub(crate) fn sign_auth(&self, prologue_hash: &[u8; 32]) -> AuthPayload {
        let message = auth_message(prologue_hash, &self.dh_public);
        let signature = self.signing.sign(&message);
        AuthPayload {
            node_id: self.node_id(),
            ed25519_public: self.ed25519_public(),
            signature: signature.to_bytes(),
        }
    }

    /// 对任意消息签名（链路状态公告等）。
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }
}

/// 用 Ed25519 公钥验证消息签名。
pub fn verify_signature(
    ed25519_public: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), CryptoError> {
    let verifying_key = VerifyingKey::from_bytes(ed25519_public)
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    let signature = Signature::from_bytes(signature);
    verifying_key
        .verify_strict(message, &signature)
        .map_err(|_| CryptoError::InvalidSignature)
}

pub fn node_id_from_public(ed25519_public: &[u8; 32]) -> NodeId {
    let mut hasher = blake3::Hasher::new_derive_key(NODE_ID_CONTEXT);
    hasher.update(ed25519_public);
    let hash = hasher.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&hash.as_bytes()[..16]);
    NodeId(id)
}

pub(crate) fn auth_message(prologue_hash: &[u8; 32], dh_public: &[u8; 32]) -> Vec<u8> {
    let mut message = Vec::with_capacity(AUTH_LABEL.len() + 64);
    message.extend_from_slice(AUTH_LABEL);
    message.extend_from_slice(prologue_hash);
    message.extend_from_slice(dh_public);
    message
}

/// 经过认证的远端节点身份。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerIdentity {
    pub node_id: NodeId,
    pub ed25519_public: [u8; 32],
    pub dh_public: [u8; 32],
}

/// 握手载荷中携带的身份声明与签名。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthPayload {
    pub node_id: NodeId,
    pub ed25519_public: [u8; 32],
    pub signature: [u8; 64],
}

impl AuthPayload {
    pub fn encode(&self) -> [u8; AUTH_PAYLOAD_LEN] {
        let mut out = [0u8; AUTH_PAYLOAD_LEN];
        out[0..16].copy_from_slice(self.node_id.as_bytes());
        out[16..48].copy_from_slice(&self.ed25519_public);
        out[48..112].copy_from_slice(&self.signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != AUTH_PAYLOAD_LEN {
            return Err(CryptoError::InvalidAuthLength(bytes.len()));
        }
        let mut node_id = [0u8; 16];
        node_id.copy_from_slice(&bytes[0..16]);
        let mut ed25519_public = [0u8; 32];
        ed25519_public.copy_from_slice(&bytes[16..48]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[48..112]);
        Ok(Self {
            node_id: NodeId(node_id),
            ed25519_public,
            signature,
        })
    }

    /// 验证：node_id 派生自 Ed25519 公钥；签名覆盖 prologue 哈希与 Noise 静态 DH 公钥。
    pub fn verify(
        &self,
        prologue_hash: &[u8; 32],
        noise_static: &[u8],
    ) -> Result<PeerIdentity, CryptoError> {
        if self.node_id != node_id_from_public(&self.ed25519_public) {
            return Err(CryptoError::NodeIdMismatch);
        }
        let dh_public: [u8; 32] = noise_static
            .try_into()
            .map_err(|_| CryptoError::MissingRemoteStatic)?;
        let message = auth_message(prologue_hash, &dh_public);
        verify_signature(&self.ed25519_public, &message, &self.signature)?;
        Ok(PeerIdentity {
            node_id: self.node_id,
            ed25519_public: self.ed25519_public,
            dh_public,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_payload_roundtrip_and_verify() {
        let identity = Identity::from_seed([1u8; 32]);
        let prologue_hash = blake3::hash(b"prologue");
        let auth = identity.sign_auth(prologue_hash.as_bytes());
        let encoded = auth.encode();
        let decoded = AuthPayload::decode(&encoded).unwrap();
        assert_eq!(decoded, auth);
        let peer = decoded
            .verify(prologue_hash.as_bytes(), &identity.dh_public())
            .unwrap();
        assert_eq!(peer.node_id, identity.node_id());
        assert_eq!(peer.dh_public, identity.dh_public());
    }

    #[test]
    fn verify_rejects_wrong_prologue_or_key() {
        let identity = Identity::from_seed([2u8; 32]);
        let prologue_hash = blake3::hash(b"prologue");
        let auth = identity.sign_auth(prologue_hash.as_bytes());
        let other_hash = blake3::hash(b"other");
        assert!(matches!(
            auth.verify(other_hash.as_bytes(), &identity.dh_public()),
            Err(CryptoError::InvalidSignature)
        ));
        assert!(matches!(
            auth.verify(prologue_hash.as_bytes(), &[9u8; 32]),
            Err(CryptoError::InvalidSignature)
        ));
        let mut forged = auth.clone();
        forged.node_id.0[0] ^= 0xff;
        assert!(matches!(
            forged.verify(prologue_hash.as_bytes(), &identity.dh_public()),
            Err(CryptoError::NodeIdMismatch)
        ));
    }
}
