//! 节点身份、Noise 握手与会话加密。

mod error;
mod handshake;
mod identity;
mod revocation;
mod session;

pub use error::CryptoError;
pub use handshake::{node_id, NoiseHandshake, Role, NOISE_PARAMS};
pub use identity::{
    node_id_from_public, verify_signature, AuthPayload, Identity, PeerIdentity, AUTH_PAYLOAD_LEN,
};
pub use revocation::{
    RevocationAuthority, RevocationAuthorityKey, SignedRevocationList,
    VerifiedRevocationList, MAX_REVOKED_NODES,
};
pub use session::{
    ReplayWindow, SecureChannel, SessionKeys, COUNTER_LEN, DATA_HEADER_LEN, SESSION_ID_LEN, TAG_LEN,
};
