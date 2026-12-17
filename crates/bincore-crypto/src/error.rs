use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("noise protocol error: {0}")]
    Noise(#[from] snow::Error),
    #[error("noise parameters are invalid")]
    InvalidNoiseParams,
    #[error("handshake step is not valid in the current state")]
    UnexpectedStep,
    #[error("handshake message does not have the expected payload")]
    UnexpectedPayload,
    #[error("handshake payload is too large")]
    MessageTooLarge,
    #[error("auth payload has {0} bytes, expected 112")]
    InvalidAuthLength(usize),
    #[error("node id does not match the ed25519 public key")]
    NodeIdMismatch,
    #[error("invalid ed25519 public key")]
    InvalidPublicKey,
    #[error("invalid ed25519 signature")]
    InvalidSignature,
    #[error("noise remote static key is missing or malformed")]
    MissingRemoteStatic,
    #[error("aead encryption or authentication failed")]
    Aead,
    #[error("ciphertext is too short")]
    TooShort,
    #[error("session id does not match")]
    WrongSession,
    #[error("counter is replayed or older than the replay window")]
    Replay,
    #[error("send counter is exhausted; a new handshake is required")]
    CounterExhausted,
    #[error("invalid signed revocation list: {0}")]
    InvalidRevocationList(String),
}
