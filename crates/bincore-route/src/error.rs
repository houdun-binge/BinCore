use bincore_crypto::CryptoError;
use bincore_proto::NodeId;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RouteError {
    #[error("invalid prefix length {0}")]
    InvalidPrefixLen(u8),
    #[error("lsa decode failure: {0}")]
    Decode(&'static str),
    #[error("lsa entry count exceeds u16")]
    TooManyEntries,
    #[error("lsa origin {announced} does not match authenticated peer {expected}")]
    OriginMismatch {
        announced: NodeId,
        expected: NodeId,
    },
    #[error("lsa signature invalid: {0}")]
    Crypto(#[from] CryptoError),
    #[error("equivocating lsa from {0} at sequence {1}")]
    Equivocation(NodeId, u64),
}
