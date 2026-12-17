use std::net::SocketAddr;

use bincore_crypto::CryptoError;
use bincore_proto::ProtoError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("handshake timed out during {0}")]
    Timeout(&'static str),
    #[error("unexpected datagram during {0}")]
    UnexpectedDatagram(&'static str),
    #[error("datagram from {actual} does not match session peer {expected}")]
    PeerMismatch {
        expected: SocketAddr,
        actual: SocketAddr,
    },
}
