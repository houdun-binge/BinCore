use thiserror::Error;

use crate::VersionRange;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProtoError {
    #[error("hello datagram has {actual} bytes, expected {expected}")]
    HelloLength { actual: usize, expected: usize },
    #[error("bad hello magic: {0:02x?}")]
    BadHelloMagic([u8; 4]),
    #[error("invalid version range {0}")]
    InvalidVersionRange(VersionRange),
    #[error("kernel family mismatch: local {local:02x?}, remote {remote:02x?}")]
    FamilyMismatch { local: [u8; 4], remote: [u8; 4] },
    #[error("no common version: local {local}, remote {remote}")]
    NoCommonVersion {
        local: VersionRange,
        remote: VersionRange,
    },
    #[error("hello ordering invalid: responder echo {echo:02x?} != initiator nonce {nonce:02x?}")]
    InvalidHelloEcho { nonce: [u8; 16], echo: [u8; 16] },
    #[error("frame too short: {0} bytes")]
    FrameTooShort(usize),
    #[error("frame payload length mismatch: header {declared}, actual {actual}")]
    FrameLengthMismatch { declared: usize, actual: usize },
    #[error("frame payload length {0} exceeds {max}", max = u16::MAX)]
    FrameTooLarge(usize),
    #[error("unsupported critical message type 0x{0:02x}")]
    UnsupportedCriticalMessage(u8),
    #[error("tlv truncated")]
    TlvTruncated,
    #[error("unsupported critical tlv kind 0x{0:04x}")]
    UnsupportedCriticalTlv(u16),
    #[error("e2e envelope too short: {0} bytes")]
    E2eTooShort(usize),
    #[error("unsupported e2e envelope version {0}")]
    UnsupportedE2eVersion(u8),
    #[error("invalid e2e envelope kind {0}")]
    InvalidE2eKind(u8),
    #[error("e2e envelope requires a non-empty body and non-zero ttl")]
    InvalidE2eFields,
    #[error("e2e envelope body length {0} exceeds {max}", max = u16::MAX)]
    E2eTooLarge(usize),
}
