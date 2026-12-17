use thiserror::Error;

#[derive(Debug, Error)]
pub enum TunError {
    #[error("tun io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("tun channel is closed")]
    Closed,
    #[error("packet length {0} is invalid for tun")]
    InvalidPacket(usize),
    #[error("tun backend error: {0}")]
    Backend(String),
}
