use bincore_punch::PunchError;
use bincore_signal::SignalError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ServerError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("stun error: {0}")]
    Stun(#[from] PunchError),
    #[error("signal error: {0}")]
    Signal(#[from] SignalError),
    #[error("received a client-only signal message")]
    UnexpectedMessage,
}
