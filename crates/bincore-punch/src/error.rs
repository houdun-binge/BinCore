use std::net::SocketAddr;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum PunchError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("stun binding to {0} timed out")]
    StunTimeout(SocketAddr),
    #[error("invalid stun message: {0}")]
    Stun(&'static str),
    #[error("NAT-PMP request to {0} timed out")]
    NatPmpTimeout(SocketAddr),
    #[error("invalid NAT-PMP message: {0}")]
    NatPmp(&'static str),
    #[error("NAT-PMP gateway returned result code {0}")]
    NatPmpResult(u16),
    #[error("invalid UPnP response: {0}")]
    Upnp(&'static str),
    #[error("UPnP request failed with HTTP status {0}")]
    UpnpStatus(u16),
    #[error("invalid TCP punch configuration: {0}")]
    Tcp(&'static str),
    #[error("TCP hole punching timed out after {attempts} attempts")]
    TcpTimeout { attempts: u32 },
    #[error("no remote candidates to probe")]
    NoCandidates,
    #[error("too many remote candidates to probe ({0})")]
    TooManyCandidates(usize),
    #[error("hole punching timed out after {probes_sent} probes")]
    PunchTimeout { probes_sent: u32 },
    #[error("candidate list decode error: {0}")]
    CandidateDecode(&'static str),
}
