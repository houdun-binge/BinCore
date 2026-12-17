use bincore_route::RouteError;
use bincore_signal::SignalError;
use bincore_transport::TransportError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
    #[error("route error: {0}")]
    Route(#[from] RouteError),
    #[error("signal error: {0}")]
    Signal(#[from] SignalError),
    #[error("tun error: {0}")]
    Tun(#[from] bincore_tun::TunError),
    #[error("proxy error: {0}")]
    Proxy(String),
    #[error("TLS relay error: {0}")]
    Tls(String),
    #[error("peer QUIC error: {0}")]
    PeerQuic(String),
    #[error("WireGuard error: {0}")]
    WireGuard(String),
}
