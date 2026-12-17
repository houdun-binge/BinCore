//! BinCore 客户端内核：单 UDP socket 多 peer 握手、链路状态路由、L3 转发、TUN 驱动。

mod config;
mod control;
mod discovery;
mod error;
mod ip;
mod nat_diagnostics;
mod node;
mod peer_quic;
mod relay;
mod state;
mod tcp_direct;
mod upnp;
mod wireguard;

pub use config::{
    derive_network_id, DiscoveryConfig, H2RelayConfig, H3RelayConfig,
    NodeConfig, NodeRole, PeerQuicConfig, PollRelayConfig, RendezvousEndpoint,
    RendezvousTransport, TlsRelayConfig, WssRelayConfig,
};
pub use bincore_acl::{
    AccessPolicy, AclAction, AclRule, Direction, PacketInfo, PortRange,
    Protocol,
};
pub use control::{
    request_control, ControlRequest, NodeControl, NodeSnapshot,
    RouteSnapshot, SessionSnapshot,
};
pub use discovery::RendezvousServerSnapshot;
pub use nat_diagnostics::{
    NatDiagnosticsSnapshot, NatPmpSnapshot, NatPmpState,
    StunServerSnapshot,
};
pub use error::ClientError;
pub use node::Node;
pub use state::{Action, LinkEndpoint, NodeState, PeerSession, SessionPath};
pub use bincore_wg::{
    PresharedKey, PrivateKey as WireGuardPrivateKey,
    PublicKey as WireGuardPublicKey, WireGuardConfig, WireGuardPeer,
};
pub use upnp::{UpnpSnapshot, UpnpState};
