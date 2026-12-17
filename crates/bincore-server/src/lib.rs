//! BinCore 服务器端内核：STUN + 信令协调（注册/查询）+ 盲转发中继。
//!
//! 服务器不持有任何会话密钥：注册记录由节点签名，中继只转发端到端密文。

mod admission;
mod cluster;
mod control;
mod error;
mod h3;
mod kernel;
mod poll;
mod registry;
mod relay_policy;
mod relay_policy_state;
mod revocation;
mod state;
mod tls;

pub use control::{
    request_server_control, run_control_server, ServerControl,
    ServerControlRequest, ServerSnapshot, RegisteredClientSnapshot,
    RelayConnectionSnapshot,
};
pub use admission::{AdmissionLimiter, PreAuthConfig, PreAuthSnapshot};
pub use error::ServerError;
pub use kernel::{
    run_server_with_control, run_server_with_relays, run_udp_kernel,
    run_server_with_all_relays_and_cluster, run_server_with_registry_state,
    run_server_with_extended_relays,
    run_server_with_revocations_and_registry_state,
    run_server_with_runtime_state,
    run_server_with_relays_and_cluster, run_udp_kernel_with_control,
    ServerKernel, UdpSockets,
};
pub use registry::{
    Registry, RegistryCursor, RegistryStats, RegisteredNode, ReplicaRecord,
    ServerConfig,
};
pub use relay_policy::{
    RelayNetworkTrafficSnapshot, RelaySourceTrafficSnapshot,
    RelayTrafficPolicy, RelayTrafficSnapshot, MIN_RELAY_BURST_BYTES,
};
pub use relay_policy_state::{RelayPolicyState, RelayPolicyStateError};
pub use revocation::{
    parse_revocation_lists_text, RevocationChange, RevocationListSnapshot,
    ServerRevocationSnapshot, ServerRevocationStore,
};
pub use state::{RegistryState, RegistryStateError};
pub use tls::{
    validate_tls_server_identity, validate_unified_tls_server_identity,
    PlainWebSocketEndpoint, TlsServerEndpoint,
};
pub use poll::PollServerEndpoint;
pub use h3::H3WebSocketEndpoint;
pub use cluster::{
    ClusterConsensusSettings, ClusterEndpoint, ClusterRuntimeStats,
    ClusterSettings,
};
