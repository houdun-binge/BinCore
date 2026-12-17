//! NAT 穿透基础件：最小 STUN 客户端、候选列表编解码、UDP 同时打洞探测。

mod candidate;
mod error;
mod machine;
mod nat;
mod nat_pmp;
mod probe;
mod stun;
mod tcp;
mod upnp;

pub use candidate::{decode_candidates, encode_candidates, Candidate, CandidateKind};
pub use error::PunchError;
pub use machine::{
    punch_ack, PunchInitiator, PunchOutcome, PunchOutput, MAX_PUNCH_CANDIDATES,
};
pub use nat::{
    classify_nat_mapping, probe_stun_mappings, NatMappingBehavior,
    StunObservation,
};
pub use nat_pmp::{
    delete_udp_mapping, discover_default_gateway, encode_request,
    gateway_socket, parse_default_gateway_route_output,
    parse_deletion_response, parse_mapping_response, parse_response,
    request_udp_mapping, PortMapping, NAT_PMP_PORT,
};
pub use probe::{punch, PunchConfig, PunchResult, PROBE_MAGIC};
pub use stun::{
    encode_binding_request, encode_binding_success, parse_binding_request, parse_binding_success,
    stun_binding, STUN_MAGIC_COOKIE,
};
pub use tcp::{tcp_punch, TcpPunchResult};
pub use upnp::{
    discover_upnp_gateway, parse_ssdp_location, resolve_upnp_gateway,
    upnp_add_port_mapping, upnp_add_tcp_mapping,
    upnp_add_udp_mapping, upnp_delete_port_mapping,
    upnp_delete_tcp_mapping, upnp_delete_udp_mapping,
    upnp_get_external_address, UpnpGateway, UpnpPortProtocol,
    SSDP_MULTICAST_ADDR, UPNP_DEFAULT_LEASE_SECS,
};
