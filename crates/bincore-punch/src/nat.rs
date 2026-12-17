use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;

use crate::{stun_binding, PunchError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NatMappingBehavior {
    EndpointIndependent,
    AddressDependent,
    AddressAndPortDependent,
    Unknown,
}

impl fmt::Display for NatMappingBehavior {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::EndpointIndependent => "endpoint-independent",
            Self::AddressDependent => "address-dependent",
            Self::AddressAndPortDependent => {
                "address-and-port-dependent"
            }
            Self::Unknown => "unknown",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StunObservation {
    pub server: SocketAddr,
    pub mapped: SocketAddr,
}

/// RFC 5780 风格映射行为分类。缺少同 IP 多端口样本且结果变化时返回
/// `Unknown`，避免把无法区分的地址依赖和地址端口依赖误报为确定结论。
pub fn classify_nat_mapping(
    observations: &[StunObservation],
) -> NatMappingBehavior {
    if observations.len() < 2 {
        return NatMappingBehavior::Unknown;
    }
    let first_family = observations[0].mapped.is_ipv4();
    if observations
        .iter()
        .any(|observation| observation.mapped.is_ipv4() != first_family)
    {
        return NatMappingBehavior::Unknown;
    }
    let unique_servers: std::collections::HashSet<_> =
        observations.iter().map(|item| item.server).collect();
    if unique_servers.len() < 2 {
        return NatMappingBehavior::Unknown;
    }
    let first_mapped = observations[0].mapped;
    if observations
        .iter()
        .all(|observation| observation.mapped == first_mapped)
    {
        return NatMappingBehavior::EndpointIndependent;
    }

    let mut by_server_ip: HashMap<IpAddr, HashMap<u16, SocketAddr>> =
        HashMap::new();
    for observation in observations {
        by_server_ip
            .entry(observation.server.ip())
            .or_default()
            .insert(observation.server.port(), observation.mapped);
    }
    let mut has_same_ip_port_pair = false;
    for ports in by_server_ip.values() {
        if ports.len() < 2 {
            continue;
        }
        has_same_ip_port_pair = true;
        let mut values = ports.values();
        let first = values.next().copied();
        if values.any(|mapped| Some(*mapped) != first) {
            return NatMappingBehavior::AddressAndPortDependent;
        }
    }
    if !has_same_ip_port_pair {
        return NatMappingBehavior::Unknown;
    }
    NatMappingBehavior::AddressDependent
}

pub async fn probe_stun_mappings(
    socket: &UdpSocket,
    servers: &[SocketAddr],
    timeout: Duration,
) -> Vec<(SocketAddr, Result<SocketAddr, PunchError>)> {
    let mut outcomes = Vec::with_capacity(servers.len());
    for server in servers {
        outcomes.push((*server, stun_binding(socket, *server, timeout).await));
    }
    outcomes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(server: &str, mapped: &str) -> StunObservation {
        StunObservation {
            server: server.parse().unwrap(),
            mapped: mapped.parse().unwrap(),
        }
    }

    #[test]
    fn classifies_mapping_behavior_conservatively() {
        assert_eq!(
            classify_nat_mapping(&[
                observation("192.0.2.1:3478", "203.0.113.1:40000"),
                observation("192.0.2.2:3478", "203.0.113.1:40000"),
            ]),
            NatMappingBehavior::EndpointIndependent
        );
        assert_eq!(
            classify_nat_mapping(&[
                observation("192.0.2.1:3478", "203.0.113.1:40000"),
                observation("192.0.2.1:3479", "203.0.113.1:40000"),
                observation("198.51.100.2:3478", "203.0.113.1:40000"),
            ]),
            NatMappingBehavior::EndpointIndependent
        );
        assert_eq!(
            classify_nat_mapping(&[
                observation("192.0.2.1:3478", "203.0.113.1:40000"),
                observation("192.0.2.1:3479", "203.0.113.1:40000"),
                observation("198.51.100.2:3478", "203.0.113.1:41000"),
            ]),
            NatMappingBehavior::AddressDependent
        );
        assert_eq!(
            classify_nat_mapping(&[
                observation("192.0.2.1:3478", "203.0.113.1:40000"),
                observation("192.0.2.1:3479", "203.0.113.1:40001"),
            ]),
            NatMappingBehavior::AddressAndPortDependent
        );
        assert_eq!(
            classify_nat_mapping(&[
                observation("192.0.2.1:3478", "203.0.113.1:40000"),
                observation("198.51.100.2:3478", "203.0.113.1:41000"),
            ]),
            NatMappingBehavior::Unknown
        );
        assert_eq!(
            classify_nat_mapping(&[observation(
                "192.0.2.1:3478",
                "203.0.113.1:40000"
            )]),
            NatMappingBehavior::Unknown
        );
    }
}
