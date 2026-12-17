//! BinCore 有序、首匹配访问控制规则。
//!
//! 规则同时约束本地出入站和远端经本节点转发的明文 IP 包。身份认证与加密由
//! 传输层完成，本模块在解密之后、交付或转发之前执行地址、协议、端口和邻居过滤。

use std::net::{IpAddr, Ipv4Addr};

use bincore_proto::NodeId;
use bincore_route::IpPrefix;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclAction {
    Allow,
    Deny,
}

impl AclAction {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            _ => Err(format!(
                "invalid ACL action {value:?}; expected allow or deny"
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Inbound,
    Outbound,
}

impl Direction {
    pub fn parse(value: &str) -> Result<Option<Self>, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "inbound" => Ok(Some(Self::Inbound)),
            "outbound" => Ok(Some(Self::Outbound)),
            "any" | "both" => Ok(None),
            _ => Err(format!(
                "invalid ACL direction {value:?}; expected inbound, outbound or any"
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Any,
    Tcp,
    Udp,
    Icmp,
    Other(u8),
}

impl Protocol {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "any" => Ok(Self::Any),
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            "icmp" | "icmpv6" => Ok(Self::Icmp),
            other => other
                .parse::<u8>()
                .map(Self::Other)
                .map_err(|_| format!(
                    "invalid ACL protocol {value:?}; expected any, tcp, udp, icmp or 0..=255"
                )),
        }
    }

    fn matches(self, protocol: u8) -> bool {
        match self {
            Self::Any => true,
            Self::Tcp => protocol == 6,
            Self::Udp => protocol == 17,
            Self::Icmp => matches!(protocol, 1 | 58),
            Self::Other(expected) => protocol == expected,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn new(start: u16, end: u16) -> Result<Self, String> {
        if start == 0 || end == 0 || start > end {
            return Err(format!(
                "invalid ACL port range {start}-{end}; ports must be 1..=65535"
            ));
        }
        Ok(Self { start, end })
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        let value = value.trim();
        let (start, end) = if let Some((start, end)) = value.split_once('-') {
            (
                start.trim().parse::<u16>().map_err(|_| {
                    format!("invalid ACL port range {value:?}")
                })?,
                end.trim().parse::<u16>().map_err(|_| {
                    format!("invalid ACL port range {value:?}")
                })?,
            )
        } else {
            let port = value
                .parse::<u16>()
                .map_err(|_| format!("invalid ACL port {value:?}"))?;
            (port, port)
        };
        Self::new(start, end)
    }

    fn contains(self, port: u16) -> bool {
        (self.start..=self.end).contains(&port)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AclRule {
    pub action: AclAction,
    pub direction: Option<Direction>,
    pub source: Option<IpPrefix>,
    pub destination: Option<IpPrefix>,
    pub protocol: Protocol,
    pub ports: Option<PortRange>,
    pub peer: Option<NodeId>,
}

impl AclRule {
    fn matches(
        &self,
        packet: &PacketInfo,
        peer: Option<NodeId>,
        direction: Direction,
    ) -> bool {
        if self.direction.is_some_and(|rule| rule != direction) {
            return false;
        }
        if self.peer.is_some_and(|rule| peer != Some(rule)) {
            return false;
        }
        if !prefix_matches(self.source, packet.source)
            || !prefix_matches(self.destination, packet.destination)
            || !self.protocol.matches(packet.protocol)
        {
            return false;
        }
        match self.ports {
            None => true,
            Some(_) if packet.fragmented => false,
            Some(range) => packet
                .destination_port
                .is_some_and(|port| range.contains(port)),
        }
    }
}

fn prefix_matches(prefix: Option<IpPrefix>, address: IpAddr) -> bool {
    match (prefix, address) {
        (None, _) => true,
        (Some(prefix), address) => prefix.contains(address),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketInfo {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub protocol: u8,
    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,
    pub fragmented: bool,
}

impl PacketInfo {
    pub fn parse(packet: &[u8]) -> Option<Self> {
        match packet.first().map(|byte| byte >> 4) {
            Some(4) => parse_ipv4(packet),
            Some(6) => parse_ipv6(packet),
            _ => None,
        }
    }
}

fn parse_ipv4(packet: &[u8]) -> Option<PacketInfo> {
    if packet.len() < 20 {
        return None;
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if header_len < 20 || total_len < header_len || total_len > packet.len() {
        return None;
    }
    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    let fragmented = fragment & 0x3fff != 0;
    let protocol = packet[9];
    let (source_port, destination_port) =
        if fragment & 0x1fff == 0 && matches!(protocol, 6 | 17) {
            transport_ports(&packet[header_len..total_len])
        } else {
            (None, None)
        };
    Some(PacketInfo {
        source: IpAddr::V4(Ipv4Addr::new(
            packet[12], packet[13], packet[14], packet[15],
        )),
        destination: IpAddr::V4(Ipv4Addr::new(
            packet[16], packet[17], packet[18], packet[19],
        )),
        protocol,
        source_port,
        destination_port,
        fragmented,
    })
}

fn parse_ipv6(packet: &[u8]) -> Option<PacketInfo> {
    if packet.len() < 40 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let end = 40usize.checked_add(payload_len)?;
    if end > packet.len() {
        return None;
    }
    let mut protocol = packet[6];
    let mut offset = 40usize;
    let mut fragmented = false;
    let mut can_parse_ports = true;
    for _ in 0..8 {
        match protocol {
            0 | 43 | 60 => {
                if offset + 2 > end {
                    return None;
                }
                let ext_len =
                    (usize::from(packet[offset + 1]) + 1) * 8;
                if ext_len < 8 || offset + ext_len > end {
                    return None;
                }
                protocol = packet[offset];
                offset += ext_len;
            }
            44 => {
                if offset + 8 > end {
                    return None;
                }
                let fragment = u16::from_be_bytes([
                    packet[offset + 2],
                    packet[offset + 3],
                ]);
                fragmented = fragment & 0xfff9 != 0;
                if fragment & 0xfff8 != 0 {
                    can_parse_ports = false;
                }
                protocol = packet[offset];
                offset += 8;
            }
            51 => {
                if offset + 2 > end {
                    return None;
                }
                let ext_len =
                    (usize::from(packet[offset + 1]) + 2) * 4;
                if ext_len < 8 || offset + ext_len > end {
                    return None;
                }
                protocol = packet[offset];
                offset += ext_len;
            }
            _ => break,
        }
    }
    let (source_port, destination_port) = if can_parse_ports
        && matches!(protocol, 6 | 17)
        && offset <= end
    {
        transport_ports(&packet[offset..end])
    } else {
        (None, None)
    };
    let source: [u8; 16] = packet[8..24].try_into().ok()?;
    let destination: [u8; 16] = packet[24..40].try_into().ok()?;
    Some(PacketInfo {
        source: IpAddr::V6(source.into()),
        destination: IpAddr::V6(destination.into()),
        protocol,
        source_port,
        destination_port,
        fragmented,
    })
}

fn transport_ports(transport: &[u8]) -> (Option<u16>, Option<u16>) {
    if transport.len() < 4 {
        return (None, None);
    }
    (
        Some(u16::from_be_bytes([transport[0], transport[1]])),
        Some(u16::from_be_bytes([transport[2], transport[3]])),
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessPolicy {
    pub default: AclAction,
    pub rules: Vec<AclRule>,
}

impl Default for AccessPolicy {
    fn default() -> Self {
        Self {
            default: AclAction::Allow,
            rules: Vec::new(),
        }
    }
}

impl AccessPolicy {
    pub fn is_allowed(
        &self,
        packet: &PacketInfo,
        peer: Option<NodeId>,
        direction: Direction,
    ) -> bool {
        if packet.fragmented && self.rules.iter().any(|rule| rule.ports.is_some()) {
            return false;
        }
        self.rules
            .iter()
            .find(|rule| rule.matches(packet, peer, direction))
            .map(|rule| rule.action)
            .unwrap_or(self.default)
            == AclAction::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;
    use bincore_route::PrefixV4;

    fn ipv4_packet(protocol: u8, source_port: u16, destination_port: u16) -> Vec<u8> {
        let mut packet = vec![0u8; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = protocol;
        packet[12..16].copy_from_slice(&[10, 144, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 144, 0, 2]);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet
    }

    fn rule(action: AclAction) -> AclRule {
        AclRule {
            action,
            direction: None,
            source: None,
            destination: None,
            protocol: Protocol::Tcp,
            ports: Some(PortRange::new(22, 22).unwrap()),
            peer: None,
        }
    }

    #[test]
    fn parses_ipv4_ipv6_and_transport_fields() {
        let packet = ipv4_packet(6, 50000, 22);
        let info = PacketInfo::parse(&packet).unwrap();
        assert_eq!(info.source, IpAddr::V4(Ipv4Addr::new(10, 144, 0, 1)));
        assert_eq!(info.destination_port, Some(22));
        assert_eq!(info.protocol, 6);

        let mut v6 = vec![0u8; 44];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&4u16.to_be_bytes());
        v6[6] = 17;
        v6[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        v6[24..40].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        v6[40..42].copy_from_slice(&1234u16.to_be_bytes());
        v6[42..44].copy_from_slice(&53u16.to_be_bytes());
        let info = PacketInfo::parse(&v6).unwrap();
        assert_eq!(info.source_port, Some(1234));
        assert_eq!(info.destination_port, Some(53));
    }

    #[test]
    fn first_matching_rule_wins_and_default_is_applied_last() {
        let packet = PacketInfo::parse(&ipv4_packet(6, 50000, 22)).unwrap();
        let policy = AccessPolicy {
            default: AclAction::Deny,
            rules: vec![rule(AclAction::Allow)],
        };
        assert!(policy.is_allowed(&packet, None, Direction::Outbound));
        let other = PacketInfo::parse(&ipv4_packet(6, 50000, 443)).unwrap();
        assert!(!policy.is_allowed(&other, None, Direction::Outbound));

        let deny_first = AccessPolicy {
            default: AclAction::Allow,
            rules: vec![rule(AclAction::Deny), rule(AclAction::Allow)],
        };
        assert!(!deny_first.is_allowed(&packet, None, Direction::Inbound));
    }

    #[test]
    fn direction_peer_prefix_and_fragments_are_enforced() {
        let raw = ipv4_packet(6, 50000, 22);
        let packet = PacketInfo::parse(&raw).unwrap();
        let peer = NodeId([1u8; 16]);
        let mut rule = rule(AclAction::Allow);
        rule.direction = Some(Direction::Inbound);
        rule.peer = Some(peer);
        rule.source = Some(
            PrefixV4::new(Ipv4Addr::new(10, 144, 0, 0), 24)
                .unwrap()
                .into(),
        );
        let policy = AccessPolicy {
            default: AclAction::Deny,
            rules: vec![rule],
        };
        assert!(policy.is_allowed(&packet, Some(peer), Direction::Inbound));
        assert!(!policy.is_allowed(&packet, None, Direction::Inbound));
        assert!(!policy.is_allowed(&packet, Some(peer), Direction::Outbound));

        let mut fragment = raw;
        fragment[6..8].copy_from_slice(&0x0010u16.to_be_bytes());
        let info = PacketInfo::parse(&fragment).unwrap();
        assert!(info.fragmented);
        assert!(!policy.is_allowed(&info, Some(peer), Direction::Inbound));
    }

    #[test]
    fn parses_rule_scalars_strictly() {
        assert_eq!(AclAction::parse("ALLOW").unwrap(), AclAction::Allow);
        assert_eq!(PortRange::parse("8000-8080").unwrap(), PortRange::new(8000, 8080).unwrap());
        assert!(PortRange::parse("0-80").is_err());
        assert!(PortRange::parse("90-80").is_err());
        assert_eq!(Protocol::parse("ICMPv6").unwrap(), Protocol::Icmp);
        assert!(Protocol::parse("sctp").is_err());
    }

    #[test]
    fn matches_ipv6_prefix_and_parses_extension_header_ports() {
        let mut packet = vec![0u8; 52];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&12u16.to_be_bytes());
        packet[6] = 0;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&"fd00:144::1".parse::<Ipv6Addr>().unwrap().octets());
        packet[24..40].copy_from_slice(&"fd10:200::9".parse::<Ipv6Addr>().unwrap().octets());
        packet[40] = 17;
        packet[41] = 0;
        packet[48..50].copy_from_slice(&4444u16.to_be_bytes());
        packet[50..52].copy_from_slice(&53u16.to_be_bytes());
        let info = PacketInfo::parse(&packet).unwrap();
        let mut rule = rule(AclAction::Allow);
        rule.destination = Some(
            bincore_route::PrefixV6::new(
                "fd10:200::1".parse::<Ipv6Addr>().unwrap(),
                64,
            )
            .unwrap()
            .into(),
        );
        rule.protocol = Protocol::Udp;
        rule.ports = Some(PortRange::parse("53").unwrap());
        let policy = AccessPolicy {
            default: AclAction::Deny,
            rules: vec![rule],
        };
        assert!(policy.is_allowed(&info, None, Direction::Inbound));
    }
}
