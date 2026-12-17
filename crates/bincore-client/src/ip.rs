use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// 从 IP 包读取目的地址（支持 IPv4/IPv6）。
pub fn destination(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            packet[16], packet[17], packet[18], packet[19],
        ))),
        6 if packet.len() >= 40 => {
            let octets: [u8; 16] = packet[24..40].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// 从 IP 包读取源地址，并验证包长与协议头长度一致。
pub fn source(packet: &[u8]) -> Option<IpAddr> {
    if !valid_packet(packet) {
        return None;
    }
    match packet[0] >> 4 {
        4 => Some(IpAddr::V4(Ipv4Addr::new(
            packet[12], packet[13], packet[14], packet[15],
        ))),
        6 => {
            let octets: [u8; 16] = packet[8..24].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

pub fn valid_packet(packet: &[u8]) -> bool {
    match packet.first().copied().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 20 => {
            let header = usize::from(packet[0] & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes([
                packet[2], packet[3],
            ]));
            header >= 20 && total >= header && total == packet.len()
        }
        Some(6) if packet.len() >= 40 => {
            let payload = usize::from(u16::from_be_bytes([
                packet[4], packet[5],
            ]));
            40usize.checked_add(payload) == Some(packet.len())
        }
        _ => false,
    }
}

/// 生成跨进程稳定的流标识，用于把同一条五元组稳定地绑定到一条健康路径。
/// 不要求密码学安全，但载荷字节不参与计算，避免内容变化导致路径抖动。
pub fn flow_hash(packet: &[u8]) -> Option<u64> {
    let version = packet.first()? >> 4;
    match version {
        4 if packet.len() >= 20 => {
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            let total_len =
                usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if ihl < 20 || total_len < ihl || total_len > packet.len() {
                return None;
            }
            let fragment = u16::from_be_bytes([packet[6], packet[7]]);
            let protocol = packet[9];
            let ports = flow_ports(
                &packet[ihl..total_len],
                protocol,
                fragment & 0x1fff == 0,
            );
            Some(hash_flow_parts(
                &packet[12..20],
                protocol,
                ports,
                fragment & 0x1fff != 0,
            ))
        }
        6 if packet.len() >= 40 => {
            let next_header = packet[6];
            let payload_len =
                usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            let end = 40usize.checked_add(payload_len)?;
            if end > packet.len() {
                return None;
            }
            let ports =
                flow_ports(&packet[40..end], next_header, true);
            Some(hash_flow_parts(
                &packet[8..40],
                next_header,
                ports,
                false,
            ))
        }
        _ => None,
    }
}

fn flow_ports(
    transport: &[u8],
    protocol: u8,
    first_fragment: bool,
) -> Option<(u16, u16)> {
    if !first_fragment
        || !matches!(protocol, 6 | 17)
        || transport.len() < 4
    {
        return None;
    }
    Some((
        u16::from_be_bytes([transport[0], transport[1]]),
        u16::from_be_bytes([transport[2], transport[3]]),
    ))
}

fn hash_flow_parts(
    addresses: &[u8],
    protocol: u8,
    ports: Option<(u16, u16)>,
    fragmented: bool,
) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in addresses
        .iter()
        .copied()
        .chain(std::iter::once(protocol))
        .chain(std::iter::once(u8::from(fragmented)))
        .chain(
            ports
                .into_iter()
                .flat_map(|(source, destination)| {
                    [source, destination].into_iter()
                })
                .flat_map(u16::to_be_bytes),
        )
    {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x1000_0000_01b3);
    }
    hash
}

#[cfg(test)]
pub fn source_v4(packet: &[u8]) -> Option<Ipv4Addr> {
    if packet.len() >= 20 && packet[0] >> 4 == 4 {
        Some(Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]))
    } else {
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpDatagram<'a> {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
    pub payload: &'a [u8],
}

/// 解析未分片的 IPv4 UDP 数据报；分片数据报留给系统协议栈处理。
pub fn udp_datagram(packet: &[u8]) -> Option<UdpDatagram<'_>> {
    match packet.first().map(|byte| byte >> 4)? {
        4 => udp_datagram_v4(packet),
        6 => udp_datagram_v6(packet),
        _ => None,
    }
}

fn udp_datagram_v4(packet: &[u8]) -> Option<UdpDatagram<'_>> {
    if packet.len() < 28 || packet[0] >> 4 != 4 || packet[9] != 17 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if ihl < 20
        || total_len > packet.len()
        || total_len < ihl + 8
        || fragment & 0x3fff != 0
    {
        return None;
    }
    let udp = &packet[ihl..total_len];
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len < 8 || udp_len > udp.len() {
        return None;
    }
    Some(UdpDatagram {
        source: IpAddr::V4(Ipv4Addr::new(
            packet[12], packet[13], packet[14], packet[15],
        )),
        destination: IpAddr::V4(Ipv4Addr::new(
            packet[16], packet[17], packet[18], packet[19],
        )),
        source_port: u16::from_be_bytes([udp[0], udp[1]]),
        destination_port: u16::from_be_bytes([udp[2], udp[3]]),
        payload: &udp[8..udp_len],
    })
}

fn udp_datagram_v6(packet: &[u8]) -> Option<UdpDatagram<'_>> {
    if packet.len() < 48 || packet[0] >> 4 != 6 || packet[6] != 17 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let end = 40usize.checked_add(payload_len)?;
    if payload_len < 8 || end > packet.len() {
        return None;
    }
    let udp = &packet[40..end];
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len < 8 || udp_len > udp.len() {
        return None;
    }
    let source = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?);
    let destination =
        Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?);
    Some(UdpDatagram {
        source: IpAddr::V6(source),
        destination: IpAddr::V6(destination),
        source_port: u16::from_be_bytes([udp[0], udp[1]]),
        destination_port: u16::from_be_bytes([udp[2], udp[3]]),
        payload: &udp[8..udp_len],
    })
}

/// 构造 IPv4 UDP 数据报。IPv4 允许 UDP checksum 为 0，解密认证已由
/// BinCore 传输层完成。
pub fn build_udp_packet(
    source: Ipv4Addr,
    source_port: u16,
    destination: Ipv4Addr,
    destination_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let total_len = 20usize.checked_add(8)?.checked_add(payload.len())?;
    if total_len > usize::from(u16::MAX) {
        return None;
    }
    let mut packet = vec![0u8; total_len];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    let sum = checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet[20..22].copy_from_slice(&source_port.to_be_bytes());
    packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
    packet[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    packet[28..].copy_from_slice(payload);
    Some(packet)
}

/// 构造 IPv6 UDP 数据报并填充 RFC 8200 要求的 UDP checksum。
pub fn build_udp_packet_v6(
    source: Ipv6Addr,
    source_port: u16,
    destination: Ipv6Addr,
    destination_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = 8usize.checked_add(payload.len())?;
    let udp_len_u16 = u16::try_from(udp_len).ok()?;
    let mut packet = vec![0u8; 40 + udp_len];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&udp_len_u16.to_be_bytes());
    packet[6] = 17;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());
    packet[40..42].copy_from_slice(&source_port.to_be_bytes());
    packet[42..44].copy_from_slice(&destination_port.to_be_bytes());
    packet[44..46].copy_from_slice(&udp_len_u16.to_be_bytes());
    packet[48..].copy_from_slice(payload);

    let mut pseudo = Vec::with_capacity(40 + udp_len);
    pseudo.extend_from_slice(&source.octets());
    pseudo.extend_from_slice(&destination.octets());
    pseudo.extend_from_slice(&(udp_len as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 17]);
    pseudo.extend_from_slice(&packet[40..]);
    let mut sum = checksum(&pseudo);
    if sum == 0 {
        sum = 0xffff;
    }
    packet[46..48].copy_from_slice(&sum.to_be_bytes());
    Some(packet)
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += u32::from(last) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// 转发时递减 IPv4 TTL / IPv6 Hop Limit；返回 false 表示应丢弃。
pub fn decrement_ttl(packet: &mut [u8]) -> bool {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 20 => {
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            if ihl < 20 || packet.len() < ihl || packet[8] <= 1 {
                return false;
            }
            packet[8] -= 1;
            packet[10] = 0;
            packet[11] = 0;
            let sum = checksum(&packet[..ihl]);
            packet[10] = (sum >> 8) as u8;
            packet[11] = (sum & 0xff) as u8;
            true
        }
        Some(6) if packet.len() >= 40 => {
            if packet[7] <= 1 {
                return false;
            }
            packet[7] -= 1;
            true
        }
        _ => false,
    }
}

/// 读取 IPv4 TTL 或 IPv6 Hop Limit。
pub fn packet_ttl(packet: &[u8]) -> Option<u8> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 20 => {
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            (ihl >= 20 && packet.len() >= ihl).then_some(packet[8])
        }
        Some(6) if packet.len() >= 40 => Some(packet[7]),
        _ => None,
    }
}

/// 恢复端到端转发过程中保留下来的 TTL / Hop Limit，并刷新 IPv4 校验和。
pub fn set_packet_ttl(packet: &mut [u8], ttl: u8) -> bool {
    if ttl == 0 {
        return false;
    }
    match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 20 => {
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            if ihl < 20 || packet.len() < ihl {
                return false;
            }
            packet[8] = ttl;
            packet[10] = 0;
            packet[11] = 0;
            let sum = checksum(&packet[..ihl]);
            packet[10..12].copy_from_slice(&sum.to_be_bytes());
            true
        }
        Some(6) if packet.len() >= 40 => {
            packet[7] = ttl;
            true
        }
        _ => false,
    }
}

/// 构造最小 IPv4 头（测试用）。
#[cfg(test)]
pub fn build_ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, ttl: u8, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut packet = vec![0u8; 20 + payload.len()];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&total_len.to_be_bytes());
    packet[8] = ttl;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&src.octets());
    packet[16..20].copy_from_slice(&dst.octets());
    packet[20..].copy_from_slice(payload);
    let sum = checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_destination_and_source() {
        let packet = build_ipv4_packet(
            Ipv4Addr::new(10, 144, 0, 1),
            Ipv4Addr::new(10, 144, 0, 2),
            64,
            b"hi",
        );
        assert_eq!(
            destination(&packet),
            Some(IpAddr::V4(Ipv4Addr::new(10, 144, 0, 2)))
        );
        assert_eq!(source_v4(&packet), Some(Ipv4Addr::new(10, 144, 0, 1)));
    }

    #[test]
    fn decrements_ttl_and_refreshes_checksum() {
        let mut packet = build_ipv4_packet(
            Ipv4Addr::new(10, 144, 0, 1),
            Ipv4Addr::new(10, 144, 0, 2),
            2,
            b"payload",
        );
        assert!(decrement_ttl(&mut packet));
        assert_eq!(packet[8], 1);
        assert_eq!(checksum(&packet[..20]), 0);
        assert!(!decrement_ttl(&mut packet));
        assert_eq!(packet_ttl(&packet), Some(1));
        assert!(set_packet_ttl(&mut packet, 31));
        assert_eq!(packet[8], 31);
        assert_eq!(checksum(&packet[..20]), 0);
    }

    #[test]
    fn ipv6_hop_limit() {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x60;
        packet[7] = 1;
        assert!(!decrement_ttl(&mut packet));
        packet[7] = 3;
        assert!(decrement_ttl(&mut packet));
        assert_eq!(packet[7], 2);
        assert_eq!(packet_ttl(&packet), Some(2));
        assert!(set_packet_ttl(&mut packet, 17));
        assert_eq!(packet[7], 17);
    }

    #[test]
    fn udp_packet_roundtrip_and_rejects_fragments() {
        let source = Ipv4Addr::new(10, 144, 0, 1);
        let destination = Ipv4Addr::new(10, 144, 0, 2);
        let mut packet =
            build_udp_packet(source, 41000, destination, 8080, b"hello").unwrap();
        let parsed = udp_datagram(&packet).unwrap();
        assert_eq!(parsed.source, IpAddr::V4(source));
        assert_eq!(parsed.destination, IpAddr::V4(destination));
        assert_eq!(parsed.source_port, 41000);
        assert_eq!(parsed.destination_port, 8080);
        assert_eq!(parsed.payload, b"hello");
        packet[6] = 0x20;
        assert!(udp_datagram(&packet).is_none());
    }

    #[test]
    fn ipv6_udp_roundtrip_uses_valid_checksum() {
        let source = "fd00:144::1".parse::<Ipv6Addr>().unwrap();
        let destination = "fd00:144::2".parse::<Ipv6Addr>().unwrap();
        let packet = build_udp_packet_v6(
            source,
            41000,
            destination,
            8080,
            b"hello-v6",
        )
        .unwrap();
        assert_ne!(&packet[46..48], &[0, 0]);
        let parsed = udp_datagram(&packet).unwrap();
        assert_eq!(parsed.source, IpAddr::V6(source));
        assert_eq!(parsed.destination, IpAddr::V6(destination));
        assert_eq!(parsed.source_port, 41000);
        assert_eq!(parsed.destination_port, 8080);
        assert_eq!(parsed.payload, b"hello-v6");
    }

    #[test]
    fn flow_hash_is_stable_for_same_tuple_and_changes_with_payload() {
        let source = Ipv4Addr::new(10, 144, 0, 1);
        let destination = Ipv4Addr::new(10, 144, 0,2);
        let first =
            build_udp_packet(source, 41000, destination, 8080, b"first").unwrap();
        let second =
            build_udp_packet(source, 41000, destination, 8080, b"second").unwrap();
        assert_eq!(flow_hash(&first), flow_hash(&second));
        let other =
            build_udp_packet(source, 41001, destination, 8080, b"first").unwrap();
        assert_ne!(flow_hash(&first), flow_hash(&other));
    }
}
