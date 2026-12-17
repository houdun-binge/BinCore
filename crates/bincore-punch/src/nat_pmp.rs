use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::{timeout_at, Instant};

use crate::PunchError;

pub const NAT_PMP_PORT: u16 = 5351;
const VERSION: u8 = 0;
const OPCODE_UDP_MAPPING: u8 = 1;
const OPCODE_UDP_MAPPING_RESPONSE: u8 = 128;
const REQUEST_LEN: usize = 12;
const RESPONSE_LEN: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortMapping {
    pub gateway: SocketAddr,
    pub external_address: Ipv4Addr,
    pub internal_port: u16,
    pub external_port: u16,
    pub lifetime_secs: u32,
}

pub fn encode_request(
    internal_port: u16,
    suggested_external_port: u16,
    lifetime_secs: u32,
) -> [u8; REQUEST_LEN] {
    let mut out = [0u8; REQUEST_LEN];
    out[0] = VERSION;
    out[1] = OPCODE_UDP_MAPPING;
    out[4..6].copy_from_slice(&internal_port.to_be_bytes());
    out[6..8].copy_from_slice(&suggested_external_port.to_be_bytes());
    out[8..12].copy_from_slice(&lifetime_secs.to_be_bytes());
    out
}

pub fn parse_response(
    bytes: &[u8],
) -> Result<(u16, u16, u32), PunchError> {
    let raw = parse_raw_response(bytes)?;
    if raw.internal_port == 0 || raw.external_port == 0 {
        return Err(PunchError::NatPmp(
            "mapping response contains a zero port",
        ));
    }
    let internal_port = raw.internal_port;
    let external_port = raw.external_port;
    let lifetime_secs = raw.lifetime_secs;
    Ok((internal_port, external_port, lifetime_secs))
}

pub fn parse_mapping_response(
    bytes: &[u8],
) -> Result<(Ipv4Addr, u16, u16, u32), PunchError> {
    let raw = parse_raw_response(bytes)?;
    if raw.internal_port == 0 || raw.external_port == 0 {
        return Err(PunchError::NatPmp(
            "mapping response contains a zero port",
        ));
    }
    if raw.external_address.is_unspecified() {
        return Err(PunchError::NatPmp(
            "mapping response contains an unspecified external address",
        ));
    }
    Ok((
        raw.external_address,
        raw.internal_port,
        raw.external_port,
        raw.lifetime_secs,
    ))
}

pub fn parse_deletion_response(
    bytes: &[u8],
    expected_internal_port: u16,
) -> Result<(), PunchError> {
    let raw = parse_raw_response(bytes)?;
    if raw.internal_port != expected_internal_port {
        return Err(PunchError::NatPmp(
            "deletion response is for a different internal port",
        ));
    }
    if raw.lifetime_secs != 0 {
        return Err(PunchError::NatPmp(
            "delete mapping returned a non-zero lifetime",
        ));
    }
    Ok(())
}

struct RawResponse {
    external_address: Ipv4Addr,
    internal_port: u16,
    external_port: u16,
    lifetime_secs: u32,
}

fn parse_raw_response(bytes: &[u8]) -> Result<RawResponse, PunchError> {
    if bytes.len() != RESPONSE_LEN {
        return Err(PunchError::NatPmp(
            "mapping response must be 16 bytes",
        ));
    }
    if bytes[0] != VERSION {
        return Err(PunchError::NatPmp(
            "unsupported NAT-PMP version",
        ));
    }
    if bytes[1] != OPCODE_UDP_MAPPING_RESPONSE {
        return Err(PunchError::NatPmp(
            "unexpected NAT-PMP response opcode",
        ));
    }
    let result = u16::from_be_bytes([bytes[2], bytes[3]]);
    if result != 0 {
        return Err(PunchError::NatPmpResult(result));
    }
    let internal_port = u16::from_be_bytes([bytes[8], bytes[9]]);
    let external_port = u16::from_be_bytes([bytes[10], bytes[11]]);
    let lifetime_secs =
        u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let external_address =
        Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
    Ok(RawResponse {
        external_address,
        internal_port,
        external_port,
        lifetime_secs,
    })
}

pub async fn request_udp_mapping(
    socket: &UdpSocket,
    gateway: SocketAddr,
    internal_port: u16,
    suggested_external_port: u16,
    lifetime_secs: u32,
    timeout: Duration,
) -> Result<PortMapping, PunchError> {
    if internal_port == 0 {
        return Err(PunchError::NatPmp(
            "internal mapping port must not be zero",
        ));
    }
    let request =
        encode_request(internal_port, suggested_external_port, lifetime_secs);
    let deadline = Instant::now() + timeout;
    loop {
        if Instant::now() >= deadline {
            return Err(PunchError::NatPmpTimeout(gateway));
        }
        socket.send_to(&request, gateway).await?;
        let attempt_until =
            (Instant::now() + Duration::from_millis(250)).min(deadline);
        while Instant::now() < attempt_until {
            let mut buffer = [0u8; 64];
            match timeout_at(
                attempt_until,
                socket.recv_from(&mut buffer),
            )
            .await
            {
                Ok(Ok((length, from))) => {
                    if from != gateway {
                        continue;
                    }
                    let (
                        external_address,
                        internal,
                        external,
                        lifetime,
                    ) = parse_mapping_response(&buffer[..length])?;
                    if internal != internal_port {
                        continue;
                    }
                    return Ok(PortMapping {
                        gateway,
                        external_address,
                        internal_port: internal,
                        external_port: external,
                        lifetime_secs: lifetime,
                    });
                }
                Ok(Err(error)) => return Err(error.into()),
                Err(_) => break,
            }
        }
    }
}

pub async fn delete_udp_mapping(
    socket: &UdpSocket,
    gateway: SocketAddr,
    internal_port: u16,
    timeout: Duration,
) -> Result<(), PunchError> {
    let request = encode_request(internal_port, 0, 0);
    let deadline = Instant::now() + timeout;
    loop {
        if Instant::now() >= deadline {
            return Err(PunchError::NatPmpTimeout(gateway));
        }
        socket.send_to(&request, gateway).await?;
        let attempt_until =
            (Instant::now() + Duration::from_millis(250)).min(deadline);
        while Instant::now() < attempt_until {
            let mut buffer = [0u8; 64];
            match timeout_at(
                attempt_until,
                socket.recv_from(&mut buffer),
            )
            .await
            {
                Ok(Ok((length, from))) => {
                    if from != gateway {
                        continue;
                    }
                    if parse_deletion_response(
                        &buffer[..length],
                        internal_port,
                    )
                    .is_ok()
                    {
                        return Ok(());
                    }
                }
                Ok(Err(error)) => return Err(error.into()),
                Err(_) => break,
            }
        }
    }
}

pub fn parse_default_gateway_route_output(
    output: &str,
) -> Option<Ipv4Addr> {
    for line in output.lines() {
        let columns: Vec<&str> = line.split_whitespace().collect();
        if columns.len() >= 4
            && columns[0] == "0.0.0.0"
            && columns[1] == "0.0.0.0"
        {
            if let Ok(gateway) = columns[2].parse::<Ipv4Addr>() {
                return Some(gateway);
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn parse_linux_route_table(output: &str) -> Option<Ipv4Addr> {
    for line in output.lines().skip(1) {
        let columns: Vec<&str> = line.split_whitespace().collect();
        if columns.len() < 8
            || columns[1] != "00000000"
            || columns[7] != "00000000"
            || u16::from_str_radix(columns[3], 16)
                .ok()
                .is_none_or(|flags| flags & 0x1 == 0)
        {
            continue;
        }
        let Ok(raw) = u32::from_str_radix(columns[2], 16) else {
            continue;
        };
        return Some(Ipv4Addr::from(raw.to_le_bytes()));
    }
    None
}

pub fn discover_default_gateway() -> Option<Ipv4Addr> {
    #[cfg(windows)]
    {
        let output = std::process::Command::new("route")
            .args(["print", "-4", "0.0.0.0"])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        return parse_default_gateway_route_output(
            &String::from_utf8_lossy(&output.stdout),
        );
    }
    #[cfg(target_os = "linux")]
    {
        let output = std::fs::read_to_string("/proc/net/route").ok()?;
        return parse_linux_route_table(&output);
    }
    #[allow(unreachable_code)]
    None
}

pub fn gateway_socket(gateway: Ipv4Addr) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(gateway), NAT_PMP_PORT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_parses_mapping_messages() {
        let request = encode_request(51820, 51821, 3600);
        assert_eq!(&request[..4], &[0, 1, 0, 0]);
        assert_eq!(&request[4..6], &51820u16.to_be_bytes());
        assert_eq!(&request[6..8], &51821u16.to_be_bytes());
        assert_eq!(&request[8..12], &3600u32.to_be_bytes());
        let mut response = [0u8; 16];
        response[1] = 128;
        response[4..8].copy_from_slice(&[198, 51, 100, 9]);
        response[8..10].copy_from_slice(&51820u16.to_be_bytes());
        response[10..12].copy_from_slice(&51821u16.to_be_bytes());
        response[12..16].copy_from_slice(&3600u32.to_be_bytes());
        assert_eq!(parse_response(&response).unwrap(), (51820, 51821, 3600));
        assert_eq!(
            parse_mapping_response(&response).unwrap(),
            (
                Ipv4Addr::new(198, 51, 100, 9),
                51820,
                51821,
                3600
            )
        );
        response[3] = 2;
        assert!(matches!(
            parse_response(&response),
            Err(PunchError::NatPmpResult(2))
        ));
        response[3] = 0;
        response[8..10].copy_from_slice(&51820u16.to_be_bytes());
        response[10..12].copy_from_slice(&0u16.to_be_bytes());
        response[12..16].copy_from_slice(&0u32.to_be_bytes());
        assert!(parse_response(&response).is_err());
        parse_deletion_response(&response, 51820).unwrap();
        assert!(parse_deletion_response(&response, 51821).is_err());
    }

    #[test]
    fn parses_default_gateway_output() {
        let sample = "\
IPv4 Route Table
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1      192.168.1.20     25
";
        assert_eq!(
            parse_default_gateway_route_output(sample),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
        assert_eq!(parse_default_gateway_route_output("no routes"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parses_linux_default_gateway() {
        let sample = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\n";
        assert_eq!(
            parse_linux_route_table(sample),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
    }
}
