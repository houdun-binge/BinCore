use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout_at};

use crate::PunchError;

/// RFC 5389 magic cookie。
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const HEADER_LEN: usize = 20;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

fn random_transaction_id() -> [u8; 12] {
    use rand::RngCore;
    let mut id = [0u8; 12];
    let mut rng = rand::rngs::OsRng;
    rng.fill_bytes(&mut id);
    id
}

pub fn encode_binding_request(transaction_id: [u8; 12]) -> [u8; HEADER_LEN] {
    let mut out = [0u8; HEADER_LEN];
    out[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    out[2..4].copy_from_slice(&0u16.to_be_bytes());
    out[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    out[8..20].copy_from_slice(&transaction_id);
    out
}

/// 解析 Binding Request（服务端使用），返回 transaction id。
pub fn parse_binding_request(bytes: &[u8]) -> Result<[u8; 12], PunchError> {
    if bytes.len() != HEADER_LEN {
        return Err(PunchError::Stun("binding request must be 20 bytes"));
    }
    if u16::from_be_bytes([bytes[0], bytes[1]]) != BINDING_REQUEST {
        return Err(PunchError::Stun("not a binding request"));
    }
    if u16::from_be_bytes([bytes[2], bytes[3]]) != 0 {
        return Err(PunchError::Stun("binding request must have empty body"));
    }
    if u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) != STUN_MAGIC_COOKIE {
        return Err(PunchError::Stun("bad magic cookie"));
    }
    let mut transaction_id = [0u8; 12];
    transaction_id.copy_from_slice(&bytes[8..20]);
    Ok(transaction_id)
}

fn push_attribute(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

fn xor_value(addr: SocketAddr, transaction_id: &[u8; 12]) -> Vec<u8> {
    let port = addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match addr.ip() {
        IpAddr::V4(ip) => {
            let mut value = Vec::with_capacity(8);
            value.push(0);
            value.push(0x01);
            value.extend_from_slice(&port.to_be_bytes());
            let xored = u32::from(ip) ^ STUN_MAGIC_COOKIE;
            value.extend_from_slice(&xored.to_be_bytes());
            value
        }
        IpAddr::V6(ip) => {
            let mut value = Vec::with_capacity(20);
            value.push(0);
            value.push(0x02);
            value.extend_from_slice(&port.to_be_bytes());
            let mut mask = [0u8; 16];
            mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..16].copy_from_slice(transaction_id);
            let octets = ip.octets();
            for i in 0..16 {
                value.push(octets[i] ^ mask[i]);
            }
            value
        }
    }
}

/// 构造 Binding Success Response（测试/自建 STUN 服务端使用）。
pub fn encode_binding_success(transaction_id: [u8; 12], mapped: SocketAddr) -> Vec<u8> {
    let mut attrs = Vec::new();
    push_attribute(&mut attrs, ATTR_XOR_MAPPED_ADDRESS, &xor_value(mapped, &transaction_id));
    let mut out = Vec::with_capacity(HEADER_LEN + attrs.len());
    out.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    out.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    out.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(&transaction_id);
    out.extend_from_slice(&attrs);
    out
}

fn decode_xor_value(value: &[u8], transaction_id: &[u8; 12]) -> Result<SocketAddr, PunchError> {
    if value.len() < 4 {
        return Err(PunchError::Stun("xor-mapped-address too short"));
    }
    let family = value[1];
    let port = u16::from_be_bytes([value[2], value[3]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match family {
        0x01 => {
            if value.len() != 8 {
                return Err(PunchError::Stun("bad ipv4 xor-mapped-address length"));
            }
            let xored = u32::from_be_bytes([value[4], value[5], value[6], value[7]]);
            let ip = Ipv4Addr::from(xored ^ STUN_MAGIC_COOKIE);
            Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        0x02 => {
            if value.len() != 20 {
                return Err(PunchError::Stun("bad ipv6 xor-mapped-address length"));
            }
            let mut mask = [0u8; 16];
            mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..16].copy_from_slice(transaction_id);
            let mut octets = [0u8; 16];
            for i in 0..16 {
                octets[i] = value[4 + i] ^ mask[i];
            }
            Ok(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(octets),
                port,
                0,
                0,
            )))
        }
        _ => Err(PunchError::Stun("unknown address family")),
    }
}

fn decode_plain_value(value: &[u8]) -> Result<SocketAddr, PunchError> {
    if value.len() < 4 {
        return Err(PunchError::Stun("mapped-address too short"));
    }
    let family = value[1];
    let port = u16::from_be_bytes([value[2], value[3]]);
    match family {
        0x01 if value.len() == 8 => Ok(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(value[4], value[5], value[6], value[7]),
            port,
        ))),
        0x02 if value.len() == 20 => {
            let octets: [u8; 16] = value[4..20].try_into().unwrap();
            Ok(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(octets),
                port,
                0,
                0,
            )))
        }
        _ => Err(PunchError::Stun("bad mapped-address family or length")),
    }
}

/// 解析 Binding Success Response，并校验 transaction id。
pub fn parse_binding_success(bytes: &[u8], transaction_id: &[u8; 12]) -> Result<SocketAddr, PunchError> {
    if bytes.len() < HEADER_LEN {
        return Err(PunchError::Stun("message shorter than header"));
    }
    let msg_type = u16::from_be_bytes([bytes[0], bytes[1]]);
    if msg_type != BINDING_SUCCESS {
        return Err(PunchError::Stun("not a binding success response"));
    }
    let body_len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    if HEADER_LEN + body_len != bytes.len() {
        return Err(PunchError::Stun("message length mismatch"));
    }
    if u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) != STUN_MAGIC_COOKIE {
        return Err(PunchError::Stun("bad magic cookie"));
    }
    if &bytes[8..20] != transaction_id {
        return Err(PunchError::Stun("transaction id mismatch"));
    }

    let mut found: Option<SocketAddr> = None;
    let mut xor_found = false;
    let mut pos = HEADER_LEN;
    while pos < bytes.len() {
        if bytes.len() - pos < 4 {
            return Err(PunchError::Stun("truncated attribute header"));
        }
        let attr_type = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
        let attr_len = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
        pos += 4;
        if bytes.len() - pos < attr_len {
            return Err(PunchError::Stun("truncated attribute value"));
        }
        let value = &bytes[pos..pos + attr_len];
        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS => {
                found = Some(decode_xor_value(value, transaction_id)?);
                xor_found = true;
            }
            ATTR_MAPPED_ADDRESS if !xor_found => {
                found = Some(decode_plain_value(value)?);
            }
            _ => {}
        }
        let padded = (attr_len + 3) & !3;
        pos = pos.saturating_add(padded);
    }
    found.ok_or(PunchError::Stun("no mapped-address attribute"))
}

/// 向 STUN 服务器查询本机的公网映射地址（UDP）。
pub async fn stun_binding(
    socket: &UdpSocket,
    server: SocketAddr,
    timeout: Duration,
) -> Result<SocketAddr, PunchError> {
    let deadline = Instant::now() + timeout;
    let transaction_id = random_transaction_id();
    let request = encode_binding_request(transaction_id);
    loop {
        if Instant::now() >= deadline {
            return Err(PunchError::StunTimeout(server));
        }
        socket.send_to(&request, server).await?;
        let attempt_until = (Instant::now() + Duration::from_millis(250)).min(deadline);
        while Instant::now() < attempt_until {
            let mut buf = vec![0u8; 1500];
            match timeout_at(attempt_until, socket.recv_from(&mut buf)).await {
                Ok(Ok((n, from))) => {
                    if from != server {
                        continue;
                    }
                    if let Ok(mapped) = parse_binding_success(&buf[..n], &transaction_id) {
                        return Ok(mapped);
                    }
                }
                Ok(Err(err)) => return Err(err.into()),
                Err(_) => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xor_mapping_roundtrip_ipv4_and_ipv6() {
        let txid = [7u8; 12];
        for addr in [
            "203.0.113.9:51820".parse::<SocketAddr>().unwrap(),
            "[2001:db8::1]:41641".parse::<SocketAddr>().unwrap(),
        ] {
            let response = encode_binding_success(txid, addr);
            assert_eq!(parse_binding_success(&response, &txid).unwrap(), addr);
            let other = [8u8; 12];
            assert!(parse_binding_success(&response, &other).is_err());
        }
    }

    #[test]
    fn truncated_or_corrupt_message_is_rejected() {
        let txid = [1u8; 12];
        let response = encode_binding_success(
            txid,
            "192.0.2.1:1234".parse::<SocketAddr>().unwrap(),
        );
        assert!(parse_binding_success(&response[..response.len() - 1], &txid).is_err());
        let mut wrong_magic = response.clone();
        wrong_magic[4] ^= 0xff;
        assert!(parse_binding_success(&wrong_magic, &txid).is_err());
    }
}
