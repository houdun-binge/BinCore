use std::net::{IpAddr, Ipv6Addr};

use crate::{NodeId, ProtoError};

pub const E2E_VERSION: u8 = 2;
pub const E2E_HEADER_LEN: usize = E2E_HEADER_LEN_V2;
pub const E2E_HEADER_LEN_V1: usize = 40;
pub const E2E_HEADER_LEN_V2: usize = 52;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum E2eKind {
    Handshake = 1,
    Data = 2,
}

impl E2eKind {
    fn parse(value: u8) -> Result<Self, ProtoError> {
        match value {
            1 => Ok(Self::Handshake),
            2 => Ok(Self::Data),
            other => Err(ProtoError::InvalidE2eKind(other)),
        }
    }
}

/// 多跳叠加层封装：IPv4 使用 v1 的 40 字节兼容头，IPv6 使用 v2 的 52 字节头。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct E2eEnvelope {
    pub kind: E2eKind,
    pub ttl: u8,
    pub src: NodeId,
    pub dst: NodeId,
    pub destination: IpAddr,
    pub body: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct E2eHeader {
    pub kind: E2eKind,
    pub ttl: u8,
    pub src: NodeId,
    pub dst: NodeId,
    pub destination: IpAddr,
    pub header_len: usize,
}

impl E2eEnvelope {
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        if self.ttl == 0 || self.body.is_empty() {
            return Err(ProtoError::InvalidE2eFields);
        }
        let (version, header_len) = match self.destination {
            IpAddr::V4(_) => (1, E2E_HEADER_LEN_V1),
            IpAddr::V6(_) => (E2E_VERSION, E2E_HEADER_LEN_V2),
        };
        let total = header_len.checked_add(self.body.len()).ok_or(
            ProtoError::E2eTooLarge(self.body.len()),
        )?;
        if total > usize::from(u16::MAX) {
            return Err(ProtoError::E2eTooLarge(self.body.len()));
        }
        out.extend_from_slice(&[version, self.kind as u8, self.ttl, 0]);
        out.extend_from_slice(self.src.as_bytes());
        out.extend_from_slice(self.dst.as_bytes());
        match self.destination {
            IpAddr::V4(address) => out.extend_from_slice(&address.octets()),
            IpAddr::V6(address) => out.extend_from_slice(&address.octets()),
        }
        out.extend_from_slice(&self.body);
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::new();
        self.encode_into(&mut out)?;
        Ok(out)
    }

    pub fn decode_header(bytes: &[u8]) -> Result<E2eHeader, ProtoError> {
        let header_len = match bytes.first().copied() {
            Some(1) => E2E_HEADER_LEN_V1,
            Some(version) if version == E2E_VERSION => E2E_HEADER_LEN_V2,
            Some(version) => {
                return Err(ProtoError::UnsupportedE2eVersion(version))
            }
            None => return Err(ProtoError::E2eTooShort(0)),
        };
        if bytes.len() <= header_len {
            return Err(ProtoError::E2eTooShort(bytes.len()));
        }
        let kind = E2eKind::parse(bytes[1])?;
        let ttl = bytes[2];
        if ttl == 0 {
            return Err(ProtoError::InvalidE2eFields);
        }
        let mut src = [0u8; 16];
        src.copy_from_slice(&bytes[4..20]);
        let mut dst = [0u8; 16];
        dst.copy_from_slice(&bytes[20..36]);
        let destination = if header_len == E2E_HEADER_LEN_V1 {
            let octets: [u8; 4] = bytes[36..40].try_into().unwrap();
            IpAddr::V4(std::net::Ipv4Addr::from(octets))
        } else {
            let octets: [u8; 16] = bytes[36..52].try_into().unwrap();
            IpAddr::V6(Ipv6Addr::from(octets))
        };
        Ok(E2eHeader {
            kind,
            ttl,
            src: NodeId(src),
            dst: NodeId(dst),
            destination,
            header_len,
        })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let header = Self::decode_header(bytes)?;
        Ok(Self {
            kind: header.kind,
            ttl: header.ttl,
            src: header.src,
            dst: header.dst,
            destination: header.destination,
            body: bytes[header.header_len..].to_vec(),
        })
    }

    pub fn decode_owned(mut bytes: Vec<u8>) -> Result<Self, ProtoError> {
        let header = Self::decode_header(&bytes)?;
        bytes.copy_within(header.header_len.., 0);
        bytes.truncate(bytes.len() - header.header_len);
        Ok(Self {
            kind: header.kind,
            ttl: header.ttl,
            src: header.src,
            dst: header.dst,
            destination: header.destination,
            body: bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn envelope_roundtrip_and_rejects_invalid_fields() {
        let envelope = E2eEnvelope {
            kind: E2eKind::Data,
            ttl: 63,
            src: NodeId([1; 16]),
            dst: NodeId([2; 16]),
            destination: IpAddr::V4(Ipv4Addr::new(10, 144, 0, 9)),
            body: vec![7, 8, 9],
        };
        let encoded = envelope.encode().unwrap();
        assert_eq!(encoded.len(), E2E_HEADER_LEN_V1 + 3);
        assert_eq!(encoded[0], 1);
        assert_eq!(&encoded[36..40], &[10, 144, 0, 9]);
        assert_eq!(E2eEnvelope::decode(&encoded).unwrap(), envelope);
        let ipv6 = E2eEnvelope {
            destination: "fd00:144::9".parse().unwrap(),
            ..envelope.clone()
        };
        let encoded_v6 = ipv6.encode().unwrap();
        assert_eq!(encoded_v6.len(), E2E_HEADER_LEN_V2 + 3);
        assert_eq!(encoded_v6[0], E2E_VERSION);
        assert_eq!(E2eEnvelope::decode(&encoded_v6).unwrap(), ipv6);

        let mut bad_version = encoded.clone();
        bad_version[0] = 9;
        assert!(matches!(
            E2eEnvelope::decode(&bad_version),
            Err(ProtoError::UnsupportedE2eVersion(9))
        ));
        let mut bad_kind = encoded.clone();
        bad_kind[1] = 0;
        assert!(matches!(
            E2eEnvelope::decode(&bad_kind),
            Err(ProtoError::InvalidE2eKind(0))
        ));
        let mut zero_ttl = envelope;
        zero_ttl.ttl = 0;
        assert!(matches!(
            zero_ttl.encode(),
            Err(ProtoError::InvalidE2eFields)
        ));
        assert!(matches!(
            E2eEnvelope::decode(&encoded[..E2E_HEADER_LEN_V1]),
            Err(ProtoError::E2eTooShort(_))
        ));
    }
}
