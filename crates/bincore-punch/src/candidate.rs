use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use crate::PunchError;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CandidateKind {
    Host,
    ServerReflexive,
    PeerReflexive,
    Relay,
}

impl CandidateKind {
    fn to_u8(self) -> u8 {
        match self {
            CandidateKind::Host => 1,
            CandidateKind::ServerReflexive => 2,
            CandidateKind::PeerReflexive => 3,
            CandidateKind::Relay => 4,
        }
    }

    fn from_u8(value: u8) -> Result<Self, PunchError> {
        match value {
            1 => Ok(CandidateKind::Host),
            2 => Ok(CandidateKind::ServerReflexive),
            3 => Ok(CandidateKind::PeerReflexive),
            4 => Ok(CandidateKind::Relay),
            _ => Err(PunchError::CandidateDecode("unknown candidate kind")),
        }
    }

    fn base_priority(self) -> u32 {
        match self {
            CandidateKind::Host => 300,
            CandidateKind::PeerReflexive => 200,
            CandidateKind::ServerReflexive => 100,
            CandidateKind::Relay => 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Candidate {
    pub kind: CandidateKind,
    pub addr: SocketAddr,
}

impl Candidate {
    pub fn new(kind: CandidateKind, addr: SocketAddr) -> Self {
        Self { kind, addr }
    }

    pub fn priority(&self) -> u32 {
        self.kind.base_priority() + u32::from(65535 - self.addr.port()) / 256
    }
}

/// 候选列表：`count(u16) || [kind(1) || family(1) || addr || port(2)]...`
pub fn encode_candidates(candidates: &[Candidate]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(candidates.len() as u16).to_be_bytes());
    for candidate in candidates {
        out.push(candidate.kind.to_u8());
        match candidate.addr.ip() {
            IpAddr::V4(ip) => {
                out.push(4);
                out.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out.push(6);
                out.extend_from_slice(&ip.octets());
            }
        }
        out.extend_from_slice(&candidate.addr.port().to_be_bytes());
    }
    out
}

pub fn decode_candidates(bytes: &[u8]) -> Result<Vec<Candidate>, PunchError> {
    if bytes.len() < 2 {
        return Err(PunchError::CandidateDecode("missing count"));
    }
    let count = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    let mut out = Vec::with_capacity(count.min(64));
    let mut pos = 2;
    for _ in 0..count {
        if bytes.len() - pos < 2 {
            return Err(PunchError::CandidateDecode("truncated candidate header"));
        }
        let kind = CandidateKind::from_u8(bytes[pos])?;
        let family = bytes[pos + 1];
        pos += 2;
        let ip = match family {
            4 => {
                if bytes.len() - pos < 4 + 2 {
                    return Err(PunchError::CandidateDecode("truncated ipv4 candidate"));
                }
                let ip = Ipv4Addr::new(bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]);
                pos += 4;
                IpAddr::V4(ip)
            }
            6 => {
                if bytes.len() - pos < 16 + 2 {
                    return Err(PunchError::CandidateDecode("truncated ipv6 candidate"));
                }
                let octets: [u8; 16] = bytes[pos..pos + 16].try_into().unwrap();
                pos += 16;
                IpAddr::V6(Ipv6Addr::from(octets))
            }
            _ => return Err(PunchError::CandidateDecode("unknown address family")),
        };
        let port = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
        pos += 2;
        let addr = match ip {
            IpAddr::V4(ip) => SocketAddr::V4(SocketAddrV4::new(ip, port)),
            IpAddr::V6(ip) => SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)),
        };
        out.push(Candidate { kind, addr });
    }
    if pos != bytes.len() {
        return Err(PunchError::CandidateDecode("trailing bytes"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_list_roundtrip() {
        let list = vec![
            Candidate::new(
                CandidateKind::Host,
                "192.168.1.10:51820".parse().unwrap(),
            ),
            Candidate::new(
                CandidateKind::ServerReflexive,
                "[2001:db8::2]:41000".parse().unwrap(),
            ),
        ];
        let encoded = encode_candidates(&list);
        assert_eq!(decode_candidates(&encoded).unwrap(), list);
        assert!(decode_candidates(&encoded[..encoded.len() - 3]).is_err());
    }

    #[test]
    fn host_candidate_has_higher_priority_than_relay() {
        let host = Candidate::new(CandidateKind::Host, "192.168.1.2:1000".parse().unwrap());
        let relay = Candidate::new(CandidateKind::Relay, "198.51.100.7:1000".parse().unwrap());
        assert!(host.priority() > relay.priority());
    }
}
