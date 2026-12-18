//! 服务器端与客户端共享的信令消息：
//! - 签名的节点记录（候选地址、序列号、TTL）
//! - 与普通候选隔离的签名节点间 QUIC 端点记录
//! - 注册 / 注册确认 / 查询 / 查询响应
//! - 盲转发中继信封

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use bincore_crypto::{node_id_from_public, verify_signature, CryptoError, Identity};
use bincore_proto::NodeId;
use bincore_punch::{decode_candidates, encode_candidates, Candidate, PunchError};
use thiserror::Error;

pub const SIGNAL_MAGIC: [u8; 4] = *b"BCSG";
pub const RELAY_MAGIC: [u8; 4] = *b"BCRL";
pub const MAX_CANDIDATES_PER_RECORD: usize = 32;
pub const MAX_PEERS_PER_PAGE: usize = 32;
const MAX_SIGNAL_PACKET_LEN: usize = 48 * 1024;
const REGISTER_DOMAIN: &[u8] = b"bincore-register-v1";
const QUIC_ENDPOINT_DOMAIN: &[u8] = b"bincore-quic-endpoint-v1";
const MIN_RECORD_LEN: usize = 16 + 16 + 32 + 8 + 4;
pub const MAX_QUIC_ENDPOINTS_PER_RECORD: usize = 16;
const MIN_QUIC_RECORD_LEN: usize = 16 + 16 + 32 + 8 + 4 + 2;
const RECORD_SIGNATURE_LEN: usize = 64;
pub const RELAY_HEADER_LEN: usize = 4 + 16 + 16;

#[derive(Debug, Error)]
pub enum SignalError {
    #[error("signal message too short")]
    TooShort,
    #[error("bad signal magic")]
    BadMagic,
    #[error("unknown signal message kind {0}")]
    UnknownKind(u8),
    #[error("invalid signal message: {0}")]
    Invalid(&'static str),
    #[error("candidate error: {0}")]
    Candidate(#[from] PunchError),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("node id does not match the ed25519 public key")]
    NodeIdMismatch,
}

/// 节点在协调服务器上登记的信息；由节点私钥签名，服务器无法伪造。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerRecord {
    pub network_id: [u8; 16],
    pub node_id: NodeId,
    pub ed25519_public: [u8; 32],
    pub seq: u64,
    pub ttl_secs: u32,
    pub candidates: Vec<Candidate>,
}

impl PeerRecord {
    pub fn body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MIN_RECORD_LEN + 2 + self.candidates.len() * 20);
        out.extend_from_slice(&self.network_id);
        out.extend_from_slice(self.node_id.as_bytes());
        out.extend_from_slice(&self.ed25519_public);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.ttl_secs.to_be_bytes());
        out.extend_from_slice(&encode_candidates(&self.candidates));
        out
    }

    fn decode_body(bytes: &[u8]) -> Result<Self, SignalError> {
        if bytes.len() < MIN_RECORD_LEN {
            return Err(SignalError::Invalid("peer record too short"));
        }
        let mut network_id = [0u8; 16];
        network_id.copy_from_slice(&bytes[0..16]);
        let mut node_id = [0u8; 16];
        node_id.copy_from_slice(&bytes[16..32]);
        let mut ed25519_public = [0u8; 32];
        ed25519_public.copy_from_slice(&bytes[32..64]);
        let seq = u64::from_be_bytes(bytes[64..72].try_into().unwrap());
        let ttl_secs = u32::from_be_bytes(bytes[72..76].try_into().unwrap());
        let candidates = decode_candidates(&bytes[MIN_RECORD_LEN..])?;
        Ok(Self {
            network_id,
            node_id: NodeId(node_id),
            ed25519_public,
            seq,
            ttl_secs,
            candidates,
        })
    }

    pub fn sign(self, identity: &Identity) -> Result<SignedPeerRecord, SignalError> {
        if identity.node_id() != self.node_id
            || identity.ed25519_public() != self.ed25519_public
        {
            return Err(SignalError::Invalid("record does not match signing identity"));
        }
        if self.candidates.len() > MAX_CANDIDATES_PER_RECORD {
            return Err(SignalError::Invalid("too many candidates in peer record"));
        }
        let body = self.body();
        let mut message = Vec::with_capacity(REGISTER_DOMAIN.len() + body.len());
        message.extend_from_slice(REGISTER_DOMAIN);
        message.extend_from_slice(&body);
        let signature = identity.sign(&message);
        Ok(SignedPeerRecord {
            record: self,
            signature,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPeerRecord {
    pub record: PeerRecord,
    pub signature: [u8; 64],
}

impl SignedPeerRecord {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.record.body();
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SignalError> {
        if bytes.len() < MIN_RECORD_LEN + RECORD_SIGNATURE_LEN {
            return Err(SignalError::Invalid("signed peer record too short"));
        }
        let split = bytes.len() - RECORD_SIGNATURE_LEN;
        let record = PeerRecord::decode_body(&bytes[..split])?;
        if record.candidates.len() > MAX_CANDIDATES_PER_RECORD {
            return Err(SignalError::Invalid("too many candidates in peer record"));
        }
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[split..]);
        Ok(Self { record, signature })
    }

    pub fn verify(&self) -> Result<(), SignalError> {
        if self.record.node_id != node_id_from_public(&self.record.ed25519_public) {
            return Err(SignalError::NodeIdMismatch);
        }
        let body = self.record.body();
        let mut message = Vec::with_capacity(REGISTER_DOMAIN.len() + body.len());
        message.extend_from_slice(REGISTER_DOMAIN);
        message.extend_from_slice(&body);
        verify_signature(&self.record.ed25519_public, &message, &self.signature)?;
        Ok(())
    }
}

/// 独立于普通候选列表的 QUIC 监听端点；由节点私钥签名并带独立序列号与 TTL。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerQuicRecord {
    pub network_id: [u8; 16],
    pub node_id: NodeId,
    pub ed25519_public: [u8; 32],
    pub seq: u64,
    pub ttl_secs: u32,
    pub endpoints: Vec<SocketAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPeerQuicRecord {
    pub record: PeerQuicRecord,
    pub signature: [u8; 64],
}

fn encode_quic_endpoints(endpoints: &[SocketAddr]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + endpoints.len() * 19);
    out.extend_from_slice(&(endpoints.len() as u16).to_be_bytes());
    for endpoint in endpoints {
        match endpoint.ip() {
            IpAddr::V4(ip) => {
                out.push(4);
                out.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out.push(6);
                out.extend_from_slice(&ip.octets());
            }
        }
        out.extend_from_slice(&endpoint.port().to_be_bytes());
    }
    out
}

fn decode_quic_endpoints(bytes: &[u8]) -> Result<Vec<SocketAddr>, SignalError> {
    if bytes.len() < 2 {
        return Err(SignalError::Invalid("missing QUIC endpoint count"));
    }
    let count = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
    if count == 0 || count > MAX_QUIC_ENDPOINTS_PER_RECORD {
        return Err(SignalError::Invalid("invalid QUIC endpoint count"));
    }
    let mut endpoints = Vec::with_capacity(count);
    let mut pos = 2usize;
    for _ in 0..count {
        if bytes.len().saturating_sub(pos) < 1 {
            return Err(SignalError::Invalid("truncated QUIC endpoint header"));
        }
        let family = bytes[pos];
        pos += 1;
        let ip = match family {
            4 => {
                if bytes.len().saturating_sub(pos) < 6 {
                    return Err(SignalError::Invalid("truncated QUIC IPv4 endpoint"));
                }
                let ip = Ipv4Addr::new(bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]);
                pos += 4;
                IpAddr::V4(ip)
            }
            6 => {
                if bytes.len().saturating_sub(pos) < 18 {
                    return Err(SignalError::Invalid("truncated QUIC IPv6 endpoint"));
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&bytes[pos..pos + 16]);
                pos += 16;
                IpAddr::V6(Ipv6Addr::from(octets))
            }
            _ => return Err(SignalError::Invalid("unknown QUIC endpoint family")),
        };
        let port = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
        pos += 2;
        let endpoint = match ip {
            IpAddr::V4(ip) => SocketAddr::V4(SocketAddrV4::new(ip, port)),
            IpAddr::V6(ip) => SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)),
        };
        endpoints.push(endpoint);
    }
    if pos != bytes.len() {
        return Err(SignalError::Invalid("trailing QUIC endpoint bytes"));
    }
    Ok(endpoints)
}

impl PeerQuicRecord {
    fn body(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(MIN_QUIC_RECORD_LEN + self.endpoints.len() * 19);
        out.extend_from_slice(&self.network_id);
        out.extend_from_slice(self.node_id.as_bytes());
        out.extend_from_slice(&self.ed25519_public);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.ttl_secs.to_be_bytes());
        out.extend_from_slice(&encode_quic_endpoints(&self.endpoints));
        out
    }

    fn decode_body(bytes: &[u8]) -> Result<Self, SignalError> {
        if bytes.len() < MIN_QUIC_RECORD_LEN {
            return Err(SignalError::Invalid("QUIC endpoint record too short"));
        }
        let mut network_id = [0u8; 16];
        network_id.copy_from_slice(&bytes[0..16]);
        let mut node_id = [0u8; 16];
        node_id.copy_from_slice(&bytes[16..32]);
        let mut ed25519_public = [0u8; 32];
        ed25519_public.copy_from_slice(&bytes[32..64]);
        let seq = u64::from_be_bytes(bytes[64..72].try_into().unwrap());
        let ttl_secs = u32::from_be_bytes(bytes[72..76].try_into().unwrap());
        let endpoints = decode_quic_endpoints(&bytes[76..])?;
        Ok(Self {
            network_id,
            node_id: NodeId(node_id),
            ed25519_public,
            seq,
            ttl_secs,
            endpoints,
        })
    }

    pub fn sign(self, identity: &Identity) -> Result<SignedPeerQuicRecord, SignalError> {
        if identity.node_id() != self.node_id
            || identity.ed25519_public() != self.ed25519_public
        {
            return Err(SignalError::Invalid(
                "QUIC endpoint record does not match signing identity",
            ));
        }
        if self.endpoints.is_empty()
            || self.endpoints.len() > MAX_QUIC_ENDPOINTS_PER_RECORD
        {
            return Err(SignalError::Invalid(
                "invalid QUIC endpoint count in record",
            ));
        }
        let body = self.body();
        let mut message = Vec::with_capacity(QUIC_ENDPOINT_DOMAIN.len() + body.len());
        message.extend_from_slice(QUIC_ENDPOINT_DOMAIN);
        message.extend_from_slice(&body);
        let signature = identity.sign(&message);
        Ok(SignedPeerQuicRecord {
            record: self,
            signature,
        })
    }
}

impl SignedPeerQuicRecord {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.record.body();
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SignalError> {
        if bytes.len() < MIN_QUIC_RECORD_LEN + RECORD_SIGNATURE_LEN {
            return Err(SignalError::Invalid(
                "signed QUIC endpoint record too short",
            ));
        }
        let split = bytes.len() - RECORD_SIGNATURE_LEN;
        let record = PeerQuicRecord::decode_body(&bytes[..split])?;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[split..]);
        Ok(Self { record, signature })
    }

    pub fn verify(&self) -> Result<(), SignalError> {
        if self.record.endpoints.is_empty()
            || self.record.endpoints.len() > MAX_QUIC_ENDPOINTS_PER_RECORD
        {
            return Err(SignalError::Invalid(
                "invalid QUIC endpoint count in record",
            ));
        }
        if self.record.node_id != node_id_from_public(&self.record.ed25519_public) {
            return Err(SignalError::NodeIdMismatch);
        }
        let body = self.record.body();
        let mut message = Vec::with_capacity(QUIC_ENDPOINT_DOMAIN.len() + body.len());
        message.extend_from_slice(QUIC_ENDPOINT_DOMAIN);
        message.extend_from_slice(&body);
        verify_signature(&self.record.ed25519_public, &message, &self.signature)?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignalMessage {
    Register(SignedPeerRecord),
    RegisterAck { accepted: bool },
    Lookup {
        network_id: [u8; 16],
        target: NodeId,
    },
    LookupResponse {
        record: Option<SignedPeerRecord>,
    },
    ListPeers {
        network_id: [u8; 16],
        after: Option<NodeId>,
        limit: u16,
    },
    ListPeersResponse {
        records: Vec<SignedPeerRecord>,
        next: Option<NodeId>,
    },
}

impl SignalMessage {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&SIGNAL_MAGIC);
        match self {
            SignalMessage::Register(record) => {
                out.push(1);
                out.extend_from_slice(&record.encode());
            }
            SignalMessage::RegisterAck { accepted } => {
                out.push(2);
                out.push(u8::from(*accepted));
            }
            SignalMessage::Lookup { network_id, target } => {
                out.push(3);
                out.extend_from_slice(network_id);
                out.extend_from_slice(target.as_bytes());
            }
            SignalMessage::LookupResponse { record } => {
                out.push(4);
                match record {
                    Some(record) => {
                        out.push(1);
                        out.extend_from_slice(&record.encode());
                    }
                    None => out.push(0),
                }
            }
            SignalMessage::ListPeers {
                network_id,
                after,
                limit,
            } => {
                out.push(5);
                out.extend_from_slice(network_id);
                match after {
                    Some(node_id) => {
                        out.push(1);
                        out.extend_from_slice(node_id.as_bytes());
                    }
                    None => out.push(0),
                }
                out.extend_from_slice(&limit.to_be_bytes());
            }
            SignalMessage::ListPeersResponse { records, next } => {
                out.push(6);
                out.extend_from_slice(&(records.len() as u16).to_be_bytes());
                for record in records {
                    let encoded = record.encode();
                    out.extend_from_slice(&(encoded.len() as u16).to_be_bytes());
                    out.extend_from_slice(&encoded);
                }
                match next {
                    Some(node_id) => {
                        out.push(1);
                        out.extend_from_slice(node_id.as_bytes());
                    }
                    None => out.push(0),
                }
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SignalError> {
        if bytes.len() > MAX_SIGNAL_PACKET_LEN {
            return Err(SignalError::Invalid("signal packet exceeds size limit"));
        }
        if bytes.len() < 5 {
            return Err(SignalError::TooShort);
        }
        if bytes[..4] != SIGNAL_MAGIC {
            return Err(SignalError::BadMagic);
        }
        let payload = &bytes[5..];
        match bytes[4] {
            1 => Ok(SignalMessage::Register(SignedPeerRecord::decode(payload)?)),
            2 => {
                if payload.len() != 1 {
                    return Err(SignalError::Invalid("register ack length"));
                }
                Ok(SignalMessage::RegisterAck {
                    accepted: payload[0] != 0,
                })
            }
            3 => {
                if payload.len() != 32 {
                    return Err(SignalError::Invalid("lookup length"));
                }
                let mut network_id = [0u8; 16];
                network_id.copy_from_slice(&payload[0..16]);
                let mut target = [0u8; 16];
                target.copy_from_slice(&payload[16..32]);
                Ok(SignalMessage::Lookup {
                    network_id,
                    target: NodeId(target),
                })
            }
            4 => {
                if payload.is_empty() {
                    return Err(SignalError::Invalid("lookup response empty"));
                }
                if payload[0] == 0 {
                    if payload.len() != 1 {
                        return Err(SignalError::Invalid("lookup response trailing bytes"));
                    }
                    Ok(SignalMessage::LookupResponse { record: None })
                } else {
                    Ok(SignalMessage::LookupResponse {
                        record: Some(SignedPeerRecord::decode(&payload[1..])?),
                    })
                }
            }
            5 => {
                if payload.len() < 19 {
                    return Err(SignalError::Invalid("list peers too short"));
                }
                let mut network_id = [0u8; 16];
                network_id.copy_from_slice(&payload[0..16]);
                let after = match payload[16] {
                    0 => {
                        if payload.len() != 19 {
                            return Err(SignalError::Invalid(
                                "list peers length",
                            ));
                        }
                        None
                    }
                    1 => {
                        if payload.len() != 35 {
                            return Err(SignalError::Invalid("list peers cursor length"));
                        }
                        let mut node_id = [0u8; 16];
                        node_id.copy_from_slice(&payload[17..33]);
                        let limit =
                            u16::from_be_bytes([payload[33], payload[34]]);
                        return Self::decode_list(
                            network_id,
                            Some(NodeId(node_id)),
                            limit,
                        );
                    }
                    _ => {
                        return Err(SignalError::Invalid(
                            "list peers cursor marker",
                        ))
                    }
                };
                let limit = u16::from_be_bytes([payload[17], payload[18]]);
                Self::decode_list(network_id, after, limit)
            }
            6 => Self::decode_list_response(payload),
            kind => Err(SignalError::UnknownKind(kind)),
        }
    }

    fn decode_list(
        network_id: [u8; 16],
        after: Option<NodeId>,
        limit: u16,
    ) -> Result<Self, SignalError> {
        if limit == 0 || usize::from(limit) > MAX_PEERS_PER_PAGE {
            return Err(SignalError::Invalid("list peers limit"));
        }
        Ok(SignalMessage::ListPeers {
            network_id,
            after,
            limit,
        })
    }

    fn decode_list_response(payload: &[u8]) -> Result<Self, SignalError> {
        if payload.len() < 3 {
            return Err(SignalError::Invalid("list peers response too short"));
        }
        let count = usize::from(u16::from_be_bytes([payload[0], payload[1]]));
        if count > MAX_PEERS_PER_PAGE {
            return Err(SignalError::Invalid("too many peers in list response"));
        }
        let mut pos = 2;
        let mut records = Vec::with_capacity(count);
        for _ in 0..count {
            if payload.len() - pos < 2 {
                return Err(SignalError::Invalid("list peers response truncated"));
            }
            let len =
                usize::from(u16::from_be_bytes([payload[pos], payload[pos + 1]]));
            pos += 2;
            if payload.len() - pos < len {
                return Err(SignalError::Invalid("list peers response truncated"));
            }
            let record = SignedPeerRecord::decode(&payload[pos..pos + len])?;
            if record.record.candidates.len() > MAX_CANDIDATES_PER_RECORD {
                return Err(SignalError::Invalid(
                    "too many candidates in peer record",
                ));
            }
            records.push(record);
            pos += len;
        }
        if payload.len() - pos < 1 {
            return Err(SignalError::Invalid(
                "list peers response missing cursor",
            ));
        }
        let next = match payload[pos] {
            0 if payload.len() - pos == 1 => None,
            1 if payload.len() - pos == 17 => {
                let mut node_id = [0u8; 16];
                node_id.copy_from_slice(&payload[pos + 1..pos + 17]);
                Some(NodeId(node_id))
            }
            _ => {
                return Err(SignalError::Invalid(
                    "list peers response cursor",
                ))
            }
        };
        Ok(SignalMessage::ListPeersResponse { records, next })
    }
}

/// 中继信封：服务器只按 src/dst 节点 ID 转发，不解析也不解密 payload。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayEnvelope {
    pub src: NodeId,
    pub dst: NodeId,
    pub payload: Vec<u8>,
}

impl RelayEnvelope {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RELAY_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&RELAY_MAGIC);
        out.extend_from_slice(self.src.as_bytes());
        out.extend_from_slice(self.dst.as_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode_endpoints(
        bytes: &[u8],
    ) -> Result<(NodeId, NodeId), SignalError> {
        if bytes.len() < RELAY_HEADER_LEN {
            return Err(SignalError::TooShort);
        }
        if bytes[..4] != RELAY_MAGIC {
            return Err(SignalError::BadMagic);
        }
        let mut src = [0u8; 16];
        src.copy_from_slice(&bytes[4..20]);
        let mut dst = [0u8; 16];
        dst.copy_from_slice(&bytes[20..36]);
        Ok((NodeId(src), NodeId(dst)))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SignalError> {
        let (src, dst) = Self::decode_endpoints(bytes)?;
        Ok(Self {
            src,
            dst,
            payload: bytes[RELAY_HEADER_LEN..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bincore_punch::CandidateKind;

    fn record(identity: &Identity) -> PeerRecord {
        PeerRecord {
            network_id: [7u8; 16],
            node_id: identity.node_id(),
            ed25519_public: identity.ed25519_public(),
            seq: 1,
            ttl_secs: 120,
            candidates: vec![Candidate::new(
                CandidateKind::Host,
                "192.168.1.20:51820".parse().unwrap(),
            )],
        }
    }

    #[test]
    fn signed_record_roundtrip_and_verify() {
        let identity = Identity::from_seed([1u8; 32]);
        let signed = record(&identity).sign(&identity).unwrap();
        signed.verify().unwrap();
        let encoded = signed.encode();
        let decoded = SignedPeerRecord::decode(&encoded).unwrap();
        assert_eq!(decoded, signed);
        decoded.verify().unwrap();
        let mut tampered = decoded.clone();
        tampered.record.ttl_secs += 1;
        assert!(tampered.verify().is_err());
    }

    #[test]
    fn signed_quic_record_roundtrip_and_verify() {
        let identity = Identity::from_seed([8u8; 32]);
        let signed = PeerQuicRecord {
            network_id: [7u8; 16],
            node_id: identity.node_id(),
            ed25519_public: identity.ed25519_public(),
            seq: 9,
            ttl_secs: 120,
            endpoints: vec![
                "192.168.1.20:51821".parse().unwrap(),
                "[2001:db8::20]:51821".parse().unwrap(),
            ],
        }
        .sign(&identity)
        .unwrap();
        signed.verify().unwrap();
        let encoded = signed.encode();
        assert!(encoded.len() <= 512);
        let decoded = SignedPeerQuicRecord::decode(&encoded).unwrap();
        assert_eq!(decoded, signed);
        decoded.verify().unwrap();

        let mut tampered = decoded;
        tampered.record.seq += 1;
        assert!(tampered.verify().is_err());

        let mut too_many = PeerQuicRecord {
            network_id: [7u8; 16],
            node_id: identity.node_id(),
            ed25519_public: identity.ed25519_public(),
            seq: 10,
            ttl_secs: 120,
            endpoints: vec![
                "192.168.1.20:51821".parse().unwrap();
                MAX_QUIC_ENDPOINTS_PER_RECORD + 1
            ],
        };
        assert!(too_many.clone().sign(&identity).is_err());
        too_many.endpoints.clear();
        assert!(too_many.sign(&identity).is_err());
    }

    #[test]
    fn signal_messages_roundtrip() {
        let identity = Identity::from_seed([2u8; 32]);
        let signed = record(&identity).sign(&identity).unwrap();
        for message in [
            SignalMessage::Register(signed.clone()),
            SignalMessage::RegisterAck { accepted: true },
            SignalMessage::RegisterAck { accepted: false },
            SignalMessage::Lookup {
                network_id: [7u8; 16],
                target: identity.node_id(),
            },
            SignalMessage::LookupResponse {
                record: Some(signed),
            },
            SignalMessage::LookupResponse { record: None },
            SignalMessage::ListPeers {
                network_id: [7u8; 16],
                after: None,
                limit: 16,
            },
            SignalMessage::ListPeers {
                network_id: [7u8; 16],
                after: Some(NodeId([3u8; 16])),
                limit: MAX_PEERS_PER_PAGE as u16,
            },
            SignalMessage::ListPeersResponse {
                records: Vec::new(),
                next: None,
            },
            SignalMessage::ListPeersResponse {
                records: vec![
                    record(&Identity::from_seed([3u8; 32]))
                        .sign(&Identity::from_seed([3u8; 32]))
                        .unwrap(),
                    record(&Identity::from_seed([4u8; 32]))
                        .sign(&Identity::from_seed([4u8; 32]))
                        .unwrap(),
                ],
                next: Some(NodeId([9u8; 16])),
            },
        ] {
            let bytes = message.encode();
            assert_eq!(SignalMessage::decode(&bytes).unwrap(), message);
        }
    }

    #[test]
    fn peer_list_decode_rejects_excessive_or_truncated_data() {
        let too_many = SignalMessage::ListPeers {
            network_id: [1u8; 16],
            after: None,
            limit: (MAX_PEERS_PER_PAGE + 1) as u16,
        }
        .encode();
        assert!(SignalMessage::decode(&too_many).is_err());

        let identity = Identity::from_seed([5u8; 32]);
        let signed = record(&identity).sign(&identity).unwrap();
        let valid = SignalMessage::ListPeersResponse {
            records: vec![signed],
            next: None,
        }
        .encode();
        assert!(SignalMessage::decode(&valid[..valid.len() - 1]).is_err());

        let mut excessive = SignalMessage::ListPeersResponse {
            records: Vec::new(),
            next: None,
        }
        .encode();
        excessive[5..7].copy_from_slice(&((MAX_PEERS_PER_PAGE + 1) as u16).to_be_bytes());
        assert!(SignalMessage::decode(&excessive).is_err());
    }

    #[test]
    fn peer_record_rejects_more_than_candidate_limit() {
        let identity = Identity::from_seed([6u8; 32]);
        let mut peer_record = record(&identity);
        peer_record.candidates = vec![
            Candidate::new(
                CandidateKind::Host,
                "192.168.1.2:51820".parse().unwrap(),
            );
            MAX_CANDIDATES_PER_RECORD + 1
        ];
        assert!(peer_record.sign(&identity).is_err());
    }

    #[test]
    fn relay_envelope_roundtrip() {
        let envelope = RelayEnvelope {
            src: NodeId([1u8; 16]),
            dst: NodeId([2u8; 16]),
            payload: vec![9, 8, 7],
        };
        let bytes = envelope.encode();
        assert_eq!(RelayEnvelope::decode(&bytes).unwrap(), envelope);
        assert_eq!(
            RelayEnvelope::decode_endpoints(&bytes).unwrap(),
            (envelope.src, envelope.dst)
        );
    }
}
