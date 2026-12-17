use bincore_crypto::{node_id_from_public, verify_signature, CryptoError, Identity};
use bincore_proto::NodeId;

use crate::{IpPrefix, RouteError};

pub const LSA_VERSION: u8 = 2;
const LSA_VERSION_V1: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link {
    pub neighbor: NodeId,
    pub cost: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkStateAnnouncement {
    pub origin: NodeId,
    pub seq: u64,
    pub links: Vec<Link>,
    pub prefixes: Vec<IpPrefix>,
}

impl LinkStateAnnouncement {
    pub fn encode(&self) -> Result<Vec<u8>, RouteError> {
        if self.links.len() > u16::MAX as usize || self.prefixes.len() > u16::MAX as usize {
            return Err(RouteError::TooManyEntries);
        }
        let has_ipv6 = self.prefixes.iter().any(IpPrefix::is_v6);
        let version = if has_ipv6 { LSA_VERSION } else { LSA_VERSION_V1 };
        let mut out = Vec::with_capacity(
            1 + 16 + 8 + 2 + self.links.len() * 20 + 2 + self.prefixes.len() * 18,
        );
        out.push(version);
        out.extend_from_slice(self.origin.as_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&(self.links.len() as u16).to_be_bytes());
        for link in &self.links {
            out.extend_from_slice(link.neighbor.as_bytes());
            out.extend_from_slice(&link.cost.to_be_bytes());
        }
        out.extend_from_slice(&(self.prefixes.len() as u16).to_be_bytes());
        for prefix in &self.prefixes {
            if version == LSA_VERSION_V1 {
                let IpPrefix::V4(prefix) = prefix else {
                    unreachable!("v1 LSA is selected only for IPv4 prefixes");
                };
                out.extend_from_slice(&prefix.addr().octets());
            } else {
                match prefix {
                    IpPrefix::V4(prefix) => {
                        out.push(4);
                        out.extend_from_slice(&prefix.addr().octets());
                    }
                    IpPrefix::V6(prefix) => {
                        out.push(6);
                        out.extend_from_slice(&prefix.addr().octets());
                    }
                }
            }
            out.push(prefix.len());
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RouteError> {
        let mut cursor = Cursor::new(bytes);
        let version = cursor.u8()?;
        if version != LSA_VERSION && version != LSA_VERSION_V1 {
            return Err(RouteError::Decode("unsupported lsa version"));
        }
        let mut origin = [0u8; 16];
        origin.copy_from_slice(cursor.take(16)?);
        let seq = cursor.u64()?;
        let link_count = cursor.u16()? as usize;
        let mut links = Vec::with_capacity(link_count.min(1024));
        for _ in 0..link_count {
            let mut neighbor = [0u8; 16];
            neighbor.copy_from_slice(cursor.take(16)?);
            let cost = cursor.u32()?;
            links.push(Link {
                neighbor: NodeId(neighbor),
                cost,
            });
        }
        let prefix_count = cursor.u16()? as usize;
        let mut prefixes = Vec::with_capacity(prefix_count.min(1024));
        for _ in 0..prefix_count {
            let prefix = if version == LSA_VERSION_V1 {
                let octets: [u8; 4] = cursor.take(4)?.try_into().unwrap();
                IpPrefix::new(
                    std::net::IpAddr::V4(std::net::Ipv4Addr::from(octets)),
                    cursor.u8()?,
                )
            } else {
                let family = cursor.u8()?;
                match family {
                    4 => {
                        let octets: [u8; 4] =
                            cursor.take(4)?.try_into().unwrap();
                        let len = cursor.u8()?;
                        IpPrefix::new(
                            std::net::IpAddr::V4(
                                std::net::Ipv4Addr::from(octets),
                            ),
                            len,
                        )
                    }
                    6 => {
                        let octets: [u8; 16] =
                            cursor.take(16)?.try_into().unwrap();
                        let len = cursor.u8()?;
                        IpPrefix::new(
                            std::net::IpAddr::V6(
                                std::net::Ipv6Addr::from(octets),
                            ),
                            len,
                        )
                    }
                    _ => Err(RouteError::Decode(
                        "unsupported prefix address family",
                    )),
                }
            }
            .map_err(|_| RouteError::Decode("invalid prefix length"))?;
            prefixes.push(prefix);
        }
        if !cursor.is_empty() {
            return Err(RouteError::Decode("trailing bytes"));
        }
        Ok(Self {
            origin: NodeId(origin),
            seq,
            links,
            prefixes,
        })
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], RouteError> {
        if self.bytes.len() - self.pos < n {
            return Err(RouteError::Decode("truncated lsa"));
        }
        let slice = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, RouteError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, RouteError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32, RouteError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64, RouteError> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn is_empty(&self) -> bool {
        self.pos == self.bytes.len()
    }
}

/// 签名后的链路状态公告：`announcement || origin_public(32) || signature(64)`。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedLsa {
    pub announcement: LinkStateAnnouncement,
    pub origin_public: [u8; 32],
    pub signature: [u8; 64],
}

impl SignedLsa {
    pub fn sign(
        announcement: LinkStateAnnouncement,
        identity: &Identity,
    ) -> Result<Self, RouteError> {
        let bytes = announcement.encode()?;
        let signature = identity.sign(&bytes);
        Ok(Self {
            announcement,
            origin_public: identity.ed25519_public(),
            signature,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, RouteError> {
        let mut out = self.announcement.encode()?;
        out.extend_from_slice(&self.origin_public);
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RouteError> {
        if bytes.len() < 96 {
            return Err(RouteError::Decode("truncated signature"));
        }
        let split = bytes.len() - 96;
        let announcement = LinkStateAnnouncement::decode(&bytes[..split])?;
        let mut origin_public = [0u8; 32];
        origin_public.copy_from_slice(&bytes[split..split + 32]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[split + 32..]);
        Ok(Self {
            announcement,
            origin_public,
            signature,
        })
    }

    /// 校验签名并确认公告 origin 就是调用方指定的节点。
    pub fn verify(
        &self,
        expected_origin: NodeId,
        ed25519_public: &[u8; 32],
    ) -> Result<(), RouteError> {
        if self.announcement.origin != expected_origin {
            return Err(RouteError::OriginMismatch {
                announced: self.announcement.origin,
                expected: expected_origin,
            });
        }
        if node_id_from_public(ed25519_public) != expected_origin {
            return Err(CryptoError::NodeIdMismatch.into());
        }
        if self.origin_public != *ed25519_public {
            return Err(CryptoError::InvalidSignature.into());
        }
        let bytes = self.announcement.encode()?;
        verify_signature(ed25519_public, &bytes, &self.signature)?;
        Ok(())
    }

    /// 验证公告内嵌公钥与节点 ID 的绑定及签名，供多跳转发节点独立校验。
    pub fn verify_origin(&self) -> Result<(), RouteError> {
        let expected = node_id_from_public(&self.origin_public);
        self.verify(expected, &self.origin_public)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsertOutcome {
    Updated,
    Duplicate,
    Stale,
}

/// 每个 origin 只保留最新序列号的 LSA；同序列不同内容视为分裂攻击。
#[derive(Clone, Debug, Default)]
pub struct LinkStateDb {
    lsas: std::collections::HashMap<NodeId, SignedLsa>,
}

impl LinkStateDb {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, origin: &NodeId) -> Option<&SignedLsa> {
        self.lsas.get(origin)
    }

    pub fn remove(&mut self, origin: &NodeId) -> Option<SignedLsa> {
        self.lsas.remove(origin)
    }

    pub fn len(&self) -> usize {
        self.lsas.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lsas.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &SignedLsa> {
        self.lsas.values()
    }

    pub fn insert(
        &mut self,
        expected_origin: NodeId,
        ed25519_public: &[u8; 32],
        signed: SignedLsa,
    ) -> Result<InsertOutcome, RouteError> {
        signed.verify(expected_origin, ed25519_public)?;
        self.store(signed)
    }

    /// 插入任意来源的自签名 LSA；节点 ID 从内嵌公钥派生，不依赖直接邻接关系。
    pub fn insert_self_signed(
        &mut self,
        signed: SignedLsa,
    ) -> Result<InsertOutcome, RouteError> {
        signed.verify_origin()?;
        self.store(signed)
    }

    fn store(&mut self, signed: SignedLsa) -> Result<InsertOutcome, RouteError> {
        let origin = signed.announcement.origin;
        if let Some(existing) = self.lsas.get(&origin) {
            match signed.announcement.seq.cmp(&existing.announcement.seq) {
                std::cmp::Ordering::Less => return Ok(InsertOutcome::Stale),
                std::cmp::Ordering::Equal => {
                    if existing.announcement == signed.announcement {
                        return Ok(InsertOutcome::Duplicate);
                    }
                    return Err(RouteError::Equivocation(
                        origin,
                        signed.announcement.seq,
                    ));
                }
                std::cmp::Ordering::Greater => {}
            }
        }
        self.lsas.insert(origin, signed);
        Ok(InsertOutcome::Updated)
    }
}
