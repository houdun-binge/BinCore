use crate::{Capabilities, NodeId, ProtoError, Version, VersionRange};

/// 内核种类标识：只有相同 `FAMILY_ID` 的客户端才能组网。
pub const FAMILY_ID: [u8; 4] = *b"BINC";
pub const HELLO_MAGIC: [u8; 4] = *b"BCHL";
pub const PROLOGUE_LABEL: &[u8] = b"bincore-prologue-v1";
pub const HELLO_LEN: usize = 4 + 4 + 2 + 2 + 8 + 16 + 16 + 16;

/// 握手首包：声明内核种类、版本区间、能力集与随机数。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hello {
    pub family: [u8; 4],
    pub versions: VersionRange,
    pub capabilities: Capabilities,
    pub nonce: [u8; 16],
    pub echo: [u8; 16],
    pub node_id: NodeId,
}

impl Hello {
    pub fn new_local(
        versions: VersionRange,
        capabilities: Capabilities,
        node_id: NodeId,
        nonce: [u8; 16],
    ) -> Self {
        Self {
            family: FAMILY_ID,
            versions,
            capabilities,
            nonce,
            echo: [0u8; 16],
            node_id,
        }
    }

    pub fn encode(&self) -> [u8; HELLO_LEN] {
        let mut out = [0u8; HELLO_LEN];
        let mut pos = 0;
        out[pos..pos + 4].copy_from_slice(&HELLO_MAGIC);
        pos += 4;
        out[pos..pos + 4].copy_from_slice(&self.family);
        pos += 4;
        out[pos..pos + 2].copy_from_slice(&self.versions.min.raw().to_be_bytes());
        pos += 2;
        out[pos..pos + 2].copy_from_slice(&self.versions.max.raw().to_be_bytes());
        pos += 2;
        out[pos..pos + 8].copy_from_slice(&self.capabilities.bits().to_be_bytes());
        pos += 8;
        out[pos..pos + 16].copy_from_slice(&self.nonce);
        pos += 16;
        out[pos..pos + 16].copy_from_slice(&self.echo);
        pos += 16;
        out[pos..pos + 16].copy_from_slice(self.node_id.as_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        if bytes.len() != HELLO_LEN {
            return Err(ProtoError::HelloLength {
                actual: bytes.len(),
                expected: HELLO_LEN,
            });
        }
        if bytes[0..4] != HELLO_MAGIC {
            let mut magic = [0u8; 4];
            magic.copy_from_slice(&bytes[0..4]);
            return Err(ProtoError::BadHelloMagic(magic));
        }
        let mut family = [0u8; 4];
        family.copy_from_slice(&bytes[4..8]);
        let min = Version::from_raw(u16::from_be_bytes([bytes[8], bytes[9]]));
        let max = Version::from_raw(u16::from_be_bytes([bytes[10], bytes[11]]));
        let versions = VersionRange::new(min, max);
        if !versions.is_valid() {
            return Err(ProtoError::InvalidVersionRange(versions));
        }
        let mut caps = [0u8; 8];
        caps.copy_from_slice(&bytes[12..20]);
        let capabilities = Capabilities::from_bits(u64::from_be_bytes(caps));
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&bytes[20..36]);
        let mut echo = [0u8; 16];
        echo.copy_from_slice(&bytes[36..52]);
        let mut node_id = [0u8; 16];
        node_id.copy_from_slice(&bytes[52..68]);
        Ok(Self {
            family,
            versions,
            capabilities,
            nonce,
            echo,
            node_id: NodeId(node_id),
        })
    }
}

/// 协商结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Negotiated {
    pub family: [u8; 4],
    pub version: Version,
    pub capabilities: Capabilities,
}

/// 内核种类一致且版本区间有交集才成功；版本取交集内最高值，能力取交集。
pub fn negotiate(local: &Hello, remote: &Hello) -> Result<Negotiated, ProtoError> {
    if local.family != remote.family {
        return Err(ProtoError::FamilyMismatch {
            local: local.family,
            remote: remote.family,
        });
    }
    let version = local
        .versions
        .highest_common(&remote.versions)
        .ok_or(ProtoError::NoCommonVersion {
            local: local.versions,
            remote: remote.versions,
        })?;
    Ok(Negotiated {
        family: local.family,
        version,
        capabilities: local.capabilities.intersection(remote.capabilities),
    })
}

/// 构造 Noise prologue：双方必须得到完全相同的字节串。
pub fn build_prologue(
    initiator: &Hello,
    responder: &Hello,
    negotiated: &Negotiated,
) -> Result<Vec<u8>, ProtoError> {
    if responder.echo != initiator.nonce {
        return Err(ProtoError::InvalidHelloEcho {
            nonce: initiator.nonce,
            echo: responder.echo,
        });
    }
    let mut out = Vec::with_capacity(PROLOGUE_LABEL.len() + HELLO_LEN * 2 + 10);
    out.extend_from_slice(PROLOGUE_LABEL);
    out.extend_from_slice(&initiator.encode());
    out.extend_from_slice(&responder.encode());
    out.extend_from_slice(&negotiated.version.raw().to_be_bytes());
    out.extend_from_slice(&negotiated.capabilities.bits().to_be_bytes());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CURRENT_VERSION;

    fn hello(range: VersionRange, caps: Capabilities, nonce: u8) -> Hello {
        Hello::new_local(range, caps, NodeId([7u8; 16]), [nonce; 16])
    }

    #[test]
    fn hello_roundtrip() {
        let h = hello(
            VersionRange::new(Version::new(0, 1), CURRENT_VERSION),
            Capabilities::current_defaults(),
            9,
        );
        let encoded = h.encode();
        assert_eq!(encoded.len(), HELLO_LEN);
        assert_eq!(Hello::decode(&encoded).unwrap(), h);
    }

    #[test]
    fn same_kind_different_versions_negotiate_highest_common() {
        let a = hello(
            VersionRange::new(Version::new(0, 1), Version::new(0, 2)),
            Capabilities::SUBNET_PROXY | Capabilities::IPV6,
            1,
        );
        let b = hello(
            VersionRange::new(Version::new(0, 2), Version::new(0, 4)),
            Capabilities::SUBNET_PROXY | Capabilities::MULTIPATH,
            2,
        );
        let n = negotiate(&a, &b).unwrap();
        assert_eq!(n.version, Version::new(0, 2));
        assert!(n.capabilities.contains(Capabilities::SUBNET_PROXY));
        assert!(!n.capabilities.contains(Capabilities::IPV6));
        assert!(!n.capabilities.contains(Capabilities::MULTIPATH));
    }

    #[test]
    fn different_kind_is_rejected() {
        let a = hello(
            VersionRange::single(CURRENT_VERSION),
            Capabilities::EMPTY,
            1,
        );
        let mut b = a;
        b.family = *b"EVIL";
        assert!(matches!(
            negotiate(&a, &b),
            Err(ProtoError::FamilyMismatch { .. })
        ));
    }

    #[test]
    fn disjoint_versions_are_rejected() {
        let a = hello(
            VersionRange::new(Version::new(1, 0), Version::new(1, 2)),
            Capabilities::EMPTY,
            1,
        );
        let b = hello(
            VersionRange::new(Version::new(2, 0), Version::new(2, 1)),
            Capabilities::EMPTY,
            2,
        );
        assert!(matches!(
            negotiate(&a, &b),
            Err(ProtoError::NoCommonVersion { .. })
        ));
    }

    #[test]
    fn prologue_is_order_independent_of_local_role() {
        let init = hello(
            VersionRange::single(Version::new(0, 1)),
            Capabilities::EMPTY,
            1,
        );
        let mut resp = hello(
            VersionRange::single(Version::new(0, 1)),
            Capabilities::EMPTY,
            2,
        );
        resp.echo = init.nonce;
        let n = negotiate(&init, &resp).unwrap();
        let p1 = build_prologue(&init, &resp, &n).unwrap();
        let p2 = build_prologue(&init, &resp, &negotiate(&resp, &init).unwrap()).unwrap();
        assert_eq!(p1, p2);
    }

    #[test]
    fn prologue_rejects_bad_echo() {
        let init = hello(
            VersionRange::single(CURRENT_VERSION),
            Capabilities::EMPTY,
            1,
        );
        let resp = hello(
            VersionRange::single(CURRENT_VERSION),
            Capabilities::EMPTY,
            2,
        );
        let n = negotiate(&init, &resp).unwrap();
        assert!(matches!(
            build_prologue(&init, &resp, &n),
            Err(ProtoError::InvalidHelloEcho { .. })
        ));
    }
}
