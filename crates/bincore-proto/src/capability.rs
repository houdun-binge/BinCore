use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

/// 能力位图，协商时取交集。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Capabilities(u64);

impl Capabilities {
    pub const EMPTY: Self = Self(0);
    pub const SUBNET_PROXY: Self = Self(1 << 0);
    pub const IPV6: Self = Self(1 << 1);
    pub const SERVICE_NODE: Self = Self(1 << 2);
    pub const TCP_PROXY_KCP: Self = Self(1 << 3);
    pub const TCP_PROXY_QUIC: Self = Self(1 << 4);
    pub const MULTIPATH: Self = Self(1 << 5);
    pub const OVERLAY_E2E: Self = Self(1 << 6);
    pub const SESSION_REKEY: Self = Self(1 << 7);
    pub const L2_BRIDGE: Self = Self(1 << 8);
    pub const PEER_EXCHANGE: Self = Self(1 << 9);
    pub const PEER_QUIC: Self = Self(1 << 10);
    /// 支持独立的签名 QUIC 端点交换扩展，不影响旧候选记录解码。
    pub const PEER_QUIC_EXCHANGE: Self = Self(1 << 11);
    /// 能验证、执行并转发管理员签名的节点撤销名单。
    pub const REVOCATION: Self = Self(1 << 12);

    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u64 {
        self.0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// 当前版本默认支持的能力。
    pub const fn current_defaults() -> Self {
        Self(
            Self::SUBNET_PROXY.0
                | Self::SERVICE_NODE.0
                | Self::TCP_PROXY_KCP.0
                | Self::TCP_PROXY_QUIC.0
                | Self::MULTIPATH.0
                | Self::OVERLAY_E2E.0
                | Self::SESSION_REKEY.0
                | Self::L2_BRIDGE.0
                | Self::PEER_EXCHANGE.0
                | Self::PEER_QUIC.0
                | Self::PEER_QUIC_EXCHANGE.0
                | Self::REVOCATION.0,
        )
    }

    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

impl BitOr for Capabilities {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for Capabilities {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for Capabilities {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for Capabilities {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intersection_keeps_only_common_bits() {
        let a = Capabilities::SUBNET_PROXY | Capabilities::MULTIPATH;
        let b = Capabilities::SUBNET_PROXY | Capabilities::IPV6;
        let common = a.intersection(b);
        assert!(common.contains(Capabilities::SUBNET_PROXY));
        assert!(!common.contains(Capabilities::MULTIPATH));
        assert!(!common.contains(Capabilities::IPV6));
        assert_eq!(
            (Capabilities::OVERLAY_E2E | Capabilities::MULTIPATH)
                .without(Capabilities::OVERLAY_E2E),
            Capabilities::MULTIPATH
        );
        let defaults = Capabilities::current_defaults();
        assert!(!defaults.contains(Capabilities::IPV6));
        assert!(defaults.contains(Capabilities::TCP_PROXY_QUIC));
        assert!(defaults.contains(Capabilities::SESSION_REKEY));
        assert!(defaults.contains(Capabilities::L2_BRIDGE));
        assert!(defaults.contains(Capabilities::PEER_EXCHANGE));
        assert!(defaults.contains(Capabilities::PEER_QUIC));
        assert!(defaults.contains(Capabilities::PEER_QUIC_EXCHANGE));
        assert!(defaults.contains(Capabilities::REVOCATION));
    }
}
