use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::RouteError;

/// 归一化（清除主机位）的 IPv4 前缀。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PrefixV4 {
    addr: Ipv4Addr,
    len: u8,
}

impl PrefixV4 {
    pub fn new(addr: Ipv4Addr, len: u8) -> Result<Self, RouteError> {
        if len > 32 {
            return Err(RouteError::InvalidPrefixLen(len));
        }
        let network = u32::from(addr) & Self::mask(len);
        Ok(Self {
            addr: Ipv4Addr::from(network),
            len,
        })
    }

    pub fn host(addr: Ipv4Addr) -> Self {
        Self { addr, len: 32 }
    }

    pub fn addr(&self) -> Ipv4Addr {
        self.addr
    }

    pub fn len(&self) -> u8 {
        self.len
    }

    pub fn is_host(&self) -> bool {
        self.len == 32
    }

    pub fn mask(len: u8) -> u32 {
        if len == 0 {
            0
        } else {
            u32::MAX << (32 - len)
        }
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & Self::mask(self.len) == u32::from(self.addr)
    }
}

impl fmt::Display for PrefixV4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

/// 归一化（清除主机位）的 IPv6 前缀。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PrefixV6 {
    addr: Ipv6Addr,
    len: u8,
}

impl PrefixV6 {
    pub fn new(addr: Ipv6Addr, len: u8) -> Result<Self, RouteError> {
        if len > 128 {
            return Err(RouteError::InvalidPrefixLen(len));
        }
        Ok(Self {
            addr: Ipv6Addr::from(u128::from(addr) & Self::mask(len)),
            len,
        })
    }

    pub fn host(addr: Ipv6Addr) -> Self {
        Self { addr, len: 128 }
    }

    pub fn addr(&self) -> Ipv6Addr {
        self.addr
    }

    pub fn len(&self) -> u8 {
        self.len
    }

    pub fn is_host(&self) -> bool {
        self.len == 128
    }

    pub fn mask(len: u8) -> u128 {
        if len == 0 {
            0
        } else {
            u128::MAX << (128 - len)
        }
    }

    pub fn contains(&self, ip: Ipv6Addr) -> bool {
        u128::from(ip) & Self::mask(self.len) == u128::from(self.addr)
    }
}

impl fmt::Display for PrefixV6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

/// 统一的 IPv4/IPv6 前缀，用于 LSA、路由表与 ACL。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IpPrefix {
    V4(PrefixV4),
    V6(PrefixV6),
}

impl IpPrefix {
    pub fn new(addr: IpAddr, len: u8) -> Result<Self, RouteError> {
        match addr {
            IpAddr::V4(addr) => {
                PrefixV4::new(addr, len).map(Self::V4)
            }
            IpAddr::V6(addr) => {
                PrefixV6::new(addr, len).map(Self::V6)
            }
        }
    }

    pub fn host(addr: IpAddr) -> Self {
        match addr {
            IpAddr::V4(addr) => Self::V4(PrefixV4::host(addr)),
            IpAddr::V6(addr) => Self::V6(PrefixV6::host(addr)),
        }
    }

    pub fn addr(&self) -> IpAddr {
        match self {
            Self::V4(prefix) => IpAddr::V4(prefix.addr()),
            Self::V6(prefix) => IpAddr::V6(prefix.addr()),
        }
    }

    pub fn len(&self) -> u8 {
        match self {
            Self::V4(prefix) => prefix.len(),
            Self::V6(prefix) => prefix.len(),
        }
    }

    pub fn is_v6(&self) -> bool {
        matches!(self, Self::V6(_))
    }

    pub fn is_host(&self) -> bool {
        match self {
            Self::V4(prefix) => prefix.is_host(),
            Self::V6(prefix) => prefix.is_host(),
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4(prefix), IpAddr::V4(ip)) => prefix.contains(ip),
            (Self::V6(prefix), IpAddr::V6(ip)) => prefix.contains(ip),
            _ => false,
        }
    }
}

impl From<PrefixV4> for IpPrefix {
    fn from(prefix: PrefixV4) -> Self {
        Self::V4(prefix)
    }
}

impl From<PrefixV6> for IpPrefix {
    fn from(prefix: PrefixV6) -> Self {
        Self::V6(prefix)
    }
}

impl fmt::Display for IpPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(prefix) => prefix.fmt(f),
            Self::V6(prefix) => prefix.fmt(f),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_host_bits_and_matches() {
        let prefix = PrefixV4::new(Ipv4Addr::new(192, 168, 1, 77), 24).unwrap();
        assert_eq!(prefix.addr(), Ipv4Addr::new(192, 168, 1, 0));
        assert_eq!(prefix.len(), 24);
        assert!(prefix.contains(Ipv4Addr::new(192, 168, 1, 4)));
        assert!(!prefix.contains(Ipv4Addr::new(192, 168, 2, 4)));
        let full = PrefixV4::new(Ipv4Addr::new(10, 0, 0, 1), 0).unwrap();
        assert_eq!(full.addr(), Ipv4Addr::new(0, 0, 0, 0));
        assert!(full.contains(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(PrefixV4::new(Ipv4Addr::new(1, 2, 3, 4), 33).is_err());
    }

    #[test]
    fn ipv6_prefix_normalizes_and_matches() {
        let prefix = PrefixV6::new(
            "fd00:144::1234".parse::<Ipv6Addr>().unwrap(),
            64,
        )
        .unwrap();
        assert_eq!(
            prefix.addr(),
            "fd00:144::".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(prefix.to_string(), "fd00:144::/64");
        assert!(prefix.contains("fd00:144::9".parse().unwrap()));
        assert!(!prefix.contains("fd00:145::9".parse().unwrap()));
        assert!(PrefixV6::new(Ipv6Addr::LOCALHOST, 129).is_err());
        let any = IpPrefix::new("2001:db8::1".parse().unwrap(), 0).unwrap();
        assert!(any.contains("2001:db8::9".parse().unwrap()));
        assert!(!any.contains("192.0.2.1".parse().unwrap()));
    }
}
