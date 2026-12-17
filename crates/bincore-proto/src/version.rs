use std::fmt;

/// 协议版本：高 8 位主版本，低 8 位次版本。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version(u16);

impl Version {
    pub const fn new(major: u8, minor: u8) -> Self {
        Self(((major as u16) << 8) | minor as u16)
    }

    pub const fn from_raw(raw: u16) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u16 {
        self.0
    }

    pub const fn major(self) -> u8 {
        (self.0 >> 8) as u8
    }

    pub const fn minor(self) -> u8 {
        (self.0 & 0x00ff) as u8
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major(), self.minor())
    }
}

/// 闭区间 `[min, max]`。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionRange {
    pub min: Version,
    pub max: Version,
}

impl VersionRange {
    pub const fn new(min: Version, max: Version) -> Self {
        Self { min, max }
    }

    pub const fn single(version: Version) -> Self {
        Self {
            min: version,
            max: version,
        }
    }

    pub fn is_valid(&self) -> bool {
        self.min <= self.max
    }

    pub fn contains(&self, version: Version) -> bool {
        version >= self.min && version <= self.max
    }

    /// 取双方区间交集内的最高版本；无交集返回 `None`。
    pub fn highest_common(&self, other: &VersionRange) -> Option<Version> {
        let hi = self.max.min(other.max);
        let lo = self.min.max(other.min);
        (lo <= hi).then_some(hi)
    }
}

impl fmt::Display for VersionRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}, {}]", self.min, self.max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_roundtrip() {
        let v = Version::new(3, 17);
        assert_eq!(v.raw(), 0x0311);
        assert_eq!(Version::from_raw(v.raw()), v);
        assert_eq!(v.major(), 3);
        assert_eq!(v.minor(), 17);
        assert_eq!(v.to_string(), "3.17");
    }

    #[test]
    fn highest_common_version() {
        let a = VersionRange::new(Version::new(0, 1), Version::new(0, 3));
        let b = VersionRange::new(Version::new(0, 2), Version::new(0, 4));
        assert_eq!(a.highest_common(&b), Some(Version::new(0, 3)));
        let c = VersionRange::new(Version::new(1, 0), Version::new(1, 2));
        assert_eq!(a.highest_common(&c), None);
    }
}
