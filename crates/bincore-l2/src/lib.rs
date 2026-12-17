//! Ethernet L2 帧解析、VLAN 感知 MAC 学习表与老化策略。

use std::collections::HashMap;
use std::fmt;
use std::time::{Duration, Instant};

use bincore_proto::NodeId;

pub const ETHERNET_HEADER_LEN: usize = 14;
pub const VLAN_TAG_LEN: usize = 4;
pub const MAX_VLAN_TAGS: usize = 2;
pub const ETHER_TYPE_IPV4: u16 = 0x0800;
pub const ETHER_TYPE_ARP: u16 = 0x0806;
pub const ETHER_TYPE_IPV6: u16 = 0x86dd;
const VLAN_TPIDS: [u16; 2] = [0x8100, 0x88a8];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    pub const BROADCAST: Self = Self([0xff; 6]);

    pub fn octets(self) -> [u8; 6] {
        self.0
    }

    pub fn is_broadcast(self) -> bool {
        self == Self::BROADCAST
    }

    pub fn is_multicast(self) -> bool {
        self.0[0] & 0x01 != 0
    }

    pub fn is_unicast(self) -> bool {
        !self.is_multicast()
    }

    pub fn is_zero(self) -> bool {
        self.0 == [0; 6]
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct L2Key {
    pub vlan_stack: [u16; MAX_VLAN_TAGS],
    pub vlan_depth: u8,
    pub mac: MacAddr,
}

impl L2Key {
    pub fn untagged(mac: MacAddr) -> Self {
        Self {
            vlan_stack: [0; MAX_VLAN_TAGS],
            vlan_depth: 0,
            mac,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EthernetFrame<'a> {
    pub destination: MacAddr,
    pub source: MacAddr,
    pub vlan_stack: [u16; MAX_VLAN_TAGS],
    pub vlan_depth: u8,
    pub ether_type: u16,
    pub payload: &'a [u8],
    pub header_len: usize,
}

impl EthernetFrame<'_> {
    pub fn source_key(&self) -> L2Key {
        L2Key {
            vlan_stack: self.vlan_stack,
            vlan_depth: self.vlan_depth,
            mac: self.source,
        }
    }

    pub fn destination_key(&self) -> L2Key {
        L2Key {
            vlan_stack: self.vlan_stack,
            vlan_depth: self.vlan_depth,
            mac: self.destination,
        }
    }

    pub fn is_multicast_destination(&self) -> bool {
        self.destination.is_multicast()
    }
}

/// 解析普通 Ethernet II 帧，支持最多两层 802.1Q/802.1ad VLAN 标签。
/// 返回的 payload 指向最后一层 EtherType 之后的数据，不复制原始帧。
pub fn parse_ethernet(frame: &[u8]) -> Option<EthernetFrame<'_>> {
    if frame.len() < ETHERNET_HEADER_LEN {
        return None;
    }
    let destination = MacAddr(frame[0..6].try_into().ok()?);
    let source = MacAddr(frame[6..12].try_into().ok()?);
    if source.is_multicast() || source.is_zero() {
        return None;
    }
    let mut offset = 12usize;
    let mut vlan_stack = [0u16; MAX_VLAN_TAGS];
    let mut vlan_depth = 0u8;
    let mut ether_type =
        u16::from_be_bytes([frame[offset], frame[offset + 1]]);
    offset += 2;
    while VLAN_TPIDS.contains(&ether_type) {
        if usize::from(vlan_depth) >= MAX_VLAN_TAGS
            || offset + 4 > frame.len()
        {
            return None;
        }
        let tci = u16::from_be_bytes([frame[offset], frame[offset + 1]]);
        vlan_stack[usize::from(vlan_depth)] = tci & 0x0fff;
        vlan_depth += 1;
        ether_type =
            u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]);
        offset += 4;
    }
    Some(EthernetFrame {
        destination,
        source,
        vlan_stack,
        vlan_depth,
        ether_type,
        payload: &frame[offset..],
        header_len: offset,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdbConfig {
    pub max_entries: usize,
    pub aging: Duration,
    pub move_hold: Duration,
}

impl Default for FdbConfig {
    fn default() -> Self {
        Self {
            max_entries: 4096,
            aging: Duration::from_secs(300),
            move_hold: Duration::from_secs(2),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LearnOutcome {
    New,
    Refreshed,
    Moved,
    RejectedMove,
    RejectedLocalOverride,
}

#[derive(Clone, Copy, Debug)]
struct FdbEntry {
    node: NodeId,
    last_seen: Instant,
    learned_at: Instant,
}

#[derive(Debug)]
pub struct ForwardingDb {
    config: FdbConfig,
    entries: HashMap<L2Key, FdbEntry>,
}

impl ForwardingDb {
    pub fn new(config: FdbConfig) -> Self {
        Self {
            config,
            entries: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 删除指定节点学到的所有 MAC，供身份撤销时立即切断二层转发。
    pub fn forget_node(&mut self, node: NodeId) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, entry| entry.node != node);
        before.saturating_sub(self.entries.len())
    }

    pub fn prune(&mut self, now: Instant) {
        let aging = self.config.aging;
        self.entries.retain(|_, entry| {
            now.saturating_duration_since(entry.last_seen) < aging
        });
    }

    pub fn lookup(&mut self, key: L2Key, now: Instant) -> Option<NodeId> {
        let Some(entry) = self.entries.get(&key).copied() else {
            return None;
        };
        if now.saturating_duration_since(entry.last_seen) >= self.config.aging
        {
            self.entries.remove(&key);
            return None;
        }
        Some(entry.node)
    }

    /// 学习源 MAC。远端节点不能在移动保护窗口内抢走已知 MAC，也不能覆盖
    /// 本机刚发出的 MAC；过期记录则允许正常迁移。
    pub fn learn(
        &mut self,
        key: L2Key,
        node: NodeId,
        local_id: NodeId,
        now: Instant,
    ) -> LearnOutcome {
        self.prune(now);
        if let Some(existing) = self.entries.get_mut(&key) {
            if existing.node == node {
                existing.last_seen = now;
                return LearnOutcome::Refreshed;
            }
            if existing.node == local_id && node != local_id {
                return LearnOutcome::RejectedLocalOverride;
            }
            if now.saturating_duration_since(existing.learned_at)
                < self.config.move_hold
            {
                return LearnOutcome::RejectedMove;
            }
            existing.node = node;
            existing.last_seen = now;
            existing.learned_at = now;
            return LearnOutcome::Moved;
        }
        if self.entries.len() >= self.config.max_entries {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_seen)
                .map(|(key, _)| *key)
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(
            key,
            FdbEntry {
                node,
                last_seen: now,
                learned_at: now,
            },
        );
        LearnOutcome::New
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ethernet(
        destination: [u8; 6],
        source: [u8; 6],
        vlan: Option<(u16, u16)>,
        ether_type: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&destination);
        frame.extend_from_slice(&source);
        if let Some((tpid, vid)) = vlan {
            frame.extend_from_slice(&tpid.to_be_bytes());
            frame.extend_from_slice(&vid.to_be_bytes());
        }
        frame.extend_from_slice(&ether_type.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    #[test]
    fn parses_plain_and_stacked_vlan_frames() {
        let plain = ethernet(
            [0xff; 6],
            [2, 0, 0, 0, 0, 1],
            None,
            ETHER_TYPE_ARP,
            &[1, 2, 3],
        );
        let parsed = parse_ethernet(&plain).unwrap();
        assert_eq!(parsed.destination, MacAddr::BROADCAST);
        assert_eq!(parsed.ether_type, ETHER_TYPE_ARP);
        assert_eq!(parsed.payload, &[1, 2, 3]);
        assert_eq!(parsed.header_len, 14);

        let mut tagged = Vec::from([2, 0, 0, 0, 0, 9, 2, 0, 0, 0, 0, 1]);
        tagged.extend_from_slice(&0x88a8u16.to_be_bytes());
        tagged.extend_from_slice(&100u16.to_be_bytes());
        tagged.extend_from_slice(&0x8100u16.to_be_bytes());
        tagged.extend_from_slice(&200u16.to_be_bytes());
        tagged.extend_from_slice(&ETHER_TYPE_IPV6.to_be_bytes());
        tagged.push(0x60);
        let parsed = parse_ethernet(&tagged).unwrap();
        assert_eq!(parsed.vlan_depth, 2);
        assert_eq!(parsed.vlan_stack, [100, 200]);
        assert_eq!(parsed.payload, &[0x60]);
        assert_eq!(parsed.header_len, 22);
    }

    #[test]
    fn rejects_invalid_source_and_truncated_vlan() {
        let multicast_source =
            ethernet([0xff; 6], [1, 0, 0, 0, 0, 1], None, 0x0800, &[]);
        assert!(parse_ethernet(&multicast_source).is_none());
        let truncated = ethernet([0xff; 6], [2; 6], Some((0x8100, 1)), 0, &[]);
        assert!(parse_ethernet(&truncated[..16]).is_none());
    }

    #[test]
    fn fdb_isolates_vlans_ages_and_limits_mac_moves() {
        let now = Instant::now();
        let local = NodeId([1; 16]);
        let remote = NodeId([2; 16]);
        let mut fdb = ForwardingDb::new(FdbConfig {
            max_entries: 2,
            aging: Duration::from_secs(30),
            move_hold: Duration::from_secs(2),
        });
        let mac = MacAddr([2, 0, 0, 0, 0, 1]);
        let untagged = L2Key::untagged(mac);
        let mut tagged = untagged;
        tagged.vlan_stack[0] = 20;
        tagged.vlan_depth = 1;
        assert_eq!(fdb.learn(untagged, local, local, now), LearnOutcome::New);
        assert_eq!(fdb.learn(tagged, remote, local, now), LearnOutcome::New);
        assert_eq!(fdb.lookup(untagged, now), Some(local));
        assert_eq!(fdb.lookup(tagged, now), Some(remote));
        assert_eq!(
            fdb.learn(
                untagged,
                remote,
                local,
                now + Duration::from_millis(500)
            ),
            LearnOutcome::RejectedLocalOverride
        );
        let other = L2Key::untagged(MacAddr([2, 0, 0, 0, 0, 3]));
        assert_eq!(fdb.learn(other, remote, local, now), LearnOutcome::New);
        assert_eq!(fdb.len(), 2);
        assert_eq!(
            fdb.lookup(untagged, now + Duration::from_secs(31)),
            None
        );
    }

    #[test]
    fn fdb_forgets_all_entries_owned_by_revoked_node() {
        let now = Instant::now();
        let local = NodeId([1; 16]);
        let revoked = NodeId([2; 16]);
        let other = NodeId([3; 16]);
        let mut fdb = ForwardingDb::new(FdbConfig::default());
        let first = L2Key::untagged(MacAddr([2, 0, 0, 0, 0, 1]));
        let second = L2Key::untagged(MacAddr([2, 0, 0, 0, 0, 2]));
        fdb.learn(first, revoked, local, now);
        fdb.learn(second, other, local, now);
        assert_eq!(fdb.forget_node(revoked), 1);
        assert_eq!(fdb.lookup(first, now), None);
        assert_eq!(fdb.lookup(second, now), Some(other));
    }
}
