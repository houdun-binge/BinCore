//! 链路状态路由：签名 LSA、序列号防旧/防分裂、Dijkstra、最长前缀匹配。

mod error;
mod lsa;
mod prefix;
mod table;

pub use error::RouteError;
pub use lsa::{
    InsertOutcome, Link, LinkStateAnnouncement, LinkStateDb, SignedLsa, LSA_VERSION,
};
pub use prefix::{IpPrefix, PrefixV4, PrefixV6};
pub use table::RouteEntry;

use std::collections::{HashMap, HashSet};

use bincore_proto::NodeId;

/// 以 `local` 为根的转发表。
#[derive(Clone, Debug, Default)]
pub struct RouteTable {
    entries: Vec<RouteEntry>,
}

impl RouteTable {
    pub fn entries(&self) -> &[RouteEntry] {
        &self.entries
    }

    /// 最长前缀匹配；同前缀取最小代价，再按 origin 字典序打破平局。
    pub fn lookup(&self, ip: std::net::IpAddr) -> Option<&RouteEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.prefix.contains(ip))
            .min_by_key(|entry| {
                (
                    std::cmp::Reverse(entry.prefix.len()),
                    entry.cost,
                    entry.hops,
                    entry.origin,
                )
            })
    }

    pub fn next_hop(&self, ip: std::net::IpAddr) -> Option<Option<NodeId>> {
        self.lookup(ip).map(|entry| entry.next_hop)
    }
}

impl LinkStateDb {
    /// 以 `local` 为根计算到达各节点及其公告前缀的最短路径。
    pub fn compute_routes(&self, local: NodeId) -> RouteTable {
        self.compute_routes_excluding(local, &HashSet::new())
    }

    /// 计算路由时完全忽略已撤销节点，并拒绝经过这些节点转发的路径。
    pub fn compute_routes_excluding(
        &self,
        local: NodeId,
        excluded: &HashSet<NodeId>,
    ) -> RouteTable {
        #[derive(Clone, Copy)]
        struct Best {
            cost: u32,
            hops: u16,
            first_hop: Option<NodeId>,
        }
        let mut best: HashMap<NodeId, Best> = HashMap::new();
        best.insert(
            local,
            Best {
                cost: 0,
                hops: 0,
                first_hop: None,
            },
        );
        let mut visited: Vec<NodeId> = Vec::new();
        loop {
            let next = best
                .iter()
                .filter(|(node, _)| !visited.contains(node))
                .min_by_key(|(node, info)| (info.cost, info.hops, **node))
                .map(|(node, info)| (*node, *info));
            let Some((current, info)) = next else {
                break;
            };
            visited.push(current);
            if excluded.contains(&current) {
                continue;
            }
            let Some(lsa) = self.get(&current) else {
                continue;
            };
            for link in &lsa.announcement.links {
                if link.neighbor == local || excluded.contains(&link.neighbor) {
                    continue;
                }
                let candidate = Best {
                    cost: info.cost.saturating_add(link.cost),
                    hops: info.hops.saturating_add(1),
                    first_hop: info.first_hop.or(Some(link.neighbor)),
                };
                let replace = match best.get(&link.neighbor) {
                    None => true,
                    Some(existing) => {
                        (candidate.cost, candidate.hops) < (existing.cost, existing.hops)
                    }
                };
                if replace {
                    best.insert(link.neighbor, candidate);
                }
            }
        }

        let mut entries = Vec::new();
        for (origin, info) in &best {
            if excluded.contains(origin) {
                continue;
            }
            let Some(lsa) = self.get(origin) else {
                continue;
            };
            for prefix in &lsa.announcement.prefixes {
                entries.push(RouteEntry {
                    prefix: *prefix,
                    origin: *origin,
                    next_hop: info.first_hop,
                    cost: info.cost,
                    hops: info.hops,
                });
            }
        }
        entries.sort_by_key(|entry| (entry.prefix, entry.cost, entry.origin));
        RouteTable { entries }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Link, LinkStateAnnouncement, SignedLsa};
    use bincore_crypto::Identity;

    #[test]
    fn excluded_node_is_not_used_as_destination_or_transit() {
        let identities = [
            Identity::from_seed([1; 32]),
            Identity::from_seed([2; 32]),
            Identity::from_seed([3; 32]),
        ];
        let ids: Vec<_> = identities.iter().map(Identity::node_id).collect();
        let prefixes = [
            PrefixV4::host("10.20.0.1".parse().unwrap()),
            PrefixV4::host("10.20.0.2".parse().unwrap()),
            PrefixV4::host("10.20.0.3".parse().unwrap()),
        ];
        let links = [
            vec![Link { neighbor: ids[1], cost: 10 }],
            vec![
                Link { neighbor: ids[0], cost: 10 },
                Link { neighbor: ids[2], cost: 10 },
            ],
            vec![Link { neighbor: ids[1], cost: 10 }],
        ];
        let mut lsdb = LinkStateDb::new();
        for index in 0..3 {
            let signed = SignedLsa::sign(
                LinkStateAnnouncement {
                    origin: ids[index],
                    seq: 1,
                    links: links[index].clone(),
                    prefixes: vec![IpPrefix::V4(prefixes[index])],
                },
                &identities[index],
            )
            .unwrap();
            lsdb.insert_self_signed(signed).unwrap();
        }
        let adjacent = "10.20.0.2".parse().unwrap();
        assert!(lsdb
            .compute_routes(ids[0])
            .lookup(adjacent)
            .is_some());
        let excluded: HashSet<_> = [ids[1]].into_iter().collect();
        let routes = lsdb.compute_routes_excluding(ids[0], &excluded);
        assert!(routes.lookup(adjacent).is_none());
        assert!(routes.lookup("10.20.0.3".parse().unwrap()).is_none());
        assert!(routes.lookup("10.20.0.1".parse().unwrap()).is_some());
    }
}
