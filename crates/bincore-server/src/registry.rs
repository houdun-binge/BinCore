use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;

use bincore_proto::NodeId;
use bincore_signal::{SignedPeerRecord, MAX_PEERS_PER_PAGE};

use crate::revocation::ServerRevocationStore;
use crate::ServerError;

pub const MAX_REPLICA_PAGE: usize = 128;

#[derive(Clone, Copy, Debug)]
pub struct ServerConfig {
    /// 记录 TTL 的服务端上限（秒）。
    pub max_ttl_secs: u64,
    /// 所有网络合计的有效节点记录上限。
    pub max_records: usize,
    /// 单个来源 IP 可占用的有效节点记录上限。
    pub max_records_per_ip: usize,
    /// 中继总速率上限（kbps），0 表示不限速。
    pub relay_rate_limit_kbps: u64,
    /// 单个源节点的中继速率上限（kbps），0 表示不限速。
    pub relay_rate_limit_per_node_kbps: u64,
    /// 单个 overlay 网络的中继速率上限（kbps），0 表示不限速。
    pub relay_rate_limit_per_network_kbps: u64,
    /// 令牌不足时进入有界公平队列，而不是立即丢弃。
    pub relay_queue: bool,
    /// 每个来源 IP 的非中继预认证 UDP 包速率上限（包每秒），0 表示禁用。
    pub preauth_udp_packets_per_sec_per_ip: u64,
    /// 每个来源 IP 的新中继 TCP 连接速率上限（连接每秒），0 表示禁用。
    pub preauth_connections_per_sec_per_ip: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistryStats {
    pub registered_nodes: usize,
    pub networks: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredNode {
    pub network_id: [u8; 16],
    pub node_id: NodeId,
    pub source: SocketAddr,
    pub sequence: u64,
    pub remaining_ttl_secs: u64,
    pub candidates: usize,
    pub owner: Option<[u8; 16]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RegistryCursor {
    pub network_id: [u8; 16],
    pub node_id: NodeId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaRecord {
    pub signed: SignedPeerRecord,
    pub source: SocketAddr,
    pub remaining_ttl_secs: u32,
    pub owner: Option<[u8; 16]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayDestination {
    pub source: SocketAddr,
    pub owner: Option<[u8; 16]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistedRecord {
    pub signed: SignedPeerRecord,
    pub source: SocketAddr,
    pub expires_at: u64,
    pub owner: Option<[u8; 16]>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            max_ttl_secs: 3600,
            max_records: 10_000,
            max_records_per_ip: 128,
            relay_rate_limit_kbps: 0,
            relay_rate_limit_per_node_kbps: 0,
            relay_rate_limit_per_network_kbps: 0,
            relay_queue: false,
            preauth_udp_packets_per_sec_per_ip: 200,
            preauth_connections_per_sec_per_ip: 5,
        }
    }
}

#[derive(Clone, Debug)]
struct StoredRecord {
    signed: SignedPeerRecord,
    source: SocketAddr,
    expires_at: u64,
    owner: Option<[u8; 16]>,
}

/// 内存注册表：键为 `(network_id, node_id)`。
#[derive(Debug)]
pub struct Registry {
    config: ServerConfig,
    revocations: ServerRevocationStore,
    records: HashMap<([u8; 16], NodeId), StoredRecord>,
    revision: u64,
}

impl Registry {
    pub fn new(config: ServerConfig) -> Self {
        Self::with_revocations(config, ServerRevocationStore::disabled())
    }

    pub fn with_revocations(
        config: ServerConfig,
        revocations: ServerRevocationStore,
    ) -> Self {
        Self {
            config,
            revocations,
            records: HashMap::new(),
            revision: 0,
        }
    }

    pub fn config(&self) -> ServerConfig {
        self.config
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn stats(&mut self, now_secs: u64) -> RegistryStats {
        self.prune_expired(now_secs);
        let mut registered_nodes = 0;
        let networks: HashSet<_> = self
            .records
            .iter()
            .filter_map(|((network, node), _)| {
                if self.revocations.is_revoked(*network, *node) {
                    None
                } else {
                    registered_nodes += 1;
                    Some(*network)
                }
            })
            .collect();
        RegistryStats {
            registered_nodes,
            networks: networks.len(),
        }
    }

    /// 按网络和节点 ID 稳定排序返回当前有效客户端及其观察到的来源地址。
    pub fn registered_nodes(&mut self, now_secs: u64) -> Vec<RegisteredNode> {
        self.prune_expired(now_secs);
        let mut nodes: Vec<RegisteredNode> = self
            .records
            .iter()
            .filter(|((network_id, node_id), _)| {
                !self.revocations.is_revoked(*network_id, *node_id)
            })
            .map(|((network_id, node_id), stored)| RegisteredNode {
                network_id: *network_id,
                node_id: *node_id,
                source: stored.source,
                sequence: stored.signed.record.seq,
                remaining_ttl_secs: stored.expires_at.saturating_sub(now_secs),
                candidates: stored.signed.record.candidates.len(),
                owner: stored.owner,
            })
            .collect();
        nodes.sort_by_key(|node| (node.network_id, node.node_id));
        nodes
    }

    /// 校验签名并登记/刷新记录。返回是否接受。
    /// 同节点旧序列号或同序列号不同内容一律拒绝；相同内容重发只允许在相同来源
    /// IP 上刷新 TTL 与端口，来源 IP 变化必须使用更高序列号重新签名注册。
    pub fn register(
        &mut self,
        signed: SignedPeerRecord,
        source: SocketAddr,
        now_secs: u64,
    ) -> Result<bool, ServerError> {
        let ttl = u64::from(signed.record.ttl_secs);
        self.store(signed, source, ttl, now_secs, None, false)
    }

    pub fn register_with_owner(
        &mut self,
        signed: SignedPeerRecord,
        source: SocketAddr,
        now_secs: u64,
        owner: Option<[u8; 16]>,
    ) -> Result<bool, ServerError> {
        let ttl = u64::from(signed.record.ttl_secs);
        self.store(signed, source, ttl, now_secs, owner, owner.is_some())
    }

    /// 导入来自可信集群成员的记录，保留节点原始 UDP 来源并限制剩余 TTL。
    pub fn import_replica(
        &mut self,
        replica: ReplicaRecord,
        now_secs: u64,
    ) -> Result<bool, ServerError> {
        let ttl = u64::from(replica.remaining_ttl_secs)
            .min(u64::from(replica.signed.record.ttl_secs));
        self.store(
            replica.signed,
            replica.source,
            ttl,
            now_secs,
            replica.owner,
            false,
        )
    }

    fn store(
        &mut self,
        signed: SignedPeerRecord,
        source: SocketAddr,
        requested_ttl: u64,
        now_secs: u64,
        owner: Option<[u8; 16]>,
        local_owner: bool,
    ) -> Result<bool, ServerError> {
        signed.verify()?;
        if signed.record.ttl_secs == 0 || requested_ttl == 0 {
            return Ok(false);
        }
        if self.revocations.is_revoked(
            signed.record.network_id,
            signed.record.node_id,
        ) {
            return Ok(false);
        }
        self.prune_expired(now_secs);
        let key = (signed.record.network_id, signed.record.node_id);
        if !self.records.contains_key(&key) {
            if self.records.len() >= self.config.max_records {
                return Ok(false);
            }
            let source_ip = source.ip();
            let source_records = self
                .records
                .values()
                .filter(|stored| stored.source.ip() == source_ip)
                .count();
            if source_records >= self.config.max_records_per_ip {
                return Ok(false);
            }
        }
        if let Some(existing) = self.records.get(&key) {
            let incoming = &signed.record;
            let current = &existing.signed.record;
            if incoming.seq < current.seq {
                return Ok(false);
            }
            if incoming.seq == current.seq && incoming != current {
                return Ok(false);
            }
            if incoming.seq == current.seq
                && existing.source.ip() != source.ip()
            {
                return Ok(false);
            }
        }
        let effective_ttl = requested_ttl
            .min(u64::from(signed.record.ttl_secs))
            .min(self.config.max_ttl_secs.max(1));
        let expires_at = now_secs.saturating_add(effective_ttl);
        let existing = self.records.get(&key);
        if let Some(existing) = existing {
            if existing.signed == signed
                && existing.source == source
                && existing.expires_at >= expires_at
            {
                let mut owner_changed = false;
                if local_owner && owner.is_some() && existing.owner != owner {
                    if let Some(stored) = self.records.get_mut(&key) {
                        stored.owner = owner;
                        owner_changed = true;
                    }
                }
                if owner_changed {
                    self.revision = self.revision.wrapping_add(1);
                }
                return Ok(owner_changed);
            }
        }
        let owner = if !local_owner
            && existing.is_some_and(|stored| {
                stored.signed == signed && stored.source == source
            })
        {
            existing.and_then(|stored| stored.owner)
        } else {
            owner
        };
        self.records.insert(
            key,
            StoredRecord {
                signed,
                source,
                expires_at,
                owner,
            },
        );
        self.revision = self.revision.wrapping_add(1);
        Ok(true)
    }

    pub fn prune_expired(&mut self, now_secs: u64) {
        self.records.retain(|_, stored| stored.expires_at > now_secs);
    }

    pub fn purge_revoked_network(
        &mut self,
        network_id: [u8; 16],
        revoked_nodes: &[NodeId],
    ) -> usize {
        let before = self.records.len();
        self.records.retain(|(network, node_id), _| {
            *network != network_id
                || revoked_nodes.binary_search(node_id).is_err()
        });
        let removed = before.saturating_sub(self.records.len());
        if removed > 0 {
            self.revision = self.revision.wrapping_add(1);
        }
        removed
    }

    pub fn lookup(
        &mut self,
        network_id: &[u8; 16],
        target: NodeId,
        now_secs: u64,
    ) -> Option<SignedPeerRecord> {
        self.prune_expired(now_secs);
        if self.revocations.is_revoked(*network_id, target) {
            return None;
        }
        self.records
            .get(&(*network_id, target))
            .map(|stored| stored.signed.clone())
    }

    pub fn lookup_owner(
        &mut self,
        network_id: &[u8; 16],
        target: NodeId,
        now_secs: u64,
    ) -> Option<Option<[u8; 16]>> {
        self.prune_expired(now_secs);
        if self.revocations.is_revoked(*network_id, target) {
            return None;
        }
        self.records
            .get(&(*network_id, target))
            .map(|stored| stored.owner)
    }

    /// 按节点 ID 稳定排序返回一页当前有效记录。
    ///
    /// `after` 是上一页最后一个节点 ID，游标本身不包含在结果中。只有本页
    /// 截断时才返回新的游标；过期记录不会占用页容量。
    pub fn list_page(
        &mut self,
        network_id: &[u8; 16],
        after: Option<NodeId>,
        requested_limit: usize,
        now_secs: u64,
    ) -> (Vec<SignedPeerRecord>, Option<NodeId>) {
        self.prune_expired(now_secs);
        let limit = requested_limit.min(MAX_PEERS_PER_PAGE);
        if limit == 0 {
            return (Vec::new(), None);
        }
        let mut entries: Vec<(NodeId, SignedPeerRecord)> = self
            .records
            .iter()
            .filter_map(|((network, node_id), stored)| {
                if network == network_id
                    && !self.revocations.is_revoked(*network, *node_id)
                    && after.is_none_or(|cursor| *node_id > cursor)
                {
                    Some((*node_id, stored.signed.clone()))
                } else {
                    None
                }
            })
            .collect();
        entries.sort_by_key(|(node_id, _)| *node_id);
        let has_more = entries.len() > limit;
        let next = if has_more {
            entries.get(limit - 1).map(|(node_id, _)| *node_id)
        } else {
            None
        };
        let records = entries
            .into_iter()
            .take(limit)
            .map(|(_, record)| record)
            .collect();
        (records, next)
    }

    /// 按 `(network_id, node_id)` 稳定分页导出带剩余 TTL 的副本记录。
    pub fn export_replica_page(
        &mut self,
        after: Option<RegistryCursor>,
        requested_limit: usize,
        now_secs: u64,
    ) -> (Vec<ReplicaRecord>, Option<RegistryCursor>) {
        self.prune_expired(now_secs);
        let limit = requested_limit.clamp(1, MAX_REPLICA_PAGE);
        let mut entries: Vec<(RegistryCursor, ReplicaRecord)> = self
            .records
            .iter()
            .filter_map(|((network_id, node_id), stored)| {
                let cursor = RegistryCursor {
                    network_id: *network_id,
                    node_id: *node_id,
                };
                if self.revocations.is_revoked(*network_id, *node_id)
                    || after.is_some_and(|previous| cursor <= previous)
                {
                    return None;
                }
                let remaining = stored
                    .expires_at
                    .saturating_sub(now_secs)
                    .min(u64::from(u32::MAX))
                    as u32;
                (remaining > 0).then(|| {
                    (
                        cursor,
                        ReplicaRecord {
                            signed: stored.signed.clone(),
                            source: stored.source,
                            remaining_ttl_secs: remaining,
                            owner: stored.owner,
                        },
                    )
                })
            })
            .collect();
        entries.sort_by_key(|(cursor, _)| *cursor);
        let has_more = entries.len() > limit;
        let next = if has_more {
            entries.get(limit - 1).map(|(cursor, _)| *cursor)
        } else {
            None
        };
        let records = entries
            .into_iter()
            .take(limit)
            .map(|(_, record)| record)
            .collect();
        (records, next)
    }

    /// 导出按 `(network_id, node_id)` 稳定排序、带绝对过期时间的持久化记录。
    pub fn export_persisted(&mut self, now_secs: u64) -> Vec<PersistedRecord> {
        self.prune_expired(now_secs);
        let mut entries: Vec<(RegistryCursor, PersistedRecord)> = self
            .records
            .iter()
            .filter_map(|((network_id, node_id), stored)| {
                (!self.revocations.is_revoked(*network_id, *node_id)
                    && stored.expires_at > now_secs)
                    .then(|| {
                    (
                        RegistryCursor {
                            network_id: *network_id,
                            node_id: *node_id,
                        },
                        PersistedRecord {
                            signed: stored.signed.clone(),
                            source: stored.source,
                            expires_at: stored.expires_at,
                            owner: stored.owner,
                        },
                    )
                })
            })
            .collect();
        entries.sort_by_key(|(cursor, _)| *cursor);
        entries
            .into_iter()
            .map(|(_, record)| record)
            .collect()
    }

    /// 从本地快照恢复记录，仍执行签名、序列号、TTL 与配额校验。
    pub fn restore_persisted(
        &mut self,
        records: impl IntoIterator<Item = PersistedRecord>,
        now_secs: u64,
    ) -> Result<usize, ServerError> {
        let mut restored = 0usize;
        for record in records {
            if record.expires_at <= now_secs {
                continue;
            }
            let remaining = record.expires_at.saturating_sub(now_secs);
            let requested_ttl =
                remaining.min(u64::from(record.signed.record.ttl_secs));
            if self.store(
                record.signed,
                record.source,
                requested_ttl,
                now_secs,
                record.owner,
                false,
            )? {
                restored = restored.saturating_add(1);
            }
        }
        Ok(restored)
    }

    /// 仅当 `src` 记录确实来自 `from` 地址时，才返回同一网络中 `dst` 的当前源地址。
    pub fn resolve_relay(
        &mut self,
        from: SocketAddr,
        src: NodeId,
        dst: NodeId,
        now_secs: u64,
    ) -> Option<SocketAddr> {
        self.resolve_relay_destination(from, src, dst, now_secs)
            .map(|destination| destination.source)
    }

    /// 在确认 UDP 来源记录后，同时返回目的节点地址与其归属服务器。
    pub fn resolve_relay_destination(
        &mut self,
        from: SocketAddr,
        src: NodeId,
        dst: NodeId,
        now_secs: u64,
    ) -> Option<RelayDestination> {
        if src == dst {
            return None;
        }
        self.prune_expired(now_secs);
        let network = self
            .records
            .iter()
            .find(|((network, node), stored)| {
                *node == src
                    && stored.source == from
                    && !self.revocations.is_revoked(*network, *node)
            })
            .map(|((network, _), _)| *network)?;
        self.records
            .get(&(network, dst))
            .filter(|stored| {
                stored.expires_at > now_secs
                    && !self.revocations.is_revoked(network, dst)
            })
            .map(|stored| RelayDestination {
                source: stored.source,
                owner: stored.owner,
            })
    }

    /// 返回 UDP 中继来源当前所属网络；用于无法在本机找到目的节点时定向到集群。
    pub fn relay_network(
        &mut self,
        from: SocketAddr,
        src: NodeId,
        now_secs: u64,
    ) -> Option<[u8; 16]> {
        if self
            .records
            .iter()
            .any(|((network, node), stored)| {
                *node == src
                    && stored.source == from
                    && !self.revocations.is_revoked(*network, *node)
            })
        {
            self.prune_expired(now_secs);
        }
        self.records
            .iter()
            .find(|((network, node), stored)| {
                *node == src
                    && stored.source == from
                    && stored.expires_at > now_secs
                    && !self.revocations.is_revoked(*network, *node)
            })
            .map(|((network, _), _)| *network)
    }

    /// 仅由已认证的集群成员调用：在指定网络内解析来源与目的节点的中继地址。
    pub fn resolve_cluster_relay(
        &mut self,
        network_id: &[u8; 16],
        src: NodeId,
        dst: NodeId,
        now_secs: u64,
    ) -> Option<SocketAddr> {
        self.resolve_cluster_relay_destination(
            network_id,
            src,
            dst,
            now_secs,
        )
        .map(|destination| destination.source)
    }

    /// 返回集群副本中的目的地址与归属，供接收服务器决定是否本地交付。
    pub fn resolve_cluster_relay_destination(
        &mut self,
        network_id: &[u8; 16],
        src: NodeId,
        dst: NodeId,
        now_secs: u64,
    ) -> Option<RelayDestination> {
        if src == dst {
            return None;
        }
        self.prune_expired(now_secs);
        let source = self.records.get(&(*network_id, src))?;
        let destination = self.records.get(&(*network_id, dst))?;
        (source.expires_at > now_secs
            && destination.expires_at > now_secs
            && !self.revocations.is_revoked(*network_id, src)
            && !self.revocations.is_revoked(*network_id, dst))
            .then_some(RelayDestination {
                source: destination.source,
                owner: destination.owner,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bincore_crypto::Identity;
    use bincore_punch::{Candidate, CandidateKind};
    use bincore_signal::PeerRecord;

    fn signed(identity: &Identity, seq: u64) -> SignedPeerRecord {
        PeerRecord {
            network_id: [7u8; 16],
            node_id: identity.node_id(),
            ed25519_public: identity.ed25519_public(),
            seq,
            ttl_secs: 120,
            candidates: vec![Candidate::new(
                CandidateKind::ServerReflexive,
                "198.51.100.7:51820".parse().unwrap(),
            )],
        }
        .sign(identity)
        .unwrap()
    }

    #[test]
    fn replica_refresh_preserves_local_owner_until_a_newer_registration() {
        let identity = Identity::from_seed([31u8; 32]);
        let source = "192.0.2.7:41000".parse().unwrap();
        let local_owner = [1u8; 16];
        let remote_owner = [2u8; 16];
        let mut registry = Registry::new(ServerConfig::default());
        registry
            .register_with_owner(signed(&identity, 1), source, 10, Some(local_owner))
            .unwrap();

        let replica = ReplicaRecord {
            signed: signed(&identity, 1),
            source,
            remaining_ttl_secs: 110,
            owner: Some(remote_owner),
        };
        assert!(!registry.import_replica(replica.clone(), 11).unwrap());
        assert_eq!(
            registry.export_replica_page(None, 8, 11).0[0].owner,
            Some(local_owner)
        );

        let refreshed = ReplicaRecord {
            signed: signed(&identity, 2),
            source,
            remaining_ttl_secs: 100,
            owner: Some(remote_owner),
        };
        assert!(registry.import_replica(refreshed, 12).unwrap());
        assert_eq!(
            registry.export_replica_page(None, 8, 12).0[0].owner,
            Some(remote_owner)
        );
    }

    #[test]
    fn legacy_replica_without_owner_does_not_erase_known_ownership() {
        let identity = Identity::from_seed([32u8; 32]);
        let source = "192.0.2.8:41000".parse().unwrap();
        let owner = [3u8; 16];
        let mut registry = Registry::new(ServerConfig::default());
        registry
            .register_with_owner(signed(&identity, 1), source, 10, Some(owner))
            .unwrap();
        let same = ReplicaRecord {
            signed: signed(&identity, 1),
            source,
            remaining_ttl_secs: 100,
            owner: None,
        };
        registry.import_replica(same, 11).unwrap();
        assert_eq!(
            registry.export_replica_page(None, 8, 11).0[0].owner,
            Some(owner)
        );
    }
}
