use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use bincore_crypto::{
    RevocationAuthorityKey, SignedRevocationList, VerifiedRevocationList,
};
use bincore_proto::NodeId;

const MAX_REVOCATION_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_REVOCATION_LISTS: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationListSnapshot {
    pub network_id: [u8; 16],
    pub authority_epoch: u64,
    pub sequence: u64,
    pub issued_at: u64,
    pub revoked_nodes: Vec<NodeId>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerRevocationSnapshot {
    pub enabled: bool,
    pub generation: u64,
    pub lists: Vec<RevocationListSnapshot>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationChange {
    pub network_id: [u8; 16],
    pub revoked_nodes: Vec<NodeId>,
}

#[derive(Debug)]
struct ServerRevocationInner {
    authorities: Vec<RevocationAuthorityKey>,
    lists: BTreeMap<[u8; 16], VerifiedRevocationList>,
    state_file: Option<PathBuf>,
    generation: u64,
}

/// 所有服务器入口共享的撤销视图。
///
/// 名单以 `network_id` 隔离，只能通过配置的本地管理员公钥验签；持久化路径
/// 仅用于保护单机重启不回退，不作为跨服务器共识。
#[derive(Clone, Debug)]
pub struct ServerRevocationStore {
    inner: Arc<RwLock<ServerRevocationInner>>,
}

impl ServerRevocationStore {
    pub fn disabled() -> Self {
        Self::new(Vec::new())
    }

    pub fn new(authorities: Vec<RevocationAuthorityKey>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(ServerRevocationInner {
                authorities,
                lists: BTreeMap::new(),
                state_file: None,
                generation: 0,
            })),
        }
    }

    pub fn load(
        authorities: Vec<RevocationAuthorityKey>,
        initial_file: Option<&Path>,
        state_file: Option<&Path>,
    ) -> Result<Self, String> {
        if authorities.is_empty() {
            if initial_file.is_some() || state_file.is_some() {
                return Err(
                    "revocation files require revocation-authority".to_string()
                );
            }
            return Ok(Self::disabled());
        }
        let store = Self::new(authorities);
        store
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .state_file = state_file.map(Path::to_path_buf);
        let mut lists = Vec::new();
        if let Some(path) = initial_file {
            lists.extend(read_revocation_file(path, "revocation file")?);
        }
        if let Some(path) = state_file {
            match fs::metadata(path) {
                Ok(_) => {
                    lists.extend(read_revocation_file(
                        path,
                        "revocation state file",
                    )?);
                }
                Err(error)
                    if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(format!(
                        "cannot access revocation state file {}: {error}",
                        path.display()
                    ))
                }
            }
        }
        if lists.len() > MAX_REVOCATION_LISTS {
            return Err(format!(
                "at most {MAX_REVOCATION_LISTS} revocation lists may be loaded"
            ));
        }
        if !lists.is_empty() {
            store.apply_many(&lists)?;
        }
        Ok(store)
    }

    pub fn is_enabled(&self) -> bool {
        !self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .authorities
            .is_empty()
    }

    pub fn generation(&self) -> u64 {
        self.inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .generation
    }

    pub fn is_revoked(
        &self,
        network_id: [u8; 16],
        node_id: NodeId,
    ) -> bool {
        self.inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .lists
            .get(&network_id)
            .is_some_and(|list| list.is_revoked(node_id))
    }

    pub fn signed_lists(&self) -> Vec<SignedRevocationList> {
        self.inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .lists
            .values()
            .map(|list| list.signed().clone())
            .collect()
    }

    pub fn snapshot(&self) -> ServerRevocationSnapshot {
        let inner = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ServerRevocationSnapshot {
            enabled: !inner.authorities.is_empty(),
            generation: inner.generation,
            lists: inner
                .lists
                .values()
                .map(|list| RevocationListSnapshot {
                    network_id: list.network_id(),
                    authority_epoch: list.authority_epoch(),
                    sequence: list.sequence(),
                    issued_at: list.issued_at(),
                    revoked_nodes: list.revoked().to_vec(),
                })
                .collect(),
        }
    }

    pub fn apply_signed(
        &self,
        signed: &SignedRevocationList,
    ) -> Result<bool, String> {
        Ok(!self.apply_many(std::slice::from_ref(signed))?.is_empty())
    }

    pub fn apply_many(
        &self,
        signed_lists: &[SignedRevocationList],
    ) -> Result<Vec<RevocationChange>, String> {
        if signed_lists.is_empty() {
            return Ok(Vec::new());
        }
        if signed_lists.len() > MAX_REVOCATION_LISTS {
            return Err(format!(
                "at most {MAX_REVOCATION_LISTS} revocation lists may be applied at once"
            ));
        }
        let authorities = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .authorities
            .clone();
        if authorities.is_empty() {
            return Err(
                "server has no configured revocation authority".to_string()
            );
        }
        let mut verified = Vec::with_capacity(signed_lists.len());
        for signed in signed_lists {
            verified.push(
                signed
                    .verify_any_network_trusted(&authorities)
                    .map_err(|error| error.to_string())?,
            );
        }

        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut candidate = inner.lists.clone();
        let mut changed = BTreeSet::new();
        for list in verified {
            let network_id = list.network_id();
            if let Some(current) = candidate.get(&network_id) {
                let same_order = current.authority_epoch()
                    == list.authority_epoch()
                    && current.sequence() == list.sequence();
                if same_order {
                    if current.signed().as_bytes()
                        != list.signed().as_bytes()
                    {
                        return Err(format!(
                            "conflicting revocation lists for network {} at epoch {} sequence {}",
                            hex(&network_id),
                            list.authority_epoch(),
                            list.sequence(),
                        ));
                    }
                    continue;
                }
                if !list.supersedes(current) {
                    continue;
                }
            }
            candidate.insert(network_id, list);
            changed.insert(network_id);
        }
        if changed.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(path) = inner.state_file.as_deref() {
            persist_lists(path, &candidate)?;
        }
        inner.lists = candidate;
        inner.generation = inner.generation.saturating_add(1);
        Ok(changed
            .into_iter()
            .map(|network_id| RevocationChange {
                network_id,
                revoked_nodes: inner
                    .lists
                    .get(&network_id)
                    .map(|list| list.revoked().to_vec())
                    .unwrap_or_default(),
            })
            .collect())
    }
}

pub fn parse_revocation_lists_text(
    text: &str,
) -> Result<Vec<SignedRevocationList>, String> {
    let mut lists = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if lists.len() >= MAX_REVOCATION_LISTS {
            return Err(format!(
                "at most {MAX_REVOCATION_LISTS} revocation lists are supported"
            ));
        }
        lists.push(
            SignedRevocationList::decode_hex(line)
                .map_err(|error| format!("invalid revocation list: {error}"))?,
        );
    }
    if lists.is_empty() {
        return Err("revocation file contains no signed lists".to_string());
    }
    Ok(lists)
}

fn read_revocation_file(
    path: &Path,
    label: &str,
) -> Result<Vec<SignedRevocationList>, String> {
    let file = File::open(path).map_err(|error| {
        format!("cannot read {label} {}: {error}", path.display())
    })?;
    let mut bytes = Vec::new();
    file.take((MAX_REVOCATION_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            format!("cannot read {label} {}: {error}", path.display())
        })?;
    if bytes.len() > MAX_REVOCATION_FILE_BYTES {
        return Err(format!(
            "{label} {} exceeds the size limit",
            path.display()
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        format!("{label} {} is not valid UTF-8", path.display())
    })?;
    parse_revocation_lists_text(&text).map_err(|error| {
        format!("invalid {label} {}: {error}", path.display())
    })
}

pub(crate) fn load_revocation_lists_file(
    path: &Path,
) -> Result<Vec<SignedRevocationList>, String> {
    read_revocation_file(path, "revocation file")
}

fn persist_lists(
    path: &Path,
    lists: &BTreeMap<[u8; 16], VerifiedRevocationList>,
) -> Result<(), String> {
    let mut encoded = Vec::new();
    for list in lists.values() {
        encoded.extend_from_slice(list.signed().encode_hex().as_bytes());
        encoded.push(b'\n');
    }
    write_atomic(path, &encoded).map_err(|error| {
        format!(
            "cannot write revocation state file {}: {error}",
            path.display()
        )
    })
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "revocation state path has no file name",
            )
        })?;
    let temp_path = parent.join(format!(
        ".{file_name}.tmp-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let result = (|| -> std::io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp_path, path)?;
        #[cfg(unix)]
        {
            File::open(parent)?.sync_all()?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use bincore_crypto::RevocationAuthority;

    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "bincore-server-revocation-{name}-{}-{nonce}",
            std::process::id()
        ))
    }

    #[test]
    fn lists_are_isolated_by_network_and_reject_same_order_conflicts() {
        let authority = RevocationAuthority::from_seed([31u8; 32]);
        let store = ServerRevocationStore::new(vec![authority.trust(1)]);
        let revoked = NodeId([7u8; 16]);
        let first = authority
            .sign([1u8; 16], 1, 1, 10, vec![revoked])
            .unwrap();
        assert!(store.apply_signed(&first).unwrap());
        assert!(store.is_revoked([1u8; 16], revoked));
        assert!(!store.is_revoked([2u8; 16], revoked));

        let other = authority
            .sign([2u8; 16], 1, 1, 11, vec![NodeId([8u8; 16])])
            .unwrap();
        assert!(store.apply_signed(&other).unwrap());
        assert!(store.is_revoked([2u8; 16], NodeId([8u8; 16])));
        assert!(store.apply_signed(&first).unwrap() == false);
        let conflict = authority
            .sign([1u8; 16], 1, 1, 12, Vec::new())
            .unwrap();
        assert!(store
            .apply_signed(&conflict)
            .unwrap_err()
            .contains("conflicting"));
        assert!(store.is_revoked([1u8; 16], revoked));

        let higher = authority
            .sign([1u8; 16], 1, 2, 13, Vec::new())
            .unwrap();
        assert!(store.apply_signed(&higher).unwrap());
        assert!(!store.is_revoked([1u8; 16], revoked));
        assert!(store.snapshot().lists.len() == 2);
    }

    #[test]
    fn persistent_state_merges_networks_and_does_not_roll_back() {
        let dir = temp_dir("persistence");
        fs::create_dir_all(&dir).unwrap();
        let authority = RevocationAuthority::from_seed([32u8; 32]);
        let first = authority
            .sign([1u8; 16], 1, 1, 10, vec![NodeId([1u8; 16])])
            .unwrap();
        let second = authority
            .sign([2u8; 16], 1, 1, 11, vec![NodeId([2u8; 16])])
            .unwrap();
        let initial = dir.join("revocations.txt");
        let state = dir.join("revocations.state");
        fs::write(
            &initial,
            format!("{}\n{}\n", first.encode_hex(), second.encode_hex()),
        )
        .unwrap();
        let loaded = ServerRevocationStore::load(
            vec![authority.trust(1)],
            Some(&initial),
            Some(&state),
        )
        .unwrap();
        assert!(loaded.is_revoked([1u8; 16], NodeId([1u8; 16])));
        assert!(loaded.is_revoked([2u8; 16], NodeId([2u8; 16])));

        let newer = authority
            .sign(
                [1u8; 16],
                1,
                2,
                20,
                vec![NodeId([3u8; 16])],
            )
            .unwrap();
        assert!(loaded.apply_signed(&newer).unwrap());
        drop(loaded);

        let reloaded = ServerRevocationStore::load(
            vec![authority.trust(1)],
            Some(&initial),
            Some(&state),
        )
        .unwrap();
        assert!(!reloaded.is_revoked([1u8; 16], NodeId([1u8; 16])));
        assert!(reloaded.is_revoked([1u8; 16], NodeId([3u8; 16])));
        assert!(reloaded.is_revoked([2u8; 16], NodeId([2u8; 16])));
        assert_eq!(reloaded.snapshot().lists.len(), 2);

        let conflict = authority
            .sign([1u8; 16], 1, 2, 21, Vec::new())
            .unwrap();
        fs::write(
            &initial,
            format!("{}\n", conflict.encode_hex()),
        )
        .unwrap();
        assert!(ServerRevocationStore::load(
            vec![authority.trust(1)],
            Some(&initial),
            Some(&state),
        )
        .is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn persistence_failure_does_not_publish_the_new_list() {
        let dir = temp_dir("failure");
        fs::create_dir_all(&dir).unwrap();
        let authority = RevocationAuthority::from_seed([33u8; 32]);
        let store = ServerRevocationStore::new(vec![authority.trust(1)]);
        store
            .inner
            .write()
            .unwrap()
            .state_file = Some(dir.join("missing").join("revocations.state"));
        let signed = authority
            .sign([1u8; 16], 1, 1, 10, vec![NodeId([4u8; 16])])
            .unwrap();
        assert!(store.apply_signed(&signed).is_err());
        assert!(!store.is_revoked([1u8; 16], NodeId([4u8; 16])));
        fs::remove_dir_all(dir).unwrap();
    }
}
