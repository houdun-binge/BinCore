use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use bincore_signal::SignedPeerRecord;
use thiserror::Error;

use crate::registry::{PersistedRecord, Registry};
use crate::ServerError;

const STATE_MAGIC_V1: &[u8; 8] = b"BCREGST1";
const STATE_MAGIC: &[u8; 8] = b"BCREGST2";
const STATE_CHECKSUM_LEN: usize = 32;
const STATE_HEADER_LEN: usize = 8 + 4;
const MAX_STATE_FILE_BYTES: usize = 64 * 1024 * 1024;
const MAX_STATE_RECORDS: usize = 1_000_000;

#[derive(Debug, Error)]
pub enum RegistryStateError {
    #[error("cannot {action} registry state file {path}: {source}")]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid registry state file {path}: {reason}")]
    Invalid { path: PathBuf, reason: String },
}

#[derive(Clone, Debug)]
pub struct RegistryState {
    path: PathBuf,
    records: Vec<PersistedRecord>,
}

impl RegistryState {
    pub fn open(
        path: impl Into<PathBuf>,
        now_secs: u64,
    ) -> Result<Self, RegistryStateError> {
        let path = path.into();
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self {
                    path,
                    records: Vec::new(),
                })
            }
            Err(source) => {
                return Err(RegistryStateError::Io {
                    action: "open",
                    path,
                    source,
                })
            }
        };
        let mut bytes = Vec::new();
        file.take((MAX_STATE_FILE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|source| RegistryStateError::Io {
                action: "read",
                path: path.clone(),
                source,
            })?;
        if bytes.len() > MAX_STATE_FILE_BYTES {
            return Err(invalid(&path, "state file exceeds the size limit"));
        }
        let records = decode_records(&bytes, now_secs)
            .map_err(|reason| invalid(&path, reason))?;
        Ok(Self { path, records })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn record_count(&self) -> usize {
        self.records.len()
    }

    pub fn restore(
        &self,
        registry: &mut Registry,
        now_secs: u64,
    ) -> Result<usize, ServerError> {
        registry.restore_persisted(self.records.clone(), now_secs)
    }

    pub fn save(
        &self,
        registry: &mut Registry,
        now_secs: u64,
    ) -> Result<(), RegistryStateError> {
        let records = registry.export_persisted(now_secs);
        let bytes = encode_records(&records)
            .map_err(|reason| invalid(&self.path, reason))?;
        write_atomic(&self.path, &bytes)
    }
}

fn invalid(path: &Path, reason: impl Into<String>) -> RegistryStateError {
    RegistryStateError::Invalid {
        path: path.to_path_buf(),
        reason: reason.into(),
    }
}

fn encode_records(records: &[PersistedRecord]) -> Result<Vec<u8>, String> {
    if records.len() > MAX_STATE_RECORDS {
        return Err("too many records for a state file".to_string());
    }
    let mut out = Vec::new();
    out.extend_from_slice(STATE_MAGIC);
    out.extend_from_slice(&(records.len() as u32).to_be_bytes());
    for record in records {
        if record.signed.record.ttl_secs == 0 {
            return Err("state record has zero TTL".to_string());
        }
        let signed = record.signed.encode();
        let signed_len = u32::try_from(signed.len())
            .map_err(|_| "state record is too large".to_string())?;
        out.extend_from_slice(&signed_len.to_be_bytes());
        out.extend_from_slice(&signed);
        match record.source.ip() {
            IpAddr::V4(ip) => {
                out.push(4);
                out.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out.push(6);
                out.extend_from_slice(&ip.octets());
            }
        }
        out.extend_from_slice(&record.source.port().to_be_bytes());
        out.extend_from_slice(&record.expires_at.to_be_bytes());
        match record.owner {
            Some(owner) => {
                out.push(1);
                out.extend_from_slice(&owner);
            }
            None => out.push(0),
        }
    }
    let checksum = blake3::hash(&out);
    out.extend_from_slice(checksum.as_bytes());
    Ok(out)
}

fn decode_records(
    bytes: &[u8],
    now_secs: u64,
) -> Result<Vec<PersistedRecord>, String> {
    if bytes.len() < STATE_HEADER_LEN + STATE_CHECKSUM_LEN {
        return Err("state file is truncated".to_string());
    }
    let payload_len = bytes.len() - STATE_CHECKSUM_LEN;
    let (payload, checksum) = bytes.split_at(payload_len);
    if blake3::hash(payload).as_bytes() != checksum {
        return Err("state file checksum mismatch".to_string());
    }
    if &payload[..8] != STATE_MAGIC
        && &payload[..8] != STATE_MAGIC_V1
    {
        return Err("unsupported state file format".to_string());
    }
    let has_owner = &payload[..8] == STATE_MAGIC;
    let count = u32::from_be_bytes(
        payload[8..12]
            .try_into()
            .map_err(|_| "state header is truncated".to_string())?,
    ) as usize;
    if count > MAX_STATE_RECORDS {
        return Err("state file contains too many records".to_string());
    }
    let mut reader = Reader::new(&payload[STATE_HEADER_LEN..]);
    let mut records = Vec::new();
    for _ in 0..count {
        let signed_len = usize::try_from(reader.u32()?)
            .map_err(|_| "state record length overflow".to_string())?;
        let signed = SignedPeerRecord::decode(reader.take(signed_len)?)
            .map_err(|error| format!("invalid signed peer record: {error}"))?;
        signed
            .verify()
            .map_err(|error| format!("invalid peer record signature: {error}"))?;
        if signed.record.ttl_secs == 0 {
            return Err("state record has zero TTL".to_string());
        }
        let source = decode_socket_address(&mut reader)?;
        let expires_at = reader.u64()?;
        let owner = if has_owner {
            match reader.u8()? {
                0 => None,
                1 => {
                    let mut owner = [0u8; 16];
                    owner.copy_from_slice(reader.take(16)?);
                    Some(owner)
                }
                _ => {
                    return Err(
                        "invalid state record owner marker".to_string()
                    )
                }
            }
        } else {
            None
        };
        if expires_at > now_secs {
            records.push(PersistedRecord {
                signed,
                source,
                expires_at,
                owner,
            });
        }
    }
    reader.finish()?;
    Ok(records)
}

fn decode_socket_address(reader: &mut Reader<'_>) -> Result<SocketAddr, String> {
    let ip = match reader.u8()? {
        4 => {
            let octets: [u8; 4] = reader
                .take(4)?
                .try_into()
                .map_err(|_| "truncated IPv4 address".to_string())?;
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        6 => {
            let octets: [u8; 16] = reader
                .take(16)?
                .try_into()
                .map_err(|_| "truncated IPv6 address".to_string())?;
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => return Err("unsupported state address family".to_string()),
    };
    Ok(SocketAddr::new(ip, reader.u16()?))
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), RegistryStateError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| invalid(path, "state path has no file name"))?;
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
    if let Err(source) = result {
        let _ = fs::remove_file(&temp_path);
        return Err(RegistryStateError::Io {
            action: "write",
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], String> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or_else(|| "state record length overflow".to_string())?;
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or_else(|| "state file is truncated".to_string())?;
        self.offset = end;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_be_bytes(
            self.take(2)?
                .try_into()
                .map_err(|_| "state file is truncated".to_string())?,
        ))
    }

    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| "state file is truncated".to_string())?,
        ))
    }

    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_be_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| "state file is truncated".to_string())?,
        ))
    }

    fn finish(&self) -> Result<(), String> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err("state file has trailing bytes".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use bincore_crypto::Identity;
    use bincore_punch::{Candidate, CandidateKind};
    use bincore_signal::PeerRecord;

    use super::*;
    use crate::ServerConfig;

    fn temp_dir(name: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "bincore-state-{name}-{}-{nonce}",
            std::process::id()
        ))
    }

    fn persisted(
        identity: &Identity,
        network_id: [u8; 16],
        source: &str,
        expires_at: u64,
    ) -> PersistedRecord {
        let record = PeerRecord {
            network_id,
            node_id: identity.node_id(),
            ed25519_public: identity.ed25519_public(),
            seq: 1,
            ttl_secs: 600,
            candidates: vec![Candidate::new(
                CandidateKind::Host,
                "192.168.50.10:51820".parse().unwrap(),
            )],
        };
        PersistedRecord {
            signed: record.sign(identity).unwrap(),
            source: source.parse().unwrap(),
            expires_at,
            owner: None,
        }
    }

    #[test]
    fn state_file_roundtrips_ipv4_ipv6_and_exact_expiry() {
        let identity_v4 = Identity::from_seed([41u8; 32]);
        let identity_v6 = Identity::from_seed([42u8; 32]);
        let records = vec![
            persisted(&identity_v4, [1u8; 16], "198.51.100.7:443", 1_060),
            persisted(
                &identity_v6,
                [2u8; 16],
                "[2001:db8::7]:8443",
                1_060,
            ),
        ];
        let encoded = encode_records(&records).unwrap();
        let decoded = decode_records(&encoded, 1_000).unwrap();
        assert_eq!(decoded, records);
        assert!(decode_records(&encoded, 1_060).unwrap().is_empty());
    }

    #[test]
    fn state_file_v2_preserves_owner_and_v1_loads_without_owner() {
        let identity = Identity::from_seed([49u8; 32]);
        let mut record =
            persisted(&identity, [7u8; 16], "198.51.100.19:443", 1_060);
        record.owner = Some([0x66u8; 16]);
        let v2 = encode_records(&[record.clone()]).unwrap();
        assert_eq!(&v2[..8], STATE_MAGIC);
        assert_eq!(decode_records(&v2, 1_000).unwrap(), vec![record.clone()]);

        let signed = record.signed.encode();
        let mut payload = Vec::new();
        payload.extend_from_slice(STATE_MAGIC_V1);
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&(signed.len() as u32).to_be_bytes());
        payload.extend_from_slice(&signed);
        payload.push(4);
        payload.extend_from_slice(&[198, 51, 100, 19]);
        payload.extend_from_slice(&443u16.to_be_bytes());
        payload.extend_from_slice(&record.expires_at.to_be_bytes());
        let mut v1 = payload;
        let checksum = blake3::hash(&v1);
        v1.extend_from_slice(checksum.as_bytes());
        let decoded = decode_records(&v1, 1_000).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].owner, None);
        assert_eq!(decoded[0].signed, record.signed);
    }

    #[test]
    fn state_file_rejects_tampering_truncation_and_bad_signatures() {
        let identity = Identity::from_seed([43u8; 32]);
        let records =
            vec![persisted(&identity, [3u8; 16], "198.51.100.8:443", 1_060)];
        let encoded = encode_records(&records).unwrap();

        let mut tampered = encoded.clone();
        tampered[20] ^= 0x01;
        assert!(decode_records(&tampered, 1_000)
            .unwrap_err()
            .contains("checksum"));
        assert!(decode_records(&encoded[..encoded.len() - 1], 1_000).is_err());

        let mut bad_signature = records.clone();
        bad_signature[0].signed.signature[0] ^= 0x01;
        let rehashed = encode_records(&bad_signature).unwrap();
        assert!(decode_records(&rehashed, 1_000)
            .unwrap_err()
            .contains("signature"));
    }

    #[test]
    fn save_replaces_snapshot_and_restore_preserves_relay_source() {
        let dir = temp_dir("roundtrip");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("registry.state");
        let alice = Identity::from_seed([44u8; 32]);
        let bob = Identity::from_seed([45u8; 32]);
        let first = persisted(
            &alice,
            [4u8; 16],
            "198.51.100.9:443",
            1_060,
        );
        let second = persisted(
            &bob,
            [4u8; 16],
            "198.51.100.10:8443",
            1_120,
        );
        let first_bytes =
            encode_records(std::slice::from_ref(&first)).unwrap();
        write_atomic(&path, &first_bytes).unwrap();
        let state = RegistryState::open(&path, 1_000).unwrap();
        assert_eq!(state.record_count(), 1);
        let mut restored_first = Registry::new(ServerConfig::default());
        assert_eq!(state.restore(&mut restored_first, 1_000).unwrap(), 1);

        let mut registry = Registry::new(ServerConfig::default());
        let initial = vec![first.clone(), second.clone()];
        registry.restore_persisted(initial, 1_000).unwrap();
        assert_eq!(
            registry
            .resolve_relay(
                "198.51.100.9:443".parse().unwrap(),
                alice.node_id(),
                bob.node_id(),
                1_000,
            )
            .unwrap()
            .to_string(),
            "198.51.100.10:8443"
        );
        state.save(&mut registry, 1_000).unwrap();
        let reloaded = RegistryState::open(&path, 1_001).unwrap();
        assert_eq!(reloaded.record_count(), 2);
        let remaining: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(remaining, vec!["registry.state".to_string()]);
        fs::remove_dir_all(dir).unwrap();
    }
}
