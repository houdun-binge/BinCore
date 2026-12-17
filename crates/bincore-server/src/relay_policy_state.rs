use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use thiserror::Error;

use bincore_traffic::MAX_RATE_KBPS;

use crate::relay_policy::RelayTrafficPolicy;

const POLICY_STATE_MAGIC: &[u8; 8] = b"BCRPLST1";
const POLICY_STATE_PAYLOAD_LEN: usize = 8 + 8 + 8 + 8 + 1;
const POLICY_STATE_CHECKSUM_LEN: usize = 32;
const POLICY_STATE_LEN: usize =
    POLICY_STATE_PAYLOAD_LEN + POLICY_STATE_CHECKSUM_LEN;

#[derive(Debug, Error)]
pub enum RelayPolicyStateError {
    #[error("cannot {action} relay policy state file {path}: {source}")]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid relay policy state file {path}: {reason}")]
    Invalid { path: PathBuf, reason: String },
}

#[derive(Clone, Debug)]
pub struct RelayPolicyState {
    path: PathBuf,
    policy: Option<RelayTrafficPolicy>,
}

impl RelayPolicyState {
    pub fn open(
        path: impl Into<PathBuf>,
    ) -> Result<Self, RelayPolicyStateError> {
        let path = path.into();
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self {
                    path,
                    policy: None,
                })
            }
            Err(source) => {
                return Err(RelayPolicyStateError::Io {
                    action: "open",
                    path,
                    source,
                })
            }
        };
        let mut bytes = Vec::new();
        file.take((POLICY_STATE_LEN + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|source| RelayPolicyStateError::Io {
                action: "read",
                path: path.clone(),
                source,
            })?;
        let policy = decode_policy(&bytes)
            .map_err(|reason| invalid(&path, reason))?;
        Ok(Self {
            path,
            policy: Some(policy),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn policy(&self) -> Option<RelayTrafficPolicy> {
        self.policy
    }

    pub fn save(
        &self,
        policy: RelayTrafficPolicy,
    ) -> Result<(), RelayPolicyStateError> {
        policy
            .validate()
            .map_err(|reason| invalid(&self.path, reason))?;
        let bytes = encode_policy(policy);
        write_atomic(&self.path, &bytes)
    }
}

fn invalid(path: &Path, reason: impl Into<String>) -> RelayPolicyStateError {
    RelayPolicyStateError::Invalid {
        path: path.to_path_buf(),
        reason: reason.into(),
    }
}

fn encode_policy(policy: RelayTrafficPolicy) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(POLICY_STATE_LEN);
    bytes.extend_from_slice(POLICY_STATE_MAGIC);
    bytes.extend_from_slice(&policy.rate_limit_kbps.to_be_bytes());
    bytes.extend_from_slice(&policy.rate_limit_per_node_kbps.to_be_bytes());
    bytes.extend_from_slice(&policy.rate_limit_per_network_kbps.to_be_bytes());
    bytes.push(u8::from(policy.queue_enabled));
    let checksum = blake3::hash(&bytes);
    bytes.extend_from_slice(checksum.as_bytes());
    bytes
}

fn decode_policy(bytes: &[u8]) -> Result<RelayTrafficPolicy, String> {
    if bytes.len() != POLICY_STATE_LEN {
        return Err("relay policy state file has an invalid length".to_string());
    }
    let (payload, checksum) = bytes.split_at(POLICY_STATE_PAYLOAD_LEN);
    if blake3::hash(payload).as_bytes() != checksum {
        return Err("relay policy state file checksum mismatch".to_string());
    }
    if &payload[..8] != POLICY_STATE_MAGIC {
        return Err("unsupported relay policy state file format".to_string());
    }
    let read_u64 = |offset: usize| {
        u64::from_be_bytes(
            payload[offset..offset + 8].try_into().unwrap(),
        )
    };
    let queue_enabled = match payload[32] {
        0 => false,
        1 => true,
        _ => {
            return Err(
                "relay policy queue flag must be zero or one".to_string()
            )
        }
    };
    let policy = RelayTrafficPolicy {
        rate_limit_kbps: read_u64(8),
        rate_limit_per_node_kbps: read_u64(16),
        rate_limit_per_network_kbps: read_u64(24),
        queue_enabled,
    };
    for (name, value) in [
        ("global", policy.rate_limit_kbps),
        ("per-node", policy.rate_limit_per_node_kbps),
        ("per-network", policy.rate_limit_per_network_kbps),
    ] {
        if value > MAX_RATE_KBPS {
            return Err(format!(
                "{name} relay rate limit must be in 0..={MAX_RATE_KBPS}"
            ));
        }
    }
    Ok(policy)
}

fn write_atomic(
    path: &Path,
    bytes: &[u8],
) -> Result<(), RelayPolicyStateError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| {
            invalid(path, "relay policy state path has no file name")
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
    if let Err(source) = result {
        let _ = fs::remove_file(&temp_path);
        return Err(RelayPolicyStateError::Io {
            action: "write",
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "bincore-relay-policy-{name}-{}-{nonce}.state",
            std::process::id()
        ))
    }

    #[test]
    fn policy_state_roundtrips_and_rejects_tampering() {
        let path = temp_path("roundtrip");
        let state = RelayPolicyState::open(&path).unwrap();
        assert!(state.policy().is_none());
        let policy = RelayTrafficPolicy {
            rate_limit_kbps: 12_000,
            rate_limit_per_node_kbps: 600,
            rate_limit_per_network_kbps: 9_000,
            queue_enabled: true,
        };
        state.save(policy).unwrap();
        let loaded = RelayPolicyState::open(&path).unwrap();
        assert_eq!(loaded.policy(), Some(policy));

        let mut bytes = fs::read(&path).unwrap();
        bytes[12] ^= 1;
        fs::write(&path, bytes).unwrap();
        assert!(matches!(
            RelayPolicyState::open(&path),
            Err(RelayPolicyStateError::Invalid { .. })
        ));
        let _ = fs::remove_file(path);
    }

    #[test]
    fn policy_state_rejects_invalid_limits_and_flags() {
        let policy = RelayTrafficPolicy {
            rate_limit_kbps: MAX_RATE_KBPS + 1,
            ..RelayTrafficPolicy::default()
        };
        assert!(policy.validate().is_err());
        let mut bytes = encode_policy(RelayTrafficPolicy::default());
        bytes[32] = 2;
        let payload_len = POLICY_STATE_PAYLOAD_LEN;
        bytes.truncate(payload_len);
        let checksum = blake3::hash(&bytes);
        bytes.extend_from_slice(checksum.as_bytes());
        assert!(decode_policy(&bytes).is_err());
    }
}
