//! BinCore 文本配置、身份密钥与网络密钥的持久化。
//!
//! 配置文件只保存密钥文件路径，不直接保存密钥材料。

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use bincore_acl::{
    AccessPolicy, AclAction, AclRule, Direction, PortRange, Protocol,
};
use bincore_crypto::{Identity, RevocationAuthorityKey};
use bincore_proto::NodeId;
use bincore_route::{IpPrefix, PrefixV4, PrefixV6};
use bincore_wg::{
    decode_key_base64, PresharedKey, PrivateKey as WireGuardPrivateKey,
    PublicKey as WireGuardPublicKey, WireGuardConfig,
    WireGuardPeer,
};
use rand::RngCore;
use thiserror::Error;
use zeroize::Zeroizing;

const FORMAT_VERSION: u32 = 1;
const MAX_CONFIG_FILE_BYTES: usize = 1024 * 1024;
const MAX_SECRET_FILE_BYTES: usize = 1024;
const MAX_LISTENERS_PER_PROXY_ENTRY: usize = 256;
const MAX_PROXY_LISTENERS: usize = 1_024;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("config io error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("config line {line}: {message}")]
    Syntax { line: usize, message: String },
    #[error("missing [{section}] {key}")]
    Missing { section: String, key: String },
    #[error("invalid value for [{section}] {key}: {message}")]
    Invalid {
        section: String,
        key: String,
        message: String,
    },
    #[error("unsupported config format version {0}")]
    UnsupportedVersion(u32),
    #[error("secret file {0} already exists")]
    SecretAlreadyExists(PathBuf),
    #[error("invalid secret file {path}: expected 64 hexadecimal characters")]
    InvalidSecret { path: PathBuf },
    #[error(
        "invalid WireGuard secret file {path}: expected a standard Base64 32-byte key"
    )]
    InvalidWireGuardSecret { path: PathBuf },
    #[error(
        "secret file {path} has insecure permissions {mode:04o}; use 0600 or 0640"
    )]
    InsecureSecretPermissions { path: PathBuf, mode: u32 },
}

struct Document {
    sections: BTreeMap<String, BTreeMap<String, String>>,
}

impl Document {
    fn parse(text: &str) -> Result<Self, ConfigError> {
        let mut sections: BTreeMap<String, BTreeMap<String, String>> =
            BTreeMap::new();
        let mut current: Option<String> = None;
        for (index, raw_line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
            let line_number = index + 1;
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') {
                if !line.ends_with(']') {
                    return Err(ConfigError::Syntax {
                        line: line_number,
                        message: "unterminated section header".into(),
                    });
                }
                let name = line[1..line.len() - 1].trim().to_ascii_lowercase();
                if name.is_empty() {
                    return Err(ConfigError::Syntax {
                        line: line_number,
                        message: "empty section name".into(),
                    });
                }
                sections.entry(name.clone()).or_default();
                current = Some(name);
                continue;
            }
            let Some(section) = current.as_ref() else {
                return Err(ConfigError::Syntax {
                    line: line_number,
                    message: "key-value pair outside a section".into(),
                });
            };
            let Some((key, value)) = line.split_once('=') else {
                return Err(ConfigError::Syntax {
                    line: line_number,
                    message: "expected key = value".into(),
                });
            };
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim().to_string();
            if key.is_empty() {
                return Err(ConfigError::Syntax {
                    line: line_number,
                    message: "empty key".into(),
                });
            }
            let Some(values) = sections.get_mut(section) else {
                return Err(ConfigError::Syntax {
                    line: line_number,
                    message: "current section disappeared while parsing".into(),
                });
            };
            if values.insert(key.clone(), value).is_some() {
                return Err(ConfigError::Syntax {
                    line: line_number,
                    message: format!("duplicate key {key}"),
                });
            }
        }
        Ok(Self { sections })
    }

    fn optional(&self, section: &str, key: &str) -> Option<&str> {
        self.sections
            .get(section)
            .and_then(|values| values.get(key))
            .map(String::as_str)
    }

    fn required(
        &self,
        section: &str,
        key: &str,
    ) -> Result<&str, ConfigError> {
        self.optional(section, key).ok_or_else(|| ConfigError::Missing {
            section: section.to_string(),
            key: key.to_string(),
        })
    }
}

#[derive(Clone)]
pub struct ClientFileConfig {
    pub mode: FileNodeMode,
    pub identity: Identity,
    pub network_key: Zeroizing<[u8; 32]>,
    /// 上一代网络密钥，仅在滚动轮换窗口内保留。
    pub previous_network_key: Option<Zeroizing<[u8; 32]>>,
    /// 显式固定的网络 ID；用于跨网络密钥轮换保持命名空间稳定。
    pub network_id: Option<[u8; 16]>,
    pub virtual_ip: Ipv4Addr,
    pub netmask: Ipv4Addr,
    pub virtual_ipv6: Option<Ipv6Addr>,
    pub ipv6_prefix_len: u8,
    pub listen: SocketAddr,
    pub mtu: usize,
    pub rendezvous: Vec<SocketAddr>,
    pub rendezvous_regions: Vec<(SocketAddr, String)>,
    pub preferred_regions: Vec<String>,
    pub tls_relay: Vec<SocketAddr>,
    pub tls_ca_file: Option<PathBuf>,
    pub tls_server_pin: Option<[u8; 32]>,
    pub wss_relay: Vec<SocketAddr>,
    pub wss_path: String,
    pub wss_server_name: Option<String>,
    pub wss_ca_file: Option<PathBuf>,
    pub wss_server_pin: Option<[u8; 32]>,
    pub h2_relay: Vec<SocketAddr>,
    pub h2_path: String,
    pub h2_server_name: Option<String>,
    pub h2_ca_file: Option<PathBuf>,
    pub h2_server_pin: Option<[u8; 32]>,
    pub h3_relay: Vec<SocketAddr>,
    pub h3_path: String,
    pub h3_server_name: Option<String>,
    pub h3_ca_file: Option<PathBuf>,
    pub h3_server_pin: Option<[u8; 32]>,
    pub poll_relay: Vec<SocketAddr>,
    pub poll_path: String,
    pub poll_server_name: Option<String>,
    pub poll_ca_file: Option<PathBuf>,
    pub poll_server_pin: Option<[u8; 32]>,
    pub advertised_addrs: Vec<SocketAddr>,
    pub peers: Vec<SocketAddr>,
    pub subnet_proxy: Option<PrefixV4>,
    pub subnet_proxy_v6: Option<PrefixV6>,
    pub stun_servers: Vec<SocketAddr>,
    pub nat_pmp: bool,
    pub nat_pmp_gateway: Option<Ipv4Addr>,
    pub upnp: bool,
    pub upnp_gateway: Option<Ipv4Addr>,
    pub tcp_punch: bool,
    pub tun_name: String,
    pub wintun_dll: Option<PathBuf>,
    /// TAP-Windows6 设备路径；设置后使用原生 Ethernet L2 后端。
    pub tap_device: Option<String>,
    pub peer_quic_listen: Option<SocketAddr>,
    pub peer_quic_cert_file: Option<PathBuf>,
    pub peer_quic_key_file: Option<PathBuf>,
    pub peer_quic_ca_file: Option<PathBuf>,
    pub peer_quic_server_pin: Option<[u8; 32]>,
    pub peer_quic_server_name: String,
    pub peer_quic_peers: Vec<(SocketAddr, SocketAddr)>,
    pub proxy_exit: Option<ProxyExitFileConfig>,
    pub proxy_entries: Vec<ProxyEntryFileConfig>,
    pub wireguard: WireGuardConfig,
    pub control_pipe: Option<String>,
    /// 管理员签名的撤销名单文件；必须与 `revocation_authority` 同时设置。
    pub revocation_file: Option<PathBuf>,
    /// 运行时原子持久化的最新已验证名单，防止重启时回退到旧序列。
    pub revocation_state_file: Option<PathBuf>,
    /// 固定信任的 Ed25519 管理员公钥及其不可回退的代次。
    pub revocation_authorities: Vec<RevocationAuthorityKey>,
    pub access_policy: AccessPolicy,
    pub overlay_e2e: bool,
    pub p2p: bool,
    pub relay_tx_rate_kbps: u64,
    pub relay_rx_rate_kbps: u64,
    pub multipath: bool,
    pub multipath_max_paths: usize,
    pub broadcast: bool,
    pub multicast: bool,
    pub flood_ttl: u8,
    pub l2_bridge: bool,
    pub lan_discovery: bool,
    pub peer_exchange: bool,
    pub rekey_interval_secs: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FileNodeMode {
    #[default]
    Core,
    Service,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyExitFileConfig {
    pub listen: Option<SocketAddr>,
    pub kcp_listen: Option<SocketAddr>,
    pub quic_listen: Option<SocketAddr>,
    pub quic_cert_file: Option<PathBuf>,
    pub quic_key_file: Option<PathBuf>,
    pub allowed_targets: Vec<SocketAddr>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProxyProtocolFile {
    #[default]
    Arq,
    Kcp,
    Quic,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyEntryFileConfig {
    pub listen: SocketAddr,
    pub remote: SocketAddr,
    pub target: SocketAddr,
    pub client_bind: SocketAddr,
    pub protocol: ProxyProtocolFile,
    pub quic_ca_file: Option<PathBuf>,
    pub quic_server_pin: Option<[u8; 32]>,
    pub quic_server_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerFileConfig {
    pub listen: SocketAddr,
    pub tls_listen: Option<SocketAddr>,
    pub tls_cert_file: Option<PathBuf>,
    pub tls_key_file: Option<PathBuf>,
    pub wss_listen: Option<SocketAddr>,
    pub wss_cert_file: Option<PathBuf>,
    pub wss_key_file: Option<PathBuf>,
    pub wss_path: String,
    pub ws_listen: Option<SocketAddr>,
    pub ws_path: String,
    pub poll_listen: Option<SocketAddr>,
    pub poll_cert_file: Option<PathBuf>,
    pub poll_key_file: Option<PathBuf>,
    pub poll_path: String,
    pub h3_listen: Option<SocketAddr>,
    pub h3_cert_file: Option<PathBuf>,
    pub h3_key_file: Option<PathBuf>,
    pub h3_path: String,
    pub max_ttl_secs: u64,
    pub max_records: usize,
    pub max_records_per_ip: usize,
    pub relay_rate_limit_kbps: u64,
    pub relay_rate_limit_per_node_kbps: u64,
    pub relay_rate_limit_per_network_kbps: u64,
    pub relay_queue: bool,
    pub relay_policy_state_file: Option<PathBuf>,
    pub preauth_udp_packets_per_sec_per_ip: u64,
    pub preauth_connections_per_sec_per_ip: u64,
    pub state_file: Option<PathBuf>,
    pub revocation_file: Option<PathBuf>,
    pub revocation_state_file: Option<PathBuf>,
    pub revocation_authorities: Vec<RevocationAuthorityKey>,
    pub control_pipe: Option<String>,
    pub cluster: Option<ClusterFileConfig>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClusterFileConfig {
    pub listen: Option<SocketAddr>,
    pub peers: Vec<SocketAddr>,
    pub key_file: PathBuf,
    pub sync_interval_secs: u64,
    pub batch_records: usize,
    pub relay_hop_limit: u8,
    pub advertise: Option<SocketAddr>,
    pub consensus_state_file: Option<PathBuf>,
    pub election_timeout_min_ms: u64,
    pub election_timeout_max_ms: u64,
    pub heartbeat_interval_ms: u64,
}

/// 将裸管道名或完整本地管道地址规范化为 `\\.\pipe\bincore-*`。
///
/// 只接受当前机器上的 ASCII 命名管道，并固定使用 `bincore-` 命名空间。
pub fn normalize_control_pipe(value: &str) -> Result<String, String> {
    let name = value.strip_prefix(r"\\.\pipe\").unwrap_or(value);
    if !name.starts_with("bincore-") {
        return Err("pipe name must start with bincore-".to_string());
    }
    if name.len() > 128 {
        return Err("pipe name must not exceed 128 characters".to_string());
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(
            "pipe name may only contain ASCII letters, digits, '-', '_' and '.'"
                .to_string(),
        );
    }
    Ok(format!(r"\\.\pipe\{name}"))
}

/// 将本机控制 socket 路径规范化并限制在 `bincore-` 文件命名空间。
///
/// Unix socket 路径必须是绝对路径，不含 `.`/`..`，且总长度不超过
/// `sockaddr_un` 可移植上限 100 字节。
pub fn normalize_control_socket(value: &str) -> Result<String, String> {
    if value.is_empty() || value.contains('\0') || value.len() > 100 {
        return Err(
            "socket path must be non-empty and at most 100 bytes".to_string(),
        );
    }
    let path = Path::new(value);
    if !path.is_absolute() {
        return Err("socket path must be absolute".to_string());
    }
    if path.components().any(|component| {
        !matches!(
            component,
            std::path::Component::RootDir
                | std::path::Component::Normal(_)
        )
    }) {
        return Err("socket path must not contain '.' or '..'".to_string());
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "socket path must have a UTF-8 file name".to_string())?;
    if !name.starts_with("bincore-") {
        return Err(
            "socket file name must start with bincore-".to_string()
        );
    }
    if !name.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
    }) {
        return Err(
            "socket file name may only contain ASCII letters, digits, '-', '_' and '.'"
                .to_string(),
        );
    }
    Ok(value.to_string())
}

/// 按目标平台规范化本机控制端点。
pub fn normalize_control_endpoint(value: &str) -> Result<String, String> {
    #[cfg(windows)]
    {
        normalize_control_pipe(value)
    }
    #[cfg(unix)]
    {
        normalize_control_socket(value)
    }
}

fn validate_wss_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.len() > 128 {
        return Err(
            "path must be 1..=128 ASCII characters".to_string(),
        );
    }
    if !path.starts_with('/') {
        return Err("path must start with '/'".to_string());
    }
    if !path
        .bytes()
        .all(|byte| (0x21..=0x7e).contains(&byte) && !matches!(byte, b'?' | b'#'))
    {
        return Err(
            "path may only contain visible ASCII without query or fragment"
                .to_string(),
        );
    }
    Ok(())
}

fn is_private_or_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_loopback() || ip.is_private() || ip.is_link_local()
        }
        IpAddr::V6(ip) => {
            ip.is_loopback() || ip.segments()[0] & 0xfe00 == 0xfc00
        }
    }
}

fn parse_rendezvous_regions(
    document: &Document,
) -> Result<Vec<(SocketAddr, String)>, ConfigError> {
    let Some(raw) = document.optional("interface", "rendezvous-regions")
    else {
        return Ok(Vec::new());
    };
    if raw.trim().is_empty() {
        return Err(invalid(
            "interface",
            "rendezvous-regions",
            "list must not be empty",
        ));
    }
    let mut regions = Vec::new();
    let mut seen_addresses = HashSet::new();
    for item in raw.split(',').map(str::trim) {
        let Some((address, region)) = item.split_once('=') else {
            return Err(invalid(
                "interface",
                "rendezvous-regions",
                "expected ADDRESS=REGION entries",
            ));
        };
        let address = address.trim().parse::<SocketAddr>().map_err(|_| {
            invalid(
                "interface",
                "rendezvous-regions",
                format!("invalid server address {address:?}"),
            )
        })?;
        let region = parse_region_name(region.trim()).map_err(|message| {
            invalid("interface", "rendezvous-regions", message)
        })?;
        if !seen_addresses.insert(address) {
            return Err(invalid(
                "interface",
                "rendezvous-regions",
                format!("duplicate region for {address}"),
            ));
        }
        regions.push((address, region));
        if regions.len() > 32 {
            return Err(invalid(
                "interface",
                "rendezvous-regions",
                "at most 32 server regions are supported",
            ));
        }
    }
    Ok(regions)
}

fn parse_preferred_regions(
    document: &Document,
) -> Result<Vec<String>, ConfigError> {
    let Some(raw) =
        document.optional("interface", "rendezvous-preferred-regions")
    else {
        return Ok(Vec::new());
    };
    if raw.trim().is_empty() {
        return Err(invalid(
            "interface",
            "rendezvous-preferred-regions",
            "list must not be empty",
        ));
    }
    let mut regions = Vec::new();
    for item in raw.split(',').map(str::trim) {
        let region = parse_region_name(item).map_err(|message| {
            invalid(
                "interface",
                "rendezvous-preferred-regions",
                message,
            )
        })?;
        if regions.contains(&region) {
            return Err(invalid(
                "interface",
                "rendezvous-preferred-regions",
                format!("duplicate region {region}"),
            ));
        }
        regions.push(region);
        if regions.len() > 16 {
            return Err(invalid(
                "interface",
                "rendezvous-preferred-regions",
                "at most 16 preferred regions are supported",
            ));
        }
    }
    Ok(regions)
}

fn parse_region_name(value: &str) -> Result<String, String> {
    if value.is_empty() || value.len() > 64 {
        return Err(
            "region name must be 1..=64 ASCII characters".to_string(),
        );
    }
    if !value.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
    }) {
        return Err(
            "region name may only contain ASCII letters, digits, '-', '_' and '.'"
                .to_string(),
        );
    }
    Ok(value.to_ascii_lowercase())
}

fn parse_wireguard(
    document: &Document,
    base: &Path,
) -> Result<WireGuardConfig, ConfigError> {
    let has_main = document.sections.contains_key("wireguard");
    let peer_sections: Vec<String> = document
        .sections
        .keys()
        .filter(|name| name.starts_with("wireguard."))
        .cloned()
        .collect();
    if !has_main && peer_sections.is_empty() {
        return Ok(WireGuardConfig::default());
    }
    for section in &peer_sections {
        let Some(name) = section.strip_prefix("wireguard.peer.") else {
            return Err(invalid(
                section,
                "section",
                "expected [wireguard.peer.NAME]",
            ));
        };
        if name.is_empty() || name.len() > 64 {
            return Err(invalid(
                section,
                "name",
                "WireGuard peer name must be 1..=64 characters",
            ));
        }
    }
    let main_values = document
        .sections
        .get("wireguard")
        .ok_or(ConfigError::Missing {
            section: "wireguard".to_string(),
            key: "listen".to_string(),
        })?;
    for key in main_values.keys() {
        if !matches!(key.as_str(), "listen" | "private-key-file") {
            return Err(invalid(
                "wireguard",
                key,
                "unknown WireGuard setting",
            ));
        }
    }
    let listen = required_value(main_values, "wireguard", "listen")?
        .parse::<SocketAddr>()
        .map_err(|_| {
            invalid("wireguard", "listen", "invalid socket address")
        })?;
    let private_path = resolve_path(
        base,
        required_value(main_values, "wireguard", "private-key-file")?,
    );
    let private_bytes = read_wireguard_secret_file(&private_path)?;
    let private_key = WireGuardPrivateKey::from_bytes(*private_bytes)
        .ok_or_else(|| ConfigError::InvalidWireGuardSecret {
            path: private_path.clone(),
        })?;
    let mut peers = Vec::new();
    for section in &peer_sections {
        let values = document
            .sections
            .get(section)
            .expect("peer section was collected from the document");
        for key in values.keys() {
            if !matches!(
                key.as_str(),
                "public-key"
                    | "allowed-ips"
                    | "preshared-key-file"
                    | "endpoint"
                    | "keepalive-secs"
            ) {
                return Err(invalid(
                    section,
                    key,
                    "unknown WireGuard peer setting",
                ));
            }
        }
        let public_key = WireGuardPublicKey::decode(
            required_value(values, section, "public-key")?,
        )
        .map_err(|error| {
            invalid(section, "public-key", error.to_string())
        })?;
        let raw_allowed = required_value(values, section, "allowed-ips")?;
        let mut allowed_ips = Vec::new();
        for value in raw_allowed.split(',') {
            let value = value.trim();
            if value.is_empty() {
                return Err(invalid(
                    section,
                    "allowed-ips",
                    "empty prefix in allowed-ips",
                ));
            }
            let prefix = parse_prefix(section, "allowed-ips", value)?;
            if allowed_ips.contains(&prefix) {
                return Err(invalid(
                    section,
                    "allowed-ips",
                    format!("duplicate prefix {prefix}"),
                ));
            }
            allowed_ips.push(prefix);
        }
        let preshared_key =
            match values.get("preshared-key-file").filter(|value| {
                !value.trim().is_empty()
            }) {
                Some(value) => {
                    let path = resolve_path(base, value.trim());
                    let bytes = read_wireguard_secret_file(&path)?;
                    PresharedKey::from_bytes(*bytes)
                }
                None => None,
            };
        let endpoint = values
            .get("endpoint")
            .filter(|value| !value.trim().is_empty())
            .map(|value| {
                value.trim().parse::<SocketAddr>().map_err(|_| {
                    invalid(
                        section,
                        "endpoint",
                        "invalid socket address",
                    )
                })
            })
            .transpose()?;
        let keepalive_secs = values
            .get("keepalive-secs")
            .map(|value| {
                value.trim().parse::<u16>().map_err(|_| {
                    invalid(
                        section,
                        "keepalive-secs",
                        "expected an integer in 0..=65535",
                    )
                })
            })
            .transpose()?
            .unwrap_or(0);
        peers.push(WireGuardPeer {
            public_key,
            preshared_key,
            allowed_ips,
            endpoint,
            keepalive_secs,
        });
    }
    let config = WireGuardConfig {
        listen: Some(listen),
        private_key: Some(private_key),
        peers,
    };
    config
        .validate()
        .map_err(|message| invalid("wireguard", "config", message))?;
    Ok(config)
}

pub fn load_client(path: &Path) -> Result<ClientFileConfig, ConfigError> {
    let (document, base) = load_document(path)?;
    let version = parse_field::<u32>(&document, "bincore", "format", Some(1))?;
    if version != FORMAT_VERSION {
        return Err(ConfigError::UnsupportedVersion(version));
    }
    let identity_path =
        resolve_path(&base, document.required("interface", "identity-file")?);
    let network_path =
        resolve_path(&base, document.required("interface", "network-file")?);
    let identity_seed = read_secret(&identity_path)?;
    let network_key = read_secret(&network_path)?;
    let previous_network_key = document
        .optional("interface", "previous-network-file")
        .filter(|value| !value.is_empty())
        .map(|value| read_secret(&resolve_path(&base, value.trim())))
        .transpose()?;
    if previous_network_key
        .as_ref()
        .is_some_and(|previous| **previous == *network_key)
    {
        return Err(invalid(
            "interface",
            "previous-network-file",
            "previous network key must differ from the current network key",
        ));
    }
    let network_id = document
        .optional("interface", "network-id")
        .filter(|value| !value.is_empty())
        .map(|value| parse_hex_16("interface", "network-id", value))
        .transpose()?;
    if previous_network_key.is_some() && network_id.is_none() {
        return Err(invalid(
            "interface",
            "network-id",
            "previous-network-file requires an explicit stable network-id",
        ));
    }
    let mode = match document
        .optional("interface", "mode")
        .unwrap_or("core")
        .to_ascii_lowercase()
        .as_str()
    {
        "core" => FileNodeMode::Core,
        "service" => FileNodeMode::Service,
        other => {
            return Err(invalid(
                "interface",
                "mode",
                format!("expected core or service, got {other:?}"),
            ))
        }
    };
    let virtual_ip =
        parse_field::<Ipv4Addr>(&document, "interface", "virtual-ip", None)?;
    let netmask = parse_field::<Ipv4Addr>(
        &document,
        "interface",
        "netmask",
        Some(Ipv4Addr::new(255, 255, 0, 0)),
    )?;
    validate_netmask(netmask)?;
    let virtual_ipv6 = parse_optional::<Ipv6Addr>(
        &document,
        "interface",
        "virtual-ipv6",
    )?;
    if let Some(address) = virtual_ipv6 {
        if address.is_unspecified()
            || address.is_loopback()
            || address.is_multicast()
            || address.segments()[0] & 0xffc0 == 0xfe80
        {
            return Err(invalid(
                "interface",
                "virtual-ipv6",
                "must be a non-link-local unicast address",
            ));
        }
    }
    let ipv6_prefix_len = parse_field::<u8>(
        &document,
        "interface",
        "ipv6-prefix-len",
        Some(64),
    )?;
    if virtual_ipv6.is_some() && !(1..=128).contains(&ipv6_prefix_len) {
        return Err(invalid(
            "interface",
            "ipv6-prefix-len",
            "must be in 1..=128",
        ));
    }
    let listen =
        parse_field::<SocketAddr>(&document, "interface", "listen", None)?;
    let mtu = parse_field::<usize>(&document, "interface", "mtu", Some(1280))?;
    if !(576..=65_535).contains(&mtu) {
        return Err(invalid("interface", "mtu", "must be in 576..=65535"));
    }
    let p2p = match document
        .optional("interface", "p2p")
        .unwrap_or("true")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "true" => true,
        "false" => false,
        _ => {
            return Err(invalid(
                "interface",
                "p2p",
                "expected true or false",
            ))
        }
    };
    let relay_tx_rate_kbps = parse_field::<u64>(
        &document,
        "interface",
        "relay-tx-rate-kbps",
        Some(0),
    )?;
    if relay_tx_rate_kbps > 10_000_000 {
        return Err(invalid(
            "interface",
            "relay-tx-rate-kbps",
            "must be in 0..=10000000",
        ));
    }
    let relay_rx_rate_kbps = parse_field::<u64>(
        &document,
        "interface",
        "relay-rx-rate-kbps",
        Some(0),
    )?;
    if relay_rx_rate_kbps > 10_000_000 {
        return Err(invalid(
            "interface",
            "relay-rx-rate-kbps",
            "must be in 0..=10000000",
        ));
    }
    let multipath = match document
        .optional("interface", "multipath")
        .unwrap_or("false")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "true" => true,
        "false" => false,
        _ => {
            return Err(invalid(
                "interface",
                "multipath",
                "expected true or false",
            ))
        }
    };
    let multipath_max_paths = parse_field::<usize>(
        &document,
        "interface",
        "multipath-max-paths",
        Some(4),
    )?;
    if !(2..=8).contains(&multipath_max_paths) {
        return Err(invalid(
            "interface",
            "multipath-max-paths",
            "must be in 2..=8",
        ));
    }
    let broadcast = match document
        .optional("interface", "broadcast")
        .unwrap_or("false")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "true" => true,
        "false" => false,
        _ => {
            return Err(invalid(
                "interface",
                "broadcast",
                "expected true or false",
            ))
        }
    };
    let multicast = match document
        .optional("interface", "multicast")
        .unwrap_or("false")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "true" => true,
        "false" => false,
        _ => {
            return Err(invalid(
                "interface",
                "multicast",
                "expected true or false",
            ))
        }
    };
    let flood_ttl = parse_field::<u8>(
        &document,
        "interface",
        "flood-ttl",
        Some(8),
    )?;
    if !(1..=16).contains(&flood_ttl) {
        return Err(invalid(
            "interface",
            "flood-ttl",
            "must be in 1..=16",
        ));
    }
    let parse_bool = |key: &str, default: bool| -> Result<bool, ConfigError> {
        match document
            .optional("interface", key)
            .unwrap_or(if default { "true" } else { "false" })
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => Err(invalid(
                "interface",
                key,
                "expected true or false",
            )),
        }
    };
    let l2_bridge = parse_bool("l2-bridge", false)?;
    let lan_discovery = parse_bool("lan-discovery", true)?;
    let peer_exchange = parse_bool("peer-exchange", true)?;
    let rekey_interval_secs = parse_field::<u64>(
        &document,
        "interface",
        "rekey-interval-secs",
        Some(900),
    )?;
    if rekey_interval_secs > 86_400 {
        return Err(invalid(
            "interface",
            "rekey-interval-secs",
            "must be in 0..=86400",
        ));
    }
    let rendezvous =
        parse_list::<SocketAddr>(&document, "interface", "rendezvous", ',')?;
    if rendezvous.len() > 32 {
        return Err(invalid(
            "interface",
            "rendezvous",
            "at most 32 servers are supported",
        ));
    }
    if rendezvous.iter().collect::<HashSet<_>>().len() != rendezvous.len() {
        return Err(invalid(
            "interface",
            "rendezvous",
            "duplicate server address",
        ));
    }
    let rendezvous_regions = parse_rendezvous_regions(&document)?;
    let preferred_regions =
        parse_preferred_regions(&document)?;
    let tls_relay =
        parse_list::<SocketAddr>(&document, "interface", "tls-relay", ',')?;
    if tls_relay.len() > 32 {
        return Err(invalid(
            "interface",
            "tls-relay",
            "at most 32 servers are supported",
        ));
    }
    if tls_relay.iter().collect::<HashSet<_>>().len() != tls_relay.len() {
        return Err(invalid(
            "interface",
            "tls-relay",
            "duplicate server address",
        ));
    }
    let tls_ca_file = document
        .optional("interface", "tls-ca-file")
        .filter(|value| !value.is_empty())
        .map(|value| resolve_path(&base, value));
    let tls_server_pin = document
        .optional("interface", "tls-server-pin")
        .filter(|value| !value.is_empty())
        .map(|value| parse_hex_32("interface", "tls-server-pin", value))
        .transpose()?;
    if tls_relay.is_empty()
        && (tls_ca_file.is_some() || tls_server_pin.is_some())
    {
        return Err(invalid(
            "interface",
            "tls-relay",
            "TLS trust settings require at least one tls-relay server",
        ));
    }
    if tls_ca_file.is_some() && tls_server_pin.is_some() {
        return Err(invalid(
            "interface",
            "tls-server-pin",
            "tls-ca-file and tls-server-pin are mutually exclusive",
        ));
    }
    let wss_relay =
        parse_list::<SocketAddr>(&document, "interface", "wss-relay", ',')?;
    if wss_relay.len() > 32 {
        return Err(invalid(
            "interface",
            "wss-relay",
            "at most 32 servers are supported",
        ));
    }
    if wss_relay.iter().collect::<HashSet<_>>().len() != wss_relay.len() {
        return Err(invalid(
            "interface",
            "wss-relay",
            "duplicate server address",
        ));
    }
    let wss_path = document
        .optional("interface", "wss-path")
        .unwrap_or("/bincore")
        .to_string();
    validate_wss_path(&wss_path)
        .map_err(|message| invalid("interface", "wss-path", message))?;
    let wss_server_name = document
        .optional("interface", "wss-server-name")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string);
    if wss_server_name.as_ref().is_some_and(|name| {
        name.len() > 253
            || name.bytes().any(|byte| {
                byte <= 0x20 || byte == 0x7f
            })
    }) {
        return Err(invalid(
            "interface",
            "wss-server-name",
            "server name must be a non-empty host name without whitespace or control characters",
        ));
    }
    let wss_ca_file = document
        .optional("interface", "wss-ca-file")
        .filter(|value| !value.is_empty())
        .map(|value| resolve_path(&base, value));
    let wss_server_pin = document
        .optional("interface", "wss-server-pin")
        .filter(|value| !value.is_empty())
        .map(|value| parse_hex_32("interface", "wss-server-pin", value))
        .transpose()?;
    if wss_relay.is_empty()
        && (document.optional("interface", "wss-path").is_some()
            || wss_server_name.is_some()
            || wss_ca_file.is_some()
            || wss_server_pin.is_some())
    {
        return Err(invalid(
            "interface",
            "wss-relay",
            "WSS settings require at least one wss-relay server",
        ));
    }
    if wss_ca_file.is_some() && wss_server_pin.is_some() {
        return Err(invalid(
            "interface",
            "wss-server-pin",
            "wss-ca-file and wss-server-pin are mutually exclusive",
        ));
    }
    let h2_relay =
        parse_list::<SocketAddr>(&document, "interface", "h2-relay", ',')?;
    if h2_relay.len() > 32 {
        return Err(invalid(
            "interface",
            "h2-relay",
            "at most 32 servers are supported",
        ));
    }
    if h2_relay.iter().collect::<HashSet<_>>().len() != h2_relay.len() {
        return Err(invalid(
            "interface",
            "h2-relay",
            "duplicate server address",
        ));
    }
    let h2_path = document
        .optional("interface", "h2-path")
        .unwrap_or("/bincore")
        .to_string();
    validate_wss_path(&h2_path)
        .map_err(|message| invalid("interface", "h2-path", message))?;
    let h2_server_name = document
        .optional("interface", "h2-server-name")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string);
    if h2_server_name.as_ref().is_some_and(|name| {
        name.len() > 253
            || name.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
    }) {
        return Err(invalid(
            "interface",
            "h2-server-name",
            "server name must be a non-empty host name without whitespace or control characters",
        ));
    }
    let h2_ca_file = document
        .optional("interface", "h2-ca-file")
        .filter(|value| !value.is_empty())
        .map(|value| resolve_path(&base, value));
    let h2_server_pin = document
        .optional("interface", "h2-server-pin")
        .filter(|value| !value.is_empty())
        .map(|value| parse_hex_32("interface", "h2-server-pin", value))
        .transpose()?;
    if h2_relay.is_empty()
        && (document.optional("interface", "h2-path").is_some()
            || h2_server_name.is_some()
            || h2_ca_file.is_some()
            || h2_server_pin.is_some())
    {
        return Err(invalid(
            "interface",
            "h2-relay",
            "HTTP/2 relay settings require at least one h2-relay server",
        ));
    }
    if h2_ca_file.is_some() && h2_server_pin.is_some() {
        return Err(invalid(
            "interface",
            "h2-server-pin",
            "h2-ca-file and h2-server-pin are mutually exclusive",
        ));
    }
    let h3_relay =
        parse_list::<SocketAddr>(&document, "interface", "h3-relay", ',')?;
    if h3_relay.len() > 32 {
        return Err(invalid(
            "interface",
            "h3-relay",
            "at most 32 servers are supported",
        ));
    }
    if h3_relay.iter().collect::<HashSet<_>>().len() != h3_relay.len() {
        return Err(invalid(
            "interface",
            "h3-relay",
            "duplicate server address",
        ));
    }
    let h3_path = document
        .optional("interface", "h3-path")
        .unwrap_or("/bincore")
        .to_string();
    validate_wss_path(&h3_path)
        .map_err(|message| invalid("interface", "h3-path", message))?;
    let h3_server_name = document
        .optional("interface", "h3-server-name")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string);
    if h3_server_name.as_ref().is_some_and(|name| {
        name.len() > 253
            || name.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
    }) {
        return Err(invalid(
            "interface",
            "h3-server-name",
            "server name must be a non-empty host name without whitespace or control characters",
        ));
    }
    let h3_ca_file = document
        .optional("interface", "h3-ca-file")
        .filter(|value| !value.is_empty())
        .map(|value| resolve_path(&base, value));
    let h3_server_pin = document
        .optional("interface", "h3-server-pin")
        .filter(|value| !value.is_empty())
        .map(|value| parse_hex_32("interface", "h3-server-pin", value))
        .transpose()?;
    if h3_relay.is_empty()
        && (document.optional("interface", "h3-path").is_some()
            || h3_server_name.is_some()
            || h3_ca_file.is_some()
            || h3_server_pin.is_some())
    {
        return Err(invalid(
            "interface",
            "h3-relay",
            "HTTP/3 relay settings require at least one h3-relay server",
        ));
    }
    if h3_ca_file.is_some() && h3_server_pin.is_some() {
        return Err(invalid(
            "interface",
            "h3-server-pin",
            "h3-ca-file and h3-server-pin are mutually exclusive",
        ));
    }
    let poll_relay =
        parse_list::<SocketAddr>(&document, "interface", "poll-relay", ',')?;
    if poll_relay.len() > 32 {
        return Err(invalid(
            "interface",
            "poll-relay",
            "at most 32 servers are supported",
        ));
    }
    if poll_relay.iter().collect::<HashSet<_>>().len() != poll_relay.len() {
        return Err(invalid(
            "interface",
            "poll-relay",
            "duplicate server address",
        ));
    }
    let poll_path = document
        .optional("interface", "poll-path")
        .unwrap_or("/bincore/poll")
        .to_string();
    validate_wss_path(&poll_path)
        .map_err(|message| invalid("interface", "poll-path", message))?;
    let poll_server_name = document
        .optional("interface", "poll-server-name")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string);
    if poll_server_name.as_ref().is_some_and(|name| {
        name.len() > 253
            || name.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
    }) {
        return Err(invalid(
            "interface",
            "poll-server-name",
            "server name must be a non-empty host name without whitespace or control characters",
        ));
    }
    let poll_ca_file = document
        .optional("interface", "poll-ca-file")
        .filter(|value| !value.is_empty())
        .map(|value| resolve_path(&base, value));
    let poll_server_pin = document
        .optional("interface", "poll-server-pin")
        .filter(|value| !value.is_empty())
        .map(|value| parse_hex_32("interface", "poll-server-pin", value))
        .transpose()?;
    if poll_relay.is_empty()
        && (document.optional("interface", "poll-path").is_some()
            || poll_server_name.is_some()
            || poll_ca_file.is_some()
            || poll_server_pin.is_some())
    {
        return Err(invalid(
            "interface",
            "poll-relay",
            "poll settings require at least one poll-relay server",
        ));
    }
    if poll_ca_file.is_some() && poll_server_pin.is_some() {
        return Err(invalid(
            "interface",
            "poll-server-pin",
            "poll-ca-file and poll-server-pin are mutually exclusive",
        ));
    }
    let relay_addresses: HashSet<SocketAddr> = rendezvous
        .iter()
        .chain(tls_relay.iter())
        .chain(wss_relay.iter())
        .chain(h2_relay.iter())
        .chain(h3_relay.iter())
        .chain(poll_relay.iter())
        .copied()
        .collect();
    if !p2p
        && rendezvous.is_empty()
        && tls_relay.is_empty()
        && wss_relay.is_empty()
        && h2_relay.is_empty()
        && h3_relay.is_empty()
        && poll_relay.is_empty()
    {
        return Err(invalid(
            "interface",
            "p2p",
            "p2p = false requires at least one rendezvous, tls-relay, wss-relay, h2-relay, h3-relay or poll-relay server",
        ));
    }
    if let Some((address, _)) = rendezvous_regions
        .iter()
        .find(|(address, _)| !relay_addresses.contains(address))
    {
        return Err(invalid(
            "interface",
            "rendezvous-regions",
            format!(
                "region address {address} is not a configured rendezvous or relay server"
            ),
        ));
    }
    let advertised_addrs = parse_list::<SocketAddr>(
        &document,
        "interface",
        "advertised",
        ',',
    )?;
    let peers =
        parse_list::<SocketAddr>(&document, "interface", "peers", ',')?;
    let subnet_proxy = parse_optional::<String>(
        &document,
        "interface",
        "subnet-proxy",
    )?
    .map(|value| parse_prefix("interface", "subnet-proxy", &value))
    .transpose()?
    .map(|prefix| match prefix {
        IpPrefix::V4(prefix) => Ok(prefix),
        IpPrefix::V6(_) => Err(invalid(
            "interface",
            "subnet-proxy",
            "expected an IPv4 prefix; use subnet-proxy-v6 for IPv6",
        )),
    })
    .transpose()?;
    let subnet_proxy_v6 = parse_optional::<String>(
        &document,
        "interface",
        "subnet-proxy-v6",
    )?
    .map(|value| parse_prefix("interface", "subnet-proxy-v6", &value))
    .transpose()?
    .map(|prefix| match prefix {
        IpPrefix::V6(prefix) => Ok(prefix),
        IpPrefix::V4(_) => Err(invalid(
            "interface",
            "subnet-proxy-v6",
            "expected an IPv6 prefix",
        )),
    })
    .transpose()?;
    let stun_servers = parse_list::<SocketAddr>(
        &document,
        "interface",
        "stun-servers",
        ',',
    )?;
    let nat_pmp = match document
        .optional("interface", "nat-pmp")
        .unwrap_or("false")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "true" => true,
        "false" => false,
        _ => {
            return Err(invalid(
                "interface",
                "nat-pmp",
                "expected true or false",
            ))
        }
    };
    let nat_pmp_gateway = parse_optional::<Ipv4Addr>(
        &document,
        "interface",
        "nat-pmp-gateway",
    )?;
    if nat_pmp_gateway.is_some_and(|gateway| {
        gateway.is_unspecified()
            || gateway.is_broadcast()
            || gateway.is_multicast()
    }) {
        return Err(invalid(
            "interface",
            "nat-pmp-gateway",
            "must be a unicast IPv4 gateway address",
        ));
    }
    let upnp = match document
        .optional("interface", "upnp")
        .unwrap_or("false")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "true" => true,
        "false" => false,
        _ => {
            return Err(invalid(
                "interface",
                "upnp",
                "expected true or false",
            ))
        }
    };
    let upnp_gateway = parse_optional::<Ipv4Addr>(
        &document,
        "interface",
        "upnp-gateway",
    )?;
    if upnp_gateway.is_some_and(|gateway| {
        gateway.is_unspecified()
            || gateway.is_broadcast()
            || gateway.is_multicast()
    }) {
        return Err(invalid(
            "interface",
            "upnp-gateway",
            "must be a unicast IPv4 gateway address",
        ));
    }
    let tcp_punch = match document
        .optional("interface", "tcp-punch")
        .unwrap_or("false")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "true" => true,
        "false" => false,
        _ => {
            return Err(invalid(
                "interface",
                "tcp-punch",
                "expected true or false",
            ))
        }
    };
    let tun_name = document
        .optional("interface", "tun-name")
        .unwrap_or("BinCore")
        .to_string();
    if tun_name.is_empty() || tun_name.len() > 128 {
        return Err(invalid(
            "interface",
            "tun-name",
            "must be 1..=128 characters",
        ));
    }
    let wintun_dll = document
        .optional("interface", "wintun-dll")
        .filter(|value| !value.is_empty())
        .map(|value| resolve_path(&base, value));
    let tap_device = document
        .optional("interface", "tap-device")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let peer_quic_listen =
        parse_optional::<SocketAddr>(&document, "interface", "peer-quic-listen")?;
    let peer_quic_cert_file = document
        .optional("interface", "peer-quic-cert-file")
        .filter(|value| !value.is_empty())
        .map(|value| resolve_path(&base, value));
    let peer_quic_key_file = document
        .optional("interface", "peer-quic-key-file")
        .filter(|value| !value.is_empty())
        .map(|value| resolve_path(&base, value));
    let peer_quic_ca_file = document
        .optional("interface", "peer-quic-ca-file")
        .filter(|value| !value.is_empty())
        .map(|value| resolve_path(&base, value));
    let peer_quic_server_pin = document
        .optional("interface", "peer-quic-server-pin")
        .filter(|value| !value.is_empty())
        .map(|value| parse_hex_32("interface", "peer-quic-server-pin", value))
        .transpose()?;
    let peer_quic_server_name = document
        .optional("interface", "peer-quic-server-name")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("bincore-peer")
        .to_string();
    let mut peer_quic_peers = Vec::new();
    if let Some(value) = document.optional("interface", "peer-quic-peers") {
        for item in value.split(',').map(str::trim) {
            if item.is_empty() {
                return Err(invalid(
                    "interface",
                    "peer-quic-peers",
                    "entry list contains an empty item",
                ));
            }
            let Some((udp, quic)) = item.split_once('=') else {
                return Err(invalid(
                    "interface",
                    "peer-quic-peers",
                    "each entry must use udp_addr=quic_addr",
                ));
            };
            let udp = udp.trim().parse::<SocketAddr>().map_err(|_| {
                invalid("interface", "peer-quic-peers", "invalid UDP address")
            })?;
            let quic = quic.trim().parse::<SocketAddr>().map_err(|_| {
                invalid("interface", "peer-quic-peers", "invalid QUIC address")
            })?;
            if peer_quic_peers
                .iter()
                .any(|(existing_udp, existing_quic)| {
                    *existing_udp == udp || *existing_quic == quic
                })
            {
                return Err(invalid(
                    "interface",
                    "peer-quic-peers",
                    "duplicate UDP or QUIC peer address",
                ));
            }
            peer_quic_peers.push((udp, quic));
        }
    }
    if peer_quic_peers.len() > 64 {
        return Err(invalid(
            "interface",
            "peer-quic-peers",
            "at most 64 QUIC peers are supported",
        ));
    }
    if let Some(quic_listen) = peer_quic_listen {
        if quic_listen.port() == listen.port() {
            return Err(invalid(
                "interface",
                "peer-quic-listen",
                "must use a different UDP port from listen",
            ));
        }
        if peer_quic_cert_file.is_none() || peer_quic_key_file.is_none() {
            return Err(ConfigError::Missing {
                section: "interface".to_string(),
                key: "peer-quic-cert-file / peer-quic-key-file".to_string(),
            });
        }
    } else if peer_quic_cert_file.is_some()
        || peer_quic_key_file.is_some()
    {
        return Err(invalid(
            "interface",
            "peer-quic-listen",
            "QUIC certificate options require peer-quic-listen",
        ));
    }
    if peer_quic_ca_file.is_some() && peer_quic_server_pin.is_some() {
        return Err(invalid(
            "interface",
            "peer-quic-ca-file",
            "peer-quic-ca-file and peer-quic-server-pin are mutually exclusive",
        ));
    }
    if !peer_quic_peers.is_empty()
        && peer_quic_ca_file.is_none()
        && peer_quic_server_pin.is_none()
    {
        return Err(invalid(
            "interface",
            "peer-quic-ca-file",
            "outbound QUIC peers require exactly one of peer-quic-ca-file or peer-quic-server-pin",
        ));
    }
    let has_peer_quic_trust =
        peer_quic_ca_file.is_some() || peer_quic_server_pin.is_some();
    if peer_quic_peers.is_empty() && has_peer_quic_trust {
        let dynamic_discovery =
            p2p && (peer_exchange || lan_discovery);
        if peer_quic_listen.is_none() || !dynamic_discovery {
            return Err(invalid(
                "interface",
                "peer-quic-ca-file",
                "outbound QUIC trust requires peer-quic-peers, or peer-quic-listen with peer-exchange/lan-discovery enabled in P2P mode",
            ));
        }
    }
    let proxy_exit_listen =
        parse_optional::<SocketAddr>(&document, "proxy", "exit-listen")?;
    let proxy_exit_kcp_listen =
        parse_optional::<SocketAddr>(&document, "proxy", "kcp-listen")?;
    let proxy_exit_quic_listen =
        parse_optional::<SocketAddr>(&document, "proxy", "quic-listen")?;
    let proxy_exit_quic_cert_file = document
        .optional("proxy", "quic-cert-file")
        .filter(|value| !value.is_empty())
        .map(|value| resolve_path(&base, value));
    let proxy_exit_quic_key_file = document
        .optional("proxy", "quic-key-file")
        .filter(|value| !value.is_empty())
        .map(|value| resolve_path(&base, value));
    match (
        proxy_exit_quic_listen,
        &proxy_exit_quic_cert_file,
        &proxy_exit_quic_key_file,
    ) {
        (None, None, None) => {}
        (None, _, _) => {
            return Err(invalid(
                "proxy",
                "quic-cert-file",
                "quic-cert-file and quic-key-file require quic-listen",
            ))
        }
        (Some(_), None, _) => {
            return Err(ConfigError::Missing {
                section: "proxy".to_string(),
                key: "quic-cert-file".to_string(),
            })
        }
        (Some(_), Some(_), None) => {
            return Err(ConfigError::Missing {
                section: "proxy".to_string(),
                key: "quic-key-file".to_string(),
            })
        }
        (Some(_), Some(_), Some(_)) => {}
    }
    let proxy_exit_allow = parse_list::<SocketAddr>(
        &document,
        "proxy",
        "exit-allow",
        ',',
    )?;
    let mut proxy_exit_ports = HashSet::new();
    for (key, listen) in [
        ("exit-listen", proxy_exit_listen),
        ("kcp-listen", proxy_exit_kcp_listen),
        ("quic-listen", proxy_exit_quic_listen),
    ] {
        let Some(listen) = listen else {
            continue;
        };
        if listen.port() == 0 {
            return Err(invalid(
                "proxy",
                key,
                "exit UDP port must not be zero",
            ));
        }
        if !proxy_exit_ports.insert(listen.port()) {
            return Err(invalid(
                "proxy",
                key,
                format!("duplicate proxy exit port {}", listen.port()),
            ));
        }
    }
    let proxy_exit = match (
        proxy_exit_listen,
        proxy_exit_kcp_listen,
        proxy_exit_quic_listen,
    ) {
        (None, None, None) if !proxy_exit_allow.is_empty() => {
            return Err(ConfigError::Missing {
                section: "proxy".to_string(),
                key: "exit-listen".to_string(),
            })
        }
        (None, None, None) => None,
        (listen, kcp_listen, quic_listen) => Some(ProxyExitFileConfig {
            listen,
            kcp_listen,
            quic_listen,
            quic_cert_file: proxy_exit_quic_cert_file,
            quic_key_file: proxy_exit_quic_key_file,
            allowed_targets: proxy_exit_allow,
        }),
    };
    let mut proxy_entries = Vec::new();
    let mut proxy_listeners = HashSet::new();
    for (section, values) in &document.sections {
        if section.starts_with("proxy.entry.") {
            let listens = parse_proxy_listens(
                section,
                required_value(values, section, "listen")?,
            )?;
            let remote = required_value(values, section, "remote")?
                .parse()
                .map_err(|_| invalid(section, "remote", "invalid socket address"))?;
            let target = required_value(values, section, "target")?
                .parse()
                .map_err(|_| invalid(section, "target", "invalid socket address"))?;
            let client_bind = values
                .get("client-bind")
                .map(|value| {
                    value.parse().map_err(|_| {
                        invalid(section, "client-bind", "invalid socket address")
                    })
                })
                .transpose()?
                .unwrap_or_else(|| "0.0.0.0:0".parse().unwrap());
            let protocol = match values
                .get("protocol")
                .map(|value| value.trim().to_ascii_lowercase())
                .as_deref()
            {
                None | Some("arq") => ProxyProtocolFile::Arq,
                Some("kcp") => ProxyProtocolFile::Kcp,
                Some("quic") => ProxyProtocolFile::Quic,
                Some(other) => {
                    return Err(invalid(
                        section,
                        "protocol",
                        format!(
                            "expected arq, kcp or quic, got {other:?}"
                        ),
                    ))
                }
            };
            let quic_ca_file = values
                .get("quic-ca-file")
                .filter(|value| !value.is_empty())
                .map(|value| resolve_path(&base, value));
            let quic_server_pin = values
                .get("quic-server-pin")
                .filter(|value| !value.is_empty())
                .map(|value| {
                    parse_hex_32(section, "quic-server-pin", value)
                })
                .transpose()?;
            let quic_server_name = values
                .get("quic-server-name")
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty());
            if protocol == ProxyProtocolFile::Quic {
                if quic_ca_file.is_some() == quic_server_pin.is_some() {
                    return Err(invalid(
                        section,
                        "quic-ca-file",
                        "QUIC proxy entry requires exactly one of quic-ca-file or quic-server-pin",
                    ));
                }
            } else if quic_ca_file.is_some()
                || quic_server_pin.is_some()
                || quic_server_name.is_some()
            {
                return Err(invalid(
                    section,
                    "protocol",
                    "quic-* options require protocol = quic",
                ));
            }
            for listen in listens {
                if !proxy_listeners.insert(listen) {
                    return Err(invalid(
                        section,
                        "listen",
                        format!("duplicate proxy listener {listen}"),
                    ));
                }
                if proxy_listeners.len() > MAX_PROXY_LISTENERS {
                    return Err(invalid(
                        section,
                        "listen",
                        format!(
                            "cannot exceed {MAX_PROXY_LISTENERS} proxy listeners"
                        ),
                    ));
                }
                proxy_entries.push(ProxyEntryFileConfig {
                    listen,
                    remote,
                    target,
                    client_bind,
                    protocol,
                    quic_ca_file: quic_ca_file.clone(),
                    quic_server_pin,
                    quic_server_name: quic_server_name.clone(),
                });
            }
        }
    }
    let wireguard = parse_wireguard(&document, &base)?;
    if wireguard.enabled() {
        if mode == FileNodeMode::Service {
            return Err(invalid(
                "wireguard",
                "listen",
                "service nodes cannot accept WireGuard peers",
            ));
        }
        if udp_listeners_conflict(listen, wireguard.listen.unwrap()) {
            return Err(invalid(
                "wireguard",
                "listen",
                "WireGuard listen must not conflict with the main BinCore UDP listener",
            ));
        }
        if peer_quic_listen.is_some_and(|peer_quic| {
            udp_listeners_conflict(peer_quic, wireguard.listen.unwrap())
        }) {
            return Err(invalid(
                "wireguard",
                "listen",
                "WireGuard listen must not conflict with peer-quic-listen",
            ));
        }
        let mut local_prefixes =
            vec![IpPrefix::V4(PrefixV4::host(virtual_ip))];
        if let Some(address) = virtual_ipv6 {
            local_prefixes.push(IpPrefix::V6(PrefixV6::host(address)));
        }
        if let Some(prefix) = subnet_proxy {
            local_prefixes.push(IpPrefix::V4(prefix));
        }
        if let Some(prefix) = subnet_proxy_v6 {
            local_prefixes.push(IpPrefix::V6(prefix));
        }
        for peer in &wireguard.peers {
            for allowed in &peer.allowed_ips {
                if local_prefixes.iter().any(|local| {
                    local.contains(allowed.addr())
                        || allowed.contains(local.addr())
                }) {
                    return Err(invalid(
                        "wireguard",
                        "allowed-ips",
                        format!(
                            "{allowed} overlaps a local virtual address or advertised subnet"
                        ),
                    ));
                }
            }
        }
    }
    if mode == FileNodeMode::Service {
        if l2_bridge {
            return Err(invalid(
                "interface",
                "l2-bridge",
                "service nodes cannot attach an Ethernet bridge",
            ));
        }
        if subnet_proxy.is_some() {
            return Err(invalid(
                "interface",
                "subnet-proxy",
                "service nodes cannot advertise subnet routes",
            ));
        }
        if subnet_proxy_v6.is_some() {
            return Err(invalid(
                "interface",
                "subnet-proxy-v6",
                "service nodes cannot advertise subnet routes",
            ));
        }
        if !proxy_entries.is_empty() {
            return Err(invalid(
                "proxy",
                "entry",
                "service nodes cannot initiate proxy entries",
            ));
        }
        if tcp_punch {
            return Err(invalid(
                "interface",
                "tcp-punch",
                "service nodes cannot initiate TCP punch connections",
            ));
        }
    }
    let control_pipe = parse_control_pipe(&document)?;
    let revocation_file = document
        .optional("control", "revocation-file")
        .filter(|value| !value.trim().is_empty())
        .map(|value| resolve_path(&base, value));
    let revocation_state_file = document
        .optional("control", "revocation-state-file")
        .filter(|value| !value.trim().is_empty())
        .map(|value| resolve_path(&base, value));
    let revocation_authorities = document
        .optional("control", "revocation-authority")
        .filter(|value| !value.trim().is_empty())
        .map(|value| parse_revocation_authorities(value))
        .transpose()?
        .unwrap_or_default();
    if revocation_file.is_some() != !revocation_authorities.is_empty() {
        return Err(invalid(
            "control",
            "revocation-file",
            "revocation-file and revocation-authority must be configured together",
        ));
    }
    if revocation_state_file.is_some() && revocation_file.is_none() {
        return Err(invalid(
            "control",
            "revocation-state-file",
            "revocation-state-file requires revocation-file and revocation-authority",
        ));
    }
    let access_policy = parse_access_policy(&document)?;
    let overlay_e2e = match document
        .optional("interface", "overlay-e2e")
        .map(|value| value.to_ascii_lowercase())
        .as_deref()
    {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => {
            return Err(invalid(
                "interface",
                "overlay-e2e",
                "expected true or false",
            ))
        }
    };
    if overlay_e2e && (broadcast || multicast) {
        return Err(invalid(
            "interface",
            "overlay-e2e",
            "broadcast and multicast require hop-by-hop encryption and cannot be combined with overlay-e2e",
        ));
    }
    if overlay_e2e && l2_bridge {
        return Err(invalid(
            "interface",
            "l2-bridge",
            "Ethernet L2 bridging requires hop-by-hop encryption and cannot be combined with overlay-e2e",
        ));
    }
    if l2_bridge && tap_device.is_none() {
        return Err(ConfigError::Missing {
            section: "interface".to_string(),
            key: "tap-device".to_string(),
        });
    }
    if !l2_bridge && tap_device.is_some() {
        return Err(invalid(
            "interface",
            "tap-device",
            "requires l2-bridge = true",
        ));
    }
    Ok(ClientFileConfig {
        mode,
        identity: Identity::from_seed(*identity_seed),
        network_key,
        previous_network_key,
        network_id,
        virtual_ip,
        netmask,
        virtual_ipv6,
        ipv6_prefix_len,
        listen,
        mtu,
        rendezvous,
        rendezvous_regions,
        preferred_regions,
        tls_relay,
        tls_ca_file,
        tls_server_pin,
        wss_relay,
        wss_path,
        wss_server_name,
        wss_ca_file,
        wss_server_pin,
        h2_relay,
        h2_path,
        h2_server_name,
        h2_ca_file,
        h2_server_pin,
        h3_relay,
        h3_path,
        h3_server_name,
        h3_ca_file,
        h3_server_pin,
        poll_relay,
        poll_path,
        poll_server_name,
        poll_ca_file,
        poll_server_pin,
        advertised_addrs,
        peers,
        subnet_proxy,
        subnet_proxy_v6,
        stun_servers,
        nat_pmp,
        nat_pmp_gateway,
        upnp,
        upnp_gateway,
        tcp_punch,
        tun_name,
        wintun_dll,
        tap_device,
        peer_quic_listen,
        peer_quic_cert_file,
        peer_quic_key_file,
        peer_quic_ca_file,
        peer_quic_server_pin,
        peer_quic_server_name,
        peer_quic_peers,
        proxy_exit,
        proxy_entries,
        wireguard,
        control_pipe,
        revocation_file,
        revocation_state_file,
        revocation_authorities,
        access_policy,
        overlay_e2e,
        p2p,
        relay_tx_rate_kbps,
        relay_rx_rate_kbps,
        multipath,
        multipath_max_paths,
        broadcast,
        multicast,
        flood_ttl,
        l2_bridge,
        lan_discovery,
        peer_exchange,
        rekey_interval_secs,
    })
}

fn parse_proxy_listens(
    section: &str,
    value: &str,
) -> Result<Vec<SocketAddr>, ConfigError> {
    let mut expanded = Vec::new();
    let mut seen = HashSet::new();
    for item in value.split(',').map(str::trim) {
        if item.is_empty() {
            return Err(invalid(
                section,
                "listen",
                "listener list contains an empty item",
            ));
        }
        let addresses = if let Ok(address) = item.parse::<SocketAddr>() {
            vec![address]
        } else {
            parse_proxy_port_range(item).map_err(|message| {
                invalid(section, "listen", message)
            })?
        };
        if expanded.len().saturating_add(addresses.len())
            > MAX_LISTENERS_PER_PROXY_ENTRY
        {
            return Err(invalid(
                section,
                "listen",
                format!(
                    "one rule may expand to at most {MAX_LISTENERS_PER_PROXY_ENTRY} listeners"
                ),
            ));
        }
        for address in addresses {
            if !seen.insert(address) {
                return Err(invalid(
                    section,
                    "listen",
                    format!("duplicate proxy listener {address}"),
                ));
            }
            expanded.push(address);
        }
    }
    if expanded.is_empty() {
        return Err(invalid(
            section,
            "listen",
            "at least one listener is required",
        ));
    }
    Ok(expanded)
}

fn parse_proxy_port_range(value: &str) -> Result<Vec<SocketAddr>, String> {
    let (host, ports) = value
        .rsplit_once(':')
        .ok_or_else(|| "invalid socket address".to_string())?;
    let (start, end) = ports
        .split_once('-')
        .ok_or_else(|| "invalid socket address or port range".to_string())?;
    let start = start
        .parse::<u16>()
        .map_err(|_| "invalid port range start".to_string())?;
    let end = end
        .parse::<u16>()
        .map_err(|_| "invalid port range end".to_string())?;
    if start == 0 || start > end {
        return Err("port range must satisfy 1 <= start <= end <= 65535".to_string());
    }
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    let ip = host
        .parse::<IpAddr>()
        .map_err(|_| "invalid IP address in port range".to_string())?;
    let count = usize::from(end - start) + 1;
    if count > MAX_LISTENERS_PER_PROXY_ENTRY {
        return Err(format!(
            "port range expands to {count} listeners; maximum is {MAX_LISTENERS_PER_PROXY_ENTRY}"
        ));
    }
    Ok((start..=end)
        .map(|port| SocketAddr::new(ip, port))
        .collect())
}

pub fn load_server(path: &Path) -> Result<ServerFileConfig, ConfigError> {
    let (document, base) = load_document(path)?;
    let version = parse_field::<u32>(&document, "bincore", "format", Some(1))?;
    if version != FORMAT_VERSION {
        return Err(ConfigError::UnsupportedVersion(version));
    }
    let listen =
        parse_field::<SocketAddr>(&document, "server", "listen", None)?;
    let tls_listen =
        parse_optional::<SocketAddr>(&document, "server", "tls-listen")?;
    let tls_cert_file = document
        .optional("server", "tls-cert-file")
        .filter(|value| !value.is_empty())
        .map(|value| resolve_path(&base, value));
    let tls_key_file = document
        .optional("server", "tls-key-file")
        .filter(|value| !value.is_empty())
        .map(|value| resolve_path(&base, value));
    match (tls_listen, &tls_cert_file, &tls_key_file) {
        (None, None, None) | (Some(_), Some(_), Some(_)) => {}
        (None, _, _) => {
            return Err(invalid(
                "server",
                "tls-listen",
                "tls-cert-file and tls-key-file require tls-listen",
            ))
        }
        (Some(_), None, _) => {
            return Err(ConfigError::Missing {
                section: "server".to_string(),
                key: "tls-cert-file".to_string(),
            })
        }
        (Some(_), Some(_), None) => {
            return Err(ConfigError::Missing {
                section: "server".to_string(),
                key: "tls-key-file".to_string(),
            })
        }
    }
    let wss_listen =
        parse_optional::<SocketAddr>(&document, "server", "wss-listen")?;
    let wss_cert_file = document
        .optional("server", "wss-cert-file")
        .filter(|value| !value.is_empty())
        .map(|value| resolve_path(&base, value));
    let wss_key_file = document
        .optional("server", "wss-key-file")
        .filter(|value| !value.is_empty())
        .map(|value| resolve_path(&base, value));
    match (wss_listen, &wss_cert_file, &wss_key_file) {
        (None, None, None) | (Some(_), Some(_), Some(_)) => {}
        (None, _, _) => {
            return Err(invalid(
                "server",
                "wss-listen",
                "wss-cert-file and wss-key-file require wss-listen",
            ))
        }
        (Some(_), None, _) => {
            return Err(ConfigError::Missing {
                section: "server".to_string(),
                key: "wss-cert-file".to_string(),
            })
        }
        (Some(_), Some(_), None) => {
            return Err(ConfigError::Missing {
                section: "server".to_string(),
                key: "wss-key-file".to_string(),
            })
        }
    }
    let wss_path = document
        .optional("server", "wss-path")
        .unwrap_or("/bincore")
        .to_string();
    validate_wss_path(&wss_path)
        .map_err(|message| invalid("server", "wss-path", message))?;
    if wss_listen.is_none()
        && document.optional("server", "wss-path").is_some()
    {
        return Err(invalid(
            "server",
            "wss-path",
            "wss-path requires wss-listen",
        ));
    }
    if wss_listen.is_some() && wss_listen == tls_listen {
        if tls_cert_file != wss_cert_file || tls_key_file != wss_key_file {
            return Err(invalid(
                "server",
                "wss-listen",
                "tls-listen and wss-listen may share a port only with identical certificate and key files",
            ));
        }
    }
    let ws_listen =
        parse_optional::<SocketAddr>(&document, "server", "ws-listen")?;
    let ws_path = document
        .optional("server", "ws-path")
        .unwrap_or("/bincore")
        .to_string();
    validate_wss_path(&ws_path)
        .map_err(|message| invalid("server", "ws-path", message))?;
    if ws_listen.is_none()
        && document.optional("server", "ws-path").is_some()
    {
        return Err(invalid(
            "server",
            "ws-path",
            "ws-path requires ws-listen",
        ));
    }
    if let Some(listen) = ws_listen {
        if Some(listen) == tls_listen || Some(listen) == wss_listen {
            return Err(invalid(
                "server",
                "ws-listen",
                "ws-listen must differ from tls-listen and wss-listen",
            ));
        }
        if !is_private_or_loopback(listen.ip()) {
            return Err(invalid(
                "server",
                "ws-listen",
                "plaintext WebSocket must bind a loopback or private address",
            ));
        }
    }
    let poll_listen =
        parse_optional::<SocketAddr>(&document, "server", "poll-listen")?;
    let poll_cert_file = document
        .optional("server", "poll-cert-file")
        .filter(|value| !value.is_empty())
        .map(|value| resolve_path(&base, value));
    let poll_key_file = document
        .optional("server", "poll-key-file")
        .filter(|value| !value.is_empty())
        .map(|value| resolve_path(&base, value));
    match (poll_listen, &poll_cert_file, &poll_key_file) {
        (None, None, None) | (Some(_), Some(_), Some(_)) => {}
        (None, _, _) => {
            return Err(invalid(
                "server",
                "poll-listen",
                "poll-cert-file and poll-key-file require poll-listen",
            ))
        }
        (Some(_), None, _) => {
            return Err(ConfigError::Missing {
                section: "server".to_string(),
                key: "poll-cert-file".to_string(),
            })
        }
        (Some(_), Some(_), None) => {
            return Err(ConfigError::Missing {
                section: "server".to_string(),
                key: "poll-key-file".to_string(),
            })
        }
    }
    let poll_path = document
        .optional("server", "poll-path")
        .unwrap_or("/bincore/poll")
        .to_string();
    validate_wss_path(&poll_path)
        .map_err(|message| invalid("server", "poll-path", message))?;
    if poll_listen.is_none()
        && document.optional("server", "poll-path").is_some()
    {
        return Err(invalid(
            "server",
            "poll-path",
            "poll-path requires poll-listen",
        ));
    }
    if poll_listen.is_some() {
        if poll_listen == tls_listen
            && (poll_cert_file != tls_cert_file
                || poll_key_file != tls_key_file)
        {
            return Err(invalid(
                "server",
                "poll-listen",
                "poll-listen and tls-listen may share a port only with identical certificate and key files",
            ));
        }
        if poll_listen == wss_listen
            && (poll_cert_file != wss_cert_file
                || poll_key_file != wss_key_file)
        {
            return Err(invalid(
                "server",
                "poll-listen",
                "poll-listen and wss-listen may share a port only with identical certificate and key files",
            ));
        }
        if poll_listen == ws_listen {
            return Err(invalid(
                "server",
                "poll-listen",
                "poll-listen must differ from ws-listen",
            ));
        }
    }
    let h3_listen =
        parse_optional::<SocketAddr>(&document, "server", "h3-listen")?;
    let h3_cert_file = document
        .optional("server", "h3-cert-file")
        .filter(|value| !value.is_empty())
        .map(|value| resolve_path(&base, value));
    let h3_key_file = document
        .optional("server", "h3-key-file")
        .filter(|value| !value.is_empty())
        .map(|value| resolve_path(&base, value));
    match (h3_listen, &h3_cert_file, &h3_key_file) {
        (None, None, None) | (Some(_), Some(_), Some(_)) => {}
        (None, _, _) => {
            return Err(invalid(
                "server",
                "h3-listen",
                "h3-cert-file and h3-key-file require h3-listen",
            ))
        }
        (Some(_), None, _) => {
            return Err(ConfigError::Missing {
                section: "server".to_string(),
                key: "h3-cert-file".to_string(),
            })
        }
        (Some(_), Some(_), None) => {
            return Err(ConfigError::Missing {
                section: "server".to_string(),
                key: "h3-key-file".to_string(),
            })
        }
    }
    let h3_path = document
        .optional("server", "h3-path")
        .unwrap_or("/bincore")
        .to_string();
    validate_wss_path(&h3_path)
        .map_err(|message| invalid("server", "h3-path", message))?;
    if h3_listen.is_none()
        && document.optional("server", "h3-path").is_some()
    {
        return Err(invalid(
            "server",
            "h3-path",
            "h3-path requires h3-listen",
        ));
    }
    if h3_listen.is_some_and(|h3| udp_listeners_conflict(listen, h3)) {
        return Err(invalid(
            "server",
            "h3-listen",
            "h3-listen must differ from the main UDP server listen address",
        ));
    }
    let max_ttl_secs =
        parse_field::<u64>(&document, "server", "max-ttl-secs", Some(3600))?;
    if max_ttl_secs == 0 {
        return Err(invalid(
            "server",
            "max-ttl-secs",
            "must be greater than zero",
        ));
    }
    let max_records =
        parse_field::<usize>(&document, "server", "max-records", Some(10_000))?;
    if !(1..=1_000_000).contains(&max_records) {
        return Err(invalid(
            "server",
            "max-records",
            "must be in 1..=1000000",
        ));
    }
    let max_records_per_ip = parse_field::<usize>(
        &document,
        "server",
        "max-records-per-ip",
        Some(128),
    )?;
    if !(1..=1_000_000).contains(&max_records_per_ip) {
        return Err(invalid(
            "server",
            "max-records-per-ip",
            "must be in 1..=1000000",
        ));
    }
    let relay_rate_limit_kbps = parse_field::<u64>(
        &document,
        "server",
        "relay-rate-limit-kbps",
        Some(0),
    )?;
    if relay_rate_limit_kbps > 10_000_000 {
        return Err(invalid(
            "server",
            "relay-rate-limit-kbps",
            "must be in 0..=10000000",
        ));
    }
    let relay_rate_limit_per_node_kbps = parse_field::<u64>(
        &document,
        "server",
        "relay-rate-limit-per-node-kbps",
        Some(0),
    )?;
    if relay_rate_limit_per_node_kbps > 10_000_000 {
        return Err(invalid(
            "server",
            "relay-rate-limit-per-node-kbps",
            "must be in 0..=10000000",
        ));
    }
    let relay_rate_limit_per_network_kbps = parse_field::<u64>(
        &document,
        "server",
        "relay-rate-limit-per-network-kbps",
        Some(0),
    )?;
    if relay_rate_limit_per_network_kbps > 10_000_000 {
        return Err(invalid(
            "server",
            "relay-rate-limit-per-network-kbps",
            "must be in 0..=10000000",
        ));
    }
    let relay_queue = match document
        .optional("server", "relay-queue")
        .unwrap_or("false")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "true" => true,
        "false" => false,
        _ => {
            return Err(invalid(
                "server",
                "relay-queue",
                "expected true or false",
            ))
        }
    };
    let relay_policy_state_file = document
        .optional("server", "relay-policy-state-file")
        .filter(|value| !value.trim().is_empty())
        .map(|value| resolve_path(&base, value));
    let preauth_udp_packets_per_sec_per_ip = parse_field::<u64>(
        &document,
        "server",
        "preauth-udp-rate-limit-pps",
        Some(200),
    )?;
    if preauth_udp_packets_per_sec_per_ip > 1_000_000 {
        return Err(invalid(
            "server",
            "preauth-udp-rate-limit-pps",
            "must be in 0..=1000000",
        ));
    }
    let preauth_connections_per_sec_per_ip = parse_field::<u64>(
        &document,
        "server",
        "preauth-connection-rate-limit-per-ip",
        Some(5),
    )?;
    if preauth_connections_per_sec_per_ip > 10_000 {
        return Err(invalid(
            "server",
            "preauth-connection-rate-limit-per-ip",
            "must be in 0..=10000",
        ));
    }
    let revocation_file = document
        .optional("server", "revocation-file")
        .filter(|value| !value.trim().is_empty())
        .map(|value| resolve_path(&base, value));
    let revocation_state_file = document
        .optional("server", "revocation-state-file")
        .filter(|value| !value.trim().is_empty())
        .map(|value| resolve_path(&base, value));
    let revocation_authorities = document
        .optional("server", "revocation-authority")
        .filter(|value| !value.trim().is_empty())
        .map(|value| parse_revocation_authorities_for("server", value))
        .transpose()?
        .unwrap_or_default();
    if revocation_file.is_some() && revocation_authorities.is_empty() {
        return Err(invalid(
            "server",
            "revocation-file",
            "revocation-file requires revocation-authority",
        ));
    }
    if revocation_state_file.is_some() && revocation_authorities.is_empty() {
        return Err(invalid(
            "server",
            "revocation-state-file",
            "revocation-state-file requires revocation-authority",
        ));
    }
    let state_file = document
        .optional("server", "state-file")
        .filter(|value| !value.is_empty())
        .map(|value| resolve_path(&base, value));
    let control_pipe = parse_control_pipe(&document)?;
    let cluster = if let Some(values) = document.sections.get("cluster") {
        for key in values.keys() {
            if !matches!(
                key.as_str(),
                "listen"
                    | "peers"
                    | "key-file"
                    | "sync-interval-secs"
                    | "batch-records"
                    | "relay-hop-limit"
                    | "advertise"
                    | "consensus-state-file"
                    | "election-timeout-min-ms"
                    | "election-timeout-max-ms"
                    | "heartbeat-interval-ms"
            ) {
                return Err(invalid(
                    "cluster",
                    key,
                    "unknown cluster option",
                ));
            }
        }
        let key_file = values
            .get("key-file")
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .map(|value| resolve_path(&base, value))
            .ok_or_else(|| ConfigError::Missing {
                section: "cluster".to_string(),
                key: "key-file".to_string(),
            })?;
        let listen = parse_optional::<SocketAddr>(
            &document,
            "cluster",
            "listen",
        )?;
        let peers =
            parse_list::<SocketAddr>(&document, "cluster", "peers", ',')?;
        if peers.len() > 64 {
            return Err(invalid(
                "cluster",
                "peers",
                "at most 64 peers are supported",
            ));
        }
        if peers.iter().any(|peer| peer.port() == 0) {
            return Err(invalid(
                "cluster",
                "peers",
                "peer port must not be zero",
            ));
        }
        if peers.iter().collect::<HashSet<_>>().len() != peers.len() {
            return Err(invalid(
                "cluster",
                "peers",
                "duplicate peer address",
            ));
        }
        if listen.is_none() && peers.is_empty() {
            return Err(invalid(
                "cluster",
                "listen",
                "cluster requires listen or at least one peer",
            ));
        }
        let sync_interval_secs = parse_field::<u64>(
            &document,
            "cluster",
            "sync-interval-secs",
            Some(5),
        )?;
        if !(1..=3_600).contains(&sync_interval_secs) {
            return Err(invalid(
                "cluster",
                "sync-interval-secs",
                "must be in 1..=3600",
            ));
        }
        let batch_records = parse_field::<usize>(
            &document,
            "cluster",
            "batch-records",
            Some(128),
        )?;
        if !(1..=128).contains(&batch_records) {
            return Err(invalid(
                "cluster",
                "batch-records",
                "must be in 1..=128",
            ));
        }
        let relay_hop_limit = parse_field::<u8>(
            &document,
            "cluster",
            "relay-hop-limit",
            Some(3),
        )?;
        if !(1..=8).contains(&relay_hop_limit) {
            return Err(invalid(
                "cluster",
                "relay-hop-limit",
                "must be in 1..=8",
            ));
        }
        let advertise = parse_optional::<SocketAddr>(
            &document,
            "cluster",
            "advertise",
        )?;
        if let Some(address) = advertise {
            if address.port() == 0 || address.ip().is_unspecified() {
                return Err(invalid(
                    "cluster",
                    "advertise",
                    "advertise must be a dialable address with a non-zero port",
                ));
            }
        }
        let consensus_state_file = values
            .get("consensus-state-file")
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .map(|value| resolve_path(&base, value));
        let election_timeout_min_ms = parse_field::<u64>(
            &document,
            "cluster",
            "election-timeout-min-ms",
            Some(1_500),
        )?;
        let election_timeout_max_ms = parse_field::<u64>(
            &document,
            "cluster",
            "election-timeout-max-ms",
            Some(3_000),
        )?;
        let heartbeat_interval_ms = parse_field::<u64>(
            &document,
            "cluster",
            "heartbeat-interval-ms",
            Some(300),
        )?;
        if !(100..=60_000).contains(&election_timeout_min_ms)
            || !(100..=60_000).contains(&election_timeout_max_ms)
            || election_timeout_max_ms < election_timeout_min_ms
        {
            return Err(invalid(
                "cluster",
                "election-timeout-min-ms / election-timeout-max-ms",
                "timeouts must be in 100..=60000 and max must not be smaller than min",
            ));
        }
        if !(25..=30_000).contains(&heartbeat_interval_ms)
            || heartbeat_interval_ms >= election_timeout_min_ms
        {
            return Err(invalid(
                "cluster",
                "heartbeat-interval-ms",
                "must be in 25..=30000 and smaller than election-timeout-min-ms",
            ));
        }
        let has_consensus_only_options = advertise.is_some()
            || values.contains_key("election-timeout-min-ms")
            || values.contains_key("election-timeout-max-ms")
            || values.contains_key("heartbeat-interval-ms");
        if consensus_state_file.is_none() && has_consensus_only_options {
            return Err(invalid(
                "cluster",
                "consensus-state-file",
                "advertise and consensus timing options require consensus-state-file",
            ));
        }
        if consensus_state_file.is_some() {
            if advertise.is_none() {
                return Err(ConfigError::Missing {
                    section: "cluster".to_string(),
                    key: "advertise".to_string(),
                });
            }
            if listen.is_none() {
                return Err(invalid(
                    "cluster",
                    "listen",
                    "consensus-state-file requires cluster listen",
                ));
            }
        }
        Some(ClusterFileConfig {
            listen,
            peers,
            key_file,
            sync_interval_secs,
            batch_records,
            relay_hop_limit,
            advertise,
            consensus_state_file,
            election_timeout_min_ms,
            election_timeout_max_ms,
            heartbeat_interval_ms,
        })
    } else {
        None
    };
    Ok(ServerFileConfig {
        listen,
        tls_listen,
        tls_cert_file,
        tls_key_file,
        wss_listen,
        wss_cert_file,
        wss_key_file,
        wss_path,
        ws_listen,
        ws_path,
        poll_listen,
        poll_cert_file,
        poll_key_file,
        poll_path,
        h3_listen,
        h3_cert_file,
        h3_key_file,
        h3_path,
        max_ttl_secs,
        max_records,
        max_records_per_ip,
        relay_rate_limit_kbps,
        relay_rate_limit_per_node_kbps,
        relay_rate_limit_per_network_kbps,
        relay_queue,
        relay_policy_state_file,
        preauth_udp_packets_per_sec_per_ip,
        preauth_connections_per_sec_per_ip,
        state_file,
        revocation_file,
        revocation_state_file,
        revocation_authorities,
        control_pipe,
        cluster,
    })
}

fn udp_listeners_conflict(left: SocketAddr, right: SocketAddr) -> bool {
    if left.port() == 0 || left.port() != right.port() {
        return false;
    }
    if left.ip() == right.ip() || left.ip().is_unspecified() {
        return true;
    }
    right.ip().is_unspecified()
        && (left.is_ipv4() == right.is_ipv4() || right.is_ipv6())
}

fn parse_control_pipe(document: &Document) -> Result<Option<String>, ConfigError> {
    let pipe = document
        .optional("control", "pipe")
        .filter(|value| !value.is_empty());
    let socket = document
        .optional("control", "socket")
        .filter(|value| !value.is_empty());
    match (pipe, socket) {
        (Some(_), Some(_)) => Err(invalid(
            "control",
            "socket",
            "configure either pipe or socket, not both",
        )),
        (Some(value), None) => {
            if cfg!(windows) {
                normalize_control_pipe(value)
                    .map(Some)
                    .map_err(|message| invalid("control", "pipe", message))
            } else {
                Err(invalid(
                    "control",
                    "pipe",
                    "named pipes are only supported on Windows; use socket on Unix",
                ))
            }
        }
        (None, Some(value)) => {
            if cfg!(unix) {
                normalize_control_socket(value)
                    .map(Some)
                    .map_err(|message| invalid("control", "socket", message))
            } else {
                Err(invalid(
                    "control",
                    "socket",
                    "Unix sockets are only supported on Unix; use pipe on Windows",
                ))
            }
        }
        (None, None) => Ok(None),
    }
}

/// 生成 32 字节随机密钥文件，只接受 64 位十六进制文本，并以独占创建避免覆盖。
pub fn generate_secret_file(path: &Path) -> Result<(), ConfigError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| ConfigError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(seed.as_mut());
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(ConfigError::SecretAlreadyExists(path.to_path_buf()))
        }
        Err(source) => {
            return Err(ConfigError::Io {
                path: path.to_path_buf(),
                source,
            })
        }
    };
    let result = (|| -> Result<(), ConfigError> {
        let mut encoded = Zeroizing::new(String::with_capacity(65));
        for byte in seed.iter() {
            use std::fmt::Write as _;
            let _ = write!(encoded, "{byte:02x}");
        }
        encoded.push('\n');
        file.write_all(encoded.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|source| ConfigError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        drop(file);
        #[cfg(unix)]
        if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
            fs::File::open(parent)
                .and_then(|directory| directory.sync_all())
                .map_err(|source| ConfigError::Io {
                    path: path.to_path_buf(),
                    source,
                })?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result
}

pub fn generate_wireguard_secret_file(
    path: &Path,
) -> Result<WireGuardPrivateKey, ConfigError> {
    let key = WireGuardPrivateKey::generate();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| ConfigError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(ConfigError::SecretAlreadyExists(path.to_path_buf()))
        }
        Err(source) => {
            return Err(ConfigError::Io {
                path: path.to_path_buf(),
                source,
            })
        }
    };
    let result = (|| -> Result<(), ConfigError> {
        let mut encoded = key.encode();
        encoded.push('\n');
        file.write_all(encoded.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|source| ConfigError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        drop(file);
        #[cfg(unix)]
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::File::open(parent)
                .and_then(|directory| directory.sync_all())
                .map_err(|source| ConfigError::Io {
                    path: path.to_path_buf(),
                    source,
                })?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result?;
    Ok(key)
}

pub fn read_wireguard_secret_file(
    path: &Path,
) -> Result<Zeroizing<[u8; 32]>, ConfigError> {
    let file = OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let metadata = file.metadata().map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    ensure_secret_permissions(path, &metadata)?;
    let mut contents = Zeroizing::new(Vec::new());
    file.take((MAX_SECRET_FILE_BYTES + 1) as u64)
        .read_to_end(&mut contents)
        .map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if contents.len() > MAX_SECRET_FILE_BYTES {
        return Err(ConfigError::InvalidWireGuardSecret {
            path: path.to_path_buf(),
        });
    }
    let text = std::str::from_utf8(contents.as_slice()).map_err(|_| {
        ConfigError::InvalidWireGuardSecret {
            path: path.to_path_buf(),
        }
    })?;
    decode_key_base64(text)
        .map(Zeroizing::new)
        .map_err(|_| ConfigError::InvalidWireGuardSecret {
            path: path.to_path_buf(),
        })
}

pub fn read_secret(
    path: &Path,
) -> Result<Zeroizing<[u8; 32]>, ConfigError> {
    let file = OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let metadata = file.metadata().map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    ensure_secret_permissions(path, &metadata)?;
    let mut contents = Zeroizing::new(Vec::new());
    file.take((MAX_SECRET_FILE_BYTES + 1) as u64)
        .read_to_end(&mut contents)
        .map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if contents.len() > MAX_SECRET_FILE_BYTES {
        return Err(ConfigError::InvalidSecret {
            path: path.to_path_buf(),
        });
    }
    let text = std::str::from_utf8(contents.as_slice())
        .map_err(|_| ConfigError::InvalidSecret {
            path: path.to_path_buf(),
        })?
        .trim();
    if text.len() != 64 {
        return Err(ConfigError::InvalidSecret {
            path: path.to_path_buf(),
        });
    }
    let mut out = Zeroizing::new([0u8; 32]);
    for (index, pair) in text.as_bytes().chunks_exact(2).enumerate() {
        let high = decode_hex(pair[0]).ok_or_else(|| ConfigError::InvalidSecret {
            path: path.to_path_buf(),
        })?;
        let low = decode_hex(pair[1]).ok_or_else(|| ConfigError::InvalidSecret {
            path: path.to_path_buf(),
        })?;
        out[index] = (high << 4) | low;
    }
    Ok(out)
}

pub fn validate_secret_file_permissions(
    path: &Path,
) -> Result<(), ConfigError> {
    let metadata = fs::metadata(path).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    ensure_secret_permissions(path, &metadata)
}

fn ensure_secret_permissions(
    path: &Path,
    metadata: &fs::Metadata,
) -> Result<(), ConfigError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mode = metadata.permissions().mode() & 0o777;
        if mode & !0o640 != 0 || mode & 0o400 == 0 {
            return Err(ConfigError::InsecureSecretPermissions {
                path: path.to_path_buf(),
                mode,
            });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, metadata);
    }
    Ok(())
}

fn decode_hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn load_document(path: &Path) -> Result<(Document, PathBuf), ConfigError> {
    let file = fs::File::open(path).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut bytes = Vec::new();
    file.take((MAX_CONFIG_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if bytes.len() > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "configuration file exceeds the 1 MiB size limit",
            ),
        });
    }
    let text = String::from_utf8(bytes).map_err(|_| ConfigError::Io {
        path: path.to_path_buf(),
        source: std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "configuration file is not valid UTF-8",
        ),
    })?;
    let document = Document::parse(&text)?;
    let base = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    Ok((document, base))
}

fn resolve_path(base: &Path, value: &str) -> PathBuf {
    let path = PathBuf::from(value);
    if path.is_absolute() {
        path
    } else {
        base.join(path)
    }
}

fn required_value<'a>(
    values: &'a BTreeMap<String, String>,
    section: &str,
    key: &str,
) -> Result<&'a str, ConfigError> {
    values
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| ConfigError::Missing {
            section: section.to_string(),
            key: key.to_string(),
        })
}

fn parse_field<T: std::str::FromStr>(
    document: &Document,
    section: &str,
    key: &str,
    default: Option<T>,
) -> Result<T, ConfigError> {
    let raw = match document.optional(section, key) {
        Some(raw) => raw,
        None => match default {
            Some(default) => return Ok(default),
            None => {
                return Err(ConfigError::Missing {
                    section: section.to_string(),
                    key: key.to_string(),
                })
            }
        },
    };
    raw.parse().map_err(|_| {
        invalid(section, key, format!("cannot parse value {raw:?}"))
    })
}

fn parse_optional<T: std::str::FromStr>(
    document: &Document,
    section: &str,
    key: &str,
) -> Result<Option<T>, ConfigError> {
    let Some(raw) = document.optional(section, key) else {
        return Ok(None);
    };
    if raw.is_empty() {
        return Ok(None);
    }
    raw.parse()
        .map(Some)
        .map_err(|_| invalid(section, key, format!("cannot parse value {raw:?}")))
}

fn parse_list<T: std::str::FromStr>(
    document: &Document,
    section: &str,
    key: &str,
    separator: char,
) -> Result<Vec<T>, ConfigError> {
    let Some(raw) = document.optional(section, key) else {
        return Ok(Vec::new());
    };
    if raw.trim().is_empty() {
        return Err(invalid(section, key, "list must not be empty"));
    }
    let mut values = Vec::new();
    for item in raw.split(separator).map(str::trim) {
        if item.is_empty() {
            return Err(invalid(
                section,
                key,
                "list contains an empty item",
            ));
        }
        values.push(item.parse().map_err(|_| {
            invalid(section, key, format!("cannot parse list item {item:?}"))
        })?);
    }
    Ok(values)
}

fn parse_access_policy(document: &Document) -> Result<AccessPolicy, ConfigError> {
    let default = document
        .optional("acl", "default")
        .map(AclAction::parse)
        .transpose()
        .map_err(|message| invalid("acl", "default", message))?
        .unwrap_or(AclAction::Allow);
    let mut ordered: Vec<(u32, AclRule)> = Vec::new();
    let mut priorities = HashSet::new();
    for (section, values) in &document.sections {
        if section == "acl" {
            for key in values.keys() {
                if key != "default" {
                    return Err(invalid(section, key, "unknown ACL option"));
                }
            }
            continue;
        }
        let Some(suffix) = section.strip_prefix("acl.rule.") else {
            if section.starts_with("acl.") {
                return Err(invalid(
                    section,
                    "rule",
                    "expected [acl.rule.<positive-number>]",
                ));
            }
            continue;
        };
        let priority = suffix.parse::<u32>().ok().filter(|value| *value > 0).ok_or_else(|| {
            invalid(section, "rule", "rule number must be a positive integer")
        })?;
        if !priorities.insert(priority) {
            return Err(invalid(section, "rule", "duplicate rule number"));
        }
        for key in values.keys() {
            if !matches!(
                key.as_str(),
                "action"
                    | "direction"
                    | "source"
                    | "destination"
                    | "protocol"
                    | "ports"
                    | "peer"
            ) {
                return Err(invalid(section, key, "unknown ACL rule field"));
            }
        }
        let action = AclAction::parse(required_value(values, section, "action")?)
            .map_err(|message| invalid(section, "action", message))?;
        let direction = values
            .get("direction")
            .map(|value| Direction::parse(value))
            .transpose()
            .map_err(|message| invalid(section, "direction", message))?
            .flatten();
        let source = values
            .get("source")
            .map(|value| parse_prefix(section, "source", value))
            .transpose()?;
        let destination = values
            .get("destination")
            .map(|value| parse_prefix(section, "destination", value))
            .transpose()?;
        let protocol = values
            .get("protocol")
            .map(|value| Protocol::parse(value))
            .transpose()
            .map_err(|message| invalid(section, "protocol", message))?
            .unwrap_or(Protocol::Any);
        let ports = values
            .get("ports")
            .map(|value| PortRange::parse(value))
            .transpose()
            .map_err(|message| invalid(section, "ports", message))?;
        let peer = values
            .get("peer")
            .map(|value| parse_node_id(value))
            .transpose()?;
        ordered.push((
            priority,
            AclRule {
                action,
                direction,
                source,
                destination,
                protocol,
                ports,
                peer,
            },
        ));
    }
    ordered.sort_by_key(|(priority, _)| *priority);
    Ok(AccessPolicy {
        default,
        rules: ordered.into_iter().map(|(_, rule)| rule).collect(),
    })
}

fn parse_node_id(value: &str) -> Result<NodeId, ConfigError> {
    let value = value.trim();
    if value.len() != 32 {
        return Err(invalid(
            "acl.rule",
            "peer",
            "node ID must be 32 hexadecimal characters",
        ));
    }
    let mut id = [0u8; 16];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let high = decode_hex(pair[0]);
        let low = decode_hex(pair[1]);
        let (Some(high), Some(low)) = (high, low) else {
            return Err(invalid(
                "acl.rule",
                "peer",
                "node ID must be 32 hexadecimal characters",
            ));
        };
        id[index] = (high << 4) | low;
    }
    Ok(NodeId(id))
}

fn parse_hex_32(
    section: &str,
    key: &str,
    value: &str,
) -> Result<[u8; 32], ConfigError> {
    let value = value.trim();
    if value.len() != 64 {
        return Err(invalid(
            section,
            key,
            "expected 64 hexadecimal characters",
        ));
    }
    let mut out = [0u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let (Some(high), Some(low)) = (decode_hex(pair[0]), decode_hex(pair[1]))
        else {
            return Err(invalid(
                section,
                key,
                "expected 64 hexadecimal characters",
            ));
        };
        out[index] = (high << 4) | low;
    }
    Ok(out)
}

fn parse_hex_16(
    section: &str,
    key: &str,
    value: &str,
) -> Result<[u8; 16], ConfigError> {
    let value = value.trim();
    if value.len() != 32 {
        return Err(invalid(
            section,
            key,
            "expected 32 hexadecimal characters",
        ));
    }
    let mut out = [0u8; 16];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let (Some(high), Some(low)) =
            (decode_hex(pair[0]), decode_hex(pair[1]))
        else {
            return Err(invalid(
                section,
                key,
                "expected 32 hexadecimal characters",
            ));
        };
        out[index] = (high << 4) | low;
    }
    Ok(out)
}

fn parse_revocation_authorities(
    value: &str,
) -> Result<Vec<RevocationAuthorityKey>, ConfigError> {
    parse_revocation_authorities_for("control", value)
}

fn parse_revocation_authorities_for(
    section: &str,
    value: &str,
) -> Result<Vec<RevocationAuthorityKey>, ConfigError> {
    const MAX_AUTHORITIES: usize = 8;
    let mut by_epoch: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
    for entry in value.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            return Err(invalid(
                section,
                "revocation-authority",
                "authority list contains an empty entry",
            ));
        }
        let (epoch, public_key) = match entry.split_once(':') {
            Some((epoch, public_key)) => {
                let epoch = epoch.trim().parse::<u64>().map_err(|_| {
                    invalid(
                        section,
                        "revocation-authority",
                        "authority epoch must be a positive integer",
                    )
                })?;
                if epoch == 0 {
                    return Err(invalid(
                        section,
                        "revocation-authority",
                        "authority epoch must be greater than zero",
                    ));
                }
                (epoch, public_key)
            }
            None => (1, entry),
        };
        let public_key =
            parse_hex_32(section, "revocation-authority", public_key)?;
        if by_epoch.insert(epoch, public_key).is_some() {
            return Err(invalid(
                section,
                "revocation-authority",
                "duplicate authority epoch",
            ));
        }
        if by_epoch.len() > MAX_AUTHORITIES {
            return Err(invalid(
                section,
                "revocation-authority",
                "at most 8 authority keys are supported",
            ));
        }
    }
    Ok(by_epoch
        .into_iter()
        .map(|(epoch, public_key)| RevocationAuthorityKey {
            epoch,
            public_key,
        })
        .collect())
}

fn parse_prefix(
    section: &str,
    key: &str,
    value: &str,
) -> Result<IpPrefix, ConfigError> {
    let Some((address, len)) = value.trim().split_once('/') else {
        return Err(invalid(
            section,
            key,
            "expected <ip>/<prefix>",
        ));
    };
    let address = address.parse::<IpAddr>().map_err(|_| {
        invalid(section, key, "invalid IP address")
    })?;
    let len = len.parse::<u8>().map_err(|_| {
        invalid(section, key, "invalid prefix length")
    })?;
    IpPrefix::new(address, len).map_err(|error| {
        invalid(section, key, error.to_string())
    })
}

fn validate_netmask(netmask: Ipv4Addr) -> Result<(), ConfigError> {
    let bits = u32::from(netmask);
    let inverted = !bits;
    if inverted & inverted.wrapping_add(1) != 0 {
        return Err(invalid(
            "interface",
            "netmask",
            "mask must contain contiguous high bits",
        ));
    }
    Ok(())
}

fn invalid(
    section: &str,
    key: &str,
    message: impl Into<String>,
) -> ConfigError {
    ConfigError::Invalid {
        section: section.to_string(),
        key: key.to_string(),
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "bincore-config-{name}-{}-{nonce}",
            std::process::id()
        ))
    }

    #[test]
    fn client_config_resolves_relative_secret_paths_and_lists() {
        let dir = temp_dir("client");
        fs::create_dir_all(&dir).unwrap();
        generate_secret_file(&dir.join("identity.key")).unwrap();
        generate_secret_file(&dir.join("network.key")).unwrap();
        let path = dir.join("client.conf");
        let control_section = if cfg!(windows) {
            "[control]\npipe = bincore-office\n\
             revocation-file = revocations.txt\n\
             revocation-state-file = state/revocations.txt\n\
             revocation-authority = 1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, 2:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
        } else {
            "[control]\nsocket = /run/bincore/bincore-office.sock\n\
             revocation-file = revocations.txt\n\
             revocation-state-file = state/revocations.txt\n\
             revocation-authority = 1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, 2:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
        };
        fs::write(
            &path,
            format!(
                "[bincore]\nformat = 1\n\
                 [interface]\nidentity-file = identity.key\n\
                 network-file = network.key\n\
                 virtual-ip = 10.144.0.2\n\
                 listen = 0.0.0.0:51820\n\
                 overlay-e2e = true\n\
                 rendezvous = 203.0.113.7:51820, 203.0.113.8:51820\n\
                 advertised = 192.168.1.2:51820, 192.168.2.2:51820\n\
                 upnp = true\n\
                 upnp-gateway = 192.168.1.1\n\
                 tcp-punch = true\n\
                 peers = 198.51.100.2:51820\n\
                 subnet-proxy = 192.168.9.3/24\n\
                 [proxy]\nexit-listen = 10.144.0.2:41000\n\
                 kcp-listen = 10.144.0.2:41001\n\
                 quic-listen = 10.144.0.2:41002\n\
                 quic-cert-file = certs/quic-cert.pem\n\
                 quic-key-file = certs/quic-key.pem\n\
                 exit-allow = 127.0.0.1:22, 192.168.9.10:3389\n\
                 [proxy.entry.1]\nlisten = 127.0.0.1:22022\n\
                 remote = 10.144.0.3:41000\n\
                 target = 127.0.0.1:22\nprotocol = kcp\n\
                 {control_section}\
                 [acl]\ndefault = deny\n\
                 [acl.rule.20]\naction = deny\nprotocol = tcp\nports = 22\n\
                 source = 10.144.0.0/24\n\
                 [acl.rule.3]\naction = allow\ndirection = outbound\nprotocol = tcp\n\
                 ports = 8000-8080\npeer = 11111111111111111111111111111111\n"
            ),
        )
        .unwrap();
        let config = load_client(&path).unwrap();
        assert_eq!(config.virtual_ip, Ipv4Addr::new(10, 144, 0, 2));
        assert_eq!(config.mode, FileNodeMode::Core);
        assert_eq!(config.listen.port(), 51820);
        assert_eq!(config.advertised_addrs.len(), 2);
        assert!(config.upnp);
        assert_eq!(config.upnp_gateway, Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(config.tcp_punch);
        assert_eq!(config.peers.len(), 1);
        assert_eq!(config.rendezvous.len(), 2);
        assert_eq!(
            config.revocation_file.as_deref(),
            Some(dir.join("revocations.txt").as_path())
        );
        assert_eq!(
            config.revocation_state_file.as_deref(),
            Some(dir.join("state/revocations.txt").as_path())
        );
        assert_eq!(config.revocation_authorities.len(), 2);
        assert_eq!(config.revocation_authorities[0].epoch, 1);
        assert_eq!(config.revocation_authorities[1].epoch, 2);
        assert_eq!(config.revocation_authorities[0].public_key, [0xaa; 32]);
        assert_eq!(config.revocation_authorities[1].public_key, [0xbb; 32]);
        assert_eq!(config.subnet_proxy.unwrap().addr(), Ipv4Addr::new(192, 168, 9, 0));
        assert_eq!(config.tun_name, "BinCore");
        assert!(config.overlay_e2e);
        let proxy_exit = config.proxy_exit.as_ref().unwrap();
        assert_eq!(proxy_exit.allowed_targets.len(), 2);
        assert_eq!(
            proxy_exit.listen.unwrap().port(),
            41_000
        );
        assert_eq!(
            proxy_exit.kcp_listen.unwrap().port(),
            41_001
        );
        assert_eq!(
            proxy_exit.quic_listen.unwrap().port(),
            41_002
        );
        assert_eq!(
            proxy_exit.quic_cert_file.as_deref(),
            Some(dir.join("certs/quic-cert.pem").as_path())
        );
        assert_eq!(
            proxy_exit.quic_key_file.as_deref(),
            Some(dir.join("certs/quic-key.pem").as_path())
        );
        assert_eq!(config.proxy_entries.len(), 1);
        assert_eq!(config.proxy_entries[0].listen.port(), 22022);
        assert_eq!(
            config.proxy_entries[0].protocol,
            ProxyProtocolFile::Kcp
        );
        #[cfg(windows)]
        assert_eq!(
            config.control_pipe.as_deref(),
            Some(r"\\.\pipe\bincore-office")
        );
        #[cfg(unix)]
        assert_eq!(
            config.control_pipe.as_deref(),
            Some("/run/bincore/bincore-office.sock")
        );
        assert_eq!(config.access_policy.default, AclAction::Deny);
        assert_eq!(config.access_policy.rules.len(), 2);
        assert_eq!(config.access_policy.rules[0].direction, Some(Direction::Outbound));
        assert_eq!(config.access_policy.rules[0].ports, Some(PortRange::new(8000, 8080).unwrap()));
        assert_eq!(config.access_policy.rules[0].peer, Some(NodeId([0x11; 16])));
        assert_eq!(config.access_policy.rules[1].ports, Some(PortRange::new(22, 22).unwrap()));
        assert_eq!(
            config.access_policy.rules[1].source,
            Some(
                PrefixV4::new(Ipv4Addr::new(10, 144, 0, 0), 24)
                    .unwrap()
                    .into()
            )
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn revocation_authority_epochs_are_explicit_and_unique() {
        let key_a = "aa".repeat(32);
        let key_b = "bb".repeat(32);
        let parsed = parse_revocation_authorities(&format!(
            "3:{key_a}, 4:{key_b}"
        ))
        .unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].epoch, 3);
        assert_eq!(parsed[1].epoch, 4);

        let legacy = parse_revocation_authorities(&key_a).unwrap();
        assert_eq!(legacy[0].epoch, 1);
        assert!(parse_revocation_authorities(&format!("0:{key_a}")).is_err());
        assert!(parse_revocation_authorities(&format!(
            "2:{key_a},2:{key_b}"
        ))
        .is_err());
        assert!(parse_revocation_authorities(&format!(
            "1:{key_a},"
        ))
        .is_err());
    }

    #[test]
    fn client_config_parses_l2_discovery_and_peer_quic_options() {
        let dir = temp_dir("advanced-client");
        fs::create_dir_all(&dir).unwrap();
        generate_secret_file(&dir.join("identity.key")).unwrap();
        generate_secret_file(&dir.join("network.key")).unwrap();
        let path = dir.join("client.conf");
        fs::write(
            &path,
            "[interface]\n\
             identity-file = identity.key\n\
             network-file = network.key\n\
             virtual-ip = 10.144.0.2\n\
             listen = 0.0.0.0:51820\n\
             l2-bridge = true\n\
             tap-device = tap-test\n\
             lan-discovery = false\n\
             peer-exchange = false\n\
             peer-quic-listen = 0.0.0.0:51821\n\
             peer-quic-cert-file = certs/peer-cert.pem\n\
             peer-quic-key-file = certs/peer-key.pem\n\
             peer-quic-ca-file = certs/peer-ca.pem\n\
             peer-quic-server-name = peer.test\n\
             peer-quic-peers = 203.0.113.20:51820=203.0.113.20:51821\n",
        )
        .unwrap();

        let config = load_client(&path).unwrap();
        assert!(config.l2_bridge);
        assert_eq!(config.tap_device.as_deref(), Some("tap-test"));
        assert!(!config.lan_discovery);
        assert!(!config.peer_exchange);
        assert_eq!(
            config.peer_quic_listen,
            Some("0.0.0.0:51821".parse().unwrap())
        );
        assert_eq!(
            config.peer_quic_cert_file.as_deref(),
            Some(dir.join("certs/peer-cert.pem").as_path())
        );
        assert_eq!(
            config.peer_quic_key_file.as_deref(),
            Some(dir.join("certs/peer-key.pem").as_path())
        );
        assert_eq!(
            config.peer_quic_ca_file.as_deref(),
            Some(dir.join("certs/peer-ca.pem").as_path())
        );
        assert_eq!(config.peer_quic_server_name, "peer.test");
        assert_eq!(
            config.peer_quic_peers,
            vec![(
                "203.0.113.20:51820".parse().unwrap(),
                "203.0.113.20:51821".parse().unwrap(),
            )]
        );

        fs::write(
            &path,
            "[interface]\n\
             identity-file = identity.key\n\
             network-file = network.key\n\
             virtual-ip = 10.144.0.2\n\
             listen = 0.0.0.0:51820\n\
             l2-bridge = true\n",
        )
        .unwrap();
        assert!(matches!(
            load_client(&path),
            Err(ConfigError::Missing { key, .. }) if key == "tap-device"
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn peer_quic_config_validates_listener_identity_and_peer_trust() {
        let dir = temp_dir("peer-quic-config");
        fs::create_dir_all(&dir).unwrap();
        generate_secret_file(&dir.join("identity.key")).unwrap();
        generate_secret_file(&dir.join("network.key")).unwrap();
        let path = dir.join("client.conf");
        let base = "[interface]\n\
                    identity-file = identity.key\n\
                    network-file = network.key\n\
                    virtual-ip = 10.144.0.2\n\
                    listen = 0.0.0.0:51820\n";

        fs::write(
            &path,
            format!("{base}peer-quic-listen = 0.0.0.0:51821\n"),
        )
        .unwrap();
        assert!(matches!(
            load_client(&path),
            Err(ConfigError::Missing { .. })
        ));

        fs::write(
            &path,
            format!(
                "{base}peer-quic-peers = 203.0.113.20:51820=203.0.113.20:51821\n"
            ),
        )
        .unwrap();
        assert!(matches!(
            load_client(&path),
            Err(ConfigError::Invalid { key, .. }) if key == "peer-quic-ca-file"
        ));

        fs::write(
            &path,
            format!(
                "{base}peer-quic-listen = 0.0.0.0:51821\n\
                 peer-quic-cert-file = certs/peer-cert.pem\n\
                 peer-quic-key-file = certs/peer-key.pem\n\
                 peer-quic-ca-file = certs/peer-ca.pem\n\
                 peer-exchange = true\n"
            ),
        )
        .unwrap();
        assert!(load_client(&path).is_ok());

        fs::write(
            &path,
            format!(
                "{base}peer-quic-listen = 0.0.0.0:51821\n\
                 peer-quic-cert-file = certs/peer-cert.pem\n\
                 peer-quic-key-file = certs/peer-key.pem\n\
                 peer-quic-ca-file = certs/peer-ca.pem\n\
                 peer-exchange = false\n\
                 lan-discovery = false\n"
            ),
        )
        .unwrap();
        assert!(matches!(
            load_client(&path),
            Err(ConfigError::Invalid { key, .. }) if key == "peer-quic-ca-file"
        ));

        fs::write(
            &path,
            format!(
                "{base}p2p = false\n\
                 rendezvous = 203.0.113.7:51820\n\
                 peer-quic-listen = 0.0.0.0:51821\n\
                 peer-quic-cert-file = certs/peer-cert.pem\n\
                 peer-quic-key-file = certs/peer-key.pem\n\
                 peer-quic-ca-file = certs/peer-ca.pem\n"
            ),
        )
        .unwrap();
        assert!(matches!(
            load_client(&path),
            Err(ConfigError::Invalid { key, .. }) if key == "peer-quic-ca-file"
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rendezvous_list_validates_bounds_duplicates_and_legacy_single_value() {
        let dir = temp_dir("rendezvous-list");
        fs::create_dir_all(&dir).unwrap();
        generate_secret_file(&dir.join("identity.key")).unwrap();
        generate_secret_file(&dir.join("network.key")).unwrap();
        let path = dir.join("client.conf");
        let base = "[interface]\nidentity-file = identity.key\n\
                    network-file = network.key\n\
                    virtual-ip = 10.144.0.2\nlisten = 0.0.0.0:51820\n";

        fs::write(
            &path,
            format!("{base}rendezvous = 203.0.113.7:51820\n"),
        )
        .unwrap();
        let single = load_client(&path).unwrap();
        assert_eq!(
            single.rendezvous,
            vec!["203.0.113.7:51820".parse().unwrap()]
        );

        let thirty_two = (1..=32)
            .map(|index| format!("203.0.113.{index}:51820"))
            .collect::<Vec<_>>()
            .join(", ");
        fs::write(&path, format!("{base}rendezvous = {thirty_two}\n")).unwrap();
        assert_eq!(load_client(&path).unwrap().rendezvous.len(), 32);

        let thirty_three = (1..=33)
            .map(|index| format!("203.0.113.{index}:51820"))
            .collect::<Vec<_>>()
            .join(", ");
        fs::write(&path, format!("{base}rendezvous = {thirty_three}\n")).unwrap();
        assert!(matches!(
            load_client(&path),
            Err(ConfigError::Invalid { .. })
        ));
        fs::write(
            &path,
            "[interface]\nmode = service\nidentity-file = identity.key\n\
             network-file = network.key\nvirtual-ip = 10.144.0.9\n\
             listen = 0.0.0.0:51820\ntcp-punch = true\n",
        )
        .unwrap();
        assert!(matches!(
            load_client(&path),
            Err(ConfigError::Invalid { .. })
        ));

        fs::write(
            &path,
            format!(
                "{base}rendezvous = 203.0.113.7:51820, 203.0.113.7:51820\n"
            ),
        )
        .unwrap();
        assert!(matches!(
            load_client(&path),
            Err(ConfigError::Invalid { .. })
        ));

        for value in [
            "203.0.113.7:51820,",
            ",203.0.113.7:51820",
            "203.0.113.7:51820,,203.0.113.8:51820",
            "203.0.113.7:51820 203.0.113.8:51820",
        ] {
            fs::write(&path, format!("{base}rendezvous = {value}\n")).unwrap();
            assert!(
                matches!(load_client(&path), Err(ConfigError::Invalid { .. })),
                "unexpectedly accepted {value:?}"
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn control_pipe_rejects_remote_and_foreign_names() {
        assert_eq!(
            normalize_control_pipe(r"\\.\pipe\bincore-test").unwrap(),
            r"\\.\pipe\bincore-test"
        );
        for value in [
            "",
            "other-test",
            r"\\server\pipe\bincore-test",
            r"\\.\pipe\bincore-../test",
            r"\\.\pipe\bincore-test\\child",
        ] {
            assert!(normalize_control_pipe(value).is_err(), "{value}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_control_socket_requires_private_namespace_and_path() {
        assert_eq!(
            normalize_control_socket("/run/bincore/bincore-relay.sock").unwrap(),
            "/run/bincore/bincore-relay.sock"
        );
        for value in [
            "",
            "bincore-relay.sock",
            "/run/bincore/bincored.sock",
            "/run/bincore/other.sock",
            "/run/bincore/../bincore-relay.sock",
        ] {
            assert!(normalize_control_socket(value).is_err(), "{value}");
        }
    }

    #[test]
    fn acl_rejects_invalid_fields_and_duplicate_rule_numbers() {
        let dir = temp_dir("acl-invalid");
        fs::create_dir_all(&dir).unwrap();
        generate_secret_file(&dir.join("identity.key")).unwrap();
        generate_secret_file(&dir.join("network.key")).unwrap();
        let path = dir.join("client.conf");
        let base = "[interface]\nidentity-file = identity.key\n\
                    network-file = network.key\n\
                    virtual-ip = 10.144.0.2\nlisten = 0.0.0.0:51820\n";
        fs::write(
            &path,
            format!(
                "{base}[acl.rule.1]\naction = block\n"
            ),
        )
        .unwrap();
        assert!(matches!(load_client(&path), Err(ConfigError::Invalid { .. })));
        fs::write(
            &path,
            format!(
                "{base}[acl.rule.01]\naction = allow\n\
                 [acl.rule.1]\naction = deny\n"
            ),
        )
        .unwrap();
        assert!(matches!(load_client(&path), Err(ConfigError::Invalid { .. })));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn server_config_reads_control_endpoint() {
        let dir = temp_dir("server-control");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("server.conf");
        let control_section = if cfg!(windows) {
            "[control]\npipe = bincore-relay\n"
        } else {
            "[control]\nsocket = /run/bincore/bincore-relay.sock\n"
        };
        fs::write(
            &path,
            format!("[server]\nlisten = 127.0.0.1:51820\n{control_section}"),
        )
        .unwrap();
        let config = load_server(&path).unwrap();
        #[cfg(windows)]
        assert_eq!(
            config.control_pipe.as_deref(),
            Some(r"\\.\pipe\bincore-relay")
        );
        #[cfg(unix)]
        assert_eq!(
            config.control_pipe.as_deref(),
            Some("/run/bincore/bincore-relay.sock")
        );
        assert_eq!(config.max_records, 10_000);
        assert_eq!(config.max_records_per_ip, 128);

        fs::write(
            &path,
            "[server]\nlisten = 127.0.0.1:51820\nmax-records = 0\n",
        )
        .unwrap();
        assert!(matches!(
            load_server(&path),
            Err(ConfigError::Invalid { .. })
        ));
        fs::write(
            &path,
            "[server]\nlisten = 127.0.0.1:51820\nmax-records-per-ip = 0\n",
        )
        .unwrap();
        assert!(matches!(
            load_server(&path),
            Err(ConfigError::Invalid { .. })
        ));
        fs::write(
            &path,
            "[server]\nlisten = 0.0.0.0:51820\n\
             ws-listen = 127.0.0.1:8080\nws-path = /edge/bincore\n",
        )
        .unwrap();
        let proxy_ws = load_server(&path).unwrap();
        assert_eq!(
            proxy_ws.ws_listen,
            Some("127.0.0.1:8080".parse().unwrap())
        );
        assert_eq!(proxy_ws.ws_path, "/edge/bincore");
        fs::write(
            &path,
            "[server]\nlisten = 0.0.0.0:51820\n\
             ws-listen = 203.0.113.10:8080\n",
        )
        .unwrap();
        assert!(matches!(
            load_server(&path),
            Err(ConfigError::Invalid { .. })
        ));
        fs::write(
            &path,
            "[server]\nlisten = 0.0.0.0:51820\n\
             ws-listen = 192.168.10.2:8080\n" ,
        )
        .unwrap();
        assert!(load_server(&path).is_ok());
        fs::write(
            &path,
            "[server]\nlisten = 0.0.0.0:51820\nws-path = /bincore\n",
        )
        .unwrap();
        assert!(matches!(
            load_server(&path),
            Err(ConfigError::Invalid { .. })
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn server_config_reads_revocation_trust_and_state_paths() {
        let dir = temp_dir("server-revocation");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("server.conf");
        let key_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let key_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        fs::write(
            &path,
            format!(
                "[server]\nlisten = 127.0.0.1:51820\n\
                 revocation-authority = 1:{key_a}, 2:{key_b}\n\
                 revocation-file = revocations.txt\n\
                 revocation-state-file = state/revocations.state\n"
            ),
        )
        .unwrap();
        let config = load_server(&path).unwrap();
        assert_eq!(config.revocation_authorities.len(), 2);
        assert_eq!(config.revocation_authorities[0].epoch, 1);
        assert_eq!(config.revocation_authorities[0].public_key, [0xaa; 32]);
        assert_eq!(config.revocation_authorities[1].epoch, 2);
        assert_eq!(config.revocation_authorities[1].public_key, [0xbb; 32]);
        assert_eq!(
            config.revocation_file.as_deref(),
            Some(dir.join("revocations.txt").as_path())
        );
        assert_eq!(
            config.revocation_state_file.as_deref(),
            Some(dir.join("state/revocations.state").as_path())
        );

        fs::write(
            &path,
            format!(
                "[server]\nlisten = 127.0.0.1:51820\n\
                 revocation-authority = 1:{key_a}\n"
            ),
        )
        .unwrap();
        assert!(load_server(&path).is_ok());

        for invalid_line in [
            "revocation-file = revocations.txt\n",
            "revocation-state-file = revocations.state\n",
        ] {
            fs::write(
                &path,
                format!(
                    "[server]\nlisten = 127.0.0.1:51820\n{invalid_line}"
                ),
            )
            .unwrap();
            assert!(matches!(
                load_server(&path),
                Err(ConfigError::Invalid { .. })
            ));
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn service_mode_rejects_outbound_and_subnet_features() {
        let dir = temp_dir("service-mode");
        fs::create_dir_all(&dir).unwrap();
        generate_secret_file(&dir.join("identity.key")).unwrap();
        generate_secret_file(&dir.join("network.key")).unwrap();
        let path = dir.join("service.conf");
        fs::write(
            &path,
            "[interface]\nmode = service\nidentity-file = identity.key\n\
             network-file = network.key\nvirtual-ip = 10.144.0.9\n\
             listen = 0.0.0.0:51820\nsubnet-proxy = 192.168.1.0/24\n",
        )
        .unwrap();
        assert!(matches!(
            load_client(&path),
            Err(ConfigError::Invalid { .. })
        ));
        fs::write(
            &path,
            "[interface]\nmode = service\nidentity-file = identity.key\n\
             network-file = network.key\nvirtual-ip = 10.144.0.9\n\
             listen = 0.0.0.0:51820\n\
             [proxy.entry.1]\nlisten = 127.0.0.1:9000\n\
             remote = 10.144.0.1:41000\ntarget = 127.0.0.1:22\n",
        )
        .unwrap();
        assert!(matches!(
            load_client(&path),
            Err(ConfigError::Invalid { .. })
        ));

        fs::write(
            &path,
            "[interface]\nidentity-file = identity.key\n\
             network-file = network.key\nvirtual-ip = 10.144.0.9\n\
             listen = 0.0.0.0:51820\noverlay-e2e = perhaps\n",
        )
        .unwrap();
        assert!(matches!(
            load_client(&path),
            Err(ConfigError::Invalid { .. })
        ));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn proxy_entry_lists_and_port_ranges_expand_with_bounds() {
        let dir = temp_dir("proxy-ranges");
        fs::create_dir_all(&dir).unwrap();
        generate_secret_file(&dir.join("identity.key")).unwrap();
        generate_secret_file(&dir.join("network.key")).unwrap();
        let path = dir.join("client.conf");
        let base = "[interface]\nidentity-file = identity.key\n\
                    network-file = network.key\nvirtual-ip = 10.144.0.9\n\
                    listen = 0.0.0.0:51820\n";
        fs::write(
            &path,
            format!(
                "{base}[proxy.entry.1]\n\
                 listen = 127.0.0.1:2200-2202, [::1]:2300\n\
                 remote = 10.144.0.3:41000\ntarget = 127.0.0.1:22\n\
                 [proxy.entry.2]\nlisten = 127.0.0.1:2400\n\
                 remote = 10.144.0.3:41000\ntarget = 127.0.0.1:80\n"
            ),
        )
        .unwrap();
        let config = load_client(&path).unwrap();
        let listeners: HashSet<SocketAddr> = config
            .proxy_entries
            .iter()
            .map(|entry| entry.listen)
            .collect();
        assert_eq!(config.proxy_entries.len(), 5);
        for port in 2200..=2202 {
            assert!(listeners.contains(
                &format!("127.0.0.1:{port}").parse().unwrap()
            ));
        }
        assert!(listeners.contains(&"[::1]:2300".parse().unwrap()));
        assert!(listeners.contains(&"127.0.0.1:2400".parse().unwrap()));

        for invalid in [
            "127.0.0.1:2300-2200",
            "127.0.0.1:0-2",
            "127.0.0.1:1000-1257",
            "127.0.0.1:not-a-port",
        ] {
            fs::write(
                &path,
                format!(
                    "{base}[proxy.entry.1]\nlisten = {invalid}\n\
                     remote = 10.144.0.3:41000\ntarget = 127.0.0.1:22\n"
                ),
            )
            .unwrap();
            assert!(
                matches!(load_client(&path), Err(ConfigError::Invalid { .. })),
                "{invalid}"
            );
        }

        fs::write(
            &path,
            format!(
                "{base}[proxy.entry.1]\nlisten = 127.0.0.1:2200-2201\n\
                 remote = 10.144.0.3:41000\ntarget = 127.0.0.1:22\n\
                 [proxy.entry.2]\nlisten = 127.0.0.1:2201\n\
                 remote = 10.144.0.4:41000\ntarget = 127.0.0.1:22\n"
            ),
        )
        .unwrap();
        assert!(matches!(
            load_client(&path),
            Err(ConfigError::Invalid { .. })
        ));

        let mut many = base.to_string();
        for section in 1..=5 {
            let start = 10_000 + section * 300;
            many.push_str(&format!(
                "[proxy.entry.{section}]\nlisten = 127.0.0.1:{}-{}\n\
                 remote = 10.144.0.3:41000\ntarget = 127.0.0.1:22\n",
                start,
                start + 204
            ));
        }
        fs::write(&path, many).unwrap();
        assert!(matches!(
            load_client(&path),
            Err(ConfigError::Invalid { .. })
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn proxy_transport_selection_and_exit_ports_are_validated() {
        let dir = temp_dir("proxy-protocols");
        fs::create_dir_all(&dir).unwrap();
        generate_secret_file(&dir.join("identity.key")).unwrap();
        generate_secret_file(&dir.join("network.key")).unwrap();
        let path = dir.join("client.conf");
        let base = "[interface]\nidentity-file = identity.key\n\
                    network-file = network.key\nvirtual-ip = 10.144.0.9\n\
                    listen = 0.0.0.0:51820\n";
        fs::write(
            &path,
            format!(
                "{base}[proxy]\nexit-listen = 10.144.0.9:41000\n\
                 kcp-listen = 10.144.0.9:41001\n\
                 quic-listen = 10.144.0.9:41002\n\
                 quic-cert-file = cert.pem\n\
                 quic-key-file = key.pem\n\
                 exit-allow = 127.0.0.1:22\n\
                 [proxy.entry.kcp]\nlisten = 127.0.0.1:22001\n\
                 remote = 10.144.0.3:41001\ntarget = 127.0.0.1:22\n\
                 protocol = KCP\n\
                 [proxy.entry.quic]\nlisten = 127.0.0.1:22002\n\
                 remote = 10.144.0.3:41002\ntarget = 127.0.0.1:22\n\
                 protocol = quic\n\
                 quic-server-pin = 1111111111111111111111111111111111111111111111111111111111111111\n\
                 quic-server-name = quic.bincore.test\n\
                 [proxy.entry.default]\nlisten = 127.0.0.1:22003\n\
                 remote = 10.144.0.3:41000\ntarget = 127.0.0.1:22\n"
            ),
        )
        .unwrap();
        let config = load_client(&path).unwrap();
        let exit = config.proxy_exit.unwrap();
        assert_eq!(exit.listen.unwrap().port(), 41_000);
        assert_eq!(exit.kcp_listen.unwrap().port(), 41_001);
        assert_eq!(exit.quic_listen.unwrap().port(), 41_002);
        let protocols: BTreeMap<_, _> = config
            .proxy_entries
            .iter()
            .map(|entry| (entry.listen.port(), entry.protocol))
            .collect();
        assert_eq!(protocols[&22_001], ProxyProtocolFile::Kcp);
        assert_eq!(protocols[&22_002], ProxyProtocolFile::Quic);
        assert_eq!(protocols[&22_003], ProxyProtocolFile::Arq);
        let quic_entry = config
            .proxy_entries
            .iter()
            .find(|entry| entry.listen.port() == 22_002)
            .unwrap();
        assert_eq!(quic_entry.quic_server_pin, Some([0x11; 32]));
        assert_eq!(
            quic_entry.quic_server_name.as_deref(),
            Some("quic.bincore.test")
        );

        fs::write(
            &path,
            format!(
                "{base}[proxy]\nexit-listen = 10.144.0.9:41000\n\
                 kcp-listen = 10.144.0.9:41000\n\
                 exit-allow = 127.0.0.1:22\n"
            ),
        )
        .unwrap();
        assert!(matches!(
            load_client(&path),
            Err(ConfigError::Invalid { .. })
        ));

        fs::write(
            &path,
            format!(
                "{base}[proxy.entry.1]\nlisten = 127.0.0.1:22001\n\
                 remote = 10.144.0.3:41001\ntarget = 127.0.0.1:22\n\
                 protocol = unknown\n"
            ),
        )
        .unwrap();
        assert!(matches!(
            load_client(&path),
            Err(ConfigError::Invalid { .. })
        ));

        fs::write(
            &path,
            format!(
                "{base}[proxy]\nquic-listen = 10.144.0.9:41002\n"
            ),
        )
        .unwrap();
        assert!(matches!(
            load_client(&path),
            Err(ConfigError::Missing { .. })
        ));

        fs::write(
            &path,
            format!(
                "{base}[proxy.entry.1]\nlisten = 127.0.0.1:22001\n\
                 remote = 10.144.0.3:41001\ntarget = 127.0.0.1:22\n\
                 protocol = quic\n"
            ),
        )
        .unwrap();
        assert!(matches!(
            load_client(&path),
            Err(ConfigError::Invalid { .. })
        ));

        fs::write(
            &path,
            format!(
                "{base}[proxy.entry.1]\nlisten = 127.0.0.1:22001\n\
                 remote = 10.144.0.3:41001\ntarget = 127.0.0.1:22\n\
                 protocol = kcp\n\
                 quic-ca-file = ca.pem\n"
            ),
        )
        .unwrap();
        assert!(matches!(
            load_client(&path),
            Err(ConfigError::Invalid { .. })
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn secret_files_are_never_overwritten_and_server_rejects_zero_ttl() {
        let dir = temp_dir("secrets");
        fs::create_dir_all(&dir).unwrap();
        let key = dir.join("key");
        generate_secret_file(&key).unwrap();
        assert!(matches!(
            generate_secret_file(&key),
            Err(ConfigError::SecretAlreadyExists(_))
        ));
        assert_ne!(*read_secret(&key).unwrap(), [0u8; 32]);
        let path = dir.join("server.conf");
        fs::write(
            &path,
            "[server]\nlisten = 127.0.0.1:51820\nmax-ttl-secs = 0\n",
        )
        .unwrap();
        assert!(matches!(
            load_server(&path),
            Err(ConfigError::Invalid { .. })
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn client_network_key_rotation_requires_stable_id_and_distinct_keys() {
        let dir = temp_dir("network-rotation");
        fs::create_dir_all(&dir).unwrap();
        generate_secret_file(&dir.join("identity.key")).unwrap();
        generate_secret_file(&dir.join("current.key")).unwrap();
        generate_secret_file(&dir.join("previous.key")).unwrap();
        let path = dir.join("client.conf");
        let base = "[interface]\nidentity-file = identity.key\n\
                    network-file = current.key\n\
                    virtual-ip = 10.144.0.2\n\
                    listen = 0.0.0.0:51820\n";

        fs::write(
            &path,
            format!(
                "{base}previous-network-file = previous.key\n\
                 network-id = {}\n",
                "12".repeat(16)
            ),
        )
        .unwrap();
        let config = load_client(&path).unwrap();
        assert!(config.previous_network_key.is_some());
        assert_ne!(
            **config.previous_network_key.as_ref().unwrap(),
            *config.network_key
        );
        assert_eq!(config.network_id, Some([0x12; 16]));

        fs::write(
            &path,
            format!("{base}previous-network-file = previous.key\n"),
        )
        .unwrap();
        assert!(matches!(
            load_client(&path),
            Err(ConfigError::Invalid { .. })
        ));

        fs::write(
            &path,
            format!(
                "{base}network-id = {}\n",
                "12".repeat(16)
            ),
        )
        .unwrap();
        assert_eq!(
            load_client(&path).unwrap().network_id,
            Some([0x12; 16])
        );

        fs::write(
            &path,
            format!(
                "{base}previous-network-file = current.key\n\
                 network-id = {}\n",
                "12".repeat(16)
            ),
        )
        .unwrap();
        assert!(matches!(
            load_client(&path),
            Err(ConfigError::Invalid { .. })
        ));

        fs::write(
            &path,
            format!("{base}network-id = not-hex\n"),
        )
        .unwrap();
        assert!(matches!(
            load_client(&path),
            Err(ConfigError::Invalid { .. })
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn client_wss_and_region_settings_are_strictly_validated() {
        let dir = temp_dir("client-wss-region");
        fs::create_dir_all(&dir).unwrap();
        generate_secret_file(&dir.join("identity.key")).unwrap();
        generate_secret_file(&dir.join("network.key")).unwrap();
        let path = dir.join("client.conf");
        let base = "[interface]\nidentity-file = identity.key\n\
                    network-file = network.key\n\
                    virtual-ip = 10.144.0.2\n\
                    listen = 0.0.0.0:51820\n";
        fs::write(
            &path,
            format!(
                "{base}wss-relay = 203.0.113.20:443\n\
                 wss-path = /relay/bincore\n\
                 wss-server-name = edge.example.test\n\
                 wss-server-pin = {}\n\
                 rendezvous-regions = 203.0.113.20:443=cn-east\n\
                 rendezvous-preferred-regions = cn-east\n",
                "ab".repeat(32)
            ),
        )
        .unwrap();
        let config = load_client(&path).unwrap();
        assert_eq!(config.wss_relay.len(), 1);
        assert_eq!(config.wss_path, "/relay/bincore");
        assert_eq!(
            config.wss_server_name.as_deref(),
            Some("edge.example.test")
        );
        assert_eq!(
            config.rendezvous_regions,
            vec![(
                "203.0.113.20:443".parse().unwrap(),
                "cn-east".to_string()
            )]
        );
        assert_eq!(config.preferred_regions, vec!["cn-east"]);

        for invalid in [
            "wss-path = relay\n".to_string(),
            "wss-ca-file = ca.pem\n".to_string(),
            "rendezvous-regions = 203.0.113.99:443=cn-east\n"
                .to_string(),
            "rendezvous-preferred-regions = bad region\n".to_string(),
        ] {
            fs::write(&path, format!("{base}{invalid}")).unwrap();
            assert!(matches!(
                load_client(&path),
                Err(ConfigError::Invalid { .. })
            ));
        }
        fs::write(
            &path,
            format!(
                "{base}wss-relay = 203.0.113.20:443\n\
                 wss-ca-file = ca.pem\nwss-server-pin = {}\n",
                "cd".repeat(32)
            ),
        )
        .unwrap();
        assert!(matches!(
            load_client(&path),
            Err(ConfigError::Invalid { .. })
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn client_and_server_poll_settings_require_tls_identity_and_safe_paths() {
        let dir = temp_dir("poll-settings");
        fs::create_dir_all(&dir).unwrap();
        generate_secret_file(&dir.join("identity.key")).unwrap();
        generate_secret_file(&dir.join("network.key")).unwrap();
        let path = dir.join("poll.conf");
        let client_base = "[interface]\nidentity-file = identity.key\n\
                           network-file = network.key\n\
                           virtual-ip = 10.144.0.2\n\
                           listen = 0.0.0.0:51820\n";
        fs::write(
            &path,
            format!(
                "{client_base}rendezvous = 203.0.113.20:51820\n\
                 poll-relay = 203.0.113.20:443,203.0.113.21:443\n\
                 poll-path = /edge/bincore\n\
                 poll-server-name = edge.example.test\n\
                 poll-server-pin = {}\n",
                "ab".repeat(32)
            ),
        )
        .unwrap();
        let client = load_client(&path).unwrap();
        assert_eq!(client.poll_relay.len(), 2);
        assert_eq!(client.poll_path, "/edge/bincore");
        assert_eq!(
            client.poll_server_name.as_deref(),
            Some("edge.example.test")
        );
        assert_eq!(client.poll_server_pin, Some([0xab; 32]));

        for invalid in [
            format!("{client_base}poll-path = /bincore\n"),
            format!(
                "{client_base}poll-relay = 203.0.113.20:443\n\
                 poll-path = relative\n"
            ),
            format!(
                "{client_base}poll-relay = 203.0.113.20:443,203.0.113.20:443\n"
            ),
            format!(
                "{client_base}poll-relay = 203.0.113.20:443\n\
                 poll-ca-file = ca.pem\npoll-server-pin = {}\n",
                "cd".repeat(32)
            ),
        ] {
            fs::write(&path, invalid).unwrap();
            assert!(matches!(
                load_client(&path),
                Err(ConfigError::Invalid { .. })
            ));
        }

        let server_base =
            "[server]\nlisten = 0.0.0.0:51820\n";
        fs::write(
            &path,
            format!(
                "{server_base}poll-listen = 0.0.0.0:443\n\
                 poll-cert-file = cert.pem\n\
                 poll-key-file = key.pem\n\
                 poll-path = /edge/bincore\n"
            ),
        )
        .unwrap();
        let server = load_server(&path).unwrap();
        assert_eq!(server.poll_listen.unwrap().port(), 443);
        assert_eq!(server.poll_path, "/edge/bincore");

        for invalid in [
            format!(
                "{server_base}poll-listen = 0.0.0.0:443\n\
                 poll-cert-file = cert.pem\n"
            ),
            format!("{server_base}poll-path = /edge/bincore\n"),
            format!(
                "{server_base}poll-listen = 0.0.0.0:443\n\
                 poll-cert-file = cert.pem\n\
                 poll-key-file = key.pem\n\
                 poll-path = relative\n"
            ),
            format!(
                "{server_base}ws-listen = 127.0.0.1:8080\n\
                 poll-listen = 127.0.0.1:8080\n\
                 poll-cert-file = cert.pem\n\
                 poll-key-file = key.pem\n"
            ),
        ] {
            fs::write(&path, invalid).unwrap();
            assert!(
                load_server(&path).is_err(),
                "invalid polling config was accepted"
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn client_and_server_h2_h3_settings_require_safe_trust_and_bindings() {
        let dir = temp_dir("h2-h3-settings");
        fs::create_dir_all(&dir).unwrap();
        generate_secret_file(&dir.join("identity.key")).unwrap();
        generate_secret_file(&dir.join("network.key")).unwrap();
        let path = dir.join("relay.conf");
        let client_base = "[interface]\nidentity-file = identity.key\n\
                           network-file = network.key\n\
                           virtual-ip = 10.144.0.2\n\
                           listen = 0.0.0.0:51820\n\
                           p2p = false\n";

        let h2_pin = "ab".repeat(32);
        fs::write(
            &path,
            format!(
                "{client_base}h2-relay = 203.0.113.20:443,203.0.113.21:443\n\
                 h2-path = /edge/h2\n\
                 h2-server-name = h2.example.test\n\
                 h2-server-pin = {h2_pin}\n"
            ),
        )
        .unwrap();
        let client = load_client(&path).unwrap();
        assert!(!client.p2p);
        assert_eq!(client.h2_relay.len(), 2);
        assert_eq!(client.h2_path, "/edge/h2");
        assert_eq!(
            client.h2_server_name.as_deref(),
            Some("h2.example.test")
        );
        assert_eq!(client.h2_server_pin, Some([0xab; 32]));

        let h3_pin = "cd".repeat(32);
        fs::write(
            &path,
            format!(
                "{client_base}h3-relay = 203.0.113.30:443,203.0.113.31:443\n\
                 h3-path = /edge/h3\n\
                 h3-server-name = h3.example.test\n\
                 h3-server-pin = {h3_pin}\n"
            ),
        )
        .unwrap();
        let client = load_client(&path).unwrap();
        assert!(!client.p2p);
        assert_eq!(client.h3_relay.len(), 2);
        assert_eq!(client.h3_path, "/edge/h3");
        assert_eq!(
            client.h3_server_name.as_deref(),
            Some("h3.example.test")
        );
        assert_eq!(client.h3_server_pin, Some([0xcd; 32]));

        let invalid_clients = [
            format!("{client_base}h2-path = /edge/h2\n"),
            format!(
                "{client_base}h2-relay = 203.0.113.20:443,203.0.113.20:443\n"
            ),
            format!(
                "{client_base}h2-relay = 203.0.113.20:443\n\
                 h2-path = relative\n"
            ),
            format!(
                "{client_base}h2-relay = 203.0.113.20:443\n\
                 h2-ca-file = ca.pem\nh2-server-pin = {h2_pin}\n"
            ),
            format!("{client_base}h3-path = /edge/h3\n"),
            format!(
                "{client_base}h3-relay = 203.0.113.30:443,203.0.113.30:443\n"
            ),
            format!(
                "{client_base}h3-relay = 203.0.113.30:443\n\
                 h3-path = relative\n"
            ),
            format!(
                "{client_base}h3-relay = 203.0.113.30:443\n\
                 h3-ca-file = ca.pem\nh3-server-pin = {h3_pin}\n"
            ),
        ];
        for invalid in invalid_clients {
            fs::write(&path, invalid).unwrap();
            assert!(matches!(
                load_client(&path),
                Err(ConfigError::Invalid { .. })
            ));
        }

        let server_base = "[server]\nlisten = 0.0.0.0:51820\n";
        fs::write(
            &path,
            format!(
                "{server_base}h3-listen = 0.0.0.0:443\n\
                 h3-cert-file = cert.pem\n\
                 h3-key-file = key.pem\n\
                 h3-path = /edge/h3\n"
            ),
        )
        .unwrap();
        let server = load_server(&path).unwrap();
        assert_eq!(server.h3_listen.unwrap().port(), 443);
        assert_eq!(server.h3_path, "/edge/h3");

        let invalid_servers = [
            format!(
                "{server_base}h3-listen = 0.0.0.0:443\n\
                 h3-cert-file = cert.pem\n"
            ),
            format!(
                "{server_base}h3-cert-file = cert.pem\nh3-key-file = key.pem\n"
            ),
            format!("{server_base}h3-path = /edge/h3\n"),
            format!(
                "{server_base}h3-listen = 0.0.0.0:443\n\
                 h3-cert-file = cert.pem\nh3-key-file = key.pem\n\
                 h3-path = relative\n"
            ),
            format!(
                "{server_base}h3-listen = 0.0.0.0:51820\n\
                 h3-cert-file = cert.pem\nh3-key-file = key.pem\n"
            ),
            format!(
                "{server_base}h3-listen = 127.0.0.1:51820\n\
                 h3-cert-file = cert.pem\nh3-key-file = key.pem\n"
            ),
        ];
        for invalid in invalid_servers {
            fs::write(&path, invalid).unwrap();
            assert!(load_server(&path).is_err());
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn server_wss_and_cluster_configuration_are_validated() {
        let dir = temp_dir("server-wss-cluster");
        fs::create_dir_all(&dir).unwrap();
        generate_secret_file(&dir.join("cluster.key")).unwrap();
        let path = dir.join("server.conf");
        fs::write(
            &path,
            "[server]\nlisten = 0.0.0.0:51820\n\
             wss-listen = 0.0.0.0:443\n\
             wss-cert-file = cert.pem\nwss-key-file = key.pem\n\
             wss-path = /bincore\n\
             state-file = state/registry.state\n\
             [cluster]\nlisten = 0.0.0.0:51900\n\
             peers = 203.0.113.31:51900, 203.0.113.32:51900\n\
             key-file = cluster.key\n\
             sync-interval-secs = 7\nbatch-records = 32\n",
        )
        .unwrap();
        let config = load_server(&path).unwrap();
        assert_eq!(config.wss_listen.unwrap().port(), 443);
        assert_eq!(config.wss_path, "/bincore");
        assert_eq!(
            config.state_file.as_deref(),
            Some(dir.join("state/registry.state").as_path())
        );
        let cluster = config.cluster.as_ref().unwrap();
        assert_eq!(cluster.listen.unwrap().port(), 51900);
        assert_eq!(cluster.peers.len(), 2);
        assert_eq!(cluster.sync_interval_secs, 7);
        assert_eq!(cluster.batch_records, 32);
        assert_eq!(cluster.key_file, dir.join("cluster.key"));

        fs::write(
            &path,
            "[server]\nlisten = 0.0.0.0:51820\n\
             [cluster]\nlisten = 0.0.0.0:51900\n",
        )
        .unwrap();
        assert!(matches!(
            load_server(&path),
            Err(ConfigError::Missing { .. })
        ));
        fs::write(
            &path,
            "[server]\nlisten = 0.0.0.0:51820\n\
             [cluster]\nlisten = 0.0.0.0:51900\n\
             key-file = cluster.key\nunknown = value\n",
        )
        .unwrap();
        assert!(matches!(
            load_server(&path),
            Err(ConfigError::Invalid { .. })
        ));
        fs::write(
            &path,
            "[server]\nlisten = 0.0.0.0:51820\n\
             wss-listen = 0.0.0.0:443\n\
             wss-cert-file = cert.pem\n",
        )
        .unwrap();
        assert!(matches!(
            load_server(&path),
            Err(ConfigError::Missing { .. })
        ));
        fs::write(
            &path,
            "[server]\nlisten = 0.0.0.0:51820\n\
             tls-listen = 0.0.0.0:8443\n\
             tls-cert-file = cert.pem\ntls-key-file = key.pem\n\
             wss-listen = 0.0.0.0:8443\n\
             wss-cert-file = cert.pem\nwss-key-file = key.pem\n\
             wss-path = /bincore\n",
        )
        .unwrap();
        let unified = load_server(&path).unwrap();
        assert_eq!(unified.tls_listen, unified.wss_listen);
        fs::write(
            &path,
            "[server]\nlisten = 0.0.0.0:51820\n\
             tls-listen = 0.0.0.0:8443\n\
             tls-cert-file = cert.pem\ntls-key-file = key.pem\n\
             wss-listen = 0.0.0.0:8443\n\
             wss-cert-file = cert.pem\nwss-key-file = other-key.pem\n",
        )
        .unwrap();
        assert!(matches!(
            load_server(&path),
            Err(ConfigError::Invalid { .. })
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn traffic_policy_defaults_respect_p2p_and_rate_bounds() {
        let dir = temp_dir("traffic-policy");
        fs::create_dir_all(&dir).unwrap();
        generate_secret_file(&dir.join("identity.key")).unwrap();
        generate_secret_file(&dir.join("network.key")).unwrap();
        let client_path = dir.join("client.conf");
        let base = "[bincore]\nformat = 1\n\
                    [interface]\nidentity-file = identity.key\n\
                    network-file = network.key\n\
                    virtual-ip = 10.144.0.2\n\
                    listen = 0.0.0.0:51820\n";
        fs::write(
            &client_path,
            format!("{base}rendezvous = 203.0.113.7:51820\n"),
        )
        .unwrap();
        let defaults = load_client(&client_path).unwrap();
        assert!(defaults.p2p);
        assert_eq!(defaults.relay_tx_rate_kbps, 0);
        assert_eq!(defaults.relay_rx_rate_kbps, 0);
        assert!(!defaults.multipath);
        assert_eq!(defaults.multipath_max_paths, 4);

        fs::write(
            &client_path,
            format!(
                "{base}rendezvous = 203.0.113.7:51820\n\
                 p2p = false\n\
                 relay-tx-rate-kbps = 8000\n\
                 relay-rx-rate-kbps = 4000\n\
                 multipath = true\n\
                 multipath-max-paths = 3\n"
            ),
        )
        .unwrap();
        let relay_only = load_client(&client_path).unwrap();
        assert!(!relay_only.p2p);
        assert_eq!(relay_only.relay_tx_rate_kbps, 8000);
        assert_eq!(relay_only.relay_rx_rate_kbps, 4000);
        assert!(relay_only.multipath);
        assert_eq!(relay_only.multipath_max_paths, 3);

        fs::write(
            &client_path,
            format!("{base}tls-relay = 203.0.113.8:443\np2p = false\n"),
        )
        .unwrap();
        assert!(load_client(&client_path).is_ok());

        for invalid in [
            format!("{base}p2p = false\n"),
            format!(
                "{base}rendezvous = 203.0.113.7:51820\np2p = false\n\
                 relay-tx-rate-kbps = 10000001\n"
            ),
            format!(
                "{base}rendezvous = 203.0.113.7:51820\n\
                 relay-rx-rate-kbps = 10000001\n"
            ),
            format!("{base}rendezvous = 203.0.113.7:51820\np2p = maybe\n"),
            format!(
                "{base}rendezvous = 203.0.113.7:51820\n\
                 multipath-max-paths = 1\n"
            ),
            format!(
                "{base}rendezvous = 203.0.113.7:51820\n\
                 overlay-e2e = true\nbroadcast = true\n"
            ),
        ] {
            fs::write(&client_path, invalid).unwrap();
            assert!(matches!(
                load_client(&client_path),
                Err(ConfigError::Invalid { .. })
            ));
        }

        let server_path = dir.join("server.conf");
        fs::write(
            &server_path,
            "[server]\nlisten = 0.0.0.0:51820\n",
        )
        .unwrap();
        let server = load_server(&server_path).unwrap();
        assert_eq!(server.relay_rate_limit_kbps, 0);
        assert_eq!(server.relay_rate_limit_per_node_kbps, 0);
        assert_eq!(server.relay_rate_limit_per_network_kbps, 0);
        assert!(!server.relay_queue);
        assert!(server.relay_policy_state_file.is_none());
        fs::write(
            &server_path,
            "[server]\nlisten = 0.0.0.0:51820\n\
             relay-rate-limit-kbps = 12000\n\
             relay-rate-limit-per-node-kbps = 600\n\
             relay-rate-limit-per-network-kbps = 9000\n\
             relay-queue = true\n\
             relay-policy-state-file = state/relay-policy.state\n",
        )
        .unwrap();
        let limited = load_server(&server_path).unwrap();
        assert_eq!(limited.relay_rate_limit_kbps, 12000);
        assert_eq!(limited.relay_rate_limit_per_node_kbps, 600);
        assert_eq!(limited.relay_rate_limit_per_network_kbps, 9000);
        assert!(limited.relay_queue);
        assert_eq!(
            limited.relay_policy_state_file.as_deref(),
            Some(dir.join("state/relay-policy.state").as_path())
        );
        fs::write(
            &server_path,
            "[server]\nlisten = 0.0.0.0:51820\n\
             relay-rate-limit-kbps = 10000001\n",
        )
        .unwrap();
        assert!(matches!(
            load_server(&server_path),
            Err(ConfigError::Invalid { .. })
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn oversized_secret_and_configuration_files_are_rejected() {
        let dir = temp_dir("oversized-inputs");
        fs::create_dir_all(&dir).unwrap();
        let secret_path = dir.join("oversized.key");
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .open(&secret_path)
            .unwrap()
            .write_all(&vec![b'a'; MAX_SECRET_FILE_BYTES + 1])
            .unwrap();
        assert!(matches!(
            read_secret(&secret_path),
            Err(ConfigError::InvalidSecret { .. })
        ));

        let config_path = dir.join("oversized.conf");
        fs::write(
            &config_path,
            vec![b'#'; MAX_CONFIG_FILE_BYTES + 1],
        )
        .unwrap();
        assert!(matches!(
            load_server(&config_path),
            Err(ConfigError::Io { .. })
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn generated_secret_file_is_owner_only_on_unix() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("secret-mode");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("secret.key");
        generate_secret_file(&path).unwrap();
        let metadata = fs::metadata(&path).unwrap();
        let mode = metadata.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let mut permissions = metadata.permissions();
        permissions.set_mode(0o640);
        fs::set_permissions(&path, permissions).unwrap();
        assert!(read_secret(&path).is_ok());

        let mut permissions = fs::metadata(&path).unwrap().permissions();
        permissions.set_mode(0o644);
        fs::set_permissions(&path, permissions).unwrap();
        assert!(matches!(
            read_secret(&path),
            Err(ConfigError::InsecureSecretPermissions { mode: 0o644, .. })
        ));
        assert!(matches!(
            validate_secret_file_permissions(&path),
            Err(ConfigError::InsecureSecretPermissions { mode: 0o644, .. })
        ));

        let mut permissions = fs::metadata(&path).unwrap().permissions();
        permissions.set_mode(0o660);
        fs::set_permissions(&path, permissions).unwrap();
        assert!(matches!(
            read_secret(&path),
            Err(ConfigError::InsecureSecretPermissions { mode: 0o660, .. })
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn wireguard_client_config_reads_standard_keys_and_multiple_prefixes() {
        let dir = temp_dir("wireguard-config");
        fs::create_dir_all(&dir).unwrap();
        generate_secret_file(&dir.join("identity.key")).unwrap();
        generate_secret_file(&dir.join("network.key")).unwrap();
        let server = generate_wireguard_secret_file(
            &dir.join("wireguard.key"),
        )
        .unwrap();
        let client =
            generate_wireguard_secret_file(&dir.join("laptop.key")).unwrap();
        let psk =
            generate_wireguard_secret_file(&dir.join("laptop.psk")).unwrap();
        let text = format!(
            "[bincore]\nformat = 1\n\
             [interface]\nidentity-file = identity.key\n\
             network-file = network.key\nvirtual-ip = 10.144.0.9\n\
             listen = 127.0.0.1:0\n\
             [wireguard]\nlisten = 127.0.0.1:51821\n\
             private-key-file = wireguard.key\n\
             [wireguard.peer.laptop]\npublic-key = {}\n\
             preshared-key-file = laptop.psk\n\
             allowed-ips = 10.200.0.2/32, 192.168.50.0/24\n\
             keepalive-secs = 25\n",
            client.public_key().encode(),
        );
        fs::write(dir.join("client.conf"), &text).unwrap();
        let config = load_client(&dir.join("client.conf")).unwrap();
        assert_eq!(
            config.wireguard.private_key.as_ref().unwrap().public_key(),
            server.public_key()
        );
        assert_eq!(config.wireguard.peers.len(), 1);
        assert_eq!(config.wireguard.peers[0].allowed_ips.len(), 2);
        assert_eq!(config.wireguard.peers[0].keepalive_secs, 25);
        assert!(config.wireguard.peers[0].preshared_key.is_some());
        assert!(psk.as_bytes() != &[0u8; 32]);

        let service = text.replacen("virtual-ip", "mode = service\nvirtual-ip", 1);
        fs::write(dir.join("service.conf"), service).unwrap();
        assert!(matches!(
            load_client(&dir.join("service.conf")),
            Err(ConfigError::Invalid { .. })
        ));

        let conflict = text.replace(
            "listen = 127.0.0.1:51821",
            "listen = 127.0.0.1:0",
        );
        fs::write(dir.join("conflict.conf"), conflict).unwrap();
        assert!(matches!(
            load_client(&dir.join("conflict.conf")),
            Err(ConfigError::Invalid { .. })
        ));

        let default_route = text.replace(
            "10.200.0.2/32, 192.168.50.0/24",
            "0.0.0.0/0",
        );
        fs::write(dir.join("default-route.conf"), default_route).unwrap();
        assert!(matches!(
            load_client(&dir.join("default-route.conf")),
            Err(ConfigError::Invalid { section, key, .. })
                if section == "wireguard" && key == "config"
        ));

        let local_overlap = text.replace(
            "10.200.0.2/32, 192.168.50.0/24",
            "10.144.0.9/32",
        );
        fs::write(dir.join("local-overlap.conf"), local_overlap).unwrap();
        assert!(matches!(
            load_client(&dir.join("local-overlap.conf")),
            Err(ConfigError::Invalid { section, key, .. })
                if section == "wireguard" && key == "allowed-ips"
        ));

        let peer_overlap = text.replace(
            "10.200.0.2/32, 192.168.50.0/24",
            "10.200.0.0/24, 10.200.0.5/32",
        );
        fs::write(dir.join("peer-overlap.conf"), peer_overlap).unwrap();
        assert!(matches!(
            load_client(&dir.join("peer-overlap.conf")),
            Err(ConfigError::Invalid { section, key, .. })
                if section == "wireguard" && key == "config"
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn client_ipv6_dual_stack_fields_are_parsed() {
        let dir = temp_dir("ipv6-fields");
        fs::create_dir_all(&dir).unwrap();
        generate_secret_file(&dir.join("identity.key")).unwrap();
        generate_secret_file(&dir.join("network.key")).unwrap();
        let path = dir.join("client.conf");
        fs::write(
            &path,
            "[interface]\nidentity-file = identity.key\n\
             network-file = network.key\nvirtual-ip = 10.144.0.2\n\
             listen = [::]:51820\n\
             advertised = 192.0.2.10:51820, [2001:db8::10]:51820\n\
             rendezvous = [2001:db8::1]:51820\n\
             p2p = false\nupnp = true\ntcp-punch = true\n",
        )
        .unwrap();
        let config = load_client(&path).unwrap();
        assert!(config.listen.is_ipv6());
        assert!(config.listen.ip().is_unspecified());
        assert_eq!(config.listen.port(), 51820);
        assert_eq!(config.advertised_addrs.len(), 2);
        assert!(config.advertised_addrs.iter().any(SocketAddr::is_ipv6));
        assert_eq!(
            config.rendezvous,
            vec!["[2001:db8::1]:51820"
                .parse::<SocketAddr>()
                .unwrap()]
        );
        assert!(!config.p2p);
        assert!(config.upnp);
        assert!(config.tcp_punch);
        fs::remove_dir_all(dir).unwrap();
    }
}
