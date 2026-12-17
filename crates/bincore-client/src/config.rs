use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use bincore_acl::AccessPolicy;
use bincore_crypto::{
    Identity, RevocationAuthorityKey, VerifiedRevocationList,
};
use bincore_proto::{
    Capabilities, VersionRange, CURRENT_VERSION, MIN_SUPPORTED_VERSION,
};
use bincore_punch::PunchConfig;
use bincore_quic::{QuicServerIdentity, QuicTrust};
use bincore_route::{PrefixV4, PrefixV6};
use bincore_transport::HandshakeConfig;
use bincore_wg::WireGuardConfig;
use zeroize::Zeroizing;

const NETWORK_ID_CONTEXT: &str = "bincore network id v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RendezvousTransport {
    Udp,
    Tls,
    Wss,
    Poll,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RendezvousEndpoint {
    pub transport: RendezvousTransport,
    pub address: SocketAddr,
}

impl RendezvousEndpoint {
    pub const fn udp(address: SocketAddr) -> Self {
        Self {
            transport: RendezvousTransport::Udp,
            address,
        }
    }

    pub const fn tls(address: SocketAddr) -> Self {
        Self {
            transport: RendezvousTransport::Tls,
            address,
        }
    }

    pub const fn wss(address: SocketAddr) -> Self {
        Self {
            transport: RendezvousTransport::Wss,
            address,
        }
    }

    pub const fn poll(address: SocketAddr) -> Self {
        Self {
            transport: RendezvousTransport::Poll,
            address,
        }
    }
}

impl fmt::Display for RendezvousEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.transport {
            RendezvousTransport::Udp => write!(formatter, "udp://{}", self.address),
            RendezvousTransport::Tls => write!(formatter, "tls://{}", self.address),
            RendezvousTransport::Wss => write!(formatter, "wss://{}", self.address),
            RendezvousTransport::Poll => {
                write!(formatter, "poll://{}", self.address)
            }
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct TlsRelayConfig {
    pub servers: Vec<SocketAddr>,
    pub ca_certificates: Vec<Vec<u8>>,
    pub server_pin: Option<[u8; 32]>,
}

#[derive(Clone, Debug)]
pub struct WssRelayConfig {
    pub servers: Vec<SocketAddr>,
    pub path: String,
    pub server_name: Option<String>,
    pub ca_certificates: Vec<Vec<u8>>,
    pub server_pin: Option<[u8; 32]>,
}

#[derive(Clone)]
pub struct PeerQuicConfig {
    /// 节点间 QUIC 专用监听地址；与主 UDP 监听端口不能相同。
    pub listen: Option<SocketAddr>,
    pub server_identity: Option<QuicServerIdentity>,
    /// 客户端校验对端证书的 CA 或证书 pin。
    pub trust: Option<QuicTrust>,
    pub server_name: String,
    /// `(主 UDP 对端地址, 该对端 QUIC 监听地址)`。
    pub mappings: Vec<(SocketAddr, SocketAddr)>,
}

impl Default for PeerQuicConfig {
    fn default() -> Self {
        Self {
            listen: None,
            server_identity: None,
            trust: None,
            server_name: "bincore-peer".to_string(),
            mappings: Vec::new(),
        }
    }
}

impl PeerQuicConfig {
    pub fn enabled(&self) -> bool {
        self.listen.is_some() || !self.mappings.is_empty()
    }
}

impl Default for WssRelayConfig {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            path: bincore_relay::WEBSOCKET_DEFAULT_PATH.to_string(),
            server_name: None,
            ca_certificates: Vec::new(),
            server_pin: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct H2RelayConfig {
    pub servers: Vec<SocketAddr>,
    pub path: String,
    pub server_name: Option<String>,
    pub ca_certificates: Vec<Vec<u8>>,
    pub server_pin: Option<[u8; 32]>,
}

impl Default for H2RelayConfig {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            path: "/bincore".to_string(),
            server_name: None,
            ca_certificates: Vec::new(),
            server_pin: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct H3RelayConfig {
    pub servers: Vec<SocketAddr>,
    pub path: String,
    pub server_name: Option<String>,
    pub ca_certificates: Vec<Vec<u8>>,
    pub server_pin: Option<[u8; 32]>,
}

impl Default for H3RelayConfig {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            path: "/bincore".to_string(),
            server_name: None,
            ca_certificates: Vec::new(),
            server_pin: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct PollRelayConfig {
    pub servers: Vec<SocketAddr>,
    pub path: String,
    pub server_name: Option<String>,
    pub ca_certificates: Vec<Vec<u8>>,
    pub server_pin: Option<[u8; 32]>,
}

impl Default for PollRelayConfig {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            path: bincore_relay::POLL_DEFAULT_PATH.to_string(),
            server_name: None,
            ca_certificates: Vec::new(),
            server_pin: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NodeRole {
    #[default]
    Core,
    /// 无可视网卡、无系统路由的普通用户服务节点，只接受入站服务访问。
    Service,
}

#[derive(Clone, Copy, Debug)]
pub struct DiscoveryConfig {
    /// 节点记录有效期；协调服务器可进一步收紧。
    pub record_ttl_secs: u32,
    /// 周期性刷新 STUN、注册与节点列表的间隔。
    pub refresh_interval: Duration,
    /// 注册失败、列表超时或本轮发现结束后的重试间隔。
    pub retry_interval: Duration,
    /// 单次 STUN 查询的总时限与重发间隔。
    pub stun_timeout: Duration,
    pub stun_retry_interval: Duration,
    /// 单个信令请求的超时与重发间隔。
    pub request_timeout: Duration,
    pub request_retry_interval: Duration,
    /// 每页数量；最终会被协议上限截断。
    pub list_page_size: u16,
    /// 防止恶意协调服务器以无限记录耗尽内存。
    pub max_peers: usize,
    /// 在同一二层广播域内通过组播与受限广播自动发现节点。
    pub lan_discovery: bool,
    /// LAN 发现信标发送间隔。
    pub lan_beacon_interval: Duration,
    /// 经加密会话交换签名节点记录与候选地址。
    pub peer_exchange: bool,
    /// 周期性对等交换间隔。
    pub peer_exchange_interval: Duration,
    pub punch: PunchConfig,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            record_ttl_secs: 120,
            refresh_interval: Duration::from_secs(30),
            retry_interval: Duration::from_secs(2),
            stun_timeout: Duration::from_secs(3),
            stun_retry_interval: Duration::from_millis(500),
            request_timeout: Duration::from_secs(8),
            request_retry_interval: Duration::from_secs(1),
            list_page_size: 32,
            max_peers: 256,
            lan_discovery: true,
            lan_beacon_interval: Duration::from_secs(5),
            peer_exchange: true,
            peer_exchange_interval: Duration::from_secs(15),
            punch: PunchConfig::default(),
        }
    }
}

#[derive(Clone)]
pub struct NodeConfig {
    pub identity: Identity,
    pub network_key: Zeroizing<[u8; 32]>,
    /// 上一代网络密钥，仅在滚动轮换窗口内用于兼容尚未更新的对端。
    pub previous_network_key: Option<Zeroizing<[u8; 32]>>,
    /// 显式固定网络 ID；滚动轮换期间必须与旧节点派生值一致。
    pub network_id: Option<[u8; 16]>,
    pub role: NodeRole,
    pub virtual_ip: Ipv4Addr,
    pub virtual_ipv6: Option<Ipv6Addr>,
    pub ipv6_prefix_len: u8,
    pub listen: SocketAddr,
    pub mtu: usize,
    /// 静态直连/引导对端地址；P2P 全互联网格时列出所有已知节点。
    pub peers: Vec<SocketAddr>,
    /// 协调服务器地址（STUN + 信令 + 中继）。
    pub rendezvous: Option<SocketAddr>,
    /// 与主协调服务器同权重的备用地址，按顺序在失败时轮换。
    pub rendezvous_servers: Vec<SocketAddr>,
    /// 服务器地址到区域标签的映射，用于低延迟与区域偏好调度。
    pub rendezvous_regions: Vec<(SocketAddr, String)>,
    /// 优先使用的区域标签，按列表顺序作为最终优先级。
    pub preferred_regions: Vec<String>,
    /// 仅在 UDP 协调失败时使用的 TLS 中继服务器。
    pub tls_relay: TlsRelayConfig,
    /// 经反向代理或受限网络使用的标准 WSS 中继服务器。
    pub wss_relay: WssRelayConfig,
    /// 经 HTTP/2 Extended CONNECT 承载 WebSocket 中继的服务器。
    pub h2_relay: H2RelayConfig,
    /// 经 HTTP/3 WebSocket 承载中继的 QUIC 服务器。
    pub h3_relay: H3RelayConfig,
    pub poll_relay: PollRelayConfig,
    /// 可选的显式可达本地地址，作为 Host 候选注册。
    pub advertised_addrs: Vec<SocketAddr>,
    pub discovery: DiscoveryConfig,
    /// 可选对外宣告的本地子网（子网代理）。
    pub subnet_proxy: Option<PrefixV4>,
    pub subnet_proxy_v6: Option<PrefixV6>,
    /// 额外用于诊断和 NAT 分类的 UDP STUN 地址。
    pub stun_servers: Vec<SocketAddr>,
    /// 启用 NAT-PMP UDP 端口映射、周期续约和退出清理。
    pub nat_pmp: bool,
    /// 可选显式 NAT-PMP 网关；省略时自动发现 IPv4 默认网关。
    pub nat_pmp_gateway: Option<Ipv4Addr>,
    /// P2P 模式下启用 UPnP IGD UDP/TCP 端口映射、周期续约和退出清理。
    pub upnp: bool,
    /// 可选显式 UPnP 网关；省略时仅使用 SSDP 发现。
    pub upnp_gateway: Option<Ipv4Addr>,
    /// 启用 TCP 同时打开打洞与 TCP 直连链路（与 listen 使用同一端口号）。
    pub tcp_punch: bool,
    /// 可选的 Windows 本地控制命名管道。
    pub control_pipe: Option<String>,
    /// 默认允许；显式配置后按规则顺序首匹配过滤。
    pub access_policy: AccessPolicy,
    /// 使用独立端到端握手与加密封装；中间 Core 只能看到密文。
    pub overlay_e2e: bool,
    /// 关闭后不发布直连候选、不主动打洞，并忽略所有直连链路。
    pub p2p: bool,
    /// 经中继转发的出站数据速率上限（kbps，0 表示不限速）。
    pub relay_tx_rate_kbps: u64,
    /// 经中继转发的入站数据速率上限（kbps，0 表示不限速）。
    pub relay_rx_rate_kbps: u64,
    /// 按流稳定分配到多条健康路径；默认关闭并保持单路径热备。
    pub multipath: bool,
    /// 参与流量分担的健康路径上限。
    pub multipath_max_paths: usize,
    /// 虚拟 IPv4 子网掩码，用于识别定向广播地址。
    pub virtual_netmask: Ipv4Addr,
    /// 代理 IPv4 广播（255.255.255.255 与虚拟子网定向广播）。
    pub broadcast: bool,
    /// 代理 IPv4/IPv6 组播。
    pub multicast: bool,
    /// 洪泛帧初始 TTL。
    pub flood_ttl: u8,
    /// 启用完整 Ethernet L2 交换；需要单独的 L2/TAP 后端，而不是 L3 Wintun。
    pub l2_bridge: bool,
    /// 可选的节点间 QUIC 数据面；握手仍走 Noise，DATA 密文可按会话透明承载。
    pub peer_quic: PeerQuicConfig,
    /// 标准 WireGuard v1 边缘接入；网关把 peer 的 allowed-ips 发布进 LSA。
    pub wireguard: WireGuardConfig,
    /// 已建立会话的周期重新握手间隔；0 表示禁用。
    pub rekey_interval: Duration,
    /// 固定信任的离线撤销管理员公钥与代次；设置后拒绝不支持撤销传播的对端。
    pub revocation_authorities: Vec<RevocationAuthorityKey>,
    /// 运行中把最新已签名名单原子写入此文件，避免重启后回退。
    pub revocation_state_file: Option<PathBuf>,
    /// 启动时已验证的撤销名单；运行时只接受序列号更高的名单。
    pub revocation: Option<VerifiedRevocationList>,
    pub handshake_timeout: Duration,
    pub handshake_retransmit: Duration,
}

impl NodeConfig {
    pub fn new(identity: Identity, network_key: [u8; 32], virtual_ip: Ipv4Addr) -> Self {
        Self {
            identity,
            network_key: Zeroizing::new(network_key),
            previous_network_key: None,
            network_id: None,
            role: NodeRole::Core,
            virtual_ip,
            virtual_ipv6: None,
            ipv6_prefix_len: 64,
            listen: "0.0.0.0:51820".parse().unwrap(),
            mtu: 1280,
            peers: Vec::new(),
            rendezvous: None,
            rendezvous_servers: Vec::new(),
            rendezvous_regions: Vec::new(),
            preferred_regions: Vec::new(),
            tls_relay: TlsRelayConfig::default(),
            wss_relay: WssRelayConfig::default(),
            h2_relay: H2RelayConfig::default(),
            h3_relay: H3RelayConfig::default(),
            poll_relay: PollRelayConfig::default(),
            advertised_addrs: Vec::new(),
            discovery: DiscoveryConfig::default(),
            subnet_proxy: None,
            subnet_proxy_v6: None,
            stun_servers: Vec::new(),
            nat_pmp: false,
            nat_pmp_gateway: None,
            upnp: false,
            upnp_gateway: None,
            tcp_punch: false,
            control_pipe: None,
            access_policy: AccessPolicy::default(),
            overlay_e2e: false,
            p2p: true,
            relay_tx_rate_kbps: 0,
            relay_rx_rate_kbps: 0,
            multipath: false,
            multipath_max_paths: 4,
            virtual_netmask: Ipv4Addr::new(255, 255, 255, 0),
            broadcast: false,
            multicast: false,
            flood_ttl: 8,
            l2_bridge: false,
            peer_quic: PeerQuicConfig::default(),
            wireguard: WireGuardConfig::default(),
            rekey_interval: Duration::from_secs(900),
            revocation_authorities: Vec::new(),
            revocation_state_file: None,
            revocation: None,
            handshake_timeout: Duration::from_secs(5),
            handshake_retransmit: Duration::from_millis(150),
        }
    }

    pub fn network_id(&self) -> [u8; 16] {
        self.network_id
            .unwrap_or_else(|| derive_network_id(&self.network_key))
    }

    /// 按主密钥优先顺序返回本次握手可尝试的候选网络密钥。
    pub fn network_keys(&self) -> Vec<[u8; 32]> {
        let mut keys = vec![*self.network_key];
        if let Some(previous) = &self.previous_network_key {
            if **previous != *self.network_key {
                keys.push(**previous);
            }
        }
        keys
    }

    pub fn rendezvous_candidates(&self) -> Vec<RendezvousEndpoint> {
        let mut servers = Vec::new();
        let mut push = |endpoint: RendezvousEndpoint| {
            if !servers.contains(&endpoint) {
                servers.push(endpoint);
            }
        };
        if let Some(primary) = self.rendezvous {
            push(RendezvousEndpoint::udp(primary));
        }
        for server in &self.rendezvous_servers {
            push(RendezvousEndpoint::udp(*server));
        }
        for server in &self.tls_relay.servers {
            push(RendezvousEndpoint::tls(*server));
        }
        for server in &self.wss_relay.servers {
            push(RendezvousEndpoint::wss(*server));
        }
        for server in &self.h2_relay.servers {
            push(RendezvousEndpoint::wss(*server));
        }
        for server in &self.h3_relay.servers {
            push(RendezvousEndpoint::wss(*server));
        }
        for server in &self.poll_relay.servers {
            push(RendezvousEndpoint::poll(*server));
        }
        servers
    }

    pub fn is_rendezvous(&self, address: SocketAddr) -> bool {
        self.rendezvous == Some(address)
            || self.rendezvous_servers.contains(&address)
    }

    pub fn is_tls_relay(&self, address: SocketAddr) -> bool {
        self.tls_relay.servers.contains(&address)
    }

    pub fn is_wss_relay(&self, address: SocketAddr) -> bool {
        self.wss_relay.servers.contains(&address)
            || self.h2_relay.servers.contains(&address)
            || self.h3_relay.servers.contains(&address)
    }

    pub fn is_poll_relay(&self, address: SocketAddr) -> bool {
        self.poll_relay.servers.contains(&address)
    }

    pub fn handshake_config(&self) -> HandshakeConfig {
        HandshakeConfig {
            versions: VersionRange::new(MIN_SUPPORTED_VERSION, CURRENT_VERSION),
            capabilities: Capabilities::current_defaults()
                .without(Capabilities::OVERLAY_E2E)
                .without(if self.l2_bridge {
                    Capabilities::EMPTY
                } else {
                    Capabilities::L2_BRIDGE
                })
                .without(if self.discovery.peer_exchange {
                    Capabilities::EMPTY
                } else {
                    Capabilities::PEER_EXCHANGE
                })
                .without(if self.peer_quic.enabled() {
                    Capabilities::EMPTY
                } else {
                    Capabilities::PEER_QUIC
                        | Capabilities::PEER_QUIC_EXCHANGE
                }),
            network_keys: self.network_keys(),
            timeout: self.handshake_timeout,
            retransmit: self.handshake_retransmit,
        }
    }

    /// 端到端握手使用独立能力集，使 Noise 转录与相邻链路握手域分离。
    pub fn overlay_handshake_config(&self) -> HandshakeConfig {
        HandshakeConfig {
            versions: VersionRange::new(MIN_SUPPORTED_VERSION, CURRENT_VERSION),
            capabilities: Capabilities::current_defaults(),
            network_keys: self.network_keys(),
            timeout: self.handshake_timeout,
            retransmit: self.handshake_retransmit,
        }
    }
}

/// 网络 ID 由共享网络密钥派生；密钥同时用于会话密钥隔离。
pub fn derive_network_id(network_key: &[u8; 32]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new_derive_key(NETWORK_ID_CONTEXT);
    hasher.update(network_key);
    let full = hasher.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&full.as_bytes()[..16]);
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_id_is_stable_and_key_dependent() {
        let a = derive_network_id(&[1u8; 32]);
        assert_eq!(a, derive_network_id(&[1u8; 32]));
        assert_ne!(a, derive_network_id(&[2u8; 32]));
    }

    #[test]
    fn link_and_overlay_handshakes_use_distinct_capability_domains() {
        let mut config = NodeConfig::new(
            Identity::from_seed([9u8; 32]),
            [10u8; 32],
            Ipv4Addr::new(10, 144, 0, 9),
        );
        config.overlay_e2e = true;
        assert!(
            !config
                .handshake_config()
                .capabilities
                .contains(Capabilities::OVERLAY_E2E)
        );
        assert!(
            config
                .overlay_handshake_config()
                .capabilities
                .contains(Capabilities::OVERLAY_E2E)
        );
        assert!(!config.handshake_config().capabilities.contains(Capabilities::L2_BRIDGE));
        config.l2_bridge = true;
        assert!(config.handshake_config().capabilities.contains(Capabilities::L2_BRIDGE));
        config.discovery.peer_exchange = false;
        assert!(!config.handshake_config().capabilities.contains(Capabilities::PEER_EXCHANGE));
    }
}
