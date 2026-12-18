//! 线格式、内核种类/版本协商与协议常量。

mod buffer_pool;
mod capability;
mod e2e;
mod error;
mod frame;
mod hello;
mod node;
mod tlv;
mod version;

pub use buffer_pool::BufferPool;
pub use capability::Capabilities;
pub use e2e::{
    E2eEnvelope, E2eHeader, E2eKind, E2E_HEADER_LEN, E2E_HEADER_LEN_V1,
    E2E_HEADER_LEN_V2, E2E_VERSION,
};
pub use error::ProtoError;
pub use frame::{Frame, FLAG_CRITICAL, FRAME_HEADER_LEN, MAX_FRAME_PAYLOAD};
pub use hello::{
    build_prologue, negotiate, Hello, Negotiated, FAMILY_ID, HELLO_LEN, HELLO_MAGIC,
    PROLOGUE_LABEL,
};
pub use node::NodeId;
pub use tlv::{Tlv, TLV_CRITICAL_BIT, TLV_HEADER_LEN};
pub use version::{Version, VersionRange};

/// 已实现支持的最低版本。
pub const MIN_SUPPORTED_VERSION: Version = Version::new(0, 1);
/// 当前最高版本。
pub const CURRENT_VERSION: Version = Version::new(0, 2);
/// 产品显示版本，与链路协议协商版本无关。
pub const VERSION: &str = concat!("b", env!("CARGO_PKG_VERSION"));

/// 消息类型常量。
pub mod msg_type {
    pub const PING: u8 = 0x01;
    pub const PONG: u8 = 0x02;
    pub const DATA: u8 = 0x10;
    /// 端到端握手或密文数据，经多跳转发但不被中间 Core 解密。
    pub const E2E: u8 = 0x11;
    /// 带来源、消息 ID 和 TTL 的 IPv4/IPv6 广播或组播洪泛帧。
    pub const FLOOD: u8 = 0x12;
    /// 带来源、消息 ID 和 TTL 的 Ethernet L2 帧（单播、广播、组播或未知单播）。
    pub const ETH_FRAME: u8 = 0x13;
    pub const ROUTE_ANNOUNCE: u8 = 0x20;
    pub const CANDIDATE_EXCHANGE: u8 = 0x30;
    pub const PROBE: u8 = 0x31;
    pub const PROBE_ACK: u8 = 0x32;
    pub const PATH_SWITCH: u8 = 0x33;
    /// 经已认证会话交换签名节点记录与候选地址。
    pub const PEER_EXCHANGE: u8 = 0x34;
    /// 经已认证会话交换签名 QUIC 监听端点；与普通候选记录隔离。
    pub const PEER_QUIC_EXCHANGE: u8 = 0x35;
    /// 已认证会话交换管理员签名的节点撤销名单。
    pub const REVOCATION: u8 = 0x36;
    pub const SERVICE_DECLARE: u8 = 0x40;
    pub const STREAM_OPEN: u8 = 0x41;
    pub const STREAM_DATA: u8 = 0x42;
    pub const STREAM_CLOSE: u8 = 0x43;

    /// 接收方是否认识该消息类型。
    pub fn is_known(msg_type: u8) -> bool {
        matches!(
            msg_type,
            PING | PONG
                | DATA
                | E2E
                | FLOOD
                | ETH_FRAME
                | ROUTE_ANNOUNCE
                | CANDIDATE_EXCHANGE
                | PROBE
                | PROBE_ACK
                | PATH_SWITCH
                | PEER_EXCHANGE
                | PEER_QUIC_EXCHANGE
                | REVOCATION
                | SERVICE_DECLARE
                | STREAM_OPEN
                | STREAM_DATA
                | STREAM_CLOSE
        )
    }
}
