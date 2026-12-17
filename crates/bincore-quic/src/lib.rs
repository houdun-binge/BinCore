//! 纯 Rust 的 QUIC TLS 加密提供者与 `quinn` 配置适配。
//!
//! `rustls-pure` 已提供 TLS 1.3 所需的 AEAD、HKDF、密钥交换和证书签名；
//! 本 crate 为其补齐 QUIC 数据包头保护、初始密钥算法与 `quinn` 会话适配，
//! 同时保留标准证书链或证书 pin 校验。

mod provider;
mod tls;

pub use tls::{
    client_config, client_config_with_alpn, client_config_with_mtu,
    endpoint_config, load_certificates, load_private_key,
    peer_client_config_with_mtu, peer_server_config_with_mtu, server_config,
    server_config_with_alpn, server_config_with_mtu,
    QuicError, QuicServerIdentity, QuicTrust, MIN_OVERLAY_MTU, QUIC_ALPN,
    QUIC_PEER_ALPN,
};
