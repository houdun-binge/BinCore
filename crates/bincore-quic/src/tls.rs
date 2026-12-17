use std::any::Any;
use std::fs::File;
use std::io::{self, Cursor, Read};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use bytes::BytesMut;
use hmac::digest::Mac;
use quinn_proto::crypto::{
    self, AeadKey, CryptoError, ExportKeyingMaterialError, HandshakeTokenKey,
    HmacKey, KeyPair, UnsupportedVersion,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{
    congestion::BbrConfig, ConnectError, ConnectionId, MtuDiscoveryConfig,
    Side, TransportConfig, TransportError, TransportErrorCode, VarInt,
};
use rand::RngCore;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer,
    PrivateSec1KeyDer, ServerName, UnixTime,
};
use rustls::quic::{
    Connection as RustlsQuicConnection, HeaderProtectionKey, KeyChange,
    PacketKey as RustlsPacketKey, Secrets, Suite, Version,
};
use rustls::{
    self, CipherSuite, ClientConfig as RustlsClientConfig, DigitallySignedStruct,
    Error as RustlsError, RootCertStore, ServerConfig as RustlsServerConfig,
    SignatureScheme,
};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::provider::provider;

const MAX_TLS_MATERIAL_BYTES: usize = 4 * 1024 * 1024;

pub const QUIC_ALPN: &[u8] = b"bincore-quic-proxy/1";
pub const QUIC_PEER_ALPN: &[u8] = b"bincore-peer-quic/1";

/// QUIC 在 overlay 中至少需要的最小 MTU（1200 字节 UDP 载荷 + IPv4/UDP 头）。
pub const MIN_OVERLAY_MTU: usize = 1228;

const OVERLAY_UDP_OVERHEAD: usize = 28;
const QUIC_INITIAL_MTU: usize = 1200;
const QUIC_DEFAULT_UPPER_BOUND: usize = 1452;

const RETRY_INTEGRITY_KEY_V1: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54,
    0xe3, 0x68, 0xc8, 0x4e,
];
const RETRY_INTEGRITY_NONCE_V1: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];
const RETRY_INTEGRITY_KEY_DRAFT: [u8; 16] = [
    0xcc, 0xce, 0x18, 0x7e, 0xd0, 0x9a, 0x09, 0xd0, 0x57, 0x28, 0x15, 0x5a,
    0x6c, 0xb9, 0x6b, 0xe1,
];
const RETRY_INTEGRITY_NONCE_DRAFT: [u8; 12] = [
    0xe5, 0x49, 0x30, 0xf9, 0x7f, 0x21, 0x36, 0xf0, 0x53, 0x0a, 0x8c, 0x1c,
];

#[derive(Debug, Error)]
pub enum QuicError {
    #[error("QUIC io error: {0}")]
    Io(#[from] io::Error),
    #[error("QUIC TLS error: {0}")]
    Tls(#[from] RustlsError),
    #[error("invalid QUIC TLS material: {0}")]
    InvalidTlsMaterial(String),
    #[error("QUIC initial AES-128-GCM suite is unavailable")]
    MissingInitialSuite,
}

#[derive(Clone, Debug)]
pub enum QuicTrust {
    Ca(Vec<Vec<u8>>),
    Pin([u8; 32]),
    SystemRoots,
}

#[derive(Clone)]
enum ServerKeyDer {
    Pkcs1(Vec<u8>),
    Pkcs8(Vec<u8>),
    Sec1(Vec<u8>),
}

impl ServerKeyDer {
    fn from_der(key: PrivateKeyDer<'static>) -> Self {
        match key {
            PrivateKeyDer::Pkcs1(key) => {
                Self::Pkcs1(key.secret_pkcs1_der().to_vec())
            }
            PrivateKeyDer::Pkcs8(key) => {
                Self::Pkcs8(key.secret_pkcs8_der().to_vec())
            }
            PrivateKeyDer::Sec1(key) => {
                Self::Sec1(key.secret_sec1_der().to_vec())
            }
            _ => unreachable!("parse_private_key only yields PKCS#1/PKCS#8/SEC1"),
        }
    }

    fn to_der(&self) -> PrivateKeyDer<'static> {
        match self {
            Self::Pkcs1(bytes) => {
                PrivatePkcs1KeyDer::from(bytes.clone()).into()
            }
            Self::Pkcs8(bytes) => {
                PrivatePkcs8KeyDer::from(bytes.clone()).into()
            }
            Self::Sec1(bytes) => {
                PrivateSec1KeyDer::from(bytes.clone()).into()
            }
        }
    }
}

/// 可克隆的 QUIC 服务端证书与私钥，用于在节点配置中保存 TLS 身份。
#[derive(Clone)]
pub struct QuicServerIdentity {
    certificates: Vec<Vec<u8>>,
    key: ServerKeyDer,
}

impl std::fmt::Debug for QuicServerIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("QuicServerIdentity")
            .field("certificates", &self.certificates.len())
            .finish_non_exhaustive()
    }
}

impl QuicServerIdentity {
    pub fn from_files(
        certificate_path: &Path,
        key_path: &Path,
    ) -> Result<Self, QuicError> {
        let certificates = load_certificates(certificate_path)?;
        let key = load_private_key(key_path)?;
        Ok(Self {
            certificates,
            key: ServerKeyDer::from_der(key),
        })
    }

    pub fn server_config(&self) -> Result<quinn::ServerConfig, QuicError> {
        self.server_config_with_mtu(1500)
    }

    pub fn server_config_with_mtu(
        &self,
        overlay_mtu: usize,
    ) -> Result<quinn::ServerConfig, QuicError> {
        server_config_with_mtu(
            self.certificates.clone(),
            self.key.to_der(),
            overlay_mtu,
        )
    }

    pub fn peer_server_config_with_mtu(
        &self,
        mtu: usize,
    ) -> Result<quinn::ServerConfig, QuicError> {
        peer_server_config_with_mtu(
            self.certificates.clone(),
            self.key.to_der(),
            mtu,
        )
    }
}

pub fn load_certificates(path: &Path) -> Result<Vec<Vec<u8>>, QuicError> {
    let bytes = read_tls_material(path)?;
    let mut reader = Cursor::new(bytes);
    let certificates = rustls_pemfile::certs(&mut reader)?;
    if certificates.is_empty() {
        return Err(QuicError::InvalidTlsMaterial(
            "certificate file contains no certificates".to_string(),
        ));
    }
    Ok(certificates)
}

pub fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, QuicError> {
    let bytes = read_tls_material(path)?;
    parse_private_key(&bytes)
}

fn read_tls_material(path: &Path) -> Result<Vec<u8>, QuicError> {
    let file = File::open(path)?;
    let mut bytes = Vec::new();
    file.take((MAX_TLS_MATERIAL_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_TLS_MATERIAL_BYTES {
        return Err(QuicError::InvalidTlsMaterial(format!(
            "{} exceeds the 4 MiB size limit",
            path.display()
        )));
    }
    Ok(bytes)
}

fn parse_private_key(bytes: &[u8]) -> Result<PrivateKeyDer<'static>, QuicError> {
    let mut reader = Cursor::new(bytes);
    for item in rustls_pemfile::read_all(&mut reader)? {
        match item {
            rustls_pemfile::Item::PKCS8Key(key) => {
                return Ok(PrivatePkcs8KeyDer::from(key).into())
            }
            rustls_pemfile::Item::ECKey(key) => {
                return Ok(PrivateSec1KeyDer::from(key).into())
            }
            rustls_pemfile::Item::RSAKey(key) => {
                return Ok(PrivatePkcs1KeyDer::from(key).into())
            }
            _ => {}
        }
    }
    Err(QuicError::InvalidTlsMaterial(
        "private key file contains no supported key".to_string(),
    ))
}

pub fn server_config(
    certificates: Vec<Vec<u8>>,
    private_key: PrivateKeyDer<'static>,
) -> Result<quinn::ServerConfig, QuicError> {
    server_config_with_mtu(certificates, private_key, 1500)
}

pub fn server_config_with_mtu(
    certificates: Vec<Vec<u8>>,
    private_key: PrivateKeyDer<'static>,
    overlay_mtu: usize,
) -> Result<quinn::ServerConfig, QuicError> {
    server_config_with_mtu_alpn(
        certificates,
        private_key,
        overlay_mtu,
        QUIC_ALPN,
    )
}

pub fn peer_server_config_with_mtu(
    certificates: Vec<Vec<u8>>,
    private_key: PrivateKeyDer<'static>,
    mtu: usize,
) -> Result<quinn::ServerConfig, QuicError> {
    server_config_with_mtu_alpn(
        certificates,
        private_key,
        mtu,
        QUIC_PEER_ALPN,
    )
}

pub fn server_config_with_alpn(
    certificates: Vec<Vec<u8>>,
    private_key: PrivateKeyDer<'static>,
    alpn: &[u8],
) -> Result<quinn::ServerConfig, QuicError> {
    server_config_with_mtu_alpn(
        certificates,
        private_key,
        1500,
        alpn,
    )
}

fn server_config_with_mtu_alpn(
    certificates: Vec<Vec<u8>>,
    private_key: PrivateKeyDer<'static>,
    overlay_mtu: usize,
    alpn: &[u8],
) -> Result<quinn::ServerConfig, QuicError> {
    if certificates.is_empty() {
        return Err(QuicError::InvalidTlsMaterial(
            "certificate chain is empty".to_string(),
        ));
    }
    let provider = provider();
    let chain = certificates
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    let mut tls =
        RustlsServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(chain, private_key)?;
    tls.alpn_protocols = vec![alpn.to_vec()];
    let initial = initial_suite(&provider).ok_or(QuicError::MissingInitialSuite)?;
    let crypto = Arc::new(QuicServerConfig {
        inner: Arc::new(tls),
        initial,
    });
    let mut config =
        quinn::ServerConfig::new(crypto, random_token_key());
    config.transport_config(Arc::new(transport_config(overlay_mtu)));
    Ok(config)
}

struct TokenMasterKey {
    key: [u8; 64],
}

struct TokenAeadKey {
    cipher: Aes256Gcm,
}

impl HandshakeTokenKey for TokenMasterKey {
    fn aead_from_hkdf(&self, random_bytes: &[u8]) -> Box<dyn AeadKey> {
        let mut mac =
            <hmac::Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&self.key)
                .expect("HMAC accepts the master key");
        mac.update(random_bytes);
        let digest = mac.finalize().into_bytes();
        let mut key = [0u8; 32];
        key.copy_from_slice(&digest);
        Box::new(TokenAeadKey {
            cipher: Aes256Gcm::new_from_slice(&key)
                .expect("valid derived AEAD key"),
        })
    }
}

impl AeadKey for TokenAeadKey {
    fn seal(
        &self,
        data: &mut Vec<u8>,
        additional_data: &[u8],
    ) -> Result<(), CryptoError> {
        let plain_len = data.len();
        data.resize(plain_len + 16, 0);
        let (plain, tag_bytes) = data.split_at_mut(plain_len);
        let nonce = aes_gcm::aead::Nonce::<Aes256Gcm>::from([0u8; 12]);
        let tag = self
            .cipher
            .encrypt_inout_detached(&nonce, additional_data, plain.into())
            .map_err(|_| CryptoError)?;
        tag_bytes.copy_from_slice(tag.as_ref());
        Ok(())
    }

    fn open<'a>(
        &self,
        data: &'a mut [u8],
        additional_data: &[u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        let plain_len = data.len().checked_sub(16).ok_or(CryptoError)?;
        let (plain, tag_bytes) = data.split_at_mut(plain_len);
        let tag =
            aes_gcm::aead::Tag::<Aes256Gcm>::try_from(&*tag_bytes)
                .map_err(|_| CryptoError)?;
        let nonce = aes_gcm::aead::Nonce::<Aes256Gcm>::from([0u8; 12]);
        self.cipher
            .decrypt_inout_detached(
                &nonce,
                additional_data,
                plain.into(),
                &tag,
            )
            .map_err(|_| CryptoError)?;
        Ok(&mut data[..plain_len])
    }
}

fn random_token_key() -> Arc<dyn HandshakeTokenKey> {
    let mut key = [0u8; 64];
    rand::thread_rng().fill_bytes(&mut key);
    Arc::new(TokenMasterKey { key })
}

pub fn client_config(trust: QuicTrust) -> Result<quinn::ClientConfig, QuicError> {
    client_config_with_mtu(trust, 1500)
}

pub fn client_config_with_mtu(
    trust: QuicTrust,
    overlay_mtu: usize,
) -> Result<quinn::ClientConfig, QuicError> {
    client_config_with_mtu_alpn(trust, overlay_mtu, QUIC_ALPN)
}

pub fn peer_client_config_with_mtu(
    trust: QuicTrust,
    mtu: usize,
) -> Result<quinn::ClientConfig, QuicError> {
    client_config_with_mtu_alpn(trust, mtu, QUIC_PEER_ALPN)
}

pub fn client_config_with_alpn(
    trust: QuicTrust,
    alpn: &[u8],
) -> Result<quinn::ClientConfig, QuicError> {
    client_config_with_mtu_alpn(trust, 1500, alpn)
}

fn client_config_with_mtu_alpn(
    trust: QuicTrust,
    overlay_mtu: usize,
    alpn: &[u8],
) -> Result<quinn::ClientConfig, QuicError> {
    let provider = provider();
    let builder =
        RustlsClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?;
    let mut tls = match trust {
        QuicTrust::Ca(certificates) => {
            if certificates.is_empty() {
                return Err(QuicError::InvalidTlsMaterial(
                    "CA list is empty".to_string(),
                ));
            }
            let mut roots = RootCertStore::empty();
            for certificate in certificates {
                roots
                    .add(CertificateDer::from(certificate))
                    .map_err(|error| {
                        QuicError::InvalidTlsMaterial(error.to_string())
                    })?;
            }
            builder.with_root_certificates(roots).with_no_client_auth()
        }
        QuicTrust::SystemRoots => {
            let mut roots = RootCertStore::empty();
            roots
                .roots
                .extend_from_slice(&webpki_roots::TLS_SERVER_ROOTS);
            builder.with_root_certificates(roots).with_no_client_auth()
        }
        QuicTrust::Pin(expected) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedVerifier {
                expected,
                provider: provider.clone(),
            }))
            .with_no_client_auth(),
    };
    tls.alpn_protocols = vec![alpn.to_vec()];
    let initial = initial_suite(&provider).ok_or(QuicError::MissingInitialSuite)?;
    let crypto = Arc::new(QuicClientConfig {
        inner: Arc::new(tls),
        initial,
    });
    let mut config = quinn::ClientConfig::new(crypto);
    config.transport_config(Arc::new(transport_config(overlay_mtu)));
    Ok(config)
}

fn transport_config(overlay_mtu: usize) -> TransportConfig {
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(
        Duration::from_secs(30)
            .try_into()
            .expect("valid QUIC idle timeout"),
    ));
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    transport.max_concurrent_bidi_streams(VarInt::from_u32(256));
    transport.max_concurrent_uni_streams(VarInt::from_u32(16));
    transport.congestion_controller_factory(Arc::new(BbrConfig::default()));
    transport.initial_mtu(QUIC_INITIAL_MTU as u16);
    let max_udp_payload = overlay_mtu
        .saturating_sub(OVERLAY_UDP_OVERHEAD)
        .clamp(QUIC_INITIAL_MTU, QUIC_DEFAULT_UPPER_BOUND) as u16;
    let mut mtu_discovery = MtuDiscoveryConfig::default();
    mtu_discovery.upper_bound(max_udp_payload);
    transport.mtu_discovery_config(Some(mtu_discovery));
    transport
}

pub fn endpoint_config() -> quinn::EndpointConfig {
    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    quinn::EndpointConfig::new(Arc::new(HmacSha256Key::new(&key)))
}

struct HmacSha256Key {
    key: [u8; 32],
}

impl HmacSha256Key {
    fn new(key: &[u8]) -> Self {
        let mut stored = [0u8; 32];
        stored.copy_from_slice(key);
        Self { key: stored }
    }

    fn mac(&self) -> hmac::Hmac<Sha256> {
        <hmac::Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&self.key)
            .expect("HMAC accepts 32-byte keys")
    }
}

impl HmacKey for HmacSha256Key {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        let mut mac = self.mac();
        mac.update(data);
        let tag = mac.finalize().into_bytes();
        signature_out.copy_from_slice(&tag);
    }

    fn signature_len(&self) -> usize {
        32
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let mut mac = self.mac();
        mac.update(data);
        mac.verify_slice(signature).map_err(|_| CryptoError)
    }
}

pub(crate) struct QuicClientConfig {
    inner: Arc<RustlsClientConfig>,
    initial: Suite,
}

impl crypto::ClientConfig for QuicClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        let version = rustls_version(version)?;
        let server_name = ServerName::try_from(server_name)
            .map_err(|_| ConnectError::InvalidServerName(server_name.into()))?
            .to_owned();
        Ok(Box::new(TlsSession {
            version,
            got_handshake_data: false,
            next_secrets: None,
            inner: RustlsQuicConnection::Client(
                rustls::quic::ClientConnection::new(
                    self.inner.clone(),
                    version,
                    server_name,
                    encode_transport_parameters(params),
                )
                    .expect("valid rustls QUIC client configuration"),
            ),
            suite: self.initial,
        }))
    }
}

pub(crate) struct QuicServerConfig {
    inner: Arc<RustlsServerConfig>,
    initial: Suite,
}

impl crypto::ServerConfig for QuicServerConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<crypto::Keys, UnsupportedVersion> {
        let version = rustls_version(version)?;
        Ok(rustls_keys(
            self.initial.keys(dst_cid, rustls::Side::Server, version),
        ))
    }

    fn retry_tag(
        &self,
        version: u32,
        orig_dst_cid: &ConnectionId,
        packet: &[u8],
    ) -> [u8; 16] {
        let version = rustls_version(version).unwrap_or(Version::V1);
        retry_tag_for_prefix(version, orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        let version = rustls_version(version).expect("validated QUIC version");
        Box::new(TlsSession {
            version,
            got_handshake_data: false,
            next_secrets: None,
            inner: RustlsQuicConnection::Server(
                rustls::quic::ServerConnection::new(
                    self.inner.clone(),
                    version,
                    encode_transport_parameters(params),
                )
                .expect("valid rustls QUIC server configuration"),
            ),
            suite: self.initial,
        })
    }
}

struct TlsSession {
    version: Version,
    got_handshake_data: bool,
    next_secrets: Option<Secrets>,
    inner: RustlsQuicConnection,
    suite: Suite,
}

impl TlsSession {
    fn side(&self) -> Side {
        match self.inner {
            RustlsQuicConnection::Client(_) => Side::Client,
            RustlsQuicConnection::Server(_) => Side::Server,
        }
    }
}

impl crypto::Session for TlsSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> crypto::Keys {
        let rustls_side = match side {
            Side::Client => rustls::Side::Client,
            Side::Server => rustls::Side::Server,
        };
        rustls_keys(self.suite.keys(dst_cid, rustls_side, self.version))
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.got_handshake_data {
            return None;
        }
        Some(Box::new(HandshakeData {
            protocol: self.inner.alpn_protocol().map(|value| value.into()),
            server_name: match self.inner {
                RustlsQuicConnection::Client(_) => None,
                RustlsQuicConnection::Server(ref session) => {
                    session.server_name().map(|value| value.into())
                }
            },
        }))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.inner.peer_certificates().map(|certificates| {
            let certificates = certificates
                .iter()
                .map(|certificate| certificate.clone().into_owned())
                .collect::<Vec<CertificateDer<'static>>>();
            Box::new(certificates) as Box<dyn Any>
        })
    }

    fn early_crypto(
        &self,
    ) -> Option<(Box<dyn crypto::HeaderKey>, Box<dyn crypto::PacketKey>)> {
        let keys = self.inner.zero_rtt_keys()?;
        Some((
            Box::new(HeaderKeyWrapper(keys.header)),
            Box::new(PacketKeyWrapper(keys.packet)),
        ))
    }

    fn early_data_accepted(&self) -> Option<bool> {
        match self.inner {
            RustlsQuicConnection::Client(ref session) => {
                Some(session.is_early_data_accepted())
            }
            RustlsQuicConnection::Server(_) => None,
        }
    }

    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }

    #[allow(deprecated)]
    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        self.inner.read_hs(buf).map_err(|error| {
            if let Some(alert) = self.inner.alert() {
                TransportError {
                    code: TransportErrorCode::crypto(alert.into()),
                    frame: None,
                    reason: error.to_string(),
                }
            } else {
                TransportError {
                    code: TransportErrorCode::PROTOCOL_VIOLATION,
                    frame: None,
                    reason: format!("TLS error: {error}"),
                }
            }
        })?;
        if !self.got_handshake_data {
            let have_server_name = match self.inner {
                RustlsQuicConnection::Client(_) => false,
                RustlsQuicConnection::Server(ref session) => {
                    session.server_name().is_some()
                }
            };
            if self.inner.alpn_protocol().is_some()
                || have_server_name
                || !self.is_handshaking()
            {
                self.got_handshake_data = true;
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn transport_parameters(
        &self,
    ) -> Result<Option<TransportParameters>, TransportError> {
        match self.inner.quic_transport_parameters() {
            None => Ok(None),
            Some(bytes) => TransportParameters::read(
                self.side(),
                &mut Cursor::new(bytes),
            )
            .map(Some)
            .map_err(Into::into),
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<crypto::Keys> {
        let keys = match self.inner.write_hs(buf)? {
            KeyChange::Handshake { keys } => keys,
            KeyChange::OneRtt { keys, next } => {
                self.next_secrets = Some(next);
                keys
            }
        };
        Some(crypto::Keys {
            header: KeyPair {
                local: Box::new(HeaderKeyWrapper(keys.local.header)),
                remote: Box::new(HeaderKeyWrapper(keys.remote.header)),
            },
            packet: KeyPair {
                local: Box::new(PacketKeyWrapper(keys.local.packet)),
                remote: Box::new(PacketKeyWrapper(keys.remote.packet)),
            },
        })
    }

    fn next_1rtt_keys(
        &mut self,
    ) -> Option<KeyPair<Box<dyn crypto::PacketKey>>> {
        let secrets = self.next_secrets.as_mut()?;
        let keys = secrets.next_packet_keys();
        Some(KeyPair {
            local: Box::new(PacketKeyWrapper(keys.local)),
            remote: Box::new(PacketKeyWrapper(keys.remote)),
        })
    }

    fn is_valid_retry(
        &self,
        orig_dst_cid: &ConnectionId,
        header: &[u8],
        payload: &[u8],
    ) -> bool {
        let Some(payload_len) = payload.len().checked_sub(16) else {
            return false;
        };
        let mut authenticated =
            Vec::with_capacity(1 + orig_dst_cid.len() + header.len() + payload_len);
        authenticated.push(orig_dst_cid.len() as u8);
        authenticated.extend_from_slice(orig_dst_cid);
        authenticated.extend_from_slice(header);
        authenticated.extend_from_slice(&payload[..payload_len]);
        let actual = retry_tag_for_pseudo(self.version, &authenticated);
        use subtle::ConstantTimeEq;
        bool::from(actual.ct_eq(&payload[payload_len..]))
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.inner
            .export_keying_material(output, label, Some(context))
            .map(|_| ())
            .map_err(|_| ExportKeyingMaterialError)
    }
}

struct HeaderKeyWrapper(Box<dyn HeaderProtectionKey>);

impl crypto::HeaderKey for HeaderKeyWrapper {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let (header, sample) = packet.split_at_mut(pn_offset + 4);
        let (first, rest) = header.split_at_mut(1);
        let pn_end = Ord::min(pn_offset + 3, rest.len());
        self.0
            .decrypt_in_place(
                &sample[..self.0.sample_len()],
                &mut first[0],
                &mut rest[pn_offset - 1..pn_end],
            )
            .expect("valid header protection sample");
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let (header, sample) = packet.split_at_mut(pn_offset + 4);
        let (first, rest) = header.split_at_mut(1);
        let pn_end = Ord::min(pn_offset + 3, rest.len());
        self.0
            .encrypt_in_place(
                &sample[..self.0.sample_len()],
                &mut first[0],
                &mut rest[pn_offset - 1..pn_end],
            )
            .expect("valid header protection sample");
    }

    fn sample_size(&self) -> usize {
        self.0.sample_len()
    }
}

struct PacketKeyWrapper(Box<dyn RustlsPacketKey>);

impl crypto::PacketKey for PacketKeyWrapper {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, payload_and_tag) = buf.split_at_mut(header_len);
        let payload_len = payload_and_tag.len() - self.0.tag_len();
        let (payload, tag_storage) =
            payload_and_tag.split_at_mut(payload_len);
        let tag = self
            .0
            .encrypt_in_place(packet, header, payload)
            .expect("QUIC packet encryption");
        tag_storage.copy_from_slice(tag.as_ref());
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let plain = self
            .0
            .decrypt_in_place(packet, header, payload.as_mut())
            .map_err(|_| CryptoError)?;
        let plain_len = plain.len();
        payload.truncate(plain_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        self.0.tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        self.0.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.0.integrity_limit()
    }
}

#[allow(dead_code)]
struct HandshakeData {
    protocol: Option<Vec<u8>>,
    server_name: Option<String>,
}

#[derive(Debug)]
struct PinnedVerifier {
    expected: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, RustlsError> {
        use subtle::ConstantTimeEq;
        let actual: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        if bool::from(actual.ct_eq(&self.expected)) {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(RustlsError::General(
                "server certificate pin mismatch".to_string(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, RustlsError>
    {
        Err(RustlsError::General(
            "TLS 1.2 is disabled for QUIC connections".to_string(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, RustlsError>
    {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn initial_suite(provider: &Arc<CryptoProvider>) -> Option<Suite> {
    provider
        .cipher_suites
        .iter()
        .find_map(|supported| match supported {
            rustls::SupportedCipherSuite::Tls13(suite)
                if suite.common.suite
                    == CipherSuite::TLS13_AES_128_GCM_SHA256 =>
            {
                suite.quic_suite()
            }
            _ => None,
        })
}

fn rustls_version(version: u32) -> Result<Version, UnsupportedVersion> {
    match version {
        0xff00_001d..=0xff00_0020 => Ok(Version::V1Draft),
        0x0000_0001 | 0xff00_0021..=0xff00_0022 => Ok(Version::V1),
        _ => Err(UnsupportedVersion),
    }
}

fn encode_transport_parameters(params: &TransportParameters) -> Vec<u8> {
    let mut bytes = Vec::new();
    params.write(&mut bytes);
    bytes
}

fn rustls_keys(keys: rustls::quic::Keys) -> crypto::Keys {
    crypto::Keys {
        header: KeyPair {
            local: Box::new(HeaderKeyWrapper(keys.local.header)),
            remote: Box::new(HeaderKeyWrapper(keys.remote.header)),
        },
        packet: KeyPair {
            local: Box::new(PacketKeyWrapper(keys.local.packet)),
            remote: Box::new(PacketKeyWrapper(keys.remote.packet)),
        },
    }
}

fn retry_tag_bytes(version: Version, pseudo_packet: &[u8]) -> [u8; 16] {
    let (key, nonce) = match version {
        Version::V1 => (RETRY_INTEGRITY_KEY_V1, RETRY_INTEGRITY_NONCE_V1),
        Version::V1Draft => (
            RETRY_INTEGRITY_KEY_DRAFT,
            RETRY_INTEGRITY_NONCE_DRAFT,
        ),
        _ => (RETRY_INTEGRITY_KEY_V1, RETRY_INTEGRITY_NONCE_V1),
    };
    let cipher = Aes128Gcm::new_from_slice(&key).expect("valid retry key");
    let nonce = aes_gcm::aead::Nonce::<Aes128Gcm>::from(nonce);
    let empty: &mut [u8] = &mut [];
    let tag = cipher
        .encrypt_inout_detached(&nonce, pseudo_packet, empty.into())
        .expect("retry packet authentication");
    let mut output = [0u8; 16];
    output.copy_from_slice(tag.as_ref());
    output
}

fn retry_tag_for_pseudo(version: Version, pseudo_packet: &[u8]) -> [u8; 16] {
    retry_tag_bytes(version, pseudo_packet)
}

fn retry_tag_for_prefix(
    version: Version,
    orig_dst_cid: &ConnectionId,
    packet: &[u8],
) -> [u8; 16] {
    let mut pseudo = Vec::with_capacity(
        1 + orig_dst_cid.len() + packet.len(),
    );
    pseudo.push(orig_dst_cid.len() as u8);
    pseudo.extend_from_slice(orig_dst_cid);
    pseudo.extend_from_slice(packet);
    retry_tag_bytes(version, &pseudo)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_tls_material_is_rejected() {
        let path = std::env::temp_dir().join(format!(
            "bincore-quic-oversized-{}-{:016x}.pem",
            std::process::id(),
            rand::random::<u64>()
        ));
        let file = std::fs::File::create(&path).unwrap();
        file.set_len((MAX_TLS_MATERIAL_BYTES + 1) as u64).unwrap();
        drop(file);
        assert!(matches!(
            load_private_key(&path),
            Err(QuicError::InvalidTlsMaterial(_))
        ));
        let _ = std::fs::remove_file(path);
    }
}

