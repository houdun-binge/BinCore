//! TLS 中继的证书配置、认证握手与长度前缀帧。

mod ws;
mod poll;
mod h2ws;
mod h3ws;

use std::fs::File;
use std::io::{Cursor, Read};
use std::path::Path;
use std::sync::Arc;

use bincore_crypto::{node_id_from_public, verify_signature, Identity};
use bincore_proto::NodeId;
use bytes::Bytes;
use rustls::client::danger::ServerCertVerified;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer,
    PrivateSec1KeyDer, ServerName, UnixTime,
};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore,
    ServerConfig, SignatureScheme,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub use ws::{
    accept_websocket, connect_websocket, read_wire_message,
    validate_websocket_path, websocket_accept_value, write_wire_message,
    RelayFraming, RelayWireMessage, RelayWireReader, WebSocketMessage,
    WebSocketReader, WebSocketRole, WEBSOCKET_DEFAULT_PATH,
    WEBSOCKET_GUID, WEBSOCKET_MAX_MESSAGE_LEN,
};
pub use poll::{
    decode_poll_tls_frames, decode_poll_tls_frames_owned,
    encode_poll_tls_frames,
    parse_poll_http_request, parse_poll_http_response,
    read_poll_http_request, read_poll_http_response,
    write_poll_http_request, write_poll_http_response,
    PollBatch, PollErrorCode, PollHttpRequest, PollHttpResponse,
    PollMessage, PollOutbox, POLL_DEFAULT_PATH,
    POLL_HTTP_MAX_BODY_BYTES, POLL_HTTP_MAX_HEADER_BYTES,
    POLL_MAX_DATA_BYTES, POLL_OUTBOX_MAX_BYTES,
    POLL_PROTOCOL_MAGIC, POLL_TRANSPORT_MAX_MESSAGE_BYTES,
    POLL_TRANSPORT_VERSION, validate_poll_path,
};
pub use h2ws::{
    accept_h2_websocket, connect_h2_websocket, H2WebSocketAcceptor,
    H2WebSocketStream,
};
pub use h3ws::{
    accept_h3_websocket, bind_h3_websocket_endpoint,
    connect_h3_websocket, H3WebSocketAcceptor, H3WebSocketStream,
    H3_ALPN,
};

pub const TLS_ALPN: &[u8] = b"bincore-relay/1";
pub const TLS_WEB_ALPN: &[u8] = b"http/1.1";
pub const TLS_H2_ALPN: &[u8] = b"h2";
pub const TLS_RELAY_MAGIC: [u8; 4] = *b"BCTF";
pub const TLS_RELAY_VERSION: u8 = 1;
pub const TLS_CHALLENGE_LEN: usize = 32;
const TLS_FRAME_HEADER_LEN: usize = 4 + 1 + 1 + 4;
pub const MAX_TLS_FRAME_LEN: usize = 256 * 1024;
const MAX_TLS_MATERIAL_BYTES: usize = 4 * 1024 * 1024;
const TLS_AUTH_DOMAIN: &[u8] = b"bincore-tls-auth-v1";

#[derive(Debug, Error)]
pub enum RelayError {
    #[error("relay io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS configuration error: {0}")]
    Tls(#[from] RustlsError),
    #[error("invalid TLS certificate or private key: {0}")]
    InvalidTlsMaterial(String),
    #[error("invalid relay frame: {0}")]
    Protocol(&'static str),
    #[error("WebSocket relay error: {0}")]
    WebSocket(String),
    #[error("relay frame exceeds size limit")]
    FrameTooLarge,
    #[error("TLS client authentication failed")]
    Authentication,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsTrust {
    SystemRoots,
    CaDer(Vec<Vec<u8>>),
    ServerPin([u8; 32]),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsAuthentication {
    pub network_id: [u8; 16],
    pub node_id: NodeId,
    pub ed25519_public: [u8; 32],
    pub signature: [u8; 64],
}

impl TlsAuthentication {
    pub fn sign(
        identity: &Identity,
        challenge: &[u8; TLS_CHALLENGE_LEN],
        network_id: [u8; 16],
    ) -> Self {
        let node_id = identity.node_id();
        let message = authentication_message(challenge, &network_id, node_id);
        Self {
            network_id,
            node_id,
            ed25519_public: identity.ed25519_public(),
            signature: identity.sign(&message),
        }
    }

    pub fn verify(&self, challenge: &[u8; TLS_CHALLENGE_LEN]) -> Result<(), RelayError> {
        if self.node_id != node_id_from_public(&self.ed25519_public) {
            return Err(RelayError::Authentication);
        }
        let message =
            authentication_message(challenge, &self.network_id, self.node_id);
        verify_signature(&self.ed25519_public, &message, &self.signature)
            .map_err(|_| RelayError::Authentication)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsFrame {
    Challenge([u8; TLS_CHALLENGE_LEN]),
    Authenticate(TlsAuthentication),
    Ready,
    Signal(Bytes),
    Relay(Bytes),
    Ping([u8; 8]),
    Pong([u8; 8]),
}

impl TlsFrame {
    fn payload_len(&self) -> usize {
        match self {
            Self::Challenge(_) => TLS_CHALLENGE_LEN,
            Self::Authenticate(_) => 128,
            Self::Ready => 0,
            Self::Signal(payload) | Self::Relay(payload) => payload.len(),
            Self::Ping(_) | Self::Pong(_) => 8,
        }
    }

    fn encoded_parts(&self) -> ([&[u8]; 4], usize) {
        let mut parts: [&[u8]; 4] = [&[], &[], &[], &[]];
        let count = match self {
            Self::Challenge(challenge) => {
                parts[0] = challenge;
                1
            }
            Self::Authenticate(auth) => {
                parts[0] = &auth.network_id;
                parts[1] = auth.node_id.as_bytes();
                parts[2] = &auth.ed25519_public;
                parts[3] = &auth.signature;
                4
            }
            Self::Ready => 0,
            Self::Signal(payload) | Self::Relay(payload) => {
                parts[0] = payload;
                1
            }
            Self::Ping(nonce) | Self::Pong(nonce) => {
                parts[0] = nonce;
                1
            }
        };
        (parts, count)
    }

    fn encode_header(
        &self,
    ) -> Result<[u8; TLS_FRAME_HEADER_LEN], RelayError> {
        let len = self.payload_len();
        if matches!(self, Self::Signal(_) | Self::Relay(_)) {
            ensure_frame_len(len)?;
        }
        let kind = match self {
            Self::Challenge(_) => 1,
            Self::Authenticate(_) => 2,
            Self::Ready => 3,
            Self::Signal(_) => 0x10,
            Self::Relay(_) => 0x20,
            Self::Ping(_) => 0x30,
            Self::Pong(_) => 0x31,
        };
        let mut header = [0u8; TLS_FRAME_HEADER_LEN];
        header[..4].copy_from_slice(&TLS_RELAY_MAGIC);
        header[4] = TLS_RELAY_VERSION;
        header[5] = kind;
        header[6..].copy_from_slice(&(len as u32).to_be_bytes());
        Ok(header)
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), RelayError> {
        out.extend_from_slice(&self.encode_header()?);
        let (parts, count) = self.encoded_parts();
        for part in &parts[..count] {
            out.extend_from_slice(part);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, RelayError> {
        let mut out =
            Vec::with_capacity(TLS_FRAME_HEADER_LEN + self.payload_len());
        self.encode_into(&mut out)?;
        Ok(out)
    }

    fn validate_bytes(
        bytes: &[u8],
    ) -> Result<(u8, usize), RelayError> {
        if bytes.len() < TLS_FRAME_HEADER_LEN {
            return Err(RelayError::Protocol("frame header too short"));
        }
        if bytes[..4] != TLS_RELAY_MAGIC {
            return Err(RelayError::Protocol("bad frame magic"));
        }
        if bytes[4] != TLS_RELAY_VERSION {
            return Err(RelayError::Protocol("unsupported frame version"));
        }
        let kind = bytes[5];
        let len = u32::from_be_bytes(bytes[6..10].try_into().unwrap()) as usize;
        ensure_frame_len(len)?;
        if bytes.len() != TLS_FRAME_HEADER_LEN + len {
            return Err(RelayError::Protocol("frame length mismatch"));
        }
        Ok((kind, len))
    }

    pub fn decode_owned(bytes: Bytes) -> Result<Self, RelayError> {
        let (kind, len) = Self::validate_bytes(&bytes)?;
        let payload = bytes.slice(TLS_FRAME_HEADER_LEN..);
        match kind {
            1 if len == TLS_CHALLENGE_LEN => Ok(Self::Challenge(
                payload.as_ref().try_into().unwrap(),
            )),
            2 if len == 128 => Ok(Self::Authenticate(
                decode_authentication(&payload),
            )),
            3 if len == 0 => Ok(Self::Ready),
            0x10 => Ok(Self::Signal(payload)),
            0x20 => Ok(Self::Relay(payload)),
            0x30 if len == 8 => Ok(Self::Ping(
                payload.as_ref().try_into().unwrap(),
            )),
            0x31 if len == 8 => Ok(Self::Pong(
                payload.as_ref().try_into().unwrap(),
            )),
            _ => Err(RelayError::Protocol(
                "invalid frame kind or length",
            )),
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RelayError> {
        let (kind, len) = Self::validate_bytes(bytes)?;
        let payload = &bytes[TLS_FRAME_HEADER_LEN..];
        match kind {
            1 if len == TLS_CHALLENGE_LEN => Ok(Self::Challenge(
                payload.try_into().unwrap(),
            )),
            2 if len == 128 => Ok(Self::Authenticate(
                decode_authentication(payload),
            )),
            3 if len == 0 => Ok(Self::Ready),
            0x10 => Ok(Self::Signal(Bytes::copy_from_slice(payload))),
            0x20 => Ok(Self::Relay(Bytes::copy_from_slice(payload))),
            0x30 if len == 8 => Ok(Self::Ping(payload.try_into().unwrap())),
            0x31 if len == 8 => Ok(Self::Pong(payload.try_into().unwrap())),
            _ => Err(RelayError::Protocol("invalid frame kind or length")),
        }
    }
}

fn decode_authentication(payload: &[u8]) -> TlsAuthentication {
    let mut network_id = [0u8; 16];
    network_id.copy_from_slice(&payload[..16]);
    let mut node_id = [0u8; 16];
    node_id.copy_from_slice(&payload[16..32]);
    let mut ed25519_public = [0u8; 32];
    ed25519_public.copy_from_slice(&payload[32..64]);
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&payload[64..128]);
    TlsAuthentication {
        network_id,
        node_id: NodeId(node_id),
        ed25519_public,
        signature,
    }
}

fn ensure_frame_len(len: usize) -> Result<(), RelayError> {
    if len > MAX_TLS_FRAME_LEN {
        Err(RelayError::FrameTooLarge)
    } else {
        Ok(())
    }
}

fn authentication_message(
    challenge: &[u8; TLS_CHALLENGE_LEN],
    network_id: &[u8; 16],
    node_id: NodeId,
) -> Vec<u8> {
    let mut message = Vec::with_capacity(
        TLS_AUTH_DOMAIN.len() + TLS_CHALLENGE_LEN + 16 + 16,
    );
    message.extend_from_slice(TLS_AUTH_DOMAIN);
    message.extend_from_slice(challenge);
    message.extend_from_slice(network_id);
    message.extend_from_slice(node_id.as_bytes());
    message
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &TlsFrame,
) -> Result<(), RelayError> {
    let header = frame.encode_header()?;
    let (parts, count) = frame.encoded_parts();
    writer.write_all(&header).await?;
    for part in &parts[..count] {
        writer.write_all(part).await?;
    }
    writer.flush().await?;
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<TlsFrame, RelayError> {
    let mut header = [0u8; TLS_FRAME_HEADER_LEN];
    reader.read_exact(&mut header).await?;
    if header[..4] != TLS_RELAY_MAGIC {
        return Err(RelayError::Protocol("bad frame magic"));
    }
    if header[4] != TLS_RELAY_VERSION {
        return Err(RelayError::Protocol("unsupported frame version"));
    }
    let len = u32::from_be_bytes(header[6..10].try_into().unwrap()) as usize;
    ensure_frame_len(len)?;
    let mut encoded = Vec::with_capacity(TLS_FRAME_HEADER_LEN + len);
    encoded.extend_from_slice(&header);
    encoded.resize(TLS_FRAME_HEADER_LEN + len, 0);
    reader.read_exact(&mut encoded[TLS_FRAME_HEADER_LEN..]).await?;
    TlsFrame::decode_owned(Bytes::from(encoded))
}

pub fn certificate_sha256(certificate_der: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(certificate_der);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn load_certificates(path: &Path) -> Result<Vec<Vec<u8>>, RelayError> {
    let bytes = read_tls_material(path)?;
    let mut reader = Cursor::new(bytes);
    let certificates = rustls_pemfile::certs(&mut reader)?;
    if certificates.is_empty() {
        return Err(RelayError::InvalidTlsMaterial(
            "certificate file contains no certificates".to_string(),
        ));
    }
    Ok(certificates)
}

pub fn load_server_tls_config(
    certificate_path: &Path,
    private_key_path: &Path,
) -> Result<Arc<ServerConfig>, RelayError> {
    let certificates = load_certificates(certificate_path)?;
    let key_bytes = read_tls_material(private_key_path)?;
    let key = parse_private_key(&key_bytes)?;
    build_server_tls_config(
        certificates.into_iter().map(CertificateDer::from).collect(),
        key,
        &[TLS_ALPN],
    )
}

pub fn load_server_websocket_tls_config(
    certificate_path: &Path,
    private_key_path: &Path,
) -> Result<Arc<ServerConfig>, RelayError> {
    let certificates = load_certificates(certificate_path)?;
    let key_bytes = read_tls_material(private_key_path)?;
    let key = parse_private_key(&key_bytes)?;
    build_server_tls_config(
        certificates.into_iter().map(CertificateDer::from).collect(),
        key,
        &[TLS_H2_ALPN, TLS_WEB_ALPN],
    )
}

/// 同一 TLS 端点按客户端 ALPN 同时提供原始中继与 WSS 中继。
pub fn load_server_unified_tls_config(
    certificate_path: &Path,
    private_key_path: &Path,
) -> Result<Arc<ServerConfig>, RelayError> {
    let certificates = load_certificates(certificate_path)?;
    let key_bytes = read_tls_material(private_key_path)?;
    let key = parse_private_key(&key_bytes)?;
    build_server_tls_config(
        certificates.into_iter().map(CertificateDer::from).collect(),
        key,
        &[TLS_H2_ALPN, TLS_WEB_ALPN, TLS_ALPN],
    )
}

fn read_tls_material(path: &Path) -> Result<Vec<u8>, RelayError> {
    let file = File::open(path)?;
    let mut bytes = Vec::new();
    file.take((MAX_TLS_MATERIAL_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_TLS_MATERIAL_BYTES {
        return Err(RelayError::InvalidTlsMaterial(format!(
            "{} exceeds the 4 MiB size limit",
            path.display()
        )));
    }
    Ok(bytes)
}

fn parse_private_key(bytes: &[u8]) -> Result<PrivateKeyDer<'static>, RelayError> {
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
    Err(RelayError::InvalidTlsMaterial(
        "private key file contains no supported key".to_string(),
    ))
}

pub fn server_tls_config(
    certificates: Vec<Vec<u8>>,
    private_key_pkcs8: Vec<u8>,
) -> Result<Arc<ServerConfig>, RelayError> {
    let chain = certificates
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(private_key_pkcs8));
    build_server_tls_config(chain, key, &[TLS_ALPN])
}

fn build_server_tls_config(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    alpns: &[&[u8]],
) -> Result<Arc<ServerConfig>, RelayError> {
    if chain.is_empty() {
        return Err(RelayError::InvalidTlsMaterial(
            "certificate chain is empty".to_string(),
        ));
    }
    let provider = Arc::new(rustls_pure::provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    config.alpn_protocols =
        alpns.iter().map(|alpn| alpn.to_vec()).collect();
    Ok(Arc::new(config))
}

pub fn client_tls_config(
    trust: &TlsTrust,
) -> Result<Arc<ClientConfig>, RelayError> {
    client_tls_config_with_alpn(trust, TLS_ALPN)
}

pub fn client_websocket_tls_config(
    trust: &TlsTrust,
) -> Result<Arc<ClientConfig>, RelayError> {
    client_tls_config_with_alpn(trust, TLS_WEB_ALPN)
}

pub fn client_h2_tls_config(
    trust: &TlsTrust,
) -> Result<Arc<ClientConfig>, RelayError> {
    client_tls_config_with_alpn(trust, TLS_H2_ALPN)
}

fn client_tls_config_with_alpn(
    trust: &TlsTrust,
    alpn: &[u8],
) -> Result<Arc<ClientConfig>, RelayError> {
    let provider = Arc::new(rustls_pure::provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let mut config = match trust {
        TlsTrust::SystemRoots => {
            let mut roots = RootCertStore::empty();
            roots.roots.extend_from_slice(&webpki_roots::TLS_SERVER_ROOTS);
            builder
                .with_root_certificates(roots)
                .with_no_client_auth()
        }
        TlsTrust::CaDer(certificates) => {
            if certificates.is_empty() {
                return Err(RelayError::InvalidTlsMaterial(
                    "CA file contains no certificates".to_string(),
                ));
            }
            let mut roots = RootCertStore::empty();
            let mut added = 0usize;
            for certificate in certificates {
                roots
                    .add(CertificateDer::from(certificate.clone()))
                    .map_err(|error| {
                        RelayError::InvalidTlsMaterial(error.to_string())
                    })?;
                added += 1;
            }
            if added == 0 {
                return Err(RelayError::InvalidTlsMaterial(
                    "CA file contains no usable trust anchors".to_string(),
                ));
            }
            builder
                .with_root_certificates(roots)
                .with_no_client_auth()
        }
        TlsTrust::ServerPin(pin) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedVerifier {
                expected: *pin,
                provider,
            }))
            .with_no_client_auth(),
    };
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct PinnedVerifier {
    expected: [u8; 32],
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let actual = certificate_sha256(end_entity.as_ref());
        if bool::from(actual.ct_eq(&self.expected)) {
            Ok(ServerCertVerified::assertion())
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
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::General(
            "TLS 1.2 is disabled for pinned relay connections".to_string(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, RustlsError> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_codec_roundtrips_and_rejects_bad_lengths() {
        let frames = [
            TlsFrame::Challenge([7u8; 32]),
            TlsFrame::Ready,
            TlsFrame::Signal(vec![1, 2, 3].into()),
            TlsFrame::Relay(vec![9; 2048].into()),
            TlsFrame::Ping([4u8; 8]),
            TlsFrame::Pong([5u8; 8]),
        ];
        for frame in frames {
            let encoded = frame.encode().unwrap();
            assert_eq!(TlsFrame::decode(&encoded).unwrap(), frame);
        }
        let mut encoded =
            TlsFrame::Signal(vec![1].into()).encode().unwrap();
        encoded[5] = 0xff;
        assert!(TlsFrame::decode(&encoded).is_err());
    }

    #[test]
    fn authentication_binds_challenge_network_and_node() {
        let identity = Identity::from_seed([7u8; 32]);
        let challenge = [9u8; 32];
        let auth = TlsAuthentication::sign(&identity, &challenge, [3u8; 16]);
        auth.verify(&challenge).unwrap();
        assert!(auth.verify(&[8u8; 32]).is_err());
        let encoded = TlsFrame::Authenticate(auth).encode().unwrap();
        assert!(matches!(
            TlsFrame::decode(&encoded).unwrap(),
            TlsFrame::Authenticate(_)
        ));
    }

    #[test]
    fn oversized_tls_material_is_rejected() {
        let path = std::env::temp_dir().join(format!(
            "bincore-relay-oversized-{}-{:016x}.pem",
            std::process::id(),
            rand::random::<u64>()
        ));
        let file = File::create(&path).unwrap();
        file.set_len((MAX_TLS_MATERIAL_BYTES + 1) as u64).unwrap();
        drop(file);
        assert!(matches!(
            load_certificates(&path),
            Err(RelayError::InvalidTlsMaterial(_))
        ));
        let _ = std::fs::remove_file(path);
    }
}
