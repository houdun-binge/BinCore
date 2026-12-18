//! 受限网络下的 HTTP 轮询中继基础协议。
//!
//! 轮询模式把原本长连接的帧流拆成独立的 HTTP POST 请求，适合阻止 UDP、
//! WebSocket 或长连接的代理/CDN 环境。调用方仍需通过 TLS 或可信反向代理
//! 承载 HTTP 请求；每条认证请求使用独立的会话标识和签名挑战。

use std::collections::VecDeque;

use bytes::Bytes;
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
};

use crate::{
    RelayError, TlsAuthentication, TlsFrame, MAX_TLS_FRAME_LEN,
    TLS_RELAY_MAGIC, TLS_RELAY_VERSION,
};

pub const POLL_DEFAULT_PATH: &str = "/bincore/poll";
pub const POLL_PROTOCOL_MAGIC: [u8; 4] = *b"BCPL";
pub const POLL_TRANSPORT_VERSION: u8 = 1;
pub const POLL_TRANSPORT_MAX_MESSAGE_BYTES: usize = 512 * 1024;
pub const POLL_MAX_DATA_BYTES: usize = MAX_TLS_FRAME_LEN + 10;
pub const POLL_OUTBOX_MAX_BYTES: usize = 2 * 1024 * 1024;
pub const POLL_HTTP_MAX_HEADER_BYTES: usize = 16 * 1024;
pub const POLL_HTTP_MAX_BODY_BYTES: usize = 1024 * 1024;

pub fn validate_poll_path(path: &str) -> Result<(), String> {
    if !path.starts_with('/')
        || path.len() > 256
        || path
            .bytes()
            .any(|byte| byte <= 0x20 || byte == 0x7f || byte == b'?' || byte == b'#')
    {
        return Err(
            "poll path must start with '/' and contain no whitespace, query or fragment"
                .to_string(),
        );
    }
    Ok(())
}

const PROTOCOL_HEADER_LEN: usize = 6;
const TLS_FRAME_HEADER_LEN: usize = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PollErrorCode {
    Malformed = 1,
    NotFound = 2,
    Unauthorized = 3,
    TooLarge = 4,
    Busy = 5,
    Protocol = 6,
}

impl PollErrorCode {
    fn from_byte(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Malformed),
            2 => Some(Self::NotFound),
            3 => Some(Self::Unauthorized),
            4 => Some(Self::TooLarge),
            5 => Some(Self::Busy),
            6 => Some(Self::Protocol),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PollMessage {
    Open,
    Challenge {
        session_id: [u8; 16],
        challenge: [u8; 32],
    },
    Authenticate {
        session_id: [u8; 16],
        authentication: TlsAuthentication,
    },
    AuthResult {
        session_id: [u8; 16],
        accepted: bool,
    },
    Send {
        session_id: [u8; 16],
        sequence: u64,
        frames: Vec<u8>,
    },
    SendAck {
        session_id: [u8; 16],
        sequence: u64,
        accepted: bool,
    },
    Poll {
        session_id: [u8; 16],
        acknowledged_sequence: u64,
    },
    PollData {
        session_id: [u8; 16],
        sequence: u64,
        frames: Vec<u8>,
    },
    Close {
        session_id: [u8; 16],
    },
    Error {
        code: PollErrorCode,
    },
}

impl PollMessage {
    pub fn encode(&self) -> Result<Vec<u8>, RelayError> {
        let mut out = Vec::new();
        out.extend_from_slice(&POLL_PROTOCOL_MAGIC);
        out.push(POLL_TRANSPORT_VERSION);
        match self {
            Self::Open => out.push(1),
            Self::Challenge {
                session_id,
                challenge,
            } => {
                out.push(2);
                out.extend_from_slice(session_id);
                out.extend_from_slice(challenge);
            }
            Self::Authenticate {
                session_id,
                authentication,
            } => {
                out.push(3);
                out.extend_from_slice(session_id);
                out.extend_from_slice(&authentication.network_id);
                out.extend_from_slice(authentication.node_id.as_bytes());
                out.extend_from_slice(&authentication.ed25519_public);
                out.extend_from_slice(&authentication.signature);
            }
            Self::AuthResult {
                session_id,
                accepted,
            } => {
                out.push(4);
                out.extend_from_slice(session_id);
                out.push(u8::from(*accepted));
            }
            Self::Send {
                session_id,
                sequence,
                frames,
            } => {
                out.push(5);
                out.extend_from_slice(session_id);
                out.extend_from_slice(&sequence.to_be_bytes());
                encode_poll_data(&mut out, frames)?;
            }
            Self::SendAck {
                session_id,
                sequence,
                accepted,
            } => {
                out.push(6);
                out.extend_from_slice(session_id);
                out.extend_from_slice(&sequence.to_be_bytes());
                out.push(u8::from(*accepted));
            }
            Self::Poll {
                session_id,
                acknowledged_sequence,
            } => {
                out.push(7);
                out.extend_from_slice(session_id);
                out.extend_from_slice(&acknowledged_sequence.to_be_bytes());
            }
            Self::PollData {
                session_id,
                sequence,
                frames,
            } => {
                out.push(8);
                out.extend_from_slice(session_id);
                out.extend_from_slice(&sequence.to_be_bytes());
                encode_poll_data(&mut out, frames)?;
            }
            Self::Close { session_id } => {
                out.push(9);
                out.extend_from_slice(session_id);
            }
            Self::Error { code } => {
                out.push(10);
                out.push(*code as u8);
            }
        }
        if out.len() > POLL_TRANSPORT_MAX_MESSAGE_BYTES {
            return Err(RelayError::FrameTooLarge);
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RelayError> {
        if bytes.len() < PROTOCOL_HEADER_LEN {
            return Err(RelayError::Protocol(
                "poll message is too short",
            ));
        }
        if bytes.len() > POLL_TRANSPORT_MAX_MESSAGE_BYTES {
            return Err(RelayError::FrameTooLarge);
        }
        if bytes[..4] != POLL_PROTOCOL_MAGIC {
            return Err(RelayError::Protocol("bad poll message magic"));
        }
        if bytes[4] != POLL_TRANSPORT_VERSION {
            return Err(RelayError::Protocol(
                "unsupported poll message version",
            ));
        }
        let mut input = Reader::new(&bytes[5..]);
        let message = match input.u8()? {
            1 => Self::Open,
            2 => Self::Challenge {
                session_id: input.session_id()?,
                challenge: input.array32()?,
            },
            3 => {
                let session_id = input.session_id()?;
                let network_id = input.array16()?;
                let mut node_id = [0u8; 16];
                node_id.copy_from_slice(input.take(16)?);
                let ed25519_public = input.array32()?;
                let signature = input.take(64)?.try_into().map_err(
                    |_| RelayError::Protocol("poll authentication is truncated"),
                )?;
                Self::Authenticate {
                    session_id,
                    authentication: TlsAuthentication {
                        network_id,
                        node_id: bincore_proto::NodeId(node_id),
                        ed25519_public,
                        signature,
                    },
                }
            }
            4 => Self::AuthResult {
                session_id: input.session_id()?,
                accepted: input.bool()?,
            },
            5 => {
                let session_id = input.session_id()?;
                let sequence = input.u64()?;
                let frames = decode_poll_data(&mut input)?;
                Self::Send {
                    session_id,
                    sequence,
                    frames,
                }
            }
            6 => Self::SendAck {
                session_id: input.session_id()?,
                sequence: input.u64()?,
                accepted: input.bool()?,
            },
            7 => Self::Poll {
                session_id: input.session_id()?,
                acknowledged_sequence: input.u64()?,
            },
            8 => {
                let session_id = input.session_id()?;
                let sequence = input.u64()?;
                let frames = decode_poll_data(&mut input)?;
                Self::PollData {
                    session_id,
                    sequence,
                    frames,
                }
            }
            9 => Self::Close {
                session_id: input.session_id()?,
            },
            10 => {
                let code = PollErrorCode::from_byte(input.u8()?)
                    .ok_or(RelayError::Protocol(
                        "unknown poll error code",
                    ))?;
                Self::Error { code }
            }
            _ => {
                return Err(RelayError::Protocol(
                    "unknown poll message kind",
                ))
            }
        };
        if !input.is_empty() {
            return Err(RelayError::Protocol(
                "trailing bytes after poll message",
            ));
        }
        Ok(message)
    }
}

fn encode_poll_data(
    out: &mut Vec<u8>,
    frames: &[u8],
) -> Result<(), RelayError> {
    if frames.len() > POLL_MAX_DATA_BYTES {
        return Err(RelayError::FrameTooLarge);
    }
    if !frames.is_empty() {
        let parsed = decode_poll_tls_frames(frames)?;
        if parsed.is_empty() {
            return Err(RelayError::Protocol(
                "poll data must contain at least one frame",
            ));
        }
    }
    out.extend_from_slice(&(frames.len() as u32).to_be_bytes());
    out.extend_from_slice(frames);
    Ok(())
}

fn decode_poll_data(input: &mut Reader<'_>) -> Result<Vec<u8>, RelayError> {
    let length = input.u32()? as usize;
    if length > POLL_MAX_DATA_BYTES {
        return Err(RelayError::FrameTooLarge);
    }
    let frames = input.take(length)?.to_vec();
    if !frames.is_empty() {
        decode_poll_tls_frames(&frames)?;
    }
    Ok(frames)
}

pub fn encode_poll_tls_frames(
    frames: &[TlsFrame],
) -> Result<Vec<u8>, RelayError> {
    let mut out = Vec::new();
    for frame in frames {
        frame.encode_into(&mut out)?;
        if out.len() > POLL_MAX_DATA_BYTES {
            return Err(RelayError::FrameTooLarge);
        }
    }
    Ok(out)
}

pub fn decode_poll_tls_frames(
    bytes: &[u8],
) -> Result<Vec<TlsFrame>, RelayError> {
    let mut frames = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let end = next_poll_tls_frame_end(bytes, offset)?;
        frames.push(TlsFrame::decode(&bytes[offset..end])?);
        offset = end;
    }
    Ok(frames)
}

pub fn decode_poll_tls_frames_owned(
    bytes: Bytes,
) -> Result<Vec<TlsFrame>, RelayError> {
    let mut frames = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let end = next_poll_tls_frame_end(&bytes, offset)?;
        frames.push(TlsFrame::decode_owned(bytes.slice(offset..end))?);
        offset = end;
    }
    Ok(frames)
}

fn next_poll_tls_frame_end(
    bytes: &[u8],
    offset: usize,
) -> Result<usize, RelayError> {
    if bytes.len() - offset < TLS_FRAME_HEADER_LEN {
        return Err(RelayError::Protocol(
            "poll frame header is truncated",
        ));
    }
    if bytes[offset..offset + 4] != TLS_RELAY_MAGIC
        || bytes[offset + 4] != TLS_RELAY_VERSION
    {
        return Err(RelayError::Protocol(
            "invalid relay frame inside poll payload",
        ));
    }
    let length = u32::from_be_bytes(
        bytes[offset + 6..offset + 10].try_into().map_err(|_| {
            RelayError::Protocol("invalid relay frame length")
        })?,
    ) as usize;
    if length > MAX_TLS_FRAME_LEN {
        return Err(RelayError::FrameTooLarge);
    }
    let total = TLS_FRAME_HEADER_LEN
        .checked_add(length)
        .ok_or(RelayError::FrameTooLarge)?;
    let end = offset
        .checked_add(total)
        .ok_or(RelayError::FrameTooLarge)?;
    if end > bytes.len() {
        return Err(RelayError::Protocol(
            "poll frame body is truncated",
        ));
    }
    Ok(end)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct QueuedFrame {
    encoded: Vec<u8>,
}

pub struct PollOutbox {
    queued: VecDeque<QueuedFrame>,
    queued_bytes: usize,
    next_sequence: u64,
    last_sequence: u64,
    last_batch: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollBatch {
    pub sequence: u64,
    pub frames: Vec<u8>,
}

impl Default for PollOutbox {
    fn default() -> Self {
        Self::new()
    }
}

impl PollOutbox {
    pub fn new() -> Self {
        Self {
            queued: VecDeque::new(),
            queued_bytes: 0,
            next_sequence: 1,
            last_sequence: 0,
            last_batch: Vec::new(),
        }
    }

    pub fn push(&mut self, frame: TlsFrame) -> Result<(), RelayError> {
        let encoded = frame.encode()?;
        if self.queued_bytes.saturating_add(encoded.len())
            > POLL_OUTBOX_MAX_BYTES
        {
            return Err(RelayError::FrameTooLarge);
        }
        self.queued_bytes += encoded.len();
        self.queued.push_back(QueuedFrame { encoded });
        Ok(())
    }

    pub fn queued_frames(&self) -> usize {
        self.queued.len()
    }

    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }

    pub fn last_sequence(&self) -> u64 {
        self.last_sequence
    }

    pub fn poll(&mut self, acknowledged_sequence: u64) -> PollBatch {
        if self.last_sequence != 0
            && acknowledged_sequence < self.last_sequence
            && !self.last_batch.is_empty()
        {
            return PollBatch {
                sequence: self.last_sequence,
                frames: self.last_batch.clone(),
            };
        }
        let mut frames = Vec::new();
        while let Some(front) = self.queued.front() {
            if !frames.is_empty()
                && frames.len() + front.encoded.len() > POLL_MAX_DATA_BYTES
            {
                break;
            }
            let Some(frame) = self.queued.pop_front() else {
                break;
            };
            self.queued_bytes -= frame.encoded.len();
            frames.extend_from_slice(&frame.encoded);
        }
        if frames.is_empty() {
            return PollBatch {
                sequence: self.last_sequence,
                frames: Vec::new(),
            };
        }
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        self.last_sequence = sequence;
        self.last_batch = frames.clone();
        PollBatch { sequence, frames }
    }

    pub fn acknowledge(&mut self, sequence: u64) {
        if sequence >= self.last_sequence {
            self.last_batch.clear();
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollHttpRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl PollHttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl PollHttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

pub fn parse_poll_http_request(
    bytes: &[u8],
) -> Result<PollHttpRequest, RelayError> {
    let (header_end, headers) = split_http_head(bytes)?;
    let mut lines = headers.split("\r\n");
    let request_line = lines
        .next()
        .ok_or(RelayError::Protocol("missing HTTP request line"))?;
    let mut parts = request_line.split(' ');
    let method = parts
        .next()
        .filter(|value| !value.is_empty())
        .ok_or(RelayError::Protocol("missing HTTP method"))?;
    let path = parts
        .next()
        .filter(|value| value.starts_with('/'))
        .ok_or(RelayError::Protocol("invalid HTTP request path"))?;
    let version = parts
        .next()
        .ok_or(RelayError::Protocol("missing HTTP version"))?;
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") || parts.next().is_some()
    {
        return Err(RelayError::Protocol("invalid HTTP request line"));
    }
    let header_list = parse_headers(lines)?;
    let content_length = parse_content_length(&header_list)?;
    if has_chunked_encoding(&header_list) {
        return Err(RelayError::Protocol(
            "chunked poll request bodies are not supported",
        ));
    }
    if content_length > POLL_HTTP_MAX_BODY_BYTES {
        return Err(RelayError::FrameTooLarge);
    }
    let body = bytes
        .get(header_end..header_end + content_length)
        .ok_or(RelayError::Protocol("HTTP request body is truncated"))?
        .to_vec();
    if bytes.len() != header_end + content_length {
        return Err(RelayError::Protocol(
            "unexpected bytes after HTTP request body",
        ));
    }
    Ok(PollHttpRequest {
        method: method.to_string(),
        path: path.to_string(),
        headers: header_list,
        body,
    })
}

pub fn parse_poll_http_response(
    bytes: &[u8],
) -> Result<PollHttpResponse, RelayError> {
    let (header_end, headers) = split_http_head(bytes)?;
    let mut lines = headers.split("\r\n");
    let status_line = lines
        .next()
        .ok_or(RelayError::Protocol("missing HTTP status line"))?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts
        .next()
        .ok_or(RelayError::Protocol("missing HTTP version"))?;
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(RelayError::Protocol("invalid HTTP version"));
    }
    let status = parts
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|value| (100..=599).contains(value))
        .ok_or(RelayError::Protocol("invalid HTTP status code"))?;
    let header_list = parse_headers(lines)?;
    let body_bytes = &bytes[header_end..];
    let body = if has_chunked_encoding(&header_list) {
        decode_chunked_body(body_bytes)?
    } else {
        let content_length = parse_content_length(&header_list)?;
        if content_length > POLL_HTTP_MAX_BODY_BYTES {
            return Err(RelayError::FrameTooLarge);
        }
        if body_bytes.len() != content_length {
            return Err(RelayError::Protocol(
                "HTTP response body length mismatch",
            ));
        }
        body_bytes.to_vec()
    };
    if body.len() > POLL_HTTP_MAX_BODY_BYTES {
        return Err(RelayError::FrameTooLarge);
    }
    Ok(PollHttpResponse {
        status,
        headers: header_list,
        body,
    })
}

pub fn encode_poll_http_request(
    host: &str,
    path: &str,
    body: &[u8],
) -> Result<Vec<u8>, RelayError> {
    if host.is_empty()
        || host.contains(['\r', '\n'])
        || !path.starts_with('/')
        || path.contains(['\r', '\n'])
    {
        return Err(RelayError::Protocol("invalid HTTP request headers"));
    }
    if body.len() > POLL_HTTP_MAX_BODY_BYTES {
        return Err(RelayError::FrameTooLarge);
    }
    let mut out = Vec::new();
    out.extend_from_slice(
        format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: keep-alive\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(body);
    Ok(out)
}

pub fn encode_poll_http_response(
    status: u16,
    body: &[u8],
) -> Result<Vec<u8>, RelayError> {
    if !(100..=599).contains(&status) {
        return Err(RelayError::Protocol("invalid HTTP status code"));
    }
    if body.len() > POLL_HTTP_MAX_BODY_BYTES {
        return Err(RelayError::FrameTooLarge);
    }
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let mut out = Vec::new();
    out.extend_from_slice(
        format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: keep-alive\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(body);
    Ok(out)
}

pub async fn write_poll_http_request<W: AsyncWrite + Unpin>(
    writer: &mut W,
    host: &str,
    path: &str,
    body: &[u8],
) -> Result<(), RelayError> {
    let encoded = encode_poll_http_request(host, path, body)?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn write_poll_http_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    body: &[u8],
) -> Result<(), RelayError> {
    let encoded = encode_poll_http_response(status, body)?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_poll_http_request<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<PollHttpRequest, RelayError> {
    let bytes = read_http_message(reader).await?;
    parse_poll_http_request(&bytes)
}

pub async fn read_poll_http_response<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<PollHttpResponse, RelayError> {
    let bytes = read_http_message(reader).await?;
    parse_poll_http_response(&bytes)
}

async fn read_http_message<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Vec<u8>, RelayError> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let read = reader.read(&mut chunk).await?;
        if read == 0 {
            return Err(RelayError::Protocol(
                "HTTP message ended before headers completed",
            ));
        }
        bytes.extend_from_slice(&chunk[..read]);
        if let Some(position) = find_header_end(&bytes) {
            break position;
        }
        if bytes.len() > POLL_HTTP_MAX_HEADER_BYTES {
            return Err(RelayError::FrameTooLarge);
        }
    };
    if header_end > POLL_HTTP_MAX_HEADER_BYTES {
        return Err(RelayError::FrameTooLarge);
    }
    let header_text = std::str::from_utf8(&bytes[..header_end - 4])
        .map_err(|_| RelayError::Protocol("HTTP headers are not UTF-8"))?;
    let header_list = parse_headers(header_text.split("\r\n").skip(1))?;
    if has_chunked_encoding(&header_list) {
        let limit = header_end + POLL_HTTP_MAX_BODY_BYTES + 64 * 1024;
        while decode_chunked_body(&bytes[header_end..]).is_err() {
            let read = reader.read(&mut chunk).await?;
            if read == 0 {
                return Err(RelayError::Protocol(
                    "chunked HTTP body ended early",
                ));
            }
            bytes.extend_from_slice(&chunk[..read]);
            if bytes.len() > limit {
                return Err(RelayError::FrameTooLarge);
            }
        }
        return Ok(bytes);
    }
    let content_length = parse_content_length(&header_list)?;
    if content_length > POLL_HTTP_MAX_BODY_BYTES {
        return Err(RelayError::FrameTooLarge);
    }
    let total = header_end
        .checked_add(content_length)
        .ok_or(RelayError::FrameTooLarge)?;
    while bytes.len() < total {
        let read = reader.read(&mut chunk).await?;
        if read == 0 {
            return Err(RelayError::Protocol(
                "HTTP body ended early",
            ));
        }
        bytes.extend_from_slice(&chunk[..read]);
    }
    if bytes.len() != total {
        return Err(RelayError::Protocol(
            "unexpected bytes after HTTP body",
        ));
    }
    Ok(bytes)
}

fn split_http_head(
    bytes: &[u8],
) -> Result<(usize, &str), RelayError> {
    let header_end = find_header_end(bytes)
        .ok_or(RelayError::Protocol("HTTP headers are incomplete"))?;
    if header_end > POLL_HTTP_MAX_HEADER_BYTES {
        return Err(RelayError::FrameTooLarge);
    }
    let text = std::str::from_utf8(&bytes[..header_end - 4])
        .map_err(|_| RelayError::Protocol("HTTP headers are not UTF-8"))?;
    Ok((header_end, text))
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 4)
}

fn parse_headers<'a>(
    lines: impl Iterator<Item = &'a str>,
) -> Result<Vec<(String, String)>, RelayError> {
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if headers.len() >= 64 {
            return Err(RelayError::Protocol("too many HTTP headers"));
        }
        let (name, value) = line.split_once(':').ok_or(RelayError::Protocol(
            "malformed HTTP header line",
        ))?;
        if name.is_empty()
            || !name.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || byte == b'-'
            })
        {
            return Err(RelayError::Protocol("invalid HTTP header name"));
        }
        headers.push((name.to_string(), value.trim().to_string()));
    }
    Ok(headers)
}

fn parse_content_length(
    headers: &[(String, String)],
) -> Result<usize, RelayError> {
    let mut length = None;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            let parsed = value
                .parse::<usize>()
                .map_err(|_| RelayError::Protocol("invalid content-length"))?;
            if length.replace(parsed).is_some() {
                return Err(RelayError::Protocol(
                    "duplicate content-length header",
                ));
            }
        }
    }
    Ok(length.unwrap_or(0))
}

fn has_chunked_encoding(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("transfer-encoding")
            && value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
    })
}

fn decode_chunked_body(bytes: &[u8]) -> Result<Vec<u8>, RelayError> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    loop {
        let line_end = bytes[offset..]
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or(RelayError::Protocol("truncated HTTP chunk header"))?
            + offset;
        let size_text = std::str::from_utf8(&bytes[offset..line_end])
            .map_err(|_| RelayError::Protocol("invalid HTTP chunk size"))?;
        let size_text = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| RelayError::Protocol("invalid HTTP chunk size"))?;
        offset = line_end + 2;
        if size == 0 {
            return if bytes.get(offset..offset + 2)
                == Some(&b"\r\n"[..])
                || bytes.get(offset..).is_some_and(|rest| rest.is_empty())
            {
                Ok(out)
            } else {
                Err(RelayError::Protocol(
                    "HTTP trailers are not supported",
                ))
            };
        }
        let end = offset
            .checked_add(size)
            .ok_or(RelayError::FrameTooLarge)?;
        if end + 2 > bytes.len() {
            return Err(RelayError::Protocol("truncated HTTP chunk"));
        }
        if out.len().saturating_add(size) > POLL_HTTP_MAX_BODY_BYTES {
            return Err(RelayError::FrameTooLarge);
        }
        out.extend_from_slice(&bytes[offset..end]);
        if bytes[end..end + 2] != *b"\r\n" {
            return Err(RelayError::Protocol(
                "invalid HTTP chunk terminator",
            ));
        }
        offset = end + 2;
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn is_empty(&self) -> bool {
        self.offset == self.bytes.len()
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], RelayError> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or(RelayError::Protocol("poll message length overflow"))?;
        if end > self.bytes.len() {
            return Err(RelayError::Protocol("truncated poll message"));
        }
        let out = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, RelayError> {
        Ok(self.take(1)?[0])
    }

    fn bool(&mut self) -> Result<bool, RelayError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(RelayError::Protocol("invalid poll boolean")),
        }
    }

    fn u32(&mut self) -> Result<u32, RelayError> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes(
            bytes.try_into().map_err(|_| {
                RelayError::Protocol("truncated poll counter")
            })?,
        ))
    }

    fn u64(&mut self) -> Result<u64, RelayError> {
        let bytes = self.take(8)?;
        Ok(u64::from_be_bytes(
            bytes.try_into().map_err(|_| {
                RelayError::Protocol("truncated poll sequence")
            })?,
        ))
    }

    fn array16(&mut self) -> Result<[u8; 16], RelayError> {
        self.take(16)?
            .try_into()
            .map_err(|_| RelayError::Protocol("truncated poll identifier"))
    }

    fn array32(&mut self) -> Result<[u8; 32], RelayError> {
        self.take(32)?
            .try_into()
            .map_err(|_| RelayError::Protocol("truncated poll challenge"))
    }

    fn session_id(&mut self) -> Result<[u8; 16], RelayError> {
        self.array16()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bincore_crypto::Identity;
    use bincore_proto::NodeId;

    fn session() -> [u8; 16] {
        [7u8; 16]
    }

    fn authentication() -> TlsAuthentication {
        let identity = Identity::from_seed([3u8; 32]);
        TlsAuthentication::sign(&identity, &[9u8; 32], [5u8; 16])
    }

    #[test]
    fn poll_messages_round_trip_and_reject_invalid_frames() {
        let authentication = authentication();
        let frames =
            encode_poll_tls_frames(&[TlsFrame::Relay(
                vec![1, 2, 3].into(),
            )])
                .expect("frames");
        let messages = [
            PollMessage::Open,
            PollMessage::Challenge {
                session_id: session(),
                challenge: [9u8; 32],
            },
            PollMessage::Authenticate {
                session_id: session(),
                authentication,
            },
            PollMessage::AuthResult {
                session_id: session(),
                accepted: true,
            },
            PollMessage::Send {
                session_id: session(),
                sequence: 4,
                frames: frames.clone(),
            },
            PollMessage::SendAck {
                session_id: session(),
                sequence: 4,
                accepted: true,
            },
            PollMessage::Poll {
                session_id: session(),
                acknowledged_sequence: 3,
            },
            PollMessage::PollData {
                session_id: session(),
                sequence: 4,
                frames,
            },
            PollMessage::Close {
                session_id: session(),
            },
            PollMessage::Error {
                code: PollErrorCode::Unauthorized,
            },
        ];
        for message in messages {
            let encoded = message.encode().expect("encode");
            assert_eq!(
                PollMessage::decode(&encoded).expect("decode"),
                message
            );
        }

        let bad = PollMessage::Send {
            session_id: session(),
            sequence: 1,
            frames: vec![0u8; 12],
        };
        assert!(bad.encode().is_err());
        let mut raw = PollMessage::Open.encode().expect("open");
        raw[0] ^= 1;
        assert!(PollMessage::decode(&raw).is_err());
    }

    #[test]
    fn outbox_retains_unacknowledged_batch_and_splits_large_batches() {
        let mut outbox = PollOutbox::new();
        let payload = vec![0xabu8; 60 * 1024];
        for index in 0..8u8 {
            let mut payload = payload.clone();
            payload[0] = index;
            outbox
                .push(TlsFrame::Relay(payload.clone().into()))
                .expect("push");
        }
        let first = outbox.poll(0);
        assert_eq!(first.sequence, 1);
        assert!(!first.frames.is_empty());
        let frames = decode_poll_tls_frames(&first.frames).expect("frames");
        assert!(frames.len() >= 4);
        let second = outbox.poll(0);
        assert_eq!(second, first);
        let next = outbox.poll(first.sequence);
        assert_eq!(next.sequence, 2);
        assert_ne!(next.frames, first.frames);
        assert_eq!(decode_poll_tls_frames(&second.frames).unwrap().len(), frames.len());
        outbox.acknowledge(2);
        let empty = outbox.poll(2);
        assert!(empty.frames.is_empty());
    }

    #[test]
    fn outbox_rejects_oversized_queue() {
        let mut outbox = PollOutbox::new();
        let payload = vec![0x11u8; 100 * 1024];
        for _ in 0..20 {
            outbox
                .push(TlsFrame::Relay(payload.clone().into()))
                .unwrap();
        }
        assert!(matches!(
            outbox.push(TlsFrame::Relay(payload.into())),
            Err(RelayError::FrameTooLarge)
        ));
    }

    #[test]
    fn outbox_and_poll_message_accept_a_maximum_size_relay_frame() {
        let mut outbox = PollOutbox::new();
        outbox
            .push(TlsFrame::Relay(
                vec![0x5a; MAX_TLS_FRAME_LEN].into(),
            ))
            .expect("push maximum frame");
        let batch = outbox.poll(0);
        assert_eq!(batch.sequence, 1);
        let message = PollMessage::PollData {
            session_id: session(),
            sequence: batch.sequence,
            frames: batch.frames,
        };
        let encoded = message.encode().expect("encode maximum poll data");
        assert_eq!(
            PollMessage::decode(&encoded).expect("decode maximum poll data"),
            message
        );
    }

    #[test]
    fn http_request_and_chunked_response_codecs_round_trip() {
        let body = PollMessage::Open.encode().expect("open");
        let request_bytes =
            encode_poll_http_request("edge.example", POLL_DEFAULT_PATH, &body)
                .expect("request");
        let request =
            parse_poll_http_request(&request_bytes).expect("parse request");
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, POLL_DEFAULT_PATH);
        assert_eq!(request.body, body);
        assert_eq!(
            request.header("host"),
            Some("edge.example")
        );

        let response_body = PollMessage::Error {
            code: PollErrorCode::Busy,
        }
        .encode()
        .expect("error");
        let response_bytes = encode_poll_http_response(429, &response_body)
            .expect("response");
        let response =
            parse_poll_http_response(&response_bytes).expect("parse response");
        assert_eq!(response.status, 429);
        assert_eq!(response.body, response_body);

        let chunked = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            response_body.len(),
            std::str::from_utf8(&response_body).expect("utf8")
        );
        let parsed =
            parse_poll_http_response(chunked.as_bytes()).expect("chunked");
        assert_eq!(parsed.body, response_body);
    }

    #[test]
    fn http_codecs_reject_oversized_and_invalid_headers() {
        let large = vec![0u8; POLL_HTTP_MAX_BODY_BYTES + 1];
        assert!(matches!(
            encode_poll_http_response(200, &large),
            Err(RelayError::FrameTooLarge)
        ));
        assert!(encode_poll_http_response(99, b"x").is_err());
        assert!(parse_poll_http_request(
            b"POST /x HTTP/1.1\r\nContent-Length: abc\r\n\r\n"
        )
        .is_err());
        let request = encode_poll_http_request("host", "/x", &[1, 2])
            .expect("request");
        let mut bad = request.clone();
        bad.extend_from_slice(b"extra");
        assert!(parse_poll_http_request(&bad).is_err());
    }

    #[tokio::test]
    async fn async_http_read_write_round_trip() {
        let body = PollMessage::Open.encode().expect("open");
        let mut wire = Vec::new();
        write_poll_http_request(
            &mut wire,
            "127.0.0.1:443",
            POLL_DEFAULT_PATH,
            &body,
        )
        .await
        .expect("write request");
        let mut cursor = std::io::Cursor::new(wire);
        let request = read_poll_http_request(&mut cursor)
            .await
            .expect("read request");
        assert_eq!(request.body, body);

        let mut response_wire = Vec::new();
        write_poll_http_response(&mut response_wire, 200, &body)
            .await
            .expect("write response");
        let mut cursor = std::io::Cursor::new(response_wire);
        let response = read_poll_http_response(&mut cursor)
            .await
            .expect("read response");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, body);
    }

    #[test]
    fn poll_authentication_is_not_required_to_be_trusted_by_codec() {
        let authentication = authentication();
        assert!(authentication.verify(&[9u8; 32]).is_ok());
        assert_eq!(
            authentication.node_id,
            NodeId(authentication.node_id.as_bytes().clone())
        );
    }
}
