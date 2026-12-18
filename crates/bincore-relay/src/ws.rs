use std::collections::HashMap;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use bytes::Bytes;
use rand::RngCore;
use sha1::{Digest, Sha1};
use subtle::ConstantTimeEq;
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
};

use crate::{
    read_frame, write_frame, RelayError, TlsFrame, MAX_TLS_FRAME_LEN,
    TLS_FRAME_HEADER_LEN,
};

pub const WEBSOCKET_DEFAULT_PATH: &str = "/bincore";
pub const WEBSOCKET_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
pub const WEBSOCKET_MAX_MESSAGE_LEN: usize =
    TLS_FRAME_HEADER_LEN + MAX_TLS_FRAME_LEN;

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_HEADERS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebSocketRole {
    Client,
    Server,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayFraming {
    Raw,
    WebSocket,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WebSocketMessage {
    Binary(Bytes),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayWireMessage {
    Frame(TlsFrame),
    WebSocketPing(Vec<u8>),
    WebSocketPong(Vec<u8>),
    WebSocketClose(Vec<u8>),
}

impl RelayWireMessage {
    pub fn is_websocket_control(&self) -> bool {
        !matches!(self, Self::Frame(_))
    }
}

pub struct RelayWireReader {
    framing: RelayFraming,
    websocket: Option<WebSocketReader>,
}

impl RelayWireReader {
    pub fn new(framing: RelayFraming, role: WebSocketRole) -> Self {
        Self {
            framing,
            websocket: match framing {
                RelayFraming::Raw => None,
                RelayFraming::WebSocket => {
                    Some(WebSocketReader::new(role))
                }
            },
        }
    }
}

pub struct WebSocketReader {
    role: WebSocketRole,
    fragmented: Option<Vec<u8>>,
}

impl WebSocketReader {
    pub fn new(role: WebSocketRole) -> Self {
        Self {
            role,
            fragmented: None,
        }
    }

    pub async fn read<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<WebSocketMessage, RelayError> {
        loop {
            let first = reader.read_u8().await?;
            let second = reader.read_u8().await?;
            let fin = first & 0x80 != 0;
            if first & 0x70 != 0 {
                return Err(RelayError::WebSocket(
                    "reserved frame bits are set".to_string(),
                ));
            }
            let opcode = first & 0x0f;
            let masked = second & 0x80 != 0;
            let expected_masked = self.role == WebSocketRole::Server;
            if masked != expected_masked {
                return Err(RelayError::WebSocket(
                    match self.role {
                        WebSocketRole::Server => {
                            "client frames must be masked".to_string()
                        }
                        WebSocketRole::Client => {
                            "server frames must not be masked".to_string()
                        }
                    },
                ));
            }
            let short_len = usize::from(second & 0x7f);
            let control = opcode & 0x08 != 0;
            let length = match short_len {
                0..=125 => short_len,
                126 => {
                    let length = usize::from(reader.read_u16().await?);
                    if length < 126 {
                        return Err(RelayError::WebSocket(
                            "non-minimal 16-bit payload length".to_string(),
                        ));
                    }
                    length
                }
                127 => {
                    let length = reader.read_u64().await?;
                    if length >> 63 != 0 || length < 65_536 {
                        return Err(RelayError::WebSocket(
                            "invalid 64-bit payload length".to_string(),
                        ));
                    }
                    usize::try_from(length).map_err(|_| {
                        RelayError::FrameTooLarge
                    })?
                }
                _ => {
                    return Err(RelayError::WebSocket(
                        "invalid WebSocket payload length marker".to_string(),
                    ));
                }
            };
            if control && (!fin || length > 125) {
                return Err(RelayError::WebSocket(
                    "invalid WebSocket control frame".to_string(),
                ));
            }
            if length > WEBSOCKET_MAX_MESSAGE_LEN {
                return Err(RelayError::FrameTooLarge);
            }
            if !matches!(opcode, 0 | 1 | 2 | 8 | 9 | 10) {
                return Err(RelayError::WebSocket(
                    format!(
                        "unsupported WebSocket opcode {opcode:#x}"
                    ),
                ));
            }
            let mut mask = [0u8; 4];
            if masked {
                reader.read_exact(&mut mask).await?;
            }
            let mut payload = vec![0u8; length];
            reader.read_exact(&mut payload).await?;
            if masked {
                for (index, byte) in payload.iter_mut().enumerate() {
                    *byte ^= mask[index % 4];
                }
            }
            match opcode {
                0x0 => {
                    let Some(fragment) =
                        self.fragmented.as_mut()
                    else {
                        return Err(RelayError::WebSocket(
                            "unexpected continuation frame".to_string(),
                        ));
                    };
                    if fragment.len().saturating_add(payload.len())
                        > WEBSOCKET_MAX_MESSAGE_LEN
                    {
                        return Err(RelayError::FrameTooLarge);
                    }
                    fragment.extend_from_slice(&payload);
                    if fin {
                        return Ok(WebSocketMessage::Binary(
                            Bytes::from(
                                self.fragmented.take().unwrap_or_default(),
                            ),
                        ));
                    }
                }
                0x1 => {
                    return Err(RelayError::WebSocket(
                        "text WebSocket messages are not supported"
                            .to_string(),
                    ));
                }
                0x2 => {
                    if self.fragmented.is_some() {
                        return Err(RelayError::WebSocket(
                            "new data frame while fragmented message is open"
                                .to_string(),
                        ));
                    }
                    if fin {
                        return Ok(WebSocketMessage::Binary(
                            Bytes::from(payload),
                        ));
                    }
                    self.fragmented = Some(payload);
                }
                0x8 => {
                    if payload.len() == 1 {
                        return Err(RelayError::WebSocket(
                            "invalid close frame payload".to_string(),
                        ));
                    }
                    return Ok(WebSocketMessage::Close(payload));
                }
                0x9 => return Ok(WebSocketMessage::Ping(payload)),
                0xa => return Ok(WebSocketMessage::Pong(payload)),
                _ => {
                    return Err(RelayError::WebSocket(
                        format!("unsupported WebSocket opcode {opcode:#x}"),
                    ));
                }
            }
        }
    }
}

pub async fn read_wire_message<R: AsyncRead + Unpin>(
    reader: &mut R,
    wire: &mut RelayWireReader,
) -> Result<RelayWireMessage, RelayError> {
    match (&mut wire.websocket, wire.framing) {
        (None, RelayFraming::Raw) => {
            read_frame(reader).await.map(RelayWireMessage::Frame)
        }
        (Some(websocket), RelayFraming::WebSocket) => {
            match websocket.read(reader).await? {
                WebSocketMessage::Binary(payload) => {
                    TlsFrame::decode_owned(payload)
                        .map(RelayWireMessage::Frame)
                }
                WebSocketMessage::Ping(payload) => {
                    Ok(RelayWireMessage::WebSocketPing(payload))
                }
                WebSocketMessage::Pong(payload) => {
                    Ok(RelayWireMessage::WebSocketPong(payload))
                }
                WebSocketMessage::Close(payload) => {
                    Ok(RelayWireMessage::WebSocketClose(payload))
                }
            }
        }
        _ => Err(RelayError::WebSocket(
            "inconsistent WebSocket wire reader state".to_string(),
        )),
    }
}

pub async fn write_wire_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    framing: RelayFraming,
    role: WebSocketRole,
    message: &RelayWireMessage,
) -> Result<(), RelayError> {
    match (framing, message) {
        (RelayFraming::Raw, RelayWireMessage::Frame(frame)) => {
            write_frame(writer, frame).await
        }
        (RelayFraming::Raw, _) => Err(RelayError::WebSocket(
            "WebSocket control message on a raw TLS relay".to_string(),
        )),
        (RelayFraming::WebSocket, RelayWireMessage::Frame(frame)) => {
            let header = frame.encode_header()?;
            let (payload_parts, payload_count) = frame.encoded_parts();
            let mut parts: [&[u8]; 5] = [&[], &[], &[], &[], &[]];
            parts[0] = &header;
            for (target, source) in parts[1..=payload_count]
                .iter_mut()
                .zip(&payload_parts[..payload_count])
            {
                *target = source;
            }
            write_websocket_parts(
                writer,
                role,
                0x2,
                &parts[..=payload_count],
            )
            .await
        }
        (
            RelayFraming::WebSocket,
            RelayWireMessage::WebSocketPing(payload),
        ) => {
            if payload.len() > 125 {
                return Err(RelayError::WebSocket(
                    "ping payload exceeds 125 bytes".to_string(),
                ));
            }
            write_websocket_parts(writer, role, 0x9, &[payload]).await
        }
        (
            RelayFraming::WebSocket,
            RelayWireMessage::WebSocketPong(payload),
        ) => {
            if payload.len() > 125 {
                return Err(RelayError::WebSocket(
                    "pong payload exceeds 125 bytes".to_string(),
                ));
            }
            write_websocket_parts(writer, role, 0xa, &[payload]).await
        }
        (
            RelayFraming::WebSocket,
            RelayWireMessage::WebSocketClose(payload),
        ) => {
            if payload.len() > 125 || payload.len() == 1 {
                return Err(RelayError::WebSocket(
                    "invalid close frame payload".to_string(),
                ));
            }
            write_websocket_parts(writer, role, 0x8, &[payload]).await
        }
    }
}

#[cfg(test)]
pub async fn write_websocket_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    role: WebSocketRole,
    message: &WebSocketMessage,
) -> Result<(), RelayError> {
    let (opcode, payload) = match message {
        WebSocketMessage::Binary(payload) => (0x2, payload.as_ref()),
        WebSocketMessage::Ping(payload) => {
            if payload.len() > 125 {
                return Err(RelayError::WebSocket(
                    "ping payload exceeds 125 bytes".to_string(),
                ));
            }
            (0x9, payload.as_slice())
        }
        WebSocketMessage::Pong(payload) => {
            if payload.len() > 125 {
                return Err(RelayError::WebSocket(
                    "pong payload exceeds 125 bytes".to_string(),
                ));
            }
            (0xa, payload.as_slice())
        }
        WebSocketMessage::Close(payload) => {
            if payload.len() > 125 || payload.len() == 1 {
                return Err(RelayError::WebSocket(
                    "invalid close frame payload".to_string(),
                ));
            }
            (0x8, payload.as_slice())
        }
    };
    write_websocket_parts(writer, role, opcode, &[payload]).await
}

async fn write_websocket_parts<W: AsyncWrite + Unpin>(
    writer: &mut W,
    role: WebSocketRole,
    opcode: u8,
    parts: &[&[u8]],
) -> Result<(), RelayError> {
    let payload_len = parts
        .iter()
        .try_fold(0usize, |total, part| total.checked_add(part.len()))
        .ok_or(RelayError::FrameTooLarge)?;
    if opcode == 0x2 && payload_len > WEBSOCKET_MAX_MESSAGE_LEN {
        return Err(RelayError::FrameTooLarge);
    }
    let mut header = [0u8; 14];
    let mut header_len = 2usize;
    header[0] = 0x80 | opcode;
    let mask_bit = if role == WebSocketRole::Client {
        0x80
    } else {
        0
    };
    match payload_len {
        0..=125 => header[1] = mask_bit | payload_len as u8,
        126..=65_535 => {
            header[1] = mask_bit | 126;
            header[2..4].copy_from_slice(
                &(payload_len as u16).to_be_bytes(),
            );
            header_len = 4;
        }
        _ => {
            header[1] = mask_bit | 127;
            header[2..10].copy_from_slice(
                &(payload_len as u64).to_be_bytes(),
            );
            header_len = 10;
        }
    }
    let mut mask = [0u8; 4];
    let mask_enabled = role == WebSocketRole::Client;
    if mask_enabled {
        rand::rngs::OsRng.fill_bytes(&mut mask);
        header[header_len..header_len + 4].copy_from_slice(&mask);
        header_len += 4;
    }
    writer.write_all(&header[..header_len]).await?;
    if !mask_enabled {
        for part in parts {
            writer.write_all(part).await?;
        }
    } else {
        let mut buffer = [0u8; 4_096];
        let mut mask_offset = 0usize;
        for part in parts {
            for chunk in part.chunks(buffer.len()) {
                for (index, byte) in chunk.iter().enumerate() {
                    buffer[index] = byte ^ mask[(mask_offset + index) & 3];
                }
                writer.write_all(&buffer[..chunk.len()]).await?;
                mask_offset = (mask_offset + chunk.len()) & 3;
            }
        }
    }
    writer.flush().await?;
    Ok(())
}

pub fn websocket_accept_value(key: &str) -> String {
    let mut hash = Sha1::new();
    hash.update(key.as_bytes());
    hash.update(WEBSOCKET_GUID.as_bytes());
    STANDARD.encode(hash.finalize())
}

pub fn validate_websocket_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.len() > 128 {
        return Err(
            "WebSocket path must be 1..=128 ASCII characters".to_string(),
        );
    }
    if !path.starts_with('/') {
        return Err("WebSocket path must start with '/'".to_string());
    }
    if !path
        .bytes()
        .all(|byte| (0x21..=0x7e).contains(&byte) && !matches!(byte, b'?' | b'#'))
    {
        return Err(
            "WebSocket path may only contain visible ASCII without query or fragment"
                .to_string(),
        );
    }
    Ok(())
}

pub async fn accept_websocket<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    expected_path: &str,
) -> Result<(), RelayError> {
    validate_websocket_path(expected_path)
        .map_err(RelayError::WebSocket)?;
    let request = read_http_block(stream).await?;
    let (request_line, headers) = parse_http_head(&request)?;
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    if method != "GET"
        || version != "HTTP/1.1"
        || parts.next().is_some()
        || target != expected_path
    {
        return Err(RelayError::WebSocket(
            "invalid WebSocket request line or path".to_string(),
        ));
    }
    let host = single_header(&headers, "host")?;
    if host.is_empty() {
        return Err(RelayError::WebSocket(
            "WebSocket request is missing Host".to_string(),
        ));
    }
    if !header_has_token(&headers, "upgrade", "websocket")
        || !header_has_token(&headers, "connection", "upgrade")
    {
        return Err(RelayError::WebSocket(
            "WebSocket upgrade headers are missing".to_string(),
        ));
    }
    if single_header(&headers, "sec-websocket-version")? != "13" {
        return Err(RelayError::WebSocket(
            "only WebSocket version 13 is supported".to_string(),
        ));
    }
    if headers.contains_key("transfer-encoding")
        || headers
            .get("content-length")
            .is_some_and(|values| values.len() != 1 || values[0] != "0")
    {
        return Err(RelayError::WebSocket(
            "WebSocket upgrade request must not contain a body"
                .to_string(),
        ));
    }
    let key = single_header(&headers, "sec-websocket-key")?;
    let decoded = STANDARD.decode(key).map_err(|_| {
        RelayError::WebSocket(
            "invalid Sec-WebSocket-Key encoding".to_string(),
        )
    })?;
    if decoded.len() != 16 {
        return Err(RelayError::WebSocket(
            "Sec-WebSocket-Key must encode 16 bytes".to_string(),
        ));
    }
    let accept = websocket_accept_value(key);
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\
         \r\n"
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

pub async fn connect_websocket<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    path: &str,
) -> Result<(), RelayError> {
    validate_websocket_path(path).map_err(RelayError::WebSocket)?;
    if host.is_empty()
        || host.len() > 255
        || host.bytes().any(|byte| {
            byte <= 0x20 || byte == 0x7f || matches!(byte, b'\r' | b'\n')
        })
    {
        return Err(RelayError::WebSocket(
            "invalid WebSocket Host header".to_string(),
        ));
    }
    let mut nonce = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let key = STANDARD.encode(nonce);
    let request = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         \r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let response = read_http_block(stream).await?;
    let (status_line, headers) = parse_http_head(&response)?;
    let mut parts = status_line.splitn(3, ' ');
    if parts.next() != Some("HTTP/1.1")
        || parts.next() != Some("101")
    {
        return Err(RelayError::WebSocket(
            "server did not return HTTP 101 Switching Protocols"
                .to_string(),
        ));
    }
    if !header_has_token(&headers, "upgrade", "websocket")
        || !header_has_token(&headers, "connection", "upgrade")
    {
        return Err(RelayError::WebSocket(
            "server response is missing WebSocket upgrade headers"
                .to_string(),
        ));
    }
    let expected = websocket_accept_value(&key);
    let actual = single_header(&headers, "sec-websocket-accept")?;
    if actual.len() != expected.len()
        || !bool::from(actual.as_bytes().ct_eq(expected.as_bytes()))
    {
        return Err(RelayError::WebSocket(
            "Sec-WebSocket-Accept does not match the request"
                .to_string(),
        ));
    }
    if headers
        .get("sec-websocket-extensions")
        .is_some_and(|values| values.iter().any(|value| !value.is_empty()))
        || headers.contains_key("sec-websocket-protocol")
    {
        return Err(RelayError::WebSocket(
            "server selected an extension or subprotocol that was not offered"
                .to_string(),
        ));
    }
    Ok(())
}

async fn read_http_block<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<String, RelayError> {
    let mut bytes = Vec::with_capacity(512);
    while bytes.len() < MAX_HTTP_HEADER_BYTES {
        bytes.push(reader.read_u8().await?);
        if bytes.ends_with(b"\r\n\r\n") {
            return String::from_utf8(bytes).map_err(|_| {
                RelayError::WebSocket(
                    "HTTP upgrade headers are not valid UTF-8".to_string(),
                )
            });
        }
    }
    Err(RelayError::WebSocket(
        "HTTP upgrade headers exceed 16 KiB".to_string(),
    ))
}

fn parse_http_head(
    block: &str,
) -> Result<(&str, HashMap<String, Vec<String>>), RelayError> {
    let Some(head) = block.strip_suffix("\r\n\r\n") else {
        return Err(RelayError::WebSocket(
            "HTTP upgrade headers are not CRLF terminated".to_string(),
        ));
    };
    let mut lines = head.split("\r\n");
    let first = lines.next().ok_or_else(|| {
        RelayError::WebSocket("empty HTTP upgrade message".to_string())
    })?;
    if first.is_empty() || first.contains('\n') {
        return Err(RelayError::WebSocket(
            "invalid HTTP start line".to_string(),
        ));
    }
    let mut headers: HashMap<String, Vec<String>> = HashMap::new();
    let mut count = 0usize;
    for line in lines {
        count += 1;
        if count > MAX_HTTP_HEADERS
            || line.is_empty()
            || line.starts_with([' ', '\t'])
        {
            return Err(RelayError::WebSocket(
                "invalid HTTP upgrade header".to_string(),
            ));
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(RelayError::WebSocket(
                "malformed HTTP upgrade header".to_string(),
            ));
        };
        if name.is_empty()
            || !name.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || byte == b'-'
            })
        {
            return Err(RelayError::WebSocket(
                "invalid HTTP header name".to_string(),
            ));
        }
        let value = value.trim();
        if value.bytes().any(|byte| {
            (byte < 0x20 && byte != b'\t') || byte == 0x7f
        }) {
            return Err(RelayError::WebSocket(
                "invalid HTTP header value".to_string(),
            ));
        }
        headers
            .entry(name.to_ascii_lowercase())
            .or_default()
            .push(value.to_string());
    }
    Ok((first, headers))
}

fn single_header<'a>(
    headers: &'a HashMap<String, Vec<String>>,
    name: &str,
) -> Result<&'a str, RelayError> {
    let values = headers.get(name).ok_or_else(|| {
        RelayError::WebSocket(format!(
            "missing required header {name}"
        ))
    })?;
    if values.len() != 1 {
        return Err(RelayError::WebSocket(format!(
            "duplicate required header {name}"
        )));
    }
    Ok(&values[0])
}

fn header_has_token(
    headers: &HashMap<String, Vec<String>>,
    name: &str,
    expected: &str,
) -> bool {
    headers.get(name).is_some_and(|values| {
        values.iter().any(|value| {
            value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case(expected))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_accept_vector_matches() {
        assert_eq!(
            websocket_accept_value("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn websocket_paths_are_strict() {
        assert!(validate_websocket_path("/bincore").is_ok());
        assert!(validate_websocket_path("bincore").is_err());
        assert!(validate_websocket_path("/bin core").is_err());
        assert!(validate_websocket_path("/bincore?edge=1").is_err());
    }

    #[tokio::test]
    async fn masked_and_fragmented_client_message_roundtrips() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let mut reader =
            WebSocketReader::new(WebSocketRole::Server);
        let task = tokio::spawn(async move {
            let mut ping = vec![0x89, 0x80 | 3, 1, 2, 3, 4];
            ping.extend_from_slice(&[
                b'a' ^ 1,
                b'b' ^ 2,
                b'c' ^ 3,
            ]);
            write_websocket_raw(&mut client, &ping).await;
            let mut first = vec![0x02, 0x80 | 3, 1, 2, 3, 4];
            first.extend_from_slice(&[
                b'f' ^ 1,
                b'r' ^ 2,
                b'a' ^ 3,
            ]);
            write_websocket_raw(&mut client, &first).await;
            let mut last = vec![0x80, 0x80 | 1, 1, 2, 3, 4];
            last.push(b'g' ^ 1);
            write_websocket_raw(&mut client, &last).await;
        });
        let first = reader.read(&mut server).await.unwrap();
        assert_eq!(first, WebSocketMessage::Ping(vec![b'a', b'b', b'c']));
        let second = reader.read(&mut server).await.unwrap();
        assert_eq!(
            second,
            WebSocketMessage::Binary(b"frag".to_vec().into())
        );
        task.await.unwrap();
    }

    #[tokio::test]
    async fn handshake_and_large_bidirectional_messages_roundtrip() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            accept_websocket(&mut server, "/bincore").await.unwrap();
            let mut reader =
                WebSocketReader::new(WebSocketRole::Server);
            let WebSocketMessage::Binary(received) =
                reader.read(&mut server).await.unwrap()
            else {
                panic!("expected a binary message");
            };
            assert_eq!(received.len(), 200_000);
            assert!(received.iter().all(|byte| *byte == 0x5a));
            write_websocket_message(
                &mut server,
                WebSocketRole::Server,
                &WebSocketMessage::Binary(
                    vec![0xa5; 180_000].into(),
                ),
            )
            .await
            .unwrap();
        });
        connect_websocket(
            &mut client,
            "relay.example.test",
            "/bincore",
        )
        .await
        .unwrap();
        write_websocket_message(
            &mut client,
            WebSocketRole::Client,
            &WebSocketMessage::Binary(vec![0x5a; 200_000].into()),
        )
        .await
        .unwrap();
        let mut reader = WebSocketReader::new(WebSocketRole::Client);
        let WebSocketMessage::Binary(reply) =
            reader.read(&mut client).await.unwrap()
        else {
            panic!("expected a binary reply");
        };
        assert_eq!(reply.len(), 180_000);
        assert!(reply.iter().all(|byte| *byte == 0xa5));
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn reader_enforces_mask_direction_and_reserved_bits() {
        let (mut sender, mut receiver) = tokio::io::duplex(64);
        write_websocket_raw(&mut sender, &[0x82, 0x01, b'x'])
            .await;
        let mut server = WebSocketReader::new(WebSocketRole::Server);
        assert!(matches!(
            server.read(&mut receiver).await,
            Err(RelayError::WebSocket(_))
        ));

        let (mut sender, mut receiver) = tokio::io::duplex(64);
        write_websocket_raw(
            &mut sender,
            &[0x82, 0x81, 1, 2, 3, 4, b'x' ^ 1],
        )
        .await;
        let mut client = WebSocketReader::new(WebSocketRole::Client);
        assert!(matches!(
            client.read(&mut receiver).await,
            Err(RelayError::WebSocket(_))
        ));

        let (mut sender, mut receiver) = tokio::io::duplex(64);
        write_websocket_raw(
            &mut sender,
            &[0xc2, 0x81, 1, 2, 3, 4, b'x' ^ 1],
        )
        .await;
        let mut server = WebSocketReader::new(WebSocketRole::Server);
        assert!(matches!(
            server.read(&mut receiver).await,
            Err(RelayError::WebSocket(_))
        ));
    }

    #[tokio::test]
    async fn server_rejects_a_non_matching_upgrade_path() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let writer = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt as _;
            client
                .write_all(
                    b"GET /wrong HTTP/1.1\r\n\
                      Host: relay.example.test\r\n\
                      Upgrade: websocket\r\n\
                      Connection: Upgrade\r\n\
                      Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                      Sec-WebSocket-Version: 13\r\n\r\n",
                )
                .await
                .unwrap();
        });
        assert!(matches!(
            accept_websocket(&mut server, "/bincore").await,
            Err(RelayError::WebSocket(_))
        ));
        writer.await.unwrap();
    }

    async fn write_websocket_raw<W: AsyncWrite + Unpin>(
        writer: &mut W,
        bytes: &[u8],
    ) {
        use tokio::io::AsyncWriteExt as _;
        writer.write_all(bytes).await.unwrap();
    }
}
