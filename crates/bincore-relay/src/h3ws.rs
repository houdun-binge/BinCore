use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bincore_quic::{
    client_config_with_alpn, endpoint_config, load_certificates,
    load_private_key, server_config_with_alpn, QuicTrust,
};
use bytes::{Buf, Bytes};
use h3::ext::Protocol;
use http::{Method, Request, Response, StatusCode, Uri};
use quinn::TokioRuntime;
use tokio::io::{
    AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf,
};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::{validate_websocket_path, RelayError, TlsTrust};

pub const H3_ALPN: &[u8] = b"h3";
const H3_MAX_FIELD_SECTION_SIZE: u64 = 16 * 1024;
const H3_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const H3_BRIDGE_BUFFER: usize = 512 * 1024;

pub fn bind_h3_websocket_endpoint(
    listen: SocketAddr,
    certificate_path: &std::path::Path,
    private_key_path: &std::path::Path,
) -> Result<quinn::Endpoint, RelayError> {
    let certificates = load_certificates(certificate_path)
        .map_err(|error| h3_message(error.to_string()))?;
    let private_key = load_private_key(private_key_path)
        .map_err(|error| h3_message(error.to_string()))?;
    let server_config =
        server_config_with_alpn(certificates, private_key, H3_ALPN)
            .map_err(|error| h3_message(error.to_string()))?;
    let socket = std::net::UdpSocket::bind(listen)?;
    socket.set_nonblocking(true)?;
    quinn::Endpoint::new(
        endpoint_config(),
        Some(server_config),
        socket,
        Arc::new(TokioRuntime),
    )
    .map_err(|error| h3_message(error.to_string()))
}

pub async fn accept_h3_websocket(
    connection: quinn::Connection,
    expected_path: &str,
) -> Result<H3WebSocketAcceptor, RelayError> {
    validate_websocket_path(expected_path)
        .map_err(RelayError::WebSocket)?;
    let mut builder = h3::server::builder();
    builder
        .max_field_section_size(H3_MAX_FIELD_SECTION_SIZE)
        .enable_extended_connect(true);
    let connection = builder
        .build(h3_quinn::Connection::new(connection))
        .await
        .map_err(|error| h3_message(error.to_string()))?;
    Ok(H3WebSocketAcceptor {
        connection,
        expected_path: expected_path.to_string(),
    })
}

pub struct H3WebSocketAcceptor {
    connection: h3::server::Connection<h3_quinn::Connection, Bytes>,
    expected_path: String,
}

impl H3WebSocketAcceptor {
    pub async fn accept(
        &mut self,
    ) -> Result<Option<H3WebSocketStream>, RelayError> {
        let Some(resolver) = self
            .connection
            .accept()
            .await
            .map_err(|error| h3_message(error.to_string()))?
        else {
            return Ok(None);
        };
        let (request, mut stream) = resolver
            .resolve_request()
            .await
            .map_err(|error| h3_message(error.to_string()))?;
        validate_h3_websocket_request(&request, &self.expected_path)?;
        let response = Response::builder()
            .status(StatusCode::OK)
            .body(())
            .map_err(|error| h3_message(error.to_string()))?;
        stream
            .send_response(response)
            .await
            .map_err(|error| h3_message(error.to_string()))?;
        let (send, recv) = stream.split();
        Ok(Some(bridge_h3_server_stream(send, recv)))
    }
}

pub async fn connect_h3_websocket(
    address: SocketAddr,
    server_name: &str,
    trust: &TlsTrust,
    authority: &str,
    path: &str,
) -> Result<H3WebSocketStream, RelayError> {
    validate_websocket_path(path).map_err(RelayError::WebSocket)?;
    let uri = build_h3_uri(authority, path)?;
    let trust = match trust {
        TlsTrust::SystemRoots => QuicTrust::SystemRoots,
        TlsTrust::CaDer(certificates) => QuicTrust::Ca(certificates.clone()),
        TlsTrust::ServerPin(pin) => QuicTrust::Pin(*pin),
    };
    let client_config =
        client_config_with_alpn(trust, H3_ALPN)
            .map_err(|error| h3_message(error.to_string()))?;
    let bind = match address.ip() {
        IpAddr::V4(_) => SocketAddr::new(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            0,
        ),
        IpAddr::V6(_) => SocketAddr::new(
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            0,
        ),
    };
    let socket = std::net::UdpSocket::bind(bind)?;
    socket.set_nonblocking(true)?;
    let mut endpoint = quinn::Endpoint::new(
        endpoint_config(),
        None,
        socket,
        Arc::new(TokioRuntime),
    )
    .map_err(|error| h3_message(error.to_string()))?;
    endpoint.set_default_client_config(client_config);
    let connecting = endpoint
        .connect(address, server_name)
        .map_err(|error| h3_message(error.to_string()))?;
    let connection = timeout(H3_CONNECT_TIMEOUT, connecting)
        .await
        .map_err(|_| h3_message("QUIC connect timed out".to_string()))?
        .map_err(|error| h3_message(error.to_string()))?;
    let mut builder = h3::client::builder();
    builder
        .max_field_section_size(H3_MAX_FIELD_SECTION_SIZE)
        .enable_extended_connect(true);
    let (mut driver, mut send_request) = builder
        .build(h3_quinn::Connection::new(connection))
        .await
        .map_err(|error| h3_message(error.to_string()))?;
    let mut tasks = Vec::new();
    tasks.push(tokio::spawn(async move {
        let _ = driver.wait_idle().await;
        drop(endpoint);
    }));
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .uri(uri)
        .header("sec-websocket-version", "13")
        .body(())
        .map_err(|error| h3_message(error.to_string()))?;
    request.extensions_mut().insert(Protocol::WEBSOCKET);
    let request_stream = timeout(
        H3_CONNECT_TIMEOUT,
        send_request.send_request(request),
    )
    .await
    .map_err(|_| h3_message("HTTP/3 request timed out".to_string()))?
    .map_err(|error| h3_message(error.to_string()))?;
    let (send, mut recv) = request_stream.split();
    let response = timeout(H3_CONNECT_TIMEOUT, recv.recv_response())
        .await
        .map_err(|_| {
            h3_message("HTTP/3 response timed out".to_string())
        })?
        .map_err(|error| h3_message(error.to_string()))?;
    if response.status() != StatusCode::OK {
        return Err(RelayError::WebSocket(format!(
            "HTTP/3 WebSocket returned {}",
            response.status()
        )));
    }
    let (bridge, reader_task, writer_task) =
        bridge_h3_client_streams(send, recv);
    tasks.push(reader_task);
    tasks.push(writer_task);
    let (release_sender, release_receiver) =
        tokio::sync::oneshot::channel::<()>();
    tasks.push(tokio::spawn(async move {
        let _send_request = send_request;
        let _ = release_receiver.await;
    }));
    Ok(H3WebSocketStream {
        bridge,
        tasks,
        release_sender: Some(release_sender),
    })
}

fn build_h3_uri(
    authority: &str,
    path: &str,
) -> Result<Uri, RelayError> {
    if authority.is_empty()
        || authority.len() > 255
        || authority.bytes().any(|byte| {
            byte <= 0x20
                || byte == 0x7f
                || matches!(byte, b'/' | b'?' | b'#' | b'@')
        })
    {
        return Err(RelayError::WebSocket(
            "invalid HTTP/3 relay authority".to_string(),
        ));
    }
    let uri: Uri = format!("https://{authority}{path}")
        .parse()
        .map_err(|_| {
            RelayError::WebSocket(
                "invalid HTTP/3 relay URI".to_string(),
            )
        })?;
    if uri.scheme_str() != Some("https")
        || uri.authority().map(|value| value.as_str())
            != Some(authority)
    {
        return Err(RelayError::WebSocket(
            "invalid HTTP/3 relay URI authority".to_string(),
        ));
    }
    Ok(uri)
}

fn validate_h3_websocket_request(
    request: &Request<()>,
    expected_path: &str,
) -> Result<(), RelayError> {
    if request.method() != Method::CONNECT
        || request.extensions().get::<Protocol>()
            != Some(&Protocol::WEBSOCKET)
    {
        return Err(h3_message(
            "HTTP/3 relay requires CONNECT with the websocket protocol"
                .to_string(),
        ));
    }
    let uri = request.uri();
    if uri.scheme_str() != Some("https")
        || uri.authority().is_none()
        || uri.path_and_query().map(|value| value.as_str())
            != Some(expected_path)
    {
        return Err(h3_message(
            "HTTP/3 WebSocket path or authority is invalid".to_string(),
        ));
    }
    let mut versions = request
        .headers()
        .get_all("sec-websocket-version")
        .iter();
    if versions.next().map(|value| value.as_bytes()) != Some(b"13")
        || versions.next().is_some()
    {
        return Err(h3_message(
            "HTTP/3 WebSocket requires version 13".to_string(),
        ));
    }
    if request
        .headers()
        .get_all("sec-websocket-extensions")
        .iter()
        .any(|value| !value.is_empty())
        || request.headers().contains_key("sec-websocket-protocol")
        || request.headers().contains_key("content-length")
    {
        return Err(h3_message(
            "unsupported HTTP/3 WebSocket headers".to_string(),
        ));
    }
    Ok(())
}

macro_rules! define_h3_bridge {
    ($name:ident, $side:ident) => {
        fn $name(
            mut send: h3::$side::RequestStream<
                h3_quinn::SendStream<Bytes>,
                Bytes,
            >,
            mut recv: h3::$side::RequestStream<
                h3_quinn::RecvStream,
                Bytes,
            >,
        ) -> (DuplexStream, JoinHandle<()>, JoinHandle<()>) {
            let (application, bridge) =
                tokio::io::duplex(H3_BRIDGE_BUFFER);
            let (mut bridge_reader, mut bridge_writer) =
                tokio::io::split(bridge);
            let reader_task = tokio::spawn(async move {
                loop {
                    match recv.recv_data().await {
                        Ok(Some(mut chunk)) => {
                            let bytes =
                                chunk.copy_to_bytes(chunk.remaining());
                            if bridge_writer.write_all(&bytes).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
                let _ = bridge_writer.shutdown().await;
            });
            let writer_task = tokio::spawn(async move {
                let mut buffer = vec![0u8; 32 * 1024];
                loop {
                    let count = match tokio::io::AsyncReadExt::read(
                        &mut bridge_reader,
                        &mut buffer,
                    )
                    .await
                    {
                        Ok(0) | Err(_) => break,
                        Ok(count) => count,
                    };
                    if send
                        .send_data(Bytes::copy_from_slice(
                            &buffer[..count],
                        ))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                let _ = send.finish().await;
            });
            (application, reader_task, writer_task)
        }
    };
}

define_h3_bridge!(bridge_h3_client_streams, client);
define_h3_bridge!(bridge_h3_server_stream_impl, server);

fn bridge_h3_server_stream(
    send: h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    recv: h3::server::RequestStream<h3_quinn::RecvStream, Bytes>,
) -> H3WebSocketStream {
    let (bridge, reader_task, writer_task) =
        bridge_h3_server_stream_impl(send, recv);
    H3WebSocketStream {
        bridge,
        tasks: vec![reader_task, writer_task],
        release_sender: None,
    }
}

pub struct H3WebSocketStream {
    bridge: DuplexStream,
    tasks: Vec<JoinHandle<()>>,
    release_sender: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for H3WebSocketStream {
    fn drop(&mut self) {
        self.release_sender.take();
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl AsyncRead for H3WebSocketStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.bridge).poll_read(context, buffer)
    }
}

impl AsyncWrite for H3WebSocketStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.bridge).poll_write(context, buffer)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.bridge).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.bridge).poll_shutdown(context)
    }
}

fn h3_message(message: String) -> RelayError {
    RelayError::WebSocket(format!(
        "HTTP/3 WebSocket error: {message}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        certificate_sha256, load_certificates, read_wire_message,
        write_wire_message, RelayFraming, RelayWireMessage,
        RelayWireReader, TlsFrame, WebSocketRole,
    };
    use std::path::PathBuf;

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../bincore-client/tests/fixtures")
            .join(name)
    }

    #[tokio::test]
    async fn http3_websocket_roundtrips_relay_frames() {
        let certificate_path = fixture("tls-test-cert.pem");
        let private_key_path = fixture("tls-test-key.pem");
        let certificates =
            load_certificates(&certificate_path).unwrap();
        let pin = certificate_sha256(&certificates[0]);
        let endpoint = bind_h3_websocket_endpoint(
            "127.0.0.1:0".parse().unwrap(),
            &certificate_path,
            &private_key_path,
        )
        .unwrap();
        let address = endpoint.local_addr().unwrap();
        let (server_done, wait_for_server_done) =
            tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let incoming = endpoint.accept().await.unwrap();
            let connection =
                timeout(Duration::from_secs(4), incoming)
                    .await
                    .unwrap()
                    .unwrap();
            let mut acceptor = accept_h3_websocket(
                connection,
                "/bincore-h3",
            )
            .await
            .unwrap();
            let mut stream =
                acceptor.accept().await.unwrap().unwrap();
            let connection_driver = tokio::spawn(async move {
                while let Ok(Some(_stream)) = acceptor.accept().await {}
            });
            let mut reader = RelayWireReader::new(
                RelayFraming::WebSocket,
                WebSocketRole::Server,
            );
            write_wire_message(
                &mut stream,
                RelayFraming::WebSocket,
                WebSocketRole::Server,
                &RelayWireMessage::Frame(TlsFrame::Challenge(
                    [0x73; 32],
                )),
            )
            .await
            .unwrap();
            let message = read_wire_message(&mut stream, &mut reader)
                .await
                .unwrap();
            assert_eq!(
                message,
                RelayWireMessage::Frame(TlsFrame::Signal(
                    vec![5, 6, 7].into()
                ))
            );
            write_wire_message(
                &mut stream,
                RelayFraming::WebSocket,
                WebSocketRole::Server,
                &RelayWireMessage::Frame(TlsFrame::Ready),
            )
            .await
            .unwrap();
            let _ = wait_for_server_done.await;
            drop(connection_driver);
        });
        let authority = format!("relay.example.test:{}", address.port());
        let mut stream = connect_h3_websocket(
            address,
            "relay.example.test",
            &TlsTrust::ServerPin(pin),
            &authority,
            "/bincore-h3",
        )
        .await
        .unwrap();
        let mut reader = RelayWireReader::new(
            RelayFraming::WebSocket,
            WebSocketRole::Client,
        );
        let challenge = timeout(
            Duration::from_secs(4),
            read_wire_message(&mut stream, &mut reader),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            challenge,
            RelayWireMessage::Frame(TlsFrame::Challenge(
                [0x73; 32]
            ))
        );
        write_wire_message(
            &mut stream,
            RelayFraming::WebSocket,
            WebSocketRole::Client,
            &RelayWireMessage::Frame(TlsFrame::Signal(
                vec![5, 6, 7].into(),
            )),
        )
        .await
        .unwrap();
        let ready = timeout(
            Duration::from_secs(4),
            read_wire_message(&mut stream, &mut reader),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(ready, RelayWireMessage::Frame(TlsFrame::Ready));
        let _ = server_done.send(());
        timeout(Duration::from_secs(4), server)
            .await
            .unwrap()
            .unwrap();
    }
}
