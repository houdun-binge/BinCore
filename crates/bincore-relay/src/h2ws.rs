use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use h2::client::SendRequest;
use h2::ext::Protocol;
use h2::{RecvStream, SendStream};
use http::{Method, Request, Response, StatusCode, Uri};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{validate_websocket_path, RelayError};

const H2_MAX_HEADER_LIST_SIZE: u32 = 16 * 1024;
const H2_MAX_CONCURRENT_STREAMS: u32 = 16;
const H2_MAX_FRAME_SIZE: u32 = 32 * 1024;
const H2_SETTING_WAIT: Duration = Duration::from_secs(1);

pub struct H2WebSocketAcceptor<T> {
    connection: h2::server::Connection<T, Bytes>,
    expected_path: String,
}

impl<T> H2WebSocketAcceptor<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    pub async fn accept(
        &mut self,
    ) -> Result<Option<H2WebSocketStream>, RelayError> {
        loop {
            let Some(incoming) = self.connection.accept().await else {
                return Ok(None);
            };
            let (request, mut respond) = incoming.map_err(h2_error)?;
            match validate_h2_websocket_request(
                &request,
                &self.expected_path,
            ) {
                Ok(()) => {
                    let response = Response::builder()
                        .status(StatusCode::OK)
                        .body(())
                        .map_err(|error| h2_message(error.to_string()))?;
                    let send = respond
                        .send_response(response, false)
                        .map_err(h2_error)?;
                    return Ok(Some(H2WebSocketStream::new(
                        request.into_body(),
                        send,
                    )));
                }
                Err(error) => {
                    let status = match error {
                        RelayError::WebSocket(_) => {
                            StatusCode::BAD_REQUEST
                        }
                        _ => StatusCode::INTERNAL_SERVER_ERROR,
                    };
                    let response = Response::builder()
                        .status(status)
                        .body(())
                        .map_err(|error| {
                            h2_message(error.to_string())
                        })?;
                    let _ = respond.send_response(response, true);
                    return Err(error);
                }
            }
        }
    }
}

pub async fn accept_h2_websocket<T>(
    io: T,
    expected_path: &str,
) -> Result<H2WebSocketAcceptor<T>, RelayError>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    validate_websocket_path(expected_path)
        .map_err(RelayError::WebSocket)?;
    let mut builder = h2::server::Builder::new();
    builder
        .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS)
        .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
        .max_frame_size(H2_MAX_FRAME_SIZE)
        .initial_window_size(256 * 1024)
        .initial_connection_window_size(1024 * 1024)
        .enable_connect_protocol();
    let connection = builder.handshake(io).await.map_err(h2_error)?;
    Ok(H2WebSocketAcceptor {
        connection,
        expected_path: expected_path.to_string(),
    })
}

pub async fn connect_h2_websocket<T>(
    io: T,
    authority: &str,
    path: &str,
) -> Result<H2WebSocketStream, RelayError>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    validate_websocket_path(path).map_err(RelayError::WebSocket)?;
    if authority.is_empty()
        || authority.len() > 255
        || authority.bytes().any(|byte| {
            byte <= 0x20
                || byte == 0x7f
                || matches!(byte, b'/' | b'?' | b'#' | b'@')
        })
    {
        return Err(RelayError::WebSocket(
            "invalid HTTP/2 relay authority".to_string(),
        ));
    }
    let uri: Uri = format!("https://{authority}{path}")
        .parse()
        .map_err(|_| {
            RelayError::WebSocket(
                "invalid HTTP/2 relay URI".to_string(),
            )
        })?;
    if uri.scheme_str() != Some("https")
        || uri.authority().map(|value| value.as_str())
            != Some(authority)
    {
        return Err(RelayError::WebSocket(
            "invalid HTTP/2 relay URI authority".to_string(),
        ));
    }
    let mut builder = h2::client::Builder::new();
    builder
        .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
        .max_frame_size(H2_MAX_FRAME_SIZE)
        .initial_window_size(256 * 1024)
        .initial_connection_window_size(1024 * 1024);
    let (send_request, connection) =
        builder.handshake(io).await.map_err(h2_error)?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let setting_deadline = tokio::time::Instant::now() + H2_SETTING_WAIT;
    while !send_request.is_extended_connect_protocol_enabled() {
        if tokio::time::Instant::now() >= setting_deadline {
            return Err(RelayError::WebSocket(
                "server did not enable HTTP/2 Extended CONNECT"
                    .to_string(),
            ));
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .uri(uri)
        .header("sec-websocket-version", "13")
        .body(())
        .map_err(|error| h2_message(error.to_string()))?;
    request
        .extensions_mut()
        .insert(Protocol::from_static("websocket"));
    let mut sender = ready_sender(send_request).await?;
    let (response, send) = sender
        .send_request(request, false)
        .map_err(h2_error)?;
    let response = response.await.map_err(h2_error)?;
    if response.status() != StatusCode::OK {
        return Err(RelayError::WebSocket(format!(
            "HTTP/2 Extended CONNECT returned {}",
            response.status()
        )));
    }
    Ok(H2WebSocketStream::new(response.into_body(), send))
}

async fn ready_sender(
    sender: SendRequest<Bytes>,
) -> Result<SendRequest<Bytes>, RelayError> {
    sender.ready().await.map_err(h2_error)
}

fn validate_h2_websocket_request(
    request: &Request<RecvStream>,
    expected_path: &str,
) -> Result<(), RelayError> {
    if request.method() != Method::CONNECT {
        return Err(h2_message(
            "HTTP/2 relay requires CONNECT".to_string(),
        ));
    }
    let protocol = request
        .extensions()
        .get::<Protocol>()
        .map(Protocol::as_str);
    if protocol != Some("websocket") {
        return Err(h2_message(
            "HTTP/2 CONNECT must use the websocket protocol"
                .to_string(),
        ));
    }
    let uri = request.uri();
    if uri.scheme_str() != Some("https")
        || uri.authority().is_none()
        || uri.path_and_query().map(|value| value.as_str())
            != Some(expected_path)
    {
        return Err(h2_message(
            "HTTP/2 WebSocket path or authority is invalid".to_string(),
        ));
    }
    let mut versions = request
        .headers()
        .get_all("sec-websocket-version")
        .iter();
    if versions.next().map(|value| value.as_bytes()) != Some(b"13")
        || versions.next().is_some()
    {
        return Err(h2_message(
            "HTTP/2 WebSocket requires version 13".to_string(),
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
        return Err(h2_message(
            "unsupported HTTP/2 WebSocket headers".to_string(),
        ));
    }
    Ok(())
}

pub struct H2WebSocketStream {
    recv: RecvStream,
    send: SendStream<Bytes>,
    pending: Vec<u8>,
    pending_offset: usize,
    send_ended: bool,
}

impl H2WebSocketStream {
    fn new(recv: RecvStream, send: SendStream<Bytes>) -> Self {
        Self {
            recv,
            send,
            pending: Vec::new(),
            pending_offset: 0,
            send_ended: false,
        }
    }
}

impl AsyncRead for H2WebSocketStream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.pending_offset == this.pending.len() {
            this.pending.clear();
            this.pending_offset = 0;
            match this.recv.poll_data(context) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(error))) => {
                    return Poll::Ready(Err(h2_io_error(error)));
                }
                Poll::Ready(Some(Ok(bytes))) => {
                    if let Err(error) = this
                        .recv
                        .flow_control()
                        .release_capacity(bytes.len())
                    {
                        return Poll::Ready(Err(h2_io_error(error)));
                    }
                    this.pending = bytes.to_vec();
                }
            }
        }
        let available = &this.pending[this.pending_offset..];
        let count = available.len().min(buffer.remaining());
        buffer.put_slice(&available[..count]);
        this.pending_offset += count;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H2WebSocketStream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.send_ended {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/2 relay stream is closed",
            )));
        }
        if this.send.capacity() == 0 {
            this.send.reserve_capacity(buffer.len());
            match this.send.poll_capacity(context) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "HTTP/2 relay send stream closed",
                    )));
                }
                Poll::Ready(Some(Err(error))) => {
                    return Poll::Ready(Err(h2_io_error(error)));
                }
                Poll::Ready(Some(Ok(_))) => {}
            }
        }
        let count = buffer.len().min(this.send.capacity());
        if count == 0 {
            context.waker().wake_by_ref();
            return Poll::Pending;
        }
        this.send
            .send_data(Bytes::copy_from_slice(&buffer[..count]), false)
            .map_err(h2_io_error)?;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.send_ended {
            this.send
                .send_data(Bytes::new(), true)
                .map_err(h2_io_error)?;
            this.send_ended = true;
        }
        Poll::Ready(Ok(()))
    }
}

fn h2_error(error: h2::Error) -> RelayError {
    h2_message(error.to_string())
}

fn h2_message(message: String) -> RelayError {
    RelayError::WebSocket(format!(
        "HTTP/2 WebSocket error: {message}"
    ))
}

fn h2_io_error(error: h2::Error) -> io::Error {
    io::Error::new(io::ErrorKind::Other, error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        read_wire_message, write_wire_message, RelayWireMessage,
        RelayWireReader, TlsFrame, WebSocketRole,
    };
    use tokio::time::timeout;

    #[tokio::test]
    async fn extended_connect_roundtrips_relay_frames() {
        let (client_io, server_io) =
            tokio::io::duplex(256 * 1024);
        let (server_done, wait_for_server_done) =
            tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let mut acceptor =
                accept_h2_websocket(server_io, "/bincore")
                    .await
                    .unwrap();
            let mut stream =
                acceptor.accept().await.unwrap().unwrap();
            let connection_driver = tokio::spawn(async move {
                while let Ok(Some(_stream)) = acceptor.accept().await {}
            });
            let mut reader = RelayWireReader::new(
                crate::RelayFraming::WebSocket,
                WebSocketRole::Server,
            );
            write_wire_message(
                &mut stream,
                crate::RelayFraming::WebSocket,
                WebSocketRole::Server,
                &RelayWireMessage::Frame(TlsFrame::Challenge(
                    [0x42; 32],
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
                    vec![1, 2, 3, 4].into()
                ))
            );
            write_wire_message(
                &mut stream,
                crate::RelayFraming::WebSocket,
                WebSocketRole::Server,
                &RelayWireMessage::Frame(TlsFrame::Ready),
            )
            .await
            .unwrap();
            let _ = wait_for_server_done.await;
            drop(connection_driver);
        });

        let mut stream = connect_h2_websocket(
            client_io,
            "relay.example.test:443",
            "/bincore",
        )
        .await
        .unwrap();
        let mut reader = RelayWireReader::new(
            crate::RelayFraming::WebSocket,
            WebSocketRole::Client,
        );
        let challenge = timeout(
            Duration::from_secs(2),
            read_wire_message(&mut stream, &mut reader),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            challenge,
            RelayWireMessage::Frame(TlsFrame::Challenge(
                [0x42; 32]
            ))
        );
        write_wire_message(
            &mut stream,
            crate::RelayFraming::WebSocket,
            WebSocketRole::Client,
            &RelayWireMessage::Frame(TlsFrame::Signal(
                vec![1, 2, 3, 4].into(),
            )),
        )
        .await
        .unwrap();
        let ready = timeout(
            Duration::from_secs(2),
            read_wire_message(&mut stream, &mut reader),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(ready, RelayWireMessage::Frame(TlsFrame::Ready));
        let _ = server_done.send(());
        timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
    }
}
