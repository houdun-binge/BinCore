use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use bincore_relay::{
    accept_h3_websocket, bind_h3_websocket_endpoint,
    validate_websocket_path,
};
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::tls::{
    serve_relay, RelayTransport, TlsHub, TlsServerEvent,
};

const H3_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const H3_CONNECTION_CAPACITY: usize = 4_096;

pub struct H3WebSocketEndpoint {
    endpoint: quinn::Endpoint,
    path: String,
}

impl H3WebSocketEndpoint {
    pub fn bind(
        listen: SocketAddr,
        certificate_path: &Path,
        private_key_path: &Path,
        path: &str,
    ) -> Result<Self, String> {
        validate_websocket_path(path)?;
        let endpoint = bind_h3_websocket_endpoint(
            listen,
            certificate_path,
            private_key_path,
        )
        .map_err(|error| {
            format!(
                "cannot bind HTTP/3 WebSocket {listen}: {error}"
            )
        })?;
        Ok(Self {
            endpoint,
            path: path.to_string(),
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    pub(crate) fn start(
        self,
        listener_id: u64,
        hub: TlsHub,
        signals: mpsc::Sender<TlsServerEvent>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                let Some(incoming) = self.endpoint.accept().await else {
                    return;
                };
                let path = self.path.clone();
                let hub = hub.clone();
                let signals = signals.clone();
                tokio::spawn(async move {
                    let connection = match timeout(
                        H3_HANDSHAKE_TIMEOUT,
                        incoming,
                    )
                    .await
                    {
                        Ok(Ok(connection)) => connection,
                        _ => return,
                    };
                    let peer = connection.remote_address();
                    if !hub.allow_connection(peer.ip())
                        || hub.active().await >= H3_CONNECTION_CAPACITY
                    {
                        let _ = connection.close(
                            quinn::VarInt::from_u32(0),
                            b"admission rejected",
                        );
                        return;
                    }
                    let mut acceptor = match timeout(
                        H3_HANDSHAKE_TIMEOUT,
                        accept_h3_websocket(connection, &path),
                    )
                    .await
                    {
                        Ok(Ok(acceptor)) => acceptor,
                        _ => return,
                    };
                    loop {
                        let accepted = match acceptor.accept().await {
                            Ok(stream) => stream,
                            Err(_) => return,
                        };
                        let Some(stream) = accepted else {
                            return;
                        };
                        let hub = hub.clone();
                        let signals = signals.clone();
                        tokio::spawn(async move {
                            let _ = serve_relay(
                                stream,
                                peer,
                                bincore_relay::RelayFraming::WebSocket,
                                RelayTransport::H3,
                                listener_id,
                                hub,
                                signals,
                            )
                            .await;
                        });
                    }
                });
            }
        })
    }
}
