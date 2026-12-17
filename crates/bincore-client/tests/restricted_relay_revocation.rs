use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bincore_crypto::{Identity, RevocationAuthority};
use bincore_relay::{
    certificate_sha256, client_h2_tls_config,
    client_websocket_tls_config, connect_h2_websocket,
    connect_h3_websocket, load_certificates, read_poll_http_response,
    read_wire_message, write_poll_http_request,
    write_wire_message, H2WebSocketStream, H3WebSocketStream,
    PollMessage, RelayFraming, RelayWireMessage, RelayWireReader,
    TlsAuthentication, TlsFrame, TlsTrust, WebSocketRole,
};
use bincore_server::{
    run_server_with_extended_relays, H3WebSocketEndpoint,
    PollServerEndpoint, ServerConfig, ServerControl,
    ServerRevocationStore, TlsServerEndpoint,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{timeout, Instant};
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::TlsConnector;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(4);
const SERVER_NAME: &str = "relay.example.test";

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

async fn tls_connect(
    address: std::net::SocketAddr,
    config: Arc<ClientConfig>,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let tcp = timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(address))
        .await
        .unwrap()
        .unwrap();
    let connector = TlsConnector::from(config);
    timeout(
        HANDSHAKE_TIMEOUT,
        connector.connect(
            ServerName::try_from(SERVER_NAME).unwrap(),
            tcp,
        ),
    )
    .await
    .unwrap()
    .unwrap()
}

async fn authenticate<S>(
    mut stream: S,
    identity: &Identity,
    network_id: [u8; 16],
) -> Result<(S, RelayWireReader), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut reader =
        RelayWireReader::new(RelayFraming::WebSocket, WebSocketRole::Client);
    let challenge = timeout(
        HANDSHAKE_TIMEOUT,
        read_wire_message(&mut stream, &mut reader),
    )
    .await
    .map_err(|_| "challenge timed out".to_string())?
    .map_err(|error| error.to_string())?;
    let RelayWireMessage::Frame(TlsFrame::Challenge(challenge)) = challenge
    else {
        return Err("server did not send a challenge".to_string());
    };
    let authentication =
        TlsAuthentication::sign(identity, &challenge, network_id);
    timeout(
        HANDSHAKE_TIMEOUT,
        write_wire_message(
            &mut stream,
            RelayFraming::WebSocket,
            WebSocketRole::Client,
            &RelayWireMessage::Frame(TlsFrame::Authenticate(
                authentication,
            )),
        ),
    )
    .await
    .map_err(|_| "authentication timed out".to_string())?
    .map_err(|error| error.to_string())?;
    let ready = timeout(
        HANDSHAKE_TIMEOUT,
        read_wire_message(&mut stream, &mut reader),
    )
    .await
    .map_err(|_| "readiness timed out".to_string())?
    .map_err(|error| error.to_string())?;
    if ready != RelayWireMessage::Frame(TlsFrame::Ready) {
        return Err("server rejected authentication".to_string());
    }
    Ok((stream, reader))
}

async fn connect_h2(
    address: std::net::SocketAddr,
    pin: [u8; 32],
    path: &str,
    identity: &Identity,
    network_id: [u8; 16],
) -> Result<(H2WebSocketStream, RelayWireReader), String> {
    let config = client_h2_tls_config(&TlsTrust::ServerPin(pin))
        .map_err(|error| error.to_string())?;
    let tls = tls_connect(address, config).await;
    let authority = format!("{SERVER_NAME}:{}", address.port());
    let stream = connect_h2_websocket(tls, &authority, path)
        .await
        .map_err(|error| error.to_string())?;
    authenticate(stream, identity, network_id).await
}

async fn connect_h3(
    address: std::net::SocketAddr,
    pin: [u8; 32],
    path: &str,
    identity: &Identity,
    network_id: [u8; 16],
) -> Result<(H3WebSocketStream, RelayWireReader), String> {
    let trust = TlsTrust::ServerPin(pin);
    let authority = format!("{SERVER_NAME}:{}", address.port());
    let stream = connect_h3_websocket(
        address,
        SERVER_NAME,
        &trust,
        &authority,
        path,
    )
    .await
    .map_err(|error| error.to_string())?;
    authenticate(stream, identity, network_id).await
}

async fn poll_exchange(
    address: std::net::SocketAddr,
    config: Arc<ClientConfig>,
    path: &str,
    message: PollMessage,
) -> Result<PollMessage, String> {
    let mut stream = tls_connect(address, config).await;
    let authority = format!("{SERVER_NAME}:{}", address.port());
    let body = message.encode().map_err(|error| error.to_string())?;
    write_poll_http_request(&mut stream, &authority, path, &body)
        .await
        .map_err(|error| error.to_string())?;
    let response = timeout(
        HANDSHAKE_TIMEOUT,
        read_poll_http_response(&mut stream),
    )
    .await
    .map_err(|_| "poll response timed out".to_string())?
    .map_err(|error| error.to_string())?;
    if response.status != 200 {
        return Err(format!(
            "poll endpoint returned HTTP {}",
            response.status
        ));
    }
    PollMessage::decode(&response.body).map_err(|error| error.to_string())
}

async fn poll_authenticate(
    address: std::net::SocketAddr,
    config: Arc<ClientConfig>,
    path: &str,
    identity: &Identity,
    network_id: [u8; 16],
) -> Result<[u8; 16], String> {
    let challenge = poll_exchange(
        address,
        config.clone(),
        path,
        PollMessage::Open,
    )
    .await?;
    let PollMessage::Challenge {
        session_id,
        challenge,
    } = challenge
    else {
        return Err("poll server did not send a challenge".to_string());
    };
    let authentication =
        TlsAuthentication::sign(identity, &challenge, network_id);
    let response = poll_exchange(
        address,
        config,
        path,
        PollMessage::Authenticate {
            session_id,
            authentication,
        },
    )
    .await?;
    if response
        != (PollMessage::AuthResult {
            session_id,
            accepted: true,
        })
    {
        return Err("poll server rejected authentication".to_string());
    }
    Ok(session_id)
}

async fn assert_persistent_stream_closes<S>(
    stream: &mut S,
    reader: &mut RelayWireReader,
    transport: &str,
)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "{transport} stream did not close after revocation"
        );
        match timeout(remaining, read_wire_message(stream, reader)).await {
            Ok(Err(_)) | Ok(Ok(RelayWireMessage::WebSocketClose(_))) => {
                return
            }
            Ok(Ok(RelayWireMessage::Frame(TlsFrame::Ping(_))))
            | Ok(Ok(RelayWireMessage::Frame(TlsFrame::Pong(_))))
            | Ok(Ok(RelayWireMessage::WebSocketPing(_)))
            | Ok(Ok(RelayWireMessage::WebSocketPong(_))) => {}
            other => panic!(
                "{transport} stream did not close after revocation: {other:?}"
            ),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoked_nodes_are_disconnected_and_cannot_reauthenticate_on_restricted_relays(
) {
    let certificate_path = fixture("tls-test-cert.pem");
    let private_key_path = fixture("tls-test-key.pem");
    let certificate = load_certificates(&certificate_path).unwrap();
    let pin = certificate_sha256(&certificate[0]);
    let h2_path = "/revocation/h2";
    let h3_path = "/revocation/h3";
    let poll_path = "/revocation/poll";
    let h2 = TlsServerEndpoint::bind_websocket(
        "127.0.0.1:0".parse().unwrap(),
        &certificate_path,
        &private_key_path,
        h2_path,
    )
    .await
    .unwrap();
    let h2_addr = h2.local_addr().unwrap();
    let h3 = H3WebSocketEndpoint::bind(
        "127.0.0.1:0".parse().unwrap(),
        &certificate_path,
        &private_key_path,
        h3_path,
    )
    .unwrap();
    let h3_addr = h3.local_addr().unwrap();
    let poll = PollServerEndpoint::bind(
        "127.0.0.1:0".parse().unwrap(),
        &certificate_path,
        &private_key_path,
        poll_path,
    )
    .await
    .unwrap();
    let poll_addr = poll.local_addr().unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let authority = RevocationAuthority::from_seed([0x61; 32]);
    let store = ServerRevocationStore::new(vec![authority.trust(1)]);
    let (control_tx, control_rx) = mpsc::channel(8);
    let server_task = tokio::spawn(run_server_with_extended_relays(
        socket,
        ServerConfig::default(),
        None,
        Some(h2),
        None,
        Some(poll),
        Some(h3),
        None,
        store,
        None,
        None,
        control_rx,
    ));
    let network = [0x71; 16];
    let h2_identity = Identity::from_seed([0x72; 32]);
    let h3_identity = Identity::from_seed([0x73; 32]);
    let poll_identity = Identity::from_seed([0x74; 32]);

    let (mut h2_stream, mut h2_reader) =
        connect_h2(h2_addr, pin, h2_path, &h2_identity, network)
            .await
            .unwrap();
    let (mut h3_stream, mut h3_reader) =
        connect_h3(h3_addr, pin, h3_path, &h3_identity, network)
            .await
            .unwrap();
    let poll_config =
        client_websocket_tls_config(&TlsTrust::ServerPin(pin)).unwrap();
    let poll_session = poll_authenticate(
        poll_addr,
        poll_config.clone(),
        poll_path,
        &poll_identity,
        network,
    )
    .await
    .unwrap();

    let signed = authority
        .sign(
            network,
            1,
            1,
            1_700_000_000,
            vec![
                h2_identity.node_id(),
                h3_identity.node_id(),
                poll_identity.node_id(),
            ],
        )
        .unwrap();
    let (reply, response) = oneshot::channel();
    control_tx
        .send(ServerControl::ApplyRevocations {
            lists: vec![signed],
            reply,
        })
        .await
        .unwrap();
    timeout(HANDSHAKE_TIMEOUT, response)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    assert_persistent_stream_closes(
        &mut h2_stream,
        &mut h2_reader,
        "HTTP/2",
    )
    .await;
    assert_persistent_stream_closes(
        &mut h3_stream,
        &mut h3_reader,
        "HTTP/3",
    )
    .await;
    let poll_response = poll_exchange(
        poll_addr,
        poll_config.clone(),
        poll_path,
        PollMessage::Poll {
            session_id: poll_session,
            acknowledged_sequence: 0,
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(
            poll_response,
            PollMessage::Error { .. } | PollMessage::AuthResult {
                accepted: false,
                ..
            }
        ),
        "polling session remained authorized: {poll_response:?}"
    );

    assert!(connect_h2(
        h2_addr,
        pin,
        h2_path,
        &h2_identity,
        network,
    )
    .await
    .is_err());
    assert!(connect_h3(
        h3_addr,
        pin,
        h3_path,
        &h3_identity,
        network,
    )
    .await
    .is_err());
    assert!(poll_authenticate(
        poll_addr,
        poll_config,
        poll_path,
        &poll_identity,
        network,
    )
    .await
    .is_err());

    server_task.abort();
    let _ = server_task.await;
}
