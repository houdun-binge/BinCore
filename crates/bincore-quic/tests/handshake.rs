use std::path::PathBuf;
use std::sync::Arc;

use bincore_quic::{
    client_config, endpoint_config, load_certificates, load_private_key,
    server_config, QuicTrust,
};
use quinn::{Endpoint, TokioRuntime};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../bincore-client/tests/fixtures")
        .join(name)
}

fn server_endpoint() -> (Endpoint, std::net::SocketAddr) {
    let certificates = load_certificates(&fixture("tls-test-cert.pem")).unwrap();
    let key = load_private_key(&fixture("tls-test-key.pem")).unwrap();
    let config = server_config(certificates, key).unwrap();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let endpoint = Endpoint::new(
        endpoint_config(),
        Some(config),
        socket,
        Arc::new(TokioRuntime),
    )
    .unwrap();
    (endpoint, address)
}

fn client_endpoint(trust: QuicTrust) -> Endpoint {
    let mut config = client_config(trust).unwrap();
    config.transport_config(Arc::new({
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(
            std::time::Duration::from_secs(10).try_into().unwrap(),
        ));
        transport
    }));
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut endpoint = Endpoint::new(
        endpoint_config(),
        None,
        socket,
        Arc::new(TokioRuntime),
    )
    .unwrap();
    endpoint.set_default_client_config(config);
    endpoint
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pure_rust_quic_provider_completes_tls13_handshake_and_stream() {
    let (server, address) = server_endpoint();
    let server_task = tokio::spawn(async move {
        let incoming = server.accept().await.unwrap();
        let connection = incoming.await.unwrap();
        let (mut send, mut recv) = connection.accept_bi().await.unwrap();
        let request = recv.read_to_end(64 * 1024).await.unwrap();
        send.write_all(&request).await.unwrap();
        send.finish().unwrap();
        let _ = connection.closed().await;
    });

    let client = client_endpoint(QuicTrust::Ca(
        load_certificates(&fixture("tls-test-ca.pem")).unwrap(),
    ));
    let connection = client
        .connect(address, "127.0.0.1")
        .unwrap()
        .await
        .unwrap();
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    let payload: Vec<u8> = (0..48 * 1024)
        .map(|index| ((index * 19 + 5) % 251) as u8)
        .collect();
    send.write_all(&payload).await.unwrap();
    send.finish().unwrap();
    let response = recv.read_to_end(64 * 1024).await.unwrap();
    assert_eq!(response, payload);
    connection.close(0u32.into(), b"done");
    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pure_rust_quic_provider_rejects_wrong_certificate_pin() {
    let (server, address) = server_endpoint();
    let server_task = tokio::spawn(async move {
        if let Some(incoming) = server.accept().await {
            let _ = incoming.await;
        }
    });
    let client = client_endpoint(QuicTrust::Pin([0x5a; 32]));
    let error = client
        .connect(address, "127.0.0.1")
        .unwrap()
        .await
        .unwrap_err();
    let message = error.to_string();
    assert!(
        message.contains("certificate") || message.contains("pin"),
        "unexpected QUIC error: {message}"
    );
    server_task.abort();
}
