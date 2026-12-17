use std::time::Duration;

use bincore_punch::{encode_binding_success, stun_binding, PunchError};
use tokio::net::UdpSocket;

#[tokio::test]
async fn stun_binding_discovers_reflected_address() {
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();
    let client_addr = client.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        let (n, from) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(n, 20);
        let mut txid = [0u8; 12];
        txid.copy_from_slice(&buf[8..20]);
        let response = encode_binding_success(txid, from);
        server.send_to(&response, from).await.unwrap();
    });

    let mapped = stun_binding(&client, server_addr, Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(mapped, client_addr);
    server_task.await.unwrap();
}

#[tokio::test]
async fn stun_binding_ignores_wrong_transaction_id_and_times_out() {
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        loop {
            let Ok((n, from)) = server.recv_from(&mut buf).await else {
                break;
            };
            if n != 20 {
                continue;
            }
            let mut txid = [0u8; 12];
            txid.copy_from_slice(&buf[8..20]);
            txid[0] ^= 0xff;
            let response = encode_binding_success(txid, from);
            let _ = server.send_to(&response, from).await;
        }
    });

    let err = stun_binding(&client, server_addr, Duration::from_millis(200))
        .await
        .unwrap_err();
    assert!(matches!(err, PunchError::StunTimeout(_)));
    server_task.abort();
}
