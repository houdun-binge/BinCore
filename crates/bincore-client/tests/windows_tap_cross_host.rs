#![cfg(windows)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bincore_client::{Node, NodeConfig};
use bincore_crypto::Identity;
use bincore_tun::{WindowsTap, WindowsTapConfig};
use tokio::net::UdpSocket;

fn required_env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| {
        panic!("{name} is required for the cross-host TAP acceptance test")
    })
}

async fn run_tap_node(
    role_seed: u8,
    virtual_ip: Ipv4Addr,
) -> Result<(), String> {
    let listen = required_env("BINCORE_TAP_UNDERLAY_LISTEN")
        .parse::<SocketAddr>()
        .map_err(|error| format!("invalid BINCORE_TAP_UNDERLAY_LISTEN: {error}"))?;
    let peer = required_env("BINCORE_TAP_PEER_UNDERLAY")
        .parse::<SocketAddr>()
        .map_err(|error| format!("invalid BINCORE_TAP_PEER_UNDERLAY: {error}"))?;
    let device = required_env("BINCORE_TAP_DEVICE");
    let mut config = NodeConfig::new(
        Identity::from_seed([role_seed; 32]),
        [0x5a; 32],
        virtual_ip,
    );
    config.listen = listen;
    config.peers = vec![peer];
    config.l2_bridge = true;
    config.mtu = 1500;
    config.handshake_timeout = Duration::from_secs(5);
    config.handshake_retransmit = Duration::from_millis(200);
    config.discovery.lan_discovery = false;
    config.discovery.peer_exchange = false;
    let tap = WindowsTap::open(&WindowsTapConfig {
        device_path: device.into(),
        name: "BinCore TAP acceptance".to_string(),
        mtu: 1500,
    })
    .map_err(|error| error.to_string())?;
    let node = Node::start_l2(config, Arc::new(tap))
        .await
        .map_err(|error| error.to_string())?;
    tokio::spawn(async move {
        let _ = node.run().await;
    });
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires two Windows hosts with TAP-Windows6 adapters and routing"]
async fn windows_tap_responder() -> Result<(), String> {
    let port = required_env("BINCORE_TAP_TEST_PORT")
        .parse::<u16>()
        .map_err(|error| format!("invalid BINCORE_TAP_TEST_PORT: {error}"))?;
    run_tap_node(202, Ipv4Addr::new(10, 250, 0, 2)).await?;
    let socket = UdpSocket::bind(("0.0.0.0", port))
        .await
        .map_err(|error| error.to_string())?;
    let mut buffer = vec![0u8; 2048];
    let deadline = Instant::now() + Duration::from_secs(45);
    let mut saw_unicast = false;
    let mut saw_broadcast = false;
    while !(saw_unicast && saw_broadcast) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!(
                "timed out: unicast={saw_unicast}, broadcast={saw_broadcast}"
            ));
        }
        let (length, sender) = tokio::time::timeout(remaining, socket.recv_from(&mut buffer))
            .await
            .map_err(|_| "Timed out waiting for overlay UDP traffic".to_string())?
            .map_err(|error| error.to_string())?;
        let payload = &buffer[..length];
        if let Some(nonce) = payload.strip_prefix(b"BINCORE-TAP-UNICAST:") {
            saw_unicast = true;
            let mut reply = b"BINCORE-TAP-UNICAST-REPLY:".to_vec();
            reply.extend_from_slice(nonce);
            socket
                .send_to(&reply, sender)
                .await
                .map_err(|error| error.to_string())?;
        } else if payload.starts_with(b"BINCORE-TAP-BROADCAST:") {
            saw_broadcast = true;
            socket
                .send_to(b"BINCORE-TAP-BROADCAST-REPLY", sender)
                .await
                .map_err(|error| error.to_string())?;
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires two Windows hosts with TAP-Windows6 adapters and routing"]
async fn windows_tap_master() -> Result<(), String> {
    let port = required_env("BINCORE_TAP_TEST_PORT")
        .parse::<u16>()
        .map_err(|error| format!("invalid BINCORE_TAP_TEST_PORT: {error}"))?;
    let peer_ip = required_env("BINCORE_TAP_PEER_ADAPTER_IP")
        .parse::<std::net::IpAddr>()
        .map_err(|error| format!("invalid BINCORE_TAP_PEER_ADAPTER_IP: {error}"))?;
    let broadcast = required_env("BINCORE_TAP_DIRECTED_BROADCAST")
        .parse::<std::net::IpAddr>()
        .map_err(|error| format!("invalid BINCORE_TAP_DIRECTED_BROADCAST: {error}"))?;
    run_tap_node(201, Ipv4Addr::new(10, 250, 0, 1)).await?;
    let socket = UdpSocket::bind(("0.0.0.0", port))
        .await
        .map_err(|error| error.to_string())?;
    socket
        .set_broadcast(true)
        .map_err(|error| error.to_string())?;
    let unicast = SocketAddr::new(peer_ip, port);
    let broadcast = SocketAddr::new(broadcast, port);
    let mut buffer = vec![0u8; 2048];
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let probe = b"BINCORE-TAP-UNICAST:acceptance-v1";
        let _ = socket.send_to(probe, unicast).await;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("unicast probe was not delivered and answered".to_string());
        }
        match tokio::time::timeout(Duration::from_millis(500), socket.recv_from(&mut buffer)).await {
            Ok(Ok((length, _)))
                if &buffer[..length] == b"BINCORE-TAP-UNICAST-REPLY:acceptance-v1" =>
            {
                break;
            }
            _ => {}
        }
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let _ = socket
            .send_to(b"BINCORE-TAP-BROADCAST:acceptance-v1", broadcast)
            .await;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("directed broadcast was not transparently bridged".to_string());
        }
        match tokio::time::timeout(Duration::from_millis(500), socket.recv_from(&mut buffer)).await {
            Ok(Ok((length, _)))
                if &buffer[..length] == b"BINCORE-TAP-BROADCAST-REPLY" =>
            {
                return Ok(());
            }
            _ => {}
        }
    }
}
