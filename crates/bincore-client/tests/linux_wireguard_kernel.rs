#![cfg(target_os = "linux")]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bincore_client::{
    Node, NodeConfig, PresharedKey, WireGuardConfig, WireGuardPeer,
    WireGuardPrivateKey,
};
use bincore_crypto::Identity;
use bincore_route::IpPrefix;
use bincore_tun::{memory_tun, MemoryTunPort};
use tokio::net::UdpSocket;

fn free_udp_addr() -> SocketAddr {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.local_addr().unwrap()
}

fn run(command: &mut Command, context: &str) -> String {
    let output = command.output().unwrap_or_else(|error| {
        panic!("cannot run {context}: {error}")
    });
    assert!(
        output.status.success(),
        "{context} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(last) = chunks.remainder().first() {
        sum += u32::from(*last) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn icmp_echo_reply(request: &[u8]) -> Vec<u8> {
    assert!(request.len() >= 28, "ICMP request is too short");
    let header = usize::from(request[0] & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([
        request[2], request[3],
    ]));
    assert_eq!(request[0] >> 4, 4);
    assert_eq!(total, request.len());
    assert!(header >= 20 && request.len() >= header + 8);
    assert_eq!(request[9], 1, "expected ICMP");
    assert_eq!(request[header], 8, "expected ICMP echo request");

    let mut reply = request.to_vec();
    let source: [u8; 4] = reply[12..16].try_into().unwrap();
    let destination: [u8; 4] = reply[16..20].try_into().unwrap();
    reply[12..16].copy_from_slice(&destination);
    reply[16..20].copy_from_slice(&source);
    reply[8] = 64;
    reply[10..12].fill(0);
    let ip_checksum = checksum(&reply[..header]);
    reply[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    reply[header] = 0;
    reply[header + 2..header + 4].fill(0);
    let icmp_checksum = checksum(&reply[header..]);
    reply[header + 2..header + 4]
        .copy_from_slice(&icmp_checksum.to_be_bytes());
    reply
}

struct InterfaceGuard(String);

impl Drop for InterfaceGuard {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["link", "del", &self.0])
            .output();
    }
}

struct KeyDirectory(PathBuf);

impl KeyDirectory {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "bincore-wg-kernel-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .unwrap();
        Self(path)
    }
}

impl Drop for KeyDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn answer_pings(port: MemoryTunPort, expected: usize) {
    tokio::task::spawn_blocking(move || {
        for _ in 0..expected {
            let request = port
                .take_written(Duration::from_secs(8))
                .expect("BinCore did not deliver the WireGuard ping to TUN");
            let reply = icmp_echo_reply(&request);
            port.inject(&reply)
                .expect("cannot inject the ICMP reply into BinCore TUN");
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires root, iproute2, iputils-ping, and Linux kernel WireGuard"]
async fn linux_kernel_wireguard_pings_bincore_gateway() {
    let gateway_ip = Ipv4Addr::new(10, 77, 1, 1);
    let client_ip = Ipv4Addr::new(10, 77, 1, 2);
    let server_key = WireGuardPrivateKey::from_bytes([71u8; 32]).unwrap();
    let client_key = WireGuardPrivateKey::from_bytes([72u8; 32]).unwrap();
    let preshared_key = PresharedKey::from_bytes([75u8; 32]).unwrap();
    let wireguard_listen = free_udp_addr();
    let main_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let mut config = NodeConfig::new(
        Identity::from_seed([73u8; 32]),
        [74u8; 32],
        gateway_ip,
    );
    config.discovery.lan_discovery = false;
    config.discovery.peer_exchange = false;
    config.wireguard = WireGuardConfig {
        listen: Some(wireguard_listen),
        private_key: Some(server_key.clone()),
        peers: vec![WireGuardPeer {
            public_key: client_key.public_key(),
            preshared_key: Some(preshared_key.clone()),
            allowed_ips: vec![IpPrefix::new(
                IpAddr::V4(client_ip),
                32,
            )
            .unwrap()],
            endpoint: None,
            keepalive_secs: 0,
        }],
    };
    let (tun, tun_port) = memory_tun("wireguard-kernel", 1280);
    let node = Node::from_socket(main_socket, config, Arc::new(tun)).unwrap();
    let node_task = tokio::spawn(node.run());
    tokio::time::sleep(Duration::from_millis(150)).await;

    let interface = format!("bcwg{}", std::process::id());
    run(
        Command::new("ip").args([
            "link",
            "add",
            &interface,
            "type",
            "wireguard",
        ]),
        "create Linux WireGuard interface",
    );
    let _guard = InterfaceGuard(interface.clone());
    let keys = KeyDirectory::new();
    let client_key_path = keys.0.join("client.key");
    let preshared_key_path = keys.0.join("ipsec.psk");
    fs::write(&client_key_path, client_key.encode().as_bytes()).unwrap();
    fs::set_permissions(
        &client_key_path,
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    fs::write(
        &preshared_key_path,
        preshared_key.encode().as_bytes(),
    )
    .unwrap();
    fs::set_permissions(
        &preshared_key_path,
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let server_public = server_key.public_key().encode();

    run(
        Command::new("wg").args([
            "set",
            &interface,
            "private-key",
            client_key_path.to_str().unwrap(),
            "peer",
            &server_public,
            "preshared-key",
            preshared_key_path.to_str().unwrap(),
            "endpoint",
            &wireguard_listen.to_string(),
            "allowed-ips",
            &format!("{gateway_ip}/32"),
            "persistent-keepalive",
            "10",
        ]),
        "configure Linux WireGuard peer",
    );
    run(
        Command::new("ip").args([
            "addr",
            "add",
            &format!("{client_ip}/32"),
            "dev",
            &interface,
        ]),
        "assign Linux WireGuard address",
    );
    run(
        Command::new("ip").args(["link", "set", &interface, "up"]),
        "bring Linux WireGuard interface up",
    );
    run(
        Command::new("ip").args([
            "link",
            "set",
            "dev",
            &interface,
            "mtu",
            "1280",
        ]),
        "set Linux WireGuard MTU",
    );
    run(
        Command::new("ip").args([
            "route",
            "replace",
            &format!("{gateway_ip}/32"),
            "dev",
            &interface,
        ]),
        "route gateway through Linux WireGuard",
    );

    let responder = answer_pings(tun_port, 4);
    let ping_task = tokio::task::spawn_blocking(move || {
        let gateway = gateway_ip.to_string();
        let small = Command::new("ping")
            .args(["-c", "2", "-W", "3", &gateway_ip.to_string()])
            .output()
            .expect("cannot run ping");
        let large = Command::new("ping")
            .args(["-c", "2", "-W", "3", "-s", "1200", &gateway])
            .output()
            .expect("cannot run large-packet ping");
        (small, large)
    });
    let ((), ping_result) = tokio::join!(responder, ping_task);
    let (ping_output, large_ping_output) = ping_result.unwrap();
    let shown = run(
        Command::new("wg").args(["show", &interface]),
        "show Linux WireGuard state",
    );
    for (label, output) in [
        ("small-packet", ping_output),
        ("large-packet", large_ping_output),
    ] {
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && text.contains("2 received"),
            "{label} kernel WireGuard ping failed: {text} {}\n{shown}",
            String::from_utf8_lossy(&output.stderr),
        );
    }

    assert!(shown.contains("latest handshake:"));
    assert!(shown.contains("transfer:"));
    node_task.abort();
}
